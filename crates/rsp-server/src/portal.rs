//! The multi-tenant portal (`[portal]`): self-service accounts and
//! organisations, and the tenant API.
//!
//! ```text
//! /                          web console (portal mode)
//! /portal/config             public settings (registration mode, terms, ...)
//! /portal/auth/...           register, verify, login, logout, forgot, reset,
//!                            invite, accept-invite, me, password, organizations
//! /portal/api/key            what an API key is (the remote CLI)
//! /portal/api/t/<tenant>/... tenant API: the admin API resources, scoped to one
//!                            tenant (session cookie, or `Authorization: Bearer rsk_...`)
//! /portal/api/platform/...   platform administration (platform admins)
//! /demo/...                  the test eSIM page's API (with `[demo]`, see demo.rs)
//! ```
//!
//! Browser requests authenticate with an `HttpOnly; SameSite=Strict` session
//! cookie and must carry the `X-RSP-Console` header (CSRF guard: a cross-site
//! page cannot add it without a CORS preflight, which is never granted).

use crate::accounts::{self, purpose, user_status, User};
use crate::admin::{self, Access, AdminError, AdminState, Ctx};
use crate::config::{Config, Registration};
use crate::es9p::client_ip;
use crate::ratelimit::FailureLimiter;
use crate::tenancy::{self, Role, Scope, Tenant};
use crate::util::now;
use anyhow::{anyhow, bail, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use crate::sql::Connection;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

pub const COOKIE: &str = "rsp_portal";
pub const CSRF_HEADER: &str = "x-rsp-console";
const VERIFY_TTL: i64 = 24 * 3600;
const RESET_TTL: i64 = 3600;
const INVITE_TTL: i64 = 7 * 86400;
/// Largest request body (UPP imports are base64 JSON).
const MAX_BODY: usize = 32 * 1024 * 1024;

/// Changes per tenant and minute (a sliding window).
struct TenantWrites {
    per_minute: u32,
    map: std::sync::Mutex<std::collections::HashMap<i64, std::collections::VecDeque<std::time::Instant>>>,
}

impl TenantWrites {
    fn allow(&self, tenant: i64) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let now = std::time::Instant::now();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let q = m.entry(tenant).or_default();
        while q.front().map(|t| now.duration_since(*t) > Duration::from_secs(60)).unwrap_or(false) {
            q.pop_front();
        }
        if q.len() >= self.per_minute as usize {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Failed logins per (account, source address) in a 15-minute window: one
/// source can only lock itself out of an account, not the account's owner.
#[derive(Default)]
struct PairFailures {
    map: std::sync::Mutex<std::collections::HashMap<(String, IpAddr), std::collections::VecDeque<std::time::Instant>>>,
}

const PAIR_FAILURES: usize = 5;
const PAIR_WINDOW: Duration = Duration::from_secs(15 * 60);

impl PairFailures {
    fn key(email: &str, ip: IpAddr) -> (String, IpAddr) {
        // (bounded: the address comes from the request)
        let email: String = email.trim().chars().take(254).collect();
        // IPv6 clients usually own a /64
        let ip = match ip {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            v4 => v4,
        };
        (email.trim().to_ascii_lowercase(), ip)
    }

    /// Take an attempt slot atomically before the password is checked
    /// (`false`: the budget of this account and source is used up); a
    /// successful login gives the slots back with [`clear`](Self::clear).
    fn try_acquire(&self, email: &str, ip: IpAddr) -> bool {
        let now = std::time::Instant::now();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 100_000 {
            m.retain(|_, q| q.back().map(|t| now.duration_since(*t) <= PAIR_WINDOW).unwrap_or(false));
            if m.len() > 100_000 {
                m.clear();
            }
        }
        let q = m.entry(Self::key(email, ip)).or_default();
        while q.front().map(|t| now.duration_since(*t) > PAIR_WINDOW).unwrap_or(false) {
            q.pop_front();
        }
        if q.len() >= PAIR_FAILURES {
            return false;
        }
        q.push_back(now);
        true
    }

    fn clear(&self, email: &str, ip: IpAddr) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).remove(&Self::key(email, ip));
    }

    /// Give back the slot of an attempt that was not decided (server busy).
    fn release(&self, email: &str, ip: IpAddr) {
        if let Some(q) = self.map.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&Self::key(email, ip)) {
            q.pop_back();
        }
    }
}

pub struct PortalState {
    pub app: Arc<AdminState>,
    writes: TenantWrites,
    pair_failures: PairFailures,
    login_limiter: FailureLimiter,
    /// PBKDF2 runs per source address and minute (successful logins included):
    /// the hashing pool is shared by everybody
    kdf_limiter: FailureLimiter,
    signup_limiter: FailureLimiter,
    kdf: Arc<tokio::sync::Semaphore>,
    dummy_hash: String,
    tenant_api: Router,
    platform_api: Router,
}

impl PortalState {
    pub fn new(app: Arc<AdminState>) -> Arc<PortalState> {
        let it = app.cfg.portal.password_iterations;
        Arc::new(PortalState {
            writes: TenantWrites { per_minute: app.cfg.portal.writes_per_minute, map: Default::default() },
            pair_failures: PairFailures::default(),
            login_limiter: FailureLimiter::new(10),
            signup_limiter: FailureLimiter::new(5),
            kdf_limiter: FailureLimiter::new(20),
            kdf: Arc::new(tokio::sync::Semaphore::new(4)),
            dummy_hash: crate::web::hash_password("dummy password", it),
            // (the bridged request is rebuilt, so the body limit is set again here)
            tenant_api: admin::resources().layer(DefaultBodyLimit::max(MAX_BODY)).with_state(app.clone()),
            platform_api: admin::resources().merge(admin::platform_routes()).layer(DefaultBodyLimit::max(MAX_BODY)).with_state(app.clone()),
            app,
        })
    }

    fn cfg(&self) -> &Config {
        &self.app.cfg
    }

    fn ip(&self, req_headers: &HeaderMap, peer: Option<SocketAddr>) -> IpAddr {
        client_ip(peer, req_headers, &self.cfg().portal.trusted_proxies)
    }

    /// A password hashing slot, waiting at most a few seconds (the pool is
    /// shared by everybody: a flood must fail fast, not queue).
    async fn kdf_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        tokio::time::timeout(Duration::from_secs(5), self.kdf.clone().acquire_owned()).await.ok()?.ok()
    }

    async fn hash(&self, password: String) -> std::result::Result<String, AdminError> {
        let it = self.cfg().portal.password_iterations;
        let permit = self.kdf_slot().await.ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "busy, try again"))?;
        tokio::task::spawn_blocking(move || {
            let _p = permit;
            crate::web::hash_password(&password, it)
        })
        .await
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
    }

    /// `None`: no hashing slot (the password was not checked).
    async fn verify(&self, password: String, hash: Option<String>) -> Option<bool> {
        let permit = self.kdf_slot().await?;
        let dummy = self.dummy_hash.clone();
        tokio::task::spawn_blocking(move || {
            let _p = permit;
            match hash {
                Some(h) => crate::web::verify_password(&password, &h),
                None => {
                    // same work for unknown accounts
                    let _ = crate::web::verify_password(&password, &dummy);
                    false
                }
            }
        })
        .await
        .ok()
    }
}

fn err(status: StatusCode, msg: &str) -> AdminError {
    AdminError(status, msg.into())
}

type PR<T> = std::result::Result<T, AdminError>;
type PS = State<Arc<PortalState>>;

pub fn router(ps: Arc<PortalState>) -> Router {
    // with its own TLS (no reverse proxy to add it), browsers are told to use https only
    let hsts = ps.cfg().portal.tls_cert.is_some();
    admin::add_static(Router::new())
        .route("/auth/mode", get(|| async { Json(json!({"mode": "portal"})) }))
        .route("/portal/config", get(portal_config))
        .route("/portal/auth/register", post(register))
        .route("/portal/auth/verify", post(verify_email))
        .route("/portal/auth/resend", post(resend_verification))
        .route("/portal/auth/login", post(login))
        .route("/portal/auth/logout", post(logout))
        .route("/portal/auth/forgot", post(forgot))
        .route("/portal/auth/reset", post(reset))
        .route("/portal/auth/invite", post(invite_info))
        .route("/portal/auth/accept-invite", post(accept_invite))
        .route("/portal/auth/me", get(me))
        // the remote CLI: not under /portal/auth/ (rate limited for logins)
        .route("/portal/api/key", get(key_info))
        .route("/portal/auth/password", post(change_password))
        .route("/portal/auth/organizations", post(create_organization))
        .route("/portal/api/t/{*rest}", any(tenant_bridge))
        .route("/portal/api/platform/{*rest}", any(platform_bridge))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(admin::request_deadline))
        .layer(middleware::from_fn(admin::security_headers))
        .layer(middleware::from_fn(move |req: Request, next: middleware::Next| async move {
            let mut resp = next.run(req).await;
            if hsts {
                resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
            }
            resp
        }))
        .with_state(ps)
}

// ------------------------------------------------------------- helpers

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn require_console(headers: &HeaderMap) -> PR<()> {
    if headers.get(CSRF_HEADER).is_none() {
        return Err(err(StatusCode::FORBIDDEN, "missing X-RSP-Console header"));
    }
    Ok(())
}

fn set_cookie(resp: &mut Response, cfg: &Config, value: &str, max_age: i64) {
    let c = format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}", if cfg.portal.secure_cookies { "; Secure" } else { "" });
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

async fn db<T: Send + 'static>(ps: &PortalState, f: impl FnOnce(&crate::db::Db) -> Result<T> + Send + 'static) -> PR<T> {
    let db = ps.app.db.clone();
    admin::blocking(move || f(&db)).await
}

/// Read a JSON body (bounded).
async fn json_body<T: serde::de::DeserializeOwned>(req: Request, limit: usize) -> PR<T> {
    let bytes = tokio::time::timeout(Duration::from_secs(30), axum::body::to_bytes(req.into_body(), limit))
        .await
        .map_err(|_| err(StatusCode::REQUEST_TIMEOUT, "request body not received in time"))?
        .map_err(|_| err(StatusCode::PAYLOAD_TOO_LARGE, "request too large"))?;
    serde_json::from_slice(&bytes).map_err(|e| err(StatusCode::BAD_REQUEST, &format!("bad request: {e}")))
}

fn peer(req: &Request) -> Option<SocketAddr> {
    req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0)
}

/// The logged-in user of a request's session cookie.
async fn session_user(ps: &PortalState, headers: &HeaderMap) -> PR<Option<User>> {
    let Some(token) = cookie(headers, COOKIE) else { return Ok(None) };
    db(ps, move |db| db.with(|c| accounts::session_user(c, &token))).await
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(|t| t.trim().to_string())
}

// ------------------------------------------------------------- e-mails

fn link(cfg: &Config, frag: &str) -> String {
    format!("{}/#/{frag}", cfg.portal.public_url.trim_end_matches('/'))
}

/// Queue an e-mail (nothing when e-mail is off).
fn mail(c: &Connection, cfg: &Config, to: &str, subject: &str, body: &str) -> Result<()> {
    if !cfg.portal.mail {
        return Ok(());
    }
    let product = &cfg.portal.product_name;
    let body = format!("{body}\n\n-- \n{product}\n{}\n", cfg.portal.public_url);
    accounts::queue_mail(c, to, &format!("{product}: {subject}"), &body)?;
    Ok(())
}

fn send_verification(c: &Connection, cfg: &Config, u: &User) -> Result<()> {
    let token = accounts::new_token(c, purpose::VERIFY, &u.email, Some(u.id), None, None, None, VERIFY_TTL)?;
    mail(
        c,
        cfg,
        &u.email,
        "confirm your e-mail address",
        &format!("Hello{},\n\nplease confirm your e-mail address by opening this link (valid for 24 hours):\n\n{}\n\nIf you did not sign up, ignore this message.", u.name.as_deref().map(|n| format!(" {n}")).unwrap_or_default(), link(cfg, &format!("verify/{token}"))),
    )
}

/// An invitation: its id, and with e-mail off the link to pass on.
#[derive(Debug, Clone)]
pub struct Invitation {
    pub id: String,
    /// The invitation link, for whoever invites to send themselves (only when
    /// e-mail is off; otherwise it goes by e-mail only).
    pub link: Option<String>,
}

/// Invite `email` into a tenant with `role` (by e-mail, or a link for the inviter when e-mail is off).
pub fn invite(c: &Connection, cfg: &Config, tenant_id: i64, email: &str, role: Role, created_by: Option<i64>, actor: &str) -> Result<Invitation> {
    let email = &accounts::normalize_email(email)?;
    let t = tenancy::get_tenant(c, tenant_id)?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?;
    let existing = accounts::get_user_by_email(c, email)?;
    if let Some(u) = &existing {
        if accounts::membership_role(c, tenant_id, u.id)?.is_some() {
            bail!("{email} is already a member");
        }
    }
    let pending = accounts::list_invitations(c, tenant_id)?.len();
    if pending >= 100 {
        bail!("too many open invitations");
    }
    // invitations send e-mail on the platform's behalf: at most 50 a day per
    // organisation (revoked ones count too) unless a platform operator sends them
    if created_by.is_some() {
        let today: i64 = c.query_row(
            "SELECT count(*) FROM email_tokens WHERE tenant_id=?1 AND purpose='invite' AND created_at > ?2",
            crate::params![tenant_id, now() - 86400],
            |r| r.get(0),
        )?;
        if today >= 50 {
            bail!("at most 50 invitations per day");
        }
    }
    // an earlier invitation of the same address (maybe with another role) is void
    c.execute(
        "UPDATE email_tokens SET used_at=?1 WHERE tenant_id=?2 AND purpose='invite' AND email=?3 AND used_at IS NULL",
        crate::params![now(), tenant_id, email],
    )?;
    let token = accounts::new_token(c, purpose::INVITE, email, existing.as_ref().map(|u| u.id), Some(tenant_id), Some(role), created_by, INVITE_TTL)?;
    let inviter = match created_by {
        Some(id) => accounts::get_user(c, id)?.map(|u| u.name.unwrap_or(u.email)).unwrap_or_else(|| "An administrator".into()),
        None => "An administrator".into(),
    };
    mail(
        c,
        cfg,
        email,
        &format!("invitation to {}", t.name),
        &format!(
            "{inviter} invited you to the organisation \"{}\" as {}.\n\nAccept the invitation (valid for 7 days):\n\n{}",
            t.name,
            role.as_str(),
            link(cfg, &format!("invite/{token}"))
        ),
    )?;
    crate::db::log_tenant_event(c, Some(tenant_id), actor, "invite", &format!("{email} invited as {}", role.as_str()))?;
    Ok(Invitation { id: accounts::sha256_hex(&token)[..16].to_string(), link: (!cfg.portal.mail).then(|| link(cfg, &format!("invite/{token}"))) })
}

/// Tell a tenant's owners that its status changed (approval, suspension).
pub fn notify_status_change(c: &Connection, cfg: &Config, t: &Tenant) -> Result<()> {
    let text = match t.status.as_str() {
        tenancy::status::ACTIVE => "is now active: you can upload profiles and create activation codes.",
        tenancy::status::SUSPENDED => "has been suspended: its activation codes are refused and the console is read-only. Contact the platform operator.",
        _ => "is awaiting approval.",
    };
    for m in accounts::list_members(c, t.id)?.into_iter().filter(|m| m.role == "owner") {
        mail(c, cfg, &m.email, &format!("organisation {} {}", t.name, t.status), &format!("Your organisation \"{}\" {text}\n\n{}", t.name, link(cfg, "")))?;
    }
    Ok(())
}

fn notify_platform_admins(c: &Connection, cfg: &Config, t: &Tenant, by: &str) -> Result<()> {
    for u in accounts::list_users(c)?.into_iter().filter(|u| u.is_platform_admin && u.status == user_status::ACTIVE) {
        mail(
            c,
            cfg,
            &u.email,
            &format!("{} awaits approval", t.name),
            &format!("The organisation \"{}\" ({}) was registered by {by} and awaits approval:\n\n{}", t.name, t.slug, link(cfg, &format!("platform/tenants/{}", t.slug))),
        )?;
    }
    Ok(())
}

/// An account's e-mail address is confirmed (verification link, password
/// reset link, invitation): activate it, void its other confirmation links,
/// and move on the organisations it registered (activated with open
/// registration, announced to the platform admins otherwise).
fn confirm_email(c: &Connection, cfg: &Config, u: &User) -> Result<Vec<Value>> {
    let was_unverified = u.status == user_status::UNVERIFIED;
    c.execute("UPDATE users SET status='active' WHERE id=?1 AND status='unverified'", [u.id])?;
    c.execute("UPDATE email_tokens SET used_at=?1 WHERE purpose='verify' AND user_id=?2 AND used_at IS NULL", crate::params![now(), u.id])?;
    let mut statuses = Vec::new();
    if !was_unverified {
        return Ok(statuses);
    }
    for m in accounts::memberships(c, u.id)? {
        if m.role != Role::Owner || m.tenant.status != tenancy::status::PENDING || m.tenant.approved_at.is_some() {
            continue;
        }
        if cfg.portal.registration == Registration::Open {
            let t = tenancy::update_tenant(c, m.tenant.id, &tenancy::TenantPatch { status: Some(tenancy::status::ACTIVE.into()), ..Default::default() }, &u.display())?;
            statuses.push(json!({"tenant": t.slug, "status": t.status}));
        } else {
            notify_platform_admins(c, cfg, &m.tenant, &u.email)?;
            statuses.push(json!({"tenant": m.tenant.slug, "status": m.tenant.status}));
        }
    }
    Ok(statuses)
}

/// Hand queued e-mails to `portal.mail_command` (runs forever).
pub async fn run_mailer(db: Arc<crate::db::Db>, cfg: Arc<Config>) {
    let cmd = cfg.portal.mail_command.clone();
    let from = cfg.portal.mail_from.clone();
    // several servers on one database: one sends at a time, so a message is
    // not sent by two at once (the lease outlasts a message's 60 s mail
    // command).  At least once: a server that stops after sending and before
    // recording it leaves the message to be sent again.
    let me = crate::util::generate_token();
    let lease = move |db: &crate::db::Db| db.tx(|c| crate::db::take_lease(c, "mailer", &me, 180));
    let lease = Arc::new(lease);
    let mut iv = tokio::time::interval(Duration::from_secs(10));
    // results this server could not record yet (the database was away):
    // recorded first, and their messages not sent again meanwhile
    let mut unrecorded: Vec<(i64, std::result::Result<(), String>)> = Vec::new();
    loop {
        iv.tick().await;
        if !unrecorded.is_empty() {
            let (d, list) = (db.clone(), std::mem::take(&mut unrecorded));
            unrecorded = tokio::task::spawn_blocking(move || {
                list.into_iter()
                    .filter(|(id, r)| match d.with(|c| accounts::mail_result(c, *id, r.clone())) {
                        Ok(()) => false,
                        Err(e) => {
                            tracing::warn!(id, "mail: the result is still not recorded: {e:#}");
                            true
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            if !unrecorded.is_empty() {
                continue;
            }
        }
        let (d, l) = (db.clone(), lease.clone());
        let pending = match tokio::task::spawn_blocking(move || if l(&d)? { d.with(accounts::pending_mail) } else { Ok(Vec::new()) }).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::warn!("mailer: {e:#}");
                continue;
            }
            Err(_) => continue,
        };
        for m in pending {
            // (the lease again, and the message still unsent: then it is ours)
            let (d, l, id) = (db.clone(), lease.clone(), m.id);
            let ours = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> { Ok(l(&d)? && d.with(|c| accounts::mail_unsent(c, id))?) }).await;
            if !matches!(ours, Ok(Ok(true))) {
                break;
            }
            let r = accounts::send_with_command(&cmd, &accounts::render_mail(&from, &m)).await;
            match &r {
                Ok(()) => tracing::info!(id = m.id, "mail sent"),
                Err(e) => tracing::warn!(id = m.id, "mail not sent: {e}"),
            }
            let (d, id, r2) = (db.clone(), m.id, r.clone());
            let recorded = tokio::task::spawn_blocking(move || d.with(|c| accounts::mail_result(c, id, r2))).await;
            if !matches!(recorded, Ok(Ok(()))) {
                tracing::warn!(id, "mail: the result was not recorded yet; trying again before sending more");
                unrecorded.push((id, r));
                break;
            }
        }
    }
}

// ------------------------------------------------------------- handlers

async fn portal_config(State(ps): PS) -> Json<Value> {
    let p = &ps.cfg().portal;
    Json(json!({
        "product_name": p.product_name,
        "registration": format!("{:?}", p.registration).to_lowercase(),
        "terms_url": p.terms_url,
        "smdp_address": ps.cfg().smdp_address,
        "imsi_prefixes": p.allowed_imsi_prefixes,
        "mail": p.mail,
        // the test eSIM page (anyone, no account)
        "demo": ps.cfg().demo.enabled,
    }))
}

#[derive(Deserialize)]
struct RegisterReq {
    email: String,
    password: String,
    name: String,
    organization: String,
    #[serde(default)]
    accept_terms: bool,
}

async fn register(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    let cfg = ps.app.cfg.clone();
    if cfg.portal.registration == Registration::Invite {
        return Err(err(StatusCode::FORBIDDEN, "registration is by invitation only"));
    }
    let ip = ps.ip(req.headers(), peer(&req));
    if ps.signup_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let b: RegisterReq = json_body(req, 16 * 1024).await?;
    let email = accounts::normalize_email(&b.email).map_err(AdminError::from)?;
    accounts::validate_password(&b.password).map_err(AdminError::from)?;
    let name = accounts::clean_name(&b.name, "name").map_err(AdminError::from)?;
    let org = accounts::clean_name(&b.organization, "organisation name").map_err(AdminError::from)?;
    if cfg.portal.terms_url.is_some() && !b.accept_terms {
        return Err(err(StatusCode::BAD_REQUEST, "accept the terms of use to register"));
    }
    // hash first: the response time doesn't tell whether the address is registered
    if ps.kdf_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let hash = ps.hash(b.password).await?;
    db(&ps, move |db| {
        db.tx(|tx| {
            if let Some(u) = accounts::get_user_by_email(tx, &email)? {
                // don't reveal that the address is registered: tell its owner instead
                // (at most once a day)
                let recent: i64 = tx.query_row(
                    "SELECT count(*) FROM outbox WHERE to_addr=?1 AND subject LIKE '%sign-up attempt' AND created_at > ?2",
                    crate::params![u.email, now() - 86400],
                    |r| r.get(0),
                )?;
                if recent > 0 {
                    return Ok(());
                }
                mail(tx, &cfg, &u.email, "sign-up attempt", &format!(
                    "Someone (maybe you) tried to register with this e-mail address, which already has an account.\n\nLog in: {}\nForgot your password? {}",
                    link(&cfg, "login"), link(&cfg, "forgot")))?;
                tracing::info!(%ip, "registration for an existing address");
                return Ok(());
            }
            // without e-mail there is nothing to confirm the address with
            let status = if cfg.portal.mail { user_status::UNVERIFIED } else { user_status::ACTIVE };
            let u = accounts::create_user(tx, &email, Some(&name), Some(&hash), status, false)?;
            let slug = tenancy::slug_from_name(tx, &org)?;
            let actor = u.display();
            let t = tenancy::create_tenant(
                tx,
                &tenancy::NewTenant {
                    slug,
                    name: org.clone(),
                    status: tenancy::status::PENDING.into(),
                    max_profiles: cfg.portal.default_max_profiles,
                    max_downloads_per_month: cfg.portal.default_max_downloads_per_month,
                    note: None,
                },
                &actor,
            )?;
            accounts::add_member(tx, t.id, u.id, Role::Owner, &actor)?;
            if cfg.portal.mail {
                send_verification(tx, &cfg, &u)?;
                tracing::info!(%ip, tenant = t.slug, "registration: organisation created, e-mail verification pending");
            } else {
                tracing::info!(%ip, tenant = t.slug, "registration: organisation created, awaiting approval");
            }
            Ok(())
        })
    })
    .await?;
    // the same answer whether or not the address was registered before
    let message = if ps.cfg().portal.mail {
        "Check your e-mail to confirm your address."
    } else {
        "You can sign in now. Your organisation is read-only until the platform operator approves it."
    };
    Ok(Json(json!({"ok": true, "message": message})))
}

/// With e-mail off, its flows (confirmation, resending, password reset) do not exist.
fn mail_on(ps: &PortalState, what: &str) -> PR<()> {
    if ps.cfg().portal.mail {
        Ok(())
    } else {
        Err(err(StatusCode::NOT_FOUND, &format!("{what} is not available: this platform sends no e-mail. Ask the platform operator.")))
    }
}

#[derive(Deserialize)]
struct TokenReq {
    token: String,
}

async fn verify_email(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    mail_on(&ps, "E-mail confirmation")?;
    let b: TokenReq = json_body(req, 4096).await?;
    let cfg = ps.app.cfg.clone();
    let v = db(&ps, move |db| {
        db.tx(|tx| {
            let t = accounts::take_token(tx, purpose::VERIFY, &b.token)?.ok_or_else(|| anyhow!("this link is invalid or has expired"))?;
            let u = accounts::get_user(tx, t.user_id.unwrap_or(0))?.ok_or_else(|| anyhow!("this link is invalid or has expired"))?;
            if u.status == user_status::DISABLED {
                bail!("this account is disabled");
            }
            let statuses = confirm_email(tx, &cfg, &u)?;
            Ok(json!({"ok": true, "organisations": statuses}))
        })
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct EmailReq {
    email: String,
}

async fn resend_verification(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    mail_on(&ps, "E-mail confirmation")?;
    let ip = ps.ip(req.headers(), peer(&req));
    if ps.signup_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let b: EmailReq = json_body(req, 4096).await?;
    let cfg = ps.app.cfg.clone();
    db(&ps, move |db| {
        db.tx(|tx| {
            if let Some(u) = accounts::get_user_by_email(tx, &b.email)?.filter(|u| u.status == user_status::UNVERIFIED) {
                if accounts::may_send_link(tx, purpose::VERIFY, u.id)? {
                    send_verification(tx, &cfg, &u)?;
                }
            }
            Ok(())
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

async fn login(State(ps): PS, req: Request) -> PR<Response> {
    require_console(req.headers())?;
    let ip = ps.ip(req.headers(), peer(&req));
    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string);
    let Some(slot) = ps.login_limiter.try_acquire(ip) else {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many failed logins, try again in a minute"));
    };
    let b: LoginReq = json_body(req, 16 * 1024).await?;
    let fail = || err(StatusCode::UNAUTHORIZED, "invalid e-mail address or password");
    if !ps.pair_failures.try_acquire(&b.email, ip) {
        tracing::info!(%ip, "portal login refused: too many failures for this account from this address");
        return Err(fail());
    }
    let email = b.email.clone();
    let user = db(&ps, move |db| db.with(|c| accounts::get_user_by_email(c, &email))).await?;
    if ps.kdf_limiter.try_acquire(ip).is_none() {
        ps.pair_failures.release(&b.email, ip);
        ps.login_limiter.refund(ip, slot);
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let Some(ok) = ps.verify(b.password, user.as_ref().and_then(|u| u.password_hash.clone())).await else {
        ps.pair_failures.release(&b.email, ip);
        ps.login_limiter.refund(ip, slot);
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "busy, try again"));
    };
    let Some(u) = user else {
        tracing::info!(%ip, "portal login failed");
        return Err(fail());
    };
    if u.locked_until.map(|t| t > now()).unwrap_or(false) {
        // same answer as a wrong password: a lockout must not reveal the account
        tracing::info!(%ip, user = u.id, "portal login refused: account locked");
        return Err(fail());
    }
    if !ok {
        let uid = u.id;
        db(&ps, move |db| db.with(|c| accounts::login_failed(c, uid))).await?;
        tracing::info!(%ip, user = u.id, "portal login failed");
        return Err(fail());
    }
    match u.status.as_str() {
        user_status::UNVERIFIED => return Err(AdminError(StatusCode::FORBIDDEN, "confirm your e-mail address first (see the message we sent you)".into())),
        user_status::DISABLED => return Err(err(StatusCode::FORBIDDEN, "this account is disabled")),
        _ => {}
    }
    ps.login_limiter.refund(ip, slot);
    ps.pair_failures.clear(&b.email, ip);
    let ttl = ps.cfg().portal.session_hours * 3600;
    let uid = u.id;
    let ips = ip.to_string();
    let verified_hash = u.password_hash.clone();
    let token = db(&ps, move |db| {
        db.tx(|tx| {
            // a password reset or a lockout may have happened while the hash was checked
            let cur = accounts::get_user(tx, uid)?.ok_or_else(|| anyhow!("invalid e-mail address or password"))?;
            if cur.password_hash != verified_hash || cur.status != user_status::ACTIVE || cur.locked_until.map(|t| t > now()).unwrap_or(false) {
                bail!("invalid e-mail address or password");
            }
            accounts::login_succeeded(tx, uid)?;
            accounts::create_session(tx, uid, ttl, &ips, ua.as_deref())
        })
    })
    .await
    .map_err(|e| AdminError(StatusCode::UNAUTHORIZED, e.1))?;
    tracing::info!(%ip, user = u.id, "portal login");
    let mut resp = Json(json!({"ok": true})).into_response();
    set_cookie(&mut resp, ps.cfg(), &token, ttl);
    Ok(resp)
}

async fn logout(State(ps): PS, headers: HeaderMap) -> PR<Response> {
    require_console(&headers)?;
    if let Some(t) = cookie(&headers, COOKIE) {
        db(&ps, move |db| db.with(|c| accounts::delete_session(c, &t))).await?;
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    set_cookie(&mut resp, ps.cfg(), "", 0);
    Ok(resp)
}

async fn forgot(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    mail_on(&ps, "Password reset")?;
    let ip = ps.ip(req.headers(), peer(&req));
    if ps.signup_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let b: EmailReq = json_body(req, 4096).await?;
    let cfg = ps.app.cfg.clone();
    db(&ps, move |db| {
        db.tx(|tx| {
            if let Some(u) = accounts::get_user_by_email(tx, &b.email)?.filter(|u| u.status != user_status::DISABLED).filter(|u| accounts::may_send_link(tx, purpose::RESET, u.id).unwrap_or(false)) {
                let token = accounts::new_token(tx, purpose::RESET, &u.email, Some(u.id), None, None, None, RESET_TTL)?;
                mail(tx, &cfg, &u.email, "reset your password", &format!(
                    "Someone (maybe you) asked to reset the password of your account.\n\nChoose a new password (link valid for one hour):\n\n{}\n\nIf it wasn't you, ignore this message: your password stays unchanged.",
                    link(&cfg, &format!("reset/{token}"))))?;
            }
            Ok(())
        })
    })
    .await?;
    // the same answer whether or not the address has an account
    Ok(Json(json!({"ok": true, "message": "If the address has an account, a reset link is on its way."})))
}

#[derive(Deserialize)]
struct ResetReq {
    token: String,
    password: String,
}

async fn reset(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    mail_on(&ps, "Password reset")?;
    let ip = ps.ip(req.headers(), peer(&req));
    let b: ResetReq = json_body(req, 16 * 1024).await?;
    accounts::validate_password(&b.password).map_err(AdminError::from)?;
    let token = b.token.clone();
    if db(&ps, move |db| db.with(|c| accounts::peek_token(c, purpose::RESET, &token))).await?.is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "this link is invalid or has expired"));
    }
    if ps.kdf_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    let hash = ps.hash(b.password).await?;
    let cfg = ps.app.cfg.clone();
    db(&ps, move |db| {
        db.tx(|tx| {
            let t = accounts::take_token(tx, purpose::RESET, &b.token)?.ok_or_else(|| anyhow!("this link is invalid or has expired"))?;
            let uid = t.user_id.ok_or_else(|| anyhow!("this link is invalid or has expired"))?;
            let u = accounts::get_user(tx, uid)?.ok_or_else(|| anyhow!("this link is invalid or has expired"))?;
            accounts::set_password(tx, uid, &hash)?;
            // the link proved control of the mailbox
            if u.status != user_status::DISABLED {
                confirm_email(tx, &cfg, &u)?;
            }
            crate::db::log_tenant_event(tx, None, &format!("user:{}", t.email), "password-reset", "password reset by e-mail link; sessions revoked")?;
            Ok(())
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

/// Who an invitation is for (the token comes in the body, never in a URL).
async fn invite_info(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    let b: TokenReq = json_body(req, 4096).await?;
    let token = b.token;
    let v = db(&ps, move |db| {
        db.with(|c| {
            let t = accounts::peek_token(c, purpose::INVITE, &token)?.ok_or_else(|| anyhow!("this invitation is invalid or has expired"))?;
            let tenant = tenancy::get_tenant(c, t.tenant_id.unwrap_or(0))?.ok_or_else(|| anyhow!("this invitation is invalid or has expired"))?;
            // an unconfirmed account (maybe registered by someone else) gets a new password
            let exists = accounts::get_user_by_email(c, &t.email)?.map(|u| u.status != user_status::UNVERIFIED).unwrap_or(false);
            Ok(json!({"email": t.email, "organisation": tenant.name, "tenant": tenant.slug, "role": t.role, "account_exists": exists}))
        })
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct AcceptReq {
    token: String,
    name: Option<String>,
    password: Option<String>,
}

async fn accept_invite(State(ps): PS, req: Request) -> PR<Response> {
    require_console(req.headers())?;
    let ip = ps.ip(req.headers(), peer(&req));
    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string);
    // an invitation for an address that has an account is accepted by that
    // account, signed in: the link alone does not prove who registered the
    // address (without e-mail, or before e-mail was switched on, anyone could)
    let signed_in = session_user(&ps, req.headers()).await?.map(|u| u.id);
    let b: AcceptReq = json_body(req, 16 * 1024).await?;
    let token = b.token.clone();
    let t = db(&ps, move |db| db.with(|c| accounts::peek_token(c, purpose::INVITE, &token))).await?.ok_or_else(|| err(StatusCode::BAD_REQUEST, "this invitation is invalid or has expired"))?;
    let tid0 = t.tenant_id.unwrap_or(0);
    let suspended = db(&ps, move |db| db.with(|c| Ok(tenancy::get_tenant(c, tid0)?.map(|t| t.status == tenancy::status::SUSPENDED).unwrap_or(true)))).await?;
    if suspended {
        return Err(err(StatusCode::BAD_REQUEST, "the organisation is suspended"));
    }
    let email = t.email.clone();
    let existing = db(&ps, move |db| db.with(|c| accounts::get_user_by_email(c, &email))).await?;
    // a new account needs a name and a password; the e-mail is verified by the
    // link.  So does an unconfirmed one: whoever registered it chose its
    // password, maybe not the owner of the mailbox.
    let hash = match &existing {
        Some(u) if u.status != user_status::UNVERIFIED => None,
        _ => {
            let pw = b.password.clone().unwrap_or_default();
            accounts::validate_password(&pw).map_err(AdminError::from)?;
            accounts::clean_name(b.name.as_deref().unwrap_or(""), "name").map_err(AdminError::from)?;
            if ps.kdf_limiter.try_acquire(ip).is_none() {
                return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
            }
            Some(ps.hash(pw).await?)
        }
    };
    let ttl = ps.cfg().portal.session_hours * 3600;
    let name = b.name.clone();
    let ips = ip.to_string();
    let cfg2 = ps.app.cfg.clone();
    let (session, tenant) = db(&ps, move |db| {
        db.tx(|tx| {
            let t = accounts::take_token(tx, purpose::INVITE, &b.token)?.ok_or_else(|| anyhow!("this invitation is invalid or has expired"))?;
            let tid = t.tenant_id.ok_or_else(|| anyhow!("this invitation is invalid"))?;
            let tenant = tenancy::get_tenant(tx, tid)?.ok_or_else(|| anyhow!("the organisation no longer exists"))?;
            if tenant.status == tenancy::status::SUSPENDED {
                bail!("the organisation is suspended");
            }
            let role = Role::parse(t.role.as_deref().unwrap_or("viewer"))?;
            let (u, session) = match accounts::get_user_by_email(tx, &t.email)? {
                Some(u) if u.status == user_status::DISABLED => bail!("this account is disabled"),
                Some(u) if u.status == user_status::UNVERIFIED => {
                    // only a link that went to the mailbox proves it
                    if !cfg2.portal.mail {
                        bail!("{} has an account that is still waiting for its e-mail confirmation; a platform administrator can set its password", u.email);
                    }
                    let h = hash.as_deref().ok_or_else(|| anyhow!("choose a password"))?;
                    // revokes every session; the old password and pending confirmation links stop working
                    accounts::set_password(tx, u.id, h)?;
                    let n = name.as_deref().map(|n| accounts::clean_name(n, "name")).transpose()?;
                    tx.execute("UPDATE users SET name=coalesce(?1, name) WHERE id=?2", crate::params![n, u.id])?;
                    // the invitation proves the mailbox, not the earlier sign-up: an
                    // organisation registered with this address (by anyone) is dropped,
                    // not activated
                    accounts::drop_unconfirmed_signup_orgs(tx, u.id)?;
                    confirm_email(tx, &cfg2, &u)?;
                    let s = accounts::create_session(tx, u.id, ttl, &ips, ua.as_deref())?;
                    (u, Some(s))
                }
                Some(u) => {
                    if signed_in != Some(u.id) {
                        bail!("{} already has an account: sign in to it to accept the invitation", u.email);
                    }
                    (u, None)
                }
                None => {
                    let u = accounts::create_user(tx, &t.email, name.as_deref(), hash.as_deref(), user_status::ACTIVE, false)?;
                    let s = accounts::create_session(tx, u.id, ttl, &ips, ua.as_deref())?;
                    (u, Some(s))
                }
            };
            accounts::add_member(tx, tid, u.id, role, &u.display())?;
            Ok((session, tenant))
        })
    })
    .await?;
    let logged_in = session.is_some();
    let mut resp = Json(json!({"ok": true, "tenant": tenant.slug, "logged_in": logged_in})).into_response();
    if let Some(s) = session {
        set_cookie(&mut resp, ps.cfg(), &s, ttl);
    }
    Ok(resp)
}

async fn me(State(ps): PS, headers: HeaderMap) -> PR<Json<Value>> {
    let u = session_user(&ps, &headers).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let uid = u.id;
    let ms = db(&ps, move |db| db.with(|c| accounts::memberships(c, uid))).await?;
    let orgs: Vec<Value> = ms.iter().map(|m| json!({"slug": m.tenant.slug, "name": m.tenant.name, "status": m.tenant.status, "role": m.role})).collect();
    Ok(Json(json!({"user": u, "organisations": orgs, "platform_admin": u.is_platform_admin, "registration": format!("{:?}", ps.cfg().portal.registration).to_lowercase()})))
}

/// What an API key is (`Authorization: Bearer rsk_...`): its organisation and
/// role.  The remote CLI (`freersp login`, `whoami`) asks this to find the tenant API.
async fn key_info(State(ps): PS, headers: HeaderMap) -> PR<Json<Value>> {
    let t = bearer(&headers).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "an organisation API key is needed (Authorization: Bearer rsk_...)"))?;
    let k = db(&ps, move |db| db.with(|c| accounts::api_key_auth(c, &t))).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or revoked API key"))?;
    let tid = k.tenant_id;
    let tenant = db(&ps, move |db| db.with(|c| tenancy::get_tenant(c, tid))).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or revoked API key"))?;
    // as the tenant API applies it: keys never manage the organisation
    let role = Role::parse(&k.role).map_err(AdminError::from)?.min(Role::Operator);
    Ok(Json(json!({
        "organisation": {"slug": tenant.slug, "name": tenant.name, "status": tenant.status},
        "key": {"id": k.id, "name": k.name, "role": role},
        "smdp_address": ps.cfg().smdp_address,
    })))
}

#[derive(Deserialize)]
struct PasswordReq {
    current: String,
    new: String,
}

async fn change_password(State(ps): PS, req: Request) -> PR<Response> {
    require_console(req.headers())?;
    let ip = ps.ip(req.headers(), peer(&req));
    let ua = req.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_string);
    let u = session_user(&ps, req.headers()).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let b: PasswordReq = json_body(req, 16 * 1024).await?;
    accounts::validate_password(&b.new).map_err(AdminError::from)?;
    // a stolen session must not become a password oracle (nor bypass a lock)
    if u.locked_until.map(|t| t > now()).unwrap_or(false) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many attempts, try again later"));
    }
    if ps.kdf_limiter.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many requests, try again in a minute"));
    }
    if !ps.pair_failures.try_acquire(&u.email, ip) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many attempts, try again later"));
    }
    let Some(ok) = ps.verify(b.current, u.password_hash.clone()).await else {
        ps.pair_failures.release(&u.email, ip);
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "busy, try again"));
    };
    if !ok {
        let uid = u.id;
        db(&ps, move |db| db.with(|c| accounts::login_failed(c, uid))).await?;
        return Err(err(StatusCode::FORBIDDEN, "the current password is wrong"));
    }
    ps.pair_failures.clear(&u.email, ip);
    let hash = ps.hash(b.new).await?;
    let ttl = ps.cfg().portal.session_hours * 3600;
    let uid = u.id;
    let ips = ip.to_string();
    let verified_hash = u.password_hash.clone();
    let token = db(&ps, move |db| {
        db.tx(|tx| {
            // the password must not have changed since it was checked (e.g. a reset)
            let cur = accounts::get_user(tx, uid)?.ok_or_else(|| anyhow!("not logged in"))?;
            if cur.password_hash != verified_hash || cur.status != user_status::ACTIVE || cur.locked_until.map(|t| t > now()).unwrap_or(false) {
                bail!("the password was changed meanwhile; sign in again");
            }
            // revokes every session, then a new one for this browser
            accounts::set_password(tx, uid, &hash)?;
            accounts::create_session(tx, uid, ttl, &ips, ua.as_deref())
        })
    })
    .await?;
    let mut resp = Json(json!({"ok": true})).into_response();
    set_cookie(&mut resp, ps.cfg(), &token, ttl);
    Ok(resp)
}

#[derive(Deserialize)]
struct OrgReq {
    name: String,
}

async fn create_organization(State(ps): PS, req: Request) -> PR<Json<Value>> {
    require_console(req.headers())?;
    let u = session_user(&ps, req.headers()).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not logged in"))?;
    let cfg = ps.app.cfg.clone();
    if cfg.portal.registration == Registration::Invite && !u.is_platform_admin {
        return Err(err(StatusCode::FORBIDDEN, "organisations are created by the platform operator"));
    }
    let b: OrgReq = json_body(req, 4096).await?;
    let v = db(&ps, move |db| {
        db.tx(|tx| {
            // the account as it is now (it may have been disabled or demoted meanwhile)
            let u = accounts::get_user(tx, u.id)?.filter(|u| u.status == user_status::ACTIVE).ok_or_else(|| anyhow!("this account is disabled"))?;
            if cfg.portal.registration == Registration::Invite && !u.is_platform_admin {
                bail!("organisations are created by the platform operator");
            }
            let name = accounts::clean_name(&b.name, "organisation name")?;
            let owned = accounts::memberships(tx, u.id)?.iter().filter(|m| m.role == Role::Owner).count() as i64;
            if owned >= cfg.portal.max_tenants_per_user && !u.is_platform_admin {
                bail!("you own {owned} organisations already (limit {})", cfg.portal.max_tenants_per_user);
            }
            // each new organisation may notify the platform admins: a few a day
            let created: i64 = tx.query_row(
                "SELECT count(*) FROM events WHERE action='tenant-create' AND actor=?1 AND at > ?2",
                crate::params![u.display(), now() - 86400],
                |r| r.get(0),
            )?;
            if created >= 3 && !u.is_platform_admin {
                bail!("at most 3 new organisations per day");
            }
            let status = if cfg.portal.registration == Registration::Open || u.is_platform_admin { tenancy::status::ACTIVE } else { tenancy::status::PENDING };
            let t = tenancy::create_tenant(
                tx,
                &tenancy::NewTenant {
                    slug: tenancy::slug_from_name(tx, &name)?,
                    name,
                    status: status.into(),
                    max_profiles: cfg.portal.default_max_profiles,
                    max_downloads_per_month: cfg.portal.default_max_downloads_per_month,
                    note: None,
                },
                &u.display(),
            )?;
            accounts::add_member(tx, t.id, u.id, Role::Owner, &u.display())?;
            if t.status == tenancy::status::PENDING {
                notify_platform_admins(tx, &cfg, &t, &u.email)?;
            }
            Ok(json!({"tenant": t}))
        })
    })
    .await?;
    Ok(Json(v))
}

// ------------------------------------------------------------- bridges

/// Split `/portal/api/t/<slug>/<rest>`.
fn split_tenant_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/portal/api/t/")?;
    let (slug, sub) = rest.split_once('/').unwrap_or((rest, ""));
    (!slug.is_empty()).then_some((slug, sub))
}

/// Re-target a request at an inner router (`/<sub>?<query>`).  The request
/// is rebuilt with fresh extensions: the outer route's path parameters must
/// not reach the inner handlers.
fn retarget(req: Request, sub: &str, ctx: Ctx) -> PR<Request> {
    let q = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    let uri: axum::http::Uri = format!("/{sub}{q}").parse().map_err(|_| err(StatusCode::BAD_REQUEST, "bad path"))?;
    let peer = peer(&req);
    let (parts, body) = req.into_parts();
    let mut out = Request::new(body);
    *out.method_mut() = parts.method;
    *out.uri_mut() = uri;
    *out.version_mut() = parts.version;
    *out.headers_mut() = parts.headers;
    if let Some(p) = peer {
        out.extensions_mut().insert(ConnectInfo(p));
    }
    out.extensions_mut().insert(ctx);
    Ok(out)
}

enum Principal {
    User(User),
    Key(accounts::ApiKey),
}

async fn principal(ps: &PortalState, headers: &HeaderMap) -> PR<Principal> {
    if let Some(t) = bearer(headers) {
        let k = db(ps, move |db| db.with(|c| accounts::api_key_auth(c, &t))).await?;
        return k.map(Principal::Key).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid or revoked API key"));
    }
    let u = session_user(ps, headers).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "not logged in"))?;
    // cookies ride along on cross-site requests; the custom header does not
    require_console(headers)?;
    Ok(Principal::User(u))
}

async fn tenant_bridge(State(ps): PS, req: Request) -> Response {
    match tenant_bridge_inner(&ps, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

async fn tenant_bridge_inner(ps: &PortalState, req: Request) -> PR<Response> {
    let path = req.uri().path().to_string();
    let (slug, sub) = split_tenant_path(&path).ok_or_else(|| err(StatusCode::NOT_FOUND, "not found"))?;
    let who = principal(ps, req.headers()).await?;
    let slug_owned = slug.to_string();
    let tenant = db(ps, move |db| db.with(|c| tenancy::get_tenant_by_slug(c, &slug_owned))).await?;
    // a tenant you have no access to does not exist for you
    let not_found = || err(StatusCode::NOT_FOUND, "no such organisation");
    let tenant = tenant.ok_or_else(not_found)?;
    let ctx = match who {
        Principal::User(u) if u.is_platform_admin => Ctx { scope: Scope::Tenant(tenant.id), actor: u.display(), access: Access::Platform, user_id: Some(u.id), key_id: None },
        Principal::User(u) => {
            let (tid, uid) = (tenant.id, u.id);
            let role = db(ps, move |db| db.with(|c| accounts::membership_role(c, tid, uid))).await?.ok_or_else(not_found)?;
            Ctx { scope: Scope::Tenant(tenant.id), actor: u.display(), access: Access::Member { role, tenant_active: tenant.is_active(), tenant_suspended: tenant.status == tenancy::status::SUSPENDED }, user_id: Some(u.id), key_id: None }
        }
        Principal::Key(k) => {
            if k.tenant_id != tenant.id {
                return Err(not_found());
            }
            let role = Role::parse(&k.role).map_err(AdminError::from)?;
            // keys never manage the organisation (members, keys)
            let role = role.min(Role::Operator);
            Ctx { scope: Scope::Tenant(tenant.id), actor: format!("key:{}:{}", k.id, k.name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(24).collect::<String>()), access: Access::Member { role, tenant_active: tenant.is_active(), tenant_suspended: tenant.status == tenancy::status::SUSPENDED }, user_id: None, key_id: Some(k.id) }
        }
    };
    // who may not change anything only gets to send bodies that reduce access
    // (leaving, revoking): no large request bodies from viewers or inactive organisations
    if req.method() != axum::http::Method::GET && req.method() != axum::http::Method::DELETE {
        if let Access::Member { role, tenant_active, .. } = &ctx.access {
            if *role < Role::Operator || !*tenant_active {
                return Err(err(StatusCode::FORBIDDEN, "read-only access"));
            }
        }
    }
    // bound the audit log and database growth one tenant can cause (only
    // requests that may change something count: a viewer cannot use up the
    // organisation's budget)
    let may_write = matches!(ctx.access, Access::Member { role, tenant_active: true, .. } if role >= Role::Operator);
    if req.method() != axum::http::Method::GET && may_write && !ps.writes.allow(tenant.id) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many changes for this organisation, slow down"));
    }
    let sub = sub.to_string();
    let req = retarget(req, &sub, ctx)?;
    Ok(ps.tenant_api.clone().oneshot(req).await.unwrap_or_else(|e| match e {}))
}

async fn platform_bridge(State(ps): PS, req: Request) -> Response {
    let r = async {
        let path = req.uri().path().to_string();
        let sub = path.strip_prefix("/portal/api/platform/").unwrap_or("").to_string();
        let u = match principal(&ps, req.headers()).await? {
            Principal::User(u) if u.is_platform_admin => u,
            _ => return Err(err(StatusCode::FORBIDDEN, "platform administrators only")),
        };
        let ctx = Ctx { scope: Scope::All, actor: u.display(), access: Access::Platform, user_id: Some(u.id), key_id: None };
        let req = retarget(req, &sub, ctx)?;
        Ok(ps.platform_api.clone().oneshot(req).await.unwrap_or_else(|e| match e {}))
    }
    .await;
    r.unwrap_or_else(|e: AdminError| e.into_response())
}

/// Bind the portal listener for `app` (the portal's router, with the test
/// eSIM page's when it is on); the returned future serves it until
/// SIGINT/SIGTERM.
pub async fn serve(cfg: &Config, app: Router) -> Result<impl std::future::Future<Output = Result<()>>> {
    let p = &cfg.portal;
    let tls = match (&p.tls_cert, &p.tls_key) {
        (Some(c), Some(k)) => Some(crate::serve::load_tls(c, k)?),
        _ => None,
    };
    let listener = tokio::net::TcpListener::bind(p.listen).await.map_err(|e| anyhow!("binding portal listener {}: {e}", p.listen))?;
    tracing::info!("portal on {}://{} (public URL {}, registration {:?})", if tls.is_some() { "https" } else { "http" }, p.listen, p.public_url, p.registration);
    Ok(crate::serve::serve_router(listener, app, tls, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_paths() {
        assert_eq!(split_tenant_path("/portal/api/t/acme/profiles"), Some(("acme", "profiles")));
        assert_eq!(split_tenant_path("/portal/api/t/acme"), Some(("acme", "")));
        assert_eq!(split_tenant_path("/portal/api/t//x"), None);
        assert_eq!(split_tenant_path("/portal/api/platform/x"), None);
    }
}
