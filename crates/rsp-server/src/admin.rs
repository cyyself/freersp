//! JSON API over the inventory, shared by
//!
//! * the **admin API** (loopback/allowlisted listener, bearer token from the
//!   config): platform operators, all tenants (`X-RSP-Tenant` selects one), and
//! * the **portal's tenant API** (`/portal/api/t/<tenant>/...`, see
//!   [`crate::portal`]): members and API keys of one tenant.
//!
//! Every handler gets a [`Ctx`] with the scope it may see and what it may do.

use crate::accounts;
use std::time::Duration;
use crate::db::{self, Db};
use crate::inventory::{self, ImportCtx, OrderKind, OrderSpec, ProfileMeta};
use crate::pki::ServerPki;
use crate::queries::{self, EventFilter, NotificationFilter, OrderFilter, ProfileFilter, RequestFilter, SessionFilter};
use crate::templates;
use crate::tenancy::{self, Role, Scope};
use crate::{qr, util, Config};
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use crate::sql::OptionalExtension;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

pub struct AdminState {
    pub cfg: Arc<Config>,
    pub db: Arc<Db>,
    pub pki: Arc<ServerPki>,
    /// Bearer token of the admin API (not used by the portal).
    pub token: String,
    pub started_at: i64,
    /// profile imports in progress
    pub imports: Arc<ImportSlots>,
}

/// Large import bodies: one at a time per organisation, a few platform-wide.
pub struct ImportSlots {
    /// imports being processed
    pub global: Arc<tokio::sync::Semaphore>,
    /// import bodies being received
    pub reading: Arc<tokio::sync::Semaphore>,
    busy: std::sync::Mutex<std::collections::HashSet<String>>,
}

/// One import at a time per organisation and per account or key; held
/// until the import's worker is done (not just the request).
pub struct TenantImport(Arc<ImportSlots>, [String; 2]);

impl Drop for TenantImport {
    fn drop(&mut self) {
        let mut busy = self.0.busy.lock().unwrap_or_else(|e| e.into_inner());
        for k in &self.1 {
            busy.remove(k);
        }
    }
}

impl ImportSlots {
    pub fn new(n: usize) -> Self {
        ImportSlots { global: Arc::new(tokio::sync::Semaphore::new(n)), reading: Arc::new(tokio::sync::Semaphore::new(2 * n)), busy: Default::default() }
    }

    /// The organisation's import slot, unless it already has an import running.
    pub fn claim(self: &Arc<Self>, tenant: i64, actor: &str) -> Option<TenantImport> {
        let keys = [format!("t:{tenant}"), format!("a:{actor}")];
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        if keys.iter().any(|k| busy.contains(k)) {
            return None;
        }
        for k in &keys {
            busy.insert(k.clone());
        }
        Some(TenantImport(self.clone(), keys))
    }
}

impl Default for ImportSlots {
    fn default() -> Self {
        ImportSlots::new(4)
    }
}

pub type St = State<Arc<AdminState>>;

/// API error → JSON `{error}` with an HTTP status.
pub struct AdminError(pub StatusCode, pub String);

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<anyhow::Error> for AdminError {
    fn from(e: anyhow::Error) -> Self {
        let msg = format!("{e:#}");
        let status = if msg.starts_with("no ") { StatusCode::NOT_FOUND } else { StatusCode::BAD_REQUEST };
        AdminError(status, msg)
    }
}

pub type R<T> = std::result::Result<T, AdminError>;

pub fn forbidden(msg: &str) -> AdminError {
    AdminError(StatusCode::FORBIDDEN, msg.into())
}

pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> R<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r.map_err(AdminError::from),
        Err(e) => Err(AdminError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

pub const INDEX_HTML: &str = include_str!("../web/index.html");
pub const APP_JS: &str = include_str!("../web/app.js");
pub const APP_CSS: &str = include_str!("../web/app.css");

/// Header a trusted web console sets to name the logged-in user.
pub const ACTOR_HEADER: &str = "x-rsp-actor";
/// Header (or `tenant` query parameter) selecting a tenant on the admin API.
pub const TENANT_HEADER: &str = "x-rsp-tenant";

fn sanitize_actor(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && v.len() <= 64 && v.bytes().all(|c| c.is_ascii_alphanumeric() || b":_.@-".contains(&c))).then(|| v.to_string())
}

/// What a caller is.
#[derive(Clone, Debug, PartialEq)]
pub enum Access {
    /// Platform operator (admin token, CLI, or a platform admin in the portal).
    Platform,
    /// Member or API key of the tenant in scope.
    Member { role: Role, tenant_active: bool, tenant_suspended: bool },
}

/// The request context every handler gets.
#[derive(Clone, Debug)]
pub struct Ctx {
    pub scope: Scope,
    /// For the audit log.
    pub actor: String,
    pub access: Access,
    /// The portal user, if any (invitations, keys, leaving an organisation).
    pub user_id: Option<i64>,
    /// The API key, if the request authenticated with one.
    pub key_id: Option<i64>,
}

/// What a change needs, re-checked against the database when it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// import, edit, orders: operator of an active organisation
    Write,
    /// grants: owner of an active organisation
    Owner,
    /// reducing access (remove a member, revoke a key or invitation): owner
    OwnerReduce,
}

impl Ctx {
    pub fn platform(scope: Scope, actor: impl Into<String>) -> Ctx {
        Ctx { scope, actor: actor.into(), access: Access::Platform, user_id: None, key_id: None }
    }

    pub fn is_platform(&self) -> bool {
        self.access == Access::Platform
    }

    /// Import, edit, order: operators and owners of an active tenant.
    pub fn require_write(&self) -> R<()> {
        match &self.access {
            Access::Platform => Ok(()),
            Access::Member { role, tenant_active, .. } => {
                if !tenant_active {
                    Err(forbidden("the organisation is not active (awaiting approval or suspended): read-only"))
                } else if *role < Role::Operator {
                    Err(forbidden("viewers cannot change anything"))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Seeing members, invitations, API keys; and what only reduces access
    /// (removing a member, revoking a key or an invitation): owners.
    pub fn require_owner(&self) -> R<()> {
        match &self.access {
            Access::Platform => Ok(()),
            Access::Member { role: Role::Owner, .. } => Ok(()),
            Access::Member { .. } => Err(forbidden("only owners of the organisation can do this")),
        }
    }

    /// Granting access or changing the organisation: owners of an active
    /// organisation (pending and suspended ones are read-only; invitations
    /// would otherwise let an unapproved organisation send e-mail).
    pub fn require_owner_write(&self) -> R<()> {
        self.require_owner()?;
        match &self.access {
            Access::Member { tenant_active: false, .. } => Err(forbidden("the organisation is not active (awaiting approval or suspended): read-only")),
            _ => Ok(()),
        }
    }

    pub fn require_platform(&self) -> R<()> {
        if self.is_platform() {
            Ok(())
        } else {
            Err(forbidden("platform administrators only"))
        }
    }

    /// Re-check, inside the transaction that grants access, that the portal
    /// user behind the request still holds the rights it was admitted with
    /// (a removal, demotion, suspension or disabling may have committed meanwhile).
    pub fn recheck_owner(&self, c: &crate::sql::Connection) -> anyhow::Result<()> {
        self.recheck(c, Need::Owner)
    }

    /// Re-check, when a change is made, that the user or API key behind the
    /// request still has the rights it was admitted with.  The admin token
    /// and the CLI (no user, no key) are not re-checked.
    pub fn recheck(&self, c: &crate::sql::Connection, need: Need) -> anyhow::Result<()> {
        let revoked = || anyhow::anyhow!("access was revoked meanwhile");
        let role = match (self.user_id, self.key_id) {
            (Some(uid), _) => {
                let u = accounts::get_user(c, uid)?.filter(|u| u.status == accounts::user_status::ACTIVE).ok_or_else(revoked)?;
                if let Access::Platform = self.access {
                    return if u.is_platform_admin { Ok(()) } else { Err(revoked()) };
                }
                let Scope::Tenant(t) = self.scope else { return Err(revoked()) };
                accounts::membership_role(c, t, uid)?.ok_or_else(revoked)?
            }
            (None, Some(kid)) => {
                let Scope::Tenant(t) = self.scope else { return Err(revoked()) };
                let r: Option<String> = c
                    .query_row("SELECT role FROM api_keys WHERE id=?1 AND tenant_id=?2 AND revoked_at IS NULL", crate::params![kid, t], |r| r.get(0))
                    .optional()?;
                Role::parse(&r.ok_or_else(revoked)?)?.min(Role::Operator)
            }
            (None, None) => return Ok(()),
        };
        let Scope::Tenant(t) = self.scope else { return Err(revoked()) };
        let active = tenancy::get_tenant(c, t)?.map(|t| t.is_active()).unwrap_or(false);
        let ok = match need {
            Need::Write => role >= Role::Operator && active,
            Need::Owner => role == Role::Owner && active,
            Need::OwnerReduce => role == Role::Owner,
        };
        if ok {
            Ok(())
        } else {
            Err(revoked())
        }
    }

    /// The tenant of a tenant-level request.
    pub fn tenant(&self) -> R<i64> {
        self.scope.tenant().ok_or_else(|| AdminError(StatusCode::BAD_REQUEST, format!("select a tenant ({TENANT_HEADER} header or tenant= parameter)")))
    }

    fn role_name(&self) -> &'static str {
        match &self.access {
            Access::Platform => "platform",
            Access::Member { role, .. } => role.as_str(),
        }
    }
}

/// The admin API (+ the token-mode web console) of the admin listener.
pub fn router(st: Arc<AdminState>) -> Router {
    let api = resources()
        .merge(platform_routes())
        .layer(middleware::from_fn_with_state(st.clone(), auth))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024));
    let mut r = Router::new().nest("/api", api);
    if st.cfg.admin.web_ui {
        r = add_static(r).route("/auth/mode", get(|| async { Json(json!({"mode": "token"})) }));
    }
    r.layer(middleware::from_fn(request_deadline)).layer(middleware::from_fn(security_headers)).with_state(st)
}

/// Tenant-scoped resources (admin API and portal tenant API).
pub fn resources() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/info", get(info))
        .route("/stats", get(stats))
        .route("/profiles", get(list_profiles))
        // large bodies: a few at a time
        // (reads its large body itself, once it holds an import slot)
        .route("/profiles/import", post(import_profiles))
        .route("/profiles/{iccid}", get(get_profile).patch(patch_profile).delete(delete_profile))
        // templates: a base profile up to 1 MiB (base64 in JSON); building reads its sheet itself
        .route("/templates", get(templates_list).post(templates_create).layer(DefaultBodyLimit::max(2 * 1024 * 1024)))
        .route("/templates/{id}", get(templates_get).patch(templates_patch).delete(templates_delete))
        .route("/templates/{id}/build", post(templates_build))
        .route("/templates/{id}/issue", post(templates_issue))
        .route("/profiles/{iccid}/state", post(set_state))
        .route("/orders", get(list_orders).post(create_order).layer(DefaultBodyLimit::max(256 * 1024)))
        .route("/orders/{id}", get(get_order))
        .route("/orders/{id}/revoke", post(revoke_order))
        .route("/orders/{id}/push", post(push_order).delete(withdraw_push))
        .route("/pushes", get(list_pushes))
        .route("/orders/{id}/qr.svg", get(order_qr_svg))
        .route("/orders/{id}/qr.png", get(order_qr_png))
        .route("/notifications", get(list_notifications))
        .route("/notifications/{id}/raw", get(notification_raw))
        .route("/sessions", get(list_sessions))
        .route("/events", get(list_events))
        .route("/requests", get(list_requests))
        .route("/org", get(org_info).patch(org_update))
        .route("/org/members", get(org_members))
        .route("/org/members/{user_id}", axum::routing::patch(org_member_role).delete(org_member_remove))
        .route("/org/invitations", get(org_invitations).post(org_invite))
        .route("/org/invitations/{id}", delete(org_invite_revoke))
        .route("/org/api-keys", get(org_keys).post(org_key_create))
        .route("/org/api-keys/{id}", delete(org_key_revoke))
        // small bodies everywhere but the import (set above, closer to its handler)
        .layer(DefaultBodyLimit::max(256 * 1024))
}

/// Read a request body of at most `limit` bytes within two minutes, with no
/// pause longer than ten seconds.
async fn read_body(body: axum::body::Body, limit: usize) -> R<zeroize::Zeroizing<Vec<u8>>> {
    read_body_within(body, limit, Duration::from_secs(120)).await
}

/// A request body of at most `limit` bytes (`413` beyond), all of it within
/// `total` and each part within 10 seconds (`408`), into a buffer that is
/// zeroized whatever happens.
pub(crate) async fn read_body_within(mut body: axum::body::Body, limit: usize, total: Duration) -> R<zeroize::Zeroizing<Vec<u8>>> {
    use http_body_util::BodyExt;
    let late = || AdminError(StatusCode::REQUEST_TIMEOUT, "the request body did not arrive in time".into());
    let deadline = tokio::time::Instant::now() + total;
    // bodies may hold keys (UPPs, sheets): zeroized if abandoned, and grown
    // without leaving copies behind
    let mut out = zeroize::Zeroizing::new(Vec::new());
    loop {
        let until = deadline.min(tokio::time::Instant::now() + Duration::from_secs(10));
        match tokio::time::timeout_at(until, body.frame()).await.map_err(|_| late())? {
            None => return Ok(out),
            Some(Err(_)) => return Err(AdminError(StatusCode::BAD_REQUEST, "the request body could not be read".into())),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if out.len() + data.len() > limit {
                        return Err(AdminError(StatusCode::PAYLOAD_TOO_LARGE, "request body too large".into()));
                    }
                    if out.len() + data.len() > out.capacity() {
                        let mut bigger = Vec::with_capacity((out.len() + data.len()).max(out.capacity() * 2).min(limit));
                        bigger.extend_from_slice(&out);
                        // the old buffer is zeroized as it goes
                        drop(zeroize::Zeroizing::new(std::mem::replace(&mut *out, bigger)));
                    }
                    out.extend_from_slice(&data);
                }
            }
        }
    }
}

/// Largest import request (base64 JSON of up to 1000 UPPs).
pub const IMPORT_BODY: usize = 32 * 1024 * 1024;

/// The import list, refused beyond 1000 entries while it is read.
fn bounded_files<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<ImportFile>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<ImportFile>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("at most 1000 files")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(f) = seq.next_element::<ImportFile>()? {
                if out.len() == 1000 {
                    return Err(serde::de::Error::custom("at most 1000 files per request"));
                }
                out.push(f);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(V)
}

/// Platform administration (admin API, and the portal for platform admins).
pub fn platform_routes() -> Router<Arc<AdminState>> {
    Router::new()
        .route("/tenants", get(tenants_list).post(tenants_create))
        .route("/tenants/{key}", get(tenants_get).patch(tenants_patch).delete(tenants_delete))
        .route("/users", get(users_list))
        .route("/users/{id}", axum::routing::patch(users_patch))
        .route("/outbox", get(outbox_list))
        .route("/maintenance/expire-sessions", post(expire_sessions))
        .layer(DefaultBodyLimit::max(256 * 1024))
}

/// The web console's static files.
pub fn add_static<S: Clone + Send + Sync + 'static>(r: Router<S>) -> Router<S> {
    r.route("/", get(|| async { asset(INDEX_HTML, "text/html; charset=utf-8") }))
        .route("/assets/app.js", get(|| async { asset(APP_JS, "text/javascript; charset=utf-8") }))
        .route("/assets/app.css", get(|| async { asset(APP_CSS, "text/css; charset=utf-8") }))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
}

pub fn asset(body: &'static str, ct: &'static str) -> Response {
    ([(header::CONTENT_TYPE, ct)], body).into_response()
}

/// Whole-request deadline (body upload included) for the admin/web listeners.
pub async fn request_deadline(req: Request, next: Next) -> Response {
    match tokio::time::timeout(std::time::Duration::from_secs(300), next.run(req)).await {
        Ok(r) => r,
        Err(_) => AdminError(StatusCode::REQUEST_TIMEOUT, "request took too long".into()).into_response(),
    }
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The `tenant=` query parameter, if any.
fn tenant_param(uri: &axum::http::Uri) -> Option<String> {
    uri.query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == "tenant" && !v.is_empty()).then(|| v.to_string())
    })
}

async fn auth(State(st): St, mut req: Request, next: Next) -> Response {
    let ok = st.token.len() >= 16
        && req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| rsp_crypto::ct_eq(t.trim().as_bytes(), st.token.as_bytes()))
        .unwrap_or(false);
    if !ok {
        return AdminError(StatusCode::UNAUTHORIZED, "missing or invalid bearer token".into()).into_response();
    }
    // a web console holding the token names its logged-in user
    let actor = req.headers().get(ACTOR_HEADER).and_then(|v| v.to_str().ok()).and_then(sanitize_actor).unwrap_or_else(|| "admin-api".into());
    let sel = req.headers().get(TENANT_HEADER).and_then(|v| v.to_str().ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| tenant_param(req.uri()));
    let scope = match sel {
        None => Scope::All,
        Some(key) => {
            let db = st.db.clone();
            match tokio::task::spawn_blocking(move || db.with(|c| tenancy::find_tenant(c, &key))).await {
                Ok(Ok(t)) => Scope::Tenant(t.id),
                Ok(Err(e)) => return AdminError(StatusCode::NOT_FOUND, e.to_string()).into_response(),
                Err(_) => return AdminError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()).into_response(),
            }
        }
    };
    req.extensions_mut().insert(Ctx::platform(scope, actor));
    next.run(req).await
}

type C = Extension<Ctx>;

// ------------------------------------------------------------------ info

async fn info(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    let cfg = &st.cfg;
    if !ctx.is_platform() {
        return Ok(Json(json!({
            "version": env!("CARGO_PKG_VERSION"),
            "smdp_address": cfg.smdp_address,
            "default_spn": cfg.default_spn,
            "upp_storage": st.db.keys.name(),
            "now": util::now(),
            "smds": smds_info(cfg),
        })));
    }
    let cis: Vec<Value> = st
        .pki
        .cis
        .iter()
        .map(|c| json!({"subject": c.subject, "ski": c.ski_hex(), "not_after": c.not_after}))
        .collect();
    let creds: Vec<Value> = st
        .pki
        .credentials
        .iter()
        .map(|c| json!({
            "name": c.name, "ci_ski": hex::encode_upper(&c.ci_ski),
            "dpauth": {"subject": c.dpauth.subject, "not_after": c.dpauth.not_after},
            "dppb": {"subject": c.dppb.subject, "not_after": c.dppb.not_after},
            "smdp_oid": c.dpauth.san_registered_id.as_deref().and_then(|o| rsp_asn1::tlv::oid_to_string(o).ok()),
        }))
        .collect();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "smdp_address": cfg.smdp_address,
        "es9p_listen": cfg.es9p.listen.to_string(),
        "es9p_tls": cfg.es9p.tls,
        "default_spn": cfg.default_spn,
        "session_timeout": cfg.session_timeout,
        "default_smdp_lookup": cfg.default_smdp_lookup,
        "smds": smds_info(cfg),
        "ds_credentials": st.pki.ds_credentials.iter().map(|c| json!({"name": c.name, "ci_ski": hex::encode_upper(&c.ci_ski), "dsauth": {"subject": c.dsauth.subject, "not_after": c.dsauth.not_after}})).collect::<Vec<_>>(),
        "bpp": {"protection": format!("{:?}", cfg.bpp.protection), "segmentation": format!("{:?}", cfg.bpp.segmentation), "profile_class": cfg.bpp.profile_class},
        "limits": {"auth_failures_per_minute": cfg.limits.auth_failures_per_minute, "confirmation_code_retries": cfg.limits.confirmation_code_retries},
        "upp_storage": st.db.keys.name(),
        "portal": {"enabled": cfg.portal.enabled, "registration": format!("{:?}", cfg.portal.registration).to_lowercase(), "public_url": cfg.portal.public_url},
        "cis": cis,
        "credentials": creds,
        "started_at": st.started_at,
        "now": util::now(),
    })))
}

async fn stats(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    Ok(Json(blocking(move || db.with(|c| queries::stats(c, ctx.scope, &addr))).await?))
}

// -------------------------------------------------------------- profiles

async fn list_profiles(State(st): St, Extension(ctx): C, Query(f): Query<ProfileFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let (rows, total) = blocking(move || db.with(|c| queries::list_profiles(c, ctx.scope, &f))).await?;
    Ok(Json(json!({"total": total, "profiles": rows})))
}

#[derive(Deserialize)]
struct ImportFile {
    filename: Option<String>,
    upp: String,
    /// typed: unknown fields (k, opc, ...) are skipped without being kept
    #[serde(default)]
    meta: Option<ProfileMeta>,
}

#[derive(Deserialize)]
struct ImportReq {
    #[serde(default)]
    spn: Option<String>,
    #[serde(deserialize_with = "bounded_files")]
    files: Vec<ImportFile>,
}

/// Receive a large import body: only once an import slot is held (one import
/// per organisation and per account, a few platform-wide, waited for
/// briefly), and within a deadline.  Returns the body and the held slots.
/// The body stays in a zeroizing buffer (it may hold keys), also while it
/// waits for a slot or when the request is abandoned.
async fn receive_import(st: &AdminState, ctx: &Ctx, http: Request, limit: usize) -> R<(zeroize::Zeroizing<Vec<u8>>, TenantImport, tokio::sync::OwnedSemaphorePermit)> {
    let busy = |m: &str| AdminError(StatusCode::SERVICE_UNAVAILABLE, m.into());
    let slots = st.imports.clone();
    let mine = slots.claim(ctx.scope.target(), &ctx.actor).ok_or_else(|| AdminError(StatusCode::TOO_MANY_REQUESTS, "an import for this organisation or account is already running".into()))?;
    let declared = http.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.map(|n| n > limit as u64).unwrap_or(false) {
        return Err(AdminError(StatusCode::PAYLOAD_TOO_LARGE, "request body too large".into()));
    }
    let reading = tokio::time::timeout(Duration::from_secs(5), slots.reading.clone().acquire_owned())
        .await
        .map_err(|_| busy("the server is busy with other imports, try again shortly"))?
        .map_err(|_| busy("the server is shutting down"))?;
    let body = read_body(http.into_body(), limit).await?;
    // a received body keeps its reader slot until it can be processed
    let slot = tokio::time::timeout(Duration::from_secs(30), slots.global.clone().acquire_owned())
        .await
        .map_err(|_| busy("the server is busy with other imports, try again shortly"))?
        .map_err(|_| busy("the server is shutting down"))?;
    drop(reading);
    Ok((body, mine, slot))
}

async fn import_profiles(State(st): St, Extension(ctx): C, http: Request) -> R<Json<Value>> {
    ctx.require_write()?;
    let (body, mine, slot) = receive_import(&st, &ctx, http, IMPORT_BODY).await?;
    // the slots go with the decoder too (an abandoned request does not free them early)
    let (req, mine, slot) = tokio::task::spawn_blocking(move || (serde_json::from_slice::<ImportReq>(&body), mine, slot))
        .await
        .map_err(|_| AdminError(StatusCode::INTERNAL_SERVER_ERROR, "import failed".into()))?;
    let req = req.map_err(|e| AdminError(StatusCode::UNPROCESSABLE_ENTITY, format!("invalid request: {e}")))?;
    if req.files.len() > 1000 {
        return Err(AdminError(StatusCode::BAD_REQUEST, "at most 1000 files per request".into()));
    }
    let db = st.db.clone();
    let default_spn = st.cfg.default_spn.clone();
    let policy = st.cfg.upp_policy();
    let results = blocking(move || {
        // the slots go with the worker: released when it is done, even if the
        // request was abandoned meanwhile
        let _held = (mine, slot);
        // every import's transaction re-checks the caller's rights
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let cx = ImportCtx { tenant_id: ctx.scope.target(), actor: &ctx.actor, policy: (!ctx.is_platform()).then_some(&policy) };
        let mut results = Vec::new();
        for f in req.files {
            let name = f.filename.clone().unwrap_or_default();
            let r = (|| -> anyhow::Result<db::Profile> {
                let upp = B64.decode(f.upp.as_bytes()).map_err(|_| anyhow::anyhow!("UPP is not valid base64"))?;
                let mut meta: ProfileMeta = f.meta.unwrap_or_default();
                if meta.name.is_none() && !name.is_empty() {
                    meta.name = std::path::Path::new(&name).file_stem().map(|s| s.to_string_lossy().into_owned());
                }
                let spn = req.spn.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| default_spn.clone());
                inventory::import_profile(&db, &cx, &upp, &meta, Some(&spn))
            })();
            results.push(match r {
                Ok(p) => json!({"filename": name, "ok": true, "iccid": p.iccid, "name": p.name, "imsi": p.imsi}),
                Err(e) => json!({"filename": name, "ok": false, "error": format!("{e:#}")}),
            });
        }
        Ok(results)
    })
    .await?;
    Ok(Json(json!({"results": results})))
}

fn find_profile(c: &crate::sql::Connection, scope: Scope, iccid: &str) -> anyhow::Result<db::Profile> {
    db::get_profile_by_iccid(c, scope, iccid)?.ok_or_else(|| anyhow::anyhow!("no profile with ICCID {iccid}"))
}

async fn get_profile(State(st): St, Extension(ctx): C, Path(iccid): Path<String>) -> R<Json<Value>> {
    let db = st.db.clone();
    let scope = ctx.scope;
    let v = blocking(move || {
        db.with(|c| {
            let p = find_profile(c, scope, &iccid)?;
            // the profile's own tenant (a platform view of one profile)
            let ps = Scope::Tenant(p.tenant_id);
            let events = queries::list_events(c, ps, &EventFilter { profile_id: Some(p.id), limit: Some(500), ..Default::default() })?;
            let notifications = queries::list_notifications(c, ps, &NotificationFilter { profile_id: Some(p.id), limit: Some(200), ..Default::default() })?;
            let sessions = queries::list_sessions(c, ps, &SessionFilter { profile_id: Some(p.id), limit: Some(100), ..Default::default() })?;
            let mut stmt = c.prepare("SELECT o.id, o.kind, o.matching_id, op.position FROM order_profiles op JOIN orders o ON o.id=op.order_id WHERE op.profile_id=?1 ORDER BY o.id")?;
            let orders: Vec<Value> = stmt
                .query_map([p.id], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "matching_id": r.get::<_, String>(2)?, "position": r.get::<_, i64>(3)?})))?
                .collect::<crate::sql::Result<_>>()?;
            Ok(json!({"profile": p, "events": events, "notifications": notifications, "sessions": sessions, "orders": orders}))
        })
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct PatchProfile {
    name: Option<String>,
    spn: Option<String>,
    msisdn: Option<String>,
    imsi: Option<String>,
}

async fn patch_profile(State(st): St, Extension(ctx): C, Path(iccid): Path<String>, Json(b): Json<PatchProfile>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    if !ctx.is_platform() {
        if let Some(i) = b.imsi.as_deref() {
            let (scope, iccid2, db2) = (ctx.scope, iccid.clone(), db.clone());
            let cur = blocking(move || db2.with(|c| find_profile(c, scope, &iccid2))).await?.imsi;
            if cur.as_deref().unwrap_or("") != i.trim() {
                return Err(forbidden("the IMSI comes from the UPP and cannot be edited"));
            }
        }
    }
    let p = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        inventory::update_profile_fields(&db, ctx.scope, &iccid, b.name.as_deref(), b.spn.as_deref(), b.msisdn.as_deref(), b.imsi.as_deref(), &ctx.actor)
    })
    .await?;
    Ok(Json(json!({"profile": p})))
}

async fn delete_profile(State(st): St, Extension(ctx): C, Path(iccid): Path<String>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        inventory::delete_profile(&db, ctx.scope, &iccid, &ctx.actor)
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct SetState {
    state: String,
    eid: Option<String>,
    #[serde(default)]
    force: bool,
    note: Option<String>,
}

async fn set_state(State(st): St, Extension(ctx): C, Path(iccid): Path<String>, Json(b): Json<SetState>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    let p = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        if !ctx.is_platform() {
            // a binding decides where notifications go: only the download flow
            // (or the platform operator) creates one
            if b.eid.as_deref().map(|e| !e.trim().is_empty()).unwrap_or(false) {
                anyhow::bail!("only the platform operator can bind a profile to an eUICC by hand; profiles get bound when they are downloaded");
            }
            return inventory::tenant_set_state(&db, ctx.scope, &iccid, &b.state, b.force, b.note.as_deref(), &ctx.actor);
        }
        inventory::admin_set_state(&db, ctx.scope, &iccid, &b.state, b.eid.as_deref(), b.force, b.note.as_deref(), &ctx.actor)
    })
    .await?;
    Ok(Json(json!({"profile": p})))
}

// ---------------------------------------------------------------- templates

async fn templates_list(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    let db = st.db.clone();
    let scope = ctx.scope;
    let v = blocking(move || {
        db.with(|c| {
            let mut out = Vec::new();
            for t in templates::list(c, scope)? {
                out.push(template_json(c, scope, &t)?);
            }
            Ok(json!({"templates": out, "sample_header": templates::SAMPLE_HEADER}))
        })
    })
    .await?;
    Ok(Json(v))
}

/// A template as shown: with the number of profiles built from it in the
/// viewer's scope, and whether the viewer may change it.
fn template_json(c: &crate::sql::Connection, scope: Scope, t: &templates::Template) -> anyhow::Result<Value> {
    let n: i64 = c.query_row("SELECT count(*) FROM profiles WHERE template_id=?1 AND (tenant_id = ?2 OR ?2 IS NULL)", crate::params![t.id, scope.tenant()], |r| r.get(0))?;
    let mut v = serde_json::to_value(t)?;
    v["profiles"] = json!(n);
    v["own"] = json!(scope.allows(t.tenant_id));
    Ok(v)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTemplate {
    name: String,
    /// the base profile (DER), base64
    base: String,
    #[serde(default)]
    settings: templates::Settings,
    /// 32 hex digits, to compute OPc for rows without one
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    shared: bool,
}

async fn templates_create(State(st): St, Extension(ctx): C, Json(b): Json<CreateTemplate>) -> R<(StatusCode, Json<Value>)> {
    ctx.require_write()?;
    if b.shared && !ctx.is_platform() {
        return Err(forbidden("only platform administrators share templates"));
    }
    let db = st.db.clone();
    let max_base = if ctx.is_platform() { templates::MAX_BASE_BYTES } else { st.cfg.portal.max_upp_bytes };
    let policy = st.cfg.upp_policy();
    let v = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let base = zeroize::Zeroizing::new(B64.decode(b.base.trim().as_bytes()).map_err(|_| anyhow::anyhow!("base must be the base profile (DER) in base64"))?);
        let op = match b.op.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(templates::parse_key(s).ok_or_else(|| anyhow::anyhow!("OP must be 32 hex digits"))?),
            None => None,
        };
        let nt = templates::NewTemplate { name: b.name, settings: b.settings, shared: b.shared };
        let policy = (!ctx.is_platform()).then_some(&policy);
        let t = templates::create(&db, ctx.scope.target(), &nt, &base, op.as_deref(), max_base, policy, &ctx.actor)?;
        db.with(|c| template_json(c, ctx.scope, &t))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({"template": v}))))
}

async fn templates_get(State(st): St, Extension(ctx): C, Path(id): Path<i64>) -> R<Json<Value>> {
    let db = st.db.clone();
    let scope = ctx.scope;
    let v = blocking(move || db.with(|c| template_json(c, scope, &templates::get(c, scope, id)?))).await?;
    Ok(Json(json!({"template": v})))
}

async fn templates_patch(State(st): St, Extension(ctx): C, Path(id): Path<i64>, Json(p): Json<templates::Patch>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    let policy = st.cfg.upp_policy();
    let v = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let policy = (!ctx.is_platform()).then_some(&policy);
        let t = templates::update(&db, ctx.scope, id, &p, policy, &ctx.actor)?;
        db.with(|c| template_json(c, ctx.scope, &t))
    })
    .await?;
    Ok(Json(json!({"template": v})))
}

async fn templates_delete(State(st): St, Extension(ctx): C, Path(id): Path<i64>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        templates::delete(&db, ctx.scope, id, &ctx.actor)
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BuildQuery {
    /// an activation code for each profile
    #[serde(default)]
    codes: bool,
    /// check only
    #[serde(default)]
    dry_run: bool,
    /// time zone of EXPIRE_TIME values: minutes east of UTC
    #[serde(default)]
    tz: i32,
    /// GROUP of rows without one
    #[serde(default)]
    group: Option<String>,
}

/// Build profiles from a template for the rows of a sheet (CSV or TSV text,
/// the request body) and import them.
async fn templates_build(State(st): St, Extension(ctx): C, Path(id): Path<i64>, Query(q): Query<BuildQuery>, http: Request) -> R<(StatusCode, Json<Value>)> {
    ctx.require_write()?;
    if !(-14 * 60..=14 * 60).contains(&q.tz) {
        return Err(AdminError(StatusCode::BAD_REQUEST, "tz must be minutes east of UTC (-840..840)".into()));
    }
    let (body, mine, slot) = receive_import(&st, &ctx, http, templates::MAX_SHEET_BYTES).await?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let report = blocking(move || {
        let _held = (mine, slot);
        // the sheet holds keys: it stays in the zeroizing body buffer
        let text = std::str::from_utf8(&body).map_err(|_| anyhow::anyhow!("the sheet must be UTF-8 text (save it as CSV UTF-8 or tab-separated text)"))?;
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        // across all tenants: into the template's own tenant (decided where the template is read)
        let tenant_id = ctx.scope.target();
        let policy = cfg.upp_policy();
        let platform = ctx.is_platform();
        let env = templates::BuildEnv {
            db: &db,
            templates: None,
            scope: ctx.scope,
            cx: ImportCtx { tenant_id, actor: &ctx.actor, policy: (!platform).then_some(&policy) },
            follow_template: matches!(ctx.scope, Scope::All),
            default_spn: &cfg.default_spn,
            smdp_address: &cfg.smdp_address,
            order_cap: (!platform).then_some(cfg.portal.max_orders_per_tenant),
        };
        let opts = templates::BuildOptions { codes: q.codes, dry_run: q.dry_run, tz_offset_min: q.tz, group: q.group, matching_id: None };
        templates::build_from_sheet(&env, id, text, &opts)
    })
    .await?;
    let status = if report.get("errors").is_some() { StatusCode::UNPROCESSABLE_ENTITY } else { StatusCode::OK };
    Ok((status, Json(report)))
}

type Secret = Option<zeroize::Zeroizing<String>>;

/// A "Generate AC" request.  The text fields are deserialized straight into
/// zeroizing strings (they hold keys), and named like the sheet's columns.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    /// make an activation code (default true)
    code: Option<bool>,
    /// time zone of expire_time, minutes east of UTC
    tz: Option<i64>,
    iccid: Secret,
    imsi: Secret,
    ki: Secret,
    opc: Secret,
    msisdn: Secret,
    impi: Secret,
    impu: Secret,
    cc: Secret,
    group: Secret,
    expire_time: Secret,
    pin1: Secret,
    pin2: Secret,
    puk1: Secret,
    puk2: Secret,
    adm1: Secret,
    name: Secret,
}

/// "Generate AC": one card (ICCID, IMSI, KI, OPC, ...) built from a template,
/// with its activation code.  The fields are named like the sheet columns
/// (`iccid`, `imsi`, `ki`, `opc`, `msisdn`, ..., `cc`, `expire_time`), plus
/// `code` (default true) and `tz` (minutes east of UTC for `expire_time`).
async fn templates_issue(State(st): St, Extension(ctx): C, Path(id): Path<i64>, http: Request) -> R<(StatusCode, Json<Value>)> {
    ctx.require_write()?;
    let (body, mine, slot) = receive_import(&st, &ctx, http, 16 * 1024).await?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let report = blocking(move || {
        let _held = (mine, slot);
        // the parser's messages may quote values (keys): only field names are passed on
        let b: IssueBody = serde_json::from_slice(&body).map_err(|e| {
            let m = e.to_string();
            match m.starts_with("unknown field") {
                true => anyhow::anyhow!("{}", m.split(" at line").next().unwrap_or("unknown field")),
                false => anyhow::anyhow!("the body must be a JSON object of text fields (iccid, imsi, ki, opc, msisdn, ...), with code true/false and tz in minutes"),
            }
        })?;
        let (codes, tz) = (b.code.unwrap_or(true), b.tz.unwrap_or(0));
        let fields: Vec<(String, zeroize::Zeroizing<String>)> = [
            ("iccid", b.iccid),
            ("imsi", b.imsi),
            ("ki", b.ki),
            ("opc", b.opc),
            ("msisdn", b.msisdn),
            ("impi", b.impi),
            ("impu", b.impu),
            ("cc", b.cc),
            ("group", b.group),
            ("expire_time", b.expire_time),
            ("pin1", b.pin1),
            ("pin2", b.pin2),
            ("puk1", b.puk1),
            ("puk2", b.puk2),
            ("adm1", b.adm1),
            ("name", b.name),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k.to_string(), v)))
        .collect();
        if !(-14 * 60..=14 * 60).contains(&tz) {
            anyhow::bail!("tz must be minutes east of UTC (-840..840)");
        }
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let tenant_id = ctx.scope.target();
        let policy = cfg.upp_policy();
        let platform = ctx.is_platform();
        let env = templates::BuildEnv {
            db: &db,
            templates: None,
            scope: ctx.scope,
            cx: ImportCtx { tenant_id, actor: &ctx.actor, policy: (!platform).then_some(&policy) },
            follow_template: matches!(ctx.scope, Scope::All),
            default_spn: &cfg.default_spn,
            smdp_address: &cfg.smdp_address,
            order_cap: (!platform).then_some(cfg.portal.max_orders_per_tenant),
        };
        let opts = templates::BuildOptions { codes, dry_run: false, tz_offset_min: tz as i32, group: None, matching_id: None };
        templates::build_single(&env, id, &fields, &opts)
    })
    .await?;
    // anything but a complete success (also a failure of the import itself,
    // after the checks) is not a 200
    let status = if report["ok"] == json!(true) { StatusCode::OK } else { StatusCode::UNPROCESSABLE_ENTITY };
    Ok((status, Json(report)))
}

// ---------------------------------------------------------------- orders

async fn list_orders(State(st): St, Extension(ctx): C, Query(f): Query<OrderFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    let rows = blocking(move || db.with(|c| queries::list_orders(c, ctx.scope, &f, &addr))).await?;
    Ok(Json(json!({"orders": rows})))
}

#[derive(Deserialize)]
struct CreateOrder {
    kind: String,
    #[serde(default)]
    profiles: Vec<String>,
    #[serde(default)]
    profile_spec: Option<String>,
    #[serde(default)]
    count: Option<usize>,
    matching_id: Option<String>,
    max_downloads: Option<i64>,
    bound_eid: Option<String>,
    expires: Option<String>,
    confirmation_code: Option<String>,
    note: Option<String>,
    /// announce it to the bound EID through the SM-DS
    #[serde(default)]
    push: bool,
}

async fn create_order(State(st): St, Extension(ctx): C, Json(b): Json<CreateOrder>) -> R<(StatusCode, Json<Value>)> {
    ctx.require_write()?;
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    let max_orders = st.cfg.portal.max_orders_per_tenant;
    let smds_cfg = st.cfg.smds.clone();
    let v = blocking(move || {
        let scope = ctx.scope;
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let kind = OrderKind::parse(&b.kind)?;
        // bound the work done under the database lock
        let terms: usize = b.profiles.len() + b.profiles.iter().map(|s| s.as_str()).chain(b.profile_spec.as_deref()).map(|s| s.matches(',').count()).sum::<usize>();
        if terms > 1000 {
            anyhow::bail!("at most 1000 profile selectors per order");
        }
        let mut ids = db.with(|c| {
            let mut ids = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for p in b.profiles.iter().map(|s| s.as_str()).chain(b.profile_spec.as_deref().filter(|s| !s.trim().is_empty())) {
                for id in inventory::resolve_profile_spec(c, scope, p)? {
                    if seen.insert(id) {
                        ids.push(id);
                    }
                    if ids.len() > 100_000 {
                        anyhow::bail!("too many profiles selected");
                    }
                }
            }
            Ok(ids)
        })?;
        if b.count == Some(0) {
            anyhow::bail!("count must be at least 1");
        }
        if let Some(n) = b.count {
            if ids.is_empty() {
                ids = db.with(|c| inventory::pick_available(c, scope, n))?;
            } else {
                ids.truncate(n);
            }
        }
        let expires_at = match b.expires.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(e) => Some(util::parse_expiry(e)?),
            None => None,
        };
        let matching_id = b.matching_id.filter(|m| !m.trim().is_empty());
        if matching_id.is_some() && !ctx.is_platform() {
            // matching IDs are global and the only secret of an activation code:
            // tenants get random ones (and no oracle for other tenants' codes)
            anyhow::bail!("matching IDs are generated by the platform (leave it empty)");
        }
        let spec = OrderSpec {
            tenant_order_cap: (!ctx.is_platform()).then_some(max_orders),
            kind,
            profile_ids: ids,
            matching_id,
            max_downloads: b.max_downloads,
            bound_eid: b.bound_eid.filter(|m| !m.trim().is_empty()),
            expires_at,
            confirmation_code: b.confirmation_code,
            note: b.note.filter(|m| !m.trim().is_empty()),
        };
        let o = inventory::create_order(&db, scope, &spec, &ctx.actor)?;
        if b.push {
            // (the order stays if the push is refused: the error says why)
            let p = crate::smds::Pusher { actor: &ctx.actor, platform: ctx.is_platform(), cfg: &smds_cfg, smdp_address: &addr };
            let (_, summary) = crate::smds::push(&db, scope, o.id, None, &p).map_err(|e| anyhow::anyhow!("activation code #{} created, but not pushed: {e:#}", o.id))?;
            return Ok(serde_json::to_value(summary)?);
        }
        db.with(|c| Ok(serde_json::to_value(queries::order_summary(c, o, &addr)?)?))
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({"order": v}))))
}

fn find_order(db: &Db, scope: Scope, key: &str) -> anyhow::Result<db::Order> {
    db.with(|c| inventory::find_order(c, scope, key))?.ok_or_else(|| anyhow::anyhow!("no order {key}"))
}

async fn get_order(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Json<Value>> {
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    let v = blocking(move || {
        let o = find_order(&db, ctx.scope, &id)?;
        db.with(|c| {
            let (oid, os) = (o.id, Scope::Tenant(o.tenant_id));
            let summary = queries::order_summary(c, o, &addr)?;
            let profiles = queries::order_profiles(c, oid)?;
            let events = queries::list_events(c, os, &EventFilter { order_id: Some(oid), limit: Some(500), ..Default::default() })?;
            let pushes = crate::smds::of_order(c, oid)?;
            Ok(json!({"order": summary, "profiles": profiles, "events": events, "pushes": pushes}))
        })
    })
    .await?;
    Ok(Json(v))
}

/// What the console needs to know about the SM-DS.
fn smds_info(cfg: &Config) -> Value {
    json!({"enabled": cfg.smds.enabled, "address": cfg.smds.enabled.then(|| cfg.smds.address.clone()), "tenant_push": cfg.smds.tenant_push})
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PushReq {
    #[serde(default)]
    eid: Option<String>,
}

/// Push an activation code's profile to an EID through the SM-DS.
async fn push_order(State(st): St, Extension(ctx): C, Path(id): Path<String>, body: Option<Json<PushReq>>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let v = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let o = find_order(&db, ctx.scope, &id)?;
        let p = crate::smds::Pusher { actor: &ctx.actor, platform: ctx.is_platform(), cfg: &cfg.smds, smdp_address: &cfg.smdp_address };
        let (e, summary) = crate::smds::push(&db, ctx.scope, o.id, b.eid.as_deref(), &p)?;
        Ok(json!({"push": e, "order": summary}))
    })
    .await?;
    Ok(Json(v))
}

async fn withdraw_push(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    let n = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let o = find_order(&db, ctx.scope, &id)?;
        crate::smds::withdraw(&db, ctx.scope, o.id, &ctx.actor)
    })
    .await?;
    Ok(Json(json!({"withdrawn": n})))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PushFilter {
    eid: Option<String>,
    #[serde(default)]
    open: bool,
    limit: Option<i64>,
}

async fn list_pushes(State(st): St, Extension(ctx): C, Query(f): Query<PushFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let scope = ctx.scope;
    let v = blocking(move || db.with(|c| crate::smds::list(c, scope, f.eid.as_deref(), f.open, f.limit.unwrap_or(200)))).await?;
    Ok(Json(json!({"pushes": v})))
}

async fn revoke_order(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Json<Value>> {
    ctx.require_write()?;
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    let v = blocking(move || {
        let guard_ctx = ctx.clone();
        let _guard = db::TxGuard::set(move |c| guard_ctx.recheck(c, Need::Write));
        let o = find_order(&db, ctx.scope, &id)?;
        let o = inventory::revoke_order(&db, ctx.scope, o.id, &ctx.actor)?;
        db.with(|c| Ok(serde_json::to_value(queries::order_summary(c, o, &addr)?)?))
    })
    .await?;
    Ok(Json(json!({"order": v})))
}

async fn order_ac(st: &AdminState, scope: Scope, id: String) -> R<(String, String)> {
    let db = st.db.clone();
    let addr = st.cfg.smdp_address.clone();
    blocking(move || {
        let o = find_order(&db, scope, &id)?;
        Ok((util::activation_code(&addr, &o.matching_id, o.cc_required), o.matching_id))
    })
    .await
}

async fn order_qr_svg(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Response> {
    let (ac, mid) = order_ac(&st, ctx.scope, id).await?;
    let svg = qr::svg(&ac)?;
    Ok((
        [(header::CONTENT_TYPE, "image/svg+xml".to_string()), (header::CONTENT_DISPOSITION, format!("inline; filename=\"order-{mid}.svg\""))],
        svg,
    )
        .into_response())
}

async fn order_qr_png(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Response> {
    let (ac, mid) = order_ac(&st, ctx.scope, id).await?;
    let png = qr::png(&ac, 8)?;
    Ok((
        [(header::CONTENT_TYPE, "image/png".to_string()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"order-{mid}.png\""))],
        png,
    )
        .into_response())
}

// ------------------------------------------------------- logs & sessions

async fn list_notifications(State(st): St, Extension(ctx): C, Query(f): Query<NotificationFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let rows = blocking(move || db.with(|c| queries::list_notifications(c, ctx.scope, &f))).await?;
    Ok(Json(json!({"notifications": rows})))
}

async fn notification_raw(State(st): St, Extension(ctx): C, Path(id): Path<i64>) -> R<Json<Value>> {
    let db = st.db.clone();
    let raw = blocking(move || db.with(|c| queries::notification_raw(c, ctx.scope, id))).await?.ok_or_else(|| AdminError(StatusCode::NOT_FOUND, "no such notification".into()))?;
    Ok(Json(json!({"id": id, "hex": hex::encode_upper(&raw), "base64": B64.encode(&raw)})))
}

async fn list_sessions(State(st): St, Extension(ctx): C, Query(f): Query<SessionFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let rows = blocking(move || db.with(|c| queries::list_sessions(c, ctx.scope, &f))).await?;
    Ok(Json(json!({"sessions": rows})))
}

async fn list_events(State(st): St, Extension(ctx): C, Query(f): Query<EventFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let rows = blocking(move || db.with(|c| queries::list_events(c, ctx.scope, &f))).await?;
    Ok(Json(json!({"events": rows})))
}

async fn list_requests(State(st): St, Extension(ctx): C, Query(f): Query<RequestFilter>) -> R<Json<Value>> {
    let db = st.db.clone();
    let rows = blocking(move || db.with(|c| queries::list_requests(c, ctx.scope, &f))).await?;
    Ok(Json(json!({"requests": rows})))
}

async fn expire_sessions(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let timeout = st.cfg.session_timeout;
    let n = blocking(move || inventory::expire_sessions(&db, timeout)).await?;
    Ok(Json(json!({"expired": n})))
}

// ---------------------------------------------------------- organisation

async fn org_info(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let role = ctx.role_name();
    let v = blocking(move || {
        db.with(|c| {
            let t = tenancy::get_tenant(c, tid)?.ok_or_else(|| anyhow::anyhow!("no tenant"))?;
            let mut prefixes = cfg.portal.allowed_imsi_prefixes.clone();
            prefixes.extend(t.extra_imsi_prefixes.iter().cloned());
            Ok(json!({
                "tenant": t,
                "usage": tenancy::usage(c, tid)?,
                "role": role,
                "smdp_address": cfg.smdp_address,
                "policy": {"imsi_prefixes": prefixes, "max_upp_bytes": cfg.portal.max_upp_bytes, "applets": t.allow_applets},
            }))
        })
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct OrgUpdate {
    name: Option<String>,
}

async fn org_update(State(st): St, Extension(ctx): C, Json(b): Json<OrgUpdate>) -> R<Json<Value>> {
    ctx.require_owner_write()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let t = blocking(move || {
        let name = b.name.as_deref().map(|n| accounts::clean_name(n, "organisation name")).transpose()?;
        db.tx(|tx| {
            ctx.recheck_owner(tx)?;
            tenancy::update_tenant(tx, tid, &tenancy::TenantPatch { name, ..Default::default() }, &ctx.actor)
        })
    })
    .await?;
    Ok(Json(json!({"tenant": t})))
}

async fn org_members(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_owner()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let v = blocking(move || db.with(|c| accounts::list_members(c, tid))).await?;
    Ok(Json(json!({"members": v})))
}

#[derive(Deserialize)]
struct RoleReq {
    role: String,
}

async fn org_member_role(State(st): St, Extension(ctx): C, Path(user_id): Path<i64>, Json(b): Json<RoleReq>) -> R<Json<Value>> {
    ctx.require_owner_write()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    blocking(move || {
        let role = Role::parse(&b.role)?;
        db.tx(|tx| {
            ctx.recheck_owner(tx)?;
            accounts::set_member_role(tx, tid, user_id, role, &ctx.actor)
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn org_member_remove(State(st): St, Extension(ctx): C, Path(user_id): Path<i64>) -> R<Json<Value>> {
    // owners remove anyone; every member may leave
    if ctx.user_id != Some(user_id) {
        ctx.require_owner()?;
    }
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    blocking(move || {
        db.tx(|tx| {
            if ctx.user_id != Some(user_id) {
                ctx.recheck(tx, Need::OwnerReduce)?;
            }
            accounts::remove_member(tx, tid, user_id, &ctx.actor)?;
            // a removed member's open sessions keep no access (checked per request), nothing else to do
            Ok(())
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn org_invitations(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_owner()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let v = blocking(move || db.with(|c| accounts::list_invitations(c, tid))).await?;
    Ok(Json(json!({"invitations": v})))
}

#[derive(Deserialize)]
struct InviteReq {
    email: String,
    role: String,
}

async fn org_invite(State(st): St, Extension(ctx): C, Json(b): Json<InviteReq>) -> R<(StatusCode, Json<Value>)> {
    ctx.require_owner_write()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let inv = blocking(move || {
        let role = Role::parse(&b.role)?;
        let email = accounts::normalize_email(&b.email)?;
        db.tx(|tx| {
            ctx.recheck_owner(tx)?;
            crate::portal::invite(tx, &cfg, tid, &email, role, ctx.user_id, &ctx.actor)
        })
    })
    .await?;
    // with e-mail off, the link is for the inviter to pass on
    Ok((StatusCode::CREATED, Json(json!({"ok": true, "invitation": inv.id, "link": inv.link}))))
}

async fn org_invite_revoke(State(st): St, Extension(ctx): C, Path(id): Path<String>) -> R<Json<Value>> {
    ctx.require_owner()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    blocking(move || {
        db.tx(|tx| {
            ctx.recheck(tx, Need::OwnerReduce)?;
            accounts::revoke_invitation(tx, tid, &id, &ctx.actor)
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn org_keys(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_owner()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let v = blocking(move || db.with(|c| accounts::list_api_keys(c, tid))).await?;
    Ok(Json(json!({"api_keys": v})))
}

#[derive(Deserialize)]
struct KeyReq {
    name: String,
    role: String,
}

async fn org_key_create(State(st): St, Extension(ctx): C, Json(b): Json<KeyReq>) -> R<(StatusCode, Json<Value>)> {
    ctx.require_owner_write()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    let (k, token) = blocking(move || {
        let role = Role::parse(&b.role)?;
        db.tx(|tx| {
            ctx.recheck_owner(tx)?;
            accounts::create_api_key(tx, tid, &b.name, role, ctx.user_id, &ctx.actor)
        })
    })
    .await?;
    Ok((StatusCode::CREATED, Json(json!({"api_key": k, "token": token}))))
}

async fn org_key_revoke(State(st): St, Extension(ctx): C, Path(id): Path<i64>) -> R<Json<Value>> {
    ctx.require_owner()?;
    let tid = ctx.tenant()?;
    let db = st.db.clone();
    blocking(move || {
        db.tx(|tx| {
            ctx.recheck(tx, Need::OwnerReduce)?;
            accounts::revoke_api_key(tx, tid, id, &ctx.actor)
        })
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

// --------------------------------------------------------------- platform

fn tenant_view(c: &crate::sql::Connection, t: tenancy::Tenant) -> anyhow::Result<Value> {
    let usage = tenancy::usage(c, t.id)?;
    let owners: Vec<String> = accounts::list_members(c, t.id)?.into_iter().filter(|m| m.role == "owner").map(|m| m.email).collect();
    let mut v = serde_json::to_value(&t)?;
    v["usage"] = serde_json::to_value(usage)?;
    v["owners"] = json!(owners);
    Ok(v)
}

async fn tenants_list(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let v = blocking(move || {
        db.with(|c| {
            let mut out = Vec::new();
            for t in tenancy::list_tenants(c)? {
                out.push(tenant_view(c, t)?);
            }
            Ok(out)
        })
    })
    .await?;
    Ok(Json(json!({"tenants": v})))
}

#[derive(Deserialize)]
struct TenantCreate {
    slug: Option<String>,
    name: String,
    #[serde(default)]
    status: Option<String>,
    max_profiles: Option<i64>,
    max_downloads_per_month: Option<i64>,
    note: Option<String>,
    /// Invite this address as the owner.
    owner_email: Option<String>,
}

async fn tenants_create(State(st): St, Extension(ctx): C, Json(b): Json<TenantCreate>) -> R<(StatusCode, Json<Value>)> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let v = blocking(move || {
        db.tx(|tx| {
            ctx.recheck(tx, Need::Owner)?;
            let name = accounts::clean_name(&b.name, "organisation name")?;
            let slug = match b.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(s) => s.to_ascii_lowercase(),
                None => tenancy::slug_from_name(tx, &name)?,
            };
            let t = tenancy::create_tenant(
                tx,
                &tenancy::NewTenant {
                    slug,
                    name,
                    status: b.status.unwrap_or_else(|| tenancy::status::ACTIVE.into()),
                    max_profiles: b.max_profiles,
                    max_downloads_per_month: b.max_downloads_per_month,
                    note: b.note,
                },
                &ctx.actor,
            )?;
            let mut link = None;
            if let Some(e) = b.owner_email.as_deref().filter(|e| !e.trim().is_empty()) {
                let e = accounts::normalize_email(e)?;
                link = crate::portal::invite(tx, &cfg, t.id, &e, Role::Owner, None, &ctx.actor)?.link;
            }
            Ok((tenant_view(tx, t)?, link))
        })
    })
    .await?;
    let (v, link) = v;
    Ok((StatusCode::CREATED, Json(json!({"tenant": v, "invitation_link": link}))))
}

async fn tenants_get(State(st): St, Extension(ctx): C, Path(key): Path<String>) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let v = blocking(move || {
        db.with(|c| {
            let t = tenancy::find_tenant(c, &key)?;
            let tid = t.id;
            let mut v = tenant_view(c, t)?;
            v["members"] = serde_json::to_value(accounts::list_members(c, tid)?)?;
            v["invitations"] = serde_json::to_value(accounts::list_invitations(c, tid)?)?;
            Ok(v)
        })
    })
    .await?;
    Ok(Json(json!({"tenant": v})))
}

async fn tenants_patch(State(st): St, Extension(ctx): C, Path(key): Path<String>, Json(p): Json<tenancy::TenantPatch>) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let cfg = st.cfg.clone();
    let v = blocking(move || {
        db.tx(|tx| {
            ctx.recheck(tx, Need::Owner)?;
            let before = tenancy::find_tenant(tx, &key)?;
            let t = tenancy::update_tenant(tx, before.id, &p, &ctx.actor)?;
            if before.status != t.status {
                crate::portal::notify_status_change(tx, &cfg, &t)?;
            }
            tenant_view(tx, t)
        })
    })
    .await?;
    Ok(Json(json!({"tenant": v})))
}

async fn tenants_delete(State(st): St, Extension(ctx): C, Path(key): Path<String>) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    blocking(move || {
        let id = db.tx(|tx| -> anyhow::Result<i64> {
            ctx.recheck(tx, Need::Owner)?;
            let t = tenancy::find_tenant(tx, &key)?;
            tenancy::delete_tenant(tx, t.id, &ctx.actor)?;
            Ok(t.id)
        })?;
        db.keys.forget(id);
        Ok(())
    })
    .await?;
    Ok(Json(json!({"ok": true})))
}

async fn users_list(State(st): St, Extension(ctx): C) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let v = blocking(move || {
        db.with(|c| {
            let mut out = Vec::new();
            for u in accounts::list_users(c)? {
                let uid = u.id;
                let mut v = serde_json::to_value(u)?;
                v["memberships"] = json!(accounts::memberships(c, uid)?.into_iter().map(|m| json!({"tenant": m.tenant.slug, "role": m.role})).collect::<Vec<_>>());
                out.push(v);
            }
            Ok(out)
        })
    })
    .await?;
    Ok(Json(json!({"users": v})))
}

#[derive(Deserialize)]
struct UserPatch {
    status: Option<String>,
    is_platform_admin: Option<bool>,
    /// a new password (the user's sessions end): how users without e-mail
    /// get back in
    password: Option<zeroize::Zeroizing<String>>,
}

async fn users_patch(State(st): St, Extension(ctx): C, Path(id): Path<i64>, Json(b): Json<UserPatch>) -> R<Json<Value>> {
    ctx.require_platform()?;
    if ctx.user_id == Some(id) && (b.status.is_some() || b.is_platform_admin == Some(false)) {
        return Err(AdminError(StatusCode::BAD_REQUEST, "you cannot disable or demote yourself".into()));
    }
    let db = st.db.clone();
    let iterations = st.cfg.portal.password_iterations;
    let u = blocking(move || {
        // hashed before the transaction (it takes a while)
        let hash = match &b.password {
            Some(pw) => {
                accounts::validate_password(pw)?;
                Some(crate::web::hash_password(pw, iterations))
            }
            None => None,
        };
        db.tx(|tx| {
            ctx.recheck(tx, Need::Owner)?;
            let u = accounts::get_user(tx, id)?.ok_or_else(|| anyhow::anyhow!("no user #{id}"))?;
            if let Some(h) = &hash {
                accounts::set_password(tx, id, h)?;
                // the administrator vouches for the account: an unconfirmed one
                // (it may never be confirmed with e-mail off) can sign in now
                tx.execute("UPDATE users SET status='active' WHERE id=?1 AND status='unverified'", [id])?;
                db::log_tenant_event(tx, None, &ctx.actor, "password-set", &format!("{}: password set by a platform administrator; sessions revoked", u.email))?;
            }
            if let Some(s) = b.status.as_deref() {
                if ![accounts::user_status::ACTIVE, accounts::user_status::DISABLED].contains(&s) {
                    anyhow::bail!("status must be active or disabled");
                }
                tx.execute("UPDATE users SET status=?1 WHERE id=?2", crate::params![s, id])?;
                if s == accounts::user_status::DISABLED {
                    accounts::revoke_user_sessions(tx, id)?;
                }
                db::log_tenant_event(tx, None, &ctx.actor, "user-status", &format!("{}: {} -> {s}", u.email, u.status))?;
            }
            if let Some(a) = b.is_platform_admin {
                tx.execute("UPDATE users SET is_platform_admin=?1 WHERE id=?2", crate::params![a as i64, id])?;
                db::log_tenant_event(tx, None, &ctx.actor, "user-platform-admin", &format!("{}: platform admin = {a}", u.email))?;
            }
            accounts::get_user(tx, id)
        })
    })
    .await?;
    Ok(Json(json!({"user": u})))
}

#[derive(Deserialize)]
struct OutboxQ {
    limit: Option<i64>,
}

async fn outbox_list(State(st): St, Extension(ctx): C, Query(q): Query<OutboxQ>) -> R<Json<Value>> {
    ctx.require_platform()?;
    let db = st.db.clone();
    let v = blocking(move || {
        db.with(|c| {
            ctx.recheck(c, Need::Owner)?;
            accounts::list_outbox(c, q.limit.unwrap_or(100))
        })
    })
    .await?;
    Ok(Json(json!({"outbox": v, "mail_command": !st.cfg.portal.mail_command.is_empty()})))
}

#[cfg(test)]
mod tests {
    #[test]
    fn actor_header() {
        assert_eq!(super::sanitize_actor("web:alice").as_deref(), Some("web:alice"));
        assert_eq!(super::sanitize_actor("a b"), None);
        assert_eq!(super::sanitize_actor(&"x".repeat(65)), None);
        assert_eq!(super::sanitize_actor("<script>"), None);
    }

    #[test]
    fn tenant_query_param() {
        let u: axum::http::Uri = "/api/profiles?state=available&tenant=acme".parse().unwrap();
        assert_eq!(super::tenant_param(&u).as_deref(), Some("acme"));
        let u: axum::http::Uri = "/api/profiles?tenant=".parse().unwrap();
        assert_eq!(super::tenant_param(&u), None);
    }
}
