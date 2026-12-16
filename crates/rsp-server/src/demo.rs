//! The test eSIM page (`[demo]`), a page of the portal at `/demo` (an option
//! in its top bar): anyone, without an account, makes a test eSIM from one
//! of the platform's templates, with their own ICCID, IMSI, Ki and OPc or
//! random ones, and downloads it with the activation code.
//!
//! The page has a database of its own, `demo.db` in `demo.dir`: every demo
//! profile, activation code, session, notification and log is there, not
//! in the main database (which lends its templates, and starts the
//! downloads on its address).  A second ES9+
//! instance on that database serves its activation codes.  They name the
//! SM-DP+'s own address by default: the main ES9+ starts each download and
//! hands it over once the matching ID names a demo code (see
//! [`crate::es9p::AppState::demo`]).  Or they name an address of their own
//! (`demo.smdp_address`), on its own listener or on the main one by host
//! name.  Profiles are deleted, with their codes and
//! records, when the code expires (`demo.lifetime_hours` after it was made).
//!
//! The API, on the portal's address:
//!
//! ```text
//! /demo           the page (the portal's script; the same signed in or not)
//! /demo/config    templates, lifetime, prefixes
//! /demo/profiles  POST {template, iccid, imsi, ki, opc}, or {upp} (a profile
//!                 package of the visitor's own): a profile and its activation code
//! /demo/status    POST {code}: the profile's state and its download attempts
//! /demo/delete    POST {code}: delete it now
//! ```
//!
//! The IMSI, and a Ki or OPc the server generates, are in the answer to the
//! request that made the profile, once (the keys are stored only inside the
//! UPP and never logged).  Activation codes have SHA-256 matching IDs.
//! Requests must carry the `X-RSP-Demo` header, which a cross-site page
//! cannot add without a CORS preflight (never granted): other sites cannot
//! make profiles from their visitors' addresses.
//!
//! Only what the demo issued is reachable with a code: a single activation
//! code with exactly one profile.  Profile and order ids are never reused
//! (AUTOINCREMENT), so records that outlive a deletion (a late ES9+
//! request) never name a later visitor's profile.

use crate::admin::{self, AdminError};
use crate::config::Config;
use crate::db::{self, Db};
use crate::inventory::ImportCtx;
use crate::ratelimit::FailureLimiter;
use crate::tenancy::{self, Scope, DEFAULT_TENANT};
use crate::templates;
use crate::util::{self, now};
use anyhow::{anyhow, bail, Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use crate::sql::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const HEADER: &str = "x-rsp-demo";
/// The audit actor of everything the demo does.
const ACTOR: &str = "demo";
/// The demo database's only tenant.
const TENANT: i64 = DEFAULT_TENANT;
const MAX_BODY: usize = 4096;
/// The largest profile package `demo.max_upp_bytes` may allow (anyone may upload).
pub const MAX_UPLOAD_BYTES: usize = 128 * 1024;
/// Upload-sized requests received (and handled) at once, from all addresses
/// (one per address): at most this many bodies of `upload_body_limit` are
/// held in memory.
pub const UPLOADS_AT_ONCE: usize = 8;
/// A request that makes a profile from an upload: the package in base64, and a little JSON.
fn upload_body_limit(max_upp_bytes: usize) -> usize {
    max_upp_bytes.div_ceil(3) * 4 + 1024
}
/// A request body (at most 4 KiB, or an upload) must arrive within this time.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// A whole request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Profiles deleted per transaction by the clean-up.
const PURGE_BATCH: usize = 100;

pub struct DemoState {
    cfg: Arc<Config>,
    /// the main database: the templates
    db: Arc<Db>,
    /// the page's own database: everything it makes
    demo_db: Arc<Db>,
    /// profiles made per address and hour (failed attempts are given back)
    makes: FailureLimiter,
    /// attempts to make one per address and minute (never given back: a
    /// failed attempt costs work too)
    attempts: FailureLimiter,
    /// status and delete requests with an unknown code, per address and minute
    lookups: FailureLimiter,
    builds: Arc<tokio::sync::Semaphore>,
    /// upload-sized requests at once (`UPLOADS_AT_ONCE`)
    uploads: Arc<tokio::sync::Semaphore>,
    /// the addresses (IPv6: /64) with an upload-sized request under way
    uploading: Arc<std::sync::Mutex<std::collections::HashSet<IpAddr>>>,
}

/// An upload-sized request under way: one of the server's few, and its
/// address's only one.  Held until its work is done, also when the client
/// is gone.
struct UploadSlot {
    _permit: tokio::sync::OwnedSemaphorePermit,
    uploading: Arc<std::sync::Mutex<std::collections::HashSet<IpAddr>>>,
    key: IpAddr,
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        self.uploading.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
    }
}

impl DemoState {
    /// The page, with its database (made at the first start in `demo.dir`).
    pub fn new(cfg: Arc<Config>, db: Arc<Db>) -> Result<Arc<DemoState>> {
        let demo_db = Arc::new(open_db(&cfg)?);
        // (uploads are checked again when sent, against these: no grants)
        demo_db.with(|c| Ok(c.execute("UPDATE tenants SET max_profiles=?1, allow_applets=0, extra_imsi_prefixes=NULL WHERE id=?2", params![cfg.demo.max_profiles, TENANT])?))?;
        for name in &cfg.demo.templates {
            if db.with(|c| find_template(c, name))?.is_none() {
                tracing::warn!("demo.templates: the platform has no template {name:?} (`freersp template list`); the test eSIM page leaves it out");
            }
        }
        Ok(Arc::new(DemoState {
            makes: FailureLimiter::with_window(cfg.demo.per_address_per_hour, Duration::from_secs(3600)),
            attempts: FailureLimiter::new(30),
            lookups: FailureLimiter::new(20),
            // one build at a time: the checks and the import are not one
            // transaction (a build takes milliseconds)
            builds: Arc::new(tokio::sync::Semaphore::new(1)),
            uploads: Arc::new(tokio::sync::Semaphore::new(UPLOADS_AT_ONCE)),
            uploading: Default::default(),
            cfg,
            db,
            demo_db,
        }))
    }

    /// The page's own database.
    pub fn demo_db(&self) -> &Arc<Db> {
        &self.demo_db
    }

    /// The ES9+ of demo activation codes: the demo database, under their
    /// SM-DP+ address (no SM-DS, no default SM-DP+ lookup).  On the
    /// SM-DP+'s own address, the main ES9+ hands downloads over to it
    /// ([`crate::es9p::AppState::demo`]).
    pub fn es9p_state(&self, pki: Arc<crate::pki::ServerPki>) -> Arc<crate::es9p::AppState> {
        let mut cfg = (*self.cfg).clone();
        cfg.smdp_address = self.cfg.demo_smdp_address().to_string();
        cfg.default_smdp_lookup = false;
        cfg.smds.enabled = false;
        cfg.portal.enabled = false;
        cfg.demo.enabled = false;
        // an uploaded profile is checked again when it is sent, by the page's rules
        cfg.portal.allowed_imsi_prefixes = self.cfg.demo.allowed_imsi_prefixes.clone();
        cfg.portal.max_upp_bytes = self.cfg.demo.max_upp_bytes;
        Arc::new(crate::es9p::AppState::new(Arc::new(cfg), self.demo_db.clone(), pki))
    }

    /// [`DemoState::es9p_state`] as a router, for a demo address of its own.
    pub fn es9p(&self, pki: Arc<crate::pki::ServerPki>) -> Router {
        crate::es9p::router(self.es9p_state(pki))
    }

    /// A slot for an upload-sized request from `ip` (`UploadSlot`).
    fn upload_slot(&self, ip: IpAddr) -> PR<UploadSlot> {
        let key = FailureLimiter::bucket(ip);
        let mut busy = self.uploading.lock().unwrap_or_else(|e| e.into_inner());
        if busy.contains(&key) {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "an upload from this address is under way; wait for it to finish"));
        }
        let permit = self.uploads.clone().try_acquire_owned().map_err(|_| err(StatusCode::SERVICE_UNAVAILABLE, "too many uploads at once; try again in a moment"))?;
        busy.insert(key);
        Ok(UploadSlot { _permit: permit, uploading: self.uploading.clone(), key })
    }

    fn ip(&self, req: &Request) -> IpAddr {
        let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
        crate::es9p::client_ip(peer, req.headers(), &self.cfg.portal.trusted_proxies)
    }
}

/// Open (or make) the page's database in its own directory (mode 700; the
/// database files are mode 600 like the main one's).
pub fn open_db(cfg: &Config) -> Result<Db> {
    let dir = cfg.demo_dir();
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    if std::fs::symlink_metadata(&dir)?.file_type().is_symlink() {
        bail!("demo.dir {} is a symbolic link", dir.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).with_context(|| format!("restricting {}", dir.display()))?;
            tracing::warn!("tightened permissions of {} to 700", dir.display());
        }
    }
    let path = cfg.demo_db_path();
    // never the main database (the page deletes what it finds expired)
    if cfg.db_url.is_none() && path.exists() && cfg.db_path.exists() && same_file(&path, &cfg.db_path)? {
        bail!("demo.dir: {} is the main database (db_path)", path.display());
    }
    let new = !path.exists();
    let db = Db::open_with(&path, cfg.keyring()?).with_context(|| format!("the test eSIM page's database in {}", dir.display()))?;
    // and only a database the page made itself
    db.with(|c| match (new, crate::db::get_meta(c, DEMO_MARK)?) {
        (true, _) => crate::db::set_meta(c, DEMO_MARK, "1"),
        (false, Some(_)) => Ok(()),
        (false, None) => bail!("{} is not the test eSIM page's database (it has no {DEMO_MARK:?} mark): check demo.dir", path.display()),
    })?;
    Ok(db)
}

/// The `meta` key that marks a database as the test eSIM page's.
const DEMO_MARK: &str = "demo_database";

/// The same file, by device and inode (or the same canonical path).
fn same_file(a: &std::path::Path, b: &std::path::Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (x, y) = (std::fs::metadata(a)?, std::fs::metadata(b)?);
        Ok(x.dev() == y.dev() && x.ino() == y.ino())
    }
    #[cfg(not(unix))]
    Ok(a.canonicalize()? == b.canonicalize()?)
}

/// A template of the platform (not of an organisation) by name.
fn find_template(c: &Connection, name: &str) -> Result<Option<templates::Template>> {
    let id: Option<i64> = c.query_row("SELECT id FROM profile_templates WHERE tenant_id=?1 AND name=?2", params![DEFAULT_TENANT, name], |r| r.get(0)).optional()?;
    match id {
        Some(id) => Ok(Some(templates::get(c, Scope::All, id)?)),
        None => Ok(None),
    }
}

// ------------------------------------------------------------- router

/// The page and its API, merged into the portal's router.
pub fn router(ds: Arc<DemoState>) -> Router {
    let hsts = ds.cfg.portal.tls_cert.is_some();
    Router::new()
        .route("/demo", get(|| async { admin::asset(admin::INDEX_HTML, "text/html; charset=utf-8") }))
        .route("/demo/", get(|| async { axum::response::Redirect::permanent("/demo") }))
        .route("/demo/config", get(config))
        .route("/demo/profiles", post(make))
        .route("/demo/status", post(status))
        .route("/demo/delete", post(delete))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(|req: Request, next: middleware::Next| async move {
            match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
                Ok(r) => r,
                Err(_) => err(StatusCode::REQUEST_TIMEOUT, "request took too long").into_response(),
            }
        }))
        .layer(middleware::from_fn(admin::security_headers))
        .layer(middleware::from_fn(move |req: Request, next: middleware::Next| async move {
            let mut resp = next.run(req).await;
            if hsts {
                resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
            }
            resp
        }))
        .with_state(ds)
}

/// The demo database's housekeeping, every minute: expire its sessions,
/// delete expired demo profiles in batches until none is left, prune its
/// logs hourly, and truncate the WAL after a deletion (again later if a
/// reader kept it).  Also with the page switched off, while its database
/// exists.
pub fn spawn_purge(db: Arc<Db>, cfg: Arc<Config>) {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(60));
        let (lifetime, timeout) = (cfg.demo.lifetime_hours, cfg.session_timeout);
        let mut wal_pending = false;
        let mut ticks: u64 = 0;
        loop {
            iv.tick().await;
            let prune = ticks.is_multiple_of(60);
            ticks += 1;
            {
                let (db, limits) = (db.clone(), cfg.limits.clone());
                let r = tokio::task::spawn_blocking(move || -> Result<()> {
                    crate::inventory::expire_sessions(&db, timeout)?;
                    if prune {
                        crate::inventory::prune_with(&db, &limits)?;
                    }
                    Ok(())
                })
                .await;
                if let Ok(Err(e)) = r {
                    tracing::warn!("demo: housekeeping: {e:#}");
                }
            }
            let mut total = 0;
            loop {
                let db = db.clone();
                match tokio::task::spawn_blocking(move || purge_expired(&db, lifetime)).await {
                    Ok(Ok(n)) => {
                        total += n;
                        if n < PURGE_BATCH {
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::warn!("demo: clean-up: {e:#}");
                        break;
                    }
                    Err(_) => break,
                }
                // others get the database between batches
                tokio::task::yield_now().await;
            }
            if total > 0 {
                tracing::info!("demo: deleted {total} expired profile(s)");
            }
            if total > 0 || wal_pending {
                let db = db.clone();
                wal_pending = !tokio::task::spawn_blocking(move || db::checkpoint(&db)).await.unwrap_or(false);
            }
        }
    });
}

// ------------------------------------------------------------- handlers

type PR<T> = std::result::Result<T, AdminError>;
type DS = State<Arc<DemoState>>;

fn err(status: StatusCode, msg: impl Into<String>) -> AdminError {
    AdminError(status, msg.into())
}

fn require_header(headers: &HeaderMap) -> PR<()> {
    if headers.get(HEADER).is_none() {
        return Err(err(StatusCode::FORBIDDEN, "missing X-RSP-Demo header"));
    }
    Ok(())
}

/// The request's JSON body (bounded in size and time); the parser's message
/// names fields, never values.
async fn body<T: serde::de::DeserializeOwned>(req: Request, what: &str) -> PR<T> {
    body_within(req, what, MAX_BODY).await
}

async fn body_within<T: serde::de::DeserializeOwned>(req: Request, what: &str, limit: usize) -> PR<T> {
    // (into a buffer zeroized whatever happens: it may hold keys, or a whole profile)
    let bytes = admin::read_body_within(req.into_body(), limit, BODY_TIMEOUT).await.map_err(|e| match e.0 {
        StatusCode::PAYLOAD_TOO_LARGE => err(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
        _ => e,
    })?;
    serde_json::from_slice(&bytes).map_err(|e| {
        let m = e.to_string();
        // an unknown field is named only when it is short and plain (it could be anything sent)
        let name = m.strip_prefix("unknown field `").and_then(|r| r.split_once('`')).map(|(n, _)| n);
        match name {
            Some(n) if n.len() <= 32 && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') => err(StatusCode::BAD_REQUEST, format!("unknown field `{n}`; the fields: {what}")),
            Some(_) => err(StatusCode::BAD_REQUEST, format!("unknown field; the fields: {what}")),
            None => err(StatusCode::BAD_REQUEST, format!("the body must be a JSON object: {what}")),
        }
    })
}

/// Whether a template's built profiles conceal the SUBSCRIBER identity (SUCI
/// with a key): the template's settings, else what its base has.
fn conceals(t: &templates::Template) -> bool {
    match &t.settings.suci {
        Some(s) => s.scheme.as_deref().map(|s| s != "null").unwrap_or(false),
        None => t.base["suci_computed_by"].as_str().map(|s| s != "off").unwrap_or(false) && t.base["suci_schemes"].as_array().map(|a| a.iter().any(|s| s.as_str() != Some("null"))).unwrap_or(false),
    }
}

async fn config(State(ds): DS) -> PR<Json<Value>> {
    let (db, names) = (ds.db.clone(), ds.cfg.demo.templates.clone());
    let list = admin::blocking(move || {
        db.with(|c| {
            let mut out = Vec::new();
            for n in &names {
                if let Some(t) = find_template(c, n)? {
                    // what built profiles have (a CSIM of the base is left out)
                    let apps = if t.base["built_apps"].is_array() { t.base["built_apps"].clone() } else { t.base["apps"].clone() };
                    out.push(json!({"name": t.name, "apps": apps, "suci": conceals(&t)}));
                }
            }
            Ok(out)
        })
    })
    .await?;
    let d = &ds.cfg.demo;
    Ok(Json(json!({
        "smdp_address": ds.cfg.demo_smdp_address(),
        "lifetime_hours": d.lifetime_hours,
        "per_address_per_hour": d.per_address_per_hour,
        "templates": list,
        "iccid_prefix": d.iccid_prefix,
        "imsi_prefix": d.imsi_prefix,
        "allowed_imsi_prefixes": tenancy::parse_prefixes(&d.allowed_imsi_prefixes).unwrap_or_default(),
        "uploads": d.uploads,
        "max_upp_bytes": d.max_upp_bytes,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MakeBody {
    template: Option<String>,
    iccid: Option<String>,
    imsi: Option<String>,
    ki: Option<Zeroizing<String>>,
    opc: Option<Zeroizing<String>>,
    /// an uploaded profile package (DER, in base64), used as it is
    upp: Option<Zeroizing<String>>,
}

/// `n` random decimal digits.
fn random_digits(n: usize) -> String {
    let mut out = String::with_capacity(n);
    while out.len() < n {
        for b in rsp_crypto::random_bytes::<32>() {
            // 250 = 25 * 10: no bias
            if b < 250 && out.len() < n {
                out.push(char::from(b'0' + b % 10));
            }
        }
    }
    out
}

/// The Luhn check digit of `payload` (ITU-T E.118).
pub fn luhn_digit(payload: &str) -> char {
    let sum: u32 = payload
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = (b - b'0') as u32;
            match i % 2 {
                0 if d * 2 > 9 => d * 2 - 9,
                0 => d * 2,
                _ => d,
            }
        })
        .sum();
    char::from(b'0' + ((10 - sum % 10) % 10) as u8)
}

/// A demo activation code's matching ID: SHA-256 of 32 random bytes, as 64
/// upper-case hex digits (256 bits; the console's codes have 125).
pub fn sha_matching_id() -> String {
    hex::encode_upper(rsp_crypto::sha256(&[b"rsp-server test eSIM matching id", &rsp_crypto::random_bytes::<32>()]))
}

/// A random 19-digit ICCID with `prefix`.
pub fn random_iccid(prefix: &str) -> String {
    let payload = format!("{prefix}{}", random_digits(18 - prefix.len()));
    let check = luhn_digit(&payload);
    format!("{payload}{check}")
}

fn given(v: &Option<String>) -> Option<String> {
    v.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

/// A given key, checked (the message never quotes it).
fn given_key(v: &Option<Zeroizing<String>>, name: &str) -> PR<Option<Zeroizing<String>>> {
    match v.as_deref().map(|s| s.trim()).filter(|v| !v.is_empty()) {
        Some(k) if k.len() == 32 && k.bytes().all(|c| c.is_ascii_hexdigit()) => Ok(Some(Zeroizing::new(k.to_ascii_uppercase()))),
        Some(_) => Err(err(StatusCode::BAD_REQUEST, format!("{name} must be 32 hex digits"))),
        None => Ok(None),
    }
}

async fn make(State(ds): DS, req: Request) -> PR<Response> {
    require_header(req.headers())?;
    let ip = ds.ip(&req);
    // the limits first, before the body is read
    let hourly = || err(StatusCode::TOO_MANY_REQUESTS, format!("this address made {} demo profiles in the last hour; try again later", ds.cfg.demo.per_address_per_hour));
    if ds.makes.is_blocked(ip) {
        return Err(hourly());
    }
    if ds.attempts.try_acquire(ip).is_none() {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many attempts from this address; try again in a minute"));
    }
    // hard limits on what is read: a body larger than a request can be is
    // refused unread, and an upload-sized one (or one of unknown size) needs
    // one of a few slots for the whole server
    let d = &ds.cfg.demo;
    let largest = if d.uploads { upload_body_limit(d.max_upp_bytes) } else { MAX_BODY };
    let declared = req.headers().get(header::CONTENT_LENGTH).map(|v| v.to_str().ok().and_then(|v| v.parse::<u64>().ok()));
    let too_large = || match d.uploads {
        true => err(StatusCode::PAYLOAD_TOO_LARGE, format!("request too large: a profile package may have at most {} bytes", d.max_upp_bytes)),
        false => err(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
    };
    let (limit, upload_slot) = match declared {
        Some(None) => return Err(err(StatusCode::BAD_REQUEST, "bad Content-Length")),
        Some(Some(n)) if n > largest as u64 => return Err(too_large()),
        Some(Some(n)) if n <= MAX_BODY as u64 => (MAX_BODY, None),
        _ if !d.uploads => (MAX_BODY, None),
        _ => (largest, Some(ds.upload_slot(ip)?)),
    };
    let b: MakeBody = body_within(req, "template, iccid, imsi, ki, opc (empty: random); or upp", limit).await?;
    let Some(slot) = ds.makes.try_acquire(ip) else { return Err(hourly()) };
    let r = match b.upp.is_some() {
        true => make_uploaded(&ds, ip, b, upload_slot).await,
        false => {
            // (a template's request, of unknown size: received)
            drop(upload_slot);
            make_profile(&ds, ip, b).await
        }
    };
    if r.is_err() {
        // only profiles that were made count
        ds.makes.refund(ip, slot);
    }
    r.map(|v| (StatusCode::CREATED, Json(v)).into_response())
}

/// What a visitor asked for, checked (cheap checks, before any build).
struct Wanted {
    template: String,
    iccid: Option<String>,
    imsi: Option<String>,
    ki: Option<Zeroizing<String>>,
    opc: Option<Zeroizing<String>>,
}

fn wanted(ds: &DemoState, b: &MakeBody) -> PR<Wanted> {
    let d = &ds.cfg.demo;
    let bad = |m: String| err(StatusCode::BAD_REQUEST, m);
    let Some(first) = d.templates.first() else { return Err(bad("this page makes profiles from uploads only (upp)".into())) };
    let template = given(&b.template).unwrap_or_else(|| first.clone());
    if !d.templates.contains(&template) {
        return Err(bad(format!("unknown template; choose one of {}", d.templates.join(", "))));
    }
    let iccid = match given(&b.iccid) {
        Some(v) => {
            let v = v.trim_end_matches(['f', 'F']).to_string();
            if !rsp_asn1::bcd::is_valid_iccid(&v) {
                return Err(bad("ICCID must be 19 or 20 digits".into()));
            }
            Some(v)
        }
        None => None,
    };
    let imsi = match given(&b.imsi) {
        Some(v) => {
            if !v.bytes().all(|c| c.is_ascii_digit()) || !(14..=15).contains(&v.len()) {
                return Err(bad("IMSI must be 14 or 15 digits".into()));
            }
            let allowed = tenancy::parse_prefixes(&d.allowed_imsi_prefixes).unwrap_or_default();
            if !allowed.iter().any(|p| v.starts_with(p.as_str())) {
                return Err(bad(format!("the demo makes profiles for test networks only: the IMSI must start with {}", allowed.join(" or "))));
            }
            Some(v)
        }
        None => None,
    };
    Ok(Wanted { template, iccid, imsi, ki: given_key(&b.ki, "Ki")?, opc: given_key(&b.opc, "OPc")? })
}

/// A random value no demo profile has (`taken` checks one), within a few tries.
fn unused(c: &Connection, tenant_id: i64, column: &str, make: impl Fn() -> String) -> Result<String> {
    for _ in 0..8 {
        let v = make();
        let taken: Option<i64> = c.query_row(&format!("SELECT 1 FROM profiles WHERE tenant_id=?1 AND {column}=?2 LIMIT 1"), params![tenant_id, v], |r| r.get(0)).optional()?;
        if taken.is_none() {
            return Ok(v);
        }
    }
    bail!("no unused random {column} found; try again")
}

async fn make_profile(ds: &Arc<DemoState>, ip: IpAddr, b: MakeBody) -> PR<Value> {
    let w = wanted(ds, &b)?;
    drop(b);
    let mut generated: Vec<&'static str> = Vec::new();
    if w.iccid.is_none() {
        generated.push("iccid");
    }
    if w.imsi.is_none() {
        generated.push("imsi");
    }
    let random_key = || Zeroizing::new(hex::encode_upper(rsp_crypto::random_bytes::<16>()));
    let ki_generated = w.ki.is_none();
    let opc_generated = w.opc.is_none();
    if ki_generated {
        generated.push("ki");
    }
    if opc_generated {
        generated.push("opc");
    }
    let ki = w.ki.clone().unwrap_or_else(random_key);
    let opc = w.opc.clone().unwrap_or_else(random_key);
    let expires = now() + ds.cfg.demo.lifetime_hours * 3600;

    let permit = tokio::time::timeout(Duration::from_secs(10), ds.builds.clone().acquire_owned())
        .await
        .ok()
        .and_then(|p| p.ok())
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "busy, try again"))?;
    let (db, demo_db, cfg, tenant_id) = (ds.db.clone(), ds.demo_db.clone(), ds.cfg.clone(), TENANT);
    let (ki_c, opc_c) = (ki.clone(), opc.clone());
    let made = admin::blocking(move || {
        let _p = permit;
        let d = &cfg.demo;
        // the template from the main database; everything else in the demo's
        let t = db.with(|c| find_template(c, &w.template))?.ok_or_else(|| anyhow!("the demo template {:?} is not available; tell the operator", w.template))?;
        // checked first, for plain messages and before any build
        let (iccid, imsi) = demo_db.with(|c| {
            let n: i64 = c.query_row("SELECT count(*) FROM profiles WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
            if n >= d.max_profiles {
                bail!("the demo is full ({n} profiles); profiles are deleted {} hours after they are made, try again later", d.lifetime_hours);
            }
            let iccid = match &w.iccid {
                Some(v) => {
                    let taken: Option<i64> = c.query_row("SELECT 1 FROM profiles WHERE tenant_id=?1 AND iccid=?2", params![tenant_id, v], |r| r.get(0)).optional()?;
                    if taken.is_some() {
                        bail!("a demo profile with this ICCID exists; choose another, or leave it empty for a random one");
                    }
                    v.clone()
                }
                None => unused(c, tenant_id, "iccid", || random_iccid(&d.iccid_prefix))?,
            };
            let imsi = match &w.imsi {
                Some(v) => v.clone(),
                None => unused(c, tenant_id, "imsi", || format!("{}{}", d.imsi_prefix, random_digits(15 - d.imsi_prefix.len())))?,
            };
            Ok((iccid, imsi))
        })?;
        let env = templates::BuildEnv {
            db: &demo_db,
            templates: Some(&db),
            scope: Scope::All,
            cx: ImportCtx { tenant_id, actor: ACTOR, policy: None },
            follow_template: false,
            default_spn: &cfg.default_spn,
            // the SM-DP+ address of demo codes (an ES9+ on the demo database)
            smdp_address: cfg.demo_smdp_address(),
            order_cap: None,
        };
        let fields: Vec<(String, Zeroizing<String>)> = vec![
            ("iccid".into(), Zeroizing::new(iccid.clone())),
            ("imsi".into(), Zeroizing::new(imsi.clone())),
            ("ki".into(), ki_c),
            ("opc".into(), opc_c),
            ("expire_time".into(), Zeroizing::new(util::fmt_time(expires))),
        ];
        let opts = templates::BuildOptions { codes: true, dry_run: false, tz_offset_min: 0, group: None, matching_id: Some(sha_matching_id()) };
        let report = templates::build_single(&env, t.id, &fields, &opts)?;
        let pid: Option<i64> = demo_db.with(|c| Ok(c.query_row("SELECT id FROM profiles WHERE tenant_id=?1 AND iccid=?2", params![tenant_id, iccid], |r| r.get(0)).optional()?))?;
        if report["ok"] != json!(true) {
            // a profile without its activation code is no use: take it back
            if let Some(pid) = pid {
                demo_db.tx(|tx| remove_profile(tx, tenant_id, pid))?;
            }
            let first = report["errors"].get(0).and_then(|e| e["error"].as_str()).or_else(|| report["results"].get(0).and_then(|r| r["error"].as_str().or(r["code_error"].as_str())));
            bail!("{}", first.or(report["error"].as_str()).unwrap_or("the profile could not be made"));
        }
        // the maker's address, with the profile (deleted with it)
        let oid = report["order_id"].as_i64();
        demo_db.with(|c| db::log_event(c, pid, oid, ACTOR, "demo-make", &format!("made from {ip} with template {:?}", t.name)))?;
        Ok((report, t.name, iccid, imsi))
    })
    .await;
    let (report, template, iccid, imsi) = made.map_err(|e| match e.1.starts_with("the demo is full") {
        true => err(StatusCode::SERVICE_UNAVAILABLE, e.1),
        false => e,
    })?;
    let ac = report["activation_code"].as_str().unwrap_or_default().to_string();
    tracing::info!(%ip, iccid = %iccid, generated = ?generated, "demo profile made");
    let mut out = code_json(ds.cfg.demo_smdp_address(), &ac);
    out["template"] = json!(template);
    out["iccid"] = json!(iccid);
    out["imsi"] = json!(imsi);
    out["generated"] = json!(generated);
    out["expires_at"] = json!(util::fmt_time(expires));
    // generated keys: once, here
    if ki_generated {
        out["ki"] = json!(ki.as_str());
    }
    if opc_generated {
        out["opc"] = json!(opc.as_str());
    }
    Ok(out)
}

/// A profile from a visitor's own profile package (`upp`, DER in base64),
/// used as it is: its ICCID, IMSI and keys (the keys are not sent back).  It
/// must meet the rules for organisations' uploads (`tenancy::check_upp`),
/// with the page's IMSI prefixes and no Java Card applications; they are
/// checked again when it is sent.
async fn make_uploaded(ds: &Arc<DemoState>, ip: IpAddr, b: MakeBody, upload_slot: Option<UploadSlot>) -> PR<Value> {
    use base64::Engine;
    let d = &ds.cfg.demo;
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m);
    if !d.uploads {
        return Err(bad("this page does not take uploaded profiles"));
    }
    if [&b.template, &b.iccid, &b.imsi].iter().any(|v| given(v).is_some()) || [&b.ki, &b.opc].iter().any(|v| v.as_deref().is_some_and(|s| !s.trim().is_empty())) {
        return Err(bad("an uploaded profile is used as it is: send upp alone (no template, ICCID, IMSI, Ki or OPc)"));
    }
    let encoded = b.upp.unwrap_or_default();
    // (decoded into a buffer zeroized also when the decoding fails part way)
    let mut upp = Zeroizing::new(Vec::with_capacity(encoded.len() / 4 * 3 + 3));
    base64::engine::general_purpose::STANDARD.decode_vec(encoded.trim().as_bytes(), &mut upp).map_err(|_| bad("upp must be the profile package (DER) in base64"))?;
    drop(encoded);
    if upp.len() > d.max_upp_bytes {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, format!("the profile package is {} bytes; this page takes at most {}", upp.len(), d.max_upp_bytes)));
    }
    let expires = now() + d.lifetime_hours * 3600;
    // the package is parsed only with the build permit, off the async workers:
    // one at a time
    let permit = tokio::time::timeout(Duration::from_secs(10), ds.builds.clone().acquire_owned())
        .await
        .ok()
        .and_then(|p| p.ok())
        .ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "busy, try again"))?;
    let (demo_db, cfg, tenant_id) = (ds.demo_db.clone(), ds.cfg.clone(), TENANT);
    let made = admin::blocking(move || {
        // (the slots are given back when this is done, also if the client is gone)
        let (_p, _upload) = (permit, upload_slot);
        let d = &cfg.demo;
        // the page's own rules first, for plain messages
        let not_upp = || anyhow!("not a profile package (a SAIP UPP, DER)");
        let summary = rsp_asn1::saip::summarize(&upp).map_err(|_| not_upp())?;
        if summary.has_applications {
            bail!("this page does not take profiles with Java Card applications");
        }
        if !summary.unknown_pes.is_empty() {
            let tags: Vec<String> = summary.unknown_pes.iter().map(|t| format!("{t:X}")).collect();
            bail!("this page takes profile packages of SAIP 2.x elements only (it does not know tags {})", tags.join(", "));
        }
        let iccid = summary.header.map(|h| h.iccid).ok_or_else(not_upp)?;
        demo_db.with(|c| {
            let n: i64 = c.query_row("SELECT count(*) FROM profiles WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
            if n >= d.max_profiles {
                bail!("the demo is full ({n} profiles); profiles are deleted {} hours after they are made, try again later", d.lifetime_hours);
            }
            let taken: Option<i64> = c.query_row("SELECT 1 FROM profiles WHERE tenant_id=?1 AND iccid=?2", params![tenant_id, iccid], |r| r.get(0)).optional()?;
            if taken.is_some() {
                bail!("a demo profile with this ICCID ({iccid}) exists; give your profile another ICCID, or try again once that one is deleted");
            }
            Ok(())
        })?;
        let policy = tenancy::UppPolicy { allowed_imsi_prefixes: tenancy::parse_prefixes(&d.allowed_imsi_prefixes)?, max_upp_bytes: d.max_upp_bytes };
        let cx = ImportCtx { tenant_id, actor: ACTOR, policy: Some(&policy) };
        let p = crate::inventory::import_profile(&demo_db, &cx, &upp, &Default::default(), None)?;
        let spec = crate::inventory::OrderSpec {
            kind: crate::inventory::OrderKind::Single,
            profile_ids: vec![p.id],
            matching_id: Some(sha_matching_id()),
            max_downloads: None,
            bound_eid: None,
            expires_at: Some(expires),
            confirmation_code: None,
            note: None,
            tenant_order_cap: None,
        };
        let order = match crate::inventory::create_order(&demo_db, Scope::Tenant(tenant_id), &spec, ACTOR) {
            Ok(o) => o,
            Err(e) => {
                // a profile without its activation code is no use: take it back
                demo_db.tx(|tx| remove_profile(tx, tenant_id, p.id))?;
                return Err(e);
            }
        };
        // the uploader's address, with the profile (deleted with it); the
        // profile and its code exist now, whatever becomes of this note
        if let Err(e) = demo_db.with(|c| db::log_event(c, Some(p.id), Some(order.id), ACTOR, "demo-make", &format!("uploaded from {ip} ({} bytes)", upp.len()))) {
            tracing::warn!(profile = p.id, "demo: upload not noted: {e:#}");
        }
        Ok((p, order, upp.len()))
    })
    .await;
    let (p, order, size) = made.map_err(|e| match e.1.starts_with("the demo is full") {
        true => err(StatusCode::SERVICE_UNAVAILABLE, e.1),
        false => e,
    })?;
    tracing::info!(%ip, iccid = %p.iccid, bytes = size, "demo profile uploaded");
    let addr = ds.cfg.demo_smdp_address();
    let mut out = code_json(addr, &util::activation_code(addr, &order.matching_id, false));
    out["uploaded"] = json!(true);
    out["iccid"] = json!(p.iccid);
    out["imsi"] = json!(p.imsi);
    out["generated"] = json!([]);
    out["expires_at"] = json!(util::fmt_time(expires));
    Ok(out)
}

/// An activation code, its parts and its QR code.
fn code_json(smdp_address: &str, ac: &str) -> Value {
    json!({
        "activation_code": ac,
        "matching_id": ac.split('$').nth(2).unwrap_or_default(),
        "smdp_address": smdp_address,
        "qr_svg": crate::qr::svg(ac).ok(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeBody {
    code: String,
}

/// The matching ID of an activation code (`LPA:1$address$MID...`) or of a bare matching ID.
fn matching_id_of(code: &str) -> Option<String> {
    let code = code.trim();
    let mid = match code.get(..4).map(|p| p.eq_ignore_ascii_case("LPA:")) {
        Some(true) => code.split('$').nth(2)?,
        _ => code,
    };
    util::is_valid_matching_id(mid).then(|| mid.to_string())
}

/// What the demo issued under a matching ID: a single activation code of
/// the demo database with exactly one profile.
fn issued(c: &Connection, tenant_id: i64, mid: &str) -> Result<Option<(db::Order, db::Profile)>> {
    let Some(o) = db::get_order_by_mid(c, mid)?.filter(|o| o.tenant_id == tenant_id && o.kind == "single") else { return Ok(None) };
    let pids: Vec<i64> = {
        let mut st = c.prepare("SELECT profile_id FROM order_profiles WHERE order_id=?1 LIMIT 2")?;
        let rows = st.query_map([o.id], |r| r.get(0))?;
        rows.collect::<crate::sql::Result<_>>()?
    };
    let [pid] = pids[..] else { return Ok(None) };
    Ok(db::get_profile(c, pid)?.filter(|p| p.tenant_id == tenant_id).map(|p| (o, p)))
}

fn not_found() -> AdminError {
    err(StatusCode::NOT_FOUND, "no demo profile has this activation code (demo profiles are deleted after a while)")
}

/// Run `f` on what the demo issued under `code` (an unknown code counts
/// against the address: the budget is taken before the lookup and given
/// back when the code is known).
async fn with_issued<T: Send + 'static>(ds: &Arc<DemoState>, ip: IpAddr, code: &str, f: impl FnOnce(&Db, i64, &str) -> Result<Option<T>> + Send + 'static) -> PR<T> {
    let Some(slot) = ds.lookups.try_acquire(ip) else {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many unknown codes; try again in a minute"));
    };
    let Some(mid) = matching_id_of(code) else { return Err(not_found()) };
    let (db, tenant_id) = (ds.demo_db.clone(), TENANT);
    let r = admin::blocking(move || f(&db, tenant_id, &mid)).await;
    if matches!(r, Ok(Some(_))) || matches!(&r, Err(e) if e.0 != StatusCode::NOT_FOUND) {
        ds.lookups.refund(ip, slot);
    }
    r?.ok_or_else(not_found)
}

async fn status(State(ds): DS, req: Request) -> PR<Json<Value>> {
    require_header(req.headers())?;
    let ip = ds.ip(&req);
    let b: CodeBody = body(req, "code (the activation code)").await?;
    let addr = ds.cfg.demo_smdp_address().to_string();
    let out = with_issued(&ds, ip, &b.code, move |db, tenant_id, mid| {
        // one look at the database: the code, its profile and its requests
        db.with(|c| {
            let Some((o, p)) = issued(c, tenant_id, mid)? else { return Ok(None) };
            let mut st = c.prepare("SELECT at, function, result, message, remote_addr, eid, user_agent FROM es9p_requests WHERE tenant_id=?3 AND (order_id=?1 OR profile_id=?2) ORDER BY id DESC LIMIT 20")?;
            let rows = st.query_map(params![o.id, p.id, tenant_id], |r| {
                Ok(json!({
                    "at": util::fmt_time(r.get(0)?), "function": r.get::<_, String>(1)?, "result": r.get::<_, String>(2)?, "message": r.get::<_, Option<String>>(3)?,
                    "remote_addr": r.get::<_, Option<String>>(4)?, "eid": r.get::<_, Option<String>>(5)?, "user_agent": r.get::<_, Option<String>>(6)?,
                }))
            })?;
            let attempts = rows.collect::<crate::sql::Result<Vec<_>>>()?;
            // the device it went to: the last session that sent the profile
            let device = c
                .query_row(
                    "SELECT eid, remote_addr, user_agent, updated_at, state FROM sessions WHERE tenant_id=?2 AND profile_id=?1 AND state IN ('bpp_sent','completed') ORDER BY updated_at DESC LIMIT 1",
                    params![p.id, tenant_id],
                    |r| {
                        Ok(json!({
                            "eid": r.get::<_, Option<String>>(0)?, "remote_addr": r.get::<_, Option<String>>(1)?, "user_agent": r.get::<_, Option<String>>(2)?,
                            "at": util::fmt_time(r.get(3)?), "installed": r.get::<_, String>(4)? == "completed",
                        }))
                    },
                )
                .optional()?;
            let mut out = code_json(&addr, &util::activation_code(&addr, &o.matching_id, o.cc_required));
            // (the IMSI, like random keys, only in the answer that made the profile)
            out["iccid"] = json!(p.iccid);
            out["state"] = json!(p.state);
            out["downloads"] = json!(o.downloads);
            out["made_at"] = json!(util::fmt_time(p.created_at));
            out["expires_at"] = json!(o.expires_at.map(util::fmt_time));
            out["attempts"] = json!(attempts);
            out["eid"] = json!(p.eid);
            out["device"] = json!(device);
            Ok(Some(out))
        })
    })
    .await?;
    Ok(Json(out))
}

async fn delete(State(ds): DS, req: Request) -> PR<Json<Value>> {
    require_header(req.headers())?;
    let ip = ds.ip(&req);
    let b: CodeBody = body(req, "code (the activation code)").await?;
    let iccid = with_issued(&ds, ip, &b.code, |db, tenant_id, mid| {
        // the lookup and the deletion in one transaction
        let iccid = db.tx(|tx| -> Result<Option<String>> {
            let Some((o, p)) = issued(tx, tenant_id, mid)? else { return Ok(None) };
            // (a delivered BPP may wait for its result notification: it can go)
            if download_in_progress(tx, p.id, true)? {
                bail!("a download of this profile is in progress; try again when it is over");
            }
            remove_profile(tx, tenant_id, p.id)?;
            remove_order(tx, tenant_id, o.id)?;
            Ok(Some(p.iccid))
        })?;
        if iccid.is_some() {
            db::checkpoint(db);
        }
        Ok(iccid)
    })
    .await?;
    tracing::info!(%ip, iccid = %iccid, "demo profile deleted by its maker");
    Ok(Json(json!({"ok": true})))
}

// ------------------------------------------------------------- clean-up

/// Whether a download of the profile is under way (`bpp_sent` too unless
/// `delivered_ok`: the BPP reached the LPA and the result is outstanding).
fn download_in_progress(c: &Connection, profile_id: i64, delivered_ok: bool) -> Result<bool> {
    let states = if delivered_ok { "('initiated','authenticated')" } else { "('initiated','authenticated','bpp_sent')" };
    let n: i64 = c.query_row(
        &format!("SELECT count(*) FROM sessions WHERE state IN {states} AND (profile_id=?1 OR order_id IN (SELECT order_id FROM order_profiles WHERE profile_id=?1))"),
        [profile_id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// The initiateAuthentication logs of some sessions (`... WHERE s.<column> = ...`),
/// which name no order.  Through the time index, in the window around each
/// session's start (`es9p::INITIATION_LOG_WINDOW`).
fn session_requests(cond: &str) -> String {
    format!(
        "DELETE FROM es9p_requests WHERE id IN (SELECT r.id FROM sessions s JOIN es9p_requests r ON r.at BETWEEN s.created_at - 60 AND s.created_at + {} AND r.transaction_id = s.transaction_id WHERE {cond})",
        crate::es9p::INITIATION_LOG_WINDOW
    )
}

/// What is kept of the sessions of a deleted demo profile: their transaction
/// IDs and times, nothing about the device, so that a late installation
/// result still comes to the demo database when the codes name the
/// SM-DP+'s address.  Pruned a day later, as sessions that never
/// authenticated (`?1` the time; then the condition's parameters).
fn scrub_sessions(cond: &str) -> String {
    format!(
        "UPDATE sessions SET state='cancelled', error='deleted with its demo profile', updated_at=?1, order_id=NULL, profile_id=NULL, tenant_id=NULL, eid=NULL,
            remote_addr=NULL, user_agent=NULL, matching_id_hash=NULL, euicc_cert=NULL, eum_cert=NULL, profile_metadata=NULL, smdp_signature2=NULL,
            euicc_otpk=NULL, smdp_ot_sk=NULL, binding_gen=NULL WHERE {cond}"
    )
}

/// Delete a demo activation code and every record of it, unless it still
/// holds another profile.
fn remove_order(tx: &Connection, tenant_id: i64, oid: i64) -> Result<()> {
    let tenant: Option<i64> = tx.query_row("SELECT tenant_id FROM orders WHERE id=?1", [oid], |r| r.get(0)).optional()?;
    let others: i64 = tx.query_row("SELECT count(*) FROM order_profiles WHERE order_id=?1", [oid], |r| r.get(0))?;
    if tenant != Some(tenant_id) || others > 0 {
        return Ok(());
    }
    // (each through an index: a session of a demo order is its tenant's)
    tx.execute("DELETE FROM smds_events WHERE order_id=?1", [oid])?;
    tx.execute("DELETE FROM es9p_requests WHERE order_id=?1", [oid])?;
    tx.execute(&session_requests("s.tenant_id=?1 AND s.order_id=?2"), params![tenant_id, oid])?;
    tx.execute(&scrub_sessions("tenant_id=?2 AND order_id=?3"), params![now(), tenant_id, oid])?;
    tx.execute("DELETE FROM events WHERE order_id=?1", [oid])?;
    tx.execute("UPDATE profiles SET order_id=NULL WHERE order_id=?1", [oid])?;
    tx.execute("DELETE FROM orders WHERE id=?1 AND tenant_id=?2", params![oid, tenant_id])?;
    Ok(())
}

/// Delete a demo profile, its activation codes (unless they hold other
/// profiles) and every record of them: requests, notifications, deliveries,
/// audit entries, and its sessions but for their transaction IDs and times
/// ([`scrub_sessions`]).  Deleting a bound profile leaves its
/// (EID, ICCID) history marker, so later notifications for it are not
/// taken for another copy.
fn remove_profile(tx: &Connection, tenant_id: i64, pid: i64) -> Result<usize> {
    let Some(iccid) = tx.query_row("SELECT iccid FROM profiles WHERE id=?1 AND tenant_id=?2", params![pid, tenant_id], |r| r.get::<_, String>(0)).optional()? else {
        return Ok(0);
    };
    let orders: Vec<i64> = {
        let mut st = tx.prepare("SELECT order_id FROM order_profiles WHERE profile_id=?1 UNION SELECT order_id FROM profiles WHERE id=?1 AND order_id IS NOT NULL")?;
        let rows = st.query_map([pid], |r| r.get(0))?;
        rows.collect::<crate::sql::Result<_>>()?
    };
    // (each through an index: a request of a demo profile is the demo
    // tenant's, a notification names its ICCID)
    tx.execute("DELETE FROM es9p_requests WHERE tenant_id=?1 AND profile_id=?2", params![tenant_id, pid])?;
    tx.execute(&session_requests("s.profile_id=?1"), [pid])?;
    tx.execute(&scrub_sessions("profile_id=?2"), params![now(), pid])?;
    tx.execute("DELETE FROM events WHERE profile_id=?1", [pid])?;
    tx.execute("DELETE FROM notifications WHERE iccid=?1 AND profile_id=?2", params![iccid, pid])?;
    tx.execute("DELETE FROM deliveries WHERE tenant_id=?1 AND profile_id=?2", params![tenant_id, pid])?;
    tx.execute("DELETE FROM order_profiles WHERE profile_id=?1", [pid])?;
    tx.execute("UPDATE profiles SET order_id=NULL WHERE id=?1", [pid])?;
    let n = tx.execute("DELETE FROM profiles WHERE id=?1 AND tenant_id=?2", params![pid, tenant_id])?;
    for oid in orders {
        remove_order(tx, tenant_id, oid)?;
    }
    Ok(n)
}

/// One batch of the clean-up: demo profiles whose activation code has
/// expired (made `lifetime_hours` ago, for one without a code), not while
/// they download; activation codes left without a profile; and the demo's
/// own audit entries of that age.  Returns the profiles deleted.
pub fn purge_expired(db: &Db, lifetime_hours: i64) -> Result<usize> {
    let tenant_id = TENANT;
    let t = now();
    let lifetime = lifetime_hours * 3600;
    db.tx(|tx| -> Result<usize> {
        let ids: Vec<i64> = {
            let mut st = tx.prepare(
                "SELECT p.id FROM profiles p WHERE p.tenant_id=?1
                   AND coalesce((SELECT min(o.expires_at) FROM order_profiles op JOIN orders o ON o.id = op.order_id WHERE op.profile_id = p.id), p.created_at + ?3) <= ?2
                   AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.state IN ('initiated','authenticated','bpp_sent')
                                     AND (s.profile_id = p.id OR s.order_id IN (SELECT order_id FROM order_profiles WHERE profile_id = p.id)))
                 ORDER BY p.id LIMIT ?4",
            )?;
            let rows = st.query_map(params![tenant_id, t, lifetime, PURGE_BATCH as i64], |r| r.get(0))?;
            rows.collect::<crate::sql::Result<_>>()?
        };
        let mut n = 0;
        for pid in ids {
            n += remove_profile(tx, tenant_id, pid)?;
        }
        let orphans: Vec<i64> = {
            let mut st = tx.prepare(
                "SELECT o.id FROM orders o WHERE o.tenant_id=?1 AND coalesce(o.expires_at, o.created_at + ?3) <= ?2
                   AND NOT EXISTS (SELECT 1 FROM order_profiles WHERE order_id = o.id)
                   AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.tenant_id = ?1 AND s.order_id = o.id AND s.state IN ('initiated','authenticated','bpp_sent'))
                 LIMIT ?4",
            )?;
            let rows = st.query_map(params![tenant_id, t, lifetime, PURGE_BATCH as i64], |r| r.get(0))?;
            rows.collect::<crate::sql::Result<_>>()?
        };
        for oid in orphans {
            remove_order(tx, tenant_id, oid)?;
        }
        // the demo's own organisation-level entries (no addresses: those are
        // on the profiles' entries); the operator's entries stay
        tx.execute("DELETE FROM events WHERE tenant_id=?1 AND actor=?2 AND profile_id IS NULL AND order_id IS NULL AND at < ?3", params![tenant_id, ACTOR, t - lifetime])?;
        Ok(n)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn() {
        assert_eq!(luhn_digit("7992739871"), '3');
        assert_eq!(luhn_digit("894400000000000001"), '9');
        for _ in 0..50 {
            let i = random_iccid("8999");
            assert_eq!(i.len(), 19);
            assert!(i.starts_with("8999") && i.bytes().all(|c| c.is_ascii_digit()));
            assert_eq!(luhn_digit(&i[..18]), i.chars().last().unwrap());
        }
    }

    #[test]
    fn codes() {
        let mid = util::generate_matching_id();
        assert_eq!(matching_id_of(&format!("LPA:1$smdp.example.com${mid}")), Some(mid.clone()));
        assert_eq!(matching_id_of(&format!(" lpa:1$smdp.example.com${mid}$$1 ")), Some(mid.clone()));
        assert_eq!(matching_id_of(&mid), Some(mid.clone()));
        assert_eq!(matching_id_of("LPA:1$smdp.example.com"), None);
        assert_eq!(matching_id_of("x' OR 1=1"), None);
    }
}
