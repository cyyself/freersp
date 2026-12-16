//! ES9+ (LPAd ↔ SM-DP+) over HTTPS/JSON, SGP.22 §5.6 / §6.5.
//!
//! Behaviour follows osmo-smdpp (`osmo-smdpp.py`), plus persistent sessions,
//! profile resolution through orders, and notification processing.
//!
//! Session state transitions are conditional updates inside IMMEDIATE
//! transactions (`... WHERE transaction_id = ? AND state IN (...)`), so
//! concurrent requests for one session cannot both succeed.

use crate::config::{Protection, SegmentationConfig};
use crate::db::{self, session_state as ss, state, Db};
use crate::error::ApiError;
use crate::inventory;
use crate::pki::ServerPki;
use crate::ratelimit::FailureLimiter;
use crate::util::{self, now};
use crate::Config;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsp_asn1::{bcd, pmo, signature_tlv, subject_key_identifier_tlv};
use rsp_crypto::bpp::{self, BppInput, Segmentation};
use rsp_crypto::cert::{eid_in_eum_range, verify_euicc_chain, Certificate, EuiccChainError};
use rsp_crypto::ecka::EphemeralKey;
use rsp_crypto::sig;
use crate::sql::{params, OptionalExtension};
use serde_json::{json, Map, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Shared state of the ES9+ service.
pub struct AppState {
    pub cfg: Arc<Config>,
    pub db: Arc<Db>,
    pub pki: Arc<ServerPki>,
    /// authenticateClient failures per IP.
    pub limiter: Arc<FailureLimiter>,
    /// initiateAuthentication requests per IP.
    pub init_limiter: Arc<FailureLimiter>,
    /// handleNotification requests per IP.
    pub notif_limiter: Arc<FailureLimiter>,
    /// getBoundProfilePackage and cancelSession requests per IP.
    pub bpp_limiter: Arc<FailureLimiter>,
    /// The test eSIM page's ES9+ (on the demo database) when its activation
    /// codes name this SM-DP+'s own address: see [`route`].
    pub demo: Option<Arc<AppState>>,
    /// Locks by transaction ID (striped), with `demo`: see [`AppState::transaction_lock`].
    transaction_locks: Arc<Vec<std::sync::Mutex<()>>>,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, db: Arc<Db>, pki: Arc<ServerPki>) -> AppState {
        let l = &cfg.limits;
        AppState {
            limiter: Arc::new(FailureLimiter::new(l.auth_failures_per_minute)),
            init_limiter: Arc::new(FailureLimiter::new(l.initiations_per_minute)),
            notif_limiter: Arc::new(FailureLimiter::new(l.initiations_per_minute.saturating_mul(4))),
            bpp_limiter: Arc::new(FailureLimiter::new(l.initiations_per_minute.saturating_mul(2))),
            cfg,
            db,
            pki,
            demo: None,
            transaction_locks: Arc::new((0..64).map(|_| std::sync::Mutex::new(())).collect()),
        }
    }

    /// With the test eSIM page on this address, the requests of one
    /// transaction are routed, handled and logged one at a time (on this
    /// server: the page has one), so that none goes to the database its
    /// session has just left.
    fn transaction_lock(&self, function: &str, body: &Value) -> Option<std::sync::MutexGuard<'_, ()>> {
        use std::hash::{Hash, Hasher};
        self.demo.as_ref()?;
        let tid = transaction_of(function, body)?;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        tid.hash(&mut h);
        let lock = &self.transaction_locks[(h.finish() % self.transaction_locks.len() as u64) as usize];
        Some(lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

pub const ES9_PREFIX: &str = "/gsma/rsp2/es9plus/";
const FUNCTIONS: &[&str] = &["initiateAuthentication", "authenticateClient", "getBoundProfilePackage", "handleNotification", "cancelSession"];

pub fn router(st: Arc<AppState>) -> Router {
    let mut r = Router::new();
    for f in FUNCTIONS {
        let name: &'static str = f;
        r = r.route(&format!("{ES9_PREFIX}{f}"), post(move |s: State<Arc<AppState>>, req: Request| es9_entry(s, name, req)));
    }
    r.with_state(st)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The source IP: the peer, or the forwarded address when the peer is a
/// trusted proxy: `X-Forwarded-For` read from the right (each proxy appends
/// the address it saw; client-supplied entries come before), skipping
/// trusted proxies, else `X-Real-IP`.  Entries are read one by one, so a
/// malformed client-supplied entry cannot hide the ones proxies appended.
pub fn client_ip(peer: Option<SocketAddr>, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer_ip = canonical_ip(peer.map(|p| p.ip()).unwrap_or(IpAddr::from([127, 0, 0, 1])));
    let is_trusted = |ip: IpAddr| trusted.iter().any(|t| canonical_ip(*t) == ip);
    if !is_trusted(peer_ip) {
        return peer_ip;
    }
    let mut last_trusted = None;
    for v in headers.get_all("x-forwarded-for").iter().rev() {
        for entry in v.as_bytes().rsplit(|b| *b == b',') {
            let Some(ip) = std::str::from_utf8(entry).ok().and_then(|s| s.trim().parse::<IpAddr>().ok()).map(canonical_ip) else {
                // not an address: nothing to the left of it can be believed
                return last_trusted.unwrap_or(peer_ip);
            };
            if !is_trusted(ip) {
                return ip;
            }
            last_trusted = Some(ip);
        }
    }
    if let Some(ip) = last_trusted {
        return ip;
    }
    if let Some(ip) = headers.get_all("x-real-ip").iter().next_back().and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse().ok()) {
        return canonical_ip(ip);
    }
    peer_ip
}

fn json_response(status: StatusCode, body: Option<Value>) -> Response {
    let mut resp = match body {
        Some(b) => (status, b.to_string()).into_response(),
        None => status.into_response(),
    };
    let h = resp.headers_mut();
    if status != StatusCode::NO_CONTENT {
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json;charset=UTF-8"));
    }
    h.insert("x-admin-protocol", HeaderValue::from_static("gsma/rsp/v2.1.0"));
    resp
}

fn error_response(e: &ApiError) -> Response {
    // like osmo-smdpp: function errors are HTTP 200 with a Failed header
    json_response(StatusCode::OK, Some(e.to_json()))
}

/// `application/json`, optionally with parameters such as `charset`.
fn is_json_content_type(v: &str) -> bool {
    v.split(';').next().map(|m| m.trim().eq_ignore_ascii_case("application/json")).unwrap_or(false)
}

/// `gsma/rsp/v2.<x>.<y>` (SGP.22 §6.5.1: major version 2 only).
fn is_supported_protocol(v: &str) -> bool {
    let Some(ver) = v.trim().strip_prefix("gsma/rsp/v") else { return false };
    let parts: Vec<&str> = ver.split('.').collect();
    parts.len() == 3 && parts[0] == "2" && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|c| c.is_ascii_digit()))
}

async fn es9_entry(State(st): State<Arc<AppState>>, function: &'static str, req: Request) -> Response {
    let started = std::time::Instant::now();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = client_ip(peer, req.headers(), &st.cfg.es9p.trusted_proxies);
    let ua = user_agent(req.headers());
    let reject = |st: &Arc<AppState>, e: ApiError| {
        let db = st.db.clone();
        let e2 = e.clone();
        let log = ReqLog { ua: ua.clone(), ..ReqLog::default() };
        async move {
            let _ = tokio::task::spawn_blocking(move || record_request(&db, function, ip, &log, Err(&e2), started)).await;
            error_response(&e)
        }
    };
    // SGP.22 §6.5.1: mandatory headers (error codes as in osmo-smdpp)
    let ct = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !is_json_content_type(ct) {
        return reject(&st, ApiError::new("1.2.1", "2.1", "Invalid Content-Type header")).await;
    }
    match req.headers().get("x-admin-protocol").and_then(|v| v.to_str().ok()) {
        Some(p) if is_supported_protocol(p) => {}
        _ => return reject(&st, ApiError::new("1.2.2", "2.1", "Unsupported X-Admin-Protocol version")).await,
    }
    let limit = st.cfg.limits.max_body_bytes;
    let body = match tokio::time::timeout(std::time::Duration::from_secs(30), axum::body::to_bytes(req.into_body(), limit)).await {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => return reject(&st, ApiError::new("1.3.1", "2.1", format!("Request body too large or unreadable (max {limit} bytes)"))).await,
        Err(_) => return reject(&st, ApiError::new("1.3.1", "2.1", "Request body not received in time")).await,
    };
    let value: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => return reject(&st, ApiError::new("1.3.1", "2.1", "Request body is not a JSON object")).await,
    };
    let st2 = st.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut log = ReqLog { ua, ..ReqLog::default() };
        let _one_at_a_time = st2.transaction_lock(function, &value);
        // (logged where it was handled: this SM-DP+'s database, or the test eSIM page's)
        let (to, r) = handle(&st2, function, &value, ip, &mut log);
        let name = if log.smds { format!("es11.{function}") } else { function.to_string() };
        record_request(&to.db, &name, ip, &log, r.as_ref().map(|_| ()), started);
        r
    })
    .await;
    match result {
        Ok(Ok(Some(mut out))) => {
            out.insert("header".into(), json!({"functionExecutionStatus": {"status": "Executed-Success"}}));
            json_response(StatusCode::OK, Some(Value::Object(out)))
        }
        Ok(Ok(None)) => json_response(StatusCode::NO_CONTENT, None),
        Ok(Err(e)) => {
            tracing::info!(%ip, function, "ES9+ {function} failed: {e}");
            error_response(&e)
        }
        Err(e) => {
            tracing::error!("ES9+ handler panicked: {e}");
            error_response(&ApiError::internal())
        }
    }
}

pub(crate) type Out = std::result::Result<Option<Map<String, Value>>, ApiError>;

/// What a request is about, filled in by the handlers for the request log.
#[derive(Debug, Default, Clone)]
pub struct ReqLog {
    pub tid: Option<String>,
    pub eid: Option<String>,
    pub mid_hash: Option<String>,
    pub order_id: Option<i64>,
    pub profile_id: Option<i64>,
    pub iccid: Option<String>,
    /// handled by the SM-DS (ES11)
    pub smds: bool,
    /// the request's User-Agent ([`user_agent`])
    pub ua: Option<String>,
}

impl ReqLog {
    fn fill_from_session(&mut self, s: &db::Session) {
        self.tid = Some(s.transaction_id.clone());
        self.eid = s.eid.clone();
        self.order_id = s.order_id;
        self.profile_id = s.profile_id;
        if self.mid_hash.is_none() {
            self.mid_hash = s.matching_id_hash.clone();
        }
    }
}

/// The User-Agent header as recorded: printable characters only, at most 200.
pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    let v = headers.get(header::USER_AGENT)?;
    let ua: String = String::from_utf8_lossy(v.as_bytes()).chars().filter(|c| !c.is_control()).take(200).collect();
    let ua = ua.trim();
    (!ua.is_empty()).then(|| ua.to_string())
}

/// Write one row to `es9p_requests` (never fails the request).
fn record_request(db: &Db, function: &str, ip: IpAddr, log: &ReqLog, result: std::result::Result<(), &ApiError>, started: std::time::Instant) {
    let (res, msg) = match result {
        Ok(()) => ("ok".to_string(), None),
        Err(e) => (format!("{} {}", e.subject_code, e.reason_code), Some(e.message.clone())),
    };
    let r = db.with(|c| {
        c.execute(
            "INSERT INTO es9p_requests(at, function, remote_addr, transaction_id, eid, matching_id_hash, order_id, profile_id, iccid, result, message, duration_ms, tenant_id, user_agent)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12, coalesce((SELECT tenant_id FROM profiles WHERE id = ?8), (SELECT tenant_id FROM orders WHERE id = ?7)), ?13)",
            params![
                now(), function, ip.to_string(), log.tid, log.eid, log.mid_hash, log.order_id, log.profile_id, log.iccid, res, msg,
                started.elapsed().as_millis() as i64, log.ua
            ],
        )?;
        Ok(())
    });
    if let Err(e) = r {
        tracing::warn!("request log: {e:#}");
    }
}

/// A refused download of a known order also goes into the order's history.
fn record_refusal(st: &AppState, function: &str, ip: IpAddr, log: &ReqLog, e: &ApiError) {
    let Some(order_id) = log.order_id else { return };
    let detail = format!(
        "{function} refused for EID {}: {} {} {} (session {}, from {ip})",
        log.eid.as_deref().unwrap_or("?"),
        e.subject_code,
        e.reason_code,
        e.message,
        log.tid.as_deref().unwrap_or("-")
    );
    let _ = st.db.with(|c| db::log_event(c, log.profile_id, Some(order_id), "es9p", "download-refused", &detail));
}

fn too_many() -> ApiError {
    ApiError::new("8.8", "3.8", "Refused: too many requests")
}

/// Dispatch one ES9+ function (blocking: DB + crypto).  Returns the
/// instance that handled it, whose database logs it: this one, or the test
/// eSIM page's ([`route`], after this instance's rate limits).
pub fn handle(st: &Arc<AppState>, function: &str, body: &Value, ip: IpAddr, log: &mut ReqLog) -> (Arc<AppState>, Out) {
    // the built-in SM-DS answers ES11 on the same paths (told apart by the
    // address the eUICC authenticates, and then by the transaction)
    if crate::smds::claims(st, function, body) {
        return (st.clone(), crate::smds::handle(st, function, body, ip, log));
    }
    let routed = || route(st, function, body).map(|(to, _)| to);
    match function {
        "initiateAuthentication" => {
            if st.init_limiter.try_acquire(ip).is_none() {
                tracing::warn!(%ip, "initiateAuthentication refused: rate limit");
                return (st.clone(), Err(too_many()));
            }
            (st.clone(), initiate_authentication(st, body, ip, log))
        }
        "authenticateClient" => {
            // reserve a failure slot up front so parallel guesses can't exceed the budget
            let Some(slot) = st.limiter.try_acquire(ip) else {
                tracing::warn!(%ip, "authenticateClient refused: too many failures from this address");
                return (st.clone(), Err(ApiError::matching_id_refused()));
            };
            let (to, r) = match routed() {
                Ok(to) => {
                    let r = authenticate_client(&to, body, ip, log);
                    (to, r)
                }
                Err(e) => (st.clone(), Err(e)),
            };
            if r.is_ok() {
                st.limiter.refund(ip, slot);
            }
            (to, r)
        }
        "getBoundProfilePackage" => {
            if st.bpp_limiter.try_acquire(ip).is_none() {
                tracing::warn!(%ip, "getBoundProfilePackage refused: rate limit");
                return (st.clone(), Err(too_many()));
            }
            let to = match routed() {
                Ok(to) => to,
                Err(e) => return (st.clone(), Err(e)),
            };
            let r = get_bound_profile_package(&to, body, log);
            if let Err(e) = &r {
                // a wrong confirmation code has its own cc-mismatch event
                if !(e.subject_code == "8.2.7" && e.reason_code == "3.8") {
                    record_refusal(&to, "getBoundProfilePackage", ip, log, e);
                }
            }
            (to, r)
        }
        "handleNotification" => {
            if st.notif_limiter.try_acquire(ip).is_none() {
                tracing::warn!(%ip, "handleNotification refused: rate limit");
                return (st.clone(), Err(too_many()));
            }
            match route(st, function, body) {
                Ok((to, r)) => {
                    let out = handle_notification(&to, body, ip, log, &r);
                    (to, out)
                }
                Err(e) => (st.clone(), Err(e)),
            }
        }
        "cancelSession" => {
            if st.bpp_limiter.try_acquire(ip).is_none() {
                return (st.clone(), Err(too_many()));
            }
            match routed() {
                Ok(to) => {
                    let r = cancel_session(&to, body, log);
                    (to, r)
                }
                Err(e) => (st.clone(), Err(e)),
            }
        }
        _ => (st.clone(), Err(ApiError::new("1.3.1", "2.1", "Unknown function"))),
    }
}

// ------------------------------------- test eSIM codes on this address

/// An initiateAuthentication is logged within this many seconds of its
/// session's start (and the clock may step back a little): its log is
/// found through the time index, from 60 seconds before.
pub(crate) const INITIATION_LOG_WINDOW: i64 = 300;

/// Which ES9+ handles a request when the test eSIM page's activation codes
/// name this SM-DP+'s own address ([`AppState::demo`]), and whether a
/// notification is ambiguous (recorded here, applied to neither database).
///
/// initiateAuthentication carries no matching ID, so every download starts
/// here.  At authenticateClient, the session moves to the demo database
/// ([`hand_over`]) when the matching ID names a demo code (and none of this
/// database's) and the response is signed over the session.  Its other
/// requests (getBoundProfilePackage, cancelSession, the installation
/// result) follow the transaction; the demo database keeps the transaction
/// IDs of the sessions of deleted profiles for a day.  Other notifications
/// go by what each database knows of the ICCID on that eUICC
/// ([`notification_route`]).
///
/// Requests are routed after this instance's rate limits (the demo's own
/// are for its own address), and those of one transaction one at a time
/// ([`AppState::transaction_lock`]).  The handler then checks everything as
/// usual.  A database that cannot be asked makes the request fail (to be
/// retried), not go to the other one.
fn route(st: &Arc<AppState>, function: &str, body: &Value) -> std::result::Result<(Arc<AppState>, Routed), ApiError> {
    let here = |to_demo: bool| Routed { to_demo, ..Routed::default() };
    let Some(demo) = &st.demo else { return Ok((st.clone(), Routed::default())) };
    let decide = || -> anyhow::Result<Routed> {
        let follows = |tid: &str| -> anyhow::Result<bool> { Ok(!has_session(st, tid)? && has_session(demo, tid)?) };
        Ok(match function {
            "authenticateClient" => match tid_field(body) {
                Ok(tid) if has_session(st, &tid)? => here(hand_over(st, demo, &tid, body)?),
                Ok(tid) => here(has_session(demo, &tid)?),
                Err(_) => here(false),
            },
            "getBoundProfilePackage" | "cancelSession" => match tid_field(body) {
                Ok(tid) => here(follows(&tid)?),
                Err(_) => here(false),
            },
            "handleNotification" => {
                let Ok(raw) = b64_field(body, "pendingNotification") else { return Ok(here(false)) };
                match rsp_asn1::PendingNotification::decode(&raw) {
                    Ok(rsp_asn1::PendingNotification::ProfileInstallationResult(pir)) => here(follows(&hex::encode_upper(&pir.data.transaction_id))?),
                    Ok(rsp_asn1::PendingNotification::Other(o)) => notification_route(st, demo, &o)?,
                    Err(_) => here(false),
                }
            }
            _ => here(false),
        })
    };
    match decide() {
        Ok(r) => Ok((if r.to_demo { demo.clone() } else { st.clone() }, r)),
        Err(e) => {
            tracing::warn!(function, "ES9+ {function}: which database? {e:#}");
            Err(ApiError::internal())
        }
    }
}

/// Where [`route`] sends a request.
#[derive(Default)]
struct Routed {
    /// to the demo's instance
    to_demo: bool,
    /// a notification that both databases hold copies for: recorded, applied to neither
    ambiguous: bool,
    /// the other database's sequence watermark for the notification's
    /// (EID, ICCID): what is not newer is stale here too
    other_watermark: Option<i64>,
}

/// The transaction a request belongs to, when the test eSIM page shares
/// this address: its requests are handled one at a time, so that none
/// is routed to a database the session has just left.
fn transaction_of(function: &str, body: &Value) -> Option<String> {
    match function {
        "authenticateClient" | "getBoundProfilePackage" | "cancelSession" => tid_field(body).ok(),
        "handleNotification" => match rsp_asn1::PendingNotification::decode(&b64_field(body, "pendingNotification").ok()?) {
            Ok(rsp_asn1::PendingNotification::ProfileInstallationResult(pir)) => Some(hex::encode_upper(&pir.data.transaction_id)),
            _ => None,
        },
        _ => None,
    }
}

fn has_session(st: &AppState, tid: &str) -> anyhow::Result<bool> {
    st.db.with(|c| Ok(c.query_row("SELECT 1 FROM sessions WHERE transaction_id=?1", [tid], |_| Ok(())).optional()?.is_some()))
}

/// Move a session of this database to the demo database when the matching
/// ID names one of the demo's codes and none of this database's (which come
/// first), and the response is signed by an eUICC over this session (its
/// transaction ID, challenge and address: [`verify_client`]).
fn hand_over(st: &AppState, demo: &AppState, tid: &str, body: &Value) -> anyhow::Result<bool> {
    let Ok(der) = b64_field(body, "authenticateServerResponse") else { return Ok(false) };
    let Ok(rsp_asn1::AuthenticateServerResponse::Ok(ok)) = rsp_asn1::AuthenticateServerResponse::decode(&der) else { return Ok(false) };
    let Some(mid) = ok.euicc_signed1.ctx_params1.matching_id.as_deref().filter(|m| util::is_valid_matching_id(m)) else { return Ok(false) };
    if st.db.with(|c| db::get_order_by_mid(c, mid))?.is_some() {
        return Ok(false);
    }
    let Some(order) = demo.db.with(|c| db::get_order_by_mid(c, mid))? else { return Ok(false) };
    let Some(s) = st.db.with(|c| db::get_session(c, tid))? else { return Ok(false) };
    if !is_live(st, &s, &[ss::INITIATED]) {
        return Ok(false);
    }
    // a response refused here is refused by this database's handler too
    // (the same checks), and the session stays
    let verified = verify_client(st, tid, &s.ci_pkid, &s.server_challenge, &ok, &st.cfg.smdp_address, ApiError::internal(), &mut ReqLog::default());
    if verified.is_err() {
        return Ok(false);
    }
    move_session(st, demo, &s, &order, &util::mid_hash(mid))
}

/// Move a session that is still `initiated`, with the request log of its
/// initiateAuthentication, from `from` to `to`, bound to `to`'s `order`
/// (whose deletion then waits for the download).  Copied first, then taken
/// out of `from` (conditionally, in one transaction): never lost, and in use
/// in one database only (requests go to `from` while it has the session).
/// A copy left by a crash in between is the same session, used if the move
/// is tried again, or expires.  Returns whether `to` has it now.
fn move_session(from: &AppState, to: &AppState, s: &db::Session, order: &db::Order, mid_hash: &str) -> anyhow::Result<bool> {
    let tid = s.transaction_id.as_str();
    let window = || params![s.created_at - 60, s.created_at + INITIATION_LOG_WINDOW, tid];
    let reqs = from.db.with(|c| {
        let mut q = c.prepare(&format!("SELECT {} FROM es9p_requests WHERE at BETWEEN ?1 AND ?2 AND transaction_id=?3 ORDER BY id", db::ES9_REQUEST_COLS))?;
        Ok(q.query_map(window(), db::Es9Request::from_row)?.collect::<crate::sql::Result<Vec<_>>>()?)
    })?;
    to.db.tx(|tx| -> anyhow::Result<()> {
        // (a copy left by an interrupted move: its log is copied again)
        match tx.query_row("SELECT state FROM sessions WHERE transaction_id=?1", [tid], |r| r.get::<_, String>(0)).optional()? {
            Some(state) if state == ss::INITIATED => {
                tx.execute("DELETE FROM es9p_requests WHERE at BETWEEN ?1 AND ?2 AND transaction_id=?3", window())?;
            }
            Some(_) => return Ok(()),
            None => {
                tx.execute(
                    "INSERT INTO sessions(transaction_id, state, remote_addr, credential, ci_pkid, server_challenge, created_at, updated_at, error, user_agent, order_id, tenant_id, matching_id_hash)
                     VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                    params![tid, ss::INITIATED, s.remote_addr, s.credential, s.ci_pkid, s.server_challenge, s.created_at, s.updated_at, s.error, s.user_agent, order.id, order.tenant_id, mid_hash],
                )?;
            }
        }
        // the order's (deleted with it); no profile id: it would be another database's
        for r in &reqs {
            tx.execute(
                "INSERT INTO es9p_requests(at, function, remote_addr, transaction_id, eid, matching_id_hash, result, message, duration_ms, user_agent, order_id, tenant_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![r.at, r.function, r.remote_addr, r.transaction_id, r.eid, mid_hash, r.result, r.message, r.duration_ms, r.user_agent, order.id, order.tenant_id],
            )?;
        }
        Ok(())
    })?;
    let taken = from.db.tx(|tx| -> anyhow::Result<bool> {
        if tx.execute("DELETE FROM sessions WHERE transaction_id=?1 AND state=?2", params![tid, ss::INITIATED])? != 1 {
            return Ok(false);
        }
        for r in &reqs {
            tx.execute("DELETE FROM es9p_requests WHERE id=?1", [r.id])?;
        }
        Ok(true)
    })?;
    if taken {
        tracing::info!(tid, "download handed over to the test eSIM page's database");
        return Ok(true);
    }
    // not taken here: it changed state here (it stays: the copy, unused,
    // goes), or it was moved by an earlier attempt (it is the demo's)
    if has_session(from, tid)? {
        to.db.tx(|tx| -> anyhow::Result<()> {
            if tx.execute("DELETE FROM sessions WHERE transaction_id=?1 AND state=?2", params![tid, ss::INITIATED])? == 1 {
                tx.execute("DELETE FROM es9p_requests WHERE at BETWEEN ?1 AND ?2 AND transaction_id=?3", window())?;
            }
            Ok(())
        })?;
        return Ok(false);
    }
    has_session(to, tid)
}

/// Where a notification other than an installation result goes: the
/// database that knows its ICCID on that eUICC better ([`knows`]), this one
/// when both know it as well.  As with two copies in one database
/// (`inventory::notification_profile`), it is ambiguous (applied to
/// neither) when both databases delivered a copy to that eUICC, or when the
/// one delivered copy is unconfirmed and the other database has a history
/// there: the eUICC's signature names the card, not the copy.
fn notification_route(st: &AppState, demo: &AppState, o: &rsp_asn1::OtherSignedNotification) -> anyhow::Result<Routed> {
    let Ok(Some(iccid)) = notification_iccid(&o.tbs) else { return Ok(Routed::default()) };
    let eid = Certificate::from_der(&o.euicc_certificate).ok().and_then(|c| c.subject_serial_number).map(|e| e.to_ascii_uppercase());
    let Some(eid) = eid.filter(|e| bcd::is_valid_eid(e)) else { return Ok(Routed::default()) };
    let (m, d) = (knows(st, &iccid, &eid)?, knows(demo, &iccid, &eid)?);
    let ambiguous = (m >= 3 && d >= 3) || (m.max(d) == 3 && m.min(d) >= 1);
    let to_demo = !ambiguous && d > m;
    let other = if to_demo { st } else { demo };
    let other_watermark = other.db.with(|c| inventory::pair_watermark(c, &eid, &iccid))?;
    Ok(Routed { to_demo, ambiguous, other_watermark })
}

/// What a database knows of an ICCID on an eUICC: 4, a copy installed
/// there; 3, a copy delivered to it, not confirmed (downloaded, or retired
/// with its binding); 2, a copy reserved for it; 1, only its history (a
/// failed copy, or the sequence numbers applied, which outlive a deletion);
/// 0, nothing.
fn knows(st: &AppState, iccid: &str, eid: &str) -> anyhow::Result<u8> {
    let list = |states: &[&str]| states.iter().map(|s| format!("'{s}'")).collect::<Vec<_>>().join(",");
    let tiers = [(4, list(state::ON_EUICC)), (3, list(&[state::DOWNLOADED, state::RETIRED])), (2, list(&[state::RESERVED]))];
    st.db.with(|c| {
        let copy = |cond: &str| -> anyhow::Result<bool> {
            Ok(c.query_row(&format!("SELECT 1 FROM profiles WHERE iccid=?1 AND eid=?2{cond} LIMIT 1"), params![iccid, eid], |_| Ok(())).optional()?.is_some())
        };
        for (tier, states) in &tiers {
            if copy(&format!(" AND state IN ({states})"))? {
                return Ok(*tier);
            }
        }
        Ok(u8::from(copy("")? || c.query_row("SELECT 1 FROM notification_seq WHERE eid=?1 AND iccid=?2", params![eid, iccid], |_| Ok(())).optional()?.is_some()))
    })
}

// ----------------------------------------------------------------- helpers

pub(crate) fn field<'a>(v: &'a Value, name: &str) -> std::result::Result<&'a str, ApiError> {
    match v.get(name) {
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(ApiError::invalid_param(name)),
        None => Err(ApiError::missing_param(name)),
    }
}

pub(crate) fn b64_field(v: &Value, name: &str) -> std::result::Result<Vec<u8>, ApiError> {
    B64.decode(field(v, name)?.as_bytes()).map_err(|_| ApiError::invalid_param(name))
}

pub(crate) fn tid_field(v: &Value) -> std::result::Result<String, ApiError> {
    let t = field(v, "transactionId")?;
    if t.is_empty() || t.len() > 32 || t.len() % 2 != 0 || !t.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::invalid_param("transactionId"));
    }
    Ok(t.to_ascii_uppercase())
}

pub(crate) fn b64(d: &[u8]) -> Value {
    Value::String(B64.encode(d))
}

/// A session is live while it is used within the timeout, but at most four
/// timeouts after it began (re-requesting the BPP cannot keep it forever).
fn is_live(st: &AppState, s: &db::Session, states: &[&str]) -> bool {
    let t = now();
    states.contains(&s.state.as_str()) && s.updated_at + st.cfg.session_timeout >= t && s.created_at + 4 * st.cfg.session_timeout >= t
}

/// An active, unexpired session (read outside a transaction; every state
/// change re-checks it inside its transaction).
fn active_session(st: &AppState, tid: &str, states: &[&str]) -> std::result::Result<db::Session, ApiError> {
    let s = st.db.with(|c| db::get_session(c, tid))?.ok_or_else(ApiError::unknown_transaction)?;
    if !is_live(st, &s, states) {
        return Err(ApiError::unknown_transaction());
    }
    Ok(s)
}

/// Mark a session failed if it is still in one of `from`.
fn fail_session_tx(c: &crate::sql::Connection, tid: &str, error: &str, from: &[&str]) -> anyhow::Result<bool> {
    let placeholders = (0..from.len()).map(|i| format!("?{}", i + 5)).collect::<Vec<_>>().join(",");
    let mut args: Vec<crate::sql::Value> = vec![ss::FAILED.to_string().into(), error.to_string().into(), now().into(), tid.to_string().into()];
    args.extend(from.iter().map(|s| crate::sql::Value::from(s.to_string())));
    let n = c.execute(
        &format!("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, error=?2, updated_at=?3 WHERE transaction_id=?4 AND state IN ({placeholders})"),
        crate::sql::params_from_iter(args),
    )?;
    Ok(n == 1)
}

/// Record an error text on a session without extending its lifetime.
fn note_session_error(st: &AppState, tid: &str, error: &str) {
    let _ = st.db.with(|c| {
        c.execute("UPDATE sessions SET error=?1 WHERE transaction_id=?2", params![error, tid])?;
        Ok(())
    });
}

fn chain_error(e: EuiccChainError) -> ApiError {
    tracing::info!("eUICC certificate chain rejected: {e}");
    match e {
        EuiccChainError::Eum(_) => ApiError::new("8.1.2", "6.1", "Verification failed (EUM certificate)"),
        EuiccChainError::Euicc(_) => ApiError::new("8.1.3", "6.1", "Verification failed (certificate chain)"),
        EuiccChainError::EumExpired => ApiError::new("8.1.2", "6.3", "Expired"),
        EuiccChainError::EuiccExpired => ApiError::new("8.1.3", "6.3", "Expired"),
    }
}

// ------------------------------------------------- initiateAuthentication

fn initiate_authentication(st: &AppState, body: &Value, ip: IpAddr, log: &mut ReqLog) -> Out {
    // the received address must equal our own, case-insensitively
    let addr = field(body, "smdpAddress")?;
    if !addr.eq_ignore_ascii_case(&st.cfg.smdp_address) {
        return Err(ApiError::new("8.8.1", "3.8", "Invalid SM-DP+ Address"));
    }
    let challenge: [u8; 16] = b64_field(body, "euiccChallenge")?.try_into().map_err(|_| ApiError::invalid_param("euiccChallenge"))?;
    let info1 = rsp_asn1::EuiccInfo1::decode(&b64_field(body, "euiccInfo1")?).map_err(|_| ApiError::invalid_param("euiccInfo1"))?;
    // our DPauth must chain to a CI the eUICC can verify, and the eUICC must
    // be able to sign with a chain to the same CI (one credential set per CI)
    let cred = st
        .pki
        .select(&info1.ci_pkid_list_for_signing, &info1.ci_pkid_list_for_verification)
        .map_err(|e| match e {
            crate::pki::SelectError::NoVerificationChain => ApiError::new(
                "8.8.4",
                "3.7",
                "The SM-DP+ has no CERT.DPauth.SIG which chains to one of the eSIM CA Root CA Certificate with a Public Key supported by the eUICC",
            ),
            crate::pki::SelectError::NoSigningCi => ApiError::new("8.8.2", "3.1", "None of the proposed Public Key Identifiers is supported by the SM-DP+"),
        })?;

    let tid_bytes: [u8; 16] = rsp_crypto::random_bytes();
    let tid = hex::encode_upper(tid_bytes);
    log.tid = Some(tid.clone());
    let server_challenge: [u8; 16] = rsp_crypto::random_bytes();
    let ss1 = rsp_asn1::ServerSigned1 {
        transaction_id: tid_bytes.to_vec(),
        euicc_challenge: challenge,
        server_address: st.cfg.smdp_address.clone(),
        server_challenge,
    }
    .encode();
    let sig1 = cred.dpauth_key.sign(&ss1);
    let t = now();
    st.db.with(|c| {
        c.execute(
            "INSERT INTO sessions(transaction_id, state, remote_addr, credential, ci_pkid, server_challenge, created_at, updated_at, user_agent) VALUES (?1,?2,?3,?4,?5,?6,?7,?7,?8)",
            params![tid, ss::INITIATED, ip.to_string(), cred.name, cred.ci_ski, server_challenge.to_vec(), t, log.ua],
        )?;
        Ok(())
    })?;
    tracing::info!(%ip, tid, credential = cred.name, "initiateAuthentication");
    let mut out = Map::new();
    out.insert("transactionId".into(), Value::String(tid));
    out.insert("serverSigned1".into(), b64(&ss1));
    out.insert("serverSignature1".into(), b64(&signature_tlv(&sig1)));
    out.insert("euiccCiPKIdToBeUsed".into(), b64(&subject_key_identifier_tlv(&cred.ci_ski)));
    out.insert("serverCertificate".into(), b64(&cred.dpauth.der));
    Ok(Some(out))
}

// ------------------------------------------------------ authenticateClient

fn authenticate_client(st: &AppState, body: &Value, ip: IpAddr, log: &mut ReqLog) -> Out {
    let tid = tid_field(body)?;
    log.tid = Some(tid.clone());
    let asr_der = b64_field(body, "authenticateServerResponse")?;
    let asr = rsp_asn1::AuthenticateServerResponse::decode(&asr_der).map_err(|_| ApiError::invalid_param("authenticateServerResponse"))?;
    let session = active_session(st, &tid, &[ss::INITIATED])?;
    let ok = match asr {
        rsp_asn1::AuthenticateServerResponse::Ok(ok) => ok,
        rsp_asn1::AuthenticateServerResponse::Error { code, transaction_id } => {
            if hex::encode_upper(&transaction_id) == tid {
                let _ = st.db.with(|c| fail_session_tx(c, &tid, &format!("eUICC authenticateServer error {code}"), &[ss::INITIATED]));
            }
            return Err(ApiError::euicc_verification(&format!("eUICC reported authenticateResponseError {code}")));
        }
    };
    // the matching ID names the order, even if the eUICC is refused later
    if let Some(mid) = ok.euicc_signed1.ctx_params1.matching_id.as_deref().filter(|m| !m.is_empty()) {
        log.mid_hash = Some(util::mid_hash(mid));
        log.order_id = st.db.with(|c| db::get_order_by_mid(c, mid)).ok().flatten().map(|o| o.id);
    }
    let r = authenticate_client_ok(st, &tid, &session, &ok, ip, log);
    if let Err(e) = &r {
        let _ = st.db.with(|c| {
            fail_session_tx(c, &tid, &e.to_string(), &[ss::INITIATED])?;
            // the order (named by the matching ID) and its tenant see the failed attempt;
            // the EID only once the eUICC was verified
            if let Some(oid) = log.order_id {
                c.execute(
                    "UPDATE sessions SET order_id=coalesce(order_id, ?1), tenant_id=coalesce(tenant_id, (SELECT tenant_id FROM orders WHERE id=?1)), eid=coalesce(eid, ?2), matching_id_hash=coalesce(matching_id_hash, ?3) WHERE transaction_id=?4",
                    params![oid, log.eid, log.mid_hash, tid],
                )?;
            }
            Ok(())
        });
    }
    r
}

/// The checks of an AuthenticateServerResponse common to ES9+ and ES11:
/// transaction, eUICC chain to the CI chosen for the session, eUICC
/// signature, EID, server challenge and the server address the eUICC
/// authenticated (`address`, refused with `wrong_address`).  Returns the EID.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_client(st: &AppState, tid: &str, ci_pkid: &[u8], server_challenge: &[u8], ok: &rsp_asn1::AuthenticateResponseOk, address: &str, wrong_address: ApiError, log: &mut ReqLog) -> std::result::Result<String, ApiError> {
    let es1 = &ok.euicc_signed1;
    if hex::encode_upper(&es1.transaction_id) != tid {
        return Err(ApiError::new("8.10.1", "3.9", "The signed transactionId != outer transactionId"));
    }
    let euicc = Certificate::from_der(&ok.euicc_certificate).map_err(|_| ApiError::new("8.1.3", "6.1", "Verification failed (eUICC certificate)"))?;
    let eum = Certificate::from_der(&ok.eum_certificate).map_err(|_| ApiError::new("8.1.2", "6.1", "Verification failed (EUM certificate)"))?;
    // the root of the eUICC chain must be the CI we told the eUICC to use
    if eum.authority_key_id.as_deref() != Some(ci_pkid) {
        return Err(ApiError::new("8.11.1", "3.9", "Unknown"));
    }
    let ci = st.pki.ci_by_ski(ci_pkid).ok_or_else(ApiError::internal)?;
    verify_euicc_chain(&euicc, &eum, ci, st.cfg.pki.enforce_euicc_cert_validity, now() as u64).map_err(chain_error)?;
    let key = euicc.p256_key().map_err(|_| ApiError::new("8.1.3", "6.1", "Verification failed (unsupported eUICC key)"))?;
    if !sig::verify_raw(key, &ok.euicc_signature1, &ok.euicc_signed1_raw) {
        return Err(ApiError::euicc_verification("euiccSignature1 over euiccSigned1"));
    }
    let eid = euicc.subject_serial_number.clone().unwrap_or_default().to_ascii_uppercase();
    if !bcd::is_valid_eid(&eid) {
        return Err(ApiError::new("8.1.3", "6.1", "Verification failed (no EID in eUICC certificate)"));
    }
    if !eid_in_eum_range(&eid, &eum) {
        return Err(ApiError::new("8.1.4", "6.1", "EID is not within the permitted range of the EUM certificate"));
    }
    log.eid = Some(eid.clone());
    if !rsp_crypto::ct_eq(&es1.server_challenge, server_challenge) {
        return Err(ApiError::euicc_verification("serverChallenge"));
    }
    // the eUICC signed the address it authenticated; it must be ours
    if !es1.server_address.eq_ignore_ascii_case(address) {
        return Err(wrong_address);
    }
    Ok(eid)
}

fn authenticate_client_ok(st: &AppState, tid: &str, session: &db::Session, ok: &rsp_asn1::AuthenticateResponseOk, ip: IpAddr, log: &mut ReqLog) -> Out {
    let eid = verify_client(st, tid, &session.ci_pkid, &session.server_challenge, ok, &st.cfg.smdp_address, ApiError::new("8.8.1", "3.8", "Invalid SM-DP+ Address"), log)?;
    let es1 = &ok.euicc_signed1;
    let cred = st.pki.credential(&session.credential).ok_or_else(ApiError::internal)?;
    let mid = es1.ctx_params1.matching_id.clone();
    let mid_hash = mid.as_deref().map(util::mid_hash);
    let tid_bytes = hex::decode(tid).map_err(|_| ApiError::invalid_param("transactionId"))?;
    let cfg = &st.cfg;

    let result = st.db.tx(|tx| -> std::result::Result<Map<String, Value>, ApiError> {
        // claim the session first: a concurrent authenticateClient for the same
        // transaction finds it no longer `initiated` and rolls back
        let claimed = tx.execute(
            "UPDATE sessions SET state=?1, updated_at=?2 WHERE transaction_id=?3 AND state=?4 AND updated_at >= ?5",
            params![ss::AUTHENTICATED, now(), tid, ss::INITIATED, now() - cfg.session_timeout],
        )?;
        if claimed != 1 {
            return Err(ApiError::unknown_transaction());
        }
        let default_tenant = cfg.portal.enabled.then_some(crate::tenancy::DEFAULT_TENANT);
        let res = inventory::resolve_and_reserve(tx, &eid, mid.as_deref(), cfg.default_smdp_lookup, cfg.smds.enabled, default_tenant, cfg.limits.confirmation_code_retries, tid)?;
        let p = &res.profile;
        let metadata = rsp_asn1::StoreMetadataRequest {
            iccid: bcd::iccid_to_bcd(&p.iccid).map_err(|_| ApiError::internal())?,
            service_provider_name: p.spn.clone().unwrap_or_else(|| cfg.default_spn.clone()),
            profile_name: p.name.clone().unwrap_or_else(|| p.iccid.clone()),
            icon_type: None,
            icon: None,
            profile_class: Some(cfg.profile_class_value()),
            // request install, enable, disable and delete notifications to us
            notification_configuration_info: [pmo::INSTALL, pmo::ENABLE, pmo::DISABLE, pmo::DELETE]
                .iter()
                .map(|&op| rsp_asn1::NotificationConfig { operation: op, address: cfg.smdp_address.clone() })
                .collect(),
            profile_owner: None,
            profile_policy_rules: None,
        }
        .encode();
        let smdp_signed2 = rsp_asn1::SmdpSigned2 { transaction_id: tid_bytes.clone(), cc_required: res.order.cc_required, bpp_euicc_otpk: None }.encode();
        // smdpSignature2 covers smdpSigned2 || euiccSignature1 exactly as the eUICC sent it
        let mut to_sign = smdp_signed2.clone();
        to_sign.extend_from_slice(&ok.euicc_signature1_raw);
        let sig2 = signature_tlv(&cred.dppb_key.sign(&to_sign));
        tx.execute(
            "UPDATE sessions SET eid=?1, order_id=?2, profile_id=?3, euicc_cert=?4, eum_cert=?5, matching_id_hash=?6, profile_metadata=?7, smdp_signature2=?8, cc_required=?9, tenant_id=?10,
                 binding_gen=(SELECT binding_gen FROM profiles WHERE id=?3) WHERE transaction_id=?11",
            params![eid, res.order.id, p.id, ok.euicc_certificate, ok.eum_certificate, mid_hash, metadata, sig2, res.order.cc_required as i64, res.order.tenant_id, tid],
        )?;
        tracing::info!(%ip, tid, eid, order = res.order.id, iccid = p.iccid, retry = res.retry, "authenticateClient: profile reserved");
        log.order_id = Some(res.order.id);
        log.profile_id = Some(p.id);
        log.iccid = Some(p.iccid.clone());
        let mut out = Map::new();
        out.insert("transactionId".into(), Value::String(tid.to_string()));
        out.insert("profileMetadata".into(), b64(&metadata));
        out.insert("smdpSigned2".into(), b64(&smdp_signed2));
        out.insert("smdpSignature2".into(), b64(&sig2));
        out.insert("smdpCertificate".into(), b64(&cred.dppb.der));
        Ok(out)
    });
    match result {
        Ok(out) => Ok(Some(out)),
        Err(e) => {
            tracing::warn!(%ip, tid, eid, matching_id = mid.as_deref().map(util::mid_tag).unwrap_or_else(|| "(empty)".into()), "download refused: {e}");
            record_refusal(st, "authenticateClient", ip, log, &e);
            Err(e)
        }
    }
}

// -------------------------------------------------- getBoundProfilePackage

fn download_error_name(c: i64) -> &'static str {
    match c {
        1 => "invalidCertificate",
        2 => "invalidSignature",
        3 => "unsupportedCurve",
        4 => "noSessionContext",
        5 => "invalidTransactionId",
        _ => "undefinedError",
    }
}

/// Inputs for building a BPP, read in a short transaction.
struct BppJob {
    profile_id: i64,
    iccid: String,
    profile_state: String,
    order_id: i64,
    tenant_id: i64,
    upp_stored: Vec<u8>,
    /// the tenant's wrapped data key (encryption at rest)
    dek_wrapped: Option<Vec<u8>>,
    /// a tenant upload: re-checked against the current policy before delivery
    policy_tenant: Option<crate::tenancy::Tenant>,
}

fn get_bound_profile_package(st: &AppState, body: &Value, log: &mut ReqLog) -> Out {
    let tid = tid_field(body)?;
    log.tid = Some(tid.clone());
    let pdr_der = b64_field(body, "prepareDownloadResponse")?;
    let pdr = rsp_asn1::PrepareDownloadResponse::decode(&pdr_der).map_err(|_| ApiError::invalid_param("prepareDownloadResponse"))?;
    let live = [ss::AUTHENTICATED, ss::BPP_SENT];
    let session = active_session(st, &tid, &live)?;
    log.fill_from_session(&session);
    let (signed_raw, signed, signature) = match pdr {
        rsp_asn1::PrepareDownloadResponse::Ok { euicc_signed2_raw, euicc_signed2, euicc_signature2 } => (euicc_signed2_raw, euicc_signed2, euicc_signature2),
        rsp_asn1::PrepareDownloadResponse::Error { code, transaction_id } => {
            let msg = format!("eUICC PrepareDownload error: {}", download_error_name(code));
            if hex::encode_upper(&transaction_id) == tid {
                note_session_error(st, &tid, &msg);
            }
            return Err(ApiError::euicc_verification(&msg));
        }
    };
    let euicc = Certificate::from_der(session.euicc_cert.as_deref().unwrap_or_default()).map_err(|_| ApiError::internal())?;
    let mut data = signed_raw.clone();
    data.extend_from_slice(session.smdp_signature2.as_deref().unwrap_or_default());
    if !sig::verify_raw(euicc.p256_key().map_err(|_| ApiError::internal())?, &signature, &data) {
        return Err(ApiError::new("8.1", "6.1", "eUICC signature is invalid"));
    }
    let tid_bytes = hex::decode(&tid).map_err(|_| ApiError::invalid_param("transactionId"))?;
    if signed.transaction_id != tid_bytes {
        return Err(ApiError::new("8.10.1", "3.9", "The signed transactionId != outer transactionId"));
    }
    let cfg = &st.cfg;
    let retries = cfg.limits.confirmation_code_retries;
    let order_id = session.order_id.ok_or_else(ApiError::internal)?;
    let profile_id = session.profile_id.ok_or_else(ApiError::internal)?;
    let session_eid = session.eid.clone().ok_or_else(ApiError::internal)?;

    // confirmation code: checked and counted in its own committed transaction
    if session.cc_required {
        let outcome = st.db.tx(|tx| -> std::result::Result<std::result::Result<(), ApiError>, ApiError> {
            let s = db::get_session(tx, &tid)?.ok_or_else(ApiError::unknown_transaction)?;
            if !is_live(st, &s, &live) {
                return Ok(Err(ApiError::unknown_transaction()));
            }
            let order = db::get_order(tx, order_id)?.ok_or_else(ApiError::internal)?;
            let lock = |tx: &crate::sql::Connection| -> std::result::Result<std::result::Result<(), ApiError>, ApiError> {
                fail_session_tx(tx, &tid, "confirmation code retries exceeded", &live)?;
                inventory::release_profile(tx, profile_id, &tid, Some(&session_eid), Some(order_id), "confirmation code retries exceeded", "es9p")?;
                Ok(Err(ApiError::new("8.2.7", "6.4", "Maximum number of retries exceeded")))
            };
            if order.cc_failures >= retries {
                return lock(tx);
            }
            let Some(h) = signed.hash_cc else {
                return Ok(Err(ApiError::new("8.2.7", "2.2", "Confirmation Code is missing")));
            };
            let stored = hex::decode(order.confirmation_code_hash.as_deref().unwrap_or_default()).map_err(|_| ApiError::internal())?;
            let expected = rsp_crypto::sha256(&[&stored, &tid_bytes]);
            if rsp_crypto::ct_eq(&expected, &h) {
                if order.cc_failures > 0 {
                    tx.execute("UPDATE orders SET cc_failures = 0 WHERE id = ?1", [order_id])?;
                }
                return Ok(Ok(()));
            }
            tx.execute("UPDATE orders SET cc_failures = cc_failures + 1 WHERE id = ?1", [order_id])?;
            db::log_event(tx, Some(profile_id), Some(order_id), "es9p", "cc-mismatch", &format!("wrong confirmation code (session {tid})"))?;
            if order.cc_failures + 1 >= retries {
                return lock(tx);
            }
            Ok(Err(ApiError::new("8.2.7", "3.8", "Refused")))
        })?;
        outcome?;
    }

    // phase 1: checks and inputs, short transaction
    let job = st.db.tx(|tx| -> std::result::Result<BppJob, ApiError> {
        let s = db::get_session(tx, &tid)?.ok_or_else(ApiError::unknown_transaction)?;
        if !is_live(st, &s, &live) || s.profile_id != Some(profile_id) {
            return Err(ApiError::unknown_transaction());
        }
        let order = db::get_order(tx, order_id)?.ok_or_else(ApiError::internal)?;
        if order.revoked_at.is_some() {
            return Err(ApiError::matching_id_refused());
        }
        if order.expires_at.map(|e| e <= now()).unwrap_or(false) {
            return Err(ApiError::order_expired());
        }
        let p = db::get_profile(tx, profile_id)?.ok_or_else(ApiError::internal)?;
        if !(p.state == state::RESERVED || p.state == state::DOWNLOADED) || p.eid.as_deref() != Some(session_eid.as_str()) {
            return Err(ApiError::new("8.2", "3.7", "BPP is not available for a new binding"));
        }
        // a first issuance must still fit the monthly quota (checked again when committed)
        crate::tenancy::check_download_allowed(tx, order.tenant_id, p.state == state::RESERVED)?;
        let (upp_stored, dek_wrapped) = db::profile_upp(tx, profile_id)?;
        let tenant_upload: bool = tx.query_row("SELECT tenant_upload FROM profiles WHERE id=?1", [profile_id], |r| r.get::<_, i64>(0))? != 0;
        let policy_tenant = if tenant_upload { crate::tenancy::get_tenant(tx, p.tenant_id)? } else { None };
        Ok(BppJob { profile_id, iccid: p.iccid, profile_state: p.state, order_id, tenant_id: p.tenant_id, upp_stored, dek_wrapped, policy_tenant })
    });
    let job = match job {
        Ok(j) => j,
        Err(e) => {
            note_session_error(st, &tid, &e.to_string());
            return Err(e);
        }
    };

    // phase 2: build the BPP without holding the database
    // keep the one-time key on a retry with the same otPK.EUICC.ECKA
    let ot = match (&session.smdp_ot_sk, &session.euicc_otpk) {
        (Some(sk), Some(pk)) if pk == &signed.euicc_otpk => EphemeralKey::from_bytes(sk).map_err(|_| ApiError::internal())?,
        _ => EphemeralKey::generate(),
    };
    let shared = ot.agree(&signed.euicc_otpk).map_err(|_| ApiError::new("8.1", "6.1", "Verification failed (otPK.EUICC.ECKA)"))?;
    let upp = st.db.keys.open(job.dek_wrapped.as_deref(), job.tenant_id, &job.iccid, &job.upp_stored).map_err(|e| {
        tracing::error!(tid, "UPP of {} unreadable: {e:#}", job.iccid);
        ApiError::internal()
    })?;
    // grants may have been withdrawn since the upload (IMSI ranges, applets)
    if let Some(t) = &job.policy_tenant {
        if let Err(e) = crate::tenancy::check_upp(&cfg.upp_policy(), t, &upp) {
            tracing::warn!(tid, iccid = job.iccid, tenant = t.slug, "BPP refused, profile no longer allowed: {e:#}");
            let _ = st.db.with(|c| db::log_event(c, Some(job.profile_id), Some(job.order_id), "es9p", "warning", &format!("delivery refused: {e:#}")));
            return Err(ApiError::no_profile_available("the profile no longer meets the platform's upload policy"));
        }
    }
    let ppk = (cfg.bpp.protection == Protection::Ppk).then(bpp::random_ppk);
    let eid_bin = hex::decode(&session_eid).map_err(|_| ApiError::internal())?;
    let smdp_otpk = ot.public_point();
    let metadata = session.profile_metadata.clone().unwrap_or_default();
    let input = BppInput {
        transaction_id: &tid_bytes,
        host_id: cfg.bpp.host_id.as_bytes(),
        eid: &eid_bin,
        smdp_otpk: &smdp_otpk,
        euicc_otpk: &signed.euicc_otpk,
        shared_secret: &shared,
        store_metadata_request: &metadata,
        upp: &upp,
        ppk: ppk.as_ref(),
        segmentation: match cfg.bpp.segmentation {
            SegmentationConfig::Pysim => Segmentation::Pysim,
            SegmentationConfig::PerPe => Segmentation::PerProfileElement,
        },
    };
    let bpp = bpp::build_bpp(&input, &cred_dppb(st, &session)?).map_err(|e| ApiError::from(anyhow::anyhow!("building BPP: {e}")))?;
    drop(upp);
    let sk = ot.to_bytes();

    // phase 3: commit only if the session and the authorization still hold
    st.db.tx(|tx| -> std::result::Result<(), ApiError> {
        let order = db::get_order(tx, job.order_id)?.ok_or_else(ApiError::internal)?;
        if order.revoked_at.is_some() {
            return Err(ApiError::matching_id_refused());
        }
        if order.expires_at.map(|e| e <= now()).unwrap_or(false) {
            return Err(ApiError::order_expired());
        }
        if order.cc_required && order.cc_failures >= retries {
            return Err(ApiError::new("8.2.7", "6.4", "Maximum number of retries exceeded"));
        }
        crate::tenancy::check_download_allowed(tx, order.tenant_id, false)?;
        // the grants the UPP was checked against must still be the tenant's
        if let Some(t0) = &job.policy_tenant {
            let t1 = crate::tenancy::get_tenant(tx, t0.id)?.ok_or_else(ApiError::internal)?;
            if t1.extra_imsi_prefixes != t0.extra_imsi_prefixes || t1.allow_applets != t0.allow_applets {
                return Err(ApiError::new("8.2", "3.7", "the platform's upload policy changed: retry"));
            }
        }
        // every BPP sent for the binding counts (a resent one too)
        let sent: i64 = tx.query_row(
            "SELECT coalesce(sum(s.bpp_count), 0) FROM sessions s JOIN profiles p ON p.id = s.profile_id WHERE s.profile_id=?1 AND s.binding_gen = p.binding_gen",
            [job.profile_id],
            |r| r.get(0),
        )?;
        if sent >= inventory::MAX_BPPS_PER_BINDING {
            return Err(ApiError::new("8.2", "3.7", "too many profile packages for this download without a result"));
        }
        let n = tx.execute(
            "UPDATE sessions SET state=?1, euicc_otpk=?2, smdp_ot_sk=?3, updated_at=?4, error=NULL, bpp_count = bpp_count + 1 WHERE transaction_id=?5 AND state IN (?6, ?7) AND profile_id=?8 AND updated_at >= ?9",
            params![ss::BPP_SENT, signed.euicc_otpk, sk.as_slice(), now(), tid, ss::AUTHENTICATED, ss::BPP_SENT, job.profile_id, now() - cfg.session_timeout],
        )?;
        let p = db::get_profile(tx, job.profile_id)?.ok_or_else(ApiError::internal)?;
        if n != 1 || !(p.state == state::RESERVED || p.state == state::DOWNLOADED) || p.eid.as_deref() != Some(session_eid.as_str()) {
            return Err(ApiError::unknown_transaction());
        }
        // the monthly quota is charged here, atomically with the first issuance
        // for this binding (a resent BPP finds the profile `downloaded` already)
        if p.state == state::RESERVED {
            crate::tenancy::charge_delivery(tx, order.tenant_id, job.profile_id, &session_eid, &tid)?;
        }
        inventory::finalize_binding(tx, job.order_id)?;
        if p.state != state::DOWNLOADED {
            tx.execute("UPDATE profiles SET state=?1, updated_at=?2 WHERE id=?3", params![state::DOWNLOADED, now(), job.profile_id])?;
        }
        db::log_event(
            tx,
            Some(job.profile_id),
            Some(job.order_id),
            "es9p",
            "bpp-sent",
            &format!("{} -> downloaded: BPP ({} bytes) sent to EID {session_eid} (session {tid})", job.profile_state, bpp.len()),
        )?;
        Ok(())
    })?;
    tracing::info!(tid, iccid = job.iccid, bytes = bpp.len(), "getBoundProfilePackage: BPP sent");
    log.iccid = Some(job.iccid.clone());
    let mut out = Map::new();
    out.insert("transactionId".into(), Value::String(tid));
    out.insert("boundProfilePackage".into(), b64(&bpp));
    Ok(Some(out))
}

fn cred_dppb(st: &AppState, session: &db::Session) -> std::result::Result<rsp_crypto::SigningKey, ApiError> {
    Ok(st.pki.credential(&session.credential).ok_or_else(ApiError::internal)?.dppb_key.clone())
}

// ------------------------------------------------------ handleNotification

/// `routed`: what the other database knows ([`notification_route`]).
fn handle_notification(st: &AppState, body: &Value, ip: IpAddr, log: &mut ReqLog, routed: &Routed) -> Out {
    let raw = b64_field(body, "pendingNotification")?;
    let pn = rsp_asn1::PendingNotification::decode(&raw).map_err(|_| ApiError::invalid_param("pendingNotification"))?;
    match pn {
        rsp_asn1::PendingNotification::ProfileInstallationResult(pir) => handle_pir(st, &raw, &pir, ip, log),
        rsp_asn1::PendingNotification::Other(o) => handle_other(st, &raw, &o, ip, log, routed),
    }?;
    // SGP.22 §6.3: 204 No Content, even when nothing matched
    Ok(None)
}

struct NotificationRow<'a> {
    kind: &'a str,
    eid: Option<String>,
    iccid: Option<String>,
    operation: Option<String>,
    seq: i64,
    final_result: Option<String>,
    address: String,
    tid: Option<String>,
    profile_id: Option<i64>,
    signature_ok: bool,
    flags: Vec<String>,
    /// who may see the notification (None: platform only)
    tenant_id: Option<i64>,
}

fn is_duplicate(c: &crate::sql::Connection, eid: &str, seq: i64, kind: &str) -> anyhow::Result<bool> {
    Ok(c.query_row(
        "SELECT count(*) FROM notifications WHERE eid=?1 AND seq_number=?2 AND kind=?3 AND signature_ok=1",
        params![eid, seq, kind],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

fn insert_notification(c: &crate::sql::Connection, n: &NotificationRow<'_>, raw: &[u8], ip: IpAddr) -> anyhow::Result<()> {
    // (an FQDN: anything longer is cut)
    let address: String = n.address.chars().take(255).collect();
    c.execute(
        "INSERT INTO notifications(received_at, remote_addr, kind, eid, iccid, operation, seq_number, final_result, notification_address, transaction_id, profile_id, signature_ok, flags, raw, tenant_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
        params![
            now(), ip.to_string(), n.kind, n.eid, n.iccid, n.operation, n.seq, n.final_result, address, n.tid, n.profile_id, n.signature_ok as i64,
            if n.flags.is_empty() { None } else { Some(n.flags.join(",")) }, raw, n.tenant_id
        ],
    )?;
    Ok(())
}

/// Decode the optional ICCID of a notification: `Ok(None)` when absent,
/// `Err(())` when present but malformed.
fn notification_iccid(nm: &rsp_asn1::NotificationMetadata) -> std::result::Result<Option<String>, ()> {
    match nm.iccid {
        None => Ok(None),
        Some(b) => match bcd::iccid_from_bcd(&b) {
            Ok(i) if bcd::is_valid_iccid(&i) => Ok(Some(i)),
            _ => Err(()),
        },
    }
}

fn handle_pir(st: &AppState, raw: &[u8], pir: &rsp_asn1::ProfileInstallationResult, ip: IpAddr, log: &mut ReqLog) -> std::result::Result<(), ApiError> {
    let d = &pir.data;
    let tid = hex::encode_upper(&d.transaction_id);
    let mut flags = Vec::new();
    let iccid = match notification_iccid(&d.notification_metadata) {
        Ok(i) => i,
        Err(()) => {
            flags.push("bad_iccid".to_string());
            None
        }
    };
    let seq = d.notification_metadata.seq_number;
    let (success, reason, text) = match &d.final_result {
        rsp_asn1::FinalResult::Success { .. } => (true, None, "success".to_string()),
        rsp_asn1::FinalResult::Error { bpp_command_id, error_reason, .. } => (
            false,
            Some(*error_reason),
            format!("error: {} at {}", rsp_asn1::error_reason_name(*error_reason), rsp_asn1::bpp_command_name(*bpp_command_id)),
        ),
    };
    let session = st.db.with(|c| db::get_session(c, &tid))?;
    log.tid = Some(tid.clone());
    log.iccid = iccid.clone();
    let sig_ok = match session.as_ref().and_then(|s| s.euicc_cert.as_deref()) {
        Some(cert) => match Certificate::from_der(cert).ok().and_then(|c| c.p256_key().ok().cloned()) {
            Some(k) => sig::verify_raw(&k, &pir.euicc_sign_pir, &pir.data_raw),
            None => false,
        },
        None => {
            flags.push("no_session".to_string());
            false
        }
    };
    // (a session that never authenticated has nothing to check it with)
    if session.as_ref().is_some_and(|s| s.euicc_cert.is_some()) && !sig_ok {
        flags.push("bad_signature".into());
    }
    // only a verified PIR is attributed to the session's order and tenant
    if let (Some(s), true) = (&session, sig_ok) {
        log.fill_from_session(s);
    }
    let eid = session.as_ref().and_then(|s| s.eid.clone());
    st.db.tx(|tx| -> std::result::Result<(), ApiError> {
        if sig_ok && is_duplicate(tx, eid.as_deref().unwrap_or(""), seq, "pir")? {
            tracing::info!(tid, seq, "duplicate PIR ignored");
            return Ok(());
        }
        let mut profile_id = session.as_ref().and_then(|s| s.profile_id);
        let mut tenant_id = if sig_ok { session.as_ref().and_then(|s| s.tenant_id) } else { None };
        if sig_ok && !flags.iter().any(|f| f == "bad_iccid") {
            flags.extend(inventory::apply_pir(tx, session.as_ref().unwrap(), iccid.as_deref(), seq, success, reason, &text)?);
            // (an applied installation moves the per-(eUICC, ICCID) watermark
            // in apply_pir, with the session profile's ICCID)
        }
        // without a session, the ICCID names a profile only for the platform
        // (there is no verified EID to match a binding with)
        if session.is_none() {
            if let Some(i) = &iccid {
                let target = inventory::notification_profile(tx, i, eid.as_deref())?;
                if target.bound {
                    tenant_id = target.profile.as_ref().map(|p| p.tenant_id);
                }
                profile_id = target.profile.map(|p| p.id);
                if target.ambiguous {
                    flags.push("ambiguous_iccid".into());
                }
            }
        }
        if session.is_none() && iccid.is_some() && profile_id.is_none() && !flags.iter().any(|f| f == "ambiguous_iccid") {
            flags.push("unknown_iccid".into());
        }
        // (iccid is optional in the PIR: the verified session's profile names it)
        let row_iccid = match (&iccid, sig_ok && session.is_some(), profile_id) {
            (Some(i), _, _) => Some(i.clone()),
            (None, true, Some(pid)) => db::get_profile(tx, pid)?.map(|p| p.iccid),
            _ => None,
        };
        insert_notification(
            tx,
            &NotificationRow {
                kind: "pir",
                eid: eid.clone(),
                iccid: row_iccid,
                operation: Some("install".into()),
                seq,
                final_result: Some(text.clone()),
                address: d.notification_metadata.notification_address.clone(),
                tid: Some(tid.clone()),
                profile_id,
                signature_ok: sig_ok,
                flags: flags.clone(),
                tenant_id,
            },
            raw,
            ip,
        )?;
        Ok(())
    })?;
    tracing::info!(%ip, tid, seq, iccid = iccid.as_deref().unwrap_or("-"), result = text, sig_ok, flags = flags.join(","), "PIR received");
    Ok(())
}

fn handle_other(st: &AppState, raw: &[u8], o: &rsp_asn1::OtherSignedNotification, ip: IpAddr, log: &mut ReqLog, routed: &Routed) -> std::result::Result<(), ApiError> {
    let mut flags = Vec::new();
    let euicc = Certificate::from_der(&o.euicc_certificate).ok();
    let eum = Certificate::from_der(&o.eum_certificate).ok();
    let eid = euicc
        .as_ref()
        .and_then(|c| c.subject_serial_number.clone())
        .map(|e| e.to_ascii_uppercase())
        .filter(|e| bcd::is_valid_eid(e));
    let sig_ok = match (&euicc, &eum, &eid) {
        (Some(euicc), Some(eum), Some(eid)) => {
            // rebuild eUICC → EUM → CI from the included certificates
            match eum.authority_key_id.as_deref().and_then(|a| st.pki.ci_by_ski(a)) {
                None => {
                    flags.push("unknown_ci".to_string());
                    false
                }
                Some(ci) => {
                    if let Err(e) = verify_euicc_chain(euicc, eum, ci, st.cfg.pki.enforce_euicc_cert_validity, now() as u64) {
                        tracing::info!("notification certificate chain rejected: {e}");
                        flags.push("bad_chain".into());
                        false
                    } else if !eid_in_eum_range(eid, eum) {
                        flags.push("eid_out_of_range".into());
                        false
                    } else {
                        let ok = euicc.p256_key().map(|k| sig::verify_raw(k, &o.signature, &o.tbs_raw)).unwrap_or(false);
                        if !ok {
                            flags.push("bad_signature".into());
                        }
                        ok
                    }
                }
            }
        }
        _ => {
            flags.push("bad_certificate".into());
            false
        }
    };
    let op = pmo::name(o.tbs.operation).map(|s| s.to_string()).unwrap_or_else(|| format!("unknown(0x{:02x})", o.tbs.operation));
    let iccid = match notification_iccid(&o.tbs) {
        Ok(i) => i,
        Err(()) => {
            flags.push("bad_iccid".into());
            None
        }
    };
    let seq = o.tbs.seq_number;
    log.eid = eid.clone();
    log.iccid = iccid.clone();
    // the request log is attributed with the notification, below
    let mut attributed: Option<(i64, Option<i64>)> = None;
    // notifications kept for the platform only
    // (a reserved copy got nothing yet: whatever is reported for it is not its own)
    let private = |flags: &[String]| flags.iter().any(|f| matches!(f.as_str(), "stale" | "unconfirmed_binding" | "not_downloaded"));
    st.db.tx(|tx| -> std::result::Result<(), ApiError> {
        if sig_ok && is_duplicate(tx, eid.as_deref().unwrap_or(""), seq, "other")? {
            tracing::info!(seq, eid = eid.as_deref().unwrap_or("-"), "duplicate notification ignored");
            return Ok(());
        }
        let target = match &iccid {
            Some(_) if routed.ambiguous => inventory::NotificationTarget { profile: None, bound: false, ambiguous: true },
            Some(i) => inventory::notification_profile(tx, i, eid.as_deref())?,
            None => inventory::NotificationTarget::default(),
        };
        if target.ambiguous {
            flags.push("ambiguous_iccid".into());
        }
        let profile = target.profile.clone();
        if iccid.is_some() && profile.is_none() && !target.ambiguous {
            flags.push("unknown_iccid".into());
        }
        // older than what was applied for this ICCID on this eUICC (under any
        // binding): it may belong to an earlier binding, maybe another tenant's
        let pair_stale = match (&eid, &iccid) {
            // (and the other database's, with the test eSIM page on this address)
            (Some(e), Some(i)) if sig_ok => inventory::pair_watermark(tx, e, i)?.max(routed.other_watermark).map(|w| seq <= w).unwrap_or(false),
            _ => false,
        };
        // a copy whose installation is not confirmed yet, on an eUICC with an
        // earlier history for the ICCID: the notification may be that history's
        let unconfirmed = match (&profile, &eid) {
            (Some(p), Some(e)) if sig_ok && target.bound && (p.state == state::RESERVED || p.state == state::DOWNLOADED || (p.state == state::RETIRED && !p.binding_confirmed)) => inventory::earlier_history(tx, e, p)?,
            _ => false,
        };
        match (sig_ok, &profile, &eid) {
            (true, Some(_), Some(_)) if target.bound && pair_stale => flags.push("stale".into()),
            (true, Some(p), Some(_)) if target.bound && unconfirmed => {
                flags.push("unconfirmed_binding".into());
                db::log_platform_event(tx, Some(p.id), "notification", "warning", &format!("{op} seq {seq} for ICCID {} before the installation on this eUICC was confirmed (it may belong to an earlier copy): not applied", p.iccid))?;
            }
            (true, Some(p), Some(e)) if target.bound => {
                flags.extend(inventory::apply_other(tx, e, p, &op, seq)?);
                // only what was applied moves the watermark
                if !flags.iter().any(|f| matches!(f.as_str(), "stale" | "unknown_operation" | "eid_conflict" | "unbound" | "not_downloaded")) {
                    if let Some(i) = &iccid {
                        inventory::bump_pair_watermark(tx, e, i, seq)?;
                    }
                }
            }
            // not from the eUICC the profile is bound to: recorded for the
            // platform's reconciliation, never applied, not shown to the tenant
            (true, Some(p), Some(_)) => flags.push(if p.eid.is_none() { "unbound".into() } else { "eid_conflict".into() }),
            _ => {}
        }
        insert_notification(
            tx,
            &NotificationRow {
                kind: "other",
                eid: eid.clone(),
                iccid: iccid.clone(),
                operation: Some(op.clone()),
                seq,
                final_result: None,
                address: o.tbs.notification_address.clone(),
                tid: None,
                profile_id: profile.as_ref().map(|p| p.id),
                signature_ok: sig_ok,
                flags: flags.clone(),
                // a stale one may predate the current binding (another tenant's copy
                // on the same eUICC): kept for the platform only
                tenant_id: if target.bound && sig_ok && !private(&flags) { profile.as_ref().map(|p| p.tenant_id) } else { None },
            },
            raw,
            ip,
        )?;
        if target.bound && sig_ok && !private(&flags) {
            attributed = profile.as_ref().map(|p| (p.id, p.order_id));
        }
        Ok(())
    })?;
    if let Some((pid, oid)) = attributed {
        log.profile_id = Some(pid);
        log.order_id = oid;
    }
    tracing::info!(%ip, seq, eid = eid.as_deref().unwrap_or("-"), iccid = iccid.as_deref().unwrap_or("-"), op, sig_ok, flags = flags.join(","), "notification received");
    Ok(())
}

// ---------------------------------------------------------- cancelSession

fn cancel_session(st: &AppState, body: &Value, log: &mut ReqLog) -> Out {
    let tid = tid_field(body)?;
    log.tid = Some(tid.clone());
    let live = [ss::INITIATED, ss::AUTHENTICATED, ss::BPP_SENT];
    let session = active_session(st, &tid, &live)?;
    log.fill_from_session(&session);
    let csr_der = b64_field(body, "cancelSessionResponse")?;
    let csr = rsp_asn1::CancelSessionResponse::decode(&csr_der).map_err(|_| ApiError::invalid_param("cancelSessionResponse"))?;
    let mut out = Map::new();
    out.insert("transactionId".into(), Value::String(tid.clone()));
    let (signed_raw, signed, signature) = match csr {
        rsp_asn1::CancelSessionResponse::Ok { signed_raw, signed, signature } => (signed_raw, signed, signature),
        rsp_asn1::CancelSessionResponse::Error(code) => {
            // unsigned: nothing we can act on; the session will expire
            tracing::warn!(tid, "cancelSession with cancelSessionResponseError {code}");
            note_session_error(st, &tid, &format!("cancelSessionResponseError {code}"));
            return Ok(Some(out));
        }
    };
    if hex::encode_upper(&signed.transaction_id) != tid {
        return Err(ApiError::new("8.10.1", "3.9", "The signed transactionId != outer transactionId"));
    }
    let cred = st.pki.credential(&session.credential).ok_or_else(ApiError::internal)?;
    if let Some(oid) = &cred.dpauth.san_registered_id {
        if oid != &signed.smdp_oid {
            return Err(ApiError::new("8.8", "3.10", "The provided SM-DP+ OID is invalid."));
        }
    }
    let Some(cert) = session.euicc_cert.as_deref() else {
        // not authenticated yet: nothing reserved, nothing to verify the signature with
        let n = st.db.with(|c| {
            Ok(c.execute(
                "UPDATE sessions SET state=?1, error='cancelled before authentication', updated_at=?2 WHERE transaction_id=?3 AND state=?4",
                params![ss::CANCELLED, now(), tid, ss::INITIATED],
            )?)
        })?;
        // (authenticated, or handed over, meanwhile: not cancelled)
        if n != 1 {
            return Err(ApiError::unknown_transaction());
        }
        return Ok(Some(out));
    };
    let euicc = Certificate::from_der(cert).map_err(|_| ApiError::internal())?;
    if !sig::verify_raw(euicc.p256_key().map_err(|_| ApiError::internal())?, &signature, &signed_raw) {
        return Err(ApiError::new("8.1", "6.1", "eUICC signature is invalid"));
    }
    let reason = rsp_asn1::cancel_reason_name(signed.reason);
    st.db.tx(|tx| -> std::result::Result<(), ApiError> {
        let n = tx.execute(
            "UPDATE sessions SET state=?1, smdp_ot_sk=NULL, error=?2, updated_at=?3 WHERE transaction_id=?4 AND state IN (?5, ?6, ?7)",
            params![ss::CANCELLED, format!("cancelled by eUICC: {reason}"), now(), tid, ss::INITIATED, ss::AUTHENTICATED, ss::BPP_SENT],
        )?;
        if n != 1 {
            return Err(ApiError::unknown_transaction());
        }
        if let Some(pid) = session.profile_id {
            // releases only a `reserved` profile of this session; a profile whose BPP
            // was issued stays `downloaded` (only a PIR or an admin decides)
            inventory::release_profile(tx, pid, &tid, session.eid.as_deref(), session.order_id, &format!("cancelSession {reason}, session {tid}"), "es9p")?;
        }
        Ok(())
    })?;
    tracing::info!(tid, reason, "cancelSession");
    Ok(Some(out))
}

/// Encode a value as base64 (shared with tests).
pub fn b64_encode(d: &[u8]) -> String {
    B64.encode(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json;charset=UTF-8"));
        assert!(!is_json_content_type("application/jsonx"));
        assert!(is_supported_protocol("gsma/rsp/v2.2.0"));
        assert!(is_supported_protocol("gsma/rsp/v2.1.0"));
        assert!(!is_supported_protocol("gsma/rsp/v2."));
        assert!(!is_supported_protocol("gsma/rsp/v3.0.0"));
        assert!(!is_supported_protocol("gsma/rsp/v2.2"));
    }

    #[test]
    fn forwarded_ip() {
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("198.51.100.9"));
        h.append("x-forwarded-for", HeaderValue::from_static("203.0.113.5, 192.0.2.7"));
        let peer: SocketAddr = "[::ffff:127.0.0.1]:5000".parse().unwrap();
        assert_eq!(client_ip(Some(peer), &h, &["127.0.0.1".parse().unwrap()]), "192.0.2.7".parse::<IpAddr>().unwrap());
        assert_eq!(client_ip(Some("10.0.0.1:1".parse().unwrap()), &h, &["127.0.0.1".parse().unwrap()]), "10.0.0.1".parse::<IpAddr>().unwrap());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let lo: Vec<IpAddr> = vec![ip("127.0.0.1")];
        // two proxies: a load balancer (10.0.0.2) in front of the local one
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_static("192.0.2.66, 198.51.100.7, 10.0.0.2"));
        assert_eq!(client_ip(Some(peer), &h, &[ip("127.0.0.1"), ip("10.0.0.2")]), ip("198.51.100.7"));
        assert_eq!(client_ip(Some(peer), &h, &lo), ip("10.0.0.2"));
        // a client's malformed entry (not UTF-8) does not hide the proxy's
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_bytes(b"\xff\xfe, 198.51.100.7").unwrap());
        assert_eq!(client_ip(Some(peer), &h, &lo), ip("198.51.100.7"));
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", HeaderValue::from_bytes(b"198.51.100.7, garbage").unwrap());
        assert_eq!(client_ip(Some(peer), &h, &lo), ip("127.0.0.1"));
        // X-Real-IP without X-Forwarded-For
        let mut h = HeaderMap::new();
        h.append("x-real-ip", HeaderValue::from_static("198.51.100.8"));
        assert_eq!(client_ip(Some(peer), &h, &lo), ip("198.51.100.8"));
    }
}
