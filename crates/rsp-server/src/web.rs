//! The web console role (`freersp-server web`): serves the console and proxies
//! `/api/*` to the admin API of an SM-DP+ that may run on another host.
//!
//! ```text
//!  browser ──HTTPS──▶ freersp-server web ──HTTPS (pinned CA, bearer token)──▶ freersp-server serve
//!           (users, session cookie)        admin API, allowed_clients        ES9+ + SQLite
//! ```
//!
//! Users log in with a name and password (PBKDF2-SHA256 hashes in the web
//! config); the upstream admin token never reaches the browser.  The
//! logged-in user is passed upstream as the audit-log actor (`web:<name>`).

use crate::admin::{add_static, request_deadline, security_headers, ACTOR_HEADER, TENANT_HEADER};
use crate::config::{WebConfig, WebUser};
use crate::es9p::client_ip;
use crate::ratelimit::FailureLimiter;
use anyhow::{bail, Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const COOKIE: &str = "rsp_console";
/// Header the console sends on every API call; a cross-site request cannot
/// set it without a CORS preflight, which we never grant (CSRF guard).
const CSRF_HEADER: &str = "x-rsp-console";
pub const DEFAULT_ITERATIONS: u32 = 600_000;

// ------------------------------------------------------------- passwords

/// Hash a password: `pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>`.
pub fn hash_password(password: &str, iterations: u32) -> String {
    let salt: [u8; 16] = rsp_crypto::random_bytes();
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, iterations, &mut out);
    format!("pbkdf2-sha256${iterations}${}${}", B64.encode(salt), B64.encode(out))
}

/// Whether `hash` is a well-formed [`hash_password`] string.
pub fn is_valid_hash(hash: &str) -> bool {
    let parts: Vec<&str> = hash.split('$').collect();
    let [alg, iter, salt, digest] = parts[..] else { return false };
    alg == "pbkdf2-sha256"
        && iter.parse::<u32>().map(|i| i >= 1000).unwrap_or(false)
        && B64.decode(salt).map(|s| s.len() >= 8).unwrap_or(false)
        && B64.decode(digest).map(|d| d.len() == 32).unwrap_or(false)
}

/// Verify a password against a hash from [`hash_password`].
pub fn verify_password(password: &str, hash: &str) -> bool {
    let parts: Vec<&str> = hash.split('$').collect();
    let [alg, iter, salt, expected] = parts[..] else { return false };
    if alg != "pbkdf2-sha256" {
        return false;
    }
    let (Ok(iter), Ok(salt), Ok(expected)) = (iter.parse::<u32>(), B64.decode(salt), B64.decode(expected)) else { return false };
    if iter == 0 || expected.len() != 32 {
        return false;
    }
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, iter, &mut out);
    rsp_crypto::ct_eq(&out, &expected)
}

// ------------------------------------------------------------- state

struct WebSession {
    user: String,
    expires: Instant,
}

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

pub struct WebState {
    cfg: WebConfig,
    upstream_base: String,
    upstream_token: String,
    client: HttpsClient,
    sessions: Mutex<HashMap<String, WebSession>>,
    login_limiter: FailureLimiter,
    dummy_hash: String,
    /// Bounds concurrent PBKDF2 work.
    kdf_slots: Arc<tokio::sync::Semaphore>,
}

impl WebState {
    pub fn new(cfg: WebConfig) -> Result<Arc<WebState>> {
        cfg.validate()?;
        let token = cfg.upstream_token()?;
        if token.len() < 16 {
            bail!("upstream token must be at least 16 characters");
        }
        let mut roots = rustls::RootCertStore::empty();
        if let Some(ca) = &cfg.upstream_ca {
            for c in crate::serve::read_cert_chain(ca)? {
                roots.add(c).with_context(|| format!("upstream_ca {}", ca.display()))?;
            }
        } else if cfg.upstream.starts_with("https://") {
            bail!("upstream is https: set upstream_ca to the CA of the SM-DP+ admin certificate (see `freersp gen-admin-tls`)");
        }
        if cfg.upstream.starts_with("http://") {
            tracing::warn!("upstream {} is plain HTTP: only use this over a tunnel or VPN", cfg.upstream);
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1().build();
        let client = Client::builder(hyper_util::rt::TokioExecutor::new()).pool_idle_timeout(Duration::from_secs(30)).build(conn);
        Ok(Arc::new(WebState {
            upstream_base: cfg.upstream.trim_end_matches('/').to_string(),
            upstream_token: token,
            client,
            sessions: Mutex::new(HashMap::new()),
            login_limiter: FailureLimiter::new(5),
            // same work factor as the real accounts, so timing doesn't reveal user names
            dummy_hash: hash_password("dummy", cfg.users.iter().filter_map(|u| u.password_hash.split('$').nth(1)?.parse().ok()).max().unwrap_or(DEFAULT_ITERATIONS)),
            kdf_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            cfg,
        }))
    }

    fn user(&self, headers: &HeaderMap) -> Option<String> {
        let id = cookie(headers, COOKIE)?;
        let mut s = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.retain(|_, v| v.expires > now);
        s.get(&id).map(|v| v.user.clone())
    }

    fn find_user(&self, name: &str) -> Option<&WebUser> {
        self.cfg.users.iter().find(|u| u.name == name)
    }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error": msg}))).into_response()
}

pub fn router(st: Arc<WebState>) -> Router {
    add_static(Router::new())
        .route("/auth/mode", get(|| async { Json(json!({"mode": "password"})) }))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/api/{*rest}", any(proxy))
        .layer(middleware::from_fn(request_deadline))
        .layer(middleware::from_fn(security_headers))
        .with_state(st)
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login(State(st): State<Arc<WebState>>, req: Request) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = client_ip(peer, req.headers(), &st.cfg.trusted_proxies);
    // take an attempt slot before doing any work (refunded on success)
    let Some(attempt) = st.login_limiter.try_acquire(ip) else {
        return err(StatusCode::TOO_MANY_REQUESTS, "too many failed logins, try again in a minute");
    };
    let Ok(Ok(body)) = tokio::time::timeout(Duration::from_secs(15), axum::body::to_bytes(req.into_body(), 16 * 1024)).await else {
        return err(StatusCode::BAD_REQUEST, "bad request");
    };
    let Ok(r) = serde_json::from_slice::<LoginReq>(&body) else { return err(StatusCode::BAD_REQUEST, "bad request") };
    // the permit moves into the blocking job: it is released when the hashing
    // actually ends, even if this request is dropped meanwhile
    let Ok(slot) = st.kdf_slots.clone().acquire_owned().await else { return err(StatusCode::SERVICE_UNAVAILABLE, "busy") };
    let st2 = st.clone();
    let user = r.username.clone();
    let ok = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        match st2.find_user(&r.username) {
            Some(u) => verify_password(&r.password, &u.password_hash),
            None => {
                let _ = verify_password(&r.password, &st2.dummy_hash);
                false
            }
        }
    })
    .await
    .unwrap_or(false);
    if !ok {
        tracing::warn!(%ip, "console login failed");
        return err(StatusCode::UNAUTHORIZED, "invalid user name or password");
    }
    st.login_limiter.refund(ip, attempt);
    let id = hex::encode(rsp_crypto::random_bytes::<32>());
    let ttl = Duration::from_secs(st.cfg.session_hours * 3600);
    st.sessions.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), WebSession { user: user.clone(), expires: Instant::now() + ttl });
    tracing::info!(%ip, user, "console login");
    let c = format!("{COOKIE}={id}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}", ttl.as_secs(), if st.cfg.secure_cookies { "; Secure" } else { "" });
    let mut resp = Json(json!({"user": user})).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    resp
}

async fn logout(State(st): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    if headers.get(CSRF_HEADER).is_none() {
        return err(StatusCode::FORBIDDEN, "missing console header");
    }
    if let Some(id) = cookie(&headers, COOKIE) {
        st.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }
    let mut resp = Json(json!({"ok": true})).into_response();
    let c = format!("{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}", if st.cfg.secure_cookies { "; Secure" } else { "" });
    resp.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    resp
}

async fn me(State(st): State<Arc<WebState>>, headers: HeaderMap) -> Response {
    match st.user(&headers) {
        Some(u) => Json(json!({"user": u})).into_response(),
        None => err(StatusCode::UNAUTHORIZED, "not logged in"),
    }
}

/// Largest upstream response the proxy relays.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;

async fn proxy(State(st): State<Arc<WebState>>, method: Method, uri: Uri, headers: HeaderMap, body: Body) -> Response {
    let Some(user) = st.user(&headers) else { return err(StatusCode::UNAUTHORIZED, "not logged in") };
    if headers.get(CSRF_HEADER).is_none() {
        return err(StatusCode::FORBIDDEN, "missing console header");
    }
    // forward the path exactly as received (still percent-encoded), after
    // rejecting anything that could change its meaning upstream
    let Some(rest) = uri.path().strip_prefix("/api/") else { return err(StatusCode::BAD_REQUEST, "bad path") };
    let bad_seg = |seg: &str| {
        let l = seg.to_ascii_lowercase();
        seg.is_empty() || seg == "." || seg == ".." || l.contains("%2f") || l.contains("%5c") || l.contains("%2e") || seg.contains('\\')
    };
    if rest.split('/').any(bad_seg) {
        return err(StatusCode::BAD_REQUEST, "bad path");
    }
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024 * 1024).await else { return err(StatusCode::PAYLOAD_TOO_LARGE, "request too large") };
    let target = format!("{}/api/{}{}", st.upstream_base, rest, uri.query().map(|q| format!("?{q}")).unwrap_or_default());
    let mut b = hyper::Request::builder().method(method.clone()).uri(&target);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        b = b.header(header::CONTENT_TYPE, ct);
    }
    // the tenant the console looks at (all tenants without it)
    if let Some(t) = headers.get(TENANT_HEADER) {
        b = b.header(TENANT_HEADER, t);
    }
    b = b.header(header::AUTHORIZATION, format!("Bearer {}", st.upstream_token)).header(ACTOR_HEADER, format!("web:{user}"));
    let Ok(up) = b.body(Full::new(bytes)) else { return err(StatusCode::BAD_REQUEST, "bad request") };
    // one deadline and one size cap for the whole exchange, body included
    let exchange = async {
        let resp = st.client.request(up).await.map_err(|e| {
            tracing::error!("upstream {}: {e}", st.upstream_base);
            err(StatusCode::BAD_GATEWAY, "SM-DP+ admin API unreachable")
        })?;
        let status = resp.status();
        let rh = resp.headers().clone();
        let body = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| err(StatusCode::BAD_GATEWAY, "upstream response too large or unreadable"))?
            .to_bytes();
        Ok::<_, Response>((status, rh, body))
    };
    let (status, rh, body) = match tokio::time::timeout(Duration::from_secs(120), exchange).await {
        Ok(Ok(x)) => x,
        Ok(Err(r)) => return r,
        Err(_) => return err(StatusCode::GATEWAY_TIMEOUT, "SM-DP+ admin API timed out"),
    };
    if status == StatusCode::UNAUTHORIZED {
        tracing::error!("upstream rejected the configured token");
        return err(StatusCode::BAD_GATEWAY, "SM-DP+ admin API rejected the console's token");
    }
    let mut out = Response::builder().status(status);
    for h in [header::CONTENT_TYPE, header::CONTENT_DISPOSITION] {
        if let Some(v) = rh.get(&h) {
            out = out.header(h, v);
        }
    }
    out.body(Body::from(body)).unwrap_or_else(|_| err(StatusCode::BAD_GATEWAY, "bad upstream response"))
}

/// Run the web console until SIGINT/SIGTERM.
pub async fn run(cfg: WebConfig) -> Result<()> {
    let listen = cfg.listen;
    let tls = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(c), Some(k)) => Some(crate::serve::load_tls(c, k)?),
        _ => None,
    };
    let upstream = cfg.upstream.clone();
    let st = WebState::new(cfg)?;
    crate::serve::reload_on_sighup();
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!("web console on {}://{listen}, SM-DP+ admin API at {upstream}", if tls.is_some() { "https" } else { "http" });
    crate::serve::serve_router(listener, router(st), tls, None).await
}

/// Generate a CA and a server certificate for the admin API link
/// (`admin-ca.pem`, `admin.pem`, `admin.key.pem`; the CA key is kept as
/// `admin-ca.key.pem` for re-issuing).
pub fn gen_admin_tls(dir: &std::path::Path, names: &[String], ips: &[std::net::IpAddr]) -> Result<()> {
    use rsp_crypto::keys::pem_encode;
    use rsp_crypto::x509build::{self as x, CertParams, Name};
    use rsp_crypto::SigningKey;
    if names.is_empty() && ips.is_empty() {
        bail!("give at least one --name or --ip of the SM-DP+ host");
    }
    std::fs::create_dir_all(dir)?;
    let now = crate::util::now();
    let ca_key = SigningKey::random();
    let ca_id = x::key_id(&ca_key.public_point());
    let ca_name = Name(vec![(x::O, "freersp".into()), (x::CN, "freersp admin CA".into())]).encode();
    let ser = || {
        let mut s = rsp_crypto::random_bytes::<9>().to_vec();
        s[0] = (s[0] & 0x7F) | 1;
        s
    };
    let ca = x::build(
        &CertParams {
            serial: ser(),
            issuer: ca_name.clone(),
            subject: Name(vec![(x::O, "freersp".into()), (x::CN, "freersp admin CA".into())]),
            not_before: now - 3600,
            not_after: now + 10 * 365 * 86400,
            public_point: ca_key.public_point(),
            extensions: vec![x::ext_ski(&ca_id), x::ext_key_usage(x::KU_KEY_CERT_SIGN | x::KU_CRL_SIGN), x::ext_basic_constraints_ca(Some(0))],
        },
        &ca_key,
    );
    let key = SigningKey::random();
    let dns: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    let cn = names.first().cloned().unwrap_or_else(|| ips[0].to_string());
    let leaf = x::build(
        &CertParams {
            serial: ser(),
            issuer: ca_name,
            subject: Name(vec![(x::O, "freersp".into()), (x::CN, cn)]),
            not_before: now - 3600,
            not_after: now + 5 * 365 * 86400,
            public_point: key.public_point(),
            extensions: vec![
                x::ext_aki(&ca_id),
                x::ext_ski(&x::key_id(&key.public_point())),
                x::ext_key_usage(x::KU_DIGITAL_SIGNATURE),
                x::ext_eku_server_auth(),
                x::ext_san_names(&dns, ips),
            ],
        },
        &ca_key,
    );
    // keys mode 600; the certificates are public, 644: read by the service's
    // own (dynamic) user, while the keys come through LoadCredential=
    let write_file = |name: &str, data: &[u8], mode: u32| -> Result<()> {
        use std::io::Write;
        let p = dir.join(name);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(mode);
        }
        let mut f = o.open(&p).with_context(|| format!("creating {} (it must not exist yet)", p.display()))?;
        f.write_all(data)?;
        Ok(())
    };
    // never overwrite (part of) an existing set
    let names = ["admin-ca.pem", "admin.pem", "admin.key.pem", "admin-ca.key.pem"];
    if let Some(existing) = names.iter().find(|n| dir.join(n).exists()) {
        bail!("{} already exists; use an empty directory", dir.join(existing).display());
    }
    write_file("admin.key.pem", ca_key_pem(&key).as_bytes(), 0o600)?;
    write_file("admin-ca.key.pem", ca_key_pem(&ca_key).as_bytes(), 0o600)?;
    write_file("admin-ca.pem", pem_encode("CERTIFICATE", &ca).as_bytes(), 0o644)?;
    write_file("admin.pem", pem_encode("CERTIFICATE", &leaf).as_bytes(), 0o644)?;
    Ok(())
}

fn ca_key_pem(k: &rsp_crypto::SigningKey) -> zeroize::Zeroizing<String> {
    k.to_sec1_pem()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords() {
        let h = hash_password("s3cret", 1000);
        assert!(verify_password("s3cret", &h));
        assert!(!verify_password("s3cret!", &h));
        assert!(!verify_password("s3cret", "pbkdf2-sha256$0$AA==$AA=="));
        assert!(!verify_password("s3cret", "garbage"));
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; rsp_console=abc; b=2"));
        assert_eq!(cookie(&h, COOKIE).as_deref(), Some("abc"));
    }
}
