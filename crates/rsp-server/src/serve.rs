//! Listeners: ES9+ (plain HTTP behind a TLS proxy, or built-in rustls; also
//! the SM-DS, and the portal when it shares the address), the admin API
//! (loopback, or TLS + client allowlist for a remote web console), plus
//! housekeeping.  Built-in TLS certificates are reloaded on SIGHUP.

use crate::admin::{self, AdminState};
use crate::db::Db;
use crate::es9p::{self, AppState};
use crate::pki::ServerPki;
use crate::{inventory, Config};
use anyhow::{bail, Context, Result};
use axum::extract::ConnectInfo;
use hyper_util::rt::TokioIo;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tower::ServiceExt;

/// Where a listener's certificates come from: a default one, and others by
/// server name (SNI): the SM-DP+ (DP-TLS), the SM-DS (DS-TLS) and the portal
/// on one listener.
#[derive(Debug, Clone)]
pub struct CertSources {
    pub default: (PathBuf, PathBuf),
    pub by_name: Vec<(String, PathBuf, PathBuf)>,
}

#[derive(Debug)]
struct Loaded {
    default: Arc<rustls::sign::CertifiedKey>,
    by_name: Vec<(String, Arc<rustls::sign::CertifiedKey>)>,
}

/// A listener's certificates, read from files and read again on SIGHUP (all
/// or nothing: if one of them cannot be loaded, the ones in use stay).
#[derive(Debug)]
pub struct CertStore {
    what: String,
    sources: CertSources,
    current: std::sync::RwLock<Arc<Loaded>>,
}

impl CertStore {
    pub fn load(what: &str, sources: CertSources) -> Result<Arc<CertStore>> {
        let loaded = Self::read(&sources).with_context(|| format!("{what} TLS"))?;
        let store = Arc::new(CertStore { what: what.to_string(), sources, current: std::sync::RwLock::new(Arc::new(loaded)) });
        RELOADABLE.lock().unwrap_or_else(|e| e.into_inner()).push(Arc::downgrade(&store));
        Ok(store)
    }

    fn read(s: &CertSources) -> Result<Loaded> {
        let default = certified_key(&s.default.0, &s.default.1)?;
        let mut by_name = Vec::new();
        for (name, c, k) in &s.by_name {
            by_name.push((name.to_ascii_lowercase(), certified_key(c, k).with_context(|| format!("certificate for {name}"))?));
        }
        Ok(Loaded { default, by_name })
    }

    /// Read the certificate files again.
    pub fn reload(&self) -> Result<()> {
        let loaded = Self::read(&self.sources).with_context(|| format!("{} TLS", self.what))?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(loaded);
        Ok(())
    }

    /// The certificate (DER) presented for `name` (None: the default one).
    pub fn certificate_for(&self, name: Option<&str>) -> Vec<u8> {
        let cur = self.current.read().unwrap_or_else(|e| e.into_inner()).clone();
        let ck = name.and_then(|n| cur.by_name.iter().find(|(h, _)| h == &n.to_ascii_lowercase()).map(|(_, c)| c.clone())).unwrap_or_else(|| cur.default.clone());
        ck.cert[0].to_vec()
    }
}

impl rustls::server::ResolvesServerCert for CertStore {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let cur = self.current.read().unwrap_or_else(|e| e.into_inner()).clone();
        let name = hello.server_name().map(|n| n.to_ascii_lowercase());
        Some(name.and_then(|n| cur.by_name.iter().find(|(h, _)| *h == n).map(|(_, c)| c.clone())).unwrap_or_else(|| cur.default.clone()))
    }
}

/// Every certificate store of this process (for SIGHUP).
static RELOADABLE: std::sync::Mutex<Vec<std::sync::Weak<CertStore>>> = std::sync::Mutex::new(Vec::new());

/// Read every listener's certificates again; returns how many stores were
/// reloaded, and the errors (the stores that failed keep their certificates).
pub fn reload_all() -> (usize, Vec<String>) {
    let stores: Vec<Arc<CertStore>> = {
        let mut list = RELOADABLE.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() > 0);
        list.iter().filter_map(|w| w.upgrade()).collect()
    };
    let mut errors = Vec::new();
    let mut ok = 0;
    for s in stores {
        match s.reload() {
            Ok(()) => ok += 1,
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    (ok, errors)
}

/// Reload the TLS certificates on SIGHUP (`systemctl reload`).
pub fn reload_on_sighup() {
    #[cfg(unix)]
    tokio::spawn(async {
        let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else { return };
        while s.recv().await.is_some() {
            let (ok, errors) = reload_all();
            for e in &errors {
                tracing::error!("SIGHUP: certificates not reloaded, the previous ones stay in use: {e}");
            }
            tracing::info!("SIGHUP: TLS certificates of {ok} listener(s) reloaded");
        }
    });
}

/// The host part of an `FQDN[:port]` address.
pub fn host_of(address: &str) -> String {
    // [IPv6] or [IPv6]:port: the address inside the brackets
    if let Some(rest) = address.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_ascii_lowercase();
    }
    // a bare IPv6 address has no port
    if address.matches(':').count() > 1 {
        return address.to_ascii_lowercase();
    }
    address.rsplit_once(':').filter(|(_, p)| p.bytes().all(|c| c.is_ascii_digit())).map(|(h, _)| h).unwrap_or(address).to_ascii_lowercase()
}

/// Read a PEM or DER certificate chain.
pub fn read_cert_chain(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    // PEM may start with text (`openssl pkcs12` writes "Bag Attributes"
    // first); DER starts with a SEQUENCE
    let pem = data.windows(11).any(|w| w == b"-----BEGIN ");
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = if pem {
        rustls_pemfile::certs(&mut data.as_slice()).collect::<std::result::Result<_, _>>()?
    } else {
        vec![rustls::pki_types::CertificateDer::from(data)]
    };
    if certs.is_empty() {
        bail!("no certificate in {}", path.display());
    }
    Ok(certs)
}

/// A rustls server configuration from certificate and key files (reloaded on SIGHUP).
pub fn load_tls(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::ServerConfig>> {
    let store = CertStore::load(&cert_path.display().to_string(), CertSources { default: (cert_path.to_path_buf(), key_path.to_path_buf()), by_name: Vec::new() })?;
    tls_config(store)
}

/// The ES9+ listener's certificates: the SM-DP+'s, the SM-DS's for its name,
/// and the portal's for its name when it shares the listener.
pub fn es9_cert_sources(cfg: &Config) -> Result<CertSources> {
    let default = (cfg.es9p.tls_cert.clone().context("es9p.tls_cert")?, cfg.es9p.tls_key.clone().context("es9p.tls_key")?);
    let mut by_name = Vec::new();
    if cfg.smds.enabled {
        match (&cfg.smds.tls_cert, &cfg.smds.tls_key) {
            (Some(c), Some(k)) => by_name.push((host_of(&cfg.smds.address), c.clone(), k.clone())),
            _ => tracing::warn!("the SM-DS is served with the SM-DP+ TLS certificate: LPAs that check for a DS-TLS certificate need smds.tls_cert/tls_key"),
        }
    }
    if cfg.portal_shares_es9() {
        if let (Some(c), Some(k)) = (&cfg.portal.tls_cert, &cfg.portal.tls_key) {
            by_name.push((cfg.portal_host(), c.clone(), k.clone()));
        }
    }
    Ok(CertSources { default, by_name })
}

/// The ES9+ listener's TLS (reloaded on SIGHUP).
pub fn load_es9_tls(cfg: &Config) -> Result<Arc<rustls::ServerConfig>> {
    tls_config(CertStore::load("ES9+", es9_cert_sources(cfg)?)?)
}

/// The host a request is for (HTTP/1.1 Host header or absolute URI), lower
/// case, without the port.
pub fn request_host<B>(req: &axum::http::Request<B>) -> Option<String> {
    let h = req.uri().host().map(str::to_string).or_else(|| req.headers().get(axum::http::header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string))?;
    Some(host_of(&h))
}

/// One listener for ES9+ (and the SM-DS) and the portal: requests for the
/// portal's host name go to the portal, everything else to ES9+.
pub fn by_host(es9: axum::Router, portal: axum::Router, portal_host: String) -> axum::Router {
    axum::Router::new().fallback(move |req: axum::extract::Request| {
        let (es9, portal) = (es9.clone(), portal.clone());
        let to_portal = request_host(&req).as_deref() == Some(portal_host.as_str());
        async move {
            let r = if to_portal { portal.oneshot(req).await } else { es9.oneshot(req).await };
            r.unwrap_or_else(|e| match e {})
        }
    })
}

fn tls_config(resolver: Arc<CertStore>) -> Result<Arc<rustls::ServerConfig>> {
    let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(sc))
}

fn certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<rustls::sign::CertifiedKey>> {
    let certs = read_cert_chain(cert_path)?;
    // an expired TLS certificate is only a warning (lpac does not check it)
    if let Ok(c) = rsp_crypto::Certificate::from_der(&certs[0]) {
        let now = crate::util::now() as u64;
        if c.is_expired_at(now) {
            tracing::warn!("TLS certificate {} is outside its validity period (not after {}); starting anyway", c.subject, crate::util::fmt_time(c.not_after as i64));
        }
    }
    let key_data = zeroize::Zeroizing::new(std::fs::read(key_path).with_context(|| format!("reading {}", key_path.display()))?);
    let key = rustls_pemfile::private_key(&mut key_data.as_slice())?
        .with_context(|| format!("no private key in {}", key_path.display()))?;
    // GSMA certificates carry critical extensions (certificatePolicies) that
    // webpki rejects in `with_single_cert`; install the key directly and
    // check the key/certificate pair ourselves.
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key).context("unsupported TLS private key")?;
    let cert_spki = {
        use der::{Decode, Encode};
        let c = x509_cert_compat::Certificate::from_der(&certs[0]).context("TLS certificate")?;
        c.tbs_certificate.subject_public_key_info.to_der().context("TLS certificate key")?
    };
    match signing_key.public_key() {
        Some(spki) if spki.as_ref() == cert_spki.as_slice() => {}
        Some(_) => bail!("TLS key {} does not match certificate {}", key_path.display(), cert_path.display()),
        None => tracing::warn!("cannot check that the TLS key matches its certificate"),
    }
    Ok(Arc::new(rustls::sign::CertifiedKey::new(certs, signing_key)))
}

pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
    tracing::info!("shutting down");
}

/// Concurrent connections per listener.
pub const MAX_CONNECTIONS: usize = 1024;

/// Serve `app` on `listener`, optionally with TLS and a source address
/// allowlist (loopback is always allowed).  The peer address is available to
/// handlers as `ConnectInfo<SocketAddr>`.
pub async fn serve_router(listener: tokio::net::TcpListener, app: axum::Router, tls: Option<Arc<rustls::ServerConfig>>, allowed: Option<Arc<Vec<IpAddr>>>) -> Result<()> {
    let acceptor = tls.map(tokio_rustls::TlsAcceptor::from);
    let conns = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => { tracing::warn!("accept: {e}"); continue; }
            },
            _ = &mut shutdown => return Ok(()),
        };
        // bound the number of concurrent connections
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            tracing::warn!(%peer, "connection refused: too many connections");
            continue;
        };
        if let Some(list) = &allowed {
            let ip = match peer.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            if !ip.is_loopback() && !list.contains(&ip) {
                tracing::warn!(%peer, "connection refused: not in allowed_clients");
                continue;
            }
        }
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                req.extensions_mut().insert(ConnectInfo(peer));
                app.clone().oneshot(req)
            });
            // HTTP/1.1 only (what LPAs speak, and what we advertise via ALPN):
            // the header read timeout then also covers clients that send nothing
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(std::time::Duration::from_secs(15));
            let r = match acceptor {
                Some(acc) => match tokio::time::timeout(std::time::Duration::from_secs(15), acc.accept(stream)).await {
                    Ok(Ok(s)) => builder.serve_connection(TokioIo::new(s), svc).await,
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, "TLS handshake failed: {e}");
                        return;
                    }
                    Err(_) => return,
                },
                None => builder.serve_connection(TokioIo::new(stream), svc).await,
            };
            if let Err(e) = r {
                tracing::debug!(%peer, "connection: {e}");
            }
        });
    }
}

/// Run the SM-DP+ (ES9+ and admin API) until SIGINT/SIGTERM.
pub async fn run(cfg: Config) -> Result<()> {
    cfg.validate()?;
    let cfg = Arc::new(cfg);
    let db = Arc::new(Db::from_config(&cfg)?);
    tracing::info!("database: {} ({})", cfg.db_location(), db.kind().name());
    if db.keys.encrypts() {
        // a master key was configured: encrypt what is still stored in the clear
        let n = db.tx(|tx| db.keys.encrypt_plaintext(tx, false))?;
        if n > 0 {
            tracing::warn!("encrypted {n} UPP(s) that were stored in the clear; copies of the database from before are still in the clear");
        }
        // also after an interrupted conversion
        if db.scrub_pending()? {
            match db.scrub() {
                Ok(true) => tracing::info!("database scrubbed (WAL truncated, free pages rebuilt)"),
                Ok(false) => tracing::warn!("not scrubbed: the {} server keeps what was deleted or replaced in its files, logs and backups until it reuses the space", db.kind().name()),
                Err(e) => tracing::warn!("scrub after the conversion: {e:#}"),
            }
        }
    } else if cfg.portal.enabled {
        bail!("the portal needs storage.master_key_file");
    }
    if cfg.portal.enabled && cfg.default_smdp_lookup {
        tracing::warn!("default_smdp_lookup is on with the portal: any tenant can push a profile to an eUICC that does a default SM-DP+ lookup, by binding an order to its EID");
    }
    let pki = Arc::new(ServerPki::load(&cfg.pki)?);
    // the test eSIM page (below), first: on the SM-DP+'s own address, its
    // downloads are handed over by the main ES9+
    let demo_state = if cfg.demo.enabled { Some(crate::demo::DemoState::new(cfg.clone(), db.clone())?) } else { None };
    let mut st = AppState::new(cfg.clone(), db.clone(), pki.clone());
    if let (Some(ds), true) = (&demo_state, cfg.demo_shares_smdp()) {
        st.demo = Some(ds.es9p_state(pki.clone()));
    }
    let mut app = es9p::router(Arc::new(st));
    reload_on_sighup();

    // housekeeping: expire sessions every minute, prune hourly
    {
        let db = db.clone();
        let timeout = cfg.session_timeout;
        let limits = cfg.limits.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
            let mut ticks: u64 = 0;
            loop {
                iv.tick().await;
                let db = db.clone();
                let limits = limits.clone();
                let prune = ticks.is_multiple_of(60);
                ticks += 1;
                let r = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                    inventory::expire_sessions(&db, timeout)?;
                    if prune {
                        inventory::prune_with(&db, &limits)?;
                        crate::smds::prune(&db, timeout)?;
                        // after a tenant deletion or a conversion
                        if db.scrub_pending()? {
                            match db.scrub() {
                                Ok(true) => tracing::info!("database scrubbed (WAL truncated, free pages rebuilt)"),
                                Ok(false) => tracing::warn!("not scrubbed: the {} server keeps what was deleted or replaced in its files, logs and backups until it reuses the space", db.kind().name()),
                                Err(e) => tracing::warn!("scrub: {e:#}"),
                            }
                        }
                    }
                    Ok(())
                })
                .await;
                if let Ok(Err(e)) = r {
                    tracing::warn!("housekeeping: {e:#}");
                }
            }
        });
    }

    if cfg.portal.mail && !cfg.portal.mail_command.is_empty() {
        tokio::spawn(crate::portal::run_mailer(db.clone(), cfg.clone()));
    }

    // portal: its own listener, or the ES9+ one (by host name)
    // the test eSIM page: a page of the portal with a database of its own
    // (in demo.dir) and an ES9+ for its codes: the SM-DP+'s own (handing
    // their downloads over), or for an address of their own, on its own
    // listener or on the ES9+ listener by host name; its profiles are
    // deleted when they expire, also once it is switched off
    let demo = if let Some(ds) = demo_state {
        crate::demo::spawn_purge(ds.demo_db().clone(), cfg.clone());
        if cfg.demo_shares_smdp() {
            tracing::info!("test eSIM codes on the SM-DP+'s own address ({}): their downloads move to the demo database", cfg.smdp_address);
        } else if cfg.demo.listen == cfg.es9p.listen {
            let es9 = ds.es9p(pki.clone());
            app = by_host(app, es9, host_of(&cfg.demo.smdp_address));
            tracing::info!("test eSIM codes ({}) on the ES9+ listener, by host name", cfg.demo.smdp_address);
        } else {
            let es9 = ds.es9p(pki.clone());
            let listener = tokio::net::TcpListener::bind(cfg.demo.listen).await.with_context(|| format!("binding the test eSIM page's ES9+ listener {}", cfg.demo.listen))?;
            let tls = match (cfg.es9p.tls, &cfg.es9p.tls_cert, &cfg.es9p.tls_key) {
                (true, Some(c), Some(k)) => Some(load_tls(c, k).context("demo ES9+ TLS")?),
                _ => None,
            };
            tracing::info!("test eSIM codes ({}) on {}://{}", cfg.demo.smdp_address, if tls.is_some() { "https" } else { "http" }, cfg.demo.listen);
            tokio::spawn(async move {
                if let Err(e) = serve_router(listener, es9, tls, None).await {
                    tracing::error!("test eSIM ES9+ listener: {e:#}");
                }
            });
        }
        tracing::info!("test eSIM page in the portal (database {}, templates {:?}, profiles kept {} h)", cfg.demo_db_path().display(), cfg.demo.templates, cfg.demo.lifetime_hours);
        Some(crate::demo::router(ds))
    } else {
        if cfg.demo_db_path().exists() {
            tracing::info!("test eSIM page off: the profiles in {} are still deleted when they expire", cfg.demo_db_path().display());
            crate::demo::spawn_purge(Arc::new(crate::demo::open_db(&cfg)?), cfg.clone());
        }
        None
    };

    if cfg.portal.enabled {
        let papp = Arc::new(AdminState { cfg: cfg.clone(), db: db.clone(), pki: pki.clone(), token: String::new(), started_at: crate::util::now(), imports: Default::default() });
        let mut prouter = crate::portal::router(crate::portal::PortalState::new(papp));
        if let Some(d) = demo {
            prouter = prouter.merge(d);
        }
        if cfg.portal_shares_es9() {
            tracing::info!("portal on the ES9+ listener for host {} (public URL {}, registration {:?})", cfg.portal_host(), cfg.portal.public_url, cfg.portal.registration);
            app = by_host(app, prouter, cfg.portal_host());
        } else {
            let r = crate::portal::serve(&cfg, prouter).await?;
            tokio::spawn(async move {
                if let Err(e) = r.await {
                    tracing::error!("portal listener: {e:#}");
                }
            });
        }
    }

    // admin listener
    if cfg.admin.enabled {
        match cfg.admin_token()? {
            Some(token) if token.len() >= 16 => {
                let ast = Arc::new(AdminState { cfg: cfg.clone(), db: db.clone(), pki: pki.clone(), token, started_at: crate::util::now(), imports: Default::default() });
                let listener = tokio::net::TcpListener::bind(cfg.admin.listen).await.with_context(|| format!("binding admin listener {}", cfg.admin.listen))?;
                let tls = match (&cfg.admin.tls_cert, &cfg.admin.tls_key) {
                    (Some(c), Some(k)) => Some(load_tls(c, k).context("admin TLS")?),
                    _ => None,
                };
                let allowed = Some(Arc::new(cfg.admin.allowed_clients.clone()));
                tracing::info!(
                    "admin API{} on {}://{}{}",
                    if cfg.admin.web_ui { " + web console" } else { "" },
                    if tls.is_some() { "https" } else { "http" },
                    cfg.admin.listen,
                    if cfg.admin.allowed_clients.is_empty() { String::new() } else { format!(" (clients: {:?})", cfg.admin.allowed_clients) }
                );
                let r = admin::router(ast);
                tokio::spawn(async move {
                    if let Err(e) = serve_router(listener, r, tls, allowed).await {
                        tracing::error!("admin listener: {e}");
                    }
                });
            }
            Some(_) => bail!("admin token must be at least 16 characters (generate one with `freersp gen-token`)"),
            None => tracing::warn!("no admin token configured: admin API and web console disabled"),
        }
    }

    let listener = tokio::net::TcpListener::bind(cfg.es9p.listen).await.with_context(|| format!("binding ES9+ listener {}", cfg.es9p.listen))?;
    tracing::info!(
        "ES9+ on {}://{} for SM-DP+ address {}",
        if cfg.es9p.tls { "https" } else { "http" },
        cfg.es9p.listen,
        cfg.smdp_address
    );
    let tls = if cfg.es9p.tls {
        Some(load_es9_tls(&cfg)?)
    } else {
        None
    };
    serve_router(listener, app, tls, None).await
}

#[cfg(test)]
mod tests {
    #[test]
    fn requests_go_by_host() {
        use tower::ServiceExt;
        let es9 = axum::Router::new().fallback(|| async { "es9" });
        let portal = axum::Router::new().fallback(|| async { "portal" });
        let app = super::by_host(es9, portal, "portal.example.com".into());
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let body = |host: &str, uri: &str| {
            let req = axum::http::Request::builder().uri(uri).header("host", host).body(axum::body::Body::empty()).unwrap();
            rt.block_on(async {
                let r = app.clone().oneshot(req).await.unwrap();
                String::from_utf8(axum::body::to_bytes(r.into_body(), 100).await.unwrap().to_vec()).unwrap()
            })
        };
        assert_eq!(body("Portal.Example.com", "/portal/config"), "portal");
        assert_eq!(body("portal.example.com:443", "/"), "portal");
        assert_eq!(body("smdp.example.com", "/gsma/rsp2/es9plus/initiateAuthentication"), "es9");
        assert_eq!(body("smds.example.com:443", "/"), "es9");
        assert_eq!(body("portal.example.com.evil", "/"), "es9");
        // an absolute URI names the host
        assert_eq!(body("smdp.example.com", "https://portal.example.com/portal/config"), "portal");
    }

    /// Certificates are read again (all or nothing) on reload.
    #[test]
    fn certificate_files() {
        let base = std::env::temp_dir().join(format!("rsp-certfiles-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
        crate::web::gen_admin_tls(&base, &["one.example.com".into()], &[]).unwrap();
        let pem = std::fs::read(base.join("admin.pem")).unwrap();
        let der = super::read_cert_chain(&base.join("admin.pem")).unwrap();
        // text before the PEM block (openssl pkcs12 -nokeys), and DER
        let mut bag = b"Bag Attributes\n    friendlyName: one\nsubject=CN = one.example.com\n".to_vec();
        bag.extend_from_slice(&pem);
        std::fs::write(base.join("bag.pem"), bag).unwrap();
        assert_eq!(super::read_cert_chain(&base.join("bag.pem")).unwrap(), der);
        std::fs::write(base.join("cert.der"), der[0].as_ref()).unwrap();
        assert_eq!(super::read_cert_chain(&base.join("cert.der")).unwrap(), vec![der[0].clone()]);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn certificates_reload() {
        let base = std::env::temp_dir().join(format!("rsp-reload-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
        let (a, b) = (base.join("a"), base.join("b"));
        crate::web::gen_admin_tls(&a, &["one.example.com".into()], &[]).unwrap();
        crate::web::gen_admin_tls(&b, &["two.example.com".into()], &[]).unwrap();
        let live = base.join("live");
        std::fs::create_dir_all(&live).unwrap();
        let put = |from: &std::path::Path| {
            std::fs::copy(from.join("admin.pem"), live.join("cert.pem")).unwrap();
            std::fs::copy(from.join("admin.key.pem"), live.join("key.pem")).unwrap();
        };
        put(&a);
        let store = super::CertStore::load("test", super::CertSources { default: (live.join("cert.pem"), live.join("key.pem")), by_name: vec![] }).unwrap();
        let first = store.certificate_for(None);
        put(&b);
        let (n, errors) = super::reload_all();
        assert!(n >= 1 && errors.is_empty(), "{errors:?}");
        let second = store.certificate_for(None);
        assert_ne!(first, second, "the new certificate is served");
        assert_eq!(second, super::read_cert_chain(&b.join("admin.pem")).unwrap()[0].to_vec());
        // a broken pair: the certificates in use stay
        std::fs::copy(a.join("admin.key.pem"), live.join("key.pem")).unwrap();
        assert!(store.reload().is_err());
        assert_eq!(store.certificate_for(None), second);
    }

    #[test]
    fn hosts_of_addresses() {
        assert_eq!(super::host_of("SMDS.Example.com:8443"), "smds.example.com");
        assert_eq!(super::host_of("smds.example.com"), "smds.example.com");
        assert_eq!(super::host_of("127.0.0.1:443"), "127.0.0.1");
        // IPv6, with or without brackets and port: never cut inside the address
        assert_eq!(super::host_of("[2001:DB8::1]:443"), "2001:db8::1");
        assert_eq!(super::host_of("[::1]"), "::1");
        assert_eq!(super::host_of("::1"), "::1");
        assert_eq!(super::host_of("2001:db8::1"), "2001:db8::1");
        let req = |host: &str| axum::http::Request::builder().uri("/").header("host", host).body(()).unwrap();
        assert_eq!(super::request_host(&req("[2001:db8::1]:8443")).as_deref(), Some("2001:db8::1"));
        assert_eq!(super::request_host(&req("Portal.Example.com:443")).as_deref(), Some("portal.example.com"));
    }
}
