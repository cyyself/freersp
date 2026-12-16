//! Test harness: a private PKI, the server router in-process, and virtual
//! eUICCs driven by the in-process LPA.

#![allow(dead_code)]

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use http_body_util::BodyExt;
use rsp_server::config::{CredentialConfig, Protection, SegmentationConfig};
use rsp_server::db::Db;
use rsp_server::es9p::{self, AppState};
use rsp_server::inventory::{self, OrderKind, OrderSpec, ProfileMeta};
use rsp_server::pki::ServerPki;
use rsp_server::tenancy::{Scope, DEFAULT_TENANT};
use rsp_server::Config;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;
use veuicc::lpa::{EsResponse, Es9Transport, Lpa};
use veuicc::pki::{make_eid, Pki, PkiOptions};
use veuicc::Card;

pub const ADDR: &str = "testsmdpplus1.example.com:8443";
/// The built-in SM-DS (another name for the same server).
pub const SMDS_ADDR: &str = "testsmds.example.com:8443";
/// The test eSIM page's SM-DP+ address (its own database and ES9+).
pub const DEMO_ADDR: &str = "testsmdpdemo.example.com:8443";

pub struct Harness {
    pub pki: Pki,
    pub dir: PathBuf,
    pub cfg: Arc<Config>,
    pub db: Arc<Db>,
    pub state: Arc<AppState>,
    pub router: axum::Router,
    /// Portal (with `Options::portal`) and admin API routers.
    pub portal: axum::Router,
    pub admin: axum::Router,
    /// The test eSIM page (with `Options::demo`; its API is on `portal`).
    pub demo: Option<Arc<rsp_server::demo::DemoState>>,
    /// Its ES9+ (the demo database, under `DEMO_ADDR`).
    pub demo_es9: Option<axum::Router>,
    /// With `RSP_TEST_DB_URL`: the server and the database made for this test.
    pub test_db: Option<(String, String)>,
}

/// `RSP_TEST_DB_URL` (a PostgreSQL or MySQL URL with the right to create
/// databases): every harness gets a database of its own there, dropped at
/// the end; else a SQLite file.
pub fn test_db_url() -> Option<String> {
    std::env::var("RSP_TEST_DB_URL").ok().filter(|u| !u.is_empty())
}

/// `url` naming another database (the URL options that would name one
/// instead are left out: the tests must not write to the database named in
/// `RSP_TEST_DB_URL`).
pub fn with_database(url: &str, name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => {
            let kept: Vec<&str> = q.split('&').filter(|kv| !matches!(kv.split('=').next(), Some("dbname" | "db_name" | "database" | ""))).collect();
            (b, if kept.is_empty() { String::new() } else { format!("?{}", kept.join("&")) })
        }
        None => (url, String::new()),
    };
    let (scheme, rest) = base.split_once("://").expect("a URL");
    // (the authority ends at the first / after the user's password)
    let at = rest.rfind('@').map_or(0, |i| i + 1);
    let host = &rest[..rest[at..].find('/').map_or(rest.len(), |j| at + j)];
    format!("{scheme}://{host}/{name}{query}")
}

pub fn make_database(url: &str) -> (String, String) {
    let name = format!("rsp_t_{}", hex::encode(rsp_crypto::random_bytes::<6>()));
    let c = rsp_server::sql::Connection::connect(url, &Default::default()).expect("RSP_TEST_DB_URL");
    c.execute_batch(&format!("CREATE DATABASE {name}")).unwrap();
    (url.to_string(), name)
}

pub fn drop_database(url: &str, name: &str) {
    if let Ok(c) = rsp_server::sql::Connection::connect(url, &Default::default()) {
        let sql = match c.kind() {
            rsp_server::sql::Kind::Postgres => format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
            _ => format!("DROP DATABASE IF EXISTS {name}"),
        };
        if let Err(e) = c.execute_batch(&sql) {
            eprintln!("test database {name} not dropped: {e}");
        }
    } else {
        eprintln!("test database {name} not dropped: cannot connect");
    }
}

pub const ADMIN_TOKEN: &str = "test-admin-token-0123456789";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rsp-server-test-{tag}-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub struct Options {
    pub protection: Protection,
    pub segmentation: SegmentationConfig,
    pub auth_failures_per_minute: u32,
    pub default_smdp_lookup: bool,
    /// Enable the portal (and a master key) with this registration mode.
    pub portal: Option<rsp_server::config::Registration>,
    /// Enable the built-in SM-DS.
    pub smds: bool,
    /// The portal sends no e-mail (`portal.mail = false`; on by default here,
    /// since most portal tests follow the e-mailed links).
    pub no_mail: bool,
    /// Use the certificates written by `freersp certs generate` into this
    /// directory (CI, EUM, DPauth, DPpb, DPtls, DSauth, with their keys).
    pub certs: Option<PathBuf>,
    /// Enable the test eSIM page (`enabled`, the portal and a master key are set here).
    pub demo: Option<rsp_server::config::DemoConfig>,
    /// Keep an empty `demo.smdp_address` (the SM-DP+'s own address, the
    /// default) instead of making it `DEMO_ADDR`.
    pub demo_on_smdp: bool,
    /// A SQLite file even with `RSP_TEST_DB_URL` (the source of `db copy`).
    pub sqlite: bool,
}

/// The test PKI and the server's `[pki]` from a `certs generate` directory.
fn generated_pki(d: &std::path::Path) -> (Pki, rsp_server::config::PkiConfig) {
    use veuicc::pki::KeyCert;
    let kc = |cert: &str, key: &str| KeyCert {
        cert: std::fs::read(d.join(cert)).unwrap(),
        key: rsp_crypto::SigningKey::from_file(d.join(key).to_str().unwrap()).unwrap(),
    };
    let eum = kc("EUM/CERT_EUM_ECDSA_NIST.der", "EUM/SK_EUM_ECDSA_NIST.pem");
    let iin = rsp_crypto::Certificate::from_der(&eum.cert).unwrap().permitted_iins()[0].clone();
    let pki = Pki {
        ci: kc("CertificateIssuer/CERT_CI_ECDSA_NIST.der", "CI-key/SK_CI_ECDSA_NIST.pem"),
        dpauth: kc("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der", "DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"),
        dppb: kc("DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der", "DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"),
        dptls: kc("DPtls/CERT_S_SM_DP_TLS_NIST.der", "DPtls/SK_S_SM_DP_TLS_NIST.pem"),
        eum,
        iin,
        dsauth: Some(kc("DSauth/CERT_S_SM_DSauth_ECDSA_NIST.der", "DSauth/SK_S_SM_DSauth_ECDSA_NIST.pem")),
    };
    #[derive(serde::Deserialize)]
    struct Snippet {
        pki: rsp_server::config::PkiConfig,
    }
    let snippet: Snippet = toml::from_str(&std::fs::read_to_string(d.join("freersp.toml")).unwrap()).unwrap();
    (pki, snippet.pki)
}

impl Default for Options {
    fn default() -> Self {
        Options { protection: Protection::Ppk, segmentation: SegmentationConfig::Pysim, auth_failures_per_minute: 100, default_smdp_lookup: false, portal: None, smds: false, certs: None, no_mail: false, demo: None, demo_on_smdp: false, sqlite: false }
    }
}

impl Harness {
    pub fn new(tag: &str) -> Harness {
        Self::with(tag, Options::default())
    }

    pub fn with(tag: &str, o: Options) -> Harness {
        let dir = tmpdir(tag);
        let mut cfg = Config { smdp_address: ADDR.into(), ..Default::default() };
        cfg.db_path = dir.join("rsp.db");
        cfg.default_spn = "Test SPN".into();
        cfg.default_smdp_lookup = o.default_smdp_lookup;
        let pki = if let Some(d) = &o.certs {
            let (pki, pki_cfg) = generated_pki(d);
            cfg.pki = pki_cfg;
            pki
        } else {
            let pki = Pki::generate(&PkiOptions::default());
            pki.write(&dir.join("pki")).unwrap();
            cfg.pki.ci_certs = vec![dir.join("pki/ci/ci.der")];
            let p = |s: &str| dir.join("pki").join(s);
            cfg.pki.credentials = vec![CredentialConfig {
                name: "test".into(),
                dpauth_cert: p("dpauth/dpauth.der"),
                dpauth_key: p("dpauth/dpauth.key.pem"),
                dppb_cert: p("dppb/dppb.der"),
                dppb_key: p("dppb/dppb.key.pem"),
            }];
            cfg.pki.ds_credentials = vec![rsp_server::config::DsCredentialConfig { name: "test-ds".into(), dsauth_cert: p("dsauth/dsauth.der"), dsauth_key: p("dsauth/dsauth.key.pem") }];
            pki
        };
        cfg.smds.enabled = o.smds;
        cfg.smds.address = SMDS_ADDR.into();
        cfg.bpp.protection = o.protection;
        cfg.bpp.segmentation = o.segmentation;
        cfg.limits.auth_failures_per_minute = o.auth_failures_per_minute;
        if o.portal.is_some() || o.demo.is_some() {
            let key = dir.join("master.key");
            {
                use std::os::unix::fs::OpenOptionsExt;
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&key).unwrap();
                writeln!(f, "{}", rsp_server::store::generate_master_key().as_str()).unwrap();
            }
            cfg.storage.master_key_file = Some(key);
        }
        if let Some(d) = o.demo.clone() {
            let smdp_address = if d.smdp_address.is_empty() && !o.demo_on_smdp { DEMO_ADDR.into() } else { d.smdp_address.clone() };
            let dir = d.dir.clone().or_else(|| Some(dir.join("demo")));
            cfg.demo = rsp_server::config::DemoConfig { enabled: true, smdp_address, dir, ..d };
        }
        if let Some(reg) = o.portal.or(o.demo.as_ref().map(|_| rsp_server::config::Registration::Approval)) {
            cfg.portal.enabled = true;
            cfg.portal.registration = reg;
            cfg.portal.password_iterations = 1000;
            cfg.portal.secure_cookies = false;
            cfg.portal.public_url = "https://portal.example.com".into();
            cfg.portal.mail = !o.no_mail;
        }
        let test_db = if o.sqlite { None } else { test_db_url().map(|u| make_database(&u)) };
        if let Some((url, name)) = &test_db {
            cfg.db_url = Some(with_database(url, name));
        }
        cfg.validate().unwrap();
        let cfg = Arc::new(cfg);
        let db = Arc::new(Db::from_config(&cfg).unwrap());
        let spki = Arc::new(ServerPki::load(&cfg.pki).unwrap());
        // the test eSIM page, as in `serve`: on the SM-DP+'s own address, the
        // main ES9+ hands its downloads over
        let demo = o.demo.map(|_| rsp_server::demo::DemoState::new(cfg.clone(), db.clone()).unwrap());
        let mut st = AppState::new(cfg.clone(), db.clone(), spki.clone());
        if let (Some(ds), true) = (&demo, cfg.demo_shares_smdp()) {
            st.demo = Some(ds.es9p_state(spki.clone()));
        }
        let state = Arc::new(st);
        let router = es9p::router(state.clone());
        let app = Arc::new(rsp_server::admin::AdminState { cfg: cfg.clone(), db: db.clone(), pki: spki.clone(), token: ADMIN_TOKEN.into(), started_at: 0, imports: Default::default() });
        let mut portal = rsp_server::portal::router(rsp_server::portal::PortalState::new(app.clone()));
        let admin = rsp_server::admin::router(app);
        // its API joins the portal
        let mut demo_es9 = None;
        if let Some(ds) = &demo {
            portal = portal.merge(rsp_server::demo::router(ds.clone()));
            demo_es9 = Some(ds.es9p(spki.clone()));
        }
        Harness { pki, dir, cfg, db, state, router, portal, admin, demo, demo_es9, test_db }
    }

    /// The harness's database opened again, with these keys (SQLite file or server).
    pub fn reopen(&self, keys: rsp_server::store::Keyring) -> anyhow::Result<Db> {
        match &self.cfg.db_url {
            Some(url) => Db::connect(url, &self.cfg.db_server()?.map(|(_, o)| o).unwrap_or_default(), keys),
            None => Db::open_with(&self.cfg.db_path, keys),
        }
    }

    pub fn card(&self, n: u32) -> Card {
        let eid = make_eid(&self.pki.iin, &format!("{:022}", 1000 + n));
        veuicc::new_card(&self.pki, &eid, &[])
    }

    /// Another server on the same database (several servers, one database):
    /// its own connection and ES9+ state.
    pub fn second_server(&self) -> axum::Router {
        let db = Arc::new(Db::from_config(&self.cfg).unwrap());
        let spki = Arc::new(ServerPki::load(&self.cfg.pki).unwrap());
        es9p::router(Arc::new(AppState::new(self.cfg.clone(), db, spki)))
    }

    pub fn transport(&self) -> RouterTransport {
        RouterTransport { router: self.router.clone(), peer: "192.0.2.10:40000".parse().unwrap() }
    }

    pub fn lpa<'c>(&self, card: &'c mut Card) -> Lpa<'c, RouterTransport> {
        Lpa::new(card, self.transport())
    }

    /// An LPA for the test eSIM page's codes (its own ES9+ and database).
    pub fn demo_lpa<'c>(&self, card: &'c mut Card) -> Lpa<'c, RouterTransport> {
        Lpa::new(card, RouterTransport { router: self.demo_es9.clone().expect("Options::demo"), peer: "192.0.2.10:40000".parse().unwrap() })
    }

    /// Import `n` synthetic profiles; returns their ICCIDs.
    pub fn import(&self, n: usize, first: u64) -> Vec<String> {
        (0..n)
            .map(|i| {
                let body = format!("{:010}", first + i as u64);
                let iccid = format!("890010100{body}");
                let upp = rsp_asn1::saip::synthetic_upp(&iccid, "test", 6, 1200);
                let meta = ProfileMeta { name: Some(format!("Test {}", first + i as u64)), msisdn: Some(format!("+1555{body}")), ..Default::default() };
                inventory::import_profile(&self.db, &inventory::ImportCtx::operator(DEFAULT_TENANT, "test"), &upp, &meta, None).unwrap();
                iccid
            })
            .collect()
    }

    pub fn order(&self, kind: OrderKind, iccids: &[String]) -> rsp_server::db::Order {
        self.order_with(kind, iccids, |_| {})
    }

    pub fn order_with(&self, kind: OrderKind, iccids: &[String], f: impl FnOnce(&mut OrderSpec)) -> rsp_server::db::Order {
        let ids = self.db.with(|c| inventory::resolve_profile_spec(c, Scope::All, &iccids.join(","))).unwrap();
        let mut spec = OrderSpec { kind, profile_ids: ids, matching_id: None, max_downloads: None, bound_eid: None, expires_at: None, confirmation_code: None, note: None, tenant_order_cap: None };
        f(&mut spec);
        inventory::create_order(&self.db, Scope::All, &spec, "test").unwrap()
    }

    pub fn ac(&self, o: &rsp_server::db::Order) -> String {
        rsp_server::util::activation_code(ADDR, &o.matching_id, o.cc_required)
    }

    pub fn profile(&self, iccid: &str) -> rsp_server::db::Profile {
        self.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::All, iccid)).unwrap().unwrap()
    }

    pub fn state_of(&self, iccid: &str) -> String {
        self.profile(iccid).state
    }

    pub fn order_row(&self, id: i64) -> rsp_server::db::Order {
        self.db.with(|c| rsp_server::db::get_order(c, id)).unwrap().unwrap()
    }

    pub fn notification_count(&self, sql_where: &str) -> i64 {
        self.db.with(|c| Ok(c.query_row(&format!("SELECT count(*) FROM notifications WHERE {sql_where}"), [], |r| r.get(0))?)).unwrap()
    }

    pub async fn post(&self, function: &str, body: Value) -> EsResponse {
        self.transport().call(ADDR, function, body).await.unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some((url, name)) = &self.test_db {
            drop_database(url, name);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone)]
pub struct RouterTransport {
    pub router: axum::Router,
    pub peer: SocketAddr,
}

impl Es9Transport for RouterTransport {
    async fn call(&mut self, address: &str, function: &str, body: Value) -> anyhow::Result<EsResponse> {
        assert!(address == ADDR || address == SMDS_ADDR || address == DEMO_ADDR, "LPA must talk to the configured SM-DP+ (or SM-DS, or test eSIM) address");
        let mut req = Request::builder()
            .method("POST")
            .uri(format!("/gsma/rsp2/es9plus/{function}"))
            .header("content-type", "application/json")
            .header("x-admin-protocol", "gsma/rsp/v2.2.0")
            .header("user-agent", "gsma-rsp-lpad")
            .body(Body::from(body.to_string()))?;
        req.extensions_mut().insert(ConnectInfo(self.peer));
        let resp = self.router.clone().oneshot(req).await?;
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await?.to_bytes();
        let body = if bytes.is_empty() { None } else { Some(serde_json::from_slice(&bytes)?) };
        Ok(EsResponse { status, body })
    }
}

/// The SGP.22 status codes of a failed download.
pub fn server_error(e: &anyhow::Error) -> Option<(String, String)> {
    e.downcast_ref::<veuicc::lpa::ServerError>().map(|s| (s.subject_code.clone(), s.reason_code.clone()))
}

/// HTTP client for the portal / admin routers (keeps the session cookie).
#[derive(Clone)]
pub struct Http {
    pub router: axum::Router,
    pub cookie: Option<String>,
    pub bearer: Option<String>,
    pub console_header: bool,
    pub peer: SocketAddr,
}

#[derive(Debug)]
pub struct HttpResp {
    pub status: u16,
    pub headers: axum::http::HeaderMap,
    pub body: Value,
    pub raw: Vec<u8>,
}

impl Http {
    pub fn new(router: &axum::Router) -> Http {
        Http { router: router.clone(), cookie: None, bearer: None, console_header: true, peer: "198.51.100.20:5000".parse().unwrap() }
    }

    pub async fn req(&mut self, method: &str, path: &str, body: Option<Value>) -> HttpResp {
        match body {
            Some(v) => self.req_raw(method, path, Some(("application/json", v.to_string().into_bytes()))).await,
            None => self.req_raw(method, path, None).await,
        }
    }

    /// POST a text body (a sheet).
    pub async fn post_text(&mut self, path: &str, text: &str) -> HttpResp {
        self.req_raw("POST", path, Some(("text/csv", text.as_bytes().to_vec()))).await
    }

    pub async fn req_raw(&mut self, method: &str, path: &str, body: Option<(&str, Vec<u8>)>) -> HttpResp {
        let mut b = Request::builder().method(method).uri(path);
        if self.console_header {
            b = b.header("x-rsp-console", "1");
        }
        if let Some(c) = &self.cookie {
            b = b.header("cookie", format!("rsp_portal={c}"));
        }
        if let Some(t) = &self.bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let body = match body {
            Some((ct, v)) => {
                b = b.header("content-type", ct);
                Body::from(v)
            }
            None => Body::empty(),
        };
        let mut req = b.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo(self.peer));
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        for v in resp.headers().get_all("set-cookie") {
            let v = v.to_str().unwrap();
            if let Some(rest) = v.strip_prefix("rsp_portal=") {
                let val = rest.split(';').next().unwrap_or("");
                self.cookie = if val.is_empty() { None } else { Some(val.to_string()) };
            }
        }
        let raw = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        let body = serde_json::from_slice(&raw).unwrap_or(Value::Null);
        HttpResp { status, headers, body, raw }
    }

    pub async fn get(&mut self, path: &str) -> HttpResp {
        self.req("GET", path, None).await
    }
    pub async fn post(&mut self, path: &str, body: Value) -> HttpResp {
        self.req("POST", path, Some(body)).await
    }
    pub async fn patch(&mut self, path: &str, body: Value) -> HttpResp {
        self.req("PATCH", path, Some(body)).await
    }
    pub async fn delete(&mut self, path: &str) -> HttpResp {
        self.req("DELETE", path, None).await
    }
}

impl Harness {
    pub fn portal_client(&self) -> Http {
        Http::new(&self.portal)
    }

    pub fn admin_client(&self) -> Http {
        let mut h = Http::new(&self.admin);
        h.bearer = Some(ADMIN_TOKEN.into());
        h.peer = "127.0.0.1:5000".parse().unwrap();
        h
    }

    /// The newest one-time link token of `kind` (verify, reset, invite) mailed to `to`.
    pub fn mailed_token(&self, to: &str, kind: &str) -> String {
        let bodies: Vec<String> = self
            .db
            .with(|c| {
                let mut st = c.prepare("SELECT body FROM outbox WHERE to_addr=?1 AND body IS NOT NULL ORDER BY id DESC")?;
                let v = st.query_map([to], |r| r.get(0))?.collect::<rsp_server::sql::Result<Vec<String>>>()?;
                Ok(v)
            })
            .unwrap();
        for b in bodies {
            if let Some(i) = b.find(&format!("#/{kind}/")) {
                return b[i + kind.len() + 3..i + kind.len() + 3 + 64].to_string();
            }
        }
        panic!("no {kind} mail to {to}");
    }

    /// A user with an active account, owner of a new active tenant; logged in.
    pub async fn tenant_owner(&self, email: &str, org: &str) -> (Http, String) {
        let slug = self
            .db
            .tx(|tx| -> anyhow::Result<String> {
                let t = rsp_server::tenancy::create_tenant(
                    tx,
                    &rsp_server::tenancy::NewTenant { slug: rsp_server::tenancy::slug_from_name(tx, org)?, name: org.into(), status: "active".into(), ..Default::default() },
                    "test",
                )?;
                let u = rsp_server::accounts::create_user(tx, email, Some("Test User"), Some(&rsp_server::web::hash_password("correct horse battery", 1000)), "active", false)?;
                rsp_server::accounts::add_member(tx, t.id, u.id, rsp_server::tenancy::Role::Owner, "test")?;
                Ok(t.slug)
            })
            .unwrap();
        let mut c = self.portal_client();
        let r = c.post("/portal/auth/login", serde_json::json!({"email": email, "password": "correct horse battery"})).await;
        assert_eq!(r.status, 200, "{:?}", r.body);
        (c, slug)
    }
}

/// A synthetic UPP with an IMSI, base64 for the import API.
pub fn upp_b64(iccid: &str, imsi: &str) -> String {
    rsp_server::es9p::b64_encode(&rsp_asn1::saip::synthetic_upp_with_imsi(iccid, imsi, 3, 400))
}
