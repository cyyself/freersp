//! The client of a platform's portal tenant API (`/portal/api/t/<org>/...`),
//! authenticated with an organisation API key (`rsk_...`).
//!
//! The key is kept in memory as a zeroizing string, sent only in the
//! `Authorization` header, and only over HTTPS (plain HTTP to the local
//! machine is allowed for tests and SSH tunnels).  Saved logins live in
//! `$XDG_CONFIG_HOME/freersp/login.toml` (or `~/.config/...`), mode 600.

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{header, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// The largest response read (QR pictures, lists).
const MAX_RESPONSE: usize = 64 * 1024 * 1024;

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Where and how to reach the platform.
#[derive(Clone, Serialize, Deserialize)]
pub struct Login {
    /// The portal's base URL, e.g. `https://portal.example.com`.
    pub server: String,
    pub api_key: Zeroizing<String>,
    /// A CA certificate (PEM) to trust besides the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// The key's organisation (slug), saved at login: commands then go
    /// straight to its tenant API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("server", &self.server).field("api_key", &"<hidden>").field("ca_file", &self.ca_file).field("org", &self.org).finish()
    }
}

/// Check and normalise a server URL: https, or http to the local machine.
pub fn normalise_server(url: &str) -> Result<String> {
    let url = url.trim().trim_end_matches('/');
    let (scheme, rest) = url.split_once("://").ok_or_else(|| anyhow!("--server must be a URL like https://portal.example.com"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if let Some(v6) = authority.strip_prefix('[') { v6.split(']').next().unwrap_or_default() } else { authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority) };
    if host.is_empty() || authority.contains('@') || url.contains(['?', '#']) || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("--server {url:?} is not a usable URL (scheme://host[:port][/path])");
    }
    match scheme {
        "https" => {}
        "http" => {
            let local = host == "localhost" || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
            if !local {
                bail!("--server {url:?}: use https (the API key must not travel in the clear); http is only allowed to this machine");
            }
        }
        _ => bail!("--server {url:?} must start with https://"),
    }
    Ok(url.to_string())
}

/// The saved login's path.
pub fn login_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("freersp").join("login.toml"))
}

/// Read the saved login, if any.  A file others can read is refused.
pub fn load_login(path: &Path) -> Result<Option<Login>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
            bail!("{} holds an API key: it must be a plain file readable by you only (chmod 600)", path.display());
        }
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    let l: Login = toml::from_str(&text).map_err(|_| anyhow!("{} is not a valid login file (run freersp login again)", path.display()))?;
    Ok(Some(l))
}

/// Save a login (mode 600, its directory 700), replacing an earlier one.
pub fn save_login(path: &Path, l: &Login) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().context("login path has no directory")?;
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir).with_context(|| format!("creating {}", dir.display()))?;
    let text = Zeroizing::new(toml::to_string(l)?);
    // written next to it and renamed: never a half-written or readable file
    let tmp = dir.join(format!(".login.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// A request body.  Bodies that may hold keys are owned zeroizing buffers,
/// handed to the HTTP stack without a copy and wiped when it is done.
pub enum Body<'a> {
    Empty,
    Json(&'a Value),
    /// JSON already serialized (UPPs, keys)
    JsonBytes(Zeroizing<Vec<u8>>),
    /// a sheet (CSV / tab separated)
    Text(Zeroizing<Vec<u8>>),
}

/// A connection to one organisation's tenant API.
pub struct Remote {
    base: String,
    key: Zeroizing<String>,
    client: HttpsClient,
    rt: tokio::runtime::Runtime,
    /// The organisation's slug (saved at login, or asked from the platform).
    pub org: String,
}

/// The certificates of a PEM file.
fn read_cert_chain(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut data.as_slice()).collect::<std::result::Result<Vec<_>, _>>().with_context(|| format!("{} is not a PEM certificate file", path.display()))?;
    if certs.is_empty() {
        bail!("{} holds no certificate", path.display());
    }
    Ok(certs)
}

fn tls_client(ca_file: Option<&Path>) -> Result<HttpsClient> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = ca_file {
        for c in read_cert_chain(ca)? {
            roots.add(c).with_context(|| format!("CA file {}", ca.display()))?;
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = hyper_rustls::HttpsConnectorBuilder::new().with_tls_config(tls).https_or_http().enable_http1().build();
    // vectored writes: bodies are not copied into hyper's own (unwiped) write buffer
    Ok(Client::builder(hyper_util::rt::TokioExecutor::new()).http1_writev(true).build(conn))
}

impl Remote {
    /// Connect; the key's organisation comes from the saved login, or is
    /// asked from the platform (`/portal/api/key`).
    pub fn connect(l: &Login) -> Result<Remote> {
        let base = normalise_server(&l.server)?;
        if !l.api_key.starts_with("rsk_") {
            bail!("that is not an organisation API key (they start with rsk_; create one under API keys in the portal)");
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let client = rt.block_on(async { tls_client(l.ca_file.as_deref()) })?;
        let mut r = Remote { base, key: l.api_key.clone(), client, rt, org: l.org.clone().unwrap_or_default() };
        if r.org.is_empty() {
            r.org = r.whoami()?["organisation"]["slug"].as_str().context("unexpected answer from the portal")?.to_string();
        }
        Ok(r)
    }

    /// What the platform says the key is: organisation, key name, role.
    pub fn whoami(&self) -> Result<Value> {
        let (status, body) = self.call_url(Method::GET, &format!("{}/portal/api/key", self.base), Body::Empty)?;
        if status == StatusCode::NOT_FOUND {
            bail!("{} is not a freersp portal (or a version without the remote CLI)", self.base);
        }
        self.json_or_error(status, &body)
    }

    pub fn server(&self) -> &str {
        &self.base
    }

    fn call_url(&self, method: Method, url: &str, body: Body<'_>) -> Result<(StatusCode, Bytes)> {
        let mut auth = header::HeaderValue::from_str(&Zeroizing::new(format!("Bearer {}", self.key.as_str()))).map_err(|_| anyhow!("the API key has characters a header cannot carry"))?;
        auth.set_sensitive(true);
        let mut b = hyper::Request::builder().method(method).uri(url).header(header::AUTHORIZATION, auth).header(header::USER_AGENT, concat!("freersp/", env!("CARGO_PKG_VERSION")));
        let data: Bytes = match body {
            Body::Empty => Bytes::new(),
            Body::Json(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(serde_json::to_vec(v)?)
            }
            Body::JsonBytes(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Bytes::from_owner(v)
            }
            Body::Text(t) => {
                b = b.header(header::CONTENT_TYPE, "text/csv; charset=utf-8");
                Bytes::from_owner(t)
            }
        };
        let req = b.body(Full::new(data)).map_err(|e| anyhow!("bad request: {e}"))?;
        let exchange = async {
            let resp = self.client.request(req).await.map_err(|e| anyhow!("{}: {}", self.base, error_chain(&e)))?;
            let status = resp.status();
            let body = http_body_util::Limited::new(resp.into_body(), MAX_RESPONSE).collect().await.map_err(|_| anyhow!("{}: response too large or unreadable", self.base))?.to_bytes();
            Ok::<_, anyhow::Error>((status, body))
        };
        self.rt.block_on(async { tokio::time::timeout(Duration::from_secs(300), exchange).await }).map_err(|_| anyhow!("{}: no answer within 5 minutes", self.base))?
    }

    /// The JSON body of a response.  A success must be JSON: anything else
    /// (a proxy's HTML page, a wrong URL) is not the platform's answer and
    /// must not pass for one (an empty list, a done deletion).
    fn parse(&self, status: StatusCode, body: &[u8]) -> Result<Value> {
        match serde_json::from_slice(body) {
            Ok(v) => Ok(v),
            Err(_) if !status.is_success() => Ok(Value::Null),
            Err(_) if status == StatusCode::NO_CONTENT && body.is_empty() => Ok(Value::Null),
            Err(_) => bail!("{}: the answer (HTTP {status}) is not the platform's API (not JSON): is this the portal's URL?", self.base),
        }
    }

    fn json_or_error(&self, status: StatusCode, body: &[u8]) -> Result<Value> {
        let v = self.parse(status, body)?;
        if status.is_success() {
            return Ok(v);
        }
        let msg = v["error"].as_str().map(str::to_string).unwrap_or_else(|| format!("HTTP {status}"));
        match status {
            StatusCode::UNAUTHORIZED => bail!("{msg} (log in again: freersp login --server {})", self.base),
            _ => bail!("{msg}"),
        }
    }

    /// A tenant API call: `path` is relative to `/portal/api/t/<org>/`.
    /// Returns the status and the JSON body, whatever the status.
    pub fn call(&self, method: Method, path: &str, body: Body<'_>) -> Result<(StatusCode, Value)> {
        let (status, bytes) = self.call_url(method, &self.url(path), body)?;
        let v = self.parse(status, &bytes)?;
        Ok((status, v))
    }

    /// A tenant API call that must succeed.
    pub fn json(&self, method: Method, path: &str, body: Body<'_>) -> Result<Value> {
        let (status, bytes) = self.call_url(method, &self.url(path), body)?;
        self.json_or_error(status, &bytes)
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.json(Method::GET, path, Body::Empty)
    }

    /// Raw bytes (QR pictures).
    pub fn bytes(&self, path: &str) -> Result<Vec<u8>> {
        let (status, bytes) = self.call_url(Method::GET, &self.url(path), Body::Empty)?;
        if !status.is_success() {
            self.json_or_error(status, &bytes)?;
        }
        Ok(bytes.to_vec())
    }

    fn url(&self, path: &str) -> String {
        format!("{}/portal/api/t/{}/{}", self.base, self.org, path.trim_start_matches('/'))
    }
}

/// A URL path segment (ICCIDs, matching IDs, names).
pub fn seg(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A query string from (name, value) pairs; `None` values are left out.
pub fn query(pairs: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = pairs.iter().filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", seg(v)))).collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers() {
        assert_eq!(normalise_server("https://portal.example.com/").unwrap(), "https://portal.example.com");
        assert_eq!(normalise_server("https://example.com/rsp").unwrap(), "https://example.com/rsp");
        assert_eq!(normalise_server("http://127.0.0.1:8082").unwrap(), "http://127.0.0.1:8082");
        assert_eq!(normalise_server("http://localhost:8082").unwrap(), "http://localhost:8082");
        assert!(normalise_server("http://[::1]:8082").is_ok());
        for bad in ["http://portal.example.com", "ftp://x", "portal.example.com", "https://", "https://user@host", "https://host/?x", "http://127.0.0.1.example.com"] {
            assert!(normalise_server(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn query_strings() {
        assert_eq!(query(&[("state", Some("available".into())), ("q", None), ("group", Some("a b&c".into()))]), "?state=available&group=a%20b%26c");
        assert_eq!(query(&[("q", None)]), "");
        assert_eq!(seg("LPA:1$x"), "LPA%3A1%24x");
    }

    #[test]
    fn logins_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("freersp-login-{}-{}", std::process::id(), crate::random_hex(4)));
        let p = d.join("freersp/login.toml");
        assert!(load_login(&p).unwrap().is_none());
        let l = Login { server: "https://portal.example.com".into(), api_key: Zeroizing::new("rsk_abc".into()), ca_file: None, org: Some("acme".into()) };
        save_login(&p, &l).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        let back = load_login(&p).unwrap().unwrap();
        assert_eq!((back.server.as_str(), back.api_key.as_str(), back.org.as_deref()), ("https://portal.example.com", "rsk_abc", Some("acme")));
        assert!(!format!("{back:?}").contains("rsk_abc"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_login(&p).unwrap_err().to_string().contains("chmod 600"));
    }
}
