//! Configuration (TOML file + CLI overrides).

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address put into serverSigned1.serverAddress and into activation
    /// codes / notification configuration.  Must equal what clients use,
    /// including a non-standard `:port`.
    #[serde(default = "default_smdp_address")]
    pub smdp_address: String,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    /// A database server instead of the SQLite file `db_path`:
    /// `postgres://user@host/db` or `mysql://user@host/db`.  To another host
    /// always over TLS, its certificate verified (`db_ca_file`, or the public
    /// web roots); `?sslmode=disable` / `?ssl=false` turn that off.  Several
    /// servers may share it (see docs/database.md).
    #[serde(default)]
    pub db_url: Option<String>,
    /// The database password, if not in `db_url` (a file: not in the config).
    #[serde(default)]
    pub db_password_file: Option<PathBuf>,
    /// The CA of the database server's TLS certificate (PEM).  PostgreSQL
    /// trusts only it; MySQL it and the public web roots.  Without it: the
    /// public web roots.
    #[serde(default)]
    pub db_ca_file: Option<PathBuf>,
    /// Default serviceProviderName for profiles without one.
    #[serde(default = "default_spn")]
    pub default_spn: String,
    /// Session lifetime in seconds.
    #[serde(default = "default_session_timeout")]
    pub session_timeout: i64,
    /// Serve orders bound to the EID when the LPA sends an empty matchingId.
    #[serde(default)]
    pub default_smdp_lookup: bool,
    #[serde(default)]
    pub es9p: Es9pConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub pki: PkiConfig,
    #[serde(default)]
    pub bpp: BppConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub portal: PortalConfig,
    #[serde(default)]
    pub smds: SmdsConfig,
    #[serde(default)]
    pub demo: DemoConfig,
}

/// The test eSIM page (`[demo]`), a page of the portal: anyone, without an
/// account, makes a test eSIM from one of the platform's templates, with
/// their own ICCID, IMSI, Ki and OPc or random ones (see `docs/demo.md`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DemoConfig {
    pub enabled: bool,
    /// The page's own directory: its SQLite database (`demo.db`) holds every
    /// demo profile, activation code, session and log, not the main
    /// database (on the SM-DP+'s address, a download starts there: see
    /// `docs/demo.md`).  Default: `demo/` next to `db_path`.
    pub dir: Option<PathBuf>,
    /// The SM-DP+ address in demo activation codes (FQDN[:port] or IP[:port]).
    /// Empty (the default) or `smdp_address`: the SM-DP+'s own address, whose
    /// ES9+ hands a download over to the demo database once the matching ID
    /// names one of its codes (one server only, see `docs/demo.md`).  Another
    /// address: served by a second ES9+ on the demo database (`listen`).
    pub smdp_address: String,
    /// The ES9+ listener of a demo address of its own (TLS as `[es9p]`).  The
    /// same address as `es9p.listen`: that listener, by host name (the demo
    /// address needs a host name of its own).  Unused on the SM-DP+'s address.
    pub listen: SocketAddr,
    /// Names of the platform's own templates visitors choose from; the first is the default.
    pub templates: Vec<String>,
    /// Demo profiles (and their activation codes) are deleted this long after they were made.
    pub lifetime_hours: i64,
    /// Demo profiles at once.
    pub max_profiles: i64,
    /// Profiles one address (an IPv6 /64) may make per hour.
    pub per_address_per_hour: u32,
    /// Random ICCIDs: this prefix, random digits and the Luhn check digit (19 digits).
    pub iccid_prefix: String,
    /// Random IMSIs: this prefix (MCC and MNC) and random digits (15 digits).
    pub imsi_prefix: String,
    /// The IMSIs visitors may give (test networks by default), in the
    /// fields and in an uploaded profile.
    pub allowed_imsi_prefixes: Vec<String>,
    /// Visitors may also upload a profile package of their own (a SAIP
    /// UPP, DER), used as it is: its ICCID, IMSI and keys.
    pub uploads: bool,
    /// The largest profile package a visitor may upload, in bytes: 64 KiB by
    /// default, at most 128 KiB (TS.48 test profiles are about 12 KiB).
    pub max_upp_bytes: usize,
}

impl Default for DemoConfig {
    fn default() -> Self {
        DemoConfig {
            enabled: false,
            dir: None,
            smdp_address: String::new(),
            listen: "127.0.0.1:8085".parse().unwrap(),
            templates: Vec::new(),
            lifetime_hours: 24,
            max_profiles: 500,
            per_address_per_hour: 10,
            iccid_prefix: "8999".into(),
            imsi_prefix: "00101".into(),
            allowed_imsi_prefixes: vec!["001".into(), "999".into()],
            uploads: true,
            max_upp_bytes: 64 * 1024,
        }
    }
}

/// A built-in SM-DS (SGP.22 ES11) on the ES9+ listener: profiles pushed to
/// an EID are announced to the device that asks for its events.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmdsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// The SM-DS address devices use (FQDN[:port]).  ES11 uses the ES9+
    /// paths, so it must be another name than `smdp_address` (pointing to
    /// this server, with the TLS certificate covering it).
    #[serde(default)]
    pub address: String,
    /// Open (not yet downloaded) pushes per organisation.
    #[serde(default = "default_open_events")]
    pub max_open_events_per_tenant: i64,
    /// Pushes per organisation and hour.
    #[serde(default = "default_pushes_per_hour")]
    pub pushes_per_hour: i64,
    /// Which EIDs organisations may push to: "any" (the device's owner still
    /// confirms the download), "known" (eUICCs one of their profiles was
    /// installed on) or "none".  Platform operators push to any EID.
    #[serde(default = "default_tenant_push")]
    pub tenant_push: String,
    /// The SM-DS's own TLS certificate (DS-TLS role) and key, presented for
    /// its name on the ES9+ listener's built-in TLS (else the SM-DP+'s).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

fn default_tenant_push() -> String {
    "any".into()
}

impl Default for SmdsConfig {
    fn default() -> Self {
        SmdsConfig { enabled: false, address: String::new(), max_open_events_per_tenant: default_open_events(), pushes_per_hour: default_pushes_per_hour(), tenant_push: default_tenant_push(), tls_cert: None, tls_key: None }
    }
}

fn default_open_events() -> i64 {
    1000
}

fn default_pushes_per_hour() -> i64 {
    500
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Master key (64 hex digits, `freersp gen-master-key`): UPPs are
    /// encrypted with per-tenant data keys wrapped by it.  Required with the portal.
    pub master_key_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Registration {
    /// Anyone can register; the organisation is active once the e-mail is verified.
    Open,
    /// Anyone can register; a platform admin approves the organisation.
    #[default]
    Approval,
    /// No self-registration: platform admins create organisations and invite owners.
    Invite,
}

/// The multi-tenant portal: self-service accounts and organisations.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PortalConfig {
    pub enabled: bool,
    /// Portal listener (put nginx with TLS in front, or set tls_cert/tls_key).
    pub listen: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Public URL of the portal, used in e-mails (`https://portal.example.com`).
    pub public_url: String,
    /// Shown in the console and in e-mails.
    pub product_name: String,
    pub registration: Registration,
    /// Terms of use that registrants accept (link shown at sign-up).
    pub terms_url: Option<String>,
    /// IMSI prefixes every tenant may distribute (test networks by default).
    pub allowed_imsi_prefixes: Vec<String>,
    pub max_upp_bytes: usize,
    /// Quotas of newly registered organisations (absent: unlimited).
    pub default_max_profiles: Option<i64>,
    pub default_max_downloads_per_month: Option<i64>,
    /// Organisations one user may create.
    pub max_tenants_per_user: i64,
    /// Activation codes (orders, including revoked ones) per organisation.
    pub max_orders_per_tenant: i64,
    /// Changes (non-GET requests) per organisation and minute on the tenant API.
    pub writes_per_minute: u32,
    pub session_hours: i64,
    pub secure_cookies: bool,
    /// Peers whose X-Forwarded-For / X-Real-IP are trusted (rate limiting, audit).
    pub trusted_proxies: Vec<IpAddr>,
    pub password_iterations: u32,
    /// Send e-mail (address confirmation, password resets, invitations,
    /// notices).  Off (the default): no e-mail at all.  Accounts are active
    /// at sign-up without confirming the address, there is no "forgot
    /// password" (the platform operator sets passwords: `freersp user
    /// set-password`), and invitation links are shown to whoever invites, to
    /// pass on.  `registration = "open"` needs e-mail.
    pub mail: bool,
    /// Sender address of portal e-mails.
    pub mail_from: String,
    /// sendmail-compatible command that reads a message on stdin
    /// (e.g. `["/usr/sbin/sendmail", "-t", "-i"]`).  Empty: messages stay in
    /// the outbox, visible to platform admins.
    pub mail_command: Vec<String>,
}

impl Default for PortalConfig {
    fn default() -> Self {
        PortalConfig {
            enabled: false,
            listen: "127.0.0.1:8082".parse().unwrap(),
            tls_cert: None,
            tls_key: None,
            public_url: "http://127.0.0.1:8082".into(),
            product_name: "RSP portal".into(),
            registration: Registration::Approval,
            terms_url: None,
            allowed_imsi_prefixes: vec!["001".into(), "999".into()],
            max_upp_bytes: 128 * 1024,
            default_max_profiles: Some(1000),
            default_max_downloads_per_month: Some(1000),
            max_tenants_per_user: 5,
            max_orders_per_tenant: 10_000,
            writes_per_minute: 60,
            session_hours: 12,
            secure_cookies: true,
            trusted_proxies: default_trusted_proxies(),
            password_iterations: crate::web::DEFAULT_ITERATIONS,
            mail: false,
            mail_from: "rsp-portal@localhost".into(),
            mail_command: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Es9pConfig {
    #[serde(default = "default_es9_listen")]
    pub listen: SocketAddr,
    /// Built-in TLS (rustls).  Off: plain HTTP behind a TLS reverse proxy.
    #[serde(default)]
    pub tls: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Peers whose X-Forwarded-For / X-Real-IP headers are trusted.
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<IpAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Admin API (+ web console) listener.  Loopback by default; a
    /// non-loopback address (for a web console on another host, see
    /// `freersp-server web`) requires `tls_cert`/`tls_key` and `allowed_clients`.
    #[serde(default = "default_admin_listen")]
    pub listen: SocketAddr,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    /// Serve the web console on this listener (single-host setup).
    #[serde(default = "default_true")]
    pub web_ui: bool,
    /// Set to false to disable the admin listener.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// TLS for the admin listener (required when it is not on loopback).
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Source addresses allowed to connect besides loopback (e.g. the web console host).
    #[serde(default)]
    pub allowed_clients: Vec<IpAddr>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PkiConfig {
    /// CI certificate files or directories (DER/PEM).
    #[serde(default)]
    pub ci_certs: Vec<PathBuf>,
    /// DPauth/DPpb credential sets; the one matching the CI chosen by the eUICC is used.
    #[serde(default)]
    pub credentials: Vec<CredentialConfig>,
    /// DSauth credentials of the built-in SM-DS (`[smds]`), one per CI.
    #[serde(default)]
    pub ds_credentials: Vec<DsCredentialConfig>,
    /// An osmo-smdpp style `certs` directory (CertificateIssuer/, DPauth/, DPpb/):
    /// loads its CIs and the NIST credential set.
    pub osmo_certs_dir: Option<PathBuf>,
    /// Prefer Brainpool credentials (osmo-smdpp `-b`).  Not supported by
    /// this build's crypto backend; kept for configuration compatibility.
    #[serde(default)]
    pub brainpool: bool,
    /// Reject eUICC/EUM certificates outside their validity period
    /// (SGP.22 `8.1.3/6.3`).  Off by default like osmo-smdpp, because test
    /// credentials are often expired.
    #[serde(default)]
    pub enforce_euicc_cert_validity: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    pub name: String,
    pub dpauth_cert: PathBuf,
    pub dpauth_key: PathBuf,
    pub dppb_cert: PathBuf,
    pub dppb_key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsCredentialConfig {
    pub name: String,
    pub dsauth_cert: PathBuf,
    pub dsauth_key: PathBuf,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// Random profile protection keys + ReplaceSessionKeys (osmo-smdpp's runtime path).
    #[default]
    Ppk,
    /// Protect the UPP directly with the BSP session keys.
    SessionKeys,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SegmentationConfig {
    /// pySim/osmo-smdpp compatible: 1008-byte chunks of the whole UPP
    /// (full chunks are 1036 bytes on the wire, above SGP.22's 1020).
    Pysim,
    /// Per Profile Element, every segment within SGP.22's 1020-byte limit.
    #[default]
    PerPe,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BppConfig {
    #[serde(default)]
    pub protection: Protection,
    #[serde(default)]
    pub segmentation: SegmentationConfig,
    /// profileClass in the metadata: test | provisioning | operational.
    #[serde(default = "default_profile_class")]
    pub profile_class: String,
    /// hostId of the BSP control reference template.
    #[serde(default = "default_host_id")]
    pub host_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// authenticateClient failures per source IP per minute before refusing.
    #[serde(default = "default_auth_failures")]
    pub auth_failures_per_minute: u32,
    #[serde(default = "default_body")]
    pub max_body_bytes: usize,
    /// Wrong confirmation codes per order before it is locked.
    #[serde(default = "default_cc_retries")]
    pub confirmation_code_retries: i64,
    /// initiateAuthentication requests per source IP per minute.
    #[serde(default = "default_initiations")]
    pub initiations_per_minute: u32,
    /// Finished download sessions (needed for late PIRs) are kept this many days.
    #[serde(default = "default_retention")]
    pub session_retention_days: i64,
    /// At most this many unverified notifications are kept (oldest dropped first).
    #[serde(default = "default_max_unverified")]
    pub max_unverified_notifications: i64,
    /// ES9+ request log (`es9p_requests`) retention in days.
    #[serde(default = "default_retention")]
    pub request_log_retention_days: i64,
    /// At most this many request log rows are kept (oldest dropped first).
    #[serde(default = "default_max_request_rows")]
    pub max_request_log_rows: i64,
    /// At most this many notifications are kept per tenant (oldest dropped first).
    #[serde(default = "default_max_tenant_notifications")]
    pub max_notifications_per_tenant: i64,
}

/// Resolve a configured path: `credential:NAME` refers to a systemd
/// credential (`LoadCredential=NAME:...`, read from `$CREDENTIALS_DIRECTORY`),
/// relative paths are relative to the config file.
pub fn resolve_path(base: &Path, p: &Path) -> PathBuf {
    if let Some(name) = p.to_str().and_then(|s| s.strip_prefix("credential:")) {
        return match std::env::var_os("CREDENTIALS_DIRECTORY") {
            Some(dir) => PathBuf::from(dir).join(name),
            None => p.to_path_buf(), // reading it fails with a clear path
        };
    }
    if p.is_relative() {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

/// Read a password file as [`read_secret_file`] does, but without trimming
/// spaces, which may be part of the password: only the final line ending
/// is removed.
pub fn read_password_file(f: &Path) -> Result<String> {
    check_secret_mode(f)?;
    let mut t = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
    for end in ["\r\n", "\n"] {
        if let Some(stripped) = t.strip_suffix(end) {
            t = stripped.to_string();
            break;
        }
    }
    Ok(t)
}

/// Read a token file, refusing world-readable ones.
pub fn read_secret_file(f: &Path) -> Result<String> {
    check_secret_mode(f)?;
    let t = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
    Ok(t.trim().to_string())
}

/// A secret file other users can read is refused (group-readable: a warning).
fn check_secret_mode(f: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(f).with_context(|| format!("reading {} (for systemd credentials, CREDENTIALS_DIRECTORY must be set)", f.display()))?.permissions().mode();
        if mode & 0o004 != 0 {
            bail!("{} is readable by every user; chmod 600 it (or pass it with systemd LoadCredential=)", f.display());
        }
        // (systemd's credentials are root:root 0440, read through an ACL)
        let systemd_credential = std::env::var_os("CREDENTIALS_DIRECTORY").is_some_and(|d| f.starts_with(d));
        if mode & 0o040 != 0 && !systemd_credential {
            tracing::warn!("{} is group-readable", f.display());
        }
    }
    Ok(())
}

/// An address as in activation codes: `host[:port]`, the host a name
/// (dot-separated labels of letters, digits, `-` and `_`, maybe with the
/// root's dot at the end), an IPv4 address
/// or an IPv6 address in brackets; the port 1 to 65535.
pub fn is_authority(a: &str) -> bool {
    let (host_ok, port) = match a.strip_prefix('[') {
        Some(rest) => {
            let Some((h, after)) = rest.split_once(']') else { return false };
            let port = match after {
                "" => None,
                p => match p.strip_prefix(':') {
                    Some(p) => Some(p),
                    None => return false,
                },
            };
            (h.parse::<std::net::Ipv6Addr>().is_ok(), port)
        }
        None => {
            let (h, port) = match a.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (a, None),
            };
            let label = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
            // (an absolute name may end with the root's dot)
            let h = h.strip_suffix('.').unwrap_or(h);
            // all digits at the end: an IPv4 address (no top-level domain is), in full
            let numeric = h.rsplit('.').next().is_some_and(|l| !l.is_empty() && l.bytes().all(|c| c.is_ascii_digit()));
            (h.len() <= 253 && h.split('.').all(label) && (!numeric || h.parse::<std::net::Ipv4Addr>().is_ok()), port)
        }
    };
    // (the port as LPAs write it: no leading zero)
    host_ok && port.is_none_or(|p| p.len() <= 5 && !p.starts_with('0') && p.bytes().all(|c| c.is_ascii_digit()) && matches!(p.parse::<u32>(), Ok(1..=65535)))
}

/// (host, port) of a valid address ([`is_authority`]), 443 when it names
/// none; the host without the root's dot, an IP address in one spelling.
fn endpoint(a: &str) -> (String, u16) {
    let port = match a.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").map(|(_, p)| p),
        None => a.rsplit_once(':').map(|(_, p)| p),
    };
    let host = crate::serve::host_of(a);
    let host = match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => host.trim_end_matches('.').to_string(),
    };
    (host, port.and_then(|p| p.parse().ok()).unwrap_or(443))
}

fn default_smdp_address() -> String {
    "testsmdpplus1.example.com".into()
}
fn default_db_path() -> PathBuf {
    "/var/lib/rsp-server/rsp.db".into()
}
fn default_spn() -> String {
    "RSP".into()
}
fn default_session_timeout() -> i64 {
    1800
}
fn default_es9_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().unwrap()
}
fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:8081".parse().unwrap()
}
fn default_trusted_proxies() -> Vec<IpAddr> {
    vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]
}
fn default_true() -> bool {
    true
}
fn default_profile_class() -> String {
    "operational".into()
}
fn default_host_id() -> String {
    "rsp-server".into()
}
fn default_auth_failures() -> u32 {
    10
}
fn default_body() -> usize {
    64 * 1024
}
fn default_cc_retries() -> i64 {
    3
}
fn default_initiations() -> u32 {
    60
}
fn default_retention() -> i64 {
    90
}
fn default_max_unverified() -> i64 {
    10_000
}
fn default_max_request_rows() -> i64 {
    1_000_000
}
fn default_max_tenant_notifications() -> i64 {
    200_000
}

impl Default for Es9pConfig {
    fn default() -> Self {
        Es9pConfig { listen: default_es9_listen(), tls: false, tls_cert: None, tls_key: None, trusted_proxies: default_trusted_proxies() }
    }
}
impl Default for AdminConfig {
    fn default() -> Self {
        AdminConfig { listen: default_admin_listen(), token: None, token_file: None, web_ui: true, enabled: true, tls_cert: None, tls_key: None, allowed_clients: Vec::new() }
    }
}
impl Default for BppConfig {
    fn default() -> Self {
        BppConfig { protection: Protection::Ppk, segmentation: SegmentationConfig::PerPe, profile_class: default_profile_class(), host_id: default_host_id() }
    }
}
impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            auth_failures_per_minute: default_auth_failures(),
            max_body_bytes: default_body(),
            confirmation_code_retries: default_cc_retries(),
            initiations_per_minute: default_initiations(),
            session_retention_days: default_retention(),
            max_unverified_notifications: default_max_unverified(),
            request_log_retention_days: default_retention(),
            max_request_log_rows: default_max_request_rows(),
            max_notifications_per_tenant: default_max_tenant_notifications(),
        }
    }
}
impl Default for Config {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        // relative paths are relative to the config file
        let base = path.parent().unwrap_or(Path::new("."));
        cfg.resolve_paths(base);
        cfg.check_numbers().with_context(|| format!("config {}", path.display()))?;
        Ok(cfg)
    }

    /// The numbers the server and the maintenance commands compute with (in
    /// seconds, as SQL limits): in ranges where that cannot overflow or turn
    /// a limit into "no limit".  Checked on loading, for every command.
    pub fn check_numbers(&self) -> Result<()> {
        let l = &self.limits;
        let range = |name: &str, v: i64, lo: i64, hi: i64| -> Result<()> {
            match (lo..=hi).contains(&v) {
                true => Ok(()),
                false => bail!("{name} must be {lo}..{hi} (it is {v})"),
            }
        };
        range("session_timeout", self.session_timeout, 60, 7 * 86400)?;
        range("limits.confirmation_code_retries", l.confirmation_code_retries, 1, 1000)?;
        range("limits.session_retention_days", l.session_retention_days, 1, 36500)?;
        range("limits.request_log_retention_days", l.request_log_retention_days, 1, 36500)?;
        range("limits.max_unverified_notifications", l.max_unverified_notifications, 1, 1_000_000_000)?;
        range("limits.max_request_log_rows", l.max_request_log_rows, 1, 1_000_000_000)?;
        range("limits.max_notifications_per_tenant", l.max_notifications_per_tenant, 1, 1_000_000_000)?;
        // (also when the page is off: its profiles are still deleted when they expire)
        range("demo.lifetime_hours", self.demo.lifetime_hours, 1, 720)?;
        // (a hard ceiling: anyone may upload)
        range("demo.max_upp_bytes", i64::try_from(self.demo.max_upp_bytes).unwrap_or(i64::MAX), 1024, crate::demo::MAX_UPLOAD_BYTES as i64)?;
        Ok(())
    }

    fn resolve_paths(&mut self, base: &Path) {
        let fix = |p: &mut PathBuf| {
            *p = resolve_path(base, p);
        };
        fix(&mut self.db_path);
        for p in [&mut self.db_password_file, &mut self.db_ca_file].into_iter().flatten() {
            fix(p);
        }
        self.pki.ci_certs.iter_mut().for_each(fix);
        for c in &mut self.pki.credentials {
            fix(&mut c.dpauth_cert);
            fix(&mut c.dpauth_key);
            fix(&mut c.dppb_cert);
            fix(&mut c.dppb_key);
        }
        if let Some(p) = &mut self.pki.osmo_certs_dir {
            fix(p);
        }
        for c in &mut self.pki.ds_credentials {
            fix(&mut c.dsauth_cert);
            fix(&mut c.dsauth_key);
        }
        for p in [&mut self.smds.tls_cert, &mut self.smds.tls_key].into_iter().flatten() {
            fix(p);
        }
        if let Some(p) = &mut self.es9p.tls_cert {
            fix(p);
        }
        if let Some(p) = &mut self.es9p.tls_key {
            fix(p);
        }
        if let Some(p) = &mut self.admin.token_file {
            fix(p);
        }
        if let Some(p) = &mut self.admin.tls_cert {
            fix(p);
        }
        if let Some(p) = &mut self.admin.tls_key {
            fix(p);
        }
        for p in [&mut self.storage.master_key_file, &mut self.portal.tls_cert, &mut self.portal.tls_key, &mut self.demo.dir].into_iter().flatten() {
            fix(p);
        }
    }

    /// Where the database is, in order: `--db FILE` (a SQLite file), the
    /// `RSP_DB_URL` environment variable, `db_url`, `db_path`.
    pub fn choose_database(&mut self, db_file: Option<&Path>) {
        if let Some(d) = db_file {
            self.db_path = d.to_path_buf();
            self.db_url = None;
        } else if let Some(u) = std::env::var("RSP_DB_URL").ok().filter(|u| !u.is_empty()) {
            self.db_url = Some(u);
        }
    }

    /// How to reach `db_url`'s server (password file, CA).
    pub fn db_server(&self) -> Result<Option<(String, crate::sql::ServerOptions)>> {
        let Some(url) = self.db_url.clone() else { return Ok(None) };
        let password = match &self.db_password_file {
            Some(f) => Some(zeroize::Zeroizing::new(read_password_file(f).context("db_password_file")?)),
            None => None,
        };
        Ok(Some((url, crate::sql::ServerOptions { password, ca_file: self.db_ca_file.clone() })))
    }

    /// Where the database is, for messages (no password; nothing is read).
    pub fn db_location(&self) -> String {
        match &self.db_url {
            Some(url) => crate::sql::redact_url(url),
            None => self.db_path.display().to_string(),
        }
    }

    /// The UPP keyring: with `storage.master_key_file`, encryption at rest.
    /// `RSP_MASTER_KEY_FILE` overrides the path (CLI runs outside the systemd
    /// unit, where `credential:` paths don't resolve).
    pub fn keyring(&self) -> Result<crate::store::Keyring> {
        if let Some(f) = std::env::var_os("RSP_MASTER_KEY_FILE").filter(|v| !v.is_empty()) {
            return crate::store::Keyring::from_file(Path::new(&f));
        }
        match &self.storage.master_key_file {
            Some(f) => crate::store::Keyring::from_file(f),
            None => Ok(crate::store::Keyring::plain()),
        }
    }

    /// Platform rules for tenant uploads (prefixes as validated: a malformed
    /// list allows nothing rather than everything).
    pub fn upp_policy(&self) -> crate::tenancy::UppPolicy {
        crate::tenancy::UppPolicy {
            allowed_imsi_prefixes: crate::tenancy::parse_prefixes(&self.portal.allowed_imsi_prefixes).unwrap_or_default(),
            max_upp_bytes: self.portal.max_upp_bytes,
        }
    }

    /// The admin bearer token, if configured.
    pub fn admin_token(&self) -> Result<Option<String>> {
        if let Some(t) = &self.admin.token {
            return Ok(Some(t.clone()));
        }
        if let Some(f) = &self.admin.token_file {
            return Ok(Some(read_secret_file(f)?));
        }
        Ok(None)
    }

    pub fn validate(&self) -> Result<()> {
        self.check_numbers()?;
        if !is_authority(&self.smdp_address) {
            bail!("smdp_address must be host[:port] (a host name, an IPv4 address or an [IPv6] address)");
        }
        if self.admin.tls_cert.is_some() != self.admin.tls_key.is_some() {
            bail!("admin.tls_cert and admin.tls_key go together");
        }
        if !self.admin.listen.ip().is_loopback() {
            if self.admin.tls_cert.is_none() {
                bail!("admin.listen {} is not loopback: set admin.tls_cert/admin.tls_key (the admin API carries the admin token)", self.admin.listen);
            }
            if self.admin.allowed_clients.is_empty() {
                bail!("admin.listen {} is not loopback: list the web console host(s) in admin.allowed_clients", self.admin.listen);
            }
        }
        if self.es9p.tls && (self.es9p.tls_cert.is_none() || self.es9p.tls_key.is_none()) {
            bail!("es9p.tls requires es9p.tls_cert and es9p.tls_key");
        }
        if self.smds.enabled {
            let a = &self.smds.address;
            if !is_authority(a) {
                bail!("smds.address must be host[:port] (a host name, an IPv4 address or an [IPv6] address)");
            }
            // by host name: TLS certificates are chosen by name (SNI), whatever the port
            if crate::serve::host_of(a) == crate::serve::host_of(&self.smdp_address) {
                bail!("smds.address needs a host name other than smdp_address's (ES11 uses the ES9+ paths, and certificates are chosen by name)");
            }
            if self.pki.ds_credentials.is_empty() {
                bail!("smds.enabled needs [[pki.ds_credentials]] (CERT.DSauth.SIG and its key)");
            }
            if self.smds.tls_cert.is_some() != self.smds.tls_key.is_some() {
                bail!("smds.tls_cert and smds.tls_key go together");
            }
            if !["any", "known", "none"].contains(&self.smds.tenant_push.as_str()) {
                bail!("smds.tenant_push must be any, known or none");
            }
        }
        match self.bpp.profile_class.as_str() {
            "test" | "provisioning" | "operational" => {}
            other => bail!("bpp.profile_class: unknown class {other:?}"),
        }
        if self.bpp.host_id.is_empty() || self.bpp.host_id.len() > 16 {
            bail!("bpp.host_id must be 1..16 bytes");
        }
        let p = &self.portal;
        if p.enabled {
            if self.storage.master_key_file.is_none() && std::env::var_os("RSP_MASTER_KEY_FILE").is_none_or(|v| v.is_empty()) {
                bail!("the portal stores other people's Ki/OPc: set storage.master_key_file (freersp gen-master-key)");
            }
            if !(p.public_url.starts_with("https://") || p.public_url.starts_with("http://")) {
                bail!("portal.public_url must be an http(s):// URL");
            }
            if self.portal_authority().contains('@') {
                bail!("portal.public_url must not contain a user name (scheme://host[:port])");
            }
            if self.portal_host().is_empty() {
                bail!("portal.public_url needs a host (scheme://host[:port])");
            }
            if p.tls_cert.is_some() != p.tls_key.is_some() {
                bail!("portal.tls_cert and portal.tls_key go together");
            }
            // one listener for ES9+ and the portal: told apart by host name
            if self.portal_shares_es9() {
                let ph = self.portal_host();
                if ph.is_empty() || ph.parse::<std::net::IpAddr>().is_ok() {
                    bail!("portal.listen is the ES9+ listener: portal.public_url needs a host name (requests are told apart by it)");
                }
                if ph == crate::serve::host_of(&self.smdp_address) || (self.smds.enabled && ph == crate::serve::host_of(&self.smds.address)) {
                    bail!("portal.listen is the ES9+ listener: the portal needs a host name of its own in portal.public_url, not the SM-DP+'s or the SM-DS's");
                }
                if self.es9p.tls && p.tls_cert.is_none() {
                    bail!("portal.listen is the ES9+ listener with built-in TLS: set portal.tls_cert/tls_key (presented for {ph})");
                }
                if !self.es9p.tls && p.tls_cert.is_some() {
                    bail!("portal.listen is the ES9+ listener without built-in TLS (es9p.tls = false): portal.tls_cert/tls_key would not be used");
                }
            }
            if !p.listen.ip().is_loopback() && p.tls_cert.is_none() {
                bail!("portal.listen {} is not loopback: put a TLS reverse proxy in front (listen on loopback) or set portal.tls_cert/tls_key", p.listen);
            }
            if !(1..=720).contains(&p.session_hours) {
                bail!("portal.session_hours must be 1..720");
            }
            if p.password_iterations < 1000 {
                bail!("portal.password_iterations must be at least 1000 (600000 recommended)");
            }
            if p.allowed_imsi_prefixes.iter().any(|x| x.trim().is_empty()) {
                bail!("portal.allowed_imsi_prefixes: empty prefix (it would allow every IMSI)");
            }
            crate::tenancy::parse_prefixes(&p.allowed_imsi_prefixes)?;
            if p.mail_command.first().map(|c| c.is_empty()).unwrap_or(false) {
                bail!("portal.mail_command: empty program");
            }
            if !p.mail && !p.mail_command.is_empty() {
                bail!("portal.mail_command is set but e-mail is off: set portal.mail = true to send e-mail");
            }
            if !p.mail && p.registration == Registration::Open {
                bail!("portal.registration = \"open\" activates organisations when the e-mail address is confirmed: it needs portal.mail = true (or use \"approval\" or \"invite\")");
            }
        }
        self.validate_demo()
    }

    fn validate_demo(&self) -> Result<()> {
        let d = &self.demo;
        if !d.enabled {
            return Ok(());
        }
        // (the portal also makes the master key a requirement: visitors' Ki/OPc)
        if !self.portal.enabled {
            bail!("the test eSIM page ([demo]) is a page of the portal: set portal.enabled (registration = \"invite\" if nobody may sign up)");
        }
        let a = self.demo_smdp_address();
        if !is_authority(a) {
            bail!("demo.smdp_address must be host[:port] (a host name, an IPv4 address or an [IPv6] address): the SM-DP+ address of demo activation codes");
        }
        let host = crate::serve::host_of(a);
        let main_db = self.db_path.canonicalize().unwrap_or_else(|_| self.db_path.clone());
        if self.demo_db_path() == self.db_path || self.demo_db_path() == main_db {
            bail!("demo.dir: the demo database would be the main database");
        }
        if !self.demo_shares_smdp() && endpoint(a) == endpoint(&self.smdp_address) {
            bail!("demo.smdp_address {a:?} is the SM-DP+'s address ({:?}) written another way: leave it empty for that", self.smdp_address);
        }
        if self.smds.enabled && host == crate::serve::host_of(&self.smds.address) {
            bail!("demo.smdp_address needs a host name other than smds.address's");
        }
        if self.demo_shares_smdp() {
            // the SM-DP+'s own ES9+ serves the codes: no listener of its own
        } else if d.listen == self.es9p.listen {
            // one listener, told apart by host name
            if host.parse::<std::net::IpAddr>().is_ok() {
                bail!("demo.listen is the ES9+ listener: demo.smdp_address needs a host name (requests are told apart by it), or give the demo a listener of its own");
            }
            let others = [Some(crate::serve::host_of(&self.smdp_address)), self.smds.enabled.then(|| crate::serve::host_of(&self.smds.address)), self.portal_shares_es9().then(|| self.portal_host())];
            if others.iter().flatten().any(|h| *h == host) {
                bail!("demo.listen is the ES9+ listener: demo.smdp_address needs a host name of its own, not the SM-DP+'s, the SM-DS's or the portal's");
            }
        } else {
            // the same port on the same address, or on all addresses
            let clash = |o: &SocketAddr| o.port() == d.listen.port() && (o.ip() == d.listen.ip() || o.ip().is_unspecified() || d.listen.ip().is_unspecified());
            let others = [self.admin.enabled.then_some(("admin.listen", self.admin.listen)), (!self.portal_shares_es9()).then_some(("portal.listen", self.portal.listen)), Some(("es9p.listen", self.es9p.listen))];
            if let Some((name, o)) = others.into_iter().flatten().find(|(_, o)| clash(o)) {
                bail!("demo.listen {} overlaps {name} {o}", d.listen);
            }
        }
        if d.templates.is_empty() && !d.uploads {
            bail!("demo.templates: name at least one of the platform's templates (`freersp template list`), or allow uploads (demo.uploads)");
        }
        for (i, t) in d.templates.iter().enumerate() {
            if t.trim().is_empty() || t.trim() != t {
                bail!("demo.templates: {t:?}: names have no spaces around them, as `freersp template list` shows them");
            }
            if d.templates[..i].contains(t) {
                bail!("demo.templates: {t:?} is named twice");
            }
        }
        if !(1..=1_000_000).contains(&d.max_profiles) {
            bail!("demo.max_profiles must be 1..1000000");
        }
        if !(1..=1000).contains(&d.per_address_per_hour) {
            bail!("demo.per_address_per_hour must be 1..1000");
        }
        let digits = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
        // random values must rarely collide: at least 100 per profile kept
        // (random values only for templates: an upload brings its own)
        let random = !d.templates.is_empty();
        let room = |free: usize| !random || 10f64.powi(free as i32) >= 100.0 * d.max_profiles as f64;
        if !digits(&d.iccid_prefix) || !(2..=12).contains(&d.iccid_prefix.len()) {
            bail!("demo.iccid_prefix must be 2..12 digits (random ICCIDs are 19 digits)");
        }
        if !room(18 - d.iccid_prefix.len()) {
            bail!("demo.iccid_prefix leaves too few random ICCIDs for demo.max_profiles = {}: use a shorter prefix", d.max_profiles);
        }
        if !digits(&d.imsi_prefix) || !(5..=10).contains(&d.imsi_prefix.len()) {
            bail!("demo.imsi_prefix must be 5..10 digits (MCC and MNC first; random IMSIs are 15 digits)");
        }
        if !room(15 - d.imsi_prefix.len()) {
            bail!("demo.imsi_prefix leaves too few random IMSIs for demo.max_profiles = {}: use a shorter prefix", d.max_profiles);
        }
        if d.allowed_imsi_prefixes.iter().any(|x| x.trim().is_empty()) {
            bail!("demo.allowed_imsi_prefixes: empty prefix (it would allow every IMSI)");
        }
        let allowed = crate::tenancy::parse_prefixes(&d.allowed_imsi_prefixes).context("demo.allowed_imsi_prefixes")?;
        if allowed.is_empty() {
            bail!("demo.allowed_imsi_prefixes: name at least one prefix");
        }
        if random && !allowed.iter().any(|p| d.imsi_prefix.starts_with(p.as_str())) {
            bail!("demo.imsi_prefix {} is not in demo.allowed_imsi_prefixes", d.imsi_prefix);
        }
        Ok(())
    }

    /// The test eSIM page's directory (`demo.dir`, default `demo/` next to `db_path`).
    pub fn demo_dir(&self) -> PathBuf {
        match &self.demo.dir {
            Some(d) => d.clone(),
            None => self.db_path.parent().unwrap_or(Path::new(".")).join("demo"),
        }
    }

    /// The test eSIM page's own database.
    pub fn demo_db_path(&self) -> PathBuf {
        self.demo_dir().join("demo.db")
    }

    /// The SM-DP+ address in demo activation codes: `demo.smdp_address`, or
    /// the SM-DP+'s own (as written there) when it is empty or the same.
    pub fn demo_smdp_address(&self) -> &str {
        if self.demo.smdp_address.is_empty() || self.demo.smdp_address.eq_ignore_ascii_case(&self.smdp_address) {
            &self.smdp_address
        } else {
            &self.demo.smdp_address
        }
    }

    /// Demo activation codes name the SM-DP+'s own address: its ES9+ hands
    /// their downloads over to the demo database (no listener of their own).
    pub fn demo_shares_smdp(&self) -> bool {
        self.demo.enabled && self.demo_smdp_address().eq_ignore_ascii_case(&self.smdp_address)
    }

    /// The portal is served on the ES9+ listener (one address, by host name).
    pub fn portal_shares_es9(&self) -> bool {
        self.portal.enabled && self.portal.listen == self.es9p.listen
    }

    /// host[:port] of the portal's public URL.
    fn portal_authority(&self) -> &str {
        let u = self.portal.public_url.split_once("://").map(|(_, r)| r).unwrap_or(&self.portal.public_url);
        u.split(['/', '?', '#']).next().unwrap_or("")
    }

    /// The portal's host name (from its public URL), lower case, without the
    /// port, and without the brackets of an IPv6 address (as requests are
    /// matched: see `serve::request_host`).
    pub fn portal_host(&self) -> String {
        crate::serve::host_of(self.portal_authority())
    }

    pub fn profile_class_value(&self) -> i64 {
        match self.bpp.profile_class.as_str() {
            "test" => 0,
            "provisioning" => 1,
            _ => 2,
        }
    }
}

/// Configuration of the web console role (`freersp-server web`), which may run
/// on another host than the SM-DP+ and talks to its admin API.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Where the console listens (put nginx with TLS in front, or set tls_cert/tls_key).
    #[serde(default = "default_web_listen")]
    pub listen: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Admin API of the SM-DP+ host, e.g. `https://rsp.internal:8081`.
    pub upstream: String,
    /// CA (or self-signed certificate) that issued the upstream's admin TLS certificate (PEM).
    pub upstream_ca: Option<PathBuf>,
    /// Bearer token of the upstream admin API.
    pub upstream_token: Option<String>,
    pub upstream_token_file: Option<PathBuf>,
    /// Session lifetime in hours.
    #[serde(default = "default_session_hours")]
    pub session_hours: u64,
    /// Mark the session cookie `Secure` (keep on unless testing over plain HTTP).
    #[serde(default = "default_true")]
    pub secure_cookies: bool,
    /// Peers whose X-Real-IP / X-Forwarded-For are trusted (login rate limiting).
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<IpAddr>,
    /// Console users (`freersp hash-password` creates the hashes).
    #[serde(default)]
    pub users: Vec<WebUser>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebUser {
    pub name: String,
    pub password_hash: String,
}

fn default_web_listen() -> SocketAddr {
    "127.0.0.1:8090".parse().unwrap()
}
fn default_session_hours() -> u64 {
    12
}

impl WebConfig {
    pub fn load(path: &Path) -> Result<WebConfig> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let mut c: WebConfig = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
        for p in [&mut c.tls_cert, &mut c.tls_key, &mut c.upstream_ca, &mut c.upstream_token_file].into_iter().flatten() {
            *p = resolve_path(&base, p);
        }
        Ok(c)
    }

    pub fn upstream_token(&self) -> Result<String> {
        if let Some(t) = &self.upstream_token {
            return Ok(t.clone());
        }
        let f = self.upstream_token_file.as_ref().context("set upstream_token or upstream_token_file")?;
        read_secret_file(f)
    }

    /// Host of the upstream URL, parsed like the HTTP client parses it.
    /// URLs with user information (`user@host`) are rejected.
    pub fn upstream_host(&self) -> Result<String> {
        let uri: axum::http::Uri = self.upstream.parse().with_context(|| format!("upstream {:?} is not a valid URL", self.upstream))?;
        let auth = uri.authority().with_context(|| format!("upstream {:?} has no host", self.upstream))?;
        if auth.as_str().contains('@') {
            bail!("upstream must not contain user information");
        }
        Ok(auth.host().trim_start_matches('[').trim_end_matches(']').to_string())
    }

    pub fn validate(&self) -> Result<()> {
        if !(self.upstream.starts_with("https://") || self.upstream.starts_with("http://")) {
            bail!("upstream must be an http(s):// URL");
        }
        let host = self.upstream_host()?;
        if self.upstream.starts_with("http://") {
            let loopback = host == "localhost" || host.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
            if !loopback {
                bail!("upstream {} is plain HTTP to a remote host: use https:// (the admin token and UPPs travel on this link); plain HTTP is only allowed to a loopback tunnel", self.upstream);
            }
        }
        if self.users.is_empty() {
            bail!("no [[users]] configured");
        }
        if !(1..=8760).contains(&self.session_hours) {
            bail!("session_hours must be 1..8760");
        }
        for u in &self.users {
            if u.name.is_empty() || u.name.len() > 48 || !u.name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c)) {
                bail!("user name {:?}: use 1..48 characters of [A-Za-z0-9_.@-]", u.name);
            }
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            bail!("tls_cert and tls_key go together");
        }
        for u in &self.users {
            if !crate::web::is_valid_hash(&u.password_hash) {
                bail!("user {}: password_hash must come from `freersp hash-password`", u.name);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        for a in ["smdp.example.com", "smdp.example.com:8443", "smdp.example.com.", "smdp.example.com.:8443", "SMDP-1.Example.com", "_x.example", "192.0.2.1:443", "localhost", "[2001:db8::1]", "[2001:db8::1]:8443"] {
            assert!(is_authority(a), "{a}");
        }
        for a in ["", ".", "smdp.example.com:", "smdp.example.com:0", "smdp.example.com:65536", "smdp.example.com:bogus", "smdp.example.com..", "a..b", "-a.example", "a$b", "a/b", "a b", "2001:db8::1", "[2001:db8::1", "[2001:db8::1]x", "[smdp]:443", "smdp.example.com:+443", "smdp.example.com:08443", "999.999.999.999", "127.1", "a.123"] {
            assert!(!is_authority(a), "{a}");
        }
        // one endpoint, spelled several ways
        assert_eq!(endpoint("[2001:db8::1]"), endpoint("[2001:0DB8:0:0:0:0:0:1]:443"));
        assert_eq!(endpoint("Smdp.Example.com."), endpoint("smdp.example.com:443"));
        assert_ne!(endpoint("smdp.example.com"), endpoint("smdp.example.com:8443"));
    }

    /// The portal on the ES9+ listener: its own host name, and TLS matching ES9+'s.
    #[test]
    fn a_shared_listener() {
        let mut c = Config { smdp_address: "smdp.example.com".into(), ..Default::default() };
        c.storage.master_key_file = Some("/etc/rsp-server/master.key".into());
        c.portal.enabled = true;
        c.portal.listen = c.es9p.listen;
        c.portal.public_url = "https://portal.example.com".into();
        assert!(c.portal_shares_es9());
        assert_eq!(c.portal_host(), "portal.example.com");
        c.validate().unwrap();
        // the SM-DP+'s name, an IP address: refused
        c.portal.public_url = "https://smdp.example.com:443".into();
        assert!(c.validate().unwrap_err().to_string().contains("host name of its own"));
        for ip in ["https://127.0.0.1", "https://[::1]", "https://[::1]:443/"] {
            c.portal.public_url = ip.into();
            assert!(c.validate().unwrap_err().to_string().contains("needs a host name"), "{ip}");
        }
        c.portal.public_url = "https://".into();
        assert!(c.validate().unwrap_err().to_string().contains("needs a host"));
        c.portal.public_url = "https://user@portal.example.com".into();
        assert!(c.validate().unwrap_err().to_string().contains("must not contain a user name"));
        c.portal.public_url = "https://Portal.Example.com:8443/?x#y".into();
        assert_eq!(c.portal_host(), "portal.example.com");
        c.portal.public_url = "https://portal.example.com".into();
        // built-in TLS: the portal's certificate too
        c.es9p.tls = true;
        c.es9p.tls_cert = Some("dp.pem".into());
        c.es9p.tls_key = Some("dp.key".into());
        assert!(c.validate().unwrap_err().to_string().contains("portal.tls_cert"));
        c.portal.tls_cert = Some("portal.pem".into());
        c.portal.tls_key = Some("portal.key".into());
        c.validate().unwrap();
        // behind a proxy, a portal certificate would not be used
        c.es9p.tls = false;
        assert!(c.validate().unwrap_err().to_string().contains("would not be used"));
        // separate listeners: as before
        c.portal.tls_cert = None;
        c.portal.tls_key = None;
        c.portal.listen = "127.0.0.1:8082".parse().unwrap();
        assert!(!c.portal_shares_es9());
        c.validate().unwrap();
    }

    /// The SM-DS needs a host name of its own: certificates are chosen by
    /// name, whatever the port.
    #[test]
    fn the_sm_ds_has_its_own_name() {
        let mut c = Config { smdp_address: "rsp.example.com".into(), ..Default::default() };
        c.smds.enabled = true;
        c.pki.ds_credentials = vec![DsCredentialConfig { name: "ds".into(), dsauth_cert: "ds.der".into(), dsauth_key: "ds.key".into() }];
        for same in ["rsp.example.com", "RSP.example.com", "rsp.example.com:443", "rsp.example.com:8443"] {
            c.smds.address = same.into();
            assert!(c.validate().unwrap_err().to_string().contains("host name other than smdp_address"), "{same}");
        }
        c.smds.address = "smds.example.com".into();
        let e = c.validate().err().map(|e| e.to_string()).unwrap_or_default();
        assert!(!e.contains("host name other than"), "{e}");
    }
}
