//! `freersp certs`: certificates with the SGP.26 profiles and your own
//! names (SM-DP+, SM-DS, and optionally CI, EUM and eUICC).
//!
//! They are issued by an existing CI, such as the SGP.26 test CI, whose
//! private key is in the SGP.26 package (`SK_CI_ECDSA_NIST.pem`). The SM-DP+
//! and SM-DS certificates are then accepted by every SGP.26 test eUICC. They
//! can also be issued by a new CI, which only eUICCs trusting that CI accept.
//! The files are written with the SGP.26 / osmo-smdpp names, plus a
//! configuration snippet for this server.

use anyhow::{bail, Context, Result};
use rsp_crypto::cert::{check_ci_certificate, eid_in_eum_range, oid, Certificate};
use rsp_crypto::sgp26::{self, Kind, Profile};
use rsp_crypto::x509build::{self as x, Name};
use rsp_crypto::SigningKey;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// SubjectKeyIdentifier of the SGP.26 NIST P-256 test CI.
pub const SGP26_CI_SKI: &str = "F54172BDF98A95D65CBEB88A38A1C11D800A85C3";

#[derive(clap::Args, Debug, Clone)]
pub struct GenerateArgs {
    /// Output directory (created if missing; existing files are never overwritten).
    #[arg(long)]
    pub out: PathBuf,
    /// Issue with this CI certificate (DER or PEM), e.g. SGP.26's
    /// CERT_CI_ECDSA_NIST.der. Without it, a new CI is created.
    #[arg(long)]
    pub ci_cert: Option<PathBuf>,
    /// The private key of --ci-cert (e.g. SGP.26's SK_CI_ECDSA_NIST.pem).
    #[arg(long)]
    pub ci_key: Option<PathBuf>,
    /// New CI: common name [default: Test CI].
    #[arg(long)]
    pub ci_cn: Option<String>,
    /// New CI: organization.
    #[arg(long)]
    pub ci_org: Option<String>,
    /// New CI: organizational unit.
    #[arg(long)]
    pub ci_ou: Option<String>,
    /// New CI: country (two letters).
    #[arg(long)]
    pub ci_country: Option<String>,
    /// New CI: subjectAltName registeredID [default: 2.999.1, as SGP.26].
    #[arg(long)]
    pub ci_oid: Option<String>,
    /// New CI: validity in days [default: 12783, as SGP.26].
    #[arg(long)]
    pub ci_days: Option<u32>,

    /// Organization (O) in the SM-DP+ and SM-DS certificates [default: ACME].
    #[arg(long)]
    pub org: Option<String>,

    /// SM-DP+ certificates: DPauth, DPpb and, with --smdp-host, DP TLS.
    #[arg(long)]
    pub smdp: bool,
    /// Common name of DPauth and DPpb [default: TEST SM-DP+].
    #[arg(long)]
    pub smdp_cn: Option<String>,
    /// SM-DP+ OID (subjectAltName registeredID) [default: 2.999.10, SGP.26's test OID].
    #[arg(long)]
    pub smdp_oid: Option<String>,
    /// Host name (or IP address) of the SM-DP+ for the TLS certificate; the
    /// first host name of at most 64 characters is also its common name.
    /// Repeatable.
    #[arg(long = "smdp-host")]
    pub smdp_hosts: Vec<String>,

    /// SM-DS certificates: DSauth and, with --smds-host, DS TLS.
    #[arg(long)]
    pub smds: bool,
    /// Common name of DSauth [default: TEST SM-DS].
    #[arg(long)]
    pub smds_cn: Option<String>,
    /// SM-DS OID [default: 2.999.15, SGP.26's test OID].
    #[arg(long)]
    pub smds_oid: Option<String>,
    /// Host name (or IP address) of the SM-DS for the TLS certificate. Repeatable.
    #[arg(long = "smds-host")]
    pub smds_hosts: Vec<String>,

    /// A new EUM certificate (issued by the CI).
    #[arg(long)]
    pub eum: bool,
    /// New EUM: common name [default: EUM Test].
    #[arg(long)]
    pub eum_cn: Option<String>,
    /// New EUM: organization; eUICC certificates carry it too [default: RSP Test EUM].
    #[arg(long)]
    pub eum_org: Option<String>,
    /// New EUM: country (two letters).
    #[arg(long)]
    pub eum_country: Option<String>,
    /// New EUM: the 8-digit IIN (89...) its EIDs start with (name constraint) [default: 89049032].
    #[arg(long)]
    pub iin: Option<String>,
    /// New EUM: validity in days [default: 12410, as SGP.26].
    #[arg(long)]
    pub eum_days: Option<u32>,
    /// Issue eUICC certificates with this existing EUM certificate instead
    /// (e.g. SGP.26's CERT_EUM_ECDSA_NIST.der; needs --ci-cert).
    #[arg(long)]
    pub eum_cert: Option<PathBuf>,
    /// The private key of --eum-cert.
    #[arg(long)]
    pub eum_key: Option<PathBuf>,
    /// An eUICC certificate for this EID (32 digits). Repeatable.
    #[arg(long = "euicc")]
    pub euiccs: Vec<String>,
    /// Common name of the eUICC certificates [default: Test eUICC].
    #[arg(long)]
    pub euicc_cn: Option<String>,

    /// Validity of DPauth, DPpb and DSauth in days [default: 3650].
    #[arg(long)]
    pub days: Option<u32>,
    /// Validity of the TLS certificates in days [default: 398, as SGP.26].
    #[arg(long)]
    pub tls_days: Option<u32>,
    /// CRL distribution point URL (repeatable). Default: those of an existing
    /// CI certificate, as SGP.26 does; for a new CI, SGP.26's test URLs.
    #[arg(long = "crl-url")]
    pub crl_urls: Vec<String>,
    /// Name of the credential sets in the configuration snippet [default: own].
    #[arg(long)]
    pub name: Option<String>,
}

/// One certificate that was written.
#[derive(Debug, Clone)]
pub struct Issued {
    pub kind: Kind,
    pub cert: PathBuf,
    pub key: Option<PathBuf>,
    pub subject: String,
    pub not_after: i64,
}

/// The result of [`generate`].
#[derive(Debug, Clone)]
pub struct Generated {
    pub issued: Vec<Issued>,
    /// The configuration snippet (with SM-DP+ or SM-DS credentials only).
    pub config: Option<PathBuf>,
    /// The CI is the SGP.26 test CI: SGP.26 test eUICCs accept the certificates.
    pub sgp26_ci: bool,
    pub ci_subject: String,
    pub ci_ski: String,
    pub notes: Vec<String>,
}

struct File {
    rel: PathBuf,
    data: Zeroizing<Vec<u8>>,
    secret: bool,
}

#[derive(Default)]
struct Out {
    files: Vec<File>,
}

impl Out {
    fn add(&mut self, rel: impl Into<PathBuf>, data: impl Into<Vec<u8>>, secret: bool) -> PathBuf {
        let rel = rel.into();
        self.files.push(File { rel: rel.clone(), data: Zeroizing::new(data.into()), secret });
        rel
    }

    /// A certificate (DER, and PEM if `pem`) and, for a new key, the private
    /// and public key files, with the SGP.26 names.
    fn cert(&mut self, dir: &str, cert_name: &str, key_name: Option<&str>, der: &[u8], key: Option<&SigningKey>, pem: bool) -> (PathBuf, Option<PathBuf>) {
        self.cert_split(dir, dir, cert_name, key_name, der, key, pem)
    }

    /// As [`Out::cert`], with the key files in `key_dir`.
    #[allow(clippy::too_many_arguments)]
    fn cert_split(&mut self, dir: &str, key_dir: &str, cert_name: &str, key_name: Option<&str>, der: &[u8], key: Option<&SigningKey>, pem: bool) -> (PathBuf, Option<PathBuf>) {
        let d = Path::new(dir);
        let c = self.add(d.join(format!("{cert_name}.der")), der.to_vec(), false);
        if pem {
            self.add(d.join(format!("{cert_name}.pem")), rsp_crypto::keys::pem_encode("CERTIFICATE", der), false);
        }
        let kd = Path::new(key_dir);
        let k = match (key, key_name) {
            (Some(k), Some(n)) => {
                let sk = self.add(kd.join(format!("SK_{n}.pem")), k.to_sec1_pem().as_bytes().to_vec(), true);
                self.add(kd.join(format!("PK_{n}.pem")), rsp_crypto::keys::pem_encode("PUBLIC KEY", &x::spki(&k.public_point())), false);
                Some(sk)
            }
            _ => None,
        };
        (c, k)
    }

    /// Write everything under `dir`.  Nothing is written if any file exists
    /// or a directory on the way is not a plain directory (a symbolic link
    /// could send the keys elsewhere).
    fn write(&self, dir: &Path) -> Result<()> {
        // other users must not be able to swap directories under us
        let shared = |p: &Path, m: &std::fs::Metadata| -> Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o002 != 0 {
                    bail!("{} is writable by all users; use a private directory", p.display());
                }
            }
            let _ = (p, m);
            Ok(())
        };
        shared(dir, &dir.symlink_metadata().with_context(|| format!("reading {}", dir.display()))?)?;
        for f in &self.files {
            let comps: Vec<_> = f.rel.components().collect();
            let mut p = dir.to_path_buf();
            for (i, c) in comps.iter().enumerate() {
                p.push(c);
                let Ok(m) = p.symlink_metadata() else { break };
                if i + 1 == comps.len() {
                    bail!("{} already exists; use a new or empty directory", p.display());
                }
                if m.file_type().is_symlink() || !m.is_dir() {
                    bail!("{} is not a plain directory (a file or a symbolic link); use a new or empty directory", p.display());
                }
                shared(&p, &m)?;
            }
        }
        for f in &self.files {
            let p = dir.join(&f.rel);
            if let Some(parent) = p.parent() {
                private_dirs(parent)?;
            }
            write_new(&p, &f.data, f.secret)?;
        }
        Ok(())
    }
}

/// Create a directory (and its parents) mode 700.
fn private_dirs(p: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p).with_context(|| format!("creating {}", p.display()))
}

fn write_new(p: &Path, data: &[u8], secret: bool) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if secret { 0o600 } else { 0o644 });
    }
    let mut f = o.open(p).with_context(|| format!("creating {} (it must not exist yet)", p.display()))?;
    f.write_all(data)?;
    Ok(())
}

/// A distinguished-name value: 1 to 64 characters, no control characters.
fn dn_value(what: &str, v: &str) -> Result<String> {
    if v.trim().is_empty() || v.chars().count() > 64 || v.chars().any(|c| c.is_control()) {
        bail!("{what} must be 1 to 64 characters without control characters");
    }
    Ok(v.to_string())
}

fn country(what: &str, v: &str) -> Result<String> {
    if v.len() != 2 || !v.bytes().all(|b| b.is_ascii_uppercase()) {
        bail!("{what} must be a two-letter country code in capitals, e.g. DE");
    }
    Ok(v.to_string())
}

fn object_id(what: &str, v: &str) -> Result<String> {
    let ok = rsp_asn1::tlv::oid_from_string(v).is_ok() && v.split('.').count() >= 2 && v.split('.').all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()));
    if !ok {
        bail!("{what} {v:?} is not an object identifier like 2.999.10");
    }
    Ok(v.to_string())
}

enum Host {
    Dns(String),
    Ip(IpAddr),
}

fn host(what: &str, v: &str) -> Result<Host> {
    if let Ok(ip) = v.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    if v.contains("://") || v.contains('/') {
        bail!("{what} {v:?}: give the host name only, not a URL");
    }
    if v.contains(':') {
        bail!("{what} {v:?}: give the host name without the port");
    }
    let name = v.strip_prefix("*.").unwrap_or(v);
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let labels: Vec<&str> = name.split('.').collect();
    // the last label is not numeric (that would be a mistyped IPv4 address or
    // a numeric TLD); a wildcard covers a name below a domain, not a TLD
    let tld_ok = labels.last().is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()));
    let wildcard_ok = !v.starts_with("*.") || labels.len() >= 2;
    if v.len() > 253 || !labels.iter().all(|l| label_ok(l)) || !tld_ok || !wildcard_ok {
        bail!("{what} {v:?} is not a valid host name");
    }
    Ok(Host::Dns(v.to_ascii_lowercase()))
}

/// The CRL distribution points of the SGP.26 test CI.
pub const SGP26_CRL_URLS: [&str; 2] = ["http://ci.test.example.com/CRL-A.crl", "http://ci.test.example.com/CRL-B.crl"];

/// A CRL URL: an http(s) URI in printable ASCII (an IA5String) with a host
/// and an optional port.
fn crl_url(u: &str) -> Result<()> {
    let fail = || anyhow::anyhow!("--crl-url {u:?} must be an http:// or https:// URL with a host, in ASCII (percent-encode other characters)");
    if !u.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(fail());
    }
    let rest = u.strip_prefix("http://").or_else(|| u.strip_prefix("https://")).ok_or_else(fail)?;
    // no userinfo: host() refuses '@'
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (h, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (addr, after) = v6.split_once(']').ok_or_else(fail)?;
        addr.parse::<std::net::Ipv6Addr>().map_err(|_| fail())?;
        (None, after.strip_prefix(':').map(Some).unwrap_or(if after.is_empty() { None } else { return Err(fail()) }))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (Some(h), Some(p)),
            None => (Some(authority), None),
        }
    };
    if let Some(h) = h {
        if h.is_empty() || host("--crl-url", h).is_err() {
            return Err(fail());
        }
    }
    if let Some(p) = port {
        if p.parse::<u16>().map_or(true, |p| p == 0) || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(fail());
        }
    }
    Ok(())
}

/// EIDs: 32 digits with ISO 7064 MOD 97-10 check digits (SGP.29).
fn eid(v: &str) -> Result<String> {
    if v.len() != 32 || !v.bytes().all(|b| b.is_ascii_digit()) {
        bail!("EID {v:?} must be 32 digits");
    }
    let rem = v.bytes().fold(0u64, |r, c| (r * 10 + (c - b'0') as u64) % 97);
    if rem != 1 {
        bail!("EID {v} has wrong check digits (the last two)");
    }
    Ok(v.to_string())
}

fn load_cert(p: &Path, what: &str) -> Result<(Vec<u8>, Certificate)> {
    let data = std::fs::read(p).with_context(|| format!("reading {what} {}", p.display()))?;
    let der = rsp_crypto::keys::cert_der_from_bytes(&data);
    let c = Certificate::from_der(&der).with_context(|| format!("{what} {}", p.display()))?;
    if c.p256_key().is_err() {
        bail!("{what} {} uses curve {}; only NIST P-256 is supported", p.display(), c.curve);
    }
    Ok((der, c))
}

/// An issuer must be within its validity period when it issues.
fn valid_now(c: &Certificate, what: &str, p: &Path, now: i64) -> Result<()> {
    if c.is_expired_at(now.max(0) as u64) {
        bail!(
            "{what} {} is outside its validity period ({} to {}): it cannot issue certificates now",
            p.display(),
            crate::util::fmt_time(c.not_before as i64),
            crate::util::fmt_time(c.not_after as i64)
        );
    }
    Ok(())
}

fn load_key(p: &Path, what: &str, cert: &Certificate) -> Result<SigningKey> {
    let k = SigningKey::from_file(p.to_str().context("key path is not UTF-8")?).with_context(|| format!("reading {what} {}", p.display()))?;
    if &k.verifying_key() != cert.p256_key()? {
        bail!("{what} {} does not belong to the certificate {}", p.display(), cert.subject);
    }
    Ok(k)
}

fn days(what: &str, d: u32) -> Result<i64> {
    if d == 0 || d > 40000 {
        bail!("{what} must be 1 to 40000 days");
    }
    Ok(d as i64 * 86400)
}

/// The value of the attribute `oid` in a DER Name.
fn name_attr(name_der: &[u8], oid: &str) -> Option<String> {
    x::name_attributes(name_der).into_iter().find(|(o, _)| o == oid).map(|(_, v)| v)
}

/// Generate and write the certificates.
pub fn generate(a: &GenerateArgs) -> Result<Generated> {
    // what to make
    let any = a.smdp || a.smds || a.eum || !a.euiccs.is_empty();
    let (smdp, smds) = if any { (a.smdp, a.smds) } else { (true, true) };
    if !smdp && (a.smdp_cn.is_some() || a.smdp_oid.is_some() || !a.smdp_hosts.is_empty()) {
        bail!("--smdp-cn, --smdp-oid and --smdp-host need --smdp");
    }
    if !smds && (a.smds_cn.is_some() || a.smds_oid.is_some() || !a.smds_hosts.is_empty()) {
        bail!("--smds-cn, --smds-oid and --smds-host need --smds");
    }
    if !a.eum && (a.eum_cn.is_some() || a.eum_org.is_some() || a.eum_country.is_some() || a.iin.is_some()) {
        bail!("--eum-cn, --eum-org, --eum-country and --iin describe a new EUM: add --eum");
    }
    if a.eum && (a.eum_cert.is_some() || a.eum_key.is_some()) {
        bail!("--eum makes a new EUM; --eum-cert/--eum-key use an existing one: choose one");
    }
    if a.eum_cert.is_some() != a.eum_key.is_some() {
        bail!("--eum-cert and --eum-key go together");
    }
    if a.eum_cert.is_some() && a.euiccs.is_empty() {
        bail!("--eum-cert is only used to issue eUICC certificates (--euicc EID)");
    }
    if !a.euiccs.is_empty() && !a.eum && a.eum_cert.is_none() {
        bail!("eUICC certificates need an EUM: --eum for a new one, or --eum-cert/--eum-key");
    }
    // options for something that is not made are mistakes, not no-ops
    if !(smdp || smds) && (a.org.is_some() || a.days.is_some()) {
        bail!("--org and --days apply to SM-DP+ and SM-DS certificates: add --smdp or --smds");
    }
    if a.smdp_hosts.is_empty() && a.smds_hosts.is_empty() && a.tls_days.is_some() {
        bail!("--tls-days applies to TLS certificates: add --smdp-host or --smds-host");
    }
    if a.ci_cert.is_some() && a.ci_days.is_some() {
        bail!("--ci-days is the validity of a new CI; it cannot be used with --ci-cert");
    }
    if !a.eum && a.eum_days.is_some() {
        bail!("--eum-days is the validity of a new EUM: add --eum");
    }
    if a.euiccs.is_empty() && a.euicc_cn.is_some() {
        bail!("--euicc-cn applies to eUICC certificates: add --euicc EID");
    }
    if !(smdp || smds) && a.name.is_some() {
        bail!("--name names the credential sets of the configuration snippet: add --smdp or --smds");
    }
    // with an existing CI and only eUICC certificates, nothing carries CRL distribution points
    if a.ci_cert.is_some() && !(smdp || smds || a.eum) && !a.crl_urls.is_empty() {
        bail!("--crl-url goes into certificates the CI issues; eUICC certificates have none");
    }
    let needs_ci_key = smdp || smds || a.eum;
    let name = dn_value("--name", a.name.as_deref().unwrap_or("own"))?;
    let org = dn_value("--org", a.org.as_deref().unwrap_or("ACME"))?;
    let crl_urls: Vec<&str> = a.crl_urls.iter().map(|s| s.as_str()).collect();
    for u in &crl_urls {
        crl_url(u)?;
    }
    let now = crate::util::now();
    let not_before = now - 3600;
    let mut out = Out::default();
    let mut issued = Vec::new();
    let mut notes = Vec::new();

    // the CI
    let (ci_der, ci_key) = match &a.ci_cert {
        Some(p) => {
            if a.ci_cn.is_some() || a.ci_org.is_some() || a.ci_ou.is_some() || a.ci_country.is_some() || a.ci_oid.is_some() {
                bail!("--ci-cn, --ci-org, --ci-ou, --ci-country and --ci-oid describe a new CI; they cannot be used with --ci-cert");
            }
            let (der, c) = load_cert(p, "CI certificate")?;
            check_ci_certificate(&c).with_context(|| format!("CI certificate {}", p.display()))?;
            if c.is_ca != Some(true) {
                bail!("CI certificate {} is not a CA certificate (basicConstraints cA)", p.display());
            }
            valid_now(&c, "CI certificate", p, now)?;
            let key = match &a.ci_key {
                Some(k) => Some(load_key(k, "CI key", &c)?),
                None if needs_ci_key => bail!("--ci-key (the CI's private key) is needed to issue certificates with --ci-cert"),
                None => None,
            };
            out.cert("CertificateIssuer", "CERT_CI_ECDSA_NIST", None, &der, None, true);
            (der, key)
        }
        None => {
            if a.ci_key.is_some() {
                bail!("--ci-key needs --ci-cert");
            }
            if a.eum_cert.is_some() {
                bail!("--eum-cert needs --ci-cert, the CI that issued the EUM");
            }
            let key = SigningKey::random();
            let mut subject = vec![(x::CN, dn_value("--ci-cn", a.ci_cn.as_deref().unwrap_or("Test CI"))?)];
            if let Some(v) = &a.ci_ou {
                subject.push((x::OU, dn_value("--ci-ou", v)?));
            }
            if let Some(v) = &a.ci_org {
                subject.push((x::O, dn_value("--ci-org", v)?));
            }
            if let Some(v) = &a.ci_country {
                subject.push((x::C, country("--ci-country", v)?));
            }
            let p = Profile {
                kind: Kind::Ci,
                serial: sgp26::random_serial(),
                subject: Name(subject),
                not_before,
                not_after: not_before + days("--ci-days", a.ci_days.unwrap_or(12783))?,
                public_point: key.public_point(),
                oid: Some(object_id("--ci-oid", a.ci_oid.as_deref().unwrap_or("2.999.1"))?),
                dns: vec![],
                ips: vec![],
                // SGP.22 4.5.2.1.2: a CRL issuer puts cRLDistributionPoints into
                // what it issues; without --crl-url those of the SGP.26 test CI
                crl_distribution_points: Some(x::ext_crl_distribution_points(if crl_urls.is_empty() { &SGP26_CRL_URLS } else { &crl_urls }).2),
                eum_constraint: None,
            };
            let der = sgp26::self_signed(&p, &key)?;
            // the key files stay out of CertificateIssuer/: osmo-smdpp, and this
            // server with a ci_certs directory, load every file there as a CI
            let (c, k) = out.cert_split("CertificateIssuer", "CI-key", "CERT_CI_ECDSA_NIST", Some("CI_ECDSA_NIST"), &der, Some(&key), true);
            issued.push(Issued { kind: Kind::Ci, cert: c, key: k, subject: Certificate::from_der(&der)?.subject, not_after: p.not_after });
            notes.push("A new CI: only eUICCs that trust it accept these certificates. Keep CI-key/SK_CI_ECDSA_NIST.pem offline; the server does not need it.".into());
            if crl_urls.is_empty() {
                notes.push("CRL distribution points: SGP.26's test URLs (no CRL is published there); --crl-url sets your own.".into());
            }
            (der, Some(key))
        }
    };
    let ci = Certificate::from_der(&ci_der)?;
    let ci_ski = ci.ski_hex();
    let sgp26_ci = ci_ski.eq_ignore_ascii_case(SGP26_CI_SKI);
    // SGP.26 copies the CI's crlDistributionPoints into the certificates it issues
    let crl = if crl_urls.is_empty() { x::extension_value(&ci_der, oid::CRL_DISTRIBUTION_POINTS) } else { Some(x::ext_crl_distribution_points(&crl_urls).2) };
    if crl.is_none() {
        notes.push("The CI certificate has no CRL distribution points, so neither have these certificates; SGP.22 expects them (--crl-url).".into());
    }

    let leaf = |kind: Kind, subject: Name, validity: i64, oid: Option<String>, hosts: &[Host], crl: Option<Vec<u8>>, issuer: (&[u8], &SigningKey), dir: &str, cert_name: &str, key_name: &str, pem: bool, out: &mut Out| -> Result<Issued> {
        let key = SigningKey::random();
        let p = Profile {
            kind,
            serial: sgp26::random_serial(),
            subject,
            not_before,
            not_after: if validity == i64::MAX { x::FOREVER } else { not_before + validity },
            public_point: key.public_point(),
            oid,
            dns: hosts.iter().filter_map(|h| if let Host::Dns(d) = h { Some(d.clone()) } else { None }).collect(),
            ips: hosts.iter().filter_map(|h| if let Host::Ip(i) = h { Some(*i) } else { None }).collect(),
            crl_distribution_points: crl,
            eum_constraint: None,
        };
        let der = sgp26::issue(&p, issuer.0, issuer.1)?;
        let (c, k) = out.cert(dir, cert_name, Some(key_name), &der, Some(&key), pem);
        Ok(Issued { kind, cert: c, key: k, subject: Certificate::from_der(&der)?.subject, not_after: p.not_after })
    };
    let tls_validity = days("--tls-days", a.tls_days.unwrap_or(398))?;
    let auth_validity = days("--days", a.days.unwrap_or(3650))?;
    // SGP.22 tables 14/16: at least one dNSName, and the CN is one of them
    // (the first that fits the 64 characters of a CN); IP addresses only next
    // to a host name
    let tls_subject = |hosts: &[Host], what: &str| -> Result<Name> {
        let dns: Vec<&String> = hosts.iter().filter_map(|h| if let Host::Dns(d) = h { Some(d) } else { None }).collect();
        if dns.is_empty() {
            bail!("{what}: a TLS certificate needs a host name (SGP.22: at least one dNSName); IP addresses can be added next to it");
        }
        let cn = dns.iter().find(|d| d.len() <= 64).with_context(|| format!("{what}: the common name must be one of the host names, and all are longer than 64 characters"))?;
        Ok(Name(vec![(x::O, org.clone()), (x::CN, cn.to_string())]))
    };

    if smdp {
        let ck = ci_key.as_ref().expect("checked");
        let cn = dn_value("--smdp-cn", a.smdp_cn.as_deref().unwrap_or("TEST SM-DP+"))?;
        let oid = object_id("--smdp-oid", a.smdp_oid.as_deref().unwrap_or("2.999.10"))?;
        let hosts = a.smdp_hosts.iter().map(|h| host("--smdp-host", h)).collect::<Result<Vec<_>>>()?;
        let subject = || Name(vec![(x::O, org.clone()), (x::CN, cn.clone())]);
        issued.push(leaf(Kind::DpAuth, subject(), auth_validity, Some(oid.clone()), &[], crl.clone(), (ci_der.as_slice(), ck), "DPauth", "CERT_S_SM_DPauth_ECDSA_NIST", "S_SM_DPauth_ECDSA_NIST", false, &mut out)?);
        issued.push(leaf(Kind::DpPb, subject(), auth_validity, Some(oid.clone()), &[], crl.clone(), (ci_der.as_slice(), ck), "DPpb", "CERT_S_SM_DPpb_ECDSA_NIST", "S_SM_DPpb_ECDSA_NIST", false, &mut out)?);
        if hosts.is_empty() {
            notes.push("No --smdp-host: no SM-DP+ TLS certificate. Phones' LPAs check that the TLS certificate chains to the CI.".into());
        } else {
            issued.push(leaf(Kind::DpTls, tls_subject(&hosts, "--smdp-host")?, tls_validity, Some(oid), &hosts, crl.clone(), (ci_der.as_slice(), ck), "DPtls", "CERT_S_SM_DP_TLS_NIST", "S_SM_DP_TLS_NIST", true, &mut out)?);
        }
    }
    if smds {
        let ck = ci_key.as_ref().expect("checked");
        let cn = dn_value("--smds-cn", a.smds_cn.as_deref().unwrap_or("TEST SM-DS"))?;
        let oid = object_id("--smds-oid", a.smds_oid.as_deref().unwrap_or("2.999.15"))?;
        let hosts = a.smds_hosts.iter().map(|h| host("--smds-host", h)).collect::<Result<Vec<_>>>()?;
        issued.push(leaf(Kind::DsAuth, Name(vec![(x::O, org.clone()), (x::CN, cn)]), auth_validity, Some(oid.clone()), &[], crl.clone(), (ci_der.as_slice(), ck), "DSauth", "CERT_S_SM_DSauth_ECDSA_NIST", "S_SM_DSauth_ECDSA_NIST", false, &mut out)?);
        if hosts.is_empty() {
            notes.push("No --smds-host: no SM-DS TLS certificate.".into());
        } else {
            issued.push(leaf(Kind::DsTls, tls_subject(&hosts, "--smds-host")?, tls_validity, Some(oid), &hosts, crl.clone(), (ci_der.as_slice(), ck), "DStls", "CERT_SM_DS_TLS_NIST", "SM_DS_TLS_NIST", true, &mut out)?);
        }
    }

    // the EUM: new, or an existing one for eUICC certificates
    let eum: Option<(Vec<u8>, SigningKey)> = if a.eum {
        let ck = ci_key.as_ref().expect("checked");
        let eum_org = dn_value("--eum-org", a.eum_org.as_deref().unwrap_or("RSP Test EUM"))?;
        let iin = a.iin.as_deref().unwrap_or("89049032");
        // SGP.22 and osmo-smdpp take only 8-digit IINs from an EUM's name constraint
        if iin.len() != 8 || !iin.bytes().all(|b| b.is_ascii_digit()) || !iin.starts_with("89") {
            bail!("--iin must be the 8 digits the EUM's EIDs start with (89...)");
        }
        let mut subject = Vec::new();
        if let Some(c) = &a.eum_country {
            subject.push((x::C, country("--eum-country", c)?));
        }
        subject.push((x::O, eum_org.clone()));
        subject.push((x::CN, dn_value("--eum-cn", a.eum_cn.as_deref().unwrap_or("EUM Test"))?));
        let key = SigningKey::random();
        let p = Profile {
            kind: Kind::Eum,
            serial: sgp26::random_serial(),
            subject: Name(subject),
            not_before,
            not_after: not_before + days("--eum-days", a.eum_days.unwrap_or(12410))?,
            public_point: key.public_point(),
            oid: Some("2.999.5".into()),
            dns: vec![],
            ips: vec![],
            crl_distribution_points: crl.clone(),
            eum_constraint: Some((eum_org, iin.to_string())),
        };
        let der = sgp26::issue(&p, &ci_der, ck)?;
        let (c, k) = out.cert("EUM", "CERT_EUM_ECDSA_NIST", Some("EUM_ECDSA_NIST"), &der, Some(&key), true);
        issued.push(Issued { kind: Kind::Eum, cert: c, key: k, subject: Certificate::from_der(&der)?.subject, not_after: p.not_after });
        Some((der, key))
    } else if let (Some(cp), Some(kp)) = (&a.eum_cert, &a.eum_key) {
        let (der, c) = load_cert(cp, "EUM certificate")?;
        if !(c.has_policy(oid::RSP_ROLE_EUM) || c.has_policy(oid::EUM_VARIANT_NEW)) || c.is_ca != Some(true) || !c.key_cert_sign {
            bail!("{} is not an EUM certificate (id-rspRole-eum CA)", cp.display());
        }
        if c.authority_key_id != ci.subject_key_id || x::issuer_der(&der) != x::subject_der(&ci_der) {
            bail!("the EUM certificate {} was not issued by the CI {} (key identifier and issuer name)", cp.display(), ci.subject);
        }
        valid_now(&c, "EUM certificate", cp, now)?;
        c.verify_signed_by(&ci).with_context(|| format!("the EUM certificate {} does not verify with the CI", cp.display()))?;
        let key = load_key(kp, "EUM key", &c)?;
        out.cert("EUM", "CERT_EUM_ECDSA_NIST", None, &der, None, true);
        Some((der, key))
    } else {
        None
    };

    if let Some((eum_der, eum_key)) = &eum {
        let eum_cert = Certificate::from_der(eum_der)?;
        let eum_subject = x::subject_der(eum_der);
        let eum_org = name_attr(&eum_subject, x::O);
        let eum_c = name_attr(&eum_subject, x::C);
        // variant O: (organization, IIN) pairs; the eUICC carries the
        // organization that goes with its EID's IIN
        let subtrees = x::eum_name_constraints(eum_der);
        let cn = dn_value("--euicc-cn", a.euicc_cn.as_deref().unwrap_or("Test eUICC"))?;
        let mut seen = std::collections::HashSet::new();
        for e in &a.euiccs {
            let e = eid(e)?;
            if !seen.insert(e.clone()) {
                bail!("EID {e} is given twice");
            }
            if !eid_in_eum_range(&e, &eum_cert) {
                bail!("EID {e} is outside the EUM's range ({})", eum_cert.permitted_iins().join(", "));
            }
            let org = if subtrees.is_empty() {
                eum_org.clone()
            } else {
                subtrees.iter().find(|(_, iin)| iin.as_deref().is_some_and(|i| e.starts_with(i))).and_then(|(o, _)| o.clone())
            };
            let org = org.with_context(|| format!("the EUM certificate names no organization for EID {e}"))?;
            let mut subject = Vec::new();
            if let Some(c) = &eum_c {
                subject.push((x::C, c.clone()));
            }
            subject.push((x::O, org));
            subject.push((x::SERIAL, e.clone()));
            subject.push((x::CN, cn.clone()));
            let dir = format!("eUICC/{e}");
            issued.push(leaf(Kind::Euicc, Name(subject), i64::MAX, None, &[], None, (eum_der.as_slice(), eum_key), &dir, "CERT_EUICC_ECDSA_NIST", "EUICC_ECDSA_NIST", true, &mut out)?);
        }
    }

    for i in &issued {
        if i.kind != Kind::Ci && i.not_after > ci.not_after as i64 && i.kind != Kind::Euicc {
            notes.push(format!("{} is valid beyond its CI (until {}).", i.kind.label(), crate::util::fmt_time(ci.not_after as i64)));
        }
    }

    // the output directory itself must not be a symbolic link; new
    // directories are private
    if a.out.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a symbolic link; give the directory itself", a.out.display());
    }
    private_dirs(&a.out)?;
    let base = a.out.canonicalize().with_context(|| format!("resolving {}", a.out.display()))?;
    // configuration only for what the server uses (SM-DP+ / SM-DS credentials)
    let config_rel = (smdp || smds).then(|| out.add("freersp.toml", config_snippet(&base, &name, &issued).into_bytes(), false));
    out.write(&base)?;
    let abs = |p: &PathBuf| base.join(p);
    Ok(Generated {
        issued: issued.into_iter().map(|i| Issued { cert: abs(&i.cert), key: i.key.as_ref().map(abs), ..i }).collect(),
        config: config_rel.as_ref().map(abs),
        sgp26_ci,
        ci_subject: ci.subject.clone(),
        ci_ski,
        notes,
    })
}

fn toml_str(p: &Path) -> String {
    toml::Value::String(p.display().to_string()).to_string()
}

fn config_snippet(base: &Path, name: &str, issued: &[Issued]) -> String {
    let find = |k: Kind| issued.iter().find(|i| i.kind == k);
    let p = |rel: &Path| toml_str(&base.join(rel));
    let mut s = String::from("# Written by `freersp certs generate`. A fragment: merge it into config.toml\n# (with --smds only, next to the existing [[pki.credentials]]).\n# Credential sets are tried in order for the CI an eUICC asks for.\n\n[pki]\n");
    s += &format!("ci_certs = [{}]\n", p(Path::new("CertificateIssuer/CERT_CI_ECDSA_NIST.der")));
    if let (Some(auth), Some(pb)) = (find(Kind::DpAuth), find(Kind::DpPb)) {
        s += &format!(
            "\n[[pki.credentials]]\nname = {}\ndpauth_cert = {}\ndpauth_key = {}\ndppb_cert = {}\ndppb_key = {}\n",
            toml::Value::String(name.into()),
            p(&auth.cert),
            p(auth.key.as_ref().unwrap()),
            p(&pb.cert),
            p(pb.key.as_ref().unwrap())
        );
    }
    if let Some(ds) = find(Kind::DsAuth) {
        s += &format!(
            "\n[[pki.ds_credentials]]\nname = {}\ndsauth_cert = {}\ndsauth_key = {}\n",
            toml::Value::String(format!("{name}-ds")),
            p(&ds.cert),
            p(ds.key.as_ref().unwrap())
        );
    }
    let pem = |i: &Issued| p(&i.cert.with_extension("pem"));
    if let Some(t) = find(Kind::DpTls) {
        s += &format!("\n# Built-in TLS for ES9+ (or use these files in nginx):\n# [es9p]\n# tls = true\n# tls_cert = {}\n# tls_key = {}\n", pem(t), p(t.key.as_ref().unwrap()));
    }
    if let Some(t) = find(Kind::DsTls) {
        s += &format!("\n# TLS certificate of the built-in SM-DS:\n# [smds]\n# tls_cert = {}\n# tls_key = {}\n", pem(t), p(t.key.as_ref().unwrap()));
    }
    s
}

/// The iPAddress entries of a certificate's subjectAltName.
fn san_ips(der: &[u8]) -> Vec<IpAddr> {
    let Some(v) = x::extension_value(der, oid::SUBJECT_ALT_NAME) else { return Vec::new() };
    let Ok(names) = rsp_asn1::tlv::parse_exact(&v) else { return Vec::new() };
    names
        .children()
        .flatten()
        .filter(|n| n.tag == 0x87)
        .filter_map(|n| match n.value.len() {
            4 => Some(IpAddr::from(<[u8; 4]>::try_from(n.value).ok()?)),
            16 => Some(IpAddr::from(<[u8; 16]>::try_from(n.value).ok()?)),
            _ => None,
        })
        .collect()
}

/// `freersp certs show`: describe certificates, optionally checking the
/// signature with an issuer certificate.
pub fn show(files: &[PathBuf], issuer: Option<&Path>) -> Result<String> {
    use std::fmt::Write;
    let issuer = match issuer {
        Some(p) => Some(load_cert(p, "issuer certificate")?),
        None => None,
    };
    let mut s = String::new();
    for f in files {
        let data = std::fs::read(f).with_context(|| format!("reading {}", f.display()))?;
        let mut ders = rsp_crypto::keys::pem_blocks(&data, "CERTIFICATE");
        if ders.is_empty() {
            ders.push(data.clone());
        }
        for der in ders {
            let c = Certificate::from_der(&der).with_context(|| format!("{}", f.display()))?;
            let kind = sgp26::Kind::from_policies(&c.policies).map(|k| k.label()).unwrap_or("not an RSP role certificate");
            let _ = writeln!(s, "{}", f.display());
            let _ = writeln!(s, "  kind:     {kind}");
            let _ = writeln!(s, "  subject:  {}", c.subject);
            let _ = writeln!(s, "  issuer:   {}", c.issuer);
            let _ = writeln!(s, "  serial:   {}", c.serial_hex);
            let now = crate::util::now() as u64;
            let state = if c.is_expired_at(now) { "  (outside its validity period)" } else { "" };
            let _ = writeln!(s, "  valid:    {} to {}{state}", crate::util::fmt_time(c.not_before as i64), crate::util::fmt_time(c.not_after as i64));
            let _ = writeln!(s, "  key:      {}, SKI {}", c.curve, c.ski_hex());
            if c.authority_key_id.is_some() {
                let _ = writeln!(s, "  AKI:      {}", c.aki_hex());
            }
            if let Some(o) = &c.san_registered_id {
                let _ = writeln!(s, "  OID:      {}", rsp_asn1::tlv::oid_to_string(o).unwrap_or_default());
            }
            if !c.san_dns.is_empty() {
                let _ = writeln!(s, "  DNS:      {}", c.san_dns.join(", "));
            }
            let ips = san_ips(&der);
            if !ips.is_empty() {
                let _ = writeln!(s, "  IP:       {}", ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "));
            }
            if c.subject_serial_number.is_some() {
                let _ = writeln!(s, "  EID:      {}", c.subject_serial_number.as_deref().unwrap_or_default());
            }
            if !c.permitted_iins().is_empty() {
                let _ = writeln!(s, "  EIDs:     {}*", c.permitted_iins().join("*, "));
            }
            if c.ski_hex().eq_ignore_ascii_case(SGP26_CI_SKI) || c.aki_hex().eq_ignore_ascii_case(SGP26_CI_SKI) {
                let _ = writeln!(s, "  note:     the SGP.26 test CI");
            }
            let self_signed = c.issuer == c.subject && (c.authority_key_id.is_none() || c.authority_key_id == c.subject_key_id);
            let sig = match (&issuer, self_signed) {
                (Some((i_der, i)), _) => match c.verify_signed_by(i) {
                    Ok(()) => {
                        // a self-signed CI may have no authority key identifier
                        let aki_ok = c.authority_key_id == i.subject_key_id || (c.authority_key_id.is_none() && self_signed && c.subject_key_id == i.subject_key_id);
                        let mut problems = Vec::new();
                        if !aki_ok {
                            problems.push("the authority key id does not match its key id");
                        }
                        if x::issuer_der(&der) != x::subject_der(i_der) {
                            problems.push("the issuer name is not its subject");
                        }
                        if i.is_ca != Some(true) || !i.key_cert_sign {
                            problems.push("it is not a CA certificate with keyCertSign");
                        }
                        match problems.is_empty() {
                            true => format!("verified with {}", i.subject),
                            false => format!("signature verifies with {}, but {}", i.subject, problems.join(", ")),
                        }
                    }
                    Err(e) => format!("NOT signed by {} ({e})", i.subject),
                },
                (None, true) => match c.verify_signed_by(&c) {
                    Ok(()) => "self-signed, verified".into(),
                    Err(e) => format!("self-signed, does NOT verify ({e})"),
                },
                (None, false) => "not checked (give --issuer)".into(),
            };
            let _ = writeln!(s, "  signature: {sig}");
        }
    }
    Ok(s)
}
