//! Certificates with the SGP.26 profiles (the GSMA RSP test certificates for
//! SGP.22 v2): CI, EUM, eUICC, DPauth, DPpb, DP TLS, DSauth and DS TLS.
//!
//! Each profile has the extensions of the published SGP.26 certificate of
//! that kind, in the same order and with the same criticality, so a
//! certificate made here differs from the SGP.26 one only in what the caller
//! chooses: subject, serial number, validity, key, the SM-DP+/SM-DS OID, the
//! TLS host names and the CRL distribution points.  The tests compare the
//! `TBSCertificate`s byte for byte with the SGP.26 files.
//!
//! Key identifiers are SHA-1 of the public key (RFC 5280 method 1, as
//! OpenSSL computes them for SGP.26); the authorityKeyIdentifier is copied
//! from the issuer certificate, never recomputed.  NIST P-256 only.

use crate::cert::oid as roles;
use crate::x509build::{self as x, CertParams, Ext, Name};
use crate::{Error, SigningKey};
use rsp_asn1::tlv::{self, oid_from_string};
use std::net::IpAddr;

/// The certificate kinds of SGP.26.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Ci,
    Eum,
    Euicc,
    DpAuth,
    DpPb,
    DpTls,
    DsAuth,
    DsTls,
}

impl Kind {
    /// The GSMA RSP role (certificatePolicies) of the kind.
    pub fn policy(self) -> &'static str {
        match self {
            Kind::Ci => roles::RSP_ROLE_CI,
            Kind::Eum => roles::RSP_ROLE_EUM,
            Kind::Euicc => roles::RSP_ROLE_EUICC,
            Kind::DpAuth => roles::RSP_ROLE_DP_AUTH,
            Kind::DpPb => roles::RSP_ROLE_DP_PB,
            Kind::DpTls => roles::RSP_ROLE_DP_TLS,
            Kind::DsAuth => roles::RSP_ROLE_DS_AUTH,
            Kind::DsTls => roles::RSP_ROLE_DS_TLS,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Ci => "CI",
            Kind::Eum => "EUM",
            Kind::Euicc => "eUICC",
            Kind::DpAuth => "DPauth",
            Kind::DpPb => "DPpb",
            Kind::DpTls => "DP TLS",
            Kind::DsAuth => "DSauth",
            Kind::DsTls => "DS TLS",
        }
    }

    /// The kind whose role policy `policies` contains, if exactly one.
    pub fn from_policies(policies: &[String]) -> Option<Kind> {
        const ALL: [Kind; 8] = [Kind::Ci, Kind::Eum, Kind::Euicc, Kind::DpAuth, Kind::DpPb, Kind::DpTls, Kind::DsAuth, Kind::DsTls];
        let mut found = ALL.iter().filter(|k| policies.iter().any(|p| p == k.policy()));
        match (found.next(), found.next()) {
            (Some(k), None) => Some(*k),
            _ => None,
        }
    }

    fn is_tls(self) -> bool {
        matches!(self, Kind::DpTls | Kind::DsTls)
    }
}

/// What goes into one certificate.
#[derive(Clone, Debug)]
pub struct Profile {
    pub kind: Kind,
    /// Serial number, big-endian, without the DER sign byte.
    pub serial: Vec<u8>,
    pub subject: Name,
    pub not_before: i64,
    pub not_after: i64,
    /// Uncompressed P-256 point of the subject key.
    pub public_point: Vec<u8>,
    /// subjectAltName registeredID: the SM-DP+ or SM-DS OID (SGP.26 also
    /// gives the CI '2.999.1' and the EUM '2.999.5').  Required for DPauth,
    /// DPpb and DSauth.
    pub oid: Option<String>,
    /// TLS certificates: subjectAltName DNS names and IP addresses.
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
    /// The DER crlDistributionPoints value (SGP.26 copies the CI's), or none.
    pub crl_distribution_points: Option<Vec<u8>>,
    /// EUM: the nameConstraints permitted subtree (organization, IIN).
    pub eum_constraint: Option<(String, String)>,
}

/// The issuer of a certificate: its subject Name (DER) and key identifier.
#[derive(Clone, Debug)]
pub struct Issuer {
    pub name_der: Vec<u8>,
    pub key_id: Vec<u8>,
}

impl Issuer {
    /// Take the subject and subjectKeyIdentifier of an issuer certificate.
    pub fn from_cert(der: &[u8]) -> Result<Issuer, Error> {
        let c = crate::Certificate::from_der(der)?;
        let key_id = c.subject_key_id.ok_or_else(|| Error::Profile(format!("issuer certificate {} has no subjectKeyIdentifier", c.subject)))?;
        Ok(Issuer { name_der: x::subject_der(der), key_id })
    }
}

fn bad(m: impl Into<String>) -> Error {
    Error::Profile(m.into())
}

/// The serial number without leading zero bytes (minimal DER INTEGER
/// contents, before the sign byte the builder adds).
fn serial_magnitude(serial: &[u8]) -> &[u8] {
    let start = serial.iter().position(|b| *b != 0).unwrap_or(serial.len());
    &serial[start..]
}

fn check(p: &Profile) -> Result<(), Error> {
    let what = p.kind.label();
    let m = serial_magnitude(&p.serial);
    // RFC 5280: a positive INTEGER of at most 20 octets, sign octet included
    let encoded = m.len() + usize::from(m.first().is_some_and(|b| b & 0x80 != 0));
    if m.is_empty() || encoded > 20 {
        return Err(bad(format!("{what}: the serial number must be positive and at most 20 octets")));
    }
    if p.not_after <= p.not_before {
        return Err(bad(format!("{what}: the validity period is empty")));
    }
    // from 1970: verifiers (and this crate's decoder) reject earlier UTCTimes
    if p.not_before < 0 || p.not_after > x::FOREVER {
        return Err(bad(format!("{what}: the validity must lie between the years 1970 and 9999")));
    }
    if p.public_point.len() != 65 || p.public_point[0] != 0x04 || p256::ecdsa::VerifyingKey::from_sec1_bytes(&p.public_point).is_err() {
        return Err(bad(format!("{what}: the public key must be an uncompressed NIST P-256 point")));
    }
    if p.subject.0.is_empty() {
        return Err(bad(format!("{what}: the subject is empty")));
    }
    for (o, v) in &p.subject.0 {
        if v.is_empty() || v.chars().count() > 64 || v.chars().any(|c| c.is_control()) {
            return Err(bad(format!("{what}: subject attribute {o} must be 1 to 64 printable characters")));
        }
        // country and serialNumber are PrintableStrings
        let printable = |c: char| c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c);
        if (*o == x::SERIAL && !v.chars().all(printable)) || (*o == x::C && (v.len() != 2 || !v.bytes().all(|b| b.is_ascii_uppercase()))) {
            return Err(bad(format!("{what}: subject attribute {o} {v:?} is not a valid {}", if *o == x::C { "two-letter country code" } else { "PrintableString" })));
        }
    }
    // dNSNames are IA5Strings
    if let Some(d) = p.dns.iter().find(|d| d.is_empty() || !d.bytes().all(|b| b.is_ascii_graphic())) {
        return Err(bad(format!("{what}: host name {d:?} must be printable ASCII")));
    }
    if p.kind == Kind::Euicc && p.crl_distribution_points.is_some() {
        return Err(bad("eUICC: SGP.26 eUICC certificates have no CRL distribution points"));
    }
    if let Some(o) = &p.oid {
        oid_from_string(o).map_err(|_| bad(format!("{what}: {o:?} is not an object identifier")))?;
    }
    if matches!(p.kind, Kind::DpAuth | Kind::DpPb | Kind::DsAuth) && p.oid.is_none() {
        return Err(bad(format!("{what}: the SM-DP+/SM-DS OID (subjectAltName registeredID) is required")));
    }
    if p.kind.is_tls() {
        // SGP.22 tables 14/16: at least one dNSName, one registeredID, and
        // the CN is one of the host names
        if p.dns.is_empty() {
            return Err(bad(format!("{what}: a TLS certificate needs at least one host name (dNSName)")));
        }
        if p.oid.is_none() {
            return Err(bad(format!("{what}: the SM-DP+/SM-DS OID (subjectAltName registeredID) is required")));
        }
        if let Some((_, cn)) = p.subject.0.iter().find(|(o, _)| *o == x::CN) {
            if !p.dns.iter().any(|d| d == cn) {
                return Err(bad(format!("{what}: the common name {cn:?} must be one of the host names")));
            }
        }
    }
    if !p.kind.is_tls() && (!p.dns.is_empty() || !p.ips.is_empty()) {
        return Err(bad(format!("{what}: host names belong in TLS certificates only")));
    }
    if (p.kind == Kind::Eum) != p.eum_constraint.is_some() {
        return Err(bad(format!("{what}: the EUM name constraint (organization, IIN) goes with EUM certificates only")));
    }
    if let Some((org, iin)) = &p.eum_constraint {
        // SGP.22: eUICC certificates carry the EUM's organization, and EIDs
        // start with an 8-digit IIN (verifiers ignore other lengths)
        if !p.subject.0.iter().any(|(o, v)| *o == x::O && v == org) {
            return Err(bad("EUM: the name constraint's organization must be the EUM's own (subject O)"));
        }
        if iin.len() != 8 || !iin.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad("EUM: the name constraint's IIN must be 8 digits"));
        }
    }
    if p.kind == Kind::Euicc && p.oid.is_some() {
        return Err(bad("eUICC: SGP.26 eUICC certificates have no subjectAltName"));
    }
    Ok(())
}

fn san(p: &Profile) -> Ext {
    // SGP.26 order: DNS names, then the registeredID
    let mut v = Vec::new();
    for d in &p.dns {
        v.extend(tlv::tlv(0x82, d.as_bytes()));
    }
    for ip in &p.ips {
        match ip {
            IpAddr::V4(a) => v.extend(tlv::tlv(0x87, &a.octets())),
            IpAddr::V6(a) => v.extend(tlv::tlv(0x87, &a.octets())),
        }
    }
    if let Some(o) = &p.oid {
        v.extend(tlv::tlv(0x88, &oid_from_string(o).expect("checked")));
    }
    Ext("2.5.29.17", false, tlv::tlv(0x30, &v))
}

fn extensions(p: &Profile, issuer_key_id: Option<&[u8]>) -> Vec<Ext> {
    let ski = x::ext_ski(&x::key_id_sha1(&p.public_point));
    let aki = || x::ext_aki(issuer_key_id.expect("issued certificate"));
    let crl = || p.crl_distribution_points.clone().map(|v| Ext("2.5.29.31", false, v));
    let policy = x::ext_policies(&[p.kind.policy()]);
    let mut e = Vec::new();
    match p.kind {
        Kind::Ci => {
            e.push(ski);
            e.push(x::ext_basic_constraints_ca(None));
            e.push(policy);
            e.push(x::ext_key_usage(x::KU_KEY_CERT_SIGN | x::KU_CRL_SIGN));
            if p.oid.is_some() {
                e.push(san(p));
            }
            e.extend(crl());
        }
        Kind::Eum => {
            let (org, iin) = p.eum_constraint.as_ref().expect("checked");
            e.push(aki());
            e.push(ski);
            e.push(x::ext_key_usage(x::KU_KEY_CERT_SIGN));
            e.push(policy);
            if p.oid.is_some() {
                e.push(san(p));
            }
            e.push(x::ext_basic_constraints_ca(Some(0)));
            e.extend(crl());
            e.push(x::ext_name_constraints_eum(org, iin));
        }
        Kind::Euicc => {
            e.push(aki());
            e.push(ski);
            e.push(x::ext_key_usage(x::KU_DIGITAL_SIGNATURE));
            e.push(policy);
        }
        Kind::DpAuth | Kind::DpPb | Kind::DsAuth => {
            e.push(aki());
            e.push(ski);
            e.push(san(p));
            e.push(x::ext_key_usage(x::KU_DIGITAL_SIGNATURE));
            e.push(policy);
            e.extend(crl());
        }
        Kind::DpTls | Kind::DsTls => {
            e.push(x::ext_key_usage(x::KU_DIGITAL_SIGNATURE));
            e.push(x::ext_eku_tls());
            e.push(x::ext_policies_crit(&[p.kind.policy()], false));
            e.push(ski);
            e.push(aki());
            e.push(san(p));
            e.extend(crl());
        }
    }
    e
}

/// The `TBSCertificate` of `p`, issued by `issuer` (`None`: a self-signed CI).
pub fn tbs(p: &Profile, issuer: Option<&Issuer>) -> Result<Vec<u8>, Error> {
    check(p)?;
    if (p.kind == Kind::Ci) != issuer.is_none() {
        return Err(bad("only a CI certificate is self-signed, and a CI certificate is always self-signed"));
    }
    let issuer_name = match issuer {
        Some(i) => i.name_der.clone(),
        None => p.subject.encode(),
    };
    Ok(x::tbs(&CertParams {
        serial: serial_magnitude(&p.serial).to_vec(),
        issuer: issuer_name,
        subject: p.subject.clone(),
        not_before: p.not_before,
        not_after: p.not_after,
        public_point: p.public_point.clone(),
        extensions: extensions(p, issuer.map(|i| i.key_id.as_slice())),
    }))
}

/// Issue `p` with the issuer certificate `issuer_cert` (DER) and its key.
/// The issuer must be a CA of the right role (an EUM for eUICC
/// certificates, the CI for the others) and the key must belong to it.
pub fn issue(p: &Profile, issuer_cert: &[u8], issuer_key: &SigningKey) -> Result<Vec<u8>, Error> {
    let c = crate::Certificate::from_der(issuer_cert)?;
    if c.p256_key().map_err(|_| bad(format!("the issuer certificate uses {}; only NIST P-256 is supported", c.curve)))? != &issuer_key.verifying_key() {
        return Err(bad(format!("the issuer key does not belong to the issuer certificate {}", c.subject)));
    }
    if c.is_ca != Some(true) || !c.key_cert_sign {
        return Err(bad(format!("the issuer certificate {} is not a CA certificate with keyCertSign", c.subject)));
    }
    let (roles_ok, needed) = if p.kind == Kind::Euicc {
        (c.has_policy(roles::RSP_ROLE_EUM) || c.has_policy(roles::EUM_VARIANT_NEW), "an EUM")
    } else {
        (c.has_policy(roles::RSP_ROLE_CI), "the CI")
    };
    if !roles_ok {
        return Err(bad(format!("{} certificates are issued by {needed}; {} is not one", p.kind.label(), c.subject)));
    }
    if p.kind == Kind::Euicc {
        euicc_within(p, issuer_cert, &c)?;
    }
    let issuer = Issuer::from_cert(issuer_cert)?;
    Ok(x::sign_tbs(&tbs(p, Some(&issuer))?, issuer_key))
}

/// An eUICC certificate's EID (subject serialNumber) and organization must
/// lie within its EUM's constraints: a variant-O (organization, IIN) pair of
/// the nameConstraints, or else a permittedEins prefix.
fn euicc_within(p: &Profile, eum_der: &[u8], eum: &crate::Certificate) -> Result<(), Error> {
    let attr = |o: &str| p.subject.0.iter().find(|(a, _)| *a == o).map(|(_, v)| v.as_str());
    let eid = attr(x::SERIAL).ok_or_else(|| bad("eUICC: the subject needs the EID as serialNumber"))?;
    let org = attr(x::O);
    let subtrees = x::eum_name_constraints(eum_der);
    let ok = if subtrees.is_empty() {
        eum.permitted_eins.iter().any(|i| eid.starts_with(i.as_str()))
    } else {
        subtrees.iter().any(|(o, iin)| o.as_deref() == org && iin.as_deref().is_some_and(|i| eid.starts_with(i)))
    };
    if !ok {
        return Err(bad(format!("eUICC: EID {eid} with organization {org:?} is outside the name constraints of the EUM {}", eum.subject)));
    }
    Ok(())
}

/// Make a self-signed CI certificate for `key`.
pub fn self_signed(p: &Profile, key: &SigningKey) -> Result<Vec<u8>, Error> {
    if p.public_point != key.public_point() {
        return Err(bad("CI: the profile's public key is not the signing key's"));
    }
    Ok(x::sign_tbs(&tbs(p, None)?, key))
}

/// A random positive 16-byte serial number.
pub fn random_serial() -> Vec<u8> {
    let mut s = crate::random_bytes::<16>().to_vec();
    s[0] = (s[0] & 0x7F) | 0x01;
    s
}
