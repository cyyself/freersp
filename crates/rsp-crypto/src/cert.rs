//! X.509 handling for the GSMA RSP PKI (SGP.22 §4.5, SGP.14).
//!
//! Certificates are decoded with `x509-cert` (strict DER); the TBS part is
//! taken from the original bytes for signature verification.

use crate::{sig, Error};
use der::{Decode, Encode};
use p256::ecdsa::VerifyingKey;
use rsp_asn1::tlv;
use x509_cert::ext::pkix::{
    name::GeneralName, AuthorityKeyIdentifier, CertificatePolicies, KeyUsage, NameConstraints,
    SubjectKeyIdentifier,
};

pub mod oid {
    pub const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    pub const PRIME256V1: &str = "1.2.840.10045.3.1.7";
    pub const BRAINPOOL_P256R1: &str = "1.3.36.3.3.2.8.1.1.7";
    pub const SERIAL_NUMBER: &str = "2.5.4.5";
    pub const ORGANIZATION: &str = "2.5.4.10";
    pub const COMMON_NAME: &str = "2.5.4.3";
    pub const SUBJECT_KEY_ID: &str = "2.5.29.14";
    pub const KEY_USAGE: &str = "2.5.29.15";
    pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    pub const NAME_CONSTRAINTS: &str = "2.5.29.30";
    pub const CERTIFICATE_POLICIES: &str = "2.5.29.32";
    pub const AUTHORITY_KEY_ID: &str = "2.5.29.35";
    pub const CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
    // GSMA RSP roles (SGP.22 §4.5.2.1)
    pub const RSP_ROLE_CI: &str = "2.23.146.1.2.1.0";
    pub const RSP_ROLE_EUICC: &str = "2.23.146.1.2.1.1";
    pub const RSP_ROLE_EUM: &str = "2.23.146.1.2.1.2";
    pub const RSP_ROLE_DP_TLS: &str = "2.23.146.1.2.1.3";
    pub const RSP_ROLE_DP_AUTH: &str = "2.23.146.1.2.1.4";
    pub const RSP_ROLE_DP_PB: &str = "2.23.146.1.2.1.5";
    pub const RSP_ROLE_DS_TLS: &str = "2.23.146.1.2.1.6";
    pub const RSP_ROLE_DS_AUTH: &str = "2.23.146.1.2.1.7";
    /// EUM certificate variants Ov3/A/B/C (SGP.22 v3)
    pub const EUM_VARIANT_NEW: &str = "2.23.146.1.2.1.0.0.0";
    /// GSMA permittedEins extension
    pub const PERMITTED_EINS: &str = "2.23.146.1.2.2.0";
}

/// Public key of a certificate.
#[derive(Clone, Debug)]
pub enum PublicKey {
    P256(VerifyingKey),
    /// A curve we don't implement (e.g. brainpoolP256r1); carries the curve OID.
    Unsupported(String),
}

/// A decoded certificate with the fields the RSP PKI needs.
#[derive(Clone, Debug)]
pub struct Certificate {
    /// Exact DER as received / loaded.
    pub der: Vec<u8>,
    /// Exact DER of the TBSCertificate (the signed part).
    pub tbs_der: Vec<u8>,
    pub signature_algorithm: String,
    /// DER ECDSA-Sig-Value from the signature BIT STRING.
    pub signature: Vec<u8>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
    pub policies: Vec<String>,
    pub key_cert_sign: bool,
    pub crl_sign: bool,
    pub digital_signature: bool,
    /// basicConstraints cA (None: extension absent).
    pub is_ca: Option<bool>,
    pub public_key: PublicKey,
    /// Curve OID of the public key.
    pub curve: String,
    /// Subject serialNumber attribute (the EID for eUICC certificates).
    pub subject_serial_number: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: u64,
    pub not_after: u64,
    /// First registeredID in subjectAltName (the SM-DP+ OID), raw OID value bytes.
    pub san_registered_id: Option<Vec<u8>>,
    /// DNS names in subjectAltName.
    pub san_dns: Vec<String>,
    /// serialNumber values in nameConstraints permitted directoryNames (EUM variant O).
    pub name_constraint_serials: Vec<String>,
    /// Entries of the GSMA permittedEins extension (EUM variants Ov3/A/B/C).
    pub permitted_eins: Vec<String>,
}

fn name_to_string(name: &x509_cert::name::Name) -> String {
    name.to_string()
}

fn atv_string(value: &der::Any) -> Option<String> {
    std::str::from_utf8(value.value()).ok().map(|s| s.to_string())
}

impl Certificate {
    /// Decode a DER certificate.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        // the TBS part as raw bytes: Certificate ::= SEQUENCE { tbs, alg, sig }
        let outer = tlv::parse_tagged(der, 0x30).map_err(|e| Error::CertDecode(e.to_string()))?;
        let (tbs, _) = tlv::parse_one(outer.value).map_err(|e| Error::CertDecode(e.to_string()))?;
        let tbs_der = tbs.raw.to_vec();

        let c = x509_cert::Certificate::from_der(der).map_err(|e| Error::CertDecode(e.to_string()))?;
        let t = &c.tbs_certificate;
        let signature_algorithm = c.signature_algorithm.oid.to_string();
        if c.tbs_certificate.signature != c.signature_algorithm {
            return Err(Error::CertDecode("tbsCertificate.signature differs from signatureAlgorithm".into()));
        }
        let signature = c
            .signature
            .as_bytes()
            .ok_or_else(|| Error::CertDecode("signature BIT STRING has unused bits".into()))?
            .to_vec();

        // public key
        let spki = &t.subject_public_key_info;
        if spki.algorithm.oid.to_string() != oid::EC_PUBLIC_KEY {
            return Err(Error::Unsupported(format!("public key algorithm {}", spki.algorithm.oid)));
        }
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())
            .map(|o| o.to_string())
            .unwrap_or_default();
        let point = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| Error::CertDecode("public key BIT STRING has unused bits".into()))?;
        let public_key = if curve == oid::PRIME256V1 {
            PublicKey::P256(
                VerifyingKey::from_sec1_bytes(point).map_err(|e| Error::CertDecode(format!("public key: {e}")))?,
            )
        } else {
            PublicKey::Unsupported(curve.clone())
        };

        let mut cert = Certificate {
            der: der.to_vec(),
            tbs_der,
            signature_algorithm,
            signature,
            subject_key_id: None,
            authority_key_id: None,
            policies: Vec::new(),
            key_cert_sign: false,
            crl_sign: false,
            digital_signature: false,
            is_ca: None,
            public_key,
            curve,
            subject_serial_number: None,
            subject: name_to_string(&t.subject),
            issuer: name_to_string(&t.issuer),
            serial_hex: hex::encode_upper(t.serial_number.as_bytes()),
            not_before: t.validity.not_before.to_unix_duration().as_secs(),
            not_after: t.validity.not_after.to_unix_duration().as_secs(),
            san_registered_id: None,
            san_dns: Vec::new(),
            name_constraint_serials: Vec::new(),
            permitted_eins: Vec::new(),
        };

        for rdn in t.subject.0.iter() {
            for atv in rdn.0.iter() {
                if atv.oid.to_string() == oid::SERIAL_NUMBER {
                    cert.subject_serial_number = atv_string(&atv.value);
                }
            }
        }

        for ext in t.extensions.iter().flatten() {
            let v = ext.extn_value.as_bytes();
            let id = ext.extn_id.to_string();
            let bad = |what: &str, e: der::Error| Error::CertDecode(format!("{what}: {e}"));
            match id.as_str() {
                oid::SUBJECT_KEY_ID => {
                    let s = SubjectKeyIdentifier::from_der(v).map_err(|e| bad("subjectKeyIdentifier", e))?;
                    cert.subject_key_id = Some(s.0.as_bytes().to_vec());
                }
                oid::AUTHORITY_KEY_ID => {
                    let a = AuthorityKeyIdentifier::from_der(v).map_err(|e| bad("authorityKeyIdentifier", e))?;
                    cert.authority_key_id = a.key_identifier.map(|k| k.as_bytes().to_vec());
                }
                oid::CERTIFICATE_POLICIES => {
                    let p = CertificatePolicies::from_der(v).map_err(|e| bad("certificatePolicies", e))?;
                    cert.policies = p.0.iter().map(|pi| pi.policy_identifier.to_string()).collect();
                }
                oid::BASIC_CONSTRAINTS => {
                    let bc = x509_cert::ext::pkix::BasicConstraints::from_der(v).map_err(|e| bad("basicConstraints", e))?;
                    cert.is_ca = Some(bc.ca);
                }
                oid::KEY_USAGE => {
                    let k = KeyUsage::from_der(v).map_err(|e| bad("keyUsage", e))?;
                    cert.key_cert_sign = k.key_cert_sign();
                    cert.crl_sign = k.crl_sign();
                    cert.digital_signature = k.digital_signature();
                }
                oid::SUBJECT_ALT_NAME => {
                    // Parsed with our TLV codec: const-oid 0.9 rejects OIDs with a
                    // large second arc such as the SGP.26 SM-DP+ OID 2.999.10.
                    let seq = tlv::parse_tagged(v, 0x30).map_err(|e| Error::CertDecode(format!("subjectAltName: {e}")))?;
                    for gn in seq.children() {
                        let gn = gn.map_err(|e| Error::CertDecode(format!("subjectAltName: {e}")))?;
                        match gn.tag {
                            0x88 if cert.san_registered_id.is_none() => {
                                tlv::oid_to_string(gn.value).map_err(|e| Error::CertDecode(format!("subjectAltName: {e}")))?;
                                cert.san_registered_id = Some(gn.value.to_vec());
                            }
                            0x82 => cert.san_dns.push(String::from_utf8_lossy(gn.value).into_owned()),
                            _ => {}
                        }
                    }
                }
                oid::NAME_CONSTRAINTS => {
                    // osmo-smdpp `_parse_name_constraints_eins`
                    {
                        let nc = NameConstraints::from_der(v).map_err(|e| bad("nameConstraints", e))?;
                        for st in nc.permitted_subtrees.iter().flatten() {
                            if let GeneralName::DirectoryName(n) = &st.base {
                                for rdn in n.0.iter() {
                                    for atv in rdn.0.iter() {
                                        if atv.oid.to_string() == oid::SERIAL_NUMBER {
                                            if let Some(s) = atv_string(&atv.value) {
                                                cert.name_constraint_serials.push(s);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                oid::PERMITTED_EINS => {
                    // PermittedEins ::= SEQUENCE OF PrintableString
                    let malformed = || Error::CertDecode("permittedEins: malformed".into());
                    let seq = tlv::parse_tagged(v, 0x30).map_err(|_| malformed())?;
                    for item in seq.children() {
                        let item = item.map_err(|_| malformed())?;
                        if item.tag != 0x13 && item.tag != 0x0C {
                            return Err(malformed());
                        }
                        cert.permitted_eins.push(std::str::from_utf8(item.value).map_err(|_| malformed())?.to_string());
                    }
                }
                _ => {}
            }
        }
        Ok(cert)
    }

    /// Load from a PEM or DER file.
    pub fn from_file(path: &str) -> Result<Self, Error> {
        let data = crate::keys::read_file(path)?;
        Self::from_der(&crate::keys::cert_der_from_bytes(&data))
    }

    pub fn has_policy(&self, policy: &str) -> bool {
        self.policies.iter().any(|p| p == policy)
    }

    /// The P-256 verifying key, or an error for unsupported curves.
    pub fn p256_key(&self) -> Result<&VerifyingKey, Error> {
        match &self.public_key {
            PublicKey::P256(k) => Ok(k),
            PublicKey::Unsupported(c) => Err(Error::Unsupported(format!("curve {c}"))),
        }
    }

    /// Verify this certificate's signature with the issuer's public key.
    pub fn verify_signed_by(&self, issuer: &Certificate) -> Result<(), Error> {
        if self.signature_algorithm != oid::ECDSA_WITH_SHA256 {
            return Err(Error::Unsupported(format!("signature algorithm {}", self.signature_algorithm)));
        }
        let key = issuer.p256_key()?;
        if sig::verify_der(key, &self.signature, &self.tbs_der) {
            Ok(())
        } else {
            Err(Error::BadSignature("certificate signature"))
        }
    }

    pub fn ski_hex(&self) -> String {
        self.subject_key_id.as_deref().map(hex::encode_upper).unwrap_or_default()
    }

    pub fn aki_hex(&self) -> String {
        self.authority_key_id.as_deref().map(hex::encode_upper).unwrap_or_default()
    }

    /// Whether `now` (unix seconds) is outside the validity period.
    pub fn is_expired_at(&self, now: u64) -> bool {
        now > self.not_after || now < self.not_before
    }

    /// Permitted EID prefixes (IINs) of an EUM certificate, determined like
    /// osmo-smdpp's `parse_permitted_eins_from_cert`: variant O (policy
    /// id-rspRole-eum) uses nameConstraints, newer variants the GSMA
    /// permittedEins extension.  Only 8-hex-digit IINs are accepted.
    pub fn permitted_iins(&self) -> Vec<String> {
        let variant_o = self.policies.iter().find_map(|p| match p.as_str() {
            oid::RSP_ROLE_EUM => Some(true),
            oid::EUM_VARIANT_NEW => Some(false),
            _ => None,
        });
        let src = if variant_o == Some(true) { &self.name_constraint_serials } else { &self.permitted_eins };
        let mut out: Vec<String> = src
            .iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| s.len() == 8 && s.bytes().all(|c| c.is_ascii_hexdigit()))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Re-encode via x509-cert (sanity helper for tests).
    pub fn reencode(&self) -> Result<Vec<u8>, Error> {
        let c = x509_cert::Certificate::from_der(&self.der).map_err(|e| Error::CertDecode(e.to_string()))?;
        c.to_der().map_err(|e| Error::CertDecode(e.to_string()))
    }
}

/// osmo-smdpp `validate_eid_range`: the EID must be 32 hex digits and start
/// with one of the EUM's permitted IINs.
pub fn eid_in_eum_range(eid: &str, eum: &Certificate) -> bool {
    if eid.len() != 32 || !eid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let eid = eid.to_ascii_uppercase();
    eum.permitted_iins().iter().any(|iin| eid.starts_with(iin.as_str()))
}

/// Check that a certificate is a usable CI (root) certificate: self-signed,
/// id-rspRole-ci policy, keyCertSign + cRLSign (pySim `CertificateSet`).
pub fn check_ci_certificate(ci: &Certificate) -> Result<(), Error> {
    if !ci.has_policy(oid::RSP_ROLE_CI) {
        return Err(Error::Chain("CI certificate doesn't have the id-rspRole-ci policy".into()));
    }
    if !ci.key_cert_sign || !ci.crl_sign {
        return Err(Error::Chain("CI certificate key usage does not permit certificate/CRL signing".into()));
    }
    if ci.subject_key_id.is_none() {
        return Err(Error::Chain("CI certificate has no subjectKeyIdentifier".into()));
    }
    ci.verify_signed_by(ci)
        .map_err(|e| Error::Chain(format!("CI certificate is not validly self-signed: {e}")))
}

/// Why an eUICC certificate chain was rejected (maps to SGP.22 subject codes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EuiccChainError {
    /// The EUM certificate is not a valid EUM issued by the CI (`8.1.2`).
    Eum(String),
    /// The eUICC certificate is not a valid eUICC certificate issued by the EUM (`8.1.3`).
    Euicc(String),
    /// Outside the validity period while validity is enforced (`6.3`).
    EumExpired,
    EuiccExpired,
}

impl std::fmt::Display for EuiccChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EuiccChainError::Eum(m) => write!(f, "EUM certificate: {m}"),
            EuiccChainError::Euicc(m) => write!(f, "eUICC certificate: {m}"),
            EuiccChainError::EumExpired => f.write_str("EUM certificate expired"),
            EuiccChainError::EuiccExpired => f.write_str("eUICC certificate expired"),
        }
    }
}

/// Verify exactly eUICC → EUM → CI with the certificate roles of SGP.22
/// §4.5.2: the EUM is a CA issued by the CI with the EUM role, the eUICC
/// certificate is an end-entity certificate issued by that EUM with the
/// eUICC role.  With `enforce_validity` the validity periods are checked at
/// `now` (osmo-smdpp does not check them; test credentials often expire).
pub fn verify_euicc_chain(euicc: &Certificate, eum: &Certificate, ci: &Certificate, enforce_validity: bool, now: u64) -> Result<(), EuiccChainError> {
    use EuiccChainError::*;
    let ci_ski = ci.subject_key_id.as_deref().ok_or_else(|| Eum("CI has no subjectKeyIdentifier".into()))?;
    let eum_ski = eum.subject_key_id.as_deref().ok_or_else(|| Eum("no subjectKeyIdentifier".into()))?;
    if eum.authority_key_id.as_deref() != Some(ci_ski) {
        return Err(Eum("not issued by the selected CI".into()));
    }
    if eum.is_ca != Some(true) || !eum.key_cert_sign {
        return Err(Eum("not a CA certificate with keyCertSign".into()));
    }
    if !(eum.has_policy(oid::RSP_ROLE_EUM) || eum.has_policy(oid::EUM_VARIANT_NEW)) {
        return Err(Eum("missing the id-rspRole-eum policy".into()));
    }
    eum.verify_signed_by(ci).map_err(|e| Eum(e.to_string()))?;
    if euicc.authority_key_id.as_deref() != Some(eum_ski) {
        return Err(Euicc("not issued by the supplied EUM certificate".into()));
    }
    if euicc.is_ca == Some(true) || euicc.key_cert_sign {
        return Err(Euicc("is a CA certificate".into()));
    }
    if !euicc.digital_signature {
        return Err(Euicc("key usage does not include digitalSignature".into()));
    }
    if !euicc.has_policy(oid::RSP_ROLE_EUICC) {
        return Err(Euicc("missing the id-rspRole-euicc policy".into()));
    }
    euicc.verify_signed_by(eum).map_err(|e| Euicc(e.to_string()))?;
    if enforce_validity {
        if eum.is_expired_at(now) {
            return Err(EumExpired);
        }
        if euicc.is_expired_at(now) {
            return Err(EuiccExpired);
        }
    }
    Ok(())
}

/// Verify `leaf` → `intermediates`* → `root` by authority/subject key ids and
/// signatures (pySim `CertificateSet.verify_cert_chain`).
pub fn verify_chain(leaf: &Certificate, intermediates: &[&Certificate], root: &Certificate) -> Result<(), Error> {
    let root_ski = root.subject_key_id.as_deref().ok_or_else(|| Error::Chain("root has no SKI".into()))?;
    let mut cur = leaf;
    for _depth in 0..8 {
        let aki = cur
            .authority_key_id
            .as_deref()
            .ok_or_else(|| Error::Chain(format!("certificate {} has no authorityKeyIdentifier", cur.subject)))?;
        if aki == root_ski {
            return cur.verify_signed_by(root).map_err(|e| Error::Chain(e.to_string()));
        }
        let parent = intermediates
            .iter()
            .find(|c| c.subject_key_id.as_deref() == Some(aki))
            .ok_or_else(|| Error::Chain(format!("no issuer certificate for authority key id {}", hex::encode_upper(aki))))?;
        if !parent.key_cert_sign {
            return Err(Error::Chain("intermediate certificate key usage does not permit certificate signing".into()));
        }
        if parent.subject_key_id == parent.authority_key_id {
            return Err(Error::Chain("self-signed certificate used as intermediate".into()));
        }
        cur.verify_signed_by(parent).map_err(|e| Error::Chain(e.to_string()))?;
        cur = parent;
    }
    Err(Error::Chain("maximum chain depth exceeded".into()))
}
