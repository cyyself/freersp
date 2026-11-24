//! A tiny X.509 v3 certificate builder (ECDSA P-256 / SHA-256): enough for a
//! private GSMA-style RSP test PKI (CI, EUM, eUICC, DPauth, DPpb, DPtls), the
//! SGP.26 profiles in [`crate::sgp26`], and the TLS certificates of the admin
//! API link between hosts.

use crate::SigningKey;
use rsp_asn1::tlv::{self, oid_from_string};

/// A distinguished name as a list of (attribute OID, value) RDNs.
#[derive(Clone, Debug, Default)]
pub struct Name(pub Vec<(&'static str, String)>);

impl Name {
    pub fn encode(&self) -> Vec<u8> {
        let mut rdns = Vec::new();
        for (oid, val) in &self.0 {
            // serialNumber and country are PrintableString, the rest UTF8String
            let tag = if *oid == "2.5.4.5" || *oid == "2.5.4.6" { 0x13 } else { 0x0C };
            let atv = tlv::tlv_parts(0x30, &[&tlv::tlv(0x06, &oid_from_string(oid).unwrap()), &tlv::tlv(tag, val.as_bytes())]);
            rdns.extend(tlv::tlv(0x31, &atv));
        }
        tlv::tlv(0x30, &rdns)
    }
}

pub const O: &str = "2.5.4.10";
pub const CN: &str = "2.5.4.3";
pub const C: &str = "2.5.4.6";
pub const SERIAL: &str = "2.5.4.5";
pub const OU: &str = "2.5.4.11";

fn oid(s: &str) -> Vec<u8> {
    tlv::tlv(0x06, &oid_from_string(s).unwrap())
}

/// Days since 1970-01-01 → (year, month, day).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Encode a unix time as UTCTime (< 2050) or GeneralizedTime.
pub fn encode_time(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs / 60) % 60, secs % 60);
    if (1950..2050).contains(&y) {
        tlv::tlv(0x17, format!("{:02}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z", y % 100).as_bytes())
    } else {
        tlv::tlv(0x18, format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z").as_bytes())
    }
}

/// Unix time of 9999-12-31T23:59:59Z (used for "no well-defined expiration").
pub const FOREVER: i64 = 253402300799;

/// An extension: (OID, critical, DER value).
pub struct Ext(pub &'static str, pub bool, pub Vec<u8>);

pub fn key_id(point: &[u8]) -> Vec<u8> {
    crate::sha256(&[point])[..20].to_vec()
}

pub fn ext_ski(id: &[u8]) -> Ext {
    Ext("2.5.29.14", false, tlv::tlv(0x04, id))
}
pub fn ext_aki(id: &[u8]) -> Ext {
    Ext("2.5.29.35", false, tlv::tlv(0x30, &tlv::tlv(0x80, id)))
}
/// keyUsage from the leading byte of the bit string (bit 0 = 0x80).
pub fn ext_key_usage(bits: u8) -> Ext {
    Ext("2.5.29.15", true, tlv::tlv(0x03, &tlv::encode_named_bits_byte(bits)))
}
pub const KU_DIGITAL_SIGNATURE: u8 = 0x80;
pub const KU_KEY_CERT_SIGN: u8 = 0x04;
pub const KU_CRL_SIGN: u8 = 0x02;

pub fn ext_policies(policies: &[&str]) -> Ext {
    let v: Vec<u8> = policies.iter().flat_map(|p| tlv::tlv(0x30, &oid(p))).collect();
    Ext("2.5.29.32", true, tlv::tlv(0x30, &v))
}
pub fn ext_basic_constraints_ca(path_len: Option<i64>) -> Ext {
    let mut v = tlv::tlv(0x01, &[0xFF]);
    if let Some(p) = path_len {
        v.extend(tlv::tlv(0x02, &tlv::encode_int(p)));
    }
    Ext("2.5.29.19", true, tlv::tlv(0x30, &v))
}
/// subjectAltName with an optional registeredID, DNS names and IPv4 addresses.
pub fn ext_san(registered_id: Option<&str>, dns: &[&str], ipv4: &[[u8; 4]]) -> Ext {
    let mut v = Vec::new();
    if let Some(r) = registered_id {
        v.extend(tlv::tlv(0x88, &oid_from_string(r).unwrap()));
    }
    for d in dns {
        v.extend(tlv::tlv(0x82, d.as_bytes()));
    }
    for ip in ipv4 {
        v.extend(tlv::tlv(0x87, ip));
    }
    Ext("2.5.29.17", false, tlv::tlv(0x30, &v))
}
/// subjectAltName with DNS names and IP addresses (v4 or v6).
pub fn ext_san_names(dns: &[&str], ips: &[std::net::IpAddr]) -> Ext {
    let mut v = Vec::new();
    for d in dns {
        v.extend(tlv::tlv(0x82, d.as_bytes()));
    }
    for ip in ips {
        match ip {
            std::net::IpAddr::V4(a) => v.extend(tlv::tlv(0x87, &a.octets())),
            std::net::IpAddr::V6(a) => v.extend(tlv::tlv(0x87, &a.octets())),
        }
    }
    Ext("2.5.29.17", false, tlv::tlv(0x30, &v))
}

/// nameConstraints with permitted directoryName { O, serialNumber=IIN } (EUM variant O).
pub fn ext_name_constraints_eum(org: &str, iin: &str) -> Ext {
    let dn = Name(vec![(O, org.into()), (SERIAL, iin.into())]).encode();
    let subtree = tlv::tlv(0x30, &tlv::tlv(0xA4, &dn));
    Ext("2.5.29.30", true, tlv::tlv(0x30, &tlv::tlv(0xA0, &subtree)))
}
/// GSMA permittedEins extension (SEQUENCE OF PrintableString).
pub fn ext_permitted_eins(iins: &[&str]) -> Ext {
    let v: Vec<u8> = iins.iter().flat_map(|i| tlv::tlv(0x13, i.as_bytes())).collect();
    Ext("2.23.146.1.2.2.0", false, tlv::tlv(0x30, &v))
}
pub fn ext_eku_server_auth() -> Ext {
    Ext("2.5.29.37", false, tlv::tlv(0x30, &oid("1.3.6.1.5.5.7.3.1")))
}
/// Critical extendedKeyUsage serverAuth + clientAuth (SGP.26 TLS certificates).
pub fn ext_eku_tls() -> Ext {
    Ext("2.5.29.37", true, tlv::tlv_parts(0x30, &[&oid("1.3.6.1.5.5.7.3.1"), &oid("1.3.6.1.5.5.7.3.2")]))
}
/// certificatePolicies with the given criticality.
pub fn ext_policies_crit(policies: &[&str], critical: bool) -> Ext {
    let Ext(o, _, v) = ext_policies(policies);
    Ext(o, critical, v)
}
/// crlDistributionPoints: one DistributionPoint with a fullName URI per URL.
pub fn ext_crl_distribution_points(urls: &[&str]) -> Ext {
    let dps: Vec<u8> = urls.iter().flat_map(|u| tlv::tlv(0x30, &tlv::tlv(0xA0, &tlv::tlv(0xA0, &tlv::tlv(0x86, u.as_bytes()))))).collect();
    Ext("2.5.29.31", false, tlv::tlv(0x30, &dps))
}

/// Certificate parameters.
pub struct CertParams {
    pub serial: Vec<u8>,
    /// DER of the issuer Name (the issuer certificate's subject).
    pub issuer: Vec<u8>,
    pub subject: Name,
    pub not_before: i64,
    pub not_after: i64,
    /// Subject public key, uncompressed P-256 point.
    pub public_point: Vec<u8>,
    pub extensions: Vec<Ext>,
}

/// Build and sign a certificate; returns DER.
pub fn build(p: &CertParams, issuer_key: &SigningKey) -> Vec<u8> {
    sign_tbs(&tbs(p), issuer_key)
}

/// The DER `TBSCertificate` for `p` (what the issuer signs).
pub fn tbs(p: &CertParams) -> Vec<u8> {
    let alg = tlv::tlv(0x30, &oid("1.2.840.10045.4.3.2"));
    let mut serial = p.serial.clone();
    if serial.first().map(|b| b & 0x80 != 0).unwrap_or(true) {
        serial.insert(0, 0);
    }
    let spki = spki(&p.public_point);
    let mut exts = Vec::new();
    for Ext(o, crit, val) in &p.extensions {
        let mut e = oid(o);
        if *crit {
            e.extend(tlv::tlv(0x01, &[0xFF]));
        }
        e.extend(tlv::tlv(0x04, val));
        exts.extend(tlv::tlv(0x30, &e));
    }
    tlv::tlv_parts(
        0x30,
        &[
            &tlv::tlv(0xA0, &tlv::tlv(0x02, &[0x02])),
            &tlv::tlv(0x02, &serial),
            &alg,
            &p.issuer,
            &tlv::tlv_parts(0x30, &[&encode_time(p.not_before), &encode_time(p.not_after)]),
            &p.subject.encode(),
            &spki,
            &tlv::tlv(0xA3, &tlv::tlv(0x30, &exts)),
        ],
    )
}

/// Sign a `TBSCertificate` with ECDSA-SHA256 and wrap it into a Certificate.
pub fn sign_tbs(tbs: &[u8], issuer_key: &SigningKey) -> Vec<u8> {
    let alg = tlv::tlv(0x30, &oid("1.2.840.10045.4.3.2"));
    let sig_raw = issuer_key.sign(tbs);
    let sig_der = crate::sig::raw_to_der(&sig_raw).expect("signature");
    tlv::tlv_parts(0x30, &[tbs, &alg, &tlv::tlv_parts(0x03, &[&[0x00], &sig_der])])
}

/// DER SubjectPublicKeyInfo of an uncompressed P-256 point.
pub fn spki(public_point: &[u8]) -> Vec<u8> {
    tlv::tlv_parts(
        0x30,
        &[
            &tlv::tlv_parts(0x30, &[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
            &tlv::tlv_parts(0x03, &[&[0x00], public_point]),
        ],
    )
}

/// RFC 5280 §4.2.1.2 method 1 key identifier: SHA-1 of the subjectPublicKey
/// bits (what OpenSSL, and so the SGP.26 certificates, use).
pub fn key_id_sha1(point: &[u8]) -> Vec<u8> {
    use sha1::Digest;
    sha1::Sha1::digest(point).to_vec()
}

/// The fields of a certificate's TBS, in order (version omitted).
fn tbs_fields(cert: &[u8]) -> Option<Vec<tlv::Tlv<'_>>> {
    let outer = tlv::parse_exact(cert).ok()?;
    if outer.tag != 0x30 {
        return None;
    }
    let (tbs, _) = tlv::parse_one(outer.value).ok()?;
    let fields: Vec<_> = tbs.children().collect::<Result<_, _>>().ok()?;
    let off = if fields.first()?.tag == 0xA0 { 1 } else { 0 };
    Some(fields.into_iter().skip(off).collect())
}

/// The raw extnValue (the contents of the OCTET STRING) of the extension
/// `ext_oid` in a certificate, if present.
pub fn extension_value(cert: &[u8], ext_oid: &str) -> Option<Vec<u8>> {
    let want = oid_from_string(ext_oid).ok()?;
    let fields = tbs_fields(cert)?;
    let exts = fields.iter().find(|f| f.tag == 0xA3)?;
    let (seq, _) = tlv::parse_one(exts.value).ok()?;
    for e in seq.children() {
        let e = e.ok()?;
        let parts: Vec<_> = e.children().collect::<Result<_, _>>().ok()?;
        if parts.first().map(|p| p.tag == 0x06 && p.value == want.as_slice()) == Some(true) {
            return parts.last().filter(|p| p.tag == 0x04).map(|p| p.value.to_vec());
        }
    }
    None
}

/// The (attribute OID, value) pairs of a DER Name, in order.  Values that
/// are not valid UTF-8 are skipped.
pub fn name_attributes(name_der: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Ok(name) = tlv::parse_exact(name_der) else { return out };
    for rdn in name.children().flatten() {
        for atv in rdn.children().flatten() {
            let parts: Vec<_> = atv.children().flatten().collect();
            if let [o, v] = parts.as_slice() {
                if let (Ok(o), Ok(v)) = (tlv::oid_to_string(o.value), std::str::from_utf8(v.value)) {
                    out.push((o, v.to_string()));
                }
            }
        }
    }
    out
}

/// Raw DER of a certificate's issuer Name.
pub fn issuer_der(cert: &[u8]) -> Vec<u8> {
    tbs_fields(cert).and_then(|f| f.get(2).map(|n| n.raw.to_vec())).unwrap_or_default()
}

/// The permitted directoryName subtrees of an EUM's nameConstraints (SGP.22
/// variant O) as (organization, serialNumber = IIN) pairs, in order.
pub fn eum_name_constraints(cert: &[u8]) -> Vec<(Option<String>, Option<String>)> {
    let mut out = Vec::new();
    let Some(v) = extension_value(cert, "2.5.29.30") else { return out };
    let Ok(nc) = tlv::parse_exact(&v) else { return out };
    for part in nc.children().flatten().filter(|p| p.tag == 0xA0) {
        for subtree in part.children().flatten() {
            for base in subtree.children().flatten().filter(|b| b.tag == 0xA4) {
                let Ok((name, _)) = tlv::parse_one(base.value) else { continue };
                let attrs = name_attributes(name.raw);
                let get = |o: &str| attrs.iter().find(|(a, _)| a == o).map(|(_, v)| v.clone());
                out.push((get(O), get(SERIAL)));
            }
        }
    }
    out
}

/// Raw DER of a certificate's subject Name.
pub fn subject_der(cert: &[u8]) -> Vec<u8> {
    let outer = tlv::parse_exact(cert).expect("certificate");
    let (tbs, _) = tlv::parse_one(outer.value).expect("tbs");
    let fields: Vec<_> = tbs.children().map(|c| c.expect("tbs field")).collect();
    // [0] version, serial, signature, issuer, validity, subject, ...
    let off = if fields[0].tag == 0xA0 { 1 } else { 0 };
    fields[off + 4].raw.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(encode_time(0), tlv::tlv(0x17, b"700101000000Z"));
        assert_eq!(encode_time(FOREVER), tlv::tlv(0x18, b"99991231235959Z"));
        assert_eq!(encode_time(1_700_000_000), tlv::tlv(0x17, b"231114221320Z"));
    }
}
