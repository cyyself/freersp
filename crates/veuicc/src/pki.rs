//! Private RSP test PKI: CI → {DPauth, DPpb, DPtls, EUM → eUICC}.
//!
//! The certificate profiles follow SGP.22 §4.5.2 / SGP.26 closely enough for
//! osmo-smdpp and freersp: role policies, SKI/AKI, key usage, the SM-DP+
//! OID as subjectAltName registeredID, and the EUM permitted EID range as
//! nameConstraints (variant O, which is what osmo-smdpp checks for EUMs with
//! the id-rspRole-eum policy).

use crate::x509::{self, CertParams, Name};
use anyhow::{Context, Result};
use rsp_crypto::{Certificate, SigningKey};
use std::path::Path;

pub const DEFAULT_IIN: &str = "89049032";
pub const DEFAULT_SMDP_OID: &str = "2.999.10";

/// One key + certificate.
#[derive(Clone)]
pub struct KeyCert {
    pub key: SigningKey,
    pub cert: Vec<u8>,
}

impl KeyCert {
    /// The certificate's subjectKeyIdentifier (what an issued certificate's
    /// authorityKeyIdentifier must repeat); computed only if it has none.
    pub fn ski(&self) -> Vec<u8> {
        Certificate::from_der(&self.cert)
            .ok()
            .and_then(|c| c.subject_key_id)
            .unwrap_or_else(|| x509::key_id(&self.key.public_point()))
    }

    fn write(&self, dir: &Path, name: &str) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join(format!("{name}.der")), &self.cert)?;
        std::fs::write(dir.join(format!("{name}.pem")), rsp_crypto::keys::pem_encode("CERTIFICATE", &self.cert))?;
        write_private(&dir.join(format!("{name}.key.pem")), self.key.to_sec1_pem().as_bytes())?;
        Ok(())
    }

    fn read(dir: &Path, name: &str) -> Result<Self> {
        let cert = std::fs::read(dir.join(format!("{name}.der"))).with_context(|| format!("reading {name}.der"))?;
        let key = SigningKey::from_file(dir.join(format!("{name}.key.pem")).to_str().unwrap())?;
        Ok(KeyCert { key, cert })
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The whole test PKI.
#[derive(Clone)]
pub struct Pki {
    pub ci: KeyCert,
    pub dpauth: KeyCert,
    pub dppb: KeyCert,
    pub dptls: KeyCert,
    pub eum: KeyCert,
    pub iin: String,
    /// an SM-DS authentication certificate (DSauth), for a test SM-DS
    pub dsauth: Option<KeyCert>,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn serial() -> Vec<u8> {
    let mut s = rsp_crypto::random_bytes::<9>().to_vec();
    s[0] &= 0x7F;
    s[0] |= 0x01;
    s
}

/// Options for generating a PKI.
pub struct PkiOptions<'a> {
    pub name: &'a str,
    pub iin: &'a str,
    pub smdp_oid: &'a str,
    pub tls_names: &'a [&'a str],
    /// Use the variant-O EUM profile (nameConstraints) instead of permittedEins.
    pub eum_variant_o: bool,
}

impl Default for PkiOptions<'_> {
    fn default() -> Self {
        PkiOptions {
            name: "RSP Test",
            iin: DEFAULT_IIN,
            smdp_oid: DEFAULT_SMDP_OID,
            tls_names: &["localhost", "testsmdpplus1.example.com"],
            eum_variant_o: true,
        }
    }
}

impl Pki {
    pub fn generate(o: &PkiOptions<'_>) -> Pki {
        let t0 = now() - 86400;
        let t_end = t0 + 30 * 365 * 86400;
        let ci_key = SigningKey::random();
        let ci_id = x509::key_id(&ci_key.public_point());
        let ci_name = Name(vec![(x509::O, format!("{} CI", o.name)), (x509::CN, format!("{} Root CI", o.name))]);
        let ci_cert = x509::build(
            &CertParams {
                serial: serial(),
                issuer: ci_name.encode(),
                subject: ci_name.clone(),
                not_before: t0,
                not_after: t_end,
                public_point: ci_key.public_point(),
                extensions: vec![
                    x509::ext_ski(&ci_id),
                    x509::ext_key_usage(x509::KU_KEY_CERT_SIGN | x509::KU_CRL_SIGN),
                    x509::ext_policies(&[rsp_crypto::cert::oid::RSP_ROLE_CI]),
                    x509::ext_basic_constraints_ca(None),
                    x509::ext_san(Some("2.999.1"), &[], &[]),
                ],
            },
            &ci_key,
        );
        let ci = KeyCert { key: ci_key, cert: ci_cert };

        let leaf = |cn: &str, policy: &str, ku: u8, extra: Vec<x509::Ext>| -> KeyCert {
            let key = SigningKey::random();
            let mut exts = vec![
                x509::ext_aki(&ci_id),
                x509::ext_ski(&x509::key_id(&key.public_point())),
                x509::ext_key_usage(ku),
                x509::ext_policies(&[policy]),
            ];
            exts.extend(extra);
            let cert = x509::build(
                &CertParams {
                    serial: serial(),
                    issuer: ci_name.encode(),
                    subject: Name(vec![(x509::O, format!("{} SM-DP+", o.name)), (x509::CN, cn.into())]),
                    not_before: t0,
                    not_after: t_end,
                    public_point: key.public_point(),
                    extensions: exts,
                },
                &ci.key,
            );
            KeyCert { key, cert }
        };
        use rsp_crypto::cert::oid::*;
        let dpauth = leaf("TEST SM-DP+ auth", RSP_ROLE_DP_AUTH, x509::KU_DIGITAL_SIGNATURE, vec![x509::ext_san(Some(o.smdp_oid), &[], &[])]);
        let dppb = leaf("TEST SM-DP+ pb", RSP_ROLE_DP_PB, x509::KU_DIGITAL_SIGNATURE, vec![x509::ext_san(Some(o.smdp_oid), &[], &[])]);
        let dsauth = leaf("TEST SM-DS auth", RSP_ROLE_DS_AUTH, x509::KU_DIGITAL_SIGNATURE, vec![x509::ext_san(Some("2.999.20"), &[], &[])]);
        let dptls = leaf(
            o.tls_names.first().copied().unwrap_or("localhost"),
            RSP_ROLE_DP_TLS,
            x509::KU_DIGITAL_SIGNATURE,
            vec![x509::ext_san(Some(o.smdp_oid), o.tls_names, &[[127, 0, 0, 1]]), x509::ext_eku_server_auth()],
        );

        let eum_key = SigningKey::random();
        let eum_org = format!("{} EUM", o.name);
        let mut eum_exts = vec![
            x509::ext_aki(&ci_id),
            x509::ext_ski(&x509::key_id(&eum_key.public_point())),
            x509::ext_key_usage(x509::KU_KEY_CERT_SIGN | x509::KU_CRL_SIGN),
            x509::ext_basic_constraints_ca(Some(0)),
            x509::ext_san(Some("2.999.5"), &[], &[]),
        ];
        if o.eum_variant_o {
            eum_exts.push(x509::ext_policies(&[RSP_ROLE_EUM]));
            eum_exts.push(x509::ext_name_constraints_eum(&eum_org, o.iin));
        } else {
            eum_exts.push(x509::ext_policies(&[EUM_VARIANT_NEW]));
            eum_exts.push(x509::ext_permitted_eins(&[o.iin]));
        }
        let eum_cert = x509::build(
            &CertParams {
                serial: serial(),
                issuer: ci_name.encode(),
                subject: Name(vec![(x509::C, "XX".into()), (x509::O, eum_org.clone()), (x509::CN, "TEST EUM".into())]),
                not_before: t0,
                not_after: t_end,
                public_point: eum_key.public_point(),
                extensions: eum_exts,
            },
            &ci.key,
        );
        let eum = KeyCert { key: eum_key, cert: eum_cert };
        Pki { ci, dpauth, dppb, dptls, eum, iin: o.iin.to_string(), dsauth: Some(dsauth) }
    }

    /// Issue an eUICC certificate for the given EID.
    pub fn issue_euicc(&self, eid: &str) -> KeyCert {
        let key = SigningKey::random();
        let eum = Certificate::from_der(&self.eum.cert).expect("eum cert");
        let eum_subject = x509::subject_der(&self.eum.cert);
        let cert = x509::build(
            &CertParams {
                serial: serial(),
                issuer: eum_subject,
                subject: Name(vec![(x509::O, org_of(&eum)), (x509::SERIAL, eid.to_string()), (x509::CN, "TEST eUICC".into())]),
                not_before: now() - 86400,
                not_after: x509::FOREVER,
                public_point: key.public_point(),
                extensions: vec![
                    x509::ext_aki(&self.eum.ski()),
                    x509::ext_ski(&x509::key_id(&key.public_point())),
                    x509::ext_key_usage(x509::KU_DIGITAL_SIGNATURE),
                    x509::ext_policies(&[rsp_crypto::cert::oid::RSP_ROLE_EUICC]),
                ],
            },
            &self.eum.key,
        );
        KeyCert { key, cert }
    }

    /// Write the PKI (DER + PEM certs, SEC1 PEM keys) and an osmo-smdpp
    /// compatible copy under `osmo-certs/`.
    pub fn write(&self, dir: &Path) -> Result<()> {
        self.ci.write(&dir.join("ci"), "ci")?;
        self.dpauth.write(&dir.join("dpauth"), "dpauth")?;
        self.dppb.write(&dir.join("dppb"), "dppb")?;
        self.dptls.write(&dir.join("dptls"), "dptls")?;
        self.eum.write(&dir.join("eum"), "eum")?;
        if let Some(ds) = &self.dsauth {
            ds.write(&dir.join("dsauth"), "dsauth")?;
        }
        std::fs::write(dir.join("iin"), &self.iin)?;
        // osmo-smdpp layout (`-c` certdir): fixed NIST file names
        let o = dir.join("osmo-certs");
        for sub in ["CertificateIssuer", "DPauth", "DPpb", "DPtls"] {
            std::fs::create_dir_all(o.join(sub))?;
        }
        std::fs::write(o.join("CertificateIssuer/CERT_CI_ECDSA_NIST.der"), &self.ci.cert)?;
        std::fs::write(o.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der"), &self.dpauth.cert)?;
        write_private(&o.join("DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"), self.dpauth.key.to_sec1_pem().as_bytes())?;
        std::fs::write(o.join("DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der"), &self.dppb.cert)?;
        write_private(&o.join("DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"), self.dppb.key.to_sec1_pem().as_bytes())?;
        std::fs::write(o.join("DPtls/CERT_S_SM_DP_TLS_NIST.der"), &self.dptls.cert)?;
        std::fs::write(o.join("DPtls/CERT_S_SM_DP_TLS_NIST.pem"), rsp_crypto::keys::pem_encode("CERTIFICATE", &self.dptls.cert))?;
        write_private(&o.join("DPtls/SK_S_SM_DP_TLS_NIST.pem"), self.dptls.key.to_sec1_pem().as_bytes())?;
        Ok(())
    }

    pub fn load(dir: &Path) -> Result<Pki> {
        Ok(Pki {
            ci: KeyCert::read(&dir.join("ci"), "ci")?,
            dpauth: KeyCert::read(&dir.join("dpauth"), "dpauth")?,
            dppb: KeyCert::read(&dir.join("dppb"), "dppb")?,
            dptls: KeyCert::read(&dir.join("dptls"), "dptls")?,
            eum: KeyCert::read(&dir.join("eum"), "eum")?,
            dsauth: KeyCert::read(&dir.join("dsauth"), "dsauth").ok(),
            iin: std::fs::read_to_string(dir.join("iin")).unwrap_or_else(|_| DEFAULT_IIN.into()).trim().to_string(),
        })
    }
}

fn org_of(c: &Certificate) -> String {
    // subject is rendered RFC 4514 style, e.g. "CN=TEST EUM,O=RSP Test EUM,C=XX"
    c.subject
        .split(',')
        .find_map(|p| p.trim().strip_prefix("O=").map(|s| s.to_string()))
        .unwrap_or_else(|| "RSP Test EUM".into())
}

/// Make a valid 32-digit EID from an 8-digit IIN and a 22-digit body:
/// the last two digits are the ISO 7064 MOD 97-10 check digits (SGP.29).
pub fn make_eid(iin: &str, body: &str) -> String {
    let base = format!("{iin}{body}");
    assert_eq!(base.len(), 30, "IIN (8) + body (22) digits");
    let mut rem: u64 = 0;
    for c in format!("{base}00").bytes() {
        rem = (rem * 10 + (c - b'0') as u64) % 97;
    }
    format!("{base}{:02}", 98 - rem)
}

/// Check the EID check digits.
pub fn eid_check_ok(eid: &str) -> bool {
    if eid.len() != 32 || !eid.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let mut rem: u64 = 0;
    for c in eid.bytes() {
        rem = (rem * 10 + (c - b'0') as u64) % 97;
    }
    rem == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsp_crypto::cert::{check_ci_certificate, eid_in_eum_range, verify_chain};

    #[test]
    fn pki_chains() {
        for variant_o in [true, false] {
            let pki = Pki::generate(&PkiOptions { eum_variant_o: variant_o, ..Default::default() });
            let ci = Certificate::from_der(&pki.ci.cert).unwrap();
            check_ci_certificate(&ci).unwrap();
            let eum = Certificate::from_der(&pki.eum.cert).unwrap();
            let eid = make_eid(DEFAULT_IIN, "1234512345123456789012");
            assert!(eid_check_ok(&eid));
            let eu = pki.issue_euicc(&eid);
            let euicc = Certificate::from_der(&eu.cert).unwrap();
            assert_eq!(euicc.subject_serial_number.as_deref(), Some(eid.as_str()));
            verify_chain(&euicc, &[&eum], &ci).unwrap();
            assert!(eid_in_eum_range(&eid, &eum), "variant_o={variant_o} iins={:?}", eum.permitted_iins());
            assert!(!eid_in_eum_range(&make_eid("89001012", "0000000000000000000001"), &eum));
            for kc in [&pki.dpauth, &pki.dppb, &pki.dptls] {
                let c = Certificate::from_der(&kc.cert).unwrap();
                verify_chain(&c, &[], &ci).unwrap();
                assert_eq!(c.authority_key_id, ci.subject_key_id);
            }
            let dpauth = Certificate::from_der(&pki.dpauth.cert).unwrap();
            assert_eq!(rsp_asn1::tlv::oid_to_string(dpauth.san_registered_id.as_ref().unwrap()).unwrap(), DEFAULT_SMDP_OID);
            assert!(dpauth.has_policy(rsp_crypto::cert::oid::RSP_ROLE_DP_AUTH));
        }
    }
}
