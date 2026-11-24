//! Decode the SGP.26 test certificates shipped with pySim, if a checkout is
//! available (set PYSIM_DIR); skipped otherwise.

use rsp_crypto::cert::{check_ci_certificate, verify_chain, oid, Certificate};

#[test]
fn sgp26_nist_chain() {
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let p = |s: &str| format!("{dir}/smdpp-data/certs/{s}");
    let ci = Certificate::from_file(&p("CertificateIssuer/CERT_CI_ECDSA_NIST.der")).unwrap();
    check_ci_certificate(&ci).unwrap();
    let auth = Certificate::from_file(&p("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der")).unwrap();
    let pb = Certificate::from_file(&p("DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der")).unwrap();
    verify_chain(&auth, &[], &ci).unwrap();
    verify_chain(&pb, &[], &ci).unwrap();
    assert!(auth.has_policy(oid::RSP_ROLE_DP_AUTH));
    assert!(pb.has_policy(oid::RSP_ROLE_DP_PB));
    assert_eq!(rsp_asn1::tlv::oid_to_string(auth.san_registered_id.as_ref().unwrap()).unwrap(), "2.999.10");
    let key = rsp_crypto::SigningKey::from_file(&p("DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem")).unwrap();
    assert_eq!(key.verifying_key(), *auth.p256_key().unwrap());
    let tls = Certificate::from_file(&p("DPtls/CERT_S_SM_DP_TLS_NIST.pem")).unwrap();
    eprintln!("DPtls not_after={} dns={:?}", tls.not_after, tls.san_dns);
    // brainpool certificates decode but their keys are reported as unsupported
    let brp = Certificate::from_file(&p("CertificateIssuer/CERT_CI_ECDSA_BRP.der")).unwrap();
    assert!(brp.p256_key().is_err());
}
