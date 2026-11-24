//! The SGP.26 profiles reproduce the published SGP.26 certificates: with the
//! same names, serial, validity, key, OID, host names and CRL distribution
//! points, the `TBSCertificate` is byte for byte the one GSMA signed
//! (testdata/sgp26: CI, EUM and eUICC from the SGP.26 v1.5 package, DPauth,
//! DPpb and DP TLS from the v3 files that pySim ships).

use rsp_crypto::cert::{check_ci_certificate, eid_in_eum_range, verify_chain, verify_euicc_chain, Certificate, PublicKey};
use rsp_crypto::sgp26::{self, Issuer, Kind, Profile};
use rsp_crypto::x509build::{self as x, Name};
use rsp_crypto::SigningKey;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../testdata/sgp26/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn attr(o: &str) -> &'static str {
    match o {
        "2.5.4.3" => x::CN,
        "2.5.4.10" => x::O,
        "2.5.4.11" => x::OU,
        "2.5.4.6" => x::C,
        "2.5.4.5" => x::SERIAL,
        other => panic!("unexpected attribute {other}"),
    }
}

/// The profile that should reproduce `der`.
fn profile_of(kind: Kind, der: &[u8]) -> Profile {
    let c = Certificate::from_der(der).unwrap();
    let PublicKey::P256(k) = &c.public_key else { panic!("P-256") };
    let mut serial = hex::decode(&c.serial_hex).unwrap();
    while serial.len() > 1 && serial[0] == 0 {
        serial.remove(0);
    }
    let subject = Name(x::name_attributes(&x::subject_der(der)).into_iter().map(|(o, v)| (attr(&o), v)).collect());
    let eum_constraint = (kind == Kind::Eum).then(|| {
        let org = subject.0.iter().find(|(o, _)| *o == x::O).unwrap().1.clone();
        (org, c.name_constraint_serials[0].clone())
    });
    Profile {
        kind,
        serial,
        subject,
        not_before: c.not_before as i64,
        not_after: c.not_after as i64,
        public_point: k.to_encoded_point(false).as_bytes().to_vec(),
        oid: c.san_registered_id.as_ref().map(|o| rsp_asn1::tlv::oid_to_string(o).unwrap()),
        dns: c.san_dns.clone(),
        ips: vec![],
        crl_distribution_points: x::extension_value(der, "2.5.29.31"),
        eum_constraint,
    }
}

#[test]
fn reproduces_the_sgp26_certificates() {
    let ci = testdata("CERT_CI_ECDSA_NIST.der");
    let eum = testdata("CERT_EUM_ECDSA_NIST.der");
    let ci_issuer = Issuer::from_cert(&ci).unwrap();
    let eum_issuer = Issuer::from_cert(&eum).unwrap();
    let cases: [(Kind, &str, Option<&Issuer>); 6] = [
        (Kind::Ci, "CERT_CI_ECDSA_NIST.der", None),
        (Kind::Eum, "CERT_EUM_ECDSA_NIST.der", Some(&ci_issuer)),
        (Kind::Euicc, "CERT_EUICC_ECDSA_NIST.der", Some(&eum_issuer)),
        (Kind::DpAuth, "CERT_S_SM_DPauth_ECDSA_NIST.der", Some(&ci_issuer)),
        (Kind::DpPb, "CERT_S_SM_DPpb_ECDSA_NIST.der", Some(&ci_issuer)),
        (Kind::DpTls, "CERT_S_SM_DP_TLS_NIST.der", Some(&ci_issuer)),
    ];
    for (kind, file, issuer) in cases {
        let der = testdata(file);
        let real = Certificate::from_der(&der).unwrap();
        let p = profile_of(kind, &der);
        let tbs = sgp26::tbs(&p, issuer).unwrap();
        assert_eq!(hex::encode(&tbs), hex::encode(&real.tbs_der), "{file}");
        assert_eq!(Kind::from_policies(&real.policies), Some(kind), "{file}");
    }
}

#[test]
fn key_identifiers_are_sha1_of_the_key() {
    let der = testdata("CERT_S_SM_DPauth_ECDSA_NIST.der");
    let p = profile_of(Kind::DpAuth, &der);
    assert_eq!(hex::encode_upper(x::key_id_sha1(&p.public_point)), "BD5A82CC1A96602118BA7560A1FF83A78B210BE5");
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn leaf(kind: Kind, cn: &str, key: &SigningKey, crl: Option<Vec<u8>>) -> Profile {
    let tls = matches!(kind, Kind::DpTls | Kind::DsTls);
    Profile {
        kind,
        serial: sgp26::random_serial(),
        subject: Name(vec![(x::O, "Example Org".into()), (x::CN, cn.into())]),
        not_before: now(),
        not_after: now() + 398 * 86400,
        public_point: key.public_point(),
        oid: Some(if matches!(kind, Kind::DsAuth | Kind::DsTls) { "2.999.15".into() } else { "1.3.6.1.4.1.99999.1".into() }),
        dns: if tls { vec![cn.into()] } else { vec![] },
        ips: if tls { vec!["192.0.2.7".parse().unwrap()] } else { vec![] },
        crl_distribution_points: crl,
        eum_constraint: None,
    }
}

#[test]
fn a_new_pki_verifies() {
    let ci_key = SigningKey::random();
    let crl = x::ext_crl_distribution_points(&["http://crl.example.com/a.crl"]).2;
    let ci_p = Profile {
        kind: Kind::Ci,
        serial: sgp26::random_serial(),
        subject: Name(vec![(x::CN, "Example CI".into()), (x::O, "Example Org".into()), (x::C, "DE".into())]),
        not_before: now(),
        not_after: now() + 12783 * 86400,
        public_point: ci_key.public_point(),
        oid: Some("2.999.1".into()),
        dns: vec![],
        ips: vec![],
        crl_distribution_points: Some(crl.clone()),
        eum_constraint: None,
    };
    let ci_der = sgp26::self_signed(&ci_p, &ci_key).unwrap();
    let ci = Certificate::from_der(&ci_der).unwrap();
    check_ci_certificate(&ci).unwrap();
    assert_eq!(ci.subject_key_id.as_deref(), Some(x::key_id_sha1(&ci_key.public_point()).as_slice()));

    for (kind, cn) in [(Kind::DpAuth, "Example SM-DP+"), (Kind::DpPb, "Example SM-DP+"), (Kind::DpTls, "smdp.example.com"), (Kind::DsAuth, "Example SM-DS"), (Kind::DsTls, "smds.example.com")] {
        let key = SigningKey::random();
        let der = sgp26::issue(&leaf(kind, cn, &key, Some(crl.clone())), &ci_der, &ci_key).unwrap();
        let c = Certificate::from_der(&der).unwrap();
        verify_chain(&c, &[], &ci).unwrap();
        assert_eq!(Kind::from_policies(&c.policies), Some(kind));
        assert_eq!(c.issuer, ci.subject);
        assert!(c.digital_signature && !c.key_cert_sign);
        assert_eq!(x::extension_value(&der, "2.5.29.31"), Some(crl.clone()));
        if matches!(kind, Kind::DpTls | Kind::DsTls) {
            assert_eq!(c.san_dns, vec![cn.to_string()]);
            // critical EKU serverAuth + clientAuth, as SGP.26
            assert_eq!(hex::encode(x::extension_value(&der, "2.5.29.37").unwrap()), "301406082b0601050507030106082b06010505070302");
        }
    }

    let eum_key = SigningKey::random();
    let eum_p = Profile {
        kind: Kind::Eum,
        serial: sgp26::random_serial(),
        subject: Name(vec![(x::C, "DE".into()), (x::O, "Example EUM".into()), (x::CN, "Example EUM CA".into())]),
        not_before: now(),
        not_after: now() + 12410 * 86400,
        public_point: eum_key.public_point(),
        oid: Some("2.999.5".into()),
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: Some(("Example EUM".into(), "89049011".into())),
    };
    let eum_der = sgp26::issue(&eum_p, &ci_der, &ci_key).unwrap();
    let eum = Certificate::from_der(&eum_der).unwrap();
    let eid = "89049011000000000000000000000005";
    let euicc_key = SigningKey::random();
    let euicc_p = Profile {
        kind: Kind::Euicc,
        serial: sgp26::random_serial(),
        subject: Name(vec![(x::C, "DE".into()), (x::O, "Example EUM".into()), (x::SERIAL, eid.into()), (x::CN, "Example eUICC".into())]),
        not_before: now(),
        not_after: x::FOREVER,
        public_point: euicc_key.public_point(),
        oid: None,
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: None,
    };
    let euicc_der = sgp26::issue(&euicc_p, &eum_der, &eum_key).unwrap();
    let euicc = Certificate::from_der(&euicc_der).unwrap();
    verify_euicc_chain(&euicc, &eum, &ci, true, now() as u64).unwrap();
    assert!(eid_in_eum_range(eid, &eum));
    assert_eq!(euicc.subject_serial_number.as_deref(), Some(eid));
}

#[test]
fn refuses_inconsistent_profiles() {
    let ci_key = SigningKey::random();
    let other = SigningKey::random();
    let key = SigningKey::random();
    let ci_p = Profile {
        kind: Kind::Ci,
        serial: vec![1],
        subject: Name(vec![(x::CN, "CI".into())]),
        not_before: now(),
        not_after: now() + 86400,
        public_point: ci_key.public_point(),
        oid: None,
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: None,
    };
    let ci_der = sgp26::self_signed(&ci_p, &ci_key).unwrap();
    // the CI key must sign its own certificate
    assert!(sgp26::self_signed(&ci_p, &other).is_err());
    // a key that is not the CI's
    assert!(sgp26::issue(&leaf(Kind::DpAuth, "x", &key, None), &ci_der, &other).is_err());
    // DPauth without the SM-DP+ OID
    assert!(sgp26::issue(&Profile { oid: None, ..leaf(Kind::DpAuth, "x", &key, None) }, &ci_der, &ci_key).is_err());
    // TLS without a host
    assert!(sgp26::issue(&Profile { dns: vec![], ips: vec![], ..leaf(Kind::DpTls, "x", &key, None) }, &ci_der, &ci_key).is_err());
    // host names outside TLS certificates
    assert!(sgp26::issue(&Profile { dns: vec!["a.example".into()], ..leaf(Kind::DpAuth, "x", &key, None) }, &ci_der, &ci_key).is_err());
    // a CI is self-signed only, and only a CI is
    assert!(sgp26::tbs(&ci_p, Some(&Issuer::from_cert(&ci_der).unwrap())).is_err());
    assert!(sgp26::tbs(&leaf(Kind::DpAuth, "x", &key, None), None).is_err());
    // empty validity, zero serial
    assert!(sgp26::issue(&Profile { not_after: now() - 1, ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err());
    assert!(sgp26::issue(&Profile { serial: vec![0, 0], ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err());
    // an EUM needs its name constraint
    assert!(sgp26::issue(&Profile { kind: Kind::Eum, oid: None, ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err());

    // keys on the curve, dates from 1970, valid string types, no CRL on eUICCs
    let mut off_curve = key.public_point();
    off_curve[64] ^= 1;
    assert!(sgp26::issue(&Profile { public_point: off_curve, ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err(), "off-curve point");
    assert!(sgp26::issue(&Profile { not_before: -86400, ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err(), "before 1970");
    for subject in [vec![(x::C, "D_".to_string())], vec![(x::C, "DEU".to_string())], vec![(x::SERIAL, "8904_9032".to_string())], vec![(x::CN, String::new())]] {
        assert!(sgp26::issue(&Profile { subject: Name(subject.clone()), ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err(), "{subject:?}");
    }
    assert!(sgp26::issue(&Profile { dns: vec!["x".into(), "caf\u{e9}.example".into()], ..leaf(Kind::DpTls, "x", &key, None) }, &ci_der, &ci_key).is_err(), "non-ASCII dNSName");

    // TLS: a dNSName, and the CN is one of them (SGP.22 tables 14/16)
    let no_cn = Name(vec![(x::O, "Example Org".into())]);
    assert!(sgp26::issue(&Profile { dns: vec![], subject: no_cn.clone(), ..leaf(Kind::DpTls, "x", &key, None) }, &ci_der, &ci_key).is_err(), "IP addresses only");
    assert!(sgp26::issue(&Profile { subject: no_cn, ..leaf(Kind::DpTls, "x.example", &key, None) }, &ci_der, &ci_key).is_ok());
    assert!(sgp26::issue(&Profile { dns: vec!["other.example".into()], ..leaf(Kind::DpTls, "x.example", &key, None) }, &ci_der, &ci_key).is_err(), "CN not a SAN host");
    assert!(sgp26::issue(&Profile { oid: None, ..leaf(Kind::DsTls, "x.example", &key, None) }, &ci_der, &ci_key).is_err(), "no registeredID");

    // the EUM name constraint: the EUM's own organization and an 8-digit IIN
    let eum = |org: &str, iin: &str| Profile {
        kind: Kind::Eum,
        oid: None,
        subject: Name(vec![(x::O, "Example EUM".into()), (x::CN, "EUM".into())]),
        eum_constraint: Some((org.into(), iin.into())),
        ..leaf(Kind::DpPb, "x", &other, None)
    };
    assert!(sgp26::issue(&eum("Example EUM", "89049011"), &ci_der, &ci_key).is_ok());
    assert!(sgp26::issue(&eum("Other", "89049011"), &ci_der, &ci_key).is_err());
    assert!(sgp26::issue(&eum("Example EUM", "890490"), &ci_der, &ci_key).is_err());

    // only a CA of the right role issues: not an end-entity DPauth, not the CI for eUICCs
    let dpauth = sgp26::issue(&leaf(Kind::DpAuth, "x", &key, None), &ci_der, &ci_key).unwrap();
    let e = sgp26::issue(&leaf(Kind::DpPb, "y", &other, None), &dpauth, &key).unwrap_err();
    assert!(e.to_string().contains("not a CA"), "{e}");
    let euicc = Profile { kind: Kind::Euicc, oid: None, subject: Name(vec![(x::SERIAL, "89049032000000000000000000000001".into())]), ..leaf(Kind::DpPb, "x", &other, None) };
    let e = sgp26::issue(&euicc, &ci_der, &ci_key).unwrap_err();
    assert!(e.to_string().contains("issued by an EUM"), "{e}");
    let e = sgp26::tbs(&Profile { crl_distribution_points: Some(x::ext_crl_distribution_points(&["http://crl.example.com/a"]).2), ..euicc.clone() }, Some(&Issuer::from_cert(&ci_der).unwrap())).unwrap_err();
    assert!(e.to_string().contains("no CRL"), "{e}");

    // serial numbers: minimal positive INTEGERs of at most 20 octets
    let tbs = sgp26::tbs(&Profile { serial: vec![0, 0, 1], ..leaf(Kind::DpPb, "x", &key, None) }, Some(&Issuer::from_cert(&ci_der).unwrap())).unwrap();
    let c = Certificate::from_der(&sgp26::issue(&Profile { serial: vec![0, 0, 1], ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).unwrap()).unwrap();
    assert_eq!(c.serial_hex, "01");
    assert_eq!(&tbs[4..12], &[0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01], "version, then serial 02 01 01");
    let mut s20 = vec![0x7F; 20];
    assert!(sgp26::issue(&Profile { serial: s20.clone(), ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_ok());
    s20[0] = 0x80;
    assert!(sgp26::issue(&Profile { serial: s20, ..leaf(Kind::DpPb, "x", &key, None) }, &ci_der, &ci_key).is_err(), "21 octets with the sign byte");
}
