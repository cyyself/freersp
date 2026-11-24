//! `freersp certs generate`: SGP.26-profile certificates with our own
//! names work end to end (download, notifications, SM-DS push), an existing
//! CI is used as it is, and wrong inputs are refused before anything is
//! written.

mod common;

use clap::Parser;
use common::*;
use rsp_crypto::cert::{verify_chain, verify_euicc_chain, Certificate};
use rsp_crypto::x509build as x;
use rsp_server::certgen::{generate, show, GenerateArgs};
use rsp_server::db::state;
use rsp_server::inventory::OrderKind;
use serde_json::json;
use std::path::{Path, PathBuf};
use veuicc::lpa::DownloadOutcome;
use veuicc::pki::{make_eid, KeyCert};

#[derive(Parser)]
struct W {
    #[command(flatten)]
    a: GenerateArgs,
}

fn args(out: &Path, v: &[&str]) -> GenerateArgs {
    let mut argv = vec!["certs".to_string(), "--out".into(), out.display().to_string()];
    argv.extend(v.iter().map(|s| s.to_string()));
    W::try_parse_from(argv).unwrap().a
}

fn tmp(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("rsp-certgen-{tag}-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())))
}

fn cert(d: &Path, rel: &str) -> (Vec<u8>, Certificate) {
    let der = std::fs::read(d.join(rel)).unwrap();
    let c = Certificate::from_der(&der).unwrap();
    (der, c)
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

const IIN: &str = "89049011";

#[tokio::test]
async fn generated_certificates_serve_a_download_and_a_push() {
    let d = tmp("e2e");
    let eid = make_eid(IIN, "0000000000000000000001");
    let g = generate(&args(
        &d,
        &[
            "--ci-cn", "ACME Test CI", "--ci-org", "ACME Inc", "--ci-country", "US", "--org", "ACME Inc",
            "--smdp", "--smdp-cn", "ACME SM-DP+", "--smdp-oid", "1.3.6.1.4.1.99999.10", "--smdp-host", "smdp.acme.example",
            "--smds", "--smds-cn", "ACME SM-DS", "--smds-host", "smds.acme.example",
            "--eum", "--eum-org", "ACME EUM", "--iin", IIN, "--euicc", &eid,
        ],
    ))
    .unwrap();
    assert!(!g.sgp26_ci);
    assert_eq!(g.issued.len(), 8, "CI, DPauth, DPpb, DP TLS, DSauth, DS TLS, EUM, eUICC");
    for i in &g.issued {
        assert_eq!(mode(i.key.as_ref().unwrap()), 0o600, "{:?}", i.kind);
        assert_eq!(mode(&i.cert), 0o644);
    }
    let (_, dpauth) = cert(&d, "DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der");
    assert!(dpauth.subject.contains("ACME SM-DP"), "{}", dpauth.subject);
    assert_eq!(rsp_asn1::tlv::oid_to_string(dpauth.san_registered_id.as_ref().unwrap()).unwrap(), "1.3.6.1.4.1.99999.10");
    let (_, tls) = cert(&d, "DPtls/CERT_S_SM_DP_TLS_NIST.der");
    assert_eq!(tls.san_dns, vec!["smdp.acme.example".to_string()]);

    // the CI directory holds certificates only, so it loads as an osmo-smdpp
    // certs directory and as a ci_certs directory
    let osmo = rsp_server::config::PkiConfig { osmo_certs_dir: Some(d.clone()), ..Default::default() };
    let spki = rsp_server::pki::ServerPki::load(&osmo).unwrap();
    assert_eq!(spki.cis.len(), 1);
    let dir = rsp_server::config::PkiConfig { ci_certs: vec![d.join("CertificateIssuer")], ..osmo };
    assert_eq!(rsp_server::pki::ServerPki::load(&dir).unwrap().cis.len(), 1);
    assert!(d.join("CI-key/SK_CI_ECDSA_NIST.pem").exists());

    // the server runs on them: a download with the generated eUICC certificate
    let h = Harness::with("certgen", Options { smds: true, certs: Some(d.clone()), ..Default::default() });
    assert_eq!(h.state.pki.credentials[0].name, "own");
    assert_eq!(h.state.pki.ds_credentials[0].name, "own-ds");
    let euicc = KeyCert {
        cert: std::fs::read(d.join(format!("eUICC/{eid}/CERT_EUICC_ECDSA_NIST.der"))).unwrap(),
        key: rsp_crypto::SigningKey::from_file(d.join(format!("eUICC/{eid}/SK_EUICC_ECDSA_NIST.pem")).to_str().unwrap()).unwrap(),
    };
    let mut card = veuicc::Card::new(&eid, &euicc, &h.pki.eum.cert, std::slice::from_ref(&h.pki.ci.cert));
    let iccids = h.import(2, 7000);
    let o = h.order(OrderKind::Single, &iccids[..1]);
    assert!(matches!(h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);
    assert_eq!(h.profile(&iccids[0]).eid.as_deref(), Some(eid.as_str()));

    // and a push through the SM-DS, which authenticates with the generated DSauth
    let o2 = h.order(OrderKind::Single, &iccids[1..]);
    let r = h.admin_client().post(&format!("/api/orders/{}/push", o2.id), json!({"eid": eid})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let events = h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap();
    assert_eq!(events, vec![(o2.matching_id.clone(), ADDR.to_string())]);
    let ac = format!("LPA:1${}${}", events[0].1, events[0].0);
    assert!(matches!(h.lpa(&mut card).download(&ac, None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
}

#[test]
fn an_existing_ci_is_used_as_it_is() {
    let d1 = tmp("ci");
    generate(&args(&d1, &["--ci-cn", "Lab CI", "--smdp", "--eum", "--crl-url", "http://crl.example.com/a.crl", "--crl-url", "http://crl.example.com/b.crl"])).unwrap();
    let ci_path = d1.join("CertificateIssuer/CERT_CI_ECDSA_NIST.der");
    let ci_key = d1.join("CI-key/SK_CI_ECDSA_NIST.pem");
    let (ci_der, ci) = cert(&d1, "CertificateIssuer/CERT_CI_ECDSA_NIST.der");

    let d2 = tmp("ci2");
    let g = generate(&args(&d2, &["--ci-cert", ci_path.to_str().unwrap(), "--ci-key", ci_key.to_str().unwrap(), "--org", "Other Org", "--smdp-host", "smdp.other.example", "--smds-host", "smds.other.example", "--smds-host", "10.1.2.3"])).unwrap();
    // without a selection: SM-DP+ and SM-DS
    let kinds: Vec<_> = g.issued.iter().map(|i| i.kind.label()).collect();
    assert_eq!(kinds, ["DPauth", "DPpb", "DP TLS", "DSauth", "DS TLS"]);
    // the CI is copied, its key is not
    assert_eq!(std::fs::read(d2.join("CertificateIssuer/CERT_CI_ECDSA_NIST.der")).unwrap(), ci_der);
    assert!(!d2.join("CI-key/SK_CI_ECDSA_NIST.pem").exists());
    for rel in ["DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der", "DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der", "DPtls/CERT_S_SM_DP_TLS_NIST.der", "DSauth/CERT_S_SM_DSauth_ECDSA_NIST.der", "DStls/CERT_SM_DS_TLS_NIST.der"] {
        let (der, c) = cert(&d2, rel);
        verify_chain(&c, &[], &ci).unwrap();
        assert_eq!(c.issuer, ci.subject, "{rel}");
        // SGP.26: the CI's CRL distribution points
        assert_eq!(x::extension_value(&der, "2.5.29.31"), x::extension_value(&ci_der, "2.5.29.31"), "{rel}");
        assert!(c.subject.contains("O=Other Org"), "{}", c.subject);
    }
    let (_, ds_tls) = cert(&d2, "DStls/CERT_SM_DS_TLS_NIST.der");
    assert_eq!(ds_tls.san_dns, vec!["smds.other.example".to_string()]);
    assert!(ds_tls.subject.contains("CN=smds.other.example"), "{}", ds_tls.subject);

    // nothing is overwritten: a second run into the same directory fails and changes nothing
    let before = std::fs::read(d2.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der")).unwrap();
    let e = generate(&args(&d2, &["--ci-cert", ci_path.to_str().unwrap(), "--ci-key", ci_key.to_str().unwrap(), "--smdp"])).unwrap_err();
    assert!(e.to_string().contains("already exists"), "{e}");
    assert_eq!(std::fs::read(d2.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der")).unwrap(), before);

    // eUICC certificates with the existing EUM: the CI key is not needed
    let d3 = tmp("eum");
    let eid = make_eid("89049032", "0000000000000000000042");
    generate(&args(
        &d3,
        &["--ci-cert", ci_path.to_str().unwrap(), "--eum-cert", d1.join("EUM/CERT_EUM_ECDSA_NIST.der").to_str().unwrap(), "--eum-key", d1.join("EUM/SK_EUM_ECDSA_NIST.pem").to_str().unwrap(), "--euicc", &eid],
    ))
    .unwrap();
    let (_, eum) = cert(&d1, "EUM/CERT_EUM_ECDSA_NIST.der");
    let (_, euicc) = cert(&d3, &format!("eUICC/{eid}/CERT_EUICC_ECDSA_NIST.der"));
    verify_euicc_chain(&euicc, &eum, &ci, true, rsp_server::util::now() as u64).unwrap();
    assert!(euicc.subject.contains("O=RSP Test EUM"), "{}", euicc.subject);

    // --crl-url with only eUICC certificates from an existing CI and EUM: nothing would carry it
    let e = generate(&args(
        &tmp("eumcrl"),
        &["--ci-cert", ci_path.to_str().unwrap(), "--eum-cert", d1.join("EUM/CERT_EUM_ECDSA_NIST.der").to_str().unwrap(), "--eum-key", d1.join("EUM/SK_EUM_ECDSA_NIST.pem").to_str().unwrap(), "--euicc", &eid, "--crl-url", "http://crl.example.com/x.crl"],
    ))
    .unwrap_err();
    assert!(e.to_string().contains("--crl-url"), "{e}");

    // `certs show` checks signatures, issuer names and the CA; a CI checked against itself is fine
    let out = show(std::slice::from_ref(&ci_path), Some(&ci_path)).unwrap();
    assert!(out.contains("signature: verified with") && !out.contains(", but"), "{out}");
    let out = show(&[d2.join("DStls/CERT_SM_DS_TLS_NIST.der")], None).unwrap();
    assert!(out.contains("IP:       10.1.2.3"), "{out}");
    let out = show(&[d2.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der")], Some(&d2.join("DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der"))).unwrap();
    assert!(out.contains("NOT signed by"), "{out}");
    let out = show(&[d2.join("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der"), d3.join(format!("eUICC/{eid}/CERT_EUICC_ECDSA_NIST.pem"))], Some(&ci_path)).unwrap();
    assert!(out.contains("kind:     DPauth") && out.contains("verified with"), "{out}");
    assert!(out.contains("NOT signed by"), "the eUICC is signed by the EUM, not the CI: {out}");
    let sgp26 = format!("{}/../../testdata/sgp26/CERT_CI_ECDSA_NIST.der", env!("CARGO_MANIFEST_DIR"));
    let out = show(&[PathBuf::from(&sgp26)], None).unwrap();
    assert!(out.contains("the SGP.26 test CI") && out.contains("self-signed, verified"), "{out}");
}

#[test]
fn wrong_inputs_are_refused_before_writing() {
    let base = tmp("bad");
    let d1 = base.join("ci");
    generate(&args(&d1, &["--smdp", "--eum"])).unwrap();
    let ci = d1.join("CertificateIssuer/CERT_CI_ECDSA_NIST.der");
    let ci = ci.to_str().unwrap();
    let ci_key = d1.join("CI-key/SK_CI_ECDSA_NIST.pem");
    let ci_key = ci_key.to_str().unwrap();
    let other_key = d1.join("DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem");
    let sgp26 = format!("{}/../../testdata/sgp26/CERT_CI_ECDSA_NIST.der", env!("CARGO_MANIFEST_DIR"));
    let good_eid = make_eid(IIN, "0000000000000000000002");
    let mut bad_check = good_eid.clone();
    bad_check.replace_range(30.., if good_eid.ends_with("00") { "01" } else { "00" });
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["--ci-cert", ci, "--smdp"], "--ci-key"),
        (vec!["--ci-cert", &sgp26, "--smdp"], "--ci-key"),
        (vec!["--ci-cert", ci, "--ci-key", other_key.to_str().unwrap(), "--smdp"], "does not belong"),
        (vec!["--ci-cert", ci, "--ci-key", ci_key, "--ci-cn", "X"], "new CI"),
        (vec!["--ci-key", ci_key], "--ci-key needs --ci-cert"),
        (vec!["--smdp", "--smds-host", "smds.example.com"], "need --smds"),
        (vec!["--smdp", "--iin", "8904"], "add --eum"),
        (vec!["--smdp-host", "smdp.example.com:8443"], "without the port"),
        (vec!["--smdp-host", "https://smdp.example.com"], "not a URL"),
        (vec!["--smdp-host", "bad_name.example.com"], "not a valid host name"),
        (vec!["--smdp-oid", "2.999.x"], "not an object identifier"),
        (vec!["--ci-country", "usa"], "two-letter"),
        (vec!["--org", ""], "1 to 64"),
        (vec!["--euicc", &good_eid], "need an EUM"),
        (vec!["--eum", "--iin", IIN, "--euicc", &bad_check], "check digits"),
        (vec!["--eum", "--iin", "89049032", "--euicc", &good_eid], "outside the EUM's range"),
        (vec!["--eum", "--iin", IIN, "--euicc", &good_eid, "--euicc", &good_eid], "twice"),
        (vec!["--eum-cert", ci, "--eum-key", ci_key, "--euicc", &good_eid], "needs --ci-cert"),
        (vec!["--ci-cert", ci, "--eum-cert", ci, "--eum-key", ci_key, "--euicc", &good_eid], "not an EUM"),
        (vec!["--crl-url", "ftp://crl.example.com/x"], "http"),
        (vec!["--crl-url", "https://crl.example.com/caf\u{e9}.crl"], "ASCII"),
        (vec!["--crl-url", "https://"], "with a host"),
        (vec!["--eum", "--iin", "8904"], "8 digits"),
        (vec!["--smdp-host", "192.168.1.256"], "not a valid host name"),
        (vec!["--smdp-host", "10.0.0.5"], "needs a host name"),
        (vec!["--crl-url", "http://:80/a.crl"], "with a host"),
        (vec!["--crl-url", "http://crl.example.com:0/a.crl"], "with a host"),
        (vec!["--crl-url", "http://user@crl.example.com/a.crl"], "with a host"),
        (vec!["--crl-url", "http://u:p@crl.example.com/a.crl"], "with a host"),
        (vec!["--crl-url", "http://bad_host.example.com/a.crl"], "with a host"),
        (vec!["--crl-url", "http://[::1/a.crl"], "with a host"),
        (vec!["--smdp-host", "smdp.123"], "not a valid host name"),
        (vec!["--smdp-host", "*.com"], "not a valid host name"),
        (vec!["--eum", "--org", "ACME"], "--org and --days"),
        (vec!["--eum", "--days", "30"], "--org and --days"),
        (vec!["--smdp", "--tls-days", "30"], "--tls-days"),
        (vec!["--ci-cert", ci, "--ci-key", ci_key, "--smdp", "--ci-days", "30"], "--ci-days"),
        (vec!["--smdp", "--eum-days", "30"], "--eum-days"),
        (vec!["--eum", "--euicc-cn", "Card"], "--euicc-cn"),
        (vec!["--eum", "--name", "lab"], "--name"),
        (vec!["--smdp", "--smdp-oid", "2.18446744073709551600"], "not an object identifier"),
        (vec!["--smdp", "--smdp-oid", "2.00999.010"], "not an object identifier"),
        (vec!["--eum", "--iin", "12345678"], "8 digits"),
        (vec!["--tls-days", "0", "--smdp-host", "a.example"], "1 to 40000"),
    ];
    for (i, (v, want)) in cases.into_iter().enumerate() {
        let d = base.join(format!("case{i}"));
        let e = generate(&args(&d, &v)).map(|_| ()).unwrap_err();
        assert!(e.to_string().contains(want), "{v:?}: {e:#}");
        let written = std::fs::read_dir(&d).map(|r| r.count()).unwrap_or(0);
        assert_eq!(written, 0, "{v:?} wrote files");
    }
}

#[test]
fn files_go_only_where_asked() {
    use std::os::unix::fs::symlink;
    // a symbolic link on the way would send the CI key elsewhere
    let base = tmp("links");
    let out = base.join("out");
    let elsewhere = base.join("elsewhere");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    // private whatever the umask: only the link is wrong here
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&elsewhere, out.join("CI-key")).unwrap();
    let e = generate(&args(&out, &["--smdp"])).unwrap_err();
    assert!(e.to_string().contains("not a plain directory"), "{e}");
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    // a file where a directory goes: refused before anything is written
    let out2 = base.join("out2");
    std::fs::create_dir_all(&out2).unwrap();
    std::fs::set_permissions(&out2, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(out2.join("DPauth"), b"x").unwrap();
    let e = generate(&args(&out2, &["--smdp"])).unwrap_err();
    assert!(e.to_string().contains("not a plain directory"), "{e}");
    assert_eq!(std::fs::read_dir(&out2).unwrap().count(), 1, "only the file that was there");
}

#[test]
fn validity_periods_are_exact() {
    let d = tmp("days");
    generate(&args(&d, &["--smdp", "--smdp-host", "smdp.example.com", "--days", "1095"])).unwrap();
    let span = |rel: &str| {
        let (_, c) = cert(&d, rel);
        (c.not_after - c.not_before) / 86400
    };
    let (_, tls) = cert(&d, "DPtls/CERT_S_SM_DP_TLS_NIST.der");
    assert_eq!(tls.not_after - tls.not_before, 398 * 86400, "398 days, as SGP.26");
    assert_eq!(span("DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der"), 1095);
    assert_eq!(span("CertificateIssuer/CERT_CI_ECDSA_NIST.der"), 12783);
}

#[test]
fn an_imported_ci_must_be_a_ca() {
    use rsp_crypto::x509build::{CertParams, Name};
    // CI role, key usage and SKI, but no basicConstraints cA
    let d = tmp("notca");
    std::fs::create_dir_all(&d).unwrap();
    let key = rsp_crypto::SigningKey::random();
    let name = Name(vec![(x::CN, "Not a CA".into())]);
    let der = x::build(
        &CertParams {
            serial: vec![1],
            issuer: name.encode(),
            subject: name,
            not_before: 0,
            not_after: x::FOREVER,
            public_point: key.public_point(),
            extensions: vec![
                x::ext_ski(&x::key_id_sha1(&key.public_point())),
                x::ext_key_usage(x::KU_KEY_CERT_SIGN | x::KU_CRL_SIGN),
                x::ext_policies(&[rsp_crypto::cert::oid::RSP_ROLE_CI]),
            ],
        },
        &key,
    );
    std::fs::write(d.join("ci.der"), &der).unwrap();
    std::fs::write(d.join("ci.key.pem"), key.to_sec1_pem().as_bytes()).unwrap();
    // refused on import, also when it signs nothing itself (eUICCs with an existing EUM)
    let e = generate(&args(&d.join("out"), &["--ci-cert", d.join("ci.der").to_str().unwrap(), "--ci-key", d.join("ci.key.pem").to_str().unwrap(), "--smdp"])).unwrap_err();
    assert!(e.to_string().contains("basicConstraints"), "{e}");
}

#[test]
fn long_host_names_and_fragments() {
    // SGP.22: the CN is one of the host names; the first that fits a CN
    let d = tmp("long");
    let long = format!("{}.example.com", "a".repeat(60));
    let g = generate(&args(&d, &["--smdp", "--smdp-host", "10.0.0.5", "--smdp-host", &long, "--smdp-host", "*.smdp.example.com"])).unwrap();
    let (_, tls) = cert(&d, "DPtls/CERT_S_SM_DP_TLS_NIST.der");
    assert_eq!(tls.san_dns, vec![long.clone(), "*.smdp.example.com".to_string()]);
    assert!(tls.subject.contains(r"CN=\*.smdp.example.com") || tls.subject.contains("CN=*.smdp.example.com"), "{}", tls.subject);
    assert!(g.config.is_some());
    let e = generate(&args(&tmp("long2"), &["--smdp", "--smdp-host", &long])).unwrap_err();
    assert!(e.to_string().contains("longer than 64"), "{e}");
    // EUM and eUICC certificates only: nothing for the server's configuration
    let d2 = tmp("eumonly");
    let g = generate(&args(&d2, &["--eum", "--euicc", &make_eid("89049032", "0000000000000000000007")])).unwrap();
    assert!(g.config.is_none());
    assert!(!d2.join("freersp.toml").exists());
}

fn ci_profile(cn: &str, key: &rsp_crypto::SigningKey, not_before: i64, not_after: i64) -> rsp_crypto::sgp26::Profile {
    rsp_crypto::sgp26::Profile {
        kind: rsp_crypto::sgp26::Kind::Ci,
        serial: vec![1],
        subject: x::Name(vec![(x::CN, cn.into())]),
        not_before,
        not_after,
        public_point: key.public_point(),
        oid: None,
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: None,
    }
}

#[test]
fn imported_issuers_are_checked() {
    use rsp_crypto::sgp26::{self, Kind, Profile};
    let now = rsp_server::util::now();
    let base = tmp("issuers");
    std::fs::create_dir_all(&base).unwrap();
    let w = |name: &str, data: &[u8]| -> String {
        let p = base.join(name);
        std::fs::write(&p, data).unwrap();
        p.display().to_string()
    };
    // an expired CI cannot issue
    let key = rsp_crypto::SigningKey::random();
    let old = sgp26::self_signed(&ci_profile("Old CI", &key, now - 3 * 86400, now - 86400), &key).unwrap();
    let (old_p, key_p) = (w("old.der", &old), w("ci.key.pem", key.to_sec1_pem().as_bytes()));
    let e = generate(&args(&base.join("o1"), &["--ci-cert", &old_p, "--ci-key", &key_p, "--smdp"])).unwrap_err();
    assert!(e.to_string().contains("outside its validity period"), "{e}");

    // a valid CI, an expired EUM of it
    let ci = sgp26::self_signed(&ci_profile("Lab CI", &key, now - 86400, now + 86400 * 1000), &key).unwrap();
    let ci_p = w("ci.der", &ci);
    let eum_key = rsp_crypto::SigningKey::random();
    let eum_p = |not_after: i64| Profile {
        kind: Kind::Eum,
        serial: vec![2],
        subject: x::Name(vec![(x::O, "Lab EUM".into()), (x::CN, "EUM".into())]),
        not_before: now - 3 * 86400,
        not_after,
        public_point: eum_key.public_point(),
        oid: None,
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: Some(("Lab EUM".into(), "89049032".into())),
    };
    let expired = w("eum-old.der", &sgp26::issue(&eum_p(now - 86400), &ci, &key).unwrap());
    let eum_key_p = w("eum.key.pem", eum_key.to_sec1_pem().as_bytes());
    let eid = make_eid("89049032", "0000000000000000000009");
    let e = generate(&args(&base.join("o2"), &["--ci-cert", &ci_p, "--eum-cert", &expired, "--eum-key", &eum_key_p, "--euicc", &eid])).unwrap_err();
    assert!(e.to_string().contains("outside its validity period"), "{e}");

    // the same CI key under another name: the EUM's issuer name does not match
    let eum = w("eum.der", &sgp26::issue(&eum_p(now + 86400 * 100), &ci, &key).unwrap());
    let renamed = w("renamed.der", &sgp26::self_signed(&ci_profile("Renamed CI", &key, now - 86400, now + 86400 * 1000), &key).unwrap());
    let e = generate(&args(&base.join("o3"), &["--ci-cert", &renamed, "--eum-cert", &eum, "--eum-key", &eum_key_p, "--euicc", &eid])).unwrap_err();
    assert!(e.to_string().contains("issuer name"), "{e}");
    generate(&args(&base.join("o4"), &["--ci-cert", &ci_p, "--eum-cert", &eum, "--eum-key", &eum_key_p, "--euicc", &eid])).unwrap();
}

#[test]
fn an_eum_with_two_organizations() {
    use rsp_asn1::tlv;
    use rsp_crypto::sgp26::{self, Kind, Profile};
    let now = rsp_server::util::now();
    let base = tmp("twoorgs");
    std::fs::create_dir_all(&base).unwrap();
    let key = rsp_crypto::SigningKey::random();
    let ci = sgp26::self_signed(&ci_profile("Lab CI", &key, now - 86400, now + 86400 * 1000), &key).unwrap();
    // permitted subtrees (A, 89049011) and (B, 89049032); the EUM itself is O=A
    let dn = |o: &str, iin: &str| tlv::tlv(0x30, &tlv::tlv(0xA4, &x::Name(vec![(x::O, o.into()), (x::SERIAL, iin.into())]).encode()));
    let nc = tlv::tlv(0x30, &tlv::tlv_parts(0xA0, &[&dn("A", "89049011"), &dn("B", "89049032")]));
    let eum_key = rsp_crypto::SigningKey::random();
    let ci_ski = rsp_crypto::Certificate::from_der(&ci).unwrap().subject_key_id.unwrap();
    let eum = x::build(
        &x::CertParams {
            serial: vec![5],
            issuer: x::subject_der(&ci),
            subject: x::Name(vec![(x::O, "A".into()), (x::CN, "Two-org EUM".into())]),
            not_before: now - 86400,
            not_after: now + 86400 * 100,
            public_point: eum_key.public_point(),
            extensions: vec![
                x::ext_aki(&ci_ski),
                x::ext_ski(&x::key_id_sha1(&eum_key.public_point())),
                x::ext_key_usage(x::KU_KEY_CERT_SIGN),
                x::ext_policies(&[rsp_crypto::cert::oid::RSP_ROLE_EUM]),
                x::ext_basic_constraints_ca(Some(0)),
                x::Ext("2.5.29.30", true, nc),
            ],
        },
        &key,
    );
    let w = |name: &str, data: &[u8]| -> String {
        let p = base.join(name);
        std::fs::write(&p, data).unwrap();
        p.display().to_string()
    };
    let (ci_p, eum_p, eum_key_p) = (w("ci.der", &ci), w("eum.der", &eum), w("eum.key.pem", eum_key.to_sec1_pem().as_bytes()));
    // an EID of B's IIN gets O=B, not the EUM's own O=A
    let eid = make_eid("89049032", "0000000000000000000011");
    let out = base.join("out");
    generate(&args(&out, &["--ci-cert", &ci_p, "--eum-cert", &eum_p, "--eum-key", &eum_key_p, "--euicc", &eid])).unwrap();
    let (_, euicc) = cert(&out, &format!("eUICC/{eid}/CERT_EUICC_ECDSA_NIST.der"));
    assert!(euicc.subject.contains("O=B") && !euicc.subject.contains("O=A"), "{}", euicc.subject);
    // the library refuses the wrong pairing for direct callers too
    let p = Profile {
        kind: Kind::Euicc,
        serial: vec![9],
        subject: x::Name(vec![(x::O, "A".into()), (x::SERIAL, eid.clone()), (x::CN, "eUICC".into())]),
        not_before: now,
        not_after: x::FOREVER,
        public_point: rsp_crypto::SigningKey::random().public_point(),
        oid: None,
        dns: vec![],
        ips: vec![],
        crl_distribution_points: None,
        eum_constraint: None,
    };
    let e = sgp26::issue(&p, &eum, &eum_key).unwrap_err();
    assert!(e.to_string().contains("outside the name constraints"), "{e}");
}

#[test]
fn a_new_ci_has_crl_distribution_points() {
    let d = tmp("crl");
    let g = generate(&args(&d, &["--smdp"])).unwrap();
    let (ci_der, _) = cert(&d, "CertificateIssuer/CERT_CI_ECDSA_NIST.der");
    let (dp_der, _) = cert(&d, "DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der");
    let want = x::ext_crl_distribution_points(&rsp_server::certgen::SGP26_CRL_URLS).2;
    assert_eq!(x::extension_value(&ci_der, "2.5.29.31"), Some(want.clone()));
    assert_eq!(x::extension_value(&dp_der, "2.5.29.31"), Some(want));
    assert!(g.notes.iter().any(|n| n.contains("CRL")));
}

#[test]
fn the_output_directory_is_private() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let base = tmp("outdir");
    let real = base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    // --out itself a symbolic link
    symlink(&real, base.join("link")).unwrap();
    let e = generate(&args(&base.join("link"), &["--smdp"])).unwrap_err();
    assert!(e.to_string().contains("symbolic link"), "{e}");
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    // a directory anyone can write to
    let open = base.join("open");
    std::fs::create_dir_all(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = generate(&args(&open, &["--smdp"])).unwrap_err();
    assert!(e.to_string().contains("writable by all users"), "{e}");
    assert_eq!(std::fs::read_dir(&open).unwrap().count(), 0);
    // new directories are private
    let fresh = base.join("fresh/out");
    generate(&args(&fresh, &["--smdp"])).unwrap();
    assert_eq!(mode(&fresh) & 0o077, 0);
    assert_eq!(mode(&fresh.join("DPauth")) & 0o077, 0);
}
