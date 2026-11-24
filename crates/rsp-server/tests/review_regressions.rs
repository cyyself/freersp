//! Regression tests for issues found in code review.

mod common;

use common::*;
use rsp_asn1::tlv;
use rsp_server::db::state;
use rsp_server::inventory::{self, OrderKind};
use serde_json::json;
use veuicc::lpa::{DownloadOutcome, StopAfter};

fn post_notification(card: &veuicc::Card, idx: usize) -> serde_json::Value {
    let der = hex::decode(&card.state.notifications[idx].der).unwrap();
    json!({"pendingNotification": rsp_server::es9p::b64_encode(&der)})
}

fn age_sessions(h: &Harness) {
    h.db.with(|c| Ok(c.execute("UPDATE sessions SET updated_at = updated_at - 4000", [])?)).unwrap();
}

fn latest_tid(h: &Harness) -> String {
    h.db.with(|c| Ok(c.query_row("SELECT transaction_id FROM sessions ORDER BY created_at DESC, updated_at DESC LIMIT 1", [], |r| r.get(0))?)).unwrap()
}

#[tokio::test]
async fn delivered_profile_is_never_handed_to_another_euicc() {
    let h = Harness::new("rr-deliv");
    let iccids = h.import(2, 1);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card1 = h.card(1);
    // BPP delivered (and maybe installed), PIR never sent
    h.lpa(&mut card1).download(&h.ac(&o), None, Some(StopAfter::GetBoundProfilePackage)).await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED);
    // the same card retries but is killed after authenticateClient ...
    h.lpa(&mut card1).download(&h.ac(&o), None, Some(StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED, "a retry must not downgrade to reserved");
    // ... and the session times out
    age_sessions(&h);
    inventory::expire_sessions(&h.db, 1800).unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED);
    assert_eq!(h.order_row(o.id).downloads, 1);
    // another card gets the other profile, never the delivered one
    let mut card2 = h.card(2);
    match h.lpa(&mut card2).download(&h.ac(&o), None, None).await.unwrap() {
        DownloadOutcome::Installed { iccid, .. } => assert_eq!(iccid, iccids[1]),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn cancel_after_bpp_keeps_profile_downloaded() {
    let h = Harness::new("rr-cancel");
    let iccids = h.import(1, 10);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::GetBoundProfilePackage)).await.unwrap();
    let tid = latest_tid(&h);
    // the eUICC still has the session (BPP not loaded): signed cancel
    let csr = card.es10(&tlv::tlv_parts(0xBF41, &[&tlv::tlv(0x80, &hex::decode(&tid).unwrap()), &tlv::tlv(0x81, &[0])])).unwrap();
    let r = h.post("cancelSession", json!({"transactionId": tid, "cancelSessionResponse": rsp_server::es9p::b64_encode(&csr)})).await;
    assert_eq!(r.body.unwrap()["header"]["functionExecutionStatus"]["status"], "Executed-Success");
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED, "only a PIR or an admin may release a delivered profile");
}

#[tokio::test]
async fn notifications_cannot_move_unbound_or_foreign_profiles() {
    let h = Harness::new("rr-foreign");
    let iccids = h.import(2, 20);
    // an attacker card claims to hold our still-available profile and deletes it
    let mut attacker = h.card(9);
    for iccid in &iccids {
        attacker.state.profiles.push(veuicc::card::CardProfile {
            iccid: iccid.clone(),
            aid: format!("A0000005591010FFFFFFFF89000{:05}", attacker.state.profiles.len()),
            enabled: false,
            name: "x".into(),
            spn: "x".into(),
            nickname: None,
            profile_class: 2,
            notifications: vec![(0x10, ADDR.into()), (0x40, ADDR.into())],
            upp_sha256: String::new(),
        });
    }
    attacker.delete(&iccids[0]).unwrap();
    h.lpa(&mut attacker).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE, "unbound inventory must not move");
    assert_eq!(h.notification_count("signature_ok=1 AND flags LIKE '%unbound%'"), 1);

    // the legitimate owner installs the second profile; the attacker can't touch it
    let o = h.order(OrderKind::Single, &iccids[1..]);
    let mut owner = h.card(1);
    h.lpa(&mut owner).download(&h.ac(&o), None, None).await.unwrap();
    h.lpa(&mut owner).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[1]), state::INSTALLED);
    attacker.enable(&iccids[1]).unwrap();
    h.lpa(&mut attacker).process_notifications().await.unwrap();
    let p = h.profile(&iccids[1]);
    assert_eq!((p.state.as_str(), p.eid.as_deref()), (state::INSTALLED, Some(owner.state.eid.as_str())));
    assert_eq!(h.notification_count("flags LIKE '%eid_conflict%'"), 1);
}

#[tokio::test]
async fn reordered_notifications_do_not_regress_state() {
    let h = Harness::new("rr-order");
    let iccids = h.import(1, 30);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // PIR seq 1
    card.enable(&iccids[0]).unwrap(); // seq 2
    assert_eq!(h.post("handleNotification", post_notification(&card, 1)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::ENABLED);
    // the older PIR arrives late
    assert_eq!(h.post("handleNotification", post_notification(&card, 0)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::ENABLED, "an older PIR must not turn enabled back into installed");
    assert_eq!(h.notification_count("flags LIKE '%stale%'"), 1);
}

#[tokio::test]
async fn error_pir_of_superseded_session_does_not_release() {
    let h = Harness::new("rr-superseded");
    let iccids = h.import(2, 40);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    card.fail_next_install = Some(10);
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // PIR #1: error
    assert!(matches!(out, DownloadOutcome::InstallFailed { .. }));
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // retry: same profile, PIR #2: success
    assert!(matches!(out, DownloadOutcome::Installed { ref iccid, .. } if iccid == &iccids[0]), "{out:?}");
    // only the old error PIR arrives
    assert_eq!(h.post("handleNotification", post_notification(&card, 0)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED, "must not become available");
    assert_eq!(h.order_row(o.id).downloads, 1);
    assert_eq!(h.post("handleNotification", post_notification(&card, 1)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);
}

#[tokio::test]
async fn confirmation_code_lockout() {
    let h = Harness::new("rr-cc");
    let iccids = h.import(1, 50);
    let o = h.order_with(OrderKind::Single, &iccids, |s| s.confirmation_code = Some("2468".into()));
    let mut card = h.card(1);
    for i in 0..3 {
        let e = h.lpa(&mut card).download(&h.ac(&o), Some("0000"), None).await.unwrap_err();
        let expect = if i < 2 { "3.8" } else { "6.4" };
        assert_eq!(server_error(&e), Some(("8.2.7".into(), expect.into())), "attempt {i}");
        assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE, "nothing stays reserved");
    }
    // locked even with the right code
    let e = h.lpa(&mut card).download(&h.ac(&o), Some("2468"), None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.7".into(), "6.4".into())));
    assert_eq!(h.order_row(o.id).downloads, 0);
}

#[tokio::test]
async fn euicc_chain_must_pass_through_a_valid_eum() {
    use rsp_crypto::x509build::{self as x, CertParams, Name};
    use rsp_crypto::SigningKey;
    let h = Harness::new("rr-chain");
    let iccids = h.import(1, 60);
    let o = h.order(OrderKind::Single, &iccids);
    let ci_ski = x::key_id(&h.pki.ci.key.public_point());
    let ci_subject = x::subject_der(&h.pki.ci.cert);
    let eid = veuicc::pki::make_eid(&h.pki.iin, "0000000000000000000999");
    let euicc_like = |issuer_key: &SigningKey, issuer_ski: &[u8], issuer: Vec<u8>| {
        let key = SigningKey::random();
        let cert = x::build(
            &CertParams {
                serial: vec![0x42],
                issuer,
                subject: Name(vec![(x::O, "evil".into()), (x::SERIAL, eid.clone())]),
                not_before: 0,
                not_after: x::FOREVER,
                public_point: key.public_point(),
                extensions: vec![
                    x::ext_aki(issuer_ski),
                    x::ext_ski(&x::key_id(&key.public_point())),
                    x::ext_key_usage(x::KU_DIGITAL_SIGNATURE),
                    x::ext_policies(&[rsp_crypto::cert::oid::RSP_ROLE_EUICC]),
                ],
            },
            issuer_key,
        );
        veuicc::pki::KeyCert { key, cert }
    };
    // 1. a leaf signed directly by the CI, sent with the genuine EUM certificate
    let direct = euicc_like(&h.pki.ci.key, &ci_ski, ci_subject.clone());
    let mut card = veuicc::Card::new(&eid, &direct, &h.pki.eum.cert, std::slice::from_ref(&h.pki.ci.cert));
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.1.3".into(), "6.1".into())), "{e:#}");
    // 2. a forged EUM (not signed by the CI) issuing the eUICC certificate
    let fake_key = SigningKey::random();
    let fake_eum = x::build(
        &CertParams {
            serial: vec![0x43],
            issuer: ci_subject,
            subject: Name(vec![(x::O, "evil EUM".into())]),
            not_before: 0,
            not_after: x::FOREVER,
            public_point: fake_key.public_point(),
            extensions: vec![
                x::ext_aki(&ci_ski),
                x::ext_ski(&x::key_id(&fake_key.public_point())),
                x::ext_key_usage(x::KU_KEY_CERT_SIGN | x::KU_CRL_SIGN),
                x::ext_basic_constraints_ca(Some(0)),
                x::ext_policies(&[rsp_crypto::cert::oid::EUM_VARIANT_NEW]),
                x::ext_permitted_eins(&[&h.pki.iin]),
            ],
        },
        &fake_key, // self-signed instead of CI-signed
    );
    let fake_eum_subject = x::subject_der(&fake_eum);
    let leaf = euicc_like(&fake_key, &x::key_id(&fake_key.public_point()), fake_eum_subject);
    let mut card = veuicc::Card::new(&eid, &leaf, &fake_eum, std::slice::from_ref(&h.pki.ci.cert));
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.1.2".into(), "6.1".into())), "{e:#}");
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
}

#[tokio::test]
async fn far_future_expiry_is_rejected_without_breaking_the_db() {
    let h = Harness::new("rr-expiry");
    let iccids = h.import(1, 70);
    assert!(rsp_server::util::parse_expiry("10000000y").is_err());
    let ids = h.db.with(|c| inventory::resolve_profile_spec(c, rsp_server::tenancy::Scope::All, &iccids[0])).unwrap();
    let spec = inventory::OrderSpec {
        kind: OrderKind::Single,
        profile_ids: ids,
        matching_id: None,
        max_downloads: None,
        bound_eid: None,
        expires_at: Some(i64::MAX / 2),
        confirmation_code: None,
        note: None,
        tenant_order_cap: None,
    };
    assert!(inventory::create_order(&h.db, rsp_server::tenancy::Scope::All, &spec, "test").is_err());
    // the database still works
    let o = h.order(OrderKind::Single, &iccids);
    let s = h.db.with(|c| rsp_server::queries::order_summary(c, o.clone(), ADDR)).unwrap();
    assert_eq!(s.status, "active");
    assert_eq!(rsp_server::util::fmt_time(i64::MAX), format!("@{}", i64::MAX));
}

#[tokio::test]
async fn admin_state_change_of_reserved_profile_returns_the_slot() {
    let h = Harness::new("rr-admin");
    let iccids = h.import(1, 80);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.order_row(o.id).downloads, 1);
    inventory::admin_set_state(&h.db, rsp_server::tenancy::Scope::All, &iccids[0], state::RETIRED, None, false, None, "test").unwrap();
    assert_eq!(h.order_row(o.id).downloads, 0);
}

// ---------------------------------------------------------------- round 2

#[tokio::test]
async fn error_of_one_attempt_keeps_profile_while_another_delivery_is_unresolved() {
    let h = Harness::new("rr2-pending");
    let iccids = h.import(2, 100);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    // attempt A installs, its PIR stays queued; retry B fails on the card
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // PIR #0 success
    card.fail_next_install = Some(10);
    // B is the same profile again (A unconfirmed); the card refuses it as a duplicate,
    // so force a different error to model "B failed before the duplicate check"
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // PIR #1 error
    assert!(matches!(out, DownloadOutcome::InstallFailed { .. }), "{out:?}");
    // B's error arrives first: A may have succeeded, so nothing is released
    assert_eq!(h.post("handleNotification", post_notification(&card, 1)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED);
    assert_eq!(h.order_row(o.id).downloads, 1);
    assert_eq!(h.post("handleNotification", post_notification(&card, 0)).await.status, 204);
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);
}

#[tokio::test]
async fn bundle_binding_is_provisional_until_a_bpp_is_issued() {
    let h = Harness::new("rr2-bind");
    let iccids = h.import(2, 110);
    let o = h.order_with(OrderKind::Bundle, &iccids, |s| s.confirmation_code = Some("1357".into()));
    // a card with the QR code but without the confirmation code
    let mut intruder = h.card(9);
    let e = h.lpa(&mut intruder).download(&h.ac(&o), Some("0000"), None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.7".into(), "3.8".into())));
    assert_eq!(h.order_row(o.id).bound_eid, None, "binding undone: nothing was delivered");
    // the intended card can still use the bundle
    let mut owner = h.card(1);
    assert!(matches!(h.lpa(&mut owner).download(&h.ac(&o), Some("1357"), None).await.unwrap(), DownloadOutcome::Installed { .. }));
    assert_eq!(h.order_row(o.id).bound_eid.as_deref(), Some(owner.state.eid.as_str()));
    // once a BPP was issued the binding is final
    let mut other = h.card(2);
    let e = h.lpa(&mut other).download(&h.ac(&o), Some("1357"), None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.1.1".into(), "3.8".into())));
}

#[tokio::test]
async fn bundle_recovery_works_under_a_download_cap() {
    let h = Harness::new("rr2-cap");
    let iccids = h.import(2, 120);
    let o = h.order_with(OrderKind::Bundle, &iccids, |s| s.max_downloads = Some(1));
    let mut card = h.card(1);
    // the BPP is lost on the way
    h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::GetBoundProfilePackage)).await.unwrap();
    // the retry gets the delivered-but-unconfirmed profile, not a cap error
    match h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap() {
        DownloadOutcome::Installed { iccid, .. } => assert_eq!(iccid, iccids[0]),
        o => panic!("{o:?}"),
    }
}

#[tokio::test]
async fn revocation_cancels_pending_reservations() {
    let h = Harness::new("rr2-revoke");
    let iccids = h.import(1, 130);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::RESERVED);
    inventory::revoke_order(&h.db, rsp_server::tenancy::Scope::All, o.id, "test").unwrap();
    let p = h.profile(&iccids[0]);
    assert_eq!((p.state.as_str(), p.order_id), (state::AVAILABLE, None));
    let active: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM sessions WHERE state IN ('initiated','authenticated','bpp_sent')", [], |r| r.get(0))?)).unwrap();
    assert_eq!(active, 0);
}

#[test]
fn iccids_imported_with_the_old_decoder_are_repaired() {
    let dir = std::env::temp_dir().join(format!("rsp-mig-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    let iccid = "89001012345678901234";
    {
        // a schema-2 database with a row written by the old (nibble-swapping) decoder
        let db = rsp_server::db::Db::open_at_version(&path, 2).unwrap();
        let upp = rsp_asn1::saip::synthetic_upp(iccid, "t", 1, 10);
        db.with(|c| {
            c.execute("INSERT INTO profiles(iccid, upp, state, created_at, updated_at) VALUES ('98000121436587092143', ?1, 'available', 0, 0)", [upp])?;
            Ok(())
        })
        .unwrap();
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    let p = db.with(|c| rsp_server::db::get_profile_by_iccid(c, rsp_server::tenancy::Scope::All, iccid)).unwrap();
    assert!(p.is_some(), "ICCID repaired from the UPP header on upgrade");
    assert_eq!(p.unwrap().tenant_id, rsp_server::tenancy::DEFAULT_TENANT);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn web_config_rejects_userinfo_and_remote_plain_http() {
    let hash = rsp_server::web::hash_password("correct horse", 1000);
    let base = |up: &str| -> rsp_server::config::WebConfig {
        toml::from_str(&format!(
            "upstream = \"{up}\"\nupstream_token = \"0123456789abcdef0123\"\n[[users]]\nname = \"alice\"\npassword_hash = \"{hash}\"\n"
        ))
        .unwrap()
    };
    let mut placeholder = base("https://rsp.internal:8081");
    placeholder.users[0].password_hash = "pbkdf2-sha256$600000$REPLACE$REPLACE".into();
    assert!(placeholder.validate().is_err(), "the sample's placeholder hash is refused");
    assert!(base("http://127.0.0.1:8081").validate().is_ok());
    assert!(base("http://localhost@evil.example:8081").validate().is_err());
    assert!(base("http://evil.example:8081").validate().is_err());
    assert!(base("https://rsp.internal:8081").validate().is_ok());
}

#[cfg(unix)]
#[test]
fn world_readable_token_files_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let p = std::env::temp_dir().join(format!("rsp-token-{}", std::process::id()));
    std::fs::write(&p, "0123456789abcdef0123\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(rsp_server::config::read_secret_file(&p).is_err());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(rsp_server::config::read_secret_file(&p).unwrap(), "0123456789abcdef0123");
    let _ = std::fs::remove_file(&p);
}

// ---------------------------------------------------------------- round 2 (Gemini)

#[tokio::test]
async fn reserved_profiles_cannot_be_drained_by_notifications() {
    let h = Harness::new("rr3-drain");
    let iccids = h.import(1, 140);
    let o = h.order_with(OrderKind::Pool, &iccids, |s| s.confirmation_code = Some("8642".into()));
    // a card with the QR code but not the confirmation code gets to `reserved` ...
    let mut attacker = h.card(9);
    // (the code is only checked at getBoundProfilePackage, so any value gets this far)
    h.lpa(&mut attacker).download(&h.ac(&o), Some("0000"), Some(StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::RESERVED);
    // ... and sends a signed delete for the ICCID it learned from the metadata
    attacker.state.profiles.push(veuicc::card::CardProfile {
        iccid: iccids[0].clone(),
        aid: "A0000005591010FFFFFFFF8900009900".into(),
        enabled: false,
        name: "x".into(),
        spn: "x".into(),
        nickname: None,
        profile_class: 2,
        notifications: vec![(0x10, ADDR.into())],
        upp_sha256: String::new(),
    });
    attacker.delete(&iccids[0]).unwrap();
    h.lpa(&mut attacker).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::RESERVED, "no BPP was issued: nothing to apply");
    assert_eq!(h.notification_count("flags LIKE '%not_downloaded%'"), 1);
    // and the reservation expires normally
    age_sessions(&h);
    inventory::expire_sessions(&h.db, 1800).unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
}

#[tokio::test]
async fn success_pir_wins_over_a_later_duplicate_failure() {
    let h = Harness::new("rr3-dup");
    let iccids = h.import(1, 150);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // PIR #0 success (seq 1)
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap(); // retry: already exists (seq 2)
    assert!(matches!(out, DownloadOutcome::InstallFailed { error_reason: 9, .. }));
    // the duplicate error arrives first ...
    assert_eq!(h.post("handleNotification", post_notification(&card, 1)).await.status, 204);
    // ... then the original success, with a lower sequence number
    assert_eq!(h.post("handleNotification", post_notification(&card, 0)).await.status, 204);
    let p = h.profile(&iccids[0]);
    assert_eq!((p.state.as_str(), p.eid.as_deref()), (state::INSTALLED, Some(card.state.eid.as_str())));
}

#[test]
fn ipv6_clients_share_a_slash64_budget() {
    let l = rsp_server::ratelimit::FailureLimiter::new(2);
    assert!(l.try_acquire("2001:db8:1:2::1".parse().unwrap()).is_some());
    assert!(l.try_acquire("2001:db8:1:2::ffff".parse().unwrap()).is_some());
    assert!(l.try_acquire("2001:db8:1:2:abcd::9".parse().unwrap()).is_none());
    assert!(l.try_acquire("2001:db8:1:3::1".parse().unwrap()).is_some());
}
