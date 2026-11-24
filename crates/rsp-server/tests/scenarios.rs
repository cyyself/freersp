//! End-to-end scenarios (spec §10.2) with the virtual eUICC, in process.

mod common;

use common::*;
use rsp_server::config::{Protection, SegmentationConfig};
use rsp_server::db::state;
use rsp_server::inventory::{self, OrderKind};
use serde_json::json;
use veuicc::lpa::{DownloadOutcome, StopAfter};

#[tokio::test]
async fn single_download_and_lifecycle_notifications() {
    let h = Harness::new("single");
    let iccids = h.import(1, 1);
    let iccid = &iccids[0];
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();

    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert_eq!(out, DownloadOutcome::Installed { iccid: iccid.clone(), seq: 1 });
    // BPP sent, PIR not yet delivered
    assert_eq!(h.state_of(iccid), state::DOWNLOADED);
    assert_eq!(h.profile(iccid).eid.as_deref(), Some(eid.as_str()));
    // metadata requested all four notifications to us
    let ops: Vec<u8> = card.notification_config(iccid).iter().map(|n| n.operation).collect();
    assert_eq!(ops, vec![0x80, 0x40, 0x20, 0x10]);
    assert!(card.notification_config(iccid).iter().all(|n| n.address == ADDR));
    assert_eq!(card.profile(iccid).unwrap().spn, "Test SPN");
    assert_eq!(card.profile(iccid).unwrap().name, "Test 1");

    // PIR
    assert_eq!(h.lpa(&mut card).process_notifications().await.unwrap(), vec![1]);
    assert_eq!(h.state_of(iccid), state::INSTALLED);
    assert_eq!(h.notification_count("kind='pir' AND signature_ok=1 AND final_result='success'"), 1);

    // enable / disable / delete, each confirmed by a signed notification
    assert_eq!(card.enable(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(iccid), state::ENABLED);
    assert_eq!(card.disable(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(iccid), state::DISABLED);
    assert_eq!(card.delete(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    let p = h.profile(iccid);
    assert_eq!(p.state, state::DELETED);
    assert_eq!(p.eid, None);
    assert_eq!(h.notification_count(&format!("kind='other' AND signature_ok=1 AND eid='{eid}'")), 3);

    // a deleted profile is never handed out again automatically
    let mut card2 = h.card(2);
    let e = h.lpa(&mut card2).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2".into(), "3.7".into())));
    // ... until an admin recycles it
    inventory::admin_set_state(&h.db, rsp_server::tenancy::Scope::All, iccid, state::AVAILABLE, None, false, None, "test").unwrap();
    assert_eq!(h.profile(iccid).order_id, None, "recycling detaches from the old order");
}

#[tokio::test]
async fn notifications_are_idempotent_and_unknown_ones_are_kept() {
    let h = Harness::new("idem");
    let iccids = h.import(1, 10);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    let pir = card.state.notifications[0].der.clone();
    let body = json!({"pendingNotification": rsp_server::es9p::b64_encode(&hex::decode(&pir).unwrap())});
    for _ in 0..3 {
        let r = h.post("handleNotification", body.clone()).await;
        assert_eq!(r.status, 204);
        assert!(r.body.is_none(), "204 with an empty body");
    }
    assert_eq!(h.notification_count("kind='pir'"), 1, "processed once by (EID, seqNumber)");
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);

    // a notification for an ICCID we don't know: stored + flagged, never rejected
    let mut other = h.card(9);
    other.state.profiles.push(veuicc::card::CardProfile {
        iccid: "8999999999999999999".into(),
        aid: "A0000005591010FFFFFFFF8900009900".into(),
        enabled: false,
        name: "foreign".into(),
        spn: "x".into(),
        nickname: None,
        profile_class: 2,
        notifications: vec![(0x40, ADDR.into())],
        upp_sha256: String::new(),
    });
    other.enable("8999999999999999999").unwrap();
    h.lpa(&mut other).process_notifications().await.unwrap();
    assert_eq!(h.notification_count("iccid='8999999999999999999' AND signature_ok=1 AND flags LIKE '%unknown_iccid%'"), 1);

    // a PIR for an unknown session still gets 204
    let mut bad = hex::decode(&pir).unwrap();
    let n = bad.len();
    bad[n - 1] ^= 0xFF; // corrupt the signature
    let r = h.post("handleNotification", json!({"pendingNotification": rsp_server::es9p::b64_encode(&bad)})).await;
    assert_eq!(r.status, 204);
    assert_eq!(h.notification_count("kind='pir' AND signature_ok=0 AND flags LIKE '%bad_signature%'"), 1);

    // malformed input is rejected with an SGP.22 error
    let r = h.post("handleNotification", json!({"pendingNotification": "AAAA"})).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body.unwrap()["header"]["functionExecutionStatus"]["status"], "Failed");
}

#[tokio::test]
async fn pool_gives_each_euicc_its_own_profile() {
    let h = Harness::new("pool");
    let iccids = h.import(3, 20);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut got = Vec::new();
    for n in 1..=3 {
        let mut card = h.card(n);
        match h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap() {
            DownloadOutcome::Installed { iccid, .. } => got.push(iccid),
            other => panic!("{other:?}"),
        }
        h.lpa(&mut card).process_notifications().await.unwrap();
    }
    assert_eq!(got, iccids, "in position order, all different");
    for i in &iccids {
        assert_eq!(h.state_of(i), state::INSTALLED);
    }
    let mut card4 = h.card(4);
    let e = h.lpa(&mut card4).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2".into(), "3.7".into())), "pool exhausted");
    assert_eq!(h.order_row(o.id).downloads, 3);
}

#[tokio::test]
async fn pool_repeat_download_gets_same_unfinished_profile() {
    let h = Harness::new("poolrepeat");
    let iccids = h.import(2, 30);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    // stops after getBoundProfilePackage: profile is `downloaded`
    assert_eq!(h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::GetBoundProfilePackage)).await.unwrap(), DownloadOutcome::Stopped);
    assert_eq!(h.state_of(&iccids[0]), state::DOWNLOADED);
    // same EID again: the same profile, not a new one
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::Installed { ref iccid, .. } if iccid == &iccids[0]), "{out:?}");
    assert_eq!(h.state_of(&iccids[1]), state::AVAILABLE);
    assert_eq!(h.order_row(o.id).downloads, 1);
}

#[tokio::test]
async fn bundle_same_euicc_gets_all_profiles_others_refused() {
    let h = Harness::new("bundle");
    let iccids = h.import(3, 40);
    let o = h.order(OrderKind::Bundle, &iccids);
    assert_eq!(o.max_downloads, Some(3));
    let mut card = h.card(1);
    let mut got = Vec::new();
    // like `for i in 1 2 3; do lpac profile download -a "$AC"; done` (no notifications in between)
    for _ in 0..3 {
        match h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap() {
            DownloadOutcome::Installed { iccid, .. } => got.push(iccid),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(got, iccids);
    assert_eq!(h.order_row(o.id).bound_eid.as_deref(), Some(card.state.eid.as_str()));
    // another card is refused
    let mut card2 = h.card(2);
    let e = h.lpa(&mut card2).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.1.1".into(), "3.8".into())));
    // a fourth download by the bound card: no new profile; an unconfirmed one
    // (no PIR yet) is offered again for recovery, which this eUICC refuses as
    // already installed
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::InstallFailed { error_reason: 9, .. }), "{out:?}");
    assert_eq!(h.order_row(o.id).downloads, 3, "a recovery retry consumes nothing");
    h.lpa(&mut card).process_notifications().await.unwrap();
    // with all PIRs in, nothing is left to offer
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2".into(), "3.7".into())));
    for i in &iccids {
        assert_eq!(h.state_of(i), state::INSTALLED);
        assert!(card.profile(i).is_some());
    }
}

#[tokio::test]
async fn retry_after_killed_download_offers_same_profile() {
    let h = Harness::new("retry");
    let iccids = h.import(2, 50);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    // killed right after authenticateClient (no cancelSession)
    assert_eq!(h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::AuthenticateClient)).await.unwrap(), DownloadOutcome::Stopped);
    assert_eq!(h.state_of(&iccids[0]), state::RESERVED);
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::Installed { ref iccid, .. } if iccid == &iccids[0]));
    assert_eq!(h.order_row(o.id).downloads, 1, "a retry does not consume another profile");
    let superseded: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM sessions WHERE state='cancelled' AND error LIKE 'superseded%'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(superseded, 1);

    // single order: retry also works
    let single = h.import(1, 59);
    let o2 = h.order(OrderKind::Single, &single);
    let mut card2 = h.card(2);
    h.lpa(&mut card2).download(&h.ac(&o2), None, Some(StopAfter::AuthenticateClient)).await.unwrap();
    // another EID cannot take the reserved single profile
    let mut card3 = h.card(3);
    assert!(h.lpa(&mut card3).download(&h.ac(&o2), None, None).await.is_err());
    assert!(matches!(h.lpa(&mut card2).download(&h.ac(&o2), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
}

#[tokio::test]
async fn expired_and_revoked_orders_are_refused() {
    let h = Harness::new("expiry");
    let iccids = h.import(2, 60);
    let o = h.order_with(OrderKind::Single, &iccids[..1], |s| s.expires_at = Some(rsp_server::util::now() + 3600));
    // move the expiry into the past
    h.db.with(|c| Ok(c.execute("UPDATE orders SET expires_at = ?1 WHERE id = ?2", rsp_server::params![rsp_server::util::now() - 1, o.id])?)).unwrap();
    let mut card = h.card(1);
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.8.5".into(), "4.10".into())));

    let o2 = h.order(OrderKind::Single, &iccids[1..]);
    inventory::revoke_order(&h.db, rsp_server::tenancy::Scope::All, o2.id, "test").unwrap();
    let e = h.lpa(&mut card).download(&h.ac(&o2), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    assert_eq!(h.state_of(&iccids[1]), state::AVAILABLE);
    assert_eq!(h.profile(&iccids[1]).order_id, None, "revocation releases unused profiles");

    // unknown matching ID
    let e = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$NO-SUCH-CODE"), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
}

#[tokio::test]
async fn bound_eid_and_max_downloads() {
    let h = Harness::new("bound");
    let iccids = h.import(3, 70);
    let card1 = h.card(1);
    let o = h.order_with(OrderKind::Pool, &iccids, |s| {
        s.bound_eid = Some(card1.state.eid.clone());
        s.max_downloads = Some(1);
    });
    let mut card2 = h.card(2);
    let e = h.lpa(&mut card2).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.1.1".into(), "3.8".into())));
    let mut card1 = card1;
    h.lpa(&mut card1).download(&h.ac(&o), None, None).await.unwrap();
    h.lpa(&mut card1).process_notifications().await.unwrap();
    let e = h.lpa(&mut card1).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.8.5".into(), "6.4".into())));
}

#[tokio::test]
async fn confirmation_code() {
    let h = Harness::new("cc");
    let iccids = h.import(1, 80);
    let o = h.order_with(OrderKind::Single, &iccids, |s| s.confirmation_code = Some("1234".into()));
    let ac = h.ac(&o);
    assert!(ac.ends_with("$$1"));
    let mut card = h.card(1);
    let e = h.lpa(&mut card).download(&ac, Some("9999"), None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.7".into(), "3.8".into())));
    // the failed attempt was cancelled: profile is free again
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
    assert_eq!(h.order_row(o.id).downloads, 0);
    let out = h.lpa(&mut card).download(&ac, Some("1234"), None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::Installed { .. }));
}

#[tokio::test]
async fn install_errors_roll_back_or_fail() {
    let h = Harness::new("pirerr");
    let iccids = h.import(2, 90);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    card.fail_next_install = Some(10); // insufficient memory
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::InstallFailed { error_reason: 10, .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
    assert_eq!(h.order_row(o.id).downloads, 0, "counter rolled back");

    // "ICCID already exists": recorded as failed, never handed to someone else
    card.fail_next_install = Some(rsp_asn1::ERROR_REASON_ICCID_ALREADY_EXISTS);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    let p = h.profile(&iccids[0]);
    assert_eq!(p.state, state::FAILED);
    assert_eq!(p.eid.as_deref(), Some(card.state.eid.as_str()));
    let mut card2 = h.card(2);
    match h.lpa(&mut card2).download(&h.ac(&o), None, None).await.unwrap() {
        DownloadOutcome::Installed { iccid, .. } => assert_eq!(iccid, iccids[1]),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn real_duplicate_install_on_same_euicc() {
    let h = Harness::new("dup");
    let iccids = h.import(1, 95);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    // the PIR was not sent; the retry delivers the same ICCID again, which the eUICC refuses
    let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::InstallFailed { error_reason: 9, .. }), "{out:?}");
    // notifications in order: install success first (PIR #1), then the failure (PIR #2)
    h.lpa(&mut card).process_notifications().await.unwrap();
    let p = h.profile(&iccids[0]);
    assert_eq!(p.eid.as_deref(), Some(card.state.eid.as_str()));
    assert_ne!(p.state, state::AVAILABLE);
}

#[tokio::test]
async fn reserved_profiles_are_released_when_sessions_expire() {
    let h = Harness::new("sessexp");
    let iccids = h.import(1, 100);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, Some(StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::RESERVED);
    h.db.with(|c| Ok(c.execute("UPDATE sessions SET updated_at = updated_at - 4000", [])?)).unwrap();
    assert_eq!(inventory::expire_sessions(&h.db, 1800).unwrap(), 1);
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
    assert_eq!(h.order_row(o.id).downloads, 0);
    let keys: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM sessions WHERE smdp_ot_sk IS NOT NULL", [], |r| r.get(0))?)).unwrap();
    assert_eq!(keys, 0);
}

#[tokio::test]
async fn ephemeral_keys_wiped_when_session_ends() {
    let h = Harness::new("wipe");
    let iccids = h.import(1, 110);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    let keys = |h: &Harness| -> i64 { h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM sessions WHERE smdp_ot_sk IS NOT NULL", [], |r| r.get(0))?)).unwrap() };
    assert_eq!(keys(&h), 1, "kept while the BPP may be re-requested");
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(keys(&h), 0);
}

#[tokio::test]
async fn protection_and_segmentation_variants() {
    for (prot, seg) in [
        (Protection::Ppk, SegmentationConfig::Pysim),
        (Protection::SessionKeys, SegmentationConfig::Pysim),
        (Protection::Ppk, SegmentationConfig::PerPe),
        (Protection::SessionKeys, SegmentationConfig::PerPe),
    ] {
        let h = Harness::with("variants", Options { protection: prot, segmentation: seg, ..Default::default() });
        let iccids = h.import(1, 120);
        let o = h.order(OrderKind::Single, &iccids);
        let mut card = h.card(1);
        let out = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
        assert!(matches!(out, DownloadOutcome::Installed { .. }), "{prot:?}/{seg:?}: {out:?}");
        let upp = rsp_asn1::saip::synthetic_upp(&iccids[0], "test", 6, 1200);
        assert_eq!(card.profile(&iccids[0]).unwrap().upp_sha256, hex::encode(rsp_crypto::sha256(&[&upp])), "UPP arrives intact");
    }
}

#[tokio::test]
async fn protocol_checks() {
    let h = Harness::with("proto", Options { auth_failures_per_minute: 3, ..Default::default() });
    // wrong SM-DP+ address
    let r = h.post("initiateAuthentication", json!({"smdpAddress": "other.example.com", "euiccChallenge": "AAAAAAAAAAAAAAAAAAAAAA==", "euiccInfo1": ""})).await;
    let st = &r.body.unwrap()["header"]["functionExecutionStatus"];
    assert_eq!(st["statusCodeData"]["subjectCode"], "8.8.1");
    // unknown transaction
    let r = h.post("getBoundProfilePackage", json!({"transactionId": "00112233445566778899AABBCCDDEEFF", "prepareDownloadResponse": "vyGAAA=="})).await;
    let st = &r.body.unwrap()["header"]["functionExecutionStatus"];
    assert_eq!(st["status"], "Failed");
    // header checks
    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri("/gsma/rsp2/es9plus/initiateAuthentication")
        .header("content-type", "application/json")
        .header("x-admin-protocol", "gsma/rsp/v3.0.0")
        .body(axum::body::Body::from("{}"))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo::<std::net::SocketAddr>("192.0.2.1:1".parse().unwrap()));
    let resp = tower::ServiceExt::oneshot(h.router.clone(), req).await.unwrap();
    let b = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["header"]["functionExecutionStatus"]["statusCodeData"]["subjectCode"], "1.2.2");
    // oversized body
    let big = "A".repeat(70 * 1024);
    let r = h.post("handleNotification", json!({"pendingNotification": big})).await;
    assert_eq!(r.body.unwrap()["header"]["functionExecutionStatus"]["status"], "Failed");

    // rate limiting of authenticateClient failures (3 per minute here)
    let mut card = h.card(1);
    for _ in 0..3 {
        let e = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$WRONG-CODE"), None, None).await.unwrap_err();
        assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    }
    let iccids = h.import(1, 130);
    let o = h.order(OrderKind::Single, &iccids);
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())), "blocked even with a valid code");
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
}

#[tokio::test]
async fn untrusted_euicc_is_rejected() {
    let h = Harness::new("untrusted");
    let iccids = h.import(1, 140);
    let o = h.order(OrderKind::Single, &iccids);
    // a card from a different PKI that also trusts our CI (so it accepts the server)
    let other = veuicc::pki::Pki::generate(&veuicc::pki::PkiOptions::default());
    let eid = veuicc::pki::make_eid(&other.iin, "0000000000000000000777");
    let mut card = veuicc::new_card(&other, &eid, std::slice::from_ref(&h.pki.ci.cert));
    let e = h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap_err();
    // the eUICC chain is not anchored in a configured CI
    assert!(server_error(&e).is_some(), "{e:#}");
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
}

#[tokio::test]
async fn default_smdp_lookup_for_bound_orders() {
    let h = Harness::with("defaultdp", Options { default_smdp_lookup: true, ..Default::default() });
    let iccids = h.import(1, 150);
    let mut card = h.card(1);
    h.order_with(OrderKind::Single, &iccids, |s| s.bound_eid = Some(card.state.eid.clone()));
    let out = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$"), None, None).await.unwrap();
    assert!(matches!(out, DownloadOutcome::Installed { .. }));
}
