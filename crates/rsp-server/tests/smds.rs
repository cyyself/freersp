//! The built-in SM-DS: pushing an activation code to an EID, event
//! retrieval (ES11) by the eUICC, and the download that follows.

mod common;

use common::*;
use rsp_server::config::Registration;
use rsp_server::db::state;
use rsp_server::inventory::OrderKind;
use rsp_server::tenancy::Scope;
use serde_json::json;
use veuicc::lpa::DownloadOutcome;

fn smds(tag: &str) -> Harness {
    Harness::with(tag, Options { smds: true, ..Default::default() })
}

fn smds_portal(tag: &str) -> Harness {
    Harness::with(tag, Options { smds: true, portal: Some(Registration::Approval), ..Default::default() })
}

fn open_events(h: &Harness, order_id: i64) -> i64 {
    h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM smds_events WHERE order_id=?1 AND deleted_at IS NULL", [order_id], |r| r.get(0))?)).unwrap()
}

#[tokio::test]
async fn a_pushed_profile_is_found_and_downloaded() {
    let h = smds("smds-flow");
    let iccids = h.import(2, 4000);
    let o = h.order(OrderKind::Single, &iccids[..1]);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    // nothing for this eUICC yet
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    // the platform pushes the activation code to the EID (binding the order to it)
    let mut admin = h.admin_client();
    let r = admin.post(&format!("/api/orders/{}/push", o.id), json!({"eid": eid})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(r.body["order"]["pushed_to"], json!(eid));
    assert_eq!(r.body["order"]["bound_eid"], json!(eid));
    assert!(r.body["push"].get("event_id").is_none(), "the matching ID is not repeated as event ID");
    // pushing again changes nothing
    assert_eq!(admin.post(&format!("/api/orders/{}/push", o.id), json!({})).await.status, 200);
    assert_eq!(open_events(&h, o.id), 1);
    // another eUICC finds nothing; this one finds the event: our SM-DP+ and the matching ID
    let mut other = h.card(2);
    assert!(h.lpa(&mut other).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    let events = h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap();
    assert_eq!(events, vec![(o.matching_id.clone(), ADDR.to_string())]);
    // an event ID it does not have is refused
    let e = h.lpa(&mut card).discover(SMDS_ADDR, Some("NOPE")).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.9.5".into(), "3.9".into())));
    assert_eq!(h.lpa(&mut card).discover(SMDS_ADDR, Some(&o.matching_id)).await.unwrap().len(), 1);
    // the download uses the event ID as matching ID
    let ac = format!("LPA:1${}${}", events[0].1, events[0].0);
    assert!(matches!(h.lpa(&mut card).download(&ac, None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);
    // installed: the event is gone
    assert_eq!(open_events(&h, o.id), 0);
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    let reason: String = h.db.with(|c| Ok(c.query_row("SELECT delete_reason FROM smds_events WHERE order_id=?1", [o.id], |r| r.get(0))?)).unwrap();
    assert_eq!(reason, "installed");
    // the retrievals are counted; ES11 requests are logged as such
    let n: i64 = h.db.with(|c| Ok(c.query_row("SELECT retrievals FROM smds_events WHERE order_id=?1", [o.id], |r| r.get(0))?)).unwrap();
    assert_eq!(n, 2);
    let es11: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM es9p_requests WHERE function LIKE 'es11.%'", [], |r| r.get(0))?)).unwrap();
    assert!(es11 >= 8, "{es11}");
}

#[tokio::test]
async fn an_lpa_that_keeps_only_the_address_still_gets_the_push() {
    // lpac's discovery returns the SM-DP+ addresses; it then downloads with an empty matching ID
    let h = smds("smds-lpac");
    let iccids = h.import(2, 4100);
    let o = h.order(OrderKind::Single, &iccids[..1]);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    rsp_server::smds::push(&h.db, Scope::All, o.id, Some(&eid), &pusher(&h, true)).unwrap();
    let mut other = h.card(2);
    // another eUICC with an empty matching ID: no default SM-DP+ lookup here
    let e = h.lpa(&mut other).download(&format!("LPA:1${ADDR}$"), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    assert!(matches!(h.lpa(&mut card).download(&format!("LPA:1${ADDR}$"), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::INSTALLED);
    assert_eq!(open_events(&h, o.id), 0);
}

fn pu(cfg: &rsp_server::config::SmdsConfig, platform: bool) -> rsp_server::smds::Pusher<'_> {
    rsp_server::smds::Pusher { actor: "test", platform, cfg, smdp_address: ADDR }
}

fn pusher(h: &Harness, platform: bool) -> rsp_server::smds::Pusher<'_> {
    rsp_server::smds::Pusher { actor: "test", platform, cfg: &h.cfg.smds, smdp_address: ADDR }
}

#[tokio::test]
async fn pushes_end_with_their_order() {
    let h = smds("smds-end");
    let iccids = h.import(4, 4200);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    let p = pusher(&h, true);
    // revoked
    let o1 = h.order(OrderKind::Single, &iccids[..1]);
    rsp_server::smds::push(&h.db, Scope::All, o1.id, Some(&eid), &p).unwrap();
    rsp_server::inventory::revoke_order(&h.db, Scope::All, o1.id, "test").unwrap();
    assert_eq!(open_events(&h, o1.id), 0);
    // expired: no longer announced (and pruned)
    let o2 = h.order(OrderKind::Single, &iccids[1..2]);
    rsp_server::smds::push(&h.db, Scope::All, o2.id, Some(&eid), &p).unwrap();
    h.db.with(|c| Ok(c.execute("UPDATE orders SET expires_at=1 WHERE id=?1", [o2.id])?)).unwrap();
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    rsp_server::smds::prune(&h.db, 300).unwrap();
    assert_eq!(open_events(&h, o2.id), 0);
    // withdrawn
    let o3 = h.order(OrderKind::Single, &iccids[2..3]);
    rsp_server::smds::push(&h.db, Scope::All, o3.id, Some(&eid), &p).unwrap();
    assert_eq!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().len(), 1);
    let mut admin = h.admin_client();
    assert_eq!(admin.delete(&format!("/api/orders/{}/push", o3.id)).await.body["withdrawn"], json!(1));
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    // an order bound to another EID, or used up, cannot be pushed elsewhere
    let other = h.card(2).state.eid;
    let o4 = h.order_with(OrderKind::Single, &iccids[3..4], |s| s.bound_eid = Some(eid.clone()));
    assert!(rsp_server::smds::push(&h.db, Scope::All, o4.id, Some(&other), &p).unwrap_err().to_string().contains("another EID"));
    assert!(rsp_server::smds::push(&h.db, Scope::All, o4.id, Some("not an eid"), &p).is_err());
}

#[tokio::test]
async fn organisations_push_within_the_platforms_rules() {
    let h = smds_portal("smds-tenant");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let r = a.post(&format!("/portal/api/t/{s}/profiles/import"), json!({"files": [
        {"filename": "a.der", "upp": upp_b64("8900101000000004301", "001010000004301")},
        {"filename": "b.der", "upp": upp_b64("8900101000000004319", "001010000004319")},
    ]})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    // "any" (the default): an activation code created and pushed in one step
    let r = a.post(&format!("/portal/api/t/{s}/orders"), json!({"kind": "single", "profiles": ["8900101000000004301"], "bound_eid": eid, "push": true})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    assert_eq!(r.body["order"]["pushed_to"], json!(eid));
    let oid = r.body["order"]["id"].as_i64().unwrap();
    // the organisation sees its pushes, and the order's
    let r = a.get(&format!("/portal/api/t/{s}/pushes?open=true")).await;
    assert_eq!(r.body["pushes"].as_array().unwrap().len(), 1);
    assert_eq!(a.get(&format!("/portal/api/t/{s}/orders/{oid}")).await.body["pushes"][0]["eid"], json!(eid));
    assert!(!String::from_utf8_lossy(&a.get(&format!("/portal/api/t/{s}/pushes")).await.raw).contains("event_id"));
    // a viewer cannot push
    let k = a.post(&format!("/portal/api/t/{s}/org/api-keys"), json!({"name": "ro", "role": "viewer"})).await;
    let mut v = Http::new(&h.portal);
    v.console_header = false;
    v.bearer = Some(k.body["token"].as_str().unwrap().into());
    assert_eq!(v.post(&format!("/portal/api/t/{s}/orders/{oid}/push"), json!({})).await.status, 403);
    // another organisation sees none of it
    let (mut b, sb) = h.tenant_owner("bob@example.com", "Org B").await;
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/pushes")).await.body["pushes"], json!([]));
    assert_eq!(b.post(&format!("/portal/api/t/{sb}/orders/{oid}/push"), json!({})).await.status, 404);

    // "known": only eUICCs a profile of the organisation was installed on
    let mut cfg = (*h.cfg).clone();
    cfg.smds.tenant_push = rsp_server::smds::policy::KNOWN.into();
    let tid = h.db.with(|c| rsp_server::tenancy::find_tenant(c, &s)).unwrap().id;
    let o2 = h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tid), "8900101000000004319")).unwrap().unwrap().id;
    let spec = rsp_server::inventory::OrderSpec {
        kind: OrderKind::Single,
        profile_ids: vec![o2],
        matching_id: None,
        max_downloads: None,
        bound_eid: None,
        expires_at: None,
        confirmation_code: None,
        note: None,
        tenant_order_cap: None,
    };
    let order2 = rsp_server::inventory::create_order(&h.db, Scope::Tenant(tid), &spec, "test").unwrap();
    let e = rsp_server::smds::push(&h.db, Scope::Tenant(tid), order2.id, Some(&eid), &pu(&cfg.smds, false)).unwrap_err();
    assert!(e.to_string().contains("only to eUICCs"), "{e}");
    // ... once its first profile is installed there, the second can be pushed
    let events = h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap();
    h.lpa(&mut card).download(&format!("LPA:1${}${}", events[0].1, events[0].0), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    rsp_server::smds::push(&h.db, Scope::Tenant(tid), order2.id, Some(&eid), &pu(&cfg.smds, false)).unwrap();
    // the platform pushes anywhere; "none" stops organisations
    cfg.smds.tenant_push = rsp_server::smds::policy::NONE.into();
    rsp_server::smds::withdraw(&h.db, Scope::Tenant(tid), order2.id, "test").unwrap();
    assert!(rsp_server::smds::push(&h.db, Scope::Tenant(tid), order2.id, None, &pu(&cfg.smds, false)).unwrap_err().to_string().contains("not enabled for organisations"));
    rsp_server::smds::push(&h.db, Scope::All, order2.id, None, &pu(&cfg.smds, true)).unwrap();
    // limits: open pushes and pushes per hour
    cfg.smds.tenant_push = rsp_server::smds::policy::ANY.into();
    rsp_server::smds::withdraw(&h.db, Scope::Tenant(tid), order2.id, "test").unwrap();
    cfg.smds.max_open_events_per_tenant = 0;
    assert!(rsp_server::smds::push(&h.db, Scope::Tenant(tid), order2.id, None, &pu(&cfg.smds, false)).unwrap_err().to_string().contains("open pushes"));
    cfg.smds.max_open_events_per_tenant = 10;
    cfg.smds.pushes_per_hour = 2;
    assert!(rsp_server::smds::push(&h.db, Scope::Tenant(tid), order2.id, None, &pu(&cfg.smds, false)).unwrap_err().to_string().contains("last hour"));
}

#[tokio::test]
async fn the_smds_is_only_there_when_enabled() {
    let h = Harness::new("smds-off");
    let mut card = h.card(1);
    // without it, the SM-DS address is not ours
    let e = h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.8.1".into(), "3.8".into())));
    let iccids = h.import(1, 4400);
    let o = h.order(OrderKind::Single, &iccids);
    assert!(rsp_server::smds::push(&h.db, Scope::All, o.id, Some(&card.state.eid), &pusher(&h, true)).unwrap_err().to_string().contains("not enabled"));
    // an SM-DS address with the SM-DP+'s host name is refused, whatever the port
    let mut cfg = (*h.cfg).clone();
    cfg.smds.enabled = true;
    cfg.smds.address = ADDR.to_ascii_uppercase();
    assert!(cfg.validate().unwrap_err().to_string().contains("host name other than smdp_address"));
    cfg.smds.address = format!("{}:8443", rsp_server::serve::host_of(ADDR));
    assert!(cfg.validate().unwrap_err().to_string().contains("host name other than smdp_address"));
}

#[tokio::test]
async fn an_address_only_download_takes_a_push_only_when_unambiguous() {
    let h = Harness::with("smds-ambiguous", Options { smds: true, default_smdp_lookup: true, ..Default::default() });
    let iccids = h.import(4, 4500);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    let p = pusher(&h, true);
    let o1 = h.order(OrderKind::Single, &iccids[..1]);
    let o2 = h.order(OrderKind::Single, &iccids[1..2]);
    rsp_server::smds::push(&h.db, Scope::All, o1.id, Some(&eid), &p).unwrap();
    rsp_server::smds::push(&h.db, Scope::All, o2.id, Some(&eid), &p).unwrap();
    // two pushes: which one the user followed is not known without the event ID
    let e = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$"), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    assert!(e.to_string().contains("event ID"), "{e}");
    assert!(matches!(h.lpa(&mut card).download(&format!("LPA:1${ADDR}${}", o2.matching_id), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    // one push left whose code is locked (too many wrong confirmation codes):
    // refused, and not replaced by another order bound to the EID (the default lookup)
    h.db.with(|c| Ok(c.execute("UPDATE orders SET confirmation_code_hash='x', cc_failures=99 WHERE id=?1", [o1.id])?)).unwrap();
    let bound = h.order_with(OrderKind::Single, &iccids[2..3], |s| s.bound_eid = Some(eid.clone()));
    let e = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$"), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    assert_eq!(h.state_of(&iccids[2]), state::AVAILABLE);
    // a push whose order has nothing left (its profile retired) has ended: it is
    // neither announced nor in the way
    rsp_server::inventory::admin_set_state(&h.db, Scope::All, &iccids[0], state::RETIRED, None, false, None, "test").unwrap();
    assert_eq!(open_events(&h, o1.id), 0);
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
    rsp_server::inventory::revoke_order(&h.db, Scope::All, bound.id, "test").unwrap();
    // without the SM-DS, pushes left in the database name nothing
    let o4 = h.order(OrderKind::Single, &iccids[3..4]);
    rsp_server::smds::push(&h.db, Scope::All, o4.id, Some(&eid), &p).unwrap();
    let r = h.db.tx(|tx| rsp_server::inventory::resolve_and_reserve(tx, &eid, None, false, false, None, 3, "00"));
    assert!(r.is_err());
    // an event whose order no longer is bound to the EID is not announced
    h.db.with(|c| Ok(c.execute("UPDATE orders SET bound_eid=NULL WHERE id=?1", [o4.id])?)).unwrap();
    assert!(h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap().is_empty());
}

#[tokio::test]
async fn an_installation_of_a_retired_profile_ends_its_push() {
    let h = smds("smds-retired");
    let iccids = h.import(1, 4600);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    rsp_server::smds::push(&h.db, Scope::All, o.id, Some(&eid), &pusher(&h, true)).unwrap();
    // the BPP is sent; the profile is retired before its PIR arrives: the order
    // has nothing left, so its push ends (and stays ended with the PIR)
    h.lpa(&mut card).download(&format!("LPA:1${ADDR}${}", o.matching_id), None, None).await.unwrap();
    rsp_server::inventory::admin_set_state(&h.db, Scope::All, &iccids[0], state::RETIRED, None, false, None, "test").unwrap();
    assert_eq!(open_events(&h, o.id), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(open_events(&h, o.id), 0);
}

#[tokio::test]
async fn a_pushed_bundle_stays_announced_until_its_last_profile() {
    let h = smds("smds-bundle");
    let iccids = h.import(2, 4700);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    let o = h.order_with(OrderKind::Bundle, &iccids, |s| s.bound_eid = Some(eid.clone()));
    rsp_server::smds::push(&h.db, Scope::All, o.id, None, &pusher(&h, true)).unwrap();
    for n in 0..2 {
        let events = h.lpa(&mut card).discover(SMDS_ADDR, None).await.unwrap();
        assert_eq!(events.len(), 1, "profile {n}");
        h.lpa(&mut card).download(&format!("LPA:1${}${}", events[0].1, events[0].0), None, None).await.unwrap();
        h.lpa(&mut card).process_notifications().await.unwrap();
    }
    assert_eq!((h.state_of(&iccids[0]), h.state_of(&iccids[1])), (state::INSTALLED.into(), state::INSTALLED.into()));
    assert_eq!(open_events(&h, o.id), 0);
    // the enable notification delivered before the PIR: the push still ends
    let iccids = h.import(1, 4800);
    let o2 = h.order(OrderKind::Single, &iccids);
    rsp_server::smds::push(&h.db, Scope::All, o2.id, Some(&eid), &pusher(&h, true)).unwrap();
    h.lpa(&mut card).download(&format!("LPA:1${ADDR}${}", o2.matching_id), None, None).await.unwrap();
    card.enable(&iccids[0]).unwrap();
    card.state.notifications.reverse();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccids[0]), state::ENABLED);
    assert_eq!(open_events(&h, o2.id), 0);
}

#[test]
fn smds_paths_follow_the_config_file() {
    let dir = std::env::temp_dir().join(format!("rsp-smds-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("config.toml");
    std::fs::write(&f, "[pki]\n[[pki.ds_credentials]]\nname = \"ds\"\ndsauth_cert = \"certs/ds.der\"\ndsauth_key = \"certs/ds.pem\"\n[smds]\ntls_cert = \"certs/tls.pem\"\ntls_key = \"certs/tls.key\"\n").unwrap();
    let cfg = rsp_server::Config::load(&f).unwrap();
    assert_eq!(cfg.pki.ds_credentials[0].dsauth_cert, dir.join("certs/ds.der"));
    assert_eq!(cfg.smds.tls_key.as_deref(), Some(dir.join("certs/tls.key").as_path()));
    let _ = std::fs::remove_dir_all(&dir);
}
