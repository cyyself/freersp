//! The test eSIM page: anyone makes a test eSIM from a platform template,
//! with given or random ICCID, IMSI, Ki and OPc, and downloads it from the
//! SM-DP+'s address or one of the page's own; everything it makes is in its
//! own database, and deleted when the activation code expires.

mod common;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use common::*;
use http_body_util::BodyExt;
use rsp_asn1::{build, tlv};
use rsp_server::config::DemoConfig;
use rsp_server::db::{state, Db};
use rsp_server::tenancy::{self, Scope, DEFAULT_TENANT};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;
use veuicc::lpa::{DownloadOutcome, StopAfter};

const KI: &str = "465B5CE8B199B49FAA5F0A2EE238A6BC";
const OPC: &str = "53C15671C60A4B731C55B4A441C0BDE2";

fn demo(tag: &str, d: DemoConfig) -> Harness {
    let h = Harness::with(tag, Options { demo: Some(DemoConfig { templates: vec!["Demo LTE".into(), "Other".into()], ..d }), ..Default::default() });
    // the platform's template, in the main database (made after the server
    // started: looked up per request)
    let base = build::sample_base();
    let nt = rsp_server::templates::NewTemplate { name: "Demo LTE".into(), settings: Default::default(), shared: false };
    rsp_server::templates::create(&h.db, DEFAULT_TENANT, &nt, &base, None, 1 << 20, None, "test").unwrap();
    h
}

struct Resp {
    status: u16,
    body: Value,
    raw: String,
}

async fn call(h: &Harness, method: &str, path: &str, body: Option<Value>, peer: &str, header: bool) -> Resp {
    call_on(h.portal.clone(), method, path, body, peer, header).await
}

async fn call_on(router: axum::Router, method: &str, path: &str, body: Option<Value>, peer: &str, header: bool) -> Resp {
    let mut b = Request::builder().method(method).uri(path);
    if header {
        b = b.header("x-rsp-demo", "1");
    }
    let body = match body {
        Some(v) => {
            // (as browsers send it)
            let v = v.to_string();
            b = b.header("content-type", "application/json").header("content-length", v.len());
            Body::from(v)
        }
        None => Body::empty(),
    };
    let mut req = b.body(body).unwrap();
    req.extensions_mut().insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    assert_eq!(resp.headers().get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
    let raw = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    Resp { status, body: serde_json::from_slice(&raw).unwrap_or(Value::Null), raw: String::from_utf8_lossy(&raw).to_string() }
}

const PEER: &str = "198.51.100.7:5000";

async fn make(h: &Harness, body: Value) -> Resp {
    call(h, "POST", "/demo/profiles", Some(body), PEER, true).await
}

async fn status(h: &Harness, code: &str) -> Resp {
    call(h, "POST", "/demo/status", Some(json!({"code": code})), PEER, true).await
}

/// The page's own database.
fn ddb(h: &Harness) -> Arc<Db> {
    h.demo.as_ref().unwrap().demo_db().clone()
}

/// Let every demo activation code expire (as if its lifetime had passed).
fn expire_all(h: &Harness) {
    ddb(h).with(|c| Ok(c.execute("UPDATE orders SET expires_at = ?1", [rsp_server::util::now() - 1])?)).unwrap();
}

fn count_in(db: &Db, sql: &str) -> i64 {
    db.with(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

/// In the demo database.
fn dcount(h: &Harness, sql: &str) -> i64 {
    count_in(&ddb(h), sql)
}

fn demo_profile(h: &Harness, iccid: &str) -> rsp_server::db::Profile {
    ddb(h).with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(DEFAULT_TENANT), iccid)).unwrap().unwrap()
}

#[tokio::test]
async fn a_random_profile_downloads_and_is_deleted_later() {
    let h = demo("demo-flow", DemoConfig::default());
    let c = call(&h, "GET", "/demo/config", None, PEER, false).await;
    assert_eq!(c.status, 200);
    // only the templates that exist; the page's own SM-DP+ address
    assert_eq!(c.body["templates"].as_array().unwrap().len(), 1);
    assert_eq!((c.body["templates"][0]["name"].clone(), c.body["smdp_address"].clone()), (json!("Demo LTE"), json!(DEMO_ADDR)));
    assert_eq!(c.body["allowed_imsi_prefixes"], json!(["001", "999"]));

    let r = make(&h, json!({})).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    let b = &r.body;
    let (iccid, imsi) = (b["iccid"].as_str().unwrap().to_string(), b["imsi"].as_str().unwrap().to_string());
    assert!(iccid.len() == 19 && iccid.starts_with("8999"), "{iccid}");
    assert_eq!(rsp_server::demo::luhn_digit(&iccid[..18]), iccid.chars().last().unwrap());
    assert!(imsi.len() == 15 && imsi.starts_with("00101"), "{imsi}");
    assert_eq!(b["generated"], json!(["iccid", "imsi", "ki", "opc"]));
    let (ki, opc) = (b["ki"].as_str().unwrap().to_string(), b["opc"].as_str().unwrap().to_string());
    assert!(ki.len() == 32 && opc.len() == 32 && ki != opc);
    let ac = b["activation_code"].as_str().unwrap().to_string();
    let mid = b["matching_id"].as_str().unwrap().to_string();
    assert_eq!(ac, format!("LPA:1${DEMO_ADDR}${mid}"));
    // the matching ID: SHA-256, 64 upper-case hex digits
    assert!(mid.len() == 64 && mid.bytes().all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(&c)), "{mid}");
    assert!(b["qr_svg"].as_str().unwrap().contains("<svg"));
    assert!(b["expires_at"].as_str().unwrap().ends_with('Z'));

    // the profile and its code are in the demo database only
    let p = demo_profile(&h, &iccid);
    assert_eq!(p.imsi.as_deref(), Some(imsi.as_str()));
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM profiles") + count_in(&h.db, "SELECT count(*) FROM orders"), 0);
    // its UPP (encrypted with the master key, a data key of the demo database's own) holds the keys shown
    assert_eq!(dcount(&h, "SELECT count(*) FROM tenants WHERE dek_wrapped IS NOT NULL"), 1);
    let ddb = ddb(&h);
    let upp = ddb.with(|c| ddb.keys.read_upp(c, p.id)).unwrap();
    for (_, k, o) in build::aka_values(&upp).unwrap() {
        assert_eq!((hex::encode_upper(k), hex::encode_upper(o)), (ki.clone(), opc.clone()));
    }
    // ... and nowhere else: not in an audit log, not in a second look
    for db in [&h.db, &ddb] {
        let events = db
            .with(|c| {
                let mut st = c.prepare("SELECT actor || ' ' || coalesce(detail, '') FROM events")?;
                let rows = st.query_map([], |r| r.get::<_, String>(0))?.collect::<rsp_server::sql::Result<Vec<_>>>()?;
                Ok(rows.join("\n"))
            })
            .unwrap();
        assert!(!events.contains(&ki) && !events.contains(&opc) && !events.to_lowercase().contains(&ki.to_lowercase()), "{events}");
    }
    // the maker's address, on the profile's own entry
    assert_eq!(dcount(&h, &format!("SELECT count(*) FROM events WHERE detail LIKE '%198.51.100.7%' AND profile_id={}", p.id)), 1);
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM events WHERE detail LIKE '%198.51.100.7%'"), 0);
    let s = status(&h, &ac).await;
    assert_eq!(s.status, 200, "{}", s.raw);
    assert!(!s.raw.contains(&ki) && !s.raw.contains(&opc));
    // the IMSI is shown once too: not in a later look
    assert!(s.body.get("imsi").is_none() && !s.raw.contains(&imsi), "{}", s.raw);
    assert_eq!((s.body["state"].clone(), s.body["iccid"].clone(), s.body["attempts"].clone()), (json!("available"), json!(iccid), json!([])));
    assert_eq!((s.body["device"].clone(), s.body["eid"].clone()), (json!(null), json!(null)));
    // a look-up shows the code again (by matching ID too)
    assert_eq!((s.body["activation_code"].clone(), s.body["matching_id"].clone()), (json!(ac), json!(mid)));
    assert!(s.body["qr_svg"].as_str().unwrap().contains("<svg"));
    // the order ends with the demo's lifetime
    let o = ddb.with(|c| rsp_server::db::get_order_by_mid(c, &mid)).unwrap().unwrap();
    let lifetime = o.expires_at.unwrap() - o.created_at;
    assert!((24 * 3600 - 5..=24 * 3600 + 5).contains(&lifetime), "{lifetime}");

    // the main SM-DP+ does not know the code
    let mut card = h.card(1);
    let e = h.lpa(&mut card).download(&ac.replace(DEMO_ADDR, ADDR), None, None).await.unwrap_err();
    assert_eq!(server_error(&e).map(|(s, _)| s), Some("8.2.6".into()), "{e:#}");
    // the page's SM-DP+ serves it, from the demo database
    let mut card = h.card(2);
    let out = h.demo_lpa(&mut card).download(&ac, None, None).await.unwrap();
    assert_eq!(out, DownloadOutcome::Installed { iccid: iccid.clone(), seq: 1 });
    // the eUICC sends its notifications to the page's address
    assert!(card.notification_config(&iccid).iter().all(|n| n.address == DEMO_ADDR));
    h.demo_lpa(&mut card).process_notifications().await.unwrap();
    let s = status(&h, &mid).await;
    assert_eq!(s.body["state"], json!(state::INSTALLED));
    // where it went: the eUICC's EID, the device's address and its LPA's User-Agent
    let dev = &s.body["device"];
    assert_eq!(
        (dev["eid"].clone(), dev["remote_addr"].clone(), dev["user_agent"].clone(), dev["installed"].clone()),
        (json!(card.state.eid), json!("192.0.2.10"), json!("gsma-rsp-lpad"), json!(true)),
        "{}",
        s.raw
    );
    assert_eq!(s.body["eid"], json!(card.state.eid));
    assert!(s.body["attempts"].as_array().unwrap().iter().all(|a| a["remote_addr"] == json!("192.0.2.10") && a["user_agent"] == json!("gsma-rsp-lpad")), "{}", s.raw);
    let steps: Vec<String> = s.body["attempts"].as_array().unwrap().iter().map(|a| format!("{} {}", a["function"].as_str().unwrap(), a["result"].as_str().unwrap())).collect();
    // (initiateAuthentication comes before the matching ID: not the order's)
    for f in ["authenticateClient ok", "getBoundProfilePackage ok", "handleNotification ok"] {
        assert!(steps.contains(&f.to_string()), "{steps:?}");
    }
    // the requests and sessions are in the demo database; the main one has only the refused try
    assert!(dcount(&h, "SELECT count(*) FROM sessions") >= 1 && dcount(&h, "SELECT count(*) FROM notifications") >= 1);
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM notifications") + count_in(&h.db, "SELECT count(*) FROM sessions WHERE profile_id IS NOT NULL"), 0);

    // not yet expired: kept
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 0);
    // a day later (its code expired): the profile, its code and every record of them are gone
    expire_all(&h);
    let (oid, pid) = (o.id, p.id);
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 1);
    for (table, col, id) in [("profiles", "id", pid), ("orders", "id", oid), ("order_profiles", "order_id", oid), ("sessions", "order_id", oid), ("sessions", "profile_id", pid), ("es9p_requests", "order_id", oid), ("es9p_requests", "profile_id", pid), ("events", "profile_id", pid), ("events", "order_id", oid), ("notifications", "profile_id", pid), ("deliveries", "profile_id", pid)] {
        assert_eq!(dcount(&h, &format!("SELECT count(*) FROM {table} WHERE {col}={id}")), 0, "{table}.{col}");
    }
    assert!(ddb.with(|c| ddb.keys.read_upp(c, pid)).is_err());
    assert_eq!(status(&h, &ac).await.status, 404);
    // the eUICC's later notifications are still taken (and kept from replays)
    assert_eq!(dcount(&h, &format!("SELECT count(*) FROM notification_seq WHERE iccid='{iccid}'")), 1);
    assert_eq!(card.delete(&iccid).unwrap(), 0);
    h.demo_lpa(&mut card).process_notifications().await.unwrap();
    // ... and name no new profile: ids are never used again
    let r = make(&h, json!({})).await;
    let p2 = demo_profile(&h, r.body["iccid"].as_str().unwrap());
    let o2 = ddb.with(|c| rsp_server::db::get_order_by_mid(c, r.body["matching_id"].as_str().unwrap())).unwrap().unwrap();
    assert!(p2.id > pid && o2.id > oid, "{} {} / {} {}", p2.id, pid, o2.id, oid);
    assert_eq!(status(&h, r.body["activation_code"].as_str().unwrap()).await.body["attempts"], json!([]));
}

/// The page's codes on the SM-DP+'s own address (the default: an empty
/// `demo.smdp_address`).
fn demo_on_smdp(tag: &str) -> Harness {
    let h = Harness::with(tag, Options { demo: Some(DemoConfig { templates: vec!["Demo LTE".into()], ..Default::default() }), demo_on_smdp: true, ..Default::default() });
    let nt = rsp_server::templates::NewTemplate { name: "Demo LTE".into(), settings: Default::default(), shared: false };
    rsp_server::templates::create(&h.db, DEFAULT_TENANT, &nt, &build::sample_base(), None, 1 << 20, None, "test").unwrap();
    h
}

fn session_of(db: &Db, profile_id: i64) -> String {
    db.with(|c| Ok(c.query_row("SELECT transaction_id FROM sessions WHERE profile_id=?1 ORDER BY created_at DESC LIMIT 1", [profile_id], |r| r.get(0))?)).unwrap()
}

/// initiateAuthentication at the SM-DP+'s address, then the card's answer
/// for the matching ID: (transaction ID, authenticateServerResponse).
async fn authenticate_server(h: &Harness, card: &mut veuicc::card::Card, mid: &str) -> (String, Vec<u8>) {
    use base64::Engine;
    let b64 = rsp_server::es9p::b64_encode;
    let ch = card.es10(&tlv::tlv(0xBF2E, &[])).unwrap();
    let ch = tlv::parse_exact(&ch).unwrap();
    let challenge = tlv::Reader::new(ch.value).unwrap().required(0x80).unwrap().value.to_vec();
    let info1 = card.es10(&tlv::tlv(0xBF20, &[])).unwrap();
    let ia = h.post("initiateAuthentication", json!({"euiccChallenge": b64(&challenge), "euiccInfo1": b64(&info1), "smdpAddress": ADDR})).await.body.unwrap();
    let un = |k: &str| base64::engine::general_purpose::STANDARD.decode(ia[k].as_str().unwrap()).unwrap();
    let ctx = [tlv::tlv(0x80, mid.as_bytes()), tlv::tlv_parts(0xA1, &[&tlv::tlv(0x80, &[0x35, 0x29, 0x06, 0x11]), &tlv::tlv(0xA1, &[])])].concat();
    let asr = card.es10(&tlv::tlv_parts(0xBF38, &[&un("serverSigned1"), &un("serverSignature1"), &un("euiccCiPKIdToBeUsed"), &un("serverCertificate"), &tlv::tlv(0xA0, &ctx)])).unwrap();
    (ia["transactionId"].as_str().unwrap().to_string(), asr)
}

/// The page's codes on the SM-DP+'s own address: its ES9+ starts each
/// download and hands it over to the demo database once the matching ID
/// names a demo code; the rest of the download and the eUICC's
/// notifications follow.
#[tokio::test]
async fn codes_on_the_smdp_address() {
    let h = demo_on_smdp("demo-shared");
    assert!(h.cfg.demo_shares_smdp() && h.cfg.demo.smdp_address.is_empty());
    let c = call(&h, "GET", "/demo/config", None, PEER, false).await;
    assert_eq!(c.body["smdp_address"], json!(ADDR));
    // one of the SM-DP+'s own codes, and a demo code with the same ICCID (another database)
    let iccids = h.import(1, 7);
    let iccid = iccids[0].clone();
    let po = h.order(rsp_server::inventory::OrderKind::Single, &iccids);
    let r = make(&h, json!({"iccid": iccid})).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    let (ac, mid) = (r.body["activation_code"].as_str().unwrap().to_string(), r.body["matching_id"].as_str().unwrap().to_string());
    assert_eq!(ac, format!("LPA:1${ADDR}${mid}"));

    // the SM-DP+'s code: the main database
    let mut card1 = h.card(1);
    assert_eq!(h.lpa(&mut card1).download(&h.ac(&po), None, None).await.unwrap(), DownloadOutcome::Installed { iccid: iccid.clone(), seq: 1 });
    h.lpa(&mut card1).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccid), state::INSTALLED);
    // the demo code, at the same address: the demo database
    let mut card2 = h.card(2);
    assert_eq!(h.lpa(&mut card2).download(&ac, None, None).await.unwrap(), DownloadOutcome::Installed { iccid: iccid.clone(), seq: 1 });
    assert!(card2.notification_config(&iccid).iter().all(|n| n.address == ADDR));
    h.lpa(&mut card2).process_notifications().await.unwrap();
    let p = demo_profile(&h, &iccid);
    assert_eq!((p.state.as_str(), p.eid.as_deref()), (state::INSTALLED, Some(card2.state.eid.as_str())));
    let s = status(&h, &ac).await;
    let dev = &s.body["device"];
    assert_eq!((dev["eid"].clone(), dev["remote_addr"].clone(), dev["installed"].clone()), (json!(card2.state.eid), json!("192.0.2.10"), json!(true)), "{}", s.raw);
    let steps: Vec<String> = s.body["attempts"].as_array().unwrap().iter().map(|a| format!("{} {}", a["function"].as_str().unwrap(), a["result"].as_str().unwrap())).collect();
    for f in ["authenticateClient ok", "getBoundProfilePackage ok", "handleNotification ok"] {
        assert!(steps.contains(&f.to_string()), "{steps:?}");
    }
    // its session, and the log of its initiateAuthentication (now the order's), moved to the demo database
    assert!(steps.contains(&"initiateAuthentication ok".to_string()), "{steps:?}");
    let ddb = ddb(&h);
    let tid = session_of(&ddb, p.id);
    assert_eq!(count_in(&ddb, &format!("SELECT count(*) FROM es9p_requests WHERE transaction_id='{tid}' AND function='initiateAuthentication' AND order_id IS NOT NULL")), 1);
    assert_eq!(count_in(&h.db, &format!("SELECT count(*) FROM sessions WHERE transaction_id='{tid}'")) + count_in(&h.db, &format!("SELECT count(*) FROM es9p_requests WHERE transaction_id='{tid}'")), 0);
    // the main database has its own download only
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM sessions"), 1);
    assert_eq!(h.notification_count("1=1"), 1);

    // the eUICCs' notifications go where the ICCID is bound to that eUICC
    assert_eq!((card2.enable(&iccid).unwrap(), card1.enable(&iccid).unwrap()), (0, 0));
    h.lpa(&mut card2).process_notifications().await.unwrap();
    h.lpa(&mut card1).process_notifications().await.unwrap();
    assert_eq!((demo_profile(&h, &iccid).state, h.state_of(&iccid)), (state::ENABLED.to_string(), state::ENABLED.to_string()));
    assert_eq!(h.notification_count("1=1"), 2);
    // ... or where its history is, once the demo profile is deleted (it is
    // still on the eUICC); deleting it removes its whole log, the
    // initiateAuthentication handed over too
    expire_all(&h);
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 1);
    assert_eq!(count_in(&ddb, &format!("SELECT count(*) FROM es9p_requests WHERE transaction_id='{tid}'")), 0);
    let before = count_in(&ddb, "SELECT count(*) FROM notifications");
    assert_eq!(card2.disable(&iccid).unwrap(), 0);
    h.lpa(&mut card2).process_notifications().await.unwrap();
    assert_eq!((count_in(&ddb, "SELECT count(*) FROM notifications"), h.notification_count("1=1")), (before + 1, 2));
    // a copy bound to the eUICC comes before history: card 1 deletes the
    // SM-DP+'s copy, then gets a demo copy of the same ICCID and enables it
    assert_eq!((card1.disable(&iccid).unwrap(), card1.delete(&iccid).unwrap()), (0, 0));
    h.lpa(&mut card1).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccid), state::DELETED);
    let r = make(&h, json!({"iccid": iccid})).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    assert!(matches!(h.lpa(&mut card1).download(r.body["activation_code"].as_str().unwrap(), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    assert_eq!(card1.enable(&iccid).unwrap(), 0);
    h.lpa(&mut card1).process_notifications().await.unwrap();
    assert_eq!((demo_profile(&h, &iccid).state, h.state_of(&iccid)), (state::ENABLED.to_string(), state::DELETED.to_string()));
    assert_eq!(h.notification_count("1=1"), 4);

    // a code of neither: refused by the SM-DP+, in the main database
    let mut card3 = h.card(3);
    let e = h.lpa(&mut card3).download(&format!("LPA:1${ADDR}$NOSUCHCODE"), None, None).await.unwrap_err();
    assert_eq!(server_error(&e).map(|(s, _)| s), Some("8.2.6".into()), "{e:#}");
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM sessions WHERE state='failed'"), 1);

    // cancelled after authenticateClient: the demo database releases its profile
    let r = make(&h, json!({})).await;
    let (ac2, iccid2) = (r.body["activation_code"].as_str().unwrap().to_string(), r.body["iccid"].as_str().unwrap().to_string());
    let mut card4 = h.card(4);
    assert_eq!(h.lpa(&mut card4).download(&ac2, None, Some(StopAfter::AuthenticateClient)).await.unwrap(), DownloadOutcome::Stopped);
    let p2 = demo_profile(&h, &iccid2);
    assert_eq!(p2.state, state::RESERVED);
    let tid = session_of(&ddb, p2.id);
    let csr = card4.es10(&tlv::tlv_parts(0xBF41, &[&tlv::tlv(0x80, &hex::decode(&tid).unwrap()), &tlv::tlv(0x81, &[0])])).unwrap();
    let r = h.post("cancelSession", json!({"transactionId": tid, "cancelSessionResponse": rsp_server::es9p::b64_encode(&csr)})).await;
    assert_eq!(r.body.unwrap()["header"]["functionExecutionStatus"]["status"], "Executed-Success");
    assert_eq!(demo_profile(&h, &iccid2).state, state::AVAILABLE);

    // deleted by the visitor before its installation result came: the
    // result has no session anywhere, and goes to the demo database
    let r = make(&h, json!({})).await;
    let ac3 = r.body["activation_code"].as_str().unwrap().to_string();
    let mut card5 = h.card(5);
    assert!(matches!(h.lpa(&mut card5).download(&ac3, None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    assert_eq!(call(&h, "POST", "/demo/delete", Some(json!({"code": ac3})), PEER, true).await.status, 200);
    let before = count_in(&ddb, "SELECT count(*) FROM notifications");
    h.lpa(&mut card5).process_notifications().await.unwrap();
    assert_eq!((count_in(&ddb, "SELECT count(*) FROM notifications"), h.notification_count("1=1")), (before + 1, 4));
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM sessions"), 2);
}

/// Only the eUICC that started a session moves it: a response for another
/// transaction (here, another card's, for a demo code) leaves it where it
/// is, and the SM-DP+ refuses it as before.  A copy left in the demo
/// database by an interrupted move is used when the move is tried again.
#[tokio::test]
async fn a_handover_needs_the_sessions_own_euicc() {
    let h = demo_on_smdp("demo-shared-handover");
    let ddb = ddb(&h);
    let r = make(&h, json!({})).await;
    let (mid, iccid) = (r.body["matching_id"].as_str().unwrap().to_string(), r.body["iccid"].as_str().unwrap().to_string());
    let b64 = rsp_server::es9p::b64_encode;
    let mut victim = h.card(1);
    let (vtid, _) = authenticate_server(&h, &mut victim, "SOMECODE").await;
    let mut other = h.card(2);
    let (_, asr) = authenticate_server(&h, &mut other, &mid).await;
    let r = h.post("authenticateClient", json!({"transactionId": vtid, "authenticateServerResponse": b64(&asr)})).await;
    assert_eq!(r.body.as_ref().unwrap()["header"]["functionExecutionStatus"]["status"], "Failed", "{:?}", r.body);
    let in_main = h.db.with(|c| rsp_server::db::get_session(c, &vtid)).unwrap().unwrap();
    assert_eq!(in_main.state, "failed");
    assert_eq!(count_in(&ddb, &format!("SELECT count(*) FROM sessions WHERE transaction_id='{vtid}'")), 0);
    assert_eq!(demo_profile(&h, &iccid).state, state::AVAILABLE);

    // a copy already in the demo database (the move stopped after copying)
    let mut card = h.card(3);
    let (tid, asr) = authenticate_server(&h, &mut card, &mid).await;
    let s = h.db.with(|c| rsp_server::db::get_session(c, &tid)).unwrap().unwrap();
    ddb.with(|c| {
        c.execute(
            "INSERT INTO sessions(transaction_id, state, remote_addr, credential, ci_pkid, server_challenge, created_at, updated_at) VALUES (?1,'initiated',?2,?3,?4,?5,?6,?7)",
            rsp_server::sql::params![tid, s.remote_addr, s.credential, s.ci_pkid, s.server_challenge, s.created_at, s.updated_at],
        )?;
        Ok(())
    })
    .unwrap();
    let r = h.post("authenticateClient", json!({"transactionId": tid, "authenticateServerResponse": b64(&asr)})).await;
    assert_eq!(r.body.as_ref().unwrap()["header"]["functionExecutionStatus"]["status"], "Executed-Success", "{:?}", r.body);
    assert_eq!(demo_profile(&h, &iccid).state, state::RESERVED);
    assert!(h.db.with(|c| rsp_server::db::get_session(c, &tid)).unwrap().is_none());
}

/// A copy only reserved for an eUICC (a download stopped after
/// authenticateClient) does not take the notifications of the copy
/// delivered to it from the other database.
#[tokio::test]
async fn a_delivered_copy_comes_before_a_reserved_one() {
    let h = demo_on_smdp("demo-shared-reserved");
    let iccids = h.import(1, 50);
    let iccid = iccids[0].clone();
    let r = make(&h, json!({"iccid": iccid})).await;
    let mut card = h.card(6);
    assert!(matches!(h.lpa(&mut card).download(r.body["activation_code"].as_str().unwrap(), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    let po = h.order(rsp_server::inventory::OrderKind::Single, &iccids);
    assert_eq!(h.lpa(&mut card).download(&h.ac(&po), None, Some(StopAfter::AuthenticateClient)).await.unwrap(), DownloadOutcome::Stopped);
    assert_eq!(h.state_of(&iccid), state::RESERVED);
    assert_eq!(card.enable(&iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!((demo_profile(&h, &iccid).state, h.state_of(&iccid)), (state::ENABLED.to_string(), state::RESERVED.to_string()));
    assert_eq!(h.notification_count("1=1"), 0);
}

/// One eUICC with copies of one ICCID from both databases: its
/// notifications cannot be told apart (the signature names the card, not
/// the copy), so they are recorded by the SM-DP+, flagged, and applied to
/// neither copy.
#[tokio::test]
async fn copies_from_both_databases_on_one_euicc_are_ambiguous() {
    let h = demo_on_smdp("demo-shared-ambiguous");
    let iccids = h.import(1, 60);
    let iccid = iccids[0].clone();
    let po = h.order(rsp_server::inventory::OrderKind::Single, &iccids);
    let mut card = h.card(7);
    assert!(matches!(h.lpa(&mut card).download(&h.ac(&po), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    // the card deletes the SM-DP+'s copy (its notification not sent yet) and gets a demo copy
    assert_eq!(card.delete(&iccid).unwrap(), 0);
    let r = make(&h, json!({"iccid": iccid})).await;
    assert!(matches!(h.lpa(&mut card).download(r.body["activation_code"].as_str().unwrap(), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    // the deletion (the SM-DP+'s copy installed, the demo's delivered): ambiguous;
    // the installation result: the demo's (by its transaction)
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!((h.state_of(&iccid), demo_profile(&h, &iccid).state), (state::INSTALLED.to_string(), state::INSTALLED.to_string()));
    assert_eq!(card.enable(&iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!((h.state_of(&iccid), demo_profile(&h, &iccid).state), (state::INSTALLED.to_string(), state::INSTALLED.to_string()));
    assert_eq!(h.notification_count("flags LIKE '%ambiguous_iccid%' AND tenant_id IS NULL AND profile_id IS NULL"), 2);
}

/// What one database applied for an ICCID on an eUICC makes older
/// notifications for it stale in the other too (as within one database:
/// they may be about another copy).
#[tokio::test]
async fn the_other_databases_history_makes_older_notifications_stale() {
    let h = demo_on_smdp("demo-shared-stale");
    let iccids = h.import(1, 70);
    let iccid = iccids[0].clone();
    let po = h.order(rsp_server::inventory::OrderKind::Single, &iccids);
    let mut card = h.card(8);
    assert!(matches!(h.lpa(&mut card).download(&h.ac(&po), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    // deleted on the card, its notification held back; then a demo copy, installed and its result sent
    assert_eq!(card.delete(&iccid).unwrap(), 0);
    let held = card.state.notifications.pop().unwrap();
    let r = make(&h, json!({"iccid": iccid})).await;
    assert!(matches!(h.lpa(&mut card).download(r.body["activation_code"].as_str().unwrap(), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(demo_profile(&h, &iccid).state, state::INSTALLED);
    // the demo copy is gone from the page; the held deletion comes now: the
    // SM-DP+'s copy is the only one bound, but the demo database applied a
    // later notification for the ICCID on this card
    expire_all(&h);
    assert_eq!(rsp_server::demo::purge_expired(&ddb(&h), 24).unwrap(), 1);
    card.state.notifications.push(held);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of(&iccid), state::INSTALLED);
    assert_eq!(h.notification_count("flags LIKE '%stale%'"), 1);
}

/// A profile package (UPP) for a test network, as a visitor would upload it.
fn upp_for(iccid: &str, imsi: &str) -> Vec<u8> {
    let sub = build::Subscriber { iccid: iccid.into(), imsi: imsi.into(), ki: zeroize::Zeroizing::new([0x11; 16]), opc: zeroize::Zeroizing::new([0x22; 16]), ..Default::default() };
    build::build(&build::sample_base(), &build::Carrier::default(), &sub).unwrap().to_vec()
}

fn upload_body(upp: &[u8]) -> Value {
    json!({"upp": rsp_server::es9p::b64_encode(upp)})
}

/// A request to make a profile with this declared Content-Length (what is sent is small).
async fn make_declaring(h: &Harness, length: u64) -> u16 {
    let mut req = Request::builder()
        .method("POST")
        .uri("/demo/profiles")
        .header("x-rsp-demo", "1")
        .header("content-type", "application/json")
        .header("content-length", length.to_string())
        .body(Body::from("{}"))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
    h.portal.clone().oneshot(req).await.unwrap().status().as_u16()
}

/// A visitor's own profile package, used as it is: its ICCID, IMSI and keys
/// (never sent back), within the page's rules; a hard size limit, checked
/// before the body is read.
#[tokio::test]
async fn an_uploaded_profile() {
    let h = demo("demo-upload", DemoConfig::default());
    let c = call(&h, "GET", "/demo/config", None, PEER, false).await;
    assert_eq!((c.body["uploads"].clone(), c.body["max_upp_bytes"].clone()), (json!(true), json!(64 * 1024)));
    let upp = upp_for("8999100000000000013", "001019876543210");
    let r = make(&h, upload_body(&upp)).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    assert_eq!((r.body["uploaded"].clone(), r.body["iccid"].clone(), r.body["imsi"].clone(), r.body["generated"].clone()), (json!(true), json!("8999100000000000013"), json!("001019876543210"), json!([])));
    assert!(r.body.get("ki").is_none() && r.body.get("opc").is_none() && !r.raw.contains("11111111111111111111111111111111"), "{}", r.raw);
    let ac = r.body["activation_code"].as_str().unwrap().to_string();
    assert!(ac.starts_with(&format!("LPA:1${DEMO_ADDR}$")));
    // stored as uploaded (encrypted, an upload: checked again when it is sent), in the demo database only
    let p = demo_profile(&h, "8999100000000000013");
    let ddb = ddb(&h);
    assert_eq!(ddb.with(|c| ddb.keys.read_upp(c, p.id)).unwrap().as_slice(), upp.as_slice());
    assert_eq!(dcount(&h, &format!("SELECT count(*) FROM profiles WHERE id={} AND tenant_upload=1", p.id)), 1);
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM profiles"), 0);
    assert_eq!(dcount(&h, "SELECT count(*) FROM events WHERE detail LIKE 'uploaded from 198.51.100.7 (%'"), 1);
    // it downloads like any other
    let mut card = h.card(1);
    assert_eq!(h.demo_lpa(&mut card).download(&ac, None, None).await.unwrap(), DownloadOutcome::Installed { iccid: "8999100000000000013".into(), seq: 1 });
    h.demo_lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(status(&h, &ac).await.body["state"], json!(state::INSTALLED));

    let refused: Vec<(Value, u16, &str)> = vec![
        (upload_body(&upp), 400, "a demo profile with this ICCID (8999100000000000013) exists"),
        (upload_body(&upp_for("8999100000000000021", "310150123456789")), 400, "IMSI 310150123456789 is not in a network"),
        (upload_body(b"not a profile"), 400, "not a profile package"),
        (json!({"upp": "%%%"}), 400, "upp must be the profile package (DER) in base64"),
        (json!({"upp": rsp_server::es9p::b64_encode(&upp), "iccid": "8999100000000000039"}), 400, "used as it is"),
        (json!({"upp": rsp_server::es9p::b64_encode(&vec![0x30; 64 * 1024 + 1])}), 413, "at most 65536"),
        // an unknown field's name is not sent back unless it is short and plain
        (json!({ "A".repeat(200): 1 }), 400, "unknown field; the fields"),
    ];
    for (body, code, msg) in refused {
        let r = make(&h, body).await;
        assert_eq!(r.status, code, "{msg}: {}", r.raw);
        assert!(r.body["error"].as_str().unwrap().contains(msg), "{msg}: {}", r.raw);
    }
    // a request larger than one can be is refused unread
    assert_eq!(make_declaring(&h, 64 * 1024 / 3 * 4 + 4096).await, 413);
    assert_eq!(make_declaring(&h, u64::MAX).await, 413);

    // uploads off: refused, and so is any request larger than a template's
    let h = demo("demo-upload-off", DemoConfig { uploads: false, ..Default::default() });
    let r = make(&h, upload_body(&[0x30; 8000])).await;
    assert_eq!(r.status, 413, "{}", r.raw);
    let r = make(&h, json!({"upp": "MA=="})).await;
    assert!(r.status == 400 && r.raw.contains("does not take uploaded profiles"), "{}", r.raw);
    assert_eq!(make_declaring(&h, 5000).await, 413);
}

/// A request body that never arrives (a slow or stalled upload).
struct Stalled;

impl hyper::body::Body for Stalled {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

/// The server holds at most a few upload-sized bodies at once: one per
/// address (an IPv6 /64), and a few from all addresses together; one more is
/// turned away without being read.
#[tokio::test]
async fn few_uploads_at_once() {
    let h = demo("demo-upload-slots", DemoConfig::default());
    let send = |peer: String| {
        let mut req = Request::builder().method("POST").uri("/demo/profiles").header("x-rsp-demo", "1").header("content-type", "application/json").body(Body::new(Stalled)).unwrap();
        req.extensions_mut().insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        h.portal.clone().oneshot(req)
    };
    let n = rsp_server::demo::UPLOADS_AT_ONCE;
    let stalled: Vec<_> = (1..=n).map(|i| tokio::spawn(send(format!("198.51.100.{i}:5000")))).collect();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // another address: the server's slots are taken
    assert_eq!(send("198.51.100.200:5000".into()).await.unwrap().status().as_u16(), 503);
    // the same address: its one slot is taken
    assert_eq!(send("198.51.100.1:5001".into()).await.unwrap().status().as_u16(), 429);
    // a template's request (small, its size declared) is not held up
    assert_eq!(make(&h, json!({})).await.status, 201);
    for t in &stalled {
        t.abort();
    }
    for t in stalled {
        let _ = t.await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    // IPv6: one per /64
    let one = tokio::spawn(send("[2001:db8:1:2::1]:5000".into()));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(send("[2001:db8:1:2::99]:5000".into()).await.unwrap().status().as_u16(), 429);
    one.abort();
    let _ = one.await;
    // the slots are free again
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(make(&h, upload_body(&upp_for("8999100000000000054", "001019876543212"))).await.status, 201);
}

/// The page has an address of its own, `/demo` (the portal's script, which
/// shows it signed in or not); without the test eSIM page there is none.
#[tokio::test]
async fn the_page_has_its_own_address() {
    let h = demo("demo-page", DemoConfig::default());
    let r = call(&h, "GET", "/demo", None, PEER, false).await;
    assert_eq!(r.status, 200);
    assert!(r.raw.contains("id=\"pub-top\"") && r.raw.contains("/assets/app.js"), "{}", r.raw);
    let mut req = Request::builder().uri("/demo/").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
    let resp = h.portal.clone().oneshot(req).await.unwrap();
    assert_eq!((resp.status().as_u16(), resp.headers().get("location").and_then(|v| v.to_str().ok())), (308, Some("/demo")));
    // the same headers as the portal's own page (CSP, no caching)
    let mut req = Request::builder().uri("/demo").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
    let resp = h.portal.clone().oneshot(req).await.unwrap();
    assert!(resp.headers().get("content-security-policy").is_some());

    let h = Harness::with("demo-page-off", Options { portal: Some(rsp_server::config::Registration::Invite), ..Default::default() });
    let mut req = Request::builder().uri("/demo").body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(PEER.parse::<SocketAddr>().unwrap()));
    assert_eq!(h.portal.clone().oneshot(req).await.unwrap().status().as_u16(), 404);
}

#[tokio::test]
async fn the_demo_database() {
    let h = demo("demo-db", DemoConfig::default());
    // its own directory (mode 700) and SQLite file (mode 600); the main database has nothing of it
    let dir = h.dir.join("demo");
    assert_eq!(h.cfg.demo_db_path(), dir.join("demo.db"));
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(dir.join("demo.db")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(make(&h, json!({})).await.status, 201);
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM tenants"), 1, "no demo organisation in the main database");
    assert_eq!(count_in(&h.db, "SELECT count(*) FROM profiles"), 0);
    assert_eq!(dcount(&h, "SELECT count(*) FROM profiles"), 1);
    // the quota of its only tenant is demo.max_profiles
    assert_eq!(ddb(&h).with(|c| tenancy::get_tenant(c, DEFAULT_TENANT)).unwrap().unwrap().max_profiles, Some(500));
    // the templates are the main database's (one only in the demo database is not offered)
    let nt = rsp_server::templates::NewTemplate { name: "Other".into(), settings: Default::default(), shared: false };
    rsp_server::templates::create(&ddb(&h), DEFAULT_TENANT, &nt, &build::sample_base(), None, 1 << 20, None, "test").unwrap();
    let r = make(&h, json!({"template": "Other"})).await;
    assert_eq!(r.status, 400, "{}", r.raw);
    assert!(r.body["error"].as_str().unwrap().contains("not available"));
    // the main SM-DP+'s codes are not the page's
    let iccids = h.import(1, 7);
    let po = h.order(rsp_server::inventory::OrderKind::Single, &iccids);
    assert_eq!(status(&h, &po.matching_id).await.status, 404);
    assert_eq!(call(&h, "POST", "/demo/delete", Some(json!({"code": po.matching_id})), PEER, true).await.status, 404);
    assert_eq!(h.state_of(&iccids[0]), state::AVAILABLE);
    // switched off and on again: the same database, reopened
    let again = rsp_server::demo::open_db(&h.cfg).unwrap();
    assert_eq!(count_in(&again, "SELECT count(*) FROM profiles"), 1);
}

#[tokio::test]
async fn given_values_and_refused_ones() {
    let h = demo("demo-given", DemoConfig::default());
    let r = make(&h, json!({"template": "Demo LTE", "iccid": "8944000000000000019", "imsi": "999700000000001", "ki": KI, "opc": OPC.to_lowercase()})).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    assert_eq!((r.body["iccid"].clone(), r.body["imsi"].clone(), r.body["generated"].clone()), (json!("8944000000000000019"), json!("999700000000001"), json!([])));
    // given keys are not sent back
    assert!(r.body.get("ki").is_none() && r.body.get("opc").is_none());
    assert!(!r.raw.to_uppercase().contains(KI) && !r.raw.to_uppercase().contains(OPC));
    let p = demo_profile(&h, "8944000000000000019");
    let ddb = ddb(&h);
    let upp = ddb.with(|c| ddb.keys.read_upp(c, p.id)).unwrap();
    assert!(build::aka_values(&upp).unwrap().iter().all(|(_, k, o)| hex::encode_upper(k) == KI && hex::encode_upper(o) == OPC));
    // a given Ki with a random OPc: only the OPc is shown
    let r = make(&h, json!({"ki": KI})).await;
    assert_eq!(r.status, 201, "{}", r.raw);
    assert_eq!(r.body["generated"], json!(["iccid", "imsi", "opc"]));
    assert!(r.body.get("ki").is_none() && r.body["opc"].as_str().unwrap().len() == 32);

    let refused: Vec<(Value, u16, &str)> = vec![
        (json!({"iccid": "8944000000000000019"}), 400, "a demo profile with this ICCID exists"),
        (json!({"iccid": "8944000000000000019FF"}), 400, "a demo profile with this ICCID exists"),
        (json!({"imsi": "310150000000001"}), 400, "test networks only"),
        (json!({"imsi": "00101"}), 400, "14 or 15 digits"),
        (json!({"iccid": "12345"}), 400, "ICCID must be 19 or 20 digits"),
        (json!({"ki": "00"}), 400, "Ki must be 32 hex digits"),
        (json!({"opc": "zz"}), 400, "OPc must be 32 hex digits"),
        (json!({"template": "Other"}), 400, "not available"),
        (json!({"template": "Secret platform template"}), 400, "unknown template"),
        (json!({"msisdn": "123"}), 400, "unknown field `msisdn`"),
    ];
    for (body, code, msg) in refused {
        let r = make(&h, body.clone()).await;
        assert_eq!(r.status, code, "{body}: {}", r.raw);
        assert!(r.body["error"].as_str().unwrap().contains(msg), "{body}: {}", r.raw);
        // the message never quotes a key
        assert!(!r.raw.contains("zz\"") && !r.raw.contains("\"00\""), "{}", r.raw);
    }
    // a cross-site form (no X-RSP-Demo header) is refused
    let r = call(&h, "POST", "/demo/profiles", Some(json!({})), PEER, false).await;
    assert_eq!(r.status, 403);
    // the page is the portal console's (#/demo), which knows the page is on
    let r = call(&h, "GET", "/portal/config", None, PEER, false).await;
    assert_eq!(r.body["demo"], json!(true));
    let r = call(&h, "GET", "/assets/app.js", None, PEER, false).await;
    assert!(r.status == 200 && r.raw.contains("function demoPage"));
}

#[tokio::test]
async fn limits_per_address_and_in_all() {
    let h = demo("demo-limits", DemoConfig { per_address_per_hour: 2, max_profiles: 3, ..Default::default() });
    assert_eq!(make(&h, json!({})).await.status, 201);
    // a refused attempt does not count
    assert_eq!(make(&h, json!({"imsi": "310150000000001"})).await.status, 400);
    assert_eq!(make(&h, json!({})).await.status, 201);
    let r = make(&h, json!({})).await;
    assert_eq!(r.status, 429, "{}", r.raw);
    assert!(r.body["error"].as_str().unwrap().contains("in the last hour"));
    // another address may; then the demo is full
    assert_eq!(call(&h, "POST", "/demo/profiles", Some(json!({})), "203.0.113.5:1", true).await.status, 201);
    let r = call(&h, "POST", "/demo/profiles", Some(json!({})), "203.0.113.6:1", true).await;
    assert_eq!(r.status, 503, "{}", r.raw);
    assert!(r.body["error"].as_str().unwrap().contains("the demo is full"), "{}", r.raw);
    // ... until profiles are deleted
    expire_all(&h);
    assert_eq!(rsp_server::demo::purge_expired(&ddb(&h), 24).unwrap(), 3);
    assert_eq!(call(&h, "POST", "/demo/profiles", Some(json!({})), "203.0.113.6:1", true).await.status, 201);

    // unknown codes: a bounded number of tries per address
    let mut last = 0;
    for i in 0..25 {
        last = call(&h, "POST", "/demo/status", Some(json!({"code": format!("LPA:1${DEMO_ADDR}$AAAAA-BBBBB-{i:05}")})), "192.0.2.99:1", true).await.status;
    }
    assert_eq!(last, 429);
    // failed attempts are not free either: a budget per minute
    let mut statuses = Vec::new();
    for _ in 0..31 {
        statuses.push(call(&h, "POST", "/demo/profiles", Some(json!({"ki": "00"})), "192.0.2.98:1", true).await.status);
    }
    assert_eq!((statuses[29], statuses[30]), (400, 429), "{statuses:?}");
    // concurrent unknown codes cannot pass the budget either (taken before the look-up)
    let router = h.portal.clone();
    let tasks: Vec<_> = (0..40)
        .map(|i| {
            let router = router.clone();
            tokio::spawn(async move { call_on(router, "POST", "/demo/status", Some(json!({"code": format!("AAAAA-CCCCC-{i:05}")})), "192.0.2.97:1", true).await.status })
        })
        .collect();
    let mut codes = Vec::new();
    for t in tasks {
        codes.push(t.await.unwrap());
    }
    assert_eq!((codes.iter().filter(|c| **c == 404).count(), codes.iter().filter(|c| **c == 429).count()), (20, 20), "{codes:?}");
}

#[tokio::test]
async fn deleting_a_profile_now() {
    let h = demo("demo-delete", DemoConfig::default());
    let r = make(&h, json!({})).await;
    let ac = r.body["activation_code"].as_str().unwrap().to_string();
    let iccid = r.body["iccid"].as_str().unwrap().to_string();
    let ddb = ddb(&h);
    // a download in progress keeps it
    let mut card = h.card(1);
    let stop = Some(veuicc::lpa::StopAfter::AuthenticateClient);
    let _ = h.demo_lpa(&mut card).download(&ac, None, stop).await;
    let d = call(&h, "POST", "/demo/delete", Some(json!({"code": ac})), PEER, true).await;
    assert_eq!(d.status, 400, "{}", d.raw);
    assert!(d.body["error"].as_str().unwrap().contains("in progress"));
    expire_all(&h);
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 0, "not while it downloads");
    ddb.with(|c| Ok(c.execute("UPDATE sessions SET state='expired'", [])?)).unwrap();
    let d = call(&h, "POST", "/demo/delete", Some(json!({"code": ac})), PEER, true).await;
    assert_eq!(d.status, 200, "{}", d.raw);
    assert_eq!(dcount(&h, &format!("SELECT count(*) FROM profiles WHERE iccid='{iccid}'")), 0);
    assert_eq!(call(&h, "POST", "/demo/delete", Some(json!({"code": ac})), PEER, true).await.status, 404);
    // the ICCID is free again
    let r = make(&h, json!({"iccid": iccid})).await;
    assert_eq!(r.status, 201);

    // its BPP delivered, the result not reported yet (lpac without
    // `notification process`): its maker may delete it, the history stays
    let ac = r.body["activation_code"].as_str().unwrap().to_string();
    let mut card = h.card(2);
    let stop = Some(veuicc::lpa::StopAfter::GetBoundProfilePackage);
    assert_eq!(h.demo_lpa(&mut card).download(&ac, None, stop).await.unwrap(), DownloadOutcome::Stopped);
    assert_eq!(demo_profile(&h, &iccid).state, state::DOWNLOADED);
    expire_all(&h);
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 0, "the clean-up waits for the result");
    let d = call(&h, "POST", "/demo/delete", Some(json!({"code": ac})), PEER, true).await;
    assert_eq!(d.status, 200, "{}", d.raw);
    let eid = card.state.eid.to_ascii_uppercase();
    assert_eq!(dcount(&h, &format!("SELECT count(*) FROM notification_seq WHERE eid='{eid}' AND iccid='{iccid}'")), 1);
}

#[tokio::test]
async fn only_what_the_demo_issued_is_reachable() {
    let h = demo("demo-reach", DemoConfig::default());
    let ddb = ddb(&h);
    let a = make(&h, json!({})).await;
    let b = make(&h, json!({})).await;
    assert_eq!((a.status, b.status), (201, 201));
    // a pool order over two profiles imported into the demo database by an
    // operator (with the CLI): not a visitor's code
    let mut ids = Vec::new();
    for iccid in ["8900101000000000412", "8900101000000000420"] {
        let upp = rsp_asn1::saip::synthetic_upp(iccid, "op", 1, 10);
        let meta = rsp_server::inventory::ProfileMeta::default();
        ids.push(rsp_server::inventory::import_profile(&ddb, &rsp_server::inventory::ImportCtx::operator(DEFAULT_TENANT, "operator"), &upp, &meta, None).unwrap().id);
    }
    let spec = rsp_server::inventory::OrderSpec { kind: rsp_server::inventory::OrderKind::Pool, profile_ids: ids, matching_id: None, max_downloads: None, bound_eid: None, expires_at: None, confirmation_code: None, note: None, tenant_order_cap: None };
    let o = rsp_server::inventory::create_order(&ddb, Scope::Tenant(DEFAULT_TENANT), &spec, "operator").unwrap();
    assert_eq!(status(&h, &o.matching_id).await.status, 404);
    assert_eq!(call(&h, "POST", "/demo/delete", Some(json!({"code": o.matching_id})), PEER, true).await.status, 404);

    // the clean-up: codes left without a profile go too; the operator's
    // entries in the audit log stay
    ddb.with(|c| Ok(c.execute("DELETE FROM order_profiles WHERE order_id=?1", [o.id])?)).unwrap();
    ddb.tx(|c| rsp_server::db::log_tenant_event(c, Some(DEFAULT_TENANT), "admin", "note", "kept")).unwrap();
    expire_all(&h);
    ddb.with(|c| Ok(c.execute("UPDATE events SET at = at - 90000", [])?)).unwrap();
    assert_eq!(rsp_server::demo::purge_expired(&ddb, 24).unwrap(), 2);
    assert_eq!(dcount(&h, "SELECT count(*) FROM orders"), 0);
    assert_eq!(dcount(&h, "SELECT count(*) FROM events WHERE actor='admin'"), 1);
    assert_eq!(dcount(&h, "SELECT count(*) FROM events WHERE actor='demo'"), 0);
}

#[test]
fn demo_configuration() {
    let ok = |f: &dyn Fn(&mut rsp_server::Config)| {
        let mut c = rsp_server::Config { db_path: "/var/lib/rsp-server/rsp.db".into(), ..Default::default() };
        c.storage.master_key_file = Some("/etc/rsp-server/master.key".into());
        c.portal.enabled = true;
        c.demo.enabled = true;
        c.demo.smdp_address = "demo.smdp.example.com".into();
        c.demo.templates = vec!["Demo".into()];
        f(&mut c);
        c.validate().map_err(|e| format!("{e:#}"))
    };
    assert!(ok(&|_| {}).is_ok());
    // the default directory: demo/ next to the main database
    let mut c = rsp_server::Config { db_path: "/var/lib/rsp-server/rsp.db".into(), ..Default::default() };
    assert_eq!(c.demo_db_path(), std::path::PathBuf::from("/var/lib/rsp-server/demo/demo.db"));
    c.demo.dir = Some("/srv/rsp-demo".into());
    assert_eq!(c.demo_db_path(), std::path::PathBuf::from("/srv/rsp-demo/demo.db"));
    // on the ES9+ listener, by a host name of its own
    assert!(ok(&|c| c.demo.listen = c.es9p.listen).is_ok());
    // the SM-DP+'s own address (empty: the default), without a listener of its own
    let same: [&dyn Fn(&mut rsp_server::Config); 2] = [&|c| c.demo.smdp_address = String::new(), &|c| c.demo.smdp_address = c.smdp_address.to_uppercase()];
    for f in same {
        let mut c = rsp_server::Config { db_path: "/var/lib/rsp-server/rsp.db".into(), ..Default::default() };
        (c.demo.enabled, c.demo.smdp_address) = (true, "demo.smdp.example.com".into());
        assert!(!c.demo_shares_smdp());
        f(&mut c);
        // (as the SM-DP+ writes it, in every code)
        assert!(c.demo_shares_smdp() && c.demo_smdp_address() == c.smdp_address);
        assert!(ok(&|d| {
            f(d);
            d.demo.listen = d.portal.listen;
        })
        .is_ok());
    }
    type Change<'a> = &'a dyn Fn(&mut rsp_server::Config);
    let bad: Vec<(Change, &str)> = vec![
        (&|c| c.storage.master_key_file = None, "master_key_file"),
        (&|c| c.portal.enabled = false, "a page of the portal"),
        (&|c| c.demo.smdp_address = "demo.smdp.example.com$x".into(), "demo.smdp_address"),
        (&|c| c.demo.smdp_address = " demo.smdp.example.com".into(), "demo.smdp_address"),
        (&|c| c.demo.smdp_address = ":8443".into(), "demo.smdp_address"),
        (&|c| c.demo.smdp_address = format!("{}:443", c.smdp_address), "written another way"),
        (&|c| (c.smds.enabled, c.smds.address, c.pki.ds_credentials) = (true, "smds.example.com".into(), vec![rsp_server::config::DsCredentialConfig { name: "ds".into(), dsauth_cert: "/x".into(), dsauth_key: "/y".into() }]), ""),
        (&|c| (c.smds.enabled, c.smds.address, c.pki.ds_credentials, c.demo.smdp_address) = (true, "smds.example.com".into(), vec![rsp_server::config::DsCredentialConfig { name: "ds".into(), dsauth_cert: "/x".into(), dsauth_key: "/y".into() }], "smds.example.com:9443".into()), "other than smds.address"),
        (&|c| c.demo.dir = Some("/var/lib/rsp-server".into()), ""),
        (&|c| (c.db_path, c.demo.dir) = ("/srv/x/demo.db".into(), Some("/srv/x".into())), "would be the main database"),
        (&|c| (c.demo.listen, c.demo.smdp_address) = (c.es9p.listen, "192.0.2.1:8443".into()), "needs a host name"),
        (&|c| (c.demo.listen, c.demo.smdp_address) = (c.es9p.listen, format!("{}:9443", rsp_server::serve::host_of(&c.smdp_address))), "host name of its own"),
        (&|c| c.demo.listen = c.portal.listen, "overlaps portal.listen"),
        (&|c| c.es9p.listen = format!("0.0.0.0:{}", c.demo.listen.port()).parse().unwrap(), "overlaps es9p.listen"),
        (&|c| (c.demo.templates, c.demo.uploads) = (vec![], false), "demo.templates"),
        // (uploads only)
        (&|c| c.demo.templates.clear(), ""),
        (&|c| c.demo.max_upp_bytes = 128 * 1024 + 1, "demo.max_upp_bytes"),
        (&|c| c.demo.max_upp_bytes = 1000, "demo.max_upp_bytes"),
        (&|c| c.demo.imsi_prefix = "31015".into(), "not in demo.allowed_imsi_prefixes"),
        (&|c| c.demo.allowed_imsi_prefixes = vec!["".into()], "empty prefix"),
        (&|c| c.demo.iccid_prefix = "89x".into(), "iccid_prefix"),
        (&|c| c.demo.lifetime_hours = 0, "lifetime_hours"),
        (&|c| c.demo.templates = vec![" Demo".into()], "no spaces around"),
        (&|c| c.demo.templates = vec!["Demo".into(), "Demo".into()], "named twice"),
        (&|c| (c.demo.max_profiles, c.demo.iccid_prefix) = (100_000, "899912345678".into()), "too few random ICCIDs"),
        (&|c| (c.demo.max_profiles, c.demo.imsi_prefix) = (100_000, "0010112345".into()), "too few random IMSIs"),
    ];
    for (f, msg) in bad {
        // (the directory holding the main database is allowed: demo.db is another file)
        if msg.is_empty() {
            assert!(ok(f).is_ok());
            continue;
        }
        let e = ok(f).unwrap_err();
        assert!(e.contains(msg), "{msg}: {e}");
    }
    // the config file
    let c: rsp_server::Config = toml::from_str("[demo]\nenabled = true\ntemplates = [\"TS.48\"]\nsmdp_address = \"demo.example.com\"\nlifetime_hours = 6\n").unwrap();
    assert_eq!((c.demo.lifetime_hours, c.demo.per_address_per_hour, c.demo.imsi_prefix.as_str(), c.demo.listen.port()), (6, 10, "00101", 8085));
    assert!(toml::from_str::<rsp_server::Config>("[demo]\nunknown = 1\n").is_err());
    assert!(toml::from_str::<rsp_server::Config>("[demo]\norganisation = \"demo\"\n").is_err());
}

#[test]
fn profile_and_order_ids_are_never_used_twice() {
    let dir = std::env::temp_dir().join(format!("rsp-ids-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    let upp = rsp_asn1::saip::synthetic_upp("8900101000000000362", "t", 1, 10);
    {
        // schema 14: profiles 1 and 2 (2 bound and installed, in order 5); profile 9
        // and order 12 were deleted, but the request log still names them
        let db = rsp_server::db::Db::open_at_version(&dir.join("rsp.db"), 14).unwrap();
        db.with(|c| {
            c.execute("INSERT INTO orders(id, matching_id, kind, created_at, tenant_id) VALUES (5, 'AAAA-1', 'single', 0, 1)", [])?;
            c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, created_at, updated_at) VALUES (1, 1, '8900101000000000362', ?1, 'available', 0, 0)", [&upp])?;
            c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, eid, order_id, binding_gen, created_at, updated_at) VALUES (2, 1, '8900101000000000370', ?1, 'installed', 'E1', 5, 3, 0, 0)", [&upp])?;
            c.execute("INSERT INTO order_profiles(order_id, profile_id, position) VALUES (5, 2, 0)", [])?;
            c.execute("INSERT INTO es9p_requests(at, function, order_id, profile_id, result) VALUES (0, 'authenticateClient', 12, 9, 'ok')", [])?;
            Ok(())
        })
        .unwrap();
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    // the rows, the order binding and the triggers are kept
    let p2 = db.with(|c| rsp_server::db::get_profile(c, 2)).unwrap().unwrap();
    assert_eq!((p2.iccid.as_str(), p2.state.as_str(), p2.eid.as_deref(), p2.order_id, p2.binding_gen), ("8900101000000000370", "installed", Some("E1"), Some(5), 3));
    let triggers: i64 = db.with(|c| Ok(c.query_row("SELECT count(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='profiles'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(triggers, 3);
    db.with(|c| Ok(c.execute("DELETE FROM profiles WHERE id=1", [])?)).unwrap();
    // new rows start above every id named anywhere, and deleted ids never return
    let add = |iccid: &str, mid: &str| {
        db.with(|c| {
            c.execute("INSERT INTO orders(matching_id, kind, created_at, tenant_id) VALUES (?1, 'single', 0, 1)", [mid])?;
            let o = c.last_insert_rowid();
            c.execute("INSERT INTO profiles(tenant_id, iccid, upp, state, created_at, updated_at) VALUES (1, ?1, ?2, 'available', 0, 0)", rsp_server::params![iccid, upp])?;
            Ok((c.last_insert_rowid(), o))
        })
        .unwrap()
    };
    let (p, o) = add("8900101000000000388", "AAAA-2");
    assert_eq!((p, o), (10, 13));
    db.with(|c| Ok(c.execute("DELETE FROM profiles WHERE id=10", [])? + c.execute("DELETE FROM orders WHERE id=13", [])?)).unwrap();
    assert_eq!(add("8900101000000000396", "AAAA-3"), (11, 14));
    // the bound profile's deletion still leaves its history marker
    db.with(|c| Ok(c.execute("DELETE FROM order_profiles WHERE profile_id=2", [])? + c.execute("DELETE FROM profiles WHERE id=2", [])?)).unwrap();
    let marker: i64 = db.with(|c| Ok(c.query_row("SELECT count(*) FROM notification_seq WHERE eid='E1' AND iccid='8900101000000000370'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(marker, 1);
    std::fs::remove_dir_all(&dir).ok();
}
