//! The ES9+ request log (`es9p_requests`) and download-refused events.

mod common;

use common::*;
use rsp_server::inventory::{self, OrderKind};
use rsp_server::queries::{self, RequestFilter};
use serde_json::json;
use veuicc::lpa::DownloadOutcome;

fn requests(h: &Harness, f: RequestFilter) -> Vec<rsp_server::db::Es9Request> {
    h.db.with(|c| queries::list_requests(c, rsp_server::tenancy::Scope::All, &f)).unwrap()
}

fn count(h: &Harness, sql: &str) -> i64 {
    h.db.with(|c| Ok(c.query_row(sql, [], |r| r.get(0))?)).unwrap()
}

#[tokio::test]
async fn every_es9_call_is_logged_with_its_context() {
    let h = Harness::new("rl-ok");
    let iccids = h.import(1, 1);
    let o = h.order(OrderKind::Single, &iccids);
    let mut card = h.card(1);
    let eid = card.state.eid.clone();
    h.lpa(&mut card).download(&h.ac(&o), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();

    let mut rows = requests(&h, RequestFilter::default());
    rows.reverse();
    let fns: Vec<&str> = rows.iter().map(|r| r.function.as_str()).collect();
    assert_eq!(fns, ["initiateAuthentication", "authenticateClient", "getBoundProfilePackage", "handleNotification"]);
    assert!(rows.iter().all(|r| r.result == "ok" && r.remote_addr.as_deref() == Some("192.0.2.10") && r.user_agent.as_deref() == Some("gsma-rsp-lpad")));
    let tid = rows[0].transaction_id.clone().unwrap();
    // the session keeps the device's address and User-Agent
    assert_eq!(count(&h, &format!("SELECT count(*) FROM sessions WHERE transaction_id='{tid}' AND remote_addr='192.0.2.10' AND user_agent='gsma-rsp-lpad'")), 1);
    assert!(rows.iter().all(|r| r.transaction_id.as_deref() == Some(tid.as_str())), "one session");
    for r in &rows[1..] {
        assert_eq!(r.eid.as_deref(), Some(eid.as_str()), "{}", r.function);
        assert_eq!(r.order_id, Some(o.id), "{}", r.function);
        assert_eq!(r.iccid.as_deref(), Some(iccids[0].as_str()), "{}", r.function);
    }
    // the matching ID is stored only as a hash
    assert_eq!(rows[1].matching_id_hash.as_deref(), Some(rsp_server::util::mid_hash(&o.matching_id).as_str()));
    assert_eq!(count(&h, &format!("SELECT count(*) FROM es9p_requests WHERE coalesce(message,'') || coalesce(matching_id_hash,'') LIKE '%{}%'", o.matching_id)), 0);
}

#[tokio::test]
async fn refused_downloads_are_logged_on_the_order() {
    let h = Harness::new("rl-refused");
    let iccids = h.import(1, 10);
    let o = h.order(OrderKind::Pool, &iccids);
    let mut c1 = h.card(1);
    assert!(matches!(h.lpa(&mut c1).download(&h.ac(&o), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    // the pool is exhausted for the next card
    let mut c2 = h.card(2);
    h.lpa(&mut c2).download(&h.ac(&o), None, None).await.unwrap_err();
    let refused = requests(&h, RequestFilter { function: Some("authenticateClient".into()), result: Some("failed".into()), ..Default::default() });
    assert_eq!(refused.len(), 1);
    let r = &refused[0];
    assert_eq!((r.result.as_str(), r.order_id, r.eid.as_deref()), ("8.2 3.7", Some(o.id), Some(c2.state.eid.as_str())));
    // and in the order's audit history, with the EID and the reason
    let ev = h.db.with(|c| queries::list_events(c, rsp_server::tenancy::Scope::All, &queries::EventFilter { order_id: Some(o.id), action: Some("download-refused".into()), ..Default::default() })).unwrap();
    assert_eq!(ev.len(), 1);
    let d = ev[0].detail.as_deref().unwrap();
    assert!(d.contains(&c2.state.eid) && d.contains("8.2 3.7") && d.contains("192.0.2.10"), "{d}");

    // revoked: refused at authenticateClient, also logged on the order
    inventory::revoke_order(&h.db, rsp_server::tenancy::Scope::All, o.id, "test").unwrap();
    let mut c3 = h.card(3);
    h.lpa(&mut c3).download(&h.ac(&o), None, None).await.unwrap_err();
    assert_eq!(count(&h, &format!("SELECT count(*) FROM events WHERE order_id={} AND action='download-refused'", o.id)), 2);
}

#[tokio::test]
async fn unknown_codes_and_protocol_errors_are_logged() {
    let h = Harness::new("rl-unknown");
    let mut card = h.card(1);
    // unknown matching ID: logged by hash, no order
    h.lpa(&mut card).download(&format!("LPA:1${ADDR}$NOT-A-REAL-CODE-123"), None, None).await.unwrap_err();
    let r = &requests(&h, RequestFilter { function: Some("authenticateClient".into()), ..Default::default() })[0];
    assert_eq!((r.result.as_str(), r.order_id), ("8.2.6 3.8", None));
    assert_eq!(r.matching_id_hash.as_deref(), Some(rsp_server::util::mid_hash("NOT-A-REAL-CODE-123").as_str()));
    assert_eq!(r.eid.as_deref(), Some(card.state.eid.as_str()));
    assert_eq!(count(&h, "SELECT count(*) FROM events WHERE action='download-refused'"), 0);

    // wrong SM-DP+ address
    let resp = h.post("initiateAuthentication", json!({"smdpAddress": "other.example", "euiccChallenge": "AAAAAAAAAAAAAAAAAAAAAA==", "euiccInfo1": ""})).await;
    assert_eq!(resp.status, 200);
    let r = &requests(&h, RequestFilter { function: Some("initiateAuthentication".into()), result: Some("failed".into()), ..Default::default() })[0];
    assert_eq!(r.result, "8.8.1 3.8");

    // rejected before parsing (header check)
    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri("/gsma/rsp2/es9plus/cancelSession")
        .header("content-type", "text/plain")
        .header("x-admin-protocol", "gsma/rsp/v2.2.0")
        .header("user-agent", axum::http::HeaderValue::from_bytes("LPA/1\t\u{85}é ".as_bytes()).unwrap())
        .body(axum::body::Body::from("x"))
        .unwrap();
    req.extensions_mut().insert(axum::extract::ConnectInfo::<std::net::SocketAddr>("198.51.100.4:9".parse().unwrap()));
    tower::ServiceExt::oneshot(h.router.clone(), req).await.unwrap();
    let r = &requests(&h, RequestFilter { remote_addr: Some("198.51.100.4".into()), ..Default::default() })[0];
    assert_eq!((r.function.as_str(), r.result.as_str()), ("cancelSession", "1.2.1 2.1"));
    // its User-Agent too, without control characters
    assert_eq!(r.user_agent.as_deref(), Some("LPA/1é"));
}

#[tokio::test]
async fn request_log_is_pruned_by_age_and_size() {
    let h = Harness::new("rl-prune");
    let mut card = h.card(1);
    for _ in 0..5 {
        let _ = h.lpa(&mut card).download(&format!("LPA:1${ADDR}$NOPE"), None, None).await;
    }
    let total = count(&h, "SELECT count(*) FROM es9p_requests");
    assert!(total >= 10);
    let limits = rsp_server::config::LimitsConfig { max_request_log_rows: 4, ..Default::default() };
    inventory::prune_with(&h.db, &limits).unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM es9p_requests"), 4);
    h.db.with(|c| Ok(c.execute("UPDATE es9p_requests SET at = at - 100 * 86400", [])?)).unwrap();
    inventory::prune_with(&h.db, &rsp_server::config::LimitsConfig::default()).unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM es9p_requests"), 0);
}

#[test]
fn request_log_table_is_added_to_existing_databases() {
    let dir = std::env::temp_dir().join(format!("rsp-rl-mig-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    {
        // a database from before the request log (3 migration steps applied)
        let db = rsp_server::db::Db::open_at_version(&path, 3).unwrap();
        assert!(db.with(|c| Ok(c.query_row("SELECT count(*) FROM es9p_requests", [], |r| r.get::<_, i64>(0))?)).is_err());
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    assert_eq!(db.with(|c| Ok(c.query_row("SELECT count(*) FROM es9p_requests", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}
