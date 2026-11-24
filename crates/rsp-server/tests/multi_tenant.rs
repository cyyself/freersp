//! Multi-tenancy: registration, isolation, per-tenant ICCIDs, notification
//! routing, encryption at rest, UPP policy, roles, API keys, quotas.

mod common;

use common::*;
use rsp_server::config::Registration;
use rsp_server::db::state;
use rsp_server::tenancy::{self, Scope};
use serde_json::{json, Value};
use veuicc::lpa::DownloadOutcome;

fn portal(tag: &str) -> Harness {
    Harness::with(tag, Options { portal: Some(Registration::Approval), ..Default::default() })
}

fn tenant_id(h: &Harness, slug: &str) -> i64 {
    h.db.with(|c| tenancy::find_tenant(c, slug)).unwrap().id
}

async fn import(c: &mut Http, slug: &str, iccid: &str, imsi: &str) -> Value {
    let r = c.post(&format!("/portal/api/t/{slug}/profiles/import"), json!({"files": [{"filename": format!("{iccid}.der"), "upp": upp_b64(iccid, imsi)}]})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    r.body["results"][0].clone()
}

async fn order(c: &mut Http, slug: &str, body: Value) -> Value {
    let r = c.post(&format!("/portal/api/t/{slug}/orders"), body).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    r.body["order"].clone()
}

fn ac(o: &Value) -> String {
    o["activation_code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn registration_verification_approval_and_login() {
    let h = portal("mt-reg");
    let mut c = h.portal_client();
    let reg = json!({"email": "Alice@Example.com", "password": "correct horse battery", "name": "Alice", "organization": "Acme Labs"});
    let r = c.post("/portal/auth/register", reg.clone()).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    // not before the address is confirmed
    let login = json!({"email": "alice@example.com", "password": "correct horse battery"});
    assert_eq!(c.post("/portal/auth/login", login.clone()).await.status, 403);
    let token = h.mailed_token("alice@example.com", "verify");
    assert_eq!(c.post("/portal/auth/verify", json!({"token": token})).await.status, 200);
    assert_eq!(c.post("/portal/auth/verify", json!({"token": token})).await.status, 400, "one-time link");
    assert_eq!(c.post("/portal/auth/login", json!({"email": "alice@example.com", "password": "wrong password!"})).await.status, 401);
    assert_eq!(c.post("/portal/auth/login", login).await.status, 200);
    let me = c.get("/portal/auth/me").await;
    assert_eq!(me.body["organisations"][0]["slug"], "acme-labs");
    assert_eq!(me.body["organisations"][0]["status"], "pending");
    assert_eq!(me.body["organisations"][0]["role"], "owner");

    // pending: read-only
    let r = c.post("/portal/api/t/acme-labs/profiles/import", json!({"files": [{"upp": upp_b64("8900101000000000017", "001010000000017")}]})).await;
    assert_eq!(r.status, 403);
    assert_eq!(c.get("/portal/api/t/acme-labs/profiles").await.status, 200);

    // a platform admin approves
    let mut a = h.admin_client();
    let r = a.patch("/api/tenants/acme-labs", json!({"status": "active"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM outbox WHERE to_addr='alice@example.com' AND subject LIKE '%active%'", [], |r| r.get::<_, i64>(0))?)).unwrap() == 1);
    let res = import(&mut c, "acme-labs", "8900101000000000017", "001010000000017").await;
    assert_eq!(res["ok"], true, "{res:?}");
    assert_eq!(res["imsi"], "001010000000017");

    // registering again with the same address reveals nothing, the owner gets a note
    let mut other = h.portal_client();
    other.peer = "198.51.100.77:1".parse().unwrap();
    assert_eq!(other.post("/portal/auth/register", reg).await.status, 200);
    let users: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?)).unwrap();
    assert_eq!(users, 1);
    let attempts: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM outbox WHERE subject LIKE '%sign-up attempt%'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(attempts, 1);
}

#[tokio::test]
async fn open_registration_activates_after_verification_and_invite_mode_refuses() {
    let h = Harness::with("mt-open", Options { portal: Some(Registration::Open), ..Default::default() });
    let mut c = h.portal_client();
    let r = c.post("/portal/auth/register", json!({"email": "bob@example.org", "password": "correct horse battery", "name": "Bob", "organization": "Bob's Lab"})).await;
    assert_eq!(r.status, 200);
    let t = h.mailed_token("bob@example.org", "verify");
    let r = c.post("/portal/auth/verify", json!({"token": t})).await;
    assert_eq!(r.body["organisations"][0]["status"], "active", "{:?}", r.body);

    let h = Harness::with("mt-invite", Options { portal: Some(Registration::Invite), ..Default::default() });
    let mut c = h.portal_client();
    let r = c.post("/portal/auth/register", json!({"email": "x@example.org", "password": "correct horse battery", "name": "X", "organization": "X"})).await;
    assert_eq!(r.status, 403);
}

#[tokio::test]
async fn tenants_are_isolated() {
    let h = portal("mt-iso");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org A").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org B").await;
    // the same public test profile in both tenants
    let iccid = "8900101000000000025";
    assert_eq!(import(&mut a, &sa, iccid, "001010000000025").await["ok"], true);
    assert_eq!(import(&mut b, &sb, iccid, "001010000000025").await["ok"], true);
    // but only once per tenant
    assert_eq!(import(&mut a, &sa, iccid, "001010000000025").await["ok"], false);
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let (oid, mid) = (oa["id"].as_i64().unwrap(), oa["matching_id"].as_str().unwrap().to_string());

    // B sees its own profile, not A's, and none of A's orders
    let p = b.get(&format!("/portal/api/t/{sb}/profiles/{iccid}")).await;
    assert_eq!(p.body["profile"]["tenant_id"], tenant_id(&h, &sb));
    assert_eq!(p.body["profile"]["order_id"], Value::Null);
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/profiles")).await.body["total"], 1);
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/orders")).await.body["orders"].as_array().unwrap().len(), 0);
    for path in [format!("orders/{oid}"), format!("orders/{mid}"), format!("orders/{oid}/qr.svg"), format!("orders/{mid}/qr.png")] {
        assert_eq!(b.get(&format!("/portal/api/t/{sb}/{path}")).await.status, 404, "{path}");
    }
    assert_eq!(b.post(&format!("/portal/api/t/{sb}/orders/{oid}/revoke"), json!({})).await.status, 404);
    // A's profile by id cannot go into B's order
    let ta = tenant_id(&h, &sa);
    let a_pid = h.db.with(|c| Ok(c.query_row("SELECT id FROM profiles WHERE tenant_id=?1", [ta], |r| r.get::<_, i64>(0))?)).unwrap();
    let r = b.post(&format!("/portal/api/t/{sb}/orders"), json!({"kind": "single", "profiles": [format!("#{a_pid}")]})).await;
    assert_eq!(r.status, 404, "{:?}", r.body);
    // B cannot reach A's tenant at all
    for path in ["profiles", "orders", "events", "org", "org/members", "stats"] {
        assert_eq!(b.get(&format!("/portal/api/t/{sa}/{path}")).await.status, 404, "{path}");
    }
    assert_eq!(b.get("/portal/api/t/no-such-org/profiles").await.status, 404);
    // and no platform API
    assert_eq!(b.get("/portal/api/platform/tenants").await.status, 403);

    // logs are per tenant
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    for (what, key) in [("events", "events"), ("requests", "requests"), ("sessions", "sessions"), ("notifications", "notifications")] {
        let rb = b.get(&format!("/portal/api/t/{sb}/{what}")).await;
        let ra = a.get(&format!("/portal/api/t/{sa}/{what}")).await;
        let ids_a = ra.body[key].as_array().unwrap_or_else(|| panic!("{what}: {} {:?}", ra.status, ra.body)).len();
        assert!(ids_a > 0, "{what} of A");
        let tb = tenant_id(&h, &sb);
        assert!(rb.body[key].as_array().unwrap().iter().all(|r| r["tenant_id"] == tb), "{what} of B: {:?}", rb.body);
    }
    let nid = a.get(&format!("/portal/api/t/{sa}/notifications")).await.body["notifications"][0]["id"].as_i64().unwrap();
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/notifications/{nid}/raw")).await.status, 404);
    assert_eq!(a.get(&format!("/portal/api/t/{sa}/notifications/{nid}/raw")).await.status, 200);
    let sa_stats = a.get(&format!("/portal/api/t/{sa}/stats")).await.body;
    let sb_stats = b.get(&format!("/portal/api/t/{sb}/stats")).await.body;
    assert_eq!(sa_stats["profiles"]["by_state"]["installed"], 1, "{sa_stats}");
    assert_eq!(sb_stats["profiles"]["by_state"]["installed"], 0);
    assert_eq!(sb_stats["profiles"]["by_state"]["available"], 1);
}

#[tokio::test]
async fn same_iccid_in_two_tenants_follows_each_euicc() {
    let h = portal("mt-route");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org A").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org B").await;
    let iccid = "8900101000000000033";
    import(&mut a, &sa, iccid, "001010000000033").await;
    import(&mut b, &sb, iccid, "001010000000033").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let (mut c1, mut c2) = (h.card(1), h.card(2));
    assert!(matches!(h.lpa(&mut c1).download(&ac(&oa), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    assert!(matches!(h.lpa(&mut c2).download(&ac(&ob), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    h.lpa(&mut c1).process_notifications().await.unwrap();
    h.lpa(&mut c2).process_notifications().await.unwrap();
    let prof = |slug: &str| {
        let t = tenant_id(&h, slug);
        h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(t), iccid)).unwrap().unwrap()
    };
    assert_eq!((prof(&sa).state.as_str(), prof(&sa).eid), (state::INSTALLED, Some(c1.state.eid.clone())));
    assert_eq!((prof(&sb).state.as_str(), prof(&sb).eid), (state::INSTALLED, Some(c2.state.eid.clone())));
    // card 1's lifecycle only moves tenant A's copy
    c1.enable(iccid).unwrap();
    h.lpa(&mut c1).process_notifications().await.unwrap();
    c2.enable(iccid).unwrap();
    c2.disable(iccid).unwrap();
    h.lpa(&mut c2).process_notifications().await.unwrap();
    assert_eq!(prof(&sa).state, state::ENABLED);
    assert_eq!(prof(&sb).state, state::DISABLED);
    c1.disable(iccid).unwrap();
    c1.delete(iccid).unwrap();
    h.lpa(&mut c1).process_notifications().await.unwrap();
    assert_eq!(prof(&sa).state, state::DELETED);
    assert_eq!(prof(&sb).state, state::DISABLED);
    // the notifications are in each tenant's log
    let na = a.get(&format!("/portal/api/t/{sa}/notifications")).await.body["notifications"].as_array().unwrap().len();
    let nb = b.get(&format!("/portal/api/t/{sb}/notifications")).await.body["notifications"].as_array().unwrap().len();
    assert_eq!((na, nb), (4, 3));
    // a third eUICC naming the ambiguous ICCID moves nothing and is attributed to no tenant
    let mut c3 = h.card(3);
    c3.state.profiles.push(c2.state.profiles.iter().find(|p| p.iccid == iccid).unwrap().clone());
    c3.enable(iccid).unwrap();
    h.lpa(&mut c3).process_notifications().await.unwrap();
    assert_eq!(h.notification_count("flags LIKE '%ambiguous_iccid%' AND tenant_id IS NULL"), 1);
    assert_eq!(prof(&sb).state, state::DISABLED);
}

#[tokio::test]
async fn upps_are_encrypted_at_rest_per_tenant() {
    let h = portal("mt-enc");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org A").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org B").await;
    import(&mut a, &sa, "8900101000000000041", "001010000000041").await;
    import(&mut a, &sa, "8900101000000000058", "001010000000058").await;
    import(&mut b, &sb, "8900101000000000066", "001010000000066").await;
    let plain = rsp_asn1::saip::synthetic_upp_with_imsi("8900101000000000041", "001010000000041", 3, 400);
    let rows: Vec<(i64, i64, Vec<u8>)> = h
        .db
        .with(|c| {
            let mut s = c.prepare("SELECT id, tenant_id, upp FROM profiles ORDER BY id")?;
            let v = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rsp_server::sql::Result<_>>()?;
            Ok(v)
        })
        .unwrap();
    for (_, _, u) in &rows {
        assert!(rsp_server::store::is_sealed(u));
        assert!(!u.windows(64).any(|w| plain.windows(64).any(|p| p == w)), "no plaintext in the stored blob");
    }
    let keys: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(DISTINCT dek_wrapped) FROM tenants WHERE dek_wrapped IS NOT NULL", [], |r| r.get(0))?)).unwrap();
    assert_eq!(keys, 2, "one data key per tenant");
    assert_eq!(h.db.with(|c| h.db.keys.read_upp(c, rows[0].0)).unwrap().as_slice(), plain.as_slice());
    // a blob moved to another profile (same tenant) or tenant does not decrypt
    h.db.with(|c| Ok(c.execute("UPDATE profiles SET upp=?1 WHERE id=?2", rsp_server::params![rows[0].2, rows[1].0])?)).unwrap();
    h.db.with(|c| Ok(c.execute("UPDATE profiles SET upp=?1 WHERE id=?2", rsp_server::params![rows[0].2, rows[2].0])?)).unwrap();
    assert!(h.db.with(|c| h.db.keys.read_upp(c, rows[1].0)).is_err());
    assert!(h.db.with(|c| h.db.keys.read_upp(c, rows[2].0)).is_err());
    // ... and its download fails cleanly
    let o = order(&mut a, &sa, json!({"kind": "single", "profiles": ["8900101000000000058"]})).await;
    let mut card = h.card(1);
    let e = h.lpa(&mut card).download(&ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.8".into(), "4.2".into())), "{e:#}");
    assert_ne!(h.state_of_in(&sa, "8900101000000000058"), state::DOWNLOADED);

    // the database cannot be opened with another master key
    let wrong = rsp_server::store::Keyring::with_master(rsp_server::store::parse_master_key(&rsp_server::store::generate_master_key()).unwrap());
    assert!(h.reopen(wrong).is_err());
    // nor written to without one
    let plain_db = h.reopen(rsp_server::store::Keyring::plain()).unwrap();
    let r = rsp_server::inventory::import_profile(&plain_db, &rsp_server::inventory::ImportCtx::operator(1, "test"), &plain, &Default::default(), None);
    assert!(r.unwrap_err().to_string().contains("master_key_file"));
}

impl Harness {
    fn state_of_in(&self, slug: &str, iccid: &str) -> String {
        let t = tenant_id(self, slug);
        self.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(t), iccid)).unwrap().unwrap().state
    }
}

#[tokio::test]
async fn tenant_uploads_follow_the_upp_policy() {
    let h = portal("mt-policy");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org A").await;
    // test networks are fine
    assert_eq!(import(&mut a, &sa, "8900101000000000074", "001010000000074").await["ok"], true);
    assert_eq!(import(&mut a, &sa, "8900101000000000082", "999700000000082").await["ok"], true);
    // a real network is not
    let r = import(&mut a, &sa, "8900101000000000090", "310410000000090").await;
    assert_eq!(r["ok"], false);
    assert!(r["error"].as_str().unwrap().contains("IMSI 310410000000090"), "{r:?}");
    // no IMSI at all
    let no_imsi = rsp_server::es9p::b64_encode(&rsp_asn1::saip::synthetic_upp("8900101000000000108", "t", 1, 10));
    let r = a.post(&format!("/portal/api/t/{sa}/profiles/import"), json!({"files": [{"upp": no_imsi}]})).await;
    assert!(r.body["results"][0]["error"].as_str().unwrap().contains("no IMSI"), "{:?}", r.body);
    // applets
    let mut upp = rsp_asn1::saip::synthetic_upp_with_imsi("8900101000000000116", "001010000000116", 1, 10);
    let end = rsp_asn1::saip::split_pes(&upp).unwrap().last().unwrap().raw.len();
    let tail = upp.split_off(upp.len() - end);
    upp.extend(rsp_asn1::tlv::tlv(0xA8, &rsp_asn1::tlv::tlv(0xA0, &rsp_asn1::tlv::tlv(0x80, &[1]))));
    upp.extend(tail);
    let r = a.post(&format!("/portal/api/t/{sa}/profiles/import"), json!({"files": [{"upp": rsp_server::es9p::b64_encode(&upp)}]})).await;
    assert!(r.body["results"][0]["error"].as_str().unwrap().contains("applications"), "{:?}", r.body);
    // the IMSI comes from the UPP, so tenants cannot edit it
    assert_eq!(a.patch(&format!("/portal/api/t/{sa}/profiles/8900101000000000074"), json!({"imsi": "310410000000000"})).await.status, 403);
    assert_eq!(a.patch(&format!("/portal/api/t/{sa}/profiles/8900101000000000074"), json!({"name": "renamed"})).await.status, 200);

    // the platform grants the network to this tenant
    let mut admin = h.admin_client();
    let r = admin.patch(&format!("/api/tenants/{sa}"), json!({"extra_imsi_prefixes": ["31041"], "allow_applets": true})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(import(&mut a, &sa, "8900101000000000090", "310410000000090").await["ok"], true);
    let r = a.post(&format!("/portal/api/t/{sa}/profiles/import"), json!({"files": [{"upp": rsp_server::es9p::b64_encode(&upp)}]})).await;
    assert_eq!(r.body["results"][0]["ok"], true, "{:?}", r.body);
    // platform operators import without the policy (into the selected tenant)
    admin.req("POST", "/api/profiles/import", Some(json!({"files": [{"upp": no_imsi}]}))).await;
    let r = admin.post(&format!("/api/profiles/import?tenant={sa}"), json!({"files": [{"upp": rsp_server::es9p::b64_encode(&rsp_asn1::saip::synthetic_upp("8900101000000000124", "t", 1, 10))}]})).await;
    assert_eq!(r.body["results"][0]["ok"], true, "{:?}", r.body);
    assert_eq!(h.state_of_in(&sa, "8900101000000000124"), state::AVAILABLE);
    assert_eq!(h.state_of_in("default", "8900101000000000108"), state::AVAILABLE);
}

#[tokio::test]
async fn roles_invitations_and_api_keys() {
    let h = portal("mt-roles");
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Org R").await;
    import(&mut owner, &s, "8900101000000000132", "001010000000132").await;
    let r = owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "viewer@example.com", "role": "viewer"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let token = h.mailed_token("viewer@example.com", "invite");
    let mut v = h.portal_client();
    let info = v.post("/portal/auth/invite", json!({"token": token})).await;
    assert_eq!((info.body["role"].as_str(), info.body["account_exists"].as_bool()), (Some("viewer"), Some(false)));
    let r = v.post("/portal/auth/accept-invite", json!({"token": token, "name": "Vera", "password": "correct horse battery"})).await;
    assert_eq!((r.status, r.body["logged_in"].as_bool()), (200, Some(true)), "{:?}", r.body);
    // viewers read but don't change
    assert_eq!(v.get(&format!("/portal/api/t/{s}/profiles")).await.body["total"], 1);
    assert_eq!(v.post(&format!("/portal/api/t/{s}/orders"), json!({"kind": "single", "profiles": ["8900101000000000132"]})).await.status, 403);
    assert_eq!(v.post(&format!("/portal/api/t/{s}/profiles/import"), json!({"files": []})).await.status, 403);
    assert_eq!(v.get(&format!("/portal/api/t/{s}/org/api-keys")).await.status, 403);
    assert_eq!(v.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "x@example.com", "role": "owner"})).await.status, 403);
    // the owner promotes the viewer
    let members = owner.get(&format!("/portal/api/t/{s}/org/members")).await.body["members"].clone();
    let vid = members.as_array().unwrap().iter().find(|m| m["email"] == "viewer@example.com").unwrap()["user_id"].as_i64().unwrap();
    assert_eq!(owner.patch(&format!("/portal/api/t/{s}/org/members/{vid}"), json!({"role": "operator"})).await.status, 200);
    assert_eq!(v.post(&format!("/portal/api/t/{s}/orders"), json!({"kind": "single", "profiles": ["8900101000000000132"]})).await.status, 201);
    // the last owner cannot leave or step down
    let oid = members.as_array().unwrap().iter().find(|m| m["email"] == "owner@example.com").unwrap()["user_id"].as_i64().unwrap();
    assert_eq!(owner.patch(&format!("/portal/api/t/{s}/org/members/{oid}"), json!({"role": "viewer"})).await.status, 400);
    assert_eq!(owner.delete(&format!("/portal/api/t/{s}/org/members/{oid}")).await.status, 400);

    // API keys: shown once, scoped to the tenant, never manage the organisation
    let r = owner.post(&format!("/portal/api/t/{s}/org/api-keys"), json!({"name": "ci", "role": "operator"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let (kid, key) = (r.body["api_key"]["id"].as_i64().unwrap(), r.body["token"].as_str().unwrap().to_string());
    let stored: String = h.db.with(|c| Ok(c.query_row("SELECT key_hash FROM api_keys WHERE id=?1", [kid], |r| r.get(0))?)).unwrap();
    assert!(!stored.contains(&key[10..]));
    let mut k = Http::new(&h.portal);
    k.console_header = false;
    k.bearer = Some(key.clone());
    assert_eq!(import(&mut k, &s, "8900101000000000140", "001010000000140").await["ok"], true);
    assert_eq!(k.get(&format!("/portal/api/t/{s}/org/api-keys")).await.status, 403);
    let (_, other) = h.tenant_owner("other@example.com", "Other Org").await;
    assert_eq!(k.get(&format!("/portal/api/t/{other}/profiles")).await.status, 404);
    assert_eq!(k.get("/portal/api/platform/tenants").await.status, 403);
    // the audit log names the key
    let ev = owner.get(&format!("/portal/api/t/{s}/events?action=import")).await.body["events"].clone();
    assert!(ev.as_array().unwrap().iter().any(|e| e["actor"].as_str().unwrap().starts_with(&format!("key:{kid}:ci"))), "{ev:?}");
    assert_eq!(owner.delete(&format!("/portal/api/t/{s}/org/api-keys/{kid}")).await.status, 200);
    assert_eq!(k.get(&format!("/portal/api/t/{s}/profiles")).await.status, 401);

    // removed members lose access immediately
    assert_eq!(owner.delete(&format!("/portal/api/t/{s}/org/members/{vid}")).await.status, 200);
    assert_eq!(v.get(&format!("/portal/api/t/{s}/profiles")).await.status, 404);
}

#[tokio::test]
async fn quotas_and_suspension() {
    let h = portal("mt-quota");
    let (mut a, s) = h.tenant_owner("a@example.com", "Org Q").await;
    let mut admin = h.admin_client();
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"max_profiles": 3, "max_downloads_per_month": 1})).await.status, 200);
    for i in 0..3u64 {
        let iccid = format!("890010100000000{:04}", 200 + i);
        let iccid = format!("{iccid}{}", luhn(&iccid));
        assert_eq!(import(&mut a, &s, &iccid, &format!("0010100000{:05}", 200 + i)).await["ok"], true);
    }
    let r = import(&mut a, &s, "8900101000000000306", "001010000000306").await;
    assert!(r["error"].as_str().unwrap().contains("quota"), "{r:?}");
    let pool = order(&mut a, &s, json!({"kind": "pool", "count": 3})).await;
    let mut c1 = h.card(1);
    h.lpa(&mut c1).download(&ac(&pool), None, None).await.unwrap();
    // the second download this month exceeds the quota
    let mut c2 = h.card(2);
    let e = h.lpa(&mut c2).download(&ac(&pool), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2".into(), "3.7".into())));
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"max_downloads_per_month": null})).await.status, 200);
    h.lpa(&mut c2).download(&ac(&pool), None, None).await.unwrap();

    // suspended: codes refused, console read-only, data still readable
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"status": "suspended"})).await.status, 200);
    let mut c3 = h.card(3);
    let e = h.lpa(&mut c3).download(&ac(&pool), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2.6".into(), "3.8".into())));
    assert_eq!(a.post(&format!("/portal/api/t/{s}/orders/{}/revoke", pool["id"]), json!({})).await.status, 403);
    assert_eq!(a.get(&format!("/portal/api/t/{s}/orders")).await.status, 200);
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"status": "active"})).await.status, 200);
    h.lpa(&mut c3).download(&ac(&pool), None, None).await.unwrap();
    let org = a.get(&format!("/portal/api/t/{s}/org")).await.body;
    assert_eq!(org["usage"]["downloads_this_month"], 3, "{org:?}");
}

fn luhn(digits: &str) -> u32 {
    let sum: u32 = digits
        .chars()
        .rev()
        .enumerate()
        .map(|(i, ch)| {
            let d = ch.to_digit(10).unwrap();
            if i % 2 == 0 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    (10 - sum % 10) % 10
}

#[tokio::test]
async fn password_reset_lockout_and_csrf() {
    let h = portal("mt-reset");
    let (mut a, s) = h.tenant_owner("a@example.com", "Org P").await;
    let mut other = h.portal_client();
    assert_eq!(other.post("/portal/auth/forgot", json!({"email": "a@example.com"})).await.status, 200);
    assert_eq!(other.post("/portal/auth/forgot", json!({"email": "nobody@example.com"})).await.status, 200);
    assert_eq!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM outbox WHERE to_addr='nobody@example.com'", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);
    let t = h.mailed_token("a@example.com", "reset");
    assert_eq!(other.post("/portal/auth/reset", json!({"token": t, "password": "short"})).await.status, 400);
    assert_eq!(other.post("/portal/auth/reset", json!({"token": t, "password": "a brand new passphrase"})).await.status, 200);
    // the old session is gone, the new password works
    assert_eq!(a.get(&format!("/portal/api/t/{s}/profiles")).await.status, 401);
    assert_eq!(a.post("/portal/auth/login", json!({"email": "a@example.com", "password": "correct horse battery"})).await.status, 401);
    assert_eq!(a.post("/portal/auth/login", json!({"email": "a@example.com", "password": "a brand new passphrase"})).await.status, 200);

    // CSRF: the console header is required with a cookie
    a.console_header = false;
    assert_eq!(a.get(&format!("/portal/api/t/{s}/profiles")).await.status, 403);
    assert_eq!(a.post("/portal/auth/logout", json!({})).await.status, 403);
    a.console_header = true;
    assert_eq!(a.get(&format!("/portal/api/t/{s}/profiles")).await.status, 200);

    // one address is stopped after five failures, for this account only; the owner still gets in
    let mut x = h.portal_client();
    x.peer = "203.0.113.1:1".parse().unwrap();
    for _ in 0..5 {
        assert_eq!(x.post("/portal/auth/login", json!({"email": "a@example.com", "password": "wrong password!"})).await.status, 401);
    }
    assert_eq!(x.post("/portal/auth/login", json!({"email": "a@example.com", "password": "a brand new passphrase"})).await.status, 401);
    let mut owner = h.portal_client();
    owner.peer = "198.51.100.200:1".parse().unwrap();
    assert_eq!(owner.post("/portal/auth/login", json!({"email": "a@example.com", "password": "a brand new passphrase"})).await.status, 200);
    // many failing sources lock the account (50 failures)
    for i in 0..50 {
        let mut x = h.portal_client();
        x.peer = format!("203.0.{}.{}:1", 114 + i / 200, i % 200 + 1).parse().unwrap();
        assert_eq!(x.post("/portal/auth/login", json!({"email": "a@example.com", "password": "wrong password!"})).await.status, 401);
    }
    // locked: the right password is refused, with the same answer as a wrong one
    let mut x = h.portal_client();
    x.peer = "203.0.113.99:1".parse().unwrap();
    let r = x.post("/portal/auth/login", json!({"email": "a@example.com", "password": "a brand new passphrase"})).await;
    assert_eq!(r.status, 401);
    let r2 = x.post("/portal/auth/login", json!({"email": "nobody@example.com", "password": "a brand new passphrase"})).await;
    assert_eq!(r.body, r2.body);
}

#[tokio::test]
async fn platform_admins_manage_tenants_in_the_portal() {
    let h = portal("mt-platform");
    let hash = rsp_server::web::hash_password("platform admin pass", 1000);
    h.db.tx(|tx| -> anyhow::Result<_> { rsp_server::accounts::create_user(tx, "root@example.com", Some("Root"), Some(&hash), "active", true) }).unwrap();
    let mut p = h.portal_client();
    assert_eq!(p.post("/portal/auth/login", json!({"email": "root@example.com", "password": "platform admin pass"})).await.status, 200);
    // create a tenant with an invited owner
    let r = p.post("/portal/api/platform/tenants", json!({"name": "Invited Org", "owner_email": "boss@example.com"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let slug = r.body["tenant"]["slug"].as_str().unwrap().to_string();
    let t = h.mailed_token("boss@example.com", "invite");
    let mut boss = h.portal_client();
    assert_eq!(boss.post("/portal/auth/accept-invite", json!({"token": t, "name": "Boss", "password": "correct horse battery"})).await.status, 200);
    assert_eq!(boss.get("/portal/auth/me").await.body["organisations"][0]["role"], "owner");
    // the platform view spans tenants; a platform admin may act inside any tenant
    import(&mut boss, &slug, "8900101000000000157", "001010000000157").await;
    assert_eq!(p.get("/portal/api/platform/profiles").await.body["total"], 1);
    assert_eq!(p.get(&format!("/portal/api/t/{slug}/profiles")).await.body["total"], 1);
    let tl = p.get("/portal/api/platform/tenants").await.body;
    assert!(tl["tenants"].as_array().unwrap().iter().any(|t| t["slug"] == slug && t["owners"][0] == "boss@example.com"));
    // disable a user: sessions end
    let users = p.get("/portal/api/platform/users").await.body["users"].clone();
    let bid = users.as_array().unwrap().iter().find(|u| u["email"] == "boss@example.com").unwrap()["id"].as_i64().unwrap();
    assert_eq!(p.patch(&format!("/portal/api/platform/users/{bid}"), json!({"status": "disabled"})).await.status, 200);
    assert_eq!(boss.get("/portal/auth/me").await.status, 401);
    // deleting a tenant needs it suspended first, then removes everything
    assert_eq!(p.delete(&format!("/portal/api/platform/tenants/{slug}")).await.status, 400);
    assert_eq!(p.patch(&format!("/portal/api/platform/tenants/{slug}"), json!({"status": "suspended"})).await.status, 200);
    assert_eq!(p.delete(&format!("/portal/api/platform/tenants/{slug}")).await.status, 200);
    assert_eq!(p.get("/portal/api/platform/profiles").await.body["total"], 0);
    let outbox = p.get("/portal/api/platform/outbox").await;
    assert!(outbox.body["outbox"].as_array().unwrap().len() >= 2);
}

#[test]
fn single_tenant_databases_upgrade_to_the_default_tenant() {
    let dir = std::env::temp_dir().join(format!("rsp-mt-mig-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    {
        let db = rsp_server::db::Db::open_at_version(&path, 4).unwrap();
        let upp = rsp_asn1::saip::synthetic_upp("8900101000000000165", "t", 1, 10);
        db.with(|c| {
            c.execute("INSERT INTO orders(id, matching_id, kind, created_at) VALUES (7, 'OLD-CODE', 'single', 0)", [])?;
            c.execute("INSERT INTO profiles(id, iccid, upp, state, order_id, created_at, updated_at) VALUES (3, '8900101000000000165', ?1, 'installed', 7, 0, 0)", [upp])?;
            c.execute("INSERT INTO order_profiles(order_id, profile_id, position) VALUES (7, 3, 0)", [])?;
            c.execute("INSERT INTO events(at, profile_id, order_id, actor, action) VALUES (0, 3, 7, 'x', 'import')", [])?;
            Ok(())
        })
        .unwrap();
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    let p = db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::All, "8900101000000000165")).unwrap().unwrap();
    assert_eq!((p.id, p.tenant_id, p.state.as_str(), p.order_id), (3, 1, "installed", Some(7)));
    let o = db.with(|c| rsp_server::inventory::find_order(c, Scope::Tenant(1), "OLD-CODE")).unwrap().unwrap();
    assert_eq!(o.tenant_id, 1);
    let ev = db.with(|c| rsp_server::queries::list_events(c, Scope::Tenant(1), &Default::default())).unwrap();
    assert_eq!(ev.len(), 1);
    // the same ICCID can now exist in another tenant
    let t2 = db.tx(|tx| -> anyhow::Result<_> { tenancy::create_tenant(tx, &tenancy::NewTenant { slug: "second".into(), name: "Second".into(), status: "active".into(), ..Default::default() }, "test") }).unwrap();
    let upp = rsp_asn1::saip::synthetic_upp("8900101000000000165", "t", 1, 10);
    rsp_server::inventory::import_profile(&db, &rsp_server::inventory::ImportCtx::operator(t2.id, "test"), &upp, &Default::default(), None).unwrap();
    assert!(db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::All, "8900101000000000165")).is_err(), "ambiguous across tenants");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tenants_cannot_hijack_another_tenants_euicc() {
    let h = portal("mt-hijack");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org A").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org B").await;
    let iccid = "8900101000000000173";
    import(&mut a, &sa, iccid, "001010000000173").await;
    import(&mut b, &sb, iccid, "001010000000173").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    let eid = card.state.eid.clone();
    // B may not bind its copy to A's eUICC by hand ...
    let r = b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "installed", "eid": eid})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("platform operator"));
    let r = b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "installed"})).await;
    assert_eq!(r.status, 400);
    // ... and getting it downloaded onto that card fails (the card has the ICCID already)
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let _ = h.lpa(&mut card).download(&ac(&ob), None, None).await;
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::FAILED);
    // the card's notifications still go to A's copy
    card.enable(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::ENABLED);
    assert_eq!(h.state_of_in(&sb, iccid), state::FAILED);
    // the platform operator can bind by hand
    let mut admin = h.admin_client();
    let r = admin.post(&format!("/api/profiles/{iccid}/state?tenant={sb}"), json!({"state": "retired", "eid": eid})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    // custom matching IDs are for the platform only (they are global secrets,
    // and "already in use" would tell a tenant about another tenant's codes)
    import(&mut a, &sa, "8900101000000000181", "001010000000181").await;
    let r = a.post(&format!("/portal/api/t/{sa}/orders"), json!({"kind": "single", "profiles": ["8900101000000000181"], "matching_id": "ACME-LAB-CODE-0001"})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    let r = admin.post(&format!("/api/orders?tenant={sa}"), json!({"kind": "single", "profiles": ["8900101000000000181"], "matching_id": "ACME-LAB-CODE-0001"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
}

#[tokio::test]
async fn large_imports_pass_the_portal_bridge() {
    let h = portal("mt-big");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org Big").await;
    let files: Vec<Value> = (0..120u64)
        .map(|i| {
            let iccid = format!("89001017000000{:05}", i);
            let upp = rsp_asn1::saip::synthetic_upp_with_imsi(&iccid, &format!("00101700{:07}", i), 20, 1000);
            json!({"filename": format!("{iccid}.der"), "upp": rsp_server::es9p::b64_encode(&upp)})
        })
        .collect();
    let body = json!({ "files": files });
    assert!(body.to_string().len() > 2 * 1024 * 1024);
    let r = a.post(&format!("/portal/api/t/{sa}/profiles/import"), body).await;
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.raw[..r.raw.len().min(200)]));
    assert_eq!(r.body["results"].as_array().unwrap().iter().filter(|x| x["ok"] == true).count(), 120);
}

#[tokio::test]
async fn abandoned_sign_ups_are_pruned() {
    let h = portal("mt-prune");
    let mut c = h.portal_client();
    for (i, e) in ["old@example.com", "new@example.com"].iter().enumerate() {
        c.peer = format!("198.51.100.{}:1", 50 + i).parse().unwrap();
        let r = c.post("/portal/auth/register", json!({"email": e, "password": "correct horse battery", "name": "X", "organization": format!("Org {i}")})).await;
        assert_eq!(r.status, 200);
    }
    h.db.with(|c| Ok(c.execute("UPDATE users SET created_at = created_at - 8 * 86400 WHERE email='old@example.com'", [])?)).unwrap();
    rsp_server::inventory::prune_with(&h.db, &Default::default()).unwrap();
    let users: Vec<String> = h.db.with(|c| {
        let mut s = c.prepare("SELECT email FROM users ORDER BY id")?;
        let v = s.query_map([], |r| r.get(0))?.collect::<rsp_server::sql::Result<_>>()?;
        Ok(v)
    }).unwrap();
    assert_eq!(users, vec!["new@example.com".to_string()]);
    let tenants: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM tenants WHERE slug LIKE 'org-%'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(tenants, 1, "the abandoned organisation went with its account");
    // the address can register again
    c.peer = "198.51.100.70:1".parse().unwrap();
    assert_eq!(c.post("/portal/auth/register", json!({"email": "old@example.com", "password": "correct horse battery", "name": "X", "organization": "Again"})).await.status, 200);
    assert!(h.mailed_token("old@example.com", "verify").len() == 64);
}


#[tokio::test]
async fn an_invitation_does_not_activate_someone_elses_sign_up() {
    let h = portal("mt-squat");
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Org S").await;
    // an attacker registers the victim's address (unconfirmed, attacker's password)
    let mut attacker = h.portal_client();
    attacker.peer = "198.51.100.66:1".parse().unwrap();
    let r = attacker.post("/portal/auth/register", json!({"email": "victim@example.com", "password": "attacker password!", "name": "V", "organization": "Squat"})).await;
    assert_eq!(r.status, 200);
    // the owner invites the victim; the invitation lists no account details
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "victim@example.com", "role": "operator"})).await.status, 201);
    let inv = owner.get(&format!("/portal/api/t/{s}/org/invitations")).await.body;
    assert!(inv["invitations"][0].get("user_id").is_none(), "{inv:?}");
    // the victim is asked for a password, as for a new account
    let token = h.mailed_token("victim@example.com", "invite");
    let mut victim = h.portal_client();
    let info = victim.post("/portal/auth/invite", json!({"token": token})).await;
    assert_eq!(info.body["account_exists"], false, "{:?}", info.body);
    let r = victim.post("/portal/auth/accept-invite", json!({"token": token})).await;
    assert_eq!(r.status, 400, "a password is required");
    let r = victim.post("/portal/auth/accept-invite", json!({"token": token, "name": "Victim", "password": "victim's own password"})).await;
    assert_eq!((r.status, r.body["logged_in"].as_bool()), (200, Some(true)), "{:?}", r.body);
    // the attacker's password no longer works; the old confirmation link is dead
    let r = attacker.post("/portal/auth/login", json!({"email": "victim@example.com", "password": "attacker password!"})).await;
    assert_eq!(r.status, 401);
    let mut x = h.portal_client();
    let old_verify = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM email_tokens WHERE purpose='verify' AND used_at IS NULL", [], |r| r.get::<_, i64>(0))?)).unwrap();
    assert_eq!(old_verify, 0);
    assert_eq!(x.post("/portal/auth/login", json!({"email": "victim@example.com", "password": "victim's own password"})).await.status, 200);
    assert_eq!(victim.get(&format!("/portal/api/t/{s}/profiles")).await.status, 200);
}

#[tokio::test]
async fn suspended_owners_cannot_grant_access() {
    let h = portal("mt-susp");
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Org Z").await;
    let r = owner.post(&format!("/portal/api/t/{s}/org/api-keys"), json!({"name": "before", "role": "viewer"})).await;
    let kid = r.body["api_key"]["id"].as_i64().unwrap();
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "late@example.com", "role": "viewer"})).await.status, 201);
    let invite = h.mailed_token("late@example.com", "invite");
    let mut admin = h.admin_client();
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"status": "suspended"})).await.status, 200);
    for (path, body) in [
        ("org/api-keys", json!({"name": "k", "role": "viewer"})),
        ("org/invitations", json!({"email": "x@example.com", "role": "viewer"})),
    ] {
        assert_eq!(owner.post(&format!("/portal/api/t/{s}/{path}"), body).await.status, 403, "{path}");
    }
    assert_eq!(owner.patch(&format!("/portal/api/t/{s}/org"), json!({"name": "Renamed"})).await.status, 403);
    // reducing access stays possible
    assert_eq!(owner.delete(&format!("/portal/api/t/{s}/org/api-keys/{kid}")).await.status, 200);
    // and an invitation cannot be redeemed meanwhile
    let mut late = h.portal_client();
    let r = late.post("/portal/auth/accept-invite", json!({"token": invite, "name": "Late", "password": "correct horse battery"})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
}

#[tokio::test]
async fn a_retried_bpp_is_charged_once_and_foreign_notifications_stay_private() {
    let h = portal("mt-ledger");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org L").await;
    let mut admin = h.admin_client();
    assert_eq!(admin.patch(&format!("/api/tenants/{sa}"), json!({"max_downloads_per_month": 1})).await.status, 200);
    let iccid = "8900101000000000199";
    import(&mut a, &sa, iccid, "001010000000199").await;
    let o = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    // the BPP is lost (LPA stops after getBoundProfilePackage), the same card retries
    let _ = h.lpa(&mut card).download(&ac(&o), None, Some(veuicc::lpa::StopAfter::GetBoundProfilePackage)).await;
    assert_eq!(h.state_of_in(&sa, iccid), state::DOWNLOADED);
    assert!(matches!(h.lpa(&mut card).download(&ac(&o), None, None).await.unwrap(), DownloadOutcome::Installed { .. }));
    assert_eq!(a.get(&format!("/portal/api/t/{sa}/org")).await.body["usage"]["downloads_this_month"], 1);
    h.lpa(&mut card).process_notifications().await.unwrap();

    // another eUICC holding the same ICCID (not from this tenant) sends a notification:
    // recorded for the platform, invisible to the tenant
    let mut other = h.card(2);
    other.state.profiles.push(card.state.profiles.iter().find(|p| p.iccid == iccid).unwrap().clone());
    other.enable(iccid).unwrap();
    h.lpa(&mut other).process_notifications().await.unwrap();
    assert_eq!(h.notification_count(&format!("eid='{}' AND flags LIKE '%eid_conflict%' AND tenant_id IS NULL", other.state.eid)), 1);
    let seen = a.get(&format!("/portal/api/t/{sa}/notifications")).await.body["notifications"].as_array().unwrap().iter().any(|n| n["eid"] == other.state.eid);
    assert!(!seen, "the tenant must not see another eUICC's notification");
    assert_eq!(h.state_of_in(&sa, iccid), state::INSTALLED);
}

#[tokio::test]
async fn pending_owners_send_no_mail_and_old_invitations_die() {
    let h = portal("mt-pending");
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Org P2").await;
    // a re-invitation (with another role) voids the earlier link
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "c@example.com", "role": "operator"})).await.status, 201);
    let first = h.mailed_token("c@example.com", "invite");
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "c@example.com", "role": "viewer"})).await.status, 201);
    let mut c = h.portal_client();
    assert_eq!(c.post("/portal/auth/invite", json!({"token": first})).await.status, 400);
    let second = h.mailed_token("c@example.com", "invite");
    assert_eq!(c.post("/portal/auth/invite", json!({"token": second})).await.body["role"], "viewer");
    // the tenant sees an unchanged IMSI as no change
    import(&mut owner, &s, "8900101000000000207", "001010000000207").await;
    assert_eq!(owner.patch(&format!("/portal/api/t/{s}/profiles/8900101000000000207"), json!({"name": "x", "imsi": "001010000000207"})).await.status, 200);
    // a refused download (bound to another EID) is in the tenant's session log
    let o = order(&mut owner, &s, json!({"kind": "single", "profiles": ["8900101000000000207"], "bound_eid": "89049032000000000000000000001230"})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&o), None, None).await.unwrap_err();
    let sessions = owner.get(&format!("/portal/api/t/{s}/sessions?state=failed")).await.body["sessions"].clone();
    assert_eq!(sessions.as_array().unwrap().len(), 1, "{sessions:?}");
    assert_eq!(sessions[0]["eid"], card.state.eid);
    // back to pending: read-only, no invitations
    let mut admin = h.admin_client();
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"status": "pending"})).await.status, 200);
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "d@example.com", "role": "viewer"})).await.status, 403);
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/api-keys"), json!({"name": "k", "role": "viewer"})).await.status, 403);
}

#[tokio::test]
async fn stale_authority_and_keyless_writers_are_refused() {
    let h = portal("mt-stale");
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Org T").await;
    let tid = tenant_id(&h, &s);
    // a second owner who is removed while one of their requests is in flight:
    // the handler (behind the bridge) re-checks inside its transaction
    let hash = rsp_server::web::hash_password("correct horse battery", 1000);
    let uid = h
        .db
        .tx(|tx| -> anyhow::Result<i64> {
            let u = rsp_server::accounts::create_user(tx, "gone@example.com", None, Some(&hash), "active", false)?;
            rsp_server::accounts::add_member(tx, tid, u.id, rsp_server::tenancy::Role::Owner, "test")?;
            Ok(u.id)
        })
        .unwrap();
    let members = owner.get(&format!("/portal/api/t/{s}/org/members")).await.body["members"].clone();
    assert_eq!(members.as_array().unwrap().len(), 2);
    assert_eq!(owner.delete(&format!("/portal/api/t/{s}/org/members/{uid}")).await.status, 200);
    let app = std::sync::Arc::new(rsp_server::admin::AdminState { cfg: h.cfg.clone(), db: h.db.clone(), pki: h.state.pki.clone(), token: String::new(), started_at: 0, imports: Default::default() });
    let inner = rsp_server::admin::resources().with_state(app);
    let stale = rsp_server::admin::Ctx {
        scope: Scope::Tenant(tid),
        actor: "user:gone@example.com".into(),
        access: rsp_server::admin::Access::Member { role: rsp_server::tenancy::Role::Owner, tenant_active: true, tenant_suspended: false },
        user_id: Some(uid),
        key_id: None,
    };
    let mut req = axum::http::Request::builder().method("POST").uri("/org/api-keys").header("content-type", "application/json").body(axum::body::Body::from(r#"{"name":"late","role":"operator"}"#)).unwrap();
    req.extensions_mut().insert(stale);
    let resp = tower::ServiceExt::oneshot(inner, req).await.unwrap();
    assert_eq!(resp.status(), 400);
    let keys: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM api_keys", [], |r| r.get(0))?)).unwrap();
    assert_eq!(keys, 0);

    // a failed duplicate cannot be declared installed by its tenant
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org T2").await;
    let iccid = "8900101000000000215";
    import(&mut owner, &s, iccid, "001010000000215").await;
    import(&mut b, &sb, iccid, "001010000000215").await;
    let oa = order(&mut owner, &s, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    let _ = h.lpa(&mut card).download(&ac(&ob), None, None).await;
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::FAILED);
    let r = b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "installed"})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    // two copies "installed" on one eUICC (only the platform can do that): nobody gets
    // the notification rather than a guess
    let tb = tenant_id(&h, &sb);
    h.db.with(|c| Ok(c.execute("UPDATE profiles SET state='installed', updated_at=updated_at+1000 WHERE tenant_id=?1", [tb])?)).unwrap();
    card.enable(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&s, iccid), state::INSTALLED);
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
    assert_eq!(h.notification_count("flags LIKE '%ambiguous_iccid%' AND tenant_id IS NULL"), 1);

    // the order cap is enforced where the order is inserted
    let spec = rsp_server::inventory::OrderSpec {
        kind: rsp_server::inventory::OrderKind::Single,
        profile_ids: vec![],
        matching_id: None,
        max_downloads: None,
        bound_eid: None,
        expires_at: None,
        confirmation_code: None,
        note: None,
        tenant_order_cap: Some(1),
    };
    import(&mut owner, &s, "8900101000000000223", "001010000000223").await;
    let pid = h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tid), "8900101000000000223")).unwrap().unwrap().id;
    let err = rsp_server::inventory::create_order(&h.db, Scope::Tenant(tid), &rsp_server::inventory::OrderSpec { profile_ids: vec![pid], ..spec }, "test").unwrap_err();
    assert!(err.to_string().contains("limit is 1"), "{err}");

    // a converted database refuses writers without the master key, even with no tenant key yet
    h.db.tx(|tx| h.db.keys.encrypt_plaintext(tx, false)).unwrap();
    let plain = h.reopen(rsp_server::store::Keyring::plain()).unwrap();
    let t2 = plain.tx(|tx| tenancy::create_tenant(tx, &tenancy::NewTenant { slug: "fresh".into(), name: "Fresh".into(), status: "active".into(), ..Default::default() }, "test")).unwrap();
    let upp = rsp_asn1::saip::synthetic_upp("8900101000000000231", "t", 1, 10);
    let e = rsp_server::inventory::import_profile(&plain, &rsp_server::inventory::ImportCtx::operator(t2.id, "test"), &upp, &Default::default(), None).unwrap_err();
    assert!(e.to_string().contains("master_key_file"), "{e}");
}

#[tokio::test]
async fn a_disabled_co_owner_can_be_removed() {
    let h = portal("mt-coowner");
    let (mut alice, s) = h.tenant_owner("alice@example.com", "Org C").await;
    let tid = tenant_id(&h, &s);
    let hash = rsp_server::web::hash_password("correct horse battery", 1000);
    let bob = h
        .db
        .tx(|tx| -> anyhow::Result<i64> {
            let u = rsp_server::accounts::create_user(tx, "bob@example.com", None, Some(&hash), "active", false)?;
            rsp_server::accounts::add_member(tx, tid, u.id, rsp_server::tenancy::Role::Owner, "test")?;
            tx.execute("UPDATE users SET status='disabled' WHERE id=?1", [u.id])?;
            Ok(u.id)
        })
        .unwrap();
    let alice_id = h.db.with(|c| rsp_server::accounts::get_user_by_email(c, "alice@example.com")).unwrap().unwrap().id;
    // alice is the only active owner: she cannot leave, but may remove disabled bob
    assert_eq!(alice.delete(&format!("/portal/api/t/{s}/org/members/{alice_id}")).await.status, 400);
    assert_eq!(alice.delete(&format!("/portal/api/t/{s}/org/members/{bob}")).await.status, 200);
}

#[tokio::test]
async fn policy_is_rechecked_at_delivery_and_fresh_bindings_are_charged() {
    let h = portal("mt-r3");
    let (mut a, s) = h.tenant_owner("a@example.com", "Org R3").await;
    let mut admin = h.admin_client();
    // a granted network, uploaded, then the grant is withdrawn: no more deliveries
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"extra_imsi_prefixes": ["31041"]})).await.status, 200);
    assert_eq!(import(&mut a, &s, "8900101000000000249", "310410000000249").await["ok"], true);
    let o = order(&mut a, &s, json!({"kind": "single", "profiles": ["8900101000000000249"]})).await;
    assert_eq!(admin.patch(&format!("/api/tenants/{s}"), json!({"extra_imsi_prefixes": []})).await.status, 200);
    let mut card = h.card(1);
    let e = h.lpa(&mut card).download(&ac(&o), None, None).await.unwrap_err();
    assert_eq!(server_error(&e), Some(("8.2".into(), "3.7".into())));

    // a profile delivered, deleted, recycled and delivered again to the same eUICC
    // in the same month is two deliveries
    let iccid = "8900101000000000256";
    import(&mut a, &s, iccid, "001010000000256").await;
    let o1 = order(&mut a, &s, json!({"kind": "single", "profiles": [iccid]})).await;
    h.lpa(&mut card).download(&ac(&o1), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    card.delete(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(a.post(&format!("/portal/api/t/{s}/profiles/{iccid}/state"), json!({"state": "available"})).await.status, 200);
    let o2 = order(&mut a, &s, json!({"kind": "single", "profiles": [iccid]})).await;
    h.lpa(&mut card).download(&ac(&o2), None, None).await.unwrap();
    assert_eq!(a.get(&format!("/portal/api/t/{s}/org")).await.body["usage"]["downloads_this_month"], 2);

    // a CDMA identity outside the allowed ranges is refused like an IMSI
    let base = rsp_asn1::saip::synthetic_upp_with_imsi("8900101000000000264", "001010000000264", 1, 10);
    let pes = rsp_asn1::saip::split_pes(&base).unwrap();
    let mut ef = vec![0x00, 0x8d, 0x03, 0xcb, 0x11, 0x03, 0x34, 0x80, 209, 0x00]; // MCC 310
    let adf = rsp_asn1::tlv::tlv(0xA2, &rsp_asn1::tlv::tlv(0xA1, &[rsp_asn1::tlv::tlv(0x83, &[0x7F, 0xE0]), rsp_asn1::tlv::tlv(0x84, &[0xA0, 0x00, 0x00, 0x03, 0x43, 0x10, 0x02, 0xFF])].concat()));
    let csim = rsp_asn1::tlv::tlv(0xB9, &[rsp_asn1::tlv::tlv(0xA0, &rsp_asn1::tlv::tlv(0x80, &[1])), adf.clone(), rsp_asn1::tlv::tlv(0xA5, &rsp_asn1::tlv::tlv(0x83, &ef))].concat());
    let mut upp = pes[0].raw.to_vec();
    upp.extend_from_slice(&csim);
    for p in &pes[1..] {
        upp.extend_from_slice(p.raw);
    }
    let r = a.post(&format!("/portal/api/t/{s}/profiles/import"), json!({"files": [{"upp": rsp_server::es9p::b64_encode(&upp)}]})).await;
    assert!(r.body["results"][0]["error"].as_str().unwrap().contains("IMSI 310"), "{:?}", r.body);
    ef[8] = 0xde;
    ef[9] = 0x03; // MCC 001
    let _ = ef;
}

#[tokio::test]
async fn recovery_links_are_coalesced_not_voided() {
    let h = portal("mt-links");
    let (_a, _s) = h.tenant_owner("a@example.com", "Org L2").await;
    let mut x = h.portal_client();
    assert_eq!(x.post("/portal/auth/forgot", json!({"email": "a@example.com"})).await.status, 200);
    let first = h.mailed_token("a@example.com", "reset");
    // a stranger asking again neither sends another link nor voids the first
    let mut y = h.portal_client();
    y.peer = "198.51.100.99:1".parse().unwrap();
    assert_eq!(y.post("/portal/auth/forgot", json!({"email": "a@example.com"})).await.status, 200);
    let mails: i64 = h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM outbox WHERE to_addr='a@example.com' AND subject LIKE '%reset%'", [], |r| r.get(0))?)).unwrap();
    assert_eq!(mails, 1);
    assert_eq!(x.post("/portal/auth/reset", json!({"token": first, "password": "a brand new passphrase"})).await.status, 200);
}

#[tokio::test]
async fn round_three_bindings_rotation_and_members() {
    let h = portal("mt-r3g");
    let (mut a, s) = h.tenant_owner("a@example.com", "Org G").await;
    // a reservation that is cancelled by the tenant does not keep its binding
    let iccid = "8900101000000000272";
    import(&mut a, &s, iccid, "001010000000272").await;
    let o = order(&mut a, &s, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&o), None, Some(veuicc::lpa::StopAfter::AuthenticateClient)).await.unwrap();
    assert_eq!(h.state_of_in(&s, iccid), state::RESERVED);
    assert_eq!(a.post(&format!("/portal/api/t/{s}/profiles/{iccid}/state"), json!({"state": "failed"})).await.status, 400);
    assert_eq!(a.post(&format!("/portal/api/t/{s}/profiles/{iccid}/state"), json!({"state": "retired"})).await.status, 200);
    let tid = tenant_id(&h, &s);
    let p = h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tid), iccid)).unwrap().unwrap();
    assert_eq!((p.state.as_str(), p.eid), (state::RETIRED, None));

    // viewers and API keys don't list the members
    let r = a.post(&format!("/portal/api/t/{s}/org/api-keys"), json!({"name": "ci", "role": "viewer"})).await;
    let mut k = Http::new(&h.portal);
    k.console_header = false;
    k.bearer = Some(r.body["token"].as_str().unwrap().into());
    assert_eq!(k.get(&format!("/portal/api/t/{s}/org/members")).await.status, 403);

    // master key rotation replaces the tenant keys and re-encrypts every UPP
    let i2 = "8900101000000000280";
    import(&mut a, &s, i2, "001010000000280").await;
    let before: Vec<u8> = h.db.with(|c| Ok(c.query_row("SELECT dek_wrapped FROM tenants WHERE id=?1", [tid], |r| r.get(0))?)).unwrap();
    let new = rsp_server::store::Keyring::with_master(rsp_server::store::parse_master_key(&rsp_server::store::generate_master_key()).unwrap());
    let (t, n) = h.db.tx(|tx| h.db.keys.rotate_all(tx, &new)).unwrap();
    assert_eq!((t, n), (1, 2));
    h.db.scrub().unwrap();
    assert!(!h.db.scrub_pending().unwrap());
    drop(h.db.with(|c| Ok(c.execute("SELECT 1", [])?)));
    let after: Vec<u8> = h.db.with(|c| Ok(c.query_row("SELECT dek_wrapped FROM tenants WHERE id=?1", [tid], |r| r.get(0))?)).unwrap();
    assert_ne!(before, after);
    let pid = h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tid), i2)).unwrap().unwrap().id;
    let upp = h.db.with(|c| new.read_upp(c, pid)).unwrap();
    assert_eq!(rsp_asn1::saip::parse_header(&upp).unwrap().iccid, i2);
    assert!(h.db.with(|c| h.db.keys.read_upp(c, pid)).is_err(), "the old master key opens nothing any more");
}

#[test]
fn a_transaction_guard_runs_inside_every_write_of_its_thread() {
    let db = rsp_server::db::Db::open_memory().unwrap();
    {
        let _g = rsp_server::db::TxGuard::set(|_| anyhow::bail!("access was revoked meanwhile"));
        let e = rsp_server::inventory::import_profile(&db, &rsp_server::inventory::ImportCtx::operator(1, "t"), &rsp_asn1::saip::synthetic_upp("8900101000000000298", "t", 1, 10), &Default::default(), None).unwrap_err();
        assert!(e.to_string().contains("revoked"));
    }
    // dropped: writes work again
    rsp_server::inventory::import_profile(&db, &rsp_server::inventory::ImportCtx::operator(1, "t"), &rsp_asn1::saip::synthetic_upp("8900101000000000298", "t", 1, 10), &Default::default(), None).unwrap();
}

#[tokio::test]
async fn a_retired_duplicate_does_not_blackhole_the_installed_copy() {
    let h = portal("mt-retired");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org RA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org RB").await;
    let iccid = "8900101000000000306";
    import(&mut a, &sa, iccid, "001010000000306").await;
    import(&mut b, &sb, iccid, "001010000000306").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    // B's copy is delivered to the same card (the install fails: duplicate ICCID)
    let _ = h.lpa(&mut card).download(&ac(&ob), None, None).await;
    assert_eq!(h.state_of_in(&sb, iccid), state::DOWNLOADED);
    // B retires it before the error PIR arrives
    assert_eq!(b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "retired"})).await.status, 200);
    h.lpa(&mut card).process_notifications().await.unwrap();
    let tb = tenant_id(&h, &sb);
    let pb = h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tb), iccid)).unwrap().unwrap();
    assert_eq!((pb.state.as_str(), pb.eid), (state::RETIRED, None), "the error PIR ended B's binding");
    // A's installed copy keeps getting its notifications
    card.enable(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::ENABLED);
}

#[tokio::test]
async fn a_failed_duplicate_stays_unrouted_when_retired() {
    let h = portal("mt-failret");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org FA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org FB").await;
    let iccid = "8900101000000000314";
    import(&mut a, &sa, iccid, "001010000000314").await;
    import(&mut b, &sb, iccid, "001010000000314").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    let _ = h.lpa(&mut card).download(&ac(&ob), None, None).await;
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::FAILED);
    assert_eq!(b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "retired"})).await.status, 200);
    let tb = tenant_id(&h, &sb);
    assert_eq!(h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(tb), iccid)).unwrap().unwrap().eid, None);
    card.enable(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::ENABLED);
}

#[test]
fn portal_uploads_of_databases_already_at_step_7_are_flagged() {
    let dir = std::env::temp_dir().join(format!("rsp-mt-prov-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    {
        let db = rsp_server::db::Db::open_at_version(&path, 7).unwrap();
        let upp = rsp_asn1::saip::synthetic_upp("8900101000000000322", "t", 1, 10);
        db.with(|c| {
            c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, created_at, updated_at) VALUES (5, 1, '8900101000000000322', ?1, 'available', 0, 0)", [upp])?;
            c.execute("INSERT INTO events(at, profile_id, actor, action, tenant_id) VALUES (0, 5, 'key:3:ci', 'import', 1)", [])?;
            Ok(())
        })
        .unwrap();
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    let flag: i64 = db.with(|c| Ok(c.query_row("SELECT tenant_upload FROM profiles WHERE id=5", [], |r| r.get(0))?)).unwrap();
    assert_eq!(flag, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_delayed_notification_of_an_earlier_binding_is_stale_for_the_next() {
    let h = portal("mt-delayed");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org DA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org DB").await;
    let iccid = "8900101000000000330";
    import(&mut a, &sa, iccid, "001010000000330").await;
    import(&mut b, &sb, iccid, "001010000000330").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    card.enable(iccid).unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    // disable then delete A's copy; the disable notification is held back
    card.disable(iccid).unwrap();
    card.delete(iccid).unwrap();
    let disable = card.state.notifications.remove(0);
    assert_eq!(disable.operation, rsp_asn1::pmo::DISABLE);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::DELETED);
    // B's copy goes onto the same card; its PIR is not delivered yet
    h.lpa(&mut card).download(&ac(&ob), None, None).await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::DOWNLOADED);
    // the old disable arrives first: stale for B (platform-only), B's PIR then applies
    card.state.notifications.insert(0, disable);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
    assert_eq!(h.notification_count("operation='disable' AND flags LIKE '%stale%' AND tenant_id IS NULL"), 1);
    let seen = b.get(&format!("/portal/api/t/{sb}/notifications")).await.body["notifications"].as_array().unwrap().iter().any(|n| n["operation"] == "disable");
    assert!(!seen);

    // bodies: small everywhere but the import; the import list is bounded while read
    let big = "x".repeat(300 * 1024);
    assert_eq!(b.patch(&format!("/portal/api/t/{sb}/profiles/{iccid}"), json!({"name": big})).await.status, 413);
    let files: Vec<Value> = (0..1001).map(|_| json!({"upp": ""})).collect();
    let r = b.post(&format!("/portal/api/t/{sb}/profiles/import"), json!({"files": files})).await;
    assert_eq!(r.status, 422, "{:?}", String::from_utf8_lossy(&r.raw[..r.raw.len().min(200)]));
}

#[tokio::test]
async fn a_pir_of_an_earlier_binding_is_not_applied_to_the_next() {
    let h = portal("mt-oldpir");
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org PB").await;
    let iccid = "8900101000000000348";
    import(&mut b, &sb, iccid, "001010000000348").await;
    let o1 = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&o1), None, None).await.unwrap();
    // the first installation's PIR is held back; enable and delete go through
    let pir1 = card.state.notifications.remove(0);
    assert_eq!(pir1.operation, rsp_asn1::pmo::INSTALL);
    assert_eq!(card.enable(iccid).unwrap(), 0);
    assert_eq!(card.disable(iccid).unwrap(), 0);
    assert_eq!(card.delete(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::DELETED);
    // recycled and downloaded to the same eUICC again (PIR not delivered yet)
    let mut admin = h.admin_client();
    let r = admin.post(&format!("/api/profiles/{iccid}/state?tenant={sb}"), json!({"state": "available"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let o2 = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    h.lpa(&mut card).download(&ac(&o2), None, None).await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::DOWNLOADED);
    let pir2 = card.state.notifications.remove(0);
    // the first binding's PIR: recorded, not applied
    card.state.notifications.insert(0, pir1);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::DOWNLOADED);
    assert_eq!(h.notification_count("kind='pir' AND flags LIKE '%binding_changed%'"), 1);
    card.state.notifications.insert(0, pir2);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
}

#[tokio::test]
async fn an_invitation_does_not_activate_an_organisation_registered_by_someone_else() {
    let h = Harness::with("mt-squat", Options { portal: Some(Registration::Open), ..Default::default() });
    let mut squatter = h.portal_client();
    let r = squatter.post("/portal/auth/register", json!({"email": "victim@example.com", "password": "squatter password 1", "name": "X", "organization": "Squat"})).await;
    assert_eq!(r.status, 200);
    let (mut owner, s) = h.tenant_owner("owner@example.com", "Real Org").await;
    assert_eq!(owner.post(&format!("/portal/api/t/{s}/org/invitations"), json!({"email": "victim@example.com", "role": "operator"})).await.status, 201);
    let token = h.mailed_token("victim@example.com", "invite");
    let mut victim = h.portal_client();
    let r = victim.post("/portal/auth/accept-invite", json!({"token": token, "password": "victim password 12", "name": "Victim"})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let me = victim.get("/portal/auth/me").await;
    let orgs: Vec<&str> = me.body["organisations"].as_array().unwrap().iter().map(|o| o["slug"].as_str().unwrap()).collect();
    assert_eq!(orgs, vec![s.as_str()]);
    assert!(h.db.with(|c| tenancy::find_tenant(c, "squat")).is_err());
}

#[tokio::test]
async fn notifications_before_a_confirmed_installation_and_failed_duplicates() {
    let h = portal("mt-unconfirmed");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org UA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org UB").await;
    let iccid = "8900101000000000355";
    import(&mut a, &sa, iccid, "001010000000355").await;
    import(&mut b, &sb, iccid, "001010000000355").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::INSTALLED);

    // A's enable is held back; B's attempt fails (ICCID already on the card)
    // and its error PIR arrives first: A's enable still applies to A
    assert_eq!(card.enable(iccid).unwrap(), 0);
    let _ = h.lpa(&mut card).download(&ac(&ob), None, None).await;
    let enable = card.state.notifications.remove(0);
    assert_eq!(enable.operation, rsp_asn1::pmo::ENABLE);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::FAILED);
    card.state.notifications.insert(0, enable);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::ENABLED);

    // A's copy is removed on the card, but its notifications are held back and
    // the operator closes the binding by hand; B's copy then goes onto the card
    assert_eq!(card.disable(iccid).unwrap(), 0);
    assert_eq!(card.delete(iccid).unwrap(), 0);
    let held = std::mem::take(&mut card.state.notifications);
    let mut admin = h.admin_client();
    assert_eq!(admin.post(&format!("/api/profiles/{iccid}/state?tenant={sa}"), json!({"state": "deleted"})).await.status, 200);
    assert_eq!(admin.post(&format!("/api/profiles/{iccid}/state?tenant={sb}"), json!({"state": "available"})).await.status, 200);
    let ob2 = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    h.lpa(&mut card).download(&ac(&ob2), None, None).await.unwrap();
    let pir = card.state.notifications.remove(0);
    assert_eq!(pir.operation, rsp_asn1::pmo::INSTALL);
    // A's delayed disable/delete: not applied to B's unconfirmed copy, not shown to B
    card.state.notifications.extend(held);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::DOWNLOADED);
    assert_eq!(h.notification_count("flags LIKE '%unconfirmed_binding%' AND tenant_id IS NULL"), 2);
    let seen = b.get(&format!("/portal/api/t/{sb}/notifications")).await.body["notifications"].as_array().unwrap().iter().any(|n| n["operation"] == "delete");
    assert!(!seen);
    // B's PIR confirms its installation
    card.state.notifications.insert(0, pir);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
}

#[test]
fn binding_generations_are_backfilled_conservatively() {
    let dir = std::env::temp_dir().join(format!("rsp-gen-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("rsp.db");
    {
        // schema 9: a bound profile with sessions of earlier bindings, an unbound one
        let db = rsp_server::db::Db::open_at_version(&path, 9).unwrap();
        db.with(|c| {
            let upp = rsp_asn1::saip::synthetic_upp("8900101000000000362", "t", 1, 10);
            c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, eid, created_at, updated_at) VALUES (1, 1, '8900101000000000362', ?1, 'downloaded', 'E1', 0, 0)", [&upp])?;
            c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, created_at, updated_at) VALUES (2, 1, '8900101000000000370', ?1, 'available', 0, 0)", [&upp])?;
            // the first binding on E1 ended (recycled) at 2; t-new and t-retry are the current one's
            c.execute("INSERT INTO events(at, profile_id, actor, action, detail, tenant_id) VALUES (2, 1, 'admin', 'recycle', 'deleted -> available', 1)", [])?;
            for (tid, pid, eid, st, at) in [("t-other", 1, "E2", "completed", 0), ("t-old", 1, "E1", "completed", 1), ("t-new", 1, "e1", "cancelled", 3), ("t-retry", 1, "E1", "bpp_sent", 4), ("t-p2", 2, "E1", "completed", 5)] {
                c.execute(
                    "INSERT INTO sessions(transaction_id, state, remote_addr, credential, ci_pkid, server_challenge, created_at, updated_at, profile_id, eid, tenant_id) VALUES (?1, ?2, '', 'nist', x'00', x'00', ?3, ?3, ?4, ?5, 1)",
                    rsp_server::params![tid, st, at, pid, eid],
                )?;
            }
            Ok(())
        })
        .unwrap();
    }
    let db = rsp_server::db::Db::open(&path).unwrap();
    let gen = |tid: &str| db.with(|c| Ok(c.query_row("SELECT binding_gen FROM sessions WHERE transaction_id=?1", [tid], |r| r.get::<_, i64>(0))?)).unwrap();
    assert_eq!((gen("t-other"), gen("t-old"), gen("t-new"), gen("t-retry"), gen("t-p2")), (-1, -1, 0, 0, -1));
    let pgen = |id: i64| db.with(|c| Ok(c.query_row("SELECT binding_gen FROM profiles WHERE id=?1", [id], |r| r.get::<_, i64>(0))?)).unwrap();
    assert_eq!((pgen(1), pgen(2)), (0, 1));
    // the trigger: a binding that ends moves the generation on
    db.with(|c| Ok(c.execute("UPDATE profiles SET eid=NULL WHERE id=1", [])?)).unwrap();
    assert_eq!(pgen(1), 1);
    // ... and leaves a history marker for the pair, as does deleting a bound row
    let marker = |eid: &str, iccid: &str| db.with(|c| Ok(c.query_row("SELECT count(*) FROM notification_seq WHERE eid=?1 AND iccid=?2", [eid, iccid], |r| r.get::<_, i64>(0))?)).unwrap();
    assert_eq!(marker("E1", "8900101000000000362"), 1);
    db.with(|c| {
        let upp = rsp_asn1::saip::synthetic_upp("8900101000000000396", "t", 1, 10);
        c.execute("INSERT INTO profiles(id, tenant_id, iccid, upp, state, eid, created_at, updated_at) VALUES (3, 1, '8900101000000000396', ?1, 'enabled', 'e3', 0, 0)", [&upp])?;
        c.execute("DELETE FROM profiles WHERE id=3", [])?;
        Ok(())
    })
    .unwrap();
    assert_eq!(marker("E3", "8900101000000000396"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_confirmed_installation_supersedes_the_previous_copy_on_that_euicc() {
    let h = portal("mt-supersede");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org SA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org SB").await;
    let iccid = "8900101000000000389";
    import(&mut a, &sa, iccid, "001010000000389").await;
    import(&mut b, &sb, iccid, "001010000000389").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    assert_eq!(card.enable(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::ENABLED);
    // A's copy is removed on the card (notifications held), B's goes on; B's PIR comes first
    assert_eq!(card.disable(iccid).unwrap(), 0);
    assert_eq!(card.delete(iccid).unwrap(), 0);
    let held = std::mem::take(&mut card.state.notifications);
    h.lpa(&mut card).download(&ac(&ob), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
    assert_eq!(h.state_of_in(&sa, iccid), state::DELETED, "an eUICC holds an ICCID once");
    // A's late notifications: older than B's installation, not applied to B
    card.state.notifications.extend(held);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
    // and B's own lifecycle is not ambiguous
    assert_eq!(card.enable(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::ENABLED);
}

#[tokio::test]
async fn unresolved_and_late_installations_do_not_misroute() {
    let h = portal("mt-late");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org LA").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org LB").await;
    let iccid = "8900101000000000404";
    import(&mut a, &sa, iccid, "001010000000404").await;
    import(&mut b, &sb, iccid, "001010000000404").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    // A installed and confirmed; then removed on the card (held), B installed (PIR held) and enabled
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::INSTALLED);
    assert_eq!(card.delete(iccid).unwrap(), 0);
    let a_delete = std::mem::take(&mut card.state.notifications);
    h.lpa(&mut card).download(&ac(&ob), None, None).await.unwrap();
    let b_pir = card.state.notifications.remove(0);
    assert_eq!(card.enable(iccid).unwrap(), 0);
    // B's enable first: not A's to take while B's delivery is unresolved
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::INSTALLED);
    assert_eq!(h.notification_count("operation='enable' AND flags LIKE '%ambiguous%' AND tenant_id IS NULL"), 1);
    // B's PIR: B installed, A's copy superseded; A's late delete is stale
    card.state.notifications.push(b_pir);
    card.state.notifications.extend(a_delete);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid), state::INSTALLED);
    assert_eq!(h.state_of_in(&sa, iccid), state::DELETED);

    // a late success PIR older than a newer installation of another copy:
    // recorded as historical, the copy is not made current
    let iccid2 = "8900101000000000412";
    import(&mut a, &sa, iccid2, "001010000000412").await;
    import(&mut b, &sb, iccid2, "001010000000412").await;
    let oa2 = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid2]})).await;
    let ob2 = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid2]})).await;
    h.lpa(&mut card).download(&ac(&oa2), None, None).await.unwrap();
    let a_pir = card.state.notifications.remove(0);
    assert_eq!(card.delete(iccid2).unwrap(), 0);
    let a_del = card.state.notifications.remove(0);
    h.lpa(&mut card).download(&ac(&ob2), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid2), state::INSTALLED);
    card.state.notifications.push(a_pir);
    card.state.notifications.push(a_del);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid2), state::DELETED);
    assert_eq!(h.state_of_in(&sb, iccid2), state::INSTALLED);
    assert_eq!(card.enable(iccid2).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sb, iccid2), state::ENABLED);
}

#[tokio::test]
async fn bpp_retries_of_an_unresolved_binding_are_capped() {
    let h = portal("mt-retries");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org RA").await;
    let iccid = "8900101000000000420";
    import(&mut a, &sa, iccid, "001010000000420").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    for _ in 0..rsp_server::inventory::MAX_BPPS_PER_BINDING {
        h.lpa(&mut card).download(&ac(&oa), None, Some(veuicc::lpa::StopAfter::GetBoundProfilePackage)).await.unwrap();
    }
    assert_eq!(h.state_of_in(&sa, iccid), state::DOWNLOADED);
    assert!(h.lpa(&mut card).download(&ac(&oa), None, Some(veuicc::lpa::StopAfter::GetBoundProfilePackage)).await.is_err());
}

#[tokio::test]
async fn retiring_an_unresolved_copy_keeps_the_routing_ambiguous() {
    let h = portal("mt-retunres");
    let (mut a, sa) = h.tenant_owner("a@example.com", "Org RU").await;
    let (mut b, sb) = h.tenant_owner("b@example.com", "Org RV").await;
    let iccid = "8900101000000000438";
    import(&mut a, &sa, iccid, "001010000000438").await;
    import(&mut b, &sb, iccid, "001010000000438").await;
    let oa = order(&mut a, &sa, json!({"kind": "single", "profiles": [iccid]})).await;
    let ob = order(&mut b, &sb, json!({"kind": "single", "profiles": [iccid]})).await;
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac(&oa), None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(card.delete(iccid).unwrap(), 0);
    let _a_delete = std::mem::take(&mut card.state.notifications);
    h.lpa(&mut card).download(&ac(&ob), None, None).await.unwrap();
    let _b_pir = card.state.notifications.remove(0);
    // B retires its unresolved copy; B's enable must still not reach A
    assert_eq!(b.post(&format!("/portal/api/t/{sb}/profiles/{iccid}/state"), json!({"state": "retired"})).await.status, 200);
    assert_eq!(card.enable(iccid).unwrap(), 0);
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(h.state_of_in(&sa, iccid), state::INSTALLED);
    let seen = a.get(&format!("/portal/api/t/{sa}/notifications")).await.body["notifications"].as_array().unwrap().iter().any(|n| n["operation"] == "enable");
    assert!(!seen);
}
