//! "Generate AC": one card (ICCID, IMSI, KI, OPC) built from a template with
//! its activation code, through the portal / admin API.

mod common;

use common::*;
use rsp_asn1::build;
use rsp_server::config::Registration;
use rsp_server::db::state;
use rsp_server::tenancy::{self, Scope};
use serde_json::{json, Value};

const OP: &str = "cdc202d5123e20f62b6d676ac72cb318";
const KI: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "53c15671c60a4b731c55b4a441c0bde2";

fn portal(tag: &str) -> Harness {
    Harness::with(tag, Options { portal: Some(Registration::Approval), ..Default::default() })
}

async fn create_template(c: &mut Http, slug: &str, name: &str, op: Option<&str>) -> i64 {
    let r = c
        .post(
            &format!("/portal/api/t/{slug}/templates"),
            json!({"name": name, "base": rsp_server::es9p::b64_encode(&build::sample_base()), "settings": {"spn": "Lab LTE", "service_provider": "Lab"}, "op": op}),
        )
        .await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    r.body["template"]["id"].as_i64().unwrap()
}

fn profile(h: &Harness, slug: &str, iccid: &str) -> Option<rsp_server::db::Profile> {
    let t = h.db.with(|c| tenancy::find_tenant(c, slug)).unwrap().id;
    h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(t), iccid)).unwrap()
}

fn audit_log(h: &Harness) -> String {
    h.db.with(|c| {
        let mut st = c.prepare("SELECT coalesce(detail, '') FROM events")?;
        let v: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rsp_server::sql::Result<_>>()?;
        Ok(v.join("\n"))
    })
    .unwrap()
    .to_lowercase()
}

#[tokio::test]
async fn one_card_becomes_an_activation_code_that_downloads() {
    let h = portal("ac-flow");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let tid = create_template(&mut a, &s, "Lab LTE", None).await;
    let card = json!({
        "iccid": "8944000000000000033", "imsi": "001010000000033", "ki": KI, "opc": OPC,
        "msisdn": "+15550000033", "cc": "2468", "expire_time": "2099-12-31 23:59:59", "tz": 480, "group": "walk-in",
    });
    let r = a.post(&format!("/portal/api/t/{s}/templates/{tid}/issue"), card).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let ac = r.body["activation_code"].as_str().unwrap().to_string();
    assert!(ac.starts_with(&format!("LPA:1${ADDR}$")) && ac.ends_with("$$1"), "{ac}");
    // the one-tap link carries the activation code, percent-encoded
    let enc: String = ac.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    assert_eq!(r.body["install_link"], json!(format!("https://esimsetup.apple.com/esim_qrcode_provisioning?carddata={enc}")));
    // nothing secret comes back or goes into the audit log
    let raw = String::from_utf8_lossy(&r.raw).to_lowercase();
    assert!(!raw.contains(KI) && !raw.contains(OPC), "{raw}");
    assert!(!audit_log(&h).contains(KI) && !audit_log(&h).contains(OPC));

    // the inventory and the order
    let p = profile(&h, &s, "8944000000000000033").unwrap();
    assert_eq!((p.imsi.as_deref(), p.msisdn.as_deref(), p.group_name.as_deref(), p.template_id), (Some("001010000000033"), Some("+15550000033"), Some("walk-in"), Some(tid)));
    let order_id = r.body["order_id"].as_i64().unwrap();
    assert_eq!(h.order_row(order_id).expires_at, Some(4102444799 - 8 * 3600));
    let upp = h.db.with(|c| h.db.keys.read_upp(c, p.id)).unwrap();
    assert!(build::aka_values(&upp).unwrap().iter().all(|(_, k, o)| hex::encode(k) == KI && hex::encode(o) == OPC));
    // the picture
    let q = a.req_raw("GET", &format!("/portal/api/t/{s}/orders/{order_id}/qr.png"), None).await;
    assert_eq!(q.status, 200);
    assert!(q.raw.starts_with(b"\x89PNG"));

    // the code downloads (with its confirmation code)
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac, Some("2468"), None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(profile(&h, &s, "8944000000000000033").unwrap().state, state::INSTALLED);
}

#[tokio::test]
async fn form_errors_name_the_field_and_add_nothing() {
    let h = portal("ac-errors");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let tid = create_template(&mut a, &s, "Lab LTE", None).await;
    let url = format!("/portal/api/t/{s}/templates/{tid}/issue");
    let card = |over: Value| {
        let mut c = json!({"iccid": "8944000000000000041", "imsi": "001010000000041", "ki": KI, "opc": OPC});
        for (k, v) in over.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    };
    let bad_ki = "ZZ5b5ce8b199b49faa5f0a2ee238a6bc";
    let r = a.post(&url, card(json!({"ki": bad_ki}))).await;
    assert_eq!(r.status, 422, "{:?}", r.body);
    assert!(r.body["errors"][0]["error"].as_str().unwrap().contains("KI must be 32 hex digits"));
    assert!(!String::from_utf8_lossy(&r.raw).to_lowercase().contains(&bad_ki.to_lowercase()), "the value is not echoed");
    // no OP stored: OPC is needed
    let r = a.post(&url, card(json!({"opc": null}))).await;
    assert_eq!(r.status, 422);
    assert!(r.body["errors"][0]["error"].as_str().unwrap().contains("OPC"), "{:?}", r.body);
    // required fields, unknown fields, wrong types (without echoing the value)
    let r = a.post(&url, json!({"iccid": "8944000000000000041", "imsi": "001010000000041"})).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("KI is required"), "{:?}", r.body);
    let r = a.post(&url, card(json!({"c10": "x"}))).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("unknown field `c10`"), "{:?}", r.body);
    let r = a.post(&url, card(json!({"ki": 123456789}))).await;
    assert_eq!(r.status, 400);
    assert!(!r.body["error"].as_str().unwrap().contains("123456789"), "{:?}", r.body);
    assert!(profile(&h, &s, "8944000000000000041").is_none(), "nothing was added");

    // the same ICCID twice
    assert_eq!(a.post(&url, card(json!({}))).await.status, 200);
    let r = a.post(&url, card(json!({}))).await;
    assert_eq!(r.status, 422);
    assert!(r.body["errors"][0]["error"].as_str().unwrap().contains("already exists"));
}

#[tokio::test]
async fn a_card_without_a_code_and_other_organisations() {
    let h = portal("ac-nocode");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    // with an OP stored, OPC is computed
    let tid = create_template(&mut a, &s, "Lab LTE", Some(OP)).await;
    let r = a.post(&format!("/portal/api/t/{s}/templates/{tid}/issue"), json!({"iccid": "8944000000000000058", "imsi": "001010000000058", "ki": KI, "code": false})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert!(r.body["activation_code"].is_null() && r.body["order_id"].is_null());
    let p = profile(&h, &s, "8944000000000000058").unwrap();
    assert_eq!((p.state.as_str(), p.order_id), (state::AVAILABLE, None));
    let upp = h.db.with(|c| h.db.keys.read_upp(c, p.id)).unwrap();
    let opc = rsp_crypto::milenage::opc(&hex::decode(KI).unwrap().try_into().unwrap(), &hex::decode(OP).unwrap().try_into().unwrap());
    assert!(build::aka_values(&upp).unwrap().iter().all(|(_, _, o)| o == &opc.to_vec()));

    // another organisation cannot use the template
    let (mut b, sb) = h.tenant_owner("bob@example.com", "Org B").await;
    let r = b.post(&format!("/portal/api/t/{sb}/templates/{tid}/issue"), json!({"iccid": "8944000000000000066", "imsi": "001010000000066", "ki": KI, "opc": OPC})).await;
    assert_eq!(r.status, 404, "{:?}", r.body);
    assert!(profile(&h, &sb, "8944000000000000066").is_none());
}
