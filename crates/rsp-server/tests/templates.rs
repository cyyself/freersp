//! Profile templates: building profiles from a base profile and a sheet of
//! subscriber data, through the portal and the admin API.

mod common;

use common::*;
use rsp_asn1::build;
use rsp_server::config::Registration;
use rsp_server::db::state;
use rsp_server::tenancy::{self, Scope};
use serde_json::{json, Value};

fn portal(tag: &str) -> Harness {
    Harness::with(tag, Options { portal: Some(Registration::Approval), ..Default::default() })
}

fn tenant_id(h: &Harness, slug: &str) -> i64 {
    h.db.with(|c| tenancy::find_tenant(c, slug)).unwrap().id
}

const OP: &str = "cdc202d5123e20f62b6d676ac72cb318";
const KI1: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const KI2: &str = "0396eb317b6d1c36f19c1c84cd6ffd16";
const OPC2: &str = "53c15671c60a4b731c55b4a441c0bde2";
const HEADER: &str = "ICCID(M)\tKI(M)\tOPC(O)\tIMSI(M)\tC9(O)\tMSISDN(O)\tIMPI(O)\tIMPU(O)\tCC(O)\tGROUP(O)\tEXPIRE_TIME(yyyy-MM-dd HH:mm:ss)\tPIN1(O)\tPIN2(O)\tPUK1(O)\tPUK2(O)\tADM1(O)";

fn base_b64() -> String {
    rsp_server::es9p::b64_encode(&build::sample_base())
}

async fn create_template(c: &mut Http, slug: &str, name: &str, op: Option<&str>) -> Value {
    let r = c
        .post(
            &format!("/portal/api/t/{slug}/templates"),
            json!({"name": name, "base": base_b64(), "settings": {"spn": "Lab LTE", "pcscf": ["pcscf.lab.example"], "service_provider": "Lab"}, "op": op}),
        )
        .await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    r.body["template"].clone()
}

fn profile(h: &Harness, slug: &str, iccid: &str) -> rsp_server::db::Profile {
    let t = tenant_id(h, slug);
    h.db.with(|c| rsp_server::db::get_profile_by_iccid(c, Scope::Tenant(t), iccid)).unwrap().unwrap()
}

#[tokio::test]
async fn a_sheet_becomes_profiles_that_download() {
    let h = portal("tpl-flow");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let t = create_template(&mut a, &s, "Lab LTE", Some(OP)).await;
    let tid = t["id"].as_i64().unwrap();
    assert_eq!((t["own"].clone(), t["has_op"].clone(), t["profiles"].clone()), (json!(true), json!(true), json!(0)));
    assert_eq!((t["base"]["apps"].clone(), t["base"]["built_apps"].clone()), (json!(["usim", "isim"]), json!(["usim", "isim"])));
    // the template never comes back with its base profile or OP
    let r = a.get(&format!("/portal/api/t/{s}/templates")).await;
    let raw = String::from_utf8_lossy(&r.raw).to_string();
    assert!(!raw.contains(&base_b64()[..40]) && !raw.to_lowercase().contains(OP), "{raw}");
    assert!(r.body["sample_header"].as_str().unwrap().starts_with("ICCID(M)"));

    // Simlessly's columns (C9 dropped), tab separated, local times in UTC+8
    let sheet = format!(
        "{HEADER}\n\
         8944000000000000017\t{KI1}\t\t001010000000017\tC9VALUE\t+15550000017\t\t\t\tbatch-1\t2099-12-31 23:59:59\t1234\t\t12345678\t\t\n\
         8944000000000000025\t{KI2}\t{OPC2}\t001010000000025\t\t\tme@ims.lab.example\tsip:me@ims.lab.example\t4321\tbatch-1\t\t\t5678\t\t87654321\t0123456789ABCDEF\n"
    );
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build?codes=true&tz=480"), &sheet).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!((r.body["ok"].clone(), r.body["imported"].clone(), r.body["codes"].clone()), (json!(true), json!(2), json!(2)));
    assert_eq!(r.body["ignored_columns"], json!([]));
    let results = r.body["results"].as_array().unwrap();
    let ac1 = results[0]["activation_code"].as_str().unwrap().to_string();
    let ac2 = results[1]["activation_code"].as_str().unwrap().to_string();
    assert!(!ac1.ends_with("$$1") && ac2.ends_with("$$1"), "the row with a CC needs it: {ac1} {ac2}");

    // inventory: group, template, MSISDN, the expiry in UTC
    let p1 = profile(&h, &s, "8944000000000000017");
    assert_eq!((p1.group_name.as_deref(), p1.template_id, p1.msisdn.as_deref(), p1.imsi.as_deref(), p1.spn.as_deref()), (Some("batch-1"), Some(tid), Some("+15550000017"), Some("001010000000017"), Some("Lab")));
    let o1 = h.order_row(results[0]["order_id"].as_i64().unwrap());
    assert_eq!(o1.expires_at, Some(4102444799 - 8 * 3600));
    // the stored UPPs (encrypted at rest) hold the keys: OPc from the OP for row 1
    let upp1 = h.db.with(|c| h.db.keys.read_upp(c, p1.id)).unwrap();
    let k1: [u8; 16] = hex::decode(KI1).unwrap().try_into().unwrap();
    let opc1 = rsp_crypto::milenage::opc(&k1, &hex::decode(OP).unwrap().try_into().unwrap());
    assert_eq!(hex::encode(*opc1), "cd63cb71954a9f4e48a5994e37a02baf");
    for (alg, k, opc) in build::aka_values(&upp1).unwrap() {
        assert_eq!((alg, k, opc), (1, k1.to_vec(), opc1.to_vec()));
    }
    let p2 = profile(&h, &s, "8944000000000000025");
    let upp2 = h.db.with(|c| h.db.keys.read_upp(c, p2.id)).unwrap();
    assert!(build::aka_values(&upp2).unwrap().iter().all(|(_, k, o)| hex::encode(k) == KI2 && hex::encode(o) == OPC2));
    let codes = build::code_values(&upp2).unwrap();
    assert!(codes.contains(&(0xA3, 0x81, b"87654321".to_vec())) && codes.contains(&(0xA2, 0x0A, hex::decode("0123456789ABCDEF").unwrap())));
    // nothing secret in the database outside the sealed UPPs, nor in the audit log
    let dump: String = h
        .db
        .with(|c| {
            let mut st = c.prepare("SELECT coalesce(detail, '') FROM events")?;
            let v: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<rsp_server::sql::Result<_>>()?;
            Ok(v.join("\n"))
        })
        .unwrap()
        .to_lowercase();
    for secret in [KI1, KI2, OPC2, OP, "87654321", "0123456789abcdef"] {
        assert!(!dump.contains(secret), "audit log holds a secret");
    }
    assert!(dump.contains("built from template") && dump.contains("2 profile(s) imported"));
    // (a SQLite file; a database server's files are its own)
    let raw_db = if h.test_db.is_none() { std::fs::read(&h.cfg.db_path).unwrap() } else { Vec::new() };
    for secret in [KI1, OPC2] {
        let b = hex::decode(secret).unwrap();
        assert!(!raw_db.windows(16).any(|w| w == b.as_slice()), "key material in the clear in the database");
    }

    // downloads: the eUICC gets exactly the stored UPP; the PIR confirms it
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac2, Some("4321"), None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    assert_eq!(profile(&h, &s, "8944000000000000025").state, state::INSTALLED);
    assert_eq!(card.profile("8944000000000000025").unwrap().upp_sha256, hex::encode(rsp_crypto::sha256(&[&upp2])));

    // the profiles of a group make an activation code of their own
    let r = a.post(&format!("/portal/api/t/{s}/orders/{}/revoke", results[0]["order_id"]), json!({})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let r = a.post(&format!("/portal/api/t/{s}/orders"), json!({"kind": "pool", "profile_spec": "group:batch-1"})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    assert_eq!(r.body["order"]["profiles"], json!(1), "only the available one");
    let r = a.get(&format!("/portal/api/t/{s}/profiles?group=batch-1")).await;
    assert_eq!(r.body["total"], json!(2));
    // the template counts its profiles
    let r = a.get(&format!("/portal/api/t/{s}/templates/{tid}")).await;
    assert_eq!(r.body["template"]["profiles"], json!(2));
}

#[tokio::test]
async fn a_sheet_with_errors_imports_nothing() {
    let h = portal("tpl-errors");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let tid = create_template(&mut a, &s, "No OP", None).await["id"].as_i64().unwrap();
    let url = format!("/portal/api/t/{s}/templates/{tid}/build?codes=true");
    let secret_ki = "DEADBEEFDEADBEEFDEADBEEFDEADBEZZ";
    let sheet = format!(
        "ICCID,KI,OPC,IMSI,PIN1,Notes\n\
         8944000000000000033,{KI1},{OPC2},001010000000033,1234,fine\n\
         8944000000000000041,{secret_ki},{OPC2},001010000000041,,\n\
         8944000000000000033,{KI1},{OPC2},001010000000058,,\n\
         8944000000000000066,{KI1},,001010000000066,,\n\
         8944000000000000074,{KI1},{OPC2},1010000000074,,\n\
         8944000000000000082,{KI1},{OPC2},262010000000082,,\n\
         8944000000000000090,{KI1},{OPC2},001010000000090,0,\n\
         8944000000000000108,{KI1},,001010000000108,,,{OPC2}\n"
    );
    let r = a.post_text(&url, &sheet).await;
    assert_eq!(r.status, 422, "{:?}", r.body);
    let errs: Vec<(i64, String)> = r.body["errors"].as_array().unwrap().iter().map(|e| (e["line"].as_i64().unwrap(), e["error"].as_str().unwrap().to_string())).collect();
    let line = |n: i64| errs.iter().find(|e| e.0 == n).map(|e| e.1.clone()).unwrap_or_default();
    assert!(line(3).contains("KI must be 32 hex digits"), "{errs:?}");
    assert!(line(4).contains("appears twice"), "{errs:?}");
    assert!(line(5).contains("no OP"), "{errs:?}");
    assert!(line(6).contains("leading zeros"), "{errs:?}");
    assert!(line(7).contains("not in a network you may distribute"), "{errs:?}");
    assert!(line(8).contains("PIN1"), "{errs:?}");
    assert!(line(2).is_empty(), "{errs:?}");
    // a surplus cell (an OPC under no header) is not taken for another column
    assert!(line(9).contains("7 cells but the header names 6"), "{errs:?}");
    assert_eq!(r.body["ignored_columns"], json!(["Notes"]));
    assert!(!String::from_utf8_lossy(&r.raw).to_uppercase().contains("DEADBEEF"), "the response echoes a key");
    assert_eq!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);

    // a clean sheet: a dry run imports nothing; CC needs activation codes
    let good = format!("ICCID,KI,OPC,IMSI,CC\n8944000000000000033,{KI1},{OPC2},001010000000033,\n");
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build?dry_run=true"), &good).await;
    assert_eq!((r.status, r.body["would_import"].clone()), (200, json!(1)), "{:?}", r.body);
    assert_eq!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);
    let cc = format!("ICCID,KI,OPC,IMSI,CC\n8944000000000000033,{KI1},{OPC2},001010000000033,1234\n");
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build"), &cc).await;
    assert_eq!(r.status, 422);
    // structure: required columns, not text, too big
    assert_eq!(a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build"), "ICCID,IMSI\n1,2\n").await.status, 400);
    let r = a.req_raw("POST", &format!("/portal/api/t/{s}/templates/{tid}/build"), Some(("text/csv", vec![0xFF, 0xFE, 0x00]))).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    let big = "x".repeat(rsp_server::templates::MAX_SHEET_BYTES + 1);
    assert_eq!(a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build"), &big).await.status, 413);
    // a quota stops the whole sheet
    h.db.with(|c| Ok(c.execute("UPDATE tenants SET max_profiles=1 WHERE slug=?1", [&s])?)).unwrap();
    let two = format!("ICCID,KI,OPC,IMSI\n8944000000000000033,{KI1},{OPC2},001010000000033\n8944000000000000041,{KI1},{OPC2},001010000000041\n");
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build"), &two).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("the sheet has 2 rows"), "{:?}", r.body);
    assert_eq!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);
}

#[tokio::test]
async fn template_bases_are_checked_and_sheets_bounded() {
    let h = portal("tpl-bounds");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    // a base with a Java Card application: refused for an organisation when the template is made
    let pes = rsp_asn1::saip::split_pes(&build::sample_base()).unwrap().iter().map(|p| p.raw.to_vec()).collect::<Vec<_>>();
    let app = rsp_asn1::tlv::tlv(0xA8, &rsp_asn1::tlv::tlv(0xA0, &rsp_asn1::tlv::tlv(0x81, &[40])));
    let with_app: Vec<u8> = pes[..pes.len() - 1].concat().into_iter().chain(app).chain(pes[pes.len() - 1].clone()).collect();
    let r = a.post(&format!("/portal/api/t/{s}/templates"), json!({"name": "applet", "base": rsp_server::es9p::b64_encode(&with_app)})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("Java Card"), "{:?}", r.body);
    // the platform may (its profiles are not checked against the upload policy)
    let mut admin = h.admin_client();
    assert_eq!(admin.post("/api/templates", json!({"name": "applet", "base": rsp_server::es9p::b64_encode(&with_app)})).await.status, 201);
    // a large base takes fewer rows per sheet
    let big = rsp_asn1::tlv::tlv(0xA9, &[rsp_asn1::tlv::tlv(0xA0, &rsp_asn1::tlv::tlv(0x81, &[41])), rsp_asn1::tlv::tlv(0x06, &rsp_asn1::tlv::oid_from_string("1.2.3").unwrap()), rsp_asn1::tlv::tlv(0x04, &vec![0u8; 900_000])].concat());
    let big_base: Vec<u8> = pes[..pes.len() - 1].concat().into_iter().chain(big).chain(pes[pes.len() - 1].clone()).collect();
    let r = admin.post("/api/templates", json!({"name": "big", "base": rsp_server::es9p::b64_encode(&big_base), "op": OP})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let tid = r.body["template"]["id"].as_i64().unwrap();
    let mut sheet = String::from("ICCID,KI,IMSI\n");
    for i in 0..400 {
        sheet.push_str(&format!("89440000000000{i:05},{KI1},0010100000{i:05}\n"));
    }
    let r = admin.post_text(&format!("/api/templates/{tid}/build?dry_run=true"), &sheet).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("rows per sheet"), "{:?}", r.body);
}

#[tokio::test]
async fn templates_are_private_unless_the_platform_shares_them() {
    let h = portal("tpl-share");
    let (mut a, sa) = h.tenant_owner("alice@example.com", "Org A").await;
    let (mut b, sb) = h.tenant_owner("bob@example.com", "Org B").await;
    let ta = create_template(&mut a, &sa, "A's", Some(OP)).await["id"].as_i64().unwrap();
    // another organisation sees nothing of it
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/templates/{ta}")).await.status, 404);
    assert_eq!(b.get(&format!("/portal/api/t/{sb}/templates")).await.body["templates"], json!([]));
    let sheet = format!("ICCID,KI,IMSI\n8944000000000000108,{KI1},001010000000108\n");
    assert_eq!(b.post_text(&format!("/portal/api/t/{sb}/templates/{ta}/build"), &sheet).await.status, 404);
    assert_eq!(b.delete(&format!("/portal/api/t/{sb}/templates/{ta}")).await.status, 404);
    // tenants cannot share
    let r = a.post(&format!("/portal/api/t/{sa}/templates"), json!({"name": "x", "base": base_b64(), "shared": true})).await;
    assert_eq!(r.status, 403);
    assert_eq!(a.patch(&format!("/portal/api/t/{sa}/templates/{ta}"), json!({"shared": true})).await.status, 400);
    // a bad base or settings are refused when the template is made
    let r = a.post(&format!("/portal/api/t/{sa}/templates"), json!({"name": "bad", "base": rsp_server::es9p::b64_encode(&rsp_asn1::saip::synthetic_upp("8900000000000000001", "x", 1, 10))})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    let r = a.post(&format!("/portal/api/t/{sa}/templates"), json!({"name": "bad", "base": base_b64(), "settings": {"pcscf": ["not a host!"]}})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert_eq!(a.post(&format!("/portal/api/t/{sa}/templates"), json!({"name": "A's", "base": base_b64()})).await.status, 400, "names are unique");
    // settings and OP can change; the OP can be removed
    let r = a.patch(&format!("/portal/api/t/{sa}/templates/{ta}"), json!({"settings": {"spn": "Renamed", "mnc_len": 3}, "op": ""})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!((r.body["template"]["settings"]["spn"].clone(), r.body["template"]["has_op"].clone()), (json!("Renamed"), json!(false)));
    assert_eq!(a.patch(&format!("/portal/api/t/{sa}/templates/{ta}"), json!({"settings": {"mnc_len": 4}})).await.status, 400);

    // viewers read, but neither change nor build
    let r = a.post(&format!("/portal/api/t/{sa}/org/api-keys"), json!({"name": "ro", "role": "viewer"})).await;
    let mut v = Http::new(&h.portal);
    v.console_header = false;
    v.bearer = Some(r.body["token"].as_str().unwrap().into());
    assert_eq!(v.get(&format!("/portal/api/t/{sa}/templates")).await.status, 200);
    assert_eq!(v.post_text(&format!("/portal/api/t/{sa}/templates/{ta}/build"), &sheet).await.status, 403);
    assert_eq!(v.delete(&format!("/portal/api/t/{sa}/templates/{ta}")).await.status, 403);

    // a platform template, shared: every organisation builds from it into its own inventory
    let mut admin = h.admin_client();
    let r = admin.post("/api/templates", json!({"name": "Platform TS.48", "base": base_b64(), "op": OP, "shared": true})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let tp = r.body["template"]["id"].as_i64().unwrap();
    let r = b.get(&format!("/portal/api/t/{sb}/templates")).await;
    assert_eq!(r.body["templates"][0]["own"], json!(false));
    let r = b.post_text(&format!("/portal/api/t/{sb}/templates/{tp}/build"), &sheet).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(profile(&h, &sb, "8944000000000000108").template_id, Some(tp));
    assert_eq!(b.patch(&format!("/portal/api/t/{sb}/templates/{tp}"), json!({"name": "mine"})).await.status, 400);
    assert_eq!(b.delete(&format!("/portal/api/t/{sb}/templates/{tp}")).await.status, 400);
    // the platform's count shows all, an organisation's only its own
    assert_eq!(a.get(&format!("/portal/api/t/{sa}/templates/{tp}")).await.body["template"]["profiles"], json!(0));
    assert_eq!(admin.get(&format!("/api/templates/{tp}")).await.body["template"]["profiles"], json!(1));

    // deleting a template keeps its profiles
    assert_eq!(admin.delete(&format!("/api/templates/{tp}")).await.status, 200);
    assert_eq!(profile(&h, &sb, "8944000000000000108").template_id, None);
    assert_eq!(b.post_text(&format!("/portal/api/t/{sb}/templates/{tp}/build"), &sheet).await.status, 404);
}

#[tokio::test]
async fn template_secrets_follow_key_rotation_and_tenant_deletion() {
    let h = portal("tpl-keys");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let id = create_template(&mut a, &s, "T", Some(OP)).await["id"].as_i64().unwrap();
    let tid = tenant_id(&h, &s);
    let (base, op): (Vec<u8>, Vec<u8>) = h.db.with(|c| Ok(c.query_row("SELECT base, op FROM profile_templates WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
    assert!(rsp_server::store::is_sealed(&base) && rsp_server::store::is_sealed(&op));
    let new = rsp_server::store::Keyring::with_master(rsp_server::store::parse_master_key(&rsp_server::store::generate_master_key()).unwrap());
    h.db.tx(|tx| h.db.keys.rotate_all(tx, &new)).unwrap();
    let (base2, op2): (Vec<u8>, Vec<u8>) = h.db.with(|c| Ok(c.query_row("SELECT base, op FROM profile_templates WHERE id=?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?)).unwrap();
    let w = h.db.with(|c| rsp_server::store::Keyring::wrapped_dek(c, tid)).unwrap();
    let plain = new.open(w.as_deref(), tid, &rsp_server::store::template_label(id), &base2).unwrap();
    assert_eq!(plain.as_slice(), build::sample_base().as_slice());
    assert_eq!(hex::encode(new.open(w.as_deref(), tid, &rsp_server::store::template_op_label(id), &op2).unwrap().as_slice()), OP);
    // a template blob does not pass for another template's, nor for its OP
    assert!(new.open(w.as_deref(), tid, &rsp_server::store::template_op_label(id), &base2).is_err());
    // deleting the organisation deletes its templates
    h.db.tx(|tx| {
        tx.execute("UPDATE tenants SET status='suspended' WHERE id=?1", [tid])?;
        tenancy::delete_tenant(tx, tid, "test")
    })
    .unwrap();
    assert_eq!(h.db.with(|c| Ok(c.query_row("SELECT count(*) FROM profile_templates", [], |r| r.get::<_, i64>(0))?)).unwrap(), 0);
}

/// With PYSIM_DIR: a profile built from the GSMA TS.48 v5 test profile goes
/// through a download like any other.
#[tokio::test]
async fn a_ts48_based_profile_downloads() {
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let base = std::fs::read(format!("{dir}/smdpp-data/upp/TS48v5_SAIP2.3_BERTLV_SUCI.der")).unwrap();
    let h = portal("tpl-ts48");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let r = a.post(&format!("/portal/api/t/{s}/templates"), json!({"name": "TS.48", "base": rsp_server::es9p::b64_encode(&base), "op": OP, "settings": {"spn": "Lab", "pcscf": ["10.0.0.1"]}})).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    let tid = r.body["template"]["id"].as_i64().unwrap();
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build?codes=true"), &format!("ICCID,KI,IMSI,MSISDN\n8944000000000000132,{KI1},001010000000132,15550000132\n")).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let ac = r.body["results"][0]["activation_code"].as_str().unwrap().to_string();
    let mut card = h.card(2);
    h.lpa(&mut card).download(&ac, None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    let p = profile(&h, &s, "8944000000000000132");
    assert_eq!(p.state, state::INSTALLED);
    let upp = h.db.with(|c| h.db.keys.read_upp(c, p.id)).unwrap();
    assert_eq!(card.profile("8944000000000000132").unwrap().upp_sha256, hex::encode(rsp_crypto::sha256(&[&upp])));
}

#[tokio::test]
async fn an_all_tenants_build_goes_to_the_templates_tenant() {
    let h = portal("tpl-all");
    let (mut a, sa) = h.tenant_owner("alice@example.com", "Org A").await;
    let ta = create_template(&mut a, &sa, "A's", Some(OP)).await["id"].as_i64().unwrap();
    // the platform, looking at all tenants, builds from A's template: into A
    let mut admin = h.admin_client();
    let r = admin.post_text(&format!("/api/templates/{ta}/build"), &format!("ICCID,KI,IMSI\n8944000000000000140,{KI1},001010000000140\n")).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(profile(&h, &sa, "8944000000000000140").template_id, Some(ta));
    // template IDs are never reused: a deleted template's ID cannot name another's
    assert_eq!(a.delete(&format!("/portal/api/t/{sa}/templates/{ta}")).await.status, 200);
    let (mut b, sb) = h.tenant_owner("bob@example.com", "Org B").await;
    let tb = create_template(&mut b, &sb, "B's", Some(OP)).await["id"].as_i64().unwrap();
    assert_ne!(ta, tb);
    let r = admin.post_text(&format!("/api/templates/{ta}/build"), &format!("ICCID,KI,IMSI\n8944000000000000157,{KI1},001010000000157\n")).await;
    assert_eq!(r.status, 404, "{:?}", r.body);
}

/// RFC 7748's X25519 test key as a PEM public key (what `openssl pkey -pubout` writes).
const HN_KEY_A_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n-----END PUBLIC KEY-----\n";
const HN_KEY_A: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";

/// SUCI settings: the key from a PEM public key, checked against the base
/// (5G files) when the template is saved, and in every profile built.
#[tokio::test]
async fn templates_with_suci() {
    let h = portal("tpl-suci");
    let (mut a, s) = h.tenant_owner("alice@example.com", "Org A").await;
    let create = |name: &str, settings: Value| json!({"name": name, "base": base_b64(), "settings": settings, "op": OP});
    let r = a.post(&format!("/portal/api/t/{s}/templates"), create("5G", json!({"suci": {"public_key": HN_KEY_A_PEM, "key_id": 7}, "routing_indicator": "17"}))).await;
    assert_eq!(r.status, 201, "{:?}", r.body);
    // stored in canonical form, and the base's 5G files are described
    let t = &r.body["template"];
    assert_eq!(t["settings"]["suci"], json!({"scheme": "a", "key_id": 7, "public_key": HN_KEY_A, "computed_by": "me"}));
    assert_eq!(t["base"]["has_suci_files"], json!(true));
    assert_eq!(t["base"]["suci_schemes"], json!(["null"]));
    let tid = t["id"].as_i64().unwrap();
    let r = a.post_text(&format!("/portal/api/t/{s}/templates/{tid}/build?codes=true"), &format!("ICCID,KI,IMSI\n8944000000000000306,{KI1},001010000000306\n")).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    let p = profile(&h, &s, "8944000000000000306");
    let upp = h.db.with(|c| h.db.keys.read_upp(c, p.id)).unwrap();
    let info = build::inspect(&upp).unwrap();
    assert_eq!((info.suci_schemes, info.suci_key_ids, info.suci_services, info.routing_indicator.as_deref()), (vec![1], vec![7], Some((true, false)), Some("17")));
    let calc = build::file_content(&upp, 0xBC, 0xA9).unwrap().unwrap();
    assert_eq!(hex::encode(&calc[11..43]), HN_KEY_A, "the core's public key, as given");
    // and the download works as with any profile
    let ac = r.body["results"][0]["activation_code"].as_str().unwrap().to_string();
    let mut card = h.card(5);
    h.lpa(&mut card).download(&ac, None, None).await.unwrap();

    // refused when saved: a private key, a key and a scheme that disagree,
    // no key ID, the null scheme computed by the USIM, a bad routing indicator
    let private = rsp_crypto::keys::pem_encode("PRIVATE KEY", &[0x30, 0x00]);
    for (settings, msg) in [
        (json!({"suci": {"public_key": private, "key_id": 1}}), "private key"),
        (json!({"suci": {"public_key": HN_KEY_A, "key_id": 1, "scheme": "b"}}), "not scheme b"),
        (json!({"suci": {"public_key": HN_KEY_A}}), "key identifier"),
        (json!({"suci": {"public_key": HN_KEY_A, "key_id": 0}}), "null scheme's"),
        (json!({"suci": {"public_key": HN_KEY_A, "key_id": 256}}), "1 to 255"),
        (json!({"suci": {"scheme": "null", "computed_by": "usim"}}), "only with a key"),
        (json!({"suci": {"scheme": "a", "key_id": 1}}), "need the home network public key"),
        (json!({"suci": {"public_key": "zz", "key_id": 1}}), "PEM public key or hex"),
        (json!({"routing_indicator": "12345"}), "1 to 4 digits"),
    ] {
        let r = a.post(&format!("/portal/api/t/{s}/templates"), create("bad", settings.clone())).await;
        assert_eq!(r.status, 400, "{settings}: {:?}", r.body);
        assert!(r.body["error"].as_str().unwrap_or("").contains(msg), "{settings}: {:?}", r.body);
    }
    // an unknown field is not ignored (the body is refused as a whole)
    let r = a.post(&format!("/portal/api/t/{s}/templates"), create("bad", json!({"suci": {"public_key": HN_KEY_A, "key_id": 1, "extra": 1}}))).await;
    assert_eq!(r.status, 422, "{:?}", r.body);
    // a base without DF.SAIP: the phone may compute the SUCI, the USIM cannot
    let sample = build::sample_base();
    let pes = rsp_asn1::saip::split_pes(&sample).unwrap();
    let no_saip: Vec<u8> = pes.iter().filter(|p| p.tag != 0xBD).flat_map(|p| p.raw.to_vec()).collect();
    let b64 = rsp_server::es9p::b64_encode(&no_saip);
    let r = a.post(&format!("/portal/api/t/{s}/templates"), json!({"name": "usim", "base": b64, "op": OP, "settings": {"suci": {"public_key": HN_KEY_A, "key_id": 1, "computed_by": "usim"}}})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("no DF.SAIP"), "{:?}", r.body);
    // editing the settings is checked the same way
    let r = a.patch(&format!("/portal/api/t/{s}/templates/{tid}"), json!({"settings": {"suci": {"scheme": "null"}}})).await;
    assert_eq!(r.status, 200, "{:?}", r.body);
    assert_eq!(r.body["template"]["settings"]["suci"]["scheme"], json!("null"));
    let r = a.patch(&format!("/portal/api/t/{s}/templates/{tid}"), json!({"settings": {"suci": {"scheme": "a"}}})).await;
    assert_eq!(r.status, 400, "{:?}", r.body);
}

/// With PYSIM_DIR: the TS.48 v5 SUCI profile takes a Profile B key computed
/// by the USIM, with the eUICC services that needs.
#[tokio::test]
async fn a_ts48_suci_profile_with_a_key() {
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let base = std::fs::read(format!("{dir}/smdpp-data/upp/TS48v5_SAIP2.3_BERTLV_SUCI.der")).unwrap();
    let key_b = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    let carrier = build::Carrier { suci: Some(build::Suci { scheme: build::SUCI_PROFILE_B, key_id: 27, public_key: hex::decode(key_b).unwrap(), by_usim: true }), routing_indicator: Some("0123".into()), ..Default::default() };
    let sub = build::Subscriber { iccid: "8944000000000000314".into(), imsi: "001010000000314".into(), ..Default::default() };
    let upp = build::build(&base, &carrier, &sub).unwrap();
    let info = build::inspect(&upp).unwrap();
    assert_eq!((info.suci_schemes, info.suci_key_ids, info.suci_services, info.routing_indicator.as_deref()), (vec![2], vec![27], Some((true, true)), Some("0123")));
    let usim_copy = build::file_content(&upp, 0xBD, 0xA3).unwrap().unwrap();
    assert_eq!(build::decode_suci_calc_info(&usim_copy), Some((vec![2], vec![27])));
}
