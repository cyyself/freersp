//! Byte-for-byte comparison against vectors produced by pySim's own code
//! (`scripts/gen-pysim-vectors.py`, using bsp.py / es8p.py / rsp.asn).

use rsp_asn1::{bcd, tlv, *};
use rsp_crypto::bpp::{self, BppInput, Segmentation};
use rsp_crypto::bsp::BspInstance;
use rsp_crypto::ecka::EphemeralKey;
use rsp_crypto::kdf::{derive_session_keys, SessionKeys};
use rsp_crypto::{sig, SigningKey};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/pysim-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr16(v: &Value) -> [u8; 16] {
    h(v).try_into().unwrap()
}

struct Fixture {
    v: Value,
    dp_pb: SigningKey,
    dp_auth: SigningKey,
    shared: Vec<u8>,
    tid: Vec<u8>,
    eid: Vec<u8>,
    host_id: Vec<u8>,
}

fn fixture() -> Fixture {
    let v = vectors();
    let dp_pb = SigningKey::from_scalar_bytes(&h(&v["dp_pb_scalar"])).unwrap();
    let dp_auth = SigningKey::from_scalar_bytes(&h(&v["dp_auth_scalar"])).unwrap();
    let smdp_ot = EphemeralKey::from_bytes(&h(&v["smdp_ot_scalar"])).unwrap();
    let euicc_ot = EphemeralKey::from_bytes(&h(&v["euicc_ot_scalar"])).unwrap();
    assert_eq!(smdp_ot.public_point(), h(&v["smdp_otpk"]));
    assert_eq!(euicc_ot.public_point(), h(&v["euicc_otpk"]));
    let shared = smdp_ot.agree(&euicc_ot.public_point()).unwrap().to_vec();
    assert_eq!(shared, h(&v["shared_secret"]), "ECDH shared secret");
    // and the other direction, as the eUICC computes it
    assert_eq!(euicc_ot.agree(&smdp_ot.public_point()).unwrap().to_vec(), shared);
    Fixture {
        tid: h(&v["transaction_id"]),
        eid: h(&v["eid"]),
        host_id: h(&v["host_id"]),
        v,
        dp_pb,
        dp_auth,
        shared,
    }
}

#[test]
fn kdf_matches_pysim() {
    let f = fixture();
    let k = derive_session_keys(&f.shared, 0x88, 16, &f.host_id, &f.eid);
    assert_eq!(k.s_enc.to_vec(), h(&f.v["kdf"]["s_enc"]));
    assert_eq!(k.s_mac.to_vec(), h(&f.v["kdf"]["s_mac"]));
    assert_eq!(k.initial_mcv.to_vec(), h(&f.v["kdf"]["initial_mcv"]));
}

#[test]
fn bsp_segments_match_pysim() {
    let f = fixture();
    let k = derive_session_keys(&f.shared, 0x88, 16, &f.host_id, &f.eid);
    let mut b = BspInstance::from_keys(&k);
    let pt = h(&f.v["bsp"]["plaintext"]);
    let exp = |name: &str| f.v["bsp"][name].as_array().unwrap().iter().map(h).collect::<Vec<_>>();
    assert_eq!(b.encrypt_and_mac(0x87, &pt), exp("encrypt_and_mac_87"));
    assert_eq!(b.mac_only(0x88, &pt[..500]), exp("mac_only_88"));
    assert_eq!(b.encrypt_and_mac(0x86, &pt[..17]), exp("encrypt_and_mac_86_after"));

    // the receiving side decrypts what pySim produced
    let mut r = BspInstance::from_keys(&k);
    let mut out = Vec::new();
    for s in exp("encrypt_and_mac_87") {
        out.extend(r.demac_and_decrypt_one(&s).unwrap());
    }
    assert_eq!(out, pt);
    let mut out = Vec::new();
    for s in exp("mac_only_88") {
        out.extend(r.demac_only_one(&s).unwrap());
    }
    assert_eq!(out, &pt[..500]);
}

fn metadata(f: &Fixture) -> StoreMetadataRequest {
    let sm = &f.v["store_metadata"];
    let addr = sm["address"].as_str().unwrap().to_string();
    StoreMetadataRequest {
        iccid: bcd::iccid_to_bcd(f.v["iccid"].as_str().unwrap()).unwrap(),
        service_provider_name: sm["spn"].as_str().unwrap().into(),
        profile_name: sm["name"].as_str().unwrap().into(),
        icon_type: None,
        icon: None,
        profile_class: Some(2),
        notification_configuration_info: [pmo::INSTALL, pmo::ENABLE, pmo::DISABLE, pmo::DELETE]
            .iter()
            .map(|&op| NotificationConfig { operation: op, address: addr.clone() })
            .collect(),
        profile_owner: None,
        profile_policy_rules: None,
    }
}

#[test]
fn store_metadata_matches_pysim() {
    let f = fixture();
    let enc = metadata(&f).encode();
    assert_eq!(hex::encode(&enc), f.v["store_metadata"]["der"].as_str().unwrap());
    assert_eq!(StoreMetadataRequest::decode(&enc).unwrap(), metadata(&f));
}

#[test]
fn iscr_matches_pysim() {
    let f = fixture();
    let iscr = bpp::initialise_secure_channel(
        &f.tid,
        &f.host_id,
        &h(&f.v["smdp_otpk"]),
        &h(&f.v["euicc_otpk"]),
        &f.dp_pb,
    );
    assert_eq!(hex::encode(iscr), f.v["iscr"].as_str().unwrap());
}

fn bpp_input<'a>(f: &'a Fixture, smr: &'a [u8], upp: &'a [u8], otpks: &'a (Vec<u8>, Vec<u8>), ppk: Option<&'a SessionKeys>) -> BppInput<'a> {
    BppInput {
        transaction_id: &f.tid,
        host_id: &f.host_id,
        eid: &f.eid,
        smdp_otpk: &otpks.0,
        euicc_otpk: &otpks.1,
        shared_secret: &f.shared,
        store_metadata_request: smr,
        upp,
        ppk,
        segmentation: Segmentation::Pysim,
    }
}

#[test]
fn bpp_session_keys_matches_pysim() {
    let f = fixture();
    let smr = metadata(&f).encode();
    let upp = h(&f.v["upp"]);
    let otpks = (h(&f.v["smdp_otpk"]), h(&f.v["euicc_otpk"]));
    let bpp = bpp::build_bpp(&bpp_input(&f, &smr, &upp, &otpks, None), &f.dp_pb).unwrap();
    assert_eq!(hex::encode(&bpp), f.v["bpp_session_keys"].as_str().unwrap());
}

#[test]
fn bpp_ppk_matches_pysim() {
    let f = fixture();
    let smr = metadata(&f).encode();
    let upp = h(&f.v["upp"]);
    let otpks = (h(&f.v["smdp_otpk"]), h(&f.v["euicc_otpk"]));
    let p = &f.v["bpp_ppk"];
    let ppk = SessionKeys { s_enc: arr16(&p["ppk_enc"]), s_mac: arr16(&p["ppk_mac"]), initial_mcv: arr16(&p["ppk_mcv"]) };
    let bpp = bpp::build_bpp(&bpp_input(&f, &smr, &upp, &otpks, Some(&ppk)), &f.dp_pb).unwrap();
    assert_eq!(hex::encode(&bpp), p["der"].as_str().unwrap());
}

#[test]
fn per_pe_segmentation_respects_limit() {
    let f = fixture();
    let smr = metadata(&f).encode();
    let upp = h(&f.v["upp"]);
    let otpks = (h(&f.v["smdp_otpk"]), h(&f.v["euicc_otpk"]));
    let mut inp = bpp_input(&f, &smr, &upp, &otpks, None);
    inp.segmentation = Segmentation::PerProfileElement;
    let bpp = bpp::build_bpp(&inp, &f.dp_pb).unwrap();
    let outer = tlv::parse_tagged(&bpp, 0xBF36).unwrap();
    let a3 = outer.children().map(|c| c.unwrap()).find(|c| c.tag == 0xA3).unwrap();
    for seg in a3.children() {
        assert!(seg.unwrap().raw.len() <= 1020);
    }
}

#[test]
fn es9_signed_objects_match_pysim() {
    let f = fixture();
    let s1 = &f.v["server_signed1"];
    let ss1 = ServerSigned1 {
        transaction_id: f.tid.clone(),
        euicc_challenge: arr16(&s1["euicc_challenge"]),
        server_address: s1["address"].as_str().unwrap().into(),
        server_challenge: arr16(&s1["server_challenge"]),
    };
    let enc = ss1.encode();
    assert_eq!(hex::encode(&enc), s1["der"].as_str().unwrap());
    assert_eq!(ServerSigned1::decode(&enc).unwrap(), ss1);
    assert_eq!(hex::encode(signature_tlv(&f.dp_auth.sign(&enc))), s1["server_signature1"].as_str().unwrap());

    for (name, cc) in [("smdp_signed2", false), ("smdp_signed2_cc", true)] {
        let s2 = &f.v[name];
        let enc = SmdpSigned2 { transaction_id: f.tid.clone(), cc_required: cc, bpp_euicc_otpk: None }.encode();
        assert_eq!(hex::encode(&enc), s2["der"].as_str().unwrap());
        let mut data = enc.clone();
        data.extend(signature_tlv(&h(&s2["euicc_signature1"])));
        let sig2 = f.dp_pb.sign(&data);
        assert_eq!(hex::encode(signature_tlv(&sig2)), s2["smdp_signature2"].as_str().unwrap());
        assert!(sig::verify_raw(&f.dp_pb.verifying_key(), &sig2, &data));
    }
}

#[test]
fn asn1_decoders_on_pysim_encodings() {
    let f = fixture();
    let a = &f.v["asn1"];
    let iccid = bcd::iccid_to_bcd(f.v["iccid"].as_str().unwrap()).unwrap();

    let nm_der = h(&a["notification_metadata"]);
    let nm = NotificationMetadata::decode_tlv(tlv::parse_exact(&nm_der).unwrap()).unwrap();
    assert_eq!(nm.seq_number, 300);
    assert_eq!(nm.operation, pmo::ENABLE);
    assert_eq!(nm.iccid, Some(iccid));
    assert_eq!(nm.encode(), nm_der);

    for (name, success) in [("pir_data_success", true), ("pir_data_error", false)] {
        let der = h(&a[name]);
        let d = PirData::decode_tlv(tlv::parse_exact(&der).unwrap()).unwrap();
        assert_eq!(d.transaction_id, f.tid);
        assert_eq!(d.notification_metadata.operation, pmo::INSTALL);
        assert_eq!(tlv::oid_to_string(d.smdp_oid.as_ref().unwrap()).unwrap(), "2.999.10");
        match (&d.final_result, success) {
            (FinalResult::Success { aid, .. }, true) => assert_eq!(aid.len(), 16),
            (FinalResult::Error { bpp_command_id: 5, error_reason: 9, .. }, false) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(d.encode(), der, "{name} re-encoding");
    }
    let pir = h(&a["pir"]);
    match PendingNotification::decode(&pir).unwrap() {
        PendingNotification::ProfileInstallationResult(p) => {
            assert_eq!(p.data_raw, h(&a["pir_data_success"]));
            assert_eq!(p.euicc_sign_pir, vec![0; 64]);
        }
        _ => panic!("expected PIR"),
    }

    let ei1 = EuiccInfo1::decode(&h(&a["euicc_info1"])).unwrap();
    assert_eq!(ei1.ci_pkid_list_for_verification.len(), 2);
    assert_eq!(hex::encode(&ei1.ci_pkid_list_for_signing[0]), "81370f5125d0b1d408d4c3b232e6d25e795bebfb");
    assert_eq!(ei1.encode(), h(&a["euicc_info1"]));

    match PrepareDownloadResponse::decode(&h(&a["prepare_download_response"])).unwrap() {
        PrepareDownloadResponse::Ok { euicc_signed2, euicc_signed2_raw, .. } => {
            assert_eq!(euicc_signed2.euicc_otpk, h(&f.v["euicc_otpk"]));
            assert_eq!(euicc_signed2.encode(), euicc_signed2_raw);
        }
        _ => panic!(),
    }
    assert_eq!(
        PrepareDownloadResponse::decode(&h(&a["prepare_download_error"])).unwrap(),
        PrepareDownloadResponse::Error { transaction_id: f.tid.clone(), code: 2 }
    );
    assert_eq!(CancelSessionResponse::decode(&h(&a["cancel_session_error"])).unwrap(), CancelSessionResponse::Error(5));
    match CancelSessionResponse::decode(&h(&a["cancel_session_ok"])).unwrap() {
        CancelSessionResponse::Ok { signed, signed_raw, .. } => {
            assert_eq!(tlv::oid_to_string(&signed.smdp_oid).unwrap(), "2.999.10");
            assert_eq!(signed.encode(), signed_raw);
        }
        _ => panic!(),
    }
    let ppk = SessionKeys { s_enc: [0; 16], s_mac: [0x11; 16], initial_mcv: [0x22; 16] };
    assert_eq!(bpp::replace_session_keys_request(&ppk), h(&a["replace_session_keys"]));
    assert_eq!(bpp::configure_isdp_request(), h(&a["configure_isdp"]));
}

/// The SUCI files as pySim's EF_SUCI_Calc_Info / EF_Routing_Indicator /
/// EF_UST encode them.
#[test]
fn suci_files() {
    use rsp_asn1::build::{self, Carrier, Suci, SUCI_NULL, SUCI_PROFILE_A, SUCI_PROFILE_B};
    let v = &vectors()["suci"];
    let a = hex::decode("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a").unwrap();
    let b = hex::decode("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296").unwrap();
    let enc = |scheme, key_id, public_key: &[u8]| build::encode_suci_calc_info(&Suci { scheme, key_id, public_key: public_key.to_vec(), by_usim: false }).unwrap();
    assert_eq!(enc(SUCI_PROFILE_A, 10, &a), h(&v["calc_info_a_10"]));
    assert_eq!(enc(SUCI_PROFILE_B, 255, &b), h(&v["calc_info_b_255"]));
    // the null scheme: pySim adds an empty key list, which TS 31.102 does not allow; we leave it out (as TS.48 does)
    let null = h(&v["calc_info_null"]);
    assert_eq!(null, [0xA0, 0x02, 0x00, 0x00, 0xA1, 0x00]);
    assert_eq!(enc(SUCI_NULL, 0, &[]), null[..4]);
    assert_eq!(build::encode_routing_indicator("17").unwrap().to_vec(), h(&v["routing_indicator_17"]));
    assert_eq!(build::encode_routing_indicator("0123").unwrap().to_vec(), h(&v["routing_indicator_0123"]));
    // the sample base's EF.UST has only service 124: computed by the USIM adds 125
    let carrier = Carrier { suci: Some(Suci { scheme: SUCI_PROFILE_A, key_id: 1, public_key: a, by_usim: true }), ..Default::default() };
    let sub = build::Subscriber { iccid: "8944000000000000017".into(), imsi: "001010000000017".into(), ..Default::default() };
    let upp = build::build(&build::sample_base(), &carrier, &sub).unwrap();
    let ust = build::file_content(&upp, 0xB3, 0xA8).unwrap().unwrap();
    let want = h(&v["ust_124_125"]);
    assert_eq!(&ust[..want.len()], &want[..]);
    assert!(ust[want.len()..].iter().all(|b| *b == 0));
}
