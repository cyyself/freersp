//! ASN.1 round trips and signature checks on captured traffic: the ES10
//! exchanges of real lpac downloads (lpac ↔ virtual eUICC, carrying the ES9+
//! payloads) against freersp and against osmo-smdpp, recorded with
//! `veuicc lpac --trace` by `CAPTURE_OUT=testdata/captures scripts/e2e.sh --interop`.
//!
//! Each line of a capture is `<ES10 command hex> <response hex>`.

use rsp_asn1::tlv::{self, Reader};
use rsp_asn1::*;
use rsp_crypto::{sig, Certificate};

/// (file name, [(ES10 command, response)])
type Capture = (String, Vec<(Vec<u8>, Vec<u8>)>);

fn captures() -> Vec<Capture> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/captures");
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return out };
    for e in rd {
        let p = e.unwrap().path();
        if p.extension().map(|x| x == "trace").unwrap_or(false) {
            let pairs = std::fs::read_to_string(&p)
                .unwrap()
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    let (c, r) = l.split_once(' ').unwrap_or((l, ""));
                    (hex::decode(c.trim()).unwrap(), hex::decode(r.trim()).unwrap())
                })
                .collect();
            out.push((p.file_name().unwrap().to_string_lossy().into_owned(), pairs));
        }
    }
    out.sort();
    out
}

#[test]
fn decode_and_roundtrip_captured_messages() {
    let caps = captures();
    assert!(caps.len() >= 2, "expected captures from freersp and osmo-smdpp in testdata/captures");
    for (name, pairs) in caps {
        let mut seen = std::collections::BTreeSet::new();
        let mut dpauth: Option<Certificate> = None;
        let mut euicc: Option<Certificate> = None;
        for (cmd, resp) in &pairs {
            let tag = if cmd[0] & 0x1F == 0x1F { u16::from_be_bytes([cmd[0], cmd[1]]) as u32 } else { cmd[0] as u32 };
            match tag {
                0xBF20 => {
                    let i = EuiccInfo1::decode(resp).unwrap();
                    assert_eq!(i.encode(), *resp, "{name}: EUICCInfo1 round trip");
                    seen.insert("EUICCInfo1");
                }
                0xBF38 => {
                    // AuthenticateServerRequest built by lpac from the server's initiateAuthentication response
                    let t = tlv::parse_exact(cmd).unwrap();
                    let mut r = Reader::new(t.value).unwrap();
                    let ss1 = r.required(0x30).unwrap();
                    let sig1 = r.required(0x5F37).unwrap();
                    let _pkid = r.required(0x04).unwrap();
                    let cert = r.required(0x30).unwrap();
                    let s = ServerSigned1::decode(ss1.raw).unwrap();
                    assert_eq!(s.encode(), ss1.raw, "{name}: ServerSigned1 round trip");
                    let c = Certificate::from_der(cert.raw).unwrap();
                    assert!(sig::verify_raw(c.p256_key().unwrap(), sig1.value, ss1.raw), "{name}: serverSignature1");
                    dpauth = Some(c);
                    // the eUICC's answer, sent to authenticateClient
                    match AuthenticateServerResponse::decode(resp).unwrap() {
                        AuthenticateServerResponse::Ok(ok) => {
                            let ec = Certificate::from_der(&ok.euicc_certificate).unwrap();
                            assert!(sig::verify_raw(ec.p256_key().unwrap(), &ok.euicc_signature1, &ok.euicc_signed1_raw), "{name}: euiccSignature1");
                            assert_eq!(ok.euicc_signed1.transaction_id, s.transaction_id);
                            euicc = Some(ec);
                        }
                        e => panic!("{name}: {e:?}"),
                    }
                    seen.insert("AuthenticateServer");
                }
                0xBF21 => {
                    let t = tlv::parse_exact(cmd).unwrap();
                    let mut r = Reader::new(t.value).unwrap();
                    let sd2 = r.required(0x30).unwrap();
                    let s = SmdpSigned2::decode(sd2.raw).unwrap();
                    assert_eq!(s.encode(), sd2.raw, "{name}: SmdpSigned2 round trip");
                    match PrepareDownloadResponse::decode(resp).unwrap() {
                        PrepareDownloadResponse::Ok { euicc_signed2, euicc_signed2_raw, .. } => {
                            assert_eq!(euicc_signed2.encode(), euicc_signed2_raw, "{name}: EUICCSigned2 round trip");
                        }
                        e => panic!("{name}: {e:?}"),
                    }
                    seen.insert("PrepareDownload");
                }
                0x88 => {
                    // StoreMetadata segment (MAC only): value = metadata || 8-byte MAC
                    let t = tlv::parse_exact(cmd).unwrap();
                    let md = &t.value[..t.value.len() - 8];
                    let m = StoreMetadataRequest::decode(md).unwrap();
                    assert_eq!(m.encode(), md, "{name}: StoreMetadataRequest round trip");
                    assert!(!m.notification_configuration_info.is_empty());
                    seen.insert("StoreMetadata");
                }
                0xBF36 | 0xA0 | 0xA1 | 0xA2 | 0xA3 | 0x86 if !resp.is_empty() => {
                    // the last BPP command returns the PIR
                    match PendingNotification::decode(resp).unwrap() {
                        PendingNotification::ProfileInstallationResult(p) => {
                            assert_eq!(p.data.encode(), p.data_raw, "{name}: PIR data round trip");
                            assert!(matches!(p.data.final_result, FinalResult::Success { .. }), "{name}: install succeeded");
                            if let Some(e) = &euicc {
                                assert!(sig::verify_raw(e.p256_key().unwrap(), &p.euicc_sign_pir, &p.data_raw), "{name}: euiccSignPIR");
                            }
                        }
                        e => panic!("{name}: {e:?}"),
                    }
                    seen.insert("PIR");
                }
                0xBF2B => {
                    let t = tlv::parse_exact(resp).unwrap();
                    let list = tlv::parse_exact(t.value).unwrap();
                    if list.tag == 0xA0 {
                        for n in list.children() {
                            let n = n.unwrap();
                            let pn = PendingNotification::decode(n.raw).unwrap();
                            let nm = pn.metadata().clone();
                            match &pn {
                                PendingNotification::Other(o) => {
                                    assert_eq!(o.tbs.encode(), o.tbs_raw, "{name}: NotificationMetadata round trip");
                                    let ec = Certificate::from_der(&o.euicc_certificate).unwrap();
                                    assert!(sig::verify_raw(ec.p256_key().unwrap(), &o.signature, &o.tbs_raw));
                                }
                                PendingNotification::ProfileInstallationResult(p) => assert_eq!(p.data.encode(), p.data_raw),
                            }
                            assert!(!nm.notification_address.is_empty());
                        }
                        seen.insert("RetrieveNotificationsList");
                    }
                }
                0xBF41 => {
                    let _ = CancelSessionResponse::decode(resp).unwrap();
                    seen.insert("CancelSession");
                }
                _ => {}
            }
        }
        assert!(dpauth.is_some(), "{name}: no AuthenticateServer in capture");
        for m in ["EUICCInfo1", "AuthenticateServer", "PrepareDownload", "StoreMetadata", "PIR"] {
            assert!(seen.contains(m), "{name}: {m} missing from capture (seen {seen:?})");
        }
    }
}
