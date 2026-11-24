//! A virtual eUICC (ISD-R) implementing the ES10a/b/c functions an LPA uses
//! for profile download, notifications and local profile management.
//!
//! It performs the real eUICC-side cryptography: server authentication
//! (DPauth chain + serverSignature1), euiccSignature1/2, ECKA, BSP
//! decryption/verification of the BPP, PIR and notification signing.
//! Profile content is not interpreted beyond the header ICCID.

use crate::pki::KeyCert;
use anyhow::{anyhow, bail, Context, Result};
use rsp_asn1::tlv::{self, Reader};
use rsp_asn1::{bcd, pmo, NotificationConfig, NotificationMetadata, StoreMetadataRequest};
use rsp_crypto::bsp::BspInstance;
use rsp_crypto::cert::{verify_chain, Certificate};
use rsp_crypto::ecka::EphemeralKey;
use rsp_crypto::{kdf, sig, SigningKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ISD_R_AID: &str = "A0000005591010FFFFFFFF8900000100";

/// A profile installed on the card.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CardProfile {
    pub iccid: String,
    pub aid: String,
    pub enabled: bool,
    pub name: String,
    pub spn: String,
    pub nickname: Option<String>,
    pub profile_class: i64,
    /// (operation byte, address)
    pub notifications: Vec<(u8, String)>,
    /// sha256 of the installed UPP, for tests
    pub upp_sha256: String,
}

/// A pending notification (stored as the complete PendingNotification DER).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredNotification {
    pub seq: i64,
    pub operation: u8,
    pub address: String,
    pub iccid: Option<String>,
    pub der: String,
}

/// Persistent card state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CardState {
    pub eid: String,
    pub euicc_key_pem: String,
    pub euicc_cert: String,
    pub eum_cert: String,
    /// Trusted CI certificates (hex DER).
    pub ci_certs: Vec<String>,
    pub seq_counter: i64,
    pub next_isdp: u32,
    pub profiles: Vec<CardProfile>,
    pub notifications: Vec<StoredNotification>,
    pub default_smdp: Option<String>,
}

/// State of an RSP session, kept in memory only (a real eUICC loses it on reset).
#[derive(Default)]
struct RspSession {
    euicc_challenge: [u8; 16],
    transaction_id: Vec<u8>,
    server_address: String,
    ci_pkid: Vec<u8>,
    smdp_oid_auth: Option<Vec<u8>>,
    euicc_signature1: Vec<u8>,
    dppb: Option<Certificate>,
    euicc_ot: Option<EphemeralKey>,
    load: Option<BppLoad>,
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum LoadStage {
    AfterIscr,
    AfterConfigureIsdp,
    InMetadata,
    MetadataDone,
    InProfileElements,
}

struct BppLoad {
    stage: LoadStage,
    bsp: BspInstance,
    metadata_buf: Vec<u8>,
    metadata: Option<StoreMetadataRequest>,
    smdp_oid_pb: Option<Vec<u8>>,
    a3_remaining: usize,
    upp: Vec<u8>,
}

/// The virtual eUICC.
pub struct Card {
    pub state: CardState,
    key: SigningKey,
    path: Option<PathBuf>,
    session: Option<RspSession>,
    /// Test hook: when set, the next BPP load fails with this ErrorReason.
    pub fail_next_install: Option<i64>,
}

fn now_hex16() -> [u8; 16] {
    rsp_crypto::random_bytes()
}

/// Encode a ES10 response with the given outer tag.
fn resp(tag: u32, inner: &[u8]) -> Vec<u8> {
    tlv::tlv(tag, inner)
}

impl Card {
    /// Create a new card from an issued eUICC key/cert.
    pub fn new(eid: &str, euicc: &KeyCert, eum_cert: &[u8], ci_certs: &[Vec<u8>]) -> Card {
        let state = CardState {
            eid: eid.to_string(),
            euicc_key_pem: euicc.key.to_sec1_pem().to_string(),
            euicc_cert: hex::encode(&euicc.cert),
            eum_cert: hex::encode(eum_cert),
            ci_certs: ci_certs.iter().map(hex::encode).collect(),
            seq_counter: 0,
            next_isdp: 0x10,
            profiles: Vec::new(),
            notifications: Vec::new(),
            default_smdp: None,
        };
        Card { key: euicc.key.clone(), state, path: None, session: None, fail_next_install: None }
    }

    /// Load from a card directory (`card.json`).
    pub fn load(dir: &Path) -> Result<Card> {
        let path = dir.join("card.json");
        let state: CardState =
            serde_json::from_str(&std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?)?;
        let key = SigningKey::from_pem_or_der(state.euicc_key_pem.as_bytes())?;
        Ok(Card { key, state, path: Some(path), session: None, fail_next_install: None })
    }

    /// Save to the card directory it was loaded from (or `dir`).
    pub fn save_to(&mut self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("card.json");
        std::fs::write(&path, serde_json::to_string_pretty(&self.state)?)?;
        self.path = Some(path);
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        if let Some(p) = &self.path {
            std::fs::write(p, serde_json::to_string_pretty(&self.state)?)?;
        }
        Ok(())
    }

    fn euicc_cert(&self) -> Vec<u8> {
        hex::decode(&self.state.euicc_cert).unwrap()
    }
    fn eum_cert(&self) -> Vec<u8> {
        hex::decode(&self.state.eum_cert).unwrap()
    }
    fn cis(&self) -> Vec<Certificate> {
        self.state.ci_certs.iter().filter_map(|h| Certificate::from_der(&hex::decode(h).ok()?).ok()).collect()
    }
    fn ci_by_ski(&self, ski: &[u8]) -> Option<Certificate> {
        self.cis().into_iter().find(|c| c.subject_key_id.as_deref() == Some(ski))
    }

    fn next_seq(&mut self) -> i64 {
        self.state.seq_counter += 1;
        self.state.seq_counter
    }

    /// Handle one complete ES10 command (DER), returning the DER response.
    /// An empty response is valid (BPP segments).
    pub fn es10(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        // BPP segments may be header-only (tag + length of the whole sequence)
        let tag = peek_tag(cmd).ok_or_else(|| anyhow!("malformed ES10 command"))?;
        match tag {
            0xBF2E => Ok(self.get_euicc_challenge()),
            0xBF20 => Ok(self.euicc_info1()),
            0xBF22 => Ok(self.euicc_info2()),
            0xBF3E => Ok(resp(0xBF3E, &tlv::tlv(0x5A, &hex::decode(&self.state.eid)?))),
            0xBF3C => {
                let mut v = Vec::new();
                if let Some(d) = &self.state.default_smdp {
                    v.extend(tlv::tlv(0x80, d.as_bytes()));
                }
                v.extend(tlv::tlv(0x81, b"testrootsmds.example.com"));
                Ok(resp(0xBF3C, &v))
            }
            0xBF3F => {
                let t = tlv::parse_exact(cmd)?;
                let addr = Reader::new(t.value)?.required(0x80)?.value.to_vec();
                self.state.default_smdp = if addr.is_empty() { None } else { Some(String::from_utf8(addr)?) };
                Ok(resp(0xBF3F, &tlv::tlv(0x80, &[0])))
            }
            0xBF38 => self.authenticate_server(cmd),
            0xBF21 => self.prepare_download(cmd),
            0xBF36 | 0xA0 | 0xA1 | 0x88 | 0xA2 | 0xA3 | 0x86 => self.load_bpp_segment(cmd),
            0xBF41 => self.cancel_session(cmd),
            0xBF28 => Ok(self.list_notifications()),
            0xBF2B => self.retrieve_notifications(cmd),
            0xBF30 => {
                let t = tlv::parse_exact(cmd)?;
                let seq = tlv::decode_int(Reader::new(t.value)?.required(0x80)?.value)?;
                let before = self.state.notifications.len();
                self.state.notifications.retain(|n| n.seq != seq);
                let status = if self.state.notifications.len() < before { 0 } else { 1 };
                Ok(resp(0xBF30, &tlv::tlv(0x80, &[status])))
            }
            0xBF2D => Ok(self.profile_info_list()),
            0xBF31..=0xBF33 => self.profile_operation(cmd),
            0xBF29 => {
                let t = tlv::parse_exact(cmd)?;
                let mut r = Reader::new(t.value)?;
                let iccid = bcd::iccid_from_bcd(r.required(0x5A)?.value)?;
                let nick = tlv::decode_utf8(r.required(0x90)?.value)?;
                let res = match self.state.profiles.iter_mut().find(|p| p.iccid == iccid) {
                    Some(p) => {
                        p.nickname = Some(nick);
                        0
                    }
                    None => 1,
                };
                Ok(resp(0xBF29, &tlv::tlv(0x80, &[res])))
            }
            0xBF43 => Ok(resp(0xBF43, &tlv::tlv(0xA0, &[]))),
            other => bail!("unsupported ES10 command tag {other:#X}"),
        }
    }

    // ---------------------------------------------------------------- ES10b

    fn get_euicc_challenge(&mut self) -> Vec<u8> {
        let ch = now_hex16();
        self.session = Some(RspSession { euicc_challenge: ch, ..Default::default() });
        resp(0xBF2E, &tlv::tlv(0x80, &ch))
    }

    fn ci_skis(&self) -> Vec<Vec<u8>> {
        self.cis().iter().filter_map(|c| c.subject_key_id.clone()).collect()
    }

    fn euicc_info1(&self) -> Vec<u8> {
        rsp_asn1::EuiccInfo1 {
            svn: vec![2, 2, 0],
            ci_pkid_list_for_verification: self.ci_skis(),
            ci_pkid_list_for_signing: self.ci_skis(),
        }
        .encode()
    }

    fn euicc_info2(&self) -> Vec<u8> {
        let list: Vec<u8> = self.ci_skis().iter().flat_map(|k| tlv::tlv(0x04, k)).collect();
        tlv::tlv_parts(
            0xBF22,
            &[
                &tlv::tlv(0x81, &[2, 3, 0]),                          // profileVersion
                &tlv::tlv(0x82, &[2, 2, 0]),                          // svn
                &tlv::tlv(0x83, &[1, 0, 0]),                          // euiccFirmwareVer
                &tlv::tlv(0x84, &hex::decode("810100820400010000830200").unwrap()), // extCardResource
                &tlv::tlv(0x85, &[0x06, 0x7F, 0x36, 0xC0]),           // uiccCapability
                &tlv::tlv(0x88, &[0x07, 0x00]),                       // rspCapability (bit string, no bits)
                &tlv::tlv(0xA9, &list),
                &tlv::tlv(0xAA, &list),
                &tlv::tlv(0x04, &[0, 0, 0]),                          // ppVersion
                &tlv::tlv(0x0C, b"VIRTUAL-EUICC"),                    // sasAcreditationNumber
            ],
        )
    }

    fn authenticate_server(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let t = tlv::parse_exact(cmd)?;
        let mut r = Reader::new(t.value)?;
        let ss1 = r.required(0x30)?;
        let sig1 = r.required(0x5F37)?;
        let ci_pkid = r.required(0x04)?;
        let server_cert = r.required(0x30)?;
        let ctx = r.required(0xA0)?;
        let server_signed1 = rsp_asn1::ServerSigned1::decode(ss1.raw)?;

        let err = |code: i64| -> Vec<u8> {
            let inner = tlv::tlv_parts(0xA1, &[&tlv::tlv(0x80, &server_signed1.transaction_id), &tlv::tlv(0x02, &[code as u8])]);
            resp(0xBF38, &inner)
        };
        let Some(session) = self.session.as_mut() else { return Ok(err(4)) }; // noSessionContext
        if session.euicc_challenge != server_signed1.euicc_challenge {
            return Ok(err(6)); // euiccChallengeMismatch
        }
        let Some(ci) = self.cis().into_iter().find(|c| c.subject_key_id.as_deref() == Some(ci_pkid.value)) else {
            return Ok(err(7)); // ciPKUnknown
        };
        let Ok(dpauth) = Certificate::from_der(server_cert.raw) else { return Ok(err(1)) };
        // an SM-DP+ (DPauth) or an SM-DS (DSauth)
        let role_ok = dpauth.has_policy(rsp_crypto::cert::oid::RSP_ROLE_DP_AUTH) || dpauth.has_policy(rsp_crypto::cert::oid::RSP_ROLE_DS_AUTH);
        if verify_chain(&dpauth, &[], &ci).is_err() || !role_ok {
            return Ok(err(1)); // invalidCertificate
        }
        let Ok(key) = dpauth.p256_key() else { return Ok(err(3)) };
        if !sig::verify_raw(key, sig1.value, ss1.raw) {
            return Ok(err(2)); // invalidSignature
        }
        let session = self.session.as_mut().unwrap();
        session.transaction_id = server_signed1.transaction_id.clone();
        session.server_address = server_signed1.server_address.clone();
        session.ci_pkid = ci_pkid.value.to_vec();
        session.smdp_oid_auth = dpauth.san_registered_id.clone();

        let euicc_signed1 = tlv::tlv_parts(
            0x30,
            &[
                &tlv::tlv(0x80, &server_signed1.transaction_id),
                &tlv::tlv(0x83, server_signed1.server_address.as_bytes()),
                &tlv::tlv(0x84, &server_signed1.server_challenge),
                &self.euicc_info2(),
                ctx.raw,
            ],
        );
        let s = self.key.sign(&euicc_signed1);
        self.session.as_mut().unwrap().euicc_signature1 = s.to_vec();
        let ok = tlv::tlv_parts(0xA0, &[&euicc_signed1, &tlv::tlv(0x5F37, &s), &self.euicc_cert(), &self.eum_cert()]);
        Ok(resp(0xBF38, &ok))
    }

    fn prepare_download(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let t = tlv::parse_exact(cmd)?;
        let mut r = Reader::new(t.value)?;
        let sd2 = r.required(0x30)?;
        let sig2 = r.required(0x5F37)?;
        let hash_cc = r.optional(0x04).map(|h| h.value.to_vec());
        let dppb_der = r.required(0x30)?;
        let smdp_signed2 = rsp_asn1::SmdpSigned2::decode(sd2.raw)?;
        let err = |tid: &[u8], code: i64| -> Vec<u8> {
            resp(0xBF21, &tlv::tlv_parts(0xA1, &[&tlv::tlv(0x80, tid), &tlv::tlv(0x02, &[code as u8])]))
        };
        let Some(session) = self.session.as_ref() else { return Ok(err(&smdp_signed2.transaction_id, 4)) };
        if session.transaction_id != smdp_signed2.transaction_id {
            return Ok(err(&smdp_signed2.transaction_id, 5));
        }
        let Some(ci) = self.ci_by_ski(&session.ci_pkid) else { return Ok(err(&smdp_signed2.transaction_id, 1)) };
        let Ok(dppb) = Certificate::from_der(dppb_der.raw) else { return Ok(err(&smdp_signed2.transaction_id, 1)) };
        if verify_chain(&dppb, &[], &ci).is_err() || !dppb.has_policy(rsp_crypto::cert::oid::RSP_ROLE_DP_PB) {
            return Ok(err(&smdp_signed2.transaction_id, 1));
        }
        let mut signed = sd2.raw.to_vec();
        signed.extend(tlv::tlv(0x5F37, &session.euicc_signature1));
        if !sig::verify_raw(dppb.p256_key()?, sig2.value, &signed) {
            return Ok(err(&smdp_signed2.transaction_id, 2));
        }
        if smdp_signed2.cc_required && hash_cc.is_none() {
            bail!("confirmation code required but none given by the LPA");
        }
        let ot = EphemeralKey::generate();
        let mut es2 = tlv::tlv(0x80, &smdp_signed2.transaction_id);
        es2.extend(tlv::tlv(0x5F49, &ot.public_point()));
        if let Some(h) = &hash_cc {
            es2.extend(tlv::tlv(0x04, h));
        }
        let euicc_signed2 = tlv::tlv(0x30, &es2);
        let mut to_sign = euicc_signed2.clone();
        to_sign.extend_from_slice(sig2.raw);
        let s = self.key.sign(&to_sign);
        let session = self.session.as_mut().unwrap();
        session.euicc_ot = Some(ot);
        session.dppb = Some(dppb);
        Ok(resp(0xBF21, &tlv::tlv_parts(0xA0, &[&euicc_signed2, &tlv::tlv(0x5F37, &s)])))
    }

    /// Build and store a PIR; returns its DER.
    fn make_pir(&mut self, tid: &[u8], iccid_bcd: Option<[u8; 10]>, smdp_oid: Option<Vec<u8>>, result: rsp_asn1::FinalResult) -> Vec<u8> {
        let address = self.session.as_ref().map(|s| s.server_address.clone()).unwrap_or_default();
        let seq = self.next_seq();
        let nm = NotificationMetadata { seq_number: seq, operation: pmo::INSTALL, notification_address: address.clone(), iccid: iccid_bcd };
        let data = rsp_asn1::PirData { transaction_id: tid.to_vec(), notification_metadata: nm, smdp_oid, final_result: result }.encode();
        let s = self.key.sign(&data);
        let pir = tlv::tlv_parts(0xBF37, &[&data, &tlv::tlv(0x5F37, &s)]);
        self.state.notifications.push(StoredNotification {
            seq,
            operation: pmo::INSTALL,
            address,
            iccid: iccid_bcd.and_then(|b| bcd::iccid_from_bcd(&b).ok()),
            der: hex::encode(&pir),
        });
        pir
    }

    fn pir_error(&mut self, cmd_id: i64, reason: i64) -> Vec<u8> {
        let (tid, iccid, oid) = match &self.session {
            Some(s) => (
                s.transaction_id.clone(),
                s.load.as_ref().and_then(|l| l.metadata.as_ref().map(|m| m.iccid)),
                s.load.as_ref().and_then(|l| l.smdp_oid_pb.clone()),
            ),
            None => (vec![0; 16], None, None),
        };
        let pir = self.make_pir(&tid, iccid, oid, rsp_asn1::FinalResult::Error { bpp_command_id: cmd_id, error_reason: reason, sima_response: None });
        self.session = None;
        pir
    }

    fn load_bpp_segment(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let (t, rest) = tlv::parse_one(cmd).or_else(|_| {
            // header-only commands (A1 / A3 with their total length) don't contain the value
            tlv_header_only(cmd)
        })?;
        match t.tag {
            0xBF36 => {
                // BF36 header followed by the complete InitialiseSecureChannelRequest
                let hdr = header_len(cmd)?;
                let iscr = tlv::parse_exact(&cmd[hdr..]).map_err(|e| anyhow!("ISCR: {e}"))?;
                Ok(self.initialise_secure_channel(iscr).unwrap_or_else(|(c, r)| self.pir_error(c, r)))
            }
            0xA0 => Ok(self.configure_isdp(t).unwrap_or_else(|(c, r)| self.pir_error(c, r))),
            0xA1 => {
                let Some(l) = self.load_mut() else { return Ok(self.pir_error(2, 3)) };
                if l.stage != LoadStage::AfterConfigureIsdp {
                    return Ok(self.pir_error(2, 7));
                }
                l.stage = LoadStage::InMetadata;
                Ok(Vec::new())
            }
            0x88 => {
                let Some(l) = self.load_mut() else { return Ok(self.pir_error(2, 3)) };
                if l.stage != LoadStage::InMetadata {
                    return Ok(self.pir_error(2, 7));
                }
                match l.bsp.demac_only_one(t.raw) {
                    Ok(v) => {
                        l.metadata_buf.extend(v);
                        Ok(Vec::new())
                    }
                    Err(_) => Ok(self.pir_error(2, 8)),
                }
            }
            0xA2 => {
                if let Err((c, r)) = self.finish_metadata() {
                    return Ok(self.pir_error(c, r));
                }
                Ok(self.replace_session_keys(t).unwrap_or_else(|(c, r)| self.pir_error(c, r)))
            }
            0xA3 => {
                if self.load_mut().map(|l| l.stage) == Some(LoadStage::InMetadata) {
                    if let Err((c, r)) = self.finish_metadata() {
                        return Ok(self.pir_error(c, r));
                    }
                }
                let total = declared_len(cmd)?;
                let Some(l) = self.load_mut() else { return Ok(self.pir_error(5, 3)) };
                if l.stage != LoadStage::MetadataDone {
                    return Ok(self.pir_error(5, 7));
                }
                l.stage = LoadStage::InProfileElements;
                l.a3_remaining = total;
                let _ = rest;
                Ok(Vec::new())
            }
            0x86 => {
                let Some(l) = self.load_mut() else { return Ok(self.pir_error(5, 3)) };
                if l.stage != LoadStage::InProfileElements || t.raw.len() > l.a3_remaining {
                    return Ok(self.pir_error(5, 7));
                }
                l.a3_remaining -= t.raw.len();
                match l.bsp.demac_and_decrypt_one(t.raw) {
                    Ok(pt) => l.upp.extend(pt),
                    Err(_) => return Ok(self.pir_error(5, 8)),
                }
                if l.a3_remaining == 0 {
                    return Ok(self.install());
                }
                Ok(Vec::new())
            }
            _ => unreachable!(),
        }
    }

    fn load_mut(&mut self) -> Option<&mut BppLoad> {
        self.session.as_mut().and_then(|s| s.load.as_mut())
    }

    fn initialise_secure_channel(&mut self, iscr: tlv::Tlv<'_>) -> std::result::Result<Vec<u8>, (i64, i64)> {
        let e = |r| (0i64, r);
        if iscr.tag != 0xBF23 {
            return Err(e(1));
        }
        let session = self.session.as_mut().ok_or(e(3))?;
        let mut r = Reader::new(iscr.value).map_err(|_| e(1))?;
        let op = r.required(0x82).map_err(|_| e(1))?;
        let tid = r.required(0x80).map_err(|_| e(1))?;
        let crt = r.required(0xA6).map_err(|_| e(1))?;
        let otpk = r.required(0x5F49).map_err(|_| e(1))?;
        let smdp_sign = r.required(0x5F37).map_err(|_| e(1))?;
        if op.value != [1] {
            return Err(e(5));
        }
        if tid.value != session.transaction_id.as_slice() {
            return Err(e(3));
        }
        let mut cr = Reader::new(crt.value).map_err(|_| e(1))?;
        let key_type = cr.required(0x80).map_err(|_| e(4))?.value.to_vec();
        let key_len = cr.required(0x81).map_err(|_| e(4))?.value.to_vec();
        let host_id = cr.required(0x84).map_err(|_| e(4))?.value.to_vec();
        if key_type != [0x88] || key_len != [0x10] {
            return Err(e(4));
        }
        let ot = session.euicc_ot.as_ref().ok_or(e(3))?;
        let mut signed = iscr.value[..iscr.value.len() - smdp_sign.raw.len()].to_vec();
        signed.extend(tlv::tlv(0x5F49, &ot.public_point()));
        let dppb = session.dppb.as_ref().ok_or(e(3))?;
        if !sig::verify_raw(dppb.p256_key().map_err(|_| e(2))?, smdp_sign.value, &signed) {
            return Err(e(2));
        }
        let shared = ot.agree(otpk.value).map_err(|_| e(1))?;
        let eid = hex::decode(&self.state.eid).map_err(|_| e(127))?;
        let keys = kdf::derive_session_keys(&shared, 0x88, 16, &host_id, &eid);
        let smdp_oid_pb = dppb.san_registered_id.clone();
        session.load = Some(BppLoad {
            stage: LoadStage::AfterIscr,
            bsp: BspInstance::from_keys(&keys),
            metadata_buf: Vec::new(),
            metadata: None,
            smdp_oid_pb,
            a3_remaining: 0,
            upp: Vec::new(),
        });
        Ok(Vec::new())
    }

    fn configure_isdp(&mut self, t: tlv::Tlv<'_>) -> std::result::Result<Vec<u8>, (i64, i64)> {
        let e = |r| (1i64, r);
        let l = self.load_mut().ok_or(e(3))?;
        if l.stage != LoadStage::AfterIscr {
            return Err(e(7));
        }
        let mut pt = Vec::new();
        for seg in t.children() {
            let seg = seg.map_err(|_| e(7))?;
            if seg.tag != 0x87 {
                return Err(e(7));
            }
            pt.extend(l.bsp.demac_and_decrypt_one(seg.raw).map_err(|_| e(8))?);
        }
        tlv::parse_tagged(&pt, 0xBF24).map_err(|_| e(1))?;
        l.stage = LoadStage::AfterConfigureIsdp;
        Ok(Vec::new())
    }

    fn finish_metadata(&mut self) -> std::result::Result<(), (i64, i64)> {
        let e = |r| (2i64, r);
        let existing: Vec<String> = self.state.profiles.iter().map(|p| p.iccid.clone()).collect();
        let l = self.load_mut().ok_or(e(3))?;
        if l.stage != LoadStage::InMetadata {
            return Err(e(7));
        }
        let md = StoreMetadataRequest::decode(&l.metadata_buf).map_err(|_| e(1))?;
        let iccid = bcd::iccid_from_bcd(&md.iccid).map_err(|_| e(1))?;
        l.metadata = Some(md);
        l.stage = LoadStage::MetadataDone;
        if existing.contains(&iccid) {
            return Err(e(rsp_asn1::ERROR_REASON_ICCID_ALREADY_EXISTS));
        }
        Ok(())
    }

    fn replace_session_keys(&mut self, t: tlv::Tlv<'_>) -> std::result::Result<Vec<u8>, (i64, i64)> {
        let e = |r| (4i64, r);
        let l = self.load_mut().ok_or(e(3))?;
        if l.stage != LoadStage::MetadataDone {
            return Err(e(7));
        }
        let mut pt = Vec::new();
        for seg in t.children() {
            let seg = seg.map_err(|_| e(7))?;
            pt.extend(l.bsp.demac_and_decrypt_one(seg.raw).map_err(|_| e(8))?);
        }
        let rsk = tlv::parse_tagged(&pt, 0xBF26).map_err(|_| e(1))?;
        let mut r = Reader::new(rsk.value).map_err(|_| e(1))?;
        let mcv: [u8; 16] = r.required(0x80).map_err(|_| e(1))?.value.try_into().map_err(|_| e(1))?;
        let enc: [u8; 16] = r.required(0x81).map_err(|_| e(1))?.value.try_into().map_err(|_| e(1))?;
        let mac: [u8; 16] = r.required(0x82).map_err(|_| e(1))?.value.try_into().map_err(|_| e(1))?;
        l.bsp = BspInstance::new(&enc, &mac, &mcv);
        Ok(Vec::new())
    }

    fn install(&mut self) -> Vec<u8> {
        let session = self.session.as_mut().unwrap();
        let l = session.load.as_mut().unwrap();
        let md = l.metadata.clone().unwrap();
        let upp = std::mem::take(&mut l.upp);
        let tid = session.transaction_id.clone();
        let oid = l.smdp_oid_pb.clone();
        if let Some(reason) = self.fail_next_install.take() {
            return self.pir_error(5, reason);
        }
        let header = match rsp_asn1::saip::parse_header(&upp) {
            Ok(h) => h,
            Err(_) => return self.pir_error(5, 12),
        };
        let iccid = bcd::iccid_from_bcd(&md.iccid).unwrap_or_default();
        if header.iccid != iccid {
            return self.pir_error(5, 13);
        }
        let aid = format!("A0000005591010FFFFFFFF8900{:04X}00", self.state.next_isdp);
        self.state.next_isdp += 1;
        self.state.profiles.push(CardProfile {
            iccid: iccid.clone(),
            aid: aid.clone(),
            enabled: false,
            name: md.profile_name.clone(),
            spn: md.service_provider_name.clone(),
            nickname: None,
            profile_class: md.profile_class.unwrap_or(2),
            notifications: md.notification_configuration_info.iter().map(|n| (n.operation, n.address.clone())).collect(),
            upp_sha256: hex::encode(rsp_crypto::sha256(&[&upp])),
        });
        let result = rsp_asn1::FinalResult::Success { aid: hex::decode(&aid).unwrap(), sima_response: hex::decode("300a0201008101009000").unwrap() };
        let pir = self.make_pir(&tid, Some(md.iccid), oid, result);
        self.session = None;
        pir
    }

    fn cancel_session(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let t = tlv::parse_exact(cmd)?;
        let mut r = Reader::new(t.value)?;
        let tid = r.required(0x80)?.value.to_vec();
        let reason = tlv::decode_int(r.required(0x81)?.value)?;
        let Some(session) = self.session.take().filter(|s| s.transaction_id == tid && !tid.is_empty()) else {
            return Ok(resp(0xBF41, &tlv::tlv(0x81, &[5])));
        };
        let signed = rsp_asn1::EuiccCancelSessionSigned {
            transaction_id: tid,
            smdp_oid: session.smdp_oid_auth.clone().unwrap_or_default(),
            reason,
        }
        .encode();
        let s = self.key.sign(&signed);
        Ok(resp(0xBF41, &tlv::tlv_parts(0xA0, &[&signed, &tlv::tlv(0x5F37, &s)])))
    }

    fn list_notifications(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for n in &self.state.notifications {
            v.extend(
                NotificationMetadata {
                    seq_number: n.seq,
                    operation: n.operation,
                    notification_address: n.address.clone(),
                    iccid: n.iccid.as_deref().and_then(|i| bcd::iccid_to_bcd(i).ok()),
                }
                .encode(),
            );
        }
        resp(0xBF28, &tlv::tlv(0xA0, &v))
    }

    fn retrieve_notifications(&self, cmd: &[u8]) -> Result<Vec<u8>> {
        let t = tlv::parse_exact(cmd)?;
        let mut seq_filter = None;
        if let Some(sc) = Reader::new(t.value)?.optional(0xA0) {
            if let Some(s) = Reader::new(sc.value)?.optional(0x80) {
                seq_filter = Some(tlv::decode_int(s.value)?);
            }
        }
        let mut v = Vec::new();
        for n in &self.state.notifications {
            if seq_filter.map(|s| s == n.seq).unwrap_or(true) {
                v.extend(hex::decode(&n.der)?);
            }
        }
        if v.is_empty() {
            return Ok(resp(0xBF2B, &tlv::tlv(0x81, &[1])));
        }
        Ok(resp(0xBF2B, &tlv::tlv(0xA0, &v)))
    }

    fn profile_info_list(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for p in &self.state.profiles {
            let mut e = tlv::tlv(0x5A, &bcd::iccid_to_bcd(&p.iccid).unwrap());
            e.extend(tlv::tlv(0x4F, &hex::decode(&p.aid).unwrap()));
            e.extend(tlv::tlv(0x9F70, &[p.enabled as u8]));
            if let Some(n) = &p.nickname {
                e.extend(tlv::tlv(0x90, n.as_bytes()));
            }
            e.extend(tlv::tlv(0x91, p.spn.as_bytes()));
            e.extend(tlv::tlv(0x92, p.name.as_bytes()));
            e.extend(tlv::tlv(0x95, &tlv::encode_int(p.profile_class)));
            v.extend(tlv::tlv(0xE3, &e));
        }
        resp(0xBF2D, &tlv::tlv(0xA0, &v))
    }

    /// Create an "other" notification for a profile if its configuration asks for it.
    fn notify(&mut self, iccid: &str, op: u8) {
        let Some(p) = self.state.profiles.iter().find(|p| p.iccid == iccid) else { return };
        let addrs: Vec<String> = p.notifications.iter().filter(|(o, _)| *o & op != 0).map(|(_, a)| a.clone()).collect();
        for address in addrs {
            let seq = self.next_seq();
            let tbs = NotificationMetadata {
                seq_number: seq,
                operation: op,
                notification_address: address.clone(),
                iccid: Some(bcd::iccid_to_bcd(iccid).unwrap()),
            }
            .encode();
            let s = self.key.sign(&tbs);
            let der = tlv::tlv_parts(0x30, &[&tbs, &tlv::tlv(0x5F37, &s), &self.euicc_cert(), &self.eum_cert()]);
            self.state.notifications.push(StoredNotification {
                seq,
                operation: op,
                address,
                iccid: Some(iccid.to_string()),
                der: hex::encode(der),
            });
        }
    }

    fn profile_operation(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let t = tlv::parse_exact(cmd)?;
        let id = match tlv::parse_one(t.value)?.0 {
            c if c.tag == 0xA0 => tlv::parse_one(c.value)?.0,
            c => c,
        };
        let idx = match id.tag {
            0x4F => self.state.profiles.iter().position(|p| hex::decode(&p.aid).ok().as_deref() == Some(id.value)),
            0x5A => {
                let iccid = bcd::iccid_from_bcd(id.value)?;
                self.state.profiles.iter().position(|p| p.iccid == iccid)
            }
            _ => None,
        };
        let result = match idx {
            None => 1,
            Some(i) => self.do_profile_operation(t.tag, i),
        };
        Ok(resp(t.tag, &tlv::tlv(0x80, &[result])))
    }

    fn do_profile_operation(&mut self, tag: u32, i: usize) -> u8 {
        let iccid = self.state.profiles[i].iccid.clone();
        match tag {
            0xBF31 => {
                if self.state.profiles[i].enabled {
                    return 2;
                }
                if let Some(j) = self.state.profiles.iter().position(|p| p.enabled) {
                    self.state.profiles[j].enabled = false;
                    let other = self.state.profiles[j].iccid.clone();
                    self.notify(&other, pmo::DISABLE);
                }
                self.state.profiles[i].enabled = true;
                self.notify(&iccid, pmo::ENABLE);
                0
            }
            0xBF32 => {
                if !self.state.profiles[i].enabled {
                    return 2;
                }
                self.state.profiles[i].enabled = false;
                self.notify(&iccid, pmo::DISABLE);
                0
            }
            _ => {
                if self.state.profiles[i].enabled {
                    return 2;
                }
                self.notify(&iccid, pmo::DELETE);
                self.state.profiles.remove(i);
                0
            }
        }
    }

    // ------------------------------------------------------- local helpers

    pub fn profile(&self, iccid: &str) -> Option<&CardProfile> {
        self.state.profiles.iter().find(|p| p.iccid == iccid)
    }

    /// Convenience for local profile management (what `lpac profile enable` does).
    pub fn enable(&mut self, iccid: &str) -> Result<u8> {
        let cmd = tlv::tlv(0xBF31, &tlv::tlv_parts(0xA0, &[&tlv::tlv(0x5A, &bcd::iccid_to_bcd(iccid)?), &tlv::tlv(0x81, &[0xFF])]));
        result_code(&self.es10(&cmd)?)
    }
    pub fn disable(&mut self, iccid: &str) -> Result<u8> {
        let cmd = tlv::tlv(0xBF32, &tlv::tlv_parts(0xA0, &[&tlv::tlv(0x5A, &bcd::iccid_to_bcd(iccid)?), &tlv::tlv(0x81, &[0xFF])]));
        result_code(&self.es10(&cmd)?)
    }
    pub fn delete(&mut self, iccid: &str) -> Result<u8> {
        let cmd = tlv::tlv(0xBF33, &tlv::tlv(0x5A, &bcd::iccid_to_bcd(iccid)?));
        result_code(&self.es10(&cmd)?)
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref().and_then(|p| p.parent())
    }

    /// The configured notification addresses of a profile, for tests.
    pub fn notification_config(&self, iccid: &str) -> Vec<NotificationConfig> {
        self.profile(iccid)
            .map(|p| p.notifications.iter().map(|(o, a)| NotificationConfig { operation: *o, address: a.clone() }).collect())
            .unwrap_or_default()
    }
}

fn result_code(r: &[u8]) -> Result<u8> {
    let t = tlv::parse_exact(r)?;
    let c = Reader::new(t.value)?.required(0x80)?;
    Ok(*c.value.first().unwrap_or(&127))
}

/// The tag at the start of `cmd`, without requiring the value to be present.
pub fn peek_tag(cmd: &[u8]) -> Option<u32> {
    let first = *cmd.first()?;
    if first & 0x1F != 0x1F {
        return Some(first as u32);
    }
    let second = *cmd.get(1)?;
    if second & 0x80 != 0 {
        return None;
    }
    Some(((first as u32) << 8) | second as u32)
}

/// Length of the tag+length header at the start of `cmd`.
fn header_len(cmd: &[u8]) -> Result<usize> {
    let tag_len = if cmd.first().map(|b| b & 0x1F == 0x1F).unwrap_or(false) { 2 } else { 1 };
    let l = *cmd.get(tag_len).ok_or_else(|| anyhow!("short"))?;
    Ok(tag_len + if l < 0x80 { 1 } else { 1 + (l & 0x7F) as usize })
}

/// The length value declared in the header.
fn declared_len(cmd: &[u8]) -> Result<usize> {
    let h = header_len(cmd)?;
    let tag_len = if cmd[0] & 0x1F == 0x1F { 2 } else { 1 };
    let lb = &cmd[tag_len..h];
    Ok(if lb.len() == 1 { lb[0] as usize } else { lb[1..].iter().fold(0usize, |a, b| (a << 8) | *b as usize) })
}

/// Treat a header-only command (tag + length but no value) as a TLV with empty value.
fn tlv_header_only(cmd: &[u8]) -> std::result::Result<(tlv::Tlv<'_>, &[u8]), rsp_asn1::Error> {
    let h = header_len(cmd).map_err(|_| rsp_asn1::Error::Truncated)?;
    if h > cmd.len() {
        return Err(rsp_asn1::Error::Truncated);
    }
    let tag = cmd[..if cmd[0] & 0x1F == 0x1F { 2 } else { 1 }].iter().fold(0u32, |a, b| (a << 8) | *b as u32);
    Ok((tlv::Tlv { tag, raw: &cmd[..h], value: &cmd[h..h] }, &cmd[h..]))
}
