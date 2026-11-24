//! Bound Profile Package builder (SGP.22 §2.5.4, pySim `es8p.py`).
//!
//! ```text
//! BF36 {
//!   BF23 InitialiseSecureChannelRequest (signed by DPpb)
//!   A0 firstSequenceOf87   ConfigureISDPRequest, encrypted+MACed with S-ENC/S-MAC
//!   A1 sequenceOf88        StoreMetadataRequest, MAC only
//!   A2 secondSequenceOf87  ReplaceSessionKeysRequest (only on the PPK path)
//!   A3 sequenceOf86        the UPP, encrypted+MACed (session keys or PPK)
//! }
//! ```

use crate::bsp::{BspInstance, MAX_PAYLOAD_SIZE};
use crate::kdf::{derive_session_keys, SessionKeys};
use crate::keys::SigningKey;
use rsp_asn1::tlv;

/// Key type and length in the control reference template: AES, 16 bytes.
pub const KEY_TYPE_AES: u8 = 0x88;
pub const KEY_LEN_16: u8 = 0x10;

/// How the UPP is cut into `86` segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Segmentation {
    /// Exactly like pySim / osmo-smdpp: the whole UPP as one byte string,
    /// split every 1008 bytes.
    #[default]
    Pysim,
    /// One or more segments per top-level Profile Element, each kept within
    /// the 1020-byte segment limit including padding and MAC.
    PerProfileElement,
}

/// Inputs to build a BPP.
pub struct BppInput<'a> {
    /// TransactionID (16 bytes).
    pub transaction_id: &'a [u8],
    /// hostId of the control reference template.
    pub host_id: &'a [u8],
    /// EID, 16 bytes binary.
    pub eid: &'a [u8],
    /// otPK.DP.ECKA, uncompressed point.
    pub smdp_otpk: &'a [u8],
    /// otPK.EUICC.ECKA, uncompressed point.
    pub euicc_otpk: &'a [u8],
    /// ECDH shared secret (X coordinate).
    pub shared_secret: &'a [u8],
    /// DER StoreMetadataRequest.
    pub store_metadata_request: &'a [u8],
    /// The UPP (SAIP DER).
    pub upp: &'a [u8],
    /// Profile protection keys for the PPK path (ReplaceSessionKeys); `None`
    /// protects the UPP directly with the session keys.
    pub ppk: Option<&'a SessionKeys>,
    pub segmentation: Segmentation,
}

/// The part of InitialiseSecureChannelRequest covered by `smdpSign`, without
/// the outer tag: remoteOpId, transactionId, controlRefTemplate, smdpOtpk.
pub fn init_secure_channel_signed_part(transaction_id: &[u8], host_id: &[u8], smdp_otpk: &[u8]) -> Vec<u8> {
    let crt = tlv::tlv_parts(
        0xA6,
        &[&tlv::tlv(0x80, &[KEY_TYPE_AES]), &tlv::tlv(0x81, &[KEY_LEN_16]), &tlv::tlv(0x84, host_id)],
    );
    let mut out = tlv::tlv(0x82, &[0x01]); // remoteOpId installBoundProfilePackage(1)
    out.extend(tlv::tlv(0x80, transaction_id));
    out.extend(crt);
    out.extend(tlv::tlv(0x5F49, smdp_otpk));
    out
}

/// Build the signed InitialiseSecureChannelRequest (BF23).  The signature
/// covers the signed part followed by `5F49 || otPK.EUICC.ECKA`.
pub fn initialise_secure_channel(
    transaction_id: &[u8],
    host_id: &[u8],
    smdp_otpk: &[u8],
    euicc_otpk: &[u8],
    dp_pb: &SigningKey,
) -> Vec<u8> {
    let signed = init_secure_channel_signed_part(transaction_id, host_id, smdp_otpk);
    let mut to_sign = signed.clone();
    to_sign.extend(tlv::tlv(0x5F49, euicc_otpk));
    let sig = dp_pb.sign(&to_sign);
    tlv::tlv_parts(0xBF23, &[&signed, &tlv::tlv(0x5F37, &sig)])
}

/// DER `ConfigureISDPRequest` without dpProprietaryData: `BF24 00`.
pub fn configure_isdp_request() -> Vec<u8> {
    tlv::tlv(0xBF24, &[])
}

/// DER `ReplaceSessionKeysRequest` (BF26 { 80 mcv, 81 ppkEnc, 82 ppkCmac }).
pub fn replace_session_keys_request(ppk: &SessionKeys) -> Vec<u8> {
    tlv::tlv_parts(
        0xBF26,
        &[&tlv::tlv(0x80, &ppk.initial_mcv), &tlv::tlv(0x81, &ppk.s_enc), &tlv::tlv(0x82, &ppk.s_mac)],
    )
}

fn encode_seq(tag: u32, segs: &[Vec<u8>]) -> Vec<u8> {
    let len: usize = segs.iter().map(|s| s.len()).sum();
    let mut out = tlv::header(tag, len);
    for s in segs {
        out.extend_from_slice(s);
    }
    out
}

/// Largest plaintext whose padded ciphertext + MAC + header still fits in
/// 1020 bytes (1007: padded to 1008, + 8 MAC = 1016, + 1 tag + 3 length).
const STRICT_PAYLOAD: usize = 1007;

fn protect_upp(bsp: &mut BspInstance, upp: &[u8], seg: Segmentation) -> Result<Vec<Vec<u8>>, crate::Error> {
    match seg {
        Segmentation::Pysim => Ok(bsp.encrypt_and_mac(0x86, upp)),
        Segmentation::PerProfileElement => {
            let pes = rsp_asn1::saip::split_pes(upp)?;
            let mut out = Vec::new();
            for pe in pes {
                for chunk in pe.raw.chunks(STRICT_PAYLOAD.min(MAX_PAYLOAD_SIZE)) {
                    out.push(bsp.encrypt_and_mac_one(0x86, chunk));
                }
            }
            Ok(out)
        }
    }
}

/// Build the complete Bound Profile Package (DER, tag BF36).
pub fn build_bpp(input: &BppInput<'_>, dp_pb: &SigningKey) -> Result<Vec<u8>, crate::Error> {
    let keys = derive_session_keys(input.shared_secret, KEY_TYPE_AES, KEY_LEN_16, input.host_id, input.eid);
    let mut bsp = BspInstance::from_keys(&keys);

    let iscr = initialise_secure_channel(input.transaction_id, input.host_id, input.smdp_otpk, input.euicc_otpk, dp_pb);
    let mut body = iscr;
    body.extend(encode_seq(0xA0, &bsp.encrypt_and_mac(0x87, &configure_isdp_request())));
    body.extend(encode_seq(0xA1, &bsp.mac_only(0x88, input.store_metadata_request)));
    let segs86 = match input.ppk {
        Some(ppk) => {
            body.extend(encode_seq(0xA2, &bsp.encrypt_and_mac(0x87, &replace_session_keys_request(ppk))));
            let mut ppk_bsp = BspInstance::from_keys(ppk);
            protect_upp(&mut ppk_bsp, input.upp, input.segmentation)?
        }
        None => protect_upp(&mut bsp, input.upp, input.segmentation)?,
    };
    body.extend(encode_seq(0xA3, &segs86));
    Ok(tlv::tlv(0xBF36, &body))
}

/// Generate random profile protection keys for the PPK path.
pub fn random_ppk() -> SessionKeys {
    SessionKeys { initial_mcv: crate::random_bytes(), s_enc: crate::random_bytes(), s_mac: crate::random_bytes() }
}
