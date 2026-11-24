//! SGP.22 v2.x message types used on ES9+ (and ES10b for the test eUICC).
//!
//! Tagging follows `RSPDefinitions` (AUTOMATIC TAGS, which only applies to
//! SEQUENCE/CHOICE types where no component carries an explicit tag).

use crate::tlv::{self, Reader, Tlv};
use crate::Error;

pub mod tags {
    pub const EUICC_INFO1: u32 = 0xBF20;
    pub const PREPARE_DOWNLOAD: u32 = 0xBF21;
    pub const EUICC_INFO2: u32 = 0xBF22;
    pub const INITIALISE_SECURE_CHANNEL: u32 = 0xBF23;
    pub const CONFIGURE_ISDP: u32 = 0xBF24;
    pub const STORE_METADATA: u32 = 0xBF25;
    pub const REPLACE_SESSION_KEYS: u32 = 0xBF26;
    pub const PIR_DATA: u32 = 0xBF27;
    pub const NOTIFICATION_METADATA: u32 = 0xBF2F;
    pub const BOUND_PROFILE_PACKAGE: u32 = 0xBF36;
    pub const PROFILE_INSTALLATION_RESULT: u32 = 0xBF37;
    pub const AUTHENTICATE_SERVER: u32 = 0xBF38;
    pub const CANCEL_SESSION: u32 = 0xBF41;
    pub const SIGNATURE: u32 = 0x5F37;
    pub const OTPK: u32 = 0x5F49;
    pub const ICCID: u32 = 0x5A;
    pub const SEQUENCE: u32 = 0x30;
    pub const OCTET_STRING: u32 = 0x04;
    pub const INTEGER: u32 = 0x02;
    pub const BOOLEAN: u32 = 0x01;
    pub const UTF8STRING: u32 = 0x0C;
    pub const OID: u32 = 0x06;
}

use tags::*;

fn octets<const N: usize>(v: &[u8], what: &'static str) -> Result<[u8; N], Error> {
    v.try_into().map_err(|_| Error::InvalidValue(what))
}

fn transaction_id(v: &[u8]) -> Result<Vec<u8>, Error> {
    if v.is_empty() || v.len() > 16 {
        return Err(Error::InvalidValue("TransactionId must be 1..16 bytes"));
    }
    Ok(v.to_vec())
}

// ---------------------------------------------------------------------------
// EUICCInfo1

/// `EUICCInfo1` (tag BF20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EuiccInfo1 {
    pub svn: Vec<u8>,
    pub ci_pkid_list_for_verification: Vec<Vec<u8>>,
    pub ci_pkid_list_for_signing: Vec<Vec<u8>>,
}

fn ski_list(t: Tlv<'_>) -> Result<Vec<Vec<u8>>, Error> {
    t.children()
        .map(|c| c.and_then(|c| c.expect(OCTET_STRING)).map(|c| c.value.to_vec()))
        .collect()
}

impl EuiccInfo1 {
    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let t = tlv::parse_tagged(der, EUICC_INFO1)?;
        let mut r = Reader::new(t.value)?;
        let svn = r.required(0x82)?.value.to_vec();
        let ver = ski_list(r.required(0xA9)?)?;
        let sig = ski_list(r.required(0xAA)?)?;
        // later versions may append fields; ignore them (EXTENSIBILITY IMPLIED)
        Ok(EuiccInfo1 { svn, ci_pkid_list_for_verification: ver, ci_pkid_list_for_signing: sig })
    }

    pub fn encode(&self) -> Vec<u8> {
        let list = |l: &Vec<Vec<u8>>| l.iter().flat_map(|k| tlv::tlv(OCTET_STRING, k)).collect::<Vec<u8>>();
        tlv::tlv_parts(
            EUICC_INFO1,
            &[
                &tlv::tlv(0x82, &self.svn),
                &tlv::tlv(0xA9, &list(&self.ci_pkid_list_for_verification)),
                &tlv::tlv(0xAA, &list(&self.ci_pkid_list_for_signing)),
            ],
        )
    }
}

// ---------------------------------------------------------------------------
// ServerSigned1

/// `ServerSigned1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSigned1 {
    pub transaction_id: Vec<u8>,
    pub euicc_challenge: [u8; 16],
    pub server_address: String,
    pub server_challenge: [u8; 16],
}

impl ServerSigned1 {
    pub fn encode(&self) -> Vec<u8> {
        tlv::tlv_parts(
            SEQUENCE,
            &[
                &tlv::tlv(0x80, &self.transaction_id),
                &tlv::tlv(0x81, &self.euicc_challenge),
                &tlv::tlv(0x83, self.server_address.as_bytes()),
                &tlv::tlv(0x84, &self.server_challenge),
            ],
        )
    }

    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let t = tlv::parse_tagged(der, SEQUENCE)?;
        let mut r = Reader::new(t.value)?;
        Ok(ServerSigned1 {
            transaction_id: transaction_id(r.required(0x80)?.value)?,
            euicc_challenge: octets(r.required(0x81)?.value, "euiccChallenge must be 16 bytes")?,
            server_address: tlv::decode_utf8(r.required(0x83)?.value)?,
            server_challenge: octets(r.required(0x84)?.value, "serverChallenge must be 16 bytes")?,
        })
    }
}

// ---------------------------------------------------------------------------
// AuthenticateServerResponse

/// `CtxParamsForCommonAuthentication` (the only CtxParams1 alternative in v2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtxParams1 {
    pub matching_id: Option<String>,
    /// Raw `deviceInfo` TLV (tag A1).
    pub device_info: Vec<u8>,
    /// Raw encoding of the complete CtxParams1 (tag A0).
    pub raw: Vec<u8>,
}

/// `EuiccSigned1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EuiccSigned1 {
    pub transaction_id: Vec<u8>,
    pub server_address: String,
    pub server_challenge: [u8; 16],
    /// Raw `euiccInfo2` TLV (tag BF22).
    pub euicc_info2: Vec<u8>,
    pub ctx_params1: CtxParams1,
}

impl EuiccSigned1 {
    pub fn decode_tlv(t: Tlv<'_>) -> Result<Self, Error> {
        let t = t.expect(SEQUENCE)?;
        let mut r = Reader::new(t.value)?;
        let transaction_id = transaction_id(r.required(0x80)?.value)?;
        let server_address = tlv::decode_utf8(r.required(0x83)?.value)?;
        let server_challenge = octets(r.required(0x84)?.value, "serverChallenge must be 16 bytes")?;
        let euicc_info2 = r.required(EUICC_INFO2)?.raw.to_vec();
        let ctx = r.any()?;
        if ctx.tag != 0xA0 {
            return Err(Error::InvalidValue("ctxParams1 missing mandatory ctxParamsForCommonAuthentication"));
        }
        let mut cr = Reader::new(ctx.value)?;
        let matching_id = match cr.optional(0x80) {
            Some(m) => Some(tlv::decode_utf8(m.value)?),
            None => None,
        };
        let device_info = cr.required(0xA1)?.raw.to_vec();
        Ok(EuiccSigned1 {
            transaction_id,
            server_address,
            server_challenge,
            euicc_info2,
            ctx_params1: CtxParams1 { matching_id, device_info, raw: ctx.raw.to_vec() },
        })
    }
}

/// `AuthenticateResponseOk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticateResponseOk {
    /// Exact received encoding of `euiccSigned1` (tag 30), the signed data.
    pub euicc_signed1_raw: Vec<u8>,
    pub euicc_signed1: EuiccSigned1,
    /// Value of `euiccSignature1` (raw r||s).
    pub euicc_signature1: Vec<u8>,
    /// Complete TLV of `euiccSignature1` (5F37 len value).
    pub euicc_signature1_raw: Vec<u8>,
    pub euicc_certificate: Vec<u8>,
    pub eum_certificate: Vec<u8>,
}

/// `AuthenticateServerResponse` (tag BF38).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticateServerResponse {
    Ok(Box<AuthenticateResponseOk>),
    Error { transaction_id: Vec<u8>, code: i64 },
}

impl AuthenticateServerResponse {
    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let outer = tlv::parse_tagged(der, AUTHENTICATE_SERVER)?;
        let choice = tlv::parse_exact(outer.value)?;
        match choice.tag {
            0xA0 => {
                let mut r = Reader::new(choice.value)?;
                let s1 = r.required(SEQUENCE)?;
                let sig = r.required(SIGNATURE)?;
                let euicc_cert = r.required(SEQUENCE)?;
                let eum_cert = r.required(SEQUENCE)?;
                Ok(AuthenticateServerResponse::Ok(Box::new(AuthenticateResponseOk {
                    euicc_signed1_raw: s1.raw.to_vec(),
                    euicc_signed1: EuiccSigned1::decode_tlv(s1)?,
                    euicc_signature1: sig.value.to_vec(),
                    euicc_signature1_raw: sig.raw.to_vec(),
                    euicc_certificate: euicc_cert.raw.to_vec(),
                    eum_certificate: eum_cert.raw.to_vec(),
                })))
            }
            0xA1 => {
                let mut r = Reader::new(choice.value)?;
                let tid = transaction_id(r.required(0x80)?.value)?;
                let code = tlv::decode_int(r.required(INTEGER)?.value)?;
                Ok(AuthenticateServerResponse::Error { transaction_id: tid, code })
            }
            other => Err(Error::UnexpectedTag { expected: 0xA0, found: other }),
        }
    }
}

// ---------------------------------------------------------------------------
// SmdpSigned2 / PrepareDownloadResponse

/// `SmdpSigned2`.  The SEQUENCE has an explicitly tagged component, so no
/// automatic tagging: `ccRequiredFlag` is a plain BOOLEAN (01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmdpSigned2 {
    pub transaction_id: Vec<u8>,
    pub cc_required: bool,
    pub bpp_euicc_otpk: Option<Vec<u8>>,
}

impl SmdpSigned2 {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = tlv::tlv(0x80, &self.transaction_id);
        v.extend(tlv::tlv(BOOLEAN, &[if self.cc_required { 0xFF } else { 0x00 }]));
        if let Some(k) = &self.bpp_euicc_otpk {
            v.extend(tlv::tlv(OTPK, k));
        }
        tlv::tlv(SEQUENCE, &v)
    }

    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let t = tlv::parse_tagged(der, SEQUENCE)?;
        let mut r = Reader::new(t.value)?;
        Ok(SmdpSigned2 {
            transaction_id: transaction_id(r.required(0x80)?.value)?,
            cc_required: tlv::decode_bool(r.required(BOOLEAN)?.value)?,
            bpp_euicc_otpk: r.optional(OTPK).map(|t| t.value.to_vec()),
        })
    }
}

/// `EUICCSigned2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EuiccSigned2 {
    pub transaction_id: Vec<u8>,
    pub euicc_otpk: Vec<u8>,
    pub hash_cc: Option<[u8; 32]>,
}

impl EuiccSigned2 {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = tlv::tlv(0x80, &self.transaction_id);
        v.extend(tlv::tlv(OTPK, &self.euicc_otpk));
        if let Some(h) = &self.hash_cc {
            v.extend(tlv::tlv(OCTET_STRING, h));
        }
        tlv::tlv(SEQUENCE, &v)
    }
}

/// `PrepareDownloadResponse` (tag BF21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareDownloadResponse {
    Ok {
        /// Exact received encoding of `euiccSigned2` (tag 30).
        euicc_signed2_raw: Vec<u8>,
        euicc_signed2: EuiccSigned2,
        euicc_signature2: Vec<u8>,
    },
    Error { transaction_id: Vec<u8>, code: i64 },
}

impl PrepareDownloadResponse {
    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let outer = tlv::parse_tagged(der, PREPARE_DOWNLOAD)?;
        let choice = tlv::parse_exact(outer.value)?;
        match choice.tag {
            0xA0 => {
                let mut r = Reader::new(choice.value)?;
                let s2 = r.required(SEQUENCE)?;
                let sig = r.required(SIGNATURE)?;
                let mut sr = Reader::new(s2.value)?;
                let tid = transaction_id(sr.required(0x80)?.value)?;
                let otpk = sr.required(OTPK)?.value.to_vec();
                let hash_cc = match sr.optional(OCTET_STRING) {
                    Some(h) => Some(octets(h.value, "hashCc must be 32 bytes")?),
                    None => None,
                };
                Ok(PrepareDownloadResponse::Ok {
                    euicc_signed2_raw: s2.raw.to_vec(),
                    euicc_signed2: EuiccSigned2 { transaction_id: tid, euicc_otpk: otpk, hash_cc },
                    euicc_signature2: sig.value.to_vec(),
                })
            }
            0xA1 => {
                let mut r = Reader::new(choice.value)?;
                let tid = transaction_id(r.required(0x80)?.value)?;
                let code = tlv::decode_int(r.required(INTEGER)?.value)?;
                Ok(PrepareDownloadResponse::Error { transaction_id: tid, code })
            }
            other => Err(Error::UnexpectedTag { expected: 0xA0, found: other }),
        }
    }
}

// ---------------------------------------------------------------------------
// Notification events / ProfileManagementOperation

/// `NotificationEvent` bits as the leading byte of the BIT STRING.
pub mod pmo {
    pub const INSTALL: u8 = 0x80;
    pub const ENABLE: u8 = 0x40;
    pub const DISABLE: u8 = 0x20;
    pub const DELETE: u8 = 0x10;

    /// Name of the single operation encoded in `b`, if exactly one known bit is set.
    pub fn name(b: u8) -> Option<&'static str> {
        match b {
            INSTALL => Some("install"),
            ENABLE => Some("enable"),
            DISABLE => Some("disable"),
            DELETE => Some("delete"),
            _ => None,
        }
    }

    pub fn from_name(s: &str) -> Option<u8> {
        match s {
            "install" => Some(INSTALL),
            "enable" => Some(ENABLE),
            "disable" => Some(DISABLE),
            "delete" => Some(DELETE),
            _ => None,
        }
    }
}

/// `NotificationConfigurationInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationConfig {
    /// Leading byte of the NotificationEvent BIT STRING (see [`pmo`]).
    pub operation: u8,
    pub address: String,
}

// ---------------------------------------------------------------------------
// StoreMetadataRequest

/// `StoreMetadataRequest` (tag BF25), the profile metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreMetadataRequest {
    /// ICCID, swapped-nibble BCD.
    pub iccid: [u8; 10],
    pub service_provider_name: String,
    pub profile_name: String,
    pub icon_type: Option<i64>,
    pub icon: Option<Vec<u8>>,
    pub profile_class: Option<i64>,
    pub notification_configuration_info: Vec<NotificationConfig>,
    /// Raw `profileOwner` value (B7), if present.
    pub profile_owner: Option<Vec<u8>>,
    /// Raw `profilePolicyRules` value (99), if present.
    pub profile_policy_rules: Option<Vec<u8>>,
}

impl StoreMetadataRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = tlv::tlv(ICCID, &self.iccid);
        v.extend(tlv::tlv(0x91, self.service_provider_name.as_bytes()));
        v.extend(tlv::tlv(0x92, self.profile_name.as_bytes()));
        if let Some(t) = self.icon_type {
            v.extend(tlv::tlv(0x93, &tlv::encode_int(t)));
        }
        if let Some(i) = &self.icon {
            v.extend(tlv::tlv(0x94, i));
        }
        if let Some(c) = self.profile_class {
            v.extend(tlv::tlv(0x95, &tlv::encode_int(c)));
        }
        if !self.notification_configuration_info.is_empty() {
            let mut nci = Vec::new();
            for n in &self.notification_configuration_info {
                nci.extend(tlv::tlv_parts(
                    SEQUENCE,
                    &[
                        &tlv::tlv(0x80, &tlv::encode_named_bits_byte(n.operation)),
                        &tlv::tlv(0x81, n.address.as_bytes()),
                    ],
                ));
            }
            v.extend(tlv::tlv(0xB6, &nci));
        }
        if let Some(o) = &self.profile_owner {
            v.extend(tlv::tlv(0xB7, o));
        }
        if let Some(p) = &self.profile_policy_rules {
            v.extend(tlv::tlv(0x99, p));
        }
        tlv::tlv(STORE_METADATA, &v)
    }

    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let t = tlv::parse_tagged(der, STORE_METADATA)?;
        let mut r = Reader::new(t.value)?;
        let iccid = octets(r.required(ICCID)?.value, "ICCID must be 10 bytes")?;
        let spn = tlv::decode_utf8(r.required(0x91)?.value)?;
        let name = tlv::decode_utf8(r.required(0x92)?.value)?;
        let icon_type = r.optional(0x93).map(|t| tlv::decode_int(t.value)).transpose()?;
        let icon = r.optional(0x94).map(|t| t.value.to_vec());
        let profile_class = r.optional(0x95).map(|t| tlv::decode_int(t.value)).transpose()?;
        let mut nci = Vec::new();
        if let Some(b6) = r.optional(0xB6) {
            for e in b6.children() {
                let e = e?.expect(SEQUENCE)?;
                let mut er = Reader::new(e.value)?;
                let (_, bits) = tlv::decode_bit_string(er.required(0x80)?.value)?;
                let addr = tlv::decode_utf8(er.required(0x81)?.value)?;
                nci.push(NotificationConfig { operation: bits.first().copied().unwrap_or(0), address: addr });
            }
        }
        let profile_owner = r.optional(0xB7).map(|t| t.value.to_vec());
        let profile_policy_rules = r.optional(0x99).map(|t| t.value.to_vec());
        Ok(StoreMetadataRequest {
            iccid,
            service_provider_name: spn,
            profile_name: name,
            icon_type,
            icon,
            profile_class,
            notification_configuration_info: nci,
            profile_owner,
            profile_policy_rules,
        })
    }
}

// ---------------------------------------------------------------------------
// Notifications

/// `NotificationMetadata` (tag BF2F).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationMetadata {
    pub seq_number: i64,
    /// Leading byte of the profileManagementOperation BIT STRING.
    pub operation: u8,
    pub notification_address: String,
    /// ICCID, swapped-nibble BCD.
    pub iccid: Option<[u8; 10]>,
}

impl NotificationMetadata {
    pub fn decode_tlv(t: Tlv<'_>) -> Result<Self, Error> {
        let t = t.expect(NOTIFICATION_METADATA)?;
        let mut r = Reader::new(t.value)?;
        let seq = tlv::decode_int(r.required(0x80)?.value)?;
        let (_, bits) = tlv::decode_bit_string(r.required(0x81)?.value)?;
        let addr = tlv::decode_utf8(r.required(UTF8STRING)?.value)?;
        let iccid = match r.optional(ICCID) {
            Some(i) => Some(octets(i.value, "ICCID must be 10 bytes")?),
            None => None,
        };
        Ok(NotificationMetadata {
            seq_number: seq,
            operation: bits.first().copied().unwrap_or(0),
            notification_address: addr,
            iccid,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = tlv::tlv(0x80, &tlv::encode_int(self.seq_number));
        v.extend(tlv::tlv(0x81, &tlv::encode_named_bits_byte(self.operation)));
        v.extend(tlv::tlv(UTF8STRING, self.notification_address.as_bytes()));
        if let Some(i) = &self.iccid {
            v.extend(tlv::tlv(ICCID, i));
        }
        tlv::tlv(NOTIFICATION_METADATA, &v)
    }
}

/// `finalResult` of the PIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalResult {
    Success { aid: Vec<u8>, sima_response: Vec<u8> },
    Error { bpp_command_id: i64, error_reason: i64, sima_response: Option<Vec<u8>> },
}

/// `ErrorReason` names (SGP.22 5.5.6? ProfileInstallationResult).
pub fn error_reason_name(r: i64) -> &'static str {
    match r {
        1 => "incorrectInputValues",
        2 => "invalidSignature",
        3 => "invalidTransactionId",
        4 => "unsupportedCrtValues",
        5 => "unsupportedRemoteOperationType",
        6 => "unsupportedProfileClass",
        7 => "scp03tStructureError",
        8 => "scp03tSecurityError",
        9 => "installFailedDueToIccidAlreadyExistsOnEuicc",
        10 => "installFailedDueToInsufficientMemoryForProfile",
        11 => "installFailedDueToInterruption",
        12 => "installFailedDueToPEProcessingError",
        13 => "installFailedDueToIccidMismatch",
        14 => "testProfileInstallFailedDueToInvalidNaaKey",
        15 => "pprNotAllowed",
        127 => "installFailedDueToUnknownError",
        _ => "unknown",
    }
}

/// `BppCommandId` names.
pub fn bpp_command_name(c: i64) -> &'static str {
    match c {
        0 => "initialiseSecureChannel",
        1 => "configureISDP",
        2 => "storeMetadata",
        3 => "storeMetadata2",
        4 => "replaceSessionKeys",
        5 => "loadProfileElements",
        _ => "unknown",
    }
}

pub const ERROR_REASON_ICCID_ALREADY_EXISTS: i64 = 9;

/// `ProfileInstallationResultData` (tag BF27).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PirData {
    pub transaction_id: Vec<u8>,
    pub notification_metadata: NotificationMetadata,
    /// Raw value bytes of `smdpOid`, if present.
    pub smdp_oid: Option<Vec<u8>>,
    pub final_result: FinalResult,
}

impl PirData {
    pub fn decode_tlv(t: Tlv<'_>) -> Result<Self, Error> {
        let t = t.expect(PIR_DATA)?;
        let mut r = Reader::new(t.value)?;
        let tid = transaction_id(r.required(0x80)?.value)?;
        let nm = NotificationMetadata::decode_tlv(r.required(NOTIFICATION_METADATA)?)?;
        let oid = r.optional(OID).map(|o| o.value.to_vec());
        let fr = r.required(0xA2)?;
        let alt = tlv::parse_exact(fr.value)?;
        let final_result = match alt.tag {
            0xA0 => {
                let mut ar = Reader::new(alt.value)?;
                let aid = ar.required(0x4F)?.value.to_vec();
                let sima = ar.required(OCTET_STRING)?.value.to_vec();
                FinalResult::Success { aid, sima_response: sima }
            }
            0xA1 => {
                let mut ar = Reader::new(alt.value)?;
                let cmd = tlv::decode_int(ar.required(0x80)?.value)?;
                let reason = tlv::decode_int(ar.required(0x81)?.value)?;
                let sima = ar.optional(0x82).map(|s| s.value.to_vec());
                FinalResult::Error { bpp_command_id: cmd, error_reason: reason, sima_response: sima }
            }
            other => return Err(Error::UnexpectedTag { expected: 0xA0, found: other }),
        };
        Ok(PirData { transaction_id: tid, notification_metadata: nm, smdp_oid: oid, final_result })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = tlv::tlv(0x80, &self.transaction_id);
        v.extend(self.notification_metadata.encode());
        if let Some(o) = &self.smdp_oid {
            v.extend(tlv::tlv(OID, o));
        }
        let fr = match &self.final_result {
            FinalResult::Success { aid, sima_response } => {
                tlv::tlv_parts(0xA0, &[&tlv::tlv(0x4F, aid), &tlv::tlv(OCTET_STRING, sima_response)])
            }
            FinalResult::Error { bpp_command_id, error_reason, sima_response } => {
                let mut e = tlv::tlv(0x80, &tlv::encode_int(*bpp_command_id));
                e.extend(tlv::tlv(0x81, &tlv::encode_int(*error_reason)));
                if let Some(s) = sima_response {
                    e.extend(tlv::tlv(0x82, s));
                }
                tlv::tlv(0xA1, &e)
            }
        };
        v.extend(tlv::tlv(0xA2, &fr));
        tlv::tlv(PIR_DATA, &v)
    }
}

/// `ProfileInstallationResult` (tag BF37).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileInstallationResult {
    /// Exact received encoding of `profileInstallationResultData` (the signed data).
    pub data_raw: Vec<u8>,
    pub data: PirData,
    pub euicc_sign_pir: Vec<u8>,
}

/// `OtherSignedNotification`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherSignedNotification {
    /// Exact received encoding of `tbsOtherNotification` (the signed data).
    pub tbs_raw: Vec<u8>,
    pub tbs: NotificationMetadata,
    pub signature: Vec<u8>,
    pub euicc_certificate: Vec<u8>,
    pub eum_certificate: Vec<u8>,
}

/// `PendingNotification`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingNotification {
    ProfileInstallationResult(Box<ProfileInstallationResult>),
    Other(Box<OtherSignedNotification>),
}

impl PendingNotification {
    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let t = tlv::parse_exact(der)?;
        match t.tag {
            PROFILE_INSTALLATION_RESULT => {
                let mut r = Reader::new(t.value)?;
                let d = r.required(PIR_DATA)?;
                let sig = r.required(SIGNATURE)?;
                Ok(PendingNotification::ProfileInstallationResult(Box::new(ProfileInstallationResult {
                    data_raw: d.raw.to_vec(),
                    data: PirData::decode_tlv(d)?,
                    euicc_sign_pir: sig.value.to_vec(),
                })))
            }
            SEQUENCE => {
                let mut r = Reader::new(t.value)?;
                let tbs = r.required(NOTIFICATION_METADATA)?;
                let sig = r.required(SIGNATURE)?;
                let ec = r.required(SEQUENCE)?;
                let eum = r.required(SEQUENCE)?;
                Ok(PendingNotification::Other(Box::new(OtherSignedNotification {
                    tbs_raw: tbs.raw.to_vec(),
                    tbs: NotificationMetadata::decode_tlv(tbs)?,
                    signature: sig.value.to_vec(),
                    euicc_certificate: ec.raw.to_vec(),
                    eum_certificate: eum.raw.to_vec(),
                })))
            }
            other => Err(Error::UnexpectedTag { expected: PROFILE_INSTALLATION_RESULT, found: other }),
        }
    }

    /// Notification metadata, whichever kind.
    pub fn metadata(&self) -> &NotificationMetadata {
        match self {
            PendingNotification::ProfileInstallationResult(p) => &p.data.notification_metadata,
            PendingNotification::Other(o) => &o.tbs,
        }
    }
}

// ---------------------------------------------------------------------------
// CancelSessionResponse

/// `EuiccCancelSessionSigned` (automatically tagged: 80/81/82).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EuiccCancelSessionSigned {
    pub transaction_id: Vec<u8>,
    /// Raw value bytes of the OBJECT IDENTIFIER.
    pub smdp_oid: Vec<u8>,
    pub reason: i64,
}

impl EuiccCancelSessionSigned {
    pub fn encode(&self) -> Vec<u8> {
        tlv::tlv_parts(
            SEQUENCE,
            &[
                &tlv::tlv(0x80, &self.transaction_id),
                &tlv::tlv(0x81, &self.smdp_oid),
                &tlv::tlv(0x82, &tlv::encode_int(self.reason)),
            ],
        )
    }
}

/// `CancelSessionResponse` (tag BF41).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelSessionResponse {
    Ok {
        /// Exact received encoding of `euiccCancelSessionSigned`.
        signed_raw: Vec<u8>,
        signed: EuiccCancelSessionSigned,
        signature: Vec<u8>,
    },
    Error(i64),
}

impl CancelSessionResponse {
    pub fn decode(der: &[u8]) -> Result<Self, Error> {
        let outer = tlv::parse_tagged(der, CANCEL_SESSION)?;
        let choice = tlv::parse_exact(outer.value)?;
        match choice.tag {
            0xA0 => {
                let mut r = Reader::new(choice.value)?;
                let s = r.required(SEQUENCE)?;
                let sig = r.required(SIGNATURE)?;
                let mut sr = Reader::new(s.value)?;
                let tid = transaction_id(sr.required(0x80)?.value)?;
                let oid = sr.required(0x81)?.value.to_vec();
                let reason = tlv::decode_int(sr.required(0x82)?.value)?;
                Ok(CancelSessionResponse::Ok {
                    signed_raw: s.raw.to_vec(),
                    signed: EuiccCancelSessionSigned { transaction_id: tid, smdp_oid: oid, reason },
                    signature: sig.value.to_vec(),
                })
            }
            0x81 => Ok(CancelSessionResponse::Error(tlv::decode_int(choice.value)?)),
            other => Err(Error::UnexpectedTag { expected: 0xA0, found: other }),
        }
    }
}

/// `CancelSessionReason` names.
pub fn cancel_reason_name(r: i64) -> &'static str {
    match r {
        0 => "endUserRejection",
        1 => "postponed",
        2 => "timeout",
        3 => "pprNotAllowed",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Signature wrapping

/// Wrap a raw r||s signature into the `5F37` TLV used on the wire.
pub fn signature_tlv(sig: &[u8]) -> Vec<u8> {
    tlv::tlv(SIGNATURE, sig)
}

/// `euiccCiPKIdToBeUsed`: the SubjectKeyIdentifier as an OCTET STRING TLV.
pub fn subject_key_identifier_tlv(ski: &[u8]) -> Vec<u8> {
    tlv::tlv(OCTET_STRING, ski)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smdp_signed2_encoding() {
        let s = SmdpSigned2 { transaction_id: vec![0xAA; 16], cc_required: false, bpp_euicc_otpk: None };
        let enc = s.encode();
        assert_eq!(&enc[..4], &[0x30, 0x15, 0x80, 0x10]);
        assert_eq!(&enc[enc.len() - 3..], &[0x01, 0x01, 0x00]);
        assert_eq!(SmdpSigned2::decode(&enc).unwrap(), s);
    }

    #[test]
    fn metadata_roundtrip() {
        let m = StoreMetadataRequest {
            iccid: crate::bcd::iccid_to_bcd("8900101000000000017").unwrap(),
            service_provider_name: "SPN".into(),
            profile_name: "Test".into(),
            icon_type: None,
            icon: None,
            profile_class: Some(2),
            notification_configuration_info: vec![
                NotificationConfig { operation: pmo::INSTALL, address: "a.example".into() },
                NotificationConfig { operation: pmo::DELETE, address: "a.example".into() },
            ],
            profile_owner: None,
            profile_policy_rules: None,
        };
        let enc = m.encode();
        assert_eq!(StoreMetadataRequest::decode(&enc).unwrap(), m);
        // B6 { 30 { 80 02 07 80 81 09 ... } ...}
        let pos = enc.windows(4).position(|w| w == [0x80, 0x02, 0x07, 0x80]).unwrap();
        assert!(pos > 0);
    }

    #[test]
    fn notification_roundtrip() {
        let nm = NotificationMetadata {
            seq_number: 300,
            operation: pmo::ENABLE,
            notification_address: "x.example:8443".into(),
            iccid: Some([0x98; 10]),
        };
        let enc = nm.encode();
        assert_eq!(NotificationMetadata::decode_tlv(tlv::parse_exact(&enc).unwrap()).unwrap(), nm);
        let pir = PirData {
            transaction_id: vec![1; 16],
            notification_metadata: nm.clone(),
            smdp_oid: Some(tlv::oid_from_string("2.999.10").unwrap()),
            final_result: FinalResult::Error { bpp_command_id: 5, error_reason: 9, sima_response: None },
        };
        let d = pir.encode();
        let full = tlv::tlv_parts(PROFILE_INSTALLATION_RESULT, &[&d, &signature_tlv(&[7; 64])]);
        match PendingNotification::decode(&full).unwrap() {
            PendingNotification::ProfileInstallationResult(p) => {
                assert_eq!(p.data, pir);
                assert_eq!(p.data_raw, d);
            }
            _ => panic!(),
        }
        // garbage never panics
        for i in 0..full.len() {
            let _ = PendingNotification::decode(&full[..i]);
        }
    }
}
