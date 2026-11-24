//! A minimal in-process LPA (LPAd) driving a [`Card`] against an ES9+
//! server.  It follows lpac's call sequence, including how the BPP is cut
//! into ES10b.LoadBoundProfilePackage commands, so cargo tests can run the
//! full protocol without lpac or a network.

use crate::card::Card;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rsp_asn1::tlv;
use serde_json::{json, Value};

/// Response of one ES9+ call.
#[derive(Debug, Clone)]
pub struct EsResponse {
    pub status: u16,
    pub body: Option<Value>,
}

/// How the LPA reaches the SM-DP+.
#[allow(async_fn_in_trait)]
pub trait Es9Transport {
    /// POST `/gsma/rsp2/es9plus/<function>` with the JSON body to `address`.
    async fn call(&mut self, address: &str, function: &str, body: Value) -> Result<EsResponse>;
}

/// An SGP.22 function execution failure reported by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError {
    pub function: String,
    pub subject_code: String,
    pub reason_code: String,
    pub message: String,
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {} {} {}", self.function, self.subject_code, self.reason_code, self.message)
    }
}
impl std::error::Error for ServerError {}

/// Where to stop a download early (to simulate interrupted downloads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopAfter {
    AuthenticateClient,
    GetBoundProfilePackage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadOutcome {
    /// Installed; ICCID and PIR sequence number.
    Installed { iccid: String, seq: i64 },
    /// The eUICC reported an installation error in the PIR.
    InstallFailed { bpp_command_id: i64, error_reason: i64, seq: i64 },
    /// Stopped on request (no cancelSession sent: simulates a killed LPA).
    Stopped,
}

pub struct Lpa<'c, T: Es9Transport> {
    pub card: &'c mut Card,
    pub transport: T,
    /// IMEI TAC sent in deviceInfo.
    pub tac: [u8; 4],
}

fn b64(d: &[u8]) -> String {
    B64.encode(d)
}

fn unb64(v: &Value, key: &str) -> Result<Vec<u8>> {
    let s = v[key].as_str().ok_or_else(|| anyhow!("missing {key}"))?;
    B64.decode(s).with_context(|| format!("bad base64 in {key}"))
}

/// Parse `LPA:1$address$matchingId[$oid[$ccFlag]]`.
pub fn parse_activation_code(ac: &str) -> Result<(String, String, bool)> {
    let ac = ac.strip_prefix("LPA:").unwrap_or(ac);
    let parts: Vec<&str> = ac.split('$').collect();
    if parts.len() < 3 || parts[0] != "1" {
        bail!("invalid activation code");
    }
    Ok((parts[1].to_string(), parts[2].to_string(), parts.get(4) == Some(&"1")))
}

impl<'c, T: Es9Transport> Lpa<'c, T> {
    pub fn new(card: &'c mut Card, transport: T) -> Self {
        Lpa { card, transport, tac: [0x35, 0x29, 0x06, 0x11] }
    }

    async fn es9(&mut self, address: &str, function: &str, body: Value) -> Result<Value> {
        let r = self.transport.call(address, function, body).await?;
        if r.status / 100 != 2 {
            bail!("{function}: HTTP {}", r.status);
        }
        let body = r.body.ok_or_else(|| anyhow!("{function}: empty body"))?;
        let st = &body["header"]["functionExecutionStatus"];
        if st["status"] != "Executed-Success" {
            let scd = &st["statusCodeData"];
            return Err(ServerError {
                function: function.into(),
                subject_code: scd["subjectCode"].as_str().unwrap_or("").into(),
                reason_code: scd["reasonCode"].as_str().unwrap_or("").into(),
                message: scd["message"].as_str().unwrap_or("").into(),
            }
            .into());
        }
        Ok(body)
    }

    /// Download a profile.  `matching_id` may be empty.
    pub async fn download(&mut self, activation_code: &str, confirmation_code: Option<&str>, stop: Option<StopAfter>) -> Result<DownloadOutcome> {
        let (address, matching_id, cc_flag) = parse_activation_code(activation_code)?;
        if cc_flag && confirmation_code.is_none() {
            bail!("confirmation code required");
        }
        let ch = self.card.es10(&tlv::tlv(0xBF2E, &[]))?;
        let ch = tlv::parse_exact(&ch)?;
        let challenge = tlv::Reader::new(ch.value)?.required(0x80)?.value.to_vec();
        let info1 = self.card.es10(&tlv::tlv(0xBF20, &[]))?;
        let ia = self
            .es9(&address, "initiateAuthentication", json!({
                "euiccChallenge": b64(&challenge), "euiccInfo1": b64(&info1), "smdpAddress": address,
            }))
            .await?;
        let tid = ia["transactionId"].as_str().ok_or_else(|| anyhow!("no transactionId"))?.to_string();
        let ss1 = unb64(&ia, "serverSigned1")?;
        let parsed = rsp_asn1::ServerSigned1::decode(&ss1)?;
        if !parsed.server_address.eq_ignore_ascii_case(&address) {
            bail!("serverAddress {} does not match {}", parsed.server_address, address);
        }
        let mut ctx = Vec::new();
        if !matching_id.is_empty() {
            ctx.extend(tlv::tlv(0x80, matching_id.as_bytes()));
        }
        ctx.extend(tlv::tlv_parts(0xA1, &[&tlv::tlv(0x80, &self.tac), &tlv::tlv(0xA1, &[])]));
        let asr = tlv::tlv_parts(
            0xBF38,
            &[&ss1, &unb64(&ia, "serverSignature1")?, &unb64(&ia, "euiccCiPKIdToBeUsed")?, &unb64(&ia, "serverCertificate")?, &tlv::tlv(0xA0, &ctx)],
        );
        let auth_resp = self.card.es10(&asr)?;
        let result = self.after_auth(&address, &tid, &auth_resp, confirmation_code, stop).await;
        if result.is_err() {
            // like lpac: cancel the session on the card, then on the server
            let cancel = tlv::tlv_parts(0xBF41, &[&tlv::tlv(0x80, &hex::decode(&tid).unwrap_or_default()), &tlv::tlv(0x81, &[0])]);
            if let Ok(csr) = self.card.es10(&cancel) {
                let _ = self.es9(&address, "cancelSession", json!({"transactionId": tid, "cancelSessionResponse": b64(&csr)})).await;
            }
        }
        result
    }

    /// Event retrieval from an SM-DS (ES11): the (event ID, SM-DP+ address)
    /// pairs for this eUICC; with `event_id`, only that event.
    pub async fn discover(&mut self, smds: &str, event_id: Option<&str>) -> Result<Vec<(String, String)>> {
        let ch = self.card.es10(&tlv::tlv(0xBF2E, &[]))?;
        let ch = tlv::parse_exact(&ch)?;
        let challenge = tlv::Reader::new(ch.value)?.required(0x80)?.value.to_vec();
        let info1 = self.card.es10(&tlv::tlv(0xBF20, &[]))?;
        let ia = self
            .es9(smds, "initiateAuthentication", json!({"euiccChallenge": b64(&challenge), "euiccInfo1": b64(&info1), "smdpAddress": smds}))
            .await?;
        let tid = ia["transactionId"].as_str().ok_or_else(|| anyhow!("no transactionId"))?.to_string();
        let ss1 = unb64(&ia, "serverSigned1")?;
        if !rsp_asn1::ServerSigned1::decode(&ss1)?.server_address.eq_ignore_ascii_case(smds) {
            bail!("serverAddress does not match {smds}");
        }
        let mut ctx = Vec::new();
        if let Some(e) = event_id {
            ctx.extend(tlv::tlv(0x80, e.as_bytes()));
        }
        ctx.extend(tlv::tlv_parts(0xA1, &[&tlv::tlv(0x80, &self.tac), &tlv::tlv(0xA1, &[])]));
        let asr = tlv::tlv_parts(
            0xBF38,
            &[&ss1, &unb64(&ia, "serverSignature1")?, &unb64(&ia, "euiccCiPKIdToBeUsed")?, &unb64(&ia, "serverCertificate")?, &tlv::tlv(0xA0, &ctx)],
        );
        let auth_resp = self.card.es10(&asr)?;
        let ac = self.es9(smds, "authenticateClient", json!({"transactionId": tid, "authenticateServerResponse": b64(&auth_resp)})).await?;
        let entries = ac["eventEntries"].as_array().ok_or_else(|| anyhow!("no eventEntries"))?;
        entries
            .iter()
            .map(|e| {
                let s = |k: &str| e[k].as_str().map(str::to_string).ok_or_else(|| anyhow!("event without {k}"));
                Ok((s("eventId")?, s("rspServerAddress")?))
            })
            .collect()
    }

    async fn after_auth(&mut self, address: &str, tid: &str, auth_resp: &[u8], cc: Option<&str>, stop: Option<StopAfter>) -> Result<DownloadOutcome> {
        let ac = self
            .es9(address, "authenticateClient", json!({"transactionId": tid, "authenticateServerResponse": b64(auth_resp)}))
            .await?;
        if stop == Some(StopAfter::AuthenticateClient) {
            return Ok(DownloadOutcome::Stopped);
        }
        let sd2 = unb64(&ac, "smdpSigned2")?;
        let smdp_signed2 = rsp_asn1::SmdpSigned2::decode(&sd2)?;
        let mut parts = vec![sd2.clone(), unb64(&ac, "smdpSignature2")?];
        if smdp_signed2.cc_required {
            let cc = cc.ok_or_else(|| anyhow!("confirmation code required by the SM-DP+"))?;
            let h = rsp_crypto::sha256(&[&rsp_crypto::sha256(&[cc.as_bytes()]), &smdp_signed2.transaction_id]);
            parts.push(tlv::tlv(0x04, &h));
        }
        parts.push(unb64(&ac, "smdpCertificate")?);
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let pdr = self.card.es10(&tlv::tlv_parts(0xBF21, &refs))?;
        let gbpp = self
            .es9(address, "getBoundProfilePackage", json!({"transactionId": tid, "prepareDownloadResponse": b64(&pdr)}))
            .await?;
        if stop == Some(StopAfter::GetBoundProfilePackage) {
            return Ok(DownloadOutcome::Stopped);
        }
        let bpp = unb64(&gbpp, "boundProfilePackage")?;
        for cmd in split_bpp(&bpp)? {
            let r = self.card.es10(&cmd)?;
            if !r.is_empty() {
                return pir_outcome(&r);
            }
        }
        bail!("BPP loaded without a ProfileInstallationResult")
    }

    /// Send all pending notifications to their addresses (like
    /// `lpac notification process -a -r`); removes those the server accepted.
    pub async fn process_notifications(&mut self) -> Result<Vec<i64>> {
        let mut sent = Vec::new();
        for n in self.card.state.notifications.clone() {
            let der = hex::decode(&n.der)?;
            let r = self.transport.call(&n.address, "handleNotification", json!({"pendingNotification": b64(&der)})).await?;
            if r.status == 204 {
                self.card.es10(&tlv::tlv(0xBF30, &tlv::tlv(0x80, &tlv::encode_int(n.seq))))?;
                sent.push(n.seq);
            } else {
                bail!("handleNotification for seq {} returned HTTP {}", n.seq, r.status);
            }
        }
        Ok(sent)
    }
}

/// The PIR outcome from an ES10b.LoadBoundProfilePackage response.
pub fn pir_outcome(r: &[u8]) -> Result<DownloadOutcome> {
    match rsp_asn1::PendingNotification::decode(r)? {
        rsp_asn1::PendingNotification::ProfileInstallationResult(p) => {
            let seq = p.data.notification_metadata.seq_number;
            Ok(match p.data.final_result {
                rsp_asn1::FinalResult::Success { .. } => DownloadOutcome::Installed {
                    iccid: p.data.notification_metadata.iccid.map(|i| rsp_asn1::bcd::iccid_from_bcd(&i).unwrap_or_default()).unwrap_or_default(),
                    seq,
                },
                rsp_asn1::FinalResult::Error { bpp_command_id, error_reason, .. } => DownloadOutcome::InstallFailed { bpp_command_id, error_reason, seq },
            })
        }
        _ => bail!("unexpected response to LoadBoundProfilePackage"),
    }
}

/// Cut a BPP into the ES10b.LoadBoundProfilePackage commands an LPA sends
/// (same as lpac `es10b_load_bound_profile_package_r`).
pub fn split_bpp(bpp: &[u8]) -> Result<Vec<Vec<u8>>> {
    let outer = tlv::parse_tagged(bpp, 0xBF36)?;
    let items = outer.children().all()?;
    let mut cmds = Vec::new();
    let iscr = items.first().filter(|i| i.tag == 0xBF23).ok_or_else(|| anyhow!("no ISCR"))?;
    let mut first = outer.header().to_vec();
    first.extend_from_slice(iscr.raw);
    cmds.push(first);
    for it in &items[1..] {
        match it.tag {
            0xA0 | 0xA2 => cmds.push(it.raw.to_vec()),
            0xA1 | 0xA3 => {
                cmds.push(it.header().to_vec());
                for c in it.children() {
                    cmds.push(c?.raw.to_vec());
                }
            }
            t => bail!("unexpected BPP element {t:#X}"),
        }
    }
    Ok(cmds)
}
