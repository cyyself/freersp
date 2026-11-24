//! A built-in SM-DS (SGP.22 §5.8 ES11, v2 Event Retrieval).
//!
//! Pushing an activation code to an EID registers an *event* (the order's
//! matching ID is the event ID, the SM-DP+ address is ours).  A device whose
//! LPA asks the SM-DS for its events (ES11, mutually authenticated like
//! ES9+, with a DSauth certificate) learns them and downloads the profile
//! with the event ID as matching ID; an LPA that only takes the SM-DP+
//! address from the event (lpac) downloads with an empty matching ID, which
//! the SM-DP+ resolves to the EID's open events.  An event is deleted once its
//! profile is installed, when it is withdrawn, or when its order is revoked or
//! expires.
//!
//! ES11 uses the ES9+ paths: an `initiateAuthentication` for the SM-DS
//! address, and the `authenticateClient` of such a session, are handled here.

use crate::db::{self, Order};
use crate::error::ApiError;
use crate::es9p::{b64, b64_field, field, tid_field, verify_client, AppState, Out, ReqLog};
use crate::tenancy::Scope;
use crate::util::{self, now};
use anyhow::{anyhow, bail, Result};
use rsp_asn1::{signature_tlv, subject_key_identifier_tlv};
use crate::sql::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::net::IpAddr;

/// Who may push to which EID (organisations; platform operators push to any EID).
pub mod policy {
    /// Any EID (the device's owner still confirms the download).
    pub const ANY: &str = "any";
    /// Only EIDs on which a profile of the organisation was installed (verified).
    pub const KNOWN: &str = "known";
    /// Organisations cannot push.
    pub const NONE: &str = "none";
}

mod state {
    pub const INITIATED: &str = "initiated";
    pub const DONE: &str = "done";
    pub const FAILED: &str = "failed";
}

/// Whether an ES9+-path request is for the SM-DS.
pub fn claims(st: &AppState, function: &str, body: &Value) -> bool {
    let cfg = &st.cfg.smds;
    if !cfg.enabled {
        return false;
    }
    match function {
        "initiateAuthentication" => body.get("smdpAddress").and_then(|v| v.as_str()).map(|a| a.eq_ignore_ascii_case(&cfg.address)).unwrap_or(false),
        "authenticateClient" => match body.get("transactionId").and_then(|v| v.as_str()) {
            Some(t) => st.db.with(|c| Ok(c.query_row("SELECT 1 FROM smds_sessions WHERE transaction_id=?1", [t.to_ascii_uppercase()], |_| Ok(())).optional()?.is_some())).unwrap_or(false),
            None => false,
        },
        _ => false,
    }
}

pub fn handle(st: &AppState, function: &str, body: &Value, ip: IpAddr, log: &mut ReqLog) -> Out {
    log.smds = true;
    match function {
        "initiateAuthentication" => {
            if st.init_limiter.try_acquire(ip).is_none() {
                return Err(ApiError::new("1.3.1", "2.1", "Too many requests, try again later"));
            }
            initiate(st, body, ip, log)
        }
        "authenticateClient" => {
            let Some(slot) = st.limiter.try_acquire(ip) else {
                return Err(ApiError::new("8.1", "6.1", "Verification failed"));
            };
            let r = authenticate(st, body, ip, log);
            if r.is_ok() {
                st.limiter.refund(ip, slot);
            }
            r
        }
        _ => Err(ApiError::new("1.3.1", "2.1", "Unknown function")),
    }
}

fn initiate(st: &AppState, body: &Value, ip: IpAddr, log: &mut ReqLog) -> Out {
    let cfg = &st.cfg;
    let challenge: [u8; 16] = b64_field(body, "euiccChallenge")?.try_into().map_err(|_| ApiError::invalid_param("euiccChallenge"))?;
    let info1 = rsp_asn1::EuiccInfo1::decode(&b64_field(body, "euiccInfo1")?).map_err(|_| ApiError::invalid_param("euiccInfo1"))?;
    // (the address was matched by `claims`)
    let _ = field(body, "smdpAddress")?;
    let cred = st.pki.select_ds(&info1.ci_pkid_list_for_signing, &info1.ci_pkid_list_for_verification).map_err(|e| match e {
        crate::pki::SelectError::NoVerificationChain => {
            ApiError::new("8.9.4", "3.7", "The SM-DS has no CERT.DS.SIG which chains to one of the eSIM CA RootCA Certificate Public Key supported by the eUICC")
        }
        crate::pki::SelectError::NoSigningCi => ApiError::new("8.9.2", "3.1", "None of the proposed Public Key Identifiers is supported by the SM-DS"),
    })?;
    let tid_bytes: [u8; 16] = rsp_crypto::random_bytes();
    let tid = hex::encode_upper(tid_bytes);
    log.tid = Some(tid.clone());
    let server_challenge: [u8; 16] = rsp_crypto::random_bytes();
    let ss1 = rsp_asn1::ServerSigned1 { transaction_id: tid_bytes.to_vec(), euicc_challenge: challenge, server_address: cfg.smds.address.clone(), server_challenge }.encode();
    let sig1 = cred.dsauth_key.sign(&ss1);
    let t = now();
    st.db.with(|c| {
        c.execute(
            "INSERT INTO smds_sessions(transaction_id, state, remote_addr, credential, ci_pkid, server_challenge, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?7)",
            params![tid, state::INITIATED, ip.to_string(), cred.name, cred.ci_ski, server_challenge.to_vec(), t],
        )?;
        Ok(())
    })?;
    tracing::info!(%ip, tid, credential = cred.name, "SM-DS initiateAuthentication");
    let mut out = Map::new();
    out.insert("transactionId".into(), Value::String(tid));
    out.insert("serverSigned1".into(), b64(&ss1));
    out.insert("serverSignature1".into(), b64(&signature_tlv(&sig1)));
    out.insert("euiccCiPKIdToBeUsed".into(), b64(&subject_key_identifier_tlv(&cred.ci_ski)));
    out.insert("serverCertificate".into(), b64(&cred.dsauth.der));
    Ok(Some(out))
}

fn authenticate(st: &AppState, body: &Value, ip: IpAddr, log: &mut ReqLog) -> Out {
    let cfg = &st.cfg;
    let tid = tid_field(body)?;
    log.tid = Some(tid.clone());
    let asr = rsp_asn1::AuthenticateServerResponse::decode(&b64_field(body, "authenticateServerResponse")?).map_err(|_| ApiError::invalid_param("authenticateServerResponse"))?;
    let (ci_pkid, server_challenge): (Vec<u8>, Vec<u8>) = st
        .db
        .with(|c| {
            Ok(c.query_row(
                "SELECT ci_pkid, server_challenge FROM smds_sessions WHERE transaction_id=?1 AND state=?2 AND created_at >= ?3",
                params![tid, state::INITIATED, now() - cfg.session_timeout],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
        })?
        .ok_or_else(ApiError::unknown_transaction)?;
    let fail = |why: &str| {
        let _ = st.db.with(|c| Ok(c.execute("UPDATE smds_sessions SET state=?1, error=?2, updated_at=?3 WHERE transaction_id=?4 AND state=?5", params![state::FAILED, why, now(), tid, state::INITIATED])?));
    };
    let ok = match asr {
        rsp_asn1::AuthenticateServerResponse::Ok(ok) => ok,
        rsp_asn1::AuthenticateServerResponse::Error { code, .. } => {
            fail(&format!("eUICC authenticateServer error {code}"));
            return Err(ApiError::euicc_verification(&format!("eUICC reported authenticateResponseError {code}")));
        }
    };
    let eid = match verify_client(st, &tid, &ci_pkid, &server_challenge, &ok, &cfg.smds.address, ApiError::new("8.9.1", "3.8", "Invalid SM-DS Address"), log) {
        Ok(e) => e,
        Err(e) => {
            fail(&e.to_string());
            return Err(e);
        }
    };
    let wanted = ok.euicc_signed1.ctx_params1.matching_id.clone().filter(|m| !m.is_empty());
    let r = st.db.tx(|tx| -> std::result::Result<Vec<Event>, ApiError> {
        let claimed = tx.execute("UPDATE smds_sessions SET state=?1, eid=?2, updated_at=?3 WHERE transaction_id=?4 AND state=?5", params![state::DONE, eid, now(), tid, state::INITIATED])?;
        if claimed != 1 {
            return Err(ApiError::unknown_transaction());
        }
        let mut events = open_for_eid(tx, &eid)?;
        if let Some(w) = &wanted {
            events.retain(|e| e.event_id == *w);
            if events.is_empty() {
                return Err(ApiError::new("8.9.5", "3.9", "No Event identified by the Event ID for the EID exists"));
            }
        }
        for e in &events {
            tx.execute("UPDATE smds_events SET retrievals = retrievals + 1, retrieved_at=?1 WHERE id=?2", params![now(), e.id])?;
        }
        tx.execute("UPDATE smds_sessions SET events=?1 WHERE transaction_id=?2", params![events.len() as i64, tid])?;
        Ok(events)
    });
    let events = match r {
        Ok(v) => v,
        Err(e) => {
            fail(&e.to_string());
            return Err(e);
        }
    };
    tracing::info!(%ip, tid, eid, events = events.len(), "SM-DS event retrieval");
    let mut out = Map::new();
    out.insert("transactionId".into(), Value::String(tid));
    out.insert("eventEntries".into(), Value::Array(events.iter().map(|e| json!({"eventId": e.event_id, "rspServerAddress": e.rsp_server_address})).collect()));
    Ok(Some(out))
}

// ------------------------------------------------------------------ events

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub id: i64,
    /// the order's matching ID: never shown outside the order's own views
    #[serde(skip)]
    pub event_id: String,
    pub eid: String,
    pub rsp_server_address: String,
    pub order_id: Option<i64>,
    pub tenant_id: i64,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub retrieved_at: Option<i64>,
    pub retrievals: i64,
    pub deleted_at: Option<i64>,
    pub delete_reason: Option<String>,
}

const COLS: &str = "id, event_id, eid, rsp_server_address, order_id, tenant_id, created_at, created_by, retrieved_at, retrievals, deleted_at, delete_reason";

fn from_row(r: &crate::sql::Row<'_>) -> crate::sql::Result<Event> {
    Ok(Event {
        id: r.get(0)?,
        event_id: r.get(1)?,
        eid: r.get(2)?,
        rsp_server_address: r.get(3)?,
        order_id: r.get(4)?,
        tenant_id: r.get(5)?,
        created_at: r.get(6)?,
        created_by: r.get(7)?,
        retrieved_at: r.get(8)?,
        retrievals: r.get(9)?,
        deleted_at: r.get(10)?,
        delete_reason: r.get(11)?,
    })
}

/// SQL (`o`, `?2` = now): the order can still serve a download: not revoked
/// or expired, downloads left, a profile of it left to hand out or to retry.
const SERVES: &str = "o.revoked_at IS NULL AND (o.expires_at IS NULL OR o.expires_at > ?2)
    AND (o.max_downloads IS NULL OR o.downloads < o.max_downloads OR EXISTS (SELECT 1 FROM profiles p WHERE p.order_id = o.id AND p.state IN ('reserved', 'downloaded')))
    AND EXISTS (SELECT 1 FROM order_profiles op JOIN profiles p ON p.id = op.profile_id WHERE op.order_id = o.id AND p.order_id = o.id AND p.state IN ('available', 'reserved', 'downloaded'))";

/// Whether an order can still serve a download.
pub fn order_serves(c: &Connection, order_id: i64) -> Result<bool> {
    Ok(c.query_row(&format!("SELECT EXISTS (SELECT 1 FROM orders o WHERE o.id = ?1 AND {SERVES})"), params![order_id, now()], |r| r.get(0))?)
}

/// End an order's push once the order has nothing left to serve (a bundle's
/// push stays while it has profiles to come).
pub fn end_if_done(c: &Connection, order_id: Option<i64>, reason: &str) -> Result<usize> {
    match order_id {
        Some(oid) if !order_serves(c, oid)? => close_for_order(c, oid, reason),
        _ => Ok(0),
    }
}

/// The open events of an EID whose orders can serve it (bound to it for good,
/// of an active organisation), oldest first.
pub fn open_for_eid(c: &Connection, eid: &str) -> Result<Vec<Event>> {
    let cols = COLS.split(", ").map(|x| format!("e.{x}")).collect::<Vec<_>>().join(", ");
    let mut stmt = c.prepare(&format!(
        "SELECT {cols} FROM smds_events e JOIN orders o ON o.id = e.order_id WHERE upper(e.eid) = upper(?1) AND e.deleted_at IS NULL AND {SERVES}
           AND o.bound_eid IS NOT NULL AND upper(o.bound_eid) = upper(e.eid) AND o.bind_provisional = 0
           AND EXISTS (SELECT 1 FROM tenants t WHERE t.id = o.tenant_id AND t.status = 'active') ORDER BY e.created_at, e.id"
    ))?;
    let v = stmt.query_map(params![eid, now()], from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// The orders of an EID's open events (for a download with an empty matching ID).
pub fn pushed_orders(c: &Connection, eid: &str) -> Result<Vec<i64>> {
    Ok(open_for_eid(c, eid)?.into_iter().filter_map(|e| e.order_id).collect())
}

/// The events of an order (open first).
pub fn of_order(c: &Connection, order_id: i64) -> Result<Vec<Event>> {
    let mut stmt = c.prepare(&format!("SELECT {COLS} FROM smds_events WHERE order_id=?1 ORDER BY deleted_at IS NOT NULL, id DESC LIMIT 20"))?;
    let v = stmt.query_map([order_id], from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// Events in a scope (newest first).
pub fn list(c: &Connection, scope: Scope, eid: Option<&str>, open_only: bool, limit: i64) -> Result<Vec<Event>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {COLS} FROM smds_events WHERE (tenant_id = ?1 OR ?1 IS NULL) AND (upper(eid) = upper(?2) OR ?2 IS NULL) AND (?3 = 0 OR deleted_at IS NULL) ORDER BY id DESC LIMIT ?4"
    ))?;
    let v = stmt.query_map(params![scope.tenant(), eid, open_only as i64, limit.clamp(1, 1000)], from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// Delete an order's open events (installed, withdrawn, revoked, ...).
pub fn close_for_order(c: &Connection, order_id: i64, reason: &str) -> Result<usize> {
    Ok(c.execute("UPDATE smds_events SET deleted_at=?1, delete_reason=?2 WHERE order_id=?3 AND deleted_at IS NULL", params![now(), reason, order_id])?)
}

/// Who pushes, under which rules.
pub struct Pusher<'a> {
    pub actor: &'a str,
    /// organisations follow `policy`; the platform does not
    pub platform: bool,
    pub cfg: &'a crate::config::SmdsConfig,
    pub smdp_address: &'a str,
}

/// Push an order's profile to an EID: bind the order to it (if it is not yet
/// bound) and register an event for the SM-DS.
/// Returns the push and the order as it is now (read in the same transaction).
pub fn push(db: &db::Db, scope: Scope, order_id: i64, eid: Option<&str>, p: &Pusher<'_>) -> Result<(Event, crate::queries::OrderSummary)> {
    if !p.cfg.enabled {
        bail!("the SM-DS is not enabled on this server ([smds] enabled)");
    }
    let given = eid.map(|e| e.trim().to_ascii_uppercase()).filter(|e| !e.is_empty());
    if let Some(e) = &given {
        if !rsp_asn1::bcd::is_valid_eid(e) {
            bail!("EID must be 32 hex digits");
        }
    }
    let t = now();
    db.tx(|tx| {
        let o: Order = db::get_order(tx, order_id)?.filter(|o| scope.allows(o.tenant_id)).ok_or_else(|| anyhow!("no order #{order_id}"))?;
        if o.revoked_at.is_some() || o.expires_at.map(|e| e <= t).unwrap_or(false) {
            bail!("order #{order_id} is revoked or expired");
        }
        let eid = match (&o.bound_eid, &given) {
            (Some(b), Some(g)) if !b.eq_ignore_ascii_case(g) => bail!("order #{order_id} is bound to another EID"),
            (Some(b), _) => {
                // a binding made by a first download is provisional until a BPP
                // is issued: the push makes it permanent
                crate::inventory::finalize_binding(tx, o.id)?;
                b.to_ascii_uppercase()
            }
            (None, Some(g)) => {
                if o.downloads > 0 {
                    bail!("order #{order_id} was already used by another eUICC: push a new activation code");
                }
                tx.execute("UPDATE orders SET bound_eid=?1 WHERE id=?2 AND bound_eid IS NULL", params![g, o.id])?;
                g.clone()
            }
            (None, None) => bail!("give the EID to push to"),
        };
        // the order must still have something to download
        let left: i64 = tx.query_row(
            "SELECT count(*) FROM order_profiles op JOIN profiles p ON p.id = op.profile_id WHERE op.order_id=?1 AND p.order_id = op.order_id AND p.state IN ('available', 'reserved', 'downloaded')",
            [o.id],
            |r| r.get(0),
        )?;
        if left == 0 || !order_serves(tx, o.id)? {
            bail!("order #{order_id} has nothing left to download");
        }
        if !p.platform {
            match p.cfg.tenant_push.as_str() {
                policy::NONE => bail!("pushing is not enabled for organisations on this platform"),
                policy::KNOWN => {
                    let known: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM notifications WHERE tenant_id=?1 AND kind='pir' AND signature_ok=1 AND final_result='success' AND upper(eid)=?2)
                             OR EXISTS (SELECT 1 FROM profiles WHERE tenant_id=?1 AND upper(eid)=?2 AND binding_confirmed=1)",
                        params![o.tenant_id, eid],
                        |r| r.get(0),
                    )?;
                    if !known {
                        bail!("this platform lets organisations push only to eUICCs one of their profiles was installed on");
                    }
                }
                _ => {}
            }
            let open: i64 = tx.query_row("SELECT count(*) FROM smds_events WHERE tenant_id=?1 AND deleted_at IS NULL", [o.tenant_id], |r| r.get(0))?;
            if open >= p.cfg.max_open_events_per_tenant {
                bail!("the organisation has {open} open pushes, the limit is {}", p.cfg.max_open_events_per_tenant);
            }
            let recent: i64 = tx.query_row("SELECT count(*) FROM smds_events WHERE tenant_id=?1 AND created_at > ?2", params![o.tenant_id, t - 3600], |r| r.get(0))?;
            if recent >= p.cfg.pushes_per_hour {
                bail!("the organisation pushed {recent} times in the last hour, the limit is {}", p.cfg.pushes_per_hour);
            }
        }
        let summary = |tx: &Connection| -> Result<crate::queries::OrderSummary> {
            let o = db::get_order(tx, o.id)?.ok_or_else(|| anyhow!("no order #{order_id}"))?;
            crate::queries::order_summary(tx, o, p.smdp_address)
        };
        if let Some(e) = tx
            .query_row(&format!("SELECT {COLS} FROM smds_events WHERE order_id=?1 AND deleted_at IS NULL"), [o.id], from_row)
            .optional()?
        {
            if e.eid.eq_ignore_ascii_case(&eid) {
                return Ok((e, summary(tx)?));
            }
            // (an order is pushed to one EID: an older push elsewhere ends)
            close_for_order(tx, o.id, "pushed elsewhere")?;
        }
        tx.execute(
            "INSERT INTO smds_events(event_id, eid, rsp_server_address, order_id, tenant_id, created_at, created_by) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![o.matching_id, eid, p.smdp_address, o.id, o.tenant_id, t, p.actor],
        )?;
        let id = tx.last_insert_rowid();
        db::log_event(tx, None, Some(o.id), p.actor, "push", &format!("announced to EID {eid} through the SM-DS (event #{id})"))?;
        tracing::info!(order = o.id, eid, "pushed (SM-DS event #{id}, matching id {})", util::mid_tag(&o.matching_id));
        Ok((tx.query_row(&format!("SELECT {COLS} FROM smds_events WHERE id=?1"), [id], from_row)?, summary(tx)?))
    })
}

/// Withdraw an order's push.
pub fn withdraw(db: &db::Db, scope: Scope, order_id: i64, actor: &str) -> Result<usize> {
    db.tx(|tx| {
        let o = db::get_order(tx, order_id)?.filter(|o| scope.allows(o.tenant_id)).ok_or_else(|| anyhow!("no order #{order_id}"))?;
        let n = close_for_order(tx, o.id, "withdrawn")?;
        if n > 0 {
            db::log_event(tx, None, Some(o.id), actor, "push-withdrawn", "the SM-DS no longer announces it")?;
        }
        Ok(n)
    })
}

/// Housekeeping: events of revoked or expired orders, and finished ES11 sessions.
pub fn prune(db: &db::Db, session_timeout: i64) -> Result<(usize, usize)> {
    db.tx(|tx| {
        let t = now();
        let events = tx.execute(
            &format!("UPDATE smds_events SET deleted_at=?1, delete_reason='order ended' WHERE deleted_at IS NULL AND order_id NOT IN (SELECT o.id FROM orders o WHERE {SERVES})"),
            params![t, t],
        )?;
        let sessions = tx.execute("DELETE FROM smds_sessions WHERE created_at < ?1", [t - session_timeout.max(60) * 4])?;
        Ok((events, sessions))
    })
}
