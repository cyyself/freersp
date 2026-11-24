//! Inventory and lifecycle logic shared by ES9+, the admin API and the CLI.

use crate::db::{self, log_event, session_state as ss, state, Db, Order, Profile, ORDER_COLS, PROFILE_COLS};
use crate::error::ApiError;
use crate::tenancy::{self, Scope, UppPolicy};
use crate::util::{self, now};
use anyhow::{anyhow, bail, Context, Result};
use crate::sql::{params, Connection, OptionalExtension};
use serde::Deserialize;

// ------------------------------------------------------------------ import

/// Optional per-profile metadata JSON.  Unknown fields (notably `k` / `opc`)
/// are ignored and never stored or printed: key material lives only in the UPP.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ProfileMeta {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub iccid: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub imsi: Option<String>,
    #[serde(default, deserialize_with = "de_opt_string")]
    pub msisdn: Option<String>,
    #[serde(default)]
    pub spn: Option<String>,
    /// group label
    #[serde(default)]
    pub group: Option<String>,
    /// the template the UPP was built from (set by the builder, not from JSON)
    #[serde(skip)]
    pub template_id: Option<i64>,
}

/// Accept numbers as well as strings for digit fields.
fn de_opt_string<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    // a scalar visitor: arrays and objects are refused before anything is built
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Option<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string or a number")
        }
        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            if v.len() > 256 {
                return Err(E::custom("value too long"));
            }
            Ok(Some(v.to_string()))
        }
        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> std::result::Result<Self::Value, D2::Error> {
            d.deserialize_any(V)
        }
    }
    d.deserialize_option(V)
}

impl ProfileMeta {
    pub fn from_json(data: &[u8]) -> Result<Self> {
        serde_json::from_slice(data).context("invalid metadata JSON")
    }
}

fn clean(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Bounded, printable descriptive fields (they are copied into the audit log).
fn check_field(name: &str, v: &Option<String>, max: usize) -> Result<()> {
    if let Some(v) = v {
        if v.chars().count() > max || v.chars().any(|c| c.is_control()) {
            bail!("{name} must be at most {max} printable characters");
        }
    }
    Ok(())
}

fn check_fields(name: &Option<String>, spn: &Option<String>, msisdn: &Option<String>, imsi: &Option<String>) -> Result<()> {
    check_field("name", name, 100)?;
    check_field("service provider name", spn, 64)?;
    check_field("MSISDN", msisdn, 32)?;
    check_field("IMSI", imsi, 16)
}

/// Who imports, into which tenant, under which rules.
#[derive(Debug, Clone, Copy)]
pub struct ImportCtx<'a> {
    pub tenant_id: i64,
    pub actor: &'a str,
    /// Tenant uploads are checked against the platform policy (IMSI ranges,
    /// applets, size); platform operators import without it.
    pub policy: Option<&'a UppPolicy>,
}

impl<'a> ImportCtx<'a> {
    /// A platform operator importing into `tenant_id`.
    pub fn operator(tenant_id: i64, actor: &'a str) -> Self {
        ImportCtx { tenant_id, actor, policy: None }
    }
}

/// Import one UPP; the ICCID is taken from the UPP header PE.
pub fn import_profile(db: &Db, cx: &ImportCtx<'_>, upp: &[u8], meta: &ProfileMeta, spn: Option<&str>) -> Result<Profile> {
    let actor = cx.actor;
    if let Some(p) = cx.policy {
        if upp.len() > p.max_upp_bytes {
            bail!("UPP is {} bytes, more than the allowed {}", upp.len(), p.max_upp_bytes);
        }
    }
    let header = rsp_asn1::saip::parse_header(upp).map_err(|e| anyhow!("not a valid UPP: {e}"))?;
    let iccid = header.iccid;
    if !rsp_asn1::bcd::is_valid_iccid(&iccid) {
        bail!("UPP header ICCID {iccid} is not 19 or 20 digits");
    }
    if let Some(m) = clean(meta.iccid.clone()) {
        let m = m.trim_end_matches(['f', 'F']).to_string();
        if m != iccid {
            bail!("metadata ICCID {m} does not match the UPP header ICCID {iccid}");
        }
    }
    let t = now();
    let spn = clean(meta.spn.clone()).or_else(|| spn.map(|s| s.to_string()));
    check_fields(&clean(meta.name.clone()), &spn, &clean(meta.msisdn.clone()), &clean(meta.imsi.clone()))?;
    let group = clean(meta.group.clone());
    check_field("group", &group, 64)?;
    let tenant_id = cx.tenant_id;
    // validate before taking the database (parsing a hostile UPP must not hold it);
    // the IMSI the eUICC will get is the one in the UPP, not the metadata
    let (imsi, checked_against) = match cx.policy {
        Some(policy) => {
            let tenant = db.with(|c| tenancy::get_tenant(c, tenant_id))?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?;
            (tenancy::check_upp(policy, &tenant, upp)?, Some(tenant))
        }
        None => (clean(meta.imsi.clone()).or_else(|| rsp_asn1::saip::summarize(upp).ok().and_then(|s| s.imsis.first().cloned())), None),
    };
    db.tx(|tx| {
        let now_t = tenancy::get_tenant(tx, tenant_id)?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?;
        // the grants the UPP was checked against must still be the tenant's
        if let Some(was) = &checked_against {
            if was.extra_imsi_prefixes != now_t.extra_imsi_prefixes || was.allow_applets != now_t.allow_applets {
                bail!("the organisation's profile policy changed meanwhile; import again");
            }
        }
        if db::get_profile_by_iccid(tx, Scope::Tenant(tenant_id), &iccid)?.is_some() {
            bail!("a profile with ICCID {iccid} already exists");
        }
        tenancy::check_profile_quota(tx, tenant_id, 1)?;
        let stored = db.keys.seal(tx, tenant_id, &iccid, upp)?;
        tx.execute(
            "INSERT INTO profiles(tenant_id, iccid, name, msisdn, imsi, spn, upp, state, created_at, updated_at, tenant_upload, group_name, template_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9,?10,?11,?12)",
            params![tenant_id, iccid, clean(meta.name.clone()), clean(meta.msisdn.clone()), imsi, spn, stored, state::AVAILABLE, t, cx.policy.is_some() as i64, group, meta.template_id],
        )?;
        let id = tx.last_insert_rowid();
        let ptype: String = header.profile_type.as_deref().unwrap_or("-").chars().filter(|c| !c.is_control()).take(64).collect();
        let how = match meta.template_id {
            Some(t) => format!("built from template #{t}"),
            None => "imported".into(),
        };
        log_event(tx, Some(id), None, actor, "import", &format!("{how}, {} bytes, profile type {ptype:?}", upp.len()))?;
        db::get_profile(tx, id)?.ok_or_else(|| anyhow!("insert failed"))
    })
}

/// Update descriptive fields of a profile.
#[allow(clippy::too_many_arguments)]
pub fn update_profile_fields(db: &Db, scope: Scope, iccid: &str, name: Option<&str>, spn: Option<&str>, msisdn: Option<&str>, imsi: Option<&str>, actor: &str) -> Result<Profile> {
    db.tx(|tx| {
        let p = db::get_profile_by_iccid(tx, scope, iccid)?.ok_or_else(|| anyhow!("no profile with ICCID {iccid}"))?;
        let upd = |cur: Option<String>, new: Option<&str>| match new {
            Some(v) if v.trim().is_empty() => None,
            Some(v) => Some(v.trim().to_string()),
            None => cur,
        };
        let (n, s, m, i) = (upd(p.name.clone(), name), upd(p.spn.clone(), spn), upd(p.msisdn.clone(), msisdn), upd(p.imsi.clone(), imsi));
        check_fields(&n, &s, &m, &i)?;
        tx.execute("UPDATE profiles SET name=?1, spn=?2, msisdn=?3, imsi=?4, updated_at=?5 WHERE id=?6", params![n, s, m, i, now(), p.id])?;
        log_event(tx, Some(p.id), None, actor, "edit", &format!("name={:?} spn={:?} msisdn={:?} imsi={:?}", n, s, m, i))?;
        Ok(db::get_profile(tx, p.id)?.unwrap())
    })
}

/// Administrative state change (`profile set-state`, `retire`, `recycle`).
#[allow(clippy::too_many_arguments)]
pub fn admin_set_state(db: &Db, scope: Scope, iccid: &str, new_state: &str, eid: Option<&str>, force: bool, note: Option<&str>, actor: &str) -> Result<Profile> {
    set_state_impl(db, scope, iccid, new_state, eid, force, note, actor, false)
}

/// A state change by a tenant: bindings decide where notifications go, so a
/// tenant may move a profile between the on-eUICC states it is already in,
/// retire, delete or recycle it, but never bind it to an eUICC, declare it
/// installed (or failed) itself, or keep an undelivered reservation's binding.
pub fn tenant_set_state(db: &Db, scope: Scope, iccid: &str, new_state: &str, force: bool, note: Option<&str>, actor: &str) -> Result<Profile> {
    set_state_impl(db, scope, iccid, new_state, None, force, note, actor, true)
}

#[allow(clippy::too_many_arguments)]
fn set_state_impl(db: &Db, scope: Scope, iccid: &str, new_state: &str, eid: Option<&str>, force: bool, note: Option<&str>, actor: &str, tenant: bool) -> Result<Profile> {
    if !state::ALL.contains(&new_state) {
        bail!("unknown state {new_state:?}; valid: {}", state::ALL.join(", "));
    }
    let eid = eid.map(|e| e.trim().to_ascii_uppercase()).filter(|e| !e.is_empty());
    if let Some(e) = &eid {
        if !rsp_asn1::bcd::is_valid_eid(e) {
            bail!("EID must be 32 hex digits");
        }
    }
    check_field("note", &note.map(str::to_string), 500)?;
    db.tx(|tx| {
        let p = db::get_profile_by_iccid(tx, scope, iccid)?.ok_or_else(|| anyhow!("no profile with ICCID {iccid}"))?;
        if p.state == new_state && eid.is_none() {
            return Ok(p);
        }
        let on_euicc = state::ON_EUICC.contains(&new_state);
        if tenant {
            // (checked in the transaction that makes the change)
            let into_euicc = on_euicc && (!state::ON_EUICC.contains(&p.state.as_str()) || p.eid.is_none());
            if into_euicc || new_state == state::FAILED {
                bail!("only the platform operator can declare a profile {new_state} or bind it to an eUICC; profiles get bound when they are downloaded");
            }
        }
        if on_euicc && eid.is_none() && p.eid.is_none() {
            bail!("state {new_state} needs --eid (the eUICC the profile is on)");
        }
        if new_state == state::RESERVED || new_state == state::DOWNLOADED {
            bail!("{new_state} is only set by the download flow");
        }
        if new_state == state::AVAILABLE && state::ON_EUICC.contains(&p.state.as_str()) && !force {
            bail!("profile is {} on {}; making it available would hand out the same ICCID/IMSI/Ki again. Use force if it was really removed", p.state, p.eid.as_deref().unwrap_or("?"));
        }
        let new_eid = match new_state {
            state::AVAILABLE | state::DELETED => None,
            _ if on_euicc => eid.clone().or(p.eid.clone()),
            // a reservation's binding is provisional (no BPP was issued): it ends here
            _ if p.state == state::RESERVED || p.state == state::FAILED => eid.clone(),
            _ => eid.clone().or(p.eid.clone()),
        };
        // recycling detaches the profile from its old order: it gets handed
        // out again only through a new (or explicitly extended) order.
        let order_id = if new_state == state::AVAILABLE { None } else { p.order_id };
        tx.execute(
            "UPDATE profiles SET state=?1, eid=?2, order_id=?3, updated_at=?4 WHERE id=?5",
            params![new_state, new_eid, order_id, now(), p.id],
        )?;
        if matches!(new_state, state::INSTALLED | state::ENABLED | state::DISABLED) {
            // the operator's word for it
            confirm_binding(tx, p.id)?;
        }
        cancel_active_sessions_for_profile(tx, p.id, "profile state changed by admin")?;
        if p.state == state::RESERVED {
            // the download never got its BPP: give the order its slot back
            if let Some(oid) = p.order_id {
                tx.execute("UPDATE orders SET downloads = max(downloads - 1, 0) WHERE id=?1", [oid])?;
            }
        }
        let action = match new_state {
            state::RETIRED => "retire",
            state::AVAILABLE => "recycle",
            _ => "set-state",
        };
        let mut detail = format!("{} -> {}", p.state, new_state);
        if let Some(e) = &new_eid {
            detail.push_str(&format!(" eid={e}"));
        }
        if let Some(n) = note {
            detail.push_str(&format!(" ({n})"));
        }
        log_event(tx, Some(p.id), p.order_id, actor, action, &detail)?;
        // (a push of an order with nothing left to serve ends)
        if crate::smds::end_if_done(tx, p.order_id, "order ended")? > 0 {
            log_event(tx, None, p.order_id, actor, "push-done", "the order has nothing left: the SM-DS no longer announces it")?;
        }
        Ok(db::get_profile(tx, p.id)?.unwrap())
    })
}

/// Delete a never-used profile (only `available` profiles not in an active order).
pub fn delete_profile(db: &Db, scope: Scope, iccid: &str, actor: &str) -> Result<()> {
    db.tx(|tx| {
        let p = db::get_profile_by_iccid(tx, scope, iccid)?.ok_or_else(|| anyhow!("no profile with ICCID {iccid}"))?;
        if p.state != state::AVAILABLE && p.state != state::RETIRED {
            bail!("only available or retired profiles can be removed (state is {})", p.state);
        }
        if let Some(oid) = p.order_id {
            if let Some(o) = db::get_order(tx, oid)? {
                if order_is_live(&o, now()) {
                    bail!("profile belongs to active order #{oid}; revoke the order first");
                }
            }
        }
        let used: i64 = tx.query_row(
            "SELECT (SELECT count(*) FROM sessions WHERE profile_id=?1) + (SELECT count(*) FROM events WHERE profile_id=?1 AND action IN ('bpp-sent','installed','reserve'))",
            [p.id],
            |r| r.get(0),
        )?;
        if used > 0 || p.last_seq.is_some() {
            bail!("profile has download history; retire it instead");
        }
        tx.execute("DELETE FROM order_profiles WHERE profile_id=?1", [p.id])?;
        tx.execute("UPDATE events SET profile_id=NULL WHERE profile_id=?1", [p.id])?;
        tx.execute("UPDATE notifications SET profile_id=NULL WHERE profile_id=?1", [p.id])?;
        tx.execute("DELETE FROM profiles WHERE id=?1", [p.id])?;
        db::log_tenant_event(tx, Some(p.tenant_id), actor, "remove-profile", &format!("removed profile {iccid}"))?;
        Ok(())
    })
}

// ------------------------------------------------------------------ orders

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderKind {
    Single,
    Pool,
    Bundle,
}

impl OrderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            OrderKind::Single => "single",
            OrderKind::Pool => "pool",
            OrderKind::Bundle => "bundle",
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "single" => Ok(OrderKind::Single),
            "pool" => Ok(OrderKind::Pool),
            "bundle" => Ok(OrderKind::Bundle),
            _ => bail!("order kind must be single, pool or bundle"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrderSpec {
    pub kind: OrderKind,
    pub profile_ids: Vec<i64>,
    pub matching_id: Option<String>,
    pub max_downloads: Option<i64>,
    pub bound_eid: Option<String>,
    pub expires_at: Option<i64>,
    pub confirmation_code: Option<String>,
    pub note: Option<String>,
    /// Refuse if the tenant already has this many orders (checked in the
    /// inserting transaction).
    pub tenant_order_cap: Option<i64>,
}

/// Whether an order still holds its profiles (not revoked, not expired).
fn order_is_live(o: &Order, t: i64) -> bool {
    o.revoked_at.is_none() && o.expires_at.map(|e| e > t).unwrap_or(true)
}

/// Create an order over profiles of one tenant (the scope's, or under
/// [`Scope::All`] the tenant of the profiles).
pub fn create_order(db: &Db, scope: Scope, spec: &OrderSpec, actor: &str) -> Result<Order> {
    if spec.profile_ids.is_empty() {
        bail!("an order needs at least one profile");
    }
    if spec.kind == OrderKind::Single && spec.profile_ids.len() != 1 {
        bail!("a single order has exactly one profile");
    }
    let mid = match &spec.matching_id {
        Some(m) => {
            let m = m.trim().to_string();
            if !util::is_valid_matching_id(&m) {
                bail!("matching ID must be 1..64 characters of [A-Z0-9-]");
            }
            m
        }
        None => util::generate_matching_id(),
    };
    let bound_eid = spec.bound_eid.as_ref().map(|e| e.trim().to_ascii_uppercase()).filter(|e| !e.is_empty());
    if let Some(e) = &bound_eid {
        if !rsp_asn1::bcd::is_valid_eid(e) {
            bail!("EID must be 32 hex digits");
        }
    }
    let cc_hash = spec.confirmation_code.as_deref().map(str::trim).filter(|c| !c.is_empty()).map(util::cc_hash);
    check_field("note", &spec.note, 500)?;
    if spec.confirmation_code.as_deref().map(|c| c.len() > 64).unwrap_or(false) {
        bail!("confirmation code is too long");
    }
    if let Some(e) = spec.expires_at {
        if e > util::MAX_TIME {
            bail!("expiry is out of range");
        }
    }
    let max = match (spec.kind, spec.max_downloads) {
        (_, Some(m)) if m < 1 => bail!("max downloads must be >= 1"),
        (OrderKind::Bundle, None) => Some(spec.profile_ids.len() as i64),
        (_, m) => m,
    };
    let t = now();
    db.tx(|tx| {
        if db::get_order_by_mid(tx, &mid)?.is_some() {
            bail!("matching ID already in use");
        }
        let mut seen = std::collections::HashSet::new();
        let mut tenant_id = scope.tenant();
        for pid in &spec.profile_ids {
            if !seen.insert(*pid) {
                bail!("profile listed twice");
            }
            let p = db::get_profile(tx, *pid)?.filter(|p| scope.allows(p.tenant_id)).ok_or_else(|| anyhow!("no profile with id {pid}"))?;
            match tenant_id {
                None => tenant_id = Some(p.tenant_id),
                Some(t) if t != p.tenant_id => bail!("profile {} belongs to another tenant: an order's profiles all belong to one tenant", p.iccid),
                Some(_) => {}
            }
            if p.state != state::AVAILABLE {
                bail!("profile {} is {}, not available", p.iccid, p.state);
            }
            if let Some(oid) = p.order_id {
                if let Some(o) = db::get_order(tx, oid)? {
                    if order_is_live(&o, t) {
                        bail!("profile {} already belongs to active order #{}", p.iccid, o.id);
                    }
                }
            }
        }
        let tenant_id = tenant_id.unwrap_or(scope.target());
        if let Some(cap) = spec.tenant_order_cap {
            let n: i64 = tx.query_row("SELECT count(*) FROM orders WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
            if n >= cap {
                bail!("the organisation has {n} activation codes, the limit is {cap}");
            }
        }
        tx.execute(
            "INSERT INTO orders(matching_id, kind, max_downloads, bound_eid, confirmation_code_hash, expires_at, created_at, note, tenant_id) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![mid, spec.kind.as_str(), max, bound_eid, cc_hash, spec.expires_at, t, spec.note, tenant_id],
        )?;
        let oid = tx.last_insert_rowid();
        for (pos, pid) in spec.profile_ids.iter().enumerate() {
            tx.execute("INSERT INTO order_profiles(order_id, profile_id, position) VALUES (?1,?2,?3)", params![oid, pid, pos as i64])?;
            tx.execute("UPDATE profiles SET order_id=?1, updated_at=?2 WHERE id=?3", params![oid, t, pid])?;
            log_event(tx, Some(*pid), Some(oid), actor, "assign", &format!("added to {} order #{oid} at position {pos}", spec.kind.as_str()))?;
        }
        log_event(
            tx,
            None,
            Some(oid),
            actor,
            "order-create",
            &format!("{} order with {} profile(s), matching id {}, max_downloads={:?}, bound_eid={:?}, expires={:?}, cc={}", spec.kind.as_str(), spec.profile_ids.len(), util::mid_tag(&mid), max, bound_eid, spec.expires_at.map(util::fmt_time), cc_hash.is_some()),
        )?;
        tracing::info!("order #{oid} created ({}, matching id {})", spec.kind.as_str(), util::mid_tag(&mid));
        Ok(db::get_order(tx, oid)?.unwrap())
    })
}

pub fn revoke_order(db: &Db, scope: Scope, order_id: i64, actor: &str) -> Result<Order> {
    db.tx(|tx| {
        let o = db::get_order(tx, order_id)?.filter(|o| scope.allows(o.tenant_id)).ok_or_else(|| anyhow!("no order #{order_id}"))?;
        if o.revoked_at.is_some() {
            return Ok(o);
        }
        let t = now();
        tx.execute("UPDATE orders SET revoked_at=?1 WHERE id=?2", params![t, order_id])?;
        // reservations whose BPP was not issued yet are cancelled and released
        let mut stmt = tx.prepare("SELECT id FROM profiles WHERE order_id=?1 AND state=?2")?;
        let reserved: Vec<i64> = stmt.query_map(params![order_id, state::RESERVED], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        for pid in reserved {
            cancel_active_sessions_for_profile(tx, pid, "order revoked")?;
            tx.execute("UPDATE profiles SET state=?1, eid=NULL, updated_at=?2 WHERE id=?3", params![state::AVAILABLE, t, pid])?;
            tx.execute("UPDATE orders SET downloads = max(downloads - 1, 0) WHERE id=?1", [order_id])?;
            log_event(tx, Some(pid), Some(order_id), actor, "release", "reserved -> available (order revoked)")?;
        }
        // free profiles that were never handed out
        let freed = tx.execute("UPDATE profiles SET order_id=NULL, updated_at=?1 WHERE order_id=?2 AND state=?3", params![t, order_id, state::AVAILABLE])?;
        log_event(tx, None, Some(order_id), actor, "order-revoke", &format!("revoked; {freed} unused profile(s) released"))?;
        crate::smds::close_for_order(tx, order_id, "order revoked")?;
        Ok(db::get_order(tx, order_id)?.unwrap())
    })
}

/// Look up an order of `scope` by numeric id or matching ID.
pub fn find_order(c: &Connection, scope: Scope, key: &str) -> Result<Option<Order>> {
    let key = key.trim().trim_start_matches('#');
    if let Ok(id) = key.parse::<i64>() {
        if let Some(o) = db::get_order(c, id)?.filter(|o| scope.allows(o.tenant_id)) {
            return Ok(Some(o));
        }
    }
    Ok(db::get_order_by_mid(c, key)?.filter(|o| scope.allows(o.tenant_id)))
}

/// Resolve a profile list spec: comma separated ICCIDs, names, numeric ids
/// (`#12`), ICCID ranges `A..B` / `A-B` (inclusive, numerically) and name
/// prefixes `name*`.  Only matches available profiles for ranges/globs.
pub fn resolve_profile_spec(c: &Connection, scope: Scope, spec: &str) -> Result<Vec<i64>> {
    let tenant = scope.tenant();
    let mut out: Vec<i64> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |id: i64, out: &mut Vec<i64>| {
        if seen.insert(id) {
            out.push(id)
        }
    };
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(group) = item.strip_prefix("group:").map(str::trim) {
            // the available, unassigned profiles of a group
            let mut stmt = c.prepare(&format!("SELECT id FROM profiles WHERE state=?1 AND {UNASSIGNED} AND group_name=?3 AND (tenant_id = ?4 OR ?4 IS NULL) ORDER BY iccid"))?;
            let ids: Vec<i64> = stmt.query_map(params![state::AVAILABLE, now(), group, tenant], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
            if ids.is_empty() {
                bail!("no available profiles in group {group:?}");
            }
            for id in ids {
                push(id, &mut out);
            }
            continue;
        }
        if let Some(id) = item.strip_prefix('#').and_then(|s| s.parse::<i64>().ok()) {
            if db::get_profile(c, id)?.filter(|p| scope.allows(p.tenant_id)).is_none() {
                bail!("no profile #{id}");
            }
            push(id, &mut out);
            continue;
        }
        let range = item.split_once("..").or_else(|| {
            let (a, b) = item.split_once('-')?;
            (a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()) && a.len() >= 18).then_some((a, b))
        });
        if let Some((a, b)) = range {
            let (a, b) = (a.trim(), b.trim());
            let lo: u128 = a.parse().context("range start is not an ICCID")?;
            let hi: u128 = b.parse().context("range end is not an ICCID")?;
            let mut stmt = c.prepare(&format!("SELECT id, iccid FROM profiles WHERE state=?1 AND {UNASSIGNED} AND (tenant_id = ?3 OR ?3 IS NULL) ORDER BY iccid"))?;
            let rows = stmt.query_map(params![state::AVAILABLE, now(), tenant], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            let mut n = 0;
            for row in rows {
                let (id, iccid) = row?;
                if let Ok(v) = iccid.parse::<u128>() {
                    if v >= lo && v <= hi {
                        push(id, &mut out);
                        n += 1;
                    }
                }
            }
            if n == 0 {
                bail!("no available profiles in range {a}..{b}");
            }
            continue;
        }
        if let Some(prefix) = item.strip_suffix('*') {
            let mut stmt = c.prepare(&format!("SELECT id FROM profiles WHERE state=?1 AND {UNASSIGNED} AND (name LIKE ?3 ESCAPE '\\' OR iccid LIKE ?3 ESCAPE '\\') AND (tenant_id = ?4 OR ?4 IS NULL) ORDER BY name, iccid"))?;
            let pat = format!("{}%", prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
            let ids: Vec<i64> = stmt.query_map(params![state::AVAILABLE, now(), pat, tenant], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
            if ids.is_empty() {
                bail!("no available profiles matching {item}");
            }
            for id in ids {
                push(id, &mut out);
            }
            continue;
        }
        let id: Option<i64> = match db::get_profile_by_iccid(c, scope, item)? {
            Some(p) => Some(p.id),
            None => c.query_row("SELECT id FROM profiles WHERE name=?1 AND (tenant_id = ?2 OR ?2 IS NULL) ORDER BY id LIMIT 1", params![item, tenant], |r| r.get(0)).optional()?,
        };
        match id {
            Some(id) => push(id, &mut out),
            None => bail!("no profile with ICCID or name {item:?}"),
        }
    }
    Ok(out)
}

/// SQL condition (with `?2` = now): the profile is not held by a live order.
const UNASSIGNED: &str = "(order_id IS NULL OR order_id IN (SELECT id FROM orders WHERE revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at <= ?2)))";

/// The first `n` available profiles of the scope's tenant not in a live order.
pub fn pick_available(c: &Connection, scope: Scope, n: usize) -> Result<Vec<i64>> {
    let t = now();
    let mut stmt = c.prepare(
        "SELECT p.id FROM profiles p LEFT JOIN orders o ON o.id = p.order_id
         WHERE p.state = ?1 AND p.tenant_id = ?4 AND (p.order_id IS NULL OR o.revoked_at IS NOT NULL OR (o.expires_at IS NOT NULL AND o.expires_at <= ?2))
         ORDER BY p.iccid LIMIT ?3",
    )?;
    let ids: Vec<i64> = stmt.query_map(params![state::AVAILABLE, t, n as i64, scope.target()], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
    if ids.len() < n {
        bail!("only {} unassigned available profile(s), {n} requested", ids.len());
    }
    Ok(ids)
}

// ------------------------------------------------------- download sessions

/// BPPs sent for one binding before a result (PIR) arrives.
pub const MAX_BPPS_PER_BINDING: i64 = 10;

/// Profiles of an order that are still its stock, by position.
fn order_stock(c: &Connection, order_id: i64) -> Result<Vec<Profile>> {
    let cols = PROFILE_COLS.split(", ").map(|c| format!("p.{c}")).collect::<Vec<_>>().join(", ").replace("p.length(upp)", "length(p.upp)");
    let mut stmt = c.prepare(&format!(
        "SELECT {cols} FROM profiles p JOIN order_profiles op ON op.profile_id = p.id
         WHERE op.order_id = ?1 AND p.order_id = ?1 ORDER BY op.position"
    ))?;
    let v = stmt.query_map([order_id], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// Mark other active sessions of a profile as cancelled (e.g. superseded by a retry).
pub fn cancel_active_sessions_for_profile(c: &Connection, profile_id: i64, why: &str) -> Result<usize> {
    Ok(c.execute(
        "UPDATE sessions SET state=?1, smdp_ot_sk=NULL, error=?2, updated_at=?3 WHERE profile_id=?4 AND state IN (?5, ?6, ?7)",
        params![ss::CANCELLED, why, now(), profile_id, ss::INITIATED, ss::AUTHENTICATED, ss::BPP_SENT],
    )?)
}

/// Outcome of resolving an activation code.
#[derive(Debug, Clone)]
pub struct Reservation {
    pub order: Order,
    pub profile: Profile,
    pub retry: bool,
}

/// Order-level checks shared by explicit and default (empty matching ID) lookups.
fn check_order(order: &Order, eid: &str, cc_retries: i64, t: i64) -> std::result::Result<(), ApiError> {
    if order.revoked_at.is_some() {
        return Err(ApiError::matching_id_refused());
    }
    if order.expires_at.map(|e| e <= t).unwrap_or(false) {
        return Err(ApiError::order_expired());
    }
    if let Some(b) = &order.bound_eid {
        if !b.eq_ignore_ascii_case(eid) {
            return Err(ApiError::eid_refused());
        }
    }
    if order.cc_required && order.cc_failures >= cc_retries {
        return Err(ApiError::new("8.2.7", "6.4", "Maximum number of retries exceeded"));
    }
    Ok(())
}

/// Which profile of an order a download by `eid` gets: `(profile, retry)`.
///
/// A `downloaded` profile (BPP issued, no PIR yet) is never treated as free:
/// it may be installed.  The same EID may get it again (retry); for bundles
/// only after all available profiles were handed out (recovery of a lost BPP).
fn pick_profile(order: &Order, stock: &[Profile], eid: &str) -> std::result::Result<(Profile, bool), ApiError> {
    let mine = |p: &&Profile| p.eid.as_deref().map(|e| e.eq_ignore_ascii_case(eid)).unwrap_or(false);
    let unfinished = |p: &&Profile| (p.state == state::RESERVED || p.state == state::DOWNLOADED) && mine(p);
    let new_ok = |p: &Profile| -> std::result::Result<(Profile, bool), ApiError> {
        if let Some(m) = order.max_downloads {
            if order.downloads >= m {
                return Err(ApiError::max_downloads());
            }
        }
        Ok((p.clone(), false))
    };
    match order.kind.as_str() {
        "single" => {
            let p = stock.first().ok_or_else(|| ApiError::no_profile_available("order has no profile"))?;
            if unfinished(&p) {
                Ok((p.clone(), true))
            } else if p.state == state::AVAILABLE {
                new_ok(p)
            } else if state::ON_EUICC.contains(&p.state.as_str()) && mine(&p) {
                Err(ApiError::no_profile_available("profile is already installed on this eUICC"))
            } else {
                Err(ApiError::no_profile_available("profile is not available"))
            }
        }
        "pool" => {
            if let Some(p) = stock.iter().find(unfinished) {
                Ok((p.clone(), true))
            } else if let Some(p) = stock.iter().find(|p| p.state == state::AVAILABLE) {
                new_ok(p)
            } else {
                Err(ApiError::no_profile_available("no profile left in this pool"))
            }
        }
        "bundle" => {
            let available = stock.iter().find(|p| p.state == state::AVAILABLE);
            let capped = order.max_downloads.map(|m| order.downloads >= m).unwrap_or(false);
            if let Some(p) = stock.iter().find(|p| p.state == state::RESERVED && mine(p)) {
                Ok((p.clone(), true))
            } else if let (Some(p), false) = (available, capped) {
                Ok((p.clone(), false))
            } else if let Some(p) = stock.iter().find(|p| p.state == state::DOWNLOADED && mine(p)) {
                // recovery of a delivered but unconfirmed profile (consumes nothing)
                Ok((p.clone(), true))
            } else if available.is_some() {
                Err(ApiError::max_downloads())
            } else {
                Err(ApiError::no_profile_available("all profiles of this bundle were delivered"))
            }
        }
        _ => Err(ApiError::internal()),
    }
}

/// Find the order for `matching_id` (or a pending order for the EID when
/// empty and enabled), apply all checks and reserve a profile for `eid`.
/// Runs inside the caller's transaction.
/// `default_tenant`: with the portal, a default lookup only serves orders of
/// this tenant (the platform operator's): any tenant can bind an order to any EID.
/// `pushes`: the SM-DS is enabled (an empty matching ID may name a push).
#[allow(clippy::too_many_arguments)]
pub fn resolve_and_reserve(c: &Connection, eid: &str, matching_id: Option<&str>, default_lookup: bool, pushes: bool, default_tenant: Option<i64>, cc_retries: i64, tid: &str) -> std::result::Result<Reservation, ApiError> {
    let t = now();
    let (order, (profile, retry)) = match matching_id.filter(|m| !m.is_empty()) {
        Some(mid) => {
            let order = db::get_order_by_mid(c, mid)?.ok_or_else(ApiError::matching_id_refused)?;
            check_order(&order, eid, cc_retries, t)?;
            let stock = order_stock(c, order.id)?;
            let pick = pick_profile(&order, &stock, eid)?;
            tenancy::check_download_allowed(c, order.tenant_id, !pick.1)?;
            (order, pick)
        }
        None => {
            // what was pushed to this EID through the SM-DS (an LPA that keeps
            // only the SM-DP+ address of the event sends no matching ID): only
            // when that is unambiguous, and nothing else in its place; else,
            // if enabled, the orders bound to it
            let pushed = if pushes { crate::smds::pushed_orders(c, eid)? } else { Vec::new() };
            let orders: Vec<Order> = match pushed.as_slice() {
                [] if !default_lookup => return Err(ApiError::matching_id_refused()),
                [] => {
                    let mut stmt = c.prepare(&format!("SELECT {ORDER_COLS} FROM orders WHERE bound_eid = ?1 AND (tenant_id = ?2 OR ?2 IS NULL) ORDER BY id"))?;
                    let v: Vec<Order> = stmt.query_map(params![eid, default_tenant], Order::from_row)?.collect::<crate::sql::Result<_>>()?;
                    v
                }
                [one] => db::get_order(c, *one)?.into_iter().collect(),
                _ => return Err(ApiError::new("8.2.6", "3.8", "Several profiles are pushed to this eUICC: download with the event ID as matching ID")),
            };
            let mut found = None;
            for o in orders {
                if check_order(&o, eid, cc_retries, t).is_err() {
                    continue;
                }
                if let Ok(pick) = pick_profile(&o, &order_stock(c, o.id)?, eid) {
                    if tenancy::check_download_allowed(c, o.tenant_id, !pick.1).is_err() {
                        continue;
                    }
                    found = Some((o, pick));
                    break;
                }
            }
            found.ok_or_else(ApiError::matching_id_refused)?
        }
    };
    if !retry {
        c.execute("UPDATE orders SET downloads = downloads + 1 WHERE id=?1", [order.id])?;
    }
    if order.kind == "bundle" && order.bound_eid.is_none() {
        // provisional until a BPP is issued: undone if this reservation is released
        c.execute("UPDATE orders SET bound_eid=?1, bind_provisional=1 WHERE id=?2", params![eid, order.id])?;
        log_event(c, None, Some(order.id), "es9p", "order-bind", &format!("bundle bound to EID {eid} (provisional until the first BPP)"))?;
    }
    if retry && profile.state == state::DOWNLOADED {
        // BPPs already sent for this unresolved binding: a few retries, not unlimited
        let sent: i64 = c.query_row(
            "SELECT coalesce(sum(bpp_count), 0) FROM sessions WHERE profile_id=?1 AND binding_gen=?2",
            params![profile.id, profile.binding_gen],
            |r| r.get(0),
        )?;
        if sent >= MAX_BPPS_PER_BINDING {
            log_event(c, Some(profile.id), Some(order.id), "es9p", "warning", &format!("retry by EID {eid} refused: {sent} BPPs already sent for this binding without a result"))?;
            return Err(ApiError::matching_id_refused());
        }
    }
    let superseded = cancel_active_sessions_for_profile(c, profile.id, &format!("superseded by {tid}"))?;
    // a profile whose BPP was already issued stays `downloaded` on a retry
    let new_state = if profile.state == state::DOWNLOADED { state::DOWNLOADED } else { state::RESERVED };
    c.execute("UPDATE profiles SET state=?1, eid=?2, updated_at=?3 WHERE id=?4", params![new_state, eid, t, profile.id])?;
    log_event(
        c,
        Some(profile.id),
        Some(order.id),
        "es9p",
        "reserve",
        &format!("{} -> {new_state} for EID {eid} (session {tid}{}{})", profile.state, if retry { ", retry" } else { "" }, if superseded > 0 { ", previous session superseded" } else { "" }),
    )?;
    let order = db::get_order(c, order.id)?.unwrap();
    let profile = db::get_profile(c, profile.id)?.unwrap();
    Ok(Reservation { order, profile, retry })
}

/// Put a `reserved` profile (BPP never issued for this binding) back to
/// `available` after its session was cancelled or expired, and roll back the
/// order's download counter.  Profiles in `downloaded` are never released
/// automatically: the eUICC may have installed them.  Only acts if `tid` is
/// the profile's current session.
pub fn release_profile(c: &Connection, profile_id: i64, tid: &str, session_eid: Option<&str>, order_id: Option<i64>, why: &str, actor: &str) -> Result<bool> {
    let Some(p) = db::get_profile(c, profile_id)? else { return Ok(false) };
    if p.state == state::DOWNLOADED && p.eid.as_deref() == session_eid {
        log_event(c, Some(p.id), order_id, actor, "warning", &format!("{why}: BPP was already issued, profile kept downloaded (it may be installed; a PIR or an admin decides)"))?;
        return Ok(false);
    }
    if p.state != state::RESERVED || p.eid.as_deref() != session_eid {
        return Ok(false);
    }
    let others: i64 = c.query_row(
        "SELECT count(*) FROM sessions WHERE profile_id=?1 AND transaction_id<>?2 AND state IN (?3, ?4, ?5)",
        params![p.id, tid, ss::INITIATED, ss::AUTHENTICATED, ss::BPP_SENT],
        |r| r.get(0),
    )?;
    if others > 0 {
        return Ok(false);
    }
    c.execute("UPDATE profiles SET state=?1, eid=NULL, updated_at=?2 WHERE id=?3", params![state::AVAILABLE, now(), p.id])?;
    if let Some(oid) = order_id {
        c.execute("UPDATE orders SET downloads = max(downloads - 1, 0) WHERE id=?1", [oid])?;
        undo_provisional_binding(c, oid, actor)?;
    }
    log_event(c, Some(p.id), order_id, actor, "release", &format!("{} -> available ({why})", p.state))?;
    Ok(true)
}

/// Undo a bundle's first-download binding if nothing was delivered under it.
fn undo_provisional_binding(c: &Connection, order_id: i64, actor: &str) -> Result<()> {
    let provisional: i64 = c.query_row("SELECT bind_provisional FROM orders WHERE id=?1", [order_id], |r| r.get(0))?;
    if provisional == 0 {
        return Ok(());
    }
    let busy: i64 = c.query_row(
        "SELECT count(*) FROM profiles p JOIN order_profiles op ON op.profile_id=p.id WHERE op.order_id=?1 AND p.state<>'available'",
        [order_id],
        |r| r.get(0),
    )?;
    if busy == 0 {
        c.execute("UPDATE orders SET bound_eid=NULL, bind_provisional=0 WHERE id=?1", [order_id])?;
        log_event(c, None, Some(order_id), actor, "order-unbind", "provisional bundle binding undone: nothing was delivered")?;
    }
    Ok(())
}

/// A BPP was issued under the order: a provisional bundle binding becomes final.
/// An installation through the order: its push (if any) has done its job
/// once the order has nothing more to serve.
fn end_push(c: &Connection, order_id: Option<i64>) -> Result<()> {
    if crate::smds::end_if_done(c, order_id, "installed")? > 0 {
        log_event(c, None, order_id, "notification", "push-done", "installed: the SM-DS no longer announces it")?;
    }
    Ok(())
}

pub fn finalize_binding(c: &Connection, order_id: i64) -> Result<()> {
    c.execute("UPDATE orders SET bind_provisional=0 WHERE id=?1 AND bind_provisional=1", [order_id])?;
    Ok(())
}

/// Expire sessions older than `timeout` seconds; release reserved profiles
/// and wipe ephemeral keys.  Returns the number of sessions expired.
pub fn expire_sessions(db: &Db, timeout: i64) -> Result<usize> {
    let cutoff = now() - timeout;
    db.tx(|tx| {
        let mut stmt = tx.prepare(&format!(
            "SELECT {} FROM sessions WHERE state IN (?1, ?2, ?3) AND updated_at < ?4",
            db::SESSION_COLS
        ))?;
        let list: Vec<db::Session> = stmt
            .query_map(params![ss::INITIATED, ss::AUTHENTICATED, ss::BPP_SENT, cutoff], db::Session::from_row)?
            .collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        for s in &list {
            tx.execute(
                "UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2, error=coalesce(error, 'expired') WHERE transaction_id=?3",
                params![ss::EXPIRED, now(), s.transaction_id],
            )?;
            if let Some(pid) = s.profile_id {
                release_profile(tx, pid, &s.transaction_id, s.eid.as_deref(), s.order_id, &format!("session {} expired", s.transaction_id), "system")?;
            }
        }
        if !list.is_empty() {
            tracing::info!("expired {} session(s)", list.len());
        }
        Ok(list.len())
    })
}

/// Bound the storage that unauthenticated ES9+ traffic can consume: drop
/// never-authenticated sessions after a day, all finished sessions after
/// `retention_days`, and keep at most `max_unverified` unverified notifications.
pub fn prune(db: &Db, retention_days: i64, max_unverified: i64) -> Result<(usize, usize)> {
    prune_with(db, &crate::config::LimitsConfig { session_retention_days: retention_days, max_unverified_notifications: max_unverified, ..Default::default() })
}

/// [`prune`] with all retention limits, including the ES9+ request log.
pub fn prune_with(db: &Db, l: &crate::config::LimitsConfig) -> Result<(usize, usize)> {
    let (retention_days, max_unverified) = (l.session_retention_days, l.max_unverified_notifications);
    let t = now();
    db.tx(|tx| {
        let terminal = "state IN ('completed','cancelled','failed','expired')";
        let mut n = tx.execute(&format!("DELETE FROM sessions WHERE {terminal} AND euicc_cert IS NULL AND updated_at < ?1"), [t - 86400])?;
        // keep sessions whose BPP is still unresolved (the profile is `downloaded`
        // for that eUICC): a late PIR is verified with their eUICC certificate
        n += tx.execute(
            &format!(
                "DELETE FROM sessions WHERE {terminal} AND updated_at < ?1 AND NOT (euicc_otpk IS NOT NULL AND profile_id IN (SELECT id FROM profiles WHERE state='downloaded' AND eid=sessions.eid))"
            ),
            [t - retention_days * 86400],
        )?;
        // (the subqueries are named derived tables: MySQL takes no LIMIT in
        // IN, nor the deleted table in a subquery)
        let mut m = tx.execute(
            "DELETE FROM notifications WHERE signature_ok = 0 AND id NOT IN (SELECT id FROM (SELECT id FROM notifications WHERE signature_ok = 0 ORDER BY id DESC LIMIT ?1) AS kept)",
            [max_unverified],
        )?;
        // per tenant: the newest `max_notifications_per_tenant` (the per-(eUICC,
        // ICCID) watermark keeps replays of dropped ones from applying)
        m += tx.execute(
            "DELETE FROM notifications WHERE id IN (SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY tenant_id ORDER BY id DESC) AS rn FROM notifications WHERE tenant_id IS NOT NULL) AS ranked WHERE rn > ?1)",
            [l.max_notifications_per_tenant],
        )?;
        // verified ones no tenant owns (unknown, unbound or ambiguous ICCIDs):
        // the same bound, and not kept longer than the sessions
        m += tx.execute(
            "DELETE FROM notifications WHERE tenant_id IS NULL AND signature_ok = 1 AND (received_at < ?2 OR id NOT IN (SELECT id FROM (SELECT id FROM notifications WHERE tenant_id IS NULL AND signature_ok = 1 ORDER BY id DESC LIMIT ?1) AS kept))",
            params![max_unverified, t - retention_days * 86400],
        )?;
        // portal: expired logins and one-time tokens, delivered or abandoned e-mails
        tx.execute("DELETE FROM user_sessions WHERE expires_at < ?1", [t])?;
        crate::accounts::prune_abandoned_signups(tx)?;
        // the quota only needs the current month; a year of history is kept
        tx.execute("DELETE FROM deliveries WHERE month < ?1", [crate::tenancy::month_start(t - 400 * 86400)])?;
        tx.execute("DELETE FROM email_tokens WHERE expires_at < ?1", [t - 30 * 86400])?;
        tx.execute("DELETE FROM outbox WHERE (sent_at IS NOT NULL AND sent_at < ?1) OR (sent_at IS NULL AND created_at < ?2)", [t - retention_days * 86400, t - 30 * 86400])?;
        let mut r = tx.execute("DELETE FROM es9p_requests WHERE at < ?1", [t - l.request_log_retention_days * 86400])?;
        r += tx.execute(
            "DELETE FROM es9p_requests WHERE id <= (SELECT id FROM (SELECT id FROM es9p_requests ORDER BY id DESC LIMIT 1 OFFSET ?1) AS cut)",
            [l.max_request_log_rows],
        )?;
        if n + m + r > 0 {
            tracing::info!("pruned {n} old session(s), {m} unverified notification(s), {r} request log row(s)");
        }
        Ok((n, m))
    })
}

// ----------------------------------------------------------- notifications

/// Which profile a notification about `iccid` from `eid` concerns.
#[derive(Debug, Clone, Default)]
pub struct NotificationTarget {
    pub profile: Option<Profile>,
    /// The profile is bound to the sending eUICC: the notification is
    /// attributed to (and visible by) its tenant, and may be applied.
    pub bound: bool,
    /// Several tenants hold the ICCID and none of their copies is bound to the eUICC.
    pub ambiguous: bool,
}

/// Several tenants may hold the same ICCID, but one eUICC holds it at most
/// once: the profile bound to that eUICC wins.  Otherwise, an ICCID unique on
/// the platform names its profile only for the platform's reconciliation
/// (`bound = false`: no tenant sees another eUICC's notifications).
pub fn notification_profile(c: &Connection, iccid: &str, eid: Option<&str>) -> Result<NotificationTarget> {
    if let Some(e) = eid {
        let e = e.to_ascii_uppercase();
        // one eUICC holds an ICCID once.  Several copies bound to it happen when
        // another tenant's copy was offered to the same eUICC (a failed duplicate
        // install, a reservation): only a copy whose BPP was delivered can be the
        // installed one (a retired copy keeps its binding: it may still be on the
        // eUICC).  Among all bindings, exactly one such copy gets the
        // notification; two or more: nobody does.
        // tiers: installed (confirmed on the eUICC), then delivered but
        // unconfirmed (downloaded, or retired with the binding kept)
        for states in ["'installed','enabled','disabled'", "'downloaded','retired'"] {
            let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE iccid=?1 AND eid=?2 AND state IN ({states}) ORDER BY id LIMIT 2"))?;
            let mut tier: Vec<Profile> = stmt.query_map(params![iccid, e], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
            match tier.len() {
                1 if states.starts_with("'installed'") => {
                    // another copy delivered to this eUICC and not resolved yet: it may
                    // have replaced the confirmed one (whose delete is still on its way)
                    let unresolved: i64 = c.query_row(
                        "SELECT count(*) FROM profiles WHERE iccid=?1 AND eid=?2 AND id<>?3 AND (state='downloaded' OR (state='retired' AND binding_confirmed=0))",
                        params![iccid, e, tier[0].id],
                        |r| r.get(0),
                    )?;
                    if unresolved > 0 {
                        return Ok(NotificationTarget { profile: None, bound: false, ambiguous: true });
                    }
                    return Ok(NotificationTarget { profile: tier.pop(), bound: true, ambiguous: false });
                }
                1 => return Ok(NotificationTarget { profile: tier.pop(), bound: true, ambiguous: false }),
                2 => return Ok(NotificationTarget { profile: None, bound: false, ambiguous: true }),
                _ => {}
            }
        }
        // no delivered copy: a single reservation (flagged as not downloaded) or a
        // failed duplicate install (kept for the record, platform-only)
        let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE iccid=?1 AND eid=?2 ORDER BY id LIMIT 2"))?;
        let mut others: Vec<Profile> = stmt.query_map(params![iccid, e], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
        match others.len() {
            1 if others[0].state == state::FAILED => return Ok(NotificationTarget { profile: others.pop(), bound: false, ambiguous: false }),
            1 => return Ok(NotificationTarget { profile: others.pop(), bound: true, ambiguous: false }),
            2 => return Ok(NotificationTarget { profile: None, bound: false, ambiguous: true }),
            _ => {}
        }
    }
    let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE iccid=?1 LIMIT 2"))?;
    let mut rows: Vec<Profile> = stmt.query_map([iccid], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
    if rows.len() > 1 {
        return Ok(NotificationTarget { profile: None, bound: false, ambiguous: true });
    }
    Ok(NotificationTarget { profile: rows.pop(), bound: false, ambiguous: false })
}

/// The newest sequence number applied for an ICCID on an eUICC, whatever
/// profile row (binding) it went to.
pub fn pair_watermark(c: &Connection, eid: &str, iccid: &str) -> Result<Option<i64>> {
    Ok(c.query_row("SELECT last_seq FROM notification_seq WHERE eid=?1 AND iccid=?2", params![eid.to_ascii_uppercase(), iccid], |r| r.get(0)).optional()?)
}

/// Whether the eUICC has a history for the profile's ICCID from before the
/// profile's current binding: a notification applied for it, or a BPP of
/// another copy (or of an earlier binding of this one) sent to it.  Until
/// the current binding's installation is confirmed, lifecycle notifications
/// for the ICCID from that eUICC may belong to that history.
pub fn earlier_history(c: &Connection, eid: &str, p: &Profile) -> Result<bool> {
    if pair_watermark(c, eid, &p.iccid)?.is_some() {
        return Ok(true);
    }
    let n: i64 = c.query_row(
        "SELECT count(*) FROM sessions s JOIN profiles q ON q.id = s.profile_id
         WHERE upper(s.eid) = upper(?1) AND q.iccid = ?2 AND s.euicc_otpk IS NOT NULL
           AND (s.profile_id <> ?3 OR coalesce(s.binding_gen, -1) <> ?4)",
        params![eid, p.iccid, p.id, p.binding_gen],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

/// A confirmed installation of `p` on `eid` (PIR success, `seq`): an eUICC
/// holds an ICCID once, so any other copy still bound to that eUICC is no
/// longer on it (its delete notification may come later, or never).
fn supersede_other_copies(c: &Connection, p: &Profile, eid: &str, seq: i64) -> Result<()> {
    let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE iccid=?1 AND upper(eid)=upper(?2) AND id<>?3"))?;
    let others: Vec<Profile> = stmt.query_map(params![p.iccid, eid, p.id], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
    drop(stmt);
    let t = now();
    for o in others {
        // a later change of that copy than this installation: left to reconciliation
        if is_stale(&o, eid, seq) {
            continue;
        }
        // only copies confirmed on the card: an unconfirmed one (downloaded,
        // retired while downloaded, failed) is settled by its own PIR
        if o.state == state::RETIRED && o.binding_confirmed {
            c.execute("UPDATE profiles SET eid=NULL, updated_at=?1 WHERE id=?2", params![t, o.id])?;
            log_event(c, Some(o.id), o.order_id, "notification", "superseded", &format!("retired copy: a later installation of this ICCID on EID {eid} was confirmed, so it is no longer there (binding ended)"))?;
            continue;
        }
        if !matches!(o.state.as_str(), state::INSTALLED | state::ENABLED | state::DISABLED) {
            continue;
        }
        c.execute("UPDATE profiles SET state=?1, eid=NULL, updated_at=?2 WHERE id=?3", params![state::DELETED, t, o.id])?;
        log_event(c, Some(o.id), o.order_id, "notification", "superseded", &format!("{} -> deleted: a later installation of this ICCID on EID {eid} was confirmed, so this copy is no longer there", o.state))?;
    }
    Ok(())
}

/// Record that the profile's current binding is confirmed on its eUICC
/// (after any change of its eUICC: the binding trigger clears the flag).
pub fn confirm_binding(c: &Connection, profile_id: i64) -> Result<()> {
    c.execute("UPDATE profiles SET binding_confirmed=1 WHERE id=?1 AND eid IS NOT NULL", [profile_id])?;
    Ok(())
}

pub fn bump_pair_watermark(c: &Connection, eid: &str, iccid: &str, seq: i64) -> Result<()> {
    c.execute(
        "INSERT INTO notification_seq(eid, iccid, last_seq) VALUES (?1, ?2, ?3) ON CONFLICT(eid, iccid) DO UPDATE SET last_seq = max(notification_seq.last_seq, excluded.last_seq)",
        params![eid.to_ascii_uppercase(), iccid, seq],
    )?;
    Ok(())
}

/// Whether a notification with `seq` from `eid` is older than the last one
/// applied to the profile (eUICC sequence numbers only grow).
fn is_stale(p: &Profile, eid: &str, seq: i64) -> bool {
    matches!((&p.last_seq_eid, p.last_seq), (Some(e), Some(last)) if e.eq_ignore_ascii_case(eid) && seq <= last)
}

fn record_seq(c: &Connection, p: &Profile, eid: &str, seq: i64) -> Result<()> {
    c.execute("UPDATE profiles SET last_seq=?1, last_seq_eid=?2 WHERE id=?3", params![seq, eid, p.id])?;
    Ok(())
}

/// Apply a verified PIR to the profile and session.  Only acts on the
/// binding the session created: if the profile has since been bound to
/// another eUICC (or recycled), the PIR is recorded and flagged instead.
pub fn apply_pir(c: &Connection, s: &db::Session, iccid: Option<&str>, seq: i64, success: bool, error_reason: Option<i64>, result_text: &str) -> Result<Vec<String>> {
    let mut flags = Vec::new();
    let Some(pid) = s.profile_id else {
        flags.push("no_profile".into());
        return Ok(flags);
    };
    let Some(eid) = s.eid.as_deref() else {
        flags.push("no_profile".into());
        return Ok(flags);
    };
    let p = db::get_profile(c, pid)?.ok_or_else(|| anyhow!("session profile vanished"))?;
    if let Some(i) = iccid {
        if i != p.iccid {
            flags.push("iccid_mismatch".into());
            log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR for session {} names ICCID {i}, session profile is {}", s.transaction_id, p.iccid))?;
            return Ok(flags);
        }
    }
    if p.eid.as_deref().map(|e| !e.eq_ignore_ascii_case(eid)).unwrap_or(true) {
        flags.push("binding_changed".into());
        log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR ({result_text}) from EID {eid} for session {}, but the profile is now {} on {}: not applied, reconcile manually", s.transaction_id, p.state, p.eid.as_deref().unwrap_or("no eUICC")))?;
        return Ok(flags);
    }
    if s.binding_gen != Some(p.binding_gen) {
        // an earlier binding of this profile (bound to this eUICC again since)
        flags.push("binding_changed".into());
        log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR ({result_text}) from EID {eid} for session {} of an earlier binding of this profile: not applied", s.transaction_id))?;
        return Ok(flags);
    }
    if s.euicc_otpk.is_none() {
        // no BPP was ever issued in this session: nothing can have been installed
        flags.push("no_bpp".into());
        log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR ({result_text}) for session {} which never received a BPP: not applied", s.transaction_id))?;
        return Ok(flags);
    }
    // a success PIR reports an installation that did happen: it may override a
    // later failure of a retry (e.g. "ICCID already exists"), but never a later
    // lifecycle change (enable/disable/delete)
    let success_over_failure = success && matches!(p.state.as_str(), state::DOWNLOADED | state::RESERVED | state::FAILED);
    if is_stale(&p, eid, seq) && !success_over_failure {
        flags.push("stale".into());
        log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR seq {seq} from EID {eid} is older than the last applied notification (seq {}): not applied", p.last_seq.unwrap_or(0)))?;
        return Ok(flags);
    }
    let t = now();
    // an installation older than a later change of this ICCID on this eUICC
    // applied to another copy (or another binding): it happened, but this copy
    // is no longer there
    let pair_w = pair_watermark(c, eid, &p.iccid)?.unwrap_or(0);
    let own_w = match (&p.last_seq_eid, p.last_seq) {
        (Some(e), Some(l)) if e.eq_ignore_ascii_case(eid) => l,
        _ => 0,
    };
    if success && seq < pair_w && own_w < pair_w {
        flags.push("historical".into());
        c.execute("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2 WHERE transaction_id=?3", params![ss::COMPLETED, t, s.transaction_id])?;
        if p.state == state::FAILED {
            if let Some(oid) = s.order_id {
                c.execute("UPDATE orders SET downloads = downloads + 1 WHERE id=?1", [oid])?;
            }
        }
        if matches!(p.state.as_str(), state::DOWNLOADED | state::RESERVED | state::FAILED) {
            c.execute("UPDATE profiles SET state=?1, eid=NULL, updated_at=?2 WHERE id=?3", params![state::DELETED, t, p.id])?;
        } else if p.state == state::RETIRED {
            c.execute("UPDATE profiles SET eid=NULL, updated_at=?1 WHERE id=?2", params![t, p.id])?;
        }
        log_event(c, Some(p.id), s.order_id, "notification", "installed", &format!("installed on EID {eid} (PIR seq {seq}), but a later change of this ICCID on that eUICC is known: no longer there"))?;
        end_push(c, s.order_id)?;
        return Ok(flags);
    }
    if p.state == state::RETIRED {
        flags.push("retired".into());
        let mut ended = false;
        if success {
            c.execute("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2 WHERE transaction_id=?3", params![ss::COMPLETED, t, s.transaction_id])?;
            confirm_binding(c, p.id)?;
            supersede_other_copies(c, &p, eid, seq)?;
            bump_pair_watermark(c, eid, &p.iccid, seq)?;
            end_push(c, s.order_id)?;
        }
        if !success {
            c.execute("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2, error=?3 WHERE transaction_id=?4", params![ss::FAILED, t, result_text, s.transaction_id])?;
            // the binding (kept when the profile was retired while downloaded) ends
            // only if nothing else may have installed it: no other BPP to this
            // eUICC that is not known to have failed, no success PIR from it
            // (of this binding only)
            let others: i64 = c.query_row(
                "SELECT (SELECT count(*) FROM sessions WHERE profile_id=?1 AND eid=?2 AND transaction_id<>?3 AND euicc_otpk IS NOT NULL AND state<>?4
                         AND (binding_gen=?5 OR (binding_gen=-1 AND state<>?6)))
                      + (SELECT count(*) FROM notifications WHERE profile_id=?1 AND eid=?2 AND kind='pir' AND signature_ok=1 AND final_result='success'
                         AND transaction_id IN (SELECT transaction_id FROM sessions WHERE profile_id=?1 AND binding_gen=?5))",
                params![p.id, eid, s.transaction_id, ss::FAILED, p.binding_gen, ss::COMPLETED],
                |r| r.get(0),
            )?;
            if others == 0 {
                c.execute("UPDATE profiles SET eid=NULL, updated_at=?1 WHERE id=?2 AND eid=?3", params![t, p.id, eid])?;
                ended = true;
            }
        }
        if success {
            record_seq(c, &p, eid, seq)?;
        }
        log_event(c, Some(p.id), s.order_id, "notification", "pir", &format!("{result_text} on EID {eid} (profile is retired; state kept{})", if ended { ", binding ended" } else { "" }))?;
        return Ok(flags);
    }
    if success {
        if p.state == state::FAILED {
            // an earlier attempt did install it; the failure was a duplicate of it
            if let Some(oid) = s.order_id {
                c.execute("UPDATE orders SET downloads = downloads + 1 WHERE id=?1", [oid])?;
            }
        } else if p.state != state::DOWNLOADED && p.state != state::RESERVED {
            flags.push("out_of_order".into());
            log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR success while profile was {}", p.state))?;
        }
        c.execute("UPDATE profiles SET state=?1, eid=?2, updated_at=?3 WHERE id=?4", params![state::INSTALLED, eid, t, p.id])?;
        c.execute("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2 WHERE transaction_id=?3", params![ss::COMPLETED, t, s.transaction_id])?;
        confirm_binding(c, p.id)?;
        supersede_other_copies(c, &p, eid, seq)?;
        bump_pair_watermark(c, eid, &p.iccid, seq)?;
        log_event(c, Some(p.id), s.order_id, "notification", "installed", &format!("{} -> installed on EID {eid} (PIR success)", p.state))?;
        end_push(c, s.order_id)?;
    } else {
        let dup = error_reason == Some(rsp_asn1::ERROR_REASON_ICCID_ALREADY_EXISTS);
        c.execute("UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2, error=?3 WHERE transaction_id=?4", params![ss::FAILED, t, result_text, s.transaction_id])?;
        // an error PIR resolves only its own BPP issuance: if any other BPP of
        // this profile was issued to this eUICC and is not known to have failed
        // (earlier or later attempt, whatever its session state now), that one
        // may have been installed, so the profile stays bound
        let others: i64 = c.query_row(
            "SELECT count(*) FROM sessions WHERE profile_id=?1 AND eid=?2 AND transaction_id<>?3 AND euicc_otpk IS NOT NULL AND state<>?4
               AND (binding_gen=?5 OR (binding_gen=-1 AND state<>?6))",
            params![p.id, eid, s.transaction_id, ss::FAILED, p.binding_gen, ss::COMPLETED],
            |r| r.get(0),
        )?;
        if others > 0 && (p.state == state::RESERVED || p.state == state::DOWNLOADED) {
            flags.push("superseded".into());
            log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR error ({result_text}) of session {} not applied: another BPP of this profile was issued to EID {eid} and is unresolved", s.transaction_id))?;
            // not applied: must not move the watermark (an older success PIR may still come)
            return Ok(flags);
        }
        if p.state == state::RESERVED || p.state == state::DOWNLOADED {
            if dup {
                // the eUICC already has this ICCID: never hand it to someone else
                c.execute("UPDATE profiles SET state=?1, eid=?2, updated_at=?3 WHERE id=?4", params![state::FAILED, eid, t, p.id])?;
                log_event(c, Some(p.id), s.order_id, "notification", "install-failed", &format!("{} -> failed: {result_text}; the ICCID is probably installed on EID {eid} already — check and set the state manually", p.state))?;
            } else {
                c.execute("UPDATE profiles SET state=?1, eid=NULL, updated_at=?2 WHERE id=?3", params![state::AVAILABLE, t, p.id])?;
                log_event(c, Some(p.id), s.order_id, "notification", "install-failed", &format!("{} -> available: {result_text}", p.state))?;
            }
            if let Some(oid) = s.order_id {
                c.execute("UPDATE orders SET downloads = max(downloads - 1, 0) WHERE id=?1", [oid])?;
            }
        } else {
            flags.push("out_of_order".into());
            log_event(c, Some(p.id), s.order_id, "notification", "warning", &format!("PIR error ({result_text}) while profile was {}; state kept", p.state))?;
            // the installed copy did not change: its watermark stays
            return Ok(flags);
        }
    }
    if p.last_seq.map(|l| seq > l).unwrap_or(true) || p.last_seq_eid.as_deref() != Some(eid) {
        record_seq(c, &p, eid, seq)?;
    }
    Ok(flags)
}

/// Apply a verified enable/disable/delete (or install) notification from `eid`.
/// Out-of-order operations are applied (notifications are the truth), but a
/// notification from another eUICC than the one the profile is bound to, or
/// one older than the last applied, is recorded and flagged only.
pub fn apply_other(c: &Connection, eid: &str, p: &Profile, op: &str, seq: i64) -> Result<Vec<String>> {
    let mut flags = Vec::new();
    let (new_state, expected): (&str, &[&str]) = match op {
        "enable" => (state::ENABLED, &[state::INSTALLED, state::DISABLED]),
        "disable" => (state::DISABLED, &[state::ENABLED]),
        "delete" => (state::DELETED, &[state::INSTALLED, state::DISABLED, state::ENABLED]),
        "install" => (state::INSTALLED, &[state::DOWNLOADED, state::RESERVED]),
        _ => {
            flags.push("unknown_operation".into());
            return Ok(flags);
        }
    };
    match &p.eid {
        Some(cur) if !cur.eq_ignore_ascii_case(eid) => {
            flags.push("eid_conflict".into());
            log_event(c, Some(p.id), p.order_id, "notification", "warning", &format!("{op} (seq {seq}) from EID {eid}, but the profile is {} on EID {cur}: not applied, reconcile manually", p.state))?;
            return Ok(flags);
        }
        Some(_) => {}
        None => {
            // never handed to this eUICC by us (available, deleted, recycled, or
            // imported without a binding): any test eUICC can sign notifications,
            // so they must not move unbound inventory
            flags.push("unbound".into());
            log_event(c, Some(p.id), p.order_id, "notification", "warning", &format!("{op} (seq {seq}) from EID {eid} for a profile not bound to any eUICC ({}): not applied", p.state))?;
            return Ok(flags);
        }
    }
    if p.state == state::RESERVED {
        flags.push("not_downloaded".into());
        // (not this copy's: platform-only, like the notification)
        db::log_platform_event(c, Some(p.id), "notification", "warning", &format!("{op} (seq {seq}) from EID {eid} for a profile whose BPP was never issued: not applied"))?;
        return Ok(flags);
    }
    if is_stale(p, eid, seq) {
        flags.push("stale".into());
        // (may belong to an earlier binding: not shown to the profile's tenant)
        db::log_platform_event(c, Some(p.id), "notification", "warning", &format!("{op} seq {seq} from EID {eid} is older than the last applied notification (seq {}): not applied", p.last_seq.unwrap_or(0)))?;
        return Ok(flags);
    }
    if p.state == state::RETIRED {
        flags.push("retired".into());
        record_seq(c, p, eid, seq)?;
        if op != "delete" {
            confirm_binding(c, p.id)?;
            end_push(c, p.order_id)?;
        }
        if op == "delete" {
            // gone from the eUICC: the binding ends (the profile stays retired)
            c.execute("UPDATE profiles SET eid=NULL, updated_at=?1 WHERE id=?2", params![now(), p.id])?;
        }
        log_event(c, Some(p.id), p.order_id, "notification", op, &format!("{op} on EID {eid} (seq {seq}); profile is retired, state kept{}", if op == "delete" { ", binding ended" } else { "" }))?;
        return Ok(flags);
    }
    record_seq(c, p, eid, seq)?;
    if op != "delete" {
        confirm_binding(c, p.id)?;
    }
    let mut detail = format!("{} -> {new_state} on EID {eid} (seq {seq})", p.state);
    if !expected.contains(&p.state.as_str()) && p.state != new_state {
        flags.push("out_of_order".into());
        tracing::warn!("{op} notification for {} while it is {}", p.iccid, p.state);
        detail.push_str(&format!("; out of order: expected {}", expected.join("/")));
    }
    let new_eid = if new_state == state::DELETED { None } else { Some(eid) };
    c.execute("UPDATE profiles SET state=?1, eid=?2, updated_at=?3 WHERE id=?4", params![new_state, new_eid, now(), p.id])?;
    if p.state == state::DOWNLOADED {
        // the download evidently completed even if the PIR never arrived
        c.execute(
            "UPDATE sessions SET state=?1, smdp_ot_sk=NULL, updated_at=?2 WHERE profile_id=?3 AND eid=?4 AND state IN (?5, ?6)",
            params![ss::COMPLETED, now(), p.id, eid, ss::AUTHENTICATED, ss::BPP_SENT],
        )?;
    }
    log_event(c, Some(p.id), p.order_id, "notification", op, &detail)?;
    // (after the state change: the order may have nothing left now)
    end_push(c, p.order_id)?;
    Ok(flags)
}
