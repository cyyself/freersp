//! Tenants: data scoping, roles, quotas and the UPP policy for tenant uploads
//! (docs/multi-tenant.md).

use crate::error::ApiError;
use crate::util::now;
use anyhow::{anyhow, bail, Result};
use crate::sql::{params, Value as SqlValue, Connection, OptionalExtension, Row};
use serde::Serialize;

/// The tenant that owns data from before multi-tenancy and what platform
/// operators create without naming a tenant.
pub const DEFAULT_TENANT: i64 = 1;

/// Which tenants' data a request may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Platform operator: every tenant.
    All,
    Tenant(i64),
}

impl Scope {
    pub fn tenant(self) -> Option<i64> {
        match self {
            Scope::All => None,
            Scope::Tenant(t) => Some(t),
        }
    }

    /// The tenant new objects are created in.
    pub fn target(self) -> i64 {
        self.tenant().unwrap_or(DEFAULT_TENANT)
    }

    pub fn allows(self, tenant_id: i64) -> bool {
        self.tenant().map(|t| t == tenant_id).unwrap_or(true)
    }

    /// Add `col = ?` to a WHERE list when scoped.
    pub fn filter(self, col: &str, wh: &mut Vec<String>, args: &mut Vec<SqlValue>) {
        if let Some(t) = self.tenant() {
            wh.push(format!("{col} = ?"));
            args.push(SqlValue::Integer(t));
        }
    }
}

/// Role of a member (or API key) in a tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Operator,
    Owner,
}

impl Role {
    pub fn parse(s: &str) -> Result<Role> {
        match s {
            "viewer" => Ok(Role::Viewer),
            "operator" => Ok(Role::Operator),
            "owner" => Ok(Role::Owner),
            _ => bail!("role must be owner, operator or viewer"),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Owner => "owner",
        }
    }
}

pub mod status {
    pub const PENDING: &str = "pending";
    pub const ACTIVE: &str = "active";
    pub const SUSPENDED: &str = "suspended";
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Tenant {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub status: String,
    pub max_profiles: Option<i64>,
    pub max_downloads_per_month: Option<i64>,
    pub extra_imsi_prefixes: Vec<String>,
    pub allow_applets: bool,
    pub encrypted: bool,
    pub created_at: i64,
    pub approved_at: Option<i64>,
    pub note: Option<String>,
}

const TENANT_COLS: &str = "id, slug, name, status, max_profiles, max_downloads_per_month, extra_imsi_prefixes, allow_applets, dek_wrapped IS NOT NULL, created_at, approved_at, note";

impl Tenant {
    fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        let prefixes: Option<String> = r.get(6)?;
        Ok(Tenant {
            id: r.get(0)?,
            slug: r.get(1)?,
            name: r.get(2)?,
            status: r.get(3)?,
            max_profiles: r.get(4)?,
            max_downloads_per_month: r.get(5)?,
            extra_imsi_prefixes: split_prefixes(prefixes.as_deref().unwrap_or("")),
            allow_applets: r.get::<_, i64>(7)? != 0,
            encrypted: r.get::<_, i64>(8)? != 0,
            created_at: r.get(9)?,
            approved_at: r.get(10)?,
            note: r.get(11)?,
        })
    }

    pub fn is_active(&self) -> bool {
        self.status == status::ACTIVE
    }
}

fn split_prefixes(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(str::to_string).collect()
}

/// Normalize a list of IMSI prefixes (digits, 3..15 long; elements may be
/// comma separated lists).  Only the normalized list is ever matched against:
/// empty elements are dropped (an empty string would match every IMSI).
pub fn parse_prefixes(list: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for p in list.iter().flat_map(|p| split_prefixes(p)) {
        if !(3..=15).contains(&p.len()) || !p.bytes().all(|c| c.is_ascii_digit()) {
            bail!("IMSI prefix {p:?} must be 3..15 digits (MCC[MNC...])");
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

pub fn get_tenant(c: &Connection, id: i64) -> Result<Option<Tenant>> {
    Ok(c.query_row(&format!("SELECT {TENANT_COLS} FROM tenants WHERE id=?1"), [id], Tenant::from_row).optional()?)
}

pub fn get_tenant_by_slug(c: &Connection, slug: &str) -> Result<Option<Tenant>> {
    Ok(c.query_row(&format!("SELECT {TENANT_COLS} FROM tenants WHERE slug=?1"), [slug.to_ascii_lowercase()], Tenant::from_row).optional()?)
}

/// A tenant by slug or `#id`.
pub fn find_tenant(c: &Connection, key: &str) -> Result<Tenant> {
    let key = key.trim();
    if let Some(id) = key.strip_prefix('#').and_then(|k| k.parse::<i64>().ok()) {
        return get_tenant(c, id)?.ok_or_else(|| anyhow!("no tenant #{id}"));
    }
    get_tenant_by_slug(c, key)?.ok_or_else(|| anyhow!("no tenant {key:?}"))
}

pub fn list_tenants(c: &Connection) -> Result<Vec<Tenant>> {
    let mut stmt = c.prepare(&format!("SELECT {TENANT_COLS} FROM tenants ORDER BY id"))?;
    let v = stmt.query_map([], Tenant::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// A slug: 2..40 characters of `[a-z0-9-]`, starting with a letter.
pub fn validate_slug(s: &str) -> Result<()> {
    let ok = (2..=40).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && s.as_bytes()[0].is_ascii_lowercase()
        && !s.ends_with('-');
    if !ok {
        bail!("tenant id must be 2..40 characters of a-z, 0-9 and '-', starting with a letter");
    }
    const RESERVED: &[&str] = &["api", "admin", "platform", "portal", "auth", "assets", "www", "root", "system"];
    if RESERVED.contains(&s) {
        bail!("tenant id {s:?} is reserved");
    }
    Ok(())
}

/// A free slug derived from an organisation name.
pub fn slug_from_name(c: &Connection, name: &str) -> Result<String> {
    let mut base: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    base.truncate(32);
    let base = base.trim_end_matches('-').to_string();
    let base = if base.len() < 2 || !base.as_bytes()[0].is_ascii_lowercase() { format!("org-{base}").trim_end_matches('-').to_string() } else { base };
    for i in 0..1000 {
        let s = if i == 0 { base.clone() } else { format!("{base}-{i}") };
        if validate_slug(&s).is_ok() && get_tenant_by_slug(c, &s)?.is_none() {
            return Ok(s);
        }
    }
    Ok(format!("org-{}", hex::encode(rsp_crypto::random_bytes::<4>())))
}

#[derive(Debug, Clone, Default)]
pub struct NewTenant {
    pub slug: String,
    pub name: String,
    pub status: String,
    pub max_profiles: Option<i64>,
    pub max_downloads_per_month: Option<i64>,
    pub note: Option<String>,
}

pub fn create_tenant(c: &Connection, t: &NewTenant, actor: &str) -> Result<Tenant> {
    let slug = t.slug.trim().to_ascii_lowercase();
    validate_slug(&slug)?;
    let name = t.name.trim();
    if name.is_empty() || name.len() > 100 {
        bail!("organisation name must be 1..100 characters");
    }
    if ![status::PENDING, status::ACTIVE, status::SUSPENDED].contains(&t.status.as_str()) {
        bail!("status must be pending, active or suspended");
    }
    if get_tenant_by_slug(c, &slug)?.is_some() {
        bail!("tenant id {slug:?} is taken");
    }
    let tm = now();
    c.execute(
        "INSERT INTO tenants(slug, name, status, max_profiles, max_downloads_per_month, created_at, approved_at, note) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![slug, name, t.status, t.max_profiles, t.max_downloads_per_month, tm, (t.status == status::ACTIVE).then_some(tm), t.note],
    )?;
    let id = c.last_insert_rowid();
    crate::db::log_tenant_event(c, Some(id), actor, "tenant-create", &format!("tenant {slug} ({name}) created, status {}", t.status))?;
    get_tenant(c, id)?.ok_or_else(|| anyhow!("insert failed"))
}

/// Changes a platform admin may make to a tenant.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct TenantPatch {
    pub name: Option<String>,
    pub status: Option<String>,
    /// `Some(None)` (JSON null) removes the quota.
    #[serde(default, with = "double_option")]
    pub max_profiles: Option<Option<i64>>,
    #[serde(default, with = "double_option")]
    pub max_downloads_per_month: Option<Option<i64>>,
    pub extra_imsi_prefixes: Option<Vec<String>>,
    pub allow_applets: Option<bool>,
    pub note: Option<String>,
}

mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

pub fn update_tenant(c: &Connection, id: i64, p: &TenantPatch, actor: &str) -> Result<Tenant> {
    let t = get_tenant(c, id)?.ok_or_else(|| anyhow!("no tenant #{id}"))?;
    let mut changes = Vec::new();
    if let Some(n) = p.name.as_deref().map(str::trim) {
        if n.is_empty() || n.len() > 100 {
            bail!("organisation name must be 1..100 characters");
        }
        c.execute("UPDATE tenants SET name=?1 WHERE id=?2", params![n, id])?;
        changes.push(format!("name={n:?}"));
    }
    if let Some(s) = p.status.as_deref() {
        if ![status::PENDING, status::ACTIVE, status::SUSPENDED].contains(&s) {
            bail!("status must be pending, active or suspended");
        }
        if s != t.status {
            c.execute("UPDATE tenants SET status=?1, approved_at=CASE WHEN approved_at IS NULL AND ?1='active' THEN ?2 ELSE approved_at END WHERE id=?3", params![s, now(), id])?;
            changes.push(format!("status {} -> {s}", t.status));
        }
    }
    for (col, v) in [("max_profiles", p.max_profiles), ("max_downloads_per_month", p.max_downloads_per_month)] {
        if let Some(v) = v {
            if v.map(|x| x < 0).unwrap_or(false) {
                bail!("{col} must be >= 0");
            }
            c.execute(&format!("UPDATE tenants SET {col}=?1 WHERE id=?2"), params![v, id])?;
            changes.push(format!("{col}={}", v.map(|x| x.to_string()).unwrap_or_else(|| "unlimited".into())));
        }
    }
    if let Some(list) = &p.extra_imsi_prefixes {
        let list = parse_prefixes(list)?;
        c.execute("UPDATE tenants SET extra_imsi_prefixes=?1 WHERE id=?2", params![if list.is_empty() { None } else { Some(list.join(",")) }, id])?;
        changes.push(format!("extra IMSI prefixes [{}]", list.join(",")));
    }
    if let Some(a) = p.allow_applets {
        c.execute("UPDATE tenants SET allow_applets=?1 WHERE id=?2", params![a as i64, id])?;
        changes.push(format!("allow_applets={a}"));
    }
    if let Some(n) = &p.note {
        c.execute("UPDATE tenants SET note=?1 WHERE id=?2", params![Some(n.trim()).filter(|n| !n.is_empty()), id])?;
        changes.push("note".into());
    }
    if !changes.is_empty() {
        crate::db::log_tenant_event(c, Some(id), actor, "tenant-update", &changes.join(", "))?;
    }
    get_tenant(c, id)?.ok_or_else(|| anyhow!("tenant vanished"))
}

/// Delete a suspended tenant and everything it owns.  Its data key is
/// destroyed first (crypto-shredding): leftovers of its UPPs in free pages,
/// WAL files or later backups cannot be decrypted any more.
pub fn delete_tenant(c: &Connection, id: i64, actor: &str) -> Result<()> {
    if id == DEFAULT_TENANT {
        bail!("the default tenant cannot be deleted");
    }
    let t = get_tenant(c, id)?.ok_or_else(|| anyhow!("no tenant #{id}"))?;
    if t.status != status::SUSPENDED {
        bail!("suspend the tenant first");
    }
    let active: i64 = c.query_row(
        "SELECT count(*) FROM sessions WHERE tenant_id=?1 AND state IN ('initiated','authenticated','bpp_sent')",
        [id],
        |r| r.get(0),
    )?;
    if active > 0 {
        bail!("the tenant has {active} download(s) in progress");
    }
    c.execute("UPDATE tenants SET dek_wrapped=NULL WHERE id=?1", [id])?;
    for sql in [
        "DELETE FROM es9p_requests WHERE tenant_id=?1",
        "DELETE FROM smds_events WHERE tenant_id=?1 OR order_id IN (SELECT id FROM orders WHERE tenant_id=?1)",
        "DELETE FROM deliveries WHERE tenant_id=?1",
        "DELETE FROM notifications WHERE tenant_id=?1",
        "UPDATE notifications SET profile_id=NULL WHERE profile_id IN (SELECT id FROM profiles WHERE tenant_id=?1)",
        "DELETE FROM sessions WHERE tenant_id=?1 OR order_id IN (SELECT id FROM orders WHERE tenant_id=?1) OR profile_id IN (SELECT id FROM profiles WHERE tenant_id=?1)",
        "DELETE FROM order_profiles WHERE order_id IN (SELECT id FROM orders WHERE tenant_id=?1) OR profile_id IN (SELECT id FROM profiles WHERE tenant_id=?1)",
        "UPDATE profiles SET order_id=NULL WHERE tenant_id=?1",
        "DELETE FROM profiles WHERE tenant_id=?1",
        "UPDATE profiles SET template_id=NULL WHERE template_id IN (SELECT id FROM profile_templates WHERE tenant_id=?1)",
        "DELETE FROM profile_templates WHERE tenant_id=?1",
        "DELETE FROM orders WHERE tenant_id=?1",
        "DELETE FROM events WHERE tenant_id=?1",
        "DELETE FROM api_keys WHERE tenant_id=?1",
        "DELETE FROM email_tokens WHERE tenant_id=?1",
        "DELETE FROM memberships WHERE tenant_id=?1",
        "DELETE FROM tenants WHERE id=?1",
    ] {
        c.execute(sql, [id])?;
    }
    crate::db::log_tenant_event(c, None, actor, "tenant-delete", &format!("tenant {} (#{id}, {}) and all its data deleted", t.slug, t.name))?;
    // the deleted rows linger in the WAL until it is truncated
    crate::db::set_meta(c, crate::store::META_SCRUB, "pending")?;
    Ok(())
}

/// Start of the current calendar month (UTC), for monthly quotas.
pub fn month_start(t: i64) -> i64 {
    let days = t.div_euclid(86400);
    // civil-from-days (Howard Hinnant), then back to the 1st of that month
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5; // day of month - 1
    (days - d) * 86400
}

#[derive(Debug, Clone, Serialize)]
pub struct Usage {
    pub profiles: i64,
    pub downloads_this_month: i64,
    pub orders: i64,
    pub members: i64,
}

pub fn usage(c: &Connection, tenant_id: i64) -> Result<Usage> {
    let q = |sql: &str| -> Result<i64> { Ok(c.query_row(sql, [tenant_id], |r| r.get(0))?) };
    Ok(Usage {
        profiles: q("SELECT count(*) FROM profiles WHERE tenant_id=?1")?,
        downloads_this_month: c.query_row("SELECT count(*) FROM deliveries WHERE tenant_id=?1 AND month=?2", params![tenant_id, month_start(now())], |r| r.get(0))?,
        orders: q("SELECT count(*) FROM orders WHERE tenant_id=?1")?,
        members: q("SELECT count(*) FROM memberships WHERE tenant_id=?1")?,
    })
}

/// Refuse an import that would exceed the tenant's profile quota.
pub fn check_profile_quota(c: &Connection, tenant_id: i64, adding: i64) -> Result<()> {
    let t = get_tenant(c, tenant_id)?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?;
    if let Some(max) = t.max_profiles {
        let n = usage(c, tenant_id)?.profiles;
        if n + adding > max {
            bail!("profile quota reached: {n} of {max} profiles (ask the platform operator for more)");
        }
    }
    Ok(())
}

/// ES9+: may a download of an order of this tenant proceed?  `new_download`
/// is false for a retry of a download already counted.
pub fn check_download_allowed(c: &Connection, tenant_id: i64, new_download: bool) -> std::result::Result<(), ApiError> {
    let t = get_tenant(c, tenant_id)?.ok_or_else(ApiError::internal)?;
    if !t.is_active() {
        tracing::info!(tenant = t.slug, status = t.status, "download refused: tenant not active");
        return Err(ApiError::matching_id_refused());
    }
    if let (Some(max), true) = (t.max_downloads_per_month, new_download) {
        if usage(c, tenant_id)?.downloads_this_month >= max {
            tracing::info!(tenant = t.slug, max, "download refused: monthly download quota reached");
            return Err(ApiError::no_profile_available("monthly download quota of the profile owner reached"));
        }
    }
    Ok(())
}

/// Charge a delivery (the first BPP of a profile to an eUICC this month) to
/// the tenant's monthly quota.  Runs in the transaction that commits the BPP
/// issuance, so concurrent downloads cannot overrun the quota; a repeated
/// BPP of the same profile to the same eUICC is not charged again.
pub fn charge_delivery(c: &Connection, tenant_id: i64, profile_id: i64, eid: &str, tid: &str) -> std::result::Result<(), ApiError> {
    let t = now();
    let month = month_start(t);
    // called once per binding (its first BPP), so every call is a new delivery
    let new = c.execute(
        "INSERT INTO deliveries(tenant_id, month, profile_id, eid, transaction_id, at) VALUES (?1,?2,?3,?4,?5,?6)",
        params![tenant_id, month, profile_id, eid, tid, t],
    )? == 1;
    if new {
        let max: Option<i64> = c.query_row("SELECT max_downloads_per_month FROM tenants WHERE id=?1", [tenant_id], |r| r.get(0))?;
        if let Some(max) = max {
            let n: i64 = c.query_row("SELECT count(*) FROM deliveries WHERE tenant_id=?1 AND month=?2", params![tenant_id, month], |r| r.get(0))?;
            if n > max {
                // the caller's transaction rolls the charge back
                return Err(ApiError::no_profile_available("monthly download quota of the profile owner reached"));
            }
        }
    }
    Ok(())
}

/// What tenants may upload (platform settings).
#[derive(Debug, Clone)]
pub struct UppPolicy {
    pub allowed_imsi_prefixes: Vec<String>,
    pub max_upp_bytes: usize,
}

/// Check a UPP uploaded by a tenant; returns its (first) IMSI.
pub fn check_upp(policy: &UppPolicy, tenant: &Tenant, upp: &[u8]) -> Result<Option<String>> {
    if upp.len() > policy.max_upp_bytes {
        bail!("UPP is {} bytes, more than the allowed {}", upp.len(), policy.max_upp_bytes);
    }
    let s = rsp_asn1::saip::summarize(upp).map_err(|e| anyhow!("UPP is not a well-formed profile package: {e}"))?;
    if !s.has_end || !s.well_formed {
        bail!("UPP must have one header ProfileElement first and one end ProfileElement last");
    }
    if !s.unknown_pes.is_empty() {
        let tags: Vec<String> = s.unknown_pes.iter().map(|t| format!("{t:X}")).collect();
        bail!("UPP contains ProfileElements this platform does not accept from tenants (tags {})", tags.join(", "));
    }
    if s.imsi_aliased {
        bail!("UPP declares another file as EF.IMSI (6F07); only the USIM's own EF.IMSI is accepted");
    }
    if s.has_applications && !tenant.allow_applets {
        bail!("UPP contains Java Card applications, which this platform does not accept from your organisation");
    }
    if s.gfm_touches_imsi {
        bail!("UPP writes EF.IMSI through genericFileManagement; put the IMSI in the USIM profile element");
    }
    if s.imsi_unclear {
        bail!("every USIM profile element must write EF.IMSI in one complete fillFileContent (no offsets, no partial writes)");
    }
    if s.imsis.is_empty() {
        bail!("UPP has no IMSI in its USIM profile element");
    }
    for imsi in s.imsis.iter().chain(s.cdma_imsis.iter()) {
        let ok = policy.allowed_imsi_prefixes.iter().chain(tenant.extra_imsi_prefixes.iter()).any(|p| imsi.starts_with(p.as_str()));
        if !ok {
            let mut allowed = policy.allowed_imsi_prefixes.clone();
            allowed.extend(tenant.extra_imsi_prefixes.iter().cloned());
            bail!("IMSI {imsi} is not in a network you may distribute (allowed prefixes: {}); test networks use MCC 001 or 999", allowed.join(", "));
        }
    }
    Ok(s.imsis.first().cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_starts() {
        // 2026-11-24 12:00 UTC → 2026-11-01
        assert_eq!(month_start(1_795_521_600), 1_793_491_200);
        assert_eq!(month_start(1_793_491_200), 1_793_491_200);
        // 2024-02-29 → 2024-02-01
        assert_eq!(month_start(1_709_164_800), 1_706_745_600);
        assert_eq!(month_start(0), 0);
    }

    #[test]
    fn slugs_and_prefixes() {
        assert!(validate_slug("acme-labs").is_ok());
        for bad in ["a", "-x", "1abc", "ab_c", "Abc", "abc-", "admin"] {
            assert!(validate_slug(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_prefixes(&["001, 999".into(), "001".into()]).unwrap(), vec!["001", "999"]);
        assert!(parse_prefixes(&["0a1".into()]).is_err());
        assert!(parse_prefixes(&["12".into()]).is_err());
    }
}
