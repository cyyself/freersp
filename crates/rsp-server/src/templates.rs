//! Profile templates and spreadsheet import.
//!
//! A template is a base profile (UPP) plus carrier settings.  Rows of
//! subscriber data (ICCID, IMSI, Ki, OPc, ...) are built into profiles from
//! it ([`rsp_asn1::build`]) and imported like uploaded UPPs: same policy,
//! same quotas, same encryption.  The base profile, the OP, Ki, OPc, PINs and
//! PUKs are never logged or returned; errors name the line and the column,
//! never the value.

use crate::db::{self, Db};
use crate::inventory::{self, ImportCtx, OrderKind, OrderSpec, ProfileMeta};
use crate::store::{template_label, template_op_label, Keyring};
use crate::tenancy::{self, Scope, UppPolicy, DEFAULT_TENANT};
use crate::util::{self, now};
use anyhow::{anyhow, bail, Context, Result};
use rsp_asn1::build::{self, Carrier, Subscriber};
use crate::sql::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// Most rows in one sheet.
pub const MAX_ROWS: usize = 5000;
/// Largest sheet (CSV / TSV text).
pub const MAX_SHEET_BYTES: usize = 4 * 1024 * 1024;
/// Most templates per organisation.
const MAX_TEMPLATES: i64 = 100;
/// Largest base profile a platform operator may use (tenants: the UPP policy's limit).
pub const MAX_BASE_BYTES: usize = 1024 * 1024;
/// Most work for one sheet: rows × base profile bytes.
pub const MAX_SHEET_WORK: usize = 256 * 1024 * 1024;
/// Most errors reported for one sheet.
const MAX_ERRORS: usize = 200;

// ------------------------------------------------------------------ settings

/// Carrier settings of a template (not secret: shown to everyone who may use it).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// EF.SPN: the network name phones show; empty keeps the base profile's.
    #[serde(default)]
    pub spn: Option<String>,
    /// MNC length (2 or 3) for EF.AD and the IMS identities; empty keeps the base's.
    #[serde(default)]
    pub mnc_len: Option<u8>,
    /// Normal operation mode in EF.AD (TS.48 test profiles are in type approval mode).
    #[serde(default = "yes")]
    pub normal_mode: bool,
    /// IMS home domain; derived from each IMSI when empty.
    #[serde(default)]
    pub ims_domain: Option<String>,
    /// P-CSCF addresses written into the ISIM; empty keeps the base's.
    #[serde(default)]
    pub pcscf: Vec<String>,
    /// Profile name in the inventory (a NAME column overrides it).
    #[serde(default)]
    pub profile_name: Option<String>,
    /// Service provider name shown in the phone's eSIM list.
    #[serde(default)]
    pub service_provider: Option<String>,
    /// 5G subscription identifier privacy (SUCI); empty keeps the base's.
    #[serde(default)]
    pub suci: Option<SuciSettings>,
    /// 5G routing indicator (1 to 4 digits); empty keeps the base's.
    #[serde(default)]
    pub routing_indicator: Option<String>,
}

/// How profiles conceal the subscriber's identity in 5G (SUCI): the home
/// network public key of the 5G core.  Public: the core keeps the private key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuciSettings {
    /// `null` (no concealment), `a` (ECIES Profile A, X25519) or `b` (Profile
    /// B, P-256); taken from the key when not given.
    #[serde(default)]
    pub scheme: Option<String>,
    /// The key's identifier, as the core knows it (1 to 255; a wider type, so
    /// that a value out of range gets a clear error).
    #[serde(default)]
    pub key_id: Option<i64>,
    /// The home network public key: a PEM public key or hex (stored as hex).
    #[serde(default)]
    pub public_key: Option<String>,
    /// Who computes the SUCI: `me` (the phone, default) or `usim`.
    #[serde(default)]
    pub computed_by: Option<String>,
}

impl SuciSettings {
    /// Checked and in canonical form: scheme and computed_by set, the key as
    /// lowercase hex of what profiles store.
    fn normalized(&self) -> Result<SuciSettings> {
        let given = self.scheme.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let computed_by = match self.computed_by.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).as_deref() {
            None | Some("me") => "me",
            Some("usim") => "usim",
            Some(_) => bail!("SUCI: computed_by must be me (the phone) or usim"),
        };
        let key = clean(&self.public_key);
        let (scheme, key) = match (given.as_deref(), key) {
            (Some("null"), None) => ("null", None),
            (Some("null"), Some(_)) => bail!("SUCI: the null scheme has no key"),
            (s, Some(k)) => {
                let (scheme, key) = rsp_crypto::suci::home_network_key(&k).map_err(|e| anyhow!("SUCI: {e}"))?;
                let name = if scheme == build::SUCI_PROFILE_A { "a" } else { "b" };
                if let Some(s) = s {
                    if s != name {
                        bail!("SUCI: the key is for Profile {} ({}), not scheme {s}", name.to_ascii_uppercase(), if name == "a" { "X25519" } else { "P-256" });
                    }
                }
                (name, Some(hex::encode(key)))
            }
            (Some("a") | Some("b"), None) => bail!("SUCI: Profile A and B need the home network public key"),
            (Some(s), None) => bail!("SUCI: unknown scheme {s:?} (null, a or b)"),
            (None, None) => bail!("SUCI: give the home network public key, or the null scheme"),
        };
        let key_id = match (scheme, self.key_id) {
            ("null", None | Some(0)) => None,
            ("null", Some(_)) => bail!("SUCI: the null scheme has no key identifier"),
            (_, Some(0)) => bail!("SUCI: key identifier 0 is the null scheme's: Profile A and B keys use 1 to 255"),
            (_, Some(id)) if !(1..=255).contains(&id) => bail!("SUCI: the key identifier is 1 to 255"),
            (_, Some(id)) => Some(id),
            (_, None) => bail!("SUCI: give the key identifier the 5G core uses for this key (1 to 255)"),
        };
        if scheme == "null" && computed_by == "usim" {
            bail!("SUCI: the USIM computes a SUCI only with a key (Profile A or B)");
        }
        Ok(SuciSettings { scheme: Some(scheme.into()), key_id, public_key: key, computed_by: Some(computed_by.into()) })
    }

    /// For the builder (from normalized settings).
    fn for_build(&self) -> build::Suci {
        let scheme = match self.scheme.as_deref() {
            Some("a") => build::SUCI_PROFILE_A,
            Some("b") => build::SUCI_PROFILE_B,
            _ => build::SUCI_NULL,
        };
        build::Suci {
            scheme,
            key_id: self.key_id.and_then(|k| u8::try_from(k).ok()).unwrap_or(0),
            public_key: self.public_key.as_deref().and_then(|k| hex::decode(k).ok()).unwrap_or_default(),
            by_usim: self.computed_by.as_deref() == Some("usim"),
        }
    }
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings { spn: None, mnc_len: None, normal_mode: true, ims_domain: None, pcscf: Vec::new(), profile_name: None, service_provider: None, suci: None, routing_indicator: None }
    }
}

fn clean(s: &Option<String>) -> Option<String> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn printable(what: &str, v: &Option<String>, max: usize) -> Result<()> {
    if let Some(v) = v {
        if v.chars().count() > max || v.chars().any(|c| c.is_control()) {
            bail!("{what} must be at most {max} printable characters");
        }
    }
    Ok(())
}

impl Settings {
    /// Trimmed and checked (the base-dependent checks are done by a trial build).
    pub fn normalized(&self) -> Result<Settings> {
        let s = Settings {
            spn: clean(&self.spn),
            mnc_len: self.mnc_len,
            normal_mode: self.normal_mode,
            ims_domain: clean(&self.ims_domain).map(|d| d.to_ascii_lowercase()),
            pcscf: self.pcscf.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect(),
            profile_name: clean(&self.profile_name),
            service_provider: clean(&self.service_provider),
            suci: self.suci.as_ref().map(SuciSettings::normalized).transpose()?,
            routing_indicator: clean(&self.routing_indicator),
        };
        if let Some(r) = &s.routing_indicator {
            if build::encode_routing_indicator(r).is_none() {
                bail!("the routing indicator must be 1 to 4 digits");
            }
        }
        if let Some(n) = s.mnc_len {
            if n != 2 && n != 3 {
                bail!("MNC length must be 2 or 3");
            }
        }
        if s.spn.as_deref().map(|n| build::encode_spn(n).is_none()).unwrap_or(false) {
            bail!("SPN is too long (16 GSM characters, or 7 others)");
        }
        if s.pcscf.len() > 8 {
            bail!("at most 8 P-CSCF addresses");
        }
        for p in &s.pcscf {
            printable("P-CSCF", &Some(p.clone()), 200)?;
        }
        printable("IMS domain", &s.ims_domain, 200)?;
        printable("profile name", &s.profile_name, 100)?;
        printable("service provider name", &s.service_provider, 64)?;
        Ok(s)
    }

    pub fn carrier(&self) -> Carrier {
        Carrier {
            spn: self.spn.clone(),
            mnc_len: self.mnc_len,
            normal_mode: self.normal_mode,
            ims_domain: self.ims_domain.clone(),
            pcscf: self.pcscf.clone(),
            suci: self.suci.as_ref().map(SuciSettings::for_build),
            routing_indicator: self.routing_indicator.clone(),
        }
    }
}

/// A trial build with made-up values: the base profile and the settings work
/// together, and (for an organisation) what is built passes its upload policy
/// but for the IMSI range (the rows' IMSIs are checked when they are built).
fn trial(base: &[u8], s: &Settings, policy: Option<(&UppPolicy, &tenancy::Tenant)>) -> Result<build::BaseInfo> {
    let info = build::inspect(base).map_err(|e| anyhow!("the base profile cannot be used: {e}"))?;
    let sub = Subscriber { iccid: "8900000000000000000".into(), imsi: "001010000000000".into(), msisdn: Some("15550000000".into()), ..Default::default() };
    let upp = build::build_with(base, &info, &s.carrier(), &sub).map_err(|e| anyhow!("the base profile cannot be used with these settings: {e}"))?;
    if let Some((p, tenant)) = policy {
        let trial_policy = UppPolicy { allowed_imsi_prefixes: vec!["00101".into()], max_upp_bytes: p.max_upp_bytes };
        tenancy::check_upp(&trial_policy, tenant, &upp).map_err(|e| anyhow!("profiles built from this base would be refused: {e:#}"))?;
    }
    Ok(info)
}

fn base_json(i: &build::BaseInfo) -> Value {
    json!({
        "iccid": i.iccid, "profile_type": i.profile_type, "apps": i.apps, "algorithms": i.algorithms,
        // a CSIM is left out of built profiles
        "built_apps": i.apps.iter().filter(|a| **a != "csim").collect::<Vec<_>>(),
        "mnc_len": i.mnc_len, "operation_mode": i.operation_mode, "has_msisdn_file": i.has_msisdn_file,
        "has_pcscf_file": i.has_pcscf_file, "has_spn_file": i.has_spn_file, "pins": i.pins, "puks": i.puks, "size": i.size,
        // 5G: what the base has, and whether SUCI settings can be applied to it
        "has_suci_files": i.has_suci_files, "has_usim_suci_file": i.has_usim_suci_file,
        // file management in the base writes the SUCI files: settings would be refused
        "suci_blocked": i.gfm_writes_suci,
        // the copy in use (the USIM's when it computes the SUCI); empty: not readable
        "suci_schemes": i.suci_schemes.iter().map(|s| match *s { 0 => "null", 1 => "a", 2 => "b", _ => "?" }).collect::<Vec<_>>(),
        "suci_key_ids": i.suci_key_ids,
        "suci_computed_by": i.suci_services.map(|s| match s { (true, true) => "usim", (true, false) => "me", (false, _) => "off" }),
        "routing_indicator": i.routing_indicator,
    })
}

// ------------------------------------------------------------------ storage

#[derive(Debug, Clone, Serialize)]
pub struct Template {
    pub id: i64,
    pub tenant_id: i64,
    pub name: String,
    /// usable by every organisation (platform templates only)
    pub shared: bool,
    pub settings: Settings,
    /// what the base profile provides
    pub base: Value,
    /// an OP is stored (OPc can be left empty in sheets)
    pub has_op: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

const COLS: &str = "id, tenant_id, name, shared, settings, base_info, op IS NOT NULL, created_at, updated_at";

fn from_row(r: &crate::sql::Row<'_>) -> crate::sql::Result<Template> {
    let settings: String = r.get(4)?;
    let base: String = r.get(5)?;
    Ok(Template {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        name: r.get(2)?,
        shared: r.get::<_, i64>(3)? != 0,
        settings: serde_json::from_str(&settings).unwrap_or_default(),
        base: serde_json::from_str(&base).unwrap_or(Value::Null),
        has_op: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

/// The templates a scope may use: its own and the shared ones.
pub fn list(c: &Connection, scope: Scope) -> Result<Vec<Template>> {
    let mut stmt = c.prepare(&format!("SELECT {COLS} FROM profile_templates WHERE tenant_id = ?1 OR ?1 IS NULL OR shared = 1 ORDER BY shared DESC, name"))?;
    let v = stmt.query_map([scope.tenant()], from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// A template the scope may use.
pub fn get(c: &Connection, scope: Scope, id: i64) -> Result<Template> {
    c.query_row(&format!("SELECT {COLS} FROM profile_templates WHERE id=?1"), [id], from_row)
        .optional()?
        .filter(|t| t.shared || scope.allows(t.tenant_id))
        .ok_or_else(|| anyhow!("no template #{id}"))
}

/// A template the scope may change (its own).
fn get_own(c: &Connection, scope: Scope, id: i64) -> Result<Template> {
    let t = get(c, scope, id)?;
    if !scope.allows(t.tenant_id) {
        bail!("template #{id} is provided by the platform and cannot be changed here");
    }
    Ok(t)
}

/// The decrypted base profile and OP of a template.
type Secrets = (Zeroizing<Vec<u8>>, Option<Zeroizing<[u8; 16]>>);

fn secrets(c: &Connection, keys: &Keyring, t: &Template) -> Result<Secrets> {
    let (stored, op): (Vec<u8>, Option<Vec<u8>>) = c.query_row("SELECT base, op FROM profile_templates WHERE id=?1", [t.id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let wrapped = Keyring::wrapped_dek(c, t.tenant_id)?;
    let base = keys.open(wrapped.as_deref(), t.tenant_id, &template_label(t.id), &stored)?;
    let op = match op {
        Some(o) => {
            let o = Zeroizing::new(o);
            let plain = keys.open(wrapped.as_deref(), t.tenant_id, &template_op_label(t.id), &o)?;
            let arr: [u8; 16] = plain.as_slice().try_into().map_err(|_| anyhow!("template #{}: stored OP has a wrong length", t.id))?;
            Some(Zeroizing::new(arr))
        }
        None => None,
    };
    Ok((base, op))
}

/// Parse an OP / OPc / Ki: 32 hex digits.
pub fn parse_key(s: &str) -> Option<Zeroizing<[u8; 16]>> {
    let s = s.trim();
    let mut k = Zeroizing::new([0u8; 16]);
    if s.len() != 32 {
        return None;
    }
    hex::decode_to_slice(s, &mut k[..]).ok()?;
    Some(k)
}

fn check_name(name: &str) -> Result<String> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 || n.chars().any(|c| c.is_control()) {
        bail!("template name must be 1 to 64 printable characters");
    }
    Ok(n.to_string())
}

pub struct NewTemplate {
    pub name: String,
    pub settings: Settings,
    pub shared: bool,
}

/// Store a new template for `tenant_id`.  `max_base`: the largest base
/// profile accepted; `policy`: the upload policy an organisation's profiles follow.
#[allow(clippy::too_many_arguments)]
pub fn create(db: &Db, tenant_id: i64, nt: &NewTemplate, base: &[u8], op: Option<&[u8; 16]>, max_base: usize, policy: Option<&UppPolicy>, actor: &str) -> Result<Template> {
    let name = check_name(&nt.name)?;
    if base.len() > max_base {
        bail!("the base profile is {} bytes, more than the allowed {max_base}", base.len());
    }
    if nt.shared && tenant_id != DEFAULT_TENANT {
        bail!("only the platform's own templates can be shared");
    }
    let settings = nt.settings.normalized()?;
    let tenant = match policy {
        Some(_) => Some(db.with(|c| tenancy::get_tenant(c, tenant_id))?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?),
        None => None,
    };
    let info = trial(base, &settings, policy.zip(tenant.as_ref()))?;
    let t = now();
    db.tx(|tx| {
        let n: i64 = tx.query_row("SELECT count(*) FROM profile_templates WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
        if n >= MAX_TEMPLATES {
            bail!("the organisation has {n} templates, the limit is {MAX_TEMPLATES}");
        }
        if tx.query_row("SELECT 1 FROM profile_templates WHERE tenant_id=?1 AND name=?2", params![tenant_id, name], |_| Ok(())).optional()?.is_some() {
            bail!("a template named {name:?} already exists");
        }
        tx.execute(
            "INSERT INTO profile_templates(tenant_id, name, shared, settings, base, base_info, created_at, updated_at) VALUES (?1,?2,?3,?4,?7,?5,?6,?6)",
            params![tenant_id, name, nt.shared as i64, serde_json::to_string(&settings)?, base_json(&info).to_string(), t, Vec::<u8>::new()],
        )?;
        let id = tx.last_insert_rowid();
        let sealed = db.keys.seal(tx, tenant_id, &template_label(id), base)?;
        tx.execute("UPDATE profile_templates SET base=?1 WHERE id=?2", params![sealed, id])?;
        if let Some(op) = op {
            let sealed = db.keys.seal(tx, tenant_id, &template_op_label(id), op)?;
            tx.execute("UPDATE profile_templates SET op=?1 WHERE id=?2", params![sealed, id])?;
        }
        db::log_tenant_event(
            tx,
            Some(tenant_id),
            actor,
            "template-create",
            &format!("template #{id} {name:?}: base profile of {} bytes ({}), OP {}{}", base.len(), info.apps.join("+"), if op.is_some() { "stored" } else { "none" }, if nt.shared { ", shared" } else { "" }),
        )?;
        get(tx, Scope::Tenant(tenant_id), id)
    })
}

/// Changes to a template (the base profile is not replaced: make a new template).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub name: Option<String>,
    pub settings: Option<Settings>,
    /// 32 hex digits to set the OP, "" to remove it
    pub op: Option<String>,
    pub shared: Option<bool>,
}

pub fn update(db: &Db, scope: Scope, id: i64, p: &Patch, policy: Option<&UppPolicy>, actor: &str) -> Result<Template> {
    let platform = policy.is_none();
    let op: Option<Option<Zeroizing<[u8; 16]>>> = match p.op.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(s) => Some(Some(parse_key(s).ok_or_else(|| anyhow!("OP must be 32 hex digits"))?)),
    };
    if p.shared.is_some() && !platform {
        bail!("only platform administrators share templates");
    }
    let name = p.name.as_deref().map(check_name).transpose()?;
    let settings = p.settings.as_ref().map(|s| s.normalized()).transpose()?;
    let mut info = None;
    // the new settings must work with the base (checked outside the write transaction)
    if let Some(s) = &settings {
        let t = db.with(|c| get_own(c, scope, id))?;
        let (base, _) = db.with(|c| secrets(c, &db.keys, &t))?;
        let tenant = match policy {
            Some(_) => Some(db.with(|c| tenancy::get_tenant(c, t.tenant_id))?.ok_or_else(|| anyhow!("no tenant #{}", t.tenant_id))?),
            None => None,
        };
        info = Some(trial(&base, s, policy.zip(tenant.as_ref()))?);
    }
    db.tx(|tx| {
        let t = get_own(tx, scope, id)?;
        let mut changes = Vec::new();
        if let Some(n) = &name {
            if *n != t.name {
                if tx.query_row("SELECT 1 FROM profile_templates WHERE tenant_id=?1 AND name=?2 AND id<>?3", params![t.tenant_id, n, id], |_| Ok(())).optional()?.is_some() {
                    bail!("a template named {n:?} already exists");
                }
                tx.execute("UPDATE profile_templates SET name=?1 WHERE id=?2", params![n, id])?;
                changes.push(format!("name {:?} -> {n:?}", t.name));
            }
        }
        if let Some(i) = &info {
            tx.execute("UPDATE profile_templates SET base_info=?1 WHERE id=?2", params![base_json(i).to_string(), id])?;
        }
        if let Some(s) = &settings {
            tx.execute("UPDATE profile_templates SET settings=?1 WHERE id=?2", params![serde_json::to_string(s)?, id])?;
            changes.push("settings".into());
        }
        if let Some(op) = &op {
            let stored = op.as_ref().map(|o| db.keys.seal(tx, t.tenant_id, &template_op_label(id), &o[..])).transpose()?;
            tx.execute("UPDATE profile_templates SET op=?1 WHERE id=?2", params![stored, id])?;
            changes.push(if op.is_some() { "OP set".into() } else { "OP removed".into() });
        }
        if let Some(sh) = p.shared {
            if sh && t.tenant_id != DEFAULT_TENANT {
                bail!("only the platform's own templates can be shared");
            }
            tx.execute("UPDATE profile_templates SET shared=?1 WHERE id=?2", params![sh as i64, id])?;
            changes.push(format!("shared {sh}"));
        }
        tx.execute("UPDATE profile_templates SET updated_at=?1 WHERE id=?2", params![now(), id])?;
        db::log_tenant_event(tx, Some(t.tenant_id), actor, "template-update", &format!("template #{id} {:?}: {}", t.name, if changes.is_empty() { "no change".into() } else { changes.join(", ") }))?;
        get(tx, scope, id)
    })
}

pub fn delete(db: &Db, scope: Scope, id: i64, actor: &str) -> Result<()> {
    db.tx(|tx| {
        let t = get_own(tx, scope, id)?;
        tx.execute("UPDATE profiles SET template_id=NULL WHERE template_id=?1", [id])?;
        tx.execute("DELETE FROM profile_templates WHERE id=?1", [id])?;
        db::log_tenant_event(tx, Some(t.tenant_id), actor, "template-delete", &format!("template #{id} {:?} deleted", t.name))?;
        Ok(())
    })
}

// ------------------------------------------------------------------ sheets

/// The columns understood (Simlessly's names, `(M)` / `(O)` suffixes ignored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Col {
    Iccid,
    Ki,
    Opc,
    Imsi,
    Msisdn,
    Impi,
    Impu,
    Cc,
    Group,
    Expire,
    Pin1,
    Pin2,
    Puk1,
    Puk2,
    Adm1,
    Name,
}

impl Col {
    fn parse(h: &str) -> Option<Option<Col>> {
        let h = h.split('(').next().unwrap_or("").trim().to_ascii_uppercase().replace([' ', '-'], "_");
        Some(Some(match h.as_str() {
            "ICCID" => Col::Iccid,
            "KI" | "K" => Col::Ki,
            "OPC" | "OP_C" => Col::Opc,
            "IMSI" => Col::Imsi,
            "MSISDN" => Col::Msisdn,
            "IMPI" => Col::Impi,
            "IMPU" => Col::Impu,
            "CC" | "CONFIRMATION_CODE" => Col::Cc,
            "GROUP" => Col::Group,
            "EXPIRE_TIME" | "EXPIRES" | "EXPIRY" | "EXPIRES_AT" => Col::Expire,
            "PIN1" => Col::Pin1,
            "PIN2" => Col::Pin2,
            "PUK1" => Col::Puk1,
            "PUK2" => Col::Puk2,
            "ADM1" | "ADM" => Col::Adm1,
            "NAME" => Col::Name,
            // dropped on purpose
            "C9" => return Some(None),
            _ => return None,
        }))
    }

    fn label(self) -> &'static str {
        match self {
            Col::Iccid => "ICCID",
            Col::Ki => "KI",
            Col::Opc => "OPC",
            Col::Imsi => "IMSI",
            Col::Msisdn => "MSISDN",
            Col::Impi => "IMPI",
            Col::Impu => "IMPU",
            Col::Cc => "CC",
            Col::Group => "GROUP",
            Col::Expire => "EXPIRE_TIME",
            Col::Pin1 => "PIN1",
            Col::Pin2 => "PIN2",
            Col::Puk1 => "PUK1",
            Col::Puk2 => "PUK2",
            Col::Adm1 => "ADM1",
            Col::Name => "NAME",
        }
    }
}

/// The columns of a sample sheet (as Simlessly names them).
pub const SAMPLE_HEADER: &str = "ICCID(M)\tKI(M)\tOPC(O)\tIMSI(M)\tMSISDN(O)\tIMPI(O)\tIMPU(O)\tCC(O)\tGROUP(O)\tEXPIRE_TIME(yyyy-MM-dd HH:mm:ss)\tPIN1(O)\tPIN2(O)\tPUK1(O)\tPUK2(O)\tADM1(O)";

/// Split CSV / TSV text into records (RFC 4180 quoting; the delimiter is the
/// first of tab, comma or semicolon found in the first line).  Cells are
/// zeroized when dropped (they hold keys).
fn records(text: &str) -> Result<Vec<(usize, Vec<Zeroizing<String>>)>> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let first = text.lines().next().unwrap_or("");
    let delim = ['\t', ',', ';'].into_iter().find(|d| first.contains(*d)).unwrap_or(',');
    let mut out = Vec::new();
    let mut row: Vec<Zeroizing<String>> = Vec::new();
    let mut cell = Zeroizing::new(String::with_capacity(64));
    let (mut line, mut start, mut quoted, mut was_quoted) = (1usize, 1usize, false, false);
    let mut chars = text.chars().peekable();
    let too_long = |l: usize| anyhow!("line {l}: a cell is longer than 512 characters");
    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    cell.push('"');
                }
                '"' => quoted = false,
                c => {
                    if c == '\n' {
                        line += 1;
                    }
                    cell.push(c);
                }
            }
        } else {
            match ch {
                '"' if cell.is_empty() && !was_quoted => {
                    quoted = true;
                    was_quoted = true;
                }
                c if c == delim => {
                    row.push(std::mem::replace(&mut cell, Zeroizing::new(String::with_capacity(64))));
                    was_quoted = false;
                }
                '\r' => {}
                '\n' => {
                    row.push(std::mem::replace(&mut cell, Zeroizing::new(String::with_capacity(64))));
                    out.push((start, std::mem::take(&mut row)));
                    was_quoted = false;
                    line += 1;
                    start = line;
                }
                c => cell.push(c),
            }
        }
        if cell.len() > 512 {
            return Err(too_long(start));
        }
        if row.len() > 64 {
            bail!("line {start}: more than 64 cells");
        }
        if out.len() > MAX_ROWS + 1 {
            bail!("at most {MAX_ROWS} rows per sheet");
        }
    }
    if quoted {
        bail!("line {start}: a quoted cell is not closed");
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        out.push((start, row));
    }
    // blank lines
    out.retain(|(_, r)| r.iter().any(|c| !c.trim().is_empty()));
    Ok(out)
}

/// One row's values, checked (keys zeroized when dropped).
struct RowValues {
    line: usize,
    sub: Subscriber,
    opc_given: bool,
    cc: Option<Zeroizing<String>>,
    group: Option<String>,
    expires_at: Option<i64>,
    name: Option<String>,
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// `yyyy-MM-dd HH:mm[:ss]` (or `T`, or `/` in the date; a date alone means
/// the end of that day) in the time zone `tz_min` minutes east of UTC,
/// unless the value names its own (`Z`, `+08:00`).
pub fn parse_local_time(s: &str, tz_min: i32) -> Option<i64> {
    let mut s = s.trim();
    let mut tz_min = tz_min;
    // an explicit zone: Z or ±hh:mm after the time
    if let Some(r) = s.strip_suffix(['Z', 'z']) {
        s = r;
        tz_min = 0;
    } else if s.len() > 16 && s.is_char_boundary(s.len() - 6) {
        let (r, z) = s.split_at(s.len() - 6);
        let zb = z.as_bytes();
        if (zb[0] == b'+' || zb[0] == b'-') && zb[3] == b':' && z[1..3].bytes().chain(z[4..].bytes()).all(|c| c.is_ascii_digit()) {
            let (h, m): (i32, i32) = (z[1..3].parse().ok()?, z[4..].parse().ok()?);
            if h > 14 || m > 59 {
                return None;
            }
            tz_min = if zb[0] == b'+' { h * 60 + m } else { -(h * 60 + m) };
            s = r;
        }
    }
    let (date, time) = match s.split_once([' ', 'T']) {
        Some((d, t)) => (d, Some(t.trim())),
        None => (s, None),
    };
    let dp: Vec<&str> = date.split(['-', '/']).collect();
    if dp.len() != 3 || dp[0].len() != 4 {
        return None;
    }
    let num = |x: &str| -> Option<i64> { (!x.is_empty() && x.len() <= 4 && x.bytes().all(|c| c.is_ascii_digit())).then(|| x.parse().ok()).flatten() };
    let (y, mo, d) = (num(dp[0])?, num(dp[1])?, num(dp[2])?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] {
        return None;
    }
    let (h, mi, se) = match time {
        None => (23, 59, 59),
        Some(t) => {
            let tp: Vec<&str> = t.split(':').collect();
            if !(2..=3).contains(&tp.len()) {
                return None;
            }
            (num(tp[0])?, num(tp[1])?, if tp.len() == 3 { num(tp[2])? } else { 0 })
        }
    };
    if h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se - tz_min as i64 * 60)
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// Check one row; the message names the column, never the value.
fn row_values(line: usize, cells: &std::collections::HashMap<Col, &str>, tz_min: i32, t: i64) -> std::result::Result<RowValues, String> {
    let get = |c: Col| cells.get(&c).map(|v| v.trim()).filter(|v| !v.is_empty());
    let need = |c: Col| get(c).ok_or_else(|| format!("{} is empty", c.label()));
    let lost = " (leading zeros lost? format the column as Text in Excel)";
    let iccid = need(Col::Iccid)?.to_string();
    let iccid = iccid.trim_end_matches(['f', 'F']).to_string();
    if !rsp_asn1::bcd::is_valid_iccid(&iccid) {
        return Err(format!("ICCID must be 19 or 20 digits{}", if digits(&iccid) { lost } else { "" }));
    }
    let imsi = need(Col::Imsi)?.to_string();
    if !digits(&imsi) || !(14..=15).contains(&imsi.len()) {
        return Err(format!("IMSI must be 14 or 15 digits{}", if digits(&imsi) { lost } else { "" }));
    }
    let ki = parse_key(need(Col::Ki)?).ok_or("KI must be 32 hex digits")?;
    let opc = match get(Col::Opc) {
        Some(v) => Some(parse_key(v).ok_or("OPC must be 32 hex digits")?),
        None => None,
    };
    let msisdn = match get(Col::Msisdn) {
        Some(m) => {
            let m: String = m.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
            let d = m.strip_prefix('+').unwrap_or(&m);
            if !digits(d) || d.len() > 20 {
                return Err("MSISDN must be up to 20 digits, optionally with a leading +".into());
            }
            Some(m)
        }
        None => None,
    };
    let ims = |c: Col| -> std::result::Result<Option<String>, String> {
        match get(c) {
            Some(v) if v.len() > 200 || !v.bytes().all(|b| b.is_ascii_graphic()) => Err(format!("{} must be printable ASCII without spaces, at most 200 characters", c.label())),
            Some(v) => Ok(Some(v.to_string())),
            None => Ok(None),
        }
    };
    let (impi, impu) = (ims(Col::Impi)?, ims(Col::Impu)?);
    if impu.as_deref().map(|u| !(u.starts_with("sip:") || u.starts_with("tel:"))).unwrap_or(false) {
        return Err("IMPU must be a sip: or tel: URI".into());
    }
    let code = |c: Col, f: fn(&str) -> Option<Zeroizing<[u8; 8]>>, what: &str| -> std::result::Result<Option<Zeroizing<[u8; 8]>>, String> {
        match get(c) {
            Some(v) => f(v).map(Some).ok_or_else(|| format!("{} must be {what}{}", c.label(), if digits(v) { lost } else { "" })),
            None => Ok(None),
        }
    };
    let cc = match get(Col::Cc) {
        Some(v) if v.len() > 64 || v.chars().any(|c| c.is_control()) => return Err("CC must be at most 64 printable characters".into()),
        Some(v) => Some(Zeroizing::new(v.to_string())),
        None => None,
    };
    let group = match get(Col::Group) {
        Some(v) if v.chars().count() > 64 || v.chars().any(|c| c.is_control()) => return Err("GROUP must be at most 64 printable characters".into()),
        g => g.map(str::to_string),
    };
    let name = match get(Col::Name) {
        Some(v) if v.chars().count() > 100 || v.chars().any(|c| c.is_control()) => return Err("NAME must be at most 100 printable characters".into()),
        n => n.map(str::to_string),
    };
    let expires_at = match get(Col::Expire) {
        Some(v) => {
            let e = parse_local_time(v, tz_min).ok_or("EXPIRE_TIME must look like 2026-12-31 23:59:59")?;
            if e <= t {
                return Err("EXPIRE_TIME is in the past".into());
            }
            if e > util::MAX_TIME {
                return Err("EXPIRE_TIME is too far in the future".into());
            }
            Some(e)
        }
        None => None,
    };
    let opc_given = opc.is_some();
    Ok(RowValues {
        line,
        sub: Subscriber {
            iccid,
            imsi,
            ki,
            opc: opc.unwrap_or_default(),
            msisdn,
            impi,
            impu,
            pin1: code(Col::Pin1, build::encode_pin, "4 to 8 digits")?,
            pin2: code(Col::Pin2, build::encode_pin, "4 to 8 digits")?,
            puk1: code(Col::Puk1, build::encode_puk, "8 digits")?,
            puk2: code(Col::Puk2, build::encode_puk, "8 digits")?,
            adm1: code(Col::Adm1, build::encode_adm, "4 to 8 digits or 16 hex digits")?,
        },
        opc_given,
        cc,
        group,
        expires_at,
        name,
    })
}

// ------------------------------------------------------------------ building

pub struct BuildOptions {
    /// create an activation code (a single order) for each profile
    pub codes: bool,
    /// check everything, import nothing
    pub dry_run: bool,
    /// time zone of EXPIRE_TIME values, minutes east of UTC
    pub tz_offset_min: i32,
    /// GROUP of rows without one
    pub group: Option<String>,
    /// For one card: its activation code's matching ID (default: random).
    pub matching_id: Option<String>,
}

/// Where and how profiles are imported.
pub struct BuildEnv<'a> {
    /// where the profiles (and their activation codes) go
    pub db: &'a Db,
    /// where the template is read, if another database (the test eSIM
    /// page's profiles have a database of their own)
    pub templates: Option<&'a Db>,
    /// the template's visibility is checked against this scope
    pub scope: Scope,
    /// the tenant, actor and policy of the import
    pub cx: ImportCtx<'a>,
    /// import into the template's own tenant instead (the default one for a
    /// shared template): across all tenants
    pub follow_template: bool,
    pub default_spn: &'a str,
    pub smdp_address: &'a str,
    /// the organisation's activation code limit (tenants)
    pub order_cap: Option<i64>,
}

fn row_err(errors: &mut Vec<Value>, line: usize, e: impl std::fmt::Display) {
    if errors.len() < MAX_ERRORS {
        errors.push(json!({"line": line, "error": e.to_string()}));
    }
}

/// Build the profiles of a sheet from a template and import them.  Every row
/// is checked (and built once) before anything is imported: a sheet with
/// errors imports nothing.  The report lists errors by line, and the
/// imported profiles with their activation codes.
pub fn build_from_sheet(env: &BuildEnv<'_>, template_id: i64, text: &str, opts: &BuildOptions) -> Result<Value> {
    // the sheet's structure
    let recs = records(text)?;
    let Some(((_, header), rows)) = recs.split_first() else { bail!("the sheet is empty") };
    let mut cols: Vec<Option<Col>> = Vec::new();
    let mut ignored = Vec::new();
    for h in header {
        match Col::parse(h) {
            Some(c) => {
                if let Some(col) = c.filter(|_| cols.contains(&c)) {
                    bail!("column {} appears twice", col.label());
                }
                cols.push(c)
            }
            None => {
                ignored.push(h.trim().chars().take(40).collect::<String>());
                cols.push(None)
            }
        }
    }
    for need in [Col::Iccid, Col::Ki, Col::Imsi] {
        if !cols.contains(&Some(need)) {
            bail!("the sheet has no {} column (the first line must name the columns)", need.label());
        }
    }
    if rows.is_empty() {
        bail!("the sheet has no rows");
    }
    if rows.len() > MAX_ROWS {
        bail!("at most {MAX_ROWS} rows per sheet");
    }
    let mut errors = Vec::new();
    let mut entries: Vec<(usize, Cells<'_>)> = Vec::new();
    for (line, cells) in rows {
        // a row longer than the header is misaligned: its values would land in the wrong columns
        if cells.len() > cols.len() && cells[cols.len()..].iter().any(|c| !c.trim().is_empty()) {
            row_err(&mut errors, *line, format!("the row has {} cells but the header names {} columns", cells.len(), cols.len()));
            continue;
        }
        entries.push((*line, cols.iter().zip(cells.iter()).filter_map(|(c, v)| c.map(|c| (c, v.as_str()))).collect()));
    }
    build_entries(env, template_id, rows.len(), &entries, errors, ignored, opts)
}

/// The cells of one row (or one form), by column.
type Cells<'a> = std::collections::HashMap<Col, &'a str>;

/// One card from form fields named like the sheet's columns (`iccid`, `imsi`,
/// `ki`, `opc`, `msisdn`, `impi`, `impu`, `cc`, `group`, `expire_time`,
/// `pin1`, ..., `name`): the same checks and build as a one-row sheet.
pub fn build_single(env: &BuildEnv<'_>, template_id: i64, fields: &[(String, Zeroizing<String>)], opts: &BuildOptions) -> Result<Value> {
    let mut cells = Cells::new();
    for (k, v) in fields {
        match Col::parse(k) {
            Some(Some(c)) => {
                if cells.insert(c, v.as_str()).is_some() {
                    bail!("{} is given twice", c.label());
                }
            }
            Some(None) => {}
            None => bail!("unknown field {:?}", k.chars().take(40).collect::<String>()),
        }
    }
    for need in [Col::Iccid, Col::Ki, Col::Imsi] {
        if cells.get(&need).is_none_or(|v| v.trim().is_empty()) {
            bail!("{} is required", need.label());
        }
    }
    let mut report = build_entries(env, template_id, 1, &[(1, cells)], Vec::new(), Vec::new(), opts)?;
    // the card's result, also at the top (the same for the API and the CLI)
    if let Some(r) = report["results"].get(0).cloned() {
        for k in ["iccid", "imsi", "order_id", "activation_code", "install_link", "error", "code_error"] {
            if !r[k].is_null() {
                report[k] = r[k].clone();
            }
        }
    }
    Ok(report)
}

/// Check, build and import rows (`nrows` counted for the limits, including
/// rows already refused in `errors`).
fn build_entries(env: &BuildEnv<'_>, template_id: i64, nrows: usize, entries: &[(usize, Cells<'_>)], mut errors: Vec<Value>, ignored: Vec<String>, opts: &BuildOptions) -> Result<Value> {
    let db = env.db;
    if opts.matching_id.is_some() && (nrows != 1 || !opts.codes) {
        bail!("a matching ID is given for one card with an activation code only");
    }
    let default_group = clean(&opts.group);
    if default_group.as_deref().map(|g| g.chars().count() > 64 || g.chars().any(|c| c.is_control())).unwrap_or(false) {
        bail!("group must be at most 64 printable characters");
    }
    // one read of the template: its base, OP, settings and (across all
    // tenants) the tenant the profiles go to
    let tdb = env.templates.unwrap_or(db);
    let (template, base, op) = tdb.with(|c| {
        let t = get(c, env.scope, template_id)?;
        let (base, op) = secrets(c, &tdb.keys, &t)?;
        Ok((t, base, op))
    })?;
    let tenant_id = match env.follow_template {
        true if template.shared => DEFAULT_TENANT,
        true => template.tenant_id,
        false => env.cx.tenant_id,
    };
    let cx = ImportCtx { tenant_id, ..env.cx };
    let info = build::inspect(&base).map_err(|e| anyhow!("the template's base profile cannot be used: {e}"))?;
    let carrier = template.settings.carrier();
    // bound the work of one sheet: every row is built twice, at the size of a built profile
    let dummy = Subscriber { iccid: "8900000000000000000".into(), imsi: "001010000000000".into(), msisdn: Some("15550000000".into()), ..Default::default() };
    let size = build::build_with(&base, &info, &carrier, &dummy).map(|u| u.len()).unwrap_or(0).max(base.len());
    if nrows.saturating_mul(size) > MAX_SHEET_WORK {
        bail!("the sheet is too large for this template: at most {} rows per sheet", (MAX_SHEET_WORK / size.max(1)).max(1));
    }
    // the organisation's limits, before anything is built
    db.with(|c| {
        tenancy::check_profile_quota(c, tenant_id, nrows as i64).map_err(|e| anyhow!("{e:#} (the sheet has {nrows} rows)"))?;
        if let (true, Some(cap)) = (opts.codes, env.order_cap) {
            let n: i64 = c.query_row("SELECT count(*) FROM orders WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
            if n + nrows as i64 > cap {
                bail!("the organisation has {n} activation codes; {nrows} more would pass the limit of {cap}");
            }
        }
        Ok(())
    })?;
    let tenant = db.with(|c| tenancy::get_tenant(c, tenant_id))?.ok_or_else(|| anyhow!("no tenant #{tenant_id}"))?;

    // every row: values, a trial build, the policy
    let t = now();
    let mut values: Vec<RowValues> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (line, map) in entries {
        let mut v = match row_values(*line, map, opts.tz_offset_min, t) {
            Ok(v) => v,
            Err(e) => {
                row_err(&mut errors, *line, e);
                continue;
            }
        };
        if !seen.insert(v.sub.iccid.clone()) {
            row_err(&mut errors, *line, format!("ICCID {} appears twice in the sheet", v.sub.iccid));
            continue;
        }
        if (v.cc.is_some() || v.expires_at.is_some()) && !opts.codes {
            row_err(&mut errors, *line, "CC and EXPIRE_TIME need activation codes (turn on \"create an activation code for each profile\")");
            continue;
        }
        if !v.opc_given {
            match &op {
                Some(op) => v.sub.opc = rsp_crypto::milenage::opc(&v.sub.ki, op),
                None => {
                    row_err(&mut errors, *line, "OPC is empty and the template has no OP to compute it from");
                    continue;
                }
            }
        }
        match build::build_with(&base, &info, &carrier, &v.sub) {
            Ok(upp) => {
                if let Some(policy) = cx.policy {
                    if let Err(e) = tenancy::check_upp(policy, &tenant, &upp) {
                        row_err(&mut errors, *line, e);
                        continue;
                    }
                }
            }
            Err(e) => {
                row_err(&mut errors, *line, e);
                continue;
            }
        }
        if v.group.is_none() {
            v.group = default_group.clone();
        }
        values.push(v);
    }
    // what the organisation already has, and its limits
    db.with(|c| {
        for v in &values {
            if db::get_profile_by_iccid(c, Scope::Tenant(tenant_id), &v.sub.iccid)?.is_some() {
                row_err(&mut errors, v.line, format!("a profile with ICCID {} already exists", v.sub.iccid));
            }
        }
        if errors.is_empty() {
            if let Err(e) = tenancy::check_profile_quota(c, tenant_id, values.len() as i64) {
                row_err(&mut errors, 0, e);
            }
            if let (true, Some(cap)) = (opts.codes, env.order_cap) {
                let n: i64 = c.query_row("SELECT count(*) FROM orders WHERE tenant_id=?1", [tenant_id], |r| r.get(0))?;
                if n + values.len() as i64 > cap {
                    row_err(&mut errors, 0, format!("the organisation has {n} activation codes; {} more would pass the limit of {cap}", values.len()));
                }
            }
        }
        Ok(())
    })?;
    let mut report = json!({
        "template": {"id": template.id, "name": template.name},
        "rows": nrows,
        "ignored_columns": ignored,
        "dry_run": opts.dry_run,
    });
    if !errors.is_empty() {
        report["ok"] = json!(false);
        report["error"] = json!(format!("{} row(s) have problems; nothing was imported", errors.iter().filter(|e| e["line"] != 0).count().max(1)));
        report["errors"] = json!(errors);
        report["imported"] = json!(0);
        return Ok(report);
    }
    if opts.dry_run {
        report["ok"] = json!(true);
        report["imported"] = json!(0);
        report["would_import"] = json!(values.len());
        return Ok(report);
    }

    // import, row by row (each in its own transaction, like uploaded UPPs)
    let spn = template.settings.service_provider.clone().unwrap_or_else(|| env.default_spn.to_string());
    let mut results = Vec::new();
    let (mut imported, mut codes, mut code_failed) = (0usize, 0usize, 0usize);
    for v in &values {
        let r = (|| -> Result<Value> {
            let upp = build::build_with(&base, &info, &carrier, &v.sub).map_err(|e| anyhow!("{e}"))?;
            let meta = ProfileMeta {
                name: v.name.clone().or_else(|| template.settings.profile_name.clone()),
                msisdn: v.sub.msisdn.clone(),
                group: v.group.clone(),
                // (a template of another database is not this one's)
                template_id: env.templates.is_none().then_some(template.id),
                ..Default::default()
            };
            let p = inventory::import_profile(db, &cx, &upp, &meta, Some(&spn))?;
            imported += 1;
            let mut out = json!({"line": v.line, "ok": true, "iccid": p.iccid, "imsi": p.imsi, "group": p.group_name});
            if opts.codes {
                let spec = OrderSpec {
                    kind: OrderKind::Single,
                    profile_ids: vec![p.id],
                    matching_id: opts.matching_id.clone(),
                    max_downloads: None,
                    bound_eid: None,
                    expires_at: v.expires_at,
                    confirmation_code: v.cc.as_ref().map(|c| c.to_string()),
                    note: v.group.as_ref().map(|g| format!("group {g}")),
                    tenant_order_cap: env.order_cap,
                };
                match inventory::create_order(db, Scope::Tenant(tenant_id), &spec, cx.actor) {
                    Ok(o) => {
                        codes += 1;
                        out["order_id"] = json!(o.id);
                        let ac = util::activation_code(env.smdp_address, &o.matching_id, o.cc_required);
                        out["install_link"] = json!(util::install_link(&ac));
                        out["activation_code"] = json!(ac);
                    }
                    Err(e) => {
                        code_failed += 1;
                        out["ok"] = json!(false);
                        out["code_error"] = json!(format!("profile imported, but its activation code could not be made: {e:#}"));
                    }
                }
            }
            Ok(out)
        })();
        results.push(match r {
            Ok(v) => v,
            Err(e) => json!({"line": v.line, "ok": false, "iccid": v.sub.iccid, "error": format!("{e:#}")}),
        });
    }
    let failed = values.len() - imported;
    db.tx(|c| {
        db::log_tenant_event(
            c,
            Some(tenant_id),
            cx.actor,
            "template-build",
            &format!("{} row(s) from template #{} {:?}: {imported} profile(s) imported, {failed} failed, {codes} activation code(s), {code_failed} code(s) failed", values.len(), template.id, template.name),
        )
    })?;
    report["ok"] = json!(failed == 0 && code_failed == 0);
    report["imported"] = json!(imported);
    report["failed"] = json!(failed);
    report["codes"] = json!(codes);
    report["codes_failed"] = json!(code_failed);
    report["results"] = json!(results);
    Ok(report)
}

/// Read a base profile file (DER) for the CLI.
pub fn read_base(path: &std::path::Path) -> Result<Vec<u8>> {
    let b = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if b.len() > MAX_BASE_BYTES {
        bail!("{} is larger than {MAX_BASE_BYTES} bytes", path.display());
    }
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sheets() {
        let r = records("\u{FEFF}ICCID(M)\tKI(M)\n1\t\"a\"\"b\"\r\n\n\"x\ny\"\tz").unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!((r[1].0, r[1].1[1].as_str()), (2, "a\"b"));
        assert_eq!((r[2].0, r[2].1[0].as_str(), r[2].1[1].as_str()), (4, "x\ny", "z"));
        let r = records("a,b;c\n1,2;3").unwrap();
        assert_eq!(r[1].1.len(), 2);
        assert!(records("a\n\"open").is_err());
        assert_eq!(Col::parse("EXPIRE_TIME(yyyy-MM-dd HH:mm:ss)"), Some(Some(Col::Expire)));
        assert_eq!(Col::parse(" opc(o) "), Some(Some(Col::Opc)));
        assert_eq!(Col::parse("C9(O)"), Some(None));
        assert_eq!(Col::parse("Notes"), None);
    }

    #[test]
    fn times() {
        assert_eq!(parse_local_time("1970-01-01 00:00:00", 0), Some(0));
        assert_eq!(parse_local_time("2026-12-31 23:59:59", 0), Some(1798761599));
        assert_eq!(parse_local_time("2026-12-31", 0), Some(1798761599));
        assert_eq!(parse_local_time("2026/12/31 08:00", 480), Some(1798761599 - 86399)); // 00:00 UTC
        assert_eq!(parse_local_time("2026-12-31T23:59:59Z", 480), Some(1798761599));
        assert_eq!(parse_local_time("2026-12-31T23:59:59+08:00", 0), Some(1798761599 - 8 * 3600));
        assert_eq!(parse_local_time("2027-02-29 00:00:00", 0), None);
        assert!(parse_local_time("2028-02-29 00:00:00", 0).is_some());
        assert_eq!(parse_local_time("2026-13-01", 0), None);
        assert_eq!(parse_local_time("31/12/2026", 0), None);
        assert_eq!(parse_local_time("2026-12-31 24:00:00", 0), None);
        assert_eq!(parse_local_time("2026-12-31 23:59:59-05:30", 480), Some(1798761599 + 5 * 3600 + 30 * 60));
        assert_eq!(parse_local_time("2026-12-31 23:59:59+15:00", 0), None);
    }

    #[test]
    fn rows_name_columns_not_values() {
        let t = 1_700_000_000;
        let mut m = std::collections::HashMap::new();
        m.insert(Col::Iccid, "8949449999999990031");
        m.insert(Col::Imsi, "1010000000031");
        m.insert(Col::Ki, "000102030405060708090A0B0C0D0E0F");
        let e = row_values(2, &m, 0, t).err().unwrap();
        assert!(e.contains("IMSI") && e.contains("Text") && !e.contains("1010000000031"), "{e}");
        m.insert(Col::Imsi, "001010000000031");
        m.insert(Col::Ki, "SECRETSECRETSECRETSECRETSECRET00");
        let e = row_values(2, &m, 0, t).err().unwrap();
        assert!(e.contains("KI") && !e.contains("SECRET"), "{e}");
        m.insert(Col::Ki, "000102030405060708090A0B0C0D0E0F");
        m.insert(Col::Pin1, "0");
        assert!(row_values(2, &m, 0, t).err().unwrap().contains("PIN1"));
        m.insert(Col::Pin1, "1234");
        m.insert(Col::Expire, "2020-01-01 00:00:00");
        assert!(row_values(2, &m, 0, t).err().unwrap().contains("past"));
        m.insert(Col::Expire, "2099-01-01 00:00:00");
        let v = row_values(2, &m, 0, t).unwrap();
        assert!(!v.opc_given && v.expires_at.is_some() && v.sub.pin1.is_some());
    }
}
