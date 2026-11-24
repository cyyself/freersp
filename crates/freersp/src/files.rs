//! Local files the commands read: UPPs and their metadata, base profiles,
//! keys.

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Largest sheet (CSV / tab separated) the platform takes.
pub const MAX_SHEET_BYTES: usize = 4 * 1024 * 1024;
/// Largest base profile of a template.
pub const MAX_BASE_BYTES: usize = 1024 * 1024;

pub fn collect_ders(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| f.extension().map(|e| e.eq_ignore_ascii_case("der")).unwrap_or(false))
                .collect();
            v.sort();
            out.extend(v);
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// The descriptive fields of a UPP's metadata file (`name.json`): name,
/// ICCID, IMSI, MSISDN, SPN, group.  Keys in it (k, opc, ...) are ignored:
/// they stay on this machine.
pub fn find_meta(der: &Path, meta: &Option<PathBuf>, single: bool) -> Result<Value> {
    let stem = der.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let candidate = match meta {
        Some(m) if m.is_dir() => m.join(format!("{stem}.json")),
        Some(m) if single => m.clone(),
        Some(m) => bail!("--meta {} must be a directory when importing several UPPs", m.display()),
        None => der.with_extension("json"),
    };
    if !candidate.exists() {
        return Ok(Value::Object(Default::default()));
    }
    let data = Zeroizing::new(std::fs::read(&candidate).with_context(|| format!("reading {}", candidate.display()))?);
    let v: Value = serde_json::from_slice(&data).with_context(|| format!("{} is not JSON", candidate.display()))?;
    let field = |k: &str| match &v[k] {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    Ok(serde_json::json!({"name": field("name"), "iccid": field("iccid"), "imsi": field("imsi"), "msisdn": field("msisdn"), "spn": field("spn"), "group": field("group")}))
}

/// A base profile (SAIP DER) for a template.
pub fn read_base(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.len() > MAX_BASE_BYTES as u64 {
        bail!("{} is larger than {MAX_BASE_BYTES} bytes", path.display());
    }
    Ok(Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?))
}

/// A 128-bit key as 32 hex digits (spaces allowed).
pub fn parse_key(s: &str) -> Option<Zeroizing<[u8; 16]>> {
    let clean: Zeroizing<String> = Zeroizing::new(s.chars().filter(|c| !c.is_whitespace()).collect());
    if clean.len() != 32 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 16]);
    hex::decode_to_slice(clean.as_bytes(), &mut out[..]).ok()?;
    Some(out)
}
