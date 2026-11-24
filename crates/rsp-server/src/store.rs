//! UPP storage and encryption at rest.
//!
//! `profiles.upp` holds either
//!
//! * the plaintext UPP (databases without a master key; a UPP always starts
//!   with the header PE tag `A0`), or
//! * `RSPE1 || nonce(12) || AES-256-GCM(DEK, upp, aad)` with
//!   `aad = "rsp-upp\0" || tenant_id (8 bytes BE) || iccid`, where DEK is the
//!   tenant's data key.  The AAD binds a blob to its row: a ciphertext copied
//!   to another profile or tenant does not decrypt.
//!
//! Each tenant's DEK (32 random bytes) is stored in `tenants.dek_wrapped` as
//! `RSPK1 || nonce || AES-256-GCM(master, DEK, "rsp-dek\0" || tenant_id)`.
//! The master key is never stored in the database (`storage.master_key_file`).
//! Destroying a tenant's DEK makes all its UPPs unreadable (crypto-shredding).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use crate::sql::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

pub const MAGIC_UPP: &[u8] = b"RSPE1";
pub const MAGIC_DEK: &[u8] = b"RSPK1";
const NONCE_LEN: usize = 12;

type Key = Zeroizing<[u8; 32]>;

/// The binding label of a template's base profile and OP (sealed like UPPs,
/// with a label no ICCID can take).
pub fn template_label(id: i64) -> String {
    format!("template:{id}")
}

pub fn template_op_label(id: i64) -> String {
    format!("template-op:{id}")
}

/// Whether a stored blob is encrypted.
pub fn is_sealed(stored: &[u8]) -> bool {
    stored.starts_with(MAGIC_UPP)
}

fn upp_aad(tenant_id: i64, iccid: &str) -> Vec<u8> {
    let mut a = b"rsp-upp\0".to_vec();
    a.extend_from_slice(&tenant_id.to_be_bytes());
    a.extend_from_slice(iccid.as_bytes());
    a
}

fn dek_aad(tenant_id: i64) -> Vec<u8> {
    let mut a = b"rsp-dek\0".to_vec();
    a.extend_from_slice(&tenant_id.to_be_bytes());
    a
}

fn seal_with(key: &[u8; 32], magic: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow!("bad key"))?;
    let nonce: [u8; NONCE_LEN] = rsp_crypto::random_bytes();
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg, aad }).map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(magic.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_with_key(key: &[u8; 32], magic: &[u8], blob: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let body = blob.strip_prefix(magic)?;
    if body.len() < NONCE_LEN + 16 {
        return None;
    }
    let (nonce, ct) = body.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad }).ok().map(Zeroizing::new)
}

/// Parse a master key file: 64 hex digits.
pub fn parse_master_key(text: &str) -> Result<Key> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = Zeroizing::new(hex::decode(&t).map_err(|_| anyhow!("master key must be 64 hex digits"))?);
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| anyhow!("master key must be 64 hex digits (32 bytes)"))?;
    Ok(Zeroizing::new(arr))
}

/// A new random master key, hex-encoded (for `gen-master-key`).
pub fn generate_master_key() -> Zeroizing<String> {
    let k: Key = Zeroizing::new(rsp_crypto::random_bytes());
    Zeroizing::new(hex::encode(k.as_slice()))
}

/// The master key and a cache of unwrapped tenant data keys.
pub struct Keyring {
    master: Option<Key>,
    /// (tenant, wrapped DEK blob) → DEK: a changed or replaced tenant key is
    /// never served from a stale entry, nor one tenant's key for another
    cache: Mutex<HashMap<(i64, Vec<u8>), Key>>,
}

/// `meta` keys.
pub const META_KEY_ID: &str = "master_key_id";
pub const META_ENCRYPTED: &str = "upp_encryption";
pub const META_SCRUB: &str = "scrub";

impl Keyring {
    /// No master key: UPPs are stored as they are (single-operator setups
    /// that protect the database file instead).
    pub fn plain() -> Keyring {
        Keyring { master: None, cache: Mutex::new(HashMap::new()) }
    }

    pub fn with_master(master: Key) -> Keyring {
        Keyring { master: Some(master), cache: Mutex::new(HashMap::new()) }
    }

    /// Load the master key from a file (64 hex digits, not world-readable).
    pub fn from_file(path: &std::path::Path) -> Result<Keyring> {
        let text = Zeroizing::new(crate::config::read_secret_file(path).context("storage.master_key_file")?);
        Ok(Keyring::with_master(parse_master_key(&text)?))
    }

    pub fn encrypts(&self) -> bool {
        self.master.is_some()
    }

    pub fn name(&self) -> &'static str {
        if self.encrypts() {
            "aes-256-gcm, per-tenant data keys"
        } else {
            "plain (database file protection only)"
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<(i64, Vec<u8>), Key>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Identifier of the master key (stored in the database: a server still
    /// running with a rotated-out key must not create new tenant keys).
    fn key_id(&self) -> Option<String> {
        self.master.as_ref().map(|m| hex::encode(&rsp_crypto::sha256(&[b"rsp-master-key-id\0", m.as_slice()])[..8]))
    }

    /// The database's master key id must be ours (set it if there is none yet).
    fn check_key_id(&self, c: &Connection) -> Result<()> {
        let Some(mine) = self.key_id() else { return Ok(()) };
        match crate::db::get_meta(c, META_KEY_ID)? {
            Some(k) if k == mine => Ok(()),
            Some(_) => bail!("the database's master key was rotated: restart with the new storage.master_key_file"),
            None => crate::db::set_meta(c, META_KEY_ID, &mine),
        }
    }

    fn unwrap_dek(&self, tenant_id: i64, wrapped: &[u8]) -> Result<Key> {
        if let Some(k) = self.cache().get(&(tenant_id, wrapped.to_vec())) {
            return Ok(k.clone());
        }
        let master = self.master.as_ref().ok_or_else(|| anyhow!("UPPs of this database are encrypted: configure storage.master_key_file"))?;
        let dek = open_with_key(master, MAGIC_DEK, wrapped, &dek_aad(tenant_id))
            .ok_or_else(|| anyhow!("cannot unwrap the data key of tenant #{tenant_id}: wrong master key?"))?;
        let arr: [u8; 32] = dek.as_slice().try_into().map_err(|_| anyhow!("tenant #{tenant_id}: data key has a wrong length"))?;
        let k = Zeroizing::new(arr);
        self.cache().insert((tenant_id, wrapped.to_vec()), k.clone());
        Ok(k)
    }

    /// The wrapped data key of a tenant, if it has one.
    pub fn wrapped_dek(c: &Connection, tenant_id: i64) -> Result<Option<Vec<u8>>> {
        Ok(c.query_row("SELECT dek_wrapped FROM tenants WHERE id=?1", [tenant_id], |r| r.get::<_, Option<Vec<u8>>>(0)).optional()?.flatten())
    }

    /// The tenant's data key, created on first use (needs a write transaction).
    fn dek_for_seal(&self, c: &Connection, tenant_id: i64) -> Result<Key> {
        if let Some(w) = Self::wrapped_dek(c, tenant_id)? {
            return self.unwrap_dek(tenant_id, &w);
        }
        let master = self.master.as_ref().ok_or_else(|| anyhow!("no master key"))?;
        self.check_key_id(c)?;
        let dek: Key = Zeroizing::new(rsp_crypto::random_bytes());
        let wrapped = seal_with(master, MAGIC_DEK, dek.as_slice(), &dek_aad(tenant_id))?;
        let n = c.execute("UPDATE tenants SET dek_wrapped=?1 WHERE id=?2 AND dek_wrapped IS NULL", params![wrapped, tenant_id])?;
        if n != 1 {
            bail!("tenant #{tenant_id} does not exist");
        }
        self.cache().insert((tenant_id, wrapped), dek.clone());
        Ok(dek)
    }

    /// The stored form of a new UPP of `tenant_id` (call inside the write
    /// transaction that inserts it).
    pub fn seal(&self, c: &Connection, tenant_id: i64, iccid: &str, upp: &[u8]) -> Result<Vec<u8>> {
        if !self.encrypts() {
            // never mix: a database with encrypted UPPs (or converted to encryption,
            // even if it holds none right now) keeps encrypting
            let enc: Option<i64> = c.query_row("SELECT id FROM tenants WHERE dek_wrapped IS NOT NULL LIMIT 1", [], |r| r.get(0)).optional()?;
            if enc.is_some() || crate::db::get_meta(c, META_ENCRYPTED)?.is_some() || crate::db::get_meta(c, META_KEY_ID)?.is_some() {
                bail!("this database stores UPPs encrypted: configure storage.master_key_file");
            }
            return Ok(upp.to_vec());
        }
        let dek = self.dek_for_seal(c, tenant_id)?;
        seal_with(&dek, MAGIC_UPP, upp, &upp_aad(tenant_id, iccid))
    }

    /// Recover a UPP; `wrapped` is the tenant's wrapped DEK (read with
    /// [`Keyring::wrapped_dek`] in the same transaction as the blob).
    pub fn open(&self, wrapped: Option<&[u8]>, tenant_id: i64, iccid: &str, stored: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !is_sealed(stored) {
            if self.encrypts() {
                // with a master key every UPP is sealed (`serve` converts at start):
                // a blob in the clear was put there behind our back
                bail!("UPP of {iccid} is stored in the clear in an encrypted database: refused (check the database; `db encrypt-upps --accept-plaintext` adopts it)");
            }
            return Ok(Zeroizing::new(stored.to_vec()));
        }
        let wrapped = wrapped.ok_or_else(|| anyhow!("UPP is encrypted but tenant #{tenant_id} has no data key"))?;
        let dek = self.unwrap_dek(tenant_id, wrapped)?;
        open_with_key(&dek, MAGIC_UPP, stored, &upp_aad(tenant_id, iccid))
            .ok_or_else(|| anyhow!("UPP of {iccid} does not decrypt (tampered or moved between profiles)"))
    }

    /// Read and decrypt a profile's UPP.
    pub fn read_upp(&self, c: &Connection, profile_id: i64) -> Result<Zeroizing<Vec<u8>>> {
        let (tenant_id, iccid, stored): (i64, String, Vec<u8>) =
            c.query_row("SELECT tenant_id, iccid, upp FROM profiles WHERE id=?1", [profile_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let wrapped = Self::wrapped_dek(c, tenant_id)?;
        self.open(wrapped.as_deref(), tenant_id, &iccid, &stored)
    }

    /// Check that every tenant data key unwraps with this master key.
    pub fn verify(&self, c: &Connection) -> Result<usize> {
        if let (Some(mine), Some(k)) = (self.key_id(), crate::db::get_meta(c, META_KEY_ID)?) {
            if k != mine {
                bail!("storage.master_key_file is not the database's master key");
            }
        }
        let mut stmt = c.prepare("SELECT id, dek_wrapped FROM tenants WHERE dek_wrapped IS NOT NULL")?;
        let rows: Vec<(i64, Vec<u8>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<crate::sql::Result<_>>()?;
        for (id, w) in &rows {
            self.unwrap_dek(*id, w)?;
        }
        Ok(rows.len())
    }

    /// Encrypt every plaintext UPP (after configuring a master key).  Once a
    /// database has been converted, UPPs in the clear are unexpected: they are
    /// only adopted with `accept_plaintext`.
    pub fn encrypt_plaintext(&self, c: &Connection, accept_plaintext: bool) -> Result<usize> {
        if !self.encrypts() {
            bail!("no master key configured");
        }
        self.check_key_id(c)?;
        let mut stmt = c.prepare("SELECT id, tenant_id, iccid FROM profiles WHERE substr(upp, 1, 5) <> ?1")?;
        let rows: Vec<(i64, i64, String)> = stmt.query_map([MAGIC_UPP], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        if !rows.is_empty() && !accept_plaintext && crate::db::get_meta(c, META_ENCRYPTED)?.as_deref() == Some("complete") {
            bail!(
                "{} UPP(s) are stored in the clear although this database was converted to encryption (first: {}): investigate, then `freersp db encrypt-upps --accept-plaintext`",
                rows.len(),
                rows[0].2
            );
        }
        for (id, tenant_id, iccid) in &rows {
            let plain: Zeroizing<Vec<u8>> = Zeroizing::new(c.query_row("SELECT upp FROM profiles WHERE id=?1", [id], |r| r.get(0))?);
            let sealed = self.seal(c, *tenant_id, iccid, &plain)?;
            c.execute("UPDATE profiles SET upp=?1 WHERE id=?2", params![sealed, id])?;
        }
        // template base profiles and OPs
        let mut stmt = c.prepare("SELECT id, tenant_id, base, op FROM profile_templates WHERE substr(base, 1, 5) <> ?1 OR (op IS NOT NULL AND substr(op, 1, 5) <> ?1)")?;
        type Row = (i64, i64, Zeroizing<Vec<u8>>, Option<Zeroizing<Vec<u8>>>);
        let tpls: Vec<Row> =
            stmt.query_map([MAGIC_UPP], |r| Ok((r.get(0)?, r.get(1)?, Zeroizing::new(r.get(2)?), r.get::<_, Option<Vec<u8>>>(3)?.map(Zeroizing::new))))?.collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        if !tpls.is_empty() && !accept_plaintext && crate::db::get_meta(c, META_ENCRYPTED)?.as_deref() == Some("complete") {
            bail!("{} template(s) are stored in the clear although this database was converted to encryption: investigate, then `freersp db encrypt-upps --accept-plaintext`", tpls.len());
        }
        for (id, tenant_id, base, op) in &tpls {
            if !is_sealed(base) {
                let sealed = self.seal(c, *tenant_id, &template_label(*id), base)?;
                c.execute("UPDATE profile_templates SET base=?1 WHERE id=?2", params![sealed, id])?;
            }
            if let Some(op) = op.as_ref().filter(|o| !is_sealed(o)) {
                let sealed = self.seal(c, *tenant_id, &template_op_label(*id), op)?;
                c.execute("UPDATE profile_templates SET op=?1 WHERE id=?2", params![sealed, id])?;
            }
        }
        let converted = rows.len() + tpls.len();
        crate::db::set_meta(c, META_ENCRYPTED, "complete")?;
        if converted > 0 {
            // plaintext pages may linger in the WAL and free pages until scrubbed
            crate::db::set_meta(c, META_SCRUB, "pending")?;
        }
        Ok(converted)
    }

    /// Forget the cached data keys of a tenant (deleted).
    pub fn forget(&self, tenant_id: i64) {
        self.cache().retain(|(t, _), _| *t != tenant_id);
    }

    /// Master key rotation with fresh tenant keys: every UPP is decrypted with
    /// its tenant's old data key and encrypted with a new one wrapped by the
    /// new master key, so neither the old master key nor an old data key opens
    /// anything written from now on.  Marks the database for a scrub.
    pub fn rotate_all(&self, c: &Connection, new: &Keyring) -> Result<(usize, usize)> {
        let new_master = new.master.as_ref().ok_or_else(|| anyhow!("no new master key"))?;
        let mut stmt = c.prepare("SELECT id, dek_wrapped FROM tenants WHERE dek_wrapped IS NOT NULL")?;
        let tenants: Vec<(i64, Vec<u8>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        let mut upps = 0;
        for (tid, wrapped) in &tenants {
            let old = self.unwrap_dek(*tid, wrapped)?;
            let fresh: Key = Zeroizing::new(rsp_crypto::random_bytes());
            let mut stmt = c.prepare("SELECT id, iccid, upp FROM profiles WHERE tenant_id=?1")?;
            let rows: Vec<(i64, String, Vec<u8>)> = stmt.query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<crate::sql::Result<_>>()?;
            drop(stmt);
            for (pid, iccid, stored) in rows {
                let aad = upp_aad(*tid, &iccid);
                let plain = open_with_key(&old, MAGIC_UPP, &stored, &aad).ok_or_else(|| anyhow!("UPP of {iccid} (tenant #{tid}) does not decrypt: rotation aborted"))?;
                c.execute("UPDATE profiles SET upp=?1 WHERE id=?2", params![seal_with(&fresh, MAGIC_UPP, &plain, &aad)?, pid])?;
                upps += 1;
            }
            // the tenant's templates (base profile, OP)
            let mut stmt = c.prepare("SELECT id, base, op FROM profile_templates WHERE tenant_id=?1")?;
            let tpls: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> = stmt.query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<crate::sql::Result<_>>()?;
            drop(stmt);
            for (id, base, op) in tpls {
                let aad = upp_aad(*tid, &template_label(id));
                let plain = open_with_key(&old, MAGIC_UPP, &base, &aad).ok_or_else(|| anyhow!("template #{id} (tenant #{tid}) does not decrypt: rotation aborted"))?;
                c.execute("UPDATE profile_templates SET base=?1 WHERE id=?2", params![seal_with(&fresh, MAGIC_UPP, &plain, &aad)?, id])?;
                if let Some(op) = op {
                    let aad = upp_aad(*tid, &template_op_label(id));
                    let plain = open_with_key(&old, MAGIC_UPP, &op, &aad).ok_or_else(|| anyhow!("template #{id} (tenant #{tid}) does not decrypt: rotation aborted"))?;
                    c.execute("UPDATE profile_templates SET op=?1 WHERE id=?2", params![seal_with(&fresh, MAGIC_UPP, &plain, &aad)?, id])?;
                }
            }
            let rewrapped = seal_with(new_master, MAGIC_DEK, fresh.as_slice(), &dek_aad(*tid))?;
            c.execute("UPDATE tenants SET dek_wrapped=?1 WHERE id=?2", params![rewrapped, tid])?;
        }
        if let Some(id) = new.key_id() {
            crate::db::set_meta(c, META_KEY_ID, &id)?;
        }
        crate::db::set_meta(c, META_SCRUB, "pending")?;
        Ok((tenants.len(), upps))
    }

    /// Re-wrap every tenant data key with `new` (master key rotation).
    pub fn rewrap_all(&self, c: &Connection, new: &Keyring) -> Result<usize> {
        let new_master = new.master.as_ref().ok_or_else(|| anyhow!("no new master key"))?;
        let mut stmt = c.prepare("SELECT id, dek_wrapped FROM tenants WHERE dek_wrapped IS NOT NULL")?;
        let rows: Vec<(i64, Vec<u8>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<crate::sql::Result<_>>()?;
        drop(stmt);
        for (id, w) in &rows {
            let dek = self.unwrap_dek(*id, w)?;
            let rewrapped = seal_with(new_master, MAGIC_DEK, dek.as_slice(), &dek_aad(*id))?;
            c.execute("UPDATE tenants SET dek_wrapped=?1 WHERE id=?2", params![rewrapped, id])?;
        }
        // a server still running with the old key cannot create tenant keys any more
        if let Some(id) = new.key_id() {
            crate::db::set_meta(c, META_KEY_ID, &id)?;
        }
        Ok(rows.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let c = Connection::open_sqlite_memory().unwrap();
        c.execute_batch("CREATE TABLE tenants(id INTEGER PRIMARY KEY, dek_wrapped BLOB); INSERT INTO tenants(id) VALUES (1), (2); CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);").unwrap();
        c
    }

    #[test]
    fn seal_and_open() {
        let c = db();
        let k = Keyring::with_master(parse_master_key(&generate_master_key()).unwrap());
        let upp = b"\xA0\x03\x80\x01\x02secret-ki".to_vec();
        let s1 = k.seal(&c, 1, "8900000000000000001", &upp).unwrap();
        assert!(is_sealed(&s1) && !s1.windows(9).any(|w| w == b"secret-ki"));
        let w1 = Keyring::wrapped_dek(&c, 1).unwrap();
        assert_eq!(k.open(w1.as_deref(), 1, "8900000000000000001", &s1).unwrap().as_slice(), upp.as_slice());
        // bound to tenant and ICCID
        assert!(k.open(w1.as_deref(), 1, "8900000000000000002", &s1).is_err());
        let s2 = k.seal(&c, 2, "8900000000000000001", &upp).unwrap();
        let w2 = Keyring::wrapped_dek(&c, 2).unwrap();
        assert_ne!(w1, w2);
        assert!(k.open(w2.as_deref(), 2, "8900000000000000001", &s1).is_err());
        assert!(k.open(w2.as_deref(), 2, "8900000000000000001", &s2).is_ok());
        // a fresh keyring with the wrong master key fails cleanly
        let other = Keyring::with_master(parse_master_key(&generate_master_key()).unwrap());
        assert!(other.verify(&c).is_err());
        assert!(other.open(w1.as_deref(), 1, "8900000000000000001", &s1).is_err());
        // a keyring without master key refuses to store plaintext in an encrypted database
        assert!(Keyring::plain().seal(&c, 1, "8900000000000000003", &upp).is_err());
        assert!(Keyring::plain().open(w1.as_deref(), 1, "8900000000000000001", &s1).is_err());
        // rotation keeps the data keys
        let new = Keyring::with_master(parse_master_key(&generate_master_key()).unwrap());
        assert_eq!(k.rewrap_all(&c, &new).unwrap(), 2);
        let w1b = Keyring::wrapped_dek(&c, 1).unwrap();
        assert_eq!(new.open(w1b.as_deref(), 1, "8900000000000000001", &s1).unwrap().as_slice(), upp.as_slice());
        assert!(k.verify(&c).is_err());
        // the old key may not create tenant keys after the rotation
        c.execute("INSERT INTO tenants(id) VALUES (3)", []).unwrap();
        assert!(k.seal(&c, 3, "8900000000000000004", &upp).unwrap_err().to_string().contains("rotated"));
        assert!(new.seal(&c, 3, "8900000000000000004", &upp).is_ok());
        // with a master key, a blob in the clear is refused
        assert!(new.open(None, 1, "8900000000000000001", &upp).is_err());
    }

    #[test]
    fn master_key_format() {
        assert!(parse_master_key("00").is_err());
        assert!(parse_master_key(&"0".repeat(64)).is_ok());
        assert!(parse_master_key(&format!("{}\n", "ab".repeat(32))).is_ok());
        assert!(parse_master_key(&"g".repeat(64)).is_err());
    }
}
