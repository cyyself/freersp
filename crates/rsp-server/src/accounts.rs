//! Portal accounts: users, memberships, login sessions, e-mail tokens
//! (verification, password reset, invitations), API keys and the mail outbox.
//!
//! Secrets (session cookies, e-mail tokens, API keys) are 32 random bytes;
//! only their SHA-256 is stored.  Passwords are PBKDF2-HMAC-SHA256.

use crate::db::log_tenant_event;
use crate::tenancy::{self, Role, Tenant};
use crate::util::now;
use anyhow::{anyhow, bail, Result};
use crate::sql::{params, Connection, OptionalExtension, Row};
use serde::Serialize;

pub mod user_status {
    pub const UNVERIFIED: &str = "unverified";
    pub const ACTIVE: &str = "active";
    pub const DISABLED: &str = "disabled";
}

/// Failed logins (from any source) before an account is locked for
/// [`LOCK_SECONDS`]; one source is stopped after a few failures already, so
/// locking an account out takes many sources.
pub const MAX_FAILED_LOGINS: i64 = 50;
pub const LOCK_SECONDS: i64 = 15 * 60;

pub fn sha256_hex(s: &str) -> String {
    hex::encode(rsp_crypto::sha256(&[s.as_bytes()]))
}

/// A new random secret (64 hex digits).
pub fn random_secret() -> String {
    hex::encode(rsp_crypto::random_bytes::<32>())
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: Option<String>,
    pub status: String,
    pub is_platform_admin: bool,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
    #[serde(skip)]
    pub password_hash: Option<String>,
    #[serde(skip)]
    pub failed_logins: i64,
    #[serde(skip)]
    pub locked_until: Option<i64>,
}

const USER_COLS: &str = "id, email, name, status, is_platform_admin, created_at, last_login_at, password_hash, failed_logins, locked_until";

impl User {
    fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        Ok(User {
            id: r.get(0)?,
            email: r.get(1)?,
            name: r.get(2)?,
            status: r.get(3)?,
            is_platform_admin: r.get::<_, i64>(4)? != 0,
            created_at: r.get(5)?,
            last_login_at: r.get(6)?,
            password_hash: r.get(7)?,
            failed_logins: r.get(8)?,
            locked_until: r.get(9)?,
        })
    }

    pub fn display(&self) -> String {
        format!("user:{}", self.email)
    }
}

/// Lower-cased, trimmed e-mail address with a plausible shape.
pub fn normalize_email(s: &str) -> Result<String> {
    let e = s.trim().to_ascii_lowercase();
    let ok = e.len() <= 254
        && e.split('@').count() == 2
        && e.chars().all(|c| c.is_ascii_graphic() && !"<>()[]\\,;:\"".contains(c))
        && e.split_once('@').map(|(l, d)| !l.is_empty() && l.len() <= 64 && d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && !d.contains("..")).unwrap_or(false);
    if !ok {
        bail!("not a valid e-mail address");
    }
    Ok(e)
}

pub fn validate_password(p: &str) -> Result<()> {
    if p.chars().count() < 10 {
        bail!("password must have at least 10 characters");
    }
    if p.len() > 256 {
        bail!("password is too long");
    }
    Ok(())
}

/// A display name or organisation name: 1..100 printable characters.
pub fn clean_name(s: &str, what: &str) -> Result<String> {
    let n = s.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(|c| c.is_control()) {
        bail!("{what} must be 1..100 characters");
    }
    Ok(n.to_string())
}

pub fn get_user(c: &Connection, id: i64) -> Result<Option<User>> {
    Ok(c.query_row(&format!("SELECT {USER_COLS} FROM users WHERE id=?1"), [id], User::from_row).optional()?)
}

pub fn get_user_by_email(c: &Connection, email: &str) -> Result<Option<User>> {
    let Ok(e) = normalize_email(email) else { return Ok(None) };
    Ok(c.query_row(&format!("SELECT {USER_COLS} FROM users WHERE email=?1"), [e], User::from_row).optional()?)
}

pub fn list_users(c: &Connection) -> Result<Vec<User>> {
    let mut stmt = c.prepare(&format!("SELECT {USER_COLS} FROM users ORDER BY id"))?;
    let v = stmt.query_map([], User::from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

pub fn create_user(c: &Connection, email: &str, name: Option<&str>, password_hash: Option<&str>, status: &str, platform_admin: bool) -> Result<User> {
    let email = normalize_email(email)?;
    if get_user_by_email(c, &email)?.is_some() {
        bail!("an account with this e-mail address exists");
    }
    let name = match name {
        Some(n) if !n.trim().is_empty() => Some(clean_name(n, "name")?),
        _ => None,
    };
    c.execute(
        "INSERT INTO users(email, name, password_hash, status, is_platform_admin, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
        params![email, name, password_hash, status, platform_admin as i64, now()],
    )?;
    get_user(c, c.last_insert_rowid())?.ok_or_else(|| anyhow!("insert failed"))
}

pub fn set_password(c: &Connection, user_id: i64, hash: &str) -> Result<()> {
    c.execute("UPDATE users SET password_hash=?1, failed_logins=0, locked_until=NULL WHERE id=?2", params![hash, user_id])?;
    revoke_user_sessions(c, user_id)?;
    c.execute("UPDATE email_tokens SET used_at=?1 WHERE purpose='reset' AND user_id=?2 AND used_at IS NULL", params![now(), user_id])?;
    Ok(())
}

/// Record a failed login (locks the account after [`MAX_FAILED_LOGINS`]).
pub fn login_failed(c: &Connection, user_id: i64) -> Result<()> {
    c.execute(
        "UPDATE users SET locked_until = CASE WHEN failed_logins + 1 >= ?1 THEN ?2 ELSE locked_until END,
           failed_logins = CASE WHEN failed_logins + 1 >= ?1 THEN 0 ELSE failed_logins + 1 END
         WHERE id=?3",
        params![MAX_FAILED_LOGINS, now() + LOCK_SECONDS, user_id],
    )?;
    Ok(())
}

pub fn login_succeeded(c: &Connection, user_id: i64) -> Result<()> {
    c.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=?1 WHERE id=?2", params![now(), user_id])?;
    Ok(())
}

// ------------------------------------------------------------- memberships

#[derive(Debug, Clone, Serialize)]
pub struct Membership {
    pub tenant: Tenant,
    pub role: Role,
}

pub fn memberships(c: &Connection, user_id: i64) -> Result<Vec<Membership>> {
    let mut stmt = c.prepare("SELECT tenant_id, role FROM memberships WHERE user_id=?1 ORDER BY tenant_id")?;
    let rows: Vec<(i64, String)> = stmt.query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<crate::sql::Result<_>>()?;
    let mut out = Vec::new();
    for (t, role) in rows {
        if let Some(tenant) = tenancy::get_tenant(c, t)? {
            out.push(Membership { tenant, role: Role::parse(&role)? });
        }
    }
    Ok(out)
}

pub fn membership_role(c: &Connection, tenant_id: i64, user_id: i64) -> Result<Option<Role>> {
    let r: Option<String> = c.query_row("SELECT role FROM memberships WHERE tenant_id=?1 AND user_id=?2", params![tenant_id, user_id], |r| r.get(0)).optional()?;
    r.map(|r| Role::parse(&r)).transpose()
}

#[derive(Debug, Clone, Serialize)]
pub struct Member {
    pub user_id: i64,
    pub email: String,
    pub name: Option<String>,
    pub role: String,
    pub status: String,
    pub since: i64,
    pub last_login_at: Option<i64>,
}

pub fn list_members(c: &Connection, tenant_id: i64) -> Result<Vec<Member>> {
    let mut stmt = c.prepare(
        "SELECT u.id, u.email, u.name, m.role, u.status, m.created_at, u.last_login_at FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=?1 ORDER BY m.created_at",
    )?;
    let v = stmt
        .query_map([tenant_id], |r| {
            Ok(Member { user_id: r.get(0)?, email: r.get(1)?, name: r.get(2)?, role: r.get(3)?, status: r.get(4)?, since: r.get(5)?, last_login_at: r.get(6)? })
        })?
        .collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// Whether taking the owner role from `user_id` would leave the organisation
/// without an active owner (a disabled or unconfirmed owner can always go).
fn last_active_owner(c: &Connection, tenant_id: i64, user_id: i64) -> Result<bool> {
    let me_active: bool = c.query_row("SELECT status='active' FROM users WHERE id=?1", [user_id], |r| r.get(0))?;
    if !me_active {
        return Ok(false);
    }
    let others: i64 = c.query_row(
        "SELECT count(*) FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.tenant_id=?1 AND m.role='owner' AND u.status='active' AND m.user_id<>?2",
        params![tenant_id, user_id],
        |r| r.get(0),
    )?;
    Ok(others == 0)
}

/// Open invitations of a member's address die when the membership changes.
fn void_invitations(c: &Connection, tenant_id: i64, user_id: i64) -> Result<()> {
    c.execute(
        "UPDATE email_tokens SET used_at=?1 WHERE tenant_id=?2 AND purpose='invite' AND used_at IS NULL AND email=(SELECT email FROM users WHERE id=?3)",
        params![now(), tenant_id, user_id],
    )?;
    Ok(())
}

pub fn add_member(c: &Connection, tenant_id: i64, user_id: i64, role: Role, actor: &str) -> Result<()> {
    let u = get_user(c, user_id)?.ok_or_else(|| anyhow!("no user #{user_id}"))?;
    match membership_role(c, tenant_id, user_id)? {
        Some(cur) if cur >= role => return Ok(()),
        Some(_) => {
            c.execute("UPDATE memberships SET role=?1 WHERE tenant_id=?2 AND user_id=?3", params![role.as_str(), tenant_id, user_id])?;
        }
        None => {
            c.execute("INSERT INTO memberships(tenant_id, user_id, role, created_at) VALUES (?1,?2,?3,?4)", params![tenant_id, user_id, role.as_str(), now()])?;
        }
    }
    void_invitations(c, tenant_id, user_id)?;
    log_tenant_event(c, Some(tenant_id), actor, "member-add", &format!("{} is {}", u.email, role.as_str()))?;
    Ok(())
}

pub fn set_member_role(c: &Connection, tenant_id: i64, user_id: i64, role: Role, actor: &str) -> Result<()> {
    let cur = membership_role(c, tenant_id, user_id)?.ok_or_else(|| anyhow!("no such member"))?;
    if cur == Role::Owner && role != Role::Owner && last_active_owner(c, tenant_id, user_id)? {
        bail!("an organisation needs at least one active owner");
    }
    c.execute("UPDATE memberships SET role=?1 WHERE tenant_id=?2 AND user_id=?3", params![role.as_str(), tenant_id, user_id])?;
    void_invitations(c, tenant_id, user_id)?;
    let email = get_user(c, user_id)?.map(|u| u.email).unwrap_or_default();
    log_tenant_event(c, Some(tenant_id), actor, "member-role", &format!("{email}: {} -> {}", cur.as_str(), role.as_str()))?;
    Ok(())
}

pub fn remove_member(c: &Connection, tenant_id: i64, user_id: i64, actor: &str) -> Result<()> {
    let cur = membership_role(c, tenant_id, user_id)?.ok_or_else(|| anyhow!("no such member"))?;
    if cur == Role::Owner && last_active_owner(c, tenant_id, user_id)? {
        bail!("an organisation needs at least one active owner");
    }
    c.execute("DELETE FROM memberships WHERE tenant_id=?1 AND user_id=?2", params![tenant_id, user_id])?;
    void_invitations(c, tenant_id, user_id)?;
    let email = get_user(c, user_id)?.map(|u| u.email).unwrap_or_default();
    log_tenant_event(c, Some(tenant_id), actor, "member-remove", &format!("{email} removed"))?;
    Ok(())
}

// ---------------------------------------------------------- login sessions

/// Create a login session; returns the cookie value.
pub fn create_session(c: &Connection, user_id: i64, ttl: i64, ip: &str, user_agent: Option<&str>) -> Result<String> {
    let token = random_secret();
    let t = now();
    c.execute("DELETE FROM user_sessions WHERE expires_at < ?1", [t])?;
    // at most 20 sessions per user: the oldest go
    c.execute(
        // (a derived table: MySQL takes no LIMIT in IN, nor the target table in a subquery)
        "DELETE FROM user_sessions WHERE user_id=?1 AND token_hash IN (SELECT token_hash FROM (SELECT token_hash FROM user_sessions WHERE user_id=?1 ORDER BY created_at DESC LIMIT 1000000000 OFFSET 19) AS old)",
        [user_id],
    )?;
    c.execute(
        "INSERT INTO user_sessions(token_hash, user_id, created_at, expires_at, last_seen_at, ip, user_agent) VALUES (?1,?2,?3,?4,?3,?5,?6)",
        params![sha256_hex(&token), user_id, t, t + ttl, ip, user_agent.map(|u| u.chars().take(200).collect::<String>())],
    )?;
    Ok(token)
}

/// The active user of a session cookie.
pub fn session_user(c: &Connection, token: &str) -> Result<Option<User>> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let h = sha256_hex(token);
    let t = now();
    let row: Option<(i64, i64)> = c
        .query_row("SELECT user_id, last_seen_at FROM user_sessions WHERE token_hash=?1 AND expires_at > ?2", params![h, t], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let Some((uid, seen)) = row else { return Ok(None) };
    let u = get_user(c, uid)?.filter(|u| u.status == user_status::ACTIVE);
    if u.is_some() && t - seen > 60 {
        c.execute("UPDATE user_sessions SET last_seen_at=?1 WHERE token_hash=?2", params![t, h])?;
    }
    Ok(u)
}

pub fn delete_session(c: &Connection, token: &str) -> Result<()> {
    c.execute("DELETE FROM user_sessions WHERE token_hash=?1", [sha256_hex(token)])?;
    Ok(())
}

pub fn revoke_user_sessions(c: &Connection, user_id: i64) -> Result<usize> {
    Ok(c.execute("DELETE FROM user_sessions WHERE user_id=?1", [user_id])?)
}

// ------------------------------------------------------------ e-mail tokens

pub mod purpose {
    pub const VERIFY: &str = "verify";
    pub const RESET: &str = "reset";
    pub const INVITE: &str = "invite";
}

#[derive(Debug, Clone, Serialize)]
pub struct EmailToken {
    /// First 16 hex digits of the token hash (to list and revoke invitations).
    pub id: String,
    pub purpose: String,
    /// (not shown: it would tell an inviting owner that the address has an account)
    #[serde(skip)]
    pub user_id: Option<i64>,
    pub tenant_id: Option<i64>,
    pub role: Option<String>,
    pub email: String,
    pub created_at: i64,
    pub expires_at: i64,
}

fn token_from_row(r: &Row<'_>) -> crate::sql::Result<EmailToken> {
    let h: String = r.get(0)?;
    Ok(EmailToken {
        id: h[..16].to_string(),
        purpose: r.get(1)?,
        user_id: r.get(2)?,
        tenant_id: r.get(3)?,
        role: r.get(4)?,
        email: r.get(5)?,
        created_at: r.get(6)?,
        expires_at: r.get(7)?,
    })
}

const TOKEN_COLS: &str = "token_hash, purpose, user_id, tenant_id, role, email, created_at, expires_at";

/// Issue a one-time token; returns the secret to put in the link.
#[allow(clippy::too_many_arguments)]
pub fn new_token(c: &Connection, purpose: &str, email: &str, user_id: Option<i64>, tenant_id: Option<i64>, role: Option<Role>, created_by: Option<i64>, ttl: i64) -> Result<String> {
    let token = random_secret();
    let t = now();
    // (computed here: PostgreSQL would type `?1 - 30 * 86400` as 32 bits)
    c.execute("DELETE FROM email_tokens WHERE expires_at < ?1", [t - 30 * 86400])?;
    // (earlier verification / reset links stay valid: a stranger asking for a
    // new one must not void the link the owner is about to open; using one
    // voids the others)
    c.execute(
        "INSERT INTO email_tokens(token_hash, purpose, user_id, tenant_id, role, email, created_by, created_at, expires_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![sha256_hex(&token), purpose, user_id, tenant_id, role.map(|r| r.as_str()), email, created_by, t, t + ttl],
    )?;
    Ok(token)
}

/// A valid (unused, unexpired) token, without consuming it.
pub fn peek_token(c: &Connection, purpose: &str, token: &str) -> Result<Option<EmailToken>> {
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    Ok(c
        .query_row(
            &format!("SELECT {TOKEN_COLS} FROM email_tokens WHERE token_hash=?1 AND purpose=?2 AND used_at IS NULL AND expires_at > ?3"),
            params![sha256_hex(&token.to_ascii_lowercase()), purpose, now()],
            token_from_row,
        )
        .optional()?)
}

/// Consume a token (inside the transaction that acts on it); the account's
/// other open links of the same kind die with it.
pub fn take_token(c: &Connection, purpose: &str, token: &str) -> Result<Option<EmailToken>> {
    let Some(t) = peek_token(c, purpose, token)? else { return Ok(None) };
    let n = c.execute("UPDATE email_tokens SET used_at=?1 WHERE token_hash=?2 AND used_at IS NULL", params![now(), sha256_hex(&token.to_ascii_lowercase())])?;
    if n == 1 && purpose != purpose::INVITE {
        c.execute("UPDATE email_tokens SET used_at=?1 WHERE purpose=?2 AND user_id=?3 AND used_at IS NULL", params![now(), purpose, t.user_id])?;
    }
    Ok((n == 1).then_some(t))
}

/// Whether another verification / reset link may be mailed to an account:
/// at most one per 10 minutes and 5 a day (requests are anonymous).
pub fn may_send_link(c: &Connection, purpose: &str, user_id: i64) -> Result<bool> {
    // one per 10 minutes; and at most 5 still-valid links (expired ones,
    // e.g. asked for by a stranger, never block the owner)
    let (recent, valid): (i64, i64) = c.query_row(
        "SELECT sum(CASE WHEN created_at > ?3 THEN 1 ELSE 0 END), sum(CASE WHEN used_at IS NULL AND expires_at > ?4 THEN 1 ELSE 0 END) FROM email_tokens WHERE purpose=?1 AND user_id=?2 AND created_at > ?3 - 86400",
        params![purpose, user_id, now() - 600, now()],
        |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
    )?;
    Ok(recent == 0 && valid < 5)
}

pub fn list_invitations(c: &Connection, tenant_id: i64) -> Result<Vec<EmailToken>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {TOKEN_COLS} FROM email_tokens WHERE tenant_id=?1 AND purpose='invite' AND used_at IS NULL AND expires_at > ?2 ORDER BY created_at DESC"
    ))?;
    let v = stmt.query_map(params![tenant_id, now()], token_from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

pub fn revoke_invitation(c: &Connection, tenant_id: i64, id: &str, actor: &str) -> Result<()> {
    if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("no such invitation");
    }
    let n = c.execute(
        "UPDATE email_tokens SET used_at=?1 WHERE tenant_id=?2 AND purpose='invite' AND used_at IS NULL AND substr(token_hash, 1, 16)=?3",
        params![now(), tenant_id, id.to_ascii_lowercase()],
    )?;
    if n == 0 {
        bail!("no such invitation");
    }
    log_tenant_event(c, Some(tenant_id), actor, "invite-revoke", &format!("invitation {id} revoked"))?;
    Ok(())
}

// ----------------------------------------------------------------- API keys

#[derive(Debug, Clone, Serialize)]
pub struct ApiKey {
    pub id: i64,
    pub tenant_id: i64,
    pub name: String,
    pub role: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

const KEY_COLS: &str = "id, tenant_id, name, role, created_by, created_at, last_used_at, revoked_at";

fn key_from_row(r: &Row<'_>) -> crate::sql::Result<ApiKey> {
    Ok(ApiKey { id: r.get(0)?, tenant_id: r.get(1)?, name: r.get(2)?, role: r.get(3)?, created_by: r.get(4)?, created_at: r.get(5)?, last_used_at: r.get(6)?, revoked_at: r.get(7)? })
}

/// Create an API key; returns it with the secret (shown once): `rsk_<id>_<secret>`.
pub fn create_api_key(c: &Connection, tenant_id: i64, name: &str, role: Role, created_by: Option<i64>, actor: &str) -> Result<(ApiKey, String)> {
    let name = clean_name(name, "key name")?;
    if role == Role::Owner {
        bail!("API keys can be operator or viewer");
    }
    let n: i64 = c.query_row("SELECT count(*) FROM api_keys WHERE tenant_id=?1 AND revoked_at IS NULL", [tenant_id], |r| r.get(0))?;
    if n >= 50 {
        bail!("at most 50 active API keys per organisation");
    }
    // the hash is filled in once the id (part of the key) is known
    c.execute(
        "INSERT INTO api_keys(tenant_id, name, key_hash, role, created_by, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
        params![tenant_id, name, format!("pending-{}", random_secret()), role.as_str(), created_by, now()],
    )?;
    let id = c.last_insert_rowid();
    let token = format!("rsk_{id}_{}", random_secret());
    c.execute("UPDATE api_keys SET key_hash=?1 WHERE id=?2", params![sha256_hex(&token), id])?;
    log_tenant_event(c, Some(tenant_id), actor, "api-key-create", &format!("API key #{id} {name:?} ({})", role.as_str()))?;
    let k = c.query_row(&format!("SELECT {KEY_COLS} FROM api_keys WHERE id=?1"), [id], key_from_row)?;
    Ok((k, token))
}

pub fn list_api_keys(c: &Connection, tenant_id: i64) -> Result<Vec<ApiKey>> {
    let mut stmt = c.prepare(&format!("SELECT {KEY_COLS} FROM api_keys WHERE tenant_id=?1 ORDER BY id DESC"))?;
    let v = stmt.query_map([tenant_id], key_from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

pub fn revoke_api_key(c: &Connection, tenant_id: i64, id: i64, actor: &str) -> Result<()> {
    let n = c.execute("UPDATE api_keys SET revoked_at=?1 WHERE id=?2 AND tenant_id=?3 AND revoked_at IS NULL", params![now(), id, tenant_id])?;
    if n == 0 {
        bail!("no active API key #{id}");
    }
    log_tenant_event(c, Some(tenant_id), actor, "api-key-revoke", &format!("API key #{id} revoked"))?;
    Ok(())
}

/// The active API key for a bearer token.
pub fn api_key_auth(c: &Connection, token: &str) -> Result<Option<ApiKey>> {
    if !token.starts_with("rsk_") || token.len() > 100 {
        return Ok(None);
    }
    let k = c
        .query_row(&format!("SELECT {KEY_COLS} FROM api_keys WHERE key_hash=?1 AND revoked_at IS NULL"), [sha256_hex(token)], key_from_row)
        .optional()?;
    if let Some(k) = &k {
        if k.last_used_at.map(|t| now() - t > 60).unwrap_or(true) {
            c.execute("UPDATE api_keys SET last_used_at=?1 WHERE id=?2", params![now(), k.id])?;
        }
    }
    Ok(k)
}

/// Remove sign-ups never confirmed within 7 days, with the organisations they
/// registered if those are still pending, empty and have no other member.
/// Remove the organisations an unconfirmed sign-up registered (pending,
/// never approved, empty, nobody else in them): whoever typed the address
/// may not own the mailbox.
pub fn drop_unconfirmed_signup_orgs(c: &Connection, uid: i64) -> Result<usize> {
    let mut stmt = c.prepare(
        "SELECT t.id FROM tenants t JOIN memberships m ON m.tenant_id=t.id AND m.user_id=?1
         WHERE t.status='pending' AND t.approved_at IS NULL AND t.id <> 1
           AND NOT EXISTS (SELECT 1 FROM profiles p WHERE p.tenant_id=t.id)
           AND NOT EXISTS (SELECT 1 FROM orders o WHERE o.tenant_id=t.id)
           AND NOT EXISTS (SELECT 1 FROM profile_templates pt WHERE pt.tenant_id=t.id)
           AND NOT EXISTS (SELECT 1 FROM smds_events se WHERE se.tenant_id=t.id)
           AND NOT EXISTS (SELECT 1 FROM memberships m2 WHERE m2.tenant_id=t.id AND m2.user_id<>?1)",
    )?;
    let tenants: Vec<i64> = stmt.query_map([uid], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
    drop(stmt);
    for t in &tenants {
        for sql in ["DELETE FROM memberships WHERE tenant_id=?1", "DELETE FROM email_tokens WHERE tenant_id=?1", "DELETE FROM api_keys WHERE tenant_id=?1", "DELETE FROM events WHERE tenant_id=?1", "DELETE FROM tenants WHERE id=?1"] {
            c.execute(sql, [t])?;
        }
    }
    Ok(tenants.len())
}

pub fn prune_abandoned_signups(c: &Connection) -> Result<usize> {
    let before = now() - 7 * 86400;
    let mut stmt = c.prepare("SELECT id FROM users WHERE status='unverified' AND created_at < ?1 AND last_login_at IS NULL")?;
    let ids: Vec<i64> = stmt.query_map([before], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
    drop(stmt);
    for uid in &ids {
        drop_unconfirmed_signup_orgs(c, *uid)?;
        for sql in ["DELETE FROM memberships WHERE user_id=?1", "DELETE FROM email_tokens WHERE user_id=?1", "DELETE FROM user_sessions WHERE user_id=?1", "UPDATE api_keys SET created_by=NULL WHERE created_by=?1", "DELETE FROM users WHERE id=?1"] {
            c.execute(sql, [uid])?;
        }
    }
    if !ids.is_empty() {
        tracing::info!("removed {} unconfirmed sign-up(s)", ids.len());
    }
    Ok(ids.len())
}

// ------------------------------------------------------------------- outbox

#[derive(Debug, Clone, Serialize)]
pub struct Mail {
    pub id: i64,
    pub to_addr: String,
    pub subject: String,
    /// Cleared once sent (it may contain one-time links).
    pub body: Option<String>,
    pub created_at: i64,
    pub sent_at: Option<i64>,
    pub attempts: i64,
    pub error: Option<String>,
}

fn mail_from_row(r: &Row<'_>) -> crate::sql::Result<Mail> {
    Ok(Mail { id: r.get(0)?, to_addr: r.get(1)?, subject: r.get(2)?, body: r.get(3)?, created_at: r.get(4)?, sent_at: r.get(5)?, attempts: r.get(6)?, error: r.get(7)? })
}

const MAIL_COLS: &str = "id, to_addr, subject, body, created_at, sent_at, attempts, error";

/// Header values: no line breaks or other control characters.
fn header_safe(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}

pub fn queue_mail(c: &Connection, to: &str, subject: &str, body: &str) -> Result<i64> {
    let to = normalize_email(to)?;
    c.execute("INSERT INTO outbox(to_addr, subject, body, created_at) VALUES (?1,?2,?3,?4)", params![to, header_safe(subject), body, now()])?;
    Ok(c.last_insert_rowid())
}

pub fn list_outbox(c: &Connection, limit: i64) -> Result<Vec<Mail>> {
    let mut stmt = c.prepare(&format!("SELECT {MAIL_COLS} FROM outbox ORDER BY id DESC LIMIT ?1"))?;
    let v = stmt.query_map([limit.clamp(1, 1000)], mail_from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

pub fn get_mail(c: &Connection, id: i64) -> Result<Option<Mail>> {
    Ok(c.query_row(&format!("SELECT {MAIL_COLS} FROM outbox WHERE id=?1"), [id], mail_from_row).optional()?)
}

/// RFC 5322 message for the mail command.
pub fn render_mail(from: &str, m: &Mail) -> String {
    format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <rsp-{}-{}@{}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\nAuto-Submitted: auto-generated\r\n\r\n{}\r\n",
        header_safe(from),
        header_safe(&m.to_addr),
        header_safe(&m.subject),
        httpdate(now()),
        m.id,
        hex::encode(rsp_crypto::random_bytes::<6>()),
        from.rsplit('@').next().map(header_safe).unwrap_or_else(|| "localhost".into()),
        m.body.as_deref().unwrap_or("").replace("\r\n", "\n").replace('\n', "\r\n")
    )
}

fn httpdate(t: i64) -> String {
    // RFC 5322 date, UTC
    let s = crate::util::fmt_time(t); // "YYYY-MM-DD HH:MM:SS"
    let days = t.div_euclid(86400);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let (y, m, d, hms) = (&s[0..4], s[5..7].parse::<usize>().unwrap_or(1), &s[8..10], &s[11..19]);
    format!("{wd}, {d} {} {y} {hms} +0000", mon[m.clamp(1, 12) - 1])
}

/// Unsent mails due for an attempt.
pub fn pending_mail(c: &Connection) -> Result<Vec<Mail>> {
    let mut stmt = c.prepare(&format!("SELECT {MAIL_COLS} FROM outbox WHERE sent_at IS NULL AND attempts < 5 ORDER BY id LIMIT 20"))?;
    let v = stmt.query_map([], mail_from_row)?.collect::<crate::sql::Result<_>>()?;
    Ok(v)
}

/// The message is still to be sent.
pub fn mail_unsent(c: &Connection, id: i64) -> Result<bool> {
    Ok(c.query_row("SELECT count(*) FROM outbox WHERE id=?1 AND sent_at IS NULL AND attempts < 5", [id], |r| r.get::<_, i64>(0))? == 1)
}

pub fn mail_result(c: &Connection, id: i64, r: std::result::Result<(), String>) -> Result<()> {
    match r {
        // (not over a message another server sent meanwhile)
        Ok(()) => c.execute("UPDATE outbox SET sent_at=?1, body=NULL, error=NULL, attempts=attempts+1 WHERE id=?2 AND sent_at IS NULL", params![now(), id])?,
        Err(e) => c.execute("UPDATE outbox SET attempts=attempts+1, error=?1 WHERE id=?2 AND sent_at IS NULL", params![e.chars().take(300).collect::<String>(), id])?,
    };
    Ok(())
}

/// Hand one message to the configured sendmail-compatible command.
pub async fn send_with_command(cmd: &[String], message: &str) -> std::result::Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let (prog, args) = cmd.split_first().ok_or("no mail command")?;
    let mut child = tokio::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let run = async {
        stdin.write_all(message.as_bytes()).await.map_err(|e| e.to_string())?;
        drop(stdin);
        let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("{prog} exited with {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), run).await.map_err(|_| "mail command timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails() {
        assert_eq!(normalize_email(" Alice@Example.COM ").unwrap(), "alice@example.com");
        for bad in ["alice", "a@b", "a@@b.c", "a b@c.d", "a@b..c", "<a>@b.c", "a@b.c\r\nBcc: x@y.z", ""] {
            assert!(normalize_email(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mail_headers_are_single_line() {
        let m = Mail { id: 1, to_addr: "a@b.c".into(), subject: "x\r\nBcc: evil@x.y".into(), body: Some("hi\nthere".into()), created_at: 0, sent_at: None, attempts: 0, error: None };
        let r = render_mail("p@q.r", &m);
        assert!(!r.contains("\r\nBcc:"));
        assert!(r.contains("Subject: x  Bcc: evil@x.y\r\n"));
        assert!(r.ends_with("hi\r\nthere\r\n"));
        assert!(httpdate(1_795_521_600).starts_with("Tue, 24 Nov 2026 12:00:00"));
    }
}
