//! Storage: connection handling (SQLite, PostgreSQL, MySQL: see `sql`),
//! the embedded SQLite migrations, row types.

use crate::sql::{params, Connection, OptionalExtension, Row};
use crate::store::Keyring;
use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Embedded schema migrations, applied in order; `PRAGMA user_version`
/// records the last one applied.
/// One schema/data migration step.  `PRAGMA user_version` = number of steps applied.
enum Step {
    Sql(&'static str),
    /// Like `Sql`, with foreign key enforcement off (table rebuilds).
    Rebuild(&'static str),
    /// Re-derive ICCIDs from the UPP headers (see [`Db::fix_header_iccids`]).
    FixIccids,
}

const STEPS: &[Step] = &[Step::Sql(MIGRATIONS[0]), Step::Sql(MIGRATIONS[1]), Step::FixIccids, Step::Sql(REQUEST_LOG), Step::Rebuild(TENANCY), Step::Sql(LEDGER), Step::Sql(GENERATIONS), Step::Sql(PROVENANCE), Step::Sql(PAIR_SEQ), Step::Sql(BINDING_GEN), Step::Sql(HISTORY), Step::Sql(CONFIRMED), Step::Sql(TEMPLATES), Step::Sql(SMDS), Step::Rebuild(STABLE_IDS), Step::Sql(USER_AGENTS)];

/// The User-Agent of the device (its LPA) behind each download session and
/// ES9+ request, shown with its address and EID.
const USER_AGENTS: &str = r#"
ALTER TABLE sessions ADD COLUMN user_agent TEXT;
ALTER TABLE es9p_requests ADD COLUMN user_agent TEXT;
"#;

/// Profile and order ids are never used twice (AUTOINCREMENT): rows deleted
/// routinely (the test eSIM page) are named by records kept elsewhere (request
/// log, notifications, audit, late ES9+ writes), which must not come to name
/// a later profile or order.  The sequences start above every id in use or
/// referenced.
const STABLE_IDS: &str = r#"
CREATE TABLE orders_new(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  matching_id TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('single','pool','bundle')),
  max_downloads INTEGER,
  downloads INTEGER NOT NULL DEFAULT 0,
  bound_eid TEXT,
  confirmation_code_hash TEXT,
  cc_failures INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  note TEXT,
  bind_provisional INTEGER NOT NULL DEFAULT 0,
  tenant_id INTEGER NOT NULL DEFAULT 1
);
INSERT INTO orders_new(id, matching_id, kind, max_downloads, downloads, bound_eid, confirmation_code_hash, cc_failures, expires_at, revoked_at, created_at, note, bind_provisional, tenant_id)
  SELECT id, matching_id, kind, max_downloads, downloads, bound_eid, confirmation_code_hash, cc_failures, expires_at, revoked_at, created_at, note, bind_provisional, tenant_id FROM orders;
DROP TABLE orders;
ALTER TABLE orders_new RENAME TO orders;
CREATE INDEX orders_tenant ON orders(tenant_id, id);
CREATE INDEX orders_bound_eid ON orders(bound_eid);

CREATE TABLE profiles_new(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  iccid TEXT NOT NULL,
  name TEXT,
  msisdn TEXT,
  imsi TEXT,
  spn TEXT,
  upp BLOB NOT NULL,
  state TEXT NOT NULL,
  eid TEXT,
  order_id INTEGER REFERENCES orders(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_seq INTEGER,
  last_seq_eid TEXT,
  tenant_upload INTEGER NOT NULL DEFAULT 0,
  binding_gen INTEGER NOT NULL DEFAULT 0,
  binding_confirmed INTEGER NOT NULL DEFAULT 0,
  group_name TEXT,
  template_id INTEGER REFERENCES profile_templates(id) ON DELETE SET NULL,
  UNIQUE(tenant_id, iccid)
);
INSERT INTO profiles_new(id, tenant_id, iccid, name, msisdn, imsi, spn, upp, state, eid, order_id, created_at, updated_at, last_seq, last_seq_eid, tenant_upload, binding_gen, binding_confirmed, group_name, template_id)
  SELECT id, tenant_id, iccid, name, msisdn, imsi, spn, upp, state, eid, order_id, created_at, updated_at, last_seq, last_seq_eid, tenant_upload, binding_gen, binding_confirmed, group_name, template_id FROM profiles;
DROP TABLE profiles;
ALTER TABLE profiles_new RENAME TO profiles;
CREATE INDEX profiles_state ON profiles(tenant_id, state);
CREATE INDEX profiles_eid ON profiles(eid);
CREATE INDEX profiles_iccid ON profiles(iccid);
CREATE INDEX profiles_order ON profiles(order_id);
CREATE INDEX profiles_group ON profiles(tenant_id, group_name);
CREATE TRIGGER profiles_history_unbind AFTER UPDATE OF eid ON profiles
  WHEN OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available') AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid))
BEGIN
  INSERT OR IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
END;
CREATE TRIGGER profiles_history_delete AFTER DELETE ON profiles
  WHEN OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available')
BEGIN
  INSERT OR IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
END;
CREATE TRIGGER profiles_binding_gen AFTER UPDATE OF eid ON profiles
  WHEN OLD.eid IS NOT NULL AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid))
BEGIN
  UPDATE profiles SET binding_gen = binding_gen + 1, binding_confirmed = 0 WHERE id = NEW.id;
END;

-- ids deleted before this step may still be named elsewhere
DELETE FROM sqlite_sequence WHERE name IN ('orders', 'profiles');
INSERT INTO sqlite_sequence(name, seq) SELECT 'orders', coalesce(max(m), 0) FROM (
  SELECT max(id) AS m FROM orders UNION ALL SELECT max(order_id) FROM profiles UNION ALL SELECT max(order_id) FROM order_profiles
  UNION ALL SELECT max(order_id) FROM sessions UNION ALL SELECT max(order_id) FROM events UNION ALL SELECT max(order_id) FROM es9p_requests
  UNION ALL SELECT max(order_id) FROM smds_events);
INSERT INTO sqlite_sequence(name, seq) SELECT 'profiles', coalesce(max(m), 0) FROM (
  SELECT max(id) AS m FROM profiles UNION ALL SELECT max(profile_id) FROM order_profiles UNION ALL SELECT max(profile_id) FROM sessions
  UNION ALL SELECT max(profile_id) FROM events UNION ALL SELECT max(profile_id) FROM notifications UNION ALL SELECT max(profile_id) FROM es9p_requests
  UNION ALL SELECT max(profile_id) FROM deliveries);
"#;

/// The built-in SM-DS: events (a profile pushed to an EID: the order's
/// matching ID is the event ID) and ES11 sessions.  An event is open until
/// it is deleted (installed, withdrawn, order revoked or expired).
const SMDS: &str = r#"
CREATE TABLE smds_events(
  id INTEGER PRIMARY KEY,
  event_id TEXT NOT NULL,
  eid TEXT NOT NULL,
  rsp_server_address TEXT NOT NULL,
  order_id INTEGER REFERENCES orders(id),
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  created_at INTEGER NOT NULL,
  created_by TEXT,
  retrieved_at INTEGER,
  retrievals INTEGER NOT NULL DEFAULT 0,
  deleted_at INTEGER,
  delete_reason TEXT
);
CREATE UNIQUE INDEX smds_events_open ON smds_events(event_id) WHERE deleted_at IS NULL;
CREATE INDEX smds_events_eid ON smds_events(eid, deleted_at);
CREATE INDEX smds_events_order ON smds_events(order_id);
CREATE INDEX smds_events_tenant ON smds_events(tenant_id, created_at);
CREATE TABLE smds_sessions(
  transaction_id TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  remote_addr TEXT,
  credential TEXT NOT NULL,
  ci_pkid BLOB NOT NULL,
  server_challenge BLOB NOT NULL,
  eid TEXT,
  events INTEGER,
  error TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX smds_sessions_created ON smds_sessions(created_at);
"#;

/// Profile templates (a base profile plus carrier settings, profiles are
/// built from them for rows of subscriber data); profiles remember their
/// template and an optional group label.  The base profile and the OP are
/// stored like UPPs (encrypted with the tenant's data key when configured).
const TEMPLATES: &str = r#"
CREATE TABLE profile_templates(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  name TEXT NOT NULL,
  shared INTEGER NOT NULL DEFAULT 0,
  settings TEXT NOT NULL,
  base BLOB NOT NULL,
  base_info TEXT NOT NULL,
  op BLOB,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(tenant_id, name)
);
ALTER TABLE profiles ADD COLUMN group_name TEXT;
ALTER TABLE profiles ADD COLUMN template_id INTEGER REFERENCES profile_templates(id) ON DELETE SET NULL;
CREATE INDEX profiles_group ON profiles(tenant_id, group_name);
"#;

/// Whether the current binding's installation was confirmed (a PIR success,
/// an applied lifecycle notification, an operator's word) is kept on the
/// profile (sessions expire); it ends with the binding.  BPP issuances are
/// counted per session (a resent BPP counts too).
const CONFIRMED: &str = r#"
ALTER TABLE profiles ADD COLUMN binding_confirmed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN bpp_count INTEGER NOT NULL DEFAULT 0;
UPDATE sessions SET bpp_count = 1 WHERE euicc_otpk IS NOT NULL;
UPDATE profiles SET binding_confirmed = 1 WHERE eid IS NOT NULL AND (state IN ('installed', 'enabled', 'disabled')
  OR EXISTS (SELECT 1 FROM sessions s WHERE s.profile_id = profiles.id AND s.binding_gen = profiles.binding_gen AND s.state = 'completed'));
DROP TRIGGER profiles_binding_gen;
CREATE TRIGGER profiles_binding_gen AFTER UPDATE OF eid ON profiles
  WHEN OLD.eid IS NOT NULL AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid))
BEGIN
  UPDATE profiles SET binding_gen = binding_gen + 1, binding_confirmed = 0 WHERE id = NEW.id;
END;
"#;

/// When a copy that may have been on an eUICC stops being bound to it (by a
/// notification, by hand, or because its row or tenant is deleted), the
/// (eUICC, ICCID) pair keeps a history marker: the next copy's lifecycle
/// notifications are not applied before its installation is confirmed.
const HISTORY: &str = r#"
CREATE TRIGGER profiles_history_unbind AFTER UPDATE OF eid ON profiles
  WHEN OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available') AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid))
BEGIN
  INSERT OR IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
END;
-- notifications given to the default tenant by the tenancy step that a
-- tenant would not get today (unverified, from another eUICC, unbound,
-- ambiguous, stale): platform-only
UPDATE notifications SET tenant_id = NULL WHERE tenant_id IS NOT NULL AND (signature_ok = 0
  OR (kind = 'other' AND (coalesce(flags, '') LIKE '%eid_conflict%' OR coalesce(flags, '') LIKE '%unbound%'
      OR coalesce(flags, '') LIKE '%ambiguous%' OR coalesce(flags, '') LIKE '%stale%'
      OR coalesce(flags, '') LIKE '%not_downloaded%' OR coalesce(flags, '') LIKE '%unconfirmed_binding%')));
CREATE TRIGGER profiles_history_delete AFTER DELETE ON profiles
  WHEN OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available')
BEGIN
  INSERT OR IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
END;
"#;

/// A profile's binding generation: moves on whenever the profile's eUICC
/// binding ends or changes (whoever changes it); sessions record the
/// generation they reserved under, so a PIR from an earlier binding of the
/// same profile row is never applied to the current one.
const BINDING_GEN: &str = r#"
ALTER TABLE profiles ADD COLUMN binding_gen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN binding_gen INTEGER;
-- unbound profiles: whatever binding comes next is a new one
UPDATE profiles SET binding_gen = 1 WHERE eid IS NULL;
-- earlier sessions: those on the eUICC the profile is bound to now, created
-- after its last session on another eUICC and after the last recorded end
-- of a binding (release, recycle, delete, failed install, set to deleted),
-- are the current binding's (retries included); the others belong to
-- unknown earlier bindings (-1: their PIRs are not applied)
-- (strictly after: same-second ties go to the earlier binding, unless the
-- session is still active)
UPDATE sessions SET binding_gen = CASE
    WHEN EXISTS (SELECT 1 FROM profiles p WHERE p.id = sessions.profile_id AND p.eid IS NOT NULL AND upper(p.eid) = upper(sessions.eid))
     AND (sessions.state IN ('initiated', 'authenticated', 'bpp_sent') OR (
         sessions.created_at > coalesce((SELECT max(s2.created_at) FROM sessions s2 WHERE s2.profile_id = sessions.profile_id AND upper(coalesce(s2.eid, '')) <> upper(sessions.eid)), -1)
     AND sessions.created_at > coalesce((SELECT max(e.at) FROM events e WHERE e.profile_id = sessions.profile_id
           AND (e.action IN ('release', 'recycle', 'delete', 'retire', 'superseded') OR (e.action = 'install-failed' AND e.detail LIKE '%-> available%')
                OR (e.action = 'set-state' AND (e.detail LIKE '%-> deleted%' OR e.detail LIKE '%eid=%')))), -1)))
    THEN 0 ELSE -1 END
  WHERE profile_id IS NOT NULL;
CREATE TRIGGER profiles_binding_gen AFTER UPDATE OF eid ON profiles
  WHEN OLD.eid IS NOT NULL AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid))
BEGIN
  UPDATE profiles SET binding_gen = binding_gen + 1 WHERE id = NEW.id;
END;
"#;

/// The newest notification sequence number applied per (eUICC, ICCID),
/// across bindings: a delayed notification from an earlier binding (maybe
/// another tenant's copy) is recognised as stale.
const PAIR_SEQ: &str = r#"
CREATE TABLE notification_seq(eid TEXT NOT NULL, iccid TEXT NOT NULL, last_seq INTEGER NOT NULL, PRIMARY KEY(eid, iccid));
-- seeded from what changed an installed copy: applied lifecycle notifications
-- and successful installations (a failed attempt changes no installed copy)
INSERT INTO notification_seq(eid, iccid, last_seq)
  SELECT upper(eid), coalesce(iccid, (SELECT p.iccid FROM profiles p WHERE p.id = notifications.profile_id)) AS pair_iccid, max(seq_number) FROM notifications
  WHERE signature_ok = 1 AND eid IS NOT NULL AND seq_number IS NOT NULL AND profile_id IS NOT NULL
    AND coalesce(iccid, (SELECT p.iccid FROM profiles p WHERE p.id = notifications.profile_id)) IS NOT NULL
    AND (kind = 'other' OR (kind = 'pir' AND final_result = 'success'))
    AND coalesce(flags, '') NOT LIKE '%stale%' AND coalesce(flags, '') NOT LIKE '%unbound%'
    AND coalesce(flags, '') NOT LIKE '%eid_conflict%' AND coalesce(flags, '') NOT LIKE '%ambiguous%'
    AND coalesce(flags, '') NOT LIKE '%superseded%' AND coalesce(flags, '') NOT LIKE '%binding_changed%'
    AND coalesce(flags, '') NOT LIKE '%iccid_mismatch%' AND coalesce(flags, '') NOT LIKE '%no_bpp%'
    AND coalesce(flags, '') NOT LIKE '%not_downloaded%' AND coalesce(flags, '') NOT LIKE '%unknown_operation%'
    AND coalesce(flags, '') NOT LIKE '%bad_iccid%'
  GROUP BY upper(eid), pair_iccid;
"#;

/// Profiles imported by portal users or API keys (audit log provenance) are
/// tenant uploads, whatever the tenant and whenever step 7 ran.  Idempotent.
const PROVENANCE: &str = r#"
UPDATE profiles SET tenant_upload = 1 WHERE tenant_upload = 0 AND EXISTS (
  SELECT 1 FROM events e WHERE e.profile_id = profiles.id AND e.action = 'import'
    AND (e.actor LIKE 'key:%' OR (e.actor LIKE 'user:%'
      -- platform admins import without the policy (documented exemption)
      AND NOT EXISTS (SELECT 1 FROM users u WHERE 'user:' || u.email = e.actor AND u.is_platform_admin = 1))));
"#;

/// Tenant uploads are re-checked against the policy when delivered; one
/// ledger row per first BPP of a binding (session); indexes for dashboards.
const GENERATIONS: &str = r#"
ALTER TABLE profiles ADD COLUMN tenant_upload INTEGER NOT NULL DEFAULT 0;
-- profiles uploaded through the portal before this step (provenance from the
-- audit log: imported by a portal user or an API key into a tenant's stock)
UPDATE profiles SET tenant_upload = 1 WHERE tenant_id <> 1 AND EXISTS (
  SELECT 1 FROM events e WHERE e.profile_id = profiles.id AND e.action = 'import' AND (e.actor LIKE 'user:%' OR e.actor LIKE 'key:%'));
CREATE TABLE deliveries_new(
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL,
  month INTEGER NOT NULL,
  profile_id INTEGER NOT NULL,
  eid TEXT NOT NULL,
  transaction_id TEXT,
  at INTEGER NOT NULL
);
INSERT INTO deliveries_new(tenant_id, month, profile_id, eid, at) SELECT tenant_id, month, profile_id, eid, at FROM deliveries;
DROP TABLE deliveries;
ALTER TABLE deliveries_new RENAME TO deliveries;
CREATE INDEX deliveries_tenant_month ON deliveries(tenant_id, month);
CREATE INDEX events_tenant_action_at ON events(tenant_id, action, at);
CREATE INDEX events_action_at ON events(action, at);
"#;

/// Settings of the database itself (encryption state, master key id) and the
/// ledger of billable deliveries (monthly download quotas).
const LEDGER: &str = r#"
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- one row per profile delivered (first BPP) to one eUICC in a calendar month
CREATE TABLE deliveries(
  tenant_id INTEGER NOT NULL,
  month INTEGER NOT NULL,
  profile_id INTEGER NOT NULL,
  eid TEXT NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id, month, profile_id, eid)
);
-- deliveries so far, from the download sessions still kept
INSERT OR IGNORE INTO deliveries(tenant_id, month, profile_id, eid, at)
  SELECT tenant_id, CAST(strftime('%s', datetime(created_at, 'unixepoch', 'start of month')) AS INTEGER), profile_id, eid, created_at
  FROM sessions WHERE euicc_otpk IS NOT NULL AND tenant_id IS NOT NULL AND profile_id IS NOT NULL AND eid IS NOT NULL;
"#;

/// Tenants, accounts, and a tenant on every row (see docs/multi-tenant.md).
/// Earlier data belongs to tenant #1 `default`.
const TENANCY: &str = r#"
CREATE TABLE tenants(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','active','suspended')),
  max_profiles INTEGER,
  max_downloads_per_month INTEGER,
  extra_imsi_prefixes TEXT,
  allow_applets INTEGER NOT NULL DEFAULT 0,
  dek_wrapped BLOB,
  created_at INTEGER NOT NULL,
  approved_at INTEGER,
  note TEXT
);
INSERT INTO tenants(id, slug, name, status, created_at, approved_at, note)
  VALUES (1, 'default', 'Default', 'active', CAST(strftime('%s','now') AS INTEGER), CAST(strftime('%s','now') AS INTEGER), 'owns the data from before multi-tenancy');
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL COLLATE NOCASE,
  name TEXT,
  password_hash TEXT,
  status TEXT NOT NULL CHECK(status IN ('unverified','active','disabled')),
  is_platform_admin INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER
);
CREATE TABLE memberships(
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('owner','operator','viewer')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY(tenant_id, user_id)
);
CREATE INDEX memberships_user ON memberships(user_id);
CREATE TABLE user_sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX user_sessions_user ON user_sessions(user_id);
CREATE TABLE api_keys(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  name TEXT NOT NULL,
  key_hash TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('operator','viewer')),
  created_by INTEGER REFERENCES users(id),
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX api_keys_tenant ON api_keys(tenant_id);
CREATE TABLE email_tokens(
  token_hash TEXT PRIMARY KEY,
  purpose TEXT NOT NULL CHECK(purpose IN ('verify','reset','invite')),
  user_id INTEGER REFERENCES users(id),
  tenant_id INTEGER REFERENCES tenants(id),
  role TEXT,
  email TEXT NOT NULL COLLATE NOCASE,
  created_by INTEGER,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE INDEX email_tokens_tenant ON email_tokens(tenant_id, purpose);
CREATE TABLE outbox(
  id INTEGER PRIMARY KEY,
  to_addr TEXT NOT NULL,
  subject TEXT NOT NULL,
  body TEXT,
  created_at INTEGER NOT NULL,
  sent_at INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
-- ICCIDs are unique per tenant: rebuild profiles (a UNIQUE constraint cannot be dropped)
CREATE TABLE profiles_new(
  id INTEGER PRIMARY KEY,
  tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  iccid TEXT NOT NULL,
  name TEXT,
  msisdn TEXT,
  imsi TEXT,
  spn TEXT,
  upp BLOB NOT NULL,
  state TEXT NOT NULL,
  eid TEXT,
  order_id INTEGER REFERENCES orders(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  last_seq INTEGER,
  last_seq_eid TEXT,
  UNIQUE(tenant_id, iccid)
);
INSERT INTO profiles_new(id, tenant_id, iccid, name, msisdn, imsi, spn, upp, state, eid, order_id, created_at, updated_at, last_seq, last_seq_eid)
  SELECT id, 1, iccid, name, msisdn, imsi, spn, upp, state, eid, order_id, created_at, updated_at, last_seq, last_seq_eid FROM profiles;
DROP TABLE profiles;
ALTER TABLE profiles_new RENAME TO profiles;
CREATE INDEX profiles_state ON profiles(tenant_id, state);
CREATE INDEX profiles_eid ON profiles(eid);
CREATE INDEX profiles_iccid ON profiles(iccid);
CREATE INDEX profiles_order ON profiles(order_id);
ALTER TABLE orders ADD COLUMN tenant_id INTEGER NOT NULL DEFAULT 1;
CREATE INDEX orders_tenant ON orders(tenant_id, id);
CREATE INDEX orders_bound_eid ON orders(bound_eid);
ALTER TABLE sessions ADD COLUMN tenant_id INTEGER;
UPDATE sessions SET tenant_id = 1 WHERE order_id IS NOT NULL;
CREATE INDEX sessions_tenant ON sessions(tenant_id, created_at);
ALTER TABLE notifications ADD COLUMN tenant_id INTEGER;
UPDATE notifications SET tenant_id = 1 WHERE profile_id IS NOT NULL AND signature_ok = 1;
CREATE INDEX notifications_tenant ON notifications(tenant_id, id);
ALTER TABLE events ADD COLUMN tenant_id INTEGER;
UPDATE events SET tenant_id = 1;
CREATE INDEX events_tenant ON events(tenant_id, id);
ALTER TABLE es9p_requests ADD COLUMN tenant_id INTEGER;
UPDATE es9p_requests SET tenant_id = 1 WHERE order_id IS NOT NULL OR profile_id IS NOT NULL;
CREATE INDEX es9p_requests_tenant ON es9p_requests(tenant_id, id);
"#;

/// Per-request log of the ES9+ interface (every call and its outcome).
const REQUEST_LOG: &str = r#"
CREATE TABLE IF NOT EXISTS es9p_requests(
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  function TEXT NOT NULL,
  remote_addr TEXT,
  transaction_id TEXT,
  eid TEXT,
  matching_id_hash TEXT,
  order_id INTEGER,
  profile_id INTEGER,
  iccid TEXT,
  result TEXT NOT NULL,       -- 'ok' or '<subjectCode> <reasonCode>'
  message TEXT,
  duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS es9p_requests_at ON es9p_requests(at);
CREATE INDEX IF NOT EXISTS es9p_requests_order ON es9p_requests(order_id);
CREATE INDEX IF NOT EXISTS es9p_requests_eid ON es9p_requests(eid);
"#;

const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE orders(
  id INTEGER PRIMARY KEY,
  matching_id TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('single','pool','bundle')),
  max_downloads INTEGER,
  downloads INTEGER NOT NULL DEFAULT 0,
  bound_eid TEXT,
  confirmation_code_hash TEXT,
  cc_failures INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL,
  note TEXT
);
CREATE TABLE profiles(
  id INTEGER PRIMARY KEY,
  iccid TEXT UNIQUE NOT NULL,
  name TEXT,
  msisdn TEXT,
  imsi TEXT,
  spn TEXT,
  upp BLOB NOT NULL,
  state TEXT NOT NULL,
  eid TEXT,
  order_id INTEGER REFERENCES orders(id),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX profiles_state ON profiles(state);
CREATE INDEX profiles_eid ON profiles(eid);
CREATE TABLE order_profiles(
  order_id INTEGER NOT NULL REFERENCES orders(id),
  profile_id INTEGER NOT NULL REFERENCES profiles(id),
  position INTEGER NOT NULL,
  PRIMARY KEY(order_id, profile_id)
);
CREATE INDEX order_profiles_profile ON order_profiles(profile_id);
CREATE TABLE sessions(
  transaction_id TEXT PRIMARY KEY,
  order_id INTEGER REFERENCES orders(id),
  profile_id INTEGER REFERENCES profiles(id),
  eid TEXT,
  state TEXT NOT NULL,
  remote_addr TEXT,
  credential TEXT NOT NULL,
  ci_pkid BLOB NOT NULL,
  server_challenge BLOB NOT NULL,
  matching_id_hash TEXT,
  euicc_cert BLOB,
  eum_cert BLOB,
  profile_metadata BLOB,
  smdp_signature2 BLOB,
  cc_required INTEGER NOT NULL DEFAULT 0,
  euicc_otpk BLOB,
  smdp_ot_sk BLOB,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  error TEXT
);
CREATE INDEX sessions_state ON sessions(state);
CREATE INDEX sessions_profile ON sessions(profile_id);
CREATE TABLE notifications(
  id INTEGER PRIMARY KEY,
  received_at INTEGER NOT NULL,
  remote_addr TEXT,
  kind TEXT NOT NULL,
  eid TEXT,
  iccid TEXT,
  operation TEXT,
  seq_number INTEGER,
  final_result TEXT,
  notification_address TEXT,
  transaction_id TEXT,
  profile_id INTEGER,
  signature_ok INTEGER NOT NULL,
  flags TEXT,
  raw BLOB NOT NULL
);
-- idempotency by (EID, seqNumber, kind) for verified notifications; unverified
-- ones are stored for the record but must not block the genuine one.
CREATE UNIQUE INDEX notifications_dedup ON notifications(eid, seq_number, kind) WHERE signature_ok = 1;
CREATE INDEX notifications_iccid ON notifications(iccid);
CREATE TABLE events(
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  profile_id INTEGER,
  order_id INTEGER,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX events_profile ON events(profile_id);
CREATE INDEX events_order ON events(order_id);
"#, r#"
-- last applied notification per profile, to ignore stale (reordered) ones
ALTER TABLE profiles ADD COLUMN last_seq INTEGER;
ALTER TABLE profiles ADD COLUMN last_seq_eid TEXT;
-- watermark from the verified notifications already recorded for the current binding
UPDATE profiles SET
  last_seq = (SELECT max(n.seq_number) FROM notifications n WHERE n.profile_id = profiles.id AND n.signature_ok = 1 AND n.eid = profiles.eid),
  last_seq_eid = eid
WHERE eid IS NOT NULL;
-- a bundle bound by its first download (not by an admin) until a BPP is issued
ALTER TABLE orders ADD COLUMN bind_provisional INTEGER NOT NULL DEFAULT 0;
CREATE INDEX sessions_updated ON sessions(updated_at);
CREATE INDEX notifications_unverified ON notifications(signature_ok, id);
"#];

/// The database handle.
pub struct Db {
    conn: Mutex<Connection>,
    /// Encryption of UPPs at rest.
    pub keys: Arc<Keyring>,
    /// The schema versions before and after opening (0 before: created).
    pub migrated: (usize, usize),
}

/// The database holds every subscriber's Ki/OPc: make sure it (and its WAL
/// files) are readable by the owner only, or refuse to use it.
fn restrict_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            // (the path as it is, also when it is not UTF-8)
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            let p = std::path::PathBuf::from(p);
            let m = match std::fs::metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => continue,
                Err(e) => return Err(e).with_context(|| format!("checking the permissions of {}", p.display())),
            };
            if m.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("{} is accessible by group/others and its mode cannot be changed to 600", p.display()))?;
                tracing::warn!("tightened permissions of {} to 600", p.display());
            }
        }
    }
    Ok(())
}

/// The tables a schema script creates.
fn schema_tables(script: &str) -> Vec<String> {
    script
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("CREATE TABLE "))
        .map(|rest| rest.split(|c: char| c == '(' || c.is_whitespace()).next().unwrap_or("").trim_matches('`').to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// The schema version database servers (PostgreSQL, MySQL) are created at:
/// the SQLite migrations' result.  A database made at an earlier version is
/// brought up to it by [`SERVER_STEPS`].
pub const SERVER_SCHEMA_VERSION: usize = SERVER_BASE_VERSION + SERVER_STEPS.len();
/// The first server schema version.
const SERVER_BASE_VERSION: usize = 15;

/// A change of a server schema since [`SERVER_BASE_VERSION`], the same as the
/// SQLite step with the same number.
enum ServerStep {
    /// `ALTER TABLE table ADD COLUMN column type` (with the PostgreSQL and the
    /// MySQL type), skipped when the column is there (MySQL commits each DDL
    /// statement: a step that stopped after it is repeated).
    AddColumn { table: &'static str, column: &'static str, postgres: &'static str, mysql: &'static str },
}

/// Step i takes a server schema from version `SERVER_BASE_VERSION + i` to the next.
const SERVER_STEPS: &[&[ServerStep]] = &[
    // 16: USER_AGENTS
    &[
        ServerStep::AddColumn { table: "sessions", column: "user_agent", postgres: "TEXT", mysql: "MEDIUMTEXT" },
        ServerStep::AddColumn { table: "es9p_requests", column: "user_agent", postgres: "TEXT", mysql: "MEDIUMTEXT" },
    ],
];
const POSTGRES_SCHEMA: &str = include_str!("schema/postgres.sql");

/// One server schema step, then its version in meta (PostgreSQL: in one
/// transaction; run under the schema lock).
fn upgrade_server(c: &Connection, step: &[ServerStep], to: usize) -> Result<()> {
    let pg = c.kind() == crate::sql::Kind::Postgres;
    let mut ddl = Vec::new();
    for change in step {
        match change {
            ServerStep::AddColumn { table, column, postgres, mysql } => {
                let present = match pg {
                    true => "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?1 AND column_name = ?2",
                    false => "SELECT count(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?1 AND column_name = ?2",
                };
                if c.query_row(present, params![table, column], |r| r.get::<_, i64>(0))? == 0 {
                    ddl.push(format!("ALTER TABLE {table} ADD COLUMN {column} {}", if pg { postgres } else { mysql }));
                }
            }
        }
    }
    if pg {
        let script = format!("BEGIN; {} UPDATE meta SET value = '{to}' WHERE key = 'schema_version'; COMMIT;", ddl.iter().map(|d| format!("{d};")).collect::<String>());
        if let Err(e) = c.execute_batch(&script) {
            let _ = c.execute_batch("ROLLBACK");
            return Err(e.into());
        }
    } else {
        for d in &ddl {
            c.execute_batch(d)?;
        }
        set_meta(c, "schema_version", &to.to_string())?;
    }
    Ok(())
}
const MYSQL_SCHEMA: &str = include_str!("schema/mysql.sql");

impl Db {
    /// The configured database: `db_url`'s server, else the SQLite file
    /// `db_path` (created if needed).
    pub fn from_config(cfg: &crate::Config) -> Result<Db> {
        match cfg.db_server()? {
            Some((url, opts)) => Self::connect(&url, &opts, cfg.keyring()?),
            None => Self::open_with(&cfg.db_path, cfg.keyring()?),
        }
    }

    /// A database server (its schema created if it has none).
    pub fn connect(url: &str, opts: &crate::sql::ServerOptions, keys: Keyring) -> Result<Db> {
        let conn = Connection::connect(url, opts).with_context(|| format!("connecting to {}", crate::sql::redact_url(url)))?;
        Self::setup(conn, keys, true)
    }

    /// The configured database, which must exist: a SQLite file, or a
    /// database server's database with freersp's schema (`db migrate` and
    /// `freersp-server serve` create them; a mistyped name is an error, not
    /// a new empty inventory).
    pub fn open_existing(cfg: &crate::Config) -> Result<Db> {
        match cfg.db_server()? {
            Some((url, opts)) => {
                let conn = Connection::connect(&url, &opts).with_context(|| format!("connecting to {}", crate::sql::redact_url(&url)))?;
                Self::setup(conn, cfg.keyring()?, false)
            }
            None if !cfg.db_path.exists() => anyhow::bail!("no database at {}: check -c/--db (`freersp db migrate` creates one)", cfg.db_path.display()),
            None => {
                // a freersp database (migrated by opening), not any file there
                let v: i64 = rusqlite::Connection::open_with_flags(&cfg.db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                    .and_then(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0)))
                    .with_context(|| format!("reading {}", cfg.db_path.display()))?;
                if v == 0 {
                    anyhow::bail!("{} is not a freersp database (no schema): check -c/--db (`freersp db migrate` creates one)", cfg.db_path.display());
                }
                Self::open_with(&cfg.db_path, cfg.keyring()?)
            }
        }
    }

    /// Open (creating if needed) and migrate the database at `path`, without
    /// a master key (UPPs of a database that has none are stored as they are).
    pub fn open(path: &Path) -> Result<Db> {
        Self::open_with(path, Keyring::plain())
    }

    /// Open with a keyring (master key for encryption at rest).
    pub fn open_with(path: &Path, keys: Keyring) -> Result<Db> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        if !path.exists() {
            // create with mode 600 before SQLite touches it
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
                    .with_context(|| format!("creating {}", path.display()))?;
            }
        }
        restrict_permissions(path)?;
        let conn = Connection::open_sqlite(path).with_context(|| format!("opening database {}", path.display()))?;
        let db = Self::setup(conn, keys, true)?;
        restrict_permissions(path)?;
        Ok(db)
    }

    /// In-memory database (tests).
    pub fn open_memory() -> Result<Db> {
        Self::setup(Connection::open_sqlite_memory()?, Keyring::plain(), true)
    }

    fn setup(conn: Connection, keys: Keyring, create: bool) -> Result<Db> {
        if let Some(c) = conn.sqlite() {
            c.busy_timeout(std::time::Duration::from_secs(10))?;
            c.pragma_update(None, "journal_mode", "WAL")?;
            c.pragma_update(None, "foreign_keys", "ON")?;
            c.pragma_update(None, "synchronous", "NORMAL")?;
            c.pragma_update(None, "secure_delete", "ON")?;
        }
        let mut db = Db { conn: Mutex::new(conn), keys: Arc::new(keys), migrated: (0, 0) };
        db.migrated = match db.kind() {
            crate::sql::Kind::Sqlite => db.migrate()?,
            _ => db.migrate_server(create)?,
        };
        if db.keys.encrypts() {
            let n = db.with(|c| db.keys.verify(c))?;
            tracing::debug!("master key unwraps {n} tenant data key(s)");
        }
        Ok(db)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // a panic while holding the lock must not take the whole server down:
        // SQLite rolls back the open transaction when it is dropped
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A database at an old schema version (tests of the migrations).
    #[doc(hidden)]
    pub fn open_at_version(path: &Path, version: usize) -> Result<Db> {
        let conn = rusqlite::Connection::open(path)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let conn = Connection::from_sqlite(conn);
        let db = Db { conn: Mutex::new(conn), keys: Arc::new(Keyring::plain()), migrated: (0, 0) };
        db.migrate_to(version)?;
        Ok(db)
    }

    /// Apply pending migrations; returns (from, to) versions (from 0: created).
    pub fn migrate(&self) -> Result<(usize, usize)> {
        match self.kind() {
            crate::sql::Kind::Sqlite => self.migrate_to(STEPS.len()),
            _ => self.migrate_server(true),
        }
    }

    /// A database server: create the schema if there is none (under the
    /// schema lock: several servers may start at once), check its version.
    fn migrate_server(&self, create: bool) -> Result<(usize, usize)> {
        let c = self.lock();
        let (schema, tables) = match c.kind() {
            crate::sql::Kind::Postgres => (POSTGRES_SCHEMA, "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'meta'"),
            _ => (MYSQL_SCHEMA, "SELECT count(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = 'meta'"),
        };
        c.lock_schema(true)?;
        let r = (|| -> Result<(usize, usize)> {
            let exists: i64 = c.query_row(tables, [], |r| r.get(0))?;
            if exists == 0 && !create {
                anyhow::bail!("no freersp schema in this database: check db_url (`freersp db migrate` creates it)");
            }
            if exists == 0 {
                // an empty database only (and only one whose tables are ours
                // is cleaned up after a failure, below)
                let any = match c.kind() {
                    crate::sql::Kind::Postgres => "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
                    _ => "SELECT count(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'",
                };
                let n: i64 = c.query_row(any, [], |r| r.get(0))?;
                if n > 0 {
                    anyhow::bail!("the database has {n} table(s) but no freersp schema (no table meta): use an empty database");
                }
                tracing::info!("creating the schema (version {SERVER_SCHEMA_VERSION}) in the {} database", c.kind().name());
                // (PostgreSQL: in one transaction; MySQL commits each DDL statement)
                let version = format!("INSERT INTO meta(`key`, value) VALUES ('schema_version', '{SERVER_SCHEMA_VERSION}');");
                let script = match c.kind() {
                    crate::sql::Kind::Postgres => format!("BEGIN;\n{schema}\n{};\nCOMMIT;", version.replace('`', "").trim_end_matches(';')),
                    _ => format!("{schema}\n{version}"),
                };
                if let Err(e) = c.execute_batch(&script) {
                    let mut msg = format!("creating the schema: {e}");
                    if c.kind() == crate::sql::Kind::Mysql {
                        // what was created before the error stays (MySQL commits
                        // each statement): remove it, so that the next start
                        // begins again in an empty database
                        // only this attempt's tables, and only while still holding the
                        // schema lock on this connection (lost: another server may
                        // have made the schema since; nothing is dropped then)
                        let undo = (|| -> Result<()> {
                            let mut st = c.prepare("SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'")?;
                            let present: Vec<String> = st.query_map([], |r| r.get(0))?.collect::<crate::sql::Result<_>>()?;
                            let ours = schema_tables(MYSQL_SCHEMA);
                            let drops: String = present.iter().filter(|t| ours.contains(t)).map(|t| format!("DROP TABLE IF EXISTS `{t}`;")).collect();
                            c.execute_batch(&format!("SET FOREIGN_KEY_CHECKS = 0; {drops} SET FOREIGN_KEY_CHECKS = 1"))?;
                            Ok(())
                        })();
                        match undo {
                            Ok(()) => msg.push_str(" (the tables created so far were removed)"),
                            Err(u) => msg.push_str(&format!(" (and removing the tables created so far failed: {u}; drop and create the database again)")),
                        }
                        if msg.contains("(1419)") {
                            msg.push_str(". With binary logging on, MySQL lets only SUPER create the schema's triggers unless SET GLOBAL log_bin_trust_function_creators = 1 (see docs/database.md)");
                        }
                    }
                    anyhow::bail!(msg);
                }
                return Ok((0, SERVER_SCHEMA_VERSION));
            }
            let v: usize = get_meta(&c, "schema_version")?.and_then(|v| v.parse().ok()).context(
                "the database has tables but no schema version (meta 'schema_version'): not a freersp database, or (MySQL) the schema's creation stopped part way: drop and create the database again",
            )?;
            if v > SERVER_SCHEMA_VERSION {
                anyhow::bail!("the database's schema (version {v}) is newer than this freersp's ({SERVER_SCHEMA_VERSION}): update freersp");
            }
            if v < SERVER_BASE_VERSION {
                anyhow::bail!("the database's schema is at version {v}, which this freersp cannot upgrade to {SERVER_SCHEMA_VERSION}");
            }
            for (i, step) in SERVER_STEPS.iter().enumerate().skip(v - SERVER_BASE_VERSION) {
                let to = SERVER_BASE_VERSION + i + 1;
                tracing::info!("upgrading the {} database's schema to version {to}", c.kind().name());
                upgrade_server(&c, step, to).with_context(|| format!("upgrading the schema to version {to}"))?;
            }
            Ok((v, SERVER_SCHEMA_VERSION))
        })();
        let _ = c.lock_schema(false);
        r
    }

    fn migrate_to(&self, target: usize) -> Result<(usize, usize)> {
        let mut guard = self.lock();
        let Some(c) = guard.sqlite_mut() else { unreachable!("the SQLite migrations") };
        let v: usize = c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
        if v > STEPS.len() {
            anyhow::bail!("the database's schema (version {v}) is newer than this freersp's ({}): update freersp", STEPS.len());
        }
        for (i, step) in STEPS.iter().enumerate().take(target).skip(v) {
            let rebuild = matches!(step, Step::Rebuild(_));
            if rebuild {
                // SQLite's table rebuild procedure: no FK enforcement while the
                // old table is dropped and the new one renamed; checked before commit
                c.pragma_update(None, "foreign_keys", "OFF")?;
            }
            let r = (|| -> Result<()> {
                let tx = c.transaction()?;
                match step {
                    Step::Sql(sql) | Step::Rebuild(sql) => tx.execute_batch(sql).with_context(|| format!("migration {}", i + 1))?,
                    Step::FixIccids => Self::fix_header_iccids(&tx).context("migration: re-reading UPP header ICCIDs")?,
                }
                if rebuild {
                    let bad: i64 = tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0))?;
                    if bad > 0 {
                        anyhow::bail!("migration {}: {bad} foreign key violation(s)", i + 1);
                    }
                }
                tx.pragma_update(None, "user_version", (i + 1) as i64)?;
                tx.commit()?;
                Ok(())
            })();
            if rebuild {
                c.pragma_update(None, "foreign_keys", "ON")?;
            }
            r?;
        }
        Ok((v, target.max(v)))
    }

    /// Early builds decoded the SAIP header ICCID as nibble-swapped BCD; it is
    /// plain BCD.  Re-derive every profile's ICCID from its UPP and fix the
    /// key (history and notifications keep pointing at the same profile id).
    /// A correction that would collide with another profile stops the
    /// migration: both rows hold the same IMSI/Ki and need a human decision.
    fn fix_header_iccids(c: &rusqlite::Connection) -> Result<()> {
        use rusqlite::OptionalExtension;
        let mut stmt = c.prepare("SELECT id, iccid, upp FROM profiles")?;
        let rows: Vec<(i64, String, Vec<u8>)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        for (id, iccid, upp) in rows {
            // (runs before encryption at rest exists: blobs are plaintext)
            let Ok(h) = rsp_asn1::saip::parse_header(&upp) else {
                tracing::warn!("profile #{id} ({iccid}): UPP header unreadable, ICCID not checked");
                continue;
            };
            if h.iccid == iccid {
                continue;
            }
            let clash: Option<i64> = c.query_row("SELECT id FROM profiles WHERE iccid=?1", [&h.iccid], |r| r.get(0)).optional()?;
            if let Some(other) = clash {
                anyhow::bail!("profile #{id} is stored as ICCID {iccid} but its UPP says {}, which profile #{other} already has: both rows hold the same subscriber; remove one, then restart", h.iccid);
            }
            c.execute("UPDATE profiles SET iccid=?1 WHERE id=?2", rusqlite::params![h.iccid, id])?;
            c.execute("UPDATE notifications SET iccid=?1 WHERE profile_id=?2", rusqlite::params![h.iccid, id])?;
            // (schema of this step: events has no tenant_id yet)
            c.execute(
                "INSERT INTO events(at, profile_id, actor, action, detail) VALUES (?1, ?2, 'system', 'migrate', ?3)",
                rusqlite::params![crate::util::now(), id, format!("ICCID corrected from {iccid} to {} (UPP header)", h.iccid)],
            )?;
            tracing::warn!("profile #{id}: ICCID corrected from {iccid} to {} (UPP header is plain BCD)", h.iccid);
        }
        Ok(())
    }

    /// After rewriting secrets (encryption of plaintext UPPs): push the WAL
    /// into the main file, truncate it and rebuild the file, so that old
    /// plaintext pages do not linger in the WAL or in free pages.
    /// `true`: done; `false`: a database server, whose files, logs and
    /// backups this cannot rewrite (only the pending mark is cleared).
    pub fn scrub(&self) -> Result<bool> {
        if self.kind() != crate::sql::Kind::Sqlite {
            self.with(|c| Ok(c.execute("DELETE FROM meta WHERE key=?1", [crate::store::META_SCRUB])?))?;
            return Ok(false);
        }
        let guard = self.lock();
        let Some(c) = guard.sqlite() else { unreachable!("SQLite") };
        let checkpoint = |c: &rusqlite::Connection| -> Result<()> {
            // (busy, log frames, checkpointed frames): busy = 1 when a reader
            // kept the WAL from being reset
            let busy: i64 = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if busy != 0 {
                anyhow::bail!("the WAL could not be truncated (another connection is reading): retried at the next start");
            }
            Ok(())
        };
        checkpoint(c)?;
        c.execute_batch("VACUUM")?;
        checkpoint(c)?;
        // done: forget the pending scrub
        c.execute("DELETE FROM meta WHERE key=?1", [crate::store::META_SCRUB])?;
        checkpoint(c)?;
        Ok(true)
    }

    /// Whether a scrub (after a conversion) is still pending.
    pub fn scrub_pending(&self) -> Result<bool> {
        self.with(|c| Ok(get_meta(c, crate::store::META_SCRUB)?.is_some()))
    }

    /// Run `f` with the connection (each statement on its own; on a
    /// database server, holding the database-wide lock: see `sql`).
    pub fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let c = self.lock();
        c.begin_shared()?;
        let _end = End(&c, false, false);
        f(&c)
    }

    /// Which database this is.
    pub fn kind(&self) -> crate::sql::Kind {
        self.lock().kind()
    }

    /// Run `f` inside a write transaction (SQLite: IMMEDIATE; a database
    /// server: holding the database-wide lock), committed if `f` returns
    /// Ok, rolled back otherwise (also on a panic).  A [`TxGuard`] of this
    /// thread runs first, in the same transaction.
    pub fn tx<T, E: From<anyhow::Error>>(&self, f: impl FnOnce(&Connection) -> std::result::Result<T, E>) -> std::result::Result<T, E> {
        let c = self.lock();
        c.begin_write().map_err(|e| E::from(e.into()))?;
        let mut end = End(&c, true, false);
        TX_GUARD.with(|g| match g.borrow().as_ref() {
            Some(check) => check(&c),
            None => Ok(()),
        })
        .map_err(E::from)?;
        let r = f(&c)?;
        c.commit().map_err(|e| E::from(e.into()))?;
        end.2 = true;
        Ok(r)
    }
}

/// Ends a `with` (releases the lock) or a `tx` (rolls back unless committed:
/// on an error or a panic).
struct End<'a>(&'a Connection, bool, bool);

impl Drop for End<'_> {
    fn drop(&mut self) {
        let r = match (self.1, self.2) {
            (false, _) => self.0.end_shared(),
            (true, false) => self.0.rollback(),
            (true, true) => Ok(()),
        };
        if let Err(e) = r {
            tracing::warn!("ending database work: {e}");
        }
    }
}

type GuardFn = std::rc::Rc<dyn Fn(&Connection) -> Result<()>>;

thread_local! {
    static TX_GUARD: std::cell::RefCell<Option<GuardFn>> = const { std::cell::RefCell::new(None) };
}

/// A check run at the start of every write transaction of the current
/// thread while the guard lives (e.g. "the caller still has write rights"),
/// so it holds atomically with the change, whichever function makes it.
/// Guards nest: an inner one runs after the outer one, and dropping it
/// brings back the outer alone.  Bound to its thread (not `Send`).
pub struct TxGuard {
    outer: Option<GuardFn>,
    _thread: std::marker::PhantomData<*const ()>,
}

impl TxGuard {
    pub fn set(check: impl Fn(&Connection) -> Result<()> + 'static) -> TxGuard {
        let outer = TX_GUARD.with(|g| g.borrow().clone());
        let both: GuardFn = match outer.clone() {
            Some(o) => std::rc::Rc::new(move |c: &Connection| {
                o(c)?;
                check(c)
            }),
            None => std::rc::Rc::new(check),
        };
        TX_GUARD.with(|g| *g.borrow_mut() = Some(both));
        TxGuard { outer, _thread: std::marker::PhantomData }
    }
}

impl Drop for TxGuard {
    fn drop(&mut self) {
        let outer = self.outer.take();
        TX_GUARD.with(|g| *g.borrow_mut() = outer);
    }
}

// ---------------------------------------------------------------- row types

pub mod state {
    pub const AVAILABLE: &str = "available";
    pub const RESERVED: &str = "reserved";
    pub const DOWNLOADED: &str = "downloaded";
    pub const INSTALLED: &str = "installed";
    pub const ENABLED: &str = "enabled";
    pub const DISABLED: &str = "disabled";
    pub const DELETED: &str = "deleted";
    pub const RETIRED: &str = "retired";
    pub const FAILED: &str = "failed";
    pub const ALL: &[&str] = &[AVAILABLE, RESERVED, DOWNLOADED, INSTALLED, ENABLED, DISABLED, DELETED, RETIRED, FAILED];
    /// Installed on an eUICC (in any state).
    pub const ON_EUICC: &[&str] = &[INSTALLED, ENABLED, DISABLED];
}

pub mod session_state {
    pub const INITIATED: &str = "initiated";
    pub const AUTHENTICATED: &str = "authenticated";
    pub const BPP_SENT: &str = "bpp_sent";
    pub const COMPLETED: &str = "completed";
    pub const CANCELLED: &str = "cancelled";
    pub const FAILED: &str = "failed";
    pub const EXPIRED: &str = "expired";
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Profile {
    pub id: i64,
    pub iccid: String,
    pub name: Option<String>,
    pub msisdn: Option<String>,
    pub imsi: Option<String>,
    pub spn: Option<String>,
    pub state: String,
    pub eid: Option<String>,
    pub order_id: Option<i64>,
    pub upp_size: i64,
    pub created_at: i64,
    pub updated_at: i64,
    /// seqNumber of the last notification applied, and the EID that sent it.
    pub last_seq: Option<i64>,
    pub last_seq_eid: Option<String>,
    pub tenant_id: i64,
    /// moves on whenever the eUICC binding ends or changes
    #[serde(skip)]
    pub binding_gen: i64,
    /// the current binding's installation was confirmed
    #[serde(skip)]
    pub binding_confirmed: bool,
    /// a label set at import (spreadsheet GROUP column)
    pub group_name: Option<String>,
    /// the template the profile was built from
    pub template_id: Option<i64>,
}

pub const PROFILE_COLS: &str = "id, iccid, name, msisdn, imsi, spn, state, eid, order_id, length(upp), created_at, updated_at, last_seq, last_seq_eid, tenant_id, binding_gen, binding_confirmed, group_name, template_id";

impl Profile {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        Ok(Profile {
            id: r.get(0)?,
            iccid: r.get(1)?,
            name: r.get(2)?,
            msisdn: r.get(3)?,
            imsi: r.get(4)?,
            spn: r.get(5)?,
            state: r.get(6)?,
            eid: r.get(7)?,
            order_id: r.get(8)?,
            upp_size: r.get(9)?,
            created_at: r.get(10)?,
            updated_at: r.get(11)?,
            last_seq: r.get(12)?,
            last_seq_eid: r.get(13)?,
            tenant_id: r.get(14)?,
            binding_gen: r.get(15)?,
            binding_confirmed: r.get::<_, i64>(16)? != 0,
            group_name: r.get(17)?,
            template_id: r.get(18)?,
        })
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Order {
    pub id: i64,
    pub matching_id: String,
    pub kind: String,
    pub max_downloads: Option<i64>,
    pub downloads: i64,
    pub bound_eid: Option<String>,
    pub cc_required: bool,
    #[serde(skip)]
    pub confirmation_code_hash: Option<String>,
    pub cc_failures: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
    pub note: Option<String>,
    pub tenant_id: i64,
}

pub const ORDER_COLS: &str =
    "id, matching_id, kind, max_downloads, downloads, bound_eid, confirmation_code_hash, cc_failures, expires_at, revoked_at, created_at, note, tenant_id";

impl Order {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        let cch: Option<String> = r.get(6)?;
        Ok(Order {
            id: r.get(0)?,
            matching_id: r.get(1)?,
            kind: r.get(2)?,
            max_downloads: r.get(3)?,
            downloads: r.get(4)?,
            bound_eid: r.get(5)?,
            cc_required: cch.is_some(),
            confirmation_code_hash: cch,
            cc_failures: r.get(7)?,
            expires_at: r.get(8)?,
            revoked_at: r.get(9)?,
            created_at: r.get(10)?,
            note: r.get(11)?,
            tenant_id: r.get(12)?,
        })
    }

    /// Status for display: active, expired, revoked, exhausted.
    pub fn status(&self, now: i64) -> &'static str {
        if self.revoked_at.is_some() {
            "revoked"
        } else if self.expires_at.map(|e| e <= now).unwrap_or(false) {
            "expired"
        } else if self.max_downloads.map(|m| self.downloads >= m).unwrap_or(false) {
            "exhausted"
        } else {
            "active"
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub transaction_id: String,
    pub order_id: Option<i64>,
    pub profile_id: Option<i64>,
    pub eid: Option<String>,
    pub state: String,
    pub remote_addr: Option<String>,
    pub credential: String,
    #[serde(serialize_with = "ser_hex")]
    pub ci_pkid: Vec<u8>,
    #[serde(skip)]
    pub server_challenge: Vec<u8>,
    pub matching_id_hash: Option<String>,
    #[serde(skip)]
    pub euicc_cert: Option<Vec<u8>>,
    #[serde(skip)]
    pub eum_cert: Option<Vec<u8>>,
    #[serde(skip)]
    pub profile_metadata: Option<Vec<u8>>,
    #[serde(skip)]
    pub smdp_signature2: Option<Vec<u8>>,
    pub cc_required: bool,
    #[serde(skip)]
    pub euicc_otpk: Option<Vec<u8>>,
    #[serde(skip)]
    pub smdp_ot_sk: Option<zeroize::Zeroizing<Vec<u8>>>,
    pub created_at: i64,
    pub updated_at: i64,
    pub error: Option<String>,
    pub tenant_id: Option<i64>,
    /// the profile's binding generation when this session reserved it
    #[serde(skip)]
    pub binding_gen: Option<i64>,
    /// the User-Agent of initiateAuthentication (the device's LPA)
    pub user_agent: Option<String>,
}

fn ser_hex<S: serde::Serializer>(v: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode_upper(v))
}

pub const SESSION_COLS: &str = "transaction_id, order_id, profile_id, eid, state, remote_addr, credential, ci_pkid, server_challenge, matching_id_hash, euicc_cert, eum_cert, profile_metadata, smdp_signature2, cc_required, euicc_otpk, smdp_ot_sk, created_at, updated_at, error, tenant_id, binding_gen, user_agent";

impl Session {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        let sk: Option<Vec<u8>> = r.get(16)?;
        Ok(Session {
            transaction_id: r.get(0)?,
            order_id: r.get(1)?,
            profile_id: r.get(2)?,
            eid: r.get(3)?,
            state: r.get(4)?,
            remote_addr: r.get(5)?,
            credential: r.get(6)?,
            ci_pkid: r.get(7)?,
            server_challenge: r.get(8)?,
            matching_id_hash: r.get(9)?,
            euicc_cert: r.get(10)?,
            eum_cert: r.get(11)?,
            profile_metadata: r.get(12)?,
            smdp_signature2: r.get(13)?,
            cc_required: r.get::<_, i64>(14)? != 0,
            euicc_otpk: r.get(15)?,
            smdp_ot_sk: sk.map(zeroize::Zeroizing::new),
            created_at: r.get(17)?,
            updated_at: r.get(18)?,
            error: r.get(19)?,
            tenant_id: r.get(20)?,
            binding_gen: r.get(21)?,
            user_agent: r.get(22)?,
        })
    }

    pub fn is_active(&self) -> bool {
        matches!(self.state.as_str(), session_state::INITIATED | session_state::AUTHENTICATED | session_state::BPP_SENT)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Notification {
    pub id: i64,
    pub received_at: i64,
    pub remote_addr: Option<String>,
    pub kind: String,
    pub eid: Option<String>,
    pub iccid: Option<String>,
    pub operation: Option<String>,
    pub seq_number: Option<i64>,
    pub final_result: Option<String>,
    pub notification_address: Option<String>,
    pub transaction_id: Option<String>,
    pub profile_id: Option<i64>,
    pub signature_ok: bool,
    pub flags: Option<String>,
    pub raw_size: i64,
    pub tenant_id: Option<i64>,
}

pub const NOTIFICATION_COLS: &str = "id, received_at, remote_addr, kind, eid, iccid, operation, seq_number, final_result, notification_address, transaction_id, profile_id, signature_ok, flags, length(raw), tenant_id";

impl Notification {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        Ok(Notification {
            id: r.get(0)?,
            received_at: r.get(1)?,
            remote_addr: r.get(2)?,
            kind: r.get(3)?,
            eid: r.get(4)?,
            iccid: r.get(5)?,
            operation: r.get(6)?,
            seq_number: r.get(7)?,
            final_result: r.get(8)?,
            notification_address: r.get(9)?,
            transaction_id: r.get(10)?,
            profile_id: r.get(11)?,
            signature_ok: r.get::<_, i64>(12)? != 0,
            flags: r.get(13)?,
            raw_size: r.get(14)?,
            tenant_id: r.get(15)?,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub id: i64,
    pub at: i64,
    pub profile_id: Option<i64>,
    pub order_id: Option<i64>,
    pub actor: String,
    pub action: String,
    pub detail: Option<String>,
    /// ICCID of the profile, joined for display.
    pub iccid: Option<String>,
    pub tenant_id: Option<i64>,
}

impl Event {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        Ok(Event {
            id: r.get(0)?,
            at: r.get(1)?,
            profile_id: r.get(2)?,
            order_id: r.get(3)?,
            actor: r.get(4)?,
            action: r.get(5)?,
            detail: r.get(6)?,
            iccid: r.get(7)?,
            tenant_id: r.get(8)?,
        })
    }
}

/// One row of the ES9+ request log.
#[derive(Debug, Clone, Serialize)]
pub struct Es9Request {
    pub id: i64,
    pub at: i64,
    pub function: String,
    pub remote_addr: Option<String>,
    pub transaction_id: Option<String>,
    pub eid: Option<String>,
    pub matching_id_hash: Option<String>,
    pub order_id: Option<i64>,
    pub profile_id: Option<i64>,
    pub iccid: Option<String>,
    pub result: String,
    pub message: Option<String>,
    pub duration_ms: Option<i64>,
    pub tenant_id: Option<i64>,
    pub user_agent: Option<String>,
}

pub const ES9_REQUEST_COLS: &str = "id, at, function, remote_addr, transaction_id, eid, matching_id_hash, order_id, profile_id, iccid, result, message, duration_ms, tenant_id, user_agent";

impl Es9Request {
    pub fn from_row(r: &Row<'_>) -> crate::sql::Result<Self> {
        Ok(Es9Request {
            id: r.get(0)?,
            at: r.get(1)?,
            function: r.get(2)?,
            remote_addr: r.get(3)?,
            transaction_id: r.get(4)?,
            eid: r.get(5)?,
            matching_id_hash: r.get(6)?,
            order_id: r.get(7)?,
            profile_id: r.get(8)?,
            iccid: r.get(9)?,
            result: r.get(10)?,
            message: r.get(11)?,
            duration_ms: r.get(12)?,
            tenant_id: r.get(13)?,
            user_agent: r.get(14)?,
        })
    }
}

/// Audit details are bounded (they may quote user input).
fn bounded(detail: &str) -> Option<String> {
    if detail.is_empty() {
        return None;
    }
    const MAX: usize = 2000;
    if detail.len() <= MAX {
        return Some(detail.to_string());
    }
    let mut end = MAX;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}…", &detail[..end]))
}

/// Append to the audit log (the tenant is that of the profile or order).
pub fn log_event(c: &Connection, profile_id: Option<i64>, order_id: Option<i64>, actor: &str, action: &str, detail: &str) -> Result<()> {
    let detail = bounded(detail);
    c.execute(
        "INSERT INTO events(at, profile_id, order_id, actor, action, detail, tenant_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6,
           coalesce((SELECT tenant_id FROM profiles WHERE id = ?2), (SELECT tenant_id FROM orders WHERE id = ?3)))",
        crate::params![crate::util::now(), profile_id, order_id, actor, action, detail],
    )?;
    Ok(())
}

/// A database setting (`meta` table).
pub fn get_meta(c: &Connection, key: &str) -> Result<Option<String>> {
    Ok(c.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0)).optional()?)
}

pub fn set_meta(c: &Connection, key: &str, value: &str) -> Result<()> {
    c.execute("INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, value])?;
    Ok(())
}

/// Take or renew the lease `name` for `seconds` (several servers on one
/// database: the work it covers runs on one at a time).  `holder` names
/// this server; `false`: another holds it.  Call it in `Db::tx` (which on
/// SQLite is BEGIN IMMEDIATE: two processes on one file take turns too).
pub fn take_lease(c: &Connection, name: &str, holder: &str, seconds: i64) -> Result<bool> {
    let key = format!("lease:{name}");
    // the database's clock: the same for every server
    let now: i64 = match c.kind() {
        crate::sql::Kind::Sqlite => crate::util::now(),
        crate::sql::Kind::Postgres => c.query_row("SELECT CAST(extract(epoch FROM clock_timestamp()) AS BIGINT)", [], |r| r.get(0))?,
        crate::sql::Kind::Mysql => c.query_row("SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)", [], |r| r.get(0))?,
    };
    let until = now.checked_add(seconds).context("lease: time out of range")?;
    if let Some(v) = get_meta(c, &key)? {
        if let Some((h, until)) = v.rsplit_once(' ') {
            if h != holder && until.parse::<i64>().is_ok_and(|u| u > now) {
                return Ok(false);
            }
        }
    }
    set_meta(c, &key, &format!("{holder} {until}"))?;
    Ok(true)
}

/// Write the WAL into the database and truncate it, so deleted rows (zeroed
/// by `secure_delete`) do not linger there.  `false`: not done (another
/// process was reading); try again later.
pub fn checkpoint(db: &Db) -> bool {
    // (busy, log frames, checkpointed frames); a database server: nothing to do
    match db.with(|c| match c.sqlite() {
        Some(s) => Ok(s.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0))?),
        None => Ok(0),
    }) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => {
            tracing::debug!("checkpoint: {e:#}");
            false
        }
    }
}

/// Append an entry about a profile that only the platform sees (e.g. traffic
/// that cannot be attributed to the profile's current binding).
pub fn log_platform_event(c: &Connection, profile_id: Option<i64>, actor: &str, action: &str, detail: &str) -> Result<()> {
    c.execute(
        "INSERT INTO events(at, profile_id, actor, action, detail, tenant_id) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        crate::params![crate::util::now(), profile_id, actor, action, bounded(detail)],
    )?;
    Ok(())
}

/// Append a tenant-level entry (members, keys, settings) to the audit log.
pub fn log_tenant_event(c: &Connection, tenant_id: Option<i64>, actor: &str, action: &str, detail: &str) -> Result<()> {
    c.execute(
        "INSERT INTO events(at, actor, action, detail, tenant_id) VALUES (?1, ?2, ?3, ?4, ?5)",
        crate::params![crate::util::now(), actor, action, bounded(detail), tenant_id],
    )?;
    Ok(())
}

/// The profile with `iccid` in `scope`.  Across all tenants the ICCID must
/// be unambiguous.
pub fn get_profile_by_iccid(c: &Connection, scope: crate::tenancy::Scope, iccid: &str) -> Result<Option<Profile>> {
    let mut stmt = c.prepare(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE iccid = ?1 AND (tenant_id = ?2 OR ?2 IS NULL) LIMIT 2"))?;
    let mut rows: Vec<Profile> = stmt.query_map(params![iccid, scope.tenant()], Profile::from_row)?.collect::<crate::sql::Result<_>>()?;
    if rows.len() > 1 {
        anyhow::bail!("ICCID {iccid} exists in several tenants: select one (--tenant / X-RSP-Tenant)");
    }
    Ok(rows.pop())
}

pub fn get_profile(c: &Connection, id: i64) -> Result<Option<Profile>> {
    Ok(c.query_row(&format!("SELECT {PROFILE_COLS} FROM profiles WHERE id = ?1"), [id], Profile::from_row).optional()?)
}

pub fn get_order(c: &Connection, id: i64) -> Result<Option<Order>> {
    Ok(c.query_row(&format!("SELECT {ORDER_COLS} FROM orders WHERE id = ?1"), [id], Order::from_row).optional()?)
}

pub fn get_order_by_mid(c: &Connection, mid: &str) -> Result<Option<Order>> {
    Ok(c.query_row(&format!("SELECT {ORDER_COLS} FROM orders WHERE matching_id = ?1"), [mid], Order::from_row).optional()?)
}

pub fn get_session(c: &Connection, tid: &str) -> Result<Option<Session>> {
    Ok(c.query_row(&format!("SELECT {SESSION_COLS} FROM sessions WHERE transaction_id = ?1"), [tid], Session::from_row).optional()?)
}

/// The stored (possibly encrypted) UPP of a profile and its tenant's wrapped data key.
pub fn profile_upp(c: &Connection, id: i64) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let (stored, tenant_id): (Vec<u8>, i64) = c.query_row("SELECT upp, tenant_id FROM profiles WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok((stored, Keyring::wrapped_dek(c, tenant_id)?))
}
