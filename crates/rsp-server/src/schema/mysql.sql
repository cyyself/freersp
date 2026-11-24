-- The schema at version 16 (the SQLite migrations' result), for MySQL
-- 8.0.19+.  INTEGER is BIGINT; text that is indexed is VARCHAR(255), other
-- text MEDIUMTEXT, binary data LONGBLOB.  Text compares as SQLite's: by its
-- bytes, without padding (utf8mb4_0900_bin; LIKE is made case-insensitive
-- per statement, as SQLite's).
-- SQLite's partial unique indexes are unique indexes on generated columns
-- that are NULL where the index does not apply.  `key` and `function` are
-- reserved words.

CREATE TABLE tenants(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  slug VARCHAR(255) UNIQUE NOT NULL,
  name MEDIUMTEXT NOT NULL,
  status VARCHAR(32) NOT NULL CHECK(status IN ('pending','active','suspended')),
  max_profiles BIGINT,
  max_downloads_per_month BIGINT,
  extra_imsi_prefixes MEDIUMTEXT,
  allow_applets BIGINT NOT NULL DEFAULT 0,
  dek_wrapped LONGBLOB,
  created_at BIGINT NOT NULL,
  approved_at BIGINT,
  note MEDIUMTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE users(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(255) UNIQUE NOT NULL,
  name MEDIUMTEXT,
  password_hash MEDIUMTEXT,
  status VARCHAR(32) NOT NULL CHECK(status IN ('unverified','active','disabled')),
  is_platform_admin BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  last_login_at BIGINT,
  failed_logins BIGINT NOT NULL DEFAULT 0,
  locked_until BIGINT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE api_keys(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  name MEDIUMTEXT NOT NULL,
  key_hash VARCHAR(255) UNIQUE NOT NULL,
  role VARCHAR(32) NOT NULL CHECK(role IN ('operator','viewer')),
  created_by BIGINT,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT,
  revoked_at BIGINT,
  INDEX api_keys_tenant(tenant_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  FOREIGN KEY (created_by) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE memberships(
  tenant_id BIGINT NOT NULL,
  user_id BIGINT NOT NULL,
  role VARCHAR(32) NOT NULL CHECK(role IN ('owner','operator','viewer')),
  created_at BIGINT NOT NULL,
  PRIMARY KEY(tenant_id, user_id),
  INDEX memberships_user(user_id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE user_sessions(
  token_hash VARCHAR(255) PRIMARY KEY,
  user_id BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  last_seen_at BIGINT NOT NULL,
  ip MEDIUMTEXT,
  user_agent MEDIUMTEXT,
  INDEX user_sessions_user(user_id),
  FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE email_tokens(
  token_hash VARCHAR(255) PRIMARY KEY,
  purpose VARCHAR(32) NOT NULL CHECK(purpose IN ('verify','reset','invite')),
  user_id BIGINT,
  tenant_id BIGINT,
  role MEDIUMTEXT,
  email MEDIUMTEXT NOT NULL,
  created_by BIGINT,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at BIGINT,
  INDEX email_tokens_tenant(tenant_id, purpose),
  FOREIGN KEY (user_id) REFERENCES users(id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE outbox(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  to_addr MEDIUMTEXT NOT NULL,
  subject MEDIUMTEXT NOT NULL,
  body MEDIUMTEXT,
  created_at BIGINT NOT NULL,
  sent_at BIGINT,
  attempts BIGINT NOT NULL DEFAULT 0,
  error MEDIUMTEXT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE profile_templates(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  name VARCHAR(255) NOT NULL,
  shared BIGINT NOT NULL DEFAULT 0,
  settings MEDIUMTEXT NOT NULL,
  base LONGBLOB NOT NULL,
  base_info MEDIUMTEXT NOT NULL,
  op LONGBLOB,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  UNIQUE(tenant_id, name),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE orders(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  matching_id VARCHAR(255) UNIQUE NOT NULL,
  kind VARCHAR(32) NOT NULL CHECK(kind IN ('single','pool','bundle')),
  max_downloads BIGINT,
  downloads BIGINT NOT NULL DEFAULT 0,
  bound_eid VARCHAR(255),
  confirmation_code_hash MEDIUMTEXT,
  cc_failures BIGINT NOT NULL DEFAULT 0,
  expires_at BIGINT,
  revoked_at BIGINT,
  created_at BIGINT NOT NULL,
  note MEDIUMTEXT,
  bind_provisional BIGINT NOT NULL DEFAULT 0,
  tenant_id BIGINT NOT NULL DEFAULT 1,
  INDEX orders_bound_eid(bound_eid),
  INDEX orders_tenant(tenant_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE profiles(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  iccid VARCHAR(255) NOT NULL,
  name MEDIUMTEXT,
  msisdn MEDIUMTEXT,
  imsi MEDIUMTEXT,
  spn MEDIUMTEXT,
  upp LONGBLOB NOT NULL,
  state VARCHAR(32) NOT NULL,
  eid VARCHAR(255),
  order_id BIGINT,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  last_seq BIGINT,
  last_seq_eid MEDIUMTEXT,
  tenant_upload BIGINT NOT NULL DEFAULT 0,
  binding_gen BIGINT NOT NULL DEFAULT 0,
  binding_confirmed BIGINT NOT NULL DEFAULT 0,
  group_name VARCHAR(255),
  template_id BIGINT,
  UNIQUE(tenant_id, iccid),
  INDEX profiles_eid(eid),
  INDEX profiles_group(tenant_id, group_name),
  INDEX profiles_iccid(iccid),
  INDEX profiles_order(order_id),
  INDEX profiles_state(tenant_id, state),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id),
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (template_id) REFERENCES profile_templates(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE order_profiles(
  order_id BIGINT NOT NULL,
  profile_id BIGINT NOT NULL,
  position BIGINT NOT NULL,
  PRIMARY KEY(order_id, profile_id),
  INDEX order_profiles_profile(profile_id),
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (profile_id) REFERENCES profiles(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE sessions(
  transaction_id VARCHAR(255) PRIMARY KEY,
  order_id BIGINT,
  profile_id BIGINT,
  eid MEDIUMTEXT,
  state VARCHAR(32) NOT NULL,
  remote_addr MEDIUMTEXT,
  credential MEDIUMTEXT NOT NULL,
  ci_pkid LONGBLOB NOT NULL,
  server_challenge LONGBLOB NOT NULL,
  matching_id_hash MEDIUMTEXT,
  euicc_cert LONGBLOB,
  eum_cert LONGBLOB,
  profile_metadata LONGBLOB,
  smdp_signature2 LONGBLOB,
  cc_required BIGINT NOT NULL DEFAULT 0,
  euicc_otpk LONGBLOB,
  smdp_ot_sk LONGBLOB,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  error MEDIUMTEXT,
  tenant_id BIGINT,
  binding_gen BIGINT,
  user_agent MEDIUMTEXT,
  bpp_count BIGINT NOT NULL DEFAULT 0,
  INDEX sessions_profile(profile_id),
  INDEX sessions_state(state),
  INDEX sessions_tenant(tenant_id, created_at),
  INDEX sessions_updated(updated_at),
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (profile_id) REFERENCES profiles(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE notifications(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  received_at BIGINT NOT NULL,
  remote_addr MEDIUMTEXT,
  kind VARCHAR(32) NOT NULL,
  eid VARCHAR(255),
  iccid VARCHAR(255),
  operation MEDIUMTEXT,
  seq_number BIGINT,
  final_result MEDIUMTEXT,
  notification_address MEDIUMTEXT,
  transaction_id MEDIUMTEXT,
  profile_id BIGINT,
  signature_ok BIGINT NOT NULL,
  flags MEDIUMTEXT,
  raw LONGBLOB NOT NULL,
  tenant_id BIGINT,
  -- UNIQUE(eid, seq_number, kind) WHERE signature_ok = 1
  dedup_eid VARCHAR(255) AS (IF(signature_ok = 1, eid, NULL)) STORED,
  UNIQUE notifications_dedup(dedup_eid, seq_number, kind),
  INDEX notifications_iccid(iccid),
  INDEX notifications_tenant(tenant_id, id),
  INDEX notifications_unverified(signature_ok, id),
  -- (the duplicate check asks for eid; the unique index above is on dedup_eid)
  INDEX notifications_eid_seq(eid, seq_number, kind)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE notification_seq(
  eid VARCHAR(255) NOT NULL,
  iccid VARCHAR(255) NOT NULL,
  last_seq BIGINT NOT NULL,
  PRIMARY KEY(eid, iccid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE events(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at BIGINT NOT NULL,
  profile_id BIGINT,
  order_id BIGINT,
  actor MEDIUMTEXT NOT NULL,
  action VARCHAR(255) NOT NULL,
  detail MEDIUMTEXT,
  tenant_id BIGINT,
  INDEX events_action_at(action, at),
  INDEX events_order(order_id),
  INDEX events_profile(profile_id),
  INDEX events_tenant(tenant_id, id),
  INDEX events_tenant_action_at(tenant_id, action, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE deliveries(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id BIGINT NOT NULL,
  month BIGINT NOT NULL,
  profile_id BIGINT NOT NULL,
  eid MEDIUMTEXT NOT NULL,
  transaction_id MEDIUMTEXT,
  at BIGINT NOT NULL,
  INDEX deliveries_tenant_month(tenant_id, month)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE es9p_requests(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  at BIGINT NOT NULL,
  `function` MEDIUMTEXT NOT NULL,
  remote_addr MEDIUMTEXT,
  transaction_id MEDIUMTEXT,
  eid VARCHAR(255),
  matching_id_hash MEDIUMTEXT,
  order_id BIGINT,
  profile_id BIGINT,
  iccid MEDIUMTEXT,
  result MEDIUMTEXT NOT NULL,
  message MEDIUMTEXT,
  duration_ms BIGINT,
  tenant_id BIGINT,
  user_agent MEDIUMTEXT,
  INDEX es9p_requests_at(at),
  INDEX es9p_requests_eid(eid),
  INDEX es9p_requests_order(order_id),
  INDEX es9p_requests_tenant(tenant_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE smds_events(
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  event_id VARCHAR(255) NOT NULL,
  eid VARCHAR(255) NOT NULL,
  rsp_server_address MEDIUMTEXT NOT NULL,
  order_id BIGINT,
  tenant_id BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  created_by MEDIUMTEXT,
  retrieved_at BIGINT,
  retrievals BIGINT NOT NULL DEFAULT 0,
  deleted_at BIGINT,
  delete_reason MEDIUMTEXT,
  -- UNIQUE(event_id) WHERE deleted_at IS NULL
  open_event_id VARCHAR(255) AS (IF(deleted_at IS NULL, event_id, NULL)) STORED,
  UNIQUE smds_events_open(open_event_id),
  INDEX smds_events_eid(eid, deleted_at),
  INDEX smds_events_order(order_id),
  INDEX smds_events_tenant(tenant_id, created_at),
  FOREIGN KEY (order_id) REFERENCES orders(id),
  FOREIGN KEY (tenant_id) REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE smds_sessions(
  transaction_id VARCHAR(255) PRIMARY KEY,
  state VARCHAR(32) NOT NULL,
  remote_addr MEDIUMTEXT,
  credential MEDIUMTEXT NOT NULL,
  ci_pkid LONGBLOB NOT NULL,
  server_challenge LONGBLOB NOT NULL,
  eid MEDIUMTEXT,
  events BIGINT,
  error MEDIUMTEXT,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  INDEX smds_sessions_created(created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- a binding that ends (the EID changes) moves the generation on
CREATE TRIGGER profiles_binding_gen BEFORE UPDATE ON profiles FOR EACH ROW
BEGIN
  IF OLD.eid IS NOT NULL AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid)) THEN
    SET NEW.binding_gen = NEW.binding_gen + 1;
    SET NEW.binding_confirmed = 0;
  END IF;
END;

-- a delivered copy that is deleted or unbound leaves its (EID, ICCID) history marker
CREATE TRIGGER profiles_history_unbind AFTER UPDATE ON profiles FOR EACH ROW
BEGIN
  IF OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available') AND (NEW.eid IS NULL OR upper(NEW.eid) <> upper(OLD.eid)) THEN
    INSERT IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
  END IF;
END;

CREATE TRIGGER profiles_history_delete AFTER DELETE ON profiles FOR EACH ROW
BEGIN
  IF OLD.eid IS NOT NULL AND OLD.state NOT IN ('reserved', 'available') THEN
    INSERT IGNORE INTO notification_seq(eid, iccid, last_seq) VALUES (upper(OLD.eid), OLD.iccid, 0);
  END IF;
END;

-- the default tenant (owns the platform's own profiles)
INSERT INTO tenants(id, slug, name, status, created_at, approved_at, note)
  VALUES (1, 'default', 'Default', 'active', UNIX_TIMESTAMP(), UNIX_TIMESTAMP(), 'owns the data from before multi-tenancy');

-- meta last: a creation that stopped part way leaves no meta (freersp then
-- sees other tables and no schema of its own)
CREATE TABLE meta(`key` VARCHAR(255) PRIMARY KEY, value MEDIUMTEXT NOT NULL)
  ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
