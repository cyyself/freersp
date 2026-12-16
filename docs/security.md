# Security

## Network, files and processes

**`freersp-server serve`** opens only TCP listeners, each on its own
configured address. It listens on no UDP or Unix-domain socket. With
`db_url` it connects to the database server (a Unix socket if the URL names
one; the system's resolver, which may use UDP, for its name).

| Listener | Default | When | Serves |
|---|---|---|---|
| `es9p.listen` | `127.0.0.1:8080` | always | ES9+ for LPAs, plus ES11 when `[smds] enabled`, the test eSIM page's codes when they name the SM-DP+'s address (by default; handed over to its database) or `demo.listen` is the same address, and the portal when `portal.listen` is the same address (told apart by host name). Plain HTTP behind a TLS proxy, or built-in TLS with `es9p.tls`. |
| `admin.listen` | `127.0.0.1:8081` | with an admin token (none: skipped with a warning; shorter than 16 characters: refused), unless `admin.enabled = false` | Admin API with a bearer token, and the web console with `admin.web_ui`. A non-loopback address needs TLS and `admin.allowed_clients`. |
| `portal.listen` | `127.0.0.1:8082` | only with `[portal] enabled`, unless it is the ES9+ address | Multi-tenant portal and tenant API, and with `[demo] enabled` the test eSIM page's API (no accounts). A non-loopback address needs TLS. |
| `demo.listen` | `127.0.0.1:8085` | only with `[demo] enabled` and a `demo.smdp_address` of its own, unless it is the ES9+ address | ES9+ for the test eSIM page's activation codes (`demo.smdp_address`), on the demo database. TLS as `[es9p]`. |

The server makes **no outbound connections** other than to its database
server with `db_url` (PostgreSQL or MySQL; to another host over TLS with the
certificate checked by default, [database.md](database.md#tls)): no
telemetry, no update checks, no CRL or OCSP fetching. Its only child process is
`portal.mail_command`, and only with `[portal] mail = true`. That program may
connect to a mail server.

Files:

* **Written:** with SQLite, the database at `db_path`, with its `-wal` and
  `-shm` files, all mode 600 (on Unix; nothing with `db_url`); the test eSIM
  page's database `demo.db` in its own directory (`demo.dir`, mode 700),
  with `[demo]`, or when it exists with `[demo]` off (its expired profiles
  are still deleted).
* **Read:** the configuration, certificates and keys, the master key, the
  admin token, `db_password_file` and `db_ca_file`. A token or password file
  every user can read is refused; a group-readable one is warned about.
* **Under systemd:** the shipped unit runs as an unprivileged dynamic user,
  with no capabilities, a read-only system (`ProtectSystem=strict`), and
  `StateDirectory` as its writable state (plus a private `/tmp`). To bind ports below 1024
  directly, add `AmbientCapabilities=` and `CapabilityBoundingSet=`
  `CAP_NET_BIND_SERVICE`, or keep nginx in front.

**`freersp-server web`** (console host) has one TCP listener, `listen` in
`web.toml` (default `127.0.0.1:8090`). Its one outbound connection goes to
`upstream`, the SM-DP+ admin API: HTTPS with a pinned CA, or plain HTTP to a
loopback address only (an SSH tunnel's end).

**`freersp` on the server** (`-c CONFIG`: `profile`, `order`, `tenant`, `db`,
...) opens no listener. It works on the SQLite database, which must exist
(only `db migrate` creates it), or connects to the database server of
`db_url` or `RSP_DB_URL`. `db copy` reads the SQLite file and connects to the
server named by `--to` only; `whoami` opens no database. Files it writes:

| Command | Writes | Mode |
|---|---|---|
| any command on the database | the database at `db_path` with its `-wal` and `-shm` files (SQLite) | 600 |
| `certs generate` | its output directory; new directories are 700 | keys 600 |
| `gen-token --out`, `gen-master-key --out` | a new file (never overwritten) | 600 |
| `gen-admin-tls --out DIR` | the CA, the certificate and their keys, new files | keys 600, certificates 644 |
| `--qr DIR` | QR codes, named `order-<id>` | 600 |
| `template build --out` | CSV results with activation codes, replaced by renaming | 600 |
| `man --out DIR` | manual pages | umask |

**`freersp` as an organisation** (`freersp login`) opens no listener. It makes outbound HTTPS
connections to the configured portal only: the system's DNS resolver, then
TLS against the public web PKI roots plus `--ca-file`. Plain HTTP is allowed
only to the local machine.

Files it writes:

* `$XDG_CONFIG_HOME/freersp/login.toml` (else `~/.config/freersp/`), mode
  600; the directory is made mode 700 when it is created.
* QR files with `--qr`, and `template build --out` results, mode 600.

Ki, OPc, API keys and passwords reach it through files, standard input, a
prompt that does not echo, or for the organisation's API key the
`FREERSP_API_KEY` environment variable (visible to the user's other
processes); not through command-line arguments. Exceptions: card PINs,
PUKs, ADM1 and confirmation codes are options of their commands, and a
database URL (`db copy --to`) may hold a password: use `--to-password-file`
instead.

## Secrets and protections

* The DB holds every subscriber's Ki/OPc (inside the UPPs). SQLite's file is
  created mode 600 (the shipped unit puts it under its `StateDirectory`);
  a database server's files are as its administrator keeps them. With
  `storage.master_key_file` the UPPs, templates' base profiles and OPs are
  encrypted at rest (AES-256-GCM, per-tenant keys, bound to tenant and ICCID);
  the portal and the demo require it. Other columns are not encrypted.
* Portal: passwords PBKDF2-SHA256 (`portal.password_iterations`, default
  600 000, at least 1000), session cookies,
  e-mail tokens and API keys stored as SHA-256 only (but with e-mail on, an
  unsent message in the outbox holds its link until it is sent, and
  `freersp outbox show` prints it: protect database backups accordingly; sent
  messages lose their body), login rate limits per IP
  and lockout per account, no account enumeration (sign-up and reset answer the
  same either way), a CSRF header (`X-RSP-Console`) on the requests that act
  with the session cookie (the read-only `GET /portal/auth/me` excepted),
  tenant isolation enforced in the data layer.
* The SGP.26 DPauth/DPpb keys are public: anyone can impersonate any SGP.26
  SM-DP+ to a test eUICC. The platform is for test profiles only.
* Logs never contain UPP bytes, k/opc or full matching IDs (prefix + hash only).
  Ki and OPc are never printed, with one exception: the test eSIM page returns a
  Ki or OPc it generated, once, to the visitor who made the profile.
* Test eSIM page: no accounts, so it is bounded by limits (per address and hour,
  profiles at once), IMSIs within `demo.allowed_imsi_prefixes` (test networks
  by default; an uploaded profile's too, with no Java Card applications, at
  most `demo.max_upp_bytes` (128 KiB at most): a request declaring more is
  refused unread, any body is read up to that size only, at most 8 such
  requests are received at once, one per address, and their packages
  parsed one at a time),
  and its profiles' deletion (with their activation codes,
  sessions, requests, notifications and audit entries) by the periodic
  clean-up once `demo.lifetime_hours` have passed (a download still under
  way defers it). Its POST requests (make, status, delete) need the
  `X-RSP-Demo` header, which other sites cannot add. See [the test eSIM page](demo.md).
* Generated matching IDs have 125 bits of entropy (the test eSIM page's: a
  SHA-256 of 32 random bytes; platform operators may set their own); `authenticateClient` failures are rate
  limited per source IP (default 10/minute, budget reserved before the work,
  the client address taken from `X-Forwarded-For` behind trusted proxies,
  read from the right and skipping them, else `X-Real-IP`); `initiateAuthentication` and
  `handleNotification` are rate limited too, and unauthenticated records
  (never-authenticated sessions, unverified notifications) are pruned.
* ES9+ bodies are limited (`limits.max_body_bytes`, default 64 KiB), base64 and DER are decoded strictly, and
  malformed input yields an SGP.22 error, never a panic. Signatures are always
  verified over the exact received bytes.
* The key types (ephemeral ECKA keys, session keys, signing keys) zeroize
  their memory when dropped, and so do the buffers holding Ki, OPc and key
  files; some encoded intermediates (e.g. a BPP's ReplaceSessionKeys) are
  plain buffers. The one-time key is kept in the session row only until the
  session ends (for BPP re-requests) and cleared then (on a database server,
  old values can stay in its files: [database.md](database.md#security)).
* The admin API needs a bearer token; on a non-loopback address it additionally
  requires TLS and a client allowlist. The web console role adds per-user logins,
  login rate limiting, HttpOnly SameSite=Strict cookies, a CSRF header, and a
  strict Content-Security-Policy.

## Known limitations

* NIST P-256 only: Brainpool (`--brainpool`, osmo-smdpp `-b`) is rejected with
  a clear error; Brainpool CI files in a CI directory are skipped.
* SGP.22 v2 ES9+ only (no `/gsma/rsp3`, ES2+); the built-in SM-DS does v2 event
  retrieval (ES11) for its own SM-DP+ only (no ES12/ES15 with other servers, no
  push service registration, no signed v3 event lists). Profiles are imported
  UPPs or built from a template before import; there is no per-download
  personalisation.
* Building from a template: one USIM (and optionally one ISIM) is personalised;
  a CSIM in the base is left out of built profiles. The base's OTA/RFM keys
  (`securityDomain`, `rfm`) are shared by every profile built from it (TS.48:
  public test keys); use a base from your SIM vendor where that matters. Bases
  whose genericFileManagement writes a personalised file are refused.
* Multi-tenant phase 1: no webhooks, no 2FA, one shared set of SM-DP+
  credentials (no per-tenant CI) (see the design document's phases).
* Several servers on one PostgreSQL or MySQL database
  ([database.md](database.md#several-servers)) take turns: one lock covers the
  whole database, so they add availability more than throughput. The ES9+
  rate limits are per server (account lockouts, quotas and the SM-DS's
  limits are shared), and the test eSIM page runs on one server only. Deleted rows
  are not overwritten there as SQLite's are (`secure_delete`, the scrub).
* `bpp.segmentation = "per-pe"` (default) keeps every BPP segment within
  SGP.22's 1020-byte limit. `pysim` reproduces pySim's 1008-byte chunking
  byte for byte (the test vectors use it), whose full chunks exceed the limit
  by 16 bytes once padded and MACed; eUICCs used with osmo-smdpp accept that.
* `bpp.protection = "ppk"` (default, like osmo-smdpp's runtime path) uses random
  profile protection keys per download; `session-keys` protects the UPP directly.
* Validity dates of eUICC/EUM certificates are only enforced with
  `pki.enforce_euicc_cert_validity = true` (off by default, as in osmo-smdpp);
  CRLs are not checked.
* The ASN.1 types are hand-written on a small strict TLV codec rather than
  generated with `rasn`: signed sub-objects must be verified over their exact
  received bytes, which the TLV layer keeps.
* One CI per session: the credential set is chosen so that its CI is both in
  the eUICC's verification list and in its signing list, and that CI is sent as
  `euiccCiPKIdToBeUsed` (SGP.22 v2 uses one CI for both the server certificate
  check and the eUICC's own chain; v3 cross-CI setups are not supported).
* The ES9+ rate limiters' state and web console sessions are in memory (reset
  on restart; IPv6 clients are counted per /64), and so are the test eSIM
  page's per-address limits. Portal lockouts, confirmation-code failures,
  quotas and SM-DS push limits are in the database.
* The admin API is HTTP+bearer; mutual TLS between console and SM-DP+ is not
  implemented (use the allowlist and a private network/VPN).
