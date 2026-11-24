# Install and configure

## Architecture

```
                         ES9+ (HTTPS)                                  admin API (HTTPS, token,
  lpac / LPA ──────▶ nginx :443 ──▶ freersp-server serve :8080            allowed_clients)
                       (TLS)          │  ES9+, sessions, notifications ◀──────────────────┐
                                      │  SQLite (/var/lib/rsp-server), or PostgreSQL/MySQL│
                                      └─ admin API :8081 ─┐                               │
                                                          │ single host:          separate host:
                                          SSH tunnel ─────┘ web console on    freersp-server web :8090 ◀── browser
                                                            the admin port    (users, sessions)   (nginx TLS)
```

* `freersp-server serve` serves ES9+, the admin API and (optionally) the
  multi-tenant portal, on separate listeners or with the portal on the ES9+
  one ([tls.md](tls.md)). It and `freersp -c ...` on the server both write the
  SQLite database (WAL mode; a writer waits up to 10 s for the other). With
  PostgreSQL or MySQL (`db_url`), several servers can share one database
  behind a load balancer ([database.md](database.md)).
* **Single host**: the admin listener is on loopback and also serves the web
  console (`admin.web_ui = true`); log in with the admin token, reach it with an
  SSH tunnel.
* **Separate servers** (SM-DP+ and web management on different hosts): the
  admin API listens on a private interface with TLS, a client allowlist and the
  bearer token; `freersp-server web` on the console host serves the same web UI,
  authenticates users (name + PBKDF2 password, HttpOnly SameSite cookie) and
  proxies `/api/*` to the SM-DP+, holding the token itself. The browser never
  sees the admin token, and the audit log records `web:<user>` as the actor.

## Build

```sh
cargo build --release
install -m 755 target/release/freersp-server target/release/freersp /usr/local/bin/   # the server host
install -m 755 target/release/freersp /usr/local/bin/          # organisations' machines
```

`freersp-server` only serves (`serve`, `web`); every tool is in `freersp`
([all commands](commands.md)). Organisations need only `freersp`: logged in to
a platform, it goes through the portal API. Neither program has runtime
dependencies beyond libc (SQLite is bundled, TLS is rustls).

**Linux and macOS.** Both programs build and run on both (the CI builds and
tests on each, macOS on Apple Silicon). Building needs Rust and a C compiler
for the bundled SQLite and the TLS library's cryptography: `build-essential`
(or your distribution's equivalent) on Linux, the Xcode command line tools on
macOS (`xcode-select --install`). The systemd units in `deploy/` are for Linux;
on macOS, run `freersp-server -c config.toml serve` in the foreground or under
launchd.

Manual pages, for `man freersp` and `man freersp-order-create`:

```sh
install -m 644 man/*.1 /usr/local/share/man/man1/ && mandb   # macOS: no mandb needed
```

## Configure

1. Certificates. For SGP.26 test eUICCs use the pySim test certificates
   (`pysim/smdpp-data/certs`): CI `CertificateIssuer/CERT_CI_ECDSA_NIST.der`,
   `DPauth/{CERT_S_SM_DPauth_ECDSA_NIST.der,SK_S_SM_DPauth_ECDSA_NIST.pem}`,
   `DPpb/{CERT_S_SM_DPpb_ECDSA_NIST.der,SK_S_SM_DPpb_ECDSA_NIST.pem}`.
   Copy them to `/etc/rsp-server/certs/` (or point `pki.osmo_certs_dir` at an
   osmo-smdpp `certs` directory). Several CIs can be configured; the DPauth/DPpb
   pair issued by the CI the eUICC proposes is used.
2. `/etc/rsp-server/config.toml` from [deploy/config.toml](../deploy/config.toml).
   Set `smdp_address` to the **public** name clients use (add `:port` if not
   443): it goes into `serverSigned1.serverAddress`, activation codes and the
   notification configuration of every profile.
3. Admin token: `freersp gen-token --out /etc/rsp-server/admin-token`
   (created mode 600; world-readable token files are refused). Private keys
   and the token stay root-owned; the systemd unit passes them to the dynamic
   service user with `LoadCredential=`, and `config.toml` refers to them as
   `credential:NAME`. When running by hand, use plain file paths instead.
4. `freersp -c /etc/rsp-server/config.toml db migrate` (`serve` also migrates).
   For PostgreSQL or MySQL, set `db_url` first ([database.md](database.md)).

## Web console

Single host: `ssh -L 8081:127.0.0.1:8081 smdp-host`, open `http://127.0.0.1:8081/`
and sign in with the admin token. Separate host: open the console's URL and sign
in with a console user. Pages:

* **Dashboard**: profile counts by state, active codes, downloads/installs per
  day, recent activity and notifications.
* **Profile Fleet**: search by ICCID/name/EID/IMSI/MSISDN, filter by state,
  import UPPs, per-profile detail with status history, notifications, sessions;
  edit, retire, recycle, set state; create a code from selected profiles.
* **Activation Codes**: generate single/pool/bundle codes (profile picker or
  "first N available", expiry, bound EID, confirmation code, max downloads),
  QR code with PNG/SVG download, revoke.
* **Notifications**, **Download Sessions**, **ES9+ Requests** (every call with
  its result; each activation code's page lists its download attempts),
  **Audit Log**, **Server**
  (SM-DP+ address, CIs, credential sets, BPP settings).
* Portal / tenant selected: **Usage & settings** (quotas, upload policy),
  **Members** (invitations, roles), **API keys**. Platform: **Tenants**,
  **Users**, **Outbox**.

## Separate web console host

On the SM-DP+ host:

```sh
freersp gen-admin-tls --out /etc/rsp-server/admin-tls --name rsp.internal --ip 10.0.0.5
```

and in `config.toml`:

```toml
[admin]
listen = "10.0.0.5:8081"
web_ui = false
tls_cert = "admin-tls/admin.pem"
tls_key = "admin-tls/admin.key.pem"
allowed_clients = ["10.0.0.6"]      # the console host
token_file = "admin-token"
```

On the console host copy `admin-ca.pem` and the token, write
[deploy/web.toml](../deploy/web.toml) (users: `freersp hash-password < password-file`, a password of at least
8 characters, printed as the hash for `web.toml`),
install [deploy/rsp-web.service](../deploy/rsp-web.service) and
[deploy/nginx-rsp-web.conf](../deploy/nginx-rsp-web.conf). The console host needs
no database and no SM-DP+ keys.
