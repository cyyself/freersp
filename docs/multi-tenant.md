# Multi-tenant platform

With `[portal] enabled = true` the server also runs a public portal where
people register, create organisations (tenants) and distribute their own
SGP.22 test profiles to SGP.26 test eUICCs.

nginx is optional. The portal can sit behind nginx
([deploy/nginx-rsp-portal.conf](../deploy/nginx-rsp-portal.conf)), or serve
TLS itself, on its own port or sharing port 443 with the SM-DP+ (see
[tls.md](tls.md)).

```
 browsers, CI jobs ──HTTPS──▶ (nginx) ──▶ portal :8082   sign-up, login, console,
                                          │               /portal/api/t/<tenant>/... (cookie or API key)
 lpac ─────────────HTTPS──▶ (nginx) ──▶ ES9+ :8080         one SM-DP+ address for every tenant
 operator ──SSH tunnel────────────────▶ admin API :8081   all tenants (X-RSP-Tenant selects one)
                                          └─ database: tenant_id on every row, UPPs encrypted per tenant
```

* **Tenants** own profiles, orders, sessions, notifications, the audit log and
  the request log. Every query is scoped; another tenant's objects are "not
  found". ICCIDs are unique per tenant (everybody may upload the public TS.48
  samples); matching IDs are global. Notifications go to the profile **bound to
  the sending eUICC**, so the same ICCID in two tenants is tracked separately.
* **Accounts**: e-mail + password (PBKDF2), login rate limits and lockout,
  invitations. With e-mail on, also address confirmation and password reset
  (which signs out every session); see [E-mail](#e-mail).
  `registration = "open" | "approval" | "invite"`.
* **Roles** per organisation: `owner` (members, invitations, API keys),
  `operator` (import, codes), `viewer` (read-only). Every change re-checks the
  user's (or API key's) rights when it is committed. Pending or suspended organisations are
  read-only and their codes are refused (`8.2.6/3.8`). **Platform admins** see
  every tenant and approve, suspend, set quotas, grant IMSI ranges, delete.
* **API keys** (`Authorization: Bearer rsk_...`) per organisation, operator or
  viewer, revocable; same API as the console:

  ```sh
  curl -H "Authorization: Bearer $KEY" https://portal.example.com/portal/api/t/acme/profiles
  curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
       -d '{"kind":"pool","count":10}' https://portal.example.com/portal/api/t/acme/orders
  ```
* **Upload policy** for tenants: the IMSI is read from EF.IMSI in the UPP and
  must start with an allowed prefix (`001` test networks and `999` by default;
  more per tenant once verified), no Java Card applets unless allowed, no
  genericFileManagement writes to EF.IMSI, at most `max_upp_bytes`.
* **Quotas**: profiles and activation codes per tenant, deliveries per calendar
  month (the first BPP of a profile to an eUICC, charged atomically with its
  issuance; a re-sent BPP is not charged again), changes per minute.
* **Activation codes** of tenants always get random matching IDs (they are
  global: a chosen one could be guessed, and "already in use" would reveal
  other tenants' codes). An empty matching ID is served in one of two ways:
  the one open push to that EID through the SM-DS (whatever its tenant;
  organisations may push as `smds.tenant_push` allows), or else, with
  `default_smdp_lookup`, an order bound to that EID: with the portal, only
  the `default` tenant's (any tenant can bind an order to any EID).
* **Notifications** are shown to a tenant only when they come from the eUICC
  its profile is bound to; others are kept for the platform's reconciliation.
* **Encryption at rest**: each tenant has its own AES-256 data key, wrapped by
  the master key (`storage.master_key_file`, never in the database); each UPP is
  AES-GCM encrypted and bound to its tenant and ICCID. Deleting a tenant
  destroys its key first. Converting a database scrubs the WAL and free pages;
  after that, a UPP in the clear is refused (`db encrypt-upps --accept-plaintext`
  adopts it after checking). Backups from before the conversion stay in the clear.
* **E-mail** is off by default (see [E-mail](#e-mail)): nothing is queued,
  and invitation links go to whoever invites. With `mail = true`, messages go
  through an outbox table and `mail_command` (sendmail, msmtp, ...) delivers
  them; without a command, platform admins read the messages (and their links)
  in the console's *Outbox*.

Setting it up:

```sh
freersp gen-master-key --out /etc/rsp-server/master.key      # keep an offline copy
#   config.toml: [storage] master_key_file, [portal] enabled/public_url/registration/mail_*
#   unit: LoadCredential=master.key:/etc/rsp-server/master.key
export RSP_MASTER_KEY_FILE=/etc/rsp-server/master.key            # CLI runs outside the unit
freersp db encrypt-upps                                       # (serve also does it at start)
freersp user create admin@example.com --name Admin --platform-admin   # password on stdin
```

Operating it from the CLI (all commands take `--tenant <slug>`):

```sh
freersp tenant list
freersp tenant approve acme-labs
freersp tenant set acme-labs --max-profiles 5000 --imsi-prefixes 31041 --allow-applets false
freersp tenant suspend acme-labs
freersp tenant create lab-b --name "Lab B" --owner boss@example.com   # prints the invitation link (mail = true: e-mails it)
freersp --tenant acme-labs profile list
freersp user list ; freersp user disable mallory@example.com
freersp outbox list ; freersp outbox show 12
systemctl stop rsp-server  # rotation: fresh tenant keys, every UPP re-encrypted, database scrubbed
freersp db rotate-master-key --new-key-file /etc/rsp-server/master2.key
```

A single-operator installation upgrades transparently: earlier data belongs
to the tenant `default`, and the admin API, CLI and console keep working (the
console gets a tenant selector).

## E-mail

E-mail is **off by default** (`[portal] mail = false`), and nothing is ever sent:

* Accounts are active as soon as they sign up; addresses are not confirmed.
  With `registration = "approval"`, the platform operator still approves each
  new organisation. `registration = "open"` needs e-mail and is refused
  without it.
* There is no "forgot password". Platform administrators set a new password
  under *Users → Set password* in the console, or with
  `freersp user set-password EMAIL`; the user's sessions end.
* An invitation, from a member or when a tenant is created with an owner,
  returns its link to whoever invites, to pass on. The link is valid for 7
  days and works once. Without e-mail, an account still waiting for its
  address confirmation (from when e-mail was on) cannot accept one.

With `mail = true`, the portal sends address confirmations, password resets,
invitations and notices through `mail_command`. This is any sendmail-compatible
program that reads the message on standard input; use msmtp under the hardened
unit:

```toml
[portal]
mail = true
mail_from = "portal@example.com"
mail_command = ["/usr/bin/msmtp", "-C", "/etc/rsp-server/msmtprc", "-t"]
```

Without a command, messages wait in the outbox (`freersp outbox list`, console
*Outbox*). Sent messages lose their body, which holds one-time links.

## The CLI as an organisation

An organisation's members install `freersp` on their own machines; they don't
need the server. They create an API key in the portal
(*Organisation → API keys*; viewer keys only read), then log in once:

```sh
freersp login --server https://portal.example.com      # paste the key (rsk_...)
freersp whoami                                         # organisation, key, role
freersp profile import upps/ ; freersp profile list ; freersp profile show 8944...
freersp template create "Lab LTE" --base TS48v5_SAIP2.3_BERTLV_SUCI.der --spn "Lab LTE"
freersp template build "Lab LTE" sheet.csv --codes
printf '%s\n%s\n' "$KI" "$OPC" | freersp template issue "Lab LTE" --iccid ... --imsi ...
freersp order create --single --profiles 8944... --qr ./qr ; freersp order list
freersp order push 12 --eid 8904...   ;  freersp events --iccid 8944...
freersp logout
```

* **How it works:** commands go through the portal's tenant API,
  `/portal/api/t/<org>/...`, with the key in the `Authorization` header.
  * The commands are the same as on the server, and the limits match the
    console's; the output is formatted alike, though some details differ
    (e.g. `profile show --json` lists the orders only as an organisation).
  * The server-only commands (`db`, `tenant`, `user`, `outbox`, `sessions
    expire`) are refused. `-c`/`--db` always mean a local database, even
    when logged in; `freersp whoami` shows where commands go.
* **The login:** kept in `$XDG_CONFIG_HOME/freersp/login.toml` (else `~/.config/freersp/`), mode 600; a file
  others can read is refused.
* **Without saving:** `--server URL` with `--api-key-file FILE` or
  `FREERSP_API_KEY`.
* **TLS:** https only; plain http is allowed to the local machine, for
  tunnels. `--ca-file` trusts a private CA.

## Threat model

| Threat | Mitigation |
|---|---|
| Tenant reads/changes another tenant's data | scoped data layer, not-found for foreign ids, isolation tests |
| Theft of the DB file | UPPs encrypted with per-tenant keys, master key outside the DB |
| Distribution of cloned operator SIMs | IMSI allowlist from the UPP itself, terms, audit trail |
| Account takeover | PBKDF2, login rate limits, hashed session tokens; password reset only by e-mail (when on) or by a platform admin, and it ends every session |
| CSRF / XSS on the console | SameSite=Strict, required custom header, strict CSP, all values escaped |
| Notification forgery with public SGP.26 keys | unchanged: only notifications from the bound eUICC, newer than the last applied, with a delivered BPP are applied |
| Tenant diverts another tenant's notifications (same public ICCID) | bindings come only from the download flow or the platform operator; routing prefers the copy on the eUICC |
| Tenant pushes profiles to arbitrary eUICCs | only with `default_smdp_lookup` (off by default; warned about with the portal) |
| Guessing another tenant's activation codes | random 125-bit matching IDs (organisations cannot choose them; platform operators may, 1 to 64 characters); authenticateClient failures rate limited per IP |
| Resource abuse | quotas, rate limits, size limits, pruning (unconfirmed sign-ups after 7 days) |
| Impersonation of the SM-DP+ | inherent to SGP.26 (public test keys); documented: test profiles only |

## Implementation notes

For maintainers: the rules behind tenant isolation, notification routing and
the checks of uploaded profiles.

* E-mail (off by default) uses a sendmail-compatible command instead of a
  built-in SMTP client: no SMTP credentials in the server, and every MTA
  (msmtp, postfix, ...) works.
* The tenant API is not a copy of the admin API: the portal authenticates the
  member (cookie or API key), resolves the tenant and its role into a request
  context, and runs the **same** router the admin API uses. Every handler
  checks the context (`require_write`, `require_owner`, `require_platform`) and
  every query takes the context's scope.
* Platform admins signed in to the portal act with platform rights inside any
  tenant; their uploads skip the UPP policy, like the CLI and the admin API.
* API keys never manage the organisation (members, keys), whatever their role.
* Tenants cannot choose matching IDs (global secrets, and "already in use"
  would reveal other tenants' codes) nor bind a profile to an eUICC by hand
  (that decides where notifications go). With the portal, the default SM-DP+
  lookup only serves orders of the `default` tenant.
* Notifications are visible to a tenant only when they come from the eUICC
  its profile is bound to; the rest is kept for the platform.
* Master key rotation (`db rotate-master-key`, service stopped) gives every
  tenant a fresh data key and re-encrypts its UPPs, then scrubs the database;
  deleting a tenant also schedules a scrub (WAL truncation + VACUUM; SQLite
  only, see [database.md](database.md#security)).
* `getBoundProfilePackage`/`cancelSession` are rate limited per IP, and a
  session lives at most four session timeouts however often the BPP is
  re-requested.
* UPP identity checks: one USIM ADF (USIM AID) with one EF.IMSI; no other
  ADF with the USIM AID, no other file 6F07 (except the ISIM's EF.IST), no
  link to 6F07; CSIM IMSI_M/IMSI_T are checked against the IMSI prefixes;
  tenant uploads are re-checked when delivered.
* `serve` encrypts plaintext UPPs at start when a master key is configured;
  `db encrypt-upps` does the same offline. `RSP_MASTER_KEY_FILE` lets CLI runs
  use the key outside the systemd unit.
* Session cookies are stored hashed in `user_sessions` (they survive restarts);
  disabling a user or resetting the password ends them.
* UPP shape: file system template PEs must be in DER shape (one descriptor,
  first; unique primitive FCP elements; no BER-constructed values);
  genericFileManagement is walked with the current DF tracked across items,
  with fills before any selection, implicit SFIs (file ID low bits) and
  reserved SFIs (07 in ADF.USIM, 02/03 in ADF.CSIM) treated as touching an
  identity file; the USIM and CSIM ADFs are one `7Fxx` descriptor each.
* Notification ordering across bindings: a sequence watermark per
  (eUICC, ICCID) outlives bindings (a delayed notification of an earlier
  binding, maybe another tenant's copy, is stale and platform-only); a
  profile's `binding_gen` moves on (trigger) whenever its eUICC binding ends
  or changes, sessions record it, and a PIR of an earlier generation is never
  applied.
* Request bodies: profile imports up to 32 MiB, sheets 4 MiB, one card
  ("Generate AC") 16 KiB, new templates 2 MiB, everything else 256 KiB
  (imports are read as described below). Notifications are capped per
  tenant (`max_notifications_per_tenant`).
* An invitation for an address that already has an account is accepted by
  that account, signed in: the link alone does not show who registered the
  address (without e-mail, or before it was switched on, anyone could).
* An invitation accepted by an address with an unconfirmed sign-up drops the
  organisations that sign-up registered (anyone may have typed the address).
* Until a copy's installation is confirmed (PIR), lifecycle notifications
  for its ICCID from an eUICC with an earlier history for that ICCID (an
  applied notification, or a BPP of another copy / earlier binding) are kept
  for the platform only; only installations and lifecycle changes move the
  per-(eUICC, ICCID) watermark, not failed attempts.
* The schema steps are released with `master`: they are frozen, and changes
  go into new steps. A database from before multi-tenancy runs them in order.
* A confirmed installation (PIR success) of an ICCID on an eUICC moves any
  other copy confirmed on that eUICC (installed/enabled/disabled) to
  `deleted`: an eUICC holds an ICCID once. Unconfirmed copies are settled
  by their own PIR. When a possibly-installed copy stops being bound (by a
  notification, by hand, row or tenant deletion), the (eUICC, ICCID) pair
  keeps a history marker (triggers, schema step 11).
* Known limitation: SAIP file system template elements are trusted to keep
  their template's SFI; a template file whose file ID is overridden to
  another identity-like value is not modelled (the SAIP template tables are
  not built in).
* Imports: one at a time per organisation and per account/key; bodies are
  read by at most 8 requests at once (10 s idle, 120 s total), then
  processed by at most 4.
* While another copy of the ICCID delivered to the eUICC is unresolved
  (`downloaded`), a confirmed copy's notifications are kept for the platform
  (the delivered one may have replaced it). Trade-off: a copy whose PIR is
  lost blocks routing for that ICCID on that eUICC until someone resolves
  it (its tenant or the platform sets its state). A success PIR older than a
  later change known for the pair is recorded as historical (the copy is
  marked deleted, the delivery still counts). At most 10 BPPs per binding
  without a result.
* SGP.26 test eUICC keys are public: anyone can sign notifications for a
  test EID. The routing rules protect honest eUICCs' traffic; a forged
  notification for a test EID can still change the copy bound to it.
* `profiles.binding_confirmed` (schema step 12) records that the current
  binding's installation was confirmed (PIR success, applied lifecycle
  notification, operator); the binding trigger clears it. An unconfirmed
  retired copy counts as unresolved like a downloaded one. BPP issuances are
  counted per session (`bpp_count`, resends included) for the per-binding cap.
