# Profiles

## Import profiles

UPPs are SAIP DER files as produced by pySim's SAIP tools / `make_profile.py`;
the ICCID is read from the UPP header. Optional metadata per profile:
`<name>.json` next to `<name>.der` (or in `--meta DIR`):

```json
{"name": "Lab SIM 17", "iccid": "8900101000000000017", "imsi": "001010000000017", "msisdn": "+1555017"}
```

`k`/`opc` fields in the metadata are ignored and never stored or printed; key
material only lives inside the UPP blob.

```sh
freersp profile import out/upp/ --meta out/meta/ --spn "Private LTE"
freersp profile list --state available
freersp profile show 8900101000000000017
```

The web console's *Profile Fleet → Import profiles* does the same from the browser.

**Migration from osmo-smdpp:** import the existing `upp/*.der` as above
(they become `available`), then mark the ones already in use:

```sh
freersp profile set-state 8900101000000000017 installed --eid <EID>
```

## Build profiles from a template (spreadsheet import)

Instead of ready-made UPPs, profiles can be built from subscriber data: a
**template** is a base profile (a GSMA TS.48 test profile, or one from your SIM
vendor: file system, applications, network settings) plus carrier settings
(network name in EF.SPN, MNC length, IMS domain and P-CSCF, profile and service
provider names, optionally the OP). Each row of a sheet is written into a copy
of the base (a CSIM in the base is left out):

| Column | Written to |
|---|---|
| `ICCID` (required) | header and EF.ICCID |
| `IMSI` (required) | EF.IMSI (and EF.ACC); must pass the organisation's IMSI policy |
| `KI` (required), `OPC` | every AKA parameter set, switched to Milenage with the standard constants; an empty OPC is computed from the template's OP |
| `MSISDN` | EF.MSISDN (when the base has it) and the inventory |
| `IMPI`, `IMPU` | ISIM; derived from the IMSI when empty (TS 23.003), plus `tel:+MSISDN` |
| `PIN1`, `PIN2`, `PUK1`, `PUK2`, `ADM1` | the PIN/PUK entries (PUK1/PUK2: the PUKs that unblock PIN1/PIN2); the base's values when empty |
| `CC`, `EXPIRE_TIME` | the activation code made for the profile (`--codes`) |
| `GROUP`, `NAME` | inventory labels; `group:NAME` selects a group's profiles for an order |

Column names may carry `(M)`/`(O)` suffixes (Simlessly's template works as is);
`C9` and unknown columns are ignored. CSV, semicolon or tab separated (pasting
cells from Excel gives tabs). Every row is checked and built before anything is
imported: a sheet with any error imports nothing, and errors name the line and
column, never the value. Ki, OPc, PINs and the base profile are never logged or
returned; the base and the OP are stored encrypted like UPPs.

```sh
freersp template create "Lab LTE" --base TS48v5_SAIP2.3_BERTLV_SUCI.der \
    --spn "Lab LTE" --pcscf pcscf.lab.example --op-file op.hex
freersp template build "Lab LTE" subscribers.csv --codes --tz +08:00 --out codes.csv
```

In the console: *Templates → New template*, then *Import sheet* (or *Profile Fleet
→ Import spreadsheet*); *Check* validates without importing. Platform
administrators can share a template with every organisation.

## 5G: SUCI and routing indicator

When a 5G phone registers, it sends the subscriber's identity concealed as a
SUCI: encrypted with your 5G core's **home network public key**, which the
profile holds; the core decrypts it with its private key. A template can set
that key for every profile built from it, and the routing indicator. Without
these settings, profiles keep the base profile's: the TS.48 v5 SUCI profiles
use the null scheme, which does not conceal the IMSI.

The base profile needs the 5G files (a DF.5GS element with EF.SUCI_Calc_Info
and EF.Routing_Indicator), as the TS.48 v5 SUCI profiles have, and one USIM.
The 5G elements the settings use are made mandatory in the built profile (and
their templates listed in its header), so an eUICC cannot install it without
them. freersp only needs the **public** key: give it a PEM public
key, or hex; a private key is refused before anything is sent. X25519 is ECIES
Profile A, P-256 is Profile B. With open5gs, for example, the keys are listed
under `hnet` in `udm.yaml`, each with its `id`:

```sh
openssl pkey -in /etc/open5gs/hnet/curve25519-1.key -pubout -out hnet-1.pub
freersp template create "Lab 5G" --base TS48v5_SAIP2.3_BERTLV_SUCI.der \
    --suci-key hnet-1.pub --suci-key-id 1 --routing-indicator 0
```

* **Key identifier** (`--suci-key-id`, 1 to 255; 0 is the null scheme's): the
  one your core gives the key; the phone sends it with each SUCI so the core
  picks the right key.
* **Who computes the SUCI** (`--suci-computed-by`): `me`, the phone (the
  default; the eUICC needs no SUCI support of its own, only the base profile's
  5G templates), or `usim`. The USIM's copy then goes into DF.SAIP (the
  base needs a DF.SAIP element), and the profile declares that the
  eUICC must support `get-identity` and the scheme (`profile-a-x25519` or
  `profile-b-p256`): an eUICC without them refuses the profile. With `me`
  these requirements are removed, and the phone's copy must be activated.
* **Null scheme** (`--suci-null`): no concealment; routing indicator alone
  (`--routing-indicator`, 1 to 4 digits) is also possible. SUCI settings need
  a routing indicator: the base's, when it has a valid one, or this one.
* **Written:** EF.SUCI_Calc_Info (the scheme, the key identifier and the key),
  EF.UST service 124 (and 125 when the USIM computes it), EF.Routing_Indicator.
  A base profile whose file management commands write these files is refused
  with SUCI settings.

In the console: *Templates → New template* (or *Edit*), *5G SUCI*; the list
shows each template's scheme and key identifier, or the base profile's (the copy in use:
the USIM's when it computes the SUCI). Templates made before these settings
existed show "not inspected" until they are saved again. The API takes
`"suci": {"public_key": "<PEM or hex>", "key_id": 1, "computed_by": "me"}` (or
`{"scheme": "null"}`) and `"routing_indicator": "0"` in the template settings.

## Generate AC (one card)

For a single card, the console has **Generate AC**, on *Profile Fleet* and on
each template's row. The form takes ICCID, IMSI, KI and OPC. OPC is optional
when the template stores an OP. Optional fields are MSISDN, the IMS identities,
the PINs, a confirmation code and an expiry. The configuration is the template.
The card goes through the same checks and build as a one-row sheet. The result
offers three AC formats: the string, the QR picture (PNG/SVG) and a one-tap
install link. The link (`https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=...`)
opens the eSIM setup on iOS 17.4 and later. The same from the command line. KI
and OPC come from standard input, `--keys-file`, or a prompt that does not show
them; they are never arguments, so they stay out of the process list and shell
history:

```sh
# the same on the server (with -c CONFIG) and as an organisation (after freersp login)
printf '%s\n%s\n' "$KI" "$OPC" | freersp template issue "Lab LTE" \
    --iccid 8944000000000000017 --imsi 001010000000017 --msisdn +15550000017 \
    --qr ./qr          # prints the AC, the QR code and the install link
```

API: `POST /api/templates/{id}/issue` (portal: `/portal/api/t/{slug}/templates/{id}/issue`)
with `{"iccid", "imsi", "ki", "opc", ...}`. The fields are named like the sheet
columns, plus `code` (default `true`) and `tz` (minutes east of UTC, for
`expire_time`). The answer holds `activation_code`, `install_link` and
`order_id`; the QR picture is `GET /api/orders/{order_id}/qr.png` or `qr.svg`.

Whether a phone offers VoLTE is decided mostly by its own carrier settings
(matched on the network code), not by the profile: the ISIM identities and
P-CSCF help, but test network codes (001-01, 999-xx) usually need the phone to be
configured for your network.

## Lifecycle

```
available ─authenticateClient─▶ reserved ─BPP sent─▶ downloaded ─PIR success─▶ installed ⇄ enabled/disabled ─▶ deleted
    ▲                              │ cancel / session timeout        │ PIR error                               │
    └──────────────────────────────┘ ◀────────────────────────────────┘                    admin "recycle" ◀───┘
any ─admin─▶ retired          PIR "ICCID already exists" ─▶ failed (never handed out automatically)
```

Notifications are verified (PIR with the session's eUICC certificate; other
notifications by rebuilding eUICC → EUM → CI from the included certificates
with the SGP.22 certificate roles), stored raw with the decoded fields,
processed once per (EID, seqNumber, kind), and answered with HTTP 204 once
read. Unknown ICCIDs and unverifiable notifications are stored and flagged,
never rejected; a request that cannot be read, or one over the rate limit,
gets an SGP.22 error answer instead. Out-of-order operations are applied (notifications are the truth)
and logged as warnings, but a notification is only *applied* when it comes
from the eUICC the profile is bound to and is newer than the last one applied:
notifications for unbound profiles (any test eUICC can sign them), from another
EID, older than the last applied one, or an error PIR of a superseded attempt
are recorded and flagged for reconciliation instead.

Once a BPP has been issued the profile is `downloaded` and is never released
automatically (retries, timeouts and cancellations keep it): only a verified
error PIR or an admin can make it available again. A `deleted` profile is only
handed out again after `freersp profile recycle <iccid>`.

Everything is recorded in the database:

| table | contents | kept |
|---|---|---|
| `events` | audit log: every state change and admin action (time, actor, from → to, EID, session), and `download-refused` entries on the order with EID, SGP.22 reason and source IP | forever |
| `notifications` | every notification received, raw DER + decoded fields + signature result + flags | attributed to a tenant (the `default` one included): the newest `max_notifications_per_tenant` per tenant; verified ones attributed to none (unknown or unbound ICCID): `session_retention_days`, at most `max_unverified_notifications`; unverified ones: the newest `max_unverified_notifications` |
| `sessions` | download sessions with state, EID, profile, order, error | `session_retention_days` (unresolved deliveries longer; sessions that never authenticated an eUICC: one day) |
| `es9p_requests` | every ES9+ call: function, result code, source IP, transaction, EID, matching ID *hash*, order, profile, ICCID, duration | `request_log_retention_days` / `max_request_log_rows` |

Every row carries its `tenant_id`; tenants see their own rows only.

```sh
freersp notifications list --eid 89049032... --iccid 8900...
freersp events --iccid 8900...      # audit log
freersp events --order 12           # including refused download attempts
freersp requests --failed           # ES9+ request log (also --function, --ip, --eid, --order)
freersp sessions list
```
