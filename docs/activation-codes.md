# Activation codes and push

## Orders and activation codes

The activation code is `LPA:1$<smdp_address>$<matching_id>` (`$$1` appended when a
confirmation code is required). Matching IDs are random (125 bits) unless given.

```sh
# one profile
freersp order create --single --profiles 8900101000000000017 --qr out/
# a pool: every eUICC gets its own profile from the range
freersp order create --pool --profiles 8900101000000000001..8900101000000000050 --qr out/
# a bundle: three profiles for the same eUICC
freersp order create --bundle --profiles 'lab-*' --count 3 --expires 7d --qr out/
freersp order list
freersp order qr 12            # print the code + terminal QR
freersp order revoke 12
```

`--qr DIR` writes `order-<id>.png` and `.svg`, readable by you only. Further options:
`--max-downloads`, `--bind-eid`, `--expires 12h|<RFC 3339>`, `--confirmation-code`, `--note`.

| kind | each download of the code gets |
|---|---|
| single | the profile while it is available; retries by the same EID get it again |
| pool | the next available profile (by position); an EID with an unfinished download gets the same one again; when exhausted: SGP.22 `8.2 / 3.7` |
| bundle | the first download binds the order to the EID; each further download by it gets the next profile; other EIDs are refused (`8.1.1 / 3.8`) |

**One QR code, several profiles with lpac (bundle):**

```sh
AC='LPA:1$smdp.example.com$ABCDE-FGHJK-LMNPQ-RSTUV-WXYZ2'
for i in 1 2 3; do lpac profile download -a "$AC"; done
lpac notification process -a -r      # sends the PIRs, the server marks them installed
```

## Push to a device (built-in SM-DS)

With `[smds]` enabled, the server is also an SM-DS (SGP.22 ES11, event
retrieval): an activation code *pushed* to an EID is announced to that eUICC
when its LPA asks the SM-DS, so no QR code is needed. The device's user still
confirms the download. The push ends when the profile is installed, when it is
withdrawn, or when the code is revoked or expires.

**The SM-DS address is the SM-DP+'s server.** There is no separate SM-DS
process or host: `freersp-server serve` answers ES11 on the SM-DP+'s own
listener, at the same IP address and port. Give the SM-DS a second DNS name
for that same address, for example both `rsp.example.com` (SM-DP+) and
`smds.example.com` (SM-DS) pointing to the server, and set
`smds.address = "smds.example.com"`. ES11 uses the same URLs as ES9+, so the
name the LPA asks for is how the server tells the two apart: `smds.address`
must differ from `smdp_address`. An external SM-DS (ES12) is not supported.

```toml
[smds]
enabled = true
address = "smds.example.com"       # another name for this server (ES11 uses the ES9+ paths)
tenant_push = "any"                # organisations: any | known (EIDs they installed on) | none
max_open_events_per_tenant = 1000
pushes_per_hour = 500
[[pki.ds_credentials]]             # CERT.DSauth.SIG (id-rspRole-ds-auth-v2), chaining to a CI the eUICCs trust
name = "ds"
dsauth_cert = "/etc/rsp-server/certs/DSauth/CERT_S_SM_DSauth_ECDSA_NIST.der"
dsauth_key = "credential:dsauth.key"   # DSauth/SK_S_SM_DSauth_ECDSA_NIST.pem, LoadCredential= in the unit
```

With built-in TLS, `smds.tls_cert`/`smds.tls_key` (a DS-TLS certificate) are
presented to clients asking for the SM-DS name (SNI); without them the SM-DP+
certificate is used, which must then also cover that name (LPAs that check
the DS-TLS role need the former; behind a reverse proxy, give the two names
their own certificates there).

```sh
freersp order create --single --profiles 8900101000000000017 --bind-eid 8904…
freersp order push 12                  # or --eid; `order unpush 12`, `order pushes --open`
lpac profile discovery -s smds.example.com     # on the device: lists the SM-DP+
lpac profile download -s rsp.example.com       # lpac sends no matching ID: the push is served
```

Phones send the event ID (the order's matching ID) as matching ID; lpac keeps
only the SM-DP+ address, and an empty matching ID is resolved to the EID's
open push when there is exactly one (with several, the event ID is needed:
which one was followed is not known otherwise). In the console: *Activation Codes → Push to device*,
or *Push it to this EID* when creating a code. Only eUICCs that trust the CI of
the DSauth certificate accept the SM-DS: with GSMA test certificates, test
eUICCs only.
