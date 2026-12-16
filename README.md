# freersp

An SM-DP+ (GSMA SGP.22 v2, ES9+) with a built-in SM-DS, written in Rust, for
private LTE/IMS networks and test eUICCs (SGP.26), driven by LPAs such as
[lpac](https://github.com/estkme-group/lpac). It speaks the same ES9+ as
osmo-smdpp and builds Bound Profile Packages byte for byte like pySim.

* **Inventory:** profiles, activation codes (single, pool, bundle) with QR
  codes, and every notification, tracked through the profile lifecycle.
* **Building profiles:** from a template and ICCID/IMSI/Ki/OPc, one card at a
  time ("Generate AC") or from a spreadsheet, with your 5G core's SUCI key.
* **Push:** to a device through the built-in SM-DS, with no QR code.
* **Interfaces:** a web console, an admin API and a CLI.
* **Test eSIM page (optional, in the portal):** anyone makes a test eSIM,
  with given or random ICCID, IMSI, Ki and OPc or from their own profile
  package (`.der`), and downloads it; deleted after a day.
* **Multi-tenant portal (optional):** organisations, members, API keys and
  quotas, with UPPs encrypted at rest.
* **Databases:** a SQLite file, or PostgreSQL or MySQL shared by several
  servers behind one SM-DP+ address.
* **Certificates:** SGP.26-profile certificates with your own names.

**Live site: [rsp.cyyself.name](https://rsp.cyyself.name).** Its
[test eSIM page](https://rsp.cyyself.name/demo) makes a test eSIM for an
SGP.26 test eUICC, without an account: download it with lpac, and the page
follows the download. Its SM-DP+ (`smdp-sgp26.rsp.cyyself.name`) and SM-DS
(`smds-sgp26.rsp.cyyself.name`) have certificates issued by the SGP.26 test
CI. Test profiles only: the SGP.26 keys are public.

Two programs: **`freersp-server`** only serves (`serve`, and `web` for a
console on another host); **`freersp`** has every tool. On the server it works
on the database (`-c config.toml`); the organisations of a portal use it
through the portal API (`freersp login`). [All commands](docs/commands.md).

![The profile inventory in the web console](docs/images/profiles.png)

| An activation code | Generate AC |
|---|---|
| ![An order's activation code, QR code and history](docs/images/activation-code.png) | ![One card built from a template, with its activation code](docs/images/generate-ac.png) |

## Quick start

Build (Linux or macOS: Rust and a C compiler), then serve SGP.26 test eUICCs
with pySim's SGP.26 test certificates:

```sh
cargo build --release          # target/release/freersp-server and freersp
export PATH="$PWD/target/release:$PATH"
git clone https://gitea.osmocom.org/sim-card/pysim
freersp gen-token --out admin-token

cat > config.toml <<'EOF'
smdp_address = "smdp.example.com:8443"   # the name LPAs connect to
db_path = "rsp.db"
[es9p]
listen = "0.0.0.0:8443"
tls = true
tls_cert = "pysim/smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem"
tls_key = "pysim/smdpp-data/certs/DPtls/SK_S_SM_DP_TLS_NIST.pem"
[admin]
token_file = "admin-token"               # web console: http://127.0.0.1:8081
[pki]
osmo_certs_dir = "pysim/smdpp-data/certs"
EOF

freersp -c config.toml db migrate          # creates rsp.db
freersp-server -c config.toml serve &
```

Then make a card from its ICCID, IMSI, Ki and OPc. A template holds
everything else: here pySim's TS.48 test profile, made once.

```sh
freersp -c config.toml template create "Test LTE" --base pysim/smdpp-data/upp/TS48v5_SAIP2.3_BERTLV_SUCI.der
freersp -c config.toml template issue "Test LTE" --iccid 8999000000000000017 --imsi 001010000000017
#   KI (32 hex digits, not shown): ...
#   OPC (32 hex digits, not shown; Enter if the template stores the OP): ...
#   -> the activation code, its QR code and an iOS install link
lpac profile download -a 'LPA:1$smdp.example.com:8443$<matching id>'
```

Ki and OPc are asked for without echo, or read from standard input
(`printf '%s\n%s\n' "$KI" "$OPC" | freersp ... template issue ...`), never
taken as arguments. Or import a ready-made profile (a SAIP UPP) and give it an
activation code:

```sh
freersp -c config.toml profile import profile.der
freersp -c config.toml order create --single --profiles <ICCID>
```

Point `smdp.example.com` at the server, through DNS or `/etc/hosts`. pySim's
TLS certificate has expired; lpac does not check it. More in
[profiles.md](docs/profiles.md): spreadsheets, 5G SUCI keys, MSISDN and the
IMS identities.

## Documentation

* [Commands](docs/commands.md): every command, and the manual pages (`man freersp`)
* [Install and configure](docs/install.md)
* [Databases](docs/database.md): SQLite, PostgreSQL, MySQL; several servers
* [TLS: nginx or built-in](docs/tls.md)
* [Certificates](docs/certificates.md)
* [Profiles](docs/profiles.md): import, templates, 5G SUCI, Generate AC, lifecycle
* [Activation codes and push](docs/activation-codes.md)
* [Test eSIM page](docs/demo.md)
* [Multi-tenant platform](docs/multi-tenant.md): portal, e-mail, the `freersp` CLI
* [Security](docs/security.md)
* [Testing](docs/testing.md)

## License

MIT, see [LICENSE](LICENSE).
