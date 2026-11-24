# freersp documentation

The [README](../README.md) has the introduction and a quick start.

* [Commands](commands.md): every command of `freersp-server` and `freersp`, where each works, and the manual pages.
* [Install and configure](install.md): Building, the first configuration, the web console, and a console on its own host.
* [Databases](database.md): SQLite, or PostgreSQL and MySQL for several servers on one database; TLS to the database, and `db copy` from SQLite.
* [TLS: nginx or built-in](tls.md): Serving the SM-DP+, the SM-DS and the portal behind nginx, or on port 443 without it.
* [Certificates](certificates.md): SGP.26-profile certificates with your own names: CI, EUM, eUICC, DPauth, DPpb, DSauth and TLS.
* [Profiles](profiles.md): Importing UPPs, building profiles from templates (spreadsheets, Generate AC, 5G SUCI keys), and the profile lifecycle.
* [Activation codes and push](activation-codes.md): Orders and activation codes, and pushing them to a device through the built-in SM-DS.
* [Test eSIM page](demo.md): A page of the portal where anyone makes a test eSIM (given or random ICCID, IMSI, Ki and OPc) and downloads it, without an account.
* [Multi-tenant platform](multi-tenant.md): The portal for organisations, its e-mail settings, and `freersp` as an organisation. Also its threat model and implementation notes.
* [Security](security.md): What the programs open (network, files, processes), how secrets are protected, and the known limitations.
* [Testing](testing.md): Unit and integration tests, CI, the end-to-end script with lpac, and a real-card check.

## Source layout

Each crate has a README with its modules and tests.

```
crates/
  rsp-asn1     SGP.22 ASN.1 types on a strict DER/TLV codec, SAIP header parsing
  rsp-crypto   ECDSA (raw r||s), certificate chains, ECKA, BSP/SCP03t, BPP builder, X.509 builder
  rsp-server   freersp-server (serve, web) and its library: ES9+/ES11, inventory (SQLite, PostgreSQL, MySQL), admin API, portal, web console
  freersp      freersp: every tool, on the server's database or as an organisation through the portal API
  veuicc       virtual eUICC + test PKI + lpac stdio-driver wrapper (tests only)
deploy/        sample config, systemd units, nginx sites
man/           manual pages (written by `freersp man`; checked by the tests)
.github/       CI: build, clippy and tests, on Linux and macOS
scripts/       e2e.sh (lpac + virtual eUICC), gen-pysim-vectors.py
testdata/      pySim-generated reference vectors
```
