# Testing

## Running the tests

```sh
cargo test                     # unit tests, pySim vectors, in-process end-to-end scenarios
LPAC=/path/to/lpac scripts/e2e.sh                       # lpac + virtual eUICC against freersp-server
LPAC=... OSMO_SMDPP=/path/to/pysim PYTHON=venv/bin/python scripts/e2e.sh --interop
E2E_CERTS=certgen LPAC=... scripts/e2e.sh               # the same with a PKI from `freersp certs generate`
RSP_TEST_DB_URL=postgres://... cargo test -p rsp-server --tests   # the server's tests on PostgreSQL or MySQL
E2E_DB_URL=postgres://... LPAC=... scripts/e2e.sh       # the server on PostgreSQL or MySQL (an empty database)
```

**CI:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) builds the
workspace, runs clippy (warnings are errors) and `cargo test` on every push and
pull request, on Linux and on macOS, and on Linux runs the server's
integration tests on PostgreSQL 16 and on MySQL 8.4 (service containers,
`RSP_TEST_DB_URL`: each test harness makes and drops its own database there;
some tests keep using SQLite, see [database.md](database.md#testing)).
The lpac end-to-end script needs lpac and
is run by hand, on Linux and on macOS (bash 3.2 and the BSD tools).

* `crates/freersp/tests/`: `freersp` on a local database and as an
  organisation through a portal (`local_cli.rs`, `remote_cli.rs`), and
  `man_pages.rs`: `man/` matches `freersp man`, and
  [commands.md](commands.md) lists every command. After changing a command:
  `rm -r man && cargo run -p freersp -- man --out man`.
* `crates/rsp-asn1/tests/pysim_upps.rs` parses the sample UPPs shipped with
  pySim when `PYSIM_DIR` names a pySim checkout (skipped otherwise).
* `crates/rsp-crypto/tests/sgp26_profiles.rs` rebuilds the SGP.26 CI, EUM,
  eUICC, DPauth, DPpb and DP TLS certificates (`testdata/sgp26/`) from their
  fields and compares the TBSCertificate byte for byte;
  `crates/rsp-server/tests/certgen.rs` downloads and pushes with generated
  certificates and checks the refusals of `certs generate`.

* `testdata/pysim-vectors.json` comes from `scripts/gen-pysim-vectors.py`, which
  runs pySim's own `bsp.py`/`es8p.py`/`rsp.asn` with fixed keys and RFC 6979
  signatures; `crates/rsp-crypto/tests/pysim_vectors.rs` checks the KDF, BSP
  segments, StoreMetadata, InitialiseSecureChannel, both BPP variants and the
  ES9+ signed objects byte for byte. Regenerate with
  `python3 -I scripts/gen-pysim-vectors.py ../pysim > testdata/pysim-vectors.json`.
* `crates/rsp-server/tests/scenarios.rs` drives the server router with the
  virtual eUICC (`veuicc`) and an in-process LPA: single download + PIR + enable
  / disable / delete, pool (3 + refused 4th), bundle (same card 3×, other card
  refused), interrupted download + retry, expiry, revocation, bound EID, max
  downloads, confirmation codes, PIR errors, duplicate installs, session expiry,
  rate limiting, untrusted eUICCs, all BPP protection/segmentation variants.
* `crates/rsp-server/tests/multi_tenant.rs`: registration modes, isolation of
  every resource between tenants, the same ICCID in two tenants with
  notifications following each eUICC, encryption at rest, UPP policy, roles,
  invitations, API keys, quotas, suspension, password reset, lockout, CSRF,
  platform administration, upgrade of a single-tenant database.
* `crates/rsp-server/tests/database.rs`: with `RSP_TEST_DB_URL`, the lock
  shared by two servers, one pool order served by two servers with each
  request of a download on the other one, and `db copy` from SQLite (UPPs
  open with the same master key, ids kept, a non-empty target refused).
* `scripts/e2e.sh` runs scenarios of its own with **real lpac** (stdio APDU
  driver → `veuicc lpac`), with built-in TLS and a private test PKI, plus the
  admin API over TLS, a separate `freersp-server web` console and the portal
  (sign-up with a mailed link, approval, tenant import, download, API key,
  tenant isolation). `--interop`
  repeats a download + notifications against osmo-smdpp with a new virtual
  card from the same test PKI. `veuicc pki init` / `veuicc card new` create the PKI and cards by hand.
  lpac needs no patches: `cmake -B build -DLPAC_WITH_APDU_PCSC=OFF && cmake --build build`.
  On macOS, add `-DBUILD_TESTING=OFF` (its tests need pkg-config), and let the
  lpac of the build tree find its drivers, which it looks for next to its
  executable: `ln -s ../driver build/src/driver` (or install lpac).

## Real hardware smoke test (manual)

A download to a real SGP.26 test eUICC, through lpac over PC/SC with the
SGP.26 NIST credentials, has been checked end to end: download, PIR, install
and delete notifications, all signature- and chain-verified. So has a
download through two servers on one PostgreSQL database behind a
round-robin TCP balancer, each request of the download (and each
notification) on the other server, and one from the test eSIM page. To repeat it,
use a **throwaway profile** and a test eUICC in a USB reader:

```sh
freersp order create --single --profiles <throwaway-iccid> --no-terminal-qr
LPAC_APDU=pcsc lpac chip info                       # check the EID and the CI key ids
LPAC_APDU=pcsc lpac profile download -a 'LPA:1$<smdp_address>$<matching id>'
LPAC_APDU=pcsc lpac notification process -a -r
freersp profile show <throwaway-iccid>           # installed, EID of the card
```

If lpac runs on another machine, an SSH reverse tunnel works with
`smdp_address = "localhost:<port>"`: `ssh -N -R 127.0.0.1:<port>:127.0.0.1:<port> <reader-host>`.
Do not delete or overwrite profiles on a production eUICC without an explicit
decision: a deleted profile is the same ICCID/IMSI/Ki and is not reusable
until recycled.
