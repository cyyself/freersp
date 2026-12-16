# rsp-server

The server of [freersp](../../README.md): the `freersp-server` program and
the library that `freersp` (the tools) is built on.

`freersp-server serve` runs, each on its own listener:

* ES9+ (SGP.22 v2, LPA to SM-DP+) and, with `[smds]`, ES11 (the built-in
  SM-DS) on the same listener, on built-in TLS or behind nginx;
* the admin API (with an admin token; loopback by default), and with
  `admin.web_ui` the web console;
* with `[portal]`, the multi-tenant portal and its tenant API, and with
  `[demo]` the test eSIM page; both may share the ES9+ listener, told apart
  by host name.  The test eSIM page's codes name the SM-DP+'s address by
  default (its ES9+ hands their downloads over to the page's database).

`freersp-server web` serves the web console on another host and proxies it
to the admin API.

The library, by module:

| Module | What it does |
|---|---|
| `es9p`, `smds` | ES9+ and ES11: the download protocol, notifications, event retrieval |
| `inventory`, `queries` | profiles, orders and activation codes, the lifecycle, read-only queries |
| `templates` | templates, spreadsheets and "Generate AC" (building UPPs with [rsp-asn1](../rsp-asn1)) |
| `store` | UPPs encrypted at rest (master key, per-tenant data keys) |
| `tenancy`, `accounts`, `portal` | tenants, users, sessions, invitations, e-mail; the portal |
| `admin`, `web` | the admin API, and the console host |
| `demo` | the test eSIM page, on its own SQLite database |
| `db`, `sql`, `dbcopy` | the database: SQLite with its migrations, PostgreSQL and MySQL (`sql/`, `schema/`), the database-wide lock, `db copy` |
| `pki`, `certgen` | the SM-DP+'s credentials; SGP.26-profile certificates (`freersp certs`) |
| `config`, `cli`, `serve`, `ratelimit`, `qr`, `util`, `error` | configuration and the `freersp-server` command line, listeners and TLS, rate limits, QR codes, API errors |

`web/` holds the console and portal pages, compiled into the program.

Configuration: [deploy/config.toml](../../deploy/config.toml) and
[docs/install.md](../../docs/install.md); the databases:
[docs/database.md](../../docs/database.md); what it opens and protects:
[docs/security.md](../../docs/security.md).

Tests: `cargo test -p rsp-server`. Most integration tests in `tests/` drive
the server in process with the virtual eUICC of [veuicc](../veuicc):
downloads (`scenarios.rs`), the portal and tenants (`multi_tenant.rs`),
templates, the SM-DS, the test eSIM page and earlier review findings; others
check recorded lpac downloads offline (`captured_traffic.rs`: decoding and
signatures), the `freersp-server` command line and certificate generation.
With `RSP_TEST_DB_URL` the harness's databases are on PostgreSQL or MySQL
([docs/database.md](../../docs/database.md#testing)).
