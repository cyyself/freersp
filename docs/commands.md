# Commands

Two programs. `freersp-server` only serves; every tool is in `freersp`.
`freersp --help` and `freersp <command> --help` describe each command, and the
manual pages in [`man/`](../man) hold the same text (`man freersp-order-create`).

## Environment

| Variable | Read by | Meaning |
|---|---|---|
| `RSP_SERVER_CONFIG` | both | the configuration file, as `-c` |
| `RSP_DB_URL` | both | a database server instead of `db_url` (`--db` comes first); for `freersp` it also means this machine's database, over a saved login, and works without a configuration file ([database.md](database.md)) |
| `RSP_MASTER_KEY_FILE` | both | the master key instead of `storage.master_key_file` (CLI runs outside the systemd unit) |
| `RSP_LOG` | both | the log filter (`tracing` syntax, e.g. `rsp_server=debug`); default `rsp_server=info,warn` (`-v`: debug) |
| `RSP_TENANT` | `freersp` | the tenant of `-t` |
| `FREERSP_SERVER`, `FREERSP_API_KEY`, `FREERSP_CA_FILE` | `freersp` | as an organisation: the portal, its API key and CA, instead of a saved login |
| `CREDENTIALS_DIRECTORY` | both | systemd credentials, for `credential:NAME` paths |
| `XDG_CONFIG_HOME`, `HOME` | `freersp` | where the saved login is (`$XDG_CONFIG_HOME/freersp/login.toml`, else `~/.config/freersp/`) |
| `RSP_SQL_DEBUG` | both | print the statements PostgreSQL or MySQL refused (with placeholders, not values) and the error, on standard error (testing) |

## Installing the manual pages

```sh
install -d /usr/local/share/man/man1
install -m 644 man/*.1 /usr/local/share/man/man1/
mandb                                      # (not on macOS) then: man freersp, man freersp-profile-import
```

`freersp man --out DIR` writes the same pages from the installed program. It
does not remove pages of commands a newer version dropped: remove the old
`freersp*.1` pages first when upgrading.

## `freersp-server`

| Command | What it does |
|---|---|
| `freersp-server serve` | Run the ES9+ server and the admin API / web console |
| `freersp-server web` | Run the web console (may be on another host than `serve`); uses its own config file |

`serve` reads `/etc/rsp-server/config.toml` (or `-c FILE`). `web` reads only
its own `/etc/rsp-server/web.toml` (`-w FILE`), not `config.toml`. See
[install.md](install.md).

## `freersp`

Where a command works:

* **server**: on the server, on its database: `freersp -c /etc/rsp-server/config.toml ...`
  (or `RSP_SERVER_CONFIG`; `/etc/rsp-server/config.toml` is read when it exists
  and you are not logged in to a platform). `-t SLUG` acts on one tenant.
* **organisation**: as an organisation of a multi-tenant platform, after
  `freersp login --server https://portal.example.com`, through the portal API
  with the organisation's API key and its role (viewer keys only read). The
  platform refuses what organisations may not do, such as choosing matching
  IDs or binding a profile to an eUICC by hand.
* **anywhere**: needs neither.

`-c` and `--db` always mean the local database, even when logged in;
`freersp whoami` shows where commands go.

### Logging in to a platform

| Command | Works | What it does |
|---|---|---|
| `freersp login` | organisation | Log in to a platform as an organisation, with its API key (kept in $XDG_CONFIG_HOME/freersp/login.toml, else ~/.config/freersp/) |
| `freersp logout` | organisation | Forget the saved platform login |
| `freersp whoami` | server, organisation | Show where commands go: the local database or a platform login |

### Profiles

| Command | Works | What it does |
|---|---|---|
| `freersp profile edit` | server, organisation | Edit descriptive fields |
| `freersp profile import` | server, organisation | Import UPPs (SAIP DER files or directories of them) as `available` |
| `freersp profile list` | server, organisation | List profiles |
| `freersp profile recycle` | server, organisation | Make a deleted/failed/retired profile available again (after a manual reset) |
| `freersp profile remove` | server, organisation | Remove a never-downloaded profile from the database |
| `freersp profile retire` | server, organisation | Take a profile out of circulation |
| `freersp profile set-state` | server, organisation | Set the state manually (on the server also e.g. `installed --eid <EID>` for profiles already in use: organisations cannot bind an EID) |
| `freersp profile show` | server, organisation | Show a profile with its history |

### Activation codes and push

| Command | Works | What it does |
|---|---|---|
| `freersp order create` | server, organisation | Create an order and print its activation code / QR code |
| `freersp order list` | server, organisation | List orders (active ones unless --all) |
| `freersp order push` | server, organisation | Push an order to an EID through the built-in SM-DS (`[smds]`): the device finds it when its LPA asks the SM-DS, no QR code needed |
| `freersp order pushes` | server, organisation | List pushes (SM-DS events) |
| `freersp order qr` | server, organisation | Print the activation code and render the QR code |
| `freersp order revoke` | server, organisation | Revoke an order |
| `freersp order show` | server, organisation | Show an order (by #id or matching ID) |
| `freersp order unpush` | server, organisation | Withdraw an order's push |

### Templates (building profiles)

| Command | Works | What it does |
|---|---|---|
| `freersp template build` | server, organisation | Build and import the profiles of a sheet |
| `freersp template create` | server, organisation | Create a template from a base profile (SAIP DER, e.g. a TS.48 test profile) |
| `freersp template delete` | server, organisation | Delete a template (profiles built from it stay) |
| `freersp template issue` | server, organisation | Add one card built from the template and print its activation code, QR code and install link ("Generate AC") |
| `freersp template list` | server, organisation | List the templates (with --tenant: that organisation's and the shared ones) |
| `freersp template show` | server, organisation | Show a template (#id or name) |

### Logs

| Command | Works | What it does |
|---|---|---|
| `freersp notifications list` | server, organisation | List received notifications |
| `freersp notifications show` | server, organisation | Dump the raw DER of one notification (hex) |
| `freersp sessions expire` | server | Expire stale sessions now |
| `freersp sessions list` | server, organisation | List the latest download sessions |
| `freersp requests` | server, organisation | ES9+ request log (every call and its result) |
| `freersp events` | server, organisation | Audit log |

### The platform (multi-tenant)

| Command | Works | What it does |
|---|---|---|
| `freersp tenant activate` | server | Re-activate a suspended tenant |
| `freersp tenant approve` | server | Approve a pending tenant (status active) |
| `freersp tenant create` | server | Create a tenant (active) |
| `freersp tenant delete` | server | Delete a suspended tenant with all its profiles, orders and logs |
| `freersp tenant list` | server | List the tenants with their status and quotas |
| `freersp tenant set` | server | Change quotas and policy |
| `freersp tenant show` | server | Show a tenant: status, quotas, policy, members |
| `freersp tenant suspend` | server | Suspend a tenant: its activation codes are refused, its console is read-only |
| `freersp user add-member` | server | Add a user to the tenant given with --tenant |
| `freersp user create` | server | Create an active account (password read from stdin) |
| `freersp user disable` | server | Disable an account: it cannot sign in, its sessions end |
| `freersp user enable` | server | Enable a disabled account again |
| `freersp user list` | server | List portal accounts |
| `freersp user platform-admin` | server | Grant or revoke platform administration |
| `freersp user remove-member` | server | Remove a user from the tenant given with --tenant |
| `freersp user set-password` | server | Set a user's password (read from stdin); signs out all sessions |
| `freersp outbox list` | server | List the latest e-mails, queued and sent |
| `freersp outbox show` | server | Print one message (unsent messages still contain their links) |

### Database

| Command | Works | What it does |
|---|---|---|
| `freersp db copy` | server | Copy the SQLite database (`db_path` or `--db`; freersp's tables, ids kept) into an empty PostgreSQL or MySQL database ([database.md](database.md)) |
| `freersp db encrypt-upps` | server | Encrypt UPPs, template bases and OPs still stored in the clear (needs a master key: storage.master_key_file or RSP_MASTER_KEY_FILE; once converted, plaintext is refused without --accept-plaintext) |
| `freersp db migrate` | server | Create or upgrade the schema (SQLite: its pending steps; a database server: create, or check the version) |
| `freersp db rotate-master-key` | server | Give each tenant that has a data key a new one under a new master key, re-encrypting its UPPs and templates (service stopped; then the test eSIM page's database, unless --db) |

### Keys, tokens and certificates

| Command | Works | What it does |
|---|---|---|
| `freersp gen-token` | anywhere (no database) | Create a random admin token (printed, or written to a new 0600 file) |
| `freersp gen-master-key` | anywhere (no database) | Create a master key for encryption at rest (storage.master_key_file) |
| `freersp gen-admin-tls` | anywhere (no database) | Create a CA + TLS certificate for the admin API, so a web console on another host can reach it (`admin.tls_cert` / web `upstream_ca`) |
| `freersp hash-password` | anywhere (no database) | Hash a console user's password (read from stdin) for the web config |
| `freersp certs generate` | anywhere (no database) | Generate certificates and keys into a directory (never over existing files) |
| `freersp certs show` | anywhere (no database) | Describe certificate files (DER or PEM) and check their signatures |
