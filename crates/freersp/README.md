# freersp

`freersp`, the command for everything except serving (that is
[rsp-server](../rsp-server)'s `freersp-server`). Part of
[freersp](../../README.md).

It works in one of two places:

* **On the server** (`-c /etc/rsp-server/config.toml`): directly on the
  database (SQLite, PostgreSQL or MySQL), through the same library as the
  server. Profiles, orders and activation codes, templates, tenants and
  users, notifications, sessions, the e-mail outbox, and database
  maintenance (`db migrate`, `db copy`, `db encrypt-upps`,
  `db rotate-master-key`).
* **As an organisation** (`freersp login --server https://portal.example.com`):
  the same profile, order and template commands, through the portal's
  tenant API with an API key.

Some commands need neither: `gen-token`, `gen-master-key`, `gen-admin-tls`,
`hash-password`, `certs generate` (SGP.26-profile certificates with your own
names), `certs show` and `man`. [docs/commands.md](../../docs/commands.md) lists every command and
where it works; `freersp man --out DIR` writes the manual pages in
[man/](../../man).

```sh
freersp -c config.toml template issue "Test LTE" --iccid 8999000000000000017 --imsi 001010000000017
freersp -c config.toml profile import profile.der        # a ready-made UPP
freersp -c config.toml order create --single --profiles <its ICCID>
freersp -c config.toml profile list --json
freersp login --server https://portal.example.com     # then the same commands without -c, as an organisation
```

Ki, OPc, API keys and passwords are read from files, standard input or a
prompt that does not echo (the API key also from `FREERSP_API_KEY`), not
from arguments; card PINs, PUKs and confirmation codes are options. Most
listing and showing commands print JSON with `--json`.

The library: `client` (the portal API client), `files` (UPPs, base profiles
and sheets read from disk), `report` (the output formatting shared by the
server and the organisation modes) and `term` (hidden prompts).

Tests: `cargo test -p freersp`: the commands on a local database
(`local_cli.rs`), as an organisation against an in-process portal
(`remote_cli.rs`), and `man_pages.rs` (the pages in `man/` and
[docs/commands.md](../../docs/commands.md) match the commands).
