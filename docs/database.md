# Databases: SQLite, PostgreSQL, MySQL

The SM-DP+ keeps everything in one database: profiles (their UPPs, with
every Ki and OPc), orders, download sessions, notifications, the audit log,
and the portal's tenants, users and sessions.

* **SQLite** (the default): the file `db_path`, for one server. Nothing to
  install. `freersp -c CONFIG ...` on the same host uses the same file.
* **PostgreSQL** (13 or newer; tested with 16) or **MySQL** (8.0.19 or newer,
  not MariaDB; tested with 8.4): `db_url`. Several servers can share the
  database, behind one SM-DP+ address.

The test eSIM page ([demo.md](demo.md)) always keeps its profiles in its own
SQLite file, `demo.dir/demo.db`, whatever the main database is.

## Using PostgreSQL or MySQL

1. Create an empty database and a user who owns it. The first start creates
   the tables, so the user needs to be allowed to create them. Use a
   database of its own: freersp creates its schema only in a database
   without tables.

   PostgreSQL:

   ```sql
   CREATE USER rsp WITH PASSWORD '...';
   CREATE DATABASE rsp OWNER rsp;
   ```

   MySQL (the tables are InnoDB, utf8mb4, and compare text by its bytes as
   SQLite does, `utf8mb4_0900_bin`, whatever the database's default; each
   session is strict, with autocommit on):

   ```sql
   CREATE DATABASE rsp CHARACTER SET utf8mb4;
   CREATE USER 'rsp'@'%' IDENTIFIED BY '...';
   GRANT ALL PRIVILEGES ON rsp.* TO 'rsp'@'%';
   -- with binary logging (MySQL's default), only SUPER may create the
   -- schema's triggers, unless (for the first start; may be reset after):
   SET GLOBAL log_bin_trust_function_creators = 1;
   ```

   MySQL commits each table it creates. If the schema's creation reports an
   error, freersp removes the tables that attempt made (only those, and only
   while it still holds the schema lock); if it could not, or the process was
   stopped half way, drop and create the database again.

2. Write the password to a file only the service can read (mode 600, as the
   admin token; under systemd pass it with `LoadCredential=` and refer to it
   as `credential:db-password`).

3. In `config.toml`:

   ```toml
   db_url = "postgres://rsp@db.example.net/rsp"   # or mysql://rsp@db.example.net/rsp
   db_password_file = "/etc/rsp-server/db-password"
   db_ca_file = "/etc/rsp-server/db-ca.pem"       # the CA of the database server's certificate
   ```

   Which database a run uses, in order: `--db FILE` (a SQLite file), the
   `RSP_DB_URL` environment variable, `db_url`, `db_path`. For `freersp`,
   `--db` or `RSP_DB_URL` also mean "this machine's database", over a saved
   portal login, and work without a configuration file (commands that need
   `smdp_address` then refuse).

   The password file holds the password as it is (only a final line ending
   is removed, spaces are kept); it takes precedence over one in the URL. A
   password in the URL is in the configuration file. Messages and logs show
   the URL without the password: the user, host, port and database, and of
   the options only those known to hold no secret (`sslmode`, `ssl`, `host`,
   `hostaddr`, `port`, `dbname`, `user`, `application_name`,
   `connect_timeout`); others show their name (`password=<hidden>`). A URL
   whose password may hold `?`, `#` or `@` is shown as `scheme://<redacted>`.

4. `freersp -c /etc/rsp-server/config.toml db migrate` (or start the server):
   it creates the schema in the empty database (PostgreSQL: in one
   transaction), or brings the one there up to date: each upgrade step
   under the schema lock, on PostgreSQL in one transaction with its new
   version (on MySQL a step that stopped part way is repeated, skipping
   what it already did). A schema newer than this freersp's, or older than
   the first server schema (15), is refused, and so is a database that has
   other tables but no freersp schema. The other `freersp` commands need the schema to
   exist (on SQLite: a database file with freersp's schema, which opening
   brings up to date): a mistyped name is an error, not a new empty
   inventory. `db copy` creates the target's schema; `whoami` opens nothing.

Behaviour that is the same on all three: names and identifiers compare
exactly (MySQL by bytes), integers divide as integers, a statement that
fails in a transaction fails the transaction (PostgreSQL would otherwise
roll it back at COMMIT). Differences:

* The database's searches (the text filters of the profile list and the
  audit log) ignore case for ASCII letters on SQLite; PostgreSQL's `ILIKE`
  and MySQL's case-insensitive collation also for other letters, as their
  locale or collation folds them. (The order list's filter is done by
  freersp itself: ASCII letters, on all three.)
* SQLite compares e-mail addresses without case; on the servers they are
  stored and looked up in lower case.
* MySQL's text columns have limits (indexed ones 255 characters, others
  16 MiB) that freersp's own values stay within; SQLite's and PostgreSQL's
  have none to speak of.

### TLS

To any host other than this machine (`localhost`, a loopback address such
as `127.0.0.1` or `::1`, or a Unix socket; names are not resolved for
this), the connection is over TLS by default, and the server's certificate
is checked: against `db_ca_file` if set (PostgreSQL: only that CA; MySQL:
that CA and the public web roots), otherwise against the public web roots.
A certificate that does not verify, or whose name does not match the host
in the URL, stops the connection. TLS to another host is a default: the
URL can turn it off.

| | PostgreSQL | MySQL |
|---|---|---|
| TLS, certificate checked | to another host, or with `db_ca_file`, unless `sslmode=disable`; to this machine with `sslmode=require` (`verify-ca` and `verify-full` mean the same: the name is always checked) | to another host, or with `db_ca_file`, unless `?ssl=false`; `?ssl=true` |
| In the clear | `sslmode=disable` | `?ssl=false` |
| To this machine, without `db_ca_file` | `sslmode=prefer` (the default; `allow` means the same): TLS if the server offers it, and then the certificate must verify | in the clear, unless `?ssl=true` |
| A Unix socket | in the clear (`sslmode=require` or `db_ca_file` is refused) | in the clear (`?ssl=true` or `db_ca_file` is refused) |

`sslmode` may be written in either case; given twice, the last one counts.
The certificate is checked against the host name in the URL: with
`hostaddr` (an address to connect to), also give `host`, the name in the
server's certificate; whether the connection counts as local is decided by
both.

Turn TLS off only on a network you trust: the database holds every profile.

## Several servers

With PostgreSQL or MySQL, any number of `freersp-server serve` processes can
share the database. Put them behind a load balancer for the SM-DP+ address:
the requests of one download may go to different servers, since everything a
download needs (sessions, orders, profiles) is in the database.

Each server needs the same configuration for the shared state: the same
`smdp_address`, the same DPauth and DPpb certificates and keys, the same
`storage.master_key_file` and the same `db_url`. Listeners, TLS certificates
and log settings may differ.

How they share it:

* **One at a time.** Every unit of freersp's database work (one step of a
  request: a transaction, or a group of reads and writes) holds a lock on
  the whole database: PostgreSQL's advisory lock, MySQL's `GET_LOCK` (named
  after the database, as MySQL's named locks belong to the whole server).
  The lock orders freersp's own work; other programs writing to the
  database are not held back by it. Such steps never interleave; a request
  may release the lock between its steps (while it signs or builds a
  package, for example), and each step checks again what the previous one
  decided. So an order's last profile goes to one eUICC, a pool order's
  profiles to one eUICC each. The steps are short (no network calls while
  holding the lock), but the servers add availability more than throughput.
* **Waiting:** a step waits up to 60 seconds for the lock, then fails (its
  request fails with it). Creating or checking the schema at start-up takes
  a lock of its own (MySQL: waited for up to 120 seconds).
* **A server that dies** loses its database session, and with it the lock
  (so does one whose unlock fails: it drops that connection): at once if its
  connection closes, otherwise when the database notices (PostgreSQL: TCP
  keep-alive, about a minute, or a transaction left idle for 5 minutes;
  MySQL: a session idle for 2 minutes). A connection that died while idle is
  opened again before the next step.
* **E-mail** (with `portal.mail` and a `mail_command`): one server at a time
  sends the outbox, under a lease in the database (taken for 3 minutes by
  the database's clock, renewed before each message, checked every 10
  seconds). Two servers do not send the same message at once, but delivery
  is at least once: a message is sent again when the server could not
  record that it was sent (it stopped, or lost the database). A message
  whose sending failed 5 times is not tried again. If the sending server
  stops, another takes over once the lease has run out.
* **Housekeeping** (expiring sessions, pruning old records) runs on every
  server; doing it twice is harmless.
* **Per server:** the ES9+ rate limits (`[limits]`, per source address or
  IPv6 /64: with three servers a client can get up to three times the
  limit), the web console's sessions (`freersp-server web`), and the test
  eSIM page: its database is a local SQLite file, so enable `[demo]` on one
  server only, give it an SM-DP+ address of its own (`demo.smdp_address`:
  on the SM-DP+'s, any server could get a step of its downloads), and send
  both that address and the portal (at least its `/demo/` requests and
  `/portal/config`, which tells the page whether it is on) to that server.
* **Shared** (in the database): account lockouts, wrong confirmation codes
  per order, quotas, and the SM-DS's open events and pushes per hour.

## Moving from SQLite: `freersp db copy`

`freersp db copy --to URL` copies freersp's tables from the SQLite database
(`--db FILE`, or `db_path`, also while `db_url` or `RSP_DB_URL` is set) into
an empty PostgreSQL or MySQL database, keeping all ids (activation codes,
orders, audit entries stay as they are). Between two database servers, use
their own tools. UPPs are copied as stored: encrypted under the master key
if you use one, so the target needs the same master key. The target's
password and CA come from `--to-password-file` and `--to-ca-file` (or the
URL), not from the configuration's `db_password_file` and `db_ca_file`.

What is not copied: the `meta` entries of the database itself (its schema
version, SQLite's pending scrub, the servers' leases), and SQLite's
`sqlite_sequence`, which instead sets where the target's ids continue.

1. Stop the servers (and anything else that writes): what is written to the
   SQLite file after the copy is not in the target. During the copy, its
   write transaction on the SQLite file holds other writers back (they wait
   up to 10 seconds, then fail).
2. Create the empty target database (above).
3. Copy:

   ```sh
   freersp -c /etc/rsp-server/config.toml db copy \
       --to postgres://rsp@db.example.net/rsp \
       --to-password-file /etc/rsp-server/db-password \
       --to-ca-file /etc/rsp-server/db-ca.pem
   ```

   It first brings the source to the current schema and creates the schema
   in the target, and checks that the master key opens the source's data
   keys. It refuses a target with any data in freersp's tables (naming
   them) or whose default tenant is not as the schema made it. On MySQL it
   then sets where each table's ids continue (`ALTER TABLE ...
   AUTO_INCREMENT`, which MySQL cannot do in a transaction). Then, in one
   transaction of each database, it copies each table in pages, checks that
   both sides have the same number of rows, sets PostgreSQL's sequences, and
   checks that the master key opens the copied data keys before committing.
   E-mail addresses (and the `user:` actors of the audit log) are stored in
   lower case, as SQLite compared them without case.

   If it stops with an error, the copied rows are not committed: the target
   has its schema and no data (and MySQL's or PostgreSQL's id counters may
   already be raised, which a new try sets again), so it can be run again.
4. Set `db_url` (and `db_password_file`, `db_ca_file`) and start the server.
   `freersp whoami` and the log at start-up name the database in use.

The SQLite file is kept (migrated to the current schema if it was older):
the copy is not a move. Once the server runs on the new database, remove it
securely: it holds every profile.

## Security

* Whoever administers the database server, or has the database user's
  password, can read and change everything in it. Use a master key
  (`storage.master_key_file`, [multi-tenant.md](multi-tenant.md)): UPPs,
  templates' base profiles and their OPs are then encrypted with the
  tenants' data keys before they reach the database, and the master key
  stays on the SM-DP+ hosts. Other columns are not encrypted, among them a
  download session's one-time key while the session is open.
* Deleted data: on SQLite, deleted rows are overwritten (`secure_delete`), and
  after a tenant is deleted or the master key rotated the server truncates the
  WAL and vacuums the file (the scrub). PostgreSQL and MySQL have no such
  thing: deleted or cleared values stay in their files until the space is
  reused, and in their write-ahead or binary logs and backups; the server
  says so where SQLite's scrub would run. With a master key, what stays of
  UPPs and templates is encrypted; after `db rotate-master-key`, destroy the
  old key file, which still opens those leftovers. Likewise `db encrypt-upps`
  encrypts what is in the tables, but the database server may still hold the
  values from before in the clear in its files, logs and backups, as old
  copies of the database do.
* The connection: see [TLS](#tls). The password is read from
  `db_password_file` (a file every user can read is refused; a
  group-readable one is warned about) and never logged.
* Logs: statement parameters are shown as their type and size for text and
  blobs (numbers as they are), also at debug level. Errors leave out what
  the servers quote of a value: PostgreSQL's DETAIL, its messages about
  refused values (SQLSTATE class 22), MySQL's duplicate entries and
  refused values. `RSP_SQL_DEBUG` prints the statements a database server
  refused (with their placeholders, not their values) and the error.

## Backups

Back up the database with its own tools (`pg_dump`, `mysqldump`, or for SQLite
`sqlite3 rsp.db ".backup backup.db"`). Backups are as secret as the database:
with a master key the UPPs and templates in them are encrypted, but the rest
(ICCIDs, EIDs, users' password hashes, the audit log) is not. Keep the master
key file separate from the backups.

## Testing

`RSP_TEST_DB_URL` runs the server's integration tests on a database server:
each test harness creates a database of its own there (named `rsp_t_...`;
some tests create more than one) and drops it at the end, saying so on
standard error if that fails. Use a test server, or a user there that may
create and drop databases, and a URL without options that choose a
database. Some tests use SQLite whatever the URL: those of the SQLite
migrations, the source of the `db copy` test, the test eSIM page's database
and in-memory databases.

```sh
RSP_TEST_DB_URL="postgres://postgres:secret@127.0.0.1:5432/postgres?sslmode=disable" cargo test -p rsp-server --tests
RSP_TEST_DB_URL="mysql://root:secret@127.0.0.1:3306/mysql" cargo test -p rsp-server --tests
```

`tests/database.rs` covers what only servers do: the lock between two
servers, one pool order served by two servers with each request of a download
on the other one, `db copy`, schema creation only in an empty database, and
errors from multi-statement batches. `E2E_DB_URL=URL scripts/e2e.sh` runs the
end-to-end script with the server on an (empty) database server.
