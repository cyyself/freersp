# Test eSIM page

With `[demo]` on, the portal gets a **Test eSIM** page: anyone, without an
account, makes a test eSIM profile there and downloads it to a test eUICC.
Each field (ICCID, IMSI, Ki, OPc) is either given or left empty for a random
value; or the visitor uploads a profile package (`.der`) of their own. The
visitor gets the activation code, its QR code and the lpac
commands, and can follow the download on the page.

The page has its own address on the portal, `https://portal.example.com/demo`,
and is the same page signed in or not. Its top bar offers **Sign in** (and
**Create an account**), or **Console** to someone signed in. The portal's
sign-in page links to it, and so does the console's **Test eSIM** button.
(Older links to `/#/demo` lead there.)

![The test eSIM page, signed out, with a profile just made](images/demo.png)

* **Its own database:** everything the page makes (profiles, activation
  codes, sessions, notifications, ES9+ requests, audit entries) is in its
  own SQLite database, `demo.db` in a dedicated directory (`demo.dir`,
  default `demo/` next to `db_path`): never in the main database, also when
  that is PostgreSQL or MySQL. One exception, on the SM-DP+'s address: a
  download starts in the main database and moves once its matching ID shows
  that it is the demo's (below). What comes before that stays there until
  the main database prunes its logs: a download that stops early (say, a
  phone that does not trust the test CI) and requests refused by the rate
  limits, with the device's address and User-Agent. Otherwise, removing
  that directory removes the demo's records (the server's own log, on
  standard error, keeps what it logged). With several
  servers on one database, enable the page on one of them, give it an
  address of its own and send that address there
  ([database.md](database.md#several-servers)).
* **SM-DP+ address:** demo activation codes name the SM-DP+'s own address
  (`smdp_address`), unless `demo.smdp_address` names another. A second ES9+,
  on the demo database, serves them.
  * **On the SM-DP+'s address** (the default), the SM-DP+'s ES9+ starts
    every download, since initiateAuthentication carries no matching ID.
    At authenticateClient, the session moves to the demo database, with
    the log of its initiateAuthentication, when two things hold: the
    matching ID names a demo code (and none of the main database's), and
    the response is signed by an eUICC over that session (its transaction
    ID, challenge and address). The rest of the download follows its
    transaction, also the installation result of a profile deleted before
    the result came (the demo database keeps the transaction IDs of a
    deleted profile's sessions for a day). The requests of one transaction
    are handled one at a time.
  * **Later notifications** go to the database that knows the ICCID on
    that eUICC better: a copy installed there, then one delivered to it
    but not confirmed, then one reserved for it, then history (a failed
    copy, or the sequence numbers applied, which outlive a deleted copy).
    When both know it equally, the main database gets it; what one database
    applied for the ICCID on that eUICC makes older notifications stale in
    the other too. When
    both delivered a copy of the ICCID to that eUICC (a visitor gave the
    ICCID of one of yours), the notification cannot be told apart: the main
    database records it as ambiguous and neither copy changes, as with two
    copies in one database.
  * A refused attempt (a code of neither) stays in the main database. If a
    database cannot be reached, the request fails, to be retried; it never
    goes to the other database instead. Once the page is switched off (or
    given an address of its own), the SM-DP+'s database takes what eUICCs
    still send for the page's profiles.
  * **At an address of its own** (another host name or port), the demo's
    ES9+ listens on `demo.listen`, or on the main ES9+ listener by its host
    name.
* **Templates:** profiles are built from your own templates (the platform's,
  not an organisation's). Visitors choose one of `demo.templates`.
* **Uploads** (`demo.uploads`, on by default): a visitor may instead upload
  a profile package of their own (a SAIP UPP, `.der`), used as it is: its
  ICCID, IMSI and keys (never sent back). It must be at most
  `demo.max_upp_bytes` (64 KiB by default, 128 KiB at most; TS.48 test
  profiles are about 12 KiB). It is checked like an organisation's upload:
  a well-formed package with an IMSI starting with one of
  `demo.allowed_imsi_prefixes`, no Java Card applications, no profile
  elements the platform does not know. It is checked again when it is sent.
  Profile packages of SAIP 2.x elements are taken (as TS.48 v1 to v5);
  newer elements (SAIP 3) are refused. Its ICCID must not be one another
  demo profile has, so a stock TS.48 file can be up only once at a time;
  the templates give random ICCIDs. Switching uploads off stops new ones;
  profiles uploaded before stay until they expire.
  Hard limits, in the server: a request that declares (`Content-Length`)
  more than an upload can take, the package in base64 and a little JSON,
  is refused unread (`413`); any body is read up to that size only (one of
  unknown size is cut off there); the package, once decoded, must be at
  most `demo.max_upp_bytes` (`413`). At most 8 requests of upload size (or
  of unknown size) are received at once, from all addresses together
  (`503` beyond), and one per address, an IPv6 /64 (`429`), each within 10
  seconds; packages are parsed one at a time, off the server's request
  workers. Uploads count against the same
  limits per address as other profiles. Behind nginx, let it pass the
  upload through as it comes (`proxy_request_buffering off`, as in
  `deploy/nginx-rsp-portal.conf`): buffered, nginx would hold the whole
  request (in a temporary file when large) before the server's limits
  apply. With `demo.templates` empty, the page takes uploads only.
* **Test networks only:** a given IMSI must start with one of
  `demo.allowed_imsi_prefixes` (MCC 001 and 999 by default). That list is the
  boundary: the demo does not check it against a list of test networks of
  its own. Random IMSIs start with `demo.imsi_prefix` (`00101`). Random
  ICCIDs are 19 digits: `demo.iccid_prefix`, random digits and the Luhn check
  digit. Random values are never one a demo profile already has; the
  prefixes must leave room for 100 values per profile kept. Profiles carry
  the profile class of all others (`bpp.profile_class`).
* **Shown once:** the IMSI, and a random Ki or OPc, are in the answer that
  made the profile, and in no later one (looking a profile up shows its
  ICCID and state). The keys are stored only inside the profile (encrypted,
  as every UPP) and never logged. A Ki or OPc the visitor gave is never sent
  back.
* **Activation codes:** the matching ID is a SHA-256 (of 32 random bytes),
  64 upper-case hex digits: `LPA:1$smdp.example.com$<64 hex digits>`.
* **Lifetime:** a demo profile's activation code expires
  `demo.lifetime_hours` after it was made (24 by default). Within a minute
  after, the profile, the code and their records (sessions, ES9+ requests,
  notifications, audit entries) are deleted, but for the transaction IDs
  and times of its sessions, kept a day; a download under way is let
  finish (or time out, `session_timeout`) first. The time is fixed when the
  profile is made: a new `lifetime_hours` applies to new profiles. With the
  demo switched off, the server still deletes the remaining ones when they
  expire. A profile already installed on an eUICC stays there.
* **Signed in or not:** profiles made on the page always go to the demo
  database, with the same limits, also for portal users.
* **Deleting early:** the visitor can delete the profile from the page, also
  once it was sent to the eUICC, while the installation result is still
  outstanding.
* **Limits:** `demo.per_address_per_hour` profiles per address (an IPv6 /64)
  and hour, and `demo.max_profiles` at once; a refused attempt does not
  count. Attempts (refused ones included) are limited to 30 per address and
  minute, and unknown activation codes (looking one up or deleting it) to 20.
* **Looking at it:** the console shows the main database only. The CLI works
  on the demo database with `--db`:
  `freersp -c config.toml --db /var/lib/rsp-server/demo/demo.db profile list`.
  A visitor's ICCID never collides with yours (another database), but for
  notifications on the SM-DP+'s address (above).
  Everything in it is the demo's: a profile you import there is deleted
  after the lifetime too. The page reaches only the activation codes it
  issued (one profile each).

## Setup

The page is part of the portal, so it needs the portal (`[portal] enabled`,
see [the multi-tenant platform](multi-tenant.md)). If nobody may sign up,
set `registration = "invite"`: the top bar then offers only **Test eSIM**
and **Sign in**. Like the portal, the page stores visitors' Ki and OPc
encrypted (`storage.master_key_file`; the demo database has a data key of
its own, wrapped by the same master key).

Its activation codes use the SM-DP+'s address: no other name, listener or
certificate is needed. To give them one of their own (with several servers),
set `demo.smdp_address` to another host name for this server
(`demo.smdp.example.com`) or another port.

```sh
freersp gen-master-key --out /etc/rsp-server/master.key
# a template from a base profile (e.g. the TS.48 test profile), see profiles.md
freersp -c /etc/rsp-server/config.toml template create "TS.48" --base ts48.der --spn "Demo"
```

```toml
[storage]
master_key_file = "credential:master.key"   # LoadCredential=master.key:/etc/rsp-server/master.key in the unit

[portal]
enabled = true
public_url = "https://portal.example.com"
registration = "invite"          # or approval / open

[demo]
enabled = true
# smdp_address = "demo.smdp.example.com" # in demo codes; default: smdp_address
# listen = "127.0.0.1:8085"       # with an address of its own: its ES9+ (TLS as
#                                 # [es9p]); = es9p.listen: that listener, by host name
# dir = "/var/lib/rsp-server/demo"   # its database (default: demo/ next to db_path)
templates = ["TS.48"]            # the platform's templates; the first is the default
lifetime_hours = 24
max_profiles = 500
per_address_per_hour = 10
iccid_prefix = "8999"
imsi_prefix = "00101"
allowed_imsi_prefixes = ["001", "999"]
uploads = true                   # visitors may upload a .der of their own
max_upp_bytes = 65536            # (at most 131072)
```

The page is served wherever the portal is: behind nginx
(`deploy/nginx-rsp-portal.conf`), or with the portal's built-in TLS. The
limits are per visitor address, read like the portal's: from
`X-Forwarded-For` (which the nginx site sets with
`$proxy_add_x_forwarded_for`) from the right, skipping
`portal.trusted_proxies` (behind several proxies, list them all).

With an address of its own, the demo's ES9+ must be reachable under it:
behind nginx, a server block for that name like the SM-DP+'s (`deploy/nginx-rsp-server.conf`)
with `proxy_pass http://127.0.0.1:8085`; or with built-in TLS (`es9p.tls`),
on its own port, or on the ES9+ port by host name (`listen` = `es9p.listen`;
the SM-DP+'s certificate is presented, which lpac does not check).

A template named in `demo.templates` that does not exist (yet) is left out of
the page; the server warns at start.

## For scripts

The page uses a small JSON API on the portal's address. Its POST requests
(make, status, delete) need the `X-RSP-Demo` header (a page on another site
cannot add it); `GET /demo/config` does not. There are no cookies.

```sh
D=https://portal.example.com
curl -s $D/demo/config
# all random (or give "template", "iccid", "imsi", "ki", "opc")
curl -s -H 'X-RSP-Demo: 1' -H 'Content-Type: application/json' --data '{}' $D/demo/profiles
# or a profile package of your own, used as it is
printf '{"upp":"%s"}' "$(base64 -w0 profile.der)" |
  curl -s -H 'X-RSP-Demo: 1' -H 'Content-Type: application/json' --data-binary @- $D/demo/profiles
lpac profile download -a 'LPA:1$smdp.example.com$<matching id>'
lpac notification process -a -r      # the installation result, for the page
# its state and download attempts; delete it
curl -s -H 'X-RSP-Demo: 1' -H 'Content-Type: application/json' --data '{"code":"LPA:1$..."}' $D/demo/status
curl -s -H 'X-RSP-Demo: 1' -H 'Content-Type: application/json' --data '{"code":"LPA:1$..."}' $D/demo/delete
```

`POST /demo/profiles` answers `201` with `iccid`, `imsi`, `template`,
`activation_code`, `matching_id`, `smdp_address`, `qr_svg`, `expires_at`,
`generated` (which values are random), and `ki` and `opc` when they are
random; for an upload, `uploaded: true`, its ICCID and IMSI, and no
template or keys. `GET /demo/config` tells whether the page takes uploads
(`uploads`) and their largest size (`max_upp_bytes`). `POST /demo/status` answers with `activation_code`, `matching_id`,
`smdp_address`, `qr_svg`, `iccid`, `state`, `eid` (the profile's, once it
is bound), `device` and the ES9+ `attempts` (each with its `remote_addr`,
`eid` and `user_agent`); not the IMSI. `device` is the last download that
sent the profile: its `eid`, `remote_addr`, `user_agent`, `at`, and
`installed` (the eUICC reported the installation); null before that.

## What to keep in mind

* Anyone who can open the page can make profiles: the limits above bound how
  many. A visitor's address is kept on their profile's audit entry ("made
  from 192.0.2.7") and deleted with it.
* Whoever has a profile's activation code sees where it was downloaded: the
  device's EID, IP address and User-Agent (its LPA's), on the page and from
  `/demo/status`. Share a code only with whoever may see that.
* Everything else a template holds is the same in every demo profile: PINs,
  PUKs and ADM codes not given, the OTA/RFM keys of the base profile. Use a
  base whose codes and keys are public test values (TS.48), not your
  production base.
* Whoever has the activation code can download the profile, see its state
  and delete it, as with any activation code.
