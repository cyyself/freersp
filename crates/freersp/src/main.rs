//! `freersp`: the tools of a freersp platform.  On the server (-c CONFIG,
//! --db, RSP_SERVER_CONFIG or /etc/rsp-server/config.toml) the commands work
//! on its database; as an organisation of a multi-tenant platform (`freersp
//! login`) they go through the portal API with the organisation's API key.
//! The server itself is `freersp-server`.

mod commands;

use anyhow::{bail, Context, Result};

use clap::{Args, Parser, Subcommand};
use rsp_server::db::{self, Db};
use rsp_server::inventory::{self, OrderKind, OrderSpec, ProfileMeta};
use rsp_server::queries::{self, EventFilter, NotificationFilter, OrderFilter, ProfileFilter, SessionFilter};
use rsp_server::tenancy::{self, Scope};
use rsp_server::util::{self, fmt_time};
use rsp_server::{qr, Config};
use freersp::client::{load_login, login_path, normalise_server, save_login, Login, Remote};
use freersp::files::collect_ders;
use freersp::report::{parse_tz, print_ac_str, print_build_report, print_issue_report, print_json};
use freersp::term::{read_keys, read_secret};
use std::path::{Path, PathBuf};

const DEFAULT_CONFIG: &str = "/etc/rsp-server/config.toml";

const ORDER_HELP: &str = "\
Order kinds and what each download of the activation code gets:

  --single   exactly one profile (retries by the same EID get it again)
  --pool     one profile per eUICC; each new EID gets the next available one
  --bundle   several profiles for one eUICC: the first download binds the
             order to that EID, each further download gets the next profile

One QR code, several profiles with lpac (bundle):

  AC='LPA:1$smdp.example.com$XXXXX-XXXXX-XXXXX-XXXXX-XXXXX'
  for i in 1 2 3; do lpac profile download -a \"$AC\"; done
  lpac notification process -a -r

Profile selection (--profiles): comma separated ICCIDs, names, #ids,
ICCID ranges A..B, name prefixes name*, or group:NAME (a group's available
profiles).  --count N takes the first N unassigned available profiles (or
the first N of --profiles).";

const LOGIN_HELP: &str = "\
Create an API key in the platform's portal (Organisation > API keys), then:

  freersp login --server https://portal.example.com     # paste the key (rsk_...)
  freersp profile list
  freersp template issue 'My network' --iccid ... --imsi ...   # keys on stdin
  freersp order create --single --profiles 8944... --qr ./qr

Commands work on that organisation with the key's role (viewer: read only).
Without saving: --server URL with --api-key-file FILE or FREERSP_API_KEY. The
login is kept in $XDG_CONFIG_HOME/freersp/login.toml, else ~/.config/freersp/ (mode 600); `freersp logout`
removes it.";

const HELP: &str = "\
Where the commands go:

  on the server       freersp -c /etc/rsp-server/config.toml profile list
                      (or RSP_SERVER_CONFIG; /etc/rsp-server/config.toml when
                      it exists and you are not logged in to a platform)
  as an organisation  freersp login --server https://portal.example.com
                      freersp profile list

-c and --db always mean the local database. `freersp whoami` shows which one
is used. db, tenant, user, outbox and `sessions expire` work on the server
only. The server itself runs as `freersp-server serve`.";

#[derive(Parser)]
#[command(name = "freersp", version, about = "The tools of a freersp SM-DP+ / SM-DS: profiles, activation codes, templates, tenants, certificates", after_help = HELP)]
struct Cli {
    /// Configuration file (TOML).
    #[arg(short, long, global = true, env = "RSP_SERVER_CONFIG")]
    config: Option<PathBuf>,
    /// A SQLite database file (instead of db_path and db_url).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    /// Verbose logging (debug).
    #[arg(short, long, global = true)]
    verbose: bool,
    /// Act on one tenant (slug or #id); default: all tenants for reading,
    /// the `default` tenant for imports and new orders (an order of chosen
    /// profiles, or a card built from an organisation's template, belongs to
    /// their tenant).  As an organisation: check that the API key belongs
    /// to it.
    #[arg(short = 't', long, global = true, env = "RSP_TENANT")]
    tenant: Option<String>,
    /// Work as an organisation of a multi-tenant platform: its portal URL
    /// (default: the saved login; see `freersp login --help`).  Also
    /// FREERSP_SERVER (which -c/--db override).
    #[arg(long, global = true)]
    server: Option<String>,
    /// File holding the organisation's API key (rsk_...); or FREERSP_API_KEY.
    #[arg(long, global = true)]
    api_key_file: Option<PathBuf>,
    /// CA certificate (PEM) of the platform, when not publicly trusted.
    #[arg(long, global = true, env = "FREERSP_CA_FILE")]
    ca_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Log in to a platform as an organisation, with its API key (kept in
    /// $XDG_CONFIG_HOME/freersp/login.toml, else ~/.config/freersp/).
    #[command(after_help = LOGIN_HELP)]
    Login,
    /// Forget the saved platform login.
    Logout,
    /// Show where commands go: the local database or a platform login.
    Whoami,
    /// Write the manual pages of freersp and freersp-server, one per command
    /// (freersp.1, freersp-profile-import.1, ...), into a directory.
    #[command(hide = true)]
    Man {
        /// The directory, e.g. /usr/local/share/man/man1 (created if missing).
        #[arg(long)]
        out: PathBuf,
    },
    /// Database maintenance.
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Profile inventory.
    Profile {
        #[command(subcommand)]
        cmd: ProfileCmd,
    },
    /// Orders and activation codes.
    #[command(after_help = ORDER_HELP)]
    Order {
        #[command(subcommand)]
        cmd: OrderCmd,
    },
    /// Received notifications.
    Notifications {
        #[command(subcommand)]
        cmd: NotifCmd,
    },
    /// Download sessions.
    Sessions {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// ES9+ request log (every call and its result).
    Requests {
        /// initiateAuthentication, authenticateClient, getBoundProfilePackage, handleNotification, cancelSession, or the SM-DS's es11.initiateAuthentication, es11.authenticateClient
        #[arg(long)]
        function: Option<String>,
        /// Only calls from this client IP address.
        #[arg(long)]
        ip: Option<String>,
        /// Only calls of this EID.
        #[arg(long)]
        eid: Option<String>,
        /// Order (#id or matching ID).
        #[arg(long)]
        order: Option<String>,
        /// Only failed calls.
        #[arg(long)]
        failed: bool,
        /// Show at most this many of the latest entries.
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Audit log.
    Events {
        /// Only events of this profile.
        #[arg(long)]
        iccid: Option<String>,
        /// Only events of this order (#id or matching ID), including refused download attempts.
        #[arg(long)]
        order: Option<String>,
        /// Show at most this many of the latest entries.
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Profile templates: build profiles from a base profile and a sheet of
    /// subscriber data (ICCID, IMSI, KI, OPC, ...).
    #[command(after_help = TEMPLATE_HELP)]
    Template {
        #[command(subcommand)]
        cmd: TemplateCmd,
    },
    /// Tenants (organisations) of the platform.
    Tenant {
        #[command(subcommand)]
        cmd: TenantCmd,
    },
    /// Portal user accounts.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Portal e-mails (queued, sent by portal.mail_command).
    Outbox {
        #[command(subcommand)]
        cmd: OutboxCmd,
    },
    /// Create a master key for encryption at rest (storage.master_key_file).
    GenMasterKey {
        /// Write it to this new file (mode 600).
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a random admin token (printed, or written to a new 0600 file).
    GenToken {
        /// Write the token to this new file (mode 600) instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Hash a console user's password (read from stdin) for the web config.
    HashPassword {
        /// PBKDF2 iterations.
        #[arg(long, default_value_t = rsp_server::web::DEFAULT_ITERATIONS)]
        iterations: u32,
    },
    /// Create a CA + TLS certificate for the admin API, so a web console on
    /// another host can reach it (`admin.tls_cert` / web `upstream_ca`).
    GenAdminTls {
        /// New directory for the CA, the certificate and their keys.
        #[arg(long)]
        out: PathBuf,
        /// DNS name(s) of the SM-DP+ host as the web console reaches it.
        #[arg(long = "name")]
        names: Vec<String>,
        /// IP address(es) of the SM-DP+ host.
        #[arg(long = "ip")]
        ips: Vec<std::net::IpAddr>,
    },
    /// SGP.26-profile certificates with your own names (SM-DP+, SM-DS, CI, EUM, eUICC).
    #[command(after_help = CERTS_HELP)]
    Certs {
        #[command(subcommand)]
        cmd: Box<CertsCmd>,
    },
}

const CERTS_HELP: &str = "\
Signed with the SGP.26 test CI, the SM-DP+ and SM-DS certificates are accepted
by every SGP.26 test eUICC. The CI key is SK_CI_ECDSA_NIST.pem in the SGP.26
package from GSMA:

  freersp certs generate --out certs-acme \\
      --ci-cert CERT_CI_ECDSA_NIST.der --ci-key SK_CI_ECDSA_NIST.pem \\
      --org 'ACME Inc' --smdp-cn 'ACME SM-DP+' --smdp-host smdp.acme.example \\
      --smds-cn 'ACME SM-DS' --smds-host smds.acme.example

Without --ci-cert, a new CI is made (--ci-cn ...). Only eUICCs that trust it
accept its certificates, e.g. the virtual eUICC or your own eUICC builds;
--eum and --euicc EID make the EUM and eUICC certificates for those.
The files use the SGP.26 names (osmo-smdpp layout); freersp.toml in the
output directory is the configuration for them.";

#[derive(Subcommand)]
enum CertsCmd {
    /// Generate certificates and keys into a directory (never over existing files).
    Generate(Box<rsp_server::certgen::GenerateArgs>),
    /// Describe certificate files (DER or PEM) and check their signatures.
    Show {
        files: Vec<PathBuf>,
        /// Check the signatures with this issuer certificate.
        #[arg(long)]
        issuer: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Create or upgrade the schema.
    Migrate,
    /// Encrypt UPPs still stored in the clear (needs storage.master_key_file).
    EncryptUpps {
        /// Also when the database was already converted (UPPs in the clear
        /// appeared afterwards: only after checking where they came from).
        #[arg(long)]
        accept_plaintext: bool,
    },
    /// Give every tenant a new data key under a new master key, re-encrypting every UPP and template (service stopped).
    RotateMasterKey {
        /// The new master key file (`gen-master-key`); then point storage.master_key_file at it.
        #[arg(long)]
        new_key_file: PathBuf,
    },
    /// Copy the SQLite database (db_path, or --db; all tables, ids kept) into
    /// an empty PostgreSQL or MySQL database, then set `db_url` to use it
    /// (see docs/database.md).
    Copy {
        /// The target: postgres://user@host/db or mysql://user@host/db (its schema is created).
        #[arg(long)]
        to: String,
        /// The target's password, if not in the URL (a file, not on the command line).
        #[arg(long)]
        to_password_file: Option<PathBuf>,
        /// The CA of the target's TLS certificate (PEM).
        #[arg(long)]
        to_ca_file: Option<PathBuf>,
    },
}

const TEMPLATE_HELP: &str = "\
Sheets are CSV or tab-separated text whose first line names the columns:
ICCID, KI, IMSI (required), OPC, MSISDN, IMPI, IMPU, CC, GROUP, EXPIRE_TIME,
PIN1, PIN2, PUK1, PUK2, ADM1, NAME (optional; `(M)`/`(O)` suffixes and C9 are
ignored).  OPC may be empty when the template has an OP.  CC and EXPIRE_TIME
(yyyy-MM-dd HH:mm:ss, in --tz) apply to the activation codes made with --codes.
Every row is checked first: a sheet with errors imports nothing.";

/// 5G settings of a template: SUCI (how profiles conceal the IMSI) and the
/// routing indicator.  Without them, profiles keep the base profile's.
#[derive(Args)]
struct FiveGArgs {
    /// SUCI: the home network public key of your 5G core, a PEM public key
    /// file (`openssl pkey -in KEY -pubout`) or hex; X25519 is Profile A, P-256 Profile B.
    #[arg(long, value_name = "FILE|HEX")]
    suci_key: Option<String>,
    /// SUCI: the key's identifier in the 5G core (1 to 255; open5gs: the hnet id).
    #[arg(long, value_name = "ID")]
    suci_key_id: Option<u8>,
    /// SUCI: who computes it, the phone (me, default) or the USIM (usim: the
    /// eUICC must support it).
    #[arg(long, value_parser = ["me", "usim"])]
    suci_computed_by: Option<String>,
    /// SUCI: the null scheme, which does not conceal the IMSI.
    #[arg(long, conflicts_with_all = ["suci_key", "suci_key_id", "suci_computed_by"])]
    suci_null: bool,
    /// 5G routing indicator, 1 to 4 digits (your core's; often 0).
    #[arg(long)]
    routing_indicator: Option<String>,
}

impl FiveGArgs {
    /// The template settings: (SUCI, routing indicator).  A key that is not
    /// hex is the name of a file holding a PEM public key.
    fn settings(self) -> Result<(Option<rsp_server::templates::SuciSettings>, Option<String>)> {
        // parsed and checked here: only the public key ever leaves this machine
        // (a private key given by mistake is refused before anything is sent)
        let key = match self.suci_key {
            Some(k) => {
                let text = if Path::new(&k).is_file() {
                    use std::io::Read;
                    // (wiped after use: it might be a private key given by mistake)
                    let mut text = zeroize::Zeroizing::new(String::new());
                    std::fs::File::open(&k).with_context(|| format!("reading {k}"))?.take(16 * 1024 + 1).read_to_string(&mut text).with_context(|| format!("reading {k}"))?;
                    if text.len() > 16 * 1024 {
                        bail!("{k} is too large for a public key");
                    }
                    text
                } else {
                    zeroize::Zeroizing::new(k.clone())
                };
                let (scheme, key) = rsp_crypto::suci::home_network_key(&text).map_err(|e| {
                    if !Path::new(&k).exists() && (k.contains('/') || k.contains('.')) {
                        anyhow::anyhow!("--suci-key {k}: no such file (a PEM public key file, or hex)")
                    } else {
                        anyhow::anyhow!("--suci-key: {e}")
                    }
                })?;
                Some((if scheme == rsp_asn1::build::SUCI_PROFILE_A { "a" } else { "b" }, hex::encode(key)))
            }
            None => None,
        };
        let suci = if self.suci_null {
            Some(rsp_server::templates::SuciSettings { scheme: Some("null".into()), key_id: None, public_key: None, computed_by: None })
        } else if key.is_some() || self.suci_key_id.is_some() || self.suci_computed_by.is_some() {
            let (scheme, public_key) = key.map(|(s, k)| (Some(s.to_string()), Some(k))).unwrap_or((None, None));
            Some(rsp_server::templates::SuciSettings { scheme, key_id: self.suci_key_id.map(i64::from), public_key, computed_by: self.suci_computed_by })
        } else {
            None
        };
        Ok((suci, self.routing_indicator))
    }
}

#[derive(Subcommand)]
enum TemplateCmd {
    /// List the templates (with --tenant: that organisation's and the shared ones).
    List {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Create a template from a base profile (SAIP DER, e.g. a TS.48 test profile).
    Create {
        name: String,
        /// The base profile (.der).
        #[arg(long)]
        base: PathBuf,
        /// EF.SPN: the network name phones show.
        #[arg(long)]
        spn: Option<String>,
        /// MNC length (2 or 3).
        #[arg(long)]
        mnc_len: Option<u8>,
        /// Keep the base profile's UE operation mode (TS.48: type approval) instead of normal.
        #[arg(long)]
        keep_operation_mode: bool,
        /// IMS home domain (default: derived from each IMSI).
        #[arg(long)]
        ims_domain: Option<String>,
        /// P-CSCF address (FQDN, IPv4 or IPv6); repeat for several.
        #[arg(long)]
        pcscf: Vec<String>,
        /// Inventory name of the profiles.
        #[arg(long)]
        profile_name: Option<String>,
        /// Service provider name shown in the phone's eSIM list.
        #[arg(long)]
        service_provider: Option<String>,
        /// File holding the OP (32 hex digits): OPc is computed for rows without one.
        #[arg(long)]
        op_file: Option<PathBuf>,
        /// Usable by every organisation (templates of the default tenant only).
        #[arg(long)]
        shared: bool,
        #[command(flatten)]
        g5: FiveGArgs,
    },
    /// Show a template (#id or name).
    Show {
        template: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Delete a template (profiles built from it stay).
    Delete { template: String },
    /// Build and import the profiles of a sheet.
    Build {
        template: String,
        /// CSV or tab-separated text (UTF-8).
        sheet: PathBuf,
        /// Create an activation code for each profile.
        #[arg(long)]
        codes: bool,
        /// Check every row, import nothing.
        #[arg(long)]
        dry_run: bool,
        /// Time zone of EXPIRE_TIME values: +08:00, -05:30, UTC.
        #[arg(long, default_value = "UTC")]
        tz: String,
        /// GROUP of rows without one.
        #[arg(long)]
        group: Option<String>,
        /// Write the results (with the activation codes) to this CSV file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Add one card built from the template and print its activation code,
    /// QR code and install link ("Generate AC").
    #[command(after_help = ISSUE_HELP)]
    Issue(Box<IssueArgs>),
}

#[derive(Args)]
struct IssueArgs {
    /// The template (configuration): name or #id.
    template: String,
    /// ICCID, 19 or 20 digits.
    #[arg(long)]
    iccid: String,
    /// IMSI, 14 or 15 digits.
    #[arg(long)]
    imsi: String,
    /// File with KI and OPC (32 hex digits each, OPC optional when the
    /// template stores the OP). Without it: standard input, or a prompt that
    /// does not show them. Keys are never taken as arguments (the process
    /// list and shell history would show them).
    #[arg(long)]
    keys_file: Option<PathBuf>,
    /// MSISDN, up to 20 digits with an optional leading +.
    #[arg(long)]
    msisdn: Option<String>,
    /// IMS private identity (default: derived from the IMSI).
    #[arg(long)]
    impi: Option<String>,
    /// IMS public identity, a sip: or tel: URI.
    #[arg(long)]
    impu: Option<String>,
    /// PIN1, 4 to 8 digits.
    #[arg(long)]
    pin1: Option<String>,
    /// PIN2, 4 to 8 digits.
    #[arg(long)]
    pin2: Option<String>,
    /// PUK1, 8 digits.
    #[arg(long)]
    puk1: Option<String>,
    /// PUK2, 8 digits.
    #[arg(long)]
    puk2: Option<String>,
    /// ADM1, 4 to 8 digits or 16 hex digits.
    #[arg(long)]
    adm1: Option<String>,
    /// Inventory name of the profile (default: the template's).
    #[arg(long)]
    name: Option<String>,
    /// Group of the profile (e.g. a batch or customer).
    #[arg(long)]
    group: Option<String>,
    /// Require this confirmation code (adds `$$1` to the activation code).
    #[arg(long)]
    confirmation_code: Option<String>,
    /// Expiry of the activation code: a duration (7d, 12h), an RFC 3339
    /// time, or yyyy-MM-dd HH:mm:ss in --tz.
    #[arg(long)]
    expires: Option<String>,
    /// Time zone of --expires: +08:00, -05:30, UTC.
    #[arg(long, default_value = "UTC")]
    tz: String,
    /// Only add the profile, without an activation code.
    #[arg(long)]
    no_code: bool,
    /// Write the QR code (PNG and SVG) into this directory.
    #[arg(long)]
    qr: Option<PathBuf>,
    /// Don't print the QR code to the terminal.
    #[arg(long)]
    no_terminal_qr: bool,
    /// Print JSON instead of text.
    #[arg(long)]
    json: bool,
}

const ISSUE_HELP: &str = "\
The card goes through the same checks and build as a one-row sheet. KI and OPC
come from --keys-file, standard input (one per line; OPC may be left out when
the template has an OP), or a prompt that does not show them:

  printf '%s\\n%s\\n' \"$KI\" \"$OPC\" | freersp template issue 'My network' \\
      --iccid 8988211000000000017 --imsi 001010000000017 --msisdn +15550017

Prints the activation code (LPA:1$...), the QR code and the one-tap install
link (iOS 17.4+: https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=...).";

#[derive(Subcommand)]
enum TenantCmd {
    /// List the tenants with their status and quotas.
    List {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Create a tenant (active).
    Create {
        /// Short id used in URLs ([a-z0-9-]).
        slug: String,
        /// Display name of the organisation.
        #[arg(long)]
        name: String,
        /// Profile quota (default: the platform's).
        #[arg(long)]
        max_profiles: Option<i64>,
        /// Downloads (BPPs) per calendar month (default: the platform's).
        #[arg(long)]
        max_downloads_per_month: Option<i64>,
        /// Invite this e-mail address as owner (portal).
        #[arg(long)]
        owner: Option<String>,
        /// Free text for the platform's operators.
        #[arg(long)]
        note: Option<String>,
    },
    /// Show a tenant: status, quotas, policy, members.
    Show {
        tenant: String,
    },
    /// Approve a pending tenant (status active).
    Approve { tenant: String },
    /// Suspend a tenant: its activation codes are refused, its console is read-only.
    Suspend { tenant: String },
    /// Re-activate a suspended tenant.
    Activate { tenant: String },
    /// Change quotas and policy.
    Set {
        tenant: String,
        /// New display name.
        #[arg(long)]
        name: Option<String>,
        /// Profile quota (`none`: unlimited).
        #[arg(long)]
        max_profiles: Option<String>,
        /// BPPs per calendar month (`none`: unlimited).
        #[arg(long)]
        max_downloads_per_month: Option<String>,
        /// IMSI prefixes besides the platform's (comma separated; empty to clear).
        #[arg(long)]
        imsi_prefixes: Option<String>,
        /// Allow UPPs with applets (true or false).
        #[arg(long)]
        allow_applets: Option<bool>,
        /// Free text for the platform's operators.
        #[arg(long)]
        note: Option<String>,
    },
    /// Delete a suspended tenant with all its profiles, orders and logs.
    Delete {
        tenant: String,
        /// Confirm by repeating the tenant's slug.
        #[arg(long)]
        confirm: String,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// List portal accounts.
    List {
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Create an active account (password read from stdin).
    Create {
        email: String,
        /// Display name.
        #[arg(long)]
        name: Option<String>,
        /// Make the account a platform administrator.
        #[arg(long)]
        platform_admin: bool,
    },
    /// Set a user's password (read from stdin); signs out all sessions.
    SetPassword { email: String },
    /// Grant or revoke platform administration.
    PlatformAdmin {
        email: String,
        /// true grants, false revokes.
        #[arg(long, action = clap::ArgAction::Set, default_value_t = true)]
        enable: bool,
    },
    /// Disable an account: it cannot sign in, its sessions end.
    Disable { email: String },
    /// Enable a disabled account again.
    Enable { email: String },
    /// Add a user to the tenant given with --tenant.
    AddMember {
        email: String,
        /// owner, operator or viewer.
        #[arg(long, default_value = "operator")]
        role: String,
    },
    /// Remove a user from the tenant given with --tenant.
    RemoveMember { email: String },
}

#[derive(Subcommand)]
enum OutboxCmd {
    /// List the latest e-mails, queued and sent.
    List {
        /// Show at most this many of the latest messages.
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// Print one message (unsent messages still contain their links).
    Show { id: i64 },
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// Import UPPs (SAIP DER files or directories of them) as `available`.
    Import {
        /// .der files or directories.
        paths: Vec<PathBuf>,
        /// Metadata JSON: a file (single UPP) or a directory with <name>.json per <name>.der.
        /// Fields: name, iccid, imsi, msisdn (k/opc are ignored).
        #[arg(long)]
        meta: Option<PathBuf>,
        /// serviceProviderName for the imported profiles.
        #[arg(long)]
        spn: Option<String>,
    },
    /// List profiles.
    List {
        /// Only this state: available, reserved, downloaded, installed, enabled, disabled, deleted, retired or failed.
        #[arg(long)]
        state: Option<String>,
        /// Only profiles whose ICCID, name, EID, IMSI or MSISDN contains this text.
        #[arg(long)]
        search: Option<String>,
        /// Only profiles on this EID.
        #[arg(long)]
        eid: Option<String>,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Show a profile with its history.
    Show {
        iccid: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Set the state manually (e.g. `installed --eid <EID>` for profiles already in use).
    SetState {
        iccid: String,
        state: String,
        /// The eUICC the profile is on (for installed, enabled, disabled).
        #[arg(long)]
        eid: Option<String>,
        /// Allow making an installed profile available again.
        #[arg(long)]
        force: bool,
        /// Recorded in the audit log.
        #[arg(long)]
        note: Option<String>,
    },
    /// Take a profile out of circulation.
    Retire {
        iccid: String,
        /// Recorded in the audit log.
        #[arg(long)]
        note: Option<String>,
    },
    /// Make a deleted/failed/retired profile available again (after a manual reset).
    Recycle {
        iccid: String,
        /// Allow it from a state that may still be on an eUICC.
        #[arg(long)]
        force: bool,
        /// Recorded in the audit log.
        #[arg(long)]
        note: Option<String>,
    },
    /// Edit descriptive fields.
    Edit {
        iccid: String,
        /// Inventory name.
        #[arg(long)]
        name: Option<String>,
        /// Service provider name (inventory only; the UPP is not changed).
        #[arg(long)]
        spn: Option<String>,
        /// MSISDN (inventory only).
        #[arg(long)]
        msisdn: Option<String>,
        /// IMSI (inventory only).
        #[arg(long)]
        imsi: Option<String>,
    },
    /// Remove a never-downloaded profile from the database.
    Remove { iccid: String },
}

#[derive(Subcommand)]
enum OrderCmd {
    /// Create an order and print its activation code / QR code.
    #[command(after_help = ORDER_HELP)]
    Create {
        /// One profile; retries by the same EID get it again.
        #[arg(long, group = "kind")]
        single: bool,
        /// One profile per eUICC from the selected ones.
        #[arg(long, group = "kind")]
        pool: bool,
        /// Several profiles for one eUICC, one per download.
        #[arg(long, group = "kind")]
        bundle: bool,
        /// Profiles: comma separated ICCIDs, names, #ids, ICCID ranges A..B, name prefixes name* or group:NAME.
        #[arg(long)]
        profiles: Option<String>,
        /// Number of profiles to take.
        #[arg(long)]
        count: Option<usize>,
        /// Explicit matching ID ([A-Z0-9-]); default: random, 125 bits.
        #[arg(long)]
        matching_id: Option<String>,
        /// Refuse the code after this many downloads.
        #[arg(long)]
        max_downloads: Option<i64>,
        /// Only this EID may use the code.
        #[arg(long)]
        bind_eid: Option<String>,
        /// Expiry: duration (7d, 12h) or RFC 3339 time.
        #[arg(long)]
        expires: Option<String>,
        /// Require this confirmation code (adds `$$1` to the activation code).
        #[arg(long)]
        confirmation_code: Option<String>,
        /// Free text (customer, ticket, ...).
        #[arg(long)]
        note: Option<String>,
        /// Write order-<id>.png/.svg (owner-only) into this directory.
        #[arg(long)]
        qr: Option<PathBuf>,
        /// Don't print the QR code to the terminal.
        #[arg(long)]
        no_terminal_qr: bool,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// List orders (active ones unless --all).
    List {
        /// Also revoked, expired and used-up orders.
        #[arg(long)]
        all: bool,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Show an order (by #id or matching ID).
    Show {
        order: String,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an order.
    Revoke { order: String },
    /// Push an order to an EID through the built-in SM-DS (`[smds]`): the
    /// device finds it when its LPA asks the SM-DS, no QR code needed.
    Push {
        order: String,
        /// The EID (default: the one the order is bound to).
        #[arg(long)]
        eid: Option<String>,
    },
    /// Withdraw an order's push.
    Unpush { order: String },
    /// List pushes (SM-DS events).
    Pushes {
        /// Only pushes to this EID.
        #[arg(long)]
        eid: Option<String>,
        /// Only those not downloaded yet.
        #[arg(long)]
        open: bool,
        /// Show at most this many of the latest entries.
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Print the activation code and render the QR code.
    Qr {
        order: String,
        /// Write order-<id>.png/.svg (owner-only) into this directory.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Skip the terminal QR code.
        #[arg(long)]
        no_terminal: bool,
    },
}

#[derive(Subcommand)]
enum NotifCmd {
    /// List received notifications.
    List {
        /// Only notifications from this EID.
        #[arg(long)]
        eid: Option<String>,
        /// Only notifications about this ICCID.
        #[arg(long)]
        iccid: Option<String>,
        /// pir (installation result) or other (enable, disable, delete).
        #[arg(long)]
        kind: Option<String>,
        /// Show at most this many of the latest entries.
        #[arg(long, default_value_t = 100)]
        limit: i64,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Dump the raw DER of one notification (hex).
    Show { id: i64 },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// List the latest download sessions.
    List {
        /// Only this state: initiated, authenticated, bpp_sent, completed, cancelled, failed or expired.
        #[arg(long)]
        state: Option<String>,
        /// Show at most this many of the latest entries.
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// Print JSON instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Expire stale sessions now.
    Expire,
}

/// `freersp gen-token`: a random admin token, printed or written to a new 0600 file.
fn gen_token(out: Option<&Path>) -> Result<()> {
    let t = util::generate_token();
    match out {
        None => println!("{t}"),
        Some(p) => {
            use std::io::Write;
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(p).with_context(|| format!("creating {} (it must not exist yet)", p.display()))?;
            writeln!(f, "{t}")?;
            eprintln!("wrote {}", p.display());
        }
    }
    Ok(())
}

fn load_config(cli: &Cli) -> Result<Config> {
    let mut cfg = match &cli.config {
        Some(p) => Config::load(p)?,
        None if Path::new(DEFAULT_CONFIG).exists() => Config::load(Path::new(DEFAULT_CONFIG))?,
        // a database without its configuration: the built-in SM-DP+ address
        // would be another server's (see smdp_address)
        None if cli.db.is_some() || env_db_url() => Config { smdp_address: String::new(), ..Config::default() },
        None => bail!("no platform login and no local configuration: as an organisation, `freersp login --server https://portal.example.com`; on the server, -c /etc/rsp-server/config.toml (or RSP_SERVER_CONFIG)"),
    };
    cfg.choose_database(cli.db.as_deref());
    Ok(cfg)
}

/// The database, which must exist: a mistyped -c/--db path is an error, not
/// a new empty inventory (`db migrate` and `freersp-server serve` create it).
fn open_db(cfg: &Config) -> Result<Db> {
    Db::open_existing(cfg)
}

/// The most orders `order list` shows (the newest).
const ORDER_LIST_MAX: i64 = 10_000;

/// The SM-DP+ address for activation codes, from the configuration file:
/// with --db alone there is none (the built-in default is another server's).
fn smdp_address(cfg: &Config) -> Result<&str> {
    if cfg.smdp_address.is_empty() {
        bail!("activation codes need smdp_address from the configuration: give -c CONFIG (or RSP_SERVER_CONFIG) with --db");
    }
    Ok(cfg.smdp_address.as_str())
}

/// The `--tenant` scope.
fn scope_of(db: &Db, tenant: Option<&str>) -> Result<Scope> {
    match tenant {
        None => Ok(Scope::All),
        Some(t) => Ok(Scope::Tenant(db.with(|c| tenancy::find_tenant(c, t))?.id)),
    }
}

/// A new password: typed without echo at a terminal, else one line of standard input.
fn read_password() -> Result<zeroize::Zeroizing<String>> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        let p = read_secret("new password (at least 10 characters, not shown): ")?;
        let again = read_secret("again: ")?;
        if *p != *again {
            bail!("the passwords differ");
        }
        rsp_server::accounts::validate_password(&p)?;
        return Ok(p);
    }
    let mut pw = zeroize::Zeroizing::new(String::with_capacity(512));
    std::io::stdin().read_line(&mut pw)?;
    let p = zeroize::Zeroizing::new(pw.trim_end_matches(['\r', '\n']).to_string());
    rsp_server::accounts::validate_password(&p)?;
    Ok(p)
}

fn write_new_secret(p: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p).with_context(|| format!("creating {} (it must not exist yet)", p.display()))?;
    writeln!(f, "{text}")?;
    Ok(())
}

fn dash(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("-")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let filter = if cli.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("RSP_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(format!("rsp_server={filter},warn"))))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_target(false)
        .init();
    match &cli.cmd {
        Cmd::Login => return login_cmd(&cli),
        Cmd::Man { out } => {
            let n = write_man_pages(out)?;
            eprintln!("wrote {n} manual pages to {} (then run mandb)", out.display());
            return Ok(());
        }
        Cmd::Logout => {
            let p = login_path().context("no home directory")?;
            match std::fs::remove_file(&p) {
                Ok(()) => println!("logged out ({} removed)", p.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("not logged in"),
                Err(e) => return Err(e).with_context(|| format!("removing {}", p.display())),
            }
            return Ok(());
        }
        Cmd::HashPassword { iterations } => {
            let mut pw = String::new();
            std::io::stdin().read_line(&mut pw)?;
            let pw = pw.trim_end_matches(['\r', '\n']);
            if pw.len() < 8 {
                bail!("password must be at least 8 characters");
            }
            println!("{}", rsp_server::web::hash_password(pw, *iterations));
            return Ok(());
        }
        Cmd::GenAdminTls { out, names, ips } => {
            rsp_server::web::gen_admin_tls(out, names, ips)?;
            println!("wrote {0}/admin-ca.pem, {0}/admin.pem, {0}/admin.key.pem (and admin-ca.key.pem)", out.display());
            return Ok(());
        }
        Cmd::Certs { cmd } => {
            match cmd.as_ref() {
                CertsCmd::Generate(a) => {
                    let g = rsp_server::certgen::generate(a)?;
                    println!("CI: {} (SKI {}){}", g.ci_subject, g.ci_ski, if g.sgp26_ci { ", the SGP.26 test CI: SGP.26 test eUICCs accept these certificates" } else { "" });
                    for i in &g.issued {
                        println!("{:<7} {}", i.kind.label(), i.subject);
                        println!("        {}", i.cert.display());
                        if let Some(k) = &i.key {
                            println!("        {} (private key, mode 600)", k.display());
                        }
                        println!("        valid until {}", rsp_server::util::fmt_time(i.not_after));
                    }
                    for n in &g.notes {
                        println!("note: {n}");
                    }
                    if let Some(c) = &g.config {
                        println!("configuration: {}", c.display());
                    }
                }
                CertsCmd::Show { files, issuer } => {
                    if files.is_empty() {
                        bail!("give one or more certificate files");
                    }
                    print!("{}", rsp_server::certgen::show(files, issuer.as_deref())?);
                }
            }
            return Ok(());
        }
        Cmd::GenToken { out } => return gen_token(out.as_deref()),
        Cmd::GenMasterKey { out } => {
            write_new_secret(out, &rsp_server::store::generate_master_key())?;
            eprintln!("wrote {}; set storage.master_key_file to it and keep a copy offline: without it the UPPs cannot be read", out.display());
            return Ok(());
        }
        _ => {}
    }
    // an organisation of a platform: through its portal
    if let Some(l) = remote_login(&cli)? {
        return commands::run(&l, cli.tenant.as_deref(), cli.cmd);
    }
    let cfg = load_config(&cli)?;
    let tenant = cli.tenant.clone();
    match cli.cmd {
        Cmd::HashPassword { .. } | Cmd::GenAdminTls { .. } | Cmd::GenMasterKey { .. } | Cmd::GenToken { .. } | Cmd::Certs { .. } | Cmd::Login | Cmd::Logout | Cmd::Man { .. } => unreachable!(),
        Cmd::Whoami => {
            println!("local: database {} ({})", cfg.db_location(), cli.config.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| if Path::new(DEFAULT_CONFIG).exists() { DEFAULT_CONFIG.into() } else { "no configuration file".into() }));
            if let Some(t) = &tenant {
                println!("tenant: {t}");
            }
            Ok(())
        }
        Cmd::Db { cmd: DbCmd::Migrate } if cfg.db_server()?.is_some() => {
            // (a database server's schema is made or checked when connecting)
            let db = Db::from_config(&cfg)?;
            let (from, to) = db.migrated;
            let was = match from {
                0 => " (created)".to_string(),
                f if f == to => String::new(),
                f => format!(" (was {f})"),
            };
            println!("database {} ({}) at schema version {to}{was}", cfg.db_location(), db.kind().name());
            Ok(())
        }
        Cmd::Db { cmd: DbCmd::Migrate } => {
            // opening migrates: read the version first
            let before = match cfg.db_path.exists() {
                true => Some(rusqlite::Connection::open_with_flags(&cfg.db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?),
                false => None,
            };
            let db = Db::open_with(&cfg.db_path, cfg.keyring()?)?;
            let (_, to) = db.migrate()?;
            match before {
                Some(from) => println!("database {} at schema version {to} (was {from})", cfg.db_path.display()),
                None => println!("database {} created at schema version {to}", cfg.db_path.display()),
            }
            Ok(())
        }
        Cmd::Db { cmd: DbCmd::Copy { to, to_password_file, to_ca_file } } => {
            // the source is the SQLite file (db_path, or --db), also while
            // db_url (or RSP_DB_URL) already names the target
            let from = open_db(&Config { db_url: None, ..cfg.clone() })?;
            let password = match &to_password_file {
                Some(f) => Some(zeroize::Zeroizing::new(rsp_server::config::read_password_file(f)?)),
                None => None,
            };
            let opts = rsp_server::sql::ServerOptions { password, ca_file: to_ca_file };
            let target = rsp_server::sql::redact_url(&to);
            let into = Db::connect(&to, &opts, cfg.keyring()?).with_context(|| format!("connecting to {target}"))?;
            eprintln!("copying {} ({}) into {target} ({})", cfg.db_path.display(), from.kind().name(), into.kind().name());
            let counts = rsp_server::dbcopy::copy_all(&from, &into, |table, n| {
                if n >= 500 {
                    eprintln!("  {table}: {n} rows ...");
                }
            })?;
            for (table, n) in &counts {
                println!("{table:<20} {n}");
            }
            println!("copied into {target}: set db_url (and db_password_file) in the configuration to use it");
            Ok(())
        }
        Cmd::Db { cmd: DbCmd::EncryptUpps { accept_plaintext } } => {
            let db = open_db(&cfg)?;
            if !db.keys.encrypts() {
                bail!("set storage.master_key_file first (freersp gen-master-key --out ...)");
            }
            let n = db.tx(|tx| db.keys.encrypt_plaintext(tx, accept_plaintext))?;
            let mut scrubbed = true;
            if db.scrub_pending()? {
                scrubbed = db.scrub().context("stop freersp-server serve (it holds the WAL) and run this again")?;
            }
            println!("encrypted {n} UPP(s); backups made before still hold them in the clear");
            if !scrubbed {
                println!("the {} server still holds the old values in its files and logs until it reuses the space", db.kind().name());
            }
            Ok(())
        }
        Cmd::Db { cmd: DbCmd::RotateMasterKey { new_key_file } } => {
            let db = open_db(&cfg)?;
            if !db.keys.encrypts() {
                bail!("no current master key configured (storage.master_key_file)");
            }
            // stop `serve` first: until it restarts with the new key it could
            // otherwise not create keys for new tenants (it is fenced off)
            let new = rsp_server::store::Keyring::from_file(&new_key_file)?;
            let (t, n) = db.tx(|tx| db.keys.rotate_all(tx, &new))?;
            // committed: from here on only the new key opens the database
            println!("{t} tenant key(s) replaced, {n} UPP(s) re-encrypted; now set storage.master_key_file = {:?} and restart", new_key_file.display().to_string());
            // the test eSIM page's own database, under the same master key
            // (not when --db names one database to re-key)
            if cli.db.is_none() && cfg.demo_db_path().exists() {
                let r = (|| -> Result<(usize, usize)> {
                    let demo = rsp_server::demo::open_db(&cfg)?;
                    let r = demo.tx(|tx| demo.keys.rotate_all(tx, &new))?;
                    let _ = demo.scrub();
                    Ok(r)
                })();
                match r {
                    Ok((_, n)) => println!("the test eSIM page's database ({}): {n} UPP(s) re-encrypted", cfg.demo_db_path().display()),
                    Err(e) => bail!(
                        "the main database is rotated (use the new key, see above), but not the test eSIM page's {}: {e:#}. Its profiles are test profiles: remove {} before starting with the new key",
                        cfg.demo_db_path().display(),
                        cfg.demo_dir().display()
                    ),
                }
            }
            match db.scrub() {
                Ok(true) => {}
                Ok(false) => println!("the {} server keeps the old keys and UPPs in its files, logs and backups until it reuses the space: destroy the old key file", db.kind().name()),
                Err(e) => bail!("the rotation is done (use the new key, see above); only the cleanup of old pages failed: {e:#}. It runs again when freersp-server serve starts with the new key; do not rotate again"),
            }
            Ok(())
        }
        Cmd::Tenant { cmd } => tenant_cmd(&cfg, cmd),
        Cmd::Template { cmd } => template_cmd(&cfg, tenant.as_deref(), cmd),
        Cmd::User { cmd } => user_cmd(&cfg, tenant.as_deref(), cmd),
        Cmd::Outbox { cmd } => {
            let db = open_db(&cfg)?;
            match cmd {
                OutboxCmd::List { limit } => {
                    for m in db.with(|c| rsp_server::accounts::list_outbox(c, limit))?.iter().rev() {
                        println!("#{:<5} {}  {:<30} {}  {}", m.id, fmt_time(m.created_at), m.to_addr, m.sent_at.map(|t| format!("sent {}", fmt_time(t))).unwrap_or_else(|| format!("unsent ({} attempts{})", m.attempts, m.error.as_deref().map(|e| format!(": {e}")).unwrap_or_default())), m.subject);
                    }
                    Ok(())
                }
                OutboxCmd::Show { id } => {
                    let m = db.with(|c| rsp_server::accounts::get_mail(c, id))?.with_context(|| format!("no message #{id}"))?;
                    println!("To: {}\nSubject: {}\n\n{}", m.to_addr, m.subject, m.body.as_deref().unwrap_or("(body removed after sending)"));
                    Ok(())
                }
            }
        }
        Cmd::Profile { cmd } => profile_cmd(&cfg, tenant.as_deref(), cmd),
        Cmd::Order { cmd } => order_cmd(&cfg, tenant.as_deref(), cmd),
        Cmd::Notifications { cmd } => notif_cmd(&cfg, tenant.as_deref(), cmd),
        Cmd::Sessions { cmd } => {
            if matches!(cmd, SessionCmd::Expire) && tenant.is_some() {
                bail!("sessions expire works on every tenant's sessions: leave out --tenant (RSP_TENANT)");
            }
            let db = open_db(&cfg)?;
            let scope = scope_of(&db, tenant.as_deref())?;
            match cmd {
                SessionCmd::List { state, limit, json } => {
                    let rows = db.with(|c| queries::list_sessions(c, scope, &SessionFilter { state, limit: Some(limit), ..Default::default() }))?;
                    if json {
                        return print_json(&rows);
                    }
                    for s in rows {
                        println!(
                            "{}  {:<13} eid={} iccid={} order={} created={} {}",
                            s.session.transaction_id,
                            s.session.state,
                            dash(&s.session.eid),
                            dash(&s.iccid),
                            s.session.order_id.map(|o| format!("#{o}")).unwrap_or("-".into()),
                            fmt_time(s.session.created_at),
                            s.session.error.as_deref().unwrap_or("")
                        );
                    }
                    Ok(())
                }
                SessionCmd::Expire => {
                    let n = inventory::expire_sessions(&db, cfg.session_timeout)?;
                    println!("expired {n} session(s)");
                    Ok(())
                }
            }
        }
        Cmd::Requests { function, ip, eid, order, failed, limit, json } => {
            let db = open_db(&cfg)?;
            let scope = scope_of(&db, tenant.as_deref())?;
            let rows = db.with(|c| {
                let order_id = match &order {
                    Some(o) => Some(inventory::find_order(c, scope, o)?.with_context(|| format!("no order {o}"))?.id),
                    None => None,
                };
                queries::list_requests(
                    c,
                    scope,
                    &queries::RequestFilter { function, remote_addr: ip, eid, order_id, transaction_id: None, result: failed.then(|| "failed".into()), limit: Some(limit) },
                )
            })?;
            if json {
                return print_json(&rows);
            }
            for r in rows.iter().rev() {
                println!(
                    "{}  {:<22} {:<10} {:<15} eid={} order={} iccid={} tid={} {}ms {}",
                    fmt_time(r.at),
                    r.function,
                    r.result,
                    dash(&r.remote_addr),
                    dash(&r.eid),
                    r.order_id.map(|o| format!("#{o}")).unwrap_or("-".into()),
                    dash(&r.iccid),
                    dash(&r.transaction_id),
                    r.duration_ms.unwrap_or(0),
                    r.message.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
        Cmd::Events { iccid, order, limit, json } => {
            let db = open_db(&cfg)?;
            let scope = scope_of(&db, tenant.as_deref())?;
            let rows = db.with(|c| {
                let profile_id = match &iccid {
                    Some(i) => Some(db::get_profile_by_iccid(c, scope, i)?.with_context(|| format!("no profile {i}"))?.id),
                    None => None,
                };
                let order_id = match &order {
                    Some(o) => Some(inventory::find_order(c, scope, o)?.with_context(|| format!("no order {o}"))?.id),
                    None => None,
                };
                queries::list_events(c, scope, &EventFilter { profile_id, order_id, limit: Some(limit), ..Default::default() })
            })?;
            if json {
                return print_json(&rows);
            }
            for e in rows.iter().rev() {
                println!(
                    "{}  {:<12} {:<14} {} {} {}",
                    fmt_time(e.at),
                    e.actor,
                    e.action,
                    e.iccid.as_deref().unwrap_or(""),
                    e.order_id.map(|o| format!("order#{o}")).unwrap_or_default(),
                    e.detail.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
    }
}

fn find_meta(der: &Path, meta: &Option<PathBuf>, single: bool) -> Result<Option<ProfileMeta>> {
    let stem = der.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let candidate = match meta {
        Some(m) if m.is_dir() => m.join(format!("{stem}.json")),
        Some(m) if single => m.clone(),
        Some(m) => bail!("--meta {} must be a directory when importing several UPPs", m.display()),
        None => der.with_extension("json"),
    };
    if candidate.exists() {
        let data = std::fs::read(&candidate)?;
        return Ok(Some(ProfileMeta::from_json(&data).with_context(|| candidate.display().to_string())?));
    }
    Ok(None)
}

fn print_profile_row(p: &db::Profile) {
    println!("{:<20}  {:<10} {:<24} eid={} msisdn={} order={}", p.iccid, p.state, dash(&p.name), dash(&p.eid), dash(&p.msisdn), p.order_id.map(|o| format!("#{o}")).unwrap_or("-".into()));
}

fn profile_cmd(cfg: &Config, tenant: Option<&str>, cmd: ProfileCmd) -> Result<()> {
    let db = open_db(cfg)?;
    let scope = scope_of(&db, tenant)?;
    match cmd {
        ProfileCmd::Import { paths, meta, spn } => {
            let files = collect_ders(&paths)?;
            if files.is_empty() {
                bail!("no .der files found");
            }
            let single = files.len() == 1;
            let spn = spn.unwrap_or_else(|| cfg.default_spn.clone());
            let (mut ok, mut failed) = (0, 0);
            for f in &files {
                let r = (|| -> Result<db::Profile> {
                    let upp = zeroize::Zeroizing::new(std::fs::read(f)?);
                    let mut m = find_meta(f, &meta, single)?.unwrap_or_default();
                    if m.name.is_none() {
                        m.name = f.file_stem().map(|s| s.to_string_lossy().into_owned());
                    }
                    inventory::import_profile(&db, &inventory::ImportCtx::operator(scope.target(), "cli"), &upp, &m, Some(&spn))
                })();
                match r {
                    Ok(p) => {
                        ok += 1;
                        println!("imported {}  {}  ({})", p.iccid, dash(&p.name), f.display());
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!("skipped {}: {e:#}", f.display());
                    }
                }
            }
            println!("{ok} imported, {failed} skipped");
            if ok == 0 {
                bail!("nothing imported");
            }
            Ok(())
        }
        ProfileCmd::List { state, search, eid, json } => {
            // every matching profile (an export must be complete), page by page
            let mut rows = Vec::new();
            let total = loop {
                let f = ProfileFilter { state: state.clone(), q: search.clone(), eid: eid.clone(), limit: Some(10_000), offset: Some(rows.len() as i64), ..Default::default() };
                let (page, total) = db.with(|c| queries::list_profiles(c, scope, &f))?;
                let n = page.len();
                rows.extend(page);
                if n == 0 || rows.len() as i64 >= total {
                    break total;
                }
            };
            if json {
                return print_json(&rows);
            }
            for p in &rows {
                print_profile_row(p);
            }
            println!("{total} profile(s)");
            Ok(())
        }
        ProfileCmd::Show { iccid, json } => {
            let (p, events, notifs, sessions) = db.with(|c| {
                let p = db::get_profile_by_iccid(c, scope, &iccid)?.with_context(|| format!("no profile with ICCID {iccid}"))?;
                let ps = Scope::Tenant(p.tenant_id);
                let ev = queries::list_events(c, ps, &EventFilter { profile_id: Some(p.id), limit: Some(1000), ..Default::default() })?;
                let n = queries::list_notifications(c, ps, &NotificationFilter { profile_id: Some(p.id), limit: Some(1000), ..Default::default() })?;
                let s = queries::list_sessions(c, ps, &SessionFilter { profile_id: Some(p.id), limit: Some(100), ..Default::default() })?;
                Ok((p, ev, n, s))
            })?;
            if json {
                return print_json(&serde_json::json!({"profile": p, "events": events, "notifications": notifs, "sessions": sessions}));
            }
            println!("ICCID      {}", p.iccid);
            println!("tenant     {}", db.with(|c| tenancy::get_tenant(c, p.tenant_id))?.map(|t| t.slug).unwrap_or_default());
            println!("name       {}", dash(&p.name));
            println!("state      {}", p.state);
            println!("EID        {}", dash(&p.eid));
            println!("SPN        {}", p.spn.as_deref().unwrap_or(&cfg.default_spn));
            println!("IMSI       {}", dash(&p.imsi));
            println!("MSISDN     {}", dash(&p.msisdn));
            println!("order      {}", p.order_id.map(|o| format!("#{o}")).unwrap_or("-".into()));
            println!("UPP        {} bytes", p.upp_size);
            println!("created    {}", fmt_time(p.created_at));
            println!("updated    {}", fmt_time(p.updated_at));
            println!("\nhistory:");
            for e in events.iter().rev() {
                println!("  {}  {:<12} {:<14} {}", fmt_time(e.at), e.actor, e.action, e.detail.as_deref().unwrap_or(""));
            }
            if !notifs.is_empty() {
                println!("\nnotifications:");
                for n in notifs.iter().rev() {
                    println!("  {}  {:<5} {:<8} seq={} eid={} sig={} {} {}", fmt_time(n.received_at), n.kind, dash(&n.operation), n.seq_number.unwrap_or(0), dash(&n.eid), if n.signature_ok { "ok" } else { "BAD" }, n.final_result.as_deref().unwrap_or(""), n.flags.as_deref().unwrap_or(""));
                }
            }
            if !sessions.is_empty() {
                println!("\nsessions:");
                for s in sessions.iter().rev() {
                    let s = &s.session;
                    let ua = s.user_agent.as_deref().map(|u| format!(" ua={u:?}")).unwrap_or_default();
                    println!("  {}  {} {:<13} eid={} from={}{ua} {}", fmt_time(s.created_at), s.transaction_id, s.state, dash(&s.eid), dash(&s.remote_addr), s.error.as_deref().unwrap_or(""));
                }
            }
            Ok(())
        }
        ProfileCmd::SetState { iccid, state, eid, force, note } => {
            let p = inventory::admin_set_state(&db, scope, &iccid, &state, eid.as_deref(), force, note.as_deref(), "cli")?;
            print_profile_row(&p);
            Ok(())
        }
        ProfileCmd::Retire { iccid, note } => {
            let p = inventory::admin_set_state(&db, scope, &iccid, db::state::RETIRED, None, false, note.as_deref(), "cli")?;
            print_profile_row(&p);
            Ok(())
        }
        ProfileCmd::Recycle { iccid, force, note } => {
            let p = inventory::admin_set_state(&db, scope, &iccid, db::state::AVAILABLE, None, force, note.as_deref(), "cli")?;
            print_profile_row(&p);
            Ok(())
        }
        ProfileCmd::Edit { iccid, name, spn, msisdn, imsi } => {
            let p = inventory::update_profile_fields(&db, scope, &iccid, name.as_deref(), spn.as_deref(), msisdn.as_deref(), imsi.as_deref(), "cli")?;
            print_profile_row(&p);
            Ok(())
        }
        ProfileCmd::Remove { iccid } => {
            inventory::delete_profile(&db, scope, &iccid, "cli")?;
            println!("removed {iccid}");
            Ok(())
        }
    }
}

fn print_ac(cfg: &Config, o: &db::Order, qr_dir: Option<&Path>, terminal: bool) -> Result<()> {
    print_ac_str(&util::activation_code(smdp_address(cfg)?, &o.matching_id, o.cc_required), o.id, qr_dir, terminal)
}

fn order_cmd(cfg: &Config, tenant: Option<&str>, cmd: OrderCmd) -> Result<()> {
    let db = open_db(cfg)?;
    let scope = scope_of(&db, tenant)?;
    match cmd {
        OrderCmd::Create { single, pool, bundle, profiles, count, matching_id, max_downloads, bind_eid, expires, confirmation_code, note, qr: qr_dir, no_terminal_qr, json } => {
            let kind = match (single, pool, bundle) {
                (_, true, _) => OrderKind::Pool,
                (_, _, true) => OrderKind::Bundle,
                _ => OrderKind::Single,
            };
            let mut ids = match &profiles {
                Some(s) => db.with(|c| inventory::resolve_profile_spec(c, scope, s))?,
                None => Vec::new(),
            };
            match count {
                Some(n) if ids.is_empty() => ids = db.with(|c| inventory::pick_available(c, scope, n))?,
                Some(n) => ids.truncate(n),
                None if ids.is_empty() && kind == OrderKind::Single => ids = db.with(|c| inventory::pick_available(c, scope, 1))?,
                None => {}
            }
            if ids.is_empty() {
                bail!("no profiles selected (use --profiles and/or --count)");
            }
            let expires_at = expires.as_deref().map(util::parse_expiry).transpose()?;
            let o = inventory::create_order(
                &db,
                scope,
                &OrderSpec { kind, profile_ids: ids, matching_id, max_downloads, bound_eid: bind_eid, expires_at, confirmation_code, note, tenant_order_cap: None },
                "cli",
            )?;
            if json {
                let s = db.with(|c| queries::order_summary(c, o.clone(), smdp_address(cfg)?))?;
                print_json(&s)?;
                if let Some(d) = &qr_dir {
                    qr::write_files(d, o.id, &s.activation_code)?;
                }
                return Ok(());
            }
            eprintln!("order #{} ({}) created", o.id, o.kind);
            print_ac(cfg, &o, qr_dir.as_deref(), !no_terminal_qr)
        }
        OrderCmd::List { all, json } => {
            let rows = db.with(|c| queries::list_orders(c, scope, &OrderFilter { status: Some(if all { "all".into() } else { "active".into() }), limit: Some(ORDER_LIST_MAX), ..Default::default() }, smdp_address(cfg)?))?;
            if rows.len() as i64 >= ORDER_LIST_MAX {
                eprintln!("note: only the newest {ORDER_LIST_MAX} orders are listed");
            }
            if json {
                return print_json(&rows);
            }
            for s in &rows {
                let o = &s.order;
                println!(
                    "#{:<4} {:<7} {:<9} {}  profiles={} left={} downloads={}/{} eid={} expires={} {}",
                    o.id,
                    o.kind,
                    s.status,
                    o.matching_id,
                    s.profiles,
                    s.remaining,
                    o.downloads,
                    o.max_downloads.map(|m| m.to_string()).unwrap_or("∞".into()),
                    dash(&o.bound_eid),
                    o.expires_at.map(fmt_time).unwrap_or("-".into()),
                    o.note.as_deref().unwrap_or("")
                );
            }
            println!("{} order(s)", rows.len());
            Ok(())
        }
        OrderCmd::Show { order, json } => {
            let (s, profiles, events) = db.with(|c| {
                let o = inventory::find_order(c, scope, &order)?.with_context(|| format!("no order {order}"))?;
                let (id, os) = (o.id, Scope::Tenant(o.tenant_id));
                Ok((queries::order_summary(c, o, smdp_address(cfg)?)?, queries::order_profiles(c, id)?, queries::list_events(c, os, &EventFilter { order_id: Some(id), limit: Some(500), ..Default::default() })?))
            })?;
            if json {
                return print_json(&serde_json::json!({"order": s, "profiles": profiles, "events": events}));
            }
            let o = &s.order;
            println!("order #{} ({}, {})", o.id, o.kind, s.status);
            println!("activation code  {}", s.activation_code);
            println!("downloads        {}/{}", o.downloads, o.max_downloads.map(|m| m.to_string()).unwrap_or("∞".into()));
            println!("bound EID        {}", dash(&o.bound_eid));
            println!("confirmation     {}", if o.cc_required { "required" } else { "no" });
            println!("expires          {}", o.expires_at.map(fmt_time).unwrap_or("-".into()));
            println!("revoked          {}", o.revoked_at.map(fmt_time).unwrap_or("-".into()));
            println!("note             {}", dash(&o.note));
            println!("\nprofiles:");
            for p in &profiles {
                println!("  {:>2}. {} {:<10} {} eid={}{}", p["position"], p["iccid"].as_str().unwrap_or(""), p["state"].as_str().unwrap_or(""), p["name"].as_str().unwrap_or("-"), p["eid"].as_str().unwrap_or("-"), if p["detached"].as_bool() == Some(true) { " (detached)" } else { "" });
            }
            println!("\nhistory:");
            for e in events.iter().rev() {
                println!("  {}  {:<12} {:<14} {} {}", fmt_time(e.at), e.actor, e.action, e.iccid.as_deref().unwrap_or(""), e.detail.as_deref().unwrap_or(""));
            }
            Ok(())
        }
        OrderCmd::Revoke { order } => {
            let o = db.with(|c| inventory::find_order(c, scope, &order))?.with_context(|| format!("no order {order}"))?;
            let o = inventory::revoke_order(&db, scope, o.id, "cli")?;
            println!("order #{} revoked at {}", o.id, fmt_time(o.revoked_at.unwrap_or(0)));
            Ok(())
        }
        OrderCmd::Push { order, eid } => {
            let o = db.with(|c| inventory::find_order(c, scope, &order))?.with_context(|| format!("no order {order}"))?;
            let p = rsp_server::smds::Pusher { actor: "cli", platform: true, cfg: &cfg.smds, smdp_address: smdp_address(cfg)? };
            let (e, _) = rsp_server::smds::push(&db, scope, o.id, eid.as_deref(), &p)?;
            println!("order #{} pushed to EID {} (SM-DS {}, event #{})", o.id, e.eid, cfg.smds.address, e.id);
            Ok(())
        }
        OrderCmd::Unpush { order } => {
            let o = db.with(|c| inventory::find_order(c, scope, &order))?.with_context(|| format!("no order {order}"))?;
            let n = rsp_server::smds::withdraw(&db, scope, o.id, "cli")?;
            println!("{n} push(es) of order #{} withdrawn", o.id);
            Ok(())
        }
        OrderCmd::Pushes { eid, open, limit, json } => {
            let v = db.with(|c| rsp_server::smds::list(c, scope, eid.as_deref(), open, limit))?;
            if json {
                return print_json(&v);
            }
            println!("{:<6} {:<7} {:<34} {:<20} {:<10} REMOVED", "EVENT", "ORDER", "EID", "PUSHED", "FETCHED");
            for e in v {
                println!(
                    "{:<6} {:<7} {:<34} {:<20} {:<10} {}",
                    e.id,
                    e.order_id.map(|o| format!("#{o}")).unwrap_or_default(),
                    e.eid,
                    fmt_time(e.created_at),
                    e.retrievals,
                    e.deleted_at.map(|t| format!("{} ({})", fmt_time(t), e.delete_reason.unwrap_or_default())).unwrap_or_else(|| "-".into())
                );
            }
            Ok(())
        }
        OrderCmd::Qr { order, out, no_terminal } => {
            let o = db.with(|c| inventory::find_order(c, scope, &order))?.with_context(|| format!("no order {order}"))?;
            print_ac(cfg, &o, out.as_deref(), !no_terminal)
        }
    }
}

fn notif_cmd(cfg: &Config, tenant: Option<&str>, cmd: NotifCmd) -> Result<()> {
    let db = open_db(cfg)?;
    let scope = scope_of(&db, tenant)?;
    match cmd {
        NotifCmd::List { eid, iccid, kind, limit, json } => {
            let rows = db.with(|c| queries::list_notifications(c, scope, &NotificationFilter { eid, iccid, kind, operation: None, limit: Some(limit), profile_id: None }))?;
            if json {
                return print_json(&rows);
            }
            for n in rows.iter().rev() {
                println!(
                    "#{:<5} {}  {:<5} {:<8} seq={:<4} eid={} iccid={} sig={} {} {}",
                    n.id,
                    fmt_time(n.received_at),
                    n.kind,
                    dash(&n.operation),
                    n.seq_number.unwrap_or(0),
                    dash(&n.eid),
                    dash(&n.iccid),
                    if n.signature_ok { "ok" } else { "BAD" },
                    n.final_result.as_deref().unwrap_or(""),
                    n.flags.as_deref().unwrap_or("")
                );
            }
            Ok(())
        }
        NotifCmd::Show { id } => {
            let raw = db.with(|c| queries::notification_raw(c, scope, id))?.with_context(|| format!("no notification #{id}"))?;
            println!("{}", hex::encode_upper(raw));
            Ok(())
        }
    }
}

fn quota_arg(v: Option<String>) -> Result<Option<Option<i64>>> {
    match v.as_deref().map(str::trim) {
        None => Ok(None),
        Some("none") | Some("unlimited") | Some("") => Ok(Some(None)),
        Some(n) => Ok(Some(Some(n.parse().with_context(|| format!("{n:?} is not a number"))?))),
    }
}

fn print_tenant(c: &rsp_server::sql::Connection, t: &tenancy::Tenant) -> Result<()> {
    let u = tenancy::usage(c, t.id)?;
    let q = |v: Option<i64>| v.map(|v| v.to_string()).unwrap_or("∞".into());
    println!(
        "{:<20} #{:<4} {:<9} profiles={}/{} downloads this month={}/{} members={} {}{}",
        t.slug,
        t.id,
        t.status,
        u.profiles,
        q(t.max_profiles),
        u.downloads_this_month,
        q(t.max_downloads_per_month),
        u.members,
        t.name,
        if t.extra_imsi_prefixes.is_empty() { String::new() } else { format!(" imsi+[{}]", t.extra_imsi_prefixes.join(",")) }
    );
    Ok(())
}

/// A template by #id, id or name, among those the scope may use.
fn find_template(c: &rsp_server::sql::Connection, scope: Scope, key: &str) -> Result<rsp_server::templates::Template> {
    let all = rsp_server::templates::list(c, scope)?;
    let id = key.strip_prefix('#').unwrap_or(key).parse::<i64>().ok();
    let found: Vec<_> = all.into_iter().filter(|t| Some(t.id) == id || t.name == key).collect();
    match found.len() {
        1 => Ok(found.into_iter().next().unwrap()),
        0 => bail!("no template {key:?}"),
        _ => bail!("several templates are named {key:?}: use the #id (or --tenant)"),
    }
}

fn template_cmd(cfg: &Config, tenant: Option<&str>, cmd: TemplateCmd) -> Result<()> {
    use rsp_server::templates;
    let db = open_db(cfg)?;
    let scope = scope_of(&db, tenant)?;
    match cmd {
        TemplateCmd::List { json } => {
            let list = db.with(|c| templates::list(c, scope))?;
            if json {
                return print_json(&list);
            }
            println!("{:<5} {:<8} {:<28} {:<16} {:<10} OP", "ID", "TENANT", "NAME", "APPS", "SHARED");
            for t in list {
                let apps = t.base["apps"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("+")).unwrap_or_default();
                println!("{:<5} {:<8} {:<28} {:<16} {:<10} {}", t.id, t.tenant_id, t.name, apps, if t.shared { "yes" } else { "" }, if t.has_op { "yes" } else { "" });
            }
        }
        TemplateCmd::Create { name, base, spn, mnc_len, keep_operation_mode, ims_domain, pcscf, profile_name, service_provider, op_file, shared, g5 } => {
            let (suci, routing_indicator) = g5.settings()?;
            let base = zeroize::Zeroizing::new(templates::read_base(&base)?);
            let op = match op_file {
                Some(f) => {
                    let text = zeroize::Zeroizing::new(std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?);
                    Some(templates::parse_key(&text).ok_or_else(|| anyhow::anyhow!("{} must hold the OP as 32 hex digits", f.display()))?)
                }
                None => None,
            };
            let settings = templates::Settings { spn, mnc_len, normal_mode: !keep_operation_mode, ims_domain, pcscf, profile_name, service_provider, suci, routing_indicator };
            let t = templates::create(&db, scope.target(), &templates::NewTemplate { name, settings, shared }, &base, op.as_deref(), templates::MAX_BASE_BYTES, None, "cli")?;
            println!("template #{} {:?} created ({})", t.id, t.name, t.base);
        }
        TemplateCmd::Show { template, json } => {
            let t = db.with(|c| find_template(c, scope, &template))?;
            if json {
                return print_json(&t);
            }
            println!("template #{} {:?} (tenant #{}{})", t.id, t.name, t.tenant_id, if t.shared { ", shared" } else { "" });
            println!("settings: {}", serde_json::to_string_pretty(&t.settings)?);
            println!("base profile: {}", serde_json::to_string_pretty(&t.base)?);
            println!("OP stored: {}", if t.has_op { "yes" } else { "no" });
        }
        TemplateCmd::Delete { template } => {
            let t = db.with(|c| find_template(c, scope, &template))?;
            // (with --tenant: only that organisation's own templates)
            templates::delete(&db, scope, t.id, "cli")?;
            println!("template #{} deleted", t.id);
        }
        TemplateCmd::Issue(a) => {
            use zeroize::Zeroizing;
            let IssueArgs { template, iccid, imsi, keys_file, msisdn, impi, impu, pin1, pin2, puk1, puk2, adm1, name, group, confirmation_code, expires, tz, no_code, qr: qr_dir, no_terminal_qr, json } = *a;
            let t = db.with(|c| find_template(c, scope, &template))?;
            let tz_offset_min = parse_tz(&tz)?;
            let (ki, opc) = read_keys(keys_file.as_deref())?;
            // a duration from now, or a time (EXPIRE_TIME)
            let expire_time = expires.map(|e| match humantime::parse_duration(e.trim()) {
                Ok(d) => util::fmt_time(util::now().saturating_add(d.as_secs().min(i64::MAX as u64) as i64)),
                Err(_) => e,
            });
            let mut fields: Vec<(String, Zeroizing<String>)> = vec![("iccid".into(), Zeroizing::new(iccid)), ("imsi".into(), Zeroizing::new(imsi)), ("ki".into(), ki)];
            let optional = [
                ("opc", opc.map(|o| o.to_string())),
                ("msisdn", msisdn),
                ("impi", impi),
                ("impu", impu),
                ("pin1", pin1),
                ("pin2", pin2),
                ("puk1", puk1),
                ("puk2", puk2),
                ("adm1", adm1),
                ("name", name),
                ("group", group),
                ("cc", confirmation_code),
                ("expire_time", expire_time),
            ];
            fields.extend(optional.into_iter().filter_map(|(k, v)| v.map(|v| (k.to_string(), Zeroizing::new(v)))));
            let env = templates::BuildEnv {
                db: &db,
                templates: None,
                scope,
                cx: inventory::ImportCtx::operator(scope.target(), "cli"),
                follow_template: matches!(scope, Scope::All),
                default_spn: &cfg.default_spn,
                smdp_address: smdp_address(cfg)?,
                order_cap: None,
            };
            let opts = templates::BuildOptions { codes: !no_code, dry_run: false, tz_offset_min, group: None, matching_id: None };
            let r = templates::build_single(&env, t.id, &fields, &opts)?;
            drop(fields);
            print_issue_report(&r, &t.name, json, qr_dir.as_deref(), !no_terminal_qr)?;
        }
        TemplateCmd::Build { template, sheet, codes, dry_run, tz, group, out } => {
            let t = db.with(|c| find_template(c, scope, &template))?;
            let meta = std::fs::metadata(&sheet).with_context(|| format!("reading {}", sheet.display()))?;
            if meta.len() > templates::MAX_SHEET_BYTES as u64 {
                bail!("{} is larger than {} bytes", sheet.display(), templates::MAX_SHEET_BYTES);
            }
            let raw = zeroize::Zeroizing::new(std::fs::read(&sheet)?);
            let text = std::str::from_utf8(&raw).map_err(|_| anyhow::anyhow!("{} must be UTF-8 text (save it as CSV UTF-8 or tab-separated text)", sheet.display()))?;
            // into the selected tenant; without --tenant, into the template's own (or the default one for shared ones)
            let env = templates::BuildEnv {
                db: &db,
                templates: None,
                scope,
                cx: inventory::ImportCtx::operator(scope.target(), "cli"),
                follow_template: matches!(scope, Scope::All),
                default_spn: &cfg.default_spn,
                smdp_address: smdp_address(cfg)?,
                order_cap: None,
            };
            let opts = templates::BuildOptions { codes, dry_run, tz_offset_min: parse_tz(&tz)?, group, matching_id: None };
            let r = templates::build_from_sheet(&env, t.id, text, &opts)?;
            print_build_report(&r, dry_run, out)?;
        }
    }
    Ok(())
}

fn tenant_cmd(cfg: &Config, cmd: TenantCmd) -> Result<()> {
    use rsp_server::accounts;
    let db = open_db(cfg)?;
    let set_status = |key: &str, status: &str| -> Result<()> {
        db.tx(|tx| {
            let before = tenancy::find_tenant(tx, key)?;
            let t = tenancy::update_tenant(tx, before.id, &tenancy::TenantPatch { status: Some(status.into()), ..Default::default() }, "cli")?;
            if before.status != t.status {
                rsp_server::portal::notify_status_change(tx, cfg, &t)?;
            }
            print_tenant(tx, &t)
        })
    };
    match cmd {
        TenantCmd::List { json } => db.with(|c| {
            let ts = tenancy::list_tenants(c)?;
            if json {
                return print_json(&ts);
            }
            for t in &ts {
                print_tenant(c, t)?;
            }
            Ok(())
        }),
        TenantCmd::Create { slug, name, max_profiles, max_downloads_per_month, owner, note } => db.tx(|tx| {
            let t = tenancy::create_tenant(tx, &tenancy::NewTenant { slug, name, status: tenancy::status::ACTIVE.into(), max_profiles, max_downloads_per_month, note }, "cli")?;
            if let Some(o) = owner {
                let e = accounts::normalize_email(&o)?;
                match rsp_server::portal::invite(tx, cfg, t.id, &e, tenancy::Role::Owner, None, "cli")?.link {
                    // e-mail is off: the link goes to the new owner some other way
                    Some(l) => eprintln!("invitation for {e} (send this link to them yourself; valid for 7 days):\n  {l}"),
                    None => eprintln!("invitation for {e} queued (freersp outbox list)"),
                }
            }
            print_tenant(tx, &t)
        }),
        TenantCmd::Show { tenant } => db.with(|c| {
            let t = tenancy::find_tenant(c, &tenant)?;
            print_tenant(c, &t)?;
            println!("\nmembers:");
            for m in accounts::list_members(c, t.id)? {
                println!("  {:<32} {:<8} {}", m.email, m.role, m.status);
            }
            let inv = accounts::list_invitations(c, t.id)?;
            if !inv.is_empty() {
                println!("\nopen invitations:");
                for i in inv {
                    println!("  {:<32} {:<8} expires {}", i.email, i.role.unwrap_or_default(), fmt_time(i.expires_at));
                }
            }
            if let Some(n) = &t.note {
                println!("\nnote: {n}");
            }
            Ok(())
        }),
        TenantCmd::Approve { tenant } | TenantCmd::Activate { tenant } => set_status(&tenant, tenancy::status::ACTIVE),
        TenantCmd::Suspend { tenant } => set_status(&tenant, tenancy::status::SUSPENDED),
        TenantCmd::Set { tenant, name, max_profiles, max_downloads_per_month, imsi_prefixes, allow_applets, note } => {
            let patch = tenancy::TenantPatch {
                name,
                status: None,
                max_profiles: quota_arg(max_profiles)?,
                max_downloads_per_month: quota_arg(max_downloads_per_month)?,
                extra_imsi_prefixes: imsi_prefixes.map(|p| vec![p]),
                allow_applets,
                note,
            };
            db.tx(|tx| {
                let t = tenancy::find_tenant(tx, &tenant)?;
                let t = tenancy::update_tenant(tx, t.id, &patch, "cli")?;
                print_tenant(tx, &t)
            })
        }
        TenantCmd::Delete { tenant, confirm } => db.tx(|tx| {
            let t = tenancy::find_tenant(tx, &tenant)?;
            if confirm != t.slug {
                bail!("--confirm must repeat the tenant slug {:?}", t.slug);
            }
            tenancy::delete_tenant(tx, t.id, "cli")?;
            match tx.kind() {
                rsp_server::sql::Kind::Sqlite => println!("tenant {} deleted (the database is scrubbed by `serve` at its next start or hourly)", t.slug),
                k => println!("tenant {} deleted (the {} server keeps what was deleted in its files, logs and backups until it reuses the space)", t.slug, k.name()),
            }
            Ok(())
        }),
    }
}

fn user_cmd(cfg: &Config, tenant: Option<&str>, cmd: UserCmd) -> Result<()> {
    use rsp_server::accounts::{self, user_status};
    let db = open_db(cfg)?;
    let iterations = cfg.portal.password_iterations;
    let find = |c: &rsp_server::sql::Connection, email: &str| -> Result<accounts::User> { accounts::get_user_by_email(c, email)?.with_context(|| format!("no user {email}")) };
    match cmd {
        UserCmd::List { json } => db.with(|c| {
            let us = accounts::list_users(c)?;
            if json {
                return print_json(&us);
            }
            for u in &us {
                let ms: Vec<String> = accounts::memberships(c, u.id)?.iter().map(|m| format!("{}:{}", m.tenant.slug, m.role.as_str())).collect();
                println!("#{:<4} {:<32} {:<10} {}{}  last login {}", u.id, u.email, u.status, if u.is_platform_admin { "PLATFORM-ADMIN " } else { "" }, ms.join(","), u.last_login_at.map(fmt_time).unwrap_or("-".into()));
            }
            Ok(())
        }),
        UserCmd::Create { email, name, platform_admin } => {
            let pw = read_password()?;
            let hash = rsp_server::web::hash_password(&pw, iterations);
            let u = db.tx(|tx| accounts::create_user(tx, &email, name.as_deref(), Some(&hash), user_status::ACTIVE, platform_admin))?;
            println!("user #{} {} created{}", u.id, u.email, if platform_admin { " (platform admin)" } else { "" });
            Ok(())
        }
        UserCmd::SetPassword { email } => {
            let pw = read_password()?;
            let hash = rsp_server::web::hash_password(&pw, iterations);
            db.tx(|tx| -> Result<()> {
                let u = find(tx, &email)?;
                accounts::set_password(tx, u.id, &hash)?;
                tx.execute("UPDATE users SET status='active' WHERE id=?1 AND status='unverified'", [u.id])?;
                db::log_tenant_event(tx, None, "cli", "password-set", &format!("{}: password set by the platform operator; sessions revoked", u.email))?;
                Ok(())
            })?;
            println!("password set; sessions signed out");
            Ok(())
        }
        UserCmd::PlatformAdmin { email, enable } => db.tx(|tx| {
            let u = find(tx, &email)?;
            tx.execute("UPDATE users SET is_platform_admin=?1 WHERE id=?2", rsp_server::params![enable as i64, u.id])?;
            db::log_tenant_event(tx, None, "cli", "user-platform-admin", &format!("{}: platform admin = {enable}", u.email))?;
            println!("{}: platform admin = {enable}", u.email);
            Ok(())
        }),
        UserCmd::Disable { email } => db.tx(|tx| {
            let u = find(tx, &email)?;
            tx.execute("UPDATE users SET status='disabled' WHERE id=?1", [u.id])?;
            accounts::revoke_user_sessions(tx, u.id)?;
            db::log_tenant_event(tx, None, "cli", "user-status", &format!("{}: {} -> disabled", u.email, u.status))?;
            println!("{} disabled", u.email);
            Ok(())
        }),
        UserCmd::Enable { email } => db.tx(|tx| {
            let u = find(tx, &email)?;
            tx.execute("UPDATE users SET status='active' WHERE id=?1", [u.id])?;
            db::log_tenant_event(tx, None, "cli", "user-status", &format!("{}: {} -> active", u.email, u.status))?;
            println!("{} enabled", u.email);
            Ok(())
        }),
        UserCmd::AddMember { email, role } => {
            let t = tenant.context("give the tenant with --tenant")?;
            db.tx(|tx| {
                let tn = tenancy::find_tenant(tx, t)?;
                let u = find(tx, &email)?;
                let r = tenancy::Role::parse(&role)?;
                if accounts::membership_role(tx, tn.id, u.id)?.is_some() {
                    accounts::set_member_role(tx, tn.id, u.id, r, "cli")?;
                } else {
                    accounts::add_member(tx, tn.id, u.id, r, "cli")?;
                }
                println!("{} is {role} of {}", u.email, tn.slug);
                Ok(())
            })
        }
        UserCmd::RemoveMember { email } => {
            let t = tenant.context("give the tenant with --tenant")?;
            db.tx(|tx| {
                let tn = tenancy::find_tenant(tx, t)?;
                let u = find(tx, &email)?;
                accounts::remove_member(tx, tn.id, u.id, "cli")?;
                println!("{} removed from {}", u.email, tn.slug);
                Ok(())
            })
        }
    }
}

/// FREERSP_API_KEY, unless empty.
/// `RSP_DB_URL` (a database server for this run) is set.
fn env_db_url() -> bool {
    std::env::var("RSP_DB_URL").is_ok_and(|u| !u.is_empty())
}

fn env_api_key() -> Option<zeroize::Zeroizing<String>> {
    let k = zeroize::Zeroizing::new(std::env::var_os("FREERSP_API_KEY")?.to_string_lossy().trim().to_string());
    (!k.is_empty()).then_some(k)
}

/// The organisation's API key: --api-key-file, FREERSP_API_KEY, or standard input.
fn api_key_from(cli: &Cli, stdin: bool) -> Result<Option<zeroize::Zeroizing<String>>> {
    use zeroize::Zeroizing;
    if let Some(f) = &cli.api_key_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(f).with_context(|| format!("reading {}", f.display()))?;
            if m.permissions().mode() & 0o004 != 0 {
                bail!("{} holds an API key but every user can read it (chmod 600)", f.display());
            }
        }
        let text = Zeroizing::new(std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?);
        return Ok(Some(Zeroizing::new(text.trim().to_string())));
    }
    if let Some(k) = env_api_key() {
        return Ok(Some(k));
    }
    if stdin {
        use std::io::{IsTerminal, Read};
        let input = std::io::stdin();
        if input.is_terminal() {
            return Ok(Some(freersp::term::read_secret("API key of the organisation (rsk_..., from the portal: Organisation > API keys; not shown): ")?));
        }
        let mut buf = Zeroizing::new(String::with_capacity(1100));
        input.lock().take(1024).read_to_string(&mut buf)?;
        return Ok(Some(Zeroizing::new(buf.trim().to_string())));
    }
    Ok(None)
}

/// Where commands go.  An explicit local database (-c, --db,
/// RSP_SERVER_CONFIG) wins over FREERSP_SERVER and a saved login, and conflicts
/// with --server / --api-key-file; a key given without a server is refused
/// (it never silently gives way to a saved login or the local database).
fn remote_login(cli: &Cli) -> Result<Option<Login>> {
    let key_given = cli.api_key_file.is_some() || env_api_key().is_some();
    if cli.config.is_some() || cli.db.is_some() || env_db_url() {
        // a key, from a file or the environment, never gives way to the local database
        if cli.server.is_some() || key_given {
            bail!("-c/--db (or RSP_SERVER_CONFIG, RSP_DB_URL) name the local database, --server/--api-key-file/FREERSP_API_KEY a platform: give one or the other");
        }
        return Ok(None);
    }
    let saved = || -> Result<Option<Login>> {
        match login_path() {
            Some(p) => load_login(&p),
            None => Ok(None),
        }
    };
    let server = cli.server.clone().or_else(|| std::env::var("FREERSP_SERVER").ok().filter(|s| !s.trim().is_empty()));
    let Some(server) = server else {
        if key_given {
            bail!("an API key (--api-key-file or FREERSP_API_KEY) needs --server URL (or FREERSP_SERVER) to say which platform it is for");
        }
        return Ok(saved()?.map(|l| Login { ca_file: cli.ca_file.clone().or(l.ca_file), ..l }));
    };
    let server = normalise_server(&server)?;
    // server and key given: the saved login is neither needed nor read
    if let Some(api_key) = api_key_from(cli, false)? {
        return Ok(Some(Login { server, api_key, ca_file: cli.ca_file.clone(), org: None }));
    }
    let saved = saved()?;
    let same = saved.as_ref().filter(|l| normalise_server(&l.server).ok().as_deref() == Some(server.as_str()));
    let (api_key, org) = same.map(|l| (l.api_key.clone(), l.org.clone())).context("--server needs the organisation's API key: --api-key-file FILE, FREERSP_API_KEY, or `freersp login --server URL` once")?;
    Ok(Some(Login { server, api_key, ca_file: cli.ca_file.clone().or_else(|| same.and_then(|l| l.ca_file.clone())), org }))
}

/// `freersp login`: check the key with the platform, then save it.
fn login_cmd(cli: &Cli) -> Result<()> {
    if cli.config.is_some() || cli.db.is_some() || env_db_url() {
        bail!("-c/--db (or RSP_SERVER_CONFIG, RSP_DB_URL) select the local database, so later commands would not use this login: leave them out (unset RSP_SERVER_CONFIG, RSP_DB_URL) to log in");
    }
    let server = cli.server.clone().or_else(|| std::env::var("FREERSP_SERVER").ok().filter(|s| !s.trim().is_empty()));
    let server = normalise_server(server.as_deref().context("give the platform's portal URL: freersp login --server https://portal.example.com")?)?;
    let api_key = api_key_from(cli, true)?.filter(|k| !k.is_empty()).context("no API key given")?;
    let mut l = Login { server, api_key, ca_file: cli.ca_file.as_ref().map(|p| p.canonicalize().unwrap_or_else(|_| p.clone())), org: None };
    let r = Remote::connect(&l)?;
    let w = r.whoami()?;
    l.org = Some(r.org.clone());
    let path = login_path().context("no home directory to keep the login in")?;
    save_login(&path, &l)?;
    println!(
        "logged in to {} as organisation {} ({}), key {:?} with role {}; saved in {}",
        r.server(),
        w["organisation"]["name"].as_str().unwrap_or(""),
        r.org,
        w["key"]["name"].as_str().unwrap_or(""),
        w["key"]["role"].as_str().unwrap_or(""),
        path.display()
    );
    if w["organisation"]["status"] != "active" {
        println!("note: the organisation is {} (read only until the platform activates it)", w["organisation"]["status"].as_str().unwrap_or("?"));
    }
    Ok(())
}

/// `freersp man`: a page per command of both programs, named like git's
/// (`freersp-order-create.1`), from the same definitions the programs parse.
/// The global options (-c, --server, ...) are on the program's own page.
fn write_man_pages(out: &Path) -> Result<usize> {
    use clap::CommandFactory;
    fn write(cmd: &clap::Command, words: &[&str], out: &Path) -> Result<usize> {
        let name = words.join("-");
        let page_cmd = cmd.clone().name(name.clone()).bin_name(words.join(" ")).disable_help_subcommand(true);
        let mut page = Vec::new();
        clap_mangen::Man::new(page_cmd).render(&mut page)?;
        let path = out.join(format!("{name}.1"));
        std::fs::write(&path, page).with_context(|| format!("writing {}", path.display()))?;
        let mut n = 1;
        for sub in cmd.get_subcommands().filter(|c| !c.is_hide_set()) {
            let mut w = words.to_vec();
            w.push(sub.get_name());
            n += write(sub, &w, out)?;
        }
        Ok(n)
    }
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut n = 0;
    for cmd in [Cli::command(), rsp_server::cli::Cli::command()] {
        let name = cmd.get_name().to_string();
        n += write(&cmd, &[&name], out)?;
    }
    Ok(n)
}
