//! The `freersp` command, an organisation's CLI: the real binary, logged in
//! with an API key, against the portal served on a local port (the server's
//! test harness).

#[path = "../../rsp-server/tests/common/mod.rs"]
mod common;

use common::*;
use rsp_server::config::Registration;
use rsp_server::db::state;
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const KI: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "53c15671c60a4b731c55b4a441c0bde2";

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Run the binary with a private config home (and no server-side config).
fn freersp(home: &Path, args: &[&str], stdin: Option<&str>) -> Out {
    let mut c = Command::new(env!("CARGO_BIN_EXE_freersp"));
    c.args(args)
        .env("XDG_CONFIG_HOME", home)
        .env("HOME", home)
        .env_remove("RSP_SERVER_CONFIG")
        .env_remove("FREERSP_SERVER")
        .env_remove("FREERSP_API_KEY")
        .env_remove("RSP_TENANT")
        .env_remove("RSP_DB_URL")
        .env_remove("RSP_MASTER_KEY_FILE")
        .env_remove("FREERSP_CA_FILE")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    Out { ok: o.status.success(), stdout: String::from_utf8_lossy(&o.stdout).into(), stderr: String::from_utf8_lossy(&o.stderr).into() }
}

async fn serve_portal(h: &Harness) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = h.portal.clone().into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn home(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("freersp-remote-{tag}-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organisation_works_from_its_own_machine() {
    let h = Harness::with("remote-cli", Options { portal: Some(Registration::Approval), ..Default::default() });
    let url = serve_portal(&h).await;
    let (mut owner, slug) = h.tenant_owner("alice@example.com", "Org A").await;
    let k = owner.post(&format!("/portal/api/t/{slug}/org/api-keys"), json!({"name": "laptop", "role": "operator"})).await;
    assert_eq!(k.status, 201, "{:?}", k.body);
    let key = k.body["token"].as_str().unwrap().to_string();
    let dir = home("op");
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();

    // log in: the key is checked, then kept mode 600
    let o = tokio::task::block_in_place(|| freersp(&dir, &["login", "--server", &url], Some(&format!("{key}\n"))));
    assert!(o.ok, "{}", o.stderr);
    assert!(o.stdout.contains(&format!("as organisation Org A ({slug})")) && o.stdout.contains("role operator"), "{}", o.stdout);
    let login = dir.join("freersp/login.toml");
    assert_eq!(std::fs::metadata(&login).unwrap().permissions().mode() & 0o777, 0o600);
    // the organisation is saved with the login (commands skip the lookup)
    assert!(std::fs::read_to_string(&login).unwrap().contains(&format!("org = \"{slug}\"")));
    let o = tokio::task::block_in_place(|| freersp(&dir, &["whoami"], None));
    assert!(o.ok && o.stdout.contains(&format!("organisation: Org A ({slug}, active)")), "{}{}", o.stdout, o.stderr);

    // a template from a base profile, then one card with its activation code (keys on stdin)
    std::fs::write(files.join("base.der"), rsp_asn1::build::sample_base()).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "create", "Lab LTE", "--base", files.join("base.der").to_str().unwrap(), "--spn", "Lab LTE"], None));
    assert!(o.ok && o.stdout.contains("\"Lab LTE\" created"), "{}{}", o.stdout, o.stderr);
    // a 5G template: the core's public key from a PEM file, the same as on the server
    let pem = files.join("hnet-1.pub");
    std::fs::write(&pem, "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAhSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=\n-----END PUBLIC KEY-----\n").unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "create", "Lab 5G", "--base", files.join("base.der").to_str().unwrap(), "--suci-key", pem.to_str().unwrap(), "--suci-key-id", "1", "--routing-indicator", "0"], None));
    assert!(o.ok, "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "show", "Lab 5G", "--json"], None));
    let t: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(t["settings"]["suci"], json!({"scheme": "a", "key_id": 1, "public_key": "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", "computed_by": "me"}), "{}", o.stdout);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "create", "No id", "--base", files.join("base.der").to_str().unwrap(), "--suci-key", pem.to_str().unwrap()], None));
    assert!(!o.ok && o.stderr.contains("key identifier"), "{}", o.stderr);
    // the core's private key, given by mistake, is refused here: it is never sent
    let private = files.join("curve25519-1.key");
    std::fs::write(&private, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIHcHbQpzGKV9PBbBclGyZkXfTC+H68CZKrF3+6UduSwq\n-----END PRIVATE KEY-----\n").unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "create", "Private", "--base", files.join("base.der").to_str().unwrap(), "--suci-key", private.to_str().unwrap(), "--suci-key-id", "1"], None));
    assert!(!o.ok && o.stderr.contains("--suci-key: invalid key: this is a private key"), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "list"], None));
    assert!(!o.stdout.contains("Private"), "{}", o.stdout);
    let o = tokio::task::block_in_place(|| {
        freersp(
            &dir,
            &["template", "issue", "Lab LTE", "--iccid", "8944000000000000182", "--imsi", "001010000000182", "--msisdn", "+15550000182", "--no-terminal-qr", "--qr", files.join("qr").to_str().unwrap()],
            Some(&format!("{KI}\n{OPC}\n")),
        )
    });
    assert!(o.ok, "{}", o.stderr);
    let ac = o.stdout.lines().find(|l| l.starts_with("LPA:1$")).unwrap().to_string();
    assert!(o.stdout.contains("install link: https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA%3A1%24"), "{}", o.stdout);
    assert_eq!(std::fs::read_dir(files.join("qr")).unwrap().count(), 2);
    assert!(!o.stdout.contains(KI) && !o.stderr.contains(KI) && !o.stdout.contains(OPC));

    // import UPPs, list, show, edit
    std::fs::write(files.join("p1.der"), rsp_asn1::saip::synthetic_upp_with_imsi("8944000000000000190", "001010000000190", 4, 400)).unwrap();
    std::fs::write(files.join("p1.json"), r#"{"name": "Lab SIM 1", "msisdn": "+15550000190", "k": "00112233445566778899aabbccddeeff"}"#).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "import", files.join("p1.der").to_str().unwrap()], None));
    assert!(o.ok && o.stdout.contains("imported 8944000000000000190  Lab SIM 1"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "list"], None));
    assert!(o.ok && o.stdout.contains("2 profile(s)") && o.stdout.contains("8944000000000000182"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "edit", "8944000000000000190", "--name", "Lab SIM one"], None));
    assert!(o.ok && o.stdout.contains("Lab SIM one"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "show", "8944000000000000190"], None));
    assert!(o.ok && o.stdout.contains("MSISDN     +15550000190") && o.stdout.contains(&format!("tenant     {slug}")), "{}{}", o.stdout, o.stderr);

    // an activation code for the imported profile; orders listed and shown
    // a count of 0 is refused (it used to select every match)
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "create", "--pool", "--profiles", "8944000000000000190", "--count", "0", "--no-terminal-qr"], None));
    assert!(!o.ok && o.stderr.contains("count must be at least 1"), "{}", o.stderr);
    // a single code without a selection takes one available profile, as on the server
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "create", "--single", "--no-terminal-qr", "--expires", "7d"], None));
    assert!(o.ok, "{}", o.stderr);
    let ac2 = o.stdout.lines().find(|l| l.starts_with("LPA:1$")).unwrap().to_string();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "list"], None));
    assert!(o.ok && o.stdout.contains("2 order(s)"), "{}{}", o.stdout, o.stderr);
    let mid = ac2.split('$').nth(2).unwrap().to_string();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "show", &mid], None));
    assert!(o.ok && o.stdout.contains(&format!("activation code  {ac2}")) && o.stdout.contains("8944000000000000190"), "{}{}", o.stdout, o.stderr);

    // the codes download
    let mut card = h.card(1);
    h.lpa(&mut card).download(&ac, None, None).await.unwrap();
    h.lpa(&mut card).process_notifications().await.unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "show", "8944000000000000182"], None));
    assert!(o.ok && o.stdout.contains(&format!("state      {}", state::INSTALLED)) && o.stdout.contains("notifications:"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["events", "--iccid", "8944000000000000182"], None));
    assert!(o.ok && o.stdout.contains("installed"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "revoke", &mid], None));
    assert!(o.ok && o.stdout.contains("revoked at"), "{}{}", o.stdout, o.stderr);

    // --json: the card's result at the top (as on the server), QR files all the same
    let o = tokio::task::block_in_place(|| {
        freersp(&dir, &["template", "issue", "Lab LTE", "--iccid", "8944000000000000224", "--imsi", "001010000000224", "--json", "--qr", files.join("qr2").to_str().unwrap()], Some(&format!("{KI}\n{OPC}\n")))
    });
    assert!(o.ok, "{}", o.stderr);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert!(v["activation_code"].as_str().unwrap().starts_with("LPA:1$") && v["order_id"].is_i64(), "{v}");
    assert_eq!(std::fs::read_dir(files.join("qr2")).unwrap().count(), 2);

    // keys never as arguments; a keys file works
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "issue", "Lab LTE", "--iccid", "8944000000000000216", "--imsi", "001010000000216", "--ki", KI], None));
    assert!(!o.ok && o.stderr.contains("--ki"), "{}", o.stderr);
    let keys = files.join("keys.txt");
    std::fs::write(&keys, format!("{KI} {OPC}\n")).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["template", "issue", "Lab LTE", "--iccid", "8944000000000000216", "--imsi", "001010000000216", "--keys-file", keys.to_str().unwrap(), "--no-terminal-qr"], None));
    assert!(o.ok && o.stdout.contains("LPA:1$"), "{}{}", o.stdout, o.stderr);

    // a key without a server is refused (not replaced by the saved login)
    let keyfile = files.join("other.key");
    std::fs::write(&keyfile, format!("{key}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--api-key-file", keyfile.to_str().unwrap(), "profile", "list"], None));
    assert!(!o.ok && o.stderr.contains("needs --server"), "{}", o.stderr);

    // the server's database commands are refused as an organisation (before
    // anything is sent), serving is `freersp-server`'s; other organisations
    // are refused; logout forgets the key
    for server_only in [&["tenant", "list"][..], &["db", "migrate"], &["user", "list"], &["outbox", "list"], &["sessions", "expire"]] {
        let o = tokio::task::block_in_place(|| freersp(&dir, server_only, None));
        assert!(!o.ok && o.stderr.contains("works on the platform's server (its database), not as an organisation"), "{server_only:?}: {}", o.stderr);
    }
    let o = tokio::task::block_in_place(|| freersp(&dir, &["serve"], None));
    assert!(!o.ok && o.stderr.contains("unrecognized subcommand"), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["whoami"], None));
    assert!(o.ok && o.stdout.contains(&format!("({slug}, active)")), "{}{}", o.stdout, o.stderr);
    // -c/--db name the local database: never mixed with a platform login
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--db", "x.db", "--server", &url, "profile", "list"], None));
    assert!(!o.ok && o.stderr.contains("give one or the other"), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--tenant", "other-org", "profile", "list"], None));
    assert!(!o.ok && o.stderr.contains(&format!("belongs to organisation {slug}")), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["logout"], None));
    assert!(o.ok && !login.exists());
    // without saving: --server with the key in the environment
    let o = tokio::task::block_in_place(|| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_freersp"));
        let out = c
            .args(["--server", &url, "order", "list", "--all"])
            .env("XDG_CONFIG_HOME", &dir)
            .env("HOME", &dir)
            .env("FREERSP_API_KEY", &key)
            .env_remove("RSP_SERVER_CONFIG")
            .env_remove("RSP_TENANT")
            .env_remove("RSP_DB_URL")
            .env_remove("RSP_MASTER_KEY_FILE")
            .env_remove("FREERSP_SERVER")
            .env_remove("FREERSP_CA_FILE")
            .output()
            .unwrap();
        Out { ok: out.status.success(), stdout: String::from_utf8_lossy(&out.stdout).into(), stderr: String::from_utf8_lossy(&out.stderr).into() }
    });
    assert!(o.ok && o.stdout.contains("4 order(s)"), "{}{}", o.stdout, o.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_and_servers_are_checked() {
    let h = Harness::with("remote-keys", Options { portal: Some(Registration::Approval), ..Default::default() });
    let url = serve_portal(&h).await;
    let (mut owner, slug) = h.tenant_owner("bob@example.com", "Org B").await;
    let k = owner.post(&format!("/portal/api/t/{slug}/org/api-keys"), json!({"name": "ro", "role": "viewer"})).await;
    let viewer = k.body["token"].as_str().unwrap().to_string();
    let dir = home("keys");

    // a wrong key, a non-key, plain http to another machine
    let o = tokio::task::block_in_place(|| freersp(&dir, &["login", "--server", &url], Some("rsk_0000000000000000000000000000000000000000\n")));
    assert!(!o.ok && o.stderr.contains("invalid or revoked API key"), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["login", "--server", &url], Some("hunter2\n")));
    assert!(!o.ok && o.stderr.contains("not an organisation API key"), "{}", o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["login", "--server", "http://portal.example.com"], Some(&format!("{viewer}\n"))));
    assert!(!o.ok && o.stderr.contains("use https"), "{}", o.stderr);
    assert!(!dir.join("freersp/login.toml").exists());

    // a viewer key reads but does not change anything
    let o = tokio::task::block_in_place(|| freersp(&dir, &["login", "--server", &url], Some(&format!("{viewer}\n"))));
    assert!(o.ok && o.stdout.contains("role viewer"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "list"], None));
    assert!(o.ok && o.stdout.contains("0 profile(s)"), "{}{}", o.stdout, o.stderr);
    let o = tokio::task::block_in_place(|| freersp(&dir, &["order", "create", "--single", "--count", "1", "--no-terminal-qr"], None));
    assert!(!o.ok && o.stderr.contains("read-only access"), "{}", o.stderr);
    // a login file others can read is refused
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.join("freersp/login.toml"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "list"], None));
    assert!(!o.ok && o.stderr.contains("chmod 600"), "{}", o.stderr);
    // server and key given: the (unusable) saved login is not read, and the
    // key never shows up in output or errors
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--server", &url, "--api-key-file", "/nonexistent", "whoami"], None));
    assert!(!o.ok && o.stderr.contains("reading /nonexistent") && !o.stderr.contains("chmod 600") && !o.stderr.contains(&viewer), "{}", o.stderr);
    let keyfile = dir.join("viewer.key");
    std::fs::write(&keyfile, format!("{viewer}\n")).unwrap();
    std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--server", &url, "--api-key-file", keyfile.to_str().unwrap(), "whoami"], None));
    assert!(o.ok && o.stdout.contains("role viewer") && !o.stdout.contains(&viewer), "{}{}", o.stdout, o.stderr);
}

/// A success that is not the platform's JSON (a proxy's maintenance page, a
/// wrong URL) is an error, not an empty list or a done deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_is_not_the_platforms_is_an_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(|| async { axum::response::Html("<html><body>Down for maintenance</body></html>") });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = home("html");
    let key = format!("rsk_{}", "0".repeat(40));
    let keyfile = dir.join("k");
    std::fs::write(&keyfile, format!("{key}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["--server", &url, "--api-key-file", keyfile.to_str().unwrap(), "profile", "list"], None));
    assert!(!o.ok && o.stderr.contains("is not the platform's API"), "{}{}", o.stdout, o.stderr);
    // a saved login knows its organisation: no whoami first, the deletion itself answers
    let cfg = dir.join("freersp");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(cfg.join("login.toml"), format!("server = {url:?}\napi_key = {key:?}\norg = \"lab\"\n")).unwrap();
    std::fs::set_permissions(cfg.join("login.toml"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = tokio::task::block_in_place(|| freersp(&dir, &["profile", "remove", "8944000000000000017"], None));
    assert!(!o.ok && !o.stdout.contains("removed") && o.stderr.contains("is not the platform's API"), "{}{}", o.stdout, o.stderr);
}
