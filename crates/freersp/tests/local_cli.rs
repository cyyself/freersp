//! `freersp` on the server: -c/--db name the local database; without them and
//! without a platform login nothing is opened or created.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn freersp(dir: &Path, args: &[&str]) -> Out {
    let out = Command::new(env!("CARGO_BIN_EXE_freersp"))
        .args(args)
        .current_dir(dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg"))
        .env("HOME", dir)
        .env_remove("RSP_SERVER_CONFIG")
        .env_remove("FREERSP_SERVER")
        .env_remove("FREERSP_API_KEY")
        .env_remove("RSP_TENANT")
        .env_remove("RSP_DB_URL")
        .env_remove("RSP_MASTER_KEY_FILE")
        .env_remove("FREERSP_CA_FILE")
        .output()
        .unwrap();
    Out { ok: out.status.success(), stdout: String::from_utf8_lossy(&out.stdout).into(), stderr: String::from_utf8_lossy(&out.stderr).into() }
}

fn workdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("freersp-local-{tag}-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_local_database() {
    let d = workdir("db");
    let db = d.join("rsp.db");
    let db = db.to_str().unwrap();
    let o = freersp(&d, &["--db", db, "db", "migrate"]);
    assert!(o.ok && o.stdout.contains("created at schema version"), "{}{}", o.stdout, o.stderr);
    // the version before the command, not after opening (which migrates)
    let version = o.stdout.trim().rsplit(' ').next().unwrap().to_string();
    let o = freersp(&d, &["--db", db, "db", "migrate"]);
    assert!(o.ok && o.stdout.contains(&format!("at schema version {version} (was {version})")), "{}{}", o.stdout, o.stderr);
    let o = freersp(&d, &["--db", db, "profile", "list"]);
    assert!(o.ok && o.stdout.contains("0 profile(s)"), "{}{}", o.stdout, o.stderr);
    let o = freersp(&d, &["--db", db, "whoami"]);
    assert!(o.ok && o.stdout.starts_with("local: database"), "{}{}", o.stdout, o.stderr);
    let o = freersp(&d, &["--db", db, "tenant", "list"]);
    assert!(o.ok && o.stdout.contains("default"), "{}{}", o.stdout, o.stderr);
    // activation codes need the SM-DP+ address of the configuration, not the
    // built-in default
    let o = freersp(&d, &["--db", db, "order", "list"]);
    assert!(!o.ok && o.stderr.contains("activation codes need smdp_address from the configuration"), "{}{}", o.stdout, o.stderr);
    std::fs::write(d.join("config.toml"), format!("smdp_address = \"smdp.example.com\"\ndb_path = {db:?}\n")).unwrap();
    let o = freersp(&d, &["-c", "config.toml", "order", "list"]);
    assert!(o.ok, "{}{}", o.stdout, o.stderr);
    // expiry is for every tenant: --tenant is refused, not ignored
    let o = freersp(&d, &["--db", db, "-t", "default", "sessions", "expire"]);
    assert!(!o.ok && o.stderr.contains("leave out --tenant"), "{}{}", o.stdout, o.stderr);
    let o = freersp(&d, &["--db", db, "sessions", "expire"]);
    assert!(o.ok && o.stdout.contains("expired 0 session(s)"), "{}{}", o.stdout, o.stderr);
    // a login the next commands would not use
    let o = freersp(&d, &["--db", db, "login", "--server", "https://portal.example.com"]);
    assert!(!o.ok && o.stderr.contains("select the local database"), "{}{}", o.stdout, o.stderr);
    // an API key in the environment never gives way to the local database;
    // an empty one is no key
    let o = Command::new(env!("CARGO_BIN_EXE_freersp")).args(["--db", db, "profile", "list"]).current_dir(&d).env("XDG_CONFIG_HOME", d.join("xdg")).env("FREERSP_API_KEY", "rsk_0000").env_remove("RSP_SERVER_CONFIG").output().unwrap();
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("give one or the other"));
    let o = Command::new(env!("CARGO_BIN_EXE_freersp")).args(["--db", db, "profile", "list"]).current_dir(&d).env("XDG_CONFIG_HOME", d.join("xdg")).env("FREERSP_API_KEY", " ").env_remove("RSP_SERVER_CONFIG").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // a mistyped database path is an error, not a new inventory
    let typo = d.join("no-such-dir").join("rps.db");
    let o = freersp(&d, &["--db", typo.to_str().unwrap(), "profile", "list"]);
    assert!(!o.ok && o.stderr.contains("no database at"), "{}{}", o.stdout, o.stderr);
    assert!(!d.join("no-such-dir").exists());
    // the tools that need no database
    let o = freersp(&d, &["gen-token"]);
    assert!(o.ok && o.stdout.trim().len() >= 32, "{}{}", o.stdout, o.stderr);
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn nothing_is_created_without_a_login_or_configuration() {
    if Path::new("/etc/rsp-server/config.toml").exists() {
        return; // a server host: that configuration is the default
    }
    let d = workdir("none");
    for args in [&["profile", "list"][..], &["whoami"], &["db", "migrate"]] {
        let o = freersp(&d, args);
        assert!(!o.ok && o.stderr.contains("no platform login and no local configuration"), "{args:?}: {}{}", o.stdout, o.stderr);
    }
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "no database or other file was created");
    std::fs::remove_dir_all(&d).ok();
}

/// `profile list` lists every profile, also past one query page (10 000).
#[test]
fn every_profile_is_listed() {
    let d = workdir("many");
    let db = d.join("rsp.db");
    let o = freersp(&d, &["--db", db.to_str().unwrap(), "db", "migrate"]);
    assert!(o.ok, "{}", o.stderr);
    let mut c = rusqlite::Connection::open(&db).unwrap();
    let tx = c.transaction().unwrap();
    for i in 0..10_005 {
        tx.execute("INSERT INTO profiles(tenant_id, iccid, name, upp, state, created_at, updated_at) VALUES (1, ?1, 'p', X'00', 'available', 0, 0)", [format!("89999{i:014}")]).unwrap();
    }
    tx.commit().unwrap();
    drop(c);
    let o = freersp(&d, &["--db", db.to_str().unwrap(), "profile", "list"]);
    assert!(o.ok, "{}", o.stderr);
    assert_eq!(o.stdout.lines().filter(|l| l.starts_with("89999")).count(), 10_005);
    assert!(o.stdout.ends_with("10005 profile(s)\n"), "{}", &o.stdout[o.stdout.len() - 40..]);
    std::fs::remove_dir_all(&d).ok();
}
