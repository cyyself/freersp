//! `freersp-server`: only `serve` and `web`; `web` does not take the
//! server's -c/--db (it reads its own -w file).

use std::process::Command;

fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_freersp-server")).args(args).env_remove("RSP_SERVER_CONFIG").output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn web_refuses_the_servers_configuration() {
    for args in [&["-c", "/nonexistent/config.toml", "web"][..], &["web", "-c", "/nonexistent/config.toml"], &["web", "--db", "x.db"]] {
        let (ok, err) = run(args);
        assert!(!ok && err.contains("reads only its own configuration"), "{args:?}: {err}");
    }
    // its own file is what it reads
    let (ok, err) = run(&["web", "-w", "/nonexistent/web.toml"]);
    assert!(!ok && err.contains("/nonexistent/web.toml"), "{err}");
}

#[test]
fn only_serving() {
    for tool in ["profile", "db", "gen-token", "certs"] {
        let (ok, err) = run(&[tool, "--help"]);
        assert!(!ok && err.contains("unrecognized subcommand"), "{tool}: {err}");
    }
}
