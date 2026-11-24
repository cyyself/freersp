//! The manual pages in man/ are the ones `freersp man` writes: regenerate
//! them after changing a command (cargo run -p freersp -- man --out man).

use std::collections::BTreeMap;
use std::path::Path;

fn pages(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()).map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap())).collect()
}

#[test]
fn man_pages_are_up_to_date() {
    let out = std::env::temp_dir().join(format!("freersp-man-{}-{}", std::process::id(), hex::encode(rsp_crypto::random_bytes::<4>())));
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_freersp")).args(["man", "--out"]).arg(&out).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let fresh = pages(&out);
    std::fs::remove_dir_all(&out).ok();
    let committed = pages(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../man"));
    for name in ["freersp.1", "freersp-server.1", "freersp-server-serve.1", "freersp-order-create.1", "freersp-login.1"] {
        assert!(fresh.contains_key(name), "{name} is missing");
    }
    let stale: std::collections::BTreeSet<_> = fresh.keys().chain(committed.keys()).filter(|k| fresh.get(*k) != committed.get(*k)).collect();
    assert!(stale.is_empty(), "man/ is out of date ({stale:?}): cargo run -p freersp -- man --out man (after removing man/)");
}

/// docs/commands.md lists every command (a page without subcommand pages).
#[test]
fn the_command_reference_lists_every_command() {
    let man = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../man");
    let names: Vec<String> = pages(&man).into_keys().map(|n| n.trim_end_matches(".1").to_string()).collect();
    let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/commands.md")).unwrap();
    let listed: std::collections::BTreeSet<String> = doc.lines().filter(|l| l.starts_with("| `freersp")).filter_map(|l| l.split('`').nth(1)).map(|c| c.replace(' ', "-")).collect();
    let leaves: Vec<&String> = names.iter().filter(|n| !names.iter().any(|m| m.starts_with(&format!("{n}-")))).collect();
    let missing: Vec<_> = leaves.iter().filter(|n| !listed.contains(n.as_str())).collect();
    assert!(missing.is_empty(), "docs/commands.md does not list {missing:?}");
    // and lists no command that is gone
    let gone: Vec<_> = listed.iter().filter(|c| !names.contains(c)).collect();
    assert!(gone.is_empty(), "docs/commands.md lists commands that do not exist: {gone:?}");
}
