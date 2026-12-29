//! With `VTI_SECURE_STORE=file`, the keys `pair` mints go to `sessions.json` in this plugin's configuration folder
//! (`vta_agent_memory::enrol::file_store_path`), created at mode 0600 in a 0700 folder; a looser file is made 0600
//! before it is used. What the docs and the CLI's hint say about that file rests on this.

#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

/// A `did:key` VTA: its DID document resolves offline.
const KEY_VTA: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

/// Start `pair` in `home` with the file store, until it prints its link (so it has minted its key), then stop it.
fn pair_until_the_link(home: &std::path::Path) {
    let config = home.join("cfg").join("config.json");
    let mut child = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["--config", config.to_str().unwrap(), "pair"])
        .args([
            "--vta-did",
            KEY_VTA,
            "--mediator-did",
            "did:webvh:QmMediator:mailbox.example.org",
        ])
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .env_remove("VTA_AGENT_MEMORY_PAIR_D63")
        .env("VTI_SECURE_STORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{KEY_VTA}").unwrap();
    let printed = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|l| l.contains("link.trustoverip.org"));
    child.kill().ok();
    let rest = child.wait_with_output().unwrap();
    assert!(
        printed,
        "pair printed no link: {}",
        String::from_utf8_lossy(&rest.stderr)
    );
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_file_store_keeps_the_keys_owner_only_where_the_docs_say() {
    let home = tempfile::tempdir().unwrap();
    pair_until_the_link(home.path());
    let file = home.path().join(".config/vta-agent-memory/sessions.json");
    assert!(file.exists(), "the key went to {}", file.display());
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(file.parent().unwrap()), 0o700);
}

#[test]
fn a_looser_file_store_is_made_owner_only_before_it_is_used() {
    let home = tempfile::tempdir().unwrap();
    let folder = home.path().join(".config/vta-agent-memory");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("sessions.json");
    std::fs::write(&file, "{}").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    pair_until_the_link(home.path());
    assert_eq!(mode(&file), 0o600);
}
