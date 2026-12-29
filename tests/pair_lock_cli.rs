//! `pair` takes its pairing lock before anything else: the plain flow before it reads the configured VTA or asks for
//! one, and the D63 flow before it mints its temporary key or opens a mediator account. A run refused by the lock
//! creates nothing.

use std::process::{Command, Stdio};

use vta_agent_memory::connect::pair::PairingLock;

/// Run `pair` with `extra` in an empty home whose configuration's pairing lock this test holds.
fn pair_while_locked(extra: &[&str]) -> (String, String, Vec<std::path::PathBuf>) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let notice = home.path().join("notice.json");
    let _held = PairingLock::acquire(&config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["--config", config.to_str().unwrap(), "pair"])
        .args(["--notice-file", notice.to_str().unwrap()])
        .args(extra)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("VTA_AGENT_MEMORY_CONFIG")
        .env_remove("VTA_AGENT_MEMORY_PAIR_D63")
        .env("VTI_SECURE_STORE", "file")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!out.status.success());
    // The lock the test holds, and the process's own log (written beside the configuration once its folder exists),
    // are not pairing state.
    let made = walk(home.path())
        .into_iter()
        .filter(|p| {
            p.file_name()
                .is_none_or(|n| n != "pairing.lock" && n != "vta-agent-memory.log")
        })
        .collect();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        made,
    )
}

#[test]
fn plain_pair_is_refused_by_the_lock_before_it_reads_or_asks_for_a_vta() {
    let (stdout, stderr, made) = pair_while_locked(&[]);
    assert!(stderr.contains("another `pair` is running"), "{stderr}");
    assert!(!stderr.contains("Type your VTA"), "{stderr}");
    assert!(!stderr.contains("--vta-did"), "{stderr}");
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
    assert!(made.is_empty(), "files were written: {made:?}");
}

#[test]
fn a_d63_start_refused_by_the_lock_mints_nothing_and_opens_no_mediator_account() {
    let (stdout, stderr, made) = pair_while_locked(&["--d63", "--pair-mediator", "mb.example"]);
    assert!(stderr.contains("another `pair` is running"), "{stderr}");
    assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
    // No session store, no record, no notice: nothing but the lock the test holds.
    assert!(made.is_empty(), "files were written: {made:?}");
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}
