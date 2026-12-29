//! `pair --d63` has no default mediator: without `--pair-mediator` it stops before any key is minted or any code is
//! shown, and says to name one. Plain `pair` does not ask for one.

use std::process::{Command, Stdio};

const VTA: &str = "did:webvh:QmVta:vta.example.org";

/// Run `pair` with `extra`, in an empty home, with a notice file standing in for the terminal a test does not have.
fn pair(extra: &[&str]) -> (String, String, Vec<std::path::PathBuf>) {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("cfg").join("config.json");
    let notice = home.path().join("notice.json");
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
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        walk(home.path()),
    )
}

#[test]
fn pair_d63_without_a_mediator_stops_before_anything_is_minted_and_says_to_name_one() {
    let (stdout, stderr, made) = pair(&["--d63", "--vta-did", VTA]);
    assert!(stderr.contains("there is no"), "{stderr}");
    assert!(stderr.contains("--pair-mediator"), "{stderr}");
    assert!(
        !stdout.contains("link.trustoverip.org"),
        "no code is shown: {stdout}"
    );
    assert!(made.is_empty(), "files were written: {made:?}");
}

#[test]
fn a_retired_mediator_id_is_refused_before_anything_is_minted() {
    for (id, host) in vta_agent_memory::connect::pair_protocol::registry::RETIRED {
        for m in [*id, *host] {
            let (stdout, stderr, made) = pair(&["--d63", "--vta-did", VTA, "--pair-mediator", m]);
            assert!(stderr.contains("not in the registry"), "{m}: {stderr}");
            assert!(!stdout.contains("link.trustoverip.org"), "{stdout}");
            assert!(made.is_empty(), "files were written: {made:?}");
        }
    }
}

#[test]
fn plain_pair_does_not_ask_for_a_mediator() {
    let (_, stderr, _) = pair(&[]);
    assert!(!stderr.contains("--pair-mediator"), "{stderr}");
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
