//! The room-only session at the binary (plan D56): `recall` prints nothing in room mode, the `PreToolUse` hook denies
//! every tool but the room server's in room mode, `room-session` writes a configuration naming the room server alone
//! and runs Claude Code with `--strict-mcp-config`, and the plugin's hooks name the gate. Each with a control.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

fn bin(config: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"));
    c.env("VTA_AGENT_MEMORY_CONFIG", config);
    c.env_remove("VTA_AGENT_MEMORY_ROLE");
    c
}

const NO_CONFIG: &str = "/nonexistent/vta-agent-memory/config.json";

#[test]
fn recall_prints_nothing_in_room_mode() {
    for format in ["text", "json"] {
        let out = bin(NO_CONFIG)
            .env("VTA_AGENT_MEMORY_ROLE", "room")
            .args(["recall", "--format", format])
            .output()
            .unwrap();
        assert!(out.status.success(), "{format}");
        assert!(
            out.stdout.is_empty(),
            "{format}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    // Control: outside room mode, a person's `recall` tries to read memories, and says it cannot.
    let out = bin(NO_CONFIG).args(["recall"]).output().unwrap();
    assert!(!out.status.success(), "chat mode reaches for the memories");
}

fn gate(room: bool, tool: &str) -> String {
    let mut c = bin(NO_CONFIG);
    if room {
        c.env("VTA_AGENT_MEMORY_ROLE", "room");
    }
    let mut child = c
        .arg("hook-gate")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    write!(
        child.stdin.take().unwrap(),
        "{}",
        serde_json::json!({ "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {} })
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn the_hook_gate_denies_memory_and_every_other_tool_in_room_mode() {
    for tool in [
        "mcp__vta-memory__memory_recall",
        "mcp__vta-memory__memory_get",
        "Bash",
        "Read",
    ] {
        let out: Value = serde_json::from_str(&gate(true, tool)).expect(tool);
        assert_eq!(
            out["hookSpecificOutput"]["permissionDecision"], "deny",
            "{tool}"
        );
    }
    assert!(gate(true, "mcp__vta-memory-room__room_reply").is_empty());
    // Control: in the owner's session the gate says nothing.
    assert!(gate(false, "mcp__vta-memory__memory_recall").is_empty());
}

#[test]
fn room_session_names_the_room_server_alone_with_strict_mcp_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let out = bin(config.to_str().unwrap())
        .args(["room-session", "--print"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let command = String::from_utf8(out.stdout).unwrap();
    assert!(
        command.starts_with("VTA_AGENT_MEMORY_ROLE=room claude "),
        "{command}"
    );
    assert!(
        command.contains("--strict-mcp-config --mcp-config "),
        "{command}"
    );
    assert!(
        command.contains(" --tools '' "),
        "no built-in tool: {command}"
    );
    let file = dir.path().join("room-session.mcp.json");
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let servers = written["mcpServers"].as_object().unwrap();
    assert_eq!(servers.keys().collect::<Vec<_>>(), vec!["vta-memory-room"]);
    assert_eq!(servers["vta-memory-room"]["args"][0], "serve");
    assert_eq!(servers["vta-memory-room"]["args"][1], "--room");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}

#[test]
fn the_plugins_hooks_name_the_gate_and_the_recall() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/hooks.json");
    let hooks: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let pre = hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(pre.ends_with("vta-agent-memory hook-gate"), "{pre}");
    let start = hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(start.ends_with("recall --format json"), "{start}");
}
