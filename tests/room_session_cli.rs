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
fn room_session_print_shows_the_command_and_writes_its_files_owner_only() {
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
    for part in [
        " env -i ",
        "VTA_AGENT_MEMORY_ROLE='room'",
        "CLAUDE_CODE_DISABLE_CLAUDE_MDS='1'",
        "CLAUDE_CODE_DISABLE_AUTO_MEMORY='1'",
        "ENABLE_CLAUDEAI_MCP_SERVERS='false'",
        "CLAUDE_CONFIG_DIR='",
        "'claude' '--strict-mcp-config' '--mcp-config' ",
        " '--tools' '' ",
        " '--disable-slash-commands' ",
    ] {
        assert!(command.contains(part), "{part}: {command}");
    }
    let room = dir.path().join("room-session");
    let written: Value =
        serde_json::from_str(&std::fs::read_to_string(room.join("mcp.json")).unwrap()).unwrap();
    let servers = written["mcpServers"].as_object().unwrap();
    assert_eq!(servers.keys().collect::<Vec<_>>(), vec!["vta-memory-room"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["mcp.json", "settings.json"] {
            let mode = std::fs::metadata(room.join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{f} {mode:o}");
        }
        let mode = std::fs::metadata(&room).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "folder {mode:o}");
    }
}

#[test]
fn the_plugins_hooks_name_the_recall_and_no_gate() {
    // The gate is the room session's own (its `--settings`, under its own `CLAUDE_CONFIG_DIR`, where the plugin does
    // not load). In the plugin it would run before every tool call of every user, and a binary older than the plugin
    // (no `hook-gate` subcommand: clap exits 2, a blocking deny) would refuse every tool call in every session.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("hooks/hooks.json");
    let hooks: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(
        hooks["hooks"].get("PreToolUse").is_none(),
        "the plugin registers no PreToolUse hook"
    );
    let start = hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(start.ends_with("recall --format json"), "{start}");
}

/// A stand-in `claude` that says only whether a sign-in variable reached it, never its value.
#[cfg(unix)]
fn fake_claude(dir: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("fake-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let claude = bin.join("claude");
    std::fs::write(
        &claude,
        "#!/bin/sh\nif [ -n \"$CLAUDE_CODE_OAUTH_TOKEN\" ]; then echo 'token: set'; else echo 'token: unset'; fi\n",
    )
    .unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o700)).unwrap();
    warm(&claude);
    format!("{}:/usr/bin:/bin", bin.display())
}

/// Runs a script just written once, its output discarded, before a test relies on it. On Linux, a test running in
/// parallel can fork while the write's file handle is open, and until its child execs, running the script fails with
/// "Text file busy" (ETXTBSY); the handle refers to the file, not its name, so only waiting it out helps. On macOS, a
/// new executable's first run is checked, which can outlast a test's own timing.
#[cfg(unix)]
fn warm(script: &std::path::Path) {
    use std::process::{Command, Stdio};
    let mut tries = 0;
    loop {
        match Command::new(script)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(status) => {
                assert!(status.success(), "{} warm run: {status}", script.display());
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => panic!("{}: {e}", script.display()),
        }
    }
}

const TOKEN: &str = "sk-ant-oat01-NEVER-PRINT-THIS-TOKEN";

#[cfg(unix)]
#[test]
fn share_login_passes_the_token_and_it_never_reaches_a_log_line_or_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let path = fake_claude(dir.path());
    let run = |args: &[&str], path: &str| {
        let out = bin(config.to_str().unwrap())
            .env("PATH", path)
            .env("RUST_LOG", "trace")
            .env("CLAUDE_CODE_OAUTH_TOKEN", TOKEN)
            .args(args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    };
    // Started: the room session gets the token, and nothing this binary prints or logs holds it.
    let (ok, text) = run(&["room-session", "--share-login"], &path);
    assert!(ok, "{text}");
    assert!(text.contains("token: set"), "{text}");
    assert!(!text.contains("NEVER-PRINT"), "{text}");
    // Shown: by name only.
    let (ok, text) = run(&["room-session", "--print", "--share-login"], &path);
    assert!(ok, "{text}");
    assert!(text.contains("${CLAUDE_CODE_OAUTH_TOKEN+"), "{text}");
    assert!(!text.contains("NEVER-PRINT"), "{text}");
    // Claude Code not found: the message with the command to run by hand does not hold it either.
    let (ok, text) = run(&["room-session", "--share-login"], "/nonexistent");
    assert!(!ok);
    assert!(text.contains("could not be started"), "{text}");
    assert!(!text.contains("NEVER-PRINT"), "{text}");
    // The room session's files hold no token.
    for f in ["mcp.json", "settings.json"] {
        let written = std::fs::read_to_string(dir.path().join("room-session").join(f)).unwrap();
        assert!(!written.contains("NEVER-PRINT"), "{f}");
    }
    // CONTROL: without --share-login, the token does not reach the room session, as before.
    let (ok, text) = run(&["room-session"], &path);
    assert!(ok, "{text}");
    assert!(text.contains("token: unset"), "{text}");
}

#[cfg(unix)]
#[test]
fn share_login_with_no_token_set_refuses_and_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let path = fake_claude(dir.path());
    let out = bin(config.to_str().unwrap())
        .env("PATH", &path)
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN")
        .env_remove("ANTHROPIC_API_KEY")
        .args(["room-session", "--share-login"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("claude setup-token"), "{text}");
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("token:"),
        "Claude Code was started"
    );
}

#[cfg(unix)]
#[test]
fn room_session_waits_out_a_brief_hold_of_its_lock_but_refuses_a_running_session() {
    use vta_agent_memory::room_turns::SessionLock;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let path = fake_claude(dir.path());
    // Run once first: macOS checks a new binary on its first run, which would outlast the hold below.
    assert!(
        bin(config.to_str().unwrap())
            .arg("--help")
            .output()
            .unwrap()
            .status
            .success()
    );
    // The runner's once-a-second look holds the lock for an instant: a session started then still starts. Held here
    // for 1.5 s, well past its first try and within its few seconds of trying.
    let held = SessionLock::try_acquire(&config, SessionLock::INTERACTIVE)
        .unwrap()
        .unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1500));
        drop(held);
    });
    let out = bin(config.to_str().unwrap())
        .env("PATH", &path)
        .args(["room-session"])
        .output()
        .unwrap();
    release.join().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("token:"),
        "Claude Code was started"
    );
    // CONTROL: a session that really runs (the lock held throughout) is refused.
    let _running = SessionLock::try_acquire(&config, SessionLock::INTERACTIVE)
        .unwrap()
        .unwrap();
    let out = bin(config.to_str().unwrap())
        .env("PATH", &path)
        .args(["room-session"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already running"));
}
