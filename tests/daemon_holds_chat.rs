//! `daemon` holds the agent's chat as `serve` does: it does not start while another process holds it, and while it runs
//! it holds the chat and runs the headless room turns (the rooms are answered as `serve` answers them), letting both go
//! when it stops.

#![cfg(unix)]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use vta_agent_memory::config::{CONFIG_VERSION, Config, Identity};
use vta_agent_memory::connect::holder::{Claim, claim, current, path_beside};
use vta_agent_memory::room_turns::SessionLock;

/// A paired agent's configuration in `dir`: a `connect:` session, which no session store holds, so nothing connects.
fn paired_config(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("config.json");
    Config {
        version: CONFIG_VERSION,
        context_id: "notes".into(),
        identity: Identity {
            service_name: "vta-agent-memory-test".into(),
            session_key: "connect:did:webvh:QmVta:vta.example.org".into(),
            sessions_dir: dir.join("sessions"),
            vta_did: "did:webvh:QmVta:vta.example.org".into(),
            operator_login: false,
        },
        recall_limit: 8,
        purpose: None,
        rooms: Vec::new(),
        bound_contexts: vec!["notes".into()],
    }
    .save(&path)
    .unwrap();
    path
}

fn start_daemon(config: &std::path::Path, stderr: Stdio) -> Child {
    Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args(["--config", config.to_str().unwrap(), "daemon", "--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap()
}

/// Wait up to `limit` for `child` to exit; `None` if it is still running then.
fn exited_within(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    while start.elapsed() < limit {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

/// Wait up to `limit` for `holds` to be true.
fn soon(limit: Duration, holds: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if holds() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn a_daemon_does_not_start_while_another_process_holds_the_agents_chat() {
    let dir = tempfile::tempdir().unwrap();
    let config = paired_config(dir.path());
    let me = std::process::id();
    let Claim::Held(_held) = claim(&path_beside(&config), me, chrono::Utc::now()).unwrap() else {
        panic!("the test's own claim must hold");
    };

    let mut daemon = start_daemon(&config, Stdio::piped());
    let Some(status) = exited_within(&mut daemon, Duration::from_secs(20)) else {
        let _ = daemon.kill();
        let _ = daemon.wait();
        panic!("the daemon started beside the process that holds the chat");
    };
    assert!(!status.success());
    let err = std::io::read_to_string(daemon.stderr.take().unwrap()).unwrap();
    assert!(
        err.contains("another process already holds this agent's chat")
            && err.contains(&format!("pid {me}"))
            && err.contains("then start the daemon again"),
        "{err}"
    );
    // Not the words a second `serve` gives: the daemon has no memory tools to offer meanwhile.
    assert!(!err.contains("Memory tools still work here"), "{err}");
    // The holder is unchanged by the refused attempt, and no room turn was started for it.
    assert_eq!(current(&path_beside(&config)).unwrap().pid, me);
    assert!(
        SessionLock::try_acquire(&config, SessionLock::TURNS)
            .unwrap()
            .is_some(),
        "the refused daemon left the room turns' lock held"
    );
}

#[test]
fn a_daemon_holds_the_chat_and_runs_the_room_turns_until_it_stops() {
    let dir = tempfile::tempdir().unwrap();
    let config = paired_config(dir.path());
    let mut daemon = start_daemon(&config, Stdio::null());
    let pid = daemon.id();

    let holds_both = soon(Duration::from_secs(20), || {
        current(&path_beside(&config)).is_some_and(|h| h.pid == pid)
            && matches!(
                SessionLock::try_acquire(&config, SessionLock::TURNS),
                Ok(None)
            )
    });
    if !holds_both {
        let _ = daemon.kill();
        let _ = daemon.wait();
        panic!(
            "the daemon did not hold the chat and the room turns' lock (holder: {:?})",
            current(&path_beside(&config))
        );
    }
    // A `serve` started now would wait: the chat is the daemon's.
    assert!(matches!(
        claim(&path_beside(&config), std::process::id(), chrono::Utc::now()).unwrap(),
        Claim::Taken(Some(h)) if h.pid == pid
    ));

    // SIGTERM: the daemon stops its turns and rooms and lets the chat go.
    let sent = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    if exited_within(&mut daemon, Duration::from_secs(20)).is_none() {
        let _ = daemon.kill();
        let _ = daemon.wait();
        panic!("the daemon did not stop on SIGTERM");
    }
    assert!(
        current(&path_beside(&config)).is_none(),
        "the chat was let go"
    );
    assert!(
        SessionLock::try_acquire(&config, SessionLock::TURNS)
            .unwrap()
            .is_some(),
        "the room turns' lock was let go"
    );
}

/// A daemon that holds the chat and then cannot bind its memory socket (here, a socket path too long for the
/// platform) stops its rooms and turns and lets the chat go before it exits with the error: nothing of the chat's work
/// outlives it.
#[test]
fn a_daemon_that_cannot_bind_its_memory_socket_exits_and_lets_the_chat_go() {
    let dir = tempfile::tempdir().unwrap();
    // A socket path is limited to about 104 bytes on macOS and 108 on Linux; this folder alone is longer.
    let deep = dir.path().join("a".repeat(120));
    std::fs::create_dir_all(&deep).unwrap();
    let config = paired_config(&deep);
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_vta-agent-memory"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "daemon",
            "--provider",
            "claude",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let Some(status) = exited_within(&mut daemon, Duration::from_secs(20)) else {
        let _ = daemon.kill();
        let _ = daemon.wait();
        panic!("the daemon stayed up after its memory socket could not be bound");
    };
    assert!(!status.success());
    let err = std::io::read_to_string(daemon.stderr.take().unwrap()).unwrap();
    assert!(err.contains("could not be bound"), "{err}");
    assert!(
        current(&path_beside(&config)).is_none(),
        "the chat was let go"
    );
    assert!(
        SessionLock::try_acquire(&config, SessionLock::TURNS)
            .unwrap()
            .is_some(),
        "the room turns' lock was let go"
    );
}
