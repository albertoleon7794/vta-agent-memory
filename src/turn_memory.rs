//! The memory tools for a daemon turn (`daemon --provider claude`), with no second owner of the agent's mediator
//! session.
//!
//! The mediator permits one socket per agent DID, and the daemon holds it. A turn that started the plugin's own
//! `serve` (or its `SessionStart` hook) would open a second one and take the first over, so no reply would go out.
//! Instead the daemon serves the memory tools itself, on a unix socket only its owner can open, over the same
//! [`LazyStore`] it already holds ([`serve_socket`]). The turn's Claude Code is given a strict MCP configuration
//! ([`mcp_config`]) naming one server, `memory-bridge` ([`bridge`]), which copies bytes between its stdio and that
//! socket and opens no connection to the VTA or the mediator. `--strict-mcp-config` keeps the plugin's own server
//! out, and [`TURN_ROLE`] in the turn's environment keeps the plugin's `SessionStart` recall from connecting.
//!
//! The server is the same [`MemoryMcp`](crate::server::MemoryMcp) the plugin's own `serve` runs, so it offers the
//! same tools, `reply` and `inbox` included. A client that connects and leaves before `initialize` (Codex probes
//! each stdio server once and drops it) is normal and logged at debug.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::lazy::LazyStore;
use crate::server::{ConnectSide, MemoryMcp};

/// The memory server's name in the turn's MCP configuration: the plugin's own, so the tools keep their
/// `mcp__vta-memory__*` names.
pub const SERVER: &str = "vta-memory";
/// The environment value (under [`crate::room_server::ROLE_ENV`]) that tells the plugin's hooks they run in a daemon
/// turn: `recall` prints nothing, as the daemon's own session already holds the connection.
pub const TURN_ROLE: &str = "daemon-turn";

/// Whether this process runs inside a daemon turn.
pub fn is_turn_role() -> bool {
    std::env::var(crate::room_server::ROLE_ENV).is_ok_and(|v| v == TURN_ROLE)
}

/// The turn's own folder, beside the configuration: its MCP configuration and the memory socket.
pub fn dir(config_path: &Path) -> PathBuf {
    config_path.with_file_name("daemon-turn")
}

/// Where the daemon serves the memory tools.
pub fn socket_path(config_path: &Path) -> PathBuf {
    dir(config_path).join("memory.sock")
}

/// The turn's MCP configuration: the bridge alone, run by `exe` against `config_path`'s daemon.
pub fn mcp_config(exe: &str, config_path: &Path) -> Value {
    json!({
        "mcpServers": {
            SERVER: {
                "command": exe,
                "args": ["memory-bridge", "--config", config_path.display().to_string()],
                "env": { crate::room_server::ROLE_ENV: TURN_ROLE },
            }
        }
    })
}

/// What a provider adapter needs to give a turn the memory tools: the written MCP configuration for a CLI that reads
/// a file, and the bridge's own command for one that takes its servers in line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnMemory {
    /// The program that runs the bridge (this binary).
    pub exe: PathBuf,
    /// The agent's configuration file the bridge is run against.
    pub config_path: PathBuf,
    /// The MCP configuration written by [`write_mcp_config`].
    pub mcp_json: PathBuf,
}

impl TurnMemory {
    /// The turn's folder written for `exe` against `config_path`.
    pub fn write(exe: &Path, config_path: &Path) -> anyhow::Result<Self> {
        Ok(Self {
            exe: exe.to_path_buf(),
            config_path: config_path.to_path_buf(),
            mcp_json: write_mcp_config(exe, config_path)?,
        })
    }

    /// The memory server as `-c key=value` overrides (TOML values), the same server [`mcp_config`] names: the bridge
    /// alone, in the turn role, its tools approved ahead (a headless turn has no one to approve a call).
    pub fn inline_overrides(&self) -> Vec<String> {
        // A JSON string is a valid TOML basic string.
        let q = |s: &str| serde_json::to_string(s).expect("a string serializes");
        let key = format!("mcp_servers.{SERVER}");
        let args = [
            "memory-bridge".to_string(),
            "--config".to_string(),
            self.config_path.display().to_string(),
        ];
        let args = args.iter().map(|a| q(a)).collect::<Vec<_>>().join(",");
        let mut out = Vec::new();
        for (field, value) in [
            ("command", q(&self.exe.display().to_string())),
            ("args", format!("[{args}]")),
            (
                "env",
                format!("{{{}={}}}", crate::room_server::ROLE_ENV, q(TURN_ROLE)),
            ),
            ("default_tools_approval_mode", q("approve")),
        ] {
            out.push("-c".to_string());
            out.push(format!("{key}.{field}={value}"));
        }
        out
    }
}

/// Write the turn's MCP configuration (owner only) and return its path.
pub fn write_mcp_config(exe: &Path, config_path: &Path) -> anyhow::Result<PathBuf> {
    let d = dir(config_path);
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    }
    let path = d.join("mcp.json");
    crate::config::write_owner_only(
        &path,
        &serde_json::to_string_pretty(&mcp_config(&exe.display().to_string(), config_path))?,
    )?;
    Ok(path)
}

/// Bind the memory socket (a stale one from an earlier run is replaced), readable by its owner alone.
#[cfg(unix)]
pub fn bind(config_path: &Path) -> anyhow::Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let d = dir(config_path);
    std::fs::create_dir_all(&d)?;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
    let path = socket_path(config_path);
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).map_err(|e| {
        anyhow::anyhow!(
            "the memory socket {} could not be bound: {e}",
            path.display()
        )
    })?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// The server for one turn's connection: the same wiring as the plugin's own `serve` for a paired agent. With `side`
/// (the daemon's configuration path and outbox) the paired tools work (`suggest_note`, `inbox`, `reply`), recall
/// reads the rooms Keyring offered, and the memory Keyring chose as the default is used. No channel is declared: the
/// turn's host takes no channel events, and `reply` and `inbox` are hidden: the daemon sends the turn's answer and
/// reads the inbox itself. Without it the agent is unpaired.
pub fn memory_server(lazy: Arc<LazyStore>, side: Option<Arc<ConnectSide>>) -> MemoryMcp {
    let mcp = MemoryMcp::new(lazy);
    match side {
        Some(side) => mcp
            .with_connect(side)
            .without_channel()
            .without_chat_tools(),
        None => mcp,
    }
}

/// The paired daemon's side for its turns' memory server: its configuration path and outbox. The turn's own client
/// is not the owner's host, so no host claim is kept: its name is not reported.
///
/// Giving a turn the paired side is safe only because a daemon turn is never a stranger's. A turn command cannot have
/// its tools denied, so the daemon hands it only the owner's own messages and its fixed control words, never another
/// member's mention ([`crate::daemon`]: `can_deny_tools` is false for it). A host that ran a stranger's turn would
/// have to serve that turn without this side.
pub fn daemon_side(
    config_path: &Path,
    outbox: Arc<std::sync::Mutex<crate::connect::mediator::Outbox>>,
) -> Arc<ConnectSide> {
    Arc::new(ConnectSide {
        config_path: config_path.to_path_buf(),
        outbox,
        host_claim: Default::default(),
    })
}

/// Serve a paired daemon's turns: [`serve_socket`] with [`daemon_side`]. `daemon` calls this rather than
/// [`serve_socket`], so the turn is a paired agent's by construction, and the tests of this function pin that wiring.
#[cfg(unix)]
pub async fn serve_daemon_socket(
    listener: tokio::net::UnixListener,
    lazy: Arc<LazyStore>,
    config_path: PathBuf,
    outbox: Arc<std::sync::Mutex<crate::connect::mediator::Outbox>>,
) {
    serve_socket(listener, lazy, Some(daemon_side(&config_path, outbox))).await
}

/// Serve the memory tools on `listener`, each connection its own MCP session over the one `lazy` store, until the
/// task is aborted. `side` is the paired daemon's [`ConnectSide`], see [`memory_server`].
#[cfg(unix)]
pub async fn serve_socket(
    listener: tokio::net::UnixListener,
    lazy: Arc<LazyStore>,
    side: Option<Arc<ConnectSide>>,
) {
    use rmcp::ServiceExt;
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                // A lasting error (out of file descriptors) would otherwise spin a core: wait a moment first.
                tracing::warn!(error = %e, "the turn memory socket could not accept a connection");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let mcp = memory_server(lazy.clone(), side.clone());
        tokio::spawn(async move {
            let (r, w) = stream.into_split();
            match mcp.serve((r, w)).await {
                Ok(service) => {
                    let _ = service.waiting().await;
                }
                // A client that connects and closes before `initialize` (a discovery probe it then drops) is normal.
                Err(rmcp::service::ServerInitializeError::ConnectionClosed(why)) => {
                    tracing::debug!(%why, "a turn's memory connection closed before initialize");
                }
                Err(e) => tracing::warn!(error = %e, "a turn's memory session did not start"),
            }
        });
    }
}

/// `memory-bridge`: copy this process's stdin to the daemon's memory socket and the socket to stdout. It reads no
/// configuration and opens no other connection.
#[cfg(unix)]
pub async fn bridge(config_path: &Path) -> anyhow::Result<()> {
    let path = socket_path(config_path);
    let stream = tokio::net::UnixStream::connect(&path).await.map_err(|e| {
        anyhow::anyhow!(
            "the daemon's memory socket {} is not there ({e}): is `vta-agent-memory daemon` running?",
            path.display()
        )
    })?;
    let (mut r, mut w) = stream.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut w).await;
        // Stdin closed: the host is done; closing the socket ends the session.
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
    });
    let _ = tokio::io::copy(&mut r, &mut tokio::io::stdout()).await;
    up.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_names_the_bridge_alone_and_never_serve() {
        let c = mcp_config("/bin/vam", Path::new("/c/config.json"));
        let servers = c["mcpServers"].as_object().unwrap();
        assert_eq!(servers.len(), 1);
        let s = &servers[SERVER];
        assert_eq!(s["command"], "/bin/vam");
        let args: Vec<&str> = s["args"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(args, ["memory-bridge", "--config", "/c/config.json"]);
        assert!(!args.contains(&"serve"));
        assert_eq!(s["env"][crate::room_server::ROLE_ENV], TURN_ROLE);
    }

    #[test]
    fn the_inline_overrides_name_the_same_bridge_as_the_config_file() {
        let m = TurnMemory {
            exe: "/bin/vam".into(),
            config_path: "/c/config.json".into(),
            mcp_json: "/c/daemon-turn/mcp.json".into(),
        };
        assert_eq!(
            m.inline_overrides(),
            [
                "-c",
                "mcp_servers.vta-memory.command=\"/bin/vam\"",
                "-c",
                "mcp_servers.vta-memory.args=[\"memory-bridge\",\"--config\",\"/c/config.json\"]",
                "-c",
                "mcp_servers.vta-memory.env={VTA_AGENT_MEMORY_ROLE=\"daemon-turn\"}",
                "-c",
                "mcp_servers.vta-memory.default_tools_approval_mode=\"approve\"",
            ]
        );
        // A path with a quote or a backslash is escaped, not broken.
        let odd = TurnMemory {
            exe: "/b\"in/v\\am".into(),
            ..m
        };
        assert!(odd.inline_overrides()[1].ends_with("=\"/b\\\"in/v\\\\am\""));
    }

    #[test]
    fn the_socket_and_config_live_in_the_turns_own_folder() {
        let p = Path::new("/c/config.json");
        assert_eq!(socket_path(p), Path::new("/c/daemon-turn/memory.sock"));
    }

    #[cfg(unix)]
    #[test]
    fn the_config_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("config.json");
        let p = write_mcp_config(Path::new("/bin/vam"), &cfg).unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v["mcpServers"][SERVER].is_object());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
        type Writer = Captured;
        fn make_writer(&'a self) -> Captured {
            self.clone()
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_probe_that_closes_before_initialize_is_not_a_warning() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let log = Captured::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(log.clone())
                .finish(),
        );
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("m.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let lazy = Arc::new(LazyStore::new("/nonexistent/config.toml"));
        let task = tokio::spawn(serve_socket(listener, lazy, None));

        // The probe: connect, send nothing, close.
        drop(tokio::net::UnixStream::connect(&sock).await.unwrap());

        // A later session still initializes.
        let mut c = tokio::net::UnixStream::connect(&sock).await.unwrap();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        c.write_all(format!("{init}\n").as_bytes()).await.unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::io::BufReader::new(&mut c).read_line(&mut line),
        )
        .await
        .expect("the later session answers")
        .unwrap();
        assert!(line.contains("\"result\""), "unexpected reply: {line}");

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        task.abort();
        let out = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(!out.contains("WARN"), "a warning was logged: {out}");
    }

    /// Call `suggest_note` on a turn's memory socket and return the text it answers with.
    #[cfg(unix)]
    async fn suggest_over_socket(sock: &Path) -> String {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let c = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r, mut w) = c.into_split();
        let mut lines = tokio::io::BufReader::new(r).lines();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"suggest_note","arguments":{"text":"I run on Fridays"}}}"#;
        for m in [init, ready, call] {
            w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
        }
        loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .expect("the server answers")
                .unwrap()
                .expect("the connection stays open");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == 2 {
                return v["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
            }
        }
    }

    /// A daemon given its paired side serves `suggest_note` as a paired agent (it gets as far as asking for Keyring's
    /// introduction, which this config lacks); an unpaired one is still refused with "not paired".
    #[cfg(unix)]
    #[tokio::test]
    async fn a_paired_daemon_turn_is_a_paired_agent_and_an_unpaired_one_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.json");
        let lazy = Arc::new(LazyStore::new(&config));
        let side = Arc::new(ConnectSide {
            config_path: config.clone(),
            outbox: Arc::new(std::sync::Mutex::new(
                crate::connect::mediator::Outbox::new(),
            )),
            host_claim: Default::default(),
        });
        for (name, side) in [("paired.sock", Some(side)), ("unpaired.sock", None)] {
            let sock = d.path().join(name);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let task = tokio::spawn(serve_socket(listener, lazy.clone(), side.clone()));
            let said = suggest_over_socket(&sock).await;
            task.abort();
            if side.is_some() {
                assert!(said.contains("has not introduced"), "{said}");
                assert!(!said.contains("not paired"), "{said}");
            } else {
                assert!(said.contains("not paired with a Keyring app"), "{said}");
            }
        }
    }

    /// The daemon-turn server of a paired agent has the paired side's other effects too: the rooms Keyring offered
    /// are read, and the memory Keyring chose as the default is the one used. Unpaired, neither applies.
    #[tokio::test]
    async fn a_paired_daemon_turn_reads_offered_rooms_and_the_chosen_default() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.json");
        let chat = "did:key:z6MkChat";
        std::fs::write(
            crate::connect::owner::introduction_path(&config),
            json!({"id":"i1","issuedAt":"2026-12-06T00:00:00Z","chatDid":chat,
                   "ownerPersonaDid":"did:key:z6MkOwner","mediatorDid":"did:key:z6MkMed",
                   "vtaDid":"did:key:z6MkVta"})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            crate::connect::room_offer::registry_path(&config),
            json!({"version":1,"rooms":{"r1":{"roomId":"r1","hostDid":"did:key:z6MkHost",
                   "tier":"open","issuedAt":"2026-12-06T00:00:00Z","offerId":"o1","offeredBy":chat}},
                   "withdrawn":{}})
            .to_string(),
        )
        .unwrap();
        std::fs::write(
            d.path().join("connect-settings.json"),
            json!({"answersOthers":false,"locale":"en","defaultMemory":"mem-2"}).to_string(),
        )
        .unwrap();
        let lazy = Arc::new(LazyStore::new(&config));
        let side = Arc::new(ConnectSide {
            config_path: config.clone(),
            outbox: Arc::new(std::sync::Mutex::new(
                crate::connect::mediator::Outbox::new(),
            )),
            host_claim: Default::default(),
        });
        let paired = memory_server(lazy.clone(), Some(side));
        assert!(paired.offered_room_parts().await.is_some());
        assert_eq!(paired.preferred_default().as_deref(), Some("mem-2"));
        let unpaired = memory_server(lazy, None);
        assert!(unpaired.offered_room_parts().await.is_none());
        assert_eq!(unpaired.preferred_default(), None);
    }

    /// The tool names a memory socket lists.
    #[cfg(unix)]
    async fn tools_over_socket(sock: &Path) -> Vec<String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let c = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r, mut w) = c.into_split();
        let mut lines = tokio::io::BufReader::new(r).lines();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
        for m in [init, ready, list] {
            w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
        }
        loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .expect("the server answers")
                .unwrap()
                .expect("the connection stays open");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == 2 {
                return v["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["name"].as_str().unwrap().to_string())
                    .collect();
            }
        }
    }

    /// A paired daemon's turn lists `suggest_note` but not `reply` or `inbox` (the daemon sends the answer and reads
    /// the inbox itself); the plugin's own `serve` still lists all three.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_turn_hides_reply_and_inbox_but_serve_lists_them() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.json");
        let lazy = Arc::new(LazyStore::new(&config));
        let side = Arc::new(ConnectSide {
            config_path: config.clone(),
            outbox: Arc::new(std::sync::Mutex::new(
                crate::connect::mediator::Outbox::new(),
            )),
            host_claim: Default::default(),
        });
        let sock = d.path().join("t.sock");
        let task = tokio::spawn(serve_socket(
            tokio::net::UnixListener::bind(&sock).unwrap(),
            lazy.clone(),
            Some(side.clone()),
        ));
        let turn = tools_over_socket(&sock).await;
        task.abort();
        assert!(turn.iter().any(|t| t == "suggest_note"), "{turn:?}");
        assert!(turn.iter().any(|t| t == "memory_recall"), "{turn:?}");
        assert!(
            !turn.iter().any(|t| t == "reply" || t == "inbox"),
            "{turn:?}"
        );

        // `serve`'s wiring: the paired side without the hiding.
        let serve = MemoryMcp::new(lazy).with_connect(side).without_channel();
        let names: Vec<String> = serve
            .routes()
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        for t in ["suggest_note", "reply", "inbox"] {
            assert!(names.iter().any(|n| n == t), "{t} missing: {names:?}");
        }
    }

    /// Send one `tools/call` on a memory socket and return the whole JSON-RPC response to it.
    #[cfg(unix)]
    async fn call_over_socket(sock: &Path, name: &str, arguments: Value) -> Value {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let c = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r, mut w) = c.into_split();
        let mut lines = tokio::io::BufReader::new(r).lines();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":arguments}});
        for m in [init.to_string(), ready.to_string(), call.to_string()] {
            w.write_all(format!("{m}\n").as_bytes()).await.unwrap();
        }
        loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .expect("the server answers")
                .unwrap()
                .expect("the connection stays open");
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["id"] == 2 {
                return v;
            }
        }
    }

    /// Serve one `mcp` on a fresh socket at `sock` (each connection a session), as `serve_socket` does.
    #[cfg(unix)]
    fn serve_on(sock: &Path, mcp: MemoryMcp) -> tokio::task::JoinHandle<()> {
        use rmcp::ServiceExt;
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    continue;
                };
                let mcp = mcp.clone();
                tokio::spawn(async move {
                    if let Ok(service) = mcp.serve(stream.into_split()).await {
                        let _ = service.waiting().await;
                    }
                });
            }
        })
    }

    /// The daemon's own entry point serves its turns as a paired agent's: `suggest_note` gets as far as asking for
    /// Keyring's introduction (never "not paired"), and `reply` and `inbox` are not listed. `daemon` calls this
    /// function, so a change that served the turn unpaired fails here.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_daemons_turn_socket_is_a_paired_agents_with_the_chat_tools_hidden() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.json");
        let lazy = Arc::new(LazyStore::new(&config));
        let outbox = Arc::new(std::sync::Mutex::new(
            crate::connect::mediator::Outbox::new(),
        ));
        let sock = d.path().join("daemon.sock");
        let task = tokio::spawn(serve_daemon_socket(
            tokio::net::UnixListener::bind(&sock).unwrap(),
            lazy,
            config.clone(),
            outbox,
        ));
        let said = suggest_over_socket(&sock).await;
        let tools = tools_over_socket(&sock).await;
        task.abort();
        assert!(said.contains("has not introduced"), "{said}");
        assert!(!said.contains("not paired"), "{said}");
        assert!(tools.iter().any(|t| t == "suggest_note"), "{tools:?}");
        assert!(
            !tools.iter().any(|t| t == "reply" || t == "inbox"),
            "{tools:?}"
        );
    }

    /// A turn that calls `reply` or `inbox` anyway, though neither is listed, is refused: the call is routed through
    /// the same tool list. Control: `serve`'s wiring of the same paired side takes both calls to their tools.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_turn_that_calls_a_hidden_chat_tool_is_refused_and_serve_routes_it() {
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config.json");
        let lazy = Arc::new(LazyStore::new(&config));
        let outbox = Arc::new(std::sync::Mutex::new(
            crate::connect::mediator::Outbox::new(),
        ));
        let turn_sock = d.path().join("turn.sock");
        let turn = tokio::spawn(serve_daemon_socket(
            tokio::net::UnixListener::bind(&turn_sock).unwrap(),
            lazy.clone(),
            config.clone(),
            outbox.clone(),
        ));
        let serve_sock = d.path().join("serve.sock");
        let serve = serve_on(
            &serve_sock,
            MemoryMcp::new(lazy)
                .with_connect(daemon_side(&config, outbox))
                .without_channel(),
        );
        for (name, args) in [("reply", json!({"text": "hello"})), ("inbox", json!({}))] {
            let refused = call_over_socket(&turn_sock, name, args.clone()).await;
            assert_eq!(
                refused["error"]["message"], "tool not found",
                "{name} on a daemon turn: {refused}"
            );
            assert!(refused.get("result").is_none(), "{refused}");
            let routed = call_over_socket(&serve_sock, name, args).await;
            assert_ne!(
                routed["error"]["message"], "tool not found",
                "{name} under serve: {routed}"
            );
            // It reached the tool: `reply` stops at the missing introduction, `inbox` answers.
            if name == "reply" {
                let said = routed["error"]["message"].as_str().unwrap_or_default();
                assert!(said.contains("has not introduced"), "{routed}");
            } else {
                assert!(routed.get("result").is_some(), "{routed}");
            }
        }
        turn.abort();
        serve.abort();
    }
}
