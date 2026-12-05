//! Headless room turns (Alberto, 2026-12-05): the owner's `serve` answers room mentions in the background, one
//! `claude -p` turn at a time ([`crate::room_server::room_turn_command_with`]), so no second terminal is needed. The
//! interactive `vta-agent-memory room-session` stays available; while it runs, it holds [`SessionLock`] and no turn is
//! started, so the two never read the room inbox at once.
//!
//! A turn starts when the room inbox has a line the room session would be shown, no turn is running, and the last turn
//! did not fail. It runs until it exits or [`TurnRunner::timeout`] (then it is killed). A turn that ends with the same
//! first line still pending did not answer (not signed in, a model error): no turn runs again for
//! [`TurnRunner::backoff`], and its reason is logged once per run of failures, never every pass.
//!
//! Turns bill to the account the room session signs in with: its own stored login, or the owner's when they chose to
//! share it ([`crate::room_server::sharing_login`]).

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use crate::connect::inbox::{Paths, room_line_shown};

/// How long a turn may run before it is killed.
pub const TURN_TIMEOUT: Duration = Duration::from_secs(180);
/// How long no turn runs after one that did not answer.
pub const TURN_BACKOFF: Duration = Duration::from_secs(5 * 60);

/// A lock file in the room session's folder, held by one process at a time: [`SessionLock::INTERACTIVE`]
/// (`session.lock`), held by `vta-agent-memory room-session` while its Claude Code runs, and [`SessionLock::TURNS`]
/// (`turns.lock`), held by the one `serve` that runs headless turns, so two windows of the owner's session never both
/// start them.
pub struct SessionLock(#[allow(dead_code)] std::fs::File);

impl SessionLock {
    pub const INTERACTIVE: &'static str = "session.lock";
    pub const TURNS: &'static str = "turns.lock";

    fn open(config_path: &Path, name: &str) -> anyhow::Result<std::fs::File> {
        let path = crate::room_server::room_session_dir(config_path).join(name);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        Ok(options.open(path)?)
    }

    /// The lock `name`, if no other process holds it.
    pub fn try_acquire(config_path: &Path, name: &str) -> anyhow::Result<Option<Self>> {
        let file = Self::open(config_path, name)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
    }

    /// Whether an interactive room session holds its lock now. A lock that can't be read counts as held: no turn is
    /// started beside a session that may be running.
    pub fn interactive_running(config_path: &Path) -> bool {
        match Self::try_acquire(config_path, Self::INTERACTIVE) {
            Ok(Some(_released_at_once)) => false,
            Ok(None) | Err(_) => true,
        }
    }
}

/// The first room-inbox line the room session would be shown, by its sequence number; `None` when none is waiting.
pub fn first_waiting(config_path: &Path) -> Option<u64> {
    let paths = Paths::room_beside(config_path);
    crate::connect::inbox::pending(&paths)
        .ok()?
        .into_iter()
        .find(|e| room_line_shown(e, &paths.settings))
        .map(|e| e.seq)
}

/// What runs a turn: the program (`claude`), this binary for the room server, and how long a turn and a pause last.
pub struct TurnRunner {
    pub program: std::ffi::OsString,
    pub exe: PathBuf,
    pub config_path: PathBuf,
    pub timeout: Duration,
    pub backoff: Duration,
}

struct Running {
    child: Child,
    started: Instant,
    /// The first waiting line when it started: still first when it ends means it did not answer.
    first: u64,
}

/// Run headless room turns until `stop`, looking at least once a second. `host_env` is this process's environment:
/// the turn command keeps only what [`crate::room_server::room_turn_command_with`] passes.
pub async fn keep_turns(
    runner: &TurnRunner,
    host_env: impl Fn() -> Vec<(std::ffi::OsString, std::ffi::OsString)>,
    stop: &std::sync::atomic::AtomicBool,
) {
    use std::sync::atomic::Ordering;
    let mut running: Option<Running> = None;
    // This `serve` runs turns only while it holds the turns lock; another window's `serve` that holds it runs them.
    let mut turns_lock: Option<SessionLock> = None;
    let mut paused_until: Option<Instant> = None;
    let mut failing = false;
    while !stop.load(Ordering::SeqCst) {
        if let Some(r) = running.as_mut() {
            let ended = match r.child.try_wait() {
                Ok(Some(status)) => Some(format!("exit {}", status.code().unwrap_or(-1))),
                Ok(None) if r.started.elapsed() >= runner.timeout => {
                    let _ = r.child.kill();
                    let _ = r.child.wait();
                    Some(format!("killed after {} s", runner.timeout.as_secs()))
                }
                Ok(None) => None,
                Err(e) => Some(format!("could not be watched: {e}")),
            };
            if let Some(how) = ended {
                let first = r.first;
                running = None;
                if first_waiting(&runner.config_path) == Some(first) {
                    paused_until = Some(Instant::now() + runner.backoff);
                    if !failing {
                        // Only a failure's own words: a turn that exited 0 printed a reply, which stays out of the log.
                        let said = if how == "exit 0" {
                            String::new()
                        } else {
                            last_line(&turn_log(&runner.config_path))
                        };
                        tracing::warn!(
                            ended = %how,
                            said = %said,
                            "a room turn did not answer; the next is in {} min. If it says it is not logged in, \
                             run `vta-agent-memory room-session` once and sign in, or `vta-agent-memory room-session \
                             --share-login` to use your own sign-in",
                            runner.backoff.as_secs() / 60
                        );
                    }
                    failing = true;
                } else {
                    failing = false;
                }
            }
        }
        if turns_lock.is_none() {
            turns_lock = SessionLock::try_acquire(&runner.config_path, SessionLock::TURNS)
                .ok()
                .flatten();
        }
        if turns_lock.is_some()
            && running.is_none()
            && paused_until.is_none_or(|t| Instant::now() >= t)
            && let Some(first) = first_waiting(&runner.config_path)
            && !SessionLock::interactive_running(&runner.config_path)
        {
            match start_turn(runner, host_env()) {
                Ok(child) => {
                    running = Some(Running {
                        child,
                        started: Instant::now(),
                        first,
                    })
                }
                Err(e) => {
                    tracing::warn!(error = %e, "a room turn could not be started");
                    paused_until = Some(Instant::now() + runner.backoff);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if let Some(mut r) = running {
        let _ = r.child.kill();
        let _ = r.child.wait();
    }
}

/// The last turn's output, owner-only, replaced by each turn: what Claude Code said, for the log line of a failure.
pub fn turn_log(config_path: &Path) -> PathBuf {
    crate::room_server::room_session_dir(config_path).join("last-turn.log")
}

fn start_turn(
    runner: &TurnRunner,
    host_env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
) -> anyhow::Result<Child> {
    let mut command = crate::room_server::room_turn_command_with(
        &runner.program,
        &runner.exe,
        &runner.config_path,
        host_env,
    )?;
    let log = turn_log(&runner.config_path);
    crate::config::write_owner_only(&log, "")?;
    let out = std::fs::OpenOptions::new().append(true).open(&log)?;
    let err = out.try_clone()?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    Ok(command.spawn()?)
}

/// The last non-empty line of `path`, at most 200 characters; empty when there is none.
fn last_line(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.chars().take(200).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A config with one owner's mention waiting in the room inbox.
    fn waiting(dir: &Path) -> PathBuf {
        let config = dir.join("config.json");
        crate::connect::inbox::keep_room_mention(
            &config,
            "did:webvh:QmRoom:rooms.example",
            "m1",
            1,
            "did:key:z6MkOwner",
            "did:key:z6MkChat",
            "@notes-helper-7f3k a question",
            chrono::Utc::now(),
        )
        .unwrap()
        .unwrap();
        config
    }

    /// A stand-in `claude`: counts its runs in `runs`, then does `body`. Its environment is the turn's (cleared), so
    /// everything it needs is written into it.
    #[cfg(unix)]
    fn fake(dir: &Path, body: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let runs = dir.join("runs");
        let script = dir.join("fake-claude");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n[ \"$1\" = --warm ] && exit 0\necho run >> '{}'\n{body}\n",
                runs.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Run once before the test: macOS checks a new executable on its first run, which under a parallel test load
        // can take longer than a short turn timeout. The tests measure the runner, not that check.
        assert!(
            std::process::Command::new(&script)
                .arg("--warm")
                .status()
                .unwrap()
                .success()
        );
        (script, runs)
    }

    /// A body that answers: it moves the room inbox's cursor past every line, as `room_inbox` does.
    fn answers(config: &Path) -> String {
        format!(
            "printf '{{\"seq\": 999}}' > '{}'",
            Paths::room_beside(config).cursor.display()
        )
    }

    fn runs(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    async fn run_for(runner: &TurnRunner, d: Duration) {
        let stop = AtomicBool::new(false);
        tokio::join!(
            keep_turns(
                runner,
                || vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
                &stop
            ),
            async {
                tokio::time::sleep(d).await;
                stop.store(true, Ordering::SeqCst);
            }
        );
    }

    fn runner(program: &Path, config: &Path, timeout: Duration, backoff: Duration) -> TurnRunner {
        TurnRunner {
            program: program.into(),
            exe: "/opt/x".into(),
            config_path: config.to_path_buf(),
            timeout,
            backoff,
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_waiting_mention_gets_one_turn_and_an_answered_inbox_gets_none() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        assert!(first_waiting(&config).is_some());
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(3500),
        )
        .await;
        assert_eq!(runs(&count), 1, "one turn, and none once nothing waits");
        assert_eq!(first_waiting(&config), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn no_turn_while_an_interactive_room_session_runs() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        let _session = SessionLock::try_acquire(&config, SessionLock::INTERACTIVE)
            .unwrap()
            .unwrap();
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(2500),
        )
        .await;
        assert_eq!(runs(&count), 0, "the interactive session reads the inbox");
        assert!(first_waiting(&config).is_some());
        // CONTROL: the test above, where nothing holds the lock, runs a turn.
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_serve_holding_the_turns_lock_runs_turns() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        let _other_window = SessionLock::try_acquire(&config, SessionLock::TURNS)
            .unwrap()
            .unwrap();
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(2500),
        )
        .await;
        assert_eq!(runs(&count), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_turn_that_does_not_answer_waits_out_the_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), "echo 'Not logged in'; exit 1");
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(4500),
        )
        .await;
        assert_eq!(runs(&count), 1, "not every second");
        assert!(first_waiting(&config).is_some(), "still waiting");
        // CONTROL: with no backoff it would run again at once.
        let (program, count) = fake(dir.path(), "exit 1");
        std::fs::remove_file(&count).ok();
        run_for(
            &runner(&program, &config, Duration::from_secs(10), Duration::ZERO),
            Duration::from_millis(4500),
        )
        .await;
        assert!(runs(&count) >= 2, "{}", runs(&count));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_turn_past_its_timeout_is_killed_and_counts_as_not_answered() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let marker = dir.path().join("finished");
        let (program, count) = fake(
            dir.path(),
            &format!("sleep 20; touch '{}'", marker.display()),
        );
        let started = Instant::now();
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(1),
                Duration::from_secs(60),
            ),
            Duration::from_millis(4000),
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(8));
        assert_eq!(
            runs(&count),
            1,
            "killed, then the backoff; turn log: {:?}",
            std::fs::read_to_string(turn_log(&config)).unwrap_or_default()
        );
        assert!(!marker.exists(), "it did not run to its end");
        // And it is really ended at the timeout: with no pause after it, the next turn starts within the same window.
        let (program, count) = fake(dir.path(), "sleep 20");
        std::fs::remove_file(&count).ok();
        run_for(
            &runner(&program, &config, Duration::from_secs(1), Duration::ZERO),
            Duration::from_millis(4500),
        )
        .await;
        assert!(
            runs(&count) >= 2,
            "killed at the timeout and started again: {}",
            runs(&count)
        );
    }
}
