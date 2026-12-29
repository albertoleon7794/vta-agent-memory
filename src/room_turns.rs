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
/// At most this many turns start in any [`TURN_WINDOW`], counted across restarts (every turn bills the account the room
/// session signs in with). Past it, mentions wait in the room inbox, not dropped, and are answered once the oldest
/// turn of the window ages out. [`TURNS_PER_HOUR_ENV`] changes it.
pub const MAX_TURNS_PER_HOUR: usize = 12;
/// The environment variable that sets the cap for `serve`: a whole number of 1 or more.
pub const TURNS_PER_HOUR_ENV: &str = "VTA_AGENT_MEMORY_ROOM_TURNS_PER_HOUR";
/// The rolling window the cap counts in.
pub const TURN_WINDOW: Duration = Duration::from_secs(60 * 60);

/// The cap `serve` uses: [`TURNS_PER_HOUR_ENV`] when it is a whole number of 1 or more, else [`MAX_TURNS_PER_HOUR`].
pub fn turns_per_hour(value: Option<&str>) -> usize {
    match value.map(str::trim).map(str::parse::<usize>) {
        Some(Ok(n)) if n >= 1 => n,
        Some(_) => {
            tracing::warn!(
                "{TURNS_PER_HOUR_ENV} is not a whole number of 1 or more; using {MAX_TURNS_PER_HOUR} room turns an hour"
            );
            MAX_TURNS_PER_HOUR
        }
        None => MAX_TURNS_PER_HOUR,
    }
}

/// When each turn of the current window started (milliseconds since the epoch), kept beside the configuration so a
/// restart does not reset the count. Owner-only.
pub fn turn_starts_path(config_path: &Path) -> PathBuf {
    crate::room_server::room_session_dir(config_path).join("turn-starts.json")
}

fn epoch_ms(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The starts still inside `window` at `now_ms`. An unreadable record counts as full, so a damaged file never lifts the
/// cap: it is rewritten by the next turn that starts once the window has passed since the file was last written.
pub fn turn_starts(config_path: &Path, now_ms: i64, window: Duration) -> Vec<i64> {
    let since = now_ms - window.as_millis() as i64;
    let path = turn_starts_path(config_path);
    let all = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Ok(text) if serde_json::from_str::<Vec<i64>>(&text).is_ok() => {
            serde_json::from_str::<Vec<i64>>(&text).unwrap_or_default()
        }
        // Unreadable: full, as of when it was last written, so the cap holds until that has aged out of the window.
        _ => {
            let written = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .map(epoch_ms)
                .unwrap_or(now_ms);
            vec![written; FULL]
        }
    };
    all.into_iter().filter(|t| *t > since).collect()
}

/// More starts than any cap, standing for "full" in an unreadable record.
const FULL: usize = 4096;

fn record_turn_start(config_path: &Path, now_ms: i64, window: Duration) -> anyhow::Result<()> {
    let mut starts = turn_starts(config_path, now_ms, window);
    starts.retain(|t| *t <= now_ms);
    starts.push(now_ms);
    if let Some(dir) = turn_starts_path(config_path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::config::write_owner_only(
        &turn_starts_path(config_path),
        &serde_json::to_string(&starts)?,
    )
}

/// When the next turn may start, in milliseconds since the epoch: `None` when one may start now.
pub fn next_turn_allowed(starts: &[i64], cap: usize, window: Duration) -> Option<i64> {
    if starts.len() < cap {
        return None;
    }
    let mut sorted = starts.to_vec();
    sorted.sort_unstable();
    // The turn that must age out for one more to fit.
    Some(sorted[sorted.len() - cap] + window.as_millis() as i64)
}

/// A lock file in the room session's folder, held by one process at a time: [`SessionLock::INTERACTIVE`]
/// (`session.lock`), held by `vta-agent-memory room-session` while its Claude Code runs, and [`SessionLock::TURNS`]
/// (`turns.lock`), held by the one `serve` that runs headless turns, so two windows of the owner's session never both
/// start them.
pub struct SessionLock(#[allow(dead_code)] std::fs::File);

impl SessionLock {
    pub const INTERACTIVE: &'static str = "session.lock";
    pub const TURNS: &'static str = "turns.lock";
    /// Held for each turn's whole run by the runner, and for its whole run by the interactive room session, so the
    /// two never read the room inbox (one cursor) at the same time, whichever starts first.
    pub const TURN_RUNNING: &'static str = "turn-running.lock";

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
    /// At most this many turns start in any `window` ([`MAX_TURNS_PER_HOUR`] in an hour for `serve`).
    pub per_window: usize,
    pub window: Duration,
}

struct Running {
    child: Child,
    started: Instant,
    /// The first waiting line when it started: still first when it ends means it did not answer.
    first: u64,
    /// Held for the turn's run: an interactive room session waits for it.
    _running: SessionLock,
}

/// End `child` and everything it started: the turn runs in its own process group (its room server among it), and the
/// whole group is killed, then the child is reaped.
fn kill_turn(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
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
    // Whether the cap is holding mentions now, so its log line is written once per pause.
    let mut capped = false;
    while !stop.load(Ordering::SeqCst) {
        if let Some(r) = running.as_mut() {
            let ended = match r.child.try_wait() {
                Ok(Some(status)) => Some(format!("exit {}", status.code().unwrap_or(-1))),
                Ok(None) if r.started.elapsed() >= runner.timeout => {
                    kill_turn(&mut r.child);
                    Some(format!("killed after {} s", runner.timeout.as_secs()))
                }
                // An interactive room session started meanwhile: it reads the inbox, so the turn ends now. Not a
                // failure: the session answers what is waiting.
                Ok(None) if SessionLock::interactive_running(&runner.config_path) => {
                    kill_turn(&mut r.child);
                    running = None;
                    tracing::debug!(
                        "an interactive room session started; the background turn was ended"
                    );
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                Ok(None) => None,
                Err(e) => Some(format!("could not be watched: {e}")),
            };
            if let Some(how) = ended {
                let first = r.first;
                running = None;
                // A turn that ended cleanly read what it was shown: the cursor passes it. One killed or failed passes
                // only the lines its replies answered (`room_server::advance_past_answered`), so the rest are shown again.
                if how == "exit 0" {
                    pass_what_was_read(&runner.config_path);
                }
                let still = first_waiting(&runner.config_path) == Some(first);
                // A line shown to the turn and still first after it: one more try for that line. After
                // [`LINE_TRIES`] it is passed over, so one line that ends every turn cannot use up the cap. A turn
                // that never read it (not signed in, say) does not count against it.
                let shown =
                    crate::room_server::turn_seen(&runner.config_path).is_some_and(|s| s >= first);
                if !still {
                    clear_line_tries(&runner.config_path);
                    failing = false;
                } else if shown && note_failed_try(&runner.config_path, first) >= LINE_TRIES {
                    skip_line(&runner.config_path, first);
                    failing = false;
                } else {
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
        {
            let now_ms = epoch_ms(std::time::SystemTime::now());
            let starts = turn_starts(&runner.config_path, now_ms, runner.window);
            match next_turn_allowed(&starts, runner.per_window, runner.window) {
                Some(at) => {
                    // At the cap: the mentions stay in the room inbox and are answered once the window frees.
                    if !capped {
                        let when = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(at)
                            .map(|t| t.format("%H:%M UTC").to_string())
                            .unwrap_or_default();
                        tracing::warn!(
                            "room turn limit reached ({} in {} min); mentions wait until {when}",
                            runner.per_window,
                            runner.window.as_secs() / 60
                        );
                    }
                    capped = true;
                }
                None => {
                    capped = false;
                    // The turn-running lock first, then the interactive session's: a session that took its lock
                    // after this check waits for this turn, or ends it ([`SessionLock::TURN_RUNNING`]).
                    if let Ok(Some(lock)) =
                        SessionLock::try_acquire(&runner.config_path, SessionLock::TURN_RUNNING)
                        && !SessionLock::interactive_running(&runner.config_path)
                    {
                        // Counted before it runs: a turn whose start cannot be recorded is not started, so the cap
                        // never misses a billed turn.
                        let started = record_turn_start(&runner.config_path, now_ms, runner.window)
                            .map_err(|e| e.context("its start could not be recorded"))
                            .and_then(|()| {
                                // What this turn reads is marked afresh: none yet.
                                let seen = crate::room_server::turn_seen_path(&runner.config_path);
                                match std::fs::remove_file(&seen) {
                                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                        Err(e.into())
                                    }
                                    _ => start_turn(runner, host_env()),
                                }
                            });
                        match started {
                            Ok(child) => {
                                running = Some(Running {
                                    child,
                                    started: Instant::now(),
                                    first,
                                    _running: lock,
                                })
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "a room turn could not be started");
                                paused_until = Some(Instant::now() + runner.backoff);
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if let Some(mut r) = running {
        kill_turn(&mut r.child);
    }
}

/// After a turn that ended cleanly: the room inbox's cursor passes the last line its `room_inbox` showed.
fn pass_what_was_read(config_path: &Path) {
    if let Some(seq) = crate::room_server::turn_seen(config_path)
        && let Err(e) = crate::connect::inbox::advance_cursor(&Paths::room_beside(config_path), seq)
    {
        tracing::warn!(error = %e, "the room inbox could not be moved past a turn's reading");
    }
}

/// How many turns may end without passing a line they were shown before that line is passed over.
pub const LINE_TRIES: u32 = 3;

fn line_tries_path(config_path: &Path) -> PathBuf {
    crate::room_server::room_session_dir(config_path).join("line-tries.json")
}

/// One more turn that was shown line `seq` and did not pass it: the count for that line (a different line starts
/// again at 1). Kept beside the configuration, so a restart does not reset it.
fn note_failed_try(config_path: &Path, seq: u64) -> u32 {
    let kept = std::fs::read_to_string(line_tries_path(config_path))
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    let before = kept
        .filter(|v| v.get("seq").and_then(serde_json::Value::as_u64) == Some(seq))
        .and_then(|v| v.get("tries").and_then(serde_json::Value::as_u64))
        .unwrap_or(0) as u32;
    let tries = before + 1;
    if let Err(e) = crate::config::write_owner_only(
        &line_tries_path(config_path),
        &serde_json::json!({ "seq": seq, "tries": tries }).to_string(),
    ) {
        tracing::warn!(error = %e, "a room line's tries could not be kept");
    }
    tries
}

fn clear_line_tries(config_path: &Path) {
    let _ = std::fs::remove_file(line_tries_path(config_path));
}

/// The log line for a line passed over: its room and its number only, never what it says.
pub fn skip_message(room_id: &str, seq: u64) -> String {
    format!(
        "a room line was skipped after {LINE_TRIES} turns did not answer it: room {room_id}, line {seq}; it is not answered"
    )
}

/// Pass over line `seq` after [`LINE_TRIES`] turns ended on it, and say so once.
fn skip_line(config_path: &Path, seq: u64) {
    let paths = Paths::room_beside(config_path);
    let room = crate::connect::inbox::read_events(&paths.inbox)
        .ok()
        .and_then(|all| all.into_iter().find(|e| e.seq == seq))
        .and_then(|e| e.payload)
        .and_then(|p| {
            p.get("roomId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    match crate::connect::inbox::advance_cursor(&paths, seq) {
        Ok(()) => tracing::warn!("{}", skip_message(&room, seq)),
        Err(e) => tracing::warn!(error = %e, "a room line could not be passed over"),
    }
    clear_line_tries(config_path);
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
    // Its own process group, so a kill at the timeout ends the room server it started too ([`kill_turn`]).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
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
        let runs = dir.join("runs");
        let script = dir.join("fake-claude");
        // Run once before the test (`--warm` exits before counting); see `write_script` for why.
        crate::test_script::write_script(
            &script,
            &format!(
                "#!/bin/sh\n[ \"$1\" = --warm ] && exit 0\necho run >> '{}'\n{body}\n",
                runs.display()
            ),
            &["--warm"],
        );
        (script, runs)
    }

    /// A body that answers: it moves the room inbox's cursor to its last line (the lines are numbered from 1), as
    /// `room_inbox` does.
    fn answers(config: &Path) -> String {
        let paths = Paths::room_beside(config);
        format!(
            "n=$(wc -l < '{}' | tr -d ' '); printf '{{\"seq\": %s}}' \"$n\" > '{}'",
            paths.inbox.display(),
            paths.cursor.display()
        )
    }

    /// Another owner's mention in the room inbox, the `n`th.
    fn mention(config: &Path, n: u64) {
        crate::connect::inbox::keep_room_mention(
            config,
            "did:webvh:QmRoom:rooms.example",
            &format!("m{n}"),
            n,
            "did:key:z6MkOwner",
            "did:key:z6MkChat",
            "@notes-helper-7f3k another question",
            chrono::Utc::now(),
        )
        .unwrap();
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
            per_window: 1000,
            window: TURN_WINDOW,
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

    /// Run the runner for `d` while a mention is added every 300 ms (from the second on).
    async fn run_with_mentions(runner: &TurnRunner, d: Duration, from: u64) -> u64 {
        let stop = AtomicBool::new(false);
        let mut n = from;
        tokio::join!(
            keep_turns(
                runner,
                || vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
                &stop
            ),
            async {
                let end = Instant::now() + d;
                while Instant::now() < end {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    n += 1;
                    mention(&runner.config_path, n);
                }
                stop.store(true, Ordering::SeqCst);
            }
        );
        n
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn at_the_cap_mentions_wait_and_are_answered_once_the_window_frees_even_after_a_restart()
    {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        let mut capped = runner(
            &program,
            &config,
            Duration::from_secs(10),
            Duration::from_secs(60),
        );
        capped.per_window = 2;
        // The runner looks once a second and ends on the tick after `stop`: a 5 s window keeps each phase below on its
        // side of it.
        capped.window = Duration::from_secs(5);
        // A member mentioning every 300 ms: two turns, then none.
        let n = run_with_mentions(&capped, Duration::from_millis(2500), 1).await;
        assert_eq!(runs(&count), 2, "the cap");
        assert!(
            first_waiting(&config).is_some(),
            "the rest wait in the inbox, not dropped"
        );
        assert_eq!(
            turn_starts(
                &config,
                epoch_ms(std::time::SystemTime::now()),
                Duration::from_secs(60)
            )
            .len(),
            2
        );
        // A restart does not reset the count.
        run_for(&capped, Duration::from_millis(400)).await;
        assert_eq!(runs(&count), 2, "still capped after a restart");
        // Once the oldest turn ages out, the waiting mentions are answered.
        run_for(&capped, Duration::from_millis(3000)).await;
        assert!(runs(&count) >= 3, "{}", runs(&count));
        assert_eq!(first_waiting(&config), None, "answered, up to mention {n}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_without_the_cap_every_waiting_mention_gets_a_turn() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        let mut open = runner(
            &program,
            &config,
            Duration::from_secs(10),
            Duration::from_secs(60),
        );
        open.window = Duration::from_secs(3);
        run_with_mentions(&open, Duration::from_millis(2500), 1).await;
        assert!(runs(&count) >= 3, "{}", runs(&count));
    }

    #[test]
    fn the_next_turn_waits_for_the_oldest_of_the_window_to_age_out() {
        let w = Duration::from_secs(3600);
        assert_eq!(next_turn_allowed(&[1_000, 2_000], 3, w), None);
        assert_eq!(
            next_turn_allowed(&[2_000, 1_000, 3_000], 3, w),
            Some(1_000 + 3_600_000)
        );
        // A lower cap than the record holds (it was lowered): the one that must age out for one more to fit.
        assert_eq!(
            next_turn_allowed(&[1_000, 2_000, 3_000], 2, w),
            Some(2_000 + 3_600_000)
        );
    }

    #[test]
    fn the_cap_is_twelve_an_hour_unless_set_to_a_whole_number() {
        assert_eq!(turns_per_hour(None), 12);
        assert_eq!(turns_per_hour(Some("4")), 4);
        assert_eq!(turns_per_hour(Some(" 30 ")), 30);
        for bad in ["0", "-1", "many", ""] {
            assert_eq!(turns_per_hour(Some(bad)), MAX_TURNS_PER_HOUR, "{bad:?}");
        }
    }

    #[test]
    fn an_unreadable_record_holds_the_cap_for_one_window_only() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        std::fs::create_dir_all(turn_starts_path(&config).parent().unwrap()).unwrap();
        std::fs::write(turn_starts_path(&config), "not json").unwrap();
        let now = epoch_ms(std::time::SystemTime::now());
        let w = Duration::from_secs(3600);
        assert!(
            next_turn_allowed(&turn_starts(&config, now, w), 12, w).is_some(),
            "held"
        );
        assert!(
            turn_starts(&config, now + 3_600_000 + 5_000, w).is_empty(),
            "and free once a window has passed since it was written"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_turn_holds_the_turn_running_lock_for_its_whole_run() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, _count) = fake(dir.path(), "sleep 20");
        let r = runner(
            &program,
            &config,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        assert!(
            SessionLock::try_acquire(&config, SessionLock::TURN_RUNNING)
                .unwrap()
                .is_some()
        );
        let stop = AtomicBool::new(false);
        tokio::join!(
            keep_turns(
                &r,
                || vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
                &stop
            ),
            async {
                // Once the turn has started, a room session starting now would wait. Looked at until it is held
                // rather than after a fixed pause: a loaded machine may take longer to start the turn.
                assert!(
                    lock_becomes(&config, false, Duration::from_secs(10)).await,
                    "held while the turn runs"
                );
                stop.store(true, Ordering::SeqCst);
            }
        );
        // Free once it ends. Looked at for a few seconds: a process another test forks at that moment holds a copy of
        // the lock's descriptor until it executes its program, which closes it.
        assert!(
            lock_becomes(&config, true, Duration::from_secs(5)).await,
            "free once it ends"
        );
    }

    /// Whether the turn-running lock beside `config` comes to be `free` (or held) within `within`, looked at every
    /// 50 ms.
    #[cfg(unix)]
    async fn lock_becomes(config: &Path, free: bool, within: Duration) -> bool {
        let until = Instant::now() + within;
        loop {
            let is_free = SessionLock::try_acquire(config, SessionLock::TURN_RUNNING)
                .unwrap()
                .is_some();
            if is_free == free {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_interactive_session_that_starts_mid_turn_ends_the_turn() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let marker = dir.path().join("finished");
        let (program, count) = fake(
            dir.path(),
            &format!("sleep 20; touch '{}'", marker.display()),
        );
        let r = runner(
            &program,
            &config,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let stop = AtomicBool::new(false);
        tokio::join!(
            keep_turns(
                &r,
                || vec![("PATH".into(), std::env::var_os("PATH").unwrap_or_default())],
                &stop
            ),
            async {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let _session = SessionLock::try_acquire(&config, SessionLock::INTERACTIVE)
                    .unwrap()
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(2000)).await;
                // Ended, so the session's wait for the turn-running lock is over.
                assert!(
                    SessionLock::try_acquire(&config, SessionLock::TURN_RUNNING)
                        .unwrap()
                        .is_some()
                );
                tokio::time::sleep(Duration::from_millis(1500)).await;
                assert_eq!(
                    runs(&count),
                    1,
                    "and no new turn starts while the session runs"
                );
                stop.store(true, Ordering::SeqCst);
            }
        );
        assert!(!marker.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_turn_killed_at_its_timeout_leaves_no_child_behind() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let pid_file = dir.path().join("child.pid");
        // A child of the turn, as its room server is.
        let (program, _count) = fake(
            dir.path(),
            &format!("sleep 30 & echo $! > '{}'; wait", pid_file.display()),
        );
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(1),
                Duration::from_secs(60),
            ),
            Duration::from_millis(3000),
        )
        .await;
        let pid = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .to_string();
        let mut alive = true;
        for _ in 0..20 {
            alive = std::process::Command::new("kill")
                .args(["-0", &pid])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success();
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!alive, "the turn's child {pid} outlived the timeout");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_turn_whose_start_cannot_be_recorded_is_not_started() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        let (program, count) = fake(dir.path(), &answers(&config));
        let record = turn_starts_path(&config);
        std::fs::create_dir_all(record.parent().unwrap()).unwrap();
        std::fs::write(&record, "[]").unwrap();
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o400)).unwrap();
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
        assert_eq!(runs(&count), 0, "never a billed turn the cap did not count");
        assert!(first_waiting(&config).is_some());
        // CONTROL: once it can be written, the turn runs.
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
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
        assert_eq!(runs(&count), 1);
    }

    /// A body that reads like `room_inbox` in a turn: it marks every waiting line as shown, and answers none.
    fn reads(config: &Path) -> String {
        let paths = Paths::room_beside(config);
        format!(
            "n=$(wc -l < '{}' | tr -d ' '); printf '{{\"seq\": %s}}' \"$n\" > '{}'",
            paths.inbox.display(),
            crate::room_server::turn_seen_path(config).display()
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_turn_that_ends_cleanly_passes_what_it_read() {
        let dir = tempfile::tempdir().unwrap();
        // Ended with a failure after reading: what it read is shown again.
        let config = waiting(dir.path());
        let (program, _) = fake(dir.path(), &format!("{}; exit 1", reads(&config)));
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(1500),
        )
        .await;
        assert!(
            first_waiting(&config).is_some(),
            "a failed turn's reading is not passed"
        );
        // Killed at its timeout after reading: the same.
        let other = tempfile::tempdir().unwrap();
        let config = waiting(other.path());
        let (program, _) = fake(other.path(), &format!("{}; sleep 20", reads(&config)));
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(1),
                Duration::from_secs(60),
            ),
            Duration::from_millis(3000),
        )
        .await;
        assert!(
            first_waiting(&config).is_some(),
            "a killed turn loses no mention it read"
        );
        // CONTROL: ended cleanly after reading, with nothing to answer: passed.
        let clean = tempfile::tempdir().unwrap();
        let config = waiting(clean.path());
        let (program, _) = fake(clean.path(), &reads(&config));
        run_for(
            &runner(
                &program,
                &config,
                Duration::from_secs(10),
                Duration::from_secs(60),
            ),
            Duration::from_millis(1500),
        )
        .await;
        assert_eq!(first_waiting(&config), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_line_that_ends_every_turn_it_is_shown_to_is_passed_over_after_three() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        mention(&config, 2);
        // Each turn reads the waiting lines and then fails.
        let (program, count) = fake(dir.path(), &format!("{}; exit 1", reads(&config)));
        run_for(
            &runner(&program, &config, Duration::from_secs(10), Duration::ZERO),
            Duration::from_millis(5500),
        )
        .await;
        // Three turns on line 1, then it is passed over, and line 2 is tried.
        assert!(runs(&count) >= 4, "{}", runs(&count));
        assert_eq!(
            first_waiting(&config),
            Some(2),
            "line 1 passed over, line 2 waiting"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_a_turn_that_never_reads_the_line_does_not_count_against_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = waiting(dir.path());
        // Not signed in: it fails before reading anything.
        let (program, count) = fake(dir.path(), "echo 'Not logged in'; exit 1");
        run_for(
            &runner(&program, &config, Duration::from_secs(10), Duration::ZERO),
            Duration::from_millis(5500),
        )
        .await;
        assert!(runs(&count) >= 4, "{}", runs(&count));
        assert_eq!(
            first_waiting(&config),
            Some(1),
            "never passed over: it was never shown"
        );
    }

    #[test]
    fn the_skip_log_line_names_the_room_and_line_and_not_what_it_says() {
        let line = skip_message("did:webvh:QmRoom:rooms.example", 7);
        assert!(
            line.contains("did:webvh:QmRoom:rooms.example") && line.contains("line 7"),
            "{line}"
        );
        assert!(!line.contains("question"), "{line}");
    }
}
