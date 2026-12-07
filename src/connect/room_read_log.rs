//! The room read log and its report (step R4; keyring-wallet `docs/plans/agent-connect-plan/2026-12-07-bam.md` §4.2,
//! "Read log").
//!
//! Every time the agent is given other members' posts of an offered room, one line is kept in the owner-only
//! `connect-room-reads-log.jsonl` beside the configuration: the room, the read grant it was shown under (absent for the
//! private chat's recall, which reads under no grant), the mention it was shown with (absent for recall), when, and
//! each post as `{ key, version, author }`. **Never the post's words.** Two places write it:
//! - a headless room turn shown a mention with the room's earlier posts ([`crate::channel::peek_turn_views`]);
//! - the private chat's `memory_recall` or `memory_get` that returned posts of a room Keyring offered.
//!
//! The owner's session sends what was logged to the chat that offered the room, batched, as
//! `keyring/agent/room-read-report/1.0` ([`REPORT_TYPE`], payload `entries`), from [`pending`] and [`reported`] as it
//! does mention reports: the report's cursor moves after the message is queued, so a stop in between sends a batch
//! twice (with the same envelope id), never none.
//!
//! The log also answers who wrote a post the agent was shown ([`author_shown`]), which `memory_save` uses to stamp a
//! room record cited as evidence with its author.

use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// The report's message type: sent only; Keyring reads it.
pub const REPORT_TYPE: &str = "keyring/agent/room-read-report/1.0";
/// The most log lines one report carries; more go in the next.
pub const MAX_ENTRIES_PER_REPORT: usize = 50;

/// The log, owner-only, beside the configuration.
pub fn log_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-reads-log.jsonl")
}

fn cursor_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-reads-reported")
}

/// One post the agent was shown: no text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShownRecord {
    pub key: String,
    pub version: u64,
    pub author: String,
}

/// One log line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadLogEntry {
    pub seq: u64,
    /// The `chatDid` that offered the room: the report goes to that pairing only. Not sent in the report.
    pub offered_by: String,
    pub room_id: String,
    /// The read grant the posts were shown under; absent for the private chat's recall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// The mention they were shown with; absent for recall.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mention_key: Option<String>,
    pub shown_at: String,
    pub records: Vec<ShownRecord>,
}

impl ReadLogEntry {
    /// The entry as the report carries it: everything but `seq` and `offeredBy`.
    pub fn report_json(&self) -> Value {
        let mut v = json!({
            "roomId": self.room_id,
            "shownAt": self.shown_at,
            "records": self.records,
        });
        if let Some(g) = &self.grant_id {
            v["grantId"] = json!(g);
        }
        if let Some(m) = &self.mention_key {
            v["mentionKey"] = json!(m);
        }
        v
    }
}

/// What was shown, before it is given a `seq`.
#[derive(Debug, Clone)]
pub struct Shown<'a> {
    pub offered_by: &'a str,
    pub room_id: &'a str,
    pub grant_id: Option<&'a str>,
    pub mention_key: Option<&'a str>,
    pub records: Vec<ShownRecord>,
}

/// Keep one line for `shown`; nothing when it holds no post.
pub fn append(config_path: &Path, shown: Shown<'_>, now: DateTime<Utc>) -> anyhow::Result<()> {
    if shown.records.is_empty() {
        return Ok(());
    }
    super::inbox::append_locked(
        &log_path(config_path),
        |e: &ReadLogEntry| e.seq,
        |seq, _| {
            Some(ReadLogEntry {
                seq,
                offered_by: shown.offered_by.to_string(),
                room_id: shown.room_id.to_string(),
                grant_id: shown.grant_id.map(str::to_string),
                mention_key: shown.mention_key.map(str::to_string),
                shown_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
                records: shown.records,
            })
        },
    )?;
    Ok(())
}

/// [`append`], with a failure logged rather than returned: a read already made is not undone by a log that cannot be
/// written.
pub fn append_or_warn(config_path: &Path, shown: Shown<'_>, now: DateTime<Utc>) {
    if let Err(e) = append(config_path, shown, now) {
        tracing::warn!(error = %e, "the room read log could not be written");
    }
}

fn read_all(config_path: &Path) -> anyhow::Result<Vec<ReadLogEntry>> {
    match std::fs::read_to_string(log_path(config_path)) {
        Ok(raw) => Ok(raw
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<ReadLogEntry>)
            .collect::<Result<Vec<_>, _>>()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// The log lines after the report's cursor, oldest first.
pub fn pending(config_path: &Path) -> anyhow::Result<Vec<ReadLogEntry>> {
    let done: u64 = std::fs::read_to_string(cursor_path(config_path))
        .ok()
        .and_then(|raw| raw.trim().parse().ok())
        .unwrap_or(0);
    Ok(read_all(config_path)?
        .into_iter()
        .filter(|e| e.seq > done)
        .collect())
}

/// Move the report's cursor past line `seq`.
pub fn reported(config_path: &Path, seq: u64) -> anyhow::Result<()> {
    crate::config::write_owner_only(&cursor_path(config_path), &seq.to_string())
}

/// The report payload for `entries` (at most [`MAX_ENTRIES_PER_REPORT`] of them).
pub fn report_payload(entries: &[ReadLogEntry]) -> Map<String, Value> {
    let mut payload = Map::new();
    payload.insert(
        "entries".into(),
        Value::Array(entries.iter().map(ReadLogEntry::report_json).collect()),
    );
    payload
}

/// The author of post `key` of `room_id` as the agent was last shown it, if the log holds it.
pub fn author_shown(config_path: &Path, room_id: &str, key: &str) -> Option<String> {
    read_all(config_path)
        .ok()?
        .into_iter()
        .rev()
        .filter(|e| e.room_id == room_id)
        .find_map(|e| e.records.into_iter().find(|r| r.key == key))
        .map(|r| r.author)
}

/// The posts of host answers (`rooms/records/get/0.3`) as the log keeps them: key, version and author (`createdBy`).
/// An answer without one of them is left out.
pub fn shown_of_answers<'a>(answers: impl IntoIterator<Item = &'a Value>) -> Vec<ShownRecord> {
    answers
        .into_iter()
        .filter_map(|a| {
            Some(ShownRecord {
                key: a.get("key")?.as_str()?.to_string(),
                version: a.get("version")?.as_u64()?,
                author: a
                    .get("createdBy")
                    .or_else(|| a.get("author"))?
                    .as_str()?
                    .to_string(),
            })
        })
        .collect()
}
