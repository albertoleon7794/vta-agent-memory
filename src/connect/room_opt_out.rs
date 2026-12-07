//! Member opt-out records read after the baseline (step R4; keyring-wallet
//! `docs/plans/agent-connect-plan/2026-12-07-bam.md` §4.2 "Member opt-out" and §5.4 "Opt-out").
//!
//! Keyring sends the members who opted out in the room offer (`optedOut`), and a new offer when the list changes. The
//! plugin also honours an opt-out record it reads itself after its baseline (its first poll reads no bodies, so a
//! record written before the agent was added reaches it only through the offer). A member named by either is left out
//! of the room's window and of the private chat's recall ([`with_read`]).
//!
//! **The record** (defined by Keyring's step R6, `roomOptOut.ts` on keyring-wallet#1786): a room record whose
//! `cleartext` is `{ "kind": "agentContextOptOut", "agentContext": "exclude" }` to opt out or `"include"` to opt back
//! in, a new record at each change. The member is the host's `createdBy`. Read by [`AgentContextRecord`]: only records
//! of kind [`OPT_OUT_KIND`] whose `createdBy` is a non-empty string; per member the newest ([`OptOut::is_newer_than`]:
//! host `createdAt` compared as an instant, then the higher `version`, then the greater `key`; no readable `createdAt`
//! is older than any); the member is out unless that record's [`AGENT_CONTEXT_MEMBER`] is exactly `"include"`.
//! Held to Keyring's shared vector `tests/fixtures/agent-connect/room-agent-context-opt-out-1.0.json` (copied
//! unchanged). One check of the plugin's own beyond Keyring's: a record whose current version names an `author` other
//! than its `createdBy` is not read (another member's words under the first author's name). Fallback (same tier): the
//! offer's `optedOut` alone, which Keyring builds from the same reading and keeps current with a new offer.
//!
//! Kept in the owner-only `connect-room-opt-outs.json`, per room with the `chatDid` that offered it, as the newest
//! record read for each member, so a later poll's record is weighed against it: a room offered again by another
//! pairing starts empty. Merged with the offer's list as a union, so an opt-in read here does not undo the offer's
//! list; the next offer from Keyring settles it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::room_events::RoomRecord;
use super::room_offer::OfferedRoom;

/// The opt-out record's kind (Keyring R6).
pub const OPT_OUT_KIND: &str = "agentContextOptOut";
/// The member saying in or out: `"include"` is in, anything else is out.
pub const AGENT_CONTEXT_MEMBER: &str = "agentContext";

/// What one opt-out record says, with its place among the member's records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptOut {
    /// The member it speaks for (the host's `createdBy`).
    pub member: String,
    /// `true` unless the record says exactly `"include"`.
    pub opted_out: bool,
    /// The host's `createdAt` as it came, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    pub version: u64,
    pub key: String,
}

impl OptOut {
    fn instant(&self) -> Option<DateTime<Utc>> {
        DateTime::parse_from_rfc3339(self.created_at.as_deref()?)
            .ok()
            .map(|t| t.with_timezone(&Utc))
    }

    /// Whether this record is newer than `other`: the later host `createdAt` as an instant (none readable is older
    /// than any), then the higher `version`, then the greater `key`.
    pub fn is_newer_than(&self, other: &OptOut) -> bool {
        (self.instant(), self.version, &self.key) > (other.instant(), other.version, &other.key)
    }
}

/// How a room record is read as an opt-out: one place for the record's shape.
pub trait OptOutReader {
    /// `created_at` is the host's `createdAt` for the record, where it gave one.
    fn read(&self, record: &RoomRecord, created_at: Option<&str>) -> Option<OptOut>;
}

/// Keyring's R6 record (see the module notes).
pub struct AgentContextRecord;

impl OptOutReader for AgentContextRecord {
    fn read(&self, record: &RoomRecord, created_at: Option<&str>) -> Option<OptOut> {
        let body: &Map<String, Value> = record.cleartext.as_ref()?;
        if body.get("kind").and_then(Value::as_str) != Some(OPT_OUT_KIND) {
            return None;
        }
        let member = record.created_by.as_deref().filter(|m| !m.is_empty())?;
        if record.author.as_deref().is_some_and(|a| a != member) {
            return None;
        }
        Some(OptOut {
            member: member.to_string(),
            opted_out: body.get(AGENT_CONTEXT_MEMBER).and_then(Value::as_str) != Some("include"),
            created_at: created_at.map(str::to_string),
            version: record.version,
            key: record.key.clone(),
        })
    }
}

/// Fold `said` into `newest`, keeping each member's newest record.
pub fn keep_newest(newest: &mut BTreeMap<String, OptOut>, said: impl IntoIterator<Item = OptOut>) {
    for o in said {
        match newest.get(&o.member) {
            Some(kept) if !o.is_newer_than(kept) => {}
            _ => {
                newest.insert(o.member.clone(), o);
            }
        }
    }
}

/// The members opted out by their newest records, sorted.
pub fn opted_out_of(newest: &BTreeMap<String, OptOut>) -> BTreeSet<String> {
    newest
        .values()
        .filter(|o| o.opted_out)
        .map(|o| o.member.clone())
        .collect()
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kept {
    offered_by: String,
    #[serde(default)]
    newest: BTreeMap<String, OptOut>,
}

fn path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-opt-outs.json")
}

fn load(config_path: &Path) -> BTreeMap<String, Kept> {
    std::fs::read_to_string(path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Read `records` (a poll's, after the baseline; `created` their host `createdAt` by key) for opt-outs in `room`, and
/// keep each member's newest.
pub fn remember<'a>(
    config_path: &Path,
    room: &OfferedRoom,
    records: impl IntoIterator<Item = &'a RoomRecord>,
    created: &BTreeMap<String, String>,
    reader: &impl OptOutReader,
) -> anyhow::Result<()> {
    let said: Vec<OptOut> = records
        .into_iter()
        .filter_map(|r| reader.read(r, created.get(&r.key).map(String::as_str)))
        .collect();
    if said.is_empty() {
        return Ok(());
    }
    let mut all = load(config_path);
    let kept = all.entry(room.room_id.clone()).or_default();
    if kept.offered_by != room.offered_by {
        *kept = Kept {
            offered_by: room.offered_by.clone(),
            newest: BTreeMap::new(),
        };
    }
    keep_newest(&mut kept.newest, said);
    crate::config::write_owner_only(&path(config_path), &serde_json::to_string_pretty(&all)?)
}

/// The members whose opt-out the plugin read itself in `room` (for the pairing that offered it).
pub fn read_in(config_path: &Path, room: &OfferedRoom) -> BTreeSet<String> {
    load(config_path)
        .remove(&room.room_id)
        .filter(|k| k.offered_by == room.offered_by)
        .map(|k| opted_out_of(&k.newest))
        .unwrap_or_default()
}

/// `room` with the opt-outs read here added to the offer's `optedOut`.
pub fn with_read(config_path: &Path, mut room: OfferedRoom) -> OfferedRoom {
    for member in read_in(config_path, &room) {
        if !room.opted_out.contains(&member) {
            room.opted_out.push(member);
        }
    }
    room
}
