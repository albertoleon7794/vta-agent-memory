//! Member opt-out records read after the baseline (step R4; keyring-wallet
//! `docs/plans/agent-connect-plan/2026-12-07-bam.md` §4.2 "Member opt-out" and §5.4 "Opt-out").
//!
//! Keyring sends the members who opted out in the room offer (`optedOut`), and a new offer when the list changes. The
//! plugin also honours an opt-out record it reads itself after its baseline (its first poll reads no bodies, so a
//! record written before the agent was added reaches it only through the offer). A member named by either is left out
//! of the room's window and of the private chat's recall ([`with_read`]).
//!
//! **Assumption:** the plan names the record ("Keep my messages out of agents' context in this room", signed and
//! visible) but not its kind; Keyring's step R6 defines it. Read here as an open body with `kind`
//! [`ASSUMED_KIND`] (`agentContextOptOut`), written by the member it speaks for, and an optional boolean `optedOut`
//! (absent or `true`: opted out; `false`: withdrawn). The reading is behind [`OptOutReader`], so the kind R6 settles
//! on is one change there. Fallback (same tier): until the plugin reads R6's record, the offer's `optedOut` alone,
//! which Keyring keeps current with a new offer.
//!
//! Kept in the owner-only `connect-room-opt-outs.json`, per room with the `chatDid` that offered it: a room offered
//! again by another pairing starts empty. Merged with the offer's list as a union, so a withdrawal read here does not
//! undo the offer's list; the next offer from Keyring settles it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::room_events::RoomRecord;
use super::room_offer::OfferedRoom;

/// The record kind read as a member's opt-out (**assumption**, see the module notes).
pub const ASSUMED_KIND: &str = "agentContextOptOut";
/// The member saying whether the opt-out holds; absent is `true`.
pub const OPTED_OUT_MEMBER: &str = "optedOut";

/// What one record says about a member's opt-out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptOut {
    /// The member it speaks for.
    pub member: String,
    /// `true` to keep their posts out, `false` to withdraw.
    pub opted_out: bool,
}

/// How a room record is read as an opt-out: one place to change when Keyring's R6 names the record.
pub trait OptOutReader {
    fn read(&self, record: &RoomRecord) -> Option<OptOut>;
}

/// The plan's wording, with the assumed kind ([`ASSUMED_KIND`]).
pub struct PlanWording;

impl OptOutReader for PlanWording {
    fn read(&self, record: &RoomRecord) -> Option<OptOut> {
        if record.status.as_deref() == Some("retracted") {
            return None;
        }
        let body: &Map<String, Value> = record.cleartext.as_ref()?;
        if body.get("kind").and_then(Value::as_str) != Some(ASSUMED_KIND) {
            return None;
        }
        // Written by the member it speaks for: a later version by anyone else is not theirs.
        let member = record.created_by.as_deref()?;
        if record.author.as_deref().is_some_and(|a| a != member) {
            return None;
        }
        let opted_out = match body.get(OPTED_OUT_MEMBER) {
            None => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return None,
        };
        Some(OptOut {
            member: member.to_string(),
            opted_out,
        })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Kept {
    offered_by: String,
    members: BTreeSet<String>,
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

/// Read `records` (a poll's, after the baseline) for opt-outs in `room`, oldest version first, and keep what they say.
pub fn remember<'a>(
    config_path: &Path,
    room: &OfferedRoom,
    records: impl IntoIterator<Item = &'a RoomRecord>,
    reader: &impl OptOutReader,
) -> anyhow::Result<()> {
    let mut said: Vec<(u64, OptOut)> = records
        .into_iter()
        .filter_map(|r| reader.read(r).map(|o| (r.version, o)))
        .collect();
    if said.is_empty() {
        return Ok(());
    }
    said.sort_by_key(|(v, _)| *v);
    let mut all = load(config_path);
    let kept = all.entry(room.room_id.clone()).or_default();
    if kept.offered_by != room.offered_by {
        *kept = Kept {
            offered_by: room.offered_by.clone(),
            members: BTreeSet::new(),
        };
    }
    for (_, o) in said {
        if o.opted_out {
            kept.members.insert(o.member);
        } else {
            kept.members.remove(&o.member);
        }
    }
    crate::config::write_owner_only(&path(config_path), &serde_json::to_string_pretty(&all)?)
}

/// The members whose opt-out the plugin read itself in `room` (for the pairing that offered it).
pub fn read_in(config_path: &Path, room: &OfferedRoom) -> BTreeSet<String> {
    load(config_path)
        .remove(&room.room_id)
        .filter(|k| k.offered_by == room.offered_by)
        .map(|k| k.members)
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
