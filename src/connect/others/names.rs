//! Members' names in the rooms the agent reads, as the room shows them, for the owner's report (plan §3.13; backlog 3
//! ruling A). A member writes their own name as a record of kind `memberProfile` with the name in `title`
//! (`rooms/_shared/0.3` `MemberProfileRecord`), and **of every `memberProfile` record whose current version is by an
//! author, whatever its key, the one the host stored most recently (`bodyStoredAt`, else `updatedAt`) gives the name,
//! and of two stored at the same time the one with the greater `version`** (VTI `docs/02-vta/data-rooms.md:1789-1794`
//! at `0a749f27f`).
//!
//! The reader keeps these from its own listings ([`observe`], called by [`super::super::room_read::poll`] on every
//! listing, a baseline's included): an open room's listing carries each record's `kind`, `title`, `author` and times,
//! so no other request is made, and D52 and D53's bounds are the reader's. Kept owner-only in
//! `connect-room-names.json`. A tombstone withdraws the name its key gave.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn names_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-names.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Held {
    key: String,
    name: String,
    stored_at: Option<DateTime<Utc>>,
    version: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Names {
    rooms: BTreeMap<String, BTreeMap<String, Held>>,
}

fn load(config_path: &Path) -> Names {
    std::fs::read_to_string(names_path(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn text(v: &Value, member: &str) -> Option<String> {
    v.get(member).and_then(Value::as_str).map(str::to_string)
}

fn when(meta: &Value) -> Option<DateTime<Utc>> {
    text(meta, "bodyStoredAt")
        .or_else(|| text(meta, "updatedAt"))
        .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
        .map(|t| t.with_timezone(&Utc))
}

/// Take what `listed` (one listing of `room_id`'s records) says of members' names.
pub fn observe(config_path: &Path, room_id: &str, listed: &[Value]) -> anyhow::Result<()> {
    let profiles: Vec<&Value> = listed
        .iter()
        .filter(|m| m.get("kind").and_then(Value::as_str) == Some("memberProfile"))
        .collect();
    if profiles.is_empty() {
        return Ok(());
    }
    let mut names = load(config_path);
    let room = names.rooms.entry(room_id.to_string()).or_default();
    let before = room.clone();
    for meta in profiles {
        let (Some(key), Some(version)) = (
            text(meta, "key"),
            meta.get("version").and_then(Value::as_u64),
        ) else {
            continue;
        };
        if meta.get("status").and_then(Value::as_str) == Some("retracted") {
            room.retain(|_, held| held.key != key);
            continue;
        }
        let (Some(author), Some(name)) = (
            text(meta, "author").or_else(|| text(meta, "createdBy")),
            text(meta, "title"),
        ) else {
            continue;
        };
        let candidate = Held {
            key,
            name,
            stored_at: when(meta),
            version,
        };
        let newer = room.get(&author).is_none_or(|held| {
            (candidate.stored_at, candidate.version) > (held.stored_at, held.version)
        });
        if newer {
            room.insert(author, candidate);
        }
    }
    if *room == before {
        return Ok(());
    }
    let path = names_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&names)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// The name `author` gave themselves in `room_id`, if the reader has seen one.
pub fn name_of(config_path: &Path, room_id: &str, author: &str) -> Option<String> {
    load(config_path)
        .rooms
        .get(room_id)
        .and_then(|r| r.get(author))
        .map(|h| h.name.clone())
}
