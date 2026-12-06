//! The recent messages of a room where the owner turned on "Read recent posts here", kept so a mention reaches the room
//! session with the conversation it was written in (agent connect plan D69).
//!
//! A mention alone is often not enough to answer: "what's due this week?" is answered by an earlier post in the room,
//! not by the mention. So, **only in a room that is on** ([`OfferedRoom::recent_posts`], room offer 1.3's
//! `recentPosts`), each pass of the room reader ([`super::room_poll`]) feeds every record it read into a per-room window
//! here, and an owner's mention is kept with the window's records written before it ([`earlier`]), each fenced on its
//! own as an earlier message, for context only ([`crate::fence::Provenance::RoomEarlier`]).
//!
//! **Off by default.** The owner turns it on per agent and per room, and Keyring tells the room's members with a notice
//! before the offer that turns it on is sent. A room that is off, or whose offer has no `recentPosts`, keeps no window:
//! [`remember`] keeps nothing (and drops what is there) and [`earlier`] gives nothing, so a mention goes alone.
//!
//! **Where the window starts.** Only with posts read after the offer that turned the room on: the offer drops any older
//! window ([`super::room_offer::apply`]), and nothing reads the room's earlier posts back, on a baseline or when the room
//! is turned on. The plugin never reads Keyring's notice to decide anything (a room whose profile does not list `kind`
//! cannot carry it as a record of its own); the notice records themselves ([`NOTICE_KIND`]) are not kept.
//!
//! **What this sends where.** While a room is on, every member's recent posts there go to the owner's model provider
//! with each of the owner's mentions, whatever "Answers other people" says: that setting decides whether the agent
//! *acts* on another member's mention, not what it reads.
//!
//! **Bounds.** At most [`MAX_RECENT`] records per room, the newest by version; each text cut to [`MAX_TEXT_CHARS`]
//! characters; and the records handed with one mention cut, oldest first, to [`MAX_BLOCK_BYTES`] of text. A retracted
//! record leaves the window; an edited one replaces itself by key. Reactions and members' name records are not
//! messages and are not kept.
//!
//! **File:** `connect-room-recent.json`, owner-only, beside the configuration, per room with the `chatDid` that offered
//! it: a room offered again under another pairing starts empty.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::room_events::RoomRecord;
use super::room_offer::OfferedRoom;

/// The kind of Keyring's notice to a room's members that an agent reads its recent posts (plan D69): a notice, not part
/// of the conversation, so never kept.
pub const NOTICE_KIND: &str = "agentRecentPosts";

/// The most records kept per room.
pub const MAX_RECENT: usize = 20;
/// The most characters (Unicode scalar values) of one record's text kept.
pub const MAX_TEXT_CHARS: usize = 1000;
/// The most bytes of text handed with one mention, the oldest records dropped first.
pub const MAX_BLOCK_BYTES: usize = 12 * 1024;

pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-recent.json")
}

/// One earlier message of a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recent {
    pub key: String,
    pub version: u64,
    /// The author as the room's host records it (`createdBy`).
    pub author: String,
    /// When the host stored it, as the host says (`bodyStoredAt`, else `updatedAt`), if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// Its words, cut to [`MAX_TEXT_CHARS`].
    pub text: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Window {
    offered_by: String,
    records: Vec<Recent>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Windows {
    version: u8,
    rooms: BTreeMap<String, Window>,
}

fn load(config_path: &Path) -> Windows {
    std::fs::read_to_string(path_beside(config_path))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// `text` cut to `max` characters, with an ellipsis where it was cut.
fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

/// What a record adds to the window: `None` for one that is not a message (no open body, a reaction, a member's name
/// record, Keyring's notice, no text, no author).
fn recent_of(record: &RoomRecord, at: Option<&String>) -> Option<Recent> {
    let body = record.cleartext.as_ref()?;
    let kind = body.get("kind").and_then(Value::as_str);
    if kind == Some("reaction")
        || kind == Some(super::others::names::KIND)
        || kind == Some(NOTICE_KIND)
    {
        return None;
    }
    let text = body
        .get(super::mentions::TEXT_MEMBER)
        .and_then(Value::as_str)?
        .trim();
    if text.is_empty() {
        return None;
    }
    Some(Recent {
        key: record.key.clone(),
        version: record.version,
        author: record.created_by.clone()?,
        at: at.cloned(),
        text: cut(text, MAX_TEXT_CHARS),
    })
}

/// Add what one pass read of `room` to its window: a retracted record leaves it, an edited one replaces itself, and
/// only the newest [`MAX_RECENT`] stay. `times` is the host's stored time by record key. A room that is off keeps
/// nothing, and any window it has is dropped.
pub fn remember<'a>(
    config_path: &Path,
    room: &OfferedRoom,
    records: impl IntoIterator<Item = &'a RoomRecord>,
    times: &BTreeMap<String, String>,
) -> anyhow::Result<()> {
    if !room.recent_posts {
        return forget(config_path, &room.room_id);
    }
    let (room_id, offered_by) = (room.room_id.as_str(), room.offered_by.as_str());
    let mut windows = load(config_path);
    windows.version = 1;
    let window = windows.rooms.entry(room_id.to_string()).or_default();
    if window.offered_by != offered_by {
        *window = Window {
            offered_by: offered_by.to_string(),
            records: Vec::new(),
        };
    }
    let mut changed = false;
    for record in records {
        window.records.retain(|r| r.key != record.key);
        changed = true;
        if record.status.as_deref() == Some("retracted") {
            continue;
        }
        if let Some(recent) = recent_of(record, times.get(&record.key)) {
            window.records.push(recent);
        }
    }
    if !changed {
        return Ok(());
    }
    window.records.sort_by_key(|r| r.version);
    let over = window.records.len().saturating_sub(MAX_RECENT);
    window.records.drain(..over);
    crate::config::write_owner_only(
        &path_beside(config_path),
        &serde_json::to_string_pretty(&windows)?,
    )
}

/// The window's records of `room` written before `version`, oldest first: at most [`MAX_RECENT`], and at most
/// [`MAX_BLOCK_BYTES`] of text, the oldest dropped first. Nothing for a room that is off.
pub fn earlier(config_path: &Path, room: &OfferedRoom, version: u64) -> Vec<Recent> {
    if !room.recent_posts {
        return Vec::new();
    }
    let windows = load(config_path);
    let Some(window) = windows
        .rooms
        .get(&room.room_id)
        .filter(|w| w.offered_by == room.offered_by)
    else {
        return Vec::new();
    };
    let mut out: Vec<Recent> = window
        .records
        .iter()
        .filter(|r| r.version < version)
        .cloned()
        .collect();
    let over = out.len().saturating_sub(MAX_RECENT);
    out.drain(..over);
    while out.iter().map(|r| r.text.len()).sum::<usize>() > MAX_BLOCK_BYTES {
        out.remove(0);
    }
    out
}

/// Forget `room_id`'s window (the room was withdrawn, turned off, or turned on again).
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut windows = load(config_path);
    if windows.rooms.remove(room_id).is_none() {
        return Ok(());
    }
    windows.version = 1;
    crate::config::write_owner_only(
        &path_beside(config_path),
        &serde_json::to_string_pretty(&windows)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ROOM: &str = "did:webvh:QmRoom:rooms.example";
    const CHAT: &str = "did:key:z6MkChat";

    fn rec(key: &str, version: u64, by: &str, text: &str) -> RoomRecord {
        RoomRecord {
            key: key.into(),
            version,
            status: None,
            created_by: Some(by.into()),
            author: Some(by.into()),
            cleartext: json!({ "body": text }).as_object().cloned(),
        }
    }

    /// `ROOM` as offered by `CHAT`, with "Read recent posts here" on or off.
    fn room(recent_posts: bool) -> OfferedRoom {
        OfferedRoom {
            room_id: ROOM.into(),
            host_did: "did:webvh:QmHost:community.example".into(),
            tier: "open".into(),
            handle_to_mention: None,
            contexts: vec![],
            issued_at: chrono::Utc::now(),
            offer_id: "urn:uuid:00000000-0000-4000-8000-000000000001".into(),
            offered_by: CHAT.into(),
            contexts_differ: false,
            room_name: None,
            record_members: None,
            recent_posts,
        }
    }

    fn on() -> OfferedRoom {
        room(true)
    }

    fn folder() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        (dir, config)
    }

    #[test]
    fn earlier_gives_the_messages_before_the_mention_oldest_first_with_their_times() {
        let (_d, config) = folder();
        let times = BTreeMap::from([("hw".to_string(), "2026-12-05T09:00:00Z".to_string())]);
        remember(
            &config,
            &on(),
            &[
                rec("hi", 1, "did:key:z6MkA", "hello all"),
                rec("hw", 2, "did:key:z6MkOwner", "homework: essay due Friday"),
                rec("q", 3, "did:key:z6MkOwner", "@tutor what's due this week?"),
            ],
            &times,
        )
        .unwrap();
        let got = earlier(&config, &on(), 3);
        assert_eq!(
            got.iter().map(|r| r.key.as_str()).collect::<Vec<_>>(),
            vec!["hi", "hw"]
        );
        assert_eq!(got[1].at.as_deref(), Some("2026-12-05T09:00:00Z"));
        assert_eq!(got[0].author, "did:key:z6MkA");
        // Control: another pairing's offer of the same room sees nothing of this one's.
        assert!(
            earlier(
                &config,
                &OfferedRoom {
                    offered_by: "did:key:z6MkOther".into(),
                    ..on()
                },
                3
            )
            .is_empty()
        );
    }

    #[test]
    fn a_retraction_removes_an_edit_replaces_and_non_messages_are_not_kept() {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        remember(
            &config,
            &on(),
            &[
                rec("a", 1, "did:x", "first"),
                rec("b", 2, "did:x", "second"),
            ],
            &none,
        )
        .unwrap();
        let mut gone = rec("a", 3, "did:x", "");
        gone.status = Some("retracted".into());
        let mut reaction = rec("r", 4, "did:x", "+1");
        reaction.cleartext = json!({ "kind": "reaction", "body": "+1" })
            .as_object()
            .cloned();
        let mut notice = rec("t", 7, "did:x", "");
        notice.cleartext =
            json!({ "kind": NOTICE_KIND, "body": "An agent reads this room's recent posts." })
                .as_object()
                .cloned();
        let mut name = rec("n", 5, "did:x", "");
        name.cleartext = json!({ "kind": "memberProfile", "title": "x", "body": "" })
            .as_object()
            .cloned();
        remember(
            &config,
            &on(),
            &[
                gone,
                rec("b", 6, "did:x", "second, edited"),
                reaction,
                name,
                notice,
            ],
            &none,
        )
        .unwrap();
        let got = earlier(&config, &on(), 100);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].key.as_str(), got[0].text.as_str()),
            ("b", "second, edited")
        );
    }

    #[test]
    fn the_window_keeps_the_newest_twenty_and_cuts_long_texts_and_the_block() {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        let many: Vec<RoomRecord> = (1..=30)
            .map(|v| {
                rec(
                    &format!("k{v}"),
                    v,
                    "did:x",
                    &"é".repeat(MAX_TEXT_CHARS + 5),
                )
            })
            .collect();
        remember(&config, &on(), &many, &none).unwrap();
        let got = earlier(&config, &on(), 1000);
        // Each text is cut to MAX_TEXT_CHARS characters plus the ellipsis, on a character boundary.
        assert!(
            got.iter()
                .all(|r| r.text.chars().count() == MAX_TEXT_CHARS + 1 && r.text.ends_with('…'))
        );
        // The block is cut to MAX_BLOCK_BYTES, the oldest first, and what stays is the newest.
        assert!(got.iter().map(|r| r.text.len()).sum::<usize>() <= MAX_BLOCK_BYTES);
        assert_eq!(got.last().unwrap().key, "k30");
        assert!(got.len() < MAX_RECENT);
        // Short texts: exactly the newest MAX_RECENT are kept.
        let (_d2, config2) = folder();
        let short: Vec<RoomRecord> = (1..=30)
            .map(|v| rec(&format!("k{v}"), v, "did:x", "ok"))
            .collect();
        remember(&config2, &on(), &short, &none).unwrap();
        let kept = earlier(&config2, &on(), 1000);
        assert_eq!(kept.len(), MAX_RECENT);
        assert_eq!(kept[0].key, "k11");
    }

    #[test]
    fn forget_drops_a_rooms_window() {
        let (_d, config) = folder();
        remember(
            &config,
            &on(),
            &[rec("a", 1, "did:x", "hi")],
            &BTreeMap::new(),
        )
        .unwrap();
        forget(&config, ROOM).unwrap();
        assert!(earlier(&config, &on(), 10).is_empty());
    }

    #[test]
    fn a_room_that_is_off_keeps_nothing_gives_nothing_and_drops_its_window() {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        let read = [rec("hw", 1, "did:x", "homework: essay due Friday")];
        // Off (absent or false in the offer): nothing is kept, and nothing is given.
        remember(&config, &room(false), &read, &none).unwrap();
        assert!(earlier(&config, &on(), 10).is_empty(), "nothing kept");
        assert!(
            !path_beside(&config).exists()
                || !std::fs::read_to_string(path_beside(&config))
                    .unwrap()
                    .contains("homework")
        );
        // Control: on, the same read is kept and given.
        remember(&config, &on(), &read, &none).unwrap();
        assert_eq!(earlier(&config, &on(), 10).len(), 1);
        // A room that is off gives nothing even with a window on disk.
        assert!(earlier(&config, &room(false), 10).is_empty());
        // And a pass while off drops the window.
        remember(&config, &room(false), &[] as &[RoomRecord], &none).unwrap();
        assert!(earlier(&config, &on(), 10).is_empty(), "dropped");
        assert!(
            !std::fs::read_to_string(path_beside(&config))
                .unwrap()
                .contains("homework")
        );
    }
}
