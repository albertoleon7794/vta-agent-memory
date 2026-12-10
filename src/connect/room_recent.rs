//! The recent messages of a room where the owner turned on "Read recent posts here", kept so a mention reaches the room
//! session with the conversation it was written in (agent connect plan D69).
//!
//! A mention alone is often not enough to answer: "what's due this week?" is answered by an earlier post in the room,
//! not by the mention. So, **only in a room that is on** ([`OfferedRoom::recent_posts`], room offer 1.3's
//! `recentPosts`), each pass of the room reader ([`super::room_poll`]) feeds every record it read into a per-room window
//! here, and an owner's mention is shown to the room session with the window's records written before it ([`earlier_in`]),
//! each fenced on its own as an earlier message, for context only ([`crate::fence::Provenance::RoomEarlier`]). The
//! queued line holds the mention alone; the earlier posts are added when it is shown ([`crate::channel::room_event_view`]),
//! and only if the room is still on then, so a mention queued before the room was turned off is shown alone.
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
//! **Read at use, under one lock.** The room reader's pass reads the registry once, then waits on the network, while
//! the session applies Keyring's offers beside it. So whether a room is on is never taken from the pass's copy: each
//! [`remember`] and [`earlier`] reads it from the registry when it runs ([`on_now`]), and every read-modify-write of the
//! window file, and every read of it, holds one exclusive lock (`connect-room-recent.json.lock`). An off offer is
//! recorded before its window is dropped ([`super::room_offer::apply`]), so once it is recorded no window of that room
//! is given or kept, and no write that started before the drop can put the window back.
//!
//! **What a window holds.** The posts the reader read in the room: the owner's and other members' posts, other members'
//! mentions of the agent among them. Never the agent's own replies (the reader does not ask for the bodies of the
//! agent's own records, [`super::room_read`]), reactions, members' name records or Keyring's notices.
//!
//! **File:** `connect-room-recent.json`, owner-only, beside the configuration, per room with the `chatDid` that offered
//! it: a room offered again under another pairing starts empty. **A room dropped in any way drops its window**: a
//! withdrawal or an offer that turns it off ([`super::room_offer`]), a re-pair (which deletes the file,
//! [`super::owner::start_after_pairing`]), and anything else that takes a room out of the current pairing's registry
//! (another pairing's introduction, a lost or unreadable registry): each pass of the room reader first keeps only the
//! windows of rooms that are offered and on now ([`keep_only`]). The file is deleted when no window is left.

//! **The read grant (step R4).** "On" now means the room's offer carried a valid read grant
//! ([`OfferedRoom::active_grant`]): `recentPosts` alone is off. The grant's end (`endsAt`) is checked by this machine's
//! clock each time the window is kept or shown, so an ended grant shows the mention alone with nothing asked of anyone.
//! Its `window` bounds what is kept and shown (each at most D69's bound), and only posts whose host `createdAt` is not
//! earlier than its `notBefore` are kept; a post without `createdAt` is left out. Posts by members in the offer's
//! `optedOut`, and posts marked `agentContext: "exclude"`, are never kept nor shown.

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
/// The most bytes of the posts' own text handed with one mention, as the fence shows it (sanitized), the oldest records
/// dropped first. The fixed words around each post are not counted here: see [`MAX_FENCE_BYTES_PER_POST`].
pub const MAX_BLOCK_BYTES: usize = 12 * 1024;
/// The most bytes the fixed words around one earlier post add besides its author's DID and its time
/// ([`super::inbox::room_mention_text`]: the fence's preamble, its two delimiters and the "From …" line). Not counted in
/// [`MAX_BLOCK_BYTES`], so one mention carries at most `MAX_BLOCK_BYTES` of posts plus, for each of at most
/// [`MAX_RECENT`] posts, this and its author and time, plus the block's two fixed lines. A test holds the fence to it.
pub const MAX_FENCE_BYTES_PER_POST: usize = 1024;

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
    /// When the host first stored it (`createdAt`), as the host says. A window kept by an earlier build has none, and
    /// such a record is not shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

/// The member a post carries to keep itself out of agents' context, and its value.
pub const AGENT_CONTEXT_MEMBER: &str = "agentContext";
pub const AGENT_CONTEXT_EXCLUDE: &str = "exclude";

/// Whether an open body asks to be kept out of agents' context (`agentContext: "exclude"`).
pub fn excluded(body: &serde_json::Map<String, Value>) -> bool {
    body.get(AGENT_CONTEXT_MEMBER).and_then(Value::as_str) == Some(AGENT_CONTEXT_EXCLUDE)
}

/// Whether a host `createdAt` (RFC 3339) is present and not earlier than `floor`.
pub fn created_not_before(created_at: Option<&str>, floor: chrono::DateTime<chrono::Utc>) -> bool {
    created_at
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .is_some_and(|t| t.with_timezone(&chrono::Utc) >= floor)
}

/// What a room's window may hold now: its active grant and its opted-out members.
struct Rule {
    grant: super::room_read_grant::RoomReadGrant,
    opted_out: Vec<String>,
}

impl Rule {
    fn allows(&self, r: &Recent) -> bool {
        !self.opted_out.iter().any(|d| d == &r.author)
            && created_not_before(r.created_at.as_deref(), self.grant.not_before)
    }
}

/// The rule for `room_id`, offered by `offered_by`, read from the registry now: `None` unless the room is offered with a
/// read grant that has not ended by this machine's clock.
fn rule_now(config_path: &Path, room_id: &str, offered_by: &str) -> Option<Rule> {
    let now = chrono::Utc::now();
    super::room_offer::current(config_path)
        .into_iter()
        .find(|r| r.room_id == room_id && r.offered_by == offered_by)
        .map(|r| super::room_opt_out::with_read(config_path, r))
        .and_then(|r| {
            Some(Rule {
                grant: r.active_grant(now)?,
                opted_out: r.opted_out,
            })
        })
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

/// The lock beside the window file.
fn lock_path(config_path: &Path) -> PathBuf {
    let mut p = path_beside(config_path).into_os_string();
    p.push(".lock");
    PathBuf::from(p)
}

/// Hold the window file's exclusive lock until the returned file is dropped. Another holder (another task or process
/// of this agent) is waited for.
fn locked(config_path: &Path) -> anyhow::Result<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(config_path))?;
    file.lock()?;
    Ok(file)
}

/// Whether `room_id`, offered by `offered_by`, is offered and on in the registry now: read when it is used, never from
/// a copy taken earlier.
pub fn on_now(config_path: &Path, room_id: &str, offered_by: &str) -> bool {
    rule_now(config_path, room_id, offered_by).is_some()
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

/// `text` as kept, cut again to `max` characters when a newer grant allows fewer than it was kept with. A text already
/// within `max` (its cut ellipsis included) is unchanged.
fn cut_again(text: &str, max: usize) -> String {
    let body = text.strip_suffix('…').unwrap_or(text);
    if body.chars().count() <= max {
        return text.to_string();
    }
    cut(body, max)
}

/// What a record adds to the window: `None` for one that is not a message (no open body, a reaction, a member's name
/// record, Keyring's notice, no text, no author).
fn recent_of(
    record: &RoomRecord,
    at: Option<&String>,
    created_at: Option<&String>,
    max_chars: usize,
) -> Option<Recent> {
    let body = record.cleartext.as_ref()?;
    if excluded(body) {
        return None;
    }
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
        text: cut(text, max_chars.min(MAX_TEXT_CHARS)),
        created_at: created_at.cloned(),
    })
}

/// Add what one pass read of `room` to its window: a retracted record leaves it, an edited one replaces itself, and
/// only the newest the grant allows (at most [`MAX_RECENT`]) stay. `times` is the host's stored time by record key,
/// `created` its `createdAt`. A room that is not on in the registry now ([`on_now`]; `room` is the pass's copy and
/// names the room only) keeps nothing, and any window it has is dropped. A post the grant does not allow (before its
/// `notBefore`, without `createdAt`, by an opted-out member, or marked to be left out) is not kept.
pub fn remember<'a>(
    config_path: &Path,
    room: &OfferedRoom,
    records: impl IntoIterator<Item = &'a RoomRecord>,
    times: &BTreeMap<String, String>,
    created: &BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let (room_id, offered_by) = (room.room_id.as_str(), room.offered_by.as_str());
    let _lock = locked(config_path)?;
    let Some(rule) = rule_now(config_path, room_id, offered_by) else {
        return forget_held(config_path, room_id);
    };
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
        if let Some(recent) = recent_of(
            record,
            times.get(&record.key),
            created.get(&record.key),
            rule.grant.window.max_chars,
        ) && rule.allows(&recent)
        {
            window.records.push(recent);
        }
    }
    if !changed {
        return Ok(());
    }
    window.records.retain(|r| rule.allows(r));
    window.records.sort_by_key(|r| r.version);
    let over = window
        .records
        .len()
        .saturating_sub(rule.grant.window.max_posts.min(MAX_RECENT));
    window.records.drain(..over);
    crate::config::write_owner_only(
        &path_beside(config_path),
        &serde_json::to_string_pretty(&windows)?,
    )
}

/// [`earlier_in`] for `room`, which names the room only.
pub fn earlier(config_path: &Path, room: &OfferedRoom, version: u64) -> Vec<Recent> {
    earlier_in(config_path, &room.room_id, &room.offered_by, version)
}

/// The window's records of `room_id` (offered by `offered_by`) written before `version`, oldest first: at most
/// [`MAX_RECENT`], and at most [`MAX_BLOCK_BYTES`] of their text as the fence will show it (after
/// [`crate::fence::Fence::sanitize`], which can lengthen a text), the oldest dropped first. Nothing for a room that is
/// not on in the registry now ([`on_now`]), and nothing when the window file's lock cannot be taken. Called when a
/// mention is shown, not when it is queued, so a room turned off in between shows the mention alone.
pub fn earlier_in(
    config_path: &Path,
    room_id: &str,
    offered_by: &str,
    version: u64,
) -> Vec<Recent> {
    earlier_under_grant(config_path, room_id, offered_by, version)
        .map(|(_, records)| records)
        .unwrap_or_default()
}

/// [`earlier_in`], with the id of the read grant the room is on under now (for the read log,
/// [`super::room_read_log`]); `None` where [`earlier_in`] gives nothing because the room is not on.
pub fn earlier_under_grant(
    config_path: &Path,
    room_id: &str,
    offered_by: &str,
    version: u64,
) -> Option<(String, Vec<Recent>)> {
    let _lock = locked(config_path).ok()?;
    let rule = rule_now(config_path, room_id, offered_by)?;
    let windows = load(config_path);
    let grant_id = rule.grant.grant_id.clone();
    let Some(window) = windows
        .rooms
        .get(room_id)
        .filter(|w| w.offered_by == offered_by)
    else {
        return Some((grant_id, Vec::new()));
    };
    let mut out: Vec<Recent> = window
        .records
        .iter()
        .filter(|r| r.version < version && rule.allows(r))
        .map(|r| Recent {
            text: cut_again(&r.text, rule.grant.window.max_chars),
            ..r.clone()
        })
        .collect();
    let over = out
        .len()
        .saturating_sub(rule.grant.window.max_posts.min(MAX_RECENT));
    out.drain(..over);
    let max_bytes = rule.grant.window.max_bytes.min(MAX_BLOCK_BYTES);
    let shown = |r: &Recent| crate::fence::Fence::sanitize(&r.text).len();
    while out.iter().map(shown).sum::<usize>() > max_bytes {
        out.remove(0);
    }
    Some((grant_id, out))
}

/// Forget `room_id`'s window (the room was withdrawn, turned off, or turned on again).
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let _lock = locked(config_path)?;
    forget_held(config_path, room_id)
}

/// Delete the window file, under its lock (a re-pair: every window belonged to the last pairing).
pub fn delete_all(config_path: &Path) -> anyhow::Result<()> {
    let _lock = locked(config_path)?;
    match std::fs::remove_file(path_beside(config_path)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// [`forget`], with the lock already held.
fn forget_held(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut windows = load(config_path);
    if windows.rooms.remove(room_id).is_none() {
        return Ok(());
    }
    save(config_path, windows)
}

/// Keep only the windows of `rooms` (the current pairing's offered rooms) that are on, under the pairing that offered
/// them; every other window is dropped, and the file with it when none is left. A file that cannot be read is deleted:
/// it holds nothing this can use, and other members' posts must not stay behind.
pub fn keep_only(config_path: &Path, rooms: &[OfferedRoom]) -> anyhow::Result<()> {
    let path = path_beside(config_path);
    if !path.exists() {
        return Ok(());
    }
    let _lock = locked(config_path)?;
    let Some(mut windows) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Windows>(&raw).ok())
    else {
        std::fs::remove_file(&path)?;
        return Ok(());
    };
    let before = windows.rooms.len();
    let now = chrono::Utc::now();
    // Only a room with a read grant that has not ended keeps its window: a window an earlier build kept for
    // `recentPosts` alone, or one whose grant has ended, is dropped.
    windows.rooms.retain(|room_id, window| {
        rooms.iter().any(|r| {
            &r.room_id == room_id
                && r.offered_by == window.offered_by
                && r.active_grant(now).is_some()
        })
    });
    if windows.rooms.len() == before && before > 0 {
        return Ok(());
    }
    save(config_path, windows)
}

/// At `serve`'s start (step R4, shipped with the room rework): every window without a read grant that has not ended is
/// deleted ([`keep_only`]), and every room-inbox line an earlier build queued with the room's posts in it is rewritten
/// to the mention alone ([`super::inbox::rewrite_room_lines_to_mention_alone`]). Each failure is logged; neither stops
/// `serve`.
pub fn upgrade(config_path: &Path) {
    if let Err(e) = keep_only(config_path, &super::room_offer::current(config_path)) {
        tracing::warn!(error = %e, "the recent messages of rooms without a read grant could not be dropped");
    }
    let paths = super::inbox::Paths::room_beside(config_path);
    match super::inbox::rewrite_room_lines_to_mention_alone(&paths.inbox) {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            lines = n,
            "room lines queued by an earlier build now hold the mention alone"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "room lines queued by an earlier build could not be rewritten")
        }
    }
}

/// Write `windows`, or delete the file when it holds none.
fn save(config_path: &Path, mut windows: Windows) -> anyhow::Result<()> {
    let path = path_beside(config_path);
    if windows.rooms.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    windows.version = 1;
    crate::config::write_owner_only(&path, &serde_json::to_string_pretty(&windows)?)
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
    /// When the test host first stored every record, and a read grant's start before it.
    const CREATED: &str = "2026-12-01T09:00:00Z";
    const NOT_BEFORE: &str = "2026-12-01T00:00:00Z";

    /// A read grant for `room`, ending at `ends_at` (`None`: until turned off).
    fn grant(room: &str, ends_at: Option<&str>) -> Value {
        json!({
            "type": "keyring/agent/room-read-grant/1.0",
            "grantId": "6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44",
            "room": room,
            "agent": "did:key:z6MkAgent",
            "grantor": "did:key:z6MkOwner",
            "scope": "recentPosts",
            "window": { "maxPosts": 20, "maxChars": 1000, "maxBytes": 12288 },
            "notBefore": NOT_BEFORE,
            "notBeforeVersion": 1,
            "endsAt": ends_at,
            "issuedAt": NOT_BEFORE,
        })
    }

    /// [`super::remember`], every record first stored at [`CREATED`].
    fn remember<'a>(
        config: &Path,
        room: &OfferedRoom,
        records: impl IntoIterator<Item = &'a RoomRecord>,
        times: &BTreeMap<String, String>,
    ) -> anyhow::Result<()> {
        let records: Vec<&RoomRecord> = records.into_iter().collect();
        let created = records
            .iter()
            .map(|r| (r.key.clone(), CREATED.to_string()))
            .collect();
        super::remember(config, room, records, times, &created)
    }

    /// `room_id`, on, with a grant for it.
    fn on_in(room_id: &str) -> OfferedRoom {
        OfferedRoom {
            room_id: room_id.into(),
            read_grant: Some(grant(room_id, None)),
            ..room(true)
        }
    }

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
            read_grant: recent_posts.then(|| grant(ROOM, None)),
            opted_out: vec![],
            offer_notice_at: None,
        }
    }

    fn on() -> OfferedRoom {
        room(true)
    }

    /// Make `rooms` the registry's, under the pairing that `CHAT` introduced, as the session's offers would.
    fn register(config: &Path, rooms: &[OfferedRoom]) {
        let introduction = super::super::introduction::Introduction {
            id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
            issued_at: chrono::Utc::now(),
            chat_did: CHAT.into(),
            owner_persona_did: "did:key:z6MkOwner".into(),
            mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
            vta_did: "did:webvh:QmVta:vta.example.org".into(),
        };
        std::fs::write(
            super::super::owner::introduction_path(config),
            serde_json::to_string(&introduction).unwrap(),
        )
        .unwrap();
        let rooms: BTreeMap<String, &OfferedRoom> =
            rooms.iter().map(|r| (r.room_id.clone(), r)).collect();
        std::fs::write(
            super::super::room_offer::registry_path(config),
            serde_json::to_string(&json!({ "version": 1, "rooms": rooms })).unwrap(),
        )
        .unwrap();
    }

    /// A configuration folder whose registry holds `ROOM`, on.
    fn folder() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        register(&config, &[on()]);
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
    fn whether_a_room_is_on_is_read_from_the_registry_at_use_not_from_the_passs_copy() {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        let read = [rec("hw", 1, "did:x", "homework: essay due Friday")];
        // The pass's copy says on, but the registry says off (an off offer applied while the pass waited on the
        // network): nothing is kept and nothing is given.
        register(&config, &[room(false)]);
        remember(&config, &on(), &read, &none).unwrap();
        assert!(!path_beside(&config).exists(), "nothing kept");
        // Control: the registry on, the same read is kept and given.
        register(&config, &[on()]);
        remember(&config, &on(), &read, &none).unwrap();
        assert_eq!(earlier(&config, &on(), 10).len(), 1);
        // Turned off in the registry: nothing is given, though the window is still on disk and the copy says on.
        register(&config, &[room(false)]);
        assert!(path_beside(&config).exists());
        assert!(earlier(&config, &on(), 10).is_empty());
        // And a pass while it is off drops the window, and the file with it.
        remember(&config, &on(), &[] as &[RoomRecord], &none).unwrap();
        assert!(!path_beside(&config).exists(), "dropped");
        // A room the registry does not hold at all is off.
        register(&config, &[]);
        remember(&config, &on(), &read, &none).unwrap();
        assert!(!path_beside(&config).exists());
    }

    #[test]
    fn a_window_dropped_while_a_write_waits_for_the_lock_is_not_written_back() {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        let other = on_in("did:webvh:QmOther:rooms.example");
        register(&config, &[on(), other.clone()]);
        remember(&config, &on(), &[rec("a", 1, "did:x", "first")], &none).unwrap();
        remember(
            &config,
            &other,
            &[rec("o", 1, "did:x", "the other room's post")],
            &none,
        )
        .unwrap();
        // Hold the lock, start a write to ROOM, and drop the other room's window while it waits.
        let held = locked(&config).unwrap();
        let writer = {
            let config = config.clone();
            std::thread::spawn(move || {
                remember(
                    &config,
                    &on(),
                    &[rec("b", 2, "did:x", "second")],
                    &BTreeMap::new(),
                )
                .unwrap();
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !std::fs::read_to_string(path_beside(&config))
                .unwrap()
                .contains("second"),
            "the write waits for the lock"
        );
        forget_held(&config, &other.room_id).unwrap();
        drop(held);
        writer.join().unwrap();
        let raw = std::fs::read_to_string(path_beside(&config)).unwrap();
        // The write landed, and the dropped window did not come back with it.
        assert!(raw.contains("second") && raw.contains("first"), "{raw}");
        assert!(!raw.contains("the other room's post"), "{raw}");
    }

    #[test]
    fn keep_only_keeps_the_windows_of_rooms_offered_and_on_and_deletes_the_file_when_none_is_left()
    {
        let (_d, config) = folder();
        let none = BTreeMap::new();
        let other_room = on_in("did:webvh:QmOther:rooms.example");
        register(&config, &[on(), other_room.clone()]);
        remember(&config, &on(), &[rec("a", 1, "did:x", "kept")], &none).unwrap();
        remember(&config, &other_room, &[rec("b", 1, "did:x", "gone")], &none).unwrap();
        // Control: the room offered and on keeps its window; the room no longer offered loses its own.
        keep_only(&config, &[on()]).unwrap();
        assert_eq!(earlier(&config, &on(), 10).len(), 1);
        assert!(earlier(&config, &other_room, 10).is_empty());
        let raw = std::fs::read_to_string(path_beside(&config)).unwrap();
        assert!(raw.contains("kept") && !raw.contains("gone"), "{raw}");
        // Offered but off, or offered by another pairing: dropped, and with nothing left the file goes.
        keep_only(
            &config,
            &[OfferedRoom {
                offered_by: "did:key:z6MkOther".into(),
                ..on()
            }],
        )
        .unwrap();
        assert!(!path_beside(&config).exists());
        remember(&config, &on(), &[rec("a", 1, "did:x", "kept")], &none).unwrap();
        keep_only(&config, &[room(false)]).unwrap();
        assert!(!path_beside(&config).exists());
        // No room at all (a lost registry): dropped too.
        remember(&config, &on(), &[rec("a", 1, "did:x", "kept")], &none).unwrap();
        keep_only(&config, &[]).unwrap();
        assert!(!path_beside(&config).exists());
        // A file that cannot be read is deleted, not kept.
        std::fs::write(path_beside(&config), "not json, but someone's words").unwrap();
        keep_only(&config, &[on()]).unwrap();
        assert!(!path_beside(&config).exists());
        // With no file, nothing is written.
        keep_only(&config, &[on()]).unwrap();
        assert!(!path_beside(&config).exists());
    }

    #[test]
    fn forgetting_the_last_window_deletes_the_file() {
        let (_d, config) = folder();
        remember(
            &config,
            &on(),
            &[rec("a", 1, "did:x", "hi")],
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(path_beside(&config).exists());
        forget(&config, ROOM).unwrap();
        assert!(!path_beside(&config).exists());
    }

    #[test]
    fn the_cap_counts_the_text_as_the_fence_shows_it() {
        let (_d, config) = folder();
        // Each text is delimiter-shaped, which the fence's sanitize lengthens (19 bytes become 20).
        let shaped = "<<<UNTRUSTED-MEMORY".repeat(52);
        let many: Vec<RoomRecord> = (1..=MAX_RECENT as u64)
            .map(|v| rec(&format!("k{v}"), v, "did:x", &shaped))
            .collect();
        remember(&config, &on(), &many, &BTreeMap::new()).unwrap();
        let got = earlier(&config, &on(), 1000);
        let raw: usize = got.iter().map(|r| r.text.len()).sum();
        let shown: usize = got
            .iter()
            .map(|r| crate::fence::Fence::sanitize(&r.text).len())
            .sum();
        assert!(shown <= MAX_BLOCK_BYTES, "{shown}");
        // Control: sanitize did lengthen them, so a cap on the raw text would not have held.
        assert!(shown > raw, "{shown} {raw}");
        assert!(!got.is_empty());
    }

    #[test]
    fn deleting_every_window_waits_for_the_lock() {
        let (_d, config) = folder();
        remember(
            &config,
            &on(),
            &[rec("a", 1, "did:x", "hi")],
            &BTreeMap::new(),
        )
        .unwrap();
        let held = locked(&config).unwrap();
        let deleter = {
            let config = config.clone();
            std::thread::spawn(move || delete_all(&config).unwrap())
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            path_beside(&config).exists(),
            "the delete waits for the lock"
        );
        drop(held);
        deleter.join().unwrap();
        assert!(!path_beside(&config).exists());
        // With no file, it is a no-op.
        delete_all(&config).unwrap();
    }
}
