//! Reading the rooms the agent was offered (track 4's RM3; plan §3.6 and D53).
//!
//! A delegate is refused `rooms/keys/watch`, and `rooms/keys/read` and `rooms/keys/browse` need `roomOpen` (VTI's
//! task table, `docs/02-vta/data-rooms.md:2506-2507,2514-2515` at `0a749f27f`). So the agent mints a `read` leaf with
//! `rooms/keys/present` and lists the room's records from its host itself, polling each room at a fixed, modest
//! interval ([`POLL_INTERVAL`]) with a per-room watermark. **D52's six bounds hold for reads as for writes**, through
//! the writer's own checks:
//!
//! 1. only a room in the current pairing's registry ([`super::room_offer::current`]), refused before anything is
//!    asked of anyone ([`ReadRefusal::RoomNotOffered`]);
//! 2. the endpoint is the `TrustTaskHTTPS` service the host DID's document names ([`super::room_write::trust_task_endpoint`]);
//! 3. each request is signed as `K_a`, with `recipient` the host DID;
//! 4. each answer is signed by the host's own DID, verifies as it, and is addressed to this agent
//!    ([`super::room_write::check_answer`]);
//! 5. nothing is fetched by reference: the reader asks for the room's listing and each listed record's body, and
//!    follows nothing a record names (its blobs included);
//! 6. the endpoint is `https` on a public host name ([`super::room_write::endpoint_allowed`]), and the real host port
//!    resolves only a `did:webvh` on one ([`super::room_write::NetworkHost`]).
//!
//! **The watermark.** `rooms/records/list/0.8` takes `sinceVersion`, "the watermark that makes incremental sync
//! possible", and a record's `version` is "server-assigned, monotonic per room". The reader asks for `oldestFirst`,
//! "ascending `version`" (the bundle's own words, at VTI `0a749f27f`; the host scans its by-version index upward,
//! `list_records_bounded`, `vti-rooms/src/storage.rs:1311`, its oldest-first arm at `:1332`), and refuses a listing that is not strictly ascending and above the watermark. So
//! what a poll has read is always every record changed from the watermark up to the highest version it listed, and a
//! record written while the listing is paged has a higher version than everything listed before it: nothing is passed
//! over. The watermark moves to the highest version listed.
//!
//! **A listing longer than a poll reads** ([`MAX_PAGES`] pages) is read in parts: what was read is delivered, and
//! the next poll continues from it.
//!
//! **The first poll of a room is a baseline.** It records the room's highest version and delivers nothing, so the
//! agent does not answer a room's history. A baseline lasts until a listing is read to its end.
//!
//! **At least once.** [`poll`] reads; [`commit`] moves the watermark, and the caller commits after it has handled
//! what the poll returned. A process that stops in between reads the same records again, so **a caller drops repeats
//! by `(key, version)`** (the inbox keeps one line per record version, [`super::inbox::keep_room_mention`]).
//!
//! The watermarks are kept in `connect-room-reads.json`, owner-only, per room with the `chatDid` that offered it: a
//! room offered again under another pairing starts from a new baseline.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

use super::room_events::RoomRecord;
use super::room_write::{
    HostPort, WriteRefusal, check_answer, endpoint_allowed, trust_task_endpoint,
};

/// The host's listing. 0.6 and 0.7 are drafts "superseded by rooms/records/list/0.8" at VTI `0a749f27f`, and the pinned
/// host serves all three (`vti-rooms-host/src/files.rs:214,228,250`). 0.8 states the order (`order`, `oldestFirst` by
/// default: ascending `version`), which the watermark rests on; its exclusive `beforeVersion` is not used.
pub const LIST: &str = "https://trusttasks.org/spec/rooms/records/list/0.8";
/// The listing order asked for: ascending `version`.
pub const ORDER: &str = "oldestFirst";
/// One record with its body.
pub const GET: &str = "https://trusttasks.org/spec/rooms/records/get/0.3";
/// How often each room is polled while nothing is going on.
pub const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// How often each room is polled while a conversation is live (see [`LIVE_WINDOW`]).
pub const LIVE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// How long after a mention was read or a reply was written the poll stays at [`LIVE_POLL_INTERVAL`]. Each new mention
/// or reply starts the window again.
pub const LIVE_WINDOW: std::time::Duration = std::time::Duration::from_secs(3 * 60);
/// Records asked for per page.
pub const PAGE_LIMIT: u64 = 100;
/// Pages read in one poll before the room is taken as a new baseline.
pub const MAX_PAGES: usize = 20;

pub fn state_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-room-reads.json")
}

/// What the reader needs of the agent's VTA: a `read` leaf.
pub trait ReadVta {
    fn present_read(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>>;

    /// A `read` leaf, with `ext` on the request when given: for a room under a read grant, the grant under Keyring's
    /// own name ([`grant_ext`]), which `rooms/keys/present/0.2` accepts and does not act on. Without `ext`, as
    /// [`Self::present_read`].
    fn present_read_with(
        &self,
        room_id: &str,
        ext: Option<Value>,
    ) -> impl Future<Output = Result<Value, VtaError>> {
        let _ = ext;
        self.present_read(room_id)
    }

    /// Where `read` leaves are kept between passes, if anywhere ([`LeafCache`]). None by default: every read presents.
    fn leaves(&self) -> Option<&LeafCache> {
        None
    }
}

/// How long a `read` leaf is used again before a new one is asked for. Each `present` is a row in the VTA's audit log,
/// and the rooms are read every 30 s (every 5 s while a conversation is live), so asking each time grows that log by
/// thousands of rows a day. The trade-off: access withdrawn at the VTA alone can take up to this long longer to stop
/// the reads; a refusal from the host, or a change of offer, grant or pairing, drops the kept leaf at once.
pub const LEAF_TTL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// A kept leaf is not used in the last minute before the `expiresAt` the VTA gave it.
pub const LEAF_MARGIN_SECS: i64 = 60;

/// `read` leaves kept per room, offer and grant for [`LEAF_TTL`], never past their own `expiresAt` less
/// [`LEAF_MARGIN_SECS`]. A reply without a readable `expiresAt` is not kept. The clock is passed in so the expiry is
/// testable.
#[derive(Default)]
pub struct LeafCache {
    kept: std::sync::Mutex<std::collections::HashMap<String, (DateTime<Utc>, Value)>>,
}

impl LeafCache {
    /// The key a leaf is kept under: the room, who offered it, and the read grant it was asked under, so a new offer
    /// or grant asks again.
    pub fn key(room_id: &str, offered_by: &str, ext: Option<&Value>) -> String {
        let ext = ext.map(Value::to_string).unwrap_or_default();
        format!("{room_id}\n{offered_by}\n{ext}")
    }

    /// The presentation kept under `key`, while it may still be used at `now`.
    pub fn get(&self, key: &str, now: DateTime<Utc>) -> Option<Value> {
        let kept = self.kept.lock().ok()?;
        let (until, presentation) = kept.get(key)?;
        (now < *until).then(|| presentation.clone())
    }

    /// Keep `presentation`, from the VTA's `reply`, under `key` from `now`.
    pub fn put(&self, key: String, reply: &Value, presentation: Value, now: DateTime<Utc>) {
        let Some(expires) = reply
            .get("expiresAt")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
        else {
            return;
        };
        let Ok(ttl) = chrono::Duration::from_std(LEAF_TTL) else {
            return;
        };
        let until = (now + ttl).min(expires - chrono::Duration::seconds(LEAF_MARGIN_SECS));
        if until <= now {
            return;
        }
        if let Ok(mut kept) = self.kept.lock() {
            kept.insert(key, (until, presentation));
        }
    }

    /// Drop every leaf kept for `room_id`.
    pub fn forget(&self, room_id: &str) {
        let prefix = format!("{room_id}\n");
        if let Ok(mut kept) = self.kept.lock() {
            kept.retain(|k, _| !k.starts_with(&prefix));
        }
    }

    /// Drop every kept leaf.
    pub fn clear(&self) {
        if let Ok(mut kept) = self.kept.lock() {
            kept.clear();
        }
    }
}

/// `vta`, with its `read` leaves kept in `leaves` between passes.
pub struct WithLeaves<'a, V> {
    pub vta: &'a V,
    pub leaves: &'a LeafCache,
}

impl<V: ReadVta> ReadVta for WithLeaves<'_, V> {
    fn present_read(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>> {
        self.vta.present_read(room_id)
    }
    fn present_read_with(
        &self,
        room_id: &str,
        ext: Option<Value>,
    ) -> impl Future<Output = Result<Value, VtaError>> {
        self.vta.present_read_with(room_id, ext)
    }
    fn leaves(&self) -> Option<&LeafCache> {
        Some(self.leaves)
    }
}

/// The reverse-DNS name the read grant travels under on `present` (Keyring's application id; **assumption** of the
/// room read proposal, section 4.2).
pub const KEYRING_EXT: &str = "edu.harvard.seas.atl.keyring";

/// How long a `present` with `ext` may take, as the SDK's own room calls allow.
const PRESENT_TIMEOUT_SECS: u64 = 30;

/// The `ext` a `read` present carries for `room`: its read grant, unchanged, under [`KEYRING_EXT`], while the grant is
/// active by this machine's clock; `None` otherwise (a room in mentions only presents as before).
pub fn grant_ext(room: &super::room_offer::OfferedRoom, now: DateTime<Utc>) -> Option<Value> {
    room.active_grant(now)?;
    let grant = room.read_grant.clone()?;
    Some(json!({ KEYRING_EXT: { "readGrant": grant } }))
}

impl ReadVta for vta_sdk::client::VtaClient {
    fn present_read(&self, room_id: &str) -> impl Future<Output = Result<Value, VtaError>> {
        self.room_present(room_id, "read")
    }

    async fn present_read_with(
        &self,
        room_id: &str,
        ext: Option<Value>,
    ) -> Result<Value, VtaError> {
        let Some(ext) = ext else {
            return self.room_present(room_id, "read").await;
        };
        self.dispatch_trust_task(
            vta_sdk::trust_tasks::TASK_ROOMS_KEYS_PRESENT_0_2,
            json!({ "roomId": room_id, "action": "read", "ext": ext }),
            PRESENT_TIMEOUT_SECS,
        )
        .await
    }
}

/// Why a room was not read, each in its own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadRefusal {
    /// Not a room Keyring offered this agent under the current pairing. Nothing was asked of anyone.
    RoomNotOffered(String),
    /// The VTA gave no `read` leaf.
    NoReadLeaf(String),
    /// The host's DID document names no single `TrustTaskHTTPS` endpoint, or one this reader may not reach.
    NoReachableEndpoint(String),
    /// The host could not be reached, or its answer read.
    HostUnreachable(String),
    /// An answer is not signed by the host's own DID, does not verify as it, or is not addressed to this agent.
    AnswerNotFromHost(String),
    /// The host refused the listing, with its code.
    HostRefused(String),
    /// The host's answer is not a listing.
    Malformed(String),
}

impl ReadRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::RoomNotOffered(_) => "room-not-offered",
            Self::NoReadLeaf(_) => "no-read-leaf",
            Self::NoReachableEndpoint(_) => "no-reachable-endpoint",
            Self::HostUnreachable(_) => "host-unreachable",
            Self::AnswerNotFromHost(_) => "answer-not-from-host",
            Self::HostRefused(_) => "host-refused",
            Self::Malformed(_) => "malformed",
        }
    }
}

fn from_answer(refusal: WriteRefusal) -> ReadRefusal {
    match refusal {
        WriteRefusal::HostRefused(code) => ReadRefusal::HostRefused(code),
        WriteRefusal::AnswerNotFromHost(why) => ReadRefusal::AnswerNotFromHost(why),
        other => ReadRefusal::Malformed(other.code().to_string()),
    }
}

/// One room's place, as kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoomPlace {
    /// The `chatDid` that offered the room when this place was taken.
    pub offered_by: String,
    /// The highest version read.
    pub watermark: u64,
    /// Still taking a baseline: nothing is delivered until a listing is read to its end.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub baselining: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Places {
    version: u8,
    rooms: BTreeMap<String, RoomPlace>,
}

/// The places kept beside `config_path`. A file that is there and cannot be read is moved aside
/// (`connect-room-reads.json.unreadable-<when>`) and logged, and every room starts a new baseline, which delivers
/// nothing.
fn load_places(config_path: &Path) -> Places {
    let path = state_path(config_path);
    let read = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Places::default(),
        read => read.map_err(anyhow::Error::from),
    };
    match read.and_then(|raw| serde_json::from_str(&raw).map_err(anyhow::Error::from)) {
        Ok(places) => places,
        Err(e) => {
            let aside = crate::config::aside_path(&path, chrono::Utc::now());
            let moved = std::fs::rename(&path, &aside);
            tracing::warn!(error = %e, aside = %aside.display(), moved = moved.is_ok(), "the rooms' read places could not be read, so each room starts a new baseline");
            Places::default()
        }
    }
}

/// The place kept for `room_id`, if any.
pub fn place(config_path: &Path, room_id: &str) -> Option<RoomPlace> {
    load_places(config_path).rooms.remove(room_id)
}

/// Forget `room_id`'s place, so the room, if offered again, starts a new baseline (which delivers nothing).
pub fn forget(config_path: &Path, room_id: &str) -> anyhow::Result<()> {
    let mut places = load_places(config_path);
    if places.rooms.remove(room_id).is_none() {
        return Ok(());
    }
    let path = state_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&places)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// What one poll read.
#[derive(Debug, Clone, PartialEq)]
pub struct Polled {
    pub room_id: String,
    /// The `chatDid` that offered the room.
    pub offered_by: String,
    /// The records changed since the watermark, with their bodies, to classify ([`super::room_events::on_record`]).
    /// Empty on a baseline. The agent's own records and tombstones are left out of the bodies asked for: an own
    /// record is not here, and a tombstone is here without a body.
    pub records: Vec<RoomRecord>,
    /// The highest version listed: the watermark [`commit`] sets.
    pub through: u64,
    /// This poll is (part of) a room's first baseline, and delivered nothing.
    pub baseline: bool,
    /// The listing was read to its end.
    pub complete: bool,
    /// Listed records whose body the host would not give, with its code. Passed over.
    pub unread: Vec<(String, String)>,
    /// The keys of the agent's own live records in the listing, of a baseline too, for [`super::room_own`]: a reply
    /// to one is addressed to the agent.
    pub own_keys: Vec<String>,
    /// The host's stored time of each record whose body was read, by key (`bodyStoredAt`, else `updatedAt`).
    pub times: BTreeMap<String, String>,
    /// When the host first stored each record whose body was read (`createdAt`), by key, where the host said.
    pub created: BTreeMap<String, String>,
}

/// When the host stored a record's current body, as its `get` answer says.
fn stored_at(got: &Value) -> Option<String> {
    text(got, "bodyStoredAt").or_else(|| text(got, "updatedAt"))
}

/// Move `polled.room_id`'s watermark to `polled.through`, once the caller has handled what it read.
pub fn commit(config_path: &Path, polled: &Polled) -> anyhow::Result<()> {
    let mut places = load_places(config_path);
    places.version = 1;
    places.rooms.insert(
        polled.room_id.clone(),
        RoomPlace {
            offered_by: polled.offered_by.clone(),
            watermark: polled.through,
            // A baseline lasts until a listing is read to its end; a long incremental listing is only read in parts.
            baselining: polled.baseline && !polled.complete,
        },
    );
    let path = state_path(config_path);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    crate::config::write_owner_only(&tmp, &serde_json::to_string_pretty(&places)?)?;
    std::fs::rename(&tmp, &path).inspect_err(|_| {
        std::fs::remove_file(&tmp).ok();
    })?;
    crate::config::sync_folder_of(&path)?;
    Ok(())
}

/// One signed request to the host, and its checked answer's payload.
pub(crate) async fn ask(
    host: &impl HostPort,
    endpoint: &str,
    key_a: &HolderKey,
    agent_did: &str,
    host_did: &str,
    task: &str,
    payload: Value,
) -> anyhow::Result<Result<Value, ReadRefusal>> {
    let request = build_signed_with(task, payload, key_a, host_did)
        .await
        .map_err(|e| anyhow::anyhow!("the read request could not be signed: {e}"))?;
    let raw = match host.post(endpoint, request).await {
        Ok(r) => r,
        Err(e) => return Ok(Err(ReadRefusal::HostUnreachable(e))),
    };
    Ok(check_answer(&raw, host_did, agent_did, host.resolver())
        .await
        .map_err(from_answer))
}

fn text(v: &Value, member: &str) -> Option<String> {
    v.get(member).and_then(Value::as_str).map(str::to_string)
}

/// What reading an offered room starts from, once D52's first bounds held: the room as offered, the host's endpoint,
/// and a `read` leaf.
pub(crate) struct Reach {
    pub(crate) room: super::room_offer::OfferedRoom,
    pub(crate) endpoint: String,
    pub(crate) presentation: Value,
}

/// D52's bounds 1, 2 and 6, then a `read` leaf: only a room the current pairing offered, before anything is asked of
/// anyone; the endpoint the host DID's document names, `https` on a public host name; and the leaf, minted only for a
/// host that passed those checks. Shared by [`poll`] and the recall reads ([`read_records`], [`read_record`]).
pub(crate) async fn reach(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    room_id: &str,
) -> Result<Reach, ReadRefusal> {
    // 1. Only a room the current pairing offered, before anything is asked of anyone.
    let Some(room) = super::room_offer::current(config_path)
        .into_iter()
        .find(|r| r.room_id == room_id)
    else {
        return Err(ReadRefusal::RoomNotOffered(room_id.to_string()));
    };
    // 2 and 6. The endpoint the host DID's document names, and only a public host name over https.
    let document = host
        .host_document(&room.host_did)
        .await
        .map_err(ReadRefusal::NoReachableEndpoint)?;
    let Some(endpoint) = trust_task_endpoint(&document) else {
        return Err(ReadRefusal::NoReachableEndpoint(format!(
            "the host's DID document names no single {} service",
            super::room_write::HOST_SERVICE
        )));
    };
    endpoint_allowed(&endpoint).map_err(ReadRefusal::NoReachableEndpoint)?;
    // The leaf is minted only for a host that passed the checks above, or one kept from an earlier pass is used again.
    let now = Utc::now();
    let ext = grant_ext(&room, now);
    let key = LeafCache::key(room_id, &room.offered_by, ext.as_ref());
    if let Some(presentation) = vta.leaves().and_then(|c| c.get(&key, now)) {
        return Ok(Reach {
            room,
            endpoint,
            presentation,
        });
    }
    let presentation = match vta.present_read_with(room_id, ext).await {
        Ok(reply) => {
            let presentation = reply
                .get("presentation")
                .cloned()
                .unwrap_or_else(|| reply.clone());
            if let Some(leaves) = vta.leaves() {
                leaves.put(key, &reply, presentation.clone(), now);
            }
            presentation
        }
        Err(e) => {
            if let Some(leaves) = vta.leaves() {
                leaves.forget(room_id);
            }
            return Err(ReadRefusal::NoReadLeaf(e.to_string()));
        }
    };
    Ok(Reach {
        room,
        endpoint,
        presentation,
    })
}

/// Read `room_id` once, within D52's bounds: everything changed since its watermark, with each live record's body.
pub async fn poll(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
) -> anyhow::Result<Result<Polled, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let kept = place(config_path, room_id).filter(|p| p.offered_by == room.offered_by);
    let since = kept.as_ref().map(|p| p.watermark);
    let baseline = kept.as_ref().is_none_or(|p| p.baselining);
    // 3 and 4. The listing, page by page, each request signed as K_a and each answer checked as the host's.
    let mut listed: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut complete = false;
    for _ in 0..MAX_PAGES {
        let mut payload = json!({ "roomId": room_id, "presentation": presentation, "limit": PAGE_LIMIT, "order": ORDER });
        if let Some(v) = since {
            payload["sinceVersion"] = json!(v);
        }
        if let Some(c) = &cursor {
            payload["cursor"] = json!(c);
        }
        let answer = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            LIST,
            payload,
        )
        .await?
        {
            Ok(a) => a,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(records) = answer.get("records").and_then(Value::as_array) else {
            return Ok(Err(ReadRefusal::Malformed(
                "the listing has no records".into(),
            )));
        };
        if records.len() > PAGE_LIMIT as usize {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host listed {} records on a page of {PAGE_LIMIT}",
                records.len()
            ))));
        }
        listed.extend(records.iter().cloned());
        match text(&answer, "nextCursor") {
            Some(next) => cursor = Some(next),
            None => {
                complete = true;
                break;
            }
        }
    }
    let mut through = since.unwrap_or(0);
    let mut last: Option<u64> = None;
    for record in &listed {
        let Some(version) = record.get("version").and_then(Value::as_u64) else {
            return Ok(Err(ReadRefusal::Malformed(
                "a listed record has no version".into(),
            )));
        };
        if text(record, "key").is_none() {
            return Ok(Err(ReadRefusal::Malformed(
                "a listed record has no key".into(),
            )));
        }
        // The order the watermark rests on: strictly ascending, and above the watermark.
        if last.is_some_and(|l| version <= l) || since.is_some_and(|s| version <= s) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host did not list in ascending version above the watermark (version {version})"
            ))));
        }
        last = Some(version);
        through = through.max(version);
    }
    // Members' names, for the owner's report (it names a member as the room does), from every listing that passed its
    // checks, a baseline's included: each `memberProfile` row's current body is read from the host like any record,
    // under the same bounds; a tombstone (which carries no `kind`) or a record that is no longer one is dropped by its
    // key.
    for meta in &listed {
        let key = text(meta, "key").unwrap_or_default();
        let kind = text(meta, "kind");
        let retracted = text(meta, "status").as_deref() == Some("retracted");
        let profile = super::others::names::KIND;
        let drop_key = |config_path: &Path| {
            if super::others::names::holds(config_path, room_id, &key)
                && let Err(e) = super::others::names::forget(config_path, room_id, &key)
            {
                tracing::warn!(room = %room_id, error = %e, "a member's name could not be dropped");
            }
        };
        // A record that is no longer a member's name, whether retracted, of another kind, or rewritten to a body with
        // no `kind` at all (which an open room's listing leaves `kind` off), names no one from now on.
        if retracted || kind.as_deref() != Some(profile) {
            drop_key(config_path);
            continue;
        }
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(_)) => continue,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        // The current version's author, as the host recorded it; a row with none is passed over.
        let Some(author) = text(&got, "author") else {
            continue;
        };
        let cleartext = got
            .get("cleartext")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // Edited into another kind between the listing and the get: it is no longer a member's name.
        if cleartext.get("kind").and_then(Value::as_str) != Some(profile) {
            drop_key(config_path);
            continue;
        }
        let stored = text(&got, "bodyStoredAt").or_else(|| text(&got, "updatedAt"));
        if let Err(e) = super::others::names::offer(
            config_path,
            room_id,
            &key,
            &author,
            &cleartext,
            stored.as_deref(),
            got.get("version").and_then(Value::as_u64),
        ) {
            tracing::warn!(room = %room_id, error = %e, "a member's name could not be kept");
        }
    }
    let mut polled = Polled {
        room_id: room_id.to_string(),
        offered_by: room.offered_by.clone(),
        records: Vec::new(),
        through,
        baseline,
        complete,
        unread: Vec::new(),
        own_keys: listed
            .iter()
            .filter(|m| {
                text(m, "createdBy").as_deref() == Some(agent_did)
                    && text(m, "status").as_deref() != Some("retracted")
            })
            .filter_map(|m| text(m, "key"))
            .collect(),
        times: BTreeMap::new(),
        created: BTreeMap::new(),
    };
    if !complete {
        tracing::info!(room = %room_id, pages = MAX_PAGES, through, "the room changed by more than a poll reads; what was read is delivered and the next poll continues from it");
    }
    if polled.baseline {
        return Ok(Ok(polled));
    }
    // Each live record's body, from the host, checked as the host's. An own record is not asked for.
    for meta in listed {
        let key = text(&meta, "key").unwrap_or_default();
        let version = meta.get("version").and_then(Value::as_u64).unwrap_or(0);
        let created_by = text(&meta, "createdBy");
        if created_by.as_deref() == Some(agent_did) {
            continue;
        }
        let status = text(&meta, "status");
        if status.as_deref() == Some("retracted") {
            polled.records.push(RoomRecord {
                key,
                version,
                status,
                created_by,
                author: text(&meta, "author"),
                cleartext: None,
            });
            continue;
        }
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(code)) => {
                polled.unread.push((key, code));
                continue;
            }
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        if let Some(at) = stored_at(&got) {
            polled.times.insert(key.clone(), at);
        }
        if let Some(at) = text(&got, "createdAt").or_else(|| text(&meta, "createdAt")) {
            polled.created.insert(key.clone(), at);
        }
        polled.records.push(RoomRecord {
            key,
            version: got
                .get("version")
                .and_then(Value::as_u64)
                .unwrap_or(version),
            status: text(&got, "status"),
            created_by: text(&got, "createdBy").or(created_by),
            author: text(&got, "author").or_else(|| text(&meta, "author")),
            cleartext: got.get("cleartext").and_then(Value::as_object).cloned(),
        });
    }
    Ok(Ok(polled))
}

/// Every live record of an offered room, from its host and within D52's bounds, as [`poll`] reads it but with no
/// watermark, no baseline and nothing kept: what recall reads of a room Keyring offered this agent. An agent holds
/// `room-present` and never `room-open` (plan §3.6), so the member's path, `rooms/keys/browse` and `rooms/keys/read`
/// through the VTA, is refused to it; this is D53's path instead.
///
/// The answers are the host's `rooms/records/get/0.3` payloads, newest first and at most `max`. Left out: a retracted
/// record, a member's name record ([`super::others::names::KIND`]) and the agent's own. A record whose body the host
/// would not give is passed over. The listing is read oldest first, at most [`MAX_PAGES`] pages, so in a room with more
/// records than that the newest ones past it are not read.
#[allow(clippy::too_many_arguments)]
pub async fn read_records(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
    max: usize,
) -> anyhow::Result<Result<Vec<Value>, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // The offer's opt-outs and those read here after the baseline (step R4).
    let room = super::room_opt_out::with_read(config_path, room);
    let mut listed: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut payload = json!({ "roomId": room_id, "presentation": presentation, "limit": PAGE_LIMIT, "order": ORDER });
        if let Some(c) = &cursor {
            payload["cursor"] = json!(c);
        }
        let answer = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            LIST,
            payload,
        )
        .await?
        {
            Ok(a) => a,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(records) = answer.get("records").and_then(Value::as_array) else {
            return Ok(Err(ReadRefusal::Malformed(
                "the listing has no records".into(),
            )));
        };
        listed.extend(records.iter().cloned());
        match text(&answer, "nextCursor") {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let mut rows: Vec<(String, u64)> = listed
        .iter()
        .filter(|m| text(m, "status").as_deref() != Some("retracted"))
        .filter(|m| text(m, "kind").as_deref() != Some(super::others::names::KIND))
        .filter(|m| text(m, "createdBy").as_deref() != Some(agent_did))
        .filter_map(|m| Some((text(m, "key")?, m.get("version").and_then(Value::as_u64)?)))
        .collect();
    rows.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
    rows.truncate(max);
    let mut out = Vec::new();
    let mut taken = 0usize;
    for (key, _) in rows {
        let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
        let got = match ask(
            host,
            &endpoint,
            key_a,
            agent_did,
            &room.host_did,
            GET,
            payload,
        )
        .await?
        {
            Ok(g) => g,
            Err(ReadRefusal::HostRefused(_)) => continue,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if text(&got, "key").as_deref() != Some(key.as_str()) {
            return Ok(Err(ReadRefusal::Malformed(format!(
                "the host answered for another record than {key}"
            ))));
        }
        let Some(got) = recall_bounded(&room, got) else {
            continue;
        };
        let size = cleartext_bytes(&got);
        if taken + size > MAX_RECALL_BYTES_PER_ROOM {
            break;
        }
        taken += size;
        out.push(got);
    }
    Ok(Ok(out))
}

/// The most bytes of one room's post text recall takes in one call (step R4's private-chat bound; **assumption** of
/// the room read proposal, section 4.2, with the room session's 12 KiB as its fallback). Newest first: older posts past
/// it are not read.
pub const MAX_RECALL_BYTES_PER_ROOM: usize = 64 * 1024;

/// The bytes of a host answer's open body's text members.
fn cleartext_bytes(got: &Value) -> usize {
    got.get("cleartext")
        .and_then(Value::as_object)
        .map(|c| c.values().filter_map(Value::as_str).map(str::len).sum())
        .unwrap_or(0)
}

/// A host answer as the private chat's recall may take it (step R4): `None` for a post by a member who opted out
/// (`optedOut`), one marked `agentContext: "exclude"`, or, where the offer named its notice's time (`offerNoticeAt`), one
/// whose host `createdAt` is earlier or absent. Each text member of the open body is cut to
/// [`super::room_recent::MAX_TEXT_CHARS`] characters.
pub fn recall_bounded(room: &super::room_offer::OfferedRoom, mut got: Value) -> Option<Value> {
    let author = text(&got, "createdBy").or_else(|| text(&got, "author"));
    if author.is_some_and(|a| room.opted_out.contains(&a)) {
        return None;
    }
    if got
        .get("cleartext")
        .and_then(Value::as_object)
        .is_some_and(super::room_recent::excluded)
    {
        return None;
    }
    if let Some(floor) = room.offer_notice_at
        && !super::room_recent::created_not_before(text(&got, "createdAt").as_deref(), floor)
    {
        return None;
    }
    if let Some(body) = got.get_mut("cleartext").and_then(Value::as_object_mut) {
        for value in body.values_mut() {
            if let Some(t) = value.as_str()
                && let Some((at, _)) = t.char_indices().nth(super::room_recent::MAX_TEXT_CHARS)
            {
                *value = Value::String(format!("{}…", &t[..at]));
            }
        }
    }
    Some(got)
}

/// One record of an offered room by `key`, from its host, as [`read_records`] reads each: for `memory_get`. `None` when
/// the host has no such record or will not give it.
#[allow(clippy::too_many_arguments)]
pub async fn read_record(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
    key: &str,
) -> anyhow::Result<Result<Option<Value>, ReadRefusal>> {
    let Reach {
        room,
        endpoint,
        presentation,
    } = match reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // The offer's opt-outs and those read here after the baseline (step R4).
    let room = super::room_opt_out::with_read(config_path, room);
    let payload = json!({ "roomId": room_id, "key": key, "presentation": presentation });
    let got = match ask(
        host,
        &endpoint,
        key_a,
        agent_did,
        &room.host_did,
        GET,
        payload,
    )
    .await?
    {
        Ok(g) => g,
        Err(ReadRefusal::HostRefused(_)) => return Ok(Ok(None)),
        Err(refusal) => return Ok(Err(refusal)),
    };
    if text(&got, "key").as_deref() != Some(key) {
        return Ok(Err(ReadRefusal::Malformed(format!(
            "the host answered for another record than {key}"
        ))));
    }
    // Within the private chat's bounds, as recall reads the room (step R4).
    Ok(Ok(recall_bounded(&room, got)))
}

/// A paired agent's offered rooms for recall, read from their hosts ([`read_records`], [`read_record`]): any other room
/// is `None`, and so is read as a member.
pub struct FromHosts<'a, V, H> {
    pub config_path: &'a Path,
    pub vta: &'a V,
    pub host: &'a H,
    pub key_a: &'a HolderKey,
    pub agent_did: &'a str,
}

impl<V: ReadVta, H: HostPort> FromHosts<'_, V, H> {
    fn is_offered(&self, room_id: &str) -> bool {
        super::room_offer::current(self.config_path)
            .iter()
            .any(|r| r.room_id == room_id)
    }
}

impl<V: ReadVta, H: HostPort> crate::rooms::OfferedRooms for FromHosts<'_, V, H> {
    async fn read(&self, room_id: &str) -> Option<anyhow::Result<Vec<Value>>> {
        if !self.is_offered(room_id) {
            return None;
        }
        Some(
            match read_records(
                self.config_path,
                self.vta,
                self.host,
                self.key_a,
                self.agent_did,
                room_id,
                crate::rooms::MAX_ROOM_RECORDS,
            )
            .await
            {
                Ok(Ok(answers)) => Ok(answers),
                Ok(Err(refusal)) => Err(anyhow::anyhow!(
                    "the room's host was not read ({}): {refusal:?}",
                    refusal.code()
                )),
                Err(e) => Err(e),
            },
        )
    }

    async fn get(&self, room_id: &str, key: &str) -> Option<anyhow::Result<Option<Value>>> {
        if !self.is_offered(room_id) {
            return None;
        }
        Some(
            match read_record(
                self.config_path,
                self.vta,
                self.host,
                self.key_a,
                self.agent_did,
                room_id,
                key,
            )
            .await
            {
                Ok(Ok(answer)) => Ok(answer),
                Ok(Err(refusal)) => Err(anyhow::anyhow!(
                    "the room's host was not read ({}): {refusal:?}",
                    refusal.code()
                )),
                Err(e) => Err(e),
            },
        )
    }
}
