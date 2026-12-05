//! Faster room reads: the owner's `serve` asks each offered room's host to signal it when the room moves
//! (`rooms/watch/0.1`), and a signal wakes the poll at once ([`super::room_poll::Schedule::signalled`]). The poll at
//! [`super::room_read::POLL_INTERVAL`] stays, so a lost signal costs what a read without a watch costs.
//!
//! **What VTI serves.** The VTA's own `rooms/keys/watch` is refused to a delegate. The host's `rooms/watch/0.1` is
//! authorized exactly as a listing, a `read` presentation for that room, which is the leaf the agent already mints to
//! read the room ([`super::room_read`]). The host sends one content-free `rooms/changed/0.1` signal to the address the
//! watch names once the room moves past the watermark, after its own short delay or at once where the room's signal
//! delay is `none`, and then the watch is spent. So a watch is armed again after each signal and after each read that
//! moved the watermark ([`Watches::due`]); a live watch (`rooms/watch/0.2`) is not needed for that.
//!
//! **The address** is a one-time `did:peer` signed in on the agent's mediator ([`RoomMailbox`]), its own socket, so
//! `K_a`'s one connection is untouched. Its DID document advertises DIDComm alone, so a host signals over DIDComm
//! authcrypt, which proves its sender. A signal counts only when the transport proved it came from the room's own host
//! ([`read_signal`]); anything else at the address is dropped.
//!
//! **Its lease is short** ([`LEASE`], renewed before it ends): the address is new in each `serve`, so a watch left by
//! an earlier one lapses soon instead of holding one of the host's per-member watches for days.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use serde_json::{Value, json};
use vta_sdk::trust_task_sign::HolderKey;

use super::room_offer::OfferedRoom;
use super::room_read::{self, ReadRefusal, ReadVta};
use super::room_write::HostPort;

/// The host task that arms a one-shot watch.
pub const WATCH: &str = "https://trusttasks.org/spec/rooms/watch/0.1";
/// The host's signal to a watch's address.
pub const CHANGED: &str = "https://trusttasks.org/spec/rooms/changed/0.1";
/// The DIDComm message a Trust Task document travels in: its `body` is the document.
pub const DIDCOMM_ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
/// How long a watch is asked to last. Renewed [`RENEW_BEFORE`] before it ends.
pub const LEASE: Duration = Duration::from_secs(10 * 60);
/// How long before a lease ends the watch is armed again.
pub const RENEW_BEFORE: Duration = Duration::from_secs(2 * 60);
/// How long a room whose watch could not be armed waits before it is tried again.
pub const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);

/// A DID without its fragment.
fn party(did: &str) -> &str {
    did.split('#').next().unwrap_or(did)
}

/// The room a message at the watch `address` signals, or `None` to drop it.
///
/// `message` is the unpacked DIDComm message; `sender` is the sender the transport proved (authcrypt), `None` when it
/// proved none. `Some` only for all of: a Trust Task envelope whose document is `rooms/changed/0.1`; addressed to
/// `address` when it names a recipient; for a room in `rooms` (the current pairing's offered rooms); from that room's
/// own host, by the proven sender and by the document's `issuer` when it names one; with a `latestVersion` of 1 or more.
pub fn read_signal(
    message: &Value,
    sender: Option<&str>,
    address: &str,
    rooms: &[OfferedRoom],
) -> Option<String> {
    let sender = sender?;
    if message.get("type")?.as_str()? != DIDCOMM_ENVELOPE {
        return None;
    }
    let doc = message.get("body")?;
    if doc.get("type")?.as_str()?.split('#').next()? != CHANGED {
        return None;
    }
    if let Some(to) = doc.get("recipient")
        && party(to.as_str()?) != party(address)
    {
        return None;
    }
    let payload = doc.get("payload")?;
    let room_id = payload.get("roomId")?.as_str()?;
    if payload.get("latestVersion")?.as_u64()? < 1 {
        return None;
    }
    let room = rooms.iter().find(|r| r.room_id == room_id)?;
    if party(sender) != party(&room.host_did) {
        return None;
    }
    if let Some(issuer) = doc.get("issuer")
        && party(issuer.as_str()?) != party(&room.host_did)
    {
        return None;
    }
    Some(room_id.to_string())
}

/// Ask `room_id`'s host for one signal to `address` once the room moves past `since` (the reader's watermark; absent
/// before the first read, when the host watches from its latest version). The same bounds as a read: only an offered
/// room, the host's own endpoint, and a `read` leaf ([`room_read::reach`]).
#[allow(clippy::too_many_arguments)]
pub async fn arm(
    config_path: &Path,
    vta: &impl ReadVta,
    host: &impl HostPort,
    key_a: &HolderKey,
    agent_did: &str,
    room_id: &str,
    address: &str,
    since: Option<u64>,
) -> anyhow::Result<Result<(), ReadRefusal>> {
    let reach = match room_read::reach(config_path, vta, host, room_id).await {
        Ok(r) => r,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut payload = json!({
        "roomId": room_id,
        "presentation": reach.presentation,
        "address": address,
        "leaseSeconds": LEASE.as_secs(),
    });
    if let Some(v) = since {
        payload["sinceVersion"] = json!(v);
    }
    Ok(room_read::ask(
        host,
        &reach.endpoint,
        key_a,
        agent_did,
        &reach.room.host_did,
        WATCH,
        payload,
    )
    .await?
    .map(|_| ()))
}

/// What one room's watch is, as far as this `serve` knows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// Armed at the host for `address` past `since`, until `until`.
    Armed {
        address: String,
        since: Option<u64>,
        until: Instant,
    },
    /// Not armed: the host refused or could not be reached. Tried again at `retry`.
    Failed { retry: Instant },
}

/// The watches this `serve` armed, one per room. Pure: the clock is passed in.
#[derive(Debug, Default)]
pub struct Watches {
    held: HashMap<String, Held>,
}

impl Watches {
    /// Whether `room_id` needs arming for `address` past `since` at `now`: never armed; armed for another address;
    /// armed past another watermark (a read moved it, so the host signalled or is about to, and the watch is spent);
    /// its lease about to end; or spent by a signal. A room whose arming failed waits [`RETRY_AFTER`].
    pub fn due(&self, room_id: &str, address: &str, since: Option<u64>, now: Instant) -> bool {
        match self.held.get(room_id) {
            None => true,
            Some(Held::Failed { retry }) => now >= *retry,
            Some(Held::Armed {
                address: a,
                since: s,
                until,
            }) => a != address || *s != since || now + RENEW_BEFORE >= *until,
        }
    }

    /// The host armed `room_id`'s watch at `now`.
    pub fn armed(&mut self, room_id: &str, address: &str, since: Option<u64>, now: Instant) {
        self.held.insert(
            room_id.to_string(),
            Held::Armed {
                address: address.to_string(),
                since,
                until: now + LEASE,
            },
        );
    }

    /// The host did not arm `room_id`'s watch at `now`.
    pub fn failed(&mut self, room_id: &str, now: Instant) {
        self.held.insert(
            room_id.to_string(),
            Held::Failed {
                retry: now + RETRY_AFTER,
            },
        );
    }

    /// `room_id`'s watch signalled, so the host has dropped it.
    pub fn fired(&mut self, room_id: &str) {
        self.held.remove(room_id);
    }

    /// Only the rooms still offered are kept.
    pub fn keep_only(&mut self, rooms: &[OfferedRoom]) {
        self.held
            .retain(|id, _| rooms.iter().any(|r| &r.room_id == id));
    }
}

/// What `serve`'s room loop reads signals from: the watch address, and the messages that reached it since the last
/// look, each with the sender its transport proved. Never blocks.
pub trait WatchMailbox {
    /// The address watches are armed for; `None` while there is none (no mailbox, or it is not open yet).
    fn address(&self) -> Option<String>;
    /// The messages that arrived since the last call.
    fn drain(&self) -> Vec<(Value, Option<String>)>;
}

/// No watch: the rooms are polled at their interval only.
pub struct NoWatch;

impl WatchMailbox for NoWatch {
    fn address(&self) -> Option<String> {
        None
    }
    fn drain(&self) -> Vec<(Value, Option<String>)> {
        Vec::new()
    }
}

/// The mailbox as the room loop sees it: the address while one is open, and what arrived, filled by [`keep_mailbox`].
#[derive(Default)]
pub struct SharedMailbox {
    address: std::sync::Mutex<Option<String>>,
    arrived: std::sync::Mutex<Vec<(Value, Option<String>)>>,
}

impl SharedMailbox {
    fn set_address(&self, address: Option<String>) {
        *self.address.lock().unwrap_or_else(|p| p.into_inner()) = address;
    }

    /// Keep what arrived, at most [`MAX_ARRIVED`]: the room loop drains it only while it reads the rooms, and a signal
    /// only wakes a read, so the oldest are dropped first and nothing is lost but a repeat wake.
    fn push(&self, got: impl IntoIterator<Item = (Value, Option<String>)>) {
        let mut arrived = self.arrived.lock().unwrap_or_else(|p| p.into_inner());
        arrived.extend(got);
        let over = arrived.len().saturating_sub(MAX_ARRIVED);
        arrived.drain(..over);
    }
}

impl WatchMailbox for SharedMailbox {
    fn address(&self) -> Option<String> {
        self.address
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    fn drain(&self) -> Vec<(Value, Option<String>)> {
        std::mem::take(&mut *self.arrived.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

/// The most messages kept for the room loop between two of its reads.
pub const MAX_ARRIVED: usize = 64;

/// How long one live read of the mailbox waits.
const READ_WAIT: Duration = Duration::from_secs(5);
/// How often the mailbox also asks the mediator for what it holds (a socket that dropped and came back is not pushed
/// what was queued meanwhile).
const CATCH_UP_EVERY: Duration = Duration::from_secs(30);
/// How long a mailbox that would not open, or failed, waits before it is opened again.
const REOPEN_AFTER: Duration = Duration::from_secs(60);

/// Sleep up to `d`, ending early once `stop` is set.
async fn nap(d: Duration, stop: &std::sync::atomic::AtomicBool) {
    let until = Instant::now() + d;
    while Instant::now() < until && !stop.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_secs(1).min(until - Instant::now())).await;
    }
}

/// Keep a [`RoomMailbox`] open while the current pairing has offered rooms, and pass what reaches it to `shared`, until
/// `stop`. With no offered rooms nothing is opened, so no socket is held for an agent without rooms. `mediator` names
/// the agent's mediator (the one its VTA's DID document names). The address is withdrawn from `shared` whenever the
/// mailbox is closed, so no watch is armed for an address nobody reads.
pub async fn keep_mailbox<M, Fut>(
    config_path: &Path,
    mut mediator: M,
    shared: &SharedMailbox,
    stop: &std::sync::atomic::AtomicBool,
) where
    M: FnMut() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<String>>,
{
    use std::sync::atomic::Ordering;
    let mut open: Option<RoomMailbox> = None;
    let mut last_catch_up: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        let wanted = !super::room_offer::current(config_path).is_empty();
        match (&open, wanted) {
            (None, true) => {
                let opened = async { RoomMailbox::open(&mediator().await?).await }.await;
                match opened {
                    Ok(m) => {
                        shared.set_address(Some(m.did().to_string()));
                        open = Some(m);
                        last_catch_up = None;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "the watch address could not be opened; rooms are read at the usual cadence");
                        nap(REOPEN_AFTER, stop).await;
                    }
                }
            }
            (Some(_), false) => {
                shared.set_address(None);
                if let Some(m) = open.take() {
                    m.shutdown().await;
                }
            }
            (Some(m), true) => {
                let mut failed = false;
                if last_catch_up.is_none_or(|t| t.elapsed() >= CATCH_UP_EVERY) {
                    match m.queued().await {
                        Ok(got) => shared.push(got),
                        Err(e) => {
                            tracing::debug!(error = %e, "the watch address's queue could not be read");
                            failed = true;
                        }
                    }
                    last_catch_up = Some(Instant::now());
                }
                match m.next(READ_WAIT).await {
                    Ok(Some(got)) => shared.push([got]),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::debug!(error = %e, "the watch address could not be read");
                        failed = true;
                    }
                }
                if failed {
                    shared.set_address(None);
                    if let Some(m) = open.take() {
                        m.shutdown().await;
                    }
                    nap(REOPEN_AFTER, stop).await;
                }
            }
            (None, false) => nap(Duration::from_secs(5), stop).await,
        }
    }
    shared.set_address(None);
    if let Some(m) = open.take() {
        m.shutdown().await;
    }
}

/// A one-time `did:peer` on the agent's mediator, whose DIDComm service names that mediator, signed in on its own
/// socket. Its keys stay in this process.
pub struct RoomMailbox {
    did: String,
    account: super::pair_mailbox::AtmAccount,
}

impl RoomMailbox {
    /// Makes the address (a verification key and an encryption key, one `dm` service naming `mediator_did`), signs in
    /// as it, and lets the mediator forward messages to it.
    pub async fn open(mediator_did: &str) -> anyhow::Result<Self> {
        use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
        let (did, secrets) = DID::generate_did_peer(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            Some(mediator_did.to_string()),
        )
        .map_err(|e| anyhow!("making the watch address: {e}"))?;
        let account = super::pair_mailbox::AtmAccount::sign_in_with(&did, secrets, mediator_did)
            .await
            .context("signing in the watch address on the mediator")?;
        super::pair_mailbox::open_account(&account)
            .await
            .context("the mediator would not let the watch address receive")?;
        Ok(Self { did, account })
    }

    /// The watch address.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The next message within `wait`, with the sender authcrypt proved (`None` when it proved none).
    pub async fn next(&self, wait: Duration) -> anyhow::Result<Option<(Value, Option<String>)>> {
        let got = self
            .account
            .atm
            .message_pickup()
            .live_stream_next(&self.account.profile, Some(wait), true)
            .await
            .map_err(|e| anyhow!("reading the watch address: {e}"))?;
        Ok(got.map(|(message, meta)| {
            (
                serde_json::to_value(&message).unwrap_or(Value::Null),
                proven_sender(meta.authenticated, meta.encrypted_from_kid.as_deref()),
            )
        }))
    }

    /// What the mediator holds for the address (a socket that dropped and came back gets no push of it), each deleted
    /// once handed over.
    pub async fn queued(&self) -> anyhow::Result<Vec<(Value, Option<String>)>> {
        let got = self
            .account
            .atm
            .message_pickup()
            .send_delivery_request(&self.account.profile, Some(10), true)
            .await
            .map_err(|e| anyhow!("reading the watch address's queue: {e}"))?;
        let mut out = Vec::new();
        for (message, meta) in got {
            out.push((
                serde_json::to_value(&message).unwrap_or(Value::Null),
                proven_sender(meta.authenticated, meta.encrypted_from_kid.as_deref()),
            ));
            if let Err(e) = self
                .account
                .atm
                .delete_message_background(&self.account.profile, &meta.sha256_hash)
                .await
            {
                tracing::debug!(error = %e, "a queued signal could not be deleted");
            }
        }
        Ok(out)
    }

    /// Shuts the socket.
    pub async fn shutdown(self) {
        self.account.shutdown().await;
    }
}

/// The sender the transport proved: authcrypt's sender key's DID, and nothing for a message that was not
/// authenticated (anoncrypt or plain), whatever its `from` says.
pub fn proven_sender(authenticated: bool, encrypted_from_kid: Option<&str>) -> Option<String> {
    if !authenticated {
        return None;
    }
    encrypted_from_kid.map(|kid| party(kid).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "did:webvh:QmHost:rooms.example";
    const ROOM: &str = "did:webvh:QmRoom:rooms.example:r1";
    const ADDRESS: &str = "did:peer:2.Ez6LSwatch.Vz6Mkwatch.SeyJ0IjoiZG0ifQ";

    fn room(room_id: &str, host_did: &str) -> OfferedRoom {
        serde_json::from_value(json!({
            "roomId": room_id,
            "hostDid": host_did,
            "tier": "open",
            "issuedAt": "2026-12-05T10:00:00Z",
            "offerId": "o1",
        }))
        .unwrap_or_else(|e| panic!("an OfferedRoom for the tests: {e}"))
    }

    fn signal(room_id: &str) -> Value {
        json!({
            "id": "m1",
            "type": DIDCOMM_ENVELOPE,
            "body": {
                "id": "urn:uuid:s1",
                "type": CHANGED,
                "issuer": HOST,
                "recipient": ADDRESS,
                "payload": { "roomId": room_id, "latestVersion": 7 },
            },
        })
    }

    #[test]
    fn a_signal_from_the_rooms_own_host_names_the_room() {
        let rooms = [room(ROOM, HOST)];
        assert_eq!(
            read_signal(&signal(ROOM), Some(HOST), ADDRESS, &rooms),
            Some(ROOM.to_string())
        );
        // A key id of the host's counts as the host.
        assert_eq!(
            read_signal(
                &signal(ROOM),
                Some(&format!("{HOST}#key-1")),
                ADDRESS,
                &rooms
            ),
            Some(ROOM.to_string())
        );
    }

    #[test]
    fn a_signal_not_from_the_rooms_host_is_dropped() {
        let rooms = [room(ROOM, HOST)];
        // Another sender, even one naming the host as issuer.
        assert_eq!(
            read_signal(
                &signal(ROOM),
                Some("did:webvh:QmOther:evil.example"),
                ADDRESS,
                &rooms
            ),
            None
        );
        // No proven sender (anoncrypt or plain), whatever the message says.
        assert_eq!(read_signal(&signal(ROOM), None, ADDRESS, &rooms), None);
        // The proven host, but the document says another issuer.
        let mut other_issuer = signal(ROOM);
        other_issuer["body"]["issuer"] = json!("did:webvh:QmOther:evil.example");
        assert_eq!(
            read_signal(&other_issuer, Some(HOST), ADDRESS, &rooms),
            None
        );
        // A host that is another room's host: the room it names is not its own.
        let rooms = [
            room(ROOM, "did:webvh:QmElse:rooms.example"),
            room("r2", HOST),
        ];
        assert_eq!(
            read_signal(&signal(ROOM), Some(HOST), ADDRESS, &rooms),
            None
        );
    }

    #[test]
    fn a_signal_for_another_room_address_or_type_is_dropped() {
        let rooms = [room(ROOM, HOST)];
        // A room not offered.
        assert_eq!(
            read_signal(&signal("did:webvh:QmGone:r9"), Some(HOST), ADDRESS, &rooms),
            None
        );
        // Addressed to someone else.
        assert_eq!(
            read_signal(&signal(ROOM), Some(HOST), "did:peer:2.Eother", &rooms),
            None
        );
        // Not a signal.
        let mut not = signal(ROOM);
        not["body"]["type"] = json!("https://trusttasks.org/spec/rooms/records/list/0.8");
        assert_eq!(read_signal(&not, Some(HOST), ADDRESS, &rooms), None);
        // Not in the Trust Task envelope.
        let mut bare = signal(ROOM);
        bare["type"] = json!("https://didcomm.org/basicmessage/2.0/message");
        assert_eq!(read_signal(&bare, Some(HOST), ADDRESS, &rooms), None);
        // No version.
        let mut zero = signal(ROOM);
        zero["body"]["payload"]["latestVersion"] = json!(0);
        assert_eq!(read_signal(&zero, Some(HOST), ADDRESS, &rooms), None);
        // CONTROL: the same signal with the fragment form of its type is read.
        let mut fragment = signal(ROOM);
        fragment["body"]["type"] = json!(format!("{CHANGED}#request"));
        assert_eq!(
            read_signal(&fragment, Some(HOST), ADDRESS, &rooms),
            Some(ROOM.to_string())
        );
    }

    #[test]
    fn only_an_authenticated_sender_is_proven() {
        assert_eq!(
            proven_sender(true, Some("did:webvh:QmHost:h#k1")),
            Some("did:webvh:QmHost:h".into())
        );
        assert_eq!(proven_sender(false, Some("did:webvh:QmHost:h#k1")), None);
        assert_eq!(proven_sender(true, None), None);
    }

    #[test]
    fn a_watch_is_armed_again_when_spent_moved_renewed_or_retried() {
        let t0 = Instant::now();
        let mut w = Watches::default();
        assert!(w.due(ROOM, ADDRESS, Some(4), t0), "never armed");
        w.armed(ROOM, ADDRESS, Some(4), t0);
        assert!(
            !w.due(ROOM, ADDRESS, Some(4), t0 + Duration::from_secs(60)),
            "armed and current"
        );
        assert!(
            w.due(ROOM, ADDRESS, Some(5), t0),
            "a read moved the watermark"
        );
        assert!(w.due(ROOM, "did:peer:2.Enew", Some(4), t0), "a new address");
        assert!(
            w.due(ROOM, ADDRESS, Some(4), t0 + LEASE - RENEW_BEFORE),
            "the lease is about to end"
        );
        w.fired(ROOM);
        assert!(w.due(ROOM, ADDRESS, Some(4), t0), "spent by its signal");
        w.failed(ROOM, t0);
        assert!(
            !w.due(ROOM, ADDRESS, Some(4), t0 + Duration::from_secs(60)),
            "a refusal is not retried at once"
        );
        assert!(
            w.due(ROOM, ADDRESS, Some(4), t0 + RETRY_AFTER),
            "but is later"
        );
    }

    #[test]
    fn the_mailbox_keeps_at_most_the_newest_64() {
        let shared = SharedMailbox::default();
        shared.push((0..100).map(|i| (json!({ "n": i }), None)));
        let kept = shared.drain();
        assert_eq!(kept.len(), MAX_ARRIVED);
        assert_eq!(kept[0].0["n"], 36, "the oldest dropped first");
        assert_eq!(kept[MAX_ARRIVED - 1].0["n"], 99);
        // CONTROL: fewer than the cap are all kept.
        shared.push((0..3).map(|i| (json!({ "n": i }), None)));
        assert_eq!(shared.drain().len(), 3);
    }

    #[test]
    fn rooms_no_longer_offered_are_forgotten() {
        let t0 = Instant::now();
        let mut w = Watches::default();
        w.armed(ROOM, ADDRESS, Some(1), t0);
        w.armed("r2", ADDRESS, Some(1), t0);
        w.keep_only(&[room("r2", HOST)]);
        assert!(w.due(ROOM, ADDRESS, Some(1), t0), "forgotten");
        assert!(!w.due("r2", ADDRESS, Some(1), t0), "kept");
    }
}
