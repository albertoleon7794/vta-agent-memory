//! Room reads (steps R1 and R4) end to end, through the plugin's own code paths and nothing else: the owner side
//! (`Owner::handle`) takes a signed `room-offer` 1.4 from the chat it was introduced to, the rooms reader
//! (`poll_rooms_once`) reads a fake host that serves two rooms with signed answers, a headless room turn takes its
//! lines the way `room_inbox` does (`peek_turn_views`), the read log is written as the turn is shown the room's earlier
//! posts, and the owner side batches it into `room-read-report/1.0` for the chat. Beside it, the grants that are not
//! taken (ended, for another room, for another agent) and the private chat's recall bounds.
//!
//! The grant starts from the shared vector's own (`tests/fixtures/agent-connect/room-read-grant-1.0.json`) and the
//! member opt-out record from the shared opt-out vector (`room-agent-context-opt-out-1.0.json`), so this test and the
//! vectors describe the same documents.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::channel::{TurnSeen, peek_turn_views};
use vta_agent_memory::connect::envelope::{sign, types};
use vta_agent_memory::connect::inbox::{Paths, advance_cursor};
use vta_agent_memory::connect::mediator::InboundSink;
use vta_agent_memory::connect::owner::{Handled, Owner};
use vta_agent_memory::connect::room_offer::{self, OfferOutcome};
use vta_agent_memory::connect::room_poll::poll_rooms_once;
use vta_agent_memory::connect::room_read::{
    GET, LIST, MAX_RECALL_BYTES_PER_ROOM, ReadVta, read_records,
};
use vta_agent_memory::connect::room_read_log::{self, REPORT_TYPE, ShownRecord};
use vta_agent_memory::connect::room_recent::MAX_TEXT_CHARS;
use vta_agent_memory::connect::room_write::HostPort;
use vta_agent_memory::connect::settings::Settings;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, build_signed_with};

const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const STRANGER: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
/// A member the offer's `optedOut` names.
const OPTED: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
/// The room the grant is for (the grant vector's own room).
const ROOM: &str = "did:webvh:QmRoom:rooms.example";
/// A second room, offered mentions only.
const ROOM_B: &str = "did:webvh:QmRoomB:rooms.example";
const BASE: &str = "https://host.example/v1";
const HANDLE: &str = "notes-helper-7f3k";
const VTA_DID: &str = "did:webvh:QmVta:vta.example.org";
/// When the fake host says every post was stored: after the grant's start.
const STORED_AT: &str = "2026-12-01T11:00:00Z";

struct Party {
    did: String,
    key: HolderKey,
}

fn party() -> Party {
    let (did, private) = common::did_key();
    Party {
        key: HolderKey::from_did_key(&did, &private).unwrap(),
        did,
    }
}

fn fixture(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The shared vector's grant, as Keyring writes it, held to `agent` in `room` and running until turned off.
fn vector_grant(agent: &str, room: &str) -> Value {
    let mut grant = fixture("room-read-grant-1.0.json")["grant"].clone();
    grant["agent"] = json!(agent);
    grant["room"] = json!(room);
    grant["grantor"] = json!(OWNER);
    grant["notBefore"] = json!("2026-11-30T00:00:00Z");
    grant["endsAt"] = Value::Null;
    grant
}

/// The opt-out vector's first record body: one member keeps their posts out of agents' context.
fn vector_opt_out() -> (String, Value) {
    let v = fixture("room-agent-context-opt-out-1.0.json");
    let record = &v["cases"][0]["records"][0];
    assert_eq!(v["cases"][0]["expect"]["optedOut"][0], record["createdBy"]);
    (
        record["createdBy"].as_str().unwrap().to_string(),
        record["cleartext"].clone(),
    )
}

// --- the fakes: the agent's VTA and a host that holds two rooms -----------------------------------------------------

#[derive(Default)]
struct FakeVta {
    /// The `ext` each read presentation carried, by room.
    exts: RefCell<Vec<(String, Option<Value>)>>,
}

impl vta_agent_memory::connect::room_write::RoomVta for FakeVta {
    async fn present_write(&self, room_id: &str) -> Result<Value, VtaError> {
        Ok(json!({ "presentation": { "room": room_id, "leaf": "w" } }))
    }
    async fn check_members(&self, _: &str, _: &str, _: &Value) -> Result<(), VtaError> {
        Ok(())
    }
}

impl ReadVta for FakeVta {
    async fn present_read(&self, room_id: &str) -> Result<Value, VtaError> {
        Ok(json!({ "presentation": { "room": room_id, "leaf": "r" } }))
    }
    async fn present_read_with(
        &self,
        room_id: &str,
        ext: Option<Value>,
    ) -> Result<Value, VtaError> {
        self.exts.borrow_mut().push((room_id.to_string(), ext));
        self.present_read(room_id).await
    }
}

#[derive(Clone)]
struct Held {
    key: String,
    version: u64,
    created_by: String,
    created_at: String,
    body: Value,
}

fn held(key: &str, version: u64, by: &str, text: &str) -> Held {
    Held {
        key: key.into(),
        version,
        created_by: by.into(),
        created_at: STORED_AT.into(),
        body: json!({ "body": text }),
    }
}

/// A host holding rooms by id, answering `list` and `get` signed by its own `did:key` to the agent.
struct FakeHost {
    document: Value,
    signer: Party,
    answer_to: String,
    rooms: RefCell<BTreeMap<String, Vec<Held>>>,
    /// Every request, as posted.
    posts: RefCell<Vec<Value>>,
    resolver: TrustTaskVmResolver,
}

impl FakeHost {
    fn new(host: Party, agent_did: &str) -> Self {
        Self {
            document: json!({ "id": host.did, "service": [
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": BASE } ] }),
            signer: host,
            answer_to: agent_did.to_string(),
            rooms: RefCell::new(BTreeMap::new()),
            posts: RefCell::new(Vec::new()),
            resolver: TrustTaskVmResolver::did_key_only(),
        }
    }

    fn add(&self, room: &str, records: impl IntoIterator<Item = Held>) {
        self.rooms
            .borrow_mut()
            .entry(room.to_string())
            .or_default()
            .extend(records);
    }

    fn row(r: &Held) -> Value {
        json!({ "key": r.key, "version": r.version, "updatedAt": r.created_at, "createdAt": r.created_at,
                "createdBy": r.created_by, "author": r.created_by })
    }

    fn answer_for(&self, request: &Value) -> Value {
        let p = &request["payload"];
        let rooms = self.rooms.borrow();
        let held = rooms
            .get(p["roomId"].as_str().unwrap())
            .cloned()
            .unwrap_or_default();
        match request["type"].as_str().unwrap() {
            t if t == LIST => {
                let since = p["sinceVersion"].as_u64().unwrap_or(0);
                let mut rows: Vec<&Held> = held.iter().filter(|r| r.version > since).collect();
                rows.sort_by_key(|r| r.version);
                if p["order"].as_str().is_some_and(|o| o.contains("desc")) {
                    rows.reverse();
                }
                json!({ "records": rows.into_iter().map(Self::row).collect::<Vec<_>>() })
            }
            t if t == GET => {
                let key = p["key"].as_str().unwrap();
                let r = held.iter().find(|r| r.key == key).unwrap();
                let mut answer = Self::row(r);
                answer["cleartext"] = r.body.clone();
                answer
            }
            t if t == vta_agent_memory::connect::room_watch::WATCH => {
                json!({ "roomId": p["roomId"], "armed": true })
            }
            other => panic!("the plugin asked the host for {other}"),
        }
    }

    /// Every post text the host could give, to check none of it reached a place it must not.
    fn texts(&self) -> Vec<String> {
        self.rooms
            .borrow()
            .values()
            .flatten()
            .filter_map(|r| r.body["body"].as_str().map(str::to_string))
            .filter(|t| !t.is_empty())
            .collect()
    }
}

impl HostPort for FakeHost {
    async fn host_document(&self, _host_did: &str) -> Result<Value, String> {
        Ok(self.document.clone())
    }
    async fn post(&self, _url: &str, body: String) -> Result<String, String> {
        let request: Value = serde_json::from_str(&body).unwrap();
        self.posts.borrow_mut().push(request.clone());
        let answer = self.answer_for(&request);
        let task = request["type"].as_str().unwrap().to_string();
        build_signed_with(&task, answer, &self.signer.key, &self.answer_to)
            .await
            .map_err(|e| e.to_string())
    }
    fn resolver(&self) -> &TrustTaskVmResolver {
        &self.resolver
    }
}

// --- the lab: an agent introduced to a chat, its owner side open ----------------------------------------------------

struct Lab {
    _dir: tempfile::TempDir,
    config: PathBuf,
    agent: Party,
    chat: Party,
    owner: Owner,
    host: FakeHost,
    vta: FakeVta,
    /// The next offer's envelope number, so each is newer than the last.
    sent: u32,
}

impl Lab {
    fn new() -> Self {
        let (agent, chat, host) = (party(), party(), party());
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        let introduction = vta_agent_memory::connect::introduction::Introduction {
            id: "urn:uuid:00000000-0000-4000-8000-00000000e001".into(),
            issued_at: Utc::now() - Duration::minutes(10),
            chat_did: chat.did.clone(),
            owner_persona_did: OWNER.into(),
            mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
            vta_did: VTA_DID.into(),
        };
        std::fs::write(
            vta_agent_memory::connect::owner::introduction_path(&config),
            serde_json::to_string(&introduction).unwrap(),
        )
        .unwrap();
        Settings {
            handle: Some(HANDLE.into()),
            ..Settings::default()
        }
        .save(&Paths::beside(&config).settings)
        .unwrap();
        let owner = Owner::open(&config, &agent.did, VTA_DID, DateTime::UNIX_EPOCH)
            .unwrap()
            .with_agent_key(agent.key.clone());
        let host = FakeHost::new(host, &agent.did);
        Lab {
            _dir: dir,
            config,
            agent,
            chat,
            owner,
            host,
            vta: FakeVta::default(),
            sent: 0,
        }
    }

    /// A `room-offer` envelope from the chat carrying `payload`, handed to the owner side as the mediator would.
    async fn offer(&mut self, payload: Value) -> Handled {
        self.sent += 1;
        let issued = Utc::now() - Duration::seconds(60) + Duration::seconds(self.sent.into());
        let payload: Map<String, Value> = payload.as_object().unwrap().clone();
        let doc = sign(
            &self.chat.key,
            types::ROOM_OFFER,
            &format!("urn:uuid:00000000-0000-4000-8000-{:012}", self.sent),
            &self.agent.did,
            issued,
            payload,
        )
        .await
        .unwrap();
        let raw = json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string();
        self.owner.handle(&raw, Utc::now()).await.unwrap()
    }

    /// Room offer 1.4 for `room` on this lab's host, with `extra` members.
    async fn offer_room(&mut self, room: &str, extra: Value) {
        let mut payload = json!({ "version": "1.4", "roomId": room, "hostDid": self.host.signer.did,
                                  "tier": "open", "handleToMention": HANDLE, "contexts": [] });
        for (k, v) in extra.as_object().unwrap() {
            payload[k] = v.clone();
        }
        let handled = self.offer(payload).await;
        assert!(
            matches!(
                handled,
                Handled::RoomOffer(
                    _,
                    Ok(OfferOutcome::Added { .. } | OfferOutcome::Updated { .. })
                )
            ),
            "{handled:?}"
        );
    }

    /// One pass of the rooms reader; the number of owner mentions it kept.
    async fn pass(&self) -> usize {
        poll_rooms_once(
            &self.config,
            &self.vta,
            &self.host,
            &self.agent.key,
            &self.agent.did,
            Utc::now(),
        )
        .await
        .unwrap()
        .kept
        .len()
    }

    fn room_paths(&self) -> Paths {
        Paths::room_beside(&self.config)
    }

    /// A whole headless room turn: its first `room_inbox`, a second one, and the clean end that moves the cursor, as
    /// `room_inbox` and the turn runner do. The text of every view it was shown, and the room it handled.
    fn headless_turn(&self) -> (Vec<String>, Option<String>) {
        let paths = self.room_paths();
        let (views, seen) = peek_turn_views(&paths, &TurnSeen::default()).unwrap();
        let (again, seen) = peek_turn_views(&paths, &seen).unwrap();
        assert!(
            again.is_empty(),
            "a later call shows only what arrived since"
        );
        if seen.seq > 0 {
            advance_cursor(&paths, seen.seq).unwrap();
        }
        let shown = views
            .iter()
            .map(|v| v["content"].as_str().unwrap().to_string())
            .collect();
        (shown, seen.room)
    }

    fn recent_posts_on(&self, room: &str) -> bool {
        room_offer::current(&self.config)
            .iter()
            .any(|r| r.room_id == room && r.recent_posts)
    }
}

// --- the whole path ---------------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_offered_room_with_a_read_grant_is_read_shown_one_room_a_turn_logged_and_reported() {
    let mut lab = Lab::new();
    let agent_did = lab.agent.did.clone();
    let grant = vector_grant(&agent_did, ROOM);
    let grant_id = grant["grantId"].as_str().unwrap().to_string();
    // The owner turns reads on for room A (offer 1.4 with its grant, one member opted out) and offers room B as
    // mentions only.
    lab.offer_room(
        ROOM,
        json!({ "recentPosts": true, "readGrant": grant, "optedOut": [OPTED] }),
    )
    .await;
    lab.offer_room(ROOM_B, json!({})).await;
    assert!(lab.recent_posts_on(ROOM), "the grant is taken");
    assert!(!lab.recent_posts_on(ROOM_B), "control: no grant, no reads");

    // The first pass is a baseline in each room: what is already there is never shown.
    lab.host.add(
        ROOM,
        [held("old", 1, STRANGER, "posted before the reads were on")],
    );
    lab.host.add(
        ROOM_B,
        [held("b-old", 1, STRANGER, "room B before the agent")],
    );
    assert_eq!(lab.pass().await, 0, "the baseline delivers nothing");

    // Room A fills up: a post to share, the opted-out member's, one marked to keep out, a member opting out by record
    // (as the opt-out vector writes it) and posting after, and then the owner's mention.
    let (ada, opt_out_body) = vector_opt_out();
    lab.host.add(
        ROOM,
        [
            held("hw", 2, STRANGER, "homework: essay due Friday"),
            held("opted", 3, OPTED, "the opted-out member's own words"),
            Held {
                body: json!({ "body": "please leave me out", "agentContext": "exclude" }),
                ..held("x", 4, STRANGER, "")
            },
            Held {
                body: opt_out_body,
                ..held("oo", 5, &ada, "")
            },
            held("ada", 6, &ada, "Ada after opting out"),
            held("q", 7, OWNER, "@notes-helper-7f3k what's due this week?"),
        ],
    );
    assert_eq!(lab.pass().await, 1, "room A's mention");
    // The read presentation for room A carries the grant under Keyring's name; room B's carries none.
    let exts = lab.vta.exts.borrow().clone();
    assert!(exts.iter().any(|(r, e)| r == ROOM
        && e.as_ref().is_some_and(
            |e| e["edu.harvard.seas.atl.keyring"]["readGrant"]["grantId"] == json!(grant_id)
        )));
    assert!(
        exts.iter()
            .filter(|(r, _)| r == ROOM_B)
            .all(|(_, e)| e.is_none())
    );

    // Then a mention in room B, with a post of B's own before it.
    lab.host.add(
        ROOM_B,
        [
            held("b-ctx", 2, STRANGER, "room B's secret plans"),
            held("bq", 3, OWNER, "@notes-helper-7f3k anything new in B?"),
        ],
    );
    assert_eq!(lab.pass().await, 1, "room B's mention");
    assert!(
        !room_read_log::log_path(&lab.config).exists(),
        "nothing is logged before a turn is shown it"
    );

    // The first headless turn handles room A alone: its mention with the earlier post it may see, nothing else.
    let (shown, room) = lab.headless_turn();
    assert_eq!(room.as_deref(), Some(ROOM));
    assert_eq!(shown.len(), 1, "{shown:?}");
    let a = &shown[0];
    assert!(a.contains("what's due this week?"), "{a}");
    assert!(a.contains("homework: essay due Friday"), "the window: {a}");
    for kept_out in [
        "posted before the reads were on",
        "the opted-out member's own words",
        "please leave me out",
        "Ada after opting out",
        "room B",
        "anything new in B?",
    ] {
        assert!(!a.contains(kept_out), "{kept_out:?} in {a}");
    }

    // The read log: one line for that turn, by key, version and author, never by text.
    let raw_log = std::fs::read_to_string(room_read_log::log_path(&lab.config)).unwrap();
    for text in lab.host.texts() {
        assert!(!raw_log.contains(&text), "{text:?} in the log: {raw_log}");
    }
    let entries = room_read_log::pending(&lab.config).unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.room_id, ROOM);
    assert_eq!(e.offered_by, lab.chat.did);
    assert_eq!(e.grant_id.as_deref(), Some(grant_id.as_str()));
    assert_eq!(e.mention_key.as_deref(), Some("q"));
    assert_eq!(
        e.records,
        vec![ShownRecord {
            key: "hw".into(),
            version: 2,
            author: STRANGER.into()
        }]
    );

    // The next turn is room B's, and B is mentions only: its mention alone, with no earlier post and no log line.
    let (shown, room) = lab.headless_turn();
    assert_eq!(room.as_deref(), Some(ROOM_B));
    assert_eq!(shown.len(), 1, "{shown:?}");
    let b = &shown[0];
    assert!(b.contains("anything new in B?"), "{b}");
    assert!(
        !b.contains("secret plans") && !b.contains("essay due Friday"),
        "{b}"
    );
    assert_eq!(room_read_log::pending(&lab.config).unwrap().len(), 1);
    // And nothing waits for a third turn.
    let (shown, room) = lab.headless_turn();
    assert!(shown.is_empty() && room.is_none(), "{shown:?}");

    // The owner side batches the log into one signed room-read-report/1.0 for the chat that offered the room.
    lab.owner.queue_room_read_reports().await.unwrap();
    let reports: Vec<_> = lab
        .owner
        .take_outgoing()
        .into_iter()
        .filter(|o| o.msg_type == REPORT_TYPE)
        .collect();
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert_eq!(report.recipient, lab.chat.did);
    assert_eq!(report.body["type"], REPORT_TYPE);
    assert_eq!(report.body["recipient"], json!(lab.chat.did));
    let signer = verify_trust_task_proof_value(&report.body, &TrustTaskVmResolver::did_key_only())
        .await
        .unwrap();
    assert_eq!(signer, agent_did, "signed as the agent");
    let sent = report.body["payload"]["entries"].as_array().unwrap();
    assert_eq!(sent.len(), 1);
    let mut members: Vec<&str> = sent[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        ["grantId", "mentionKey", "records", "roomId", "shownAt"]
    );
    assert_eq!(sent[0]["roomId"], ROOM);
    assert_eq!(sent[0]["grantId"], json!(grant_id));
    assert_eq!(sent[0]["mentionKey"], "q");
    assert_eq!(
        sent[0]["records"],
        json!([{ "key": "hw", "version": 2, "author": STRANGER }])
    );
    assert!(
        DateTime::parse_from_rfc3339(sent[0]["shownAt"].as_str().unwrap()).is_ok(),
        "a time"
    );
    let wire = report.body.to_string();
    for text in lab.host.texts() {
        assert!(!wire.contains(&text), "{text:?} in the report: {wire}");
    }
    // Reported once: a second batch sends nothing.
    assert!(room_read_log::pending(&lab.config).unwrap().is_empty());
    lab.owner.queue_room_read_reports().await.unwrap();
    assert!(
        lab.owner
            .take_outgoing()
            .iter()
            .all(|o| o.msg_type != REPORT_TYPE)
    );
}

// --- grants that are not taken ----------------------------------------------------------------------------------------

/// A room offered with the grant `grant_for` makes for this lab's agent, a post and then the owner's mention: what one
/// headless turn is shown, whether the room is on, whether the grant went to the host, and the lab.
async fn shown_under(grant_for: impl FnOnce(&str) -> Value) -> (String, bool, bool, Lab) {
    let mut lab = Lab::new();
    let grant = grant_for(&lab.agent.did);
    lab.offer_room(ROOM, json!({ "recentPosts": true, "readGrant": grant }))
        .await;
    let on = lab.recent_posts_on(ROOM);
    assert_eq!(lab.pass().await, 0, "the baseline");
    lab.host.add(
        ROOM,
        [
            held("hw", 1, STRANGER, "homework: essay due Friday"),
            held("q", 2, OWNER, "@notes-helper-7f3k what's due this week?"),
        ],
    );
    assert_eq!(lab.pass().await, 1);
    let (shown, room) = lab.headless_turn();
    assert_eq!(room.as_deref(), Some(ROOM));
    assert_eq!(shown.len(), 1);
    let carried = lab.vta.exts.borrow().iter().any(|(_, e)| e.is_some());
    (shown[0].clone(), on, carried, lab)
}

#[tokio::test]
async fn an_ended_grant_or_one_for_another_room_or_agent_leaves_the_room_mentions_only() {
    // Control: the grant for this agent and this room is taken, carried to the host, shows the post and is logged.
    let (shown, on, carried, lab) = shown_under(|agent| vector_grant(agent, ROOM)).await;
    assert!(on && carried, "control: taken");
    assert!(shown.contains("essay due Friday"), "control: {shown}");
    assert_eq!(room_read_log::pending(&lab.config).unwrap().len(), 1);

    let other_agent = party().did;
    /// The grant a case offers, made for the lab's agent.
    type GrantFor<'a> = Box<dyn Fn(&str) -> Value + 'a>;
    let cases: Vec<(&str, GrantFor)> = vec![
        (
            "ended",
            Box::new(|agent| {
                let mut g = vector_grant(agent, ROOM);
                g["endsAt"] = json!("2026-01-01T00:00:00Z");
                g
            }),
        ),
        (
            "for another room",
            Box::new(|agent| vector_grant(agent, ROOM_B)),
        ),
        (
            "for another agent",
            Box::new(|_| vector_grant(&other_agent, ROOM)),
        ),
    ];
    for (why, grant_for) in cases {
        let (shown, on, carried, lab) = shown_under(grant_for).await;
        assert!(!on, "{why}: the room is mentions only");
        assert!(!carried, "{why}: no grant goes to the host");
        assert!(shown.contains("what's due this week?"), "{why}: {shown}");
        assert!(!shown.contains("essay due Friday"), "{why}: {shown}");
        assert!(
            !room_read_log::log_path(&lab.config).exists(),
            "{why}: nothing logged"
        );
        lab.owner_has_no_report().await;
    }
}

impl Lab {
    async fn owner_has_no_report(mut self) {
        self.owner.queue_room_read_reports().await.unwrap();
        assert!(
            self.owner
                .take_outgoing()
                .iter()
                .all(|o| o.msg_type != REPORT_TYPE)
        );
    }
}

// --- the private chat's recall ----------------------------------------------------------------------------------------

#[tokio::test]
async fn private_chat_recall_cuts_each_post_to_1000_characters_and_a_room_to_64_kib() {
    let mut lab = Lab::new();
    let grant = vector_grant(&lab.agent.did, ROOM);
    lab.offer_room(
        ROOM,
        json!({ "recentPosts": true, "readGrant": grant, "optedOut": [OPTED] }),
    )
    .await;
    let long = "y".repeat(1500);
    lab.host.add(
        ROOM,
        (1..=80).map(|n| held(&format!("p{n}"), n, OWNER, &long)),
    );
    lab.host.add(
        ROOM,
        [
            held("opted", 81, OPTED, "the opted-out member's own words"),
            Held {
                body: json!({ "body": "please leave me out", "agentContext": "exclude" }),
                ..held("x", 82, STRANGER, "")
            },
            held("short", 83, STRANGER, "a short newest post"),
        ],
    );
    let got = read_records(
        &lab.config,
        &lab.vta,
        &lab.host,
        &lab.agent.key,
        &lab.agent.did,
        ROOM,
        256,
    )
    .await
    .unwrap()
    .unwrap();
    let keys: Vec<&str> = got.iter().map(|g| g["key"].as_str().unwrap()).collect();
    assert_eq!(keys[0], "short", "newest first");
    assert!(
        !keys.contains(&"opted") && !keys.contains(&"x"),
        "the opted-out member and the excluded post are left out: {keys:?}"
    );
    let bodies: Vec<&str> = got
        .iter()
        .map(|g| g["cleartext"]["body"].as_str().unwrap())
        .collect();
    // Each post cut to 1000 characters (and a mark that it was cut).
    for b in &bodies[1..] {
        assert_eq!(b.chars().count(), MAX_TEXT_CHARS + 1, "{}", b.len());
        assert!(b.starts_with(&"y".repeat(MAX_TEXT_CHARS)) && b.ends_with('…'));
    }
    // The room stops at 64 KiB of text: the oldest posts past it are not read.
    let total: usize = bodies.iter().map(|b| b.len()).sum();
    assert!(total <= MAX_RECALL_BYTES_PER_ROOM, "{total}");
    let one_more = bodies[1].len();
    assert!(total + one_more > MAX_RECALL_BYTES_PER_ROOM, "{total}");
    assert!(got.len() < 80, "{}", got.len());
    assert!(!keys.contains(&"p1"), "the oldest are past the bound");
    // Recall is not a poll: no watermark is asked for.
    assert!(
        lab.host
            .posts
            .borrow()
            .iter()
            .all(|r| r["payload"].get("sinceVersion").is_none())
    );
}
