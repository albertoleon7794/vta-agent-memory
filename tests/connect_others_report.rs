//! The owner's report of mentions by someone else (plan §3.13; backlog 3 rulings A and B): members' names as the
//! room shows them, one report line per author per room per hour at the window's close with every mention counted,
//! and no report where the room's or the member's name is not known. Each with a control.

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::others::names::{name_of, observe};
use vta_agent_memory::connect::others::windows::{
    WINDOW, close_due, count, pending_reports, reports_done,
};
use vta_agent_memory::connect::room_poll::report_closed_windows;

const CHAT: &str = "did:key:z6MkmYfXi4nM8PKsWHzYSta1cwf4pXwXwFWjc8SpqEoRC8XA";
const OWNER: &str = "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC";
const ANA: &str = "did:key:z6MkiCYBdNEg4Mi2tLFFt2RXjDZbechGkR4UbYu1ZL7JqFYh";
const ROOM: &str = "did:webvh:QmRoom:rooms.example";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-29T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn profile(key: &str, version: u64, author: &str, title: &str, stored: &str) -> Value {
    json!({ "key": key, "version": version, "kind": "memberProfile", "author": author, "createdBy": author,
            "title": title, "bodyStoredAt": stored, "updatedAt": stored })
}

// --- names -------------------------------------------------------------------------------------------------------

#[test]
fn an_authors_name_is_their_most_recently_stored_member_profile() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    observe(&config, ROOM, &[
        profile("p1", 3, ANA, "Ana", "2026-11-29T10:00:00Z"),
        profile("p2", 4, ANA, "Ana B.", "2026-11-29T11:00:00Z"),
        json!({ "key": "m", "version": 5, "kind": "message", "author": ANA, "title": "not a name" }),
    ])
    .unwrap();
    assert_eq!(name_of(&config, ROOM, ANA).as_deref(), Some("Ana B."));
    // An older one seen later does not replace it; of two stored at once, the greater version does.
    observe(
        &config,
        ROOM,
        &[profile("p0", 9, ANA, "Old", "2026-11-29T09:00:00Z")],
    )
    .unwrap();
    assert_eq!(name_of(&config, ROOM, ANA).as_deref(), Some("Ana B."));
    observe(
        &config,
        ROOM,
        &[profile("p3", 7, ANA, "Ana C.", "2026-11-29T11:00:00Z")],
    )
    .unwrap();
    assert_eq!(name_of(&config, ROOM, ANA).as_deref(), Some("Ana C."));
    // A tombstone withdraws the name its key gave.
    observe(
        &config,
        ROOM,
        &[json!({ "key": "p3", "version": 8, "kind": "memberProfile", "status": "retracted" })],
    )
    .unwrap();
    assert_eq!(name_of(&config, ROOM, ANA), None);
    // Control: names are per room.
    observe(
        &config,
        "did:webvh:QmOther:rooms.example",
        &[profile("q", 1, ANA, "Elsewhere", "2026-11-29T12:00:00Z")],
    )
    .unwrap();
    assert_eq!(name_of(&config, ROOM, ANA), None);
}

// --- windows -----------------------------------------------------------------------------------------------------

#[test]
fn a_window_counts_every_mention_for_an_hour_then_closes() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    count(&config, ROOM, CHAT, ANA, true, now()).unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        false,
        now() + Duration::minutes(30),
    )
    .unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        false,
        now() + Duration::minutes(59),
    )
    .unwrap();
    assert!(
        close_due(&config, now() + WINDOW - Duration::seconds(1))
            .unwrap()
            .is_empty(),
        "still open"
    );
    let closed = close_due(&config, now() + WINDOW).unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(
        (closed[0].count, closed[0].replied),
        (3, true),
        "answered or not, and the reply went once"
    );
    // Control: a mention after it closed opens a new one.
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        false,
        now() + WINDOW + Duration::minutes(1),
    )
    .unwrap();
    assert!(close_due(&config, now() + WINDOW).unwrap().is_empty());
}

// --- the report --------------------------------------------------------------------------------------------------

fn offered(config: &Path, room_name: Option<&str>, version: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: Utc::now(),
        chat_did: CHAT.into(),
        owner_persona_did: OWNER.into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
    let mut offer = json!({ "version": version, "roomId": ROOM, "hostDid": "did:webvh:QmHost:host.example", "tier": "open" });
    if let Some(n) = room_name {
        offer["roomName"] = json!(n);
    }
    vta_agent_memory::connect::room_offer::apply(
        config,
        offer.as_object().unwrap(),
        CHAT,
        now(),
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        Some(&[] as &[String]),
    )
    .unwrap()
    .unwrap();
}

#[test]
fn a_closed_window_becomes_one_report_naming_the_member_and_the_room() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    observe(
        &config,
        ROOM,
        &[profile("p1", 1, ANA, "Ana", "2026-11-29T10:00:00Z")],
    )
    .unwrap();
    count(&config, ROOM, CHAT, ANA, true, now()).unwrap();
    count(
        &config,
        ROOM,
        CHAT,
        ANA,
        false,
        now() + Duration::minutes(10),
    )
    .unwrap();
    report_closed_windows(&config, now() + Duration::minutes(30));
    assert!(
        pending_reports(&config).unwrap().is_empty(),
        "not before the window closes"
    );
    report_closed_windows(&config, now() + WINDOW);
    let reports = pending_reports(&config).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].offered_by, CHAT);
    assert_eq!(
        Value::Object(reports[0].payload.clone()),
        json!({ "version": "1.0", "member": "Ana", "room": "Book club", "count": 2, "replied": true })
    );
    reports_done(&config, reports[0].seq).unwrap();
    assert!(pending_reports(&config).unwrap().is_empty());
}

#[test]
fn no_report_without_the_rooms_name_or_the_members() {
    // A 1.0 offer names no room.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, None, "1.0");
    observe(
        &config,
        ROOM,
        &[profile("p1", 1, ANA, "Ana", "2026-11-29T10:00:00Z")],
    )
    .unwrap();
    count(&config, ROOM, CHAT, ANA, false, now()).unwrap();
    report_closed_windows(&config, now() + WINDOW);
    assert!(pending_reports(&config).unwrap().is_empty(), "no room name");
    // A member with no name record.
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    count(&config, ROOM, CHAT, ANA, false, now()).unwrap();
    report_closed_windows(&config, now() + WINDOW);
    assert!(
        pending_reports(&config).unwrap().is_empty(),
        "no member name"
    );
}

#[test]
fn a_room_name_is_taken_from_the_offer_only_when_keyring_would_draw_it() {
    use vta_agent_memory::connect::room_offer::current;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book club"), "1.1");
    assert_eq!(current(&config)[0].room_name.as_deref(), Some("Book club"));
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, Some("Book\u{FEFF} club"), "1.1");
    assert_eq!(
        current(&config)[0].room_name,
        None,
        "not a name Keyring would draw"
    );
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    offered(&config, None, "1.0");
    assert_eq!(current(&config)[0].room_name, None, "a 1.0 offer has none");
}
