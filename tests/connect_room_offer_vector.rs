//! Room offer 1.2's `recordMembers`: every case of the shared vector file
//! (`tests/fixtures/agent-connect/room-offer-1.2.json`, written here and copied by Keyring) is driven through the
//! plugin's own offer handling (`room_offer::apply`, `record_members_of`, `current`) and held to its `expect`.

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::room_offer::{self, record_members_of};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/room-offer-1.2.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn introduce(config: &Path, chat_did: &str) {
    let introduction = vta_agent_memory::connect::introduction::Introduction {
        id: "urn:uuid:00000000-0000-4000-8000-000000000301".into(),
        issued_at: Utc::now(),
        chat_did: chat_did.into(),
        owner_persona_did: "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC".into(),
        mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
        vta_did: "did:webvh:QmVta:vta.example.org".into(),
    };
    std::fs::write(
        vta_agent_memory::connect::owner::introduction_path(config),
        serde_json::to_string(&introduction).unwrap(),
    )
    .unwrap();
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn strings(v: &Value) -> Option<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
}

#[test]
fn every_case_is_kept_or_refused_as_the_vector_says() {
    let v = vectors();
    let chat = v["chatDid"].as_str().unwrap();
    let other = v["otherDid"].as_str().unwrap();
    let room = v["base"]["roomId"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 12, "the vector keeps its cases");
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload: Map<String, Value> = v["base"].as_object().unwrap().clone();
        if let Some(listing) = case.get("recordMembers") {
            payload.insert("recordMembers".into(), listing.clone());
        }
        let expect = strings(&case["expect"]["recordMembers"]);

        // The parser alone (the sender is not its concern).
        if case["from"] == "owner" {
            assert_eq!(record_members_of(&payload), expect, "{name}: parser");
        }

        // The registry as recall and the name record read it: from the paired chat only.
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        introduce(&config, chat);
        let from = match case["from"].as_str().unwrap() {
            "owner" => chat,
            "other" => other,
            f => panic!("{name}: unknown sender {f}"),
        };
        room_offer::apply(
            &config,
            &payload,
            from,
            at("2026-12-01T10:00:00Z"),
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            None,
        )
        .unwrap()
        .unwrap();
        let read = room_offer::current(&config);
        if from == chat {
            assert_eq!(read.len(), 1, "{name}: room read");
            assert_eq!(read[0].room_id, room, "{name}");
            assert_eq!(read[0].record_members, expect, "{name}: kept listing");
        } else {
            assert!(
                read.is_empty(),
                "{name}: another sender's offer is not read"
            );
        }
    }
}

#[test]
fn a_newer_offer_without_a_listing_clears_the_one_an_earlier_offer_gave() {
    let v = vectors();
    let chat = v["chatDid"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    introduce(&config, chat);
    let t = at("2026-12-01T10:00:00Z");
    let mut with = v["base"].as_object().unwrap().clone();
    with.insert("recordMembers".into(), json!(["kind", "memberProfile"]));
    let without = v["base"].as_object().unwrap().clone();
    let apply = |p: &Map<String, Value>, when, id: &str| {
        room_offer::apply(&config, p, chat, when, id, None)
            .unwrap()
            .unwrap()
    };
    apply(&with, t, "urn:uuid:00000000-0000-4000-8000-000000000001");
    assert_eq!(
        room_offer::current(&config)[0].record_members,
        Some(vec!["kind".to_string(), "memberProfile".to_string()])
    );
    apply(
        &without,
        t + Duration::seconds(1),
        "urn:uuid:00000000-0000-4000-8000-000000000002",
    );
    assert_eq!(room_offer::current(&config)[0].record_members, None);
    // An older offer with a listing does not bring it back.
    apply(&with, t, "urn:uuid:00000000-0000-4000-8000-000000000003");
    assert_eq!(room_offer::current(&config)[0].record_members, None);
}

// --- room offer 1.3's `recentPosts` (plan D69) ---------------------------------------------------------------------

fn vectors_1_3() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/room-offer-1.3.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn every_recent_posts_case_is_on_or_off_as_the_vector_says() {
    let v = vectors_1_3();
    let chat = v["chatDid"].as_str().unwrap();
    let other = v["otherDid"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 8, "the vector keeps its cases");
    let mut on = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let mut payload: Map<String, Value> = v["base"].as_object().unwrap().clone();
        if let Some(flag) = case.get("recentPosts") {
            payload.insert("recentPosts".into(), flag.clone());
        }
        let expect = case["expect"]["recentPosts"].as_bool().unwrap();
        let from = match case["from"].as_str().unwrap() {
            "owner" => chat,
            "other" => other,
            f => panic!("{name}: unknown sender {f}"),
        };
        if from == chat {
            assert_eq!(
                room_offer::recent_posts_of(&payload),
                expect,
                "{name}: parser"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.json");
        introduce(&config, chat);
        room_offer::apply(
            &config,
            &payload,
            from,
            at("2026-12-06T10:00:00Z"),
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            None,
        )
        .unwrap()
        .unwrap();
        // What the room loop reads: only the paired chat's rooms, and on only where the case says.
        let read_on = room_offer::current(&config).iter().any(|r| r.recent_posts);
        assert_eq!(read_on, expect, "{name}: kept switch");
        on += usize::from(expect);
    }
    assert_eq!(on, 1, "exactly one case turns it on (control)");
}

#[test]
fn a_registry_written_before_1_3_loads_with_recent_posts_off() {
    let v = vectors_1_3();
    let chat = v["chatDid"].as_str().unwrap();
    let room = v["base"]["roomId"].as_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    introduce(&config, chat);
    // As an older plugin wrote it: no recentPosts member at all.
    let legacy = json!({
        "version": 1,
        "rooms": { room: {
            "roomId": room,
            "hostDid": v["base"]["hostDid"],
            "tier": "open",
            "issuedAt": "2026-12-01T10:00:00Z",
            "offerId": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "offeredBy": chat
        } }
    });
    std::fs::write(
        room_offer::registry_path(&config),
        serde_json::to_string_pretty(&legacy).unwrap(),
    )
    .unwrap();
    let read = room_offer::current(&config);
    assert_eq!(read.len(), 1, "the legacy room is read");
    assert!(!read[0].recent_posts, "and is off");
    // Control: the same room, written with the member on, reads as on.
    let mut on = legacy.clone();
    on["rooms"][room]["recentPosts"] = json!(true);
    std::fs::write(
        room_offer::registry_path(&config),
        serde_json::to_string_pretty(&on).unwrap(),
    )
    .unwrap();
    assert!(room_offer::current(&config)[0].recent_posts);
}
