//! The room read grant (`keyring/agent/room-read-grant/1.0`, step R3): every case of the shared vector file
//! (`tests/fixtures/agent-connect/room-read-grant-1.0.json`, written here and copied unchanged by Keyring) is driven
//! through `room_read_grant::check` and held to its `expect`.

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_agent_memory::connect::room_read_grant;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/room-read-grant-1.0.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

/// The case's grant: its own `grant` when it has one, else the vector's with `set` and `remove` applied.
fn grant_of(v: &Value, case: &Value) -> Value {
    if let Some(own) = case.get("grant") {
        return own.clone();
    }
    let mut g = v["grant"].as_object().unwrap().clone();
    if let Some(set) = case.get("set").and_then(Value::as_object) {
        for (k, val) in set {
            g.insert(k.clone(), val.clone());
        }
    }
    if let Some(remove) = case.get("remove").and_then(Value::as_array) {
        for k in remove {
            g.remove(k.as_str().unwrap());
        }
    }
    Value::Object(g)
}

fn context<'a>(v: &'a Value, case: &'a Value, member: &str) -> &'a str {
    case.get(member).unwrap_or(&v[member]).as_str().unwrap()
}

#[test]
fn every_case_is_taken_or_refused_as_the_vector_says() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 40, "the vector keeps its cases");
    let mut refusals = std::collections::BTreeSet::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let grant = grant_of(&v, case);
        let room = context(&v, case, "room");
        let agent = context(&v, case, "agent");
        let now = at(context(&v, case, "now"));
        let expect = &case["expect"];
        match room_read_grant::check(&grant, room, agent, now) {
            Ok(g) => {
                assert_eq!(
                    expect["valid"], true,
                    "{name}: taken, but the vector refuses it"
                );
                let w = &expect["window"];
                assert_eq!(
                    g.window.max_posts as u64,
                    w["maxPosts"].as_u64().unwrap(),
                    "{name}: maxPosts"
                );
                assert_eq!(
                    g.window.max_chars as u64,
                    w["maxChars"].as_u64().unwrap(),
                    "{name}: maxChars"
                );
                assert_eq!(
                    g.window.max_bytes as u64,
                    w["maxBytes"].as_u64().unwrap(),
                    "{name}: maxBytes"
                );
                assert_eq!(
                    g.ends_at,
                    expect["endsAt"].as_str().map(at),
                    "{name}: endsAt"
                );
                assert_eq!(g.room, room, "{name}: room");
                assert_eq!(g.agent, agent, "{name}: agent");
            }
            Err(r) => {
                assert_eq!(
                    expect["valid"], false,
                    "{name}: refused as {r:?}, but the vector takes it"
                );
                assert_eq!(
                    r.code(),
                    expect["refusal"].as_str().unwrap(),
                    "{name}: refusal"
                );
                assert_eq!(r.member(), expect["member"].as_str(), "{name}: member");
                refusals.insert(r.code());
            }
        }
    }
    // R3's acceptance: an unknown scope, a wrong room, a wrong agent and an ended grant are each refused.
    for needed in ["unknownScope", "wrongRoom", "wrongAgent", "ended"] {
        assert!(refusals.contains(needed), "the vector covers {needed}");
    }
}

#[test]
fn the_base_grant_is_the_plans_example_shape() {
    let v = vectors();
    let g = room_read_grant::parse(&v["grant"]).unwrap();
    assert_eq!(g.scope, room_read_grant::SCOPE_RECENT_POSTS);
    assert_eq!(g.not_before, at("2026-12-07T10:00:00Z"));
    assert_eq!(g.not_before_version, 412);
    assert_eq!(g.issued_at, at("2026-12-07T10:00:05Z"));
}

#[test]
fn a_grant_with_no_end_never_ends() {
    let v = vectors();
    let mut g = v["grant"].clone();
    g["endsAt"] = Value::Null;
    let room = v["room"].as_str().unwrap();
    let agent = v["agent"].as_str().unwrap();
    assert_eq!(
        room_read_grant::check(&g, room, agent, at("2099-01-01T00:00:00Z")).map(|g| g.ends_at),
        Ok(None)
    );
}
