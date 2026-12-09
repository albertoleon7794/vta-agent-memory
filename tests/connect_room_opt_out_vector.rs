//! The member opt-out record (`agentContextOptOut`, Keyring's step R6): every case of the shared vector file
//! (`tests/fixtures/agent-connect/room-agent-context-opt-out-1.0.json`, written by Keyring and copied here unchanged)
//! is read through `room_opt_out::AgentContextRecord` and held to its `expect.optedOut`, both read at once and read
//! one record per poll through what the plugin keeps between polls.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};
use vta_agent_memory::connect::room_events::RoomRecord;
use vta_agent_memory::connect::room_offer::OfferedRoom;
use vta_agent_memory::connect::room_opt_out::{self, AgentContextRecord, OptOutReader};

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/room-agent-context-opt-out-1.0.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A host answer as the poll has it: the record, and its `createdAt` (kept by key) where it has one.
fn record(r: &Value) -> (RoomRecord, Option<String>) {
    (
        RoomRecord {
            key: r["key"].as_str().unwrap().into(),
            version: r["version"].as_u64().unwrap(),
            status: None,
            created_by: r
                .get("createdBy")
                .and_then(Value::as_str)
                .map(str::to_string),
            author: None,
            cleartext: r.get("cleartext").and_then(Value::as_object).cloned(),
        },
        r.get("createdAt")
            .and_then(Value::as_str)
            .map(str::to_string),
    )
}

fn expected(case: &Value) -> Vec<String> {
    case["expect"]["optedOut"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn every_case_read_at_once() {
    let v = vectors();
    assert_eq!(v["kind"], room_opt_out::OPT_OUT_KIND);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    for case in cases {
        let said = case["records"].as_array().unwrap().iter().filter_map(|r| {
            let (rec, at) = record(r);
            AgentContextRecord.read(&rec, at.as_deref())
        });
        let mut newest = BTreeMap::new();
        room_opt_out::keep_newest(&mut newest, said);
        let got: Vec<String> = room_opt_out::opted_out_of(&newest).into_iter().collect();
        assert_eq!(got, expected(case), "{}", case["name"]);
    }
}

#[test]
fn every_case_read_one_record_per_poll() {
    let room: OfferedRoom = serde_json::from_value(json!({
        "roomId": "did:webvh:QmRoom:rooms.example", "hostDid": "did:webvh:QmHost:community.example",
        "tier": "open", "issuedAt": "2026-12-08T09:00:00Z",
        "offerId": "urn:uuid:00000000-0000-4000-8000-000000000001", "offeredBy": "did:key:z6MkChat"
    }))
    .unwrap();
    for case in vectors()["cases"].as_array().unwrap() {
        let records = case["records"].as_array().unwrap();
        // Both in the order given and reversed: what is kept between polls does not depend on the order read.
        for order in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("config.toml");
            let mut each: Vec<&Value> = records.iter().collect();
            if order {
                each.reverse();
            }
            for r in each {
                let (rec, at) = record(r);
                let created: BTreeMap<String, String> =
                    at.map(|a| (rec.key.clone(), a)).into_iter().collect();
                room_opt_out::remember(&config, &room, [&rec], &created, &AgentContextRecord)
                    .unwrap();
            }
            let got: Vec<String> = room_opt_out::read_in(&config, &room).into_iter().collect();
            assert_eq!(got, expected(case), "{} (reversed: {order})", case["name"]);
        }
    }
}
