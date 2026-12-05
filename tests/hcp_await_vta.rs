//! The one-scan `hcp connect --await-vta`: the code, the phone's one answer, and the request that follows.
//!
//! In process, over an in-memory mailbox and L1's fake VTA over `MemTransport` (no live mediator here). Held to
//! `tests/fixtures/agent-connect/hcp-vta-answer.json`, which this crate writes: the answer is matched by its id and
//! read only from a one-time peer address; nothing here depends on a signature by the person's identity.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};
use vta_agent_memory::cli_hcp::{self, Paired, Qr, owner};
use vta_agent_memory::connect::hcp::events::HcpPaths;
use vta_agent_memory::connect::hcp::identity::HcpIdentity;
use vta_agent_memory::connect::hcp::vta_ask::{
    ANSWER_TYPE, Answer, AnswerPort, AskCode, Awaited, read_answer,
};
use vta_agent_memory::hcp::agent::AgentConfig;
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::match_number::match_number;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use vta_a9::{FakeVta, a9_ask};

fn fixture() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/hcp-vta-answer.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).unwrap()
}

fn fixture_code(f: &Value) -> AskCode {
    let c = &f["code"];
    AskCode::with_id(
        c["peerDid"].as_str().unwrap(),
        c["id"].as_str().unwrap(),
        c["agentDid"].as_str().unwrap(),
        c["label"].as_str().unwrap(),
        at(c["createdAt"].as_i64().unwrap()),
        600,
    )
}

#[test]
fn the_fixture_is_read_as_it_says() {
    let f = fixture();
    let code = fixture_code(&f);
    assert_eq!(code.exp, f["code"]["exp"].as_i64().unwrap());
    let now = at(f["readAt"].as_i64().unwrap());
    for case in f["accept"].as_array().unwrap() {
        let read = read_answer(&code, &case["message"].to_string(), now);
        let want = &case["expect"];
        let expected = match want["decision"].as_str().unwrap() {
            "yes" => Answer::Yes {
                vta_did: want["vtaDid"].as_str().unwrap().to_string(),
            },
            _ => Answer::No,
        };
        assert_eq!(read, Some(expected), "{}", case["name"]);
    }
    let base = f["accept"][0]["message"].clone();
    for case in f["ignore"].as_array().unwrap() {
        let mut m = base.clone();
        for (k, v) in case["patch"].as_object().unwrap() {
            m[k] = v.clone();
        }
        assert_eq!(
            read_answer(&code, &m.to_string(), now),
            None,
            "{}",
            case["name"]
        );
    }
    assert_eq!(f["accept"][0]["message"]["type"], ANSWER_TYPE);
}

/// A mailbox that releases scripted messages when the (manual) clock reaches them, and moves the clock on while idle.
struct Mailbox {
    clock: ManualClock,
    script: Mutex<VecDeque<(DateTime<Utc>, String)>>,
}

impl Mailbox {
    fn new(clock: &ManualClock, script: Vec<(DateTime<Utc>, String)>) -> Self {
        Self {
            clock: clock.clone(),
            script: Mutex::new(script.into()),
        }
    }
}

impl AnswerPort for Mailbox {
    async fn next(&self, wait: Duration) -> Result<Option<String>> {
        let mut script = self.script.lock().unwrap();
        let now = self.clock.now();
        match script.front() {
            Some((when, _)) if *when <= now => Ok(script.pop_front().map(|(_, m)| m)),
            Some((when, _)) => {
                let until = (*when - now).to_std().unwrap_or_default().min(wait);
                self.clock.advance(until);
                Ok(None)
            }
            None => {
                self.clock.advance(wait);
                Ok(None)
            }
        }
    }
}

const PEER: &str = "did:peer:2.Ez6LSplugin.Vz6Mkplugin.SeyJ0IjoiZG0ifQ";

fn answer(code: &AskCode, from: &str, body: Value) -> String {
    json!({"id":"urn:uuid:m","type":ANSWER_TYPE,"from":from,"to":[code.peer_did],"body":body})
        .to_string()
}

fn yes(code: &AskCode, vta: &str) -> String {
    answer(
        code,
        "did:peer:2.Ez6LSphone",
        json!({"id":code.id,"vtaDid":vta,"decision":"yes"}),
    )
}

struct Flow {
    clock: ManualClock,
    code: AskCode,
    identity: HcpIdentity,
}

fn flow() -> Flow {
    let clock = ManualClock::at(at(1_800_000_000));
    let identity = HcpIdentity::mint_in_memory().unwrap();
    let code = AskCode::new(PEER, &identity.did, "Test site", clock.now(), 600).unwrap();
    Flow {
        clock,
        code,
        identity,
    }
}

async fn wait(f: &Flow, port: &Mailbox) -> (Awaited, String) {
    let mut out: Vec<u8> = Vec::new();
    let r = cli_hcp::await_vta_answer(port, &f.code, Qr::None, &mut out, &f.clock)
        .await
        .unwrap();
    (r, String::from_utf8(out).unwrap())
}

#[tokio::test]
async fn the_code_is_shown_and_a_yes_ends_the_wait() {
    let f = flow();
    let port = Mailbox::new(
        &f.clock,
        vec![
            // noise first: wrong id, another sender, junk. All ignored.
            (
                f.clock.now(),
                answer(
                    &f.code,
                    "did:peer:2.Ez6LSx",
                    json!({"id":"zzz","decision":"no"}),
                ),
            ),
            (
                f.clock.now(),
                answer(
                    &f.code,
                    "did:key:z6Mkr9dGiA2FQnEMNrMmcg4TQ6DJXQtfRbyTbTGAQ5rP4Z6y",
                    json!({"id":f.code.id,"decision":"no"}),
                ),
            ),
            (f.clock.now(), "not json".into()),
            (
                f.clock.now() + chrono::Duration::seconds(42),
                yes(&f.code, "did:webvh:QmVta:vta.example.org"),
            ),
            // a second answer is never read
            (
                f.clock.now() + chrono::Duration::seconds(43),
                answer(
                    &f.code,
                    "did:peer:2.Ez6LSphone",
                    json!({"id":f.code.id,"decision":"no"}),
                ),
            ),
        ],
    );
    let (r, shown) = wait(&f, &port).await;
    assert_eq!(
        r,
        Awaited::Yes {
            vta_did: "did:webvh:QmVta:vta.example.org".into()
        }
    );
    let link = f.code.link().unwrap();
    assert!(shown.contains(&link), "{shown}");
    assert!(shown.contains(&f.identity.did));
    assert_eq!(
        port.script.lock().unwrap().len(),
        1,
        "the second answer stays unread"
    );
}

#[tokio::test]
async fn a_no_ends_the_wait_declined() {
    let f = flow();
    let port = Mailbox::new(
        &f.clock,
        vec![(
            f.clock.now(),
            answer(
                &f.code,
                "did:peer:2.Ez6LSphone",
                json!({"id":f.code.id,"decision":"no"}),
            ),
        )],
    );
    let (r, shown) = wait(&f, &port).await;
    assert_eq!(r, Awaited::Declined);
    assert!(shown.contains("said no"), "{shown}");
}

#[tokio::test]
async fn silence_until_the_expiry_gives_up_and_a_late_answer_is_not_read() {
    let f = flow();
    let late = f.clock.now() + chrono::Duration::seconds(601);
    let port = Mailbox::new(
        &f.clock,
        vec![(late, yes(&f.code, "did:webvh:QmVta:vta.example.org"))],
    );
    let (r, shown) = wait(&f, &port).await;
    assert_eq!(r, Awaited::Expired);
    assert!(shown.contains("expired"), "{shown}");
    assert_eq!(port.script.lock().unwrap().len(), 1);
}

/// The whole flow: the code, a yes, then the request to the VTA the phone named, signed by the code's `_agent` key
/// on the thread `urn:uuid:<_id>`, and the number the person types.
#[tokio::test]
async fn a_yes_leads_to_the_request_on_the_codes_thread_signed_by_the_codes_agent() {
    let f = flow();
    let port = Mailbox::new(
        &f.clock,
        vec![(
            f.clock.now(),
            yes(&f.code, "did:webvh:QmVta:vta.example.org"),
        )],
    );
    let (r, _) = wait(&f, &port).await;
    let Awaited::Yes { vta_did } = r else {
        panic!("{r:?}")
    };
    assert_eq!(vta_did, "did:webvh:QmVta:vta.example.org");

    let dir = tempfile::tempdir().unwrap();
    let paths = HcpPaths::beside(&dir.path().join("config.json"));
    let (vta, end) = FakeVta::start(f.clock.clone());
    let (agent, _revoked) = owner::build_agent_with(
        f.identity.holder_key().unwrap(),
        vta.vid.clone(),
        Arc::new(end),
        TrustTaskVmResolver::did_key_only(),
        &paths,
        Arc::new(f.clock.clone()),
        AgentConfig::default(),
    );
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });

    let request = serde_json::from_value(a9_ask()).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let fake = vta.clone();
    let paired = cli_hcp::pair_on_thread(
        &agent,
        &request,
        &f.code.thread_id(),
        false,
        &mut out,
        &paths,
        &mut |h| {
            if h.attempt == 1 {
                fake.approve(&h.thread_id)
            }
        },
    )
    .await
    .unwrap();
    let Paired::Granted { thread_id, .. } = paired else {
        panic!("{paired:?}")
    };
    assert_eq!(thread_id, f.code.thread_id());
    let grants = vta.grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].thread_id, f.code.thread_id());
    assert_eq!(
        grants[0].client, f.identity.did,
        "signed by the code's _agent"
    );
    let shown = String::from_utf8(out).unwrap();
    let number = match_number(&f.code.thread_id(), &f.identity.did);
    assert!(shown.contains(&number), "{shown}");
    assert!(
        shown.find(&number) < shown.find("Waiting for your approval"),
        "the number is shown before the wait: {shown}"
    );
}
