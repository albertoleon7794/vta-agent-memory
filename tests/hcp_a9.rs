//! The agent against a fake VTA built from VTI's own demo transcript (A9, `tests/support/vta_a9.rs`): the V0
//! contract's agent side. Ports the TS client's `test/vta-a9.test.ts`, by name, as each part lands: here the grant
//! flow (its tests 1, 2, 3, 5, 9 and 10), the match-number vectors, and D42.
//! Hermetic: in memory, on a manual clock, so a hold is waited out without real time passing.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vta_agent_memory::hcp::agent::{Agent, AgentConfig, AgentError};
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::correlate::exchange;
use vta_agent_memory::hcp::document::{self, sign};
use vta_agent_memory::hcp::grant::{GRANT_REVOKED, GrantOutcome, Granted, Held};
use vta_agent_memory::hcp::match_number::match_number;
use vta_agent_memory::hcp::transport::MemTransport;
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::{GrantRequest, GrantType};
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use vta_a9::{FakeVta, HOLD_SECONDS, a9_ask, read_a9};

const REVOKED: &str = uris::GRANTS_REVOKED;

struct Setup {
    vta: FakeVta,
    agent: Arc<Agent<MemTransport>>,
    key: HolderKey,
    clock: ManualClock,
}

fn start() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn setup_with(config: AgentConfig) -> Setup {
    let clock = ManualClock::at(start());
    let (vta, end) = FakeVta::start(clock.clone());
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    let agent = Arc::new(Agent::new(
        key.clone(),
        vta.vid.clone(),
        Arc::new(end),
        TrustTaskVmResolver::did_key_only(),
        Arc::new(clock.clone()),
        config,
    ));
    let pumping = agent.clone();
    tokio::spawn(async move { pumping.pump(Duration::from_millis(20), |_| {}).await });
    Setup {
        vta,
        agent,
        key,
        clock,
    }
}

fn setup() -> Setup {
    setup_with(AgentConfig::default())
}

fn ask() -> GrantRequest {
    serde_json::from_value(a9_ask()).unwrap()
}

/// Every hold seen: the hold, and the clock when it was reported.
type Holds = Arc<Mutex<Vec<(Held, DateTime<Utc>)>>>;

/// Asks with the transcript's own grant request, doing `on_held` at each hold.
async fn request(
    s: &Setup,
    mut on_held: impl FnMut(&Held, &FakeVta, &ManualClock) + Send,
) -> (Result<GrantOutcome, AgentError>, Holds) {
    let holds: Holds = Arc::default();
    let thread = s.agent.open_grant(&ask()).unwrap();
    let (seen, vta, clock) = (holds.clone(), s.vta.clone(), s.clock.clone());
    let mut hook = move |h: &Held| {
        seen.lock().unwrap().push((h.clone(), clock.now()));
        on_held(h, &vta, &clock);
    };
    let outcome = s.agent.hold_through(&thread.thread_id, &mut hook).await;
    (outcome, holds)
}

/// The person approves on the first hold.
async fn granted(s: &Setup) -> (Granted, Holds) {
    let (outcome, holds) = request(s, |h, vta, _| {
        if h.attempt == 1 {
            vta.approve(&h.thread_id)
        }
    })
    .await;
    match outcome {
        Ok(GrantOutcome::Granted(g)) => (*g, holds),
        other => panic!("expected a grant, got {other:?}"),
    }
}

/// The raw bytes of a document's top-level `payload` value, as sent.
fn payload_bytes(text: &str) -> &str {
    let at = text.find("\"payload\":").expect("a payload") + "\"payload\":".len();
    let mut values = serde_json::Deserializer::from_str(&text[at..]).into_iter::<Value>();
    values.next().unwrap().unwrap();
    &text[at..at + values.byte_offset()]
}

fn parse_time(t: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(t).unwrap().with_timezone(&Utc)
}

#[test]
fn a9_vendored_the_transcript_is_the_pinned_vti_file_and_the_fake_answers_with_its_documents() {
    let source: Value = serde_json::from_str(
        &std::fs::read_to_string(vta_a9::golden_path().with_file_name("SOURCE.json")).unwrap(),
    )
    .unwrap();
    let bytes = std::fs::read(vta_a9::golden_path()).unwrap();
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(source["files"]["hcp_demo.transcript.golden.txt"], digest);
    let docs = read_a9();
    assert!(docs.len() >= 40, "{} documents", docs.len());
    // The transcript's own rules the fake follows: every VTA reply's threadId is the request's threadId, else its
    // id; the notice's threadId is its noticeId; the acknowledgement is a #response on it from the agent.
    for pair in docs.windows(2) {
        let (request, reply) = (&pair[0], &pair[1]);
        if reply.from != "VTA" || request.to != "VTA" || reply.carrier == "REST" {
            continue;
        }
        let thread = request.doc.get("threadId").unwrap_or(&request.doc["id"]);
        assert_eq!(
            &reply.doc["threadId"], thread,
            "§{} {}",
            reply.section, reply.type_uri
        );
    }
    let notice = &docs.iter().find(|d| d.type_uri == REVOKED).unwrap().doc;
    let ack_type = format!("{REVOKED}#response");
    let ack = &docs.iter().find(|d| d.type_uri == ack_type).unwrap().doc;
    assert_eq!(notice["threadId"], notice["payload"]["noticeId"]);
    assert_ne!(notice["id"], notice["payload"]["noticeId"]);
    assert_eq!(
        [
            &ack["threadId"],
            &ack["issuer"],
            &ack["recipient"],
            &ack["payload"]
        ],
        [
            &notice["payload"]["noticeId"],
            &notice["recipient"],
            &notice["issuer"],
            &json!({})
        ]
    );
}

#[tokio::test]
async fn hold_retry_after_resubmit_on_the_thread_grant_each_reply_matched_on_the_requests_thread_id_not_its_id()
 {
    let s = setup();
    let (g, holds) = granted(&s).await;
    let holds = holds.lock().unwrap().clone();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].0.retry_after, 5, "the transcript's hint");
    let received = s.vta.received();
    let [first, second] = &received[..] else {
        panic!("two requests, got {}", received.len())
    };
    assert_eq!(first.reply_type, uris::TRUST_TASK_NEXT_STEP);
    assert_eq!(second.reply_type, uris::GRANTS_REQUEST_RESPONSE);
    let resubmitted_at = parse_time(second.request.issued_at.as_deref().unwrap());
    assert!(
        resubmitted_at - holds[0].1 >= chrono::Duration::seconds(5),
        "waited retryAfter before resubmitting"
    );
    // As the golden's agent: the plain request type, and a thread of its own that is not the first request's id.
    for x in [first, second] {
        assert_eq!(x.request.type_uri, uris::GRANTS_REQUEST);
        assert_ne!(x.request.thread_id.as_deref(), Some(x.request.id.as_str()));
        assert_eq!(
            x.reply_thread_id, x.request.thread_id,
            "the reply threads on the request's threadId"
        );
    }
    // The resubmission is a fresh document on the first one's thread, with the same payload, byte for byte.
    assert_ne!(second.request.id, first.request.id);
    assert_eq!(second.request.thread_id, first.request.thread_id);
    assert_eq!(
        payload_bytes(&second.request_text),
        payload_bytes(&first.request_text)
    );
    assert_eq!(g.thread_id, *first.request.thread_id.as_ref().unwrap());
    let fake = &s.vta.grants()[0];
    assert_eq!(g.response.grant.grant_id, fake.grant_id);
    assert_eq!(g.response.grant.client["id"], s.agent.vid());
    assert_eq!(
        g.response.token_expires_at, fake.expires_at,
        "tokenExpiresAt is the grant's expiresAt"
    );
    assert_eq!(g.response.access_token, fake.tokens[0]);
}

#[tokio::test]
async fn the_fake_answers_a_request_with_no_thread_id_on_its_id() {
    let s = setup();
    let doc = document::unsigned(
        uris::GRANTS_REQUEST,
        a9_ask(),
        s.agent.vid(),
        &s.vta.vid,
        None,
        s.clock.now(),
    )
    .unwrap();
    let signed = sign(doc, &s.key).await.unwrap();
    let reply = exchange(
        &**s.agent.transport(),
        s.agent.correlator(),
        &signed,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(reply.doc.thread_id.as_deref(), Some(signed.doc.id.as_str()));
}

#[tokio::test]
async fn a_resubmission_within_the_hour_gets_a_new_token_under_the_same_grant_both_tokens_work_until_the_revoke()
 {
    let s = setup();
    let (g, _) = granted(&s).await;
    s.clock.advance(Duration::from_secs(30 * 60));
    let again = match s.agent.resubmit(&g.thread_id).await.unwrap() {
        GrantOutcome::Granted(again) => again,
        other => panic!("expected the grant again, got {other:?}"),
    };
    assert_eq!(again.response.grant.grant_id, g.response.grant.grant_id);
    assert_ne!(again.response.access_token, g.response.access_token);
    let grants = s.vta.grants();
    assert_eq!(grants.len(), 1, "no second grant");
    let vid = s.agent.vid();
    let (t1, t2) = (&grants[0].tokens[0], &grants[0].tokens[1]);
    assert!(s.vta.token_works(t1, vid) && s.vta.token_works(t2, vid));
    s.vta.revoke(&g.response.grant.grant_id);
    assert!(!s.vta.token_works(t1, vid) && !s.vta.token_works(t2, vid));
}

#[tokio::test]
async fn refused_a_declined_hold_then_the_resubmission_is_permission_denied_and_no_grant() {
    let s = setup();
    let (outcome, _) = request(&s, |h, vta, _| vta.decline(&h.thread_id)).await;
    assert!(
        matches!(&outcome, Ok(GrantOutcome::Refused { code, .. }) if code == "permissionDenied"),
        "{outcome:?}"
    );
    assert!(s.vta.grants().is_empty());
}

#[tokio::test]
async fn refused_a_hold_not_approved_in_time_then_the_resubmission_is_permission_denied_and_no_grant_approving_late_changes_nothing()
 {
    let s = setup();
    let (outcome, _) = request(&s, |h, vta, clock| {
        clock.advance(Duration::from_secs(HOLD_SECONDS as u64 + 1));
        vta.approve(&h.thread_id);
    })
    .await;
    assert!(
        matches!(&outcome, Ok(GrantOutcome::Refused { code, .. }) if code == "permissionDenied"),
        "{outcome:?}"
    );
    assert!(s.vta.grants().is_empty());
}

#[tokio::test]
async fn a_hold_is_waited_through_only_until_the_hold_limit() {
    // The default limit is the TS client's 600 s.
    assert_eq!(AgentConfig::default().max_hold, Duration::from_secs(600));
    let s = setup_with(AgentConfig {
        max_hold: Duration::from_secs(20),
        ..AgentConfig::default()
    });
    let (outcome, holds) = request(&s, |_, _, _| {}).await;
    assert!(
        matches!(outcome, Ok(GrantOutcome::Held { retry_after: 5, .. })),
        "{outcome:?}"
    );
    // Sent at 0, 5, 10 and 15 s; at 20 s the limit has passed and nothing more is sent.
    let sent: Vec<i64> = s
        .vta
        .received()
        .iter()
        .map(|x| (parse_time(x.request.issued_at.as_deref().unwrap()) - start()).num_seconds())
        .collect();
    assert_eq!(sent, [0, 5, 10, 15]);
    assert_eq!(holds.lock().unwrap().len(), 4);
    assert_eq!(s.clock.now() - start(), chrono::Duration::seconds(20));
}

#[tokio::test]
async fn a_retry_after_past_the_hold_limit_is_waited_only_until_the_limit() {
    let s = setup_with(AgentConfig {
        max_hold: Duration::from_secs(20),
        ..AgentConfig::default()
    });
    s.vta.set_hint(json!({ "retryAfter": 3600 }));
    let (outcome, _) = request(&s, |_, _, _| {}).await;
    assert!(
        matches!(
            outcome,
            Ok(GrantOutcome::Held {
                retry_after: 3600,
                ..
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(s.vta.received().len(), 1);
    assert_eq!(s.clock.now() - start(), chrono::Duration::seconds(20));
}

#[tokio::test]
async fn an_invalid_retry_after_hint_is_waited_as_the_default() {
    let s = setup();
    s.vta.set_hint(json!({ "retryAfter": "5 seconds" }));
    let (g, holds) = granted(&s).await;
    assert_eq!(holds.lock().unwrap()[0].0.retry_after, 5);
    assert!(!g.response.access_token.is_empty());
}

#[tokio::test]
async fn a_grant_answer_after_its_revocation_notice_is_refused_and_its_token_not_used() {
    let s = setup();
    let (g, _) = granted(&s).await;
    s.agent.grant_was_revoked(&g.response.grant.grant_id);
    let outcome = s.agent.resubmit(&g.thread_id).await.unwrap();
    assert!(
        matches!(&outcome, GrantOutcome::Refused { code, .. } if code == GRANT_REVOKED),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn the_agent_never_asks_for_a_persistent_grant_d42() {
    let s = setup();
    assert_eq!(
        a9_ask().get("grantType"),
        None,
        "the transcript's ask names no grant type"
    );
    let mut persistent = ask();
    persistent.grant_type = Some(GrantType::Persistent);
    assert_eq!(
        s.agent.open_grant(&persistent).unwrap_err(),
        AgentError::PersistentGrant
    );
    let _ = granted(&s).await;
    for x in s.vta.received() {
        assert_ne!(
            x.request.payload.get("grantType"),
            Some(&json!("persistent"))
        );
    }
}

#[test]
fn the_match_number_matches_every_vendored_vector() {
    let dir = vta_a9::golden_path()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("vectors");
    let source: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("SOURCE.json")).unwrap()).unwrap();
    let bytes = std::fs::read(dir.join("match-number.json")).unwrap();
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(source["files"]["match-number.json"], digest);
    let vectors: Value = serde_json::from_slice(&bytes).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        assert_eq!(
            match_number(
                c["threadId"].as_str().unwrap(),
                c["clientVid"].as_str().unwrap()
            ),
            c["number"].as_str().unwrap(),
            "{c}"
        );
    }
}

#[tokio::test]
async fn the_match_number_shown_is_the_one_for_the_thread_the_request_is_sent_on() {
    let s = setup();
    let thread = s.agent.open_grant(&ask()).unwrap();
    assert_eq!(
        thread.match_number,
        match_number(&thread.thread_id, s.agent.vid())
    );
    let _ = s
        .agent
        .hold_through(&thread.thread_id, &mut |h: &Held| {
            s.vta.approve(&h.thread_id)
        })
        .await;
    assert_eq!(
        s.vta.received()[0].request.thread_id.as_deref(),
        Some(thread.thread_id.as_str())
    );
}
