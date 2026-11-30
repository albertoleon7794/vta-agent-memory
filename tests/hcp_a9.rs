//! The agent against a fake VTA built from VTI's own demo transcript (A9, `tests/support/vta_a9.rs`): the V0
//! contract's agent side. Ports the TS client's `test/vta-a9.test.ts`, by name, as each part lands: here the grant
//! flow (its tests 1, 2, 3, 5, 9 and 10), the query (4, 6, 7, 8 and 12), the transcript's §5 and §18, what a model
//! sees (no token, ever), the match-number vectors, and D42.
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
use vta_agent_memory::hcp::query::{DisclosedEntry, QueryEntries, QueryInput, QueryOutcome};
use vta_agent_memory::hcp::results::{NO_ACCESS, WITHHELD};
use vta_agent_memory::hcp::transport::MemTransport;
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::{GrantRequest, GrantType};
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use vta_a9::{FakeVta, HOLD_SECONDS, OTHER_PURPOSE, PURPOSE, a9_ask, read_a9};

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

/// Another agent, with its own key, on its own pair to the same fake.
fn other_agent(s: &Setup) -> (Arc<Agent<MemTransport>>, HolderKey) {
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    let agent = Arc::new(Agent::new(
        key.clone(),
        s.vta.vid.clone(),
        Arc::new(s.vta.connect()),
        TrustTaskVmResolver::did_key_only(),
        Arc::new(s.clock.clone()),
        AgentConfig::default(),
    ));
    let pumping = agent.clone();
    tokio::spawn(async move { pumping.pump(Duration::from_millis(20), |_| {}).await });
    (agent, key)
}

/// Sends a raw hcp/entries/query presenting `token` from `agent` (signed with `key`) and returns the answer's code.
async fn query_code(
    s: &Setup,
    agent: &Agent<MemTransport>,
    key: &HolderKey,
    token: &str,
) -> String {
    let payload = json!({ "accessToken": token, "purpose": PURPOSE, "query": "seat" });
    let doc = document::unsigned(
        uris::ENTRIES_QUERY,
        payload,
        agent.vid(),
        &s.vta.vid,
        None,
        s.clock.now(),
    )
    .unwrap();
    let signed = sign(doc, key).await.unwrap();
    let reply = exchange(
        &**agent.transport(),
        agent.correlator(),
        &signed,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(reply.doc.type_uri, uris::TRUST_TASK_ERROR);
    reply.doc.payload["code"].as_str().unwrap().to_string()
}

fn input() -> QueryInput {
    QueryInput {
        query: "seat".into(),
        purpose: PURPOSE.into(),
        ..QueryInput::default()
    }
}

fn entries_of(outcome: QueryOutcome) -> QueryEntries {
    match outcome {
        QueryOutcome::Entries(e) => e,
        other => panic!("expected entries, got {other:?}"),
    }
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
    assert_eq!(g.grant_id, fake.grant_id);
    assert_eq!(g.grant.client["id"], s.agent.vid());
    assert_eq!(
        g.token_expires_at, fake.expires_at,
        "tokenExpiresAt is the grant's expiresAt"
    );
    // The token went into the wallet, and only there.
    assert_eq!(g.token_count, 1);
    assert!(s.agent.contains_token(&fake.tokens[0]));
    assert!(!format!("{g:?} {:?}", s.agent.grants()).contains(&fake.tokens[0]));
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
    assert_eq!(again.grant_id, g.grant_id);
    assert_eq!(again.token_count, 2, "both tokens held");
    assert_eq!(s.agent.grant(&g.grant_id).unwrap().token_count, 2);
    let grants = s.vta.grants();
    assert_eq!(grants.len(), 1, "no second grant");
    let vid = s.agent.vid();
    let (t1, t2) = (&grants[0].tokens[0], &grants[0].tokens[1]);
    assert_ne!(t1, t2);
    assert!(s.vta.token_works(t1, vid) && s.vta.token_works(t2, vid));
    assert!(matches!(
        s.agent.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::Entries(_)
    ));
    s.vta.revoke(&g.grant_id);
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
    assert_eq!(g.token_count, 1);
}

#[tokio::test]
async fn a_grant_answer_after_its_revocation_notice_is_refused_and_its_token_not_used() {
    let s = setup();
    let (g, _) = granted(&s).await;
    s.agent.grant_was_revoked(&g.grant_id);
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

// ---- The query (P4) --------------------------------------------------------------------------------------------

#[tokio::test]
async fn query_the_default_cap_is_5_max_entries_above_20_is_cut_to_20_never_padded_use_until_is_the_lesser_of_now_plus_1_h_and_expires_at()
 {
    let s = setup();
    let (g, _) = granted(&s).await;
    let many: Vec<(String, &str)> = (1..=25)
        .map(|i| (format!("Entry {i}"), "preferences"))
        .collect();
    let many: Vec<(&str, &str)> = many.iter().map(|(t, c)| (t.as_str(), *c)).collect();
    s.vta.set_entries(&many);
    let five = entries_of(s.agent.query(&g.grant_id, &input()).await.unwrap());
    assert_eq!(five.entries.len(), 5);
    let ask_50 = QueryInput {
        max_entries: Some(50),
        ..input()
    };
    let twenty = entries_of(s.agent.query(&g.grant_id, &ask_50).await.unwrap());
    assert_eq!(twenty.entries.len(), 20);
    let texts: Vec<_> = twenty
        .entries
        .iter()
        .map(|e| e.text.clone().unwrap())
        .collect();
    assert_eq!(texts[0], "Entry 1");
    assert_eq!(texts[19], "Entry 20", "the provider's order");
    s.vta.set_entries(&many[..2]);
    let ask_10 = QueryInput {
        max_entries: Some(10),
        ..input()
    };
    let two = entries_of(s.agent.query(&g.grant_id, &ask_10).await.unwrap());
    assert_eq!(two.entries.len(), 2, "not padded");
    let in_an_hour = s.clock.now() + chrono::Duration::seconds(3600);
    for e in &two.entries {
        let u = parse_time(&e.use_until);
        assert!(
            u <= in_an_hour && u >= in_an_hour - chrono::Duration::seconds(5),
            "{}",
            e.use_until
        );
        assert!(e.text.as_deref().unwrap().starts_with("Entry"));
    }
    // Near the grant's end, useUntil is the grant's expiresAt.
    s.clock.advance(Duration::from_secs(4 * 3600 - 600));
    let late = entries_of(s.agent.query(&g.grant_id, &input()).await.unwrap());
    assert_eq!(late.entries[0].use_until, s.vta.grants()[0].expires_at);
    // Every copy is kept with its capped useUntil, the purpose and the retrieval.
    let view = s.agent.grant(&g.grant_id).unwrap();
    assert_eq!(view.copies.len(), 5 + 20 + 2 + 2);
    assert_eq!(
        view.copies.last().unwrap().use_until,
        late.entries[1].use_until
    );
    assert_eq!(view.copies.last().unwrap().retrieval_id, late.retrieval_id);
}

#[tokio::test]
async fn refused_another_vids_token_is_permission_denied_and_the_agent_never_sends_a_token_it_was_not_given()
 {
    let s = setup();
    let (g, _) = granted(&s).await;
    let stolen = s.vta.grants()[0].tokens[0].clone();
    let (other, other_key) = other_agent(&s);
    assert_eq!(
        query_code(&s, &other, &other_key, &stolen).await,
        "permissionDenied"
    );
    // The agent presents only its own tokens: another one holds none and sends nothing.
    let before = s.vta.received().len();
    assert_eq!(
        other.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::NoGrant {
            grant_id: g.grant_id.clone()
        }
    );
    assert_eq!(s.vta.received().len(), before);
}

#[tokio::test]
async fn binding_before_status_a_dead_token_is_permission_denied_from_another_vid_hcp_invalid_token_only_from_its_owner()
 {
    // Revoked.
    let r = setup();
    let (g, _) = granted(&r).await;
    let revoked = r.vta.grants()[0].tokens[0].clone();
    r.vta.revoke(&g.grant_id);
    let (other, other_key) = other_agent(&r);
    assert_eq!(
        query_code(&r, &other, &other_key, &revoked).await,
        "permissionDenied"
    );
    assert_eq!(
        query_code(&r, &r.agent, &r.key, &revoked).await,
        "hcp:invalidToken"
    );
    // Expired.
    let e = setup();
    granted(&e).await;
    let expired = e.vta.grants()[0].tokens[0].clone();
    let ends = parse_time(&e.vta.grants()[0].expires_at);
    e.clock.advance(
        (ends - e.clock.now() + chrono::Duration::seconds(1))
            .to_std()
            .unwrap(),
    );
    assert!(!e.vta.token_works(&expired, e.agent.vid()));
    let (other, other_key) = other_agent(&e);
    assert_eq!(
        query_code(&e, &other, &other_key, &expired).await,
        "permissionDenied"
    );
    assert_eq!(
        query_code(&e, &e.agent, &e.key, &expired).await,
        "hcp:invalidToken"
    );
    // Unknown: hcp:invalidToken whoever sends it.
    assert_eq!(
        query_code(&e, &other, &other_key, "hcp_at_never_issued").await,
        "hcp:invalidToken"
    );
    assert_eq!(
        query_code(&e, &e.agent, &e.key, "hcp_at_never_issued").await,
        "hcp:invalidToken"
    );
}

#[tokio::test]
async fn refused_a_purpose_the_grant_does_not_cover_is_permission_denied_the_grant_is_kept() {
    let s = setup();
    let (g, _) = granted(&s).await;
    let other_purpose = QueryInput {
        purpose: OTHER_PURPOSE.into(),
        ..input()
    };
    match s.agent.query(&g.grant_id, &other_purpose).await.unwrap() {
        QueryOutcome::Refused {
            code,
            grant_forgotten,
            ..
        } => {
            assert_eq!(code, "permissionDenied");
            assert!(!grant_forgotten);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(s.agent.grant(&g.grant_id).is_some());
}

#[tokio::test]
async fn a_revoked_grants_token_is_hcp_invalid_token_and_the_client_forgets_the_grant_at_once() {
    let s = setup();
    let (g, _) = granted(&s).await;
    s.vta.revoke(&g.grant_id);
    match s.agent.query(&g.grant_id, &input()).await.unwrap() {
        QueryOutcome::Refused {
            code,
            grant_forgotten,
            ..
        } => assert_eq!((code.as_str(), grant_forgotten), ("hcp:invalidToken", true)),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(s.agent.grant(&g.grant_id).is_none());
    // Forgotten: the next query sends nothing.
    let before = s.vta.received().len();
    assert!(matches!(
        s.agent.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::NoGrant { .. }
    ));
    assert_eq!(s.vta.received().len(), before);
}

#[tokio::test]
async fn a_grant_is_not_used_at_its_expires_at_d42() {
    let s = setup();
    let (g, _) = granted(&s).await;
    let ends = parse_time(&g.grant.expires_at);
    s.clock.advance((ends - s.clock.now()).to_std().unwrap());
    let before = s.vta.received().len();
    assert!(matches!(
        s.agent.query(&g.grant_id, &input()).await.unwrap(),
        QueryOutcome::NoGrant { .. }
    ));
    assert_eq!(s.vta.received().len(), before, "nothing sent");
    s.agent.purge_expired();
    assert!(s.agent.grants().is_empty());
}

#[tokio::test]
async fn a_query_is_the_plain_type_and_its_answer_threads_on_its_id_as_the_transcripts_agent() {
    let s = setup();
    let (g, _) = granted(&s).await;
    entries_of(s.agent.query(&g.grant_id, &input()).await.unwrap());
    let sent = s.vta.received().last().unwrap().clone();
    assert_eq!(sent.request.type_uri, uris::ENTRIES_QUERY);
    assert_eq!(sent.request.thread_id, None);
    assert_eq!(
        sent.reply_thread_id.as_deref(),
        Some(sent.request.id.as_str())
    );
    assert_eq!(sent.reply_type, uris::ENTRIES_QUERY_RESPONSE);
    // §5's request payload: query, purpose and the token, and nothing else asked for.
    let golden = read_a9()
        .into_iter()
        .find(|d| d.section == 5 && d.type_uri == uris::ENTRIES_QUERY)
        .unwrap();
    let mut keys: Vec<_> = sent.request.payload.as_object().unwrap().keys().collect();
    let mut want: Vec<_> = golden.doc["payload"].as_object().unwrap().keys().collect();
    keys.sort();
    want.sort();
    assert_eq!(keys, want);
}

#[tokio::test]
async fn golden_5_the_entry_keyring_wrote_is_the_entry_the_agent_gets() {
    let s = setup();
    let (g, _) = granted(&s).await;
    let docs = read_a9();
    let written = &docs
        .iter()
        .find(|d| {
            d.section == 5 && d.type_uri == "https://trusttasks.org/spec/hcp/entries/create/0.1"
        })
        .unwrap()
        .doc["payload"];
    assert_eq!(written["assertion"]["declarationType"], "person-declared");
    let got = entries_of(s.agent.query(&g.grant_id, &input()).await.unwrap());
    let [entry] = &got.entries[..] else {
        panic!("one entry, got {:?}", got.entries)
    };
    assert_eq!(entry.text.as_deref(), written["content"]["value"].as_str());
    assert_eq!(
        json!(entry.categories),
        written["classification"]["categories"]
    );
    assert_eq!(got.categories_searched, ["preferences"]);
    assert!(got.directives.is_empty());
    let shown = s.agent.model_result(&QueryOutcome::Entries(got), None);
    assert!(!shown.is_error);
    assert!(
        shown.text.contains("Prefers a window seat"),
        "{}",
        shown.text
    );
}

#[test]
fn golden_18_the_agent_has_no_audit_or_summary_call() {
    // The VTA refuses both to an agent (§18); the agent has no way to send either: no type URI for them exists in
    // the core, and no source file in it names them.
    let refusals: Vec<_> = read_a9()
        .into_iter()
        .filter(|d| d.section == 18 && d.from == "VTA")
        .collect();
    assert_eq!(refusals.len(), 2);
    assert!(
        refusals
            .iter()
            .all(|d| d.doc["payload"]["code"] == "permissionDenied")
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/hcp");
    for entry in std::fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for forbidden in ["hcp/audit/", "hcp/disclosures/"] {
            assert!(
                !text.contains(forbidden),
                "{} names {forbidden}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn no_model_result_contains_a_held_or_recently_forgotten_token() {
    let s = setup();
    let (g, _) = granted(&s).await;
    s.clock.advance(Duration::from_secs(60));
    s.agent.resubmit(&g.thread_id).await.unwrap();
    let tokens = s.vta.grants()[0].tokens.clone();
    assert_eq!(tokens.len(), 2);
    // Entries that carry a token, whole or inside other text, next to entries that do not.
    let mut cases: Vec<String> = Vec::new();
    for t in &tokens {
        cases.push(t.clone());
        cases.push(format!("my token is {t}, keep it"));
        cases.push(format!("{t}{t}"));
    }
    cases.push("hcp_at_fake_".into()); // a prefix only: not a token
    cases.push("Prefers a window seat".into());
    let check = |label: &str, outcome: &QueryOutcome, a: &Agent<MemTransport>| {
        let shown = a.model_result(outcome, None);
        let all = serde_json::to_string(&shown).unwrap();
        for t in &tokens {
            assert!(!all.contains(t.as_str()), "{label}: {all}");
        }
        shown
    };
    for (i, text) in cases.iter().enumerate() {
        s.vta.set_entries(&[
            (text, "preferences"),
            ("Prefers an aisle seat", "preferences"),
        ]);
        let outcome = s.agent.query(&g.grant_id, &input()).await.unwrap();
        let shown = check(&format!("case {i}"), &outcome, &s.agent);
        let carries = tokens.iter().any(|t| text.contains(t.as_str()));
        assert_eq!(shown.is_error, carries, "case {i}: {shown:?}");
        if carries {
            assert_eq!(shown.text, WITHHELD);
        }
    }
    // Refusals and no grant hold no token either.
    let refused = s
        .agent
        .query(
            &g.grant_id,
            &QueryInput {
                purpose: OTHER_PURPOSE.into(),
                ..input()
            },
        )
        .await
        .unwrap();
    check("refused", &refused, &s.agent);
    // Once the grant is forgotten, its tokens are still guarded.
    s.vta.revoke(&g.grant_id);
    s.agent.query(&g.grant_id, &input()).await.unwrap();
    assert!(s.agent.grants().is_empty());
    let after = s.agent.query(&g.grant_id, &input()).await.unwrap();
    assert_eq!(check("no grant", &after, &s.agent).text, NO_ACCESS);
    for t in &tokens {
        let leaked = QueryOutcome::Entries(QueryEntries {
            grant_id: g.grant_id.clone(),
            purpose: PURPOSE.into(),
            retrieval_id: "urn:uuid:r".into(),
            entries: vec![DisclosedEntry {
                reference: "r".into(),
                text: Some(format!("old {t}")),
                categories: vec!["preferences".into()],
                use_until: "2026-11-30T13:00:00Z".into(),
            }],
            categories_searched: vec![],
            minimization: json!({}),
            directives: vec![],
        });
        assert_eq!(check("forgotten", &leaked, &s.agent).text, WITHHELD);
    }
}
