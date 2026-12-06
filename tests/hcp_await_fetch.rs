//! The one-scan fetch, `hcp connect --await-fetch` (hcp/grants/fetch-request 0.1 and hcp/grants/issued 0.1, VTI
//! #3030): the code, the VTA's fetch of the signed request (leg B), the grant's push and its acknowledgement, and the
//! reads under the grant.
//!
//! In process, over L1's fake VTA on `MemTransport` (no live mediator here), which fetches and pushes as VTI's
//! `trust_tasks/hcp_fetch.rs` does. Held to `tests/fixtures/agent-connect/hcp-fetch.json`, which this crate writes
//! (`write_the_fixture_when_asked` rewrites it from a run of the flow) and Keyring copies.

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};
use vta_agent_memory::cli_hcp::{self, Paired, Qr, owner};
use vta_agent_memory::connect::hcp::events::HcpPaths;
use vta_agent_memory::connect::hcp::fetch_code::{FETCH_TYPE, FetchCode, Fetched, SitePort};
use vta_agent_memory::connect::hcp::identity::HcpIdentity;
use vta_agent_memory::hcp::agent::{Agent, AgentConfig};
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::document;
use vta_agent_memory::hcp::fetch::{LegBRead, NOT_HANDED_OVER, read_leg_b};
use vta_agent_memory::hcp::match_number::match_number;
use vta_agent_memory::hcp::transport::{HcpTransport, MemTransport};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::TrustTaskDoc;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use vta_a9::{FakeVta, PURPOSE, a9_ask, local_resolver};

const FIXTURE: &str = "tests/fixtures/agent-connect/hcp-fetch.json";
const MEDIATOR: &str = "did:web:mediator.example.org";
/// The fixture's request id: 43 base64url characters, as a new code's.
const REQUEST_ID: &str = "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5FdQ1aB2cD3e";

fn at(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).unwrap()
}

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE)
}

/// The site's socket over its pair to the fake: what arrives is kept (for the fixture); an idle read moves the
/// manual clock on by the wait asked.
struct Site {
    end: Arc<MemTransport>,
    clock: ManualClock,
    seen: Mutex<Vec<String>>,
}

impl SitePort for Site {
    async fn next(&self, wait: Duration) -> Result<Option<String>> {
        match self.end.next(Duration::from_millis(20)).await? {
            Some(text) => {
                self.seen.lock().unwrap().push(text.clone());
                Ok(Some(text))
            }
            None => {
                self.clock.advance(wait);
                Ok(None)
            }
        }
    }

    async fn send_to(&self, _vta_did: &str, doc: &[u8]) -> Result<()> {
        Ok(self.end.send(doc).await?)
    }
}

struct Flow {
    clock: ManualClock,
    identity: HcpIdentity,
    vta: FakeVta,
    end: Arc<MemTransport>,
    code: FetchCode,
    site: Site,
    paths: HcpPaths,
    _dir: tempfile::TempDir,
}

fn flow() -> Flow {
    let clock = ManualClock::at(at(1_800_000_000));
    let identity = HcpIdentity::mint_peer(MEDIATOR).unwrap();
    let (vta, _other) = FakeVta::start(clock.clone());
    let end = Arc::new(vta.connect_for(&identity.did));
    let code = FetchCode::with_request_id(&identity.did, REQUEST_ID, "Test site", clock.now(), 600);
    let dir = tempfile::tempdir().unwrap();
    let paths = HcpPaths::beside(&dir.path().join("config.json"));
    Flow {
        site: Site {
            end: end.clone(),
            clock: clock.clone(),
            seen: Mutex::default(),
        },
        clock,
        identity,
        vta,
        end,
        code,
        paths,
        _dir: dir,
    }
}

async fn await_fetch(f: &Flow) -> (Fetched, String) {
    let mut out: Vec<u8> = Vec::new();
    let fetched = cli_hcp::await_fetch_shown(
        &f.site,
        &f.code,
        &f.identity.holder_key().unwrap(),
        &local_resolver().await,
        Qr::None,
        &mut out,
        &f.clock,
    )
    .await
    .unwrap();
    (fetched, String::from_utf8(out).unwrap())
}

fn agent(f: &Flow, config: AgentConfig) -> Arc<Agent<MemTransport>> {
    let (agent, _revoked) = owner::build_agent_with(
        f.identity.holder_key().unwrap(),
        f.vta.vid.clone(),
        f.end.clone(),
        TrustTaskVmResolver::did_key_only(),
        &f.paths,
        Arc::new(f.clock.clone()),
        config,
    );
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });
    agent
}

/// The identity's proofs name its `did:peer`'s first key, and verify through a resolver that resolves the
/// `did:peer` itself (as the VTA's does): its `tsp` service names the mediator.
#[tokio::test]
async fn the_peer_identity_signs_as_itself_and_names_its_mediator_for_tsp() {
    let identity = HcpIdentity::mint_peer(MEDIATOR).unwrap();
    assert!(identity.did.starts_with("did:peer:2."), "{}", identity.did);
    assert!(identity.is_peer());
    let key = identity.holder_key().unwrap();
    assert_eq!(key.holder_did(), identity.did);
    let doc = document::unsigned(
        uris::MESSAGING_PING,
        json!({ "nonce": "n" }),
        &identity.did,
        "did:key:z6MkVta",
        None,
        Utc::now(),
    )
    .unwrap();
    let signed = document::sign(doc, &key).await.unwrap();
    let verified = document::verify(&signed.text, &local_resolver().await)
        .await
        .unwrap();
    assert_eq!(verified.signer, identity.did);

    let resolved = vta_sdk::resolver::shared_did_resolver(None)
        .await
        .unwrap()
        .resolve(&identity.did)
        .await
        .unwrap();
    let doc = serde_json::to_value(&resolved.doc).unwrap();
    let caps = vta_sdk::protocol::matching::ServiceCapabilities::from_did_document(&doc);
    assert_eq!(
        caps.endpoint(vta_sdk::protocol::matching::Protocol::Tsp),
        Some(MEDIATOR),
        "{doc}"
    );
    assert_eq!(
        caps.endpoint(vta_sdk::protocol::matching::Protocol::Didcomm),
        None
    );
}

/// The whole flow: the code, the VTA's fetch, the request handed over (signed by the identity, addressed to the
/// VTA, on a fresh thread), the number, the person's approval, the push taken into use and acknowledged, and a read
/// under the grant as after any grant.
#[tokio::test]
async fn a_fetch_hands_the_request_over_and_the_pushed_grant_is_acknowledged_and_used() {
    let f = flow();
    let fetching = {
        let (vta, site, id) = (
            f.vta.clone(),
            f.identity.did.clone(),
            f.code.request_id.clone(),
        );
        tokio::spawn(async move { vta.fetch(&site, &id).await })
    };
    let (fetched, shown) = await_fetch(&f).await;
    let Fetched::Fetch(leg_b) = fetched else {
        panic!("{fetched:?}")
    };
    assert_eq!(leg_b.vta_did, f.vta.vid);
    assert!(shown.contains(&f.code.link().unwrap()), "{shown}");
    assert!(shown.contains(FETCH_TYPE));
    assert!(shown.contains("fetched the request"), "{shown}");

    let agent = agent(&f, AgentConfig::default());
    let pushing = {
        let vta = f.vta.clone();
        tokio::spawn(async move {
            let thread = fetching.await.unwrap().expect("the VTA holds the request");
            vta.approve(&thread);
            (thread.clone(), vta.push_issued(&thread).await)
        })
    };
    let request = serde_json::from_value(a9_ask()).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let paired = cli_hcp::pair_fetched(&agent, &leg_b, &request, false, &mut out, &f.paths)
        .await
        .unwrap();
    let Paired::Granted {
        grant_id,
        thread_id,
    } = paired
    else {
        panic!("{paired:?}")
    };
    let (held_thread, attempt) = pushing.await.unwrap();
    assert_eq!(
        held_thread, thread_id,
        "the VTA holds the request's own thread"
    );
    let attempt = attempt.expect("pushed");
    let ack = attempt.answer.expect("acknowledged");
    assert_eq!(ack.type_uri, uris::GRANTS_ISSUED_RESPONSE);
    assert_eq!(ack.issuer.as_deref(), Some(f.identity.did.as_str()));
    assert_eq!(ack.recipient.as_deref(), Some(f.vta.vid.as_str()));
    assert_eq!(
        ack.thread_id, attempt.push.thread_id,
        "on the push's thread"
    );
    assert_eq!(ack.payload, json!({ "grantId": grant_id }));
    assert!(ack.proof.is_some(), "the acknowledgement is signed");
    assert_eq!(
        f.vta.fetched(&thread_id).unwrap().acknowledged,
        Some(grant_id.clone()),
        "the acknowledgement ends the push"
    );

    let grants = f.vta.grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].client, f.identity.did, "the site is the client");
    let shown = String::from_utf8(out).unwrap();
    let number = match_number(&thread_id, &f.identity.did);
    assert!(shown.contains(&number), "{shown}");
    assert!(shown.find(&number) < shown.find("Waiting for your approval"));
    assert!(shown.contains("Approved. Grant"), "{shown}");

    // Reads go on exactly as after any grant: from the identity, under the pushed token.
    let result = cli_hcp::ask(&agent, &grant_id, "window seat?", PURPOSE, &f.paths).await;
    assert!(!result.is_error, "{}", result.text);
    assert!(result.text.contains("window seat"), "{}", result.text);

    // The same push again (a lost acknowledgement) is acknowledged again; a later attempt (a fresh token) too.
    let again = f
        .vta
        .push_raw(&f.identity.did, &attempt.text)
        .await
        .expect("answered");
    assert_eq!(again.type_uri, uris::GRANTS_ISSUED_RESPONSE);
    assert_eq!(again.payload, json!({ "grantId": grant_id }));
    let next = f.vta.push_issued(&thread_id).await.unwrap();
    assert_eq!(
        next.answer.map(|a| a.payload),
        Some(json!({ "grantId": grant_id }))
    );
    assert_eq!(agent.grants().len(), 1, "one grant");
}

/// A push answering no request of the agent's is refused `hcp/grants/issued:unknownRequest`; one whose payload is
/// not `{ response }` is `malformedRequest`; one not from the VTA is `permissionDenied`. None is taken into use.
#[tokio::test]
async fn a_push_for_no_request_of_ours_is_refused_and_not_used() {
    let f = flow();
    let _agent = agent(&f, AgentConfig::default());
    let foreign = json!({ "response": {
        "id": "urn:uuid:r", "type": uris::GRANTS_REQUEST_RESPONSE, "issuer": f.vta.vid,
        "recipient": f.identity.did, "issuedAt": "2027-01-15T08:00:00Z", "threadId": "urn:uuid:not-ours",
        "payload": { "accessToken": "hcp_at_x" }, "proof": {} } });
    let refused = f
        .vta
        .push_raw_issued(&f.identity.did, "urn:uuid:p1", foreign)
        .await
        .unwrap()
        .answer
        .expect("answered");
    assert_eq!(refused.type_uri, uris::TRUST_TASK_ERROR);
    assert_eq!(refused.payload["code"], uris::ISSUED_UNKNOWN_REQUEST);
    assert_eq!(refused.payload["retryable"], false);

    let malformed = f
        .vta
        .push_raw_issued(&f.identity.did, "urn:uuid:p2", json!({}))
        .await
        .unwrap()
        .answer
        .expect("answered");
    assert_eq!(malformed.payload["code"], "malformedRequest");

    // Signed by another DID, claiming the VTA.
    let (other, other_key, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let other_key = vta_sdk::trust_task_sign::HolderKey::from_did_key(&other, other_key).unwrap();
    let push = document::unsigned(
        uris::GRANTS_ISSUED,
        json!({ "response": {} }),
        &other,
        &f.identity.did,
        Some("urn:uuid:p3"),
        f.clock.now(),
    )
    .unwrap();
    let push = document::sign(push, &other_key).await.unwrap();
    let denied = f
        .vta
        .push_raw(&f.identity.did, &push.text)
        .await
        .expect("answered");
    assert_eq!(denied.payload["code"], "permissionDenied");
}

/// A decline pushes nothing: the wait ends at the hold limit, not approved, and nothing is held by the agent.
#[tokio::test]
async fn a_declined_fetch_pushes_nothing_and_the_wait_ends_not_approved() {
    let f = flow();
    let fetching = {
        let (vta, site, id) = (
            f.vta.clone(),
            f.identity.did.clone(),
            f.code.request_id.clone(),
        );
        tokio::spawn(async move { vta.fetch(&site, &id).await })
    };
    let (Fetched::Fetch(leg_b), _) = await_fetch(&f).await else {
        panic!("not fetched")
    };
    let agent = agent(
        &f,
        AgentConfig {
            max_hold: Duration::from_secs(60),
            ..AgentConfig::default()
        },
    );
    let declining = {
        let vta = f.vta.clone();
        tokio::spawn(async move {
            let thread = fetching.await.unwrap().unwrap();
            vta.decline(&thread);
            vta.push_issued(&thread).await.is_none()
        })
    };
    let request = serde_json::from_value(a9_ask()).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let paired = cli_hcp::pair_fetched(&agent, &leg_b, &request, false, &mut out, &f.paths)
        .await
        .unwrap();
    assert!(declining.await.unwrap(), "nothing pushed");
    assert!(
        matches!(&paired, Paired::NotGranted { code, .. } if code == "held"),
        "{paired:?}"
    );
    assert!(agent.grants().is_empty());
}

/// No fetch before the code expires: the wait ends, expired, and a fetch for another request id is refused
/// `permissionDenied` with the one fixed message while the wait goes on.
#[tokio::test]
async fn a_fetch_for_another_request_is_refused_and_silence_expires_the_code() {
    let f = flow();
    let wrong = {
        let (vta, site) = (f.vta.clone(), f.identity.did.clone());
        tokio::spawn(async move {
            vta.fetch(&site, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .await
        })
    };
    let (fetched, shown) = await_fetch(&f).await;
    assert_eq!(fetched, Fetched::Expired);
    assert!(shown.contains("did not fetch the request"), "{shown}");
    let refused = wrong.await.unwrap().unwrap_err();
    assert!(refused.contains("permissionDenied"), "{refused}");
    let texts = f.vta.answer_texts();
    let error: Value = serde_json::from_str(texts.last().unwrap()).unwrap();
    assert_eq!(error["payload"]["message"], NOT_HANDED_OVER);
    assert_eq!(error["issuer"], json!(f.identity.did));
    assert!(error.get("proof").is_some(), "a permissionDenied is signed");
}

// ---- leg B refusals and ignored documents -----------------------------------------------------------------------

/// A fetch for `REQUEST_ID` to `site`, from a fresh `did:key` VTA, issued at `issued`; signed unless `sign` is false.
async fn leg_b_text(to: &str, issued: DateTime<Utc>, sign: bool) -> String {
    let (did, secret, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(&did, secret).unwrap();
    let doc = document::unsigned(
        uris::GRANTS_FETCH_REQUEST,
        json!({ "requestId": REQUEST_ID }),
        &did,
        to,
        None,
        issued,
    )
    .unwrap();
    if sign {
        document::sign(doc, &key).await.unwrap().text
    } else {
        serde_json::to_string(&doc).unwrap()
    }
}

/// A fetch is read only when it is signed by its issuer, addressed to the site and issued within the window; every
/// other fetch is dropped with no answer.
#[tokio::test]
async fn a_stale_future_misaddressed_or_unsigned_fetch_is_ignored() {
    let now = at(1_800_000_000);
    let skew = Duration::from_secs(60);
    let site = "did:peer:2.site";
    let resolver = TrustTaskVmResolver::did_key_only();
    let read = |text: String, to: &'static str| {
        let resolver = &resolver;
        async move { read_leg_b(&text, to, REQUEST_ID, now, skew, resolver).await }
    };

    let ok = leg_b_text(site, now, true).await;
    assert!(matches!(read(ok, site).await, LegBRead::Fetch(_)));

    let stale = leg_b_text(site, now - chrono::Duration::seconds(3600), true).await;
    assert!(matches!(read(stale, site).await, LegBRead::Ignore(_)));

    let future = leg_b_text(site, now + chrono::Duration::seconds(3600), true).await;
    assert!(matches!(read(future, site).await, LegBRead::Ignore(_)));

    let elsewhere = leg_b_text("did:peer:2.other", now, true).await;
    assert!(matches!(read(elsewhere, site).await, LegBRead::Ignore(_)));

    let unsigned = leg_b_text(site, now, false).await;
    assert!(matches!(read(unsigned, site).await, LegBRead::Ignore(_)));

    // Signed, then changed: the proof no longer verifies.
    let signed = leg_b_text(site, now, true).await;
    let mut changed: Value = serde_json::from_str(&signed).unwrap();
    changed["payload"]["requestId"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert!(matches!(
        read(changed.to_string(), site).await,
        LegBRead::Ignore(_)
    ));
}

// ---- the push: a lost acknowledgement, and a carried response that does not hold ----------------------------------

/// The memory transport, whose sends of the acknowledgement fail while `failing` is set.
struct Flaky {
    inner: Arc<MemTransport>,
    failing: std::sync::atomic::AtomicBool,
}

impl HcpTransport for Flaky {
    async fn send(
        &self,
        doc: &[u8],
    ) -> Result<(), vta_agent_memory::hcp::transport::TransportError> {
        let ack = String::from_utf8_lossy(doc).contains(uris::GRANTS_ISSUED_RESPONSE);
        if ack && self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(vta_agent_memory::hcp::transport::TransportError::new(
                "the socket dropped",
            ));
        }
        self.inner.send(doc).await
    }

    async fn request(
        &self,
        doc: &[u8],
        timeout: Duration,
    ) -> Result<String, vta_agent_memory::hcp::transport::RequestError> {
        self.inner.request(doc, timeout).await
    }

    async fn next(
        &self,
        timeout: Duration,
    ) -> Result<Option<String>, vta_agent_memory::hcp::transport::TransportError> {
        self.inner.next(timeout).await
    }
}

/// The fetch, hand-over and one push on `transport`'s agent; returns the agent, the thread and the push attempt.
async fn handed_over_and_pushed<T: HcpTransport + 'static>(
    f: &Flow,
    agent: Arc<Agent<T>>,
) -> (Paired, String, vta_a9::PushAttempt) {
    let fetching = {
        let (vta, site, id) = (
            f.vta.clone(),
            f.identity.did.clone(),
            f.code.request_id.clone(),
        );
        tokio::spawn(async move { vta.fetch(&site, &id).await })
    };
    let (Fetched::Fetch(leg_b), _) = await_fetch(f).await else {
        panic!("not fetched")
    };
    let pushing = {
        let vta = f.vta.clone();
        tokio::spawn(async move {
            let thread = fetching.await.unwrap().expect("the VTA holds the request");
            vta.approve(&thread);
            (thread.clone(), vta.push_issued(&thread).await)
        })
    };
    let request = serde_json::from_value(a9_ask()).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let paired = cli_hcp::pair_fetched(&agent, &leg_b, &request, false, &mut out, &f.paths)
        .await
        .unwrap();
    let (thread, attempt) = pushing.await.unwrap();
    (paired, thread, attempt.expect("pushed"))
}

/// The acknowledgement fails to send: the grant stays held and used, the run does not end "held", and the VTA's
/// re-push is acknowledged again.
#[tokio::test]
async fn a_failed_acknowledgement_keeps_the_grant_and_a_repush_is_acknowledged() {
    let f = flow();
    let flaky = Arc::new(Flaky {
        inner: f.end.clone(),
        failing: std::sync::atomic::AtomicBool::new(true),
    });
    let (agent, _revoked) = owner::build_agent_with(
        f.identity.holder_key().unwrap(),
        f.vta.vid.clone(),
        flaky.clone(),
        TrustTaskVmResolver::did_key_only(),
        &f.paths,
        Arc::new(f.clock.clone()),
        AgentConfig::default(),
    );
    let serving = agent.clone();
    tokio::spawn(async move { serving.serve(Duration::from_millis(20)).await });

    let (paired, thread, attempt) = handed_over_and_pushed(&f, agent.clone()).await;
    let Paired::Granted { grant_id, .. } = paired else {
        panic!("a lost acknowledgement must not end the run as held: {paired:?}")
    };
    assert!(attempt.answer.is_none(), "the acknowledgement was lost");
    assert_eq!(agent.grants().len(), 1, "the grant is kept");
    assert_eq!(f.vta.fetched(&thread).unwrap().acknowledged, None);

    flaky
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let again = f
        .vta
        .push_raw(&f.identity.did, &attempt.text)
        .await
        .expect("answered");
    assert_eq!(again.type_uri, uris::GRANTS_ISSUED_RESPONSE, "{again:?}");
    assert_eq!(again.payload, json!({ "grantId": grant_id }));
    assert_eq!(agent.grants().len(), 1);
}

/// A push whose carried response is signed by the VTA's key but is too old for the request handed over, or that
/// names another issuer, is refused `unknownRequest` and takes no grant.
#[tokio::test]
async fn a_stale_or_wrong_issuer_response_on_a_handed_over_thread_is_refused() {
    let f = flow();
    let agent = agent(&f, AgentConfig::default());
    let (paired, thread, attempt) = handed_over_and_pushed(&f, agent.clone()).await;
    assert!(matches!(paired, Paired::Granted { .. }), "{paired:?}");
    let real = attempt.push.payload["response"].clone();

    let forged = |issuer: &str, issued: DateTime<Utc>, id: &str| {
        let mut doc = document::unsigned(
            uris::GRANTS_REQUEST_RESPONSE,
            real["payload"].clone(),
            issuer,
            &f.identity.did,
            Some(&thread),
            issued,
        )
        .unwrap();
        doc.id = id.to_string();
        doc
    };

    // Too old: issued long before the request was handed over, properly signed by the VTA.
    let old = forged(
        &f.vta.vid,
        f.clock.now() - chrono::Duration::seconds(3600),
        "urn:uuid:old",
    );
    let old: Value = serde_json::from_str(&f.vta.sign_as_vta(old).await).unwrap();
    let refused = f
        .vta
        .push_raw_issued(
            &f.identity.did,
            "urn:uuid:p-old",
            json!({ "response": old }),
        )
        .await
        .unwrap()
        .answer
        .expect("answered");
    assert_eq!(refused.payload["code"], uris::ISSUED_UNKNOWN_REQUEST);

    // Another issuer, signed by that issuer.
    let (other, other_secret, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let other_key =
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&other, other_secret).unwrap();
    let foreign = forged(&other, f.clock.now(), "urn:uuid:foreign");
    let foreign: Value =
        serde_json::from_str(&document::sign(foreign, &other_key).await.unwrap().text).unwrap();
    let refused = f
        .vta
        .push_raw_issued(
            &f.identity.did,
            "urn:uuid:p-foreign",
            json!({ "response": foreign }),
        )
        .await
        .unwrap()
        .answer
        .expect("answered");
    assert_eq!(refused.payload["code"], uris::ISSUED_UNKNOWN_REQUEST);
    assert_eq!(agent.grants().len(), 1, "no grant taken");
}

// ---- the shared vector ------------------------------------------------------------------------------------------

fn fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture_path()).unwrap()).unwrap()
}

fn text(v: &Value) -> String {
    serde_json::to_string(v).unwrap()
}

async fn verified_by(doc: &Value, did: &str) -> TrustTaskDoc {
    let v = document::verify(&text(doc), &local_resolver().await)
        .await
        .unwrap_or_else(|e| panic!("{e}: {doc}"));
    assert_eq!(v.signer, did);
    v.doc
}

/// Every message of the vector is what this crate reads and writes: the code, the fetch it hands over on, the
/// answer, the push and the acknowledgement, each signed as the spec says.
#[tokio::test]
async fn the_fixture_is_read_and_checked_as_it_says() {
    let f = fixture();
    let c = &f["code"];
    let (site, vta) = (
        c["sitePeerDid"].as_str().unwrap(),
        f["vtaDid"].as_str().unwrap(),
    );
    let code = FetchCode::with_request_id(
        site,
        c["requestId"].as_str().unwrap(),
        c["label"].as_str().unwrap(),
        at(c["createdAt"].as_i64().unwrap()),
        600,
    );
    assert_eq!(code.exp, c["exp"].as_i64().unwrap());
    assert_eq!(code.link().unwrap(), c["link"].as_str().unwrap());
    assert_eq!(
        code.clone()
            .with_origin(vta_agent_memory::connect::hcp::link::LinkOrigin::Site)
            .link()
            .unwrap(),
        c["linkFromSite"].as_str().unwrap()
    );
    assert_eq!(f["legA"]["payload"]["sitePeerDid"], c["sitePeerDid"]);
    assert_eq!(f["legA"]["payload"]["requestId"], c["requestId"]);

    let read_at = at(f["readAt"].as_i64().unwrap());
    let resolver = local_resolver().await;
    let skew = Duration::from_secs(60);
    match read_leg_b(
        &text(&f["legB"]),
        site,
        &code.request_id,
        read_at,
        skew,
        &resolver,
    )
    .await
    {
        LegBRead::Fetch(leg_b) => assert_eq!(leg_b.vta_did, vta),
        other => panic!("{other:?}"),
    }
    match read_leg_b(
        &text(&f["legBOtherRequest"]),
        site,
        &code.request_id,
        read_at,
        skew,
        &resolver,
    )
    .await
    {
        LegBRead::Refuse { code, message, .. } => {
            assert_eq!((code, message), ("permissionDenied", NOT_HANDED_OVER))
        }
        other => panic!("{other:?}"),
    }
    let mut tampered = f["legB"].clone();
    tampered["payload"]["requestId"] = json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB");
    assert_eq!(
        read_leg_b(
            &text(&tampered),
            site,
            &code.request_id,
            read_at,
            skew,
            &resolver
        )
        .await,
        LegBRead::Ignore("the proof does not verify as the issuer's")
    );

    let answer = verified_by(&f["siteAnswer"], site).await;
    assert_eq!(answer.type_uri, uris::GRANTS_FETCH_REQUEST_RESPONSE);
    assert_eq!(
        answer.thread_id,
        f["legB"]["threadId"].as_str().map(str::to_string)
    );
    assert_eq!(answer.recipient.as_deref(), Some(vta));
    let request = verified_by(&f["siteAnswer"]["payload"]["request"], site).await;
    assert_eq!(request.type_uri, uris::GRANTS_REQUEST);
    assert_eq!(request.recipient.as_deref(), Some(vta));

    let push = verified_by(&f["issued"], vta).await;
    assert_eq!(push.type_uri, uris::GRANTS_ISSUED);
    assert_eq!(push.recipient.as_deref(), Some(site));
    let response = verified_by(&f["issued"]["payload"]["response"], vta).await;
    assert_eq!(response.type_uri, uris::GRANTS_REQUEST_RESPONSE);
    assert_eq!(response.thread_id, request.thread_id);
    assert_eq!(response.recipient.as_deref(), Some(site));
    assert_eq!(response.payload["grant"]["client"]["id"], json!(site));

    let ack = verified_by(&f["ack"], site).await;
    assert_eq!(ack.type_uri, uris::GRANTS_ISSUED_RESPONSE);
    assert_eq!(ack.thread_id, push.thread_id);
    assert_eq!(
        ack.payload,
        json!({ "grantId": response.payload["grant"]["grantId"] })
    );
}

/// Rewrites the vector from a run of the whole flow: `WRITE_HCP_FETCH_FIXTURE=1 cargo test --features hcp --test
/// hcp_await_fetch -- --ignored write_the_fixture`.
#[tokio::test]
#[ignore = "writes tests/fixtures/agent-connect/hcp-fetch.json"]
async fn write_the_fixture_when_asked() {
    if std::env::var_os("WRITE_HCP_FETCH_FIXTURE").is_none() {
        return;
    }
    let f = flow();
    let created_at = f.clock.now();
    let fetching = {
        let (vta, site, id) = (
            f.vta.clone(),
            f.identity.did.clone(),
            f.code.request_id.clone(),
        );
        tokio::spawn(async move {
            let refused = vta
                .fetch(&site, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                .await;
            assert!(refused.is_err());
            vta.fetch(&site, &id).await
        })
    };
    let (Fetched::Fetch(leg_b), _) = await_fetch(&f).await else {
        panic!("not fetched")
    };
    let read_at = f.clock.now();
    let agent = agent(&f, AgentConfig::default());
    let pushing = {
        let vta = f.vta.clone();
        tokio::spawn(async move {
            let thread = fetching.await.unwrap().unwrap();
            vta.approve(&thread);
            vta.push_issued(&thread).await.unwrap()
        })
    };
    let request = serde_json::from_value(a9_ask()).unwrap();
    let mut out: Vec<u8> = Vec::new();
    let paired = cli_hcp::pair_fetched(&agent, &leg_b, &request, false, &mut out, &f.paths)
        .await
        .unwrap();
    assert!(matches!(paired, Paired::Granted { .. }));
    let attempt = pushing.await.unwrap();
    let seen = f.site.seen.lock().unwrap().clone();
    let parse = |t: &str| -> Value { serde_json::from_str(t).unwrap() };
    let answers = f.vta.answer_texts();
    let site_answer = answers
        .iter()
        .find(|t| parse(t)["type"] == uris::GRANTS_FETCH_REQUEST_RESPONSE)
        .unwrap();
    let ack = answers
        .iter()
        .rev()
        .find(|t| parse(t)["type"] == uris::GRANTS_ISSUED_RESPONSE)
        .unwrap();
    let code = &f.code;
    let vector = json!({
        "description": "The one-scan fetch (hcp/grants/fetch-request 0.1 and hcp/grants/issued 0.1, VTI #3030) as the plugin (vta-agent-memory, `hcp connect --await-fetch`) shows the code, answers the VTA's fetch and acknowledges the pushed grant. Written by the plugin from a run against its fake VTA (tests/hcp_await_fetch.rs, WRITE_HCP_FETCH_FIXTURE=1); Keyring copies it unchanged. Keyring reads `code.link` (type /vti/flow/hcp-fetch/0.1: `_from` is sitePeerDid, `_id` is requestId, `_exp` epoch seconds, `_label` the site name, optional `_c=site`) and sends `legA` (its shape; Keyring signs it as the Management Client) to the person's VTA. `legB` to `ack` are what the VTA and the site exchange, all signed (eddsa-jcs-2022): a did:key stands in for the VTA, the site is a did:peer whose one `tsp` service names its mediator. Test values only.",
        "vtaDid": f.vta.vid,
        "code": {
            "sitePeerDid": code.site_did,
            "requestId": code.request_id,
            "label": code.label,
            "createdAt": created_at.timestamp(),
            "exp": code.exp,
            "link": code.link().unwrap(),
            "linkFromSite": code.clone().with_origin(vta_agent_memory::connect::hcp::link::LinkOrigin::Site).link().unwrap(),
        },
        "legA": {
            "id": "urn:uuid:<fresh>",
            "type": uris::GRANTS_FETCH_REQUEST,
            "issuer": "<the Management Client's DID>",
            "recipient": f.vta.vid,
            "issuedAt": "<now>",
            "threadId": "urn:uuid:<fresh>",
            "payload": { "sitePeerDid": code.site_did, "requestId": code.request_id },
            "proof": "<the Management Client's authentication proof>"
        },
        "readAt": read_at.timestamp(),
        "legBOtherRequest": parse(&seen[0]),
        "legB": parse(&seen[1]),
        "siteAnswer": parse(site_answer),
        "issued": parse(&attempt.text),
        "ack": parse(ack),
    });
    // The description first, as the file's header; the rest in key order.
    let mut vector = vector;
    let description = vector
        .as_object_mut()
        .unwrap()
        .remove("description")
        .unwrap();
    let rest = serde_json::to_string_pretty(&vector).unwrap();
    let written = format!(
        "{{\n  \"description\": {},\n{}\n",
        serde_json::to_string(&description).unwrap(),
        &rest[2..]
    );
    serde_json::from_str::<Value>(&written).unwrap();
    std::fs::write(fixture_path(), written).unwrap();
}
