//! A fake VTA built from VTI's own demo transcript (A9, `tests/fixtures/hcp/vta-a9/`), a port of the TS client's
//! `test/vta-a9.ts`. Every document it answers is a copy of the transcript's document for that step, with only the
//! placeholders filled in (`<agent>`, `<vta>`, `<time>`, the ids, the token), then signed by the fake's own
//! `did:key`. So the agent is checked against the shapes the VTA really sends.
//!
//! What it does, as the VTA does (VTI main, vta-hcp; the demo contract §2):
//! - a reply's `threadId` is the request's `threadId` when it has one, else its `id` (VTI #2906);
//! - a request must carry an `authentication` proof that verifies as its issuer's, or it is answered with an
//!   unsigned `proofInvalid` (a pipeline error);
//! - `hcp/grants/request`: held with `trust-task-next-step` (the transcript's `retryAfter` 5, or [`FakeVta::set_hint`])
//!   until the person decides; once approved, each resubmission on the thread gets the same grant and a newly
//!   minted token, earlier tokens staying valid until the grant ends; a decline, or a hold that lapsed
//!   ([`HOLD_SECONDS`]), answers `permissionDenied` and no grant;
//! - `hcp/entries/query`, checked in the VTA's order (VTI #2939, trust-tasks #1427): an unknown token is
//!   `hcp:invalidToken` whoever sends it; any token of another VID's grant, live, revoked or expired, is
//!   `permissionDenied` (§6); only the owner hears `hcp:invalidToken` for a revoked or expired one (§13); then a
//!   purpose the grant does not cover is `permissionDenied` (§7); entries are capped at the lesser of `maxEntries`
//!   (default 5) and 20, never padded, each with `useUntil` = min(now + 1 h, the grant's `expiresAt`) (§5).
//!
//! Another agent reaches the same fake over its own pair ([`FakeVta::connect`]).
//!
//! It runs on the other end of a [`MemTransport`] pair, in a spawned task, and reads the same [`ManualClock`] as
//! the agent under test.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::{Value, json};
use vta_agent_memory::hcp::clock::{Clock, ManualClock};
use vta_agent_memory::hcp::document::{self, timestamp};
use vta_agent_memory::hcp::transport::{HcpTransport, MemTransport};
use vta_agent_memory::hcp::uris;
use vta_agent_memory::hcp::wire::TrustTaskDoc;
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

/// The VTA's hold lifetime before the person decides (the consent request's `expiresAt`).
pub const HOLD_SECONDS: i64 = 300;
/// A grant's lifetime.
pub const GRANT_SECONDS: i64 = 4 * 3600;
/// How long a disclosed copy may be used.
pub const USE_SECONDS: i64 = 3600;
/// A query's default and greatest number of entries.
pub const DEFAULT_MAX: usize = 5;
pub const CAP: usize = 20;
/// The purpose the transcript's grant covers, and one it does not.
pub const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
pub const OTHER_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/personalisation/1";

/// One document of the transcript.
#[derive(Debug, Clone)]
pub struct A9Document {
    pub section: u32,
    pub from: String,
    pub to: String,
    pub carrier: String,
    pub type_uri: String,
    pub doc: Value,
}

pub fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/hcp/vta-a9/hcp_demo.transcript.golden.txt")
}

/// The transcript's documents, in order, each with its section and direction.
pub fn read_a9() -> Vec<A9Document> {
    let text = std::fs::read_to_string(golden_path()).expect("the vendored A9 transcript");
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut section = 0;
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if let Some(rest) = line.strip_prefix("=== ") {
            section = rest
                .split('.')
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(section);
        }
        if let Some(arrow) = line.strip_prefix("--> ") {
            // "<from> -> <to> (<carrier>) <type>"
            let (parties, rest) = arrow.split_once(" (").expect("an arrow line");
            let (from, to) = parties.split_once(" -> ").expect("from -> to");
            let (carrier, type_uri) = rest.split_once(") ").expect("(carrier) type");
            let mut j = i + 1;
            while lines[j] != "}" {
                j += 1;
            }
            let doc: Value = serde_json::from_str(&lines[i + 1..=j].join("\n")).expect("JSON");
            out.push(A9Document {
                section,
                from: from.to_string(),
                to: to.to_string(),
                carrier: carrier.to_string(),
                type_uri: type_uri.to_string(),
                doc,
            });
            i = j;
        }
        i += 1;
    }
    out
}

/// The grant request the transcript's agent sends (§1): its payload.
pub fn a9_ask() -> Value {
    read_a9()
        .into_iter()
        .find(|d| d.section == 1 && d.from == "Agent client")
        .expect("§1's grant request")
        .doc["payload"]
        .clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HoldState {
    Pending,
    Approved,
    Declined,
}

#[derive(Debug, Clone)]
struct Hold {
    state: HoldState,
    held_at: chrono::DateTime<chrono::Utc>,
    grant_id: Option<String>,
}

/// A grant as the fake keeps it.
#[derive(Debug, Clone)]
pub struct FakeGrant {
    pub grant_id: String,
    pub client: String,
    pub thread_id: String,
    pub expires_at: String,
    pub purposes: Vec<String>,
    pub categories: Vec<String>,
    pub revoked: bool,
    /// Every token minted under the grant, oldest first.
    pub tokens: Vec<String>,
}

/// One request the fake answered.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// The request as received: its text and parsed envelope.
    pub request_text: String,
    pub request: TrustTaskDoc,
    pub reply_thread_id: Option<String>,
    pub reply_type: String,
}

#[derive(Debug, Default)]
struct State {
    holds: HashMap<String, Hold>,
    grants: Vec<FakeGrant>,
    received: Vec<Exchange>,
    hint: Option<Value>,
    tokens_minted: u32,
    /// The person's entries: text and category, newest first.
    entries: Vec<(String, String)>,
}

/// The fake VTA. See the module docs.
#[derive(Clone)]
pub struct FakeVta {
    pub vid: String,
    key: HolderKey,
    pub clock: ManualClock,
    golden: Arc<Vec<A9Document>>,
    state: Arc<Mutex<State>>,
}

impl FakeVta {
    /// Starts the fake on one end of a new pair, reading `clock`; returns it and the agent's end.
    pub fn start(clock: ManualClock) -> (FakeVta, MemTransport) {
        let (did, private_key, _) = generate_did_key().expect("a did:key");
        let key = HolderKey::from_did_key(&did, private_key).expect("its key");
        let fake = FakeVta {
            vid: did,
            key,
            clock,
            golden: Arc::new(read_a9()),
            state: Arc::default(),
        };
        fake.set_entries(&[("Prefers a window seat", "preferences")]);
        let agent_end = fake.connect();
        (fake, agent_end)
    }

    /// Another pair to the same fake, for another agent: returns that agent's end.
    pub fn connect(&self) -> MemTransport {
        let (agent_end, vta_end) = MemTransport::pair();
        let serving = self.clone();
        tokio::spawn(async move { serving.serve(vta_end).await });
        agent_end
    }

    /// The person's entries, newest first (the transcript's §5 entry by default).
    pub fn set_entries(&self, entries: &[(&str, &str)]) {
        self.lock().entries = entries
            .iter()
            .map(|(t, c)| (t.to_string(), c.to_string()))
            .collect();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ---- The person, and what the test reads ---------------------------------------------------------------------

    pub fn approve(&self, thread_id: &str) {
        self.decide(thread_id, HoldState::Approved);
    }

    pub fn decline(&self, thread_id: &str) {
        self.decide(thread_id, HoldState::Declined);
    }

    fn decide(&self, thread_id: &str, state: HoldState) {
        let now = self.clock.now();
        let mut s = self.lock();
        if let Some(hold) = s.holds.get_mut(thread_id)
            && hold.state == HoldState::Pending
            && !lapsed(hold, now)
        {
            hold.state = state;
        }
    }

    /// Replaces the next step's hint (the transcript's is `{"retryAfter": 5}`).
    pub fn set_hint(&self, hint: Value) {
        self.lock().hint = Some(hint);
    }

    /// Keyring's revoke: every token under the grant stops working.
    pub fn revoke(&self, grant_id: &str) {
        for g in self
            .lock()
            .grants
            .iter_mut()
            .filter(|g| g.grant_id == grant_id)
        {
            g.revoked = true;
        }
    }

    /// Whether `token` would be accepted now from `client`.
    pub fn token_works(&self, token: &str, client: &str) -> bool {
        let now = timestamp(self.clock.now());
        self.lock().grants.iter().any(|g| {
            g.tokens.iter().any(|t| t == token)
                && !g.revoked
                && g.client == client
                && g.expires_at > now
        })
    }

    pub fn grants(&self) -> Vec<FakeGrant> {
        self.lock().grants.clone()
    }

    pub fn received(&self) -> Vec<Exchange> {
        self.lock().received.clone()
    }

    // ---- Serving -------------------------------------------------------------------------------------------------

    async fn serve(self, end: MemTransport) {
        loop {
            match end.next(Duration::from_millis(20)).await {
                Ok(None) => {}
                Ok(Some(text)) => {
                    let reply = self.answer(&text).await;
                    if end.send(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    }

    async fn answer(&self, text: &str) -> String {
        let request = TrustTaskDoc::from_json(text).expect("a Trust Task document");
        let verified = document::verify(text, &TrustTaskVmResolver::did_key_only()).await;
        let purpose = request
            .proof
            .as_ref()
            .and_then(|p| p.get("proofPurpose"))
            .and_then(Value::as_str);
        let (reply_text, reply_type, reply_thread) =
            if verified.is_err() || purpose != Some("authentication") {
                let doc = self.envelope(
                &request,
                uris::TRUST_TASK_ERROR,
                json!({ "code": "proofInvalid", "retryable": false, "message": "proof invalid" }),
            );
                let text = serde_json::to_string(&doc).expect("JSON");
                (text, doc.type_uri, doc.thread_id)
            } else {
                let unsigned = self.respond(&request);
                let signed = document::sign(unsigned, &self.key)
                    .await
                    .expect("the fake signs");
                (signed.text, signed.doc.type_uri, signed.doc.thread_id)
            };
        self.lock().received.push(Exchange {
            request_text: text.to_string(),
            request,
            reply_thread_id: reply_thread,
            reply_type,
        });
        reply_text
    }

    fn respond(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        match uris::base(&request.type_uri) {
            uris::GRANTS_REQUEST => self.grant_request(request),
            uris::ENTRIES_QUERY => self.query(request),
            other => panic!("the fake VTA does not serve {other}"),
        }
    }

    fn grant_request(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let now = self.clock.now();
        let thread = request
            .thread_id
            .clone()
            .unwrap_or_else(|| request.id.clone());
        let mut s = self.lock();
        let hold = s
            .holds
            .entry(thread.clone())
            .or_insert(Hold {
                state: HoldState::Pending,
                held_at: now,
                grant_id: None,
            })
            .clone();
        if hold.state == HoldState::Pending && !lapsed(&hold, now) {
            let mut step = self.template(1, uris::TRUST_TASK_NEXT_STEP, 0);
            if let Some(hint) = s.hint.clone() {
                step["payload"]["expects"][0]["hint"] = hint;
            }
            drop(s);
            return self.reply(request, step);
        }
        if hold.state != HoldState::Approved {
            // VTI A9 §14 (declined) and §15 (lapsed): permissionDenied, no grant.
            let section = if hold.state == HoldState::Declined {
                14
            } else {
                15
            };
            drop(s);
            return self.refuse(request, section, None);
        }
        let grant_id = match hold.grant_id.clone() {
            Some(id) => id,
            None => {
                let id = document::new_id().expect("an id");
                if let Some(h) = s.holds.get_mut(&thread) {
                    h.grant_id = Some(id.clone());
                }
                s.grants.push(FakeGrant {
                    grant_id: id.clone(),
                    client: request.issuer.clone().unwrap_or_default(),
                    thread_id: thread.clone(),
                    expires_at: timestamp(now + chrono::Duration::seconds(GRANT_SECONDS)),
                    purposes: access_list(&request.payload, "purposes")
                        .filter_map(|p| p["code"].as_str().map(str::to_string))
                        .collect(),
                    categories: access_list(&request.payload, "categories")
                        .filter_map(|c| c.as_str().map(str::to_string))
                        .collect(),
                    revoked: false,
                    tokens: Vec::new(),
                });
                id
            }
        };
        let grant = s
            .grants
            .iter_mut()
            .find(|g| g.grant_id == grant_id)
            .expect("the grant");
        if grant.revoked {
            // A resubmission on a revoked grant's thread: permissionDenied (§13's second error).
            drop(s);
            return self.refuse(request, 13, Some(1));
        }
        s.tokens_minted += 1;
        let token = format!("hcp_at_fake_{}", s.tokens_minted);
        let grant = s
            .grants
            .iter_mut()
            .find(|g| g.grant_id == grant_id)
            .expect("the grant");
        grant.tokens.push(token.clone());
        let expires_at = grant.expires_at.clone();
        drop(s);
        let mut response = self.template(4, uris::GRANTS_REQUEST_RESPONSE, 0);
        let p = &mut response["payload"];
        p["accessToken"] = json!(token);
        p["tokenExpiresAt"] = json!(expires_at);
        p["grant"]["grantId"] = json!(grant_id);
        p["grant"]["expiresAt"] = json!(expires_at);
        p["grant"]["access"] = request.payload["access"].clone();
        self.reply(request, response)
    }

    fn query(&self, request: &TrustTaskDoc) -> TrustTaskDoc {
        let p = &request.payload;
        let token = p["accessToken"].as_str().unwrap_or_default();
        let now = self.clock.now();
        let s = self.lock();
        let Some(grant) = s
            .grants
            .iter()
            .find(|g| g.tokens.iter().any(|t| t == token))
            .cloned()
        else {
            drop(s);
            return self.refuse(request, 13, Some(0)); // an unknown token: hcp:invalidToken, whoever sends it
        };
        let entries = s.entries.clone();
        drop(s);
        // The VTA's order since VTI #2939: token, grant, binding, then tombstone and expiry, then scope. The
        // binding comes before the token's status, so another VID learns nothing about a token's state.
        if request.issuer.as_deref() != Some(grant.client.as_str()) {
            return self.refuse(request, 6, None);
        }
        if grant.revoked || grant.expires_at <= timestamp(now) {
            return self.refuse(request, 13, Some(0)); // the owner's dead token
        }
        if !grant
            .purposes
            .iter()
            .any(|x| Some(x.as_str()) == p["purpose"].as_str())
        {
            return self.refuse(request, 7, None);
        }
        let mut response = self.template(5, uris::ENTRIES_QUERY_RESPONSE, 0);
        let shape = response["payload"]["entries"][0].clone();
        let use_until = timestamp(
            (now + chrono::Duration::seconds(USE_SECONDS)).min(
                chrono::DateTime::parse_from_rfc3339(&grant.expires_at)
                    .unwrap()
                    .with_timezone(&chrono::Utc),
            ),
        );
        let asked: Vec<String> = match p["categories"].as_array() {
            Some(a) => a
                .iter()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect(),
            None => grant.categories.clone(),
        };
        let cap = p["maxEntries"]
            .as_u64()
            .map_or(DEFAULT_MAX, |m| m as usize)
            .min(CAP);
        let list: Vec<Value> = entries
            .iter()
            .filter(|(_, c)| asked.contains(c))
            .take(cap)
            .enumerate()
            .map(|(i, (text, category))| {
                let mut e = shape.clone();
                e["ref"] = json!(format!("hcp-ref-{}", i + 1));
                e["content"]["value"] = json!(text);
                e["classification"] = json!({ "categories": [category] });
                e["useUntil"] = json!(use_until);
                e
            })
            .collect();
        let payload = &mut response["payload"];
        payload["entries"] = json!(list);
        payload["categoriesSearched"] = json!(asked);
        response["payload"]["retrievalId"] = json!(document::new_id().expect("an id"));
        response["payload"]["respondedAt"] = json!(timestamp(now));
        self.reply(request, response)
    }

    /// The transcript's VTA document of `type_uri` in `section` (the `n`-th; the last when `None`).
    fn template_at(&self, section: u32, type_uri: &str, n: Option<usize>) -> Value {
        let all: Vec<&A9Document> = self
            .golden
            .iter()
            .filter(|d| d.section == section && d.from == "VTA" && d.type_uri == type_uri)
            .collect();
        let found = match n {
            Some(n) => all.get(n),
            None => all.last(),
        };
        found
            .unwrap_or_else(|| panic!("A9 has no VTA {type_uri} in section {section}"))
            .doc
            .clone()
    }

    fn template(&self, section: u32, type_uri: &str, n: usize) -> Value {
        self.template_at(section, type_uri, Some(n))
    }

    /// A refusal copied from the transcript's error in `section`, answering `request`.
    fn refuse(&self, request: &TrustTaskDoc, section: u32, n: Option<usize>) -> TrustTaskDoc {
        let error = self.template_at(section, uris::TRUST_TASK_ERROR, n);
        self.reply(request, error)
    }

    /// A transcript document filled in as the VTA's answer to `request`, unsigned.
    fn reply(&self, request: &TrustTaskDoc, mut template: Value) -> TrustTaskDoc {
        if template["payload"].get("inResponseTo").is_some() {
            template["payload"]["inResponseTo"] =
                json!({ "id": request.id, "typeUri": uris::base(&request.type_uri) });
        }
        let filled = self.fill(&template, request.issuer.as_deref().unwrap_or_default());
        self.envelope(
            request,
            filled["type"].as_str().expect("a type"),
            filled["payload"].clone(),
        )
    }

    /// The VTA's envelope on a reply to `request`: a fresh id, now, from the VTA to the request's issuer, on the
    /// request's thread (its `threadId`, else its `id`).
    fn envelope(&self, request: &TrustTaskDoc, type_uri: &str, payload: Value) -> TrustTaskDoc {
        let thread = request
            .thread_id
            .clone()
            .unwrap_or_else(|| request.id.clone());
        document::unsigned(
            type_uri,
            payload,
            &self.vid,
            request.issuer.as_deref().unwrap_or_default(),
            Some(&thread),
            self.clock.now(),
        )
        .expect("an envelope")
    }

    /// Fills the transcript's placeholders: `<agent>`, `<vta>`, `<time>`, `<hex-N>` and its `urn:uuid:id-N` ids.
    fn fill(&self, value: &Value, agent: &str) -> Value {
        match value {
            Value::String(s) if s.starts_with("urn:uuid:id-") => {
                json!(document::new_id().expect("an id"))
            }
            Value::String(s) => {
                let mut out = s
                    .replace("<agent>", agent)
                    .replace("<vta>", &self.vid)
                    .replace("<time>", &timestamp(self.clock.now()));
                while let Some(at) = out.find("<hex-") {
                    let end = out[at..].find('>').map_or(out.len(), |e| at + e + 1);
                    out.replace_range(at..end, "00112233445566778899aabbccddeeff");
                }
                json!(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(|v| self.fill(v, agent)).collect()),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, v)| (k.clone(), self.fill(v, agent)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
}

/// The members `key` of every access request in a grant request's payload, flattened.
fn access_list<'a>(payload: &'a Value, key: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    payload["access"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(move |a| a[key].as_array().into_iter().flatten())
}

fn lapsed(hold: &Hold, now: chrono::DateTime<chrono::Utc>) -> bool {
    hold.state == HoldState::Pending && now - hold.held_at > chrono::Duration::seconds(HOLD_SECONDS)
}
