//! The site's side of the one-scan start (hcp/grants/fetch-request 0.1 and hcp/grants/issued 0.1, VTI #3030): the
//! agent shows a code naming itself and a one-time `requestId`; the person scans it with Keyring, which asks their VTA
//! to fetch the agent's signed grant request; the VTA asks the agent for it (**leg B**); once the person approves,
//! the VTA pushes the grant to the agent, and the agent acknowledges it.
//!
//! - [`read_leg_b`] checks one document that arrived before the VTA was known: an `hcp/grants/fetch-request` from
//!   the VTA, addressed to this agent, proven by its issuer, carrying exactly `{ requestId }`. It says whether to hand
//!   the request over, to refuse (`permissionDenied` for another `requestId`, with one fixed message;
//!   `malformedRequest` for another payload), or to ignore it (anything not provably a fetch for this agent: there is
//!   no one to answer). Whether the code has expired, and whether it was already handed over, is the caller's.
//! - [`Agent::hand_over`] answers leg B: the grant request opened on a thread ([`Agent::open_grant`]), signed by this
//!   agent and addressed to the VTA that asked, inside a signed `…/fetch-request/0.1#response` `{ request }` on leg
//!   B's thread. The thread is marked as awaiting a push.
//! - [`Agent::on_issued_push`] handles the push (`hcp/grants/issued/0.1`) as the spec's Authorization says: from the
//!   provider, proven, addressed to this agent; the carried response checked exactly as a reply to the request on its
//!   thread would be ([`super::reply::ReplyChecker`]), then taken into use as that reply would be
//!   ([`super::grant`]: same wallet, same [`super::grant::Granted`]). It acknowledges with `{ grantId }` on the push's
//!   thread every time, a repeat included; a push answering no request of this agent's is refused
//!   `hcp/grants/issued:unknownRequest`, and its token is never stored.
//! - [`Agent::await_pushed_grant`] waits for that push, as [`Agent::hold_through`] waits through a hold.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use super::agent::{Agent, AgentError};
use super::correlate::Received;
use super::document::{self, DocumentError, Signed, verify_value};
use super::grant::GrantOutcome;
use super::notice::{NoticeError, NoticeHandled};
use super::reply::{PROOF_PURPOSE, ReplyError};
use super::transport::HcpTransport;
use super::uris;
use super::wire::TrustTaskDoc;

/// The one message a refused leg B carries, whatever the cause: no request under that id, or one already handed
/// over (the spec's Errors: "with one fixed `message`").
pub const NOT_HANDED_OVER: &str = "No request is offered under that id.";

/// How old a leg B may be when it arrives. The VTA waits 30 s for the answer; a fetch older than this is not
/// answered. **Assumption:** five minutes, the VTA's own acceptance window for a request.
pub const LEG_B_MAX_AGE: Duration = Duration::from_secs(300);

/// A fetch for this agent's code, from the VTA that will hold its request.
#[derive(Debug, Clone, PartialEq)]
pub struct LegB {
    /// The fetch as received.
    pub doc: TrustTaskDoc,
    /// The VTA that asked (leg B's proven issuer): the request is addressed to it, and only it.
    pub vta_did: String,
}

/// What to do with one document that arrived for the code.
#[derive(Debug, Clone, PartialEq)]
pub enum LegBRead {
    /// A fetch for the code: hand the request over.
    Fetch(Box<LegB>),
    /// A fetch from a proven VTA that is not handed over: answer it with this `trust-task-error` code and message.
    Refuse {
        leg_b: Box<LegB>,
        code: &'static str,
        message: &'static str,
    },
    /// Not provably a fetch for this agent: dropped, unanswered. The reason is for the log.
    Ignore(&'static str),
}

/// Checks `text`, one document that arrived for the code naming `site_did` and `request_id`, at `now`.
///
/// A fetch is `hcp/grants/fetch-request/0.1` (bare or `#request`), addressed to `site_did`, from a DID whose
/// `authentication` proof over the document as received verifies, issued no later than `now` + `skew` and no
/// earlier than [`LEG_B_MAX_AGE`] before `now`. Its payload must be exactly `{ requestId }` (leg B never names the
/// site): another shape is refused `malformedRequest`, another `requestId` `permissionDenied`.
pub async fn read_leg_b(
    text: &str,
    site_did: &str,
    request_id: &str,
    now: DateTime<Utc>,
    skew: Duration,
    resolver: &TrustTaskVmResolver,
) -> LegBRead {
    let Ok(received) = Received::parse(text.to_string()) else {
        return LegBRead::Ignore("not a Trust Task document");
    };
    let doc = received.doc;
    if uris::base(&doc.type_uri) != uris::GRANTS_FETCH_REQUEST || uris::is_response(&doc.type_uri) {
        return LegBRead::Ignore("not a fetch");
    }
    if doc.recipient.as_deref() != Some(site_did) {
        return LegBRead::Ignore("not addressed to this agent");
    }
    let Some(vta_did) = doc.issuer.clone().filter(|i| i.starts_with("did:")) else {
        return LegBRead::Ignore("no issuer");
    };
    let purpose = doc
        .proof
        .as_ref()
        .and_then(|p| p.get("proofPurpose"))
        .and_then(Value::as_str);
    if purpose != Some(PROOF_PURPOSE) {
        return LegBRead::Ignore("not an authentication proof");
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return LegBRead::Ignore("not JSON");
    };
    if verify_value(&value, resolver).await.is_err() {
        return LegBRead::Ignore("the proof does not verify as the issuer's");
    }
    let Some(issued_at) = doc
        .issued_at
        .as_deref()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
    else {
        return LegBRead::Ignore("no issuedAt");
    };
    let skew = chrono::Duration::from_std(skew).unwrap_or(chrono::Duration::MAX);
    let max_age = chrono::Duration::from_std(LEG_B_MAX_AGE).unwrap_or(chrono::Duration::MAX);
    if issued_at > now + skew || issued_at < now - max_age - skew {
        return LegBRead::Ignore("issued outside the window");
    }
    let leg_b = LegB { doc, vta_did };
    let asked = leg_b
        .doc
        .payload
        .as_object()
        .filter(|p| p.len() == 1)
        .and_then(|p| p.get("requestId"))
        .and_then(Value::as_str);
    match asked {
        None => LegBRead::Refuse {
            leg_b: Box::new(leg_b),
            code: "malformedRequest",
            message: "The payload is not { requestId }.",
        },
        Some(id) if id != request_id => LegBRead::Refuse {
            leg_b: Box::new(leg_b),
            code: "permissionDenied",
            message: NOT_HANDED_OVER,
        },
        Some(_) => LegBRead::Fetch(Box::new(leg_b)),
    }
}

/// The refusal of `leg_b`: a `trust-task-error` of `code` on its thread, to the VTA that asked, signed by `key` (the
/// agent's), unsigned for a pipeline code as the receiving pipeline sends those.
pub async fn refusal(
    leg_b: &LegB,
    key: &HolderKey,
    code: &str,
    message: &str,
    now: DateTime<Utc>,
) -> Result<String, DocumentError> {
    let payload = json!({
        "code": code,
        "message": message,
        "retryable": false,
        "inResponseTo": { "id": leg_b.doc.id, "typeUri": uris::base(&leg_b.doc.type_uri) },
    });
    let doc = document::unsigned(
        uris::TRUST_TASK_ERROR,
        payload,
        key.holder_did(),
        &leg_b.vta_did,
        Some(document::thread_of(&leg_b.doc)),
        now,
    )?;
    if super::reply::PIPELINE_CODES.contains(&code) {
        return serde_json::to_string(&doc).map_err(|e| DocumentError::Malformed(e.to_string()));
    }
    Ok(document::sign(doc, key).await?.text)
}

impl<T: HcpTransport> Agent<T> {
    /// Answers `leg_b` with the grant request opened on `thread_id` ([`Agent::open_grant`]): the request signed by
    /// this agent for the provider (leg B's issuer, which must be this agent's provider), inside this agent's signed
    /// `…/fetch-request/0.1#response` on leg B's thread, sent to the provider. From then on the thread awaits the
    /// grant's push ([`Agent::await_pushed_grant`]). Returns the answer as sent.
    pub async fn hand_over(&self, leg_b: &LegB, thread_id: &str) -> Result<Signed, AgentError> {
        if leg_b.vta_did != self.provider() {
            return Err(AgentError::Protocol(
                "the fetch is from another VTA than this agent's".to_string(),
            ));
        }
        let payload = Self::lock(&self.grant_threads)
            .get(thread_id)
            .map(|(payload, _)| payload.clone())
            .ok_or_else(|| AgentError::UnknownThread(thread_id.to_string()))?;
        let now = self.clock.now();
        let request = document::unsigned(
            uris::GRANTS_REQUEST,
            payload,
            self.vid(),
            self.provider(),
            Some(thread_id),
            now,
        )?;
        let request = document::sign(request, &self.key).await?;
        let request: Value = serde_json::from_str(&request.text)
            .map_err(|e| AgentError::Document(DocumentError::Malformed(e.to_string())))?;
        let answer = document::unsigned(
            uris::GRANTS_FETCH_REQUEST_RESPONSE,
            json!({ "request": request }),
            self.vid(),
            self.provider(),
            Some(document::thread_of(&leg_b.doc)),
            now,
        )?;
        let answer = document::sign(answer, &self.key).await?;
        Self::lock(&self.awaiting_push).insert(thread_id.to_string());
        self.transport
            .send(answer.text.as_bytes())
            .await
            .map_err(|e| {
                AgentError::Exchange(super::correlate::ExchangeError::Gone(e.to_string()))
            })?;
        Ok(answer)
    }

    /// Waits for the grant of the request handed over on `thread_id` to be pushed and taken into use
    /// ([`Agent::on_issued_push`], run by [`Agent::serve`]), at most `limit` by the agent's clock, looking every
    /// `poll`. Ends with the grant, or [`GrantOutcome::Held`] once `limit` has passed: a decline or a hold that
    /// lapsed pushes nothing, so it ends the same way.
    pub async fn await_pushed_grant(
        &self,
        thread_id: &str,
        limit: Duration,
        poll: Duration,
    ) -> GrantOutcome {
        let started = self.clock.now();
        let limit = chrono::Duration::from_std(limit).unwrap_or(chrono::Duration::MAX);
        let mut pushed = self.pushed.subscribe();
        loop {
            if let Some(g) = pushed.borrow_and_update().get(thread_id) {
                return GrantOutcome::Granted(g.clone());
            }
            if self.clock.now() - started >= limit {
                return GrantOutcome::Held {
                    thread_id: thread_id.to_string(),
                    retry_after: 0,
                };
            }
            tokio::select! {
                _ = pushed.changed() => {}
                // A test's manual clock returns at once: the short real wait lets a push in flight arrive.
                () = async {
                    self.clock.sleep(poll).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                } => {}
            }
        }
    }

    /// Handles an `hcp/grants/issued/0.1` push (see the module docs).
    pub(crate) async fn on_issued_push(
        &self,
        push: &Received,
    ) -> Result<NoticeHandled, NoticeError> {
        let doc = &push.doc;
        if doc.recipient.as_deref() != Some(self.vid()) {
            return Err(NoticeError::NotForThisAgent {
                recipient: doc.recipient.clone(),
            });
        }
        let purpose = doc
            .proof
            .as_ref()
            .and_then(|p| p.get("proofPurpose"))
            .and_then(Value::as_str);
        if purpose != Some(PROOF_PURPOSE) {
            return self
                .refuse(
                    doc,
                    "permissionDenied",
                    "The proof is missing or is not an authentication proof.",
                )
                .await;
        }
        if doc.issuer.as_deref() != Some(self.provider()) {
            return self
                .refuse(doc, "permissionDenied", "The request is not authorized.")
                .await;
        }
        let verified = match serde_json::from_str::<Value>(&push.text) {
            Ok(value) => verify_value(&value, self.checker.resolver()).await.is_ok(),
            Err(_) => false,
        };
        if !verified {
            return self
                .refuse(doc, "permissionDenied", "The proof does not verify.")
                .await;
        }
        let now = self.clock.now();
        let issued_at = doc
            .issued_at
            .as_deref()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .ok_or(NoticeError::NoIssuedAt)?;
        let skew =
            chrono::Duration::from_std(self.config.clock_skew).unwrap_or(chrono::Duration::MAX);
        if issued_at.with_timezone(&Utc) > now + skew {
            return Err(NoticeError::FromTheFuture);
        }
        let carried = doc
            .payload
            .as_object()
            .filter(|p| p.len() == 1)
            .and_then(|p| p.get("response"))
            .filter(|r| r.is_object())
            .and_then(|r| serde_json::to_string(r).ok())
            .and_then(|text| Received::parse(text).ok());
        let Some(response) = carried else {
            return self
                .refuse(doc, "malformedRequest", "The payload is not { response }.")
                .await;
        };
        let Some(thread) = response.doc.thread_id.clone() else {
            return self.unknown_request(doc).await;
        };
        if !Self::lock(&self.awaiting_push).contains(&thread) {
            return self.unknown_request(doc).await;
        }
        if response.doc.type_uri != uris::GRANTS_REQUEST_RESPONSE {
            return self.unknown_request(doc).await;
        }
        // The carried response must not predate the request handed over on its thread.
        let handed_over = Self::lock(&self.grant_threads)
            .get(&thread)
            .map(|(_, opened)| *opened);
        let granted = match self
            .checker
            .check(&response, &thread, handed_over, now)
            .await
        {
            Ok(()) => match self.grant_outcome(&thread, &response.doc) {
                Ok(GrantOutcome::Granted(g)) => Some((g, true)),
                _ => None,
            },
            // The same push again (a lost acknowledgement): acknowledged again, nothing more.
            Err(ReplyError::Replayed { .. }) => self
                .pushed
                .borrow()
                .get(&thread)
                .cloned()
                .map(|g| (g, false)),
            Err(_) => None,
        };
        let Some((granted, first)) = granted else {
            return self.unknown_request(doc).await;
        };
        let grant_id = granted.grant_id.clone();
        // Recorded before the acknowledgement goes out: the grant is already in the wallet, so a failed
        // acknowledgement must not strand it. The VTA's re-push is then recognised and acknowledged again.
        if first {
            self.pushed.send_modify(|m| {
                m.insert(thread, granted);
            });
        }
        let acknowledged = self
            .answer(
                doc,
                uris::GRANTS_ISSUED_RESPONSE,
                json!({ "grantId": grant_id }),
                true,
            )
            .await?;
        Ok(NoticeHandled::Issued {
            grant_id,
            first,
            acknowledged,
        })
    }

    async fn unknown_request(&self, doc: &TrustTaskDoc) -> Result<NoticeHandled, NoticeError> {
        self.refuse(
            doc,
            uris::ISSUED_UNKNOWN_REQUEST,
            "The pushed grant answers no request of this client's that awaits it.",
        )
        .await
    }
}
