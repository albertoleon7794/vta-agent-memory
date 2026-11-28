//! The agent's one mediator session: what arrives for `K_a`, what it sends, and the mediator's refusals.
//!
//! A mediator keeps one live socket per DID, and two sessions for one DID fight over it ("Two live sessions for the
//! same DID fight on the mediator", `vta-sdk` 0.94.0 `src/didcomm_session.rs:36-38`). So exactly one process owns
//! `K_a`'s session (al-5 finding 6, option (a): `serve`). It hands what arrives to the inbox and sends replies; every
//! other process reads the inbox file and never connects. This module is that owner's core, behind a
//! [`MediatorPort`] so it is tested without a mediator; `VtaClient` is the real port, since the same DIDComm client
//! carries the memory calls, and one client is one socket.
//!
//! **What arrives is not trusted here.** `receive_next`'s `from` is the plaintext header and "is **not**
//! authenticated: do not authorise on it" (`didcomm_session.rs:850-855`). The owner only separates the mediator's
//! refusals of this agent's own sends from everything else, and gives everything else to an [`InboundSink`]: the
//! inbox, which verifies each document's own proof before anything reaches the model.
//!
//! **The mediator's refusals of a send** come back as a DIDComm problem report (`e.p.<code>`), threaded by `pthid`
//! to a message id the SDK does not return, so they are classified by their code alone ([`SendRefusal`]):
//! `authorization.send_forwarded` (no self-grant), `authorization.send` (a deny default), and `limits.queue.*` (the
//! recipient's queue is full; the starter mediator refuses the 51st undelivered message, and over a socket there is
//! no `Retry-After`, so [`QUEUE_FULL_WAIT`] is the plan's measured 30 s).

use std::future::Future;
use std::time::Duration;

use serde_json::Value;
use vta_sdk::client::VtaClient;
use vta_sdk::error::VtaError;

/// How long the owner waits for something to arrive before looking at its stop signal again.
pub const POLL_SECS: u64 = 20;

/// How long a send waits after the mediator says the recipient's queue is full, when it gives no `Retry-After` (it
/// never does over a socket). The plan's measurement of the starter mediator: `Retry-After: 30` (§2.4).
pub const QUEUE_FULL_WAIT: Duration = Duration::from_secs(30);

/// The first wait before reconnecting a dead session.
pub const RECONNECT_FIRST: Duration = Duration::from_secs(5);
/// The longest wait between reconnects.
pub const RECONNECT_MAX: Duration = Duration::from_secs(300);
/// A session that stayed up this long was a good one: the next failure starts the waits over.
pub const RECONNECT_STEADY: Duration = Duration::from_secs(300);

/// The wait before the next reconnect, after a session that lasted `lasted` and a previous wait of `previous`:
/// doubled each time, up to [`RECONNECT_MAX`], and back to [`RECONNECT_FIRST`] after a session that held for
/// [`RECONNECT_STEADY`]. This re-opens the socket; it retries no operation (each operation's own retry is the SDK's).
pub fn next_backoff(previous: Duration, lasted: Duration) -> Duration {
    if lasted >= RECONNECT_STEADY {
        RECONNECT_FIRST
    } else {
        (previous * 2).clamp(RECONNECT_FIRST, RECONNECT_MAX)
    }
}

/// The DIDComm problem report's type.
pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// The plugin's own line for a mediator that will not let `K_a` send (plan §3.2, "the self-grant"; §6 lists it
/// among the plugin's English-only terminal messages).
pub const CANNOT_SEND_LINE: &str =
    "Your mediator doesn't let this key send. Its administrator has to allow it.";

/// What the owner needs from a mediator session: the next unsolicited message, and a one-way send.
pub trait MediatorPort {
    /// The next message for this DID, as unpacked JSON, or `None` when nothing arrived within `timeout_secs`.
    fn receive(&self, timeout_secs: u64) -> impl Future<Output = Result<Option<String>, VtaError>>;
    /// Send `body` as `msg_type` to `recipient`, authcrypt-packed and forwarded by the mediator.
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>>;
}

impl MediatorPort for VtaClient {
    fn receive(&self, timeout_secs: u64) -> impl Future<Output = Result<Option<String>, VtaError>> {
        self.receive_next(timeout_secs)
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.send_message(recipient, msg_type, body)
    }
}

/// Which queue the mediator says is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueScope {
    /// Messages from this agent waiting for that one recipient (`limits.queue.peer`).
    Peer,
    /// Everything this agent has waiting (`limits.queue.sender`).
    Sender,
    /// Everything waiting for that recipient (`limits.queue.recipient`).
    Recipient,
}

/// A mediator's refusal of one of this agent's own sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendRefusal {
    /// `authorization.send_forwarded`: a send made without the self-grant, on a mediator that needs one.
    ForwardNotAllowed,
    /// `authorization.send`: the mediator's default is deny.
    SendNotAllowed,
    /// `limits.queue.*`: wait and try again; the send was not taken.
    QueueFull(QueueScope),
}

impl SendRefusal {
    /// What the owner of the terminal is told. Each case in its own words: a full queue is not an access problem.
    pub fn line(&self) -> &'static str {
        match self {
            Self::ForwardNotAllowed | Self::SendNotAllowed => CANNOT_SEND_LINE,
            Self::QueueFull(_) => {
                "Your phone has too many of this agent's messages waiting. The next one goes when it has caught up."
            }
        }
    }

    /// Whether sending again later can work without anyone changing anything.
    pub fn is_temporary(&self) -> bool {
        matches!(self, Self::QueueFull(_))
    }
}

/// A problem report's refusal of a send, by its code, or `None` for anything else (including a problem report about
/// something other than a send, which is the inbox's to log).
pub fn send_refusal(message: &Value) -> Option<SendRefusal> {
    if message.get("type").and_then(Value::as_str) != Some(PROBLEM_REPORT) {
        return None;
    }
    let code = message.pointer("/body/code").and_then(Value::as_str)?;
    // `e.p.<code>`, sometimes with a scope letter other than `p`; the code proper is what follows the second dot.
    let code = code.splitn(3, '.').nth(2).unwrap_or(code);
    match code {
        "authorization.send_forwarded" => Some(SendRefusal::ForwardNotAllowed),
        "authorization.send" => Some(SendRefusal::SendNotAllowed),
        "limits.queue.peer" => Some(SendRefusal::QueueFull(QueueScope::Peer)),
        "limits.queue.sender" => Some(SendRefusal::QueueFull(QueueScope::Sender)),
        "limits.queue.recipient" => Some(SendRefusal::QueueFull(QueueScope::Recipient)),
        _ => None,
    }
}

/// Where the owner hands every message that is not a refusal of its own sends: the inbox, which verifies each
/// document before anything reaches the model.
///
/// Async, because the inbox verifies each document's proof before it keeps anything.
pub trait InboundSink {
    fn accept(&mut self, raw: &str) -> impl Future<Output = ()>;
}

/// Where the owner reports a refusal of one of its sends.
pub trait RefusalSink {
    fn refused(&mut self, refusal: SendRefusal);
}

/// Why the owner stopped.
#[derive(Debug)]
pub enum Stopped {
    /// Asked to stop.
    Asked,
    /// The mediator session failed; the caller reconnects (with its own backoff) or reports the agent offline.
    Session(VtaError),
}

/// The owner's loop: receive until `stop` says so, sorting refusals of this agent's sends from everything else.
/// Message by message, in order; a message that is not JSON is still handed on (the inbox refuses it and says so).
pub async fn run_owner<P: MediatorPort>(
    port: &P,
    inbox: &mut impl InboundSink,
    refusals: &mut impl RefusalSink,
    mut stop: impl FnMut() -> bool,
) -> Stopped {
    loop {
        if stop() {
            return Stopped::Asked;
        }
        match port.receive(POLL_SECS).await {
            Ok(Some(raw)) => match serde_json::from_str::<Value>(&raw)
                .ok()
                .as_ref()
                .and_then(send_refusal)
            {
                Some(refusal) => refusals.refused(refusal),
                None => inbox.accept(&raw).await,
            },
            Ok(None) => {}
            Err(e) => return Stopped::Session(e),
        }
    }
}

/// Why a send did not go.
#[derive(Debug)]
pub enum SendError {
    /// The mediator has refused this agent's sends, and nothing here changes that: [`CANNOT_SEND_LINE`].
    Refused(SendRefusal),
    /// The recipient's queue was full: wait until then.
    WaitUntil(std::time::Instant),
    /// The frame did not go out at all.
    Transport(VtaError),
}

/// The send side. It remembers the mediator's last word about this agent's sends, as the owner reports it, so a
/// send after a lasting refusal is not made at all, and one inside a full queue's wait is held, not retried at once.
#[derive(Debug, Default)]
pub struct Outbox {
    refused: Option<SendRefusal>,
    wait_until: Option<std::time::Instant>,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// The owner's report of a refusal.
    pub fn note(&mut self, refusal: SendRefusal, now: std::time::Instant) {
        if refusal.is_temporary() {
            self.wait_until = Some(now + QUEUE_FULL_WAIT);
        } else {
            self.refused = Some(refusal);
        }
    }

    /// The self-grant was made again (a new session, or the owner fixed the mediator): sends may go.
    pub fn clear(&mut self) {
        self.refused = None;
        self.wait_until = None;
    }

    /// Send once, unless the mediator has already said no or asked to wait. Never retried here: the caller decides.
    pub async fn send<P: MediatorPort>(
        &self,
        port: &P,
        recipient: &str,
        msg_type: &str,
        body: Value,
        now: std::time::Instant,
    ) -> Result<(), SendError> {
        if let Some(refusal) = &self.refused {
            return Err(SendError::Refused(refusal.clone()));
        }
        if let Some(until) = self.wait_until.filter(|until| now < *until) {
            return Err(SendError::WaitUntil(until));
        }
        port.send(recipient, msg_type, body)
            .await
            .map_err(SendError::Transport)
    }
}
