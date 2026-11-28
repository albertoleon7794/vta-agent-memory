//! The owner of the agent's one mediator session: refusals of its own sends are told apart from everything else and
//! never reach the inbox; everything else is handed on, in order; a lasting refusal stops further sends, and a full
//! queue holds them for the plan's 30 s rather than retrying at once.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vta_agent_memory::connect::mediator::{
    CANNOT_SEND_LINE, InboundSink, MediatorPort, Outbox, PROBLEM_REPORT, QUEUE_FULL_WAIT,
    QueueScope, RefusalSink, SendError, SendRefusal, Stopped, run_owner, send_refusal,
};
use vta_sdk::error::VtaError;

enum Next {
    Message(String),
    Nothing,
    Fail,
}

#[derive(Default)]
struct FakePort {
    script: RefCell<VecDeque<Next>>,
    sent: RefCell<Vec<(String, String, Value)>>,
    send_fails: RefCell<bool>,
}

impl FakePort {
    fn with(script: Vec<Next>) -> Self {
        Self {
            script: RefCell::new(script.into()),
            ..Self::default()
        }
    }
}

impl MediatorPort for FakePort {
    fn receive(
        &self,
        _timeout_secs: u64,
    ) -> impl Future<Output = Result<Option<String>, VtaError>> {
        let next = self.script.borrow_mut().pop_front();
        async move {
            match next {
                Some(Next::Message(m)) => Ok(Some(m)),
                Some(Next::Nothing) | None => Ok(None),
                Some(Next::Fail) => Err(VtaError::DidcommTransport("socket closed".into())),
            }
        }
    }
    fn send(
        &self,
        recipient: &str,
        msg_type: &str,
        body: Value,
    ) -> impl Future<Output = Result<(), VtaError>> {
        self.sent
            .borrow_mut()
            .push((recipient.into(), msg_type.into(), body));
        let fail = *self.send_fails.borrow();
        async move {
            if fail {
                Err(VtaError::DidcommTransport("failed to send message".into()))
            } else {
                Ok(())
            }
        }
    }
}

#[derive(Default)]
struct Inbox(Vec<String>);
impl InboundSink for Inbox {
    fn accept(&mut self, raw: &str) -> impl Future<Output = ()> {
        self.0.push(raw.into());
        async {}
    }
}

#[derive(Default)]
struct Refusals(Vec<SendRefusal>);
impl RefusalSink for Refusals {
    fn refused(&mut self, refusal: SendRefusal) {
        self.0.push(refusal);
    }
}

fn problem(code: &str) -> String {
    json!({ "id": "p1", "type": PROBLEM_REPORT, "pthid": "m1", "body": { "code": code, "comment": "refused" } })
        .to_string()
}

fn chat(text: &str) -> String {
    json!({ "id": "c1", "type": "https://trusttasks.org/didcomm/trust-task", "from": "did:key:zChat",
            "body": { "type": "keyring/chat/1.0", "payload": { "text": text } } })
    .to_string()
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

// --- the refusals, by code ----------------------------------------------------------------------------------------

#[test]
fn a_problem_report_is_classified_by_its_code() {
    let cases = [
        (
            "e.p.authorization.send_forwarded",
            Some(SendRefusal::ForwardNotAllowed),
        ),
        ("e.p.authorization.send", Some(SendRefusal::SendNotAllowed)),
        (
            "e.p.limits.queue.peer",
            Some(SendRefusal::QueueFull(QueueScope::Peer)),
        ),
        (
            "e.p.limits.queue.sender",
            Some(SendRefusal::QueueFull(QueueScope::Sender)),
        ),
        (
            "e.p.limits.queue.recipient",
            Some(SendRefusal::QueueFull(QueueScope::Recipient)),
        ),
        // Controls: a problem report about something else is not a refusal of a send.
        ("e.p.authorization.authentication_required", None),
        ("e.p.message.header.ephemeral.invalid", None),
    ];
    for (code, want) in cases {
        let m: Value = serde_json::from_str(&problem(code)).unwrap();
        assert_eq!(send_refusal(&m), want, "{code}");
    }
    // Control: the same code in a message that is not a problem report is not a refusal.
    let not_a_report =
        json!({ "type": "keyring/chat/1.0", "body": { "code": "e.p.authorization.send" } });
    assert_eq!(send_refusal(&not_a_report), None);
}

#[test]
fn the_cannot_send_line_is_the_plans_and_a_full_queue_is_worded_as_a_wait() {
    assert_eq!(
        CANNOT_SEND_LINE,
        "Your mediator doesn't let this key send. Its administrator has to allow it."
    );
    assert_eq!(SendRefusal::ForwardNotAllowed.line(), CANNOT_SEND_LINE);
    assert_eq!(SendRefusal::SendNotAllowed.line(), CANNOT_SEND_LINE);
    let wait = SendRefusal::QueueFull(QueueScope::Peer).line();
    assert_ne!(wait, CANNOT_SEND_LINE);
    assert!(!wait.contains("administrator"), "{wait}");
}

// --- the owner's loop -----------------------------------------------------------------------------------------------

#[test]
fn the_owner_hands_messages_to_the_inbox_in_order_and_refusals_to_their_sink() {
    let port = FakePort::with(vec![
        Next::Message(chat("one")),
        Next::Nothing,
        Next::Message(problem("e.p.authorization.send_forwarded")),
        Next::Message("not json".into()),
        Next::Message(chat("two")),
    ]);
    let (mut inbox, mut refusals) = (Inbox::default(), Refusals::default());
    let polls = RefCell::new(0);
    let stopped = block_on(run_owner(&port, &mut inbox, &mut refusals, || {
        *polls.borrow_mut() += 1;
        *polls.borrow() > 5
    }));
    assert!(matches!(stopped, Stopped::Asked));
    assert_eq!(
        inbox.0,
        vec![chat("one"), "not json".to_string(), chat("two")]
    );
    assert_eq!(refusals.0, vec![SendRefusal::ForwardNotAllowed]);
}

#[test]
fn a_failed_session_ends_the_owner_so_its_caller_reconnects() {
    let port = FakePort::with(vec![
        Next::Message(chat("one")),
        Next::Fail,
        Next::Message(chat("never")),
    ]);
    let (mut inbox, mut refusals) = (Inbox::default(), Refusals::default());
    let stopped = block_on(run_owner(&port, &mut inbox, &mut refusals, || false));
    assert!(matches!(stopped, Stopped::Session(_)));
    assert_eq!(
        inbox.0,
        vec![chat("one")],
        "nothing after the failure is taken"
    );
}

// --- the outbox -----------------------------------------------------------------------------------------------------

#[test]
fn after_a_lasting_refusal_no_send_is_made_until_cleared() {
    let port = FakePort::default();
    let mut outbox = Outbox::new();
    let now = Instant::now();
    block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now)).unwrap();
    outbox.note(SendRefusal::ForwardNotAllowed, now);
    let refused = block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now));
    assert!(matches!(
        refused,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
    assert_eq!(port.sent.borrow().len(), 1, "the refused send was not made");
    // Control: once cleared (a new self-grant), sends go again.
    outbox.clear();
    block_on(outbox.send(&port, "did:key:zChat", "keyring/chat/1.0", json!({}), now)).unwrap();
    assert_eq!(port.sent.borrow().len(), 2);
}

#[test]
fn a_full_queue_holds_sends_for_thirty_seconds_then_lets_them_go() {
    let port = FakePort::default();
    let mut outbox = Outbox::new();
    let t0 = Instant::now();
    outbox.note(SendRefusal::QueueFull(QueueScope::Peer), t0);
    assert_eq!(QUEUE_FULL_WAIT, Duration::from_secs(30));
    let held = block_on(outbox.send(
        &port,
        "did:key:zChat",
        "t",
        json!({}),
        t0 + Duration::from_secs(29),
    ));
    assert!(matches!(held, Err(SendError::WaitUntil(_))));
    assert!(port.sent.borrow().is_empty());
    block_on(outbox.send(
        &port,
        "did:key:zChat",
        "t",
        json!({}),
        t0 + Duration::from_secs(30),
    ))
    .unwrap();
    assert_eq!(port.sent.borrow().len(), 1);
}

#[test]
fn a_frame_that_did_not_go_out_is_a_transport_error_and_not_a_refusal() {
    let port = FakePort::default();
    *port.send_fails.borrow_mut() = true;
    let outbox = Outbox::new();
    let got = block_on(outbox.send(&port, "did:key:zChat", "t", json!({}), Instant::now()));
    assert!(matches!(got, Err(SendError::Transport(_))));
}

#[test]
fn reconnect_waits_double_up_to_five_minutes_and_start_over_after_a_steady_session() {
    use vta_agent_memory::connect::mediator::{RECONNECT_FIRST, RECONNECT_MAX, next_backoff};
    let quick = Duration::from_secs(1);
    let mut wait = RECONNECT_FIRST;
    let mut seen = vec![];
    for _ in 0..8 {
        wait = next_backoff(wait, quick);
        seen.push(wait.as_secs());
    }
    assert_eq!(seen, vec![10, 20, 40, 80, 160, 300, 300, 300]);
    assert_eq!(
        next_backoff(RECONNECT_MAX, Duration::from_secs(300)),
        RECONNECT_FIRST,
        "a steady session starts over"
    );
    // Control: just short of steady keeps growing.
    assert_eq!(
        next_backoff(Duration::from_secs(40), Duration::from_secs(299)),
        Duration::from_secs(80)
    );
}
