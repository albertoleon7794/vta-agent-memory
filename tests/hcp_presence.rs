//! The agent stays reachable by the secure channel while it serves: it sends the VTA a plain liveness ping every so
//! often while it holds a grant, and again at once when its connection was rebuilt. Nothing is sent while no grant
//! is held. In process, against the fake VTA over `MemTransport` (the ping interval is shortened for the tests).

#![cfg(feature = "hcp")]

#[path = "support/vta_a9.rs"]
mod vta_a9;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use vta_agent_memory::cli_hcp::{self, Paired, Qr, owner};
use vta_agent_memory::connect::hcp::events::HcpPaths;
use vta_agent_memory::hcp::agent::{Agent, AgentConfig, PRESENCE_EVERY};
use vta_agent_memory::hcp::clock::ManualClock;
use vta_agent_memory::hcp::transport::{HcpTransport, MemTransport, RequestError, TransportError};
use vta_agent_memory::hcp::wire::GrantRequest;
use vta_sdk::did_key::generate_did_key;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use vta_a9::{FakeVta, a9_ask};

const EVERY: Duration = Duration::from_millis(300);

/// A `MemTransport` whose connection number a test can change, as a rebuilt TSP session does.
struct Rebuildable {
    inner: MemTransport,
    session: AtomicU64,
}

impl HcpTransport for Rebuildable {
    async fn send(&self, doc: &[u8]) -> Result<(), TransportError> {
        self.inner.send(doc).await
    }
    async fn request(&self, doc: &[u8], timeout: Duration) -> Result<String, RequestError> {
        self.inner.request(doc, timeout).await
    }
    async fn next(&self, timeout: Duration) -> Result<Option<String>, TransportError> {
        self.inner.next(timeout).await
    }
    async fn session(&self) -> u64 {
        self.session.load(Ordering::SeqCst)
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    paths: HcpPaths,
    vta: FakeVta,
    transport: Arc<Rebuildable>,
    agent: Arc<Agent<Rebuildable>>,
}

fn setup(every: Duration) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let paths = HcpPaths::beside(&dir.path().join("config.json"));
    let at: DateTime<Utc> = DateTime::parse_from_rfc3339("2026-11-30T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let clock = ManualClock::at(at);
    let (vta, end) = FakeVta::start(clock.clone());
    let (did, private_key, _) = generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, private_key).unwrap();
    let transport = Arc::new(Rebuildable {
        inner: end,
        session: AtomicU64::new(1),
    });
    let (agent, _revoked) = owner::build_agent_with(
        key,
        vta.vid.clone(),
        transport.clone(),
        TrustTaskVmResolver::did_key_only(),
        &paths,
        Arc::new(clock),
        AgentConfig::default(),
    );
    let serving = agent.clone();
    tokio::spawn(async move {
        serving
            .serve_with_presence(Duration::from_millis(20), every)
            .await
    });
    Setup {
        _dir: dir,
        paths,
        vta,
        transport,
        agent,
    }
}

async fn pair(s: &Setup) {
    let ask: GrantRequest = serde_json::from_value(a9_ask()).unwrap();
    let vta = s.vta.clone();
    let paired = cli_hcp::pair(
        &s.agent,
        &ask,
        Qr::None,
        &mut Vec::new(),
        &s.paths,
        &mut |h| {
            if h.attempt == 1 {
                vta.approve(&h.thread_id)
            }
        },
    )
    .await
    .unwrap();
    assert!(matches!(paired, Paired::Granted { .. }));
}

#[test]
fn the_default_interval_is_inside_the_vtas_window_of_300_seconds() {
    assert!(PRESENCE_EVERY <= Duration::from_secs(240));
}

#[tokio::test]
async fn a_ping_goes_to_the_vta_every_interval_while_a_grant_is_held() {
    let s = setup(EVERY);
    pair(&s).await;
    let held_at = tokio::time::Instant::now();
    tokio::time::sleep(EVERY * 3 + EVERY / 2).await;
    let pings = s.vta.pings();
    assert!(
        pings.len() >= 2,
        "expected repeated pings, got {}",
        pings.len()
    );
    assert!(
        pings[0].duration_since(held_at) <= EVERY + Duration::from_millis(150),
        "the first ping came late"
    );
    for w in pings.windows(2) {
        assert!(
            w[1].duration_since(w[0]) <= EVERY + Duration::from_millis(150),
            "two pings were further apart than the interval"
        );
    }
    // Routine pings are not events, and not answers the model could see.
    let events = std::fs::read_to_string(&s.paths.events).unwrap_or_default();
    assert!(!events.contains("ping"));
}

#[tokio::test]
async fn a_rebuilt_connection_is_pinged_at_once() {
    // A long interval, so a ping inside the short window after the rebuild is the rebuild's, not the timer's.
    let s = setup(Duration::from_secs(2));
    pair(&s).await;
    let first = tokio::time::timeout(Duration::from_secs(5), async {
        while s.vta.pings().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(first.is_ok(), "no first ping");
    let before = s.vta.pings().len();
    s.transport.session.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        s.vta.pings().len() > before,
        "no ping followed the rebuild within a fraction of the interval"
    );
}

#[tokio::test]
async fn nothing_is_pinged_while_no_grant_is_held() {
    let s = setup(EVERY);
    tokio::time::sleep(EVERY * 3).await;
    s.transport.session.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(EVERY * 2).await;
    assert!(s.vta.pings().is_empty());
}
