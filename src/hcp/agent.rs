//! The agent: one HCP identity talking to one provider (the person's VTA) over one transport.
//!
//! It holds what every exchange needs — the agent's signing key, the provider's DID, the transport and the
//! [`Correlator`] over it, the clock, and the [`ReplyChecker`] — and the state the protocol keeps between exchanges:
//! each grant request's payload by thread (a resubmission must carry the same payload), and the grants a revocation
//! notice has named, and the [`Wallet`] of grants and tokens. The operations live beside it: [`super::grant`],
//! [`super::query`], [`super::notice`].
//!
//! Something must run [`Agent::serve`] (or [`Agent::pump`]) while the agent exchanges documents: it reads the
//! transport, hands each reply to the request waiting for it, and (`serve`) handles each notice.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde_json::Value;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use super::clock::Clock;
use super::correlate::{self, Correlator, ExchangeError, Received};
use super::document::{self, DocumentError};
use super::notice::{MemNoticeLog, NoticeLog, OnConsentGranted, OnRevoked, SeenConsents};
use super::reply::{DEFAULT_CLOCK_SKEW, ReplyChecker, ReplyError};
use super::transport::{HcpTransport, TransportError};
use super::wallet::{GrantView, Wallet};

/// How long the agent waits, and how much clock difference it allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentConfig {
    /// How long one request waits for its reply.
    pub reply_timeout: Duration,
    /// How long a held grant request is waited through, resubmitting, before the agent gives up and reports it
    /// still held (600 s, as the TS client). A `retryAfter` reaching past it is waited only until then.
    pub max_hold: Duration,
    /// The allowance on a reply's `issuedAt` (60 s).
    pub clock_skew: Duration,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            reply_timeout: Duration::from_secs(30),
            max_hold: Duration::from_secs(600),
            clock_skew: DEFAULT_CLOCK_SKEW,
        }
    }
}

/// Why an operation failed. A refusal by the provider is not an error: it is an outcome of the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Building or signing our document failed.
    Document(DocumentError),
    /// No reply: the transport is gone, the wait timed out, or the thread is busy.
    Exchange(ExchangeError),
    /// The reply failed its checks and was not used.
    Reply(ReplyError),
    /// The reply passed its checks but is not one this agent can act on.
    Protocol(String),
    /// A grant request asked for a persistent grant, which this agent never does (agent-connect plan D42).
    PersistentGrant,
    /// No grant request was opened on this thread.
    UnknownThread(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::Document(e) => e.fmt(f),
            AgentError::Exchange(e) => e.fmt(f),
            AgentError::Reply(e) => e.fmt(f),
            AgentError::Protocol(why) => {
                write!(f, "the provider's reply cannot be followed: {why}")
            }
            AgentError::PersistentGrant => {
                write!(f, "this agent never asks for a persistent grant")
            }
            AgentError::UnknownThread(t) => write!(f, "no grant request on thread {t}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<DocumentError> for AgentError {
    fn from(e: DocumentError) -> Self {
        AgentError::Document(e)
    }
}

impl From<ExchangeError> for AgentError {
    fn from(e: ExchangeError) -> Self {
        AgentError::Exchange(e)
    }
}

impl From<ReplyError> for AgentError {
    fn from(e: ReplyError) -> Self {
        AgentError::Reply(e)
    }
}

/// One HCP identity and its provider. See the module docs.
pub struct Agent<T> {
    pub(crate) key: HolderKey,
    pub(crate) transport: Arc<T>,
    pub(crate) correlator: Correlator,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) checker: ReplyChecker,
    pub(crate) config: AgentConfig,
    /// Each grant request's payload, by thread: a resubmission sends it again, unchanged.
    pub(crate) grant_threads: Mutex<HashMap<String, Value>>,
    /// Every grant a revocation notice named, for the agent's life: an answer under one is refused here.
    pub(crate) revoked_grants: Mutex<HashSet<String>>,
    /// The grants held, their tokens and the copies disclosed under them. In memory only.
    pub(crate) wallet: Mutex<Wallet>,
    /// The revocation notices processed (in memory unless [`Agent::with_notice_log`] gave another).
    pub(crate) notice_log: Arc<dyn NoticeLog>,
    pub(crate) on_revoked: Option<OnRevoked>,
    pub(crate) on_consent_granted: Option<OnConsentGranted>,
    pub(crate) seen_consents: Mutex<SeenConsents>,
}

impl<T> fmt::Debug for Agent<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Agent")
            .field("vid", &self.vid())
            .field("provider", &self.provider())
            .finish_non_exhaustive()
    }
}

impl<T: HcpTransport> Agent<T> {
    /// An agent signing with `key`, talking to `provider` over `transport`, verifying the provider's proofs through
    /// `resolver`.
    pub fn new(
        key: HolderKey,
        provider: impl Into<String>,
        transport: Arc<T>,
        resolver: TrustTaskVmResolver,
        clock: Arc<dyn Clock>,
        config: AgentConfig,
    ) -> Self {
        let checker = ReplyChecker::new(provider, key.holder_did(), resolver, config.clock_skew);
        Self {
            key,
            transport,
            correlator: Correlator::new(),
            clock,
            checker,
            config,
            grant_threads: Mutex::default(),
            revoked_grants: Mutex::default(),
            wallet: Mutex::default(),
            notice_log: Arc::new(MemNoticeLog::default()),
            on_revoked: None,
            on_consent_granted: None,
            seen_consents: Mutex::default(),
        }
    }

    /// Remembers processed revocation notices in `log`, so a notice seen again after a restart is acknowledged
    /// and not handled again.
    pub fn with_notice_log(mut self, log: Arc<dyn NoticeLog>) -> Self {
        self.notice_log = log;
        self
    }

    /// Calls `f` once for each revocation notice, after its grant was forgotten.
    pub fn on_revoked(
        mut self,
        f: impl Fn(&super::notice::ProcessedNotice) + Send + Sync + 'static,
    ) -> Self {
        self.on_revoked = Some(Box::new(f));
        self
    }

    /// Calls `f` once for each consent notice's digest. Advisory: nothing waits on it.
    pub fn on_consent_granted(
        mut self,
        f: impl Fn(&super::notice::ConsentGrantedNotice) + Send + Sync + 'static,
    ) -> Self {
        self.on_consent_granted = Some(Box::new(f));
        self
    }

    /// Reads the transport until it is gone, as [`Agent::pump`], and handles each push with [`Agent::on_push`].
    ///
    /// The pump's push handler cannot await, so pushes go through a channel to a loop beside it that handles them
    /// in order of arrival. The pump keeps routing replies meanwhile, so a request in flight is answered while a
    /// notice is handled. Once the transport is gone, the pushes already read are still handled before this
    /// returns.
    pub async fn serve(&self, idle: Duration) -> TransportError {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Received>();
        let pumping = self.pump(idle, move |push| {
            let _ = tx.send(push);
        });
        let handling = async {
            while let Some(push) = rx.recv().await {
                let type_uri = push.doc.type_uri.clone();
                if let Err(e) = self.on_push(push).await {
                    tracing::warn!(error = %e, type_uri, "HCP: a push was dropped");
                }
            }
        };
        let (gone, ()) = tokio::join!(pumping, handling);
        gone
    }

    /// Reads the transport until it is gone, handing replies to their requests and pushes to `on_push`. See
    /// [`correlate::pump`].
    pub async fn pump<F>(&self, idle: Duration, on_push: F) -> TransportError
    where
        F: FnMut(Received) + Send,
    {
        correlate::pump(&*self.transport, &self.correlator, idle, on_push).await
    }

    /// Sends a request of `type_uri` carrying `payload` on `thread` and returns its reply, once the reply has
    /// passed every check ([`ReplyChecker::check`]). With no `thread`, the request starts its own: it carries no
    /// `threadId`, and the reply must thread on its `id`.
    pub(crate) async fn exchange(
        &self,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Received, AgentError> {
        let issued_at = self.clock.now();
        let doc = document::unsigned(
            type_uri,
            payload,
            self.vid(),
            self.provider(),
            thread,
            issued_at,
        )?;
        let signed = document::sign(doc, &self.key).await?;
        let thread = signed.thread().to_string();
        let reply = correlate::exchange(
            &*self.transport,
            &self.correlator,
            &signed,
            self.config.reply_timeout,
        )
        .await?;
        self.checker
            .check(&reply, &thread, Some(issued_at), self.clock.now())
            .await?;
        Ok(reply)
    }
}

impl<T> Agent<T> {
    /// The agent's VID.
    pub fn vid(&self) -> &str {
        self.key.holder_did()
    }

    /// The provider's DID.
    pub fn provider(&self) -> &str {
        self.checker.provider()
    }

    /// The transport.
    pub fn transport(&self) -> &Arc<T> {
        &self.transport
    }

    /// The correlator over the transport.
    pub fn correlator(&self) -> &Correlator {
        &self.correlator
    }

    /// The grants held, without tokens, ordered by grant id.
    pub fn grants(&self) -> Vec<GrantView> {
        Self::lock(&self.wallet).list()
    }

    /// One grant held, without its tokens.
    pub fn grant(&self, grant_id: &str) -> Option<GrantView> {
        Self::lock(&self.wallet).view(grant_id)
    }

    /// Stops using a grant: drops its tokens and the copies disclosed under it. Returns whether it was held.
    pub fn forget_grant(&self, grant_id: &str) -> bool {
        Self::lock(&self.wallet).forget(grant_id)
    }

    /// Drops copies whose `useUntil` has passed and grants that have ended. Returns how many copies were dropped.
    pub fn purge_expired(&self) -> usize {
        Self::lock(&self.wallet).purge_expired(self.clock.now())
    }

    /// Whether `text` contains a token the agent holds, or one of the last it dropped. Every model-facing result
    /// is checked with it ([`super::results::guard`]).
    pub fn contains_token(&self, text: &str) -> bool {
        Self::lock(&self.wallet).contains_token(text)
    }

    pub(crate) fn lock<'a, V>(m: &'a Mutex<V>) -> MutexGuard<'a, V> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }
}
