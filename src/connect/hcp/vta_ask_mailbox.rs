//! The real mailbox of the one-scan connect ([`super::vta_ask`]): a one-time `did:peer` on the agent's mediator, whose
//! DIDComm service names that mediator by DID, and the live socket that reads what the phone sends to it.
//!
//! The peer address is made for this one code and kept in memory only; it is dropped (and the socket shut) when the
//! wait ends, whichever way it ends. Its keys never leave the process.

use std::future::Future;
use std::time::Duration;

use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use anyhow::{Context, anyhow};

use super::vta_ask::AnswerPort;
use crate::connect::pair_mailbox::{AtmAccount, open_account};

/// A one-time `did:peer` signed in on a mediator.
pub struct PeerMailbox {
    did: String,
    mailbox: CatchUp<Account>,
}

/// The signed-in address, as a [`Source`] for [`CatchUp`].
pub(crate) struct Account(AtmAccount);

impl PeerMailbox {
    /// Makes the peer address (a verification key and an encryption key, one `dm` service naming `mediator_did`),
    /// signs in as it on that mediator, and lets the mediator forward messages to and from it.
    pub async fn open(mediator_did: &str) -> anyhow::Result<Self> {
        let (did, secrets) = DID::generate_did_peer(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            Some(mediator_did.to_string()),
        )
        .map_err(|e| anyhow!("making the peer address: {e}"))?;
        let account = AtmAccount::sign_in_with(&did, secrets, mediator_did)
            .await
            .context("signing in the peer address on the mediator")?;
        open_account(&account)
            .await
            .context("the mediator would not let the peer address receive")?;
        Ok(Self {
            did,
            mailbox: CatchUp::new(Account(account)),
        })
    }

    /// The peer address the code names.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Shuts the socket.
    pub async fn shutdown(self) {
        self.mailbox.source.0.shutdown().await;
    }
}

/// How often an idle wait also asks the mediator for what it holds for the address. A socket that dropped and came
/// back between two reads shows no sign of it, and the mediator does not push what it queued meanwhile.
const CATCH_UP_EVERY: Duration = Duration::from_secs(30);

/// A read that ends this much sooner than asked was cut short by the socket dropping, not by a quiet mailbox.
const CUT_SHORT_BY: Duration = Duration::from_millis(500);

/// What [`CatchUp`] reads from: the live stream, and the messages the mediator holds.
pub(crate) trait Source: Send + Sync {
    /// The next live message within `wait`, as JSON; `None` for a quiet mailbox or a socket that dropped meanwhile.
    fn live(&self, wait: Duration) -> impl Future<Output = anyhow::Result<Option<String>>> + Send;
    /// The messages the mediator holds for the address now, as JSON, each deleted from the queue once handed over.
    fn queued(&self) -> impl Future<Output = anyhow::Result<Vec<String>>> + Send;
}

/// A live stream that pulls what the mediator queued while its socket was down: right after a read that a dropped
/// socket cut short, on the first read, and every [`CATCH_UP_EVERY`] while idle.
pub(crate) struct CatchUp<S> {
    source: S,
    state: std::sync::Mutex<CatchUpState>,
}

struct CatchUpState {
    held: std::collections::VecDeque<String>,
    pull_now: bool,
    last_pull: Option<std::time::Instant>,
}

impl<S: Source> CatchUp<S> {
    pub(crate) fn new(source: S) -> Self {
        Self {
            source,
            state: std::sync::Mutex::new(CatchUpState {
                held: Default::default(),
                pull_now: true,
                last_pull: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CatchUpState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn pull(&self) {
        self.lock().pull_now = false;
        match self.source.queued().await {
            Ok(got) => {
                let mut st = self.lock();
                st.last_pull = Some(std::time::Instant::now());
                st.held.extend(got);
            }
            Err(e) => {
                tracing::debug!(error = %e, "the mailbox's queued messages could not be read");
                // Try again on the next read.
                self.lock().pull_now = true;
            }
        }
    }

    pub(crate) async fn next(&self, wait: Duration) -> anyhow::Result<Option<String>> {
        loop {
            if let Some(m) = self.lock().held.pop_front() {
                return Ok(Some(m));
            }
            let due = {
                let st = self.lock();
                st.pull_now || st.last_pull.is_none_or(|t| t.elapsed() >= CATCH_UP_EVERY)
            };
            if due {
                self.pull().await;
                if !self.lock().held.is_empty() {
                    continue;
                }
            }
            let started = std::time::Instant::now();
            let got = self.source.live(wait).await?;
            if got.is_some() {
                return Ok(got);
            }
            if started.elapsed() + CUT_SHORT_BY < wait {
                // The socket dropped under the read: what came while it was down is queued, not pushed.
                self.lock().pull_now = true;
                continue;
            }
            return Ok(None);
        }
    }
}

impl Source for Account {
    async fn live(&self, wait: Duration) -> anyhow::Result<Option<String>> {
        let got = self
            .0
            .atm
            .message_pickup()
            .live_stream_next(&self.0.profile, Some(wait), true)
            .await
            .map_err(|e| anyhow!("reading the mailbox: {e}"))?;
        match got {
            None => Ok(None),
            Some((message, _)) => Ok(Some(serde_json::to_string(&message)?)),
        }
    }

    async fn queued(&self) -> anyhow::Result<Vec<String>> {
        let got = self
            .0
            .atm
            .message_pickup()
            .send_delivery_request(&self.0.profile, Some(10), true)
            .await
            .map_err(|e| anyhow!("reading the queued messages: {e}"))?;
        let mut out = Vec::new();
        for (message, meta) in got {
            out.push(serde_json::to_string(&message)?);
            if let Err(e) = self
                .0
                .atm
                .delete_message_background(&self.0.profile, &meta.sha256_hash)
                .await
            {
                tracing::debug!(error = %e, "a queued message could not be deleted");
            }
        }
        Ok(out)
    }
}

impl AnswerPort for PeerMailbox {
    async fn next(&self, wait: Duration) -> anyhow::Result<Option<String>> {
        self.mailbox.next(wait).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// A fake mediator: live reads that can be cut short by a "drop", and a queue it holds meanwhile.
    #[derive(Default)]
    struct Fake {
        /// Per live read: `Some(doc)` delivers at once, `None` returns at once (a dropped socket).
        script: Mutex<VecDeque<Option<String>>>,
        queue: Mutex<Vec<String>>,
        pulls: Mutex<u32>,
    }

    impl Source for Fake {
        async fn live(&self, wait: Duration) -> anyhow::Result<Option<String>> {
            let next = self.script.lock().unwrap().pop_front();
            match next {
                Some(got) => Ok(got),
                None => {
                    tokio::time::sleep(wait).await;
                    Ok(None)
                }
            }
        }
        async fn queued(&self) -> anyhow::Result<Vec<String>> {
            *self.pulls.lock().unwrap() += 1;
            Ok(std::mem::take(&mut *self.queue.lock().unwrap()))
        }
    }

    #[tokio::test]
    async fn a_message_queued_while_the_socket_was_down_is_delivered_at_once_after_it_came_back() {
        let fake = Fake::default();
        let port = CatchUp::new(fake);
        // First read: the first pull finds nothing and the read is quiet.
        assert_eq!(port.next(Duration::from_millis(20)).await.unwrap(), None);
        // The socket drops during the next read (it ends early) and the mediator queues a message meanwhile.
        port.source.script.lock().unwrap().push_back(None);
        port.source.queue.lock().unwrap().push("revoked".into());
        let got = tokio::time::timeout(Duration::from_secs(2), port.next(Duration::from_secs(60)))
            .await
            .expect("delivered without waiting out the poll")
            .unwrap();
        assert_eq!(got.as_deref(), Some("revoked"));
    }

    #[tokio::test]
    async fn a_quiet_read_does_not_pull_again_before_the_interval() {
        let port = CatchUp::new(Fake::default());
        for _ in 0..3 {
            assert_eq!(port.next(Duration::from_millis(20)).await.unwrap(), None);
        }
        assert_eq!(*port.source.pulls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_live_message_is_returned_as_it_is() {
        let fake = Fake::default();
        fake.script.lock().unwrap().push_back(Some("hi".into()));
        let port = CatchUp::new(fake);
        assert_eq!(
            port.next(Duration::from_secs(5)).await.unwrap().as_deref(),
            Some("hi")
        );
    }
}
