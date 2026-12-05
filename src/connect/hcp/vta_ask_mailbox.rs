//! The real mailbox of the one-scan connect ([`super::vta_ask`]): a one-time `did:peer` on the agent's mediator, whose
//! DIDComm service names that mediator by DID, and the live socket that reads what the phone sends to it.
//!
//! The peer address is made for this one code and kept in memory only; it is dropped (and the socket shut) when the
//! wait ends, whichever way it ends. Its keys never leave the process.

use std::time::Duration;

use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use anyhow::{Context, anyhow};

use super::vta_ask::AnswerPort;
use crate::connect::pair_mailbox::{AtmAccount, open_account};

/// A one-time `did:peer` signed in on a mediator.
pub struct PeerMailbox {
    did: String,
    account: AtmAccount,
}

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
        Ok(Self { did, account })
    }

    /// The peer address the code names.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Shuts the socket.
    pub async fn shutdown(self) {
        self.account.shutdown().await;
    }
}

impl AnswerPort for PeerMailbox {
    async fn next(&self, wait: Duration) -> anyhow::Result<Option<String>> {
        let got = self
            .account
            .atm
            .message_pickup()
            .live_stream_next(&self.account.profile, Some(wait), true)
            .await
            .map_err(|e| anyhow!("reading the mailbox: {e}"))?;
        match got {
            None => Ok(None),
            Some((message, _)) => Ok(Some(serde_json::to_string(&message)?)),
        }
    }
}
