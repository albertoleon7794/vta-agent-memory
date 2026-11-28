//! The owner of the agent's one mediator session, as `serve` runs it: everything that arrives for `K_a` goes either
//! to the introduction check or to the inbox, and the mediator's refusals of the agent's sends go to the outbox and the
//! log (al-5 finding 6, option (a); [`super::mediator`]).
//!
//! **The introduction first.** Until Keyring's introduction (plan §11 Q7, option 3; [`super::introduction`]) has been
//! accepted, the agent does not know `chatDid`, and the inbox takes nothing. An introduction is accepted only from the
//! entry's **granter**, and the agent has no VTA answer that names it today: `auth/whoami/0.1` carries no `createdBy`
//! and `acl/show/0.3` is for managers only, at vta-service 0.84.0 and at 0.87.2. So the granter comes from
//! `connect-granter.json`, written by `deviceEnrol`'s `redeem` once that path exists, or **declared by hand** (`pair
//! --granter-did`), which a lab run records as a fixture deviation. With no granter, every introduction is refused and
//! said so in the log.
//!
//! **Files**, all owner-only and beside the configuration: `connect-granter.json`, `connect-introduction.json` (the
//! introduction last accepted), and the inbox's own ([`super::inbox::Paths`]).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::inbox::{Dropped, Inbox, Taken};
use super::introduction::{self, INTRODUCTION, Introduction, Receiver};
use super::mediator::{InboundSink, Outbox, RefusalSink, SendRefusal};

/// Where the granter came from: what a lab run has to say about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GranterSource {
    /// The VTA said it: `redeem`'s `aclEntry` on `deviceEnrol`.
    Vta,
    /// Typed by the owner (`pair --granter-did`), because no VTA answer names it yet. A fixture deviation.
    DeclaredByHand,
}

/// The entry's granter, as far as this agent knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Granter {
    pub did: String,
    pub source: GranterSource,
}

pub fn granter_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-granter.json")
}

pub fn introduction_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-introduction.json")
}

fn load<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn save<T: Serialize>(path: &Path, value: &T) -> anyhow::Result<()> {
    crate::config::write_owner_only(path, &serde_json::to_string_pretty(value)?)
}

pub fn save_granter(config_path: &Path, granter: &Granter) -> anyhow::Result<()> {
    save(&granter_path(config_path), granter)
}

/// What a new pairing starts the agent's connect state with, the link having been shown at `link_shown_at`:
/// - a seen-id store dated before the link was shown, less the skew a phone's clock may have
///   ([`super::seen::MAX_AHEAD`]), so Keyring's first documents, all sent after the scan, are not older than it;
/// - no introduction yet;
/// - the granter only if one is declared now.
///
/// What a previous pairing left is cleared: it was for another key. Returns the granter recorded, if any.
pub fn start_after_pairing(
    config_path: &Path,
    link_shown_at: DateTime<Utc>,
    granter_did: Option<&str>,
) -> anyhow::Result<Option<Granter>> {
    let seen_path = super::seen::path_beside(config_path);
    std::fs::remove_file(&seen_path).ok();
    super::seen::SeenIds::open(&seen_path, link_shown_at - super::seen::MAX_AHEAD)?;
    std::fs::remove_file(introduction_path(config_path)).ok();
    match granter_did.map(str::trim).filter(|g| !g.is_empty()) {
        Some(did) => {
            anyhow::ensure!(did.starts_with("did:"), "`{did}` is not a DID");
            let granter = Granter {
                did: did.to_string(),
                source: GranterSource::DeclaredByHand,
            };
            save_granter(config_path, &granter)?;
            Ok(Some(granter))
        }
        None => {
            std::fs::remove_file(granter_path(config_path)).ok();
            Ok(None)
        }
    }
}

/// What became of one message.
#[derive(Debug, Clone, PartialEq)]
pub enum Handled {
    Introduced(Introduction),
    IntroductionRefused(String),
    Taken(Taken),
    Dropped(Dropped),
}

/// The owner's inbound side.
pub struct Owner {
    config_path: PathBuf,
    inbox: Inbox,
    agent_did: String,
    vta_did: String,
    granter: Option<Granter>,
    introduced: Option<Introduction>,
}

impl Owner {
    /// Open the owner's files beside `config_path` for the agent `agent_did` (`K_a`) at its pinned `vta_did`.
    pub fn open(
        config_path: &Path,
        agent_did: impl Into<String>,
        vta_did: impl Into<String>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            config_path: config_path.to_path_buf(),
            inbox: Inbox::open(config_path, now)?,
            agent_did: agent_did.into(),
            vta_did: vta_did.into(),
            granter: load(&granter_path(config_path)),
            introduced: load(&introduction_path(config_path)),
        })
    }

    pub fn introduced(&self) -> Option<&Introduction> {
        self.introduced.as_ref()
    }

    pub fn inbox(&self) -> &Inbox {
        &self.inbox
    }

    /// Handle one message at `now`.
    pub async fn handle(&mut self, raw: &str, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let message: Option<Value> = serde_json::from_str(raw).ok();
        let is_introduction = message
            .as_ref()
            .and_then(|m| m.pointer("/body/type"))
            .and_then(Value::as_str)
            == Some(INTRODUCTION);
        if let (true, Some(message)) = (is_introduction, message) {
            return self.introduce(&message["body"], now).await;
        }
        let chat_did = self.introduced.as_ref().map(|i| i.chat_did.clone());
        Ok(
            match self
                .inbox
                .accept(raw, &self.agent_did, chat_did.as_deref(), now)
                .await?
            {
                Ok(taken) => Handled::Taken(taken),
                Err(dropped) => Handled::Dropped(dropped),
            },
        )
    }

    async fn introduce(&mut self, doc: &Value, now: DateTime<Utc>) -> anyhow::Result<Handled> {
        let Some(granter) = self.granter.clone() else {
            return Ok(Handled::IntroductionRefused(
                "this agent does not know its entry's granter: no VTA answer names it yet, so an introduction cannot \
                 be checked (connect-granter.json)"
                    .into(),
            ));
        };
        let checked = {
            let seen = &*self.inbox.seen_mut();
            let is_seen = |id: &str| seen.is_seen(id, now);
            let receiver = Receiver {
                did: &self.agent_did,
                granter: &granter.did,
                vta_did: &self.vta_did,
                now,
                seen: &is_seen,
                last_introduction: self.introduced.as_ref().map(|i| i.issued_at),
            };
            introduction::check(doc, &receiver).await
        };
        let introduced = match checked {
            Ok(i) => i,
            Err(refusal) => return Ok(Handled::IntroductionRefused(refusal.code().into())),
        };
        if self
            .inbox
            .seen_mut()
            .claim(&introduced.id, introduced.issued_at, now)?
            .is_err()
        {
            return Ok(Handled::IntroductionRefused("repeated".into()));
        }
        if let Err(e) = save(&introduction_path(&self.config_path), &introduced) {
            // Not kept, so not acted on: release the id so the next copy is taken.
            self.inbox.seen_mut().release(&introduced.id)?;
            return Err(e);
        }
        self.introduced = Some(introduced.clone());
        Ok(Handled::Introduced(introduced))
    }
}

/// [`Owner`] as the session's sink: each message handled at the wall clock's now, each outcome logged.
impl InboundSink for Owner {
    fn accept(&mut self, raw: &str) -> impl std::future::Future<Output = ()> {
        let raw = raw.to_string();
        async move {
            match self.handle(&raw, Utc::now()).await {
                Ok(Handled::Introduced(i)) => {
                    tracing::info!(chat = %i.chat_did, "introduced to Keyring's chat identity")
                }
                Ok(Handled::IntroductionRefused(why)) => {
                    tracing::warn!(%why, "an introduction was refused")
                }
                Ok(Handled::Taken(Taken::Kept(e))) => {
                    tracing::info!(seq = e.seq, kind = %e.kind, "inbox: kept")
                }
                Ok(Handled::Taken(Taken::Settings(_))) => tracing::info!("inbox: settings applied"),
                Ok(Handled::Dropped(d)) => tracing::warn!(dropped = ?d, "inbox: dropped"),
                // The message was not kept and its id, if any, released: the mediator's next copy is taken.
                Err(e) => tracing::warn!(error = %e, "inbox: could not keep a message"),
            }
        }
    }
}

/// The refusal side: the outbox learns of it, and the owner's terminal log carries the plan's line.
pub struct Refusals(pub Arc<Mutex<Outbox>>);

impl RefusalSink for Refusals {
    fn refused(&mut self, refusal: SendRefusal) {
        eprintln!("{}", refusal.line());
        if let Ok(mut outbox) = self.0.lock() {
            outbox.note(refusal, std::time::Instant::now());
        }
    }
}
