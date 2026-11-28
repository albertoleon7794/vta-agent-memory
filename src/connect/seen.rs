//! The envelope ids a receiver has accepted, and the last applied `issuedAt` of each state type (al-5 finding 4; the
//! vectors' `rules.seenIds` and `rules.state`).
//!
//! An owner-only file beside the inbox cursor, so a restart of the owner process does not forget: a replay after a
//! restart is still refused. An id is **claimed** (recorded) when its envelope is accepted, before anything acts on
//! it, so a crash while acting cannot let one document act twice. If the act then fails with an error, the claim is
//! **released**, so a later copy (a resend keeps its `id`) is acted on; a crash before the release keeps it. That is
//! Keyring's rule too (`connected-agents/chat/envelope.ts`, #1116).
//!
//! An id is kept only while its document could still be accepted: past the 7-day window plus the 5-minute skew it is
//! refused as stale on its own, so it is dropped. **A store that is missing or unreadable fails closed on old
//! documents:** a new one is started, and anything issued before its creation time is refused, because the ids that
//! would have refused a replay of it are gone.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// How far behind the receiver's clock an envelope may be issued: 7 days, the mediator's queue expiry.
pub const MAX_AGE: Duration = Duration::seconds(604_800);
/// How far ahead of it: 5 minutes.
pub const MAX_AHEAD: Duration = Duration::seconds(300);

/// The file, beside the configuration.
pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-seen.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    version: u8,
    /// When this store was started. Anything issued before it is refused: its ids may have been in a store now lost.
    created_at: DateTime<Utc>,
    /// Accepted id → the document's own `issuedAt` (the window is measured from it).
    ids: BTreeMap<String, DateTime<Utc>>,
    /// State type without its version → the `issuedAt` of the last one applied.
    applied: BTreeMap<String, DateTime<Utc>>,
}

const STORE_VERSION: u8 = 1;

/// Why a claim was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotClaimed {
    /// The id was already accepted within the window.
    Seen,
    /// Issued before this store was started, so whether it was seen cannot be known.
    BeforeTheStore,
}

/// The store, read from its file and written back on every change.
#[derive(Debug)]
pub struct SeenIds {
    path: Option<PathBuf>,
    stored: Stored,
}

impl SeenIds {
    /// Open the store at `path`. A missing or unreadable file starts a new store created at `now`, written at once,
    /// so its creation time survives a restart and the fail-closed rule holds from this moment.
    pub fn open(path: impl Into<PathBuf>, now: DateTime<Utc>) -> anyhow::Result<Self> {
        let path = path.into();
        let read = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Stored>(&raw).ok())
            .filter(|s| s.version == STORE_VERSION);
        let opened = match read {
            Some(stored) => Self {
                path: Some(path),
                stored,
            },
            None => {
                let store = Self {
                    path: Some(path),
                    stored: Stored::new(now),
                };
                store.save()?;
                store
            }
        };
        Ok(opened)
    }

    /// A store held only in memory, created at `now`: for tests and for a receiver with nowhere to write.
    pub fn in_memory(now: DateTime<Utc>) -> Self {
        Self {
            path: None,
            stored: Stored::new(now),
        }
    }

    /// When this store was started.
    pub fn created_at(&self) -> DateTime<Utc> {
        self.stored.created_at
    }

    /// Whether `id` was accepted within the window at `now`, without claiming it.
    pub fn is_seen(&self, id: &str, now: DateTime<Utc>) -> bool {
        self.stored
            .ids
            .get(id)
            .is_some_and(|issued| *issued >= now - MAX_AGE - MAX_AHEAD)
    }

    /// Record `id`, issued at `issued_at`, as accepted: before anything acts on it. Written to the file before this
    /// returns, so a crash after it keeps the claim.
    pub fn claim(
        &mut self,
        id: &str,
        issued_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Result<(), NotClaimed>> {
        if issued_at < self.stored.created_at {
            return Ok(Err(NotClaimed::BeforeTheStore));
        }
        if self.is_seen(id, now) {
            return Ok(Err(NotClaimed::Seen));
        }
        self.prune(now);
        self.stored.ids.insert(id.to_string(), issued_at);
        self.save()?;
        Ok(Ok(()))
    }

    /// Release a claim whose act failed with an error, so a later copy is acted on.
    pub fn release(&mut self, id: &str) -> anyhow::Result<()> {
        if self.stored.ids.remove(id).is_some() {
            self.save()?;
        }
        Ok(())
    }

    /// The `issuedAt` of the last `base_type` applied.
    pub fn last_applied(&self, base_type: &str) -> Option<DateTime<Utc>> {
        self.stored.applied.get(base_type).copied()
    }

    /// Record that a `base_type` issued at `issued_at` was applied.
    pub fn mark_applied(
        &mut self,
        base_type: &str,
        issued_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        self.stored.applied.insert(base_type.to_string(), issued_at);
        self.save()
    }

    /// Drop ids past the window: their documents are refused as stale on their own.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let horizon = now - MAX_AGE - MAX_AHEAD;
        self.stored.ids.retain(|_, issued| *issued >= horizon);
    }

    fn save(&self) -> anyhow::Result<()> {
        match &self.path {
            Some(path) => {
                crate::config::write_owner_only(path, &serde_json::to_string_pretty(&self.stored)?)
            }
            None => Ok(()),
        }
    }
}

impl Stored {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            version: STORE_VERSION,
            created_at: now,
            ids: BTreeMap::new(),
            applied: BTreeMap::new(),
        }
    }
}
