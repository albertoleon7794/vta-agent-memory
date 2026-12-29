//! A revocation from the owner's Keyring: what the plugin does when `keyring/agent/revoked` arrives.
//!
//! The inbox takes a revocation only from the pairing's own chat address (`chatDid`, as every owner message), so a
//! kept one is the owner's. The owner records it beside the configuration (`connect-revoked.json`), naming the
//! pairing it ends: the session key the owner read when it opened (an owner that could not read one records nothing).
//! From then on, for that pairing:
//!
//! - the daemon runs no turn: each line is passed over, so none waits for a later pairing;
//! - a `serve` or daemon already running ends the chat's work (the owner's mediator session, its heartbeats, the
//!   rooms and their turns) and its `reply` refuses; one started later does not start it. Each says so at info level
//!   ([`LINE`]). After a new `pair`, start them again;
//! - `vta-agent-memory status` shows it;
//! - the agent's key is **kept**: nothing here removes it. A new `pair` replaces the pairing the usual way, and the
//!   record ends with it: [`crate::connect::owner::start_after_pairing`] removes the file, and a record naming another
//!   session key than the configuration's is not this pairing's. The new pairing also starts past every line the last
//!   one left unread, so none of them runs, or is shown, under it.
//!
//! The record names the pairing of the process that took the message ([`crate::connect::owner::Owner`] reads its
//! session key when it opens), so a `serve` still running on an old pairing never records its owner's revocation
//! against a new one.

use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

/// What the daemon and `serve` say, at info level, for a revoked pairing.
pub const LINE: &str =
    "the owner revoked this agent's access on their phone; pair again to reconnect";

pub fn path_beside(config_path: &Path) -> PathBuf {
    config_path.with_file_name("connect-revoked.json")
}

/// The record of one revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Revocation {
    /// The session key of the pairing revoked (the configuration's at the time); `None` when it could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Who revoked it: the pairing's chat address.
    pub chat_did: String,
    /// The `revokedAt` the message carried, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// When this agent took the message.
    pub received_at: String,
}

/// Record a revocation `chat_did` sent, for the pairing whose session key is `session_key`: the one the process that
/// took the message runs on, never read from the configuration at that moment (a re-pair may have rewritten it).
pub fn record(
    config_path: &Path,
    session_key: Option<&str>,
    chat_did: &str,
    revoked_at: Option<&str>,
    now: DateTime<Utc>,
) -> anyhow::Result<Revocation> {
    let revocation = Revocation {
        session_key: session_key.map(str::to_string),
        chat_did: chat_did.to_string(),
        revoked_at: revoked_at.map(str::to_string),
        received_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    crate::config::write_owner_only(
        &path_beside(config_path),
        &serde_json::to_string_pretty(&revocation)?,
    )?;
    Ok(revocation)
}

/// The revocation of the pairing the configuration at `config_path` names now, if there is one. A record naming
/// another session key than the configuration's belongs to an earlier pairing and is not returned.
pub fn current(config_path: &Path) -> Option<Revocation> {
    let raw = std::fs::read_to_string(path_beside(config_path)).ok()?;
    let revocation: Revocation = serde_json::from_str(&raw).ok()?;
    let configured = crate::config::Config::load(config_path)
        .ok()
        .map(|c| c.identity.session_key);
    match (&revocation.session_key, configured) {
        (Some(recorded), Some(now)) if *recorded != now => None,
        _ => Some(revocation),
    }
}

/// Forget any revocation: a new pairing starts without one.
pub fn clear(config_path: &Path) {
    std::fs::remove_file(path_beside(config_path)).ok();
}
