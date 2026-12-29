//! A revocation from the owner's Keyring: what the plugin does when `keyring/agent/revoked` arrives.
//!
//! The inbox takes a revocation only from the pairing's own chat address (`chatDid`, as every owner message), so a
//! kept one is the owner's. The owner records it beside the configuration (`connect-revoked.json`), naming the
//! pairing it ends (the configuration's session key). From then on, for that pairing:
//!
//! - the daemon runs no turn, and `serve` does not start the agent's chat, rooms or channel; each says so at info
//!   level ([`LINE`]);
//! - `vta-agent-memory status` shows it;
//! - the agent's key is **kept**: nothing here removes it. A new `pair` replaces the pairing the usual way, and the
//!   record ends with it: [`crate::connect::owner::start_after_pairing`] removes the file, and a record naming another
//!   session key than the configuration's is not this pairing's.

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

/// Record a revocation `chat_did` sent, for the pairing the configuration at `config_path` names now.
pub fn record(
    config_path: &Path,
    chat_did: &str,
    revoked_at: Option<&str>,
    now: DateTime<Utc>,
) -> anyhow::Result<Revocation> {
    let session_key = crate::config::Config::load(config_path)
        .ok()
        .map(|c| c.identity.session_key);
    let revocation = Revocation {
        session_key,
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
