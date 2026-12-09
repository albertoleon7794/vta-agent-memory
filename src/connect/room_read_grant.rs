//! The room read grant, `keyring/agent/room-read-grant/1.0`: the owner's "Read recent posts here" for one agent in one
//! room, described once (keyring-wallet `docs/plans/agent-connect-plan/2026-12-07-bam.md` §3, step R3).
//!
//! Keyring writes it and, from room offer 1.4 on, sends it inside the offer as `readGrant`; this crate reads it. This
//! module is the reader alone: [`parse`] checks the shape and [`check`] also holds the grant to the room it is for, the
//! agent reading it and the time. **Nothing calls it yet.** Room offer 1.3's `recentPosts` still decides the window
//! ([`super::room_offer::recent_posts_of`]) until step R4 wires the grant in, so what the plugin does is unchanged.
//!
//! The rules, each held to the shared vector `tests/fixtures/agent-connect/room-read-grant-1.0.json` (written here,
//! copied unchanged by Keyring):
//! - `type` is exactly [`GRANT_TYPE`]; `grantId` is a lowercase UUID v4; `room`, `agent` and `grantor` are DIDs.
//! - `scope` is one value now, [`SCOPE_RECENT_POSTS`]. Any other scope is [`GrantRefusal::UnknownScope`]: the grant is
//!   treated as absent, so the room is mentions only.
//! - `window` holds three positive integers. Each is capped at D69's bound ([`super::room_recent::MAX_RECENT`],
//!   [`super::room_recent::MAX_TEXT_CHARS`], [`super::room_recent::MAX_BLOCK_BYTES`]): a grant may ask for less than
//!   D69 keeps, never more. Zero, a negative number, a fraction or a non-number is malformed.
//! - `notBefore` is RFC 3339 UTC (`Z`) in whole seconds; `issuedAt` is RFC 3339 UTC; `endsAt` is RFC 3339 UTC or
//!   `null` ("Until I turn it off"), and must be present. `notBeforeVersion` is a non-negative integer, informative.
//! - Members this version does not know (a later `proof`, say) are ignored.
//! - [`check`]: the grant's `room` must be the offer's `roomId` and its `agent` this agent's DID, both compared exactly;
//!   and a grant whose `endsAt` is not after `now` has ended, with no grace.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

use super::room_recent::{MAX_BLOCK_BYTES, MAX_RECENT, MAX_TEXT_CHARS};

/// The grant's `type`.
pub const GRANT_TYPE: &str = "keyring/agent/room-read-grant/1.0";
/// The one scope there is: the room's recent posts, with the owner's mention.
pub const SCOPE_RECENT_POSTS: &str = "recentPosts";
/// The longest DID a grant may name, in bytes.
pub const MAX_DID_BYTES: usize = 2048;

/// The grant's window, each member already capped at D69's bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantWindow {
    pub max_posts: usize,
    pub max_chars: usize,
    pub max_bytes: usize,
}

/// A room read grant that has the right shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomReadGrant {
    pub grant_id: String,
    pub room: String,
    pub agent: String,
    pub grantor: String,
    pub scope: String,
    pub window: GrantWindow,
    /// The host `createdAt` of the room's `agentRecentPosts` notice: nothing created earlier enters the window.
    pub not_before: DateTime<Utc>,
    /// The host `version` of that notice; informative only.
    pub not_before_version: u64,
    /// `None` only for "Until I turn it off".
    pub ends_at: Option<DateTime<Utc>>,
    pub issued_at: DateTime<Utc>,
}

/// Why a grant is not taken. In every case the room is mentions only, as if no grant had come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefusal {
    /// Not a JSON object.
    NotAnObject,
    /// `type` is not [`GRANT_TYPE`].
    WrongType,
    /// The named member is missing or has the wrong form.
    Malformed(&'static str),
    /// A `scope` this reader does not know.
    UnknownScope,
    /// The grant is for another room.
    WrongRoom,
    /// The grant is for another agent.
    WrongAgent,
    /// `endsAt` is not after now.
    Ended,
}

impl GrantRefusal {
    /// The refusal's name in the shared vector.
    pub fn code(&self) -> &'static str {
        match self {
            GrantRefusal::NotAnObject => "notAnObject",
            GrantRefusal::WrongType => "wrongType",
            GrantRefusal::Malformed(_) => "malformed",
            GrantRefusal::UnknownScope => "unknownScope",
            GrantRefusal::WrongRoom => "wrongRoom",
            GrantRefusal::WrongAgent => "wrongAgent",
            GrantRefusal::Ended => "ended",
        }
    }

    /// The member at fault, for [`GrantRefusal::Malformed`].
    pub fn member(&self) -> Option<&'static str> {
        match self {
            GrantRefusal::Malformed(m) => Some(m),
            _ => None,
        }
    }
}

/// The grant's shape alone: no room, agent or time is checked here (see [`check`]).
pub fn parse(value: &Value) -> Result<RoomReadGrant, GrantRefusal> {
    let o = value.as_object().ok_or(GrantRefusal::NotAnObject)?;
    if o.get("type").and_then(Value::as_str) != Some(GRANT_TYPE) {
        return Err(GrantRefusal::WrongType);
    }
    let grant_id = string(o, "grantId")?;
    if !is_uuid_v4(grant_id) {
        return Err(GrantRefusal::Malformed("grantId"));
    }
    let room = did(o, "room")?;
    let agent = did(o, "agent")?;
    let grantor = did(o, "grantor")?;
    let scope = string(o, "scope")?;
    let window = window(o.get("window"))?;
    let not_before = time(o, "notBefore")?;
    if not_before.timestamp_subsec_nanos() != 0 {
        return Err(GrantRefusal::Malformed("notBefore"));
    }
    let not_before_version = o
        .get("notBeforeVersion")
        .and_then(Value::as_u64)
        .ok_or(GrantRefusal::Malformed("notBeforeVersion"))?;
    let ends_at = match o.get("endsAt") {
        Some(Value::Null) => None,
        Some(_) => Some(time(o, "endsAt")?),
        None => return Err(GrantRefusal::Malformed("endsAt")),
    };
    let issued_at = time(o, "issuedAt")?;
    // The scope is checked last among the members, so a malformed grant is reported as malformed whatever its scope.
    if scope != SCOPE_RECENT_POSTS {
        return Err(GrantRefusal::UnknownScope);
    }
    Ok(RoomReadGrant {
        grant_id: grant_id.to_string(),
        room: room.to_string(),
        agent: agent.to_string(),
        grantor: grantor.to_string(),
        scope: scope.to_string(),
        window,
        not_before,
        not_before_version,
        ends_at,
        issued_at,
    })
}

/// [`parse`], then the grant held to the offer's room, this agent and `now`.
pub fn check(
    value: &Value,
    room_id: &str,
    agent_did: &str,
    now: DateTime<Utc>,
) -> Result<RoomReadGrant, GrantRefusal> {
    let grant = parse(value)?;
    if grant.room != room_id {
        return Err(GrantRefusal::WrongRoom);
    }
    if grant.agent != agent_did {
        return Err(GrantRefusal::WrongAgent);
    }
    if grant.has_ended(now) {
        return Err(GrantRefusal::Ended);
    }
    Ok(grant)
}

impl RoomReadGrant {
    /// Whether the grant has ended by `now`: at `endsAt` itself it has, with no grace. A grant with no end never has.
    pub fn has_ended(&self, now: DateTime<Utc>) -> bool {
        self.ends_at.is_some_and(|end| now >= end)
    }
}

fn string<'a>(o: &'a Map<String, Value>, member: &'static str) -> Result<&'a str, GrantRefusal> {
    match o.get(member).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(GrantRefusal::Malformed(member)),
    }
}

fn did<'a>(o: &'a Map<String, Value>, member: &'static str) -> Result<&'a str, GrantRefusal> {
    let s = string(o, member)?;
    let ok = s.len() <= MAX_DID_BYTES
        && s.starts_with("did:")
        && s.len() > 4
        && !s.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(s)
    } else {
        Err(GrantRefusal::Malformed(member))
    }
}

fn time(o: &Map<String, Value>, member: &'static str) -> Result<DateTime<Utc>, GrantRefusal> {
    let s = string(o, member)?;
    // UTC only, written with `Z`: the grant is compared to the plugin's clock and to the host's `createdAt`.
    if !s.ends_with('Z') {
        return Err(GrantRefusal::Malformed(member));
    }
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| GrantRefusal::Malformed(member))
}

fn window(value: Option<&Value>) -> Result<GrantWindow, GrantRefusal> {
    let o = value
        .and_then(Value::as_object)
        .ok_or(GrantRefusal::Malformed("window"))?;
    let bound = |member: &'static str, cap: usize| -> Result<usize, GrantRefusal> {
        match o.get(member).and_then(Value::as_u64) {
            Some(n) if n >= 1 => Ok(usize::try_from(n).unwrap_or(usize::MAX).min(cap)),
            _ => Err(GrantRefusal::Malformed("window")),
        }
    };
    Ok(GrantWindow {
        max_posts: bound("maxPosts", MAX_RECENT)?,
        max_chars: bound("maxChars", MAX_TEXT_CHARS)?,
        max_bytes: bound("maxBytes", MAX_BLOCK_BYTES)?,
    })
}

/// A lowercase UUID v4: `xxxxxxxx-xxxx-4xxx-Yxxx-xxxxxxxxxxxx`, `Y` one of `8 9 a b`.
fn is_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => c == b'-',
            14 => c == b'4',
            19 => matches!(c, b'8' | b'9' | b'a' | b'b'),
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        };
        if !ok {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_v4_form() {
        assert!(is_uuid_v4("6f1c2a9e-4b7d-4c1e-9a53-2f8d0b7e1c44"));
        assert!(
            !is_uuid_v4("6F1C2A9E-4B7D-4C1E-9A53-2F8D0B7E1C44"),
            "uppercase"
        );
        assert!(
            !is_uuid_v4("6f1c2a9e-4b7d-1c1e-9a53-2f8d0b7e1c44"),
            "version 1"
        );
        assert!(
            !is_uuid_v4("6f1c2a9e-4b7d-4c1e-7a53-2f8d0b7e1c44"),
            "variant"
        );
        assert!(
            !is_uuid_v4("6f1c2a9e4b7d4c1e9a532f8d0b7e1c44"),
            "no hyphens"
        );
    }
}
