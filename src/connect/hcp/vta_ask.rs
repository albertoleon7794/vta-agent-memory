//! The one-scan connect: the agent does not know the person's VTA, so it shows one code that asks the phone which VTA
//! to use, waits for the phone's single answer, and only then asks that VTA for access.
//!
//! ```text
//! https://link.trustoverip.org/t#_from=<peer DID>&_id=<uuid>&_agent=<did:key>&_exp=<epoch seconds>
//!     &_label=<site name>&_type=/vti/flow/vta-ask/0.1
//! ```
//!
//! - [`AskCode`] builds the code: exactly those members, in that order, the expiry at most [`MAX_LIFETIME_SECS`]
//!   ahead. Nothing in it is secret: a peer address, a one-time id, the agent's public identifier, a time and a name.
//! - [`read_answer`] reads one message from the agent's mailbox: a `keyring/hcp/vta-answer/1.0` with `{ id, vtaDid,
//!   decision }` (see `tests/fixtures/agent-connect/hcp-vta-answer.json`). Anything that is not exactly that, for this
//!   code, from a one-time peer address, is ignored.
//! - [`await_answer`] listens for the one answer until the code expires. The mailbox is a [`AnswerPort`], so the whole
//!   wait is tested in memory.
//!
//! The answer is not signed by the person's identity: it comes from a one-time peer address the phone made for it, so
//! the site learns nothing about the person beyond the VTA's address. The one-time `_id` ties the answer to the scan.

use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;

use super::link::{LinkOrigin, ORIGIN_MEMBER, ORIGIN_SITE, is_ed25519_did_key};
use crate::connect::pairing::{LINK_HOST, encode_from};
use crate::hcp::clock::Clock;

/// The flow type the code names.
pub const ASK_TYPE: &str = "/vti/flow/vta-ask/0.1";
/// The message type of the phone's answer.
pub const ANSWER_TYPE: &str = "keyring/hcp/vta-answer/1.0";
/// The longest a code may live, in seconds.
pub const MAX_LIFETIME_SECS: i64 = 600;
/// The longest a code may be, in characters (what the phone's reader takes).
pub const MAX_LINK_CHARS: usize = 1000;
/// The longest site name carried, in characters.
pub const MAX_LABEL_CHARS: usize = 64;
/// How long one wait on the mailbox lasts before the clock is looked at again.
pub const POLL: Duration = Duration::from_secs(5);

/// The code's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskCode {
    /// The one-time `did:peer` the phone answers to.
    pub peer_did: String,
    /// The request's one-time id: a lower-case v4 UUID, without `urn:uuid:`.
    pub id: String,
    /// The agent's HCP `did:key`: the identity that will sign the grant request.
    pub agent_did: String,
    /// When the code stops working, in seconds since the epoch.
    pub exp: i64,
    /// The site's name, as shown on the phone. May be empty (then it is left out).
    pub label: String,
    /// Where the code is asked for: a website's code carries `_c=site` after `_type`, as an HCP connect link does.
    pub origin: LinkOrigin,
}

impl AskCode {
    /// A code made now, for `lifetime_secs` (capped at [`MAX_LIFETIME_SECS`]; at least one second).
    pub fn new(
        peer_did: &str,
        agent_did: &str,
        label: &str,
        now: DateTime<Utc>,
        lifetime_secs: i64,
    ) -> Result<Self> {
        ensure!(
            peer_did.starts_with("did:peer:"),
            "`{peer_did}` is not a did:peer"
        );
        ensure!(
            is_ed25519_did_key(agent_did),
            "`{agent_did}` is not an Ed25519 did:key"
        );
        let uuid = crate::hcp::document::new_id().map_err(|e| anyhow!("a request id: {e}"))?;
        let id = uuid
            .strip_prefix("urn:uuid:")
            .ok_or_else(|| anyhow!("a request id without urn:uuid:"))?
            .to_string();
        Ok(Self::with_id(
            peer_did,
            &id,
            agent_did,
            label,
            now,
            lifetime_secs,
        ))
    }

    /// [`AskCode::new`] with the id given (tests).
    pub fn with_id(
        peer_did: &str,
        id: &str,
        agent_did: &str,
        label: &str,
        now: DateTime<Utc>,
        lifetime_secs: i64,
    ) -> Self {
        Self {
            peer_did: peer_did.to_string(),
            id: id.to_string(),
            agent_did: agent_did.to_string(),
            exp: now.timestamp() + lifetime_secs.clamp(1, MAX_LIFETIME_SECS),
            label: clean_label(label),
            origin: LinkOrigin::Terminal,
        }
    }

    /// The same code for `origin`: [`LinkOrigin::Site`] adds `_c=site`.
    pub fn with_origin(mut self, origin: LinkOrigin) -> Self {
        self.origin = origin;
        self
    }

    /// The code's expiry as a time.
    pub fn expires_at(&self) -> DateTime<Utc> {
        Utc.timestamp_opt(self.exp, 0).single().unwrap_or_default()
    }

    /// The grant request's thread: `urn:uuid:<id>`.
    pub fn thread_id(&self) -> String {
        format!("urn:uuid:{}", self.id)
    }

    /// The link, which is also what the QR code draws. Refused when it is longer than [`MAX_LINK_CHARS`].
    pub fn link(&self) -> Result<String> {
        let mut link = format!(
            "https://{LINK_HOST}/t#_from={}&_id={}&_agent={}&_exp={}",
            encode_from(&self.peer_did),
            self.id,
            encode_from(&self.agent_did),
            self.exp
        );
        if !self.label.is_empty() {
            link.push_str("&_label=");
            link.push_str(&percent_encode(&self.label));
        }
        link.push_str("&_type=");
        link.push_str(ASK_TYPE);
        if self.origin == LinkOrigin::Site {
            link.push_str(&format!("&{ORIGIN_MEMBER}={ORIGIN_SITE}"));
        }
        let chars = link.chars().count();
        ensure!(
            chars <= MAX_LINK_CHARS,
            "the code is {chars} characters, over the {MAX_LINK_CHARS} the phone reads"
        );
        Ok(link)
    }
}

/// A site name made safe to carry: no control characters, runs of white space as one space, at most
/// [`MAX_LABEL_CHARS`] characters.
pub fn clean_label(label: &str) -> String {
    label
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Percent-encodes everything but letters, digits, `-`, `.`, `_` and `~`.
pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// What the phone said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Ask this VTA.
    Yes { vta_did: String },
    /// The person said no.
    No,
}

/// Reads one message from the mailbox (`raw`, the unpacked DIDComm message as JSON) against `code`.
///
/// `Some` only for a message that is all of: of type [`ANSWER_TYPE`]; from a one-time `did:peer` address (never a
/// `did:key` or another identity, and never the agent's own address); addressed to the code's peer address when it
/// names recipients; not past its own `expires_time`; with a body `{ id, decision }` whose `id` is the code's, and
/// `decision` either `"no"` or `"yes"` with a `vtaDid` that is a DID. The code must not have expired at `now`.
/// Anything else is `None`: the caller goes on listening.
pub fn read_answer(code: &AskCode, raw: &str, now: DateTime<Utc>) -> Option<Answer> {
    if now.timestamp() >= code.exp {
        return None;
    }
    let msg: Value = serde_json::from_str(raw).ok()?;
    if msg.get("type")?.as_str()? != ANSWER_TYPE {
        return None;
    }
    let from = msg.get("from")?.as_str()?;
    if !from.starts_with("did:peer:") || from == code.peer_did {
        return None;
    }
    if let Some(to) = msg.get("to")
        && !to
            .as_array()?
            .iter()
            .any(|t| t.as_str() == Some(code.peer_did.as_str()))
    {
        return None;
    }
    if let Some(until) = msg.get("expires_time")
        && until.as_i64()? <= now.timestamp()
    {
        return None;
    }
    let body = msg.get("body")?.as_object()?;
    if body.get("id")?.as_str()? != code.id {
        return None;
    }
    match body.get("decision")?.as_str()? {
        "no" => Some(Answer::No),
        "yes" => {
            let vta = body.get("vtaDid")?.as_str()?;
            (vta.starts_with("did:") && vta.len() > 4 && !vta.contains(char::is_whitespace)).then(
                || Answer::Yes {
                    vta_did: vta.to_string(),
                },
            )
        }
        _ => None,
    }
}

/// The agent's mailbox, as the wait needs it.
pub trait AnswerPort: Send + Sync {
    /// The next message for the code's peer address, as unpacked JSON, or `None` when nothing came within `wait`.
    /// `Err` means the mailbox is gone.
    fn next(&self, wait: Duration) -> impl Future<Output = Result<Option<String>>> + Send;
}

/// How the wait ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Awaited {
    Yes {
        vta_did: String,
    },
    Declined,
    /// The code's time passed with no usable answer.
    Expired,
}

/// Listens on `port` for the one answer to `code`, until it arrives or the code expires. The first usable answer
/// ends the wait; later ones are never read.
pub async fn await_answer<P: AnswerPort>(
    port: &P,
    code: &AskCode,
    clock: &dyn Clock,
) -> Result<Awaited> {
    loop {
        let now = clock.now();
        let Ok(left) = (code.expires_at() - now).to_std() else {
            return Ok(Awaited::Expired);
        };
        if left.is_zero() {
            return Ok(Awaited::Expired);
        }
        if let Some(raw) = port.next(left.min(POLL)).await? {
            match read_answer(code, &raw, clock.now()) {
                Some(Answer::Yes { vta_did }) => return Ok(Awaited::Yes { vta_did }),
                Some(Answer::No) => return Ok(Awaited::Declined),
                None => {}
            }
        }
    }
}

/// The words for the end of a wait that did not lead to a request.
pub const DECLINED_WORDS: &str = "The phone said no, so nothing was requested.";
pub const EXPIRED_WORDS: &str =
    "No answer came before the code expired, so nothing was requested. Start again for a new code.";
/// The exit status for a no.
pub const EXIT_DECLINED: i32 = 3;
/// The exit status for no answer in time.
pub const EXIT_EXPIRED: i32 = 4;

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "did:key:z6MkpATccvpAF8oVHmrTACVLD8xWhmVvPTs7JEJjaL2uZ2fZ";
    const PEER: &str = "did:peer:2.Ez6LSxample.Vz6Mkexample.SeyJ0IjoiZG0ifQ";
    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const VTA: &str = "did:webvh:QmVta:vta.example.org";

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    fn code() -> AskCode {
        AskCode::with_id(PEER, ID, AGENT, "Test site", t(0), 600)
    }

    fn msg(body: Value) -> String {
        serde_json::json!({"id":"urn:uuid:m1","type":ANSWER_TYPE,"from":"did:peer:2.Ez6LSone","to":[PEER],"body":body})
            .to_string()
    }

    #[test]
    fn the_code_has_exactly_the_members_in_order() {
        let link = code().link().unwrap();
        assert_eq!(
            link,
            format!(
                "https://link.trustoverip.org/t#_from={PEER}&_id={ID}&_agent={AGENT}&_exp={}&_label=Test%20site&_type=/vti/flow/vta-ask/0.1",
                1_800_000_600
            )
        );
    }

    #[test]
    fn the_code_carries_the_site_marker_only_when_asked() {
        let plain = code().link().unwrap();
        assert!(!plain.contains("_c="), "{plain}");
        let site = code().with_origin(LinkOrigin::Site).link().unwrap();
        assert_eq!(site, format!("{plain}&_c=site"));
        assert!(site.ends_with("&_type=/vti/flow/vta-ask/0.1&_c=site"));
    }

    #[test]
    fn the_expiry_is_capped_at_600_seconds() {
        for asked in [601, 3600, i64::MAX / 2] {
            let c = AskCode::with_id(PEER, ID, AGENT, "", t(0), asked);
            assert_eq!(c.exp, t(0).timestamp() + 600);
        }
        assert_eq!(
            AskCode::with_id(PEER, ID, AGENT, "", t(0), 90).exp,
            t(90).timestamp()
        );
        assert_eq!(
            AskCode::with_id(PEER, ID, AGENT, "", t(0), -5).exp,
            t(1).timestamp()
        );
    }

    #[test]
    fn an_empty_label_is_left_out_and_a_long_one_cut() {
        let link = AskCode::with_id(PEER, ID, AGENT, "  ", t(0), 60)
            .link()
            .unwrap();
        assert!(!link.contains("_label"), "{link}");
        let long = "x".repeat(300);
        assert_eq!(clean_label(&long).chars().count(), MAX_LABEL_CHARS);
        assert_eq!(clean_label("a\n\tb&c=d"), "a b&c=d");
        let link = AskCode::with_id(PEER, ID, AGENT, "a&b=c#d", t(0), 60)
            .link()
            .unwrap();
        assert!(link.contains("_label=a%26b%3Dc%23d&"), "{link}");
    }

    #[test]
    fn a_new_code_has_a_fresh_v4_id_and_refuses_bad_dids() {
        let a = AskCode::new(PEER, AGENT, "s", t(0), 600).unwrap();
        let b = AskCode::new(PEER, AGENT, "s", t(0), 600).unwrap();
        assert_ne!(a.id, b.id);
        assert!(super::super::link::is_lower_v4_uuid(&a.id));
        assert_eq!(a.thread_id(), format!("urn:uuid:{}", a.id));
        assert!(AskCode::new("did:key:z6Mk", AGENT, "s", t(0), 600).is_err());
        assert!(AskCode::new(PEER, "did:web:example.org", "s", t(0), 600).is_err());
    }

    #[test]
    fn a_code_over_the_length_limit_is_refused() {
        let long_peer = format!("did:peer:2.{}", "z".repeat(1000));
        let c = AskCode::with_id(&long_peer, ID, AGENT, "s", t(0), 60);
        assert!(c.link().is_err());
    }

    #[test]
    fn yes_with_a_vta_and_no_are_read() {
        let c = code();
        assert_eq!(
            read_answer(
                &c,
                &msg(serde_json::json!({"id":ID,"vtaDid":VTA,"decision":"yes"})),
                t(10)
            ),
            Some(Answer::Yes {
                vta_did: VTA.into()
            })
        );
        assert_eq!(
            read_answer(
                &c,
                &msg(serde_json::json!({"id":ID,"decision":"no"})),
                t(10)
            ),
            Some(Answer::No)
        );
    }

    #[test]
    fn what_is_not_this_codes_answer_is_ignored() {
        let c = code();
        let ok = serde_json::json!({"id":ID,"vtaDid":VTA,"decision":"yes"});
        let read = |m: String, at| read_answer(&c, &m, t(at));
        // another id
        assert_eq!(
            read(
                msg(serde_json::json!({"id":"other","vtaDid":VTA,"decision":"yes"})),
                1
            ),
            None
        );
        // yes without a VTA, a VTA that is not a DID, an unknown decision, no decision
        for body in [
            serde_json::json!({"id":ID,"decision":"yes"}),
            serde_json::json!({"id":ID,"vtaDid":"http://x","decision":"yes"}),
            serde_json::json!({"id":ID,"vtaDid":VTA,"decision":"maybe"}),
            serde_json::json!({"id":ID,"vtaDid":VTA}),
            serde_json::json!({"id":7,"decision":"no"}),
            serde_json::json!("text"),
        ] {
            assert_eq!(read(msg(body), 1), None);
        }
        let with = |k: &str, v: Value| {
            let mut m: Value = serde_json::from_str(&msg(ok.clone())).unwrap();
            m[k] = v;
            m.to_string()
        };
        // wrong type
        assert_eq!(read(with("type", "keyring/chat/1.0".into()), 1), None);
        // another sender: an identity, nobody, the agent's own address
        assert_eq!(read(with("from", AGENT.into()), 1), None);
        assert_eq!(read(with("from", PEER.into()), 1), None);
        let mut anon: Value = serde_json::from_str(&msg(ok.clone())).unwrap();
        anon.as_object_mut().unwrap().remove("from");
        assert_eq!(read(anon.to_string(), 1), None);
        // addressed to someone else
        assert_eq!(
            read(with("to", serde_json::json!(["did:peer:2.Eother"])), 1),
            None
        );
        // the message's own expiry passed
        assert_eq!(
            read(with("expires_time", (t(0).timestamp()).into()), 1),
            None
        );
        // not JSON
        assert_eq!(read("nope".into(), 1), None);
        // and the same message, well formed, is read
        assert!(read(msg(ok), 1).is_some());
    }

    #[test]
    fn an_answer_after_the_code_expired_is_ignored() {
        let c = code();
        let m = msg(serde_json::json!({"id":ID,"vtaDid":VTA,"decision":"yes"}));
        assert!(read_answer(&c, &m, t(599)).is_some());
        assert_eq!(read_answer(&c, &m, t(600)), None);
        assert_eq!(read_answer(&c, &m, t(601)), None);
    }
}
