//! The one-scan fetch's code and wait (hcp/grants/fetch-request 0.1, VTI #3030): the site's half of `hcp connect
//! --await-fetch`. The agent's HCP identity is a fresh `did:peer` reachable over TSP through its mediator
//! ([`super::identity::HcpIdentity::mint_peer`]); the code names it and a one-time request id, the phone asks its VTA
//! to fetch the request, and the VTA asks the agent over TSP. See `tests/fixtures/agent-connect/hcp-fetch.json`.
//!
//! ```text
//! https://link.trustoverip.org/t#_from=<sitePeerDid>&_id=<requestId>&_exp=<epoch seconds>&_label=<site name>
//!     &_type=/vti/flow/hcp-fetch/0.1
//! ```
//!
//! - [`FetchCode`] builds the code: exactly those members, in that order, `_c=site` last when asked, the expiry at
//!   most [`MAX_LIFETIME_SECS`] ahead. `_from` is the spec's `sitePeerDid` and `_id` its `requestId`: 32 random
//!   bytes, base64url without padding (43 characters; the spec asks for at least 128 bits). The phone sends both, as
//!   they are, in its `hcp/grants/fetch-request` to its VTA. Nothing else in the code is secret; the request id is a
//!   single-use bearer value for this one offer, which is handed over once, for the code's lifetime only.
//! - [`await_fetch`] listens on a [`SitePort`] (the identity's TSP socket, or a test's channel) until the code
//!   expires, for the one fetch ([`crate::hcp::fetch::read_leg_b`]); a fetch for another request id is refused.
//!   The first good fetch ends the wait: the caller hands the request over to that VTA, so it is handed over once.

use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use super::link::{LinkOrigin, ORIGIN_MEMBER, ORIGIN_SITE};
use super::vta_ask::{MAX_LINK_CHARS, POLL, clean_label, percent_encode};
use crate::connect::pairing::{LINK_HOST, encode_from};
use crate::hcp::clock::Clock;
use crate::hcp::fetch::{LegB, LegBRead, read_leg_b, refusal};

pub use super::vta_ask::{EXIT_EXPIRED, MAX_LIFETIME_SECS};

/// The flow type the code names. The `--await-vta` code's is `/vti/flow/vta-ask/0.1`; the phone tells them apart by
/// this.
pub const FETCH_TYPE: &str = "/vti/flow/hcp-fetch/0.1";

/// How many random bytes the request id carries.
pub const REQUEST_ID_BYTES: usize = 32;

/// The words for a code that expired with no fetch.
pub const NOT_FETCHED_WORDS: &str = "Your VTA did not fetch the request before the code expired, so nothing was \
    requested. Start again for a new code.";

/// The code's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchCode {
    /// The agent's HCP identity: the `did:peer` the VTA fetches from, which signs the request (`sitePeerDid`).
    pub site_did: String,
    /// The one-time id of the offer (`requestId`).
    pub request_id: String,
    /// When the code stops working, in seconds since the epoch.
    pub exp: i64,
    /// The site's name, as shown on the phone. May be empty (then it is left out).
    pub label: String,
    /// Where the code is asked for: a website's code carries `_c=site` after `_type`.
    pub origin: LinkOrigin,
}

impl FetchCode {
    /// A code made now for `site_did`, with a fresh request id, for `lifetime_secs` (capped at
    /// [`MAX_LIFETIME_SECS`]; at least one second).
    pub fn new(
        site_did: &str,
        label: &str,
        now: DateTime<Utc>,
        lifetime_secs: i64,
    ) -> Result<Self> {
        ensure!(
            site_did.starts_with("did:peer:"),
            "`{site_did}` is not a did:peer"
        );
        let mut bytes = [0u8; REQUEST_ID_BYTES];
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("a request id: {e}"))?;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        Ok(Self::with_request_id(
            site_did,
            &id,
            label,
            now,
            lifetime_secs,
        ))
    }

    /// [`FetchCode::new`] with the request id given (tests).
    pub fn with_request_id(
        site_did: &str,
        request_id: &str,
        label: &str,
        now: DateTime<Utc>,
        lifetime_secs: i64,
    ) -> Self {
        Self {
            site_did: site_did.to_string(),
            request_id: request_id.to_string(),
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

    /// The link, which is also what the QR code draws. Refused when it is longer than [`MAX_LINK_CHARS`].
    pub fn link(&self) -> Result<String> {
        let mut link = format!(
            "https://{LINK_HOST}/t#_from={}&_id={}&_exp={}",
            encode_from(&self.site_did),
            self.request_id,
            self.exp
        );
        if !self.label.is_empty() {
            link.push_str("&_label=");
            link.push_str(&percent_encode(&self.label));
        }
        link.push_str("&_type=");
        link.push_str(FETCH_TYPE);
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

/// The site's socket, as the wait needs it, before the VTA is known.
pub trait SitePort: Send + Sync {
    /// The next document that arrived for the identity, as JSON, or `None` when nothing came within `wait`. `Err`
    /// means the socket is gone.
    fn next(&self, wait: Duration) -> impl Future<Output = Result<Option<String>>> + Send;
    /// Sends `doc` (a refusal) to `vta_did`.
    fn send_to(&self, vta_did: &str, doc: &[u8]) -> impl Future<Output = Result<()>> + Send;
}

/// How the wait ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Fetched {
    /// A VTA fetched the code's request: hand it over to that VTA ([`crate::hcp::agent::Agent::hand_over`]).
    Fetch(Box<LegB>),
    /// The code's time passed with no fetch.
    Expired,
}

/// Listens on `port` for the VTA's fetch of `code`'s request until it arrives or the code expires, refusing (signed
/// with `key`, the identity's) a fetch for another request id, and ignoring anything that is not provably a fetch
/// for this identity. `skew` is the allowance on a fetch's `issuedAt`.
pub async fn await_fetch<P: SitePort>(
    port: &P,
    code: &FetchCode,
    key: &HolderKey,
    resolver: &TrustTaskVmResolver,
    clock: &dyn Clock,
    skew: Duration,
) -> Result<Fetched> {
    loop {
        let now = clock.now();
        let Ok(left) = (code.expires_at() - now).to_std() else {
            return Ok(Fetched::Expired);
        };
        if left.is_zero() {
            return Ok(Fetched::Expired);
        }
        let Some(text) = port.next(left.min(POLL)).await? else {
            continue;
        };
        let now = clock.now();
        if now >= code.expires_at() {
            return Ok(Fetched::Expired);
        }
        match read_leg_b(&text, &code.site_did, &code.request_id, now, skew, resolver).await {
            LegBRead::Fetch(leg_b) => return Ok(Fetched::Fetch(leg_b)),
            LegBRead::Refuse {
                leg_b,
                code: error,
                message,
            } => {
                tracing::info!(
                    vta = %leg_b.vta_did,
                    error,
                    "HCP: a fetch for another request was refused"
                );
                match refusal(&leg_b, key, error, message, now).await {
                    Ok(text) => {
                        if let Err(e) = port.send_to(&leg_b.vta_did, text.as_bytes()).await {
                            tracing::warn!(error = %e, "HCP: a refusal of a fetch was not sent");
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "HCP: a refusal of a fetch was not built"),
                }
            }
            LegBRead::Ignore(why) => {
                tracing::info!(why, "HCP: a document for the code was ignored");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str =
        "did:peer:2.Vz6Mksite.Ez6LSsite.SeyJ0IjoidHNwIiwicyI6ImRpZDp3ZWI6bWVkaWF0b3IifQ";
    const ID: &str = "u3Zq7Xb1Kc9VmT2pNw4Lr8Hs6Ye0Ja5Fd";

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn the_code_has_exactly_the_members_in_order() {
        let code = FetchCode::with_request_id(SITE, ID, "Test site", t(0), 600);
        assert_eq!(
            code.link().unwrap(),
            format!(
                "https://link.trustoverip.org/t#_from={SITE}&_id={ID}&_exp={}&_label=Test%20site&_type=/vti/flow/hcp-fetch/0.1",
                1_800_000_600
            )
        );
        let site = code.with_origin(LinkOrigin::Site).link().unwrap();
        assert!(
            site.ends_with("&_type=/vti/flow/hcp-fetch/0.1&_c=site"),
            "{site}"
        );
    }

    #[test]
    fn a_new_code_has_a_fresh_request_id_of_256_bits_and_a_capped_lifetime() {
        let a = FetchCode::new(SITE, "", t(0), 99_999).unwrap();
        let b = FetchCode::new(SITE, "", t(0), 600).unwrap();
        assert_eq!(a.request_id.len(), 43);
        assert!(
            a.request_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
        assert_ne!(a.request_id, b.request_id);
        assert_eq!(a.exp, t(MAX_LIFETIME_SECS).timestamp());
        assert!(!a.link().unwrap().contains("_label"));
        assert!(FetchCode::new("did:key:z6Mkx", "", t(0), 600).is_err());
    }
}
