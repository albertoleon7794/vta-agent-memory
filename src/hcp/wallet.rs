//! What the agent holds under each grant: the grant, every token issued under it, and the copies of context
//! disclosed under it, each with its `useUntil`. A port of the TS client's `wallet.ts`.
//!
//! Tokens live here, in memory only, and nowhere else: nothing here is `Serialize`, the wallet's `Debug` shows no
//! token, and every view handed out ([`GrantView`]) carries a token count, never a token. Only the agent, building
//! a query, reads one ([`Wallet::token_for`], crate-private).
//!
//! A grant is not used at or after its `expiresAt` (agent-connect plan D42): [`Wallet::token_for`] has no token for
//! it then, and [`Wallet::purge_expired`] forgets it.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use chrono::{DateTime, Utc};

use super::wire::{Directive, Grant};

/// How many dropped tokens [`Wallet::contains_token`] still checks for (the oldest go first).
pub const MAX_GUARDED_FORGOTTEN_TOKENS: usize = 1000;

/// A copy of one disclosed entry, as the agent keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// The provider's reference to the entry (a disclosure's `ref`, or a whole entry's `id`).
    pub reference: String,
    /// The entry's text, when its content carries a string `value`.
    pub text: Option<String>,
    pub categories: Vec<String>,
    /// The latest instant the copy may be used: the provider's `useUntil`, capped (see [`super::query`]).
    pub use_until: String,
    pub purpose: String,
    pub retrieval_id: String,
}

/// A grant as code outside the wallet may see it: no token.
#[derive(Debug, Clone, PartialEq)]
pub struct GrantView {
    pub grant_id: String,
    pub thread_id: String,
    pub grant: Grant,
    pub token_expires_at: String,
    /// How many tokens the agent holds under the grant (never the tokens).
    pub token_count: usize,
    pub copies: Vec<Copy>,
    /// The directives the last query returned, for the host to apply in code (HCP 6.4, 10.5).
    pub directives: Vec<Directive>,
}

struct Held {
    thread_id: String,
    grant: Grant,
    token_expires_at: String,
    /// Every token issued under the grant, oldest first. All stay valid until the grant ends.
    tokens: Vec<String>,
    copies: Vec<Copy>,
    directives: Vec<Directive>,
}

/// The agent's grants and tokens. See the module docs.
#[derive(Default)]
pub struct Wallet {
    held: HashMap<String, Held>,
    /// Tokens of grants the agent forgot, kept only so [`Wallet::contains_token`] still recognises one.
    forgotten: VecDeque<String>,
}

impl fmt::Debug for Wallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Wallet")
            .field("grants", &self.held.keys().collect::<Vec<_>>())
            .field("tokens", &"<redacted>")
            .finish()
    }
}

fn parse(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(t)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Whether `grant` has ended at `now`. A grant whose `expiresAt` does not parse is treated as ended.
fn ended(grant: &Grant, now: DateTime<Utc>) -> bool {
    parse(&grant.expires_at).is_none_or(|e| now >= e)
}

impl Wallet {
    /// Records a token issued under `grant` (a first grant answer, or a resubmission's new token). Returns how
    /// many tokens are now held under it.
    pub fn add_token(
        &mut self,
        thread_id: &str,
        grant: Grant,
        token: String,
        token_expires_at: String,
    ) -> usize {
        let held = self
            .held
            .entry(grant.grant_id.clone())
            .or_insert_with(|| Held {
                thread_id: thread_id.to_string(),
                grant: grant.clone(),
                token_expires_at: token_expires_at.clone(),
                tokens: Vec::new(),
                copies: Vec::new(),
                directives: Vec::new(),
            });
        held.grant = grant;
        held.token_expires_at = token_expires_at;
        if !held.tokens.contains(&token) {
            held.tokens.push(token);
        }
        held.tokens.len()
    }

    pub fn has(&self, grant_id: &str) -> bool {
        self.held.contains_key(grant_id)
    }

    /// The token presented under `grant_id`: the newest. None when the grant is not held or has ended at `now`.
    pub(crate) fn token_for(&self, grant_id: &str, now: DateTime<Utc>) -> Option<String> {
        let held = self.held.get(grant_id)?;
        if ended(&held.grant, now) {
            return None;
        }
        held.tokens.last().cloned()
    }

    /// Keeps `copies` disclosed under `grant_id`, and the `directives` the same answer carried. Nothing is kept
    /// for a grant no longer held.
    pub fn add_copies(&mut self, grant_id: &str, copies: Vec<Copy>, directives: Vec<Directive>) {
        if let Some(held) = self.held.get_mut(grant_id) {
            held.copies.extend(copies);
            held.directives = directives;
        }
    }

    /// Stops using a grant: drops its tokens and every copy disclosed under it (HCP 6.2.2, 7.6). Returns whether
    /// the agent held it.
    pub fn forget(&mut self, grant_id: &str) -> bool {
        let Some(held) = self.held.remove(grant_id) else {
            return false;
        };
        self.forgotten.extend(held.tokens);
        while self.forgotten.len() > MAX_GUARDED_FORGOTTEN_TOKENS {
            self.forgotten.pop_front();
        }
        true
    }

    /// Drops every copy whose `useUntil` has passed (HCP 7.6), and forgets every grant that has ended (D42).
    /// Returns how many copies were dropped.
    pub fn purge_expired(&mut self, now: DateTime<Utc>) -> usize {
        let ended_grants: Vec<String> = self
            .held
            .iter()
            .filter(|(_, h)| ended(&h.grant, now))
            .map(|(id, _)| id.clone())
            .collect();
        let mut dropped: usize = ended_grants
            .iter()
            .filter_map(|id| self.held.get(id))
            .map(|h| h.copies.len())
            .sum();
        for id in ended_grants {
            self.forget(&id);
        }
        for held in self.held.values_mut() {
            let before = held.copies.len();
            held.copies
                .retain(|c| parse(&c.use_until).is_some_and(|u| u > now));
            dropped += before - held.copies.len();
        }
        dropped
    }

    /// Whether `text` contains any token held, or one of the last [`MAX_GUARDED_FORGOTTEN_TOKENS`] dropped.
    pub fn contains_token(&self, text: &str) -> bool {
        self.held
            .values()
            .flat_map(|h| h.tokens.iter())
            .chain(self.forgotten.iter())
            .any(|t| !t.is_empty() && text.contains(t.as_str()))
    }

    pub fn view(&self, grant_id: &str) -> Option<GrantView> {
        let h = self.held.get(grant_id)?;
        Some(GrantView {
            grant_id: grant_id.to_string(),
            thread_id: h.thread_id.clone(),
            grant: h.grant.clone(),
            token_expires_at: h.token_expires_at.clone(),
            token_count: h.tokens.len(),
            copies: h.copies.clone(),
            directives: h.directives.clone(),
        })
    }

    /// Every grant held, ordered by grant id.
    pub fn list(&self) -> Vec<GrantView> {
        let mut ids: Vec<&String> = self.held.keys().collect();
        ids.sort();
        ids.into_iter().filter_map(|id| self.view(id)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn at(t: &str) -> DateTime<Utc> {
        parse(t).unwrap()
    }

    fn grant(id: &str, expires_at: &str) -> Grant {
        serde_json::from_value(json!({
            "grantId": id, "subject": { "id": "s" }, "authorizingPrincipal": { "id": "s" },
            "client": { "id": "did:key:z6MkAgent" }, "access": [], "grantType": "temporary",
            "issuedAt": "2026-11-30T12:00:00Z", "expiresAt": expires_at, "status": "active"
        }))
        .unwrap()
    }

    fn copy(use_until: &str) -> Copy {
        Copy {
            reference: "r".into(),
            text: Some("t".into()),
            categories: vec!["preferences".into()],
            use_until: use_until.into(),
            purpose: "p".into(),
            retrieval_id: "x".into(),
        }
    }

    #[test]
    fn tokens_are_kept_newest_last_and_never_shown() {
        let mut w = Wallet::default();
        let g = grant("g1", "2026-11-30T16:00:00Z");
        assert_eq!(
            w.add_token("th", g.clone(), "hcp_at_one".into(), "e".into()),
            1
        );
        assert_eq!(
            w.add_token("th", g.clone(), "hcp_at_two".into(), "e".into()),
            2
        );
        assert_eq!(w.add_token("th", g, "hcp_at_two".into(), "e".into()), 2);
        let now = at("2026-11-30T12:00:00Z");
        assert_eq!(w.token_for("g1", now).as_deref(), Some("hcp_at_two"));
        let shown = format!("{w:?} {:?} {:?}", w.view("g1"), w.list());
        assert!(!shown.contains("hcp_at_"), "{shown}");
        assert_eq!(w.view("g1").unwrap().token_count, 2);
    }

    #[test]
    fn a_grant_is_not_used_at_its_expires_at() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            "e".into(),
        );
        assert!(w.token_for("g1", at("2026-11-30T15:59:59Z")).is_some());
        assert!(w.token_for("g1", at("2026-11-30T16:00:00Z")).is_none());
        assert!(w.has("g1"), "still held until purged");
        w.purge_expired(at("2026-11-30T16:00:00Z"));
        assert!(!w.has("g1"));
        assert!(w.contains_token("…hcp_at_one…"), "still guarded");
    }

    #[test]
    fn forgetting_drops_tokens_and_copies_but_the_guard_still_knows_the_tokens() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            "e".into(),
        );
        w.add_copies("g1", vec![copy("2026-11-30T13:00:00Z")], Vec::new());
        assert!(w.forget("g1"));
        assert!(!w.forget("g1"));
        assert!(w.view("g1").is_none());
        assert!(w.contains_token("x hcp_at_one y"));
        assert!(!w.contains_token("hcp_at_on"));
        w.add_copies("g1", vec![copy("2026-11-30T13:00:00Z")], Vec::new());
        assert!(w.list().is_empty(), "no copies kept for a grant not held");
    }

    #[test]
    fn the_guard_remembers_only_the_last_dropped_tokens() {
        let mut w = Wallet::default();
        for i in 0..=MAX_GUARDED_FORGOTTEN_TOKENS {
            let id = format!("g{i}");
            w.add_token(
                "th",
                grant(&id, "2026-11-30T16:00:00Z"),
                format!("hcp_at_[{i}]"),
                "e".into(),
            );
            w.forget(&id);
        }
        assert!(!w.contains_token("hcp_at_[0]"));
        assert!(w.contains_token("hcp_at_[1]"));
        assert!(w.contains_token(&format!("hcp_at_[{MAX_GUARDED_FORGOTTEN_TOKENS}]")));
    }

    #[test]
    fn expired_copies_are_purged() {
        let mut w = Wallet::default();
        w.add_token(
            "th",
            grant("g1", "2026-11-30T16:00:00Z"),
            "hcp_at_one".into(),
            "e".into(),
        );
        w.add_copies(
            "g1",
            vec![copy("2026-11-30T13:00:00Z"), copy("2026-11-30T14:00:00Z")],
            Vec::new(),
        );
        assert_eq!(w.purge_expired(at("2026-11-30T13:00:00Z")), 1);
        assert_eq!(w.view("g1").unwrap().copies.len(), 1);
    }
}
