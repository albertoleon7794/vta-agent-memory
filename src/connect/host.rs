//! The host contract (agent connect plan §3.18): what a front-end must do for the core, and nothing about which
//! model or product the host is.
//!
//! The core owns the parts that decide trust — the sender gate (only the owner's chat DID and the owner's persona
//! are acted on), the inbox and the reply — and a front-end exposes them. What only a host can do is in
//! [`HostContract`]: hand an accepted event to its model, and, where the host can, deny tools while a stranger's
//! text is being handled. A host that cannot deny tools leaves "Answers other people" off (the plan's D23).

use std::fmt;
use std::sync::{Arc, Mutex};

/// Who an inbound event is from, as the core's sender gate decided it. Nothing else reaches a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderRole {
    /// The owner: their chat DID, or a room record authored by their persona.
    Owner,
    /// Someone the owner let the agent answer ("Answers other people" on): fenced, and answered from its text alone.
    Other,
}

impl SenderRole {
    /// The value a front-end puts in an event's metadata (`sender_role`).
    pub fn as_str(self) -> &'static str {
        match self {
            SenderRole::Owner => "owner",
            SenderRole::Other => "other",
        }
    }
}

/// An event the sender gate accepted, as the core hands it to a host: already fenced, sized and attributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundEvent {
    /// The text for the model, fenced by the core where it is data rather than the owner's own words.
    pub text: String,
    /// Who it is from.
    pub sender_role: SenderRole,
    /// The authenticated sender: the owner's chat DID, or a record's author.
    pub from_did: String,
    /// The room it came from, for a room record; absent for the owner's chat.
    pub room: Option<String>,
    /// What it is (`chat`, `mention`, ...): an identifier, never free text.
    pub kind: String,
}

/// Whether the turn a host is running may use tools beyond the core's `reply` (plan §3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnTrust {
    /// The owner's turn: the host's own rules apply.
    Owner,
    /// A stranger's text is being handled: every tool but `reply` is denied, where the host can.
    Other,
}

/// What a host could not do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// This host has no way to do it (for example, it cannot deny tools).
    Unsupported(&'static str),
    /// It tried and failed: said, never retried in a way that could repeat an event.
    Failed(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Unsupported(what) => write!(f, "this host cannot {what}"),
            HostError::Failed(why) => write!(f, "the host failed: {why}"),
        }
    }
}

impl std::error::Error for HostError {}

/// What every front-end implements. The core calls it; nothing in it names a model, a vendor or a product.
pub trait HostContract {
    /// Hands an accepted event to the host's model. A host that drops events silently (a channel that was not
    /// registered) must still return `Ok` only when it handed the event on; the core keeps it in the inbox either way.
    fn deliver(&self, event: &InboundEvent) -> Result<(), HostError>;

    /// Whether this host can deny tools for a turn. Without it, "Answers other people" stays off.
    fn can_deny_tools(&self) -> bool {
        false
    }

    /// Marks the turn the host is running, so a host that can denies every tool but `reply` on a stranger's turn.
    fn set_turn_trust(&self, trust: TurnTrust) -> Result<(), HostError> {
        match trust {
            TurnTrust::Owner => Ok(()),
            TurnTrust::Other => Err(HostError::Unsupported("deny tools")),
        }
    }
}

/// The longest `product` the heartbeat carries, in characters.
pub const HOST_PRODUCT_MAX: usize = 40;
/// The longest `model` the heartbeat carries, in characters.
pub const HOST_MODEL_MAX: usize = 60;
/// Set to `0`, `false`, `no` or `off` to leave the host claim out of the heartbeat.
pub const REPORT_HOST_ENV: &str = "VTA_AGENT_MEMORY_REPORT_HOST";

/// What a front-end says it runs on: two opaque strings the core passes through to the heartbeat and never
/// interprets. It is the agent's own statement, for display only; nothing in the core depends on its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostClaim {
    pub product: String,
    pub model: Option<String>,
}

/// Trim, drop control, format (bidi, zero-width) and line-break characters, collapse whitespace, cap at `max`
/// characters. `None` when nothing is left.
fn clean(raw: &str, max: usize) -> Option<String> {
    let kept: String = raw
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !is_format_char(*c))
        .collect();
    let joined = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    let capped: String = joined.chars().take(max).collect();
    let capped = capped.trim_end().to_string();
    (!capped.is_empty()).then_some(capped)
}

/// Bidi controls, zero-width characters, the BOM and the other invisible format characters.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}')
}

impl HostClaim {
    /// A claim from the strings a front-end has, cleaned and capped; `None` when `product` is empty after cleaning.
    /// An empty `model` is left out.
    pub fn new(product: &str, model: Option<&str>) -> Option<Self> {
        Some(Self {
            product: clean(product, HOST_PRODUCT_MAX)?,
            model: model.and_then(|m| clean(m, HOST_MODEL_MAX)),
        })
    }

    /// The `host` member of a heartbeat at 1.1.
    pub fn to_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        m.insert("product".into(), serde_json::json!(self.product));
        if let Some(model) = &self.model {
            m.insert("model".into(), serde_json::json!(model));
        }
        serde_json::Value::Object(m)
    }
}

/// Whether the owner has left the host claim out (`REPORT_HOST_ENV`).
pub fn report_host_off() -> bool {
    matches!(
        std::env::var(REPORT_HOST_ENV)
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("0" | "false" | "no" | "off")
    )
}

/// Where a front-end puts its [`HostClaim`] for the owner to send. Shared: an MCP client's name arrives after the
/// owner has started. Empty (the default) means no claim is sent and the heartbeat stays at 1.0.
#[derive(Debug, Clone, Default)]
pub struct HostClaimCell(Arc<Mutex<Option<HostClaim>>>);

impl HostClaimCell {
    pub fn set(&self, claim: Option<HostClaim>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = claim;
    }

    /// The claim to send now: none when it is switched off.
    pub fn get(&self) -> Option<HostClaim> {
        if report_host_off() {
            return None;
        }
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A host that can do nothing but deliver: the least a front-end implements.
    struct Minimal(RefCell<Vec<InboundEvent>>);
    impl HostContract for Minimal {
        fn deliver(&self, event: &InboundEvent) -> Result<(), HostError> {
            self.0.borrow_mut().push(event.clone());
            Ok(())
        }
    }

    fn event(role: SenderRole) -> InboundEvent {
        InboundEvent {
            text: "hello".into(),
            sender_role: role,
            from_did: "did:key:z6MkOwner".into(),
            room: None,
            kind: "chat".into(),
        }
    }

    #[test]
    fn a_host_that_only_delivers_cannot_deny_tools_and_says_so_for_a_strangers_turn() {
        let host = Minimal(RefCell::new(vec![]));
        host.deliver(&event(SenderRole::Owner)).unwrap();
        assert_eq!(host.0.borrow().len(), 1);
        assert!(!host.can_deny_tools());
        // An owner's turn needs nothing from it; a stranger's turn is refused, so the core keeps the setting off.
        assert_eq!(host.set_turn_trust(TurnTrust::Owner), Ok(()));
        assert_eq!(
            host.set_turn_trust(TurnTrust::Other),
            Err(HostError::Unsupported("deny tools"))
        );
    }

    #[test]
    fn a_host_claim_is_cleaned_and_capped() {
        let c = HostClaim::new(" Co\u{202E}de\u{200B}x \n\t", Some("gpt\u{0007}-5\n")).unwrap();
        assert_eq!(c.product, "Codex");
        assert_eq!(c.model.as_deref(), Some("gpt-5"));
        let long = "a".repeat(200);
        let c = HostClaim::new(&long, Some(&long)).unwrap();
        assert_eq!(c.product.chars().count(), HOST_PRODUCT_MAX);
        assert_eq!(c.model.unwrap().chars().count(), HOST_MODEL_MAX);
        assert!(HostClaim::new("\u{200B} \n", None).is_none());
        assert_eq!(HostClaim::new("x", Some("  ")).unwrap().model, None);
    }

    #[test]
    fn sender_roles_are_the_metadata_values_front_ends_send() {
        assert_eq!(SenderRole::Owner.as_str(), "owner");
        assert_eq!(SenderRole::Other.as_str(), "other");
    }
}
