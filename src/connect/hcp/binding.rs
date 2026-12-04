//! The binding between the agent's chat identity and its separate HCP identity: one control message,
//! `keyring/agent/hcp-binding/1.0`, sent over the chat the introduction opens, so the wallet can show the two as one
//! agent. (Plan §11 Q11; Keyring's reader is a later change there. The exact members below are proposed with the
//! shared vector `tests/fixtures/agent-connect/hcp-binding.json`, which this crate writes and Keyring may adopt or
//! correct.)
//!
//! **The document** is `{ type, agent, hcpClient, vta, issuedAt }`: the agent's chat identity (`K_a`), the HCP
//! `did:key`, the VTA's DID and when it was made.
//!
//! **Two signatures.** The binding travels as the payload of the ordinary signed envelope ([`crate::connect::envelope`]),
//! so `K_a` signs it as it signs every message to the wallet. The payload is the document without its `type` (the
//! envelope's own type names it) plus `hcpProof`: the HCP key's Data Integrity proof (`eddsa-jcs-2022`,
//! `assertionMethod`) over the whole document, `type` included. The message therefore names both identities and is
//! signed by each, so it is made only by a process that holds both keys.
//!
//! **The payload** is `{ version, agent, hcpClient, vta, issuedAt, hcpProof }`. [`check_payload`] reads it in this
//! order, one reason each: `version`, `missing`, `extraMember`, `agent`, `hcpClient`, `vta`, `issuedAt`,
//! `countersignature`. `agent` is the envelope's issuer and `issuedAt` the envelope's own.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::{HolderKey, sign_object_for_assertion};

use super::link::is_ed25519_did_key;
use crate::connect::envelope::{self, wire_timestamp};

/// The binding's type, at this version.
pub const HCP_BINDING: &str = "keyring/agent/hcp-binding/1.0";

const MEMBERS: [&str; 6] = [
    "version",
    "agent",
    "hcpClient",
    "vta",
    "issuedAt",
    "hcpProof",
];

/// A binding as a receiver reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub agent: String,
    pub hcp_client: String,
    pub vta: String,
    pub issued_at: String,
}

/// Why a payload is not a binding: the first rule it breaks, in the module's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingProblem {
    Version,
    Missing,
    ExtraMember,
    Agent,
    HcpClient,
    Vta,
    IssuedAt,
    Countersignature,
}

impl BindingProblem {
    /// The vector's spelling.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Missing => "missing",
            Self::ExtraMember => "extraMember",
            Self::Agent => "agent",
            Self::HcpClient => "hcpClient",
            Self::Vta => "vta",
            Self::IssuedAt => "issuedAt",
            Self::Countersignature => "countersignature",
        }
    }
}

/// What the receiver knows from outside the payload.
pub struct Expect<'a> {
    /// The envelope's issuer: the chat identity the binding must name as `agent`.
    pub agent: &'a str,
    /// The VTA the agent is paired to.
    pub vta: &'a str,
    /// The envelope's `issuedAt`, as written.
    pub issued_at: &'a str,
}

/// The document the HCP key signs.
fn document(agent: &str, hcp_client: &str, vta: &str, issued_at: &str) -> Value {
    json!({
        "type": HCP_BINDING,
        "agent": agent,
        "hcpClient": hcp_client,
        "vta": vta,
        "issuedAt": issued_at,
    })
}

/// The payload for the envelope: the document (without `type`) and the HCP key's proof over it.
pub async fn build_payload(
    hcp_key: &HolderKey,
    agent: &str,
    vta: &str,
    issued_at: DateTime<Utc>,
) -> anyhow::Result<Map<String, Value>> {
    let at = wire_timestamp(issued_at);
    let mut doc = document(agent, hcp_key.holder_did(), vta, &at);
    sign_object_for_assertion(&mut doc, hcp_key)
        .await
        .map_err(|e| anyhow::anyhow!("signing the binding with the HCP key: {e}"))?;
    let mut payload = doc.as_object().cloned().unwrap_or_default();
    payload.remove("type");
    let proof = payload.remove("proof").unwrap_or(Value::Null);
    payload.insert("hcpProof".into(), proof);
    Ok(payload)
}

/// The signed envelope to `recipient` (Keyring's chat identity): `K_a` signs it, the HCP key countersigns inside.
pub async fn sign(
    agent_key: &HolderKey,
    hcp_key: &HolderKey,
    vta: &str,
    recipient: &str,
    id: &str,
    now: DateTime<Utc>,
) -> anyhow::Result<Value> {
    let payload = build_payload(hcp_key, agent_key.holder_did(), vta, now).await?;
    envelope::sign(agent_key, HCP_BINDING, id, recipient, now, payload).await
}

/// Read a payload by the module's rules. Pure but for the proof check, which resolves a `did:key` only.
pub async fn check_payload(
    payload: &Map<String, Value>,
    expect: &Expect<'_>,
) -> Result<Binding, BindingProblem> {
    let text = |m: &str| payload.get(m).and_then(Value::as_str);
    let minor_ok = text("version").is_some_and(|v| {
        v.strip_prefix("1.")
            .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
    });
    if !minor_ok {
        return Err(BindingProblem::Version);
    }
    if MEMBERS.iter().any(|m| !payload.contains_key(*m)) {
        return Err(BindingProblem::Missing);
    }
    if payload.keys().any(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(BindingProblem::ExtraMember);
    }
    let (agent, hcp, vta, at) = (
        text("agent").unwrap_or_default(),
        text("hcpClient").unwrap_or_default(),
        text("vta").unwrap_or_default(),
        text("issuedAt").unwrap_or_default(),
    );
    if agent != expect.agent {
        return Err(BindingProblem::Agent);
    }
    if !is_ed25519_did_key(hcp) || hcp == agent {
        return Err(BindingProblem::HcpClient);
    }
    if vta.is_empty() || vta != expect.vta {
        return Err(BindingProblem::Vta);
    }
    if at != expect.issued_at {
        return Err(BindingProblem::IssuedAt);
    }
    let mut doc = document(agent, hcp, vta, at);
    doc["proof"] = payload["hcpProof"].clone();
    // The proof must name the HCP key itself before it is verified, so verifying resolves no other DID.
    if !crate::connect::vdc::signed_by(&doc, hcp) {
        return Err(BindingProblem::Countersignature);
    }
    match verify_trust_task_proof_value(&doc, &TrustTaskVmResolver::did_key_only()).await {
        Ok(signer) if signer == hcp => {}
        _ => return Err(BindingProblem::Countersignature),
    }
    Ok(Binding {
        agent: agent.into(),
        hcp_client: hcp.into(),
        vta: vta.into(),
        issued_at: at.into(),
    })
}
