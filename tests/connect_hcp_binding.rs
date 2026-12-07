//! The HCP binding (`keyring/agent/hcp-binding/1.0`): the agent's chat identity and its separate HCP identity, tied by
//! one signed chat message. Held to `tests/fixtures/agent-connect/hcp-binding.json`, which this crate **writes** (the
//! wallet repository has no binding vector yet): every refusal is refused for its stated reason, in the module's order;
//! the valid envelope's two signatures verify; and what the plugin builds reads back as a binding. Plus the owner's
//! part: one binding per pairing, kept across a restart.
//!
//! To rewrite the fixture after a deliberate change: `WRITE_HCP_BINDING_VECTOR=1 cargo test --features hcp --test
//! connect_hcp_binding write_the_vector`. Signatures are deterministic for fixed keys but carry a `created` time, so a
//! rewrite changes them; the checks below never compare signature bytes.

#![cfg(feature = "hcp")]

use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use vta_agent_memory::connect::hcp::binding::{
    Binding, BindingProblem, Expect, HCP_BINDING, build_payload, check_payload, sign,
};
use vta_agent_memory::connect::mediator::InboundSink;
use vta_agent_memory::connect::owner::Owner;
use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};
use vta_sdk::trust_task_sign::HolderKey;

const VTA: &str = "did:webvh:QmVta:vta.example.org";
const CHAT: &str = "did:key:z6Mkr9dGiA2FQnEMNrMmcg4TQ6DJXQtfRbyTbTGAQ5rP4Z6y";
const ENVELOPE_ID: &str = "urn:uuid:00000000-0000-4000-8000-000000000b11";

fn seed(name: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(format!("keyring agent-connect vectors hcp-binding 1: {name}").as_bytes()).into()
}

/// A test key from a fixed seed: its `did:key` and the holder key.
fn key(name: &str) -> (String, HolderKey) {
    let seed = seed(name);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&public)
    );
    let private = multibase::encode(multibase::Base::Base58Btc, seed);
    let holder = HolderKey::from_did_key(&did, private).unwrap();
    (did, holder)
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/agent-connect/hcp-binding.json")
}

fn vectors() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture_path()).unwrap()).unwrap()
}

fn obj(v: &Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn problem(code: &str) -> BindingProblem {
    use BindingProblem::*;
    [
        Version,
        Missing,
        ExtraMember,
        Agent,
        HcpClient,
        Vta,
        IssuedAt,
        Countersignature,
    ]
    .into_iter()
    .find(|p| p.code() == code)
    .unwrap_or_else(|| panic!("no problem named {code:?}"))
}

fn expect<'a>(v: &'a Value) -> Expect<'a> {
    Expect {
        agent: v["expect"]["agent"].as_str().unwrap(),
        vta: v["expect"]["vta"].as_str().unwrap(),
        issued_at: v["expect"]["issuedAt"].as_str().unwrap(),
    }
}

/// The cases, made from the valid payload by one change each.
async fn refusals(valid: &Map<String, Value>) -> Vec<Value> {
    let (agent_did, agent_key) = key("agent");
    let (other_hcp, other_hcp_key) = key("otherHcp");
    let issued = valid["issuedAt"].as_str().unwrap().to_string();
    let mut cases = Vec::new();
    let mut add = |name: &str, reason: &str, change: &dyn Fn(&mut Map<String, Value>)| {
        let mut p = valid.clone();
        change(&mut p);
        cases.push(json!({ "name": name, "reason": reason, "payload": p }));
    };
    add("a later major", "version", &|p| {
        p.insert("version".into(), json!("2.0"));
    });
    add("a version with no minor digits", "version", &|p| {
        p.insert("version".into(), json!("1.x"));
    });
    add("no countersignature", "missing", &|p| {
        p.remove("hcpProof");
    });
    add("no hcpClient", "missing", &|p| {
        p.remove("hcpClient");
    });
    add("an extra member", "extraMember", &|p| {
        p.insert("note".into(), json!("x"));
    });
    add("another agent", "agent", &|p| {
        p.insert("agent".into(), json!(other_hcp));
    });
    add(
        "an hcpClient that is not an Ed25519 did:key",
        "hcpClient",
        &|p| {
            p.insert("hcpClient".into(), json!("did:web:example.org"));
        },
    );
    add("an hcpClient that is the agent itself", "hcpClient", &|p| {
        p.insert("hcpClient".into(), json!(agent_did));
    });
    add("another VTA", "vta", &|p| {
        p.insert("vta".into(), json!("did:webvh:QmOther:vta.example.org"));
    });
    add("an issuedAt that is not the envelope's", "issuedAt", &|p| {
        p.insert("issuedAt".into(), json!("2026-12-04T10:00:01Z"));
    });
    add(
        "another hcpClient, the countersignature unchanged",
        "countersignature",
        &|p| {
            p.insert("hcpClient".into(), json!(other_hcp));
        },
    );
    let tampered = {
        let mut proof = valid["hcpProof"].clone();
        let v = proof["proofValue"].as_str().unwrap().to_string();
        let flipped = if v.ends_with('1') { "2" } else { "1" };
        proof["proofValue"] = json!(format!("{}{flipped}", &v[..v.len() - 1]));
        proof
    };
    add(
        "a countersignature with a damaged value",
        "countersignature",
        &|p| {
            p.insert("hcpProof".into(), tampered.clone());
        },
    );
    // The agent's own key countersigns instead of the HCP key: the HCP identity's own key is the one that signs.
    let mut by_agent = json!({
        "type": HCP_BINDING, "agent": agent_did, "hcpClient": valid["hcpClient"],
        "vta": valid["vta"], "issuedAt": issued,
    });
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut by_agent, &agent_key)
        .await
        .unwrap();
    add(
        "countersigned by the agent's key, not the HCP key",
        "countersignature",
        &|p| {
            p.insert("hcpProof".into(), by_agent["proof"].clone());
        },
    );
    // Another HCP key signs the same document: its proof names another did:key.
    let mut by_other = json!({
        "type": HCP_BINDING, "agent": agent_did, "hcpClient": valid["hcpClient"],
        "vta": valid["vta"], "issuedAt": issued,
    });
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut by_other, &other_hcp_key)
        .await
        .unwrap();
    add(
        "countersigned by another HCP key",
        "countersignature",
        &|p| {
            p.insert("hcpProof".into(), by_other["proof"].clone());
        },
    );
    cases
}

/// T18's "a bad signature", on the envelope: the agent's signature damaged, and a payload member changed after signing.
fn envelope_refusals(valid: &Value) -> Vec<Value> {
    let mut damaged = valid.clone();
    let proof_value = damaged["proof"]["proofValue"].as_str().unwrap().to_string();
    let last = if proof_value.ends_with('2') { '3' } else { '2' };
    damaged["proof"]["proofValue"] =
        json!(format!("{}{last}", &proof_value[..proof_value.len() - 1]));
    let mut changed = valid.clone();
    changed["payload"]["vta"] = json!("did:webvh:QmOther:vta.example.org");
    vec![
        json!({ "name": "the agent's signature damaged", "envelope": damaged, "reason": "signature" }),
        json!({ "name": "a payload member changed after the agent signed", "envelope": changed, "reason": "signature" }),
    ]
}

#[tokio::test]
#[ignore = "writes the fixture; run with WRITE_HCP_BINDING_VECTOR=1"]
async fn write_the_vector() {
    if std::env::var("WRITE_HCP_BINDING_VECTOR").is_err() {
        return;
    }
    let (agent_did, agent_key) = key("agent");
    let (hcp_did, hcp_key) = key("hcp");
    let (other_hcp, _) = key("otherHcp");
    let now = at("2026-12-04T10:00:00Z");
    let envelope = sign(&agent_key, &hcp_key, VTA, CHAT, ENVELOPE_ID, now)
        .await
        .unwrap();
    let valid = obj(&envelope["payload"]);
    let cases = refusals(&valid).await;
    let doc = json!({
        "description": "The agent's binding of its chat identity to its separate HCP identity (agent-connect plan §11 Q11; bam-3 §1.1). Written by the plugin (vta-agent-memory), not by keyring-wallet: Keyring may adopt it or correct it. Test keys only, from the fixed seeds named in `seeds`.",
        "version": 1,
        "type": HCP_BINDING,
        "rules": {
            "carriage": "one control message over the one-to-one chat the introduction opens: the signed envelope of control-messages.json, type keyring/agent/hcp-binding/1.0, issuer = agent, recipient = Keyring's chatDid",
            "document": "{ type, agent, hcpClient, vta, issuedAt }: the agent's chat did:key (K_a), the HCP did:key, the VTA's DID, the time it was made",
            "payload": "{ version, agent, hcpClient, vta, issuedAt, hcpProof }: the document without type, and hcpProof, the HCP key's DataIntegrityProof (eddsa-jcs-2022, assertionMethod, verificationMethod = hcpClient) over the whole document, type included, as the JCS of the object with no proof member",
            "signatures": "K_a signs the envelope, so it covers the payload and hcpProof; the HCP key signs the document. A binding is accepted only when both verify",
            "order": "version, missing, extraMember, agent, hcpClient, vta, issuedAt, countersignature: each check before the last only refuses; the receiver then, by its own records, matches agent to a live AgentConnection on vta and hcpClient to an HcpConnection (not part of this vector)",
            "version": "1.<digits>; a later minor may add members, never lack one",
            "agent": "the envelope's issuer, exactly",
            "hcpClient": "an Ed25519 did:key (z6Mk...), not the agent",
            "vta": "the VTA the receiver has the agent paired to",
            "issuedAt": "the envelope's issuedAt, exactly",
            "countersignature": "the proof names hcpClient itself as its verificationMethod before it is verified, then verifies as hcpClient"
        },
        "seeds": {
            "note": "SHA-256 of 'keyring agent-connect vectors hcp-binding 1: <name>', as the Ed25519 seed",
            "agent": "agent", "hcp": "hcp", "otherHcp": "otherHcp"
        },
        "dids": { "agent": agent_did, "hcpClient": hcp_did, "otherHcpClient": other_hcp, "keyringChat": CHAT },
        "expect": { "agent": agent_did, "vta": VTA, "issuedAt": "2026-12-04T10:00:00Z" },
        "valid": { "name": "a binding at 1.0", "envelope": envelope, "payload": valid },
        "refuse": cases,
        "refuseEnvelope": envelope_refusals(&envelope),
    });
    std::fs::write(
        fixture_path(),
        serde_json::to_string_pretty(&doc).unwrap() + "\n",
    )
    .unwrap();
}

#[tokio::test]
async fn the_valid_payload_reads_as_its_binding() {
    let v = vectors();
    assert_eq!(v["type"], HCP_BINDING);
    let payload = obj(&v["valid"]["payload"]);
    assert_eq!(
        check_payload(&payload, &expect(&v)).await,
        Ok(Binding {
            agent: v["dids"]["agent"].as_str().unwrap().into(),
            hcp_client: v["dids"]["hcpClient"].as_str().unwrap().into(),
            vta: VTA.into(),
            issued_at: "2026-12-04T10:00:00Z".into(),
        })
    );
}

#[tokio::test]
async fn every_refusal_is_refused_for_its_stated_reason() {
    let v = vectors();
    let refuse = v["refuse"].as_array().unwrap();
    assert_eq!(refuse.len(), 14);
    for case in refuse {
        assert_eq!(
            check_payload(&obj(&case["payload"]), &expect(&v)).await,
            Err(problem(case["reason"].as_str().unwrap())),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn the_valid_envelope_is_signed_by_the_agent_and_addressed_to_keyring() {
    let v = vectors();
    let env = &v["valid"]["envelope"];
    assert_eq!(env["type"], HCP_BINDING);
    assert_eq!(env["issuer"], v["dids"]["agent"]);
    assert_eq!(env["recipient"], v["dids"]["keyringChat"]);
    assert_eq!(env["issuedAt"], v["expect"]["issuedAt"]);
    assert_eq!(env["payload"], v["valid"]["payload"]);
    let signer = verify_trust_task_proof_value(env, &TrustTaskVmResolver::did_key_only())
        .await
        .unwrap();
    assert_eq!(signer, v["dids"]["agent"].as_str().unwrap());
}

#[tokio::test]
async fn every_envelope_refusal_fails_the_agents_signature() {
    // bam-3 T18's "a bad signature": the binding's envelope does not verify under K_a, so the receiver drops it.
    let v = vectors();
    let cases = v["refuseEnvelope"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        assert_eq!(case["reason"], "signature");
        assert!(
            verify_trust_task_proof_value(&case["envelope"], &TrustTaskVmResolver::did_key_only())
                .await
                .is_err(),
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
async fn an_envelope_with_its_payload_changed_no_longer_verifies_under_the_agents_key() {
    let v = vectors();
    let mut env = v["valid"]["envelope"].clone();
    env["payload"]["vta"] = json!("did:webvh:QmOther:vta.example.org");
    assert!(
        verify_trust_task_proof_value(&env, &TrustTaskVmResolver::did_key_only())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn what_the_plugin_builds_reads_back_and_its_envelope_verifies() {
    let (agent_did, agent_key) = key("agent");
    let (hcp_did, hcp_key) = key("hcp");
    let now = at("2026-12-04T11:30:00Z");
    let envelope = sign(&agent_key, &hcp_key, VTA, CHAT, ENVELOPE_ID, now)
        .await
        .unwrap();
    let payload = obj(&envelope["payload"]);
    let at_s = "2026-12-04T11:30:00Z";
    let got = check_payload(
        &payload,
        &Expect {
            agent: &agent_did,
            vta: VTA,
            issued_at: at_s,
        },
    )
    .await
    .unwrap();
    assert_eq!(got.hcp_client, hcp_did);
    assert_eq!(payload["version"], "1.0");
    assert_eq!(envelope["issuedAt"], at_s);
    let signer = verify_trust_task_proof_value(&envelope, &TrustTaskVmResolver::did_key_only())
        .await
        .unwrap();
    assert_eq!(signer, agent_did);
    // The payload alone has the same members, but the envelope's `version`.
    let mut again = build_payload(&hcp_key, &agent_did, VTA, now).await.unwrap();
    again.insert("version".into(), json!("1.0"));
    assert_eq!(
        again.keys().collect::<std::collections::BTreeSet<_>>(),
        payload.keys().collect::<std::collections::BTreeSet<_>>()
    );
}

/// The owner's part: a binding is queued once for a pairing and not
/// without an introduction, the agent's key or the HCP key.
mod owner {
    use super::*;
    use vta_agent_memory::connect::introduction::Introduction;

    fn introduce(config: &Path, chat_did: &str, id: u32) {
        let introduction = Introduction {
            id: format!("urn:uuid:00000000-0000-4000-8000-{id:012}"),
            issued_at: Utc::now(),
            chat_did: chat_did.into(),
            owner_persona_did: "did:key:z6MkmPWFdqsD1P8hwxfqenM967xtrcCvBh59yAybUV4qJqHC".into(),
            mediator_did: "did:webvh:QmMediator:mailbox.example.org".into(),
            vta_did: VTA.into(),
        };
        std::fs::write(
            vta_agent_memory::connect::owner::introduction_path(config),
            serde_json::to_string(&introduction).unwrap(),
        )
        .unwrap();
    }

    fn bindings(sink: &mut Owner) -> Vec<Value> {
        sink.take_outgoing()
            .into_iter()
            .filter(|o| o.msg_type == HCP_BINDING)
            .map(|o| o.body)
            .collect()
    }

    fn open(config: &Path, with_hcp: bool) -> Owner {
        let (agent_did, agent_key) = key("agent");
        let owner = Owner::open(config, agent_did, VTA, Utc::now())
            .unwrap()
            .with_agent_key(agent_key);
        if with_hcp {
            owner.with_hcp_binding(key("hcp").1)
        } else {
            owner
        }
    }

    #[tokio::test]
    async fn one_binding_per_pairing_kept_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        introduce(&config, CHAT, 1);
        let mut owner = open(&config, true);
        assert!(owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        let first = bindings(&mut owner);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["recipient"], CHAT);
        assert_eq!(first[0]["type"], HCP_BINDING);
        // Not again, and not after a restart (one process at a time holds the seen-id store).
        assert!(!owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        drop(owner);
        let mut restarted = open(&config, true);
        assert!(
            !restarted
                .queue_hcp_binding_if_due(Utc::now())
                .await
                .unwrap()
        );
        drop(restarted);
        // A new chat identity is a new pairing.
        introduce(
            &config,
            "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            2,
        );
        let mut repaired = open(&config, true);
        assert!(repaired.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert_eq!(bindings(&mut repaired).len(), 1);
    }

    /// The HCP identity is minted on the first `context_query`, after `serve`'s owner opened: the binding goes out
    /// at the next refill, not only after a restart. The key is read only while none is held.
    #[tokio::test]
    async fn a_key_minted_after_the_owner_opened_is_bound_at_the_next_refill() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let minted: Arc<Mutex<Option<HolderKey>>> = Arc::default();
        let reads = Arc::new(AtomicUsize::new(0));
        // An owner whose lookup answers what `minted` holds, counting each read.
        let open_lookup = |config: &Path| {
            let (minted, reads) = (minted.clone(), reads.clone());
            let (agent_did, agent_key) = key("agent");
            Owner::open(config, agent_did, VTA, Utc::now())
                .unwrap()
                .with_agent_key(agent_key)
                .with_hcp_binding_lookup(Box::new(move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                    minted.lock().unwrap().clone()
                }))
        };
        let mut owner = open_lookup(&config);
        // Before an introduction the key is not read at all.
        assert!(!owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        drop(owner);
        introduce(&config, CHAT, 1);
        let mut owner = open_lookup(&config);
        // No HCP identity yet: nothing is queued, and each refill looks again.
        assert!(!owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert!(!owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert!(bindings(&mut owner).is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 2);
        // The first `context_query` mints it: the next refill queues the binding, as a key given at open would.
        *minted.lock().unwrap() = Some(key("hcp").1);
        assert!(owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        let body = bindings(&mut owner).remove(0);
        assert_eq!(body["recipient"], CHAT);
        let (agent_did, _) = key("agent");
        let (hcp_did, _) = key("hcp");
        let got = check_payload(
            &obj(&body["payload"]),
            &Expect {
                agent: &agent_did,
                vta: VTA,
                issued_at: body["issuedAt"].as_str().unwrap(),
            },
        )
        .await
        .unwrap();
        assert_eq!(got.hcp_client, hcp_did);
        assert_eq!(reads.load(Ordering::SeqCst), 3);
        // Held now: not queued again, and not read again.
        assert!(!owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert_eq!(reads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn nothing_is_queued_without_an_introduction_the_hcp_key_or_the_agents_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let mut none = open(&config, true);
        assert!(!none.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        assert!(bindings(&mut none).is_empty());
        drop(none);
        introduce(&config, CHAT, 1);
        let mut no_hcp = open(&config, false);
        assert!(!no_hcp.queue_hcp_binding_if_due(Utc::now()).await.unwrap());
        drop(no_hcp);
        let (agent_did, _) = key("agent");
        let mut no_agent_key = Owner::open(&config, agent_did, VTA, Utc::now())
            .unwrap()
            .with_hcp_binding(key("hcp").1);
        assert!(
            !no_agent_key
                .queue_hcp_binding_if_due(Utc::now())
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn the_queued_binding_verifies_as_the_agents_and_names_the_hcp_key() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        introduce(&config, CHAT, 1);
        let mut owner = open(&config, true);
        owner.queue_hcp_binding_if_due(Utc::now()).await.unwrap();
        let body = bindings(&mut owner).remove(0);
        let (agent_did, _) = key("agent");
        let (hcp_did, _) = key("hcp");
        let payload = obj(&body["payload"]);
        let got = check_payload(
            &payload,
            &Expect {
                agent: &agent_did,
                vta: VTA,
                issued_at: body["issuedAt"].as_str().unwrap(),
            },
        )
        .await
        .unwrap();
        assert_eq!(got.hcp_client, hcp_did);
        let signer = verify_trust_task_proof_value(&body, &TrustTaskVmResolver::did_key_only())
            .await
            .unwrap();
        assert_eq!(signer, agent_did);
    }
}
