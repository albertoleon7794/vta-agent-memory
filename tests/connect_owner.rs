//! The session's owner: nothing is taken before an introduction from the entry's granter, an introduction is kept
//! across a restart and refused twice, chat from the introduced `chatDid` is kept, the mediator's refusals stop sends,
//! and a new pairing starts a seen-id store dated before its link was shown.

use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vta_agent_memory::connect::envelope::{sign, types};
use vta_agent_memory::connect::inbox::{Dropped, Taken};
use vta_agent_memory::connect::mediator::{Outbox, RefusalSink, SendError, SendRefusal};
use vta_agent_memory::connect::owner::{
    Granter, GranterSource, Handled, Owner, Refusals, granter_path, introduction_path,
    save_granter, start_after_pairing,
};
use vta_agent_memory::connect::seen::SeenIds;
use vta_sdk::trust_task_sign::HolderKey;

/// The generator's pinned seed for `chatDid` (`scripts/agent-connect/control_message_vectors.py`, `seed("chatDid")`:
/// SHA-256 of "keyring agent-connect vectors 1: chatDid"), so a chat message here is signed by the very `chatDid` the
/// vectors' introduction introduces.
const CHAT_SEED_HEX: &str = "3c407caf34bc803b907ab4a50d79bcb79061d4647a85a6ee595863bbaca2a608";

fn intro() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/agent-connect/introduction.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn chat_key(v: &Value) -> HolderKey {
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&CHAT_SEED_HEX[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let private = multibase::encode(multibase::Base::Base58Btc, &seed);
    let key = HolderKey::from_did_key(v["dids"]["chatDid"].as_str().unwrap(), &private).unwrap();
    assert_eq!(
        key.holder_did(),
        v["dids"]["chatDid"].as_str().unwrap(),
        "the seed is the vectors' chatDid"
    );
    key
}

fn wrap(doc: &Value) -> String {
    json!({ "id": doc["id"], "type": doc["type"], "body": doc }).to_string()
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: std::path::PathBuf,
    v: Value,
    now: DateTime<Utc>,
}

/// An agent paired as the vectors' receiver: its seen-id store started long before the vectors' times.
fn paired(granter: Option<&str>) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    let v = intro();
    let now = at(v["valid"][0]["receiver"]["now"].as_str().unwrap());
    SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        DateTime::UNIX_EPOCH,
    )
    .unwrap();
    if let Some(did) = granter {
        save_granter(
            &config,
            &Granter {
                did: did.into(),
                source: GranterSource::DeclaredByHand,
            },
        )
        .unwrap();
    }
    Fixture {
        _dir: dir,
        config,
        v,
        now,
    }
}

fn owner(f: &Fixture) -> Owner {
    let r = &f.v["valid"][0]["receiver"];
    Owner::open(
        &f.config,
        r["did"].as_str().unwrap(),
        r["vtaDid"].as_str().unwrap(),
        DateTime::UNIX_EPOCH,
    )
    .unwrap()
}

async fn chat_from_chat_did(f: &Fixture, n: u32, text: &str) -> String {
    let doc = sign(
        &chat_key(&f.v),
        types::CHAT,
        &format!("urn:uuid:00000000-0000-4000-8000-{n:012}"),
        f.v["dids"]["agentDid"].as_str().unwrap(),
        f.now - Duration::seconds(30),
        json!({ "profile": "keyring.chat/1", "eventId": "01JDQ7Z8XK3V0N5T2W9R4M6B1C", "type": "message",
                "content": { "format": "text/plain", "text": text } })
        .as_object()
        .unwrap()
        .clone(),
    )
    .await
    .unwrap();
    wrap(&doc)
}

#[tokio::test]
async fn with_no_granter_known_every_introduction_is_refused_and_nothing_is_taken() {
    let f = paired(None);
    let mut o = owner(&f);
    let got = o
        .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
        .await
        .unwrap();
    assert!(
        matches!(&got, Handled::IntroductionRefused(why) if why.contains("granter")),
        "{got:?}"
    );
    let chat = chat_from_chat_did(&f, 501, "hello").await;
    assert_eq!(
        o.handle(&chat, f.now).await.unwrap(),
        Handled::Dropped(Dropped::NotIntroduced)
    );
}

#[tokio::test]
async fn the_granters_introduction_is_kept_across_a_restart_and_chat_from_chat_did_is_then_taken() {
    let f = paired(Some(f_granter()));
    let mut o = owner(&f);
    let got = o
        .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
        .await
        .unwrap();
    let Handled::Introduced(i) = got else {
        panic!("{got:?}")
    };
    assert_eq!(i.chat_did, f.v["dids"]["chatDid"].as_str().unwrap());
    assert!(introduction_path(&f.config).exists());
    // A restart keeps it, and the same introduction again is refused.
    let mut reopened = owner(&f);
    assert_eq!(
        reopened.introduced().map(|i| i.id.clone()),
        Some(i.id.clone())
    );
    assert!(matches!(
        reopened
            .handle(&wrap(&f.v["valid"][0]["document"]), f.now)
            .await
            .unwrap(),
        Handled::IntroductionRefused(_)
    ));
    // Chat signed by the introduced chatDid is taken.
    let chat = chat_from_chat_did(&f, 502, "What did I save?").await;
    assert!(matches!(
        reopened.handle(&chat, f.now).await.unwrap(),
        Handled::Taken(Taken::Kept(_))
    ));
}

fn f_granter() -> &'static str {
    // The vectors' granter, read once.
    static GRANTER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    GRANTER.get_or_init(|| intro()["dids"]["granter"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn an_introduction_from_anyone_but_the_granter_introduces_no_one() {
    let f = paired(Some(f_granter()));
    let mut o = owner(&f);
    let other_admin = f.v["refuse"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["name"]
                .as_str()
                .unwrap()
                .contains("another administrator")
        })
        .unwrap();
    assert_eq!(
        o.handle(&wrap(&other_admin["document"]), f.now)
            .await
            .unwrap(),
        Handled::IntroductionRefused("wrong-issuer".into())
    );
    assert!(o.introduced().is_none());
    let chat = chat_from_chat_did(&f, 503, "hello").await;
    assert_eq!(
        o.handle(&chat, f.now).await.unwrap(),
        Handled::Dropped(Dropped::NotIntroduced)
    );
}

#[tokio::test]
async fn a_refusal_of_a_send_reaches_the_outbox_and_stops_the_next_send() {
    let outbox = Arc::new(Mutex::new(Outbox::new()));
    let mut refusals = Refusals(outbox.clone());
    refusals.refused(SendRefusal::ForwardNotAllowed);
    struct NeverSend;
    impl vta_agent_memory::connect::mediator::MediatorPort for NeverSend {
        async fn receive(&self, _: u64) -> Result<Option<String>, vta_sdk::error::VtaError> {
            Ok(None)
        }
        async fn send(&self, _: &str, _: &str, _: Value) -> Result<(), vta_sdk::error::VtaError> {
            panic!("no send may be made after a lasting refusal")
        }
    }
    // Out of the lock before awaiting: what the refusal left in it is what is tested.
    let taken = std::mem::take(&mut *outbox.lock().unwrap());
    let got = taken
        .send(
            &NeverSend,
            "did:key:zChat",
            types::CHAT,
            json!({}),
            std::time::Instant::now(),
        )
        .await;
    assert!(matches!(
        got,
        Err(SendError::Refused(SendRefusal::ForwardNotAllowed))
    ));
}

#[test]
fn a_new_pairing_dates_its_seen_store_before_the_link_and_clears_what_the_last_one_left() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.json");
    std::fs::write(introduction_path(&config), "{}").unwrap();
    save_granter(
        &config,
        &Granter {
            did: "did:key:zOld".into(),
            source: GranterSource::DeclaredByHand,
        },
    )
    .unwrap();
    let shown = at("2026-11-28T10:00:00Z");
    assert_eq!(start_after_pairing(&config, shown, None).unwrap(), None);
    assert!(
        !introduction_path(&config).exists(),
        "the last pairing's introduction is gone"
    );
    assert!(
        !granter_path(&config).exists(),
        "and its granter, none being declared now"
    );
    let seen = SeenIds::open(
        vta_agent_memory::connect::seen::path_beside(&config),
        Utc::now(),
    )
    .unwrap();
    assert_eq!(
        seen.created_at(),
        shown - Duration::seconds(300),
        "5 minutes before the link was shown"
    );
    // Declared by hand, it is recorded as such; a non-DID is refused.
    let g = start_after_pairing(&config, shown, Some("did:key:zGranter"))
        .unwrap()
        .unwrap();
    assert_eq!(g.source, GranterSource::DeclaredByHand);
    assert!(start_after_pairing(&config, shown, Some("granter")).is_err());
}
