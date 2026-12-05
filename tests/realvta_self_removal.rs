//! Whether a paired agent's own key may remove its own ACL entry on a real VTA. `pair --force` retires the old agent
//! this way (`Replaced::retire` in `src/connect/pair.rs` signs in with the old key and calls `delete_acl` on its own
//! DID, the `acl/revoke/0.3` trust task). The fake VTA in `connect_pair.rs` allows it; whether a real VTA does was
//! never checked, because the entry is an `application` entry and not an administrator's.
//!
//! What each outcome means (the test records it and passes either way; it asserts nothing about the answer):
//!
//! - `removed: true`  the VTA allows self-removal. The "old agent was removed from your VTA" line of `pair --force`
//!   is what the person sees, and no old entry is left behind.
//! - `removed: false` the VTA refused (`error` has its reason). `pair --force` then prints "The old agent ... could
//!   not be removed from your VTA (...). The new pairing works; remove the old entry in Keyring.", and the old entry
//!   stays until it is removed there.
//!
//! `stillSignsIn` is a follow-up read with the same key after the call: `false` after `removed: true` means the entry
//! is really gone; `true` after `removed: true` would mean the VTA answered success without removing it.
//!
//! Ignored by default: it needs a live VTA and an owner who grants the throwaway DID an `application` entry, the same
//! set-up as `realvta_swap_created_by.rs`, and it removes the entry it makes (use a VTA you can spare an entry on).
//! Env:
//!
//! - `REALVTA_DID`      the VTA's DID
//! - `REALVTA_TEMP_OUT` file the throwaway DID is written to, one line, for the owner to grant
//! - `REALVTA_RESULT`   file the outcome is written to (JSON)
//!
//! Run with `HOME` and `XDG_CONFIG_HOME` pointing at an empty directory and `VTI_SECURE_STORE=file`:
//! `cargo test --test realvta_self_removal -- --ignored --nocapture`, then grant the DID written to
//! `REALVTA_TEMP_OUT` while it waits (as `smoke.mjs` does for the swap test).

use vta_agent_memory::connect::{agent_enrol, pair};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
#[ignore = "needs a live VTA and an owner who grants the throwaway DID"]
async fn the_paired_key_removing_its_own_entry_is_recorded() {
    let vta_did = env("REALVTA_DID");
    let cfg = tempfile::tempdir().unwrap();
    let sessions = vta_agent_memory::enrol::sessions_dir().unwrap();
    let started = pair::begin(
        pair::PairArgs {
            vta_did: vta_did.clone(),
            requested: None,
            lifetime_secs: 300,
            config_path: cfg.path().join("config.json"),
            force: false,
            agent_name: None,
        },
        now(),
        sessions,
    )
    .unwrap();
    let pending = started.pending;
    std::fs::write(
        env("REALVTA_TEMP_OUT"),
        format!("{}\n", pending.ephemeral_did),
    )
    .unwrap();

    let (mediator, url) = vta_agent_memory::setup::discover_didcomm_endpoint(&vta_did, None, None)
        .await
        .unwrap();
    let onboarding = vti_secrets::onboarding::IntegrationOnboarding::with_default_backend(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
        pending.session_key.clone(),
    );
    let connect = || async {
        onboarding
            .connect(url.as_deref(), Some(mediator.as_str()))
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    };
    // First sign-in as the throwaway key: the session store swaps to the agent's own key inside it.
    let client = pair::wait_for_grant(&pending, now, connect, || {
        tokio::time::sleep(std::time::Duration::from_secs(3))
    })
    .await
    .unwrap();
    let agent_did = vta_sdk::session::SessionStore::new(
        vta_agent_memory::enrol::SERVICE_NAME,
        pending.sessions_dir.clone(),
    )
    .loaded_session(&pending.session_key)
    .expect("a session after the first sign-in")
    .client_did;

    // What `Replaced::retire` does: the paired key removes its own entry.
    let removal = client.delete_acl(&agent_did).await;
    // Then, with the same client, whether the entry still answers.
    let still_signs_in = agent_enrol::granted(&client).await.is_ok();
    client.shutdown().await;

    let outcome = serde_json::json!({
        "agentDid": agent_did,
        "removed": removal.is_ok(),
        "error": removal.as_ref().err().map(|e| e.to_string()),
        "stillSignsIn": still_signs_in,
    });
    std::fs::write(env("REALVTA_RESULT"), outcome.to_string()).unwrap();
    println!("{outcome}");
    // Recorded, not asserted: both answers are valid, and each one has a defined behaviour in `pair --force`.
}
