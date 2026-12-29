//! The HCP identity and its one owner (v2 plan §3.2 "one socket per DID", §3.4; working assumptions A2 and G5).
//!
//! **The identity.** The agent talks HCP as its own Ed25519 `did:key` (Brendan's B2: the agent identity in phases P0
//! and P1), apart from the memory agent's `K_a`. It is minted on first use and kept in this crate's session store under
//! [`session_key_for_hcp`] (`hcp:<vta_did>`), as `pair` keeps a pairing's key (`connect:<vta_did>`) and `init` a
//! memory agent's (`agent:<context>`). The private half is never printed, logged or written anywhere else. The
//! identity holds no VTA ACL entry: it reaches the VTA only through the grant flow (G5).
//!
//! **One owner.** A mediator keeps one socket per DID, and two sessions for one DID fight over it. So exactly one
//! process at a time connects as the HCP identity (A2): the `hcp` CLI's `connect` or `ask`, which holds
//! [`OwnerLock`] for as long as it runs. A second one is refused before it opens a socket. The lock is an OS file lock
//! (`flock`), so a process that dies releases it, and there is nothing stale to clear. `status` and `follow` never
//! take it and never connect. The lock belongs to the identity, not to a configuration: it is keyed by the session
//! store's service and the session key, in one per-user directory ([`owner_lock_dir`]).

use std::fs::File;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use vta_sdk::session::SessionStore;
use vta_sdk::trust_task_sign::HolderKey;

use super::link::is_ed25519_did_key;

/// Session key for the HCP identity at `vta_did`. Its own namespace, apart from a pairing's (`connect:`), a memory
/// agent's (`agent:`) and `pnm`'s (`vta:`).
pub fn session_key_for_hcp(vta_did: &str) -> String {
    format!("hcp:{vta_did}")
}

/// The HCP identity: its DID, and its private key, which only this process holds. `Debug` never shows the key.
#[derive(Clone)]
pub struct HcpIdentity {
    pub did: String,
    /// The Ed25519 signing key.
    private_key_multibase: String,
    /// A `did:peer` identity's keys (the one-scan fetch's, [`HcpIdentity::mint_peer`]); `None` for a `did:key`.
    peer: Option<PeerKeys>,
}

/// What a `did:peer` identity needs beyond its signing key: the verification method its proofs name, and every
/// secret (signing and key agreement) for its TSP session.
#[derive(Clone)]
struct PeerKeys {
    verification_method: String,
    secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
}

impl std::fmt::Debug for HcpIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcpIdentity")
            .field("did", &self.did)
            .field("private_key_multibase", &"<redacted>")
            .finish()
    }
}

/// The `did:peer` service type that names the mediator carrying the identity's TSP traffic (`TSPTransport` once
/// resolved; affinidi-did-common's abbreviation).
pub const PEER_TSP_SERVICE: &str = "tsp";

impl HcpIdentity {
    /// A freshly minted identity, kept in memory only: the one-scan connect shows its `did:key` before the VTA is
    /// known, so it cannot be stored under a VTA yet.
    pub fn mint_in_memory() -> anyhow::Result<Self> {
        let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key()
            .map_err(|e| anyhow::anyhow!("minting the HCP identity: {e}"))?;
        Ok(Self {
            did,
            private_key_multibase,
            peer: None,
        })
    }

    /// A freshly minted `did:peer` identity, kept in memory only, for the one-scan fetch: the site the VTA fetches
    /// the request from and pushes the grant to must be reachable from its DID, which a `did:key` is not. One
    /// Ed25519 verification key (`#key-1`, which signs), one X25519 key agreement key (`#key-2`), and one `tsp`
    /// service naming `mediator_did`, so the VTA reaches it over TSP through that mediator.
    pub fn mint_peer(mediator_did: &str) -> anyhow::Result<Self> {
        use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole, PeerService, PeerServiceEndpoint};
        let (did, secrets) = DID::generate_did_peer_with_services(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            Some(vec![PeerService {
                type_: PEER_TSP_SERVICE.to_string(),
                endpoint: PeerServiceEndpoint::Uri(mediator_did.to_string()),
                id: None,
            }]),
        )
        .map_err(|e| anyhow::anyhow!("minting the HCP identity's peer address: {e}"))?;
        let signing = secrets
            .first()
            .ok_or_else(|| anyhow::anyhow!("the peer address has no signing key"))?;
        let private_key_multibase = signing
            .get_private_keymultibase()
            .map_err(|e| anyhow::anyhow!("the peer address's signing key: {e}"))?;
        Ok(Self {
            peer: Some(PeerKeys {
                verification_method: signing.id.clone(),
                secrets: secrets.clone(),
            }),
            did,
            private_key_multibase,
        })
    }

    /// Whether this is a `did:peer` identity ([`HcpIdentity::mint_peer`]).
    pub fn is_peer(&self) -> bool {
        self.peer.is_some()
    }

    /// The key that signs this identity's documents.
    pub fn holder_key(&self) -> anyhow::Result<HolderKey> {
        match &self.peer {
            Some(p) => HolderKey::new(&p.verification_method, &self.private_key_multibase),
            None => HolderKey::from_did_key(&self.did, &self.private_key_multibase),
        }
        .map_err(|e| anyhow::anyhow!("the HCP identity's key cannot sign: {e}"))
    }

    /// A `did:peer` identity's secrets, for its TSP session; `None` for a `did:key`, whose secrets the SDK derives.
    pub(crate) fn peer_secrets(
        &self,
    ) -> Option<Vec<affinidi_tdk::secrets_resolver::secrets::Secret>> {
        self.peer.as_ref().map(|p| p.secrets.clone())
    }

    /// The private key, for the one place that needs it: opening the identity's TSP session.
    pub(crate) fn private_key_multibase(&self) -> &str {
        &self.private_key_multibase
    }
}

/// The HCP identity at `vta_did` from `store`, minted and stored on first use. Answers it and whether it was minted
/// now. A stored session that is not an Ed25519 `did:key` for this VTA is refused, never replaced.
pub fn load_or_create(store: &SessionStore, vta_did: &str) -> anyhow::Result<(HcpIdentity, bool)> {
    load_or_create_under(store, &session_key_for_hcp(vta_did), vta_did)
}

/// [`load_or_create`] under `key`, recording `label` (a VTA's DID, or [`AWAIT_LABEL`]) with it.
fn load_or_create_under(
    store: &SessionStore,
    key: &str,
    label: &str,
) -> anyhow::Result<(HcpIdentity, bool)> {
    if let Some(s) = store.loaded_session(key) {
        anyhow::ensure!(
            s.vta_did.as_deref() == Some(label),
            "the session `{key}` names another VTA ({}); nothing was changed",
            s.vta_did.as_deref().unwrap_or("none")
        );
        anyhow::ensure!(
            is_ed25519_did_key(&s.client_did),
            "the session `{key}` is not an Ed25519 did:key ({}); nothing was changed",
            s.client_did
        );
        return Ok((
            HcpIdentity {
                did: s.client_did,
                private_key_multibase: s.private_key_multibase,
                peer: None,
            },
            false,
        ));
    }
    let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key()
        .map_err(|e| anyhow::anyhow!("minting the HCP identity: {e}"))?;
    store
        .store_direct(key, &did, &private_key_multibase, label)
        .map_err(|e| anyhow::anyhow!("keeping the HCP identity in the session store: {e}"))?;
    Ok((
        HcpIdentity {
            did,
            private_key_multibase,
            peer: None,
        },
        true,
    ))
}

/// The session key, and the label kept with it, of the one identity an identity store holds for the one-scan
/// connect (`hcp connect --await-vta`): the code carries the identity's key before the person's phone has said which
/// VTA to ask, so that identity cannot be kept per VTA.
pub const AWAIT_SESSION_KEY: &str = "hcp:await-vta";
/// See [`AWAIT_SESSION_KEY`].
pub const AWAIT_LABEL: &str = "await-vta";

/// The identity an identity store keeps for the one-scan connect, minted on first use ([`AWAIT_SESSION_KEY`]).
pub fn load_or_create_await(store: &SessionStore) -> anyhow::Result<(HcpIdentity, bool)> {
    load_or_create_under(store, AWAIT_SESSION_KEY, AWAIT_LABEL)
}

/// What [`keep_await_for_vta`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptForVta {
    /// The one-scan identity is now kept under the VTA too.
    Kept,
    /// It already was.
    Already,
    /// The store already keeps another key for this VTA, which was left as it is (never replaced): its DID.
    Other(String),
}

/// Once the person's phone has named `vta_did` to the one-scan connect, keep its identity `id` (the store's
/// [`AWAIT_SESSION_KEY`] one) under that VTA's key too, so a later connect naming that VTA (`--vta-did`, the
/// "ask to read again") is the same requester, with the name the phone kept for it, and not a new, unnamed one. One
/// key per requester: only the one-scan identity itself is copied, and only to the VTA the phone named; any other VTA
/// still gets its own key. An entry already kept for this VTA is never replaced. Reusing the one-scan slot for
/// another person later (or minting it anew) never changes what is kept here, so this person's next ask stays theirs.
pub fn keep_await_for_vta(
    store: &SessionStore,
    id: &HcpIdentity,
    vta_did: &str,
) -> anyhow::Result<KeptForVta> {
    anyhow::ensure!(
        id.peer.is_none() && is_ed25519_did_key(&id.did),
        "only a one-scan did:key identity is kept for its VTA"
    );
    let key = session_key_for_hcp(vta_did);
    if let Some(s) = store.loaded_session(&key) {
        return Ok(if s.client_did == id.did {
            KeptForVta::Already
        } else {
            KeptForVta::Other(s.client_did)
        });
    }
    store
        .store_direct(&key, &id.did, &id.private_key_multibase, vta_did)
        .map_err(|e| anyhow::anyhow!("keeping the HCP identity for its VTA: {e}"))?;
    Ok(KeptForVta::Kept)
}

/// Whether `did` is also the store's one-scan identity ([`AWAIT_SESSION_KEY`]): then a connect that loads it for a VTA
/// takes the one-scan identity's owner lock as well, so one DID is still owned by one process at a time.
pub fn is_await_identity(store: &SessionStore, did: &str) -> bool {
    store
        .loaded_session(AWAIT_SESSION_KEY)
        .is_some_and(|s| s.client_did == did)
}

/// [`keep_await_for_vta`] after the phone has already named the VTA: a failure to keep the identity (a store that
/// cannot be written) is logged and the connect goes on, since the one-scan answer is already in hand and only the
/// later `--vta-did` re-ask would miss it. Whether the identity is now kept for the VTA.
pub fn keep_await_for_vta_or_warn(store: &SessionStore, id: &HcpIdentity, vta_did: &str) -> bool {
    match keep_await_for_vta(store, id, vta_did) {
        Ok(KeptForVta::Kept | KeptForVta::Already) => true,
        Ok(KeptForVta::Other(did)) => {
            tracing::warn!(
                vta = %vta_did,
                kept = %did,
                "HCP: the identity store already keeps another key for this VTA; a later --vta-did ask uses that one"
            );
            false
        }
        Err(e) => {
            tracing::warn!(
                vta = %vta_did,
                error = %e,
                "HCP: could not keep the one-scan identity for this VTA; a later --vta-did ask will use a new key"
            );
            false
        }
    }
}

/// The one-scan slot's owner lock, taken as well by a `--vta-did` connect that loaded the one-scan identity (`did`)
/// from an identity store, so one DID is still owned by one process at a time. None when the identity was given (the
/// one-scan connect itself holds that lock), when the store is not an identity store, or when `did` is not the
/// one-scan identity. An error when another process holds the lock.
pub fn take_await_lock(
    lock_dir: &Path,
    store: &SessionStore,
    service: &str,
    did: &str,
    given: bool,
    in_identity_store: bool,
) -> anyhow::Result<Option<OwnerLock>> {
    if given || !in_identity_store || !is_await_identity(store, did) {
        return Ok(None);
    }
    OwnerLock::acquire(lock_dir, service, AWAIT_SESSION_KEY).map(Some)
}

/// A session store kept in one directory of its own (`--identity-store <dir>`), whatever backend the rest of this
/// program uses: one file per entry, written owner-only (0600) in a directory made owner-only (0700). The directory
/// is the site's to keep between visits and to keep private (not in an image, not in version control).
#[derive(Debug, Clone)]
pub struct DirBackend {
    dir: PathBuf,
}

impl DirBackend {
    fn file(&self, key: &str) -> PathBuf {
        let digest = Sha256::digest(key.as_bytes());
        let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("hcp-id-{name}.json"))
    }
}

impl vta_sdk::session::SessionBackend for DirBackend {
    fn load(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.file(key)).ok()
    }

    fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        let path = self.file(key);
        let tmp = path.with_extension("tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(value.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn clear(&self, key: &str) {
        let _ = std::fs::remove_file(self.file(key));
    }
}

/// The identity store in `dir`, made (owner-only) when missing. Answers the store and the directory's canonical
/// path, which names its owner locks.
pub fn store_in(dir: &Path) -> anyhow::Result<(SessionStore, PathBuf)> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| anyhow::anyhow!("making the identity store {}: {e}", dir.display()))?;
    let dir = dir.canonicalize()?;
    Ok((
        SessionStore::with_backend(Box::new(DirBackend { dir: dir.clone() })),
        dir,
    ))
}

/// The "service" an owner lock is keyed by for the identity store `dir`: its own, so a site's identities do not
/// share a lock with the identities of the default store (`serve`'s) or of another identity store.
pub fn store_lock_service(service: &str, dir: &Path) -> String {
    format!("{service}@identity-store:{}", dir.display())
}

/// The HCP identity at `vta_did` from `store`, if one was minted. Never mints.
pub fn stored_did(store: &SessionStore, vta_did: &str) -> Option<String> {
    store
        .loaded_session(&session_key_for_hcp(vta_did))
        .map(|s| s.client_did)
}

/// Where owner locks live: one directory per user, whatever configuration or environment a process runs with, so two
/// processes that load the same identity (the same session store entry) still meet on one lock: `serve` started by a
/// host without `$XDG_RUNTIME_DIR` and `hcp connect` in a terminal with it alike. The user's cache directory
/// ([`owner_lock_dir_in`]), never the runtime directory, which only some sessions have.
pub fn owner_lock_dir() -> anyhow::Result<PathBuf> {
    dirs::cache_dir()
        .map(|d| owner_lock_dir_in(&d))
        .ok_or_else(|| anyhow::anyhow!("no cache directory for the HCP owner lock"))
}

/// The owner lock directory under the cache directory `cache`: `<cache>/vta-agent-memory/locks`, created owner-only
/// (0700) when the first lock is taken.
pub fn owner_lock_dir_in(cache: &Path) -> PathBuf {
    cache.join(crate::enrol::SERVICE_NAME).join("locks")
}

/// The owner lock's file for the identity stored under `session_key` in the session store `service`: keyed by the
/// store entry (the OS keyring keys it by service and key alone), so one identity has one lock wherever it is loaded
/// from.
pub fn owner_lock_path(dir: &Path, service: &str, session_key: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(service.as_bytes());
    hasher.update([0]);
    hasher.update(session_key.as_bytes());
    let digest = hasher.finalize();
    let short: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("hcp-owner-{short}.lock"))
}

/// How many times [`OwnerLock::acquire`] tries a busy lock before it refuses, [`OWNER_LOCK_RETRY`] apart: about 0.3 s
/// in all, the same as `connect::holder::claim`.
pub const OWNER_LOCK_TRIES: u32 = 4;
/// The wait between two tries of a busy owner lock.
pub const OWNER_LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(100);

/// Proof that this process is the one owner of an HCP identity's socket. Released when dropped (or when the process
/// ends, however it ends).
#[derive(Debug)]
pub struct OwnerLock {
    _file: File,
    pub path: PathBuf,
}

impl OwnerLock {
    /// Take the owner lock in `dir` for the identity under `session_key` in store `service`, or fail when another
    /// process holds it. A busy lock is tried a few times over a fraction of a second first ([`OWNER_LOCK_TRIES`],
    /// [`OWNER_LOCK_RETRY`]), as `connect::holder::claim` does: an [`is_held`](Self::is_held) probe takes the lock for
    /// a moment, and an owner that has just ended may not have let go yet, so neither counts as an owner.
    pub fn acquire(dir: &Path, service: &str, session_key: &str) -> anyhow::Result<Self> {
        use std::io::Write;
        let path = owner_lock_path(dir, service, session_key);
        let mut file = open_lock(&path)?;
        let mut attempt = 1;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if attempt < OWNER_LOCK_TRIES => {
                    attempt += 1;
                    std::thread::sleep(OWNER_LOCK_RETRY);
                }
                Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!(
                    "another process already owns the HCP identity `{session_key}` (lock {}). One process at a time \
                     connects as one DID: stop the other `hcp connect`, `hcp ask` or `serve` first.",
                    path.display()
                ),
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(anyhow::anyhow!("locking {}: {e}", path.display()));
                }
            }
        }
        // Who holds it, for a person looking: written only once the lock is ours.
        file.set_len(0)?;
        writeln!(
            file,
            "{}",
            serde_json::json!({ "sessionKey": session_key, "pid": std::process::id() })
        )?;
        Ok(Self { _file: file, path })
    }

    /// Whether some process holds the owner lock for `session_key` now. Takes and drops it at once when free.
    pub fn is_held(dir: &Path, service: &str, session_key: &str) -> bool {
        let path = owner_lock_path(dir, service, session_key);
        if !path.exists() {
            return false;
        }
        match open_lock(&path) {
            Ok(file) => matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
            Err(_) => false,
        }
    }
}

fn open_lock(path: &Path) -> anyhow::Result<File> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
        // Owner-only even when it was made before (or by a tool with another umask).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!(error = %e, dir = %parent.display(), "HCP: making the owner lock directory owner-only");
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .map_err(|e| anyhow::anyhow!("opening {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use vta_sdk::session::SessionBackend;

    #[derive(Default, Clone)]
    struct MemBackend(Arc<Mutex<HashMap<String, String>>>);

    impl SessionBackend for MemBackend {
        fn load(&self, key: &str) -> Option<String> {
            self.0.lock().unwrap().get(key).cloned()
        }
        fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
            self.0.lock().unwrap().insert(key.into(), value.into());
            Ok(())
        }
        fn clear(&self, key: &str) {
            self.0.lock().unwrap().remove(key);
        }
    }

    const VTA: &str = "did:webvh:QmScid:vta.example";

    #[test]
    fn an_identity_store_keeps_one_key_per_vta_and_one_for_the_one_scan_connect() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = store_in(&dir.path().join("ids")).unwrap();
        let (a, minted) = load_or_create(&store, VTA).unwrap();
        assert!(minted);
        // A later visit, a new process: the same store, the same key.
        let (again, _) = store_in(&dir.path().join("ids")).unwrap();
        let (a2, minted) = load_or_create(&again, VTA).unwrap();
        assert!(!minted);
        assert_eq!(a2.did, a.did);
        // Another VTA, another key.
        let (b, _) = load_or_create(&store, "did:webvh:QmOther:vta.example").unwrap();
        assert_ne!(b.did, a.did);
        // The one-scan identity is its own, and kept too.
        let (w, minted) = load_or_create_await(&store).unwrap();
        assert!(minted);
        assert_ne!(w.did, a.did);
        let (w2, minted) = load_or_create_await(&again).unwrap();
        assert!(!minted);
        assert_eq!(w2.did, w.did);
        // Files are private to the owner.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ids = dir.path().join("ids");
            assert_eq!(
                std::fs::metadata(&ids).unwrap().permissions().mode() & 0o777,
                0o700
            );
            for e in std::fs::read_dir(&ids).unwrap() {
                let m = e.unwrap().metadata().unwrap().permissions().mode() & 0o777;
                assert_eq!(m, 0o600);
            }
        }
    }

    /// Reads what `0` holds, but every write fails.
    struct FailingSave(MemBackend);

    impl SessionBackend for FailingSave {
        fn load(&self, key: &str) -> Option<String> {
            self.0.load(key)
        }
        fn save(&self, _key: &str, _value: &str) -> Result<(), Box<dyn std::error::Error>> {
            Err("disk full".into())
        }
        fn clear(&self, key: &str) {
            self.0.clear(key)
        }
    }

    #[test]
    fn a_re_ask_naming_the_vta_after_a_one_scan_connect_is_the_same_requester() {
        // The first visit: `hcp connect --await-vta --label "Lincoln High School" --identity-store <dir>`.
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = store_in(&dir.path().join("ids")).unwrap();
        let (first, _) = load_or_create_await(&store).unwrap();
        // The phone names its VTA.
        assert_eq!(
            keep_await_for_vta(&store, &first, VTA).unwrap(),
            KeptForVta::Kept
        );
        // "Ask to read again", a new process: `hcp connect --vta-did <vta> --identity-store <dir>`.
        let (again, _) = store_in(&dir.path().join("ids")).unwrap();
        let (re_ask, minted) = load_or_create(&again, VTA).unwrap();
        assert!(!minted, "the re-ask must not mint a second, unnamed key");
        assert_eq!(re_ask.did, first.did);
        assert_eq!(
            re_ask.private_key_multibase(),
            first.private_key_multibase()
        );
        // The entry is labelled with the VTA it was kept for, as one `--vta-did` minted would be.
        let s = again.loaded_session(&session_key_for_hcp(VTA)).unwrap();
        assert_eq!(s.vta_did.as_deref(), Some(VTA));
        assert_eq!(stored_did(&again, VTA).as_deref(), Some(first.did.as_str()));
        // Still one key: the one-scan entry is unchanged, a second one-scan visit is the same key, and keeping it
        // again changes nothing.
        assert_eq!(load_or_create_await(&again).unwrap().0.did, first.did);
        assert_eq!(
            keep_await_for_vta(&again, &first, VTA).unwrap(),
            KeptForVta::Already
        );
        assert!(is_await_identity(&again, &re_ask.did));
    }

    #[test]
    fn a_store_that_cannot_keep_the_vta_entry_warns_and_goes_on() {
        // The one-scan identity is in the store, but the write for the VTA's slot fails.
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        let (w, _) = load_or_create_await(&store).unwrap();
        let failing = SessionStore::with_backend(Box::new(FailingSave(backend)));
        assert!(keep_await_for_vta(&failing, &w, VTA).is_err());
        assert!(!keep_await_for_vta_or_warn(&failing, &w, VTA));
        // Nothing was kept, and the one-scan identity is untouched.
        assert!(stored_did(&store, VTA).is_none());
        assert!(is_await_identity(&store, &w.did));
        // A store that works keeps it.
        assert!(keep_await_for_vta_or_warn(&store, &w, VTA));
        assert_eq!(stored_did(&store, VTA).as_deref(), Some(w.did.as_str()));
        // Another key already kept for the VTA is left alone (a warning, not a failure).
        let (other, _) = load_or_create(&store, "did:webvh:QmOther:vta.example").unwrap();
        assert!(!keep_await_for_vta_or_warn(&store, &other, VTA));
    }

    #[test]
    fn a_vta_connect_that_loads_the_one_scan_identity_also_takes_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let store = SessionStore::with_backend(Box::new(MemBackend::default()));
        let (w, _) = load_or_create_await(&store).unwrap();
        keep_await_for_vta(&store, &w, VTA).unwrap();
        // Loaded from an identity store, not given: the one-scan slot's lock is taken, and one process at a time.
        let held = take_await_lock(&locks, &store, "svc", &w.did, false, true).unwrap();
        assert!(held.is_some());
        let err = take_await_lock(&locks, &store, "svc", &w.did, false, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains(AWAIT_SESSION_KEY), "{err}");
        // The one-scan connect itself (identity given) already holds it, and the default store has no such slot.
        assert!(
            take_await_lock(&locks, &store, "svc", &w.did, true, true)
                .unwrap()
                .is_none()
        );
        assert!(
            take_await_lock(&locks, &store, "svc", &w.did, false, false)
                .unwrap()
                .is_none()
        );
        // A key that is not the one-scan identity needs no one-scan lock.
        let (other, _) = load_or_create(&store, "did:webvh:QmOther:vta.example").unwrap();
        assert!(
            take_await_lock(&locks, &store, "svc", &other.did, false, true)
                .unwrap()
                .is_none()
        );
        // Once let go, it can be taken again.
        drop(held);
        assert!(
            take_await_lock(&locks, &store, "svc", &w.did, false, true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_vta_the_phone_never_named_still_gets_its_own_key() {
        let store = SessionStore::with_backend(Box::new(MemBackend::default()));
        let (w, _) = load_or_create_await(&store).unwrap();
        keep_await_for_vta(&store, &w, VTA).unwrap();
        let (other, minted) = load_or_create(&store, "did:webvh:QmOther:vta.example").unwrap();
        assert!(minted);
        assert_ne!(other.did, w.did);
        assert!(!is_await_identity(&store, &other.did));
    }

    #[test]
    fn reusing_the_one_scan_slot_for_another_person_never_moves_the_first_persons_key() {
        const VTA_B: &str = "did:webvh:QmB:vta.example";
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        // Person A, one scan.
        let (a, _) = load_or_create_await(&store).unwrap();
        keep_await_for_vta(&store, &a, VTA).unwrap();
        // The one-scan slot is minted anew (cleared) and used for person B.
        backend.0.lock().unwrap().remove(AWAIT_SESSION_KEY);
        let (b, minted) = load_or_create_await(&store).unwrap();
        assert!(minted);
        assert_ne!(b.did, a.did);
        keep_await_for_vta(&store, &b, VTA_B).unwrap();
        // A's re-ask is still A's key, not the slot's new one; B's is B's.
        assert_eq!(load_or_create(&store, VTA).unwrap().0.did, a.did);
        assert_eq!(load_or_create(&store, VTA_B).unwrap().0.did, b.did);
        // A is no longer the one-scan identity, so its re-ask needs no one-scan lock.
        assert!(!is_await_identity(&store, &a.did));
        // A later one-scan visit by A with B's slot key never replaces A's kept key.
        assert_eq!(
            keep_await_for_vta(&store, &b, VTA).unwrap(),
            KeptForVta::Other(a.did.clone())
        );
        assert_eq!(load_or_create(&store, VTA).unwrap().0.did, a.did);
    }

    #[test]
    fn the_identity_is_minted_once_and_kept_under_its_own_key() {
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        let (first, minted) = load_or_create(&store, VTA).unwrap();
        assert!(minted);
        assert!(is_ed25519_did_key(&first.did), "{}", first.did);
        let (again, minted) = load_or_create(&store, VTA).unwrap();
        assert!(!minted);
        assert_eq!(again.did, first.did);
        assert_eq!(
            backend
                .0
                .lock()
                .unwrap()
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec![format!("hcp:{VTA}")]
        );
        assert_eq!(stored_did(&store, VTA).as_deref(), Some(first.did.as_str()));
        assert!(first.holder_key().is_ok());
    }

    #[test]
    fn the_key_is_never_in_debug() {
        let store = SessionStore::with_backend(Box::new(MemBackend::default()));
        let (id, _) = load_or_create(&store, VTA).unwrap();
        let shown = format!("{id:?}");
        assert!(!shown.contains(id.private_key_multibase()), "{shown}");
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn a_stored_session_for_another_vta_or_not_a_did_key_is_refused_not_replaced() {
        let backend = MemBackend::default();
        let store = SessionStore::with_backend(Box::new(backend.clone()));
        let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        store
            .store_direct(&session_key_for_hcp(VTA), &did, &key, "did:webvh:other")
            .unwrap();
        assert!(
            load_or_create(&store, VTA)
                .unwrap_err()
                .to_string()
                .contains("another VTA")
        );
        store
            .store_direct(&session_key_for_hcp(VTA), "did:webvh:x:y", &key, VTA)
            .unwrap();
        assert!(
            load_or_create(&store, VTA)
                .unwrap_err()
                .to_string()
                .contains("not an Ed25519 did:key")
        );
        assert_eq!(stored_did(&store, VTA).as_deref(), Some("did:webvh:x:y"));
    }

    #[test]
    fn hcp_sessions_never_collide_with_a_pairing_or_a_memory_agent() {
        let key = session_key_for_hcp(VTA);
        assert_ne!(
            key,
            crate::connect::keys::session_key_for_pairing(VTA, "link1")
        );
        assert!(!crate::connect::keys::is_in_slot(
            &key,
            &crate::connect::keys::session_key_for_agent(VTA, "")
        ));
        assert_ne!(key, crate::enrol::session_key_for(VTA));
        assert!(!key.starts_with("vta:"));
    }

    #[test]
    fn a_second_owner_for_one_identity_is_refused_and_the_lock_frees_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let key = session_key_for_hcp(VTA);
        assert!(!OwnerLock::is_held(&locks, "svc", &key));
        let first = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        assert!(OwnerLock::is_held(&locks, "svc", &key));
        let err = OwnerLock::acquire(&locks, "svc", &key)
            .unwrap_err()
            .to_string();
        assert!(err.contains("already owns"), "{err}");
        // Another identity (another VTA, or another store) has its own lock.
        let other =
            OwnerLock::acquire(&locks, "svc", &session_key_for_hcp("did:webvh:other")).unwrap();
        let _elsewhere = OwnerLock::acquire(&locks, "other-svc", &key).unwrap();
        drop(first);
        assert!(!OwnerLock::is_held(&locks, "svc", &key));
        let _again = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        drop(other);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(owner_lock_path(&locks, "svc", &key))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_lock_let_go_within_the_retries_is_taken_and_one_held_past_them_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let key = session_key_for_hcp(VTA);
        // Held for a moment, as an `is_held` probe or an owner just ending holds it: the start waits and takes it.
        let brief = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        let letting_go = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(brief);
        });
        let started = std::time::Instant::now();
        let taken = OwnerLock::acquire(&locks, "svc", &key);
        letting_go.join().unwrap();
        assert!(taken.is_ok(), "{:?}", taken.err());
        assert!(started.elapsed() < OWNER_LOCK_RETRY * OWNER_LOCK_TRIES);
        drop(taken);
        // CONTROL: held for longer than every try: refused, after the tries and not long past them.
        let held = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        let started = std::time::Instant::now();
        let err = OwnerLock::acquire(&locks, "svc", &key)
            .unwrap_err()
            .to_string();
        let took = started.elapsed();
        assert!(err.contains("already owns"), "{err}");
        assert!(
            took >= OWNER_LOCK_RETRY * (OWNER_LOCK_TRIES - 1),
            "{took:?}"
        );
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        drop(held);
    }

    #[test]
    fn the_lock_is_the_identity_s_not_the_configuration_s() {
        // Two configurations in two directories that load one identity (one store entry) meet on one lock.
        let dir = tempfile::tempdir().unwrap();
        let locks = dir.path().join("locks");
        let key = session_key_for_hcp(VTA);
        let a = owner_lock_path(&locks, "svc", &key);
        assert_eq!(a, owner_lock_path(&locks, "svc", &key));
        assert_ne!(a, owner_lock_path(&locks, "svc2", &key));
        let _held = OwnerLock::acquire(&locks, "svc", &key).unwrap();
        assert!(OwnerLock::acquire(&locks, "svc", &key).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_lock_directory_is_one_fixed_place_under_the_cache_and_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let cache = tempfile::tempdir().unwrap();
        let dir = owner_lock_dir_in(cache.path());
        assert_eq!(dir, cache.path().join("vta-agent-memory").join("locks"));
        // Made earlier with a looser mode: taking a lock makes it owner-only.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _lock = OwnerLock::acquire(&dir, "svc", "hcp:did:webvh:vta").unwrap();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}
