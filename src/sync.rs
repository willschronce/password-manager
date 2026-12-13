//! Sync: moving the encrypted vault file between your devices through a small
//! server you run yourself.
//!
//! The one promise that makes this safe: **only the already-encrypted vault
//! file ever travels or gets stored on the server.** The server never sees your
//! master password, the vault key, or any entry. It is a dumb, locked box that
//! holds some bytes and a version number. All the encryption happens on your
//! own computer, in the rest of this library.
//!
//! ## How a sync decides what to do
//!
//! Each side keeps a version number. The server's version goes up by one every
//! time a new file is accepted. Your computer remembers the version it last
//! agreed on, and a fingerprint (a SHA-256 hash) of the file at that moment, so
//! it can tell whether you've changed anything since.
//!
//! From those three facts - did the local file change, what version did we last
//! agree on, and what version does the server have now - [`decide`] works out
//! whether to do nothing, pull the server's copy down, push yours up, or stop
//! because both sides changed (a conflict).
//!
//! ## Why whole-file, not merge
//!
//! The server can't read your entries, so it can't merge two edited copies. If
//! both sides changed, sync refuses to guess: it backs up the copy that would
//! be overwritten and asks you to choose which one wins.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The header the server uses to report the current version of the stored file.
pub const VERSION_HEADER: &str = "X-Vault-Version";
/// The header the client sends on a push: the version it started from.
pub const BASE_VERSION_HEADER: &str = "X-Vault-Base-Version";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Something that can go wrong while syncing.
#[derive(Debug)]
pub enum SyncError {
    /// Couldn't reach the server at all (wrong address, server not running).
    Network(String),
    /// The server answered, but with an error.
    Server(String),
    /// A push was refused because the server moved on since our last sync.
    /// Carries the version the server is now at.
    Conflict { server_version: u64 },
    /// The server's answer wasn't shaped the way the protocol expects.
    Protocol(String),
    /// Reading or writing a local file failed.
    Io(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Network(m) => write!(f, "couldn't reach the sync server ({m})"),
            SyncError::Server(m) => write!(f, "the sync server returned an error ({m})"),
            SyncError::Conflict { server_version } => write!(
                f,
                "the server has a newer copy (version {server_version}). \
                 Use `pm sync --pull` to take the server's copy, or `pm sync --push` to \
                 upload yours. The copy that loses is backed up first."
            ),
            SyncError::Protocol(m) => write!(f, "unexpected answer from the sync server ({m})"),
            SyncError::Io(m) => write!(f, "couldn't read or write a local file ({m})"),
        }
    }
}

impl std::error::Error for SyncError {}

// ---------------------------------------------------------------------------
// Fingerprinting the file
// ---------------------------------------------------------------------------

/// A short, stable fingerprint (SHA-256, as lower-case hex) of some bytes.
/// We use it to tell whether the local file changed since the last sync.
pub fn fingerprint(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

// ---------------------------------------------------------------------------
// The little file that remembers where we sync and what we last agreed on
// ---------------------------------------------------------------------------

/// Notes kept next to the vault, in `<vault>.sync.json`.
///
/// None of this is secret: the server address, the last version we agreed on,
/// and the fingerprint of the file at that moment. The access token is never
/// stored here - it comes from the `PM_SYNC_TOKEN` environment variable or is
/// typed in when needed.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncState {
    /// Where the server lives, for example `http://127.0.0.1:8080`.
    pub url: String,
    /// The version we and the server last agreed on (0 means "never synced").
    #[serde(default)]
    pub last_synced_version: u64,
    /// The fingerprint of the vault file at that last sync (empty if never).
    #[serde(default)]
    pub last_synced_fingerprint: String,
}

impl SyncState {
    /// Where the notes file sits for a given vault: the vault's path with
    /// `.sync.json` added, for example `my-passwords.pmv.sync.json`.
    pub fn sidecar_path(vault_path: &Path) -> PathBuf {
        let mut name = vault_path.as_os_str().to_os_string();
        name.push(".sync.json");
        PathBuf::from(name)
    }

    /// Load the notes for this vault, or `None` if we've never synced it.
    pub fn load(vault_path: &Path) -> Result<Option<SyncState>, SyncError> {
        let path = Self::sidecar_path(vault_path);
        match fs::read(&path) {
            Ok(bytes) => {
                let state = serde_json::from_slice(&bytes)
                    .map_err(|e| SyncError::Io(format!("the sync notes are unreadable: {e}")))?;
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SyncError::Io(e.to_string())),
        }
    }

    /// Write the notes back next to the vault.
    pub fn save(&self, vault_path: &Path) -> Result<(), SyncError> {
        let path = Self::sidecar_path(vault_path);
        let text = serde_json::to_vec_pretty(self)
            .map_err(|e| SyncError::Io(format!("couldn't write the sync notes: {e}")))?;
        fs::write(&path, text).map_err(|e| SyncError::Io(e.to_string()))
    }
}

// ---------------------------------------------------------------------------
// Deciding what to do
// ---------------------------------------------------------------------------

/// What a sync should do, worked out from what both sides know.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Both sides already match; nothing to do.
    UpToDate,
    /// The server has a newer copy and we haven't changed ours: take theirs.
    Pull { server_version: u64 },
    /// We changed ours and the server hasn't moved: send ours up.
    Push,
    /// Both sides changed since the last sync: the user has to choose.
    Conflict { server_version: u64 },
}

/// Work out what to do from the three facts a sync has to hand.
///
/// - `local_changed`: does the local file differ from the last sync?
/// - `last_synced_version`: the version we last agreed on (0 if never).
/// - `server_version`: `None` if the server holds nothing yet, else its version.
pub fn decide(
    local_changed: bool,
    last_synced_version: u64,
    server_version: Option<u64>,
) -> Decision {
    match server_version {
        // The server has nothing: our copy is the only one, so push it up.
        None => Decision::Push,
        Some(server_version) => {
            let server_moved = server_version > last_synced_version;
            match (local_changed, server_moved) {
                (false, false) => Decision::UpToDate,
                (false, true) => Decision::Pull { server_version },
                (true, false) => Decision::Push,
                (true, true) => Decision::Conflict { server_version },
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Talking to the server
// ---------------------------------------------------------------------------

/// Anything that can fetch and store the encrypted vault blob for us. The real
/// one talks HTTP; tests use a fake in-memory one, so the sync logic can be
/// checked without a network.
pub trait VaultStore {
    /// Fetch the current blob and version, or `None` if the server is empty.
    fn get(&self) -> Result<Option<(Vec<u8>, u64)>, SyncError>;
    /// Store `blob` if the server is still at `base_version`; return the new
    /// version. If it has moved on, return [`SyncError::Conflict`].
    fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError>;
}

/// The real client: talks to a `pm-server` over HTTP.
pub struct HttpStore {
    base_url: String,
    token: Option<String>,
}

impl HttpStore {
    /// `url` is the server's address; `token` is the optional access token.
    pub fn new(url: &str, token: Option<String>) -> HttpStore {
        HttpStore { base_url: url.trim_end_matches('/').to_string(), token }
    }

    fn vault_url(&self) -> String {
        format!("{}/vault", self.base_url)
    }

    /// Add the `Authorization` header if we have a token.
    fn auth(&self, req: ureq::Request) -> ureq::Request {
        match &self.token {
            Some(t) => req.set("Authorization", &format!("Bearer {t}")),
            None => req,
        }
    }
}

/// Read the version header off a response, or complain if it's missing/bad.
fn parse_version(header: Option<&str>) -> Result<u64, SyncError> {
    header
        .ok_or_else(|| SyncError::Protocol(format!("no {VERSION_HEADER} header")))?
        .parse()
        .map_err(|_| SyncError::Protocol(format!("{VERSION_HEADER} wasn't a number")))
}

impl VaultStore for HttpStore {
    fn get(&self) -> Result<Option<(Vec<u8>, u64)>, SyncError> {
        match self.auth(ureq::get(&self.vault_url())).call() {
            Ok(resp) => {
                let version = parse_version(resp.header(VERSION_HEADER))?;
                let mut blob = Vec::new();
                resp.into_reader()
                    .read_to_end(&mut blob)
                    .map_err(|e| SyncError::Network(e.to_string()))?;
                Ok(Some((blob, version)))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(ureq::Error::Status(code, resp)) => {
                Err(SyncError::Server(format!("{code} {}", resp.status_text())))
            }
            Err(ureq::Error::Transport(t)) => Err(SyncError::Network(t.to_string())),
        }
    }

    fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
        let req = self
            .auth(ureq::put(&self.vault_url()))
            .set(BASE_VERSION_HEADER, &base_version.to_string());
        match req.send_bytes(blob) {
            Ok(resp) => parse_version(resp.header(VERSION_HEADER)),
            Err(ureq::Error::Status(409, resp)) => {
                let server_version = parse_version(resp.header(VERSION_HEADER)).unwrap_or(0);
                Err(SyncError::Conflict { server_version })
            }
            Err(ureq::Error::Status(code, resp)) => {
                Err(SyncError::Server(format!("{code} {}", resp.status_text())))
            }
            Err(ureq::Error::Transport(t)) => Err(SyncError::Network(t.to_string())),
        }
    }
}

// ---------------------------------------------------------------------------
// The server's side: storing the blob and its version on disk
// ---------------------------------------------------------------------------

/// Where `pm-server` keeps the encrypted blob and its version, in a folder.
pub struct ServerStorage {
    dir: PathBuf,
}

impl ServerStorage {
    pub fn new(dir: impl Into<PathBuf>) -> ServerStorage {
        ServerStorage { dir: dir.into() }
    }

    fn blob_path(&self) -> PathBuf {
        self.dir.join("vault.blob")
    }

    fn version_path(&self) -> PathBuf {
        self.dir.join("vault.version")
    }

    /// The current blob and version, or `None` if nothing's stored yet.
    pub fn read(&self) -> Result<Option<(Vec<u8>, u64)>, SyncError> {
        let blob = match fs::read(self.blob_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SyncError::Io(e.to_string())),
        };
        let version = self.current_version()?;
        Ok(Some((blob, version)))
    }

    fn current_version(&self) -> Result<u64, SyncError> {
        match fs::read_to_string(self.version_path()) {
            Ok(text) => text
                .trim()
                .parse()
                .map_err(|_| SyncError::Protocol("stored version is not a number".into())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(SyncError::Io(e.to_string())),
        }
    }

    /// Store `blob` only if the server is still at `base_version`, then bump the
    /// version by one and return it. If the stored version has moved past
    /// `base_version`, refuse with [`SyncError::Conflict`] and change nothing.
    pub fn write(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
        fs::create_dir_all(&self.dir).map_err(|e| SyncError::Io(e.to_string()))?;
        let current = self.current_version()?;
        if base_version != current {
            return Err(SyncError::Conflict { server_version: current });
        }
        let next = current + 1;
        fs::write(self.blob_path(), blob).map_err(|e| SyncError::Io(e.to_string()))?;
        fs::write(self.version_path(), next.to_string())
            .map_err(|e| SyncError::Io(e.to_string()))?;
        Ok(next)
    }
}

// ---------------------------------------------------------------------------
// The request handler, shared by the server binary and the tests
// ---------------------------------------------------------------------------

/// A plain description of what to send back, so the HTTP plumbing in the
/// server binary stays thin and this part can be tested on its own.
pub struct ServerResponse {
    pub status: u16,
    /// Goes into the `X-Vault-Version` header when present.
    pub version: Option<u64>,
    pub body: Vec<u8>,
}

impl ServerResponse {
    fn status(code: u16, message: &str) -> ServerResponse {
        ServerResponse { status: code, version: None, body: message.as_bytes().to_vec() }
    }
}

/// Handle one request against the storage. `expected_token` is `None` when the
/// server runs without a token (fine on your own machine).
pub fn handle(
    storage: &ServerStorage,
    expected_token: Option<&str>,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    base_version_header: Option<&str>,
    body: &[u8],
) -> ServerResponse {
    // Check the token first, if one is required.
    if let Some(expected) = expected_token {
        let ok = auth_header.and_then(|h| h.strip_prefix("Bearer ")).is_some_and(|t| t == expected);
        if !ok {
            return ServerResponse::status(401, "unauthorized");
        }
    }

    if path != "/vault" {
        return ServerResponse::status(404, "not found");
    }

    match method {
        "GET" => match storage.read() {
            Ok(Some((blob, version))) => {
                ServerResponse { status: 200, version: Some(version), body: blob }
            }
            Ok(None) => ServerResponse::status(404, "no vault stored yet"),
            Err(e) => ServerResponse::status(500, &e.to_string()),
        },
        "PUT" => {
            let base_version = match base_version_header.map(|h| h.trim().parse::<u64>()) {
                Some(Ok(v)) => v,
                _ => return ServerResponse::status(400, "missing or bad base-version header"),
            };
            match storage.write(base_version, body) {
                Ok(version) => {
                    ServerResponse { status: 200, version: Some(version), body: Vec::new() }
                }
                Err(SyncError::Conflict { server_version }) => ServerResponse {
                    status: 409,
                    version: Some(server_version),
                    body: b"version conflict".to_vec(),
                },
                Err(e) => ServerResponse::status(500, &e.to_string()),
            }
        }
        _ => ServerResponse::status(405, "method not allowed"),
    }
}

// ---------------------------------------------------------------------------
// Putting it together: one sync
// ---------------------------------------------------------------------------

/// How to resolve things when both sides changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Force {
    /// Decide automatically; stop on a conflict.
    Auto,
    /// Our local copy wins (upload it, overwriting the server's).
    Push,
    /// The server's copy wins (download it, overwriting ours).
    Pull,
}

/// What a sync actually did.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Already in step; nothing moved.
    UpToDate,
    /// Took the server's copy. `backed_up` is the saved old local file, if any.
    Pulled { version: u64, backed_up: Option<PathBuf> },
    /// Sent our copy up.
    Pushed { version: u64 },
    /// Both sides changed and `Force::Auto` was used: nothing moved, the user
    /// must choose `--push` or `--pull`.
    Conflict { server_version: u64 },
}

/// Run one sync for the vault at `vault_path`, updating `state` in place.
///
/// Reads and writes only the encrypted file; never needs the master password.
pub fn sync(
    store: &dyn VaultStore,
    vault_path: &Path,
    state: &mut SyncState,
    force: Force,
) -> Result<SyncOutcome, SyncError> {
    // A brand-new device may have no vault yet. In that case there's nothing to
    // push or compare, so the only sensible move is to pull the server's copy.
    if !vault_path.exists() {
        return match store.get()? {
            Some((blob, version)) => {
                write_local(vault_path, &blob)?;
                state.last_synced_version = version;
                state.last_synced_fingerprint = fingerprint(&blob);
                Ok(SyncOutcome::Pulled { version, backed_up: None })
            }
            None => Err(SyncError::Server(
                "there's no vault here yet and nothing on the server to pull".into(),
            )),
        };
    }

    let local = fs::read(vault_path).map_err(|e| SyncError::Io(e.to_string()))?;
    let local_fingerprint = fingerprint(&local);
    // "Never synced" counts as changed: we have something to upload.
    let local_changed = state.last_synced_fingerprint.is_empty()
        || local_fingerprint != state.last_synced_fingerprint;

    let server = store.get()?;
    let server_version = server.as_ref().map(|(_, v)| *v);

    match force {
        Force::Pull => {
            let Some((blob, version)) = server else {
                return Err(SyncError::Server("there's nothing on the server to pull".into()));
            };
            let backed_up =
                if local_changed { Some(backup_local(vault_path, &local)?) } else { None };
            write_local(vault_path, &blob)?;
            state.last_synced_version = version;
            state.last_synced_fingerprint = fingerprint(&blob);
            Ok(SyncOutcome::Pulled { version, backed_up })
        }
        Force::Push => {
            // Before overwriting the server, keep its copy as a local backup.
            if let Some((blob, _)) = &server {
                backup_local(vault_path, blob)?;
            }
            let version = store.put(server_version.unwrap_or(0), &local)?;
            state.last_synced_version = version;
            state.last_synced_fingerprint = local_fingerprint;
            Ok(SyncOutcome::Pushed { version })
        }
        Force::Auto => match decide(local_changed, state.last_synced_version, server_version) {
            Decision::UpToDate => Ok(SyncOutcome::UpToDate),
            Decision::Pull { server_version } => {
                // decide() only returns Pull when the server had a copy, so this
                // is belt and braces rather than a path we expect to hit.
                let Some((blob, _)) = server else {
                    return Err(SyncError::Server("there's nothing on the server to pull".into()));
                };
                write_local(vault_path, &blob)?;
                state.last_synced_version = server_version;
                state.last_synced_fingerprint = fingerprint(&blob);
                Ok(SyncOutcome::Pulled { version: server_version, backed_up: None })
            }
            Decision::Push => {
                let version = store.put(server_version.unwrap_or(0), &local)?;
                state.last_synced_version = version;
                state.last_synced_fingerprint = local_fingerprint;
                Ok(SyncOutcome::Pushed { version })
            }
            Decision::Conflict { server_version } => Ok(SyncOutcome::Conflict { server_version }),
        },
    }
}

/// Overwrite the vault file with new bytes.
fn write_local(vault_path: &Path, blob: &[u8]) -> Result<(), SyncError> {
    fs::write(vault_path, blob).map_err(|e| SyncError::Io(e.to_string()))
}

/// Save a copy of `bytes` next to the vault, named with the time, and return
/// where it went. Used so a conflict never throws anything away.
fn backup_local(vault_path: &Path, bytes: &[u8]) -> Result<PathBuf, SyncError> {
    let stamp =
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
    let mut name = vault_path.as_os_str().to_os_string();
    name.push(format!(".conflict-{stamp}"));
    let path = PathBuf::from(name);
    fs::write(&path, bytes).map_err(|e| SyncError::Io(e.to_string()))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn decide_covers_the_four_cases() {
        // Server empty -> push ours.
        assert_eq!(decide(false, 0, None), Decision::Push);
        assert_eq!(decide(true, 0, None), Decision::Push);
        // In step.
        assert_eq!(decide(false, 3, Some(3)), Decision::UpToDate);
        // Server moved, we didn't -> pull.
        assert_eq!(decide(false, 3, Some(5)), Decision::Pull { server_version: 5 });
        // We changed, server didn't -> push.
        assert_eq!(decide(true, 3, Some(3)), Decision::Push);
        // Both changed -> conflict.
        assert_eq!(decide(true, 3, Some(5)), Decision::Conflict { server_version: 5 });
    }

    #[test]
    fn sync_state_round_trips_and_old_notes_without_a_fingerprint_load() {
        let dir = std::env::temp_dir().join(format!("pm-sync-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("v.pmv");

        let state = SyncState {
            url: "http://127.0.0.1:8080".into(),
            last_synced_version: 7,
            last_synced_fingerprint: "abc".into(),
        };
        state.save(&vault).unwrap();
        assert_eq!(SyncState::load(&vault).unwrap(), Some(state));

        // A notes file written before fingerprints existed still loads.
        fs::write(
            SyncState::sidecar_path(&vault),
            br#"{"url":"http://x","last_synced_version":2}"#,
        )
        .unwrap();
        let loaded = SyncState::load(&vault).unwrap().unwrap();
        assert_eq!(loaded.last_synced_version, 2);
        assert_eq!(loaded.last_synced_fingerprint, "");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn server_storage_enforces_the_version_guard() {
        let dir = std::env::temp_dir().join(format!("pm-sync-store-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        let store = ServerStorage::new(&dir);

        assert!(store.read().unwrap().is_none(), "starts empty");

        // First write starts from version 0 and becomes version 1.
        assert_eq!(store.write(0, b"blob-one").unwrap(), 1);
        assert_eq!(store.read().unwrap(), Some((b"blob-one".to_vec(), 1)));

        // A write based on the stale version 0 is refused.
        assert!(matches!(store.write(0, b"stale"), Err(SyncError::Conflict { server_version: 1 })));
        // The stored blob is untouched.
        assert_eq!(store.read().unwrap(), Some((b"blob-one".to_vec(), 1)));

        // A write based on the current version 1 goes through as version 2.
        assert_eq!(store.write(1, b"blob-two").unwrap(), 2);
        assert_eq!(store.read().unwrap(), Some((b"blob-two".to_vec(), 2)));

        fs::remove_dir_all(&dir).ok();
    }

    /// A pretend server that keeps the blob in memory, so the sync logic can be
    /// tested without a network.
    struct FakeStore {
        inner: RefCell<Option<(Vec<u8>, u64)>>,
    }
    impl FakeStore {
        fn empty() -> FakeStore {
            FakeStore { inner: RefCell::new(None) }
        }
        fn with(blob: &[u8], version: u64) -> FakeStore {
            FakeStore { inner: RefCell::new(Some((blob.to_vec(), version))) }
        }
    }
    impl VaultStore for FakeStore {
        fn get(&self) -> Result<Option<(Vec<u8>, u64)>, SyncError> {
            Ok(self.inner.borrow().clone())
        }
        fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
            let mut slot = self.inner.borrow_mut();
            let current = slot.as_ref().map(|(_, v)| *v).unwrap_or(0);
            if base_version != current {
                return Err(SyncError::Conflict { server_version: current });
            }
            let next = current + 1;
            *slot = Some((blob.to_vec(), next));
            Ok(next)
        }
    }

    fn temp_vault(tag: &str, contents: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pm-sync-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pmv");
        fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn first_sync_pushes_the_local_vault_up() {
        let vault = temp_vault("push", b"local-v1");
        let store = FakeStore::empty();
        let mut state = SyncState::default();

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 1 });
        assert_eq!(state.last_synced_version, 1);
        assert_eq!(store.get().unwrap(), Some((b"local-v1".to_vec(), 1)));

        // Running it again with nothing changed does nothing.
        assert_eq!(sync(&store, &vault, &mut state, Force::Auto).unwrap(), SyncOutcome::UpToDate);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_newer_server_copy_is_pulled_down() {
        let vault = temp_vault("pull", b"old-local");
        let store = FakeStore::with(b"server-v4", 4);
        // We last synced at version 4 with these exact local bytes, then the
        // server moved to 4... set up: local unchanged since v4, server now 4.
        let mut state = SyncState {
            url: "x".into(),
            last_synced_version: 3,
            last_synced_fingerprint: fingerprint(b"old-local"),
        };

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Pulled { version: 4, backed_up: None });
        assert_eq!(fs::read(&vault).unwrap(), b"server-v4");
        assert_eq!(state.last_synced_version, 4);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn both_changed_is_a_conflict_that_moves_nothing() {
        let vault = temp_vault("conflict", b"local-changed");
        let store = FakeStore::with(b"server-changed", 5);
        let mut state = SyncState {
            url: "x".into(),
            last_synced_version: 3,
            last_synced_fingerprint: fingerprint(b"something-older"),
        };

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Conflict { server_version: 5 });
        // Nothing moved.
        assert_eq!(fs::read(&vault).unwrap(), b"local-changed");
        assert_eq!(store.get().unwrap(), Some((b"server-changed".to_vec(), 5)));

        // --pull resolves it: the server wins, our copy is backed up.
        let outcome = sync(&store, &vault, &mut state, Force::Pull).unwrap();
        match outcome {
            SyncOutcome::Pulled { version: 5, backed_up: Some(path) } => {
                assert_eq!(fs::read(&path).unwrap(), b"local-changed", "old local was saved");
            }
            other => panic!("expected a pull with a backup, got {other:?}"),
        }
        assert_eq!(fs::read(&vault).unwrap(), b"server-changed");

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn force_push_overwrites_the_server_and_backs_its_copy_up() {
        let vault = temp_vault("forcepush", b"mine-wins");
        let store = FakeStore::with(b"theirs", 2);
        let mut state = SyncState {
            url: "x".into(),
            last_synced_version: 1,
            last_synced_fingerprint: fingerprint(b"older"),
        };

        let outcome = sync(&store, &vault, &mut state, Force::Push).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 3 });
        assert_eq!(store.get().unwrap(), Some((b"mine-wins".to_vec(), 3)));

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }
}
