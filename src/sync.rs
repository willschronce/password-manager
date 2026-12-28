use crate::browser::token_matches;
use crate::{Vault, backup, http, location};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const VERSION_HEADER: &str = "X-Vault-Version";
pub const BASE_VERSION_HEADER: &str = "X-Vault-Base-Version";
// Goes along in both directions. Versions up to 0.11.0 neither send nor read it.
pub const HASH_HEADER: &str = "X-Vault-SHA256";

const MAX_VAULT_BYTES: usize = 16 * 1024 * 1024;
const SHORT_TOKEN: usize = 16;
const KEEP_FINGERPRINTS: usize = 100;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SYNC_TIMEOUT: Duration = Duration::from_secs(60);
const SERVER_LIMITS: http::Limits = http::Limits {
    connections: 64,
    head: Duration::from_secs(10),
    transfer: Duration::from_secs(60),
};

// Errors

#[derive(Debug)]
pub enum SyncError {
    Network(String),
    Server(String),
    Conflict { server_version: u64 },
    Protocol(String),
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
                 Use `pm-cli sync --pull` to take the server's copy, or `pm-cli sync --push` to \
                 upload yours. The copy that loses is backed up first."
            ),
            SyncError::Protocol(m) => write!(f, "unexpected answer from the sync server ({m})"),
            SyncError::Io(m) => write!(f, "couldn't read or write a local file ({m})"),
        }
    }
}

impl std::error::Error for SyncError {}

// Fingerprinting the file

pub fn fingerprint(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

// The little file that remembers where we sync and what we last agreed on

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncState {
    pub url: String,
    #[serde(default)]
    pub last_synced_version: u64,
    #[serde(default)]
    pub last_synced_fingerprint: String,
    // The address the two values above belong to. `url` may already be a new one.
    #[serde(default)]
    pub synced_url: String,
    // Fingerprints of server copies this device has already moved past.
    #[serde(default)]
    pub earlier_fingerprints: Vec<String>,
}

impl SyncState {
    fn synced_before(&self) -> bool {
        self.last_synced_version > 0 || !self.last_synced_fingerprint.is_empty()
    }

    // Version numbers from two servers can't be compared.
    fn version_known(&self) -> bool {
        self.synced_before() && self.synced_url == self.url
    }

    fn agreed(&mut self, version: u64, fingerprint: String) {
        if self.last_synced_fingerprint != fingerprint {
            self.moved_past(self.last_synced_fingerprint.clone());
        }
        self.earlier_fingerprints.retain(|earlier| *earlier != fingerprint);
        self.last_synced_version = version;
        self.last_synced_fingerprint = fingerprint;
        self.synced_url = self.url.clone();
    }

    fn moved_past(&mut self, fingerprint: String) {
        if fingerprint.is_empty() || self.earlier_fingerprints.contains(&fingerprint) {
            return;
        }
        self.earlier_fingerprints.push(fingerprint);
        let extra = self.earlier_fingerprints.len().saturating_sub(KEEP_FINGERPRINTS);
        self.earlier_fingerprints.drain(..extra);
    }

    pub fn sidecar_path(vault_path: &Path) -> PathBuf {
        let mut name = vault_path.as_os_str().to_os_string();
        name.push(".sync.json");
        PathBuf::from(name)
    }

    pub fn load(vault_path: &Path) -> Result<Option<SyncState>, SyncError> {
        let path = Self::sidecar_path(vault_path);
        match fs::read(&path) {
            Ok(bytes) => {
                let mut state: SyncState = serde_json::from_slice(&bytes)
                    .map_err(|e| SyncError::Io(format!("the sync notes are unreadable: {e}")))?;
                // Notes from v0.10.0 and older.
                if state.synced_url.is_empty() && state.synced_before() {
                    state.synced_url = state.url.clone();
                }
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SyncError::Io(e.to_string())),
        }
    }

    pub fn save(&self, vault_path: &Path) -> Result<(), SyncError> {
        let path = Self::sidecar_path(vault_path);
        let text = serde_json::to_vec_pretty(self)
            .map_err(|e| SyncError::Io(format!("couldn't write the sync notes: {e}")))?;
        location::write_private(&path, &text).map_err(|e| SyncError::Io(e.to_string()))
    }
}

// Deciding what to do

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    UpToDate,
    Pull,
    Push,
    Conflict,
    ServerChanged,
    ServerEmpty,
    OlderCopy,
}

// Compares contents, not version numbers: a server that was reset, restored or
// swapped for another one starts counting again. `local` and `server` are
// fingerprints, `None` where there is no vault.
pub fn decide(state: &SyncState, local: Option<&str>, server: Option<(&str, u64)>) -> Decision {
    let older = server.is_some_and(|(s, _)| state.earlier_fingerprints.iter().any(|e| e == s));
    if older && server.map(|(s, _)| s) != local {
        return Decision::OlderCopy;
    }
    let Some(local) = local else {
        return Decision::Pull;
    };
    let Some((server, server_version)) = server else {
        return match state.version_known() {
            true => Decision::ServerEmpty,
            false => Decision::Push,
        };
    };
    if local == server {
        return Decision::UpToDate;
    }
    let local_changed = local != state.last_synced_fingerprint;
    let server_changed = server != state.last_synced_fingerprint;
    match (local_changed, server_changed) {
        (true, true) => Decision::Conflict,
        (true, false) => Decision::Push,
        (false, _) if state.version_known() && server_version > state.last_synced_version => {
            Decision::Pull
        }
        (false, _) => Decision::ServerChanged,
    }
}

// Talking to the server

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerCopy {
    pub blob: Vec<u8>,
    pub version: u64,
    // The fingerprint from when it was uploaded, if the server kept one.
    pub hash: Option<String>,
}

impl ServerCopy {
    fn problem(&self) -> Option<String> {
        if self.hash.as_ref().is_some_and(|hash| *hash != fingerprint(&self.blob)) {
            return Some("it was damaged since it was uploaded".into());
        }
        Vault::check_file(&self.blob).err().map(|e| e.to_string())
    }
}

pub trait VaultStore {
    fn get(&self) -> Result<Option<ServerCopy>, SyncError>;
    fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError>;
}

pub struct HttpStore {
    agent: ureq::Agent,
    base_url: String,
    token: Option<String>,
}

impl HttpStore {
    pub fn new(url: &str, token: Option<String>) -> HttpStore {
        HttpStore::with_timeout(url, token, SYNC_TIMEOUT)
    }

    fn with_timeout(url: &str, token: Option<String>, timeout: Duration) -> HttpStore {
        // pm-server never redirects. ureq turns a redirected upload into a
        // download, which would then look like an upload that worked.
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout(timeout)
            .build();
        HttpStore { agent, base_url: url.trim_end_matches('/').to_string(), token }
    }

    fn vault_url(&self) -> String {
        format!("{}/vault", self.base_url)
    }

    fn auth(&self, req: ureq::Request) -> ureq::Request {
        // Asks pm-server 0.10.0 for a length where it would send chunks.
        let req = req.set("TE", "identity");
        match &self.token {
            Some(t) => req.set("Authorization", &format!("Bearer {t}")),
            None => req,
        }
    }
}

// A token typed into the app wins over the one in the environment.
pub fn client_token(typed: &str) -> Option<String> {
    let from_env = std::env::var("PM_SYNC_TOKEN").ok();
    [Some(typed.to_string()), from_env]
        .into_iter()
        .flatten()
        .map(|token| token.trim().to_string())
        .find(|token| !token.is_empty())
}

fn parse_version(header: Option<&str>) -> Result<u64, SyncError> {
    header
        .ok_or_else(|| SyncError::Protocol(format!("no {VERSION_HEADER} header")))?
        .parse()
        .map_err(|_| SyncError::Protocol(format!("{VERSION_HEADER} wasn't a number")))
}

// These texts end up on a terminal, where control characters can do more than
// show, and part of them may come from the server.
fn network(error: impl std::fmt::Display) -> SyncError {
    let shown = |c: char| match c {
        '\u{061c}' | '\u{200e}' | '\u{200f}' => '?',
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '?',
        c if c.is_control() => '?',
        c => c,
    };
    SyncError::Network(error.to_string().chars().take(300).map(shown).collect())
}

fn refused(code: u16) -> SyncError {
    SyncError::Server(match code {
        400 => "400, the upload didn't arrive in one piece, so try again".into(),
        401 => "401, it needs an access token and got none or a different one".into(),
        403 => "403, without an access token it only answers to its IP address or localhost".into(),
        413 => "413, your password file is too large for it".into(),
        300..=399 => {
            format!("{code}, this address redirects to another one, so enter that one instead")
        }
        _ => format!("status {code}"),
    })
}

fn read_vault(resp: ureq::Response) -> Result<Vec<u8>, SyncError> {
    // Without a length, a download that was cut off looks like a whole one.
    let declared = resp
        .header("Content-Length")
        .and_then(|h| h.trim().parse::<usize>().ok())
        .ok_or_else(|| SyncError::Protocol("it didn't say how long the vault is".into()))?;
    let mut blob = Vec::new();
    resp.into_reader().take(MAX_VAULT_BYTES as u64 + 1).read_to_end(&mut blob).map_err(network)?;
    if blob.len() > MAX_VAULT_BYTES {
        return Err(SyncError::Server("its copy is too large to be a vault".into()));
    }
    if declared != blob.len() {
        return Err(SyncError::Network("the download was cut off".into()));
    }
    Ok(blob)
}

impl VaultStore for HttpStore {
    fn get(&self) -> Result<Option<ServerCopy>, SyncError> {
        match self.auth(self.agent.get(&self.vault_url())).call() {
            Ok(resp) if resp.status() == 200 => {
                let version = parse_version(resp.header(VERSION_HEADER))?;
                let hash = resp.header(HASH_HEADER).map(|h| h.trim().to_ascii_lowercase());
                Ok(Some(ServerCopy { blob: read_vault(resp)?, version, hash }))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => Err(refused(resp.status())),
            Err(ureq::Error::Transport(t)) => Err(network(t)),
        }
    }

    fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
        let req = self
            .auth(self.agent.put(&self.vault_url()))
            .set(BASE_VERSION_HEADER, &base_version.to_string())
            .set(HASH_HEADER, &fingerprint(blob));
        match req.send_bytes(blob) {
            Ok(resp) if resp.status() == 200 => parse_version(resp.header(VERSION_HEADER)),
            Err(ureq::Error::Status(409, resp)) => {
                let server_version = parse_version(resp.header(VERSION_HEADER)).unwrap_or(0);
                Err(SyncError::Conflict { server_version })
            }
            Ok(resp) | Err(ureq::Error::Status(_, resp)) => Err(refused(resp.status())),
            Err(ureq::Error::Transport(t)) => Err(network(t)),
        }
    }
}

fn read_if_present(path: &Path) -> Result<Option<Vec<u8>>, SyncError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SyncError::Io(e.to_string())),
    }
}

// The server's side: one file holding a line with the version and the vault's
// fingerprint, then the vault

const STORE_TAG: &str = "pm-sync-2 ";
// From v0.11.0, without the fingerprint.
const OLD_STORE_TAG: &str = "pm-sync-1 ";

fn parse_store_line(line: &[u8]) -> Option<(u64, Option<String>)> {
    let line = std::str::from_utf8(line).ok()?;
    if let Some(version) = line.strip_prefix(OLD_STORE_TAG) {
        return Some((version.parse().ok()?, None));
    }
    let (version, hash) = line.strip_prefix(STORE_TAG)?.split_once(' ')?;
    let is_hash = hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit());
    is_hash.then_some((version.parse().ok()?, Some(hash.to_string())))
}

pub struct ServerStorage {
    dir: PathBuf,
}

impl ServerStorage {
    pub fn new(dir: impl Into<PathBuf>) -> ServerStorage {
        ServerStorage { dir: dir.into() }
    }

    fn store_path(&self) -> PathBuf {
        self.dir.join("vault.store")
    }

    // Up to v0.10.0 the vault and its version were two files.
    fn old_blob_path(&self) -> PathBuf {
        self.dir.join("vault.blob")
    }

    fn old_version_path(&self) -> PathBuf {
        self.dir.join("vault.version")
    }

    pub fn read(&self) -> Result<Option<ServerCopy>, SyncError> {
        let Some(bytes) = read_if_present(&self.store_path())? else {
            return self.read_old_pair();
        };
        let damaged = || SyncError::Protocol("the stored vault is damaged".into());
        let line_end = bytes.iter().position(|b| *b == b'\n').ok_or_else(damaged)?;
        let (version, hash) = parse_store_line(&bytes[..line_end]).ok_or_else(damaged)?;
        // A vault that doesn't fit its hash is still handed out, with the hash:
        // the device can tell, and may have a good copy to replace it with.
        Ok(Some(ServerCopy { blob: bytes[line_end + 1..].to_vec(), version, hash }))
    }

    fn read_old_pair(&self) -> Result<Option<ServerCopy>, SyncError> {
        // Without the vault a leftover version means nothing. Counting on from
        // it would refuse every upload, since clients see an empty server.
        let Some(blob) = read_if_present(&self.old_blob_path())? else {
            return Ok(None);
        };
        let version = match read_if_present(&self.old_version_path())? {
            Some(text) => String::from_utf8_lossy(&text)
                .trim()
                .parse()
                .map_err(|_| SyncError::Protocol("stored version is not a number".into()))?,
            None => 0,
        };
        Ok(Some(ServerCopy { blob, version, hash: None }))
    }

    pub fn write(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
        // Another pm-server may use the same folder. Windows even lets a second
        // one have the port, if only one of them listens beyond this computer.
        let _lock =
            location::lock_vault(&self.store_path()).map_err(|e| SyncError::Io(e.to_string()))?;
        let current = self.read()?.map_or(0, |copy| copy.version);
        if base_version != current {
            return Err(SyncError::Conflict { server_version: current });
        }
        let next = current + 1;
        let mut bytes = format!("{STORE_TAG}{next} {}\n", fingerprint(blob)).into_bytes();
        bytes.extend_from_slice(blob);
        location::write_atomic(&self.store_path(), &bytes)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        // An older pm-server started here later must not serve the old pair.
        let _ = fs::remove_file(self.old_blob_path());
        let _ = fs::remove_file(self.old_version_path());
        Ok(next)
    }
}

// The request handler

struct ServerResponse {
    status: u16,
    version: Option<u64>,
    hash: Option<String>,
    body: Vec<u8>,
}

impl ServerResponse {
    fn status(code: u16, message: &str) -> ServerResponse {
        ServerResponse {
            status: code,
            version: None,
            hash: None,
            body: message.as_bytes().to_vec(),
        }
    }
}

#[derive(Default)]
struct RequestHead {
    method: String,
    path: String,
    host: Option<String>,
    origin: Option<String>,
    authorization: Option<String>,
    base_version: Option<String>,
    body_length: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    Download,
    Upload { base_version: u64 },
}

// Everything that can be refused without reading the body.
fn check(head: &RequestHead, expected_token: Option<&str>) -> Result<Wanted, ServerResponse> {
    // Only browsers send Origin, and no web page has business here.
    if head.origin.is_some() {
        return Err(ServerResponse::status(403, "web pages can't use this server"));
    }

    if let Some(expected) = expected_token {
        let sent = head.authorization.as_deref().and_then(|h| h.strip_prefix("Bearer "));
        if !token_matches(expected, sent) {
            return Err(ServerResponse::status(401, "unauthorized"));
        }
    } else if !head.host.as_deref().is_some_and(is_address_or_localhost) {
        return Err(ServerResponse::status(
            403,
            "without an access token, use this server's IP address or localhost",
        ));
    }

    if head.path != "/vault" {
        return Err(ServerResponse::status(404, "not found"));
    }

    match head.method.as_str() {
        "GET" => Ok(Wanted::Download),
        "PUT" => {
            let base_version =
                head.base_version.as_deref().and_then(|h| h.trim().parse().ok()).ok_or_else(
                    || ServerResponse::status(400, "missing or bad base-version header"),
                )?;
            match head.body_length {
                None => Err(ServerResponse::status(411, "the length of the vault is missing")),
                Some(n) if n > MAX_VAULT_BYTES => {
                    Err(ServerResponse::status(413, "the vault is too large"))
                }
                Some(_) => Ok(Wanted::Upload { base_version }),
            }
        }
        _ => Err(ServerResponse::status(405, "method not allowed")),
    }
}

// A web page can point its own domain name at this server and then count as the
// same site. It can't do that with a plain address.
fn is_address_or_localhost(host: &str) -> bool {
    let host = host.trim();
    let name = host.split(':').next().unwrap_or_default();
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    name.eq_ignore_ascii_case("localhost")
        || host.parse::<SocketAddr>().is_ok()
        || unbracketed.parse::<IpAddr>().is_ok()
}

fn download(storage: &ServerStorage) -> ServerResponse {
    match storage.read() {
        Ok(Some(copy)) => ServerResponse {
            status: 200,
            version: Some(copy.version),
            hash: copy.hash,
            body: copy.blob,
        },
        Ok(None) => ServerResponse::status(404, "no vault stored yet"),
        Err(e) => ServerResponse::status(500, &e.to_string()),
    }
}

fn upload(
    storage: &ServerStorage,
    base_version: u64,
    hash: Option<&str>,
    body: &[u8],
) -> ServerResponse {
    if hash.is_some_and(|hash| !hash.trim().eq_ignore_ascii_case(&fingerprint(body))) {
        return ServerResponse::status(400, "the upload was damaged on the way");
    }
    match storage.write(base_version, body) {
        Ok(version) => {
            ServerResponse { status: 200, version: Some(version), hash: None, body: Vec::new() }
        }
        Err(SyncError::Conflict { server_version }) => ServerResponse {
            status: 409,
            version: Some(server_version),
            hash: None,
            body: b"version conflict".to_vec(),
        },
        Err(e) => ServerResponse::status(500, &e.to_string()),
    }
}

pub fn listen(addr: &str, has_token: bool, allow_no_token: bool) -> Result<TcpListener, String> {
    let addrs: Vec<SocketAddr> = addr.to_socket_addrs().map_err(|e| e.to_string())?.collect();
    if !has_token && !allow_no_token && !only_this_computer(&addrs) {
        return Err("other devices could reach this address, and anyone who can would be able to \
             read or replace the stored vault. Set an access token in PM_SERVER_TOKEN first, or \
             add --allow-no-token to run without one"
            .into());
    }
    // Bind what was checked, so a name can't resolve to something else now.
    TcpListener::bind(&addrs[..]).map_err(|e| e.to_string())
}

// Only a warning, because refusing to start would break a server that has run
// like this for a while.
pub fn short_token_warning(token: &str, listening_on: SocketAddr) -> Option<String> {
    let short = token.chars().count() < SHORT_TOKEN;
    (short && !only_this_computer(&[listening_on])).then(|| {
        format!(
            "Warning: PM_SERVER_TOKEN is shorter than {SHORT_TOKEN} characters, and other devices \
             can reach this address and try to guess it. A longer one is safer. This makes one: \
             pm-cli generate --length 40 --no-symbols"
        )
    })
}

fn only_this_computer(addrs: &[SocketAddr]) -> bool {
    addrs.iter().all(|addr| addr.ip().to_canonical().is_loopback())
}

// The server's loop. It runs for as long as the program does.
pub fn serve(listener: TcpListener, storage: ServerStorage, token: Option<String>) {
    let storage = Mutex::new(storage);
    http::Server::new(SERVER_LIMITS)
        .run(listener, move |request, client| answer(request, client, &storage, token.as_deref()));
}

fn answer(
    request: &http::Request,
    client: &mut http::Client,
    storage: &Mutex<ServerStorage>,
    token: Option<&str>,
) -> http::Response {
    let header = |name: &str| request.header(name).map(str::to_string);
    let head = RequestHead {
        method: request.method.clone(),
        path: request.target.clone(),
        host: header("Host"),
        origin: header("Origin"),
        authorization: header("Authorization"),
        base_version: header(BASE_VERSION_HEADER),
        body_length: request.body_length,
    };

    let result = check(&head, token).and_then(|wanted| {
        client.admit();
        match wanted {
            Wanted::Download => Ok(download(&locked(storage))),
            Wanted::Upload { base_version } => {
                let body = client
                    .read_body(MAX_VAULT_BYTES)
                    .map_err(|_| ServerResponse::status(400, "the upload was cut off"))?;
                let hash = request.header(HASH_HEADER);
                Ok(upload(&locked(storage), base_version, hash, &body))
            }
        }
    });
    let result = result.unwrap_or_else(|refused| refused);

    let mut response = http::Response::new(result.status, result.body);
    if let Some(version) = result.version {
        response.headers.push((VERSION_HEADER, version.to_string()));
    }
    if let Some(hash) = result.hash {
        response.headers.push((HASH_HEADER, hash));
    }
    response
}

fn locked(storage: &Mutex<ServerStorage>) -> MutexGuard<'_, ServerStorage> {
    storage.lock().unwrap_or_else(PoisonError::into_inner)
}

// Putting it together: one sync

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Force {
    Auto,
    Push,
    Pull,
    // For someone who was told that their key doesn't open the server's copy.
    PullUnopened,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate,
    Pulled { version: u64, backed_up: Option<PathBuf> },
    Pushed { version: u64, backed_up: Option<PathBuf> },
    Conflict { server_version: u64 },
    ServerChanged { server_version: u64 },
    ServerEmpty,
    OlderCopy { server_version: u64 },
    UnusableServerCopy { server_version: u64, why: String },
    UnopenedServerCopy { server_version: u64 },
}

impl SyncOutcome {
    // What to tell the user when nothing was moved and they have to choose.
    pub fn question(&self) -> Option<String> {
        match self {
            SyncOutcome::UpToDate | SyncOutcome::Pulled { .. } | SyncOutcome::Pushed { .. } => None,
            SyncOutcome::Conflict { .. } => Some(
                "Your copy and the server's are different, and each may have changes the other \
                 doesn't. Nothing was moved. Pick which copy to keep."
                    .into(),
            ),
            SyncOutcome::ServerChanged { .. } => Some(
                "The server has a different copy, and it isn't an update of the one this device \
                 synced last. The server may have been reset, restored or replaced. Nothing was \
                 moved. Pick which copy to keep."
                    .into(),
            ),
            SyncOutcome::ServerEmpty => Some(
                "The server has no vault, though this device synced with it before. Was it \
                 started from a different folder? Nothing was moved. You can upload your copy."
                    .into(),
            ),
            SyncOutcome::OlderCopy { .. } => Some(
                "The server has gone back to an older copy that this device already had. Logins \
                 added or changed since then may be missing from it. Nothing was moved. Pick \
                 which copy to keep."
                    .into(),
            ),
            SyncOutcome::UnusableServerCopy { why, .. } => Some(format!(
                "The server's copy can't be used: {why}. Your copy was left alone. You can upload \
                 it to replace the server's."
            )),
            SyncOutcome::UnopenedServerCopy { .. } => Some(
                "The server's copy doesn't open with the master password you unlocked with. \
                 That's normal if the password was changed on another device, or if this device \
                 has a new file and your real one is on the server. If neither fits, the copy may \
                 be damaged or someone else's. Nothing was moved. Pick which copy to keep. The \
                 server's needs its own master password."
                    .into(),
            ),
        }
    }

    // How to take the server's copy, if that is one of the choices.
    pub fn keep_server(&self) -> Option<Force> {
        match self {
            SyncOutcome::Conflict { .. }
            | SyncOutcome::ServerChanged { .. }
            | SyncOutcome::OlderCopy { .. } => Some(Force::Pull),
            SyncOutcome::UnopenedServerCopy { .. } => Some(Force::PullUnopened),
            _ => None,
        }
    }
}

// Without a key, as in pm-cli, which never asks for the master password here.
// The server's copy is only checked against its hash then.
pub fn sync(
    store: &dyn VaultStore,
    vault_path: &Path,
    state: &mut SyncState,
    force: Force,
) -> Result<SyncOutcome, SyncError> {
    sync_checked(store, vault_path, state, force, &|_| true)
}

// `opens` says whether the key of the open vault fits a file.
pub fn sync_checked(
    store: &dyn VaultStore,
    vault_path: &Path,
    state: &mut SyncState,
    force: Force,
    opens: &dyn Fn(&[u8]) -> bool,
) -> Result<SyncOutcome, SyncError> {
    let local = read_if_present(vault_path)?;
    let local_print = local.as_deref().map(fingerprint);
    let server = store.get()?;
    let server_print = server.as_ref().map(|copy| (fingerprint(&copy.blob), copy.version));
    let server_version = server.as_ref().map_or(0, |copy| copy.version);

    let decision = decide(
        state,
        local_print.as_deref(),
        server_print.as_ref().map(|(print, version)| (print.as_str(), *version)),
    );
    let decision = match (force, decision) {
        (_, Decision::UpToDate) => Decision::UpToDate,
        (Force::Pull | Force::PullUnopened, _) => Decision::Pull,
        (Force::Push, _) if local.is_some() => Decision::Push,
        (_, decision) => decision,
    };

    let offers_server = matches!(
        decision,
        Decision::Pull | Decision::Conflict | Decision::ServerChanged | Decision::OlderCopy
    );
    if let Some(copy) = server.as_ref().filter(|_| offers_server) {
        if let Some(why) = copy.problem() {
            return Ok(SyncOutcome::UnusableServerCopy { server_version, why });
        }
        // An older copy is asked about as such first.
        let ask = force != Force::PullUnopened && decision != Decision::OlderCopy;
        if ask && !opens(&copy.blob) {
            return Ok(SyncOutcome::UnopenedServerCopy { server_version });
        }
    }

    match decision {
        Decision::UpToDate => {
            state.agreed(server_version, local_print.unwrap_or_default());
            Ok(SyncOutcome::UpToDate)
        }
        Decision::Pull => {
            let Some(copy) = server else {
                return Err(SyncError::Server("there's nothing on the server to pull".into()));
            };
            let gave_up_ours = force != Force::Auto
                && local_print.as_ref() != Some(&state.last_synced_fingerprint);
            take_server_copy(vault_path, state, &copy, local.as_deref(), gave_up_ours)
        }
        Decision::Push => {
            let (Some(local), Some(local_print)) = (local, local_print) else {
                return Err(SyncError::Io("there's no vault here to upload".into()));
            };
            // The server keeps one copy, so a damaged file must not take its place.
            if let Err(e) = Vault::check_file(&local) {
                return Err(SyncError::Io(format!(
                    "the password file here can't be used ({e}), so it was not uploaded. Restore \
                     a backup, or take the server's copy with pm-cli sync --pull"
                )));
            }
            // Before overwriting a copy the user gave up on, keep it.
            let backed_up = match &server {
                Some(copy) if force == Force::Push => Some(backup_local(vault_path, &copy.blob)?),
                _ => None,
            };
            let version = upload_ours(store, server.map(|copy| copy.version), &local)?;
            if let Some((replaced, _)) = server_print {
                state.moved_past(replaced);
            }
            state.agreed(version, local_print);
            Ok(SyncOutcome::Pushed { version, backed_up })
        }
        Decision::Conflict => Ok(SyncOutcome::Conflict { server_version }),
        Decision::ServerChanged => Ok(SyncOutcome::ServerChanged { server_version }),
        Decision::ServerEmpty => Ok(SyncOutcome::ServerEmpty),
        Decision::OlderCopy => Ok(SyncOutcome::OlderCopy { server_version }),
    }
}

fn upload_ours(
    store: &dyn VaultStore,
    server_version: Option<u64>,
    ours: &[u8],
) -> Result<u64, SyncError> {
    match (store.put(server_version.unwrap_or(0), ours), server_version) {
        // A v0.10.0 server that lost its vault but not the version next to it
        // says it is empty and then refuses version 0 for good.
        (Err(SyncError::Conflict { server_version }), None) if server_version > 0 => {
            match store.get()? {
                None => store.put(server_version, ours),
                Some(_) => Err(SyncError::Conflict { server_version }),
            }
        }
        (answer, _) => answer,
    }
}

// The only place a sync replaces the vault. `seen` is our file as it was when
// the sync started. When the user chose the server's copy over their own
// changes, ours is kept next to the vault as well as in the backups.
fn take_server_copy(
    vault_path: &Path,
    state: &mut SyncState,
    copy: &ServerCopy,
    seen: Option<&[u8]>,
    gave_up_ours: bool,
) -> Result<SyncOutcome, SyncError> {
    let server_version = copy.version;
    let io_error = |e: std::io::Error| SyncError::Io(e.to_string());
    let _lock = location::lock_vault(vault_path).map_err(io_error)?;
    // Something was saved while we talked to the server, so nobody has decided
    // about these bytes yet.
    if read_if_present(vault_path)?.as_deref() != seen {
        return Ok(SyncOutcome::Conflict { server_version });
    }
    let mut backed_up =
        backup::back_up(vault_path, &backup::default_dir(), SystemTime::now()).map_err(io_error)?;
    if let Some(bytes) = seen.filter(|_| gave_up_ours) {
        backed_up = Some(backup_local(vault_path, bytes)?);
    }
    location::write_atomic(vault_path, &copy.blob).map_err(io_error)?;

    state.agreed(server_version, fingerprint(&copy.blob));
    Ok(SyncOutcome::Pulled { version: server_version, backed_up })
}

// Beside the vault, for a version of it that would be lost otherwise.
pub fn backup_local(vault_path: &Path, bytes: &[u8]) -> Result<PathBuf, SyncError> {
    let stamp =
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
    let mut name = vault_path.as_os_str().to_os_string();
    name.push(format!(".conflict-{stamp}"));
    let mut path = PathBuf::from(&name);
    let mut count = 1;
    // Creating the file claims its name, so a copy never replaces another one.
    while let Err(e) = fs::File::create_new(&path) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(SyncError::Io(e.to_string()));
        }
        count += 1;
        let mut next = name.clone();
        next.push(format!("-{count}"));
        path = PathBuf::from(next);
    }
    location::write_private(&path, bytes).map_err(|e| {
        let _ = fs::remove_file(&path);
        SyncError::Io(e.to_string())
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::sync::mpsc;
    use std::thread;

    fn parts(copy: Result<Option<ServerCopy>, SyncError>) -> Option<(Vec<u8>, u64)> {
        copy.unwrap().map(|copy| (copy.blob, copy.version))
    }

    fn server_copy((blob, version): (Vec<u8>, u64)) -> ServerCopy {
        ServerCopy { blob, version, hash: None }
    }

    fn synced_at(version: u64, contents: &[u8]) -> SyncState {
        let mut state = SyncState { url: "http://one".into(), ..Default::default() };
        state.agreed(version, fingerprint(contents));
        state
    }

    #[test]
    fn decide_compares_contents_before_version_numbers() {
        let new = SyncState { url: "http://one".into(), ..Default::default() };
        let known = SyncState { last_synced_fingerprint: "base".into(), ..synced_at(5, b"") };
        let moved = SyncState { url: "http://two".into(), ..known.clone() };

        // No vault here yet: the server's is the only one.
        assert_eq!(decide(&new, None, Some(("theirs", 1))), Decision::Pull);
        // Empty server: fine for a first upload, odd for one we synced with.
        assert_eq!(decide(&new, Some("ours"), None), Decision::Push);
        assert_eq!(decide(&moved, Some("base"), None), Decision::Push);
        assert_eq!(decide(&known, Some("base"), None), Decision::ServerEmpty);
        assert_eq!(decide(&known, Some("ours"), None), Decision::ServerEmpty);

        for version in [0, 5, 6, u64::MAX] {
            for state in [&new, &known, &moved] {
                let same = decide(state, Some("same"), Some(("same", version)));
                assert_eq!(same, Decision::UpToDate);
                let both = decide(state, Some("ours"), Some(("theirs", version)));
                assert_eq!(both, Decision::Conflict);
            }
            for state in [&known, &moved] {
                let ours = decide(state, Some("ours"), Some(("base", version)));
                assert_eq!(ours, Decision::Push);
            }
        }

        // Only the server's copy differs: an update only if the count went up on
        // the same server.
        let theirs = |state, version| decide(state, Some("base"), Some(("theirs", version)));
        assert_eq!(theirs(&known, 6), Decision::Pull);
        assert_eq!(theirs(&known, 5), Decision::ServerChanged);
        assert_eq!(theirs(&known, 1), Decision::ServerChanged);
        assert_eq!(theirs(&moved, 6), Decision::ServerChanged);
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
            synced_url: "http://127.0.0.1:9090".into(),
            earlier_fingerprints: vec!["older".into(), "old".into()],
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
        assert!(loaded.version_known(), "they belong to the address in the notes");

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
        assert_eq!(parts(store.read()), Some((b"blob-one".to_vec(), 1)));

        // A write based on the stale version 0 is refused.
        assert!(matches!(store.write(0, b"stale"), Err(SyncError::Conflict { server_version: 1 })));
        // The stored blob is untouched.
        assert_eq!(parts(store.read()), Some((b"blob-one".to_vec(), 1)));

        // A write based on the current version 1 goes through as version 2.
        assert_eq!(store.write(1, b"blob-two").unwrap(), 2);
        assert_eq!(parts(store.read()), Some((b"blob-two".to_vec(), 2)));

        fs::remove_dir_all(&dir).ok();
    }

    fn server_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pm-sync-{tag}-{}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_stored_vault_and_its_version_are_one_file() {
        let dir = server_dir("onefile");
        let store = ServerStorage::new(&dir);
        store.write(0, b"line one\nline two").unwrap();

        let mut files: Vec<_> =
            fs::read_dir(&dir).unwrap().map(|f| f.unwrap().file_name()).collect();
        files.sort();
        assert_eq!(files, ["vault.store", "vault.store.lock"]);
        assert_eq!(parts(store.read()), Some((b"line one\nline two".to_vec(), 1)));

        for damaged in [
            &b""[..],
            b"pm-sync-1 3",
            b"pm-sync-1 x\nvault",
            b"pm-sync-2 3\nvault",
            b"pm-sync-2 3 beef\nvault",
            b"PWVT\nvault",
        ] {
            fs::write(dir.join("vault.store"), damaged).unwrap();
            assert!(store.read().is_err());
            assert!(store.write(0, b"new").is_err(), "a damaged store is not an empty one");
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_store_from_v0_11_is_read_and_gets_a_hash_with_the_next_upload() {
        let dir = server_dir("oldstore");
        fs::write(dir.join("vault.store"), b"pm-sync-1 3\nold\nvault").unwrap();
        let store = ServerStorage::new(&dir);
        assert_eq!(store.read().unwrap(), Some(server_copy((b"old\nvault".to_vec(), 3))));
        assert_eq!(store.write(3, b"new").unwrap(), 4);
        assert_eq!(store.read().unwrap().unwrap().hash, Some(fingerprint(b"new")));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_vault_damaged_on_the_server_is_not_taken_and_can_be_replaced() {
        let dir = server_dir("bitrot");
        let storage = ServerStorage::new(&dir);
        let (base, newer) = (vault_bytes(), vault_bytes());
        storage.write(0, &base).unwrap();
        storage.write(1, &newer).unwrap();
        let file = dir.join("vault.store");
        let mut stored = fs::read(&file).unwrap();
        *stored.last_mut().unwrap() ^= 1;
        fs::write(&file, stored).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let store = HttpStore::new(&format!("http://{}", listener.local_addr().unwrap()), None);
        thread::spawn(move || serve(listener, storage, None));

        // Whether this device is behind, changed something too, or insists.
        let ours = vault_bytes();
        for (local, force) in [(&base, Force::Auto), (&ours, Force::Auto), (&ours, Force::Pull)] {
            let vault = temp_vault("bitrot-device", local);
            let outcome = sync(&store, &vault, &mut synced_at(1, &base), force).unwrap();
            assert!(
                matches!(&outcome, SyncOutcome::UnusableServerCopy { why, .. }
                    if why.contains("damaged")),
                "got {outcome:?}"
            );
            assert_eq!(fs::read(&vault).unwrap(), *local);
        }

        let vault = temp_vault("bitrot-device", &ours);
        let outcome = sync(&store, &vault, &mut synced_at(1, &base), Force::Push).unwrap();
        assert!(matches!(outcome, SyncOutcome::Pushed { version: 3, .. }), "got {outcome:?}");
        assert_eq!(store.get().unwrap().unwrap().problem(), None);
        fs::remove_dir_all(vault.parent().unwrap()).ok();
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_upload_damaged_on_the_way_is_not_stored() {
        let dir = server_dir("badupload");
        let store = ServerStorage::new(&dir);
        assert_eq!(upload(&store, 0, Some(&fingerprint(b"vault")), b"vaulT").status, 400);
        assert_eq!(store.read().unwrap(), None);
        assert_eq!(upload(&store, 0, Some(&fingerprint(b"vault")), b"vault").status, 200);
        assert_eq!(upload(&store, 1, None, b"from an older client").status, 200);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_copy_the_open_vaults_key_does_not_fit_is_asked_about() {
        let (base, ours, theirs) = (vault_bytes(), vault_bytes(), vault_bytes());
        for (local, server_version, first) in [
            (&base, 4, SyncOutcome::UnopenedServerCopy { server_version: 4 }),
            (&ours, 4, SyncOutcome::UnopenedServerCopy { server_version: 4 }),
            (&base, 1, SyncOutcome::UnopenedServerCopy { server_version: 1 }),
        ] {
            let vault = temp_vault("unopened", local);
            let store = FakeStore::with(&theirs, server_version);
            let mut state = synced_at(3, &base);
            for force in [Force::Auto, Force::Pull] {
                let outcome = sync_checked(&store, &vault, &mut state, force, &|_| false).unwrap();
                assert_eq!(outcome, first);
                assert_eq!(fs::read(&vault).unwrap(), *local);
                assert_eq!(state, synced_at(3, &base));
            }
            let chosen = first.keep_server().unwrap();
            let outcome = sync_checked(&store, &vault, &mut state, chosen, &|_| false).unwrap();
            assert!(matches!(outcome, SyncOutcome::Pulled { backed_up: Some(_), .. }));
            assert_eq!(fs::read(&vault).unwrap(), theirs);
            assert_eq!(take_backup(&vault), *local);
            fs::remove_dir_all(vault.parent().unwrap()).ok();
        }

        // An older copy is asked about twice, because both things are true.
        let vault = temp_vault("unopened-older", &ours);
        let store = FakeStore::with(&base, 4);
        let mut state = synced_at(2, &base);
        state.agreed(3, fingerprint(&ours));
        let mut ask = |force| sync_checked(&store, &vault, &mut state, force, &|_| false).unwrap();
        assert_eq!(ask(Force::Auto), SyncOutcome::OlderCopy { server_version: 4 });
        assert_eq!(ask(Force::Pull), SyncOutcome::UnopenedServerCopy { server_version: 4 });
        assert!(matches!(ask(Force::Push), SyncOutcome::Pushed { version: 5, .. }));
        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn two_servers_on_one_folder_never_both_take_an_upload() {
        let dir = server_dir("shared");
        let stored: Vec<u64> = thread::scope(|scope| {
            let servers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let store = ServerStorage::new(&dir);
                        let mut stored = Vec::new();
                        for _ in 0..50 {
                            let version = store.read().unwrap().map_or(0, |copy| copy.version);
                            match store.write(version, b"vault") {
                                Ok(version) => stored.push(version),
                                Err(SyncError::Conflict { .. }) => {}
                                Err(e) => panic!("{e}"),
                            }
                        }
                        stored
                    })
                })
                .collect();
            servers.into_iter().flat_map(|server| server.join().unwrap()).collect()
        });
        let different: std::collections::BTreeSet<_> = stored.iter().collect();
        assert_eq!(different.len(), stored.len(), "a version was given out twice");
        assert_eq!(ServerStorage::new(&dir).read().unwrap().unwrap().version, stored.len() as u64);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn files_from_an_older_server_are_carried_over_then_removed() {
        let dir = server_dir("oldpair");
        fs::write(dir.join("vault.blob"), b"old").unwrap();
        fs::write(dir.join("vault.version"), "7").unwrap();
        let store = ServerStorage::new(&dir);

        assert_eq!(parts(store.read()), Some((b"old".to_vec(), 7)));
        assert!(matches!(store.write(6, b"x"), Err(SyncError::Conflict { server_version: 7 })));
        assert!(dir.join("vault.blob").exists(), "a refused upload changes nothing");

        assert_eq!(store.write(7, b"new").unwrap(), 8);
        assert!(!dir.join("vault.blob").exists());
        assert!(!dir.join("vault.version").exists());
        assert_eq!(parts(store.read()), Some((b"new".to_vec(), 8)));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_leftover_version_without_a_vault_counts_as_empty() {
        let dir = server_dir("leftover");
        fs::write(dir.join("vault.version"), "7").unwrap();
        let store = ServerStorage::new(&dir);

        assert_eq!(parts(store.read()), None);
        assert_eq!(store.write(0, b"mine").unwrap(), 1);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn only_loopback_addresses_may_go_without_a_token() {
        let only_local = |addr: &str| only_this_computer(&[addr.parse().unwrap()]);
        for local in ["127.0.0.1:8080", "127.0.1.1:80", "[::1]:8080", "[::ffff:127.0.0.1]:1"] {
            assert!(only_local(local), "{local}");
        }
        for open in ["0.0.0.0:8080", "[::]:8080", "192.168.1.5:8080", "[fe80::1]:8080"] {
            assert!(!only_local(open), "{open}");
        }
        let mixed = ["127.0.0.1:1".parse().unwrap(), "10.0.0.2:1".parse().unwrap()];
        assert!(!only_this_computer(&mixed));

        assert!(listen("0.0.0.0:0", false, false).is_err());
        assert!(listen("127.0.0.1:0", false, false).is_ok());
        assert!(listen("localhost:0", false, false).is_ok());
    }

    #[test]
    fn a_short_token_is_warned_about_only_where_others_can_try_it() {
        let warns = |token: &str, address: &str| {
            short_token_warning(token, address.parse().unwrap()).is_some()
        };
        assert!(warns("s3cret", "0.0.0.0:8080"));
        assert!(warns("fifteen letters", "192.168.1.5:8080"));
        assert!(!warns("sixteen letters!", "0.0.0.0:8080"));
        assert!(!warns("s3cret", "127.0.0.1:8080"));
        assert!(!warns("s3cret", "[::1]:8080"));
    }

    #[test]
    fn a_typed_token_is_trimmed_and_wins() {
        assert_eq!(client_token("  typed \n").as_deref(), Some("typed"));
    }

    fn upload_head(length: Option<usize>) -> RequestHead {
        RequestHead {
            method: "PUT".into(),
            path: "/vault".into(),
            host: Some("127.0.0.1:8080".into()),
            base_version: Some("0".into()),
            body_length: length,
            ..Default::default()
        }
    }

    fn refusal(head: &RequestHead, token: Option<&str>) -> Option<u16> {
        check(head, token).err().map(|response| response.status)
    }

    #[test]
    fn requests_are_refused_before_their_body_is_read() {
        assert_eq!(refusal(&upload_head(Some(5000)), None), None);
        assert_eq!(refusal(&upload_head(Some(5000)), Some("secret")), Some(401));
        assert_eq!(refusal(&upload_head(None), None), Some(411));
        assert_eq!(refusal(&upload_head(Some(MAX_VAULT_BYTES)), None), None);
        assert_eq!(refusal(&upload_head(Some(MAX_VAULT_BYTES + 1)), None), Some(413));

        let head = RequestHead { path: "/other".into(), ..upload_head(Some(5)) };
        assert_eq!(refusal(&head, None), Some(404));
        let head = RequestHead { method: "POST".into(), ..upload_head(Some(5)) };
        assert_eq!(refusal(&head, None), Some(405));
        let head = RequestHead { base_version: None, ..upload_head(Some(5)) };
        assert_eq!(refusal(&head, None), Some(400));
    }

    #[test]
    fn without_a_token_only_plain_addresses_are_answered() {
        let download = |host: Option<&str>| RequestHead {
            method: "GET".into(),
            path: "/vault".into(),
            host: host.map(Into::into),
            ..Default::default()
        };
        for host in [
            "127.0.0.1:8080",
            "192.168.1.5:8080",
            "10.0.0.2",
            "[::1]:8080",
            "[::1]",
            "LocalHost:80",
        ] {
            assert_eq!(refusal(&download(Some(host)), None), None, "{host}");
        }
        for host in [
            "evil.example:8080",
            "evil.example",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "",
        ] {
            assert_eq!(refusal(&download(Some(host)), None), Some(403), "{host}");
        }
        assert_eq!(refusal(&download(None), None), Some(403));

        // A page can't know the token, so any name is fine with one.
        let mut named = download(Some("vault.home.example"));
        named.authorization = Some("Bearer secret".into());
        assert_eq!(refusal(&named, Some("secret")), None);
        named.origin = Some("http://evil.example".into());
        assert_eq!(refusal(&named, Some("secret")), Some(403));
    }

    // Answers one connection with these bytes, then stays quiet until the
    // client gives up.
    fn canned_server(answer: Vec<u8>) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = std::io::Write::write_all(&mut stream, &answer);
            let mut rest = [0; 1024];
            while matches!(stream.read(&mut rest), Ok(n) if n > 0) {}
        });
        url
    }

    #[test]
    fn a_silent_server_times_out() {
        let url = canned_server(
            b"HTTP/1.1 200 OK\r\nX-Vault-Version: 1\r\nContent-Length: 100\r\n\r\nhalf".to_vec(),
        );
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let store = HttpStore::with_timeout(&url, None, Duration::from_millis(300));
            let _ = sender.send(store.get());
        });
        let answer = receiver.recv_timeout(Duration::from_secs(5)).expect("it should give up");
        assert!(matches!(answer, Err(SyncError::Network(_))), "got {answer:?}");
    }

    #[test]
    fn a_download_that_was_cut_off_is_not_a_vault() {
        for rest in [
            "Content-Length: 100\r\n\r\nhalf",
            "Transfer-Encoding: chunked\r\n\r\n64\r\nhalf",
            "Content-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n0\r\n\r\n",
            "\r\nhalf",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let answer = format!("HTTP/1.1 200 OK\r\nX-Vault-Version: 1\r\n{rest}");
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 1024];
                let length = stream.read(&mut request).unwrap();
                std::io::Write::write_all(&mut stream, answer.as_bytes()).unwrap();
                String::from_utf8_lossy(&request[..length]).into_owned()
            });
            let got = HttpStore::new(&url, None).get();
            assert!(got.is_err(), "{rest:?} gave {got:?}");
            assert!(server.join().unwrap().contains("\r\nTE: identity\r\n"));
        }
    }

    #[test]
    fn an_endless_download_is_cut_short() {
        let mut answer =
            b"HTTP/1.1 200 OK\r\nX-Vault-Version: 1\r\nContent-Length: 99000000\r\n\r\n".to_vec();
        answer.resize(answer.len() + MAX_VAULT_BYTES + 10_000, b'x');
        let store = HttpStore::new(&canned_server(answer), None);
        assert!(matches!(store.get(), Err(SyncError::Server(_))));
    }

    #[test]
    fn redirects_are_not_followed() {
        let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let answer = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/vault\r\nContent-Length: 0\r\n\r\n",
            elsewhere.local_addr().unwrap()
        );
        let store = HttpStore::with_timeout(
            &canned_server(answer.into_bytes()),
            Some("secret".into()),
            Duration::from_secs(2),
        );
        let error = store.get().unwrap_err().to_string();
        assert!(error.contains("redirects"), "got: {error}");
        assert!(elsewhere.accept().is_err(), "nothing should have connected");
    }

    #[test]
    fn text_from_the_server_never_reaches_the_terminal_raw() {
        let answer = b"HTTP/1.1 500 \x1b]0;x\x07boom\r\nContent-Length: 0\r\n\r\n";
        let store = HttpStore::new(&canned_server(answer.to_vec()), None);
        let error = store.get().unwrap_err().to_string();
        assert!(error.contains("500"), "got: {error:?}");
        assert!(!error.contains("boom") && !error.contains('\x1b'), "got: {error:?}");

        let error = network("a\x1b[2Jb\nc\u{202e}d").to_string();
        assert!(error.contains("a?[2Jb?c?d"), "got: {error:?}");
    }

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
        fn get(&self) -> Result<Option<ServerCopy>, SyncError> {
            Ok(self.inner.borrow().clone().map(server_copy))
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

    fn vault_bytes() -> Vec<u8> {
        Vault::create("test", crate::KdfParams::fast_for_tests()).unwrap().to_bytes().unwrap()
    }

    // The newest backup made of this vault, which is then cleaned up.
    fn take_backup(vault: &Path) -> Vec<u8> {
        let backups = backup::list(vault, &backup::default_dir());
        let bytes = fs::read(&backups[0].path).unwrap();
        for backup in backups {
            fs::remove_file(backup.path).ok();
        }
        bytes
    }

    #[test]
    fn first_sync_pushes_the_local_vault_up() {
        let ours = vault_bytes();
        let vault = temp_vault("push", &ours);
        let store = FakeStore::empty();
        let mut state = SyncState::default();

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 1, backed_up: None });
        assert_eq!(state.last_synced_version, 1);
        assert_eq!(parts(store.get()), Some((ours, 1)));

        // Running it again with nothing changed does nothing.
        assert_eq!(sync(&store, &vault, &mut state, Force::Auto).unwrap(), SyncOutcome::UpToDate);

        // An edit replaces a copy this device has had, so that isn't kept again.
        fs::write(&vault, vault_bytes()).unwrap();
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 2, backed_up: None });

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_newer_server_copy_is_pulled_down_and_the_old_one_kept() {
        let (old, new) = (vault_bytes(), vault_bytes());
        let vault = temp_vault("pull", &old);
        let store = FakeStore::with(&new, 4);
        let mut state = synced_at(3, &old);

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert!(matches!(outcome, SyncOutcome::Pulled { version: 4, backed_up: Some(_) }));
        assert_eq!(fs::read(&vault).unwrap(), new);
        assert_eq!(state.last_synced_version, 4);
        assert_eq!(take_backup(&vault), old);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_server_copy_that_is_not_a_vault_never_replaces_ours() {
        let old = vault_bytes();
        let vault = temp_vault("junk", &old);
        let before = synced_at(3, &old);
        let cut_short = &vault_bytes()[..60];
        for junk in [&b""[..], b"<html>busy</html>", cut_short] {
            for force in [Force::Auto, Force::Pull] {
                let mut state = before.clone();
                let store = FakeStore::with(junk, 4);
                let outcome = sync(&store, &vault, &mut state, force).unwrap();
                assert!(
                    matches!(outcome, SyncOutcome::UnusableServerCopy { server_version: 4, .. }),
                    "got {outcome:?}"
                );
                assert_eq!(fs::read(&vault).unwrap(), old);
                assert_eq!(state, before);
            }
        }

        // A device with no vault yet doesn't start out with junk either.
        fs::remove_file(&vault).unwrap();
        let store = FakeStore::with(b"", 4);
        let outcome = sync(&store, &vault, &mut SyncState::default(), Force::Auto).unwrap();
        assert!(matches!(outcome, SyncOutcome::UnusableServerCopy { .. }), "got {outcome:?}");
        assert!(!vault.exists());

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_damaged_file_here_is_not_uploaded() {
        let good = vault_bytes();
        for damaged in [&b""[..], &[0; 500], &good[..60]] {
            let vault = temp_vault("damaged", damaged);
            let store = FakeStore::with(&good, 3);
            let mut state = synced_at(3, &good);
            for force in [Force::Auto, Force::Push] {
                let error = sync(&store, &vault, &mut state, force).unwrap_err().to_string();
                assert!(error.contains("not uploaded"), "got: {error}");
                assert_eq!(parts(store.get()), Some((good.clone(), 3)));
            }

            let outcome = sync(&store, &vault, &mut state, Force::Pull).unwrap();
            assert!(matches!(outcome, SyncOutcome::Pulled { backed_up: Some(_), .. }));
            assert_eq!(fs::read(&vault).unwrap(), good);
            fs::remove_dir_all(vault.parent().unwrap()).ok();
        }
    }

    #[test]
    fn both_changed_is_a_conflict_that_moves_nothing() {
        let (ours, theirs) = (vault_bytes(), vault_bytes());
        let vault = temp_vault("conflict", &ours);
        let store = FakeStore::with(&theirs, 5);
        let mut state = synced_at(3, b"something-older");

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Conflict { server_version: 5 });
        // Nothing moved.
        assert_eq!(fs::read(&vault).unwrap(), ours);
        assert_eq!(parts(store.get()), Some((theirs.clone(), 5)));

        // --pull resolves it: the server wins, our copy is backed up.
        let outcome = sync(&store, &vault, &mut state, Force::Pull).unwrap();
        match outcome {
            SyncOutcome::Pulled { version: 5, backed_up: Some(path) } => {
                assert_eq!(path.parent(), vault.parent(), "kept next to the vault");
                assert_eq!(fs::read(&path).unwrap(), ours, "old local was saved");
            }
            other => panic!("expected a pull with a backup, got {other:?}"),
        }
        assert_eq!(fs::read(&vault).unwrap(), theirs);
        assert_eq!(take_backup(&vault), ours);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_chosen_pull_keeps_a_copy_even_when_ours_had_not_changed() {
        let (old, new) = (vault_bytes(), vault_bytes());
        let vault = temp_vault("chosenpull", &old);
        let store = FakeStore::with(&new, 4);
        let mut state = synced_at(3, &old);

        let outcome = sync(&store, &vault, &mut state, Force::Pull).unwrap();
        assert!(matches!(outcome, SyncOutcome::Pulled { backed_up: Some(_), .. }));
        assert_eq!(take_backup(&vault), old);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_reset_server_never_swallows_an_edit() {
        let (base, theirs, ours) = (vault_bytes(), vault_bytes(), vault_bytes());
        let vault = temp_vault("reset", &base);

        // The server was reset and another device got there first: version 1.
        let store = FakeStore::with(&theirs, 1);
        let mut state = synced_at(5, &base);
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::ServerChanged { server_version: 1 });
        assert_eq!(state, synced_at(5, &base), "asking again gives the same answer");

        fs::write(&vault, &ours).unwrap();
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Conflict { server_version: 1 });
        assert_eq!(parts(store.get()), Some((theirs, 1)));

        // Whatever the user picks settles it.
        sync(&store, &vault, &mut state, Force::Push).unwrap();
        assert_eq!(sync(&store, &vault, &mut state, Force::Auto).unwrap(), SyncOutcome::UpToDate);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn an_emptied_server_asks_before_uploading() {
        let base = vault_bytes();
        let vault = temp_vault("emptied", &base);
        let store = FakeStore::empty();
        let mut state = synced_at(5, &base);

        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::ServerEmpty);
        assert!(outcome.question().is_some() && outcome.keep_server().is_none());
        assert_eq!(parts(store.get()), None);

        let outcome = sync(&store, &vault, &mut state, Force::Push).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 1, backed_up: None });
        assert_eq!(sync(&store, &vault, &mut state, Force::Auto).unwrap(), SyncOutcome::UpToDate);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_new_address_is_remembered_until_the_question_is_settled() {
        let (base, theirs) = (vault_bytes(), vault_bytes());
        let vault = temp_vault("newaddress", &base);
        let store = FakeStore::with(&theirs, 9);

        // The notes are saved after a question too, and loaded again next time.
        for _ in 0..2 {
            let mut state = SyncState::load(&vault).unwrap().unwrap_or(synced_at(5, &base));
            state.url = "http://two".into();
            let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
            assert_eq!(outcome, SyncOutcome::ServerChanged { server_version: 9 });
            state.save(&vault).unwrap();
        }

        let mut state = SyncState::load(&vault).unwrap().unwrap();
        sync(&store, &vault, &mut state, Force::Pull).unwrap();
        assert!(state.version_known());
        assert_eq!(take_backup(&vault), base);
        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn an_upload_works_on_a_v0_10_server_that_lost_only_its_vault() {
        struct LostVault(RefCell<Option<Vec<u8>>>);
        impl VaultStore for LostVault {
            fn get(&self) -> Result<Option<ServerCopy>, SyncError> {
                Ok(self.0.borrow().clone().map(|blob| server_copy((blob, 8))))
            }
            fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
                if base_version != 7 {
                    return Err(SyncError::Conflict { server_version: 7 });
                }
                *self.0.borrow_mut() = Some(blob.to_vec());
                Ok(8)
            }
        }
        let ours = vault_bytes();
        let vault = temp_vault("lostblob", &ours);
        let store = LostVault(RefCell::new(None));

        let outcome = sync(&store, &vault, &mut synced_at(7, &ours), Force::Push).unwrap();
        assert_eq!(outcome, SyncOutcome::Pushed { version: 8, backed_up: None });
        assert_eq!(parts(store.get()), Some((ours, 8)));

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn an_older_server_copy_is_not_taken_without_asking() {
        let copies = [vault_bytes(), vault_bytes(), vault_bytes()];
        let vault = temp_vault("rollback", &copies[0]);
        let mut state = synced_at(1, &copies[0]);
        for (at, copy) in [(2, &copies[1]), (3, &copies[2])] {
            let outcome = sync(&FakeStore::with(copy, at), &vault, &mut state, Force::Auto);
            assert!(matches!(outcome, Ok(SyncOutcome::Pulled { .. })));
        }

        // The first copy comes back as if it were new.
        let store = FakeStore::with(&copies[0], 4);
        for _ in 0..2 {
            let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
            assert_eq!(outcome, SyncOutcome::OlderCopy { server_version: 4 });
            assert_eq!(fs::read(&vault).unwrap(), copies[2]);
        }

        // Taking it anyway settles it, and the copy it replaced is now the old one.
        sync(&store, &vault, &mut state, Force::Pull).unwrap();
        assert_eq!(sync(&store, &vault, &mut state, Force::Auto).unwrap(), SyncOutcome::UpToDate);
        let back = FakeStore::with(&copies[2], 5);
        let outcome = sync(&back, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::OlderCopy { server_version: 5 });
        // An edit of the copy that was taken is an ordinary one.
        fs::write(&vault, vault_bytes()).unwrap();
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert!(matches!(outcome, SyncOutcome::Pushed { .. }), "got {outcome:?}");

        take_backup(&vault);
        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn a_server_copy_the_user_replaced_does_not_come_back_on_its_own() {
        let (base, ours, theirs) = (vault_bytes(), vault_bytes(), vault_bytes());
        let vault = temp_vault("comeback", &ours);
        let mut state = synced_at(1, &base);
        sync(&FakeStore::with(&theirs, 2), &vault, &mut state, Force::Push).unwrap();

        let store = FakeStore::with(&theirs, 9);
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::OlderCopy { server_version: 9 });

        // With the same old copy on both sides there is nothing to ask.
        fs::write(&vault, &theirs).unwrap();
        let outcome = sync(&store, &vault, &mut state, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::UpToDate);

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn the_list_of_earlier_copies_stays_short() {
        let mut state = SyncState::default();
        for n in 0..(KEEP_FINGERPRINTS as u64 + 50) {
            state.agreed(n, format!("copy {n}"));
        }
        assert_eq!(state.earlier_fingerprints.len(), KEEP_FINGERPRINTS);
        assert_eq!(state.earlier_fingerprints.last().unwrap(), "copy 148");
    }

    // Saves the vault while the sync is waiting for the server.
    struct SavesMeanwhile<'a> {
        store: FakeStore,
        vault: &'a Path,
        saved: &'a [u8],
    }
    impl VaultStore for SavesMeanwhile<'_> {
        fn get(&self) -> Result<Option<ServerCopy>, SyncError> {
            fs::write(self.vault, self.saved).unwrap();
            self.store.get()
        }
        fn put(&self, base_version: u64, blob: &[u8]) -> Result<u64, SyncError> {
            self.store.put(base_version, blob)
        }
    }

    #[test]
    fn a_save_made_during_a_sync_is_not_overwritten() {
        let (old, new, saved) = (vault_bytes(), vault_bytes(), vault_bytes());
        for (force, existed) in
            [(Force::Auto, true), (Force::Pull, true), (Force::Auto, false), (Force::Pull, false)]
        {
            let vault = temp_vault("race", &old);
            if !existed {
                fs::remove_file(&vault).unwrap();
            }
            let store =
                SavesMeanwhile { store: FakeStore::with(&new, 4), vault: &vault, saved: &saved };
            let before = synced_at(3, &old);
            let mut state = before.clone();

            let outcome = sync(&store, &vault, &mut state, force).unwrap();
            assert_eq!(outcome, SyncOutcome::Conflict { server_version: 4 });
            assert_eq!(fs::read(&vault).unwrap(), saved);
            assert_eq!(state, before);
            fs::remove_dir_all(vault.parent().unwrap()).ok();
        }
    }

    #[test]
    fn copies_made_in_the_same_second_are_all_kept() {
        let vault = temp_vault("samesecond", b"vault");
        let copies: Vec<_> = (0..5u8).map(|n| (n, backup_local(&vault, &[n]).unwrap())).collect();
        for (n, path) in copies {
            assert_eq!(fs::read(path).unwrap(), [n]);
        }
        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }

    #[test]
    fn force_push_overwrites_the_server_and_backs_its_copy_up() {
        let ours = vault_bytes();
        let vault = temp_vault("forcepush", &ours);
        let store = FakeStore::with(b"theirs", 2);
        let mut state = synced_at(1, b"older");

        let outcome = sync(&store, &vault, &mut state, Force::Push).unwrap();
        let SyncOutcome::Pushed { version: 3, backed_up: Some(copy) } = outcome else {
            panic!("expected a push that names the saved copy, got {outcome:?}");
        };
        assert_eq!(fs::read(copy).unwrap(), b"theirs");
        assert_eq!(parts(store.get()), Some((ours, 3)));

        fs::remove_dir_all(vault.parent().unwrap()).ok();
    }
}
