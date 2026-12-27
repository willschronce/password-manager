use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::session::IdleTimer;
use crate::vault::Vault;
use crate::{http, location};

pub const DEFAULT_ADDR: &str = "127.0.0.1:8765";
pub const DEFAULT_URL: &str = "http://127.0.0.1:8765";

// How long a lock waits for the connector to let go of its port.
const STOP_WAIT: Duration = Duration::from_millis(500);

const LIMITS: http::Limits = http::Limits {
    connections: 32,
    head: Duration::from_secs(10),
    transfer: Duration::from_secs(10),
};

// Which pages a saved address is offered on

#[derive(PartialEq)]
enum Host {
    Ip(IpAddr),
    Name(String),
}

struct Site {
    https: Option<bool>,
    host: Host,
    port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SiteMatch {
    Yes,
    No,
    // Right host, but the login is for https and the page isn't encrypted.
    NeedsHttps,
    // Right host, but another port, or https where the login is for http.
    OtherAddress,
}

// Anything a browser could read differently from us gives None, so it is
// never offered.
fn parse_site(raw: &str) -> Option<Site> {
    let s = raw.trim();
    let is_scheme = |p: &str| {
        p.starts_with(|c: char| c.is_ascii_alphabetic())
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    };
    let (https, rest) = match s.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => {
            match scheme.to_ascii_lowercase().as_str() {
                "https" => (Some(true), rest),
                "http" => (Some(false), rest),
                // An app address such as android:// is not a web host.
                _ => return None,
            }
        }
        // Browsers forgive a missing slash. Here "https:/bank.example" would be
        // a machine at home called "https".
        _ => match s.split_once(':') {
            Some((name, _)) if ["http", "https"].iter().any(|n| name.eq_ignore_ascii_case(n)) => {
                return None;
            }
            _ => (None, s),
        },
    };
    let authority = rest.split(['/', '\\', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);

    let (host, port) = if let Some(inner) = host_port.strip_prefix('[') {
        let (address, tail) = inner.split_once(']')?;
        let port = if tail.is_empty() { "" } else { tail.strip_prefix(':')? };
        (Host::Ip(IpAddr::V6(address.parse().ok()?)), port)
    } else {
        let (name, port) = host_port.split_once(':').unwrap_or((host_port, ""));
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            return None;
        }
        (name.parse().map(Host::Ip).unwrap_or(Host::Name(name)), port)
    };
    let port = match port {
        "" => None,
        p if p.bytes().all(|b| b.is_ascii_digit()) => Some(p.parse().ok()?),
        _ => return None,
    };
    Some(Site { https, host, port })
}

// Places where plain http is normal because a certificate is hard to get.
fn is_local(host: &Host) -> bool {
    match host {
        Host::Ip(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Host::Ip(IpAddr::V6(ip)) => {
            let first = ip.segments()[0];
            ip.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
        Host::Name(name) => {
            !name.contains('.')
                || [".localhost", ".local", ".home.arpa", ".internal", ".lan"]
                    .iter()
                    .any(|ending| name.ends_with(ending))
        }
    }
}

fn same_host(a: &Host, b: &Host) -> bool {
    // "www.shop" is a public site and "shop" a machine at home, so "www." is
    // only ignored in front of a name that has a dot of its own.
    let bare = |name: &str| match name.strip_prefix("www.") {
        Some(rest) if rest.contains('.') => rest.to_string(),
        _ => name.to_string(),
    };
    match (a, b) {
        (Host::Name(a), Host::Name(b)) => bare(a) == bare(b),
        _ => a == b,
    }
}

pub fn site_match(saved: &str, page_origin: &str) -> SiteMatch {
    let (Some(saved), Some(page)) = (parse_site(saved), parse_site(page_origin)) else {
        return SiteMatch::No;
    };
    let Some(page_https) = page.https else { return SiteMatch::No };
    if !same_host(&saved.host, &page.host) {
        return SiteMatch::No;
    }
    let page_port = page.port.unwrap_or(if page_https { 443 } else { 80 });
    let https_only = match saved.https {
        Some(https) => https,
        None => !is_local(&saved.host),
    };
    let offered = if https_only {
        page_https && page_port == saved.port.unwrap_or(443)
    } else if saved.https == Some(false) {
        let moved_to_https = saved.port.is_none() && page_https && page_port == 443;
        moved_to_https || (!page_https && page_port == saved.port.unwrap_or(80))
    } else {
        saved.port.is_none_or(|port| port == page_port)
    };
    match offered {
        true => SiteMatch::Yes,
        false if https_only && !page_https => SiteMatch::NeedsHttps,
        false => SiteMatch::OtherAddress,
    }
}

pub fn is_exposed(page_origin: &str) -> bool {
    parse_site(page_origin).is_some_and(|p| p.https == Some(false) && !is_local(&p.host))
}

// The token

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn token_matches(expected: &str, presented: Option<&str>) -> bool {
    match presented {
        Some(p) => constant_time_eq(expected.as_bytes(), p.as_bytes()),
        None => false,
    }
}

// The extension checks this before it sends the token, so a program that takes
// the port while pm is locked never gets to see it.
pub fn status_proof(token: &str, challenge: &str) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(b"pm status v1|");
    mac.update(challenge.as_bytes());
    data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
}

fn is_challenge(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

// Only a salt is kept on disk. The token comes from it and the vault key, so a
// program that can read this file, or replace it, doesn't learn the token.
// Unknown fields are refused so that a file from 0.10, which held the token
// itself, is replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfig {
    salt: String,
}

impl BrowserConfig {
    pub fn sidecar_path(vault_path: &Path) -> PathBuf {
        let mut name = vault_path.as_os_str().to_os_string();
        name.push(".browser.json");
        PathBuf::from(name)
    }

    pub fn load_or_create(vault_path: &Path) -> io::Result<BrowserConfig> {
        match fs::read(Self::sidecar_path(vault_path)) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(config) => Ok(config),
                Err(_) => Self::reset(vault_path),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::reset(vault_path),
            Err(e) => Err(e),
        }
    }

    // A new salt means a new token; the old one stops working.
    pub fn reset(vault_path: &Path) -> io::Result<BrowserConfig> {
        let config = BrowserConfig { salt: random_hex() };
        let text = serde_json::to_vec_pretty(&config).map_err(io::Error::other)?;
        location::write_private(&Self::sidecar_path(vault_path), &text)?;
        Ok(config)
    }

    pub fn token(&self, vault: &Vault) -> Zeroizing<String> {
        vault.derive_token(self.salt.as_bytes())
    }
}

pub fn now_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// Whether nobody has used the connector for this long. `activity` holds the
// time of the last request with the right token.
pub fn idle_for(activity: &AtomicU64, timeout: Duration) -> bool {
    // Read before the clock, or a request in between would look like the future.
    let last = activity.load(Ordering::SeqCst);
    is_idle(last, now_millis(), timeout)
}

// A clock that went backwards says nothing about how long it has been, so it
// counts as too long.
fn is_idle(last: u64, now: u64, timeout: Duration) -> bool {
    now.checked_sub(last).is_none_or(|idle| u128::from(idle) >= timeout.as_millis())
}

// Which callers are allowed

pub fn origin_allowed(origin: Option<&str>) -> bool {
    match origin {
        Some(o) => o.starts_with("chrome-extension://") || o.starts_with("moz-extension://"),
        None => false,
    }
}

pub fn host_is_local(host_header: &str) -> bool {
    let h = host_header.trim();
    let host = if let Some(rest) = h.strip_prefix('[') {
        rest.split_once(']').map(|(inner, _)| inner).unwrap_or(rest)
    } else {
        match h.rsplit_once(':') {
            Some((a, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => a,
            _ => h,
        }
    };
    let host = host.trim().to_ascii_lowercase();
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// The logins the connector is willing to hand out

#[derive(Clone)]
pub struct LoginRecord {
    pub name: String,
    pub url: String,
    pub username: String,
    pub password: String,
}

impl Drop for LoginRecord {
    fn drop(&mut self) {
        self.name.zeroize();
        self.url.zeroize();
        self.username.zeroize();
        self.password.zeroize();
    }
}

struct Listed {
    id: String,
    record: LoginRecord,
}

#[derive(Default)]
pub struct LoginSnapshot {
    pub unlocked: bool,
    logins: Vec<Listed>,
}

impl LoginSnapshot {
    pub fn locked() -> LoginSnapshot {
        LoginSnapshot::default()
    }

    // Each login gets a new random id, which the extension uses to ask for its
    // password.
    pub fn open(records: Vec<LoginRecord>) -> LoginSnapshot {
        let logins = records.into_iter().map(|record| Listed { id: random_hex(), record });
        LoginSnapshot { unlocked: true, logins: logins.collect() }
    }

    fn matches(&self, origin: &str) -> Vec<&Listed> {
        self.with_match(origin, SiteMatch::Yes)
    }

    // Checks the origin again, so an id alone isn't a way around the site match.
    fn password(&self, id: &str, origin: &str) -> Option<&str> {
        let login = self.matches(origin).into_iter().find(|l| l.id == id)?;
        Some(&login.record.password)
    }

    // Why the site's logins weren't offered, when the host alone would match.
    fn held_back(&self, origin: &str) -> Option<&'static str> {
        if !self.with_match(origin, SiteMatch::NeedsHttps).is_empty() {
            Some("needs_https")
        } else if !self.with_match(origin, SiteMatch::OtherAddress).is_empty() {
            Some("other_address")
        } else {
            None
        }
    }

    fn with_match(&self, origin: &str, wanted: SiteMatch) -> Vec<&Listed> {
        if !self.unlocked {
            return Vec::new();
        }
        self.logins.iter().filter(|l| site_match(&l.record.url, origin) == wanted).collect()
    }

    pub fn clear(&mut self) {
        self.logins.clear(); // each LoginRecord zeroes itself as it's dropped
        self.unlocked = false;
    }
}

pub struct ConnectorState {
    pub token: Zeroizing<String>,
    pub logins: LoginSnapshot,
    // How long nobody may use it before a request finds it locked.
    pub idle_limit: Option<Duration>,
    // The app's own timer. Its window may be hidden and not get to the lock in
    // time, and a request must not be answered after that.
    pub locks_with: Option<IdleTimer>,
}

impl ConnectorState {
    pub fn new(token: Zeroizing<String>) -> ConnectorState {
        ConnectorState {
            token,
            logins: LoginSnapshot::locked(),
            idle_limit: None,
            locks_with: None,
        }
    }
}

// The request and the response

pub struct ConnectorRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub host_header: Option<&'a str>,
    pub origin_header: Option<&'a str>,
    pub auth_header: Option<&'a str>,
}

pub struct ConnectorResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub allow_origin: Option<String>,
    // The request carried the right token, so the owner is using the connector.
    pub used_token: bool,
}

fn json_response(
    status: u16,
    value: serde_json::Value,
    allow_origin: Option<String>,
) -> ConnectorResponse {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    ConnectorResponse {
        status,
        content_type: "application/json",
        body,
        allow_origin,
        used_token: false,
    }
}

fn split_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    }
}

fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == name {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// Extension files saved by 0.10 or older ask by host name alone, which can't
// tell https from http. They only know how to show a list of logins, so the
// answer is a list with one line that says what to do.
fn outdated_extension(allow_origin: Option<String>) -> ConnectorResponse {
    let message = "Update the extension: in pm, click More, Browser extension, save the files \
                   again, then reload the extension in your browser.";
    json_response(
        200,
        json!({
            "error": "outdated_extension",
            "unlocked": true,
            "logins": [{ "name": message, "username": "", "password": "" }],
        }),
        allow_origin,
    )
}

fn answer_with_token(
    state: &ConnectorState,
    path: &str,
    query: Option<&str>,
    allow: Option<String>,
) -> ConnectorResponse {
    let origin = match query_param(query, "origin") {
        Some(o) if !o.trim().is_empty() => o,
        _ => return json_response(400, json!({ "error": "missing_origin" }), allow),
    };
    if !state.logins.unlocked {
        return json_response(200, json!({ "unlocked": false, "logins": [] }), allow);
    }
    if path == "/password" {
        let id = query_param(query, "id").unwrap_or_default();
        return match state.logins.password(&id, &origin) {
            Some(password) => {
                json_response(200, json!({ "unlocked": true, "password": password }), allow)
            }
            None => json_response(404, json!({ "error": "no_such_login" }), allow),
        };
    }
    let matches = state.logins.matches(&origin);
    let held_back = if matches.is_empty() { state.logins.held_back(&origin) } else { None };
    let logins: Vec<serde_json::Value> = matches
        .into_iter()
        .map(|l| json!({ "id": l.id, "name": l.record.name, "username": l.record.username }))
        .collect();
    json_response(
        200,
        json!({
            "unlocked": true,
            "logins": logins,
            "held_back": held_back,
            "exposed": is_exposed(&origin),
        }),
        allow,
    )
}

pub fn handle_request(state: &ConnectorState, req: &ConnectorRequest) -> ConnectorResponse {
    // 1. Must be a loopback Host (guards against DNS-rebinding).
    if !req.host_header.map(host_is_local).unwrap_or(false) {
        return json_response(403, json!({ "error": "forbidden" }), None);
    }
    // 2. Must come from a browser extension, not a web page.
    if !origin_allowed(req.origin_header) {
        return json_response(403, json!({ "error": "forbidden_origin" }), None);
    }
    let allow = req.origin_header.map(|o| o.to_string());

    // 3. CORS pre-flight.
    if req.method.eq_ignore_ascii_case("OPTIONS") {
        return ConnectorResponse {
            status: 204,
            content_type: "text/plain",
            body: Vec::new(),
            allow_origin: allow,
            used_token: false,
        };
    }

    let (path, query) = split_target(req.target);

    // 4. Routes.
    if path == "/status" && req.method.eq_ignore_ascii_case("GET") {
        let answer = match query_param(query, "challenge") {
            Some(challenge) if is_challenge(&challenge) => {
                json!({ "proof": status_proof(&state.token, &challenge) })
            }
            Some(_) => return json_response(400, json!({ "error": "bad_challenge" }), allow),
            // An outdated extension sends no challenge. It only goes on to
            // /logins, where it is told to update, if it hears "unlocked", so
            // this says nothing about the vault.
            None => json!({ "unlocked": true }),
        };
        return json_response(200, answer, allow);
    }

    if matches!(path, "/logins" | "/password") && req.method.eq_ignore_ascii_case("GET") {
        if query_param(query, "host").is_some() {
            return outdated_extension(allow);
        }
        let presented = req.auth_header.and_then(|h| h.strip_prefix("Bearer "));
        if !token_matches(&state.token, presented) {
            return json_response(401, json!({ "error": "unauthorized" }), allow);
        }
        return ConnectorResponse {
            used_token: true,
            ..answer_with_token(state, path, query, allow)
        };
    }

    json_response(404, json!({ "error": "not_found" }), allow)
}

// The HTTP plumbing (thin; the logic above is what's tested)

pub fn serve(listener: TcpListener, state: Arc<Mutex<ConnectorState>>, activity: Arc<AtomicU64>) {
    serve_until_stopped(&http::Server::new(LIMITS), listener, state, activity);
}

fn serve_until_stopped(
    server: &Arc<http::Server>,
    listener: TcpListener,
    state: Arc<Mutex<ConnectorState>>,
    activity: Arc<AtomicU64>,
) {
    server.run(listener, move |request, _| respond_to(request, &state, &activity));
}

fn respond_to(
    request: &http::Request,
    state: &Mutex<ConnectorState>,
    activity: &AtomicU64,
) -> http::Response {
    let result = {
        let mut state = lock_state(state);
        // Right after the computer wakes, a request can come before the owner's
        // own check. Answering it would also restart the idle time.
        let app_locks = state.locks_with.as_ref().is_some_and(|t| t.time_left().is_zero());
        if app_locks || state.idle_limit.is_some_and(|limit| idle_for(activity, limit)) {
            state.logins.clear();
        }
        handle_request(
            &state,
            &ConnectorRequest {
                method: &request.method,
                target: &request.target,
                host_header: request.header("Host"),
                origin_header: request.header("Origin"),
                auth_header: request.header("Authorization"),
            },
        )
    };

    if result.used_token {
        activity.store(now_millis(), Ordering::SeqCst);
    }

    let mut response = http::Response::new(result.status, result.body);
    response.headers.push(("Content-Type", result.content_type.to_string()));
    if let Some(origin) = result.allow_origin {
        response.headers.extend([
            ("Access-Control-Allow-Origin", origin),
            ("Vary", "Origin".to_string()),
            ("Access-Control-Allow-Headers", "Authorization, Content-Type".to_string()),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS".to_string()),
        ]);
    }
    response
}

fn lock_state(state: &Mutex<ConnectorState>) -> MutexGuard<'_, ConnectorState> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub struct ConnectorServer {
    state: Arc<Mutex<ConnectorState>>,
    server: Arc<http::Server>,
    thread: Option<JoinHandle<()>>,
    address: SocketAddr,
    url: String,
    token: Zeroizing<String>,
}

impl ConnectorServer {
    pub fn start(
        addr: &str,
        token: Zeroizing<String>,
        records: Vec<LoginRecord>,
        locks_with: IdleTimer,
    ) -> std::io::Result<ConnectorServer> {
        let listener = TcpListener::bind(addr)?;
        // The address actually bound, so a test can ask for port 0.
        let address = listener.local_addr()?;

        let mut connector_state = ConnectorState::new(token.clone());
        connector_state.logins = LoginSnapshot::open(records);
        connector_state.locks_with = Some(locks_with);
        let state = Arc::new(Mutex::new(connector_state));
        let server = http::Server::new(LIMITS);
        let activity = Arc::new(AtomicU64::new(now_millis()));

        let thread = {
            let (state, server) = (Arc::clone(&state), Arc::clone(&server));
            thread::spawn(move || serve_until_stopped(&server, listener, state, activity))
        };

        let url = format!("http://{address}");
        Ok(ConnectorServer { state, server, thread: Some(thread), address, url, token })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    // For a reset, or a new master password: both change the token.
    pub fn set_token(&mut self, token: Zeroizing<String>) {
        lock_state(&self.state).token = token.clone();
        self.token = token;
    }

    pub fn update_logins(&self, records: Vec<LoginRecord>) {
        lock_state(&self.state).logins = LoginSnapshot::open(records);
    }

    pub fn stop(&mut self) {
        // The logins go first, whatever other programs do with their end of a
        // connection. The app's window waits here, so the wait is short too.
        lock_state(&self.state).logins.clear();
        self.server.stop(self.address);
        if let Some(thread) = self.thread.take() {
            let give_up = Instant::now() + STOP_WAIT;
            while !thread.is_finished() && Instant::now() < give_up {
                thread::sleep(Duration::from_millis(10));
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for ConnectorServer {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn a_saved_address_is_offered_only_where_the_rule_allows() {
        use SiteMatch::{NeedsHttps, No, OtherAddress, Yes};
        let table = [
            // Saved with https: https only, and only on that port.
            ("https://bank.example/login", "https://bank.example", Yes),
            ("HTTPS://Bank.Example./", "https://bank.example", Yes),
            ("https://me:pw@bank.example:443/x?y=1", "https://bank.example", Yes),
            ("https://bank.example/login", "http://bank.example", NeedsHttps),
            ("https://bank.example", "https://bank.example:8443", OtherAddress),
            ("https://bank.example:8443", "https://bank.example:8443", Yes),
            ("https://bank.example:8443", "https://bank.example", OtherAddress),
            ("https://localhost:3000", "http://localhost:3000", NeedsHttps),
            // Saved with http: that port, or the default https one if none was given.
            ("http://old.example", "http://old.example", Yes),
            ("http://old.example", "https://old.example", Yes),
            ("http://old.example", "http://old.example:8080", OtherAddress),
            ("http://old.example", "https://old.example:8443", OtherAddress),
            ("http://old.example:80", "http://old.example", Yes),
            ("http://old.example:80", "https://old.example", OtherAddress),
            ("http://old.example:8080", "http://old.example:8080", Yes),
            ("http://old.example:8080", "https://old.example", OtherAddress),
            ("http://localhost:3000", "http://localhost:9999", OtherAddress),
            ("http://192.168.1.1", "http://192.168.1.1", Yes),
            ("http://192.168.1.1", "https://192.168.1.1", Yes),
            ("http://fritz.box", "http://fritz.box", Yes),
            ("http://[::1]:8080", "http://[::1]:8080", Yes),
            // No scheme, public host: https only.
            ("bank.example", "https://bank.example", Yes),
            ("bank.example", "http://bank.example", NeedsHttps),
            ("bank.example", "https://bank.example:8443", OtherAddress),
            ("bank.example:8443", "https://bank.example:8443", Yes),
            ("bank.example:8080", "http://bank.example:8080", NeedsHttps),
            ("8.8.8.8", "http://8.8.8.8", NeedsHttps),
            ("172.32.0.1", "http://172.32.0.1", NeedsHttps),
            ("[2001:db8::1]", "http://[2001:db8::1]", NeedsHttps),
            ("fritz.box", "http://fritz.box", NeedsHttps),
            // No scheme, local host, with a port: either scheme on that port.
            ("localhost:3000", "http://localhost:3000", Yes),
            ("localhost:3000", "https://localhost:3000", Yes),
            ("localhost:3000", "http://localhost:9999", OtherAddress),
            ("127.0.0.1:8000", "http://127.0.0.1:8000", Yes),
            ("nas:443", "https://nas", Yes),
            // No scheme, local host, no port: either scheme on any port.
            ("localhost", "http://localhost:3000", Yes),
            ("app.localhost", "http://app.localhost:3000", Yes),
            ("192.168.1.1", "http://192.168.1.1", Yes),
            ("192.168.1.1", "https://192.168.1.1", Yes),
            ("192.168.1.1", "http://192.168.1.1:8080", Yes),
            ("10.0.0.1", "http://10.0.0.1", Yes),
            ("169.254.1.1", "http://169.254.1.1", Yes),
            ("nas", "http://nas", Yes),
            ("router.local", "http://router.local", Yes),
            ("router.lan", "http://router.lan", Yes),
            ("nas.home.arpa", "http://nas.home.arpa", Yes),
            ("wiki.internal", "http://wiki.internal", Yes),
            ("[::1]", "http://[::1]:8080", Yes),
            ("[fd00::1]", "http://[fd00::1]", Yes),
            ("[fe80::1]", "http://[fe80::1]", Yes),
            // One leading www. is ignored, look-alikes and sub-domains are not.
            ("https://www.github.com", "https://github.com", Yes),
            ("github.com", "https://www.github.com", Yes),
            ("https://github.com", "https://github.com.evil.example", No),
            ("https://github.com", "https://githubb.com", No),
            ("https://github.com", "https://gist.github.com", No),
            ("localhost.evil.example", "http://localhost", No),
            ("localhost", "http://localhost.evil.example", No),
            ("shop", "http://www.shop", No),
            ("shop", "https://www.shop", No),
            // App addresses are not web hosts.
            ("android://aGFzaA==@com.squareup.cash/", "https://com.squareup.cash", No),
            ("androidapp://com.example.app", "https://com.example.app", No),
            ("ftp://files.example", "https://files.example", No),
            // Only text at the front counts as a scheme.
            ("a.example/?next=https://bank.example", "https://bank.example", No),
            ("a.example/?next=https://bank.example", "https://a.example", Yes),
            // A backslash ends the host, as it does in a browser.
            ("https://bank.example\\@evil.example/", "https://evil.example", No),
            ("https://bank.example\\@evil.example/", "https://bank.example", Yes),
            // Anything unclear is never offered.
            ("", "https://github.com", No),
            ("   ", "https://github.com", No),
            ("https://a.example,https://b.example", "https://a.example", No),
            ("https://a.example:99999", "https://a.example", No),
            ("https://a.example:80x", "https://a.example", No),
            ("https://a%2eexample", "https://a.example", No),
            ("::1", "http://[::1]", No),
            ("https:/bank.example", "http://https", No),
            ("https:me@localhost:3000", "http://localhost:3000", No),
            // A page is only ever named by its full origin.
            ("bank.example", "bank.example", No),
            ("bank.example", "null", No),
            ("bank.example", "", No),
        ];
        for (saved, page, expected) in table {
            assert_eq!(site_match(saved, page), expected, "{saved} on {page}");
        }
    }

    #[test]
    fn only_public_http_pages_count_as_exposed() {
        assert!(is_exposed("http://old.example"));
        assert!(is_exposed("http://8.8.8.8:8080"));
        assert!(!is_exposed("https://old.example"));
        assert!(!is_exposed("http://192.168.1.1"));
        assert!(!is_exposed("http://localhost:3000"));
    }

    #[test]
    fn token_check_needs_the_right_token() {
        assert!(token_matches("abc123", Some("abc123")));
        assert!(!token_matches("abc123", Some("abc124")));
        assert!(!token_matches("abc123", Some("abc1234")));
        assert!(!token_matches("abc123", Some("")));
        assert!(!token_matches("abc123", None));
    }

    fn a_vault() -> Vault {
        Vault::create("a long test password", KdfParams::fast_for_tests()).unwrap()
    }

    fn vault_path_in_new_folder(name: &str) -> PathBuf {
        let folder = format!("pm-connector-test-{name}-{}", std::process::id());
        let folder = std::env::temp_dir().join(folder);
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder.join("vault.pmv")
    }

    #[test]
    fn the_token_lasts_but_is_never_written_to_disk() {
        let path = vault_path_in_new_folder("lasts");
        let vault = a_vault();
        let token = BrowserConfig::load_or_create(&path).unwrap().token(&vault);
        assert_eq!(token.len(), 64, "32 bytes as hex");
        assert_eq!(BrowserConfig::load_or_create(&path).unwrap().token(&vault), token);

        let on_disk = fs::read_to_string(BrowserConfig::sidecar_path(&path)).unwrap();
        assert!(on_disk.contains("salt"));
        assert!(!on_disk.contains(token.as_str()));
    }

    #[test]
    fn a_planted_file_does_not_choose_the_token() {
        let path = vault_path_in_new_folder("planted");
        let sidecar = BrowserConfig::sidecar_path(&path);
        let (mine, theirs) = (a_vault(), a_vault());

        // The file from 0.10, or one another program wrote to look like it.
        fs::write(&sidecar, r#"{"token":"known"}"#).unwrap();
        assert_ne!(BrowserConfig::load_or_create(&path).unwrap().token(&mine).as_str(), "known");
        assert!(!fs::read_to_string(&sidecar).unwrap().contains("known"));

        // A salt they know is no use without the vault key.
        fs::write(&sidecar, r#"{"salt":"known"}"#).unwrap();
        let config = BrowserConfig::load_or_create(&path).unwrap();
        assert_ne!(config.token(&mine), config.token(&theirs));
    }

    #[test]
    fn a_reset_changes_the_token() {
        let path = vault_path_in_new_folder("reset");
        let vault = a_vault();
        let old = BrowserConfig::load_or_create(&path).unwrap().token(&vault);
        let new = BrowserConfig::reset(&path).unwrap().token(&vault);
        assert_ne!(old, new);
        assert_eq!(BrowserConfig::load_or_create(&path).unwrap().token(&vault), new);
    }

    #[test]
    fn only_extension_origins_are_allowed() {
        assert!(origin_allowed(Some("chrome-extension://abcdefg")));
        assert!(origin_allowed(Some("moz-extension://abcdefg")));
        assert!(!origin_allowed(Some("https://evil.example")));
        assert!(!origin_allowed(Some("http://127.0.0.1:8765")));
        assert!(!origin_allowed(None));
    }

    #[test]
    fn host_header_must_be_loopback() {
        assert!(host_is_local("127.0.0.1:8765"));
        assert!(host_is_local("127.0.0.1"));
        assert!(host_is_local("localhost:8765"));
        assert!(host_is_local("LOCALHOST"));
        assert!(host_is_local("[::1]:8765"));
        assert!(!host_is_local("evil.example"));
        assert!(!host_is_local("myapp.example:8765"));
    }

    // the router, end to end over the pure function

    fn secret_token() -> Zeroizing<String> {
        Zeroizing::new("secret-token".to_string())
    }

    fn state_with(unlocked: bool) -> ConnectorState {
        let mut state = ConnectorState::new(secret_token());
        if unlocked {
            state.logins = LoginSnapshot::open(vec![
                LoginRecord {
                    name: "GitHub".into(),
                    url: "https://github.com/login".into(),
                    username: "alex".into(),
                    password: "hunter2".into(),
                },
                LoginRecord {
                    name: "No site".into(),
                    url: String::new(),
                    username: "nobody".into(),
                    password: "x".into(),
                },
            ]);
        }
        state
    }

    fn req<'a>(
        method: &'a str,
        target: &'a str,
        origin: Option<&'a str>,
        auth: Option<&'a str>,
    ) -> ConnectorRequest<'a> {
        ConnectorRequest {
            method,
            target,
            host_header: Some("127.0.0.1:8765"),
            origin_header: origin,
            auth_header: auth,
        }
    }

    const EXT: &str = "chrome-extension://abcdefghijklmnop";

    #[test]
    fn a_non_loopback_host_is_refused() {
        let state = state_with(true);
        let mut r = req("GET", "/status", Some(EXT), None);
        r.host_header = Some("evil.example");
        assert_eq!(handle_request(&state, &r).status, 403);
    }

    #[test]
    fn a_web_page_origin_is_refused() {
        let state = state_with(true);
        let r = req(
            "GET",
            "/logins?origin=https://github.com",
            Some("https://evil.example"),
            Some("Bearer secret-token"),
        );
        assert_eq!(handle_request(&state, &r).status, 403);
    }

    #[test]
    fn options_preflight_is_answered_with_cors() {
        let state = state_with(false);
        let r = req("OPTIONS", "/logins", Some(EXT), None);
        let resp = handle_request(&state, &r);
        assert_eq!(resp.status, 204);
        assert_eq!(resp.allow_origin.as_deref(), Some(EXT));
    }

    const CHALLENGE: &str = "00112233445566778899aabbccddeeff";
    // Worked out separately with Python's hmac module; the extension's test uses it too.
    const PROOF: &str = "eeed203bdaeebb7dfa99038157a1275bff3d511d20a1482cf422234b878c8ec8";

    #[test]
    fn status_proves_the_app_knows_the_token() {
        let target = format!("/status?challenge={CHALLENGE}");
        let resp = handle_request(&state_with(true), &req("GET", &target, Some(EXT), None));
        assert_eq!(resp.status, 200);
        assert_eq!(String::from_utf8_lossy(&resp.body), format!("{{\"proof\":\"{PROOF}\"}}"));

        assert_ne!(status_proof("another-token", CHALLENGE), PROOF);
        for bad in ["", "0011", "zz112233445566778899aabbccddeeff"] {
            let target = format!("/status?challenge={bad}");
            let resp = handle_request(&state_with(true), &req("GET", &target, Some(EXT), None));
            assert_eq!(resp.status, 400);
        }
    }

    #[test]
    fn status_does_not_reveal_whether_the_vault_is_locked() {
        for target in ["/status".to_string(), format!("/status?challenge={CHALLENGE}")] {
            let ask = |unlocked| {
                handle_request(&state_with(unlocked), &req("GET", &target, Some(EXT), None)).body
            };
            assert_eq!(ask(true), ask(false));
        }
    }

    #[test]
    fn logins_need_the_token() {
        let state = state_with(true);
        // No token.
        assert_eq!(
            handle_request(
                &state,
                &req("GET", "/logins?origin=https://github.com", Some(EXT), None)
            )
            .status,
            401
        );
        // Wrong token.
        assert_eq!(
            handle_request(
                &state,
                &req("GET", "/logins?origin=https://github.com", Some(EXT), Some("Bearer nope"))
            )
            .status,
            401
        );
    }

    #[test]
    fn logins_need_an_origin_parameter() {
        let state = state_with(true);
        let resp =
            handle_request(&state, &req("GET", "/logins", Some(EXT), Some("Bearer secret-token")));
        assert_eq!(resp.status, 400);
    }

    #[test]
    fn a_locked_vault_returns_no_logins() {
        let state = state_with(false);
        let resp = handle_request(
            &state,
            &req(
                "GET",
                "/logins?origin=https://github.com",
                Some(EXT),
                Some("Bearer secret-token"),
            ),
        );
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"unlocked\":false"));
        assert!(body.contains("\"logins\":[]"));
    }

    #[test]
    fn an_unlocked_vault_returns_the_matching_login_only() {
        let state = state_with(true);
        let resp = handle_request(
            &state,
            &req(
                "GET",
                "/logins?origin=https://github.com",
                Some(EXT),
                Some("Bearer secret-token"),
            ),
        );
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"unlocked\":true"));
        assert!(body.contains("GitHub") && body.contains("alex"));
        // Passwords wait for a click on Fill.
        assert!(!body.contains("hunter2"));
        // The entry with no site is never offered.
        assert!(!body.contains("No site"));
    }

    #[test]
    fn one_password_is_handed_over_by_id_and_only_to_its_own_site() {
        let state = state_with(true);
        let ids: Vec<&str> = state.logins.logins.iter().map(|l| l.id.as_str()).collect();
        assert_ne!(ids[0], ids[1]);
        let ask = |id: &str, origin: &str, auth| {
            let target = format!("/password?id={id}&origin={origin}");
            let resp = handle_request(&state, &req("GET", &target, Some(EXT), auth));
            (resp.status, String::from_utf8(resp.body).unwrap())
        };
        let auth = Some("Bearer secret-token");

        let (status, body) = ask(ids[0], "https://github.com", auth);
        assert_eq!(status, 200);
        assert!(body.contains("hunter2"));

        for (id, origin, auth, expected) in [
            (ids[0], "https://evil.example", auth, 404),
            (ids[0], "http://github.com", auth, 404),
            (ids[1], "https://github.com", auth, 404),
            ("", "https://github.com", auth, 404),
            ("nope", "https://github.com", auth, 404),
            (ids[0], "", auth, 400),
            (ids[0], "https://github.com", None, 401),
            (ids[0], "https://github.com", Some("Bearer nope"), 401),
        ] {
            let (status, body) = ask(id, origin, auth);
            assert_eq!(status, expected, "{id} on {origin}");
            assert!(!body.contains("hunter2"));
        }
    }

    #[test]
    fn a_lookalike_host_gets_nothing() {
        let state = state_with(true);
        let resp = handle_request(
            &state,
            &req(
                "GET",
                "/logins?origin=https://github.com.evil.example",
                Some(EXT),
                Some("Bearer secret-token"),
            ),
        );
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"logins\":[]"));
        assert!(!body.contains("hunter2"));
    }

    #[test]
    fn a_login_held_back_by_scheme_or_port_says_so() {
        let state = state_with(true);
        let ask = |target: &str| {
            let resp =
                handle_request(&state, &req("GET", target, Some(EXT), Some("Bearer secret-token")));
            assert_eq!(resp.status, 200);
            String::from_utf8(resp.body).unwrap()
        };

        let plain = ask("/logins?origin=http://github.com");
        assert!(plain.contains("\"held_back\":\"needs_https\""));
        assert!(plain.contains("\"exposed\":true"));
        assert!(!plain.contains("hunter2"));

        let port = ask("/logins?origin=https://github.com:8443");
        assert!(port.contains("\"held_back\":\"other_address\""));
        assert!(!port.contains("hunter2"));

        assert!(ask("/logins?origin=https://github.com").contains("\"held_back\":null"));
        assert!(ask("/logins?origin=https://other.example").contains("\"held_back\":null"));
    }

    #[test]
    fn an_old_extension_is_told_to_update_and_gets_no_login() {
        let state = state_with(true);
        for target in ["/logins?host=github.com", "/logins?origin=https://github.com&host=x"] {
            let resp =
                handle_request(&state, &req("GET", target, Some(EXT), Some("Bearer secret-token")));
            let body = String::from_utf8_lossy(&resp.body);
            assert!(body.contains("save the files again"));
            assert!(!body.contains("GitHub") && !body.contains("hunter2"));
        }
    }

    #[test]
    fn an_unknown_path_is_a_404() {
        let state = state_with(true);
        let resp =
            handle_request(&state, &req("GET", "/secrets", Some(EXT), Some("Bearer secret-token")));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn clearing_the_snapshot_locks_and_empties_it() {
        let mut snap = LoginSnapshot::open(vec![LoginRecord {
            name: "x".into(),
            url: "https://x.example".into(),
            username: "u".into(),
            password: "p".into(),
        }]);
        snap.clear();
        assert!(!snap.unlocked);
        assert!(snap.logins.is_empty());
        assert!(snap.matches("https://x.example").is_empty());
    }

    #[test]
    fn an_origin_param_is_percent_decoded() {
        assert_eq!(
            query_param(Some("origin=https%3A%2F%2Fgithub.com%3A8443"), "origin").as_deref(),
            Some("https://github.com:8443")
        );
        assert_eq!(
            query_param(Some("a=1&origin=https://x.example&b=2"), "origin").as_deref(),
            Some("https://x.example")
        );
        assert_eq!(query_param(Some("other=1"), "origin"), None);
    }

    // the in-app server, over a real socket

    fn one_login() -> Vec<LoginRecord> {
        vec![LoginRecord {
            name: "GitHub".into(),
            url: "https://github.com/login".into(),
            username: "alex".into(),
            password: "hunter2".into(),
        }]
    }

    // GET a path with the extension origin and (optionally) a token. Returns
    // (status, body). A non-2xx reply comes back as an error in ureq, which we
    // turn back into (status, body) so the tests can check it.
    fn get(url: &str, token: Option<&str>) -> (u16, String) {
        let mut req = ureq::get(url).set("Origin", EXT);
        if let Some(t) = token {
            req = req.set("Authorization", &format!("Bearer {t}"));
        }
        match req.call() {
            Ok(resp) => (resp.status(), resp.into_string().unwrap_or_default()),
            Err(ureq::Error::Status(code, resp)) => (code, resp.into_string().unwrap_or_default()),
            Err(e) => panic!("request to {url} failed: {e}"),
        }
    }

    fn timer() -> IdleTimer {
        IdleTimer::new(crate::DEFAULT_IDLE_TIMEOUT)
    }

    #[test]
    fn the_connector_locks_when_the_app_is_due_to_even_if_the_app_is_late() {
        let vault = Vault::create("master", KdfParams::fast_for_tests()).unwrap();
        let mut session = crate::Session::new(vault, Duration::from_millis(1500));
        let server = ConnectorServer::start(
            "127.0.0.1:0",
            secret_token(),
            one_login(),
            session.idle_timer(),
        )
        .unwrap();
        let url = format!("{}/logins?origin=https://github.com", server.url());
        let offered = || get(&url, Some("secret-token")).1.contains("GitHub");

        thread::sleep(Duration::from_millis(900));
        session.touch();
        thread::sleep(Duration::from_millis(900));
        assert!(offered(), "using the app gives both more time");
        // That request doesn't, and nothing here checks the session.
        thread::sleep(Duration::from_millis(900));
        assert!(!offered());
        assert!(!lock_state(&server.state).logins.unlocked);
        // Neither do logins the app hands over late.
        server.update_logins(one_login());
        assert!(!offered());
    }

    #[test]
    fn in_app_server_serves_status_and_matching_logins() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", secret_token(), one_login(), timer()).unwrap();
        let base = server.url().to_string();

        // /status needs no token and answers the challenge.
        let (status, body) = get(&format!("{base}/status?challenge={CHALLENGE}"), None);
        assert_eq!(status, 200);
        assert!(body.contains(PROOF));

        // /logins needs the token.
        assert_eq!(get(&format!("{base}/logins?origin=https://github.com"), None).0, 401);
        assert_eq!(get(&format!("{base}/logins?origin=https://github.com"), Some("nope")).0, 401);

        // With the token, only the login for that site comes back.
        let (status, body) =
            get(&format!("{base}/logins?origin=https://github.com"), Some("secret-token"));
        assert_eq!(status, 200);
        assert!(body.contains("GitHub") && !body.contains("hunter2"));

        // A look-alike host gets nothing.
        let (_, body) = get(
            &format!("{base}/logins?origin=https://github.com.evil.example"),
            Some("secret-token"),
        );
        assert!(body.contains("\"logins\":[]"));

        server.stop();
    }

    #[test]
    fn in_app_server_update_logins_is_reflected() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", secret_token(), one_login(), timer()).unwrap();
        let base = server.url().to_string();

        server.update_logins(Vec::new());
        let (status, body) =
            get(&format!("{base}/logins?origin=https://github.com"), Some("secret-token"));
        assert_eq!(status, 200);
        assert!(body.contains("\"logins\":[]"), "no logins after they're cleared");

        server.stop();
    }

    #[test]
    fn in_app_server_takes_a_new_token() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", secret_token(), one_login(), timer()).unwrap();
        let url = format!("{}/logins?origin=https://github.com", server.url());

        server.set_token(Zeroizing::new("new-token".to_string()));
        assert_eq!(server.token(), "new-token");
        assert_eq!(get(&url, Some("secret-token")).0, 401);
        assert_eq!(get(&url, Some("new-token")).0, 200);

        server.stop();
    }

    #[test]
    fn stopping_wipes_the_logins_first_and_does_not_wait_for_a_stuck_thread() {
        let mut state = ConnectorState::new(secret_token());
        state.logins = LoginSnapshot::open(one_login());
        let state = Arc::new(Mutex::new(state));
        let running = http::Server::new(LIMITS);
        let wiped_first = Arc::new(AtomicBool::new(false));

        let stuck = {
            let (state, running) = (Arc::clone(&state), Arc::clone(&running));
            let wiped_first = Arc::clone(&wiped_first);
            thread::spawn(move || {
                while !running.stopped() {
                    thread::sleep(Duration::from_millis(1));
                }
                wiped_first.store(lock_state(&state).logins.logins.is_empty(), Ordering::SeqCst);
                thread::sleep(Duration::from_secs(5));
            })
        };
        let mut server = ConnectorServer {
            state: Arc::clone(&state),
            server: running,
            thread: Some(stuck),
            address: "127.0.0.1:1".parse().unwrap(),
            url: String::new(),
            token: secret_token(),
        };

        let start = Instant::now();
        server.stop();
        assert!(start.elapsed() < Duration::from_secs(3), "stop waited for the thread");
        assert!(wiped_first.load(Ordering::SeqCst), "the logins were still there");
        assert!(!lock_state(&state).logins.unlocked);
    }

    #[test]
    fn a_client_that_never_reads_cannot_hold_up_a_stop() {
        use std::io::Write;

        let mut server =
            ConnectorServer::start("127.0.0.1:0", secret_token(), one_login(), timer()).unwrap();
        let address = server.url().strip_prefix("http://").unwrap().to_string();
        let mut client = std::net::TcpStream::connect(&address).unwrap();
        client.set_write_timeout(Some(Duration::from_millis(500))).unwrap();
        let requests = format!("GET / HTTP/1.1\r\nHost: {address}\r\n\r\n").repeat(500);
        for _ in 0..500 {
            if client.write_all(requests.as_bytes()).is_err() {
                break;
            }
        }

        let start = Instant::now();
        server.stop();
        assert!(start.elapsed() < Duration::from_secs(3), "stop waited for the client");
        assert!(lock_state(&server.state).logins.logins.is_empty());
    }

    #[test]
    fn a_request_after_the_idle_limit_finds_it_locked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut state = ConnectorState::new(secret_token());
        state.logins = LoginSnapshot::open(one_login());
        state.idle_limit = Some(Duration::from_secs(60));
        let state = Arc::new(Mutex::new(state));
        // Last used an hour ago, by the wall clock.
        let activity = Arc::new(AtomicU64::new(now_millis() - 3_600_000));
        {
            let state = Arc::clone(&state);
            thread::spawn(move || serve(listener, state, activity));
        }
        for _ in 0..2 {
            get(&format!("{base}/logins?origin=https://github.com"), Some("secret-token"));
            assert!(!lock_state(&state).logins.unlocked);
        }
    }

    #[test]
    fn only_a_request_with_the_token_counts_as_activity() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut state = ConnectorState::new(secret_token());
        state.logins = LoginSnapshot::open(one_login());
        let activity = Arc::new(AtomicU64::new(0));
        {
            let activity = Arc::clone(&activity);
            thread::spawn(move || serve(listener, Arc::new(Mutex::new(state)), activity));
        }

        // A web page can send this every minute without ever seeing an answer.
        let page = ureq::get(&base).set("Origin", "https://evil.example").call();
        assert!(page.is_err());
        get(&format!("{base}/status?challenge={CHALLENGE}"), None);
        get(&format!("{base}/logins?origin=https://github.com"), None);
        get(&format!("{base}/logins?origin=https://github.com"), Some("nope"));
        get(&format!("{base}/logins?host=github.com"), Some("secret-token"));
        assert_eq!(activity.load(Ordering::SeqCst), 0);

        get(&format!("{base}/logins?origin=https://github.com"), Some("secret-token"));
        assert!(activity.load(Ordering::SeqCst) > 0);
    }

    #[test]
    fn a_quiet_spell_or_a_clock_set_back_counts_as_idle() {
        let minute = Duration::from_secs(60);
        assert!(!is_idle(100_000, 100_000, minute));
        assert!(!is_idle(100_000, 159_999, minute));
        assert!(is_idle(100_000, 160_000, minute));
        assert!(is_idle(100_000, 99_999, minute));
        assert!(!idle_for(&AtomicU64::new(now_millis()), minute));
    }

    #[test]
    fn in_app_server_stops_listening_after_stop() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", secret_token(), one_login(), timer()).unwrap();
        let base = server.url().to_string();
        assert_eq!(get(&format!("{base}/status"), None).0, 200);

        server.stop();
        // Give the OS a moment to release the port, then confirm it's gone.
        std::thread::sleep(Duration::from_millis(200));
        let err = ureq::get(&format!("{base}/status")).set("Origin", EXT).call();
        assert!(err.is_err(), "the connector should refuse connections once stopped");
    }
}
