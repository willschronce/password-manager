//! The local connector: how the browser extension asks the app for a login.
//!
//! The browser extension can't read your vault directly - it's just some
//! JavaScript running in a web page. So the running app opens a tiny door for
//! it: a small web server that listens **only on your own computer**
//! (`127.0.0.1`, which never leaves the machine) and hands back the one login
//! that matches the site you're on.
//!
//! Three things keep that door safe:
//!
//! 1. **It only listens on `127.0.0.1`.** Nothing on your network, and nobody
//!    on the internet, can reach it - only programs on your own computer.
//! 2. **A secret token.** The extension has to send a token that the app
//!    generated. A random web page can't guess it, so it can't ask for your
//!    logins even though it, too, runs on your computer. The token is checked
//!    in constant time so timing can't leak it.
//! 3. **Only the browser extension may ask.** Every request has to come from a
//!    `chrome-extension://` (or `moz-extension://`) origin. A normal web page's
//!    request carries its own web address as the origin, so it's turned away.
//!
//! On top of that, a login is only ever returned for an **exact** host match
//! (so a look-alike domain like `github.com.evil.example` gets nothing), and
//! the extension only asks when you click - it never fills silently.
//!
//! The master password never comes near this: the app unlocks the vault, copies
//! the plain logins into a snapshot held here, and that snapshot is wiped the
//! moment the vault locks. The extension only ever sees the single login it
//! asked for.
//!
//! ## Shape of the code
//!
//! [`handle_request`] is a plain function: headers and a path in, a response
//! out. It touches no network and no clock, so every rule above is checked by
//! the unit tests at the bottom of this file. [`serve`] is the thin HTTP
//! plumbing that feeds real requests into it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroize;

/// The address the connector listens on. Loopback only, and a fixed port so the
/// extension always knows where to find it.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8765";
/// The base URL the extension talks to.
pub const DEFAULT_URL: &str = "http://127.0.0.1:8765";

// ---------------------------------------------------------------------------
// Host of a URL, and matching two hosts
// ---------------------------------------------------------------------------

/// Pull the bare host out of whatever is in an entry's `url` field.
///
/// Copes with a full address (`https://user@github.com:443/login?x=1`), a bare
/// host (`github.com`), a trailing dot, and an IPv6 address in brackets.
/// Returns `None` when there's nothing usable (an empty `url`, say), which is
/// what we want: an entry with no site never matches anything, so it's never
/// offered to the browser.
pub fn host_from_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Drop a scheme like "https://" if there is one.
    let after_scheme = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    // The authority is everything up to the first '/', '?' or '#'.
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or(after_scheme);
    // Drop any "user:pass@" in front.
    let host_port = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    // Drop the port, taking care with "[::1]:443".
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map(|(inner, _)| inner).unwrap_or(rest)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host_port,
        }
    };
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

/// Normalise a host for comparison: lower-case, no trailing dot, and a leading
/// `www.` dropped so `www.github.com` and `github.com` count as the same site.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.strip_prefix("www.").unwrap_or(&h).to_string()
}

/// Does the site in an entry's `url` match the host the browser is on?
///
/// This is deliberately strict - an **exact** host match (give or take a
/// leading `www.`). We do not match sub-domains or anything that merely
/// contains the name, because that's exactly how look-alike phishing domains
/// try to steal a fill.
pub fn hosts_match(entry_url: &str, request_host: &str) -> bool {
    match (host_from_url(entry_url), host_from_url(request_host)) {
        (Some(a), Some(b)) => normalize_host(&a) == normalize_host(&b),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The token
// ---------------------------------------------------------------------------

/// Make a fresh random token (128 bits, as hex). The extension sends it back on
/// every request so the app knows the request really came from the browser the
/// user paired, not from a stray web page.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let token = data_encoding::HEXLOWER.encode(&bytes);
    bytes.zeroize();
    token
}

/// Compare two byte strings without giving away, through how long the compare
/// takes, how much of them matched. Length isn't secret (a random token has a
/// known length), so a length mismatch returns early.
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

/// Check the token the extension presented (the part after `Bearer `) against
/// the one the app expects.
pub fn token_matches(expected: &str, presented: Option<&str>) -> bool {
    match presented {
        Some(p) => constant_time_eq(expected.as_bytes(), p.as_bytes()),
        None => false,
    }
}

/// The token kept next to the vault, in `<vault>.browser.json`.
///
/// It lives in a plain file on your own computer, like the sync notes next to
/// it. That's fine: anyone who could read this file could already read the
/// encrypted vault, and the token is only useful while the app is running and
/// unlocked. The point of the token is to keep *other programs on the same
/// computer* (a stray web page, say) from asking for your logins.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserConfig {
    pub token: String,
}

impl BrowserConfig {
    /// Where the token file sits: the vault's path with `.browser.json` added.
    pub fn sidecar_path(vault_path: &Path) -> PathBuf {
        let mut name = vault_path.as_os_str().to_os_string();
        name.push(".browser.json");
        PathBuf::from(name)
    }

    /// Load the token for this vault, making and saving a fresh one the first
    /// time. A token file that's empty or unreadable is replaced.
    pub fn load_or_create(vault_path: &Path) -> std::io::Result<BrowserConfig> {
        let path = Self::sidecar_path(vault_path);
        if let Ok(bytes) = fs::read(&path)
            && let Ok(config) = serde_json::from_slice::<BrowserConfig>(&bytes)
            && !config.token.is_empty()
        {
            return Ok(config);
        }
        let config = BrowserConfig { token: generate_token() };
        config.save(vault_path)?;
        Ok(config)
    }

    /// Write the token back next to the vault.
    pub fn save(&self, vault_path: &Path) -> std::io::Result<()> {
        let path = Self::sidecar_path(vault_path);
        let text = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        fs::write(&path, text)
    }
}

/// Milliseconds since 1970, for the idle clock. Returns 0 if the clock is odd.
pub fn now_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Which callers are allowed
// ---------------------------------------------------------------------------

/// Only the browser extension may call. Its requests carry a `chrome-extension://`
/// or `moz-extension://` origin; a web page carries its own web address, so it's
/// turned away even though it runs on the same computer.
pub fn origin_allowed(origin: Option<&str>) -> bool {
    match origin {
        Some(o) => o.starts_with("chrome-extension://") || o.starts_with("moz-extension://"),
        None => false,
    }
}

/// The `Host` header has to name this computer (`localhost`, `127.0.0.1` or
/// `::1`). We only listen on loopback, so a request whose `Host` is some real
/// domain is a sign of a DNS-rebinding trick and is refused.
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

// ---------------------------------------------------------------------------
// The logins the connector is willing to hand out
// ---------------------------------------------------------------------------

/// One login the extension can ask for. Holds plain text while the vault is
/// unlocked, exactly as the app itself does; it's wiped when the vault locks.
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

/// A snapshot of the logins to serve, plus whether the vault is unlocked. When
/// the vault locks, [`LoginSnapshot::clear`] wipes it.
#[derive(Default)]
pub struct LoginSnapshot {
    pub unlocked: bool,
    pub records: Vec<LoginRecord>,
}

impl LoginSnapshot {
    /// A locked snapshot: nothing to serve.
    pub fn locked() -> LoginSnapshot {
        LoginSnapshot { unlocked: false, records: Vec::new() }
    }

    /// The logins whose site exactly matches `host`. Empty while locked.
    pub fn matches(&self, host: &str) -> Vec<&LoginRecord> {
        if !self.unlocked {
            return Vec::new();
        }
        self.records.iter().filter(|r| hosts_match(&r.url, host)).collect()
    }

    /// Wipe every stored login and mark the snapshot locked.
    pub fn clear(&mut self) {
        self.records.clear(); // each LoginRecord zeroes itself as it's dropped
        self.unlocked = false;
    }
}

/// Everything [`handle_request`] needs to answer one request.
pub struct ConnectorState {
    /// The secret the extension must send.
    pub token: String,
    /// The logins to serve, and whether the vault is unlocked.
    pub logins: LoginSnapshot,
    /// Reported in `/status` so the extension can show which app it reached.
    pub app_version: &'static str,
}

impl ConnectorState {
    pub fn new(token: String) -> ConnectorState {
        ConnectorState {
            token,
            logins: LoginSnapshot::locked(),
            app_version: env!("CARGO_PKG_VERSION"),
        }
    }
}

// ---------------------------------------------------------------------------
// The request and the response
// ---------------------------------------------------------------------------

/// The parts of an incoming request the handler looks at.
pub struct ConnectorRequest<'a> {
    pub method: &'a str,
    /// The path and query, for example `/logins?host=github.com`.
    pub target: &'a str,
    pub host_header: Option<&'a str>,
    pub origin_header: Option<&'a str>,
    pub auth_header: Option<&'a str>,
}

/// What to send back. `allow_origin`, when set, is echoed in the
/// `Access-Control-Allow-Origin` header so the extension is allowed to read the
/// reply.
pub struct ConnectorResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub allow_origin: Option<String>,
}

fn json_response(
    status: u16,
    value: serde_json::Value,
    allow_origin: Option<String>,
) -> ConnectorResponse {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    ConnectorResponse { status, content_type: "application/json", body, allow_origin }
}

/// Split `/logins?host=x` into (`"/logins"`, `Some("host=x")`).
fn split_target(target: &str) -> (&str, Option<&str>) {
    match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    }
}

/// Find `name=value` in a query string and percent-decode the value.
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

/// Turn `%2E` into `.` and `+` into a space. Enough for a host parameter.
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

/// Answer one request against the connector state. Pure: no network, no clock.
///
/// The checks run in order, cheapest and broadest first:
/// 1. the `Host` header must be this computer (loopback),
/// 2. the `Origin` must be the browser extension,
/// 3. a `OPTIONS` pre-flight is answered on its own,
/// 4. then the route decides what to return.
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
        };
    }

    let (path, query) = split_target(req.target);

    // 4. Routes.
    if path == "/status" && req.method.eq_ignore_ascii_case("GET") {
        return json_response(
            200,
            json!({
                "app": "password-manager",
                "version": state.app_version,
                "unlocked": state.logins.unlocked,
            }),
            allow,
        );
    }

    if path == "/logins" && req.method.eq_ignore_ascii_case("GET") {
        let presented = req.auth_header.and_then(|h| h.strip_prefix("Bearer "));
        if !token_matches(&state.token, presented) {
            return json_response(401, json!({ "error": "unauthorized" }), allow);
        }
        let host = match query_param(query, "host") {
            Some(h) if !h.trim().is_empty() => h,
            _ => return json_response(400, json!({ "error": "missing_host" }), allow),
        };
        if !state.logins.unlocked {
            return json_response(200, json!({ "unlocked": false, "logins": [] }), allow);
        }
        let logins: Vec<serde_json::Value> = state
            .logins
            .matches(&host)
            .into_iter()
            .map(|r| json!({ "name": r.name, "username": r.username, "password": r.password }))
            .collect();
        return json_response(200, json!({ "unlocked": true, "logins": logins }), allow);
    }

    json_response(404, json!({ "error": "not_found" }), allow)
}

// ---------------------------------------------------------------------------
// The HTTP plumbing (thin; the logic above is what's tested)
// ---------------------------------------------------------------------------

/// Read one header's value off a request, case-insensitively.
fn header_value(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

/// Serve requests forever, feeding each into [`handle_request`]. The shared
/// state lets the app update the logins (on unlock) and wipe them (on lock)
/// while this loop runs. Each request stamps `activity` with the current time,
/// so a caller can lock the vault after a quiet spell.
pub fn serve(
    server: tiny_http::Server,
    state: Arc<Mutex<ConnectorState>>,
    activity: Arc<AtomicU64>,
) {
    for request in server.incoming_requests() {
        respond_to(request, &state, &activity);
    }
}

/// Answer one real HTTP request: stamp the activity clock, run it through
/// [`handle_request`], and write the reply with its headers. Shared by [`serve`]
/// (the command-line `pm connect`) and [`ConnectorServer`] (the desktop app), so
/// both answer requests exactly the same way.
fn respond_to(
    request: tiny_http::Request,
    state: &Arc<Mutex<ConnectorState>>,
    activity: &AtomicU64,
) {
    activity.store(now_millis(), Ordering::SeqCst);
    let method = request.method().as_str().to_string();
    let target = request.url().to_string();
    let host = header_value(&request, "Host");
    let origin = header_value(&request, "Origin");
    let auth = header_value(&request, "Authorization");

    let result = {
        let state = match state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        handle_request(
            &state,
            &ConnectorRequest {
                method: &method,
                target: &target,
                host_header: host.as_deref(),
                origin_header: origin.as_deref(),
                auth_header: auth.as_deref(),
            },
        )
    };

    let mut response = tiny_http::Response::from_data(result.body).with_status_code(result.status);
    add_header(&mut response, "Content-Type", result.content_type);
    if let Some(origin) = result.allow_origin {
        add_header(&mut response, "Access-Control-Allow-Origin", &origin);
        add_header(&mut response, "Vary", "Origin");
        add_header(&mut response, "Access-Control-Allow-Headers", "Authorization, Content-Type");
        add_header(&mut response, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    }
    let _ = request.respond(response);
}

/// A running connector the desktop app can start and stop on its own, with no
/// terminal. It owns a background thread that serves requests until [`stop`]
/// (or until it's dropped), exactly like the command-line `pm connect`, and
/// with the same checks in [`handle_request`]. When it stops, the plain-text
/// login snapshot is wiped at once.
///
/// [`stop`]: ConnectorServer::stop
pub struct ConnectorServer {
    state: Arc<Mutex<ConnectorState>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    url: String,
    token: String,
}

impl ConnectorServer {
    /// Start listening on `addr` (use [`DEFAULT_ADDR`]) with the given token,
    /// serving the given logins as an unlocked snapshot. Returns an error if the
    /// address can't be bound, for example because something is already on the
    /// port (the command-line `pm connect`, or another copy of the app).
    pub fn start(
        addr: &str,
        token: String,
        records: Vec<LoginRecord>,
    ) -> std::io::Result<ConnectorServer> {
        let server =
            tiny_http::Server::http(addr).map_err(|e| std::io::Error::other(e.to_string()))?;
        // Prefer the address actually bound, so a test can ask for port 0.
        let url = match server.server_addr().to_ip() {
            Some(sock) => format!("http://{sock}"),
            None => format!("http://{addr}"),
        };

        let mut connector_state = ConnectorState::new(token.clone());
        connector_state.logins = LoginSnapshot { unlocked: true, records };
        let state = Arc::new(Mutex::new(connector_state));
        let stop = Arc::new(AtomicBool::new(false));
        let activity = Arc::new(AtomicU64::new(now_millis()));

        let thread = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                // Poll with a short timeout so we notice the stop flag promptly
                // instead of blocking forever on the next request.
                while !stop.load(Ordering::SeqCst) {
                    match server.recv_timeout(Duration::from_millis(200)) {
                        Ok(Some(request)) => respond_to(request, &state, &activity),
                        Ok(None) => {}
                        Err(_) => break,
                    }
                }
                // Wipe the plain logins the moment we stop serving.
                if let Ok(mut s) = state.lock() {
                    s.logins.clear();
                }
            })
        };

        Ok(ConnectorServer { state, stop, thread: Some(thread), url, token })
    }

    /// The base URL the extension should talk to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The token the extension must present.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Replace the served logins (call this after the vault changes, so the
    /// extension always sees the current logins).
    pub fn update_logins(&self, records: Vec<LoginRecord>) {
        if let Ok(mut s) = self.state.lock() {
            s.logins = LoginSnapshot { unlocked: true, records };
        }
    }

    /// Stop serving and wipe the login snapshot. Called automatically on drop.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        if let Ok(mut s) = self.state.lock() {
            s.logins.clear();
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

fn add_header(
    response: &mut tiny_http::Response<std::io::Cursor<Vec<u8>>>,
    name: &str,
    value: &str,
) {
    if let Ok(header) = tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()) {
        response.add_header(header);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_from_url_pulls_the_bare_host() {
        assert_eq!(host_from_url("https://github.com/login"), Some("github.com".into()));
        assert_eq!(host_from_url("github.com"), Some("github.com".into()));
        assert_eq!(host_from_url("http://user:pw@github.com:443/x?y=1"), Some("github.com".into()));
        assert_eq!(host_from_url("HTTPS://GitHub.com."), Some("github.com".into()));
        assert_eq!(host_from_url("https://[::1]:8443/x"), Some("::1".into()));
        assert_eq!(host_from_url("   "), None);
        assert_eq!(host_from_url(""), None);
    }

    #[test]
    fn hosts_match_is_exact_and_resists_lookalikes() {
        // Same host, with and without www and scheme.
        assert!(hosts_match("https://github.com/login", "github.com"));
        assert!(hosts_match("https://www.github.com", "github.com"));
        assert!(hosts_match("github.com", "www.github.com"));

        // Look-alikes and sub-domains do NOT match.
        assert!(!hosts_match("https://github.com", "github.com.evil.example"));
        assert!(!hosts_match("https://github.com", "githubb.com"));
        assert!(!hosts_match("https://github.com", "gist.github.com"));
        assert!(!hosts_match("https://accounts.google.com", "google.com"));

        // No URL on the entry means no match (so it's never auto-offered).
        assert!(!hosts_match("", "github.com"));
    }

    #[test]
    fn token_check_needs_the_right_token() {
        assert!(token_matches("abc123", Some("abc123")));
        assert!(!token_matches("abc123", Some("abc124")));
        assert!(!token_matches("abc123", Some("abc1234")));
        assert!(!token_matches("abc123", Some("")));
        assert!(!token_matches("abc123", None));
    }

    #[test]
    fn generated_tokens_are_long_and_different() {
        let a = generate_token();
        let b = generate_token();
        assert_eq!(a.len(), 32, "16 random bytes as hex");
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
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

    // -- the router, end to end over the pure function --

    fn state_with(unlocked: bool) -> ConnectorState {
        let mut state = ConnectorState::new("secret-token".into());
        if unlocked {
            state.logins = LoginSnapshot {
                unlocked: true,
                records: vec![
                    LoginRecord {
                        name: "GitHub".into(),
                        url: "https://github.com/login".into(),
                        username: "will".into(),
                        password: "hunter2".into(),
                    },
                    LoginRecord {
                        name: "No site".into(),
                        url: String::new(),
                        username: "nobody".into(),
                        password: "x".into(),
                    },
                ],
            };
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
            "/logins?host=github.com",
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

    #[test]
    fn status_reports_whether_the_vault_is_unlocked() {
        let locked = handle_request(&state_with(false), &req("GET", "/status", Some(EXT), None));
        assert_eq!(locked.status, 200);
        assert!(String::from_utf8_lossy(&locked.body).contains("\"unlocked\":false"));

        let open = handle_request(&state_with(true), &req("GET", "/status", Some(EXT), None));
        assert!(String::from_utf8_lossy(&open.body).contains("\"unlocked\":true"));
    }

    #[test]
    fn logins_need_the_token() {
        let state = state_with(true);
        // No token.
        assert_eq!(
            handle_request(&state, &req("GET", "/logins?host=github.com", Some(EXT), None)).status,
            401
        );
        // Wrong token.
        assert_eq!(
            handle_request(
                &state,
                &req("GET", "/logins?host=github.com", Some(EXT), Some("Bearer nope"))
            )
            .status,
            401
        );
    }

    #[test]
    fn logins_need_a_host_parameter() {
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
            &req("GET", "/logins?host=github.com", Some(EXT), Some("Bearer secret-token")),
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
            &req("GET", "/logins?host=github.com", Some(EXT), Some("Bearer secret-token")),
        );
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"unlocked\":true"));
        assert!(body.contains("GitHub"));
        assert!(body.contains("hunter2"));
        // The entry with no site is never offered.
        assert!(!body.contains("No site"));
    }

    #[test]
    fn a_lookalike_host_gets_nothing() {
        let state = state_with(true);
        let resp = handle_request(
            &state,
            &req(
                "GET",
                "/logins?host=github.com.evil.example",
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
    fn an_unknown_path_is_a_404() {
        let state = state_with(true);
        let resp =
            handle_request(&state, &req("GET", "/secrets", Some(EXT), Some("Bearer secret-token")));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn clearing_the_snapshot_locks_and_empties_it() {
        let mut snap = LoginSnapshot {
            unlocked: true,
            records: vec![LoginRecord {
                name: "x".into(),
                url: "https://x.example".into(),
                username: "u".into(),
                password: "p".into(),
            }],
        };
        snap.clear();
        assert!(!snap.unlocked);
        assert!(snap.records.is_empty());
        assert!(snap.matches("x.example").is_empty());
    }

    #[test]
    fn a_host_param_is_percent_decoded() {
        assert_eq!(query_param(Some("host=github%2Ecom"), "host").as_deref(), Some("github.com"));
        assert_eq!(
            query_param(Some("a=1&host=x.example&b=2"), "host").as_deref(),
            Some("x.example")
        );
        assert_eq!(query_param(Some("other=1"), "host"), None);
    }

    // -- the in-app server, over a real socket --

    fn one_login() -> Vec<LoginRecord> {
        vec![LoginRecord {
            name: "GitHub".into(),
            url: "https://github.com/login".into(),
            username: "will".into(),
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

    #[test]
    fn in_app_server_serves_status_and_matching_logins() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", "secret-token".into(), one_login()).unwrap();
        let base = server.url().to_string();

        // /status needs no token and reports unlocked.
        let (status, body) = get(&format!("{base}/status"), None);
        assert_eq!(status, 200);
        assert!(body.contains("\"unlocked\":true"));

        // /logins needs the token.
        assert_eq!(get(&format!("{base}/logins?host=github.com"), None).0, 401);
        assert_eq!(get(&format!("{base}/logins?host=github.com"), Some("nope")).0, 401);

        // With the token, only the exact-host login comes back.
        let (status, body) = get(&format!("{base}/logins?host=github.com"), Some("secret-token"));
        assert_eq!(status, 200);
        assert!(body.contains("GitHub") && body.contains("hunter2"));

        // A look-alike host gets nothing.
        let (_, body) =
            get(&format!("{base}/logins?host=github.com.evil.example"), Some("secret-token"));
        assert!(body.contains("\"logins\":[]"));

        server.stop();
    }

    #[test]
    fn in_app_server_update_logins_is_reflected() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", "secret-token".into(), one_login()).unwrap();
        let base = server.url().to_string();

        server.update_logins(Vec::new());
        let (status, body) = get(&format!("{base}/logins?host=github.com"), Some("secret-token"));
        assert_eq!(status, 200);
        assert!(body.contains("\"logins\":[]"), "no logins after they're cleared");

        server.stop();
    }

    #[test]
    fn in_app_server_stops_listening_after_stop() {
        let mut server =
            ConnectorServer::start("127.0.0.1:0", "secret-token".into(), one_login()).unwrap();
        let base = server.url().to_string();
        assert_eq!(get(&format!("{base}/status"), None).0, 200);

        server.stop();
        // Give the OS a moment to release the port, then confirm it's gone.
        std::thread::sleep(Duration::from_millis(200));
        let err = ureq::get(&format!("{base}/status")).set("Origin", EXT).call();
        assert!(err.is_err(), "the connector should refuse connections once stopped");
    }
}
