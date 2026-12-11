//! End-to-end sync tests: a real HTTP server (the same request handler the
//! `pm-server` binary uses) with the real HTTP client talking to it.
//!
//! These prove the wire protocol actually works - the version header, the 409
//! conflict, the token check - not just the logic in isolation.

use std::path::PathBuf;
use std::thread;

use password_manager::sync::{
    self, Force, HttpStore, ServerStorage, SyncError, SyncOutcome, SyncState, VERSION_HEADER,
    VaultStore, handle,
};
use tiny_http::{Header, Response, Server};

/// Start a real server in a background thread and return its base URL.
///
/// The thread serves forever; the test process tears it down when it exits.
fn start_server(token: Option<String>) -> (String, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "pm-sync-it-{}-{:?}",
        std::process::id(),
        // A per-call counter keeps each test's data folder separate.
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let server = Server::http("127.0.0.1:0").expect("bind a free port");
    let port = server.server_addr().to_ip().unwrap().port();
    let storage = ServerStorage::new(dir.clone());

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let method = request.method().as_str().to_string();
            let url = request.url().to_string();
            let auth = header(&request, "Authorization");
            let base = header(&request, "X-Vault-Base-Version");
            let mut body = Vec::new();
            request.as_reader().read_to_end(&mut body).unwrap();

            let out = handle(
                &storage,
                token.as_deref(),
                &method,
                &url,
                auth.as_deref(),
                base.as_deref(),
                &body,
            );
            let mut resp = Response::from_data(out.body).with_status_code(out.status);
            if let Some(v) = out.version {
                resp.add_header(
                    Header::from_bytes(VERSION_HEADER.as_bytes(), v.to_string().as_bytes())
                        .unwrap(),
                );
            }
            let _ = request.respond(resp);
        }
    });

    (format!("http://127.0.0.1:{port}"), dir)
}

fn header(request: &tiny_http::Request, name: &str) -> Option<String> {
    request
        .headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

#[test]
fn http_client_and_server_speak_the_same_protocol() {
    let (url, _dir) = start_server(None);
    let store = HttpStore::new(&url, None);

    // Empty to start.
    assert_eq!(store.get().unwrap(), None);

    // First upload: base 0 -> version 1.
    assert_eq!(store.put(0, b"encrypted-one").unwrap(), 1);
    assert_eq!(store.get().unwrap(), Some((b"encrypted-one".to_vec(), 1)));

    // A stale upload (base 0 again) is refused with the server's version.
    assert!(matches!(store.put(0, b"stale"), Err(SyncError::Conflict { server_version: 1 })));

    // A fresh upload based on version 1 goes through as version 2.
    assert_eq!(store.put(1, b"encrypted-two").unwrap(), 2);
    assert_eq!(store.get().unwrap(), Some((b"encrypted-two".to_vec(), 2)));
}

#[test]
fn two_devices_sync_through_the_server() {
    let (url, _dir) = start_server(None);

    // Device A: has a vault, pushes it up.
    let a_dir = std::env::temp_dir().join(format!("pm-dev-a-{}", std::process::id()));
    std::fs::create_dir_all(&a_dir).unwrap();
    let a_vault = a_dir.join("v.pmv");
    std::fs::write(&a_vault, b"vault-from-A").unwrap();
    let mut a_state = SyncState { url: url.clone(), ..Default::default() };
    let store_a = HttpStore::new(&url, None);
    assert_eq!(
        sync::sync(&store_a, &a_vault, &mut a_state, Force::Auto).unwrap(),
        SyncOutcome::Pushed { version: 1 }
    );

    // Device B: brand new, no vault yet. A plain sync pulls A's copy down.
    let b_dir = std::env::temp_dir().join(format!("pm-dev-b-{}", std::process::id()));
    std::fs::create_dir_all(&b_dir).unwrap();
    let b_vault = b_dir.join("v.pmv");
    let mut b_state = SyncState { url: url.clone(), ..Default::default() };
    let store_b = HttpStore::new(&url, None);
    let outcome = sync::sync(&store_b, &b_vault, &mut b_state, Force::Auto).unwrap();
    assert_eq!(outcome, SyncOutcome::Pulled { version: 1, backed_up: None });
    assert_eq!(std::fs::read(&b_vault).unwrap(), b"vault-from-A");

    std::fs::remove_dir_all(&a_dir).ok();
    std::fs::remove_dir_all(&b_dir).ok();
}

#[test]
fn a_token_keeps_strangers_out() {
    let (url, _dir) = start_server(Some("the-secret".into()));

    // Wrong/no token: the server refuses.
    let no_token = HttpStore::new(&url, None);
    assert!(matches!(no_token.get(), Err(SyncError::Server(_))));

    // Right token: it works.
    let with_token = HttpStore::new(&url, Some("the-secret".into()));
    assert_eq!(with_token.get().unwrap(), None);
    assert_eq!(with_token.put(0, b"secret-blob").unwrap(), 1);
}
