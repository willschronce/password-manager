use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use password_manager::sync::{
    self, Force, HttpStore, ServerStorage, SyncError, SyncOutcome, SyncState, VaultStore, serve,
};
use password_manager::{KdfParams, Vault};

fn start_server(token: Option<String>) -> (String, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "pm-sync-it-{}-{:?}",
        std::process::id(),
        // A per-call counter keeps each test's data folder separate.
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a free port");
    let port = listener.local_addr().unwrap().port();
    let data = dir.clone();

    thread::spawn(move || serve(listener, ServerStorage::new(data), token));

    (format!("http://127.0.0.1:{port}"), dir)
}

fn send_raw(url: &str, request: &str) -> TcpStream {
    let mut stream = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream
}

fn status_line(stream: TcpStream) -> String {
    let mut line = String::new();
    // A server that hangs up instead of answering leaves this empty.
    let _ = BufReader::new(stream).read_line(&mut line);
    line
}

fn held(store: &HttpStore) -> Option<(Vec<u8>, u64)> {
    store.get().unwrap().map(|copy| (copy.blob, copy.version))
}

#[test]
fn http_client_and_server_speak_the_same_protocol() {
    let (url, _dir) = start_server(None);
    let store = HttpStore::new(&url, None);

    // Empty to start.
    assert_eq!(store.get().unwrap(), None);

    // First upload: base 0 -> version 1.
    assert_eq!(store.put(0, b"encrypted-one").unwrap(), 1);
    assert_eq!(held(&store), Some((b"encrypted-one".to_vec(), 1)));

    // A stale upload (base 0 again) is refused with the server's version.
    assert!(matches!(store.put(0, b"stale"), Err(SyncError::Conflict { server_version: 1 })));

    // A fresh upload based on version 1 goes through as version 2.
    assert_eq!(store.put(1, b"encrypted-two").unwrap(), 2);
    assert_eq!(held(&store), Some((b"encrypted-two".to_vec(), 2)));
}

#[test]
fn two_devices_sync_through_the_server() {
    let (url, _dir) = start_server(None);

    // Device A: has a vault, pushes it up.
    let a_dir = std::env::temp_dir().join(format!("pm-dev-a-{}", std::process::id()));
    std::fs::create_dir_all(&a_dir).unwrap();
    let a_vault = a_dir.join("v.pmv");
    let from_a = Vault::create("test", KdfParams::fast_for_tests()).unwrap().to_bytes().unwrap();
    std::fs::write(&a_vault, &from_a).unwrap();
    let mut a_state = SyncState { url: url.clone(), ..Default::default() };
    let store_a = HttpStore::new(&url, None);
    assert_eq!(
        sync::sync(&store_a, &a_vault, &mut a_state, Force::Auto).unwrap(),
        SyncOutcome::Pushed { version: 1, backed_up: None }
    );

    // Device B: brand new, no vault yet. A plain sync pulls A's copy down.
    let b_dir = std::env::temp_dir().join(format!("pm-dev-b-{}", std::process::id()));
    std::fs::create_dir_all(&b_dir).unwrap();
    let b_vault = b_dir.join("v.pmv");
    let mut b_state = SyncState { url: url.clone(), ..Default::default() };
    let store_b = HttpStore::new(&url, None);
    let outcome = sync::sync(&store_b, &b_vault, &mut b_state, Force::Auto).unwrap();
    assert_eq!(outcome, SyncOutcome::Pulled { version: 1, backed_up: None });
    assert_eq!(std::fs::read(&b_vault).unwrap(), from_a);

    std::fs::remove_dir_all(&a_dir).ok();
    std::fs::remove_dir_all(&b_dir).ok();
}

#[test]
fn a_token_keeps_strangers_out() {
    let (url, _dir) = start_server(Some("the-secret".into()));

    // Wrong/no token: the server refuses.
    let no_token = HttpStore::new(&url, None);
    assert!(matches!(no_token.get(), Err(SyncError::Server(m)) if m.contains("access token")));

    // Right token: it works.
    let with_token = HttpStore::new(&url, Some("the-secret".into()));
    assert_eq!(with_token.get().unwrap(), None);
    assert_eq!(with_token.put(0, b"secret-blob").unwrap(), 1);
}

#[test]
fn the_server_wont_open_to_the_network_without_a_token() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_pm-server"))
        .args(["--addr", "0.0.0.0:0"])
        .env_remove("PM_SERVER_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let status = loop {
        if let Some(status) = server.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > Duration::from_secs(5) {
            server.kill().unwrap();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let mut error = String::new();
    server.stderr.take().unwrap().read_to_string(&mut error).unwrap();

    assert!(status.is_some_and(|s| !s.success()), "it should refuse to start");
    assert!(error.contains("PM_SERVER_TOKEN"), "got: {error}");
}

#[test]
fn an_upload_that_never_arrives_does_not_block_the_server() {
    let (url, _dir) = start_server(Some("the-secret".into()));
    let stalled = |auth: &str| {
        send_raw(
            &url,
            &format!(
                "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}X-Vault-Base-Version: 0\r\n\
                 Content-Length: 1000000\r\n\r\n"
            ),
        )
    };
    let _stranger = stalled("");
    let _member = stalled("Authorization: Bearer the-secret\r\n");
    thread::sleep(Duration::from_millis(200));

    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        sender.send(HttpStore::new(&url, Some("the-secret".into())).get().unwrap()).unwrap();
    });
    let answer = receiver.recv_timeout(Duration::from_secs(2));
    assert_eq!(answer.expect("the server should still answer"), None);
}

#[test]
fn an_oversized_upload_is_refused_without_being_sent() {
    let (url, _dir) = start_server(None);
    let request = "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Vault-Base-Version: 0\r\n\
                   Content-Length: 20000000\r\n\r\n";
    assert!(status_line(send_raw(&url, request)).contains(" 413 "));
}

#[test]
fn a_cut_off_upload_is_not_stored() {
    let (url, _dir) = start_server(None);
    let store = HttpStore::new(&url, None);
    store.put(0, b"whole").unwrap();

    let part = "x".repeat(2000);
    let request = format!(
        "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Vault-Base-Version: 1\r\n\
         Content-Length: 5000\r\n\r\n{part}"
    );
    let stream = send_raw(&url, &request);
    stream.shutdown(Shutdown::Write).unwrap();
    // The answer, or the closed connection, means the server is done with it.
    let answer = status_line(stream);

    assert!(!answer.contains(" 200 "), "got: {answer}");
    assert_eq!(held(&store), Some((b"whole".to_vec(), 1)));
}

#[test]
fn a_web_page_cannot_reach_a_server_without_a_token() {
    let (url, _dir) = start_server(None);
    let get = |host: &str, extra: &str| {
        status_line(send_raw(&url, &format!("GET /vault HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n")))
    };
    assert!(get("evil.example:8080", "").contains(" 403 "));
    assert!(get("127.0.0.1", "Origin: http://evil.example\r\n").contains(" 403 "));
    assert!(get("127.0.0.1", "").contains(" 404 "));
}

// What pm-cli v0.10.0 puts on the wire.
#[test]
fn a_v0_10_client_can_still_sync() {
    let (url, _dir) = start_server(Some("the-secret".into()));
    let host = url.strip_prefix("http://").unwrap();
    let common = format!(
        "Host: {host}\r\nUser-Agent: ureq/2.12.1\r\nAccept: */*\r\n\
         Authorization: Bearer the-secret\r\n"
    );
    let get = || status_line(send_raw(&url, &format!("GET /vault HTTP/1.1\r\n{common}\r\n")));
    let put = |base: u64| {
        let request = format!(
            "PUT /vault HTTP/1.1\r\n{common}X-Vault-Base-Version: {base}\r\n\
             Content-Length: 5\r\n\r\nvault"
        );
        let mut stream = send_raw(&url, &request);
        let mut answer = String::new();
        while !answer.contains("\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            answer.push(byte[0].into());
        }
        answer.to_lowercase()
    };

    assert!(get().contains(" 404 "));
    let first = put(0);
    assert!(first.contains(" 200 ") && first.contains("x-vault-version: 1\r\n"), "{first}");
    let stale = put(0);
    assert!(stale.contains(" 409 ") && stale.contains("x-vault-version: 1\r\n"), "{stale}");
    assert!(put(1).contains("x-vault-version: 2\r\n"));
    assert!(get().contains(" 200 "));
}
