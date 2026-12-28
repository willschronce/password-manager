// Clients that misbehave, against the pm-server program and the connector the
// app runs. None of them has a token.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use password_manager::browser::{ConnectorServer, LoginRecord};
use password_manager::{DEFAULT_IDLE_TIMEOUT, IdleTimer};

// Shorter than the 10 seconds after which pm-server gives up on a client, so
// that waiting them out doesn't count as an answer.
const PATIENCE: Duration = Duration::from_secs(8);
const TOKEN: &str = "the-secret";

struct PmServer {
    program: Child,
    _output: BufReader<ChildStdout>,
    address: String,
    data: PathBuf,
}

impl PmServer {
    fn start(token: Option<&str>) -> PmServer {
        static STARTED: AtomicU32 = AtomicU32::new(0);
        let count = STARTED.fetch_add(1, Ordering::SeqCst);
        let data = std::env::temp_dir().join(format!("pm-listener-{}-{count}", std::process::id()));
        std::fs::remove_dir_all(&data).ok();
        let mut command = Command::new(env!("CARGO_BIN_EXE_pm-server"));
        command.args(["--addr", "127.0.0.1:0", "--data"]).arg(&data).stdout(Stdio::piped());
        command.env_remove("PM_SERVER_TOKEN");
        if let Some(token) = token {
            command.env("PM_SERVER_TOKEN", token);
        }
        let mut program = command.spawn().unwrap();
        // Kept open, because the program goes on writing to it.
        let mut output = BufReader::new(program.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let address = line.trim().rsplit_once("http://").expect("its address").1.to_string();
        PmServer { program, _output: output, address, data }
    }

    fn is_running(&mut self) -> bool {
        self.program.try_wait().unwrap().is_none()
    }

    fn store(&self, vault: &str) {
        let request = format!(
            "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\n\
             X-Vault-Base-Version: 0\r\nContent-Length: {}\r\n\r\n{vault}",
            vault.len()
        );
        assert!(status(send(&self.address, &request)).contains(" 200 "));
    }

    fn download(&self) -> String {
        ask(&self.address, &format!("GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n{}", with_token()))
    }

    fn assert_answers(&mut self) {
        let answer = self.download();
        assert!(self.is_running(), "pm-server is gone");
        assert!(answer.starts_with("HTTP/1.1 "), "no answer within {PATIENCE:?}");
    }
}

impl Drop for PmServer {
    fn drop(&mut self) {
        self.program.kill().ok();
        self.program.wait().ok();
        std::fs::remove_dir_all(&self.data).ok();
    }
}

fn with_token() -> String {
    format!("Authorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n")
}

fn send(address: &str, request: &str) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream.set_write_timeout(Some(PATIENCE)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream
}

// The status line, or nothing if the server hung up or stayed silent.
fn status(stream: TcpStream) -> String {
    let mut line = String::new();
    let _ = BufReader::new(stream).read_line(&mut line);
    line
}

fn ask(address: &str, request: &str) -> String {
    let mut answer = Vec::new();
    let _ = send(address, request).read_to_end(&mut answer);
    String::from_utf8_lossy(&answer).into_owned()
}

fn upload_head(length: &str) -> String {
    format!(
        "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Vault-Base-Version: 0\r\n\
         Content-Length: {length}\r\n\r\n"
    )
}

#[test]
fn a_huge_announced_length_does_not_end_the_server() {
    for token in [Some(TOKEN), None] {
        let mut server = PmServer::start(token);
        for length in ["1000000000000", "9000000000000000000", "18446744073709551615", "1e9"] {
            let stream = send(&server.address, &upload_head(length));
            stream.shutdown(Shutdown::Write).unwrap();
            let answer = status(stream);
            assert!(server.is_running(), "a length of {length} ended pm-server");
            assert!(answer.contains(" 4"), "{length}: {answer:?}");
        }
        server.assert_answers();
    }
}

#[test]
fn uploads_that_stall_do_not_keep_others_out() {
    for token in [Some(TOKEN), None] {
        let mut server = PmServer::start(token);
        let request = upload_head("1000000");
        let _stalled: Vec<_> = (0..200).map(|_| send(&server.address, &request)).collect();
        server.assert_answers();
    }
}

#[test]
fn idle_connections_do_not_keep_others_out() {
    let mut server = PmServer::start(Some(TOKEN));
    let _idle: Vec<_> = (0..300).map(|_| send(&server.address, "GET /va")).collect();
    server.assert_answers();
}

#[test]
fn chunked_uploads_are_refused() {
    for token in [Some(TOKEN), None] {
        let mut server = PmServer::start(token);
        let request = "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Vault-Base-Version: 0\r\n\
                       Transfer-Encoding: chunked\r\n\r\nffffffff\r\nsome";
        let stream = send(&server.address, request);
        assert!(status(stream).contains(" 411 "));
        server.assert_answers();
    }
}

#[test]
fn a_request_without_an_end_is_refused() {
    let mut server = PmServer::start(Some(TOKEN));
    for start in ["GET /", "GET /vault HTTP/1.1\r\nX: "] {
        let mut stream = send(&server.address, start);
        // The server may hang up before all of this is sent.
        let _ = stream.write_all(&[b'a'; 200_000]);
        assert!(status(stream).contains(" 431 "), "after {start:?}");
    }
    server.assert_answers();
}

#[test]
fn replies_nobody_reads_do_not_keep_others_out() {
    let mut server = PmServer::start(Some(TOKEN));
    server.store(&"v".repeat(8_000_000));
    let request = format!("GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n{}", with_token()).repeat(20);
    let _unread: Vec<_> = (0..100).map(|_| send(&server.address, &request)).collect();
    server.assert_answers();
}

#[test]
fn requests_sent_in_one_go_get_one_answer() {
    let server = PmServer::start(Some(TOKEN));
    server.store("vault");
    // The second one tries to look like it belongs to someone with the token.
    let request = format!(
        "GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n\
         GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n{}",
        with_token()
    );
    let answer = ask(&server.address, &request);
    assert!(answer.starts_with("HTTP/1.1 401 "), "{answer}");
    assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");
}

#[test]
fn an_upload_is_asked_for_only_when_it_is_allowed() {
    let server = PmServer::start(Some(TOKEN));
    let head = |token: &str| {
        format!(
            "PUT /vault HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\n\
             X-Vault-Base-Version: 0\r\nContent-Length: 2000\r\nExpect: 100-continue\r\n\r\n"
        )
    };
    let stranger = ask(&server.address, &head("guess"));
    assert!(stranger.starts_with("HTTP/1.1 401 "), "{stranger}");

    let mut stream = send(&server.address, &head(TOKEN));
    let mut go_on = [0; 25];
    stream.read_exact(&mut go_on).unwrap();
    assert_eq!(&go_on, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(&[b'v'; 2000]).unwrap();
    assert!(status(stream).contains(" 200 "));
    assert!(server.download().ends_with(&"v".repeat(2000)));
}

#[test]
fn a_cut_off_upload_is_not_stored() {
    let server = PmServer::start(None);
    for (length, sent) in [("5000", 2000), ("900", 500), ("5000", 0)] {
        let mut stream = send(&server.address, &upload_head(length));
        stream.write_all("x".repeat(sent).as_bytes()).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let answer = status(stream);
        assert!(!answer.contains(" 200 "), "{sent} of {length} bytes: {answer:?}");
    }
    let stored = ask(&server.address, "GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert!(stored.starts_with("HTTP/1.1 404 "), "{stored}");
}

#[test]
fn spaces_around_the_server_token_do_not_count() {
    let mut server = PmServer::start(Some(&format!(" {TOKEN} ")));
    server.store("vault");
    server.assert_answers();
    assert!(server.download().ends_with("vault"));
}

#[test]
fn a_server_token_no_device_can_send_is_refused() {
    let mut program = Command::new(env!("CARGO_BIN_EXE_pm-server"))
        .args(["--addr", "127.0.0.1:0"])
        .env("PM_SERVER_TOKEN", "p\u{e4}ssword")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It prints an address if it starts, and nothing if it doesn't.
    let mut line = String::new();
    BufReader::new(program.stdout.take().unwrap()).read_line(&mut line).unwrap();
    program.kill().ok();
    assert_eq!(line, "");
    let error = program.wait_with_output().unwrap().stderr;
    assert!(String::from_utf8_lossy(&error).contains("PM_SERVER_TOKEN"));
}

const EXTENSION: &str = "chrome-extension://abcdefghijklmnop";

fn connector(address: &str) -> ConnectorServer {
    let login = LoginRecord {
        name: "GitHub".into(),
        url: "https://github.com/login".into(),
        username: "alex".into(),
        password: "hunter2".into(),
    };
    let timer = IdleTimer::new(DEFAULT_IDLE_TIMEOUT);
    ConnectorServer::start(address, TOKEN.to_string().into(), vec![login], timer).unwrap()
}

fn address_of(connector: &ConnectorServer) -> String {
    connector.url().strip_prefix("http://").unwrap().to_string()
}

fn connector_answers(address: &str) -> bool {
    let request = format!(
        "GET /status HTTP/1.1\r\nHost: {address}\r\nOrigin: {EXTENSION}\r\nConnection: close\r\n\r\n"
    );
    status(send(address, &request)).contains(" 200 ")
}

#[test]
fn hostile_requests_do_not_stop_the_connector() {
    let connector = connector("127.0.0.1:0");
    let address = address_of(&connector);
    let head = format!("POST /logins HTTP/1.1\r\nHost: {address}\r\n");
    let mut open = Vec::new();
    for rest in [
        "Content-Length: 1000000000000\r\n\r\n",
        "Content-Length: 1000000\r\n\r\nsome",
        "Transfer-Encoding: chunked\r\n\r\nffffffff\r\nsome",
        "X: ",
    ] {
        for _ in 0..50 {
            open.push(send(&address, &format!("{head}{rest}")));
        }
        assert!(connector_answers(&address), "after {rest:?}");
    }
}

#[test]
fn stopping_the_connector_frees_its_port_whatever_clients_do() {
    let mut running = connector("127.0.0.1:0");
    let address = address_of(&running);
    let head = format!("GET /status HTTP/1.1\r\nHost: {address}\r\nOrigin: {EXTENSION}\r\n");
    let _stalled = send(&address, &format!("{head}Content-Length: 1000000\r\n\r\n"));
    let _unfinished = send(&address, &head);
    let _never_read = send(&address, &format!("{head}\r\n").repeat(2000));
    thread::sleep(Duration::from_millis(200));

    let start = Instant::now();
    running.stop();
    assert!(start.elapsed() < Duration::from_secs(2), "stop took {:?}", start.elapsed());
    let again = connector(&address);
    assert!(connector_answers(&address));
    drop(again);
}
