use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

// The HTTP that pm-server and the browser connector need, and nothing more. One
// request per connection, a length instead of chunks, and an end to everything
// a client can send, hold open or keep waiting.

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const LINGER: Duration = Duration::from_secs(5);
const AFTER_FAILED_ACCEPT: Duration = Duration::from_millis(50);
const WAIT_FOR_PLACE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_millis(20);

// Two of these would let us and a proxy in front of us read a request differently.
const ONLY_ONCE: [&str; 5] =
    ["host", "origin", "authorization", "content-length", "x-vault-base-version"];

#[derive(Clone, Copy)]
pub(crate) struct Limits {
    pub connections: usize,
    // For the request line and headers to arrive, and for a refusal to leave.
    pub head: Duration,
    // For the body to arrive, and again for the reply to leave.
    pub transfer: Duration,
}

#[derive(Debug)]
pub(crate) struct Request {
    pub method: String,
    pub target: String,
    pub body_length: Option<usize>,
    expects_continue: bool,
    headers: Vec<(String, Zeroizing<String>)>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        let found = self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
        found.map(|(_, value)| value.as_str())
    }
}

pub(crate) struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl Response {
    pub fn new(status: u16, body: Vec<u8>) -> Response {
        Response { status, headers: Vec::new(), body: Zeroizing::new(body) }
    }
}

// Everything before the empty line. The error is the status to refuse with.
fn parse_head(head: &[u8]) -> Result<Request, u16> {
    let text = std::str::from_utf8(head).map_err(|_| 400u16)?;
    let mut lines = text.split("\r\n");
    // This also stops a line feed or carriage return on its own.
    let printable = |line: &str| line.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b));
    if !lines.clone().all(printable) {
        return Err(400);
    }

    let mut words = lines.next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(400);
    };
    let known_method = !method.is_empty() && method.bytes().all(|b| b.is_ascii_alphabetic());
    if !known_method || !target.starts_with('/') || target.contains('\t') {
        return Err(400);
    }
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(505);
    }

    let mut headers: Vec<(String, Zeroizing<String>)> = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        let is_name = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        if name.is_empty() || !name.bytes().all(is_name) {
            return Err(400);
        }
        let name = name.to_ascii_lowercase();
        if ONLY_ONCE.contains(&name.as_str()) && headers.iter().any(|(n, _)| *n == name) {
            return Err(400);
        }
        if headers.len() == MAX_HEADERS {
            return Err(431);
        }
        headers.push((name, Zeroizing::new(value.trim().to_string())));
    }

    let mut request = Request {
        method: method.to_string(),
        target: target.to_string(),
        body_length: None,
        expects_continue: false,
        headers,
    };
    if request.header("transfer-encoding").is_some() {
        return Err(411);
    }
    request.body_length = match request.header("content-length") {
        None => None,
        Some(n) if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) => return Err(400),
        // Longer than a number can hold is still just too long.
        Some(n) => Some(n.parse().unwrap_or(usize::MAX)),
    };
    request.expects_continue = match request.header("expect") {
        None => false,
        Some(e) if e.eq_ignore_ascii_case("100-continue") => true,
        Some(_) => return Err(417),
    };
    Ok(request)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

// Never waits inside a socket call, because not every system wakes one up when
// another thread closes the connection. The deadline covers all calls together,
// so sending or taking one byte at a time doesn't move it.
struct Timed<'a> {
    place: &'a Place,
    until: Instant,
}

impl Timed<'_> {
    fn retry(&self, mut call: impl FnMut(&TcpStream) -> io::Result<usize>) -> io::Result<usize> {
        let mut pause = Duration::from_millis(1);
        loop {
            if self.place.closing.load(Ordering::SeqCst) {
                return Err(ErrorKind::ConnectionAborted.into());
            }
            if Instant::now() >= self.until {
                return Err(ErrorKind::TimedOut.into());
            }
            match call(&self.place.stream) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(pause);
                    pause = (pause * 2).min(LONGEST_PAUSE);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.retry(|mut stream| stream.read(buf))
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.retry(|mut stream| stream.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Open {
    id: u64,
    // The request was allowed, so this one is the last to make room for others.
    admitted: bool,
    closing: Arc<AtomicBool>,
}

impl Open {
    fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Clients {
    // Oldest first.
    open: Vec<Open>,
    last_id: u64,
    stopped: bool,
}

pub(crate) struct Server {
    limits: Limits,
    clients: Mutex<Clients>,
    left: Condvar,
}

// One connection's place among the open ones, given back when dropped.
struct Place {
    server: Arc<Server>,
    id: u64,
    stream: TcpStream,
    closing: Arc<AtomicBool>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.server.locked().open.retain(|open| open.id != self.id);
        self.server.left.notify_all();
    }
}

impl Place {
    fn within(&self, time: Duration) -> Timed<'_> {
        Timed { place: self, until: Instant::now() + time }
    }

    fn set_admitted(&self, admitted: bool) {
        for open in self.server.locked().open.iter_mut().filter(|open| open.id == self.id) {
            open.admitted = admitted;
        }
    }
}

// What an answer may do with the connection besides looking at the request.
pub(crate) struct Client<'a> {
    place: &'a Place,
    request: &'a Request,
    // Whatever came right behind the headers.
    early: &'a [u8],
    admitted: bool,
}

impl Client<'_> {
    pub fn admit(&mut self) {
        self.admitted = true;
        self.place.set_admitted(true);
    }

    // The whole body, or an error if it is longer than `max` or was cut off.
    pub fn read_body(&mut self, max: usize) -> io::Result<Vec<u8>> {
        let length = self.request.body_length.unwrap_or(0);
        if length > max {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut stream = self.place.within(self.place.server.limits.transfer);
        if self.request.expects_continue {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        // Grows with what arrives, not with what was announced.
        let mut body = Vec::new();
        self.early.chain(stream).take(length as u64).read_to_end(&mut body)?;
        match body.len() == length {
            true => Ok(body),
            false => Err(ErrorKind::UnexpectedEof.into()),
        }
    }
}

impl Server {
    pub fn new(limits: Limits) -> Arc<Server> {
        Arc::new(Server { limits, clients: Mutex::default(), left: Condvar::new() })
    }

    fn locked(&self) -> MutexGuard<'_, Clients> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Answers until `stop` is called. The port is free again once this returns.
    pub fn run<A>(self: &Arc<Server>, listener: TcpListener, answer: A)
    where
        A: Fn(&Request, &mut Client) -> Response + Send + Sync + 'static,
    {
        let answer = Arc::new(answer);
        while !self.stopped() {
            // This fails when a client gives up early or too many files are
            // open. Neither lasts, so neither may end the server.
            let Ok((stream, _)) = listener.accept() else {
                thread::sleep(AFTER_FAILED_ACCEPT);
                continue;
            };
            let Some(place) = self.enter(stream) else { continue };
            let answer = Arc::clone(&answer);
            // Without a thread for it, the connection just closes.
            let _ = thread::Builder::new().spawn(move || converse(&place, &*answer));
        }
    }

    pub fn stopped(&self) -> bool {
        self.locked().stopped
    }

    // `address` is the one being listened on.
    pub fn stop(&self, address: SocketAddr) {
        {
            let mut clients = self.locked();
            clients.stopped = true;
            for open in &clients.open {
                open.closing.store(true, Ordering::SeqCst);
            }
        }
        self.left.notify_all();
        // Wakes the loop, which is waiting for a connection.
        let _ = TcpStream::connect_timeout(&address, Duration::from_millis(200));
    }

    // When all places are taken, the client that has been connected the longest
    // makes room, so idle connections can't keep anyone out.
    fn enter(self: &Arc<Server>, stream: TcpStream) -> Option<Place> {
        let mut clients = self.locked();
        if clients.open.len() >= self.limits.connections {
            let open = &clients.open;
            let oldest = open.iter().find(|open| !open.admitted && !open.is_closing());
            if let Some(oldest) = oldest.or_else(|| open.iter().find(|open| !open.is_closing())) {
                oldest.closing.store(true, Ordering::SeqCst);
            }
            let full = |clients: &mut Clients| {
                !clients.stopped && clients.open.len() >= self.limits.connections
            };
            clients = self
                .left
                .wait_timeout_while(clients, WAIT_FOR_PLACE, full)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            if clients.open.len() >= self.limits.connections {
                return None;
            }
        }
        if clients.stopped {
            return None;
        }
        clients.last_id += 1;
        let id = clients.last_id;
        let closing = Arc::new(AtomicBool::new(false));
        clients.open.push(Open { id, admitted: false, closing: Arc::clone(&closing) });
        Some(Place { server: Arc::clone(self), id, stream, closing })
    }
}

// Reads up to the empty line. Gives the length of the head and of all that
// arrived. A client that gave up or ran out of time gets no answer.
fn read_head(stream: &mut impl Read, buffer: &mut [u8]) -> Result<(usize, usize), Option<u16>> {
    let mut filled = 0;
    while filled < buffer.len() {
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err(None),
            Ok(n) => {
                let from = filled.saturating_sub(3);
                filled += n;
                if let Some(at) = buffer[from..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok((from + at, filled));
                }
            }
            Err(_) => return Err(None),
        }
    }
    Err(Some(431))
}

fn converse(place: &Place, answer: &dyn Fn(&Request, &mut Client) -> Response) {
    let limits = place.server.limits;
    let _ = place.stream.set_nodelay(true);
    if place.stream.set_nonblocking(true).is_err() {
        return;
    }
    let mut buffer = Zeroizing::new(vec![0; MAX_HEAD]);

    let (head, filled) = match read_head(&mut place.within(limits.head), &mut buffer) {
        Ok(lengths) => lengths,
        Err(Some(status)) => {
            return finish(place, Response::new(status, Vec::new()), true, limits.head);
        }
        Err(None) => return,
    };
    let request = match parse_head(&buffer[..head]) {
        Ok(request) => request,
        Err(status) => {
            return finish(place, Response::new(status, Vec::new()), true, limits.head);
        }
    };

    let early = &buffer[head + 4..filled];
    let mut client = Client { place, request: &request, early, admitted: false };
    let response = answer(&request, &mut client);
    let time = if client.admitted { limits.transfer } else { limits.head };
    finish(place, response, request.method != "HEAD", time);
}

fn finish(place: &Place, response: Response, with_body: bool, time: Duration) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, reason(response.status));
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if response.status != 204 {
        head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    let mut stream = place.within(time);
    let body = if with_body { &response.body[..] } else { &[] };
    let sent = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body));
    drop(response);
    if sent.is_err() || place.stream.shutdown(Shutdown::Write).is_err() {
        return;
    }

    // Closing with input unread can take the reply away from the client before
    // it has seen it, so let the rest of a refused upload run out first.
    place.set_admitted(false);
    let mut rest = place.within(LINGER.min(place.server.limits.head));
    let mut ignored = [0; 8192];
    while matches!(rest.read(&mut ignored), Ok(n) if n > 0) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn status_of(head: &str) -> u16 {
        parse_head(head.as_bytes()).err().unwrap_or(200)
    }

    #[test]
    fn a_plain_request_is_read() {
        let head = b"PUT /vault?a=b HTTP/1.1\r\nHost: 127.0.0.1\r\nEmpty:\r\n\
                     CONTENT-length:  12 \r\nX-Two: a\r\nX-Two: b\r\nExpect: 100-Continue";
        let request = parse_head(head).unwrap();
        assert_eq!((request.method.as_str(), request.target.as_str()), ("PUT", "/vault?a=b"));
        assert_eq!(request.header("hOST"), Some("127.0.0.1"));
        assert_eq!(request.header("Empty"), Some(""));
        assert_eq!(request.header("Missing"), None);
        assert_eq!(request.body_length, Some(12));
        assert!(request.expects_continue);
        // nginx talks HTTP/1.0 to the servers behind it.
        assert_eq!(parse_head(b"GET / HTTP/1.0").unwrap().body_length, None);
    }

    #[test]
    fn unclear_requests_are_refused() {
        for line in [
            "",
            "GET",
            "GET /",
            "GET  / HTTP/1.1",
            " GET / HTTP/1.1",
            "GET / HTTP/1.1 ",
            "GET / / HTTP/1.1",
            "GET vault HTTP/1.1",
            "GET http://127.0.0.1/ HTTP/1.1",
            "G\tT / HTTP/1.1",
            "GET /\t HTTP/1.1",
            "GET /\0 HTTP/1.1",
            "GET /\u{e9} HTTP/1.1",
        ] {
            assert_eq!(status_of(line), 400, "{line:?}");
        }
        for version in ["HTTP/2.0", "HTTP/1.2", "HTTP/0.9", "http/1.1", "RTSP/1.0", ""] {
            assert_eq!(status_of(&format!("GET / {version}")), 505, "{version:?}");
        }
        for (header, status) in [
            ("Host", 400),
            ("Host : a", 400),
            (" Host: a", 400),
            (": a", 400),
            ("A: b\r\n folded", 400),
            ("A: b\nHost: c", 400),
            ("A: b\rHost: c", 400),
            ("A: b\0", 400),
            ("A: \u{e9}", 400),
            ("Host: a\r\nhost: a", 400),
            ("Origin: a\r\nOrigin: b", 400),
            ("Authorization: a\r\nAuthorization: b", 400),
            ("Content-Length: 5\r\nContent-Length: 5", 400),
            ("Content-Length: ", 400),
            ("Content-Length: +5", 400),
            ("Content-Length: -1", 400),
            ("Content-Length: 0x5", 400),
            ("Content-Length: 5, 5", 400),
            ("Content-Length: 1 2", 400),
            ("Transfer-Encoding: chunked", 411),
            ("Transfer-Encoding: identity\r\nContent-Length: 5", 411),
            ("Expect: something", 417),
        ] {
            assert_eq!(status_of(&format!("GET / HTTP/1.1\r\n{header}")), status, "{header:?}");
        }
        assert_eq!(status_of(&format!("GET / HTTP/1.1{}", "\r\nA: b".repeat(100))), 200);
        assert_eq!(status_of(&format!("GET / HTTP/1.1{}", "\r\nA: b".repeat(101))), 431);
        let huge = format!("PUT / HTTP/1.1\r\nContent-Length: {}", "9".repeat(50));
        assert_eq!(parse_head(huge.as_bytes()).unwrap().body_length, Some(usize::MAX));
    }

    // Small and repeatable, so a failure can be looked at again.
    struct Dice(u64);
    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    // Pieces of real requests with random damage.
    fn hostile_bytes(dice: &mut Dice) -> Vec<u8> {
        const PIECES: [&[u8]; 24] = [
            b"GET ",
            b"PUT ",
            b"HEAD ",
            b"/vault",
            b"/logins?origin=https://a.example",
            b" HTTP/1.1",
            b" HTTP/1.0",
            b"\r\n",
            b"\r\n\r\n",
            b"\n",
            b"\r",
            b" ",
            b"\t",
            b":",
            b"\0",
            b"\xff",
            b"Host: 127.0.0.1\r\n",
            b"Origin: chrome-extension://a\r\n",
            b"Authorization: Bearer t\r\n",
            b"Content-Length: 5\r\n",
            b"Content-Length: 99999999999999999999999\r\n",
            b"Transfer-Encoding: chunked\r\n",
            b"Expect: 100-continue\r\n",
            b"GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n",
        ];
        let mut bytes = Vec::new();
        if dice.below(4) > 0 {
            bytes.extend_from_slice(b"GET /vault HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        }
        for _ in 0..dice.below(8) {
            bytes.extend_from_slice(PIECES[dice.below(PIECES.len())]);
        }
        for _ in 0..dice.below(4) {
            let (at, byte) = (dice.below(bytes.len() + 1), dice.below(256) as u8);
            match dice.below(3) {
                0 => bytes.insert(at, byte),
                _ if at == bytes.len() => {}
                1 => bytes[at] = byte,
                _ => drop(bytes.remove(at)),
            }
        }
        bytes
    }

    #[test]
    fn hostile_heads_never_panic_and_never_get_through_unclear() {
        let mut dice = Dice(0x5EED);
        let mut accepted = 0;
        for _ in 0..50_000 {
            let bytes = hostile_bytes(&mut dice);
            let head = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(bytes.len());
            let Ok(request) = parse_head(&bytes[..head]) else { continue };
            accepted += 1;
            let shown = |s: &str| s.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b));
            assert!(request.target.starts_with('/') && shown(&request.target));
            assert!(request.headers.iter().all(|(n, v)| shown(n) && shown(v)));
            for name in ONLY_ONCE {
                assert!(request.headers.iter().filter(|(n, _)| n == name).count() <= 1);
            }
        }
        assert!(accepted > 1000, "only {accepted} got as far as an answer");
    }

    struct Running {
        server: Arc<Server>,
        address: SocketAddr,
        done: mpsc::Receiver<()>,
    }

    // "/slow" waits for a body, "/panic" has a bug, anything else says "ok".
    fn start(limits: Limits) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = Server::new(limits);
        let (sender, done) = mpsc::channel();
        let running = Arc::clone(&server);
        thread::spawn(move || {
            running.run(listener, |request, client| match request.target.as_str() {
                "/panic" => panic!("a bug in an answer"),
                "/slow" => {
                    client.admit();
                    match client.read_body(1000) {
                        Ok(body) => Response::new(200, body),
                        Err(_) => Response::new(400, Vec::new()),
                    }
                }
                _ => Response::new(200, b"ok".to_vec()),
            });
            sender.send(()).unwrap();
        });
        Running { server, address, done }
    }

    fn limits(connections: usize, head: u64, transfer: u64) -> Limits {
        let time = Duration::from_millis;
        Limits { connections, head: time(head), transfer: time(transfer) }
    }

    impl Running {
        fn send(&self, bytes: &[u8]) -> TcpStream {
            let mut stream = TcpStream::connect(self.address).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            stream.write_all(bytes).unwrap();
            stream
        }

        fn ask(&self, request: &str) -> String {
            all_of(self.send(request.as_bytes()))
        }
    }

    fn all_of(mut stream: TcpStream) -> String {
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        String::from_utf8_lossy(&answer).into_owned()
    }

    const PLENTY: u64 = 20_000;

    #[test]
    fn answers_carry_their_length_and_end_the_connection() {
        let running = start(limits(4, PLENTY, PLENTY));
        let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
        assert_eq!(running.ask("GET / HTTP/1.1\r\n\r\n"), format!("{answer}ok"));
        assert_eq!(running.ask("HEAD / HTTP/1.1\r\n\r\n"), answer);
        let echo = running.ask("PUT /slow HTTP/1.1\r\nContent-Length: 4\r\n\r\nbodyGET / HTTP/1.1");
        assert!(echo.ends_with("\r\n\r\nbody"), "{echo}");
        let too_long = running.ask("PUT /slow HTTP/1.1\r\nContent-Length: 1001\r\n\r\n");
        assert!(too_long.starts_with("HTTP/1.1 400 "), "{too_long}");
    }

    #[test]
    fn an_early_refusal_reaches_a_client_that_is_still_sending() {
        let running = start(limits(4, PLENTY, PLENTY));
        let mut stream = running.send(b"PUT / HTTP/1.1\r\nContent-Length: 30000000\r\n\r\n");
        for _ in 0..300 {
            stream.write_all(&[0; 100_000]).unwrap();
        }
        assert!(all_of(stream).ends_with("ok"));
    }

    #[test]
    fn a_client_that_drips_runs_out_of_time() {
        let running = start(limits(4, 400, 400));
        for start in ["GET / HTTP/1.1\r\n", "PUT /slow HTTP/1.1\r\nContent-Length: 900\r\n\r\n"] {
            let mut stream = running.send(start.as_bytes());
            let started = Instant::now();
            // It never pauses for long, so a limit per read would not end it.
            while stream.write_all(b"a").is_ok() {
                assert!(started.elapsed() < Duration::from_secs(8), "{start:?}");
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    #[test]
    fn a_reply_nobody_reads_runs_out_of_time() {
        let (listener, limits) = (TcpListener::bind("127.0.0.1:0").unwrap(), limits(1, 300, 300));
        let address = listener.local_addr().unwrap();
        let server = Server::new(limits);
        let running = Arc::clone(&server);
        thread::spawn(move || {
            running.run(listener, |_, _| Response::new(200, vec![b'a'; 50_000_000]));
        });
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        let started = Instant::now();
        thread::sleep(Duration::from_millis(100));
        while !server.locked().open.is_empty() {
            assert!(started.elapsed() < Duration::from_secs(8), "still waiting for the client");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_longest_waiting_client_makes_room_but_an_allowed_one_goes_last() {
        let running = start(limits(3, PLENTY, PLENTY));
        let mut allowed = running.send(b"PUT /slow HTTP/1.1\r\nContent-Length: 4\r\n\r\nbo");
        while !running.server.locked().open.iter().any(|open| open.admitted) {
            thread::sleep(Duration::from_millis(5));
        }
        let idle: Vec<_> = (0..20).map(|_| running.send(b"GET /")).collect();
        assert!(running.ask("GET / HTTP/1.1\r\n\r\n").ends_with("ok"));
        assert!(running.server.locked().open.len() <= 3);
        let hung_up = idle.into_iter().take(15).all(|stream| all_of(stream).is_empty());
        assert!(hung_up);

        allowed.write_all(b"dy").unwrap();
        assert!(all_of(allowed).ends_with("body"));

        // With only allowed ones left, a new client still gets in.
        let head = b"PUT /slow HTTP/1.1\r\nContent-Length: 4\r\n\r\n";
        let _stalled: Vec<_> = (0..6).map(|_| running.send(head)).collect();
        assert!(running.ask("GET / HTTP/1.1\r\n\r\n").ends_with("ok"));
    }

    #[test]
    fn a_bug_in_one_answer_costs_one_connection() {
        let running = start(limits(2, PLENTY, PLENTY));
        for _ in 0..5 {
            assert_eq!(running.ask("GET /panic HTTP/1.1\r\n\r\n"), "");
        }
        assert!(running.ask("GET / HTTP/1.1\r\n\r\n").ends_with("ok"));
    }

    #[test]
    fn stopping_ends_open_connections_and_frees_the_port() {
        let running = start(limits(8, PLENTY, PLENTY));
        let head = b"PUT /slow HTTP/1.1\r\nContent-Length: 4\r\n\r\n";
        let open = [running.send(b""), running.send(b"GET /"), running.send(head)];
        thread::sleep(Duration::from_millis(100));

        running.server.stop(running.address);
        running.done.recv_timeout(Duration::from_secs(5)).expect("the loop should end");
        for stream in open {
            assert!(!all_of(stream).contains(" 200 "));
        }
        TcpListener::bind(running.address).expect("the port should be free");
    }

    #[test]
    fn the_server_outlives_random_bytes() {
        let running = start(limits(8, 300, 300));
        let mut dice = Dice(0xF00D);
        for _ in 0..500 {
            let mut stream = TcpStream::connect(running.address).unwrap();
            let _ = stream.write_all(&hostile_bytes(&mut dice));
            if dice.below(2) == 0 {
                let _ = stream.shutdown(Shutdown::Write);
            }
        }
        assert!(running.ask("GET / HTTP/1.1\r\n\r\n").ends_with("ok"));
    }
}
