use std::collections::HashMap;
use std::fmt::{self, Write};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::vault::Entry;

pub const OLD_AFTER_SECS: u64 = 365 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Strength::VeryWeak => "very weak",
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
            Strength::VeryStrong => "very strong",
        }
    }

    pub fn is_weak(self) -> bool {
        self <= Strength::Weak
    }
}

pub fn password_strength(password: &str) -> Strength {
    let len = password.chars().count();
    if len < 8 {
        return Strength::VeryWeak;
    }

    let mut classes = 0;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        classes += 1;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        classes += 1;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        classes += 1;
    }
    // Anything that isn't a plain letter or digit counts as a "symbol". This
    // also covers accented or non-English letters, which only add variety.
    if password.chars().any(|c| !c.is_ascii_alphanumeric()) {
        classes += 1;
    }

    let mut score = 0u8;
    if len >= 8 {
        score += 1;
    }
    if len >= 12 {
        score += 1;
    }
    if len >= 16 {
        score += 1;
    }
    if classes >= 2 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }

    match score {
        0..=1 => Strength::VeryWeak,
        2 => Strength::Weak,
        3 => Strength::Fair,
        4 => Strength::Strong,
        _ => Strength::VeryStrong,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryHealth {
    pub name: String,
    pub strength: Strength,
    pub reused: bool,
    pub age_days: Option<u64>,
    pub old: bool,
    pub breached: Option<u64>,
}

impl EntryHealth {
    pub fn has_issue(&self) -> bool {
        self.strength.is_weak()
            || self.reused
            || self.old
            || matches!(self.breached, Some(n) if n > 0)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HealthSummary {
    pub total: usize,
    pub weak: usize,
    pub reused: usize,
    pub old: usize,
    pub breached: usize,
    pub unchecked: usize,
}

impl HealthSummary {
    // With `breaches_asked`, a login whose lookup got no answer is not good news.
    pub fn all_clear(&self, breaches_asked: bool) -> bool {
        self.weak + self.reused + self.old + self.breached == 0
            && !(breaches_asked && self.unchecked > 0)
    }
}

pub fn analyze_at(entries: &[Entry], now: u64) -> Vec<EntryHealth> {
    // Count how often each exact password appears, so we can spot reuse. We
    // never store the passwords anywhere that outlives this function.
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        *counts.entry(e.password.as_str()).or_insert(0) += 1;
    }

    entries
        .iter()
        .map(|e| {
            let reused = counts.get(e.password.as_str()).copied().unwrap_or(0) > 1;
            let (age_days, old) = match e.updated_at {
                0 => (None, false),
                stamped => {
                    let age = now.saturating_sub(stamped);
                    (Some(age / (24 * 60 * 60)), age > OLD_AFTER_SECS)
                }
            };
            EntryHealth {
                name: e.name.clone(),
                strength: password_strength(&e.password),
                reused,
                age_days,
                old,
                breached: None,
            }
        })
        .collect()
}

pub fn analyze(entries: &[Entry]) -> Vec<EntryHealth> {
    analyze_at(entries, now_unix())
}

pub fn summarize(report: &[EntryHealth]) -> HealthSummary {
    let mut s = HealthSummary { total: report.len(), ..Default::default() };
    for r in report {
        if r.strength.is_weak() {
            s.weak += 1;
        }
        if r.reused {
            s.reused += 1;
        }
        if r.old {
            s.old += 1;
        }
        match r.breached {
            Some(0) => {}
            Some(_) => s.breached += 1,
            None => s.unchecked += 1,
        }
    }
    s
}

// The SHA-1 of a password as 40 upper-case hex digits. It can only be made from
// a password, so the password itself can't be sent by mistake.
pub struct PasswordHash(Zeroizing<String>);

impl PasswordHash {
    pub fn of(password: &str) -> PasswordHash {
        let mut hex = Zeroizing::new(String::with_capacity(40));
        for byte in Sha1::digest(password.as_bytes()) {
            let _ = write!(hex, "{byte:02X}");
        }
        PasswordHash(hex)
    }
}

pub trait BreachChecker {
    fn lookup(&self, hash: &PasswordHash) -> Result<u64, BreachError>;
}

struct Lookup {
    hash: PasswordHash,
    names: Vec<String>,
}

// One lookup per different password, so a reused one isn't asked about twice.
fn lookups(entries: &[Entry]) -> Vec<Lookup> {
    let mut all: Vec<Lookup> = Vec::new();
    for e in entries {
        let hash = PasswordHash::of(&e.password);
        match all.iter_mut().find(|known| known.hash.0 == hash.0) {
            Some(known) => known.names.push(e.name.clone()),
            None => all.push(Lookup { hash, names: vec![e.name.clone()] }),
        }
    }
    all
}

pub type BreachAnswers = HashMap<String, u64>;

// A breach check on its own thread. It holds hashes, never passwords. Dropping
// this wipes the hashes still waiting, so at most the lookup already on its way
// finishes.
pub struct BreachCheck {
    waiting: Arc<Mutex<Vec<Lookup>>>,
    result: mpsc::Receiver<Result<BreachAnswers, String>>,
}

impl BreachCheck {
    pub fn start(entries: &[Entry], checker: impl BreachChecker + Send + 'static) -> BreachCheck {
        let waiting = Arc::new(Mutex::new(lookups(entries)));
        let (sender, result) = mpsc::channel();
        let queue = Arc::clone(&waiting);
        thread::spawn(move || {
            let mut answers = BreachAnswers::new();
            let mut failed = false;
            while let Some(Lookup { hash, names }) = next_lookup(&queue) {
                match checker.lookup(&hash) {
                    Ok(count) => answers.extend(names.into_iter().map(|name| (name, count))),
                    Err(_) => failed = true,
                }
            }
            let _ = sender.send(if failed && answers.is_empty() {
                Err("Couldn't get an answer from the breach-check service. Check your \
                     internet connection and try again."
                    .to_string())
            } else {
                Ok(answers)
            });
        });
        BreachCheck { waiting, result }
    }

    pub fn try_recv(&self) -> Result<Result<BreachAnswers, String>, TryRecvError> {
        self.result.try_recv()
    }
}

impl Drop for BreachCheck {
    fn drop(&mut self) {
        lock_queue(&self.waiting).clear();
    }
}

// A function of its own so the queue isn't held during the network call.
fn next_lookup(queue: &Mutex<Vec<Lookup>>) -> Option<Lookup> {
    lock_queue(queue).pop()
}

fn lock_queue(queue: &Mutex<Vec<Lookup>>) -> MutexGuard<'_, Vec<Lookup>> {
    queue.lock().unwrap_or_else(PoisonError::into_inner)
}

// A login with no answer this time loses an earlier clean result, but keeps a
// breach that was already found.
pub fn apply_breach_answers(report: &mut [EntryHealth], answers: &BreachAnswers) {
    for r in report {
        let found_before = r.breached.filter(|&count| count > 0);
        r.breached = answers.get(&r.name).copied().or(found_before);
    }
}

#[derive(Debug)]
pub enum BreachError {
    Network(String),
    BadResponse(String),
}

impl fmt::Display for BreachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BreachError::Network(m) => write!(f, "couldn't reach the breach-check service: {m}"),
            BreachError::BadResponse(m) => {
                write!(f, "unexpected answer from the breach-check service: {m}")
            }
        }
    }
}

impl std::error::Error for BreachError {}

pub struct PwnedChecker;

const HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

// A filter's web page, a cut-off reply or an empty one must not read as "never
// seen", so every line has to be a hash ending and a count.
fn count_from_response(full_hash_upper: &str, body: &str) -> Result<u64, BreachError> {
    let suffix = &full_hash_upper[5..];
    let mut lines = 0;
    let mut found = 0;
    for line in body.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let (ending, count) = parse_range_line(line).ok_or_else(|| {
            BreachError::BadResponse("it isn't a list of hashes and counts".into())
        })?;
        lines += 1;
        if ending.eq_ignore_ascii_case(suffix) {
            found = found.max(count);
        }
    }
    if lines == 0 {
        return Err(BreachError::BadResponse("it was empty".into()));
    }
    Ok(found)
}

fn parse_range_line(line: &str) -> Option<(&str, u64)> {
    let (ending, count) = line.split_once(':')?;
    if ending.len() != 35 || !ending.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((ending, count.trim().parse().ok()?))
}

impl BreachChecker for PwnedChecker {
    fn lookup(&self, hash: &PasswordHash) -> Result<u64, BreachError> {
        let hash = hash.0.as_str();
        let prefix = &hash[..5];
        let url = format!("{HIBP_RANGE_URL}{prefix}");

        // Bounded timeouts so a stalled connection fails in a few seconds
        // instead of hanging the check forever on a flaky network.
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(8))
            .timeout_read(std::time::Duration::from_secs(12))
            .build();

        let response = agent
            .get(&url)
            .set("Add-Padding", "true")
            .set("User-Agent", "password-manager-health-check")
            .call()
            .map_err(|e| BreachError::Network(e.to_string()))?;

        let body = response.into_string().map_err(|e| BreachError::BadResponse(e.to_string()))?;

        count_from_response(hash, &body)
    }
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    use super::*;

    fn check_breaches(report: &mut [EntryHealth], entries: &[Entry], checker: &dyn BreachChecker) {
        let mut answers = HashMap::new();
        for Lookup { hash, names } in lookups(entries) {
            if let Ok(count) = checker.lookup(&hash) {
                answers.extend(names.into_iter().map(|name| (name, count)));
            }
        }
        apply_breach_answers(report, &answers);
    }

    fn entry(name: &str, password: &str, updated_at: u64) -> Entry {
        let mut e = Entry::new(name, "user", password);
        e.updated_at = updated_at;
        e
    }

    #[test]
    fn short_passwords_are_very_weak() {
        assert_eq!(password_strength("abc"), Strength::VeryWeak);
        assert_eq!(password_strength("1234567"), Strength::VeryWeak);
        assert!(password_strength("abc").is_weak());
    }

    #[test]
    fn simple_but_long_enough_is_weak_not_very_weak() {
        // 8 chars, two classes (upper + lower): one length point + one class
        // point = 2 = Weak.
        assert_eq!(password_strength("Password"), Strength::Weak);
        assert!(password_strength("Password").is_weak());
        // All-lower-case "password" has only one class, so it's very weak.
        assert_eq!(password_strength("password"), Strength::VeryWeak);
    }

    #[test]
    fn a_long_mixed_password_is_very_strong() {
        let s = password_strength("Tr0ub4dour&3-xkcd-correct-horse");
        assert_eq!(s, Strength::VeryStrong);
        assert!(!s.is_weak());
    }

    #[test]
    fn fair_sits_between_weak_and_strong() {
        // 12 chars, two classes (upper + lower): 2 length points + 1 class
        // point = 3 = Fair.
        let s = password_strength("Abcdefghijkl");
        assert_eq!(s, Strength::Fair);
        assert!(!s.is_weak());
    }

    #[test]
    fn reuse_is_flagged_on_both_entries() {
        let entries = vec![
            entry("Email", "same-password-123", 0),
            entry("Bank", "same-password-123", 0),
            entry("News", "unique-one-xyz", 0),
        ];
        let report = analyze_at(&entries, 1_000_000);
        let email = report.iter().find(|r| r.name == "Email").unwrap();
        let bank = report.iter().find(|r| r.name == "Bank").unwrap();
        let news = report.iter().find(|r| r.name == "News").unwrap();
        assert!(email.reused);
        assert!(bank.reused);
        assert!(!news.reused);
    }

    #[test]
    fn age_and_old_flag() {
        let now = 1_000_000_000;
        let two_years = 2 * OLD_AFTER_SECS;
        let entries = vec![
            entry("Fresh", "x", now - 10 * 24 * 60 * 60), // 10 days old
            entry("Stale", "x", now - two_years),         // ~2 years old
            entry("Unknown", "x", 0),                     // no timestamp
        ];
        let report = analyze_at(&entries, now);
        let fresh = report.iter().find(|r| r.name == "Fresh").unwrap();
        let stale = report.iter().find(|r| r.name == "Stale").unwrap();
        let unknown = report.iter().find(|r| r.name == "Unknown").unwrap();

        assert_eq!(fresh.age_days, Some(10));
        assert!(!fresh.old);
        assert!(stale.old);
        assert_eq!(unknown.age_days, None);
        assert!(!unknown.old);
    }

    #[test]
    fn summary_counts_each_problem() {
        let now = 1_000_000_000;
        let entries = vec![
            entry("Weak", "abc", 0),                      // very weak
            entry("ReusedA", "shared-pw-shared-pw", now), // reused, strong
            entry("ReusedB", "shared-pw-shared-pw", now), // reused, strong
            entry("Old", "another-strong-one-99", now - 2 * OLD_AFTER_SECS),
        ];
        let report = analyze_at(&entries, now);
        let s = summarize(&report);
        assert_eq!(s.total, 4);
        assert_eq!(s.weak, 1);
        assert_eq!(s.reused, 2);
        assert_eq!(s.old, 1);
        assert_eq!(s.breached, 0);
    }

    // A stand-in breach checker so tests never hit the real network. It
    // reports a breach count for any password in its list.
    struct FakeChecker {
        hits: HashMap<String, u64>,
    }

    impl BreachChecker for FakeChecker {
        fn lookup(&self, hash: &PasswordHash) -> Result<u64, BreachError> {
            let hit = self.hits.iter().find(|(password, _)| PasswordHash::of(password).0 == hash.0);
            Ok(hit.map_or(0, |(_, &count)| count))
        }
    }

    #[test]
    fn check_breaches_fills_in_counts() {
        let entries =
            vec![entry("Pwned", "hunter2", 0), entry("Clean", "a-very-unique-passphrase", 0)];
        let mut report = analyze_at(&entries, 1_000);

        let mut hits = HashMap::new();
        hits.insert("hunter2".to_string(), 42);
        let checker = FakeChecker { hits };

        check_breaches(&mut report, &entries, &checker);

        let pwned = report.iter().find(|r| r.name == "Pwned").unwrap();
        let clean = report.iter().find(|r| r.name == "Clean").unwrap();
        assert_eq!(pwned.breached, Some(42));
        assert_eq!(clean.breached, Some(0));
        assert!(pwned.has_issue());

        let s = summarize(&report);
        assert_eq!(s.breached, 1);
    }

    #[test]
    fn sha1_matches_known_value() {
        // SHA-1 of "password" is a well-known fixed value.
        assert_eq!(*PasswordHash::of("password").0, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn parsing_the_range_reply_finds_the_match() {
        // Hash of "password"; prefix "5BAA6", suffix the remaining 35 chars.
        let full = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let suffix = &full[5..];
        let body = format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{suffix}:3730471\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\r\n"
        );
        assert_eq!(count_from_response(full, &body).unwrap(), 3_730_471);
    }

    #[test]
    fn parsing_the_range_reply_handles_no_match() {
        let full = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let body =
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:9\r\n";
        assert_eq!(count_from_response(full, body).unwrap(), 0);
    }

    #[test]
    fn an_odd_reply_is_an_error_and_not_a_clean_result() {
        let full = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let suffix = &full[5..];
        let good = "0018A45C4D1DEF81644B54AB7F969B88D65:1";
        for body in [
            "".to_string(),
            "\r\n\r\n".to_string(),
            "<html><body>Blocked by your network: ask IT</body></html>".to_string(),
            format!("{suffix}:lots"),
            format!("{suffix}:"),
            format!("{suffix}:99999999999999999999999"),
            format!("{good}\r\n1E4C9B93F3F06"),
            format!("{good}\r\n1E4C9B93F3F06:2"),
        ] {
            assert!(
                matches!(count_from_response(full, &body), Err(BreachError::BadResponse(_))),
                "accepted {body:?}"
            );
        }
    }

    struct OfflineChecker;

    impl BreachChecker for OfflineChecker {
        fn lookup(&self, _hash: &PasswordHash) -> Result<u64, BreachError> {
            Err(BreachError::Network("offline".into()))
        }
    }

    #[test]
    fn a_failed_breach_check_is_never_all_clear() {
        let entries = vec![entry("Fine", "Tr0ub4dour&3-xkcd-correct-horse", 0)];
        let mut report = analyze_at(&entries, 1_000);
        assert!(summarize(&report).all_clear(false));

        check_breaches(&mut report, &entries, &OfflineChecker);
        let summary = summarize(&report);
        assert_eq!(summary.unchecked, 1);
        assert!(!summary.all_clear(true));

        let clean = FakeChecker { hits: HashMap::new() };
        check_breaches(&mut report, &entries, &clean);
        assert!(summarize(&report).all_clear(true));

        // Going offline afterwards must not leave the old clean answer standing.
        check_breaches(&mut report, &entries, &OfflineChecker);
        assert!(!summarize(&report).all_clear(true));
    }

    // Reports each lookup, then waits to be told how it went.
    struct SlowChecker {
        asked: mpsc::Sender<()>,
        replies: mpsc::Receiver<Result<u64, BreachError>>,
    }

    impl BreachChecker for SlowChecker {
        fn lookup(&self, _hash: &PasswordHash) -> Result<u64, BreachError> {
            let _ = self.asked.send(());
            self.replies.recv().unwrap_or(Err(BreachError::Network("gone".into())))
        }
    }

    const A_WHILE: Duration = Duration::from_secs(10);

    fn wait_for(check: &BreachCheck) -> Result<BreachAnswers, String> {
        check.result.recv_timeout(A_WHILE).expect("the check should finish")
    }

    #[test]
    fn dropping_a_breach_check_stops_it() {
        let entries = vec![entry("A", "one", 0), entry("B", "two", 0), entry("C", "three", 0)];
        let (asked, lookups) = mpsc::channel();
        let (reply, replies) = mpsc::channel();
        let check = BreachCheck::start(&entries, SlowChecker { asked, replies });
        let waiting = Arc::clone(&check.waiting);
        lookups.recv_timeout(A_WHILE).expect("the first lookup should start");

        drop(check);
        assert!(lock_queue(&waiting).is_empty(), "the hashes should be gone at once");

        // The lookup already under way ends, and then so does the thread.
        reply.send(Ok(0)).unwrap();
        assert_eq!(lookups.recv_timeout(A_WHILE), Err(RecvTimeoutError::Disconnected));
    }

    #[test]
    fn a_breach_check_asks_once_per_password_and_answers_for_every_login() {
        let entries = vec![entry("A", "same", 0), entry("B", "other", 0), entry("C", "same", 0)];
        let (asked, lookups) = mpsc::channel();
        let (reply, replies) = mpsc::channel();
        for _ in 0..3 {
            reply.send(Ok(7)).unwrap();
        }
        let check = BreachCheck::start(&entries, SlowChecker { asked, replies });
        let answers = wait_for(&check).unwrap();
        assert_eq!(lookups.iter().count(), 2);
        assert_eq!(answers.len(), 3);
        assert!(answers.values().all(|&count| count == 7));
    }

    #[test]
    fn a_breach_check_with_no_answers_is_an_error() {
        let entries = vec![entry("A", "one", 0)];
        assert!(wait_for(&BreachCheck::start(&entries, OfflineChecker)).is_err());
        assert!(wait_for(&BreachCheck::start(&[], OfflineChecker)).unwrap().is_empty());
    }
}
