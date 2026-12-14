//! Checking your saved passwords for problems: weak ones, reused ones, old
//! ones, and (if you choose) ones that have turned up in known data breaches.
//!
//! Everything here reads your already-unlocked entries; it never changes them.
//! The weak/reused/old checks happen entirely on your own machine - nothing
//! leaves. The breach check is the one exception, and it's off unless you ask
//! for it. Even then your password never leaves: see [`PwnedChecker`] for how
//! only the first five characters of a hash are sent.

use std::collections::HashMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use sha1::{Digest, Sha1};

use crate::vault::Entry;

/// Roughly 365 days, in seconds. A password older than this is flagged as
/// "old" - not wrong, just worth refreshing. We only flag logins whose age we
/// actually know (see [`Entry::updated_at`]).
pub const OLD_AFTER_SECS: u64 = 365 * 24 * 60 * 60;

/// How strong a single password looks, from the outside. This is a rough,
/// transparent guess based on length and variety - not a promise. A long
/// random password from the generator lands at `VeryStrong`.
///
/// The order matters: `VeryWeak < Weak < Fair < Strong < VeryStrong`, so you
/// can compare them (`strength <= Strength::Weak`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl Strength {
    /// A short word for showing in the app or on the command line.
    pub fn label(self) -> &'static str {
        match self {
            Strength::VeryWeak => "very weak",
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
            Strength::VeryStrong => "very strong",
        }
    }

    /// Whether we'd call this password weak enough to flag. Both `VeryWeak` and
    /// `Weak` count; `Fair` and up don't.
    pub fn is_weak(self) -> bool {
        self <= Strength::Weak
    }
}

/// Rate a password's strength from its length and the mix of character types.
///
/// The rubric is deliberately simple so it's easy to explain:
///
/// - one point for being at least 8, 12 and 16 characters (up to 3);
/// - one point for using at least 2, and at least 3, kinds of character
///   (lower case, upper case, digits, symbols - up to 2).
///
/// The total (0-5) maps straight onto the five strength levels. Anything
/// shorter than 8 characters is `VeryWeak` outright.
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

/// The health of one saved login, after checking it against the others.
///
/// This holds only facts we worked out, never the password itself, so it's
/// safe to print or show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryHealth {
    /// The login's name, so you know which one this is about.
    pub name: String,
    /// How strong its password looks.
    pub strength: Strength,
    /// `true` if the same password is used by another login too.
    pub reused: bool,
    /// How old the password is, in whole days - if we know. `None` means the
    /// login was saved before we started tracking this.
    pub age_days: Option<u64>,
    /// `true` if the password is older than [`OLD_AFTER_SECS`].
    pub old: bool,
    /// How many times this password has shown up in known breaches. `None`
    /// means we didn't check (the breach check is off by default); `Some(0)`
    /// means we checked and it's clean.
    pub breached: Option<u64>,
}

impl EntryHealth {
    /// `true` if this login has at least one thing worth your attention.
    pub fn has_issue(&self) -> bool {
        self.strength.is_weak()
            || self.reused
            || self.old
            || matches!(self.breached, Some(n) if n > 0)
    }
}

/// A summary across the whole vault: how many logins, and how many hit each
/// kind of problem. Handy for a one-line "2 weak, 1 reused" headline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HealthSummary {
    pub total: usize,
    pub weak: usize,
    pub reused: usize,
    pub old: usize,
    /// How many logins were checked against breaches and found in one.
    pub breached: usize,
}

/// Look over every login and work out the local (no-network) health facts:
/// strength, reuse, and age. The breach field is left as `None`; fill it in
/// afterwards with [`check_breaches`] if the user opted in.
///
/// `now` is "the current time in seconds since 1970", passed in so tests can
/// pin it. [`analyze`] fills it in with the real clock.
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

/// Like [`analyze_at`], but using the real current time.
pub fn analyze(entries: &[Entry]) -> Vec<EntryHealth> {
    analyze_at(entries, now_unix())
}

/// Roll a list of [`EntryHealth`] up into a few totals.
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
        if matches!(r.breached, Some(n) if n > 0) {
            s.breached += 1;
        }
    }
    s
}

/// Something that can tell us how many times a password has appeared in known
/// breaches. Real use goes through [`PwnedChecker`]; tests use a fake one so
/// they never touch the network.
pub trait BreachChecker {
    /// Returns how many times `password` has been seen in breaches (0 = never).
    fn times_seen(&self, password: &str) -> Result<u64, BreachError>;
}

/// Fill in the `breached` field of each login by asking `checker`. Only call
/// this when the user has turned the breach check on.
///
/// If a lookup fails (say the network is down), that one login's `breached`
/// stays `None` and we carry on, rather than stopping the whole report.
pub fn check_breaches(report: &mut [EntryHealth], entries: &[Entry], checker: &dyn BreachChecker) {
    // Map name -> password so we can look each one up. This lives only for the
    // length of this call.
    let by_name: HashMap<&str, &str> =
        entries.iter().map(|e| (e.name.as_str(), e.password.as_str())).collect();

    // Remember results per password so we don't ask twice for a reused one.
    let mut seen: HashMap<&str, u64> = HashMap::new();

    for r in report.iter_mut() {
        let Some(&password) = by_name.get(r.name.as_str()) else {
            continue;
        };
        if let Some(&count) = seen.get(password) {
            r.breached = Some(count);
            continue;
        }
        if let Ok(count) = checker.times_seen(password) {
            seen.insert(password, count);
            r.breached = Some(count);
        }
    }
}

/// What can go wrong during a breach lookup.
#[derive(Debug)]
pub enum BreachError {
    /// The request couldn't be made or completed (network, DNS, TLS, ...).
    Network(String),
    /// The service answered, but not in the shape we expected.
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

/// The real breach checker: Troy Hunt's "Have I Been Pwned" Pwned Passwords
/// service, used with k-anonymity so your password never leaves your machine.
///
/// How the privacy trick works:
///   1. We take the SHA-1 hash of your password (one-way: you can't get the
///      password back from it).
///   2. We send only the **first 5 characters** of that hash to the service.
///   3. The service sends back every hash suffix it knows that starts with
///      those 5 characters - hundreds of them - and how often each was seen.
///   4. We match the rest of the hash locally. The service never learns which
///      one was yours, or your password.
///
/// We also send `Add-Padding: true`, which asks the service to pad its answer
/// with decoys so even the size of the reply gives nothing away.
pub struct PwnedChecker;

/// The HIBP range endpoint. The 5-character hash prefix goes on the end.
const HIBP_RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

/// SHA-1 of `password`, as 40 upper-case hex characters. HIBP works in upper
/// case, so we match that.
fn sha1_hex_upper(password: &str) -> String {
    let digest = Sha1::digest(password.as_bytes());
    let mut out = String::with_capacity(40);
    for byte in digest {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// Given the full 40-character hash and the service's reply, work out how many
/// times this password was seen. The reply is many lines of `SUFFIX:COUNT`,
/// where `SUFFIX` is everything after the first 5 characters of a hash.
///
/// Pulled out as its own function so it can be tested without any network.
fn count_from_response(full_hash_upper: &str, body: &str) -> u64 {
    let suffix = &full_hash_upper[5..];
    for line in body.lines() {
        let line = line.trim();
        if let Some((hash_suffix, count)) = line.split_once(':')
            && hash_suffix.eq_ignore_ascii_case(suffix)
        {
            return count.trim().parse().unwrap_or(0);
        }
    }
    0
}

impl BreachChecker for PwnedChecker {
    fn times_seen(&self, password: &str) -> Result<u64, BreachError> {
        let hash = sha1_hex_upper(password);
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

        Ok(count_from_response(&hash, &body))
    }
}

/// The current time as seconds since 1970 (UTC), or 0 if the clock is somehow
/// before then.
fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        fn times_seen(&self, password: &str) -> Result<u64, BreachError> {
            Ok(self.hits.get(password).copied().unwrap_or(0))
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
        assert_eq!(sha1_hex_upper("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn parsing_the_range_reply_finds_the_match() {
        // Hash of "password"; prefix "5BAA6", suffix the remaining 35 chars.
        let full = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let suffix = &full[5..];
        let body = format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{suffix}:3730471\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:2\r\n"
        );
        assert_eq!(count_from_response(full, &body), 3_730_471);
    }

    #[test]
    fn parsing_the_range_reply_handles_no_match() {
        let full = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
        let body =
            "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:9\r\n";
        assert_eq!(count_from_response(full, body), 0);
    }
}
