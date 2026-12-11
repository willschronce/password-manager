//! Two-factor codes (TOTP): the 6-digit numbers that apps like Google
//! Authenticator show and that rotate every 30 seconds.
//!
//! This follows the published standards so the codes match what websites
//! expect: RFC 4226 for the one-time-password maths and RFC 6238 for making it
//! time-based. The algorithm is HMAC-SHA1 over a counter, with "dynamic
//! truncation" picking 6 digits out of the result.
//!
//! A website gives you the shared secret either as a short block of letters and
//! numbers (base32) or inside an `otpauth://` link (for example, behind a QR
//! code). [`decode_secret`] accepts either and hands back the raw key bytes.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

/// How long each code is valid, in seconds (the standard value every site uses).
const STEP_SECONDS: u64 = 30;
/// How many digits each code has (also the standard).
const DIGITS: u32 = 6;

type HmacSha1 = Hmac<Sha1>;

/// Something went wrong reading the two-factor secret.
#[derive(Debug, PartialEq, Eq)]
pub enum TotpError {
    /// The text wasn't a valid base32 secret or `otpauth://` link.
    BadSecret,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TotpError::BadSecret => write!(
                f,
                "that doesn't look like a two-factor secret. Paste the key the \
                 website shows (letters and numbers), or the whole otpauth:// link."
            ),
        }
    }
}

impl std::error::Error for TotpError {}

/// Turn whatever the user pasted into the raw secret key.
///
/// Accepts a plain base32 key (with or without spaces and padding) or a full
/// `otpauth://totp/...?secret=...` link. The bytes are wrapped in `Zeroizing`
/// so they're wiped from memory when dropped.
pub fn decode_secret(input: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let raw = secret_field(input);
    // Websites often print the key in spaced groups ("abcd efgh ..."); strip
    // spaces and dashes and make it upper-case, which is what base32 expects.
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    if cleaned.is_empty() {
        return Err(TotpError::BadSecret);
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(cleaned.trim_end_matches('=').as_bytes())
        .map_err(|_| TotpError::BadSecret)?;
    if bytes.is_empty() {
        return Err(TotpError::BadSecret);
    }
    Ok(Zeroizing::new(bytes))
}

/// If the input is an `otpauth://` link, pull out its `secret=` value;
/// otherwise return the input unchanged.
fn secret_field(input: &str) -> &str {
    let trimmed = input.trim();
    if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        return trimmed;
    }
    let Some((_, query)) = trimmed.split_once('?') else {
        return trimmed;
    };
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("secret=").or_else(|| pair.strip_prefix("SECRET=")) {
            return value;
        }
    }
    trimmed
}

/// The current 6-digit code for a secret, right now.
///
/// Returns the code and how many seconds until it changes, so the app can show
/// a countdown.
pub fn current_code(secret: &[u8]) -> (String, u64) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    (code_at(secret, now), seconds_remaining(now))
}

/// The 6-digit code for a secret at a specific Unix time (seconds since 1970).
/// Splitting the time out like this is what lets the tests check known values.
pub fn code_at(secret: &[u8], unix_time: u64) -> String {
    hotp(secret, unix_time / STEP_SECONDS)
}

/// How many seconds are left before the current code rolls over.
pub fn seconds_remaining(unix_time: u64) -> u64 {
    STEP_SECONDS - (unix_time % STEP_SECONDS)
}

/// The core HOTP calculation (RFC 4226): HMAC-SHA1 of the counter, then pick
/// 6 digits out of the result using dynamic truncation.
fn hotp(secret: &[u8], counter: u64) -> String {
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC-SHA1 accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    // Dynamic truncation: the last nibble chooses where to read 4 bytes from.
    let offset = (digest[19] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let code = binary % 10u32.pow(DIGITS);
    format!("{code:0width$}", width = DIGITS as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The shared secret from RFC 6238's test table: the ASCII string
    // "12345678901234567890", which is "GEZD..." in base32.
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn it_matches_the_rfc_6238_test_vectors() {
        // (unix time, expected 6-digit code) straight from the RFC's appendix.
        let cases = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];
        for (time, expected) in cases {
            assert_eq!(code_at(RFC_SECRET, time), expected, "code at t={time}");
        }
    }

    #[test]
    fn a_decoded_base32_secret_produces_the_same_codes() {
        let secret = decode_secret(RFC_SECRET_BASE32).unwrap();
        assert_eq!(&secret[..], RFC_SECRET);
        assert_eq!(code_at(&secret, 59), "287082");
    }

    #[test]
    fn spaces_dashes_and_lowercase_in_a_secret_are_ignored() {
        let messy = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq";
        let secret = decode_secret(messy).unwrap();
        assert_eq!(&secret[..], RFC_SECRET);
    }

    #[test]
    fn an_otpauth_link_is_accepted() {
        let link = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";
        let secret = decode_secret(link).unwrap();
        assert_eq!(&secret[..], RFC_SECRET);
    }

    #[test]
    fn nonsense_is_rejected() {
        assert_eq!(decode_secret(""), Err(TotpError::BadSecret));
        assert_eq!(decode_secret("not valid base32 !!!"), Err(TotpError::BadSecret));
    }

    #[test]
    fn the_countdown_runs_from_30_down_to_1() {
        assert_eq!(seconds_remaining(0), 30);
        assert_eq!(seconds_remaining(1), 29);
        assert_eq!(seconds_remaining(29), 1);
        assert_eq!(seconds_remaining(30), 30);
    }
}
