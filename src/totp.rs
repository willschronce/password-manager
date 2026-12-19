
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

const STEP_SECONDS: u64 = 30;
const DIGITS: u32 = 6;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, PartialEq, Eq)]
pub enum TotpError {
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

pub fn current_code(secret: &[u8]) -> (String, u64) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    (code_at(secret, now), seconds_remaining(now))
}

pub fn code_at(secret: &[u8], unix_time: u64) -> String {
    hotp(secret, unix_time / STEP_SECONDS)
}

pub fn seconds_remaining(unix_time: u64) -> u64 {
    STEP_SECONDS - (unix_time % STEP_SECONDS)
}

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
