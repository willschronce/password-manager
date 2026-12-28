use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: usize,
    period: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TotpError {
    BadSecret,
    Unsupported(&'static str),
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TotpError::BadSecret => write!(
                f,
                "that doesn't look like a two-factor secret. Paste the key the \
                 website shows (letters and numbers), or the whole otpauth:// link."
            ),
            TotpError::Unsupported(what) => {
                write!(f, "this two-factor link can't be used here: {what}.")
            }
        }
    }
}

impl std::error::Error for TotpError {}

pub fn decode_secret(input: &str) -> Result<Totp, TotpError> {
    let input = input.trim();
    let scheme = input.split_once("://").map(|(scheme, _)| scheme.to_ascii_lowercase());
    match scheme.as_deref() {
        Some("otpauth") => parse_link(input),
        Some("steam") => Err(TotpError::Unsupported("Steam codes have their own format")),
        _ => Ok(Totp {
            secret: decode_base32(input)?,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        }),
    }
}

// Settings a link leaves out, or leaves empty, take the usual values. Any other
// value has to be understood, because ignoring it would give wrong codes.
fn parse_link(link: &str) -> Result<Totp, TotpError> {
    let (path, query) = link.split_once('?').ok_or(TotpError::BadSecret)?;
    let kind = path["otpauth://".len()..].split('/').next().unwrap_or_default();
    if !kind.eq_ignore_ascii_case("totp") {
        return Err(TotpError::Unsupported("its codes don't change with the time"));
    }
    let value = |name: &str| {
        query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .filter(|value| !value.is_empty())
    };

    if value("encoder").is_some_and(|encoder| encoder.eq_ignore_ascii_case("steam")) {
        return Err(TotpError::Unsupported("Steam codes have their own format"));
    }
    let algorithm = match value("algorithm") {
        None => Algorithm::Sha1,
        // Some sites write SHA-256 or HmacSHA256 instead of SHA256.
        Some(name) => match name.to_ascii_uppercase().replace('-', "").trim_start_matches("HMAC") {
            "SHA1" => Algorithm::Sha1,
            "SHA256" => Algorithm::Sha256,
            "SHA512" => Algorithm::Sha512,
            _ => return Err(TotpError::Unsupported("it needs a method other than SHA-1 or SHA-2")),
        },
    };
    let digits = match value("digits") {
        None => 6,
        Some(text) => text
            .parse()
            .ok()
            .filter(|digits| (6..=8).contains(digits))
            .ok_or(TotpError::Unsupported("its codes aren't 6 to 8 digits long"))?,
    };
    let period = match value("period") {
        None => 30,
        Some(text) => text
            .parse()
            .ok()
            .filter(|period| (1..=3600).contains(period))
            .ok_or(TotpError::Unsupported("its codes change at an unusual rate"))?,
    };
    let secret = decode_base32(value("secret").ok_or(TotpError::BadSecret)?)?;
    Ok(Totp { secret, algorithm, digits, period })
}

fn decode_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    // Websites often print the key in spaced groups ("abcd efgh ..."); strip
    // spaces and dashes and make it upper-case, which is what base32 expects.
    // Sized up front so it never moves and leaves a copy behind.
    let mut cleaned = Zeroizing::new(String::with_capacity(text.len()));
    cleaned.extend(
        text.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()),
    );
    let bytes = data_encoding::BASE32_NOPAD
        .decode(cleaned.trim_end_matches('=').as_bytes())
        .map_err(|_| TotpError::BadSecret)?;
    if bytes.is_empty() {
        return Err(TotpError::BadSecret);
    }
    Ok(Zeroizing::new(bytes))
}

impl Totp {
    // How many seconds each code is valid for.
    pub fn period(&self) -> u64 {
        self.period
    }
}

pub fn current_code(totp: &Totp) -> (String, u64) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    (code_at(totp, now), seconds_remaining(totp, now))
}

pub fn code_at(totp: &Totp, unix_time: u64) -> String {
    hotp(totp, unix_time / totp.period)
}

pub fn seconds_remaining(totp: &Totp, unix_time: u64) -> u64 {
    totp.period - (unix_time % totp.period)
}

fn hotp(totp: &Totp, counter: u64) -> String {
    const ANY_KEY: &str = "HMAC accepts any key length";
    let key = &totp.secret[..];
    let counter = counter.to_be_bytes();
    let digest = match totp.algorithm {
        Algorithm::Sha1 => {
            let mac = Hmac::<Sha1>::new_from_slice(key).expect(ANY_KEY);
            mac.chain_update(counter).finalize().into_bytes().to_vec()
        }
        Algorithm::Sha256 => {
            let mac = Hmac::<Sha256>::new_from_slice(key).expect(ANY_KEY);
            mac.chain_update(counter).finalize().into_bytes().to_vec()
        }
        Algorithm::Sha512 => {
            let mac = Hmac::<Sha512>::new_from_slice(key).expect(ANY_KEY);
            mac.chain_update(counter).finalize().into_bytes().to_vec()
        }
    };

    // Dynamic truncation: the last nibble chooses where to read 4 bytes from.
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let code = binary % 10u32.pow(totp.digits as u32);
    format!("{code:0width$}", width = totp.digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The shared secret from RFC 6238's test table: the ASCII string
    // "12345678901234567890", which is "GEZD..." in base32.
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn error(input: &str) -> Option<TotpError> {
        decode_secret(input).err()
    }

    fn link(settings: &str) -> Totp {
        let link = format!("otpauth://totp/Example:alice?secret={RFC_SECRET_BASE32}{settings}");
        decode_secret(&link).unwrap()
    }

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
        let totp = decode_secret(RFC_SECRET_BASE32).unwrap();
        for (time, expected) in cases {
            assert_eq!(code_at(&totp, time), expected, "code at t={time}");
        }
    }

    #[test]
    fn it_matches_the_rfc_6238_vectors_for_every_algorithm() {
        // The RFC's own 8-digit codes. SHA256 and SHA512 use the same digits
        // repeated to 32 and 64 bytes.
        let cases = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        let totp = |algorithm, length| Totp {
            secret: Zeroizing::new(RFC_SECRET.iter().copied().cycle().take(length).collect()),
            algorithm,
            digits: 8,
            period: 30,
        };
        for (time, sha1, sha256, sha512) in cases {
            assert_eq!(code_at(&totp(Algorithm::Sha1, 20), time), sha1, "SHA1 at t={time}");
            assert_eq!(code_at(&totp(Algorithm::Sha256, 32), time), sha256, "SHA256 at t={time}");
            assert_eq!(code_at(&totp(Algorithm::Sha512, 64), time), sha512, "SHA512 at t={time}");
        }
    }

    #[test]
    fn a_link_that_spells_out_the_usual_settings_is_accepted() {
        let totp = link("&algorithm=SHA1&digits=6&period=30&issuer=Example");
        assert_eq!(code_at(&totp, 59), "287082");
        let totp = link("&ALGORITHM=sha1&digits=&period=");
        assert_eq!(code_at(&totp, 59), "287082");
    }

    #[test]
    fn the_settings_in_a_link_are_used() {
        let totp = link("&algorithm=SHA256&digits=8&period=60");
        assert_eq!(totp.algorithm, Algorithm::Sha256);
        assert_eq!(code_at(&totp, 59).len(), 8);
        assert_eq!(code_at(&totp, 0), code_at(&totp, 59));
        assert_ne!(code_at(&totp, 59), code_at(&totp, 60));
        assert_eq!(seconds_remaining(&totp, 59), 1);

        assert_eq!(link("&algorithm=SHA-512").algorithm, Algorithm::Sha512);
        assert_eq!(link("&algorithm=HmacSHA256").algorithm, Algorithm::Sha256);
    }

    #[test]
    fn settings_it_cannot_follow_are_refused() {
        for input in [
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=1",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=5",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=nine",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=99999999999999999999",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&encoder=steam",
            "steam://GEZDGNBVGY3TQOJQ",
        ] {
            assert!(matches!(error(input), Some(TotpError::Unsupported(_))), "accepted {input}");
        }
    }

    #[test]
    fn spaces_dashes_and_lowercase_in_a_secret_are_ignored() {
        let messy = "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq";
        assert_eq!(&decode_secret(messy).unwrap().secret[..], RFC_SECRET);
    }

    #[test]
    fn an_otpauth_link_is_accepted() {
        let link = "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";
        assert_eq!(&decode_secret(link).unwrap().secret[..], RFC_SECRET);
    }

    #[test]
    fn nonsense_is_rejected() {
        for input in [
            "",
            "not valid base32 !!!",
            "otpauth://totp/x",
            "otpauth://totp/x?issuer=Example",
            "otpauth://totp/x?secret=",
        ] {
            assert_eq!(error(input), Some(TotpError::BadSecret), "accepted {input}");
        }
    }

    #[test]
    fn the_countdown_runs_from_30_down_to_1() {
        let totp = decode_secret(RFC_SECRET_BASE32).unwrap();
        assert_eq!(seconds_remaining(&totp, 0), 30);
        assert_eq!(seconds_remaining(&totp, 1), 29);
        assert_eq!(seconds_remaining(&totp, 29), 1);
        assert_eq!(seconds_remaining(&totp, 30), 30);
    }
}
