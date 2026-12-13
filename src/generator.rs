//! Making strong random passwords.
//!
//! A password picked by a computer from your OS's secure random generator is
//! far stronger than one a person makes up, because people follow patterns
//! (names, years, "!" at the end) and attackers know those patterns.

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use zeroize::{Zeroize, Zeroizing};

/// The characters a generated password can use: letters, digits and symbols.
/// (No space or quote marks, which some websites reject.) The three groups are
/// laid out in order so we can slice out each one below.
const CHARACTERS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_~";

/// Where each group sits inside `CHARACTERS`: 52 letters, then 10 digits, then
/// the symbols.
const LETTERS_END: usize = 52;
const DIGITS_END: usize = 62;

/// The shortest and longest passwords we'll make.
pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

/// Which kinds of character a generated password may contain. Letters are
/// always included; digits and symbols are up to you. Turning a group off is
/// handy for the odd website that won't accept symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordOptions {
    /// By default, use everything: letters, digits and symbols.
    fn default() -> Self {
        PasswordOptions { digits: true, symbols: true }
    }
}

/// Make a random password `length` characters long, using letters, digits and
/// symbols. The length is kept between `MIN_LENGTH` and `MAX_LENGTH`.
///
/// With about 75 possible characters, the default 20 characters gives roughly
/// 125 bits of randomness, far beyond what anyone can guess.
pub fn generate_password(length: usize) -> Zeroizing<String> {
    generate_password_with(length, PasswordOptions::default())
}

/// Make a random password, choosing which character groups to use.
///
/// We guarantee at least one character from each group you turned on, so the
/// result reliably mixes the kinds you asked for, then shuffle everything so
/// those guaranteed characters aren't stuck at the front.
pub fn generate_password_with(length: usize, opts: PasswordOptions) -> Zeroizing<String> {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);

    let letters = &CHARACTERS[..LETTERS_END];
    let digits = &CHARACTERS[LETTERS_END..DIGITS_END];
    let symbols = &CHARACTERS[DIGITS_END..];

    // Letters are always on; add the others if asked.
    let mut groups: Vec<&[u8]> = vec![letters];
    if opts.digits {
        groups.push(digits);
    }
    if opts.symbols {
        groups.push(symbols);
    }

    // The full alphabet is every enabled group joined together.
    let mut alphabet: Vec<u8> = Vec::new();
    for g in &groups {
        alphabet.extend_from_slice(g);
    }

    // Start with one guaranteed character from each group, then fill the rest
    // from the whole alphabet.
    let mut chars: Vec<u8> = Vec::with_capacity(length);
    for g in &groups {
        chars.push(g[rand_below(g.len())]);
    }
    while chars.len() < length {
        chars.push(alphabet[rand_below(alphabet.len())]);
    }

    // Fisher-Yates shuffle, so position doesn't leak which group a character
    // came from.
    for i in (1..chars.len()).rev() {
        let j = rand_below(i + 1);
        chars.swap(i, j);
    }

    let mut password = Zeroizing::new(String::with_capacity(chars.len()));
    for b in &chars {
        password.push(*b as char);
    }
    // Wipe the working buffer; the Zeroizing password is handed back.
    chars.zeroize();
    alphabet.zeroize();
    password
}

/// A uniform random number in `0..n`, with no bias.
///
/// A random byte is 0-255. We can't just use `byte % n`, because 256 rarely
/// divides evenly by `n`, so the first few values would come up slightly more
/// often. Instead we throw away bytes in the uneven leftover range at the top
/// and try again ("rejection sampling"). `n` here is always small (at most the
/// 75-character alphabet), so this stays well within one byte.
fn rand_below(n: usize) -> usize {
    debug_assert!(n > 0 && n <= 256);
    let limit = 256 - (256 % n);
    let mut byte = [0u8; 1];
    loop {
        OsRng.fill_bytes(&mut byte);
        let b = byte[0] as usize;
        if b < limit {
            return b % n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes_present(pw: &str) -> (bool, bool, bool) {
        (
            pw.chars().any(|c| c.is_ascii_alphabetic()),
            pw.chars().any(|c| c.is_ascii_digit()),
            pw.chars().any(|c| !c.is_ascii_alphanumeric()),
        )
    }

    #[test]
    fn default_uses_all_three_groups() {
        // Over a long password, every enabled group should appear.
        let pw = generate_password(60);
        let (letters, digits, symbols) = classes_present(&pw);
        assert!(letters && digits && symbols);
        assert_eq!(pw.chars().count(), 60);
    }

    #[test]
    fn letters_only_has_no_digits_or_symbols() {
        let opts = PasswordOptions { digits: false, symbols: false };
        let pw = generate_password_with(40, opts);
        let (letters, digits, symbols) = classes_present(&pw);
        assert!(letters);
        assert!(!digits);
        assert!(!symbols);
    }

    #[test]
    fn no_symbols_still_has_letters_and_digits() {
        let opts = PasswordOptions { digits: true, symbols: false };
        let pw = generate_password_with(40, opts);
        let (_, _, symbols) = classes_present(&pw);
        assert!(!symbols);
        // With one guaranteed digit, a 40-char password will contain a digit.
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn length_is_clamped() {
        assert_eq!(generate_password(2).chars().count(), MIN_LENGTH);
        assert_eq!(generate_password(9999).chars().count(), MAX_LENGTH);
    }
}
