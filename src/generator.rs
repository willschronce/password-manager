
use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use zeroize::{Zeroize, Zeroizing};

const CHARACTERS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_~";

const LETTERS_END: usize = 52;
const DIGITS_END: usize = 62;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions { digits: true, symbols: true }
    }
}

pub fn generate_password(length: usize) -> Zeroizing<String> {
    generate_password_with(length, PasswordOptions::default())
}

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
