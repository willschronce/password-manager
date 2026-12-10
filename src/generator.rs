//! Making strong random passwords.
//!
//! A password picked by a computer from your OS's secure random generator is
//! far stronger than one a person makes up, because people follow patterns
//! (names, years, "!" at the end) and attackers know those patterns.

use chacha20poly1305::aead::OsRng;
use chacha20poly1305::aead::rand_core::RngCore;
use zeroize::Zeroizing;

/// The characters a generated password can use: letters, digits and symbols.
/// (No space or quote marks, which some websites reject.)
const CHARACTERS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+-=?@^_~";

/// The shortest and longest passwords we'll make.
pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

/// Make a random password `length` characters long.
///
/// The length is kept between `MIN_LENGTH` and `MAX_LENGTH`.
/// With 77 possible characters, the default 20 characters gives about 125
/// bits of randomness, which is far beyond what anyone can guess.
pub fn generate_password(length: usize) -> Zeroizing<String> {
    let length = length.clamp(MIN_LENGTH, MAX_LENGTH);
    let mut password = Zeroizing::new(String::with_capacity(length));

    // A random byte is a number from 0 to 255. To turn it into one of our
    // 77 characters fairly, we can't just use `byte % 77`: 256 doesn't divide
    // evenly by 77, so the first few characters would come up slightly more
    // often. Instead we throw away bytes from the uneven leftover range at the
    // top and try again. This trick is called "rejection sampling".
    let n = CHARACTERS.len();
    let limit = 256 - (256 % n); // largest multiple of n that fits in a byte
    let mut byte = [0u8; 1];
    while password.len() < length {
        OsRng.fill_bytes(&mut byte);
        let b = byte[0] as usize;
        if b < limit {
            password.push(CHARACTERS[b % n] as char);
        }
    }
    password
}
