//! The vault file format: exactly which bytes go where.
//!
//! A file is just a long row of bytes (numbers from 0 to 255). To read it back
//! correctly, we have to agree on a fixed layout. Ours looks like this:
//!
//! ```text
//!  byte   size  what it is
//!  ----   ----  -------------------------------------------------------
//!    0      4   magic bytes "PWVT"  (says "this is a vault file")
//!    4      2   format version      (so future versions can upgrade it)
//!    6      2   flags               (on/off switches, e.g. "needs a hardware key")
//!    8     12   Argon2id settings   (algorithm, memory, iterations, lanes)
//!   20     16   salt                (random; makes each vault's key unique)
//!   36     24   wrap nonce          (random number used once, for the key wrap)
//!   60     48   wrapped vault key   (32-byte key + 16-byte tag, encrypted)
//!  108     24   data nonce          (fresh random number on every save)
//!  132    ...   encrypted entries   (the rest of the file, ending in a 16-byte tag)
//! ```
//!
//! Bytes 0 to 131 are the "header". None of it is secret: the salt and nonces
//! are allowed to be public. What matters is that nobody can *change* them
//! without being caught, and the encryption takes care of that (see vault.rs).
//!
//! Numbers are stored "little-endian", meaning the smallest byte comes first.
//! It doesn't matter which order we pick, as long as reading and writing agree.

use crate::error::VaultError;

/// The four letters every vault file starts with.
pub const MAGIC: &[u8; 4] = b"PWVT";

/// The current format version. Bump this if the layout ever changes.
/// (Version 2 added the flags field. No version 1 vaults were ever used for
/// real, so this code only reads version 2.)
pub const FORMAT_VERSION: u16 = 2;

/// Flag bit: this vault needs a hardware key (like a YubiKey) as well as the
/// master password. Flags are single bits, so up to 16 can share the field.
pub const FLAG_HARDWARE_KEY: u16 = 0b0000_0000_0000_0001;

/// All the flag bits this version of the code understands. If a file has any
/// other bit switched on, it was made by a newer version and we refuse it
/// rather than guess.
const KNOWN_FLAGS: u16 = FLAG_HARDWARE_KEY;

/// A code for "the key derivation is Argon2id". Storing it leaves room to
/// switch algorithms in a future version.
const ALGORITHM_ARGON2ID: u16 = 1;

// Sizes of each field, in bytes. Giving them names avoids "magic numbers"
// scattered through the code.
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24; // XChaCha20 uses a 24-byte nonce.
pub const KEY_LEN: usize = 32; // 32 bytes = 256-bit keys.
pub const TAG_LEN: usize = 16; // Poly1305 authentication tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN; // 48
const KDF_LEN: usize = 12;

// Where each field starts. Each one begins where the previous one ends.
const VERSION_AT: usize = 4;
const FLAGS_AT: usize = VERSION_AT + 2; // 6
const KDF_AT: usize = FLAGS_AT + 2; // 8
const SALT_AT: usize = KDF_AT + KDF_LEN; // 20
const WRAP_NONCE_AT: usize = SALT_AT + SALT_LEN; // 36
const WRAPPED_KEY_AT: usize = WRAP_NONCE_AT + NONCE_LEN; // 60
const DATA_NONCE_AT: usize = WRAPPED_KEY_AT + WRAPPED_KEY_LEN; // 108

/// Total size of the header. The encrypted entries start right after it.
pub const HEADER_LEN: usize = DATA_NONCE_AT + NONCE_LEN; // 132

/// The part of the header that the key wrap is tied to: magic, version,
/// flags, settings and salt (bytes 0 to 35). See `Vault::create` for why.
pub const KEY_WRAP_AAD_LEN: usize = WRAP_NONCE_AT; // 36

// Safety limits for settings read from a file. A file is untrusted input: if
// someone edited it to ask for 500 GB of memory, we refuse rather than let the
// app freeze or crash trying.
const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024; // 2 GiB
const MAX_ITERATIONS: u32 = 20;
const MAX_PARALLELISM: u32 = 16;

/// Settings for Argon2id, the function that turns a master password into a key.
///
/// Bigger numbers make each password guess slower and more memory-hungry,
/// which is exactly what we want against someone trying millions of guesses.
/// They're stored in the file header so you can raise them later.
///
/// `#[derive(...)]` asks Rust to write some standard code for us:
/// `Debug` (print it), `Clone`/`Copy` (duplicate it freely, it's tiny),
/// and `PartialEq`/`Eq` (compare two of them with `==`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// How much memory each unlock uses, in KiB (1024 KiB = 1 MiB).
    pub memory_kib: u32,
    /// How many passes Argon2id makes over that memory.
    pub iterations: u32,
    /// How many lanes it can run in parallel (roughly, CPU cores used).
    pub parallelism: u32,
}

impl KdfParams {
    /// Settings for real vaults: 256 MiB of memory, 3 passes, 4 lanes.
    ///
    /// OWASP's published minimum is 19 MiB / 2 passes / 1 lane, but that is
    /// sized for servers checking thousands of logins. A vault unlocks once
    /// per session, so it can afford far more. This is a suggested starting
    /// point: later we'll time it and tune it to take about half a second to
    /// one second on your PC.
    pub fn recommended() -> Self {
        KdfParams {
            memory_kib: 256 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }

    /// Light settings (8 MiB, 1 pass, 1 lane) so the tests run quickly.
    ///
    /// NEVER use these for a real vault: they make password guessing far too
    /// cheap. They exist only so `cargo test` finishes in a moment.
    pub fn fast_for_tests() -> Self {
        KdfParams {
            memory_kib: 8 * 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    /// Check the settings are within our safety limits.
    pub fn validate(&self) -> Result<(), VaultError> {
        let ok = self.memory_kib >= 8 * self.parallelism // Argon2's own minimum
            && self.memory_kib <= MAX_MEMORY_KIB
            && (1..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_PARALLELISM).contains(&self.parallelism);
        if ok { Ok(()) } else { Err(VaultError::BadSettings) }
    }
}

/// The header of a vault file, split into its named parts.
///
/// Fixed-size arrays like `[u8; 16]` mean "exactly 16 bytes", so the type
/// itself guarantees each field is the right length.
#[derive(Debug, Clone)]
pub struct Header {
    /// On/off switches. See `FLAG_HARDWARE_KEY`.
    pub flags: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
    pub data_nonce: [u8; NONCE_LEN],
}

impl Header {
    /// Lay the header out as bytes, in exactly the order shown at the top of
    /// this file.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[..VERSION_AT].copy_from_slice(MAGIC);
        out[VERSION_AT..FLAGS_AT].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[FLAGS_AT..KDF_AT].copy_from_slice(&self.flags.to_le_bytes());

        // The 12 bytes of settings: 2 + 4 + 4 + 2.
        out[8..10].copy_from_slice(&ALGORITHM_ARGON2ID.to_le_bytes());
        out[10..14].copy_from_slice(&self.kdf.memory_kib.to_le_bytes());
        out[14..18].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        // Parallelism is at most 16, so 2 bytes is plenty.
        out[18..20].copy_from_slice(&(self.kdf.parallelism as u16).to_le_bytes());

        out[SALT_AT..WRAP_NONCE_AT].copy_from_slice(&self.salt);
        out[WRAP_NONCE_AT..WRAPPED_KEY_AT].copy_from_slice(&self.wrap_nonce);
        out[WRAPPED_KEY_AT..DATA_NONCE_AT].copy_from_slice(&self.wrapped_key);
        out[DATA_NONCE_AT..HEADER_LEN].copy_from_slice(&self.data_nonce);
        out
    }

    /// Read a whole vault file and split it into the header and the encrypted
    /// entries that follow it.
    ///
    /// This only checks the *shape* of the file. Whether the password is right
    /// and whether anything was edited is checked later, during decryption.
    ///
    /// The `&[u8]` we hand back isn't a copy: it's a view into the same `file`
    /// we were given, starting where the header ends. Rust checks for us that
    /// the view can't outlive the file it points into.
    pub fn parse(file: &[u8]) -> Result<(Header, &[u8]), VaultError> {
        // Too short to even hold the magic bytes, version and flags?
        if file.len() < KDF_AT {
            return Err(VaultError::Truncated);
        }
        if &file[..VERSION_AT] != MAGIC {
            return Err(VaultError::NotAVaultFile);
        }
        let version = u16::from_le_bytes([file[4], file[5]]);
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        // The whole header, plus at least a tag's worth of encrypted data.
        if file.len() < HEADER_LEN + TAG_LEN {
            return Err(VaultError::Truncated);
        }

        let flags = u16::from_le_bytes([file[6], file[7]]);
        if flags & !KNOWN_FLAGS != 0 {
            // `!KNOWN_FLAGS` means "every bit we don't know". If any of those
            // is switched on, this file needs a newer version of the app.
            return Err(VaultError::UnsupportedVersion(version));
        }

        // Read the settings back out, in the same order we wrote them.
        let algorithm = u16::from_le_bytes([file[8], file[9]]);
        if algorithm != ALGORITHM_ARGON2ID {
            return Err(VaultError::BadSettings);
        }
        let kdf = KdfParams {
            memory_kib: u32::from_le_bytes(file[10..14].try_into().unwrap()),
            iterations: u32::from_le_bytes(file[14..18].try_into().unwrap()),
            parallelism: u16::from_le_bytes([file[18], file[19]]) as u32,
        };
        kdf.validate()?;

        // `try_into().unwrap()` turns a slice into a fixed-size array. It can't
        // fail here because we already checked the file is long enough.
        let header = Header {
            flags,
            kdf,
            salt: file[SALT_AT..WRAP_NONCE_AT].try_into().unwrap(),
            wrap_nonce: file[WRAP_NONCE_AT..WRAPPED_KEY_AT].try_into().unwrap(),
            wrapped_key: file[WRAPPED_KEY_AT..DATA_NONCE_AT].try_into().unwrap(),
            data_nonce: file[DATA_NONCE_AT..HEADER_LEN].try_into().unwrap(),
        };
        Ok((header, &file[HEADER_LEN..]))
    }
}
