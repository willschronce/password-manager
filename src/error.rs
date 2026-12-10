//! Everything that can go wrong when creating, saving or unlocking a vault.
//!
//! In Rust, a function that might fail returns a `Result`. A `Result` is
//! either `Ok(value)` when things worked, or `Err(error)` when they didn't.
//! This file defines our error type: one name for each kind of failure.

use std::fmt;

/// The different ways a vault operation can fail.
///
/// `#[derive(Debug)]` asks Rust to write the code that prints this type for
/// developers. None of these variants carry secrets, so printing them is safe.
#[derive(Debug)]
pub enum VaultError {
    /// The password was wrong, OR the file was edited or damaged.
    ///
    /// We deliberately don't say which. Telling an attacker "the password is
    /// wrong" versus "the file is damaged" would hand them extra information,
    /// and from the maths' point of view the two look identical anyway: the
    /// authentication tag simply didn't match.
    WrongPasswordOrDamaged,

    /// The file doesn't start with our magic bytes, so it isn't a vault file.
    NotAVaultFile,

    /// The file is a vault, but from a newer format version than this code knows.
    UnsupportedVersion(u16),

    /// The file ends before all the parts we expect are there.
    Truncated,

    /// The key-derivation settings in the file are outside safe limits.
    /// This stops a tampered file from asking for, say, 500 GB of memory.
    BadSettings,

    /// This vault was set up to need a hardware key, but none was given.
    HardwareKeyRequired,

    /// Talking to the hardware key failed. The text says what went wrong.
    HardwareKey(String),

    /// Reading or writing the file on disk failed (missing folder, no
    /// permission, disk full, and so on).
    Io(std::io::Error),

    /// Something inside the crypto or JSON libraries failed in a way that
    /// should never happen with valid input. The text says what.
    Internal(&'static str),
}

/// `Display` is the human-friendly message, the one you'd show to a user.
impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::WrongPasswordOrDamaged => write!(f, "wrong password or damaged file"),
            VaultError::NotAVaultFile => write!(f, "this is not a vault file"),
            VaultError::UnsupportedVersion(v) => {
                write!(f, "this vault uses format version {v}, which this app can't read yet")
            }
            VaultError::Truncated => write!(f, "the vault file is incomplete"),
            VaultError::BadSettings => write!(f, "the vault file has unsafe key settings"),
            VaultError::HardwareKeyRequired => {
                write!(f, "this vault needs its hardware key as well as the master password")
            }
            VaultError::HardwareKey(why) => write!(f, "hardware key problem: {why}"),
            VaultError::Io(e) => write!(f, "could not read or write the file: {e}"),
            VaultError::Internal(what) => write!(f, "internal error: {what}"),
        }
    }
}

/// This marks `VaultError` as a proper Rust error type, so it works with the
/// rest of Rust's error-handling tools.
impl std::error::Error for VaultError {}

/// This lets us use `?` on file operations: if reading or writing a file
/// fails, the `std::io::Error` is turned into `VaultError::Io` automatically.
impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e)
    }
}
