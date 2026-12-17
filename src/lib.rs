//! Core of a self-hosted password vault: one encrypted file on disk that only
//! the master password (and, optionally, a hardware key) can open.
//!
//! Key derivation uses Argon2id (slow and memory-hard, to rate-limit guessing)
//! to produce a key-encryption key. That wraps a random vault key, so changing
//! the master password re-wraps one small key rather than re-encrypting every
//! entry. The vault key encrypts entries with XChaCha20-Poly1305, whose
//! authentication tag makes any tampering fail the unlock rather than return
//! altered data.
//!
//! Nothing secret is written to disk, not even a password hash; the only way to
//! verify the master password is to attempt an unlock. While unlocked, secrets
//! are zeroized once no longer needed, and the session auto-locks after five
//! idle minutes. All cryptographic primitives come from the RustCrypto crates.

pub mod browser;
pub mod clipboard;
mod error;
mod format;
mod generator;
mod hardware;
pub mod health;
pub mod import;
pub mod logo;
mod session;
pub mod sync;
pub mod totp;
mod vault;

pub use error::VaultError;
pub use format::KdfParams;
pub use generator::{PasswordOptions, generate_password, generate_password_with};
pub use hardware::{
    HARDWARE_KEY_SUPPORTED, HardwareKey, HardwareMethod, connect as connect_hardware_key,
    default_hardware_method,
};
pub use session::{DEFAULT_IDLE_TIMEOUT, Session};
pub use vault::{Entry, Vault};
