//! # password-manager
//!
//! The core of a self-hosted password vault. All your passwords live in one
//! file on your computer, and that file is encrypted. Only your master
//! password (and, if you choose, a hardware key) can open it.
//!
//! ## How the code is organised
//!
//! A Rust project is split into "modules", which are just files that group
//! related code together. The main ones are:
//!
//! - `error.rs`     - the list of things that can go wrong, with friendly messages.
//! - `format.rs`    - the exact layout of the vault file, byte by byte.
//! - `vault.rs`     - creating, locking (saving) and unlocking a vault.
//! - `session.rs`   - auto-lock: an unlocked vault that locks itself when idle.
//! - `hardware.rs`  - optional hardware key (YubiKey) support.
//! - `generator.rs` - making strong random passwords.
//! - `totp.rs`      - two-factor codes: the 6-digit numbers that rotate every 30s.
//! - `health.rs`    - checking your saved passwords for weak, reused or old ones.
//! - `sync.rs`      - syncing the encrypted file between devices via your own server.
//! - `clipboard.rs` - copying a secret and clearing it again after a while.
//! - `logo.rs`      - the app logo, drawn in code for the window and tray icons.
//!
//! The command-line app you actually run lives in `src/main.rs` and uses this
//! library.
//!
//! ## The big idea, in plain words
//!
//! 1. Your master password goes through **Argon2id**, which turns it into a
//!    32-byte key. Argon2id is slow and memory-hungry on purpose, so someone
//!    who steals the file can only try a few password guesses per second.
//! 2. That key (the "key-encryption key") unlocks a second, random key: the
//!    **vault key**. This two-key setup means changing your master password
//!    later only re-locks one small key, not every entry.
//! 3. The vault key encrypts your entries with **XChaCha20-Poly1305**. That
//!    cipher also stamps the data with a "tag", so if anyone edits even one
//!    byte of the file, unlocking fails instead of giving back garbage.
//!
//! Nothing secret, not even a hash of your master password, is ever written to
//! disk. The only way to check a password is to try unlocking with it.
//!
//! While unlocked, secrets are wiped from memory as soon as they're no longer
//! needed (the `zeroize` crate), and the vault locks itself after 5 idle
//! minutes.
//!
//! We never write our own encryption. Every cryptographic building block comes
//! from well-known, reviewed libraries (the RustCrypto project). Our job is the
//! design, the file format and the tests.

// `mod` tells Rust "there is a module in a file with this name".
// `pub mod` also lets the apps use it as `password_manager::clipboard`.
pub mod browser;
pub mod clipboard;
mod error;
mod format;
mod generator;
mod hardware;
pub mod health;
pub mod logo;
mod session;
pub mod sync;
pub mod totp;
mod vault;

// `pub use` makes these names available to anyone using the library, so they
// can write `password_manager::Vault` instead of `password_manager::vault::Vault`.
pub use error::VaultError;
pub use format::KdfParams;
pub use generator::{PasswordOptions, generate_password, generate_password_with};
pub use hardware::{
    HARDWARE_KEY_SUPPORTED, HardwareKey, HardwareMethod, connect as connect_hardware_key,
    default_hardware_method,
};
pub use session::{DEFAULT_IDLE_TIMEOUT, Session};
pub use vault::{Entry, Vault};
