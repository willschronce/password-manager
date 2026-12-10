//! The FIDO2 hardware-key method (the key's "hmac-secret" feature).
//!
//! This talks to a security key through the operating system's own FIDO2
//! support, so on Windows it needs no driver changes and no administrator
//! rights. The real implementation (using the `authenticator` library) is
//! filled in next; this is a placeholder so the `fido2` feature compiles.

use zeroize::Zeroizing;

use super::{HardwareKey, HardwareMethod};
use crate::error::VaultError;

/// A FIDO2 security key.
pub struct Fido2Key {}

impl Fido2Key {
    /// Find a plugged-in FIDO2 key.
    pub fn find() -> Result<Fido2Key, VaultError> {
        Err(VaultError::HardwareKey(
            "FIDO2 support is still being built. Try again after the next update.".into(),
        ))
    }
}

impl HardwareKey for Fido2Key {
    fn method(&self) -> HardwareMethod {
        HardwareMethod::Fido2
    }

    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::HardwareKey("FIDO2 support is still being built.".into()))
    }

    fn respond(&self, _handle: &[u8], _challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        Err(VaultError::HardwareKey("FIDO2 support is still being built.".into()))
    }
}
