//! Optional hardware key support (for example a YubiKey).
//!
//! ## The idea
//!
//! Normally your vault is protected by one thing you KNOW: the master password.
//! A hardware key adds one thing you HAVE: a small USB device with a secret
//! inside that never leaves it.
//!
//! When unlocking, we send the key a "challenge" (some bytes from the vault
//! file) and it answers with a "response" computed from its hidden secret. We
//! feed that response into Argon2id together with your master password. So to
//! open the vault, someone needs the file AND your password AND the physical
//! key. A stolen file plus a stolen (or phished) password is no longer enough.
//!
//! ## What it does NOT do
//!
//! It doesn't stop malware that's already running on your PC while the key is
//! plugged in and you unlock the vault. Nothing can fully stop that.
//!
//! ## Two methods
//!
//! There are two ways a YubiKey can do this, and a vault file records which one
//! it was made with:
//!
//! - **FIDO2** (the `fido2` feature): the modern method. It uses the key's
//!   "hmac-secret" feature through the operating system, so on Windows it needs
//!   no driver changes and no administrator rights. A vault made this way stores
//!   a small, non-secret "credential id" that identifies which key slot to ask.
//! - **Challenge-response** (the `yubikey` feature): the older method
//!   (HMAC-SHA1, slot 2). It still works, but on Windows it needs a one-time USB
//!   driver change with a tool called Zadig, so it's kept only as a fallback.
//!
//! ## How the code is split
//!
//! - `HardwareKey` is a "trait": a list of abilities any hardware key must have.
//!   The vault code only talks to this trait, so it doesn't care which method is
//!   in use. The tests use a pretend key that follows the same trait.
//! - `YubiKey` (challenge-response) and `Fido2Key` (FIDO2) are the real things.
//!   Each is only compiled when you ask for it with its feature flag, so the
//!   normal build needs no USB libraries at all.

use zeroize::Zeroizing;

use crate::error::VaultError;

/// Which method a hardware key uses. A vault file records this so unlocking
/// knows how to talk to the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareMethod {
    /// The older HMAC-SHA1 challenge-response method (YubiKey slot 2).
    ChallengeResponse,
    /// The modern FIDO2 "hmac-secret" method.
    Fido2,
}

/// Anything that can answer a challenge using a secret it keeps hidden.
///
/// `Zeroizing<Vec<u8>>` means "some bytes that get wiped from memory when
/// we're done with them", because the response is a secret too.
pub trait HardwareKey {
    /// Which method this key uses. Stored in the vault header so unlocking can
    /// pick the right key later.
    fn method(&self) -> HardwareMethod;

    /// Set the key up for a brand-new vault and return a small "handle" to store
    /// in the file. The handle is not secret. Challenge-response keys need none
    /// and return an empty handle; FIDO2 returns the credential id it created.
    /// Called once, when the vault is created.
    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        Ok(Vec::new())
    }

    /// Answer `challenge`, using the `handle` that `enroll` returned (empty for
    /// challenge-response). The same handle and challenge must always give the
    /// same answer from the same key.
    fn respond(&self, handle: &[u8], challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

/// Whether this build includes any hardware key support. It's on when compiled
/// with `--features fido2` or `--features yubikey`. The apps use this to show or
/// hide the hardware-key option, so nobody picks one that can't work.
pub const HARDWARE_KEY_SUPPORTED: bool = cfg!(any(feature = "fido2", feature = "yubikey"));

/// The method a NEW vault should use when the user asks for a hardware key.
///
/// FIDO2 is the recommended method, so we prefer it whenever possible. Only a
/// build that has the older `yubikey` method but not `fido2` falls back to
/// challenge-response. In a build with neither, this still reports FIDO2, so
/// asking for a hardware key points the user at the recommended
/// `--features fido2` rebuild rather than the fallback.
pub fn default_hardware_method() -> HardwareMethod {
    if cfg!(feature = "yubikey") && !cfg!(feature = "fido2") {
        HardwareMethod::ChallengeResponse
    } else {
        HardwareMethod::Fido2
    }
}

/// Connect to a hardware key that uses `method`, if this build supports it.
///
/// `Box<dyn HardwareKey>` means "some kind of hardware key; we find out which
/// at runtime". If the build doesn't include the method a vault needs, this
/// explains how to get a build that does.
pub fn connect(method: HardwareMethod) -> Result<Box<dyn HardwareKey>, VaultError> {
    match method {
        HardwareMethod::Fido2 => {
            #[cfg(feature = "fido2")]
            {
                Ok(Box::new(fido2::Fido2Key::find()?))
            }
            #[cfg(not(feature = "fido2"))]
            {
                Err(VaultError::HardwareKey(
                    "this build doesn't include FIDO2 support. \
                     Rebuild with: cargo build --release --features fido2"
                        .to_string(),
                ))
            }
        }
        HardwareMethod::ChallengeResponse => {
            #[cfg(feature = "yubikey")]
            {
                Ok(Box::new(challenge_response_key::YubiKey::find()?))
            }
            #[cfg(not(feature = "yubikey"))]
            {
                Err(VaultError::HardwareKey(
                    "this build doesn't include challenge-response support. \
                     Rebuild with: cargo build --release --features yubikey"
                        .to_string(),
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The older challenge-response method (HMAC-SHA1, YubiKey slot 2).
// ---------------------------------------------------------------------------

#[cfg(feature = "yubikey")]
mod challenge_response_key {
    use zeroize::Zeroizing;

    use super::{HardwareKey, HardwareMethod};
    use crate::error::VaultError;

    /// A real YubiKey, using its "challenge-response" feature (HMAC-SHA1,
    /// slot 2). This is the same method KeePassXC uses. Slot 2 has to be set up
    /// for challenge-response first, for example with the YubiKey Manager app.
    ///
    /// NOTE: this could not be tested where it was written, because no YubiKey
    /// was plugged in there. Treat it as experimental.
    pub struct YubiKey {
        device: challenge_response::Device,
    }

    impl YubiKey {
        /// Look for a plugged-in YubiKey.
        pub fn find() -> Result<YubiKey, VaultError> {
            let mut cr = challenge_response::ChallengeResponse::new()
                .map_err(|e| VaultError::HardwareKey(usb_error(e)))?;
            let device = cr.find_device().map_err(|_| {
                VaultError::HardwareKey("no YubiKey found. Is it plugged in?".into())
            })?;
            Ok(YubiKey { device })
        }
    }

    impl HardwareKey for YubiKey {
        fn method(&self) -> HardwareMethod {
            HardwareMethod::ChallengeResponse
        }

        fn respond(
            &self,
            _handle: &[u8],
            challenge: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            use challenge_response::config::{Config, Mode, Slot};

            let mut cr = challenge_response::ChallengeResponse::new()
                .map_err(|e| VaultError::HardwareKey(usb_error(e)))?;
            let config = Config::new_from(self.device.clone())
                .set_variable_size(true)
                .set_mode(Mode::Sha1)
                .set_slot(Slot::Slot2);

            println!("Touch your YubiKey if it's blinking...");
            let hmac = cr.challenge_response_hmac(challenge, config).map_err(|e| {
                VaultError::HardwareKey(format!("the YubiKey didn't answer: {e:?}"))
            })?;
            Ok(Zeroizing::new(hmac.0.to_vec()))
        }
    }

    fn usb_error(e: impl std::fmt::Debug) -> String {
        format!(
            "couldn't open the USB connection to the YubiKey ({e:?}). On Windows, \
             the challenge-response method usually needs a one-time driver change \
             with Zadig; the newer FIDO2 method (--features fido2) avoids that."
        )
    }
}

// ---------------------------------------------------------------------------
// The modern FIDO2 method (the key's "hmac-secret" feature).
// ---------------------------------------------------------------------------

#[cfg(feature = "fido2")]
mod fido2;
