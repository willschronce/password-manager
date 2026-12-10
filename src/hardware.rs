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
//! ## How the code is split
//!
//! - `HardwareKey` is a "trait": a list of abilities any hardware key must have.
//!   The vault code only talks to this trait, so it doesn't care which brand of
//!   key is plugged in. The tests use a pretend key that follows the same trait.
//! - `YubiKey` is the real thing. It's only compiled when you ask for it with
//!   `--features yubikey`, so the normal build needs no USB libraries at all.

use zeroize::Zeroizing;

use crate::error::VaultError;

/// Anything that can answer a challenge using a secret it keeps hidden.
///
/// `Zeroizing<Vec<u8>>` means "some bytes that get wiped from memory when
/// we're done with them", because the response is a secret too.
pub trait HardwareKey {
    /// Send `challenge` to the key and return its answer. The same challenge
    /// must always give the same answer from the same key.
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

/// Whether this build includes hardware key (YubiKey) support. It's only on
/// when compiled with `--features yubikey`. The apps use this to show or hide
/// the YubiKey option, so nobody ticks a box that can't work.
pub const HARDWARE_KEY_SUPPORTED: bool = cfg!(feature = "yubikey");

/// Find a hardware key to use, if this build supports one.
///
/// `Box<dyn HardwareKey>` means "some kind of hardware key; we'll find out
/// which at runtime". Without the `yubikey` feature, this explains how to get
/// a build that has it.
pub fn connect() -> Result<Box<dyn HardwareKey>, VaultError> {
    #[cfg(feature = "yubikey")]
    {
        Ok(Box::new(YubiKey::find()?))
    }
    #[cfg(not(feature = "yubikey"))]
    {
        Err(VaultError::HardwareKey(
            "this build doesn't include hardware key support. \
             Rebuild with: cargo build --release --features yubikey"
                .to_string(),
        ))
    }
}

/// A real YubiKey, using its "challenge-response" feature (HMAC-SHA1, slot 2).
///
/// This is the same method KeePassXC uses. Slot 2 has to be set up for
/// challenge-response first, for example with the free YubiKey Manager app.
///
/// NOTE: this part could not be tested where it was written, because no
/// YubiKey was plugged in there. Treat it as experimental.
#[cfg(feature = "yubikey")]
pub struct YubiKey {
    device: challenge_response::Device,
}

#[cfg(feature = "yubikey")]
impl YubiKey {
    /// Look for a plugged-in YubiKey.
    pub fn find() -> Result<YubiKey, VaultError> {
        let mut cr = challenge_response::ChallengeResponse::new().map_err(|e| {
            VaultError::HardwareKey(format!(
                "couldn't open the USB connection to the YubiKey ({e:?}). On Windows, \
                 the challenge-response interface usually needs a one-time driver change \
                 with Zadig; see the YubiKey section of the README."
            ))
        })?;
        let device = cr
            .find_device()
            .map_err(|_| VaultError::HardwareKey("no YubiKey found. Is it plugged in?".into()))?;
        Ok(YubiKey { device })
    }
}

#[cfg(feature = "yubikey")]
impl HardwareKey for YubiKey {
    fn respond(&self, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        use challenge_response::config::{Config, Mode, Slot};

        let mut cr = challenge_response::ChallengeResponse::new().map_err(|e| {
            VaultError::HardwareKey(format!(
                "couldn't open the USB connection to the YubiKey ({e:?}). On Windows, \
                 the challenge-response interface usually needs a one-time driver change \
                 with Zadig; see the YubiKey section of the README."
            ))
        })?;
        let config = Config::new_from(self.device.clone())
            .set_variable_size(true)
            .set_mode(Mode::Sha1)
            .set_slot(Slot::Slot2);

        println!("Touch your YubiKey if it's blinking...");
        let hmac = cr
            .challenge_response_hmac(challenge, config)
            .map_err(|e| VaultError::HardwareKey(format!("the YubiKey didn't answer: {e:?}")))?;
        Ok(Zeroizing::new(hmac.0.to_vec()))
    }
}
