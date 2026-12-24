use zeroize::Zeroizing;

use crate::error::VaultError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareMethod {
    ChallengeResponse,
    Fido2,
}

pub trait HardwareKey {
    fn method(&self) -> HardwareMethod;

    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        Ok(Vec::new())
    }

    fn respond(&self, handle: &[u8], challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError>;
}

pub const HARDWARE_KEY_SUPPORTED: bool = cfg!(any(feature = "fido2", feature = "yubikey"));

pub fn default_hardware_method() -> HardwareMethod {
    if cfg!(feature = "yubikey") && !cfg!(feature = "fido2") {
        HardwareMethod::ChallengeResponse
    } else {
        HardwareMethod::Fido2
    }
}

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

// The older challenge-response method (HMAC-SHA1, YubiKey slot 2).

#[cfg(feature = "yubikey")]
mod challenge_response_key {
    use zeroize::Zeroizing;

    use super::{HardwareKey, HardwareMethod};
    use crate::error::VaultError;

    pub struct YubiKey {
        device: challenge_response::Device,
    }

    impl YubiKey {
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

            eprintln!("Touch your YubiKey if it's blinking...");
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

// The modern FIDO2 method (the key's "hmac-secret" feature).

#[cfg(feature = "fido2")]
mod fido2;
