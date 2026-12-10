//! The FIDO2 hardware-key method (the key's "hmac-secret" feature).
//!
//! ## Why FIDO2
//!
//! This talks to a security key over USB using FIDO2, the modern standard that
//! replaced the YubiKey's older challenge-response method. Unlike that older
//! method, it needs no USB driver change (no Zadig) on Windows.
//!
//! ## How it protects the vault
//!
//! When you create a vault we ask the key to make a new credential with the
//! "hmac-secret" extension turned on. The key keeps a secret for that
//! credential that never leaves it, and hands us back a `credential_id`. That
//! id is not secret; we store it in the vault file as the "handle".
//!
//! To unlock, we send the key the handle and a 32-byte salt (derived from the
//! vault's own salt). The key computes `HMAC(its hidden secret, salt)` and
//! returns 32 bytes. We feed those bytes into Argon2id alongside your master
//! password. So opening the vault needs the file AND your password AND the
//! physical key.
//!
//! ## Consistency
//!
//! We always talk to the key without a PIN or user verification (a touch is
//! enough), both when enrolling and when unlocking. That matters because a key
//! derives a different hmac-secret answer depending on whether it verified the
//! user, so asking the same way every time keeps the answer stable.

use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::{
    Extension as GetExtension, GetAssertionArgsBuilder,
};
use ctap_hid_fido2::fidokey::make_credential::make_credential_params::{
    Extension as MakeExtension, MakeCredentialArgsBuilder,
};
use ctap_hid_fido2::{FidoKeyHid, FidoKeyHidFactory, LibCfg};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{HardwareKey, HardwareMethod};
use crate::error::VaultError;

/// A made-up "relying party" id. FIDO2 credentials are scoped to one of these,
/// so it must be the same every time or the key won't recognise its own
/// credential. It never leaves this machine.
const RP_ID: &str = "password-manager.local";

/// The challenge sent with each request. The hmac-secret answer depends on the
/// salt, not on this, so a fixed value is fine and keeps things deterministic.
const CLIENT_CHALLENGE: [u8; 32] = [0u8; 32];

/// A FIDO2 security key reached over USB.
pub struct Fido2Key {}

impl Fido2Key {
    /// Prepare to use a FIDO2 key. The key is opened per operation, so there's
    /// nothing to do here.
    pub fn find() -> Result<Fido2Key, VaultError> {
        Ok(Fido2Key {})
    }
}

/// Open the one plugged-in FIDO2 key, turning its errors into our own.
fn open_device() -> Result<FidoKeyHid, VaultError> {
    let cfg = LibCfg::init();
    FidoKeyHidFactory::create(&cfg).map_err(|e| {
        VaultError::HardwareKey(format!(
            "couldn't reach a FIDO2 security key ({e}). Make sure exactly one is plugged in. \
             On Windows, the app must be run as administrator to talk to a security key."
        ))
    })
}

impl HardwareKey for Fido2Key {
    fn method(&self) -> HardwareMethod {
        HardwareMethod::Fido2
    }

    /// Make a new credential with hmac-secret enabled and return its
    /// `credential_id` as the handle to store in the vault file.
    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        let device = open_device()?;

        let args = MakeCredentialArgsBuilder::new(RP_ID, &CLIENT_CHALLENGE)
            .without_pin_and_uv()
            .extensions(&[MakeExtension::HmacSecret(Some(true))])
            .build();

        println!("Touch your security key if it's blinking...");
        let attestation = device.make_credential_with_args(&args).map_err(|e| {
            VaultError::HardwareKey(format!(
                "the security key couldn't set up a credential ({e}). It must support FIDO2 \
                 with the hmac-secret feature (most modern keys, such as a YubiKey 5, do)."
            ))
        })?;

        let credential_id = attestation.credential_descriptor.id;
        if credential_id.is_empty() {
            return Err(VaultError::HardwareKey(
                "the security key didn't return a credential id".into(),
            ));
        }
        Ok(credential_id)
    }

    /// Ask the key for `HMAC(secret, salt)`, where `salt` is derived from
    /// `challenge` and `handle` is the credential id from `enroll`.
    fn respond(&self, handle: &[u8], challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if handle.is_empty() {
            return Err(VaultError::HardwareKey(
                "this vault has no FIDO2 credential id, so it can't use a FIDO2 key".into(),
            ));
        }

        let device = open_device()?;

        // The hmac-secret salt is exactly 32 bytes; our vault salt is 16, so we
        // hash it up to 32. The same salt always gives the same hash.
        let salt: [u8; 32] = Sha256::digest(challenge).into();

        let args = GetAssertionArgsBuilder::new(RP_ID, &CLIENT_CHALLENGE)
            .without_pin_and_uv()
            .credential_id(handle)
            .extensions(&[GetExtension::HmacSecret(Some(salt))])
            .build();

        println!("Touch your security key if it's blinking...");
        let assertions = device.get_assertion_with_args(&args).map_err(|e| {
            VaultError::HardwareKey(format!(
                "the security key couldn't answer ({e}). Make sure it's the same key the \
                 vault was created with."
            ))
        })?;

        // Find the hmac-secret answer in the assertion's extensions.
        let output = assertions
            .iter()
            .flat_map(|assertion| assertion.extensions.iter())
            .find_map(|extension| match extension {
                GetExtension::HmacSecret(Some(secret)) => Some(*secret),
                _ => None,
            })
            .ok_or_else(|| {
                VaultError::HardwareKey(
                    "the security key didn't return an hmac-secret answer. The vault may have \
                     been made with a different key."
                        .into(),
                )
            })?;

        Ok(Zeroizing::new(output.to_vec()))
    }
}
