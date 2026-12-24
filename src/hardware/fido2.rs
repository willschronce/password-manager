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

const RP_ID: &str = "password-manager.local";

const CLIENT_CHALLENGE: [u8; 32] = [0u8; 32];

pub struct Fido2Key {}

impl Fido2Key {
    pub fn find() -> Result<Fido2Key, VaultError> {
        Ok(Fido2Key {})
    }
}

fn open_device() -> Result<FidoKeyHid, VaultError> {
    let cfg = LibCfg::init().with_keep_alive_msg_to_stderr(true);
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

    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        let device = open_device()?;

        let args = MakeCredentialArgsBuilder::new(RP_ID, &CLIENT_CHALLENGE)
            .without_pin_and_uv()
            .extensions(&[MakeExtension::HmacSecret(Some(true))])
            .build();

        eprintln!("Touch your security key if it's blinking...");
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

        eprintln!("Touch your security key if it's blinking...");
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
                    "the security key didn't return an hmac-secret answer. It must support that \
                     feature, and be the key the vault was created with."
                        .into(),
                )
            })?;

        Ok(Zeroizing::new(output.to_vec()))
    }
}
