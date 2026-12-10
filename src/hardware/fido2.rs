//! The FIDO2 hardware-key method (the key's "hmac-secret" feature).
//!
//! ## Why FIDO2
//!
//! This talks to a security key through the operating system's own FIDO2
//! support (the `authenticator` library, the same engine Firefox uses). On
//! Windows that means the built-in WebAuthn service, so it needs no driver
//! changes and no administrator rights, unlike the older challenge-response
//! method.
//!
//! ## How it protects the vault
//!
//! When you create a vault we ask the key to make a new credential with the
//! "hmac-secret" extension turned on. The key stores a secret for that
//! credential that never leaves it, and hands us back a `credential_id`. That
//! id is not secret; we save it in the vault file as the "handle".
//!
//! To unlock, we send the key the handle and a 32-byte salt (derived from the
//! vault's own salt). The key computes `HMAC(its hidden secret, salt)` and
//! returns 32 bytes. We feed those bytes into Argon2id alongside your master
//! password. So opening the vault needs the file AND your password AND the
//! physical key.
//!
//! ## A note on consistency
//!
//! A key can derive two different hmac-secret outputs: one when it verified the
//! user (a PIN or fingerprint) and one when it only checked a touch. They are
//! different secrets, so we must ask for the same kind every time or the
//! answer would change and the vault would not open. We always ask with user
//! verification "discouraged" (touch only), both when enrolling and when
//! unlocking, so the answer is stable.

use std::sync::mpsc::{RecvError, channel};
use std::thread;

use authenticator::authenticatorservice::{AuthenticatorService, RegisterArgs, SignArgs};
use authenticator::crypto::COSEAlgorithm;
use authenticator::ctap2::server::{
    AuthenticationExtensionsClientInputs, HMACGetSecretInput, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialUserEntity, RelyingParty,
    ResidentKeyRequirement, Transport, UserVerificationRequirement,
};
use authenticator::statecallback::StateCallback;
use authenticator::{StatusPinUv, StatusUpdate};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{HardwareKey, HardwareMethod};
use crate::error::VaultError;

/// How long to wait for the user to touch their key, in milliseconds.
const TOUCH_TIMEOUT_MS: u64 = 30_000;

/// A made-up "relying party" id. WebAuthn credentials are scoped to one of
/// these, so it must be the same string every time or the key won't recognise
/// its own credential. It never leaves this machine.
const RP_ID: &str = "password-manager.local";

/// A FIDO2 security key, reached through the operating system.
pub struct Fido2Key {}

impl Fido2Key {
    /// Prepare to use a FIDO2 key. The key itself is found later, when we
    /// actually talk to it, so there's nothing to look up here.
    pub fn find() -> Result<Fido2Key, VaultError> {
        Ok(Fido2Key {})
    }
}

impl HardwareKey for Fido2Key {
    fn method(&self) -> HardwareMethod {
        HardwareMethod::Fido2
    }

    /// Make a new credential with hmac-secret and return its `credential_id` as
    /// the handle to store in the vault file.
    fn enroll(&self) -> Result<Vec<u8>, VaultError> {
        let mut manager = new_service()?;

        let user = PublicKeyCredentialUserEntity {
            id: b"password-manager".to_vec(),
            name: Some("Password Manager".to_string()),
            display_name: None,
        };
        let args = RegisterArgs {
            client_data_hash: [0u8; 32],
            relying_party: RelyingParty { id: RP_ID.to_string(), name: None },
            origin: format!("https://{RP_ID}"),
            user,
            pub_cred_params: vec![
                PublicKeyCredentialParameters { alg: COSEAlgorithm::ES256 },
                PublicKeyCredentialParameters { alg: COSEAlgorithm::RS256 },
            ],
            exclude_list: vec![],
            user_verification_req: UserVerificationRequirement::Discouraged,
            resident_key_req: ResidentKeyRequirement::Discouraged,
            extensions: AuthenticationExtensionsClientInputs {
                hmac_create_secret: Some(true),
                ..Default::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        };

        let status_tx = spawn_status_thread();
        let (register_tx, register_rx) = channel();
        let callback = StateCallback::new(Box::new(move |rv| {
            let _ = register_tx.send(rv);
        }));

        manager
            .register(TOUCH_TIMEOUT_MS, args, status_tx, callback)
            .map_err(|e| VaultError::HardwareKey(touch_error(e)))?;

        let result = register_rx
            .recv()
            .map_err(|_| VaultError::HardwareKey("the security key didn't answer".into()))?
            .map_err(|e| VaultError::HardwareKey(register_error(e)))?;

        let credential_id =
            result.att_obj.auth_data.credential_data.map(|data| data.credential_id).ok_or_else(
                || {
                    VaultError::HardwareKey(
                        "the security key didn't return a credential id. It may not support \
                     the hmac-secret feature this uses."
                            .into(),
                    )
                },
            )?;

        Ok(credential_id)
    }

    /// Ask the key for `HMAC(secret, salt)`, where `salt` comes from `challenge`
    /// and `handle` is the credential id from `enroll`.
    fn respond(&self, handle: &[u8], challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if handle.is_empty() {
            return Err(VaultError::HardwareKey(
                "this vault has no FIDO2 credential id, so it can't use a FIDO2 key".into(),
            ));
        }

        let mut manager = new_service()?;

        // The hmac-secret salt is exactly 32 bytes; our vault salt is 16, so we
        // hash it up to 32. The same salt always gives the same hash.
        let salt1 = Sha256::digest(challenge);

        let allow_list = vec![PublicKeyCredentialDescriptor {
            id: handle.to_vec(),
            transports: vec![Transport::USB],
        }];
        let args = SignArgs {
            client_data_hash: [0u8; 32],
            origin: format!("https://{RP_ID}"),
            relying_party_id: RP_ID.to_string(),
            allow_list,
            user_verification_req: UserVerificationRequirement::Discouraged,
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs {
                hmac_get_secret: Some(HMACGetSecretInput { salt1: salt1.into(), salt2: None }),
                ..Default::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        };

        let status_tx = spawn_status_thread();
        let (sign_tx, sign_rx) = channel();
        let callback = StateCallback::new(Box::new(move |rv| {
            let _ = sign_tx.send(rv);
        }));

        manager
            .sign(TOUCH_TIMEOUT_MS, args, status_tx, callback)
            .map_err(|e| VaultError::HardwareKey(touch_error(e)))?;

        let result = sign_rx
            .recv()
            .map_err(|_| VaultError::HardwareKey("the security key didn't answer".into()))?
            .map_err(|e| VaultError::HardwareKey(sign_error(e)))?;

        let output =
            result.extensions.hmac_get_secret.map(|secret| secret.output1).ok_or_else(|| {
                VaultError::HardwareKey(
                    "the security key didn't return an hmac-secret answer. The vault may have \
                     been made with a different key."
                        .into(),
                )
            })?;

        Ok(Zeroizing::new(output.to_vec()))
    }
}

/// Build a fresh authenticator service with the USB/platform transports added.
fn new_service() -> Result<AuthenticatorService, VaultError> {
    let mut manager = AuthenticatorService::new()
        .map_err(|e| VaultError::HardwareKey(format!("couldn't start FIDO2 support: {e:?}")))?;
    manager.add_u2f_usb_hid_platform_transports();
    Ok(manager)
}

/// Spawn a background thread that reports progress from the key. It prints the
/// "touch your key" prompt and declines anything that would need a PIN, since
/// we only ever ask for a touch.
fn spawn_status_thread() -> std::sync::mpsc::Sender<StatusUpdate> {
    let (status_tx, status_rx) = channel::<StatusUpdate>();
    thread::spawn(move || {
        loop {
            match status_rx.recv() {
                Ok(StatusUpdate::SelectDeviceNotice) => {
                    println!("Touch the security key you want to use...");
                }
                Ok(StatusUpdate::PresenceRequired) => {
                    println!("Touch your security key if it's blinking...");
                }
                // We ask with user verification "discouraged", so a PIN should
                // never be requested. If one is, we can't supply it silently;
                // drop the sender so the operation ends with a clear error
                // rather than hanging.
                Ok(StatusUpdate::PinUvError(StatusPinUv::PinRequired(sender))) => {
                    drop(sender);
                }
                Ok(StatusUpdate::PinUvError(StatusPinUv::InvalidPin(sender, _))) => {
                    drop(sender);
                }
                Ok(_) => {}
                Err(RecvError) => return,
            }
        }
    });
    status_tx
}

fn touch_error(e: impl std::fmt::Debug) -> String {
    format!(
        "couldn't reach a FIDO2 security key ({e:?}). Make sure it's plugged in. \
         On Windows this uses the built-in WebAuthn support, so no driver setup is needed."
    )
}

fn register_error(e: impl std::fmt::Debug) -> String {
    format!(
        "the security key couldn't set up a credential ({e:?}). It must support FIDO2 \
         with the hmac-secret feature (most modern keys, such as YubiKey 5, do)."
    )
}

fn sign_error(e: impl std::fmt::Debug) -> String {
    format!(
        "the security key couldn't answer ({e:?}). Make sure it's the same key the vault \
         was created with."
    )
}
