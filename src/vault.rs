use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// Argon2id: password -> key.
use argon2::{Algorithm, Argon2, Params, Version};
// XChaCha20-Poly1305: authenticated encryption.
// `OsRng` is your operating system's secure random number generator.
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
// Serde: turns entries into JSON text and back.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
// Zeroize: wipes secrets from memory. `Zeroizing<T>` is a wrapper that wipes
// whatever is inside it automatically when it goes out of use.
use zeroize::{Zeroize, Zeroizing};

use crate::backup;
use crate::error::VaultError;
use crate::format::{
    FLAG_FIDO2, FLAG_HARDWARE_KEY, Header, KEY_LEN, KEY_WRAP_AAD_LEN, KdfParams, NONCE_LEN,
    SALT_LEN, WRAPPED_KEY_LEN,
};
use crate::hardware::{HardwareKey, HardwareMethod};
use crate::location;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    #[serde(default)]
    pub totp_secret: String,
    #[serde(default)]
    pub updated_at: u64,
}

impl Entry {
    pub fn new(name: &str, username: &str, password: &str) -> Self {
        Entry {
            name: name.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            url: String::new(),
            notes: String::new(),
            totp_secret: String::new(),
            updated_at: 0,
        }
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password", &"<hidden>")
            .field("url", &self.url)
            .field("totp_secret", &if self.totp_secret.is_empty() { "<none>" } else { "<hidden>" })
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.name.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.url.zeroize();
        self.notes.zeroize();
        self.totp_secret.zeroize();
    }
}

pub struct Vault {
    flags: u16,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_key: [u8; WRAPPED_KEY_LEN],
    vault_key: Zeroizing<[u8; KEY_LEN]>,
    handle: Vec<u8>,
    entries: Vec<Entry>,
}

impl Vault {
    pub fn create(master_password: &str, kdf: KdfParams) -> Result<Vault, VaultError> {
        Vault::create_with_key(master_password, kdf, None)
    }

    pub fn create_with_key(
        master_password: &str,
        kdf: KdfParams,
        hardware_key: Option<&dyn HardwareKey>,
    ) -> Result<Vault, VaultError> {
        kdf.validate()?;

        // Step 1: a fresh random vault key, straight from the OS.
        let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(vault_key.as_mut());

        // If there's a hardware key, set it up now and note which method it
        // uses. `enroll` returns a handle (a FIDO2 credential id, or nothing)
        // that we store in the header so unlocking can find the key again.
        let (flags, handle) = match hardware_key {
            None => (0, Vec::new()),
            Some(key) => {
                let mut flags = FLAG_HARDWARE_KEY;
                if key.method() == HardwareMethod::Fido2 {
                    flags |= FLAG_FIDO2;
                }
                (flags, key.enroll()?)
            }
        };

        // Steps 1 to 3 for the salt and the wrapped key are shared with
        // "change master password", so they live in `wrap_vault_key` below.
        let (salt, wrap_nonce, wrapped_key) =
            wrap_vault_key(&vault_key, master_password, flags, &kdf, hardware_key, &handle)?;

        Ok(Vault {
            flags,
            kdf,
            salt,
            wrap_nonce,
            wrapped_key,
            vault_key,
            handle,
            entries: Vec::new(),
        })
    }

    pub fn unlock(file: &[u8], master_password: &str) -> Result<Vault, VaultError> {
        Vault::unlock_with_key(file, master_password, None)
    }

    pub fn needs_hardware_key(file: &[u8]) -> Result<bool, VaultError> {
        let (header, _) = Header::parse(file)?;
        Ok(header.flags & FLAG_HARDWARE_KEY != 0)
    }

    pub fn hardware_method(file: &[u8]) -> Result<Option<HardwareMethod>, VaultError> {
        let (header, _) = Header::parse(file)?;
        Ok(if header.flags & FLAG_HARDWARE_KEY == 0 {
            None
        } else if header.flags & FLAG_FIDO2 != 0 {
            Some(HardwareMethod::Fido2)
        } else {
            Some(HardwareMethod::ChallengeResponse)
        })
    }

    pub fn unlock_with_key(
        file: &[u8],
        master_password: &str,
        hardware_key: Option<&dyn HardwareKey>,
    ) -> Result<Vault, VaultError> {
        // Split the file into header + encrypted entries (checks the shape only).
        let (header, encrypted_entries) = Header::parse(file)?;

        // If the header says a hardware key is needed, ask it to answer the
        // challenge (we use the salt as the challenge), using the stored handle.
        let needs_key = header.flags & FLAG_HARDWARE_KEY != 0;
        let key_response = match (needs_key, hardware_key) {
            (false, _) => None,
            (true, None) => return Err(VaultError::HardwareKeyRequired),
            (true, Some(key)) => Some(key.respond(&header.handle, &header.salt)?),
        };

        // Master password (+ hardware key answer) -> key-encryption key,
        // using the salt and settings stored in the header.
        let kek = derive_key(
            master_password,
            &header.salt,
            &header.kdf,
            key_response.as_ref().map(|r| r.as_slice()),
        )?;

        // Try to unwrap the vault key. With the wrong password, `kek` is a
        // different key, so the tag check fails and we stop here.
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
        let unwrapped = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&header.wrap_nonce),
                    Payload { msg: &header.wrapped_key, aad: &file[..KEY_WRAP_AAD_LEN] },
                )
                .map_err(|_| VaultError::WrongPasswordOrDamaged)?,
        );
        let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
        vault_key.copy_from_slice(&unwrapped);

        // Decrypt the entries with the vault key. The whole header is the
        // associated data, so a change to ANY header byte is caught here too.
        let cipher = XChaCha20Poly1305::new(Key::from_slice(vault_key.as_ref()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&header.data_nonce),
                    Payload {
                        msg: encrypted_entries,
                        // The whole header (however long) is the associated
                        // data, so a change to ANY header byte is caught here.
                        aad: &file[..file.len() - encrypted_entries.len()],
                    },
                )
                .map_err(|_| VaultError::WrongPasswordOrDamaged)?,
        );

        // Turn the JSON text back into a list of entries.
        let entries: Vec<Entry> = serde_json::from_slice(&plaintext)
            .map_err(|_| VaultError::Internal("decrypted entries are not valid JSON"))?;

        Ok(Vault {
            flags: header.flags,
            kdf: header.kdf,
            salt: header.salt,
            wrap_nonce: header.wrap_nonce,
            wrapped_key: header.wrapped_key,
            vault_key,
            handle: header.handle,
            entries,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        let mut data_nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut data_nonce);

        let header = Header {
            flags: self.flags,
            kdf: self.kdf,
            salt: self.salt,
            wrap_nonce: self.wrap_nonce,
            wrapped_key: self.wrapped_key,
            data_nonce,
            handle: self.handle.clone(),
        };
        let header_bytes = header.to_bytes();

        // Entries -> JSON text. Wrapped in `Zeroizing` so the plain JSON is
        // wiped from memory as soon as we've encrypted it.
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.entries)
                .map_err(|_| VaultError::Internal("could not turn entries into JSON"))?,
        );

        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.vault_key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&data_nonce),
                Payload { msg: &plaintext, aad: &header_bytes },
            )
            .map_err(|_| VaultError::Internal("could not encrypt the entries"))?;

        // The file is simply: header, then encrypted entries.
        let mut file = Vec::with_capacity(header_bytes.len() + ciphertext.len());
        file.extend_from_slice(&header_bytes);
        file.extend_from_slice(&ciphertext);
        Ok(file)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), VaultError> {
        let bytes = self.to_bytes()?;

        backup::back_up(path, &backup::default_dir(), SystemTime::now())?;
        location::write_atomic(path, &bytes)?;
        Ok(())
    }

    pub fn open_file(path: &Path, master_password: &str) -> Result<Vault, VaultError> {
        let bytes = fs::read(path)?;
        Vault::unlock(&bytes, master_password)
    }

    pub fn add_entry(&mut self, mut entry: Entry) {
        self.remove_entry(&entry.name);
        entry.updated_at = now_unix();
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name))
    }

    pub fn remove_entry(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !e.name.eq_ignore_ascii_case(name));
        self.entries.len() != before
    }

    pub fn uses_hardware_key(&self) -> bool {
        self.flags & FLAG_HARDWARE_KEY != 0
    }

    pub fn hardware_method_used(&self) -> Option<HardwareMethod> {
        if self.flags & FLAG_HARDWARE_KEY == 0 {
            None
        } else if self.flags & FLAG_FIDO2 != 0 {
            Some(HardwareMethod::Fido2)
        } else {
            Some(HardwareMethod::ChallengeResponse)
        }
    }

    pub fn change_master_password(
        &mut self,
        new_master_password: &str,
        hardware_key: Option<&dyn HardwareKey>,
    ) -> Result<(), VaultError> {
        if self.uses_hardware_key() && hardware_key.is_none() {
            return Err(VaultError::HardwareKeyRequired);
        }
        let (salt, wrap_nonce, wrapped_key) = wrap_vault_key(
            &self.vault_key,
            new_master_password,
            self.flags,
            &self.kdf,
            hardware_key,
            &self.handle,
        )?;
        self.salt = salt;
        self.wrap_nonce = wrap_nonce;
        self.wrapped_key = wrapped_key;
        Ok(())
    }

    pub fn id(&self) -> String {
        id_from_salt(&self.salt)
    }

    pub fn id_of(file: &[u8]) -> Result<String, VaultError> {
        let (header, _) = Header::parse(file)?;
        Ok(id_from_salt(&header.salt))
    }

    pub fn count_entries_in(&self, file: &[u8]) -> Option<usize> {
        let (header, encrypted_entries) = Header::parse(file).ok()?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.vault_key.as_ref()));
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&header.data_nonce),
                    Payload {
                        msg: encrypted_entries,
                        aad: &file[..file.len() - encrypted_entries.len()],
                    },
                )
                .ok()?,
        );
        let entries: Vec<Entry> = serde_json::from_slice(&plaintext).ok()?;
        Some(entries.len())
    }

    pub fn lock(self) {
        drop(self);
    }
}

fn id_from_salt(salt: &[u8; SALT_LEN]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"pm vault id");
    hash.update(salt);
    hash.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

type WrappedParts = ([u8; SALT_LEN], [u8; NONCE_LEN], [u8; WRAPPED_KEY_LEN]);

fn wrap_vault_key(
    vault_key: &[u8; KEY_LEN],
    master_password: &str,
    flags: u16,
    kdf: &KdfParams,
    hardware_key: Option<&dyn HardwareKey>,
    handle: &[u8],
) -> Result<WrappedParts, VaultError> {
    // Fresh random salt and wrap nonce, straight from the OS.
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut wrap_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut wrap_nonce);

    // If there's a hardware key, get its answer to the challenge (the salt),
    // using the handle that was stored when the vault was created.
    let key_response = match hardware_key {
        Some(key) => Some(key.respond(handle, &salt)?),
        None => None,
    };

    // Master password (+ hardware key answer) -> key-encryption key.
    let kek = derive_key(master_password, &salt, kdf, key_response.as_ref().map(|r| r.as_slice()))?;

    // Wrap the vault key.
    //
    // The "associated data" (aad) is extra information that isn't encrypted
    // but IS protected: if it changes, unwrapping fails. We use the start of
    // the header (magic, version, flags, settings, salt), so the wrapped key is
    // tied to exactly this header. For example, nobody can flip the "needs a
    // hardware key" flag off without unlocking failing.
    let aad = key_wrap_aad(flags, kdf, &salt);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.as_ref()));
    let wrapped = cipher
        .encrypt(XNonce::from_slice(&wrap_nonce), Payload { msg: vault_key, aad: &aad })
        .map_err(|_| VaultError::Internal("could not wrap the vault key"))?;

    // The result is always 32 bytes of key + 16 bytes of tag = 48.
    let wrapped_key: [u8; WRAPPED_KEY_LEN] =
        wrapped.try_into().map_err(|_| VaultError::Internal("wrapped key has the wrong length"))?;

    Ok((salt, wrap_nonce, wrapped_key))
}

fn derive_key(
    master_password: &str,
    salt: &[u8; SALT_LEN],
    kdf: &KdfParams,
    hardware_secret: Option<&[u8]>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    // We always pass every setting explicitly instead of trusting defaults,
    // so the behaviour can't silently change if the library changes.
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
        .map_err(|_| VaultError::BadSettings)?;
    let argon2 = match hardware_secret {
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        Some(secret) => {
            Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
                .map_err(|_| VaultError::Internal("hardware key answer was the wrong size"))?
        }
    };

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_password.as_bytes(), salt, key.as_mut())
        .map_err(|_| VaultError::Internal("Argon2id failed"))?;
    Ok(key)
}

fn key_wrap_aad(flags: u16, kdf: &KdfParams, salt: &[u8; SALT_LEN]) -> [u8; KEY_WRAP_AAD_LEN] {
    // The nonces and wrapped key don't exist yet, so we fill them with zeros.
    // They come after byte 36, so they aren't part of what we return anyway.
    let partial = Header {
        flags,
        kdf: *kdf,
        salt: *salt,
        wrap_nonce: [0u8; NONCE_LEN],
        wrapped_key: [0u8; WRAPPED_KEY_LEN],
        data_nonce: [0u8; NONCE_LEN],
        handle: Vec::new(),
    };
    let mut aad = [0u8; KEY_WRAP_AAD_LEN];
    aad.copy_from_slice(&partial.to_bytes()[..KEY_WRAP_AAD_LEN]);
    aad
}
