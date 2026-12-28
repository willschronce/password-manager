use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// Argon2id: password -> key.
use argon2::{Algorithm, Argon2, Block, Params, Version};
// XChaCha20-Poly1305: authenticated encryption.
// `OsRng` is your operating system's secure random number generator.
use chacha20poly1305::aead::rand_core::RngCore;
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
// Serde: turns entries into JSON text and back.
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
// Zeroize: wipes secrets from memory. `Zeroizing<T>` is a wrapper that wipes
// whatever is inside it automatically when it goes out of use.
use zeroize::{Zeroize, Zeroizing};

use crate::backup;
use crate::error::VaultError;
use crate::format::{
    FLAG_FIDO2, FLAG_HARDWARE_KEY, Header, KEY_LEN, KEY_WRAP_AAD_LEN, KdfParams, NONCE_LEN,
    SALT_LEN, VERSION_2, VERSION_AT, WRAPPED_KEY_LEN,
};
use crate::hardware::{HardwareKey, HardwareMethod};
use crate::location;
use crate::sync::SyncState;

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

pub struct Updated<T> {
    pub value: T,
    // The file had changed, and its version was loaded before the edit.
    pub reloaded: bool,
    // The save worked, but no copy of the file before it could be kept.
    pub backup_failed: Option<String>,
}

#[derive(Clone)]
pub struct Vault {
    flags: u16,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_key: [u8; WRAPPED_KEY_LEN],
    vault_key: Zeroizing<[u8; KEY_LEN]>,
    handle: Vec<u8>,
    entries: Vec<Entry>,
    // The header of the file this was read from or last saved as. Every save
    // draws a new nonce, so no two files share one. None if there is no file.
    on_disk: Option<Vec<u8>>,
    // What the file held, still encrypted, once take_entries has emptied this.
    taken: Option<Vec<u8>>,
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
            on_disk: None,
            taken: None,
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
        let aad: [u8; KEY_WRAP_AAD_LEN] = file[..KEY_WRAP_AAD_LEN].try_into().unwrap();
        let mut aad_v2 = aad;
        aad_v2[VERSION_AT..VERSION_AT + 2].copy_from_slice(&VERSION_2.to_le_bytes());
        let (vault_key, sealed_as_v2) = match unwrap_vault_key(&kek, &header, &aad) {
            Some(key) => (key, aad == aad_v2),
            // Versions 0.2.0 to 0.10.0 saved a version 2 vault with a version 3
            // header but left its key sealed as version 2.
            None => (
                unwrap_vault_key(&kek, &header, &aad_v2)
                    .ok_or(VaultError::WrongPasswordOrDamaged)?,
                true,
            ),
        };

        // Decrypt the entries with the vault key. The whole header is the
        // associated data, so a change to ANY header byte is caught here too.
        let plaintext = decrypt_entries(&vault_key, &header, file, encrypted_entries)
            .ok_or(VaultError::WrongPasswordOrDamaged)?;
        let entries = read_entries(&plaintext)?;

        // Saves always write version 3, so the key has to be sealed for it. The
        // salt stays, which keeps the vault's ID and its backups folder.
        let (wrap_nonce, wrapped_key) = if sealed_as_v2 {
            seal_vault_key(&kek, &vault_key, header.flags, &header.kdf, &header.salt)?
        } else {
            (header.wrap_nonce, header.wrapped_key)
        };

        Ok(Vault {
            flags: header.flags,
            kdf: header.kdf,
            salt: header.salt,
            wrap_nonce,
            wrapped_key,
            vault_key,
            handle: header.handle,
            entries,
            on_disk: Some(raw_header(file)?),
            taken: None,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        if self.taken.is_some() {
            return Err(VaultError::Internal("this copy was emptied, so it can't be saved"));
        }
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
        let mut plaintext = Zeroizing::new(Vec::<u8>::with_capacity(json_limit(&self.entries)));
        serde_json::to_writer(&mut *plaintext, &self.entries)
            .map_err(|_| VaultError::Internal("could not turn entries into JSON"))?;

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

    pub fn save_to_file(&mut self, path: &Path) -> Result<(), VaultError> {
        self.save_in(path, &backup::default_dir())
    }

    // With a chosen folder for the backups.
    pub fn save_in(&mut self, path: &Path, backups: &Path) -> Result<(), VaultError> {
        let bytes = self.to_bytes()?;
        let on_disk = raw_header(&bytes)?;

        let _lock = location::lock_vault(path)?;
        if self.changed_file(path)?.is_some() {
            return Err(VaultError::ChangedOnDisk);
        }
        // Used for a new master password, where the old file is the only way
        // back from a typing mistake. So no backup means no save.
        backup::back_up(path, backups, SystemTime::now())?;
        // Notes about a file that was here before this new one would let the
        // next sync upload this one over that one without asking.
        if self.on_disk.is_none()
            && let Ok(Some(notes)) = SyncState::load(path)
        {
            let notes = SyncState { url: notes.url, ..Default::default() };
            notes.save(path).map_err(|e| VaultError::Refused(e.to_string()))?;
        }
        location::write_atomic(path, &bytes)?;
        self.on_disk = Some(on_disk);
        Ok(())
    }

    pub fn update_file<T>(
        &mut self,
        path: &Path,
        edit: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<Updated<T>, VaultError> {
        self.update_in(path, &backup::default_dir(), edit)
    }

    pub fn update_in<T>(
        &mut self,
        path: &Path,
        backups: &Path,
        edit: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<Updated<T>, VaultError> {
        let _lock = location::lock_vault(path)?;
        // Work on a copy, so an error anywhere leaves this vault as it was.
        let mut next = self.clone();
        let reloaded = next.reload_in(path, backups)?;
        let value = edit(&mut next)?;

        let bytes = next.to_bytes()?;
        next.on_disk = Some(raw_header(&bytes)?);
        // Better to save without a backup than to lose what was just typed.
        let backup_failed =
            backup::back_up(path, backups, SystemTime::now()).err().map(|e| e.to_string());
        location::write_atomic(path, &bytes)?;
        *self = next;
        Ok(Updated { value, reloaded, backup_failed })
    }

    pub fn reload_if_changed(&mut self, path: &Path) -> Result<bool, VaultError> {
        self.reload_in(path, &backup::default_dir())
    }

    fn reload_in(&mut self, path: &Path, backups: &Path) -> Result<bool, VaultError> {
        let Some(file) = self.changed_file(path)? else {
            return Ok(false);
        };
        let (header, encrypted_entries) =
            Header::parse(&file).map_err(|_| VaultError::ChangedOnDisk)?;
        let plaintext = decrypt_entries(&self.vault_key, &header, &file, encrypted_entries)
            .ok_or(VaultError::ChangedOnDisk)?;
        let entries = read_entries(&plaintext)?;
        let on_disk = raw_header(&file)?;

        if let Some(known) = &self.on_disk {
            // Without a backup folder this fails, and the next save says so.
            let bytes = match &self.taken {
                Some(bytes) => bytes.clone(),
                None => self.to_bytes()?,
            };
            let _ = backup::keep_replaced(path, backups, known, &bytes, SystemTime::now());
        }

        // A new salt means the master password was changed elsewhere. With the
        // same salt this copy's sealed key is as good, and may be the repaired
        // one of a version 2 file.
        if header.salt != self.salt {
            self.flags = header.flags;
            self.kdf = header.kdf;
            self.salt = header.salt;
            self.wrap_nonce = header.wrap_nonce;
            self.wrapped_key = header.wrapped_key;
            self.handle = header.handle;
        }
        self.entries = entries;
        self.taken = None;
        self.on_disk = Some(on_disk);
        Ok(true)
    }

    // The file at `path` if it is not the one this vault knows, or None if it is.
    fn changed_file(&self, path: &Path) -> Result<Option<Vec<u8>>, VaultError> {
        match (fs::read(path), &self.on_disk) {
            (Ok(file), Some(known)) if file.starts_with(known) => Ok(None),
            (Ok(file), _) => Ok(Some(file)),
            (Err(e), None) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            (Err(e), Some(_)) if e.kind() == io::ErrorKind::NotFound => {
                Err(VaultError::ChangedOnDisk)
            }
            (Err(e), _) => Err(e.into()),
        }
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

    // For edits and renames. The date says how old the password is, so it only
    // moves when the password does.
    pub fn replace_entry(&mut self, old_name: &str, mut entry: Entry) {
        entry.updated_at = match self.find(old_name) {
            Some(old) if old.password == entry.password => old.updated_at,
            _ => now_unix(),
        };
        self.remove_entry(old_name);
        self.remove_entry(&entry.name);
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    // Leaves this without logins but able to follow the file. It keeps them
    // encrypted, because a reload backs up what the file held before.
    pub fn take_entries(&mut self) -> Result<Vec<Entry>, VaultError> {
        let bytes = self.to_bytes()?;
        self.taken = Some(bytes);
        Ok(std::mem::take(&mut self.entries))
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
        // A new vault key too. Otherwise the old password and any old copy of
        // the file would give the key to everything saved from now on.
        let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(vault_key.as_mut());
        let (salt, wrap_nonce, wrapped_key) = wrap_vault_key(
            &vault_key,
            new_master_password,
            self.flags,
            &self.kdf,
            hardware_key,
            &self.handle,
        )?;
        // Nothing below can fail: these four only work together.
        self.vault_key = vault_key;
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
        // Counts without building the entries, so no passwords are copied.
        let entries: Vec<IgnoredAny> = serde_json::from_slice(&self.decrypt(file)?).ok()?;
        Some(entries.len())
    }

    pub fn opens(&self, file: &[u8]) -> bool {
        self.decrypt(file).is_some()
    }

    // `opens` for a thread that has no business with the logins.
    pub fn key_check(&self) -> impl Fn(&[u8]) -> bool + Send + use<> {
        let vault_key = self.vault_key.clone();
        move |file| decrypt_file(&vault_key, file).is_some()
    }

    fn decrypt(&self, file: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        decrypt_file(&self.vault_key, file)
    }

    // Tied to the vault key, so a salt planted by another program gives it
    // nothing. It changes when the master password does.
    pub fn derive_token(&self, salt: &[u8]) -> Zeroizing<String> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(self.vault_key.as_ref())
            .expect("HMAC accepts any key length");
        mac.update(b"pm connector token v1");
        mac.update(salt);
        Zeroizing::new(data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes()))
    }

    pub fn check_file(file: &[u8]) -> Result<(), VaultError> {
        Header::parse(file).map(|_| ())
    }

    pub fn lock(self) {
        drop(self);
    }
}

fn raw_header(file: &[u8]) -> Result<Vec<u8>, VaultError> {
    let (_, encrypted_entries) = Header::parse(file)?;
    Ok(file[..file.len() - encrypted_entries.len()].to_vec())
}

fn decrypt_file(vault_key: &[u8; KEY_LEN], file: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (header, encrypted_entries) = Header::parse(file).ok()?;
    decrypt_entries(vault_key, &header, file, encrypted_entries)
}

// The whole header (however long) is the associated data, so a change to ANY
// header byte is caught here.
fn decrypt_entries(
    vault_key: &[u8; KEY_LEN],
    header: &Header,
    file: &[u8],
    encrypted_entries: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(vault_key));
    let aad = &file[..file.len() - encrypted_entries.len()];
    cipher
        .decrypt(XNonce::from_slice(&header.data_nonce), Payload { msg: encrypted_entries, aad })
        .ok()
        .map(Zeroizing::new)
}

// At least the length of the entries as JSON. A buffer that has to grow leaves
// an unwiped copy of the logins behind each time.
fn json_limit(entries: &[Entry]) -> usize {
    let one = |e: &Entry| {
        let text = [&e.name, &e.username, &e.password, &e.url, &e.notes, &e.totp_secret];
        // The longest escape, \u001f, takes 6 bytes for 1. The 200 is for the
        // field names, quotes and date.
        200 + 6 * text.iter().map(|t| t.len()).sum::<usize>()
    };
    2 + entries.iter().map(one).sum::<usize>()
}

fn read_entries(plaintext: &[u8]) -> Result<Vec<Entry>, VaultError> {
    serde_json::from_slice(plaintext)
        .map_err(|_| VaultError::Internal("decrypted entries are not valid JSON"))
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
    // Fresh random salt, straight from the OS.
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);

    // If there's a hardware key, get its answer to the challenge (the salt),
    // using the handle that was stored when the vault was created.
    let key_response = match hardware_key {
        Some(key) => Some(key.respond(handle, &salt)?),
        None => None,
    };

    // Master password (+ hardware key answer) -> key-encryption key.
    let kek = derive_key(master_password, &salt, kdf, key_response.as_ref().map(|r| r.as_slice()))?;

    let (wrap_nonce, wrapped_key) = seal_vault_key(&kek, vault_key, flags, kdf, &salt)?;
    Ok((salt, wrap_nonce, wrapped_key))
}

fn seal_vault_key(
    kek: &[u8; KEY_LEN],
    vault_key: &[u8; KEY_LEN],
    flags: u16,
    kdf: &KdfParams,
    salt: &[u8; SALT_LEN],
) -> Result<([u8; NONCE_LEN], [u8; WRAPPED_KEY_LEN]), VaultError> {
    let mut wrap_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut wrap_nonce);

    // The "associated data" (aad) is extra information that isn't encrypted
    // but IS protected: if it changes, unwrapping fails. We use the start of
    // the header (magic, version, flags, settings, salt), so the wrapped key is
    // tied to exactly this header. For example, nobody can flip the "needs a
    // hardware key" flag off without unlocking failing.
    let aad = key_wrap_aad(flags, kdf, salt);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let wrapped = cipher
        .encrypt(XNonce::from_slice(&wrap_nonce), Payload { msg: vault_key, aad: &aad })
        .map_err(|_| VaultError::Internal("could not wrap the vault key"))?;

    // The result is always 32 bytes of key + 16 bytes of tag = 48.
    let wrapped_key: [u8; WRAPPED_KEY_LEN] =
        wrapped.try_into().map_err(|_| VaultError::Internal("wrapped key has the wrong length"))?;

    Ok((wrap_nonce, wrapped_key))
}

fn unwrap_vault_key(
    kek: &[u8; KEY_LEN],
    header: &Header,
    aad: &[u8],
) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(kek));
    let unwrapped = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&header.wrap_nonce),
                Payload { msg: &header.wrapped_key, aad },
            )
            .ok()?,
    );
    let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
    vault_key.copy_from_slice(&unwrapped);
    Some(vault_key)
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
    // The last blocks give away the key, and argon2 only wipes its own copy of
    // them, so the working memory is ours to wipe.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let argon2 = match hardware_secret {
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        Some(secret) => {
            Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
                .map_err(|_| VaultError::Internal("hardware key answer was the wrong size"))?
        }
    };

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into_with_memory(
            master_password.as_bytes(),
            salt,
            key.as_mut(),
            memory.as_mut_slice(),
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const MASTER: &str = "a long master password";

    fn temp_folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pm-vault-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // A saved vault with one login, and the folder for its backups.
    fn saved_vault(root: &Path) -> (Vault, PathBuf, PathBuf) {
        let (path, backups) = (root.join("v.pmv"), root.join("backups"));
        let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
        vault.add_entry(Entry::new("Email", "me", "pw"));
        vault.save_in(&path, &backups).unwrap();
        (vault, path, backups)
    }

    fn add(name: &str) -> impl FnOnce(&mut Vault) -> Result<(), VaultError> {
        let entry = Entry::new(name, "me", "pw");
        |vault| {
            vault.add_entry(entry);
            Ok(())
        }
    }

    // Seals the entries behind a ready-made header, as every version has done.
    fn seal_file(mut header: Vec<u8>, vault_key: &[u8; KEY_LEN], json: &[u8]) -> Vec<u8> {
        let nonce: [u8; NONCE_LEN] = header[108..132].try_into().unwrap();
        let body = XChaCha20Poly1305::new(Key::from_slice(vault_key))
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: json, aad: &header })
            .unwrap();
        header.extend(body);
        header
    }

    // The 132-byte header v0.1.0 wrote, field by field, with the key sealed the
    // way it did: the first 36 bytes, version 2 included, as associated data.
    fn header_from_v0_1_0(kdf: &KdfParams, vault_key: &[u8; KEY_LEN]) -> Vec<u8> {
        let (salt, wrap_nonce, data_nonce) = ([5u8; 16], [6u8; 24], [7u8; 24]);
        let mut header = b"PWVT".to_vec();
        header.extend(2u16.to_le_bytes());
        header.extend(0u16.to_le_bytes());
        header.extend(1u16.to_le_bytes());
        header.extend(kdf.memory_kib.to_le_bytes());
        header.extend(kdf.iterations.to_le_bytes());
        header.extend((kdf.parallelism as u16).to_le_bytes());
        header.extend(salt);
        assert_eq!(header.len(), 36);

        let kek = derive_key(MASTER, &salt, kdf, None).unwrap();
        let wrapped = XChaCha20Poly1305::new(Key::from_slice(kek.as_ref()))
            .encrypt(XNonce::from_slice(&wrap_nonce), Payload { msg: vault_key, aad: &header })
            .unwrap();
        header.extend(wrap_nonce);
        header.extend(wrapped);
        header.extend(data_nonce);
        assert_eq!(header.len(), 132);
        header
    }

    const V0_1_0_ENTRIES: &[u8] =
        br#"[{"name":"Email","username":"me","password":"pw","url":"","notes":""}]"#;

    #[test]
    fn a_vault_from_v0_1_0_still_opens_after_it_is_saved() {
        let vault_key = [9u8; KEY_LEN];
        let header = header_from_v0_1_0(&KdfParams::fast_for_tests(), &vault_key);
        let file = seal_file(header, &vault_key, V0_1_0_ENTRIES);

        let opened = Vault::unlock(&file, MASTER).unwrap();
        assert_eq!(opened.find("Email").unwrap().password, "pw");
        assert_eq!(opened.id(), Vault::id_of(&file).unwrap());

        let saved = opened.to_bytes().unwrap();
        let again = Vault::unlock(&saved, MASTER).unwrap();
        assert_eq!(again.find("Email").unwrap().password, "pw");
        assert_eq!(again.id(), opened.id());
        assert!(Vault::unlock(&again.to_bytes().unwrap(), MASTER).is_ok());
    }

    #[test]
    fn a_v0_1_0_vault_broken_by_a_later_save_is_repaired() {
        // What v0.2.0 to v0.10.0 wrote: version 3 and a handle length, around
        // the key that v0.1.0 had sealed.
        let vault_key = [9u8; KEY_LEN];
        let mut header = header_from_v0_1_0(&KdfParams::fast_for_tests(), &vault_key);
        header[4..6].copy_from_slice(&3u16.to_le_bytes());
        header.extend(0u16.to_le_bytes());
        let file = seal_file(header, &vault_key, V0_1_0_ENTRIES);

        assert!(matches!(
            Vault::unlock(&file, "some other password"),
            Err(VaultError::WrongPasswordOrDamaged)
        ));
        let opened = Vault::unlock(&file, MASTER).unwrap();
        assert_eq!(opened.find("Email").unwrap().password, "pw");

        // The saved file no longer needs the second try.
        let saved = opened.to_bytes().unwrap();
        let (header, _) = Header::parse(&saved).unwrap();
        let kek = derive_key(MASTER, &header.salt, &header.kdf, None).unwrap();
        assert!(unwrap_vault_key(&kek, &header, &saved[..KEY_WRAP_AAD_LEN]).is_some());
    }

    #[test]
    fn a_stale_copy_never_overwrites_a_newer_save() {
        let root = temp_folder("stale");
        let (mut first, path, backups) = saved_vault(&root);
        let mut second = Vault::open_file(&path, MASTER).unwrap();
        second.add_entry(Entry::new("Bank", "me", "generated"));
        second.save_in(&path, &backups).unwrap();
        second.add_entry(Entry::new("Shop", "me", "pw"));
        second.save_in(&path, &backups).unwrap();
        let newest = fs::read(&path).unwrap();

        first.add_entry(Entry::new("Forum", "me", "pw"));
        assert!(matches!(first.save_in(&path, &backups), Err(VaultError::ChangedOnDisk)));
        assert_eq!(fs::read(&path).unwrap(), newest);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_vault_never_replaces_a_file_that_appeared_meanwhile() {
        let root = temp_folder("appeared");
        let (_, path, backups) = saved_vault(&root);
        let before = fs::read(&path).unwrap();

        let mut fresh = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
        assert!(matches!(fresh.save_in(&path, &backups), Err(VaultError::ChangedOnDisk)));
        assert_eq!(fs::read(&path).unwrap(), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_new_vault_never_replaces_the_old_one_on_the_server_unasked() {
        use crate::sync::{
            Force, ServerCopy, SyncError, SyncOutcome, VaultStore, fingerprint, sync,
        };
        struct Server(Vec<u8>);
        impl VaultStore for Server {
            fn get(&self) -> Result<Option<ServerCopy>, SyncError> {
                Ok(Some(ServerCopy { blob: self.0.clone(), version: 3, hash: None }))
            }
            fn put(&self, _: u64, _: &[u8]) -> Result<u64, SyncError> {
                panic!("uploaded over the old vault");
            }
        }

        let root = temp_folder("start-over");
        let (_, path, backups) = saved_vault(&root);
        let server = Server(fs::read(&path).unwrap());
        let url = "http://127.0.0.1:1".to_string();
        let notes = SyncState {
            url: url.clone(),
            last_synced_version: 3,
            last_synced_fingerprint: fingerprint(&server.0),
            synced_url: url.clone(),
            ..Default::default()
        };
        notes.save(&path).unwrap();

        fs::remove_file(&path).unwrap();
        let mut fresh = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
        fresh.save_in(&path, &backups).unwrap();
        let mut notes = SyncState::load(&path).unwrap().unwrap();
        assert_eq!(notes.url, url);
        let outcome = sync(&server, &path, &mut notes, Force::Auto).unwrap();
        assert_eq!(outcome, SyncOutcome::Conflict { server_version: 3 });
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_keeps_what_another_program_saved() {
        let root = temp_folder("merge");
        let (mut first, path, backups) = saved_vault(&root);
        let mut second = Vault::open_file(&path, MASTER).unwrap();
        assert!(!second.update_in(&path, &backups, add("Bank")).unwrap().reloaded);

        assert!(first.update_in(&path, &backups, add("Forum")).unwrap().reloaded);
        assert!(second.reload_if_changed(&path).unwrap());
        assert!(!second.reload_if_changed(&path).unwrap());

        let on_disk = Vault::open_file(&path, MASTER).unwrap();
        for vault in [&first, &second, &on_disk] {
            assert_eq!(vault.entries().len(), 3);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_login_dropped_by_an_older_copy_of_the_file_is_kept_in_a_backup() {
        let root = temp_folder("rollback");
        let (mut open, path, backups) = saved_vault(&root);
        let older = fs::read(&path).unwrap();
        open.update_in(&path, &backups, add("Bank")).unwrap();
        let count = || backup::list(&path, &backups).len();
        assert_eq!(count(), 1);

        // By something that keeps no backup of what it replaces.
        fs::write(&path, &older).unwrap();
        assert!(open.update_in(&path, &backups, add("Shop")).unwrap().reloaded);
        assert!(open.find("Bank").is_none());
        assert_eq!(count(), 3);
        let has_bank =
            |b: &backup::Backup| Vault::open_file(&b.path, MASTER).unwrap().find("Bank").is_some();
        assert!(backup::list(&path, &backups).iter().any(has_bank));

        // One that does needs no second copy.
        let mut other = Vault::open_file(&path, MASTER).unwrap();
        other.update_in(&path, &backups, add("Forum")).unwrap();
        assert_eq!(count(), 4);
        assert!(open.update_in(&path, &backups, add("Club")).unwrap().reloaded);
        assert_eq!(count(), 5);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn programs_saving_at_the_same_time_lose_nothing() {
        let root = temp_folder("race");
        let (first, path, backups) = saved_vault(&root);
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let (path, backups, mut vault) = (&path, &backups, first.clone());
                scope.spawn(move || {
                    for i in 0..5 {
                        vault.update_in(path, backups, add(&format!("{thread}-{i}"))).unwrap();
                    }
                });
            }
        });
        assert_eq!(Vault::open_file(&path, MASTER).unwrap().entries().len(), 21);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_window_left_open_cannot_undo_a_password_change() {
        let root = temp_folder("rotated");
        let (mut open, path, backups) = saved_vault(&root);
        let mut other = Vault::open_file(&path, MASTER).unwrap();
        other.change_master_password("a new master password", None).unwrap();
        other.save_in(&path, &backups).unwrap();
        let changed = fs::read(&path).unwrap();
        assert!(other.opens(&changed) && !open.opens(&changed));

        let result = open.update_in(&path, &backups, add("Bank"));
        assert!(matches!(result, Err(VaultError::ChangedOnDisk)));
        assert!(matches!(open.reload_if_changed(&path), Err(VaultError::ChangedOnDisk)));
        assert!(matches!(open.save_in(&path, &backups), Err(VaultError::ChangedOnDisk)));
        assert_eq!(fs::read(&path).unwrap(), changed);
        assert_eq!(open.entries().len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_keeps_a_password_change_made_by_an_older_version() {
        // Versions up to 0.10.0 kept the vault key, so this window can still
        // read the file but has to take over the new salt and sealed key.
        let root = temp_folder("old-change");
        let (mut open, path, backups) = saved_vault(&root);
        let mut other = Vault::open_file(&path, MASTER).unwrap();
        (other.salt, other.wrap_nonce, other.wrapped_key) =
            wrap_vault_key(&other.vault_key, "a new master password", 0, &other.kdf, None, &[])
                .unwrap();
        other.save_in(&path, &backups).unwrap();

        assert!(open.update_in(&path, &backups, add("Bank")).unwrap().reloaded);
        assert!(Vault::open_file(&path, MASTER).is_err());
        let on_disk = Vault::open_file(&path, "a new master password").unwrap();
        assert_eq!(on_disk.entries().len(), 2);

        // The key is what counts, not the ID, so both backups are found.
        let found = backup::opened_by(&open, &path, &backups);
        assert_eq!(found.len(), 2);
        assert_ne!(found[0].vault_id, found[1].vault_id);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_emptied_copy_backs_up_the_logins_and_is_never_saved() {
        let root = temp_folder("emptied");
        let (mut vault, path, backups) = saved_vault(&root);
        let first = fs::read(&path).unwrap();
        vault.update_in(&path, &backups, add("Bank")).unwrap();
        let newest = vault.clone();
        assert_eq!(vault.take_entries().unwrap().len(), 2);
        assert!(vault.entries().is_empty());
        assert!(vault.to_bytes().is_err());
        assert!(vault.update_in(&path, &backups, add("Shop")).is_err());
        assert_eq!(newest.count_entries_in(&fs::read(&path).unwrap()), Some(2));

        // A synced folder puts an old file back.
        fs::write(&path, &first).unwrap();
        assert!(vault.reload_in(&path, &backups).unwrap());
        assert_eq!(vault.entries().len(), 1);
        assert!(vault.to_bytes().is_ok());
        let kept = &backup::list(&path, &backups)[0];
        assert_eq!(newest.count_entries_in(&fs::read(&kept.path).unwrap()), Some(2));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_that_fails_changes_nothing_in_memory_or_on_disk() {
        let root = temp_folder("failed");
        let (mut first, path, backups) = saved_vault(&root);
        let mut second = Vault::open_file(&path, MASTER).unwrap();
        second.update_in(&path, &backups, add("Bank")).unwrap();
        let before = fs::read(&path).unwrap();

        let refused = first.update_in(&path, &backups, |vault| {
            assert!(vault.find("Bank").is_some());
            vault.remove_entry("Email");
            Err::<(), _>(VaultError::Refused("no".into()))
        });
        assert_eq!(refused.err().unwrap().to_string(), "no");

        // A folder where the temporary file goes makes the write fail.
        fs::create_dir_all(root.join("v.pmv.tmp").join("in the way")).unwrap();
        assert!(first.update_in(&path, &backups, add("Forum")).is_err());
        fs::remove_dir_all(root.join("v.pmv.tmp")).unwrap();

        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(first.entries().len(), 1);
        assert!(first.find("Email").is_some());
        // It still knows it is behind, so the next update catches up.
        assert!(first.update_in(&path, &backups, add("Forum")).unwrap().reloaded);
        assert_eq!(first.entries().len(), 3);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_update_goes_through_when_backups_cannot_be_written() {
        let root = temp_folder("no-backups");
        let (mut vault, path, _) = saved_vault(&root);
        let blocked = root.join("blocked");
        fs::write(&blocked, "a file where the folder should go").unwrap();

        let updated = vault.update_in(&path, &blocked, add("Bank")).unwrap();
        let why = updated.backup_failed.unwrap();
        assert!(why.contains(&blocked.display().to_string()), "got: {why}");
        let saved = fs::read(&path).unwrap();
        assert_eq!(vault.count_entries_in(&saved), Some(2));

        let mut changed = vault.clone();
        changed.change_master_password("a new master password", None).unwrap();
        let why = changed.save_in(&path, &blocked).unwrap_err().to_string();
        assert!(why.contains(&blocked.display().to_string()), "got: {why}");
        assert_eq!(fs::read(&path).unwrap(), saved);

        let updated = vault.update_in(&path, &root.join("backups"), add("Shop")).unwrap();
        assert_eq!(updated.backup_failed, None);
        assert!(Vault::open_file(&path, MASTER).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_missing_or_damaged_file_stops_a_save() {
        let root = temp_folder("missing");
        let (mut vault, path, backups) = saved_vault(&root);
        fs::write(&path, "junk").unwrap();
        let result = vault.update_in(&path, &backups, add("Bank"));
        assert!(matches!(result, Err(VaultError::ChangedOnDisk)));
        assert_eq!(fs::read(&path).unwrap(), b"junk");

        fs::remove_file(&path).unwrap();
        let result = vault.update_in(&path, &backups, add("Bank"));
        assert!(matches!(result, Err(VaultError::ChangedOnDisk)));
        assert!(!path.exists());
        assert_eq!(vault.entries().len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_repaired_v0_1_0_key_survives_a_save_by_an_older_version() {
        let root = temp_folder("v2-reload");
        let (path, backups) = (root.join("v.pmv"), root.join("backups"));
        let vault_key = [9u8; KEY_LEN];
        let mut header = header_from_v0_1_0(&KdfParams::fast_for_tests(), &vault_key);
        fs::write(&path, seal_file(header.clone(), &vault_key, V0_1_0_ENTRIES)).unwrap();
        let mut vault = Vault::open_file(&path, MASTER).unwrap();

        header[4..6].copy_from_slice(&3u16.to_le_bytes());
        header[108..132].copy_from_slice(&[8u8; NONCE_LEN]);
        header.extend(0u16.to_le_bytes());
        fs::write(&path, seal_file(header, &vault_key, V0_1_0_ENTRIES)).unwrap();

        assert!(vault.update_in(&path, &backups, add("Bank")).unwrap().reloaded);
        let saved = fs::read(&path).unwrap();
        let (header, _) = Header::parse(&saved).unwrap();
        let kek = derive_key(MASTER, &header.salt, &header.kdf, None).unwrap();
        assert!(unwrap_vault_key(&kek, &header, &saved[..KEY_WRAP_AAD_LEN]).is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_a_new_password_moves_the_date() {
        let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
        vault.add_entry(Entry::new("Email", "me", "pw"));
        vault.add_entry(Entry::new("Bank", "me", "pw"));
        vault.entries[0].updated_at = 1_000;

        let mut entry = vault.find("Email").unwrap().clone();
        entry.name = "Mail".into();
        entry.notes = "renamed, with a note".into();
        entry.updated_at = 5;
        vault.replace_entry("EMAIL", entry);
        assert!(vault.find("Email").is_none());
        assert_eq!(vault.find("Mail").unwrap().updated_at, 1_000);
        assert_eq!(vault.find("Mail").unwrap().notes, "renamed, with a note");

        let mut entry = vault.find("Mail").unwrap().clone();
        entry.password = "a new one".into();
        vault.replace_entry("Mail", entry);
        assert!(vault.find("Mail").unwrap().updated_at > 1_000);

        // Names stay unique, and an entry deleted meanwhile is added back.
        vault.replace_entry("Mail", Entry::new("bank", "me", "pw"));
        assert_eq!(vault.entries().len(), 1);
        vault.replace_entry("gone", Entry::new("Shop", "me", "pw"));
        assert!(vault.find("Shop").unwrap().updated_at > 1_000);
    }

    #[test]
    fn the_save_buffer_never_has_to_grow() {
        let worst = "\u{1f}".repeat(50);
        let mut entry = Entry::new(&worst, &worst, &worst);
        (entry.url, entry.notes, entry.totp_secret) = (worst.clone(), worst.clone(), worst);
        entry.updated_at = u64::MAX;
        for entries in [vec![], vec![Entry::new("", "", "")], vec![entry.clone(), entry]] {
            assert!(serde_json::to_vec(&entries).unwrap().len() <= json_limit(&entries));
        }
    }

    #[test]
    fn a_token_depends_on_the_vault_key_and_the_salt() {
        let mut vault = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap();
        vault.vault_key = Zeroizing::new([9u8; KEY_LEN]);
        // Worked out with Python's hmac module.
        assert_eq!(
            *vault.derive_token(b"salt"),
            "229342844b1ee5b38c8fa73866a42a3d854ecb787ac9ed028924867a37d3586f"
        );
        assert_ne!(*vault.derive_token(b"salt"), *vault.derive_token(b"other"));
        let before = vault.derive_token(b"salt");
        vault.change_master_password("a new master password", None).unwrap();
        assert_ne!(*before, *vault.derive_token(b"salt"));
    }

    #[test]
    fn check_file_accepts_vaults_and_nothing_else() {
        let file = Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap().to_bytes().unwrap();
        assert!(Vault::check_file(&file).is_ok());
        assert!(matches!(Vault::check_file(&file[..100]), Err(VaultError::Truncated)));
        assert!(matches!(Vault::check_file(b"<html>oops</html>"), Err(VaultError::NotAVaultFile)));
    }
}
