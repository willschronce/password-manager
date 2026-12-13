//! Creating, saving ("locking") and unlocking a vault.
//!
//! This is where the encryption happens. Every cryptographic step is done by a
//! well-known library; this file only connects the steps in the right order.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The current time as seconds since 1970 (UTC). Used to stamp entries when
/// they're added or changed. If the clock is somehow before 1970, we fall back
/// to 0 ("unknown") rather than panicking.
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
// Zeroize: wipes secrets from memory. `Zeroizing<T>` is a wrapper that wipes
// whatever is inside it automatically when it goes out of use.
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::format::{
    FLAG_FIDO2, FLAG_HARDWARE_KEY, Header, KEY_LEN, KEY_WRAP_AAD_LEN, KdfParams, NONCE_LEN,
    SALT_LEN, WRAPPED_KEY_LEN,
};
use crate::hardware::{HardwareKey, HardwareMethod};

/// One saved login: a website or app, plus the details for it.
///
/// `Serialize` and `Deserialize` let serde turn it into JSON and back.
/// `Clone` lets us copy it. We do NOT derive `Debug`, because the automatic
/// version would happily print the password into logs. Ours (below) hides it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    /// The two-factor secret, if this login has one. Empty means no 2FA.
    ///
    /// We store the secret key the website gave us (base32 text), and work out
    /// the rotating 6-digit code from it on the fly. `#[serde(default)]` means a
    /// vault saved before 2FA existed still opens: the field just comes back empty.
    #[serde(default)]
    pub totp_secret: String,
    /// When this login was last added or changed, as seconds since 1970 (UTC).
    ///
    /// `0` means "unknown" - for example a login saved before we started
    /// recording this. `#[serde(default)]` keeps older vaults opening: the field
    /// just comes back as `0`. We use it to flag passwords that are getting old.
    #[serde(default)]
    pub updated_at: u64,
}

impl Entry {
    /// A shortcut for making an entry with just a name, username and password.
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

/// When an `Entry` is printed for debugging, show everything except the
/// password. This way a stray `println!("{:?}", entry)` can't leak it.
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

/// `Drop` runs automatically when a value is thrown away. Here we use it to
/// overwrite the private parts of the entry with zeros first, so they don't
/// linger in memory.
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

/// An unlocked vault, held in memory.
///
/// The fields are private (no `pub`), so code outside this file can't reach in
/// and grab the key. It can only use the methods below.
pub struct Vault {
    /// On/off switches saved in the header (for example "needs a hardware key").
    flags: u16,
    /// Argon2id settings, copied into the header on every save.
    kdf: KdfParams,
    /// Random salt, chosen once when the vault is created.
    salt: [u8; SALT_LEN],
    /// The nonce used when the vault key was wrapped (locked).
    wrap_nonce: [u8; NONCE_LEN],
    /// The vault key, encrypted with the key that comes from the master password.
    /// This is what gets saved to disk. The plain vault key never is.
    wrapped_key: [u8; WRAPPED_KEY_LEN],
    /// The real vault key. Lives only in memory, and is wiped when the vault is dropped.
    vault_key: Zeroizing<[u8; KEY_LEN]>,
    /// The hardware-key handle (a FIDO2 credential id), saved in the header.
    /// Empty when the vault uses no hardware key, or the challenge-response one.
    handle: Vec<u8>,
    /// Your saved logins, in plain form, only while unlocked.
    entries: Vec<Entry>,
}

impl Vault {
    /// Create a brand-new, empty vault protected by `master_password`.
    ///
    /// Steps (matching the plan):
    /// 1. Pick a random salt and a random 32-byte vault key.
    /// 2. Run the master password through Argon2id to get the key-encryption key.
    /// 3. Encrypt ("wrap") the vault key with the key-encryption key.
    ///
    /// The vault isn't written anywhere yet; call `save_to_file` or `to_bytes` for that.
    pub fn create(master_password: &str, kdf: KdfParams) -> Result<Vault, VaultError> {
        Vault::create_with_key(master_password, kdf, None)
    }

    /// Same as `create`, but optionally also requires a hardware key.
    ///
    /// `Option<&dyn HardwareKey>` means "maybe a hardware key, maybe not":
    /// pass `None` for password-only, or `Some(&key)` to require the key too.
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

    /// Unlock a vault from the bytes of its file, using the master password.
    ///
    /// If the password is wrong, or the file was edited in any way, this
    /// returns `VaultError::WrongPasswordOrDamaged`. There is no stored
    /// password hash to compare against: successfully unwrapping the vault key
    /// IS the password check.
    pub fn unlock(file: &[u8], master_password: &str) -> Result<Vault, VaultError> {
        Vault::unlock_with_key(file, master_password, None)
    }

    /// Does this vault file need a hardware key to unlock? Reads only the
    /// header, so it's quick and needs no password.
    pub fn needs_hardware_key(file: &[u8]) -> Result<bool, VaultError> {
        let (header, _) = Header::parse(file)?;
        Ok(header.flags & FLAG_HARDWARE_KEY != 0)
    }

    /// Which hardware-key method this vault file needs, if any. Reads only the
    /// header, so it's quick and needs no password. The apps use this to
    /// connect the right kind of key before asking for the master password.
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

    /// Same as `unlock`, but can also use a hardware key. If the vault was
    /// created with a hardware key and none is given, this fails with
    /// `VaultError::HardwareKeyRequired`.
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

    /// Encrypt the vault and return the complete file contents as bytes.
    ///
    /// A brand-new random data nonce is used every time. Reusing a nonce with
    /// the same key is one of the classic ways encryption breaks, and the
    /// 24-byte XChaCha nonce is big enough that random ones never collide.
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

    /// Encrypt the vault and save it to `path`, safely.
    ///
    /// "Safely" means we never half-overwrite your only copy. We write a
    /// temporary file first, make sure it's fully on disk, and only then swap
    /// it into place with a rename. If the power cuts out midway, the old
    /// vault file is still intact.
    pub fn save_to_file(&self, path: &Path) -> Result<(), VaultError> {
        let bytes = self.to_bytes()?;

        // e.g. "my.vault" -> "my.vault.tmp"
        let mut tmp_name = path.as_os_str().to_owned();
        tmp_name.push(".tmp");
        let tmp_path = Path::new(&tmp_name);

        let mut tmp = fs::File::create(tmp_path)?;
        tmp.write_all(&bytes)?;
        tmp.sync_all()?; // ask the OS to really put it on the disk
        drop(tmp); // close the file before renaming it (needed on Windows)

        fs::rename(tmp_path, path)?;
        Ok(())
    }

    /// Read a vault file from disk and unlock it.
    pub fn open_file(path: &Path, master_password: &str) -> Result<Vault, VaultError> {
        let bytes = fs::read(path)?;
        Vault::unlock(&bytes, master_password)
    }

    /// Add a new entry to the (unlocked) vault. Remember to save afterwards.
    ///
    /// If an entry with the same name already exists, it's replaced, so names
    /// stay unique and `find` always knows which one you mean. We stamp the
    /// entry with the current time here, so "last changed" is always recorded
    /// whether the add came from the command line or the desktop app.
    pub fn add_entry(&mut self, mut entry: Entry) {
        self.remove_entry(&entry.name);
        entry.updated_at = now_unix();
        self.entries.push(entry);
    }

    /// Look at all the entries. `&[Entry]` means "a read-only view of a list
    /// of entries": you can read them, but not change them through this.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Find an entry by name. Upper and lower case don't matter, so "email"
    /// finds "Email". Returns `None` if there's no such entry.
    pub fn find(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.name.eq_ignore_ascii_case(name))
    }

    /// Delete an entry by name. Returns `true` if one was found and removed.
    /// (Removing it drops it, which wipes its memory; see `Drop for Entry`.)
    pub fn remove_entry(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !e.name.eq_ignore_ascii_case(name));
        self.entries.len() != before
    }

    /// Does this vault need a hardware key?
    pub fn uses_hardware_key(&self) -> bool {
        self.flags & FLAG_HARDWARE_KEY != 0
    }

    /// Which hardware-key method this unlocked vault uses, if any. Used when
    /// re-locking (for example after a master-password change) to connect the
    /// same kind of key again.
    pub fn hardware_method_used(&self) -> Option<HardwareMethod> {
        if self.flags & FLAG_HARDWARE_KEY == 0 {
            None
        } else if self.flags & FLAG_FIDO2 != 0 {
            Some(HardwareMethod::Fido2)
        } else {
            Some(HardwareMethod::ChallengeResponse)
        }
    }

    /// Change the master password.
    ///
    /// This is where the two-key design pays off: the entries stay encrypted
    /// with the same vault key, and we only re-wrap that one small key with
    /// the new password (and a new salt). Save afterwards to make it stick.
    ///
    /// If the vault uses a hardware key, it must be passed in again.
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

    /// Lock the vault: throw it away, which wipes the vault key and every
    /// decrypted entry from memory.
    ///
    /// `self` (not `&self`) means this method takes the vault and keeps it, so
    /// Rust won't let you use the vault afterwards by mistake. Dropping a vault
    /// any other way (for example when it goes out of scope) wipes it too;
    /// this method just makes locking easy to see in the code.
    pub fn lock(self) {
        drop(self);
    }
}

/// The three header fields that come out of wrapping the vault key:
/// salt, wrap nonce and wrapped key. A "type alias" just gives a long type a
/// short, readable name.
type WrappedParts = ([u8; SALT_LEN], [u8; NONCE_LEN], [u8; WRAPPED_KEY_LEN]);

/// Pick a fresh salt and nonce, turn the master password (+ hardware key
/// answer) into the key-encryption key, and use it to wrap the vault key.
///
/// Returns the three things the header needs: salt, wrap nonce, wrapped key.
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

/// Run the master password through Argon2id to get a 32-byte key.
///
/// If there's a hardware key answer, it goes in as Argon2's "secret" input.
/// Argon2 was designed with this extra input for exactly this kind of job:
/// the result depends on the password AND the secret, so neither alone works.
///
/// The result is wrapped in `Zeroizing`, so the key is wiped from memory as
/// soon as the caller is finished with it.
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

/// Build the first 36 bytes of the header (magic, version, flags, settings,
/// salt), which the key wrap is tied to.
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
