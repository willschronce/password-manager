use crate::error::VaultError;

pub const MAGIC: &[u8; 4] = b"PWVT";

pub const FORMAT_VERSION: u16 = 3;
pub const VERSION_2: u16 = 2;

pub const FLAG_HARDWARE_KEY: u16 = 0b0000_0000_0000_0001;

pub const FLAG_FIDO2: u16 = 0b0000_0000_0000_0010;

const KNOWN_FLAGS_V3: u16 = FLAG_HARDWARE_KEY | FLAG_FIDO2;
const KNOWN_FLAGS_V2: u16 = FLAG_HARDWARE_KEY;

const ALGORITHM_ARGON2ID: u16 = 1;

// Sizes of each field, in bytes. Giving them names avoids "magic numbers"
// scattered through the code.
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24; // XChaCha20 uses a 24-byte nonce.
pub const KEY_LEN: usize = 32; // 32 bytes = 256-bit keys.
pub const TAG_LEN: usize = 16; // Poly1305 authentication tag.
pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN; // 48
const KDF_LEN: usize = 12;

// Where each field starts. Each one begins where the previous one ends.
pub const VERSION_AT: usize = 4;
const FLAGS_AT: usize = VERSION_AT + 2; // 6
const KDF_AT: usize = FLAGS_AT + 2; // 8
const SALT_AT: usize = KDF_AT + KDF_LEN; // 20
const WRAP_NONCE_AT: usize = SALT_AT + SALT_LEN; // 36
const WRAPPED_KEY_AT: usize = WRAP_NONCE_AT + NONCE_LEN; // 60
const DATA_NONCE_AT: usize = WRAPPED_KEY_AT + WRAPPED_KEY_LEN; // 108
const HANDLE_LEN_AT: usize = DATA_NONCE_AT + NONCE_LEN; // 132

const V2_HEADER_LEN: usize = HANDLE_LEN_AT; // 132
const V3_FIXED_LEN: usize = HANDLE_LEN_AT + 2; // 134

const MAX_HANDLE_LEN: usize = 1024;

pub const KEY_WRAP_AAD_LEN: usize = WRAP_NONCE_AT; // 36

// Safety limits for settings read from a file. A file is untrusted input: if
// someone edited it to ask for 500 GB of memory, we refuse rather than let the
// app freeze or crash trying.
const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024; // 2 GiB
const MAX_ITERATIONS: u32 = 20;
const MAX_PARALLELISM: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub fn recommended() -> Self {
        KdfParams { memory_kib: 256 * 1024, iterations: 3, parallelism: 4 }
    }

    pub fn fast_for_tests() -> Self {
        KdfParams { memory_kib: 8 * 1024, iterations: 1, parallelism: 1 }
    }

    pub fn validate(&self) -> Result<(), VaultError> {
        let ok = self.memory_kib >= 8 * self.parallelism // Argon2's own minimum
            && self.memory_kib <= MAX_MEMORY_KIB
            && (1..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_PARALLELISM).contains(&self.parallelism);
        if ok { Ok(()) } else { Err(VaultError::BadSettings) }
    }
}

#[derive(Debug, Clone)]
pub struct Header {
    pub flags: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
    pub data_nonce: [u8; NONCE_LEN],
    pub handle: Vec<u8>,
}

impl Header {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; V3_FIXED_LEN + self.handle.len()];
        out[..VERSION_AT].copy_from_slice(MAGIC);
        out[VERSION_AT..FLAGS_AT].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        out[FLAGS_AT..KDF_AT].copy_from_slice(&self.flags.to_le_bytes());

        // The 12 bytes of settings: 2 + 4 + 4 + 2.
        out[8..10].copy_from_slice(&ALGORITHM_ARGON2ID.to_le_bytes());
        out[10..14].copy_from_slice(&self.kdf.memory_kib.to_le_bytes());
        out[14..18].copy_from_slice(&self.kdf.iterations.to_le_bytes());
        // Parallelism is at most 16, so 2 bytes is plenty.
        out[18..20].copy_from_slice(&(self.kdf.parallelism as u16).to_le_bytes());

        out[SALT_AT..WRAP_NONCE_AT].copy_from_slice(&self.salt);
        out[WRAP_NONCE_AT..WRAPPED_KEY_AT].copy_from_slice(&self.wrap_nonce);
        out[WRAPPED_KEY_AT..DATA_NONCE_AT].copy_from_slice(&self.wrapped_key);
        out[DATA_NONCE_AT..HANDLE_LEN_AT].copy_from_slice(&self.data_nonce);

        // Handle length (u16) followed by the handle bytes.
        let handle_len = self.handle.len() as u16;
        out[HANDLE_LEN_AT..V3_FIXED_LEN].copy_from_slice(&handle_len.to_le_bytes());
        out[V3_FIXED_LEN..].copy_from_slice(&self.handle);
        out
    }

    pub fn parse(file: &[u8]) -> Result<(Header, &[u8]), VaultError> {
        // Too short to even hold the magic bytes, version and flags?
        if file.len() < KDF_AT {
            return Err(VaultError::Truncated);
        }
        if &file[..VERSION_AT] != MAGIC {
            return Err(VaultError::NotAVaultFile);
        }
        let version = u16::from_le_bytes([file[4], file[5]]);
        if version != FORMAT_VERSION && version != VERSION_2 {
            return Err(VaultError::UnsupportedVersion(version));
        }

        let flags = u16::from_le_bytes([file[6], file[7]]);
        let known_flags = if version == VERSION_2 { KNOWN_FLAGS_V2 } else { KNOWN_FLAGS_V3 };
        if flags & !known_flags != 0 {
            // Any bit we don't know means this file needs a newer version.
            return Err(VaultError::UnsupportedVersion(version));
        }
        // FIDO2 can't be on without the general hardware-key bit.
        if flags & FLAG_FIDO2 != 0 && flags & FLAG_HARDWARE_KEY == 0 {
            return Err(VaultError::NotAVaultFile);
        }

        // Read the settings back out, in the same order we wrote them.
        if file.len() < HANDLE_LEN_AT {
            return Err(VaultError::Truncated);
        }
        let algorithm = u16::from_le_bytes([file[8], file[9]]);
        if algorithm != ALGORITHM_ARGON2ID {
            return Err(VaultError::BadSettings);
        }
        let kdf = KdfParams {
            memory_kib: u32::from_le_bytes(file[10..14].try_into().unwrap()),
            iterations: u32::from_le_bytes(file[14..18].try_into().unwrap()),
            parallelism: u16::from_le_bytes([file[18], file[19]]) as u32,
        };
        kdf.validate()?;

        // Work out where the handle is (version 2 has none) and read it.
        let (handle, entries_at) = if version == VERSION_2 {
            (Vec::new(), V2_HEADER_LEN)
        } else {
            if file.len() < V3_FIXED_LEN {
                return Err(VaultError::Truncated);
            }
            let handle_len =
                u16::from_le_bytes([file[HANDLE_LEN_AT], file[HANDLE_LEN_AT + 1]]) as usize;
            if handle_len > MAX_HANDLE_LEN {
                return Err(VaultError::BadSettings);
            }
            let entries_at = V3_FIXED_LEN + handle_len;
            if file.len() < entries_at {
                return Err(VaultError::Truncated);
            }
            (file[V3_FIXED_LEN..entries_at].to_vec(), entries_at)
        };

        // There must be at least a tag's worth of encrypted data after it.
        if file.len() < entries_at + TAG_LEN {
            return Err(VaultError::Truncated);
        }

        // `try_into().unwrap()` turns a slice into a fixed-size array. It can't
        // fail here because we already checked the file is long enough.
        let header = Header {
            flags,
            kdf,
            salt: file[SALT_AT..WRAP_NONCE_AT].try_into().unwrap(),
            wrap_nonce: file[WRAP_NONCE_AT..WRAPPED_KEY_AT].try_into().unwrap(),
            wrapped_key: file[WRAPPED_KEY_AT..DATA_NONCE_AT].try_into().unwrap(),
            data_nonce: file[DATA_NONCE_AT..HANDLE_LEN_AT].try_into().unwrap(),
            handle,
        };
        Ok((header, &file[entries_at..]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header(flags: u16, handle: Vec<u8>) -> Header {
        Header {
            flags,
            kdf: KdfParams::fast_for_tests(),
            salt: [1u8; SALT_LEN],
            wrap_nonce: [2u8; NONCE_LEN],
            wrapped_key: [3u8; WRAPPED_KEY_LEN],
            data_nonce: [4u8; NONCE_LEN],
            handle,
        }
    }

    fn file_with_entries(header: &Header, entries: &[u8]) -> Vec<u8> {
        let mut file = header.to_bytes();
        file.extend_from_slice(entries);
        file
    }

    #[test]
    fn version_3_header_round_trips_with_a_handle() {
        let handle = vec![0xAA, 0xBB, 0xCC, 0xDD];
        let header = sample_header(FLAG_HARDWARE_KEY | FLAG_FIDO2, handle.clone());
        let entries = [9u8; TAG_LEN + 5];
        let file = file_with_entries(&header, &entries);

        let (parsed, rest) = Header::parse(&file).unwrap();
        assert_eq!(parsed.flags, FLAG_HARDWARE_KEY | FLAG_FIDO2);
        assert_eq!(parsed.handle, handle);
        assert_eq!(parsed.salt, header.salt);
        assert_eq!(parsed.wrapped_key, header.wrapped_key);
        assert_eq!(rest, &entries);
    }

    #[test]
    fn version_3_round_trips_with_no_handle() {
        let header = sample_header(0, Vec::new());
        let file = file_with_entries(&header, &[7u8; TAG_LEN]);
        let (parsed, _) = Header::parse(&file).unwrap();
        assert!(parsed.handle.is_empty());
        assert_eq!(parsed.flags, 0);
    }

    #[test]
    fn version_2_files_still_parse() {
        // Start from a version 3 layout with no handle, then rewrite it as a
        // version 2 file: set the version to 2 and drop the 2-byte handle-length
        // field, so the entries follow right after byte 132.
        let header = sample_header(FLAG_HARDWARE_KEY, Vec::new());
        let v3 = header.to_bytes();
        assert_eq!(v3.len(), V3_FIXED_LEN);

        let mut v2 = Vec::new();
        v2.extend_from_slice(&v3[..V2_HEADER_LEN]); // bytes 0..132, no handle_len
        v2[VERSION_AT..FLAGS_AT].copy_from_slice(&VERSION_2.to_le_bytes());
        let entries = [5u8; TAG_LEN + 3];
        v2.extend_from_slice(&entries);

        let (parsed, rest) = Header::parse(&v2).unwrap();
        assert!(parsed.handle.is_empty());
        assert_eq!(parsed.flags, FLAG_HARDWARE_KEY);
        assert_eq!(rest, &entries);
    }

    #[test]
    fn a_version_2_file_may_not_claim_fido2() {
        // Version 2 predates FIDO2, so the FIDO2 flag is unknown there and the
        // file is rejected rather than misread.
        let header = sample_header(FLAG_HARDWARE_KEY | FLAG_FIDO2, Vec::new());
        let v3 = header.to_bytes();
        let mut v2 = Vec::new();
        v2.extend_from_slice(&v3[..V2_HEADER_LEN]);
        v2[VERSION_AT..FLAGS_AT].copy_from_slice(&VERSION_2.to_le_bytes());
        v2.extend_from_slice(&[0u8; TAG_LEN]);
        assert!(matches!(Header::parse(&v2), Err(VaultError::UnsupportedVersion(2))));
    }

    #[test]
    fn an_absurd_handle_length_is_refused() {
        let header = sample_header(FLAG_HARDWARE_KEY | FLAG_FIDO2, Vec::new());
        let mut file = header.to_bytes();
        // Claim a handle far larger than any real credential id.
        let huge = (MAX_HANDLE_LEN as u16) + 1;
        file[HANDLE_LEN_AT..V3_FIXED_LEN].copy_from_slice(&huge.to_le_bytes());
        file.extend_from_slice(&[0u8; TAG_LEN]);
        assert!(matches!(Header::parse(&file), Err(VaultError::BadSettings)));
    }
}
