use std::fmt;

#[derive(Debug)]
pub enum VaultError {
    WrongPasswordOrDamaged,

    NotAVaultFile,

    UnsupportedVersion(u16),

    Truncated,

    BadSettings,

    HardwareKeyRequired,

    HardwareKey(String),

    ChangedOnDisk,

    Refused(String),

    Io(std::io::Error),

    Internal(&'static str),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::WrongPasswordOrDamaged => write!(f, "wrong password or damaged file"),
            VaultError::NotAVaultFile => write!(f, "this is not a vault file"),
            VaultError::UnsupportedVersion(v) => {
                write!(f, "this vault uses format version {v}, which this app can't read yet")
            }
            VaultError::Truncated => write!(f, "the vault file is incomplete"),
            VaultError::BadSettings => write!(f, "the vault file has unsafe key settings"),
            VaultError::HardwareKeyRequired => {
                write!(f, "this vault needs its hardware key as well as the master password")
            }
            VaultError::HardwareKey(why) => write!(f, "hardware key problem: {why}"),
            VaultError::ChangedOnDisk => {
                write!(f, "the password file was changed by another program")
            }
            VaultError::Refused(why) => write!(f, "{why}"),
            VaultError::Io(e) => write!(f, "could not read or write the file: {e}"),
            VaultError::Internal(what) => write!(f, "internal error: {what}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e)
    }
}
