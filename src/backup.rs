use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Local, NaiveDateTime, Utc};
use sha2::{Digest, Sha256};

use crate::error::VaultError;
use crate::location;
use crate::vault::Vault;

const KEEP_NEWEST: usize = 10;
const KEEP_DAYS: i64 = 30;
const STAMP: &str = "%Y%m%d-%H%M%S%.3f";

pub struct Backup {
    pub path: PathBuf,
    pub made: SystemTime,
}

pub fn default_dir() -> PathBuf {
    location::data_dir().join("backups")
}

pub fn label(made: SystemTime) -> String {
    DateTime::<Local>::from(made).format("%Y-%m-%d %H:%M:%S").to_string()
}

fn prefix(vault: &Path) -> String {
    let full = std::path::absolute(vault).unwrap_or_else(|_| vault.to_path_buf());
    let mut full = full.to_string_lossy().into_owned();
    let mut stem = vault.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    if cfg!(windows) {
        full = full.to_lowercase();
        stem = stem.to_lowercase();
    }
    let hash = Sha256::digest(full.as_bytes());
    let id: String = hash[..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("{stem}.{id}.")
}

pub fn list(vault: &Path, dir: &Path) -> Vec<Backup> {
    let prefix = prefix(vault);
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut backups: Vec<Backup> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let stamp = name.strip_prefix(&prefix)?.strip_suffix(".pmv")?;
            let made = NaiveDateTime::parse_from_str(stamp, STAMP).ok()?.and_utc();
            Some(Backup { path: entry.path(), made: made.into() })
        })
        .collect();
    backups.sort_by_key(|b| std::cmp::Reverse(b.made));
    backups
}

pub fn back_up(vault: &Path, dir: &Path, now: SystemTime) -> io::Result<Option<PathBuf>> {
    let bytes = match fs::read(vault) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    fs::create_dir_all(dir)?;

    let prefix = prefix(vault);
    let mut stamp = DateTime::<Utc>::from(now);
    let path = loop {
        let path = dir.join(format!("{prefix}{}.pmv", stamp.format(STAMP)));
        if !path.exists() {
            break path;
        }
        stamp += chrono::Duration::milliseconds(1);
    };
    location::write_atomic(&path, &bytes)?;

    prune(vault, dir, now, &path);
    Ok(Some(path))
}

fn prune(vault: &Path, dir: &Path, now: SystemTime, just_made: &Path) {
    let today = DateTime::<Local>::from(now).date_naive();
    let mut last_day = None;
    for (position, backup) in list(vault, dir).iter().enumerate() {
        let day = DateTime::<Local>::from(backup.made).date_naive();
        let newest_of_day = last_day != Some(day);
        last_day = Some(day);

        let recent = position < KEEP_NEWEST;
        let daily = newest_of_day && (today - day).num_days() < KEEP_DAYS;
        if !recent && !daily && backup.path != just_made {
            let _ = fs::remove_file(&backup.path);
        }
    }
}

pub fn restore(vault: &Path, dir: &Path, backup: &Path) -> Result<(), VaultError> {
    // Read first: backing up the current vault may prune the chosen file.
    let bytes = fs::read(backup)?;
    Vault::hardware_method(&bytes)?;
    back_up(vault, dir, SystemTime::now())?;
    location::write_atomic(vault, &bytes)?;
    Ok(())
}
