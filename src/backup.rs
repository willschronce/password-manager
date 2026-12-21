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
    pub vault_id: String,
}

pub fn default_dir() -> PathBuf {
    location::data_dir().join("backups")
}

pub fn label(made: SystemTime) -> String {
    DateTime::<Local>::from(made).format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn labels(backups: &[Backup], vault: Option<&Vault>) -> Vec<String> {
    let several_files = backups.iter().any(|b| b.vault_id != backups[0].vault_id);
    backups
        .iter()
        .map(|b| {
            let mut notes = Vec::new();
            let count =
                vault.and_then(|v| fs::read(&b.path).ok().and_then(|f| v.count_entries_in(&f)));
            if let Some(count) = count {
                notes.push(format!("{count} login{}", if count == 1 { "" } else { "s" }));
            }
            if several_files {
                notes.push(format!("file {}", b.vault_id.chars().take(6).collect::<String>()));
            }
            match notes.is_empty() {
                true => label(b.made),
                false => format!("{} ({})", label(b.made), notes.join(", ")),
            }
        })
        .collect()
}

fn path_key(vault: &Path) -> String {
    let full = std::path::absolute(vault).unwrap_or_else(|_| vault.to_path_buf());
    let mut full = full.to_string_lossy().into_owned();
    if cfg!(windows) {
        full = full.to_lowercase();
    }
    Sha256::digest(full.as_bytes())[..4].iter().map(|b| format!("{b:02x}")).collect()
}

fn folder_name(bytes: &[u8], key: &str) -> String {
    match Vault::id_of(bytes) {
        Ok(id) => id,
        Err(_) => format!("unreadable-{key}"),
    }
}

fn read_folder(folder: &Path) -> Vec<(Backup, String)> {
    let Ok(entries) = fs::read_dir(folder) else {
        return Vec::new();
    };
    let id = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let name = name.strip_suffix(".pmv")?;
            let mut parts = name.rsplitn(3, '.');
            let (millis, seconds, head) = (parts.next()?, parts.next()?, parts.next()?);
            let made = NaiveDateTime::parse_from_str(&format!("{seconds}.{millis}"), STAMP).ok()?;
            let key = head.rsplit('.').next()?.to_string();
            Some((
                Backup { path: entry.path(), made: made.and_utc().into(), vault_id: id.clone() },
                key,
            ))
        })
        .collect()
}

pub fn list(vault: &Path, dir: &Path) -> Vec<Backup> {
    let key = path_key(vault);
    let own_id = fs::read(vault).ok().and_then(|bytes| Vault::id_of(&bytes).ok());
    let Ok(folders) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut backups = Vec::new();
    for folder in folders.flatten().filter(|f| f.path().is_dir()) {
        let ours = own_id.as_deref().is_some_and(|id| folder.file_name() == id);
        for (backup, file_key) in read_folder(&folder.path()) {
            if ours || file_key == key {
                backups.push(backup);
            }
        }
    }
    backups.sort_by_key(|b| std::cmp::Reverse(b.made));
    backups
}

pub fn back_up(vault: &Path, dir: &Path, now: SystemTime) -> io::Result<Option<PathBuf>> {
    let bytes = match fs::read(vault) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let key = path_key(vault);
    let folder = dir.join(folder_name(&bytes, &key));
    fs::create_dir_all(&folder)?;

    let stem = vault.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let mut stamp = DateTime::<Utc>::from(now);
    let path = loop {
        let path = folder.join(format!("{stem}.{key}.{}.pmv", stamp.format(STAMP)));
        if !path.exists() {
            break path;
        }
        stamp += chrono::Duration::milliseconds(1);
    };
    location::write_atomic(&path, &bytes)?;

    prune(&folder, now, &path);
    Ok(Some(path))
}

fn prune(folder: &Path, now: SystemTime, just_made: &Path) {
    let today = DateTime::<Local>::from(now).date_naive();
    let mut backups: Vec<Backup> = read_folder(folder).into_iter().map(|(b, _)| b).collect();
    backups.sort_by_key(|b| std::cmp::Reverse(b.made));
    let mut last_day = None;
    for (position, backup) in backups.iter().enumerate() {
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
