use std::collections::BTreeMap;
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
    // Made while the file was somewhere else, or by a copy of it.
    pub elsewhere: bool,
}

#[derive(Default)]
pub struct Listing {
    pub backups: Vec<Backup>,
    pub labels: Vec<String>,
}

pub fn default_dir() -> PathBuf {
    location::data_dir().join("backups")
}

pub fn label(made: SystemTime) -> String {
    DateTime::<Local>::from(made).format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn made_between(oldest: &Backup, newest: &Backup) -> String {
    match oldest.path == newest.path {
        true => label(newest.made),
        false => format!("from {} to {}", label(oldest.made), label(newest.made)),
    }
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
            if b.elsewhere {
                notes.push("from another location".to_string());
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
            let made = made.and_utc().into();
            Some((Backup { path: entry.path(), made, vault_id: id.clone(), elsewhere: false }, key))
        })
        .collect()
}

fn read_all(vault: &Path, dir: &Path) -> Vec<Backup> {
    let key = path_key(vault);
    let Ok(folders) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut backups: Vec<Backup> = folders
        .flatten()
        .filter(|f| f.path().is_dir())
        .flat_map(|folder| read_folder(&folder.path()))
        .map(|(backup, made_at)| Backup { elsewhere: made_at != key, ..backup })
        .collect();
    backups.sort_by_key(|b| std::cmp::Reverse(b.made));
    backups
}

pub fn list(vault: &Path, dir: &Path) -> Vec<Backup> {
    let own_id = fs::read(vault).ok().and_then(|bytes| Vault::id_of(&bytes).ok());
    let mut backups = read_all(vault, dir);
    backups.retain(|b| !b.elsewhere || own_id.as_ref() == Some(&b.vault_id));
    backups
}

// Counting logins reads and decrypts every backup, so the app calls this when a
// list opens and keeps the result, instead of asking again for each frame.
pub fn listing(vault: &Path, dir: &Path, open: Option<&Vault>) -> Listing {
    let backups = list(vault, dir);
    let labels = labels(&backups, open);
    Listing { backups, labels }
}

// For a password change: pass a clone of the vault from before it, and these
// are the copies that still open with the old password. The ones marked
// `elsewhere` may belong to another vault that began as a copy of this one, so
// they are not for deleting without asking.
pub fn opened_by(old: &Vault, vault: &Path, dir: &Path) -> Vec<Backup> {
    let mut backups = read_all(vault, dir);
    backups.retain(|b| fs::read(&b.path).is_ok_and(|file| old.opens(&file)));
    backups
}

// The rest of this location's backups that a new password leaves behind: they
// open with neither key. They are from a password before the old one, or from
// another file that was here, so they are asked about on their own.
pub fn opened_by_neither(old: &Vault, new: &Vault, vault: &Path, dir: &Path) -> Vec<Backup> {
    let mut backups = read_all(vault, dir);
    let neither = |file: Vec<u8>| !old.opens(&file) && !new.opens(&file);
    backups.retain(|b| !b.elsewhere && fs::read(&b.path).is_ok_and(neither));
    backups
}

// Tries every one, then reports the first that could not be deleted.
pub fn delete(backups: &[Backup]) -> io::Result<()> {
    let mut result = Ok(());
    for backup in backups {
        match fs::remove_file(&backup.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => result = result.and(Err(e)),
            _ => {}
        }
    }
    result
}

// The caller holds the vault's lock if it is about to replace the file.
pub fn back_up(vault: &Path, dir: &Path, now: SystemTime) -> io::Result<Option<PathBuf>> {
    let bytes = match fs::read(vault) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if let Some(same) = todays_copy(vault, &bytes, dir, now) {
        return Ok(Some(same));
    }
    store(vault, &bytes, dir, now).map(Some).map_err(|e| {
        io::Error::new(e.kind(), format!("couldn't keep a backup in {}: {e}", dir.display()))
    })
}

// Saves that fail leave the file as it is. Storing it again for each of them
// would push out the older backups.
fn todays_copy(vault: &Path, bytes: &[u8], dir: &Path, now: SystemTime) -> Option<PathBuf> {
    let key = path_key(vault);
    let day = |time| DateTime::<Local>::from(time).date_naive();
    let (newest, _) = read_folder(&dir.join(folder_name(bytes, &key)))
        .into_iter()
        .filter(|(_, file_key)| *file_key == key)
        .max_by_key(|(backup, _)| backup.made)?;
    let same = day(newest.made) == day(now) && fs::read(&newest.path).is_ok_and(|b| b == bytes);
    same.then_some(newest.path)
}

// For what a program had read from a file that is a different one by now. pm
// backs up what it replaces, but an older version or a synced folder that puts
// an old file back doesn't, and then the last save would be nowhere.
pub fn keep_replaced(
    vault: &Path,
    dir: &Path,
    header: &[u8],
    bytes: &[u8],
    now: SystemTime,
) -> io::Result<()> {
    let folder = dir.join(folder_name(bytes, &path_key(vault)));
    let is_kept = |(b, _): (Backup, String)| fs::read(b.path).is_ok_and(|f| f.starts_with(header));
    if read_folder(&folder).into_iter().any(is_kept) {
        return Ok(());
    }
    store(vault, bytes, dir, now).map(|_| ())
}

fn store(vault: &Path, bytes: &[u8], dir: &Path, now: SystemTime) -> io::Result<PathBuf> {
    let key = path_key(vault);
    let folder = dir.join(folder_name(bytes, &key));
    fs::create_dir_all(&folder)?;
    remove_unfinished(dir, &key);

    let stem = vault.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let mut stamp = DateTime::<Utc>::from(now);
    let path = loop {
        let path = folder.join(format!("{stem}.{key}.{}.pmv", stamp.format(STAMP)));
        if !path.exists() {
            break path;
        }
        stamp += chrono::Duration::milliseconds(1);
    };
    location::write_atomic(&path, bytes)?;

    prune(&folder, now);
    Ok(path)
}

// A program that was stopped while it made a backup leaves a .tmp file, which no
// list shows and nothing prunes. Only this location's are removed, because the
// caller's lock keeps no other program from writing one.
fn remove_unfinished(dir: &Path, key: &str) {
    let folders = fs::read_dir(dir).into_iter().flatten().flatten();
    for file in folders.filter_map(|f| fs::read_dir(f.path()).ok()).flatten().flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        if name.ends_with(".pmv.tmp") && name.contains(&format!(".{key}.")) {
            let _ = fs::remove_file(file.path());
        }
    }
}

// A copied vault shares this folder, so the rule applies to each location on
// its own. Otherwise saving one would push out the other's backups.
fn prune(folder: &Path, now: SystemTime) {
    let mut by_location: BTreeMap<String, Vec<Backup>> = BTreeMap::new();
    for (backup, key) in read_folder(folder) {
        by_location.entry(key).or_default().push(backup);
    }
    for backups in by_location.into_values() {
        prune_location(backups, now);
    }
}

fn prune_location(mut backups: Vec<Backup>, now: SystemTime) {
    let today = DateTime::<Local>::from(now).date_naive();
    backups.sort_by_key(|b| std::cmp::Reverse(b.made));
    let days: Vec<_> =
        backups.iter().map(|b| DateTime::<Local>::from(b.made).date_naive()).collect();
    // Dated after now if the clock was set back since. They must not take the
    // places of the ones made now.
    let from_later = backups.iter().filter(|b| b.made > now).count();
    for (position, backup) in backups.iter().enumerate() {
        let day = days[position];
        let newest_of_day = position == 0 || days[position - 1] != day;
        // A backup holds the file as it was before a save, so the first one of
        // a day is how the day before ended.
        let oldest_of_day = days.get(position + 1) != Some(&day);

        let recent = position < from_later + KEEP_NEWEST;
        let daily = (newest_of_day || oldest_of_day) && (today - day).num_days() < KEEP_DAYS;
        if !recent && !daily {
            let _ = fs::remove_file(&backup.path);
        }
    }
}

pub fn restore(vault: &Path, dir: &Path, backup: &Path) -> Result<(), VaultError> {
    // Read first: backing up the current vault may prune the chosen file.
    let bytes = fs::read(backup)?;
    Vault::check_file(&bytes)?;
    let _lock = location::lock_vault(vault)?;
    back_up(vault, dir, SystemTime::now())?;
    location::write_atomic(vault, &bytes)?;
    Ok(())
}
