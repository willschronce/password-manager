use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::browser::BrowserConfig;
use crate::sync::SyncState;

pub const VAULT_FILE_NAME: &str = "my-passwords.pmv";

const LOCK_WAIT: Duration = Duration::from_secs(2);
// Shorter, because the lock is held meanwhile.
const RENAME_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq)]
pub enum Migration {
    NotNeeded,
    Moved,
    Copied,
    Failed(String),
}

pub struct Startup {
    pub vault: PathBuf,
    pub message: Option<String>,
    // Password files in places older versions used. They are only reported:
    // nothing opens, moves or changes them.
    pub others: Vec<PathBuf>,
}

// Has to be the first thing a program does. Without it, a DLL that is loaded while
// the program runs is looked for beside the program first, and that is often the
// Downloads folder.
pub fn load_dlls_from_system32_only() {
    #[cfg(windows)]
    {
        unsafe extern "system" {
            fn SetDefaultDllDirectories(flags: u32) -> i32;
        }
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn data_dir() -> PathBuf {
    // Unit tests must never write into the real user's folder.
    if cfg!(test) {
        return std::env::temp_dir().join(format!("pm-unit-test-data-{}", std::process::id()));
    }
    env_path("APPDATA")
        .or_else(|| env_path("XDG_DATA_HOME"))
        .or_else(|| env_path("HOME").map(|home| home.join(".local").join("share")))
        .map(|base| base.join("pm"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn startup(chosen: Option<PathBuf>) -> Startup {
    if let Some(vault) = chosen {
        return Startup { vault, message: None, others: Vec::new() };
    }
    let target = data_dir().join(VAULT_FILE_NAME);
    let old_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    // Up to 0.10.0 the file was wherever the program was started from, which can
    // be System32 after "Run as administrator".
    let started_in = std::env::current_dir().ok();
    let system = env_path("SystemRoot").map(|root| root.join("System32"));
    let places: Vec<PathBuf> = started_in.into_iter().chain(system).collect();
    start_from(target, old_dir.as_deref(), &places)
}

pub fn start_from(target: PathBuf, old_dir: Option<&Path>, places: &[PathBuf]) -> Startup {
    let mut startup = match old_dir {
        Some(old_dir) => move_in(target, old_dir),
        None => Startup { vault: target, message: None, others: Vec::new() },
    };
    let mut used = vec![real_path(&startup.vault)];
    // After a move or a failed one, the message already covers the old file.
    if let (Some(old_dir), Some(_)) = (old_dir, &startup.message) {
        used.push(real_path(&old_dir.join(VAULT_FILE_NAME)));
    }
    for place in old_dir.into_iter().chain(places.iter().map(PathBuf::as_path)) {
        let file = place.join(VAULT_FILE_NAME);
        if file.is_file() && !used.contains(&real_path(&file)) {
            used.push(real_path(&file));
            startup.others.push(file);
        }
    }
    if !startup.others.is_empty() {
        let names: Vec<String> = startup.others.iter().map(|p| p.display().to_string()).collect();
        let found = format!(
            "Another password file was found at {}. It was not opened or changed. This program \
             uses {}, unless you give it another path.",
            names.join(" and "),
            startup.vault.display()
        );
        startup.message = Some(match startup.message {
            Some(message) => format!("{message}\n{found}"),
            None => found,
        });
    }
    startup
}

fn real_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn move_in(target: PathBuf, old_dir: &Path) -> Startup {
    let old = old_dir.join(VAULT_FILE_NAME);
    let had_token = BrowserConfig::sidecar_path(&old).is_file();
    let (vault, message) = match migrate_old_vault(old_dir, &target) {
        Migration::NotNeeded => (target, None),
        moved @ (Migration::Moved | Migration::Copied) => {
            let mut message = if moved == Migration::Moved {
                format!("Your password file was moved to {}.", target.display())
            } else {
                format!(
                    "Your password file was copied to {}. The old copy at {} couldn't be \
                     removed and is no longer used.",
                    target.display(),
                    old.display()
                )
            };
            if had_token {
                message.push_str(
                    " The browser extension needs a new token: turn it on again and paste the \
                     one it shows.",
                );
            }
            // The address came from the old folder, which other programs may be
            // able to write to, so show it.
            if let Ok(Some(sync)) = SyncState::load(&target)
                && !sync.url.is_empty()
            {
                let url: String = sync.url.chars().filter(|c| !c.is_control()).collect();
                message.push_str(&format!(" It syncs with {url}."));
            }
            (target, Some(message))
        }
        Migration::Failed(why) => {
            let message = format!(
                "Couldn't move your password file to {}: {why}. Still using {}.",
                target.display(),
                old.display()
            );
            (old, Some(message))
        }
    };
    Startup { vault, message, others: Vec::new() }
}

pub fn migrate_old_vault(old_dir: &Path, target: &Path) -> Migration {
    let old = old_dir.join(VAULT_FILE_NAME);
    if !old.is_file() || target.exists() {
        return Migration::NotNeeded;
    }
    let _lock = match lock_vault(target) {
        Ok(lock) => lock,
        Err(e) => return Migration::Failed(e.to_string()),
    };
    // Another program may have moved it while this one waited.
    if !old.is_file() || target.exists() {
        return Migration::NotNeeded;
    }
    // The notes go first, so a move that is cut short doesn't leave the file
    // without them. Notes already there are about a file that is gone, and with
    // them a sync could upload this one over that one on the server.
    let (notes, new_notes) = (SyncState::sidecar_path(&old), SyncState::sidecar_path(target));
    let copied = remove_if_there(&new_notes)
        .and_then(|()| if notes.is_file() { copy_new(&notes, &new_notes) } else { Ok(()) })
        .and_then(|()| copy_new(&old, target));
    if let Err(e) = copied {
        let _ = fs::remove_file(&new_notes);
        return Migration::Failed(e.to_string());
    }
    let _ = fs::remove_file(&notes);
    // Another program may have put this token there, so it is not brought along.
    let _ = fs::remove_file(BrowserConfig::sidecar_path(&old));

    match fs::remove_file(&old) {
        Ok(()) => Migration::Moved,
        Err(_) => Migration::Copied,
    }
}

fn remove_if_there(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

// Never replaces an existing file, and never leaves a partial one behind.
fn copy_new(from: &Path, to: &Path) -> io::Result<()> {
    let bytes = fs::read(from)?;
    create_parent(to)?;
    let tmp = with_suffix(to, ".tmp");
    write_synced(&tmp, &bytes).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    let linked = fs::hard_link(&tmp, to).or_else(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        // Some network folders have no hard links.
        let mut file = create_private(to)?;
        file.write_all(&bytes).and_then(|()| file.sync_all()).inspect_err(|_| {
            let _ = fs::remove_file(to);
        })
    });
    let _ = fs::remove_file(&tmp);
    linked
}

// Windows may refuse this while another program, such as a virus scanner or a
// sync client, has the old file open. That usually takes a moment.
fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    let give_up = Instant::now() + RENAME_WAIT;
    loop {
        match fs::rename(from, to) {
            Err(_) if cfg!(windows) && Instant::now() < give_up => {
                thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

pub struct VaultLock {
    file: File,
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

// Hold this from reading the vault file until it is replaced. The lock is on a
// file beside the vault, because the vault itself is swapped out by each save.
// That file stays: deleting it would let two programs hold different ones.
pub fn lock_vault(vault: &Path) -> io::Result<VaultLock> {
    let path = with_suffix(&follow_link(vault)?, ".lock");
    create_parent(&path)?;
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    // Another user who can open the file could hold the lock and block every save.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(VaultLock { file }),
            // Some network drives have no locks. Saves still compare the file.
            Err(fs::TryLockError::Error(_)) => return Ok(VaultLock { file }),
            Err(fs::TryLockError::WouldBlock) if started.elapsed() >= LOCK_WAIT => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another program is using it, so try again in a moment",
                ));
            }
            Err(fs::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn create_parent(path: &Path) -> io::Result<()> {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => fs::create_dir_all(parent),
        None => Ok(()),
    }
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Clears what a crash left behind, and never writes through a planted link.
    let _ = fs::remove_file(path);
    let mut file = create_private(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn follow_link(path: &Path) -> io::Result<PathBuf> {
    if path.is_symlink() { fs::canonicalize(path) } else { Ok(path.to_path_buf()) }
}

// For the vault. If its path is a link, the file it points to is replaced, not
// the link.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_private(&follow_link(path)?, bytes)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_parent(path)?;
    let tmp = with_suffix(path, ".tmp");
    write_synced(&tmp, bytes).and_then(|()| rename_over(&tmp, path)).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_file_another_program_has_open_for_a_moment_is_still_replaced() {
        use std::os::windows::fs::OpenOptionsExt;

        let path = std::env::temp_dir().join(format!("pm-busy-{}", std::process::id()));
        fs::write(&path, "old").unwrap();
        // Shared for reading only, so it can't be replaced.
        let scanner = OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
        let scanning = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            drop(scanner);
        });
        write_private(&path, b"new").unwrap();
        scanning.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_dll_beside_the_program_is_not_loaded() {
        unsafe extern "system" {
            fn LoadLibraryA(name: *const u8) -> *mut std::ffi::c_void;
        }
        let planted = std::env::current_exe().unwrap().with_file_name("pm-planted.dll");
        let system = env_path("SystemRoot").unwrap().join("System32");
        fs::copy(system.join("version.dll"), &planted).unwrap();
        load_dlls_from_system32_only();
        let (beside, real) = unsafe {
            (
                LoadLibraryA(c"pm-planted.dll".as_ptr().cast()),
                LoadLibraryA(c"version.dll".as_ptr().cast()),
            )
        };
        let _ = fs::remove_file(&planted);
        assert!(beside.is_null());
        assert!(!real.is_null());
    }
}
