use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::browser::BrowserConfig;
use crate::sync::SyncState;

pub const VAULT_FILE_NAME: &str = "my-passwords.pmv";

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
}

pub fn data_dir() -> PathBuf {
    // Unit tests must never write into the real user's folder.
    if cfg!(test) {
        return std::env::temp_dir().join(format!("pm-unit-test-data-{}", std::process::id()));
    }
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("APPDATA")
        .or_else(|| var("XDG_DATA_HOME"))
        .or_else(|| var("HOME").map(|home| home.join(".local").join("share")))
        .map(|base| base.join("pm"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn startup(chosen: Option<PathBuf>) -> Startup {
    if let Some(vault) = chosen {
        return Startup { vault, message: None };
    }
    let target = data_dir().join(VAULT_FILE_NAME);
    let old_dir = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    let Some(old_dir) = old_dir else {
        return Startup { vault: target, message: None };
    };
    let old = old_dir.join(VAULT_FILE_NAME);
    let (vault, message) = match migrate_old_vault(&old_dir, &target) {
        Migration::NotNeeded => (target, None),
        Migration::Moved => {
            let message = format!("Your password file was moved to {}", target.display());
            (target, Some(message))
        }
        Migration::Copied => {
            let message = format!(
                "Your password file was copied to {}. The old copy at {} couldn't be removed \
                 and is no longer used.",
                target.display(),
                old.display()
            );
            (target, Some(message))
        }
        Migration::Failed(why) => {
            let message = format!(
                "Couldn't move your password file to {}: {why}. Still using {}",
                target.display(),
                old.display()
            );
            (old, Some(message))
        }
    };
    Startup { vault, message }
}

pub fn migrate_old_vault(old_dir: &Path, target: &Path) -> Migration {
    let old = old_dir.join(VAULT_FILE_NAME);
    if !old.is_file() || target.exists() {
        return Migration::NotNeeded;
    }
    if let Err(e) = copy_new(&old, target) {
        return Migration::Failed(e.to_string());
    }

    for sidecar in [SyncState::sidecar_path, BrowserConfig::sidecar_path] {
        let from = sidecar(&old);
        if from.is_file() && copy_new(&from, &sidecar(target)).is_ok() {
            let _ = fs::remove_file(&from);
        }
    }

    match fs::remove_file(&old) {
        Ok(()) => Migration::Moved,
        Err(_) => Migration::Copied,
    }
}

// Never replaces an existing file, and never leaves a partial one behind.
fn copy_new(from: &Path, to: &Path) -> io::Result<()> {
    let bytes = fs::read(from)?;
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = tmp_path(to);
    write_synced(&tmp, &bytes)?;
    let linked = fs::hard_link(&tmp, to).or_else(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        // Some network folders have no hard links.
        let mut file = OpenOptions::new().write(true).create_new(true).open(to)?;
        file.write_all(&bytes).and_then(|()| file.sync_all()).inspect_err(|_| {
            let _ = fs::remove_file(to);
        })
    });
    let _ = fs::remove_file(&tmp);
    linked
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    PathBuf::from(name)
}

fn write_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let tmp = tmp_path(path);
    write_synced(&tmp, bytes)?;
    fs::rename(tmp, path)
}
