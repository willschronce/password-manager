use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const MASTER: &str = "my test master password";

fn temp_folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-cli-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pm(vault: &Path, args: &[&str], stdin_text: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pm-cli"))
        .env("APPDATA", vault.parent().unwrap())
        .arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pm should start");
    child.stdin.take().unwrap().write_all(stdin_text.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).to_string()
}

#[test]
fn init_add_list_get_remove() {
    let dir = temp_folder("flow");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");

    // Create the vault.
    let out = pm(&vault, &["init"], &master);
    assert!(out.status.success(), "init failed: {}", text(&out.stderr));
    assert!(vault.exists());

    // Making it again must refuse rather than overwrite.
    let out = pm(&vault, &["init"], &master);
    assert!(!out.status.success());

    // Save a login: master password first, then the login's password.
    let out = pm(
        &vault,
        &["add", "Email", "-u", "alex@example.com"],
        &format!("{MASTER}\nhunter2-but-longer\n"),
    );
    assert!(out.status.success(), "add failed: {}", text(&out.stderr));

    // The file on disk must not contain the password in readable form.
    let bytes = std::fs::read(&vault).unwrap();
    assert!(!bytes.windows(7).any(|w| w == b"hunter2"));

    // List shows the name and username, never the password.
    let out = pm(&vault, &["list"], &master);
    let listed = text(&out.stdout);
    assert!(listed.contains("Email") && listed.contains("alex@example.com"));
    assert!(!listed.contains("hunter2"));

    // Get with --show prints the password.
    let out = pm(&vault, &["get", "email", "--show"], &master);
    assert!(text(&out.stdout).contains("hunter2-but-longer"));

    // A wrong master password is refused.
    let out = pm(&vault, &["list"], "not the right password\n");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("wrong password or damaged file"));

    // Remove it, and it's gone.
    let out = pm(&vault, &["remove", "Email"], &master);
    assert!(out.status.success());
    let out = pm(&vault, &["list"], &master);
    assert!(text(&out.stdout).contains("No passwords saved yet"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn too_short_master_password_is_refused() {
    let dir = temp_folder("short");
    let vault = dir.join("test.vault");
    let out = pm(&vault, &["init"], "short\n");
    assert!(!out.status.success());
    assert!(!vault.exists(), "no vault should be created");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_session_locks_itself_when_idle() {
    let dir = temp_folder("idle");
    let vault = dir.join("test.vault");
    assert!(pm(&vault, &["init"], &format!("{MASTER}\n")).status.success());

    // Start `pm open` with a 1-second idle limit. Send the master password and
    // then nothing else, but keep the input open, like a person who walked away.
    let mut child = Command::new(env!("CARGO_BIN_EXE_pm-cli"))
        .env("APPDATA", &dir)
        .arg("--vault")
        .arg(&vault)
        .args(["--password-stdin", "open", "--idle-seconds", "1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{MASTER}").unwrap();

    // Wait up to 20 seconds for it to lock and exit by itself.
    let started = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "pm open never locked itself");
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(stdin); // only now do we close the input
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(text(&out.stdout).contains("Locked after 1 second idle"), "got: {}", text(&out.stdout));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hardware_key_option_explains_itself_without_the_feature() {
    // In a build with no hardware-key support, asking for a hardware key must
    // fail with a clear message, and must not create a vault. When a hardware
    // feature IS compiled in, the command instead tries to reach a real key, so
    // this test only applies to the plain build.
    if cfg!(any(feature = "fido2", feature = "yubikey")) {
        return;
    }
    let dir = temp_folder("hw");
    let vault = dir.join("test.vault");
    let out = pm(&vault, &["init", "--hardware-key"], &format!("{MASTER}\n"));
    assert!(!out.status.success());
    // The plain build defaults to the recommended FIDO2 method, so the message
    // points at `--features fido2`.
    assert!(text(&out.stderr).contains("--features fido2"));
    assert!(!vault.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

fn run(exe: &Path, appdata: &Path, args: &[&str], stdin_text: &str) -> Output {
    let mut child = Command::new(exe)
        .env("APPDATA", appdata)
        .arg("--password-stdin")
        .args(args)
        .current_dir(appdata)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pm should start");
    child.stdin.take().unwrap().write_all(stdin_text.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn installed_copy(dir: &Path) -> PathBuf {
    let app = dir.join("app");
    std::fs::create_dir_all(&app).unwrap();
    let exe = app.join(Path::new(env!("CARGO_BIN_EXE_pm-cli")).file_name().unwrap());
    std::fs::copy(env!("CARGO_BIN_EXE_pm-cli"), &exe).unwrap();
    exe
}

fn backup_files(appdata: &Path) -> Vec<PathBuf> {
    let Ok(folders) = std::fs::read_dir(appdata.join("pm").join("backups")) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = folders
        .flat_map(|folder| std::fs::read_dir(folder.unwrap().path()).unwrap())
        .map(|e| e.unwrap().path())
        .collect();
    files.sort_by_key(|f| f.file_name().unwrap().to_owned());
    files
}

#[test]
fn the_default_vault_lives_in_appdata_and_every_save_is_backed_up() {
    let dir = temp_folder("default");
    let exe = installed_copy(&dir);
    let vault = dir.join("pm").join("my-passwords.pmv");
    let master = format!("{MASTER}\n");

    let out = run(&exe, &dir, &["init"], &master);
    assert!(out.status.success(), "init failed: {}", text(&out.stderr));
    assert!(vault.exists());
    assert!(backup_files(&dir).is_empty());

    let before = std::fs::read(&vault).unwrap();
    let out = run(&exe, &dir, &["add", "Email"], &format!("{MASTER}\nfirst-password\n"));
    assert!(out.status.success(), "add failed: {}", text(&out.stderr));
    let backups = backup_files(&dir);
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read(&backups[0]).unwrap(), before);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_vault_next_to_the_program_is_moved_to_appdata_once() {
    let dir = temp_folder("migrate");
    let exe = installed_copy(&dir);
    let old = exe.with_file_name("my-passwords.pmv");
    let vault = dir.join("pm").join("my-passwords.pmv");
    let master = format!("{MASTER}\n");
    assert!(pm(&old, &["init"], &master).status.success());

    let out = run(&exe, &dir, &["list"], &master);
    assert!(out.status.success(), "list failed: {}", text(&out.stderr));
    let told = text(&out.stderr);
    assert!(told.contains("moved") && told.contains(&vault.display().to_string()), "got: {told}");
    assert!(vault.exists() && !old.exists());

    let out = run(&exe, &dir, &["list"], &master);
    assert!(!text(&out.stderr).contains("moved"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_argument_skips_the_move() {
    let dir = temp_folder("argument");
    let exe = installed_copy(&dir);
    let old = exe.with_file_name("my-passwords.pmv");
    std::fs::write(&old, "old").unwrap();
    let chosen = dir.join("chosen.pmv");

    let out =
        run(&exe, &dir, &["--file", chosen.to_str().unwrap(), "init"], &format!("{MASTER}\n"));
    assert!(out.status.success(), "init failed: {}", text(&out.stderr));
    assert!(chosen.exists() && old.exists());
    assert!(!dir.join("pm").join("my-passwords.pmv").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_vault_with_backups_points_to_restore_and_restore_works() {
    let dir = temp_folder("restore");
    let exe = installed_copy(&dir);
    let vault = dir.join("pm").join("my-passwords.pmv");
    let master = format!("{MASTER}\n");
    assert!(run(&exe, &dir, &["init"], &master).status.success());
    let added = format!("{MASTER}\nfirst-password\n");
    assert!(run(&exe, &dir, &["add", "Email"], &added).status.success());
    assert!(run(&exe, &dir, &["add", "Bank"], &added).status.success());
    std::fs::remove_file(&vault).unwrap();

    let out = run(&exe, &dir, &["list"], &master);
    assert!(text(&out.stderr).contains("pm-cli restore"), "got: {}", text(&out.stderr));

    let out = run(&exe, &dir, &["init"], &master);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("pm-cli restore"), "got: {}", text(&out.stderr));
    assert!(!vault.exists(), "init must not create an empty vault here");

    let out = run(&exe, &dir, &["restore"], "\n");
    assert!(out.status.success(), "restore failed: {}", text(&out.stderr));
    assert!(text(&out.stdout).contains("1) "), "got: {}", text(&out.stdout));
    assert!(!vault.exists(), "an empty answer must change nothing");

    let out = run(&exe, &dir, &["restore"], "1\n");
    assert!(out.status.success(), "restore failed: {}", text(&out.stderr));
    let out = run(&exe, &dir, &["list"], &master);
    assert!(text(&out.stdout).contains("Email"), "got: {}", text(&out.stdout));

    let before = std::fs::read(&vault).unwrap();
    let count = backup_files(&dir).len();
    assert!(run(&exe, &dir, &["restore"], "1\n").status.success());
    let backups = backup_files(&dir);
    assert_eq!(backups.len(), count + 1);
    assert_eq!(std::fs::read(backups.last().unwrap()).unwrap(), before);

    let out = run(&exe, &dir, &["restore"], "99\n");
    assert!(!out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_new_starts_over_on_request() {
    let dir = temp_folder("startover");
    let exe = installed_copy(&dir);
    let vault = dir.join("pm").join("my-passwords.pmv");
    let master = format!("{MASTER}\n");
    assert!(run(&exe, &dir, &["init"], &master).status.success());
    assert!(run(&exe, &dir, &["add", "Email"], &format!("{MASTER}\npw\n")).status.success());
    std::fs::remove_file(&vault).unwrap();

    let out = run(&exe, &dir, &["init", "--new"], &master);
    assert!(out.status.success(), "init --new failed: {}", text(&out.stderr));
    assert!(vault.exists());
    assert_eq!(backup_files(&dir).len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}
