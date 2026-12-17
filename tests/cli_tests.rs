//! Tests that run the real `pm` program, the same way you would by hand.
//!
//! Cargo builds `pm` before running these and tells us where it is through
//! `CARGO_BIN_EXE_pm-cli`. Instead of typing passwords at a hidden prompt, the
//! tests use the hidden `--password-stdin` option and send them in as lines.
//!
//! These use the real, heavy Argon2id settings, so each unlock takes about a
//! second. That's why these tests are a little slower than the others.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const MASTER: &str = "my test master password";

/// A fresh, empty folder for one test, so tests don't trip over each other.
fn temp_folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-cli-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run `pm` with these arguments, feed it `stdin_text`, and wait for it.
fn pm(vault: &Path, args: &[&str], stdin_text: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pm-cli"))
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

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// A new vault in its own folder, with a copy of a fixture beside it.
fn vault_with_csv(name: &str, fixture_name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let dir = temp_folder(name);
    let vault = dir.join("test.vault");
    assert!(pm(&vault, &["init"], &format!("{MASTER}\n")).status.success());
    let csv = dir.join(fixture_name);
    std::fs::copy(fixture(fixture_name), &csv).unwrap();
    (dir, vault, csv)
}

#[test]
fn import_reads_each_export_format_and_skips_what_is_already_there() {
    let master = format!("{MASTER}\n");
    for (file, label, names, secret) in [
        (
            "chrome.csv",
            "Chrome/Edge",
            ["Example Shop", "Example News", "bank.example.org"],
            "fake-chrome-pass-1",
        ),
        (
            "firefox.csv",
            "Firefox",
            ["mail.example.com", "chat.example.net", ""],
            "fake-firefox-pass-1",
        ),
        ("bitwarden.csv", "Bitwarden", ["Fake Forum", "Fake Wiki", ""], "fake-bw-pass-1"),
    ] {
        let (dir, vault, csv) = vault_with_csv(&format!("import-{label:.3}"), file);
        let out = pm(&vault, &["import", csv.to_str().unwrap(), "--yes"], &master);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(out.status.success(), "{file}: {stderr}");
        assert!(stdout.contains(&format!("Reading a {label} export.")), "{stdout}");
        assert!(stdout.contains("Now delete") && stdout.contains("unencrypted"), "{stdout}");

        let listed = text(&pm(&vault, &["list"], &master).stdout);
        for name in names.iter().filter(|n| !n.is_empty()) {
            assert!(listed.contains(name), "{file}: {name} missing from {listed}");
        }
        let shown = pm(&vault, &["get", names[0], "--show"], &master);
        assert!(text(&shown.stdout).contains(secret), "{file}");

        // Passwords are never printed by the import or stored readably.
        assert!(!stdout.contains("fake-") && !stderr.contains("fake-"));
        assert!(!std::fs::read(&vault).unwrap().windows(5).any(|w| w == b"fake-"));

        // Running it again finds nothing new.
        let again = pm(&vault, &["import", csv.to_str().unwrap(), "--yes"], &master);
        assert!(text(&again.stdout).contains("Nothing new to import"), "{file}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn import_shows_the_question_and_does_nothing_unless_told_yes() {
    let (dir, vault, csv) = vault_with_csv("import-ask", "chrome.csv");
    let csv = csv.to_str().unwrap();

    let out = pm(&vault, &["import", csv], &format!("{MASTER}\nn\n"));
    assert!(text(&out.stdout).contains("Import 3 logins?"), "{}", text(&out.stdout));
    assert!(text(&out.stdout).contains("Nothing was imported."));
    let listed = text(&pm(&vault, &["list"], &format!("{MASTER}\n")).stdout);
    assert!(listed.contains("No passwords saved yet"));

    let out = pm(&vault, &["import", csv], &format!("{MASTER}\ny\n"));
    assert!(out.status.success() && text(&out.stdout).contains("Imported 3 logins."));

    // With two already saved the question says what it will skip.
    assert!(pm(&vault, &["remove", "bank.example.org"], &format!("{MASTER}\n")).status.success());
    let out = pm(&vault, &["import", csv], &format!("{MASTER}\nn\n"));
    assert!(text(&out.stdout).contains("Import 1 login, skip 2 duplicates?"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_refuses_other_files_before_asking_for_the_master_password() {
    let dir = temp_folder("import-bad");
    let vault = dir.join("test.vault");
    assert!(pm(&vault, &["init"], &format!("{MASTER}\n")).status.success());
    let before = std::fs::read(&vault).unwrap();

    let notes = dir.join("notes.csv");
    std::fs::write(&notes, "colour,size\nsecret-word,large\n").unwrap();
    // No master password is sent: it must fail on the file, not wait for one.
    let out = pm(&vault, &["import", notes.to_str().unwrap()], "");
    assert!(!out.status.success());
    let err = text(&out.stderr);
    assert!(err.contains("doesn't look like"), "{err}");
    assert!(!err.contains("secret-word"));

    let missing = pm(&vault, &["import", dir.join("nope.csv").to_str().unwrap()], "");
    assert!(!missing.status.success() && text(&missing.stderr).contains("couldn't read"));
    assert_eq!(std::fs::read(&vault).unwrap(), before, "the vault must be untouched");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_leaves_no_copy_of_the_csv_and_keeps_it_for_the_user_to_delete() {
    let (dir, vault, csv) = vault_with_csv("import-files", "bitwarden.csv");
    let before = std::fs::read(&csv).unwrap();
    let out = pm(&vault, &["import", csv.to_str().unwrap(), "--yes"], &format!("{MASTER}\n"));
    assert!(out.status.success());
    assert_eq!(std::fs::read(&csv).unwrap(), before);
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    files.sort();
    assert_eq!(files, ["bitwarden.csv", "test.vault"]);
    let _ = std::fs::remove_dir_all(&dir);
}
