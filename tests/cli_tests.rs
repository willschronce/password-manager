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
