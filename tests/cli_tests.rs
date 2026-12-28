use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const MASTER: &str = "my test master password";

fn temp_folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-cli-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// A command that fails early may exit before it reads its input.
fn send(child: &mut Child, text: &str) {
    match child.stdin.take().unwrap().write_all(text.as_bytes()) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => panic!("couldn't send the input: {e}"),
        _ => {}
    }
}

fn pm(vault: &Path, args: &[&str], stdin_text: &str) -> Output {
    let mut child = start(vault, args);
    send(&mut child, stdin_text);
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
    let mut command = Command::new(exe);
    command
        .env("APPDATA", appdata)
        .arg("--password-stdin")
        .args(args)
        .current_dir(appdata)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = loop {
        match command.spawn() {
            // On Linux, a program that another test starts at this moment can still
            // hold the copy open for writing.
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            child => break child.expect("pm should start"),
        }
    };
    send(&mut child, stdin_text);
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
    assert!(text(&out.stdout).contains("pm-cli passwd"), "got: {}", text(&out.stdout));
    let out = run(&exe, &dir, &["list"], &master);
    assert!(text(&out.stdout).contains("Email"), "got: {}", text(&out.stdout));

    let before = std::fs::read(&vault).unwrap();
    let count = backup_files(&dir).len();
    assert!(run(&exe, &dir, &["restore"], "1\n").status.success());
    let backups = backup_files(&dir);
    assert_eq!(backups.len(), count, "the file is already the newest backup");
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

fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn start(vault: &Path, args: &[&str]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_pm-cli"))
        .env("APPDATA", vault.parent().unwrap())
        .arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("pm should start")
}

// Reads what a running command prints until `wanted` shows up. On another thread,
// so that a command that never says it fails the test instead of hanging it.
fn wait_for(child: &mut Child, wanted: &str) {
    let mut out = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    let looking_for = wanted.to_string();
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut byte = [0];
        while !text(&seen).contains(&looking_for) && out.read(&mut byte).unwrap_or(0) == 1 {
            seen.push(byte[0]);
        }
        let _ = sender.send((out, text(&seen)));
    });
    let Ok((out, seen)) = receiver.recv_timeout(Duration::from_secs(60)) else {
        let _ = child.kill();
        panic!("it never said \"{wanted}\"");
    };
    assert!(seen.contains(wanted), "it ended after: {seen}");
    child.stdout = Some(out);
}

// A new vault in its own folder, with a copy of a fixture beside it.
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
        // The Bitwarden file has a note and a folder, which have no place in pm.
        let advice = if label == "Bitwarden" { "Keep " } else { "Now delete " };
        assert!(stdout.contains(&format!("\n{advice}{}", csv.display())), "{stdout}");
        assert!(stdout.contains("unencrypted"), "{stdout}");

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
fn import_names_the_columns_and_rows_it_leaves_out() {
    let (dir, vault, csv) = vault_with_csv("import-left-out", "chrome.csv");
    // The header LastPass writes.
    std::fs::write(
        &csv,
        "url,username,password,totp,extra,name,grouping,fav\n\
         https://a.example,me,fake-pw,JBSWY3DP,,Site A,Work,0\n\
         http://sn,,,,some text,A Note,,\n",
    )
    .unwrap();
    let out = pm(&vault, &["import", csv.to_str().unwrap()], &format!("{MASTER}\nn\n"));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Reading a generic CSV export."), "{stdout}");
    assert!(stdout.contains("Not imported: the column \"grouping\" (1 login)"), "{stdout}");
    assert!(stdout.contains("Not imported: line 3, A Note: no password"), "{stdout}");
    assert!(stdout.contains("Import 1 login, skip 1 unusable row, leave out 1 column?"));
    assert!(!stdout.contains("fake-pw") && !stdout.contains("JBSWY3DP"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_says_to_keep_the_file_when_saving_fails() {
    let (dir, vault, csv) = vault_with_csv("import-unsaved", "chrome.csv");
    let before = std::fs::read(&vault).unwrap();
    // A folder where the temporary file goes makes the save fail.
    std::fs::create_dir_all(dir.join("test.vault.tmp").join("in the way")).unwrap();
    let out = pm(&vault, &["import", csv.to_str().unwrap(), "--yes"], &format!("{MASTER}\n"));
    assert!(!out.status.success());
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(stderr.contains(&format!("Keep {}", csv.display())), "{stderr}");
    assert!(!stdout.contains("delete") && !stderr.contains("delete"));
    assert!(!stdout.contains("Imported"));
    assert_eq!(std::fs::read(&vault).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn import_leaves_no_copy_of_the_csv_and_keeps_it_for_the_user_to_delete() {
    let (dir, vault, csv) = vault_with_csv("import-files", "bitwarden.csv");
    let before = std::fs::read(&csv).unwrap();
    let out = pm(&vault, &["import", csv.to_str().unwrap(), "--yes"], &format!("{MASTER}\n"));
    assert!(out.status.success());
    assert_eq!(std::fs::read(&csv).unwrap(), before);
    let files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .filter(|name| name.contains("csv"))
        .collect();
    assert_eq!(files, ["bitwarden.csv"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn names_and_messages_cannot_send_codes_to_the_terminal() {
    let dir = temp_folder("escape");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    // The import cleans names, so these come from `add`, like ones from a sync.
    let (name, user) = ("Bank\x1b]0;x\x07", "me\u{202e}\r\nFake  (row)");
    let password = "p\x1b[31mw";
    let out = pm(&vault, &["add", name, "-u", user], &format!("{MASTER}\n{password}\n"));
    assert!(out.status.success(), "add failed: {}", text(&out.stderr));

    let safe = |out: &Output| {
        let all = text(&out.stdout) + &text(&out.stderr);
        let bad = |c: char| (c.is_control() && c != '\n') || c == '\u{202e}';
        assert!(!all.contains(bad), "{all:?}");
        all.lines().filter(|line| line.contains("Bank")).count()
    };
    let listed = pm(&vault, &["list"], &master);
    assert_eq!(safe(&listed), 1);
    assert_eq!(text(&listed.stdout).lines().count(), 1, "{}", text(&listed.stdout));
    safe(&out);
    safe(&pm(&vault, &["health"], &master));
    safe(&pm(&vault, &["totp", name], &master));
    safe(&pm(&vault, &["get", "\x1b[2JBank\nx"], &master));
    safe(&pm(&vault, &["open"], &format!("{MASTER}\nlist\n\x1b[2J\nget \x1b[2J\n")));
    safe(&pm(&dir.join("no\x1b[2J.vault"), &["list"], &master));

    // What `get --show` pipes to another program has to be the password itself.
    let out = pm(&vault, &["get", name, "--show"], &master);
    assert_eq!(text(&out.stdout), format!("{password}\n"));

    safe(&pm(&vault, &["remove", name], &master));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn two_programs_saving_at_once_lose_nothing() {
    let dir = temp_folder("both");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());

    let adding = |who: &'static str| {
        let vault = vault.clone();
        std::thread::spawn(move || {
            for i in 0..4 {
                let out = pm(&vault, &["add", &format!("{who}{i}"), "-g"], &format!("{MASTER}\n"));
                assert!(out.status.success(), "{}", text(&out.stderr));
            }
        })
    };
    let both = [adding("one"), adding("two")];
    both.into_iter().for_each(|t| t.join().unwrap());
    let listed = text(&pm(&vault, &["list"], &master).stdout);
    assert_eq!(listed.lines().count(), 8, "{listed}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_save_keeps_what_was_saved_since_the_unlock() {
    let (dir, vault, csv) = vault_with_csv("stale", "chrome.csv");
    let master = format!("{MASTER}\n");
    let mut import = start(&vault, &["import", csv.to_str().unwrap()]);
    let mut stdin = import.stdin.take().unwrap();
    writeln!(stdin, "{MASTER}").unwrap();
    wait_for(&mut import, "Import 3 logins?");

    // The import is waiting for an answer, so its copy of the vault is old now.
    assert!(pm(&vault, &["add", "Late", "-g"], &master).status.success());
    writeln!(stdin, "y").unwrap();
    let out = import.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let listed = text(&pm(&vault, &["list"], &master).stdout);
    assert!(listed.contains("Late") && listed.contains("Example Shop"), "{listed}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_master_password_meanwhile_stops_the_save() {
    let (dir, vault, csv) = vault_with_csv("rekeyed", "chrome.csv");
    let mut import = start(&vault, &["import", csv.to_str().unwrap()]);
    let mut stdin = import.stdin.take().unwrap();
    writeln!(stdin, "{MASTER}").unwrap();
    wait_for(&mut import, "Import 3 logins?");

    let changed = pm(&vault, &["passwd"], &format!("{MASTER}\na newer master password\n"));
    assert!(changed.status.success(), "{}", text(&changed.stderr));
    let before = std::fs::read(&vault).unwrap();
    writeln!(stdin, "y").unwrap();
    let out = import.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("changed by another program"), "{}", text(&out.stderr));
    assert_eq!(std::fs::read(&vault).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_change_is_saved_and_reported_when_the_backup_fails() {
    let dir = temp_folder("no-backup");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    // A file where the backups folder goes.
    std::fs::create_dir_all(dir.join("pm")).unwrap();
    std::fs::write(dir.join("pm").join("backups"), "in the way").unwrap();

    let out = pm(&vault, &["add", "Email", "-g"], &master);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let warned = text(&out.stderr);
    assert!(warned.contains("backup") && warned.contains("was saved"), "{warned}");
    assert!(text(&pm(&vault, &["list"], &master).stdout).contains("Email"));

    // A new master password is the one change that needs the way back.
    let before = std::fs::read(&vault).unwrap();
    let out = pm(&vault, &["passwd"], &format!("{MASTER}\na newer master password\n"));
    assert!(!out.status.success());
    assert!(!text(&out.stdout).contains("Master password changed"));
    assert_eq!(std::fs::read(&vault).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_replaces_a_login_only_when_told_and_only_what_is_given() {
    let dir = temp_folder("replace");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    let show = |name| text(&pm(&vault, &["get", name, "--show"], &master).stdout);
    let code_works = || {
        let out = pm(&vault, &["totp", "Email"], &master);
        out.status.success() && text(&out.stdout).starts_with("Email: ")
    };
    assert!(pm(&vault, &["init"], &master).status.success());
    let first = ["add", "Email", "-u", "alex", "--url", "https://a.example"];
    assert!(pm(&vault, &first, &format!("{MASTER}\nfirst-password\n")).status.success());
    let out = pm(&vault, &["totp", "Email", "--set"], &format!("{MASTER}\nJBSWY3DPEHPK3PXP\n"));
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(code_works());

    // It stops before asking for a password.
    let before = std::fs::read(&vault).unwrap();
    for extra in [None, Some("-g")] {
        let args: Vec<&str> = ["add", "email"].into_iter().chain(extra).collect();
        let out = pm(&vault, &args, &master);
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("--replace"), "{}", text(&out.stderr));
    }
    assert_eq!(std::fs::read(&vault).unwrap(), before);

    // No password given: it stays, and so does everything else.
    let out = pm(&vault, &["add", "email", "--replace", "-u", "sam"], &format!("{MASTER}\n\n"));
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("Updated"));
    assert_eq!(show("Email"), "first-password\n");
    assert_eq!(text(&pm(&vault, &["list"], &master).stdout), "Email  (sam)\n");
    assert!(code_works());

    let out = pm(&vault, &["add", "Email", "--replace", "-g"], &master);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_ne!(show("Email"), "first-password\n");
    assert_eq!(text(&pm(&vault, &["list"], &master).stdout), "Email  (sam)\n");
    assert!(code_works());

    let out = pm(&vault, &["add", "Email", "--replace"], &format!("{MASTER}\n\n"));
    assert!(text(&out.stdout).contains("Nothing was changed"));

    // --replace also saves a login that isn't there yet.
    let new = format!("{MASTER}\nbank-password\n");
    let out = pm(&vault, &["add", "Bank", "--replace"], &new);
    assert!(text(&out.stdout).contains("Saved Bank."), "{}", text(&out.stdout));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_stops_when_another_program_saves_that_name_first() {
    let dir = temp_folder("taken");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    let mut slow = start(&vault, &["add", "Email"]);
    writeln!(slow.stdin.as_mut().unwrap(), "{MASTER}").unwrap();
    // Nothing tells when it has unlocked. If it is slower than this, it finds the
    // name before it asks, and has to stop just the same.
    std::thread::sleep(Duration::from_secs(3));
    let first = format!("{MASTER}\nfirst-password\n");
    assert!(pm(&vault, &["add", "Email"], &first).status.success());

    send(&mut slow, "second-password\n");
    let out = slow.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("--replace"), "{}", text(&out.stderr));
    let shown = pm(&vault, &["get", "Email", "--show"], &master);
    assert_eq!(text(&shown.stdout), "first-password\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_refuses_an_empty_name_or_password() {
    let dir = temp_folder("empty");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    for (args, given) in [
        (&["add", "Email"][..], ""),
        (&["add", "Email"], "\n"),
        (&["add", "Email", "--replace"], "\n"),
        (&["add", "  ", "-g"], ""),
    ] {
        let out = pm(&vault, args, &format!("{MASTER}\n{given}"));
        assert!(!out.status.success(), "{args:?}");
    }
    assert!(text(&pm(&vault, &["list"], &master).stdout).contains("No passwords saved yet"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_master_password_offers_to_delete_the_backups_the_old_one_opens() {
    let dir = temp_folder("passwd");
    let vault = dir.join("test.vault");
    const NEWER: &str = "a newer master password";
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    assert!(pm(&vault, &["add", "Email", "-g"], &master).status.success());

    // A copy at another location, with a backup of its own.
    let copy = dir.join("copy.vault");
    std::fs::copy(&vault, &copy).unwrap();
    assert!(pm(&copy, &["add", "Bank", "-g"], &master).status.success());
    let of_the_copy = |f: &PathBuf| f.file_name().unwrap().to_string_lossy().starts_with("copy.");
    assert_eq!(backup_files(&dir).iter().filter(|f| of_the_copy(f)).count(), 1);

    // No answer means no.
    let out = pm(&vault, &["passwd"], &format!("{MASTER}\n{NEWER}\n"));
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(stdout.contains("Master password changed."), "{stdout}");
    assert!(stdout.contains("still opens 2 backups of this file"), "{stdout}");
    assert!(stdout.contains("1 backup from another location"), "{stdout}");
    assert!(stdout.contains("Kept them."), "{stdout}");
    assert_eq!(backup_files(&dir).len(), 3);

    assert!(!pm(&vault, &["list"], &master).status.success());
    let listed = pm(&vault, &["list"], &format!("{NEWER}\n"));
    assert!(text(&listed.stdout).contains("Email"));

    // The two kept ones open with neither password now, so they are a question
    // of their own.
    const THIRD: &str = "a third master password";
    let out = pm(&vault, &["passwd"], &format!("{NEWER}\n{THIRD}\ny\n"));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Deleted 1 backup."), "{stdout}");
    assert!(stdout.contains("2 backups of this location"), "{stdout}");
    assert!(stdout.contains("the old or the new master"), "{stdout}");
    assert!(stdout.contains("Kept them."), "{stdout}");
    assert_eq!(backup_files(&dir).len(), 3);

    let out = pm(&vault, &["passwd"], &format!("{THIRD}\n{MASTER}\ny\ny\n"));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Deleted 2 backups."), "{stdout}");
    let left = backup_files(&dir);
    assert_eq!(left.len(), 1);
    assert_eq!(left.iter().filter(|f| of_the_copy(f)).count(), 1);
    assert!(pm(&vault, &["list"], &master).status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_leaves_a_file_alone_that_appears_while_it_asks() {
    let dir = temp_folder("init-race");
    let vault = dir.join("test.vault");
    let mut init = start(&vault, &["init"]);
    wait_for(&mut init, "Choose a master password");
    std::fs::write(&vault, "someone else's file").unwrap();
    send(&mut init, &format!("{MASTER}\n"));
    let out = init.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("in the meantime"), "{}", text(&out.stderr));
    assert_eq!(std::fs::read(&vault).unwrap(), b"someone else's file");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_password_file_in_the_current_folder_is_named_but_not_used() {
    let dir = temp_folder("notice");
    let exe = installed_copy(&dir);
    let old = dir.join("my-passwords.pmv");
    let master = format!("{MASTER}\n");
    assert!(pm(&old, &["init"], &master).status.success());
    let before = std::fs::read(&old).unwrap();

    let out = run(&exe, &dir, &["list"], &master);
    let told = text(&out.stderr);
    assert!(!out.status.success());
    assert!(told.contains("Another password file was found at"), "{told}");
    assert!(told.contains("--file my-passwords.pmv"), "{told}");
    assert!(run(&exe, &dir, &["--file", "my-passwords.pmv", "list"], &master).status.success());

    // Never on stdout, where a script reads the answer.
    assert!(run(&exe, &dir, &["init"], &master).status.success());
    let out = run(&exe, &dir, &["list"], &master);
    assert!(text(&out.stderr).contains("Another password file"));
    assert_eq!(text(&out.stdout).lines().count(), 1, "{}", text(&out.stdout));
    assert_eq!(std::fs::read(&old).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

// One that was free a moment ago.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct SyncServer {
    child: Child,
    url: String,
}

impl SyncServer {
    fn start(data: &Path) -> SyncServer {
        let port = free_port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_pm-server"))
            .env_remove("PM_SERVER_TOKEN")
            .args(["--addr", &format!("127.0.0.1:{port}"), "--data"])
            .arg(data)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(&mut child, "listening on");
        SyncServer { child, url: format!("http://127.0.0.1:{port}") }
    }
}

impl Drop for SyncServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn sync_says_what_it_did_and_exits_with_3_when_you_have_to_choose() {
    let dir = temp_folder("sync");
    let master = format!("{MASTER}\n");
    let (one, two) = (dir.join("one.vault"), dir.join("two.vault"));
    let server = SyncServer::start(&dir.join("server"));
    let first_time = ["sync", "--url", server.url.as_str()];

    assert!(pm(&one, &["init"], &master).status.success());
    let out = pm(&one, &first_time, "");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    assert!(said.contains(&format!("Uploaded your vault to {}.", server.url)), "{said}");
    assert!(text(&pm(&two, &first_time, "").stdout).contains("Downloaded the vault"));
    assert!(text(&pm(&two, &["sync"], "").stdout).contains("Already in sync"));

    // Both change it.
    assert!(pm(&one, &["add", "FromOne", "-g"], &master).status.success());
    assert!(pm(&two, &["add", "FromTwo", "-g"], &master).status.success());
    assert!(pm(&one, &["sync"], "").status.success());
    let ours = std::fs::read(&two).unwrap();
    let out = pm(&two, &["sync"], "");
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("Nothing was moved") && said.contains("--push"), "{said}");
    assert!(said.contains("--pull"), "{said}");
    assert_eq!(std::fs::read(&two).unwrap(), ours);

    let out = pm(&two, &["sync", "--pull"], "");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let said = text(&out.stdout);
    let kept = said.lines().find_map(|l| l.strip_prefix("Your previous copy was saved to "));
    let kept = kept.unwrap().trim_end_matches('.');
    assert_eq!(std::fs::read(kept).unwrap(), ours);
    assert!(text(&pm(&two, &["list"], &master).stdout).contains("FromOne"));

    // Any error is 1.
    drop(server);
    let out = pm(&two, &["sync"], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("couldn't reach the sync server"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_offers_no_download_from_a_server_that_lost_its_copy() {
    let dir = temp_folder("sync-empty");
    let vault = dir.join("test.vault");
    let data = dir.join("server");
    let server = SyncServer::start(&data);
    assert!(pm(&vault, &["init"], &format!("{MASTER}\n")).status.success());
    assert!(pm(&vault, &["sync", "--url", server.url.as_str()], "").status.success());
    std::fs::remove_dir_all(&data).unwrap();

    let out = pm(&vault, &["sync"], "");
    let said = text(&out.stdout);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("The server has no vault") && !said.contains("--pull"), "{said}");
    let out = pm(&vault, &["sync", "--push"], "");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(pm(&vault, &["sync"], "").status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_open_session_follows_the_file() {
    let dir = temp_folder("follow");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    let mut open = start(&vault, &["open"]);
    let mut stdin = open.stdin.take().unwrap();
    writeln!(stdin, "{MASTER}\nlist").unwrap();
    wait_for(&mut open, "(empty)");

    assert!(pm(&vault, &["add", "Late", "-g"], &master).status.success());
    writeln!(stdin, "list").unwrap();
    wait_for(&mut open, "read again");
    wait_for(&mut open, "Late\n");

    // The key it holds no longer fits, so it can't tell what is in there.
    let changed = pm(&vault, &["passwd"], &format!("{MASTER}\na newer master password\n"));
    assert!(changed.status.success());
    writeln!(stdin, "show Late").unwrap();
    let out = open.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("this was locked"), "{}", text(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}

struct Connector {
    child: Child,
    port: u16,
    token: String,
}

impl Connector {
    fn start(vault: &Path, args: &[&str]) -> Connector {
        let port = free_port();
        let mut child = start(vault, &[&["connect", "--port", &port.to_string()], args].concat());
        writeln!(child.stdin.as_mut().unwrap(), "{MASTER}").unwrap();
        wait_for(&mut child, "paste this token:\n  ");
        let mut token = [0; 64];
        child.stdout.as_mut().unwrap().read_exact(&mut token).unwrap();
        wait_for(&mut child, "Press Ctrl-C");
        Connector { child, port, token: text(&token) }
    }

    fn logins(&self, token: &str) -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        write!(
            stream,
            "GET /logins?origin=https://shop.example HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Origin: chrome-extension://abc\r\nAuthorization: Bearer {token}\r\n\
             Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        answer
    }

    fn wait_until(&self, token: &str, wanted: &str) {
        let started = Instant::now();
        while !self.logins(token).contains(wanted) {
            assert!(started.elapsed() < Duration::from_secs(60), "it never answered {wanted}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Connector {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_connector_follows_the_file_and_locks_when_its_key_changes() {
    let dir = temp_folder("connect");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    let add = |name| {
        let out = pm(&vault, &["add", name, "-g", "--url", "https://shop.example"], &master);
        assert!(out.status.success(), "{}", text(&out.stderr));
    };
    assert!(pm(&vault, &["init"], &master).status.success());
    add("First");

    let mut connector = Connector::start(&vault, &[]);
    let token = connector.token.clone();
    let answer = connector.logins(&token);
    assert!(answer.contains("First") && !answer.contains("password"), "{answer}");
    assert!(!connector.logins("wrong").contains("First"));

    add("Second");
    wait_for(&mut connector.child, "2 logins ready now");
    assert!(connector.logins(&token).contains("Second"));

    let changed = pm(&vault, &["passwd"], &format!("{MASTER}\na newer master password\n"));
    assert!(changed.status.success());
    wait_for(&mut connector.child, "Locked because the password file was replaced");
    let answer = connector.logins(&token);
    assert!(answer.contains("\"unlocked\":false") && !answer.contains("First"), "{answer}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_replaced_under_the_connector_is_backed_up_with_its_logins() {
    let dir = temp_folder("connect-replaced");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    assert!(pm(&vault, &["add", "First", "-g"], &master).status.success());
    let older = std::fs::read(&vault).unwrap();
    assert!(pm(&vault, &["add", "Second", "-g"], &master).status.success());

    let mut connector = Connector::start(&vault, &[]);
    std::fs::write(&vault, &older).unwrap();
    wait_for(&mut connector.child, "1 login ready now");

    let newest = backup_files(&dir).pop().unwrap();
    let listed = text(&pm(&newest, &["list"], &master).stdout);
    assert!(listed.contains("First") && listed.contains("Second"), "{listed}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_connector_still_locks_when_nothing_reads_its_output() {
    let dir = temp_folder("connect-quiet");
    let vault = dir.join("test.vault");
    let master = format!("{MASTER}\n");
    assert!(pm(&vault, &["init"], &master).status.success());
    let mut connector = Connector::start(&vault, &[]);
    let token = connector.token.clone();
    drop(connector.child.stdout.take());

    let added = pm(&vault, &["add", "Later", "-g", "--url", "https://shop.example"], &master);
    assert!(added.status.success(), "{}", text(&added.stderr));
    connector.wait_until(&token, "Later");
    let changed = pm(&vault, &["passwd"], &format!("{MASTER}\na newer master password\n"));
    assert!(changed.status.success(), "{}", text(&changed.stderr));
    connector.wait_until(&token, "\"unlocked\":false");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_connector_keeps_its_token_until_it_is_reset() {
    let dir = temp_folder("token");
    let vault = dir.join("test.vault");
    assert!(pm(&vault, &["init"], &format!("{MASTER}\n")).status.success());

    let mut first = Connector::start(&vault, &[]);
    let old = first.token.clone();
    // Nothing on disk gives it away.
    for file in std::fs::read_dir(&dir).unwrap().map(|f| f.unwrap().path()) {
        if file.is_file() {
            assert!(!text(&std::fs::read(&file).unwrap()).contains(&old), "{}", file.display());
        }
    }
    assert_eq!(Connector::start(&vault, &[]).token, old);

    let second = Connector::start(&vault, &["--reset-token"]);
    assert_ne!(second.token, old);
    assert!(second.logins(&old).contains("401"));
    // The one that was running takes the new token too.
    wait_for(&mut first.child, "The token was reset");
    assert!(first.logins(&old).contains("401"));
    assert!(first.logins(&second.token).contains("200"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn help_describes_the_commands_and_options() {
    let help = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_pm-cli")).args(args).output().unwrap();
        assert!(out.status.success());
        text(&out.stdout)
    };
    let all = help(&["--help"]);
    for line in ["restore ", "add ", "sync ", "connect "] {
        let shown = all.lines().find(|l| l.trim_start().starts_with(line)).unwrap();
        assert!(shown.trim().len() > line.len() + 10, "{shown}");
    }
    assert!(help(&["add", "--help"]).contains("only what you give here"));
    assert!(help(&["init", "--help"]).contains("there are backups"));
}

#[test]
fn generate_prints_only_the_secret_to_standard_output() {
    let nowhere = Path::new("not-used");
    let made = pm(nowhere, &["generate"], "");
    assert_eq!(text(&made.stdout).trim_end().len(), 20);
    assert_eq!(text(&made.stderr).trim_end(), "About 123 bits of strength.");

    let made = pm(nowhere, &["generate", "--words"], "");
    let phrase = text(&made.stdout);
    assert!(phrase.matches('-').count() >= 5 && phrase.lines().count() == 1, "got: {phrase}");
    assert_eq!(text(&made.stderr).trim_end(), "About 77 bits of strength.");

    let args = ["generate", "--words", "4", "--separator", "_", "--capitals", "--number"];
    let made = pm(nowhere, &args, "");
    let phrase = text(&made.stdout);
    assert_eq!(phrase.matches('_').count(), 3, "got: {phrase}");
    assert!(phrase.starts_with(|c: char| c.is_ascii_uppercase()));
    assert_eq!(phrase.chars().filter(char::is_ascii_digit).count(), 1);

    for wrong in [
        &["generate", "--words", "3"][..],
        &["generate", "--words", "11"],
        &["generate", "--words", "6", "--length", "30"],
        &["generate", "--words", "6", "--no-digits"],
        &["generate", "--separator", "dot"],
        &["generate", "--words", "6", "--separator", "x"],
        &["generate", "--capitals"],
    ] {
        let refused = pm(nowhere, wrong, "");
        assert_eq!(refused.status.code(), Some(2), "{wrong:?}");
        assert!(refused.stdout.is_empty());
    }
}
