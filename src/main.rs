use std::error::Error;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use password_manager::{
    DEFAULT_IDLE_TIMEOUT, Entry, HardwareKey, KdfParams, PasswordOptions, Session, Vault, backup,
    browser, clipboard, connect_hardware_key, default_hardware_method, generate_password,
    generate_password_with, health, import, location,
};

type AppResult<T> = Result<T, Box<dyn Error>>;

const CLIPBOARD_SECONDS: u64 = clipboard::CLIPBOARD_CLEAR_AFTER.as_secs();

const MIN_MASTER_LENGTH: usize = 12;

// The commands and options. Clap reads these definitions and builds the
// parser, the error messages and the --help text for us. The `///` comments
// become the help text, so they're written for the person using the app.

#[derive(Parser)]
#[command(name = "pm-cli", version)]
struct Cli {
    #[arg(long, global = true, alias = "vault")]
    file: Option<PathBuf>,

    #[arg(long, global = true, hide = true)]
    password_stdin: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init {
        #[arg(long)]
        hardware_key: bool,
        #[arg(long)]
        new: bool,
    },
    Restore,
    Add {
        name: String,
        #[arg(short, long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(short, long)]
        generate: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
    },
    List,
    Get {
        name: String,
        #[arg(long)]
        show: bool,
    },
    Import {
        csv: PathBuf,
        #[arg(short, long)]
        yes: bool,
    },
    Remove {
        name: String,
    },
    Totp {
        name: String,
        #[arg(long)]
        set: bool,
        #[arg(long)]
        remove: bool,
    },
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
    },
    Health {
        #[arg(long)]
        check_breaches: bool,
    },
    Sync {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        push: bool,
        #[arg(long)]
        pull: bool,
    },
    Passwd,
    Open {
        #[arg(long, default_value_t = 5)]
        idle_minutes: u64,
        #[arg(long, hide = true)]
        idle_seconds: Option<u64>,
    },
    Connect {
        #[arg(long, default_value_t = 15)]
        idle_minutes: u64,
    },
}

// Starting point

fn main() -> ExitCode {
    // Clap reads the command line. If it's wrong, clap prints help and exits.
    let cli = Cli::parse();
    let mut input = Input { from_stdin: cli.password_stdin };

    let file = match &cli.command {
        Command::Generate { .. } => PathBuf::new(),
        _ => {
            let startup = location::startup(cli.file.clone());
            if let Some(message) = startup.message {
                eprintln!("{message}");
            }
            startup.vault
        }
    };

    // `match` picks the code to run for the command you typed.
    let result = match &cli.command {
        Command::Init { hardware_key, new } => run_init(&file, &mut input, *hardware_key, *new),
        Command::Restore => run_restore(&file),
        Command::Add { name, username, url, notes, generate, length, no_digits, no_symbols } => {
            let entry = Entry {
                name: name.clone(),
                username: username.clone(),
                password: String::new(), // filled in by run_add
                url: url.clone(),
                notes: notes.clone(),
                totp_secret: String::new(),
                updated_at: 0, // stamped with the current time by add_entry
            };
            let opts = PasswordOptions { digits: !no_digits, symbols: !no_symbols };
            run_add(&file, &mut input, entry, *generate, *length, opts)
        }
        Command::List => run_list(&file, &mut input),
        Command::Get { name, show } => run_get(&file, &mut input, name, *show),
        Command::Import { csv, yes } => run_import(&file, &mut input, csv, *yes),
        Command::Remove { name } => run_remove(&file, &mut input, name),
        Command::Totp { name, set, remove } => run_totp(&file, &mut input, name, *set, *remove),
        Command::Generate { length, no_digits, no_symbols } => {
            let opts = PasswordOptions { digits: !no_digits, symbols: !no_symbols };
            println!("{}", generate_password_with(*length, opts).as_str());
            Ok(())
        }
        Command::Health { check_breaches } => run_health(&file, &mut input, *check_breaches),
        Command::Sync { url, push, pull } => run_sync(&file, url.as_deref(), *push, *pull),
        Command::Passwd => run_passwd(&file, &mut input),
        Command::Open { idle_minutes, idle_seconds } => {
            let timeout = match idle_seconds {
                Some(s) => Duration::from_secs(*s),
                None if *idle_minutes == 5 => DEFAULT_IDLE_TIMEOUT,
                None => Duration::from_secs(idle_minutes * 60),
            };
            run_open(&file, &mut input, timeout)
        }
        Command::Connect { idle_minutes } => run_connect(&file, &mut input, *idle_minutes),
    };

    // If anything went wrong, print a friendly message and exit with an error
    // code (so scripts can tell it failed).
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

// The commands

fn run_init(
    path: &Path,
    input: &mut Input,
    use_hardware_key: bool,
    start_over: bool,
) -> AppResult<()> {
    // Never overwrite an existing vault by accident.
    if path.exists() {
        return Err(
            format!("{} already exists. Use --file to pick another name.", path.display()).into()
        );
    }

    if !start_over && !backup::list(path, &backup::default_dir()).is_empty() {
        return Err(format!(
            "{} is missing, but there are backups of it. Bring one back with: pm-cli restore\n\
             To start a new, empty password file instead, run: pm-cli init --new",
            path.display()
        )
        .into());
    }

    println!("Choose a master password. It's the one password you'll need to remember.");
    println!("There is no way to recover it if you forget it.");
    let master = input.new_password("New master password: ")?;

    let hardware_key = if use_hardware_key {
        Some(connect_hardware_key(default_hardware_method())?)
    } else {
        None
    };

    println!("Setting up your password file (this takes a moment on purpose)...");
    let vault = Vault::create_with_key(&master, KdfParams::recommended(), hardware_key.as_deref())?;
    vault.save_to_file(path)?;

    println!("Created {}.", path.display());
    if use_hardware_key {
        println!("This password file needs your security key as well as your master password.");
    }
    Ok(())
}

fn run_restore(path: &Path) -> AppResult<()> {
    let dir = backup::default_dir();
    let backups = backup::list(path, &dir);
    if backups.is_empty() {
        return Err(format!("there are no backups of {} yet.", path.display()).into());
    }

    println!("Backups of {}, newest first:", path.display());
    for (i, label) in backup::labels(&backups, None).iter().enumerate() {
        println!("  {}) {label}", i + 1);
    }
    print!("Number to restore (Enter to cancel): ");
    io::stdout().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    let answer = answer.trim();
    if answer.is_empty() {
        println!("\nNothing was changed.");
        return Ok(());
    }

    let chosen = answer
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| backups.get(i))
        .ok_or_else(|| format!("\"{answer}\" isn't one of the numbers above."))?;
    let had_vault = path.exists();
    backup::restore(path, &dir, &chosen.path)?;

    println!("\nRestored the backup from {}.", backup::label(chosen.made));
    if had_vault {
        println!("The password file you had before was backed up first.");
    }
    println!("It opens with the master password you had when the backup was made.");
    Ok(())
}

fn run_add(
    path: &Path,
    input: &mut Input,
    mut entry: Entry,
    generate: bool,
    length: usize,
    options: PasswordOptions,
) -> AppResult<()> {
    let mut vault = unlock(path, input)?;

    entry.password = if generate {
        // `.to_string()` copies it out; the Zeroizing original is wiped when
        // it goes out of use. (The copy lives in the entry, which wipes itself.)
        generate_password_with(length, options).to_string()
    } else {
        input.secret(&format!("Password for {}: ", entry.name))?.to_string()
    };

    let replacing = vault.find(&entry.name).is_some();
    let name = entry.name.clone();
    vault.add_entry(entry);
    vault.save_to_file(path)?;
    vault.lock();

    if replacing {
        println!("Updated {name}.")
    } else {
        println!("Saved {name}.")
    }
    if generate {
        println!(
            "Generated a {}-character password. Use `pm-cli get {name}` to copy it.",
            length.clamp(8, 128)
        );
    }
    Ok(())
}

fn run_health(path: &Path, input: &mut Input, check_breaches: bool) -> AppResult<()> {
    let vault = unlock(path, input)?;

    if vault.entries().is_empty() {
        println!("No passwords saved yet, so there's nothing to check.");
        return Ok(());
    }

    let mut report = health::analyze(vault.entries());

    if check_breaches {
        println!(
            "Checking against Have I Been Pwned. Only the first 5 characters of a\n\
             one-way hash of each password are sent, never the password itself."
        );
        health::check_breaches(&mut report, vault.entries(), &health::PwnedChecker);
    }

    // A breach lookup that failed (offline, blocked, service down) leaves that
    // login's breach result empty. Count how many actually got an answer, so we
    // can be honest if the check couldn't run rather than implying "all clear".
    let breach_answers = report.iter().filter(|r| r.breached.is_some()).count();

    // We're done reading the vault; lock it before printing.
    let summary = health::summarize(&report);
    drop(vault);

    // Headline.
    println!("\nChecked {} login(s).", summary.total);
    let mut parts = Vec::new();
    if summary.weak > 0 {
        parts.push(format!("{} weak", summary.weak));
    }
    if summary.reused > 0 {
        parts.push(format!("{} reused", summary.reused));
    }
    if summary.old > 0 {
        parts.push(format!("{} over a year old", summary.old));
    }
    if check_breaches && summary.breached > 0 {
        parts.push(format!("{} found in breaches", summary.breached));
    }
    // If a breach check was asked for but nothing came back, say so plainly -
    // "no problems" would be misleading when the check never actually ran.
    if check_breaches && breach_answers == 0 {
        println!(
            "  (Couldn't reach the breach-check service, so breach results aren't\n\
             included. Check your internet connection and try again.)"
        );
    } else if check_breaches && breach_answers < summary.total {
        let missed = summary.total - breach_answers;
        println!("  ({missed} login(s) couldn't be checked against breaches.)");
    }

    if parts.is_empty() {
        println!("Everything looks good. Nice work.");
        return Ok(());
    }
    println!("  {}", parts.join(", "));

    // Detail: one line per login that has something worth noting.
    println!();
    let mut flagged: Vec<&health::EntryHealth> = report.iter().filter(|r| r.has_issue()).collect();
    flagged.sort_by_key(|r| r.name.to_lowercase());
    for r in flagged {
        let mut notes = Vec::new();
        if r.strength.is_weak() {
            notes.push(format!("{} password", r.strength.label()));
        }
        if r.reused {
            notes.push("reused elsewhere".to_string());
        }
        if r.old {
            match r.age_days {
                Some(days) => notes.push(format!("{} days old", days)),
                None => notes.push("old".to_string()),
            }
        }
        if let Some(count) = r.breached
            && count > 0
        {
            notes.push(format!("seen in breaches {count}x"));
        }
        println!("  {:<24} {}", r.name, notes.join(", "));
    }

    if !check_breaches {
        println!(
            "\nTip: run `pm-cli health --check-breaches` to also check against known breaches."
        );
    }

    Ok(())
}

fn run_list(path: &Path, input: &mut Input) -> AppResult<()> {
    let vault = unlock(path, input)?;

    if vault.entries().is_empty() {
        println!("No passwords saved yet. Add one with: pm-cli add NAME");
    } else {
        // Sort the names alphabetically so the list is easy to scan.
        let mut entries: Vec<&Entry> = vault.entries().iter().collect();
        entries.sort_by_key(|e| e.name.to_lowercase());
        for e in entries {
            if e.username.is_empty() {
                println!("{}", e.name)
            } else {
                println!("{}  ({})", e.name, e.username)
            }
        }
    }
    vault.lock();
    Ok(())
}

fn run_import(path: &Path, input: &mut Input, csv: &Path, yes: bool) -> AppResult<()> {
    // Read the export first, so a wrong file fails before the master password prompt.
    let parsed = import::parse_file(csv)?;
    println!("Reading a {} export.", parsed.format.label());
    let mut vault = unlock(path, input)?;
    let plan = import::plan(&vault, parsed);

    if plan.new_logins() == 0 {
        println!(
            "Nothing new to import ({} duplicates, {} unusable rows).",
            plan.duplicates, plan.unusable
        );
        vault.lock();
        return Ok(());
    }
    if yes {
        println!("{}", plan.question());
    } else if !input.confirm(&format!("{} [y/N] ", plan.question()))? {
        println!("Nothing was imported.");
        vault.lock();
        return Ok(());
    }

    let added = plan.apply(&mut vault);
    vault.save_to_file(path)?;
    vault.lock();
    println!("Imported {added} login{}.", if added == 1 { "" } else { "s" });
    println!(
        "Now delete {}. It holds your passwords unencrypted, and anyone who finds it can read them.",
        csv.display()
    );
    Ok(())
}

fn run_get(path: &Path, input: &mut Input, name: &str, show: bool) -> AppResult<()> {
    let vault = unlock(path, input)?;
    let entry = vault.find(name).ok_or_else(|| not_found(name))?;
    let password = Zeroizing::new(entry.password.clone());
    let entry_name = entry.name.clone();

    // We only need this one password now, so lock the rest of the vault
    // straight away instead of keeping it in memory for the next 20 seconds.
    vault.lock();

    if show {
        println!("{}", password.as_str());
        return Ok(());
    }

    let mut clipboard = clipboard::copy_secret(&password).map_err(|e| {
        format!("couldn't use the clipboard ({e}). Try --show to print it instead.")
    })?;
    println!("Copied the password for {entry_name}. Paste it within {CLIPBOARD_SECONDS} seconds.");
    println!("Keep this window open: the clipboard is cleared when the time is up.");
    thread::sleep(Duration::from_secs(CLIPBOARD_SECONDS));
    clipboard::clear_if_still(&mut clipboard, &password);
    println!("Clipboard cleared.");
    Ok(())
}

fn run_remove(path: &Path, input: &mut Input, name: &str) -> AppResult<()> {
    let mut vault = unlock(path, input)?;
    if !vault.remove_entry(name) {
        return Err(not_found(name));
    }
    vault.save_to_file(path)?;
    vault.lock();
    println!("Removed {name}.");
    Ok(())
}

fn run_totp(path: &Path, input: &mut Input, name: &str, set: bool, remove: bool) -> AppResult<()> {
    if set && remove {
        return Err("use either --set or --remove, not both.".into());
    }

    // Changing the secret needs an unlocked, writable vault.
    if set || remove {
        let mut vault = unlock(path, input)?;
        // Copy the entry out, change it, and put it back (add_entry replaces by name).
        let mut entry = vault.find(name).ok_or_else(|| not_found(name))?.clone();

        if set {
            let pasted = input.secret(
                "Paste the two-factor key the website shows (or the whole otpauth:// link): ",
            )?;
            // Check it's valid now, so a bad paste fails here, not at code time.
            // We store the key as given (trimmed); the code is worked out on the fly.
            password_manager::totp::decode_secret(pasted.as_str())?;
            entry.totp_secret = pasted.trim().to_string();
            vault.add_entry(entry);
            vault.save_to_file(path)?;
            vault.lock();
            println!("Saved a two-factor secret for {name}. See the code with: pm-cli totp {name}");
        } else {
            entry.totp_secret.clear();
            vault.add_entry(entry);
            vault.save_to_file(path)?;
            vault.lock();
            println!("Removed the two-factor secret from {name}.");
        }
        return Ok(());
    }

    // No flags: show the current code.
    let vault = unlock(path, input)?;
    let entry = vault.find(name).ok_or_else(|| not_found(name))?;
    if entry.totp_secret.is_empty() {
        let entry_name = entry.name.clone();
        vault.lock();
        return Err(format!(
            "{entry_name} has no two-factor code set. Add one with: pm-cli totp {name} --set"
        )
        .into());
    }

    let secret = password_manager::totp::decode_secret(&entry.totp_secret)?;
    let entry_name = entry.name.clone();
    vault.lock();

    let (code, seconds) = password_manager::totp::current_code(&secret);
    println!("{entry_name}: {code}");
    println!("Valid for {seconds} more second{}.", if seconds == 1 { "" } else { "s" });
    Ok(())
}

fn run_sync(path: &Path, url: Option<&str>, push: bool, pull: bool) -> AppResult<()> {
    use password_manager::sync::{self, Force, HttpStore, SyncOutcome, SyncState};

    if push && pull {
        return Err("use either --push or --pull, not both.".into());
    }

    // Load what we remember about this vault's server, and let --url set it.
    let mut state = SyncState::load(path)?.unwrap_or_default();
    if let Some(url) = url {
        state.url = url.trim().trim_end_matches('/').to_string();
    }
    if state.url.is_empty() {
        return Err("no sync server set yet. Run: pm-cli sync --url http://127.0.0.1:8080".into());
    }

    // The token (if the server needs one) comes from the environment, so it's
    // never saved to disk or shown in the list of running programs.
    let token = std::env::var("PM_SYNC_TOKEN").ok().filter(|t| !t.is_empty());
    let store = HttpStore::new(&state.url, token);

    let force = if push {
        Force::Push
    } else if pull {
        Force::Pull
    } else {
        Force::Auto
    };

    let outcome = sync::sync(&store, path, &mut state, force)?;
    state.save(path)?;

    match outcome {
        SyncOutcome::UpToDate => {
            println!("Already in sync (version {}).", state.last_synced_version);
        }
        SyncOutcome::Pushed { version } => {
            println!("Uploaded your vault. The server is now at version {version}.");
        }
        SyncOutcome::Pulled { version, backed_up } => {
            println!("Downloaded the server's vault (version {version}).");
            if let Some(backup) = backed_up {
                println!("Your previous copy was saved to {}.", backup.display());
            }
        }
        SyncOutcome::Conflict { server_version } => {
            println!(
                "Both your copy and the server's (version {server_version}) changed since the last sync."
            );
            println!("Nothing was moved, so nothing is lost. Choose one:");
            println!("  pm-cli sync --pull   keep the server's copy (yours is backed up first)");
            println!("  pm-cli sync --push   keep your copy (the server's is backed up first)");
        }
    }
    Ok(())
}

fn run_passwd(path: &Path, input: &mut Input) -> AppResult<()> {
    println!("First, your current master password.");
    let mut vault = unlock(path, input)?;

    let new_master = input.new_password("New master password: ")?;
    let hardware_key = match vault.hardware_method_used() {
        Some(method) => Some(connect_hardware_key(method)?),
        None => None,
    };

    println!("Re-locking your passwords with the new master password...");
    vault.change_master_password(&new_master, hardware_key.as_deref())?;
    vault.save_to_file(path)?;
    vault.lock();
    println!("Master password changed.");
    Ok(())
}

fn run_open(path: &Path, input: &mut Input, idle_timeout: Duration) -> AppResult<()> {
    let vault = unlock(path, input)?;
    let mut session = Session::new(vault, idle_timeout);

    println!("Unlocked. It locks itself after {} without a command.", describe(idle_timeout));
    println!("Commands: list, get NAME, show NAME, generate, lock, help");

    // The helper thread: read lines and send them down the channel.
    let (sender, receiver) = mpsc::channel::<String>();
    thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                // If sending fails, the main thread has finished, so stop.
                Ok(text) => {
                    if sender.send(text).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // Leaving this loop drops `sender`, which tells the main thread
        // "no more input" (for example when input is piped in and runs out).
    });

    // A password we copied, and when to clear it.
    let mut copied: Option<(Zeroizing<String>, Instant, arboard::Clipboard)> = None;

    loop {
        print!("pm> ");
        io::stdout().flush()?;

        // Wait for a line, but no longer than the idle time left, or the time
        // until the clipboard should be cleared, whichever comes first.
        let mut wait = session.idle_time_left();
        if let Some((_, clear_at, _)) = &copied {
            wait = wait.min(clear_at.saturating_duration_since(Instant::now()));
        }

        let line = match receiver.recv_timeout(wait) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => {
                // Was it the clipboard timer? Clear it and keep waiting.
                if let Some((password, clear_at, mut clipboard)) = copied.take() {
                    if Instant::now() >= clear_at {
                        clipboard::clear_if_still(&mut clipboard, &password);
                        println!("\n(clipboard cleared)");
                        continue;
                    }
                    copied = Some((password, clear_at, clipboard));
                }
                // Otherwise it was the idle timer: lock and stop.
                session.lock();
                println!(
                    "\nLocked after {} idle. Run `pm-cli open` to unlock again.",
                    describe(idle_timeout)
                );
                break;
            }
            Err(RecvTimeoutError::Disconnected) => {
                println!();
                break;
            }
        };

        // Split "get My Bank" into the command "get" and the name "My Bank".
        let line = line.trim();
        let (command, rest) = match line.split_once(' ') {
            Some((c, r)) => (c, r.trim()),
            None => (line, ""),
        };

        match command {
            "" => continue,
            "lock" | "quit" | "exit" => {
                session.lock();
                println!("Locked.");
                break;
            }
            "help" => println!("Commands: list, get NAME, show NAME, generate [LENGTH], lock"),
            "generate" => {
                let length = rest.parse().unwrap_or(20);
                println!("{}", generate_password(length).as_str());
            }
            "list" | "get" | "show" => {
                // Using the vault resets the idle timer. If time already ran
                // out, `vault()` locks and gives us `None`.
                let Some(vault) = session.vault() else {
                    println!("Locked after {} idle.", describe(idle_timeout));
                    break;
                };
                match command {
                    "list" => {
                        for e in vault.entries() {
                            println!("{}", e.name);
                        }
                        if vault.entries().is_empty() {
                            println!("(empty)");
                        }
                    }
                    "show" => match vault.find(rest) {
                        Some(e) => println!("{}", e.password),
                        None => println!("No login named \"{rest}\"."),
                    },
                    _ => match vault.find(rest) {
                        Some(e) => {
                            let password = Zeroizing::new(e.password.clone());
                            match clipboard::copy_secret(&password) {
                                Ok(clipboard) => {
                                    println!(
                                        "Copied. The clipboard clears in {CLIPBOARD_SECONDS} seconds."
                                    );
                                    let clear_at =
                                        Instant::now() + Duration::from_secs(CLIPBOARD_SECONDS);
                                    copied = Some((password, clear_at, clipboard));
                                }
                                Err(e) => {
                                    println!("Couldn't use the clipboard ({e}). Try: show {rest}")
                                }
                            }
                        }
                        None => println!("No login named \"{rest}\"."),
                    },
                }
            }
            other => println!("Unknown command \"{other}\". Type help to see the commands."),
        }
    }

    // On the way out, don't leave a password sitting on the clipboard.
    if let Some((password, _, mut clipboard)) = copied {
        clipboard::clear_if_still(&mut clipboard, &password);
    }
    Ok(())
}

// Helpers shared by the commands

fn run_connect(path: &Path, input: &mut Input, idle_minutes: u64) -> AppResult<()> {
    let vault = unlock(path, input)?;
    let config = browser::BrowserConfig::load_or_create(path)
        .map_err(|e| format!("couldn't read or create the connector token: {e}"))?;
    let records: Vec<browser::LoginRecord> = vault
        .entries()
        .iter()
        .map(|e| browser::LoginRecord {
            name: e.name.clone(),
            url: e.url.clone(),
            username: e.username.clone(),
            password: e.password.clone(),
        })
        .collect();
    let count = records.len();
    vault.lock(); // the snapshot now holds what we need; wipe the vault

    let mut state = browser::ConnectorState::new(config.token.clone());
    state.logins = browser::LoginSnapshot { unlocked: true, records };
    let state = Arc::new(Mutex::new(state));

    let server = tiny_http::Server::http(browser::DEFAULT_ADDR).map_err(|e| {
        format!(
            "couldn't start the connector on {}: {e}. It may already be running.",
            browser::DEFAULT_ADDR
        )
    })?;

    println!("The browser connector is running. Your vault stays on this computer.");
    println!();
    println!("In the extension's options, paste these two things:");
    println!("  Server:  {}", browser::DEFAULT_URL);
    println!("  Token:   {}", config.token);
    println!();
    println!(
        "{count} logins are ready. Only the site you're on is ever sent, and only when you click."
    );
    if idle_minutes > 0 {
        println!("It locks itself after {idle_minutes} idle minute(s); restart to use it again.");
    }
    println!("Press Ctrl-C to stop (this locks your vault).");

    // Watchdog: wipe the snapshot after a quiet spell, so the plain logins
    // don't sit in memory longer than they're being used.
    let activity = Arc::new(AtomicU64::new(browser::now_millis()));
    if idle_minutes > 0 {
        let state = Arc::clone(&state);
        let activity = Arc::clone(&activity);
        let timeout_ms = idle_minutes.saturating_mul(60_000);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(2));
                let idle = browser::now_millis().saturating_sub(activity.load(Ordering::SeqCst));
                if idle >= timeout_ms {
                    let mut st = state.lock().unwrap_or_else(|p| p.into_inner());
                    if st.logins.unlocked {
                        st.logins.clear();
                        println!(
                            "\nLocked after {idle_minutes} idle minute(s). Restart `pm-cli connect` to use the extension again."
                        );
                    }
                }
            }
        });
    }

    browser::serve(server, state, activity);
    Ok(())
}

fn unlock(path: &Path, input: &mut Input) -> AppResult<Vault> {
    let bytes = std::fs::read(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            missing_vault(path)
        } else {
            format!("couldn't read {}: {e}", path.display())
        }
    })?;

    let master = input.secret("Master password: ")?;
    let hardware_key: Option<Box<dyn HardwareKey>> = match Vault::hardware_method(&bytes)? {
        Some(method) => Some(connect_hardware_key(method)?),
        None => None,
    };

    Ok(Vault::unlock_with_key(&bytes, &master, hardware_key.as_deref())?)
}

fn missing_vault(path: &Path) -> String {
    let start = format!("there's no password file at {}.", path.display());
    if !backup::list(path, &backup::default_dir()).is_empty() {
        format!("{start} There are backups of it. Bring one back with: pm-cli restore")
    } else if Path::new(location::VAULT_FILE_NAME).is_file() {
        format!("{start} To use the one in this folder, add: --file {}", location::VAULT_FILE_NAME)
    } else {
        format!("{start} Create one with: pm-cli init")
    }
}

fn not_found(name: &str) -> Box<dyn Error> {
    format!("there's no login named \"{name}\". Use `pm-cli list` to see the names.").into()
}

fn describe(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        60 => "1 minute".to_string(),
        s if s % 60 == 0 => format!("{} minutes", s / 60),
        1 => "1 second".to_string(),
        s => format!("{s} seconds"),
    }
}

struct Input {
    from_stdin: bool,
}

impl Input {
    fn secret(&mut self, prompt: &str) -> AppResult<Zeroizing<String>> {
        if self.from_stdin {
            let mut line = Zeroizing::new(String::new());
            io::stdin().lock().read_line(&mut line)?;
            // Remove the line ending ("\n" or "\r\n" on Windows).
            let trimmed = line.trim_end_matches(['\r', '\n']);
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    }

    fn confirm(&mut self, prompt: &str) -> AppResult<bool> {
        print!("{prompt}");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
    }

    fn new_password(&mut self, prompt: &str) -> AppResult<Zeroizing<String>> {
        let first = self.secret(prompt)?;
        if first.chars().count() < MIN_MASTER_LENGTH {
            return Err(format!(
                "please use at least {MIN_MASTER_LENGTH} characters. A few random words work well."
            )
            .into());
        }
        if !self.from_stdin {
            let again = self.secret("Type it again: ")?;
            if *again != *first {
                return Err("the two passwords didn't match. Nothing was changed.".into());
            }
        }
        Ok(first)
    }
}
