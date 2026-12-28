use std::collections::BTreeSet;
use std::error::Error;
use std::io::{self, BufRead, IsTerminal, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use password_manager::backup::Backup;
use password_manager::browser::BrowserConfig;
use password_manager::clipboard::{CLIPBOARD_CLEAR_AFTER, CopiedSecret};
use password_manager::printable::printable;
use password_manager::{
    Entry, HardwareKey, KdfParams, MAX_WORDS, MIN_WORDS, PassphraseOptions, PasswordOptions,
    Separator, Session, Vault, VaultError, backup, browser, connect_hardware_key,
    default_hardware_method, generate_passphrase, generate_password, generate_password_with,
    health, import, location, password_bits, sync,
};

type AppResult<T> = Result<T, Box<dyn Error>>;

const CLIPBOARD_SECONDS: u64 = CLIPBOARD_CLEAR_AFTER.as_secs();
const LONGEST_WAIT: Duration = Duration::from_secs(2);

const MIN_MASTER_LENGTH: usize = 12;

// The exit code of a sync that moved nothing, because the user has to pick a
// copy. 1 is any error, and 2 is clap's for a wrong command line.
const CHOICE_NEEDED: u8 = 3;

// Clap builds the parser, the error messages and --help from these. A test checks
// that everything here has a help text.

#[derive(Parser)]
#[command(
    name = "pm-cli",
    version,
    about = "A self-hosted password manager: your passwords in one encrypted file."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        alias = "vault",
        help = "The file your passwords are saved in, if not the one that pm uses"
    )]
    file: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        hide = true,
        help = "Read passwords from standard input, one per line, instead of asking"
    )]
    password_stdin: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Create a new, empty password file")]
    Init {
        #[arg(long, help = "Also require a security key, like a YubiKey, to unlock")]
        hardware_key: bool,
        #[arg(long, help = "Start a new file even though there are backups of an earlier one")]
        new: bool,
    },
    #[command(about = "List the backups of your password file and bring one back")]
    Restore,
    #[command(about = "Save a login, or change one with --replace")]
    Add {
        #[arg(help = "A name for the login, like \"Email\" or \"Bank\"")]
        name: String,
        #[arg(short, long, help = "The username or email for this login")]
        username: Option<String>,
        #[arg(long, help = "The website address")]
        url: Option<String>,
        #[arg(long, help = "Any notes. Your shell may keep them in its history")]
        notes: Option<String>,
        #[arg(short, long, help = "Make a strong random password instead of asking for one")]
        generate: bool,
        #[arg(long, help = "Change the saved login of this name, but only what you give here")]
        replace: bool,
        #[arg(long, default_value_t = 20, help = "Length of the random password, from 8 to 128")]
        length: usize,
        #[arg(long, help = "Leave digits out of the random password")]
        no_digits: bool,
        #[arg(long, help = "Leave symbols out of the random password")]
        no_symbols: bool,
    },
    #[command(about = "List the names and usernames of your saved logins")]
    List,
    #[command(about = "Copy a login's password, then clear the clipboard after 20 seconds")]
    Get {
        #[arg(help = "The login's name (upper or lower case doesn't matter)")]
        name: String,
        #[arg(long, help = "Print the password instead of copying it")]
        show: bool,
    },
    #[command(
        about = "Bring in logins from another password manager's CSV export",
        long_about = "Bring in logins from another password manager's CSV export.\n\n\
                      Knows the exports of Chrome, Edge, Firefox and Bitwarden, and other files \
                      with url, username and password columns. It shows what would be added and \
                      what can't be, then asks. The file is only read."
    )]
    Import {
        #[arg(help = "The CSV file you exported")]
        csv: PathBuf,
        #[arg(short, long, help = "Import without asking first")]
        yes: bool,
    },
    #[command(about = "Delete a saved login")]
    Remove {
        #[arg(help = "The login's name (upper or lower case doesn't matter)")]
        name: String,
    },
    #[command(about = "Show a login's current two-factor code, or save or remove its key")]
    Totp {
        #[arg(help = "The login's name (upper or lower case doesn't matter)")]
        name: String,
        #[arg(long, help = "Save the key or otpauth:// link the website shows (it asks for it)")]
        set: bool,
        #[arg(long, help = "Remove the saved two-factor key")]
        remove: bool,
    },
    #[command(
        about = "Print a strong random password or passphrase, without touching your saved ones",
        long_about = "Print a strong random password or passphrase, without touching your saved \
                      ones.\n\n\
                      Its strength in bits goes to standard error, so a script that reads the \
                      password doesn't get it. The word list is by EFF, used under CC BY 3.0."
    )]
    Generate {
        #[arg(long, default_value_t = 20, help = "Its length, from 8 to 128")]
        length: usize,
        #[arg(long, help = "Leave digits out")]
        no_digits: bool,
        #[arg(long, help = "Leave symbols out")]
        no_symbols: bool,
        #[arg(
            long,
            value_name = "COUNT",
            num_args = 0..=1,
            default_missing_value = "6",
            value_parser = clap::value_parser!(u64).range(MIN_WORDS as u64..=MAX_WORDS as u64),
            conflicts_with_all = ["length", "no_digits", "no_symbols"],
            help = "Make a passphrase of 4 to 10 random words, 6 if you give no number"
        )]
        words: Option<u64>,
        #[arg(
            long,
            requires = "words",
            default_value = "dash",
            value_parser = separator,
            help = "What goes between the words: dash, space, dot or underscore"
        )]
        separator: Separator,
        #[arg(long, requires = "words", help = "Start each word with a capital")]
        capitals: bool,
        #[arg(long, requires = "words", help = "Put a digit after one of the words")]
        number: bool,
    },
    #[command(about = "Check your saved passwords for weak, reused or old ones")]
    Health {
        #[arg(
            long,
            help = "Also ask Have I Been Pwned about each password. Only the first 5 characters \
                    of its SHA-1 hash are sent"
        )]
        check_breaches: bool,
    },
    #[command(
        about = "Sync your password file with a server you run yourself (pm-server)",
        long_about = "Sync your password file with a server you run yourself (pm-server).\n\n\
                      Only the encrypted file is sent. If the server needs an access token, put \
                      it in the PM_SYNC_TOKEN environment variable.\n\n\
                      Exits with 0 if the copies match afterwards, 1 for an error, and 3 if \
                      nothing was moved because you have to choose a copy with --push or --pull."
    )]
    Sync {
        #[arg(long, help = "Set and remember the server's address, like http://127.0.0.1:8080")]
        url: Option<String>,
        #[arg(long, help = "Upload your copy, even if the server's is different")]
        push: bool,
        #[arg(long, help = "Take the server's copy, even if yours is different")]
        pull: bool,
    },
    #[command(about = "Change the master password")]
    Passwd,
    #[command(about = "Unlock once and enter commands; it locks itself when idle")]
    Open {
        #[arg(
            long,
            default_value_t = 5,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Lock after this many minutes without a command"
        )]
        idle_minutes: u64,
        #[arg(long, hide = true, help = "Lock after this many seconds instead, for the tests")]
        idle_seconds: Option<u64>,
    },
    #[command(about = "Let the browser extension fill your logins while this runs")]
    Connect {
        #[arg(
            long,
            default_value_t = 15,
            help = "Lock after this many minutes without a request from the extension; 0 for never"
        )]
        idle_minutes: u64,
        #[arg(long, help = "Make a new token, so the old one stops working")]
        reset_token: bool,
        // The extension only knows the usual one.
        #[arg(long, hide = true, help = "Listen on another port, for the tests")]
        port: Option<u16>,
    },
}

fn separator(text: &str) -> Result<Separator, String> {
    match text {
        "dash" | "-" => Ok(Separator::Dash),
        "space" | " " => Ok(Separator::Space),
        "dot" | "." => Ok(Separator::Dot),
        "underscore" | "_" => Ok(Separator::Underscore),
        _ => Err("use dash, space, dot or underscore".into()),
    }
}

// Starting point

fn main() -> ExitCode {
    location::load_dlls_from_system32_only();

    let cli = Cli::parse();
    let mut input = Input { from_stdin: cli.password_stdin };

    let file = match &cli.command {
        Command::Generate { .. } => PathBuf::new(),
        _ => {
            let startup = location::startup(cli.file.clone());
            if let Some(message) = startup.message {
                print_error(&message);
            }
            startup.vault
        }
    };

    let result: AppResult<()> = match &cli.command {
        Command::Init { hardware_key, new } => run_init(&file, &mut input, *hardware_key, *new),
        Command::Restore => run_restore(&file),
        Command::Add {
            name,
            username,
            url,
            notes,
            generate,
            replace,
            length,
            no_digits,
            no_symbols,
        } => {
            let given = Given { username, url, notes };
            let new_password = generate.then(|| {
                let opts = PasswordOptions { digits: !no_digits, symbols: !no_symbols };
                generate_password_with(*length, opts)
            });
            run_add(&file, &mut input, name, given, new_password, *replace)
        }
        Command::List => run_list(&file, &mut input),
        Command::Get { name, show } => run_get(&file, &mut input, name, *show),
        Command::Import { csv, yes } => run_import(&file, &mut input, csv, *yes),
        Command::Remove { name } => run_remove(&file, &mut input, name),
        Command::Totp { name, set, remove } => run_totp(&file, &mut input, name, *set, *remove),
        Command::Generate { length, no_digits, no_symbols, words, separator, capitals, number } => {
            let (made, bits) = match words {
                Some(words) => {
                    let opts = PassphraseOptions {
                        words: *words as usize,
                        separator: *separator,
                        capitals: *capitals,
                        number: *number,
                    };
                    (generate_passphrase(opts), opts.bits())
                }
                None => {
                    let opts = PasswordOptions { digits: !no_digits, symbols: !no_symbols };
                    (generate_password_with(*length, opts), password_bits(*length, opts))
                }
            };
            println!("{}", made.as_str());
            eprintln!("About {} bits of strength.", bits.floor());
            Ok(())
        }
        Command::Health { check_breaches } => run_health(&file, &mut input, *check_breaches),
        Command::Sync { url, push, pull } => match run_sync(&file, url.as_deref(), *push, *pull) {
            Ok(false) => return ExitCode::from(CHOICE_NEEDED),
            result => result.map(|_| ()),
        },
        Command::Passwd => run_passwd(&file, &mut input),
        Command::Open { idle_minutes, idle_seconds } => {
            let timeout = match idle_seconds {
                Some(s) => Duration::from_secs(*s),
                None => Duration::from_secs(idle_minutes.saturating_mul(60)),
            };
            run_open(&file, &mut input, timeout)
        }
        Command::Connect { idle_minutes, reset_token, port } => {
            run_connect(&file, &mut input, *idle_minutes, *reset_token, *port)
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            print_error(&format!("Error: {e}"));
            ExitCode::FAILURE
        }
    }
}

// Line breaks are kept, so any outside text in a message of several lines has
// to go through `printable` by itself first.
fn print_error(message: &str) {
    for line in message.lines() {
        eprintln!("{}", printable(line));
    }
}

fn shown(path: &Path) -> String {
    printable(&path.display().to_string())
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
            format!("{} already exists. Use --file to pick another name.", shown(path)).into()
        );
    }

    if !start_over && !backup::list(path, &backup::default_dir()).is_empty() {
        return Err(format!(
            "{} is missing, but there are backups of it. Bring one back with: pm-cli restore\n\
             To start a new, empty password file instead, run: pm-cli init --new",
            shown(path)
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
    let mut vault =
        Vault::create_with_key(&master, KdfParams::recommended(), hardware_key.as_deref())?;
    vault.save_to_file(path).map_err(|e| match e {
        VaultError::ChangedOnDisk => format!(
            "{} was created by another program in the meantime, so it was left alone.",
            shown(path)
        ),
        e => e.to_string(),
    })?;

    println!("Created {}.", shown(path));
    if use_hardware_key {
        println!("This password file needs your security key as well as your master password.");
    }
    Ok(())
}

fn run_restore(path: &Path) -> AppResult<()> {
    let dir = backup::default_dir();
    let backup::Listing { backups, labels } = backup::listing(path, &dir, None);
    if backups.is_empty() {
        return Err(format!("there are no backups of {} yet.", shown(path)).into());
    }

    println!("Backups of {}, newest first:", shown(path));
    for (i, label) in labels.iter().enumerate() {
        println!("  {}) {}", i + 1, printable(label));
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
        .ok_or_else(|| format!("\"{}\" isn't one of the numbers above.", printable(answer)))?;
    let had_vault = path.exists();
    backup::restore(path, &dir, &chosen.path)?;

    println!("\nRestored the backup from {}.", backup::label(chosen.made));
    if had_vault {
        println!("The password file you had before was backed up first.");
    }
    println!(
        "It opens with the master password you had when the backup was made. If you changed it \
         since,\nbecause someone may know it, change it again now: pm-cli passwd"
    );
    if sync::SyncState::sidecar_path(path).exists() {
        println!(
            "The next sync can put this older copy on your server, and from there on your other \
             devices."
        );
    }
    Ok(())
}

// What the user typed for a login. None means they didn't mention it.
struct Given<'a> {
    username: &'a Option<String>,
    url: &'a Option<String>,
    notes: &'a Option<String>,
}

impl Given<'_> {
    fn is_empty(&self) -> bool {
        self.username.is_none() && self.url.is_none() && self.notes.is_none()
    }

    fn put_into(&self, entry: &mut Entry) {
        for (given, saved) in [
            (self.username, &mut entry.username),
            (self.url, &mut entry.url),
            (self.notes, &mut entry.notes),
        ] {
            if let Some(text) = given {
                saved.clone_from(text);
            }
        }
    }
}

fn run_add(
    path: &Path,
    input: &mut Input,
    name: &str,
    given: Given,
    generated: Option<Zeroizing<String>>,
    replace: bool,
) -> AppResult<()> {
    if name.trim().is_empty() {
        return Err("the login needs a name.".into());
    }
    let mut vault = unlock(path, input)?;
    let exists = vault.find(name).is_some();
    if exists && !replace {
        return Err(already_there(name).into());
    }

    let shown_name = printable(name);
    let password = match &generated {
        Some(password) => password.clone(),
        None if exists => {
            input.secret(&format!("New password for {shown_name} (Enter to keep the old one): "))?
        }
        None => input.secret(&format!("Password for {shown_name}: "))?,
    };
    if password.is_empty() && !exists {
        return Err("no password was given, so nothing was saved.".into());
    }
    if password.is_empty() && given.is_empty() {
        println!("Nothing was changed.");
        return Ok(());
    }

    let saved = change(&mut vault, path, |vault| {
        let old = vault.find(name).cloned();
        if old.is_some() && !replace {
            return Err(VaultError::Refused(already_there(name)));
        }
        if old.is_none() && password.is_empty() {
            return Err(VaultError::Refused(not_found(name)));
        }
        let replacing = old.is_some();
        let mut entry = old.unwrap_or_else(|| Entry::new(name, "", ""));
        given.put_into(&mut entry);
        if !password.is_empty() {
            entry.password.clone_from(&password);
        }
        vault.replace_entry(name, entry);
        Ok(replacing)
    });
    let replacing = match saved {
        Err(e) if generated.is_some() => {
            return Err(format!("{e} The generated password is gone too.").into());
        }
        saved => saved?,
    };
    vault.lock();

    if replacing {
        println!("Updated {shown_name}.")
    } else {
        println!("Saved {shown_name}.")
    }
    if let Some(password) = &generated {
        println!(
            "Generated a password of {} characters. Copy it with: pm-cli get {}",
            password.len(),
            as_typed(name)
        );
    }
    Ok(())
}

fn already_there(name: &str) -> String {
    format!(
        "there's already a login named \"{}\". Nothing was changed. To change it, add --replace. \
         That keeps everything you don't give.",
        printable(name)
    )
}

fn run_health(path: &Path, input: &mut Input, check_breaches: bool) -> AppResult<()> {
    let vault = unlock(path, input)?;

    if vault.entries().is_empty() {
        println!("No passwords saved yet, so there's nothing to check.");
        return Ok(());
    }

    let mut report = health::analyze(vault.entries());
    let checking =
        check_breaches.then(|| health::BreachCheck::start(vault.entries(), health::PwnedChecker));
    // The check holds only hashes, and it can take a while.
    vault.lock();

    if let Some(checking) = checking {
        println!(
            "Checking against Have I Been Pwned. Only the first 5 characters of a\n\
             one-way hash of each password are sent, never the password itself."
        );
        let answers = loop {
            match checking.try_recv() {
                Ok(answers) => break answers.unwrap_or_default(),
                Err(TryRecvError::Empty) => thread::sleep(Duration::from_millis(50)),
                Err(TryRecvError::Disconnected) => break health::BreachAnswers::new(),
            }
        };
        health::apply_breach_answers(&mut report, &answers);
    }

    let summary = health::summarize(&report);
    println!();
    for line in health_headline(&summary, check_breaches) {
        println!("{line}");
    }
    if !report.iter().any(|r| r.has_issue()) {
        return Ok(());
    }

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
        println!("  {:<24} {}", printable(&r.name), notes.join(", "));
    }

    if !check_breaches {
        println!(
            "\nTip: run `pm-cli health --check-breaches` to also check against known breaches."
        );
    }

    Ok(())
}

// A lookup that got no answer must not read as good news.
fn health_headline(summary: &health::HealthSummary, check_breaches: bool) -> Vec<String> {
    let mut lines = vec![format!("Checked {}.", count(summary.total, "login"))];
    if check_breaches && summary.unchecked == summary.total {
        lines.push(
            "  (Couldn't get an answer from the breach-check service, so breach results aren't\n   \
             included. Check your internet connection and try again.)"
                .to_string(),
        );
    } else if check_breaches && summary.unchecked > 0 {
        let missed = count(summary.unchecked, "login");
        lines.push(format!("  ({missed} couldn't be checked against breaches.)"));
    }

    let problems = [
        (summary.weak, "weak"),
        (summary.reused, "reused"),
        (summary.old, "over a year old"),
        (summary.breached, "found in breaches"),
    ];
    let found: Vec<String> =
        problems.iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {what}")).collect();
    lines.push(if !found.is_empty() {
        format!("  {}", found.join(", "))
    } else if summary.all_clear(check_breaches) {
        "Everything looks good. Nice work.".to_string()
    } else {
        "No other problems were found.".to_string()
    });
    lines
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
                println!("{}", printable(&e.name))
            } else {
                println!("{}  ({})", printable(&e.name), printable(&e.username))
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
    let file = shown(csv);
    for line in plan.details() {
        println!("  {line}");
    }

    if !plan.has_changes() {
        println!(
            "Nothing new to import ({} duplicates, {} unusable rows).",
            plan.duplicates(),
            plan.skipped.len()
        );
        println!("{}", import::file_reminder(&file));
        vault.lock();
        return Ok(());
    }
    if yes {
        println!("{}", plan.question());
    } else if !input.confirm(&format!("{} [y/N] ", plan.question()))? {
        println!("Nothing was imported.");
        println!("{}", import::file_reminder(&file));
        vault.lock();
        return Ok(());
    }

    let saved = vault.update_file(path, |vault| Ok(plan.apply(vault)));
    vault.lock();
    if let Ok(updated) = &saved {
        warn_without_backup(updated.backup_failed.as_deref());
    }
    let outcome = import::Outcome::from(saved.map(|updated| updated.value));
    let message = outcome.message(&file);
    if matches!(outcome, import::Outcome::NotSaved(_)) {
        return Err(message.into());
    }
    println!("{message}");
    Ok(())
}

fn run_get(path: &Path, input: &mut Input, name: &str, show: bool) -> AppResult<()> {
    let vault = unlock(path, input)?;
    let entry = vault.find(name).ok_or_else(|| not_found(name))?;
    let password = Zeroizing::new(entry.password.clone());
    let entry_name = printable(&entry.name);

    // We only need this one password now, so lock the rest of the vault
    // straight away instead of keeping it in memory for the next 20 seconds.
    vault.lock();

    if show {
        println!("{}", for_reading(&password, io::stdout().is_terminal()).as_str());
        return Ok(());
    }

    let copied = CopiedSecret::copy(&password, CLIPBOARD_CLEAR_AFTER).map_err(|e| {
        format!("couldn't use the clipboard ({e}). Try --show to print it instead.")
    })?;
    println!("Copied the password for {entry_name}. Paste it within {CLIPBOARD_SECONDS} seconds.");
    println!("Keep this window open: the clipboard is cleared when the time is up.");
    thread::sleep(copied.time_left());
    println!("{}", clear_clipboard(copied));
    Ok(())
}

fn clear_clipboard(copied: CopiedSecret) -> String {
    match copied.clear() {
        Ok(()) => "Clipboard cleared.".to_string(),
        Err(e) => e.to_string(),
    }
}

// Piped or saved to a file, a password has to be exact. On a screen, the
// characters a terminal acts on are replaced, because an imported or synced
// login can hold them.
fn for_reading(password: &str, on_screen: bool) -> Zeroizing<String> {
    if !on_screen {
        return Zeroizing::new(password.to_string());
    }
    let safe = Zeroizing::new(printable(password));
    if *safe != *password {
        eprintln!(
            "This password has characters that can't be shown. They are replaced here, so copy \
             it instead."
        );
    }
    safe
}

fn run_remove(path: &Path, input: &mut Input, name: &str) -> AppResult<()> {
    let mut vault = unlock(path, input)?;
    change(&mut vault, path, |vault| match vault.remove_entry(name) {
        true => Ok(()),
        false => Err(VaultError::Refused(not_found(name))),
    })?;
    vault.lock();
    println!("Removed {}.", printable(name));
    Ok(())
}

fn run_totp(path: &Path, input: &mut Input, name: &str, set: bool, remove: bool) -> AppResult<()> {
    if set && remove {
        return Err("use either --set or --remove, not both.".into());
    }

    let shown_name = printable(name);
    // Changing the secret needs an unlocked, writable vault.
    if set || remove {
        let mut vault = unlock(path, input)?;
        if vault.find(name).is_none() {
            return Err(not_found(name).into());
        }

        if set {
            let pasted = input.secret(
                "Paste the two-factor key the website shows (or the whole otpauth:// link): ",
            )?;
            // Check it's valid now, so a bad paste fails here, not at code time.
            // We store the key as given (trimmed); the code is worked out on the fly.
            password_manager::totp::decode_secret(pasted.as_str())?;
            save_totp(&mut vault, path, name, pasted.trim())?;
            println!(
                "Saved a two-factor secret for {shown_name}. See the code with: pm-cli totp {}",
                as_typed(name)
            );
        } else {
            save_totp(&mut vault, path, name, "")?;
            println!("Removed the two-factor secret from {shown_name}.");
        }
        return Ok(());
    }

    // No flags: show the current code.
    let vault = unlock(path, input)?;
    let entry = vault.find(name).ok_or_else(|| not_found(name))?;
    if entry.totp_secret.is_empty() {
        vault.lock();
        return Err(format!(
            "{shown_name} has no two-factor code set. Add one with: pm-cli totp {} --set",
            as_typed(name)
        )
        .into());
    }

    let secret = password_manager::totp::decode_secret(&entry.totp_secret)?;
    let entry_name = printable(&entry.name);
    vault.lock();

    let (code, seconds) = password_manager::totp::current_code(&secret);
    println!("{entry_name}: {code}");
    println!("Valid for {seconds} more second{}.", if seconds == 1 { "" } else { "s" });
    Ok(())
}

fn save_totp(vault: &mut Vault, path: &Path, name: &str, secret: &str) -> AppResult<()> {
    change(vault, path, |vault| {
        let old = vault.find(name).ok_or_else(|| VaultError::Refused(not_found(name)))?;
        let mut entry = old.clone();
        entry.totp_secret = secret.to_string();
        vault.replace_entry(name, entry);
        Ok(())
    })
}

// False if nothing was moved because the user has to choose first.
fn run_sync(path: &Path, url: Option<&str>, push: bool, pull: bool) -> AppResult<bool> {
    use password_manager::sync::{Force, HttpStore, SyncError, SyncOutcome, SyncState};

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
    let store = HttpStore::new(&state.url, sync::client_token(""));

    let force = if push {
        Force::Push
    } else if pull {
        Force::Pull
    } else {
        Force::Auto
    };

    let outcome = match sync::sync(&store, path, &mut state, force) {
        // Another device uploaded while this one was about to.
        Err(SyncError::Conflict { server_version }) => SyncOutcome::Conflict { server_version },
        outcome => outcome?,
    };
    let notes = state.save(path);

    let server = printable(&state.url);
    match &outcome {
        SyncOutcome::UpToDate => {
            println!("Already in sync with {server} (version {}).", state.last_synced_version);
        }
        SyncOutcome::Pushed { version, backed_up } => {
            println!("Uploaded your vault to {server}. It is now at version {version} there.");
            if let Some(backup) = backed_up {
                println!("The server's previous copy was saved to {}.", shown(backup));
            }
        }
        SyncOutcome::Pulled { version, backed_up } => {
            println!("Downloaded the vault from {server} (version {version}).");
            if let Some(backup) = backed_up {
                println!("Your previous copy was saved to {}.", shown(backup));
            }
        }
        question => {
            println!("{}", printable(&question.question().unwrap_or_default()));
            let kept = match question {
                SyncOutcome::ServerEmpty => "",
                _ => " (the server's is saved on this computer first)",
            };
            println!("  pm-cli sync --push   upload your copy{kept}");
            if question.keep_server().is_some() {
                println!(
                    "  pm-cli sync --pull   take the server's copy (yours is backed up first)"
                );
            }
        }
    }
    notes.map_err(|e| {
        format!(
            "{e}. That was only the note of this sync, so the next one may ask which copy to keep."
        )
    })?;
    Ok(outcome.question().is_none())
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
    let old = vault.clone();
    vault.change_master_password(&new_master, hardware_key.as_deref())?;
    vault.save_to_file(path).map_err(not_saved)?;

    // A key would have to be touched again, so with one this checks less.
    let works = std::fs::read(path).is_ok_and(|saved| match hardware_key {
        None => Vault::unlock(&saved, &new_master).is_ok(),
        Some(_) => vault.opens(&saved),
    });
    if !works {
        return Err(
            "the file was saved but doesn't open with the new master password. Bring back \
                    the one from before with: pm-cli restore"
                .into(),
        );
    }
    println!("Master password changed. The file was read back and opens with it.");

    offer_to_delete_old_backups(path, input, &old, &vault)?;
    vault.lock();
    println!(
        "\nAny other copy of the file, such as a .conflict file, opens with the old password."
    );
    if sync::SyncState::sidecar_path(path).exists() {
        println!("So does the one on your sync server, until you run: pm-cli sync");
    }
    if BrowserConfig::sidecar_path(path).exists() {
        println!("The browser extension needs the new token that pm or `pm-cli connect` shows.");
    }
    Ok(())
}

fn offer_to_delete_old_backups(
    path: &Path,
    input: &mut Input,
    old: &Vault,
    new: &Vault,
) -> AppResult<()> {
    let found = backup::opened_by(old, path, &backup::default_dir());
    let (elsewhere, here): (Vec<_>, Vec<_>) = found.into_iter().partition(|b| b.elsewhere);

    if let (Some(newest), Some(oldest)) = (here.first(), here.last()) {
        println!(
            "\nThe old master password still opens {} of this file, made {}.",
            count(here.len(), "backup"),
            backup::made_between(oldest, newest),
        );
        println!("Without them you can't go back to how the file was before now.");
        delete_if_wanted(input, &here)?;
    }
    let neither = backup::opened_by_neither(old, new, path, &backup::default_dir());
    if let (Some(newest), Some(oldest)) = (neither.first(), neither.last()) {
        println!(
            "\n{} of this location, made {}, can't be opened with the old or the new master\n\
             password. They may be from an earlier password, or from another file that was here.",
            count(neither.len(), "backup"),
            backup::made_between(oldest, newest),
        );
        println!(
            "If someone may know that password, delete them. Keep them if you still need them."
        );
        delete_if_wanted(input, &neither)?;
    }
    // They may be the only backups of a copied file that is still in use.
    if !elsewhere.is_empty() {
        println!(
            "\nIt also opens {} from another location. Nothing there was deleted, because a copy \
             of\nthis file that you still use may need it:",
            count(elsewhere.len(), "backup"),
        );
        let folders: BTreeSet<&Path> = elsewhere.iter().filter_map(|b| b.path.parent()).collect();
        for folder in folders {
            println!("  {}", shown(folder));
        }
    }
    Ok(())
}

fn delete_if_wanted(input: &mut Input, backups: &[Backup]) -> AppResult<()> {
    if input.confirm("Delete them? [y/N] ")? {
        backup::delete(backups)
            .map_err(|e| format!("the password was changed, but not every backup went: {e}"))?;
        println!("Deleted {}.", count(backups.len(), "backup"));
    } else {
        println!("Kept them.");
    }
    Ok(())
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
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

    let mut copied: Option<CopiedSecret> = None;
    let mut ask = true;

    let ended = loop {
        if ask {
            print!("pm> ");
            io::stdout().flush()?;
            ask = false;
        }

        // Waiting can stand still while the computer sleeps, so it's done in
        // short steps, and the time that has passed is checked after each.
        let mut wait = session.idle_time_left().min(LONGEST_WAIT);
        if let Some(copied) = &copied {
            wait = wait.min(copied.time_left());
        }
        let line = match receiver.recv_timeout(wait) {
            Ok(line) => Some(line),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                println!();
                break Ok(());
            }
        };
        if session.check_idle() {
            println!(
                "\nLocked after {} idle. Run `pm-cli open` to unlock again.",
                describe(idle_timeout)
            );
            break Ok(());
        }
        if let Some(due) = copied.take_if(|c| c.time_left().is_zero()) {
            println!("\n({})", clear_clipboard(due));
            ask = true;
        }
        let Some(line) = line else {
            continue;
        };
        ask = true;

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
                break Ok(());
            }
            "help" => println!("Commands: list, get NAME, show NAME, generate [LENGTH], lock"),
            "generate" => {
                let length = rest.parse().unwrap_or(20);
                println!("{}", generate_password(length).as_str());
            }
            "list" | "get" | "show" => {
                // Using the vault resets the idle timer.
                let Some(vault) = session.vault() else {
                    continue;
                };
                match vault.reload_if_changed(path) {
                    Ok(false) => {}
                    Ok(true) => println!("(The password file was changed, so it was read again.)"),
                    Err(VaultError::ChangedOnDisk) => {
                        session.lock();
                        break Err("the password file was replaced, or its master password was \
                                   changed, so this was locked. Run `pm-cli open` again."
                            .into());
                    }
                    Err(e) => print_error(&format!("Showing what was read earlier: {e}")),
                }
                match command {
                    "list" => {
                        for e in vault.entries() {
                            println!("{}", printable(&e.name));
                        }
                        if vault.entries().is_empty() {
                            println!("(empty)");
                        }
                    }
                    "show" => match vault.find(rest) {
                        Some(e) => {
                            let on_screen = io::stdout().is_terminal();
                            println!("{}", for_reading(&e.password, on_screen).as_str());
                        }
                        None => println!("No login named \"{}\".", printable(rest)),
                    },
                    _ => match vault.find(rest) {
                        Some(e) => {
                            // First, or it would clear the same password copied again.
                            if let Some(earlier) = copied.take() {
                                let _ = earlier.clear();
                            }
                            match CopiedSecret::copy(&e.password, CLIPBOARD_CLEAR_AFTER) {
                                Ok(now) => {
                                    println!(
                                        "Copied. The clipboard clears in {CLIPBOARD_SECONDS} seconds."
                                    );
                                    copied = Some(now);
                                }
                                Err(e) => {
                                    println!(
                                        "Couldn't use the clipboard ({e}). Try: show {}",
                                        printable(rest)
                                    )
                                }
                            }
                        }
                        None => println!("No login named \"{}\".", printable(rest)),
                    },
                }
            }
            other => {
                println!("Unknown command \"{}\". Type help to see the commands.", printable(other))
            }
        }
    };

    // On the way out, don't leave a password sitting on the clipboard.
    session.lock();
    if let Some(copied) = copied {
        println!("{}", clear_clipboard(copied));
    }
    ended
}

fn run_connect(
    path: &Path,
    input: &mut Input,
    idle_minutes: u64,
    reset_token: bool,
    port: Option<u16>,
) -> AppResult<()> {
    let mut vault = unlock(path, input)?;
    let address = match port {
        Some(port) => format!("127.0.0.1:{port}"),
        None => browser::DEFAULT_ADDR.to_string(),
    };
    // Before a reset, so a connector that already runs here keeps its token.
    let server = TcpListener::bind(&address).map_err(|e| {
        format!(
            "couldn't start the connector on {address}: {e}. It may already be running, here or \
             in pm."
        )
    })?;
    let config = match reset_token {
        true => BrowserConfig::reset(path),
        false => BrowserConfig::load_or_create(path),
    }
    .map_err(|e| format!("couldn't read or create the connector token: {e}"))?;

    let token = config.token(&vault);
    let records = take_logins(&mut vault)?;
    let ready = count(records.len(), "login");
    let mut state = browser::ConnectorState::new(token.clone());
    state.logins = browser::LoginSnapshot::open(records);
    if idle_minutes > 0 {
        state.idle_limit = Some(Duration::from_secs(idle_minutes.saturating_mul(60)));
    }

    println!("The browser connector is running. Your vault stays on this computer.");
    println!();
    println!("In the extension's settings, paste this token:");
    println!("  {}", token.as_str());
    println!();
    println!("{ready} ready. A password is only sent to the extension when you click Fill.");
    if idle_minutes > 0 {
        println!(
            "It locks itself after {} without use; restart to use it again.",
            describe(Duration::from_secs(idle_minutes.saturating_mul(60)))
        );
    }
    println!("Press Ctrl-C to stop (this locks your vault).");

    let state = Arc::new(Mutex::new(state));
    let activity = Arc::new(AtomicU64::new(browser::now_millis()));
    {
        let (state, activity) = (Arc::clone(&state), Arc::clone(&activity));
        let path = path.to_path_buf();
        thread::spawn(move || {
            let why = keep_current(&path, vault, config, &state, &activity);
            state.lock().unwrap_or_else(|p| p.into_inner()).logins.clear();
            println!("\nLocked {why} Restart `pm-cli connect` to use the extension again.");
        });
    }
    browser::serve(server, state, activity);
    Ok(())
}

// Watches the time and the file for as long as the connector is unlocked, and
// returns why it has to lock.
fn keep_current(
    path: &Path,
    mut vault: Vault,
    mut config: BrowserConfig,
    state: &Mutex<browser::ConnectorState>,
    activity: &AtomicU64,
) -> &'static str {
    loop {
        thread::sleep(LONGEST_WAIT);
        {
            let state = state.lock().unwrap_or_else(|p| p.into_inner());
            let idle = state.idle_limit.is_some_and(|limit| browser::idle_for(activity, limit));
            if idle || !state.logins.unlocked {
                return "because nobody used it for a while.";
            }
        }

        match vault.reload_if_changed(path) {
            Ok(true) => {
                let Ok(records) = take_logins(&mut vault) else {
                    return "because the password file couldn't be read again.";
                };
                say(format_args!(
                    "The password file was changed. {} ready now.",
                    count(records.len(), "login")
                ));
                let logins = browser::LoginSnapshot::open(records);
                state.lock().unwrap_or_else(|p| p.into_inner()).logins = logins;
            }
            Err(VaultError::ChangedOnDisk) => {
                return "because the password file was replaced or its master password was \
                        changed.";
            }
            // A drive that is busy for a moment is no reason to stop.
            Ok(false) | Err(_) => {}
        }

        // pm can make a new token while this runs.
        if let Ok(current) = BrowserConfig::load_or_create(path)
            && current != config
        {
            config = current;
            let token = config.token(&vault);
            say(format_args!(
                "The token was reset. The extension needs this one now:\n  {}",
                token.as_str()
            ));
            state.lock().unwrap_or_else(|p| p.into_inner()).token = token;
        }
    }
}

// println! would end the thread that locks the connector if the output is closed.
fn say(text: std::fmt::Arguments) {
    let _ = writeln!(io::stdout(), "{text}");
}

// Leaves the vault empty in memory. Its key stays, to read the file again when
// it changes, but the notes and two-factor keys aren't needed here.
fn take_logins(vault: &mut Vault) -> Result<Vec<browser::LoginRecord>, VaultError> {
    let entries = vault.take_entries()?;
    let record = |e: &Entry| browser::LoginRecord {
        name: e.name.clone(),
        url: e.url.clone(),
        username: e.username.clone(),
        password: e.password.clone(),
    };
    Ok(entries.iter().map(record).collect())
}

// Helpers shared by the commands

fn unlock(path: &Path, input: &mut Input) -> AppResult<Vault> {
    let bytes = std::fs::read(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            missing_vault(path)
        } else {
            format!("couldn't read {}: {e}", shown(path))
        }
    })?;

    let master = input.secret("Master password: ")?;
    let hardware_key: Option<Box<dyn HardwareKey>> = match Vault::hardware_method(&bytes)? {
        Some(method) => Some(connect_hardware_key(method)?),
        None => None,
    };

    Ok(Vault::unlock_with_key(&bytes, &master, hardware_key.as_deref())?)
}

// Saves an edit. It is made on the newest version of the file, so nothing that
// another program saved since the unlock is lost. That's why the edit has to look
// things up again.
fn change<T>(
    vault: &mut Vault,
    path: &Path,
    edit: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
) -> AppResult<T> {
    let updated = vault.update_file(path, edit).map_err(not_saved)?;
    warn_without_backup(updated.backup_failed.as_deref());
    Ok(updated.value)
}

fn not_saved(error: VaultError) -> String {
    match error {
        VaultError::Refused(why) => why,
        VaultError::ChangedOnDisk => "the password file was changed by another program while this \
                                      command was running. Nothing was saved. Run the command \
                                      again."
            .to_string(),
        other => format!("{other}. Nothing was saved."),
    }
}

fn warn_without_backup(why: Option<&str>) {
    if let Some(why) = why {
        print_error(&format!("Warning: {why}. Your change itself was saved."));
    }
}

fn missing_vault(path: &Path) -> String {
    let start = format!("there's no password file at {}.", shown(path));
    if !backup::list(path, &backup::default_dir()).is_empty() {
        format!("{start} There are backups of it. Bring one back with: pm-cli restore")
    } else if Path::new(location::VAULT_FILE_NAME).is_file() {
        format!("{start} To use the one in this folder, add: --file {}", location::VAULT_FILE_NAME)
    } else {
        format!("{start} Create one with: pm-cli init")
    }
}

fn not_found(name: &str) -> String {
    format!("there's no login named \"{}\". Use `pm-cli list` to see the names.", printable(name))
}

// A name the way it has to be typed in a command.
fn as_typed(name: &str) -> String {
    let shown = printable(name);
    let plain = |c: char| c.is_alphanumeric() || "-_.@".contains(c);
    if shown.chars().all(plain) { shown } else { format!("\"{shown}\"") }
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

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn every_command_and_option_has_a_help_text() {
        fn check(command: &clap::Command, missing: &mut Vec<String>) {
            if command.get_about().is_none_or(|about| about.to_string().trim().is_empty()) {
                missing.push(command.get_name().to_string());
            }
            for arg in command.get_arguments() {
                if arg.get_help().is_none_or(|help| help.to_string().trim().is_empty()) {
                    missing.push(format!("{} {}", command.get_name(), arg.get_id()));
                }
            }
            command.get_subcommands().for_each(|sub| check(sub, missing));
        }
        let mut missing = Vec::new();
        let mut cli = Cli::command();
        cli.build();
        check(&cli, &mut missing);
        assert!(missing.is_empty(), "no help text for {missing:?}");
    }

    #[test]
    fn a_shown_password_is_exact_unless_a_terminal_reads_it() {
        let tricky = "a\x1b]52;c;aGk=\x07b\r\n";
        assert_eq!(*for_reading(tricky, false), tricky);
        assert_eq!(*for_reading(tricky, true), printable(tricky));
        assert_eq!(*for_reading("pässword 1!", true), "pässword 1!");
    }

    #[test]
    fn a_name_with_spaces_is_quoted_in_a_command() {
        assert_eq!(as_typed("Email"), "Email");
        assert_eq!(as_typed("My Bank"), "\"My Bank\"");
    }

    #[test]
    fn a_breach_check_without_answers_is_not_good_news() {
        let clean = health::HealthSummary { total: 3, ..Default::default() };
        let said = |unchecked, weak, asked| {
            let summary = health::HealthSummary { unchecked, weak, ..clean };
            health_headline(&summary, asked).join("\n")
        };
        assert!(said(0, 0, true).contains("Everything looks good"));
        assert!(said(3, 0, false).contains("Everything looks good"));

        let offline = said(3, 0, true);
        assert!(offline.contains("Couldn't get an answer") && !offline.contains("looks good"));
        let partly = said(1, 0, true);
        assert!(partly.contains("(1 login couldn't") && !partly.contains("looks good"));
        assert!(said(3, 2, true).contains("2 weak"));
    }
}
