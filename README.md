<img src="docs/logo.png" alt="pm logo" width="96" align="left">

# pm: a self-hosted password manager

[![Build](https://github.com/willschronce/password-manager/actions/workflows/build.yml/badge.svg)](https://github.com/willschronce/password-manager/actions/workflows/build.yml)

<br clear="left">


A password manager you run entirely yourself. Every login lives in a single
encrypted file on your own computer, opened only by your master password, and
optionally, a security key such as a YubiKey. Nothing is ever sent to a server.

Written in Rust, it ships as three programs that share the same encrypted file:

- **`pm`**, the desktop app: your logins in a searchable list, with copy
  buttons, a password generator, two-factor (TOTP) codes with a live countdown,
  and automatic locking. On Windows it lives in the system tray (the small icons
  next to the clock): clicking the tray icon opens a compact flyout above the
  tray where you can unlock and copy a login without opening the full window,
  and the full app is one click away. Closing a window hides it back to the tray
  and locks the vault. This is the one most people run.
- **`pm-cli`**, a command-line tool: commands such as `pm-cli add Email`, for
  scripts and terminals.
- **`pm-server`**, an optional little server you run yourself, so you can sync
  the vault across your own devices. It only ever stores the encrypted file; it
  never sees your master password or any password inside.

![The desktop app, showing a list of logins and one login's details](docs/screenshot.png)

The encrypted file is called the *vault* throughout the source code; in the
apps it is shown simply as "your password file".

## Download (Windows)

Each [release](https://github.com/willschronce/password-manager/releases) has
two downloads. Most people want the first.

**The app:** download `pm.exe` and double-click it. No installer, and nothing
to unzip. That one file is the whole desktop app, and the browser extension is
built in: open the app, click **Browser extension**, and use **Save** to write
the extension folder out (see [Browser extension](#browser-extension-optional)
below).

**Command line tools (optional):** download `pm-command-line-tools.zip` only if
you want to work from a terminal. It holds `pm-cli.exe` (the command line) and
`pm-server.exe` (the sync server), with a short readme. The desktop app does
everything these do, so most people can skip this. You can also
[build them from source](#building-from-source).

The [Releases page](https://github.com/willschronce/password-manager/releases)
always has the latest tagged version; see [CHANGELOG.md](CHANGELOG.md) for
what changed in each one. Every push to `main` is also built automatically by
GitHub Actions on a Windows runner, so the newest in-progress build is
available as the **password-manager-windows** artifact under the
[Actions](https://github.com/willschronce/password-manager/actions) tab.

> **Note:** the executables are not yet code-signed, so Windows SmartScreen may
> warn ("Windows protected your PC", unknown publisher) on first launch. This is
> expected for an unsigned build. Choose **More info → Run anyway**. Code
> signing is on the [roadmap](#roadmap).

## Security design

1. The master password is stretched with **Argon2id** (256 MiB of memory, three
   passes), which makes each guess cost roughly half a second and 256 MiB of
   RAM, so an attacker with the file can only try a few guesses per second.
2. That derived key wraps a second, random **vault key**. Changing the master
   password only re-wraps this small key, so the stored logins never have to be
   re-encrypted.
3. The vault key encrypts the logins with **XChaCha20-Poly1305**, an
   authenticated cipher. Altering a single byte of the file makes decryption
   fail.
4. **Optional security key:** an answer from a FIDO2 key (such as a YubiKey) is
   mixed into step 1, so the file and master password together are still not
   enough without the physical key.
5. **Automatic locking:** an open session locks itself after five idle minutes.
6. **Memory hygiene:** keys, passwords and decrypted logins are zeroed as soon
   as they are no longer needed.

Nothing secret is written to disk, not even a hash of the master password. All
cryptographic primitives come from the [RustCrypto](https://github.com/RustCrypto)
libraries; the project implements no cryptography of its own.

## Threat model

No password manager can fully defend against malware already running on the
machine, because the vault must ultimately be decrypted there. The goal is to
keep the vault locked as much as possible and to make a stolen file useless.

| Situation | Protected? | Why |
|---|---|---|
| Laptop stolen, or the vault file copied | Yes | The file is encrypted data only; each guess costs ~0.5 s and 256 MiB |
| A backup or cloud copy of the file leaks | Yes | Same: nothing readable is stored |
| Master password known, but the file is not available | Yes | The file never leaves the device |
| Both the file and the master password are obtained | Only with a security key | A hardware-key vault also requires the physical key |
| The vault file is modified | Detected | Authentication fails and the file refuses to open |
| The machine is used while the vault is unlocked | Partly | Auto-lock after five idle minutes narrows, but cannot close, this window |
| A copied password left on the clipboard | Partly | Cleared after 20 seconds, and excluded from Windows clipboard history, but readable by other apps during those 20 seconds |
| The browser extension asks for a login | Partly | The connector listens only on `127.0.0.1`, needs the app's token, and returns only an exact host match on a click, but any program on your own machine that has the token could ask while the connector runs |
| Malware or a keylogger on the machine | No | It can observe the master password being typed, or read memory while the vault is open |
| A weak master password | No | Offline guessing remains possible; a minimum of 12 characters is enforced |
| A forgotten master password | No | There is no recovery, by design |

Also out of scope: physical access to RAM, compromised hardware, and a
compromised operating system. Memory zeroing is best-effort: the OS may page
memory to disk before it is wiped, and the GUI toolkit (egui) keeps short-lived
copies of text-box contents that the project's code cannot reach.

The app makes no network connection on its own. The two that go out are both
things you turn on: syncing to a server you run (`pm-cli sync`), and the opt-in
breach check (`pm-cli health --check-breaches`), which sends only a
five-character hash prefix (never a password) as described under **Password
health**. The optional browser connector (run from the app, or `pm-cli
connect`) is the one listener: it accepts connections only on `127.0.0.1`, so
nothing on your network or the internet can reach it.

## Building from source

### Prerequisites

Install the Rust toolchain from [rustup.rs](https://rustup.rs). On Windows,
accept the Visual Studio C++ build tools when prompted, then open a new terminal
and confirm the install:

```
cargo --version
```

### Build and test

```
cargo test                      # run the test suite
cargo build --release           # build the app (pm), pm-cli and pm-server
cargo run --bin pm              # launch the desktop app
```

The release build produces `target/release/pm.exe` (the desktop app),
`target/release/pm-cli.exe` and `target/release/pm-server.exe`, self-contained
executables with no runtime or extra DLLs to ship.

### Releasing a new version

Releases are automatic. Raise the `version` in `Cargo.toml`, add a matching
section to [CHANGELOG.md](CHANGELOG.md), and push to `main`. GitHub Actions then
builds the apps and publishes a new `v<version>` release with `pm.exe` (the
whole desktop app, with the browser extension built in) and the optional
`pm-command-line-tools.zip` (`pm-cli.exe` and `pm-server.exe`). If the version
already has a release, nothing is published, so ordinary pushes are safe.

## Usage

### Desktop app

Launch `pm` (or run `cargo run --bin pm`). On first run it offers to
create a password file; afterwards it asks for the master password. From the
window you can add and edit logins, generate passwords, search, copy a password
to the clipboard (cleared automatically after 20 seconds), and lock the vault.
It auto-locks after five idle minutes. A login that has a two-factor secret
shows its current 6-digit code with a countdown and a **Copy** button.

The **Import** button brings in logins from another password manager. Pick the
CSV file you exported, check the question it asks ("Import 42 logins, skip 3
duplicates?"), and confirm. See [Import from another password manager](#import-from-another-password-manager).

The **Sync** button syncs your vault with a server you run, in one click,
without the command line. Enter the server's address once, then **Sync now**.
If both your copy and the server's changed since the last sync, it asks which
one to keep and backs up the other first. See
[Sync across devices](#sync-across-devices-optional) below for the server.

On Windows the app starts in the system tray rather than opening a window right
away. Left-click the tray icon to open the compact flyout above the tray: when
locked it asks only for your master password, and once unlocked it shows a
search box and your logins with buttons to copy the username, password or 2FA
code. From there, **Open full app** switches to the full window, and **Lock**
locks the vault. Right-click the tray icon for a **Show** / **Quit** menu.
Closing a window hides it back to the tray and locks the vault, so the app stays
a click away without leaving your passwords on screen.

By default the app keeps your password file at
`%APPDATA%\pm\my-passwords.pmv` (on Linux and macOS,
`~/.local/share/pm/my-passwords.pmv`). If you have a `my-passwords.pmv` next to
the program from an earlier version and there is none at the new location, it is
moved there the first time you run it, and you are told where it went. An
existing file is never overwritten by the move. To use a different file, type
its path in the **Password file** box, or pass it on the command line:

```
cargo run --bin pm -- other-passwords.pmv
```

### Command line

The `pm-cli` tool uses the same default file as the desktop app. It no longer
looks in the current folder, so add `--file my-passwords.pmv` to use a file
there. Passwords are not echoed while typing.

```
pm-cli init                         # create a new password file
pm-cli add Email -u you@example.com # save a login (prompts for its password)
pm-cli add Bank -g                  # save a login with a generated password
pm-cli list                         # list names and usernames (never passwords)
pm-cli get Email                    # copy a password to the clipboard for 20 s
pm-cli totp Email --set             # add a two-factor secret to a login
pm-cli totp Email                   # show its current 6-digit code
pm-cli health                       # flag weak, reused or old passwords
pm-cli health --check-breaches      # also check against known breaches (opt-in)
pm-cli import passwords.csv         # bring in logins from a Chrome, Firefox or Bitwarden export
pm-cli sync --url http://host:8080  # set a sync server and sync (see "Sync" below)
pm-cli passwd                       # change the master password
pm-cli remove Bank                  # delete a login
pm-cli restore                      # bring back an earlier copy of the file
pm-cli open                         # stay unlocked; auto-locks after 5 idle minutes
pm-cli generate                     # print a strong random password
pm-cli generate --no-symbols        # ...using only letters and digits
pm-cli --help                       # list every command
```

The desktop app and `pm-cli` share the same file, so a login added in one
appears in the other.

### Command reference

| Command | Description |
|---|---|
| `pm-cli init` | Create a new password file (`--hardware-key` requires a FIDO2 security key) |
| `pm-cli add NAME -u USER` | Save a login; prompts for its password (`-g` generates one) |
| `pm-cli list` | List names and usernames |
| `pm-cli get NAME` | Copy the password to the clipboard for 20 seconds (`--show` prints it) |
| `pm-cli totp NAME` | Show the login's two-factor code (`--set` adds a secret, `--remove` clears it) |
| `pm-cli health` | Flag weak, reused or old passwords (`--check-breaches` also checks Have I Been Pwned) |
| `pm-cli import FILE` | Import a Chrome/Edge, Firefox or Bitwarden CSV export (`--yes` skips the question) |
| `pm-cli sync` | Sync with your server (`--url` sets it; `--push` / `--pull` resolve a conflict) |
| `pm-cli remove NAME` | Delete a login |
| `pm-cli restore` | List backups by date and restore the one you pick |
| `pm-cli generate` | Print a strong random password (`--no-digits` / `--no-symbols` to leave those out) |
| `pm-cli passwd` | Change the master password |
| `pm-cli open` | Stay unlocked and enter commands; auto-locks after 5 idle minutes |
| `pm-cli connect` | Run the local connector so the browser extension can fill your logins |
| `pm` | Launch the desktop app |

Every command accepts `--file NAME` to use a different password file (the older
`--vault` spelling still works).

## Backups

Before every change to your password file, including a download from your sync
server, a copy of the file as it was is saved under `%APPDATA%\pm\backups\` (on
Linux and macOS, `~/.local/share/pm/backups/`). Each password file gets its own
folder there, named after an ID worked out from the file itself. For each
password file the newest 10 copies are kept, plus the newest copy of each day for
the last 30 days. Older ones are deleted, but only ever from that file's own
folder, so another password file can never push your backups out. The copies are
encrypted, because they are copies of the encrypted file.

To go back to an earlier copy, click **Restore from backup** in the app, or run
`pm-cli restore`. Your current file is backed up first, so a restore can be
undone. The list shows backups from every password file that has lived at that
location, so starting a new file at the same path never hides or deletes the old
file's backups. When the app is unlocked, each backup made by the open file also
shows how many logins it holds. If the password file is missing but backups of it
exist, the app offers to restore one before it offers to create a new, empty
file (`pm-cli init --new` does that from the terminal).

Things to know:

- A backup opens with the master password (and security key) you had when it was
  made. If you change your master password because someone may know it, delete
  the old backups too.
- A login you delete stays in older backups until they are pruned.
- Moving or renaming your password file is fine: its backups are found again
  from the file itself. The ID changes when you change the master password, so
  backups from before the change are listed only at the old location.
- The backups are on the same disk as the password file. They protect against
  mistakes, not against a lost or broken computer. Keep a copy somewhere else for
  that.

## Import from another password manager

Export your logins from the other manager as a CSV file, then import it with the
**Import** button in the desktop app or `pm-cli import FILE`. These exports are
recognised from their header row:

| From | How to export | Notes |
|---|---|---|
| Chrome and Edge | Settings, Passwords, Export passwords | Name, address, username, password and note |
| Firefox | Passwords page, menu, Export passwords | Named after the site, since Firefox has no name |
| Bitwarden | Tools, Export vault, format `.csv` | Logins only; notes, cards and identities are skipped. A two-factor secret is kept |

Before anything is saved, you're asked a question such as "Import 42 logins,
skip 3 duplicates?". A login counts as a duplicate when its site, username and
password all match one already in the vault, or one earlier in the same file.
Rows with no password are skipped too. If an imported login has the same name as
a different one you already have, it's saved as "Name (username)" or "Name (2)"
so nothing is replaced.

The export file holds your passwords unencrypted, so **delete it as soon as the
import finishes** (and empty the Recycle Bin). Import only reads the file: it
isn't copied, and its contents are never logged or shown in an error message.

## Password health

`pm-cli health` (and the **Health check** button in the desktop app) looks over
your saved logins and flags three things:

- **Weak**: a password that's short or low on variety.
- **Reused**: the same password on more than one login.
- **Old**: a password you last changed more than a year ago.

These checks run entirely on your own machine; nothing leaves it. The strength
rating is a simple, transparent score based on length and the mix of character
types. It is a guide, not a guarantee.

### The breach check (opt-in)

You can also have each password looked up in the
[Have I Been Pwned](https://haveibeenpwned.com/) Pwned Passwords database to see
if it has appeared in a known data breach. This is **off until you ask for it**
(the button on the dashboard, or `pm-cli health --check-breaches`), because it
makes a network request.

It's built so your password never leaves your machine, using *k-anonymity*:

1. Your password is run through SHA-1 (a one-way hash).
2. Only the **first five characters** of that hash are sent to the service.
3. The service returns every hash it knows starting with those five characters
   (hundreds of them), and your computer finds the match locally.

The service never sees your password, or even which of the returned hashes was
yours. A padding option is used so the size of the reply gives nothing away
either. If a check can't reach the service, the app says so rather than implying
your passwords are clean.

## Sync across devices (optional)

You can keep your vault on more than one device by running your own small
server. The key point: **the server only ever stores the encrypted file.** It
never receives your master password, and it cannot read a single entry. All
the encryption happens on your own machine. A stolen or snooping server learns
nothing but the file's size and when it changed.

Start the server (on the machine that will hold the shared copy):

```
pm-server                       # listens on http://127.0.0.1:8080
pm-server --addr 0.0.0.0:8080   # listen for other machines on your network
pm-server --data ./vault-data   # where to keep the stored file
```

Then, on each device, point `pm-cli sync` at it once; after that, just run
`pm-cli sync`:

```
pm-cli sync --url http://127.0.0.1:8080   # first time: remember this server
pm-cli sync                                # upload your changes / download others'
```

The desktop app does the same from the **Sync** button: enter the address once
and click **Sync now**. It shares the server address and the sync notes with
`pm-cli`, so you can set things up in either one. If the server needs a token,
set `PM_SYNC_TOKEN` in the environment before launching the app, the same as for
`pm-cli`.

How it decides what to do:

- If you changed your vault and the server hasn't, your copy is uploaded.
- If the server has a newer copy and you haven't changed yours, it's downloaded.
- If **both** changed since you last synced, nothing is moved. `pm-cli sync`
  tells you and you choose: `pm-cli sync --pull` (keep the server's copy) or
  `pm-cli sync --push` (keep yours). Either way, the copy that loses is saved next
  to your vault as `<vault>.conflict-<timestamp>` first, so nothing is lost.

To require an access token (worth doing the moment the server is reachable by
anyone else), set the same secret on both sides:

```
# on the server
PM_SERVER_TOKEN=some-long-secret pm-server
# on each device
PM_SYNC_TOKEN=some-long-secret pm-cli sync
```

The token is read from the environment, so it is never written to disk or shown
in the list of running programs. Because the stored file is already encrypted,
the token isn't what protects your passwords. It just keeps strangers from
reading or overwriting your file on a reachable server.

**For now the server speaks plain HTTP**, which is fine on your own machine or a
trusted home network. Running it on the public internet safely needs HTTPS
(for example behind a reverse proxy that adds TLS); that is the planned next
step.

## Browser extension (optional)

A small extension for Chrome, Edge and Firefox can fill your saved logins into
websites. It talks to the app over a connector that runs **only on your own
computer** (`127.0.0.1`), so your vault never goes anywhere. Two things keep
that safe:

- The extension has to send a **token** that the app generates, so a random web
  page can't ask for your logins even though it, too, runs in your browser.
- A login is only ever returned for an **exact** host match, so a look-alike
  domain like `github.com.evil.example` gets nothing, and it only fills when
  **you click**, never silently.

The master password never reaches the extension. The app unlocks the vault,
hands over only the single login you clicked, and locks itself when idle.

### Set it up (one time, about two minutes)

The extension is built into the app, so there's nothing extra to download. The
app writes it out for you as a ready-to-load folder.

1. **Save the files from the app.** In the desktop app (pm), click
   **Browser extension**, then **Save for Chrome or Edge** or **Save for
   Firefox**. The app writes the extension folder next to `pm.exe` and tells
   you the exact path.
2. **Load it.**
   - **Chrome or Edge:** open `chrome://extensions` (Edge: `edge://extensions`),
     turn on **Developer mode** with the switch in the corner, click **Load
     unpacked**, and pick the `pm-extension-chrome` folder the app saved.
   - **Firefox:** open `about:debugging`, click **This Firefox**, click **Load
     Temporary Add-on**, and pick the `manifest.json` inside the
     `pm-extension-firefox` folder the app saved. (Firefox clears a temporary
     add-on when it closes, so you load it again next time.)

   Either way, the green **pm** icon appears in your toolbar.
3. **Turn on the connector in the app.** In the same **Browser extension**
   pop-up, click **Turn on**, then **Copy token**. The app runs the connector
   itself, so there's no terminal step. (If you prefer the command line, build
   `pm-cli` from source and run `pm-cli connect`, which does the same thing and
   prints the token.)
4. **Paste the token.** Click the **pm** icon in your browser, then
   **Settings**, paste the token, and click **Save**. Click **Test connection**
   to confirm it worked. (The server address is already filled in; you only need
   to touch it under **Advanced** if you changed the connector's address.)

That's it. On a site's sign-in page, click the **pm** icon, and if you have a
matching login, click **Fill**.

The in-app connector turns off when the app locks itself (after 5 idle minutes)
or when you click **Turn off**. If you use `pm-cli connect` on the command line
instead, it locks itself after 15 idle minutes, or run
`pm-cli connect --idle-minutes 0` to keep it unlocked until you stop it with
Ctrl-C.

## Security key (optional)

You can require a physical FIDO2 security key (such as a YubiKey 5) in
addition to your master password. This uses the key's standard **hmac-secret**
feature over USB. Unlike the older challenge-response method, it needs no USB
driver change (no Zadig). The downloadable Windows `.exe` is built with this
turned on, so the desktop app shows a "require a security key" option when you
create a password file.

> **Windows note:** talking to a security key over USB needs administrator
> rights on Windows, so run the app as administrator (right-click → *Run as
> administrator*) when a password file uses a key. On Linux and macOS no special
> rights are needed.

When you create the file, the app asks the key to make a credential and stores
the key's non-secret credential id in the file. To unlock, the app asks the same
key for an answer and mixes it into the key derivation. A vault made with a key
cannot be opened without that key, even if someone has both the file and your
master password.

To build it yourself:

```
cargo run --release --features fido2 --bin pm
cargo run --release --features fido2 --bin pm-cli -- --file key-passwords.pmv init --hardware-key
```

> **Experimental.** The FIDO2 code is new and has not yet been verified against
> every key on real hardware. Try it with a test file before trusting it with
> real passwords. If a key is lost, a vault made with it cannot be recovered, so
> keep a password-only backup until you have confirmed it works with your key.

An older challenge-response method (YubiKey slot 2, HMAC-SHA1) is also still
available behind the `yubikey` feature, but on Windows it needs a one-time USB
driver change with [Zadig](https://zadig.akeo.ie/), so the FIDO2 method above is
preferred.

## Project layout

```
password-manager/
├── Cargo.toml              project manifest and dependencies
├── Cargo.lock              pinned dependency versions (reproducible builds)
├── CHANGELOG.md            what changed in each version
├── src/
│   ├── gui.rs              the pm desktop app (window, widgets, Windows tray)
│   ├── main.rs             the pm-cli command-line interface
│   ├── server.rs           the pm-server sync server
│   ├── lib.rs              library root and public API overview
│   ├── vault.rs            create, save and unlock: the encryption core
│   ├── location.rs         where the password file lives, and moving an old one
│   ├── backup.rs           backups before each save, pruning and restore
│   ├── format.rs           on-disk vault file format
│   ├── session.rs          idle auto-lock
│   ├── hardware.rs         optional security-key support (FIDO2 / YubiKey)
│   ├── hardware/fido2.rs   the FIDO2 hmac-secret method
│   ├── generator.rs        random password generation
│   ├── totp.rs             two-factor (TOTP) code generation
│   ├── health.rs           weak/reused/old checks and the breach lookup
│   ├── import.rs           CSV import from Chrome/Edge, Firefox and Bitwarden
│   ├── browser.rs          the local connector the browser extension talks to
│   ├── sync.rs             sync protocol, client, server storage
│   ├── clipboard.rs        copy with timed clear
│   ├── logo.rs             the app logo, drawn in code (window/tray icons)
│   └── error.rs            error types
├── extension/             the browser extension (load unpacked)
│   ├── manifest.json       extension manifest for Chrome and Edge (Manifest V3)
│   ├── manifest.firefox.json  the same manifest with the add-on id Firefox needs
│   ├── popup.html/.js      the toolbar popup: pick a login and fill it
│   ├── options.html/.js    settings: the connector's address and token
│   ├── connector.js        shared code that talks to the local connector
│   └── icons/              toolbar icons (the pm logo)
├── tests/
│   ├── vault_tests.rs      round-trip, wrong password, tamper detection
│   ├── protection_tests.rs auto-lock, hardware key, password change
│   ├── sync_tests.rs       end-to-end sync over real HTTP
│   ├── backup_tests.rs     backups, pruning, restore and moving an old file
│   ├── cli_tests.rs        end-to-end tests of the pm-cli binary
│   └── fixtures/           small fake CSV exports used by the import tests
├── examples/
│   ├── demo.rs             a short end-to-end example
│   └── gen-logo.rs         writes docs/logo.png from the app's logo code
├── docs/                   the logo and screenshot used in this README
└── release/                the readme bundled in the optional tools zip
```

A good reading order is `src/lib.rs`, then `tests/vault_tests.rs`, then
`src/vault.rs`, `src/session.rs`, `src/gui.rs` (the app) and `src/main.rs` (the
command line).

## Roadmap

- **Expanded security tests:** per-field tamper tests and a fuzz test for the
  file parser.
- **HTTPS for hosted sync:** the sync server speaks plain HTTP today, which is
  fine on your own machine. Add TLS so it can be run safely on the open
  internet.
- **Sync in the desktop app:** a sync button in the app, mirroring the
  `pm-cli sync` command.
- **A signed Firefox add-on:** the Firefox build loads as a temporary add-on
  today; signing it through Mozilla would make it install permanently.
- **Code signing:** sign the Windows executables so SmartScreen stops warning
  about an unknown publisher.

## Known limitations

- Interrupting `pm-cli get` with Ctrl+C leaves the clipboard uncleared (closing
  the desktop app clears it).
- The desktop app can only open a security-key vault when built with the method
  that made it (`--features fido2`, as the Windows download is, or the older
  `--features yubikey`).
- Memory zeroing is best-effort (see the threat model).
- Automatic backups stay on the same computer as the password file, so keep a
  copy elsewhere too.
- The sync server uses plain HTTP, so run it on your own machine or a trusted
  local network for now, not on the public internet (see the roadmap).
- Sync resolves conflicts at the whole-file level, not by merging entries: if
  the same vault changed on two devices, you pick one copy to keep (the other
  is backed up), rather than having both sets of edits combined.
- The browser extension isn't signed or on any store; you load it unpacked, and
  the connector has to be running (from the app or `pm-cli connect`) with the vault
  unlocked for it to fill. It works in Chrome, Edge and Firefox; the Firefox
  build loads as a temporary add-on, so Firefox clears it when it closes.
- Autofill finds the username and password fields by common patterns, so an
  unusual sign-in form may need you to type the login in by hand.

## About this project

Parts of this project were written with the help of AI coding tools. The test
suite runs on every push.

## License

Released under the MIT License. See [LICENSE](LICENSE).
