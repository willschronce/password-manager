<img src="docs/logo.png" alt="pm logo" width="96" align="left">

# pm: a self-hosted password manager

[![Build](https://github.com/willschronce/password-manager/actions/workflows/build.yml/badge.svg)](https://github.com/willschronce/password-manager/actions/workflows/build.yml)

<br clear="left">

pm keeps your logins in one encrypted file on your own computer. There is no
account and no company in the middle. You open the file with a master password
and, if you want, a security key such as a YubiKey as well.

It's written in Rust and comes as three programs:

- **`pm`** is the desktop app, and all most people need. On Windows it lives in
  the system tray, next to the clock.
- **`pm-cli`** does the same work from a terminal.
- **`pm-server`** is an optional sync server that you run yourself. It stores
  only the encrypted file.

![The desktop app, showing a list of logins and one login's details](docs/screenshot.png)

**Contents:** [Download](#download) · [First steps](#first-steps) ·
[Features](#features) · [Security](#security) ·
[Your files and backups](#your-files-and-backups) · [Import](#import) ·
[Sync](#sync) · [Browser extension](#browser-extension) ·
[Command line](#command-line) · [Security key](#security-key) ·
[Building from source](#building-from-source) · [Project layout](#project-layout)

## Download

pm is made for Windows. Get it from the
[Releases page](https://github.com/willschronce/password-manager/releases):

- **`pm.exe`** is the whole desktop app in one file. There's no installer.
- **`pm-command-line-tools.zip`** is optional and holds `pm-cli.exe` and
  `pm-server.exe`.

Download pm only from there. Files under the Actions tab can come from anyone's
pull request, so they aren't safe to run. [CHANGELOG.md](CHANGELOG.md) lists what
changed in each version.

`pm.exe` isn't code-signed yet, so Windows may say "Windows protected your PC" the
first time. To run it anyway, choose **More info**, then **Run anyway**.

### Check your download (optional)

GitHub shows a SHA-256 for each file on the release page. Compare it with yours
in PowerShell:

```
Get-FileHash pm.exe
```

Releases after v0.10.0 also carry a build attestation, which shows that the file
was built by this repository's workflow. With the
[GitHub CLI](https://cli.github.com), signed in to any account:

```
gh attestation verify pm.exe -R willschronce/password-manager
```

For v0.10.0 and older this command fails, because those releases have none.

## First steps

1. Put `pm.exe` in a folder of its own and double-click it. A green **pm** icon
   appears next to the clock. If you don't see it, look behind the small arrow there.
2. Click the icon, then **Open full app**.
3. Choose a master password of at least 12 characters. A few random words work
   well, and **Suggest a passphrase** picks them for you. **There's no way to recover
   it**, so write it down and don't lose it.
4. Click **New login** to add your first login, or **Import** to bring them in
   from a browser or another manager.

From then on, a click on the icon opens a small window where you can unlock the
file and copy a username, password or 2FA code. Closing either window locks
your logins again. To quit, right-click the icon.

## Features

- Search your logins and copy a username or password with one click.
- Generate passwords, or passphrases of random words, and see how strong they are.
- Show two-factor (TOTP) codes with a countdown ring that turns amber near the end.
- Find weak, reused and old passwords, and check for known data breaches if you
  ask for it.
- Fill logins in Chrome, Edge and Firefox with a small extension.
- Import from browsers and other password managers.
- Back up the file before a change, and restore one from the app.
- Sync between your devices through your own server.
- Lock after five idle minutes, and clear copied passwords after 20 seconds.
- Find a login from the keyboard: Ctrl+K, a few letters, Enter.
- Follow the light or dark theme of the system, or pick one under **More**, **Settings**.

| Keys | What they do |
|---|---|
| Ctrl+K | Find a login. Enter opens it. In the small window, go to the search box |
| Ctrl+U, Ctrl+P, Ctrl+T | Copy the username, password or 2FA code of the login you picked or opened |
| Ctrl+F | Filter the list |
| Ctrl+N, Ctrl+S | Start a new login, save it |
| Up, Down | Move through the list. In the small window, Enter then copies the password |

### Passwords and passphrases

The generator makes random characters or random words. **Words** takes 4 to 10 of them
from [EFF's large word list](https://www.eff.org/dice), which has 7,776. You choose what
goes between them, and can add capitals and a number for sites that insist on those.

The figure in bits is how hard the result is to guess for someone who knows the list and
your options. Every bit doubles the number of guesses. Six words are about 77 bits, and
each one more adds about 13. Capitals add nothing, because every word gets one. The figure is
only true for what the generator picks, not for words you think of yourself.

When you choose a master password, **Suggest a passphrase** offers at least six words. Write them
down before you go on. If you lose them, nobody can open the file.

### Password health

**Health check** in the app, or `pm-cli health`, looks for three things: weak
passwords, passwords used for more than one login, and passwords you last changed
over a year ago. This runs on your computer.

The strength rating is a simple guide, not a guarantee. It goes by the length and the
kinds of characters, except when a password is made of words:

- With only words from the generator's list, the number of different words counts, not
  the letters. Three are weak, four fair, five strong and six very strong. So `Password1234`
  is weak, although it's long enough and has capitals and digits.
- A phrase with other words in it is never rated better than fair, because pm can't tell
  random words from a well-known line.

The **breach check** is separate and only runs when you ask. It looks up each
password in [Have I Been Pwned](https://haveibeenpwned.com/) by sending the first
five characters of its SHA-1 hash. The service answers with every hash that
starts that way, and your computer looks for a match, so the password itself is
never sent. If some passwords couldn't be checked, pm says so.

## Security

This is a personal project, and no outside security expert has reviewed it. The
sections below say what it does and where its limits are.

### How the file is protected

- **Argon2id** turns your master password into a key, using 256 MiB of memory and
  three passes. One guess takes around half a second on an ordinary computer. An
  attacker with more hardware can guess faster, so a long master password still
  matters.
- That key unlocks a random **vault key**, and the vault key encrypts your logins
  with **XChaCha20-Poly1305**. If any byte of the file is changed, it won't open.
- With a **security key**, the key's answer is mixed in as well. The file and the
  master password aren't enough without it.
- **Changing the master password**, in the app or with `pm-cli passwd`, makes a new
  vault key. The old password can't open anything you save afterwards.

The cryptography that protects the file comes from the
[RustCrypto](https://github.com/RustCrypto) libraries. The project implements no
ciphers or hashes of its own. HTTPS and security keys use other libraries.

### What it protects against, and what it doesn't

| Situation | Protected? | Details |
|---|---|---|
| Someone steals your computer or a copy of the file | Yes, while pm is locked | They have to guess the master password, so a weak one is still a risk |
| Someone has the file and your master password | Only with a security key | Without one, those two are all it takes |
| Someone learns your master password and you change it | Partly | Old copies of the file still open with the old password. pm offers to delete your old backups |
| Someone edits the file | Yes | It won't open. Swapping in a whole older copy of it is something pm can't always notice |
| Your sync server is stolen or hostile | Partly | Your logins stay encrypted, but it holds a copy to guess against, and it can delete the file or offer an older or different one. The app asks before it takes a copy your key doesn't open. `pm-cli` can't check that |
| Someone uses your computer while pm is unlocked | Partly | It locks after five idle minutes. Until then they can read everything |
| Another app reads the clipboard | Partly | Copied secrets are cleared after 20 to 60 seconds and kept out of Windows clipboard history. Until then, any app can read them |
| Another program asks for logins through the browser connector | Partly | It needs the token, but the browser keeps the token unencrypted in the extension's storage |
| Malware on your computer | No | It can record your master password or read memory while pm is unlocked |
| You forget the master password or lose the security key | No | There's no recovery, by design |

pm wipes keys and logins from memory when it's done with them, but not every
copy. The window toolkit, the key derivation and Windows itself can leave some
behind. While the computer sleeps, an unlocked file stays in memory. pm locks on
waking if the five minutes are over.

Windows can also write memory to the disk, in the page file and, when it hibernates,
in the hibernation file. If pm was unlocked, those can hold logins or keys, and pm
can't prevent or clean that up. Turn on disk encryption, such as BitLocker or Device
Encryption, so that someone who takes the disk can't read them.

### When pm uses the network

pm makes a connection only when you sync or run a breach check. The browser
connector, while it's on, accepts connections from your own computer only.
There's no telemetry and no update check.

## Your files and backups

Everything is in `%APPDATA%\pm` (on Linux, `~/.local/share/pm`):

| Name | What it is |
|---|---|
| `my-passwords.pmv` | Your password file, called the *vault* in the source code |
| `backups` | Earlier copies of it |
| `settings.json` | The theme, the generator's options and the size of the window. Nothing about your logins is in it. If it's missing or damaged, pm uses the defaults |
| `my-passwords.pmv.lock` | Keeps two programs from saving at once. Leave it there |
| `my-passwords.pmv.sync.json` | Your sync server's address and notes on the last sync |
| `my-passwords.pmv.browser.json` | A random number used to make the extension's token. It isn't the token |
| `my-passwords.pmv.conflict-...` | The copy you didn't keep when a sync asked you to choose |

To use another file, type its path on the lock screen or start the app with it:
`pm.exe other-passwords.pmv`. If you used v0.10.0 or older, pm moves the file next
to `pm.exe` here the first time it runs, and tells you.

Before a change, pm saves a copy of the file as it was. It keeps the newest 10
copies, plus the first and last one of each day for 30 days. If pm can't
write a backup during an ordinary edit, it still saves the edit and warns you. A new master password, a restore or a download from your
sync server stops instead. To go back to one,
click **More**, then **Restore from backup**, or run `pm-cli restore`. Your current file is backed
up first, so you can undo a restore.

Good to know:

- Backups are on the same disk as the file. They help with mistakes, not with a
  broken or lost computer, so keep a copy somewhere else too.
- A backup opens with the master password it was made with.
- Backups from before a master password change aren't removed on their own. When you
  change it, pm offers to delete the ones the old password opens. Then it asks about
  any others here that the new one can't open, such as those from an even older
  password or from another file you kept here. If someone may know those passwords, say
  yes, unless you still need them.
- A deleted login stays in older backups until those are gone. pm never deletes
  `.conflict` files, so remove them yourself when you no longer need them.
- The app and `pm-cli` can use the same file at the same time. The lock doesn't
  reach other computers, so don't edit one file from two computers through
  OneDrive or Dropbox. Use [sync](#sync) for that.

## Import

Export your logins as a CSV file, then click **More** and **Import logins** in
the app, or run
`pm-cli import FILE`.

| From | Where to export | What comes along |
|---|---|---|
| Chrome, Edge | Password settings, Export passwords | Name, address, username, password, note |
| Firefox | Passwords page, menu, Export passwords | Address, username, password. The site becomes the name |
| Bitwarden | Tools, Export vault, format `.csv` | Logins with notes, two-factor keys, custom fields and extra addresses. Secure notes, cards and identities are skipped |
| LastPass, 1Password, KeePassXC, Dashlane | Export as CSV | Names, addresses, usernames, passwords, notes and two-factor keys |

Other CSV files work if they have `url`, `username` and `password` columns. Files
can be up to 5 MB and 20,000 rows.

Before it saves anything, pm lists the rows and columns it can't import and asks.
Nothing you have is replaced. If a login's site, username and password are already
saved, the import only adds what's missing, such as a two-factor key.

**The CSV file holds your passwords unencrypted.** Delete it afterwards and empty
the Recycle Bin. pm tells you when everything in it was saved, and when to keep it
because something was left out. Imported passwords count as changed today, since
most exports don't say how old they are.

## Sync

Sync keeps one file up to date on several devices, through a server you run on one
of your own computers. The server needs no master password and can't read your
logins.

**1. Start the server.** Unzip the command line tools on the computer that will
hold the shared copy. Make up a long access token, for example with
`.\pm-cli generate --length 40 --no-symbols`. Then, in PowerShell:

```
$env:PM_SERVER_TOKEN = "some-long-secret"
.\pm-server --addr 0.0.0.0:8080
```

If other devices can reach the server and the token is shorter than 16 characters, it
starts but warns you.

On Linux: `PM_SERVER_TOKEN=some-long-secret ./pm-server --addr 0.0.0.0:8080`

The file is stored in a `pm-server-data` folder where you started it, so start it
from the same place each time or set one with `--data FOLDER`. With no options the
server only answers its own computer.

**2. Sync each device.** In the app, click **Sync**, enter the server's address
(such as `http://192.168.1.20:8080`) and the token, and click **Sync now**. pm
remembers the address but never saves the token, so you enter it again after a
restart.

In a terminal, the token comes from a variable:

```
$env:PM_SYNC_TOKEN = "some-long-secret"
.\pm-cli sync --url http://192.168.1.20:8080
```

After that, `pm-cli sync` is enough. The app reads the same variable if you set it
before starting pm.

**3. Add a new device.** If it has no password file yet, `pm-cli sync --url ...`
downloads it. In the app, set up a new file with any master password and sync. pm
says that the server's copy doesn't open with that password, which is right here, so
choose **Keep the server's**. It then opens with your usual master password.

If only one side changed, sync copies it to the other. If both changed, or the
server's copy is older, missing, damaged or not what this device expected, nothing
moves and pm asks what to do. It backs up the copy you don't keep. After a download
the app locks, so unlock it again to see the changes.

pm checks the server's copy before it replaces yours:

- The app tries it with the key of the file you have open. If it doesn't fit, it asks
  first. That's normal after you changed the master password on another device. If you
  didn't, the copy may be damaged or not yours.
- `pm-cli sync` never asks for your master password, so it can't try the key. It
  checks that the copy looks like a password file and matches the SHA-256 that
  `pm-server` stored with the upload. That catches damage, but not a server that
  gives you someone else's file on purpose. Copies uploaded to version 0.11.0 or
  older have no SHA-256 until the next upload.

Limits:

- **The server speaks plain HTTP.** Someone on the same network can read the
  token, then copy or replace the encrypted file. Use it on a network you trust
  and never open it to the internet as it is. An HTTPS reverse proxy in front of
  it should work, but hasn't been tested. Give pm the final `https://` address,
  since it doesn't follow redirects.
- Sync picks one whole file. It doesn't merge logins from two devices.
- Without a token, `pm-server` won't start on an address that other devices can
  reach, unless you add `--allow-no-token`. Anyone who can reach it can then read or
  replace the file, and devices have to use its IP address, not its name.

## Browser extension

The extension fills logins in Chrome, Edge and Firefox (128 or newer) when you
click. It's built into the app and isn't in any extension store.

1. In the app, click **More**, **Browser extension**, then **Save for Chrome or Edge**
   or **Save for Firefox**. pm shows the folder, and **Copy folder path** copies it.
2. Load it:
   - **Chrome or Edge:** open `chrome://extensions` or `edge://extensions`, turn on
     **Developer mode**, click **Load unpacked** and pick the folder.
   - **Firefox:** open `about:debugging`, click **This Firefox**, then **Load
     Temporary Add-on**, and pick `manifest.json` in the folder. Firefox removes it
     when it closes, so you load it again next time.
3. In the same window of the app, click **Turn on**, then **Copy token**.
4. In the browser, click the **pm** icon, then **Settings**. Paste the token, click
   **Save**, then **Test connection**.

To use it, open a site's sign-in page, click the **pm** icon and then **Fill**. The
connector is only on while pm is unlocked. Locking pm or closing its window turns it
off, so click **Turn on** again after that. Filling a login doesn't count as
activity for the five minutes, and the connector stops at the same moment as pm.

After you update pm, save the files again and reload the extension. If it says that
the token doesn't match, copy it from the app again. It changes with **Reset token**
and with a new master password.

How it stays safe:

- A login is offered only on the site it was saved for: the same host, port and
  `https`. A `www.` in front makes no difference. If a site has no `https`, put
  `http://` in front of its address in pm. Local addresses such as `192.168.1.1`
  work without it, but then the login is offered on every port of that address, over
  `http` or `https`. Add `http://` or a port to narrow it down.
- The extension gets names and usernames for the site you're on. It gets a password
  only when you click **Fill**, and only that one.
- Web pages can't ask the connector for anything. Programs need the token, and the
  app proves that it knows the token before the extension sends it.
- Fill skips hidden boxes. It refuses to fill an `https` page whose form sends to
  plain `http`, and asks first if a form sends to another site. It reads what the
  form says, so it can't catch everything a page's scripts may do.

Fill looks for common sign-in forms. On an unusual one, click the box you want
first, or copy the password from the app.

## Command line

`pm-cli` uses the same password file as the app. Start it from the folder you
unzipped it to. PowerShell needs `.\` in front: `.\pm-cli list`.

| Command | What it does |
|---|---|
| `pm-cli init` | Create a password file |
| `pm-cli add NAME -u USER` | Save a login and ask for its password. `-g` makes one, `--replace` changes a saved login and keeps what you don't give |
| `pm-cli list` | List names and usernames |
| `pm-cli get NAME` | Copy the password for 20 seconds. `--show` prints it |
| `pm-cli totp NAME` | Show the two-factor code. `--set` saves a key, `--remove` deletes it |
| `pm-cli remove NAME` | Delete a login, without asking first |
| `pm-cli health` | Find weak, reused and old passwords. `--check-breaches` adds the breach check |
| `pm-cli import FILE` | Import a CSV file. `--yes` skips the question |
| `pm-cli restore` | List the backups and restore one |
| `pm-cli passwd` | Change the master password |
| `pm-cli sync` | Sync with your server. `--url` sets it, `--push` keeps your copy, `--pull` the server's |
| `pm-cli open` | Unlock once and type commands. Locks after 5 idle minutes |
| `pm-cli connect` | Run the browser connector without the app. Locks after 15 idle minutes. `--reset-token` makes a new token |
| `pm-cli generate` | Print a random password. `--length`, `--no-digits` and `--no-symbols` change it. `--words 6` makes a passphrase, with `--separator`, `--capitals` and `--number` |

`--file PATH` picks another password file, and `pm-cli COMMAND --help` shows every
option. Commands exit with 0 if they worked, 1 if they failed and 2 if you mistyped
something. `sync` exits with 3 if you have to choose with `--push` or `--pull`.

If you stop `pm-cli get` with Ctrl+C, the password stays on the clipboard.

## Security key

**Experimental:** this has not been tested with many keys. Try it with a test file
before you trust it with real passwords. If you lose the key, the file can't be
opened.

`pm.exe` can require a FIDO2 security key that supports `hmac-secret`, such as a
YubiKey 5, on top of the master password. Tick **Also require my security key** when
you set up a new file, or run `pm-cli init --hardware-key`. You can't add the key to
an existing file or remove it later.

Windows lets only programs that run as administrator use these keys. So right-click
`pm.exe` and choose **Run as administrator**, but first move it out of Downloads into
a folder of its own, because other downloads could interfere with it there.

An older method for YubiKeys (HMAC-SHA1 in slot 2) is available if you build with
`--features yubikey`. On Windows it needs a driver change with
[Zadig](https://zadig.akeo.ie/).

## Building from source

Install Rust 1.89 or newer from [rustup.rs](https://rustup.rs). On Windows, also
accept the Visual Studio C++ build tools it offers. Then:

```
cargo test --locked                 # run the tests
cargo run --locked --bin pm         # start the desktop app
cargo build --release --locked      # build all three into target/release
```

Add `--features fido2` for security keys, as the download has. On Linux that needs
the `libudev` development files.

The app also builds on Linux, where it's a normal window without a tray icon, and
**Import** works only from `pm-cli`. macOS hasn't been tested. The tests also check
the extension's scripts if Node.js is installed.

To release, raise `version` in `Cargo.toml` and in the two extension manifests, run
`cargo check` to update `Cargo.lock`, add a section to [CHANGELOG.md](CHANGELOG.md)
and push to `main`. GitHub Actions builds and tests the programs on Windows, then
publishes the files it tested. If that version is already released, it publishes
nothing.

## Project layout

```
src/
  vault.rs, format.rs     encryption, saving, and the file format
  session.rs              automatic locking
  gui.rs                  pm, the desktop app
  theme.rs                its colors, type, spacing, buttons and icons
  main.rs                 pm-cli
  server.rs               pm-server
  sync.rs                 sync rules, client and server storage
  browser.rs              the connector the extension talks to
  http.rs                 the small HTTP server behind both of those
  backup.rs, location.rs  backups, and where the files live
  import.rs               CSV import
  totp.rs, health.rs      two-factor codes and password checks
  hardware.rs, hardware/  security keys
  generator.rs            random passwords and passphrases
  settings.rs             the settings file
  clipboard.rs, printable.rs, logo.rs, error.rs, lib.rs
assets/                   the fonts and the word list built in, with their licenses
extension/                the browser extension
tests/                    tests for the vault, backups, sync, command line,
                          network listeners and extension
examples/                 a short demo, and the script that draws the logo
release/                  the readme inside the command line tools zip
```

To read the code, start with `tests/vault_tests.rs`, then `src/vault.rs`.

## Not done yet

- HTTPS in `pm-server`.
- Merging changes from two devices.
- A signed Firefox add-on that stays installed.
- Code signing for the Windows programs.
- Fuzz tests for the file format.

## About

Parts of this project were written with the help of AI coding tools. The tests run
on every pull request and every push to `main`.

Released under the MIT License. See [LICENSE](LICENSE). The app includes the IBM
Plex Sans and JetBrains Mono fonts, under the SIL Open Font License. Their license
files are in [assets/fonts](assets/fonts). The word list is the
[EFF large word list](https://www.eff.org/dice) by Joseph Bonneau and the Electronic
Frontier Foundation, unchanged, under the
[Creative Commons Attribution 3.0](https://creativecommons.org/licenses/by/3.0/) license. Its
license file is in [assets/words](assets/words).
