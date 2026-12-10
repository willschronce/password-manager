# pm: a self-hosted password manager

A password manager you run yourself. All your passwords live in **one encrypted
file** on your own computer. Only your **master password** (and, if you choose,
a **YubiKey**) can open it. Nothing is sent anywhere.

It's written in Rust and comes as two programs that share the same password file:

- **`pm-gui`**, a desktop app with a window: your logins in a searchable list,
  copy buttons, a password generator, and auto-lock.
- **`pm`**, a command-line app: you type commands like `pm add Email` in
  PowerShell.

That encrypted password file is the technical heart of the project. In the code
it's called the *vault*, so you'll see that word in the source and in the deeper
sections below. On screen, it's just "your password file".

![The desktop app, showing a list of logins and one login's details](docs/screenshot.png)

## What's in here

```
password-manager/
├── Cargo.toml                 the project's "recipe card": name and libraries used
├── Cargo.lock                 the exact library versions, so builds are repeatable
├── src/
│   ├── gui.rs                 the `pm-gui` desktop app: the window, buttons and text boxes
│   ├── main.rs                the `pm` command-line app: commands and hidden password prompts
│   ├── lib.rs                 start here: the big picture, in plain words
│   ├── vault.rs               create, save and unlock (where the encryption happens)
│   ├── format.rs              the vault file layout, byte by byte
│   ├── session.rs             auto-lock after 5 idle minutes
│   ├── hardware.rs            optional YubiKey support
│   ├── generator.rs           strong random passwords
│   ├── clipboard.rs           copy a password, then clear it after 20 seconds
│   └── error.rs               the things that can go wrong, with friendly messages
├── tests/
│   ├── vault_tests.rs         4 tests: create, unlock, wrong password, edited file
│   ├── protection_tests.rs    13 tests: auto-lock, hardware key, password change...
│   └── cli_tests.rs           4 tests that run the real `pm` program
└── examples/
    └── demo.rs                a short program that shows the vault working
```

A good reading order: `src/lib.rs`, then `tests/vault_tests.rs` (to see what
the code promises), then `src/vault.rs`, `src/session.rs`, `src/gui.rs` and
`src/main.rs`.

## How it keeps your passwords safe

1. Your master password goes through **Argon2id**, which turns it into a key.
   It's slow and memory-hungry on purpose (256 MiB and about half a second per
   try), so someone who steals the file can only make a few guesses per second.
2. That key unlocks a second, random key, the **vault key**. Changing your
   master password only re-locks this one small key.
3. The vault key encrypts your logins with **XChaCha20-Poly1305**, which also
   stamps them with a tag. If anyone changes even one byte of the file,
   unlocking fails.
4. **Optional YubiKey:** the key's answer to a challenge is mixed into step 1,
   so the file plus your password still isn't enough without the key.
5. **Auto-lock:** `pm open` locks itself after 5 minutes without a command.
6. **Memory wiping:** keys, passwords and decrypted logins are overwritten with
   zeros as soon as they're no longer needed.

Nothing secret is ever saved to disk, not even a hash of your master password.
The code never invents its own encryption: every building block comes from the
well-known RustCrypto libraries.

## Threat model: what it protects against, and what it doesn't

No password manager can be fully safe from malware that's already running on
your computer. It's the same reason video games with copy protection still get
cracked: anything that runs on your own machine can be watched there. A vault
has it harder still, because it has to unlock your passwords on that machine.
What we *can* do is keep the vault locked as much as possible and make a
stolen file useless.

| Situation | Protected? | Why |
|---|---|---|
| Laptop stolen, or the vault file is copied | Yes | The file is only encrypted data, and each password guess costs about half a second and 256 MiB of memory |
| A backup or cloud copy of the file leaks | Yes | Same: nothing readable is stored |
| Someone learns your master password but doesn't have the file | Yes | The file never leaves your PC |
| Someone gets the file AND your master password | Only with a YubiKey | With a YubiKey vault, they'd also need the physical key |
| Someone edits the vault file | Detected | The tag check fails and it refuses to open |
| Someone uses your PC while the vault is open (in the app or `pm open`) | Partly | Auto-lock after 5 idle minutes shrinks that window; it can't close it |
| A copied password left on the clipboard | Partly | Cleared after 20 seconds, and Windows is asked to keep it out of clipboard history, but other apps can read it during those 20 seconds |
| Malware or a keylogger on your PC | No | It can see you type the master password, or read memory while the vault is open. A YubiKey stops a copied file being opened elsewhere later, but not malware watching while you unlock |
| A weak master password | No | Someone with the file can keep guessing offline; the app requires at least 12 characters |
| You forget the master password | No | There's no recovery, by design. Write it down somewhere safe at home |

Also out of scope: someone with physical access to your RAM, compromised
hardware, or a compromised Windows install. Memory wiping is best effort:
Windows may already have copied memory to disk (the page file) before it's
wiped, and the window library (egui) keeps its own short-lived copies of what's
in its text boxes, which our code can't reach to wipe.

## Test it on your Windows PC

Take it one part at a time. If anything shows an error, copy the whole message
and send it to me.

### Part 1: install Rust (about 15 minutes, once)

1. Go to https://rustup.rs and download **rustup-init.exe**.
2. Run it. If it offers to install the **Visual Studio C++ build tools**, say
   yes. Rust needs them on Windows. This part can take a while.
3. When it asks how to install, press **Enter** for the default.
4. **Close any PowerShell windows** and open a new one (Start menu, type
   *PowerShell*, press Enter). A new window is needed so it finds Rust.
5. Type this and press Enter:
   ```
   cargo --version
   ```
   You should see something like `cargo 1.97.0`. If it says "not recognized",
   restart your PC and try again.

Optional but nice: install **VS Code** from https://code.visualstudio.com and
add the **rust-analyzer** extension, so you can read the code with colours.

### Part 2: put the project on your PC

1. Download **password-manager.zip** from Claude, or from the GitHub page
   (green **Code** button, then **Download ZIP**).
2. Right-click it, choose **Extract All**, and extract it into your
   **Documents** folder. You should end up with
   `Documents\password-manager\Cargo.toml`. Windows sometimes makes a folder
   inside a folder, or names it `password-manager-main` (from GitHub). Rename
   or move things until `Cargo.toml` sits directly inside
   `Documents\password-manager`.
3. In PowerShell, go into that folder:
   ```
   cd $HOME\Documents\password-manager
   ```
   (`cd` means "change directory", or "go into this folder".)

### Part 3: run the automated tests

```
cargo test
```

The first time, Cargo downloads the libraries and builds everything, which
takes a few minutes (longer than before, because the desktop app adds the
libraries that draw windows). Then you should see several lines starting with
`test result: ok`. Three of them say `4 passed`, `13 passed` and `4 passed`:
that's **21 tests, 0 failed**. (The others say `0 passed`, which is fine:
those groups have no tests yet.) The order of the lines can change from run to
run, which is normal.

### Part 4: try the desktop app

```
cargo run --bin pm-gui
```

The first time it builds for a minute, then a window opens.

1. **Set up your passwords.** The app looks for `my-passwords.pmv` in this
   folder. If there isn't one, it asks you to choose a master password and type
   it twice. Use a test password for now, at least 12 characters. If you already
   made a password file with the command-line app, type its name in the
   **Password file** box and it asks for that password instead.
2. **Add a few logins** with **+ New login**. Try **Generate** for one of them,
   and move the slider to change the length. Click **Save**.
3. **Search:** type part of a name in the Search box at the top.
4. **Look at a login:** click it in the list. **Show** reveals the password,
   **Copy** puts it on the clipboard. Paste it into Notepad with **Ctrl+V**.
   After 20 seconds the app clears the clipboard; press Ctrl+V again and
   nothing new appears. The bar at the bottom counts down.
5. **Edit** and **Delete** a login. Delete asks you to confirm first.
6. **Lock** (top right), then try a wrong master password. It should say
   "Wrong password or damaged file." Then unlock with the right one.
7. **Auto-lock:** leave the window alone, without touching the mouse or
   keyboard over it, for 5 minutes. It locks itself and says "Locked after 5
   minutes idle." The bar at the bottom shows how long is left.
8. **Both apps share the file.** Close the window and run
   `cargo run -- list`: you'll see the logins you added in the window.

To open a different password file, type its path in the **Password file** box,
or start the app with `cargo run --bin pm-gui -- other-passwords.pmv`.

**Make it a real app you can double-click:**

```
cargo build --release --bin pm-gui
```

This makes `target\release\pm-gui.exe`, a single file with nothing else to
install (no runtime, no extra DLLs). You can copy it anywhere, or right-click it
and pin it to Start. When you start it by double-clicking, it looks for
`my-passwords.pmv` next to the `.exe`, so either copy your password file there or
type its full path in the Password file box, like
`C:\Users\you\Documents\password-manager\my-passwords.pmv`.

**Getting the .exe without installing Rust (for other people):**

Not everyone wants to install Rust just to run the app. So GitHub builds the
`.exe` for you automatically, on its own Windows machine, every time the code
changes. The setup for that lives in `.github/workflows/build.yml`.

- **From a build run:** open the repository on GitHub, click the **Actions**
  tab, open the newest "Build the Windows apps" run, and download
  **password-manager-windows** under *Artifacts*. It's a zip with `pm-gui.exe`
  (the desktop app) and `pm.exe` (the command-line one) inside.
- **From a release:** when a version tag like `v0.1.0` is pushed, the same build
  makes a **Release** with both `.exe` files attached, so anyone can download
  `pm-gui.exe` straight from the repository's Releases page and double-click it.
  No GitHub account needed.

One honest heads-up: the `.exe` isn't code-signed, so the first time someone
runs it, Windows SmartScreen may say "Windows protected your PC" from an
"unknown publisher". That's not a sign anything's wrong; it's Windows warning
that it doesn't recognise who built it. They click **More info**, then **Run
anyway**. Proper signing costs money and comes later; it ties back to the trust
question above, since signing is how Windows knows a program really came from
who it claims.

### Part 5: try the command-line app

You'll run the app with `cargo run --`. Everything after the `--` goes to the
app. Your passwords will be saved in a file called `my-passwords.pmv` in this
folder.

**When you type a password, nothing appears on screen. That's on purpose.**
Just type it and press Enter.

1. **Set up your password file.** Use a test master password for now, at least 12
   characters, like four random words:
   ```
   cargo run -- init
   ```
2. **Save a login** (it asks for the master password, then the login's password):
   ```
   cargo run -- add Email -u you@example.com
   ```
3. **Save one with a generated password:**
   ```
   cargo run -- add Bank -g
   ```
4. **See what's saved** (names only, never passwords):
   ```
   cargo run -- list
   ```
5. **Copy a password**, then open Notepad and press **Ctrl+V** to paste it.
   Leave PowerShell open. After 20 seconds it says "Clipboard cleared"; press
   Ctrl+V in Notepad again and nothing new appears.
   ```
   cargo run -- get Email
   ```
6. **Try a wrong master password.** It should say
   `Error: wrong password or damaged file`:
   ```
   cargo run -- list
   ```
7. **Watch auto-lock.** This unlocks once and lets you type commands. Try
   `list` and `get Bank`, then stop typing for one minute:
   ```
   cargo run -- open --idle-minutes 1
   ```
   After a minute it prints `Locked after 1 minute idle` and stops. (Normally
   it waits 5 minutes. Type `lock` to lock straight away.)
8. **Change the master password** (asks for the current one, then the new one twice):
   ```
   cargo run -- passwd
   ```
9. **Delete a login:**
   ```
   cargo run -- remove Bank
   ```
10. **See every command:**
    ```
    cargo run -- --help
    ```

When you're done testing, you can delete `my-passwords.pmv` to start fresh.

**A fun experiment:** open `tests/vault_tests.rs`, find `wrong_password_fails`,
and change `"correct horse battery stapler"` to the right password,
`"correct horse battery staple"` (no "r" on the end). Run `cargo test` and
watch that test fail, because now the vault *does* open. Then change it back.

### Optional: YubiKey (experimental)

Only if you have a YubiKey. Skip this otherwise; everything above works without one.

**Important:** the normal app and the downloaded `.exe` do *not* include YubiKey
support. It's off by default because it pulls in USB libraries and needs the
special build below. In the desktop app, if you build it the normal way, the
YubiKey box is replaced by a note telling you this. To actually use a YubiKey
you have to build with `--features yubikey`, as shown here.

1. In the free **YubiKey Manager** app, set up **slot 2** for
   **challenge-response (HMAC-SHA1)**. This changes a setting on your
   YubiKey, so only do it if slot 2 isn't already in use.
2. Build with YubiKey support and make a separate test vault:
   ```
   cargo run --features yubikey -- --file yubi-passwords.pmv init --hardware-key
   cargo run --features yubikey -- --file yubi-passwords.pmv list
   ```

For the desktop app with YubiKey support:
```
cargo run --features yubikey --bin pm-gui
```

This part couldn't be tested where it was written, because no YubiKey was
available there. On Windows the challenge-response feature often needs a USB
driver change (a tool called Zadig points the YubiKey's interface at a driver
the USB library can talk to), which is fiddly and easy to get wrong. If you see
an error, send me the exact words before changing any drivers, so we fix the
right thing.

## Commands

| Command | What it does |
|---|---|
| `pm init` | Create a new password file (add `--hardware-key` to require a YubiKey) |
| `pm add NAME -u USER` | Save a login; asks for its password (`-g` generates one) |
| `pm list` | List names and usernames |
| `pm get NAME` | Copy the password to the clipboard for 20 seconds (`--show` prints it) |
| `pm remove NAME` | Delete a login |
| `pm generate` | Print a strong random password |
| `pm passwd` | Change the master password |
| `pm open` | Stay unlocked and type commands; auto-locks after 5 idle minutes |
| `pm-gui` | The desktop app (`cargo run --bin pm-gui`) |

Every command takes `--file NAME` to use a different password file. (The old
name `--vault` still works.)

## Known limits

- If you press Ctrl+C while `pm get` is waiting, the clipboard isn't cleared.
  (Closing the desktop app does clear it.)
- The desktop app can't use a YubiKey vault unless it was built with
  `--features yubikey`, the same as the command-line app.
- Memory wiping is best effort (see the threat model).
- There's no backup copy of the previous password file yet. Back up
  `my-passwords.pmv` yourself once you store real passwords.

## What comes next

1. **A security test suite:** a flipped byte in every header field, and a fuzz
   test that feeds the file reader random garbage.
2. **Backups and import:** keep the previous vault file on each save, and
   import a CSV export from another password manager.
3. **Self-hosted sync:** a small server you run yourself, so the same vault
   can reach your other devices. The server would only ever see the encrypted
   file.

The plan first said Tauri for the desktop app. It uses **egui** instead: it's
pure Rust, so there's no web code or Node.js to learn, and the result is one
`.exe`.
