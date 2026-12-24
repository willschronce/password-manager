# Changelog

All notable changes to this project are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html):
while the version starts with `0.`, new features bump the middle number and
fixes bump the last.

## [Unreleased]

### Added
- Import logins from another password manager. `pm-cli import FILE` and a new
  **Import** button in the desktop app read the CSV export from Chrome or Edge,
  Firefox or Bitwarden, picking the format from the header row. Before anything
  is saved it asks, for example, "Import 42 logins, skip 3 duplicates?". Exact
  duplicates (same site, username and password) are skipped, and a login that
  shares a name with a different one is renamed rather than replacing it. The
  export holds your passwords unencrypted, so after an import the app tells you
  to delete it. The file is only read: nothing from it is copied or logged.
- Automatic backups. Before every save, the password file is copied to
  `%APPDATA%\pm\backups\`. The newest 10 copies are kept, plus the newest one
  of each day for 30 days.
- Each password file keeps its backups in its own folder, and only ever prunes
  there. Starting a new file at the same path leaves the old file's backups
  alone, and a moved file still finds its backups.
- **Restore from backup** in the desktop app and `pm-cli restore` in the
  terminal. Your current file is backed up before anything is restored.
- If your password file is missing but backups exist, the app warns you and
  offers to restore one instead of creating a new, empty file.

### Changed
- The password file now lives at `%APPDATA%\pm\my-passwords.pmv` by default. A
  file next to the program is moved there on first run, and you are told where it
  went.
- `pm-cli` no longer looks for `my-passwords.pmv` in the current folder. Use
  `--file my-passwords.pmv` if yours is there.

### Fixed
- The browser extension's messages no longer tell you to run `pm connect`,
  which is now the desktop app. They point to **Browser extension** then
  **Turn on** in pm, with `pm-cli connect` as the terminal option.

## [0.10.0] - 2026-12-16

### Added
- A Sync button in the desktop app. You can now sync your vault with a server
  you run from inside the app, in one click, without the command line. Enter the
  server's address once, then use Sync now. If both your copy and the server's
  changed since the last sync, it asks which one to keep and backs up the other
  first. A server token, if you use one, is read from the PM_SYNC_TOKEN
  environment variable, the same as the command-line tool, so it is never
  written to disk. After a download, the app relocks so you unlock the updated
  vault. The desktop app and pm-cli share the same server address and sync
  notes.

## [0.9.0] - 2026-12-14

### Added
- A compact flyout from the tray. Clicking the tray icon now opens a small
  window anchored above the tray, rather than the full app. When locked it asks
  only for the master password; once unlocked it shows a search box and your
  logins with buttons to copy the username, password or 2FA code, plus a Lock
  button and an "Open full app" link. It stays open until you close it, and is
  kept above other windows while open. The full app is unchanged and one click
  away.

## [0.8.5] - 2026-12-14

### Fixed
- The desktop breach check now always reports its result. When it finishes it
  says plainly whether anything was found ("No breached passwords found
  (checked N)", or how many turned up), notes any logins it could not reach, and
  shows a clear message if the check fails. Before, a clean result showed almost
  nothing.
- Added connect and read timeouts to the breach lookup, so a stalled network
  fails in a few seconds instead of leaving the check spinning.

## [0.8.4] - 2026-12-14

### Changed
- Tidied the source comments and documentation: removed decorative comment
  banners, rewrote a few module headers in plain prose, and made the naming
  consistent after the `pm` / `pm-cli` rename. No behavior or security change;
  all 84 tests still pass.
- Added a short note to the README about how the project was built.

## [0.8.3] - 2026-12-14

### Changed
- **The desktop app is now just `pm.exe`.** It was `pm-gui.exe`; since it is the
  main download, it gets the plain name. The command line tool, previously
  `pm.exe`, is now `pm-cli.exe` so the two no longer clash. The sync server stays
  `pm-server.exe`. Command examples in the README now read `pm-cli ...`.

### Added
- **The command line tools are back as an optional download.** Each release has
  `pm.exe` as the main, one-file download, plus `pm-command-line-tools.zip` with
  `pm-cli.exe` (the command line) and `pm-server.exe` (the sync server) and a
  short readme. The zip is there for people who want the terminal tools, without
  cluttering the simple path. The README's download section lays out the two
  options cleanly.

### Removed
- An internal design note has been dropped from the repository, so everything
  here reads as documentation written for people using the project.

## [0.8.2] - 2026-12-14

### Changed
- **The download is now a single file.** Each release is just `pm-gui.exe`, the
  whole desktop app. No zip, nothing to unzip, no installer: double-click it and
  it runs.
- **The browser extension is built into the app.** Open the **Browser
  extension** pop-up and use **Save for Chrome or Edge** or **Save for Firefox**;
  the app writes the extension folder next to `pm-gui.exe` and tells you the
  path, ready to load. There are no extension files to download separately.
- **The command line (`pm`) and the sync server (`pm-server`) are no longer on
  the Releases page.** This keeps the page to the one file most people want. Both
  still build from source with `cargo`.

### Fixed
- The tray window stays open when you click into another window. It now closes to
  the tray only when you click the **X** (this was already the case, and is now
  confirmed and covered by this release).

## [0.8.1] - 2026-12-14

### Changed
- **The release is now a single download.** Instead of five separate files, each
  release has one `password-manager-windows.zip`. Unzip it and you get a
  `password-manager` folder with the desktop app (`pm-gui.exe`), the command
  line (`pm.exe`), the sync server (`pm-server.exe`), the browser extension as
  two ready-to-load folders (one for Chrome and Edge, one for Firefox), and a
  short README. Nothing in the apps or the extension changed.

## [0.8.0] - 2026-12-13

### Added
- **Run the browser connector from the desktop app.** pm-gui now has a
  **Browser extension** pop-up with **Turn on** and **Turn off** buttons, and it
  shows the token with a **Copy token** button. The app runs the connector
  itself, so there's no terminal step: you no longer need `pm connect` to let
  the extension fill logins. The security model is unchanged (localhost only, a
  token the app generates, exact-host match, fill on click), and the connector
  turns off the moment the vault locks.
- **Firefox build of the extension.** Each release now also includes
  `password-manager-extension-firefox.zip`. Load it in Firefox through
  `about:debugging`. The Chrome and Edge zip (`password-manager-extension.zip`)
  is unchanged. The two builds share every file except the manifest; the Firefox
  one carries the add-on id Firefox requires.

### Changed
- The extension's live login list now updates in the desktop app as you add,
  edit or delete logins, so the connector always serves your current vault.

### Fixed
- Removed a crash path in the sync code: an unexpected state during an automatic
  pull now returns a clear error instead of panicking.

## [0.7.2] - 2026-12-13

### Changed
- **Writing style: no em dashes.** Removed every em dash from the README,
  changelog, extension docs and the extension's toolbar label (reworded with
  commas, colons, periods or parentheses). The toolbar label now reads "Fill a
  login with pm". No behaviour changed.

## [0.7.1] - 2026-12-13

### Changed
- **The browser extension is now a one-file download.** Each release includes
  `password-manager-extension.zip`. Download it, unzip it, and load the folder.
  You no longer need the source code to install the extension.
- **Simpler extension setup.** The extension's Settings page now asks for just
  the token; the server address is filled in by default and tucked under
  **Advanced**. The setup steps in the README were rewritten to match.

## [0.7.0] - 2026-12-13

### Added
- **Browser extension.** A Chrome/Edge extension can now fill your saved logins
  into websites. Click the **pm** icon on a sign-in page and, if you have a
  matching login, click **Fill**. It never fills silently. The extension is in
  the `extension/` folder; load it unpacked (see the README for the two-minute
  setup).
- **Local connector (`pm connect`).** The extension talks to the app through a
  small connector that listens **only on `127.0.0.1`**, so your vault never
  leaves your computer. It's protected three ways: it accepts connections only
  from your own machine, it requires a token the app generates (checked in
  constant time), and only the browser extension (not an ordinary web page)
  may ask. A login is returned only for an **exact** host match, so a look-alike
  domain gets nothing. The master password never reaches the extension: the app
  hands over only the single login you clicked, and the connector locks itself
  after a quiet spell. The desktop app has a **Browser extension** button that
  copies the token for setup.

## [0.6.0] - 2026-12-13

### Added
- **Password health check.** A new dashboard (the **Health check** button in the
  desktop app) and a `pm health` command look over your saved logins and point
  out ones with a weak password, a password reused on another login, or a
  password more than a year old. The weak/reused/old checks run entirely on your
  own machine, and nothing is sent anywhere.
- **Optional data-breach check.** On top of that, you can have each password
  looked up in the [Have I Been Pwned](https://haveibeenpwned.com/) database to
  see if it has turned up in a known breach. It's off until you ask for it, and
  it uses *k-anonymity*: only the first five characters of a one-way hash of each
  password are sent, never the password itself, so the service never learns your
  password or even which hash was yours. Turn it on with the button on the
  dashboard, or `pm health --check-breaches`.
- **Generator options.** The password generator can now leave out digits or
  symbols (handy for the odd site that rejects them), with checkboxes in the
  editor and `--no-digits` / `--no-symbols` flags on `pm add` and `pm generate`.
  It also guarantees at least one character from each kind you keep on.
- **A live strength meter** in the editor, so you can see at a glance how strong
  a password looks as you type or generate it.
- **"Last updated" dates.** Each login now records when it was last changed. The
  desktop app shows it ("Updated 3 days ago"), and it's what the health check
  uses to spot passwords that are getting old. Vaults saved before this release
  open unchanged; their logins simply show no date until you next edit them.

## [0.5.0] - 2026-12-11

### Added
- **Self-hosted sync.** A new `pm-server` program holds your encrypted vault so
  you can keep it on more than one device, and a `pm sync` command pushes your
  changes up and pulls others down. The server only ever stores the encrypted
  file. It never sees your master password or any entry.
- Sync is safe about conflicts: every accepted upload bumps a version number,
  an upload based on a stale version is refused, and if the same vault changed
  in two places `pm sync` stops and asks you to choose `--push` or `--pull`,
  backing up the copy that would be overwritten so nothing is lost.
- For now the server speaks plain HTTP and is meant to run on your own machine
  (`pm sync --url http://127.0.0.1:8080`). Set `PM_SERVER_TOKEN` (and the
  matching `PM_SYNC_TOKEN` on the client) to require an access token. Adding
  HTTPS for a server you host elsewhere is the next step.

## [0.4.0] - 2026-12-11

### Added
- **Two-factor codes (TOTP).** A login can now store a two-factor secret, and
  the app shows its rotating 6-digit code with a live countdown and a **Copy**
  button. Paste either the key a website prints or the whole `otpauth://` link.
  The desktop app has a **2FA secret** field in the editor; the command line has
  `pm totp NAME` to show a code and `pm totp NAME --set` / `--remove` to manage
  the secret. The codes follow the published standards (RFC 6238 / RFC 4226) and
  are tested against the official test vectors.
- The vault file stores the two-factor secret alongside the password, encrypted
  like everything else. Vaults saved before this release open unchanged, with no
  two-factor secret set.

## [0.3.0] - 2026-12-10

### Added
- A proper app logo: a green circle with a white "pm". It is drawn in code and
  used for the window and taskbar icon, the Windows tray icon, and the image at
  the top of the README.

### Changed
- Releases now publish automatically: when the version in `Cargo.toml` is
  raised and pushed to `main`, the build attaches `pm-gui.exe` and `pm.exe` to a
  new release on its own. No tag or manual step is needed.

## [0.2.0] - 2026-12-10

### Added
- **Windows system tray.** The desktop app now starts in the system tray (the
  small icons next to the clock) instead of opening a window straight away.
  Left-click the tray icon to open it; right-click for a **Show** / **Quit**
  menu.
- **Optional security-key unlock (FIDO2).** A build compiled with
  `--features fido2` can require a FIDO2 security key in addition to the master
  password, using the key's standard `hmac-secret` extension. It is off by
  default, so the normal build is unchanged.

### Changed
- Closing the desktop window on Windows now hides it back to the tray and locks
  the vault, so re-opening asks for the master password again.
- The vault file format gained a version 3 that records the security-key
  credential. Version 2 files still open unchanged.

## [0.1.0] - 2026-12-10

### Added
- First release: an encrypted vault using **Argon2id** key stretching and
  **XChaCha20-Poly1305** authenticated encryption.
- A command-line tool (`pm`) and a desktop app (`pm-gui`) that share the same
  vault file.
- A password generator, clipboard copy that clears itself after 20 seconds, and
  automatic locking after five idle minutes.

[0.7.2]: https://github.com/willschronce/password-manager/releases/tag/v0.7.2
[0.7.1]: https://github.com/willschronce/password-manager/releases/tag/v0.7.1
[0.7.0]: https://github.com/willschronce/password-manager/releases/tag/v0.7.0
[0.6.0]: https://github.com/willschronce/password-manager/releases/tag/v0.6.0
[0.5.0]: https://github.com/willschronce/password-manager/releases/tag/v0.5.0
[0.4.0]: https://github.com/willschronce/password-manager/releases/tag/v0.4.0
[0.3.0]: https://github.com/willschronce/password-manager/releases/tag/v0.3.0
[0.2.0]: https://github.com/willschronce/password-manager/releases/tag/v0.2.0
[0.1.0]: https://github.com/willschronce/password-manager/releases/tag/v0.1.0
