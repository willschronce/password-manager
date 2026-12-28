# Changelog

All notable changes to this project are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html):
while the version starts with `0.`, new features bump the middle number and
fixes bump the last.

## [Unreleased]

### Changed

- A new look for the desktop app, the tray window and the browser extension, in
  light and dark. They share the green from the icon and one set of buttons.
- The app has its own fonts built in. Passwords and codes are in one that tells
  `0` from `O` and `1` from `l`.
- A shown password colors its digits and symbols, so it's easier to type by hand
  somewhere else.
- The tray window shows each login on one row, with **User**, **Pass** and **2FA**
  buttons, so about twice as many fit.
- The password generator fits on one line when the window is wide enough.
- **Save** and **Cancel** are at the top of the login editor.
- Empty screens say what to do next.
- **Import logins**, **Browser extension**, **Restore from backup** and **Change master
  password** are together under **More**. The arrow keys and Enter work there too. The
  bottom line of the window says when the browser extension is on.
- The two-factor secret is hidden in the login editor until you press **Show**, like the
  password.
- In the tray window the copy buttons line up at the right edge, and usernames get the
  space that's left. A login without a username has no **User** button.
- Questions from a sync start with what happened, with the choices right under them.
- Only one button on a page is green.
- A very long name in **Health check** no longer pushes its warnings out of the window.
- Point at a login whose name or username is cut off to read all of it.
- Buttons are pills, all the same height, and they react when you point at or press
  them. That stops if animations are turned off in the Windows settings, and the
  extension follows the same setting through the browser.
- A copy button changes to **Copied** and counts down the seconds until the clipboard is
  cleared.
- A 2FA code has a ring that empties as its time runs out. The ring and the seconds turn
  amber for the last five.
- Search, lock, copy and show have small icons next to their words.
- The strength rating looks at passwords made of words differently, in the login editor and
  in **Health check**. With words from the generator's list it counts the different words,
  so a word with a few digits after it is weak now, even if it was called strong before. A
  phrase with other words in it is rated fair at most. Some logins you already have may show
  up as weak.
- `pm-cli generate` also prints the strength in bits, to standard error.

### Added

- Passphrases. The generator can pick 4 to 10 random words from EFF's large word list, with
  a dash, dot, underscore or space between them, and optional capitals and a number. It shows
  how strong its passwords and passphrases are, in bits. `pm-cli generate --words` does the
  same.
- **Suggest a passphrase** when you choose a master password. You type it again yourself, so
  write it down first.
- **Settings** under **More**, with a light, dark or system theme. pm remembers it, along with
  the generator's options and the size of the window, in `settings.json` next to the password
  file. Nothing about your logins is in there.
- Ctrl+K finds a login: type a few letters and press Enter to open it. Ctrl+U, Ctrl+P and
  Ctrl+T copy its username, password or 2FA code. They also work on the login that is
  open, and on the one picked in the tray window.
- Ctrl+F searches, Ctrl+N starts a new login and Ctrl+S saves it. Enter in the
  search box opens the first match.
- Up and Down move through the list. In the tray window they pick a login, and
  Enter copies its password.
- A list of ten or more logins gets letter headings.
- Click a name in **Health check** to open that login.

### Fixed

- On Windows, the tray window no longer covers the clock and the full app stays clear of
  the taskbar.
- Clicking the tray icon works when the window was minimized or maximized, and the cursor
  is in the password box when it opens.
- The app no longer shows a large window for a moment when it starts.
- The memory used to work out the key from your master password is wiped afterwards.
- If something else replaced the password file while `pm-cli connect` ran, the backup of
  the replaced file held no logins. Now it holds all of them.
- After a new master password, pm also finds the backups that neither the old nor the new
  one opens, such as those from two passwords ago, and offers to delete them.
- `pm-server` compares the access token in constant time, and warns when a token under 16
  characters guards an address that other devices can reach. It still starts.
- The browser connector stops handing out logins at the same moment the app is due to lock.
  Before, a hidden window or a computer that just woke up could answer a little longer.
- The app no longer replaces your file with a server copy that its key doesn't open. It
  asks first, because the copy may be damaged or not yours, or the master password was
  changed on another device.
- `pm-server` stores a SHA-256 with each upload, and pm refuses a copy that was damaged
  since. Older servers, devices and stored files still work. Version 0.11.0 can't read
  what the new `pm-server` stores, so going back means uploading again.
- On Linux with X11, copying something while an earlier copy was still counting down left
  the clipboard empty, although pm said it was copied.
- On Linux, selecting a shown password or 2FA secret in the login editor no longer makes a
  middle click paste it.
- In the tray window an error is no longer hidden behind the countdown of an earlier copy.

## [0.11.0] - 2026-12-25

### After you update

- Update every device that syncs, and `pm-server`. A device still on 0.10.0 can
  drop another device's logins after a server was reset.
- If you ever changed your master password because someone knew it, change it once
  more. Until now the old password could still be used to open newer copies of the
  file. Then change the site passwords that person could have seen.
- For the browser extension, click **Browser extension** and save the files again.
  They now go to `%APPDATA%\pm`, so remove the extension you loaded from the folder
  next to `pm.exe` and load the new one. Then paste the new token.
- A `pm-server` that other devices can reach now needs an access token. Set
  `PM_SERVER_TOKEN` before you start it, and enter the same token in **Sync**.

### Added

- Backups. Before every change, the password file is copied to
  `%APPDATA%\pm\backups`. **Restore from backup** or `pm-cli restore` brings a copy
  back. If the password file is missing, the app offers its backups first.
- Import from Chrome, Edge, Firefox and Bitwarden, and from the CSV files of LastPass,
  1Password, KeePassXC and Dashlane, with the **Import** button or `pm-cli import FILE`. It lists what it can't import before
  it asks. A duplicate only adds what the saved login lacks, such as a two-factor key.
- **Change master password** in the app. The app and `pm-cli passwd` offer to delete
  the backups that the old password still opens.
- An access token box in the **Sync** window.
- **Reset token** for the browser extension, and `pm-cli connect --reset-token`.
- Two-factor links that use SHA-256, SHA-512, 7 or 8 digits, or another period.
- `pm.exe` and the command line tools carry a build attestation, so you can check
  that this repository's workflow built them. The README shows how.

### Changed

- The password file now lives in `%APPDATA%\pm`. A file next to `pm.exe` is moved
  there the first time you start the app. Files in other old places are left alone,
  and the app offers to open them.
- `pm-cli` no longer looks in the current folder. Use `--file my-passwords.pmv` for a
  file there.
- `pm-cli add` no longer replaces a login with the same name. Add `--replace`, which
  keeps what you don't give. Before, the login lost its two-factor key and notes.
- `pm-cli sync` exits with 3, not 0, when you have to choose which copy to keep.
- Sync doesn't follow redirects. Enter the final address, such as the `https` one.
- `pm-server` keeps its data in a new file, `vault.store`. Version 0.10.0 can't read
  it, so going back means uploading again.
- The extension's server address setting is gone. The app only ever used one address.
- "Updated" on a login is now "Password saved".
- On Windows the app opens as the small window by the clock. **Open full app** shows
  the rest.
- Version 0.10.0 can still open the file. If you go back to it, start it with
  `--file %APPDATA%\pm\my-passwords.pmv` (`pm-cli`), or copy the file next to `pm.exe`.

### Fixed

- pm and `pm-cli` no longer overwrite each other's changes to the same file.
- Sync no longer drops a login when the server was reset or replaced, or when you
  save something during a sync. It asks before an older copy replaces a newer one.
- An upload or download that is cut off is refused, and sync gives up after 60
  seconds instead of waiting forever.
- A password file made with 0.1.0 opens again after a later version saved it.
- Two-factor links with settings pm doesn't support are refused. Before, they gave
  wrong codes.
- Editing a login's notes or two-factor key no longer makes its password look new.
- A login you're still typing isn't dropped when you click on another one, and stays
  open if saving fails.
- Closing the window or a sync that just finished no longer drops a login you're
  typing without a word.
- Sync refuses to upload a damaged password file over the server's good copy, and asks
  before a newly made file replaces the one on the server.
- Long addresses and notes no longer push the buttons out of the window.
- If the clipboard can't be cleared, pm tries again and tells you if that fails too.
- `pm-cli open` and `pm-cli connect` pick up changes made by the app, and lock when
  the master password changes.
- On Linux and macOS, time asleep counts toward the automatic lock.
- The Windows programs no longer need the Visual C++ runtime.
- The browser extension's messages name the right buttons and commands.

### Security

These problems are in 0.10.0 and older. Each line says what could happen and which
version it started in.

Vault and app:

- After pm locked itself, Ctrl+Z in the password box could bring back the master
  password you had typed. Someone at your computer could then unlock your logins.
  Since 0.1.0.
- Changing the master password kept the same key inside the file. Someone with the
  old password and an old copy of the file could open any later copy they got.
  Since 0.1.0.
- Closing the window while pm was unlocking didn't stop the unlock, so your logins
  stayed open behind the tray icon until the five idle minutes were over. A master
  password you had typed but not entered also stayed in the box. Since 0.2.0.
- pm looked for some Windows system files in its own folder first. A harmful file
  downloaded next to `pm.exe` could have run with it. Since 0.1.0.
- Two-factor codes (since 0.4.0), the extension's token (since 0.7.0) and passwords
  copied with Ctrl+C were never cleared from the clipboard, and could end up in the
  Windows clipboard history.
- A breach check that got no answers could still end with "Everything looks good".
  It also kept your passwords in memory if pm locked while it ran. Since 0.6.0.
- On Linux and macOS, other users of the computer could read the encrypted file.
  Since 0.1.0.
- A login name or a sync server's error message could send control codes to your
  terminal and change what it showed. Since 0.1.0.

Browser extension:

- A login saved for an `https` site was also offered on that site's unencrypted
  `http` page and on other ports. Someone on your network could fake such a page and
  get the password if you clicked **Fill**. Since 0.7.0.
- Some addresses, such as one with a second address inside it, were offered on the
  wrong site. Since 0.7.0.
- The extension's token was stored as plain text next to the password file, and pm
  accepted one that another program had put there. That program could then ask for
  any login while the connector was on. Since 0.7.0.
- The extension sent its token to any program that answered in pm's place. The app
  now proves first that it knows the token. Since 0.7.0.
- Opening the popup fetched the passwords of every login for the site. Now it gets
  one password, when you click **Fill**. Since 0.7.0.
- **Fill** could use an invisible password box, or a form that sent the password to
  another site. Hidden boxes are now skipped, and it asks about other sites. Since
  0.7.0.
- A web page could keep `pm-cli connect` from locking itself. It got no logins, but
  they stayed available for longer. Since 0.7.0.

Sync:

- Sync didn't check what the server sent before replacing your password file, and
  kept no copy. A hostile or broken server could destroy it on every device. Since
  0.5.0.
- A server could send an older copy of your file, which undid later changes and
  brought back an old master password. pm now asks if it has had that copy before.
  Since 0.5.0.
- `pm-server` started without a token on a network address. Anyone on the network
  could download the encrypted file or replace it. Since 0.5.0.
- `pm-server` without a token didn't turn away requests from web pages, so a page
  open in your browser might have been able to reach it. Since 0.5.0.
- One bad request, sent without the token, could stop `pm-server` (since 0.5.0) or
  the app while its connector was on (since 0.8.0). It gave no access to logins.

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

[Unreleased]: https://github.com/willschronce/password-manager/compare/v0.10.0...main
[0.11.0]: https://github.com/willschronce/password-manager/releases/tag/v0.11.0
[0.10.0]: https://github.com/willschronce/password-manager/releases/tag/v0.10.0
[0.9.0]: https://github.com/willschronce/password-manager/releases/tag/v0.9.0
[0.8.5]: https://github.com/willschronce/password-manager/releases/tag/v0.8.5
[0.8.4]: https://github.com/willschronce/password-manager/releases/tag/v0.8.4
[0.8.3]: https://github.com/willschronce/password-manager/releases/tag/v0.8.3
[0.8.2]: https://github.com/willschronce/password-manager/releases/tag/v0.8.2
[0.8.1]: https://github.com/willschronce/password-manager/releases/tag/v0.8.1
[0.8.0]: https://github.com/willschronce/password-manager/releases/tag/v0.8.0
[0.7.2]: https://github.com/willschronce/password-manager/releases/tag/v0.7.2
[0.7.1]: https://github.com/willschronce/password-manager/releases/tag/v0.7.1
[0.7.0]: https://github.com/willschronce/password-manager/releases/tag/v0.7.0
[0.6.0]: https://github.com/willschronce/password-manager/releases/tag/v0.6.0
[0.5.0]: https://github.com/willschronce/password-manager/releases/tag/v0.5.0
[0.4.0]: https://github.com/willschronce/password-manager/releases/tag/v0.4.0
[0.3.0]: https://github.com/willschronce/password-manager/releases/tag/v0.3.0
[0.2.0]: https://github.com/willschronce/password-manager/releases/tag/v0.2.0
[0.1.0]: https://github.com/willschronce/password-manager/releases/tag/v0.1.0
