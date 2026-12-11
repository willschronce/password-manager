# Changelog

All notable changes to this project are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html):
while the version starts with `0.`, new features bump the middle number and
fixes bump the last.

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

[0.4.0]: https://github.com/willschronce/password-manager/releases/tag/v0.4.0
[0.3.0]: https://github.com/willschronce/password-manager/releases/tag/v0.3.0
[0.2.0]: https://github.com/willschronce/password-manager/releases/tag/v0.2.0
[0.1.0]: https://github.com/willschronce/password-manager/releases/tag/v0.1.0
