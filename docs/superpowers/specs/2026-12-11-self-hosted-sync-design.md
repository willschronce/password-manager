# Design: self-hosted vault sync

Status: approved (approach chosen by the project owner on 2026-12-11)
Target release: v0.5.0

## Intent and why

The project's goal is a self-hosted, privacy-respecting password manager —
"a Bitwarden-type app, self-hosted and super secure." Today the vault is a
single encrypted file on one computer. Sync lets the owner keep that vault on
more than one device by pushing and pulling it through a small server they run
themselves.

The defining property: **the server only ever stores the encrypted vault
file.** It never sees the master password, the vault key, or any plaintext
entry. A stolen or snooping server learns nothing beyond the file's size and
when it changed. This is end-to-end encryption by construction — the client
does all the crypto, and the server is a dumb, authenticated blob store.

## Goals

- A `pm-server` binary the owner runs themselves, storing one encrypted vault
  blob plus a monotonically increasing version number.
- A `pm sync` command that pushes local changes up and pulls remote changes
  down, over HTTP(S).
- Safe concurrency: a push that is based on a stale version is rejected, so a
  change made elsewhere is never silently overwritten.
- Runs on the owner's own PC first (localhost), with nothing to sign up for.
  The same server can later be put on an always-on host for true multi-device
  use; that is a deployment step, not a code change.

## Non-goals (for v0.5.0)

- Multiple users or accounts. One server stores one vault.
- Automatic background sync. `pm sync` runs when the owner runs it.
- Three-way merge of two edited vaults. The server cannot read entries, so it
  cannot merge them. Conflicts are resolved at the whole-file level (below).
- A GUI sync button. The command line proves the protocol first; the desktop
  app can gain a button in a later release.

## Anti-goals (failure even if it "works")

- The server ever being able to read a password. The design must make this
  impossible, not merely discouraged.
- Silently losing a change the owner made on another device.

## Constraints

- Rust, same workspace and crypto stack as the rest of the project.
- The owner is new to coding and on Windows/PowerShell, so running the server
  and syncing must each be a single clear command, documented for an outside
  reader.
- No new secret is written to disk in plaintext (consistent with the rest of
  the project). The server's access token is read from an environment variable
  or typed when needed, never saved beside the vault.

## Approaches considered

1. **Small self-hosted HTTP server storing the encrypted blob (chosen).**
   A `pm-server` binary holds the latest encrypted vault and a version number;
   `pm sync` pushes and pulls it with an optimistic version check. Matches the
   stated vision exactly, and a client/server sync protocol the owner wrote is
   strong portfolio material. Trade-off: to sync across devices the server has
   to be reachable from each, so real multi-device needs hosting — handled by
   starting on localhost and hosting later.

2. **Folder sync (point the vault at a Dropbox/Google Drive folder).**
   Nearly free and no code. Rejected: it isn't self-hosted, builds nothing to
   show, leans on a third party seeing the (encrypted but still entrusted)
   file, and works against the "self-hosted" vision.

3. **Full multi-user server with accounts and device management.**
   The eventual shape of a real product. Rejected for now as far more than the
   MVP needs; it would delay a working, demonstrable result.

## How it works

### The sync protocol

The server stores, per vault, the latest encrypted blob (exactly the bytes the
existing `Vault::to_bytes` produces, magic header `PWVT` and all) and an
integer `version` that increases by one on every accepted write.

Endpoints (JSON for metadata, raw bytes for the blob):

- `GET /vault`
  - Response `200`: the current blob, with the version in an `ETag`-style
    header (`X-Vault-Version`).
  - Response `404`: no vault stored yet.
- `PUT /vault`
  - Header `X-Vault-Base-Version: <n>` — the version the client started from
    (`0` means "I believe the server has nothing yet").
  - Body: the new encrypted blob.
  - Response `200` with the new `X-Vault-Version` if `<n>` matches the server's
    current version (or the server is empty and `<n>` is `0`).
  - Response `409 Conflict` with the server's current version if it does not:
    someone else wrote since the client last synced.

Authentication: a bearer token (`Authorization: Bearer <token>`). The blob is
already encrypted, so the token is not what protects the passwords — it stops
strangers from reading or overwriting the owner's blob on a reachable server.
On localhost the owner may run the server with no token for first testing.

### The client (`pm sync`)

`pm sync` takes the server URL (from `--url`, or a saved URL in a small sidecar
file next to the vault) and the token (from the `PM_SYNC_TOKEN` environment
variable, or typed in — never stored in plaintext). The sidecar file
`<vault>.sync.json` records only the non-secret URL and the `last_synced_version`.

Logic:

1. `GET /vault` to learn the server's version (and blob, if any).
2. Compare the server version with `last_synced_version`:
   - **Server has nothing / same version, local unchanged:** nothing to do.
   - **Server newer, local unchanged since last sync:** pull — write the
     server blob to the local vault file, record the new version.
   - **Local changed, server unchanged since last sync:** push — `PUT` the
     local blob with `X-Vault-Base-Version: last_synced_version`, record the
     returned version.
   - **Both changed (conflict):** do not overwrite anything. Tell the owner the
     two versions and ask them to choose: `pm sync --push` (my local copy wins)
     or `pm sync --pull` (the server copy wins). The losing side's file is
     backed up first (`<vault>.conflict-<timestamp>`), so nothing is lost.

"Local changed" is detected by comparing the current vault file's bytes against
a hash recorded at the last sync (stored in the sidecar). The client never needs
the master password to sync, because it moves the encrypted bytes as-is.

### Why whole-file, not merge

The server cannot read entries, so it cannot merge two edited vaults. Merging
would require the client to unlock both copies with the master password and
reconcile entries — real work for a later release. For an MVP used mostly from
one device, whole-file last-write-wins with a version guard and a conflict
backup is honest, safe, and simple to reason about.

## Left to the builder

- Choice of HTTP crate for the server (a small, well-known one; the client can
  use a minimal HTTP client or the same crate's client side). State it in the
  code as the builder's call.
- Exact on-disk shape of the sidecar file (documented in code).
- Storage path for the server's blob + version (a file in a data directory the
  owner passes in, defaulting to the working directory).
- Test coverage: the version-guard logic (accept matching base version, reject
  stale with 409), a full push→pull round trip against a server started in the
  test, and the conflict path producing a backup rather than overwriting.
