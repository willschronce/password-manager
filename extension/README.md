# pm browser extension

A Manifest V3 extension for Chrome, Edge and Firefox that fills logins from your
self-hosted `pm` vault. Your vault stays on your own computer: the extension
talks to the app through a connector that listens only on `127.0.0.1`, needs a
token the app generates, and only returns a login for an exact host match,
filled on a click.

## Install (one time)

Download `password-manager-windows.zip` from the
[latest release](https://github.com/willschronce/password-manager/releases/latest)
and unzip it. Inside the `password-manager` folder are two ready-to-load
extension folders: `browser-extension-chrome` and `browser-extension-firefox`.
You don't need the source.

**Chrome or Edge:**

1. Open `chrome://extensions` (Edge: `edge://extensions`), turn on **Developer
   mode**, and click **Load unpacked**.
2. Pick the `browser-extension-chrome` folder (or this `extension/` folder if
   you have the source).

**Firefox:**

1. Open `about:debugging`, click **This Firefox**, then **Load Temporary
   Add-on**.
2. Pick the `manifest.json` inside the `browser-extension-firefox` folder.
   (Firefox clears a temporary add-on when it closes, so you load it again next
   time. A signed, permanent build is a later step.)

**Then, in both:**

3. In the app, open **Browser extension** in pm-gui and click **Turn on**, then
   **Copy token**. (Or run `pm connect` from a terminal.)
4. Click the **pm** icon in the browser, then **Settings**, paste the token,
   **Save**, then **Test connection**.

Full, step-by-step instructions are in the project's
[main README](../README.md#browser-extension-optional).

## What's here

| File | What it does |
|---|---|
| `manifest.json` | Extension manifest for Chrome and Edge (Manifest V3) |
| `manifest.firefox.json` | Same manifest with the add-on id Firefox needs; the release uses it as the Firefox build's `manifest.json` |
| `popup.html` / `popup.js` | The toolbar popup: lists matching logins and fills one on click |
| `options.html` / `options.js` | Settings: the connector's address and token |
| `connector.js` | Shared code that calls the local connector |
| `icons/` | Toolbar icons (the pm logo) |

The extension asks for the narrowest permissions it can: `storage` (to remember
the address and token), `activeTab` + `scripting` (to fill the current tab only
when you click), and access to `http://127.0.0.1:8765/` (the local connector).
It has no access to the pages you visit until you click **Fill**.
