# pm browser extension

A Chrome/Edge (Manifest V3) extension that fills logins from your self-hosted
`pm` vault. Your vault stays on your own computer: the extension talks to the
app through a connector that listens only on `127.0.0.1`, needs a token the app
generates, and only returns a login for an exact host match, filled on a click.

## Install (one time)

The easiest way is to download `password-manager-extension.zip` from the
[latest release](https://github.com/willschronce/password-manager/releases/latest),
unzip it, and load that folder — you don't need the source. The short version:

1. In Chrome or Edge, open `chrome://extensions` (Edge: `edge://extensions`),
   turn on **Developer mode**, and click **Load unpacked**.
2. Pick the unzipped `password-manager-extension` folder (or this `extension/`
   folder if you have the source).
3. In the app, click **Browser extension** in pm-gui (or run `pm connect`) to get
   the token.
4. Click the **pm** icon → **Settings**, paste the token, **Save**, then **Test
   connection**.

Full, step-by-step instructions are in the project's
[main README](../README.md#browser-extension-optional).

## What's here

| File | What it does |
|---|---|
| `manifest.json` | Extension manifest (Manifest V3) |
| `popup.html` / `popup.js` | The toolbar popup: lists matching logins and fills one on click |
| `options.html` / `options.js` | Settings: the connector's address and token |
| `connector.js` | Shared code that calls the local connector |
| `icons/` | Toolbar icons (the pm logo) |

The extension asks for the narrowest permissions it can: `storage` (to remember
the address and token), `activeTab` + `scripting` (to fill the current tab only
when you click), and access to `http://127.0.0.1:8765/` (the local connector).
It has no access to the pages you visit until you click **Fill**.
