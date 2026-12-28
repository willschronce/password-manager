# pm browser extension

Fills logins from pm into websites in Chrome, Edge and Firefox (128 or newer). It
talks to the app through a connector that accepts connections from your own computer
only, so your password file stays there.

## Install

The extension is built into the desktop app. This folder is its source.

1. In pm, click **More**, **Browser extension**, then **Save for Chrome or Edge** or
   **Save for Firefox**. pm shows where it saved the files, in `%APPDATA%\pm` on Windows.
2. Load the folder:
   - **Chrome or Edge:** open `chrome://extensions` or `edge://extensions`, turn on
     **Developer mode**, click **Load unpacked** and pick `pm-extension-chrome`. You can
     also pick this `extension/` folder.
   - **Firefox:** open `about:debugging`, click **This Firefox**, then **Load Temporary
     Add-on**, and pick `manifest.json` inside `pm-extension-firefox`. Firefox removes it
     when it closes, so you load it again next time.
3. In pm, click **Turn on**, then **Copy token**. From a terminal, `pm-cli connect` does
   the same and prints the token.
4. Click the **pm** icon in the browser, then **Settings**. Paste the token, click
   **Save**, then **Test connection**.

After you update pm, save the files again and reload the extension. The two are made
to match, and the popup tells you if they don't.

The [main README](../README.md#browser-extension) covers everyday use.

## How it works

- **Which logins it shows.** Only ones saved for the site you're on: the same host, port
  and `https`. A `www.` in front makes no difference. A login saved for `https` is never
  offered on an `http` page.
- **What it gets.** The popup lists names and usernames. It gets a password only when
  you click **Fill**, and only that one.
- **The token.** pm makes it from your unlocked password file and doesn't save it. The
  extension keeps the one you paste in the browser's own storage, unencrypted. It
  changes when you click **Reset token** or change your master password.
- **Checking the app.** Before it sends the token, the extension makes the app prove that
  it already knows it. Another program that listens on the same port gets nothing.
- **Filling.** Hidden boxes are skipped. If there are several password boxes, click the
  one you want first. An `https` page whose form sends to plain `http` is refused, and a
  form that sends to another site asks you first.

## Permissions

- `storage`, to remember the token.
- `activeTab` and `scripting`, to see the address of the current tab when you click the
  icon and to fill it when you click **Fill**. It can't read other tabs.
- `http://127.0.0.1:8765/`, the connector.

## Files

| File | What it does |
|---|---|
| `manifest.json` | Manifest for Chrome and Edge (Manifest V3) |
| `manifest.firefox.json` | The same with the add-on id Firefox needs. **Save for Firefox** writes it as `manifest.json` |
| `popup.html`, `popup.js` | The popup that lists logins and fills one |
| `options.html`, `options.js` | The settings page, for the token |
| `connector.js` | Talks to the connector |
| `theme.css` | Colors and buttons shared by the two pages |
| `icons/` | The pm logo |

`node --test tests/extension/extension.test.mjs`, run from the project folder, tests
these scripts against a stand-in browser.
