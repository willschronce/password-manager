// Talking to the local pm connector (the small server the pm app, or
// `pm-cli connect`, runs on your own computer). Shared by the popup and the options page.

const PM_URL = "http://127.0.0.1:8765";

// pm answers at once. A program that got the port first could stall until pm
// is running, have it answer the challenge, and be sent the token.
const PM_WAIT_MS = 3000;

// The token is blank until you set it in the options page.
async function pmLoadConfig() {
  const got = await chrome.storage.local.get(["token"]);
  return { token: got.token || "" };
}

async function pmSaveConfig(cfg) {
  await chrome.storage.local.set({ token: cfg.token || "" });
}

function pmHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// What the app answers to a challenge if it knows the token.
async function pmProof(token, challenge) {
  const text = new TextEncoder();
  const algorithm = { name: "HMAC", hash: "SHA-256" };
  const key = await crypto.subtle.importKey("raw", text.encode(token), algorithm, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, text.encode("pm status v1|" + challenge));
  return pmHex(new Uint8Array(mac));
}

async function pmFetch(path, headers) {
  try {
    return await fetch(PM_URL + path, {
      headers,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(PM_WAIT_MS),
    });
  } catch (e) {
    throw new Error("unreachable");
  }
}

// Any program can listen on the connector's port while pm is locked, so make
// the listener show that it knows the token before sending the token to it.
async function pmCheckApp(token) {
  const challenge = pmHex(crypto.getRandomValues(new Uint8Array(16)));
  const resp = await pmFetch("/status?challenge=" + challenge);
  const answer = (await resp.json().catch(() => null)) || {};
  if (typeof answer.proof !== "string") {
    throw new Error(answer.app === "password-manager" ? "old_app" : "not_pm");
  }
  if (answer.proof !== (await pmProof(token, challenge))) throw new Error("wrong_token");
}

async function pmAsk(cfg, path) {
  await pmCheckApp(cfg.token);
  const resp = await pmFetch(path, { Authorization: "Bearer " + cfg.token });
  if (resp.status === 401) throw new Error("wrong_token");
  if (resp.status === 404) throw new Error("login_changed");
  if (!resp.ok) throw new Error("status " + resp.status);
  return resp.json();
}

// Ask for the logins that match a page's origin, such as "https://github.com".
// Returns {unlocked, logins:[{id, name, username}], held_back, exposed}:
// held_back says why a login for the same host wasn't offered, and exposed is
// true on a public page without https.
async function pmLogins(cfg, origin) {
  return pmAsk(cfg, "/logins?origin=" + encodeURIComponent(origin));
}

// Ask for the one password the user chose. Returns {unlocked, password}.
async function pmPassword(cfg, id, origin) {
  return pmAsk(cfg, "/password?id=" + id + "&origin=" + encodeURIComponent(origin));
}

// What to tell the user when one of the calls above throws.
function pmExplain(error) {
  switch (error.message) {
    case "unreachable":
      return "Can't reach the app. In pm, click More, Browser extension, then Turn on.";
    case "old_app":
      return (
        "This extension is newer than your pm app, so it sent nothing. Get the latest pm, " +
        "then click More, Browser extension and Turn on."
      );
    case "not_pm":
      return (
        "Something other than pm answered, so your token was not sent. In pm, click Browser " +
        "extension, then Turn on. If it won't turn on, another program is using port 8765."
      );
    case "wrong_token":
      return (
        "The token doesn't match, so nothing was sent. In pm, click More, Browser extension, " +
        "then Copy token, and paste it in Settings here. If a fresh token doesn't match either, " +
        "another program may be answering instead of pm."
      );
    case "login_changed":
      return "That login was just changed in pm. Close this and open it again.";
    default:
      return "Couldn't get your logins (" + error.message + "). Is the connector still on in pm?";
  }
}
