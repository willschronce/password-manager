// Talking to the local pm connector (the small server the pm app, or
// `pm-cli connect`, runs on your own computer). Shared by the popup and the options page.

const PM_DEFAULT_URL = "http://127.0.0.1:8765";

// Load the saved server URL and token. The token is blank until you set it in
// the options page.
async function pmLoadConfig() {
  const got = await chrome.storage.local.get(["serverUrl", "token"]);
  return {
    serverUrl: (got.serverUrl || PM_DEFAULT_URL).replace(/\/+$/, ""),
    token: got.token || "",
  };
}

// Save the server URL and token.
async function pmSaveConfig(cfg) {
  await chrome.storage.local.set({
    serverUrl: (cfg.serverUrl || PM_DEFAULT_URL).replace(/\/+$/, ""),
    token: cfg.token || "",
  });
}

// Ask the connector whether it's reachable and whether the vault is unlocked.
// Returns {app, version, unlocked}. Throws if it can't be reached.
async function pmStatus(cfg) {
  const resp = await fetch(cfg.serverUrl + "/status", { method: "GET" });
  if (!resp.ok) throw new Error("The connector answered with status " + resp.status + ".");
  return resp.json();
}

// Ask for the logins that match a host. Returns {unlocked, logins:[{name,
// username, password}]}. Throws "unauthorized" if the token is wrong.
async function pmLogins(cfg, host) {
  const resp = await fetch(cfg.serverUrl + "/logins?host=" + encodeURIComponent(host), {
    method: "GET",
    headers: { Authorization: "Bearer " + cfg.token },
  });
  if (resp.status === 401) throw new Error("unauthorized");
  if (!resp.ok) throw new Error("The connector answered with status " + resp.status + ".");
  return resp.json();
}
