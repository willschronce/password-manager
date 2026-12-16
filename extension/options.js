// The settings page: save the server URL and token, and test the connection.

const serverEl = document.getElementById("serverUrl");
const tokenEl = document.getElementById("token");
const resultEl = document.getElementById("result");

function setResult(text, ok) {
  resultEl.textContent = text;
  resultEl.style.color = ok ? "#16a34a" : "#c0392b";
}

async function load() {
  const cfg = await pmLoadConfig();
  serverEl.value = cfg.serverUrl;
  tokenEl.value = cfg.token;
}

function current() {
  return { serverUrl: serverEl.value.trim() || PM_DEFAULT_URL, token: tokenEl.value.trim() };
}

document.getElementById("save").addEventListener("click", async () => {
  await pmSaveConfig(current());
  setResult("Saved.", true);
});

document.getElementById("test").addEventListener("click", async () => {
  const cfg = current();
  await pmSaveConfig(cfg);
  setResult("Testing…", true);
  let status;
  try {
    status = await pmStatus(cfg);
  } catch (e) {
    setResult("Couldn't reach the app. Is the connector turned on in pm?", false);
    return;
  }
  if (!cfg.token) {
    setResult("Reached the app, but no token is set. Paste the token from the app.", false);
    return;
  }
  // Confirm the token is accepted by asking for a throwaway host.
  try {
    await pmLogins(cfg, "example.com");
    setResult(
      status.unlocked
        ? "Connected. The app is running and unlocked."
        : "Connected, but your passwords are locked. Unlock pm and turn the connector on again.",
      true
    );
  } catch (e) {
    if (String(e.message) === "unauthorized") {
      setResult("Reached the app, but the token wasn't accepted. Re-copy it from the app.", false);
    } else {
      setResult("Reached the app, but something went wrong: " + e.message, false);
    }
  }
});

load();
