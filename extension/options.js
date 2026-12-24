// The settings page: save the token and test the connection.

const tokenEl = document.getElementById("token");
const resultEl = document.getElementById("result");

function setResult(text, ok) {
  resultEl.textContent = text;
  resultEl.style.color = ok ? "var(--good)" : "var(--bad)";
}

async function load() {
  const cfg = await pmLoadConfig();
  tokenEl.value = cfg.token;
}

function current() {
  return { token: tokenEl.value.trim() };
}

document.getElementById("save").addEventListener("click", async () => {
  await pmSaveConfig(current());
  setResult("Saved.", true);
});

document.getElementById("test").addEventListener("click", async () => {
  const cfg = current();
  await pmSaveConfig(cfg);
  if (!cfg.token) {
    setResult("No token is set. Paste the token from the app.", false);
    return;
  }
  setResult("Testing...", true);
  // Asking for a throwaway site is enough to see that the token is accepted.
  try {
    const answer = await pmLogins(cfg, "https://example.com");
    setResult(
      answer.unlocked
        ? "Connected. The app is running and unlocked."
        : "Connected, but your passwords are locked. Unlock pm and turn the connector on again.",
      true
    );
  } catch (e) {
    setResult(pmExplain(e), false);
  }
});

load();
