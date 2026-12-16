// The popup: list the logins that match the site in the active tab, and fill
// one into the page when you click it.

const hostEl = document.getElementById("host");
const messageEl = document.getElementById("message");
const listEl = document.getElementById("logins");

document.getElementById("open-options").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

function showMessage(html) {
  messageEl.innerHTML = "";
  messageEl.append(...htmlToNodes(html));
}

// Build nodes from a tiny, fixed set of our own strings (no page content), so
// we never inject anything untrusted.
function htmlToNodes(text) {
  const span = document.createElement("span");
  span.textContent = text;
  return [span];
}

// The hostname of the active tab, or null if it isn't a normal web page.
async function activeHost() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return { tabId: null, host: null };
  let url;
  try {
    url = new URL(tab.url);
  } catch (e) {
    return { tabId: tab.id, host: null };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { tabId: tab.id, host: null };
  }
  return { tabId: tab.id, host: url.hostname };
}

function renderLogins(tabId, host, logins) {
  listEl.innerHTML = "";
  if (!logins.length) {
    showMessage("No saved login for " + host + ".");
    return;
  }
  showMessage("");
  for (const login of logins) {
    const li = document.createElement("li");
    const text = document.createElement("div");
    const name = document.createElement("div");
    name.className = "name";
    name.textContent = login.name || host;
    const user = document.createElement("div");
    user.className = "user";
    user.textContent = login.username || "(no username)";
    text.append(name, user);

    const btn = document.createElement("button");
    btn.className = "fill";
    btn.textContent = "Fill";
    btn.addEventListener("click", async () => {
      try {
        await chrome.scripting.executeScript({
          target: { tabId },
          args: [login.username || "", login.password || ""],
          func: fillInPage,
        });
        window.close();
      } catch (e) {
        showMessage("Couldn't fill this page.");
      }
    });

    li.append(text, btn);
    listEl.append(li);
  }
}

// Runs inside the web page (not here). Finds the login fields and fills them,
// letting the page know they changed. Self-contained on purpose: everything it
// needs is defined inside, because it's serialized and injected.
function fillInPage(username, password) {
  function visible(el) {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      style.visibility !== "hidden" &&
      style.display !== "none"
    );
  }
  function setValue(el, value) {
    const proto =
      el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, "value");
    if (setter && setter.set) {
      setter.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  const passwords = Array.from(document.querySelectorAll('input[type="password"]')).filter(visible);
  const pw = passwords[0] || null;

  let user = null;
  if (pw && pw.form) {
    const candidates = Array.from(pw.form.querySelectorAll("input")).filter(
      (i) => visible(i) && ["text", "email", "tel", ""].includes(i.type)
    );
    // Prefer the text field just before the password field.
    const before = candidates.filter(
      (i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING
    );
    user = before[before.length - 1] || candidates[0] || null;
  }
  if (!user) {
    const sel =
      'input[autocomplete="username"], input[type="email"], ' +
      'input[name*="user" i], input[id*="user" i], ' +
      'input[name*="email" i], input[id*="email" i], ' +
      'input[name*="login" i]';
    user = Array.from(document.querySelectorAll(sel)).filter(visible)[0] || null;
  }

  if (user && username) setValue(user, username);
  if (pw && password) setValue(pw, password);
}

async function main() {
  const cfg = await pmLoadConfig();
  const { tabId, host } = await activeHost();

  hostEl.textContent = host ? host : "";

  if (!cfg.token) {
    showMessage("Set up the connection first: open Settings and paste the token from the app.");
    return;
  }
  if (!host) {
    showMessage("Open a website to fill a login.");
    return;
  }

  // Check the connector is there and unlocked.
  let status;
  try {
    status = await pmStatus(cfg);
  } catch (e) {
    showMessage("Can't reach the app. In pm, click Browser extension, then Turn on.");
    return;
  }
  if (!status.unlocked) {
    showMessage("Your passwords are locked. Unlock pm and turn the connector on again.");
    return;
  }

  try {
    const result = await pmLogins(cfg, host);
    if (!result.unlocked) {
      showMessage("Your passwords are locked. Unlock pm and turn the connector on again.");
      return;
    }
    renderLogins(tabId, host, result.logins || []);
  } catch (e) {
    if (String(e.message) === "unauthorized") {
      showMessage("The token wasn't accepted. Check it in Settings against the one the app shows.");
    } else {
      showMessage("Couldn't get your logins. Is the connector still on in pm?");
    }
  }
}

main();
