// The popup: list the logins that match the site in the active tab, and fetch
// and fill one into the page when you click it.

const hostEl = document.getElementById("host");
const messageEl = document.getElementById("message");
const listEl = document.getElementById("logins");

document.getElementById("open-options").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

function showMessage(text) {
  messageEl.textContent = text;
}

// The origin of the active tab, or null if it isn't a normal web page.
async function activePage() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url) return { tabId: null, origin: null };
  let url;
  try {
    url = new URL(tab.url);
  } catch (e) {
    return { tabId: tab.id, origin: null };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { tabId: tab.id, origin: null };
  }
  return { tabId: tab.id, origin: url.origin };
}

function noLoginText(origin, heldBack) {
  if (heldBack === "needs_https") {
    return (
      "Your login for this site is saved for https, and this page is not encrypted. Someone " +
      "on the network could be showing it to you. Only if you know this site has no https, " +
      "change the login's address in pm to " +
      origin
    );
  }
  if (heldBack === "other_address") {
    return (
      "Your login for this site is saved for a different port or scheme. To use it here, " +
      "change the login's address in pm to " +
      origin
    );
  }
  return "No saved login for " + origin;
}

const LOCKED = "Your passwords are locked. Unlock pm and turn the connector on again.";

// The password is only asked for here, once the user has picked a login.
async function fill(cfg, tabId, origin, login, button) {
  let answer;
  try {
    answer = await pmPassword(cfg, login.id, origin);
  } catch (e) {
    showMessage(pmExplain(e));
    return;
  }
  if (!answer.unlocked) {
    showMessage(LOCKED);
    return;
  }
  try {
    const [run] = await chrome.scripting.executeScript({
      target: { tabId },
      args: [origin, login.username || "", answer.password || "", button.allowedTarget || ""],
      func: fillInPage,
    });
    const outcome = (run && run.result) || {};
    if (outcome.result === "filled") {
      window.close();
      return;
    }
    showMessage(fillResultText(outcome));
    if (outcome.result === "other_target") {
      button.allowedTarget = outcome.target;
      button.textContent = "Fill anyway";
    }
  } catch (e) {
    showMessage("Couldn't fill this page.");
  }
}

function renderLogins(cfg, tabId, origin, result) {
  const logins = result.logins || [];
  listEl.innerHTML = "";
  if (!logins.length) {
    showMessage(noLoginText(origin, result.held_back));
    return;
  }
  showMessage(
    result.exposed ? "Not encrypted: others on the network can read what you fill in here." : ""
  );
  for (const login of logins) {
    const li = document.createElement("li");
    const text = document.createElement("div");
    text.id = "login-" + login.id;
    const name = document.createElement("div");
    name.className = "name";
    name.textContent = login.name || origin;
    const user = document.createElement("div");
    user.className = "user";
    user.textContent = login.username || "(no username)";
    // Array.from keeps a character made of two code units, such as an emoji, whole.
    const [initial = ""] = Array.from((login.name || origin).trim());
    text.setAttribute("data-initial", initial.toUpperCase());
    text.append(name, user);

    const btn = document.createElement("button");
    btn.className = "fill";
    btn.textContent = "Fill";
    // So a screen reader says which login each button is for.
    btn.setAttribute("aria-describedby", text.id);
    btn.addEventListener("click", () => fill(cfg, tabId, origin, login, btn));

    li.append(text, btn);
    listEl.append(li);
  }
}

// Runs inside the web page (not here). Finds the login fields and fills them,
// letting the page know they changed. Self-contained on purpose: everything it
// needs is defined inside, because it's serialized and injected. Returns what
// happened, for fillResultText.
function fillInPage(origin, username, password, allowedTarget) {
  // The tab may have moved to another site since the popup looked at it.
  if (location.origin !== origin) return { result: "moved" };
  // Sites sandbox files that others uploaded, to keep them apart from the rest.
  if (window.origin === "null") return { result: "sandboxed" };

  function visible(el) {
    const rect = el.getBoundingClientRect();
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      rect.right + scrollX > 0 &&
      rect.bottom + scrollY > 0 &&
      el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    );
  }
  function setValue(el, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (setter && setter.set) {
      setter.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }
  function looksLikeUsername(el) {
    return (
      el.type === "email" ||
      /\busername\b/i.test(el.autocomplete) ||
      /user|email/i.test(el.name + " " + el.id) ||
      /login/i.test(el.name)
    );
  }

  const inputs = Array.from(document.querySelectorAll("input")).filter(
    (el) => !el.disabled && visible(el)
  );
  const passwords = inputs.filter((el) => el.type === "password");
  const texts = inputs.filter((el) => ["text", "email", "tel"].includes(el.type));
  const focused = document.activeElement;

  if (!passwords.length) {
    // Some sites ask for the username on a page of its own.
    const named = texts.filter(looksLikeUsername);
    const user = texts.includes(focused) ? focused : named.length === 1 ? named[0] : null;
    if (!user || !username) return { result: "no_field" };
    setValue(user, username);
    return { result: "filled" };
  }

  const pw = passwords.includes(focused) ? focused : passwords.length === 1 ? passwords[0] : null;
  if (!pw) return { result: "choose" };

  if (pw.form) {
    // Read through the prototype, because a field named "action" or
    // "getAttribute" would hide the form's own.
    const actions = [Element.prototype.getAttribute.call(pw.form, "action")];
    // A button can send the form somewhere else.
    for (const el of document.querySelectorAll("[formaction]")) {
      if (el.form === pw.form && ["submit", "image"].includes(el.type)) {
        actions.push(el.getAttribute("formaction"));
      }
    }
    const others = new Set();
    for (const action of actions) {
      let target;
      try {
        // Asked of the box, because an image named "baseURI" hides the document's.
        target = new URL(action || location.href, pw.baseURI);
      } catch (e) {
        continue; // A target the browser can't read either goes nowhere.
      }
      if (!/^https?:$/.test(target.protocol) || target.origin === origin) continue;
      if (location.protocol === "https:" && target.protocol === "http:") {
        return { result: "unencrypted_target" };
      }
      others.add(target.origin);
    }
    const target = [...others].join(" and ");
    if (target && target !== allowedTarget) return { result: "other_target", target };
  }

  // Prefer the text field just before the password field.
  const near = texts.filter((el) => el.form === pw.form && (pw.form || looksLikeUsername(el)));
  const before = near.filter(
    (el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING
  );
  const user = before[before.length - 1] || near[0] || null;
  if (user && username) setValue(user, username);
  if (password) setValue(pw, password);
  return { result: "filled" };
}

function fillResultText(outcome) {
  switch (outcome.result) {
    case "moved":
      return "The page changed, so nothing was filled in. Open pm again to retry.";
    case "sandboxed":
      return "The site marks this page as not its own, so nothing was filled in.";
    case "choose":
      return (
        "This page has more than one password box. Click the one you want to fill, " +
        "then open pm again."
      );
    case "no_field":
      return (
        "No sign-in box found. Click the box you want to fill, then open pm again. If it " +
        "still isn't found, copy the password from the pm app."
      );
    case "unencrypted_target":
      return "This form would send your password unencrypted, so nothing was filled in.";
    case "other_target":
      return (
        "This form sends your password to another site, " +
        outcome.target +
        ". Some sites " +
        "sign you in that way. If you expected it, click Fill anyway."
      );
    default:
      return "Couldn't fill this page.";
  }
}

async function main() {
  const cfg = await pmLoadConfig();
  const { tabId, origin } = await activePage();

  hostEl.textContent = origin || "";

  if (!cfg.token) {
    showMessage("Set up the connection first: open Settings and paste the token from the app.");
    return;
  }
  if (!origin) {
    showMessage("Open a website to fill a login.");
    return;
  }

  try {
    const result = await pmLogins(cfg, origin);
    if (!result.unlocked) {
      showMessage(LOCKED);
      return;
    }
    renderLogins(cfg, tabId, origin, result);
  } catch (e) {
    showMessage(pmExplain(e));
  }
}

main();
