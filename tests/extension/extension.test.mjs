// Run with: node --test tests/extension/extension.test.mjs

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import { Field, Form, SubmitButton, listen, openPopup, openSettings, page } from "./browser.mjs";

const TOKEN = "secret-token";
const LOGIN = { id: "id-1", name: "Bank", username: "alex" };

const proof = (token, challenge) =>
  createHmac("sha256", token)
    .update("pm status v1|" + challenge)
    .digest("hex");

function app({ logins = [LOGIN], ...extra } = {}) {
  return listen(({ path, query, auth }) => {
    if (path === "/status") return { body: { proof: proof(TOKEN, query.get("challenge")) } };
    if (auth !== "Bearer " + TOKEN) return { status: 401, body: { error: "unauthorized" } };
    if (path === "/password") return { body: { unlocked: true, password: "hunter2" } };
    return { body: { unlocked: true, logins, held_back: null, exposed: false, ...extra } };
  });
}

function signIn(origin) {
  const form = new Form();
  return page(origin, [new Field("text", { form }), new Field("password", { form })]);
}

test("the popup asks with the full origin and fills on a click", async () => {
  const listener = await app();
  const tab = signIn("https://bank.example:8443");
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });

  const ask = listener.seen.find((r) => r.path === "/logins");
  assert.equal(ask.query.get("origin"), "https://bank.example:8443");
  assert.equal(ask.query.get("host"), null);
  assert.ok(!listener.seen.some((r) => r.path === "/password"), "no password before a click");

  await popup.click(popup.buttons()[0]);
  assert.deepEqual(
    tab.fields.map((f) => f.value),
    ["alex", "hunter2"]
  );
  assert.ok(popup.closed);

  const asked = listener.seen.filter((r) => r.path === "/password");
  assert.equal(asked.length, 1);
  assert.equal(asked[0].query.get("id"), "id-1");
  assert.equal(asked[0].query.get("origin"), "https://bank.example:8443");
  await listener.close();
});

test("nothing is filled when the tab has moved to another origin", async () => {
  const listener = await app();
  const popup = await openPopup({
    listener,
    stored: { token: TOKEN },
    tab: signIn("https://bank.example"),
  });
  popup.tab = signIn("http://bank.example");
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(
    popup.tab.fields.map((f) => f.value),
    ["", ""]
  );
  assert.match(popup.message(), /nothing was filled in/);
  assert.ok(!popup.closed);
  await listener.close();
});

test("a login held back by scheme or port is explained", async () => {
  for (const [held_back, origin, words] of [
    ["needs_https", "http://fritz.box", /saved for https.*pm to http:\/\/fritz\.box$/],
    ["other_address", "https://bank.example:8443", /different port.*bank\.example:8443$/],
    [null, "https://other.example", /^No saved login for https:\/\/other\.example$/],
  ]) {
    const listener = await app({ logins: [], held_back });
    const popup = await openPopup({ listener, stored: { token: TOKEN }, tab: signIn(origin) });
    assert.match(popup.message(), words);
    assert.equal(popup.buttons().length, 0);
    await listener.close();
  }
});

test("the popup works from the keyboard and with a screen reader", async () => {
  const html = readFileSync(new URL("../../extension/popup.html", import.meta.url), "utf8");
  assert.match(html, /<button id="open-options">/);
  assert.match(html, /<div id="message" role="status">/);

  const listener = await app();
  const tab = signIn("https://bank.example");
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });
  const describedBy = popup.buttons()[0]["aria-describedby"];
  const described = popup
    .get("logins")
    .find("div")
    .find((div) => div.id === describedBy);
  assert.match(described.textContent, /Bank alex/);
  await listener.close();
});

test("an unencrypted public page carries a warning", async () => {
  const listener = await app({ exposed: true });
  const popup = await openPopup({
    listener,
    stored: { token: TOKEN },
    tab: signIn("http://old.example"),
  });
  assert.match(popup.message(), /^Not encrypted/);
  assert.equal(popup.buttons().length, 1);
  await listener.close();
});

test("the proof matches the one the app works out", () => {
  // The same values as in src/browser.rs.
  assert.equal(
    proof("secret-token", "00112233445566778899aabbccddeeff"),
    "eeed203bdaeebb7dfa99038157a1275bff3d511d20a1482cf422234b878c8ec8"
  );
});

test("the token is never sent to a program that can't prove itself", async () => {
  for (const [name, body, words] of [
    ["claims to be unlocked", { unlocked: true, logins: [LOGIN] }, /Something other than pm/],
    ["guesses a proof", { proof: "00".repeat(32) }, /token doesn't match/],
    ["has a proof for another token", null, /token doesn't match/],
    ["answers with nothing useful", [], /Something other than pm/],
  ]) {
    const listener = await listen(({ query }) => ({
      body: body ?? { proof: proof("another-token", query.get("challenge")) },
    }));
    const popup = await openPopup({
      listener,
      stored: { token: TOKEN },
      tab: signIn("https://bank.example"),
    });
    assert.deepEqual(
      listener.seen.map((r) => r.path),
      ["/status"],
      name
    );
    assert.ok(
      listener.seen.every((r) => !r.auth),
      name
    );
    assert.match(popup.message(), words, name);
    assert.equal(popup.buttons().length, 0, name);
    await listener.close();
  }
});

test("both manifests ask for the same few permissions", () => {
  const read = (name) =>
    JSON.parse(readFileSync(new URL("../../extension/" + name, import.meta.url), "utf8"));
  const { browser_specific_settings, content_security_policy, ...firefox } =
    read("manifest.firefox.json");
  assert.deepEqual(firefox, read("manifest.json"));
  assert.deepEqual(firefox.permissions, ["storage", "activeTab", "scripting"]);
  assert.deepEqual(firefox.host_permissions, ["http://127.0.0.1:8765/*"]);
  assert.ok(browser_specific_settings.gecko.id);
  // Firefox's own default turns http requests into https, which pm doesn't speak.
  assert.equal(content_security_policy.extension_pages, "script-src 'self'");
});

test("each check uses a new challenge", async () => {
  const listener = await app();
  const tab = signIn("https://bank.example");
  await openPopup({ listener, stored: { token: TOKEN }, tab });
  await openPopup({ listener, stored: { token: TOKEN }, tab });
  const used = listener.seen
    .filter((r) => r.path === "/status")
    .map((r) => r.query.get("challenge"));
  assert.equal(new Set(used).size, 2);
  assert.ok(used.every((c) => /^[0-9a-f]{32}$/.test(c)));
  await listener.close();
});

test("an app from before the proof is told apart and gets no token", async () => {
  const listener = await listen(() => ({
    body: { app: "password-manager", version: "0.10.0", unlocked: true },
  }));
  const popup = await openPopup({
    listener,
    stored: { token: TOKEN },
    tab: signIn("https://bank.example"),
  });
  assert.match(popup.message(), /Get the latest pm/);
  assert.ok(listener.seen.every((r) => !r.auth));
  await listener.close();
});

test("Test connection reports what it found", async () => {
  const run = async (listener, token) => {
    const settings = await openSettings({ listener, stored: { token } });
    await settings.click(settings.get("test"));
    if (listener) await listener.close();
    return settings.result();
  };
  assert.match(await run(await app(), TOKEN), /^Connected\. The app is running/);
  assert.match(await run(await app({ unlocked: false }), TOKEN), /locked/);
  assert.match(await run(await app(), "old-token"), /token doesn't match/);
  assert.match(await run(await app(), ""), /No token is set/);
  assert.match(await run(null, TOKEN), /Can't reach the app/);
});

test("a program that takes the port after the list was shown gets no token on Fill", async () => {
  const listener = await app();
  const fake = await listen(() => ({ body: { unlocked: true, password: "wrong" } }));
  const tab = signIn("https://bank.example");
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });
  popup.listener = fake;
  await popup.click(popup.buttons()[0]);
  assert.ok(fake.seen.length > 0 && fake.seen.every((r) => !r.auth));
  assert.deepEqual(
    tab.fields.map((f) => f.value),
    ["", ""]
  );
  assert.match(popup.message(), /Something other than pm/);
  await listener.close();
  await fake.close();
});

test("an answer that comes late is not trusted, even with the right proof", async () => {
  let later;
  const held = new Promise((done) => (later = done));
  const listener = await listen(async ({ path, query }) => {
    if (path !== "/status") return { body: { unlocked: true, logins: [LOGIN] } };
    await held;
    return { body: { proof: proof(TOKEN, query.get("challenge")) } };
  });
  const settings = await openSettings({ listener, stored: { token: TOKEN } });
  const click = settings.click(settings.get("test"));
  setTimeout(later, 1500);
  await click;
  await held;
  assert.match(settings.result(), /Can't reach the app/);
  assert.deepEqual(
    listener.seen.map((r) => r.path),
    ["/status"]
  );
  await listener.close();
});

test("a saved address from an older version is ignored", async () => {
  const listener = await app();
  const popup = await openPopup({
    listener,
    stored: { token: TOKEN, serverUrl: "http://198.51.100.7:8765" },
    tab: signIn("https://bank.example"),
  });
  assert.ok(popup.requested.length > 0);
  assert.ok(popup.requested.every((url) => url.startsWith("http://127.0.0.1:8765/")));
  assert.equal(popup.buttons().length, 1);
  await listener.close();
});

async function fill(tab) {
  const listener = await app();
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });
  await popup.click(popup.buttons()[0]);
  await listener.close();
  return popup;
}
const values = (tab) => tab.fields.map((f) => f.value);
const text = (options) => new Field("text", options);
const secret = (options) => new Field("password", options);

test("a page the site has sandboxed gets nothing", async () => {
  const tab = Object.assign(signIn("https://bank.example"), { sandboxed: true });
  const popup = await fill(tab);
  assert.deepEqual(values(tab), ["", ""]);
  assert.match(popup.message(), /not its own/);
});

test("hidden password boxes are never filled", async () => {
  const [decoy, real] = [new Form(), new Form()];
  for (const hidden of [
    { shown: false },
    { opacity: 0 },
    { visibility: "hidden" },
    { width: 0 },
    { x: -9999 },
    { y: -9999 },
  ]) {
    const tab = page("https://bank.example", [
      text({ form: decoy, ...hidden }),
      secret({ form: decoy, ...hidden }),
      text({ form: real }),
      secret({ form: real }),
    ]);
    tab.focused = tab.fields[1];
    await fill(tab);
    assert.deepEqual(values(tab), ["", "", "alex", "hunter2"]);
  }
});

test("the username goes in the box just before the password", async () => {
  const form = new Form();
  const tab = page("https://bank.example", [text({ form }), text({ form }), secret({ form })]);
  await fill(tab);
  assert.deepEqual(values(tab), ["", "alex", "hunter2"]);
});

test("pm locking or changing the login after the list was shown is explained", async () => {
  for (const [answer, words] of [
    [{ body: { unlocked: false, logins: [] } }, /passwords are locked/],
    [{ status: 404, body: { error: "no_such_login" } }, /just changed in pm/],
  ]) {
    const listener = await listen(({ path, query }) => {
      if (path === "/status") return { body: { proof: proof(TOKEN, query.get("challenge")) } };
      return path === "/password" ? answer : { body: { unlocked: true, logins: [LOGIN] } };
    });
    const tab = signIn("https://bank.example");
    const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });
    await popup.click(popup.buttons()[0]);
    assert.deepEqual(values(tab), ["", ""]);
    assert.match(popup.message(), words);
    assert.ok(!popup.closed);
    await listener.close();
  }
});

test("with several password boxes the focused one is filled, or nothing is", async () => {
  const [signUp, login] = [new Form(), new Form()];
  const make = () =>
    page("https://bank.example", [
      text({ form: signUp }),
      secret({ form: signUp }),
      text({ form: login }),
      secret({ form: login }),
    ]);

  const unsure = make();
  const popup = await fill(unsure);
  assert.deepEqual(values(unsure), ["", "", "", ""]);
  assert.match(popup.message(), /more than one password box/);

  const chosen = make();
  chosen.focused = chosen.fields[3];
  await fill(chosen);
  assert.deepEqual(values(chosen), ["", "", "alex", "hunter2"]);
});

test("a form that sends the password unencrypted is refused", async () => {
  for (const action of ["http://bank.example/login", "http://evil.example/"]) {
    const form = new Form({ action });
    const tab = page("https://bank.example", [text({ form }), secret({ form })]);
    const popup = await fill(tab);
    assert.deepEqual(values(tab), ["", ""]);
    assert.match(popup.message(), /unencrypted/);
    assert.equal(popup.buttons()[0].textContent, "Fill");
  }
});

test("a form that posts to another site asks first", async () => {
  const listener = await app();
  const form = new Form({ action: "https://login.example/session" });
  const tab = page("https://bank.example", [text({ form }), secret({ form })]);
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab });
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(tab), ["", ""]);
  assert.match(popup.message(), /another site, https:\/\/login\.example\./);
  assert.equal(popup.buttons()[0].textContent, "Fill anyway");

  // A yes to one target is not a yes to the next.
  form.attributes.action = "https://evil.example/";
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(tab), ["", ""]);
  assert.match(popup.message(), /https:\/\/evil\.example/);

  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(tab), ["alex", "hunter2"]);
  await listener.close();
});

test("a target without a scheme is still seen to be another site", async () => {
  const form = new Form({ action: "//evil.example/session" });
  const tab = page("https://bank.example", [text({ form }), secret({ form })]);
  const popup = await fill(tab);
  assert.deepEqual(values(tab), ["", ""]);
  assert.match(popup.message(), /another site, https:\/\/evil\.example\./);
});

test("a button that sends the form elsewhere counts as its target", async () => {
  const form = new Form({ action: "/session" });
  const make = (...buttons) =>
    page("https://bank.example", [text({ form }), secret({ form })], { buttons });

  const elsewhere = make(
    new SubmitButton(form, "https://a.example/in"),
    new SubmitButton(form, "https://b.example/in")
  );
  const listener = await app();
  const popup = await openPopup({ listener, stored: { token: TOKEN }, tab: elsewhere });
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(elsewhere), ["", ""]);
  assert.match(popup.message(), /https:\/\/a\.example and https:\/\/b\.example\./);
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(elsewhere), ["alex", "hunter2"]);
  await listener.close();

  const unencrypted = make(new SubmitButton(form, "http://bank.example/in"));
  assert.match((await fill(unencrypted)).message(), /unencrypted/);
  assert.deepEqual(values(unencrypted), ["", ""]);

  const harmless = make(
    new SubmitButton(form, "/other"),
    new SubmitButton(new Form(), "https://a.example/in")
  );
  await fill(harmless);
  assert.deepEqual(values(harmless), ["alex", "hunter2"]);
});

test("an ordinary form target is filled without a question", async () => {
  for (const action of [
    undefined,
    "",
    "/session",
    "javascript:void(0)",
    "https://bank.example/in",
  ]) {
    const form = new Form(action === undefined ? {} : { action });
    const tab = page("https://bank.example", [text({ form }), secret({ form })]);
    await fill(tab);
    assert.deepEqual(values(tab), ["alex", "hunter2"], String(action));
  }
});

test("the username stays out of boxes that belong to something else", async () => {
  const form = new Form();
  const tab = page("https://bank.example", [
    new Field("email", { name: "email", form: new Form() }),
    secret({ form }),
  ]);
  await fill(tab);
  assert.deepEqual(values(tab), ["", "hunter2"]);
});

test("a page that only asks for the username gets just that", async () => {
  const one = page("https://bank.example", [text({ name: "q" }), text({ name: "username" })]);
  await fill(one);
  assert.deepEqual(values(one), ["", "alex"]);

  const two = page("https://bank.example", [
    new Field("email", { name: "newsletter" }),
    text({ name: "username" }),
  ]);
  const popup = await fill(two);
  assert.deepEqual(values(two), ["", ""]);
  assert.match(popup.message(), /No sign-in box found/);
});
