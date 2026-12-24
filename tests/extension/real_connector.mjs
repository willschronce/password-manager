// The extension's scripts against the connector that pm runs. Started by
// tests/extension_tests.rs, which passes the address and the token.

import assert from "node:assert/strict";
import test from "node:test";

import { Field, Form, openPopup, openSettings, page } from "./browser.mjs";

const { PM_TEST_CONNECTOR: url, PM_TEST_TOKEN: token } = process.env;
assert.ok(url && token, "run this through cargo test");
const listener = { url };

function signIn(origin) {
  const form = new Form();
  return page(origin, [new Field("text", { form }), new Field("password", { form })]);
}
const values = (tab) => tab.fields.map((f) => f.value);

test("the login for the page is listed and filled", async () => {
  const tab = signIn("https://bank.example");
  const popup = await openPopup({ listener, stored: { token }, tab });
  assert.equal(popup.buttons().length, 1, popup.message());
  await popup.click(popup.buttons()[0]);
  assert.deepEqual(values(tab), ["zoë@bank.example", 'pä"ss\\wörd €1']);
  assert.ok(popup.closed);
});

test("no other page gets it", async () => {
  for (const [origin, words] of [
    ["http://bank.example", /saved for https/],
    ["https://bank.example:8443", /different port/],
    ["https://bank.example.evil.example", /^No saved login/],
  ]) {
    const popup = await openPopup({ listener, stored: { token }, tab: signIn(origin) });
    assert.match(popup.message(), words);
    assert.equal(popup.buttons().length, 0);
  }
});

test("a wrong token is noticed before it is sent", async () => {
  const stored = { token: "another-token" };
  const popup = await openPopup({ listener, stored, tab: signIn("https://bank.example") });
  assert.match(popup.message(), /token doesn't match/);
  assert.ok(popup.requested.every((address) => address.includes("/status?")));
});

test("Test connection finds the app", async () => {
  const settings = await openSettings({ listener, stored: { token } });
  await settings.click(settings.get("test"));
  assert.match(settings.result(), /^Connected\. The app is running/);
});
