// A small stand-in browser: runs the real extension scripts against a page made
// of plain objects and a listener on 127.0.0.1.

import { readFileSync } from "node:fs";
import http from "node:http";
import vm from "node:vm";

const source = (name) => readFileSync(new URL("../../extension/" + name, import.meta.url), "utf8");

export async function listen(answer) {
  const seen = [];
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const ask = { path: url.pathname, query: url.searchParams, auth: req.headers.authorization };
    seen.push(ask);
    const { status = 200, body } = await answer(ask);
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  server.unref();
  return {
    seen,
    url: "http://127.0.0.1:" + server.address().port,
    close: () => new Promise((done) => server.close(done)),
  };
}

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.handlers = {};
    this.style = {};
    this.value = "";
    this.text = "";
  }
  setAttribute(name, value) {
    this[name] = value;
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  addEventListener(type, handler) {
    this.handlers[type] = handler;
  }
  set innerHTML(_) {
    this.children = [];
    this.text = "";
  }
  set textContent(text) {
    this.children = [];
    this.text = String(text);
  }
  get textContent() {
    return this.text + this.children.map((c) => c.textContent).join(" ");
  }
  find(tag) {
    return this.children.flatMap((c) => [...(c.tag === tag ? [c] : []), ...c.find(tag)]);
  }
}

export class Field {
  constructor(type, options = {}) {
    Object.assign(this, { tagName: "INPUT", type, name: "", id: "", autocomplete: "" });
    Object.assign(this, { form: null, disabled: false, shown: true, value: "" }, options);
  }
  getBoundingClientRect() {
    const { x = 10, y = 10, width = 100 } = this;
    return { width, height: 20, right: x + width, bottom: y + 20 };
  }
  checkVisibility({ checkOpacity, checkVisibilityCSS } = {}) {
    if (checkOpacity && this.opacity === 0) return false;
    if (checkVisibilityCSS && this.visibility === "hidden") return false;
    return this.shown;
  }
  compareDocumentPosition(other) {
    return this.order < other.order ? 4 : 2;
  }
  dispatchEvent() {}
}

export class Form {
  constructor(attributes = {}) {
    this.attributes = attributes;
  }
}

export class SubmitButton {
  constructor(form, formaction) {
    Object.assign(this, { type: "submit", form, getAttribute: () => formaction });
  }
}

export function page(origin, fields = [], options = {}) {
  fields.forEach((field, order) => Object.assign(field, { order, baseURI: origin + "/" }));
  return { origin, fields, focused: null, ...options };
}

// Extension functions are sent to the page as text, so run them the same way.
function runInPage(target, func, args) {
  const context = vm.createContext({
    URL,
    window: { origin: target.sandboxed ? "null" : target.origin },
    Node: { DOCUMENT_POSITION_FOLLOWING: 4 },
    Event: class {},
    HTMLInputElement: class {},
    Element: class {
      getAttribute(name) {
        return this.attributes[name] ?? null;
      }
    },
    scrollX: 0,
    scrollY: 0,
    location: {
      origin: target.origin,
      href: target.origin + "/",
      protocol: new URL(target.origin).protocol,
    },
    document: {
      // What a page gets that names an image "baseURI".
      baseURI: "[object HTMLImageElement]",
      activeElement: target.focused,
      querySelectorAll: (selector) =>
        selector === "input" ? target.fields : (target.buttons ?? []),
    },
  });
  return vm.runInContext("(" + func.toString() + ")", context)(...args);
}

const settle = () => new Promise((done) => setTimeout(done, 60));

async function open(script, { listener, stored = {}, tab = null }) {
  const byId = {};
  const app = { closed: false, requested: [], listener, tab, stored: { ...stored } };
  const get = (id) => (byId[id] ??= new Element("#" + id));
  const context = vm.createContext({
    URL,
    TextEncoder,
    crypto,
    // Shorter, so that the test of a late answer is quick.
    AbortSignal: { timeout: (ms) => AbortSignal.timeout(ms / 3) },
    window: { close: () => (app.closed = true) },
    document: { getElementById: get, createElement: (tag) => new Element(tag) },
    chrome: {
      runtime: { openOptionsPage() {} },
      storage: {
        local: {
          get: async () => ({ ...app.stored }),
          set: async (values) => Object.assign(app.stored, values),
        },
      },
      tabs: { query: async () => [{ id: 1, url: app.tab.origin + "/login" }] },
      scripting: {
        executeScript: async ({ func, args }) => [{ result: runInPage(app.tab, func, args) }],
      },
    },
    fetch: (url, options) => {
      app.requested.push(String(url));
      if (!app.listener) return Promise.reject(new TypeError("Failed to fetch"));
      // A browser adds the origin itself.
      const headers = { ...options.headers, Origin: "chrome-extension://abcdefghijklmnop" };
      const address = String(url).replace("http://127.0.0.1:8765", app.listener.url);
      return fetch(address, { ...options, headers });
    },
  });
  vm.runInContext(source("connector.js") + "\n" + source(script), context);
  await settle();
  return Object.assign(app, {
    get,
    message: () => get("message").textContent,
    result: () => get("result").textContent,
    click: async (element) => {
      await element.handlers.click();
      await settle();
    },
    buttons: () => get("logins").find("button"),
  });
}

export async function openPopup(options) {
  const popup = await open("popup.js", options);
  // It ends up showing logins or a message, however busy the computer is.
  while (!popup.buttons().length && !popup.message()) await settle();
  return popup;
}
export const openSettings = (options) => open("options.js", options);
