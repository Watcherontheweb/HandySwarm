// harness.mjs — a fake DOM, fake fetch, fake storage and fake navigator for
// the signing page tests (G2-42). No browser and no network.
import webcrypto from "node:crypto";

export function makeElement(tag) {
  const el = {
    tagName: String(tag).toUpperCase(),
    children: [],
    attributes: {},
    hidden: false,
    disabled: false,
    type: "",
    _text: "",
    _handlers: {},
    parentNode: null,
    appendChild(child) {
      this.children.push(child);
      child.parentNode = this;
      return child;
    },
    setAttribute(k, v) { this.attributes[k] = String(v); },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; },
    addEventListener(type, fn) { (this._handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) {
      const hs = this._handlers[type];
      if (!hs) { return; }
      const i = hs.indexOf(fn);
      if (i >= 0) { hs.splice(i, 1); }
    },
    dispatchEvent(ev) {
      ev.target ||= this;
      ev.defaultPrevented = false;
      ev.preventDefault = () => { ev.defaultPrevented = true; };
      ev.stopPropagation = () => { ev.stopped = true; };
      const hs = this._handlers[ev.type] || [];
      for (const h of hs) { h(ev); }
      return !ev.defaultPrevented;
    },
    focus() { this.dispatchEvent({ type: "focus" }); },
    click() { this.dispatchEvent({ type: "click" }); },
    get ownerDocument() { return this._doc; }
  };
  Object.defineProperty(el, "textContent", {
    get() {
      return this._text + this.children.map((c) => c.textContent).join("");
    },
    set(v) {
      this._text = String(v);
      this.children = [];
    }
  });
  return el;
}

export function makeText(text) {
  return { textContent: String(text), children: [], _doc: null };
}

export function makeDocument() {
  const doc = makeElement("document");
  doc._doc = doc;
  doc.body = makeElement("body");
  doc.body._doc = doc;
  doc.createElement = (tag) => {
    const e = makeElement(tag);
    e._doc = doc;
    return e;
  };
  doc.createTextNode = (t) => makeText(t);
  doc.getElementById = (id) => findById(doc.body, id);
  let cookieAccesses = 0;
  Object.defineProperty(doc, "cookie", {
    get() { cookieAccesses++; throw new Error("document.cookie read"); },
    set() { cookieAccesses++; throw new Error("document.cookie written"); }
  });
  doc.cookieAccesses = () => cookieAccesses;
  return doc;
}

function findById(node, id) {
  if (node.id === id) { return node; }
  for (const c of node.children) {
    const found = findById(c, id);
    if (found) { return found; }
  }
  return null;
}

export function makeStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => { map.set(k, String(v)); },
    removeItem: (k) => { map.delete(k); },
    clear: () => map.clear(),
    _map: map
  };
}

export function makeLocalStorageSpy() {
  const spy = makeStorage();
  spy.accesses = 0;
  const origGet = spy.getItem;
  const origSet = spy.setItem;
  spy.getItem = (k) => { spy.accesses++; return origGet(k); };
  spy.setItem = (k, v) => { spy.accesses++; return origSet(k, v); };
  return spy;
}

export function makeFetch(routes) {
  const calls = [];
  const fn = (path, opts) => {
    calls.push({ path, opts });
    const route = routes[path];
    if (!route) {
      return Promise.resolve({ ok: false, status: 404, json: () => Promise.resolve({ error: "not found" }) });
    }
    const status = route.status || 200;
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      json: () => Promise.resolve(typeof route.body === "function" ? route.body(calls.length) : route.body)
    });
  };
  fn.calls = calls;
  return fn;
}

export function makeNavigator() {
  const nav = {
    calls: [],
    credentials: {
      create(opts) {
        nav.calls.push({ kind: "create", opts });
        return Promise.resolve(makeCredential("create"));
      },
      get(opts) {
        nav.calls.push({ kind: "get", opts });
        return Promise.resolve(makeCredential("get"));
      }
    }
  };
  return nav;
}

function makeCredential(kind) {
  const enc = new TextEncoder();
  const id = enc.encode("cred-id-1");
  const clientDataJSON = enc.encode("{\"type\":\"webauthn\"}");
  if (kind === "create") {
    return {
      id: "cred-id-1",
      rawId: id,
      response: {
        clientDataJSON,
        attestationObject: enc.encode("attest"),
        userHandle: enc.encode("user-1")
      }
    };
  }
  return {
    id: "cred-id-1",
    rawId: id,
    response: {
      clientDataJSON,
      authenticatorData: enc.encode("authdata"),
      signature: enc.encode("sig"),
      userHandle: enc.encode("user-1")
    }
  };
}

export function makeLocation(hash) {
  return { hash: hash || "", pathname: "/sign/", search: "" };
}

export function makeHistory() {
  const h = {
    calls: [],
    replaceState(state, title, url) { h.calls.push({ state, title, url }); }
  };
  return h;
}

export function makeEnv(opts) {
  opts = opts || {};
  const doc = makeDocument();
  const app = doc.createElement("div");
  app.id = "app";
  doc.body.appendChild(app);
  const sessionStorage = makeStorage();
  const localStorage = makeLocalStorageSpy();
  const fetch = makeFetch(opts.routes || {});
  const navigator = makeNavigator();
  const location = makeLocation(opts.hash);
  const history = makeHistory();
  return {
    doc,
    app,
    sessionStorage,
    localStorage,
    fetch,
    navigator,
    location,
    history,
    crypto: webcrypto,
    deps: {
      document: doc,
      location,
      history,
      sessionStorage,
      fetch,
      crypto: webcrypto,
      navigator
    }
  };
}

export function fire(el, type) {
  el.dispatchEvent({ type });
}
