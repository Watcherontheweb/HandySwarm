// page_signin_flag.test.mjs — G2-47b: the sign-in flag gate in page.js.
// With window.skeinSignInPath set, page.js must do nothing at all: no request,
// no rendering, no message. With it unset, page.js still boots as before.
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const page = require("../page.js");

function makeEl(tag) {
  return {
    tagName: tag,
    id: "",
    children: [],
    hidden: false,
    disabled: false,
    textContent: "",
    type: "",
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    addEventListener() {},
    ownerDocument: null
  };
}

function makeDeps(fetchCalls) {
  const doc = {
    body: makeEl("body"),
    getElementById() {
      return null;
    },
    createElement(tag) {
      return makeEl(tag);
    },
    addEventListener() {}
  };
  const store = new Map();
  return {
    document: doc,
    location: { hash: "", pathname: "/" },
    history: { replaceState() {} },
    sessionStorage: {
      getItem(key) {
        return store.has(key) ? store.get(key) : null;
      },
      setItem(key, value) {
        store.set(key, String(value));
      },
      removeItem(key) {
        store.delete(key);
      }
    },
    fetch(path) {
      fetchCalls.push(path);
      return Promise.resolve({
        ok: false,
        status: 403,
        json: () => Promise.resolve({})
      });
    },
    crypto: {
      getRandomValues(arr) {
        for (let i = 0; i < arr.length; i++) {
          arr[i] = i + 1;
        }
        return arr;
      }
    },
    navigator: {}
  };
}

test("TestG2Page_SignInFlagSetDoesNothing", () => {
  const calls = [];
  const deps = makeDeps(calls);
  globalThis.skeinSignInPath = "/signin/req-1";
  try {
    page.boot(deps);
    assert.equal(calls.length, 0, "no request may be made with the sign-in flag set");
    assert.equal(deps.document.body.children.length, 0, "nothing may be rendered with the sign-in flag set");
  } finally {
    delete globalThis.skeinSignInPath;
  }
});

test("TestG2Page_BootsWithoutSignInFlag", async () => {
  assert.equal(globalThis.skeinSignInPath, undefined);
  const calls = [];
  const deps = makeDeps(calls);
  deps.sessionStorage.setItem(page.CRED_KEY, "cred-1");
  page.boot(deps);
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(calls, ["/sign/request"], "page.js still requests with a stored credential");
  const status = deps.document.body.children.find((child) => child.id === "page-status");
  assert.ok(status, "page.js still renders its status element");
});
