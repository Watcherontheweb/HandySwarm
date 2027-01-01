// signin_return.test.mjs — tests for the popup half of passkey sign-in (G2-FX9), run with node. No browser.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import "../page_signin_return.js";

const r = globalThis.skeinSignInReturn;

function opener() {
  const sent = [];
  return { sent, closed: false, postMessage(msg, target) { sent.push({ msg, target }); } };
}

const good = (op) => ({ opener: op, guiOrigin: "https://gui.example.test", requestId: "req_1", nonce: "nonce_1", cert: "Y2VydA",
  certSessionKey: "KEY_a", fragmentKey: "KEY_a" });

test("TestG2FX9Popup_ReadFragment", () => {
  assert.deepEqual(r.readFragment("#nonce=n_1&key=K-2"), { nonce: "n_1", key: "K-2" });
  assert.deepEqual(r.readFragment("#key=K&nonce=n"), { nonce: "n", key: "K" });
  for (const bad of ["", "nonce=n&key=k", "#nonce=n", "#nonce=n&key=k&x=1", "#nonce=n&nonce=m", "#nonce=n&key=a b", "#nonce=&key=k", "#gui=x&key=k"]) {
    assert.equal(r.readFragment(bad), null, bad);
  }
});

test("TestG2FX9Popup_DeliverPostsToTheExactGUIOrigin", () => {
  const op = opener();
  assert.equal(r.deliver(good(op)), true);
  assert.equal(op.sent.length, 1);
  assert.equal(op.sent[0].target, "https://gui.example.test");
  assert.deepEqual(op.sent[0].msg, { t: "skein-signin", request_id: "req_1", nonce: "nonce_1", cert: "Y2VydA" });
});

test("TestG2FX9Popup_RefusesStarAndInexactOrigins", () => {
  for (const o of ["*", "null", "", "https://gui.example.test/", "https://gui.example.test/x", "javascript:alert(1)", "gui.example.test", undefined]) {
    const op = opener();
    assert.equal(r.deliver({ ...good(op), guiOrigin: o }), false, String(o));
    assert.equal(op.sent.length, 0);
  }
});

test("TestG2FX9Popup_NoOpenerOrAnotherKeyPostsNothing", () => {
  assert.equal(r.deliver({ ...good(null) }), false);
  const closed = opener(); closed.closed = true;
  assert.equal(r.deliver(good(closed)), false);
  const op = opener();
  assert.equal(r.deliver({ ...good(op), certSessionKey: "KEY_b" }), false);
  assert.equal(r.deliver({ ...good(op), cert: "not base64!" }), false);
  assert.equal(op.sent.length, 0);
});

test("TestG2FX9Popup_SourceHasNoForbiddenConstructs", () => {
  const src = readFileSync(new URL("../page_signin_return.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  for (const re of [/setTimeout/, /setInterval/, /document\.cookie/, /innerHTML/, /\beval\(/, /postMessage\([^)]*"\*"/, /location\.(assign|replace|href\s*=)/]) {
    assert.equal(re.test(src), false, String(re));
  }
});

test("TestG2FX12Popup_DeliverCancelPostsOnlyTheCancelToTheExactOrigin", () => {
  const op = opener();
  assert.equal(r.deliverCancel({ opener: op, guiOrigin: "https://gui.example.test", requestId: "req_1", nonce: "nonce_1" }), true);
  assert.deepEqual(op.sent, [{ msg: { t: "cancel", request_id: "req_1", nonce: "nonce_1" }, target: "https://gui.example.test" }]);
  for (const bad of [{ guiOrigin: "*" }, { guiOrigin: "https://gui.example.test/" }, { guiOrigin: undefined }, { requestId: "a b" }, { nonce: "" }, { opener: null }]) {
    const o2 = opener();
    assert.equal(r.deliverCancel({ opener: o2, guiOrigin: "https://gui.example.test", requestId: "req_1", nonce: "nonce_1", ...bad }), false, JSON.stringify(bad));
    assert.equal(o2.sent.length, 0);
  }
  const closed = opener(); closed.closed = true;
  assert.equal(r.deliverCancel({ opener: closed, guiOrigin: "https://gui.example.test", requestId: "req_1", nonce: "nonce_1" }), false);
});
