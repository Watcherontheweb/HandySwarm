// recover.test.mjs — tests for the sheet recovery registration page (page_recover.js), run with node against a fake
// DOM and a fake fetch. No browser and no network.
import test from "node:test";
import assert from "node:assert/strict";
import "../page_ceremony.js";
import "../page_recover.js";
import { makeEnv, fire } from "./harness.mjs";

const page = globalThis.skeinRecoverPage;
const TOKEN = "ab".repeat(32);
const CHAL = Buffer.from("challenge-bytes-32-long-xxxxxxxx");

async function flush() {
  for (let i = 0; i < 20; i++) { await new Promise((resolve) => setImmediate(resolve)); }
}

function setup(opts = {}) {
  const env = makeEnv({
    hash: opts.hash === undefined ? "#t=" + TOKEN : opts.hash,
    routes: {
      "/recover/sheet/register": opts.route || {
        body: (n) => (n === 1
          ? { challenge_type: "sheet-recover-register", challenge: CHAL.toString("base64url"), rp_id: "signer.example", user_id: Buffer.from("user-handle-16by").toString("base64url") }
          : { code: "ABCD-EFGH" })
      }
    }
  });
  env.location.pathname = opts.path || "/recover/sheet/register";
  return env;
}

function byId(env, id) { return env.doc.getElementById(id); }

function wake(env) {
  env.doc.dispatchEvent({ type: "focus" });
  env.doc.dispatchEvent({ type: "pointermove" });
}

test("TestG2RecoverPage_OnlyBootsOnItsPath", async () => {
  const env = setup({ path: "/sign/" });
  await page.boot(env.deps);
  assert.equal(byId(env, "recover-status"), null);
  assert.equal(env.fetch.calls.length, 0);
});

test("TestG2RecoverPage_TokenIsReadOnceAndClearedFromTheAddress", async () => {
  const env = setup();
  await page.boot(env.deps);
  assert.equal(env.history.calls.length, 1);
  assert.equal(env.history.calls[0].url, "/recover/sheet/register");
  assert.ok(!JSON.stringify(env.history.calls).includes(TOKEN));
  for (const [k, v] of env.sessionStorage._map) { assert.ok(!k.includes(TOKEN) && !v.includes(TOKEN)); }
  assert.equal(env.localStorage.accesses, 0);
});

test("TestG2RecoverPage_NoTokenNoCeremony", async () => {
  for (const hash of ["", "#t=short", "#nonce=" + TOKEN, "#t=" + TOKEN + "&x=1"]) {
    const env = setup({ hash });
    await page.boot(env.deps);
    assert.equal(byId(env, "recover-status").textContent, page.NO_TOKEN);
    assert.equal(byId(env, "recover-actions").hidden, true);
    assert.equal(env.fetch.calls.length, 0);
  }
});

test("TestG2RecoverPage_ButtonsWakeOnlyAfterFocusAndMovement", async () => {
  const env = setup();
  await page.boot(env.deps);
  fire(byId(env, "recover-personal"), "click");
  await flush();
  assert.equal(env.fetch.calls.length, 0, "a click before focus and movement must do nothing");
  assert.equal(byId(env, "recover-personal").disabled, true);
  wake(env);
  assert.equal(byId(env, "recover-personal").disabled, false);
  assert.equal(byId(env, "recover-shared").disabled, false);
});

test("TestG2RecoverPage_RegistersWithTheNodeChallengeAndShowsTheCode", async () => {
  const env = setup();
  await page.boot(env.deps);
  wake(env);
  fire(byId(env, "recover-personal"), "click");
  await flush();
  assert.equal(env.fetch.calls.length, 2);
  const tab = env.sessionStorage.getItem(page.TAB_KEY);
  const first = JSON.parse(env.fetch.calls[0].opts.body);
  assert.deepEqual(first, { phase: "challenge", token: TOKEN, tab_session_id: tab });
  assert.equal(env.fetch.calls[0].path, "/recover/sheet/register");
  assert.equal(env.fetch.calls[0].opts.cache, "no-store");
  assert.equal(env.navigator.calls.length, 1);
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(env.navigator.calls[0].kind, "create");
  assert.deepEqual(Buffer.from(pk.challenge), CHAL);
  assert.equal(pk.rp.id, "signer.example");
  assert.equal(pk.userVerification, "required");
  assert.equal(pk.attestation, "none");
  const second = JSON.parse(env.fetch.calls[1].opts.body);
  assert.equal(second.phase, "register");
  assert.equal(second.device_tag, "personal");
  assert.equal(second.token, TOKEN);
  assert.equal(second.tab_session_id, tab);
  assert.equal(Buffer.from(second.client_data_json, "base64url").toString(), "{\"type\":\"webauthn\"}");
  assert.equal(Buffer.from(second.attestation_object, "base64url").toString(), "attest");
  assert.equal(byId(env, "recover-code").textContent, "ABCD-EFGH");
  assert.equal(byId(env, "recover-code").hidden, false);
  // The token never went into a URL.
  for (const c of env.fetch.calls) { assert.ok(!c.path.includes(TOKEN)); }
  // A second click does nothing: the ceremony is over.
  fire(byId(env, "recover-shared"), "click");
  await flush();
  assert.equal(env.fetch.calls.length, 2);
});

test("TestG2RecoverPage_RefusedChallengeEndsWithoutACeremony", async () => {
  const env = setup({ route: { status: 403, body: { error: "refused" } } });
  await page.boot(env.deps);
  wake(env);
  fire(byId(env, "recover-shared"), "click");
  await flush();
  assert.equal(env.navigator.calls.length, 0);
  assert.equal(byId(env, "recover-status").textContent, page.REFUSED);
  assert.equal(byId(env, "recover-actions").hidden, true);
});

test("TestG2RecoverPage_WrongChallengeTypeIsRefused", async () => {
  const env = setup({ route: { body: { challenge_type: "register", challenge: CHAL.toString("base64url"), rp_id: "signer.example", user_id: "AAAA" } } });
  await page.boot(env.deps);
  wake(env);
  fire(byId(env, "recover-personal"), "click");
  await flush();
  assert.equal(env.navigator.calls.length, 0);
  assert.equal(byId(env, "recover-status").textContent, page.REFUSED);
});

// G2-62: in a real browser "focus" does not bubble and is not fired on document, so a bubble-phase listener never
// hears it. These fake documents behave that way.
function browserLikeFocus(env, hasFocus) {
  const orig = env.doc.addEventListener.bind(env.doc);
  env.doc.addEventListener = (type, fn, capture) => { if (type === "focus" && capture !== true) { return; } orig(type, fn); };
  env.doc.hasFocus = () => hasFocus;
}

test("TestG2RecoverPage_CapturePhaseFocusWakesTheButtons", async () => {
  const env = setup();
  browserLikeFocus(env, false);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "focus" });
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-personal").disabled, false);
});

test("TestG2RecoverPage_DocumentAlreadyFocusedAtBootNeedsOnlyMovement", async () => {
  const env = setup();
  browserLikeFocus(env, true);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-personal").disabled, false);
});

test("TestG2RecoverPage_MovementWithoutFocusKeepsTheButtonsAsleep", async () => {
  const env = setup();
  browserLikeFocus(env, false);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-personal").disabled, true);
});
