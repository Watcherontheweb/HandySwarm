// unlock.test.mjs — tests for the signing page's idle-unlock ceremony (G2-50), run with node. No browser.
// The Go test passes a preimage and challenge computed by internal/node/session so both sides agree on the bytes.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import "../page_signin_return.js";
import "../page_decode.js";
import "../page_unlock.js";
import { makeEnv, fire } from "./harness.mjs";

const u = globalThis.skeinUnlockPage;
// G3-FX13b: the Go test passes the vectors in the environment; a plain
// node --test run reads the checked-in copy (vectors.json, kept in sync by
// TestG3FX13b_PagetestVectorsInSync).
const FILEV = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));
const PRE = process.env.SKEIN_UNLOCK_VECTOR || FILEV.SKEIN_UNLOCK_VECTOR;
const CHAL = process.env.SKEIN_UNLOCK_CHALLENGE || FILEV.SKEIN_UNLOCK_CHALLENGE;
const GUI = "https://gui.example.test";

function opener() {
  const sent = [];
  return { sent, closed: false, postMessage(msg, target) { sent.push({ msg, target }); } };
}

function view(over) {
  return { kind: "unlock", request_id: "req_1", principal: "owner-1", gui_origin: GUI, challenge_type: "session-unlock",
    preimage: PRE, challenge: CHAL, ...over };
}

function setup(opts) {
  opts = opts || {};
  const env = makeEnv({ hash: opts.hash === undefined ? "#nonce=nonce_1" : opts.hash, routes: {
    "/signin/unlock/view": { status: opts.viewStatus || 200, body: opts.view || view() },
    "/signin/unlock/submit": { status: opts.submitStatus || 200, body: opts.submitStatus ? { error: "refused" } : { done: true } },
    "/signin/unlock/cancel": { body: {} }
  } });
  env.location.pathname = "/signin/unlock/req_1";
  env.op = opts.opener === undefined ? opener() : opts.opener;
  env.closed = 0;
  Object.assign(env.deps, { opener: env.op, isTop: opts.isTop === undefined ? true : opts.isTop, close: () => { env.closed++; env.wasClosed = true; }, isClosed: () => !!env.wasClosed });
  return env;
}

const status = (env) => env.doc.getElementById("unlock-status").textContent;
const btn = (env, id) => env.doc.getElementById(id);
function arm(env) { fire(env.doc, "focus"); fire(env.doc, "pointermove"); }
const settle = () => new Promise((r) => setImmediate(r));

test("TestG2IdleLock_PageHasTheVectors", () => {
  assert.ok(PRE.length > 0 && CHAL.length > 0, "run through go test");
  const p = u.decodePreimage(new Uint8Array(Buffer.from(PRE, "base64url")));
  assert.equal(p.requestId, "req_1");
  assert.equal(p.nonce, "nonce_1");
  assert.equal(p.principal, "owner-1");
  assert.equal(p.clientNode, "client-node-1");
});

test("TestG2IdleLock_PageUnlocksAfterADeliberateClick", async () => {
  const env = setup();
  await u.boot(env.deps);
  assert.deepEqual(env.history.calls.map((c) => c.url), ["/signin/unlock/req_1"]);
  assert.match(env.doc.getElementById("unlock-summary").textContent, /owner-1/);
  assert.equal(btn(env, "unlock-approve").disabled, true, "nothing armed before focus and movement");
  fire(btn(env, "unlock-approve"), "click");
  assert.equal(env.navigator.calls.length, 0);
  arm(env);
  assert.equal(btn(env, "unlock-approve").disabled, false);
  fire(btn(env, "unlock-approve"), "click");
  await settle(); await settle(); await settle();
  assert.equal(env.navigator.calls.length, 1);
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(pk.userVerification, "required");
  assert.equal(Buffer.from(pk.challenge).toString("base64url"), CHAL);
  const submit = env.fetch.calls.find((c) => c.path === "/signin/unlock/submit");
  const body = JSON.parse(submit.opts.body);
  assert.equal(body.request_id, "req_1");
  assert.equal(body.nonce, "nonce_1");
  const a = JSON.parse(Buffer.from(body.assertion, "base64url").toString());
  assert.equal(a.type, "session-unlock");
  assert.equal(a.result.credId, Buffer.from("cred-id-1").toString("base64url"));
  assert.deepEqual(env.op.sent, [{ msg: { t: "skein-unlock", request_id: "req_1", nonce: "nonce_1" }, target: GUI }]);
  assert.equal(status(env), u.DONE);
  assert.equal(env.closed, 1);
  assert.equal(env.doc.cookieAccesses(), 0);
  assert.equal(env.localStorage.accesses, 0);
});

test("TestG2IdleLock_PageRefusesAMismatchedView", async () => {
  for (const over of [{ challenge: Buffer.from("x".repeat(32)).toString("base64url") }, { request_id: "req_2" }, { principal: "someone-else" },
    { kind: "signin" }, { challenge_type: "signin" }, { preimage: "%%" }]) {
    const env = setup({ view: view(over) });
    await u.boot(env.deps);
    assert.equal(status(env), u.UNREADABLE, JSON.stringify(over));
    arm(env);
    assert.equal(btn(env, "unlock-approve").disabled, true);
  }
  for (const o of ["*", GUI + "/", "http://gui.example.test/x", ""]) {
    const env = setup({ view: view({ gui_origin: o }) });
    await u.boot(env.deps);
    assert.equal(status(env), u.NO_RETURN, o);
  }
});

test("TestG2IdleLock_PageNeedsAnOpenerAndANonce", async () => {
  let env = setup({ opener: null });
  await u.boot(env.deps);
  assert.equal(status(env), u.NO_OPENER);
  env = setup({ isTop: false });
  await u.boot(env.deps);
  assert.equal(status(env), u.NO_OPENER);
  env = setup({ hash: "" });
  await u.boot(env.deps);
  assert.equal(status(env), u.NOTHING);
  assert.equal(env.fetch.calls.length, 0);
  env = setup({ viewStatus: 403 });
  await u.boot(env.deps);
  assert.equal(status(env), u.REFUSED);
});

test("TestG2IdleLock_PageRefusedSubmitPostsNothing", async () => {
  const env = setup({ submitStatus: 403 });
  await u.boot(env.deps);
  arm(env);
  fire(btn(env, "unlock-approve"), "click");
  await settle(); await settle(); await settle();
  assert.equal(status(env), u.REFUSED);
  assert.equal(env.op.sent.length, 0);
});

test("TestG2IdleLock_PageCancelTellsTheNodeAndTheOpener", async () => {
  const env = setup();
  await u.boot(env.deps);
  arm(env);
  fire(btn(env, "unlock-cancel"), "click");
  await settle(); await settle(); await settle();
  assert.ok(env.fetch.calls.some((c) => c.path === "/signin/unlock/cancel"));
  assert.deepEqual(env.op.sent, [{ msg: { t: "cancel", request_id: "req_1", nonce: "nonce_1" }, target: GUI }]);
  assert.equal(status(env), u.CANCELLED);
  assert.equal(env.navigator.calls.length, 0);
});

test("TestG2IdleLock_PageEnterDoesNothing", async () => {
  const env = setup();
  await u.boot(env.deps);
  const ev = { type: "keydown", key: "Enter" };
  env.doc.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  assert.equal(env.navigator.calls.length, 0);
});

// G2-50b: idle-limit changes. The drafts are built by Go (entry, hash, entry-sign challenge) so both sides agree.
const LV = JSON.parse(process.env.SKEIN_LIMIT_VECTOR || FILEV.SKEIN_LIMIT_VECTOR);

function limitView(over) {
  return { kind: "idle-limit", request_id: "req_1", principal: "owner-1", gui_origin: GUI, challenge_type: "entry-sign",
    limit_ms: 3600000, never: false, drafts: LV.drafts, ...over };
}

function reEntry(draft, edit) {
  const e = JSON.parse(Buffer.from(draft.entry, "base64url").toString());
  edit(e);
  return { ...draft, entry: Buffer.from(globalThis.skeinPageDecode.encodeCanonical(e)).toString("base64url") };
}

test("TestG2IdleLock50b_PageHasTheLimitVectors", () => {
  assert.ok(Array.isArray(LV.drafts) && LV.drafts.length === 2 && LV.never.length === 1, "run through go test");
});

test("TestG2IdleLock50b_PageConfirmsALimitChangeWithTheChosenPasskey", async () => {
  const env = setup({ view: limitView() });
  await u.boot(env.deps);
  await settle(); await settle();
  const summary = env.doc.getElementById("unlock-summary").textContent;
  assert.match(summary, /owner-1/);
  assert.match(summary, /60 minutes/);
  assert.equal(btn(env, "unlock-approve").disabled, true, "nothing armed before focus and movement");
  assert.match(btn(env, "unlock-approve-1").textContent, /Laptop B/);
  arm(env);
  assert.equal(btn(env, "unlock-approve-1").disabled, false);
  fire(btn(env, "unlock-approve-1"), "click");
  await settle(); await settle(); await settle();
  assert.equal(env.navigator.calls.length, 1);
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(pk.userVerification, "required");
  assert.equal(Buffer.from(pk.challenge).toString("base64url"), LV.drafts[1].challenge);
  assert.equal(pk.allowCredentials.length, 1);
  assert.equal(Buffer.from(pk.allowCredentials[0].id).toString("base64url"), LV.drafts[1].credential);
  const body = JSON.parse(env.fetch.calls.find((c) => c.path === "/signin/unlock/submit").opts.body);
  assert.equal(body.credential, LV.drafts[1].credential);
  assert.equal(body.request_id, "req_1");
  assert.equal(body.nonce, "nonce_1");
  assert.equal(JSON.parse(Buffer.from(body.assertion, "base64url").toString()).type, "entry-sign");
  assert.deepEqual(env.op.sent, [{ msg: { t: "skein-idle-limit", request_id: "req_1", nonce: "nonce_1" }, target: GUI }]);
  assert.equal(status(env), u.LIMIT_DONE);
  assert.equal(env.closed, 1);
  assert.equal(env.doc.cookieAccesses(), 0);
  assert.equal(env.localStorage.accesses, 0);
});

test("TestG2IdleLock50b_PageShowsNever", async () => {
  const env = setup({ view: limitView({ limit_ms: 0, never: true, drafts: LV.never }) });
  await u.boot(env.deps);
  await settle(); await settle();
  assert.match(env.doc.getElementById("unlock-summary").textContent, /Never lock/);
  assert.equal(btn(env, "unlock-approve-1"), null);
  arm(env);
  fire(btn(env, "unlock-approve"), "click");
  await settle(); await settle(); await settle();
  assert.equal(Buffer.from(env.navigator.calls[0].opts.publicKey.challenge).toString("base64url"), LV.never[0].challenge);
});

test("TestG2IdleLock50b_PageRefusesADraftThatIsNotTheChange", async () => {
  const d0 = LV.drafts[0];
  const cases = [
    { limit_ms: 7200000 },
    { principal: "someone-else" },
    { never: true },
    { never: true, limit_ms: 0 },
    { challenge_type: "session-unlock" },
    { request_id: "req_2" },
    { drafts: [] },
    { drafts: [{ ...d0, hash: "0".repeat(64) }] },
    { drafts: [{ ...d0, challenge: LV.drafts[1].challenge }] },
    { drafts: [{ ...d0, credential: LV.drafts[1].credential }] },
    { drafts: [reEntry(d0, (e) => { e.body.limit_ms = 7200000; })] },
    { drafts: [reEntry(d0, (e) => { e.kind = "credential.add"; })] },
    { drafts: [reEntry(d0, (e) => { e.signer = { kind: "node", id: "aa" }; })] },
    { drafts: [{ ...d0, entry: "%%" }] }
  ];
  for (const over of cases) {
    const env = setup({ view: limitView(over) });
    await u.boot(env.deps);
    await settle(); await settle();
    assert.equal(status(env), u.UNREADABLE, JSON.stringify(over).slice(0, 120));
    arm(env);
    assert.equal(btn(env, "unlock-approve").disabled, true);
    assert.equal(env.navigator.calls.length, 0);
  }
});

test("TestG2IdleLock50b_PageRefusedLimitSubmitPostsNothing", async () => {
  const env = setup({ view: limitView(), submitStatus: 403 });
  await u.boot(env.deps);
  await settle(); await settle();
  arm(env);
  fire(btn(env, "unlock-approve"), "click");
  await settle(); await settle(); await settle();
  assert.equal(status(env), u.REFUSED);
  assert.equal(env.op.sent.length, 0);
  assert.equal(btn(env, "unlock-approve-1").disabled, true);
});

test("TestG2IdleLock_PageSourceHasNoForbiddenConstructs", () => {
  const src = readFileSync(new URL("../page_unlock.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  for (const re of [/setTimeout/, /setInterval/, /document\.cookie/, /innerHTML/, /\beval\(/, /postMessage\([^)]*"\*"/, /location\.(assign|replace|href\s*=)/, /localStorage|sessionStorage/]) {
    assert.equal(re.test(src), false, String(re));
  }
});

test("TestUnlockPage_CancelClosesTheWindow", async () => {
  const env = setup();
  await u.boot(env.deps); await settle();
  arm(env);
  fire(btn(env, "unlock-cancel"), "click"); await settle();
  assert.equal(env.closed, 1);
});

test("TestUnlockPage_CancelSaysCloseThisTabWhenTheBrowserKeepsItOpen", async () => {
  const env = setup();
  env.deps.close = () => { env.closed++; };
  env.deps.isClosed = () => false;
  await u.boot(env.deps); await settle();
  arm(env);
  fire(btn(env, "unlock-cancel"), "click"); await settle();
  assert.equal(env.closed, 1);
  assert.match(status(env), /You can close this tab\./);
});

test("TestG2IdleLock_KeyboardAndTouchEnableUnlockButEnterDoesNot", async () => {
  for (const ev of [{ type: "keydown", key: "Tab" }, { type: "touchstart" }, { type: "pointerdown" }]) {
    const env = setup();
    await u.boot(env.deps);
    const ok = btn(env, "unlock-approve");
    assert.equal(ok.disabled, true);
    fire(env.doc, "focus");
    assert.equal(ok.disabled, true);
    env.doc.dispatchEvent({ type: "keydown", key: "Enter" });
    assert.equal(ok.disabled, true, "Enter alone must not enable unlock");
    env.doc.dispatchEvent(ev);
    assert.equal(ok.disabled, false, ev.type + " must enable unlock for non-mouse users");
  }
});

test("local-only unlock accepts http://localhost only for this page's own origin", async () => {
  const env = setup({ view: view({ gui_origin: "http://localhost:46981" }) });
  env.location.protocol = "http:";
  env.location.origin = "http://localhost:46981";
  await u.boot(env.deps);
  assert.equal(btn(env, "unlock-approve").hidden, false);
  assert.match(status(env), /unlock/i);
});

test("unlock refuses a different loopback port, non-loopback http, and http on an https page", async () => {
  for (const c of [
    { origin: "http://localhost:46981", gui: "http://localhost:9999", protocol: "http:" },
    { origin: "http://localhost:46981", gui: "http://evil.example:46981", protocol: "http:" },
    { origin: "https://handyswarm.local", gui: "http://localhost:46981", protocol: "https:" },
  ]) {
    const env = setup({ view: view({ gui_origin: c.gui }) });
    env.location.protocol = c.protocol;
    env.location.origin = c.origin;
    await u.boot(env.deps);
    assert.match(status(env), /cannot return|cannot be shown|disabled/i, c.gui + " on " + c.origin);
  }
});
