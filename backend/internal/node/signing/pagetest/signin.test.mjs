// signin.test.mjs — tests for the signing page's session-cert ceremony (G2-46) and the /signin/ guard, run with node
// against a fake DOM and a fake fetch. No browser and no network.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import "../page_ceremony.js";
import "../page_signin_return.js";
import "../page_signin.js";
import { makeEnv, fire } from "./harness.mjs";

const page = globalThis.skeinSignInPage;
const GUI = "https://gui.example.test";
const KEY = Buffer.from("session-public-key-32-bytes-long").toString("base64url");

async function flush() {
  for (let i = 0; i < 20; i++) { await new Promise((resolve) => setImmediate(resolve)); }
}

function u64(n) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; }
function lp(s) { const b = Buffer.isBuffer(s) ? s : Buffer.from(s, "utf8"); return Buffer.concat([u64(b.length), b]); }

// certBytes mirrors session.CertPreimage: prefix, seven length-prefixed fields, issued_at, fold position, sorted scope.
function certBytes(o = {}) {
  const c = Object.assign({ id: "sess-1", pub: Buffer.from("session-public-key-32-bytes-long"), principal: "owner-1", node: "node-a",
    client: "client-node-1", tier: "shared", personalTo: "", issued: 1700000000000, fold: 42, scope: ["chat.turn", "content.read"] }, o);
  return Buffer.concat([Buffer.from("skein-session-cert-v1\0"), lp(c.id), lp(c.pub), lp(c.principal), lp(c.node), lp(c.client), lp(c.tier),
    lp(c.personalTo), u64(c.issued), u64(c.fold), ...c.scope.map(lp)]);
}

function challengeOf(type, payload) {
  return createHash("sha256").update(Buffer.concat([Buffer.from("skein-chal-v1:" + type), Buffer.from([0]), payload])).digest();
}

function opener() {
  const sent = [];
  return { sent, closed: false, postMessage(msg, target) { sent.push({ msg, target }); } };
}

function requestBody(cert = certBytes(), o = {}) {
  return Object.assign({ kind: "signin", request_id: "req_1", gui_origin: GUI, tier: "shared", cert: cert.toString("base64url"), challenge_type: "session-cert",
    challenge: challengeOf("session-cert", cert).toString("base64url"), summary: [{ label: "Device", value: "shared" }] }, o);
}

function setup(opts = {}) {
  const env = makeEnv({
    hash: opts.hash === undefined ? "#nonce=nonce_1&key=" + KEY : opts.hash,
    routes: Object.assign({
      "/signin/exchange": { body: { credential: "cred_1", kind: "signin" } },
      "/signin/request": { body: requestBody(opts.cert, opts.gui === undefined ? {} : { gui_origin: opts.gui }) },
      "/signin/submit": { body: { done: true } },
      "/signin/cancel": { body: {} }
    }, opts.routes || {})
  });
  env.location.pathname = opts.path || "/signin/req_1";
  env.opener = opts.opener === undefined ? opener() : opts.opener;
  env.closed = 0;
  Object.assign(env.deps, { opener: env.opener, isTop: opts.isTop === undefined ? true : opts.isTop, close: () => { env.closed++; env.wasClosed = true; }, isClosed: () => !!env.wasClosed });
  return env;
}

function paths(env) { return env.fetch.calls.map((c) => c.path); }
function bodyOf(env, path) { const c = env.fetch.calls.find((x) => x.path === path); return c && JSON.parse(c.opts.body); }
function byId(env, id) { return env.doc.getElementById(id); }
// The display-only request may go solely to the GUI origin; all other messages are sign-in results.
function results(env) {
  const display = env.opener.sent.filter((x) => x.msg && x.msg.t === "skein-display-request");
  assert.deepEqual(display, [{ msg: { t: "skein-display-request" }, target: GUI }]);
  return env.opener.sent.filter((x) => !x.msg || x.msg.t !== "skein-display-request");
}
function arm(env) {
  fire(env.doc, "focus");
  fire(env.doc, "pointermove");
}

test("TestG2SignInPage_FragmentReadOnceAndRemoved", async () => {
  const env = setup();
  await page.boot(env.deps);
  await flush();
  assert.deepEqual(env.history.calls, [{ state: null, title: "", url: "/signin/req_1" }]);
  assert.deepEqual(bodyOf(env, "/signin/exchange"), { nonce: "nonce_1", tab: env.sessionStorage.getItem(page.TAB_KEY) });
  assert.deepEqual(paths(env), ["/signin/exchange", "/signin/request"]);
  assert.equal(env.localStorage.accesses, 0);
  assert.equal(env.doc.cookieAccesses(), 0);
});

test("TestG2SignInPage_TabIsRandomAndTabScoped", async () => {
  const a = setup(); const b = setup();
  await page.boot(a.deps); await page.boot(b.deps); await flush();
  const ta = a.sessionStorage.getItem(page.TAB_KEY); const tb = b.sessionStorage.getItem(page.TAB_KEY);
  assert.match(ta, /^[0-9a-f]{32}$/);
  assert.notEqual(ta, tb);
  assert.equal(a.localStorage.accesses, 0);
});

test("TestG2SignInPage_ReloadPostsTheStoredCredential", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  const again = setup({ hash: "" });
  again.sessionStorage._map = env.sessionStorage._map;
  for (const k of ["getItem", "setItem", "removeItem"]) { again.deps.sessionStorage[k] = env.sessionStorage[k]; }
  await page.boot(again.deps); await flush();
  assert.deepEqual(paths(again), ["/signin/request"]);
  assert.deepEqual(bodyOf(again, "/signin/request"), { credential: "cred_1", tab: env.sessionStorage.getItem(page.TAB_KEY) });
});

test("TestG2SignInPage_NothingToSign", async () => {
  const env = setup({ hash: "" });
  await page.boot(env.deps); await flush();
  assert.deepEqual(paths(env), []);
  assert.equal(byId(env, "signin-status").textContent, "There is no sign-in request in this window. Close it and start from HandySwarm.");
});

test("TestG2SignInPage_URLParametersAndForeignFragmentsAreIgnored", async () => {
  const env = setup({ hash: "#nonce=n_1&gui=https://evil.example" });
  env.location.search = "?gui=https://evil.example&nonce=x";
  await page.boot(env.deps); await flush();
  assert.deepEqual(paths(env), []);
  assert.equal(byId(env, "signin-status").textContent, "There is no sign-in request in this window. Close it and start from HandySwarm.");
  assert.equal(env.history.calls.length, 1, "the fragment is still cleared");
});

test("TestG2SignInPage_NoOpenerShowsTheMessageAndStartsNoCeremony", async () => {
  for (const o of [{ opener: null }, { isTop: false }]) {
    const env = setup(o);
    await page.boot(env.deps); await flush();
    assert.deepEqual(paths(env), []);
    assert.equal(byId(env, "signin-status").textContent, "Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.");
    assert.equal(env.navigator.calls.length, 0);
  }
});

test("TestG2SignInPage_MissingOrInvalidGUIOriginDisablesPosting", async () => {
  for (const gui of [null, "", "*", "http://gui.example.test", "https://gui.example.test/", "null"]) {
    const env = setup({ gui });
    await page.boot(env.deps); await flush();
    assert.deepEqual(paths(env), ["/signin/exchange", "/signin/request"], String(gui));
    arm(env);
    assert.equal(byId(env, "signin-approve").disabled, true, String(gui));
    assert.equal(env.navigator.calls.length, 0);
    assert.equal(env.opener.sent.length, 0);
    assert.equal(byId(env, "signin-status").textContent, "This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.");
  }
});

test("TestG2SignInPage_GUIOriginComesOnlyFromTheNodeAnswer", async () => {
  const env = setup({ hash: "#nonce=nonce_1&key=" + KEY });
  env.location.search = "?gui_origin=https://evil.example.test";
  env.app.setAttribute("data-gui-origin", "https://evil.example.test");
  env.opener.origin = "https://evil.example.test";
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-approve"), "click"); await flush();
  assert.equal(results(env).length, 1);
  assert.equal(results(env)[0].target, GUI);
});

test("TestG2SignInPage_FragmentVariantsAreRefusedWithNoRequest", async () => {
  for (const hash of ["#nonce=nonce_1", "#nonce=nonce_1&key=" + KEY + "&x=1", "#nonce=a&nonce=b", "#nonce=n_1&key=a+b", "#key=" + KEY]) {
    const env = setup({ hash });
    await page.boot(env.deps); await flush();
    assert.deepEqual(paths(env), [], hash);
    assert.equal(byId(env, "signin-status").textContent, "There is no sign-in request in this window. Close it and start from HandySwarm.", hash);
  }
});

test("TestG2SignInPage_TierMismatchRefusesSigning", async () => {
  const env = setup({ routes: { "/signin/request": { body: requestBody(certBytes(), { tier: "personal" }) } } });
  await page.boot(env.deps); await flush();
  arm(env);
  assert.equal(byId(env, "signin-approve").disabled, true);
});

test("TestG2SignInPage_SummaryUsesTextNodes", async () => {
  const env = setup({ cert: certBytes({ principal: "<img src=x onerror=alert(1)>" }) });
  await page.boot(env.deps); await flush();
  const text = byId(env, "signin-summary").textContent + byId(env, "signin-security").textContent;
  for (const want of ["<img src=x onerror=alert(1)>", "Device type", "node-a", "client-node-1", "Shared computer", new Date(1700000000000).toLocaleString("en", { dateStyle: "medium", timeStyle: "short" }), "chat.turn, content.read"]) {
    assert.ok(text.includes(want), want);
  }
  const fp = createHash("sha256").update(Buffer.from("session-public-key-32-bytes-long")).digest("hex").slice(0, 16);
  assert.ok(text.includes(fp), "fingerprint");
  assert.equal(byId(env, "signin-actions").hidden, false);
});

test("TestG2SignInPage_StrictDecodeRefusals", () => {
  const good = certBytes();
  assert.equal(page.decodeCert(new Uint8Array(good)).principal, "owner-1");
  const bad = {
    prefix: Buffer.concat([Buffer.from("skein-session-cert-v2\0"), good.subarray(22)]),
    truncated: good.subarray(0, good.length - 3),
    trailing: Buffer.concat([good, Buffer.from([0, 0, 0])]),
    duplicateScope: certBytes({ scope: ["chat.turn", "chat.turn"] }),
    unsortedScope: certBytes({ scope: ["content.read", "chat.turn"] }),
    hugeLength: Buffer.concat([Buffer.from("skein-session-cert-v1\0"), u64(2 ** 40)]),
    notUTF8: certBytes({ principal: Buffer.from([0xff, 0xfe]) })
  };
  for (const [name, b] of Object.entries(bad)) {
    assert.throws(() => page.decodeCert(new Uint8Array(b)), name);
  }
});

test("TestG2SignInPage_RefusesToOfferSigning", async () => {
  const cases = {
    noKey: { cert: certBytes({ pub: Buffer.alloc(0) }) },
    noClient: { cert: certBytes({ client: "" }) },
    anotherKey: { cert: certBytes({ pub: Buffer.from("another-key") }) },
    wrongChallenge: { routes: { "/signin/request": { body: requestBody(certBytes(), { challenge: challengeOf("entry-sign", certBytes()).toString("base64url") }) } } },
    wrongType: { routes: { "/signin/request": { body: requestBody(certBytes(), { challenge_type: "entry-sign" }) } } },
    badB64: { routes: { "/signin/request": { body: requestBody(certBytes(), { cert: "a+b/" }) } } }
  };
  for (const [name, o] of Object.entries(cases)) {
    const env = setup(o);
    await page.boot(env.deps); await flush();
    arm(env);
    assert.equal(byId(env, "signin-actions").hidden, true, name);
    assert.equal(byId(env, "signin-approve").disabled, true, name);
    fire(byId(env, "signin-approve"), "click"); await flush();
    assert.equal(env.navigator.calls.length, 0, name);
  }
});

test("TestG2SignInPage_ButtonsDisabledUntilFocusAndPointer", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  const ok = byId(env, "signin-approve"); const no = byId(env, "signin-cancel");
  assert.equal(ok.disabled, true); assert.equal(no.disabled, true);
  fire(ok, "click"); await flush();
  assert.equal(env.navigator.calls.length, 0);
  fire(env.doc, "focus");
  assert.equal(ok.disabled, true);
  fire(env.doc, "touchmove");
  assert.equal(ok.disabled, false); assert.equal(no.disabled, false);
});

test("TestG2SignInPage_NoOptionPreselectedAndEnterDoesNothing", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  arm(env);
  for (const id of ["signin-approve", "signin-cancel"]) { assert.equal(byId(env, id).getAttribute("autofocus"), null); }
  const ev = { type: "keydown", key: "Enter" };
  env.doc.dispatchEvent(ev);
  assert.equal(ev.defaultPrevented, true);
  await flush();
  assert.equal(env.navigator.calls.length, 0);
  assert.deepEqual(paths(env), ["/signin/exchange", "/signin/request"]);
});

test("TestG2SignInPage_CeremonySubmitsAndReturnsTheCertificate", async () => {
  const cert = certBytes();
  const env = setup();
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-approve"), "click"); await flush();
  assert.equal(env.navigator.calls.length, 1);
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(env.navigator.calls[0].kind, "get");
  assert.equal(pk.userVerification, "required");
  assert.deepEqual(Buffer.from(pk.challenge), challengeOf("session-cert", cert));
  const sub = bodyOf(env, "/signin/submit");
  assert.deepEqual(Object.keys(sub).sort(), ["assertion", "cert", "credential", "tab"]);
  assert.equal(sub.cert, cert.toString("base64url"));
  assert.equal(sub.credential, "cred_1");
  const assertion = JSON.parse(Buffer.from(sub.assertion, "base64url").toString());
  assert.equal(assertion.type, "session-cert");
  assert.equal(assertion.result.signature, Buffer.from("sig").toString("base64url"));
  assert.deepEqual(results(env), [{ msg: { t: "skein-signin", request_id: "req_1", nonce: "nonce_1", cert: cert.toString("base64url") }, target: GUI }]);
  assert.equal(byId(env, "signin-status").textContent, page.DONE);
  assert.equal(env.closed, 1);
  assert.equal(env.sessionStorage.getItem(page.CRED_KEY), null);
  for (const c of env.fetch.calls) {
    assert.equal(c.opts.cache, "no-store");
    assert.ok(!c.path.includes("?") && !c.path.includes("#"));
  }
  assert.ok(!JSON.stringify(env.opener.sent).includes("cred_1"), "no page credential in the message");
  assert.ok(!JSON.stringify(env.opener.sent).includes(sub.assertion), "no assertion in the message");
  assert.ok(!byId(env, "signin-status").textContent.includes("http"), "no link");
});

test("TestG2SignInPage_RefusedSubmitIsNotDone", async () => {
  const env = setup({ routes: { "/signin/submit": { status: 403, body: { error: "refused" } } } });
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-approve"), "click"); await flush();
  assert.equal(results(env).length, 0);
  assert.equal(env.closed, 1);
  assert.notEqual(byId(env, "signin-status").textContent, page.DONE);
});

test("TestG2SignInPage_CancelPostsCancelAndTellsTheOpener", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-cancel"), "click"); await flush();
  assert.deepEqual(bodyOf(env, "/signin/cancel"), { credential: "cred_1", tab: env.sessionStorage.getItem(page.TAB_KEY) });
  assert.equal(env.navigator.calls.length, 0);
  assert.deepEqual(results(env), [{ msg: { t: "cancel", request_id: "req_1", nonce: "nonce_1" }, target: GUI }]);
  assert.equal(byId(env, "signin-status").textContent, "Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.");
  assert.equal(env.sessionStorage.getItem(page.CRED_KEY), null);
});

test("TestG2SignInPage_UndeliverableResultSaysSoAndDoesNotCancel", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  arm(env);
  env.opener.closed = true;
  fire(byId(env, "signin-approve"), "click"); await flush();
  assert.equal(results(env).length, 0);
  assert.equal(byId(env, "signin-status").textContent, "Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.");
  assert.ok(!paths(env).includes("/signin/cancel"));
  assert.equal(env.closed, 0);
});

test("TestG2SignInPage_DoesNothingOffSignInPaths", async () => {
  for (const p of ["/sign/req_1", "/", "/signin", "/signinx/1", "/register/x"]) {
    const env = setup({ path: p });
    await page.boot(env.deps); await flush();
    assert.deepEqual(paths(env), [], p);
    assert.equal(env.history.calls.length, 0, p);
    assert.equal(env.app.children.length, 0, p);
  }
});

// G3-FX13b: the Go test passes the vector; a plain node --test run reads the
// checked-in copy (vectors.json, kept in sync by TestG3FX13b_PagetestVectorsInSync).
test("TestG2SignInPage_DecodesTheGoCertificate", () => {
  const v = process.env.SKEIN_CERT_VECTOR || JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")).SKEIN_CERT_VECTOR;
  assert.ok(v, "run through go test: SKIN_CERT_VECTOR missing".replace("SKIN", "SKEIN"));
  const c = page.decodeCert(new Uint8Array(Buffer.from(v, "base64url")));
  assert.equal(c.sessionId, "sess-1");
  assert.equal(c.principal, "owner-1");
  assert.equal(Buffer.from(c.sessionPub).toString(), "session-public-key-32-bytes-long");
  assert.equal(c.clientNode, "client-node-1");
  assert.equal(c.deviceTier, "personal");
  assert.equal(c.personalTo, "owner-1");
  assert.equal(c.issuedAtMs, 1700000000000);
  assert.equal(c.foldPos, 42);
  assert.deepEqual(c.scope, ["chat.turn", "content.read"]);
});

function runGuard(pathname) {
  const ctx = { location: { pathname } };
  ctx.globalThis = ctx;
  vm.runInNewContext(readFileSync(new URL("../page_guard.js", import.meta.url), "utf8"), ctx);
  return ctx;
}

test("TestG2SignInPage_GuardFlagsOnlySignInPaths", () => {
  assert.equal(runGuard("/signin/req_1").skeinSignInPath, true);
  for (const p of ["/sign/req_1", "/", "/signin", "/signinx/", "/recover/x"]) { assert.equal(runGuard(p).skeinSignInPath, false, p); }
});

test("TestG2SignInPage_GuardSilencesAPageThatHonoursIt", () => {
  for (const [p, want] of [["/signin/req_1", 0], ["/sign/req_1", 1]]) {
    const ctx = runGuard(p);
    const env = makeEnv({ hash: "#nonce=n" });
    // A stub page.js that honours the flag, as the orchestrator's one-line early return makes G2-42's page.js do.
    const stub = (deps) => { if (ctx.skeinSignInPath) { return; } deps.fetch("/sign/exchange", {}); deps.document.body.appendChild(deps.document.createElement("p")); };
    stub(env.deps);
    assert.equal(env.fetch.calls.length, want, p);
    assert.equal(env.doc.body.children.length, 1 + want, p);
  }
});

test("TestSignInPage_CancelClosesTheWindow", async () => {
  const env = setup();
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-cancel"), "click"); await flush();
  assert.equal(env.closed, 1);
  assert.equal(byId(env, "signin-status").textContent, "Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.");
});

test("TestSignInPage_CancelSaysCloseThisTabWhenTheBrowserKeepsItOpen", async () => {
  const env = setup();
  env.deps.close = () => { env.closed++; };
  env.deps.isClosed = () => false;
  await page.boot(env.deps); await flush();
  arm(env);
  fire(byId(env, "signin-cancel"), "click"); await flush();
  assert.equal(env.closed, 1);
  assert.equal(byId(env, "signin-status").textContent, "Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.");
  assert.equal(byId(env, "signin-close-hint").textContent, "If this window stays open, close it using your browser.");
});

test("TestG2SignInPage_KeyboardAndTouchEnableButtonsButEnterDoesNot", async () => {
  for (const ev of [{ type: "keydown", key: "Tab" }, { type: "touchstart" }, { type: "pointerdown" }]) {
    const env = setup();
    await page.boot(env.deps); await flush();
    const ok = byId(env, "signin-approve");
    assert.equal(ok.disabled, true);
    fire(env.doc, "focus");
    assert.equal(ok.disabled, true);
    env.doc.dispatchEvent({ type: "keydown", key: "Enter" });
    assert.equal(ok.disabled, true, "Enter alone must not enable buttons");
    env.doc.dispatchEvent(ev);
    assert.equal(ok.disabled, false, ev.type + " must enable buttons for non-mouse users");
  }
});
