// page.test.mjs — tests for the signing page (G2-42), run with node against a
// fake DOM and a fake fetch. No browser and no network.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import "../page_decode.js";
import "../page_ceremony.js";
import "../page.js";
import { makeEnv, fire } from "./harness.mjs";

const decode = globalThis.skeinPageDecode;
const ceremony = globalThis.skeinPageCeremony;
const page = globalThis.skeinSigningPage;

// flush lets every pending promise turn of the boot chain settle before a
// test looks at the page. It uses no timers and reads no clock.
async function flush() {
  for (let i = 0; i < 12; i++) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function entryText() {
  return JSON.stringify({
    kind: "authority",
    signer: "owner-1",
    signer_seq: 7,
    prev_hash: "ab12",
    household: "home-1",
    body: { note: "<script>alert(1)</script>", count: 3 },
    signatures: ["sig-1"]
  });
}

function entryHashHex(kind, entry) {
  const copy = {};
  for (const k of Object.keys(entry)) { if (k !== "signatures") { copy[k] = entry[k]; } }
  const canonical = decode.encodeCanonical(copy);
  const pre = Buffer.concat([
    Buffer.from("skein-entry-v1:" + kind),
    Buffer.from([0]),
    Buffer.from(canonical)
  ]);
  return createHash("sha256").update(pre).digest("hex");
}

function b64(s) { return Buffer.from(s).toString("base64"); }

function requestView(overrides) {
  const entry = JSON.parse(entryText());
  const view = {
    request_id: "req-1",
    entry: b64(entryText()),
    entry_hash: entryHashHex(entry.kind, entry),
    confirm: "ABC123",
    challenge_type: "entry-sign",
    challenge: Buffer.from("chal-bytes").toString("base64"),
    webauthn: { rp: { id: "node-a.example" }, user: { id: "user-1" }, pubKeyCredParams: [] },
    ...overrides
  };
  return view;
}

function bootWith(opts) {
  const env = makeEnv(opts);
  page.boot(env.deps);
  return env;
}

// bootWithCredential seeds the tab-scoped session storage before the single
// boot, so the page under test is the only UI in the document and the stored
// credential is what the boot posts.
function bootWithCredential(opts) {
  const env = makeEnv(opts);
  env.sessionStorage.setItem("skein.credential", "cred-1");
  env.sessionStorage.setItem("skein.tab", "tab-1");
  page.boot(env.deps);
  return env;
}

test("TestG2SigningPage_FragmentNonceReadOnceAndRemoved", async () => {
  const env = bootWith({ hash: "#nonce=abc123", routes: {
    "/sign/exchange": { body: { credential: "cred-1" } },
    "/sign/request": { body: requestView() }
  } });
  await flush();
  assert.equal(env.history.calls.length, 1);
  assert.equal(env.history.calls[0].url, "/sign/");
  const ex = env.fetch.calls.find((c) => c.path === "/sign/exchange");
  assert.equal(JSON.parse(ex.opts.body).nonce, "abc123");
});

test("TestG2SigningPage_TabRandomAndSessionOnly", async () => {
  const env = bootWith({ hash: "#nonce=n1", routes: {
    "/sign/exchange": { body: { credential: "cred-1" } },
    "/sign/request": { body: requestView() }
  } });
  await flush();
  const tab = env.sessionStorage.getItem("skein.tab");
  assert.ok(tab);
  assert.ok(tab.length >= 32);
  assert.equal(env.localStorage.accesses, 0);
  assert.equal(env.doc.cookieAccesses(), 0);
});

test("TestG2SigningPage_ExchangeSendsNonceTabAndStoresCredential", async () => {
  const env = bootWith({ hash: "#nonce=n1", routes: {
    "/sign/exchange": { body: { credential: "cred-1" } },
    "/sign/request": { body: requestView() }
  } });
  await flush();
  const ex = env.fetch.calls.find((c) => c.path === "/sign/exchange");
  const body = JSON.parse(ex.opts.body);
  assert.deepEqual(Object.keys(body).sort(), ["nonce", "tab"]);
  assert.equal(env.sessionStorage.getItem("skein.credential"), "cred-1");
});

test("TestG2SigningPage_ReloadWithStoredCredentialNeedsNoFragment", async () => {
  const env = makeEnv({ hash: "", routes: {
    "/sign/request": { body: requestView() }
  } });
  env.sessionStorage.setItem("skein.credential", "cred-1");
  env.sessionStorage.setItem("skein.tab", "tab-1");
  page.boot(env.deps);
  await flush();
  const req = env.fetch.calls.find((c) => c.path === "/sign/request");
  assert.ok(req);
  assert.deepEqual(JSON.parse(req.opts.body), { credential: "cred-1", tab: "tab-1" });
  assert.equal(env.fetch.calls.find((c) => c.path === "/sign/exchange"), undefined);
});

test("TestG2SigningPage_NoNonceNoCredentialMakesNoRequest", async () => {
  const env = bootWith({ hash: "", routes: {} });
  page.boot(env.deps);
  await flush();
  assert.equal(env.fetch.calls.length, 0);
  assert.equal(env.app.textContent.includes("nothing to sign here"), true);
});

test("TestG2SigningPage_SameTabRepeatExchangeAccepted", async () => {
  // Two separate page loads (boots) of the same tab, each carrying the
  // fragment nonce. The node accepts the repeated exchange because the tab
  // value is the same; the page posts exactly one exchange per load.
  const env = makeEnv({ hash: "#nonce=n1", routes: {
    "/sign/exchange": { body: { credential: "cred-1" } },
    "/sign/request": { body: requestView() }
  } });
  page.boot(env.deps);
  await flush();
  page.boot(env.deps);
  await flush();
  const exchanges = env.fetch.calls.filter((c) => c.path === "/sign/exchange");
  assert.equal(exchanges.length, 2);
  const tab = env.sessionStorage.getItem("skein.tab");
  assert.equal(JSON.parse(exchanges[0].opts.body).tab, tab);
  assert.equal(JSON.parse(exchanges[1].opts.body).tab, tab);
});

test("TestG2SigningPage_StrictDecodeRefusesBadInput", () => {
  assert.throws(() => decode.decodeStrict("{\"a\":1,\"a\":2}"), /duplicate key/);
  assert.throws(() => decode.decodeStrict("{\"a\":1} trailing"), /trailing data/);
  assert.throws(() => decode.decodeStrict("{\"a\":1.5}"), /non-integer/);
  assert.throws(() => decode.decodeStrict("{\"a\":1e3}"), /non-integer/);
  assert.doesNotThrow(() => decode.decodeStrict("{\"a\":1}"));
});

test("TestG2SigningPage_SummaryShowsSeqAndPrevHashAsText", async () => {
  const env = bootWithCredential({ routes: { "/sign/request": { body: requestView() } } });
  await flush();
  const summary = env.doc.getElementById("page-summary");
  assert.equal(summary.textContent.includes("7"), true);
  assert.equal(summary.textContent.includes("ab12"), true);
  assert.equal(summary.textContent.includes("<script>"), true);
  assert.equal(summary.children.every((c) => c.tagName === "DT" || c.tagName === "DD"), true);
});

test("TestG2SigningPage_RecomputedHashMatchesAndChangedByteDetected", async () => {
  const entry = JSON.parse(entryText());
  const hash = await decode.entryHash(entry.kind, entry, globalThis.crypto);
  assert.equal(hash, entryHashHex(entry.kind, entry));
  const changed = JSON.parse(entryText());
  changed.signer_seq = 8;
  const hash2 = await decode.entryHash(changed.kind, changed, globalThis.crypto);
  assert.notEqual(hash2, hash);
});

test("TestG2SigningPage_HashMismatchDisablesSigning", async () => {
  const env = bootWithCredential({ routes: {
    "/sign/request": { body: requestView({ entry_hash: "00".repeat(32) }) }
  } });
  await flush();
  const approve = env.doc.getElementById("page-approve-always");
  assert.equal(approve.disabled, true);
});

test("TestG2SigningPage_CeremonyTypesAndTypedChallenge", async () => {
  for (const type of ["register", "sheet-recover-register"]) {
    const env = bootWithCredential({ routes: {
      "/sign/request": { body: requestView({ challenge_type: type }) },
      "/sign/submit": { body: { ok: true } }
    } });
    await flush();
    fire(env.doc, "focus");
    fire(env.app, "pointermove");
    env.doc.getElementById("page-approve-always").click();
    env.doc.getElementById("page-confirm-step").click();
    await flush();
    assert.equal(env.navigator.calls[0].kind, "create");
    assert.equal(env.navigator.calls[0].opts.publicKey.userVerification, "required");
  }
  for (const type of ["entry-sign", "session-cert"]) {
    const env = bootWithCredential({ routes: {
      "/sign/request": { body: requestView({ challenge_type: type }) },
      "/sign/submit": { body: { ok: true } }
    } });
    await flush();
    fire(env.doc, "focus");
    fire(env.app, "pointermove");
    env.doc.getElementById("page-approve-always").click();
    env.doc.getElementById("page-confirm-step").click();
    await flush();
    assert.equal(env.navigator.calls[0].kind, "get");
    assert.equal(env.navigator.calls[0].opts.publicKey.userVerification, "required");
  }
  await assert.rejects(
    () => ceremony.runCeremony({ type: "unknown", challenge: new Uint8Array(1), navigator: makeNavStub() }),
    /unknown challenge type/
  );
});

function makeNavStub() {
  return { credentials: { create: () => Promise.resolve({}), get: () => Promise.resolve({}) } };
}

test("TestG2SigningPage_TypedChallengeRule", async () => {
  const payload = new TextEncoder().encode("payload-1");
  const chal = await ceremony.buildChallenge("entry-sign", payload, globalThis.crypto);
  const ok = await ceremony.verifyChallenge("entry-sign", payload, new Uint8Array(chal), globalThis.crypto);
  assert.equal(ok, true);
  const bad = await ceremony.verifyChallenge("session-cert", payload, new Uint8Array(chal), globalThis.crypto);
  assert.equal(bad, false);
});

test("TestG2SigningPage_SubmitBodyCarriesBase64urlFields", async () => {
  const env = bootWithCredential({ routes: {
    "/sign/request": { body: requestView() },
    "/sign/submit": { body: { ok: true } }
  } });
  await flush();
  fire(env.doc, "focus");
  fire(env.app, "pointermove");
  env.doc.getElementById("page-approve-always").click();
  env.doc.getElementById("page-confirm-step").click();
  await flush();
  const sub = env.fetch.calls.find((c) => c.path === "/sign/submit");
  const body = JSON.parse(sub.opts.body);
  assert.ok(body.signed);
  assert.equal(/^[A-Za-z0-9_-]+$/.test(body.signed), true);
  const decoded = JSON.parse(Buffer.from(body.signed, "base64url").toString());
  assert.equal(decoded.type, "entry-sign");
  assert.ok(decoded.result.credId);
  assert.ok(decoded.result.clientDataJSON);
  assert.ok(decoded.result.signature);
});

test("TestG2SigningPage_CancelPostsAndClearsStorage", async () => {
  const env = bootWithCredential({ routes: {
    "/sign/request": { body: requestView() },
    "/sign/cancel": { body: { ok: true } }
  } });
  await flush();
  fire(env.doc, "focus");
  fire(env.app, "pointermove");
  env.doc.getElementById("page-decline").click();
  await flush();
  const cancel = env.fetch.calls.find((c) => c.path === "/sign/cancel");
  assert.ok(cancel);
  assert.equal(env.sessionStorage.getItem("skein.credential"), null);
  assert.equal(env.sessionStorage.getItem("skein.tab"), null);
});

test("TestG2SigningPage_NoOptionPreselected", async () => {
  const env = bootWithCredential({ routes: { "/sign/request": { body: requestView() } } });
  await flush();
  const buttons = [
    env.doc.getElementById("page-decline"),
    env.doc.getElementById("page-approve-modified"),
    env.doc.getElementById("page-approve-always")
  ];
  for (const b of buttons) {
    assert.equal(b.getAttribute("selected"), null);
    assert.equal(b.attributes.selected, undefined);
  }
});

test("TestG2SigningPage_EnterDoesNothing", async () => {
  const env = bootWithCredential({ routes: {
    "/sign/request": { body: requestView() },
    "/sign/submit": { body: { ok: true } }
  } });
  await flush();
  fire(env.doc, "focus");
  fire(env.app, "pointermove");
  const approve = env.doc.getElementById("page-approve-always");
  approve.dispatchEvent({ type: "keydown", key: "Enter" });
  await flush();
  assert.equal(env.navigator.calls.length, 0);
  assert.equal(env.fetch.calls.find((c) => c.path === "/sign/submit"), undefined);
});

test("TestG2SigningPage_ButtonsDisabledUntilFocusAndMovement", async () => {
  const env = bootWithCredential({ routes: { "/sign/request": { body: requestView() } } });
  await flush();
  const approve = env.doc.getElementById("page-approve-always");
  assert.equal(approve.disabled, true);
  fire(env.doc, "focus");
  assert.equal(approve.disabled, true);
  fire(env.app, "pointermove");
  assert.equal(approve.disabled, false);
});

test("TestG2SigningPage_ApproveAlwaysAndModifiedNeedSecondConfirmation", async () => {
  const env = bootWithCredential({ routes: {
    "/sign/request": { body: requestView() },
    "/sign/submit": { body: { ok: true } }
  } });
  await flush();
  fire(env.doc, "focus");
  fire(env.app, "pointermove");
  env.doc.getElementById("page-approve-always").click();
  await flush();
  assert.equal(env.navigator.calls.length, 0);
  assert.equal(env.doc.getElementById("page-confirm-step").hidden, false);
  env.doc.getElementById("page-confirm-step").click();
  await flush();
  assert.equal(env.navigator.calls.length, 1);
});

test("TestG2SigningPage_ForeignCredentialShowsTiedMessage", async () => {
  const env = makeEnv({ hash: "", routes: {
    "/sign/request": { status: 403, body: { error: "no credential" } }
  } });
  env.sessionStorage.setItem("skein.credential", "foreign");
  env.sessionStorage.setItem("skein.tab", "tab-1");
  page.boot(env.deps);
  await flush();
  assert.equal(env.app.textContent.includes("this page is not tied to a request"), true);
});

test("TestG2SigningPage_FetchUsesNoStoreAndSameOriginNoCookieHeaders", async () => {
  const env = bootWith({ hash: "#nonce=n1", routes: {
    "/sign/exchange": { body: { credential: "cred-1" } },
    "/sign/request": { body: requestView() }
  } });
  await flush();
  for (const call of env.fetch.calls) {
    assert.equal(call.opts.cache, "no-store");
    assert.equal(call.opts.credentials, "same-origin");
    assert.deepEqual(Object.keys(call.opts.headers), ["Content-Type"]);
  }
  assert.equal(env.doc.cookieAccesses(), 0);
});
