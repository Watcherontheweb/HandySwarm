// G3-49: page-side content key unlock. Failing-first tests for
// internal/node/signing/page_contentkey.js.
//
// Run with: node --test internal/node/signing/pagetest
//
// Every refusal rule in the slice has its own negative test here. Synthetic
// data only (CONTRACTS 6, 11): ids like owner-1, hosts like node-a.example.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const scriptPath = join(here, "..", "page_contentkey.js");
const source = readFileSync(scriptPath, "utf8");

const mod = require(scriptPath);

const GUI_ORIGIN = "https://gui.node-a.example";
const SIGNING_BASE = "https://sign.node-a.example";
const PAGE_CREDENTIAL = "cred-owner-1";
const CLIENT_NODE = "node-a";
const TAB = "tab-1";

// ---------------------------------------------------------------------------
// fakes
// ---------------------------------------------------------------------------

function fakeStorage(initial) {
  const map = new Map(Object.entries(initial || {}));
  const calls = { set: [], remove: [], get: [] };
  return {
    calls,
    async get(key) {
      calls.get.push(key);
      return map.has(key) ? map.get(key) : null;
    },
    async set(key, value) {
      calls.set.push(key);
      map.set(key, value);
    },
    async remove(key) {
      calls.remove.push(key);
      map.delete(key);
    },
    dump() {
      return Object.fromEntries(map.entries());
    },
  };
}

function fakeOpener() {
  const messages = [];
  return {
    messages,
    postMessage(message, targetOrigin) {
      messages.push({ message, targetOrigin });
    },
  };
}

function fakeFetch(status, body) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: status < 400,
      status,
      async json() {
        return body === undefined ? {} : body;
      },
    };
  };
  fn.calls = calls;
  return fn;
}

function fakePersist(result) {
  const calls = [];
  const fn = async () => {
    calls.push(true);
    return result === undefined ? true : result;
  };
  fn.calls = calls;
  return fn;
}

// A WebAuthn fake whose assertion result carries a PRF output.
function fakeWebAuthn(prfOutput) {
  const calls = [];
  return {
    calls,
    async getPRFExtensionResult(req) {
      calls.push(req);
      if (prfOutput === null) {
        throw new Error("webauthn: no PRF extension result");
      }
      return prfOutput;
    },
  };
}

function baseDeps(overrides) {
  return Object.assign(
    {
      tier: "trusted",
      pageCredential: PAGE_CREDENTIAL,
      clientNode: CLIENT_NODE,
      tab: TAB,
      guiOrigin: GUI_ORIGIN,
      signingBase: SIGNING_BASE,
      opener: fakeOpener(),
      conversations: [],
      sessionKey: null,
      prfOutput: null,
      storedWrap: null,
      storedWrapKey: null,
      storage: fakeStorage(),
      fetchImpl: fakeFetch(200, { ok: true }),
      persist: fakePersist(true),
      webauthn: fakeWebAuthn(null),
    },
    overrides || {}
  );
}

// ---------------------------------------------------------------------------
// vectors (deterministic: fixed PRF output, fixed IV, fixed content key)
// ---------------------------------------------------------------------------

const PRF_OUTPUT =
  "1111111111111111111111111111111111111111111111111111111111111111";
const CONTENT_KEY =
  "2222222222222222222222222222222222222222222222222222222222222222";
const WRAP_IV =
  "333333333333333333333333"; // 12 bytes, fixed so the vector is reproducible
const SESSION_KEY =
  "4444444444444444444444444444444444444444444444444444444444444444";

// ---------------------------------------------------------------------------
// key derivation and wrap vectors
// ---------------------------------------------------------------------------

test("page_contentkey: PRF path and stored-wrap path yield the same key", async () => {
  const wrapKey = await mod.deriveWrapKey(mod.subtle, PRF_OUTPUT);
  const wrap = await mod.wrapContentKey(
    mod.subtle,
    wrapKey,
    CONTENT_KEY,
    WRAP_IV
  );

  // PRF path: the PRF output derives the wrapping key, the stored wrap is
  // opened with it.
  const viaPrf = await mod.contentKeyFromPRF({
    subtle: mod.subtle,
    prfOutput: PRF_OUTPUT,
    wrap,
  });
  assert.equal(mod.toHex(viaPrf), CONTENT_KEY);

  // Stored-wrap path: the wrap key came from an earlier PRF or a sheet unlock
  // and is already in signing-hostname storage.
  const viaStored = await mod.contentKeyFromWrapKey({
    subtle: mod.subtle,
    wrapKey,
    wrap,
  });
  assert.equal(mod.toHex(viaStored), CONTENT_KEY);

  assert.equal(mod.toHex(viaPrf), mod.toHex(viaStored));
});

test("page_contentkey: the wrap is deterministic for a fixed IV", async () => {
  const wrapKey = await mod.deriveWrapKey(mod.subtle, PRF_OUTPUT);
  const a = await mod.wrapContentKey(mod.subtle, wrapKey, CONTENT_KEY, WRAP_IV);
  const b = await mod.wrapContentKey(mod.subtle, wrapKey, CONTENT_KEY, WRAP_IV);
  assert.deepEqual(a, b);
});

test("page_contentkey: a wrong wrap key does not open the wrap", async () => {
  const wrapKey = await mod.deriveWrapKey(mod.subtle, PRF_OUTPUT);
  const other = await mod.deriveWrapKey(
    mod.subtle,
    "5555555555555555555555555555555555555555555555555555555555555555"
  );
  const wrap = await mod.wrapContentKey(
    mod.subtle,
    wrapKey,
    CONTENT_KEY,
    WRAP_IV
  );
  await assert.rejects(() =>
    mod.contentKeyFromWrapKey({ subtle: mod.subtle, wrapKey: other, wrap })
  );
});

// ---------------------------------------------------------------------------
// refusal: shared tier never stores a wrap
// ---------------------------------------------------------------------------

test("page_contentkey: no wrap stored when tier is shared", async () => {
  const storage = fakeStorage();
  const res = await mod.runCeremony(
    baseDeps({ tier: "shared", storage, prfOutput: null, storedWrap: null })
  );
  assert.equal(res.stored, false);
  assert.equal(res.generated, true);
  assert.equal(storage.calls.set.length, 0, "shared tier must store nothing");
  assert.equal(storage.dump()[mod.WRAP_STORE_KEY], undefined);
  assert.equal(storage.dump()[mod.WRAP_KEY_STORE_KEY], undefined);
});

test("page_contentkey: shared tier refuses a stored wrap key even if one is offered", async () => {
  const storage = fakeStorage({ [mod.WRAP_KEY_STORE_KEY]: "abc" });
  const res = await mod.runCeremony(
    baseDeps({
      tier: "shared",
      storage,
      storedWrapKey: "6666666666666666666666666666666666666666666666666666666666666666",
      storedWrap: null,
    })
  );
  assert.equal(res.stored, false);
  assert.equal(storage.calls.set.length, 0);
});

test("page_contentkey: trusted tier stores the wrap and the wrap key", async () => {
  const storage = fakeStorage();
  const res = await mod.runCeremony(baseDeps({ storage, prfOutput: null }));
  assert.equal(res.stored, true);
  assert.ok(storage.calls.set.includes(mod.WRAP_STORE_KEY));
  assert.ok(storage.calls.set.includes(mod.WRAP_KEY_STORE_KEY));
});

// ---------------------------------------------------------------------------
// first sign-in: generation and the storage-clearing warning
// ---------------------------------------------------------------------------

test("page_contentkey: warning text present on first generation", async () => {
  const res = await mod.runCeremony(baseDeps({ prfOutput: null }));
  assert.equal(res.generated, true);
  assert.equal(typeof res.warning, "string");
  assert.ok(res.warning.length > 0);
  assert.equal(res.warning, mod.StorageWarningText);
  assert.match(res.warning, /clear/i);
  assert.match(res.warning, /peer/i);
});

test("page_contentkey: no warning when the key came from a stored wrap", async () => {
  const wrapKey = await mod.deriveWrapKey(mod.subtle, PRF_OUTPUT);
  const wrap = await mod.wrapContentKey(
    mod.subtle,
    wrapKey,
    CONTENT_KEY,
    WRAP_IV
  );
  const res = await mod.runCeremony(
    baseDeps({ prfOutput: PRF_OUTPUT, storedWrap: wrap })
  );
  assert.equal(res.generated, false);
  assert.equal(res.warning, "");
});

test("page_contentkey: persist is requested on the signing hostname", async () => {
  const persist = fakePersist(true);
  await mod.runCeremony(baseDeps({ persist }));
  assert.equal(persist.calls.length, 1);
});

test("page_contentkey: a persist refusal is reported, not fatal", async () => {
  const res = await mod.runCeremony(baseDeps({ persist: fakePersist(false) }));
  assert.equal(res.persisted, false);
  assert.equal(res.stored, true);
});

// ---------------------------------------------------------------------------
// epoch key unwrap and re-wrap
// ---------------------------------------------------------------------------

test("page_contentkey: epoch keys are re-wrapped to the session key", async () => {
  const wrapKey = await mod.deriveWrapKey(mod.subtle, PRF_OUTPUT);
  const wrap = await mod.wrapContentKey(
    mod.subtle,
    wrapKey,
    CONTENT_KEY,
    WRAP_IV
  );
  const contentKey = await mod.importContentKey(mod.subtle, CONTENT_KEY);
  const sessionKey = await mod.importSessionKey(mod.subtle, SESSION_KEY);
  const epochWrap = await mod.wrapEpochKey(
    mod.subtle,
    contentKey,
    "conv-1",
    3,
    "7777777777777777777777777777777777777777777777777777777777777777",
    "888888888888888888888888"
  );

  const out = await mod.rewrapEpochKeys({
    subtle: mod.subtle,
    contentKey,
    sessionKey,
    conversations: [{ conversation: "conv-1", epoch: 3, wrapped: epochWrap }],
  });
  assert.equal(out.length, 1);
  assert.equal(out[0].conversation, "conv-1");
  assert.equal(out[0].epoch, 3);
  const opened = await mod.openEpochKey(
    mod.subtle,
    sessionKey,
    "conv-1",
    3,
    out[0].wrapped
  );
  assert.equal(opened, "7777777777777777777777777777777777777777777777777777777777777777");
});

test("page_contentkey: a conversation with no session key is refused", async () => {
  await assert.rejects(() =>
    mod.rewrapEpochKeys({
      subtle: mod.subtle,
      contentKey: null,
      sessionKey: null,
      conversations: [{ conversation: "conv-1", epoch: 1, wrapped: {} }],
    })
  );
});

// ---------------------------------------------------------------------------
// the node hand-off
// ---------------------------------------------------------------------------

test("page_contentkey: wrapped epoch keys go to the signing listener with the page credential", async () => {
  const fetchImpl = fakeFetch(200, { ok: true });
  await mod.runCeremony(
    baseDeps({
      fetchImpl,
      prfOutput: PRF_OUTPUT,
      storedWrap: null,
      sessionKey: SESSION_KEY,
      conversations: [],
    })
  );
  assert.equal(fetchImpl.calls.length, 1);
  const call = fetchImpl.calls[0];
  assert.equal(call.url, SIGNING_BASE + mod.SIGNING_CONTENT_PATH);
  assert.equal(call.init.method, "POST");
  const body = JSON.parse(call.init.body);
  assert.equal(body.page_credential, PAGE_CREDENTIAL);
  assert.equal(body.client_node, CLIENT_NODE);
  assert.equal(body.tab, TAB);
});

test("page_contentkey: a refused hand-off is reported as failed, not thrown", async () => {
  const opener = fakeOpener();
  const res = await mod.runCeremony(
    baseDeps({ opener, fetchImpl: fakeFetch(403, { error: "refused" }) })
  );
  assert.equal(res.sent, false);
  assert.equal(opener.messages.length, 1);
  assert.equal(opener.messages[0].message.type, mod.FAILED_MESSAGE);
});

// ---------------------------------------------------------------------------
// popup rule (ruled, item 8)
// ---------------------------------------------------------------------------

test("page_contentkey popup: no location assignment or navigation call in the source", () => {
  const forbidden = [
    /location\.assign/,
    /location\.replace/,
    /location\.href\s*=/,
    /window\.open\s*\(/,
    /\.submit\s*\(/,
    /top\.location/,
    /parent\.location/,
    /self\.location\s*=/,
  ];
  for (const re of forbidden) {
    assert.equal(
      re.test(source),
      false,
      "script must not navigate: " + re.source
    );
  }
});

test("page_contentkey popup: the only message to the opener is postMessage with the exact GUI origin", () => {
  const calls = source.match(/postMessage\s*\(/g) || [];
  assert.equal(calls.length, 1, "exactly one postMessage call site");
  const idx = source.indexOf("postMessage(");
  const line = source.slice(source.lastIndexOf("\n", idx) + 1, source.indexOf(")", idx) + 1);
  assert.match(line, /guiOrigin/);
  assert.equal(/\*\s*\)/.test(line), false, "never a wildcard target origin");
});

test("page_contentkey popup: completion is reported to the exact GUI origin only", async () => {
  const opener = fakeOpener();
  await mod.runCeremony(baseDeps({ opener, prfOutput: null }));
  assert.equal(opener.messages.length, 1);
  assert.equal(opener.messages[0].targetOrigin, GUI_ORIGIN);
  assert.equal(opener.messages[0].message.type, mod.DONE_MESSAGE);
});

test("page_contentkey popup: no opener means no message and no throw", async () => {
  const res = await mod.runCeremony(baseDeps({ opener: null }));
  assert.equal(res.reported, false);
});

test("page_contentkey popup: a blocked popup is the GUI's retry state, not this script's concern", async () => {
  // The script never opens a window and exposes no popup-opening surface.
  assert.equal(typeof mod.openPopup, "undefined");
  assert.equal(/openPopup/.test(source), false);
  // With no opener it still finishes the ceremony and reports nothing.
  const res = await mod.runCeremony(baseDeps({ opener: null }));
  assert.equal(res.ok, true);
});

test("page_contentkey popup: a mismatched GUI origin is refused before any message", async () => {
  const opener = fakeOpener();
  await assert.rejects(() =>
    mod.runCeremony(baseDeps({ opener, guiOrigin: "" }))
  );
  assert.equal(opener.messages.length, 0);
});
