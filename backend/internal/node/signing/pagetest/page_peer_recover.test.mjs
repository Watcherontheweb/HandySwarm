// page_peer_recover.test.mjs — tests for the peer recovery page (page_peer_recover.js), run with node. Shared vectors
// come from the Go derivation (peerrecover.CodeKey, ReadBack) so page and node agree byte for byte.
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import "../page_peer_recover.js";

const page = globalThis.skeinPeerRecoverPage;
const subtle = webcrypto.subtle;
const CODE = new Uint8Array(32).fill(0x42);
const VEC = {
  household: "hh-test",
  recoveryID: "rec-1",
  pub: "d1ae7c1c82da2c4f7ab50b8fa729710ba3b9ae2b34330882b727a33ba06b202e",
  readBack: "PY4L6NH6",
  codeHash: "425ed4e4a36b30ea21b90e21c712c649e8214c29b7eaf68089d1039c6e55384c",
  sig: "a1c4015684b576a5f4d69bf77b62ec7b6f28d12c940c8f307e06ac76a87e2d07ad466b800e47e52fcda99955afa17fef8a648d0dd5d212b94ef8f13d4f876e0b",
  credReadBack: "5CLYEJ6Y"
};
const hex = (b) => Buffer.from(b).toString("hex");

test("TestG3PeerRecoverPage_CodeKeyMatchesGo", async () => {
  const key = await page.codeKey(subtle, CODE, VEC.household, VEC.recoveryID);
  assert.equal(hex(key.publicKey), VEC.pub);
  const sig = await page.signWith(subtle, key, new TextEncoder().encode("skein-entry-hash"));
  assert.equal(hex(sig), VEC.sig);
  const other = await page.codeKey(subtle, CODE, VEC.household, "rec-2");
  assert.notEqual(hex(other.publicKey), VEC.pub);
});

test("TestG3PeerRecoverPage_ReadBackMatchesGo", async () => {
  assert.equal(await page.readBack(subtle, Buffer.from(VEC.pub, "hex")), VEC.readBack);
  assert.equal(await page.readBack(subtle, new Uint8Array(77).fill(7)), VEC.credReadBack);
});

test("TestG3PeerRecoverPage_CodeHashAndParse", async () => {
  assert.equal(await page.codeHash(subtle, CODE), VEC.codeHash);
  const text = Buffer.from(CODE).toString("base64url");
  assert.deepEqual(page.parseCode(text), CODE);
  assert.throws(() => page.parseCode(Buffer.alloc(16).toString("base64url")));
  assert.throws(() => page.parseCode("not base64!"));
});

test("TestG3PeerRecoverPage_PopupOpenerNeverNavigates", () => {
  const opened = [];
  const states = [];
  const win = { open: (u, n, f) => { opened.push(u); return { closed: false }; }, location: { href: "https://gui.example/" } };
  const p = page.openRecovererPopup(win, "https://signer.example", "rec-1", "n1", (s) => states.push(s));
  assert.ok(p);
  assert.equal(opened[0], "https://signer.example/signin/peer-recover/rec-1#n=n1");
  assert.equal(win.location.href, "https://gui.example/");
  const blocked = { open: () => null, location: { href: "https://gui.example/" } };
  assert.equal(page.openRecovererPopup(blocked, "https://signer.example", "rec-1", "n1", (s) => states.push(s)), null);
  assert.deepEqual(states, ["open", "popup-blocked"]);
});

test("TestG3PeerRecoverPage_ResultToExactOrigin", () => {
  const sent = [];
  const opener = { postMessage: (m, o) => sent.push([m, o]) };
  assert.equal(page.postResult(opener, "https://gui.example", { request_id: "r" }), true);
  assert.deepEqual(sent[0][1], "https://gui.example");
  assert.equal(page.postResult(opener, "*", {}), false);
  assert.equal(page.postResult(opener, "", {}), false);
  assert.equal(sent.length, 1);
});

function fakeDoc() {
  const el = { textContent: "" };
  return { el, getElementById: (id) => (id === "status" ? el : null) };
}

function fakeFetch(routes, calls) {
  return async (path, init) => {
    const body = JSON.parse(init.body);
    calls.push([path, body]);
    const r = routes[path](body);
    return { status: r.status, json: async () => r.body };
  };
}

test("TestG3PeerRecoverPage_TargetSendsOnlyHashAndShowsReadBack", async () => {
  const calls = [];
  const doc = fakeDoc();
  const replaced = [];
  const d = {
    document: doc,
    location: { hash: "#c=" + Buffer.from(CODE).toString("base64url"), pathname: "/recover/peer/" },
    history: { replaceState: (a, b, u) => replaced.push(u) },
    crypto: webcrypto,
    navigator: { credentials: { create: async () => ({ response: { clientDataJSON: new Uint8Array([1]).buffer, attestationObject: new Uint8Array([2]).buffer } }) } },
    fetch: fakeFetch({
      "/recover/peer/start": () => ({ status: 200, body: { credential: "c1", household: VEC.household, recovery_id: VEC.recoveryID, challenge: "Y2hhbGxlbmdl", rp_id: "signer.example", user_id: "dXNlcg" } }),
      "/recover/peer/register": () => ({ status: 200, body: { entry: "{}", hash: hex(new TextEncoder().encode("skein-entry-hash")) } }),
      "/recover/peer/seal": () => ({ status: 200, body: { read_back: VEC.credReadBack } })
    }, calls)
  };
  assert.equal(await page.runTarget(d), "done");
  assert.deepEqual(replaced, ["/recover/peer/"]);
  const text = Buffer.from(CODE).toString("base64url");
  for (const [, body] of calls) {
    assert.ok(!JSON.stringify(body).includes(text), "the raw code left the page");
  }
  assert.equal(calls[0][1].code_hash, VEC.codeHash);
  assert.equal(Buffer.from(calls[2][1].sig, "base64").toString("hex"), VEC.sig);
  assert.ok(doc.el.textContent.includes(VEC.credReadBack));
});

test("TestG3PeerRecoverPage_UsedCodeMessage", async () => {
  const doc = fakeDoc();
  const d = {
    document: doc,
    location: { hash: "#c=" + Buffer.from(CODE).toString("base64url"), pathname: "/recover/peer/" },
    history: { replaceState: () => {} },
    crypto: webcrypto,
    navigator: {},
    fetch: fakeFetch({ "/recover/peer/start": () => ({ status: 409, body: { error: "this code was already used" } }) }, [])
  };
  assert.equal(await page.runTarget(d), "used");
  assert.equal(doc.el.textContent, "This code was already used.");
});

test("TestG3PeerRecoverPage_RecovererMismatchRefuses", async () => {
  const doc = fakeDoc();
  const sent = [];
  const d = {
    document: doc, crypto: webcrypto, opener: { postMessage: (m, o) => sent.push(o) },
    fetch: fakeFetch({ "/signin/peer-recover/confirm": (b) => (b.read_back === VEC.credReadBack
      ? { status: 200, body: { request_id: "req-1", sign_path: "/sign/req-1" } }
      : { status: 403, body: { error: "the read-back code does not match" } }) }, [])
  };
  const bad = await page.confirmRecoverer(d, "n1", "AAAAAAAA", "https://gui.example");
  assert.equal(bad.ok, false);
  assert.equal(doc.el.textContent, page.messages.mismatch);
  assert.equal(sent.length, 0);
  const good = await page.confirmRecoverer(d, "n1", VEC.credReadBack, "https://gui.example");
  assert.equal(good.ok, true);
  assert.equal(good.signPath, "/sign/req-1");
  assert.deepEqual(sent, ["https://gui.example"]);
});
