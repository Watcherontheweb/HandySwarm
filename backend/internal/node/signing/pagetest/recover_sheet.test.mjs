// recover_sheet.test.mjs — tests for the page path of sheet recovery (page_sheet.js, page_recover_sheet.js), run with
// node against a fake DOM and a fake node. No browser and no network. The Go runner passes a sheet vector built by the
// Go sheet package in SKEIN_SHEET_VECTOR, so the words and the keys here are checked against Go.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import nodeCrypto from "node:crypto";
import "../page_decode.js";
import "../page_ceremony.js";
import "../page_sheet.js";
import "../page_recover_sheet.js";
import { makeEnv } from "./harness.mjs";

const sheet = globalThis.skeinPageSheet;
const page = globalThis.skeinRecoverSheetPage;
const decode = globalThis.skeinPageDecode;
const subtle = nodeCrypto.webcrypto.subtle;
const LIST = readFileSync(new URL("../../sheet/wordlist.txt", import.meta.url), "utf8").split("\n").map((w) => w.trim()).filter(Boolean);
const V = JSON.parse(process.env.SKEIN_SHEET_VECTOR || "null");
const hex = (b) => Buffer.from(b).toString("hex");
const CRED_ID = Buffer.from("cred-id-1").toString("base64url");

async function flush() {
  for (let i = 0; i < 200; i++) { await new Promise((resolve) => setImmediate(resolve)); }
}

function hkdf(seed, household, gen, label) {
  const g = Buffer.alloc(4);
  g.writeUInt32BE(gen);
  const info = Buffer.concat([Buffer.from("skein-sheet-v1"), Buffer.from([0]), Buffer.from(household), Buffer.from([0]), g, Buffer.from([0]), Buffer.from(label)]);
  return Buffer.from(nodeCrypto.hkdfSync("sha256", Buffer.from(seed), Buffer.alloc(0), info, 32));
}

// fakeNode plays the node's three routes, checks what the page sends, and builds the sheet.recover from the keys the
// page sent, optionally tampered.
function fakeNode(opts) {
  const calls = [];
  const st = { nonce: "ab".repeat(32) };
  const respond = (status, body) => Promise.resolve({ ok: status === 200, status, json: () => Promise.resolve(body) });
  const verify = (msg, sigB64) => subtle.importKey("raw", Buffer.from(V.sign_pub, "hex"), { name: "Ed25519" }, false, ["verify"])
    .then((k) => subtle.verify({ name: "Ed25519" }, k, Buffer.from(sigB64, "base64"), msg));
  const fn = (path, init) => {
    calls.push({ path, body: init.body });
    const b = JSON.parse(init.body);
    if (path === "/recover/sheet/page" && b.phase === "head") {
      return respond(200, { household: opts.household || V.household, generation: V.generation });
    }
    if (path === "/recover/sheet/start" && b.phase === "nonce") { return respond(200, { generation: V.generation, node_nonce: st.nonce }); }
    if (path === "/recover/sheet/start" && b.phase === "prove") {
      const msg = new TextEncoder().encode(decode.encodeCanonical(["skein-sheet-recover-v1", b.tab_session_id, V.generation, st.nonce]));
      return verify(msg, b.sig).then((ok) => (ok ? respond(200, { credential: "cd".repeat(32) }) : respond(403, { error: "refused" })));
    }
    if (path === "/recover/sheet/page" && b.phase === "open") {
      return respond(200, { ceremony_id: "ef".repeat(32), challenge_type: "sheet-recover-register", challenge: Buffer.from("c".repeat(32)).toString("base64url"), rp_id: "signer.example", user_id: "AAAAAAAAAAAAAAAAAAAAAA" });
    }
    if (path === "/recover/sheet/page" && b.phase === "register") {
      const e = {
        v: 1, kind: "sheet.recover", household: V.household, signer: { kind: "sheet", id: V.sign_pub }, signer_seq: 1, prev_signer_hash: "",
        parents: ["aa"], admission: null, signatures: null,
        body: {
          generation: V.generation, recovery_nonce: "00", previous_recovery_hash: "", credential: { id: CRED_ID, pub_cose: "AQ==", alg: -8 },
          device: { node: "node-1", tag: b.device_tag },
          new_sheet: { generation: V.generation + 1, sign_pub: b.new_sign_pub, age_recipient: b.new_age_recipient }
        }
      };
      if (opts.tamper) { opts.tamper(e); }
      st.entry = e;
      return respond(200, { entry: JSON.stringify(e) });
    }
    if (path === "/recover/sheet/page" && b.phase === "sign") {
      return decode.entryHash(st.entry.kind, st.entry, nodeCrypto.webcrypto)
        .then((h) => verify(Buffer.from(h, "hex"), b.sig))
        .then((ok) => (ok ? respond(200, { fold_pos: 2 }) : respond(403, { error: "refused" })));
    }
    return respond(404, { error: "not found" });
  };
  fn.calls = calls;
  return fn;
}

function setup(opts = {}) {
  const env = makeEnv({});
  env.location.pathname = "/recover/sheet/page";
  env.node = fakeNode(opts);
  env.seeds = [];
  const real = nodeCrypto.webcrypto;
  env.deps.crypto = {
    subtle: real.subtle,
    getRandomValues(b) { real.getRandomValues(b); if (b.length === 32) { env.seeds.push(Buffer.from(b)); } return b; }
  };
  env.deps.fetch = env.node;
  env.deps.words = LIST;
  return env;
}

const byId = (env, id) => env.doc.getElementById(id);
function wake(env) { env.doc.dispatchEvent({ type: "focus" }); env.doc.dispatchEvent({ type: "pointermove" }); }

async function run(env, words, tag = "personal") {
  await page.boot(env.deps);
  wake(env);
  byId(env, "recover-sheet-words").value = words;
  byId(env, "recover-sheet-" + tag).click();
  // WebCrypto runs off the event loop: wait until the page has settled on an outcome.
  const start = byId(env, "recover-sheet-status").textContent;
  for (let i = 0; i < 400 && byId(env, "recover-sheet-status").textContent === start; i++) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  await flush();
}

test("TestG2PageSheet_WordsAndKeysMatchGo", { skip: !V }, async () => {
  const p = await sheet.decodeWords(V.words, LIST, subtle);
  assert.equal(hex(p.seed), V.seed);
  assert.equal(p.generation, V.generation);
  assert.equal(hex(p.fingerprint), hex(await sheet.householdFingerprint(V.household, subtle)));
  const k = await sheet.deriveKeys(p.seed, V.household, V.generation, subtle);
  assert.equal(hex(k.signPub), V.sign_pub);
  assert.equal(hex(k.recipient), V.recipient);
  assert.equal(k.signKey.extractable, false);
  assert.deepEqual(await sheet.encodeWords(p.seed, V.generation, p.fingerprint, LIST, subtle), V.words);
  const swapped = V.words.slice();
  [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
  for (const bad of [V.words.slice(1), V.words.slice(0, 33).concat(["notaword"]), swapped]) {
    await assert.rejects(sheet.decodeWords(bad, LIST, subtle));
  }
});

test("TestG2RecoverSheetPage_RotatesAndNoRequestCarriesWordsOrKeys", { skip: !V }, async () => {
  const env = setup();
  await run(env, "  " + V.words.join("\n ").toUpperCase() + " ");
  assert.equal(byId(env, "recover-sheet-status").textContent, page.DONE);
  const phases = env.node.calls.map((c) => c.path + ":" + JSON.parse(c.body).phase);
  assert.deepEqual(phases, ["/recover/sheet/page:head", "/recover/sheet/start:nonce", "/recover/sheet/start:prove", "/recover/sheet/page:open", "/recover/sheet/page:register", "/recover/sheet/page:sign"]);
  // The new words are shown once and are the words of the new seed at the next generation.
  const shown = byId(env, "recover-sheet-new").children.map((li) => li.textContent);
  assert.equal(shown.length, 34);
  assert.equal(byId(env, "recover-sheet-new").hidden, false);
  const np = await sheet.decodeWords(shown, LIST, subtle);
  assert.equal(np.generation, V.generation + 1);
  assert.equal(hex(np.fingerprint), hex(await sheet.householdFingerprint(V.household, subtle)));
  const newSeed = Buffer.from(np.seed);
  assert.ok(env.seeds.some((s) => s.equals(newSeed)));
  const reg = JSON.parse(env.node.calls[4].body);
  const nk = await sheet.deriveKeys(newSeed, V.household, V.generation + 1, subtle);
  assert.equal(reg.new_sign_pub, Buffer.from(nk.signPub).toString("base64"));
  assert.equal(reg.new_age_recipient, Buffer.from(nk.recipient).toString("base64"));
  // No request body or URL carries either set of words, either seed or any private key.
  const secrets = [Buffer.from(V.seed, "hex"), Buffer.from(V.sign_priv, "hex"), Buffer.from(V.age_priv, "hex"), newSeed,
    hkdf(newSeed, V.household, V.generation + 1, "sign"), hkdf(newSeed, V.household, V.generation + 1, "age")];
  const forms = secrets.flatMap((s) => [s.toString("hex"), s.toString("base64"), s.toString("base64url"), s.toString("base64").replace(/=+$/, "")]);
  for (const c of env.node.calls) {
    const text = c.path + " " + c.body;
    for (const f of forms) { assert.ok(!text.includes(f), "a seed or private key reached a request"); }
    for (const w of V.words.concat(shown)) {
      assert.ok(!text.includes('"' + w + '"') && !text.toLowerCase().includes(" " + w + " "), "a sheet word reached a request");
    }
    assert.ok(!text.includes(V.words.slice(0, 2).join(" ")) && !text.includes(shown.slice(0, 2).join(" ")));
  }
  assert.equal(byId(env, "recover-sheet-words").value, "");
  assert.equal(env.localStorage.accesses, 0);
  for (const [k, v] of env.sessionStorage._map) { assert.equal(k, page.TAB_KEY); assert.match(v, /^[0-9a-f]{32}$/); }
  // Once the owner has them, the words leave the page.
  byId(env, "recover-sheet-done").click();
  assert.equal(byId(env, "recover-sheet-new").children.length, 0);
  assert.equal(byId(env, "recover-sheet-new").hidden, true);
});

test("TestG2RecoverSheetPage_RefusesAPreimageThatIsNotThisCeremony", { skip: !V }, async () => {
  const other = Buffer.alloc(32, 9).toString("base64");
  const tampers = {
    "another new sign key": (e) => { e.body.new_sheet.sign_pub = other; },
    "another new recipient": (e) => { e.body.new_sheet.age_recipient = other; },
    "no rotation": (e) => { delete e.body.new_sheet; },
    "skipped generation": (e) => { e.body.new_sheet.generation = V.generation + 2; },
    "extra new_sheet field": (e) => { e.body.new_sheet.wraps = "x"; },
    "another kind": (e) => { e.kind = "sheet.rotate"; },
    "another credential": (e) => { e.body.credential.id = "b3RoZXI"; },
    "another signer": (e) => { e.signer.id = "00".repeat(32); },
    "another household": (e) => { e.household = "hh-other"; },
    "another generation": (e) => { e.body.generation = V.generation + 1; },
    "already signed": (e) => { e.signatures = [{ signer: e.signer, alg: "ed25519", sig: "AA==" }]; }
  };
  for (const [name, tamper] of Object.entries(tampers)) {
    const env = setup({ tamper });
    await run(env, V.words.join(" "));
    assert.equal(byId(env, "recover-sheet-status").textContent, page.BAD_ENTRY, name);
    assert.ok(!env.node.calls.some((c) => JSON.parse(c.body).phase === "sign"), name + ": signed");
    assert.equal(byId(env, "recover-sheet-new").children.length, 0, name + ": new words shown");
  }
});

test("TestG2RecoverSheetPage_WrongWordsSendNothingFurther", { skip: !V }, async () => {
  let env = setup({ household: "hh-other" });
  await run(env, V.words.join(" "));
  assert.equal(byId(env, "recover-sheet-status").textContent, page.WRONG_SHEET);
  assert.equal(env.node.calls.length, 1);
  env = setup();
  await run(env, V.words.slice(1).join(" "));
  assert.equal(byId(env, "recover-sheet-status").textContent, page.BAD_WORDS);
  assert.equal(env.node.calls.length, 1);
});

test("TestG2RecoverSheetPage_ButtonsWakeOnlyAfterFocusAndMovement", async () => {
  const env = setup();
  await page.boot(env.deps);
  byId(env, "recover-sheet-personal").click();
  await flush();
  assert.equal(env.node.calls.length, 0);
  wake(env);
  assert.equal(byId(env, "recover-sheet-personal").disabled, false);
});

test("TestG2RecoverSheetPage_OnlyBootsOnItsPath", async () => {
  const env = setup();
  env.location.pathname = "/recover/sheet/register";
  await page.boot(env.deps);
  assert.equal(byId(env, "recover-sheet-status"), null);
});

// G2-62: in a real browser "focus" does not bubble and is not fired on document, so a bubble-phase listener never
// hears it. These fake documents behave that way.
function browserLikeFocus(env, hasFocus) {
  const orig = env.doc.addEventListener.bind(env.doc);
  env.doc.addEventListener = (type, fn, capture) => { if (type === "focus" && capture !== true) { return; } orig(type, fn); };
  env.doc.hasFocus = () => hasFocus;
}

test("TestG2RecoverSheetPage_CapturePhaseFocusWakesTheButtons", async () => {
  const env = setup();
  browserLikeFocus(env, false);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "focus" });
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-sheet-personal").disabled, false);
});

test("TestG2RecoverSheetPage_DocumentAlreadyFocusedAtBootNeedsOnlyMovement", async () => {
  const env = setup();
  browserLikeFocus(env, true);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-sheet-personal").disabled, false);
});

test("TestG2RecoverSheetPage_MovementWithoutFocusKeepsTheButtonsAsleep", async () => {
  const env = setup();
  browserLikeFocus(env, false);
  await page.boot(env.deps);
  env.doc.dispatchEvent({ type: "pointermove" });
  assert.equal(byId(env, "recover-sheet-personal").disabled, true);
});
