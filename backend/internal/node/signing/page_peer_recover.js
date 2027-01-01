// page_peer_recover.js — the peer recovery ceremony (G3-36, plan 4.6).
//
// Target side (/recover/peer/, a standalone page opened from the code's QR or
// link in a fresh browser): the code arrives in the address fragment
// (#c=<base64url>), is read once and cleared from the address bar. The page
// sends only the code's SHA-256 to the node, registers a new passkey, signs the
// recovery.register entry hash with the Ed25519 key derived from the code
// (HKDF-SHA256, label skein-peer-recovery-v1, household and recovery id) in
// WebCrypto, and shows the eight-character read-back of the new public key.
// The raw code and the code key never leave this page.
//
// Recoverer side (/signin/peer-recover/, opened from the GUI as a popup with
// openRecovererPopup): the recoverer types the read-back the target shows; the
// node refuses a mismatch and otherwise opens the recovery.bind signing
// request; the result goes back to the GUI with postMessage addressed to the
// exact GUI origin. The GUI tab never navigates.
//
// Loaded in the browser it attaches to globalThis as skeinPeerRecoverPage.
(function (root) {
  "use strict";

  var TARGET_PATH = "/recover/peer/";
  var RECOVERER_PATH = "/signin/peer-recover/";
  var LABEL = "skein-peer-recovery-v1";
  var READBACK_PREFIX = "skein-readback-v1";
  var USED = "This code was already used.";
  var NO_CODE = "Open the recovery link or QR code your helper gave you.";
  var REFUSED = "This recovery is no longer available. Ask your helper to start again.";
  var MISMATCH = "The code you typed does not match. Check it with the person you are helping.";
  var POPUP_BLOCKED = "popup-blocked";
  var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  var PKCS8_ED25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

  function utf8(s) { return new TextEncoder().encode(s); }

  function concat(parts) {
    var n = 0, i;
    for (i = 0; i < parts.length; i++) { n += parts[i].length; }
    var out = new Uint8Array(n), off = 0;
    for (i = 0; i < parts.length; i++) { out.set(parts[i], off); off += parts[i].length; }
    return out;
  }

  function toHex(b) {
    var s = "";
    for (var i = 0; i < b.length; i++) { s += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return s;
  }

  function fromHex(s) {
    if (typeof s !== "string" || !/^([0-9a-f]{2})*$/.test(s)) { throw new Error("bad hex"); }
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) { out[i] = parseInt(s.substr(i * 2, 2), 16); }
    return out;
  }

  function fromB64u(s) {
    if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) { throw new Error("bad base64url"); }
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  function toB64(b, url) {
    var bin = "";
    for (var i = 0; i < b.length; i++) { bin += String.fromCharCode(b[i]); }
    var s = btoa(bin);
    return url ? s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : s;
  }

  function base32(b) {
    var out = "", bits = 0, val = 0;
    for (var i = 0; i < b.length; i++) {
      val = (val << 8) | b[i];
      bits += 8;
      while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) { out += B32[(val << (5 - bits)) & 31]; }
    return out;
  }

  // parseCode accepts the 256-bit code as base64url text (the QR or link form).
  function parseCode(text) {
    var code = fromB64u(String(text || "").trim());
    if (code.length !== 32) { throw new Error("a recovery code is 256 bits"); }
    return code;
  }

  async function codeHash(subtle, code) {
    return toHex(new Uint8Array(await subtle.digest("SHA-256", code)));
  }

  // codeKey derives the code's Ed25519 key exactly as peerrecover.CodeKey.
  async function codeKey(subtle, code, household, recoveryID) {
    var ikm = await subtle.importKey("raw", code, "HKDF", false, ["deriveBits"]);
    var info = concat([utf8(LABEL), new Uint8Array([0]), utf8(household), new Uint8Array([0]), utf8(recoveryID)]);
    var seed = new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: info }, ikm, 256));
    var priv = await subtle.importKey("pkcs8", concat([new Uint8Array(PKCS8_ED25519), seed]), { name: "Ed25519" }, true, ["sign"]);
    var jwk = await subtle.exportKey("jwk", priv);
    return { privateKey: priv, publicKey: fromB64u(jwk.x) };
  }

  async function signWith(subtle, key, bytes) {
    return new Uint8Array(await subtle.sign({ name: "Ed25519" }, key.privateKey, bytes));
  }

  // readBack is readback.Code8: base32 of the first 5 bytes of
  // SHA-256("skein-readback-v1" || pub).
  async function readBack(subtle, pub) {
    var sum = new Uint8Array(await subtle.digest("SHA-256", concat([utf8(READBACK_PREFIX), pub])));
    return base32(sum.subarray(0, 5));
  }

  // openRecovererPopup is the GUI-side opener: on a user gesture it opens the
  // recoverer page in a popup and never navigates the GUI tab. A blocked popup
  // yields the retry state, which the GUI shows as a retry button.
  function openRecovererPopup(win, signingOrigin, recoveryID, nonce, onState) {
    var url = signingOrigin + RECOVERER_PATH + encodeURIComponent(recoveryID) + "#n=" + encodeURIComponent(nonce);
    var popup = win.open(url, "skein-peer-recover", "popup,width=480,height=640");
    if (!popup) {
      onState("popup-blocked");
      return null;
    }
    onState("open");
    return popup;
  }

  // postResult hands the recoverer's result back to the GUI that opened the
  // popup, addressed to the exact GUI origin only.
  function postResult(opener, guiOrigin, result) {
    if (!opener || typeof guiOrigin !== "string" || guiOrigin === "" || guiOrigin.indexOf("*") >= 0) { return false; }
    var msg = { kind: "skein-peer-recover", result: result };
    opener.postMessage(msg, guiOrigin);
    return true;
  }

  function post(fetch, path, body) {
    return fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      credentials: "same-origin", cache: "no-store"
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (j) { return { status: res.status, body: j }; });
    });
  }

  function makeTab(crypto) {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return toHex(b);
  }

  // readFragment reads one key from the fragment once and clears the fragment.
  function readFragment(location, history, key) {
    var hash = location.hash || "", val = "";
    var m = new RegExp("^#" + key + "=([A-Za-z0-9_%-]+)$").exec(hash);
    if (m) { val = decodeURIComponent(m[1]); }
    if (hash !== "") { history.replaceState(null, "", location.pathname); }
    return val;
  }

  function say(doc, text) {
    var el = doc.getElementById("status");
    if (el) { el.textContent = text; }
  }

  // runTarget is the target ceremony. Errors show a fixed message only.
  async function runTarget(d) {
    var subtle = d.crypto.subtle, tab = makeTab(d.crypto);
    var text = readFragment(d.location, d.history, "c");
    var code;
    try { code = parseCode(text); } catch (e) { say(d.document, NO_CODE); return "no-code"; }
    var start = await post(d.fetch, TARGET_PATH + "start", { code_hash: await codeHash(subtle, code), tab: tab });
    if (start.status === 409) { say(d.document, USED); return "used"; }
    if (start.status !== 200) { say(d.document, REFUSED); return "refused"; }
    var s = start.body;
    var key = await codeKey(subtle, code, s.household, s.recovery_id);
    code = null;
    var cred = await d.navigator.credentials.create({ publicKey: {
      challenge: fromB64u(s.challenge), rp: { id: s.rp_id, name: "SkeinWorks" },
      user: { id: fromB64u(s.user_id), name: "recovery", displayName: "recovery" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" }
    } });
    var reg = await post(d.fetch, TARGET_PATH + "register", {
      credential: s.credential, tab: tab,
      client_data_json: toB64(new Uint8Array(cred.response.clientDataJSON), true),
      attestation_object: toB64(new Uint8Array(cred.response.attestationObject), true)
    });
    if (reg.status !== 200) { say(d.document, REFUSED); return "refused"; }
    var sig = await signWith(subtle, key, fromHex(reg.body.hash));
    var seal = await post(d.fetch, TARGET_PATH + "seal", { credential: s.credential, tab: tab, sig: toB64(sig, false) });
    if (seal.status !== 200) { say(d.document, REFUSED); return "refused"; }
    say(d.document, "Read this code to the person helping you: " + seal.body.read_back);
    return "done";
  }

  // confirmRecoverer sends the typed read-back; a mismatch refuses.
  async function confirmRecoverer(d, nonce, typed, guiOrigin) {
    var res = await post(d.fetch, RECOVERER_PATH + "confirm", { nonce: nonce, tab: makeTab(d.crypto), read_back: typed });
    if (res.status === 200) {
      postResult(d.opener, guiOrigin, { request_id: res.body.request_id });
      return { ok: true, signPath: res.body.sign_path };
    }
    say(d.document, res.status === 403 && res.body.error === "the read-back code does not match" ? MISMATCH : REFUSED);
    return { ok: false };
  }

  var api = {
    parseCode: parseCode, codeHash: codeHash, codeKey: codeKey, signWith: signWith, readBack: readBack,
    openRecovererPopup: openRecovererPopup, postResult: postResult, runTarget: runTarget,
    confirmRecoverer: confirmRecoverer, readFragment: readFragment,
    messages: { used: USED, mismatch: MISMATCH, refused: REFUSED, noCode: NO_CODE, popupBlocked: POPUP_BLOCKED }
  };
  root.skeinPeerRecoverPage = api;

  if (root.document && root.location && typeof root.location.pathname === "string" &&
      root.location.pathname.indexOf(TARGET_PATH) === 0 && root.crypto && root.fetch) {
    runTarget({ document: root.document, location: root.location, history: root.history, fetch: root.fetch.bind(root),
      crypto: root.crypto, navigator: root.navigator });
  }
})(globalThis);
