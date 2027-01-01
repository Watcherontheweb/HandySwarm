// page_recover_sheet.js — sheet recovery on the signing page of a never-seen device (plan 3.9 page path, ruling (b)).
// The owner types the 34 words here. The page derives the old sheet key, proves it for a recovery credential,
// generates the new sheet and derives its keys, registers a passkey, checks the sheet.recover the node built and signs
// it with the old sheet key. Only then does it show the new words, once. The words, both seeds and both private keys
// live in memory for this one step: they are never stored, logged, put in a URL or sent, and are dropped when the
// step ends. Loaded in the browser it attaches to globalThis as skeinRecoverSheetPage.
(function (root) {
  "use strict";

  var PATH = "/recover/sheet/page";
  var START = "/recover/sheet/start";
  var TAB_KEY = "skein.recover.tab";
  var TYPE = "sheet-recover-register";
  var PROOF_DOMAIN = "skein-sheet-recover-v1";
  var KIND = "sheet.recover";
  var REFUSED = "The node refused this recovery. Nothing was changed. Start again.";
  var WRONG_SHEET = "These words are not the current recovery sheet of this household. Nothing was sent.";
  var BAD_WORDS = "These are not 34 sheet words. Check them and try again.";
  var BAD_ENTRY = "The node asked to sign something other than this recovery. Nothing was signed.";
  var FAILED = "The recovery did not finish. Nothing was changed. Start again.";
  var DONE = "Recovered. This is your new recovery sheet. Write the 34 words down now: they are shown only once.";
  var B64U = /^[A-Za-z0-9_-]*$/;

  function isPath(p) { return p === PATH; }

  function defaultDeps() {
    return {
      document: root.document, location: root.location, sessionStorage: root.sessionStorage,
      fetch: root.fetch ? root.fetch.bind(root) : null, crypto: root.crypto, navigator: root.navigator,
      words: root.skeinSheetWords
    };
  }

  function fail(msg) { var e = new Error(msg); e.pageMessage = msg; return e; }

  function makeTab(crypto) {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return toHex(b);
  }

  function toHex(b) {
    var s = "";
    for (var i = 0; i < b.length; i++) { s += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return s;
  }

  function fromHex(s) {
    if (typeof s !== "string" || !/^([0-9a-f]{2})*$/.test(s)) { throw fail(BAD_ENTRY); }
    var out = new Uint8Array(s.length / 2);
    for (var i = 0; i < out.length; i++) { out[i] = parseInt(s.substr(2 * i, 2), 16); }
    return out;
  }

  function b64(bytes) {
    var bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin);
  }

  function fromB64u(s) {
    if (typeof s !== "string" || !B64U.test(s) || s.length % 4 === 1) { throw fail(REFUSED); }
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  function sameBytes(a, b) {
    if (!a || !b || a.length !== b.length) { return false; }
    var d = 0;
    for (var i = 0; i < a.length; i++) { d |= a[i] ^ b[i]; }
    return d === 0;
  }

  function post(fetch, path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store"
    }).then(function (res) {
      return res.json().then(function (data) { return { ok: res.ok, status: res.status, data: data }; },
        function () { return { ok: false, status: res.status, data: null }; });
    }).then(function (res) {
      if (!res.ok || !res.data || typeof res.data !== "object") { throw fail(REFUSED); }
      return res.data;
    });
  }

  // checkEntry decodes the sheet.recover the node built and refuses it unless it is exactly this ceremony: the
  // household, the old sheet as signer and generation, the passkey this page just registered, and as new_sheet
  // the keys derived from the words this page just generated.
  function checkEntry(decode, text, want) {
    var e;
    try { e = decode.decodeEntry(text); } catch { throw fail(BAD_ENTRY); }
    var body = e.body;
    var ns = body && body.new_sheet;
    var ok = e.kind === KIND && e.v === 1 && e.household === want.household &&
      e.signer && e.signer.kind === "sheet" && e.signer.id === toHex(want.oldSignPub) &&
      (e.signatures === null || (Array.isArray(e.signatures) && e.signatures.length === 0)) &&
      body && typeof body === "object" && body.generation === want.generation &&
      body.credential && body.credential.id === want.credId &&
      ns && typeof ns === "object" && ns.generation === want.generation + 1 &&
      ns.sign_pub === b64(want.newSignPub) && ns.age_recipient === b64(want.newRecipient) &&
      Object.keys(ns).length === 3;
    if (!ok) { throw fail(BAD_ENTRY); }
    return e;
  }

  function el(doc, tag, id, text) {
    var e = doc.createElement(tag);
    if (id) { e.id = id; }
    if (text) { e.appendChild(doc.createTextNode(text)); }
    return e;
  }

  function buildUI(doc, app) {
    var ui = {};
    ui.status = el(doc, "p", "recover-sheet-status");
    app.appendChild(ui.status);
    ui.words = el(doc, "textarea", "recover-sheet-words");
    ui.words.setAttribute("autocomplete", "off");
    ui.words.setAttribute("autocapitalize", "off");
    ui.words.setAttribute("spellcheck", "false");
    ui.words.value = "";
    app.appendChild(ui.words);
    ui.actions = el(doc, "div", "recover-sheet-actions");
    app.appendChild(ui.actions);
    ui.personal = el(doc, "button", "recover-sheet-personal", "Recover on my own device");
    ui.shared = el(doc, "button", "recover-sheet-shared", "Recover on a shared device");
    [ui.personal, ui.shared].forEach(function (b) { b.type = "button"; b.disabled = true; ui.actions.appendChild(b); });
    ui.newWords = el(doc, "ol", "recover-sheet-new");
    ui.newWords.hidden = true;
    app.appendChild(ui.newWords);
    ui.done = el(doc, "button", "recover-sheet-done", "I have written the new words down");
    ui.done.type = "button";
    ui.done.hidden = true;
    app.appendChild(ui.done);
    return ui;
  }

  function boot(given) {
    var deps = given || defaultDeps();
    if (!deps.location || !isPath(deps.location.pathname)) { return Promise.resolve(); }
    var doc = deps.document;
    var app = doc.getElementById("app") || doc.body;
    var ui = buildUI(doc, app);
    var ceremony = root.skeinPageCeremony;
    var sheet = root.skeinPageSheet;
    var decode = root.skeinPageDecode;
    var subtle = deps.crypto && deps.crypto.subtle;
    function setStatus(msg) { ui.status.textContent = msg; }
    if (!ceremony || !sheet || !decode || !subtle || !deps.words) { setStatus(FAILED); ui.actions.hidden = true; return Promise.resolve(); }
    var store = deps.sessionStorage;
    var tab = store.getItem(TAB_KEY);
    if (!tab) { tab = makeTab(deps.crypto); store.setItem(TAB_KEY, tab); }

    // Redress: the buttons wake only after focus and a pointer or touch movement; nothing is preselected and Enter
    // never acts.
    var focused = false; var moved = false; var busy = false; var over = false;
    function maybeEnable() { if (focused && moved && !busy && !over) { ui.personal.disabled = false; ui.shared.disabled = false; } }
    // Focus does not bubble and a window focus is dispatched to the window, so listen in the capture phase and on the
    // window as well, and count a document that already has focus (G2-62).
    var onFocus = function () { focused = true; maybeEnable(); };
    doc.addEventListener("focus", onFocus, true);
    if (typeof root.addEventListener === "function" && root.document === doc) { root.addEventListener("focus", onFocus); }
    if (typeof doc.hasFocus === "function" && doc.hasFocus()) { onFocus(); }
    var onMove = function () { moved = true; maybeEnable(); };
    ["pointermove", "mousemove", "touchmove", "touchstart", "pointerdown"].forEach(function (t) { doc.addEventListener(t, onMove); });
    doc.addEventListener("keydown", function (ev) { if (ev && ev.key !== "Enter") { onMove(); } });
    doc.addEventListener("keydown", function (ev) { if (ev && ev.key === "Enter" && ev.preventDefault) { ev.preventDefault(); } });
    function lock() { busy = true; ui.personal.disabled = true; ui.shared.disabled = true; }

    setStatus("Type the 34 words of your recovery sheet, then choose what kind of device this is.");

    var done = Promise.resolve();
    function start(tag) {
      if (busy || over || !focused || !moved) { return done; }
      lock();
      // Everything secret lives in st, in memory, for this one step.
      var st = { words: sheet.splitWords(ui.words.value) };
      ui.words.value = "";
      function drop() {
        if (st.old) { sheet.wipe(st.old.seed); sheet.wipe(st.old.fingerprint); }
        sheet.wipe(st.newSeed);
        st = null;
      }
      done = post(deps.fetch, PATH, { phase: "head", tab_session_id: tab }).then(function (head) {
        if (typeof head.household !== "string" || typeof head.generation !== "number") { throw fail(REFUSED); }
        st.household = head.household;
        st.generation = head.generation;
        var words = st.words;
        st.words = null;
        return sheet.decodeWords(words, deps.words, subtle).catch(function () { throw fail(BAD_WORDS); });
      }).then(function (parsed) {
        st.old = parsed;
        return sheet.householdFingerprint(st.household, subtle);
      }).then(function (fp) {
        if (!sameBytes(fp, st.old.fingerprint) || st.old.generation !== st.generation) { throw fail(WRONG_SHEET); }
        st.fp = fp;
        return sheet.deriveKeys(st.old.seed, st.household, st.generation, subtle);
      }).then(function (k) {
        sheet.wipe(st.old.seed);
        st.oldKeys = k;
        return post(deps.fetch, START, { phase: "nonce", tab_session_id: tab });
      }).then(function (n) {
        if (n.generation !== st.generation || typeof n.node_nonce !== "string") { throw fail(REFUSED); }
        var proof = new TextEncoder().encode(decode.encodeCanonical([PROOF_DOMAIN, tab, st.generation, n.node_nonce]));
        return sheet.sign(st.oldKeys.signKey, proof, subtle).then(function (sig) {
          return post(deps.fetch, START, { phase: "prove", tab_session_id: tab, generation: st.generation, node_nonce: n.node_nonce, sig: b64(sig) });
        });
      }).then(function (cred) {
        if (typeof cred.credential !== "string" || cred.credential === "") { throw fail(REFUSED); }
        st.credential = cred.credential;
        st.newSeed = new Uint8Array(32);
        deps.crypto.getRandomValues(st.newSeed);
        return sheet.encodeWords(st.newSeed, st.generation + 1, st.fp, deps.words, subtle);
      }).then(function (newWords) {
        st.newWords = newWords;
        return sheet.deriveKeys(st.newSeed, st.household, st.generation + 1, subtle);
      }).then(function (k) {
        sheet.wipe(st.newSeed);
        st.newKeys = k;
        var credential = st.credential;
        st.credential = null;
        return post(deps.fetch, PATH, { phase: "open", tab_session_id: tab, credential: credential });
      }).then(function (open) {
        if (open.challenge_type !== TYPE || typeof open.ceremony_id !== "string" || typeof open.rp_id !== "string") { throw fail(REFUSED); }
        st.ceremonyID = open.ceremony_id;
        return ceremony.runCeremony({
          type: TYPE,
          challenge: fromB64u(open.challenge),
          navigator: deps.navigator,
          publicKey: {
            rp: { id: open.rp_id, name: "SkeinWorks" },
            user: { id: fromB64u(open.user_id), name: "recovered-owner", displayName: "Recovered passkey" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }, { type: "public-key", alg: -257 }],
            attestation: "none",
            authenticatorSelection: { residentKey: "required", userVerification: "required" }
          }
        });
      }).then(function (result) {
        st.credId = result.credId;
        return post(deps.fetch, PATH, {
          phase: "register", tab_session_id: tab, ceremony_id: st.ceremonyID, device_tag: tag,
          client_data_json: result.clientDataJSON, attestation_object: result.attestationObject,
          new_sign_pub: b64(st.newKeys.signPub), new_age_recipient: b64(st.newKeys.recipient)
        });
      }).then(function (built) {
        if (typeof built.entry !== "string") { throw fail(REFUSED); }
        var e = checkEntry(decode, built.entry, {
          household: st.household, generation: st.generation, oldSignPub: st.oldKeys.signPub, credId: st.credId,
          newSignPub: st.newKeys.signPub, newRecipient: st.newKeys.recipient
        });
        return decode.entryHash(e.kind, e, deps.crypto);
      }).then(function (hash) {
        return sheet.sign(st.oldKeys.signKey, fromHex(hash), subtle);
      }).then(function (sig) {
        return post(deps.fetch, PATH, { phase: "sign", tab_session_id: tab, ceremony_id: st.ceremonyID, sig: b64(sig) });
      }).then(function (res) {
        if (typeof res.fold_pos !== "number") { throw fail(FAILED); }
        var words = st.newWords;
        drop();
        over = true;
        ui.actions.hidden = true;
        ui.words.hidden = true;
        setStatus(DONE);
        for (var i = 0; i < words.length; i++) { ui.newWords.appendChild(el(doc, "li", null, words[i])); }
        words = null;
        ui.newWords.hidden = false;
        ui.done.hidden = false;
      }).catch(function (err) {
        drop();
        over = true;
        ui.actions.hidden = true;
        setStatus(err && err.pageMessage ? err.pageMessage : FAILED);
      });
      return done;
    }
    ui.personal.addEventListener("click", function () { start("personal"); });
    ui.shared.addEventListener("click", function () { start("shared"); });
    // The new words are dropped from the page once the owner has them.
    ui.done.addEventListener("click", function () {
      ui.newWords.textContent = "";
      ui.newWords.hidden = true;
      ui.done.hidden = true;
      setStatus("Done. The new words are gone from this page.");
    });
    return Promise.resolve();
  }

  var api = {
    boot: boot, isPath: isPath, checkEntry: checkEntry, PATH: PATH, TAB_KEY: TAB_KEY,
    REFUSED: REFUSED, WRONG_SHEET: WRONG_SHEET, BAD_WORDS: BAD_WORDS, BAD_ENTRY: BAD_ENTRY, FAILED: FAILED, DONE: DONE
  };
  root.skeinRecoverSheetPage = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
