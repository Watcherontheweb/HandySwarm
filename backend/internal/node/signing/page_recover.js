// page_recover.js — the passkey registration step of sheet recovery (plan 3.9, terminal path). The terminal shows
// an address on the signing hostname whose fragment carries a single-use ceremony token. This page reads the token
// once, clears it from the address bar, asks the node for the sheet-recover-register challenge of this device and
// tab, registers a new passkey with it and shows the code the owner types back into the terminal. No word, seed or
// key of the recovery sheet ever reaches this page. The token lives in memory only: it is never stored, logged or
// put in a URL. Loaded in the browser it attaches to globalThis as skeinRecoverPage.
(function (root) {
  "use strict";

  var PATH = "/recover/sheet/register";
  var TAB_KEY = "skein.recover.tab";
  var TYPE = "sheet-recover-register";
  var NO_TOKEN = "Open the address your terminal shows to recover with your sheet.";
  var REFUSED = "This recovery is no longer available. Start again from the terminal.";
  var FAILED = "The passkey was not registered. Start again from the terminal.";
  var B64U = /^[A-Za-z0-9_-]*$/;

  function isRecoverPath(p) { return p === PATH; }

  function defaultDeps() {
    return {
      document: root.document, location: root.location, history: root.history, sessionStorage: root.sessionStorage,
      fetch: root.fetch ? root.fetch.bind(root) : null, crypto: root.crypto, navigator: root.navigator
    };
  }

  function makeTab(crypto) {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    var hex = "";
    for (var i = 0; i < b.length; i++) { hex += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return hex;
  }

  function fromB64u(s) {
    if (typeof s !== "string" || !B64U.test(s) || s.length % 4 === 1) { throw new Error("bad base64url"); }
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  // readToken reads the fragment token once and clears the fragment from history, so a reload, a bookmark or a
  // shared address never carries it.
  function readToken(location, history) {
    var hash = location.hash || "";
    var token = "";
    var m = /^#t=([0-9a-f]{64})$/.exec(hash);
    if (m) { token = m[1]; }
    if (hash !== "") { history.replaceState(null, "", location.pathname); }
    return token;
  }

  function post(fetch, body) {
    return fetch(PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store"
    }).then(function (res) {
      return res.json().then(function (data) { return { ok: res.ok, status: res.status, data: data }; },
        function () { return { ok: false, status: res.status, data: null }; });
    });
  }

  function el(doc, tag, id, text) {
    var e = doc.createElement(tag);
    if (id) { e.id = id; }
    if (text) { e.appendChild(doc.createTextNode(text)); }
    return e;
  }

  function buildUI(doc, app) {
    var ui = {};
    ui.status = el(doc, "p", "recover-status");
    app.appendChild(ui.status);
    ui.actions = el(doc, "div", "recover-actions");
    ui.actions.hidden = true;
    app.appendChild(ui.actions);
    ui.personal = el(doc, "button", "recover-personal", "This is my own device");
    ui.shared = el(doc, "button", "recover-shared", "This is a shared device");
    [ui.personal, ui.shared].forEach(function (b) { b.type = "button"; b.disabled = true; ui.actions.appendChild(b); });
    ui.code = el(doc, "p", "recover-code");
    ui.code.hidden = true;
    app.appendChild(ui.code);
    return ui;
  }

  function boot(given) {
    var deps = given || defaultDeps();
    if (!deps.location || !isRecoverPath(deps.location.pathname)) { return Promise.resolve(); }
    var ceremony = root.skeinPageCeremony;
    var doc = deps.document;
    var app = doc.getElementById("app") || doc.body;
    var ui = buildUI(doc, app);
    function setStatus(msg) { ui.status.textContent = msg; }

    var token = readToken(deps.location, deps.history);
    if (!token || !ceremony) { setStatus(NO_TOKEN); return Promise.resolve(); }
    var store = deps.sessionStorage;
    var tab = store.getItem(TAB_KEY);
    if (!tab) { tab = makeTab(deps.crypto); store.setItem(TAB_KEY, tab); }

    // Redress: the buttons wake only after focus and a pointer or touch movement; nothing is preselected and Enter
    // never acts.
    var focused = false; var moved = false; var busy = false;
    function maybeEnable() { if (focused && moved && !busy) { ui.personal.disabled = false; ui.shared.disabled = false; } }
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
    function end(msg) { lock(); ui.actions.hidden = true; token = ""; setStatus(msg); }

    ui.actions.hidden = false;
    setStatus("Recovering with your sheet. Choose what kind of device this is, then create the new passkey.");

    var done = Promise.resolve();
    function start(tag) {
      if (busy || !token || !focused || !moved) { return done; }
      lock();
      done = post(deps.fetch, { phase: "challenge", token: token, tab_session_id: tab }).then(function (res) {
        var d = res.data;
        if (!res.ok || !d || d.challenge_type !== TYPE || typeof d.rp_id !== "string") { end(REFUSED); return null; }
        var challenge; var userId;
        try { challenge = fromB64u(d.challenge); userId = fromB64u(d.user_id); } catch (e) { end(REFUSED); return null; }
        return ceremony.runCeremony({
          type: TYPE,
          challenge: challenge,
          navigator: deps.navigator,
          publicKey: {
            rp: { id: d.rp_id, name: "SkeinWorks" },
            user: { id: userId, name: "recovered-owner", displayName: "Recovered passkey" },
            pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }, { type: "public-key", alg: -257 }],
            attestation: "none",
            authenticatorSelection: { residentKey: "required", userVerification: "required" }
          }
        }).then(function (result) {
          return post(deps.fetch, {
            phase: "register", token: token, tab_session_id: tab, device_tag: tag,
            client_data_json: result.clientDataJSON, attestation_object: result.attestationObject
          });
        }).then(function (reg) {
          if (!reg.ok || !reg.data || typeof reg.data.code !== "string") { end(FAILED); return; }
          end("Passkey created. Type this code into the terminal:");
          ui.code.textContent = reg.data.code;
          ui.code.hidden = false;
        }, function () { end(FAILED); });
      }, function () { end(REFUSED); });
      return done;
    }
    ui.personal.addEventListener("click", function () { start("personal"); });
    ui.shared.addEventListener("click", function () { start("shared"); });
    return Promise.resolve();
  }

  var api = { boot: boot, isRecoverPath: isRecoverPath, readToken: readToken, PATH: PATH, TAB_KEY: TAB_KEY, NO_TOKEN: NO_TOKEN, REFUSED: REFUSED, FAILED: FAILED };
  root.skeinRecoverPage = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
