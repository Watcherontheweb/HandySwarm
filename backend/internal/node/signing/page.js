// page.js — the full behaviour of the signing page (G2-42, plan 3.2 and 3.4).
// Plain JavaScript, no framework, no dependency. It ties itself to the
// requester with the fragment nonce and a tab value, exchanges them for a page
// credential, decodes the canonical entry, renders the plain summary,
// recomputes the hash in page code, shows the confirmation code, applies the
// redress defences and runs webauthn.create or webauthn.get with the typed
// challenge. It uses no cookies and follows G2-16's routes and headers.
// Loaded in the browser it attaches to globalThis as skeinSigningPage; under
// CommonJS it also sets module.exports.
(function (root) {
  "use strict";

  var decode = root.skeinPageDecode;
  var ceremony = root.skeinPageCeremony;

  var TAB_KEY = "skein.tab";
  var CRED_KEY = "skein.credential";
  var NOTHING = "nothing to sign here";
  var FOREIGN = "this page is not tied to a request";
  var UNAVAILABLE = "this request is no longer available.";

  function defaultDeps() {
    return {
      document: root.document,
      location: root.location,
      history: root.history,
      sessionStorage: root.sessionStorage,
      fetch: root.fetch,
      crypto: root.crypto,
      navigator: root.navigator
    };
  }

  function makeTab(crypto) {
    var bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    var hex = "";
    for (var i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, "0");
    }
    return hex;
  }

  function getTab(sessionStorage, crypto) {
    var tab = sessionStorage.getItem(TAB_KEY);
    if (!tab) {
      tab = makeTab(crypto);
      sessionStorage.setItem(TAB_KEY, tab);
    }
    return tab;
  }

  // readFragmentNonce reads the fragment nonce once and clears the fragment
  // from history so a reload or a shared URL never carries it.
  function readFragmentNonce(location, history) {
    var hash = location.hash || "";
    var nonce = "";
    if (hash.indexOf("#nonce=") === 0) { nonce = hash.slice(7); }
    if (hash !== "") { history.replaceState(null, "", location.pathname); }
    return nonce;
  }

  function post(fetch, path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store"
    }).then(function (res) {
      return res.json().then(function (data) {
        return { ok: res.ok, status: res.status, data: data };
      });
    });
  }

  function b64ToBytes(b64) {
    var bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/"));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
    return bytes;
  }

  function el(doc, tag, id) {
    var e = doc.createElement(tag);
    if (id) { e.id = id; }
    return e;
  }

  // buildUI creates the page elements programmatically so it never depends on
  // shell.html markup beyond a root container. Every action button starts
  // disabled: the redress defences enable them only after the page has
  // received focus and a pointer or touch movement inside it.
  function buildUI(doc, rootEl) {
    var ui = {};
    ui.status = el(doc, "p", "page-status");
    rootEl.appendChild(ui.status);

    ui.summary = el(doc, "dl", "page-summary");
    ui.summary.hidden = true;
    rootEl.appendChild(ui.summary);

    ui.confirm = el(doc, "p", "page-confirm");
    ui.confirm.hidden = true;
    rootEl.appendChild(ui.confirm);

    ui.actions = el(doc, "div", "page-actions");
    ui.actions.hidden = true;
    rootEl.appendChild(ui.actions);

    ui.decline = el(doc, "button", "page-decline");
    ui.decline.type = "button";
    ui.decline.disabled = true;
    ui.decline.textContent = "Decline";
    ui.actions.appendChild(ui.decline);

    ui.approveModified = el(doc, "button", "page-approve-modified");
    ui.approveModified.type = "button";
    ui.approveModified.disabled = true;
    ui.approveModified.textContent = "Approve modified";
    ui.actions.appendChild(ui.approveModified);

    ui.approveAlways = el(doc, "button", "page-approve-always");
    ui.approveAlways.type = "button";
    ui.approveAlways.disabled = true;
    ui.approveAlways.textContent = "Approve always";
    ui.actions.appendChild(ui.approveAlways);

    ui.confirmStep = el(doc, "button", "page-confirm-step");
    ui.confirmStep.type = "button";
    ui.confirmStep.disabled = true;
    ui.confirmStep.textContent = "Confirm";
    ui.confirmStep.hidden = true;
    ui.actions.appendChild(ui.confirmStep);

    return ui;
  }

  function setStatus(ui, msg) {
    ui.status.textContent = msg;
  }

  function addField(ui, label, value) {
    var dt = el(ui.status.ownerDocument, "dt");
    dt.textContent = label;
    var dd = el(ui.status.ownerDocument, "dd");
    dd.textContent = String(value);
    ui.summary.appendChild(dt);
    ui.summary.appendChild(dd);
  }

  // renderSummary renders kind, signer, signer_seq, previous-entry hash,
  // household and the plain fields of the body as text nodes only.
  function renderSummary(ui, entry) {
    ui.summary.textContent = "";
    addField(ui, "Kind", entry.kind);
    addField(ui, "Signer", entry.signer);
    addField(ui, "Signer seq", entry.signer_seq);
    addField(ui, "Previous entry hash", entry.prev_hash);
    addField(ui, "Household", entry.household);
    var body = entry.body || {};
    var keys = Object.keys(body).sort();
    for (var i = 0; i < keys.length; i++) {
      addField(ui, keys[i], body[keys[i]]);
    }
    ui.summary.hidden = false;
  }

  function swallowEnter(ev) {
    if (ev.key === "Enter") {
      if (ev.preventDefault) { ev.preventDefault(); }
      if (ev.stopPropagation) { ev.stopPropagation(); }
    }
  }

  function boot(givenDeps) {
    // G2-47b: the passkey sign-in page (page_signin.js) owns the page when the
    // shell marks it with a sign-in path. This page then does nothing at all:
    // no request, no rendering, no message. One early return, before anything
    // else happens.
    if (root.skeinSignInPath) { return; }

    var deps = Object.assign(defaultDeps(), givenDeps || {});
    var doc = deps.document;
    var rootEl = doc.getElementById("app") || doc.body;
    var ui = buildUI(doc, rootEl);
    var state = { focused: false, moved: false, armed: null, view: null, hashOK: false };

    function updateButtons() {
      var enabled = state.focused && state.moved;
      ui.decline.disabled = !enabled;
      ui.approveModified.disabled = !enabled;
      ui.approveAlways.disabled = !enabled;
      ui.confirmStep.disabled = !enabled || state.armed === null;
    }

    function arm(kind) {
      state.armed = kind;
      ui.confirmStep.hidden = false;
      updateButtons();
    }

    function disarm() {
      state.armed = null;
      ui.confirmStep.hidden = true;
      updateButtons();
    }

    function clearStorage() {
      deps.sessionStorage.removeItem(CRED_KEY);
      deps.sessionStorage.removeItem(TAB_KEY);
    }

    function fail(status) {
      if (status === 403) { setStatus(ui, FOREIGN); }
      else { setStatus(ui, UNAVAILABLE); }
    }

    function submit(type, result, credential, tab) {
      var body = ceremony.makeSubmitBody(credential, tab, type, result);
      return post(deps.fetch, "/sign/submit", body).then(function (res) {
        if (!res.ok) { fail(res.status); return; }
        clearStorage();
        setStatus(ui, "Submitted.");
      });
    }

    function runCeremonyFor(view, credential, tab) {
      var opts = {
        type: view.challenge_type,
        challenge: b64ToBytes(view.challenge),
        publicKey: view.webauthn || {},
        navigator: deps.navigator
      };
      return ceremony.runCeremony(opts).then(function (result) {
        return submit(view.challenge_type, result, credential, tab);
      });
    }

    function onApprove() {
      if (!state.view) { return; }
      runCeremonyFor(state.view, state.view.credential, state.view.tab);
    }

    function onConfirmStep() {
      if (state.armed === "always") { onApprove(); }
      else if (state.armed === "modified") { onApprove(); }
      disarm();
    }

    function onDecline() {
      if (!state.view) { return; }
      post(deps.fetch, "/sign/cancel", {
        credential: state.view.credential,
        tab: state.view.tab
      }).then(function (res) {
        if (!res.ok) { fail(res.status); return; }
        clearStorage();
        setStatus(ui, "Cancelled.");
      });
    }

    ui.decline.addEventListener("click", onDecline);
    ui.decline.addEventListener("keydown", swallowEnter);
    ui.approveModified.addEventListener("click", function () { arm("modified"); });
    ui.approveModified.addEventListener("keydown", swallowEnter);
    ui.approveAlways.addEventListener("click", function () { arm("always"); });
    ui.approveAlways.addEventListener("keydown", swallowEnter);
    ui.confirmStep.addEventListener("click", onConfirmStep);
    ui.confirmStep.addEventListener("keydown", swallowEnter);

    // Focus does not bubble and a window focus is dispatched to the window, so listen in the capture phase and on the
    // window as well, and count a document that already has focus (a popup opened by a click usually does) (G2-61).
    var onFocus = function () { state.focused = true; updateButtons(); };
    doc.addEventListener("focus", onFocus, true);
    if (typeof root.addEventListener === "function" && root.document === doc) { root.addEventListener("focus", onFocus); }
    if (typeof doc.hasFocus === "function" && doc.hasFocus()) { onFocus(); }
    var onInteract = function () { state.moved = true; updateButtons(); };
    ["pointermove", "touchmove", "touchstart", "pointerdown"].forEach(function (t) { rootEl.addEventListener(t, onInteract); });
    doc.addEventListener("keydown", function (ev) { if (ev && ev.key !== "Enter") { onInteract(); } });

    function render(view, credential, tab) {
      state.view = Object.assign({ credential: credential, tab: tab }, view);
      var entry = decode.decodeEntry(new TextDecoder().decode(b64ToBytes(view.entry)));
      renderSummary(ui, entry);
      ui.confirm.textContent = "Confirm code: " + view.confirm;
      ui.confirm.hidden = false;
      ui.actions.hidden = false;
      return decode.entryHash(entry.kind, entry, deps.crypto).then(function (hash) {
        if (view.entry_hash && hash !== view.entry_hash) {
          state.hashOK = false;
          ui.decline.disabled = true;
          ui.approveModified.disabled = true;
          ui.approveAlways.disabled = true;
          setStatus(ui, "Entry hash mismatch; signing is disabled.");
          return;
        }
        state.hashOK = true;
        setStatus(ui, "Ready.");
        updateButtons();
      });
    }

    function doRequest(credential, tab) {
      return post(deps.fetch, "/sign/request", { credential: credential, tab: tab })
        .then(function (res) {
          if (!res.ok) { fail(res.status); return; }
          return render(res.data, credential, tab);
        });
    }

    var nonce = readFragmentNonce(deps.location, deps.history);
    var tab = getTab(deps.sessionStorage, deps.crypto);

    if (nonce) {
      post(deps.fetch, "/sign/exchange", { nonce: nonce, tab: tab }).then(function (res) {
        if (!res.ok) { fail(res.status); return; }
        var credential = res.data.credential;
        deps.sessionStorage.setItem(CRED_KEY, credential);
        return doRequest(credential, tab);
      });
      return;
    }

    var stored = deps.sessionStorage.getItem(CRED_KEY);
    if (stored) {
      doRequest(stored, tab);
      return;
    }

    setStatus(ui, NOTHING);
  }

  var api = {
    boot: boot,
    makeTab: makeTab,
    getTab: getTab,
    readFragmentNonce: readFragmentNonce,
    TAB_KEY: TAB_KEY,
    CRED_KEY: CRED_KEY,
    NOTHING: NOTHING
  };

  root.skeinSigningPage = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
