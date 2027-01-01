// page_unlock.js — the signing page's unlock ceremony for an idle-locked GUI window (G2-50). Plain JavaScript, no
// dependency. It acts only on paths under /signin/unlock/.
//
// The locked GUI window opens https://<signing host>/signin/unlock/<request id>#nonce=<n> in a popup on a user click
// (the FX9 flow; the window itself never navigates). This page reads the fragment once and clears it from history,
// asks the node for its view of the request (/signin/unlock/view), checks that the preimage names this request id and
// nonce and that the challenge is exactly SHA-256("skein-chal-v1:session-unlock" 0x00 preimage), shows whom it
// unlocks, and on a deliberate click has the passkey answer the challenge with userVerification "required". After the
// node accepts the assertion (/signin/unlock/submit) it posts {t:"skein-unlock", request_id, nonce} to the opener,
// addressed only to the exact GUI origin the node returned (never "*", never an origin from the URL, the page or a
// message). The message unlocks nothing by itself: the GUI asks its backend for the result. A cancel tells the node
// (/signin/unlock/cancel) and posts {t:"cancel", request_id, nonce} the same way (G2-FX12).
//
// G2-50b: the same page confirms an idle-limit change that needs the person's passkey (a raise, or never). The view
// then has kind "idle-limit", the new limit and one unsigned session.idle_limit entry per active credential of the
// person. Each entry is decoded strictly (page_decode.js) and checked before anything is shown: kind, signer (that
// credential), body (this person, this limit), the hash recomputed here, and the challenge exactly
// SHA-256("skein-chal-v1:entry-sign" 0x00 hash). The chosen passkey answers it with userVerification "required"
// (allowCredentials names only that credential); the page submits {request_id, nonce, credential, assertion} and posts
// {t:"skein-idle-limit", request_id, nonce} to the exact GUI origin. The message changes nothing by itself.
//
// Redress defences as G2-42: nothing preselected, Enter does nothing, buttons enabled only after focus and a pointer
// or touch movement. No timers, no cookies, no storage, text nodes only; fetch uses cache "no-store".
(function (root) {
  "use strict";

  var PREFIX = "/signin/unlock/";
  var CHAL_TYPE = "session-unlock";
  var LIMIT_CHAL_TYPE = "entry-sign";
  var LIMIT_KIND = "session.idle_limit";
  var MAX_DRAFTS = 8;
  var LIMIT_DONE = "Idle lock changed. You can close this window.";
  var LIMIT_NOT_REACHED = "Idle lock changed, but this window could not reach the app. Close it and use the app's check button.";
  var CHAL_PREFIX = "skein-chal-v1:";
  var PRE_PREFIX = "skein-session-unlock-v1";
  var NOTHING = "Nothing to unlock here.";
  var NO_OPENER = "Open this page from the app.";
  var NO_RETURN = "This unlock cannot return to the app.";
  var REFUSED = "The unlock was refused.";
  var UNREADABLE = "This unlock cannot be shown safely; it is disabled.";
  var DONE = "Unlocked. You can close this window.";
  var CANCELLED = "Unlock cancelled. You can close this window.";
  var CLOSE_TAB = "You can close this tab.";
  var NOT_REACHED = "Unlocked, but this window could not reach the app. Close it and use the app's check button.";
  var TOKEN = /^[A-Za-z0-9_-]{1,256}$/;
  var B64U = /^[A-Za-z0-9_-]*$/;
  var MAX_FIELD = 4096;

  function isUnlockPath(p) {
    return typeof p === "string" && p.indexOf(PREFIX) === 0 && TOKEN.test(p.slice(PREFIX.length));
  }

  function defaultDeps() {
    var w = root;
    return {
      document: w.document, location: w.location, history: w.history,
      fetch: w.fetch ? w.fetch.bind(w) : null, crypto: w.crypto, navigator: w.navigator,
      opener: w.opener, isTop: w.top === w.self, close: function () { w.close(); },
      isClosed: function () { try { return !!w.closed; } catch (e) { return false; } }
    };
  }

  // readFragment parses "#nonce=<n>" strictly: exactly that one field, a base64url-ish token.
  function readFragment(hash) {
    if (typeof hash !== "string" || hash.indexOf("#nonce=") !== 0) { return null; }
    var v = hash.slice(7);
    return TOKEN.test(v) ? v : null;
  }

  function fromB64u(s) {
    if (typeof s !== "string" || !B64U.test(s) || s.length % 4 === 1) { throw new Error("bad base64url"); }
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  function b64u(bytes) {
    var b = new Uint8Array(bytes); var s = "";
    for (var i = 0; i < b.length; i++) { s += String.fromCharCode(b[i]); }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function toBytes(v) {
    if (v == null) { return new Uint8Array(0); }
    if (v instanceof Uint8Array) { return v; }
    if (v instanceof ArrayBuffer) { return new Uint8Array(v); }
    if (ArrayBuffer.isView(v)) { return new Uint8Array(v.buffer, v.byteOffset, v.byteLength); }
    if (typeof v === "string") { return new TextEncoder().encode(v); }
    throw new Error("not bytes");
  }

  // decodePreimage reads session.UnlockPreimage strictly: the prefix and 0x00, then exactly five length-prefixed
  // fields (request id, nonce, principal, client node, session public key) as big-endian uint64 lengths.
  function decodePreimage(bytes) {
    if (!(bytes instanceof Uint8Array)) { throw new Error("preimage: not bytes"); }
    var head = new TextEncoder().encode(PRE_PREFIX);
    if (bytes.length < head.length + 1) { throw new Error("preimage: truncated"); }
    for (var i = 0; i < head.length; i++) { if (bytes[i] !== head[i]) { throw new Error("preimage: bad prefix"); } }
    if (bytes[head.length] !== 0) { throw new Error("preimage: bad prefix"); }
    var pos = head.length + 1;
    var utf8 = new TextDecoder("utf-8", { fatal: true });
    function field() {
      if (pos + 8 > bytes.length) { throw new Error("preimage: truncated"); }
      var hi = 0; var lo = 0;
      for (var j = 0; j < 4; j++) { hi = hi * 256 + bytes[pos + j]; lo = lo * 256 + bytes[pos + 4 + j]; }
      pos += 8;
      if (hi !== 0 || lo > MAX_FIELD || pos + lo > bytes.length) { throw new Error("preimage: bad field"); }
      var b = bytes.slice(pos, pos + lo);
      pos += lo;
      return b;
    }
    var p = { requestId: utf8.decode(field()), nonce: utf8.decode(field()), principal: utf8.decode(field()),
      clientNode: utf8.decode(field()), sessionPub: field() };
    if (pos !== bytes.length) { throw new Error("preimage: trailing bytes"); }
    return p;
  }

  // challengeOf is SHA-256("skein-chal-v1:<type>" 0x00 preimage), as wauthn.Challenge computes it.
  function challengeOf(preimage, crypto, type) {
    var head = new TextEncoder().encode(CHAL_PREFIX + (type || CHAL_TYPE));
    var buf = new Uint8Array(head.length + 1 + preimage.length);
    buf.set(head, 0); buf[head.length] = 0; buf.set(preimage, head.length + 1);
    return Promise.resolve(crypto.subtle.digest("SHA-256", buf)).then(function (d) { return new Uint8Array(d); });
  }

  function sameBytes(a, b) {
    if (a.length !== b.length) { return false; }
    var d = 0;
    for (var i = 0; i < a.length; i++) { d |= a[i] ^ b[i]; }
    return d === 0;
  }

  function post(deps, path, body) {
    return Promise.resolve(deps.fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      credentials: "same-origin", cache: "no-store"
    })).then(function (res) {
      return Promise.resolve(res.json()).then(function (data) { return { ok: !!res.ok, status: res.status, data: data }; },
        function () { return { ok: false, status: res.status, data: null }; });
    });
  }

  function el(doc, tag, id, text) {
    var e = doc.createElement(tag);
    if (id) { e.id = id; }
    if (text !== undefined) { e.appendChild(doc.createTextNode(text)); }
    return e;
  }

  // A development node serves this page over plain http, and only on a .localhost name; only then may the GUI origin
  // be plain http, and only on a .localhost name too (G2-61). A release node serves https and takes https origins only.
  function devLocalOrigin(o) {
    var loc = root.location;
    // Plain http is accepted only for this page's own loopback origin. A different
    // localhost port, a non-loopback http origin, or an https signing page is refused.
    if (!loc || loc.protocol !== "http:" || typeof o !== "string" || o !== loc.origin) { return false; }
    return /^http:\/\/(localhost|([a-z0-9-]+\.)*localhost)(:\d{1,5})?$/.test(o);
  }

  function guiOriginOf(o) {
    var ret = root.skeinSignInReturn;
    if (!ret || typeof o !== "string" || (o.indexOf("https://") !== 0 && !devLocalOrigin(o)) || ret.exactOrigin(o) !== o) { return null; }
    return o;
  }

  // tell posts one message to the opener, addressed to the exact GUI origin only.
  function tell(opener, origin, msg) {
    if (!origin || !opener || opener.closed || typeof opener.postMessage !== "function") { return false; }
    opener.postMessage(msg, origin);
    return true;
  }

  // limitText is the new limit in words.
  function limitText(ms, never) {
    if (never) { return "Never lock"; }
    var min = ms / 60000;
    return min === 1 ? "1 minute" : String(min) + " minutes";
  }

  // checkDraft decodes one draft and checks it is exactly the change the view describes, signed by its credential.
  // It resolves to {credential, label, challenge} or rejects.
  function checkDraft(data, d, i, crypto) {
    var dec = root.skeinPageDecode;
    if (!dec || !d || typeof d !== "object" || !TOKEN.test(d.credential || "") || typeof d.hash !== "string" || !/^[0-9a-f]{64}$/.test(d.hash)) {
      return Promise.reject(new Error("draft"));
    }
    var text = new TextDecoder("utf-8", { fatal: true }).decode(fromB64u(d.entry));
    var e = dec.decodeEntry(text);
    var b = e.body;
    if (e.kind !== LIMIT_KIND || !e.signer || e.signer.kind !== "credential" || e.signer.id !== d.credential ||
      !b || typeof b !== "object" || Array.isArray(b) || b.principal !== data.principal || b.limit_ms !== data.limit_ms ||
      (b.never === undefined ? false : b.never) !== data.never || Object.keys(b).some(function (k) { return ["principal", "limit_ms", "never"].indexOf(k) < 0; })) {
      return Promise.reject(new Error("draft content"));
    }
    var chal = fromB64u(d.challenge);
    return dec.entryHash(e.kind, e, crypto).then(function (h) {
      if (h !== d.hash) { throw new Error("draft hash"); }
      return challengeOf(new TextEncoder().encode(h), crypto, LIMIT_CHAL_TYPE);
    }).then(function (want) {
      if (!sameBytes(want, chal)) { throw new Error("draft challenge"); }
      var label = typeof d.device === "string" && d.device !== "" ? d.device : "passkey " + String(i + 1);
      return { credential: d.credential, label: label, challenge: chal };
    });
  }

  function encodeGet(cred) {
    var r = cred.response || {};
    return {
      credId: b64u(toBytes(cred.rawId != null ? cred.rawId : cred.id)),
      clientDataJSON: b64u(toBytes(r.clientDataJSON)),
      authenticatorData: b64u(toBytes(r.authenticatorData)),
      signature: b64u(toBytes(r.signature)),
      userHandle: b64u(toBytes(r.userHandle))
    };
  }

  function boot(given) {
    var deps = given || defaultDeps();
    if (!deps.location || !isUnlockPath(deps.location.pathname)) { return Promise.resolve(); }
    var doc = deps.document;
    var app = doc.getElementById("app") || doc.body;
    var ui = {};
    ui.status = el(doc, "p", "unlock-status"); app.appendChild(ui.status);
    ui.summary = el(doc, "dl", "unlock-summary"); ui.summary.hidden = true; app.appendChild(ui.summary);
    ui.actions = el(doc, "div", "unlock-actions"); ui.actions.hidden = true; app.appendChild(ui.actions);
    ui.cancel = el(doc, "button", "unlock-cancel", "Cancel");
    ui.approve = el(doc, "button", "unlock-approve", "Unlock with passkey");
    [ui.cancel, ui.approve].forEach(function (b) { b.type = "button"; b.disabled = true; ui.actions.appendChild(b); });
    function setStatus(m) { ui.status.textContent = m; }

  function closeWhenDone(deps, msg) {
    setStatus(msg);
    try { deps.close(); } catch (e) { /* the browser may refuse to close a tab it did not open */ }
    var closed = false;
    try { closed = typeof deps.isClosed === "function" ? !!deps.isClosed() : false; } catch (e) { closed = false; }
    if (!closed && String(msg).indexOf(CLOSE_TAB) < 0) { setStatus(msg + " " + CLOSE_TAB); }
  }

    var requestId = deps.location.pathname.slice(PREFIX.length);
    var hash = deps.location.hash || "";
    var nonce = readFragment(hash);
    if (hash !== "") { deps.history.replaceState(null, "", deps.location.pathname); }
    if (!deps.opener || deps.isTop !== true) { setStatus(NO_OPENER); return Promise.resolve(); }
    if (!root.skeinSignInReturn) { setStatus(NO_RETURN); return Promise.resolve(); }
    if (!nonce) { setStatus(NOTHING); return Promise.resolve(); }

    var focused = false; var moved = false; var ready = false; var busy = false;
    function maybeEnable() {
      if (focused && moved && ready && !busy) {
        ui.approve.disabled = false; ui.cancel.disabled = false;
        extra.forEach(function (b) { b.disabled = false; });
      }
    }
    // Focus does not bubble and a window focus is dispatched to the window, so listen in the capture phase and on the
    // window as well, and count a document that already has focus (a popup opened by a click usually does) (G2-61).
    var onFocus = function () { focused = true; maybeEnable(); };
    doc.addEventListener("focus", onFocus, true);
    if (typeof root.addEventListener === "function" && root.document === doc) { root.addEventListener("focus", onFocus); }
    if (typeof doc.hasFocus === "function" && doc.hasFocus()) { onFocus(); }
    var onMove = function () { moved = true; maybeEnable(); };
    ["pointermove", "mousemove", "touchmove", "touchstart", "pointerdown"].forEach(function (t) { doc.addEventListener(t, onMove); });
    doc.addEventListener("keydown", function (ev) { if (ev && ev.key === "Enter") { ev.preventDefault(); return; } onMove(); });
    function lock() {
      busy = true; ui.approve.disabled = true; ui.cancel.disabled = true;
      extra.forEach(function (b) { b.disabled = true; });
    }
    function refuse(msg) { lock(); ui.actions.hidden = true; closeWhenDone(deps, msg); }

    var guiOrigin = null; var challenge = null;
    var extra = []; var limitMode = false;

    // showLimit checks an idle-limit view and its drafts, then offers one confirm button per passkey.
    function showLimit(data) {
      var drafts = data.drafts;
      if (data.challenge_type !== LIMIT_CHAL_TYPE || data.request_id !== requestId || typeof data.principal !== "string" || data.principal === "" ||
        typeof data.never !== "boolean" || !Number.isSafeInteger(data.limit_ms) || (data.never ? data.limit_ms !== 0 : data.limit_ms <= 0) ||
        !Array.isArray(drafts) || drafts.length === 0 || drafts.length > MAX_DRAFTS) {
        refuse(UNREADABLE); return null;
      }
      guiOrigin = guiOriginOf(data.gui_origin);
      if (!guiOrigin) { refuse(NO_RETURN); return null; }
      var checks;
      try { checks = drafts.map(function (d, i) { return checkDraft(data, d, i, deps.crypto); }); } catch (e) { refuse(UNREADABLE); return null; }
      limitMode = true;
      return Promise.all(checks).then(function (ok) {
        [["Idle lock for", data.principal], ["New limit", limitText(data.limit_ms, data.never)]].forEach(function (row) {
          ui.summary.appendChild(el(doc, "dt", null, row[0])); ui.summary.appendChild(el(doc, "dd", null, row[1]));
        });
        ui.summary.hidden = false;
        ui.actions.hidden = false;
        ui.approve.textContent = ok.length === 1 ? "Confirm with passkey" : "Confirm with " + ok[0].label;
        bindLimit(ui.approve, ok[0]);
        for (var i = 1; i < ok.length; i++) {
          var b = el(doc, "button", "unlock-approve-" + String(i), "Confirm with " + ok[i].label);
          b.type = "button"; b.disabled = true; ui.actions.appendChild(b); extra.push(b);
          bindLimit(b, ok[i]);
        }
        challenge = ok[0].challenge;
        setStatus("Check the new idle lock, then confirm with your passkey.");
        ready = true;
        maybeEnable();
      }, function () { refuse(UNREADABLE); });
    }

    function bindLimit(button, draft) {
      button.addEventListener("click", function () {
        if (button.disabled) { return; }
        lock();
        Promise.resolve(deps.navigator.credentials.get({ publicKey: { challenge: draft.challenge, userVerification: "required",
          allowCredentials: [{ type: "public-key", id: fromB64u(draft.credential) }] } }))
          .then(function (cred) {
            var assertion = b64u(new TextEncoder().encode(JSON.stringify({ type: LIMIT_CHAL_TYPE, result: encodeGet(cred) })));
            return post(deps, PREFIX + "submit", { request_id: requestId, nonce: nonce, credential: draft.credential, assertion: assertion });
          })
          .then(function (res) {
            if (!res.ok || !res.data || res.data.done !== true) { refuse(REFUSED); return; }
            ui.actions.hidden = true;
            if (!tell(deps.opener, guiOrigin, { t: "skein-idle-limit", request_id: requestId, nonce: nonce })) { setStatus(LIMIT_NOT_REACHED); return; }
            closeWhenDone(deps, LIMIT_DONE);
          }, function () { refuse(REFUSED); });
      });
    }

    function show(data) {
      var pre; var chal; var p;
      if (data && data.kind === "idle-limit") { return showLimit(data); }
      try {
        if (!data || data.kind !== "unlock" || data.challenge_type !== CHAL_TYPE || data.request_id !== requestId) { throw new Error("shape"); }
        pre = fromB64u(data.preimage);
        chal = fromB64u(data.challenge);
        p = decodePreimage(pre);
      } catch (e) { refuse(UNREADABLE); return null; }
      if (p.requestId !== requestId || p.nonce !== nonce || p.principal === "" || p.principal !== data.principal || p.clientNode === "") {
        refuse(UNREADABLE); return null;
      }
      guiOrigin = guiOriginOf(data.gui_origin);
      if (!guiOrigin) { refuse(NO_RETURN); return null; }
      return challengeOf(pre, deps.crypto).then(function (want) {
        if (!sameBytes(want, chal)) { refuse(UNREADABLE); return; }
        [["Unlock for", p.principal], ["This device", p.clientNode]].forEach(function (row) {
          ui.summary.appendChild(el(doc, "dt", null, row[0])); ui.summary.appendChild(el(doc, "dd", null, row[1]));
        });
        ui.summary.hidden = false;
        ui.actions.hidden = false;
        challenge = chal;
        setStatus("Check this is you, then unlock with your passkey.");
        ready = true;
        maybeEnable();
      });
    }

    ui.approve.addEventListener("click", function () {
      if (ui.approve.disabled || !challenge || limitMode) { return; }
      lock();
      Promise.resolve(deps.navigator.credentials.get({ publicKey: { challenge: challenge, userVerification: "required" } }))
        .then(function (cred) {
          var assertion = b64u(new TextEncoder().encode(JSON.stringify({ type: CHAL_TYPE, result: encodeGet(cred) })));
          return post(deps, PREFIX + "submit", { request_id: requestId, nonce: nonce, assertion: assertion });
        })
        .then(function (res) {
          if (!res.ok || !res.data || res.data.done !== true) { refuse(REFUSED); return; }
          ui.actions.hidden = true;
          if (!tell(deps.opener, guiOrigin, { t: "skein-unlock", request_id: requestId, nonce: nonce })) { setStatus(NOT_REACHED); return; }
          closeWhenDone(deps, DONE);
        }, function () { refuse(REFUSED); });
    });

    ui.cancel.addEventListener("click", function () {
      if (ui.cancel.disabled) { return; }
      lock();
      post(deps, PREFIX + "cancel", { request_id: requestId, nonce: nonce }).then(function () {}, function () {}).then(function () {
        ui.actions.hidden = true;
        root.skeinSignInReturn.deliverCancel({ opener: deps.opener, guiOrigin: guiOrigin, requestId: requestId, nonce: nonce });
        closeWhenDone(deps, CANCELLED);
      });
    });

    return post(deps, PREFIX + "view", { request_id: requestId, nonce: nonce }).then(function (res) {
      if (!res.ok) { refuse(REFUSED); return; }
      return show(res.data);
    }).then(null, function () { refuse(REFUSED); });
  }

  root.skeinUnlockPage = {
    boot: boot, decodePreimage: decodePreimage, isUnlockPath: isUnlockPath, readFragment: readFragment,
    NOTHING: NOTHING, NO_OPENER: NO_OPENER, NO_RETURN: NO_RETURN, REFUSED: REFUSED, UNREADABLE: UNREADABLE, DONE: DONE,
    CANCELLED: CANCELLED, NOT_REACHED: NOT_REACHED, LIMIT_DONE: LIMIT_DONE, LIMIT_NOT_REACHED: LIMIT_NOT_REACHED
  };
  if (root.document && root.location && isUnlockPath(root.location.pathname)) { boot(); }
})(typeof globalThis !== "undefined" ? globalThis : this);
