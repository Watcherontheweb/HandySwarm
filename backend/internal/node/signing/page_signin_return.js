// page_signin_return.js — the popup half of passkey sign-in (G2-FX9). The GUI opens the signing hostname in a popup
// on a user click; the GUI page never navigates away. After the session-cert ceremony succeeds, this module hands
// the certificate back to the GUI page with window.opener.postMessage, addressed to the exact GUI origin the node
// recorded when the sign-in was opened (never "*", never an origin from the URL).
//
// The message carries the nonce (A1.4 as amended in G2-FX12): postMessage targets only the exact GUI origin, and the GUI
// minted the nonce, so it learns nothing new; it uses the nonce to match the answer to the sign-in it opened.
//
// The popup's URL is https://<signing host>/signin/<request id>#nonce=<nonce>&key=<session public key>: the
// fragment never reaches a server or a log. The key in the fragment is the GUI page's own session key, so the popup
// can refuse to hand back a certificate the node built for any other key.
//
// The opener survives only because the GUI sends Cross-Origin-Opener-Policy: same-origin-allow-popups and the
// signing hostname sends unsafe-none on /signin/ (signin_popup.go). No timers, no cookies, no innerHTML.
(function (g) {
  "use strict";

  var TOKEN = /^[A-Za-z0-9_-]{1,256}$/;

  // readFragment parses "#nonce=<n>&key=<k>" strictly: exactly those two fields, once each, base64url values.
  function readFragment(hash) {
    if (typeof hash !== "string" || hash.charAt(0) !== "#") { return null; }
    var parts = hash.slice(1).split("&");
    if (parts.length !== 2) { return null; }
    var m = {};
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf("=");
      if (eq < 1) { return null; }
      var k = parts[i].slice(0, eq);
      var v = parts[i].slice(eq + 1);
      if ((k !== "nonce" && k !== "key") || Object.prototype.hasOwnProperty.call(m, k) || !TOKEN.test(v)) { return null; }
      m[k] = v;
    }
    if (!m.nonce || !m.key) { return null; }
    return { nonce: m.nonce, key: m.key };
  }

  // exactOrigin returns o when it is one exact web origin (scheme://host[:port], no path, no trailing slash).
  function exactOrigin(o) {
    if (typeof o !== "string" || o === "*" || o === "null" || o === "") { return null; }
    var u;
    try { u = new URL(o); } catch (e) { return null; }
    if ((u.protocol !== "https:" && u.protocol !== "http:") || u.origin !== o) { return null; }
    return o;
  }

  // deliver posts {t:"skein-signin", request_id, nonce, cert} to the opener, addressed to guiOrigin only. It refuses
  // (returns false, posts nothing) when the origin is not exact, the certificate's session key is not the key from
  // the fragment, or there is no live opener.
  function deliver(o) {
    if (!o || typeof o !== "object") { return false; }
    var origin = exactOrigin(o.guiOrigin);
    if (!origin) { return false; }
    if (!TOKEN.test(String(o.requestId)) || !TOKEN.test(String(o.nonce)) || typeof o.cert !== "string" || !/^[A-Za-z0-9_-]+$/.test(o.cert)) { return false; }
    if (typeof o.certSessionKey !== "string" || o.certSessionKey !== o.fragmentKey) { return false; }
    var opener = o.opener;
    if (!opener || opener.closed || typeof opener.postMessage !== "function") { return false; }
    opener.postMessage({ t: "skein-signin", request_id: o.requestId, nonce: o.nonce, cert: o.cert }, origin);
    return true;
  }

  // deliverCancel posts {t:"cancel", request_id, nonce} to the opener, addressed to guiOrigin only (G2-FX12), so the GUI
  // can reset the pending sign-in. It carries no certificate and grants nothing; the GUI treats it as "try again", never
  // as a sign-out. Same refusals as deliver: an inexact origin, a malformed id or nonce, or no live opener.
  function deliverCancel(o) {
    if (!o || typeof o !== "object") { return false; }
    var origin = exactOrigin(o.guiOrigin);
    if (!origin || !TOKEN.test(String(o.requestId)) || !TOKEN.test(String(o.nonce))) { return false; }
    var opener = o.opener;
    if (!opener || opener.closed || typeof opener.postMessage !== "function") { return false; }
    opener.postMessage({ t: "cancel", request_id: o.requestId, nonce: o.nonce }, origin);
    return true;
  }

  g.skeinSignInReturn = { readFragment: readFragment, exactOrigin: exactOrigin, deliver: deliver, deliverCancel: deliverCancel };
})(globalThis);
