// page_guard.js — loaded before G2-42's page.js (G2-46). On a path under /signin/ the sign-in ceremony
// (page_signin.js) owns the page, so it sets window.skeinSignInPath = true; G2-42's entry flow must then exit
// silently (no request, nothing rendered). Everywhere else the flag is false. No request, no storage, no timers.
(function (root) {
  "use strict";
  var loc = root.location;
  var path = loc && typeof loc.pathname === "string" ? loc.pathname : "";
  root.skeinSignInPath = path.indexOf("/signin/") === 0;
})(typeof globalThis !== "undefined" ? globalThis : this);
