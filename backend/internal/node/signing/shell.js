// shell.js is the launcher for the signing page. The page itself (page.js and its
// decode and ceremony modules, G2-42) is loaded by the script tags before this
// one; this file only starts it, or the sheet recovery registration page
// (page_recover.js) or the page path of sheet recovery (page_recover_sheet.js) on
// their own paths. It makes no request of its own.
(function () {
  "use strict";
  var recover = globalThis.skeinRecoverPage;
  if (recover && globalThis.location && recover.isRecoverPath(globalThis.location.pathname)) {
    recover.boot();
    return;
  }
  var recoverSheet = globalThis.skeinRecoverSheetPage;
  if (recoverSheet && globalThis.location && recoverSheet.isPath(globalThis.location.pathname)) {
    recoverSheet.boot();
    return;
  }
  var page = globalThis.skeinSigningPage;
  if (page && typeof page.boot === "function") {
    page.boot();
  }
})();
