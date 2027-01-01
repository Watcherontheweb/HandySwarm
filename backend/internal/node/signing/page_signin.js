// page_signin.js — the signing page's session-cert ceremony (G2-46, plan 3.6, amended by FX9: popup sign-in).
// Plain JavaScript, no dependency. It acts only on paths under /signin/.
//
// The GUI opens https://<signing host>/signin/<request id>#nonce=<n>&key=<session public key> in a popup on a user
// click. This page reads the fragment once (page_signin_return.js readFragment), clears it from history, exchanges
// the nonce for a page credential bound to this tab, fetches the certificate the node built (the page never proposes
// a field), decodes it strictly, shows it as text, and has the passkey sign the session-cert challenge. After the node
// accepts the assertion it hands the certificate back to the opener with skeinSignInReturn.deliver, addressed only to
// the GUI origin in the node's /signin/request answer (the node's recorded request), never to "*" or an origin from
// the URL, the fragment, the page, the opener or a message. Then it says "Signed in. You can close this window." and
// closes. A cancel tells the node (/signin/cancel) and then the opener ({t:"cancel"}, skeinSignInReturn.deliverCancel,
// same exact origin) so the GUI can reset the pending sign-in (G2-FX12).
//
// Redress defences as G2-42: nothing preselected, Enter does nothing, buttons enabled only after focus and a pointer or
// touch movement. No timers, no cookies, text nodes only; fetch uses cache "no-store".
(function (root) {
  "use strict";

  var TAB_KEY = "skein.signin.tab";
  var CRED_KEY = "skein.signin.credential";
  var NONCE_KEY = "skein.signin.nonce";
  var KEY_KEY = "skein.signin.key";
  var NOTHING = "nothing to sign here";
  var NO_OPENER = "Open this page from the app.";
  var NO_RETURN = "This sign-in cannot return to the app.";
  var REFUSED = "The sign-in was refused.";
  var UNREADABLE = "This sign-in cannot be shown safely; signing is disabled.";
  var DONE = "Signed in. You can close this window.";
  var CANCELLED = "Sign-in cancelled. You can close this window.";
  var NOT_REACHED = "Signed in, but this window could not reach the app. Close it and try again.";
  var CERT_PREFIX = "skein-session-cert-v1";
  var MAX_FIELD = 4096;
  var B64U = /^[A-Za-z0-9_-]*$/;

  function isSignInPath(p) { return typeof p === "string" && p.indexOf("/signin/") === 0; }

  function defaultDeps() {
    var w = root;
    return {
      document: w.document, location: w.location, history: w.history, sessionStorage: w.sessionStorage,
      fetch: w.fetch ? w.fetch.bind(w) : null, crypto: w.crypto, navigator: w.navigator,
      opener: w.opener, isTop: w.top === w.self, close: function () { w.close(); },
      isClosed: function () { try { return !!w.closed; } catch (e) { return false; } }
    };
  }

  function fromB64u(s) {
    if (typeof s !== "string" || !B64U.test(s) || s.length % 4 === 1) { throw new Error("bad base64url"); }
    var bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  // decodeCert reads session.CertPreimage bytes strictly: the prefix and 0x00, seven length-prefixed fields
  // (session id, session public key, principal, node, client node, device tier, personal-to), issued_at and fold
  // position as big-endian uint64, then the scope as length-prefixed strings in strictly increasing order. Truncation,
  // oversized or non-UTF-8 fields, numbers past 2^53, and duplicate or unsorted scope entries are refused.
  function decodeCert(bytes) {
    if (!(bytes instanceof Uint8Array)) { throw new Error("cert: not bytes"); }
    var utf8 = new TextDecoder("utf-8", { fatal: true });
    var pos = 0;
    function need(n) { if (n < 0 || pos + n > bytes.length) { throw new Error("cert: truncated"); } }
    function u64() {
      need(8);
      var hi = 0; var lo = 0;
      for (var i = 0; i < 4; i++) { hi = hi * 256 + bytes[pos + i]; lo = lo * 256 + bytes[pos + 4 + i]; }
      pos += 8;
      if (hi >= 0x200000) { throw new Error("cert: number too large"); }
      return hi * 4294967296 + lo;
    }
    function field() {
      var n = u64();
      if (n > MAX_FIELD) { throw new Error("cert: field too long"); }
      need(n);
      var b = bytes.slice(pos, pos + n);
      pos += n;
      return b;
    }
    function text() { return utf8.decode(field()); }
    var head = new TextEncoder().encode(CERT_PREFIX);
    need(head.length + 1);
    for (var i = 0; i < head.length; i++) { if (bytes[i] !== head[i]) { throw new Error("cert: bad prefix"); } }
    if (bytes[head.length] !== 0) { throw new Error("cert: bad prefix"); }
    pos = head.length + 1;
    var c = { sessionId: text(), sessionPub: field(), principal: text(), node: text(), clientNode: text(), deviceTier: text(),
      personalTo: text() };
    c.issuedAtMs = u64();
    c.foldPos = u64();
    c.scope = [];
    while (pos < bytes.length) {
      var s = text();
      if (c.scope.length > 0 && !(c.scope[c.scope.length - 1] < s)) { throw new Error("cert: scope not strictly sorted"); }
      c.scope.push(s);
    }
    return c;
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

  function makeTab(crypto) {
    var b = new Uint8Array(16);
    crypto.getRandomValues(b);
    var hex = "";
    for (var i = 0; i < b.length; i++) { hex += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return hex;
  }

  function el(doc, tag, id, text) {
    var e = doc.createElement(tag);
    if (id) { e.id = id; }
    if (text !== undefined) { e.appendChild(doc.createTextNode(text)); }
    return e;
  }

  // Presentation only: language and theme never affect the sign-in request or its verification.
  // BEGIN DISPLAY TRANSLATIONS
  var WORDS = {"zh":{"Sign in with passkey":"使用通行密钥登录","Loading your sign-in details…":"正在加载登录详情…","Check these details, then sign in with your passkey.":"请核对以下详情，然后使用通行密钥登录。","Check these details. Move your pointer or tap this window to enable the buttons.":"请核对以下详情。移动指针或轻触此窗口即可启用按钮。","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"正在等待您的通行密钥。出现提示时，请使用指纹、面容、PIN 码或安全密钥。","Finishing sign-in…":"正在完成登录…","Signed in. You can close this window.":"已登录。您可以关闭此窗口。","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"已取消登录。关闭此窗口以返回 HandySwarm，然后重试或使用密码。","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"未使用通行密钥。请求可能已取消，或未找到匹配的通行密钥。请重试，或取消后使用密码。","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"登录被拒绝。请关闭此窗口，从 HandySwarm 重新开始，或使用密码。","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"无法安全地显示此登录请求，因此已禁用签名。请关闭此窗口，并从 HandySwarm 重新开始。","There is no sign-in request in this window. Close it and start from HandySwarm.":"此窗口中没有登录请求。请关闭此窗口，并从 HandySwarm 开始登录。","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"请从 HandySwarm 打开此页面进行登录。关闭此窗口，然后在应用中选择使用通行密钥登录。","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"此浏览器窗口无法使用通行密钥登录。请关闭此窗口，改用用户名和密码登录。","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"您的通行密钥已被接受，但此窗口无法返回 HandySwarm。请关闭此窗口并重试。","Account":"账户","Device type":"设备类型","Allows":"允许的操作","Security details":"安全详情","Session key":"会话密钥","HandySwarm computer":"HandySwarm 计算机","This device":"此设备","Issued":"签发时间","Personal device owner":"个人设备所有者","Content":"内容","Low-risk tools":"低风险工具","Medium-risk tools":"中风险工具","None":"无","Close this window":"关闭此窗口","If this window stays open, close it using your browser.":"如果此窗口仍然打开，请使用浏览器关闭它。","Ready to confirm":"等待确认","Waiting for your passkey":"正在等待您的通行密钥","Sign-in cancelled":"登录已取消","No passkey used":"未使用通行密钥","Unable to sign in":"无法登录","Signed in":"已登录","Cancel":"取消","Try again":"重试","Shared computer":"共享电脑","My own device":"我自己的设备","Chat":"聊天"},"fr":{"Sign in with passkey":"Se connecter avec une clé d’accès","Loading your sign-in details…":"Chargement des détails de connexion…","Check these details, then sign in with your passkey.":"Vérifiez ces informations, puis connectez-vous avec votre clé d’accès.","Check these details. Move your pointer or tap this window to enable the buttons.":"Vérifiez ces informations. Déplacez le pointeur ou touchez cette fenêtre pour activer les boutons.","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"En attente de votre clé d’accès. Utilisez votre empreinte, votre visage, votre code PIN ou votre clé de sécurité lorsque vous y êtes invité.","Finishing sign-in…":"Finalisation de la connexion…","Signed in. You can close this window.":"Vous êtes connecté. Vous pouvez fermer cette fenêtre.","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"Connexion annulée. Fermez cette fenêtre pour revenir à HandySwarm, puis réessayez ou utilisez votre mot de passe.","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"Aucune clé d’accès n’a été utilisée. La demande a peut-être été annulée ou aucune clé correspondante n’a été trouvée. Réessayez ou annulez pour utiliser votre mot de passe.","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"La connexion a été refusée. Fermez cette fenêtre et recommencez depuis HandySwarm, ou utilisez votre mot de passe.","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"Cette connexion ne peut pas être affichée en toute sécurité ; la signature est désactivée. Fermez cette fenêtre et recommencez depuis HandySwarm.","There is no sign-in request in this window. Close it and start from HandySwarm.":"Cette fenêtre ne contient aucune demande de connexion. Fermez-la et commencez depuis HandySwarm.","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"Ouvrez cette page depuis HandySwarm pour vous connecter. Fermez cette fenêtre, puis choisissez la connexion par clé d’accès dans l’application.","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"La connexion par clé d’accès n’est pas disponible dans cette fenêtre. Fermez-la et connectez-vous avec votre nom d’utilisateur et votre mot de passe.","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"Votre clé d’accès a été acceptée, mais cette fenêtre n’a pas pu revenir à HandySwarm. Fermez cette fenêtre et réessayez.","Account":"Compte","Device type":"Type d’appareil","Allows":"Autorisations","Security details":"Détails de sécurité","Session key":"Clé de session","HandySwarm computer":"Ordinateur HandySwarm","This device":"Cet appareil","Issued":"Émis le","Personal device owner":"Propriétaire de l’appareil personnel","Content":"Contenu","Low-risk tools":"Outils à faible risque","Medium-risk tools":"Outils à risque moyen","None":"Aucun","Close this window":"Fermer cette fenêtre","If this window stays open, close it using your browser.":"Si cette fenêtre reste ouverte, fermez-la avec votre navigateur.","Ready to confirm":"Prêt à confirmer","Waiting for your passkey":"En attente de votre clé d’accès","Sign-in cancelled":"Connexion annulée","No passkey used":"Aucune clé d’accès utilisée","Unable to sign in":"Connexion impossible","Signed in":"Connecté","Cancel":"Annuler","Try again":"Réessayer","Shared computer":"Ordinateur partagé","My own device":"Mon propre appareil","Chat":"Discuter"},"ja":{"Sign in with passkey":"パスキーでログイン","Loading your sign-in details…":"ログインの詳細を読み込んでいます…","Check these details, then sign in with your passkey.":"以下の内容を確認してから、パスキーでログインしてください。","Check these details. Move your pointer or tap this window to enable the buttons.":"以下の内容を確認してください。ポインターを動かすか、このウィンドウをタップするとボタンが有効になります。","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"パスキーを待っています。指示が表示されたら、指紋、顔、PIN、またはセキュリティキーを使用してください。","Finishing sign-in…":"ログインを完了しています…","Signed in. You can close this window.":"ログインしました。このウィンドウを閉じてかまいません。","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"ログインをキャンセルしました。このウィンドウを閉じて HandySwarm に戻り、もう一度試すか、パスワードを使用してください。","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"パスキーは使用されませんでした。リクエストがキャンセルされたか、一致するパスキーが見つかりませんでした。もう一度試すか、キャンセルしてパスワードを使用してください。","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"ログインが拒否されました。このウィンドウを閉じて HandySwarm からやり直すか、パスワードを使用してください。","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"このログインを安全に表示できないため、署名は無効になっています。このウィンドウを閉じて、HandySwarm からやり直してください。","There is no sign-in request in this window. Close it and start from HandySwarm.":"このウィンドウにはログインリクエストがありません。閉じて、HandySwarm から開始してください。","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"ログインするには、HandySwarm からこのページを開いてください。このウィンドウを閉じ、アプリでパスキーによるログインを選択してください。","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"このブラウザーウィンドウではパスキーでログインできません。このウィンドウを閉じて、ユーザー名とパスワードでログインしてください。","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"パスキーは承認されましたが、このウィンドウから HandySwarm に戻れませんでした。このウィンドウを閉じて、もう一度お試しください。","Account":"アカウント","Device type":"デバイスの種類","Allows":"許可される操作","Security details":"セキュリティの詳細","Session key":"セッションキー","HandySwarm computer":"HandySwarm のコンピューター","This device":"このデバイス","Issued":"発行日時","Personal device owner":"個人デバイスの所有者","Content":"コンテンツ","Low-risk tools":"低リスクのツール","Medium-risk tools":"中リスクのツール","None":"なし","Close this window":"このウィンドウを閉じる","If this window stays open, close it using your browser.":"このウィンドウが開いたままの場合は、ブラウザーで閉じてください。","Ready to confirm":"確認してください","Waiting for your passkey":"パスキーを待っています","Sign-in cancelled":"ログインをキャンセルしました","No passkey used":"パスキーが使用されませんでした","Unable to sign in":"ログインできません","Signed in":"ログインしました","Cancel":"キャンセル","Try again":"もう一度試す","Shared computer":"共有コンピュータ","My own device":"自分のデバイス","Chat":"チャット"},"ko":{"Sign in with passkey":"패스키로 로그인","Loading your sign-in details…":"로그인 정보를 불러오는 중…","Check these details, then sign in with your passkey.":"아래 정보를 확인한 다음 패스키로 로그인하세요.","Check these details. Move your pointer or tap this window to enable the buttons.":"아래 정보를 확인하세요. 포인터를 움직이거나 이 창을 탭하면 버튼이 활성화됩니다.","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"패스키를 기다리는 중입니다. 요청이 표시되면 지문, 얼굴, PIN 또는 보안 키를 사용하세요.","Finishing sign-in…":"로그인을 완료하는 중…","Signed in. You can close this window.":"로그인되었습니다. 이 창을 닫아도 됩니다.","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"로그인이 취소되었습니다. 이 창을 닫고 HandySwarm으로 돌아가 다시 시도하거나 비밀번호를 사용하세요.","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"패스키가 사용되지 않았습니다. 요청이 취소되었거나 일치하는 패스키를 찾지 못했을 수 있습니다. 다시 시도하거나 취소하고 비밀번호를 사용하세요.","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"로그인이 거부되었습니다. 이 창을 닫고 HandySwarm에서 다시 시작하거나 비밀번호를 사용하세요.","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"이 로그인 요청을 안전하게 표시할 수 없어 서명이 비활성화되었습니다. 이 창을 닫고 HandySwarm에서 다시 시작하세요.","There is no sign-in request in this window. Close it and start from HandySwarm.":"이 창에는 로그인 요청이 없습니다. 이 창을 닫고 HandySwarm에서 시작하세요.","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"로그인하려면 HandySwarm에서 이 페이지를 여세요. 이 창을 닫은 다음 앱에서 패스키 로그인을 선택하세요.","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"이 브라우저 창에서는 패스키로 로그인할 수 없습니다. 이 창을 닫고 사용자 이름과 비밀번호로 로그인하세요.","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"패스키가 승인되었지만 이 창에서 HandySwarm으로 돌아갈 수 없습니다. 이 창을 닫고 다시 시도하세요.","Account":"계정","Device type":"기기 유형","Allows":"허용되는 작업","Security details":"보안 세부 정보","Session key":"세션 키","HandySwarm computer":"HandySwarm 컴퓨터","This device":"이 기기","Issued":"발급 시각","Personal device owner":"개인 기기 소유자","Content":"콘텐츠","Low-risk tools":"저위험 도구","Medium-risk tools":"중위험 도구","None":"없음","Close this window":"이 창 닫기","If this window stays open, close it using your browser.":"이 창이 계속 열려 있으면 브라우저에서 닫으세요.","Ready to confirm":"확인 준비 완료","Waiting for your passkey":"패스키 확인 대기 중","Sign-in cancelled":"로그인 취소됨","No passkey used":"패스키를 사용하지 않음","Unable to sign in":"로그인할 수 없음","Signed in":"로그인됨","Cancel":"취소","Try again":"다시 시도","Shared computer":"공유 컴퓨터","My own device":"내 개인 기기","Chat":"채팅"},"es":{"Sign in with passkey":"Iniciar sesión con llave de acceso","Loading your sign-in details…":"Cargando los detalles de inicio de sesión…","Check these details, then sign in with your passkey.":"Revisa estos detalles y luego inicia sesión con tu llave de acceso.","Check these details. Move your pointer or tap this window to enable the buttons.":"Revisa estos detalles. Mueve el puntero o toca esta ventana para activar los botones.","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"Esperando tu llave de acceso. Cuando se te solicite, usa tu huella, tu rostro, tu PIN o tu llave de seguridad.","Finishing sign-in…":"Finalizando el inicio de sesión…","Signed in. You can close this window.":"Has iniciado sesión. Puedes cerrar esta ventana.","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"Inicio de sesión cancelado. Cierra esta ventana para volver a HandySwarm e inténtalo de nuevo o usa tu contraseña.","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"No se usó ninguna llave de acceso. Puede que se haya cancelado la solicitud o que no se haya encontrado una llave compatible. Inténtalo de nuevo o cancela y usa tu contraseña.","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"Se rechazó el inicio de sesión. Cierra esta ventana y vuelve a empezar desde HandySwarm, o usa tu contraseña.","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"Este inicio de sesión no se puede mostrar de forma segura; la firma está desactivada. Cierra esta ventana y vuelve a empezar desde HandySwarm.","There is no sign-in request in this window. Close it and start from HandySwarm.":"No hay ninguna solicitud de inicio de sesión en esta ventana. Ciérrala y empieza desde HandySwarm.","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"Abre esta página desde HandySwarm para iniciar sesión. Cierra esta ventana y elige iniciar sesión con llave de acceso en la aplicación.","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"El inicio de sesión con llave de acceso no está disponible en esta ventana. Ciérrala e inicia sesión con tu nombre de usuario y contraseña.","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"Se aceptó tu llave de acceso, pero esta ventana no pudo volver a HandySwarm. Cierra esta ventana e inténtalo de nuevo.","Account":"Cuenta","Device type":"Tipo de dispositivo","Allows":"Permisos","Security details":"Detalles de seguridad","Session key":"Clave de sesión","HandySwarm computer":"Computadora de HandySwarm","This device":"Este dispositivo","Issued":"Emitido","Personal device owner":"Propietario del dispositivo personal","Content":"Contenido","Low-risk tools":"Herramientas de bajo riesgo","Medium-risk tools":"Herramientas de riesgo medio","None":"Ninguno","Close this window":"Cerrar esta ventana","If this window stays open, close it using your browser.":"Si esta ventana sigue abierta, ciérrala desde el navegador.","Ready to confirm":"Listo para confirmar","Waiting for your passkey":"Esperando tu clave de acceso","Sign-in cancelled":"Inicio de sesión cancelado","No passkey used":"No se usó ninguna llave de acceso","Unable to sign in":"No se puede iniciar sesión","Signed in":"Sesión iniciada","Cancel":"Cancelar","Try again":"Intentar de nuevo","Shared computer":"Computadora compartida","My own device":"Mi propio dispositivo","Chat":"Conversación"},"de":{"Sign in with passkey":"Mit Passkey anmelden","Loading your sign-in details…":"Anmeldedaten werden geladen…","Check these details, then sign in with your passkey.":"Prüfen Sie diese Angaben und melden Sie sich dann mit Ihrem Passkey an.","Check these details. Move your pointer or tap this window to enable the buttons.":"Prüfen Sie diese Angaben. Bewegen Sie den Mauszeiger oder tippen Sie auf dieses Fenster, um die Schaltflächen zu aktivieren.","Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked.":"Warten auf Ihren Passkey. Verwenden Sie bei Aufforderung Ihren Fingerabdruck, Ihr Gesicht, Ihre PIN oder Ihren Sicherheitsschlüssel.","Finishing sign-in…":"Anmeldung wird abgeschlossen…","Signed in. You can close this window.":"Sie sind angemeldet. Sie können dieses Fenster schließen.","Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password.":"Anmeldung abgebrochen. Schließen Sie dieses Fenster, um zu HandySwarm zurückzukehren. Versuchen Sie es erneut oder verwenden Sie Ihr Passwort.","No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password.":"Es wurde kein Passkey verwendet. Möglicherweise wurde die Anfrage abgebrochen oder kein passender Passkey gefunden. Versuchen Sie es erneut oder brechen Sie ab und verwenden Sie Ihr Passwort.","The sign-in was refused. Close this window and start again from HandySwarm, or use your password.":"Die Anmeldung wurde abgelehnt. Schließen Sie dieses Fenster und beginnen Sie in HandySwarm erneut, oder verwenden Sie Ihr Passwort.","This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm.":"Diese Anmeldung kann nicht sicher angezeigt werden; das Signieren ist deaktiviert. Schließen Sie dieses Fenster und beginnen Sie in HandySwarm erneut.","There is no sign-in request in this window. Close it and start from HandySwarm.":"In diesem Fenster gibt es keine Anmeldeanfrage. Schließen Sie es und beginnen Sie in HandySwarm.","Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app.":"Öffnen Sie diese Seite zum Anmelden über HandySwarm. Schließen Sie dieses Fenster und wählen Sie in der App die Anmeldung mit Passkey.","Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":"In diesem Browserfenster ist keine Anmeldung mit Passkey möglich. Schließen Sie dieses Fenster und melden Sie sich stattdessen mit Benutzername und Passwort an.","Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again.":"Ihr Passkey wurde akzeptiert, aber dieses Fenster konnte nicht zu HandySwarm zurückkehren. Schließen Sie dieses Fenster und versuchen Sie es erneut.","Account":"Konto","Device type":"Gerätetyp","Allows":"Erlaubt","Security details":"Sicherheitsdetails","Session key":"Sitzungsschlüssel","HandySwarm computer":"HandySwarm-Computer","This device":"Dieses Gerät","Issued":"Ausgestellt","Personal device owner":"Besitzer des persönlichen Geräts","Content":"Inhalte","Low-risk tools":"Werkzeuge mit geringem Risiko","Medium-risk tools":"Werkzeuge mit mittlerem Risiko","None":"Keine","Close this window":"Dieses Fenster schließen","If this window stays open, close it using your browser.":"Wenn dieses Fenster offen bleibt, schließen Sie es über Ihren Browser.","Ready to confirm":"Bereit zur Bestätigung","Waiting for your passkey":"Warten auf Ihren Passkey","Sign-in cancelled":"Anmeldung abgebrochen","No passkey used":"Kein Passkey verwendet","Unable to sign in":"Anmeldung nicht möglich","Signed in":"Angemeldet","Cancel":"Abbrechen","Try again":"Erneut versuchen","Shared computer":"Gemeinsam genutzter Computer","My own device":"Mein eigenes Gerät","Chat":"Chat"}};
  // END DISPLAY TRANSLATIONS
  var language = "en";
  function normalized(v) {
    if (typeof v !== "string") { return null; }
    var base = v.toLowerCase().split(/[-_]/)[0];
    return base === "en" || Object.prototype.hasOwnProperty.call(WORDS, base) ? base : null;
  }
  function tr(key) {
    if (language !== "en" && WORDS[language] && Object.prototype.hasOwnProperty.call(WORDS[language], key)) { return WORDS[language][key]; }
    return key;
  }

  function buildUI(doc, app) {
    var ui = {};
    app.setAttribute("data-signin-page", "");
    if (doc.documentElement) {
      doc.documentElement.setAttribute("data-signin-shell", "");
      doc.documentElement.setAttribute("data-theme", "dark");
    }
    var brand = el(doc, "div", "signin-brand");
    var logoTemplate = doc.getElementById("signin-logo-template");
    if (logoTemplate && logoTemplate.content) {
      brand.appendChild(logoTemplate.content.cloneNode(true));
    }
    brand.appendChild(el(doc, "span", null, "HandySwarm"));
    app.appendChild(brand);
    ui.heading = el(doc, "h1", "signin-heading", tr("Sign in with passkey"));
    if (app.children && app.children.length) {
      var oldHeading = null;
      for (var i = 0; i < app.children.length; i++) {
        if (app.children[i].tagName === "H1") { oldHeading = app.children[i]; }
      }
      if (oldHeading) {
        ui.heading = oldHeading;
        oldHeading.id = "signin-heading";
        oldHeading.textContent = tr("Sign in with passkey");
        app.appendChild(oldHeading);
      } else { app.appendChild(ui.heading); }
    } else { app.appendChild(ui.heading); }

    ui.summary = el(doc, "dl", "signin-summary");
    ui.summary.hidden = true;
    app.appendChild(ui.summary);
    ui.details = el(doc, "details", "signin-details");
    ui.details.hidden = true;
    ui.detailsTitle = el(doc, "summary", null, tr("Security details"));
    ui.detailsList = el(doc, "dl", "signin-security");
    ui.details.appendChild(ui.detailsTitle);
    ui.details.appendChild(ui.detailsList);
    app.appendChild(ui.details);

    ui.notice = el(doc, "div", "signin-notice");
    ui.notice.setAttribute("role", "status");
    ui.notice.setAttribute("aria-live", "polite");
    ui.notice.setAttribute("aria-atomic", "true");
    var indicator = el(doc, "span", "signin-indicator");
    indicator.setAttribute("aria-hidden", "true");
    ui.notice.appendChild(indicator);
    var copy = el(doc, "div", null);
    ui.statusTitle = el(doc, "p", "signin-status-title");
    ui.status = el(doc, "p", "signin-status");
    copy.appendChild(ui.statusTitle);
    copy.appendChild(ui.status);
    ui.notice.appendChild(copy);
    app.appendChild(ui.notice);

    ui.actions = el(doc, "div", "signin-actions");
    ui.actions.hidden = true;
    app.appendChild(ui.actions);
    ui.cancel = el(doc, "button", "signin-cancel", tr("Cancel"));
    ui.approve = el(doc, "button", "signin-approve", tr("Sign in with passkey"));
    [ui.approve, ui.cancel].forEach(function (b) { b.type = "button"; b.disabled = true; ui.actions.appendChild(b); });
    ui.back = el(doc, "button", "signin-back", tr("Close this window"));
    ui.back.type = "button";
    ui.back.hidden = true;
    app.appendChild(ui.back);
    ui.fields = [];
    ui.doc = doc;
    return ui;
  }

  // Canonical messages stay internal; only their displayed wording is translated.
  function describe(msg) {
    switch (msg) {
      case NOTHING: return ["error", "Unable to sign in", "There is no sign-in request in this window. Close it and start from HandySwarm."];
      case NO_OPENER: return ["error", "Unable to sign in", "Open this page from HandySwarm to sign in. Close this window, then choose Sign in with a passkey in the app."];
      case NO_RETURN:
      case UNREADABLE: return ["error", "Unable to sign in", "This sign-in cannot be shown safely; signing is disabled. Close this window and start again from HandySwarm."];
      case REFUSED: return ["error", "Unable to sign in", "The sign-in was refused. Close this window and start again from HandySwarm, or use your password."];
      case DONE: return ["success", "Signed in", DONE];
      case CANCELLED: return ["neutral", "Sign-in cancelled", "Sign-in cancelled. Close this window to return to HandySwarm and try again or use your password."];
      case NOT_REACHED: return ["warning", "Unable to sign in", "Your passkey was accepted, but this window could not return to HandySwarm. Close this window and try again."];
      case "Waiting for your passkey...": return ["waiting", "Waiting for your passkey", "Waiting for your passkey. Use your fingerprint, face, PIN or security key when asked."];
      case "Finishing sign-in…": return ["waiting", "Signed in", "Finishing sign-in…"];
      case "Loading your sign-in details…": return ["waiting", "", "Loading your sign-in details…"];
      case "No passkey could be used in this window. Close this window and sign in with your username and password instead, or try again.":
        return ["warning", "No passkey used", "No passkey was used. The request may have been cancelled, or no matching passkey was found. Try again, or cancel and use your password."];
      case "Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.":
        return ["warning", "Unable to sign in", msg];
      case "Check these details, then move your pointer in this window to enable Sign in with passkey.":
        return ["ready", "Ready to confirm", "Check these details. Move your pointer or tap this window to enable the buttons."];
      default: return ["ready", "Ready to confirm", msg];
    }
  }
  function renderStatus(ui) {
    if (ui.message === undefined) { return; }
    var d = describe(ui.message);
    if (ui.message === "Finishing sign-in…") { d[1] = ""; }
    ui.notice.setAttribute("data-state", d[0]);
    ui.statusTitle.textContent = d[1] ? tr(d[1]) : "";
    ui.statusTitle.hidden = !d[1];
    ui.status.textContent = tr(d[2]);
    var terminal = [NOTHING, NO_OPENER, NO_RETURN, UNREADABLE, REFUSED, DONE, CANCELLED, NOT_REACHED].indexOf(ui.message) !== -1;
    ui.back.hidden = !terminal;
    if (ui.message === NOTHING || ui.message === NO_OPENER || ui.message === NO_RETURN || ui.message === UNREADABLE || ui.message === REFUSED) {
      ui.summary.hidden = true;
      ui.details.hidden = true;
    }
    if (ui.message === DONE || ui.message === CANCELLED) {
      ui.details.hidden = true;
    }
    ui.approve.textContent = ui.message === "No passkey could be used in this window. Close this window and sign in with your username and password instead, or try again."
      ? tr("Try again") : tr("Sign in with passkey");
  }
  function setStatus(ui, msg) { ui.message = msg; renderStatus(ui); }
  function renderFields(ui) {
    ui.heading.textContent = tr("Sign in with passkey");
    ui.cancel.textContent = tr("Cancel");
    ui.back.textContent = tr("Close this window");
    ui.detailsTitle.textContent = tr("Security details");
    ui.doc.title = tr("Sign in with passkey") + " · HandySwarm";
    if (ui.doc.documentElement) { ui.doc.documentElement.setAttribute("lang", language); }
    ui.fields.forEach(function (f) {
      f.dt.textContent = tr(f.label);
      f.dd.textContent = f.value();
    });
    renderStatus(ui);
  }

  function closeWhenDone(deps, ui, msg) {
    setStatus(ui, msg);
    try { deps.close(); } catch (e) { /* the browser may refuse to close a tab it did not open */ }
    var closed = false;
    try { closed = typeof deps.isClosed === "function" ? !!deps.isClosed() : false; } catch (e) { closed = false; }
    // If the browser kept the window open, say so in the page language, beside the Close this window button.
    if (!closed && ui.closeHint) { ui.closeHint.textContent = tr("If this window stays open, close it using your browser."); }
  }

  function hex(buf) {
    var b = new Uint8Array(buf); var out = "";
    for (var i = 0; i < b.length; i++) { out += (b[i] < 16 ? "0" : "") + b[i].toString(16); }
    return out;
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

  function forget(store) { [CRED_KEY, NONCE_KEY, KEY_KEY].forEach(function (k) { store.removeItem(k); }); }

  function boot(given) {
    var deps = given || defaultDeps();
    if (!deps.location || !isSignInPath(deps.location.pathname)) { return Promise.resolve(); }
    var ret = root.skeinSignInReturn;
    var ceremony = root.skeinPageCeremony;
    var doc = deps.document;
    var app = doc.getElementById("app") || doc.body;
    language = normalized(deps.navigator && deps.navigator.language) || "en";
    var ui = buildUI(doc, app);
    renderFields(ui);
    ui.closeHint = el(doc, "p", "signin-close-hint", "");
    ui.closeHint.id = "signin-close-hint";
    ui.closeHint.setAttribute("role", "status");
    app.appendChild(ui.closeHint);
    ui.back.addEventListener("click", function () {
      deps.close();
      ui.closeHint.textContent = tr("If this window stays open, close it using your browser.");
    });

    var hash = deps.location.hash || "";
    var frag = ret ? ret.readFragment(hash) : null;
    if (hash !== "") { deps.history.replaceState(null, "", deps.location.pathname); }

    if (!deps.opener || deps.isTop !== true) { setStatus(ui, NO_OPENER); return Promise.resolve(); }
    if (!ret || !ceremony) { setStatus(ui, NO_RETURN); return Promise.resolve(); }
    var guiOrigin = null;

    var store = deps.sessionStorage;
    var tab = store.getItem(TAB_KEY);
    if (!tab) { tab = makeTab(deps.crypto); store.setItem(TAB_KEY, tab); }

    // Redress: enabled only after focus and a pointer or touch movement; Enter never acts.
    var focused = false; var moved = false; var ready = false; var busy = false;
    var PROMPT_READY = "Check these details, then sign in with your passkey.";
    var PROMPT_MOVE = "Check these details, then move your pointer in this window to enable Sign in with passkey.";
    var NO_WEBAUTHN = "Passkey sign-in isn't available in this browser window. Close this window and sign in with your username and password instead.";
    var NO_PASSKEY_USED = "No passkey could be used in this window. Close this window and sign in with your username and password instead, or try again.";
    function hasWebAuthn() {
      return !!(deps.navigator && deps.navigator.credentials && typeof deps.navigator.credentials.get === "function");
    }
    function maybeEnable() {
      if (focused && moved && ready && !busy) {
        ui.approve.disabled = false;
        ui.cancel.disabled = false;
        if (ui.message === PROMPT_MOVE) { setStatus(ui, PROMPT_READY); }
      }
    }
    // Focus does not bubble and a window focus is dispatched to the window, so listen in the capture phase and on the
    // window as well, and count a document that already has focus (a popup opened by a click usually does) (G2-61).
    var onFocus = function () { focused = true; maybeEnable(); };
    var onMove = function () { moved = true; maybeEnable(); };
    doc.addEventListener("focus", onFocus, true);
    if (typeof root.addEventListener === "function" && root.document === doc) {
      root.addEventListener("focus", onFocus);
      root.addEventListener("pointermove", onMove);
      root.addEventListener("mousemove", onMove);
    }
    if (typeof doc.hasFocus === "function" && doc.hasFocus()) { onFocus(); }
    ["pointermove", "mousemove", "touchmove", "touchstart", "pointerdown", "pointerenter", "mouseover"].forEach(function (t) { doc.addEventListener(t, onMove); });
    doc.addEventListener("keydown", function (ev) { if (ev && ev.key === "Enter") { ev.preventDefault(); return; } onMove(); });
    function lock() { busy = true; ui.approve.disabled = true; ui.cancel.disabled = true; }
    function refuse(msg) { lock(); ui.actions.hidden = true; closeWhenDone(deps, ui, msg); }

    var credential = ""; var nonce = ""; var key = ""; var view = null;
    if (typeof root.addEventListener === "function" && root.document === doc) {
      root.addEventListener("message", function (ev) {
        if (!guiOrigin || ev.source !== deps.opener || ev.origin !== guiOrigin) { return; }
        var m = ev.data;
        if (!m || m.t !== "skein-display-preferences") { return; }
        var chosen = normalized(m.lang);
        if (chosen) { language = chosen; }
        if (doc.documentElement && (m.theme === "dark" || m.theme === "light")) { doc.documentElement.setAttribute("data-theme", m.theme); }
        renderFields(ui);
      });
    }

    function show(data) {
      var certBytes; var challenge; var cert;
      try {
        if (!data || data.kind !== "signin" || data.challenge_type !== "session-cert" || typeof data.request_id !== "string") { throw new Error("shape"); }
        certBytes = fromB64u(data.cert);
        challenge = fromB64u(data.challenge);
        cert = decodeCert(certBytes);
      } catch (e) { refuse(UNREADABLE); return null; }
      if (cert.sessionPub.length === 0 || cert.clientNode === "" || ceremony.b64url(cert.sessionPub) !== key || data.tier !== cert.deviceTier) { refuse(UNREADABLE); return null; }
      guiOrigin = guiOriginOf(data.gui_origin);
      if (!guiOrigin) { refuse(NO_RETURN); return null; }
      return Promise.all([ceremony.verifyChallenge("session-cert", certBytes, challenge, deps.crypto),
        deps.crypto.subtle.digest("SHA-256", cert.sessionPub)]).then(function (r) {
        if (!r[0]) { refuse(UNREADABLE); return; }
        var scopeWords = { "content": "Content", "chat": "Chat", "tool.low": "Low-risk tools", "tool.medium": "Medium-risk tools",
          "chat.turn": "Chat", "content.read": "Content" };
        function literal(v) { return function () { return v; }; }
        function add(list, label, value) {
          var f = { label: label, value: value, dt: el(doc, "dt", null, ""), dd: el(doc, "dd", null, "") };
          list.appendChild(f.dt); list.appendChild(f.dd); ui.fields.push(f);
        }
        add(ui.summary, "Account", literal(cert.principal));
        add(ui.summary, "Device type", function () {
          return cert.deviceTier === "shared" ? tr("Shared computer") : cert.deviceTier === "personal" ? tr("My own device") : cert.deviceTier;
        });
        if (cert.personalTo) { add(ui.summary, "Personal device owner", literal(cert.personalTo)); }
        add(ui.summary, "Allows", function () {
          if (!cert.scope.length) { return tr("None"); }
          return cert.scope.map(function (v) { return Object.prototype.hasOwnProperty.call(scopeWords, v) ? tr(scopeWords[v]) : v; }).join(", ");
        });
        add(ui.detailsList, "HandySwarm computer", literal(cert.node));
        add(ui.detailsList, "This device", literal(cert.clientNode));
        add(ui.detailsList, "Session key", literal(hex(r[1]).slice(0, 16)));
        add(ui.detailsList, "Issued", function () {
          var date = new Date(cert.issuedAtMs);
          try { return date.toLocaleString(language, { dateStyle: "medium", timeStyle: "short" }); }
          catch (e) { return date.toISOString(); }
        });
        // Preserve the exact signed permissions alongside their readable names.
        add(ui.detailsList, "Allows", literal(cert.scope.join(", ")));
        renderFields(ui);
        ui.details.hidden = false;
        try {
          if (deps.opener && typeof deps.opener.postMessage === "function") {
            deps.opener.postMessage({ t: "skein-display-request" }, guiOrigin);
          }
        } catch (e) { /* The browser language remains available. */ }
        ui.summary.hidden = false;
        ui.actions.hidden = false;
        view = { requestId: data.request_id, certB64: data.cert, challenge: challenge, sessionKey: ceremony.b64url(cert.sessionPub) };
        if (!hasWebAuthn()) {
          ui.approve.hidden = true;
          ui.cancel.disabled = false;
          setStatus(ui, NO_WEBAUTHN);
          return;
        }
        setStatus(ui, focused && moved ? PROMPT_READY : PROMPT_MOVE);
        ready = true;
        maybeEnable();
      });
    }

    ui.approve.addEventListener("click", function () {
      if (ui.approve.disabled || !view) { return; }
      if (!hasWebAuthn()) { setStatus(ui, NO_WEBAUTHN); return; }
      busy = true;
      ui.approve.disabled = true;
      ui.cancel.disabled = false;
      setStatus(ui, "Waiting for your passkey...");
      ceremony.runCeremony({ type: "session-cert", challenge: view.challenge, navigator: deps.navigator, publicKey: { timeout: 30000 } })
        .then(function (result) {
          lock();
          setStatus(ui, "Finishing sign-in…");
          var assertion = ceremony.b64url(new TextEncoder().encode(JSON.stringify({ type: "session-cert", result: result })));
          return post(deps, "/signin/submit", { credential: credential, tab: tab, cert: view.certB64, assertion: assertion })
            .then(function (res) {
              if (!res.ok || !res.data || res.data.done !== true) { refuse(REFUSED); return; }
              forget(store);
              ui.actions.hidden = true;
              // The sign-in is done at the node; a refused delivery is reported, never cancelled.
              if (!ret.deliver({ opener: deps.opener, guiOrigin: guiOrigin, requestId: view.requestId, nonce: nonce, cert: view.certB64,
                certSessionKey: view.sessionKey, fragmentKey: key })) { setStatus(ui, NOT_REACHED); return; }
              closeWhenDone(deps, ui, DONE);
            }, function () { refuse(REFUSED); });
        }, function () {
          if (ui.actions.hidden) { return; }
          busy = false;
          setStatus(ui, NO_PASSKEY_USED);
          maybeEnable();
        });
    });

    ui.cancel.addEventListener("click", function () {
      if (ui.cancel.disabled) { return; }
      lock();
      post(deps, "/signin/cancel", { credential: credential, tab: tab }).then(function () {}, function () {}).then(function () {
        forget(store);
        ui.actions.hidden = true;
        if (view) { ret.deliverCancel({ opener: deps.opener, guiOrigin: guiOrigin, requestId: view.requestId, nonce: nonce }); }
        closeWhenDone(deps, ui, CANCELLED);
      });
    });

    function request() {
      return post(deps, "/signin/request", { credential: credential, tab: tab }).then(function (res) {
        if (!res.ok) { forget(store); refuse(REFUSED); return; }
        return show(res.data);
      });
    }

    var failed = function () { refuse(REFUSED); };
    if (frag) {
      setStatus(ui, "Loading your sign-in details…");
      nonce = frag.nonce; key = frag.key;
      return post(deps, "/signin/exchange", { nonce: nonce, tab: tab }).then(function (res) {
        if (!res.ok || !res.data || typeof res.data.credential !== "string" || res.data.kind !== "signin") { refuse(REFUSED); return; }
        credential = res.data.credential;
        store.setItem(CRED_KEY, credential);
        store.setItem(NONCE_KEY, nonce);
        store.setItem(KEY_KEY, key);
        return request();
      }).then(null, failed);
    }
    credential = store.getItem(CRED_KEY) || "";
    nonce = store.getItem(NONCE_KEY) || "";
    key = store.getItem(KEY_KEY) || "";
    if (credential && nonce && key) { return request().then(null, failed); }
    setStatus(ui, NOTHING);
    return Promise.resolve();
  }

  root.skeinSignInPage = {
    boot: boot, decodeCert: decodeCert, isSignInPath: isSignInPath, TAB_KEY: TAB_KEY, CRED_KEY: CRED_KEY, NOTHING: NOTHING,
    NO_OPENER: NO_OPENER, NO_RETURN: NO_RETURN, NOT_REACHED: NOT_REACHED, DONE: DONE, CANCELLED: CANCELLED
  };
  if (root.document && root.location && isSignInPath(root.location.pathname)) { boot(); }
})(typeof globalThis !== "undefined" ? globalThis : this);
