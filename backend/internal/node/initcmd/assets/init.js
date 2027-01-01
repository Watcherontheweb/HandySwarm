// init.js — browser half of "skein-node init" (G2-53p).
// Plain JavaScript, no framework, no dependency. Loaded in the browser it
// attaches to globalThis as skeinInitPage; under CommonJS it also sets
// module.exports.
(function (root) {
  "use strict";

  var CHAL_PREFIX = "skein-chal-v1:";
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  // b64url encodes bytes as unpadded base64url.
  function b64url(bytes) {
    var out = "";
    var i = 0;
    for (; i + 2 < bytes.length; i += 3) {
      var n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63] + B64[(n >> 6) & 63] + B64[n & 63];
    }
    var rem = bytes.length - i;
    if (rem === 1) {
      var n1 = bytes[i] << 16;
      out += B64[(n1 >> 18) & 63] + B64[(n1 >> 12) & 63];
    } else if (rem === 2) {
      var n2 = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out += B64[(n2 >> 18) & 63] + B64[(n2 >> 12) & 63] + B64[(n2 >> 6) & 63];
    }
    return out;
  }

  function toBytes(value) {
    if (value == null) { return new Uint8Array(0); }
    if (value instanceof Uint8Array) { return value; }
    if (value instanceof ArrayBuffer) { return new Uint8Array(value); }
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    throw new Error("not bytes");
  }

  // buildChallenge returns SHA-256("skein-chal-v1:" + type + 0x00 + payload).
  function buildChallenge(type, payload, crypto) {
    var enc = new TextEncoder();
    var head = enc.encode(CHAL_PREFIX + type);
    var body = toBytes(payload);
    var pre = new Uint8Array(head.length + 1 + body.length);
    pre.set(head, 0);
    pre[head.length] = 0;
    pre.set(body, head.length + 1);
    return crypto.subtle.digest("SHA-256", pre);
  }

  // verifyChallenge checks challenge bytes against the G2-11 rule.
  function verifyChallenge(type, payload, challengeBytes, crypto) {
    return buildChallenge(type, payload, crypto).then(function (buf) {
      var want = new Uint8Array(buf);
      var got = toBytes(challengeBytes);
      if (want.length !== got.length) { return false; }
      for (var i = 0; i < want.length; i++) {
        if (want[i] !== got[i]) { return false; }
      }
      return true;
    });
  }

  function encodeCreateResult(cred) {
    var resp = cred.response || {};
    return {
      credId: b64url(toBytes(cred.rawId != null ? cred.rawId : cred.id)),
      clientDataJSON: b64url(toBytes(resp.clientDataJSON)),
      attestationObject: b64url(toBytes(resp.attestationObject)),
      userHandle: b64url(toBytes(resp.userHandle))
    };
  }

  function encodeGetResult(cred) {
    var resp = cred.response || {};
    return {
      credId: b64url(toBytes(cred.rawId != null ? cred.rawId : cred.id)),
      clientDataJSON: b64url(toBytes(resp.clientDataJSON)),
      authenticatorData: b64url(toBytes(resp.authenticatorData)),
      signature: b64url(toBytes(resp.signature)),
      userHandle: b64url(toBytes(resp.userHandle))
    };
  }

  // b64urlToBytes decodes a base64url string to Uint8Array.
  function b64urlToBytes(str) {
    var s = str.replace(/=+$/, "");
    var extra = s.length % 4;
    if (extra === 1) { throw new Error("bad b64url length"); }
    var out = new Uint8Array(Math.floor(s.length * 3 / 4));
    var o = 0;
    var buf = 0;
    var bits = 0;
    for (var i = 0; i < s.length; i++) {
      var idx = B64.indexOf(s[i]);
      if (idx < 0) { throw new Error("bad b64url char"); }
      buf = (buf << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out[o++] = (buf >> bits) & 0xFF;
      }
    }
    return out;
  }

  function postJSON(url, body, fetchFn) {
    return fetchFn(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "omit",
      body: JSON.stringify(body)
    });
  }

  function run(deps) {
    var doc = deps.document;
    var fetchFn = deps.fetch;
    var nav = deps.navigator;
    var loc = deps.location;
    var crypto = deps.crypto;

    var statusEl = doc.getElementById("status");
    var whatEl = doc.getElementById("what");
    var goBtn = doc.getElementById("go");

    var currentStep = null;

    function showGo() { goBtn.hidden = false; }
    function hideGo() { goBtn.hidden = true; }

    function setStatus(msg) { statusEl.textContent = msg; }
    function setWhat(msg) { whatEl.textContent = msg; }

    function askStep() {
      return postJSON("/init/step", {}, fetchFn).then(function (resp) {
        return resp.json();
      }).then(function (data) {
        render(data);
      });
    }

    function render(data) {
      currentStep = data;
      if (data.step === "register") {
        setWhat("Create the owner passkey for this household");
        showGo();
      } else if (data.step === "sign") {
        if (typeof data.hash !== "string" || !/^[0-9a-f]{64}$/.test(data.hash)) {
          setStatus("This request does not match what it says it signs");
          hideGo();
          return undefined;
        }
        // The payload is the entry hash as its 64 hex characters (wauthn.Challenge(EntrySign, []byte(hash))).
        var hashBytes = new TextEncoder().encode(data.hash);
        return verifyChallenge("entry-sign", hashBytes, b64urlToBytes(data.challenge), crypto).then(function (ok) {
          if (!ok) {
            setStatus("This request does not match what it says it signs");
            hideGo();
            return;
          }
          setWhat("Sign: " + data.what + " " + data.hash.substring(0, 12));
          showGo();
        });
      } else if (data.step === "wait") {
        setWhat(data.message);
        goBtn.textContent = "Continue";
        showGo();
      } else if (data.step === "done") {
        setStatus("Setup is complete. Go back to the terminal.");
        hideGo();
      }
    }

    function doRegister() {
      var rp = { id: currentStep.rp_id, name: currentStep.rp_name };
      var user = {
        id: b64urlToBytes(currentStep.user_id),
        name: currentStep.user_name,
        displayName: currentStep.user_name
      };
      var challenge = b64urlToBytes(currentStep.challenge);
      return Promise.resolve(nav.credentials.create({
        publicKey: {
          rp: rp,
          user: user,
          challenge: challenge,
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
            { type: "public-key", alg: -257 }
          ],
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required"
          },
          attestation: "none",
          timeout: 300000
        }
      })).then(encodeCreateResult).then(function (result) {
        return postJSON("/init/register", {
          client_data_json: result.clientDataJSON,
          attestation_object: result.attestationObject
        }, fetchFn);
      }).then(function (resp) {
        if (!resp.ok) {
          return resp.json().then(function (e) {
            setStatus(e.error || "Registration failed");
            showGo();
          });
        }
        return askStep();
      });
    }

    function doSign() {
      var challenge = b64urlToBytes(currentStep.challenge);
      var credId = b64urlToBytes(currentStep.cred_id);
      return Promise.resolve(nav.credentials.get({
        publicKey: {
          challenge: challenge,
          rpId: loc.hostname,
          allowCredentials: [{ type: "public-key", id: credId }],
          userVerification: "required",
          timeout: 300000
        }
      })).then(encodeGetResult).then(function (result) {
        return postJSON("/init/sign", {
          cred_id: currentStep.cred_id,
          client_data_json: result.clientDataJSON,
          authenticator_data: result.authenticatorData,
          signature: result.signature,
          user_handle: result.userHandle || ""
        }, fetchFn);
      }).then(function (resp) {
        if (!resp.ok) {
          return resp.json().then(function (e) {
            setStatus(e.error || "Signing failed");
            showGo();
          });
        }
        return askStep();
      });
    }

    function onGoClick() {
      if (!currentStep) { return; }
      if (currentStep.step === "register") {
        doRegister().catch(function (err) {
          setStatus(err.message || "Error");
          showGo();
        });
      } else if (currentStep.step === "sign") {
        doSign().catch(function (err) {
          setStatus(err.message || "Error");
          showGo();
        });
      } else if (currentStep.step === "wait") {
        askStep().catch(function (err) {
          setStatus(err.message || "Error");
          showGo();
        });
      }
    }

    goBtn.addEventListener("click", onGoClick);
    return askStep();
  }

  function boot(deps) {
    deps = deps || (typeof globalThis !== "undefined" ? globalThis : this);
    var loc = deps.location;
    if (!loc || loc.pathname !== "/init") { return Promise.resolve(); }
    return run(deps);
  }

  var api = {
    b64url: b64url,
    toBytes: toBytes,
    b64urlToBytes: b64urlToBytes,
    buildChallenge: buildChallenge,
    verifyChallenge: verifyChallenge,
    encodeCreateResult: encodeCreateResult,
    encodeGetResult: encodeGetResult,
    boot: boot,
    run: run
  };

  root.skeinInitPage = api;
  // In the browser (not under node --test), start on load. The page loads this script at the end of <body>.
  if (typeof window !== "undefined" && root === window && root.document) { boot(root); }
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
