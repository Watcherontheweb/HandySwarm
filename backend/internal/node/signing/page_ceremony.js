// page_ceremony.js — WebAuthn ceremony helpers for the signing page (G2-42).
// Plain JavaScript, no framework, no dependency. Challenges are typed by a
// prefix inside the hashed bytes (G2-11 rule): SHA-256 over
// "skein-chal-v1:" + type + 0x00 + payload. A ceremony of one type never
// verifies as another. Loaded in the browser it attaches to globalThis as
// skeinPageCeremony; under CommonJS it also sets module.exports.
(function (root) {
  "use strict";

  var CHAL_PREFIX = "skein-chal-v1:";
  var REGISTER_TYPES = ["register", "sheet-recover-register"];
  var ASSERTION_TYPES = ["entry-sign", "session-cert"];
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  function isRegister(type) { return REGISTER_TYPES.indexOf(type) >= 0; }
  function isAssertion(type) { return ASSERTION_TYPES.indexOf(type) >= 0; }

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

  // verifyChallenge checks challenge bytes against the G2-11 rule. It resolves
  // true only when the digest matches exactly.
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

  // runCeremony calls navigator.credentials.create for the registration types
  // and navigator.credentials.get for the assertion types, always with
  // userVerification "required". An unknown type is refused. It resolves to the
  // base64url-encoded result fields.
  function runCeremony(opts) {
    var type = opts.type;
    var challenge = toBytes(opts.challenge);
    var nav = opts.navigator;
    var publicKey = Object.assign({}, opts.publicKey || {}, {
      challenge: challenge,
      userVerification: "required"
    });
    if (isRegister(type)) {
      return Promise.resolve(nav.credentials.create({ publicKey: publicKey }))
        .then(encodeCreateResult);
    }
    if (isAssertion(type)) {
      return Promise.resolve(nav.credentials.get({ publicKey: publicKey }))
        .then(encodeGetResult);
    }
    return Promise.reject(new Error("unknown challenge type"));
  }

  // makeSubmitBody builds the POST /sign/submit body. The signed result is
  // base64url over its JSON encoding.
  function makeSubmitBody(credential, tab, type, result) {
    var enc = new TextEncoder();
    var payload = JSON.stringify({ type: type, result: result });
    return {
      credential: credential,
      tab: tab,
      signed: b64url(enc.encode(payload))
    };
  }

  var api = {
    CHAL_PREFIX: CHAL_PREFIX,
    REGISTER_TYPES: REGISTER_TYPES,
    ASSERTION_TYPES: ASSERTION_TYPES,
    isRegister: isRegister,
    isAssertion: isAssertion,
    b64url: b64url,
    buildChallenge: buildChallenge,
    verifyChallenge: verifyChallenge,
    runCeremony: runCeremony,
    makeSubmitBody: makeSubmitBody
  };

  root.skeinPageCeremony = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
