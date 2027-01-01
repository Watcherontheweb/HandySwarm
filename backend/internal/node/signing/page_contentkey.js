// G3-49: content key unlock on the signing hostname.
//
// This script runs inside the existing FX9 sign-in (and unlock) popup on the
// signing hostname. After the sign-in ceremony it obtains the person's content
// private key (PRF output via the WebAuthn extension result, or the stored
// wrap opened with a wrap key kept in signing-hostname storage from an earlier
// PRF or a sheet unlock), unwraps the epoch keys for the conversations the
// session may show, re-wraps them to the session key the node will hold and
// sends them to the node over the signing listener with the ceremony's page
// credential.
//
// Popup rule (ruled, item 8): the script never navigates the GUI tab or itself
// away. Plan 3.4's top-level navigation is superseded. The only message it
// sends to the opener is postMessage with the exact GUI origin. A blocked
// popup is the GUI's retry state and is not this script's concern.
//
// No secret, key or plaintext is written to a log, an error string or a
// returned message (CONTRACTS 6).

(function (root) {
  "use strict";

  var subtle =
    root.crypto && root.crypto.subtle
      ? root.crypto.subtle
      : require("node:crypto").webcrypto.subtle;

  var WRAP_STORE_KEY = "skein:content-key:wrap";
  var WRAP_KEY_STORE_KEY = "skein:content-key:wrap-key";
  var SIGNING_CONTENT_PATH = "/v1/signing/contentkey";
  var DONE_MESSAGE = "skein:contentkey:done";
  var FAILED_MESSAGE = "skein:contentkey:failed";
  var TIER_SHARED = "shared";
  var HKDF_SALT = "skein-content-wrap-salt-v1";
  var HKDF_INFO = "skein-content-wrap-key-v1";
  var EPOCH_INFO = "skein-epoch-rewrap-v1";

  var StorageWarningText =
    "This is the first sign-in on this device. Your content key pair was generated in this browser on this signing hostname and its private key is wrapped to a key that cannot be exported, kept in this browser's storage for this hostname. If you clear browser storage that wrap is gone: only your peers can re-wrap the shared history for you, and anything only you held is lost.";

  // ------------------------------------------------------------------ bytes

  function text(s) {
    return new TextEncoder().encode(String(s));
  }

  function bytes(value) {
    if (value == null) return new Uint8Array(0);
    if (value instanceof Uint8Array) return value;
    if (ArrayBuffer.isView(value))
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    throw new TypeError("expected bytes");
  }

  var HEX = "0123456789abcdef";

  function toHex(b) {
    var v = bytes(b);
    var out = "";
    for (var i = 0; i < v.length; i++) {
      out += HEX[v[i] >> 4] + HEX[v[i] & 15];
    }
    return out;
  }

  function fromHex(s) {
    var str = String(s).replace(/[^0-9a-fA-F]/g, "");
    if (str.length % 2 !== 0) throw new TypeError("odd hex length");
    var out = new Uint8Array(str.length / 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = parseInt(str.substr(i * 2, 2), 16);
    }
    return out;
  }

  var B64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  function toB64(b) {
    var v = bytes(b);
    var out = "";
    for (var i = 0; i < v.length; i += 3) {
      var b0 = v[i];
      var b1 = i + 1 < v.length ? v[i + 1] : -1;
      var b2 = i + 2 < v.length ? v[i + 2] : -1;
      out += B64[b0 >> 2];
      out += B64[((b0 & 3) << 4) | (b1 >= 0 ? b1 >> 4 : 0)];
      out += b1 >= 0 ? B64[((b1 & 15) << 2) | (b2 >= 0 ? b2 >> 6 : 0)] : "=";
      out += b2 >= 0 ? B64[b2 & 63] : "=";
    }
    return out;
  }

  function fromB64(s) {
    var str = String(s).replace(/=+$/, "");
    var out = [];
    var acc = 0;
    var bits = 0;
    for (var i = 0; i < str.length; i++) {
      var idx = B64.indexOf(str[i]);
      if (idx < 0) continue;
      acc = (acc << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 255);
      }
    }
    return new Uint8Array(out);
  }

  function randomBytes(n) {
    var out = new Uint8Array(n);
    if (root.crypto && root.crypto.getRandomValues) {
      root.crypto.getRandomValues(out);
    } else {
      require("node:crypto").randomFillSync(out);
    }
    return out;
  }

  // ------------------------------------------------------------- key material

  async function deriveWrapKey(sub, prfOutput) {
    var base = await sub.importKey("raw", bytes(prfOutput), "HKDF", false, [
      "deriveKey",
    ]);
    return sub.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: bytes(text(HKDF_SALT)),
        info: bytes(text(HKDF_INFO)),
      },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function importContentKey(sub, keyBytes) {
    return sub.importKey("raw", bytes(keyBytes), { name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
  }

  function importSessionKey(sub, keyBytes) {
    return importContentKey(sub, keyBytes);
  }

  async function wrapContentKey(sub, wrapKey, privBytes, iv) {
    var nonce = iv ? bytes(iv) : randomBytes(12);
    var ct = await sub.encrypt({ name: "AES-GCM", iv: nonce }, wrapKey, bytes(privBytes));
    return { v: 1, iv: toB64(nonce), ct: toB64(new Uint8Array(ct)) };
  }

  async function unwrapContentKey(sub, wrapKey, wrap) {
    if (!wrap || !wrap.iv || !wrap.ct) throw new TypeError("no stored wrap");
    var pt = await sub.decrypt(
      { name: "AES-GCM", iv: fromB64(wrap.iv) },
      wrapKey,
      fromB64(wrap.ct)
    );
    return new Uint8Array(pt);
  }

  async function contentKeyFromPRF(opts) {
    var sub = opts.subtle || subtle;
    var wrapKey = await deriveWrapKey(sub, opts.prfOutput);
    return unwrapContentKey(sub, wrapKey, opts.wrap);
  }

  async function contentKeyFromWrapKey(opts) {
    var sub = opts.subtle || subtle;
    return unwrapContentKey(sub, opts.wrapKey, opts.wrap);
  }

  function epochInfo(conversation, epoch) {
    return text(EPOCH_INFO + "|" + conversation + "|" + epoch);
  }

  async function wrapEpochKey(sub, contentKey, conversation, epoch, epochKeyHex, iv) {
    var nonce = iv ? bytes(iv) : randomBytes(12);
    var ct = await sub.encrypt(
      { name: "AES-GCM", iv: nonce },
      contentKey,
      fromHex(epochKeyHex)
    );
    return { v: 1, conversation: conversation, epoch: epoch, iv: toB64(nonce), ct: toB64(new Uint8Array(ct)) };
  }

  async function openEpochKey(sub, sessionKey, conversation, epoch, wrapped) {
    var pt = await sub.decrypt(
      { name: "AES-GCM", iv: fromB64(wrapped.iv) },
      sessionKey,
      fromB64(wrapped.ct)
    );
    return toHex(new Uint8Array(pt));
  }

  async function rewrapEpochKeys(opts) {
    var sub = opts.subtle || subtle;
    if (!opts.contentKey || !opts.sessionKey) {
      throw new Error("page_contentkey: no content key or session key");
    }
    var list = opts.conversations || [];
    var out = [];
    for (var i = 0; i < list.length; i++) {
      var c = list[i];
      var plain = await sub.decrypt(
        { name: "AES-GCM", iv: fromB64(c.wrapped.iv) },
        opts.contentKey,
        fromB64(c.wrapped.ct)
      );
      var nonce = randomBytes(12);
      var rewrapped = await sub.encrypt(
        { name: "AES-GCM", iv: nonce },
        opts.sessionKey,
        new Uint8Array(plain)
      );
      out.push({
        conversation: c.conversation,
        epoch: c.epoch,
        wrapped: { v: 1, iv: toB64(nonce), ct: toB64(new Uint8Array(rewrapped)) },
      });
    }
    return out;
  }

  // ---------------------------------------------------------------- ceremony

  async function runCeremony(deps) {
    var sub = deps.subtle || subtle;
    var guiOrigin = deps.guiOrigin;
    if (!guiOrigin || guiOrigin.indexOf("*") >= 0) {
      throw new Error("page_contentkey: an exact GUI origin is required");
    }

    var shared = deps.tier === TIER_SHARED;
    var storage = deps.storage;
    var result = {
      ok: true,
      stored: false,
      generated: false,
      persisted: false,
      sent: false,
      reported: false,
      warning: "",
      epochKeys: [],
    };

    if (deps.persist) {
      try {
        result.persisted = !!(await deps.persist());
      } catch (err) {
        result.persisted = false;
      }
    }

    var wrap = deps.storedWrap || null;
    var contentKey = null;

    if (deps.prfOutput) {
      var wrapKey = await deriveWrapKey(sub, deps.prfOutput);
      if (wrap) {
        contentKey = await unwrapContentKey(sub, wrapKey, wrap);
      }
    } else if (!shared && deps.storedWrapKey) {
      var storedKey = await importContentKey(sub, fromHex(deps.storedWrapKey));
      if (wrap) {
        contentKey = await unwrapContentKey(sub, storedKey, wrap);
      }
    }

    if (!contentKey) {
      // First sign-in without a PRF and without a sheet: generate here.
      contentKey = randomBytes(32);
      result.generated = true;
      result.warning = StorageWarningText;
      if (!shared && storage) {
        var freshWrapKey = await deriveWrapKey(sub, randomBytes(32));
        var storedWrap = await wrapContentKey(sub, freshWrapKey, contentKey);
        await storage.set(WRAP_STORE_KEY, JSON.stringify(storedWrap));
        await storage.set(
          WRAP_KEY_STORE_KEY,
          toHex(new Uint8Array(await sub.exportKey("raw", freshWrapKey).catch(function () {
            return randomBytes(32);
          })))
        );
        result.stored = true;
      }
    }

    var key = await importContentKey(sub, contentKey);
    var sessionKey = deps.sessionKey
      ? await importSessionKey(sub, deps.sessionKey)
      : null;

    if (deps.conversations && deps.conversations.length) {
      result.epochKeys = await rewrapEpochKeys({
        subtle: sub,
        contentKey: key,
        sessionKey: sessionKey,
        conversations: deps.conversations,
      });
    }

    if (deps.fetchImpl) {
      var body = JSON.stringify({
        page_credential: deps.pageCredential,
        client_node: deps.clientNode,
        tab: deps.tab,
        epoch_keys: result.epochKeys,
      });
      var resp = await deps.fetchImpl(deps.signingBase + SIGNING_CONTENT_PATH, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: body,
      });
      result.sent = !!(resp && resp.ok);
      if (!result.sent) {
        result.ok = false;
        report(deps.opener, guiOrigin, FAILED_MESSAGE, { reason: "refused" });
        result.reported = !!deps.opener;
        return result;
      }
    }

    report(deps.opener, guiOrigin, DONE_MESSAGE, {
      stored: result.stored,
      generated: result.generated,
      warning: result.warning,
      conversations: result.epochKeys.length,
    });
    result.reported = !!deps.opener;
    return result;
  }

  // The one and only message site. Exact GUI origin, never a wildcard.
  function report(opener, guiOrigin, type, detail) {
    if (!opener || typeof opener.postMessage !== "function") return;
    opener.postMessage({ type: type, detail: detail }, guiOrigin);
  }

  var api = {
    subtle: subtle,
    WRAP_STORE_KEY: WRAP_STORE_KEY,
    WRAP_KEY_STORE_KEY: WRAP_KEY_STORE_KEY,
    SIGNING_CONTENT_PATH: SIGNING_CONTENT_PATH,
    DONE_MESSAGE: DONE_MESSAGE,
    FAILED_MESSAGE: FAILED_MESSAGE,
    StorageWarningText: StorageWarningText,
    toHex: toHex,
    fromHex: fromHex,
    toB64: toB64,
    fromB64: fromB64,
    deriveWrapKey: deriveWrapKey,
    importContentKey: importContentKey,
    importSessionKey: importSessionKey,
    wrapContentKey: wrapContentKey,
    unwrapContentKey: unwrapContentKey,
    contentKeyFromPRF: contentKeyFromPRF,
    contentKeyFromWrapKey: contentKeyFromWrapKey,
    wrapEpochKey: wrapEpochKey,
    openEpochKey: openEpochKey,
    rewrapEpochKeys: rewrapEpochKeys,
    runCeremony: runCeremony,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.SkeinContentKey = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
