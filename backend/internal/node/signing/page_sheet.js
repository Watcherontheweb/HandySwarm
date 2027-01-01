// page_sheet.js — recovery sheet words and key derivation for the signing page (plan 3.9 page path). A port of the
// sheet package: 34 words of 11 bits over seed | generation | household fingerprint and a 2 byte checksum, and
// HKDF-SHA256 derivation of the Ed25519 signing key and the X25519 recipient. Everything here works on bytes in
// memory and makes no request; callers wipe the seeds when done. Loaded in the browser it attaches to globalThis as
// skeinPageSheet.
(function (root) {
  "use strict";

  var WORDS = 34;
  var BITS = 11;
  var SEED = 32;
  var PAYLOAD = 44;
  var CHECKSUM = 2;
  var STREAM = 47;
  var CHECK_TAG = "skein-sheet-words-v1";
  var FP_TAG = "skein-household-fp-v1";
  var INFO = "skein-sheet-v1";
  // PKCS#8 prefixes for a raw 32 byte Ed25519 and X25519 private key.
  var ED_PKCS8 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
  var X_PKCS8 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];

  function sheetError(code) {
    var e = new Error("sheet: " + code);
    e.name = "SheetError";
    e.code = code;
    return e;
  }

  function utf8(s) { return new TextEncoder().encode(s); }

  function concat(parts) {
    var n = 0;
    for (var i = 0; i < parts.length; i++) { n += parts[i].length; }
    var out = new Uint8Array(n);
    var off = 0;
    for (var j = 0; j < parts.length; j++) { out.set(parts[j], off); off += parts[j].length; }
    return out;
  }

  function wipe(b) { if (b && typeof b.fill === "function") { b.fill(0); } }

  function sha256(subtle, bytes) {
    return subtle.digest("SHA-256", bytes).then(function (buf) { return new Uint8Array(buf); });
  }

  function checksum(subtle, payload) {
    return sha256(subtle, concat([utf8(CHECK_TAG), payload])).then(function (sum) { return sum.slice(0, CHECKSUM); });
  }

  function readBits(stream, off) {
    var v = 0;
    for (var i = 0; i < BITS; i++) {
      var bit = off + i;
      v = (v << 1) | ((stream[bit >> 3] >> (7 - (bit & 7))) & 1);
    }
    return v;
  }

  function writeBits(stream, off, v) {
    for (var i = 0; i < BITS; i++) {
      var bit = off + i;
      if ((v >> (BITS - 1 - i)) & 1) { stream[bit >> 3] |= 1 << (7 - (bit & 7)); }
    }
  }

  function checkList(list) {
    if (!list || list.length !== 2048) { throw sheetError("word list"); }
  }

  // splitWords splits typed text into words on any whitespace.
  function splitWords(text) {
    var t = String(text || "").trim();
    return t === "" ? [] : t.split(/\s+/);
  }

  // decodeWords reads 34 words into { seed, generation, fingerprint }. The caller wipes seed.
  function decodeWords(words, list, subtle) {
    checkList(list);
    if (!words || words.length !== WORDS) { return Promise.reject(sheetError("length")); }
    var index = new Map();
    for (var i = 0; i < list.length; i++) { index.set(list[i], i); }
    var stream = new Uint8Array(STREAM);
    for (var j = 0; j < WORDS; j++) {
      var w = String(words[j]).trim().toLowerCase();
      if (!index.has(w)) { wipe(stream); return Promise.reject(sheetError("unknown word " + (j + 1))); }
      writeBits(stream, j * BITS, index.get(w));
    }
    return checksum(subtle, stream.slice(0, PAYLOAD)).then(function (want) {
      var ok = want[0] === stream[PAYLOAD] && want[1] === stream[PAYLOAD + 1] && stream[STREAM - 1] === 0;
      if (!ok) { wipe(stream); throw sheetError("checksum"); }
      var out = {
        seed: stream.slice(0, SEED),
        generation: new DataView(stream.buffer).getUint32(SEED, false),
        fingerprint: stream.slice(SEED + 4, PAYLOAD)
      };
      wipe(stream);
      return out;
    });
  }

  // encodeWords renders seed, generation and fingerprint as 34 words.
  function encodeWords(seed, generation, fingerprint, list, subtle) {
    checkList(list);
    if (!seed || seed.length !== SEED || !fingerprint || fingerprint.length !== 8) { return Promise.reject(sheetError("payload")); }
    var stream = new Uint8Array(STREAM);
    stream.set(seed, 0);
    new DataView(stream.buffer).setUint32(SEED, generation, false);
    stream.set(fingerprint, SEED + 4);
    return checksum(subtle, stream.slice(0, PAYLOAD)).then(function (sum) {
      stream.set(sum, PAYLOAD);
      var words = [];
      for (var i = 0; i < WORDS; i++) { words.push(list[readBits(stream, i * BITS)]); }
      wipe(stream);
      return words;
    });
  }

  function householdFingerprint(householdID, subtle) {
    return sha256(subtle, concat([utf8(FP_TAG), utf8(householdID)])).then(function (sum) { return sum.slice(0, 8); });
  }

  function info(household, generation, label) {
    var gen = new Uint8Array(4);
    new DataView(gen.buffer).setUint32(0, generation, false);
    var z = new Uint8Array([0]);
    return concat([utf8(INFO), z, utf8(household), z, gen, z, utf8(label)]);
  }

  function deriveBytes(subtle, seed, household, generation, label) {
    return subtle.importKey("raw", seed, "HKDF", false, ["deriveBits"]).then(function (k) {
      return subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: info(household, generation, label) }, k, 256);
    }).then(function (bits) { return new Uint8Array(bits); });
  }

  function fromB64url(s) {
    var bin = atob(String(s).replace(/-/g, "+").replace(/_/g, "/"));
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  // publicOf imports a raw private key through PKCS#8, reads its public key and drops the extractable copy.
  function publicOf(subtle, prefix, priv, alg, usages) {
    var pk8 = concat([new Uint8Array(prefix), priv]);
    return subtle.importKey("pkcs8", pk8, { name: alg }, true, usages).then(function (k) {
      return subtle.exportKey("jwk", k);
    }).then(function (jwk) {
      var pub = fromB64url(jwk.x);
      jwk.d = "";
      return { pub: pub, pk8: pk8 };
    });
  }

  // deriveKeys derives the sheet keys of generation: signPub (32 bytes), signKey (a non-extractable Ed25519
  // CryptoKey) and recipient (the X25519 public key). No private key bytes are returned.
  function deriveKeys(seed, household, generation, subtle) {
    if (!seed || seed.length !== SEED) { return Promise.reject(sheetError("seed")); }
    var out = {};
    var signRaw; var ageRaw;
    return deriveBytes(subtle, seed, household, generation, "sign").then(function (b) {
      signRaw = b;
      return publicOf(subtle, ED_PKCS8, signRaw, "Ed25519", ["sign"]);
    }).then(function (p) {
      out.signPub = p.pub;
      return subtle.importKey("pkcs8", p.pk8, { name: "Ed25519" }, false, ["sign"]).then(function (k) {
        wipe(p.pk8);
        out.signKey = k;
      });
    }).then(function () {
      return deriveBytes(subtle, seed, household, generation, "age");
    }).then(function (b) {
      ageRaw = b;
      return publicOf(subtle, X_PKCS8, ageRaw, "X25519", ["deriveBits"]);
    }).then(function (p) {
      wipe(p.pk8);
      out.recipient = p.pub;
      return out;
    }).finally(function () { wipe(signRaw); wipe(ageRaw); });
  }

  function sign(key, bytes, subtle) {
    return subtle.sign({ name: "Ed25519" }, key, bytes).then(function (s) { return new Uint8Array(s); });
  }

  var api = {
    WORDS: WORDS,
    splitWords: splitWords,
    decodeWords: decodeWords,
    encodeWords: encodeWords,
    householdFingerprint: householdFingerprint,
    deriveKeys: deriveKeys,
    sign: sign,
    wipe: wipe
  };
  root.skeinPageSheet = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
