// page_decode.js — strict canonical entry decoding and entry hashing for the
// signing page (G2-42). Plain JavaScript, no framework, no dependency. It
// refuses duplicate keys, trailing data and non-integer numbers, as canon
// does. Loaded in the browser it attaches to globalThis as skeinPageDecode;
// under CommonJS it also sets module.exports.
(function (root) {
  "use strict";

  var ENTRY_PREFIX = "skein-entry-v1:";

  // Backslash is built from its code point so this file carries no escaped
  // character literals at all.
  var BS = String.fromCharCode(92);
  var CH_BS = 8;
  var CH_FF = 12;
  var CH_LF = 10;
  var CH_CR = 13;
  var CH_TAB = 9;

  function decodeError(msg) {
    var e = new Error(msg);
    e.name = "DecodeError";
    return e;
  }

  function parseString(s, i) {
    if (s.charAt(i) !== '"') { throw decodeError("expected string"); }
    i++;
    var out = "";
    while (i < s.length) {
      var c = s.charAt(i);
      if (c === '"') { return { value: out, end: i + 1 }; }
      if (c === BS) {
        i++;
        var e = s.charAt(i);
        if (e === '"') { out += '"'; i++; }
        else if (e === BS) { out += BS; i++; }
        else if (e === "/") { out += "/"; i++; }
        else if (e === "b") { out += String.fromCharCode(CH_BS); i++; }
        else if (e === "f") { out += String.fromCharCode(CH_FF); i++; }
        else if (e === "n") { out += String.fromCharCode(CH_LF); i++; }
        else if (e === "r") { out += String.fromCharCode(CH_CR); i++; }
        else if (e === "t") { out += String.fromCharCode(CH_TAB); i++; }
        else if (e === "u") {
          var hex = s.slice(i + 1, i + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) { throw decodeError("bad unicode escape"); }
          out += String.fromCharCode(parseInt(hex, 16));
          i += 5;
        } else { throw decodeError("bad escape"); }
      } else {
        out += c;
        i++;
      }
    }
    throw decodeError("unterminated string");
  }

  function parseNumber(s, i) {
    var start = i;
    if (s.charAt(i) === "-") { i++; }
    var digits = "";
    while (i < s.length && s.charAt(i) >= "0" && s.charAt(i) <= "9") {
      digits += s.charAt(i);
      i++;
    }
    if (digits === "") { throw decodeError("expected number"); }
    if (i < s.length) {
      var c = s.charAt(i);
      if (c === "." || c === "e" || c === "E" || c === "+") {
        throw decodeError("non-integer number refused");
      }
    }
    var n = Number(s.slice(start, i));
    if (!Number.isSafeInteger(n)) { throw decodeError("number out of range"); }
    return { value: n, end: i };
  }

  function parseValue(s, i) {
    var c = s.charAt(i);
    if (c === "{") { return parseObject(s, i); }
    if (c === "[") { return parseArray(s, i); }
    if (c === '"') { return parseString(s, i); }
    if (c === "t") {
      if (s.startsWith("true", i)) { return { value: true, end: i + 4 }; }
      throw decodeError("unexpected character");
    }
    if (c === "f") {
      if (s.startsWith("false", i)) { return { value: false, end: i + 5 }; }
      throw decodeError("unexpected character");
    }
    if (c === "n") {
      if (s.startsWith("null", i)) { return { value: null, end: i + 4 }; }
      throw decodeError("unexpected character");
    }
    if (c === "-" || (c >= "0" && c <= "9")) { return parseNumber(s, i); }
    throw decodeError("unexpected character");
  }

  function parseObject(s, i) {
    i++;
    var obj = Object.create(null);
    if (s.charAt(i) === "}") { return { value: obj, end: i + 1 }; }
    for (;;) {
      var key = parseString(s, i);
      i = key.end;
      if (s.charAt(i) !== ":") { throw decodeError("expected colon"); }
      i++;
      var v = parseValue(s, i);
      i = v.end;
      if (Object.prototype.hasOwnProperty.call(obj, key.value)) {
        throw decodeError("duplicate key");
      }
      obj[key.value] = v.value;
      if (s.charAt(i) === ",") { i++; continue; }
      if (s.charAt(i) === "}") { return { value: obj, end: i + 1 }; }
      throw decodeError("expected comma or brace");
    }
  }

  function parseArray(s, i) {
    i++;
    var arr = [];
    if (s.charAt(i) === "]") { return { value: arr, end: i + 1 }; }
    for (;;) {
      var v = parseValue(s, i);
      i = v.end;
      arr.push(v.value);
      if (s.charAt(i) === ",") { i++; continue; }
      if (s.charAt(i) === "]") { return { value: arr, end: i + 1 }; }
      throw decodeError("expected comma or bracket");
    }
  }

  // decodeStrict parses canonical text. No whitespace is allowed anywhere, so
  // trailing data and stray spaces are both refused.
  function decodeStrict(text) {
    var r = parseValue(text, 0);
    if (r.end !== text.length) { throw decodeError("trailing data"); }
    return r.value;
  }

  function escapeString(s) {
    var out = "";
    for (var i = 0; i < s.length; i++) {
      var c = s.charAt(i);
      var code = s.charCodeAt(i);
      if (c === '"') { out += BS + '"'; }
      else if (c === BS) { out += BS + BS; }
      else if (code < 0x20) {
        out += BS + "u00" + code.toString(16).padStart(2, "0");
      } else {
        out += c;
      }
    }
    return out;
  }

  // encodeCanonical serialises a value canonically: object keys sorted by code
  // unit, no whitespace, integers only. Non-integer numbers are refused.
  function encodeCanonical(value) {
    if (value === null) { return "null"; }
    if (typeof value === "boolean") { return value ? "true" : "false"; }
    if (typeof value === "number") {
      if (!Number.isInteger(value)) { throw decodeError("non-integer number refused"); }
      return String(value);
    }
    if (typeof value === "string") { return "\"" + escapeString(value) + "\""; }
    if (Array.isArray(value)) {
      var parts = [];
      for (var i = 0; i < value.length; i++) { parts.push(encodeCanonical(value[i])); }
      return "[" + parts.join(",") + "]";
    }
    if (typeof value === "object") {
      var keys = Object.keys(value).sort();
      var kv = [];
      for (var j = 0; j < keys.length; j++) {
        kv.push("\"" + escapeString(keys[j]) + "\":" + encodeCanonical(value[keys[j]]));
      }
      return "{" + kv.join(",") + "}";
    }
    throw decodeError("unsupported value");
  }

  // entryPreimage returns the bytes hashed for an entry: the prefix, the kind,
  // a 0x00 separator and the canonical bytes of the entry with signatures
  // removed.
  function entryPreimage(kind, entry) {
    var copy = {};
    var keys = Object.keys(entry);
    for (var i = 0; i < keys.length; i++) {
      if (keys[i] !== "signatures") { copy[keys[i]] = entry[keys[i]]; }
    }
    var canonical = encodeCanonical(copy);
    var enc = new TextEncoder();
    var head = enc.encode(ENTRY_PREFIX + kind);
    var body = enc.encode(canonical);
    var out = new Uint8Array(head.length + 1 + body.length);
    out.set(head, 0);
    out[head.length] = 0;
    out.set(body, head.length + 1);
    return out;
  }

  function toHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  // entryHash returns the hex SHA-256 of the entry preimage.
  function entryHash(kind, entry, crypto) {
    return crypto.subtle.digest("SHA-256", entryPreimage(kind, entry)).then(function (buf) {
      return toHex(new Uint8Array(buf));
    });
  }

  // decodeEntry decodes canonical entry text and requires the fields the page
  // renders. It returns the parsed object.
  function decodeEntry(text) {
    var obj = decodeStrict(text);
    if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
      throw decodeError("entry is not an object");
    }
    if (typeof obj.kind !== "string") { throw decodeError("entry kind missing"); }
    return obj;
  }

  var api = {
    ENTRY_PREFIX: ENTRY_PREFIX,
    decodeStrict: decodeStrict,
    decodeEntry: decodeEntry,
    encodeCanonical: encodeCanonical,
    entryPreimage: entryPreimage,
    entryHash: entryHash
  };

  root.skeinPageDecode = api;
  if (typeof module !== "undefined" && module.exports) { module.exports = api; }
})(typeof globalThis !== "undefined" ? globalThis : this);
