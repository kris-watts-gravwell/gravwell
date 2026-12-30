// Gravwell hosted plugin prelude.
//
// This runs inside the QuickJS instance before the plugin does and builds the `gw` object
// the plugin sees.  It is ordinary JavaScript with no special powers: the instance has no
// way to call out, so every host operation is a record pushed onto a queue here, which
// the host collects with __gw_drain, acts on, and answers with __gw_resolve.
//
// Nothing in here is trusted by the host.  A plugin can reach into and break all of it,
// and all that breaks is the plugin: the host validates whatever comes out of the queue.
(function () {
  "use strict";

  // Hold on to the intrinsics this file depends on, so that a plugin that replaces
  // JSON.stringify or Array.prototype.push gets what it asked for in its own code and
  // does not change what goes to the host.
  const JSONstringify = JSON.stringify;
  const JSONparse = JSON.parse;
  const ObjectFreeze = Object.freeze;
  const ObjectKeys = Object.keys;
  const ObjectIsFrozen = Object.isFrozen;
  const isArray = Array.isArray;
  const fromCharCode = String.fromCharCode;
  const U8 = Uint8Array;
  const GlobalError = Error;
  const GlobalPromise = Promise;
  const DateNow = Date.now;
  const nativeBtoa = btoa;
  const nativeAtob = atob;
  const enc = encodeURIComponent;
  // methods that are looked up on a prototype at the moment of the call are bound here
  // for the same reason
  const uncurry = Function.prototype.call.bind(Function.prototype.bind, Function.prototype.call);
  const promiseThen = uncurry(Promise.prototype.then);
  const promiseResolve = Promise.resolve.bind(Promise);
  const promiseReject = Promise.reject.bind(Promise);
  const mapGet = uncurry(Map.prototype.get);
  const mapSet = uncurry(Map.prototype.set);
  const mapDelete = uncurry(Map.prototype.delete);
  const regTest = uncurry(RegExp.prototype.test);
  const rawJSON = JSON.rawJSON;
  const isSafeInteger = Number.isSafeInteger;
  const isInteger = Number.isInteger;
  const fround = Math.fround;
  const isWellFormed = uncurry(String.prototype.isWellFormed);
  const NumberOf = Number;
  const StringOf = String;
  const BigIntOf = BigInt;
  const GlobalDate = Date;
  const GlobalMap = Map;
  const dateGetTime = uncurry(Date.prototype.getTime);
  const weakGet = uncurry(WeakMap.prototype.get);
  const weakSet = uncurry(WeakMap.prototype.set);

  const MAX_QUEUE = 100000;
  // operations that get an answer may go a little past the limit, so that a plugin which
  // has filled the queue with entries can still await the flush that empties it
  const QUEUE_RESERVE = 1000;

  let plugin = null; // what gw.register was handed
  let ops = []; // operations waiting for the host: [id, name, args, payloadIndex]
  let payloads = []; // strings and Uint8Arrays that travel beside the JSON
  let waiting = new Map(); // id -> {resolve, reject} for operations that get an answer
  let nextId = 1;
  let outcome = null; // how the current run ended, null while it is still going
  let ready = false; // set once the first poll has started
  let maxEntryBytes = Infinity; // the host says what it is in __gw_init
  let maxValues = Infinity; // and these three, which bound the values attached to an entry
  let maxValueBytes = Infinity;
  let maxValueNameBytes = Infinity;
  let maxValuesBytes = Infinity;
  // The sets of enumerated values attached to the entries queued since the last drain.
  // Entries refer to a set by its index, so the thousand entries of a page that all carry
  // the same values hand them to the host once.
  let valueSets = [];
  let valueSetIndex = new GlobalMap(); // a set's JSON text -> its index in valueSets
  let delivery = 0; // counts drains, an index into valueSets means nothing after one

  // GwError is what a failed host operation rejects with.  `code` says what kind of
  // failure it was, see gravwell.d.ts for the list.
  class GwError extends GlobalError {
    constructor(message, code) {
      super(message);
      this.name = "GwError";
      this.code = code || "EHOST";
    }
  }

  // HttpError is thrown by gw.http.json for a response outside the 2xx range.
  class HttpError extends GlobalError {
    constructor(res) {
      let snippet = typeof res.body === "string" ? res.body.slice(0, 256) : "";
      super("HTTP " + res.status + (snippet ? ": " + snippet : ""));
      this.name = "HttpError";
      this.status = res.status;
      this.headers = res.headers;
      this.body = res.body;
      this.url = res.url;
    }
  }

  function isBytes(v) {
    return v instanceof U8;
  }

  function enqueue(id, name, args, payload) {
    // a plugin may log while it loads, everything else has to wait for the first poll
    if (!ready && name !== "log") {
      throw new GwError("gw." + name + " is not available while the plugin is loading, call it from poll", "ESTATE");
    }
    if (ops.length >= (id === 0 ? MAX_QUEUE : MAX_QUEUE + QUEUE_RESERVE)) {
      throw new GwError("too many queued operations, await gw.flush() or another host call to deliver them", "EQUEUE");
    }
    let p = -1;
    if (payload !== undefined && payload !== null) {
      p = payloads.length;
      payloads[p] = payload;
    }
    ops[ops.length] = [id, name, args, p];
  }

  // call queues an operation the host answers.
  function call(name, args, payload) {
    return new GlobalPromise(function (resolve, reject) {
      const id = nextId++;
      enqueue(id, name, args, payload);
      mapSet(waiting, id, { resolve: resolve, reject: reject });
    });
  }

  // post queues an operation that has no answer.
  function post(name, args, payload) {
    enqueue(0, name, args, payload);
  }

  function text(v, what) {
    if (typeof v !== "string") throw new TypeError(what + " must be a string");
    return v;
  }

  // ------------------------------------------------------------------ util

  function utf8Encode(s) {
    text(s, "utf8Encode argument");
    const n = s.length;
    let out = new U8(n * 3);
    let o = 0;
    for (let i = 0; i < n; i++) {
      let c = s.charCodeAt(i);
      if (c < 0x80) {
        out[o++] = c;
      } else if (c < 0x800) {
        out[o++] = 0xc0 | (c >> 6);
        out[o++] = 0x80 | (c & 63);
      } else {
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n) {
          const d = s.charCodeAt(i + 1);
          if (d >= 0xdc00 && d < 0xe000) {
            c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
            i++;
            out[o++] = 0xf0 | (c >> 18);
            out[o++] = 0x80 | ((c >> 12) & 63);
            out[o++] = 0x80 | ((c >> 6) & 63);
            out[o++] = 0x80 | (c & 63);
            continue;
          }
        }
        if (c >= 0xd800 && c < 0xe000) c = 0xfffd; // a lone surrogate has no encoding
        out[o++] = 0xe0 | (c >> 12);
        out[o++] = 0x80 | ((c >> 6) & 63);
        out[o++] = 0x80 | (c & 63);
      }
    }
    return out.subarray(0, o);
  }

  function utf8Decode(b) {
    if (!isBytes(b)) throw new TypeError("utf8Decode argument must be a Uint8Array");
    const n = b.length;
    let out = "";
    let chunk = [];
    for (let i = 0; i < n; ) {
      let c = b[i++];
      if (c >= 0x80) {
        // each byte that is not part of a well formed sequence becomes U+FFFD, the way
        // Go reads a string
        const need = c >= 0xf8 ? -1 : c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc2 ? 1 : -1;
        let cp = 0xfffd;
        if (need > 0 && i + need <= n) {
          let v = c & (0x3f >> need);
          let ok = true;
          for (let k = 0; k < need; k++) {
            const t = b[i + k];
            if ((t & 0xc0) !== 0x80) {
              ok = false;
              break;
            }
            v = (v << 6) | (t & 63);
          }
          // and so does an overlong form, a surrogate, or a value past the last code point
          if (ok && v >= (need === 1 ? 0x80 : need === 2 ? 0x800 : 0x10000) && v <= 0x10ffff && (v < 0xd800 || v > 0xdfff)) {
            cp = v;
            i += need;
          }
        }
        c = cp;
      }
      if (c >= 0x10000) {
        c -= 0x10000;
        chunk[chunk.length] = 0xd800 + (c >> 10);
        chunk[chunk.length] = 0xdc00 + (c & 0x3ff);
      } else {
        chunk[chunk.length] = c;
      }
      if (chunk.length >= 4096) {
        out += fromCharCode.apply(null, chunk);
        chunk = [];
      }
    }
    return out + fromCharCode.apply(null, chunk);
  }

  function toBytes(v, what) {
    if (isBytes(v)) return v;
    if (typeof v === "string") return utf8Encode(v);
    throw new TypeError(what + " must be a string or a Uint8Array");
  }

  const HEX = "0123456789abcdef";
  function hex(b) {
    if (!isBytes(b)) throw new TypeError("hex argument must be a Uint8Array");
    let s = "";
    for (let i = 0; i < b.length; i++) s += HEX[b[i] >> 4] + HEX[b[i] & 15];
    return s;
  }

  function base64Encode(v) {
    const b = toBytes(v, "base64Encode argument");
    let s = "";
    for (let i = 0; i < b.length; i += 4096) s += fromCharCode.apply(null, b.subarray(i, i + 4096));
    return nativeBtoa(s);
  }

  function base64Decode(s) {
    const bin = nativeAtob(text(s, "base64Decode argument").replace(/-/g, "+").replace(/_/g, "/"));
    const out = new U8(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function base64UrlEncode(v) {
    return base64Encode(v).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // SHA-256, FIPS 180-4.  The engine has no crypto of its own and a hash offered by the
  // host would be one more host interface, so this is computed here in the instance.
  const K = new Int32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  const W = new Int32Array(64);
  const TAIL = new U8(128);

  function sha256(data) {
    const m = toBytes(data, "sha256 argument");
    const len = m.length;
    let h0 = 0x6a09e667 | 0, h1 = 0xbb67ae85 | 0, h2 = 0x3c6ef372 | 0, h3 = 0xa54ff53a | 0;
    let h4 = 0x510e527f | 0, h5 = 0x9b05688c | 0, h6 = 0x1f83d9ab | 0, h7 = 0x5be0cd19 | 0;

    // the whole blocks are hashed where they are, only the last partial block and the
    // padding are copied
    const whole = len >> 6;
    const rest = len & 63;
    const tailBlocks = rest < 56 ? 1 : 2;
    TAIL.fill(0);
    TAIL.set(m.subarray(whole << 6));
    TAIL[rest] = 0x80;
    const end = tailBlocks << 6;
    const hi = (len / 0x20000000) | 0; // length in bits, upper word
    const lo = len << 3; // and lower word
    TAIL[end - 8] = hi >>> 24;
    TAIL[end - 7] = hi >>> 16;
    TAIL[end - 6] = hi >>> 8;
    TAIL[end - 5] = hi;
    TAIL[end - 4] = lo >>> 24;
    TAIL[end - 3] = lo >>> 16;
    TAIL[end - 2] = lo >>> 8;
    TAIL[end - 1] = lo;

    for (let pass = 0; pass < 2; pass++) {
      const p = pass === 0 ? m : TAIL;
      const blocks = pass === 0 ? whole : tailBlocks;
      for (let blk = 0; blk < blocks; blk++) {
        let j = blk << 6;
        for (let i = 0; i < 16; i++, j += 4) {
          W[i] = (p[j] << 24) | (p[j + 1] << 16) | (p[j + 2] << 8) | p[j + 3];
        }
        for (let i = 16; i < 64; i++) {
          const x = W[i - 15], y = W[i - 2];
          W[i] = (W[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + W[i - 7] +
            (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
        }
        let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
        for (let i = 0; i < 64; i++) {
          const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) +
            ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
          const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) +
            ((a & b) ^ (a & c) ^ (b & c))) | 0;
          h = g; g = f; f = e; e = (d + t1) | 0;
          d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
        h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
      }
    }
    const out = new U8(32);
    const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
    for (let i = 0; i < 8; i++) {
      out[i * 4] = hs[i] >>> 24;
      out[i * 4 + 1] = hs[i] >>> 16;
      out[i * 4 + 2] = hs[i] >>> 8;
      out[i * 4 + 3] = hs[i];
    }
    return out;
  }

  function sha256Hex(data) {
    return hex(sha256(data));
  }

  function hmacSha256(key, data) {
    let k = toBytes(key, "hmacSha256 key");
    const m = toBytes(data, "hmacSha256 data");
    if (k.length > 64) k = sha256(k);
    const inner = new U8(64 + m.length);
    const outer = new U8(64 + 32);
    for (let i = 0; i < 64; i++) {
      const b = i < k.length ? k[i] : 0;
      inner[i] = b ^ 0x36;
      outer[i] = b ^ 0x5c;
    }
    inner.set(m, 64);
    outer.set(sha256(inner), 64);
    return sha256(outer);
  }

  // parseJSON is JSON.parse that does not damage integers too large for a JavaScript
  // number, which is what a 64 bit ID is.  Such a number comes back as a raw JSON value:
  // JSON.stringify writes it out again digit for digit and its rawJSON property is its
  // text, but it is an object and not a number.  Everything else parses as usual.
  const INTEGER = /^-?[0-9]+$/;
  function keepLargeIntegers(key, value, context) {
    // the cheap test comes first: this runs for every value in the document
    if (typeof value === "number" && !isSafeInteger(value) && context !== undefined &&
        typeof context.source === "string" && regTest(INTEGER, context.source)) {
      return rawJSON(context.source);
    }
    return value;
  }
  // A reviver is called once per value, which makes this about three times the cost of a
  // plain JSON.parse.  Looking through the text first for a long run of digits, so as
  // to skip the reviver when there is none, costs more than that: a megabyte of text is
  // quicker to parse than to search from in here.
  function parseJSON(src) {
    return JSONparse(text(src, "parseJSON argument"), keepLargeIntegers);
  }

  // query renders an object as a URL query string.  A null or undefined value is left
  // out, an array repeats its key.
  function query(params) {
    if (params === null || params === undefined) return "";
    const parts = [];
    const keys = ObjectKeys(params);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const v = params[k];
      if (v === null || v === undefined) continue;
      if (isArray(v)) {
        for (let j = 0; j < v.length; j++) parts[parts.length] = enc(k) + "=" + enc(String(v[j]));
      } else {
        parts[parts.length] = enc(k) + "=" + enc(String(v));
      }
    }
    return parts.join("&");
  }

  function basicAuth(user, password) {
    return "Basic " + base64Encode(utf8Encode(user + ":" + password));
  }

  // rateLimiter spaces calls evenly: wait() resolves when the next request may go out.
  function rateLimiter(perMinute) {
    const n = Number(perMinute);
    if (!(n > 0)) throw new RangeError("rateLimiter needs a positive rate");
    const gap = 60000 / n;
    let next = 0;
    return ObjectFreeze({
      wait: async function () {
        const now = DateNow();
        if (next <= now) {
          next = now + gap;
          return false;
        }
        const delay = next - now;
        next += gap;
        return await sleep(delay);
      },
    });
  }

  // ------------------------------------------------------------------ host operations

  const METHODS = { GET: 1, HEAD: 1, POST: 1, PUT: 1, PATCH: 1, DELETE: 1 };

  function request(req) {
    if (req === null || typeof req !== "object") throw new TypeError("gw.http.request needs a request object");
    let url = text(req.url, "request url");
    if (req.query !== undefined && req.query !== null) {
      const q = query(req.query);
      if (q !== "") url += (url.indexOf("?") < 0 ? "?" : "&") + q;
    }
    const method = req.method === undefined ? "GET" : String(req.method).toUpperCase();
    if (METHODS[method] !== 1) throw new TypeError("unsupported HTTP method " + method);
    const headers = {};
    if (req.headers !== undefined && req.headers !== null) {
      const keys = ObjectKeys(req.headers);
      for (let i = 0; i < keys.length; i++) {
        const v = req.headers[keys[i]];
        if (v !== null && v !== undefined) headers[keys[i]] = String(v);
      }
    }
    let body = req.body;
    if (body !== undefined && body !== null && typeof body !== "string" && !isBytes(body)) {
      throw new TypeError("request body must be a string or a Uint8Array");
    }
    if (req.json !== undefined) {
      if (body !== undefined && body !== null) throw new TypeError("a request cannot carry both body and json");
      body = JSONstringify(req.json);
      if (headers["Content-Type"] === undefined && headers["content-type"] === undefined) {
        headers["Content-Type"] = "application/json";
      }
    }
    if (req.form !== undefined) {
      if (body !== undefined && body !== null) throw new TypeError("a request cannot carry both body and form");
      body = query(req.form);
      if (headers["Content-Type"] === undefined && headers["content-type"] === undefined) {
        headers["Content-Type"] = "application/x-www-form-urlencoded";
      }
    }
    const args = { m: method, u: url, h: headers };
    if (req.timeoutMs !== undefined) args.t = Number(req.timeoutMs);
    if (req.responseType !== undefined) {
      if (req.responseType !== "text" && req.responseType !== "bytes") {
        throw new TypeError('responseType must be "text" or "bytes"');
      }
      args.b = req.responseType === "bytes";
    }
    if (req.redirect !== undefined) {
      if (req.redirect !== "follow" && req.redirect !== "manual") {
        throw new TypeError('redirect must be "follow" or "manual"');
      }
      args.r = req.redirect === "manual";
    }
    return call("http", args, body);
  }

  async function requestJSON(req) {
    const res = await request(req);
    if (res.status < 200 || res.status > 299) throw new HttpError(res);
    if (res.body === "") return null;
    return parseJSON(res.body);
  }

  function stateGet(key) {
    return call("get", text(key, "state key"));
  }

  function statePut(key, value) {
    return call("put", text(key, "state key"), text(value, "state value"));
  }

  async function stateGetJSON(key) {
    const v = await stateGet(key);
    // parsed the way API responses are, so that a cursor holding a 64 bit integer comes
    // back out of state as exactly what went in
    return v === null || v === "" ? null : parseJSON(v);
  }

  function statePutJSON(key, value) {
    return statePut(key, JSONstringify(value));
  }

  // ------------------------------------------------------------------ enumerated values
  //
  // An entry can carry values beside its body, which Gravwell calls enumerated values:
  // named and typed, and there to be searched on without parsing the body.  gw.emit takes
  // them as an object of names and values.  A plain JavaScript value is given the type
  // the Go ingest library would infer for it; the gw.ev functions are for the types
  // JavaScript has no value of its own for.
  //
  // To the host a value is [type, value]: text as text, bytes as base64, integers past
  // 2^53 and floats that are not finite as decimal text.  The host checks all of it again.

  const typed = new WeakMap(); // a value made by gw.ev -> [type, wire value, size]
  // A plugin that attaches the same values to every record of a page tends to build the
  // object once and pass it each time.  What that object held the last time is kept
  // here, so that when nothing in it has changed its set is found without building it
  // again: values object -> {delivery, index, names, values, frozen}.
  //
  // Finding out that nothing has changed means comparing, and the engine compares two
  // strings byte by byte even when they are one and the same string, which for a value of
  // tens of kilobytes is most of what attaching it costs.  A frozen object cannot have
  // changed, so for one of those nothing is compared at all.
  const lastSet = new WeakMap();
  const INT64_MIN = -(2n ** 63n);
  const INT64_MAX = 2n ** 63n - 1n;
  const UINT64_MAX = 2n ** 64n - 1n;
  const SAFE_MIN = BigIntOf(Number.MIN_SAFE_INTEGER);
  const SAFE_MAX = BigIntOf(Number.MAX_SAFE_INTEGER);
  const DECIMAL = /^-?[0-9]{1,20}$/;
  const IPV4 = /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$/;
  const IPV6_GROUPS = /^[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*$/;
  const MAC = /^[0-9a-fA-F]{2}(?:([:-])[0-9a-fA-F]{2})(?:\1[0-9a-fA-F]{2})*$/;

  function make(type, wire, size) {
    const v = ObjectFreeze({ type: type });
    weakSet(typed, v, [type, wire, size]);
    return v;
  }

  function evString(v) {
    text(v, "a string value");
    if (v.length > maxValueBytes) throw new RangeError("value is larger than the limit of " + maxValueBytes + " bytes");
    return ["string", v, v.length];
  }

  function evBytes(v) {
    const b = toBytes(v, "a bytes value");
    if (b.length > maxValueBytes) throw new RangeError("value is larger than the limit of " + maxValueBytes + " bytes");
    return ["bytes", base64Encode(b), b.length];
  }

  function evBool(v) {
    if (typeof v !== "boolean") throw new TypeError("a bool value must be true or false");
    return ["bool", v, 1];
  }

  // small makes the function for an integer type that a JavaScript number holds exactly.
  function small(type, lo, hi, size) {
    return function (v) {
      if (typeof v !== "number" || !isInteger(v) || v < lo || v > hi) {
        throw new RangeError("a " + type + " value must be an integer from " + lo + " to " + hi);
      }
      return make(type, v, size);
    };
  }

  // wide reads a 64 bit integer from a number, a bigint or decimal text, and hands it on
  // as a number where that is exact and as text where it is not.
  function wide(type, v, lo, hi) {
    let b;
    if (typeof v === "bigint") b = v;
    else if (typeof v === "number" && isSafeInteger(v)) b = BigIntOf(v);
    else if (typeof v === "string" && regTest(DECIMAL, v)) b = BigIntOf(v);
    else throw new TypeError("a " + type + " value must be an integer: a number, a bigint or decimal text");
    if (b < lo || b > hi) throw new RangeError("a " + type + " value must be from " + lo + " to " + hi);
    return [type, b >= SAFE_MIN && b <= SAFE_MAX ? NumberOf(b) : StringOf(b), 8];
  }

  function evFloat(type, v, size) {
    if (typeof v !== "number") throw new TypeError("a " + type + " value must be a number");
    // a finite number that 32 bits cannot hold would be stored as an infinity
    if (type === "float32" && v - v === 0 && fround(v) - fround(v) !== 0) {
      throw new RangeError("a float32 value must be within the range of a 32 bit float");
    }
    // JSON has no NaN and no infinity, so those travel as text
    return [type, v - v === 0 ? v : StringOf(v), size];
  }

  function isIPv6(s) {
    if (s.length > 45) return false;
    // a dotted quad may stand in for the last two groups
    if (s.indexOf(".") >= 0) {
      const c = s.lastIndexOf(":");
      if (c < 0 || !regTest(IPV4, s.slice(c + 1))) return false;
      s = s.slice(0, c + 1) + "0:0";
    }
    const gap = s.indexOf("::");
    if (gap < 0) return regTest(IPV6_GROUPS, s) && s.split(":").length === 8;
    if (gap !== s.lastIndexOf("::")) return false;
    const head = s.slice(0, gap);
    const tail = s.slice(gap + 2);
    if ((head !== "" && !regTest(IPV6_GROUPS, head)) || (tail !== "" && !regTest(IPV6_GROUPS, tail))) return false;
    return (head === "" ? 0 : head.split(":").length) + (tail === "" ? 0 : tail.split(":").length) <= 7;
  }

  function evIP(v) {
    text(v, "an IP address value");
    if (regTest(IPV4, v)) return make("ip", v, 4);
    if (isIPv6(v)) return make("ip", v, 16);
    throw new TypeError("an IP address value must be an IPv4 or IPv6 address in text form");
  }

  function evMAC(v) {
    if (isBytes(v)) {
      let s = "";
      for (let i = 0; i < v.length; i++) s += (i ? ":" : "") + HEX[v[i] >> 4] + HEX[v[i] & 15];
      v = s;
    }
    text(v, "a MAC address value");
    const octets = (v.length + 1) / 3;
    if (!regTest(MAC, v) || (octets !== 6 && octets !== 8 && octets !== 20)) {
      throw new TypeError("a MAC address value must be 6, 8 or 20 octets, as text like 00:1b:44:11:3a:b7 or as a Uint8Array");
    }
    return make("mac", v, octets);
  }

  function evTime(v) {
    if (v instanceof GlobalDate) v = dateGetTime(v);
    if (typeof v === "number") {
      // A date that did not parse arrives here as NaN.  As with an entry's own timestamp
      // it is handed on as text the host cannot read as a time: the host leaves the
      // value off, writes the entry and says so in the log.
      return ["timestamp", v - v === 0 ? v : "unreadable: " + v, 12];
    }
    if (typeof v === "string" && v !== "" && v.length <= 64) return ["timestamp", v, 12];
    throw new TypeError("a timestamp value must be a Date, epoch milliseconds or an RFC 3339 string");
  }

  function evDuration(ms) {
    // a Go duration is 64 bits of nanoseconds, which is a little over 292 years
    if (typeof ms !== "number" || !(ms >= -9223372036854 && ms <= 9223372036854)) {
      throw new RangeError("a duration value must be a number of milliseconds within 292 years of zero");
    }
    return make("duration", ms, 8);
  }

  function madeBy(f) {
    return function (v) {
      const w = f(v);
      return make(w[0], w[1], w[2]);
    };
  }

  const ev = ObjectFreeze({
    string: madeBy(evString),
    bytes: madeBy(evBytes),
    bool: madeBy(evBool),
    byte: small("byte", 0, 255, 1),
    int8: small("int8", -128, 127, 1),
    int16: small("int16", -32768, 32767, 2),
    uint16: small("uint16", 0, 65535, 2),
    int32: small("int32", -2147483648, 2147483647, 4),
    uint32: small("uint32", 0, 4294967295, 4),
    int64: madeBy(function (v) {
      return wide("int64", v, INT64_MIN, INT64_MAX);
    }),
    uint64: madeBy(function (v) {
      return wide("uint64", v, 0n, UINT64_MAX);
    }),
    float32: madeBy(function (v) {
      return evFloat("float32", v, 4);
    }),
    float64: madeBy(function (v) {
      return evFloat("float64", v, 8);
    }),
    ip: evIP,
    mac: evMAC,
    timestamp: madeBy(evTime),
    duration: evDuration,
  });

  // wireValue gives a value its type: the one gw.ev gave it, or the one that follows from
  // what kind of JavaScript value it is.
  function wireValue(v) {
    switch (typeof v) {
      case "string":
        return evString(v);
      case "boolean":
        return ["bool", v, 1];
      case "number":
        return isSafeInteger(v) ? ["int64", v, 8] : evFloat("float64", v, 8);
      case "bigint":
        return v > INT64_MAX ? wide("uint64", v, 0n, UINT64_MAX) : wide("int64", v, INT64_MIN, INT64_MAX);
      case "object": {
        const w = weakGet(typed, v);
        if (w !== undefined) return w;
        if (isBytes(v)) return evBytes(v);
        if (v instanceof GlobalDate) return evTime(v);
      }
    }
    throw new TypeError("an entry value must be a string, a number, a bigint, a boolean, a Date, a Uint8Array or a value made by gw.ev");
  }

  // valueSet turns the values handed to gw.emit into a set the host knows by its index,
  // and returns the index, or -1 when there is nothing to attach.  A value that is null
  // or undefined is left out, which is what makes { user: record.user } safe to write.
  function valueSet(values) {
    if (values === undefined || values === null) return -1;
    if (typeof values !== "object" || isArray(values) || isBytes(values)) {
      throw new TypeError("entry values must be an object of names and values");
    }
    const last = weakGet(lastSet, values);
    if (last !== undefined && last.frozen && last.delivery === delivery) return last.index;
    const names = ObjectKeys(values);
    if (last !== undefined && last.delivery === delivery && last.names.length === names.length) {
      let same = true;
      for (let i = 0; same && i < names.length; i++) same = names[i] === last.names[i] && values[names[i]] === last.values[i];
      if (same) return last.index;
    }
    const set = [];
    const held = [];
    let size = 0;
    let stable = true;
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      const v = values[name];
      held[i] = v;
      // bytes and dates can change while staying the same object, the rest cannot
      if (v !== null && typeof v === "object" && weakGet(typed, v) === undefined) stable = false;
      if (v === undefined || v === null) continue;
      if (name === "" || name.length > maxValueNameBytes) {
        throw new RangeError("an entry value needs a name of 1 to " + maxValueNameBytes + " bytes");
      }
      // an unpaired surrogate has no UTF-8 form, two names that differ only in one
      // would reach the host as the same name
      if (!isWellFormed(name)) throw new TypeError("the name of an entry value must be well-formed Unicode");
      const w = wireValue(v);
      size += name.length + w[2];
      set[set.length] = [name, w[0], w[1]];
    }
    if (set.length === 0) return -1;
    if (set.length > maxValues) throw new RangeError("an entry can carry at most " + maxValues + " values");
    if (size > maxValuesBytes) throw new RangeError("the values of an entry are larger than the limit of " + maxValuesBytes + " bytes");
    const key = JSONstringify(set);
    let idx = mapGet(valueSetIndex, key);
    if (idx === undefined) {
      idx = valueSets.length;
      valueSets[idx] = set;
      mapSet(valueSetIndex, key, idx);
    }
    if (stable) weakSet(lastSet, values, { delivery: delivery, index: idx, names: names, values: held, frozen: ObjectIsFrozen(values) });
    return idx;
  }

  function emit(stream, data, ts, values) {
    text(stream, "stream");
    if (typeof data !== "string" && !isBytes(data)) {
      if (data === null || typeof data !== "object") throw new TypeError("entry data must be a string, a Uint8Array or an object");
      data = JSONstringify(data);
    }
    // An entry that is certainly over the size limit is refused here, where the plugin
    // can catch the error and decide what to do about the record.  A string is measured
    // in characters, which is never more than its size in bytes; working out the bytes
    // exactly would mean walking megabytes of text in the interpreter.  The few strings
    // that pass here and are still too large encoded are dropped by the host, which
    // says so in the log.
    if (data.length > maxEntryBytes) {
      throw new RangeError("entry is larger than the limit of " + maxEntryBytes + " bytes");
    }
    if (ts instanceof Date) ts = ts.getTime();
    if (ts === undefined || ts === null) {
      ts = 0;
    } else if (typeof ts === "number") {
      // A date that did not parse arrives here as NaN.  It is handed on as text the
      // host cannot read as a time either, which it answers by using the time of ingest
      // and saying so in the log: a record with a bad date is still a record.
      if (!(ts >= 0) || ts === Infinity) ts = "unreadable: " + ts;
    } else if (typeof ts !== "string") {
      throw new TypeError("entry timestamp must be epoch milliseconds, a Date or an RFC 3339 string");
    }
    const set = valueSet(values);
    post("emit", set < 0 ? [stream, ts] : [stream, ts, set], data);
  }

  function flush() {
    return call("flush", null);
  }

  function sleep(ms) {
    ms = Number(ms);
    if (!(ms >= 0)) throw new RangeError("sleep needs a duration in milliseconds");
    return call("sleep", ms);
  }

  function logAt(level) {
    return function (msg, fields) {
      const f = {};
      if (fields !== null && typeof fields === "object") {
        const keys = ObjectKeys(fields);
        for (let i = 0; i < keys.length && i < 32; i++) {
          const v = fields[keys[i]];
          f[keys[i]] = typeof v === "string" ? v : v instanceof GlobalError ? String(v) : JSONstringify(v) + "";
        }
      }
      post("log", [level, String(msg), f]);
    };
  }

  function consoleAt(level) {
    const log = logAt(level);
    return function () {
      const parts = [];
      for (let i = 0; i < arguments.length; i++) {
        const a = arguments[i];
        parts[i] = typeof a === "string" ? a : a instanceof GlobalError ? String(a) : JSONstringify(a) + "";
      }
      log(parts.join(" "));
    };
  }

  function statusOp(kind, needsText) {
    return function (msg) {
      post("status", [kind, needsText ? String(msg) : ""]);
    };
  }

  function register(def) {
    if (plugin !== null) throw new GwError("gw.register has already been called", "ESTATE");
    if (def === null || typeof def !== "object" || typeof def.poll !== "function") {
      throw new TypeError("gw.register needs an object with a poll function");
    }
    plugin = def;
  }

  const gw = {
    config: null,
    plugin: null,
    limits: null,
    register: register,
    http: ObjectFreeze({ request: request, json: requestJSON }),
    state: ObjectFreeze({ get: stateGet, put: statePut, getJSON: stateGetJSON, putJSON: statePutJSON }),
    emit: emit,
    ev: ev,
    flush: flush,
    sleep: sleep,
    log: ObjectFreeze({ debug: logAt("debug"), info: logAt("info"), warn: logAt("warn"), error: logAt("error") }),
    status: ObjectFreeze({
      setError: statusOp("error", true),
      clearError: statusOp("error", false),
      setWarn: statusOp("warn", true),
      clearWarn: statusOp("warn", false),
    }),
    util: ObjectFreeze({
      utf8Encode: utf8Encode,
      utf8Decode: utf8Decode,
      hex: hex,
      base64Encode: base64Encode,
      base64Decode: base64Decode,
      base64UrlEncode: base64UrlEncode,
      sha256: sha256,
      sha256Hex: sha256Hex,
      hmacSha256: hmacSha256,
      parseJSON: parseJSON,
      query: query,
      basicAuth: basicAuth,
      rateLimiter: rateLimiter,
    }),
    GwError: GwError,
    HttpError: HttpError,
  };

  globalThis.console = ObjectFreeze({
    log: consoleAt("info"),
    info: consoleAt("info"),
    debug: consoleAt("debug"),
    warn: consoleAt("warn"),
    error: consoleAt("error"),
  });

  // ------------------------------------------------------------------ the host's side

  function deepFreeze(v) {
    if (v !== null && typeof v === "object") {
      const keys = ObjectKeys(v);
      for (let i = 0; i < keys.length; i++) deepFreeze(v[keys[i]]);
      ObjectFreeze(v);
    }
    return v;
  }

  function describe(e) {
    const out = { ok: false, e: "unknown error", s: "" };
    try {
      out.e = String(e);
      if (e !== null && typeof e === "object") {
        if (typeof e.stack === "string") out.s = e.stack;
        if (typeof e.code === "string") out.c = e.code;
      }
    } catch (_) {
      out.e = "error could not be converted to a string";
    }
    return out;
  }

  function result(v) {
    if (v === undefined || v === null) return { ok: true, v: {} };
    if (typeof v === "number") v = { delayMs: v };
    if (typeof v !== "object") return describe(new TypeError("poll must return a delay in milliseconds, an object or nothing"));
    const r = {};
    if (v.stop === true) r.stop = true;
    if (v.delayMs !== undefined) {
      const d = Number(v.delayMs);
      if (!(d >= 0) || d === Infinity) return describe(new RangeError("poll returned an invalid delayMs"));
      r.delayMs = d;
    }
    return { ok: true, v: r };
  }

  // The host takes a handle on each of these four before the plugin is loaded and they
  // are then removed from the global object, so that the plugin has no reason to believe
  // it can call them.
  const hostSide = {
    // __gw_init hands over the instance's configuration.  It is called exactly once.
    __gw_init: function (json) {
      const init = JSONparse(json);
      gw.config = deepFreeze(init.config);
      gw.plugin = deepFreeze(init.plugin);
      gw.limits = deepFreeze(init.limits);
      maxEntryBytes = init.limits.maxEntryBytes;
      maxValues = init.limits.maxValues;
      maxValueBytes = init.limits.maxValueBytes;
      maxValueNameBytes = init.limits.maxValueNameBytes;
      maxValuesBytes = init.limits.maxValuesBytes;
      ObjectFreeze(gw);
      const names = ObjectKeys(hostSide);
      for (let i = 0; i < names.length; i++) delete globalThis[names[i]];
    },

    // __gw_start begins a run of the plugin's poll function.
    __gw_start: function () {
      if (plugin === null) throw new GwError("the plugin never called gw.register", "ESTATE");
      ready = true;
      outcome = null;
      let p;
      try {
        p = promiseResolve(plugin.poll());
      } catch (e) {
        p = promiseReject(e);
      }
      promiseThen(
        p,
        function (v) {
          outcome = result(v);
        },
        function (e) {
          outcome = describe(e);
        }
      );
    },

    // __gw_drain hands the host everything queued since the last drain: a JSON
    // descriptor first and then the payloads it refers to by index.
    __gw_drain: function () {
      const out = [JSONstringify({ o: ops, v: valueSets, d: outcome, r: plugin !== null })];
      for (let i = 0; i < payloads.length; i++) out[i + 1] = payloads[i];
      ops = [];
      payloads = [];
      if (valueSets.length > 0) {
        valueSets = [];
        valueSetIndex = new GlobalMap();
        delivery++;
      }
      return out;
    },

    // __gw_resolve settles the promises of answered operations.  Each answer is
    // [id, ok, value, payloadIndex]; a payload is the value itself when there is no
    // other, and the value's body when there is.
    __gw_resolve: function (json) {
      const answers = JSONparse(json);
      for (let i = 0; i < answers.length; i++) {
        const a = answers[i];
        const w = mapGet(waiting, a[0]);
        if (w === undefined) continue;
        mapDelete(waiting, a[0]);
        if (a[1] !== true) {
          w.reject(new GwError(a[2] && a[2].m, a[2] && a[2].c));
          continue;
        }
        let v = a[2];
        if (a[3] >= 0) {
          const payload = arguments[a[3] + 1];
          if (v !== null && typeof v === "object") v.body = payload;
          else v = payload;
        }
        w.resolve(v);
      }
    },
  };

  const names = ObjectKeys(hostSide);
  for (let i = 0; i < names.length; i++) {
    Object.defineProperty(globalThis, names[i], { value: hostSide[names[i]], configurable: true, enumerable: false });
  }
  Object.defineProperty(globalThis, "gw", { value: gw, writable: false, configurable: false, enumerable: true });
})();
