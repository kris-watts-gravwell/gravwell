// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// n8n public API: the audit report, credentials, executions, projects, tags, users,
// variables and workflows.
//
// n8n has no change feed, so a dataset is collected as a snapshot.  A pass lists all of
// it, one page per poll, and writes the records that are new or have changed since the
// last pass that completed.  What a pass has seen is kept in state as a manifest of record
// ID and version, written page by page, so an interrupted pass carries on from its cursor
// and no record is written twice.  A record that is gone drops out of the manifest when a
// pass completes, and is written again if it comes back.
//
// A record's version is whatever the API provides: updatedAt, or for an execution the
// fields its life cycle moves.  SHA-256 costs this engine about 10ms a kilobyte, so only
// a record with neither is hashed (variables), and the audit report, which is one object
// with no ID at all.  Both are compared with a copy kept in memory first, so the hash is
// only worked out when the engine has just started or the record has really changed.
//
// With Include-Execution-Data the executions dataset is collected by time window
// instead, see expanded().

const cfg = gw.config;
const PAGE_SIZE = Number(cfg.Page_Size);
const MAX_PAGES = Number(cfg.Max_Pages);
const INTERVAL_MS = Number(cfg.Request_Interval) * 1000;
const LOOKBACK_MS = Number(cfg.Lookback) * 3600000;
const EXPANDED = cfg.Include_Execution_Data === true;
const SELECTED = [...new Set(/** @type {string[]} */ (cfg.Dataset))].sort();

const NONTERMINAL = ["new", "running", "unknown", "waiting"]; // statuses an execution can still leave
const UNAVAILABLE = [403, 404, 405, 410, 501]; // this API key or this n8n does not offer the dataset
const TS_FIELDS = ["timestamp", "updatedAt", "createdAt", "startedAt", "stoppedAt", "updated_at", "created_at"];
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/;
const EXECUTION_ID = /^[A-Za-z0-9_-]{1,128}$/;
const SECRET_KEY = /secret|password|token|key|pass|pwd|auth|bearer|cookie|session|signature|certificate|credential|private/;
const MAX_TRACKED = 250000; // records one dataset's manifest may hold
const MAX_ID = 128; // a longer ID is not kept, the record is told apart by its content
const MAX_TOKEN = 96;
const MAX_CURSOR = 8192;
const CHUNK_CHARS = 32768; // a manifest chunk is closed once it is longer than this
const HASH_SLICE = 32768; // characters hashed between two returns to the host
const MEMO_RECORDS = 2000;
const MEMO_CHARS = 2048;
const ATTEMPTS = 3; // tries for a request n8n answers with a short Retry-After
const BACKOFF_MS = 5000; // wait after a 429 that names none
const MAX_INLINE_WAIT_MS = 60000; // the longest pause sat out inside a poll
const MAX_RETRY_AFTER_MS = 15 * 60000;
const DAY_MS = 86400000;

if (EXPANDED && !SELECTED.includes("executions")) throw new Error("Include-Execution-Data requires Dataset=executions");
if (LOOKBACK_MS !== 0 && !EXPANDED) throw new Error("Lookback is supported only when Include-Execution-Data=true");
const BASE = baseURL(String(cfg.Base_URL));
const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

/** An answer from n8n with a status outside 200-299. */
class Refused extends Error {
  /** @param {string} what @param {number} status */
  constructor(what, status) {
    super(`${what} failed with HTTP ${status}`);
    this.status = status;
  }
}
/** A page of one record that is still larger than the host will hand over. */
class TooBig extends Error {}
/** The ingester is shutting down. */
class Stopping extends Error {}

/** @type {(v: unknown) => boolean} */
const isRaw = /** @type {any} */ (JSON).isRawJSON ?? (() => false);
/** @type {(v: any) => boolean} */
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !isRaw(v);
/** @type {(v: any) => string} a scalar as text, a 64 bit integer digit for digit */
const str = (v) => (v !== null && typeof v === "object" ? String(v.rawJSON ?? "") : String(v));
/** @type {(ms: number) => string} */
const iso = (ms) => new Date(ms).toISOString();

// baseURL checks the configured URL.  Every request is this text with a fixed path added,
// so nothing in it may be able to turn that path into a different one.
/** @param {string} raw */
function baseURL(raw) {
  let u = raw.trim().replace(/\/+$/, "");
  if (!u.includes("://")) u = "https://" + u;
  if (!/^https?:\/\/[^\/?#@\s\\]+(\/[^?#%\s\\]*)?$/i.test(u)) {
    throw new Error("Base-URL must be an absolute URL without credentials, query, fragment or escaped characters");
  }
  if (!u.endsWith("/api/v1")) throw new Error("Base-URL path must end with /api/v1");
  return u;
}

// httpDate reads the date format of HTTP headers, "Tue, 29 Dec 2026 04:34:00 GMT", and
// returns epoch milliseconds or NaN.
/** @param {unknown} s */
function httpDate(s) {
  const m = /^[A-Za-z]{3}, (\d{2}) ([A-Za-z]{3}) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/.exec(String(s ?? "").trim());
  const month = m ? "JanFebMarAprMayJunJulAugSepOctNovDec".indexOf(m[2]) / 3 : -1;
  return m && Number.isInteger(month) && month >= 0 ? Date.UTC(+m[3], month, +m[1], +m[4], +m[5], +m[6]) : NaN;
}

// retryAfter reads a Retry-After header, seconds or a date, as milliseconds to wait.  It
// returns 0 for one that is missing or makes no sense, and never more than 15 minutes.
/** @param {unknown} v */
function retryAfter(v) {
  const s = String(v ?? "").trim();
  const ms = /^\d+$/.test(s) ? Number(s) * 1000 : httpDate(s) - Date.now();
  return ms >= 1000 ? Math.min(ms, MAX_RETRY_AFTER_MS) : 0;
}

let holdUntil = 0; // n8n asked for no requests before this time

// call sends one request.  The API key goes in a header and redirects are not followed,
// so the key cannot be sent anywhere but the configured host.  A 429, or a 503 that names
// a Retry-After, holds every later request back until the time n8n gave; a short wait is
// sat out here and the request tried again.
/**
 * @param {string} method
 * @param {string} path
 * @param {Record<string, string | number | undefined>} [query]
 * @param {unknown} [json]
 */
async function call(method, path, query, json) {
  for (let attempt = 1; ; attempt++) {
    const hold = holdUntil - Date.now();
    if (hold > MAX_INLINE_WAIT_MS) throw new Error(`n8n asked for no requests for another ${Math.ceil(hold / 1000)} seconds`);
    if ((hold > 0 && (await gw.sleep(hold))) || (await limiter.wait())) throw new Stopping("the ingester is stopping");
    const res = await gw.http.request({
      url: BASE + path,
      method,
      query,
      json,
      headers: { Accept: "application/json", "X-N8N-API-KEY": String(cfg.Api_Key) },
      redirect: "manual",
    });
    if (res.status >= 200 && res.status <= 299) return res;
    if (res.status === 429 || res.status === 503) {
      const wait = retryAfter(res.headers["retry-after"]) || (res.status === 429 ? BACKOFF_MS : 0);
      if (wait > 0) {
        holdUntil = Math.max(holdUntil, Date.now() + wait);
        if (attempt < ATTEMPTS && wait <= MAX_INLINE_WAIT_MS) continue;
      }
    }
    throw new Refused(`${method} ${path}`, res.status);
  }
}

/** @param {string} body */
function parse(body) {
  try {
    return gw.util.parseJSON(body);
  } catch (e) {
    throw new Error("response is not valid JSON"); // the parser's message quotes the body
  }
}

// parsePage reads the envelope of a list response and refuses anything it does not
// expect, before a single record of the page has been written.
/** @param {string} body @param {{cursor: string}} pass */
function parsePage(body, pass) {
  const doc = parse(body);
  if (!isObject(doc)) throw new Error("expected a JSON object");
  if (doc.error !== undefined && doc.error !== null) throw new Error("n8n returned an application error");
  if (!Array.isArray(doc.data)) throw new Error("required response array data is missing");
  if (!doc.data.every(isObject)) throw new Error("response records must be JSON objects");
  const next = doc.nextCursor ?? "";
  if (typeof next !== "string" || (next.trim() === "" && doc.nextCursor !== undefined && doc.nextCursor !== null) || next.length > MAX_CURSOR) {
    throw new Error("nextCursor must be null or a non-empty string");
  }
  if (next !== "" && next === pass.cursor) throw new Error("n8n returned a repeated pagination cursor");
  return { /** @type {any[]} */ records: doc.data, next };
}

/** @param {any} rec @returns {string} the record's id, "" when it has none */
function idOf(rec) {
  const id = rec.id;
  return typeof id === "string" ? id : typeof id === "number" || isRaw(id) ? str(id) : "";
}

/** @param {any} rec @param {string} what */
function executionId(rec, what) {
  const id = idOf(rec);
  if (!EXECUTION_ID.test(id)) throw new Error(what + " returned an invalid id");
  return id;
}

// timestamp picks the time an entry is given: the first of the usual fields that holds an
// RFC 3339 time or whole seconds, between 1970 and a day from now.  Without one the entry
// gets the time of ingest.
/** @param {any} rec @returns {string | number | undefined} */
function timestamp(rec) {
  const latest = Date.now() + DAY_MS;
  for (const f of TS_FIELDS) {
    const v = rec[f];
    if (typeof v === "string" && RFC3339.test(v)) {
      const ms = Date.parse(v);
      if (ms >= 0 && ms <= latest) return v;
    } else if (Number.isInteger(v) && v >= 0 && v * 1000 <= latest) {
      return v * 1000;
    }
  }
  return undefined;
}

// scrub copies a credential record without any member, at any depth, whose name says it
// holds a secret.  The names are compared the way the reference plugin compares them:
// folded to plain lower case letters, without separators or invisible characters.
/** @param {any} v @returns {any} */
function scrub(v) {
  if (Array.isArray(v)) return v.map(scrub);
  if (!isObject(v)) return v;
  const out = Object.create(null); // so that a member named __proto__ is just a member
  for (const k of Object.keys(v)) {
    const name = k.normalize("NFKC").replace(/[\p{Cf}_.\-]/gu, "").replace(/\s+/g, " ").trim().toLowerCase();
    if (!SECRET_KEY.test(name) && name !== "data") out[k] = scrub(v[k]);
  }
  return out;
}

let hashed = 0; // characters hashed since plugin code last returned to the host

// sha is SHA-256 in hex.  The hash runs in the interpreter, so a long text is hashed in
// slices with a return to the host in between, and the slices' digests are hashed again.
/** @param {string} text */
async function sha(text) {
  let acc = "";
  for (let i = 0; i === 0 || i < text.length; i += HASH_SLICE) {
    if (hashed >= HASH_SLICE) {
      hashed = 0;
      if (await gw.sleep(0)) throw new Stopping("the ingester is stopping");
    }
    const part = text.slice(i, i + HASH_SLICE);
    hashed += part.length;
    acc += gw.util.sha256Hex(part);
  }
  return acc.length === 64 ? acc : gw.util.sha256Hex(acc);
}

// write emits a record.  One too large to be an entry is replaced by a marker that says
// so, since failing instead would stop the dataset at that record for good.
/** @param {string} stream @param {any} rec @param {string} text */
function write(stream, rec, text) {
  try {
    gw.emit(stream, text, timestamp(rec));
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    marker(stream, rec, "n8n record exceeds the entry size limit", gw.limits.maxEntryBytes);
  }
}

/** @param {string} stream @param {any} rec @param {string} reason @param {number} [limit] */
function marker(stream, rec, reason, limit) {
  gw.log.warn("n8n record is too large, wrote a marker entry", { dataset: stream, id: idOf(rec), reason });
  gw.emit(stream, { id: rec.id, status: rec.status, _gravwell: { reason, limit } }, timestamp(rec));
}

/** @param {string} key */
async function readJSON(key) {
  const v = await gw.state.get(key);
  if (v === null || v === "") return null;
  try {
    return JSON.parse(v);
  } catch (e) {
    // state that cannot be read is treated as state that is not there: the dataset is
    // collected afresh instead of failing for good
    gw.log.warn("n8n discarding unreadable state", { key });
    return null;
  }
}

// Tracker is one dataset's state.
//
//   <dataset>/meta       {mode, slot, done, hw, size, pass}
//   <dataset>/m<s>/<k>   a chunk of a manifest, {p: pass ID, e: [id, version, id, version...]}
//   <dataset>/a<s>       executions still open, {p: pass ID, ids: [...]}
//
// There are two slots.  meta.slot holds the manifest of the last completed pass, meta.done
// being its ID; the pass under way writes to the other one.  Completing a pass is one
// write of meta that swaps the two.  Chunks carry the ID of the pass that wrote them, so
// what an older pass left behind in a slot is never mistaken for the current one's.
class Tracker {
  /** @param {string} name */
  constructor(name) {
    this.name = name;
    /** @type {any} */
    this.meta = null;
    /** @type {Map<string, string>} */
    this.prev = new Map(); // the last completed pass: ID to version
    /** @type {Map<string, string>} */
    this.next = new Map(); // the pass under way
    /** @type {Set<string>} */
    this.active = new Set(); // open executions as of the last completed pass
    /** @type {Set<string>} */
    this.cur = new Set(); // open executions found by the pass under way
    this.index = 0; // the chunk being filled
    /** @type {string[]} */
    this.tail = []; // and what is in it
    this.dirty = false;
    this.curDirty = false;
    /** @type {Map<string, [string, string]>} */
    this.memo = new Map(); // ID to the text last hashed for it and its digest
    this.written = 0;
  }

  /** @param {string} mode "s" for a snapshot, "x" for executions with their data */
  async load(mode) {
    if (this.meta !== null) return;
    let meta = await readJSON(`${this.name}/meta`);
    // the two modes do not share a manifest: changing Include-Execution-Data starts afresh
    if (!isObject(meta) || meta.mode !== mode) meta = { mode, slot: 0, done: "", hw: "", size: null, pass: null };
    const done = await this.read(meta.slot, meta.done);
    const open = await this.read(1 - meta.slot, isObject(meta.pass) ? meta.pass.id : "");
    this.prev = done.map;
    this.active = done.ids;
    this.next = open.map;
    this.cur = open.ids;
    this.index = open.index;
    this.tail = open.tail;
    if (JSON.stringify(this.tail).length > CHUNK_CHARS) {
      this.index++;
      this.tail = [];
    }
    this.dirty = this.curDirty = false;
    this.meta = meta;
  }

  // read loads what the pass with this ID left in a slot.
  /** @param {number} slot @param {string} id */
  async read(slot, id) {
    /** @type {Map<string, string>} */
    const map = new Map();
    /** @type {{map: Map<string, string>, ids: Set<string>, index: number, tail: string[]}} */
    const out = { map, ids: new Set(), index: 0, tail: [] };
    if (typeof id !== "string" || id === "") return out;
    for (let k = 0; ; k++) {
      const c = await readJSON(`${this.name}/m${slot}/${k}`);
      if (!isObject(c) || c.p !== id || !Array.isArray(c.e)) break;
      out.index = k;
      out.tail = c.e;
      for (let i = 0; i + 1 < c.e.length; i += 2) map.set(c.e[i], c.e[i + 1]);
    }
    const a = await readJSON(`${this.name}/a${slot}`);
    if (isObject(a) && a.p === id && Array.isArray(a.ids)) out.ids = new Set(a.ids);
    return out;
  }

  /** Forget what is in memory, after a failure that may have left it ahead of state. */
  drop() {
    this.meta = null;
  }

  /** @param {Record<string, unknown>} fields @returns {any} a new pass */
  begin(fields) {
    this.meta.pass = { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 8), ...fields };
    // a page size that was cut down grows back pass by pass, what was too large may be gone
    const s = this.meta.size;
    this.meta.size = isObject(s) && s.of === PAGE_SIZE && s.n * 2 < PAGE_SIZE ? { n: s.n * 2, of: PAGE_SIZE } : null;
    this.next = new Map();
    this.cur = new Set();
    this.index = 0;
    this.tail = [];
    this.written = 0;
    return this.meta.pass;
  }

  /** The page size in use: Page-Size, or less once a page has proved too large. */
  limit() {
    const s = this.meta.size;
    return isObject(s) && s.of === PAGE_SIZE && s.n >= 1 ? Number(s.n) : PAGE_SIZE;
  }

  /** @param {number} n records about to be looked at */
  room(n) {
    if (this.next.size + n > MAX_TRACKED) {
      throw new Error(`exceeds the limit of ${MAX_TRACKED} tracked records; reduce how many records n8n retains for this dataset or remove it from Dataset`);
    }
  }

  // fresh notes a version of a record in the pass under way and reports whether it has
  // to be written: it is not what the last pass saw, and this pass has not written it.
  /** @param {string} id @param {string} version */
  fresh(id, version) {
    const seen = this.next.get(id);
    if (seen === version) return false;
    this.next.set(id, version);
    this.tail.push(id, version);
    this.dirty = true;
    return seen !== undefined || this.prev.get(id) !== version;
  }

  /** @param {string} id an execution that is still open */
  track(id) {
    if (this.cur.has(id)) return;
    this.cur.add(id);
    this.curDirty = true;
  }

  // digest is a short content hash, taken from memory when this text was hashed before.
  /** @param {string} id @param {string} text */
  async digest(id, text) {
    const m = this.memo.get(id);
    if (m !== undefined && m[0] === text) return m[1];
    const h = (await sha(text)).slice(0, 16);
    if (id !== "" && text.length <= MEMO_CHARS && (m !== undefined || this.memo.size < MEMO_RECORDS)) this.memo.set(id, [text, h]);
    return h;
  }

  /** Store what the pass under way has gathered, then where it is.  Call after emitting. */
  async save() {
    await this.flush();
    await gw.state.putJSON(`${this.name}/meta`, this.meta);
  }

  async flush() {
    const slot = 1 - this.meta.slot;
    const p = this.meta.pass.id;
    if (this.dirty) {
      const text = JSON.stringify({ p, e: this.tail });
      await gw.state.put(`${this.name}/m${slot}/${this.index}`, text);
      if (text.length > CHUNK_CHARS) {
        this.index++;
        this.tail = [];
      }
      this.dirty = false;
    }
    if (this.curDirty) {
      const text = JSON.stringify({ p, ids: [...this.cur] });
      if (text.length > gw.limits.maxStateValueBytes) throw new Error("too many open executions to keep track of");
      await gw.state.put(`${this.name}/a${slot}`, text);
      this.curDirty = false;
    }
  }

  // commit completes the pass under way: its manifest becomes the one the next pass is
  // compared with.
  /** @param {Record<string, unknown>} [extra] */
  async commit(extra) {
    await this.flush();
    this.meta = { ...this.meta, ...extra, slot: 1 - this.meta.slot, done: this.meta.pass.id, pass: null };
    await gw.state.putJSON(`${this.name}/meta`, this.meta);
    this.prev = this.next;
    this.active = this.cur;
    this.next = new Map();
    this.cur = new Set();
    this.index = 0;
    this.tail = [];
    gw.log.info("n8n dataset collection completed", { dataset: this.name, records: this.prev.size, written: this.written, tag: gw.plugin.tags[this.name] });
  }
}

// list fetches the next page of the listing a pass is working through.
//
// A page too large for the host to hand over is answered by halving the page size and
// starting the listing over, which list reports by returning null.  n8n's cursors carry
// the page size they were made with, so a listing cannot change it half way; the manifest
// keeps what was already written from being written again.  A cursor n8n refuses also
// starts the listing over, at the next poll.
/**
 * @param {Tracker} t
 * @param {any} pass
 * @param {Record<string, string | number | undefined>} query
 */
async function list(t, pass, query) {
  if (pass.page >= MAX_PAGES) {
    pass.cursor = "";
    pass.page = 0;
    await t.save();
    throw new Error(`exceeded Max-Pages=${MAX_PAGES}; increase Max-Pages`);
  }
  const limit = t.limit();
  try {
    return await call("GET", "/" + t.name, { ...query, limit, cursor: pass.cursor === "" ? undefined : pass.cursor });
  } catch (e) {
    const big = e instanceof gw.GwError && e.code === "ETOOBIG" && e.message.includes("response");
    if (!big && !(e instanceof Refused && e.status === 400 && pass.cursor !== "")) throw e;
    if (big && limit === 1) throw new TooBig("a single record is larger than the response size limit");
    if (big) t.meta.size = { n: Math.ceil(limit / 2), of: PAGE_SIZE };
    pass.cursor = "";
    pass.page = 0;
    await t.save();
    if (!big) throw e;
    gw.log.warn("n8n page is larger than the response size limit, starting the listing over with smaller pages", { dataset: t.name, limit: t.limit() });
    return null;
  }
}

// turn moves a pass on to the page after this one and reports whether there is one.
/** @param {any} pass @param {string} next */
function turn(pass, next) {
  if (next === "") return false;
  pass.cursor = next;
  pass.page++;
  return true;
}

// snapshot does one page of a pass over a dataset and returns true while there is more.
/** @param {Tracker} t */
async function snapshot(t) {
  await t.load("s");
  const pass = t.meta.pass ?? t.begin({ cursor: "", page: 0 });
  const res = await list(t, pass, { includeData: t.name === "executions" ? "false" : undefined });
  if (res === null) return true;
  const page = parsePage(res.body, pass);
  t.room(page.records.length);
  for (let rec of page.records) {
    if (t.name === "credentials") rec = scrub(rec);
    let json = "";
    const text = () => (json ||= JSON.stringify(rec));
    let id = idOf(rec);
    let version = "";
    if (id === "" || id.length > MAX_ID) {
      id = "#" + (await t.digest("", text())); // nothing to call it by: its content is its identity
    } else if (t.name === "executions") {
      // an execution has no updatedAt, these are the fields that change while it lives
      version = [rec.status, rec.stoppedAt, rec.waitTill, rec.retrySuccessId, rec.finished].map((v) => (v === null || v === undefined ? "" : str(v))).join("|");
    } else if (typeof rec.updatedAt === "string" && rec.updatedAt !== "") {
      version = rec.updatedAt;
    } else {
      version = "#" + (await t.digest(id, text()));
    }
    if (version.length > MAX_TOKEN) version = "#" + (await sha(version)).slice(0, 16);
    if (t.fresh(id, version)) {
      write(t.name, rec, text());
      t.written++;
    }
  }
  if (turn(pass, page.next)) {
    await t.save();
    return true;
  }
  await t.commit();
  return false;
}

// expanded does one step of a pass over executions with their data.  Executions are only
// written once they have finished, each one once, by ID: hashing megabytes of execution
// data to look for changes is not something this engine can do.
//
// A pass has three phases.  "probe" lists the IDs of executions that are still open,
// status by status.  "list" pages through the executions started in a window that ends at
// the start of the pass and begins one Request-Interval before the end of the last one
// (Lookback hours back on the very first), so that an execution n8n shows late is still
// seen; the manifest keeps the overlap from being written twice.  "detail" fetches, by
// ID, the executions that were open at the last pass, are not open now and were not in
// the window, which is how one that ran for longer than the window is collected.
/** @param {Tracker} t */
async function expanded(t) {
  await t.load("x");
  const pass = t.meta.pass ?? t.begin({ phase: "probe", si: 0, cursor: "", page: 0, end: 0, after: 0, q: [] });
  if (pass.phase === "detail") return detail(t, pass);

  const probing = pass.phase === "probe";
  /** @type {Record<string, string>} */
  const query = probing
    ? { includeData: "false", status: NONTERMINAL[pass.si] }
    : { includeData: "true", startedAfter: iso(pass.after), startedBefore: iso(pass.end) };
  let res;
  let oversized = false;
  try {
    res = await list(t, pass, query);
  } catch (e) {
    if (!(e instanceof TooBig) || probing) throw e;
    // one execution alone is too large: page past it without its data and say so
    oversized = true;
    res = await list(t, pass, { ...query, includeData: "false" });
  }
  if (res === null) return true;
  const page = parsePage(res.body, pass);
  const ids = page.records.map((rec) => executionId(rec, probing ? "active execution" : "expanded execution"));
  t.room(ids.length);

  if (probing && pass.end === 0) {
    // The first answer of a pass fixes its window, by n8n's clock where it gives one:
    // startedAfter and startedBefore are compared with times n8n wrote.
    const now = Date.now();
    const theirs = httpDate(res.headers.date);
    if (Math.abs(theirs - now) > DAY_MS) throw new Error("n8n response clock differs from the runner clock by more than 24 hours");
    pass.end = Number.isNaN(theirs) ? now : theirs;
    const hw = Date.parse(String(t.meta.hw));
    pass.after = hw <= pass.end ? hw - INTERVAL_MS : pass.end - (LOOKBACK_MS || INTERVAL_MS) - 1000;
  }
  page.records.forEach((rec, i) => {
    if (probing || NONTERMINAL.includes(rec.status)) {
      t.track(ids[i]);
    } else if (t.fresh(ids[i], "")) {
      if (oversized) marker(t.name, rec, "n8n execution exceeds the response size limit");
      else write(t.name, rec, JSON.stringify(rec));
      t.written++;
    }
  });
  if (!turn(pass, page.next)) {
    pass.cursor = "";
    pass.page = 0;
    if (probing) {
      if (++pass.si === NONTERMINAL.length) pass.phase = "list";
    } else {
      // No more than a page's worth of executions is fetched one by one in a pass, the
      // rest stay on the list of open ones and wait for the next.
      const finished = [...t.active].filter((id) => !t.cur.has(id) && !t.next.has(id)).sort();
      const budget = Math.min(PAGE_SIZE, MAX_PAGES);
      pass.q = finished.slice(0, budget);
      finished.slice(budget).forEach((id) => t.track(id));
      pass.phase = "detail";
    }
  }
  await t.save();
  return true;
}

// detail fetches one execution of the queue, or completes the pass when it is empty.
/** @param {Tracker} t @param {any} pass */
async function detail(t, pass) {
  if (pass.q.length === 0) {
    // an execution seen open and then seen finished in the same pass has been written
    for (const id of [...t.cur]) {
      if (t.next.has(id)) {
        t.cur.delete(id);
        t.curDirty = true;
      }
    }
    await t.commit({ hw: iso(pass.end) });
    return false;
  }
  const id = String(pass.q[0]);
  try {
    const res = await call("GET", `/executions/${id}`, { includeData: "true" });
    const rec = parse(res.body);
    if (!isObject(rec) || idOf(rec) !== id) throw new Error("execution detail returned a different id");
    if (NONTERMINAL.includes(rec.status)) {
      t.track(id); // open again, a waiting execution that was resumed for one
    } else if (t.fresh(id, "")) {
      write(t.name, rec, JSON.stringify(rec));
      t.written++;
    }
  } catch (e) {
    if (e instanceof Refused && e.status === 404) {
      gw.log.warn("n8n tracked execution no longer exists; its data was not collected", { dataset: t.name, execution_id: id });
    } else if (e instanceof Refused && UNAVAILABLE.includes(e.status)) {
      // not the dataset being unavailable: the list works and this execution is owed
      throw new Error(`request for the detail of execution ${id} was refused with HTTP ${e.status}; the n8n API key must be able to read single executions`);
    } else if (e instanceof gw.GwError && e.code === "ETOOBIG") {
      if (t.fresh(id, "")) {
        marker(t.name, { id }, "n8n execution exceeds the response size limit");
        t.written++;
      }
    } else {
      throw e;
    }
  }
  pass.q.shift();
  await t.save();
  return true;
}

let auditText = ""; // the report as it was last compared with state

// audit asks for the audit report and writes it when it is not the one written last.
async function audit() {
  const res = await call("POST", "/audit", undefined, {});
  const doc = parse(res.body);
  // an object of risk reports, or an empty array when n8n has nothing to report
  if (doc === null || typeof doc !== "object" || isRaw(doc)) throw new Error("expected a JSON object");
  const text = JSON.stringify(doc);
  if (text === auditText) return false;
  const digest = await sha(text);
  const meta = await readJSON("audit/meta");
  if (!isObject(meta) || meta.digest !== digest) {
    write("audit", doc, text);
    await gw.state.putJSON("audit/meta", { digest });
    gw.log.info("n8n dataset collection completed", { dataset: "audit", written: 1, tag: gw.plugin.tags.audit });
  }
  auditText = text;
  return false;
}

/** @type {Map<string, Tracker>} */
const trackers = new Map();
/** @type {string[]} */
let round = []; // datasets with work left in the round under way
/** @type {string[]} */
let again = []; // datasets that failed in it
/** @type {string[]} */
let failures = []; // and what with
let roundStart = 0;
/** @type {Set<string>} */
const down = new Set(); // datasets n8n would not serve in this round

gw.register({
  // A round takes every dataset through one pass, a page per dataset per poll.  A dataset
  // that fails does not hold the others up: they finish, then the failure is thrown so
  // that the host reports it and polls again, and that poll tries only what failed.
  async poll() {
    const hold = holdUntil - Date.now();
    if (hold > MAX_INLINE_WAIT_MS) return hold; // n8n asked for a long pause, come back when it is over
    if (round.length === 0) {
      // what failed is tried again alone, until a whole interval has gone by and
      // everything is due again
      const retry = again.length > 0 && Date.now() - roundStart < INTERVAL_MS;
      round = retry ? again : [...SELECTED];
      again = [];
      if (!retry) {
        roundStart = Date.now();
        down.clear();
      }
    }
    for (const name of [...round]) {
      let more = false;
      try {
        if (name === "audit") {
          more = await audit();
        } else {
          let t = trackers.get(name);
          if (t === undefined) trackers.set(name, (t = new Tracker(name)));
          more = name === "executions" && EXPANDED ? await expanded(t) : await snapshot(t);
        }
      } catch (e) {
        if (e instanceof Stopping || (e instanceof gw.GwError && e.code === "ECANCELED")) return INTERVAL_MS;
        trackers.get(name)?.drop();
        const msg = e instanceof Error ? e.message : String(e);
        if (e instanceof Refused && UNAVAILABLE.includes(e.status)) {
          down.add(name);
          gw.log.warn("n8n dataset unavailable", { dataset: name, http_status: e.status });
        } else {
          again.push(name);
          failures.push(`Dataset ${name}: ${msg}`);
          gw.log.error("n8n dataset collection failed", { dataset: name, error: msg });
        }
      }
      if (!more) round.splice(round.indexOf(name), 1);
    }
    if (down.size > 0) gw.status.setWarn("n8n datasets unavailable: " + [...down].sort().join(", "));
    else gw.status.clearWarn();
    if (round.length > 0) return 0;
    if (failures.length > 0) {
      const msg = failures.join("; ");
      failures = [];
      throw new Error(msg);
    }
    return INTERVAL_MS;
  },
});
