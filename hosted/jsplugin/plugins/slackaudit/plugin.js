// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Slack Enterprise Grid audit logs, from GET /audit/v1/logs.
//
// Collection goes window by window.  A window is a pair of timestamps, oldest and latest,
// fixed before its first request and walked one page per poll by following Slack's
// cursor.  When the last page is in, latest becomes the checkpoint, and the next window
// starts OVERLAP seconds before it: Slack can make an event visible some time after the
// moment it is stamped with, and reading those few minutes again is what picks it up.
//
// Reading the same stretch twice means seeing records twice, so the IDs of what was
// written are kept in two ledgers.  "overlap" has the records of the last OVERLAP seconds
// of a window, the ones the next window will be sent again.  "window" has the rest, which
// are only seen again when a window has to be walked a second time because its cursor
// went bad.  They are kept apart so that a long first walk through a week of history
// cannot push out the IDs the next window needs.

const PATH = "/audit/v1/logs";
const PAGE_SIZE = 1000; // records asked for in a request
const POLL_BUFFER = 60; // seconds; the newest minute is left for the next window
const OVERLAP = 300; // seconds read again behind the checkpoint
const MAX_CYCLES = 3; // walks one window gets before a bad cursor is an error
const MAX_CURSOR = 4096; // bytes of cursor that will be stored
const DEFAULT_RETRY_MS = 30000; // wait after a 429 that does not say how long
const MAX_RETRY_MS = 300000; // the longest a 429 is allowed to ask for
const BATCH = 250; // entries written between two saves of the ledgers
const SLOTS = 10; // state values a ledger is spread over
const PER_SLOT = 1000; // IDs in one of them, so a ledger holds SLOTS * PER_SLOT
const STATE_KEY = "state";

const cfg = gw.config;
const base = baseURL(String(cfg.Base_URL));
const token = String(cfg.Api_Token).trim();
if (token === "" || /[\x00-\x1f\x7f]/.test(token)) throw new Error("Api-Token must be one line of text");
const intervalMs = Number(cfg.Request_Interval) * 1000;
const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

// What is asked for per request.  It only goes down, when a page turns out to be larger
// than a response may be, and stays down for as long as this engine instance lives.
let pageLimit = PAGE_SIZE;

// The ledgers are read from state once and kept here.  Anything that makes a poll throw
// drops them, so that what is in memory is never ahead of what was stored.
/** @type {{overlap: Ledger, window: Ledger} | null} */
let seen = null;
/** @type {Ledger | null} */
let marks = null;

// baseURL checks the configured URL and returns it as scheme://host[:port].
function baseURL(raw) {
  let s = raw.trim();
  if (!s.includes("://")) s = "https://" + s;
  const m = /^(https?):\/\/([^\/?#@\s]+)\/*$/i.exec(s);
  if (m === null) throw new Error("Base-URL must be a scheme and a host, with no path, query or credentials");
  return m[1].toLowerCase() + "://" + m[2];
}

// A Ledger is a set of short strings kept in state, SLOTS * PER_SLOT of them at most.
// It is stored as numbered chunks, each a state value of its own, so adding to it writes
// the chunk that changed and not the whole set.  When it is full the oldest chunk makes
// room.  A chunk carries the epoch it was written in, and a ledger only reads chunks of
// its own epoch: starting a new epoch is how a ledger is emptied without a delete.
class Ledger {
  /** @param {string} prefix @param {string} epoch */
  constructor(prefix, epoch) {
    this.prefix = prefix;
    this.epoch = epoch;
    this.seq = 0; // number of the chunk being filled
    /** @type {Map<number, string[]>} */
    this.chunks = new Map();
    /** @type {Set<string>} */
    this.set = new Set();
    /** @type {Set<number>} */
    this.dirty = new Set();
  }

  /** @param {string} prefix @param {string} epoch */
  static async load(prefix, epoch) {
    const l = new Ledger(prefix, epoch);
    const raw = await Promise.all(Array.from({ length: SLOTS }, (_, i) => gw.state.get(prefix + "/" + i)));
    for (let i = 0; i < SLOTS; i++) {
      let c = null;
      try {
        c = raw[i] ? JSON.parse(String(raw[i])) : null;
      } catch (e) {
        // a chunk that cannot be read is treated as one that was never written: the
        // cost is a record written twice, where refusing to go on would cost them all
        gw.log.warn("ignoring an unreadable ledger chunk", { key: prefix + "/" + i });
      }
      if (c === null || typeof c !== "object" || c.e !== epoch || !Array.isArray(c.v)) continue;
      if (!Number.isInteger(c.q) || c.q < 0 || c.q % SLOTS !== i) continue;
      l.chunks.set(c.q, c.v.filter((x) => typeof x === "string"));
      l.seq = Math.max(l.seq, c.q);
    }
    for (const v of l.chunks.values()) for (const x of v) l.set.add(x);
    return l;
  }

  get size() {
    return this.set.size;
  }

  /** @param {string} v */
  has(v) {
    return this.set.has(v);
  }

  // add puts a value in the set.  It is not stored until flush.
  /** @param {string} v */
  add(v) {
    if (this.set.has(v)) return;
    let cur = this.chunks.get(this.seq);
    if (cur === undefined) this.chunks.set(this.seq, (cur = []));
    if (cur.length >= PER_SLOT) {
      this.chunks.set(++this.seq, (cur = []));
      // the new chunk takes the slot of the oldest one
      const old = this.chunks.get(this.seq - SLOTS);
      if (old !== undefined) {
        for (const x of old) this.set.delete(x);
        this.chunks.delete(this.seq - SLOTS);
      }
    }
    cur.push(v);
    this.set.add(v);
    this.dirty.add(this.seq);
  }

  // flush stores the chunks that changed since the last one.
  async flush() {
    for (const q of [...this.dirty].sort((a, b) => a - b)) {
      const v = this.chunks.get(q);
      if (v !== undefined) await gw.state.putJSON(this.prefix + "/" + (q % SLOTS), { e: this.epoch, q, v });
    }
    this.dirty.clear();
  }
}

class RateLimited extends Error {
  /** @param {number} delayMs */
  constructor(delayMs) {
    super("Slack is rate limiting requests");
    this.delayMs = delayMs;
  }
}

class InvalidCursor extends Error {}

// isRaw tells a number that gw.util.parseJSON kept as raw JSON from a parsed object.
function isRaw(v) {
  return v !== null && typeof v === "object" && Object.getPrototypeOf(v) === null && "rawJSON" in v;
}

// retryDelay reads a Retry-After header, which Slack sends as a number of seconds.
function retryDelay(header) {
  const s = String(header ?? "").trim();
  const n = /^\d+$/.test(s) ? Number(s) : 0;
  return n > 0 ? Math.min(n * 1000, MAX_RETRY_MS) : DEFAULT_RETRY_MS;
}

// recordID returns the ID Slack gave a record, or "" when it has none that can be used.
function recordID(v) {
  if (typeof v === "number") v = String(v);
  else if (isRaw(v)) v = v.rawJSON;
  if (typeof v !== "string" || v === "") return "";
  // an ID is stored many thousands of times over, so one of unusual length is shortened
  return v.length <= 64 ? v : "#" + gw.util.sha256Hex(v).slice(0, 32);
}

// recordSeconds reads date_create, which is whole seconds since the epoch, and returns
// NaN for anything that is not a time.
function recordSeconds(v) {
  if (isRaw(v)) v = Number(v.rawJSON);
  if (typeof v === "string") {
    const s = v.trim();
    v = /^\d+$/.test(s) ? Number(s) : Date.parse(s) / 1000;
  }
  return typeof v === "number" && v >= 0 && Number.isFinite(v) ? v : NaN;
}

// loadState reads the checkpoint and the window being walked, if one is.
async function loadState() {
  const raw = await gw.state.get(STATE_KEY);
  if (raw === null || raw === "") return { v: 1, completedThrough: 0, gen: 0, active: false, retryAt: 0 };
  let st = null;
  try {
    st = JSON.parse(raw);
  } catch (e) {
    // falls through to the refusal below
  }
  const count = (n) => Number.isSafeInteger(n) && n >= 0;
  let ok = st !== null && typeof st === "object" && st.v === 1 && count(st.completedThrough) && count(st.gen);
  ok = ok && typeof st.active === "boolean" && count(st.retryAt);
  if (ok && st.active) {
    ok = st.gen > 0 && count(st.oldest) && count(st.latest) && st.oldest <= st.latest;
    ok = ok && typeof st.cursor === "string" && st.cursor.length <= MAX_CURSOR && count(st.cycle) && st.cycle > 0;
  }
  // Starting over from nothing would write up to Lookback hours of history a second
  // time, so state that cannot be trusted stops collection until somebody has looked.
  if (!ok) throw new Error("the stored Slack audit state is damaged or from another version, refusing to guess");
  return st;
}

function saveState(st) {
  return gw.state.putJSON(STATE_KEY, st);
}

// fetchPage asks for one page of a window.  It resolves to null when the ingester is
// stopping, and throws RateLimited for a 429 and InvalidCursor when Slack says so.
//
// A page larger than a response may be is asked for again from the same cursor with half
// the limit, down to a single record, so that one fat page cannot stall the window.
async function fetchPage(win) {
  for (;;) {
    if (await limiter.wait()) return null;
    let res;
    try {
      res = await gw.http.request({
        url: base + PATH,
        query: { oldest: win.oldest, latest: win.latest, limit: pageLimit, cursor: win.cursor === "" ? undefined : win.cursor },
        headers: { Accept: "application/json", Authorization: "Bearer " + token },
        // a redirect is not followed: the token goes to the configured endpoint only
        redirect: "manual",
      });
    } catch (e) {
      if (!(e instanceof gw.GwError) || e.code !== "ETOOBIG") throw e;
      if (pageLimit <= 1) throw new Error("a single Slack audit record is larger than a response may be");
      pageLimit = Math.max(1, Math.floor(pageLimit / 2));
      gw.log.warn("Slack audit page is larger than a response may be, asking for fewer records", { limit: pageLimit });
      continue;
    }
    if (res.status === 429) throw new RateLimited(retryDelay(res.headers["retry-after"]));
    let doc = null;
    try {
      doc = gw.util.parseJSON(res.body);
    } catch (e) {
      // reported below, by status first
    }
    if (doc === null || typeof doc !== "object" || Array.isArray(doc)) doc = null;
    // Slack's error is a short code such as invalid_auth.  Only something of that shape
    // is repeated in an error message.
    const code = doc !== null && typeof doc.error === "string" ? doc.error : "";
    const detail = /^[a-z0-9_]{1,64}$/.test(code) ? " (" + code + ")" : "";
    if (code === "invalid_cursor") throw new InvalidCursor("Slack rejected the pagination cursor");
    if (res.status < 200 || res.status > 299) throw new Error("Slack audit request failed with HTTP " + res.status + detail);
    if (doc === null) throw new Error("Slack audit response is not a JSON object");
    if (code !== "" || doc.ok === false) throw new Error("Slack audit API returned an error" + detail);
    if (!Array.isArray(doc.entries)) throw new Error("Slack audit response has no entries");
    const meta = doc.response_metadata;
    let next = meta !== null && typeof meta === "object" ? meta.next_cursor ?? "" : "";
    if (typeof next !== "string") throw new Error("Slack audit response has a cursor that is not a string");
    next = next.trim();
    if (next.length > MAX_CURSOR) throw new Error("Slack pagination cursor is longer than " + MAX_CURSOR + " bytes");
    return { entries: doc.entries, next };
  }
}

// restart sends a window back to its first page after its cursor went bad.  The ledgers
// keep what was already written from being written again.  A window is only walked
// MAX_CYCLES times: after that the cursor is left where it is and every poll fails, which
// is slow and visible where restarting for ever would be neither.
async function restart(win, why) {
  if (win.cycle >= MAX_CYCLES) throw new Error(why + " on walk " + win.cycle + " of the window, not starting another");
  const cycle = win.cycle + 1;
  await saveState({ ...win, cursor: "", cycle, retryAt: 0 });
  marks = new Ledger("cursors", win.gen + "." + cycle);
  gw.log.warn(why + ", walking the window again", { cycle });
  return 0;
}

async function poll() {
  const st = await loadState();
  const now = Date.now();
  // A 429 is waited out here and not in a sleep, so that it holds across a restart.  A
  // deadline further off than any this plugin sets is a clock that moved, and is ignored.
  if (st.retryAt > now && st.retryAt - now <= MAX_RETRY_MS) return st.retryAt - now;

  // The window being walked, or a new one.  A new one is not stored until its first
  // page has been handled, so a request that fails leaves state as it was.
  let win = st;
  if (!st.active) {
    const latest = Math.floor(now / 1000) - POLL_BUFFER;
    const from = st.completedThrough > 0 ? st.completedThrough - OVERLAP : latest - Number(cfg.Lookback) * 3600;
    const oldest = Math.max(0, from);
    if (latest < oldest) return intervalMs; // the clock is behind the checkpoint, wait for it
    win = { v: 1, completedThrough: st.completedThrough, gen: st.gen + 1, active: true, oldest, latest, cursor: "", cycle: 1, retryAt: 0 };
  }

  if (seen === null) seen = { overlap: await Ledger.load("overlap", ""), window: await Ledger.load("window", "") };
  const ledgers = seen;
  // every cursor a walk was handed, to notice Slack handing one out a second time
  const epoch = win.gen + "." + win.cycle;
  if (marks === null || marks.epoch !== epoch) marks = st.active ? await Ledger.load("cursors", epoch) : new Ledger("cursors", epoch);
  const cursors = marks;
  if (cursors.size >= SLOTS * PER_SLOT) {
    throw new Error("Slack pagination ran to " + cursors.size + " pages in one window, more than can be tracked; use a shorter Lookback");
  }

  let page;
  try {
    page = await fetchPage(win);
  } catch (e) {
    if (e instanceof RateLimited) {
      // counted from when the answer came in, not from when the poll began
      await saveState({ ...st, retryAt: Date.now() + e.delayMs });
      gw.log.warn("Slack is rate limiting requests", { retryInMs: e.delayMs });
      gw.status.setWarn("rate limited by Slack, next request in " + Math.ceil(e.delayMs / 1000) + "s");
      return e.delayMs;
    }
    if (e instanceof InvalidCursor && win.cursor !== "") return restart(win, e.message);
    throw e;
  }
  if (page === null) return intervalMs;
  gw.status.clearWarn();

  let written = 0;
  let skipped = 0;
  let unsaved = 0;
  for (const rec of page.entries) {
    if (rec === null || typeof rec !== "object" || Array.isArray(rec) || isRaw(rec)) {
      skipped++;
      continue;
    }
    // Slack's ID is what a record is known by.  One without is known by its content.
    let body = null;
    let id = recordID(rec.id);
    if (id === "") {
      body = JSON.stringify(rec);
      id = "#" + gw.util.sha256Hex(body).slice(0, 32);
    }
    if (ledgers.overlap.has(id) || ledgers.window.has(id)) continue;
    const secs = recordSeconds(rec.date_create);
    try {
      // a record whose time cannot be read is still a record, the host gives it the
      // time of ingest and says so
      gw.emit("audit", body ?? rec, secs * 1000);
      written++;
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      // remembered like any other, or it would be tried and refused on every pass
      gw.log.warn("skipping a Slack audit record that is larger than an entry may be", { id });
    }
    (secs < win.latest - OVERLAP ? ledgers.window : ledgers.overlap).add(id);
    if (++unsaved >= BATCH) {
      // entries are written before the IDs that say so are stored; if a write fails
      // nothing after it happens, and at most a batch is written again
      await ledgers.overlap.flush();
      await ledgers.window.flush();
      unsaved = 0;
    }
  }
  await ledgers.overlap.flush();
  await ledgers.window.flush();
  if (skipped > 0) gw.log.warn("skipped Slack audit entries that are not JSON objects", { count: skipped });

  if (page.next !== "") {
    const mark = gw.util.sha256Hex(page.next).slice(0, 24);
    if (page.next === win.cursor || cursors.has(mark)) return restart(win, "Slack repeated a pagination cursor");
    // the cursor first and its mark second: the other way round, a restart between the
    // two would be handed the same cursor again and take it for a loop
    await saveState({ ...win, cursor: page.next, retryAt: 0 });
    cursors.add(mark);
    await cursors.flush();
    gw.log.debug("processed Slack audit page", { records: page.entries.length, written });
    return 0;
  }

  // the checkpoint never moves back, whatever the clock did while the window was walked
  const through = Math.max(st.completedThrough, win.latest);
  await saveState({ v: 1, completedThrough: through, gen: win.gen, active: false, retryAt: 0 });
  marks = null;
  gw.log.info("completed Slack audit window", { through, records: page.entries.length, written });
  return intervalMs;
}

gw.register({
  async poll() {
    try {
      return await poll();
    } catch (e) {
      seen = null;
      marks = null;
      throw e;
    }
  },
});
