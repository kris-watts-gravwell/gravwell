// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Claude Compliance API: activity events, directory, chat, project, artifact and session
// records of a Claude organisation.
//
// Every dataset of the catalog below is a stream.  The manifest puts them on six tags
// (activities, directory, conversations, projects, artifacts, sessions) and every entry
// says which dataset it came from in its _source value.  A dataset whose
// path needs an ID gets it from a Parameter, or, when its parent dataset is selected too,
// is collected once for every parent record the parent's listing turns up ("discovery").
//
// A poll fetches one page for each dataset that is due and one page for each discovered
// child that has work waiting, for as long as the poll's time budget lasts, and asks to be
// polled again at once while anything is left.  For every page: the whole response is
// checked, the new and changed records are emitted, the child work list, the dedup
// manifest and last the checkpoint are stored.  Whatever fails before the checkpoint is
// stored is done again from the checkpoint, so a failure costs duplicates and never
// records.

const API_PREFIX = "/v1/compliance";
const API_VERSION = "2023-06-01";
const INDEXING_LAG_MS = 60000; // a window ends this far behind the present
const MAX_WALK_AGE_MS = 23 * 3600000; // page cursors expire after 24 hours
const MAX_ID_CHARS = 512; // the longest ID that is used in a path or as an identity
const MAX_CHILD_FAILURES = 10;
const ABSENT_SCANS = 3; // full listings a parent must be missing from before its children are dropped
const REFRESH_MS = 3600000; // children are read again this often even if the parent did not change
const POLL_BUDGET_MS = 30000; // no new request is started after this much of a poll
const POLL_HARD_MS = 240000; // a poll does not wait for a retry beyond this
const SHARD_ENTRIES = 2000; // a stored map is split into shards of at most this many entries
const SHARD_CHARS = 340000; // and at most this many characters, which is under the 1 MiB a state value may be
const MAX_SHARD_BITS = 7; // at most 128 shards, 256,000 entries
const CACHE_ENTRIES = 100000; // manifest entries kept in memory between polls
const HASH_SLICE = 32768; // characters hashed between two returns to the host

/**
 * @typedef {object} Dataset
 * @property {string} path     below /v1/compliance, with {placeholders}
 * @property {string} [rows]   the member holding the records; without one the response is the record
 * @property {"after_id" | "page"} [cursor]  the query parameter that carries the page cursor
 * @property {string} [window] the record time the endpoint can filter on
 * @property {boolean} [event] an event happens once and is never revised; anything else is a record that can change
 * @property {number} [limit]  the largest page the endpoint serves
 * @property {string} [time]   the member holding the record's event or change time; without one, the time of collection
 * @property {string[][]} id   the members that identify a record, alternatives in order
 */

/** @type {Record<string, Dataset>} */
const DATASETS = {
  "activities": { path: "/activities", rows: "data", cursor: "after_id", window: "created_at", event: true, limit: 5000, time: "created_at", id: [["id"]] },
  "organizations": { path: "/organizations", rows: "data", cursor: "page", limit: 1000, id: [["uuid"]] },
  "organization-users": { path: "/organizations/{organization_id}/users", rows: "data", cursor: "page", limit: 1000, id: [["id"]] },
  "organization-roles": { path: "/organizations/{organization_id}/roles", rows: "data", cursor: "page", limit: 1000, time: "updated_at", id: [["id"]] },
  "organization-role": { path: "/organizations/{organization_id}/roles/{role_id}", time: "updated_at", id: [["id"]] },
  "role-permissions": { path: "/organizations/{organization_id}/roles/{role_id}/permissions", rows: "data", cursor: "page", limit: 1000, id: [["resource_type", "resource_id", "action"]] },
  "organization-settings": { path: "/organizations/{organization_id}/settings", id: [["organization_id"]] },
  "groups": { path: "/groups", rows: "data", cursor: "page", limit: 1000, time: "updated_at", id: [["id"]] },
  "group": { path: "/groups/{group_id}", time: "updated_at", id: [["id"]] },
  "group-members": { path: "/groups/{group_id}/members", rows: "data", cursor: "page", limit: 1000, time: "updated_at", id: [["user_id"]] },
  "chats": { path: "/apps/chats", rows: "data", cursor: "after_id", window: "updated_at", limit: 1000, time: "updated_at", id: [["id"]] },
  "chat-messages": { path: "/apps/chats/{chat_id}/messages", rows: "chat_messages", cursor: "after_id", window: "created_at", event: true, limit: 1000, time: "created_at", id: [["id"]] },
  "file-metadata": { path: "/apps/chats/files/{file_id}", time: "created_at", id: [["id"]] },
  "generated-file-metadata": { path: "/apps/chats/generated-files/{file_id}", time: "created_at", id: [["id"]] },
  "projects": { path: "/apps/projects", rows: "data", cursor: "page", limit: 100, time: "updated_at", id: [["id"]] },
  "project": { path: "/apps/projects/{project_id}", time: "updated_at", id: [["id"]] },
  "project-attachments": { path: "/apps/projects/{project_id}/attachments", rows: "data", cursor: "page", limit: 100, time: "created_at", id: [["id"]] },
  "project-collaborators": { path: "/apps/projects/{project_id}/collaborators", rows: "data", cursor: "page", limit: 100, id: [["type", "user_id"], ["type", "group_id"], ["type", "organization_uuid"], ["type", "organization_role"]] },
  "project-document": { path: "/apps/projects/documents/{document_id}", time: "created_at", id: [["id"]] },
  "project-document-metadata": { path: "/apps/projects/documents/{document_id}/metadata", time: "created_at", id: [["id"]] },
  "artifact-metadata": { path: "/apps/artifacts/{artifact_version_id}", time: "created_at", id: [["version_id"]] },
  "local-sessions": { path: "/apps/sessions/local", rows: "data", cursor: "page", window: "updated_at", limit: 500, time: "updated_at", id: [["id"]] },
  "local-session": { path: "/apps/sessions/local/{session_id}", time: "updated_at", id: [["id"]] },
  "local-session-messages": { path: "/apps/sessions/local/{session_id}/messages", rows: "data", cursor: "page", event: true, limit: 1000, time: "created_at", id: [["id"]] },
  "remote-sessions": { path: "/apps/sessions/remote", rows: "data", cursor: "page", limit: 500, time: "updated_at", id: [["id"]] },
  "remote-session-messages": { path: "/apps/sessions/remote/{session_id}/messages", rows: "data", cursor: "page", event: true, limit: 1000, time: "created_at", id: [["id"]] },
};

// A dataset that can be discovered: the dataset whose records name its instances, and the
// placeholder the record's ID fills.
/** @type {Record<string, [string, string]>} */
const CHILD_OF = {
  "organization-users": ["organizations", "organization_id"],
  "organization-roles": ["organizations", "organization_id"],
  "role-permissions": ["organization-roles", "role_id"],
  "group-members": ["groups", "group_id"],
  "chat-messages": ["chats", "chat_id"],
  "project-attachments": ["projects", "project_id"],
  "project-collaborators": ["projects", "project_id"],
  "local-session-messages": ["local-sessions", "session_id"],
  "remote-session-messages": ["remote-sessions", "session_id"],
};

// Listings that say nothing when a record is deleted.  A child whose parent is missing
// from ABSENT_SCANS complete listings in a row is dropped.
const ABSENCE_TRACKED = new Set(["organizations", "groups", "projects", "local-sessions"]);

const PLACEHOLDER = /\{([a-z_]+)\}/g;
const BAD_ID = /[\/\\?#]/;
const RFC3339 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)$/;
const UNSAFE_KEY = /[^\x20-\x7e]/;

/** @typedef {{name: string, d: Dataset, params: Record<string, string>, ctx: Record<string, string> | null, key: string, path: string}} Unit */

// ------------------------------------------------------------------------ configuration

const cfg = gw.config;

/** @param {string} msg @returns {never} */
function refuse(msg) {
  throw new Error("invalid configuration: " + msg);
}

const INTERVAL_MS = Number(cfg.Request_Interval) * 1000;
const LOOKBACK_MS = Number(cfg.Lookback) * 3600000;
const OVERLAP_MS = Number(cfg.Overlap_Seconds) * 1000;
const PAGE_SIZE = Number(cfg.Page_Size);
const MAX_RETRIES = Number(cfg.Max_Retries);
const MAX_CHILDREN = Number(cfg.Max_Children);
const MAX_PENDING = Number(cfg.Max_Pending);
if (MAX_PENDING < MAX_CHILDREN) refuse("Max-Pending must be at least Max-Children");

// The base URL is an origin and nothing else: a path, query or fragment would be lost or
// mangled when the request path is appended, and credentials do not belong in a URL.
let BASE = String(cfg.Base_URL).trim().replace(/\/+$/, "");
if (!BASE.includes("://")) BASE = "https://" + BASE;
if (!/^https?:\/\/[^\/?#@\s]+$/.test(BASE)) {
  refuse("Base-URL must be a bare origin such as https://api.anthropic.com, with no credentials, path, query or fragment");
}
if (/[\r\n]/.test(String(cfg.Api_Key))) refuse("Api-Key must not contain a line break");

/** @param {string} path */
const placeholders = (path) => Array.from(path.matchAll(PLACEHOLDER), (m) => m[1]);

/**
 * unit describes one thing to collect: a dataset and the IDs its path needs.  ctx holds
 * the IDs that came from discovery, which are attached to its entries as _parent.
 * @param {string} name @param {Record<string, string>} params @param {Record<string, string> | null} ctx
 * @returns {Unit}
 */
function unit(name, params, ctx) {
  const d = DATASETS[name];
  // the state key: an ID cannot hold a slash, so the join is unambiguous
  let key = [name, ...placeholders(d.path).map((p) => params[p])].join("/");
  if (key.length > 120 || /[^\x21-\x7e]/.test(key)) key = name + "/#" + gw.util.sha256Hex(key).slice(0, 32);
  const path = d.path.replace(PLACEHOLDER, (_, p) => encodeURIComponent(params[p]));
  return { name, d, params, ctx, key, path };
}

/** @type {Record<string, string>} */
const PARAMS = {};
for (const s of /** @type {string[]} */ (cfg.Parameter ?? [])) {
  const at = s.indexOf(":");
  const name = s.slice(0, Math.max(at, 0));
  const value = s.slice(at + 1);
  // the values are a customer's identifiers and are kept out of every message
  if (!/^[a-z_]+$/.test(name) || value === "" || value.length > MAX_ID_CHARS || BAD_ID.test(value)) {
    refuse("a Parameter must be name:opaque-id, the ID without / \\ ? or #");
  }
  if (Object.hasOwn(PARAMS, name)) refuse("Parameter " + name + " is given twice");
  PARAMS[name] = value;
}

/** The datasets collected with IDs from the configuration, or needing none. @type {Unit[]} */
const ROOTS = [];
/** The datasets to discover from each dataset's records. @type {Record<string, string[]>} */
const FOLLOW = {};
{
  const selected = /** @type {string[]} */ (cfg.Dataset);
  const used = new Set();
  for (const name of selected) {
    if (selected.indexOf(name) !== selected.lastIndexOf(name)) refuse("Dataset " + name + " is given twice");
    const need = placeholders(DATASETS[name].path);
    need.forEach((p) => used.add(p));
    const missing = need.filter((p) => !Object.hasOwn(PARAMS, p));
    if (missing.length === 0) {
      /** @type {Record<string, string>} */
      const own = {};
      for (const p of need) own[p] = PARAMS[p];
      ROOTS.push(unit(name, own, null));
      continue;
    }
    const from = CHILD_OF[name];
    if (from === undefined || !selected.includes(from[0])) {
      refuse("Dataset " + name + " needs Parameter " + missing.join(" and ") +
        (from === undefined ? "" : ", or Dataset " + from[0] + " to discover it from"));
    }
    (FOLLOW[from[0]] ??= []).push(name);
  }
  for (const name of Object.keys(PARAMS)) {
    if (!used.has(name)) refuse("Parameter " + name + " is not used by any selected Dataset");
  }
}

const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

// ------------------------------------------------------------------------------ helpers

/** StatusError is a response that was not a 200.  The body is never shown, it can echo request data. */
class StatusError extends Error {
  /** @param {number} status @param {string} dataset */
  constructor(status, dataset) {
    super("Compliance HTTP " + status + " for " + dataset + "; state retained");
    this.status = status;
  }
}

/** Halt ends the poll without an error: delayMs until the next one, negative when the ingester is stopping. */
class Halt extends Error {
  /** @param {number} delayMs @param {string} why */
  constructor(delayMs, why) {
    super(why);
    this.delayMs = delayMs;
  }
}

/** Deferred is a page put off because the child work list has no room for what it discovers. */
class Deferred extends Error {}

/** @param {number} ms */
const iso = (ms) => new Date(ms).toISOString();

/** A value parsed from JSON that is an object and not an array or a number kept as raw JSON. @param {unknown} v */
const isObject = (v) => v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype;

/**
 * fitsValue says whether text is small enough to be attached to an entry as a value.  The
 * limit is in bytes, and text is only encoded to count them when its length leaves room
 * for doubt.
 * @param {string} s
 */
function fitsValue(s) {
  const max = gw.limits.maxValueBytes;
  return s.length <= max && (s.length * 3 <= max || gw.util.utf8Encode(s).length <= max);
}

/** The time in an RFC 3339 string with an explicit offset, in epoch milliseconds, or NaN. @param {unknown} v */
const timeOf = (v) => (typeof v === "string" && RFC3339.test(v) ? Date.parse(v) : NaN);

/** @param {string} s */
function fnv(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return (h ^ (h >>> 15)) >>> 0;
}

// ----------------------------------------------------------------------- stored maps
//
// The host stores values of at most 1 MiB under exact keys: no listing, no delete.  A map
// that can outgrow one value, a dedup manifest or a child work list, is kept as 2^bits
// shards, entries placed by a hash of their key.  When a shard is full the number of
// shards doubles.  The owner stores `bits` with its own checkpoint after flush and then
// calls cleanup, which empties the shards the map grew out of.

/** Manifest shards kept between polls, least recently used first.  @type {Map<string, Map<string, any>>} */
const shardCache = new Map();

class StoredMap {
  /**
   * @param {string} base   state key prefix
   * @param {number} bits   as last stored by the owner
   * @param {boolean} manifest  a manifest is cached between polls and, when it cannot
   *   grow any more, forgets its oldest entries; forgetting one costs a duplicate
   */
  constructor(base, bits, manifest) {
    this.base = base;
    this.bits = bits | 0;
    this.manifest = manifest;
    /** @type {Map<number, Map<string, any>>} */
    this.shards = new Map();
    /** @type {Set<number>} */
    this.dirty = new Set();
    /** @type {string[]} */
    this.stale = [];
  }

  /** @param {number} i */
  keyOf(i) {
    return this.base + this.bits + "." + i;
  }

  /** @param {string} k */
  indexOf(k) {
    return this.bits === 0 ? 0 : fnv(k) & ((1 << this.bits) - 1);
  }

  /** Load the shards holding these keys, or every shard.  @param {Iterable<string> | null} keys */
  async load(keys) {
    /** @type {Set<number>} */
    const want = new Set();
    if (keys === null) for (let i = 0; i < 1 << this.bits; i++) want.add(i);
    else for (const k of keys) want.add(this.indexOf(k));
    await Promise.all(Array.from(want, async (i) => {
      if (this.shards.has(i)) return;
      const key = this.keyOf(i);
      let m = this.manifest ? shardCache.get(key) : undefined;
      if (m !== undefined) {
        shardCache.delete(key); // moves it to the recently used end
      } else {
        const raw = await gw.state.get(key);
        m = new Map(raw ? JSON.parse(raw) : []);
      }
      if (this.manifest) shardCache.set(key, m);
      this.shards.set(i, m);
    }));
  }

  /** @param {string} k */
  shard(k) {
    const m = this.shards.get(this.indexOf(k));
    if (m === undefined) throw new Error("stored map " + this.base + " was read before it was loaded");
    return m;
  }

  /** @param {string} k */
  get(k) {
    return this.shard(k).get(k);
  }

  /** @param {string} k @param {any} v */
  set(k, v) {
    this.shard(k).set(k, v);
    this.dirty.add(this.indexOf(k));
  }

  /** @param {string} k */
  delete(k) {
    if (this.shard(k).delete(k)) this.dirty.add(this.indexOf(k));
  }

  /** Store what changed.  drop, when given, says which values need not be kept.  @param {((v: any) => boolean) | null} [drop] */
  async flush(drop) {
    while (this.dirty.size > 0) {
      const full = this.bits >= MAX_SHARD_BITS;
      /** @type {[number, string][]} */
      const out = [];
      let over = false;
      for (const i of this.dirty) {
        const m = /** @type {Map<string, any>} */ (this.shards.get(i));
        if (drop) for (const [k, v] of m) if (drop(v)) m.delete(k);
        let text = JSON.stringify(Array.from(m));
        while (full && this.manifest && (m.size > SHARD_ENTRIES || text.length > SHARD_CHARS)) {
          // a manifest that cannot grow forgets its oldest entries, an eighth at a time
          let n = Math.max(m.size - SHARD_ENTRIES, m.size >> 3, 1);
          for (const k of m.keys()) {
            if (n-- <= 0) break;
            m.delete(k);
          }
          text = JSON.stringify(Array.from(m));
        }
        if (m.size > SHARD_ENTRIES || text.length > SHARD_CHARS) over = true;
        out.push([i, text]);
      }
      if (!over) {
        await Promise.all(out.map(([i, text]) => gw.state.put(this.keyOf(i), text)));
        this.dirty.clear();
        return;
      }
      if (full) throw new Error("stored map " + this.base + " is full");
      await this.grow();
      drop = null;
    }
  }

  /** Double the number of shards.  Nothing is stored here, every new shard is left dirty. */
  async grow() {
    await this.load(null);
    const old = this.shards;
    for (const i of old.keys()) {
      this.stale.push(this.keyOf(i));
      shardCache.delete(this.keyOf(i));
    }
    this.bits++;
    this.shards = new Map();
    this.dirty = new Set();
    for (let i = 0; i < 1 << this.bits; i++) {
      const m = new Map();
      this.shards.set(i, m);
      this.dirty.add(i);
      if (this.manifest) shardCache.set(this.keyOf(i), m);
    }
    for (const m of old.values()) for (const [k, v] of m) this.shard(k).set(k, v);
  }

  /** Empty the shards the map grew out of, once the owner has stored the new bits. */
  async cleanup() {
    const stale = this.stale;
    this.stale = [];
    await Promise.all(stale.map((k) => gw.state.put(k, "")));
  }
}

/** Keep the manifest cache within CACHE_ENTRIES, dropping the least recently used shards. */
function trimCache() {
  let n = 0;
  for (const m of shardCache.values()) n += m.size;
  for (const [k, m] of shardCache) {
    if (n <= CACHE_ENTRIES) break;
    shardCache.delete(k);
    n -= m.size;
  }
}

// ------------------------------------------------------------------- child work lists
//
// A dataset with discovered children keeps a work list: one item per child, under the
// child's state key.
//
//   d   the child's dataset            p   the IDs its path needs
//   r   the revision of the parent record that last queued it (the record's digest)
//   pe  1 while it has work waiting    rd  1 when it is dropped for good after this run
//   la  when it was last attempted     lc  when it last completed
//   f   failures in a row              ra  not to be tried again before this time
//   ab  complete parent listings in a row it was missing from

/** @typedef {{d: string, p: Record<string, string>, r: string, pe: number, rd?: number, la?: number, lc?: number, f?: number, ra?: number, ab?: number}} Work */

/** @type {Map<string, Worklist>} */
const worklists = new Map();

class Worklist {
  /** @param {Unit} root @param {StoredMap} map */
  constructor(root, map) {
    this.root = root;
    this.map = map;
    this.size = 0;
    for (const m of map.shards.values()) this.size += m.size;
    /** Children whose state is to be cleared once their removal is stored.  @type {[string, string | null][]} */
    this.cleared = [];
  }

  /** @param {Unit} root */
  static async open(root) {
    let wl = worklists.get(root.key);
    if (wl !== undefined) return wl;
    const map = new StoredMap(root.key + "/w", Number((await gw.state.get(root.key + "/w")) ?? 0), false);
    await map.load(null);
    wl = new Worklist(root, map);
    // a child dataset that is no longer selected has no stream to write to
    for (const [k, w] of wl.items()) {
      const from = CHILD_OF[w.d];
      if (from === undefined || !(FOLLOW[from[0]] ?? []).includes(w.d)) wl.remove(k, null);
    }
    // and a lowered Max-Pending takes what can be given up without skipping anything
    const victim = victims(wl, new Set());
    for (let k; wl.size > MAX_PENDING && (k = victim()) !== null; ) wl.remove(k, null);
    await wl.flush();
    worklists.set(root.key, wl);
    return wl;
  }

  /** @returns {[string, Work][]} */
  items() {
    /** @type {[string, Work][]} */
    const out = [];
    for (const m of this.map.shards.values()) for (const e of m) out.push(e);
    return out;
  }

  /** @param {string} k @returns {Work | undefined} */
  get(k) {
    return this.map.get(k);
  }

  /** @param {string} k @param {Work} w */
  set(k, w) {
    if (this.map.get(k) === undefined) this.size++;
    this.map.set(k, w);
  }

  /** Drop a child, and mark its state retired under a revision when one is given.  @param {string} k @param {string | null} retired */
  remove(k, retired) {
    if (this.map.get(k) === undefined) return;
    this.size--;
    this.map.delete(k);
    this.cleared.push([k, retired]);
  }

  // The list is what says a child's state is in use, so a removal is stored first and the
  // state it orphans is cleared after.
  async flush() {
    const bits = this.map.bits;
    await this.map.flush();
    if (this.map.bits !== bits) {
      await gw.state.put(this.root.key + "/w", String(this.map.bits));
      await this.map.cleanup();
    }
    const cleared = this.cleared;
    this.cleared = [];
    for (const [k, retired] of cleared) await clearState(k, retired);
  }
}

/**
 * Clear a child's manifest and page walk.  Its lower bound and history marker stay, so a
 * child that comes back does not start over.  retired, when given, is the revision of the
 * deleted parent: the child is not queued again while the parent stays at that revision.
 * @param {string} key @param {string | null} retired
 */
async function clearState(key, retired) {
  const cp = await gw.state.getJSON(key);
  if (cp === null && retired === null) return;
  const next = cp ?? {};
  const bits = next.mb | 0;
  for (let i = 0; i < 1 << bits; i++) {
    const k = key + "/m" + bits + "." + i;
    shardCache.delete(k);
    if (await gw.state.get(k)) await gw.state.put(k, "");
  }
  delete next.walk;
  delete next.mb;
  if (retired !== null) next.retired = retired;
  await gw.state.putJSON(key, next);
}

/**
 * The work that is ready to run, the longest waiting first.
 * @param {Worklist} wl @param {number} now @returns {[number, string, number][]} [last attempt, key, failures]
 */
function ready(wl, now) {
  /** @type {[number, string, number][]} */
  const out = [];
  for (const [k, w] of wl.items()) if (w.pe && now >= (w.ra ?? 0)) out.push([w.la ?? Infinity, k, w.f ?? 0]);
  return out.sort((a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] < b[1] ? -1 : 1));
}

/**
 * victims returns a function that names the next item that may be given up to make room,
 * or null.  Completed work goes first, the longest completed first, then work that has
 * failed MAX_CHILD_FAILURES times in a row.  Work that is waiting and healthy is never
 * given up: that would skip unread data.
 * @param {Worklist} wl @param {Set<string>} keep  the keys scheduled for this poll
 */
function victims(wl, keep) {
  /** @type {[number, string][] | null} */
  let list = null;
  let at = 0;
  return () => {
    if (list === null) {
      /** @type {[number, string][]} */
      const done = [];
      /** @type {[number, string][]} */
      const stuck = [];
      for (const [k, w] of wl.items()) {
        if (!w.pe) done.push([w.lc ?? 0, k]);
        else if ((w.f ?? 0) >= MAX_CHILD_FAILURES) stuck.push([w.la ?? 0, k]);
      }
      /** @param {[number, string]} a @param {[number, string]} b */
      const order = (a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : 1);
      list = done.sort(order).concat(stuck.sort(order));
    }
    while (at < list.length) {
      const k = list[at++][1];
      const w = wl.get(k);
      // it may have been queued again since the list was made
      if (w !== undefined && !keep.has(k) && (!w.pe || (w.f ?? 0) >= MAX_CHILD_FAILURES)) return k;
    }
    return null;
  };
}

/**
 * candidates lists the children a parent record names.  A parent whose ID cannot be used
 * is still ingested, only its children are skipped.
 * @param {Unit} u @param {any} row @param {string} rev @param {{key: string, name: string, params: Record<string, string>, rev: string, deleted: boolean, active: boolean}[]} out
 */
function candidates(u, row, rev, out) {
  const id = row[u.name === "organizations" ? "uuid" : "id"];
  const deleted = (u.name === "chats" || u.name === "projects") && row.deleted_at !== undefined && row.deleted_at !== null;
  // a pending remote session has no transcript yet, its revision changes when it starts
  if (u.name === "remote-sessions" && row.status === "pending") return;
  let why = "";
  if (typeof id !== "string" || id === "") why = "has no ID";
  else if (id.length > MAX_ID_CHARS) why = "has an ID too long to use";
  else if (BAD_ID.test(id)) why = "has an ID with a character that cannot be used in a path";
  if (why !== "") {
    gw.log.warn("parent record " + why + ", it is ingested and its children are skipped", { dataset: u.name });
    return;
  }
  const active = u.name === "remote-sessions" && row.status === "active";
  for (const name of FOLLOW[u.name]) {
    const params = { ...u.params, [CHILD_OF[name][1]]: id };
    out.push({ key: unit(name, params, null).key, name, params, rev, deleted, active });
  }
}

// ------------------------------------------------------------------------------ requests

/** A page size that had to be lowered because a response was over the host's size limit.  @type {Map<string, number>} */
const shrunk = new Map();
let pollHardAt = 0;

/** @param {string | undefined} v  a Retry-After header, in seconds or as an HTTP date */
function retryAfterMs(v) {
  if (v === undefined) return 0;
  if (/^\d+$/.test(v.trim())) return Number(v) * 1000;
  const at = Date.parse(v);
  return Number.isNaN(at) ? 0 : Math.max(at - Date.now(), 0);
}

/**
 * @param {Unit} u @param {{since: string, until: string, cursor: string}} walk @param {boolean} windowed
 */
function query(u, walk, windowed) {
  const d = u.d;
  /** @type {Record<string, string | number>} */
  const q = {};
  if (d.rows) q.limit = Math.min(PAGE_SIZE, d.limit ?? PAGE_SIZE, shrunk.get(u.name) ?? PAGE_SIZE);
  if (windowed) {
    q[d.window + ".gte"] = walk.since;
    // local sessions document only the lower bound
    if (u.name !== "local-sessions") q[d.window + ".lte"] = walk.until;
  }
  if (walk.cursor !== "" && d.cursor) q[d.cursor] = walk.cursor;
  if (u.name === "activities" || u.name.endsWith("messages")) q.order = "asc";
  if (u.name === "chats") q.order_by = "updated_at";
  return q;
}

/**
 * fetchPage performs one request and returns the body of a 200.  A 429, a 5xx and a
 * failure in transit are tried again, Max-Retries times, after 1, 2, 4 ... 60 seconds or
 * the Retry-After the server asked for if that is longer.  "x-should-retry: false" is
 * never retried.  A wait that does not fit in the poll ends the poll instead.
 * @param {Unit} u @param {{since: string, until: string, cursor: string}} walk @param {boolean} windowed
 * @returns {Promise<string>}
 */
async function fetchPage(u, walk, windowed) {
  const q = query(u, walk, windowed);
  for (let attempt = 0; ; attempt++) {
    if (await limiter.wait()) throw new Halt(-1, "stopping");
    let res = null;
    let code = "";
    try {
      res = await gw.http.request({
        url: BASE + API_PREFIX + u.path,
        query: q,
        headers: { "x-api-key": String(cfg.Api_Key), "anthropic-version": API_VERSION, "Accept": "application/json" },
        redirect: "manual", // the key is not sent anywhere a response points to
      });
    } catch (e) {
      if (!(e instanceof gw.GwError)) throw e;
      code = e.code;
      if (code === "ECANCELED") throw new Halt(-1, "stopping");
      if (code === "ETOOBIG" && Number(q.limit) > 1) {
        // the page is more than the host will hand over: ask for half as many records
        q.limit = Math.floor(Number(q.limit) / 2);
        shrunk.set(u.name, q.limit);
        gw.log.warn("response over the size limit, page size lowered", { dataset: u.name, limit: q.limit });
        attempt--;
        continue;
      }
      // the host's message can hold the URL, and the URL a customer's identifiers
      if (code !== "EIO" && code !== "ETIMEDOUT") throw new Error("Compliance request for " + u.name + " was refused: " + code);
    }
    if (res !== null && res.status === 200) return res.body;
    let delay = Math.min(2 ** attempt, 60) * 1000;
    if (res !== null) {
      const again = (res.status === 429 || res.status >= 500) && res.headers["x-should-retry"] !== "false";
      if (!again || attempt >= MAX_RETRIES) throw new StatusError(res.status, u.name);
      const asked = retryAfterMs(res.headers["retry-after"]);
      // a server cannot hold the ingester off for longer than its own poll interval
      if (asked > INTERVAL_MS) throw new Halt(INTERVAL_MS, "HTTP " + res.status + " with a Retry-After beyond the poll interval");
      delay = Math.max(delay, asked);
    } else if (attempt >= MAX_RETRIES) {
      throw new Error("Compliance transport failed for " + u.name + " (" + code + "); state retained");
    }
    if (Date.now() + delay > pollHardAt) throw new Halt(delay, "a retry does not fit in this poll");
    if (await gw.sleep(delay)) throw new Halt(-1, "stopping");
  }
}

/**
 * continuation applies the paging contract: an after_id endpoint goes on only while
 * has_more is true and continues from last_id; a page endpoint stops when has_more is
 * false or, where there is no has_more, when next_page is null.
 * @param {any} env @param {Dataset} d @returns {string} the next cursor, "" at the end
 */
function continuation(env, d) {
  if (!d.cursor) return "";
  const has = env.has_more ?? null;
  if (has !== null && typeof has !== "boolean") throw new Error("response has an invalid has_more");
  if ((d.cursor === "after_id" || has !== null) && has !== true) return "";
  const raw = env[d.cursor === "after_id" ? "last_id" : "next_page"] ?? null;
  let next = "";
  if (typeof raw === "string") next = raw;
  else if (typeof raw === "number") next = String(raw);
  else if (raw !== null && typeof raw === "object" && typeof raw.rawJSON === "string") next = raw.rawJSON; // a long integer, digit for digit
  else if (raw !== null) throw new Error("response has an invalid pagination token");
  if (has === true && next === "") throw new Error("response says there is more but gives no token to continue with");
  return next;
}

/** The key a record is known by between polls, or null when it has no usable identity.  @param {any} row @param {string[][]} alternatives */
function identity(row, alternatives) {
  for (const fields of alternatives) {
    /** @type {string[] | null} */
    let parts = [];
    for (const f of fields) {
      const v = row[f];
      if (typeof v !== "string" || v === "" || v.length > MAX_ID_CHARS) {
        parts = null;
        break;
      }
      parts.push(f, v);
    }
    if (parts === null) continue;
    let key = fields.length === 1 ? parts[1] : JSON.stringify(parts);
    // manifest keys are kept short and plain so that a shard has a known largest size
    if (key.length > 160 || key[0] === "#" || UNSAFE_KEY.test(key)) key = "#" + gw.util.sha256Hex(key).slice(0, 32);
    return key;
  }
  return null;
}

let hashed = 0; // characters hashed since plugin code last returned to the host

/**
 * sha is SHA-256 in hex.  It runs in the interpreter and takes seconds for a megabyte, so a
 * long text is hashed in slices with a return to the host in between, which is what the
 * time limit on plugin code counts from, and the slices' digests are hashed again.
 * @param {string} text
 */
async function sha(text) {
  let acc = "";
  for (let i = 0; i === 0 || i < text.length; i += HASH_SLICE) {
    if (hashed >= HASH_SLICE) {
      hashed = 0;
      if (await gw.sleep(0)) throw new Halt(-1, "stopping");
    }
    const part = text.slice(i, i + HASH_SLICE);
    hashed += part.length;
    acc += gw.util.sha256Hex(part);
  }
  return acc.length === 64 ? acc : gw.util.sha256Hex(acc);
}

/** @param {string} text */
function tooLarge(text) {
  const max = gw.limits.maxEntryBytes;
  return text.length > max || (text.length * 3 > max && gw.util.utf8Encode(text).length > max);
}

/**
 * marker stands in for a record too large to be an entry: what identifies the record, and
 * why it is not there.  Failing instead would stop the dataset at that record for good.
 * @param {Unit} u @param {any} row @param {string} text
 */
function marker(u, row, text) {
  gw.log.warn("record is too large, wrote a marker entry", { dataset: u.name, chars: text.length });
  /** @type {Record<string, any>} */
  const out = {};
  for (const f of [...u.d.id.flat(), u.d.time ?? "id"]) {
    if (typeof row[f] === "string" && row[f].length <= MAX_ID_CHARS) out[f] = row[f];
  }
  out._gravwell = { reason: "Compliance record exceeds the entry size limit", limit: gw.limits.maxEntryBytes };
  return JSON.stringify(out);
}

// ------------------------------------------------------------------------------ one page

/** The children seen so far in the current listing of a root, for ABSENCE_TRACKED roots.  @type {Map<string, {started: string, seen: Set<string>}>} */
const scans = new Map();

/**
 * step fetches and handles one page of a unit and reports whether its walk has more.
 * Anything thrown from here except a Deferred leaves the caches unfit for use.
 * @param {Unit} u
 * @param {Unit} root        the unit whose work list holds u's children (u itself for a root)
 * @param {Worklist | null} wl
 * @param {Set<string>} keep work scheduled for this poll, which is not given up for room
 * @returns {Promise<boolean>}
 */
async function step(u, root, wl, keep) {
  const d = u.d;
  const now = Date.now();
  const kids = wl !== null ? FOLLOW[u.name] ?? [] : [];
  // A listing that can be filtered by time is still read in full when its children are
  // followed, so that an unchanged parent is seen and its children refreshed.  Chats are
  // not: a chat is returned again whenever it gets a message, moves or is deleted.
  const fullScan = u.name === "local-sessions" && kids.length > 0;
  const tracksWindow = d.window !== undefined && !fullScan;
  /** @param {{full?: boolean}} w */
  const windowed = (w) => tracksWindow && !w.full;
  const cp = (await gw.state.getJSON(u.key)) ?? {};

  /** @param {any} w */
  const begin = (w) => {
    w.cursor = "";
    w.started = iso(now);
    w.until = iso(windowed(w) ? now - INDEXING_LAG_MS : now);
    return w;
  };
  let walk = cp.walk;
  let resumed = false;
  if (walk && walk.cursor) {
    if (now - Date.parse(walk.started) < MAX_WALK_AGE_MS) {
      resumed = true;
    } else {
      gw.log.warn("stored page walk is older than its cursor can be, starting it again from the first page", { dataset: u.name });
      begin(walk);
    }
  } else {
    // a stored lower bound always wins over Lookback.  The messages of a discovered chat
    // are read in full the first time, and by creation time from then on.
    walk = begin({ since: cp.since ?? iso(now - LOOKBACK_MS), ...(u.ctx !== null && u.name === "chat-messages" && !cp.hist ? { full: true } : {}) });
  }

  let body;
  try {
    body = await fetchPage(u, walk, windowed(walk));
  } catch (e) {
    // a stored cursor the API no longer takes will never work: start over, once
    if (!(resumed && e instanceof StatusError && e.status === 400)) throw e;
    gw.log.warn("stored page cursor was rejected, starting the walk again from the first page", { dataset: u.name });
    body = await fetchPage(u, begin(walk), windowed(walk));
  }

  // the whole page is checked before any of it is written
  let env;
  try {
    env = gw.util.parseJSON(body);
  } catch (e) {
    throw new Error("Compliance response for " + u.name + " is not JSON");
  }
  if (!isObject(env)) throw new Error("Compliance response for " + u.name + " is not an object");
  if (env.type === "error" && env.error !== undefined && env.error !== null) throw new Error("Compliance returned an application error for " + u.name);
  let rows = [env];
  if (d.rows) {
    rows = env[d.rows];
    if (!Array.isArray(rows)) throw new Error("Compliance response for " + u.name + " has no " + d.rows + " array");
  }
  const next = continuation(env, d);
  if (next !== "" && next === walk.cursor) throw new Error("Compliance returned a repeated cursor for " + u.name);

  // What goes with each entry beside the record, as enumerated values: the dataset, the
  // IDs discovery supplied, and for a message the session it belongs to.  The record
  // itself is ingested as the API returned it.  A context too large to be a value is left
  // off and the record kept; what is logged is its size, never the context.
  /** @type {Record<string, string>} */
  const values = { _source: u.name };
  if (u.ctx !== null) {
    const ctx = u.ctx;
    const parent = Object.keys(ctx).map((k) => k + ":" + ctx[k]).join(",");
    if (fitsValue(parent)) values._parent = parent;
    else gw.log.warn("parent context is larger than an entry value can be, entries are ingested without _parent", { dataset: u.name, chars: parent.length });
  }
  if (d.rows && env.session !== undefined && env.session !== null) {
    const session = isObject(env.session) ? JSON.stringify(env.session) : "";
    if (session !== "" && fitsValue(session)) values._session = session;
    else gw.log.warn("session context is not an object or is too large, messages are ingested without _session", { dataset: u.name, chars: session.length });
  }
  // frozen, so that attaching it to every record of the page costs nothing per record
  Object.freeze(values);

  const tracked = u === root && wl !== null && ABSENCE_TRACKED.has(u.name);
  if (tracked) {
    if (walk.cursor === "") scans.set(u.key, { started: walk.started, seen: new Set() });
    else if (scans.get(u.key)?.started !== walk.started) scans.delete(u.key);
  }

  /** @type {{row: any, text: string, key: string, digest: string}[]} */
  const recs = [];
  /** @type {{key: string, name: string, params: Record<string, string>, rev: string, deleted: boolean, active: boolean}[]} */
  const found = [];
  for (const row of rows) {
    if (!isObject(row)) throw new Error("Compliance record for " + u.name + " is not an object");
    const text = JSON.stringify(row);
    // An event with an ID is known by the ID alone.  A record can change in place, so it
    // is told from its last version by a digest; so is anything without an ID.
    let key = identity(row, d.id);
    let digest = "";
    if (key === null) key = "#" + (await sha(text)).slice(0, 32);
    else if (!d.event) digest = (await sha(text)).slice(0, 16);
    recs.push({ row, text, key, digest });
    if (kids.length > 0) candidates(u, row, digest || key, found);
  }

  const man = new StoredMap(u.key + "/m", cp.mb, true);
  await man.load(recs.map((r) => r.key));
  /** The revision each deleted parent's children were retired under.  @type {Map<string, string | undefined>} */
  const retired = new Map();
  if (wl !== null) {
    const list = wl;
    await Promise.all(found.filter((c) => c.deleted && list.get(c.key) === undefined).map(async (c) => {
      retired.set(c.key, ((await gw.state.getJSON(c.key)) ?? {}).retired);
    }));
  }

  // Children first.  A page whose children do not fit in the work list is put off whole:
  // what was queued so far is kept, nothing of the page is written.
  if (wl !== null && found.length > 0) {
    const victim = victims(wl, keep);
    const seen = tracked ? scans.get(u.key)?.seen : undefined;
    try {
      for (const c of found) {
        const old = wl.get(c.key);
        seen?.add(c.key);
        if (old === undefined) {
          if (c.deleted && retired.get(c.key) === c.rev) continue;
          if (wl.size >= MAX_PENDING) {
            const k = victim();
            if (k === null) throw new Deferred("the child work list is full");
            wl.remove(k, null);
          }
        }
        if (c.deleted) {
          // the children of a deleted parent are read one last time and then dropped
          wl.set(c.key, { ...(old ?? { d: c.name, p: c.params, la: now }), r: c.rev, pe: 1, rd: 1, ab: 0 });
          continue;
        }
        // Members and content change without the parent changing, so children are read
        // again every hour.  A local session's revision changes whenever its transcript
        // grows, so it is not; an active remote session is read on every listing.
        const refresh = old !== undefined && !old.pe && (c.active || (u.name !== "local-sessions" && now - (old.lc ?? 0) >= REFRESH_MS));
        if (old === undefined || old.r !== c.rev || refresh) {
          /** @type {Work} */
          const w = { d: c.name, p: c.params, r: c.rev, pe: 1, la: old === undefined ? now : old.la };
          if (old?.lc) w.lc = old.lc;
          // failures are about the child and outlive a change of the parent, the wait does not
          if (old?.f) w.f = old.f;
          if (old?.ra && old.r === c.rev) w.ra = old.ra;
          wl.set(c.key, w);
        } else if (old.ab) {
          wl.set(c.key, { ...old, ab: 0 });
        }
      }
    } catch (e) {
      if (e instanceof Deferred) await wl.flush();
      throw e;
    }
  }

  // A later window starts at keepFrom, so only what is at or after it can be returned
  // again and has to be remembered.  That keeps the manifest of a windowed dataset to one
  // overlap's worth of records however long the walk is.
  const untilMs = Date.parse(walk.until);
  const nextSince = (walk.full && tracksWindow ? untilMs - INDEXING_LAG_MS : untilMs) - OVERLAP_MS;
  const keepFrom = Math.floor(nextSince / 1000) - 1;
  /** @type {[string, string | number][]} */
  const out = [];
  /** @type {Map<string, string>} */
  const inPage = new Map();
  for (const r of recs) {
    const prev = man.get(r.key);
    const known = prev !== undefined ? (Array.isArray(prev) ? prev[0] : prev) : inPage.get(r.key);
    const unchanged = known !== undefined && (d.event || known === r.digest);
    inPage.set(r.key, r.digest);
    const t = timeOf(d.time ? r.row[d.time] : undefined);
    if (tracksWindow) {
      const w = timeOf(r.row[/** @type {string} */ (d.window)]);
      const seen = Math.floor((Number.isNaN(w) ? (Number.isNaN(t) ? now : t) : w) / 1000);
      if (seen < keepFrom) man.delete(r.key);
      else if (!unchanged || !Array.isArray(prev)) man.set(r.key, [r.digest, seen]);
    } else if (!unchanged || prev === undefined) {
      man.set(r.key, r.digest);
    }
    if (unchanged) continue;
    const data = tooLarge(r.text) ? marker(u, r.row, r.text) : r.text;
    out.push([data, Number.isNaN(t) ? now : r.row[/** @type {string} */ (d.time)]]);
  }

  for (const [data, ts] of out) gw.emit(u.name, data, ts, values);
  if (wl !== null) await wl.flush();
  // a manifest entry from before this walk's own lower bound cannot be returned again
  const floor = windowed(walk) ? Math.floor(Date.parse(walk.since) / 1000) - 1 : 0;
  await man.flush(floor > 0 ? (v) => Array.isArray(v) && v[1] < floor : null);
  cp.mb = man.bits;
  if (next !== "") {
    walk.cursor = next;
    cp.walk = walk;
  } else {
    delete cp.walk;
    cp.since = iso(nextSince);
    if (walk.full) cp.hist = true;
  }
  await gw.state.putJSON(u.key, cp);
  await man.cleanup();
  trimCache();
  gw.log.debug("page handled", { dataset: u.name, records: rows.length, written: out.length, more: next !== "" });
  return next !== "";
}

// -------------------------------------------------------------------------------- polls

/** Roots whose walk has completed in the current cycle.  @type {Set<string>} */
const done = new Set();
let cycleStart = 0;
let cycleOver = true;
let turn = 0;

function dropCaches() {
  shardCache.clear();
  worklists.clear();
  scans.clear();
}

/** @typedef {{deadline: number, pending: boolean, progress: boolean, errors: string[], failed: Set<string>, deferred: Set<string>}} PollState */

/** One page of a root dataset, if it is due.  @param {Unit} root @param {PollState} st */
async function walkRoot(root, st) {
  if (done.has(root.key)) return;
  const wl = FOLLOW[root.name] ? await Worklist.open(root) : null;
  if (wl !== null) {
    // Work that is waiting and healthy is drained before the parents are listed again.
    // A listing that is under way goes on, and work that keeps failing does not hold
    // the listing up.
    const waiting = ready(wl, Date.now());
    if (waiting.length > 0 && waiting.every((x) => x[2] === 0)) {
      const cp = await gw.state.getJSON(root.key);
      if (!(cp && cp.walk && cp.walk.cursor)) return;
    }
  }
  try {
    if (await step(root, root, wl, new Set())) {
      st.pending = true;
      return;
    }
  } catch (e) {
    if (e instanceof Deferred) {
      st.deferred.add(root.key);
      return;
    }
    dropCaches();
    if (e instanceof Halt) throw e;
    st.failed.add(root.key);
    st.errors.push(String(e instanceof Error ? e.message : e));
    return;
  }
  done.add(root.key);
  const scan = scans.get(root.key);
  scans.delete(root.key);
  if (wl === null || scan === undefined) return;
  // The listing was complete and all of it was seen by this instance: a direct child
  // whose parent was not in it has missed one more listing.
  for (const [k, w] of wl.items()) {
    if (CHILD_OF[w.d][0] !== root.name || scan.seen.has(k)) continue;
    const ab = (w.ab ?? 0) + 1;
    if (ab >= ABSENT_SCANS) wl.remove(k, null);
    else wl.set(k, { ...w, ab });
  }
  await wl.flush();
}

/** One page for each discovered child of a root that has work ready.  @param {Unit} root @param {PollState} st */
async function runChildren(root, st) {
  if (!FOLLOW[root.name]) return;
  let wl = await Worklist.open(root);
  const keys = ready(wl, Date.now()).slice(0, MAX_CHILDREN).map((x) => x[1]);
  const keep = new Set(keys);
  for (const k of keys) {
    if (Date.now() >= st.deadline) break;
    let w = wl.get(k);
    if (w === undefined) continue;
    /** @type {Record<string, string>} */
    const ctx = {};
    for (const p of Object.keys(w.p)) if (!Object.hasOwn(root.params, p)) ctx[p] = w.p[p];
    const at = Date.now();
    let more = false;
    let failure = "";
    let wait = 0;
    try {
      more = await step(unit(w.d, w.p, ctx), root, wl, keep);
    } catch (e) {
      if (e instanceof Deferred) {
        // its own children did not fit: it stays queued and waits a little for room
        more = true;
        wait = 60000;
      } else {
        dropCaches();
        if (e instanceof Halt) throw e;
        wl = await Worklist.open(root);
        if (e instanceof StatusError && e.status === 404 && !st.failed.has(root.key)) {
          // a 404 for an ID the listing just gave is content that was removed
          gw.log.warn("child resource was not found, it is complete until its parent changes", { dataset: w.d });
        } else {
          failure = String(e instanceof Error ? e.message : e);
        }
      }
    }
    st.progress = true;
    w = wl.get(k);
    if (w === undefined) continue;
    w = { ...w, la: at };
    delete w.f;
    delete w.ra;
    if (failure !== "") {
      w.f = Math.min((wl.get(k)?.f ?? 0) + 1, MAX_CHILD_FAILURES);
      w.ra = at + 60000 * 2 ** (w.f - 1);
      st.errors.push("pending " + failure);
    } else if (more) {
      if (wait > 0) w.ra = at + wait;
    } else if (!w.rd) {
      w.pe = 0;
      w.lc = Date.now();
    }
    if (failure === "" && !more && w.rd) wl.remove(k, w.r);
    else wl.set(k, w);
    await wl.flush();
  }
  if (ready(wl, Date.now()).length > 0) st.pending = true;
}

gw.register({
  async poll() {
    const now = Date.now();
    // A cycle is one pass over every selected dataset.  It ends when a poll finds nothing
    // left to do, or after a poll interval, so that a dataset that keeps failing does
    // not keep the others from being read again.
    if (cycleOver || now - cycleStart >= INTERVAL_MS) {
      cycleStart = now;
      cycleOver = false;
      done.clear();
    }
    pollHardAt = now + POLL_HARD_MS;
    /** @type {PollState} */
    const st = { deadline: now + POLL_BUDGET_MS, pending: false, progress: false, errors: [], failed: new Set(), deferred: new Set() };
    turn++;
    try {
      for (let i = 0; i < ROOTS.length && Date.now() < st.deadline; i++) await walkRoot(ROOTS[(i + turn) % ROOTS.length], st);
      for (let i = 0; i < ROOTS.length && Date.now() < st.deadline; i++) await runChildren(ROOTS[(i + turn) % ROOTS.length], st);
    } catch (e) {
      dropCaches();
      if (!(e instanceof Halt)) throw e;
      if (e.delayMs < 0) return INTERVAL_MS;
      gw.log.warn("poll cut short: " + e.message, { delayMs: e.delayMs });
      gw.status.setWarn("Claude Compliance API is holding requests off: " + e.message);
      return Math.min(Math.max(e.delayMs, 1000), INTERVAL_MS);
    }
    if (st.errors.length > 0) throw new Error(st.errors.join("; "));
    gw.status.clearWarn();
    // a root that is not done was waiting for its children or for its turn; one whose
    // page was put off is worth trying again once children have made room
    for (const root of ROOTS) {
      if (!done.has(root.key) && (!st.deferred.has(root.key) || st.progress)) st.pending = true;
    }
    if (st.pending) return 0;
    cycleOver = true;
    return INTERVAL_MS;
  },
});
