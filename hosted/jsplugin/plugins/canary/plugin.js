// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Thinkst Canary: incidents and audit trail.
//
// Each poll fetches one page from every configured API and asks to be polled again at
// once while any of them has more.  Records are passed through as the console sent them.

const INCIDENTS_PATH = "/api/v1/incidents/all";
const AUDIT_PATH = "/api/v1/audit_trail/fetch";
const PAGE_LIMIT = 100; // records asked for in a page, fewer once a page has been too large
const HASH_SLICE = 32768; // characters hashed between two returns to the host
const DAY_MS = 86400000;
const MAX_UNTIMED = 20000; // audit records without a usable time that are remembered
const ATTEMPTS = 3; // tries for a request that fails in transit
const RETRY_DELAY_MS = 2000;

const cfg = gw.config;
const base = String(cfg.Domain).includes("://") ? String(cfg.Domain).replace(/\/+$/, "") : "https://" + cfg.Domain;
const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

// parseTime reads the console's timestamps, "2006-01-02 15:04:05 UTC+0000", and returns
// epoch milliseconds or NaN.
function parseTime(s) {
  const m = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) [A-Za-z]+([+-]\d{2})(\d{2})$/.exec(String(s));
  return m ? Date.parse(m[1] + "T" + m[2] + m[3] + ":" + m[4]) : NaN;
}

// get fetches one page.  A request that fails in transit is tried again; a response with
// a status other than 200 is a refusal and is not.
async function get(path, query) {
  let last;
  for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    if (attempt > 0 && (await gw.sleep(RETRY_DELAY_MS))) break;
    await limiter.wait();
    let res;
    try {
      res = await gw.http.request({
        url: base + path,
        query: { ...query, auth_token: cfg.Token },
        headers: { Accept: "application/json" },
      });
    } catch (e) {
      if (!(e instanceof gw.GwError) || (e.code !== "EIO" && e.code !== "ETIMEDOUT")) throw e;
      last = e;
      continue;
    }
    if (res.status !== 200) throw new Error("invalid status code " + res.status);
    return gw.util.parseJSON(res.body);
  }
  throw last ?? new Error("request abandoned, the ingester is stopping");
}

// text renders a cursor, which the API sends as a string or a number, as a string.
function text(v) {
  if (v === null || v === undefined) return "";
  return typeof v === "object" && "rawJSON" in v ? v.rawJSON : String(v);
}

let hashed = 0; // characters hashed since plugin code last returned to the host

// hash is a short content hash.  SHA-256 runs in the interpreter, so a long text is hashed
// in slices with a return to the host in between, and the slices' digests are hashed again.
async function hash(s) {
  let acc = "";
  for (let i = 0; i === 0 || i < s.length; i += HASH_SLICE) {
    if (hashed >= HASH_SLICE) {
      hashed = 0;
      if (await gw.sleep(0)) throw new Error("poll abandoned, the ingester is stopping");
    }
    const part = s.slice(i, i + HASH_SLICE);
    hashed += part.length;
    acc += gw.util.sha256Hex(part);
  }
  return (acc.length === 64 ? acc : gw.util.sha256Hex(acc)).slice(0, 16);
}

/** How many records a page of each API is asked for.  @type {Record<string, number>} */
const limits = { incident: PAGE_LIMIT, audit: PAGE_LIMIT };

// getPage fetches the page a cursor points at, or the first page of a listing when there is
// none.  A page larger than a response may be is asked for again with half as many records,
// down to one.  The size of a page is fixed when a listing begins, limit may only be sent
// without a cursor and the console answers 400 to both together, so when that happens in
// the middle of a listing the listing is begun again from first, and restarted says so.
async function getPage(api, path, cursor, first) {
  let restarted = false;
  for (;;) {
    try {
      return { page: await get(path, cursor !== "" ? { cursor } : { ...first, limit: limits[api] }), restarted };
    } catch (e) {
      if (!(e instanceof gw.GwError) || e.code !== "ETOOBIG") throw e;
      if (limits[api] <= 1) throw new Error("a single Canary " + api + " record is larger than a response may be");
      limits[api] = Math.floor(limits[api] / 2);
      gw.log.warn("Canary page is larger than a response may be, asking for fewer records", { api, limit: limits[api] });
      if (cursor !== "") {
        cursor = "";
        restarted = true;
      }
    }
  }
}

async function pollIncidents() {
  const since = (await gw.state.get("incident-since-id")) ?? "";
  const cursor = (await gw.state.get("incident-cursor")) ?? "";
  // The listing being followed: the ID it began from, how many records it has returned, and
  // whether all of them came in the order of their IDs.  Only then is a listing that has to
  // be begun again sure to have nothing left below the newest ID seen, and it goes on from
  // there.  Otherwise it goes back to where it began, which writes records twice rather
  // than losing any.
  const began = { since, count: 0, ordered: true };
  let run = cursor !== "" ? (await gw.state.getJSON("incident-run")) ?? began : began;
  const from = run.ordered && run.count > 1 ? since : run.since;
  const { page, restarted } = await getPage("incident", INCIDENTS_PATH, cursor, { incidents_since: from === "" ? undefined : from });
  if (restarted) run = { since: from, count: 0, ordered: true };
  const incidents = Array.isArray(page.incidents) ? page.incidents : [];
  gw.log.debug("got incidents page", { count: incidents.length });

  let newSince = since;
  for (const rec of incidents) {
    const id = rec === null || typeof rec !== "object" ? NaN : Number(text(rec.updated_id));
    if (!Number.isInteger(id)) {
      // without its ID the cursor cannot be moved past this record, so writing it
      // would mean writing it again on every poll
      gw.log.error("incident has no usable updated_id, skipping record");
      continue;
    }
    if (newSince === "" || !(Number(newSince) >= id)) newSince = String(id);
    else if (run.count > 0) run.ordered = false;
    run.count++;
    gw.emit("incident", rec, parseTime(rec.updated_std));
  }
  await gw.state.put("incident-since-id", newSince);
  // next is only worth following when next_link is there with it
  const cur = page.cursor ?? {};
  const next = cur.next_link !== null && cur.next_link !== undefined ? text(cur.next) : "";
  if (next !== "") await gw.state.putJSON("incident-run", run);
  else if (cursor !== "") await gw.state.put("incident-run", "");
  await gw.state.put("incident-cursor", next);
  return next !== "" && incidents.length > 0;
}

async function pollAudit() {
  const cursor = (await gw.state.get("audit-cursor")) ?? "";
  const stored = Date.parse((await gw.state.get("audit-timestamp")) ?? "");
  const now = Date.now();
  // the console's clock may run ahead of this one, so a stored time somewhat later than now
  // is one the console gave.  Beyond a day it is not a clock that is a little off.
  const horizon = now + DAY_MS;
  const watermark = Number.isNaN(stored) || stored > horizon ? now - Number(cfg.Lookback) * 3600000 : stored;
  const seenRaw = (await gw.state.get("audit-timestamp-hashes")) ?? "";
  const seen = new Set(seenRaw === "" ? [] : seenRaw.split(","));

  const { page, restarted } = await getPage("audit", AUDIT_PATH, cursor, {});
  const records = Array.isArray(page.audit_trail) ? page.audit_trail : [];
  gw.log.debug("got audit trail page", { count: records.length });

  // The API has no time filter and its timestamps have one second resolution.  Records
  // older than the watermark were handled on an earlier run; records exactly at it are
  // told apart by a hash of their content, so that two events in the same second are
  // both kept and neither is written twice.
  //
  // The watermark only moves when a run through the pages ends.  While a cursor is being
  // followed, the newest time seen so far is carried in state of its own: moving the
  // watermark page by page would make every later page of the same run look old.
  // A run that had to be begun again starts from the watermark, and writes what it had
  // already written once more.
  const run = cursor === "" || restarted ? null : await gw.state.getJSON("audit-run");
  let latest = run ? Number(run.latest) : watermark;
  let latestHashes = new Set(run ? run.hashes : seen);
  // A record with no time that can be read, or one that cannot be right, says nothing about
  // where the watermark belongs.  Every run returns it again, so those are remembered by
  // their content for as long as they are returned.
  const untimedRaw = (await gw.state.get("audit-untimed")) ?? "";
  const untimedBefore = new Set(untimedRaw === "" ? [] : untimedRaw.split(","));
  const untimed = new Set(run?.untimed ?? []);
  for (const rec of records) {
    const ts = parseTime(rec === null || typeof rec !== "object" ? "" : rec.timestamp);
    if (Number.isNaN(ts) || ts > horizon) {
      const text = JSON.stringify(rec);
      const h = await hash(text);
      if (!untimedBefore.has(h) && !untimed.has(h)) gw.emit("audit", text, Number.isNaN(ts) ? now : ts);
      if (untimed.size < MAX_UNTIMED) untimed.add(h);
      continue;
    }
    if (ts < watermark) continue;
    const body = JSON.stringify(rec);
    // a hash is only needed for a record at the watermark or at the newest second
    const h = ts === watermark || ts >= latest ? await hash(body) : "";
    if (ts === watermark && seen.has(h)) continue;
    gw.emit("audit", body, ts);
    if (ts > latest) {
      latest = ts;
      latestHashes = new Set([h]);
    } else if (ts === latest) {
      latestHashes.add(h);
    }
  }
  let next = page.cursor !== null && page.cursor !== undefined ? text(page.cursor.next) : "";
  if (records.length === 0) next = "";
  if (next !== "") {
    await gw.state.putJSON("audit-run", { latest, hashes: [...latestHashes].sort(), untimed: [...untimed] });
  } else {
    await gw.state.put("audit-timestamp", new Date(latest).toISOString());
    await gw.state.put("audit-timestamp-hashes", [...latestHashes].sort().join(","));
    if (untimedRaw !== "" || untimed.size > 0) await gw.state.put("audit-untimed", [...untimed].join(","));
    await gw.state.put("audit-run", "");
  }
  await gw.state.put("audit-cursor", next);
  return next !== "";
}

gw.register({
  async poll() {
    let pending = false;
    for (const api of /** @type {string[]} */ (cfg.Api)) {
      const more = api === "incident" ? await pollIncidents() : await pollAudit();
      pending = pending || more;
    }
    return pending ? 0 : Number(cfg.Request_Interval) * 1000;
  },
});
