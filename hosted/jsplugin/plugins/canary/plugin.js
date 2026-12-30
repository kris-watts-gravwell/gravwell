// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Thinkst Canary: incidents and audit trail.
//
// Each poll fetches one page from every configured API and asks to be polled again at
// once while any of them has more.  Records are passed through as the console sent them.

const INCIDENTS_PATH = "/api/v1/incidents/all";
const AUDIT_PATH = "/api/v1/audit_trail/fetch";
const PAGE_LIMIT = 100;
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

async function pollIncidents() {
  const since = (await gw.state.get("incident-since-id")) ?? "";
  const cursor = (await gw.state.get("incident-cursor")) ?? "";
  // limit may only be sent without a cursor, the console answers 400 to both together
  const query = cursor !== "" ? { cursor } : { incidents_since: since === "" ? undefined : since, limit: PAGE_LIMIT };
  const page = await get(INCIDENTS_PATH, query);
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
    gw.emit("incident", rec, parseTime(rec.updated_std));
  }
  await gw.state.put("incident-since-id", newSince);
  // next is only worth following when next_link is there with it
  const cur = page.cursor ?? {};
  const next = cur.next_link !== null && cur.next_link !== undefined ? text(cur.next) : "";
  await gw.state.put("incident-cursor", next);
  return next !== "" && incidents.length > 0;
}

async function pollAudit() {
  const cursor = (await gw.state.get("audit-cursor")) ?? "";
  const stored = Date.parse((await gw.state.get("audit-timestamp")) ?? "");
  const now = Date.now();
  const watermark = Number.isNaN(stored) || stored > now ? now - Number(cfg.Lookback) * 3600000 : stored;
  const seenRaw = (await gw.state.get("audit-timestamp-hashes")) ?? "";
  const seen = new Set(seenRaw === "" ? [] : seenRaw.split(","));

  const page = await get(AUDIT_PATH, cursor !== "" ? { cursor } : { limit: PAGE_LIMIT });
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
  const run = cursor === "" ? null : await gw.state.getJSON("audit-run");
  let latest = run ? Number(run.latest) : watermark;
  let latestHashes = new Set(run ? run.hashes : seen);
  for (const rec of records) {
    let ts = parseTime(rec === null || typeof rec !== "object" ? "" : rec.timestamp);
    if (Number.isNaN(ts)) ts = Date.now();
    if (ts < watermark) continue;
    const body = JSON.stringify(rec);
    // a hash is only needed for a record at the watermark or at the newest second
    const hash = ts === watermark || ts >= latest ? gw.util.sha256Hex(body).slice(0, 16) : "";
    if (ts === watermark && seen.has(hash)) continue;
    gw.emit("audit", body, ts);
    if (ts > latest) {
      latest = ts;
      latestHashes = new Set([hash]);
    } else if (ts === latest) {
      latestHashes.add(hash);
    }
  }
  let next = page.cursor !== null && page.cursor !== undefined ? text(page.cursor.next) : "";
  if (records.length === 0) next = "";
  if (next !== "") {
    await gw.state.putJSON("audit-run", { latest, hashes: [...latestHashes].sort() });
  } else {
    await gw.state.put("audit-timestamp", new Date(latest).toISOString());
    await gw.state.put("audit-timestamp-hashes", [...latestHashes].sort().join(","));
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
