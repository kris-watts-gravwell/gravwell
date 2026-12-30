// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Microsoft Defender for Cloud Apps: activities and alerts.
//
// Both APIs are list requests, POST <Api-URL>/api/v1/<activities|alerts>/, that take a
// filter and answer {"data": [...], "hasNext": bool}.  Records carry an _id and a
// timestamp in epoch milliseconds, and are passed through as the API sent them.
//
// A stream is followed by time.  Its checkpoint is the newest time written so far and the
// IDs of the records written at exactly that time.  A pass asks for everything at or
// after the checkpoint, skips the records whose IDs it holds, and moves the checkpoint
// when the pass ends: several records in one millisecond are each written once, whether
// they turn up in one pass or in two.  Each poll fetches one page per stream; while a
// pass has pages left, where it got to is part of the stored checkpoint.

const SCOPE = "05a65629-4c1b-48c1-a78b-804c4abdd4af/.default"; // the Defender for Cloud Apps application
const LOGIN_URL = "https://login.microsoftonline.com";
const PAGE_LIMIT = 100; // the most records a plain list request is answered with
const SCAN_LIMIT = 500; // the least a scan request may ask for, and its default
const REANCHOR_SKIP = 1000; // how far a pass goes with skip before it starts again from the newest time
const ATTEMPTS = 3; // tries for a request that fails in transit or is throttled
const RETRY_DELAY_MS = 1000;
const THROTTLE_DELAY_MS = 10000; // the wait after a 429 that has no Retry-After
const MAX_THROTTLE_DELAY_MS = 60000; // a poll has ten minutes, and two streams to get through

const cfg = gw.config;
const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

// root makes a URL of a configured URL or host, without a trailing slash.
function root(v) {
  const s = String(v).trim();
  return (s.includes("://") ? s : "https://" + s).replace(/\/+$/, "");
}

// The portal shows the API URL without a path and the documentation says to add /api to
// it, so both are taken.  A path in front of /api is kept.
const apiBase = root(cfg.Api_URL).replace(/\/api(\/v1)?$/, "") + "/api/v1";
const loginBase = root(cfg.Login_URL ?? LOGIN_URL);

const activityField = cfg.Activity_Sort_Field === "created" ? "created" : "timestamp";
// filter is the name of the time filter and of the sort field, field is the member of a
// record that holds that time
/** @type {Record<string, {path: string, filter: string, field: string, scan: boolean}>} */
const DATASETS = {
  activity: { path: "/activities/", filter: String(cfg.Activity_Sort_Field), field: activityField, scan: cfg.Activity_Scan === true },
  alert: { path: "/alerts/", filter: "date", field: "timestamp", scan: false },
};

// text renders a value the API may send as a string or as a number as a string.
function text(v) {
  if (v === null || v === undefined) return "";
  return typeof v === "object" && "rawJSON" in v ? String(v.rawJSON) : String(v);
}

// num reads a time, which the API sends as a number, and returns NaN for anything else.
function num(v) {
  if (typeof v === "number") return v;
  const s = typeof v === "string" || (v !== null && typeof v === "object" && "rawJSON" in v) ? text(v).trim() : "";
  return s === "" ? NaN : Number(s);
}

// idOf returns what a record is told apart by: its _id, or a hash of it when it has none.
function idOf(rec) {
  const id = rec._id;
  if (typeof id === "string" && id !== "") return id;
  if (typeof id === "number" || (id !== null && typeof id === "object" && "rawJSON" in id)) return text(id);
  return "sha256:" + gw.util.sha256Hex(JSON.stringify(rec)).slice(0, 32);
}

/** @type {{token: string, expires: number} | null} */
let bearer = null;

// snippet is the start of a response body for an error message, with anything that is a
// credential of ours taken out should the server have echoed it.
function snippet(body) {
  let s = String(body).slice(0, 4096);
  for (const secret of [cfg.Api_Token, cfg.Client_Secret, bearer === null ? "" : bearer.token]) {
    if (secret) s = s.split(String(secret)).join("[redacted]");
  }
  s = s.replace(/\s+/g, " ").trim().slice(0, 300);
  return s === "" ? "" : ": " + s;
}

// authorization returns the Authorization header: the legacy API token, or a bearer token
// from Microsoft Entra, which is kept until shortly before it expires.
async function authorization() {
  if (cfg.Auth !== "oauth") return "Token " + cfg.Api_Token;
  if (bearer !== null && Date.now() < bearer.expires) return "Bearer " + bearer.token;
  bearer = null;
  const res = await gw.http.request({
    url: loginBase + "/" + encodeURIComponent(String(cfg.Tenant_ID)) + "/oauth2/v2.0/token",
    method: "POST",
    form: { grant_type: "client_credentials", client_id: cfg.Client_ID, client_secret: cfg.Client_Secret, scope: SCOPE },
    headers: { Accept: "application/json" },
  });
  if (res.status !== 200) throw new Error("token request failed with status " + res.status + snippet(res.body));
  const tok = gw.util.parseJSON(res.body);
  if (tok === null || typeof tok !== "object" || typeof tok.access_token !== "string" || tok.access_token === "") {
    throw new Error("token response has no access_token");
  }
  const life = num(tok.expires_in) > 0 ? num(tok.expires_in) : 300;
  bearer = { token: tok.access_token, expires: Date.now() + Math.max(life - 60, life / 2) * 1000 };
  gw.log.debug("got an access token", { lifetime_seconds: life });
  return "Bearer " + bearer.token;
}

// retryAfter reads a Retry-After header, seconds or a date, as milliseconds to wait.
function retryAfter(h) {
  let ms = THROTTLE_DELAY_MS;
  if (typeof h === "string" && /^\s*\d+(\.\d+)?\s*$/.test(h)) {
    ms = Number(h) * 1000;
  } else if (typeof h === "string" && !Number.isNaN(Date.parse(h))) {
    ms = Date.parse(h) - Date.now();
  }
  return Math.min(Math.max(ms, 0), MAX_THROTTLE_DELAY_MS);
}

// post sends one list request.  A request that fails in transit is tried again, a 429 is
// tried again after the wait the API asks for, and a bearer token that is refused is
// replaced once.  Any other status is a refusal and is thrown.
async function post(path, body) {
  let transit = 0;
  let throttled = 0;
  let renewed = false;
  for (;;) {
    const auth = await authorization();
    if (await limiter.wait()) throw new Error("request abandoned, the ingester is stopping");
    let res;
    try {
      res = await gw.http.request({ url: apiBase + path, method: "POST", json: body, headers: { Authorization: auth, Accept: "application/json" } });
    } catch (e) {
      if (!(e instanceof gw.GwError) || (e.code !== "EIO" && e.code !== "ETIMEDOUT") || ++transit >= ATTEMPTS) throw e;
      gw.log.warn("request failed in transit, trying again", { path, error: String(e) });
      if (await gw.sleep(RETRY_DELAY_MS * transit)) throw e;
      continue;
    }
    if (res.status === 429) {
      if (++throttled >= ATTEMPTS) throw new Error(path + ": still throttled after " + ATTEMPTS + " attempts");
      const wait = retryAfter(res.headers["retry-after"]);
      gw.log.warn("throttled by the API, waiting", { path, wait_ms: wait });
      if (await gw.sleep(wait)) throw new Error("request abandoned, the ingester is stopping");
      continue;
    }
    if (res.status === 401 && bearer !== null && !renewed) {
      renewed = true;
      bearer = null;
      continue;
    }
    if (res.status !== 200) throw new Error(path + ": invalid status code " + res.status + snippet(res.body));
    return gw.util.parseJSON(res.body);
  }
}

// load reads a stream's checkpoint: {by, ts, ids, run}.  ts is the newest time written
// and ids the IDs written at it.  run is null between passes, and during one it is where
// the pass got to: the filters and skip of its next request, the newest time it has seen
// with the IDs at that time, and whether its records have come in order of time so far.
async function load(stream, ds) {
  const raw = await gw.state.get(stream + "-checkpoint");
  if (raw !== null && raw !== "") {
    let cp = null;
    try {
      cp = gw.util.parseJSON(raw);
    } catch (e) {
      cp = null;
    }
    if (cp !== null && typeof cp === "object" && Number.isFinite(cp.ts) && Array.isArray(cp.ids)) {
      const run = cp.run;
      const usable = run !== null && typeof run === "object" && run.filters !== null && typeof run.filters === "object" &&
        Number.isFinite(run.ts) && Number.isFinite(run.skip) && Array.isArray(run.ids);
      if (cp.by !== ds.filter && usable) {
        // the pass was following the other time, what it has seen says nothing about this one
        gw.log.warn("the sort field changed, starting the pass again from the checkpoint", { stream });
      }
      return { by: ds.filter, ts: cp.ts, ids: cp.ids.map(String), run: usable && cp.by === ds.filter ? run : null };
    }
    gw.log.error("stored checkpoint cannot be read, starting from the lookback", { stream });
  }
  return { by: ds.filter, ts: Date.now() - Number(cfg.Lookback) * 3600000, ids: [], run: null };
}

// pollDataset fetches and writes one page of a stream and reports whether more is pending.
async function pollDataset(stream) {
  const ds = DATASETS[stream];
  let cp = await load(stream, ds);
  const run = cp.run ?? { filters: { [ds.filter]: { gte: cp.ts } }, skip: 0, ts: cp.ts, ids: cp.ids, asc: true };
  const limit = ds.scan ? SCAN_LIMIT : PAGE_LIMIT;

  /** @type {Record<string, unknown>} */
  const body = { filters: run.filters, sortField: ds.filter, sortDirection: "asc", limit };
  if (ds.scan) body.isScan = true;
  if (!ds.scan || run.skip > 0) body.skip = run.skip;
  const page = await post(ds.path, body);
  // an answer has a list of records; one that says whether there are more and has no
  // list is taken to have none, anything else is not an answer
  const answer = page !== null && typeof page === "object" && !Array.isArray(page);
  const data = answer && Array.isArray(page.data) ? page.data : answer && (page.data ?? null) === null && typeof page.hasNext === "boolean" ? [] : null;
  if (data === null) throw new Error(ds.path + ": the response has no list of records");

  const done = new Set(cp.ids); // written at the checkpoint's time by earlier passes
  let latest = run.ts;
  let ids = new Set(run.ids.map(String)); // written at the newest time this pass has seen
  let asc = run.asc !== false;
  let written = 0;
  let unusable = 0;
  for (const rec of data) {
    const ts = rec !== null && typeof rec === "object" ? num(rec[ds.field]) : NaN;
    if (!Number.isFinite(ts)) {
      // a record that cannot be placed in time would be written again by every pass
      unusable++;
      continue;
    }
    if (ts < cp.ts) continue;
    if (ts < latest) asc = false;
    // an ID is only needed for a record at the checkpoint or at the newest time
    const id = ts === cp.ts || ts >= latest ? idOf(rec) : "";
    if ((ts === cp.ts && done.has(id)) || (ts === latest && ids.has(id))) continue;
    try {
      gw.emit(stream, rec, ds.field === "timestamp" ? ts : num(rec.timestamp));
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      gw.log.error("record is too large to ingest, skipping it", { stream, id: idOf(rec) });
      continue;
    }
    written++;
    if (ts > latest) {
      latest = ts;
      ids = new Set([id]);
    } else if (ts === latest) {
      ids.add(id);
    }
  }
  if (unusable > 0) gw.log.error("records without a usable time were skipped", { stream, field: ds.field, count: unusable });

  // Where the pass goes next.  A scan hands back the filters of its next request; without
  // them, or when they are the ones just sent, the pass moves on by skipping what it has
  // been given.  hasNext with nothing to go on ends the pass, it would never end otherwise.
  const more = typeof page.hasNext === "boolean" ? page.hasNext : data.length >= limit;
  const handed = ds.scan ? page.nextQueryFilters : null;
  let next = null;
  if (more && handed !== null && typeof handed === "object" && JSON.stringify(handed) !== JSON.stringify(run.filters)) {
    next = { filters: handed, skip: 0 };
  } else if (more && data.length > 0) {
    next = { filters: run.filters, skip: run.skip + data.length };
  } else if (more) {
    gw.log.warn("the API reports more records but returned none, ending the pass", { stream });
  } else if (data.length === 0 && num(page.total) > 0) {
    // a request from the checkpoint's time finds at least the records written at it, so
    // this is the API counting records it will not list; say so, the stream is not moving
    gw.log.warn("the API counts records for this request but returned none", { stream, total: num(page.total) });
  }
  // A long way into a pass by skip, and with every record so far in order of time, the
  // pass is ended early and the next one starts from the newest time: what is left is at
  // or after it.  This keeps skip small, list requests are not made to skip far.
  let pending = next !== null;
  if (next !== null && next.skip >= REANCHOR_SKIP && asc && latest > cp.ts) next = null;

  if (next !== null) {
    cp.run = { filters: next.filters, skip: next.skip, ts: latest, ids: [...ids], asc };
  } else {
    cp = { by: ds.filter, ts: latest, ids: [...ids], run: null };
  }
  await gw.state.put(stream + "-checkpoint", JSON.stringify(cp));
  gw.log.debug("got page", { stream, records: data.length, written, more: pending });
  return pending;
}

gw.register({
  async poll() {
    let pending = false;
    let failure = null;
    for (const stream of /** @type {string[]} */ (cfg.Api)) {
      try {
        pending = (await pollDataset(stream)) || pending;
      } catch (e) {
        if (e instanceof gw.GwError && e.code === "ECANCELED") throw e;
        // one API being refused should not stop the other from being read
        if (failure !== null) gw.log.error("poll failed", { stream, error: String(e) });
        failure = failure ?? e;
      }
    }
    if (failure !== null) throw failure;
    return pending ? 0 : Number(cfg.Request_Interval) * 1000;
  },
});
