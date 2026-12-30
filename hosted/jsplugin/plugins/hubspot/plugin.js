// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// HubSpot account activity: the audit log, login activity and security activity.
//
// Every API is read in runs.  A run covers the records whose time is in [from, to): from
// is where the run before it ended and to is the present, less Event-Delay, when the run
// began.  A run fetches one page per poll and follows paging.next.after until there is
// none.  Which run a record belongs to is decided here, from the record's own time, and
// not by the server: the time filters are sent a millisecond wide of the run, where an
// API has them at all, so nothing depends on whether HubSpot treats a bound as inclusive.
// A record is therefore written by exactly one run.  Records are passed through as
// HubSpot sent them.

const cfg = gw.config;

// The time filters differ per API: ISO 8601 for the audit log, epoch milliseconds for
// security activity, and none at all for login activity, which is read from the top.
const APIS = {
  audit: {
    path: "/account-info/v3/activity/audit-logs",
    time: "occurredAt",
    window: (lo, hi) => ({ occurredAfter: iso(lo), occurredBefore: iso(hi) }),
  },
  login: {
    path: "/account-info/v3/activity/login",
    time: "loginAt",
    window: () => ({}),
  },
  security: {
    path: "/account-info/v3/activity/security",
    time: "createdAt",
    window: (lo, hi) => ({ fromTimestamp: lo, toTimestamp: hi }),
  },
};

const ATTEMPTS = 3; // tries for a request that fails in transit or is rate limited
const RETRY_DELAY_MS = 2000;
const BURST_WINDOW_MS = 10000; // HubSpot's burst limit is counted over ten seconds
const DAILY_WAIT_MS = 15 * 60000; // how long to stay away once the daily limit is spent
const MAX_INLINE_WAIT_MS = 30000; // a longer wait than this is left to the next poll
const MAX_BACKOFF_MS = 3600000;

const base = (String(cfg.Base_URL).includes("://") ? String(cfg.Base_URL) : "https://" + cfg.Base_URL).replace(/\/+$/, "");
const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));
const interval = Number(cfg.Request_Interval) * 1000;

// ApiError is a response HubSpot refused the request with.
class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// RateLimited is a 429 that is not worth waiting out inside a poll.
class RateLimited extends Error {
  constructor(waitMs, message) {
    super(message);
    this.name = "RateLimited";
    this.waitMs = waitMs;
  }
}

function iso(ms) {
  return new Date(ms).toISOString();
}

// text renders an ID or a cursor, which may arrive as a string or a number, as a string.
function text(v) {
  if (v === null || v === undefined) return "";
  return typeof v === "object" ? ("rawJSON" in v ? String(v.rawJSON) : "") : String(v);
}

// when reads a record's time, an ISO 8601 string or epoch milliseconds, as epoch
// milliseconds.  It returns NaN for anything else.
function when(v) {
  if (typeof v === "string") return Date.parse(v);
  if (typeof v === "number") return v;
  return v !== null && typeof v === "object" && "rawJSON" in v ? Number(v.rawJSON) : NaN;
}

// refusal describes an error response in HubSpot's own words, which name a missing scope
// or the limit that was hit.
function refusal(res) {
  let detail = "";
  try {
    const body = JSON.parse(res.body);
    const kind = [body.category ?? body.errorType, body.policyName].filter((v) => typeof v === "string" && v !== "").join(", ");
    detail = (kind !== "" ? " (" + kind + ")" : "") + (body.message ? ": " + String(body.message).slice(0, 200) : "");
  } catch (e) {
    // not JSON, the status has to do
  }
  return "HubSpot answered " + res.status + detail;
}

// rateLimit turns a 429 into how long to stay away.  HubSpot documents the policyName of
// the limit that was hit and the X-HubSpot-RateLimit-* headers, but no Retry-After; one
// is honoured if it is there.
function rateLimit(res) {
  let policy = "";
  try {
    policy = String(JSON.parse(res.body).policyName ?? "");
  } catch (e) {
    // no body to read the policy from
  }
  const daily = policy.toUpperCase().includes("DAILY");
  const header = res.headers["retry-after"];
  let wait = NaN;
  if (header !== undefined && header.trim() !== "") {
    wait = Number(header) * 1000; // seconds
    if (Number.isNaN(wait)) wait = Date.parse(header) - Date.now(); // or an HTTP date
  }
  if (!(wait >= 0)) {
    const span = Number(res.headers["x-hubspot-ratelimit-interval-milliseconds"]);
    wait = daily ? DAILY_WAIT_MS : span > 0 ? span : BURST_WINDOW_MS;
  }
  return { wait: Math.min(wait, MAX_BACKOFF_MS), inline: !daily && wait <= MAX_INLINE_WAIT_MS };
}

// get fetches one page.  A request that fails in transit and a short rate limit are tried
// again; any other status than 200 is a refusal and is not.
async function get(path, query) {
  let last;
  let delay = 0;
  for (let attempt = 0; attempt < ATTEMPTS; attempt++) {
    if (attempt > 0 && (await gw.sleep(delay))) break;
    if (await limiter.wait()) break;
    let res;
    try {
      res = await gw.http.request({
        url: base + path,
        query,
        headers: { Authorization: "Bearer " + cfg.Access_Token, Accept: "application/json" },
      });
    } catch (e) {
      if (!(e instanceof gw.GwError) || (e.code !== "EIO" && e.code !== "ETIMEDOUT")) throw e;
      last = e;
      delay = RETRY_DELAY_MS;
      continue;
    }
    if (res.status === 200) return res.body === "" ? {} : gw.util.parseJSON(res.body);
    if (res.status !== 429) throw new ApiError(res.status, refusal(res));
    const limit = rateLimit(res);
    last = new RateLimited(limit.wait, refusal(res));
    if (!limit.inline) break;
    delay = limit.wait;
  }
  throw last ?? new Error("request abandoned, the ingester is stopping");
}

// pollApi fetches one page of one API and reports whether its run has more to fetch.
//
// The checkpoint is one JSON value per API.  Between runs it is { from }.  During a run
// it also has to, the cursor of the next page (after), the time of the first record the
// run saw (top) and the IDs written from the page before (ids).
async function pollApi(name) {
  const api = APIS[name];
  const stored = await gw.state.getJSON(name);
  const st = stored !== null && typeof stored === "object" ? stored : {};
  const now = Date.now();
  const horizon = now - Number(cfg.Event_Delay) * 1000;

  let lo = when(st.from);
  let hi = when(st.to);
  let after = text(st.after);
  if (Number.isNaN(lo)) {
    lo = Math.min(now - Number(cfg.Lookback) * 3600000, horizon); // first run
    hi = NaN;
  }
  const resumed = !Number.isNaN(hi) && after !== "";
  if (!resumed) {
    hi = horizon;
    after = "";
    if (hi <= lo) {
      // nothing to fetch yet, but a first run has to remember where it started
      if (Number.isNaN(when(st.from))) await gw.state.putJSON(name, { from: iso(lo) });
      return false;
    }
  }

  let page;
  try {
    // one millisecond wide on both sides: the exact bounds are applied below
    page = await get(api.path, { limit: Number(cfg.Page_Size), after: resumed ? after : undefined, ...api.window(lo - 1, hi + 1) });
  } catch (e) {
    if (!resumed || !(e instanceof ApiError) || e.status !== 400) throw e;
    // The cursor is no longer accepted, and asking again with it would fail for ever.
    // Starting the run again may write the pages it had already fetched a second time.
    gw.log.warn("cursor refused, starting the run again", { api: name, error: e.message });
    await gw.state.putJSON(name, { from: iso(lo) });
    return true;
  }
  const results = page !== null && typeof page === "object" && Array.isArray(page.results) ? page.results : [];
  gw.log.debug("got page", { api: name, count: results.length });

  // Should paging hand a record over twice, because records arrived while a run was
  // under way, it is on the page before or on this one: those IDs are enough to drop it.
  const seen = new Set(resumed && Array.isArray(st.ids) ? st.ids : []);
  const ids = [];
  let top = resumed ? when(st.top) : NaN;
  let last = NaN;
  let allOlder = results.length > 0;
  for (const rec of results) {
    const raw = rec !== null && typeof rec === "object" ? rec[api.time] : undefined;
    const ts = when(raw);
    if (Number.isNaN(ts)) {
      // without its time a record belongs to no run: it would be written by every one
      gw.log.error("record has no usable " + api.time + ", skipping it", { api: name, id: text(rec?.id) });
      continue;
    }
    if (Number.isNaN(top)) top = ts;
    last = ts;
    if (ts >= lo) allOlder = false;
    if (ts < lo || ts >= hi) continue;
    const id = text(rec.id);
    if (id !== "") {
      if (seen.has(id)) continue;
      seen.add(id);
      ids.push(id);
    }
    gw.emit(name, rec, typeof raw === "string" ? raw : ts);
  }

  // paging.next is there for as long as there is more, and a cursor that does not move
  // would be followed for ever.  A page of nothing but records from before the run ends
  // it too, provided the API is handing records over newest first, which is the order
  // HubSpot's examples show.  That is what keeps login activity, which has no time
  // filter, from being read back 90 days on every run.  In any other order the run goes
  // on to the last page.
  const next = text(page?.paging?.next?.after);
  const more = next !== "" && next !== after && !(allOlder && top > last);
  if (more) {
    await gw.state.putJSON(name, { from: iso(lo), to: iso(hi), after: next, top: Number.isNaN(top) ? undefined : iso(top), ids });
  } else {
    await gw.state.putJSON(name, { from: iso(hi) });
  }
  return more;
}

gw.register({
  async poll() {
    let pending = false;
    let failure = null;
    for (const name of new Set(/** @type {string[]} */ (cfg.Api))) {
      try {
        if (await pollApi(name)) pending = true;
      } catch (e) {
        if (e instanceof RateLimited) {
          // the limits are the account's, so the other APIs would only be refused too
          gw.log.warn("rate limited, backing off", { api: name, waitMs: e.waitMs, error: e.message });
          gw.status.setWarn(e.message);
          return Math.max(e.waitMs, 1000);
        }
        if (!(e instanceof ApiError)) throw e;
        // one API being refused, as the audit log is outside Enterprise accounts, is no
        // reason to hold back the others
        gw.log.error("request refused", { api: name, status: e.status, error: e.message });
        failure = failure ?? new Error(name + ": " + e.message);
      }
    }
    if (failure !== null) throw failure;
    gw.status.clearWarn();
    return pending ? 0 : interval;
  },
});
