// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />

// Microsoft: datasets of Microsoft Graph, Azure Resource Manager and Microsoft Defender,
// collected with one Entra app registration (OAuth 2.0 client credentials).
//
// Every selected dataset, and for the subscription scoped ones every subscription, is a
// target with a checkpoint of its own.  A poll does one request for each target that has
// work and asks to be polled again at once while any of them has more.
//
// There are two kinds of checkpoint:
//
//   window    Event datasets are read in half open time windows [start, end).  A window
//             ends five minutes behind the clock, because these APIs are eventually
//             consistent, and the next one starts five minutes before the last one
//             ended, to pick up what became visible late.  What was already written from
//             those five minutes is remembered by ID and timestamp and is not written
//             again.  The watermark moves when a window has been read to its end.
//   snapshot  Inventory datasets are read in full once per Request-Interval.
//
// Records are passed through as the API sent them.

const MINUTE = 60000;
const DELAY_MS = 5 * MINUTE; // how far behind the clock a window ends
const OVERLAP_MS = 5 * MINUTE; // how much of the last window the next one reads again
const PAGE_SIZE = 100; // $top where the page size is ours to ask for
const MAX_PAGES = 4096; // requests one window or snapshot may take before it is closed
const MAX_LINK = 8192; // longest next link that is followed
const MAX_TOKEN = 16384; // longest Resource Graph skip token that is sent back
const MAX_RECEIPTS = 15000; // records of the overlap that are remembered
const MAX_ID = 200; // longest record ID kept as it is, a longer one is hashed
const ATTEMPTS = 3; // tries for one request: transport failures and short 429 waits
const RETRY_DELAY_MS = 1000; // wait after a request that failed in transit
const BACKOFF_MS = 10000; // wait after a 429 that does not say how long
const MAX_INLINE_WAIT_MS = 30000; // the longest a 429 is waited out inside a poll
const MAX_RETRY_AFTER_MS = 24 * 60 * MINUTE;
const TOKEN_MARGIN_MS = 2 * MINUTE; // a token this close to expiry is not used
const ERROR_RETRY_MS = 25000; // a failed target is left alone this long while others drain
const POLL_BUDGET_MS = 4 * MINUTE; // a poll that has taken this long visits no more targets

const cfg = gw.config;

// ------------------------------------------------------------------ configuration

/** @param {string} msg @returns {never} */
function refuse(msg) {
  throw new Error("Microsoft configuration: " + msg);
}

const URL_RX = /^(https?):\/\/([^\/?#\\\s]+)([^?#\\\s]*)(\?[^#\\\s]*)?$/i;

/**
 * splitURL takes an absolute URL apart.  QuickJS has no URL class, and all that is needed
 * here is the origin, to tell which host a link points at.
 * @param {string} s
 * @returns {{origin: string, path: string, query: string} | null}
 */
function splitURL(s) {
  const m = URL_RX.exec(s);
  if (m === null || m[2].includes("@")) return null;
  const scheme = m[1].toLowerCase();
  let host = m[2].toLowerCase();
  const port = scheme === "https" ? ":443" : ":80";
  if (host.endsWith(port)) host = host.slice(0, -port.length);
  return { origin: scheme + "://" + host, path: m[3], query: m[4] ?? "" };
}

/**
 * @param {string} name
 * @param {gw.ConfigValue | undefined} value
 * @param {string} standard
 * @param {string} scopeName
 * @param {gw.ConfigValue | undefined} scope
 * @param {string} standardScope
 */
function service(name, value, standard, scopeName, scope, standardScope) {
  const raw = value === undefined ? standard : String(value).trim();
  const u = splitURL(raw);
  if (u === null || u.query !== "") refuse(name + " must be an absolute URL without credentials, query or fragment");
  const sc = scope === undefined ? standardScope : String(scope).trim();
  if (sc !== "" && !/^https:\/\/[^\/?#@\s]+(\/[^?#\s]*)?\/\.default$/.test(sc)) {
    refuse(scopeName + " must be an https resource ending in /.default");
  }
  return { name, origin: u.origin, base: u.origin + u.path.replace(/\/+$/, ""), scope: sc };
}

/** @type {Record<string, {name: string, origin: string, base: string, scope: string}>} */
const SERVICES = {
  auth: service("Auth-Host", cfg.Auth_Host, "https://login.microsoftonline.com", "", "", ""),
  graph: service("Graph-Host", cfg.Graph_Host, "https://graph.microsoft.com", "Graph-Scope", cfg.Graph_Scope, "https://graph.microsoft.com/.default"),
  arm: service("ARM-Host", cfg.ARM_Host, "https://management.azure.com", "ARM-Scope", cfg.ARM_Scope, "https://management.azure.com/.default"),
  defender: service("Defender-Host", cfg.Defender_Host, "https://api.securitycenter.microsoft.com", "Defender-Scope", cfg.Defender_Scope, "https://api.securitycenter.microsoft.com/.default"),
  xdr: service("Defender-XDR-Host", cfg.Defender_XDR_Host, "https://api.security.microsoft.com", "Defender-XDR-Scope", cfg.Defender_XDR_Scope, "https://api.security.microsoft.com/.default"),
};

const UUID_RX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NIL_UUID = "00000000-0000-0000-0000-000000000000";
const DOMAIN_RX = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

const TENANT = String(cfg.Tenant_ID).trim();
if ((!UUID_RX.test(TENANT) && !DOMAIN_RX.test(TENANT)) || TENANT === NIL_UUID) {
  refuse("Tenant-ID must be the tenant's UUID or one of its domain names");
}
const CLIENT_ID = String(cfg.Client_ID).trim();
if (!UUID_RX.test(CLIENT_ID) || CLIENT_ID === NIL_UUID) refuse("Client-ID must be the application's UUID");
const TOKEN_URL = SERVICES.auth.base + "/" + encodeURIComponent(TENANT) + "/oauth2/v2.0/token";

/** @type {string[]} */
const SUBSCRIPTIONS = [];
for (const raw of /** @type {string[]} */ (cfg.Subscription_ID ?? [])) {
  const id = raw.trim().toLowerCase();
  if (!UUID_RX.test(id) || id === NIL_UUID) refuse("Subscription-ID " + JSON.stringify(raw) + " is not a subscription UUID");
  if (SUBSCRIPTIONS.includes(id)) refuse("Subscription-ID " + id + " is listed twice");
  SUBSCRIPTIONS.push(id);
}

const LOOKBACK_MS = Number(cfg.Lookback) * 60 * MINUTE;
const INTERVAL_MS = Number(cfg.Request_Interval) * 1000;
const MAX_SEEN_BYTES = Math.min(gw.limits.maxStateValueBytes, 1 << 20) - 4096;

// ------------------------------------------------------------------ datasets

/**
 * @typedef {object} Dataset
 * @property {"graph" | "arm" | "defender" | "xdr"} svc  which API, and with it which host and token
 * @property {"page" | "slice" | "rgraph" | "object"} mode
 *   page    a list that is followed through its next link (or, with skip, by offset)
 *   slice   a query for a slice of time that is cut in half and asked again when the
 *           answer is full: nothing is paged, so nothing can shift between pages
 *   rgraph  an Azure Resource Graph query, paged with a skip token in the request body
 *   object  one object
 * @property {string} [path]    request path; {sub} is the subscription
 * @property {string} [time]    the record's time field, a dotted path
 * @property {string[]} [id]    what identifies a record, ["id"] when left out
 * @property {"odata" | "activity"} [window]  page mode only: an event dataset, and how its
 *                              window is written as a $filter.  A slice always has a window.
 * @property {boolean} [top]    page mode: ask for PAGE_SIZE records with $top
 * @property {boolean} [post]   page mode: every page is a POST with an empty JSON object
 * @property {boolean} [skip]   page mode: page with $top and $skip when no next link is sent
 * @property {number} [limit]   slice mode and skip paging: records asked for in one request
 * @property {string} [table]   slice mode: an advanced hunting table, queried through Graph
 * @property {string} [query]   rgraph mode: the query
 * @property {boolean} [sub]    collected for each subscription
 */

const HUNT_PATH = "/v1.0/security/runHuntingQuery";
const HUNT_LIMIT = 2000;
const HUNT_ID = ["ReportId", "Timestamp", "DeviceId"];

/** @param {string} table @returns {Dataset} */
function hunt(table) {
  return { svc: "graph", mode: "slice", table, time: "Timestamp", id: HUNT_ID, limit: HUNT_LIMIT };
}

/** @type {Record<string, Dataset>} */
const CATALOG = {
  // Microsoft Graph, events: $filter on the time field, @odata.nextLink
  "entra-signins": { svc: "graph", mode: "page", path: "/v1.0/auditLogs/signIns", time: "createdDateTime", window: "odata", top: true },
  "entra-directory-audits": { svc: "graph", mode: "page", path: "/v1.0/auditLogs/directoryAudits", time: "activityDateTime", window: "odata", top: true },
  "entra-risk-detections": { svc: "graph", mode: "page", path: "/v1.0/identityProtection/riskDetections", time: "detectedDateTime", window: "odata", top: true },
  "entra-risky-users": { svc: "graph", mode: "page", path: "/v1.0/identityProtection/riskyUsers", time: "riskLastUpdatedDateTime", window: "odata", top: true },
  "intune-audit-events": { svc: "graph", mode: "page", path: "/v1.0/deviceManagement/auditEvents", time: "activityDateTime", window: "odata", top: true },
  "defender-xdr-incidents": { svc: "graph", mode: "page", path: "/v1.0/security/incidents", time: "lastUpdateDateTime", window: "odata", top: true },
  "defender-xdr-alerts": { svc: "graph", mode: "page", path: "/v1.0/security/alerts_v2", time: "lastUpdateDateTime", window: "odata", top: true },
  // Microsoft Graph, inventory
  "entra-users": { svc: "graph", mode: "page", path: "/v1.0/users", top: true },
  "entra-groups": { svc: "graph", mode: "page", path: "/v1.0/groups", top: true },
  // Microsoft Graph, advanced hunting tables
  "defender-xdr-alert-evidence": hunt("AlertEvidence"),
  "defender-xdr-device-events": hunt("DeviceEvents"),
  "defender-xdr-device-process-events": hunt("DeviceProcessEvents"),
  "defender-xdr-device-network-events": hunt("DeviceNetworkEvents"),
  "defender-xdr-device-file-events": hunt("DeviceFileEvents"),
  "defender-xdr-device-registry-events": hunt("DeviceRegistryEvents"),
  "defender-xdr-device-logon-events": hunt("DeviceLogonEvents"),
  "defender-xdr-email-events": hunt("EmailEvents"),
  "defender-xdr-email-attachment-info": hunt("EmailAttachmentInfo"),
  "defender-xdr-email-url-info": hunt("EmailUrlInfo"),
  "defender-xdr-url-click-events": hunt("UrlClickEvents"),
  "defender-xdr-cloud-app-events": hunt("CloudAppEvents"),
  "defender-xdr-identity-logon-events": hunt("IdentityLogonEvents"),
  "defender-xdr-identity-query-events": hunt("IdentityQueryEvents"),
  // Azure Resource Manager
  "azure-activity": {
    svc: "arm", mode: "page", sub: true, window: "activity", time: "eventTimestamp", id: ["eventDataId"],
    path: "/subscriptions/{sub}/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01",
  },
  "azure-resource-inventory": {
    svc: "arm", mode: "rgraph", path: "/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01",
    query: "Resources | order by id asc",
  },
  "azure-policy-states": {
    svc: "arm", mode: "page", sub: true, post: true, top: true, time: "timestamp",
    path: "/subscriptions/{sub}/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults?api-version=2024-10-01",
  },
  "azure-virtual-machines": {
    svc: "arm", mode: "page", sub: true,
    path: "/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines?api-version=2025-04-01",
  },
  "defender-cloud-alerts": {
    svc: "arm", mode: "page", sub: true, time: "properties.timeGeneratedUtc",
    path: "/subscriptions/{sub}/providers/Microsoft.Security/alerts?api-version=2022-01-01",
  },
  // Microsoft Defender for Endpoint and Defender XDR
  "defender-alerts": { svc: "defender", mode: "slice", path: "/api/alerts", time: "lastUpdateTime", limit: 1000 },
  "defender-incidents": { svc: "xdr", mode: "slice", path: "/api/incidents", time: "lastUpdateTime", id: ["incidentId"], limit: 100 },
  "defender-endpoint-devices": { svc: "defender", mode: "page", path: "/api/machines", time: "lastSeen", skip: true, limit: 1000 },
  "defender-endpoint-exposure-score": { svc: "defender", mode: "object", path: "/api/exposureScore", time: "time" },
};

/**
 * @typedef {object} Target
 * @property {string} name  the dataset, which is also the stream
 * @property {Dataset} ds
 * @property {string} sub   the subscription, empty for a dataset that has none
 * @property {string} key   prefix of its state keys
 * @property {Readonly<{_source: string}>} values  what its entries carry beside the record: the dataset
 */

/** @type {Target[]} */
const targets = [];
for (const name of Object.keys(CATALOG)) {
  if (!(/** @type {string[]} */ (cfg.Api)).includes(name)) continue;
  const ds = CATALOG[name];
  if (ds.svc === "arm" && SUBSCRIPTIONS.length === 0) refuse(name + " needs at least one Subscription-ID");
  if (ds.sub) {
    for (const sub of SUBSCRIPTIONS) targets.push({ name, ds, sub, key: name + "/" + sub, values: Object.freeze({ _source: name }) });
  } else {
    targets.push({ name, ds, sub: "", key: name, values: Object.freeze({ _source: name }) });
  }
}
if (targets.length === 0) refuse("Api selects no dataset this version knows");

// ------------------------------------------------------------------ HTTP

/** Thrown when the ingester is shutting down, to get out of poll promptly. */
class Stopping extends Error {
  constructor() {
    super("the ingester is stopping");
  }
}

/** Thrown for a 429 that asks for a longer wait than a poll should sit through. */
class Throttled extends Error {
  /** @param {string} svc @param {number} waitMs */
  constructor(svc, waitMs) {
    super(SERVICES[svc].name.replace("-Host", "") + " asked for " + Math.ceil(waitMs / 1000) + " seconds without requests");
    this.svc = svc;
    this.waitMs = waitMs;
  }
}

const limiter = gw.util.rateLimiter(Number(cfg.Requests_Per_Minute));

/** @type {Record<string, number>} service -> the time until which a 429 said to stay away */
const blocked = {};

/** @param {string | undefined} header @returns {number} milliseconds to wait after a 429 */
function retryAfter(header) {
  const s = (header ?? "").trim();
  let ms = 0;
  if (/^\d+$/.test(s)) {
    ms = Number(s) * 1000;
  } else if (s !== "") {
    const at = Date.parse(s); // an HTTP date
    if (!Number.isNaN(at)) ms = at - Date.now();
  }
  return ms > 0 ? Math.min(ms, MAX_RETRY_AFTER_MS) : BACKOFF_MS;
}

/**
 * exchange sends one request under the rate limit.  A request that fails in transit is
 * tried again, and so is one answered 429 when the wait it asks for is short.  Redirects
 * are not followed: none of these APIs redirects a list or a token request, and a request
 * carrying a token or the client secret must not end up at another address.
 * @param {string} svc
 * @param {gw.http.Request} req
 */
async function exchange(svc, req) {
  let waited = 0;
  for (let attempt = 1; ; attempt++) {
    if (await limiter.wait()) throw new Stopping();
    let res;
    try {
      res = await gw.http.request({ ...req, redirect: "manual" });
    } catch (e) {
      const transient = e instanceof gw.GwError && (e.code === "EIO" || e.code === "ETIMEDOUT");
      if (!transient || attempt >= ATTEMPTS) throw e;
      if (await gw.sleep(RETRY_DELAY_MS)) throw new Stopping();
      continue;
    }
    if (res.status === 429 || res.status === 425) {
      const wait = retryAfter(res.headers["retry-after"]);
      if (attempt >= ATTEMPTS || waited + wait > MAX_INLINE_WAIT_MS) throw new Throttled(svc, wait);
      waited += wait;
      gw.log.info("request was throttled, waiting", { api: SERVICES[svc].name, seconds: wait / 1000 });
      if (await gw.sleep(wait)) throw new Stopping();
      continue;
    }
    if (res.status >= 300 && res.status <= 399) throw new Error("unexpected redirect, HTTP " + res.status);
    return res;
  }
}

/**
 * errorCode digs the error code out of an error response: {"error": "invalid_client"}
 * from the token endpoint, {"error": {"code": "..."}} from the APIs.  The rest of the body
 * is not repeated.
 * @param {string} body
 */
function errorCode(body) {
  try {
    const doc = JSON.parse(body);
    const e = doc === null || typeof doc !== "object" ? undefined : doc.error;
    const code = typeof e === "string" ? e : e !== null && typeof e === "object" ? e.code : "";
    return typeof code === "string" && /^[A-Za-z0-9_.-]{1,80}$/.test(code) ? " (" + code + ")" : "";
  } catch (e) {
    return "";
  }
}

let pollSeq = 0;
/** @type {Record<string, {value: string, expires: number}>} scope -> access token */
const tokens = {};
/** @type {Record<string, {poll: number, error: Error}>} scope -> a refusal seen in this poll */
const refusals = {};

/**
 * token returns an access token for a service's scope: the cached one while it has a
 * couple of minutes left, a new one otherwise or when fresh is set.
 * @param {string} svc
 * @param {boolean} fresh
 */
async function token(svc, fresh) {
  const scope = SERVICES[svc].scope;
  const have = tokens[scope];
  if (!fresh && have !== undefined && have.expires - Date.now() > TOKEN_MARGIN_MS) return have.value;
  delete tokens[scope];
  // a credential that was refused is not offered again for every other target of the poll
  const refused = refusals[scope];
  if (refused !== undefined && refused.poll === pollSeq) throw refused.error;
  const res = await exchange("auth", {
    url: TOKEN_URL,
    method: "POST",
    headers: { Accept: "application/json" },
    form: { client_id: CLIENT_ID, client_secret: String(cfg.Client_Secret), grant_type: "client_credentials", scope },
  });
  if (res.status < 200 || res.status > 299) {
    const error = new Error("token request for " + scope + " failed with HTTP " + res.status + errorCode(res.body));
    refusals[scope] = { poll: pollSeq, error };
    throw error;
  }
  let doc;
  try {
    doc = JSON.parse(res.body);
  } catch (e) {
    doc = null;
  }
  if (doc === null || typeof doc !== "object" || typeof doc.access_token !== "string" || doc.access_token === "") {
    throw new Error("token response for " + scope + " has no access_token");
  }
  const ttl = Number(doc.expires_in);
  tokens[scope] = { value: doc.access_token, expires: Date.now() + (ttl > 0 ? ttl : 3600) * 1000 };
  return doc.access_token;
}

/**
 * api performs one authenticated API request and returns the JSON object it answered
 * with.  A 401 is answered once with a new token.  The URL has to be on the service's own
 * host, whatever it was built from: a token for one API is never sent to another.
 * @param {string} svc
 * @param {string} method
 * @param {string} url
 * @param {unknown} [json]
 * @returns {Promise<any>}
 */
async function api(svc, method, url, json) {
  const u = splitURL(url);
  if (u === null || u.origin !== SERVICES[svc].origin) throw new Error("refusing a request that is not for the configured " + SERVICES[svc].name);
  for (let pass = 0; ; pass++) {
    const tok = await token(svc, pass > 0);
    const res = await exchange(svc, { url, method, json, headers: { Authorization: "Bearer " + tok, Accept: "application/json" } });
    if (res.status === 401 && pass === 0) {
      gw.log.info("token was refused, requesting a new one", { api: SERVICES[svc].name });
      continue;
    }
    if (res.status < 200 || res.status > 299) throw new Error("HTTP " + res.status + errorCode(res.body));
    let doc;
    try {
      doc = gw.util.parseJSON(res.body);
    } catch (e) {
      throw new Error("response is not JSON");
    }
    if (doc === null || typeof doc !== "object" || Array.isArray(doc)) throw new Error("response is not a JSON object");
    return doc;
  }
}

/** @param {any} page @param {string} member @returns {any[]} */
function list(page, member) {
  const v = page[member];
  if (!Array.isArray(v)) throw new Error("response has no " + member + " array");
  return v;
}

/**
 * nextLink returns where the next page is, or "" on the last page.  ARM sends nextLink,
 * Graph and Defender send @odata.nextLink.  A link is only followed to the host the page
 * came from: it is requested with that API's token.
 * @param {string} svc
 * @param {any} page
 */
function nextLink(svc, page) {
  let link = page.nextLink;
  if (link === undefined || link === null || link === "") link = page["@odata.nextLink"];
  if (link === undefined || link === null || link === "") return "";
  if (typeof link !== "string") throw new Error("next link is not a string");
  link = link.trim();
  if (link.startsWith("/") && !link.startsWith("//")) link = SERVICES[svc].origin + link;
  if (link.length > MAX_LINK) throw new Error("next link is longer than " + MAX_LINK + " bytes, not followed");
  const u = splitURL(link);
  if (u === null || u.origin !== SERVICES[svc].origin) {
    throw new Error("next link does not point at the configured " + SERVICES[svc].name + ", not followed");
  }
  return link;
}

/** @param {Target} t @param {Record<string, string | number>} [params] */
function urlFor(t, params) {
  let u = SERVICES[t.ds.svc].base + String(t.ds.path).replace("{sub}", encodeURIComponent(t.sub));
  for (const k of Object.keys(params ?? {})) {
    u += (u.includes("?") ? "&" : "?") + k + "=" + encodeURIComponent(String(/** @type {any} */ (params)[k]));
  }
  return u;
}

// ------------------------------------------------------------------ records

const TIME_RX = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9})\d*)?(Z|[+-]\d{2}:\d{2})?$/;

/**
 * parseTime reads a record's timestamp: RFC 3339, with any number of fractional digits
 * and, as some of these APIs write it, without a zone, which is UTC.  It returns the
 * time in milliseconds, the digits finer than that, and the timestamp as RFC 3339 text
 * for the entry, or null.
 * @param {string} s
 */
function parseTime(s) {
  const m = TIME_RX.exec(s.trim());
  if (m === null) return null;
  const frac = m[3] ?? "";
  const zone = m[4] ?? "Z";
  const ms = Date.parse(m[1] + "T" + m[2] + "." + (frac + "000").slice(0, 3) + zone);
  if (Number.isNaN(ms)) return null;
  return { ms, fine: frac.slice(3).replace(/0+$/, ""), text: m[1] + "T" + m[2] + (frac === "" ? "" : "." + frac) + zone };
}

/** @param {number} ms */
function iso(ms) {
  return new Date(ms).toISOString();
}

/**
 * field reads a string or a number at a dotted path as text, "" when there is none.
 * @param {any} rec
 * @param {string | undefined} path
 */
function field(rec, path) {
  if (path === undefined) return "";
  let cur = rec;
  for (const part of path.split(".")) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur) || !Object.hasOwn(cur, part)) return "";
    cur = cur[part];
  }
  if (typeof cur === "string") return cur;
  if (typeof cur === "number") return String(cur);
  // an integer too large for a number, kept as its digits by gw.util.parseJSON
  if (cur !== null && typeof cur === "object" && typeof cur.rawJSON === "string") return cur.rawJSON;
  return "";
}

/**
 * identity is what tells one record of a dataset from another: its ID fields, or, for a
 * record without them, a hash of the whole record.  A partial composite ID is not used,
 * it would make different records look the same.
 * @param {Dataset} ds
 * @param {any} rec
 * @param {string} body
 */
function identity(ds, rec, body) {
  const parts = [];
  for (const path of ds.id ?? ["id"]) {
    const v = field(rec, path);
    if (v === "") return "sha256:" + gw.util.sha256Hex(body).slice(0, 32);
    parts.push(v);
  }
  const id = parts.join("|");
  return id.length > MAX_ID || /[^\x20-\x7e]/.test(id) ? "sha256:" + gw.util.sha256Hex(id).slice(0, 32) : id;
}

// ------------------------------------------------------------------ state

/**
 * @typedef {object} Cursor  where a window or a snapshot that is being read has got to
 * @property {number} start
 * @property {number} [end]      windows: the exclusive end
 * @property {number} [replay]   windows: records before this were read by the last window too
 * @property {number} pages      requests made so far
 * @property {number} count      entries written so far
 * @property {string} [next]     the next link to follow
 * @property {number} [skip]     offset of the next page
 * @property {string} [token]    Resource Graph skip token
 * @property {number[][]} [slices]  time slices still to query, in order
 */

/** @param {unknown} v */
function isTime(v) {
  return typeof v === "number" && Number.isFinite(v) && v > 0;
}

/**
 * checkCursor says what is wrong with a stored cursor, "" for nothing.  A cursor is
 * written by this script, but state outlives a version and a configuration: a next link
 * stored for another Graph-Host must not be followed with this one's token.
 * @param {Target} t
 * @param {any} c
 */
function checkCursor(t, c) {
  if (c === null || typeof c !== "object" || Array.isArray(c)) return "not an object";
  if (!isTime(c.start) || !Number.isInteger(c.pages) || c.pages < 0 || !Number.isInteger(c.count) || c.count < 0) return "malformed";
  const windowed = t.ds.mode === "slice" || t.ds.window !== undefined;
  if (windowed !== (c.end !== undefined)) return "written for another kind of dataset";
  if (windowed && (!isTime(c.end) || !isTime(c.replay) || c.start >= c.end)) return "malformed window";
  if (c.next !== undefined) {
    const u = typeof c.next === "string" && c.next.length <= MAX_LINK ? splitURL(c.next) : null;
    if (u === null || u.origin !== SERVICES[t.ds.svc].origin) return "its next link is not on the configured " + SERVICES[t.ds.svc].name;
  }
  if (c.skip !== undefined && (!Number.isInteger(c.skip) || c.skip < 0)) return "malformed offset";
  if (c.token !== undefined && (typeof c.token !== "string" || c.token.length > MAX_TOKEN)) return "malformed skip token";
  if (c.slices !== undefined) {
    if (!Array.isArray(c.slices) || c.slices.length === 0 || c.slices.length > 128) return "malformed slices";
    for (const s of c.slices) {
      if (!Array.isArray(s) || s.length !== 2 || !isTime(s[0]) || !isTime(s[1]) || s[0] >= s[1]) return "malformed slices";
    }
  }
  return "";
}

/**
 * loadState reads a target's checkpoint: the watermark, and the cursor when a window or
 * snapshot was being read.  A cursor that cannot be used is dropped, which starts the
 * window again from the watermark; the watermark is kept.
 * @param {Target} t
 * @returns {Promise<{watermark: number | null, cur: Cursor | null}>}
 */
async function loadState(t) {
  /** @type {{watermark: number | null, cur: Cursor | null}} */
  const st = { watermark: null, cur: null };
  const raw = await gw.state.get(t.key + ".state");
  if (raw === null || raw === "") return st;
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (e) {
    doc = null;
  }
  if (doc === null || typeof doc !== "object") {
    gw.log.warn("stored checkpoint cannot be read, starting over", { dataset: t.name });
    return st;
  }
  const wm = typeof doc.watermark === "string" ? Date.parse(doc.watermark) : NaN;
  if (!Number.isNaN(wm)) st.watermark = wm;
  if (doc.cursor !== undefined && doc.cursor !== null) {
    const problem = checkCursor(t, doc.cursor);
    if (problem === "") st.cur = doc.cursor;
    else gw.log.warn("stored page cursor cannot be used, starting again from the watermark", { dataset: t.name, problem });
  }
  return st;
}

/** @param {Target} t @param {{watermark: number | null, cur: Cursor | null}} st */
function saveState(t, st) {
  return gw.state.putJSON(t.key + ".state", { watermark: st.watermark === null ? null : iso(st.watermark), cursor: st.cur });
}

/**
 * Receipts are the records written from the last five minutes of a window, which the
 * next window reads again.  A receipt is "<ms>|<digits finer than ms>|<id>", or
 * "u|<id>" for a record that has no timestamp of its own; the map's value is the
 * record's time, which decides how long the receipt is kept.
 * @typedef {{map: Map<string, number>, dirty: boolean}} Receipts
 */

/** @param {Target} t @returns {Promise<Receipts>} */
async function loadReceipts(t) {
  /** @type {Map<string, number>} */
  const map = new Map();
  const raw = await gw.state.get(t.key + ".seen");
  if (raw === null || raw === "") return { map, dirty: false };
  try {
    for (const s of JSON.parse(raw)) {
      const bar = s.indexOf("|");
      const ms = Number(s.slice(0, bar));
      if (bar < 1 || !Number.isFinite(ms)) continue;
      // an undated record is stored with the time it was given in front of its key
      map.set(s.startsWith("u|", bar + 1) ? s.slice(bar + 1) : s, ms);
    }
  } catch (e) {
    // without receipts the overlap is written a second time, once
    gw.log.warn("stored overlap receipts cannot be read, starting without them", { dataset: t.name });
    map.clear();
    return { map, dirty: true }; // to be replaced by the next write
  }
  return { map, dirty: false };
}

/** @param {Receipts} seen @param {number} from */
function prune(seen, from) {
  for (const [key, ms] of seen.map) {
    if (ms < from) {
      seen.map.delete(key);
      seen.dirty = true;
    }
  }
}

/**
 * saveReceipts writes the receipts if they changed.  They have to fit in one state
 * value: when there are too many the oldest are let go, and what they covered may be
 * written again by the next window.  That is said out loud, it is not an error.
 * @param {Target} t
 * @param {Receipts} seen
 */
async function saveReceipts(t, seen) {
  if (!seen.dirty) return;
  let entries = [...seen.map];
  let dropped = 0;
  let text = "";
  for (let sorted = false; ; ) {
    let cut = entries.length - MAX_RECEIPTS;
    if (cut <= 0) {
      text = JSON.stringify(entries.map(([key, ms]) => (key.startsWith("u|") ? ms + "|" + key : key)));
      if (text.length <= MAX_SEEN_BYTES) break;
      cut = Math.max(1, Math.floor(entries.length / 10));
    }
    if (!sorted) entries.sort((a, b) => a[1] - b[1]);
    sorted = true;
    dropped += cut;
    entries = entries.slice(cut);
  }
  if (dropped > 0) {
    seen.map = new Map(entries);
    warnLoss(t, "more records in the " + OVERLAP_MS / MINUTE + " minute overlap than can be remembered, " + dropped + " of them may be written twice");
  }
  await gw.state.put(t.key + ".seen", text);
  seen.dirty = false;
}

// ------------------------------------------------------------------ status

/** @type {Map<string, {msg: string, fresh: boolean}>} target -> what it could not do right */
const losses = new Map();
let throttleMsg = "";
let shownWarn = "";

/**
 * warnLoss reports something an operator has to know about that is not an error of the
 * poll: data that may be written twice or was not reached.  It stays on the ingester's
 * status until the target has read another window without it happening again.
 * @param {Target} t
 * @param {string} msg
 */
function warnLoss(t, msg) {
  gw.log.error(msg, { dataset: t.name });
  losses.set(t.key, { msg: t.name + ": " + msg, fresh: true });
}

/**
 * showWarn puts what there is to warn about on the ingester's status and takes it off
 * again when it is over: the host never clears a warning itself.
 * @param {number} now
 */
function showWarn(now) {
  if (!Object.values(blocked).some((until) => until > now)) throttleMsg = "";
  let msg = throttleMsg;
  if (msg === "") {
    for (const l of losses.values()) {
      msg = l.msg;
      break;
    }
  }
  if (msg === shownWarn) return;
  shownWarn = msg;
  if (msg === "") gw.status.clearWarn();
  else gw.status.setWarn(msg);
}

// ------------------------------------------------------------------ collecting

const MORE = /** @type {const} */ ("more");
const DONE = /** @type {const} */ ("done");

/**
 * write emits one page of records of a windowed dataset and returns what it did with
 * them.  A record outside the window is left for the window it belongs to.  A record at
 * either end of the window, where windows overlap, is checked against the receipts.
 * @param {Target} t
 * @param {Cursor} win
 * @param {Receipts} seen
 * @param {any[]} records
 */
function write(t, win, seen, records) {
  const ds = t.ds;
  const end = /** @type {number} */ (win.end);
  const replay = /** @type {number} */ (win.replay);
  const retainFrom = end - OVERLAP_MS;
  const n = { written: 0, outside: 0, replayed: 0, undated: 0, malformed: 0, oversized: 0 };
  for (const rec of records) {
    if (rec === null || typeof rec !== "object" || Array.isArray(rec)) {
      n.malformed++;
      continue;
    }
    const when = parseTime(field(rec, ds.time));
    /** @type {number | string} */
    let ts;
    /** @type {number} */
    let ms;
    let key = "";
    /** @type {string} */
    let body;
    if (when === null) {
      // No time of its own that can be read.  Leaving it out would lose it for good, so
      // it is written at the inside edge of the window and remembered by ID alone.
      n.undated++;
      ms = end - 1;
      ts = ms;
      body = JSON.stringify(rec);
      key = "u|" + identity(ds, rec, body);
    } else {
      ms = when.ms;
      if (ms < win.start || ms >= end) {
        n.outside++;
        continue;
      }
      ts = when.text;
      body = JSON.stringify(rec);
      if (ms < replay || ms >= retainFrom) key = ms + "|" + when.fine + "|" + identity(ds, rec, body);
    }
    if (key !== "" && seen.map.has(key)) {
      n.replayed++;
      continue;
    }
    try {
      gw.emit(t.name, body, ts, t.values);
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      n.oversized++;
      continue;
    }
    n.written++;
    if (key !== "" && ms >= retainFrom) {
      seen.map.set(key, ms);
      seen.dirty = true;
    }
  }
  report(t, n);
  return n.written;
}

/** @param {Target} t @param {Record<string, number>} n */
function report(t, n) {
  gw.log.debug("page read", { dataset: t.name, ...n });
  if (n.malformed > 0) gw.log.warn("records that are not JSON objects were skipped", { dataset: t.name, count: n.malformed });
  if (n.oversized > 0) gw.log.warn("records larger than an entry may be were skipped", { dataset: t.name, count: n.oversized });
  if (n.outside > 0) gw.log.warn("records outside the window that was asked for were left for theirs", { dataset: t.name, count: n.outside });
  if (n.undated > 0) gw.log.warn("records without a readable timestamp were written at the end of the window", { dataset: t.name, count: n.undated, field: t.ds.time });
}

/**
 * querySlice asks for the records of one slice of time, and says whether the answer was
 * full, in which case it is not used: the slice is cut in half and both halves are asked.
 * @param {Target} t
 * @param {number} from
 * @param {number} to
 * @returns {Promise<{records: any[], full: boolean}>}
 */
async function querySlice(t, from, to) {
  const ds = t.ds;
  const limit = /** @type {number} */ (ds.limit);
  try {
    if (ds.table !== undefined) {
      const query = ds.table + " | where " + ds.time + " >= datetime(" + iso(from) + ") and " + ds.time + " < datetime(" + iso(to) + ") | take " + (limit + 1);
      const page = await api(ds.svc, "POST", SERVICES[ds.svc].base + HUNT_PATH, { Query: query, Timespan: iso(from) + "/" + iso(to) });
      const records = list(page, "results");
      return { records, full: records.length > limit };
    }
    const filter = ds.time + " ge " + iso(from) + " and " + ds.time + " lt " + iso(to);
    const page = await api(ds.svc, "GET", urlFor(t, { $filter: filter, $top: limit }));
    const records = list(page, "value");
    return { records, full: records.length >= limit || nextLink(ds.svc, page) !== "" };
  } catch (e) {
    // an answer too large to be handed over is a full one as well
    if (e instanceof gw.GwError && e.code === "ETOOBIG") return { records: [], full: true };
    throw e;
  }
}

/** @param {Target} t @param {Cursor} win */
function windowURL(t, win) {
  const ds = t.ds;
  const end = /** @type {number} */ (win.end);
  /** @type {Record<string, string | number>} */
  const params = {};
  if (ds.window === "activity") {
    // this API takes quoted times and has no exclusive comparison: a record exactly at
    // the end is returned, left out by write, and returned again to the next window
    params.$filter = ds.time + " ge '" + iso(win.start) + "' and " + ds.time + " le '" + iso(end) + "'";
  } else {
    if (ds.top) params.$top = PAGE_SIZE;
    params.$filter = ds.time + " ge " + iso(win.start) + " and " + ds.time + " lt " + iso(end);
  }
  return urlFor(t, params);
}

/**
 * restart drops the cursor of a window or snapshot whose paging went in a circle.  The
 * watermark stays where it was, so the next visit reads the same window again.
 * @param {Target} t
 * @param {{watermark: number | null, cur: Cursor | null}} st
 * @returns {Promise<"done">}
 */
async function restart(t, st) {
  gw.log.warn("the API sent a page cursor it had already sent, starting again from the watermark", { dataset: t.name });
  st.cur = null;
  await saveState(t, st);
  return DONE;
}

/**
 * pollWindow reads one page, or one slice, of an event dataset's current window.
 * @param {Target} t
 * @returns {Promise<"more" | "done">}
 */
async function pollWindow(t) {
  const ds = t.ds;
  const st = await loadState(t);
  const seen = await loadReceipts(t);
  let win = st.cur;
  if (win === null) {
    const end = Date.now() - DELAY_MS;
    if (st.watermark !== null && st.watermark >= end) return DONE; // nothing has settled yet
    const start = st.watermark === null ? end - LOOKBACK_MS : st.watermark - OVERLAP_MS;
    win = { start, end, replay: st.watermark ?? start, pages: 0, count: 0 };
    prune(seen, start);
  }
  const end = /** @type {number} */ (win.end);

  /** @type {any[]} */
  let records = [];
  let more = false;
  if (ds.mode === "slice") {
    const slices = win.slices ?? [[win.start, end]];
    const [from, to] = slices[0];
    const got = await querySlice(t, from, to);
    if (got.full) {
      if (to - from <= 1) throw new Error("more than " + ds.limit + " records in one millisecond, which cannot be divided further");
      const mid = from + Math.floor((to - from) / 2);
      slices.splice(0, 1, [from, mid], [mid, to]);
    } else {
      records = got.records;
      slices.shift();
    }
    win.slices = slices;
    more = slices.length > 0;
  } else {
    const url = win.next ?? windowURL(t, win);
    const page = await api(ds.svc, "GET", url);
    records = list(page, "value");
    const next = nextLink(ds.svc, page);
    if (next !== "" && next === url) return restart(t, st);
    more = next !== "";
    win.next = more ? next : undefined;
  }
  win.pages++;
  win.count += write(t, win, seen, records);

  if (more && win.pages >= MAX_PAGES) {
    // the source never ran out of pages: close the window rather than read it for ever
    warnLoss(t, "window " + iso(win.start) + " to " + iso(end) + " was closed after " + MAX_PAGES + " requests, the rest of it was not read");
    more = false;
  }
  if (more) {
    st.cur = win;
    await saveReceipts(t, seen);
    await saveState(t, st);
    return MORE;
  }
  prune(seen, end - OVERLAP_MS);
  st.watermark = end;
  st.cur = null;
  await saveReceipts(t, seen);
  await saveState(t, st);
  gw.log.info("window read", { dataset: t.name, start: iso(win.start), end: iso(end), requests: win.pages, written: win.count });
  return DONE;
}

/**
 * pollSnapshot reads one page of an inventory dataset, which is written out in full once
 * per interval.  It returns the milliseconds until the next one is wanted when that is
 * not yet.
 * @param {Target} t
 * @returns {Promise<"more" | "done" | number>}
 */
async function pollSnapshot(t) {
  const ds = t.ds;
  const st = await loadState(t);
  const now = Date.now();
  let cur = st.cur;
  if (cur === null) {
    // a watermark ahead of the clock says nothing about when the last snapshot was
    if (st.watermark !== null && st.watermark <= now && now < st.watermark + INTERVAL_MS) return st.watermark + INTERVAL_MS - now;
    cur = { start: now, pages: 0, count: 0 };
  }

  /** @type {any[]} */
  let records;
  let more = false;
  if (ds.mode === "object") {
    records = [await api(ds.svc, "GET", urlFor(t))];
  } else if (ds.mode === "rgraph") {
    /** @type {Record<string, unknown>} */
    const options = { $top: PAGE_SIZE, $resultFormat: "objectArray" };
    if (cur.token !== undefined) options.$skipToken = cur.token;
    const page = await api(ds.svc, "POST", urlFor(t), { subscriptions: SUBSCRIPTIONS, query: ds.query, options });
    records = list(page, "data");
    const token = page.$skipToken ?? page.skipToken ?? "";
    if (typeof token !== "string" || token.length > MAX_TOKEN) throw new Error("skip token cannot be used");
    if (token === "" && String(page.resultTruncated) === "true") throw new Error("result is truncated and has no skip token");
    if (token !== "" && token === cur.token) return restart(t, st);
    more = token !== "";
    cur.token = more ? token : undefined;
  } else {
    const linked = cur.next !== undefined;
    const limit = /** @type {number} */ (ds.limit);
    /** @type {Record<string, string | number>} */
    const params = {};
    if (ds.skip) {
      params.$top = limit;
      if (cur.skip) params.$skip = cur.skip;
    } else if (ds.top) {
      params.$top = PAGE_SIZE;
    }
    const url = cur.next ?? urlFor(t, params);
    const page = await api(ds.svc, ds.post ? "POST" : "GET", url, ds.post ? {} : undefined);
    records = list(page, "value");
    const next = nextLink(ds.svc, page);
    if (next !== "" && next === url) return restart(t, st);
    cur.next = next === "" ? undefined : next;
    if (next !== "") {
      more = true;
    } else if (ds.skip && !linked && records.length >= limit) {
      // no link, and as many records as were asked for: there may be more behind them
      cur.skip = (cur.skip ?? 0) + records.length;
      more = true;
    }
  }
  cur.pages++;

  const n = { written: 0, malformed: 0, oversized: 0 };
  for (const rec of records) {
    if (rec === null || typeof rec !== "object" || Array.isArray(rec)) {
      n.malformed++;
      continue;
    }
    const when = parseTime(field(rec, ds.time));
    try {
      gw.emit(t.name, rec, when === null ? now : when.text, t.values);
    } catch (e) {
      if (!(e instanceof RangeError)) throw e;
      n.oversized++;
      continue;
    }
    n.written++;
  }
  report(t, n);
  cur.count += n.written;

  if (more && cur.pages >= MAX_PAGES) {
    warnLoss(t, "snapshot was closed after " + MAX_PAGES + " requests, the rest of it was not read");
    more = false;
  }
  if (more) {
    st.cur = cur;
    await saveState(t, st);
    return MORE;
  }
  st.watermark = cur.start;
  st.cur = null;
  await saveState(t, st);
  gw.log.info("snapshot read", { dataset: t.name, requests: cur.pages, written: cur.count });
  return DONE;
}

// ------------------------------------------------------------------ scheduling

/** @type {Map<string, number>} target -> when it is next worth a visit */
const due = new Map();
/** @type {Map<string, string>} target -> why its last visit failed */
const failed = new Map();
let draining = false; // the last poll asked to be called again at once
let first = 0; // where the next poll starts in targets, so that none is starved

gw.register({
  async poll() {
    pollSeq++;
    const began = Date.now();
    /** @type {Set<string>} */
    const held = new Set(); // targets that were given a time of their own to wait for
    let pending = false;
    let completed = false;
    for (let i = 0; i < targets.length; i++) {
      const t = targets[(first + i) % targets.length];
      const now = Date.now();
      if (now - began > POLL_BUDGET_MS) {
        first = (first + i) % targets.length;
        pending = true;
        break;
      }
      const until = Math.max(blocked[t.ds.svc] ?? 0, blocked.auth ?? 0);
      if (until > now) {
        due.set(t.key, until);
        held.add(t.key);
        continue;
      }
      // a target that failed is tried again by every poll that is not part of a drain
      if ((due.get(t.key) ?? 0) > now && (draining || !failed.has(t.key))) continue;
      try {
        const r = await (t.ds.mode === "slice" || t.ds.window !== undefined ? pollWindow(t) : pollSnapshot(t));
        failed.delete(t.key);
        if (r === MORE) {
          pending = true;
          due.delete(t.key);
        } else if (r === DONE) {
          completed = true;
          due.set(t.key, Date.now() + INTERVAL_MS);
          // a warning about this target has been seen through one more window
          const loss = losses.get(t.key);
          if (loss !== undefined && !loss.fresh) losses.delete(t.key);
          else if (loss !== undefined) loss.fresh = false;
        } else {
          due.set(t.key, Date.now() + r);
          held.add(t.key);
        }
      } catch (e) {
        if (e instanceof Stopping || (e instanceof gw.GwError && e.code === "ECANCELED")) throw e;
        if (e instanceof Throttled) {
          // not a failure: the checkpoint is where it was and the request is made again
          // when the API said it may be
          blocked[e.svc] = Date.now() + e.waitMs;
          failed.delete(t.key);
          due.set(t.key, blocked[e.svc]);
          held.add(t.key);
          gw.log.warn("throttled, leaving the API alone", { dataset: t.name, api: SERVICES[e.svc].name, seconds: Math.ceil(e.waitMs / 1000) });
          throttleMsg = e.message;
          continue;
        }
        const msg = e instanceof Error ? e.message : String(e);
        gw.log.error("dataset could not be read, its checkpoint is unchanged", { dataset: t.name, error: msg });
        failed.set(t.key, msg);
        due.set(t.key, Date.now() + ERROR_RETRY_MS);
      }
    }

    const now = Date.now();
    showWarn(now);
    draining = pending;
    if (pending) return 0;
    if (failed.size > 0) {
      // thrown once nothing else is pending, so that one dataset that cannot be read
      // does not slow the others down to the pace of the host's retry
      throw new Error([...failed].map(([key, msg]) => key.split("/")[0] + ": " + msg).join("; "));
    }
    if (completed) {
      // everything is read: bring the targets back into step, so that the next poll
      // finds all of them due and not one after the other
      for (const t of targets) if (!held.has(t.key)) due.set(t.key, now + INTERVAL_MS);
    }
    let next = Infinity;
    for (const t of targets) next = Math.min(next, due.get(t.key) ?? now);
    return Math.max(next - now, 1000);
  },
});
