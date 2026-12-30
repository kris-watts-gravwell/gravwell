// Type declarations for Gravwell hosted ingester plugins written in JavaScript.
//
// A plugin is a single script.  It is evaluated once, in strict mode, in an engine
// instance of its own, and has to call gw.register exactly once while it loads.  Type
// check a plain JavaScript plugin against this file with:
//
//     // @ts-check
//     /// <reference path="./gravwell.d.ts" />
//
// The engine is QuickJS.  It implements the ECMAScript language (ES2023 and most of
// what came after) and nothing beyond it.  There is no fetch, XMLHttpRequest, timers,
// modules, require, filesystem, environment, process or socket API: the gw object
// declared here is everything a plugin can reach outside of the language itself.

declare namespace gw {
  /** A value of the plugin instance's configuration. */
  type ConfigValue = string | number | boolean | string[];

  /**
   * This instance's configuration, validated by the host against the manifest before the
   * plugin was loaded.  Keys are the manifest's variable names with every "-" replaced by
   * "_", so "Api-Key" is gw.config.Api_Key.  Secrets are included.  A variable that was
   * not set and has no default is absent.  The object is frozen.
   */
  const config: Readonly<Record<string, ConfigValue>>;

  /** Who this plugin instance is. */
  const plugin: Readonly<{
    /** The plugin kind, as named in the manifest. */
    kind: string;
    /** The plugin ID, as named in the manifest. */
    id: string;
    /** The plugin version, as named in the manifest. */
    version: string;
    /** The name this instance was configured under. */
    instance: string;
    /**
     * Every stream this instance uses, mapped to the tag its entries are written to.
     * Several streams may share a tag, when the manifest's streamTags says so.
     */
    tags: Readonly<Record<string, string>>;
  }>;

  /** Sizes the host enforces, for a plugin that would sooner check than be refused. */
  const limits: Readonly<{
    /** The largest entry gw.emit accepts, in bytes.  A larger one throws a RangeError. */
    maxEntryBytes: number;
    /** The most enumerated values one entry may carry. */
    maxValues: number;
    /** The largest text or bytes value an entry may carry, in bytes. */
    maxValueBytes: number;
    /** The longest name an entry value may have, in bytes. */
    maxValueNameBytes: number;
    /** The most the values of one entry may come to together, names included, in bytes. */
    maxValuesBytes: number;
    /** The largest value gw.state.put accepts, in bytes. */
    maxStateValueBytes: number;
    /** The largest response body gw.http.request hands over, in bytes; a larger one rejects with ETOOBIG. */
    maxResponseBytes: number;
  }>;

  /** What poll may return. */
  type PollResult =
    | void
    /** Milliseconds until poll should run again, 0 to run again at once. */
    | number
    | {
        /** Milliseconds until poll should run again, 0 to run again at once. */
        delayMs?: number;
        /** Never call poll again. */
        stop?: boolean;
      };

  interface PluginDefinition {
    /**
     * Fetch one batch of data.  The host calls poll, waits for the promise it returns,
     * and calls it again after the delay it resolved with.  Returning nothing uses the
     * manifest's default interval.  A poll that throws or rejects is reported as an
     * error on the ingester and retried after a fixed delay.
     *
     * Do one page per call and return 0 while more is pending: the host syncs state to
     * disk between calls, and a call that never returns is killed.
     */
    poll(): PollResult | Promise<PollResult>;
  }

  /** Register the plugin.  Call it exactly once, while the script loads. */
  function register(def: PluginDefinition): void;

  namespace http {
    interface Request {
      /** Absolute URL.  It must be https and its host must be allowed by the manifest. */
      url: string;
      /** GET, HEAD, POST, PUT, PATCH or DELETE.  Defaults to GET. */
      method?: string;
      /** Appended to the URL as a query string.  Null and undefined values are skipped. */
      query?: Record<string, string | number | boolean | null | undefined | Array<string | number>>;
      /** Request headers.  Host, Content-Length and hop-by-hop headers are refused. */
      headers?: Record<string, string>;
      /** Request body.  At most one of body, json and form may be given. */
      body?: string | Uint8Array;
      /** Sent as a JSON body, with Content-Type application/json unless one is set. */
      json?: unknown;
      /** Sent as a URL encoded form body. */
      form?: Record<string, string | number | boolean | null | undefined>;
      /** Give up after this long.  Defaults to, and is capped by, the manifest's limit. */
      timeoutMs?: number;
      /** "text" (the default) decodes the body as UTF-8, "bytes" hands it over as is. */
      responseType?: "text" | "bytes";
      /** "follow" (the default) follows redirects to allowed hosts, "manual" returns the 3xx. */
      redirect?: "follow" | "manual";
    }

    interface Response<B = string> {
      status: number;
      /** Response headers, names in lower case, repeated headers joined with ", ". */
      headers: Record<string, string>;
      /** The URL the response came from, after redirects. */
      url: string;
      body: B;
    }

    /**
     * Perform an HTTP request.  The promise resolves for any HTTP status and rejects with
     * a GwError when the request was refused by policy (EPOLICY), timed out (ETIMEDOUT),
     * exceeded a size limit (ETOOBIG), failed in transit (EIO) or was cancelled
     * (ECANCELED).  Requests issued together, as with Promise.all, run concurrently.
     */
    function request(req: Request & { responseType: "bytes" }): Promise<Response<Uint8Array>>;
    function request(req: Request): Promise<Response<string>>;

    /**
     * Perform a request and parse the response body as JSON.  A status outside 200-299
     * rejects with an HttpError.  An empty body resolves to null.
     */
    function json<T = any>(req: Request): Promise<T>;
  }

  /** Persistent state for this plugin instance.  Values survive restarts. */
  namespace state {
    /** Read a value.  Resolves to null when the key has never been written. */
    function get(key: string): Promise<string | null>;
    /** Write a value. */
    function put(key: string, value: string): Promise<void>;
    /**
     * Read a value written with putJSON.  Resolves to null when there is none.  Parsed
     * with gw.util.parseJSON, so integers too large for a number come back exact.
     */
    function getJSON<T = any>(key: string): Promise<T | null>;
    /** Write a value as JSON. */
    function putJSON(key: string, value: unknown): Promise<void>;
  }

  /**
   * A value with a type JavaScript has no value of its own for, made by one of the gw.ev
   * functions.  It is frozen and holds nothing a plugin can use but its type.
   */
  interface TypedValue {
    readonly type:
      | "string" | "bytes" | "bool" | "byte" | "int8" | "int16" | "uint16" | "int32" | "uint32" | "int64" | "uint64"
      | "float32" | "float64" | "ip" | "mac" | "timestamp" | "duration";
  }

  /**
   * What an entry can carry beside its body under a name: an enumerated value.  A plain
   * JavaScript value is given the type the Go ingest library infers for its counterpart:
   *
   *   string      a string
   *   boolean     a bool
   *   number      an int64 when it is an integer a number holds exactly, a float64 when not
   *   bigint      an int64, or a uint64 when it is too large to be one
   *   Date        a timestamp
   *   Uint8Array  a byte slice
   *
   * Everything else, and any of these under another type, is made with gw.ev.
   */
  type Value = string | number | bigint | boolean | Date | Uint8Array | TypedValue;

  /**
   * The enumerated values of an entry, by name.  A member that is null or undefined is
   * left out, so { user: record.user } is safe for a record that may not have one.
   */
  type Values = Readonly<Record<string, Value | null | undefined>>;

  /**
   * Typed enumerated values, one function for each type the ingest library has.  Each
   * throws a TypeError or a RangeError for an argument its type cannot hold.  They do
   * not involve the host and can be called while the plugin loads.
   */
  namespace ev {
    function string(v: string): TypedValue;
    /** A byte slice.  A string is encoded as UTF-8. */
    function bytes(v: Uint8Array | string): TypedValue;
    function bool(v: boolean): TypedValue;
    function byte(v: number): TypedValue;
    function int8(v: number): TypedValue;
    function int16(v: number): TypedValue;
    function uint16(v: number): TypedValue;
    function int32(v: number): TypedValue;
    function uint32(v: number): TypedValue;
    /** A number has to be a safe integer; past that, hand over a bigint or decimal text. */
    function int64(v: number | bigint | string): TypedValue;
    function uint64(v: number | bigint | string): TypedValue;
    /** Throws a RangeError for a finite number that 32 bits cannot hold. */
    function float32(v: number): TypedValue;
    /** For a number that should be a float even when it happens to be whole. */
    function float64(v: number): TypedValue;
    /** An IPv4 or IPv6 address in text form, without a zone. */
    function ip(v: string): TypedValue;
    /** A hardware address of 6, 8 or 20 octets: "00:1b:44:11:3a:b7", "00-1b-44-11-3a-b7" or the bytes. */
    function mac(v: string | Uint8Array): TypedValue;
    /**
     * A Date, epoch milliseconds, or an RFC 3339 string for a time finer than a millisecond.
     * A time that cannot be read, an invalid Date and NaN from a failed Date.parse included,
     * or one outside the years 1 to 9999, does not throw: the host leaves the value off,
     * writes the entry without it and logs an error.
     */
    function timestamp(v: Date | number | string): TypedValue;
    /** A length of time in milliseconds, fractions included, down to a nanosecond. */
    function duration(ms: number): TypedValue;
  }

  /**
   * Queue an entry for ingest.
   *
   * @param stream One of the streams the manifest declares.  The host maps it to a tag.
   * @param data The entry body.  An object is serialized with JSON.stringify.
   * @param ts The entry timestamp: epoch milliseconds, a Date, or an RFC 3339 string,
   *   which keeps precision finer than a millisecond.  Defaults to the time of ingest,
   *   as do null and undefined.
   *   A timestamp that cannot be read, NaN from a failed Date.parse included, does not
   *   fail the entry: the time of ingest is used and the host logs a warning.
   * @param values Enumerated values to attach to the entry, by name.  Throws a TypeError
   *   for a value of a kind an entry cannot carry and a RangeError for one that is too
   *   large, a name that is empty or too long, or too many of them; see gw.limits.  A
   *   name has to be well-formed Unicode, a TypeError otherwise.  As
   *   with the body, text is measured in characters there, and a value that passes and
   *   is too large in UTF-8 bytes is left off by the host, which writes the entry
   *   without it and logs an error.
   *
   *   The values are read when emit is called.  A plugin that attaches the same values
   *   to many entries should build the object once and freeze it: a frozen object is
   *   known not to have changed and costs nothing to attach again, where an unfrozen
   *   one is compared member by member, which for a value of tens of kilobytes is slow.
   *
   * Throws a RangeError for an entry longer than gw.limits.maxEntryBytes.  A string is
   * measured in characters there; one that is within the limit in characters and over
   * it in UTF-8 bytes is dropped by the host with an error in the log.
   *
   * emit returns at once.  Entries are written, in order, the next time the plugin
   * awaits a host call or poll returns.  If a write fails the poll is aborted, and
   * nothing queued after the failed entry, a gw.state.put included, is carried out.
   */
  function emit(stream: string, data: string | Uint8Array | object, ts?: number | Date | string | null, values?: Values | null): void;

  /** Resolves once every entry queued so far has been written. */
  function flush(): Promise<void>;

  /**
   * Wait.  Resolves to true if the wait was cut short because the ingester is shutting
   * down, in which case poll should return promptly.
   */
  function sleep(ms: number): Promise<boolean>;

  /** Structured logging to the ingester's log.  console.* is routed here too. */
  namespace log {
    function debug(msg: string, fields?: Record<string, unknown>): void;
    function info(msg: string, fields?: Record<string, unknown>): void;
    function warn(msg: string, fields?: Record<string, unknown>): void;
    function error(msg: string, fields?: Record<string, unknown>): void;
  }

  /**
   * Flag a condition on the ingester that an operator should see, such as a rejected
   * credential.  The host clears the error after every poll that returns normally.  It
   * never clears a warning: a plugin that sets one calls clearWarn when it no longer holds.
   */
  namespace status {
    function setError(msg: string): void;
    function clearError(): void;
    function setWarn(msg: string): void;
    function clearWarn(): void;
  }

  /**
   * Helpers that run entirely inside the engine.  QuickJS has no TextEncoder, crypto,
   * URL or URLSearchParams, these cover what plugins need of them.
   */
  namespace util {
    function utf8Encode(s: string): Uint8Array;
    function utf8Decode(b: Uint8Array): string;
    function hex(b: Uint8Array): string;
    function base64Encode(v: string | Uint8Array): string;
    /** Accepts both the standard and the URL-safe alphabet. */
    function base64Decode(s: string): Uint8Array;
    function base64UrlEncode(v: string | Uint8Array): string;
    /** SHA-256.  A string is hashed as UTF-8. */
    function sha256(data: string | Uint8Array): Uint8Array;
    function sha256Hex(data: string | Uint8Array): string;
    function hmacSha256(key: string | Uint8Array, data: string | Uint8Array): Uint8Array;
    /**
     * JSON.parse that keeps integers too large for a JavaScript number, such as 64 bit
     * IDs, exactly as they were written.  Such a value comes back as a raw JSON object:
     * JSON.stringify writes it out digit for digit and v.rawJSON is its text, but
     * typeof v is "object", so do not do arithmetic on it.  gw.http.json parses this way.
     * It costs about three times what JSON.parse does; an API known to have no integers
     * beyond 2^53 can be parsed with JSON.parse.
     */
    function parseJSON<T = any>(text: string): T;
    /** Render an object as a URL query string, without the leading "?". */
    function query(params: Record<string, unknown>): string;
    /** The value of an Authorization header for HTTP basic authentication. */
    function basicAuth(user: string, password: string): string;
    /** Space requests evenly: await limiter.wait() before each one. */
    function rateLimiter(perMinute: number): { wait(): Promise<boolean> };
  }

  /** What a failed host operation rejects with. */
  class GwError extends Error {
    /**
     * EPOLICY: refused by the host's policy.  ETIMEDOUT: timed out.  ETOOBIG: over a size
     * limit.  EIO: transport or storage failure.  ECANCELED: the ingester is stopping.
     * EINVAL: bad argument.  ESTATE: called at the wrong time.  EQUEUE: too much queued.
     */
    code: string;
  }

  /** What gw.http.json rejects with for a status outside 200-299. */
  class HttpError extends Error {
    status: number;
    headers: Record<string, string>;
    body: string;
    url: string;
  }
}

/** Routed to gw.log: log and info at info, debug at debug, warn at warn, error at error. */
declare const console: {
  log(...args: unknown[]): void;
  info(...args: unknown[]): void;
  debug(...args: unknown[]): void;
  warn(...args: unknown[]): void;
  error(...args: unknown[]): void;
};
