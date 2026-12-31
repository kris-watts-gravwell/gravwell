# Writing a JavaScript hosted plugin

A plugin is a directory with four files, all of them required:

- `manifest.json` says what the plugin is, what configuration it takes, which hosts it
  may talk to and which streams of entries it emits. It pins the other three by SHA-256.
- `plugin.js` is one script. It is evaluated once, in strict mode, in a QuickJS engine
  instance of its own, and calls `gw.register({ poll })`.
- `LICENSE` is the license the plugin is published under: UTF-8 text, at most 64 KiB.
- `icon.svg` is the picture shown beside the plugin's kind, see [The icon](#the-icon).

`gwjs pack` makes one `.gwplugin` archive of them, at most 1 MiB in all, and
`gwjs sign` adds a signature that covers every file. An upload or an ingester refuses a
plugin that lacks any of them.

`canary/` is the worked example. The API is declared in `../sdk/gravwell.d.ts`; start a
script with these two lines and an editor will type check it:

```js
// @ts-check
/// <reference path="../../sdk/gravwell.d.ts" />
```

## What a plugin can reach

The ECMAScript language as QuickJS implements it (ES2023 and later: async functions,
classes, `Map`, `BigInt`, typed arrays, regular expressions, `Date`, `JSON`, `atob`,
`btoa`), and the `gw` object. Nothing else. There is no `fetch`, timer, module, `require`,
file, environment, process or socket, and there is no `TextEncoder`, `URL`,
`URLSearchParams` or `crypto`: `gw.util` has what plugins need of those, written in
JavaScript.

| | |
|---|---|
| `gw.config` | this instance's values; `Api-Key` in the manifest is `gw.config.Api_Key` |
| `await gw.http.request(req)` / `gw.http.json(req)` | HTTPS to the manifest's hosts only |
| `await gw.state.get/put/getJSON/putJSON` | checkpoints, survive restarts |
| `gw.emit(stream, data, ts, values)` | queue an entry, with enumerated values if it has any; `await gw.flush()` to wait for the write |
| `gw.ev.*` | enumerated values of the types JavaScript has no value for: `ip`, `mac`, `duration`, sized integers, `bytes` |
| `gw.log.*`, `console.*`, `gw.status.*` | structured log, error and warning status |
| `await gw.sleep(ms)` | wait; resolves `true` if the ingester is stopping |
| `gw.util.*` | SHA-256, HMAC, UTF-8, base64, hex, query strings, lossless JSON, rate limiter |

## How a poll runs

The host calls `poll()` and waits for its promise. The value it resolves with is the
number of milliseconds until the next call: `0` means again at once.

- Do one page per poll and return `0` while more is pending. State is synced to disk
  between polls, and a poll that never returns is killed.
- Host calls are promises. Requests issued together (`Promise.all`) run concurrently, at
  most four at a time and at most 256 outstanding.
- `gw.emit` returns at once. Entries are written in order the next time the plugin awaits
  a host call. If a write fails the poll is abandoned and nothing queued after the entry
  happens, so store the checkpoint after emitting, never before.
- A `poll` that throws is logged with its stack, sets the ingester's error status and is
  retried after 30 seconds. Throw for anything the next poll should retry from the last
  checkpoint.
- Variables at the top of the script live as long as the engine instance does, which is
  usually until the runner restarts but can be shorter (the instance is replaced after a
  timeout, a failed write, or when its memory has grown). Cache an access token in a
  variable; keep anything that must not be lost in `gw.state`.
- Plugin code may run for 30 seconds without returning to the host, and a poll may take
  10 minutes in all. A manifest can ask for other limits and the host caps them.

## Enumerated values

An entry can carry named, typed values beside its body, which Gravwell calls enumerated
values. They are where to put what the plugin knows about a record that the record does
not say: the dataset it came from, the parent it was found under. The body stays the
record the API returned.

```js
const values = Object.freeze({ _source: "users", _parent: "org_id:" + org });
for (const rec of page) gw.emit("users", rec, rec.updated_at, values);
```

- A plain value gets the type the Go ingest library would infer: a string is a string, a
  boolean a bool, a `Date` a timestamp, a `Uint8Array` a byte slice, a `bigint` an int64
  (a uint64 when too large for one), and a number an int64 when it is a whole number and
  a float64 when not.
- `gw.ev` makes the rest, and overrides the inference: `gw.ev.ip("192.0.2.7")`,
  `gw.ev.mac("00:1b:44:11:3a:b7")`, `gw.ev.duration(ms)`, `gw.ev.float64(2)`,
  `gw.ev.bytes("text")`, `gw.ev.uint16(443)`, `gw.ev.int64("9223372036854775807")`.
  They throw for an argument the type cannot hold.
- A member that is `null` or `undefined` is left out, so `{ user: rec.user }` is safe.
  An object or an array is refused: stringify it yourself if it belongs in a value.
- Text and bytes are limited to `gw.limits.maxValueBytes` (about 63 KB) a value, an entry
  to `gw.limits.maxValues` values. `gw.emit` throws a `RangeError` for what it can tell is
  over. Text is measured in characters there; a value that passes and is over the limit
  in UTF-8 bytes is left off by the host, which writes the entry and logs an error.
- Freeze an object you attach to more than one entry. A frozen object costs nothing to
  attach again. An unfrozen one is compared with what it held last time, and the engine
  compares strings byte by byte: about 20 microseconds a kilobyte, for every entry.
- In a test, `h.RT.Entries()[i].Values` holds them by name as Go values (`string`,
  `int64`, `[]byte`, `net.IP`, `entry.Timestamp`, `time.Duration`).

## The manifest

```json
{
  "schema": 1,
  "kind": "ThinkstCanary",
  "id": "thinkst.ingesters.gravwell.io",
  "version": "1.0.0",
  "description": "One sentence on what it collects.",
  "sha256": "<written by gwjs pin>",
  "licenseSHA256": "<written by gwjs pin>",
  "iconSHA256": "<written by gwjs pin>",
  "streams": ["incident", "audit"],
  "streamsFrom": "Api",
  "defaultTagPrefix": "thinkst",
  "defaultUUID": "c5a51d2e-0342-4b46-89da-676192ed5699",
  "defaultIntervalSeconds": 60,
  "config": [
    {"name": "Domain", "type": "string", "required": true, "description": "..."},
    {"name": "Token", "type": "secret", "required": true},
    {"name": "Api", "type": "[]string", "required": true, "enum": ["incident", "audit"]},
    {"name": "Lookback", "type": "int", "default": 24, "min": 0}
  ],
  "http": {"allowedHosts": ["{host:Domain}"], "timeoutSeconds": 30},
  "limits": {"memoryMB": 64}
}
```

- `kind` is the config section name. Every plugin is a singleton: one configuration of it
  runs on exactly one ingester. That is not something a manifest chooses, and a manifest
  that carries a `singleton` member is refused like any other member the host does not
  know.
- `streams` are the kinds of entry the plugin emits, lower case with dashes, and what it
  names in `gw.emit`. A stream's entries go to the tag
  `<Tag-Prefix or defaultTagPrefix>-<stream>`. The host adds the `Tag-Name`, `Tag-Prefix`
  and `Ingester-UUID` variables to every plugin; do not declare them. A plugin cannot
  write to a tag that is not one of its streams.
- `streamTags` is for a plugin with many datasets that should not each have a tag. It
  gives a stream the last part of its tag when that is not the stream's own name:
  `"streamTags": {"incidents": "itsm", "problems": "itsm"}` writes both streams to
  `<prefix>-itsm`. The plugin still emits to `incidents` and `problems`; attach the
  dataset as a `_source` value so a search can tell the entries of a shared tag apart.
  ServiceNow, Microsoft and Claude Compliance are laid out this way.
- `streamsFrom` names a `[]string` variable, with an enum whose values are all streams,
  that selects which streams an instance uses. Leave it out if every instance uses all.
  An instance has the tags of the streams it selected and no others. `Tag-Name` is
  accepted when those streams are all written to one tag.
- `config` types are `bool`, `int`, `uint`, `float`, `string`, `secret` and `[]string`.
  Names start with an upper case letter and use dashes. `required`, `default`, `enum`,
  `min`, `max` and `requiredWhen` are checked by the host before the plugin is loaded, so
  the script can rely on them. A secret cannot have a default. `requiredWhen` makes a
  variable required only while another holds one of a set of values, and is written with
  the capitalised keys the dynamic configuration system uses:
  `"requiredWhen": {"Field": "Auth", "Values": ["oauth"]}`. An empty string among the
  values matches the other variable not being set. When the other variable is a
  `[]string`, the condition holds if any of its entries is among the values.
- `defaultUUID` is required: make one up for the plugin (`uuidgen`).
- `http.allowedHosts` is the complete list of hosts the plugin may send requests to,
  checked on every request and every redirect. An entry is `api.example.com`,
  `*.example.com`, `api.example.com:8443`, `{Tenant}.example.com` (a string variable as
  one label), or `{host:Base-URL}` (the host and port of a variable holding a URL or a
  host). An entry that refers to a variable which is not set allows nothing and is
  dropped, so an optional override costs nothing when it is left out. Only `https` is
  allowed. Loopback and private addresses are refused unless the operator of the runner
  sets `Plugin-Allow-Private-Addresses=true` in the `[Dynamic]` section of its
  configuration file, which a plugin that polls a self-hosted server needs. It applies to
  every delivered plugin on that runner.
- A manifest with a member the host does not know is refused.

## The icon

`icon.svg` is a small, plain vector drawing of at most 4 KiB. Draw something of your own
that says what the plugin collects; a vendor's logo is the vendor's.

- It has the SVG namespace (`xmlns="http://www.w3.org/2000/svg"`, no prefixes), a
  `viewBox` and at least one shape.
- It is made of `path`, `circle`, `ellipse`, `line`, `polyline`, `polygon`, `rect`, `g`,
  `defs`, `linearGradient`, `radialGradient`, `stop`, `title` and `desc`, with geometry
  and presentation attributes such as `fill` and `stroke-width`.
- Anything else is refused, not cleaned up: scripts, event handlers, `style`, `class`,
  `foreignObject`, `image`, `use`, links, animation, comments, a DOCTYPE, and any URL,
  `data:` included. `fill="url(#name)"` may name a gradient in the same file.
- It is shown at about 20 pixels, on light and dark backgrounds.

The complete list is in `ingest/config/dynamic/icon`. `gwjs pin` and `gwjs check` say what
is wrong with an icon. Export tools add comments, metadata and classes; an SVG optimiser
removes them.

## Tools

```
go run ./hosted/jsplugin/cmd/gwjs pin   <dir>     write its files' digests into the manifest
go run ./hosted/jsplugin/cmd/gwjs check <dir>     load and describe the plugin
go run ./hosted/jsplugin/cmd/gwjs run   <dir> -config values.json -state state.json
go run ./hosted/jsplugin/cmd/gwjs types           print gravwell.d.ts
go run ./hosted/jsplugin/cmd/gwjs keygen -out <name>            make a key to sign with
go run ./hosted/jsplugin/cmd/gwjs sign   <dir> -key <name>.key  write manifest.sig
go run ./hosted/jsplugin/cmd/gwjs pack   <dir> [-o file]        write one .gwplugin archive
go run ./hosted/jsplugin/cmd/gwjs verify <file> [-key <pub>]    check an archive
```

`gwjs run` polls the plugin against the real API with an in-memory runtime, prints each
entry as a line of JSON on stdout and the plugin's log on stderr, and keeps state in the
file named by `-state`. Run `gwjs pin` after every edit of `plugin.js`, `LICENSE` or
`icon.svg`: a plugin whose files do not match the manifest's digests is not packed, and a
script that does not match is never evaluated.

## Tests

Tests are Go tests next to the plugin, against `httptest` servers, with the harness in
`hosted/jsplugin/jstest`:

```go
srv := httptest.NewServer(handler)
h := jstest.New(t, ".", map[string]any{"Domain": srv.URL, "Token": "tok", "Api": []string{"audit"}})
polls, delay := h.Drain(10)        // poll while the plugin asks to be polled at once
h.RT.Entries()                     // what was written, with tag names and enumerated values
h.RT.EntriesFor("thinkst-audit")   // the entries of one tag
h.RT.EntriesWith("_source", "audit") // the entries carrying a value, for a tag datasets share
h.RT.State()                       // the checkpoints
h.RT.LogsAt("error")               // what was logged
```

The harness allows plain `http` and loopback addresses, which a runner does not. Cover at
least: paging to the end and resuming from the stored checkpoint, no duplicates on a
second pass, authentication being sent, an error status leaving state untouched, and the
configuration the manifest should refuse.

## Things that bite

- `JSON.parse` turns integers above 2^53 into approximations. `gw.http.json` and
  `gw.util.parseJSON` keep them exact, as raw JSON values that stringify back digit for
  digit. Use those for API responses. They cost about three times what `JSON.parse`
  does; for an API known to have no such integers `JSON.parse` is fine.
- An entry is the string you emit. `JSON.stringify(record)` is the record with its key
  order kept, but not necessarily byte for byte what the server sent (`1.0` becomes `1`).
- `gw.util.sha256Hex` runs in the interpreter and costs milliseconds per kilobyte
  hashed. Deduplicate on an ID the API provides when there is one, and hash only when
  there is not.
- `Date.parse` reads ISO 8601 and HTTP dates (`Mon, 29 Dec 2026 05:00:00 GMT`, as in a
  `Date` or `Retry-After` header). Anything else needs a few lines of parsing; see
  `parseTime` in `canary/plugin.js`. Pass an RFC 3339 string to `gw.emit` to keep
  precision finer than a millisecond.
- The host clears the error status after a clean poll. It never clears a warning: call
  `gw.status.clearWarn()` when the condition is over.
- The script is evaluated with every new configuration before the configuration is
  accepted, and again when the instance starts. A rule the manifest cannot express ("this
  dataset needs that variable") can be checked at the top of the script and thrown: the
  host then refuses the configuration with that message. Never put a secret in it, it is
  shown to whoever manages the configuration.
- Plugin code may run 30 seconds between host calls. A long computation can give the host
  a turn with `await gw.sleep(0)`, which starts the clock again.
- A request is not retried for you. Retry what is worth retrying, and honour
  `Retry-After` on a 429 with `gw.sleep`.
