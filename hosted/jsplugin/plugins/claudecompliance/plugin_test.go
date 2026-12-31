/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package claudecompliance

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	apiKey   = "test-key-not-a-real-one"
	interval = 120 * time.Second
)

type row = map[string]any

// call is one request the stand in received, its path without the /v1/compliance prefix.
type call struct {
	path string
	q    url.Values
	h    http.Header
}

type reply struct {
	status int
	header map[string]string
	body   string
}

// list is a paged endpoint.  It follows the contract the reference implementation was
// written to: after_id endpoints answer has_more and last_id, page endpoints answer
// next_page and, unless noHasMore is set, has_more.  A query parameter the endpoint does
// not document is refused with a 400, as is an after_id it does not know.
type list struct {
	rows      []row
	key       string         // the member the rows are returned in
	cursor    string         // "after_id" or "page"
	window    string         // the record time that .gte and .lte filter on, "" for none
	noUpper   bool           // the endpoint documents no .lte
	noHasMore bool           // a page endpoint that only answers next_page
	extra     map[string]any // further members of the envelope
}

// api is a stand in for the Compliance API.
type api struct {
	t        *testing.T
	srv      *httptest.Server
	mu       sync.Mutex
	calls    []call
	lists    map[string]*list
	objects  map[string]row
	raw      map[string][]string // bodies served in order, the last one again and again
	served   map[string]int
	override func(c call) *reply // answers instead of the endpoint when it returns a reply
	drop     bool                // close every connection without answering
}

func newAPI(t *testing.T) *api {
	// compiling the engine takes seconds the first time, and the tests that follow place
	// their records relative to the present
	jstest.SharedHost(t)
	a := &api{t: t, lists: map[string]*list{}, objects: map[string]row{}, raw: map[string][]string{}, served: map[string]int{}}
	a.srv = httptest.NewServer(a)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := call{path: strings.TrimPrefix(r.URL.Path, "/v1/compliance"), q: r.URL.Query(), h: r.Header.Clone()}
	a.calls = append(a.calls, c)
	send := func(rp reply) {
		for k, v := range rp.header {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rp.status)
		w.Write([]byte(rp.body))
	}
	fail := func(status int, msg string) {
		b, _ := json.Marshal(row{"type": "error", "error": row{"type": "error", "message": msg}})
		send(reply{status: status, body: string(b)})
	}
	if a.drop {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/v1/compliance/") {
		fail(http.StatusNotFound, "no such endpoint")
		return
	}
	if r.Header.Get("x-api-key") != apiKey || r.Header.Get("anthropic-version") != "2023-06-01" {
		fail(http.StatusUnauthorized, "bad credentials")
		return
	}
	if a.override != nil {
		if rp := a.override(c); rp != nil {
			send(*rp)
			return
		}
	}
	if bodies, ok := a.raw[c.path]; ok {
		n := a.served[c.path]
		a.served[c.path]++
		send(reply{status: 200, body: bodies[min(n, len(bodies)-1)]})
		return
	}
	if o, ok := a.objects[c.path]; ok {
		if len(c.q) != 0 {
			fail(http.StatusBadRequest, "a single object takes no parameters")
			return
		}
		b, _ := json.Marshal(o)
		send(reply{status: 200, body: string(b)})
		return
	}
	l, ok := a.lists[c.path]
	if !ok {
		fail(http.StatusNotFound, "not found")
		return
	}
	for k := range c.q {
		switch {
		case k == "limit" || k == l.cursor || k == "order" || k == "order_by":
		case l.window != "" && k == l.window+".gte":
		case l.window != "" && !l.noUpper && k == l.window+".lte":
		default:
			fail(http.StatusBadRequest, "undocumented parameter "+k)
			return
		}
	}
	rows := l.rows
	if l.window != "" {
		rows = nil
		for _, rw := range l.rows {
			at, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(rw[l.window]))
			if v := c.q.Get(l.window + ".gte"); v != "" {
				if bound, err := time.Parse(time.RFC3339Nano, v); err != nil || at.Before(bound) {
					continue
				}
			}
			if v := c.q.Get(l.window + ".lte"); v != "" {
				if bound, err := time.Parse(time.RFC3339Nano, v); err != nil || at.After(bound) {
					continue
				}
			}
			rows = append(rows, rw)
		}
	}
	start := 0
	if v := c.q.Get(l.cursor); v != "" {
		if l.cursor == "page" {
			start, _ = strconv.Atoi(v)
		} else if start = slices.IndexFunc(rows, func(rw row) bool { return rw["id"] == v }) + 1; start == 0 {
			fail(http.StatusBadRequest, "unknown after_id")
			return
		}
	}
	end := len(rows)
	if v := c.q.Get("limit"); v != "" {
		n, _ := strconv.Atoi(v)
		end = min(start+n, len(rows))
	}
	start = min(start, end)
	env := row{l.key: append([]row{}, rows[start:end]...)}
	maps.Copy(env, l.extra)
	if l.cursor == "after_id" {
		env["has_more"] = end < len(rows)
		if end > start {
			env["first_id"], env["last_id"] = rows[start]["id"], rows[end-1]["id"]
		}
	} else {
		env["next_page"] = nil
		if end < len(rows) {
			env["next_page"] = strconv.Itoa(end)
		}
		if !l.noHasMore {
			env["has_more"] = end < len(rows)
		}
	}
	b, _ := json.Marshal(env)
	send(reply{status: 200, body: string(b)})
}

// do changes the stand in between polls.
func (a *api) do(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f()
}

// take returns the requests received since it was last called.
func (a *api) take() []call {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.calls
	a.calls = nil
	return out
}

func paths(calls []call) string {
	var out []string
	for _, c := range calls {
		out = append(out, c.path)
	}
	return strings.Join(out, " ")
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// start runs the plugin against the stand in.  Requests are not retried unless a test
// asks for it, and the rate limit is as high as the manifest allows.
func start(t *testing.T, a *api, values map[string]any, opts ...jstest.Options) *jstest.Harness {
	t.Helper()
	vals := map[string]any{"Base-URL": a.srv.URL, "Api-Key": apiKey, "Requests-Per-Minute": 6000, "Max-Retries": 0, "Request-Interval": int(interval / time.Second)}
	maps.Copy(vals, values)
	return jstest.New(t, ".", vals, opts...)
}

// restart is a new instance of the plugin with what the old one had stored, which is what
// a runner restart looks like to a plugin.
func restart(t *testing.T, a *api, old *jstest.Harness, values map[string]any) *jstest.Harness {
	t.Helper()
	h := start(t, a, values)
	for k, v := range old.RT.State() {
		h.RT.SetState(k, v)
	}
	return h
}

// cycle polls until the plugin has nothing left to do and returns the number of polls.
func cycle(t *testing.T, h *jstest.Harness) int {
	t.Helper()
	polls, delay := h.Drain(40)
	if delay != interval {
		t.Fatalf("a finished pass asked to be polled again in %v, want %v", delay, interval)
	}
	return polls
}

// familyTags is the tag every dataset is written to, which is the layout of the native
// Claude Compliance ingester: six tags for twenty-six datasets.
var familyTags = map[string]string{
	"activities":                "claude-compliance-activities",
	"organizations":             "claude-compliance-directory",
	"organization-users":        "claude-compliance-directory",
	"organization-roles":        "claude-compliance-directory",
	"organization-role":         "claude-compliance-directory",
	"role-permissions":          "claude-compliance-directory",
	"organization-settings":     "claude-compliance-directory",
	"groups":                    "claude-compliance-directory",
	"group":                     "claude-compliance-directory",
	"group-members":             "claude-compliance-directory",
	"chats":                     "claude-compliance-conversations",
	"chat-messages":             "claude-compliance-conversations",
	"file-metadata":             "claude-compliance-conversations",
	"generated-file-metadata":   "claude-compliance-conversations",
	"projects":                  "claude-compliance-projects",
	"project":                   "claude-compliance-projects",
	"project-attachments":       "claude-compliance-projects",
	"project-collaborators":     "claude-compliance-projects",
	"project-document":          "claude-compliance-projects",
	"project-document-metadata": "claude-compliance-projects",
	"artifact-metadata":         "claude-compliance-artifacts",
	"local-sessions":            "claude-compliance-sessions",
	"local-session":             "claude-compliance-sessions",
	"local-session-messages":    "claude-compliance-sessions",
	"remote-sessions":           "claude-compliance-sessions",
	"remote-session-messages":   "claude-compliance-sessions",
}

// entriesOf returns the entries a dataset wrote.  A dataset shares its tag with the rest of
// its family, so what tells its entries apart is their _source value.
func entriesOf(rt *jstest.Runtime, dataset string) []jstest.Entry {
	return rt.EntriesWith("_source", dataset)
}

// ids returns the given member of every entry a dataset wrote, in order.  Under the
// default tags every one of them has to be in the tag of the dataset's family.
func ids(t *testing.T, h *jstest.Harness, dataset, member string) []string {
	t.Helper()
	out := []string{}
	for _, e := range entriesOf(h.RT, dataset) {
		if strings.HasPrefix(e.Tag, "claude-compliance-") && e.Tag != familyTags[dataset] {
			t.Fatalf("an entry of %s is in the tag %s, want %q", dataset, e.Tag, familyTags[dataset])
		}
		var rec row
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatalf("entry is not JSON: %v: %s", err, e.Data)
		}
		out = append(out, fmt.Sprint(rec[member]))
	}
	return out
}

func wantIDs(t *testing.T, h *jstest.Harness, dataset, member string, want ...string) {
	t.Helper()
	if got := ids(t, h, dataset, member); !slices.Equal(got, want) {
		t.Fatalf("%s wrote %v, want %v", dataset, got, want)
	}
}

// sameRecord reports whether an entry is the record the API sent, apart from the members
// the plugin adds.
func sameRecord(data string, rec row) bool {
	var got, want row
	b, _ := json.Marshal(rec)
	if json.Unmarshal([]byte(data), &got) != nil || json.Unmarshal(b, &want) != nil {
		return false
	}
	return reflect.DeepEqual(got, want)
}

// carries says whether an entry's enumerated values are exactly the ones named, given as
// name and value in turn.  Every entry names its dataset in _source; where it came from
// beyond that is in _parent and _session.
func carries(e jstest.Entry, pairs ...string) bool {
	if len(e.Values) != len(pairs)/2 {
		return false
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if e.Values[pairs[i]] != pairs[i+1] {
			return false
		}
	}
	return true
}

type checkpoint struct {
	Since   string `json:"since"`
	Hist    bool   `json:"hist"`
	Retired string `json:"retired"`
	Walk    *struct {
		Cursor, Since, Until, Started string
	} `json:"walk"`
}

func checkpointOf(t *testing.T, h *jstest.Harness, key string) (cp checkpoint) {
	t.Helper()
	if err := json.Unmarshal([]byte(h.RT.State()[key]), &cp); err != nil {
		t.Fatalf("checkpoint %q: %v (%q)", key, err, h.RT.State()[key])
	}
	return
}

// stored returns a sharded map the plugin keeps under a prefix: a dedup manifest is
// <dataset key>/m, a child work list <dataset key>/w.
func stored(t *testing.T, h *jstest.Harness, prefix string) map[string]json.RawMessage {
	t.Helper()
	out := map[string]json.RawMessage{}
	for k, v := range h.RT.State() {
		if !strings.HasPrefix(k, prefix) || k == prefix || strings.Contains(k[len(prefix):], "/") || v == "" {
			continue
		}
		var pairs [][2]json.RawMessage
		if err := json.Unmarshal([]byte(v), &pairs); err != nil {
			t.Fatalf("shard %q: %v", k, err)
		}
		for _, p := range pairs {
			var key string
			json.Unmarshal(p[0], &key)
			out[key] = p[1]
		}
	}
	return out
}

// work is an item of a child work list, see plugin.js.
type work struct {
	D  string  `json:"d"`
	Pe int     `json:"pe"`
	Rd int     `json:"rd"`
	F  int     `json:"f"`
	Ra float64 `json:"ra"`
	Lc float64 `json:"lc"`
	Ab int     `json:"ab"`
}

func workOf(t *testing.T, h *jstest.Harness, root, key string) (w work, ok bool) {
	t.Helper()
	raw, ok := stored(t, h, root+"/w")[key]
	if ok {
		if err := json.Unmarshal(raw, &w); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func activity(id string, at time.Time) row {
	return row{"id": id, "created_at": stamp(at), "type": "claude_chat_created", "actor": row{"type": "user_actor", "email_address": "someone@example.com"}}
}

func TestActivitiesPageResumeAndDedup(t *testing.T) {
	now := time.Now().UTC()
	a := newAPI(t)
	var acts []row
	for i := 1; i <= 5; i++ {
		acts = append(acts, activity(fmt.Sprintf("activity_%d", i), now.Add(-time.Duration(6-i)*time.Hour).Truncate(time.Second)))
	}
	// finer than a millisecond, and with an offset other than Z
	first := now.Add(-5 * time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	acts[0]["created_at"] = stamp(first)
	second := now.Add(-4 * time.Hour).Truncate(time.Second)
	acts[1]["created_at"] = second.In(time.FixedZone("", 2*3600)).Format(time.RFC3339)
	// and one recent enough to fall into the next window's overlap
	acts = append(acts, activity("activity_6", now.Add(-2*time.Minute)))
	a.lists["/activities"] = &list{rows: acts, key: "data", cursor: "after_id", window: "created_at"}
	conf := map[string]any{"Dataset": []string{"activities"}, "Page-Size": 2}
	h := start(t, a, conf)

	polled := time.Now()
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("first page of three asked for a delay of %v", d)
	}
	calls := a.take()
	if len(calls) != 1 || calls[0].path != "/activities" {
		t.Fatalf("requests %v", paths(calls))
	}
	c := calls[0]
	if c.h.Get("x-api-key") != apiKey || c.h.Get("anthropic-version") != "2023-06-01" || c.h.Get("Accept") != "application/json" || c.h.Get("Authorization") != "" {
		t.Fatalf("authentication headers %v", c.h)
	}
	if c.q.Get("limit") != "2" || c.q.Get("order") != "asc" || c.q.Has("after_id") || len(c.q) != 4 {
		t.Fatalf("query %v", c.q)
	}
	from, to := c.q.Get("created_at.gte"), c.q.Get("created_at.lte")
	gte, _ := time.Parse(time.RFC3339Nano, from)
	lte, _ := time.Parse(time.RFC3339Nano, to)
	if d := gte.Sub(polled.Add(-24 * time.Hour)); d < -time.Second || d > 5*time.Second {
		t.Fatalf("window starts at %v, want Lookback hours ago", gte)
	}
	if d := lte.Sub(polled.Add(-time.Minute)); d < -time.Second || d > 5*time.Second {
		t.Fatalf("window ends at %v, want a minute behind the present", lte)
	}
	ents := h.RT.Entries()
	if len(ents) != 2 || ents[0].Tag != "claude-compliance-activities" || !sameRecord(ents[0].Data, acts[0]) || !carries(ents[0], "_source", "activities") {
		t.Fatalf("entries %+v", ents)
	}
	if !ents[0].TS.Equal(first) || !ents[1].TS.Equal(second) {
		t.Fatalf("timestamps %v and %v, want %v and %v", ents[0].TS, ents[1].TS, first, second)
	}
	if cp := checkpointOf(t, h, "activities"); cp.Walk == nil || cp.Walk.Cursor != "activity_2" || cp.Since != "" {
		t.Fatalf("checkpoint after the first page %+v", cp)
	}

	// a new instance goes on from the stored cursor, inside the window the walk began with
	h = restart(t, a, h, conf)
	if polls := cycle(t, h); polls != 2 {
		t.Fatalf("%d polls for the last two pages", polls)
	}
	calls = a.take()
	if len(calls) != 2 || calls[0].q.Get("after_id") != "activity_2" || calls[1].q.Get("after_id") != "activity_4" {
		t.Fatalf("requests after the restart %+v", calls)
	}
	for _, c := range calls {
		if c.q.Get("created_at.gte") != from || c.q.Get("created_at.lte") != to {
			t.Fatalf("the window moved in the middle of a walk: %v", c.q)
		}
	}
	wantIDs(t, h, "activities", "id", "activity_3", "activity_4", "activity_5", "activity_6")
	cp := checkpointOf(t, h, "activities")
	if since, _ := time.Parse(time.RFC3339Nano, cp.Since); cp.Walk != nil || !since.Equal(lte.Add(-300*time.Second)) {
		t.Fatalf("checkpoint after the walk %+v, want since %s", cp, stamp(lte.Add(-300*time.Second)))
	}
	// only what the next window can return again is remembered
	if man := stored(t, h, "activities/m"); len(man) != 1 || man["activity_6"] == nil {
		t.Fatalf("manifest %v", man)
	}

	// The next pass starts Overlap-Seconds before the end of the last one.  What it gets
	// again is not written again, and an event that was indexed late is.
	h.RT.Reset()
	a.do(func() { a.lists["/activities"].rows = append(acts, activity("activity_7", now.Add(-90*time.Second))) })
	if polls := cycle(t, h); polls != 1 {
		t.Fatalf("%d polls", polls)
	}
	if calls = a.take(); len(calls) != 1 || calls[0].q.Get("created_at.gte") != cp.Since || calls[0].q.Has("after_id") {
		t.Fatalf("requests of the second pass %+v", calls)
	}
	wantIDs(t, h, "activities", "id", "activity_7")

	// and the same holds for an instance that has nothing in memory
	h = restart(t, a, h, conf)
	cycle(t, h)
	if n := len(h.RT.Entries()); n != 0 || len(a.take()) != 1 {
		t.Fatalf("a pass with nothing new wrote %d entries", n)
	}
}

func TestErrorsLeaveCheckpointUntouched(t *testing.T) {
	a := newAPI(t)
	a.lists["/organizations"] = &list{key: "data", cursor: "page", rows: []row{
		{"uuid": "org-1", "name": "One"}, {"uuid": "org-2", "name": "Two"}, {"uuid": "org-3", "name": "Three"},
	}}
	h := start(t, a, map[string]any{"Dataset": []string{"organizations"}, "Page-Size": 1, "Max-Retries": 3})
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	before := h.RT.State()
	if cp := checkpointOf(t, h, "organizations"); cp.Walk == nil || cp.Walk.Cursor != "1" {
		t.Fatalf("checkpoint %+v", cp)
	}
	a.take()

	for name, rp := range map[string]reply{
		"HTTP 403":      {status: 403, body: `{"type":"error","error":{"type":"permission_error","message":"` + apiKey + `"}}`},
		"HTTP 500":      {status: 500, header: map[string]string{"x-should-retry": "false", "retry-after": "1"}},
		"not JSON":      {status: 200, body: `<html>`},
		"not an object": {status: 200, body: `{"data":[{"uuid":"org-2","name":"Two"},7],"has_more":false}`},
		"no data array": {status: 200, body: `{"chat_messages":[],"has_more":false}`},
	} {
		a.do(func() { a.override = func(call) *reply { return &rp } })
		_, err := h.Poll()
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), apiKey) {
			t.Fatalf("%s: poll returned %v", name, err)
		}
		// a response that is not to be retried is asked for once
		if calls := a.take(); len(calls) != 1 || calls[0].q.Get("page") != "1" {
			t.Fatalf("%s: requests %+v", name, calls)
		}
		if !maps.Equal(before, h.RT.State()) {
			t.Fatalf("%s: state changed to %v", name, h.RT.State())
		}
		if n := len(h.RT.Entries()); n != 1 {
			t.Fatalf("%s: %d entries, a refused page was written", name, n)
		}
	}

	// a connection that drops is a failure like any other
	h = restart(t, a, h, map[string]any{"Dataset": []string{"organizations"}, "Page-Size": 1})
	a.do(func() { a.override, a.drop = nil, true })
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "transport failed") {
		t.Fatalf("dropped connection: %v", err)
	}
	if !maps.Equal(before, h.RT.State()) {
		t.Fatalf("state changed to %v", h.RT.State())
	}

	// and once the API answers again the walk goes on from where it was
	a.do(func() { a.drop = false })
	a.take()
	cycle(t, h)
	if calls := a.take(); len(calls) != 2 || calls[0].q.Get("page") != "1" || calls[1].q.Get("page") != "2" {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "organizations", "uuid", "org-2", "org-3")
}

func TestRateLimit(t *testing.T) {
	now := time.Now().UTC()
	a := newAPI(t)
	a.lists["/activities"] = &list{key: "data", cursor: "after_id", window: "created_at", rows: []row{activity("activity_1", now.Add(-time.Hour))}}
	limited := func(n int, header map[string]string) {
		a.do(func() {
			a.override = func(call) *reply {
				if n--; n < 0 {
					return nil
				}
				return &reply{status: 429, header: header, body: `{"type":"error","error":{"type":"rate_limit_error"}}`}
			}
		})
	}

	// a 429 is waited out inside the poll and the request made again
	h := start(t, a, map[string]any{"Dataset": []string{"activities"}, "Max-Retries": 2})
	limited(1, map[string]string{"Retry-After": "1"})
	began := time.Now()
	cycle(t, h)
	if took := time.Since(began); took < 900*time.Millisecond || took > 5*time.Second {
		t.Fatalf("the retry came after %v, want the second Retry-After asked for", took)
	}
	if calls := a.take(); len(calls) != 2 || len(h.RT.Entries()) != 1 {
		t.Fatalf("%d requests, %d entries", len(calls), len(h.RT.Entries()))
	}

	// a Retry-After longer than a poll interval ends the poll, with nothing stored and
	// nothing reported as an error
	h = start(t, a, map[string]any{"Dataset": []string{"activities"}, "Max-Retries": 2})
	limited(1, map[string]string{"Retry-After": "86400"})
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v, want the poll interval", d)
	}
	if len(a.take()) != 1 || len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 || len(h.RT.LogsAt("warn")) == 0 {
		t.Fatalf("state %v, entries %v, warnings %v", h.RT.State(), h.RT.Entries(), h.RT.LogsAt("warn"))
	}
	cycle(t, h)
	if len(h.RT.Entries()) != 1 || len(a.take()) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}

	// "x-should-retry: false" is not retried, and neither is anything once the retries are used up
	h = start(t, a, map[string]any{"Dataset": []string{"activities"}, "Max-Retries": 2})
	limited(1, map[string]string{"x-should-retry": "false"})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 429") || len(a.take()) != 1 {
		t.Fatalf("a response marked as not to be retried: %v", err)
	}
	h = start(t, a, map[string]any{"Dataset": []string{"activities"}, "Max-Retries": 0})
	limited(1, map[string]string{"Retry-After": "0"})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 429") || len(a.take()) != 1 || len(h.RT.State()) != 0 {
		t.Fatalf("retries used up: %v, state %v", err, h.RT.State())
	}
}

func TestInventoryIsDedupedByContent(t *testing.T) {
	old := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	a := newAPI(t)
	users := []row{
		{"id": "user_1", "email": "a@example.com", "role": "member", "created_at": stamp(old)},
		{"id": "user_2", "email": "b@example.com", "role": "member", "created_at": stamp(old)},
		{"id": "user_3", "email": "c@example.com", "role": "admin", "created_at": stamp(old)},
	}
	a.lists["/organizations/org 1/users"] = &list{rows: users, key: "data", cursor: "page"}
	h := start(t, a, map[string]any{"Dataset": []string{"organization-users"}, "Parameter": []string{"organization_id:org 1"}, "Page-Size": 2})

	began := time.Now().Add(-time.Second)
	if polls := cycle(t, h); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	calls := a.take()
	if len(calls) != 2 || calls[0].q.Encode() != "limit=2" || calls[1].q.Encode() != "limit=2&page=2" {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "organization-users", "id", "user_1", "user_2", "user_3")
	for i, e := range h.RT.Entries() {
		// a user has no change time, and the time it was created is not when this was seen
		if e.TS.Before(began) || !sameRecord(e.Data, users[i]) || !carries(e, "_source", "organization-users") {
			t.Fatalf("entry %d: %+v", i, e)
		}
	}

	// the whole inventory is listed again on every pass and nothing of it written again
	h.RT.Reset()
	cycle(t, h)
	if n := len(h.RT.Entries()); n != 0 || len(a.take()) != 2 {
		t.Fatalf("an unchanged inventory wrote %d entries", n)
	}
	// until a record changes, which its ID alone would not show
	a.do(func() { users[1]["role"] = "owner" })
	cycle(t, h)
	wantIDs(t, h, "organization-users", "id", "user_2")
	if !strings.Contains(h.RT.Entries()[0].Data, `"role":"owner"`) {
		t.Fatalf("entry %s", h.RT.Entries()[0].Data)
	}
	// and a restarted instance knows as much
	h = restart(t, a, h, map[string]any{"Dataset": []string{"organization-users"}, "Parameter": []string{"organization_id:org 1"}, "Page-Size": 2})
	cycle(t, h)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("a restart wrote %d entries again", n)
	}
}

func TestChatsDiscoverMessages(t *testing.T) {
	now := time.Now().UTC()
	a := newAPI(t)
	chat := func(id string, updated time.Time) row {
		return row{"id": id, "name": "chat " + id, "created_at": stamp(now.Add(-5 * time.Hour)), "updated_at": stamp(updated), "deleted_at": nil}
	}
	msg := func(id string, at time.Time) row {
		return row{"id": id, "created_at": stamp(at), "role": "user", "content": []row{{"type": "text", "text": "hello " + id}}}
	}
	chats := []row{chat("chat_1", now.Add(-2*time.Minute)), chat("chat_2", now.Add(-2*time.Minute))}
	a.lists["/apps/chats"] = &list{rows: chats, key: "data", cursor: "after_id", window: "updated_at"}
	m1 := &list{key: "chat_messages", cursor: "after_id", window: "created_at", extra: row{"id": "chat_1", "name": "chat chat_1"},
		rows: []row{msg("msg_1", now.Add(-3*time.Hour)), msg("msg_2", now.Add(-3*time.Minute))}}
	m2 := &list{key: "chat_messages", cursor: "after_id", window: "created_at", rows: []row{msg("msg_9", now.Add(-4*time.Hour))}}
	a.lists["/apps/chats/chat_1/messages"], a.lists["/apps/chats/chat_2/messages"] = m1, m2
	h := start(t, a, map[string]any{"Dataset": []string{"chats", "chat-messages"}})

	// the chats, and for each of them its whole history
	if polls := cycle(t, h); polls != 1 {
		t.Fatalf("%d polls", polls)
	}
	calls := a.take()
	if paths(calls) != "/apps/chats /apps/chats/chat_1/messages /apps/chats/chat_2/messages" {
		t.Fatalf("requests %s", paths(calls))
	}
	if q := calls[0].q; q.Get("order_by") != "updated_at" || !q.Has("updated_at.gte") || !q.Has("updated_at.lte") || q.Get("limit") != "100" || q.Has("order") {
		t.Fatalf("chats query %v", q)
	}
	if q := calls[1].q; q.Encode() != "limit=100&order=asc" {
		t.Fatalf("the first read of a chat's messages is not its whole history: %v", q)
	}
	wantIDs(t, h, "chats", "id", "chat_1", "chat_2")
	wantIDs(t, h, "chat-messages", "id", "msg_1", "msg_2", "msg_9")
	msgs := entriesOf(h.RT, "chat-messages")
	if !sameRecord(msgs[0].Data, m1.rows[0]) || !carries(msgs[0], "_source", "chat-messages", "_parent", "chat_id:chat_1") || !carries(msgs[2], "_source", "chat-messages", "_parent", "chat_id:chat_2") {
		t.Fatalf("message entries %+v", msgs)
	}
	if !msgs[0].TS.Equal(now.Add(-3 * time.Hour)) {
		t.Fatalf("message timestamp %v", msgs[0].TS)
	}
	for _, e := range entriesOf(h.RT, "chats") {
		if !carries(e, "_source", "chats") {
			t.Fatalf("a chat is nobody's child: %v", e.Values)
		}
	}
	cp := checkpointOf(t, h, "chat-messages/chat_1")
	if !cp.Hist || cp.Since == "" || cp.Walk != nil {
		t.Fatalf("checkpoint of a chat's messages %+v", cp)
	}

	// nothing changed: the chats are listed again inside the overlap, and that is all
	h.RT.Reset()
	cycle(t, h)
	if calls = a.take(); paths(calls) != "/apps/chats" || len(h.RT.Entries()) != 0 {
		t.Fatalf("requests %s, %d entries", paths(calls), len(h.RT.Entries()))
	}

	// a chat that got a message is returned again, and its messages are read from where
	// the history ended, by creation time
	a.do(func() {
		chats[0]["updated_at"] = stamp(now.Add(-90 * time.Second))
		m1.rows = append(m1.rows, msg("msg_3", now.Add(-90*time.Second)))
	})
	cycle(t, h)
	calls = a.take()
	if paths(calls) != "/apps/chats /apps/chats/chat_1/messages" || calls[1].q.Get("created_at.gte") != cp.Since || !calls[1].q.Has("created_at.lte") {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "chats", "id", "chat_1")
	wantIDs(t, h, "chat-messages", "id", "msg_3") // msg_2 was in the window again

	// a deleted chat has its messages read one last time and is then left alone
	h.RT.Reset()
	a.do(func() {
		chats[1]["updated_at"], chats[1]["deleted_at"] = stamp(now.Add(-80*time.Second)), stamp(now.Add(-80*time.Second))
	})
	cycle(t, h)
	if calls = a.take(); paths(calls) != "/apps/chats /apps/chats/chat_2/messages" {
		t.Fatalf("requests %s", paths(calls))
	}
	wantIDs(t, h, "chats", "id", "chat_2")
	if _, ok := workOf(t, h, "chats", "chat-messages/chat_2"); ok || checkpointOf(t, h, "chat-messages/chat_2").Retired == "" {
		t.Fatalf("a deleted chat's messages were not retired: %v", h.RT.State())
	}
	if w, ok := workOf(t, h, "chats", "chat-messages/chat_1"); !ok || w.Pe != 0 || w.Lc == 0 {
		t.Fatalf("work for the other chat %+v", w)
	}
	h.RT.Reset()
	h = restart(t, a, h, map[string]any{"Dataset": []string{"chats", "chat-messages"}})
	cycle(t, h)
	if calls = a.take(); paths(calls) != "/apps/chats" || len(h.RT.Entries()) != 0 {
		t.Fatalf("a chat that is still deleted: requests %s, %d entries", paths(calls), len(h.RT.Entries()))
	}
	// and when it is restored it is a chat like any other
	a.do(func() {
		chats[1]["updated_at"], chats[1]["deleted_at"] = stamp(now.Add(-70*time.Second)), nil
		m2.rows = append(m2.rows, msg("msg_10", now.Add(-70*time.Second)))
	})
	cycle(t, h)
	if calls = a.take(); paths(calls) != "/apps/chats /apps/chats/chat_2/messages" || !calls[1].q.Has("created_at.gte") {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "chat-messages", "id", "msg_10")
}

func TestChildFailuresDoNotStopTheRest(t *testing.T) {
	a := newAPI(t)
	groups := []row{
		{"id": "group_1", "name": "one", "updated_at": "2026-02-03T04:05:06Z"},
		{"id": "group_2", "name": "two", "updated_at": "2026-02-03T04:05:06Z"},
		{"id": "group_3", "name": "three", "updated_at": "yesterday"},
		{"id": "bad/id", "name": "four"},
		{"name": "five, which has no ID"},
	}
	a.lists["/groups"] = &list{rows: groups, key: "data", cursor: "page"}
	a.lists["/groups/group_1/members"] = &list{key: "data", cursor: "page", rows: []row{
		{"user_id": "user_1", "updated_at": "2026-02-03T04:05:06Z"}, {"user_id": "user_2", "updated_at": "2026-02-03T04:05:06Z"},
	}}
	a.override = func(c call) *reply {
		if c.path == "/groups/group_2/members" {
			return &reply{status: 500, header: map[string]string{"x-should-retry": "false"}}
		}
		return nil // group_3 has no members endpoint: a 404
	}
	h := start(t, a, map[string]any{"Dataset": []string{"groups", "group-members"}})

	began := time.Now()
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "pending") || !strings.Contains(err.Error(), "HTTP 500 for group-members") {
		t.Fatalf("a failing child was not reported: %v", err)
	}
	if got := paths(a.take()); got != "/groups /groups/group_1/members /groups/group_2/members /groups/group_3/members" {
		t.Fatalf("requests %s", got)
	}
	// every group is ingested, also the ones whose members cannot be asked for
	if n := len(entriesOf(h.RT, "groups")); n != 5 {
		t.Fatalf("%d groups", n)
	}
	gs := entriesOf(h.RT, "groups")
	if !gs[0].TS.Equal(time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)) || gs[2].TS.Before(began.Add(-time.Second)) {
		t.Fatalf("group timestamps %v and %v", gs[0].TS, gs[2].TS)
	}
	wantIDs(t, h, "group-members", "user_id", "user_1", "user_2")
	for _, e := range entriesOf(h.RT, "group-members") {
		if !carries(e, "_source", "group-members", "_parent", "group_id:group_1") {
			t.Fatalf("member entry %v", e.Values)
		}
	}
	if n := len(h.RT.LogsAt("warn")); n != 3 { // the two unusable IDs and the 404
		t.Fatalf("%d warnings: %+v", n, h.RT.LogsAt("warn"))
	}
	ok1, _ := workOf(t, h, "groups", "group-members/group_1")
	failed, _ := workOf(t, h, "groups", "group-members/group_2")
	gone, _ := workOf(t, h, "groups", "group-members/group_3")
	if ok1.Pe != 0 || ok1.Lc == 0 || gone.Pe != 0 || gone.F != 0 {
		t.Fatalf("work: done %+v, not found %+v", ok1, gone)
	}
	if wait := time.UnixMilli(int64(failed.Ra)).Sub(began); failed.Pe != 1 || failed.F != 1 || wait < 55*time.Second || wait > 65*time.Second {
		t.Fatalf("failed work %+v, to be retried in %v", failed, wait)
	}
	if len(stored(t, h, "groups/w")) != 3 {
		t.Fatalf("work list %v", stored(t, h, "groups/w"))
	}

	// the host polls again after an error: what is done is not done again, and the child
	// that failed is left alone until its wait is over
	h.RT.Reset()
	if d := h.MustPoll(); d != interval || len(a.take()) != 0 || len(h.RT.Entries()) != 0 {
		t.Fatalf("delay %v, entries %+v", d, h.RT.Entries())
	}
}

func TestAbsentParentRetiresItsChildren(t *testing.T) {
	a := newAPI(t)
	g1, g2 := row{"id": "group_1", "name": "one"}, row{"id": "group_2", "name": "two"}
	a.lists["/groups"] = &list{rows: []row{g1, g2}, key: "data", cursor: "page"}
	a.lists["/groups/group_1/members"] = &list{key: "data", cursor: "page", rows: []row{{"user_id": "user_1"}}}
	a.lists["/groups/group_2/members"] = &list{key: "data", cursor: "page", rows: []row{{"user_id": "user_2"}}}
	h := start(t, a, map[string]any{"Dataset": []string{"groups", "group-members"}})
	cycle(t, h)
	wantIDs(t, h, "group-members", "user_id", "user_1", "user_2")
	if len(stored(t, h, "group-members/group_2/m")) != 1 {
		t.Fatalf("state %v", h.RT.State())
	}

	// the listing does not say that a group was deleted, it is just not in it any more
	a.do(func() { a.lists["/groups"].rows = []row{g1} })
	for i := 1; i <= 2; i++ {
		cycle(t, h)
		if w, ok := workOf(t, h, "groups", "group-members/group_2"); !ok || w.Ab != i {
			t.Fatalf("after %d listings without it: %+v %v", i, w, ok)
		}
	}
	// seen again, it starts from nothing
	a.do(func() { a.lists["/groups"].rows = []row{g1, g2} })
	cycle(t, h)
	if w, _ := workOf(t, h, "groups", "group-members/group_2"); w.Ab != 0 {
		t.Fatalf("work %+v", w)
	}
	a.do(func() { a.lists["/groups"].rows = []row{g1} })
	for range 3 {
		cycle(t, h)
	}
	if _, ok := workOf(t, h, "groups", "group-members/group_2"); ok || len(stored(t, h, "group-members/group_2/m")) != 0 {
		t.Fatalf("a group missing from three listings in a row still has state: %v", h.RT.State())
	}
	if _, ok := workOf(t, h, "groups", "group-members/group_1"); !ok {
		t.Fatal("the group that is still there lost its work")
	}
	// a group that comes back is discovered like a new one
	h.RT.Reset()
	a.take()
	a.do(func() { a.lists["/groups"].rows = []row{g1, g2} })
	cycle(t, h)
	if got := paths(a.take()); got != "/groups /groups/group_2/members" {
		t.Fatalf("requests %s", got)
	}
	wantIDs(t, h, "group-members", "user_id", "user_2")
}

func TestGrandchildrenAndRefresh(t *testing.T) {
	a := newAPI(t)
	a.lists["/organizations"] = &list{key: "data", cursor: "page", rows: []row{{"uuid": "org_1", "name": "One"}}}
	a.lists["/organizations/org_1/roles"] = &list{key: "data", cursor: "page", rows: []row{{"id": "role_1", "name": "auditor", "updated_at": "2026-02-03T04:05:06Z"}}}
	perms := []row{
		{"resource_type": "project", "resource_id": "project_1", "action": "read", "granted": true},
		{"resource_type": "project", "resource_id": "project_1", "action": "write", "granted": true},
	}
	a.lists["/organizations/org_1/roles/role_1/permissions"] = &list{key: "data", cursor: "page", rows: perms}
	conf := map[string]any{"Dataset": []string{"organizations", "organization-roles", "role-permissions"}}
	h := start(t, a, conf)

	// a child's own records name the next level down
	if polls := cycle(t, h); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	all := "/organizations /organizations/org_1/roles /organizations/org_1/roles/role_1/permissions"
	if got := paths(a.take()); got != all {
		t.Fatalf("requests %s", got)
	}
	wantIDs(t, h, "organizations", "uuid", "org_1")
	wantIDs(t, h, "organization-roles", "id", "role_1")
	wantIDs(t, h, "role-permissions", "action", "read", "write")
	if e := entriesOf(h.RT, "organization-roles")[0]; !carries(e, "_source", "organization-roles", "_parent", "organization_id:org_1") {
		t.Fatalf("role entry %v", e.Values)
	}
	if e := entriesOf(h.RT, "role-permissions")[0]; !carries(e, "_source", "role-permissions", "_parent", "organization_id:org_1,role_id:role_1") || !sameRecord(e.Data, perms[0]) {
		t.Fatalf("permission entry %s %v", e.Data, e.Values)
	}
	if wl := stored(t, h, "organizations/w"); len(wl) != 2 || wl["organization-roles/org_1"] == nil || wl["role-permissions/org_1/role_1"] == nil {
		t.Fatalf("work list %v", wl)
	}

	// nothing changed, and nothing below an unchanged parent is asked for again so soon
	h.RT.Reset()
	cycle(t, h)
	if got := paths(a.take()); got != "/organizations" || len(h.RT.Entries()) != 0 {
		t.Fatalf("requests %s, %d entries", got, len(h.RT.Entries()))
	}

	// An hour later it is, because members and permissions change without their parent
	// changing.  A permission has no ID: it is known by what it is a permission for, and
	// one that changed is written again.
	a.do(func() { perms[1]["granted"] = false })
	h = restart(t, a, h, conf)
	for k, v := range h.RT.State() {
		if !strings.HasPrefix(k, "organizations/w") || k == "organizations/w" {
			continue
		}
		var items [][2]any
		if err := json.Unmarshal([]byte(v), &items); err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			it[1].(map[string]any)["lc"] = time.Now().Add(-2 * time.Hour).UnixMilli()
		}
		b, _ := json.Marshal(items)
		h.RT.SetState(k, string(b))
	}
	cycle(t, h)
	if got := paths(a.take()); got != all {
		t.Fatalf("requests an hour later %s", got)
	}
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "claude-compliance-directory" || ents[0].Values["_source"] != "role-permissions" || !strings.Contains(ents[0].Data, `"action":"write","granted":false`) {
		t.Fatalf("entries %+v", ents)
	}

	// an ID from the configuration is not something that was discovered: it is used in
	// the path and left out of _parent
	h = start(t, a, map[string]any{"Dataset": []string{"organization-roles", "role-permissions"}, "Parameter": []string{"organization_id:org_1"}})
	a.take()
	cycle(t, h)
	if got := paths(a.take()); got != "/organizations/org_1/roles /organizations/org_1/roles/role_1/permissions" {
		t.Fatalf("requests %s", got)
	}
	if e := entriesOf(h.RT, "organization-roles")[0]; !carries(e, "_source", "organization-roles") {
		t.Fatalf("role entry %v", e.Values)
	}
	if e := entriesOf(h.RT, "role-permissions")[0]; !carries(e, "_source", "role-permissions", "_parent", "role_id:role_1") {
		t.Fatalf("permission entry %v", e.Values)
	}
}

func TestFailedWriteDoesNotAdvance(t *testing.T) {
	a := newAPI(t)
	a.lists["/groups"] = &list{key: "data", cursor: "page", rows: []row{{"id": "group_1"}, {"id": "group_2"}}}
	a.lists["/groups/group_1/members"] = &list{key: "data", cursor: "page", rows: []row{{"user_id": "user_1"}}}
	a.lists["/groups/group_2/members"] = &list{key: "data", cursor: "page", rows: []row{{"user_id": "user_2"}}}
	h := start(t, a, map[string]any{"Dataset": []string{"groups", "group-members"}, "Max-Children": 1})

	// the indexer does not take the first entry: nothing that follows it happens, not the
	// work list, not the manifest, not the checkpoint
	h.RT.FailWrites = 1
	if _, err := h.Poll(); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
		t.Fatalf("a failed write left state %v and entries %+v", h.RT.State(), h.RT.Entries())
	}
	// the same in the middle of the children: the one whose entry was refused stays queued
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v with a child still to read", d)
	}
	wantIDs(t, h, "groups", "id", "group_1", "group_2")
	wantIDs(t, h, "group-members", "user_id", "user_1")
	h.RT.FailWrites = 1
	if _, err := h.Poll(); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if w, ok := workOf(t, h, "groups", "group-members/group_2"); !ok || w.Pe != 1 || h.RT.State()["group-members/group_2"] != "" {
		t.Fatalf("work for the child whose write failed %+v, state %v", w, h.RT.State())
	}
	cycle(t, h)
	wantIDs(t, h, "groups", "id", "group_1", "group_2")
	wantIDs(t, h, "group-members", "user_id", "user_1", "user_2")
}

// A session envelope too large to be an entry value is left off and its messages are
// kept.  The limit is in bytes: one that is within it in characters and over it encoded
// is caught by the plugin too, and not left to the host to drop.
func TestOversizedSessionContextIsLeftOff(t *testing.T) {
	now := time.Now().UTC()
	for name, note := range map[string]string{
		"too many characters":                strings.Repeat("n", 70000),
		"within the limit until it is UTF-8": strings.Repeat("é", 40000),
	} {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t)
			a.lists["/apps/sessions/local"] = &list{rows: []row{{"id": "local_1", "updated_at": stamp(now.Add(-time.Hour)), "status": "idle"}}, key: "data", cursor: "page", noHasMore: true, window: "updated_at", noUpper: true}
			a.lists["/apps/sessions/local/local_1/messages"] = &list{key: "data", cursor: "page", noHasMore: true, extra: row{"session": row{"id": "local_1", "note": note}}, rows: []row{
				{"id": "lm_1", "created_at": stamp(now.Add(-2 * time.Hour)), "content": "one"}, {"id": "lm_2", "created_at": stamp(now.Add(-time.Hour)), "content": "two"},
			}}
			h := start(t, a, map[string]any{"Dataset": []string{"local-sessions", "local-session-messages"}})
			cycle(t, h)
			wantIDs(t, h, "local-session-messages", "id", "lm_1", "lm_2")
			for _, e := range entriesOf(h.RT, "local-session-messages") {
				if !carries(e, "_source", "local-session-messages", "_parent", "session_id:local_1") {
					t.Fatalf("message carries %d values", len(e.Values))
				}
			}
			if warns := h.RT.LogsAt("warn"); len(warns) != 1 || !strings.Contains(warns[0].Msg, "without _session") {
				t.Fatalf("warnings %+v", warns)
			}
			if errs := h.RT.LogsAt("error"); len(errs) != 0 {
				t.Fatalf("the host had to drop a value the plugin should have left off: %+v", errs)
			}
			for _, l := range h.RT.Logs() {
				for _, v := range l.Fields {
					if strings.Contains(v, note[:8]) {
						t.Fatal("the session context was written to the log")
					}
				}
			}
		})
	}
}

func TestSessions(t *testing.T) {
	now := time.Now().UTC()
	a := newAPI(t)
	local := row{"id": "local_1", "updated_at": stamp(now.Add(-time.Hour)), "status": "idle"}
	a.lists["/apps/sessions/local"] = &list{rows: []row{local}, key: "data", cursor: "page", noHasMore: true, window: "updated_at", noUpper: true}
	session := row{"id": "local_1", "user": row{"email_address": "someone@example.com"}}
	a.lists["/apps/sessions/local/local_1/messages"] = &list{key: "data", cursor: "page", noHasMore: true, extra: row{"session": session}, rows: []row{
		{"id": "lm_1", "created_at": stamp(now.Add(-2 * time.Hour)), "content": "one"}, {"id": "lm_2", "created_at": stamp(now.Add(-time.Hour)), "content": "two"},
	}}
	a.lists["/apps/sessions/remote"] = &list{key: "data", cursor: "page", noHasMore: true, rows: []row{
		{"id": "remote_1", "status": "active", "updated_at": stamp(now.Add(-time.Hour))},
		{"id": "remote_2", "status": "pending", "updated_at": stamp(now.Add(-time.Hour))},
	}}
	remote := &list{key: "data", cursor: "page", noHasMore: true, extra: row{"session": "not an object"}, rows: []row{{"id": "rm_1", "created_at": stamp(now.Add(-time.Hour))}}}
	a.lists["/apps/sessions/remote/remote_1/messages"] = remote
	conf := map[string]any{"Dataset": []string{"local-sessions", "local-session-messages", "remote-sessions", "remote-session-messages"}, "Page-Size": 1}
	h := start(t, a, conf)

	if polls := cycle(t, h); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	calls := a.take()
	// a session that has not started has no transcript to ask for
	if got := paths(calls); strings.Contains(got, "remote_2") || strings.Count(got, "/apps/sessions/local/local_1/messages") != 2 ||
		strings.Count(got, "/apps/sessions/remote/remote_1/messages") != 1 || len(calls) != 6 {
		t.Fatalf("requests %s", got)
	}
	for _, c := range calls {
		// with its messages followed, the local sessions are listed in full
		if c.path == "/apps/sessions/local" && c.q.Encode() != "limit=1" {
			t.Fatalf("local sessions query %v", c.q)
		}
		if strings.HasSuffix(c.path, "/messages") && (c.q.Get("order") != "asc" || c.q.Has("created_at.gte")) {
			t.Fatalf("messages query %v", c.q)
		}
	}
	wantIDs(t, h, "local-sessions", "id", "local_1")
	wantIDs(t, h, "remote-sessions", "id", "remote_1", "remote_2")
	wantIDs(t, h, "local-session-messages", "id", "lm_1", "lm_2")
	wantIDs(t, h, "remote-session-messages", "id", "rm_1")
	lm := entriesOf(h.RT, "local-session-messages")[0]
	if !carries(lm, "_source", "local-session-messages", "_parent", "session_id:local_1", "_session", `{"id":"local_1","user":{"email_address":"someone@example.com"}}`) {
		t.Fatalf("message entry %v", lm.Values)
	}
	if strings.Contains(lm.Data, "_session") || strings.Contains(lm.Data, "_parent") || strings.Contains(lm.Data, "someone@example.com") {
		t.Fatalf("the message is not the record the API returned: %s", lm.Data)
	}
	// a session envelope that is not an object does not hold the messages back
	rm := entriesOf(h.RT, "remote-session-messages")[0]
	if !carries(rm, "_source", "remote-session-messages", "_parent", "session_id:remote_1") || len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("message entry %v, warnings %+v", rm.Values, h.RT.LogsAt("warn"))
	}

	// An active remote session is read again on every pass, from the start, and only what
	// is new is written.  A local session is read again when it changes and not before.
	h.RT.Reset()
	a.do(func() { remote.rows = append(remote.rows, row{"id": "rm_2", "created_at": stamp(now)}) })
	cycle(t, h)
	if got := paths(a.take()); strings.Contains(got, "local_1/messages") || strings.Count(got, "remote_1/messages") != 2 {
		t.Fatalf("requests %s", got)
	}
	if n := len(h.RT.Entries()); n != 1 {
		t.Fatalf("%d entries", n)
	}
	wantIDs(t, h, "remote-session-messages", "id", "rm_2")

	// without its messages, the local sessions are read by change time, lower bound only
	h = start(t, a, map[string]any{"Dataset": []string{"local-sessions"}})
	cycle(t, h)
	if calls = a.take(); len(calls) != 1 || !calls[0].q.Has("updated_at.gte") || calls[0].q.Has("updated_at.lte") || len(calls[0].q) != 2 {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "local-sessions", "id", "local_1")
}

func TestSingleObjects(t *testing.T) {
	a := newAPI(t)
	project := row{"id": "project_1", "name": "plans", "updated_at": "2026-09-07T23:00:00Z"}
	// a record may have members that look like an error without being one
	settings := row{"organization_id": "org_1", "type": "settings", "error": "none", "counter": json.RawMessage("12345678901234567890")}
	a.objects["/apps/projects/project_1"], a.objects["/organizations/org_1/settings"] = project, settings
	conf := map[string]any{"Dataset": []string{"project", "organization-settings"}, "Parameter": []string{"project_id:project_1", "organization_id:org_1"}, "Tag-Prefix": "claude"}
	h := start(t, a, conf)
	began := time.Now().Add(-time.Second)
	if polls := cycle(t, h); polls != 1 {
		t.Fatalf("%d polls", polls)
	}
	if calls := a.take(); len(calls) != 2 || len(calls[0].q)+len(calls[1].q) != 0 {
		t.Fatalf("requests %+v", calls)
	}
	// the operator's prefix goes in front of the family: projects, directory
	p, s := h.RT.EntriesFor("claude-projects"), h.RT.EntriesFor("claude-directory")
	if len(p) != 1 || len(s) != 1 || len(h.RT.Entries()) != 2 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	if !sameRecord(p[0].Data, project) || !p[0].TS.Equal(time.Date(2026, 9, 7, 23, 0, 0, 0, time.UTC)) {
		t.Fatalf("project entry %+v", p[0])
	}
	// a number too large for JavaScript comes through digit for digit
	if !strings.Contains(s[0].Data, `"counter":12345678901234567890`) || s[0].TS.Before(began) {
		t.Fatalf("settings entry %+v", s[0])
	}

	h.RT.Reset()
	cycle(t, h)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("unchanged objects wrote %d entries", n)
	}
	a.do(func() { project["name"] = "other plans" })
	cycle(t, h)
	if ents := h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "other plans") {
		t.Fatalf("entries %+v", ents)
	}

	// an error in a 200 is not a record
	h.RT.Reset()
	before := h.RT.State()["project/project_1"]
	a.do(func() {
		a.objects["/apps/projects/project_1"] = row{"type": "error", "error": row{"type": "not_found_error", "message": "gone"}}
	})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "application error for project") {
		t.Fatalf("poll returned %v", err)
	}
	if len(h.RT.Entries()) != 0 || before == "" || before != h.RT.State()["project/project_1"] {
		t.Fatalf("an error envelope was ingested: %+v", h.RT.Entries())
	}
}

func TestStoredWalkIsStartedAgain(t *testing.T) {
	a := newAPI(t)
	a.lists["/organizations"] = &list{key: "data", cursor: "page", rows: []row{{"uuid": "org-1"}, {"uuid": "org-2"}, {"uuid": "org-3"}}}
	conf := map[string]any{"Dataset": []string{"organizations"}, "Page-Size": 1}
	h := start(t, a, conf)
	h.MustPoll()
	a.take()

	// the API no longer takes the stored cursor: the walk begins again, once, and what
	// it wrote before is not written again
	refuse := 1
	a.do(func() {
		a.override = func(c call) *reply {
			if c.q.Has("page") && refuse > 0 {
				refuse--
				return &reply{status: 400, body: `{"type":"error","error":{"type":"invalid_request_error"}}`}
			}
			return nil
		}
	})
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	if calls := a.take(); len(calls) != 2 || calls[0].q.Get("page") != "1" || calls[1].q.Has("page") {
		t.Fatalf("requests %+v", calls)
	}
	if len(h.RT.Entries()) != 1 || len(h.RT.LogsAt("warn")) != 1 || checkpointOf(t, h, "organizations").Walk.Cursor != "1" {
		t.Fatalf("entries %+v, warnings %+v", h.RT.Entries(), h.RT.LogsAt("warn"))
	}
	// a 400 for a first page is not a stale cursor, it is an error
	a.do(func() { a.override = func(call) *reply { return &reply{status: 400} } })
	fresh := start(t, a, conf)
	if _, err := fresh.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 400") || len(a.take()) != 1 {
		t.Fatalf("poll returned %v", err)
	}
	a.do(func() { a.override = nil })

	// a walk that has been going for longer than a cursor lives begins again too
	var cp map[string]any
	json.Unmarshal([]byte(h.RT.State()["organizations"]), &cp)
	cp["walk"].(map[string]any)["started"] = stamp(time.Now().Add(-24 * time.Hour))
	b, _ := json.Marshal(cp)
	h = restart(t, a, h, conf)
	h.RT.SetState("organizations", string(b))
	cycle(t, h)
	calls := a.take()
	if len(calls) != 3 || calls[0].q.Has("page") || calls[2].q.Get("page") != "2" {
		t.Fatalf("requests %+v", calls)
	}
	wantIDs(t, h, "organizations", "uuid", "org-2", "org-3")
}

func TestPaginationContract(t *testing.T) {
	at := stamp(time.Now().Add(-time.Hour))
	for _, tc := range []struct {
		name    string
		dataset string
		path    string
		bodies  []string
		pages   []string // the cursor each request carried
		entries int
		err     string
	}{
		{name: "an after_id endpoint without has_more is complete", dataset: "activities", path: "/activities",
			bodies: []string{`{"data":[{"id":"a","created_at":"` + at + `"}],"last_id":"a"}`}, pages: []string{""}, entries: 1},
		{name: "a page endpoint stops when has_more is false", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":false,"next_page":"stale"}`}, pages: []string{""}, entries: 1},
		{name: "without has_more a page endpoint goes on until next_page is null, through an empty page", dataset: "remote-sessions", path: "/apps/sessions/remote",
			bodies: []string{`{"data":[],"next_page":"opaque token"}`, `{"data":[{"id":"r"}],"next_page":null}`}, pages: []string{"", "opaque token"}, entries: 1},
		{name: "a numeric token is sent back digit for digit", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":true,"next_page":12345678901234567890}`, `{"data":[],"has_more":false}`}, pages: []string{"", "12345678901234567890"}, entries: 1},
		{name: "more without a token", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":true}`}, pages: []string{""}, err: "no token"},
		{name: "has_more of the wrong type", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":"yes"}`}, pages: []string{""}, err: "invalid has_more"},
		{name: "a token of the wrong type", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":true,"next_page":{"n":1}}`}, pages: []string{""}, err: "invalid pagination token"},
		{name: "the same cursor again", dataset: "groups", path: "/groups",
			bodies: []string{`{"data":[{"id":"g"}],"has_more":true,"next_page":"same"}`}, pages: []string{"", "same"}, entries: 1, err: "repeated cursor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAPI(t)
			a.raw[tc.path] = tc.bodies
			h := start(t, a, map[string]any{"Dataset": []string{tc.dataset}})
			var err error
			for range 10 {
				cont, e := h.Poll()
				if err = e; e != nil || cont.Delay != 0 {
					break
				}
			}
			if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("poll returned %v, want %q", err, tc.err)
			}
			var pages []string
			for _, c := range a.take() {
				pages = append(pages, c.q.Get("page")+c.q.Get("after_id"))
			}
			if !slices.Equal(pages, tc.pages) || len(h.RT.Entries()) != tc.entries {
				t.Fatalf("cursors %q, %d entries", pages, len(h.RT.Entries()))
			}
			if tc.err != "" && tc.entries == 0 && len(h.RT.State()) != 0 {
				t.Fatalf("a refused page left state behind: %v", h.RT.State())
			}
		})
	}

	// messages are not in the member the other endpoints use
	a := newAPI(t)
	a.raw["/apps/chats/chat_1/messages"] = []string{`{"data":[{"id":"wrong"}],"has_more":false}`}
	h := start(t, a, map[string]any{"Dataset": []string{"chat-messages"}, "Parameter": []string{"chat_id:chat_1"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "no chat_messages array") || len(h.RT.State()) != 0 {
		t.Fatalf("poll returned %v", err)
	}
	// and a chat named in the configuration is read by time from the start, with nothing added to its records
	a.do(func() {
		a.raw["/apps/chats/chat_1/messages"] = []string{`{"id":"chat_1","chat_messages":[{"id":"m","created_at":"` + at + `"}],"has_more":false}`}
	})
	a.take()
	cycle(t, h)
	if calls := a.take(); len(calls) != 1 || !calls[0].q.Has("created_at.gte") || !calls[0].q.Has("created_at.lte") {
		t.Fatalf("requests %+v", calls)
	}
	if ents := entriesOf(h.RT, "chat-messages"); len(ents) != 1 || ents[0].Data != `{"id":"m","created_at":"`+at+`"}` {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
}

func TestFullWorkListPutsThePageOff(t *testing.T) {
	a := newAPI(t)
	var groups []row
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("group_%d", i)
		groups = append(groups, row{"id": id})
		a.lists["/groups/"+id+"/members"] = &list{key: "data", cursor: "page", rows: []row{{"user_id": "user_of_" + id}}}
	}
	a.lists["/groups"] = &list{rows: groups, key: "data", cursor: "page"}
	h := start(t, a, map[string]any{"Dataset": []string{"groups", "group-members"}, "Max-Children": 2, "Max-Pending": 2})

	// The work list has room for two of the four groups.  The page is put off, not
	// written in part: the two that fit are read, and make room for the other two.
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	if n := len(entriesOf(h.RT, "groups")); n != 0 {
		t.Fatalf("%d groups written from a page that was put off", n)
	}
	wantIDs(t, h, "group-members", "user_id", "user_of_group_1", "user_of_group_2")
	if _, ok := h.RT.State()["groups"]; ok {
		t.Fatalf("a page that was put off left a checkpoint: %v", h.RT.State())
	}
	cycle(t, h)
	wantIDs(t, h, "groups", "id", "group_1", "group_2", "group_3", "group_4")
	wantIDs(t, h, "group-members", "user_id", "user_of_group_1", "user_of_group_2", "user_of_group_3", "user_of_group_4")
	wl := stored(t, h, "groups/w")
	if len(wl) != 2 || wl["group-members/group_3"] == nil || wl["group-members/group_4"] == nil {
		t.Fatalf("work list %v", wl)
	}
	// what was given up to make room had its state cleared with it
	if len(stored(t, h, "group-members/group_1/m")) != 0 || len(stored(t, h, "group-members/group_3/m")) != 1 {
		t.Fatalf("state %v", h.RT.State())
	}
}

func TestLargeManifestIsSharded(t *testing.T) {
	a := newAPI(t)
	const n = 2100
	l := &list{key: "data", cursor: "page", noHasMore: true}
	for i := range n {
		l.rows = append(l.rows, row{"id": fmt.Sprintf("message_%04d", i)})
	}
	a.lists["/apps/sessions/remote/remote_1/messages"] = l
	conf := map[string]any{"Dataset": []string{"remote-session-messages"}, "Parameter": []string{"session_id:remote_1"}, "Page-Size": 1000}
	h := start(t, a, conf)
	if polls := cycle(t, h); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	seen := map[string]bool{}
	for _, id := range ids(t, h, "remote-session-messages", "id") {
		seen[id] = true
	}
	if len(seen) != n || len(h.RT.Entries()) != n {
		t.Fatalf("%d entries, %d distinct", len(h.RT.Entries()), len(seen))
	}
	// one state value could not hold them all: the manifest is in two, and the one it
	// outgrew is empty
	st := h.RT.State()
	base := "remote-session-messages/remote_1/m"
	if st[base+"0.0"] != "" || st[base+"1.0"] == "" || st[base+"1.1"] == "" || len(stored(t, h, base)) != n {
		t.Fatalf("manifest shards: %d %d %d", len(st[base+"0.0"]), len(st[base+"1.0"]), len(st[base+"1.1"]))
	}
	for k, v := range st {
		if len(v) > 1<<20 {
			t.Fatalf("state value %s is %d bytes", k, len(v))
		}
	}
	// and it works as one: nothing is written again, by this instance or by one with
	// nothing in memory
	h.RT.Reset()
	cycle(t, h)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written again", n)
	}
	h = restart(t, a, h, conf)
	a.do(func() { l.rows = append(l.rows, row{"id": "message_new"}) })
	cycle(t, h)
	wantIDs(t, h, "remote-session-messages", "id", "message_new")
}

func TestOversizedResponseLowersPageSize(t *testing.T) {
	a := newAPI(t)
	var groups []row
	for i := 1; i <= 4; i++ {
		groups = append(groups, row{"id": fmt.Sprintf("group_%d", i), "description": strings.Repeat("x", 500)})
	}
	a.lists["/groups"] = &list{rows: groups, key: "data", cursor: "page"}
	// the host hands a plugin 16 MiB of response at most; here, 1500 bytes
	opts := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: -1, MaxResponseBytes: 1500}}}
	h := start(t, a, map[string]any{"Dataset": []string{"groups"}, "Page-Size": 4}, opts)
	cycle(t, h)
	var limits []string
	for _, c := range a.take() {
		limits = append(limits, c.q.Get("limit"))
	}
	if !slices.Equal(limits, []string{"4", "2", "2"}) {
		t.Fatalf("page sizes asked for: %v", limits)
	}
	wantIDs(t, h, "groups", "id", "group_1", "group_2", "group_3", "group_4")
}

// TestLargeRecords covers records that are megabytes long.  Telling whether one has changed
// takes longer than plugin code may run in one go, and one over what an entry can hold is
// replaced by a marker.  Neither may hold back the records beside it.
func TestLargeRecords(t *testing.T) {
	now := time.Now().UTC()
	t.Run("hashed in slices", func(t *testing.T) {
		t.Parallel()
		// a slice of one second instead of thirty, and a record that takes several
		host, err := jsplugin.NewHost(context.Background(), jsplugin.HostOptions{DefaultSlice: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer host.Close()
		a := newAPI(t)
		a.lists["/groups"] = &list{key: "data", cursor: "page", rows: []row{
			{"id": "group_big", "description": strings.Repeat("x", 1<<19)}, {"id": "group_small"}}}
		h := start(t, a, map[string]any{"Dataset": []string{"groups"}}, jstest.Options{Host: host})
		cycle(t, h)
		wantIDs(t, h, "groups", "id", "group_big", "group_small")
		h.RT.Reset()
		h = restart(t, a, h, map[string]any{"Dataset": []string{"groups"}})
		cycle(t, h)
		if n := len(h.RT.Entries()); n != 0 {
			t.Errorf("%d unchanged records were written again", n)
		}
	})
	t.Run("larger than an entry", func(t *testing.T) {
		t.Parallel()
		a := newAPI(t)
		big := activity("activity_big", now.Add(-time.Hour))
		big["detail"] = strings.Repeat("x", 9<<20)
		a.lists["/activities"] = &list{key: "data", cursor: "after_id", window: "created_at", rows: []row{big, activity("activity_1", now.Add(-time.Hour))}}
		h := start(t, a, map[string]any{"Dataset": []string{"activities"}})
		cycle(t, h)
		wantIDs(t, h, "activities", "id", "activity_big", "activity_1")
		for _, e := range h.RT.Entries() {
			if marked := strings.Contains(e.Data, `"_gravwell"`); marked != strings.Contains(e.Data, "activity_big") || len(e.Data) > 1000 {
				t.Errorf("%d bytes were written: %.200s", len(e.Data), e.Data)
			}
		}
	})
}

func TestOneFailingDatasetDoesNotStopItsSiblings(t *testing.T) {
	now := time.Now().UTC()
	a := newAPI(t)
	a.lists["/activities"] = &list{key: "data", cursor: "after_id", window: "created_at", rows: []row{activity("activity_1", now.Add(-time.Hour))}}
	a.override = func(c call) *reply {
		if c.path == "/groups" {
			return &reply{status: 403}
		}
		return nil
	}
	h := start(t, a, map[string]any{"Dataset": []string{"groups", "activities"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 403 for groups") {
		t.Fatalf("poll returned %v", err)
	}
	wantIDs(t, h, "activities", "id", "activity_1")
	if _, ok := h.RT.State()["groups"]; ok || checkpointOf(t, h, "activities").Since == "" {
		t.Fatalf("state %v", h.RT.State())
	}
	// the poll that follows the error asks only for what failed
	a.take()
	h.Poll()
	if got := paths(a.take()); got != "/groups" {
		t.Fatalf("requests %s", got)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ }))
	defer other.Close()
	a := newAPI(t)
	a.override = func(call) *reply {
		return &reply{status: 302, header: map[string]string{"Location": other.URL + "/v1/compliance/groups"}}
	}
	h := start(t, a, map[string]any{"Dataset": []string{"groups"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("poll returned %v", err)
	}
	if elsewhere != 0 || len(a.take()) != 1 {
		t.Fatal("the API key went where a redirect pointed")
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// what the manifest refuses, before the plugin is loaded
	with := func(changes map[string]any) map[string]any {
		vals := map[string]any{"Api-Key": apiKey, "Dataset": []string{"activities"}}
		for k, v := range changes {
			if v == nil {
				delete(vals, k)
			} else {
				vals[k] = v
			}
		}
		return vals
	}
	for name, vals := range map[string]map[string]any{
		"no key":                     with(map[string]any{"Api-Key": nil}),
		"no dataset":                 with(map[string]any{"Dataset": nil}),
		"unknown dataset":            with(map[string]any{"Dataset": []string{"activities", "invoices"}}),
		"no requests":                with(map[string]any{"Requests-Per-Minute": 0}),
		"short interval":             with(map[string]any{"Request-Interval": 59}),
		"no lookback":                with(map[string]any{"Lookback": 0}),
		"no overlap":                 with(map[string]any{"Overlap-Seconds": 0}),
		"long overlap":               with(map[string]any{"Overlap-Seconds": 86401}),
		"no page":                    with(map[string]any{"Page-Size": 0}),
		"too many retries":           with(map[string]any{"Max-Retries": 11}),
		"no children":                with(map[string]any{"Max-Children": 0}),
		"too many children":          with(map[string]any{"Max-Children": 1001}),
		"too much pending":           with(map[string]any{"Max-Pending": 100001}),
		"credentials in the URL":     with(map[string]any{"Base-URL": "https://user:password@api.anthropic.com"}),
		"a URL that names no host":   with(map[string]any{"Base-URL": "https://"}),
		"one tag name, two families": with(map[string]any{"Dataset": []string{"activities", "groups"}, "Tag-Name": "claude"}),
		"an unknown variable":        with(map[string]any{"Credential-File": "/etc/passwd"}),
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// what only the plugin can tell, which it does when it is loaded and before any request.
	// A Parameter's value is a customer's identifier and is not repeated in the message.
	for name, changes := range map[string]map[string]any{
		"needs Parameter chat_id, or Dataset chats": {"Dataset": []string{"chat-messages"}},
		"needs Parameter role_id":                   {"Dataset": []string{"organization-role"}, "Parameter": []string{"organization_id:org_1"}},
		"needs Parameter organization_id":           {"Dataset": []string{"organizations", "role-permissions"}},
		"must be name:opaque-id":                    {"Dataset": []string{"group"}, "Parameter": []string{"group_id"}},
		"a Parameter must be":                       {"Dataset": []string{"group"}, "Parameter": []string{"group_id:very/secret"}},
		"Parameter group_id is given twice":         {"Dataset": []string{"group"}, "Parameter": []string{"group_id:one", "group_id:secret"}},
		"Parameter chat_id is not used":             {"Parameter": []string{"chat_id:secret"}},
		"Dataset groups is given twice":             {"Dataset": []string{"groups", "groups"}},
		"Max-Pending must be at least Max-Children": {"Max-Children": 10, "Max-Pending": 5},
		"Base-URL must be a bare origin":            {"Base-URL": "https://api.anthropic.com/v1"},
	} {
		_, err := jstest.Build(t, p, with(changes))
		if err == nil || !strings.Contains(err.Error(), "invalid configuration") || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: the plugin answered %v", name, err)
		}
	}
	// and what it takes: a child with its parent, a child with its ID, a grandchild
	// through both of its parents
	for name, changes := range map[string]map[string]any{
		"discovered":      {"Dataset": []string{"chats", "chat-messages"}},
		"named":           {"Dataset": []string{"chat-messages", "file-metadata"}, "Parameter": []string{"chat_id:chat_1", "file_id:file_1"}},
		"two levels":      {"Dataset": []string{"organizations", "organization-roles", "role-permissions", "organization-users"}},
		"one level named": {"Dataset": []string{"organization-roles", "role-permissions"}, "Parameter": []string{"organization_id:org_1"}},
		"a bare host":     {"Base-URL": "api.anthropic.com"},
	} {
		if _, err := jstest.Build(t, p, with(changes)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}

	// the API host is the one host the plugin may talk to, and by default it is Anthropic's
	if hosts := p.Manifest.HTTP.AllowedHosts; len(hosts) != 1 || hosts[0] != "{host:Base-URL}" {
		t.Fatalf("allowed hosts %v", hosts)
	}
	for _, v := range p.Manifest.Config {
		if v.Name == "Base-URL" && fmt.Sprint(v.Default) != "https://api.anthropic.com" {
			t.Fatalf("default Base-URL %v", v.Default)
		}
	}
	// an instance has the tags of the families it selected datasets of, and no others
	h := jstest.NewPlugin(t, p, with(map[string]any{"Dataset": []string{"chats", "chat-messages", "activities"}}))
	if tags := h.Config.Tags(); !slices.Equal(tags, []string{"claude-compliance-activities", "claude-compliance-conversations"}) {
		t.Fatalf("tags %v", tags)
	}
	// every dataset goes to the tag the native ingester sends it to, and there are six
	tags := map[string]bool{}
	for _, d := range p.Manifest.Streams {
		got := p.Manifest.DefaultTagPrefix + "-" + p.Manifest.TagSuffix(d)
		if got != familyTags[d] {
			t.Errorf("dataset %s is written to %s, want %q", d, got, familyTags[d])
		}
		tags[got] = true
	}
	if len(tags) != 6 || len(familyTags) != 26 {
		t.Fatalf("%d tags for %d datasets", len(tags), len(familyTags))
	}
	if len(p.Manifest.Streams) != 26 {
		t.Fatalf("%d streams, the catalog has 26 datasets", len(p.Manifest.Streams))
	}
	// the datasets of one family may be sent to a tag by name
	a := newAPI(t)
	a.lists["/groups"] = &list{rows: []row{{"id": "group_1"}}, key: "data", cursor: "page"}
	a.lists["/organizations"] = &list{rows: []row{{"uuid": "org_1"}}, key: "data", cursor: "page"}
	h = start(t, a, map[string]any{"Dataset": []string{"groups", "organizations"}, "Tag-Name": "claude"})
	cycle(t, h)
	if ents := h.RT.EntriesFor("claude"); len(ents) != 2 || len(h.RT.Entries()) != 2 || len(entriesOf(h.RT, "groups")) != 1 || len(entriesOf(h.RT, "organizations")) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
}
