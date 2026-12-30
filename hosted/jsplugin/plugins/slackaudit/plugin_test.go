/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package slackaudit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	auditPath = "/audit/v1/logs"
	interval  = 5 * time.Minute // the manifest's default Request-Interval
)

type record struct {
	ts  int64
	raw json.RawMessage
}

// rec is an audit record the way Slack sends one.
func rec(id string, ts int64) record {
	raw, err := json.Marshal(map[string]any{
		"id":          id,
		"date_create": ts,
		"action":      "user_login",
		"actor":       map[string]any{"type": "user", "user": map[string]any{"id": "W123AB456", "name": "Charlie Parker", "email": "bird@example.com"}},
		"entity":      map[string]any{"type": "user", "user": map[string]any{"id": "W123AB456"}},
		"context":     map[string]any{"location": map[string]any{"type": "enterprise", "id": "E1701NCCA", "domain": "birdland"}, "ua": "Mozilla/5.0", "ip_address": "1.23.45.678"},
	})
	if err != nil {
		panic(err)
	}
	return record{ts: ts, raw: raw}
}

// slack is a stand in for the Audit Logs API: records filtered by oldest and latest, both
// inclusive, newest first, paged with an opaque cursor.
type slack struct {
	mu       sync.Mutex
	records  []record
	pageSize int // the most records in a page whatever limit asks for, 0 for no cap
	requests []url.Values
	headers  []http.Header
	paths    []string
	// hook, when set, sees every authenticated request first, with the number of
	// requests before it, and reports whether it answered.  It runs with mu held.
	hook func(w http.ResponseWriter, r *http.Request, n int) bool
}

func (s *slack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.requests)
	s.requests = append(s.requests, r.URL.Query())
	s.headers = append(s.headers, r.Header.Clone())
	s.paths = append(s.paths, r.URL.Path)
	if r.Header.Get("Authorization") != "Bearer tok" {
		answer(w, http.StatusUnauthorized, `{"ok":false,"error":"invalid_auth"}`)
		return
	}
	if r.URL.Path != auditPath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if s.hook != nil && s.hook(w, r, n) {
		return
	}
	s.serve(w, r)
}

// serve answers the way Slack would.  The caller holds mu.
func (s *slack) serve(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	oldest, _ := strconv.ParseInt(q.Get("oldest"), 10, 64)
	latest, err := strconv.ParseInt(q.Get("latest"), 10, 64)
	limit, lerr := strconv.Atoi(q.Get("limit"))
	if err != nil || lerr != nil || limit < 1 {
		answer(w, http.StatusBadRequest, `{"ok":false,"error":"invalid_arguments"}`)
		return
	}
	sorted := append([]record(nil), s.records...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ts > sorted[j].ts })
	var match []json.RawMessage
	for _, rc := range sorted {
		if rc.ts >= oldest && rc.ts <= latest {
			match = append(match, rc.raw)
		}
	}
	start := 0
	if c := q.Get("cursor"); c != "" {
		if start, err = strconv.Atoi(strings.TrimPrefix(c, "c")); err != nil || !strings.HasPrefix(c, "c") || start > len(match) {
			answer(w, http.StatusBadRequest, `{"ok":false,"error":"invalid_cursor"}`)
			return
		}
	}
	if s.pageSize > 0 {
		limit = min(limit, s.pageSize)
	}
	end := min(start+limit, len(match))
	next := ""
	if end < len(match) {
		next = "c" + strconv.Itoa(end)
	}
	page(w, match[start:end], next)
}

func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write([]byte(body))
}

func page(w http.ResponseWriter, entries []json.RawMessage, next string) {
	if entries == nil {
		entries = []json.RawMessage{}
	}
	b, _ := json.Marshal(map[string]any{"entries": entries, "response_metadata": map[string]any{"next_cursor": next}})
	answer(w, http.StatusOK, string(b))
}

func (s *slack) add(recs ...record) {
	s.mu.Lock()
	s.records = append(s.records, recs...)
	s.mu.Unlock()
}

func (s *slack) setHook(hook func(w http.ResponseWriter, r *http.Request, n int) bool) {
	s.mu.Lock()
	s.hook = hook
	s.mu.Unlock()
}

// reqs returns the query of every request since the last call.
func (s *slack) reqs() []url.Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.requests
	s.requests, s.headers, s.paths = nil, nil, nil
	return out
}

// start serves s and returns a plugin instance pointed at it.
func start(t *testing.T, s *slack, values map[string]any, opts ...jstest.Options) *jstest.Harness {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return startAt(t, srv.URL, values, opts...)
}

func startAt(t *testing.T, base string, values map[string]any, opts ...jstest.Options) *jstest.Harness {
	t.Helper()
	vals := map[string]any{"Base-URL": base, "Api-Token": "tok", "Requests-Per-Minute": 10000}
	for k, v := range values {
		vals[k] = v
	}
	return jstest.New(t, ".", vals, opts...)
}

// restart returns a new instance of the plugin, with a new engine, that has the state h
// left behind: what a runner coming back up finds.
func restart(t *testing.T, h *jstest.Harness, values map[string]any, opts ...jstest.Options) *jstest.Harness {
	t.Helper()
	base, _ := h.Config.SanitizedConfig().(map[string]any)["Base-URL"].(string)
	h2 := startAt(t, base, values, opts...)
	for k, v := range h.RT.State() {
		h2.RT.SetState(k, v)
	}
	return h2
}

// pstate is the plugin's "state" value.
type pstate struct {
	V                int    `json:"v"`
	CompletedThrough int64  `json:"completedThrough"`
	Gen              int64  `json:"gen"`
	Active           bool   `json:"active"`
	Oldest           int64  `json:"oldest"`
	Latest           int64  `json:"latest"`
	Cursor           string `json:"cursor"`
	Cycle            int    `json:"cycle"`
	RetryAt          int64  `json:"retryAt"`
}

func stateOf(t *testing.T, h *jstest.Harness) (st pstate) {
	t.Helper()
	if err := json.Unmarshal([]byte(h.RT.State()["state"]), &st); err != nil {
		t.Fatalf("state %q: %v", h.RT.State()["state"], err)
	}
	return
}

// ids returns the id of every entry, in the order they were written.
func ids(t *testing.T, ents []jstest.Entry) (out []string) {
	t.Helper()
	for _, e := range ents {
		var r struct {
			ID json.RawMessage `json:"id"`
		}
		if err := json.Unmarshal([]byte(e.Data), &r); err != nil {
			t.Fatalf("entry is not JSON: %q", e.Data)
		}
		out = append(out, strings.Trim(string(r.ID), `"`))
	}
	return
}

func wantIDs(t *testing.T, ents []jstest.Entry, want ...string) {
	t.Helper()
	if got := ids(t, ents); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("wrote %v, want %v", got, want)
	}
}

// five returns a server with five records, r0 the newest, served two to a page.
func five(now int64) *slack {
	s := &slack{pageSize: 2}
	for i := 0; i < 5; i++ {
		s.records = append(s.records, rec(fmt.Sprintf("r%d", i), now-1000-int64(i)*10))
	}
	return s
}

func TestPagesToTheEnd(t *testing.T) {
	before := time.Now().Unix()
	s := five(before)
	h := start(t, s, map[string]any{"Lookback": 1, "Request-Interval": 120})

	polls, delay := h.Drain(10)
	if polls != 3 || delay != 2*time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	after := time.Now().Unix()
	s.mu.Lock()
	paths := s.paths
	s.mu.Unlock()
	got := s.reqs()
	if len(got) != 3 {
		t.Fatalf("%d requests", len(got))
	}
	// the window is fixed before the first request and every page asks for the same one
	latest, _ := strconv.ParseInt(got[0].Get("latest"), 10, 64)
	oldest, _ := strconv.ParseInt(got[0].Get("oldest"), 10, 64)
	if latest < before-60 || latest > after-60 || oldest != latest-3600 {
		t.Fatalf("window %d to %d, now is %d", oldest, latest, after)
	}
	for i, cursor := range []string{"", "c2", "c4"} {
		q := got[i]
		if paths[i] != auditPath || q.Get("cursor") != cursor || q.Has("cursor") != (cursor != "") || q.Get("limit") != "1000" ||
			q.Get("latest") != got[0].Get("latest") || q.Get("oldest") != got[0].Get("oldest") {
			t.Errorf("request %d: %s %v", i, paths[i], q)
		}
	}
	ents := h.RT.EntriesFor("slack-audit")
	if len(ents) != 5 || len(h.RT.Entries()) != 5 {
		t.Fatalf("%d entries", len(ents))
	}
	for i, e := range ents {
		// the entry is the record as Slack sent it, at the record's own time
		if want := s.records[i]; e.Data != string(want.raw) || !e.TS.Equal(time.Unix(want.ts, 0)) {
			t.Errorf("entry %d: %v %s", i, e.TS, e.Data)
		}
	}
	if st := stateOf(t, h); st.Active || st.CompletedThrough != latest || st.Gen != 1 || st.Cursor != "" {
		t.Fatalf("state %+v", st)
	}
}

func TestResumeFromStoredCheckpoint(t *testing.T) {
	now := time.Now().Unix()
	s := five(now)
	h := start(t, s, nil)
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v with pages left", d)
	}
	wantIDs(t, h.RT.Entries(), "r0", "r1")
	mid := stateOf(t, h)
	if !mid.Active || mid.Cursor != "c2" || mid.Cycle != 1 || mid.CompletedThrough != 0 {
		t.Fatalf("state %+v", mid)
	}
	first := s.reqs()[0]

	// a new engine with the stored state carries on from the cursor, in the same window
	h2 := restart(t, h, nil)
	if polls, delay := h2.Drain(10); polls != 2 || delay != interval {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	got := s.reqs()
	if len(got) != 2 || got[0].Get("cursor") != "c2" || got[1].Get("cursor") != "c4" ||
		got[0].Get("latest") != first.Get("latest") || got[0].Get("oldest") != first.Get("oldest") {
		t.Fatalf("requests %v", got)
	}
	wantIDs(t, h2.RT.Entries(), "r2", "r3", "r4")
	if st := stateOf(t, h2); st.Active || st.CompletedThrough != mid.Latest {
		t.Fatalf("state %+v", st)
	}

	// a runner that stopped after writing a page but before storing the cursor is handed
	// the page again, and writes none of it again
	h3 := restart(t, h, nil)
	h3.RT.SetState("state", "")
	h3.Drain(10)
	wantIDs(t, h3.RT.Entries(), "r2", "r3", "r4")
}

func TestSecondPassWritesNoDuplicates(t *testing.T) {
	now := time.Now().Unix()
	s := &slack{pageSize: 2}
	s.add(rec("old0", now-3000), rec("old1", now-3100), rec("new0", now-100), rec("new1", now-200))
	h := start(t, s, nil)
	h.Drain(10)
	wantIDs(t, h.RT.Entries(), "new0", "new1", "old0", "old1")
	done := stateOf(t, h)
	s.reqs()

	// the next window starts five minutes before the checkpoint, so Slack sends the
	// newest records again
	h.RT.Reset()
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	got := s.reqs()
	if len(got) != 1 || got[0].Get("oldest") != strconv.FormatInt(done.CompletedThrough-300, 10) || got[0].Has("cursor") {
		t.Fatalf("requests %v", got)
	}
	if ents := h.RT.Entries(); len(ents) != 0 {
		t.Fatalf("second pass wrote %v", ids(t, ents))
	}
	if st := stateOf(t, h); st.Gen != 2 || st.CompletedThrough < done.CompletedThrough {
		t.Fatalf("state %+v", st)
	}

	// an event Slack made visible late, stamped inside those five minutes, is picked up
	s.add(rec("late", now-150))
	h.MustPoll()
	wantIDs(t, h.RT.Entries(), "late")

	// and what was written is remembered across a restart
	h2 := restart(t, h, nil)
	h2.MustPoll()
	if ents := h2.RT.Entries(); len(ents) != 0 || len(s.reqs()) != 2 {
		t.Fatalf("pass after a restart wrote %v", ids(t, ents))
	}
}

func TestManyRecordsAcrossLedgerChunks(t *testing.T) {
	// more records in the overlap than one stored chunk of IDs holds, written in more
	// than one batch
	now := time.Now().Unix()
	s := &slack{}
	for i := 0; i < 1200; i++ {
		s.records = append(s.records, record{ts: now - 80 - int64(i/8), raw: json.RawMessage(fmt.Sprintf(`{"id":"m%d","date_create":%d}`, i, now-80-int64(i/8)))})
	}
	h := start(t, s, nil)
	if polls, _ := h.Drain(5); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	ents := h.RT.Entries()
	seen := map[string]bool{}
	for _, id := range ids(t, ents) {
		seen[id] = true
	}
	if len(ents) != 1200 || len(seen) != 1200 {
		t.Fatalf("%d entries, %d different", len(ents), len(seen))
	}
	st := h.RT.State()
	if !strings.Contains(st["overlap/0"], `"m0"`) || !strings.Contains(st["overlap/1"], `"m1199"`) || st["window/0"] != "" {
		t.Fatalf("ledger chunks: %d and %d bytes, window %q", len(st["overlap/0"]), len(st["overlap/1"]), st["window/0"])
	}
	for _, v := range st {
		if len(v) > 64<<10 {
			t.Fatalf("a state value of %d bytes", len(v))
		}
	}
	h2 := restart(t, h, nil)
	h2.Drain(5)
	if n := len(h2.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written twice", n)
	}
}

func TestLedgerWrapsAndReloads(t *testing.T) {
	// a first walk through more history than a ledger holds
	const n = 10300
	now := time.Now().Unix()
	s := &slack{}
	for i := 0; i < n; i++ {
		ts := now - 4000 - int64(i)
		s.records = append(s.records, record{ts: ts, raw: json.RawMessage(fmt.Sprintf(`{"id":"w%d","date_create":%d}`, i, ts))})
	}
	h := start(t, s, map[string]any{"Lookback": 6})
	if polls, _ := h.Drain(20); polls != 11 || len(h.RT.Entries()) != n {
		t.Fatalf("%d polls, %d entries", polls, len(h.RT.Entries()))
	}
	// it stays ten values of a thousand IDs: the eleventh thousand took the place of the first
	st := h.RT.State()
	total := 0
	for i := 0; i < 10; i++ {
		var c struct {
			Q int      `json:"q"`
			V []string `json:"v"`
		}
		if err := json.Unmarshal([]byte(st[fmt.Sprintf("window/%d", i)]), &c); err != nil {
			t.Fatal(err)
		}
		if wantQ := map[bool]int{true: 10, false: i}[i == 0]; c.Q != wantQ || len(c.V) > 1000 {
			t.Fatalf("window/%d holds chunk %d with %d IDs", i, c.Q, len(c.V))
		}
		total += len(c.V)
	}
	if _, more := st["window/10"]; total != n-1000 || more || st["overlap/0"] != "" {
		t.Fatalf("%d IDs held", total)
	}
	// what it still holds is known after a restart, what it let go of is not
	s.setHook(func(w http.ResponseWriter, r *http.Request, _ int) bool {
		page(w, []json.RawMessage{s.records[500].raw, s.records[5000].raw, s.records[n-1].raw}, "")
		return true
	})
	h2 := restart(t, h, map[string]any{"Lookback": 6})
	h2.MustPoll()
	wantIDs(t, h2.RT.Entries(), "w500")
}

func TestAuthentication(t *testing.T) {
	now := time.Now().Unix()
	s := &slack{records: []record{rec("a", now-500)}}
	// white space around a pasted token is not part of it
	h := start(t, s, map[string]any{"Api-Token": " tok\n"})
	h.MustPoll()
	s.mu.Lock()
	hdr := s.headers[0]
	s.mu.Unlock()
	if hdr.Get("Authorization") != "Bearer tok" || hdr.Get("Accept") != "application/json" {
		t.Fatalf("headers %v", hdr)
	}
	if len(s.reqs()[0]) != 3 { // oldest, latest and limit: the token is not in the URL
		t.Fatal("unexpected query parameters")
	}
	wantIDs(t, h.RT.Entries(), "a")

	bad := start(t, s, map[string]any{"Api-Token": "xoxp-wrong-token-value"})
	_, err := bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "HTTP 401 (invalid_auth)") || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("bad token: %v", err)
	}
	if len(bad.RT.State()) != 0 || len(bad.RT.Entries()) != 0 {
		t.Fatalf("a refused token changed something: %v", bad.RT.State())
	}
	for _, l := range bad.RT.Logs() {
		if strings.Contains(fmt.Sprint(l), "wrong-token-value") {
			t.Fatalf("token in the log: %v", l)
		}
	}
}

func TestFailuresLeaveStateAlone(t *testing.T) {
	now := time.Now().Unix()
	for name, tc := range map[string]struct {
		fail func(w http.ResponseWriter, r *http.Request)
		want string
	}{
		"server error": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("<html>oops</html>"))
		}, "HTTP 500"},
		"forbidden": {func(w http.ResponseWriter, r *http.Request) {
			answer(w, http.StatusForbidden, `{"ok":false,"error":"feature_not_enabled"}`)
		}, "HTTP 403 (feature_not_enabled)"},
		"error in a 200": {func(w http.ResponseWriter, r *http.Request) {
			answer(w, http.StatusOK, `{"ok":false,"error":"team_not_authorized"}`)
		}, "returned an error (team_not_authorized)"},
		"error that is not a code": {func(w http.ResponseWriter, r *http.Request) {
			answer(w, http.StatusOK, `{"ok":false,"error":"<b>Not A Code</b>"}`)
		}, "returned an error"},
		"not json": {func(w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, `entries, honest`) }, "not a JSON object"},
		"empty":    {func(w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, ``) }, "not a JSON object"},
		"no entries": {func(w http.ResponseWriter, r *http.Request) {
			answer(w, http.StatusOK, `{"response_metadata":{"next_cursor":""}}`)
		}, "no entries"},
		"bad cursor": {func(w http.ResponseWriter, r *http.Request) {
			answer(w, http.StatusOK, `{"entries":[{"id":"x","date_create":1}],"response_metadata":{"next_cursor":7}}`)
		}, "cursor that is not a string"},
		"long cursor": {func(w http.ResponseWriter, r *http.Request) {
			page(w, nil, strings.Repeat("c", 5000))
		}, "cursor is longer"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, "HTTP 302"},
		"dropped connection": {func(w http.ResponseWriter, r *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		}, "request failed"},
	} {
		t.Run(name, func(t *testing.T) {
			// on the first request ever nothing is stored at all
			s := five(now)
			s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool { tc.fail(w, r); return true }
			h := start(t, s, nil)
			if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("first request: %v", err)
			}
			if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
				t.Fatalf("state after a failed first request: %v", h.RT.State())
			}
			// in the middle of a window the cursor stays where it was
			s.setHook(nil)
			h.MustPoll()
			was := h.RT.State()
			s.setHook(func(w http.ResponseWriter, r *http.Request, n int) bool { tc.fail(w, r); return true })
			s.reqs()
			if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("second page: %v", err)
			}
			if !reflect.DeepEqual(h.RT.State(), was) || len(h.RT.Entries()) != 2 {
				t.Fatalf("state moved from %v to %v", was, h.RT.State())
			}
			s.mu.Lock()
			for _, p := range s.paths {
				if p != auditPath {
					t.Errorf("request to %s", p)
				}
			}
			s.mu.Unlock()
			// and the next poll picks up from there
			s.setHook(nil)
			h.Drain(10)
			wantIDs(t, h.RT.Entries(), "r0", "r1", "r2", "r3", "r4")
		})
	}
}

func TestWriteFailureLeavesStateAlone(t *testing.T) {
	s := five(time.Now().Unix())
	h := start(t, s, nil)
	h.RT.FailWrites = 1
	if _, err := h.Poll(); err == nil {
		t.Fatal("a failed write was not reported")
	}
	if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
		t.Fatalf("state after a failed write: %v", h.RT.State())
	}
	h.Drain(10)
	wantIDs(t, h.RT.Entries(), "r0", "r1", "r2", "r3", "r4")
}

// setRetryAt rewrites the deadline a 429 left in the stored state.
func setRetryAt(t *testing.T, h *jstest.Harness, at time.Time) {
	t.Helper()
	var st map[string]any
	if err := json.Unmarshal([]byte(h.RT.State()["state"]), &st); err != nil {
		t.Fatal(err)
	}
	st["retryAt"] = at.UnixMilli()
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	h.RT.SetState("state", string(b))
}

func TestRateLimit(t *testing.T) {
	now := time.Now().Unix()
	s := five(now)
	limited := func(w http.ResponseWriter, r *http.Request, n int) bool {
		w.Header().Set("Retry-After", "1")
		answer(w, http.StatusTooManyRequests, `{"ok":false,"error":"ratelimited"}`)
		return true
	}
	h := start(t, s, nil)
	h.MustPoll()
	was := stateOf(t, h)
	s.setHook(limited)
	s.reqs()

	// a 429 is not an error: the poll asks to be called again when Slack said
	asked := time.Now()
	if d := h.MustPoll(); d != time.Second {
		t.Fatalf("delay %v", d)
	}
	// the deadline is stored, counted from when the answer came in
	st := stateOf(t, h)
	if at := time.UnixMilli(st.RetryAt); at.Before(asked.Add(999*time.Millisecond)) || at.After(time.Now().Add(time.Second)) {
		t.Fatalf("retry deadline %v, asked at %v", at, asked)
	}
	st.RetryAt = 0
	if st != was || len(h.RT.Entries()) != 2 {
		t.Fatalf("a 429 moved the checkpoint: %+v, was %+v", st, was)
	}
	if warn, _ := h.RT.Status(); !strings.Contains(warn, "rate limited") || len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("warning %q, log %v", warn, h.RT.LogsAt("warn"))
	}
	// Polled before the deadline, it waits out the rest without asking Slack, and so
	// does a runner that restarted in the meantime.  The deadline is moved by hand so
	// that the test does not depend on how fast it runs.
	s.setHook(nil)
	setRetryAt(t, h, time.Now().Add(100*time.Second))
	h2 := restart(t, h, nil)
	for _, hh := range []*jstest.Harness{h, h2} {
		if d := hh.MustPoll(); d <= 90*time.Second || d > 100*time.Second {
			t.Fatalf("delay %v", d)
		}
	}
	if got := s.reqs(); len(got) != 1 {
		t.Fatalf("%d requests while rate limited", len(got))
	}
	// once it has passed the window carries on from the cursor it had
	setRetryAt(t, h, time.Now().Add(-time.Millisecond))
	h.Drain(10)
	wantIDs(t, h.RT.Entries(), "r0", "r1", "r2", "r3", "r4")
	if warn, _ := h.RT.Status(); warn != "" {
		t.Fatalf("warning %q was left standing", warn)
	}
	if st := stateOf(t, h); st.Active || st.RetryAt != 0 {
		t.Fatalf("state %+v", st)
	}

	// what Retry-After says is held to sensible bounds
	for header, want := range map[string]time.Duration{
		"":                              30 * time.Second,
		"0":                             30 * time.Second,
		"soon":                          30 * time.Second,
		"-5":                            30 * time.Second,
		"Wed, 21 Oct 2015 07:28:00 GMT": 30 * time.Second,
		"7":                             7 * time.Second,
		"300":                           5 * time.Minute,
		"86400":                         5 * time.Minute,
		"99999999999999999999999999":    5 * time.Minute,
	} {
		s := five(now)
		s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool {
			if header != "" {
				w.Header().Set("Retry-After", header)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		h := start(t, s, nil)
		if d := h.MustPoll(); d != want {
			t.Errorf("Retry-After %q: delay %v, want %v", header, d, want)
		}
		// a first request that is rate limited starts no window
		if st := stateOf(t, h); st.Active || st.Gen != 0 || st.CompletedThrough != 0 {
			t.Errorf("Retry-After %q: state %+v", header, st)
		}
	}
}

func invalidCursor(w http.ResponseWriter) {
	answer(w, http.StatusBadRequest, `{"ok":false,"error":"invalid_cursor"}`)
}

func TestInvalidCursorRestartsTheWindow(t *testing.T) {
	now := time.Now().Unix()
	s := five(now)
	// Slack forgets the cursor once
	s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool {
		if n != 1 {
			return false
		}
		invalidCursor(w)
		return true
	}
	h := start(t, s, nil)
	if polls, _ := h.Drain(10); polls != 5 {
		t.Fatalf("%d polls", polls)
	}
	var cursors []string
	for _, q := range s.reqs() {
		cursors = append(cursors, q.Get("cursor"))
	}
	if strings.Join(cursors, ",") != ",c2,,c2,c4" {
		t.Fatalf("cursors %v", cursors)
	}
	// the first page came in twice and was written once
	wantIDs(t, h.RT.Entries(), "r0", "r1", "r2", "r3", "r4")
	if w := h.RT.LogsAt("warn"); len(w) != 1 || !strings.Contains(w[0].Msg, "rejected the pagination cursor") {
		t.Fatalf("warnings %v", w)
	}

	// a cursor Slack never accepts is tried for three walks of the window and then
	// reported, poll after poll, without the state moving
	s = five(now)
	s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool {
		if !r.URL.Query().Has("cursor") {
			return false
		}
		invalidCursor(w)
		return true
	}
	h = start(t, s, nil)
	for i := 0; i < 5; i++ {
		if d := h.MustPoll(); d != 0 {
			t.Fatalf("poll %d: delay %v", i, d)
		}
	}
	was := h.RT.State()
	for i := 0; i < 2; i++ {
		if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "rejected the pagination cursor on walk 3") {
			t.Fatalf("poll %d: %v", i, err)
		}
	}
	if st := stateOf(t, h); !reflect.DeepEqual(h.RT.State(), was) || st.Cycle != 3 || st.Cursor != "c2" || len(s.reqs()) != 7 {
		t.Fatalf("state %+v", st)
	}
	wantIDs(t, h.RT.Entries(), "r0", "r1")

	// with no cursor in the request there is nothing to restart
	s = five(now)
	s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool { invalidCursor(w); return true }
	h = start(t, s, nil)
	if _, err := h.Poll(); err == nil || len(h.RT.State()) != 0 {
		t.Fatalf("invalid_cursor on a first page: %v", err)
	}
}

func TestCursorLoopRestartsTheWindow(t *testing.T) {
	now := time.Now().Unix()
	s := five(now)
	// the last page points back at the second one, once
	looped := false
	s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool {
		if looped || r.URL.Query().Get("cursor") != "c4" {
			return false
		}
		looped = true
		page(w, []json.RawMessage{s.records[4].raw}, "c2")
		return true
	}
	h := start(t, s, nil)
	if polls, _ := h.Drain(10); polls != 6 {
		t.Fatalf("%d polls", polls)
	}
	wantIDs(t, h.RT.Entries(), "r0", "r1", "r2", "r3", "r4")
	if w := h.RT.LogsAt("warn"); len(w) != 1 || !strings.Contains(w[0].Msg, "repeated a pagination cursor") {
		t.Fatalf("warnings %v", w)
	}
	if st := stateOf(t, h); st.Active || st.CompletedThrough == 0 {
		t.Fatalf("state %+v", st)
	}

	// a page that points at itself, every time
	s = five(now)
	s.hook = func(w http.ResponseWriter, r *http.Request, n int) bool {
		if r.URL.Query().Get("cursor") != "c2" {
			return false
		}
		page(w, []json.RawMessage{s.records[2].raw}, "c2")
		return true
	}
	h = start(t, s, nil)
	for i := 0; i < 5; i++ {
		if d := h.MustPoll(); d != 0 {
			t.Fatalf("poll %d: delay %v", i, d)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "repeated a pagination cursor on walk 3") {
			t.Fatalf("poll %d: %v", i, err)
		}
	}
	wantIDs(t, h.RT.Entries(), "r0", "r1", "r2")

	// The cursor is stored before its mark.  A runner that stopped between the two has
	// the cursor and no mark, and must not take the next page for a loop.
	s = five(now)
	h = start(t, s, nil)
	h.MustPoll()
	if !strings.Contains(h.RT.State()["cursors/0"], `"e":"1.1"`) {
		t.Fatalf("cursor marks %q", h.RT.State()["cursors/0"])
	}
	h2 := restart(t, h, nil)
	h2.RT.SetState("cursors/0", "")
	if polls, _ := h2.Drain(10); polls != 2 || len(h2.RT.LogsAt("warn")) != 0 {
		t.Fatalf("%d polls, warnings %v", polls, h2.RT.LogsAt("warn"))
	}
	wantIDs(t, h2.RT.Entries(), "r2", "r3", "r4")
}

func TestOversizedPageAsksForFewerRecords(t *testing.T) {
	now := time.Now().Unix()
	small := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{
		AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: -1, MaxResponseBytes: 1500}}}
	s := &slack{}
	var want []string
	for i := 0; i < 8; i++ {
		ts := now - 1000 - int64(i)
		s.records = append(s.records, record{ts: ts, raw: json.RawMessage(fmt.Sprintf(`{"id":"big%d","date_create":%d,"pad":"%s"}`, i, ts, strings.Repeat("x", 300)))})
		want = append(want, fmt.Sprintf("big%d", i))
	}
	h := start(t, s, nil, small)
	if polls, _ := h.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	var asked []string
	for _, q := range s.reqs() {
		asked = append(asked, q.Get("limit")+"@"+q.Get("cursor"))
	}
	// halved from the same cursor until the page fits, and kept there afterwards
	if got := strings.Join(asked, " "); got != "1000@ 500@ 250@ 125@ 62@ 31@ 15@ 7@ 3@ 3@c3 3@c6" {
		t.Fatalf("requests %s", got)
	}
	wantIDs(t, h.RT.Entries(), want...)

	// one record that does not fit on its own is an error, and is not skipped
	s = &slack{records: []record{{ts: now - 500, raw: json.RawMessage(fmt.Sprintf(`{"id":"huge","date_create":%d,"pad":"%s"}`, now-500, strings.Repeat("x", 2000)))}}}
	h = start(t, s, nil, small)
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "single Slack audit record") {
		t.Fatalf("oversized record: %v", err)
	}
	if got := s.reqs(); got[len(got)-1].Get("limit") != "1" || len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
		t.Fatalf("last request %v, state %v", got[len(got)-1], h.RT.State())
	}
}

func TestOddRecords(t *testing.T) {
	now := time.Now().Unix()
	ts := now - 100
	body := fmt.Sprintf(`{"entries":[
		{"id":"a","date_create":%[1]d,"details":{"big":12345678901234567890,"ratio":1.5}},
		"not an object", null, 42, ["x"],
		{"date_create":%[1]d,"action":"no_id"},
		{"id":"nodate","action":"x"},
		{"id":"strdate","date_create":"%[1]d"},
		{"id":98765432109876543210,"date_create":%[1]d},
		{"id":"a","date_create":%[1]d,"action":"same id again"}
	],"response_metadata":{}}`, ts)
	s := &slack{hook: func(w http.ResponseWriter, r *http.Request, n int) bool {
		answer(w, http.StatusOK, body)
		return true
	}}
	h := start(t, s, nil)
	before := time.Now().Add(-time.Second)
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	ents := h.RT.Entries()
	wantIDs(t, ents, "a", "", "nodate", "strdate", "98765432109876543210")
	// a 64 bit integer comes through digit for digit
	if ents[0].Data != fmt.Sprintf(`{"id":"a","date_create":%d,"details":{"big":12345678901234567890,"ratio":1.5}}`, ts) {
		t.Fatalf("entry %s", ents[0].Data)
	}
	for _, i := range []int{0, 1, 3, 4} {
		if !ents[i].TS.Equal(time.Unix(ts, 0)) {
			t.Errorf("entry %d timestamp %v", i, ents[i].TS)
		}
	}
	// a record without a usable date_create is still ingested, at the time of ingest
	if ents[2].TS.Before(before) {
		t.Fatalf("timestamp %v", ents[2].TS)
	}
	var skipped bool
	for _, l := range h.RT.LogsAt("warn") {
		skipped = skipped || (strings.Contains(l.Msg, "not JSON objects") && l.Fields["count"] == "4")
	}
	if !skipped {
		t.Fatalf("warnings %v", h.RT.LogsAt("warn"))
	}
	// the same page again writes nothing, the record without an ID included
	h.RT.Reset()
	h.MustPoll()
	h2 := restart(t, h, nil)
	h2.MustPoll()
	if len(h.RT.Entries()) != 0 || len(h2.RT.Entries()) != 0 {
		t.Fatalf("written twice: %v %v", h.RT.Entries(), h2.RT.Entries())
	}
}

func TestWindowAndClock(t *testing.T) {
	s := &slack{}
	for lookback, span := range map[int]int64{0: 0, 2: 7200, 168: 168 * 3600} {
		h := start(t, s, map[string]any{"Lookback": lookback})
		before := time.Now().Unix()
		h.MustPoll()
		q := s.reqs()[0]
		latest, _ := strconv.ParseInt(q.Get("latest"), 10, 64)
		oldest, _ := strconv.ParseInt(q.Get("oldest"), 10, 64)
		if latest < before-60 || latest > time.Now().Unix()-60 || latest-oldest != span {
			t.Errorf("Lookback %d: window %d to %d", lookback, oldest, latest)
		}
	}

	// a checkpoint ahead of the clock by less than the overlap still makes a window,
	// and finishing it does not move the checkpoint back
	now := time.Now().Unix()
	h := start(t, s, nil)
	h.RT.SetState("state", fmt.Sprintf(`{"v":1,"completedThrough":%d,"gen":4,"active":false,"retryAt":0}`, now-30))
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	if q := s.reqs(); len(q) != 1 || q[0].Get("oldest") != strconv.FormatInt(now-330, 10) {
		t.Fatalf("requests %v", q)
	}
	if st := stateOf(t, h); st.CompletedThrough != now-30 || st.Gen != 5 || st.Active {
		t.Fatalf("state %+v", st)
	}
	// further ahead than that, there is nothing to ask for until the clock catches up
	ahead := fmt.Sprintf(`{"v":1,"completedThrough":%d,"gen":4,"active":false,"retryAt":0}`, now+3600)
	h.RT.SetState("state", ahead)
	if d := h.MustPoll(); d != interval || len(s.reqs()) != 0 || h.RT.State()["state"] != ahead {
		t.Fatalf("delay %v, state %s", d, h.RT.State()["state"])
	}
	// a retry deadline that far off is not one this plugin set, and is not waited for
	h.RT.SetState("state", fmt.Sprintf(`{"v":1,"completedThrough":0,"gen":0,"active":false,"retryAt":%d}`, (now+86400)*1000))
	if d := h.MustPoll(); d != interval || len(s.reqs()) != 1 {
		t.Fatalf("delay %v", d)
	}

	// state that cannot be read is not replaced with a fresh start
	for _, bad := range []string{`not json`, `{"v":2,"completedThrough":5,"gen":1,"active":false,"retryAt":0}`,
		`{"v":1,"completedThrough":5,"gen":1,"active":true,"retryAt":0}`, `{"v":1,"completedThrough":-5,"gen":1,"active":false,"retryAt":0}`} {
		h := start(t, s, nil)
		h.RT.SetState("state", bad)
		if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "damaged") || len(s.reqs()) != 0 || h.RT.State()["state"] != bad {
			t.Errorf("state %s: %v", bad, err)
		}
	}
}

func TestTags(t *testing.T) {
	now := time.Now().Unix()
	s := &slack{records: []record{rec("a", now-500)}}
	for tag, values := range map[string]map[string]any{
		"slack-audit": nil,
		"corp-audit":  {"Tag-Prefix": "corp"},
		"one":         {"Tag-Name": "one"},
	} {
		h := start(t, s, values)
		if tags := h.Config.Tags(); len(tags) != 1 || tags[0] != tag {
			t.Fatalf("tags %v, want %s", tags, tag)
		}
		h.MustPoll()
		if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != tag || len(h.RT.Tags()) != 1 {
			t.Fatalf("entries %+v, want tag %s", ents, tag)
		}
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for name, vals := range map[string]map[string]any{
		"no token":           {},
		"empty token":        {"Api-Token": ""},
		"zero rpm":           {"Api-Token": "t", "Requests-Per-Minute": 0},
		"rpm too high":       {"Api-Token": "t", "Requests-Per-Minute": 10001},
		"short interval":     {"Api-Token": "t", "Request-Interval": 59},
		"negative lookback":  {"Api-Token": "t", "Lookback": -1},
		"credentials in url": {"Api-Token": "t", "Base-URL": "https://user:pw@api.slack.com"},
		"url without a host": {"Api-Token": "t", "Base-URL": "https://"},
		"token file":         {"Api-Token": "t", "Api-Token-File": "/etc/passwd"},
		"unknown variable":   {"Api-Token": "t", "Action": "user_login"},
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// the token alone is enough, and then Slack's own host is the only one allowed
	h := jstest.NewPlugin(t, p, map[string]any{"Api-Token": "t"})
	if tags := h.Config.Tags(); len(tags) != 1 || tags[0] != "slack-audit" {
		t.Fatalf("tags %v", tags)
	}
	m := p.Manifest
	if got := h.Config.SanitizedConfig().(map[string]any); got["Base-URL"] != "https://api.slack.com" || got["Api-Token"] != nil ||
		got["Lookback"] != int64(168) || got["Requests-Per-Minute"] != int64(30) || got["Request-Interval"] != int64(300) {
		t.Fatalf("defaults %v", got)
	}
	if len(m.HTTP.AllowedHosts) != 1 || m.HTTP.AllowedHosts[0] != "{host:Base-URL}" || !m.Singleton || m.Kind != "SlackAudit" ||
		m.ID != "slackaudit.ingesters.gravwell.io" || len(m.Streams) != 1 || m.Streams[0] != "audit" {
		t.Fatalf("manifest %+v", m)
	}

	// what the manifest cannot check, the script refuses when it loads, before any request
	s := &slack{}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		want string
		vals map[string]any
	}{
		{"Base-URL", map[string]any{"Base-URL": srv.URL + "/audit/v1/logs"}},
		{"Base-URL", map[string]any{"Base-URL": srv.URL + "?team=T1"}},
		{"Api-Token", map[string]any{"Api-Token": "tok\nInjected: header"}},
	} {
		vals := map[string]any{"Base-URL": srv.URL, "Api-Token": "tok"}
		for k, v := range tc.vals {
			vals[k] = v
		}
		if _, err := jstest.Build(t, p, vals); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v", tc.vals, err)
		}
	}
	if n := len(s.reqs()); n != 0 {
		t.Fatalf("%d requests from refused configurations", n)
	}
	// a trailing slash is not a path
	h = startAt(t, srv.URL+"/", nil)
	h.MustPoll()
	if n := len(s.reqs()); n != 1 {
		t.Fatalf("%d requests", n)
	}
}
