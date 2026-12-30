/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package n8n

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	apiKey   = "n8n-api-secret-value"
	n8nTime  = "2006-01-02T15:04:05.000Z"
	interval = 300 * time.Second
)

// answer is a canned response, served once in place of the real one.
type answer struct {
	status     int
	retryAfter string
	location   string
	body       string
}

// instance is a stand in for an n8n instance's public API.  It pages the way n8n does,
// with a cursor and a limit, and treats executions the way n8n does: an execution that is
// running is only listed when it is asked for by status.
type instance struct {
	mu     sync.Mutex
	sets   map[string][]map[string]any // the list datasets, in the order n8n returns them
	audit  any
	canned map[string][]answer // by path below /api/v1
	date   string              // the Date header, the server's own when empty
	reqs   []string            // method, path and query of every request
	keys   map[string]int      // every API key that was sent, and how often
	posted []string            // the content type and body of every POST
}

func (n *instance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	n.reqs = append(n.reqs, r.Method+" "+r.URL.RequestURI())
	if n.keys == nil {
		n.keys = map[string]int{}
	}
	n.keys[r.Header.Get("X-N8N-API-KEY")]++
	if r.Method == http.MethodPost {
		n.posted = append(n.posted, r.Header.Get("Content-Type")+" "+string(body))
	}
	if r.Header.Get("X-N8N-API-KEY") != apiKey || r.Header.Get("Accept") != "application/json" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	if q := n.canned[path]; len(q) > 0 {
		a := q[0]
		n.canned[path] = q[1:]
		if a.retryAfter != "" {
			w.Header().Set("Retry-After", a.retryAfter)
		}
		if a.location != "" {
			w.Header().Set("Location", a.location)
		}
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
		return
	}
	if n.date != "" {
		w.Header().Set("Date", n.date)
	}
	q := r.URL.Query()
	withData := q.Get("includeData") == "true"
	switch {
	case path == "/audit":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		json.NewEncoder(w).Encode(n.audit)
	case strings.HasPrefix(path, "/executions/"):
		for _, rec := range n.sets["executions"] {
			if rec["id"] == strings.TrimPrefix(path, "/executions/") {
				json.NewEncoder(w).Encode(shape(rec, withData))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		all, ok := n.sets[path[1:]]
		if !ok || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if path == "/executions" {
			all = n.executions(q.Get("status"), q.Get("startedAfter"), q.Get("startedBefore"), withData)
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		start, _ := strconv.Atoi(strings.TrimPrefix(q.Get("cursor"), "o"))
		start = min(start, len(all))
		end := min(start+limit, len(all))
		var next any
		if end < len(all) {
			next = "o" + strconv.Itoa(end)
		}
		json.NewEncoder(w).Encode(map[string]any{"data": all[start:end], "nextCursor": next})
	}
}

func (n *instance) executions(status, after, before string, withData bool) []map[string]any {
	out := []map[string]any{}
	for _, rec := range n.sets["executions"] {
		started, _ := time.Parse(time.RFC3339, fmt.Sprint(rec["startedAt"]))
		if a, err := time.Parse(time.RFC3339, after); err == nil && !started.After(a) {
			continue
		} else if b, err := time.Parse(time.RFC3339, before); err == nil && !started.Before(b) {
			continue
		}
		if (status == "" && rec["status"] != "running") || status == rec["status"] {
			out = append(out, shape(rec, withData))
		}
	}
	return out
}

// shape is an execution as the API returns it, with or without its data.
func shape(rec map[string]any, withData bool) map[string]any {
	out := maps.Clone(rec)
	if !withData {
		delete(out, "data")
	}
	return out
}

func (n *instance) set(name string, recs ...map[string]any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sets == nil {
		n.sets = map[string][]map[string]any{}
	}
	n.sets[name] = recs
}

func (n *instance) can(path string, a ...answer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.canned == nil {
		n.canned = map[string][]answer{}
	}
	n.canned[path] = a
}

// take returns the requests made since the last call, without the /api/v1 prefix.
func (n *instance) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, len(n.reqs))
	for i, r := range n.reqs {
		out[i] = strings.Replace(r, " /api/v1", " ", 1)
	}
	n.reqs = nil
	return out
}

func start(t *testing.T, n *instance, values map[string]any, opts ...jstest.Options) *jstest.Harness {
	t.Helper()
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	vals := map[string]any{"Base-URL": srv.URL + "/api/v1", "Api-Key": apiKey, "Requests-Per-Minute": 10000}
	maps.Copy(vals, values)
	h := jstest.New(t, ".", vals, opts...)
	configured[h] = vals
	return h
}

// configured is the configuration each harness was started with.
var configured = map[*jstest.Harness]map[string]any{}

// restart is the same instance after the runner has restarted: a new engine with nothing
// in memory, and the state the old one left.  Values change its configuration.
func restart(t *testing.T, old *jstest.Harness, values map[string]any) *jstest.Harness {
	t.Helper()
	vals := maps.Clone(configured[old])
	maps.Copy(vals, values)
	h := jstest.NewPlugin(t, old.Plugin, vals)
	configured[h] = vals
	for k, v := range old.RT.State() {
		h.RT.SetState(k, v)
	}
	return h
}

// smallResponses is a runner whose operator allows responses of at most max bytes.
func smallResponses(max int64) jstest.Options {
	return jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{
		AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: -1, MaxResponseBytes: max}}}
}

func record(id string, updated time.Time) map[string]any {
	return map[string]any{"id": id, "name": "record " + id, "createdAt": updated.Add(-time.Hour).UTC().Format(n8nTime), "updatedAt": updated.UTC().Format(n8nTime)}
}

func execution(id, status string, started time.Time) map[string]any {
	rec := map[string]any{"id": id, "status": status, "finished": status == "success", "mode": "trigger", "workflowId": "wf1",
		"startedAt": started.UTC().Format(n8nTime), "stoppedAt": nil, "waitTill": nil, "retryOf": nil, "retrySuccessId": nil,
		"data": map[string]any{"resultData": map[string]any{"lastNodeExecuted": "node of " + id}}}
	if status != "running" && status != "new" {
		rec["stoppedAt"] = started.Add(time.Second).UTC().Format(n8nTime)
	}
	return rec
}

// ids returns the id of every entry, in order.
func ids(t *testing.T, ents []jstest.Entry) string {
	t.Helper()
	var out []string
	for _, e := range ents {
		var rec struct{ ID string }
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatalf("entry is not a JSON object: %v: %s", err, e.Data)
		}
		out = append(out, rec.ID)
	}
	return strings.Join(out, ",")
}

// pass polls until the round is over and returns the ids written in it.
func pass(t *testing.T, h *jstest.Harness) string {
	t.Helper()
	h.RT.Reset()
	if _, delay := h.Drain(50); delay != interval {
		t.Fatalf("round ended with a delay of %v", delay)
	}
	return ids(t, h.RT.Entries())
}

func TestSnapshotPagesAndWritesOnlyChanges(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	var recs []map[string]any
	for i := 1; i <= 5; i++ {
		recs = append(recs, record(fmt.Sprintf("w%d", i), base.Add(time.Duration(i)*time.Minute)))
	}
	n.set("workflows", recs...)
	h := start(t, n, map[string]any{"Dataset": []string{"workflows"}, "Page-Size": 2})

	polls, delay := h.Drain(10)
	if polls != 3 || delay != interval {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	want := "GET /workflows?limit=2 GET /workflows?limit=2&cursor=o2 GET /workflows?limit=2&cursor=o4"
	if got := strings.Join(n.take(), " "); got != want {
		t.Fatalf("requests %s", got)
	}
	ents := h.RT.EntriesFor("n8n-workflows")
	if got := ids(t, ents); got != "w1,w2,w3,w4,w5" || len(h.RT.Entries()) != 5 {
		t.Fatalf("wrote %s", got)
	}
	for i, e := range ents {
		if !e.TS.Equal(base.Add(time.Duration(i+1) * time.Minute)) {
			t.Errorf("entry %d has timestamp %v, not its updatedAt", i, e.TS)
		}
		if !strings.Contains(e.Data, `"name":"record w`) {
			t.Errorf("entry %d is not the record n8n sent: %s", i, e.Data)
		}
	}

	// a second pass over the same records writes nothing
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %s", got)
	}
	// one record changes and one is new: those two and no others
	recs[2] = record("w3", base.Add(time.Hour))
	n.set("workflows", append(recs, record("w6", base.Add(2*time.Hour)))...)
	if got := pass(t, h); got != "w3,w6" {
		t.Fatalf("pass after a change wrote %q", got)
	}
	// a record that is deleted costs nothing, and is written again when it comes back
	n.set("workflows", recs[1:]...)
	if got := pass(t, h); got != "" {
		t.Fatalf("pass after a deletion wrote %q", got)
	}
	n.set("workflows", recs...)
	if got := pass(t, h); got != "w1" {
		t.Fatalf("pass after a record came back wrote %q", got)
	}
}

func TestPassResumesFromStoredCursor(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("tags", record("t1", base), record("t2", base), record("t3", base), record("t4", base), record("t5", base))
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}, "Page-Size": 2})
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("first page asked for a delay of %v", d)
	}
	if got := ids(t, h.RT.Entries()); got != "t1,t2" {
		t.Fatalf("first page wrote %s", got)
	}
	n.take()

	// the runner restarts half way through the pass: it goes on from the cursor
	h2 := restart(t, h, nil)
	if polls, _ := h2.Drain(10); polls != 2 {
		t.Fatalf("%d polls to finish the pass", polls)
	}
	if got := strings.Join(n.take(), " "); got != "GET /tags?limit=2&cursor=o2 GET /tags?limit=2&cursor=o4" {
		t.Fatalf("requests after the restart: %s", got)
	}
	if got := ids(t, h2.RT.Entries()); got != "t3,t4,t5" {
		t.Fatalf("after the restart wrote %s", got)
	}
	// and what was written before the restart is still known after it
	if got := pass(t, restart(t, h2, nil)); got != "" {
		t.Fatalf("pass after a second restart wrote %s", got)
	}
}

// State that cannot be read must not stop a dataset for good: it is collected afresh.
func TestUnreadableStateStartsAfresh(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("projects", record("p1", base), record("p2", base))
	h := start(t, n, map[string]any{"Dataset": []string{"projects"}})
	if got := pass(t, h); got != "p1,p2" {
		t.Fatalf("wrote %s", got)
	}
	h = restart(t, h, nil)
	h.RT.SetState("projects/m1/0", `{"p":`)
	if got := pass(t, h); got != "p1,p2" || len(h.RT.LogsAt("warn")) != 1 || h.RT.LogsAt("warn")[0].Fields["key"] != "projects/m1/0" {
		t.Fatalf("wrote %q, warned %v", got, h.RT.LogsAt("warn"))
	}
	if got := pass(t, h); got != "" {
		t.Fatalf("the pass after that wrote %s", got)
	}
}

func TestManifestSpansChunks(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	var recs []map[string]any
	for i := range 1250 {
		recs = append(recs, record(fmt.Sprintf("id-%04d", i), base))
	}
	n.set("users", recs...)
	h := start(t, n, map[string]any{"Dataset": []string{"users"}, "Page-Size": 250})
	if polls, _ := h.Drain(20); polls != 5 || len(h.RT.EntriesFor("n8n-users")) != 1250 {
		t.Fatalf("%d polls, %d entries", polls, len(h.RT.Entries()))
	}
	st := h.RT.State()
	if st["users/m1/0"] == "" || st["users/m1/1"] == "" {
		t.Fatalf("the manifest was not split into chunks: %d state keys", len(st))
	}
	for k, v := range st {
		if len(v) > 60000 {
			t.Errorf("state value %s is %d bytes", k, len(v))
		}
	}
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %d entries", len(h.RT.Entries()))
	}
	recs[1234] = record("id-1234", base.Add(time.Minute)) // in the second chunk
	if got := pass(t, restart(t, h, nil)); got != "id-1234" {
		t.Fatalf("pass after a restart and one change wrote %q", got)
	}
}

func TestAuthenticationAndRequests(t *testing.T) {
	now := time.Now()
	n := &instance{audit: map[string]any{"Instance Risk Report": map[string]any{"risk": "instance"}}}
	n.set("executions", execution("7", "success", now))
	h := start(t, n, map[string]any{"Dataset": []string{"executions", "audit"}})
	h.MustPoll()
	if len(n.keys) != 1 || n.keys[apiKey] != 2 {
		t.Fatalf("API keys sent: %v", n.keys)
	}
	// the audit is a POST with an empty object, executions are asked for without data
	if got := strings.Join(n.take(), " "); got != "POST /audit GET /executions?includeData=false&limit=100" {
		t.Fatalf("requests %s", got)
	}
	if len(n.posted) != 1 || n.posted[0] != "application/json {}" {
		t.Fatalf("posted %q", n.posted)
	}
	if strings.Contains(h.RT.Entries()[1].Data, "resultData") {
		t.Fatalf("execution data was collected without being asked for: %s", h.RT.Entries()[1].Data)
	}

	// a key n8n refuses is an error that names neither the key nor anything written
	bad := start(t, n, map[string]any{"Dataset": []string{"tags"}, "Api-Key": "wrong-key-value"})
	_, err := bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "wrong-key-value") {
		t.Fatalf("refused key: %v", err)
	}
	for _, l := range bad.RT.Logs() {
		if strings.Contains(fmt.Sprint(l), "wrong-key-value") {
			t.Fatalf("the key was logged: %v", l)
		}
	}
	if len(bad.RT.State()) != 0 || len(bad.RT.Entries()) != 0 {
		t.Fatalf("a refused key changed something: %v", bad.RT.State())
	}
	for _, r := range n.take() {
		if strings.Contains(r, "key") {
			t.Fatalf("the key is in a URL: %s", r)
		}
	}
}

func TestErrorLeavesCheckpointAndSiblingsAlone(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("tags", record("t1", base))
	n.set("workflows", record("w1", base), record("w2", base), record("w3", base))
	h := start(t, n, map[string]any{"Dataset": []string{"workflows", "tags"}, "Page-Size": 2})
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v with a page of workflows left", d)
	}
	before := h.RT.State()
	n.take()

	// the second page of workflows fails
	n.can("/workflows", answer{status: http.StatusInternalServerError})
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "Dataset workflows: GET /workflows failed with HTTP 500") {
		t.Fatalf("a 500 was not reported: %v", err)
	}
	if !maps.Equal(before, h.RT.State()) {
		t.Fatalf("a failed page moved a checkpoint:\n%v\n%v", before, h.RT.State())
	}
	if got := ids(t, h.RT.Entries()); got != "t1,w1,w2" {
		t.Fatalf("wrote %s", got)
	}
	if got := strings.Join(n.take(), " "); got != "GET /workflows?limit=2&cursor=o2" {
		t.Fatalf("requests %s", got)
	}
	// the next poll asks for that page again, and for nothing that had succeeded
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	if got := strings.Join(n.take(), " "); got != "GET /workflows?limit=2&cursor=o2" {
		t.Fatalf("requests of the retry: %s", got)
	}
	if got := ids(t, h.RT.Entries()); got != "t1,w1,w2,w3" {
		t.Fatalf("wrote %s", got)
	}

	// a dataset that fails on its first page does not stop the one after it
	n.can("/tags", answer{status: http.StatusBadGateway})
	h.RT.Reset()
	n.set("workflows", record("w1", base), record("w2", base), record("w3", base), record("w4", base))
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	if _, err = h.Poll(); err == nil || !strings.Contains(err.Error(), "Dataset tags") || strings.Contains(err.Error(), "workflows") {
		t.Fatalf("the failure of tags was not reported once workflows were done: %v", err)
	}
	if got := ids(t, h.RT.Entries()); got != "w4" {
		t.Fatalf("wrote %q", got)
	}
	if logs := h.RT.LogsAt("error"); len(logs) != 2 || logs[0].Msg != "n8n dataset collection failed" || logs[0].Fields["dataset"] != "tags" {
		t.Fatalf("logged %v", logs)
	}
}

func TestRateLimit(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("tags", record("t1", base))
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}})

	// a short Retry-After, here as a date, is waited out and the request sent again
	n.can("/tags", answer{status: http.StatusTooManyRequests, retryAfter: time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat)})
	began := time.Now()
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	// The lower bound is the point.  The upper one only has to tell a wait of a second or
	// two from one of a whole interval, and has to hold on a machine that is loading the
	// engine under the race detector with every other package's tests running beside it.
	if took := time.Since(began); took < 900*time.Millisecond || took > 20*time.Second {
		t.Fatalf("the poll took %v with a Retry-After of at most two seconds", took)
	}
	if got := n.take(); len(got) != 2 || ids(t, h.RT.Entries()) != "t1" {
		t.Fatalf("requests %v, entries %v", got, h.RT.Entries())
	}

	// a long one is not sat out inside a poll: the poll fails, and until the time n8n
	// named has come every poll asks to be called later without sending anything
	n.can("/tags", answer{status: http.StatusServiceUnavailable, retryAfter: "120"})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("a 503 was not reported: %v", err)
	}
	if d := h.MustPoll(); d < 100*time.Second || d > 120*time.Second {
		t.Fatalf("delay %v while n8n asked for 120 seconds", d)
	}
	if got := n.take(); len(got) != 1 {
		t.Fatalf("requests sent during the pause: %v", got)
	}
}

func TestUnavailableDatasetIsAWarning(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("tags", record("t1", base))
	n.set("variables", map[string]any{"id": "v1", "key": "ENV", "value": "prod"})
	h := start(t, n, map[string]any{"Dataset": []string{"variables", "tags", "projects"}})
	// variables need a licence this instance does not have, and it is too old for projects
	n.can("/variables", answer{status: http.StatusForbidden})
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	if got := ids(t, h.RT.Entries()); got != "t1" {
		t.Fatalf("wrote %s", got)
	}
	if warn, err := h.RT.Status(); warn != "n8n datasets unavailable: projects, variables" || err != nil {
		t.Fatalf("status %q, %v", warn, err)
	}
	if len(h.RT.LogsAt("warn")) != 2 || len(h.RT.LogsAt("error")) != 0 {
		t.Fatalf("logs %v", h.RT.Logs())
	}
	// the warning goes when the datasets are back
	n.set("projects", record("p1", base))
	if got := pass(t, h); got != "p1,v1" {
		t.Fatalf("wrote %q", got)
	}
	if warn, _ := h.RT.Status(); warn != "" {
		t.Fatalf("the warning was left standing: %q", warn)
	}
}

func TestTags(t *testing.T) {
	now := time.Now()
	all := []string{"audit", "credentials", "executions", "projects", "tags", "users", "variables", "workflows"}
	n := &instance{audit: map[string]any{"Database Risk Report": map[string]any{"risk": "database"}}}
	for _, name := range all[1:] {
		n.set(name, record(name+"-1", now))
	}
	h := start(t, n, map[string]any{"Dataset": all})
	if d := h.MustPoll(); d != interval {
		t.Fatalf("delay %v", d)
	}
	for _, name := range all {
		ents := h.RT.EntriesFor("n8n-" + name)
		if len(ents) != 1 || (name != "audit" && ids(t, ents) != name+"-1") {
			t.Errorf("tag n8n-%s has %+v", name, ents)
		}
	}
	if len(h.RT.Entries()) != len(all) {
		t.Fatalf("%d entries", len(h.RT.Entries()))
	}

	h = start(t, n, map[string]any{"Dataset": []string{"credentials", "tags"}, "Tag-Prefix": "auto"})
	h.MustPoll()
	if len(h.RT.EntriesFor("auto-credentials")) != 1 || len(h.RT.EntriesFor("auto-tags")) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	h = start(t, n, map[string]any{"Dataset": []string{"users"}, "Tag-Name": "one"})
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "one" {
		t.Fatalf("entries %+v", ents)
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	good := func(with map[string]any) map[string]any {
		vals := map[string]any{"Base-URL": "https://n8n.example.com/api/v1", "Api-Key": "k", "Dataset": []string{"tags"}}
		for k, v := range with {
			if vals[k] = v; v == nil {
				delete(vals, k)
			}
		}
		return vals
	}
	// what the manifest refuses, before any script runs
	for name, vals := range map[string]map[string]any{
		"no base URL":        good(map[string]any{"Base-URL": nil}),
		"no API key":         good(map[string]any{"Api-Key": nil}),
		"no dataset":         good(map[string]any{"Dataset": nil}),
		"unknown dataset":    good(map[string]any{"Dataset": []string{"tags", "folders"}}),
		"page size 0":        good(map[string]any{"Page-Size": 0}),
		"page size 251":      good(map[string]any{"Page-Size": 251}),
		"max pages 0":        good(map[string]any{"Max-Pages": 0}),
		"zero rate":          good(map[string]any{"Requests-Per-Minute": 0}),
		"interval 59":        good(map[string]any{"Request-Interval": 59}),
		"negative lookback":  good(map[string]any{"Lookback": -1}),
		"unknown variable":   good(map[string]any{"Credential-File": "/etc/key"}),
		"tag for two":        good(map[string]any{"Dataset": []string{"tags", "users"}, "Tag-Name": "one"}),
		"URL with a user":    good(map[string]any{"Base-URL": "https://user:pw@n8n.example.com/api/v1"}),
		"URL without a host": good(map[string]any{"Base-URL": "https:///api/v1"}),
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// what takes the script to refuse, which it does when it is loaded
	for want, vals := range map[string]map[string]any{
		"must end with /api/v1":                 good(map[string]any{"Base-URL": "https://n8n.example.com"}),
		"without credentials, query":            good(map[string]any{"Base-URL": "https://n8n.example.com/api/v1?x=1"}),
		"fragment or escaped characters":        good(map[string]any{"Base-URL": "https://n8n.example.com/a%2fb/api/v1"}),
		"Include-Execution-Data requires":       good(map[string]any{"Include-Execution-Data": true}),
		"only when Include-Execution-Data=true": good(map[string]any{"Dataset": []string{"executions"}, "Lookback": 5}),
	} {
		if _, err := jstest.Build(t, p, vals); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	for _, vals := range []map[string]any{
		good(map[string]any{"Base-URL": "n8n.example.com:5678/prefix/api/v1/"}),
		good(map[string]any{"Dataset": []string{"executions"}, "Include-Execution-Data": true, "Lookback": 720}),
	} {
		if _, err := jstest.Build(t, p, vals); err != nil {
			t.Errorf("%v: %v", vals, err)
		}
	}
	h := jstest.NewPlugin(t, p, good(map[string]any{"Dataset": []string{"workflows", "audit"}}))
	if tags := h.Config.Tags(); len(tags) != 2 || tags[0] != "n8n-audit" || tags[1] != "n8n-workflows" {
		t.Fatalf("tags %v", tags)
	}
}

func TestCredentialsAreScrubbed(t *testing.T) {
	n := &instance{}
	n.set("credentials", map[string]any{
		"id": "c1", "name": "Slack", "type": "slackApi", "updatedAt": "2026-03-04T05:06:07.000Z",
		"data":           map[string]any{"accessToken": "leak-1"},
		"ＡＰＩ_Ｋｅｙ":        "leak-2",
		"pass\u200bword": "leak-3",
		"shared":         []any{map[string]any{"role": "credential:owner", "Client-Secret": "leak-4", "project": map[string]any{"name": "Ops", "session.id": "leak-5"}}},
	})
	h := start(t, n, map[string]any{"Dataset": []string{"credentials"}})
	h.MustPoll()
	ents := h.RT.EntriesFor("n8n-credentials")
	if len(ents) != 1 || strings.Contains(ents[0].Data, "leak") {
		t.Fatalf("entries %+v", ents)
	}
	want := `{"id":"c1","name":"Slack","shared":[{"project":{"name":"Ops"},"role":"credential:owner"}],"type":"slackApi","updatedAt":"2026-03-04T05:06:07.000Z"}`
	if ents[0].Data != want {
		t.Fatalf("scrubbed record is %s", ents[0].Data)
	}
}

// A variable has an ID but nothing that says it changed, so it is told apart by a hash.
func TestRecordsWithoutUpdatedAt(t *testing.T) {
	n := &instance{}
	vars := []map[string]any{
		{"id": "v1", "key": "ENV", "value": "production", "type": "string"},
		{"id": "v2", "key": "REGION", "value": "eu", "type": "string"},
		{"key": "no id at all", "value": "x"},
	}
	n.set("variables", vars...)
	h := start(t, n, map[string]any{"Dataset": []string{"variables"}})
	began := time.Now().Add(-time.Second)
	h.MustPoll()
	ents := h.RT.EntriesFor("n8n-variables")
	if len(ents) != 3 || ents[0].TS.Before(began) {
		t.Fatalf("entries %+v", ents)
	}
	for k, v := range h.RT.State() {
		if strings.Contains(v, "production") {
			t.Fatalf("a variable's value is in state under %s: %s", k, v)
		}
	}
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %q", got)
	}
	// with nothing in memory the hashes are worked out again, and still match
	h = restart(t, h, nil)
	if got := pass(t, h); got != "" || len(h.RT.Entries()) != 0 {
		t.Fatalf("pass after a restart wrote %+v", h.RT.Entries())
	}
	vars[1] = map[string]any{"id": "v2", "key": "REGION", "value": "us", "type": "string"}
	vars[2] = map[string]any{"key": "no id at all", "value": "y"}
	if got := pass(t, h); got != "v2," || !strings.Contains(h.RT.Entries()[0].Data, `"us"`) {
		t.Fatalf("pass after two changes wrote %q", got)
	}
}

func TestEntryTimestamps(t *testing.T) {
	n := &instance{}
	n.set("tags",
		map[string]any{"id": "a", "updatedAt": "2026-03-04T05:06:07.123Z", "createdAt": "2026-01-01T00:00:00.000Z"},
		map[string]any{"id": "b", "updatedAt": "last tuesday", "createdAt": "2026-01-02T03:04:05+01:00"},
		map[string]any{"id": "c", "timestamp": 1767225600, "updatedAt": "2026-03-04T05:06:07.000Z"},
		map[string]any{"id": "d", "updatedAt": time.Now().Add(72 * time.Hour).UTC().Format(n8nTime)},
	)
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}})
	began := time.Now().Add(-time.Second)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 4 {
		t.Fatalf("%d entries", len(ents))
	}
	for i, want := range []time.Time{
		time.Date(2026, 3, 4, 5, 6, 7, 123000000, time.UTC),
		time.Date(2026, 1, 2, 2, 4, 5, 0, time.UTC),
		time.Unix(1767225600, 0),
	} {
		if !ents[i].TS.Equal(want) {
			t.Errorf("entry %d has timestamp %v, want %v", i, ents[i].TS, want)
		}
	}
	// a time that cannot be right is not used
	if ents[3].TS.Before(began) || ents[3].TS.After(time.Now().Add(time.Second)) {
		t.Errorf("entry 3 has timestamp %v", ents[3].TS)
	}
}

func TestAuditIsWrittenWhenItChanges(t *testing.T) {
	report := func(n int) map[string]any {
		return map[string]any{"Credentials Risk Report": map[string]any{"risk": "credentials", "sections": []any{
			map[string]any{"title": "Credentials not used in any workflow", "location": make([]int, n)}}}}
	}
	n := &instance{audit: report(1)}
	h := start(t, n, map[string]any{"Dataset": []string{"audit"}})
	h.MustPoll()
	ents := h.RT.EntriesFor("n8n-audit")
	if len(ents) != 1 || !strings.HasPrefix(ents[0].Data, `{"Credentials Risk Report":{"risk":"credentials"`) {
		t.Fatalf("entries %+v", ents)
	}
	if st := h.RT.State(); len(st) != 1 || len(st["audit/meta"]) != len(`{"digest":""}`)+64 {
		t.Fatalf("state %v", st)
	}
	h.MustPoll()
	h = restart(t, h, nil)
	h.MustPoll()
	if len(h.RT.Entries()) != 0 {
		t.Fatalf("an unchanged report was written again: %+v", h.RT.Entries())
	}
	// a report too long to hash in one go, and then nothing to report at all
	n.audit = report(17000)
	h.MustPoll()
	h.MustPoll()
	n.audit = []any{}
	h.MustPoll()
	if ents = h.RT.Entries(); len(ents) != 2 || len(ents[0].Data) < 34000 || ents[1].Data != "[]" {
		t.Fatalf("%d entries after two changes", len(ents))
	}
	n.can("/audit", answer{status: http.StatusOK, body: `"no"`})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "expected a JSON object") {
		t.Fatalf("a report that is not one was accepted: %v", err)
	}
}

func TestMalformedResponses(t *testing.T) {
	n := &instance{}
	n.set("tags")
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}})
	for _, body := range []string{
		`not json`, `[]`, `{"nextCursor":null}`, `{"data":{}}`, `{"data":[{"id":"t1"},7]}`,
		`{"data":[{"id":"t1"}],"error":{"message":"boom"}}`, `{"data":[{"id":"t1"}],"nextCursor":5}`, `{"data":[{"id":"t1"}],"nextCursor":" "}`,
	} {
		n.can("/tags", answer{status: http.StatusOK, body: body})
		if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "Dataset tags: ") {
			t.Errorf("%s: accepted: %v", body, err)
		} else if strings.Contains(err.Error(), "boom") || strings.Contains(err.Error(), "not json") {
			t.Errorf("%s: the response is quoted in the error: %v", body, err)
		}
	}
	if len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
		t.Fatalf("a malformed response was acted on: %+v %v", h.RT.Entries(), h.RT.State())
	}
	// a cursor that leads back to itself is caught before its page is written twice
	page := `{"data":[{"id":"t1","updatedAt":"2026-03-04T05:06:07.000Z"}],"nextCursor":"again"}`
	n.can("/tags", answer{status: http.StatusOK, body: page}, answer{status: http.StatusOK, body: page})
	h.MustPoll()
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "repeated pagination cursor") {
		t.Fatalf("a repeated cursor was followed: %v", err)
	}
	if got := ids(t, h.RT.Entries()); got != "t1" {
		t.Fatalf("wrote %s", got)
	}
}

func TestMaxPagesAndRefusedCursor(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	n.set("tags", record("t1", base), record("t2", base), record("t3", base))
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}, "Page-Size": 1, "Max-Pages": 2})
	h.MustPoll()
	h.MustPoll()
	for range 2 {
		// the listing starts over, and what it wrote the first time is not written again
		if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "exceeded Max-Pages=2") {
			t.Fatalf("a third page was fetched: %v", err)
		}
		h.MustPoll()
		h.MustPoll()
	}
	if got := ids(t, h.RT.Entries()); got != "t1,t2" || len(n.take()) != 6 {
		t.Fatalf("wrote %s", got)
	}

	// a cursor n8n refuses does not stop the dataset for good either
	h = start(t, n, map[string]any{"Dataset": []string{"tags"}, "Page-Size": 2})
	h.MustPoll()
	n.take()
	n.can("/tags", answer{status: http.StatusBadRequest, body: `{"message":"An invalid cursor was provided"}`})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("a refused cursor was not reported: %v", err)
	}
	h.Drain(5)
	if got := strings.Join(n.take(), " "); got != "GET /tags?limit=2&cursor=o2 GET /tags?limit=2 GET /tags?limit=2&cursor=o2" {
		t.Fatalf("requests %s", got)
	}
	if got := ids(t, h.RT.Entries()); got != "t1,t2,t3" {
		t.Fatalf("wrote %s", got)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var elsewhere int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer other.Close()
	n := &instance{}
	n.set("tags")
	n.can("/tags", answer{status: http.StatusFound, location: other.URL + "/api/v1/tags"})
	h := start(t, n, map[string]any{"Dataset": []string{"tags"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("a redirect was not reported: %v", err)
	}
	if elsewhere != 0 {
		t.Fatal("the API key was sent after a redirect")
	}
}

func TestPageTooLargeIsFetchedInSmallerPages(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	n := &instance{}
	var recs []map[string]any
	for i := 1; i <= 4; i++ {
		rec := record(fmt.Sprintf("w%d", i), base)
		rec["nodes"] = strings.Repeat("n", 300)
		recs = append(recs, rec)
	}
	n.set("workflows", recs...)
	h := start(t, n, map[string]any{"Dataset": []string{"workflows"}, "Page-Size": 4}, smallResponses(1200))
	if polls, _ := h.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	if got := strings.Join(n.take(), " "); got != "GET /workflows?limit=4 GET /workflows?limit=2 GET /workflows?limit=2&cursor=o2" {
		t.Fatalf("requests %s", got)
	}
	if got := ids(t, h.RT.Entries()); got != "w1,w2,w3,w4" || len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("wrote %s, warned %v", got, h.RT.LogsAt("warn"))
	}
	// the next pass tries the full page again, and writes nothing twice
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %s", got)
	}
	// one record that is too large by itself cannot be collected, and that is an error
	recs[2]["nodes"] = strings.Repeat("n", 1300)
	var err error
	for range 10 {
		if _, err = h.Poll(); err != nil {
			break
		}
	}
	if err == nil || !strings.Contains(err.Error(), "a single record is larger than the response size limit") {
		t.Fatalf("an oversized record was not reported: %v", err)
	}
}

func TestExecutionMetadataFollowsLifeCycle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	n := &instance{}
	waiting := execution("12", "waiting", now.Add(-2*time.Minute))
	waiting["waitTill"] = now.Add(time.Hour).Format(n8nTime)
	n.set("executions", execution("13", "running", now.Add(-10*time.Second)), waiting, execution("11", "error", now.Add(-3*time.Minute)))
	h := start(t, n, map[string]any{"Dataset": []string{"executions"}})
	h.MustPoll()
	ents := h.RT.EntriesFor("n8n-executions")
	// n8n leaves a running execution out of the list
	if got := ids(t, ents); got != "12,11" || !ents[0].TS.Equal(now.Add(-2*time.Minute)) {
		t.Fatalf("wrote %s at %v", got, ents[0].TS)
	}
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %s", got)
	}
	// both finish: each is written once more, as it is now
	n.set("executions", execution("13", "success", now.Add(-10*time.Second)), execution("12", "success", now.Add(-2*time.Minute)), execution("11", "error", now.Add(-3*time.Minute)))
	if got := pass(t, h); got != "13,12" || !strings.Contains(h.RT.Entries()[1].Data, `"status":"success"`) {
		t.Fatalf("pass after two executions finished wrote %q", got)
	}
	if got := pass(t, restart(t, h, nil)); got != "" {
		t.Fatalf("pass after a restart wrote %s", got)
	}
	// asking for execution data is a different collection, with a manifest of its own
	h = restart(t, h, map[string]any{"Include-Execution-Data": true})
	if got := pass(t, h); got != "13,12,11" || !strings.Contains(h.RT.Entries()[0].Data, "node of 13") {
		t.Fatalf("first pass with data wrote %q", got)
	}
}

func TestExecutionsWithData(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	n := &instance{}
	n.set("executions",
		execution("20", "success", now.Add(-30*time.Second)),
		execution("19", "running", now.Add(-time.Minute)),
		execution("18", "waiting", now.Add(-2*time.Hour)), // started long before any window
		execution("17", "waiting", now.Add(-2*time.Minute)),
		execution("11", "success", now.Add(-3*time.Hour)),
	)
	h := start(t, n, map[string]any{"Dataset": []string{"executions"}, "Include-Execution-Data": true})

	// four probes for open executions, the window, and the pass is complete
	polls, delay := h.Drain(20)
	if polls != 6 || delay != interval {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	reqs := n.take()
	for i, status := range []string{"new", "running", "unknown", "waiting"} {
		if reqs[i] != "GET /executions?includeData=false&status="+status+"&limit=100" {
			t.Fatalf("probe %d was %s", i, reqs[i])
		}
	}
	window, err := url.Parse(strings.TrimPrefix(reqs[4], "GET "))
	if err != nil || len(reqs) != 5 || window.Path != "/executions" || window.Query().Get("includeData") != "true" || window.Query().Get("limit") != "100" {
		t.Fatalf("requests %v", reqs)
	}
	after, _ := time.Parse(n8nTime, window.Query().Get("startedAfter"))
	before, _ := time.Parse(n8nTime, window.Query().Get("startedBefore"))
	// the first window is one Request-Interval long and ends at n8n's own clock
	if d := before.Sub(after); d != interval+time.Second || before.After(time.Now()) || before.Before(now.Add(-time.Second)) {
		t.Fatalf("window from %v to %v", after, before)
	}
	// only the execution that has finished is written, and with its data
	ents := h.RT.EntriesFor("n8n-executions")
	if got := ids(t, ents); got != "20" || !strings.Contains(ents[0].Data, "node of 20") || !ents[0].TS.Equal(now.Add(-30*time.Second)) {
		t.Fatalf("wrote %s: %+v", got, ents)
	}
	st := h.RT.State()
	if !strings.Contains(st["executions/meta"], `"hw":"`+before.Format(n8nTime)+`"`) || !strings.Contains(st["executions/a1"], `"ids":["19","18","17"]`) {
		t.Fatalf("state %v", st)
	}

	// 19 finishes inside the next window, 18 outside of it and has to be fetched by ID,
	// 17 is still waiting.  20 is in the overlap of the two windows and is not written again.
	n.set("executions",
		execution("20", "success", now.Add(-30*time.Second)),
		execution("19", "success", now.Add(-time.Minute)),
		execution("18", "success", now.Add(-2*time.Hour)),
		execution("17", "waiting", now.Add(-2*time.Minute)),
	)
	h.RT.Reset()
	if polls, _ = h.Drain(20); polls != 7 {
		t.Fatalf("%d polls", polls)
	}
	reqs = n.take()
	if len(reqs) != 6 || reqs[5] != "GET /executions/18?includeData=true" || !strings.Contains(reqs[4], "startedAfter="+url.QueryEscape(before.Add(-interval).Format(n8nTime))) {
		t.Fatalf("requests %v", reqs)
	}
	ents = h.RT.Entries()
	if got := ids(t, ents); got != "19,18" || !strings.Contains(ents[1].Data, "node of 18") {
		t.Fatalf("second pass wrote %q", got)
	}
	if st = h.RT.State(); !strings.Contains(st["executions/a0"], `"ids":["17"]`) {
		t.Fatalf("state %v", st)
	}

	// 17 is deleted before it is collected: a warning, and it is not asked for again
	n.set("executions", execution("20", "success", now.Add(-30*time.Second)))
	h = restart(t, h, nil)
	if got := pass(t, h); got != "" || len(h.RT.LogsAt("warn")) != 1 || h.RT.LogsAt("warn")[0].Fields["execution_id"] != "17" {
		t.Fatalf("wrote %q, warned %v", got, h.RT.LogsAt("warn"))
	}
	n.take()
	if got := pass(t, h); got != "" || len(n.take()) != 5 || len(h.RT.LogsAt("warn")) != 0 {
		t.Fatalf("wrote %q", got)
	}
}

func TestExecutionsWithDataLookbackAndRefusals(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	n := &instance{}
	n.set("executions",
		execution("31", "running", now.Add(-4*time.Hour)),
		execution("30", "success", now.Add(-2*time.Hour)),
		execution("29", "success", now.Add(-5*time.Hour)),
	)
	h := start(t, n, map[string]any{"Dataset": []string{"executions"}, "Include-Execution-Data": true, "Lookback": 3})
	if got := pass(t, h); got != "30" {
		t.Fatalf("a first pass looking back three hours wrote %q", got)
	}
	// Lookback is for the first pass only: raising it later brings nothing back
	h = restart(t, h, map[string]any{"Lookback": 6})
	if got := pass(t, h); got != "" {
		t.Fatalf("a later pass with a longer lookback wrote %q", got)
	}

	// the open execution finishes but may not be read: that is an error, not a dataset
	// that is unavailable, and it stays owed
	n.set("executions", execution("31", "success", now.Add(-4*time.Hour)))
	n.can("/executions/31", answer{status: http.StatusForbidden})
	h.RT.Reset()
	var err error
	for range 10 {
		if _, err = h.Poll(); err != nil {
			break
		}
	}
	if err == nil || !strings.Contains(err.Error(), "detail of execution 31 was refused with HTTP 403") {
		t.Fatalf("a refused execution was not reported: %v", err)
	}
	if warn, _ := h.RT.Status(); warn != "" {
		t.Fatalf("status %q", warn)
	}
	if got := pass(t, h); got != "31" {
		t.Fatalf("the retry wrote %q", got)
	}

	// a clock that is a day out cannot be used to place a window
	n.date = time.Now().Add(48 * time.Hour).UTC().Format(http.TimeFormat)
	if _, err = h.Poll(); err == nil || !strings.Contains(err.Error(), "clock differs") {
		t.Fatalf("a clock two days ahead was accepted: %v", err)
	}
}

func TestOversizedExecutionIsMarked(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	n := &instance{}
	huge := execution("41", "success", now.Add(-time.Minute))
	huge["data"] = strings.Repeat("d", 2000)
	n.set("executions", execution("42", "success", now.Add(-30*time.Second)), huge, execution("40", "error", now.Add(-2*time.Minute)))
	h := start(t, n, map[string]any{"Dataset": []string{"executions"}, "Include-Execution-Data": true, "Page-Size": 2}, smallResponses(1200))
	h.Drain(30)
	ents := h.RT.EntriesFor("n8n-executions")
	if got := ids(t, ents); got != "42,41,40" {
		t.Fatalf("wrote %s", got)
	}
	want := `{"id":"41","status":"success","_gravwell":{"reason":"n8n execution exceeds the response size limit"}}`
	if ents[1].Data != want || !ents[1].TS.Equal(now.Add(-time.Minute)) || !strings.Contains(ents[2].Data, "node of 40") {
		t.Fatalf("entries %+v", ents[1:])
	}
	if got := pass(t, h); got != "" {
		t.Fatalf("second pass wrote %s", got)
	}
}
