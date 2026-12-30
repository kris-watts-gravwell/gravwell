/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package hubspot

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	auditPath    = "/account-info/v3/activity/audit-logs"
	loginPath    = "/account-info/v3/activity/login"
	securityPath = "/account-info/v3/activity/security"

	hubTime = "2006-01-02T15:04:05.000Z" // the form HubSpot's examples show times in
)

// timeField is the member of a record that holds its time, and params the query
// parameters HubSpot documents, per API.  The stand in refuses any other parameter.
var (
	timeField = map[string]string{auditPath: "occurredAt", loginPath: "loginAt", securityPath: "createdAt"}
	params    = map[string][]string{
		auditPath:    {"limit", "after", "occurredAfter", "occurredBefore"},
		loginPath:    {"limit", "after"},
		securityPath: {"limit", "after", "fromTimestamp", "toTimestamp"},
	}
)

type request struct {
	path string
	q    url.Values
}

// String is the request without its time filters, which change from run to run.
func (r request) String() string {
	q := url.Values{}
	for k, v := range r.q {
		if k == "limit" || k == "after" {
			q[k] = v
		}
	}
	return r.path + "?" + q.Encode()
}

// hub is a stand in for the HubSpot API.  What it does is what the documentation says
// where it says anything, and a guess where it does not: the cursor is an offset, time
// bounds are inclusive unless exclusive is set, and records come newest first unless
// oldestFirst is set.
type hub struct {
	mu          sync.Mutex
	url         string
	recs        map[string][]map[string]any // by path, newest first
	oldestFirst bool
	exclusive   bool
	requests    []request
	auth        []string            // the Authorization header of every request
	before      func(n int, h *hub) // called with the lock held before request n is answered
	refuse      map[string]int      // paths that are always answered with this status
	failNext    int                 // answer this many requests with a 500
	dropNext    int                 // drop the connection on this many requests
	staleNext   int                 // answer this many requests that carry a cursor with a 400
	limitNext   int                 // answer this many requests with a 429
	limitPolicy string
	limitHeader http.Header
}

func hubError(w http.ResponseWriter, status int, category, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"status": "error", "message": message, "category": category,
		"correlationId": "aeb5f871-7f07-4993-9211-075dc63e7cbf"})
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := r.URL.Query()
	h.requests = append(h.requests, request{path: r.URL.Path, q: q})
	h.auth = append(h.auth, r.Header.Get("Authorization"))
	if h.before != nil {
		h.before(len(h.requests), h)
	}
	if h.dropNext > 0 {
		h.dropNext--
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		hubError(w, http.StatusUnauthorized, "INVALID_AUTHENTICATION", "Authentication credentials not found.")
		return
	}
	if h.limitNext > 0 {
		h.limitNext--
		for k, v := range h.limitHeader {
			w.Header()[k] = v
		}
		w.WriteHeader(http.StatusTooManyRequests)
		// the body the usage guidelines show for a 429
		json.NewEncoder(w).Encode(map[string]any{"status": "error", "message": "You have reached your " + strings.ToLower(h.limitPolicy) + " limit.",
			"errorType": "RATE_LIMIT", "correlationId": "c033cdaa-2c40-4a64-ae48-b4cec88dad24", "policyName": h.limitPolicy,
			"requestId": "3d3e35b7-0dae-4b9f-a6e3-9c230cbcf8dd"})
		return
	}
	if h.failNext > 0 {
		h.failNext--
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if status := h.refuse[r.URL.Path]; status != 0 {
		hubError(w, status, "MISSING_SCOPES", "This app hasn't been granted all required scopes to make this call.")
		return
	}
	field, ok := timeField[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	for k := range q {
		if !slices.Contains(params[r.URL.Path], k) {
			hubError(w, http.StatusBadRequest, "VALIDATION_ERROR", "unknown parameter "+k)
			return
		}
	}
	if q.Has("after") && h.staleNext > 0 {
		h.staleNext--
		hubError(w, http.StatusBadRequest, "VALIDATION_ERROR", "invalid paging cursor")
		return
	}
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 || limit > 200 {
		hubError(w, http.StatusBadRequest, "VALIDATION_ERROR", "limit")
		return
	}
	// the time filters: ISO 8601 for the audit log, epoch milliseconds for security
	var from, to time.Time
	for name, dst := range map[string]*time.Time{"occurredAfter": &from, "occurredBefore": &to, "fromTimestamp": &from, "toTimestamp": &to} {
		if !q.Has(name) {
			continue
		}
		if strings.HasPrefix(name, "occurred") {
			*dst, err = time.Parse(time.RFC3339Nano, q.Get(name))
		} else {
			var ms int64
			if ms, err = strconv.ParseInt(q.Get(name), 10, 64); err == nil && ms < 1e12 {
				err = fmt.Errorf("%d is not a time in milliseconds", ms)
			}
			*dst = time.UnixMilli(ms)
		}
		if err != nil {
			hubError(w, http.StatusBadRequest, "VALIDATION_ERROR", name+": "+err.Error())
			return
		}
	}
	var all []map[string]any
	for _, rec := range h.recs[r.URL.Path] {
		at, _ := time.Parse(hubTime, fmt.Sprint(rec[field]))
		if !from.IsZero() && (at.Before(from) || h.exclusive && at.Equal(from)) {
			continue
		}
		if !to.IsZero() && (at.After(to) || h.exclusive && at.Equal(to)) {
			continue
		}
		all = append(all, rec)
	}
	if h.oldestFirst {
		slices.Reverse(all)
	}
	start, _ := strconv.Atoi(q.Get("after"))
	start = min(start, len(all))
	end := min(start+limit, len(all))
	resp := map[string]any{"results": all[start:end]}
	if end < len(all) {
		resp["paging"] = map[string]any{"next": map[string]any{"after": strconv.Itoa(end),
			"link": "https://api.hubapi.com" + r.URL.Path + "?after=" + strconv.Itoa(end)}}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// add puts records, given oldest first, at the top of an API's list.
func (h *hub) add(path string, recs ...map[string]any) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addLocked(path, recs...)
}

func (h *hub) addLocked(path string, recs ...map[string]any) {
	if h.recs == nil {
		h.recs = map[string][]map[string]any{}
	}
	for _, rec := range recs {
		h.recs[path] = append([]map[string]any{rec}, h.recs[path]...)
	}
}

func (h *hub) set(fn func(h *hub)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fn(h)
}

// reqs returns the requests made since the last call.
func (h *hub) reqs() []request {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.requests
	h.requests = nil
	return out
}

func auditRec(id string, at time.Time) map[string]any {
	return map[string]any{"id": id, "category": "CRM_OBJECT", "subCategory": "CONTACT", "action": "CREATE", "targetObjectId": "97742230563",
		"occurredAt": at.UTC().Format(hubTime), "actingUser": map[string]any{"userId": 89274502, "userEmail": "mark.scout@example.com"}}
}

func loginRec(id string, at time.Time) map[string]any {
	return map[string]any{"id": id, "loginAt": at.UTC().Format(hubTime), "userId": 89274502, "email": "mark.scout@example.com",
		"loginSucceeded": true, "ipAddress": "192.0.2.90", "location": "new jersey, united states", "userAgent": "Mozilla/5.0",
		"countryCode": "us", "regionCode": "nj"}
}

func securityRec(id string, at time.Time) map[string]any {
	return map[string]any{"id": id, "createdAt": at.UTC().Format(hubTime), "userId": 89274502, "type": "INSTALL_INTEGRATION",
		"actingUser": "mark.scout@example.com", "objectId": "7615143", "infoUrl": nil, "location": "new jersey, united states",
		"ipAddress": "192.0.2.90", "countryCode": "us", "regionCode": "nj"}
}

// start runs the plugin against h.  A second call for the same hub uses the same server,
// which is how a test restarts the plugin.
func start(t *testing.T, h *hub, values map[string]any) *jstest.Harness {
	t.Helper()
	if h.url == "" {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		h.url = srv.URL
	}
	vals := map[string]any{"Base-URL": h.url, "Access-Token": "tok", "Requests-Per-Minute": 6000, "Event-Delay": 0, "Lookback": 1, "Page-Size": 2}
	for k, v := range values {
		vals[k] = v
	}
	return jstest.New(t, ".", vals)
}

// ids returns the id of every entry, in the order they were written.
func ids(t *testing.T, ents []jstest.Entry) string {
	t.Helper()
	var out []string
	for _, e := range ents {
		var rec struct{ ID string }
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatalf("entry is not JSON: %v: %s", err, e.Data)
		}
		out = append(out, rec.ID)
	}
	return strings.Join(out, " ")
}

func list(reqs []request) string {
	var out []string
	for _, r := range reqs {
		out = append(out, r.String())
	}
	return strings.Join(out, " ")
}

// checkpoint reads the checkpoint of one API.
func checkpoint(t *testing.T, h *jstest.Harness, api string) (st struct {
	From, To time.Time
	After    string
	IDs      []string
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(h.RT.State()[api]), &st); err != nil {
		t.Fatalf("%s checkpoint %q: %v", api, h.RT.State()[api], err)
	}
	return
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func TestAuditPageAndResume(t *testing.T) {
	t0 := now()
	h := &hub{}
	h.add(auditPath, auditRec("too-old", t0.Add(-2*time.Hour)))
	for i := 1; i <= 5; i++ {
		h.add(auditPath, auditRec(fmt.Sprintf("a%d", i), t0.Add(time.Duration(i-10)*time.Minute+time.Duration(i)*time.Millisecond)))
	}
	p := start(t, h, map[string]any{"Api": []string{"audit"}, "Request-Interval": 45})

	polls, delay := p.Drain(10)
	if polls != 3 || delay != 45*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	reqs := h.reqs()
	if got := list(reqs); got != auditPath+"?limit=2 "+auditPath+"?after=2&limit=2 "+auditPath+"?after=4&limit=2" {
		t.Fatalf("requests %v", got)
	}
	// every page of the run asks for the same window: the lookback to the time it began
	after, err := time.Parse(time.RFC3339Nano, reqs[0].q.Get("occurredAfter"))
	before, err2 := time.Parse(time.RFC3339Nano, reqs[0].q.Get("occurredBefore"))
	if err != nil || err2 != nil || after.Before(t0.Add(-time.Hour-time.Second)) || after.After(t0.Add(-time.Hour+time.Minute)) || before.Before(t0) {
		t.Fatalf("window %v", reqs[0].q)
	}
	for _, r := range reqs[1:] {
		if r.q.Get("occurredAfter") != reqs[0].q.Get("occurredAfter") || r.q.Get("occurredBefore") != reqs[0].q.Get("occurredBefore") {
			t.Fatalf("window moved during the run: %v", r.q)
		}
	}
	ents := p.RT.EntriesFor("hubspot-audit")
	if got := ids(t, ents); got != "a5 a4 a3 a2 a1" || len(p.RT.Entries()) != 5 {
		t.Fatalf("ingested %q", got)
	}
	for i, e := range ents {
		n := 5 - i
		var got, want any
		json.Unmarshal([]byte(e.Data), &got)
		raw, _ := json.Marshal(auditRec(fmt.Sprintf("a%d", n), t0.Add(time.Duration(n-10)*time.Minute+time.Duration(n)*time.Millisecond)))
		json.Unmarshal(raw, &want)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("entry %d is not the record HubSpot sent: %s", i, e.Data)
		}
		if !e.TS.Equal(t0.Add(time.Duration(n-10)*time.Minute + time.Duration(n)*time.Millisecond)) {
			t.Errorf("entry %d timestamp %v", i, e.TS)
		}
	}
	// between runs the checkpoint is where the next one starts and nothing else
	st := checkpoint(t, p, "audit")
	if len(p.RT.State()) != 1 || st.From.Before(t0) || !st.To.IsZero() || st.After != "" || len(st.IDs) != 0 {
		t.Fatalf("state %v", p.RT.State())
	}

	// nothing new: one request, from where the last run ended, and no entries
	p.RT.Reset()
	time.Sleep(5 * time.Millisecond)
	if d := p.MustPoll(); d != 45*time.Second {
		t.Fatalf("delay %v", d)
	}
	reqs = h.reqs()
	if len(reqs) != 1 || reqs[0].q.Get("occurredAfter") != st.From.Add(-time.Millisecond).Format(hubTime) || reqs[0].q.Has("after") {
		t.Fatalf("requests %v", reqs)
	}
	if n := len(p.RT.Entries()); n != 0 {
		t.Fatalf("%d entries with nothing new", n)
	}
	// a new record is picked up by the next run, and only it
	h.add(auditPath, auditRec("a6", now()))
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "a6" {
		t.Fatalf("ingested %q", got)
	}
}

// A run that was under way when the plugin stopped is taken up from its checkpoint.
func TestResumeAfterRestart(t *testing.T) {
	t0 := now()
	h := &hub{}
	for i := 1; i <= 5; i++ {
		h.add(auditPath, auditRec(fmt.Sprintf("a%d", i), t0.Add(time.Duration(i-10)*time.Minute)))
	}
	p := start(t, h, map[string]any{"Api": []string{"audit"}})
	if d := p.MustPoll(); d != 0 {
		t.Fatalf("delay %v with pages pending", d)
	}
	st := checkpoint(t, p, "audit")
	if st.After != "2" || st.To.Before(t0) || strings.Join(st.IDs, " ") != "a5 a4" {
		t.Fatalf("state %v", p.RT.State())
	}
	first := h.reqs()[0]
	// a record that arrives while the plugin is down is left for the run after this one
	h.add(auditPath, auditRec("a6", now().Add(time.Millisecond)))
	time.Sleep(5 * time.Millisecond)

	p2 := start(t, h, map[string]any{"Api": []string{"audit"}})
	p2.RT.SetState("audit", p.RT.State()["audit"])
	if polls, _ := p2.Drain(10); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	reqs := h.reqs()
	if got := list(reqs); got != auditPath+"?after=2&limit=2 "+auditPath+"?after=4&limit=2" {
		t.Fatalf("requests %v", got)
	}
	if reqs[0].q.Get("occurredBefore") != first.q.Get("occurredBefore") || reqs[0].q.Get("occurredAfter") != first.q.Get("occurredAfter") {
		t.Fatalf("the run was resumed with another window: %v", reqs[0].q)
	}
	if got := ids(t, p2.RT.Entries()); got != "a3 a2 a1" {
		t.Fatalf("ingested %q after the restart", got)
	}
	if got := checkpoint(t, p2, "audit"); !got.From.Equal(st.To) || got.After != "" {
		t.Fatalf("state %v", p2.RT.State())
	}
	p2.RT.Reset()
	p2.Drain(10)
	if got := ids(t, p2.RT.Entries()); got != "a6" {
		t.Fatalf("ingested %q in the next run", got)
	}
}

// A record is written by exactly one run whether HubSpot's time bounds turn out to be
// inclusive or exclusive.
func TestWindowBounds(t *testing.T) {
	for _, exclusive := range []bool{false, true} {
		t.Run(fmt.Sprintf("exclusive=%v", exclusive), func(t *testing.T) {
			for path, api := range map[string]string{auditPath: "audit", securityPath: "security"} {
				mk := auditRec
				if api == "security" {
					mk = securityRec
				}
				h := &hub{exclusive: exclusive}
				h.add(path, mk("r1", now().Add(-time.Minute)))
				p := start(t, h, map[string]any{"Api": []string{api}})
				p.Drain(10)
				edge := checkpoint(t, p, api).From
				// one record a millisecond before the run ended, one at the very
				// millisecond it ended and one after
				h.add(path, mk("before", edge.Add(-time.Millisecond)), mk("edge", edge), mk("after", edge.Add(time.Millisecond)))
				time.Sleep(5 * time.Millisecond)
				p.Drain(10)
				// "before" is what the Event-Delay is for: it belonged to a run that is over
				if got := ids(t, p.RT.Entries()); got != "r1 after edge" {
					t.Fatalf("%s: ingested %q", api, got)
				}
				for range 2 {
					time.Sleep(2 * time.Millisecond)
					p.Drain(10)
				}
				if got := ids(t, p.RT.Entries()); got != "r1 after edge" {
					t.Fatalf("%s: ingested %q after two more runs", api, got)
				}
			}
		})
	}
}

func TestEventDelay(t *testing.T) {
	t0 := now()
	h := &hub{}
	h.add(auditPath, auditRec("settled", t0.Add(-10*time.Second)), auditRec("fresh", t0.Add(-time.Second)))
	h.add(loginPath, loginRec("settled", t0.Add(-10*time.Second)), loginRec("fresh", t0.Add(-time.Second)))
	p := start(t, h, map[string]any{"Api": []string{"audit", "login"}, "Event-Delay": 5})
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "settled settled" {
		t.Fatalf("ingested %q", got)
	}
	for _, api := range []string{"audit", "login"} {
		if from := checkpoint(t, p, api).From; from.Before(t0.Add(-5*time.Second)) || from.After(now().Add(-5*time.Second)) {
			t.Fatalf("%s run ended at %v", api, from)
		}
	}
	before, _ := time.Parse(time.RFC3339Nano, h.reqs()[0].q.Get("occurredBefore"))
	if before.After(now().Add(-5 * time.Second).Add(time.Millisecond)) {
		t.Fatalf("asked for records up to %v", before)
	}
	// once the delay has passed, which here is a restart without one, the record that
	// was held back is written
	p2 := start(t, h, map[string]any{"Api": []string{"audit", "login"}})
	for k, v := range p.RT.State() {
		p2.RT.SetState(k, v)
	}
	p2.Drain(10)
	if got := ids(t, p2.RT.Entries()); got != "fresh fresh" {
		t.Fatalf("ingested %q", got)
	}
}

// Login activity has no time filter.  It is read from the top, and a run ends at the
// first page of records it has all seen before.
func TestLoginPageAndResume(t *testing.T) {
	t0 := now()
	h := &hub{}
	for i := 1; i <= 10; i++ {
		h.add(loginPath, loginRec(fmt.Sprintf("old%d", i), t0.Add(time.Duration(i-100)*time.Hour)))
	}
	for i := 1; i <= 4; i++ {
		h.add(loginPath, loginRec(fmt.Sprintf("l%d", i), t0.Add(time.Duration(i-10)*time.Minute)))
	}
	p := start(t, h, map[string]any{"Api": []string{"login"}})
	if polls, _ := p.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	// the third page is all from before the lookback, and the other four are not fetched
	if got := list(h.reqs()); got != loginPath+"?limit=2 "+loginPath+"?after=2&limit=2 "+loginPath+"?after=4&limit=2" {
		t.Fatalf("requests %v", got)
	}
	ents := p.RT.EntriesFor("hubspot-login")
	if got := ids(t, ents); got != "l4 l3 l2 l1" || len(p.RT.Entries()) != 4 {
		t.Fatalf("ingested %q", got)
	}
	if !ents[0].TS.Equal(t0.Add(-6 * time.Minute)) {
		t.Fatalf("timestamp %v", ents[0].TS)
	}

	// nothing new: the first page is enough to know
	p.RT.Reset()
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if got := list(h.reqs()); got != loginPath+"?limit=2" || len(p.RT.Entries()) != 0 {
		t.Fatalf("requests %v, entries %+v", got, p.RT.Entries())
	}
	// three new logins: the record that shares a page with them is not written again,
	// and the page after it ends the run
	h.add(loginPath, loginRec("l5", now()), loginRec("l6", now()), loginRec("l7", now()))
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if got := list(h.reqs()); got != loginPath+"?limit=2 "+loginPath+"?after=2&limit=2 "+loginPath+"?after=4&limit=2" {
		t.Fatalf("requests %v", got)
	}
	if got := ids(t, p.RT.Entries()); got != "l7 l6 l5" {
		t.Fatalf("ingested %q", got)
	}
}

// Nothing documents the order records come in.  Oldest first costs a read of every page
// on every run, and loses and repeats nothing.
func TestLoginOldestFirst(t *testing.T) {
	t0 := now()
	h := &hub{oldestFirst: true}
	h.add(loginPath, loginRec("old1", t0.Add(-50*time.Hour)), loginRec("old2", t0.Add(-49*time.Hour)), loginRec("old3", t0.Add(-48*time.Hour)))
	h.add(loginPath, loginRec("l1", t0.Add(-3*time.Minute)), loginRec("l2", t0.Add(-2*time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"login"}})
	if polls, _ := p.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	if got := ids(t, p.RT.Entries()); got != "l1 l2" {
		t.Fatalf("ingested %q", got)
	}
	h.add(loginPath, loginRec("l3", now()))
	time.Sleep(5 * time.Millisecond)
	if polls, _ := p.Drain(10); polls != 3 {
		t.Fatalf("%d polls in the second run", polls)
	}
	if got := ids(t, p.RT.Entries()); got != "l1 l2 l3" {
		t.Fatalf("ingested %q", got)
	}
}

// A login that arrives while a run is paging moves every record down one place when the
// cursor is an offset, so the next page starts with a record the last one ended with.
func TestLoginArrivingMidRun(t *testing.T) {
	t0 := now()
	h := &hub{}
	for i := 1; i <= 5; i++ {
		h.add(loginPath, loginRec(fmt.Sprintf("l%d", i), t0.Add(time.Duration(i-10)*time.Minute)))
	}
	h.before = func(n int, h *hub) {
		if n == 2 || n == 3 {
			h.addLocked(loginPath, loginRec(fmt.Sprintf("late%d", n), time.Now().UTC()))
		}
	}
	p := start(t, h, map[string]any{"Api": []string{"login"}})
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "l5 l4 l3 l2 l1" {
		t.Fatalf("ingested %q", got)
	}
	// and the two that arrived are written by the run after
	p.RT.Reset()
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "late3 late2" {
		t.Fatalf("ingested %q", got)
	}
}

func TestSecurity(t *testing.T) {
	t0 := now()
	h := &hub{}
	big := securityRec("s1", t0.Add(-3*time.Minute))
	big["objectId"] = uint64(9007199254740993) // not a number JavaScript can hold
	h.add(securityPath, securityRec("too-old", t0.Add(-2*time.Hour)), big, securityRec("s2", t0.Add(-2*time.Minute)), securityRec("s3", t0.Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"security"}})
	if polls, _ := p.Drain(10); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	reqs := h.reqs()
	if got := list(reqs); got != securityPath+"?limit=2 "+securityPath+"?after=2&limit=2" {
		t.Fatalf("requests %v", got)
	}
	// the window is in epoch milliseconds
	from, err := strconv.ParseInt(reqs[0].q.Get("fromTimestamp"), 10, 64)
	to, err2 := strconv.ParseInt(reqs[0].q.Get("toTimestamp"), 10, 64)
	if err != nil || err2 != nil || from < t0.Add(-time.Hour).UnixMilli()-1 || from > now().Add(-time.Hour).UnixMilli() || to < t0.UnixMilli() {
		t.Fatalf("window %v", reqs[0].q)
	}
	ents := p.RT.EntriesFor("hubspot-security")
	if got := ids(t, ents); got != "s3 s2 s1" || len(p.RT.Entries()) != 3 {
		t.Fatalf("ingested %q", got)
	}
	if !ents[2].TS.Equal(t0.Add(-3*time.Minute)) || !strings.Contains(ents[2].Data, `"objectId":9007199254740993`) || !strings.Contains(ents[2].Data, `"infoUrl":null`) {
		t.Fatalf("entry %v %s", ents[2].TS, ents[2].Data)
	}
	p.RT.Reset()
	h.add(securityPath, securityRec("s4", now()))
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "s4" {
		t.Fatalf("ingested %q in the second run", got)
	}
}

func TestAllAPIsAndTags(t *testing.T) {
	t0 := now().Add(-time.Minute)
	h := &hub{}
	h.add(auditPath, auditRec("a", t0))
	h.add(loginPath, loginRec("l", t0))
	h.add(securityPath, securityRec("s", t0))
	p := start(t, h, map[string]any{"Api": []string{"audit", "login", "security"}})
	p.MustPoll()
	for tag, id := range map[string]string{"hubspot-audit": "a", "hubspot-login": "l", "hubspot-security": "s"} {
		if got := ids(t, p.RT.EntriesFor(tag)); got != id {
			t.Fatalf("%s holds %q", tag, got)
		}
	}
	if got := list(h.reqs()); got != auditPath+"?limit=2 "+loginPath+"?limit=2 "+securityPath+"?limit=2" {
		t.Fatalf("requests %v", got)
	}
	if st := p.RT.State(); len(st) != 3 || st["audit"] == "" || st["login"] == "" || st["security"] == "" {
		t.Fatalf("state %v", st)
	}
	// an API that is not configured is not asked
	p = start(t, h, map[string]any{"Api": []string{"security", "login"}, "Tag-Prefix": "crm"})
	p.MustPoll()
	if len(p.RT.EntriesFor("crm-security")) != 1 || len(p.RT.EntriesFor("crm-login")) != 1 || len(p.RT.Entries()) != 2 {
		t.Fatalf("entries %+v", p.RT.Entries())
	}
	if got := list(h.reqs()); got != securityPath+"?limit=2 "+loginPath+"?limit=2" {
		t.Fatalf("requests %v", got)
	}
	// a single API may be sent to a tag by name, two may not
	p = start(t, h, map[string]any{"Api": []string{"login"}, "Tag-Name": "one"})
	p.MustPoll()
	if ents := p.RT.Entries(); len(ents) != 1 || ents[0].Tag != "one" {
		t.Fatalf("entries %+v", ents)
	}
	if _, err := jstest.Build(t, p.Plugin, map[string]any{"Access-Token": "t", "Api": []string{"audit", "login"}, "Tag-Name": "one"}); err == nil {
		t.Fatal("Tag-Name was accepted with two APIs configured")
	}
}

func TestAuthentication(t *testing.T) {
	h := &hub{}
	h.add(auditPath, auditRec("a", now().Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"audit", "login", "security"}})
	p.MustPoll()
	h.set(func(h *hub) {
		if len(h.auth) != 3 {
			t.Fatalf("%d requests", len(h.auth))
		}
		for i, a := range h.auth {
			// the token is a bearer token and is not sent any other way
			if a != "Bearer tok" || strings.Contains(h.requests[i].q.Encode(), "tok") {
				t.Fatalf("request %d: Authorization %q, query %v", i, a, h.requests[i].q)
			}
		}
	})
	// a token HubSpot does not know is a refusal, and the token is not in the error
	bad := start(t, h, map[string]any{"Api": []string{"audit"}, "Access-Token": "wrong-token-value"})
	_, err := bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "INVALID_AUTHENTICATION") || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("bad token: %v", err)
	}
	if len(bad.RT.State()) != 0 || len(bad.RT.Entries()) != 0 {
		t.Fatalf("a refused token changed something: %v", bad.RT.State())
	}
	for _, l := range bad.RT.Logs() {
		if strings.Contains(fmt.Sprint(l), "wrong-token-value") {
			t.Fatalf("the token was logged: %+v", l)
		}
	}
}

func TestErrorsLeaveStateAlone(t *testing.T) {
	t0 := now()
	h := &hub{}
	for i := 1; i <= 4; i++ {
		h.add(auditPath, auditRec(fmt.Sprintf("a%d", i), t0.Add(time.Duration(i-10)*time.Minute)))
	}
	p := start(t, h, map[string]any{"Api": []string{"audit"}})
	// on the first request of all
	h.set(func(h *hub) { h.failNext = 1 })
	if _, err := p.Poll(); err == nil || !strings.Contains(err.Error(), "HubSpot answered 500") {
		t.Fatalf("a 500 was not reported: %v", err)
	}
	if len(p.RT.State()) != 0 || len(p.RT.Entries()) != 0 || len(h.reqs()) != 1 {
		t.Fatalf("a refused request changed something: %v", p.RT.State())
	}
	// and in the middle of a run
	p.MustPoll()
	st := p.RT.State()["audit"]
	h.set(func(h *hub) { h.failNext = 1 })
	if _, err := p.Poll(); err == nil {
		t.Fatal("a 500 was not reported")
	}
	if got := p.RT.State()["audit"]; got != st || len(p.RT.Entries()) != 2 {
		t.Fatalf("state %q became %q, %d entries", st, got, len(p.RT.Entries()))
	}
	// the next poll asks for the same page again, and nothing is written twice
	h.reqs()
	p.Drain(10)
	if got := list(h.reqs()); got != auditPath+"?after=2&limit=2" {
		t.Fatalf("requests %v", got)
	}
	if got := ids(t, p.RT.Entries()); got != "a4 a3 a2 a1" {
		t.Fatalf("ingested %q", got)
	}
}

// One API being refused does not hold back the others.
func TestOneAPIRefused(t *testing.T) {
	h := &hub{refuse: map[string]int{auditPath: http.StatusForbidden}}
	h.add(loginPath, loginRec("l1", now().Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"audit", "login"}})
	_, err := p.Poll()
	if err == nil || !strings.Contains(err.Error(), "audit: HubSpot answered 403 (MISSING_SCOPES)") {
		t.Fatalf("poll: %v", err)
	}
	if got := ids(t, p.RT.EntriesFor("hubspot-login")); got != "l1" {
		t.Fatalf("ingested %q", got)
	}
	if st := p.RT.State(); st["login"] == "" || st["audit"] != "" {
		t.Fatalf("state %v", st)
	}
	if len(p.RT.LogsAt("error")) == 0 {
		t.Fatal("the refusal was not logged")
	}
}

func TestRateLimit(t *testing.T) {
	burst := func(h *hub) {
		h.limitPolicy = "TEN_SECONDLY_ROLLING"
		h.limitHeader = http.Header{"X-HubSpot-RateLimit-Interval-Milliseconds": {"100"}, "X-HubSpot-RateLimit-Max": {"100"}, "X-HubSpot-RateLimit-Remaining": {"0"}}
	}
	h := &hub{}
	h.add(auditPath, auditRec("a1", now().Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"audit", "login"}, "Request-Interval": 45})

	// a burst limit is waited out inside the poll, for as long as the window HubSpot names
	h.set(func(h *hub) { burst(h); h.limitNext = 2 })
	began := time.Now()
	if d := p.MustPoll(); d != 45*time.Second {
		t.Fatalf("delay %v", d)
	}
	if took := time.Since(began); took < 200*time.Millisecond || took > 5*time.Second {
		t.Fatalf("two rate limited requests took %v", took)
	}
	if got := list(h.reqs()); got != strings.Repeat(auditPath+"?limit=2 ", 3)+loginPath+"?limit=2" {
		t.Fatalf("requests %v", got)
	}
	if got := ids(t, p.RT.Entries()); got != "a1" {
		t.Fatalf("ingested %q", got)
	}

	// one that does not lift leaves the checkpoints alone and comes back later, without
	// an error and without bothering the other API
	p.RT.Reset()
	h.add(auditPath, auditRec("a2", now()))
	time.Sleep(5 * time.Millisecond)
	st := p.RT.State()
	h.set(func(h *hub) { burst(h); h.limitNext = 3 })
	if d := p.MustPoll(); d != time.Second {
		t.Fatalf("delay %v", d)
	}
	if got := list(h.reqs()); got != strings.TrimSpace(strings.Repeat(auditPath+"?limit=2 ", 3)) {
		t.Fatalf("requests %v", got)
	}
	if got := p.RT.State(); fmt.Sprint(got) != fmt.Sprint(st) || len(p.RT.Entries()) != 0 {
		t.Fatalf("state %v became %v", st, got)
	}
	if warns := p.RT.LogsAt("warn"); len(warns) != 1 || !strings.Contains(fmt.Sprint(warns[0]), "TEN_SECONDLY_ROLLING") {
		t.Fatalf("warnings %+v", warns)
	}

	// Retry-After is not documented for HubSpot, and is honoured if it is sent
	h.set(func(h *hub) { h.limitNext, h.limitHeader = 1, http.Header{"Retry-After": {"1"}} })
	began = time.Now()
	p.MustPoll()
	if took := time.Since(began); took < time.Second || took > 5*time.Second {
		t.Fatalf("a Retry-After of one second was waited out in %v", took)
	}
	if got := ids(t, p.RT.Entries()); got != "a2" {
		t.Fatalf("ingested %q", got)
	}
	// a long one is not slept through: the poll returns and asks to be called then
	p.RT.Reset()
	h.reqs()
	h.set(func(h *hub) { h.limitNext, h.limitHeader = 1, http.Header{"Retry-After": {"120"}} })
	began = time.Now()
	if d := p.MustPoll(); d != 2*time.Minute || time.Since(began) > time.Second {
		t.Fatalf("delay %v after %v", d, time.Since(began))
	}
	if len(h.reqs()) != 1 {
		t.Fatal("a long rate limit was retried")
	}

	// the daily limit does not lift for hours: one request, and a long wait
	h.set(func(h *hub) { h.limitNext, h.limitPolicy, h.limitHeader = 1, "DAILY", nil })
	st = p.RT.State()
	if d := p.MustPoll(); d != 15*time.Minute {
		t.Fatalf("delay %v", d)
	}
	if got := p.RT.State(); fmt.Sprint(got) != fmt.Sprint(st) || len(h.reqs()) != 1 || len(p.RT.Entries()) != 0 {
		t.Fatalf("state %v became %v", st, got)
	}
	if len(p.RT.LogsAt("error")) != 0 {
		t.Fatalf("a rate limit was logged as an error: %+v", p.RT.LogsAt("error"))
	}
}

// A connection that drops is retried inside the same poll.
func TestTransportRetry(t *testing.T) {
	h := &hub{}
	h.add(loginPath, loginRec("l1", now().Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"login"}})
	// the request is the first on its connection, so Go's own client does not try it
	// again by itself and the plugin sees the drop
	h.set(func(h *hub) { h.dropNext = 1 })
	began := time.Now()
	p.MustPoll()
	if got := ids(t, p.RT.Entries()); got != "l1" || len(h.reqs()) != 2 {
		t.Fatalf("the retry did not happen: %q", got)
	}
	if time.Since(began) < 1500*time.Millisecond {
		t.Fatal("the retry did not wait")
	}
}

// A cursor HubSpot no longer accepts must not stop the API for good.
func TestCursorRefused(t *testing.T) {
	t0 := now()
	h := &hub{}
	for i := 1; i <= 5; i++ {
		h.add(auditPath, auditRec(fmt.Sprintf("a%d", i), t0.Add(time.Duration(i-10)*time.Minute)))
	}
	p := start(t, h, map[string]any{"Api": []string{"audit"}})
	p.MustPoll()
	h.set(func(h *hub) { h.staleNext = 1 })
	if d := p.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	if st := checkpoint(t, p, "audit"); st.After != "" || !st.To.IsZero() || st.From.After(t0.Add(-time.Hour+time.Minute)) {
		t.Fatalf("state %v", p.RT.State())
	}
	if len(p.RT.LogsAt("warn")) != 1 {
		t.Fatalf("warnings %+v", p.RT.LogsAt("warn"))
	}
	// the run starts again from its first page: everything is there, and the page that
	// had been written before the cursor was refused is there twice
	p.Drain(10)
	if got := ids(t, p.RT.Entries()); got != "a5 a4 a5 a4 a3 a2 a1" {
		t.Fatalf("ingested %q", got)
	}
	// a 400 without a cursor is an error like any other
	h.set(func(h *hub) { h.refuse = map[string]int{auditPath: http.StatusBadRequest} })
	time.Sleep(5 * time.Millisecond)
	if _, err := p.Poll(); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("poll: %v", err)
	}
}

func TestOddRecords(t *testing.T) {
	t0 := now()
	h := &hub{}
	noTime := loginRec("no-time", t0)
	delete(noTime, "loginAt")
	badTime := loginRec("bad-time", t0)
	badTime["loginAt"] = "yesterday"
	noID := loginRec("", t0.Add(-2*time.Minute))
	delete(noID, "id")
	h.add(loginPath, noID, noTime, loginRec("l1", t0.Add(-time.Minute)), badTime)
	p := start(t, h, map[string]any{"Api": []string{"login"}, "Page-Size": 10})
	p.MustPoll()
	// a record without an ID is written all the same, one without a time cannot be
	// placed in a run and is not
	ents := p.RT.Entries()
	if got := ids(t, ents); got != "l1 " || len(ents) != 2 || !ents[1].TS.Equal(t0.Add(-2*time.Minute)) {
		t.Fatalf("ingested %q", got)
	}
	if errs := p.RT.LogsAt("error"); len(errs) != 2 || !strings.Contains(errs[0].Msg, "no usable loginAt") {
		t.Fatalf("errors %+v", errs)
	}
	// a second run writes none of them again
	time.Sleep(5 * time.Millisecond)
	p.Drain(10)
	if len(p.RT.Entries()) != 2 {
		t.Fatalf("%d entries after a second run", len(p.RT.Entries()))
	}
}

// An answer without results, or with a body that is not an object, is an empty page.  An
// empty page with a cursor is followed, as the documentation has it, but not for ever.
func TestOddPages(t *testing.T) {
	for body, polls := range map[string]int{`{}`: 1, `null`: 1, `{"results":[]}`: 1, `{"results":null,"paging":{}}`: 1,
		`{"results":[],"paging":{"next":{"after":"7"}}}`: 2, `{"results":[],"paging":{"next":{"after":7}}}`: 2} {
		var cursors []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cursors = append(cursors, r.URL.Query().Get("after"))
			w.Write([]byte(body))
		}))
		p := jstest.New(t, ".", map[string]any{"Base-URL": srv.URL, "Access-Token": "tok", "Api": []string{"audit"}, "Event-Delay": 0, "Requests-Per-Minute": 6000})
		n, d := p.Drain(5)
		srv.Close()
		if n != polls || d != time.Minute || len(p.RT.Entries()) != 0 || checkpoint(t, p, "audit").After != "" {
			t.Fatalf("%s: %d polls, delay %v, state %v", body, n, d, p.RT.State())
		}
		if polls == 2 && strings.Join(cursors, ",") != ",7" {
			t.Fatalf("%s: cursors sent %q", body, cursors)
		}
	}
}

// With no lookback the first poll only notes where to start from.
func TestNoLookback(t *testing.T) {
	h := &hub{}
	h.add(auditPath, auditRec("before", now().Add(-time.Minute)))
	p := start(t, h, map[string]any{"Api": []string{"audit"}, "Lookback": 0, "Event-Delay": 1})
	t0 := now()
	p.MustPoll()
	if from := checkpoint(t, p, "audit").From; len(h.reqs()) != 0 || from.Before(t0.Add(-time.Second)) || from.After(now().Add(-time.Second)) {
		t.Fatalf("requests made or state %v", p.RT.State())
	}
	h.add(auditPath, auditRec("after", now()))
	p2 := start(t, h, map[string]any{"Api": []string{"audit"}, "Lookback": 0})
	p2.RT.SetState("audit", p.RT.State()["audit"])
	time.Sleep(5 * time.Millisecond)
	p2.Drain(10)
	if got := ids(t, p2.RT.Entries()); got != "after" {
		t.Fatalf("ingested %q", got)
	}
}

// The host named by Base-URL is the only one the plugin may talk to: a redirect to any
// other is refused, and the token does not go there.
func TestOnlyTheConfiguredHost(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	p := jstest.New(t, ".", map[string]any{"Base-URL": srv.URL + "/", "Access-Token": "tok", "Api": []string{"login"}})
	if _, err := p.Poll(); err == nil {
		t.Fatal("a redirect to another host was followed")
	}
	if elsewhere.Load() != 0 || len(p.RT.State()) != 0 {
		t.Fatalf("%d requests reached the other host, state %v", elsewhere.Load(), p.RT.State())
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for name, vals := range map[string]map[string]any{
		"no token":         {"Api": []string{"audit"}},
		"no api":           {"Access-Token": "t"},
		"empty api":        {"Access-Token": "t", "Api": []string{}},
		"bad api":          {"Access-Token": "t", "Api": []string{"contacts"}},
		"zero rpm":         {"Access-Token": "t", "Api": []string{"audit"}, "Requests-Per-Minute": 0},
		"zero page size":   {"Access-Token": "t", "Api": []string{"audit"}, "Page-Size": 0},
		"page size 201":    {"Access-Token": "t", "Api": []string{"audit"}, "Page-Size": 201},
		"lookback -1":      {"Access-Token": "t", "Api": []string{"audit"}, "Lookback": -1},
		"delay -1":         {"Access-Token": "t", "Api": []string{"audit"}, "Event-Delay": -1},
		"delay two hours":  {"Access-Token": "t", "Api": []string{"audit"}, "Event-Delay": 7200},
		"zero interval":    {"Access-Token": "t", "Api": []string{"audit"}, "Request-Interval": 0},
		"unknown variable": {"Access-Token": "t", "Api": []string{"audit"}, "Portal-ID": "1"},
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a token and an API are all it takes: the rest has defaults, api.hubapi.com included
	h := jstest.NewPlugin(t, p, map[string]any{"Access-Token": "t", "Api": []string{"security", "audit"}})
	if tags := h.Config.Tags(); len(tags) != 2 || !slices.Contains(tags, "hubspot-audit") || !slices.Contains(tags, "hubspot-security") {
		t.Fatalf("tags %v", tags)
	}
	if hosts := p.Manifest.HTTP.AllowedHosts; len(hosts) != 1 || hosts[0] != "{host:Base-URL}" {
		t.Fatalf("allowed hosts %v", hosts)
	}
	for _, v := range p.Manifest.Config {
		if v.Name == "Base-URL" && v.Default != "https://api.hubapi.com" {
			t.Fatalf("Base-URL defaults to %v", v.Default)
		}
	}
}
