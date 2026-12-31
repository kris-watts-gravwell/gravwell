/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package canary

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const canaryTime = "2006-01-02 15:04:05 MST-0700"

// console is a stand in for a Canary console.
type console struct {
	t         *testing.T
	mu        sync.Mutex
	incidents []map[string]any // in updated_id order
	audit     []map[string]any // newest first, as the API returns them
	pageSize  int
	requests  []string // path?query of every request, token removed
	failNext  int      // answer this many requests with a 500
	dropNext  int      // drop the connection on this many requests

	// listings is what the listing being followed was asked for, by path.  A cursor goes
	// on with it: the size of a page is fixed by the request that began the listing.
	listings map[string]listing
}

type listing struct{ since, limit int }

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	q := r.URL.Query()
	if q.Get("auth_token") != "tok" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	q.Del("auth_token")
	c.requests = append(c.requests, r.URL.Path+"?"+q.Encode())
	if c.dropNext > 0 {
		c.dropNext--
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	if c.failNext > 0 {
		c.failNext--
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if q.Has("cursor") && q.Has("limit") {
		w.WriteHeader(http.StatusBadRequest) // the real console refuses the two together
		return
	}
	if !q.Has("cursor") {
		since, _ := strconv.Atoi(q.Get("incidents_since"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		if c.listings == nil {
			c.listings = map[string]listing{}
		}
		c.listings[r.URL.Path] = listing{since: since, limit: min(limit, c.pageSize)}
	}
	cur := c.listings[r.URL.Path]
	var all []map[string]any
	key := "incidents"
	switch r.URL.Path {
	case "/api/v1/incidents/all":
		for _, inc := range c.incidents {
			if inc["updated_id"].(int) > cur.since {
				all = append(all, inc)
			}
		}
	case "/api/v1/audit_trail/fetch":
		all, key = c.audit, "audit_trail"
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	start, _ := strconv.Atoi(q.Get("cursor"))
	end := min(start+cur.limit, len(all))
	cursor := map[string]any{"next": nil, "next_link": nil}
	if end < len(all) {
		cursor["next"] = end // a number, as the console sends it
		cursor["next_link"] = "https://example.canary.tools" + r.URL.Path + "?cursor=" + strconv.Itoa(end)
	} else if key == "incidents" && end > 0 {
		// the quirk the plugin has to cope with: next without next_link on the last page
		cursor["next"] = "stale"
	}
	json.NewEncoder(w).Encode(map[string]any{"cursor": cursor, key: all[min(start, len(all)):end], "result": "success"})
}

func (c *console) reqs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.requests
	c.requests = nil
	return out
}

func incident(id int, at time.Time) map[string]any {
	return map[string]any{"id": fmt.Sprintf("incident:%d", id), "updated_id": id, "updated_std": at.UTC().Format(canaryTime),
		"summary": "Canarytoken triggered", "description": map[string]any{"src_host": "10.0.0.7", "events": []int{1, 2}}}
}

func auditRec(msg string, at time.Time) map[string]any {
	return map[string]any{"timestamp": at.UTC().Format(canaryTime), "message": msg, "user": "admin@example.com", "action_type": "login"}
}

func start(t *testing.T, c *console, values map[string]any, opts ...jstest.Options) (*jstest.Harness, *httptest.Server) {
	t.Helper()
	c.t = t
	if c.pageSize == 0 {
		c.pageSize = 100
	}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	vals := map[string]any{"Domain": srv.URL, "Token": "tok", "Requests-Per-Minute": 6000}
	maps.Copy(vals, values)
	return jstest.New(t, ".", vals, opts...), srv
}

func TestIncidentsPageAndResume(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)
	c := &console{pageSize: 2}
	for i := 1; i <= 5; i++ {
		c.incidents = append(c.incidents, incident(i*10, base.Add(time.Duration(i)*time.Second)))
	}
	h, _ := start(t, c, map[string]any{"Api": []string{"incident"}, "Request-Interval": 45})

	polls, delay := h.Drain(10)
	if polls != 3 || delay != 45*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	want := []string{
		"/api/v1/incidents/all?limit=100",
		"/api/v1/incidents/all?cursor=2",
		"/api/v1/incidents/all?cursor=4",
	}
	if got := c.reqs(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("requests %v", got)
	}
	ents := h.RT.EntriesFor("thinkst-incident")
	if len(ents) != 5 {
		t.Fatalf("%d incident entries", len(ents))
	}
	for i, e := range ents {
		var rec map[string]any
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatal(err)
		}
		if rec["updated_id"] != float64((i+1)*10) || rec["description"].(map[string]any)["src_host"] != "10.0.0.7" {
			t.Errorf("entry %d is not the record the console sent: %s", i, e.Data)
		}
		if !e.TS.Equal(base.Add(time.Duration(i+1) * time.Second)) {
			t.Errorf("entry %d timestamp %v", i, e.TS)
		}
	}
	st := h.RT.State()
	if st["incident-since-id"] != "50" || st["incident-cursor"] != "" {
		t.Fatalf("state %v", st)
	}

	// nothing new: one request from the stored ID, no entries
	h.RT.Reset()
	if d := h.MustPoll(); d != 45*time.Second {
		t.Fatalf("delay %v", d)
	}
	if got := c.reqs(); len(got) != 1 || got[0] != "/api/v1/incidents/all?incidents_since=50&limit=100" {
		t.Fatalf("requests %v", got)
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries with nothing new", n)
	}
	// a new incident is picked up from where the last poll stopped
	c.mu.Lock()
	c.incidents = append(c.incidents, incident(60, base.Add(time.Minute)))
	c.mu.Unlock()
	h.MustPoll()
	if ents = h.RT.Entries(); len(ents) != 1 || h.RT.State()["incident-since-id"] != "60" {
		t.Fatalf("entries %+v state %v", ents, h.RT.State())
	}
}

func TestIncidentOddRecords(t *testing.T) {
	c := &console{incidents: []map[string]any{
		{"id": "no-updated-id", "updated_id": 1, "updated_std": "not a time"},
		{"id": "broken", "updated_id": 2, "summary": "no updated_std at all"},
	}}
	// one record has no usable ID at all, which the console is not expected to send
	c.incidents = append(c.incidents, map[string]any{"id": "x", "updated_id": 3, "updated_std": "2026-01-01 00:00:00 UTC+0000"})
	h, _ := start(t, c, map[string]any{"Api": []string{"incident"}})
	before := time.Now().Add(-time.Second)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 3 {
		t.Fatalf("%d entries", len(ents))
	}
	// a record whose time cannot be read is still ingested, with the time of ingest
	if ents[0].TS.Before(before) || ents[1].TS.Before(before) {
		t.Fatalf("timestamps %v %v", ents[0].TS, ents[1].TS)
	}
	if !ents[2].TS.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("timestamp %v", ents[2].TS)
	}
	if h.RT.State()["incident-since-id"] != "3" {
		t.Fatalf("state %v", h.RT.State())
	}
}

func TestAuditTrailDedup(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &console{pageSize: 3, audit: []map[string]any{
		auditRec("newest a", now.Add(-time.Minute)),
		auditRec("newest b", now.Add(-time.Minute)), // same second, different content
		auditRec("older", now.Add(-2*time.Minute)),
		auditRec("oldest in window", now.Add(-30*time.Minute)),
		auditRec("before the lookback", now.Add(-3*time.Hour)),
	}}
	h, _ := start(t, c, map[string]any{"Api": []string{"audit"}, "Lookback": 1})

	polls, _ := h.Drain(10)
	if polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	if got := c.reqs(); strings.Join(got, " ") != "/api/v1/audit_trail/fetch?limit=100 /api/v1/audit_trail/fetch?cursor=3" {
		t.Fatalf("requests %v", got)
	}
	ents := h.RT.EntriesFor("thinkst-audit")
	var msgs []string
	for _, e := range ents {
		var rec struct{ Message string }
		json.Unmarshal([]byte(e.Data), &rec)
		msgs = append(msgs, rec.Message)
	}
	if got := strings.Join(msgs, "|"); got != "newest a|newest b|older|oldest in window" {
		t.Fatalf("ingested %q", got)
	}
	if !ents[0].TS.Equal(now.Add(-time.Minute)) {
		t.Fatalf("timestamp %v", ents[0].TS)
	}
	st := h.RT.State()
	if st["audit-timestamp"] != now.Add(-time.Minute).Format("2006-01-02T15:04:05.000Z") || strings.Count(st["audit-timestamp-hashes"], ",") != 1 ||
		st["audit-cursor"] != "" || st["audit-run"] != "" {
		t.Fatalf("state %v", st)
	}

	// the API has no time filter, so the next poll gets the same records back.  None of
	// them is written again, and one more event in the watermark's second is.
	h.RT.Reset()
	c.mu.Lock()
	c.audit = append([]map[string]any{auditRec("newest c", now.Add(-time.Minute))}, c.audit...)
	c.mu.Unlock()
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "newest c") {
		t.Fatalf("second pass wrote %+v", ents)
	}
	if strings.Count(h.RT.State()["audit-timestamp-hashes"], ",") != 2 {
		t.Fatalf("hashes %q", h.RT.State()["audit-timestamp-hashes"])
	}
	// and a later event moves the watermark and resets the hashes
	h.RT.Reset()
	c.mu.Lock()
	c.audit = append([]map[string]any{auditRec("later", now.Add(-time.Second))}, c.audit...)
	c.mu.Unlock()
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || strings.Contains(h.RT.State()["audit-timestamp-hashes"], ",") {
		t.Fatalf("third pass wrote %+v, hashes %q", ents, h.RT.State()["audit-timestamp-hashes"])
	}
}

func TestBothAPIsAndTags(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &console{incidents: []map[string]any{incident(1, now)}, audit: []map[string]any{auditRec("a", now)}}
	h, _ := start(t, c, map[string]any{"Api": []string{"incident", "audit"}, "Tag-Prefix": "canary"})
	h.MustPoll()
	if len(h.RT.EntriesFor("canary-incident")) != 1 || len(h.RT.EntriesFor("canary-audit")) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	// a single API may be sent to a tag by name, two may not
	h, _ = start(t, c, map[string]any{"Api": []string{"audit"}, "Tag-Name": "one"})
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "one" {
		t.Fatalf("entries %+v", ents)
	}
	if _, err := jstest.Build(t, h.Plugin, map[string]any{"Domain": "x.canary.tools", "Token": "t", "Api": []string{"audit", "incident"}, "Tag-Name": "one"}); err == nil {
		t.Fatal("Tag-Name was accepted with two APIs configured")
	}
}

func TestFailuresLeaveStateAlone(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &console{incidents: []map[string]any{incident(1, now)}, failNext: 1}
	h, _ := start(t, c, map[string]any{"Api": []string{"incident"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "invalid status code 500") {
		t.Fatalf("a 500 was not reported: %v", err)
	}
	if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 || len(c.reqs()) != 1 {
		t.Fatalf("a refused request changed something: %v", h.RT.State())
	}
	// a connection that drops is retried inside the same poll.  Go's own client tries a
	// dropped GET once more by itself, so it takes two drops for the plugin to see one.
	c.mu.Lock()
	c.dropNext = 2
	c.mu.Unlock()
	startAt := time.Now()
	h.MustPoll()
	if len(h.RT.Entries()) != 1 || len(c.reqs()) != 3 {
		t.Fatalf("the retry did not happen: %+v", h.RT.Entries())
	}
	if time.Since(startAt) < 1500*time.Millisecond {
		t.Fatal("the retry did not wait")
	}
	// a wrong token is a refusal, and the token is not in the error
	bad, _ := start(t, &console{}, map[string]any{"Api": []string{"audit"}, "Token": "wrong-token-value"})
	_, err := bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("bad token: %v", err)
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for name, vals := range map[string]map[string]any{
		"no domain": {"Token": "t", "Api": []string{"audit"}},
		"no token":  {"Domain": "x.canary.tools", "Api": []string{"audit"}},
		"no api":    {"Domain": "x.canary.tools", "Token": "t"},
		"bad api":   {"Domain": "x.canary.tools", "Token": "t", "Api": []string{"flocks"}},
		"zero rpm":  {"Domain": "x.canary.tools", "Token": "t", "Api": []string{"audit"}, "Requests-Per-Minute": 0},
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a bare domain is https, and it is the only host the plugin may talk to
	h := jstest.NewPlugin(t, p, map[string]any{"Domain": "example.canary.tools", "Token": "t", "Api": []string{"audit"}})
	if tags := h.Config.Tags(); len(tags) != 1 || tags[0] != "thinkst-audit" {
		t.Fatalf("tags %v", tags)
	}
}

// smallResponses is what a runner allows, except that a response may be 3000 bytes at most.
var smallResponses = jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{
	AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: -1, MaxResponseBytes: 3000}}}

// ids is the updated_id of every incident written, in order.
func ids(t *testing.T, h *jstest.Harness) (out []int) {
	t.Helper()
	for _, e := range h.RT.EntriesFor("thinkst-incident") {
		var rec struct {
			ID int `json:"updated_id"`
		}
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatal(err)
		}
		out = append(out, rec.ID)
	}
	return
}

// TestOversizedIncidentPages covers pages that are more than the host hands a plugin.  The
// plugin asks for fewer records at a time, which the console only allows at the start of a
// listing, and nothing is lost whichever way round the console lists them.
func TestOversizedIncidentPages(t *testing.T) {
	base := time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)
	sized := func(id, size int) map[string]any {
		inc := incident(id, base.Add(time.Duration(id)*time.Second))
		inc["events"] = strings.Repeat("x", size)
		return inc
	}
	// from the first page
	c := &console{pageSize: 4}
	for i := 1; i <= 6; i++ {
		c.incidents = append(c.incidents, sized(i, 800))
	}
	conf := map[string]any{"Api": []string{"incident"}}
	h, _ := start(t, c, conf, smallResponses)
	h.Drain(20)
	if got := ids(t, h); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6}) {
		t.Errorf("wrote %v", got)
	}
	if st := h.RT.State(); st["incident-since-id"] != "6" || st["incident-cursor"] != "" || st["incident-run"] != "" {
		t.Errorf("state %v", st)
	}

	// in the middle of a listing in ID order: it goes on from the last ID, nothing twice
	c = &console{pageSize: 4}
	for i := 1; i <= 8; i++ {
		c.incidents = append(c.incidents, sized(i, map[bool]int{true: 10, false: 1000}[i <= 4]))
	}
	h, _ = start(t, c, conf, smallResponses)
	h.Drain(20)
	if got := ids(t, h); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("a listing in order wrote %v", got)
	}

	// and in one that is not: it goes back to where it began, and still loses nothing
	c = &console{pageSize: 4}
	for i := 8; i >= 1; i-- {
		c.incidents = append(c.incidents, sized(i, map[bool]int{true: 10, false: 1000}[i > 4]))
	}
	h, _ = start(t, c, conf, smallResponses)
	h.Drain(20)
	got := ids(t, h)
	slices.Sort(got)
	if got = slices.Compact(got); !slices.Equal(got, []int{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Errorf("a listing out of order wrote %v", got)
	}

	// one record that is too large by itself is said to be that
	c = &console{incidents: []map[string]any{sized(1, 5000)}}
	h, _ = start(t, c, conf, smallResponses)
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "single Canary incident record") {
		t.Errorf("a single oversized record: %v", err)
	}
}

// TestLargeIncidentPagesFitInMemory is the same with the limits the plugin really runs
// with: whatever the host hands over has to fit in the memory the manifest asks for.
func TestLargeIncidentPagesFitInMemory(t *testing.T) {
	const body = `{"src":"10.0.0.1","n":12345,"msg":"some event text here"},`
	for _, mb := range []int{7, 12} {
		t.Run(fmt.Sprint(mb), func(t *testing.T) {
			t.Parallel()
			c := &console{}
			events := json.RawMessage("[" + strings.TrimSuffix(strings.Repeat(body, (mb<<20)/100/len(body)), ",") + "]")
			for i := 1; i <= 100; i++ {
				inc := incident(i, time.Now())
				inc["events"] = events
				c.incidents = append(c.incidents, inc)
			}
			h, _ := start(t, c, map[string]any{"Api": []string{"incident"}})
			for range 3 {
				if _, err := h.Poll(); err != nil {
					t.Fatal(err)
				}
			}
			if got := ids(t, h); len(got) != 100 || h.RT.State()["incident-since-id"] != "100" {
				t.Errorf("%d incidents were written", len(got))
			}
		})
	}
}

// TestOversizedAuditPages is TestOversizedIncidentPages for the audit trail.
func TestOversizedAuditPages(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &console{pageSize: 4}
	for i := range 8 {
		c.audit = append(c.audit, auditRec(fmt.Sprintf("%d%s", i, strings.Repeat("x", map[bool]int{true: 10, false: 1000}[i < 4])), now.Add(-time.Duration(i)*time.Minute)))
	}
	h, _ := start(t, c, map[string]any{"Api": []string{"audit"}}, smallResponses)
	h.Drain(20)
	seen := map[string]bool{}
	for _, e := range h.RT.EntriesFor("thinkst-audit") {
		seen[e.Data] = true
	}
	if len(seen) != 8 {
		t.Errorf("%d of 8 audit records were written", len(seen))
	}
	h.RT.Reset()
	h.Drain(20)
	if n := len(h.RT.Entries()); n != 0 {
		t.Errorf("%d records were written again by the next run", n)
	}
}

// TestAuditRecordsWithoutAUsableTime covers records whose time is missing, unreadable or
// far in the future.  Each is written once, and none of them moves the point that decides
// which other records are new.
func TestAuditRecordsWithoutAUsableTime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	odd := []map[string]any{
		{"timestamp": nil, "message": "null time"},
		{"message": "no time"},
		{"timestamp": "yesterday", "message": "not a time"},
		auditRec("far ahead", now.Add(72*time.Hour)),
	}
	c := &console{pageSize: 3, audit: append(slices.Clone(odd), auditRec("ordinary", now.Add(-time.Minute)))}
	h, _ := start(t, c, map[string]any{"Api": []string{"audit"}})
	h.Drain(10)
	if n := len(h.RT.Entries()); n != 5 {
		t.Fatalf("%d records written, want 5", n)
	}
	if got := h.RT.State()["audit-timestamp"]; got != now.Add(-time.Minute).Format("2006-01-02T15:04:05.000Z") {
		t.Errorf("the watermark is %s", got)
	}
	h.RT.Reset()
	for range 3 {
		h.Drain(10)
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Errorf("%d records were written again", n)
	}
	// a record from before the last poll that is only listed now
	c.mu.Lock()
	c.audit = append(slices.Clone(odd), auditRec("late", now.Add(-10*time.Second)), auditRec("ordinary", now.Add(-time.Minute)))
	c.mu.Unlock()
	h.Drain(10)
	if ents := h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "late") {
		t.Errorf("a record listed late: %+v", ents)
	}
	// they are forgotten once the console stops returning them
	c.mu.Lock()
	c.audit = c.audit[len(odd):]
	c.mu.Unlock()
	h.Drain(10)
	if got := h.RT.State()["audit-untimed"]; got != "" {
		t.Errorf("records that are gone are still remembered: %q", got)
	}
}

// TestAuditClockAhead covers a console whose clock is ahead of the ingester's.  The time it
// gave the newest record is later than now, and is where the next poll goes on from.
func TestAuditClockAhead(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	c := &console{audit: []map[string]any{
		auditRec("just now, by its clock", now.Add(5*time.Minute)),
		auditRec("earlier", now.Add(-time.Hour)),
	}}
	h, _ := start(t, c, map[string]any{"Api": []string{"audit"}})
	h.MustPoll()
	if n := len(h.RT.Entries()); n != 2 {
		t.Fatalf("%d records written", n)
	}
	h.RT.Reset()
	h.MustPoll()
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 0 {
		t.Errorf("%d records were written again", len(ents))
	}
	c.mu.Lock()
	c.audit = append([]map[string]any{auditRec("next", now.Add(6*time.Minute))}, c.audit...)
	c.mu.Unlock()
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "next") {
		t.Errorf("the next record: %+v", ents)
	}
}
