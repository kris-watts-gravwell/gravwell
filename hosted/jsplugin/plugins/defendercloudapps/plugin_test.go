/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package defendercloudapps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	activitiesPath = "/api/v1/activities/"
	alertsPath     = "/api/v1/alerts/"
	tokenPath      = "/tenant-1/oauth2/v2.0/token"
	scope          = "05a65629-4c1b-48c1-a78b-804c4abdd4af/.default"
)

// listBody is the body of a list request.
type listBody struct {
	Filters       map[string]map[string]float64 `json:"filters"`
	Limit         *int                          `json:"limit"`
	Skip          *int                          `json:"skip"`
	IsScan        bool                          `json:"isScan"`
	SortField     string                        `json:"sortField"`
	SortDirection string                        `json:"sortDirection"`
}

// listReq is a list request the portal was sent.
type listReq struct {
	Path string
	Auth string
	Type string
	Body listBody
}

// portal is a stand in for a Defender for Cloud Apps tenant and, for the tests that use
// OAuth, for the Microsoft Entra token endpoint.  Nothing here has been held against the
// real API: it is the documentation as the plugin's author read it.
type portal struct {
	mu         sync.Mutex
	srv        *httptest.Server
	activities []map[string]any
	alerts     []map[string]any
	prefix     string // a path in front of /api/v1
	pageSize   int    // the most records in an answer, whatever limit asks for
	requests   []listReq

	// what the list requests are answered with instead of records
	failNext   int    // this many requests get failStatus
	failStatus int    // 500 unless set
	failPath   string // every request to this path gets a 403
	dropNext   int    // this many requests have their connection dropped
	throttle   int    // this many requests get a 429
	retryAfter string // with this Retry-After
	noData     bool   // answer 200 with a body that has no data member
	refuseAll  bool   // no credential is good enough

	// how the answers differ from the documented behaviour
	overlap       bool // a scan does not drop the records at its boundary, so two pages share them
	noNextFilters bool // a scan sets hasNext without nextQueryFilters, and takes skip
	descending    bool // sortDirection is ignored, the newest record comes first
	nullForNone   bool // an answer without records has null for data, not an empty list
	countOnly     bool // an answer counts the records there are and lists none of them

	// the token endpoint
	oauth      bool
	valid      string // the access token list requests have to carry
	issued     int
	tokenForms []url.Values
}

var timeFields = map[string]string{"date": "timestamp", "created": "created"}

func ms(rec map[string]any, key string) (int64, bool) {
	v, ok := rec[key].(int64)
	return v, ok
}

func (p *portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == tokenPath {
		p.token(w, r)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	req := listReq{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Type: r.Header.Get("Content-Type")}
	if err := json.Unmarshal(raw, &req.Body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p.requests = append(p.requests, req)
	if p.dropNext > 0 {
		p.dropNext--
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	want := "Token tok"
	if p.oauth {
		want = "Bearer " + p.valid
	}
	if req.Auth != want || p.refuseAll {
		// the header is echoed, which a server should not do, to see that it is not passed on
		http.Error(w, `{"detail":"Invalid token `+req.Auth+`"}`, http.StatusUnauthorized)
		return
	}
	if p.throttle > 0 {
		p.throttle--
		w.Header().Set("Retry-After", p.retryAfter)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if p.failNext > 0 {
		p.failNext--
		status := p.failStatus
		if status == 0 {
			status = http.StatusInternalServerError
		}
		w.WriteHeader(status)
		return
	}
	var all []map[string]any
	switch r.URL.Path {
	case p.prefix + activitiesPath:
		all = p.activities
	case p.prefix + alertsPath:
		all = p.alerts
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if p.failPath != "" && strings.HasSuffix(r.URL.Path, p.failPath) {
		http.Error(w, `{"detail":"Insufficient role based permissions"}`, http.StatusForbidden)
		return
	}
	if p.noData {
		io.WriteString(w, `{"total":0}`)
		return
	}
	if req.Type != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}

	// the records the filters let through; one without the time a filter is on gets through
	var matched []map[string]any
	for _, rec := range all {
		keep := true
		for name, ops := range req.Body.Filters {
			key, ok := timeFields[name]
			if !ok {
				http.Error(w, "unknown filter "+name, http.StatusBadRequest)
				return
			}
			at, ok := ms(rec, key)
			for op, v := range ops {
				switch op {
				case "gte":
					keep = keep && (!ok || at >= int64(v))
				case "lte":
					keep = keep && (!ok || at <= int64(v))
				default:
					http.Error(w, "unknown operator "+op, http.StatusBadRequest)
					return
				}
			}
		}
		if keep {
			matched = append(matched, rec)
		}
	}
	sortField := req.Body.SortField
	if sortField == "" {
		sortField = "date"
	}
	key, ok := timeFields[sortField]
	if !ok {
		http.Error(w, "unknown sortField", http.StatusBadRequest)
		return
	}
	desc := p.descending || req.Body.SortDirection == "desc"
	sort.SliceStable(matched, func(i, j int) bool {
		a, _ := ms(matched[i], key)
		b, _ := ms(matched[j], key)
		if desc {
			return a > b
		}
		return a < b
	})

	limit := p.pageSize
	if req.Body.Limit != nil && *req.Body.Limit < limit {
		limit = *req.Body.Limit
	}
	skip := 0
	if req.Body.Skip != nil {
		skip = min(*req.Body.Skip, len(matched))
	}
	resp := map[string]any{"total": len(matched)}
	if req.Body.IsScan && !p.noNextFilters {
		// A scan answers with the first records in order and the filters that find the
		// rest.  Those start at the time of the last record it had room for, and the
		// records at that time are left to the next answer, so that none is listed twice.
		page := matched
		if len(matched) > limit {
			boundary, _ := ms(matched[limit-1], key)
			next := boundary
			n := limit
			if !p.overlap {
				for n > 0 {
					if at, _ := ms(matched[n-1], key); at != boundary {
						break
					}
					n--
				}
				if n == 0 {
					// a page of records at one time: all of that time go out together
					for n < len(matched) {
						if at, _ := ms(matched[n], key); at != boundary {
							break
						}
						n++
					}
					next = boundary + 1
				}
			}
			page = matched[:n]
			if n < len(matched) {
				filters := map[string]map[string]float64{}
				for name, ops := range req.Body.Filters {
					filters[name] = map[string]float64{}
					for op, v := range ops {
						filters[name][op] = v
					}
				}
				filters[sortField]["gte"] = float64(next)
				resp["hasNext"], resp["nextQueryFilters"] = true, filters
			}
		}
		if _, ok := resp["hasNext"]; !ok {
			resp["hasNext"] = false
		}
		resp["data"] = page
	} else {
		end := min(skip+limit, len(matched))
		resp["data"], resp["hasNext"] = matched[skip:end], end < len(matched)
	}
	if p.countOnly {
		resp["data"], resp["hasNext"] = []map[string]any{}, false
		delete(resp, "nextQueryFilters")
	}
	if data := resp["data"].([]map[string]any); len(data) == 0 && !p.nullForNone {
		resp["data"] = []map[string]any{}
	}
	json.NewEncoder(w).Encode(resp)
}

// token is the Microsoft Entra token endpoint for client credentials.
func (p *portal) token(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	p.tokenForms = append(p.tokenForms, r.PostForm)
	f := r.PostForm
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || f.Get("grant_type") != "client_credentials" ||
		f.Get("client_id") != "app-id" || f.Get("scope") != scope {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if f.Get("client_secret") != "app-secret" {
		http.Error(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`, http.StatusUnauthorized)
		return
	}
	p.issued++
	p.valid = fmt.Sprintf("access-token-%d", p.issued)
	json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "ext_expires_in": 3599, "access_token": p.valid})
}

// reqs returns the list requests received since the last call.
func (p *portal) reqs() []listReq {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.requests
	p.requests = nil
	return out
}

// set changes the portal under its lock.
func (p *portal) set(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func activity(id string, at time.Time) map[string]any {
	return map[string]any{"_id": id, "timestamp": at.UnixMilli(), "created": at.Add(30 * time.Second).UnixMilli(),
		"eventTypeName": "EVENT_CATEGORY_LOGIN", "description": "Log on", "appName": "Microsoft 365",
		"user": map[string]any{"userName": "user1@contoso.com"}, "location": map[string]any{"countryCode": "US"}}
}

func alert(id string, at time.Time) map[string]any {
	return map[string]any{"_id": id, "timestamp": at.UnixMilli(), "title": "Impossible travel activity", "severityValue": 1,
		"statusValue": 0, "resolutionStatusValue": 0, "stories": []int{0},
		"entities": []map[string]any{{"id": "6204bdaf-ad46-4e99-a25d-374a0532c666", "label": "user1", "type": "account"}}}
}

// start points a plugin instance at the portal, which is started when it has to be.
func start(t *testing.T, p *portal, values map[string]any) *jstest.Harness {
	t.Helper()
	if p.pageSize == 0 {
		p.pageSize = 5000
	}
	if p.srv == nil {
		p.srv = httptest.NewServer(p)
		t.Cleanup(p.srv.Close)
	}
	vals := map[string]any{"Api-URL": p.srv.URL + p.prefix, "Api-Token": "tok", "Requests-Per-Minute": 6000}
	for k, v := range values {
		vals[k] = v
	}
	return jstest.New(t, ".", vals)
}

// oauthValues is the configuration of an instance that authenticates with an application.
func oauthValues(p *portal) map[string]any {
	return map[string]any{"Api": []string{"alert"}, "Auth": "oauth", "Api-Token": "", "Tenant-ID": "tenant-1",
		"Client-ID": "app-id", "Client-Secret": "app-secret", "Login-URL": p.srv.URL}
}

// written returns the _id of every entry, in the order they were written.
func written(t *testing.T, ents []jstest.Entry) string {
	t.Helper()
	var out []string
	for _, e := range ents {
		var rec struct {
			ID string `json:"_id"`
		}
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatalf("entry is not JSON: %v: %s", err, e.Data)
		}
		out = append(out, rec.ID)
	}
	return strings.Join(out, " ")
}

// checkpoint is what the plugin stores for a stream.
type checkpoint struct {
	By  string   `json:"by"`
	TS  int64    `json:"ts"`
	IDs []string `json:"ids"`
	Run *struct {
		Filters map[string]map[string]float64 `json:"filters"`
		Skip    int                           `json:"skip"`
		TS      int64                         `json:"ts"`
		IDs     []string                      `json:"ids"`
		Asc     bool                          `json:"asc"`
	} `json:"run"`
}

func stored(t *testing.T, h *jstest.Harness, stream string) (cp checkpoint) {
	t.Helper()
	raw, ok := h.RT.State()[stream+"-checkpoint"]
	if !ok {
		t.Fatalf("no checkpoint for %s in %v", stream, h.RT.State())
	}
	if err := json.Unmarshal([]byte(raw), &cp); err != nil {
		t.Fatalf("checkpoint %q: %v", raw, err)
	}
	sort.Strings(cp.IDs)
	return
}

func TestActivityScanPagesAndResumes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	base := now.Add(-time.Hour)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	// three activities in one millisecond in the middle and two at the end
	p := &portal{pageSize: 3, activities: []map[string]any{
		activity("a1", at(1)), activity("a2", at(2)), activity("a3", at(2)), activity("a4", at(2)),
		activity("a5", at(3)), activity("a6", at(4)), activity("a7", at(4)),
	}}
	first := start(t, p, map[string]any{"Api": []string{"activity"}, "Request-Interval": 45})

	// one page, then a restart: the pass carries on from the stored checkpoint
	if d := first.MustPoll(); d != 0 {
		t.Fatalf("first poll asked for %v with more pending", d)
	}
	if got := written(t, first.RT.Entries()); got != "a1" {
		t.Fatalf("first page wrote %q", got)
	}
	cp := stored(t, first, "activity")
	if cp.Run == nil || cp.Run.Filters["date"]["gte"] != float64(at(2).UnixMilli()) || cp.Run.TS != at(1).UnixMilli() {
		t.Fatalf("checkpoint during the pass: %+v", cp)
	}
	h := start(t, p, map[string]any{"Api": []string{"activity"}, "Request-Interval": 45})
	for k, v := range first.RT.State() {
		h.RT.SetState(k, v)
	}
	polls, delay := h.Drain(10)
	if polls != 2 || delay != 45*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	ents := h.RT.EntriesFor("defendercloudapps-activity")
	if got := written(t, ents); got != "a2 a3 a4 a5 a6 a7" {
		t.Fatalf("after the restart wrote %q", got)
	}
	if !ents[0].TS.Equal(at(2)) || !ents[5].TS.Equal(at(4)) {
		t.Fatalf("timestamps %v %v", ents[0].TS, ents[5].TS)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(ents[3].Data), &rec); err != nil || rec["appName"] != "Microsoft 365" || rec["user"].(map[string]any)["userName"] != "user1@contoso.com" {
		t.Fatalf("entry is not the record the API sent: %s", ents[3].Data)
	}

	reqs := p.reqs()
	if len(reqs) != 3 {
		t.Fatalf("%d requests", len(reqs))
	}
	for i, r := range reqs {
		b := r.Body
		if r.Path != activitiesPath || r.Auth != "Token tok" || r.Type != "application/json" || !b.IsScan || b.SortField != "date" ||
			b.SortDirection != "asc" || b.Limit == nil || *b.Limit != 500 || b.Skip != nil || len(b.Filters) != 1 || len(b.Filters["date"]) != 1 {
			t.Errorf("request %d: %+v", i, r)
		}
	}
	// the first request reaches back the lookback, the others use the filters the API handed out
	if from := time.UnixMilli(int64(reqs[0].Body.Filters["date"]["gte"])); from.Before(now.Add(-24*time.Hour-time.Second)) || from.After(now.Add(-24*time.Hour+time.Minute)) {
		t.Errorf("first request starts at %v", from)
	}
	if reqs[1].Body.Filters["date"]["gte"] != float64(at(2).UnixMilli()) || reqs[2].Body.Filters["date"]["gte"] != float64(at(2).UnixMilli()+1) {
		t.Errorf("requests did not follow nextQueryFilters: %+v %+v", reqs[1].Body, reqs[2].Body)
	}
	cp = stored(t, h, "activity")
	if cp.Run != nil || cp.By != "date" || cp.TS != at(4).UnixMilli() || strings.Join(cp.IDs, " ") != "a6 a7" {
		t.Fatalf("checkpoint after the pass: %+v", cp)
	}

	// a second pass asks from the checkpoint, is given a6 and a7 again and writes nothing
	h.RT.Reset()
	if d := h.MustPoll(); d != 45*time.Second {
		t.Fatalf("delay %v", d)
	}
	if reqs = p.reqs(); len(reqs) != 1 || reqs[0].Body.Filters["date"]["gte"] != float64(at(4).UnixMilli()) {
		t.Fatalf("requests %+v", reqs)
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries with nothing new", n)
	}
	// one more activity in the checkpoint's millisecond and a later one: both are
	// written, the two already written at that millisecond are not
	p.set(func() { p.activities = append(p.activities, activity("a8", at(4)), activity("a9", at(5))) })
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "a8 a9" {
		t.Fatalf("third pass wrote %q", got)
	}
	if cp = stored(t, h, "activity"); cp.TS != at(5).UnixMilli() || strings.Join(cp.IDs, " ") != "a9" {
		t.Fatalf("checkpoint %+v", cp)
	}
}

func TestActivityScanOddities(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	acts := []map[string]any{activity("a1", at(1)), activity("a2", at(2)), activity("a3", at(3)), activity("a4", at(3)), activity("a5", at(4))}

	// a scan whose pages share the records at their boundary: a3 comes twice, is written once
	p := &portal{pageSize: 3, overlap: true, activities: acts}
	h := start(t, p, map[string]any{"Api": []string{"activity"}})
	if polls, _ := h.Drain(10); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	if got := written(t, h.RT.Entries()); got != "a1 a2 a3 a4 a5" {
		t.Fatalf("overlapping pages wrote %q", got)
	}

	// a scan that reports more without the filters for it is followed with skip
	p = &portal{pageSize: 2, noNextFilters: true, activities: acts}
	h = start(t, p, map[string]any{"Api": []string{"activity"}})
	if polls, _ := h.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	if got := written(t, h.RT.Entries()); got != "a1 a2 a3 a4 a5" {
		t.Fatalf("without nextQueryFilters wrote %q", got)
	}
	reqs := p.reqs()
	if len(reqs) != 3 || reqs[0].Body.Skip != nil || *reqs[1].Body.Skip != 2 || *reqs[2].Body.Skip != 4 || !reqs[2].Body.IsScan {
		t.Fatalf("requests %+v", reqs)
	}

	// an answer that counts records and lists none leaves the checkpoint alone and is
	// reported, since a stream that is given this every time is not moving
	before := h.RT.State()["activity-checkpoint"]
	p.set(func() { p.countOnly = true })
	h.RT.Reset()
	h.MustPoll()
	if warns := h.RT.LogsAt("warn"); len(warns) != 1 || warns[0].Fields["total"] != "1" || h.RT.State()["activity-checkpoint"] != before || len(h.RT.Entries()) != 0 {
		t.Fatalf("warnings %+v, checkpoint %s", warns, h.RT.State()["activity-checkpoint"])
	}

	// with scan mode off, activities are listed 100 at a time with skip
	p = &portal{pageSize: 3, activities: acts}
	h = start(t, p, map[string]any{"Api": []string{"activity"}, "Activity-Scan": false})
	if polls, _ := h.Drain(10); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	if got := written(t, h.RT.Entries()); got != "a1 a2 a3 a4 a5" {
		t.Fatalf("without scan wrote %q", got)
	}
	reqs = p.reqs()
	if len(reqs) != 2 || reqs[0].Body.IsScan || *reqs[0].Body.Limit != 100 || *reqs[0].Body.Skip != 0 || *reqs[1].Body.Skip != 3 {
		t.Fatalf("requests %+v", reqs)
	}
}

func TestAlertsPageBySkip(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	p := &portal{pageSize: 2}
	for i := 1; i <= 5; i++ {
		p.alerts = append(p.alerts, alert(fmt.Sprintf("603f704aaf7417985bbf3b2%d", i), at(i)))
	}
	// a 64 bit integer has to come through digit for digit
	p.alerts[0]["idValue"] = json.RawMessage("9007199254740993123")
	h := start(t, p, map[string]any{"Api": []string{"alert"}, "Lookback": 2})

	polls, delay := h.Drain(10)
	if polls != 3 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	ents := h.RT.EntriesFor("defendercloudapps-alert")
	if len(ents) != 5 || len(h.RT.Entries()) != 5 {
		t.Fatalf("%d alert entries of %d", len(ents), len(h.RT.Entries()))
	}
	for i, e := range ents {
		if !e.TS.Equal(at(i+1)) || !strings.Contains(e.Data, fmt.Sprintf(`"_id":"603f704aaf7417985bbf3b2%d"`, i+1)) || !strings.Contains(e.Data, `"title":"Impossible travel activity"`) {
			t.Errorf("entry %d at %v: %s", i, e.TS, e.Data)
		}
	}
	if !strings.Contains(ents[0].Data, `"idValue":9007199254740993123,`) {
		t.Errorf("a large integer was not kept: %s", ents[0].Data)
	}
	reqs := p.reqs()
	if len(reqs) != 3 {
		t.Fatalf("%d requests", len(reqs))
	}
	from := reqs[0].Body.Filters["date"]["gte"]
	for i, r := range reqs {
		b := r.Body
		if r.Path != alertsPath || b.IsScan || b.SortField != "date" || b.SortDirection != "asc" || *b.Limit != 100 || *b.Skip != i*2 || b.Filters["date"]["gte"] != from {
			t.Errorf("request %d: %+v", i, r)
		}
	}
	if d := time.Since(time.UnixMilli(int64(from))); d < 2*time.Hour || d > 2*time.Hour+time.Minute {
		t.Errorf("first request reaches back %v", d)
	}
	cp := stored(t, h, "alert")
	if cp.Run != nil || cp.TS != at(5).UnixMilli() || strings.Join(cp.IDs, " ") != "603f704aaf7417985bbf3b25" {
		t.Fatalf("checkpoint %+v", cp)
	}

	// nothing is written twice, and a new alert is
	h.RT.Reset()
	h.Drain(10)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("second pass wrote %d entries", n)
	}
	p.set(func() { p.alerts = append(p.alerts, alert("new", at(6))) })
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "new" {
		t.Fatalf("third pass wrote %q", got)
	}
}

// A server that pays no attention to the sort direction must not cost any records: the
// checkpoint is the newest time of a whole pass, not of its last page.
func TestNewestFirst(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	p := &portal{pageSize: 2, descending: true}
	for i := 1; i <= 5; i++ {
		p.alerts = append(p.alerts, alert(fmt.Sprintf("al%d", i), at(i)))
	}
	h := start(t, p, map[string]any{"Api": []string{"alert"}})
	h.MustPoll()
	if cp := stored(t, h, "alert"); cp.Run == nil || cp.TS >= at(1).UnixMilli() || cp.Run.TS != at(5).UnixMilli() {
		t.Fatalf("the checkpoint moved before the pass ended: %+v", cp)
	}
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "al5 al4 al3 al2 al1" {
		t.Fatalf("wrote %q", got)
	}
	if cp := stored(t, h, "alert"); cp.Run != nil || cp.TS != at(5).UnixMilli() || strings.Join(cp.IDs, " ") != "al5" {
		t.Fatalf("checkpoint %+v", cp)
	}
	h.RT.Reset()
	p.set(func() { p.alerts = append(p.alerts, alert("al6", at(5)), alert("al7", at(7))) })
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "al7 al6" {
		t.Fatalf("second pass wrote %q", got)
	}
}

// A long pass by skip starts again from the newest time it has written, so that skip
// stays small however much there is to fetch.
func TestLongPassStartsAgain(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{pageSize: 100}
	const total = 1150
	for i := 0; i < total; i++ {
		p.alerts = append(p.alerts, alert(fmt.Sprintf("al%04d", i), base.Add(time.Duration(i)*10*time.Millisecond)))
	}
	h := start(t, p, map[string]any{"Api": []string{"alert"}})
	if polls, _ := h.Drain(20); polls != 12 {
		t.Fatalf("%d polls", polls)
	}
	ents := h.RT.Entries()
	if len(ents) != total {
		t.Fatalf("%d entries", len(ents))
	}
	for i, e := range ents {
		if !strings.Contains(e.Data, fmt.Sprintf(`"al%04d"`, i)) {
			t.Fatalf("entry %d is %s", i, e.Data)
		}
	}
	reqs := p.reqs()
	for i, r := range reqs {
		if *r.Body.Skip > 900 {
			t.Errorf("request %d skips %d", i, *r.Body.Skip)
		}
	}
	if b := reqs[10].Body; *b.Skip != 0 || b.Filters["date"]["gte"] != float64(base.Add(9990*time.Millisecond).UnixMilli()) {
		t.Fatalf("the pass did not start again from the newest time: %+v", b)
	}
}

func TestCreatedSortField(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	at := func(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }
	late := func() map[string]any {
		// happened before everything else, saved after it
		rec := activity("late", at(1))
		rec["created"] = at(300).UnixMilli()
		return rec
	}
	acts := []map[string]any{activity("a1", at(10)), activity("a2", at(20))}

	p := &portal{activities: acts}
	h := start(t, p, map[string]any{"Api": []string{"activity"}, "Activity-Sort-Field": "created"})
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "a1 a2" {
		t.Fatalf("wrote %q", got)
	}
	reqs := p.reqs()
	if b := reqs[0].Body; b.SortField != "created" || len(b.Filters) != 1 || b.Filters["created"]["gte"] == 0 {
		t.Fatalf("request %+v", b)
	}
	// the checkpoint is the time the newest activity was saved
	if cp := stored(t, h, "activity"); cp.By != "created" || cp.TS != at(50).UnixMilli() {
		t.Fatalf("checkpoint %+v", cp)
	}
	h.RT.Reset()
	p.set(func() { p.activities = append(p.activities, late()) })
	h.Drain(10)
	ents := h.RT.Entries()
	if got := written(t, ents); got != "late" {
		t.Fatalf("second pass wrote %q", got)
	}
	// and the entry still carries the time the activity happened
	if !ents[0].TS.Equal(at(1)) {
		t.Fatalf("timestamp %v", ents[0].TS)
	}

	// followed by date, which is the default, the same activity is not seen: it is
	// older than the checkpoint by the time it arrives
	p = &portal{activities: acts}
	h = start(t, p, map[string]any{"Api": []string{"activity"}})
	h.Drain(10)
	h.RT.Reset()
	p.set(func() { p.activities = append(p.activities, late()) })
	h.Drain(10)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("an activity older than the checkpoint was written: %+v", h.RT.Entries())
	}
	// changing the sort field keeps the checkpoint's time
	h2 := start(t, p, map[string]any{"Api": []string{"activity"}, "Activity-Sort-Field": "created"})
	for k, v := range h.RT.State() {
		h2.RT.SetState(k, v)
	}
	h2.Drain(10)
	if got := written(t, h2.RT.Entries()); got != "a1 a2 late" {
		t.Fatalf("after the change wrote %q", got)
	}
}

func TestOddRecords(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	noID := activity("", base.Add(2*time.Second))
	delete(noID, "_id")
	noTime := activity("no-time", base)
	delete(noTime, "timestamp")
	numeric := activity("", base.Add(3*time.Second))
	numeric["_id"] = json.RawMessage("90071992547409931")
	p := &portal{activities: []map[string]any{noTime, activity("a1", base.Add(time.Second)), noID, numeric}}
	h := start(t, p, map[string]any{"Api": []string{"activity"}})
	h.Drain(10)
	ents := h.RT.Entries()
	if len(ents) != 3 || strings.Contains(ents[0].Data+ents[1].Data+ents[2].Data, "no-time") {
		t.Fatalf("entries %+v", ents)
	}
	if !strings.Contains(ents[2].Data, `"_id":90071992547409931,`) {
		t.Fatalf("numeric ID was not kept: %s", ents[2].Data)
	}
	// a record that cannot be placed in time is reported and not written
	if errs := h.RT.LogsAt("error"); len(errs) != 1 || errs[0].Fields["count"] != "1" || errs[0].Fields["field"] != "timestamp" {
		t.Fatalf("error log %+v", errs)
	}
	if cp := stored(t, h, "activity"); strings.Join(cp.IDs, " ") != "90071992547409931" {
		t.Fatalf("checkpoint %+v", cp)
	}

	// a record without an _id is told apart by its content
	twin := func(desc string) map[string]any {
		rec := activity("", base.Add(10*time.Second))
		delete(rec, "_id")
		rec["description"] = desc
		return rec
	}
	p.set(func() { p.activities = append(p.activities, twin("one"), twin("two")) })
	h.RT.Reset()
	h.Drain(10)
	if n := len(h.RT.Entries()); n != 2 {
		t.Fatalf("%d entries for two records without an ID", n)
	}
	if cp := stored(t, h, "activity"); len(cp.IDs) != 2 || !strings.HasPrefix(cp.IDs[0], "sha256:") {
		t.Fatalf("checkpoint %+v", cp)
	}
	h.RT.Reset()
	p.set(func() { p.activities = append(p.activities, twin("three")) })
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, `"description":"three"`) {
		t.Fatalf("entries %+v", ents)
	}
}

func TestOAuth(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{oauth: true, pageSize: 1, alerts: []map[string]any{alert("al1", base), alert("al2", base.Add(time.Second))}}
	p.srv = httptest.NewServer(p)
	t.Cleanup(p.srv.Close)
	h := start(t, p, oauthValues(p))
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "al1 al2" {
		t.Fatalf("wrote %q", got)
	}
	// one token is asked for, with the application's credentials, and used for every request
	p.mu.Lock()
	forms := p.tokenForms
	p.mu.Unlock()
	if len(forms) != 1 || forms[0].Get("client_secret") != "app-secret" || forms[0].Get("scope") != scope || len(forms[0]) != 4 {
		t.Fatalf("token requests %v", forms)
	}
	reqs := p.reqs()
	if len(reqs) != 2 || reqs[0].Auth != "Bearer access-token-1" || reqs[1].Auth != "Bearer access-token-1" {
		t.Fatalf("requests %+v", reqs)
	}

	// a token that is refused before its time is up is replaced, once, within the poll
	p.set(func() {
		p.valid = "revoked"
		p.alerts = append(p.alerts, alert("al3", base.Add(2*time.Second)))
	})
	h.RT.Reset()
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "al3" {
		t.Fatalf("after the token was refused wrote %q", got)
	}
	reqs = p.reqs()
	if len(reqs) < 2 || reqs[0].Auth != "Bearer access-token-1" || reqs[1].Auth != "Bearer access-token-2" {
		t.Fatalf("requests %+v", reqs)
	}
	// a token that keeps being refused is an error, not a loop, and is not in the error
	// even though this server repeats it
	p.set(func() { p.refuseAll = true })
	p.reqs()
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "invalid status code 401") || strings.Contains(err.Error(), "access-token") {
		t.Fatalf("refused token: %v", err)
	}
	if n := len(p.reqs()); n != 2 {
		t.Fatalf("%d requests with a token that is always refused", n)
	}
	p.set(func() { p.refuseAll = false })

	// a client secret that is refused: the poll fails, nothing is asked of the API, and
	// the secret is not in the error
	p.reqs()
	vals := oauthValues(p)
	vals["Client-Secret"] = "wrong-secret-value"
	wrong := start(t, p, vals)
	_, err = wrong.Poll()
	if err == nil || !strings.Contains(err.Error(), "token request failed with status 401") || !strings.Contains(err.Error(), "AADSTS7000215") ||
		strings.Contains(err.Error(), "wrong-secret-value") {
		t.Fatalf("refused secret: %v", err)
	}
	if len(p.reqs()) != 0 || len(wrong.RT.State()) != 0 {
		t.Fatalf("a refused secret got as far as the API")
	}
}

func TestTokenAuth(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{activities: []map[string]any{activity("a1", base)}, alerts: []map[string]any{alert("al1", base)}}
	h := start(t, p, map[string]any{"Api": []string{"activity", "alert"}})
	h.MustPoll()
	reqs := p.reqs()
	if len(reqs) != 2 || reqs[0].Auth != "Token tok" || reqs[1].Auth != "Token tok" || len(h.RT.Entries()) != 2 {
		t.Fatalf("requests %+v", reqs)
	}
	p.mu.Lock()
	asked := len(p.tokenForms)
	p.mu.Unlock()
	if asked != 0 {
		t.Fatal("a token was asked for without OAuth")
	}
	// a wrong token is a refusal, and it is not in the error even when the server repeats it
	bad := start(t, p, map[string]any{"Api": []string{"alert"}, "Api-Token": "wrong-token-value"})
	_, err := bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "invalid status code 401") || !strings.Contains(err.Error(), "Invalid token") ||
		strings.Contains(err.Error(), "wrong-token-value") {
		t.Fatalf("bad token: %v", err)
	}
	if len(bad.RT.State()) != 0 || len(p.reqs()) != 1 {
		t.Fatalf("a refused token changed something: %v", bad.RT.State())
	}
}

func TestThrottling(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{alerts: []map[string]any{alert("al1", base)}, throttle: 1, retryAfter: "1"}
	h := start(t, p, map[string]any{"Api": []string{"alert"}})
	startAt := time.Now()
	h.MustPoll()
	if waited := time.Since(startAt); waited < 900*time.Millisecond {
		t.Fatalf("waited %v after a 429 with Retry-After: 1", waited)
	}
	if got := written(t, h.RT.Entries()); got != "al1" || len(p.reqs()) != 2 {
		t.Fatalf("wrote %q", got)
	}
	if warns := h.RT.LogsAt("warn"); len(warns) != 1 || warns[0].Fields["wait_ms"] != "1000" {
		t.Fatalf("warnings %+v", warns)
	}
	// throttled every time: the poll gives up and the checkpoint stays where it was
	before := h.RT.State()["alert-checkpoint"]
	p.set(func() {
		p.throttle, p.retryAfter = 100, "0"
		p.alerts = append(p.alerts, alert("al2", base.Add(time.Second)))
	})
	h.RT.Reset()
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "still throttled after 3 attempts") {
		t.Fatalf("throttled poll: %v", err)
	}
	if len(p.reqs()) != 3 || len(h.RT.Entries()) != 0 || h.RT.State()["alert-checkpoint"] != before {
		t.Fatalf("a throttled poll changed something")
	}
	p.set(func() { p.throttle = 0 })
	h.MustPoll()
	if got := written(t, h.RT.Entries()); got != "al2" {
		t.Fatalf("after the throttling wrote %q", got)
	}
}

func TestFailuresLeaveCheckpointsAlone(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{pageSize: 2, failNext: 1}
	for i := 1; i <= 5; i++ {
		p.activities = append(p.activities, activity(fmt.Sprintf("a%d", i), base.Add(time.Duration(i)*time.Second)))
	}
	h := start(t, p, map[string]any{"Api": []string{"activity"}})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "/activities/: invalid status code 500") {
		t.Fatalf("a 500 was not reported: %v", err)
	}
	if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 || len(p.reqs()) != 1 {
		t.Fatalf("a refused request changed something: %v", h.RT.State())
	}

	// a failure in the middle of a pass: the pass carries on from the page that failed
	h.MustPoll()
	during := h.RT.State()["activity-checkpoint"]
	for _, breakIt := range []func(){
		func() { p.failNext, p.failStatus = 1, http.StatusBadGateway },
		func() { p.noData = true },
	} {
		p.set(breakIt)
		if _, err := h.Poll(); err == nil {
			t.Fatal("a failed request was not reported")
		}
		if got := h.RT.State()["activity-checkpoint"]; got != during {
			t.Fatalf("a failed request moved the checkpoint from %s to %s", during, got)
		}
		p.set(func() { p.noData = false })
	}
	// a connection that drops is tried again within the poll, after a wait
	p.set(func() { p.dropNext = 1 })
	p.reqs()
	startAt := time.Now()
	h.MustPoll()
	if n := len(p.reqs()); n != 2 || time.Since(startAt) < 900*time.Millisecond {
		t.Fatalf("%d requests in %v for a dropped connection", n, time.Since(startAt))
	}
	h.Drain(10)
	if got := written(t, h.RT.Entries()); got != "a1 a2 a3 a4 a5" {
		t.Fatalf("wrote %q", got)
	}
}

// One API being refused does not keep the other from being read.
func TestOneStreamFailing(t *testing.T) {
	base := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Hour)
	p := &portal{failPath: activitiesPath, activities: []map[string]any{activity("a1", base)}, alerts: []map[string]any{alert("al1", base)}}
	h := start(t, p, map[string]any{"Api": []string{"activity", "alert"}})
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "/activities/: invalid status code 403") || !strings.Contains(err.Error(), "Insufficient role based permissions") {
		t.Fatalf("the refusal was not reported: %v", err)
	}
	if got := written(t, h.RT.EntriesFor("defendercloudapps-alert")); got != "al1" || len(h.RT.Entries()) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	st := h.RT.State()
	if _, ok := st["activity-checkpoint"]; ok || st["alert-checkpoint"] == "" {
		t.Fatalf("state %v", st)
	}
	// and the alert is not written again while the activities stay refused
	h.RT.Reset()
	if _, err = h.Poll(); err == nil || len(h.RT.Entries()) != 0 {
		t.Fatalf("second poll: %v, %+v", err, h.RT.Entries())
	}
}

func TestTagsAndURL(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	old := activity("old", now.Add(-2*time.Hour))
	p := &portal{prefix: "/cas", activities: []map[string]any{old, activity("a1", now.Add(-time.Minute))}, alerts: []map[string]any{alert("al1", now.Add(-time.Minute))}}
	p.srv = httptest.NewServer(p)
	t.Cleanup(p.srv.Close)
	// the URL may be given with /api, as the documentation writes it, and with a path
	// in front of that; each API goes to a tag of its own under the prefix
	h := start(t, p, map[string]any{"Api-URL": p.srv.URL + "/cas/api/", "Api": []string{"activity", "alert"}, "Tag-Prefix": "mdca", "Lookback": 1})
	h.MustPoll()
	if a, al := written(t, h.RT.EntriesFor("mdca-activity")), written(t, h.RT.EntriesFor("mdca-alert")); a != "a1" || al != "al1" || len(h.RT.Entries()) != 2 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	if reqs := p.reqs(); len(reqs) != 2 || reqs[0].Path != "/cas"+activitiesPath || reqs[1].Path != "/cas"+alertsPath {
		t.Fatalf("requests %+v", reqs)
	}
	// a lookback of nothing starts from now, and an answer with null for its records is
	// an answer with none
	p.set(func() { p.nullForNone = true })
	h = start(t, p, map[string]any{"Api-URL": p.srv.URL + "/cas/api/v1", "Api": []string{"activity"}, "Tag-Name": "one", "Lookback": 0})
	h.MustPoll()
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries from before the first run", n)
	}
	p.set(func() { p.activities = append(p.activities, activity("a2", time.Now().Add(time.Second))) })
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "one" {
		t.Fatalf("entries %+v", ents)
	}
}

func TestConfiguration(t *testing.T) {
	pl, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	const u = "https://mytenant.us2.portal.cloudappsecurity.com"
	oauth := func(without string, extra ...string) map[string]any {
		vals := map[string]any{"Api-URL": u, "Api": []string{"alert"}, "Auth": "oauth", "Tenant-ID": "t", "Client-ID": "c", "Client-Secret": "s"}
		delete(vals, without)
		for i := 0; i+1 < len(extra); i += 2 {
			vals[extra[i]] = extra[i+1]
		}
		return vals
	}
	for name, vals := range map[string]map[string]any{
		"no url":             {"Api-Token": "t", "Api": []string{"alert"}},
		"no api":             {"Api-URL": u, "Api-Token": "t"},
		"bad api":            {"Api-URL": u, "Api-Token": "t", "Api": []string{"files"}},
		"no token":           {"Api-URL": u, "Api": []string{"alert"}},
		"token, auth named":  {"Api-URL": u, "Api": []string{"alert"}, "Auth": "token", "Client-Secret": "s"},
		"bad auth":           {"Api-URL": u, "Api-Token": "t", "Api": []string{"alert"}, "Auth": "basic"},
		"oauth no tenant":    oauth("Tenant-ID"),
		"oauth no client":    oauth("Client-ID"),
		"oauth no secret":    oauth("Client-Secret", "Api-Token", "t"),
		"url with password":  {"Api-URL": "https://user:pw@mytenant.us2.portal.cloudappsecurity.com", "Api-Token": "t", "Api": []string{"alert"}},
		"bad login url":      oauth("", "Login-URL", "https://login.example.com:port"),
		"zero rpm":           {"Api-URL": u, "Api-Token": "t", "Api": []string{"alert"}, "Requests-Per-Minute": 0},
		"negative lookback":  {"Api-URL": u, "Api-Token": "t", "Api": []string{"alert"}, "Lookback": -1},
		"zero interval":      {"Api-URL": u, "Api-Token": "t", "Api": []string{"alert"}, "Request-Interval": 0},
		"bad sort field":     {"Api-URL": u, "Api-Token": "t", "Api": []string{"activity"}, "Activity-Sort-Field": "timestamp"},
		"one tag for two":    {"Api-URL": u, "Api-Token": "t", "Api": []string{"activity", "alert"}, "Tag-Name": "one"},
		"unknown setting":    {"Api-URL": u, "Api-Token": "t", "Api": []string{"alert"}, "Password": "x"},
		"oauth with a token": oauth("Tenant-ID", "Api-Token", "t"),
	} {
		if _, err := jstest.Build(t, pl, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// what is accepted, and the tags it writes to; nothing is polled here
	h := jstest.NewPlugin(t, pl, map[string]any{"Api-URL": "mytenant.us2.portal.cloudappsecurity.com", "Api-Token": "t", "Api": []string{"activity", "alert"}})
	if tags := h.Config.Tags(); len(tags) != 2 || tags[0] != "defendercloudapps-activity" || tags[1] != "defendercloudapps-alert" {
		t.Fatalf("tags %v", tags)
	}
	h = jstest.NewPlugin(t, pl, oauth(""))
	if tags := h.Config.Tags(); len(tags) != 1 || tags[0] != "defendercloudapps-alert" {
		t.Fatalf("tags %v", tags)
	}
	if hosts := pl.Manifest.HTTP.AllowedHosts; strings.Join(hosts, " ") != "{host:Api-URL} login.microsoftonline.com {host:Login-URL}" {
		t.Fatalf("allowed hosts %v", hosts)
	}
}
