/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package microsoft

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	tenant = "11111111-2222-3333-4444-555555555555"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	secret = "s3cret-value-never-logged"
	subA   = "0a0a0a0a-0000-4000-8000-00000000000a"
	subB   = "0b0b0b0b-0000-4000-8000-00000000000b"

	signIns  = "/v1.0/auditLogs/signIns"
	users    = "/v1.0/users"
	huntPath = "/v1.0/security/runHuntingQuery"
	rgPath   = "/providers/Microsoft.ResourceGraph/resources"
)

// the scope a token is asked for says which API it is for
var scopes = map[string]string{
	"https://graph.microsoft.com/.default":              "graph",
	"https://management.azure.com/.default":             "arm",
	"https://api.securitycenter.microsoft.com/.default": "defender",
	"https://api.security.microsoft.com/.default":       "xdr",
}

// call is one request the cloud received.
type call struct {
	svc, method, path string
	query             url.Values
	body              string
	token             string // the bearer token it carried
}

func (c call) String() string { return c.svc + " " + c.method + " " + c.path }

// list is a collection an API serves.
type list struct {
	records   []any
	timeField string // the field a $filter on time is applied to
	link      string // member the next link is sent in; pages are c.pageSize records
	relative  bool   // send the next link without scheme and host
	capTop    bool   // no paging: $top and $skip cut the result, as Defender does
}

// cloud is a stand in for the Microsoft identity platform and four of its APIs, each on
// a server of its own so that a request sent to the wrong one is noticed.
type cloud struct {
	t   *testing.T
	mu  sync.Mutex
	srv map[string]*httptest.Server

	calls     []call
	tokens    map[string]string // the token each API currently accepts
	issued    int
	expiresIn int
	pageSize  int

	fail     map[string]int      // answer this many requests to an API with a 500
	failPath map[string]int      // the same for one path
	throttle map[string][]string // answer with 429 and these Retry-After values, in turn
	drop     map[string]int      // drop the connection on this many requests
	reject   map[string]bool     // answer every request to an API with a 401
	redirect map[string]string   // answer every request to an API with a 307 to this address
	badLink  string              // sent as the next link of a first page
	loop     bool                // send a second page's own URL as its next link

	lists     map[string]*list // by "svc path"
	tables    map[string][]any // advanced hunting tables
	resources []any            // what Resource Graph has
}

func newCloud(t *testing.T) *cloud {
	c := &cloud{
		t: t, srv: map[string]*httptest.Server{}, tokens: map[string]string{}, expiresIn: 3600,
		fail: map[string]int{}, failPath: map[string]int{}, throttle: map[string][]string{}, drop: map[string]int{},
		reject: map[string]bool{}, redirect: map[string]string{}, lists: map[string]*list{}, tables: map[string][]any{},
	}
	for _, svc := range []string{"auth", "graph", "arm", "defender", "xdr"} {
		c.srv[svc] = httptest.NewServer(c.handler(svc))
		t.Cleanup(c.srv[svc].Close)
	}
	return c
}

func (c *cloud) handler(svc string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		defer c.mu.Unlock()
		if to := c.redirect[svc]; to != "" {
			c.calls = append(c.calls, call{svc: svc, method: r.Method, path: r.URL.Path})
			http.Redirect(w, r, to+r.URL.RequestURI(), http.StatusTemporaryRedirect)
			return
		}
		if svc == "auth" {
			c.serveToken(w, r, string(body))
			return
		}
		cl := call{svc: svc, method: r.Method, path: r.URL.Path, query: r.URL.Query(), body: string(body),
			token: strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")}
		c.calls = append(c.calls, cl)
		switch {
		case c.drop[svc] > 0:
			c.drop[svc]--
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		case len(c.throttle[svc]) > 0:
			w.Header().Set("Retry-After", c.throttle[svc][0])
			c.throttle[svc] = c.throttle[svc][1:]
			w.WriteHeader(http.StatusTooManyRequests)
		case c.fail[svc] > 0 || c.failPath[r.URL.Path] > 0:
			if c.fail[svc] > 0 {
				c.fail[svc]--
			} else {
				c.failPath[r.URL.Path]--
			}
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, `{"error":{"code":"InternalServerError","message":"details that stay on the server"}}`)
		case c.reject[svc] || cl.token == "" || cl.token != c.tokens[svc]:
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":{"code":"InvalidAuthenticationToken","message":"Access token has expired or is not yet valid."}}`)
		case svc == "graph" && r.URL.Path == huntPath:
			c.serveHunt(w, cl)
		case svc == "arm" && r.URL.Path == rgPath:
			c.serveResourceGraph(w, cl)
		case svc == "defender" && r.URL.Path == "/api/exposureScore":
			io.WriteString(w, `{"@odata.context":"https://api.securitycenter.microsoft.com/api/$metadata#ExposureScore/$entity","time":"2026-03-04T05:06:07.1234567Z","score":33.49,"rbacGroupName":null}`)
		default:
			l := c.lists[svc+" "+r.URL.Path]
			if l == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			c.serveList(w, r, svc, l)
		}
	}
}

func (c *cloud) serveToken(w http.ResponseWriter, r *http.Request, body string) {
	form, _ := url.ParseQuery(body)
	svc := scopes[form.Get("scope")]
	c.calls = append(c.calls, call{svc: "auth", method: r.Method, path: r.URL.Path, query: form, body: svc})
	w.Header().Set("Content-Type", "application/json")
	switch {
	case len(c.throttle["auth"]) > 0:
		w.Header().Set("Retry-After", c.throttle["auth"][0])
		c.throttle["auth"] = c.throttle["auth"][1:]
		w.WriteHeader(http.StatusTooManyRequests)
	case r.Method != http.MethodPost || r.URL.Path != "/"+tenant+"/oauth2/v2.0/token" || r.URL.RawQuery != "":
		w.WriteHeader(http.StatusNotFound)
	case r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || form.Get("grant_type") != "client_credentials" ||
		form.Get("client_id") != client || svc == "" || len(form) != 4:
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"invalid_request"}`)
	case form.Get("client_secret") != secret:
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
	default:
		c.issued++
		c.tokens[svc] = fmt.Sprintf("tok-%s-%d", svc, c.issued)
		json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": c.expiresIn, "access_token": c.tokens[svc]})
	}
}

var filterRx = regexp.MustCompile(`^(\w+) ge '?([^' ]+)'? and (\w+) (lt|le) '?([^' ]+)'?$`)

// window reads the time window out of a $filter.
func (c *cloud) window(filter string) (field string, from, to time.Time, inclusive bool) {
	m := filterRx.FindStringSubmatch(filter)
	if m == nil || m[1] != m[3] {
		c.t.Errorf("$filter %q is not a time window", filter)
		return
	}
	from, err1 := time.Parse(time.RFC3339Nano, m[2])
	to, err2 := time.Parse(time.RFC3339Nano, m[5])
	if err1 != nil || err2 != nil {
		c.t.Errorf("$filter %q does not hold two times", filter)
	}
	return m[1], from, to, m[4] == "le"
}

// within keeps the records whose time field is in a window.  A record without a time
// that can be read, which the real APIs do send now and then, is always returned.
func within(recs []any, field string, from, to time.Time, inclusive bool) []any {
	out := make([]any, 0, len(recs))
	for _, r := range recs {
		m, _ := r.(map[string]any)
		s, _ := m[field].(string)
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil || (!at.Before(from) && (at.Before(to) || (inclusive && at.Equal(to)))) {
			out = append(out, r)
		}
	}
	return out
}

func (c *cloud) serveList(w http.ResponseWriter, r *http.Request, svc string, l *list) {
	q := r.URL.Query()
	recs := append([]any{}, l.records...)
	if f := q.Get("$filter"); f != "" {
		field, from, to, incl := c.window(f)
		if field != l.timeField {
			c.t.Errorf("%s is filtered on %q, its time field is %q", r.URL.Path, field, l.timeField)
		}
		recs = within(recs, field, from, to, incl)
	}
	start, _ := strconv.Atoi(q.Get("$skiptoken"))
	top, _ := strconv.Atoi(q.Get("$top"))
	size := len(recs)
	if l.capTop {
		start, _ = strconv.Atoi(q.Get("$skip"))
		if top > 0 {
			size = top
		}
	} else if c.pageSize > 0 {
		size = c.pageSize
	} else if top > 0 {
		size = top
	}
	start = min(start, len(recs))
	end := min(start+size, len(recs))
	out := map[string]any{"value": recs[start:end]}
	if l.link != "" && end < len(recs) {
		q.Set("$skiptoken", strconv.Itoa(end))
		next := r.URL.Path + "?" + q.Encode()
		if !l.relative {
			next = c.srv[svc].URL + next
		}
		if c.badLink != "" && start == 0 {
			next = c.badLink
		} else if c.loop && start > 0 {
			next = c.srv[svc].URL + r.URL.RequestURI()
		}
		out[l.link] = next
	}
	json.NewEncoder(w).Encode(out)
}

var huntRx = regexp.MustCompile(`^(\w+) \| where Timestamp >= datetime\((\S+)\) and Timestamp < datetime\((\S+)\) \| take (\d+)$`)

func (c *cloud) serveHunt(w http.ResponseWriter, cl call) {
	var req struct{ Query, Timespan string }
	if err := json.Unmarshal([]byte(cl.body), &req); err != nil || cl.method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	m := huntRx.FindStringSubmatch(req.Query)
	if m == nil || req.Timespan != m[2]+"/"+m[3] {
		c.t.Errorf("hunting query %q with timespan %q", req.Query, req.Timespan)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	from, _ := time.Parse(time.RFC3339Nano, m[2])
	to, _ := time.Parse(time.RFC3339Nano, m[3])
	take, _ := strconv.Atoi(m[4])
	rows := within(c.tables[m[1]], "Timestamp", from, to, false)
	json.NewEncoder(w).Encode(map[string]any{"schema": []any{}, "results": rows[:min(take, len(rows))]})
}

func (c *cloud) serveResourceGraph(w http.ResponseWriter, cl call) {
	var req struct {
		Subscriptions []string
		Query         string
		Options       map[string]any
	}
	if err := json.Unmarshal([]byte(cl.body), &req); err != nil || cl.method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	start := 0
	if tok, ok := req.Options["$skipToken"].(string); ok {
		start, _ = strconv.Atoi(strings.TrimPrefix(tok, "page-"))
	}
	top, _ := req.Options["$top"].(float64)
	end := min(start+int(top), len(c.resources))
	out := map[string]any{"totalRecords": len(c.resources), "count": end - start, "data": c.resources[start:end], "resultTruncated": "false"}
	if end < len(c.resources) {
		out["$skipToken"] = "page-" + strconv.Itoa(end)
	}
	json.NewEncoder(w).Encode(out)
}

// taken returns the requests received since the last time it was asked.
func (c *cloud) taken() []call {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.calls
	c.calls = nil
	return out
}

// seq is taken as one line: "auth graph" for a token request, "graph GET /path" for the rest.
func (c *cloud) seq() string {
	var parts []string
	for _, cl := range c.taken() {
		if cl.svc == "auth" {
			parts = append(parts, "auth "+cl.body)
		} else {
			parts = append(parts, cl.String())
		}
	}
	return strings.Join(parts, ", ")
}

func (c *cloud) set(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn()
}

func (c *cloud) values(over map[string]any) map[string]any {
	vals := map[string]any{
		"Tenant-ID": tenant, "Client-ID": client, "Client-Secret": secret,
		"Auth-Host": c.srv["auth"].URL, "Graph-Host": c.srv["graph"].URL, "ARM-Host": c.srv["arm"].URL,
		"Defender-Host": c.srv["defender"].URL, "Defender-XDR-Host": c.srv["xdr"].URL,
		"Requests-Per-Minute": 6000, "Request-Interval": 60, "Lookback": 1,
	}
	maps.Copy(vals, over)
	return vals
}

func (c *cloud) start(over map[string]any) *jstest.Harness {
	c.t.Helper()
	h := jstest.New(c.t, ".", c.values(over))
	// Whatever a test is about, every entry it leaves behind has to name its dataset in
	// _source and carry nothing else beside the record, and under the default tags it has
	// to be in the tag of that dataset's family.
	c.t.Cleanup(func() {
		for _, e := range h.RT.Entries() {
			src, _ := e.Values["_source"].(string)
			if len(e.Values) != 1 || familyTags[src] == "" || (strings.HasPrefix(e.Tag, "ms-") && e.Tag != familyTags[src]) {
				c.t.Errorf("an entry in %s carries %v, want only its dataset in _source and the tag %s", e.Tag, e.Values, familyTags[src])
				return
			}
		}
	})
	return h
}

// entriesOf returns the entries a dataset wrote.  A dataset shares its tag with others of its
// kind, so what tells its entries apart is their _source value.
func entriesOf(rt *jstest.Runtime, dataset string) []jstest.Entry {
	return rt.EntriesWith("_source", dataset)
}

// familyTags is the tag every dataset is written to, which is the consolidated layout of
// the native Microsoft ingester.
var familyTags = map[string]string{
	"entra-signins":                       "ms-entra-signin",
	"entra-directory-audits":              "ms-entra-audit",
	"entra-risk-detections":               "ms-entra-risk",
	"entra-risky-users":                   "ms-entra-risk",
	"entra-users":                         "ms-entra-directory",
	"entra-groups":                        "ms-entra-directory",
	"intune-audit-events":                 "ms-intune",
	"defender-xdr-incidents":              "ms-defender-xdr-incidents",
	"defender-incidents":                  "ms-defender-xdr-incidents",
	"defender-xdr-alerts":                 "ms-defender-xdr-alerts",
	"defender-xdr-alert-evidence":         "ms-defender-xdr-hunting",
	"defender-xdr-device-events":          "ms-defender-xdr-hunting",
	"defender-xdr-device-process-events":  "ms-defender-xdr-hunting",
	"defender-xdr-device-network-events":  "ms-defender-xdr-hunting",
	"defender-xdr-device-file-events":     "ms-defender-xdr-hunting",
	"defender-xdr-device-registry-events": "ms-defender-xdr-hunting",
	"defender-xdr-device-logon-events":    "ms-defender-xdr-hunting",
	"defender-xdr-email-events":           "ms-defender-xdr-hunting",
	"defender-xdr-email-attachment-info":  "ms-defender-xdr-hunting",
	"defender-xdr-email-url-info":         "ms-defender-xdr-hunting",
	"defender-xdr-url-click-events":       "ms-defender-xdr-hunting",
	"defender-xdr-cloud-app-events":       "ms-defender-xdr-hunting",
	"defender-xdr-identity-logon-events":  "ms-defender-xdr-hunting",
	"defender-xdr-identity-query-events":  "ms-defender-xdr-hunting",
	"azure-activity":                      "ms-azure-activity",
	"azure-resource-inventory":            "ms-azure-inventory",
	"azure-virtual-machines":              "ms-azure-inventory",
	"azure-policy-states":                 "ms-azure-policy",
	"defender-cloud-alerts":               "ms-defender-cloud",
	"defender-alerts":                     "ms-defender-endpoint",
	"defender-endpoint-devices":           "ms-defender-endpoint",
	"defender-endpoint-exposure-score":    "ms-defender-endpoint",
}

// The manifest sends every dataset to the tag of its family, and there are thirteen.
func TestFamilyTags(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	m := p.Manifest
	tags := map[string]bool{}
	for _, d := range m.Streams {
		got := m.DefaultTagPrefix + "-" + m.TagSuffix(d)
		if got != familyTags[d] {
			t.Errorf("dataset %s is written to %s, want %q", d, got, familyTags[d])
		}
		tags[got] = true
	}
	if len(m.Streams) != len(familyTags) || len(tags) != 13 {
		t.Fatalf("%d datasets in %d tags, the table has %d", len(m.Streams), len(tags), len(familyTags))
	}
}

// restart is what a restart of the runner is to a plugin: a new engine instance, with
// nothing in its variables, and the state the old one left.
func (c *cloud) restart(old *jstest.Harness, over map[string]any) *jstest.Harness {
	c.t.Helper()
	h := c.start(over)
	for k, v := range old.RT.State() {
		h.RT.SetState(k, v)
	}
	return h
}

// stamp writes a time the way Graph does, with seven fractional digits.
func stamp(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.0000000Z") }

func signIn(id string, at time.Time) map[string]any {
	return map[string]any{"id": id, "createdDateTime": stamp(at), "userPrincipalName": "ada@example.com",
		"correlationId": json.Number("9007199254740993"), "status": map[string]any{"errorCode": 0}}
}

// state reads one of the plugin's state documents.
func state(t *testing.T, h *jstest.Harness, key string) (doc struct {
	Watermark string
	Cursor    map[string]any
}) {
	t.Helper()
	if err := json.Unmarshal([]byte(h.RT.State()[key]), &doc); err != nil {
		t.Fatalf("state %s = %q: %v", key, h.RT.State()[key], err)
	}
	return
}

func ids(t *testing.T, ents []jstest.Entry, field string) []string {
	t.Helper()
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		var rec map[string]any
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatalf("entry is not JSON: %s", e.Data)
		}
		out = append(out, fmt.Sprint(rec[field]))
	}
	return out
}

func distinct(vals []string) int {
	seen := map[string]bool{}
	for _, v := range vals {
		seen[v] = true
	}
	return len(seen)
}

// base is a moment a few years of tests will agree on the fractions of: 100ns precision.
func base() time.Time { return time.Now().UTC().Truncate(time.Second).Add(123456700) }

func TestSignInsWindowPagingResumeAndOverlap(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i, ago := range []time.Duration{50, 40, 30, 20, 7} {
		l.records = append(l.records, signIn(fmt.Sprintf("s%d", i+1), now.Add(-ago*time.Minute)))
	}
	// one before the lookback and one too recent to have settled: neither is asked for
	l.records = append(l.records, signIn("old", now.Add(-2*time.Hour)), signIn("fresh", now.Add(-time.Minute)))
	c.lists["graph "+signIns] = l
	h := c.start(map[string]any{"Api": []string{"entra-signins"}})

	if d := h.MustPoll(); d != 0 {
		t.Fatalf("first page asked for a delay of %v", d)
	}
	calls := c.taken()
	if len(calls) != 2 || calls[0].svc != "auth" || calls[0].body != "graph" || calls[1].String() != "graph GET "+signIns {
		t.Fatalf("requests %v", calls)
	}
	if got := calls[0].query; got.Get("client_id") != client || got.Get("client_secret") != secret ||
		got.Get("grant_type") != "client_credentials" || got.Get("scope") != "https://graph.microsoft.com/.default" {
		t.Fatalf("token request %v", got)
	}
	if calls[1].token != "tok-graph-1" || calls[1].query.Get("$top") != "100" {
		t.Fatalf("first request: token %q query %v", calls[1].token, calls[1].query)
	}
	_, from, to, incl := c.window(calls[1].query.Get("$filter"))
	if lag := time.Since(to); incl || lag < 5*time.Minute || lag > 5*time.Minute+10*time.Second || to.Sub(from) != time.Hour {
		t.Fatalf("window %v to %v", from, to)
	}
	st := state(t, h, "entra-signins.state")
	if st.Watermark != "" || st.Cursor["next"] == nil || st.Cursor["pages"] != float64(1) || st.Cursor["count"] != float64(2) {
		t.Fatalf("state after one page %+v", st)
	}

	// a restart in the middle of the window goes on from the stored cursor
	h2 := c.restart(h, map[string]any{"Api": []string{"entra-signins"}})
	polls, delay := h2.Drain(10)
	if polls != 2 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	// its variables were empty, so it asked for a token, once for both pages
	if got := c.seq(); got != "auth graph, graph GET "+signIns+", graph GET "+signIns {
		t.Fatalf("requests after the restart: %s", got)
	}
	ents := append(entriesOf(h.RT, "entra-signins"), entriesOf(h2.RT, "entra-signins")...)
	if got := strings.Join(ids(t, ents, "id"), " "); got != "s1 s2 s3 s4 s5" {
		t.Fatalf("ingested %q", got)
	}
	if len(h.RT.Entries())+len(h2.RT.Entries()) != 5 {
		t.Fatal("entries went to a tag other than ms-entra-signins")
	}
	for i, ago := range []time.Duration{50, 40, 30, 20, 7} {
		if !ents[i].TS.Equal(now.Add(-ago * time.Minute)) {
			t.Errorf("entry %d has timestamp %v", i, ents[i].TS)
		}
		// an integer too large for a JavaScript number comes through digit for digit
		if !strings.Contains(ents[i].Data, `"correlationId":9007199254740993`) || !strings.Contains(ents[i].Data, `"status":{"errorCode":0}`) {
			t.Errorf("entry %d is not the record that was sent: %s", i, ents[i].Data)
		}
	}
	st = state(t, h2, "entra-signins.state")
	if wm, _ := time.Parse(time.RFC3339Nano, st.Watermark); !wm.Equal(to) || st.Cursor != nil {
		t.Fatalf("state after the window %+v, window ended %v", st, to)
	}
	// only what lies in the window's last five minutes is remembered
	var seen []string
	json.Unmarshal([]byte(h2.RT.State()["entra-signins.seen"]), &seen)
	if len(seen) != 1 || !strings.HasSuffix(seen[0], "|1234567|s5") && !strings.HasSuffix(seen[0], "|4567|s5") {
		t.Fatalf("receipts %v", seen)
	}

	// The next window starts five minutes before the last one ended.  What was written
	// from there is not written again.
	h3 := c.restart(h2, map[string]any{"Api": []string{"entra-signins"}})
	if d := h3.MustPoll(); d != time.Minute {
		t.Fatalf("delay %v", d)
	}
	calls = c.taken()
	_, from2, _, _ := c.window(calls[len(calls)-1].query.Get("$filter"))
	if !from2.Equal(to.Add(-5 * time.Minute)) {
		t.Fatalf("second window starts at %v, the first ended at %v", from2, to)
	}
	if n := len(h3.RT.Entries()); n != 0 {
		t.Fatalf("%d entries were written twice", n)
	}
	// A sign-in that became visible late, with a time in the stretch read twice, is
	// written once.
	c.set(func() { l.records = append(l.records, signIn("late", now.Add(-8*time.Minute))) })
	h4 := c.restart(h3, map[string]any{"Api": []string{"entra-signins"}})
	h4.MustPoll()
	if got := ids(t, h4.RT.Entries(), "id"); len(got) != 1 || got[0] != "late" {
		t.Fatalf("late record: %v", got)
	}
	h5 := c.restart(h4, map[string]any{"Api": []string{"entra-signins"}})
	h5.MustPoll()
	if n := len(h5.RT.Entries()); n != 0 {
		t.Fatalf("%d entries were written twice after the late one", n)
	}
	// and a poll with nothing due sends nothing
	c.taken()
	if d := h5.MustPoll(); d <= 50*time.Second || d > time.Minute || len(c.taken()) != 0 {
		t.Fatalf("a poll with nothing due: delay %v", d)
	}
}

func TestStoredWatermarkDecidesTheWindow(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.lists["graph "+signIns] = &list{timeField: "createdDateTime", link: "@odata.nextLink", records: []any{
		signIn("before", now.Add(-3*time.Hour)), signIn("replayed", now.Add(-2*time.Hour-2*time.Minute)), signIn("after", now.Add(-time.Hour)),
	}}
	h := c.start(map[string]any{"Api": []string{"entra-signins"}, "Lookback": 48})
	wm := now.Add(-2 * time.Hour).Truncate(time.Millisecond)
	h.RT.SetState("entra-signins.state", `{"watermark":"`+wm.Format("2006-01-02T15:04:05.000Z")+`","cursor":null}`)
	// "replayed" was written by the window that ended at the watermark
	h.RT.SetState("entra-signins.seen", fmt.Sprintf(`["%d|4567|replayed"]`, now.Add(-2*time.Hour-2*time.Minute).UnixMilli()))
	h.MustPoll()
	calls := c.taken()
	_, from, _, _ := c.window(calls[len(calls)-1].query.Get("$filter"))
	if !from.Equal(wm.Add(-5 * time.Minute)) {
		t.Fatalf("window starts at %v with a watermark of %v", from, wm)
	}
	if got := ids(t, h.RT.Entries(), "id"); len(got) != 1 || got[0] != "after" {
		t.Fatalf("ingested %v", got)
	}
	// the receipt of a record that is behind the next overlap is dropped
	if got := h.RT.State()["entra-signins.seen"]; got != "[]" {
		t.Fatalf("receipts %s", got)
	}
}

func TestTokens(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i := range 5 {
		l.records = append(l.records, signIn(fmt.Sprintf("s%d", i), now.Add(-time.Duration(10+i)*time.Minute)))
	}
	c.lists["graph "+signIns] = l
	api := map[string]any{"Api": []string{"entra-signins"}}

	// a token with less than two minutes left is not used: one is requested per page
	c.expiresIn = 90
	h := c.start(api)
	h.Drain(10)
	want := strings.TrimSuffix(strings.Repeat("auth graph, graph GET "+signIns+", ", 3), ", ")
	if got := c.seq(); got != want {
		t.Fatalf("requests with a short lived token: %s", got)
	}

	// A token the API stops accepting is replaced and the request made again.
	c.expiresIn = 3600
	h = c.start(api)
	h.MustPoll()
	c.taken()
	c.set(func() { c.tokens["graph"] = "revoked" })
	h.MustPoll()
	calls := c.taken()
	if len(calls) != 3 || calls[0].svc != "graph" || calls[1].svc != "auth" || calls[2].svc != "graph" || calls[0].token == calls[2].token {
		t.Fatalf("requests around a 401: %v", calls)
	}
	if got := len(h.RT.Entries()); got != 4 {
		t.Fatalf("%d entries after the token was replaced", got)
	}

	// An API that refuses the new token as well is an error, and nothing moves.
	before := h.RT.State()
	c.set(func() { c.reject["graph"] = true })
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "entra-signins: HTTP 401 (InvalidAuthenticationToken)") {
		t.Fatalf("a refused token: %v", err)
	}
	if got := c.seq(); got != "graph GET "+signIns+", auth graph, graph GET "+signIns {
		t.Fatalf("requests against a refusing API: %s", got)
	}
	if !maps.Equal(before, h.RT.State()) || len(h.RT.Entries()) != 4 {
		t.Fatal("a refused request changed the checkpoint")
	}

	// A wrong secret is reported without the secret, and no API is asked anything.
	c2 := newCloud(t)
	c2.lists["graph "+signIns] = l
	c2.lists["graph "+users] = &list{link: "@odata.nextLink"}
	bad := c2.start(map[string]any{"Api": []string{"entra-signins", "entra-users"}, "Client-Secret": "wrong-secret-value"})
	_, err = bad.Poll()
	if err == nil || !strings.Contains(err.Error(), "HTTP 401 (invalid_client)") || strings.Contains(err.Error(), "wrong-secret-value") {
		t.Fatalf("wrong secret: %v", err)
	}
	// the refusal is not asked for again for the second dataset of the same poll
	if got := c2.seq(); got != "auth graph" {
		t.Fatalf("requests with a wrong secret: %s", got)
	}
	for _, line := range bad.RT.Logs() {
		if strings.Contains(fmt.Sprint(line), "wrong-secret-value") || strings.Contains(fmt.Sprint(line), "AADSTS") {
			t.Fatalf("log line gives away too much: %+v", line)
		}
	}
	if len(bad.RT.State()) != 0 {
		t.Fatalf("state after a refused credential: %v", bad.RT.State())
	}
}

func TestEveryAPIGetsItsOwnToken(t *testing.T) {
	c := newCloud(t)
	c.lists["graph "+users] = &list{link: "@odata.nextLink", records: []any{map[string]any{"id": "u1"}}}
	vms := "/subscriptions/" + subA + "/providers/Microsoft.Compute/virtualMachines"
	c.lists["arm "+vms] = &list{link: "nextLink", records: []any{map[string]any{"id": "vm1"}}}
	c.lists["defender /api/machines"] = &list{capTop: true, records: []any{map[string]any{"id": "m1", "lastSeen": "2026-03-04T05:06:07Z"}}}
	c.lists["xdr /api/incidents"] = &list{capTop: true, timeField: "lastUpdateTime", records: []any{
		map[string]any{"incidentId": 924565, "lastUpdateTime": stamp(base().Add(-10 * time.Minute))}}}
	h := c.start(map[string]any{"Api": []string{"entra-users", "azure-virtual-machines", "defender-endpoint-devices", "defender-incidents"},
		"Subscription-ID": []string{subA}})
	if d := h.MustPoll(); d != time.Minute {
		t.Fatalf("delay %v", d)
	}
	calls := c.taken()
	var got []string
	for _, cl := range calls {
		got = append(got, cl.String())
		if cl.svc == "auth" {
			got[len(got)-1] = "auth " + cl.query.Get("scope")
		} else if !strings.HasPrefix(cl.token, "tok-"+cl.svc+"-") {
			// the cloud would have answered 401, this says why
			t.Errorf("%s was sent the token %q", cl, cl.token)
		}
	}
	want := []string{
		"auth https://graph.microsoft.com/.default", "graph GET " + users,
		"auth https://management.azure.com/.default", "arm GET " + vms,
		"auth https://api.security.microsoft.com/.default", "xdr GET /api/incidents",
		"auth https://api.securitycenter.microsoft.com/.default", "defender GET /api/machines",
	}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Fatalf("requests\n got %v\nwant %v", got, want)
	}
	for _, tag := range []string{"ms-entra-directory", "ms-azure-inventory", "ms-defender-endpoint", "ms-defender-xdr-incidents"} {
		if n := len(h.RT.EntriesFor(tag)); n != 1 {
			t.Errorf("%d entries in %s", n, tag)
		}
	}
	if len(h.RT.Entries()) != 4 {
		t.Fatalf("%d entries", len(h.RT.Entries()))
	}
	// a scope can be configured to go with a host
	h = c.start(map[string]any{"Api": []string{"entra-users"}, "Graph-Scope": "https://graph.microsoft.us/.default"})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "token request for https://graph.microsoft.us/.default failed with HTTP 400") {
		t.Fatalf("configured scope: %v", err)
	}
}

func TestErrorLeavesCheckpoint(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i := range 5 {
		l.records = append(l.records, signIn(fmt.Sprintf("s%d", i), now.Add(-time.Duration(50-i)*time.Minute)))
	}
	c.lists["graph "+signIns] = l
	h := c.start(map[string]any{"Api": []string{"entra-signins"}})
	h.MustPoll()
	before := h.RT.State()
	c.set(func() { c.fail["graph"] = 1 })
	_, err := h.Poll()
	if err == nil || !strings.HasSuffix(err.Error(), "entra-signins: HTTP 500 (InternalServerError)") {
		t.Fatalf("a 500 was reported as: %v", err)
	}
	if !maps.Equal(before, h.RT.State()) || len(h.RT.Entries()) != 2 {
		t.Fatalf("a failed request changed something: %v", h.RT.State())
	}
	if errs := h.RT.LogsAt("error"); len(errs) == 0 || errs[0].Fields["dataset"] != "entra-signins" {
		t.Fatalf("error log %+v", errs)
	}
	// the next poll picks the same page up again and nothing is written twice
	polls, delay := h.Drain(10)
	if polls != 2 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	if got := ids(t, h.RT.Entries(), "id"); strings.Join(got, " ") != "s0 s1 s2 s3 s4" {
		t.Fatalf("ingested %v", got)
	}

	// a response that is not what the API documents is an error too
	c.set(func() { c.lists["graph "+users] = nil })
	odd := c.start(map[string]any{"Api": []string{"entra-users"}})
	if _, err = odd.Poll(); err == nil || !strings.Contains(err.Error(), "entra-users: HTTP 404") || len(odd.RT.State()) != 0 {
		t.Fatalf("a 404: %v, state %v", err, odd.RT.State())
	}
}

// oneSignIn is a cloud with a single sign-in to collect.
func oneSignIn(t *testing.T) (*cloud, map[string]any) {
	c := newCloud(t)
	c.lists["graph "+signIns] = &list{timeField: "createdDateTime", link: "@odata.nextLink", records: []any{signIn("s1", base().Add(-10*time.Minute))}}
	return c, map[string]any{"Api": []string{"entra-signins"}}
}

func TestThrottlingWaitedOut(t *testing.T) {
	t.Parallel() // it spends its time waiting
	c, api := oneSignIn(t)

	// A short Retry-After is waited out inside the poll.  An API that goes on answering
	// 429 is left alone for as long as it last said, and that is a warning on the
	// ingester's status, not an error: the checkpoint stays where it was.
	h := c.start(api)
	c.set(func() { c.throttle["graph"] = []string{"1", "1", "1"} })
	began := time.Now()
	d := h.MustPoll()
	if took := time.Since(began); took < 2*time.Second || took > 6*time.Second || d < 900*time.Millisecond || d > time.Second {
		t.Fatalf("three answers of 429 took %v and asked for a poll in %v", took, d)
	}
	if got := c.seq(); got != "auth graph, graph GET "+signIns+", graph GET "+signIns+", graph GET "+signIns {
		t.Fatalf("requests around a 429: %s", got)
	}
	if warn, err := h.RT.Status(); !strings.Contains(warn, "Graph asked for 1 seconds without requests") || err != nil {
		t.Fatalf("status while throttled: %q, %v", warn, err)
	}
	if len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
		t.Fatalf("a throttled request changed something: %v", h.RT.State())
	}
	time.Sleep(d)
	if d = h.MustPoll(); d != time.Minute || len(h.RT.Entries()) != 1 {
		t.Fatalf("after the wait: delay %v, %d entries", d, len(h.RT.Entries()))
	}
	// the host never clears a warning, the plugin has to
	if warn, _ := h.RT.Status(); warn != "" {
		t.Fatalf("status after the throttling was over: %q", warn)
	}
}

func TestThrottlingDeferred(t *testing.T) {
	c, api := oneSignIn(t)
	// A long Retry-After is not waited out: the poll ends without an error, the
	// checkpoint stays where it was, and the API is left alone until the time it named.
	// Both forms of the header are understood.
	for _, after := range []string{"120", time.Now().Add(2 * time.Minute).UTC().Format(http.TimeFormat)} {
		h := c.start(api)
		c.set(func() { c.throttle["graph"] = []string{after} })
		d := h.MustPoll()
		if d < 110*time.Second || d > 2*time.Minute {
			t.Fatalf("Retry-After %q: asked to be polled again in %v", after, d)
		}
		if len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
			t.Fatalf("Retry-After %q: a throttled request changed something: %v", after, h.RT.State())
		}
		if warns := h.RT.LogsAt("warn"); len(warns) != 1 || warns[0].Fields["dataset"] != "entra-signins" {
			t.Fatalf("Retry-After %q: warnings %+v", after, warns)
		}
		c.taken()
		if d = h.MustPoll(); d < 100*time.Second || len(c.taken()) != 0 {
			t.Fatalf("Retry-After %q: the API was not left alone, delay %v", after, d)
		}
	}

	// the token endpoint can throttle too
	h := c.start(api)
	c.set(func() { c.throttle["auth"] = []string{"300"} })
	if d := h.MustPoll(); d < 290*time.Second || d > 5*time.Minute || c.seq() != "auth graph" {
		t.Fatalf("a throttled token request: delay %v", d)
	}
}

func TestTransportFailures(t *testing.T) {
	t.Parallel() // it spends its time waiting
	c, api := oneSignIn(t)
	// A connection that drops is tried again inside the poll.  Go's own client tries a
	// dropped GET once more by itself, so it takes two drops for the plugin to see one.
	h := c.start(api)
	c.set(func() { c.drop["graph"] = 2 })
	began := time.Now()
	h.MustPoll()
	if len(h.RT.Entries()) != 1 || time.Since(began) < 900*time.Millisecond {
		t.Fatalf("%d entries after a dropped connection, in %v", len(h.RT.Entries()), time.Since(began))
	}
}

// A request that carries a token, or the client secret, goes to the host it was made
// for and nowhere else, even when that host says to go to another one the manifest allows.
func TestRedirectsAreNotFollowed(t *testing.T) {
	c, api := oneSignIn(t)
	c.lists["arm "+signIns] = c.lists["graph "+signIns]
	h := c.start(api)
	c.set(func() { c.redirect["graph"] = c.srv["arm"].URL })
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "entra-signins: unexpected redirect, HTTP 307") {
		t.Fatalf("a redirected API request: %v", err)
	}
	if got := c.seq(); got != "auth graph, graph GET "+signIns {
		t.Fatalf("requests around an API redirect: %s", got)
	}
	c.set(func() { c.redirect["auth"], c.redirect["graph"] = c.srv["graph"].URL, "" })
	h = c.start(api)
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "entra-signins: unexpected redirect, HTTP 307") {
		t.Fatalf("a redirected token request: %v", err)
	}
	if calls := c.taken(); len(calls) != 1 || calls[0].svc != "auth" {
		t.Fatalf("requests around a token redirect: %v", calls)
	}
	if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
		t.Fatalf("state %v", h.RT.State())
	}
}

func TestNextLinkStaysOnItsHost(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i := range 5 {
		l.records = append(l.records, signIn(fmt.Sprintf("s%d", i), now.Add(-time.Duration(50-i)*time.Minute)))
	}
	c.lists["graph "+signIns] = l
	c.lists["arm "+signIns] = l // what a link to the wrong API would find
	api := map[string]any{"Api": []string{"entra-signins"}}

	for _, link := range []string{
		c.srv["arm"].URL + signIns + "?$skiptoken=2", // an allowed host, but not Graph's
		"https://graph.microsoft.com.example.net/v1.0/auditLogs/signIns?$skiptoken=2",
		"https://user:pw@" + strings.TrimPrefix(c.srv["graph"].URL, "http://") + signIns,
		"//example.net/v1.0/auditLogs/signIns",
		"javascript:alert(1)",
	} {
		c.set(func() { c.badLink = link })
		h := c.start(api)
		_, err := h.Poll()
		if err == nil || !strings.Contains(err.Error(), "next link does not point at the configured Graph-Host, not followed") {
			t.Fatalf("link %q: %v", link, err)
		}
		// the page it came with is not written either: the cursor could not be stored
		if len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
			t.Fatalf("link %q: state %v, %d entries", link, h.RT.State(), len(h.RT.Entries()))
		}
		if got := c.seq(); got != "auth graph, graph GET "+signIns {
			t.Fatalf("link %q: requests %s", link, got)
		}
	}
	c.set(func() { c.badLink = "" })

	// A link in a stored cursor is held to the same rule.  State outlives configuration,
	// and this one was written when Graph-Host was something else.
	h := c.start(api)
	wm := now.Add(-30 * time.Minute).Truncate(time.Millisecond)
	h.RT.SetState("entra-signins.state", fmt.Sprintf(`{"watermark":%q,"cursor":{"start":%d,"end":%d,"replay":%d,"pages":1,"count":2,"next":%q}}`,
		wm.Format("2006-01-02T15:04:05.000Z"), wm.UnixMilli(), wm.Add(time.Minute).UnixMilli(), wm.UnixMilli(), c.srv["arm"].URL+signIns+"?$skiptoken=2"))
	h.Drain(10)
	calls := c.taken()
	for _, cl := range calls {
		if cl.svc == "arm" {
			t.Fatalf("a stored link was followed to another API: %v", calls)
		}
	}
	_, from, _, _ := c.window(calls[1].query.Get("$filter"))
	if !from.Equal(wm.Add(-5 * time.Minute)) {
		t.Fatalf("the window did not start again from the watermark: %v", from)
	}
	if warns := h.RT.LogsAt("warn"); len(warns) != 1 || !strings.Contains(warns[0].Fields["problem"], "not on the configured Graph-Host") {
		t.Fatalf("warnings %+v", warns)
	}

	// a server that sends a page's own address as the next link is not followed in circles
	c.set(func() { c.loop = true })
	h = c.start(api)
	polls, delay := h.Drain(10)
	if polls != 2 || delay != time.Minute {
		t.Fatalf("looping link: %d polls, then %v", polls, delay)
	}
	if st := state(t, h, "entra-signins.state"); st.Watermark != "" || st.Cursor != nil {
		t.Fatalf("looping link: state %+v", st)
	}
}

func TestAzure(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	activity := func(sub string) string {
		return "/subscriptions/" + sub + "/providers/Microsoft.Insights/eventtypes/management/values"
	}
	event := func(id string, ago time.Duration) map[string]any {
		return map[string]any{"eventDataId": id, "eventTimestamp": stamp(now.Add(-ago)), "category": map[string]any{"value": "Administrative"}}
	}
	c.lists["arm "+activity(subA)] = &list{timeField: "eventTimestamp", link: "nextLink",
		records: []any{event("a1", 40*time.Minute), event("a2", 30*time.Minute), event("a3", 7*time.Minute)}}
	c.lists["arm "+activity(subB)] = &list{timeField: "eventTimestamp", link: "nextLink", relative: true,
		records: []any{event("b1", 20*time.Minute), event("fresh", time.Minute)}}
	policy := "/subscriptions/" + subA + "/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults"
	c.lists["arm "+policy] = &list{link: "@odata.nextLink", records: []any{
		map[string]any{"policyAssignmentId": "pa1", "resourceId": "r1", "timestamp": stamp(now.Add(-time.Hour))},
		map[string]any{"policyAssignmentId": "pa1", "resourceId": "r2", "timestamp": stamp(now.Add(-time.Hour))},
		map[string]any{"policyAssignmentId": "pa2", "resourceId": "r1"},
	}}
	c.lists["arm /subscriptions/"+subB+"/providers/Microsoft.PolicyInsights/policyStates/latest/queryResults"] = &list{link: "@odata.nextLink"}
	for i := range 250 {
		c.resources = append(c.resources, map[string]any{"id": fmt.Sprintf("/subscriptions/%s/resourceGroups/rg/providers/x/y/%03d", subA, i), "type": "x/y"})
	}
	// subscriptions are told apart whatever case they were written in
	h := c.start(map[string]any{"Api": []string{"azure-activity", "azure-resource-inventory", "azure-policy-states"},
		"Subscription-ID": []string{strings.ToUpper(subA), subB}})
	polls, delay := h.Drain(10)
	if polls != 3 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	var seq []string
	for _, cl := range c.taken() {
		seq = append(seq, cl.String())
		switch cl.path {
		case activity(subA), activity(subB):
			if cl.query.Get("api-version") != "2015-04-01" || cl.method != http.MethodGet {
				t.Errorf("activity log request %v", cl.query)
			}
			if f := cl.query.Get("$filter"); !regexp.MustCompile(`^eventTimestamp ge '[0-9T:.-]+Z' and eventTimestamp le '[0-9T:.-]+Z'$`).MatchString(f) {
				t.Errorf("activity log filter %q", f)
			}
		case policy:
			if cl.method != http.MethodPost || cl.body != "{}" || cl.query.Get("api-version") != "2024-10-01" || cl.query.Get("$top") != "100" {
				t.Errorf("policy states request %s %q %v", cl.method, cl.body, cl.query)
			}
		case rgPath:
			var req struct {
				Subscriptions []string
				Query         string
				Options       map[string]any
			}
			json.Unmarshal([]byte(cl.body), &req)
			if strings.Join(req.Subscriptions, ",") != subA+","+subB || req.Query != "Resources | order by id asc" ||
				req.Options["$top"] != float64(100) || req.Options["$resultFormat"] != "objectArray" || cl.query.Get("api-version") != "2024-04-01" {
				t.Errorf("resource graph request %s", cl.body)
			}
		}
	}
	want := []string{
		"auth", // one token for all of ARM
		"arm GET " + activity(subA), "arm GET " + activity(subB), "arm POST " + rgPath, "arm POST " + policy, "arm POST " + strings.Replace(policy, subA, subB, 1),
		"arm GET " + activity(subA), "arm POST " + rgPath, "arm POST " + policy,
		"arm POST " + rgPath,
	}
	seq[0] = "auth"
	if strings.Join(seq, ", ") != strings.Join(want, ", ") {
		t.Fatalf("requests\n got %v\nwant %v", seq, want)
	}
	if got := strings.Join(ids(t, entriesOf(h.RT, "azure-activity"), "eventDataId"), " "); got != "a1 a2 b1 a3" {
		t.Fatalf("activity log entries %q", got)
	}
	if got := ids(t, entriesOf(h.RT, "azure-resource-inventory"), "id"); len(got) != 250 || distinct(got) != 250 {
		t.Fatalf("%d resources, %d distinct", len(got), distinct(got))
	}
	pol := entriesOf(h.RT, "azure-policy-states")
	if len(pol) != 3 || !pol[0].TS.Equal(now.Add(-time.Hour)) || time.Since(pol[2].TS) > time.Minute {
		t.Fatalf("policy state entries %+v", pol)
	}
	// each subscription has a checkpoint of its own
	stA, stB := state(t, h, "azure-activity/"+subA+".state"), state(t, h, "azure-activity/"+subB+".state")
	if stA.Watermark == "" || stB.Watermark == "" || stA.Cursor != nil || stB.Cursor != nil {
		t.Fatalf("activity log state %+v %+v", stA, stB)
	}
	if got := h.RT.State()["azure-activity/"+subA+".seen"]; !strings.HasSuffix(got, `|a3"]`) {
		t.Fatalf("activity log receipts %s", got)
	}

	// After a restart inside the interval the inventory is not read again, and the event
	// windows write nothing twice.
	h2 := c.restart(h, map[string]any{"Api": []string{"azure-activity", "azure-resource-inventory", "azure-policy-states"}, "Subscription-ID": []string{subA, subB}})
	if d := h2.MustPoll(); d <= 50*time.Second || d > time.Minute {
		t.Fatalf("delay %v", d)
	}
	if got := c.seq(); got != "auth arm, arm GET "+activity(subA)+", arm GET "+activity(subB) {
		t.Fatalf("requests inside the interval: %s", got)
	}
	if n := len(h2.RT.Entries()); n != 0 {
		t.Fatalf("%d entries inside the interval", n)
	}
	// and once the interval has passed, it is
	h3 := c.restart(h2, map[string]any{"Api": []string{"azure-resource-inventory"}, "Subscription-ID": []string{subA, subB}})
	h3.RT.SetState("azure-resource-inventory.state", `{"watermark":"`+now.Add(-2*time.Minute).Format(time.RFC3339)+`","cursor":null}`)
	h3.Drain(10)
	if n := len(entriesOf(h3.RT, "azure-resource-inventory")); n != 250 {
		t.Fatalf("%d resources in the next snapshot", n)
	}
}

func TestDefender(t *testing.T) {
	now := base()
	c := newCloud(t)
	alerts := &list{capTop: true, timeField: "lastUpdateTime"}
	for i := range 1500 {
		// spread over the 49 minutes from 55 to 6 minutes ago
		at := now.Add(-55*time.Minute + time.Duration(i)*49*time.Minute/1500)
		alerts.records = append(alerts.records, map[string]any{"id": fmt.Sprintf("da%d_%d", 637000000000000000+i, i), "lastUpdateTime": stamp(at), "severity": "Low"})
	}
	c.lists["defender /api/alerts"] = alerts
	machines := &list{capTop: true}
	for i := range 2300 {
		machines.records = append(machines.records, map[string]any{"id": fmt.Sprintf("%040x", i), "lastSeen": stamp(now.Add(-time.Duration(i) * time.Second))})
	}
	c.lists["defender /api/machines"] = machines
	incidents := &list{capTop: true, timeField: "lastUpdateTime"}
	for i := range 30 {
		incidents.records = append(incidents.records, map[string]any{"incidentId": 924500 + i, "lastUpdateTime": stamp(now.Add(-time.Duration(6+i) * time.Minute))})
	}
	c.lists["xdr /api/incidents"] = incidents
	api := map[string]any{"Api": []string{"defender-alerts", "defender-incidents", "defender-endpoint-devices", "defender-endpoint-exposure-score"}}
	h := c.start(api)
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	// The first answer for the alerts was full, so it was not used: the window was cut
	// in two.  That survives a restart.
	if st := state(t, h, "defender-alerts.state"); len(st.Cursor["slices"].([]any)) != 2 || st.Cursor["count"] != float64(0) {
		t.Fatalf("alerts cursor %+v", st.Cursor)
	}
	h2 := c.restart(h, api)
	polls, delay := h2.Drain(10)
	if polls != 2 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	var seq []string
	for _, cl := range c.taken() {
		if cl.svc == "auth" {
			continue
		}
		seq = append(seq, cl.String()+"?top="+cl.query.Get("$top")+"&skip="+cl.query.Get("$skip"))
		if f := cl.query.Get("$filter"); (cl.path == "/api/alerts" || cl.path == "/api/incidents") &&
			!regexp.MustCompile(`^lastUpdateTime ge [0-9T:.-]+Z and lastUpdateTime lt [0-9T:.-]+Z$`).MatchString(f) {
			t.Errorf("%s filter %q", cl.path, f)
		}
	}
	want := []string{
		"defender GET /api/alerts?top=1000&skip=", "xdr GET /api/incidents?top=100&skip=", "defender GET /api/machines?top=1000&skip=", "defender GET /api/exposureScore?top=&skip=",
		// the restarted plugin has a new window for the incidents; the exposure score is
		// not due again
		"defender GET /api/alerts?top=1000&skip=", "xdr GET /api/incidents?top=100&skip=", "defender GET /api/machines?top=1000&skip=1000",
		"defender GET /api/alerts?top=1000&skip=", "defender GET /api/machines?top=1000&skip=2000",
	}
	if strings.Join(seq, ", ") != strings.Join(want, ", ") {
		t.Fatalf("requests\n got %v\nwant %v", seq, want)
	}
	all := func(dataset string) []jstest.Entry {
		return append(entriesOf(h.RT, dataset), entriesOf(h2.RT, dataset)...)
	}
	if got := ids(t, all("defender-alerts"), "id"); len(got) != 1500 || distinct(got) != 1500 {
		t.Fatalf("%d alerts, %d distinct", len(got), distinct(got))
	}
	if got := ids(t, all("defender-endpoint-devices"), "id"); len(got) != 2300 || distinct(got) != 2300 {
		t.Fatalf("%d devices, %d distinct", len(got), distinct(got))
	}
	inc := all("defender-incidents")
	if got := ids(t, inc, "incidentId"); len(got) != 30 || distinct(got) != 30 || !inc[0].TS.Equal(now.Add(-6*time.Minute)) {
		t.Fatalf("incidents %v", got)
	}
	score := all("defender-endpoint-exposure-score")
	if len(score) != 1 || !strings.Contains(score[0].Data, `"score":33.49`) || !score[0].TS.Equal(time.Date(2026, 3, 4, 5, 6, 7, 123456700, time.UTC)) {
		t.Fatalf("exposure score %+v", score)
	}
	// an incident's ID is a number, and it is still what tells incidents apart
	if got := h2.RT.State()["defender-incidents.seen"]; strings.Count(got, "|9245") != 4 {
		t.Fatalf("incident receipts %s", got)
	}

	// the next window writes no alert twice
	h3 := c.restart(h2, map[string]any{"Api": []string{"defender-alerts", "defender-incidents"}})
	h3.Drain(10)
	if n := len(h3.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written twice", n)
	}
}

func TestAdvancedHunting(t *testing.T) {
	now := base()
	c := newCloud(t)
	var events []any
	for i := range 2500 {
		at := now.Add(-55*time.Minute + time.Duration(i)*49*time.Minute/2500)
		events = append(events, map[string]any{"Timestamp": stamp(at), "DeviceId": "d1", "ReportId": 1000 + i, "ActionType": "AntivirusScanCompleted"})
	}
	c.tables["DeviceEvents"] = events
	// email events have no DeviceId, so nothing but their content tells two of them apart
	mail := func(subject string, ago time.Duration) map[string]any {
		return map[string]any{"Timestamp": stamp(now.Add(-ago)), "ReportId": "r1", "Subject": subject}
	}
	c.tables["EmailEvents"] = []any{mail("one", 7*time.Minute), mail("two", 7*time.Minute), mail("three", 30*time.Minute)}
	api := map[string]any{"Api": []string{"defender-xdr-device-events", "defender-xdr-email-events"}}
	h := c.start(api)
	polls, delay := h.Drain(10)
	if polls != 3 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	calls := c.taken()
	var queries []string
	for _, cl := range calls[1:] {
		var req struct{ Query, Timespan string }
		json.Unmarshal([]byte(cl.body), &req)
		if cl.String() != "graph POST "+huntPath || !strings.Contains(req.Timespan, "/") {
			t.Fatalf("request %s %s", cl, cl.body)
		}
		queries = append(queries, regexp.MustCompile(`datetime\([^)]*\)`).ReplaceAllString(req.Query, "T"))
	}
	// the first answer for the device events was full: two halves were asked for instead
	device, email := "DeviceEvents | where Timestamp >= T and Timestamp < T | take 2001", "EmailEvents | where Timestamp >= T and Timestamp < T | take 2001"
	if got := strings.Join(queries, ", "); got != strings.Join([]string{device, email, device, device}, ", ") {
		t.Fatalf("queries %s", got)
	}
	if got := ids(t, entriesOf(h.RT, "defender-xdr-device-events"), "ReportId"); len(got) != 2500 || distinct(got) != 2500 {
		t.Fatalf("%d device events, %d distinct", len(got), distinct(got))
	}
	if got := strings.Join(ids(t, entriesOf(h.RT, "defender-xdr-email-events"), "Subject"), " "); got != "one two three" {
		t.Fatalf("email events %q", got)
	}
	var seen []string
	json.Unmarshal([]byte(h.RT.State()["defender-xdr-email-events.seen"]), &seen)
	if len(seen) != 2 || !strings.Contains(seen[0], "|sha256:") || seen[0] == seen[1] {
		t.Fatalf("email receipts %v", seen)
	}
	// nothing is written twice by the next window
	h2 := c.restart(h, api)
	h2.Drain(10)
	if n := len(h2.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written twice", n)
	}
}

func TestInventorySnapshot(t *testing.T) {
	c := newCloud(t)
	c.pageSize = 2
	l := &list{link: "@odata.nextLink"}
	for i := range 5 {
		l.records = append(l.records, map[string]any{"id": fmt.Sprintf("u%d", i), "displayName": "User"})
	}
	c.lists["graph "+users] = l
	api := map[string]any{"Api": []string{"entra-users"}}
	h := c.start(api)
	began := time.Now()
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v", d)
	}
	calls := c.taken()
	if q := calls[1].query; q.Get("$top") != "100" || q.Has("$filter") {
		t.Fatalf("inventory request %v", q)
	}
	h2 := c.restart(h, api)
	if polls, delay := h2.Drain(10); polls != 2 || delay != time.Minute {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	ents := append(entriesOf(h.RT, "entra-users"), entriesOf(h2.RT, "entra-users")...)
	if got := strings.Join(ids(t, ents, "id"), " "); got != "u0 u1 u2 u3 u4" {
		t.Fatalf("ingested %q", got)
	}
	// a record with no time of its own gets the time it was read
	if ents[0].TS.Before(began.Add(-time.Second)) || ents[0].TS.After(time.Now()) {
		t.Fatalf("timestamp %v", ents[0].TS)
	}
	st := state(t, h2, "entra-users.state")
	if wm, _ := time.Parse(time.RFC3339Nano, st.Watermark); st.Cursor != nil || wm.Before(began.Add(-time.Second)) || wm.After(time.Now()) {
		t.Fatalf("state %+v", st)
	}
	// inside the interval a restarted plugin does not read the inventory again
	c.taken()
	h3 := c.restart(h2, api)
	if d := h3.MustPoll(); d <= 50*time.Second || d > time.Minute || len(c.taken()) != 0 || len(h3.RT.Entries()) != 0 {
		t.Fatalf("a snapshot inside the interval: delay %v", d)
	}
	// after it, it does: an inventory is written out again in full
	h3.RT.SetState("entra-users.state", `{"watermark":"`+time.Now().Add(-61*time.Second).UTC().Format(time.RFC3339)+`","cursor":null}`)
	h4 := c.restart(h3, api)
	h4.Drain(10)
	if n := len(h4.RT.Entries()); n != 5 {
		t.Fatalf("%d entries in the next snapshot", n)
	}
}

// More records in the stretch two windows share than fit in a state value: the oldest
// receipts are let go, which is said on the status.  What they covered may be written
// once more by the next window; nothing is lost.
func TestMoreReceiptsThanFit(t *testing.T) {
	now := base()
	c := newCloud(t)
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i := range 20 {
		l.records = append(l.records, signIn(fmt.Sprintf("new%02d", i), now.Add(-6*time.Minute-time.Duration(i)*time.Second)))
	}
	c.lists["graph "+signIns] = l
	h := c.start(map[string]any{"Api": []string{"entra-signins"}})
	// the last window ended six minutes ago and left nearly as many receipts as there
	// is room for, all of them still inside the stretch this window reads again
	wm := now.Add(-6 * time.Minute).Truncate(time.Millisecond)
	h.RT.SetState("entra-signins.state", `{"watermark":"`+wm.Format("2006-01-02T15:04:05.000Z")+`","cursor":null}`)
	old := make([]string, 14990)
	for i := range old {
		old[i] = fmt.Sprintf("%d||old%05d", wm.Add(-3*time.Minute).UnixMilli()+int64(i), i)
	}
	stored, _ := json.Marshal(old)
	h.RT.SetState("entra-signins.seen", string(stored))
	if d := h.MustPoll(); d != time.Minute {
		t.Fatalf("delay %v", d)
	}
	if n := len(h.RT.Entries()); n != 20 {
		t.Fatalf("%d entries", n)
	}
	var seen []string
	json.Unmarshal([]byte(h.RT.State()["entra-signins.seen"]), &seen)
	if len(seen) != 15000 || !strings.HasSuffix(seen[0], "||old00010") || !strings.Contains(seen[14999], "|new") {
		t.Fatalf("%d receipts, from %s to %s", len(seen), seen[0], seen[len(seen)-1])
	}
	if warn, _ := h.RT.Status(); !strings.Contains(warn, "entra-signins: more records in the 5 minute overlap than can be remembered, 10 of them may be written twice") {
		t.Fatalf("status %q", warn)
	}
}

func TestOddRecords(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.lists["graph "+signIns] = &list{timeField: "createdDateTime", link: "@odata.nextLink", records: []any{
		signIn("good", now.Add(-20*time.Minute)),
		map[string]any{"id": "undated", "createdDateTime": nil},
		map[string]any{"id": "zoneless", "createdDateTime": now.Add(-30 * time.Minute).Format("2006-01-02T15:04:05.000")},
		map[string]any{"createdDateTime": stamp(now.Add(-7 * time.Minute)), "note": "no id"},
		"not an object", nil, []any{1},
	}}
	api := map[string]any{"Api": []string{"entra-signins"}}
	h := c.start(api)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 4 {
		t.Fatalf("%d entries: %+v", len(ents), ents)
	}
	// a record without a time is written at the end of the window, one without a zone is UTC
	wm, _ := time.Parse(time.RFC3339Nano, state(t, h, "entra-signins.state").Watermark)
	if !ents[1].TS.Equal(wm.Add(-time.Millisecond)) || !ents[2].TS.Equal(now.Add(-30*time.Minute).Truncate(time.Millisecond)) {
		t.Fatalf("timestamps %v %v, window ended %v", ents[1].TS, ents[2].TS, wm)
	}
	var skipped, undated bool
	for _, l := range h.RT.LogsAt("warn") {
		skipped = skipped || (strings.Contains(l.Msg, "not JSON objects") && l.Fields["count"] == "3")
		undated = undated || (strings.Contains(l.Msg, "without a readable timestamp") && l.Fields["count"] == "1")
	}
	if !skipped || !undated {
		t.Fatalf("warnings %+v", h.RT.LogsAt("warn"))
	}
	// the undated record and the one without an ID are both remembered, and neither is
	// written again when the server sends them to the next window
	var seen []string
	json.Unmarshal([]byte(h.RT.State()["entra-signins.seen"]), &seen)
	slices.Sort(seen)
	if len(seen) != 2 || !regexp.MustCompile(`^\d+\|4567\|sha256:[0-9a-f]{32}$`).MatchString(seen[0]) || !strings.HasSuffix(seen[1], "|u|undated") {
		t.Fatalf("receipts %v", seen)
	}
	h2 := c.restart(h, api)
	h2.MustPoll()
	if n := len(h2.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written twice: %+v", n, h2.RT.Entries())
	}
}

// State that cannot be read is not a reason to stop collecting: the dataset starts over
// from the lookback, which may write records twice, and says so.
func TestUnreadableState(t *testing.T) {
	c, api := oneSignIn(t)
	h := c.start(api)
	h.RT.SetState("entra-signins.state", `{"watermark":`)
	h.RT.SetState("entra-signins.seen", `{"not":"a list"}`)
	if d := h.MustPoll(); d != time.Minute || len(h.RT.Entries()) != 1 {
		t.Fatalf("delay %v, %d entries", d, len(h.RT.Entries()))
	}
	if warns := h.RT.LogsAt("warn"); len(warns) != 2 || !strings.Contains(warns[0].Msg, "checkpoint cannot be read") || !strings.Contains(warns[1].Msg, "receipts cannot be read") {
		t.Fatalf("warnings %+v", warns)
	}
	if st := state(t, h, "entra-signins.state"); st.Watermark == "" || st.Cursor != nil || !strings.HasPrefix(h.RT.State()["entra-signins.seen"], "[") {
		t.Fatalf("state %v", h.RT.State())
	}
	// a cursor of another shape, as a later version might leave, costs the window and
	// not the watermark
	h = c.restart(h, api)
	wm := state(t, h, "entra-signins.state").Watermark
	h.RT.SetState("entra-signins.state", `{"watermark":"`+wm+`","cursor":{"start":1,"pages":"three","count":0}}`)
	h.MustPoll()
	calls := c.taken()
	_, from, _, _ := c.window(calls[len(calls)-1].query.Get("$filter"))
	if at, _ := time.Parse(time.RFC3339Nano, wm); !from.Equal(at.Add(-5 * time.Minute)) {
		t.Fatalf("window starts at %v with a watermark of %s", from, wm)
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries written twice", n)
	}
}

func TestOneFailingDatasetDoesNotHoldUpTheOthers(t *testing.T) {
	now := base()
	c := newCloud(t)
	c.pageSize = 2
	l := &list{timeField: "createdDateTime", link: "@odata.nextLink"}
	for i := range 5 {
		l.records = append(l.records, signIn(fmt.Sprintf("s%d", i), now.Add(-time.Duration(50-i)*time.Minute)))
	}
	c.lists["graph "+signIns] = l
	c.lists["graph "+users] = &list{link: "@odata.nextLink", records: []any{map[string]any{"id": "u1"}}}
	c.failPath[users] = 2
	h := c.start(map[string]any{"Api": []string{"entra-signins", "entra-users"}, "Tag-Prefix": "corp"})
	// while the sign-ins have pages left the poll goes on, and the failed dataset is
	// not asked for again with every page
	for i := range 2 {
		if d := h.MustPoll(); d != 0 {
			t.Fatalf("poll %d asked for a delay of %v", i, d)
		}
	}
	// when they are done the failure is what the poll reports
	_, err := h.Poll()
	if err == nil || !strings.HasSuffix(err.Error(), "entra-users: HTTP 500 (InternalServerError)") {
		t.Fatalf("poll error %v", err)
	}
	if got := c.seq(); got != "auth graph, graph GET "+signIns+", graph GET "+users+", graph GET "+signIns+", graph GET "+signIns {
		t.Fatalf("requests %s", got)
	}
	if len(entriesOf(h.RT, "entra-signins")) != 5 || h.RT.State()["entra-users.state"] != "" {
		t.Fatalf("%d sign-ins, users state %q", len(entriesOf(h.RT, "entra-signins")), h.RT.State()["entra-users.state"])
	}
	// the host calls again after an error: the dataset is tried, fails once more, then works
	if _, err = h.Poll(); err == nil {
		t.Fatal("the second failure was not reported")
	}
	if d := h.MustPoll(); d != time.Minute {
		t.Fatalf("delay %v", d)
	}
	if got := c.seq(); got != "graph GET "+users+", graph GET "+users {
		t.Fatalf("requests %s", got)
	}
	// the operator's prefix goes in front of the family, not the dataset
	if len(h.RT.EntriesFor("corp-entra-signin")) != 5 || len(h.RT.EntriesFor("corp-entra-directory")) != 1 {
		t.Fatalf("tags %v", h.RT.Tags())
	}
	if len(entriesOf(h.RT, "entra-users")) != 1 || len(h.RT.Entries()) != 6 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
}

func TestConfiguration(t *testing.T) {
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	good := func(over map[string]any) map[string]any {
		vals := map[string]any{"Tenant-ID": tenant, "Client-ID": client, "Client-Secret": secret, "Api": []string{"entra-signins"}}
		for k, v := range over {
			if v == nil {
				delete(vals, k)
			} else {
				vals[k] = v
			}
		}
		return vals
	}
	for name, over := range map[string]map[string]any{
		"no tenant":               {"Tenant-ID": nil},
		"no client":               {"Client-ID": nil},
		"no secret":               {"Client-Secret": nil},
		"no api":                  {"Api": nil},
		"unknown api":             {"Api": []string{"entra-signins", "fabric-activity"}},
		"tenant with a path":      {"Tenant-ID": "common/../evil"},
		"all zero tenant":         {"Tenant-ID": "00000000-0000-0000-0000-000000000000"},
		"client not a UUID":       {"Client-ID": "my-app"},
		"azure, no subscription":  {"Api": []string{"azure-activity"}},
		"graph query, no sub":     {"Api": []string{"azure-resource-inventory"}},
		"subscription not a UUID": {"Api": []string{"azure-activity"}, "Subscription-ID": []string{"production"}},
		"subscription twice":      {"Api": []string{"azure-activity"}, "Subscription-ID": []string{subA, strings.ToUpper(subA)}},
		"zero lookback":           {"Lookback": 0},
		"lookback over 28 days":   {"Lookback": 673},
		"zero rpm":                {"Requests-Per-Minute": 0},
		"interval under a minute": {"Request-Interval": 59},
		"host with a query":       {"Graph-Host": "https://graph.example.com/?x=1"},
		"host with credentials":   {"ARM-Host": "https://user:pw@management.example.com"},
		"host of another scheme":  {"Auth-Host": "ftp://login.example.com"},
		"scope without .default":  {"Graph-Scope": "https://graph.microsoft.us/User.Read"},
		"scope over http":         {"Defender-Scope": "http://api.securitycenter.microsoft.com/.default"},
		"one tag, two families":   {"Api": []string{"entra-signins", "entra-users"}, "Tag-Name": "one"},
	} {
		if _, err := jstest.Build(t, p, good(over)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// nothing but the credential and the datasets is needed, and the tags follow the datasets
	h := jstest.NewPlugin(t, p, good(map[string]any{"Api": []string{"defender-alerts", "entra-signins", "azure-activity"}, "Subscription-ID": []string{subA}}))
	if got := strings.Join(h.Config.Tags(), " "); got != "ms-entra-signin ms-azure-activity ms-defender-endpoint" {
		t.Fatalf("tags %s", got)
	}
	// a domain name is a tenant too, and a sovereign cloud is a matter of configuration
	jstest.NewPlugin(t, p, good(map[string]any{"Tenant-ID": "contoso.onmicrosoft.com", "Auth-Host": "https://login.microsoftonline.us",
		"Graph-Host": "https://graph.microsoft.us", "Graph-Scope": "https://graph.microsoft.us/.default"}))
	// datasets of one family can be sent to a tag by name
	if _, err := jstest.Build(t, p, good(map[string]any{"Api": []string{"entra-users", "entra-groups"}, "Tag-Name": "directory"})); err != nil {
		t.Fatalf("Tag-Name with two datasets of one family: %v", err)
	}
	c := newCloud(t)
	c.lists["graph "+users] = &list{link: "@odata.nextLink", records: []any{map[string]any{"id": "u1"}}}
	h = c.start(map[string]any{"Api": []string{"entra-users"}, "Tag-Name": "directory"})
	h.MustPoll()
	// and still says which dataset it is, which is what tells datasets apart in a shared tag
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "directory" || ents[0].Values["_source"] != "entra-users" || ents[0].Data != `{"id":"u1"}` {
		t.Fatalf("entries %+v", ents)
	}
}
