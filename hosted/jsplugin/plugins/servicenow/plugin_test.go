/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package servicenow

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const (
	snowTime  = "2006-01-02 15:04:05"
	basicAuth = "Basic cmVhZGVyOnB3" // reader:pw
)

type record = map[string]any

// call is one request the instance received.
type call struct {
	Method string
	Path   string
	Query  url.Values
	Form   url.Values
	Auth   string
}

// canned is a response the instance gives instead of working one out.
type canned struct {
	status int
	header map[string]string
	body   string
}

// collection is a REST collection the instance serves.
type collection struct {
	records     []record
	single      any    // when set, the result is this object and not an array
	resultPath  string // "result" when empty
	limitParam  string // "sysparm_limit" when empty
	offsetParam string // "sysparm_offset" when empty
	strictEnd   bool   // answer an offset at or past the end with the instance's 400
	linkPages   int    // when set, ignore offsets and serve this many records a page, with a Link header
	lastLink    bool   // send a Link header from the last page too
}

// instance is a stand in for a ServiceNow instance.
type instance struct {
	mu          sync.Mutex
	srv         *httptest.Server
	tables      map[string][]record    // by table name, served by the Table API
	collections map[string]*collection // by path
	auth        string                 // the Authorization a request has to carry, "" for an OAuth token
	tokens      []string               // access tokens that are good
	issued      int                    // tokens handed out
	expiresIn   int                    // expires_in of a token
	tokenStatus int                    // when set, what the token endpoint answers
	next        []canned               // answers for the next API requests, in order
	always      map[string]canned      // answers by path, for as long as they are there
	dropNext    int                    // drop the connection on this many API requests
	calls       []call
}

func (in *instance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	in.mu.Lock()
	defer in.mu.Unlock()
	r.ParseForm()
	c := call{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Form: r.PostForm, Auth: r.Header.Get("Authorization")}
	in.calls = append(in.calls, c)
	if r.URL.Path == "/oauth_token.do" {
		in.token(w, r)
		return
	}
	if in.dropNext > 0 {
		in.dropNext--
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
		return
	}
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	good := c.Auth == in.auth
	if in.auth == "" {
		good = slices.ContainsFunc(in.tokens, func(t string) bool { return c.Auth == "Bearer "+t })
	}
	if !good {
		fail(w, http.StatusUnauthorized, "User Not Authenticated")
		return
	}
	if len(in.next) > 0 {
		cn := in.next[0]
		in.next = in.next[1:]
		cn.write(w)
		return
	}
	if cn, ok := in.always[r.URL.Path]; ok {
		cn.write(w)
		return
	}
	if name, ok := strings.CutPrefix(r.URL.Path, "/api/now/table/"); ok && in.collections[r.URL.Path] == nil {
		in.table(w, r, name)
	} else if col := in.collections[r.URL.Path]; col != nil {
		in.collection(w, r, col)
	} else {
		fail(w, http.StatusNotFound, "Requested URI does not represent any resource")
	}
}

func (cn canned) write(w http.ResponseWriter) {
	for k, v := range cn.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(cn.status)
	w.Write([]byte(cn.body))
}

// fail answers the way the instance reports an error.
func fail(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(record{"error": record{"message": msg, "detail": "private detail"}, "status": "failure"})
}

func failure(status int, msg string) canned {
	b, _ := json.Marshal(record{"error": record{"message": msg, "detail": "private detail"}, "status": "failure"})
	return canned{status: status, body: string(b)}
}

func (in *instance) token(w http.ResponseWriter, r *http.Request) {
	if in.tokenStatus != 0 {
		fail(w, in.tokenStatus, "access_denied")
		return
	}
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") ||
		r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != "client" || r.PostForm.Get("client_secret") != "shh" {
		fail(w, http.StatusUnauthorized, "access_denied")
		return
	}
	in.issued++
	tok := "tok-" + strconv.Itoa(in.issued)
	in.tokens = append(in.tokens, tok)
	json.NewEncoder(w).Encode(record{"access_token": tok, "token_type": "Bearer", "expires_in": in.expiresIn, "scope": "useraccount"})
}

// table answers a Table API request.  It implements as much of the encoded query language
// as the plugin writes: branches separated by ^NQ, terms separated by ^, a term being a
// comparison or an ORDERBY.
func (in *instance) table(w http.ResponseWriter, r *http.Request, name string) {
	all, ok := in.tables[name]
	if !ok {
		fail(w, http.StatusBadRequest, "Invalid table "+name)
		return
	}
	q := r.URL.Query()
	if q.Get("sysparm_display_value") != "false" || q.Get("sysparm_exclude_reference_link") != "true" ||
		q.Get("sysparm_no_count") != "true" || q.Get("sysparm_offset") != "0" {
		fail(w, http.StatusBadRequest, "the table query is not the one the plugin is expected to send")
		return
	}
	var order []string
	var branches [][]string
	for _, b := range strings.Split(q.Get("sysparm_query"), "^NQ") {
		var terms []string
		for _, t := range strings.Split(b, "^") {
			if f, ok := strings.CutPrefix(t, "ORDERBY"); ok {
				order = append(order, f)
			} else if t != "" {
				terms = append(terms, t)
			}
		}
		branches = append(branches, terms)
	}
	var out []record
	for _, rec := range all {
		if slices.ContainsFunc(branches, func(terms []string) bool { return matches(rec, terms) }) {
			out = append(out, rec)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		for _, f := range order {
			if a, b := fmt.Sprint(out[i][f]), fmt.Sprint(out[j][f]); a != b {
				return a < b
			}
		}
		return false
	})
	if limit, _ := strconv.Atoi(q.Get("sysparm_limit")); limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	if fields := q.Get("sysparm_fields"); fields != "" {
		for i, rec := range out {
			cut := record{}
			for _, f := range strings.Split(fields, ",") {
				if v, ok := rec[f]; ok {
					cut[f] = v
				}
			}
			out[i] = cut
		}
	}
	if out == nil {
		out = []record{}
	}
	json.NewEncoder(w).Encode(record{"result": out})
}

func matches(rec record, terms []string) bool {
	for _, t := range terms {
		ok := false
		for _, op := range []string{"<=", ">=", ">", "<", "="} {
			f, v, found := strings.Cut(t, op)
			if !found {
				continue
			}
			have := fmt.Sprint(rec[f])
			switch op {
			case "<=":
				ok = have <= v
			case ">=":
				ok = have >= v
			case ">":
				ok = have > v
			case "<":
				ok = have < v
			case "=":
				ok = have == v
			}
			break
		}
		if !ok {
			return false
		}
	}
	return true
}

func (in *instance) collection(w http.ResponseWriter, r *http.Request, col *collection) {
	q := r.URL.Query()
	var result any = col.single
	if col.single == nil {
		start, end := 0, len(col.records)
		if col.linkPages > 0 {
			page, _ := strconv.Atoi(q.Get("page"))
			start = page * col.linkPages
			end = min(start+col.linkPages, len(col.records))
			if start > len(col.records) || (start == len(col.records) && start > 0) {
				fail(w, http.StatusBadRequest, "Illegal query parameters")
				return
			}
			if end < len(col.records) || col.lastLink {
				w.Header().Set("Link", fmt.Sprintf(`<%s%s?page=0>;rel="first", <%s%s?page=%d>; rel="next"`, in.srv.URL, r.URL.Path, in.srv.URL, r.URL.Path, page+1))
			}
		} else {
			limitParam, offsetParam := "sysparm_limit", "sysparm_offset"
			if col.limitParam != "" {
				limitParam, offsetParam = col.limitParam, col.offsetParam
			}
			start, _ = strconv.Atoi(q.Get(offsetParam))
			if col.strictEnd && start > 0 && start >= len(col.records) {
				fail(w, http.StatusBadRequest, "Illegal query parameters")
				return
			}
			start = min(start, len(col.records))
			if limit, _ := strconv.Atoi(q.Get(limitParam)); limit > 0 {
				end = min(start+limit, len(col.records))
			}
			// a link the plugin must not follow: an offset collection ends with a short page
			w.Header().Set("Link", `<https://stale.invalid/next>;rel="next"`)
		}
		result = append([]record{}, col.records[start:end]...)
	}
	body := record{"result": result}
	if col.resultPath != "" {
		parts := strings.Split(col.resultPath, ".")
		var v any = result
		for i := len(parts) - 1; i >= 0; i-- {
			v = record{parts[i]: v}
		}
		body = v.(record)
	}
	json.NewEncoder(w).Encode(body)
}

// took returns the requests received since the last call, the token requests apart.
func (in *instance) took() (api, token []call) {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, c := range in.calls {
		if c.Path == "/oauth_token.do" {
			token = append(token, c)
		} else {
			api = append(api, c)
		}
	}
	in.calls = nil
	return
}

func (in *instance) edit(fn func()) {
	in.mu.Lock()
	defer in.mu.Unlock()
	fn()
}

// start runs a plugin instance against in.  State is whatever an earlier run left, so that
// a second start is the plugin after a restart.
func start(t *testing.T, in *instance, state map[string]string, values map[string]any) *jstest.Harness {
	t.Helper()
	h, err := build(t, in, state, values)
	if err != nil {
		t.Fatalf("failed to start plugin: %v", err)
	}
	return h
}

func build(t *testing.T, in *instance, state map[string]string, values map[string]any) (*jstest.Harness, error) {
	t.Helper()
	if in.srv == nil {
		in.srv = httptest.NewServer(in)
		t.Cleanup(in.srv.Close)
		if in.auth == "" && len(values) > 0 && values["Auth"] == nil {
			in.auth = basicAuth
		}
	}
	vals := map[string]any{"Instance": in.srv.URL, "Auth": "basic", "Username": "reader", "Password": "pw", "Requests-Per-Minute": 6000}
	if a, ok := values["Auth"]; ok && a != "basic" {
		delete(vals, "Username")
		delete(vals, "Password")
	}
	maps.Copy(vals, values)
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	h, err := jstest.Build(t, p, vals)
	if err != nil {
		return nil, err
	}
	for k, v := range state {
		h.RT.SetState(k, v)
	}
	return h, nil
}

// cursor reads a dataset's cursor out of the stored state.
func cursor(t *testing.T, h *jstest.Harness, key string) map[string]any {
	t.Helper()
	var st map[string]any
	if err := json.Unmarshal([]byte(h.RT.State()[key]), &st); err != nil {
		t.Fatalf("cursor %s: %v in %q", key, err, h.RT.State()[key])
	}
	return st
}

func sysID(n int) string { return fmt.Sprintf("%032x", n) }

func incident(n int, at time.Time) record {
	return record{
		"sys_id": sysID(n), "number": fmt.Sprintf("INC%07d", n), "active": "true", "state": "2", "priority": "3",
		"short_description": fmt.Sprintf("incident %d", n), "sys_updated_on": at.UTC().Format(snowTime),
		"sys_created_on": at.UTC().Format(snowTime), "sys_mod_count": "1",
		"work_notes": "not one of the dataset's fields",
	}
}

func queryTime(t *testing.T, query, prefix string) time.Time {
	t.Helper()
	_, rest, ok := strings.Cut(query, prefix)
	if !ok || len(rest) < len(snowTime) {
		t.Fatalf("query %q has no %q", query, prefix)
	}
	ts, err := time.Parse(snowTime, rest[:len(snowTime)])
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return ts
}

func TestTablePagingResumeAndDedup(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Minute)
	in := &instance{tables: map[string][]record{"incident": nil}}
	for i := 1; i <= 5; i++ {
		in.tables["incident"] = append(in.tables["incident"], incident(i, base.Add(time.Duration(i)*time.Second)))
	}
	conf := map[string]any{"Api": []string{"incidents"}, "Page-Size": 2}
	h := start(t, in, nil, conf)

	before := time.Now().UTC().Truncate(time.Second)
	polls, delay := h.Drain(10)
	if polls != 3 || delay > 300*time.Second || delay < 299*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	api, _ := in.took()
	if len(api) != 3 {
		t.Fatalf("%d requests", len(api))
	}
	for i, c := range api {
		if c.Path != "/api/now/table/incident" || c.Auth != basicAuth || c.Query.Get("sysparm_limit") != "2" ||
			!strings.HasPrefix(c.Query.Get("sysparm_fields"), "sys_id,number,active,state,") {
			t.Fatalf("request %d: %+v", i, c)
		}
	}
	// the first page is the window: Lookback and Overlap before now, up to now, oldest first
	q := api[0].Query.Get("sysparm_query")
	lower, upper := queryTime(t, q, "sys_updated_on>"), queryTime(t, q, "sys_updated_on<=")
	if d := before.Add(-24*time.Hour - 300*time.Second).Sub(lower); d < -5*time.Second || d > 0 {
		t.Fatalf("window opens at %v", lower)
	}
	if upper.Before(before) || upper.After(before.Add(5*time.Second)) || !strings.HasSuffix(q, "^ORDERBYsys_updated_on^ORDERBYsys_id") || strings.Contains(q, "NQ") {
		t.Fatalf("first query %q", q)
	}
	// the next continues after the last row of the page before it, in the same window
	at := base.Add(2 * time.Second).Format(snowTime)
	want := fmt.Sprintf("sys_updated_on>%s^sys_updated_on<=%s^NQsys_updated_on=%s^sys_id>%s^sys_updated_on<=%s^ORDERBYsys_updated_on^ORDERBYsys_id",
		at, upper.Format(snowTime), at, sysID(2), upper.Format(snowTime))
	if got := api[1].Query.Get("sysparm_query"); got != want {
		t.Fatalf("second query\n got %q\nwant %q", got, want)
	}

	ents := entriesOf(h.RT, "incidents")
	if len(ents) != 5 || len(h.RT.Entries()) != 5 {
		t.Fatalf("%d incident entries of %d", len(ents), len(h.RT.Entries()))
	}
	for i, e := range ents {
		var rec record
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatal(err)
		}
		want := incident(i+1, base.Add(time.Duration(i+1)*time.Second))
		delete(want, "work_notes")
		if !reflect.DeepEqual(rec, want) {
			t.Errorf("entry %d is not the record the instance sent: %s", i, e.Data)
		}
		if !e.TS.Equal(base.Add(time.Duration(i+1) * time.Second)) {
			t.Errorf("entry %d timestamp %v", i, e.TS)
		}
	}
	st := cursor(t, h, "raw/incidents")
	if st["checkpoint"] != float64(base.Add(5*time.Second).Unix()) || st["windowEnd"] != float64(0) || st["pageId"] != "" || len(st["seen"].(map[string]any)) != 5 {
		t.Fatalf("cursor %v", st)
	}

	// A restart with nothing new starts Overlap before the checkpoint.  The five rows in
	// there come back, two a page, and are known.
	h = start(t, in, h.RT.State(), conf)
	if polls, _ = h.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	api, _ = in.took()
	if got := queryTime(t, api[0].Query.Get("sysparm_query"), "sys_updated_on>"); !got.Equal(base.Add(5*time.Second - 300*time.Second)) {
		t.Fatalf("second window opens at %v", got)
	}
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries with nothing new", n)
	}
	// a new row and a changed one are picked up, the rest stay known
	in.edit(func() {
		changed := incident(3, base.Add(8*time.Second))
		changed["state"] = "6"
		in.tables["incident"][2] = changed
		in.tables["incident"] = append(in.tables["incident"], incident(6, base.Add(7*time.Second)))
	})
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	ents = h.RT.Entries()
	if len(ents) != 2 || !strings.Contains(ents[0].Data, sysID(6)) || !strings.Contains(ents[1].Data, `"state":"6"`) {
		t.Fatalf("after a change: %+v", ents)
	}
	if st = cursor(t, h, "raw/incidents"); st["checkpoint"] != float64(base.Add(8*time.Second).Unix()) {
		t.Fatalf("cursor %v", st)
	}
}

func TestTableRestartMidWindow(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	in := &instance{tables: map[string][]record{"incident": nil}}
	for i := 1; i <= 5; i++ {
		// three rows share a second, which is where a cursor of a timestamp alone would lose or repeat rows
		in.tables["incident"] = append(in.tables["incident"], incident(i, base.Add(time.Duration(i/4)*time.Second)))
	}
	conf := map[string]any{"Api": []string{"incidents"}, "Page-Size": 2, "Request-Interval": 90}
	h := start(t, in, nil, conf)
	if d := h.MustPoll(); d != 0 {
		t.Fatalf("delay %v with more pending", d)
	}
	first := h.RT.Entries()
	st := cursor(t, h, "raw/incidents")
	if len(first) != 2 || st["pageId"] != sysID(2) || st["windowEnd"] == float64(0) {
		t.Fatalf("%d entries, cursor %v", len(first), st)
	}
	in.took()

	h = start(t, in, h.RT.State(), conf)
	polls, delay := h.Drain(10)
	if polls != 2 || delay > 90*time.Second || delay < 89*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	api, _ := in.took()
	if q := api[0].Query.Get("sysparm_query"); !strings.Contains(q, "^NQsys_updated_on="+base.Format(snowTime)+"^sys_id>"+sysID(2)+"^") {
		t.Fatalf("the restart did not continue after the stored cursor: %q", q)
	}
	var ids []string
	for _, e := range append(first, h.RT.Entries()...) {
		var rec struct {
			ID string `json:"sys_id"`
		}
		json.Unmarshal([]byte(e.Data), &rec)
		ids = append(ids, rec.ID)
	}
	if want := []string{sysID(1), sysID(2), sysID(3), sysID(4), sysID(5)}; !slices.Equal(ids, want) {
		t.Fatalf("ingested %v", ids)
	}
	// while the instance is running nothing is fetched before the interval is over
	if d := h.MustPoll(); d <= 0 || d > 90*time.Second {
		t.Fatalf("delay %v", d)
	}
	if api, _ = in.took(); len(api) != 0 {
		t.Fatalf("%d requests before the dataset was due", len(api))
	}
}

func TestTableSameSecond(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	old := now.Add(-20 * time.Minute)
	in := &instance{tables: map[string][]record{"incident": {incident(1, old), incident(2, now)}}}
	conf := map[string]any{"Api": []string{"incidents"}, "Overlap": 0, "Lookback": 1}
	h := start(t, in, nil, conf)
	h.Drain(5)
	if n := len(h.RT.Entries()); n != 2 {
		t.Fatalf("%d entries", n)
	}
	seen := cursor(t, h, "raw/incidents")["seen"].(map[string]any)
	// only the checkpoint's second can come again without Overlap, and a row seen in its
	// own second is remembered with a hash
	if len(seen) != 1 || !strings.HasPrefix(seen[sysID(2)].(string), strconv.FormatInt(now.Unix(), 10)+"/") {
		t.Fatalf("seen %v", seen)
	}
	in.took()

	// a row that only became visible later, in the checkpoint's own second, and a change
	// to a row that kept its timestamp
	in.edit(func() {
		changed := incident(2, now)
		changed["state"] = "7"
		in.tables["incident"][1] = changed
		in.tables["incident"] = append(in.tables["incident"], incident(3, now))
	})
	h = start(t, in, h.RT.State(), conf)
	h.Drain(5)
	api, _ := in.took()
	if got := queryTime(t, api[0].Query.Get("sysparm_query"), "sys_updated_on>"); !got.Equal(now.Add(-time.Second)) {
		t.Fatalf("window opens at %v, not a second before the checkpoint", got)
	}
	ents := h.RT.Entries()
	if len(ents) != 2 || !strings.Contains(ents[0].Data, `"state":"7"`) || !strings.Contains(ents[1].Data, sysID(3)) {
		t.Fatalf("second pass wrote %+v", ents)
	}
	// and neither is written a third time
	h = start(t, in, h.RT.State(), conf)
	h.Drain(5)
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries on the third pass", n)
	}
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	tables := func() map[string][]record {
		return map[string][]record{"incident": {incident(1, at), incident(2, at.Add(time.Second))}}
	}
	t.Run("basic", func(t *testing.T) {
		in := &instance{tables: tables(), auth: "Basic " + base64.StdEncoding.EncodeToString([]byte("svc.reader:p@ss:word"))}
		h := start(t, in, nil, map[string]any{"Api": []string{"incidents"}, "Username": "svc.reader", "Password": "p@ss:word"})
		h.MustPoll()
		if api, token := in.took(); len(api) != 1 || len(token) != 0 || len(h.RT.Entries()) != 2 {
			t.Fatalf("%d requests, %d token requests, %d entries", len(api), len(token), len(h.RT.Entries()))
		}
	})
	t.Run("bearer", func(t *testing.T) {
		in := &instance{tables: tables(), auth: "Bearer issued-elsewhere"}
		h := start(t, in, nil, map[string]any{"Api": []string{"incidents"}, "Auth": "bearer", "Bearer-Token": "issued-elsewhere"})
		h.MustPoll()
		if api, token := in.took(); len(api) != 1 || len(token) != 0 || len(h.RT.Entries()) != 2 {
			t.Fatalf("%d requests, %d token requests, %d entries", len(api), len(token), len(h.RT.Entries()))
		}
	})
	oauth := map[string]any{"Api": []string{"incidents"}, "Auth": "oauth", "Client-Id": "client", "Client-Secret": "shh", "Page-Size": 1}
	t.Run("oauth", func(t *testing.T) {
		in := &instance{tables: tables(), expiresIn: 1800}
		h := start(t, in, nil, oauth)
		if polls, _ := h.Drain(10); polls != 3 {
			t.Fatalf("%d polls", polls)
		}
		api, token := in.took()
		if len(token) != 1 || token[0].Method != http.MethodPost || token[0].Auth != "" || len(token[0].Query) != 0 {
			t.Fatalf("token requests %+v", token)
		}
		if len(api) != 3 || len(h.RT.Entries()) != 2 {
			t.Fatalf("%d requests, %d entries", len(api), len(h.RT.Entries()))
		}
		for _, c := range api {
			if c.Auth != "Bearer tok-1" {
				t.Fatalf("request carried %q", c.Auth)
			}
		}
		// the token is kept in the script, not in state
		for k, v := range h.RT.State() {
			if strings.Contains(v, "tok-") || strings.Contains(v, "shh") {
				t.Fatalf("state %s holds a credential: %s", k, v)
			}
		}
		// after a restart there is no token, and a new one is asked for
		h = start(t, in, h.RT.State(), oauth)
		if d := h.MustPoll(); d != 0 {
			t.Fatalf("delay %v", d)
		}
		api, token = in.took()
		if len(token) != 1 || len(api) != 1 || api[0].Auth != "Bearer tok-2" {
			t.Fatalf("after a restart: %d token requests, %+v", len(token), api)
		}
		// a token the instance stops taking is replaced, inside the same poll
		in.edit(func() { in.tokens = nil })
		h.MustPoll()
		api, token = in.took()
		if len(token) != 1 || len(api) != 2 || api[0].Auth != "Bearer tok-2" || api[1].Auth != "Bearer tok-3" {
			t.Fatalf("after a revoked token: %d token requests, %+v", len(token), api)
		}
		// and one that is refused as well means the credentials are, which is said once
		in.edit(func() { in.auth = "nothing is good enough" })
		_, err := h.Poll()
		api, token = in.took()
		if err == nil || !strings.Contains(err.Error(), "HTTP 401") || len(token) != 1 || len(api) != 2 {
			t.Fatalf("after a refused new token: %v, %d token requests, %d requests", err, len(token), len(api))
		}
	})
	t.Run("oauth expiry", func(t *testing.T) {
		// a token about to run out is not used again
		in := &instance{tables: tables(), expiresIn: 20}
		h := start(t, in, nil, oauth)
		h.Drain(10)
		api, token := in.took()
		if len(api) != 3 || len(token) != 3 || api[2].Auth != "Bearer tok-3" {
			t.Fatalf("%d requests, %d token requests", len(api), len(token))
		}
	})
	t.Run("refused", func(t *testing.T) {
		in := &instance{tables: map[string][]record{"incident": {incident(1, at)}, "problem": {}}}
		h := start(t, in, nil, map[string]any{"Api": []string{"incidents", "problems"}, "Password": "not-the-password"})
		_, err := h.Poll()
		if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "not-the-password") || strings.Contains(err.Error(), "Authenticated") {
			t.Fatalf("a refused password: %v", err)
		}
		// no dataset will do better, so one request is all that is made
		if api, _ := in.took(); len(api) != 1 || len(h.RT.State()) != 0 || len(h.RT.Entries()) != 0 {
			t.Fatalf("%d requests, state %v", len(api), h.RT.State())
		}
		in = &instance{tables: tables(), tokenStatus: http.StatusUnauthorized}
		h = start(t, in, nil, oauth)
		_, err = h.Poll()
		api, token := in.took()
		if err == nil || !strings.Contains(err.Error(), "token endpoint returned HTTP 401") || strings.Contains(err.Error(), "shh") || len(api) != 0 || len(token) != 1 {
			t.Fatalf("a refused client: %v, %d requests, %d token requests", err, len(api), len(token))
		}
	})
}

func TestFailuresLeaveStateAlone(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	in := &instance{tables: map[string][]record{"incident": {incident(1, at)}}}
	conf := map[string]any{"Api": []string{"incidents"}, "Max-Retries": 0}
	h := start(t, in, nil, conf)
	h.MustPoll()
	state := h.RT.State()
	in.took()

	in.edit(func() {
		in.tables["incident"] = append(in.tables["incident"], incident(2, at.Add(time.Minute)))
		in.next = []canned{failure(http.StatusInternalServerError, "Transaction cancelled: maximum execution time exceeded")}
	})
	h = start(t, in, state, conf)
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "incidents: ServiceNow returned HTTP 500") || strings.Contains(err.Error(), "Transaction") {
		t.Fatalf("a 500 was not reported as it should be: %v", err)
	}
	if api, _ := in.took(); len(api) != 1 || len(h.RT.Entries()) != 0 || !reflect.DeepEqual(h.RT.State(), state) {
		t.Fatalf("a failed request changed something: %d requests, %v", len(api), h.RT.State())
	}
	// the poll after it starts from the same checkpoint and gets what was missed
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, sysID(2)) {
		t.Fatalf("after the failure: %+v", ents)
	}
	in.took()

	// a response that is not what the API sends is a failure too, and so is a redirect,
	// which is not followed
	h = start(t, in, nil, conf)
	for name, cn := range map[string]canned{
		"not json":  {status: 200, body: "<html>Instance Hibernating page</html>"},
		"no result": {status: 200, body: `{"records":[]}`},
		"redirect":  {status: http.StatusFound, header: map[string]string{"Location": "/api/now/table/elsewhere"}},
		"no sys_id": {status: 200, body: `{"result":[{"sys_updated_on":"2026-09-21 10:00:00","number":"INC1"}]}`},
		"no time":   {status: 200, body: `{"result":[{"sys_id":"0a","sys_updated_on":"2026-09-21 10:00:00"},{"sys_id":"0b","sys_updated_on":""}]}`},
		"fraction":  {status: 200, body: `{"result":[{"sys_id":"0a","sys_updated_on":"2026-09-21T10:00:00.900Z"}]}`},
		"bad id":    {status: 200, body: `{"result":[{"sys_id":"0a^ORsys_idISNOTEMPTY","sys_updated_on":"2026-09-21 10:00:00"}]}`},
	} {
		in.edit(func() { in.next = []canned{cn} })
		if _, err = h.Poll(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if api, _ := in.took(); len(api) != 1 || len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
			t.Errorf("%s: %d requests, %d entries, state %v", name, len(api), len(h.RT.Entries()), h.RT.State())
		}
	}
}

func TestRetries(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	in := &instance{tables: map[string][]record{"incident": {incident(1, at)}}}
	conf := map[string]any{"Api": []string{"incidents"}, "Max-Retries": 2}

	// a 5xx and a 429 are tried again inside the poll, after as long as the instance asks
	in.next = []canned{
		{status: http.StatusServiceUnavailable, header: map[string]string{"Retry-After": "0"}},
		{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "1"}},
	}
	h := start(t, in, nil, conf)
	began := time.Now()
	h.MustPoll()
	if api, _ := in.took(); len(api) != 3 || len(h.RT.Entries()) != 1 {
		t.Fatalf("%d requests, %d entries", len(api), len(h.RT.Entries()))
	}
	if took := time.Since(began); took < 900*time.Millisecond || took > 5*time.Second {
		t.Fatalf("the retry waited %v", took)
	}

	// and no more often than Max-Retries allows
	in.edit(func() {
		in.next = slices.Repeat([]canned{{status: http.StatusBadGateway, header: map[string]string{"Retry-After": "0"}}}, 3)
	})
	h = start(t, in, nil, conf)
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("three 502s: %v", err)
	}
	if api, _ := in.took(); len(api) != 3 || len(h.RT.State()) != 0 {
		t.Fatalf("%d requests, state %v", len(api), h.RT.State())
	}

	// A connection that drops is tried again as well, after a pause of the plugin's own.
	// Go's client only tries a dropped GET again by itself on a connection it has used
	// before, and this one is new.
	in.edit(func() { in.dropNext = 1 })
	h = start(t, in, nil, conf)
	began = time.Now()
	h.MustPoll()
	if api, _ := in.took(); len(api) != 2 || len(h.RT.Entries()) != 1 {
		t.Fatalf("%d requests, %d entries", len(api), len(h.RT.Entries()))
	}
	if took := time.Since(began); took < 900*time.Millisecond {
		t.Fatalf("the retry waited %v", took)
	}
}

func TestRateLimitDefersPolling(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	in := &instance{tables: map[string][]record{"incident": {incident(1, at)}, "problem": {incident(2, at)}}}
	conf := map[string]any{"Api": []string{"incidents", "problems"}}
	h := start(t, in, nil, conf)
	h.MustPoll()
	state := h.RT.State()
	in.took()

	// A wait too long to sit out is not an error and not slept through: the poll ends, asks
	// for the wait, and nothing is sent to the instance until it is over.
	in.edit(func() {
		in.next = []canned{{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "120"}, body: `{"error":{"message":"Rate limit exceeded"}}`}}
	})
	h = start(t, in, state, conf)
	began := time.Now()
	d := h.MustPoll()
	if d > 120*time.Second || d < 118*time.Second || time.Since(began) > 2*time.Second {
		t.Fatalf("delay %v after %v", d, time.Since(began))
	}
	if api, _ := in.took(); len(api) != 1 || !reflect.DeepEqual(h.RT.State(), state) || len(h.RT.Entries()) != 0 {
		t.Fatalf("%d requests, state %v", len(api), h.RT.State())
	}
	if len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("logs %+v", h.RT.Logs())
	}
	if d = h.MustPoll(); d > 120*time.Second || d < 117*time.Second {
		t.Fatalf("delay %v on a poll during the wait", d)
	}
	if api, _ := in.took(); len(api) != 0 {
		t.Fatalf("%d requests during the wait", len(api))
	}

	// with no tries left the wait is still kept, as an HTTP date here
	in.edit(func() {
		in.next = []canned{{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)}}}
	})
	h = start(t, in, state, map[string]any{"Api": []string{"incidents"}, "Max-Retries": 0})
	if d = h.MustPoll(); d > 90*time.Second || d < 85*time.Second {
		t.Fatalf("delay %v", d)
	}
	// and without one, being out of tries is a failure
	in.edit(func() { in.next = []canned{{status: http.StatusTooManyRequests}} })
	h = start(t, in, state, map[string]any{"Api": []string{"incidents"}, "Max-Retries": 0})
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("a 429 with nothing to go on: %v", err)
	}
}

func TestUnavailableAndFailingDatasets(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	tables := func() map[string][]record {
		return map[string][]record{"incident": {incident(1, base), incident(2, base.Add(time.Second)), incident(3, base.Add(2*time.Second))}}
	}
	// the CSM tables are not there without the product, and a table can be closed to the account
	in := &instance{tables: tables(), always: map[string]canned{"/api/now/table/sys_audit": failure(http.StatusForbidden, "User Not Authorized")}}
	apis := []string{"csm-cases", "audit", "incidents"}
	h := start(t, in, nil, map[string]any{"Api": apis, "Skip-Unavailable": true})
	if d := h.MustPoll(); d < 299*time.Second {
		t.Fatalf("delay %v", d)
	}
	if api, _ := in.took(); len(api) != 3 || len(entriesOf(h.RT, "incidents")) != 3 || len(h.RT.LogsAt("warn")) != 2 {
		t.Fatalf("%d requests, entries %+v, logs %+v", len(api), h.RT.Entries(), h.RT.Logs())
	}
	// skipped is skipped until the interval is over
	h.MustPoll()
	if api, _ := in.took(); len(api) != 0 {
		t.Fatalf("%d requests before anything was due", len(api))
	}

	// Without Skip-Unavailable they are failures, which do not keep the dataset after them
	// from being fetched, and what the instance said is not in the error.
	h = start(t, in, nil, map[string]any{"Api": apis})
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), "csm-cases: ServiceNow returned HTTP 400 for table sn_customerservice_case") ||
		!strings.Contains(err.Error(), "audit: ServiceNow returned HTTP 403 for table sys_audit") ||
		strings.Contains(err.Error(), "Invalid table") || strings.Contains(err.Error(), "private detail") || strings.Contains(err.Error(), "Authorized") {
		t.Fatalf("error %v", err)
	}
	if len(h.RT.Entries()) != 3 || h.RT.State()["raw/incidents"] == "" || len(h.RT.State()) != 1 {
		t.Fatalf("%d entries, state %v", len(h.RT.Entries()), h.RT.State())
	}
	in.took()
	// the failed ones are tried again by the next poll, the one that worked is not
	if _, err = h.Poll(); err == nil {
		t.Fatal("no error from a second poll")
	}
	if api, _ := in.took(); len(api) != 2 || api[0].Path != "/api/now/table/sn_customerservice_case" || api[1].Path != "/api/now/table/sys_audit" {
		t.Fatalf("second poll asked for %+v", api)
	}
	// a 400 that is not about the table is a failure whatever Skip-Unavailable says
	in.edit(func() { in.next = []canned{failure(http.StatusBadRequest, "Invalid query detected")} })
	h = start(t, in, nil, map[string]any{"Api": []string{"incidents"}, "Skip-Unavailable": true})
	if _, err = h.Poll(); err == nil {
		t.Fatal("a refused query was skipped")
	}
	in.took()

	// While another dataset is in the middle of a cycle a failure does not hold it up, and
	// the dataset that failed is not tried again with every page.
	h = start(t, in, nil, map[string]any{"Api": []string{"csm-cases", "incidents"}, "Page-Size": 1})
	polls := 0
	for err = nil; err == nil && polls < 10; polls++ {
		_, err = h.Poll()
	}
	api, _ := in.took()
	csm := 0
	for _, c := range api {
		if strings.HasSuffix(c.Path, "sn_customerservice_case") {
			csm++
		}
	}
	if polls != 4 || len(h.RT.Entries()) != 3 || csm != 1 || !strings.Contains(err.Error(), "csm-cases: ") {
		t.Fatalf("%d polls, %d entries, %d requests for the failing table, %v", polls, len(h.RT.Entries()), csm, err)
	}
}

func attachment(n int, at time.Time) record {
	return record{"sys_id": sysID(n), "file_name": fmt.Sprintf("file-%d.txt", n), "size_bytes": "12", "table_name": "incident",
		"sys_updated_on": at.UTC().Format(snowTime)}
}

func TestCollectionSnapshot(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour) // a collection is not bounded by Lookback
	col := &collection{strictEnd: true}
	for i := 1; i <= 4; i++ {
		col.records = append(col.records, attachment(i, at.Add(time.Duration(i)*time.Minute)))
	}
	in := &instance{collections: map[string]*collection{"/api/now/attachment": col}}
	conf := map[string]any{"Api": []string{"attachment-metadata"}, "Page-Size": 2}
	h := start(t, in, nil, conf)

	// Four objects, two a page: the collection ends with the instance refusing the offset
	// after the last, which is how one ends when its size is a multiple of the page size.
	polls, delay := h.Drain(10)
	if polls != 3 || delay < 299*time.Second {
		t.Fatalf("%d polls, then %v", polls, delay)
	}
	api, _ := in.took()
	var offsets []string
	for _, c := range api {
		if c.Path != "/api/now/attachment" || c.Query.Get("sysparm_limit") != "2" || c.Query.Has("sysparm_query") {
			t.Fatalf("request %+v", c)
		}
		offsets = append(offsets, c.Query.Get("sysparm_offset"))
	}
	if !slices.Equal(offsets, []string{"0", "2", "4"}) {
		t.Fatalf("offsets %v", offsets)
	}
	ents := entriesOf(h.RT, "attachment-metadata")
	if len(ents) != 4 || !ents[3].TS.Equal(at.Add(4*time.Minute)) {
		t.Fatalf("entries %+v", ents)
	}
	var rec record
	if json.Unmarshal([]byte(ents[0].Data), &rec); !reflect.DeepEqual(rec, col.records[0]) {
		t.Fatalf("entry is not the object the instance sent: %s", ents[0].Data)
	}
	st := cursor(t, h, "raw/attachment-metadata")
	if st["windowEnd"] != float64(0) || st["offset"] != float64(0) || st["chunks"] != float64(1) {
		t.Fatalf("cursor %v", st)
	}
	// an object that says when it last changed is known by that, and nothing is hashed
	var marks map[string]string
	if err := json.Unmarshal([]byte(h.RT.State()["raw/attachment-metadata#0.0"]), &marks); err != nil || len(marks) != 4 ||
		marks[sysID(1)] != strconv.FormatInt(at.Add(time.Minute).Unix(), 10) {
		t.Fatalf("marks %v: %v", marks, err)
	}

	// the next cycle reads all of it again and writes none of it
	h = start(t, in, h.RT.State(), conf)
	if polls, _ = h.Drain(10); polls != 3 || len(h.RT.Entries()) != 0 {
		t.Fatalf("%d polls, %d entries on a second pass", polls, len(h.RT.Entries()))
	}
	// An object that changed is written again.  One changed in the second it was seen in
	// may be changed again in that second, so it is remembered with a hash as well, and
	// written again if it then differs.
	now := time.Now().UTC().Truncate(time.Second)
	in.edit(func() {
		col.records[1]["file_name"] = "renamed.txt"
		col.records[1]["sys_updated_on"] = now.Format(snowTime)
	})
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "renamed.txt") || !ents[0].TS.Equal(now) {
		t.Fatalf("after a change: %+v", ents)
	}
	in.edit(func() { col.records[1]["file_name"] = "renamed-again.txt" })
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "renamed-again.txt") {
		t.Fatalf("after a change within the second: %+v", ents)
	}
	h = start(t, in, h.RT.State(), conf)
	if h.Drain(10); len(h.RT.Entries()) != 0 {
		t.Fatalf("%d entries with nothing changed", len(h.RT.Entries()))
	}
	// one that is gone is forgotten, so that it is written again when it comes back
	gone := col.records[3]
	in.edit(func() { col.records = col.records[:3] })
	h = start(t, in, h.RT.State(), conf)
	if polls, _ = h.Drain(10); polls != 2 || len(h.RT.Entries()) != 0 {
		t.Fatalf("%d polls, %d entries after a deletion", polls, len(h.RT.Entries()))
	}
	in.edit(func() { col.records = append(col.records, gone) })
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, "file-4.txt") {
		t.Fatalf("after a return: %+v", ents)
	}
	in.took()

	// a restart in the middle of a cycle goes on from the stored offset
	h = start(t, in, nil, conf)
	h.MustPoll()
	if st = cursor(t, h, "raw/attachment-metadata"); st["offset"] != float64(2) || st["windowEnd"] == float64(0) {
		t.Fatalf("cursor %v", st)
	}
	h2 := start(t, in, h.RT.State(), conf)
	h2.Drain(10)
	api, _ = in.took()
	if len(api) != 3 || api[1].Query.Get("sysparm_offset") != "2" || len(h.RT.Entries()) != 2 || len(h2.RT.Entries()) != 2 {
		t.Fatalf("%d requests, %d and %d entries", len(api), len(h.RT.Entries()), len(h2.RT.Entries()))
	}

	// The refusal is the end only when it answers a continuation.  At the first page it is
	// a failure, and so is any other refusal anywhere: the offset is kept for the retry.
	in.edit(func() { in.next = []canned{failure(http.StatusBadRequest, "Illegal query parameters")} })
	h = start(t, in, nil, conf)
	if _, err := h.Poll(); err == nil || len(h.RT.State()) != 0 {
		t.Fatalf("a refused first page: %v, state %v", err, h.RT.State())
	}
	h.MustPoll()
	state := h.RT.State()
	in.edit(func() { in.next = []canned{failure(http.StatusBadRequest, "Invalid query detected")} })
	if _, err := h.Poll(); err == nil || !reflect.DeepEqual(h.RT.State(), state) || cursor(t, h, "raw/attachment-metadata")["offset"] != float64(2) {
		t.Fatalf("a refused later page: %v, state %v", err, h.RT.State())
	}
}

func TestCollectionMarkersSpanStateValues(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-72 * time.Hour)
	col := &collection{}
	for i := 1; i <= 800; i++ {
		col.records = append(col.records, attachment(i, at.Add(time.Duration(i)*time.Second)))
	}
	in := &instance{collections: map[string]*collection{"/api/now/attachment": col}}
	conf := map[string]any{"Api": []string{"attachment-metadata"}, "Page-Size": 500}
	h := start(t, in, nil, conf)
	if polls, _ := h.Drain(10); polls != 2 || len(entriesOf(h.RT, "attachment-metadata")) != 800 {
		t.Fatalf("%d polls, %d entries", polls, len(h.RT.Entries()))
	}
	// the marks of a collection do not fit one state value, so they are spread over several
	st := cursor(t, h, "raw/attachment-metadata")
	if st["chunks"] != float64(3) || st["slot"] != float64(0) {
		t.Fatalf("cursor %v", st)
	}
	for k, v := range h.RT.State() {
		if len(v) > 17000 {
			t.Fatalf("state value %s is %d bytes", k, len(v))
		}
	}
	// read back after a restart, all of it is known
	h = start(t, in, h.RT.State(), conf)
	if h.Drain(10); len(h.RT.Entries()) != 0 {
		t.Fatalf("%d entries on a second pass", len(h.RT.Entries()))
	}
	// Most of it going away leaves the log mostly superseded, and it is written afresh
	// into the other slot.
	in.edit(func() {
		col.records = col.records[700:]
		col.records[0] = attachment(701, at.Add(time.Hour))
	})
	h = start(t, in, h.RT.State(), conf)
	if h.Drain(10); len(h.RT.Entries()) != 1 {
		t.Fatalf("%d entries after a change", len(h.RT.Entries()))
	}
	st = cursor(t, h, "raw/attachment-metadata")
	if st["slot"] != float64(1) || st["chunks"] != float64(1) || h.RT.State()["raw/attachment-metadata#0.0"] != "" || h.RT.State()["raw/attachment-metadata#0.2"] != "" {
		t.Fatalf("cursor %v", st)
	}
	var marks map[string]string
	if err := json.Unmarshal([]byte(h.RT.State()["raw/attachment-metadata#1.0"]), &marks); err != nil || len(marks) != 100 {
		t.Fatalf("%d marks: %v", len(marks), err)
	}
	// and what is there now is still known, and what went is not
	in.edit(func() { col.records = append(col.records, attachment(7, at.Add(7*time.Second))) })
	h = start(t, in, h.RT.State(), conf)
	if h.Drain(10); len(h.RT.Entries()) != 1 || !strings.Contains(h.RT.Entries()[0].Data, "file-7.txt") {
		t.Fatalf("entries after a return: %d", len(h.RT.Entries()))
	}
}

func TestEndpointProfiles(t *testing.T) {
	t.Parallel()
	const fields = "sysparm_fields"
	profiles := map[string]struct {
		path   string
		col    collection
		paged  bool
		params map[string]string
		ts     time.Time
	}{
		"aggregate-incidents":   {path: "/api/now/stats/incident", col: collection{single: record{"stats": record{"count": "42"}}}, params: map[string]string{"sysparm_count": "true"}},
		"attachment-metadata":   {path: "/api/now/attachment", paged: true, col: collection{records: []record{{"sys_id": "attachment-1", "sys_updated_on": "2026-09-03 10:11:12"}}}, ts: time.Date(2026, 9, 3, 10, 11, 12, 0, time.UTC)},
		"service-catalog-items": {path: "/api/sn_sc/servicecatalog/items", paged: true, col: collection{records: []record{{"sys_id": "item-1", "name": "Laptop"}}}},
		"service-catalogs":      {path: "/api/sn_sc/servicecatalog/catalogs", paged: true, col: collection{records: []record{{"sys_id": "catalog-1", "title": "Service Catalog"}}}},
		"change-models": {path: "/api/sn_chg_rest/v1/change/model", ts: time.Date(2026, 9, 3, 10, 11, 12, 0, time.UTC),
			col: collection{records: []record{{"sys_id": record{"value": "model-1", "display_value": "model-1"}, "sys_updated_on": record{"value": "2026-09-03 10:11:12"}}}, linkPages: 5}},
		"cmdb-instances": {path: "/api/now/cmdb/instance/cmdb_ci", paged: true, col: collection{records: []record{{"sys_id": "ci-1", "name": "Server"}}}},
		"scripted-rest-services": {path: "/api/now/table/sys_ws_definition", paged: true, ts: time.Date(2026, 9, 3, 10, 11, 12, 0, time.UTC),
			col:    collection{records: []record{{"sys_id": "service-1", "sys_updated_on": "2026-09-03 10:11:12", "active": "true"}}},
			params: map[string]string{"sysparm_exclude_reference_link": "true", fields: "sys_id,sys_created_on,sys_updated_on,name,namespace,service_id,base_uri,active,is_versioned,default_version"}},
		"scripted-rest-resources": {path: "/api/now/table/sys_ws_operation", paged: true, ts: time.Date(2026, 9, 3, 10, 11, 12, 0, time.UTC),
			col: collection{records: []record{{"sys_id": "resource-1", "sys_updated_on": "2026-09-03 10:11:12", "http_method": "GET"}}},
			params: map[string]string{"sysparm_exclude_reference_link": "true", "sysparm_query": "http_method=GET^active=true",
				fields: "sys_id,sys_created_on,sys_updated_on,name,http_method,operation_uri,relative_path,active,requires_authentication,requires_acl_authorization"}},
	}
	in := &instance{collections: map[string]*collection{}}
	var names []string
	for name, tc := range profiles {
		in.collections[tc.path] = &tc.col
		names = append(names, name)
	}
	sort.Strings(names)
	conf := map[string]any{"Api": names, "Page-Size": 50}
	h := start(t, in, nil, conf)
	before := time.Now().Truncate(time.Second)
	if d := h.MustPoll(); d < 299*time.Second {
		t.Fatalf("delay %v", d)
	}
	api, _ := in.took()
	if len(api) != len(profiles) || len(h.RT.Entries()) != len(profiles) {
		t.Fatalf("%d requests, %d entries", len(api), len(h.RT.Entries()))
	}
	for i, name := range names {
		tc := profiles[name]
		if api[i].Path != tc.path || api[i].Method != http.MethodGet {
			t.Fatalf("%s: request %+v", name, api[i])
		}
		want := url.Values{}
		for k, v := range tc.params {
			want.Set(k, v)
		}
		if tc.paged {
			want.Set("sysparm_limit", "50")
			want.Set("sysparm_offset", "0")
		}
		if !reflect.DeepEqual(api[i].Query, want) {
			t.Errorf("%s: query %v, want %v", name, api[i].Query, want)
		}
		ents := entriesOf(h.RT, name)
		if len(ents) != 1 {
			t.Fatalf("%s: entries %+v", name, ents)
		}
		var got, sent any
		json.Unmarshal([]byte(ents[0].Data), &got)
		if sent = tc.col.single; sent == nil {
			sent = tc.col.records[0]
		}
		if round, _ := json.Marshal(sent); json.Unmarshal(round, &sent) != nil || !reflect.DeepEqual(got, sent) {
			t.Errorf("%s: entry %s", name, ents[0].Data)
		}
		if tc.ts.IsZero() && (ents[0].TS.Before(before) || ents[0].TS.After(time.Now())) || !tc.ts.IsZero() && !ents[0].TS.Equal(tc.ts) {
			t.Errorf("%s: timestamp %v", name, ents[0].TS)
		}
	}
	// a second cycle after a restart writes nothing
	h = start(t, in, h.RT.State(), conf)
	h.MustPoll()
	if n := len(h.RT.Entries()); n != 0 {
		t.Fatalf("%d entries on a second pass", n)
	}

	// the aggregate is one object with no name of its own, written again when it changes
	col := in.collections["/api/now/stats/incident"]
	conf = map[string]any{"Api": []string{"aggregate-incidents"}, "Page-Size": 50}
	in.edit(func() { col.single = record{"stats": record{"count": "43"}} })
	h = start(t, in, h.RT.State(), conf)
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Data != `{"stats":{"count":"43"}}` {
		t.Fatalf("entries %+v", ents)
	}
	if st := h.RT.State()["raw/aggregate-incidents#0.0"]; !strings.HasPrefix(st, `{"incident-aggregate":"`) {
		t.Fatalf("markers %s", st)
	}
	// and it has to be one object
	in.edit(func() { col.single = []record{{"stats": record{"count": "1"}}, {"stats": record{"count": "2"}}} })
	if _, err := start(t, in, h.RT.State(), conf).Poll(); err == nil {
		t.Fatal("two aggregates were accepted")
	}
}

func TestCustomEndpointAndLinks(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 9, 3, 10, 11, 12, 345678000, time.UTC)
	col := &collection{resultPath: "payload.items", linkPages: 2}
	for i := 1; i <= 5; i++ {
		col.records = append(col.records, record{"id": fmt.Sprintf("evt-%d", i), "updated": at.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), "big": 12345678901234567890.0})
	}
	in := &instance{collections: map[string]*collection{"/api/x_acme/v1/events": col}}
	override := `custom-endpoint={"Product":"Custom Application","Path":"/api/x_acme/v1/events","Result_Path":"payload.items","ID_Field":"id","Timestamp":"updated",` +
		`"Parameters":{"state":"open"},"Required_Role":"x_acme.reader","Documentation":"https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_CustomWebServices.html"}`
	conf := map[string]any{"Api": []string{"custom-endpoint"}, "Endpoint-Override": []string{override}}
	h := start(t, in, nil, conf)
	if polls, _ := h.Drain(10); polls != 3 {
		t.Fatalf("%d polls", polls)
	}
	api, _ := in.took()
	// the first request is the plugin's, the others are the links the instance sent
	if len(api) != 3 || api[0].Query.Encode() != "state=open" || api[1].Query.Encode() != "page=1" || api[2].Query.Encode() != "page=2" {
		t.Fatalf("requests %+v", api)
	}
	ents := entriesOf(h.RT, "custom-endpoint")
	if len(ents) != 5 || !ents[0].TS.Equal(at.Add(time.Second)) {
		t.Fatalf("entries %+v", ents)
	}
	// an endpoint of the operator's own is described by what they said of it
	if got, want := values(ents[0]), (map[string]string{"_vendor": "ServiceNow", "_product": "Custom Application", "_source": "custom-endpoint",
		"_recordType": "custom-endpoint", "_endpoint": "GET /api/x_acme/v1/events", "_apiVersion": "v1"}); !maps.Equal(got, want) {
		t.Fatalf("provenance %v", got)
	}
	if st := cursor(t, h, "raw/custom-endpoint"); st["nextUrl"] != "" || st["windowEnd"] != float64(0) {
		t.Fatalf("cursor %v", st)
	}
	// Only sys_updated_on is taken for the time of the last change.  An object without it
	// is known by a hash of its entry, and written again when anything in it differs.
	in.edit(func() { col.records[3]["state"] = "closed" })
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || !strings.Contains(ents[0].Data, `"id":"evt-4"`) || !strings.Contains(ents[0].Data, `"state":"closed"`) {
		t.Fatalf("after a change: %+v", ents)
	}
	h = start(t, in, h.RT.State(), conf)
	if h.Drain(10); len(h.RT.Entries()) != 0 {
		t.Fatalf("%d entries with nothing changed", len(h.RT.Entries()))
	}
	in.took()

	// a restart follows the stored link, and a link from the last page that the instance
	// then refuses is the end of the collection and not a failure
	in.edit(func() { col.lastLink = true; col.records = col.records[:4] })
	h = start(t, in, nil, conf)
	h.MustPoll()
	if st := cursor(t, h, "raw/custom-endpoint"); st["nextUrl"] != in.srv.URL+"/api/x_acme/v1/events?page=1" {
		t.Fatalf("cursor %v", st)
	}
	h2 := start(t, in, h.RT.State(), conf)
	if polls, _ := h2.Drain(10); polls != 2 || len(h.RT.Entries())+len(h2.RT.Entries()) != 4 {
		t.Fatalf("%d polls, %d entries", polls, len(h.RT.Entries())+len(h2.RT.Entries()))
	}
	if st := cursor(t, h2, "raw/custom-endpoint"); st["nextUrl"] != "" || st["windowEnd"] != float64(0) {
		t.Fatalf("cursor %v", st)
	}
	in.took()

	// a link is followed to the endpoint it came from and nowhere else
	h = start(t, in, nil, map[string]any{"Api": []string{"custom-endpoint"}, "Endpoint-Override": []string{`custom-endpoint={"Product":"Custom Application","Path":"/api/x_acme/v1/events","Result_Path":"payload.items"}`}})
	for name, link := range map[string]string{
		"another host":     "https://other.invalid/api/x_acme/v1/events?page=1",
		"another endpoint": in.srv.URL + "/api/now/table/sys_user?page=1",
		"a longer path":    in.srv.URL + "/api/x_acme/v1/events/../../../now/table/sys_user",
		"a fragment":       in.srv.URL + "/api/x_acme/v1/events?page=1#x",
		"itself":           in.srv.URL + "/api/x_acme/v1/events",
	} {
		in.edit(func() {
			in.next = []canned{{status: 200, header: map[string]string{"Link": "<" + link + `>; rel="next"`}, body: `{"payload":{"items":[{"id":"evt-1"}]}}`}}
		})
		if _, err := h.Poll(); err == nil || len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
			t.Errorf("%s: %v, %d entries, state %v", name, err, len(h.RT.Entries()), h.RT.State())
		}
		if api, _ = in.took(); len(api) != 1 {
			t.Errorf("%s: %d requests", name, len(api))
		}
	}

	// paging parameters of the collection's own, and an object with no ID, which is known
	// by its content
	paged := &collection{limitParam: "limit", offsetParam: "offset", records: []record{{"n": 1}, {"n": 2}, {"n": 3}}}
	in = &instance{collections: map[string]*collection{"/api/x_acme/things": paged}}
	conf = map[string]any{"Api": []string{"custom-endpoint"}, "Page-Size": 2, "Tag-Name": "acme",
		"Endpoint-Override": []string{`custom-endpoint={"product":"Custom Application","path":"/api/x_acme/things","limit_parameter":"limit","offset_parameter":"offset"}`}}
	h = start(t, in, nil, conf)
	h.Drain(10)
	api, _ = in.took()
	if len(api) != 2 || api[1].Query.Encode() != "limit=2&offset=2" || len(h.RT.EntriesFor("acme")) != 3 {
		t.Fatalf("requests %+v, entries %+v", api, h.RT.Entries())
	}
	in.edit(func() { paged.records[1] = record{"n": 4} })
	h = start(t, in, h.RT.State(), conf)
	h.Drain(10)
	if ents = h.RT.Entries(); len(ents) != 1 || ents[0].Data != `{"n":4}` {
		t.Fatalf("entries %+v", ents)
	}
}

// values gives an entry's enumerated values as text.  The plugin attaches them as bytes,
// as the Go ingester does.
// entriesOf returns the entries a dataset wrote.  A dataset shares its tag with the rest of its
// product family, so what tells its entries apart is their _source value.
func entriesOf(rt *jstest.Runtime, dataset string) []jstest.Entry {
	return rt.EntriesWith("_source", []byte(dataset))
}

func values(e jstest.Entry) map[string]string {
	out := make(map[string]string, len(e.Values))
	for name, v := range e.Values {
		b, ok := v.([]byte)
		if !ok {
			return map[string]string{name: fmt.Sprintf("not bytes but %T", v)}
		}
		out[name] = string(b)
	}
	return out
}

// Every entry says where it came from in enumerated values, and is otherwise the record
// the instance returned: nothing is added to the JSON.
func TestProvenance(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	users := []record{
		{"sys_id": sysID(1), "user_name": "alice", "sys_updated_on": at.Format(snowTime)},
		{"sys_id": sysID(2), "user_name": "bob", "sys_updated_on": at.Add(time.Second).Format(snowTime)},
	}
	models := &collection{linkPages: 5, records: []record{{"sys_id": record{"value": "model-1"}, "name": record{"value": "Standard"}}}}
	in := &instance{tables: map[string][]record{"sys_user": users}, collections: map[string]*collection{"/api/sn_chg_rest/v1/change/model": models}}
	h := start(t, in, nil, map[string]any{"Api": []string{"users", "change-models"}})
	h.Drain(10)

	table := entriesOf(h.RT, "users")
	if len(table) != 2 {
		t.Fatalf("%d user entries", len(table))
	}
	for _, e := range table {
		want := map[string]string{"_vendor": "ServiceNow", "_product": "Platform", "_source": "users", "_recordType": "sys_user",
			"_endpoint": "GET /api/now/table/sys_user", "_apiVersion": "unversioned"}
		if got := values(e); !maps.Equal(got, want) {
			t.Fatalf("table provenance %v", got)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(e.Data), &rec); err != nil {
			t.Fatal(err)
		}
		for name := range rec {
			if strings.HasPrefix(name, "_") {
				t.Fatalf("the record gained a member: %s", e.Data)
			}
		}
	}
	rest := entriesOf(h.RT, "change-models")
	want := map[string]string{"_vendor": "ServiceNow", "_product": "ITSM", "_source": "change-models", "_recordType": "change-models",
		"_endpoint": "GET /api/sn_chg_rest/v1/change/model", "_apiVersion": "v1"}
	if len(rest) != 1 || !maps.Equal(values(rest[0]), want) || rest[0].Data != `{"name":{"value":"Standard"},"sys_id":{"value":"model-1"}}` {
		t.Fatalf("endpoint entries %+v", rest)
	}

	// the product of a catalog endpoint can be renamed, and a table reads what it is
	// pointed at
	in = &instance{tables: map[string][]record{"u_people": users}, collections: map[string]*collection{"/api/sn_chg_rest/v1/change/model": models}}
	h = start(t, in, nil, map[string]any{"Api": []string{"users", "change-models"},
		"Table-Override":    []string{`users={"Table":"u_people"}`},
		"Endpoint-Override": []string{`change-models={"Product":"Change Management"}`}})
	h.Drain(10)
	if got := values(entriesOf(h.RT, "users")[0]); got["_recordType"] != "u_people" || got["_endpoint"] != "GET /api/now/table/u_people" || got["_source"] != "users" {
		t.Fatalf("overridden table provenance %v", got)
	}
	if got := values(entriesOf(h.RT, "change-models")[0]); got["_product"] != "Change Management" {
		t.Fatalf("overridden endpoint provenance %v", got)
	}
}

func TestNormalization(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	user := record{"sys_id": sysID(1), "user_name": "alice", "name": "Alice Example", "active": "true", "email": "",
		"sys_updated_on": at.Format(snowTime), "sys_updated_by": "admin", "userName": nil}
	in := &instance{tables: map[string][]record{"sys_user": {user}}}
	in.always = map[string]canned{"/api/now/table/sys_user": {status: 200, body: `{"result":[{"sys_id":"` + sysID(1) + `","user_name":"alice","name":"Alice Example",` +
		`"sys_updated_on":"` + at.Format(snowTime) + `","sys_updated_by":"admin","userName":null,"manager":{"value":"` + sysID(9) + `"}}]}`}}

	// without it an entry is the record
	h := start(t, in, nil, map[string]any{"Api": []string{"users"}})
	h.MustPoll()
	raw := `{"sys_id":"` + sysID(1) + `","user_name":"alice","name":"Alice Example","sys_updated_on":"` + at.Format(snowTime) + `","sys_updated_by":"admin","userName":null,"manager":{"value":"` + sysID(9) + `"}}`
	if ents := entriesOf(h.RT, "users"); len(ents) != 1 || ents[0].Data != raw {
		t.Fatalf("entries %+v", h.RT.Entries())
	} else if _, ok := ents[0].Values["_normalizationCollision"]; ok {
		t.Fatal("a collision was reported without normalization")
	}

	// With it the aliases of the dataset's documented fields come first, in order, and the
	// record follows as it was.  A name the record has without a value still gets its alias.
	h = start(t, in, h.RT.State(), map[string]any{"Api": []string{"users"}, "Normalization": true})
	h.MustPoll()
	want := `{"sysId":"` + sysID(1) + `","sysUpdatedBy":"admin","sysUpdatedOn":"` + at.Format(snowTime) + `","userName":"alice",` + raw[1:]
	if ents := entriesOf(h.RT, "users"); len(ents) != 1 || ents[0].Data != want {
		t.Fatalf("normalized entry\n got %s\nwant %s", ents[0].Data, want)
	}
	// the two forms keep separate state
	if st := h.RT.State(); st["raw/users"] == "" || st["normalized/users"] == "" {
		t.Fatalf("state %v", st)
	}

	// Rules of the operator's: for every dataset, for the dataset's group, for the dataset.
	// Sources that disagree are named in the entry, and the first one wins.  A wrapper and
	// the value in it count as disagreeing, as they do for the Go ingester.
	rules := []string{"all:updatedBy=sys_updated_by", "platform:managerId=manager.value|manager", "users:userName=user_name|name", "incidents:nothing=sys_id"}
	h = start(t, in, nil, map[string]any{"Api": []string{"users"}, "Normalization": true, "Normalization-Field": rules})
	h.MustPoll()
	want = `{"managerId":"` + sysID(9) + `","sysId":"` + sysID(1) + `","sysUpdatedBy":"admin","sysUpdatedOn":"` +
		at.Format(snowTime) + `","updatedBy":"admin","userName":"alice",` + raw[1:]
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Data != want {
		t.Fatalf("normalized entry\n got %s\nwant %s", ents[0].Data, want)
	} else if got := values(ents[0]); got["_normalizationCollision"] != "managerId(manager.value|manager),userName(user_name|name)" || len(got) != 7 {
		t.Fatalf("the disagreeing sources are not named beside the entry: %v", got)
	}
	var key string
	for k := range h.RT.State() {
		key = k
	}
	if !strings.HasPrefix(key, "normalized/") || !strings.HasSuffix(key, "/users") || len(key) != len("normalized//users")+12 {
		t.Fatalf("state key %q", key)
	}

	// a wrapped field is read through its wrapper
	col := &collection{linkPages: 5, records: []record{{"sys_id": record{"value": "model-1"}, "name": record{"value": "Standard", "display_value": "Std"}, "active": record{"value": ""}}}}
	in = &instance{collections: map[string]*collection{"/api/sn_chg_rest/v1/change/model": col}}
	h = start(t, in, nil, map[string]any{"Api": []string{"change-models"}, "Normalization": true})
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || !strings.HasPrefix(ents[0].Data, `{"sysId":"model-1","active":{"value":""},"name":`) ||
		values(ents[0])["_normalizationCollision"] != "name(name|name.value),sysId(sys_id.value|sys_id)" {
		t.Fatalf("entries %+v", ents)
	}

	for name, rule := range map[string]string{
		"no sources":    "users:login=",
		"no group":      "login=user_name",
		"bad group":     "Users!:login=user_name",
		"bad target":    "users:Login-Name=user_name",
		"bad source":    "users:login=user_name^ORDERBYname",
		"defined twice": "users:login=email",
	} {
		_, err := build(t, in, nil, map[string]any{"Api": []string{"change-models"}, "Normalization": true, "Normalization-Field": []string{"users:login=user_name", rule}})
		if err == nil || !strings.Contains(err.Error(), "ServiceNow configuration: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOverrides(t *testing.T) {
	t.Parallel()
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	var things []record
	for i := 1; i <= 6; i++ {
		things = append(things, record{"sys_id": sysID(i), "u_seen": base.Add(time.Duration(i) * time.Second).Format(snowTime), "u_kind": []string{"a", "b"}[i%2],
			"sys_updated_on": base.Add(-48 * time.Hour).Format(snowTime), "u_note": fmt.Sprint("note ", i)})
	}
	in := &instance{tables: map[string][]record{"x_acme_thing": things, "incident": {}}}
	conf := map[string]any{"Api": []string{"app-engine-custom"}, "Page-Size": 2,
		"Table-Override": []string{` App-Engine-Custom = {"table":"x_acme_thing","FIELDS":"sys_id,u_seen,u_kind","Query":"^u_kind=a^","Timestamp":"u_seen"}`, `incidents={"Query":"active=true"}`}}
	h := start(t, in, nil, conf)
	if polls, _ := h.Drain(10); polls != 2 {
		t.Fatalf("%d polls", polls)
	}
	api, _ := in.took()
	q0, q1 := api[0].Query.Get("sysparm_query"), api[1].Query.Get("sysparm_query")
	if len(api) != 2 || api[0].Path != "/api/now/table/x_acme_thing" || api[0].Query.Get("sysparm_fields") != "sys_id,u_seen,u_kind" ||
		!strings.HasPrefix(q0, "u_kind=a^u_seen>") || !strings.HasSuffix(q0, "^ORDERBYu_seen^ORDERBYsys_id") ||
		// the filter is in both branches of a continuation, or the second would escape it
		strings.Count(q1, "u_kind=a^") != 2 || !strings.Contains(q1, "^NQu_kind=a^u_seen="+base.Add(4*time.Second).Format(snowTime)+"^sys_id>"+sysID(4)+"^") {
		t.Fatalf("requests %+v", api)
	}
	ents := entriesOf(h.RT, "app-engine-custom")
	if len(ents) != 3 || ents[2].Data != `{"sys_id":"`+sysID(6)+`","u_kind":"a","u_seen":"`+base.Add(6*time.Second).Format(snowTime)+`"}` || !ents[2].TS.Equal(base.Add(6*time.Second)) {
		t.Fatalf("entries %+v", ents)
	}
	// a custom table without a field list is asked for whole
	h = start(t, in, nil, map[string]any{"Api": []string{"app-engine-custom"}, "Table-Override": []string{`app-engine-custom={"Table":"x_acme_thing"}`}})
	h.MustPoll()
	if api, _ = in.took(); api[0].Query.Has("sysparm_fields") || len(h.RT.Entries()) != 0 {
		// its rows were last updated before the Lookback
		t.Fatalf("request %+v, %d entries", api[0], len(h.RT.Entries()))
	}
	// an override of an endpoint adds to its parameters and can turn its paging off
	col := &collection{records: []record{{"sys_id": "a"}}, linkPages: 5}
	in = &instance{collections: map[string]*collection{"/api/now/attachment": col}}
	h = start(t, in, nil, map[string]any{"Api": []string{"attachment-metadata"},
		"Endpoint-Override": []string{`attachment-metadata={"Parameters":{"sysparm_query":"table_name=incident"},"Offset_Parameter":""}`}})
	h.MustPoll()
	if api, _ = in.took(); api[0].Query.Encode() != "sysparm_limit=100&sysparm_query=table_name%3Dincident" {
		t.Fatalf("query %v", api[0].Query)
	}

	// What the plugin refuses.  The manifest cannot say any of this, so it is the script
	// that does, when the host loads it to see whether it will: the instance is never asked
	// for anything.
	custom := []string{"app-engine-custom"}
	for name, vals := range map[string]map[string]any{
		"custom table not named":     {"Api": custom},
		"not json":                   {"Table-Override": []string{`incidents={"Query":`}},
		"no dataset":                 {"Table-Override": []string{`{"Query":"active=true"}`}},
		"unknown dataset":            {"Table-Override": []string{`incident={"Query":"active=true"}`}},
		"twice":                      {"Table-Override": []string{`incidents={"Query":"active=true"}`, `Incidents={"Query":"active=false"}`}},
		"unknown member":             {"Table-Override": []string{`incidents={"Display_Value":"true"}`}},
		"not a string":               {"Table-Override": []string{`incidents={"Query":1}`}},
		"tag":                        {"Table-Override": []string{`incidents={"Tag":"servicenow-other"}`}},
		"new query branch":           {"Table-Override": []string{`incidents={"Query":"active=true^NQactive=false"}`}},
		"order":                      {"Table-Override": []string{`incidents={"Query":"active=true^ORDERBYDESCnumber"}`}},
		"timestamp operator":         {"Table-Override": []string{`incidents={"Timestamp":"sys_updated_on^ORsys_id"}`}},
		"timestamp empty part":       {"Table-Override": []string{`incidents={"Timestamp":"parent..sys_updated_on"}`}},
		"fields without sys_id":      {"Table-Override": []string{`incidents={"Fields":"number,sys_updated_on"}`}},
		"fields without timestamp":   {"Table-Override": []string{`incidents={"Fields":"sys_id,number"}`}},
		"table path":                 {"Table-Override": []string{`incidents={"Table":"incident/../sys_user"}`}},
		"override of unused":         {"Table-Override": []string{`problems={"Query":"^NQactive=true"}`}},
		"custom endpoint no path":    {"Api": []string{"custom-endpoint"}},
		"custom endpoint no product": {"Api": []string{"custom-endpoint"}, "Endpoint-Override": []string{`custom-endpoint={"Path":"/api/x_acme/v1/events"}`}},
		"product not text":           {"Endpoint-Override": []string{`attachment-metadata={"Product":5}`}},
		"endpoint absolute":          {"Endpoint-Override": []string{`custom-endpoint={"Path":"https://other.invalid/api/x"}`}},
		"endpoint outside api":       {"Endpoint-Override": []string{`custom-endpoint={"Path":"/oauth_token.do"}`}},
		"endpoint climbing":          {"Endpoint-Override": []string{`custom-endpoint={"Path":"/api/../login.do"}`}},
		"endpoint tag":               {"Endpoint-Override": []string{`custom-endpoint={"Path":"/api/x","Tag":"servicenow-custom-events"}`}},
		"endpoint parameters":        {"Endpoint-Override": []string{`attachment-metadata={"Parameters":{"sysparm_limit":5}}`}},
		"basic with a client":        {"Client-Secret": "shh"},
		"bearer with a user":         {"Auth": "bearer", "Bearer-Token": "issued-elsewhere", "Username": "reader"},
		"oauth with a password":      {"Auth": "oauth", "Client-Id": "client", "Client-Secret": "shh", "Password": "pw"},
		"instance with a path":       {"Instance": "https://example.service-now.com/api/now"},
	} {
		in = &instance{tables: map[string][]record{"incident": {}}}
		conf := map[string]any{"Api": []string{"incidents"}}
		maps.Copy(conf, vals)
		_, err := build(t, in, nil, conf)
		if err == nil || !strings.Contains(err.Error(), "ServiceNow configuration: ") || strings.Contains(err.Error(), "shh") || strings.Contains(err.Error(), "issued-elsewhere") {
			t.Errorf("%s: %v", name, err)
		}
		if api, token := in.took(); len(api)+len(token) != 0 {
			t.Errorf("%s: %d requests", name, len(api)+len(token))
		}
	}
}

func TestCursorOfAnotherConfiguration(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	in := &instance{tables: map[string][]record{"incident": {incident(1, now.Add(-30*time.Hour)), incident(2, now.Add(-3*time.Hour)), incident(3, now.Add(-time.Hour))}}}
	conf := map[string]any{"Api": []string{"incidents"}, "Lookback": 48}
	h := start(t, in, nil, conf)
	h.MustPoll()
	if len(h.RT.Entries()) != 3 {
		t.Fatalf("%d entries", len(h.RT.Entries()))
	}
	state := h.RT.State()
	in.took()

	// Lookback is not part of what a cursor means: it only places a first poll
	h = start(t, in, state, map[string]any{"Api": []string{"incidents"}, "Lookback": 2})
	h.MustPoll()
	if len(h.RT.Entries()) != 0 || len(h.RT.LogsAt("warn")) != 0 {
		t.Fatalf("%d entries, logs %+v", len(h.RT.Entries()), h.RT.Logs())
	}
	// The same dataset read another way is another cursor.  The old one is dropped with a
	// warning and the dataset starts over, Lookback back and no further.
	for name, vals := range map[string]map[string]any{
		"filter": {"Table-Override": []string{`incidents={"Query":"active=true"}`}},
		"tag":    {"Tag-Prefix": "snow"},
	} {
		conf := map[string]any{"Api": []string{"incidents"}, "Lookback": 2}
		maps.Copy(conf, vals)
		h = start(t, in, state, conf)
		h.MustPoll()
		api, _ := in.took()
		lower := queryTime(t, api[len(api)-1].Query.Get("sysparm_query"), "sys_updated_on>")
		if lower.Before(now.Add(-2*time.Hour-301*time.Second)) || lower.After(now.Add(-2*time.Hour+5*time.Second)) {
			t.Errorf("%s: window opens at %v", name, lower)
		}
		if warns := h.RT.LogsAt("warn"); len(h.RT.Entries()) != 1 || len(warns) != 1 || warns[0].Fields["dataset"] != "incidents" {
			t.Errorf("%s: %d entries, logs %+v", name, len(h.RT.Entries()), h.RT.Logs())
		}
	}
	// so does one that cannot be read, and one from the instance of another customer
	h = start(t, in, map[string]string{"raw/incidents": `{"checkpoint":`}, conf)
	h.MustPoll()
	if len(h.RT.Entries()) != 3 || len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("%d entries, logs %+v", len(h.RT.Entries()), h.RT.Logs())
	}
	other := &instance{tables: map[string][]record{"incident": {incident(7, now.Add(-time.Hour))}}}
	h = start(t, other, state, conf)
	h.MustPoll()
	if len(h.RT.Entries()) != 1 || len(h.RT.LogsAt("warn")) != 1 {
		t.Fatalf("%d entries, logs %+v", len(h.RT.Entries()), h.RT.Logs())
	}
}

func TestStreamsAndTags(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	stamp := at.Format(snowTime)
	in := &instance{
		tables: map[string][]record{
			"incident":  {incident(1, at)},
			"sys_audit": {{"sys_id": sysID(2), "sys_created_on": stamp, "tablename": "incident", "fieldname": "state"}},
			"syslog":    {{"sys_id": sysID(3), "sys_created_on": stamp, "level": "2", "message": "login failed"}},
			"sys_user":  {{"sys_id": sysID(4), "sys_updated_on": stamp, "user_name": "alice"}},
			"em_event":  {{"sys_id": sysID(5), "sys_updated_on": stamp, "severity": "1"}},
		},
		collections: map[string]*collection{"/api/now/attachment": {records: []record{attachment(6, at)}}},
	}
	apis := []string{"incidents", "audit", "system", "users", "itom-events", "attachment-metadata"}
	h := start(t, in, nil, map[string]any{"Api": apis})
	h.MustPoll()
	api, _ := in.took()
	var paths []string
	for _, c := range api {
		paths = append(paths, c.Path)
	}
	// each dataset is asked for once, in the order they were configured
	if want := []string{"/api/now/table/incident", "/api/now/table/sys_audit", "/api/now/table/syslog", "/api/now/table/sys_user", "/api/now/table/em_event", "/api/now/attachment"}; !slices.Equal(paths, want) {
		t.Fatalf("requests %v", paths)
	}
	// the audit and system logs are ordered by when a row was made, they are not updated
	if q := api[1].Query.Get("sysparm_query"); !strings.HasPrefix(q, "sys_created_on>") || !strings.HasSuffix(q, "^ORDERBYsys_created_on^ORDERBYsys_id") {
		t.Fatalf("audit query %q", q)
	}
	for i, name := range apis {
		ents := entriesOf(h.RT, name)
		if len(ents) != 1 || !strings.Contains(ents[0].Data, sysID(i+1)) || !ents[0].TS.Equal(at) {
			t.Errorf("%s: %+v", name, ents)
		}
	}
	if len(h.RT.Entries()) != len(apis) {
		t.Fatalf("%d entries", len(h.RT.Entries()))
	}
	// the six datasets are of four product families, and each family has one tag
	if want := []string{"servicenow-audit", "servicenow-itom", "servicenow-itsm", "servicenow-platform"}; !slices.Equal(h.RT.Tags(), want) {
		t.Fatalf("tags %v", h.RT.Tags())
	}
	for tag, want := range map[string]int{"servicenow-itsm": 1, "servicenow-audit": 1, "servicenow-platform": 3, "servicenow-itom": 1} {
		if n := len(h.RT.EntriesFor(tag)); n != want {
			t.Errorf("%d entries in %s, want %d", n, tag, want)
		}
	}

	// a prefix of the operator's
	h = start(t, in, nil, map[string]any{"Api": []string{"users", "audit"}, "Tag-Prefix": "snow-prod"})
	h.MustPoll()
	if len(h.RT.EntriesFor("snow-prod-platform")) != 1 || len(h.RT.EntriesFor("snow-prod-audit")) != 1 {
		t.Fatalf("entries %+v", h.RT.Entries())
	}
	// the datasets of one family may be sent to a tag by name, those of two may not
	h = start(t, in, nil, map[string]any{"Api": []string{"users", "system"}, "Tag-Name": "identity"})
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 2 || len(h.RT.EntriesFor("identity")) != 2 || len(entriesOf(h.RT, "users")) != 1 || len(entriesOf(h.RT, "system")) != 1 {
		t.Fatalf("entries %+v", ents)
	}
	if _, err := build(t, in, nil, map[string]any{"Api": []string{"users", "audit"}, "Tag-Name": "identity"}); err == nil {
		t.Fatal("Tag-Name was accepted with datasets of two product families configured")
	}
}

// Every dataset is written to the tag of its product family, which is the layout of the
// native ServiceNow ingester: sixteen families, and a tag for the endpoint an operator
// describes.
func TestFamilyTags(t *testing.T) {
	families := map[string][]string{
		"audit":                  {"audit", "audit-relations"},
		"platform":               {"system", "transactions", "email", "users", "groups", "group-members", "user-roles", "roles", "properties", "acls", "attachment-metadata"},
		"itsm":                   {"incidents", "problems", "changes", "requests", "request-items", "slas", "approvals", "aggregate-incidents", "service-catalog-items", "service-catalogs", "change-models"},
		"cmdb-assets":            {"cmdb-cis", "cmdb-hardware", "cmdb-relations", "cmdb-instances"},
		"csm":                    {"csm-cases", "csm-contacts"},
		"km":                     {"km-articles", "km-categories"},
		"app-engine":             {"app-engine-apps", "app-engine-custom", "scripted-rest-services", "scripted-rest-resources"},
		"itom":                   {"itom-events", "itom-alerts"},
		"itam":                   {"itam-assets", "itam-hardware"},
		"secops":                 {"secops-incidents", "secops-tasks", "secops-audit"},
		"vulnerability-response": {"vulnerability-items", "vulnerability-groups"},
		"irm":                    {"irm-risks", "irm-issues", "irm-controls", "irm-policies"},
		"hrsd":                   {"hrsd-cases", "hrsd-tasks"},
		"spm":                    {"spm-projects", "spm-project-tasks", "spm-demands", "spm-programs", "spm-portfolios"},
		"fsm":                    {"fsm-work-orders", "fsm-work-order-tasks"},
		"devops":                 {"devops-events", "devops-inbound-events", "devops-pipeline-executions", "devops-step-executions", "devops-tool-connectivity"},
		"custom-endpoint":        {"custom-endpoint"},
	}
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	m := p.Manifest
	var n int
	for family, datasets := range families {
		for _, d := range datasets {
			n++
			if got := m.DefaultTagPrefix + "-" + m.TagSuffix(d); got != "servicenow-"+family || !slices.Contains(m.Streams, d) {
				t.Errorf("dataset %s is written to %s, want servicenow-%s", d, got, family)
			}
		}
	}
	if n != len(m.Streams) || len(families) != 17 {
		t.Fatalf("%d datasets in %d families, the manifest has %d streams", n, len(families), len(m.Streams))
	}
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	p, err := jstest.LoadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	with := func(mod map[string]any, drop ...string) map[string]any {
		vals := map[string]any{"Instance": "https://example.service-now.com", "Auth": "basic", "Username": "reader", "Password": "pw", "Api": []string{"incidents"}}
		maps.Copy(vals, mod)
		for _, k := range drop {
			delete(vals, k)
		}
		return vals
	}
	for name, vals := range map[string]map[string]any{
		"no instance":              with(nil, "Instance"),
		"no api":                   with(nil, "Api"),
		"unknown api":              with(map[string]any{"Api": []string{"incident"}}),
		"a group as api":           with(map[string]any{"Api": []string{"itsm"}}),
		"all as api":               with(map[string]any{"Api": []string{"all"}}),
		"unknown auth":             with(map[string]any{"Auth": "digest"}),
		"basic, no user":           with(nil, "Username"),
		"basic, no password":       with(nil, "Password"),
		"oauth by default":         with(nil, "Auth"),
		"oauth, no client":         with(map[string]any{"Auth": "oauth", "Client-Secret": "shh"}, "Username", "Password"),
		"oauth, no secret":         with(map[string]any{"Auth": "oauth", "Client-Id": "client"}, "Username", "Password"),
		"bearer, no token":         with(map[string]any{"Auth": "bearer"}, "Username", "Password"),
		"page size 0":              with(map[string]any{"Page-Size": 0}),
		"page size 1001":           with(map[string]any{"Page-Size": 1001}),
		"lookback 0":               with(map[string]any{"Lookback": 0}),
		"lookback 2161":            with(map[string]any{"Lookback": 2161}),
		"overlap -1":               with(map[string]any{"Overlap": -1}),
		"overlap 86401":            with(map[string]any{"Overlap": 86401}),
		"rate 0":                   with(map[string]any{"Requests-Per-Minute": 0}),
		"rate 6001":                with(map[string]any{"Requests-Per-Minute": 6001}),
		"interval 59":              with(map[string]any{"Request-Interval": 59}),
		"timeout 0":                with(map[string]any{"Timeout": 0}),
		"timeout 301":              with(map[string]any{"Timeout": 301}),
		"retries -1":               with(map[string]any{"Max-Retries": -1}),
		"retries 11":               with(map[string]any{"Max-Retries": 11}),
		"instance with a user":     with(map[string]any{"Instance": "https://reader:pw@example.service-now.com"}),
		"instance not a host":      with(map[string]any{"Instance": "https://exa mple.service-now.com"}),
		"normalization not a bool": with(map[string]any{"Normalization": "enabled"}),
		"unknown variable":         with(map[string]any{"Secret-File": "/opt/gravwell/secrets/servicenow.json"}),
		"two families, one tag":    with(map[string]any{"Api": []string{"incidents", "users"}, "Tag-Name": "one"}),
	} {
		if _, err := jstest.Build(t, p, vals); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, vals := range map[string]map[string]any{
		"basic":            with(nil),
		"a bare host":      with(map[string]any{"Instance": "example.service-now.com"}),
		"oauth by default": with(map[string]any{"Client-Id": "client", "Client-Secret": "shh"}, "Auth", "Username", "Password"),
		"bearer":           with(map[string]any{"Auth": "bearer", "Bearer-Token": "issued-elsewhere"}, "Username", "Password"),
		"the limits":       with(map[string]any{"Page-Size": 1000, "Lookback": 2160, "Overlap": 0, "Requests-Per-Minute": 1, "Request-Interval": 60, "Timeout": 300, "Max-Retries": 0}),
	} {
		if _, err := jstest.Build(t, p, vals); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// an instance has the tags of the families it selected datasets of and no others
	h := jstest.NewPlugin(t, p, with(map[string]any{"Api": []string{"users", "incidents", "problems", "cmdb-instances"}}))
	if tags := h.Config.Tags(); !slices.Equal(tags, []string{"servicenow-platform", "servicenow-itsm", "servicenow-cmdb-assets"}) {
		t.Fatalf("tags %v", tags)
	}
	// every dataset is a stream, and the instance is the only host the plugin may talk to
	m := p.Manifest
	if len(m.Streams) != 64 || m.StreamsFrom != "Api" || !m.Singleton || !slices.Equal(m.HTTP.AllowedHosts, []string{"{host:Instance}"}) {
		t.Fatalf("manifest: %d streams from %q, hosts %v", len(m.Streams), m.StreamsFrom, m.HTTP.AllowedHosts)
	}
	// a plugin that is pointed at one instance cannot be sent to another
	in := &instance{}
	h = start(t, in, nil, map[string]any{"Api": []string{"custom-endpoint"}, "Endpoint-Override": []string{`custom-endpoint={"Product":"Custom Application","Path":"/api/x"}`}})
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a request reached another host") }))
	defer other.Close()
	h.RT.SetState("raw/custom-endpoint", "")
	in.next = []canned{{status: http.StatusFound, header: map[string]string{"Location": other.URL + "/api/x"}}}
	if _, err := h.Poll(); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("a redirect to another host: %v", err)
	}
}
