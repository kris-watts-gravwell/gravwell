/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
)

// call is one request a recorder saw.
type call struct {
	method string
	path   string // escaped, as it was on the wire
	body   string
}

func (c call) String() string {
	return strings.TrimSpace(c.method + " " + c.path + " " + c.body)
}

// recorder answers every request with the body registered for its method and escaped path,
// and keeps what it was sent.
type recorder struct {
	t       *testing.T
	answers map[string]string
	calls   []call
}

func (r *recorder) on(method, path, answer string) {
	if r.answers == nil {
		r.answers = map[string]string{}
	}
	r.answers[method+" "+path] = answer
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		r.t.Errorf("reading the request: %v", err)
	}
	c := call{method: req.Method, path: req.URL.EscapedPath(), body: string(body)}
	r.calls = append(r.calls, c)
	answer, ok := r.answers[c.method+" "+c.path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"Error":"no such thing"}`)
		return
	}
	io.WriteString(w, answer)
}

// only returns the one call the recorder saw.
func (r *recorder) only() call {
	r.t.Helper()
	if len(r.calls) != 1 {
		r.t.Fatalf("saw %d requests, want 1: %v", len(r.calls), r.calls)
	}
	return r.calls[0]
}

func newRecorder(t *testing.T) (*recorder, *Client) {
	t.Helper()
	r := &recorder{t: t}
	mux := http.NewServeMux()
	mux.Handle("/", r)
	return r, newTestClient(t, mux)
}

const (
	testCred   = `8d2f6b31-4c7a-4e19-b0d5-2a9c7e1f3b64`
	testIng    = `5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f`
	testRunner = `0c0f1d2e-6a51-4b0e-9a4f-6f2b1c1f7a10`
	testPEM    = "-----BEGIN PRIVATE KEY-----\nMIIP\n-----END PRIVATE KEY-----\n"
)

func credentialJSON(revokedAt, value string) string {
	s := `{"ID":"` + testCred + `","Name":"edge-hosts","Fingerprint":"3b7e","CreatedAt":"2026-11-10T15:58:20Z",` +
		`"IssuedAt":"2026-11-11T15:58:20Z","RevokedAt":` + revokedAt
	if value != "" {
		s += `,"Value":` + value
	}
	return s + `}`
}

// TestDynamicIngesterRoutes checks the method, path and body of every call, and that a failure comes back as an error.
func TestDynamicIngesterRoutes(t *testing.T) {
	list := `{"Type":"x","TotalCount":0,"Results":[]}`
	tests := []struct {
		name   string
		answer string
		do     func(*Client) error
		want   string
	}{
		{"list ingesters", list, func(c *Client) error {
			_, err := c.ListDynamicIngesters(types.QueryOptions{Limit: 5})
			return err
		}, `POST /api/list/dynamic-ingesters`},
		{"get ingester", `{}`, func(c *Client) error { _, err := c.GetDynamicIngester(testIng); return err },
			`GET /api/dynamic-ingesters/` + testIng},
		{"forget ingester", ``, func(c *Client) error { return c.ForgetDynamicIngester(testIng) },
			`PUT /api/dynamic-ingesters/` + testIng + `/forget`},
		{"delete ingester", ``, func(c *Client) error { return c.DeleteDynamicIngester(testIng) },
			`DELETE /api/dynamic-ingesters/` + testIng},
		{"set pools", `{"Pools":["a"]}`, func(c *Client) error {
			_, err := c.SetDynamicIngesterPools(testIng, []string{"a", "b"})
			return err
		}, `PUT /api/dynamic-ingesters/` + testIng + `/pools {"Pools":["a","b"]}`},
		{"clear pools", `{"Pools":[]}`, func(c *Client) error {
			_, err := c.SetDynamicIngesterPools(testIng, nil)
			return err
		}, `PUT /api/dynamic-ingesters/` + testIng + `/pools {"Pools":[]}`},
		{"list pools", list, func(c *Client) error { _, err := c.ListIngesterPools(types.QueryOptions{}); return err },
			`POST /api/list/ingester-pools`},
		{"list classes", list, func(c *Client) error { _, err := c.ListIngesterClasses(types.QueryOptions{}); return err },
			`POST /api/list/ingester-classes`},
		{"ca", `{}`, func(c *Client) error { _, err := c.GetIngesterCA(); return err },
			`GET /api/info/ingester-ca`},
		{"list credentials", list, func(c *Client) error {
			_, err := c.ListIngesterCredentials(types.QueryOptions{})
			return err
		}, `POST /api/list/ingester-credentials`},
		{"get credential", `{}`, func(c *Client) error { _, err := c.GetIngesterCredential(testCred); return err },
			`GET /api/ingester-credentials/` + testCred},
		{"create credential", `{}`, func(c *Client) error { _, err := c.CreateIngesterCredential("edge"); return err },
			`POST /api/ingester-credentials {"Name":"edge"}`},
		{"rename credential", `{}`, func(c *Client) error {
			_, err := c.UpdateIngesterCredential(testCred, types.IngesterCredentialPatch{Name: types.NewOptional("new")})
			return err
		}, `PATCH /api/ingester-credentials/` + testCred + ` {"Name":"new"}`},
		{"regenerate credential", `{}`, func(c *Client) error {
			_, err := c.RegenerateIngesterCredential(testCred)
			return err
		}, `POST /api/ingester-credentials/` + testCred + `/regenerate`},
		{"revoke credential", ``, func(c *Client) error { return c.RevokeIngesterCredential(testCred) },
			`PUT /api/ingester-credentials/` + testCred + `/revoke`},
		{"delete credential", ``, func(c *Client) error { return c.DeleteIngesterCredential(testCred) },
			`DELETE /api/ingester-credentials/` + testCred},
		{"list kinds", list, func(c *Client) error {
			_, err := c.ListIngesterCredentialKinds(types.QueryOptions{})
			return err
		}, `POST /api/list/ingester-credential-kinds`},
		{"get kind", `{}`, func(c *Client) error { _, err := c.GetIngesterKind(testCred, "Okta"); return err },
			`GET /api/ingester-credentials/` + testCred + `/kinds/Okta`},
		{"list runners", list, func(c *Client) error { _, err := c.ListIngesterRunners(types.QueryOptions{}); return err },
			`POST /api/list/ingester-runners`},
		{"get runner", `{}`, func(c *Client) error { _, err := c.GetIngesterRunner(testRunner); return err },
			`GET /api/ingester-runners/` + testRunner},
		{"create runner", `{}`, func(c *Client) error {
			_, err := c.CreateIngesterRunner(types.IngesterRunnerCreate{Name: "r", Kind: "Okta", CredentialID: testCred})
			return err
		}, `POST /api/ingester-runners {"Name":"r","Kind":"Okta","CredentialID":"` + testCred + `"}`},
		{"update runner", `{}`, func(c *Client) error {
			_, err := c.UpdateIngesterRunner(testRunner, types.IngesterRunnerPatch{Name: types.NewOptional("n")})
			return err
		}, `PATCH /api/ingester-runners/` + testRunner + ` {"Name":"n"}`},
		{"delete runner", ``, func(c *Client) error { return c.DeleteIngesterRunner(testRunner) },
			`DELETE /api/ingester-runners/` + testRunner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, rest, _ := strings.Cut(tt.want, " ")
			path, _, _ := strings.Cut(rest, " ")

			r, c := newRecorder(t)
			r.on(method, path, tt.answer)
			if err := tt.do(c); err != nil {
				t.Fatalf("call failed: %v", err)
			}
			got := r.only().String()
			// a list sends its options; only the route matters here
			if strings.HasPrefix(path, "/api/list/") {
				got = r.only().method + " " + r.only().path
			}
			if got != tt.want {
				t.Fatalf("sent\n  %s\nwant\n  %s", got, tt.want)
			}

			// the same call against a server that knows nothing must fail
			r, c = newRecorder(t)
			if err := tt.do(c); err == nil {
				t.Fatal("a 404 did not come back as an error")
			}
		})
	}
}

// An ID is one path segment. One that holds a slash or dot segments must not reach another route.
func TestDynamicIngesterIDsAreEscaped(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodDelete, "/api/ingester-credentials/..%2Fingester-runners%2F"+testRunner, ``)
	if err := c.DeleteIngesterCredential("../ingester-runners/" + testRunner); err != nil {
		t.Fatal(err)
	}
	if got := r.only().path; strings.Count(got, "/") != 3 {
		t.Fatalf("the ID left its path segment: %s", got)
	}

	r, c = newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-credentials/"+testCred+"/kinds/a%2Fb%20c%3Fd",
		`{"Kind":"a/b c?d","CredentialID":"`+testCred+`"}`)
	k, err := c.GetIngesterKind(testCred, "a/b c?d")
	if err != nil {
		t.Fatal(err)
	}
	if k.Kind != "a/b c?d" || k.CredentialID != testCred {
		t.Fatalf("kind %q under credential %q", k.Kind, k.CredentialID)
	}

	// neither segment of the kind route can reach another one
	r, c = newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-credentials/..%2F..%2Fingester-runners/kinds/..%2F"+testRunner, `{}`)
	if _, err = c.GetIngesterKind("../../ingester-runners", "../"+testRunner); err != nil {
		t.Fatal(err)
	}
	if got := r.only().path; strings.Count(got, "/") != 5 {
		t.Fatalf("an ID left its path segment: %s", got)
	}
}

// An empty ID would address the collection route, so no request may be sent for one.
func TestDynamicIngesterEmptyID(t *testing.T) {
	r, c := newRecorder(t)
	calls := map[string]func() error{
		"get ingester":      func() error { _, err := c.GetDynamicIngester(""); return err },
		"forget ingester":   func() error { return c.ForgetDynamicIngester("") },
		"delete ingester":   func() error { return c.DeleteDynamicIngester("") },
		"set pools":         func() error { _, err := c.SetDynamicIngesterPools("", nil); return err },
		"get credential":    func() error { _, err := c.GetIngesterCredential(""); return err },
		"update credential": func() error { _, err := c.UpdateIngesterCredential("", types.IngesterCredentialPatch{}); return err },
		"regenerate":        func() error { _, err := c.RegenerateIngesterCredential(""); return err },
		"revoke":            func() error { return c.RevokeIngesterCredential("") },
		"delete credential": func() error { return c.DeleteIngesterCredential("") },
		"get kind":          func() error { _, err := c.GetIngesterKind(testCred, ""); return err },
		"get kind, no cred": func() error { _, err := c.GetIngesterKind("", "Okta"); return err },
		"get runner":        func() error { _, err := c.GetIngesterRunner(""); return err },
		"update runner":     func() error { _, err := c.UpdateIngesterRunner("", types.IngesterRunnerPatch{}); return err },
		"delete runner":     func() error { return c.DeleteIngesterRunner("") },
	}
	for name, do := range calls {
		if err := do(); !errors.Is(err, ErrEmptyID) {
			t.Errorf("%s: got %v, want ErrEmptyID", name, err)
		}
	}
	if len(r.calls) != 0 {
		t.Fatalf("requests were sent for an empty ID: %v", r.calls)
	}
}

func TestIngesterCredentialDecoding(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-credentials/"+testCred, credentialJSON(`null`, ``))
	ic, err := c.GetIngesterCredential(testCred)
	if err != nil {
		t.Fatal(err)
	}
	if ic.ID != testCred || ic.Name != "edge-hosts" || ic.Fingerprint != "3b7e" {
		t.Fatalf("decoded %+v", ic)
	}
	if ic.Revoked() || !ic.RevokedAt.IsZero() {
		t.Fatalf("a null RevokedAt read as revoked: %v", ic.RevokedAt)
	}
	if !ic.IssuedAt.After(ic.CreatedAt) {
		t.Fatalf("times: created %v issued %v", ic.CreatedAt, ic.IssuedAt)
	}

	r, c = newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-credentials/"+testCred, credentialJSON(`"2026-12-01T00:00:00Z"`, ``))
	if ic, err = c.GetIngesterCredential(testCred); err != nil {
		t.Fatal(err)
	}
	if !ic.Revoked() {
		t.Fatal("a set RevokedAt did not read as revoked")
	}
}

func TestDynamicIngesterDecoding(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodGet, "/api/dynamic-ingesters/"+testIng, `{"UUID":"`+testIng+`","Connected":true,
		"LastSeen":"2026-12-01T00:00:00Z","Tasked":3,"Pools":["east"],"Registrations":[
		{"CredentialID":"`+testCred+`","Class":"hosted","Kinds":["Okta","Slack"],"Connected":true,
		 "LastSeen":"2026-12-01T00:00:00Z","Tasked":3}]}`)
	di, err := c.GetDynamicIngester(testIng)
	if err != nil {
		t.Fatal(err)
	}
	if di.UUID != testIng || !di.Connected || di.Tasked != 3 || !slices.Equal(di.Pools, []string{"east"}) {
		t.Fatalf("decoded %+v", di)
	}
	if len(di.Registrations) != 1 {
		t.Fatalf("registrations %+v", di.Registrations)
	}
	reg := di.Registrations[0]
	if reg.CredentialID != testCred || reg.Class != "hosted" || !slices.Equal(reg.Kinds, []string{"Okta", "Slack"}) {
		t.Fatalf("registration %+v", reg)
	}
}

func TestIngesterRunnerDecoding(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-runners/"+testRunner, `{"ID":"`+testRunner+`","Name":"okta","Kind":"Okta",
		"CredentialID":null,"Singleton":true,"Running":false,"Orphaned":false,"Fault":"","Version":7,"UpdatedAt":null,
		"Assigned":{"Classes":["hosted"],"Pool":"east","UUIDs":["`+testIng+`"]},"Tasked":["`+testIng+`"],
		"Statuses":[{"Ingester":"`+testIng+`","CredentialID":"`+testCred+`","Class":"hosted","Connected":true,
			"Reported":true,"Error":"bad token","Since":"2026-12-01T00:00:00Z","Updated":null}],
		"Variables":[
		 {"Name":"Domain","Type":"string","Description":"d","Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Value":"example.okta.com"},
		 {"Name":"Token","Type":"secret","Description":"","Enum":[],"Metadata":{"secret_id":"s1"},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Set":true},
		 {"Name":"Batch-Size","Type":"int","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":{"Field":"Domain","Values":["x"]},"Value":9007199254740993},
		 {"Name":"Unset","Type":"int","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":null}
		]}`)
	ir, err := c.GetIngesterRunner(testRunner)
	if err != nil {
		t.Fatal(err)
	}
	if ir.CredentialID != "" {
		t.Fatalf("a null credential read as %q", ir.CredentialID)
	}
	if !ir.UpdatedAt.IsZero() || ir.Version != 7 || !ir.Singleton {
		t.Fatalf("decoded %+v", ir)
	}
	if ir.Assigned.Pool != "east" || !slices.Equal(ir.Assigned.UUIDs, []string{testIng}) {
		t.Fatalf("assignment %+v", ir.Assigned)
	}
	if len(ir.Statuses) != 1 || ir.Statuses[0].Error != "bad token" || !ir.Statuses[0].Updated.IsZero() || ir.Statuses[0].Since.IsZero() {
		t.Fatalf("statuses %+v", ir.Statuses)
	}
	if len(ir.Variables) != 4 {
		t.Fatalf("variables %+v", ir.Variables)
	}
	domain, token, batch, unset := ir.Variables[0], ir.Variables[1], ir.Variables[2], ir.Variables[3]
	if domain.ValueString() != "example.okta.com" || !domain.HasValue() {
		t.Fatalf("domain %+v", domain)
	}
	if !token.Set || !token.HasValue() || token.ValueString() != "" || token.RequestValue() != nil || token.Metadata["secret_id"] != "s1" {
		t.Fatalf("token %+v", token)
	}
	// an integer past 2^53 must survive, which it would not as a float64
	if batch.ValueString() != "9007199254740993" {
		t.Fatalf("a large integer was mangled: %s", batch.ValueString())
	}
	if batch.RequiredWhen == nil || batch.RequiredWhen.Field != "Domain" {
		t.Fatalf("condition %+v", batch.RequiredWhen)
	}
	if unset.HasValue() || unset.ValueString() != "" || unset.RequestValue() != nil {
		t.Fatalf("a null value read as set: %+v", unset)
	}
}

// What a runner patch leaves unset must stay out of the request, because the API changes only what is sent.
func TestIngesterRunnerPatchEncoding(t *testing.T) {
	unbind := types.IngesterRunnerPatch{}
	unbind.CredentialID.Set(nil)
	cred := testCred
	rebind := types.IngesterRunnerPatch{}
	rebind.CredentialID.Set(&cred)
	assign := types.IngesterRunnerPatch{}
	assign.Assigned.Pool.Set("")
	assign.Assigned.Classes.Set([]string{})
	vars := types.IngesterRunnerPatch{Version: 7}
	vars.Variables.Set([]types.IngesterRunnerRequestVariable{
		{Name: "Domain", Value: "x"},
		{Name: "Flag", Value: false},
		{Name: "Count", Value: int64(0)},
		{Name: "Token"},
		{Name: "List", Value: []string{"a", "b"}},
		{Name: "Cleared", Metadata: map[string]string{}},
	})

	tests := []struct {
		name  string
		patch types.IngesterRunnerPatch
		want  string
	}{
		{"unbind sends null", unbind, `{"CredentialID":null}`},
		{"rebind", rebind, `{"CredentialID":"` + testCred + `"}`},
		{"clearing filters sends them empty", assign, `{"Assigned":{"Classes":[],"Pool":""}}`},
		{"variables", vars, `{"Variables":[{"Name":"Domain","Value":"x"},{"Name":"Flag","Value":false},` +
			`{"Name":"Count","Value":0},{"Name":"Token"},{"Name":"List","Value":["a","b"]},` +
			`{"Name":"Cleared","Metadata":{}}],"Version":7}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, c := newRecorder(t)
			r.on(http.MethodPatch, "/api/ingester-runners/"+testRunner, `{}`)
			if _, err := c.UpdateIngesterRunner(testRunner, tt.patch); err != nil {
				t.Fatal(err)
			}
			if got := r.only().body; got != tt.want {
				t.Fatalf("sent\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}

	// a patch that sets nothing is refused before it is sent
	r, c := newRecorder(t)
	if _, err := c.UpdateIngesterRunner(testRunner, types.IngesterRunnerPatch{}); !errors.Is(err, ErrEmptyPatch) {
		t.Fatalf("an empty patch: %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("an empty patch was sent: %v", r.calls)
	}
}

func TestIngesterRunnerCreateEncoding(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodPost, "/api/ingester-runners", `{}`)
	_, err := c.CreateIngesterRunner(types.IngesterRunnerCreate{
		Name: "okta", Kind: "Okta", CredentialID: testCred,
		// one key only: the encoder doesn't order a map's keys
		Variables: []types.IngesterRunnerRequestVariable{{Name: "Token", Metadata: map[string]string{
			types.IngesterVarSecretID: "s1"}}},
		Assigned: &types.IngesterRunnerAssignment{Classes: []string{"hosted"}, Pool: "east", UUIDs: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"Name":"okta","Kind":"Okta","CredentialID":"` + testCred + `","Variables":[{"Name":"Token",` +
		`"Metadata":{"secret_id":"s1"}}],"Assigned":{"Classes":["hosted"],"Pool":"east","UUIDs":[]}}`
	if got := r.only().body; got != want {
		t.Fatalf("sent\n  %s\nwant\n  %s", got, want)
	}
}
