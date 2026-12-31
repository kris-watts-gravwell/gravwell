/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/gravwell/gravwell/v4/gwcli/clilog"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
)

const (
	credA   = "8d2f6b31-4c7a-4e19-b0d5-2a9c7e1f3b64"
	credB   = "11111111-2222-4333-8444-555555555555"
	ingA    = "5f1d9e4c-2b1a-4c1e-9d3e-7a2b8c9d0e1f"
	ingB    = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	runnerA = "0c0f1d2e-6a51-4b0e-9a4f-6f2b1c1f7a10"
	fakePEM = "-----BEGIN PRIVATE KEY-----\nMIIPfake\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"
	// esc is text an ingester could send to take over a terminal: it clears the screen and retitles the window.
	esc = "\x1b[2J\x1b]0;owned\x07"
)

// request is one call the fake API saw.
type request struct {
	method string
	path   string
	body   string
}

func (r request) String() string { return strings.TrimSpace(r.method + " " + r.path + " " + r.body) }

// fakeAPI answers each route with the JSON registered for it and records every call.
// A route that isn't registered answers 404, as the API does for an unknown item.
type fakeAPI struct {
	t        *testing.T
	answers  map[string]string
	failures map[string]int
	refusals map[string]string // the body of a failure, where a test cares what it says
	seen     []request
	// queries is the query string of the latest call to each route
	queries map[string]string
}

// on registers the answer to one route, given as "METHOD /path".
func (f *fakeAPI) on(route, answer string) { f.answers[route] = answer }

// fail makes one route answer with an error status.
func (f *fakeAPI) fail(route string, status int) { f.failures[route] = status }

// refuse makes one route answer with an error status and the given body.
func (f *fakeAPI) refuse(route string, status int, body string) {
	f.failures[route], f.refusals[route] = status, body
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req := request{method: r.Method, path: r.URL.EscapedPath(), body: string(body)}
	f.seen = append(f.seen, req)
	route := req.method + " " + req.path
	f.queries[route] = r.URL.RawQuery
	if status, ok := f.failures[route]; ok {
		w.WriteHeader(status)
		if body, ok := f.refusals[route]; ok {
			io.WriteString(w, body)
			return
		}
		io.WriteString(w, `{"Error":"the server said no"}`)
		return
	}
	answer, ok := f.answers[route]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"Error":"Not Found"}`)
		return
	}
	io.WriteString(w, answer)
}

// calls returns the calls made to routes with the given method, as "METHOD /path body".
func (f *fakeAPI) calls(method string) []string {
	var out []string
	for _, r := range f.seen {
		if r.method == method {
			out = append(out, r.String())
		}
	}
	return out
}

// writes returns every call that would have changed something on the server.
// Listings are POSTs, and they change nothing.
func (f *fakeAPI) writes() []string {
	var out []string
	for _, r := range f.seen {
		if r.method == http.MethodGet || strings.HasPrefix(r.path, "/api/list/") {
			continue
		}
		out = append(out, r.String())
	}
	return out
}

func list(items ...string) string {
	return `{"Type":"x","TotalCount":` + jsonOf(len(items)) + `,"Results":[` + strings.Join(items, ",") + `]}`
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func credentialJSON(id, name, revokedAt string) string {
	return `{"ID":"` + id + `","Name":` + jsonOf(name) + `,"Fingerprint":"3b7e19c4","CreatedAt":"2026-11-10T15:58:20Z",` +
		`"IssuedAt":"2026-11-10T15:58:20Z","RevokedAt":` + revokedAt + `}`
}

func withValue(cred string) string {
	return strings.TrimSuffix(cred, "}") + `,"Value":` + jsonOf(fakePEM) + `}`
}

// newFake starts a fake API, points gwcli's client at it, and seeds two credentials.
func newFake(t *testing.T) *fakeAPI {
	t.Helper()
	// the scaffolds log through clilog, which is nil until it is initialized
	if err := clilog.Init(filepath.Join(t.TempDir(), "dev.log"), "DEBUG"); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAPI{t: t, answers: map[string]string{}, failures: map[string]int{}, refusals: map[string]string{}, queries: map[string]string{}}
	srv := http.Server{Handler: f}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	c, err := client.NewOpts(client.Opts{Server: l.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	// the client checks that it believes itself logged in before it sends anything
	if err := c.ImportLoginToken("test-token"); err != nil {
		t.Fatal(err)
	}
	connection.Client = c
	t.Cleanup(func() { connection.Client = nil })

	a, b := credentialJSON(credA, "edge-hosts", `null`), credentialJSON(credB, "branch", `"2026-12-01T00:00:00Z"`)
	f.on("POST /api/list/ingester-credentials", list(a, b))
	f.on("GET /api/ingester-credentials/"+credA, a)
	f.on("GET /api/ingester-credentials/"+credB, b)
	return f
}

// run invokes an action as a script would, with no terminal, and returns what it printed.
func run(pair action.Pair, args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	cmd := pair.Action
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

// mustRun is run for a call that has to succeed.
func mustRun(t *testing.T, pair action.Pair, args ...string) string {
	t.Helper()
	stdout, stderr, err := run(pair, args...)
	if err != nil {
		t.Fatalf("%v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout, stderr)
	}
	return stdout
}

// mustFail is run for a call that has to be refused. It returns everything the call printed, and its error.
func mustFail(t *testing.T, pair action.Pair, args ...string) string {
	t.Helper()
	stdout, stderr, err := run(pair, args...)
	if err == nil {
		t.Fatalf("%v succeeded, and should not have\nstdout: %s\nstderr: %s", args, stdout, stderr)
	}
	return stdout + stderr + err.Error()
}
