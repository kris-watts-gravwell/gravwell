/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testManifest = `{
  "schema": 1,
  "kind": "CliTest",
  "id": "clitest.ingesters.gravwell.io",
  "version": "0.1.0",
  "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "licenseSHA256": "",
  "iconSHA256": "",
  "streams": ["events"],
  "defaultTagPrefix": "cli",
  "defaultUUID": "0d9f5a4e-3c1b-4f77-8a55-2f3d6b7c8e90",
  "config": [
    {"name": "Base-URL", "type": "string", "required": true},
    {"name": "Token", "type": "secret", "required": true}
  ],
  "http": {"allowedHosts": ["{host:Base-URL}"]}
}
`

const testSource = `
gw.register({
  async poll() {
    const n = Number((await gw.state.get("n")) ?? 0);
    const page = await gw.http.json({ url: gw.config.Base_URL + "/items", query: { after: n }, headers: { "X-Token": gw.config.Token } });
    for (const item of page.items) gw.emit("events", item, item.at);
    gw.emit("events", "not json", null, { _source: "items", seen: page.items.length, from: gw.ev.ip("192.0.2.7") });
    gw.log.info("page done", { count: page.items.length });
    await gw.state.put("n", String(n + page.items.length));
    return 30000;
  },
});
`

const testIcon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/></svg>`

func writePlugin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		manifestFile: testManifest, sourceFile: testSource, licenseFile: "Test License\n\nDo as you like.\n", iconFile: testIcon,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestPinCheckRun(t *testing.T) {
	dir := writePlugin(t)
	var out, errOut bytes.Buffer

	// before it is pinned the plugin does not load
	if err := run([]string{"check", dir}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "must be 64 lower case hex digits") {
		t.Fatalf("an unpinned plugin was accepted: %v", err)
	}
	if err := run([]string{"pin", dir}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	mf, _ := os.ReadFile(filepath.Join(dir, manifestFile))
	if strings.Contains(string(mf), strings.Repeat("0", 64)) || !strings.Contains(string(mf), `"kind": "CliTest",`+"\n") {
		t.Fatalf("pin did not update the manifest in place:\n%s", mf)
	}
	// pinning again changes nothing
	before, _ := os.ReadFile(filepath.Join(dir, manifestFile))
	if err := run([]string{"pin", dir}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, manifestFile)); !bytes.Equal(before, after) {
		t.Fatal("pin is not idempotent")
	}

	out.Reset()
	if err := run([]string{"check", dir}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"kind        CliTest", "streams     events", "{host:Base-URL}", "Token", "secret", "required", "\nok\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("check output lacks %q:\n%s", want, out.String())
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "tok" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"items":[{"id":1,"at":"2026-01-02T03:04:05Z"},{"id":2,"at":"2026-01-02T03:04:06Z"}]}`)
	}))
	defer srv.Close()
	cfgPath := filepath.Join(dir, "values.json")
	cb, _ := json.Marshal(map[string]any{"Base-URL": srv.URL, "Token": "tok"})
	os.WriteFile(cfgPath, cb, 0o600)
	statePath := filepath.Join(dir, "state.json")

	// without leave to use http and a loopback address the run is refused by policy
	out.Reset()
	err := run([]string{"run", dir, "-config", cfgPath}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "only https") {
		t.Fatalf("a run against plain http was not refused: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if err = run([]string{"run", dir, "-config", cfgPath, "-state", statePath, "-polls", "2", "-allow-http", "-allow-private"}, &out, &errOut); err != nil {
		t.Fatalf("run: %v\n%s", err, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 entries, got:\n%s", out.String())
	}
	if lines[0] != `{"tag":"cli-events","ts":"2026-01-02T03:04:05Z","json":{"id":1,"at":"2026-01-02T03:04:05Z"}}` {
		t.Errorf("first entry: %s", lines[0])
	}
	// an entry's enumerated values are shown with it, and left out when it has none
	if !strings.Contains(lines[2], `"data":"not json","values":{"_source":"items","from":"192.0.2.7","seen":"2"}}`) {
		t.Errorf("text entry: %s", lines[2])
	}
	if !strings.Contains(errOut.String(), `info  page done count="2"`) || !strings.Contains(errOut.String(), "poll 2: 6 entries so far, next after(30s)") {
		t.Errorf("stderr:\n%s", errOut.String())
	}
	sb, err := os.ReadFile(statePath)
	if err != nil || !strings.Contains(string(sb), `"n": "4"`) {
		t.Fatalf("state file: %s %v", sb, err)
	}
	// and a second run picks the state up
	out.Reset()
	if err = run([]string{"run", dir, "-config", cfgPath, "-state", statePath, "-allow-http", "-allow-private"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if sb, _ = os.ReadFile(statePath); !strings.Contains(string(sb), `"n": "6"`) {
		t.Fatalf("state after the second run: %s", sb)
	}

	// a script edited after pinning is refused until it is pinned again
	os.WriteFile(filepath.Join(dir, sourceFile), []byte(testSource+"// edited\n"), 0o644)
	if err = run([]string{"check", dir}, &out, &errOut); err == nil {
		t.Fatal("an edited script still loads")
	}
	// a script that does not parse is caught by check
	os.WriteFile(filepath.Join(dir, sourceFile), []byte("gw.register({ poll() { ) });"), 0o644)
	if err = run([]string{"pin", dir}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if err = run([]string{"check", dir}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "SyntaxError") {
		t.Fatalf("check did not catch a syntax error: %v", err)
	}
}

func TestUsageAndTypes(t *testing.T) {
	var out, errOut bytes.Buffer
	for _, args := range [][]string{nil, {"nope"}, {"pin"}, {"check"}, {"run"}, {"check", t.TempDir()}} {
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
	out.Reset()
	if err := run([]string{"types"}, &out, &errOut); err != nil || !strings.Contains(out.String(), "declare namespace gw") {
		t.Fatalf("types: %v", err)
	}
	// a config file with a value the manifest refuses is reported, not run
	dir := writePlugin(t)
	run([]string{"pin", dir}, &out, &errOut)
	cfgPath := filepath.Join(dir, "values.json")
	os.WriteFile(cfgPath, []byte(`{"Base-URL": "https://api.example.com"}`), 0o600)
	if err := run([]string{"run", dir, "-config", cfgPath}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "Token is required") {
		t.Fatalf("a missing required value was not reported: %v", err)
	}
}
