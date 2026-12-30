/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/sdk"
)

// The benchmarks here are where the numbers in plugin-runtime-assessment.md come from.
// Run them with:
//
//	go test -run '^$' -bench . -benchtime 20x ./hosted/jsplugin/ ./hosted/jsplugin/quickjs/
//	go test -run 'TestMeasure' -v ./hosted/jsplugin/

var (
	freeOnce sync.Once
	freeHost *jsplugin.Host
	freeErr  error
)

// unenforced is a host whose engine does not enforce deadlines, the baseline that the cost
// of enforcement is measured against.
func unenforced(b testing.TB) *jsplugin.Host {
	freeOnce.Do(func() {
		freeHost, freeErr = jsplugin.NewHostWithoutDeadlines(context.Background(), jsplugin.HostOptions{})
	})
	if freeErr != nil {
		b.Fatal(freeErr)
	}
	return freeHost
}

// page builds an API response of n audit style records of roughly 740 bytes each.
func page(n int) []byte {
	type rec map[string]any
	recs := make([]rec, 0, n)
	for i := range n {
		recs = append(recs, rec{
			"id": fmt.Sprintf("evt-%06d", i), "created_at": fmt.Sprintf("2026-12-01T00:%02d:%02d.%03dZ", i/60%60, i%60, i%1000),
			"actor":   rec{"id": fmt.Sprintf("user-%d", i%37), "email": fmt.Sprintf("user%d@example.com", i%37), "type": "user", "ip": fmt.Sprintf("10.1.2.%d", i%255)},
			"action":  "file.downloaded",
			"entity":  rec{"type": "file", "id": fmt.Sprintf("F%d", i), "name": fmt.Sprintf("quarterly-report-%d.pdf", i), "size": 1000 + i},
			"context": rec{"ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36", "session": fmt.Sprintf("sess-%d", i*7919), "location": rec{"country": "US", "region": "ID", "city": "Coeur d'Alene"}},
			"details": rec{"reason": "user initiated", "tags": []string{"a", "b", "c"}, "n": i, "ok": true, "note": strings.Repeat("x", 200)},
		})
	}
	b, _ := json.Marshal(rec{"entries": recs, "next": "abc"})
	return b
}

// the work a plugin does with a page, in three depths
const (
	workParse = `const page = gw.util.parseJSON(body); n = page.entries.length;`
	workEmit  = `const page = gw.util.parseJSON(body); for (const r of page.entries) gw.emit("events", r, r.created_at); n = page.entries.length;`
	workHash  = `const page = gw.util.parseJSON(body); for (const r of page.entries) { const s = JSON.stringify(r); seen.add(gw.util.sha256Hex(s)); gw.emit("events", s, r.created_at); } n = page.entries.length;`
	workIDs   = `const page = gw.util.parseJSON(body); for (const r of page.entries) { seen.add(gw.util.sha256Hex(r.id + "|" + r.created_at)); gw.emit("events", r, r.created_at); } n = page.entries.length;`
)

func pagePlugin(t testing.TB, work string) *jsplugin.Plugin {
	return inlinePlugin(t, `
		let n = 0; const seen = new Set();
		gw.register({ async poll() {
			const res = await gw.http.request({ url: gw.config.Base_URL + "/page" });
			const body = res.body;
			seen.clear();
			`+work+`
			return 0;
		} });`, nil)
}

func benchPage(b *testing.B, host *jsplugin.Host, work string, records int) {
	body := page(records)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	h := jstest.NewPlugin(b, pagePlugin(b, work), map[string]any{"Base-URL": srv.URL}, jstest.Options{Host: host})
	h.MustPoll() // load the plugin and warm the connection
	h.RT.Reset()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		h.MustPoll()
		h.RT.Reset()
	}
	b.ReportMetric(float64(records)*float64(b.N)/b.Elapsed().Seconds(), "records/s")
}

// BenchmarkPage is one poll over a page of 1,000 records, about 740KB of JSON, at
// increasing depth of work, with deadline enforcement as it ships and without it.
func BenchmarkPage(b *testing.B) {
	for _, mode := range []struct {
		name string
		host func(testing.TB) *jsplugin.Host
	}{{"enforced", jstest.SharedHost}, {"unenforced", unenforced}} {
		for _, w := range []struct{ name, work string }{
			{"fetch+parse", workParse},
			{"fetch+parse+emit", workEmit},
			{"fetch+parse+emit+sha256-of-ids", workIDs},
			{"fetch+parse+emit+sha256-of-records", workHash},
		} {
			b.Run(mode.name+"/"+w.name, func(b *testing.B) { benchPage(b, mode.host(b), w.work, 1000) })
		}
	}
}

// BenchmarkHostCall is one poll that makes a single host call and does nothing else, for
// each kind of call, next to what the same thing costs done directly in Go.
func BenchmarkHostCall(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"ok":true}`) }))
	defer srv.Close()
	for _, tc := range []struct{ name, body string }{
		{"empty-poll", ``},
		{"state-get", `await gw.state.get("k");`},
		{"state-put", `await gw.state.put("k", "v");`},
		{"emit", `gw.emit("events", "x");`},
		{"http-get", `await gw.http.request({ url: gw.config.Base_URL });`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			h := jstest.NewPlugin(b, inlinePlugin(b, `gw.register({ async poll() { `+tc.body+` return 0; } });`, nil), map[string]any{"Base-URL": srv.URL})
			h.RT.SetState("k", "v")
			h.MustPoll()
			for b.Loop() {
				h.MustPoll()
			}
		})
	}
	b.Run("http-get-native-go", func(b *testing.B) {
		c := &http.Client{}
		for b.Loop() {
			resp, err := c.Get(srv.URL)
			if err != nil {
				b.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}

// BenchmarkEmitValues is what attaching enumerated values to an entry costs: a thousand
// entries a poll, with the time for one of them reported.  "fresh" hands gw.emit a new
// object for every entry and "reused" the same one, which is the difference between the
// set being built and looked up by its content and being recognised as it stands.
func BenchmarkEmitValues(b *testing.B) {
	const entries = 1000
	for _, tc := range []struct{ name, setup, values string }{
		{"none", ``, ``},
		{"one-fresh", ``, `, { _source: "users" }`},
		{"one-reused", `const v = { _source: "users" };`, `, v`},
		{"six-fresh", ``, `, { _vendor: "v", _product: "p", _source: "users", _recordType: "t", _endpoint: "/api/now/table/sys_user", _apiVersion: "v2" }`},
		{"six-reused", `const v = { _vendor: "v", _product: "p", _source: "users", _recordType: "t", _endpoint: "/api/now/table/sys_user", _apiVersion: "v2" };`, `, v`},
		{"typed-fresh", ``, `, { n: i, ip: gw.ev.ip("192.0.2.7"), at: new Date(1700000000000 + i) }`},
		{"60KB-fresh", `const big = "s".repeat(60000);`, `, { _source: "messages", _session: big }`},
		{"60KB-reused", `const v = { _source: "messages", _session: "s".repeat(60000) };`, `, v`},
		{"60KB-frozen", `const v = Object.freeze({ _source: "messages", _session: "s".repeat(60000) });`, `, v`},
		{"2KB-fresh", `const s = "s".repeat(2000);`, `, { _source: "messages", _session: s }`},
		{"2KB-reused", `const v = { _source: "messages", _session: "s".repeat(2000) };`, `, v`},
		{"six-frozen", `const v = Object.freeze({ _vendor: "v", _product: "p", _source: "users", _recordType: "t", _endpoint: "/api/now/table/sys_user", _apiVersion: "v2" });`, `, v`},
	} {
		b.Run(tc.name, func(b *testing.B) {
			h := jstest.NewPlugin(b, inlinePlugin(b, `gw.register({ async poll() { `+tc.setup+`
				for (let i = 0; i < `+strconv.Itoa(entries)+`; i++) gw.emit("events", "x", 1700000000000`+tc.values+`);
				return 0; } });`, nil), nil)
			h.RT.Discard = true
			h.MustPoll()
			if h.RT.Written() != entries {
				b.Fatalf("%d entries written", h.RT.Written())
			}
			for b.Loop() {
				h.MustPoll()
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/entries, "ns/entry")
		})
	}
}

// BenchmarkLoadPlugin is what replacing an instance costs: a new engine instance, the
// prelude and the plugin evaluated.
func BenchmarkLoadPlugin(b *testing.B) {
	p := pagePlugin(b, workHash)
	cfg, err := jsplugin.NewConfig(p.Manifest, map[string]any{"Base-URL": "https://api.example.com"})
	if err != nil {
		b.Fatal(err)
	}
	host := jstest.SharedHost(b)
	for b.Loop() {
		job, err := host.NewJob(context.Background(), p, cfg, "bench", jsplugin.InstanceOptions{})
		if err != nil {
			b.Fatal(err)
		}
		job.Close()
	}
}

func rss() int64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseInt(f[1], 10, 64)
	return pages * int64(os.Getpagesize())
}

// TestMeasureIdleInstanceMemory reports what one loaded, idle plugin instance costs the
// process, by loading a few hundred and dividing.
func TestMeasureIdleInstanceMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("measurement")
	}
	const n = 200
	p := pagePlugin(t, workEmit)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"entries":[]}`) }))
	defer srv.Close()
	host := jstest.SharedHost(t)
	warm := jstest.NewPlugin(t, p, map[string]any{"Base-URL": srv.URL})
	warm.MustPoll()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rssBefore := rss()
	hs := make([]*jstest.Harness, 0, n)
	var linear uint64
	for range n {
		h := jstest.NewPlugin(t, p, map[string]any{"Base-URL": srv.URL}, jstest.Options{Host: host})
		h.MustPoll()
		linear += uint64(h.Job.Stats().MemoryBytes)
		hs = append(hs, h)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	rssAfter := rss()
	t.Logf("%d idle instances: linear memory %d KiB each, Go heap in use +%d KiB each, Go sys +%d KiB each, RSS +%d KiB each",
		n, linear/n/1024, (after.HeapInuse-before.HeapInuse)/n/1024, (after.Sys-before.Sys)/n/1024, (rssAfter-rssBefore)/n/1024)
	runtime.KeepAlive(hs)
}

// TestMeasureArtifactSizes prints the size of the prelude and of every plugin in the tree.
func TestMeasureArtifactSizes(t *testing.T) {
	gz := func(b []byte) int {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(b)
		zw.Close()
		return buf.Len()
	}
	t.Logf("%-22s %8s %8s %8s %8s", "artifact", "js", "js.gz", "manifest", "both.gz")
	t.Logf("%-22s %8d %8d", "prelude (in runner)", len(sdk.Prelude), gz([]byte(sdk.Prelude)))
	dirs, _ := filepath.Glob("plugins/*/" + jstest.ManifestFile)
	for _, mf := range dirs {
		dir := filepath.Dir(mf)
		src, err1 := os.ReadFile(filepath.Join(dir, jstest.SourceFile))
		man, err2 := os.ReadFile(mf)
		if err1 != nil || err2 != nil {
			continue
		}
		t.Logf("%-22s %8d %8d %8d %8d", filepath.Base(dir), len(src), gz(src), len(man), gz(append(append([]byte{}, src...), man...)))
	}
}
