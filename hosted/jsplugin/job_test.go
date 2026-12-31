/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

// TestPollEndToEnd is the whole path once: configuration in, HTTP out, entries, state and
// a continuation back.
func TestPollEndToEnd(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if got := r.Header.Get("User-Agent"); !strings.HasPrefix(got, "gravwell-hosted-plugin/1.2.3") {
			t.Errorf("user agent %q", got)
		}
		after := r.URL.Query().Get("after")
		if r.URL.Query().Get("limit") != "3" {
			t.Errorf("limit %q", r.URL.Query().Get("limit"))
		}
		var start int
		fmt.Sscanf(after, "%d", &start)
		type rec struct {
			ID int    `json:"id"`
			At string `json:"at"`
		}
		var out struct {
			Records []rec  `json:"records"`
			Next    string `json:"next,omitempty"`
		}
		for i := start; i < start+3 && i < 7; i++ {
			out.Records = append(out.Records, rec{ID: i, At: fmt.Sprintf("2026-03-04T05:06:%02d.123456789Z", i)})
		}
		if start+3 < 7 {
			out.Next = fmt.Sprint(start + 3)
		}
		json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()

	h := run(t, `
		gw.register({
			async poll() {
				const after = (await gw.state.get("cursor")) ?? "0";
				const page = await gw.http.json({
					url: gw.config.Base_URL + "/records",
					query: { after, limit: gw.config.Page_Size },
					headers: { Authorization: "Bearer " + gw.config.Api_Key },
				});
				for (const rec of page.records) gw.emit("events", rec, rec.at);
				await gw.state.put("cursor", page.next ?? "7");
				return page.next ? 0 : 90000;
			},
		});`,
		map[string]any{"Base-URL": srv.URL, "Api-Key": "s3cret"})

	polls, delay := h.Drain(10)
	if polls != 3 || delay != 90*time.Second {
		t.Fatalf("took %d polls and asked for %v", polls, delay)
	}
	if hits.Load() != 3 {
		t.Fatalf("server saw %d requests", hits.Load())
	}
	ents := h.RT.Entries()
	if len(ents) != 7 {
		t.Fatalf("got %d entries", len(ents))
	}
	for i, e := range ents {
		if e.Tag != "test-events" {
			t.Errorf("entry %d tag %q", i, e.Tag)
		}
		want := fmt.Sprintf(`{"id":%d,"at":"2026-03-04T05:06:%02d.123456789Z"}`, i, i)
		if e.Data != want {
			t.Errorf("entry %d data %s", i, e.Data)
		}
		// an RFC 3339 timestamp keeps its nanoseconds, which a JavaScript Date cannot
		if e.TS.UTC().Format(time.RFC3339Nano) != fmt.Sprintf("2026-03-04T05:06:%02d.123456789Z", i) {
			t.Errorf("entry %d ts %v", i, e.TS.UTC())
		}
	}
	if got := h.RT.State()["cursor"]; got != "7" {
		t.Fatalf("cursor is %q", got)
	}
	if st := h.Job.Stats(); st.Polls != 3 || st.Failures != 0 || st.Reloads != 0 || st.MemoryBytes == 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestContinuations(t *testing.T) {
	h := run(t, `
		let n = 0;
		const results = [1500, { delayMs: 2500 }, 0, { delayMs: 0 }, undefined, null, {}, { stop: true }, 1e15];
		gw.register({ poll() { return results[n++]; } });`, nil)
	for i, want := range []time.Duration{1500 * time.Millisecond, 2500 * time.Millisecond, 0, 0, time.Minute, time.Minute, time.Minute, -1, 24 * time.Hour} {
		if got := h.MustPoll(); got != want {
			t.Errorf("poll %d asked for %v, want %v", i, got, want)
		}
	}
	// the default interval comes from the manifest when it names one
	p := inlinePlugin(t, `gw.register({ poll() {} });`, func(m map[string]any) { m["defaultIntervalSeconds"] = 300 })
	if got := jstest.NewPlugin(t, p, nil).MustPoll(); got != 5*time.Minute {
		t.Errorf("default interval %v", got)
	}
	for _, bad := range []string{`-5`, `"soon"`, `{ delayMs: -1 }`, `{ delayMs: "x" }`, `NaN`, `true`} {
		h := run(t, `gw.register({ poll() { return `+bad+`; } });`, nil)
		_, err := h.Poll()
		if _, ok := errors.AsType[*jsplugin.PluginError](err); !ok {
			t.Errorf("returning %s was accepted: %v", bad, err)
		}
	}
}

func TestPluginErrorLeavesPluginIntact(t *testing.T) {
	h := run(t, `
		let calls = 0;
		function deeper() { throw new RangeError("call " + calls + " went wrong"); }
		gw.register({
			async poll() {
				calls++;
				if (calls === 1) deeper();
				if (calls === 2) await Promise.reject(new Error("rejected"));
				if (calls === 3) throw "a bare string";
				gw.emit("events", "calls=" + calls);
			},
		});`, nil)
	_, err := h.Poll()
	var pe *jsplugin.PluginError
	if !errors.As(err, &pe) || pe.Message != "RangeError: call 1 went wrong" {
		t.Fatalf("first poll: %v", err)
	}
	if !strings.Contains(pe.Stack, "deeper (TestPlugin.js:3:") || !strings.Contains(pe.Stack, "poll (TestPlugin.js:7:") {
		t.Fatalf("stack does not point into the plugin: %q", pe.Stack)
	}
	// the stack is logged, the adapter only logs the message
	if logs := h.RT.LogsAt("error"); len(logs) != 1 || !strings.Contains(logs[0].Fields["stack"], "deeper") {
		t.Fatalf("stack was not logged: %+v", logs)
	}
	if _, err = h.Poll(); !errors.As(err, &pe) || pe.Message != "Error: rejected" {
		t.Fatalf("second poll: %v", err)
	}
	if _, err = h.Poll(); !errors.As(err, &pe) || pe.Message != "a bare string" {
		t.Fatalf("third poll: %v", err)
	}
	// a plugin that throws is not reloaded: its own variables are still there
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Data != "calls=4" {
		t.Fatalf("entries %+v", ents)
	}
	if st := h.Job.Stats(); st.Reloads != 0 || st.Failures != 3 || st.Polls != 4 {
		t.Fatalf("stats %+v", st)
	}
}

func TestConfigAndIdentity(t *testing.T) {
	h := jstest.NewPlugin(t, inlinePlugin(t, `
		gw.register({
			poll() {
				const seen = {
					config: gw.config,
					plugin: gw.plugin,
					frozen: [Object.isFrozen(gw), Object.isFrozen(gw.config), Object.isFrozen(gw.config.Datasets), Object.isFrozen(gw.plugin.tags)],
				};
				try { gw.config.Api_Key = "x"; seen.wrote = true; } catch (e) { seen.wrote = String(e); }
				try { gw.emit = null; seen.replaced = true; } catch (e) { seen.replaced = String(e); }
				try { globalThis.gw = {}; seen.swapped = true; } catch (e) { seen.swapped = String(e); }
				gw.emit("events", seen);
			},
		});`, nil),
		map[string]any{
			"Base-URL": "https://api.example.com/v1", "Api-Key": "k", "Datasets": []string{"a", "c"},
			"Verbose": true, "Tag-Prefix": "acme", "Ingester-UUID": "11111111-2222-3333-4444-555555555555",
		}, jstest.Options{Name: "prod"})
	h.MustPoll()
	var seen struct {
		Config   map[string]any
		Plugin   map[string]any
		Frozen   []bool
		Wrote    any
		Replaced any
		Swapped  any
	}
	if err := json.Unmarshal([]byte(h.RT.Entries()[0].Data), &seen); err != nil {
		t.Fatal(err)
	}
	wantCfg := `{"Api_Key":"k","Base_URL":"https://api.example.com/v1","Datasets":["a","c"],"Page_Size":3,"Verbose":true}`
	if got, _ := json.Marshal(seen.Config); string(got) != wantCfg {
		t.Errorf("config %s", got)
	}
	wantPlugin := `{"id":"test.ingesters.gravwell.io","instance":"prod","kind":"TestPlugin","tags":{"audit":"acme-audit","events":"acme-events"},"version":"1.2.3"}`
	if got, _ := json.Marshal(seen.Plugin); string(got) != wantPlugin {
		t.Errorf("plugin %s", got)
	}
	for i, f := range seen.Frozen {
		if !f {
			t.Errorf("object %d is not frozen", i)
		}
	}
	for name, v := range map[string]any{"config write": seen.Wrote, "gw.emit replace": seen.Replaced, "gw swap": seen.Swapped} {
		if s, _ := v.(string); !strings.Contains(s, "TypeError") {
			t.Errorf("%s was not refused: %v", name, v)
		}
	}
	if h.RT.Entries()[0].Tag != "acme-events" {
		t.Errorf("tag %q", h.RT.Entries()[0].Tag)
	}
}

func TestEmitForms(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				gw.emit("events", "plain text", 1700000000123);
				gw.emit("events", new Uint8Array([0, 255, 10, 13]), new Date(1700000001000));
				gw.emit("audit", { nested: { ok: true } }, "2026-01-02T03:04:05.000000001+02:00");
				gw.emit("events", "no timestamp");
				gw.emit("events", "unreadable timestamp", "last tuesday");
				gw.emit("events", "ünïcödé \u{1F600}", 0);
				await gw.flush();
				for (const bad of [[1, "x"], ["events", 5], ["events", null], ["events", "x", {}], ["events", "x", true]]) {
					try { gw.emit(...bad); throw new Error("accepted " + JSON.stringify(bad)); }
					catch (e) { if (!(e instanceof TypeError) && !(e instanceof RangeError)) throw e; }
				}
			},
		});`, nil)
	before := time.Now().Add(-time.Second)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 6 {
		t.Fatalf("got %d entries", len(ents))
	}
	if ents[0].Data != "plain text" || !ents[0].TS.Equal(time.UnixMilli(1700000000123)) {
		t.Errorf("entry 0: %+v", ents[0])
	}
	if ents[1].Data != "\x00\xff\n\r" || !ents[1].TS.Equal(time.Unix(1700000001, 0)) {
		t.Errorf("entry 1: %q %v", ents[1].Data, ents[1].TS)
	}
	want, _ := time.Parse(time.RFC3339Nano, "2026-01-02T03:04:05.000000001+02:00")
	if ents[2].Tag != "test-audit" || ents[2].Data != `{"nested":{"ok":true}}` || !ents[2].TS.Equal(want) {
		t.Errorf("entry 2: %+v", ents[2])
	}
	for _, i := range []int{3, 4, 5} {
		if ents[i].TS.Before(before) || ents[i].TS.After(time.Now().Add(time.Second)) {
			t.Errorf("entry %d should carry the time of ingest, has %v", i, ents[i].TS)
		}
	}
	if ents[5].Data != "ünïcödé \U0001F600" {
		t.Errorf("entry 5: %q", ents[5].Data)
	}
	// the one unreadable timestamp is reported, once
	warns := h.RT.LogsAt("warn")
	if len(warns) != 1 || warns[0].Fields["entries"] != "1" {
		t.Errorf("warnings: %+v", warns)
	}
	if tags := h.RT.Tags(); len(tags) != 2 || tags[0] != "test-audit" || tags[1] != "test-events" {
		t.Errorf("negotiated tags %v", tags)
	}
}

func TestEmitToUndeclaredStreamIsRefused(t *testing.T) {
	h := run(t, `
		gw.register({ async poll() { gw.emit("events", "ok"); gw.emit("gravwell", "sneaky"); await gw.state.put("k", "v"); } });`, nil)
	_, err := h.Poll()
	if err == nil || !strings.Contains(err.Error(), `stream "gravwell"`) {
		t.Fatalf("expected a refusal, got %v", err)
	}
	if tags := h.RT.Tags(); len(tags) != 1 || tags[0] != "test-events" {
		t.Fatalf("a tag outside the manifest was negotiated: %v", tags)
	}
	if _, ok := h.RT.State()["k"]; ok {
		t.Fatal("a state write queued after the refused emit was carried out")
	}
}

// TestWriteFailureStopsTheCheckpoint is the ordering guarantee: when an entry cannot be
// written, nothing the plugin queued after it happens, so a cursor cannot move past data
// that never reached the indexer.
func TestWriteFailureStopsTheCheckpoint(t *testing.T) {
	h := run(t, `
		let polls = 0;
		gw.register({
			async poll() {
				polls++;
				for (let i = 0; i < 5; i++) gw.emit("events", "p" + polls + " e" + i);
				await gw.state.put("cursor", "after poll " + polls);
				gw.emit("events", "tail " + polls);
			},
		});`, nil)
	h.RT.FailWrites = 1
	_, err := h.Poll()
	if !errors.Is(err, jsplugin.ErrWrite) {
		t.Fatalf("expected ErrWrite, got %v", err)
	}
	if len(h.RT.Entries()) != 0 || len(h.RT.State()) != 0 {
		t.Fatalf("something got through after the failed write: %v %v", h.RT.Entries(), h.RT.State())
	}
	// the instance was parked mid await and is replaced, so the plugin starts over
	h.MustPoll()
	if got := h.RT.State()["cursor"]; got != "after poll 1" {
		t.Fatalf("cursor %q, the plugin was not reloaded", got)
	}
	if n := len(h.RT.Entries()); n != 6 {
		t.Fatalf("%d entries after the retry", n)
	}
	if st := h.Job.Stats(); st.Reloads != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestStateOperations(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const out = {};
				out.missing = await gw.state.get("nope");
				out.seeded = await gw.state.get("seeded");
				await gw.state.put("empty", "");
				out.empty = await gw.state.get("empty");
				await gw.state.putJSON("obj", { a: [1, 2], s: "ü" });
				out.obj = await gw.state.getJSON("obj");
				out.noJSON = await gw.state.getJSON("nope");
				const [a, b] = await Promise.all([gw.state.get("seeded"), gw.state.get("empty")]);
				out.together = [a, b];
				for (const [k, v] of [["", "x"], ["k".repeat(300), "x"], ["big", "x".repeat(1100000)]]) {
					try { await gw.state.put(k, v); out["bad" + k.length] = "accepted"; }
					catch (e) { out["bad" + k.length] = e.code; }
				}
				try { await gw.state.put("k", 5); } catch (e) { out.type = e.name; }
				gw.emit("events", out);
			},
		});`, nil)
	h.RT.SetState("seeded", "from before")
	h.MustPoll()
	want := `{"missing":null,"seeded":"from before","empty":"","obj":{"a":[1,2],"s":"ü"},"noJSON":null,"together":["from before",""],"bad0":"EINVAL","bad300":"EINVAL","bad3":"ETOOBIG","type":"TypeError"}`
	if got := h.RT.Entries()[0].Data; got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	// a store that fails is the plugin's to handle
	h.RT.PutErr = errors.New("disk full")
	h2 := run(t, `gw.register({ async poll() { try { await gw.state.put("k", "v"); } catch (e) { gw.emit("events", e.code + " " + e.message); } } });`, nil)
	h2.RT.PutErr = errors.New("disk full")
	h2.MustPoll()
	if got := h2.RT.Entries()[0].Data; got != "EIO state write failed: disk full" {
		t.Fatal(got)
	}
}

func TestLogsAndStatus(t *testing.T) {
	h := run(t, `
		gw.log.info("loading", { phase: "load" });
		gw.register({
			async poll() {
				gw.log.debug("d");
				gw.log.warn("w", { count: 3, "bad key=]": "v", obj: { a: 1 }, err: new Error("inner") });
				gw.log.error("line one\nline two");
				console.log("hello", { a: 1 }, 42);
				console.error(new TypeError("typed"));
				gw.status.setWarn("slow");
				gw.status.setError("credential rejected");
				await gw.flush();
			},
		});`, nil)
	h.MustPoll()
	logs := h.RT.Logs()
	if len(logs) != 6 {
		t.Fatalf("got %d log lines: %+v", len(logs), logs)
	}
	if logs[0].Level != "info" || logs[0].Msg != "loading" || logs[0].Fields["phase"] != "load" {
		t.Errorf("load time log: %+v", logs[0])
	}
	if logs[1].Level != "debug" || logs[1].Msg != "d" {
		t.Errorf("debug: %+v", logs[1])
	}
	w := logs[2]
	if w.Level != "warn" || w.Fields["count"] != "3" || w.Fields["bad_key__"] != "v" || w.Fields["obj"] != `{"a":1}` || w.Fields["err"] != "Error: inner" {
		t.Errorf("warn: %+v", w)
	}
	if logs[3].Level != "error" || logs[3].Msg != "line one line two" {
		t.Errorf("a line break got into a log message: %+v", logs[3])
	}
	if logs[4].Level != "info" || logs[4].Msg != `hello {"a":1} 42` {
		t.Errorf("console.log: %+v", logs[4])
	}
	if logs[5].Level != "error" || logs[5].Msg != "TypeError: typed" {
		t.Errorf("console.error: %+v", logs[5])
	}
	warn, err := h.RT.Status()
	if warn != "slow" || err == nil || err.Error() != "credential rejected" {
		t.Fatalf("status: %q %v", warn, err)
	}
	h2 := run(t, `gw.register({ poll() { gw.status.clearError(); gw.status.clearWarn(); } });`, nil)
	h2.RT.SetWarn("x")
	h2.RT.SetError(errors.New("x"))
	h2.MustPoll()
	if warn, err = h2.RT.Status(); warn != `` || err != nil {
		t.Fatalf("status was not cleared: %q %v", warn, err)
	}
}

func TestLogFlood(t *testing.T) {
	h := run(t, `gw.register({ async poll() { for (let i = 0; i < 2500; i++) gw.log.info("line " + i); } });`, nil)
	h.MustPoll()
	if n := len(h.RT.LogsAt("info")); n != 1000 {
		t.Fatalf("%d info lines got through", n)
	}
	warns := h.RT.LogsAt("warn")
	if len(warns) != 1 || warns[0].Fields["dropped"] != "1500" {
		t.Fatalf("the drop was not reported: %+v", warns)
	}
}

func TestSleep(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const t0 = Date.now();
				const cut = await gw.sleep(60);
				const [a, b] = await Promise.all([gw.sleep(30), gw.sleep(30)]);
				gw.emit("events", JSON.stringify({ cut, a, b, took: Date.now() - t0 }));
			},
		});`, nil)
	start := time.Now()
	h.MustPoll()
	var got struct {
		Cut, A, B bool
		Took      int
	}
	json.Unmarshal([]byte(h.RT.Entries()[0].Data), &got)
	if got.Cut || got.A || got.B || got.Took < 85 || time.Since(start) > 2*time.Second {
		t.Fatalf("sleep: %+v after %v", got, time.Since(start))
	}
}

// TestShutdownInterruptsSleep covers cancellation: a plugin waiting on the host is told
// the wait was cut short, and the poll ends promptly.
func TestShutdownInterruptsSleep(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const cut = await gw.sleep(600000);
				await gw.state.put("cut", String(cut));
			},
		});`, nil)
	go func() {
		time.Sleep(100 * time.Millisecond)
		h.RT.Cancel()
	}()
	start := time.Now()
	_, err := h.Poll()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected the poll to end with the context, got %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("shutdown took %v", took)
	}
}

func TestRateLimiterHelper(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const rl = gw.util.rateLimiter(6000); // one every 10ms
				const t0 = Date.now();
				for (let i = 0; i < 6; i++) await rl.wait();
				gw.emit("events", String(Date.now() - t0));
			},
		});`, nil)
	h.MustPoll()
	var took int
	fmt.Sscanf(h.RT.Entries()[0].Data, "%d", &took)
	if took < 40 || took > 1000 {
		t.Fatalf("six waits at 10ms spacing took %dms", took)
	}
}

func TestReleaseReloadsThePlugin(t *testing.T) {
	h := run(t, `
		let n = 0;
		gw.register({ async poll() { n++; gw.emit("events", "n=" + n); } });`, nil)
	h.MustPoll()
	h.MustPoll()
	// running under a hosted runner ends with the engine instance being let go
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rt := jstest.NewRuntime(ctx)
	if err := h.Job.Ingester(nil).Run(ctx, rt); err != nil {
		t.Fatal(err)
	}
	if st := h.Job.Stats(); st.MemoryBytes != 0 {
		t.Fatalf("the engine instance was kept after Run returned: %+v", st)
	}
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 3 || ents[2].Data != "n=1" {
		t.Fatalf("entries %+v", ents)
	}
	h.Job.Close()
	if _, err := h.Poll(); !errors.Is(err, jsplugin.ErrJobClosed) {
		t.Fatalf("a closed job polled: %v", err)
	}
}

// TestRunsUnderNativeRunner runs a plugin the way the hosted runner does: built through
// the builder, wrapped in a NativeRunner, started and stopped.
func TestRunsUnderNativeRunner(t *testing.T) {
	p := inlinePlugin(t, `
		let n = 0;
		gw.register({ async poll() { gw.emit("events", "tick " + (++n)); await gw.state.put("n", String(n)); return 5; } });`, nil)
	cfg, err := jsplugin.NewConfig(p.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := jstest.SharedHost(t).NewBuilder(p, cfg, "one", jsplugin.InstanceOptions{})
	if b.Kind() != "TestPlugin" || b.ID() != "test.ingesters.gravwell.io" || b.Version() != "1.2.3" || b.UUID().String() != testUUID {
		t.Fatalf("builder identity: %s %s %s %s", b.Kind(), b.ID(), b.Version(), b.UUID())
	}
	var syncs atomic.Int32
	ig, err := b.Build(nil, func() error { syncs.Add(1); return nil })
	if err != nil {
		t.Fatal(err)
	}
	rt := jstest.NewRuntime(context.Background())
	runner, err := hosted.NewNativeRunner(b.ID(), "one", b.Version(), b.UUID(), b.Config(), ig, rt)
	if err != nil {
		t.Fatal(err)
	}
	if err = runner.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(rt.Entries()) < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err = runner.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if n := len(rt.Entries()); n < 5 {
		t.Fatalf("only %d entries", n)
	}
	if syncs.Load() < 4 {
		t.Fatalf("state was synced %d times", syncs.Load())
	}
	// the child state the runner reports carries the config with its secret left out
	st := runner.ChildState()
	if strings.Contains(string(st.Configuration), "Api") || !strings.Contains(string(st.Configuration), "Page-Size") {
		t.Fatalf("reported configuration: %s", st.Configuration)
	}
}
