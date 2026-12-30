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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

// The tests in this file each pin down something a review of the first version found.

// A record with a date that did not parse is still a record: it is ingested with the time
// of ingest and the host says so, whichever way the plugin handed the bad date over.
func TestUnreadableTimestampsDoNotFailThePoll(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				gw.emit("events", "nan", Date.parse("not a date"));
				gw.emit("events", "invalid date", new Date("not a date"));
				gw.emit("events", "negative", -5);
				gw.emit("events", "infinite", Infinity);
				gw.emit("events", "text", "yesterday");
				gw.emit("events", "good", 1700000000000);
				await gw.state.put("cursor", "moved");
			},
		});`, nil)
	before := time.Now().Add(-time.Second)
	h.MustPoll()
	ents := h.RT.Entries()
	if len(ents) != 6 || h.RT.State()["cursor"] != "moved" {
		t.Fatalf("entries %+v state %v", ents, h.RT.State())
	}
	for _, e := range ents[:5] {
		if e.TS.Before(before) {
			t.Errorf("%s: timestamp %v is not the time of ingest", e.Data, e.TS)
		}
	}
	if !ents[5].TS.Equal(time.UnixMilli(1700000000000)) {
		t.Errorf("the good timestamp was lost: %v", ents[5].TS)
	}
	if warns := h.RT.LogsAt("warn"); len(warns) != 1 || warns[0].Fields["entries"] != "5" {
		t.Fatalf("warnings %+v", warns)
	}
}

// An entry over the size limit is the plugin's to catch and skip, and one the plugin
// could not tell was too large is dropped with an error.  Either way the poll goes on: if
// it were abandoned the same record would come back on the next one, forever.
func TestOversizedEntryDoesNotWedgeThePlugin(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const limit = gw.limits.maxEntryBytes;
				const out = { limit, state: gw.limits.maxStateValueBytes, response: gw.limits.maxResponseBytes };
				for (const [name, data] of [["ascii", "x".repeat(limit + 1)], ["bytes", new Uint8Array(limit + 1)]]) {
					try { gw.emit("events", data); out[name] = "accepted"; } catch (e) { out[name] = e.name; }
				}
				gw.emit("events", "x".repeat(limit)); // exactly at the limit
				await gw.flush();
				gw.emit("events", "\u4e2d".repeat(limit / 2)); // within it in characters, three bytes each
				gw.emit("audit", out);
				await gw.state.put("cursor", "moved");
			},
		});`, nil)
	h.MustPoll()
	if got := h.RT.EntriesFor("test-audit")[0].Data; got != `{"limit":8388608,"state":1048576,"response":16777216,"ascii":"RangeError","bytes":"RangeError"}` {
		t.Fatal(got)
	}
	if ents := h.RT.EntriesFor("test-events"); len(ents) != 1 || len(ents[0].Data) != 8<<20 {
		t.Fatalf("%d entries written, want the one at the limit", len(ents))
	}
	if errs := h.RT.LogsAt("error"); len(errs) != 1 || errs[0].Fields["entries"] != "1" || !strings.Contains(errs[0].Msg, "dropped") {
		t.Fatalf("the dropped entry was not reported: %+v", errs)
	}
	if h.RT.State()["cursor"] != "moved" {
		t.Fatal("the poll did not finish")
	}
}

// A plugin cannot have more than a fixed number of requests and sleeps outstanding: each
// is a goroutine on the host.
func TestOutstandingOperationsAreCapped(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const all = [];
				for (let i = 0; i < 1000; i++) all.push(gw.sleep(1));
				const res = await Promise.allSettled(all);
				const codes = {};
				for (const r of res) { const k = r.status === "fulfilled" ? "ok" : r.reason.code; codes[k] = (codes[k] ?? 0) + 1; }
				gw.emit("events", codes);
			},
		});`, nil)
	h.MustPoll()
	if got := h.RT.Entries()[0].Data; got != `{"ok":256,"EQUEUE":744}` {
		t.Fatal(got)
	}
}

// What the host buffers for a plugin is bounded by the plugin's own memory limit: the
// responses to requests issued together cannot add up to more than the instance could hold.
func TestResponsesShareTheMemoryBudget(t *testing.T) {
	body := make([]byte, 12<<20)
	srv := newCounted(func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
	defer srv.Close()
	p := inlinePlugin(t, `
		gw.register({
			async poll() {
				const all = [];
				for (let i = 0; i < 6; i++) all.push(gw.http.request({ url: gw.config.Base_URL + "/" + i, responseType: "bytes" }));
				const res = await Promise.allSettled(all);
				gw.emit("events", res.map((r) => r.status === "fulfilled" ? r.value.body.length : r.reason.code).sort());
			},
		});`, func(m map[string]any) { m["limits"] = map[string]any{"memoryMB": 32} })
	h := jstest.NewPlugin(t, p, map[string]any{"Base-URL": srv.URL})
	h.MustPoll()
	// 32MiB of budget holds two 12MiB responses and no third
	if got := h.RT.Entries()[0].Data; got != `[12582912,12582912,"ETOOBIG","ETOOBIG","ETOOBIG","ETOOBIG"]` {
		t.Fatal(got)
	}
}

// A manifest is what decides what a plugin may do, so two manifests for the same script
// are two different plugins as far as a reload and a job are concerned.
func TestManifestIdentityIsTheManifest(t *testing.T) {
	a := inlinePlugin(t, okSource, nil)
	b := inlinePlugin(t, okSource, func(m map[string]any) {
		m["http"] = map[string]any{"allowedHosts": []string{"{host:Base-URL}", "*.elsewhere.example.com"}}
	})
	if a.Manifest.SHA256 != b.Manifest.SHA256 || a.Manifest.Digest() == b.Manifest.Digest() {
		t.Fatalf("test setup: %s %s", a.Manifest.Digest(), b.Manifest.Digest())
	}
	ca, _ := jsplugin.NewConfig(a.Manifest, nil)
	cb, _ := jsplugin.NewConfig(b.Manifest, nil)
	if ca.Equal(cb) {
		t.Fatal("configurations of two manifests compare equal because the script is the same")
	}
	again, _ := jsplugin.NewConfig(inlinePlugin(t, okSource, nil).Manifest, nil)
	if !ca.Equal(again) {
		t.Fatal("the same manifest parsed twice does not compare equal")
	}
	if _, err := jstest.SharedHost(t).NewJob(context.Background(), a, cb, "x", jsplugin.InstanceOptions{}); err == nil ||
		!strings.Contains(err.Error(), "different manifest") {
		t.Fatalf("a config checked against another manifest was accepted: %v", err)
	}
}

// A tag's number belongs to the runtime that negotiated it.
func TestTagsAreNegotiatedPerRuntime(t *testing.T) {
	h := run(t, `gw.register({ poll() { gw.emit("audit", "a"); gw.emit("events", "e"); } });`, nil)
	h.MustPoll()
	other := jstest.NewRuntime(context.Background())
	// in this runtime the numbers the first one handed out mean something else
	other.NegotiateTag("unrelated-1")
	other.NegotiateTag("unrelated-2")
	if _, err := h.Job.Handle(other.Context(), other); err != nil {
		t.Fatal(err)
	}
	ents := other.Entries()
	if len(ents) != 2 || ents[0].Tag != "test-audit" || ents[1].Tag != "test-events" {
		t.Fatalf("entries in the second runtime: %+v", ents)
	}
}

// A job that is built and never run must not be holding an engine instance: nothing
// would ever release it.
func TestBuiltJobHoldsNoInstance(t *testing.T) {
	p := inlinePlugin(t, okSource, nil)
	cfg, _ := jsplugin.NewConfig(p.Manifest, nil)
	job, err := jstest.SharedHost(t).NewJob(context.Background(), p, cfg, "idle", jsplugin.InstanceOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if st := job.Stats(); st.MemoryBytes != 0 {
		t.Fatalf("a job that has not polled holds %d bytes of instance", st.MemoryBytes)
	}
	rt := jstest.NewRuntime(context.Background())
	if _, err = job.Handle(rt.Context(), rt); err != nil {
		t.Fatal(err)
	}
	// the first poll loading the plugin is not a reload
	if st := job.Stats(); st.MemoryBytes == 0 || st.Reloads != 0 {
		t.Fatalf("stats after the first poll: %+v", st)
	}
	job.Close()
}

func TestSmallMemoryLimitIsRaisedToTheFloor(t *testing.T) {
	host, err := jsplugin.NewHost(context.Background(), jsplugin.HostOptions{MaxMemoryMB: 1, DefaultMemoryMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	h := jstest.NewPlugin(t, inlinePlugin(t, `let n = 0; gw.register({ poll() { gw.emit("events", String(++n)); } });`, nil), nil, jstest.Options{Host: host})
	h.MustPoll()
	h.MustPoll()
	// with a limit below what the engine itself takes the instance would be replaced
	// after every poll and the count would never get past one
	var n int
	json.Unmarshal([]byte(h.RT.Entries()[1].Data), &n)
	if n != 2 || h.Job.Stats().Reloads != 0 {
		t.Fatalf("the instance did not survive between polls: n=%d %+v", n, h.Job.Stats())
	}
}

// A manifest may tie its streams to a config variable.  An instance then has the tags of
// the streams it selected and no others, and cannot write to the rest.
func TestStreamsSelectedByConfiguration(t *testing.T) {
	p := inlinePlugin(t, `
		gw.register({
			async poll() {
				gw.emit("events", JSON.stringify(gw.plugin.tags));
				await gw.flush();
				if (gw.config.Verbose) gw.emit("audit", "not selected");
			},
		});`, func(m map[string]any) {
		m["streams"] = []string{"events", "audit", "alerts"}
		m["streamsFrom"] = "Pick"
		m["config"] = append(m["config"].([]map[string]any), map[string]any{"name": "Pick", "type": "[]string", "enum": []string{"events", "audit", "alerts"}})
	})
	// nothing selected means every stream
	all, err := jsplugin.NewConfig(p.Manifest, nil)
	if err != nil || strings.Join(all.Tags(), ",") != "test-events,test-audit,test-alerts" {
		t.Fatalf("tags %v %v", all, err)
	}
	if _, err = jsplugin.NewConfig(p.Manifest, map[string]any{"Tag-Name": "one"}); err == nil {
		t.Fatal("Tag-Name was accepted with three streams in use")
	}
	two, err := jsplugin.NewConfig(p.Manifest, map[string]any{"Pick": []string{"alerts", "events"}})
	if err != nil || strings.Join(two.Tags(), ",") != "test-events,test-alerts" {
		t.Fatalf("tags %v %v", two.Tags(), err)
	}
	// one stream selected may be sent to a tag by name
	h := jstest.NewPlugin(t, p, map[string]any{"Pick": []string{"events"}, "Tag-Name": "custom"})
	h.MustPoll()
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Tag != "custom" || ents[0].Data != `{"events":"custom"}` {
		t.Fatalf("entries %+v", ents)
	}
	// and a stream that was not selected cannot be written to
	h = jstest.NewPlugin(t, p, map[string]any{"Pick": []string{"events"}, "Verbose": true})
	if _, err = h.Poll(); err == nil || !strings.Contains(err.Error(), "does not select") {
		t.Fatalf("an emit to an unselected stream was accepted: %v", err)
	}
	if tags := h.RT.Tags(); len(tags) != 1 {
		t.Fatalf("negotiated %v", tags)
	}
}
