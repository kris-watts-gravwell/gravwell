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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/quickjs"
)

// These tests are about scripts that are wrong on purpose.  Each one has to end with the
// poll returning an error in bounded time, the plugin usable again on the next poll, and
// nothing else in the process disturbed.

// hostile runs a plugin on the host with tight limits: 300ms a slice, 2s a poll, 16MiB.
func hostile(t *testing.T, source string) *jstest.Harness {
	t.Helper()
	return jstest.NewPlugin(t, inlinePlugin(t, source, nil), nil, tightOptions(t))
}

// spinOnSecondPoll is a well behaved first poll followed by whatever misbehavior is being
// tested, so that a test can tell a replaced instance (n starts over) from a kept one.
const counting = `let n = 0; function tick() { n++; gw.emit("events", "n=" + n); }`

func TestInfiniteLoopIsStopped(t *testing.T) {
	for name, body := range map[string]string{
		"plain loop":        `while (true) {}`,
		"loop after await":  `await gw.state.get("k"); for (;;) {}`,
		"swallows errors":   `for (;;) { try { for (;;) {} } catch (e) {} finally { for (;;) {} } }`,
		"microtask storm":   `(function again() { Promise.resolve().then(again); })(); await new Promise(() => {});`,
		"regex backtrack":   `/^(a+)+$/.test("a".repeat(40) + "b")`,
		"runaway recursion": `(function f() { try { f() } catch (e) { f() } })()`,
		"getter in a throw": `throw { get stack() { for (;;) {} }, toString() { for (;;) {} } }`,
	} {
		t.Run(name, func(t *testing.T) {
			h := hostile(t, counting+`
				gw.register({ async poll() { tick(); await gw.flush(); if (n === 2) { `+body+` } } });`)
			h.MustPoll()
			start := time.Now()
			_, err := h.Poll()
			took := time.Since(start)
			if !errors.Is(err, quickjs.ErrKilled) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected the script to be killed on its deadline, got %v after %v", err, took)
			}
			if !strings.Contains(err.Error(), "without returning to the host") {
				t.Errorf("the error does not say which limit was hit: %v", err)
			}
			if took > 2*time.Second {
				t.Fatalf("a 300ms slice took %v to enforce", took)
			}
			// the instance is gone, the next poll gets a fresh one and works
			h.MustPoll()
			ents := h.RT.Entries()
			if got := ents[len(ents)-1].Data; got != "n=1" {
				t.Fatalf("the plugin was not reloaded after the kill: %s", got)
			}
			if st := h.Job.Stats(); st.Reloads != 1 || st.Failures != 1 {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

func TestInfiniteLoopWhileLoadingIsStopped(t *testing.T) {
	p := inlinePlugin(t, `while (true) {}`, nil)
	start := time.Now()
	_, err := jstest.Build(t, p, nil, tightOptions(t))
	if !errors.Is(err, quickjs.ErrKilled) {
		t.Fatalf("expected the load to be killed, got %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("it took %v", took)
	}
}

// TestPollDeadline is the other clock: a plugin that keeps returning to the host, and so
// never overstays a slice, still cannot make one poll last forever.
func TestPollDeadline(t *testing.T) {
	h := hostile(t, `gw.register({ async poll() { for (;;) await gw.sleep(50); } });`)
	start := time.Now()
	_, err := h.Poll()
	took := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "poll took more than 2s") {
		t.Fatalf("expected the poll deadline, got %v after %v", err, took)
	}
	if took < 1900*time.Millisecond || took > 4*time.Second {
		t.Fatalf("a 2s poll limit was enforced after %v", took)
	}
	// work the plugin left running in the background keeps a poll open the same way
	h = hostile(t, `gw.register({ poll() { (async () => { for (;;) await gw.sleep(50); })(); return 1000; } });`)
	if _, err = h.Poll(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("background work: %v", err)
	}
}

func TestMemoryBombIsContained(t *testing.T) {
	for name, body := range map[string]string{
		"arrays":      `const hoard = []; for (;;) hoard.push(new Array(100000).fill("x"));`,
		"string":      `let s = "x"; for (;;) s += s;`,
		"typed array": `const hoard = []; for (;;) hoard.push(new Uint8Array(4 << 20).fill(1));`,
		"queue":       `const big = "x".repeat(1 << 20); for (;;) gw.emit("events", big + Math.random());`,
		"swallowed":   `const hoard = []; for (;;) { try { hoard.push(new Array(100000).fill("x")); } catch (e) {} }`,
	} {
		t.Run(name, func(t *testing.T) {
			h := hostile(t, counting+`
				gw.register({ async poll() { tick(); await gw.flush(); if (n === 2) { `+body+` } } });`)
			h.MustPoll()
			_, err := h.Poll()
			if err == nil {
				t.Fatal("a memory bomb ran to completion")
			}
			// out of memory reaches the script as an exception; a script that swallows
			// it and carries on is stopped by its slice instead
			var pe *jsplugin.PluginError
			if !(errors.As(err, &pe) && (strings.Contains(pe.Message, "out of memory") || strings.Contains(pe.Message, "string too long"))) &&
				!errors.Is(err, quickjs.ErrKilled) {
				t.Fatalf("unexpected way to fail: %v", err)
			}
			// 16MiB of heap was asked for, the engine's hard ceiling is 48MiB
			if mem := h.Job.Stats().MemoryBytes; mem > 48<<20 {
				t.Fatalf("instance memory reached %d bytes", mem)
			}
			h.MustPoll()
			// and whatever the bomb grew to is not carried forward
			if mem := h.Job.Stats().MemoryBytes; mem > 12<<20 {
				t.Fatalf("instance memory is still %d bytes after the next poll", mem)
			}
		})
	}
}

func TestStallIsDetected(t *testing.T) {
	h := hostile(t, counting+`
		gw.register({ async poll() { tick(); await gw.flush(); if (n === 2) await new Promise(() => {}); } });`)
	h.MustPoll()
	start := time.Now()
	_, err := h.Poll()
	if !errors.Is(err, jsplugin.ErrStalled) {
		t.Fatalf("expected ErrStalled, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("a stall should be noticed at once, not when the poll times out")
	}
	h.MustPoll()
	if st := h.Job.Stats(); st.Reloads != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestQueueFloodIsRefused(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				try { for (;;) gw.log.info("x"); }
				catch (e) { await gw.flush(); gw.emit("events", e.code); }
			},
		});`, nil)
	h.MustPoll()
	if got := h.RT.Entries()[0].Data; got != "EQUEUE" {
		t.Fatal(got)
	}
}

// TestNothingOutsideTheHostAPI is the plugin's eye view of the sandbox: from inside poll,
// with the prelude loaded, there is still no way to a file, the environment, a socket,
// the engine's own system modules or the host's side of the protocol.
func TestNothingOutsideTheHostAPI(t *testing.T) {
	h := run(t, `
		gw.register({
			async poll() {
				const out = { globals: {}, imports: {}, extra: [] };
				for (const name of ["std", "os", "bjson", "print", "scriptArgs", "setTimeout", "setInterval", "fetch",
					"XMLHttpRequest", "WebSocket", "require", "process", "module", "navigator", "Worker", "crypto",
					"load", "loadScript", "readFile", "__gw_init", "__gw_start", "__gw_drain", "__gw_resolve"]) {
					out.globals[name] = typeof globalThis[name];
				}
				for (const m of ["qjs:std", "qjs:os", "qjs:bjson", "std", "os", "fs", "node:fs", "node:net", "node:child_process", "./plugin.js", "/etc/passwd"]) {
					try { await import(m); out.imports[m] = "LOADED"; } catch (e) { out.imports[m] = e.name; }
				}
				// everything on the global object that the language itself does not define
				const language = new Set(["Object", "Function", "Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError",
					"TypeError", "URIError", "InternalError", "AggregateError", "SuppressedError", "Iterator", "Array", "parseInt",
					"parseFloat", "isNaN", "isFinite", "queueMicrotask", "decodeURI", "decodeURIComponent", "encodeURI",
					"encodeURIComponent", "escape", "unescape", "Infinity", "NaN", "undefined", "eval", "Number", "Boolean", "String",
					"Math", "Reflect", "Symbol", "DisposableStack", "AsyncDisposableStack", "globalThis", "BigInt", "Date", "RegExp",
					"JSON", "Proxy", "Map", "Set", "WeakMap", "WeakSet", "ArrayBuffer", "SharedArrayBuffer", "Uint8ClampedArray",
					"Int8Array", "Uint8Array", "Int16Array", "Uint16Array", "Int32Array", "Uint32Array", "BigInt64Array",
					"BigUint64Array", "Float16Array", "Float32Array", "Float64Array", "DataView", "Promise", "WeakRef",
					"FinalizationRegistry", "DOMException", "btoa", "atob", "performance"]);
				for (const name of Object.getOwnPropertyNames(globalThis)) if (!language.has(name)) out.extra.push(name);
				out.extra.sort();
				// the Function constructor and eval are part of the language; what they
				// reach is the same global object and nothing more
				out.viaFunction = typeof (new Function("return typeof std + typeof os + typeof this.__gw_drain"))();
				out.viaEval = (0, eval)("typeof std");
				gw.emit("events", out);
			},
		});`, nil)
	h.MustPoll()
	var out struct {
		Globals     map[string]string
		Imports     map[string]string
		Extra       []string
		ViaFunction string
		ViaEval     string
	}
	if err := json.Unmarshal([]byte(h.RT.Entries()[0].Data), &out); err != nil {
		t.Fatal(err)
	}
	for name, typ := range out.Globals {
		if typ != "undefined" {
			t.Errorf("global %s is reachable: %s", name, typ)
		}
	}
	if len(out.Imports) != 11 {
		t.Errorf("imports: %v", out.Imports)
	}
	for m, res := range out.Imports {
		if res != "ReferenceError" {
			t.Errorf("import(%q) did not fail the way a missing module does: %s", m, res)
		}
	}
	// the prelude adds exactly two names to what the language defines
	if got := strings.Join(out.Extra, ","); got != "console,gw" {
		t.Errorf("globals beyond the language: %s", got)
	}
	if out.ViaFunction != "string" || out.ViaEval != "undefined" {
		t.Errorf("dynamic code saw something: %q %q", out.ViaFunction, out.ViaEval)
	}
}

// TestTamperingOnlyHurtsThePlugin has a plugin rewrite the built-ins the prelude is made
// of.  The host either keeps working, because the prelude kept its own references, or
// sees garbage and refuses it.  It never acts on something it did not check.
func TestTamperingOnlyHurtsThePlugin(t *testing.T) {
	// replacing what the prelude captured at load changes nothing for the host
	h := run(t, `
		JSON.stringify = () => "{}";
		JSON.parse = () => ({});
		Array.prototype.push = function () { throw new Error("no push"); };
		Object.keys = () => [];
		Object.freeze = (o) => o;
		Promise.prototype.then = function () { throw new Error("no then"); };
		Promise.resolve = function () { throw new Error("no resolve"); };
		globalThis.Promise = function () { throw new Error("no promise"); };
		Map.prototype.set = function () { throw new Error("no set"); };
		Map.prototype.get = function () { throw new Error("no get"); };
		gw.register({
			async poll() {
				gw.emit("events", "still works");
				gw.log.info("so does this", { k: "v" });
				await gw.state.put("k", "v");
				return 1234;
			},
		});`, nil)
	if d := h.MustPoll(); d != 1234*time.Millisecond {
		t.Fatalf("delay %v", d)
	}
	if ents := h.RT.Entries(); len(ents) != 1 || ents[0].Data != "still works" || h.RT.State()["k"] != "v" {
		t.Fatalf("entries %+v state %v", ents, h.RT.State())
	}
	// a plugin that corrupts what leaves the instance is refused, not believed
	for name, src := range map[string]string{
		"toJSON":         `Object.prototype.toJSON = function () { return "pwned"; };`,
		"array toJSON":   `Array.prototype.toJSON = function () { return {o: "nope"}; };`,
		"getter payload": `Object.defineProperty(Array.prototype, "1", { get() { return {}; }, set() {} });`,
	} {
		t.Run(name, func(t *testing.T) {
			h := hostile(t, `gw.register({ async poll() { `+src+` gw.emit("events", "x"); await gw.state.put("k", "v"); } });`)
			_, err := h.Poll()
			if err == nil {
				t.Fatal("a corrupted queue was accepted")
			}
			if len(h.RT.State()) != 0 {
				t.Fatalf("state was written from a corrupted queue: %v", h.RT.State())
			}
			for _, e := range h.RT.Entries() {
				if e.Data != "x" {
					t.Fatalf("an entry the plugin did not emit was written: %q", e.Data)
				}
			}
		})
	}
}

func TestLoadFailures(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"syntax error":   {"gw.register({ poll() { return ; } );", "SyntaxError"},
		"throws":         {"throw new Error('cannot start')", "cannot start"},
		"never register": {"const x = 1;", "never called gw.register"},
		"twice":          {"gw.register({poll(){}}); gw.register({poll(){}});", "already been called"},
		"no poll":        {"gw.register({});", "poll function"},
		"host call":      {"gw.emit('events', 'x'); gw.register({poll(){}});", "not available while the plugin is loading"},
		"static import":  {"import * as os from 'qjs:os'; gw.register({poll(){}});", "SyntaxError"},
		"sloppy mode":    {"undeclared = 1; gw.register({poll(){}});", "ReferenceError"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := jstest.Build(t, inlinePlugin(t, tc.src, nil), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected a load failure mentioning %q, got %v", tc.want, err)
			}
			if !strings.Contains(err.Error(), "TestPlugin plugin test failed to load") {
				t.Errorf("the error does not say which plugin: %v", err)
			}
		})
	}
	// a load failure names the line it happened on
	_, err := jstest.Build(t, inlinePlugin(t, "const a = 1;\nconst b = 2;\nnull.x;\n", nil), nil)
	if err == nil || !strings.Contains(err.Error(), "TestPlugin.js:3:") {
		t.Fatalf("no line number in %v", err)
	}
}

// TestBuildDoesNotRunTheScript covers a script that never finishes loading.  A runner builds
// its ingesters from its main loop, so building one must not wait for the script, and
// stopping the ingester must interrupt it.
func TestBuildDoesNotRunTheScript(t *testing.T) {
	p := inlinePlugin(t, `for (;;) {}`, nil)
	cfg, err := jsplugin.NewConfig(p.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	// the shared host lets a script load for 30s
	b := jstest.SharedHost(t).NewBuilder(p, cfg, "slow", jsplugin.InstanceOptions{})
	start := time.Now()
	ig, err := b.Build(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("building it took %v", took)
	}
	runner, err := hosted.NewNativeRunner(b.ID(), "slow", b.Version(), b.UUID(), b.Config(), ig, jstest.NewRuntime(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if err = runner.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // let it get into the loop
	start = time.Now()
	if err = runner.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("stopping it while it loaded took %v", took)
	}
}

// TestCheckSource covers the check made on a script before a plugin is accepted.
func TestCheckSource(t *testing.T) {
	h, ctx := jstest.SharedHost(t), context.Background()
	// a script that only works with some configurations is for the configuration's check
	if err := h.CheckSource(ctx, inlinePlugin(t, `throw new Error("needs a setting")`, nil)); err != nil {
		t.Errorf("a script that parses was refused: %v", err)
	}
	if err := h.CheckSource(ctx, inlinePlugin(t, `this is not javascript (`, nil)); err == nil || !strings.Contains(err.Error(), "SyntaxError") {
		t.Errorf("a script that does not parse: %v", err)
	}
}

// TestShutdownStopsASpinningPlugin is clean shutdown in the worst case: the runner is
// asked to stop while a plugin is in a loop that would otherwise run for its whole slice.
func TestShutdownStopsASpinningPlugin(t *testing.T) {
	p := inlinePlugin(t, `gw.register({ async poll() { await gw.state.put("started", "1"); for (;;) {} } });`, nil)
	cfg, err := jsplugin.NewConfig(p.Manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	// the shared host allows a 30s slice, shutdown must not wait for it
	b := jstest.SharedHost(t).NewBuilder(p, cfg, "spinner", jsplugin.InstanceOptions{})
	ig, err := b.Build(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := jstest.NewRuntime(context.Background())
	runner, err := hosted.NewNativeRunner(b.ID(), "spinner", b.Version(), b.UUID(), b.Config(), ig, rt)
	if err != nil {
		t.Fatal(err)
	}
	if err = runner.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); rt.State()["started"] == `` && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // let it get into the loop
	start := time.Now()
	if err = runner.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("stopping a spinning plugin took %v", took)
	}
	if runner.Running() {
		t.Fatal("the runner is still running")
	}
}

// TestPluginsDoNotShare runs many instances at once, of the same plugin and of different
// ones, and checks that none of them sees another's variables, state or configuration.
// It is also what the race detector gets to chew on.
func TestPluginsDoNotShare(t *testing.T) {
	src := `
		globalThis.mine = gw.config.Base_URL;
		let n = 0;
		Object.prototype.polluted = gw.config.Base_URL;
		gw.register({
			async poll() {
				n++;
				const prev = await gw.state.get("who");
				if (prev !== null && prev !== mine) throw new Error("saw someone else's state: " + prev);
				await gw.state.put("who", mine);
				if (({}).polluted !== mine) throw new Error("saw someone else's prototype");
				gw.emit("events", mine + " " + n);
			},
		});`
	p := inlinePlugin(t, src, nil)
	const instances, polls = 8, 10
	var wg sync.WaitGroup
	hs := make([]*jstest.Harness, instances)
	for i := range hs {
		hs[i] = jstest.NewPlugin(t, p, map[string]any{"Base-URL": "https://host" + string(rune('a'+i)) + ".example.com"})
	}
	errs := make(chan error, instances)
	for _, h := range hs {
		wg.Go(func() {
			for range polls {
				if _, err := h.Poll(); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for i, h := range hs {
		want := "https://host" + string(rune('a'+i)) + ".example.com"
		ents := h.RT.Entries()
		if len(ents) != polls || ents[polls-1].Data != want+" 10" {
			t.Fatalf("instance %d: %+v", i, ents)
		}
	}
}

func TestInstanceIsRecycledWhenItsMemoryGrows(t *testing.T) {
	h := hostile(t, `
		let n = 0, keep = null;
		gw.register({
			async poll() {
				n++;
				gw.emit("events", "n=" + n);
				if (gw.config.Verbose) keep = new Uint8Array(13 << 20); // most of a 16MiB heap
			},
		});`)
	h.MustPoll()
	h.MustPoll()
	if st := h.Job.Stats(); st.Reloads != 0 {
		t.Fatalf("a small plugin was recycled: %+v", st)
	}
	big := jstest.NewPlugin(t, h.Plugin, map[string]any{"Verbose": true}, tightOptions(t))
	big.MustPoll()
	if st := big.Job.Stats(); st.MemoryBytes != 0 {
		t.Fatalf("an instance that grew past its share was kept: %+v", st)
	}
	big.MustPoll()
	ents := big.RT.Entries()
	if ents[1].Data != "n=1" {
		t.Fatalf("the plugin was not reloaded: %+v", ents)
	}
}
