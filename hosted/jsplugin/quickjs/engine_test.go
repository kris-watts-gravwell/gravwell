/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package quickjs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

var testEngine *Engine

func TestMain(m *testing.M) {
	var err error
	if testEngine, err = NewEngine(context.Background(), EngineConfig{}); err != nil {
		println("failed to build engine:", err.Error())
		os.Exit(1)
	}
	rc := m.Run()
	testEngine.Close(context.Background())
	os.Exit(rc)
}

func newTestInstance(t testing.TB, cfg InstanceConfig) *Instance {
	t.Helper()
	inst, err := testEngine.NewInstance(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close(context.Background()) })
	return inst
}

// evalString evaluates an expression and hands back its value as text.
func evalString(t testing.TB, inst *Instance, expr string) string {
	t.Helper()
	ctx := context.Background()
	if err := inst.Eval(ctx, "test.js", "globalThis.__probe = function() { return "+expr+" }"); err != nil {
		t.Fatalf("eval %q: %v", expr, err)
	}
	f, err := inst.Global(ctx, "__probe")
	if err != nil {
		t.Fatal(err)
	}
	parts, err := inst.Call(ctx, f, -1)
	if err != nil {
		t.Fatalf("call %q: %v", expr, err)
	}
	if len(parts) != 1 {
		t.Fatalf("%q returned %d parts", expr, len(parts))
	}
	return string(parts[0].Data)
}

// TestEngineDigest holds the vendored binary to the digest recorded for it.
func TestEngineDigest(t *testing.T) {
	sum := sha256.Sum256(engineWasm)
	if got := hex.EncodeToString(sum[:]); got != EngineSHA256 {
		t.Fatalf("embedded engine digest is %s, ENGINE.md and EngineSHA256 say %s", got, EngineSHA256)
	}
	md, err := os.ReadFile("ENGINE.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{EngineSHA256, EngineSource, EngineVersion} {
		if !strings.Contains(string(md), want) {
			t.Errorf("ENGINE.md does not mention %s", want)
		}
	}
}

// TestEngineImports proves the engine can ask the host for nothing but WASI, and that the
// functions the binding calls have the shapes it assumes.
func TestEngineImports(t *testing.T) {
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter())
	defer rt.Close(ctx)
	cm, err := rt.CompileModule(ctx, engineWasm)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range cm.ImportedFunctions() {
		mod, name, _ := f.Import()
		if mod != "wasi_snapshot_preview1" {
			t.Errorf("engine imports %s.%s, only WASI is expected", mod, name)
		}
	}
	if n := len(cm.ImportedMemories()); n != 0 {
		t.Errorf("engine imports %d memories", n)
	}
	i32, i64 := api.ValueTypeI32, api.ValueTypeI64
	sigs := map[string][2][]api.ValueType{
		"malloc":                {{i32}, {i32}},
		"free":                  {{i32}, {}},
		"JS_NewRuntime":         {{}, {i32}},
		"JS_SetMemoryLimit":     {{i32, i32}, {}},
		"JS_SetMaxStackSize":    {{i32, i32}, {}},
		"JS_NewContext":         {{i32}, {i32}},
		"JS_Eval":               {{i32, i32, i32, i32, i32}, {i64}},
		"JS_Call":               {{i32, i64, i64, i32, i32}, {i64}},
		"JS_ExecutePendingJob":  {{i32, i32}, {i32}},
		"JS_GetException":       {{i32}, {i64}},
		"JS_HasException":       {{i32}, {i32}},
		"JS_IsError":            {{i64}, {i32}},
		"JS_FreeValue":          {{i32, i64}, {}},
		"JS_NewStringLen":       {{i32, i32, i32}, {i64}},
		"JS_NewUint8ArrayCopy":  {{i32, i32, i32}, {i64}},
		"JS_ToCStringLen2":      {{i32, i32, i64, i32}, {i32}},
		"JS_FreeCString":        {{i32, i32}, {}},
		"JS_GetUint8Array":      {{i32, i32, i64}, {i32}},
		"JS_GetGlobalObject":    {{i32}, {i64}},
		"JS_GetPropertyStr":     {{i32, i64, i32}, {i64}},
		"JS_GetPropertyUint32":  {{i32, i64, i32}, {i64}},
		"JS_GetLength":          {{i32, i64, i32}, {i32}},
		"JS_IsArray":            {{i64}, {i32}},
		"JS_IsFunction":         {{i32, i64}, {i32}},
		"JS_ComputeMemoryUsage": {{i32, i32}, {}},
		"JS_RunGC":              {{i32}, {}},
	}
	exports := cm.ExportedFunctions()
	for _, name := range usedExports {
		want, ok := sigs[name]
		if !ok {
			t.Errorf("%s is used by the binding but its signature is not checked here", name)
			continue
		}
		def, ok := exports[name]
		if !ok {
			t.Errorf("engine does not export %s", name)
			continue
		}
		if !equalTypes(def.ParamTypes(), want[0]) || !equalTypes(def.ResultTypes(), want[1]) {
			t.Errorf("%s is %v -> %v, the binding assumes %v -> %v", name, def.ParamTypes(), def.ResultTypes(), want[0], want[1])
		}
	}
}

func equalTypes(a, b []api.ValueType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEvalAndCall(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	if got := evalString(t, inst, `1 + 1`); got != `2` {
		t.Fatalf("1+1 = %q", got)
	}
	if got := evalString(t, inst, `JSON.stringify({a: [1, "two", 3.5], b: true})`); got != `{"a":[1,"two",3.5],"b":true}` {
		t.Fatalf("got %q", got)
	}
	err := inst.Eval(ctx, "t.js", `
		globalThis.echo = function(s, b) {
			return [s.toUpperCase(), new Uint8Array([b[0] + 1, b[1] + 1, 255]), 42, 1.5, true, "ünïcödé \u{1F600}", new Uint8Array(0), ""];
		};
		globalThis.nothing = function() {};
		globalThis.obj = function() { return {a: 1}; };
		globalThis.notfn = 12;`)
	if err != nil {
		t.Fatal(err)
	}
	f, err := inst.Global(ctx, "echo")
	if err != nil {
		t.Fatal(err)
	}
	parts, err := inst.Call(ctx, f, -1, Text("hello"), Binary([]byte{1, 2}))
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 8 {
		t.Fatalf("got %d parts", len(parts))
	}
	if len(parts[6].Data) != 0 || !parts[6].Binary || len(parts[7].Data) != 0 || parts[7].Binary {
		t.Errorf("empty values: %+v %+v", parts[6], parts[7])
	}
	if string(parts[0].Data) != "HELLO" || parts[0].Binary {
		t.Errorf("part 0: %+v", parts[0])
	}
	if !bytes.Equal(parts[1].Data, []byte{2, 3, 255}) || !parts[1].Binary {
		t.Errorf("part 1: %+v", parts[1])
	}
	for n, want := range map[int]string{2: "42", 3: "1.5", 4: "true", 5: "ünïcödé \U0001F600"} {
		if string(parts[n].Data) != want {
			t.Errorf("part %d: %q, want %q", n, parts[n].Data, want)
		}
	}
	// TextBytes arrives as a string too
	if parts, err = inst.Call(ctx, f, -1, TextBytes([]byte("abc")), Binary([]byte{0, 0})); err != nil || string(parts[0].Data) != "ABC" {
		t.Fatalf("TextBytes: %v %v", parts, err)
	}
	// undefined comes back as nothing at all
	if f, err = inst.Global(ctx, "nothing"); err != nil {
		t.Fatal(err)
	}
	if parts, err = inst.Call(ctx, f, -1); err != nil || len(parts) != 0 {
		t.Fatalf("nothing: %v %v", parts, err)
	}
	// a plain object is not something Call can carry
	if f, err = inst.Global(ctx, "obj"); err != nil {
		t.Fatal(err)
	}
	if _, err = inst.Call(ctx, f, -1); !errors.Is(err, ErrUnsupportedValue) {
		t.Fatalf("object: %v", err)
	}
	if inst.Err() != nil {
		t.Fatalf("an unsupported value must not kill the instance: %v", inst.Err())
	}
	if _, err = inst.Global(ctx, "notfn"); err == nil {
		t.Fatal("a number was accepted as a function")
	}
	if _, err = inst.Global(ctx, "missing"); err == nil {
		t.Fatal("a missing global was accepted as a function")
	}
}

func TestResultLimit(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	if err := inst.Eval(ctx, "t.js", `globalThis.big = function() { return ["x".repeat(600), new Uint8Array(600)]; }`); err != nil {
		t.Fatal(err)
	}
	f, err := inst.Global(ctx, "big")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inst.Call(ctx, f, 1000); !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("expected ErrResultTooLarge, got %v", err)
	}
	if parts, err := inst.Call(ctx, f, 1200); err != nil || len(parts) != 2 {
		t.Fatalf("a result at the limit was refused: %v", err)
	}
}

// TestArrayElementLimit covers an array whose length is all there is to it.  It costs the
// script nothing, so the host must turn it down before making room for its elements.
func TestArrayElementLimit(t *testing.T) {
	i := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	if err := i.Eval(ctx, `t.js`, `function arr(n) { const a = []; a.length = Number(n); return n > 200000 ? a : a.fill(1); }`); err != nil {
		t.Fatal(err)
	}
	f, err := i.Global(ctx, `arr`)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err = i.Call(ctx, f, -1, Text(`16777216`)); !errors.Is(err, ErrResultTooLarge) {
		t.Fatalf("an array of 16777216 elements: %v", err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 16<<20 {
		t.Errorf("refusing the array allocated %d bytes", got)
	}
	// what a drain may really return still fits
	if parts, err := i.Call(ctx, f, -1, Text(`101001`)); err != nil || len(parts) != 101001 {
		t.Errorf("an array of 101001 elements: %d parts, %v", len(parts), err)
	}
}

// TestCompile covers parsing a script without running it.
func TestCompile(t *testing.T) {
	i := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	if err := i.Compile(ctx, `t.js`, `globalThis.ran = true; throw new Error("ran")`); err != nil {
		t.Fatalf("a script that parses: %v", err)
	}
	if _, err := i.Global(ctx, `ran`); err == nil {
		t.Error("compiling a script ran it")
	}
	var se *ScriptError
	if err := i.Compile(ctx, `t.js`, `this is not javascript (`); !errors.As(err, &se) || !strings.Contains(err.Error(), `SyntaxError`) {
		t.Fatalf("a script that does not parse: %v", err)
	}
	if err := i.Eval(ctx, `t.js`, `1`); err != nil {
		t.Errorf("the instance cannot be used afterwards: %v", err)
	}
}

func TestScriptError(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	err := inst.Eval(ctx, "boom.js", "function inner() { throw new TypeError('boom') }\ninner()")
	var se *ScriptError
	if !errors.As(err, &se) {
		t.Fatalf("expected a ScriptError, got %v", err)
	}
	if se.Message != "TypeError: boom" {
		t.Errorf("message %q", se.Message)
	}
	if !strings.Contains(se.Stack, "inner (boom.js:1:") {
		t.Errorf("stack does not name the file and line: %q", se.Stack)
	}
	// a syntax error is a script error too, with a position
	err = inst.Eval(ctx, "syntax.js", "let x = ;")
	if !errors.As(err, &se) || !strings.Contains(se.Message, "SyntaxError") || !strings.Contains(se.Stack, "syntax.js:1") {
		t.Fatalf("syntax error: %v / %+v", err, se)
	}
	// strict mode is forced
	err = inst.Eval(ctx, "strict.js", "undeclared = 1")
	if !errors.As(err, &se) || !strings.Contains(se.Message, "ReferenceError") {
		t.Fatalf("assignment to an undeclared variable was allowed: %v", err)
	}
	// throwing something that is not an Error still reports
	err = inst.Eval(ctx, "t.js", "throw 'just a string'")
	if !errors.As(err, &se) || se.Message != "just a string" || se.Stack != `` {
		t.Fatalf("string throw: %+v", se)
	}
	// and so does something whose toString throws
	err = inst.Eval(ctx, "t.js", "throw {toString() { throw new Error('nested') }}")
	if !errors.As(err, &se) || !strings.Contains(se.Message, "could not be converted") {
		t.Fatalf("hostile throw: %v", err)
	}
	if inst.Err() != nil {
		t.Fatalf("an exception must not kill the instance: %v", inst.Err())
	}
	if got := evalString(t, inst, `"still " + "alive"`); got != "still alive" {
		t.Fatal(got)
	}
}

func TestPromisesAndJobs(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	err := inst.Eval(ctx, "t.js", `
		globalThis.result = "pending";
		(async function() {
			let total = 0;
			for (let i = 0; i < 5; i++) total += await Promise.resolve(i);
			globalThis.result = "done " + total;
		})();
		globalThis.get = function() { return globalThis.result; };`)
	if err != nil {
		t.Fatal(err)
	}
	f, err := inst.Global(ctx, "get")
	if err != nil {
		t.Fatal(err)
	}
	if parts, _ := inst.Call(ctx, f, -1); string(parts[0].Data) != "pending" {
		t.Fatalf("the async function finished without its jobs being run: %s", parts[0].Data)
	}
	n, err := inst.RunJobs(ctx)
	if err != nil || n == 0 {
		t.Fatalf("RunJobs ran %d jobs: %v", n, err)
	}
	if parts, _ := inst.Call(ctx, f, -1); string(parts[0].Data) != "done 10" {
		t.Fatalf("got %s", parts[0].Data)
	}
}

// TestNothingBeyondTheLanguage is the engine half of the sandbox claim: a fresh context
// holds ECMAScript and nothing that reaches outside of it.
func TestNothingBeyondTheLanguage(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	for _, name := range []string{
		"std", "os", "bjson", "print", "console", "scriptArgs", "setTimeout", "setInterval",
		"fetch", "XMLHttpRequest", "WebSocket", "require", "process", "module", "navigator",
		"Worker", "importScripts", "load", "loadScript", "read", "readFile", "gc", "crypto",
	} {
		if got := evalString(t, inst, "typeof "+name); got != "undefined" {
			t.Errorf("global %s exists: typeof is %s", name, got)
		}
	}
	// a dynamic import is the one way a script could reach quickjs-libc, there is no
	// loader installed and no module registered so every specifier has to reject
	err := inst.Eval(ctx, "t.js", `
		globalThis.imports = {};
		for (const m of ["qjs:std", "qjs:os", "qjs:bjson", "std", "os", "fs", "node:fs", "./x.js", "/etc/passwd", "https://example.com/x.js"]) {
			import(m).then(() => { imports[m] = "LOADED"; }, e => { imports[m] = String(e); });
		}
		globalThis.getImports = function() { return JSON.stringify(imports); };`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inst.RunJobs(ctx); err != nil {
		t.Fatal(err)
	}
	f, _ := inst.Global(ctx, "getImports")
	parts, err := inst.Call(ctx, f, -1)
	if err != nil {
		t.Fatal(err)
	}
	got := string(parts[0].Data)
	if strings.Contains(got, "LOADED") || strings.Count(got, "could not load module") != 10 {
		t.Fatalf("a module import did not reject: %s", got)
	}
	// a static import is not even valid in a script
	if err = inst.Eval(ctx, "t.js", `import * as os from "qjs:os"`); err == nil {
		t.Fatal("a static import was accepted")
	}
}

func TestInfiniteLoopIsKilled(t *testing.T) {
	for name, src := range map[string]string{
		"loop":        `while (true) {}`,
		"catch":       `for (;;) { try { for (;;) {} } catch (e) {} finally { for (;;) {} } }`,
		"regex":       `/^(a+)+$/.test("a".repeat(40) + "b")`,
		"recursion":   `function f() { try { f() } catch (e) { f() } } f()`,
		"native sort": `const a = []; for (let i = 0; i < 100000; i++) a.push(i); for (;;) a.sort(() => Math.random() - 0.5)`,
	} {
		t.Run(name, func(t *testing.T) {
			inst := newTestInstance(t, InstanceConfig{MemoryLimit: 32 << 20})
			ctx, cf := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cf()
			start := time.Now()
			err := inst.Eval(ctx, "loop.js", src)
			took := time.Since(start)
			if !errors.Is(err, ErrKilled) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected a kill on deadline, got %v after %v", err, took)
			}
			if took > 5*time.Second {
				t.Fatalf("the kill took %v", took)
			}
			// the instance is dead and stays dead
			if err = inst.Eval(context.Background(), "t.js", `1`); !errors.Is(err, ErrKilled) {
				t.Fatalf("a killed instance ran a script: %v", err)
			}
			// and nothing else was hurt
			other := newTestInstance(t, InstanceConfig{})
			if got := evalString(t, other, `"fine"`); got != "fine" {
				t.Fatal(got)
			}
		})
	}
}

func TestCancelKills(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	ctx, cf := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cf()
	}()
	err := inst.Eval(ctx, "loop.js", `while (true) {}`)
	if !errors.Is(err, ErrKilled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a kill on cancel, got %v", err)
	}
}

func TestMemoryLimit(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{MemoryLimit: 16 << 20})
	ctx := context.Background()
	err := inst.Eval(ctx, "bomb.js", `const hoard = []; while (true) hoard.push(new Array(100000).fill("x"))`)
	var se *ScriptError
	if !errors.As(err, &se) || !strings.Contains(se.Message, "out of memory") {
		t.Fatalf("expected an out of memory exception, got %v", err)
	}
	if sz := inst.MemoryBytes(); sz > 24<<20 {
		t.Fatalf("linear memory grew to %d with a 16MiB heap limit", sz)
	}
	hu, err := inst.HeapUsage()
	if err != nil {
		t.Fatal(err)
	}
	if hu.Limit != 16<<20 || hu.MallocSize > 16<<20 || hu.MallocSize < 8<<20 {
		t.Fatalf("heap usage after the bomb: %+v", hu)
	}
	// the instance survives a script running out of memory
	if got := evalString(t, inst, `1 + 2`); got != "3" {
		t.Fatal(got)
	}
	// a string bomb is the same thing by another road
	err = inst.Eval(ctx, "bomb.js", `let s = "x"; while (true) s += s`)
	if !errors.As(err, &se) {
		t.Fatalf("string bomb: %v", err)
	}
}

// TestHardMemoryCeiling covers the case where the heap limit is not set, or is set above
// what the engine allows: linear memory cannot grow past the ceiling the engine was built
// with, and a script that runs into it gets an exception.
func TestHardMemoryCeiling(t *testing.T) {
	eng, err := NewEngine(context.Background(), EngineConfig{MaxMemoryPages: 256}) // 16MiB
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	inst, err := eng.NewInstance(context.Background(), InstanceConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close(context.Background())
	err = inst.Eval(context.Background(), "bomb.js", `const hoard = []; while (true) hoard.push(new Array(100000).fill("x"))`)
	var se *ScriptError
	if !errors.As(err, &se) || !strings.Contains(se.Message, "out of memory") {
		t.Fatalf("expected an out of memory exception, got %v", err)
	}
	if sz := inst.MemoryBytes(); uint64(sz) > eng.MaxMemoryBytes() {
		t.Fatalf("linear memory is %d, past the ceiling of %d", sz, eng.MaxMemoryBytes())
	}
	// handing a value in that does not fit is an error, not a crash
	if err = inst.Eval(context.Background(), "t.js", `globalThis.len = function(s) { return s.length }`); err != nil {
		t.Fatal(err)
	}
	f, err := inst.Global(context.Background(), "len")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inst.Call(context.Background(), f, -1, TextBytes(make([]byte, 32<<20))); !errors.Is(err, ErrGuestMemory) {
		t.Fatalf("expected ErrGuestMemory, got %v", err)
	}
	if _, err = NewEngine(context.Background(), EngineConfig{MaxMemoryPages: 8}); err == nil {
		t.Fatal("an engine with too little memory to start was accepted")
	}
}

func TestStackLimit(t *testing.T) {
	inst := newTestInstance(t, InstanceConfig{})
	err := inst.Eval(context.Background(), "deep.js", `(function f() { return f() + 1 })()`)
	var se *ScriptError
	if !errors.As(err, &se) || !strings.Contains(se.Message, "RangeError") {
		t.Fatalf("expected a RangeError, got %v", err)
	}
	if got := evalString(t, inst, `"ok"`); got != "ok" {
		t.Fatal(got)
	}
	// deeply nested data is the same stack by another road
	err = inst.Eval(context.Background(), "deep.js", `JSON.parse("[".repeat(200000) + "]".repeat(200000))`)
	if !errors.As(err, &se) {
		t.Fatalf("nested JSON: %v", err)
	}
	if inst.Err() != nil {
		t.Fatal(inst.Err())
	}
}

func TestInstancesAreIsolated(t *testing.T) {
	a := newTestInstance(t, InstanceConfig{})
	b := newTestInstance(t, InstanceConfig{})
	ctx := context.Background()
	if err := a.Eval(ctx, "a.js", `globalThis.secret = "from a"; Object.prototype.polluted = "yes"; Array.prototype.push = null`); err != nil {
		t.Fatal(err)
	}
	if got := evalString(t, b, `typeof secret + " " + typeof ({}).polluted + " " + typeof [].push`); got != "undefined undefined function" {
		t.Fatalf("instance b sees instance a: %s", got)
	}
}

func TestClose(t *testing.T) {
	inst, err := testEngine.NewInstance(context.Background(), InstanceConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err = inst.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = inst.Close(context.Background()); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err = inst.Eval(context.Background(), "t.js", `1`); !errors.Is(err, ErrClosed) {
		t.Fatalf("a closed instance ran a script: %v", err)
	}
	if inst.MemoryBytes() != 0 {
		t.Fatal("a closed instance reports memory")
	}
}

func TestCompilationCache(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	for range 2 {
		eng, err := NewEngine(ctx, EngineConfig{CacheDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		inst, err := eng.NewInstance(ctx, InstanceConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if got := evalString(t, inst, `6 * 7`); got != "42" {
			t.Fatal(got)
		}
		eng.Close(ctx)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("nothing was written to the compilation cache: %v", err)
	}
}
