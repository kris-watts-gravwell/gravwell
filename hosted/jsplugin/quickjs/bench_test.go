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
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// BenchmarkEngineCompileCold is a process start with no compilation cache: the engine's
// 1.5MB of WebAssembly is compiled to native code.
func BenchmarkEngineCompileCold(b *testing.B) {
	ctx := context.Background()
	for b.Loop() {
		eng, err := NewEngine(ctx, EngineConfig{})
		if err != nil {
			b.Fatal(err)
		}
		eng.Close(ctx)
	}
}

// BenchmarkEngineCompileCached is a process start with a warm compilation cache directory.
func BenchmarkEngineCompileCached(b *testing.B) {
	ctx := context.Background()
	dir := b.TempDir()
	eng, err := NewEngine(ctx, EngineConfig{CacheDir: dir})
	if err != nil {
		b.Fatal(err)
	}
	eng.Close(ctx)
	var size int64
	filepath.Walk(dir, func(_ string, fi os.FileInfo, _ error) error {
		if fi != nil && !fi.IsDir() {
			size += fi.Size()
		}
		return nil
	})
	for b.Loop() {
		eng, err := NewEngine(ctx, EngineConfig{CacheDir: dir})
		if err != nil {
			b.Fatal(err)
		}
		eng.Close(ctx)
	}
	b.ReportMetric(float64(size), "cache-bytes")
}

// BenchmarkInstantiate is a new engine instance with a runtime and a context, before any
// script has run.
func BenchmarkInstantiate(b *testing.B) {
	ctx := context.Background()
	var mem uint32
	for b.Loop() {
		inst, err := testEngine.NewInstance(ctx, InstanceConfig{MemoryLimit: 64 << 20})
		if err != nil {
			b.Fatal(err)
		}
		mem = inst.MemoryBytes()
		inst.Close(ctx)
	}
	b.ReportMetric(float64(mem), "linear-memory-bytes")
}

// BenchmarkCallRoundTrip is one call into the engine and back with a small string each way,
// which is the floor under every host operation.
func BenchmarkCallRoundTrip(b *testing.B) {
	ctx := context.Background()
	inst := newTestInstance(b, InstanceConfig{})
	if err := inst.Eval(ctx, "b.js", `globalThis.echo = function(s) { return s; }`); err != nil {
		b.Fatal(err)
	}
	f, err := inst.Global(ctx, "echo")
	if err != nil {
		b.Fatal(err)
	}
	arg := Text(`{"id":1,"ok":true}`)
	for b.Loop() {
		if _, err := inst.Call(ctx, f, -1, arg); err != nil {
			b.Fatal(err)
		}
	}
}

// TestEngineSizes prints the sizes the assessment quotes.
func TestEngineSizes(t *testing.T) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(engineWasm)
	zw.Close()
	t.Logf("engine wasm: %d bytes raw, %d bytes gzipped", len(engineWasm), buf.Len())
}
