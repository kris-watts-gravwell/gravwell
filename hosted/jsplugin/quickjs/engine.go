/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package quickjs runs the QuickJS-NG JavaScript engine, compiled to WebAssembly, on the
// wazero runtime.
//
// The engine is the unmodified qjs-wasi-reactor.wasm that the QuickJS-NG project
// publishes with each release, see ENGINE.md for where it came from and its digest.  It
// exports the QuickJS C API and imports nothing but WASI, so a script has no way to call
// out: everything that crosses the boundary is a string or a byte slice that this package
// copies in or out of the instance's own linear memory.
//
// This package knows nothing about plugins.  It offers an Engine, which holds the
// compiled module, and Instances of it, each with a private memory and a private
// JavaScript heap.
package quickjs

import (
	"context"
	"crypto/rand"
	_ "embed" // for the engine binary
	"errors"
	"fmt"
	"io"
	"sync/atomic"

	"github.com/tetratelabs/wazero"
	wasi "github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

//go:embed qjs-wasi-reactor.wasm
var engineWasm []byte

const (
	// EngineVersion is the QuickJS-NG release the embedded engine was taken from.
	EngineVersion = `v0.19.0`
	// EngineSource is where the embedded engine was downloaded from.
	EngineSource = `https://github.com/quickjs-ng/quickjs/releases/download/v0.19.0/qjs-wasi-reactor.wasm`
	// EngineSHA256 is the digest of the embedded engine, engine_test.go holds it to that.
	EngineSHA256 = `39f06eb93b348a223c22b0ad50f98497825ea19ded23bf19e0d0e1eded979bb2`

	wasmPageSize = 65536

	// DefaultMaxMemoryPages is the hard ceiling on one instance's linear memory, 256MiB.
	DefaultMaxMemoryPages = 4096
	// minMemoryPages is the least an instance can be given, the engine needs about 2.5MiB
	// of linear memory before it has run anything.
	minMemoryPages = 64
)

// EngineSize returns the size of the embedded engine module in bytes.
func EngineSize() int { return len(engineWasm) }

// EngineConfig is how an Engine is set up.  The zero value is usable.
type EngineConfig struct {
	// CacheDir, when set, is a directory wazero keeps the engine's compiled native code
	// in so that the next process start does not compile it again.  What is in there is
	// executable code that gets mapped into this process: the directory has to be
	// writable by the runner and by nothing else.  Leave it empty to compile in memory
	// on every start.
	CacheDir string

	// MaxMemoryPages is the hard ceiling on the linear memory of each instance, in 64KiB
	// pages.  Zero means DefaultMaxMemoryPages.
	MaxMemoryPages uint32

	// UnsafeNoDeadline turns off deadline enforcement: a context handed to an Instance
	// method is then not able to stop a script that does not return.  It exists so that
	// the cost of enforcement can be measured and must not be set anywhere else.
	UnsafeNoDeadline bool
}

// Engine is the compiled QuickJS module.  It is compiled once and shared by every
// Instance, an Engine is safe for use from several goroutines.
type Engine struct {
	rt       wazero.Runtime
	cache    wazero.CompilationCache
	compiled wazero.CompiledModule
	seq      atomic.Uint64
	maxPages uint32
	deadline bool
}

// NewEngine compiles the embedded engine.
func NewEngine(ctx context.Context, cfg EngineConfig) (e *Engine, err error) {
	if cfg.MaxMemoryPages == 0 {
		cfg.MaxMemoryPages = DefaultMaxMemoryPages
	}
	if cfg.MaxMemoryPages < minMemoryPages {
		return nil, fmt.Errorf("MaxMemoryPages %d is below the %d the engine needs to start", cfg.MaxMemoryPages, minMemoryPages)
	} else if cfg.MaxMemoryPages > 65536 {
		return nil, fmt.Errorf("MaxMemoryPages %d is more than a 32 bit memory can hold", cfg.MaxMemoryPages)
	}
	e = &Engine{maxPages: cfg.MaxMemoryPages, deadline: !cfg.UnsafeNoDeadline}
	if cfg.CacheDir != `` {
		if e.cache, err = wazero.NewCompilationCacheWithDir(cfg.CacheDir); err != nil {
			return nil, fmt.Errorf("failed to open compilation cache %q: %w", cfg.CacheDir, err)
		}
	} else {
		e.cache = wazero.NewCompilationCache()
	}
	// nothing is enabled here beyond what is named: a module gets no filesystem, no
	// environment, no arguments and no sockets unless a ModuleConfig hands them over,
	// and ours never does
	rc := wazero.NewRuntimeConfig().
		WithCompilationCache(e.cache).
		WithMemoryLimitPages(cfg.MaxMemoryPages).
		WithCloseOnContextDone(e.deadline)
	e.rt = wazero.NewRuntimeWithConfig(ctx, rc)
	defer func() {
		if err != nil {
			e.Close(ctx)
			e = nil
		}
	}()
	if _, err = wasi.Instantiate(ctx, e.rt); err != nil {
		return nil, fmt.Errorf("failed to instantiate WASI: %w", err)
	}
	if e.compiled, err = e.rt.CompileModule(ctx, engineWasm); err != nil {
		return nil, fmt.Errorf("failed to compile the QuickJS engine: %w", err)
	}
	return e, nil
}

// Close releases the compiled engine and every instance made from it.
func (e *Engine) Close(ctx context.Context) (err error) {
	if e == nil {
		return nil
	}
	if e.rt != nil {
		err = e.rt.Close(ctx)
	}
	if e.cache != nil {
		err = errors.Join(err, e.cache.Close(ctx))
	}
	return
}

// EnforcesDeadlines reports whether a done context stops a running script.
func (e *Engine) EnforcesDeadlines() bool { return e.deadline }

// MaxMemoryBytes is the hard ceiling on the linear memory of one instance.
func (e *Engine) MaxMemoryBytes() uint64 { return uint64(e.maxPages) * wasmPageSize }

// InstanceConfig is how one Instance is set up.  The zero value is usable.
type InstanceConfig struct {
	// MemoryLimit is the most the JavaScript heap may allocate, in bytes.  A script that
	// reaches it gets an out of memory exception, which is a gentler landing than running
	// into the engine wide ceiling on linear memory.  Zero means no limit of its own.
	MemoryLimit uint64
	// StackSize is the most stack JavaScript may use, in bytes, before a RangeError is
	// thrown.  Zero means DefaultStackSize.
	StackSize uint64
	// Stderr receives whatever the engine itself prints, which is nothing in normal
	// operation.  A script has no access to it.  Nil discards it.
	Stderr io.Writer
}

// DefaultStackSize is the JavaScript stack an instance gets unless told otherwise.  The
// engine binary is linked with a fixed C stack, this stays well inside it.
const DefaultStackSize = 256 * 1024

// NewInstance creates a JavaScript runtime with a context in a module instance of its
// own.  Instances share nothing: each has its own linear memory and its own heap.
func (e *Engine) NewInstance(ctx context.Context, cfg InstanceConfig) (inst *Instance, err error) {
	if e == nil || e.compiled == nil {
		return nil, errors.New("engine is not ready")
	}
	if cfg.StackSize == 0 {
		cfg.StackSize = DefaultStackSize
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	// A module is given a name of its own because wazero refuses two instances with the
	// same one.  Everything else about this config is a refusal: no filesystem mount, no
	// environment, no arguments, no stdin, and no sleep, so that nothing a script could
	// ever reach can park the calling goroutine.  The clocks are real because Date is
	// useless otherwise.
	mc := wazero.NewModuleConfig().
		WithName(fmt.Sprintf("quickjs-%d", e.seq.Add(1))).
		WithStartFunctions("_initialize").
		WithSysWalltime().
		WithSysNanotime().
		WithRandSource(rand.Reader).
		WithStdout(io.Discard).
		WithStderr(cfg.Stderr)
	mod, err := e.rt.InstantiateModule(ctx, e.compiled, mc)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate the QuickJS engine: %w", err)
	}
	inst = &Instance{mod: mod, mem: mod.Memory(), fns: make(map[string]wasmFunc, len(usedExports))}
	defer func() {
		if err != nil {
			inst.Close(ctx)
			inst = nil
		}
	}()
	if inst.mem == nil {
		return nil, errors.New("the QuickJS engine exports no memory")
	}
	for _, name := range usedExports {
		f := mod.ExportedFunction(name)
		if f == nil {
			return nil, fmt.Errorf("the QuickJS engine does not export %s", name)
		}
		inst.fns[name] = newWasmFunc(f)
	}
	if inst.rt, err = inst.raw(ctx, "JS_NewRuntime"); err != nil {
		return nil, err
	} else if inst.rt == 0 {
		return nil, errors.New("JS_NewRuntime failed")
	}
	if cfg.MemoryLimit > 0 {
		if _, err = inst.raw(ctx, "JS_SetMemoryLimit", inst.rt, clampSize(cfg.MemoryLimit)); err != nil {
			return nil, err
		}
	}
	if _, err = inst.raw(ctx, "JS_SetMaxStackSize", inst.rt, clampSize(cfg.StackSize)); err != nil {
		return nil, err
	}
	// JS_NewContext brings the language and nothing else: no std, os or bjson module, no
	// print, no console, no timers.  Those live in quickjs-libc and are only ever wired
	// in by functions this package does not call.
	if inst.ctx, err = inst.raw(ctx, "JS_NewContext", inst.rt); err != nil {
		return nil, err
	} else if inst.ctx == 0 {
		return nil, errors.New("JS_NewContext failed")
	}
	return inst, nil
}

// clampSize keeps a size inside what a 32 bit size_t can carry.
func clampSize(v uint64) uint64 {
	if v > 0xffffffff {
		return 0xffffffff
	}
	return v
}
