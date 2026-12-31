/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package quickjs

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/sys"
)

var (
	// ErrKilled means the instance was stopped from outside while a script was running,
	// because the context it was called with ended.  The instance is gone.
	ErrKilled = errors.New("script killed")
	// ErrTrap means the engine itself failed: the WebAssembly module trapped or exited.
	// The instance is gone.
	ErrTrap = errors.New("engine trap")
	// ErrClosed is returned by an Instance that has been closed.
	ErrClosed = errors.New("instance closed")
	// ErrGuestMemory means the instance could not allocate memory for a value that was
	// being handed to it.  The instance is still usable.
	ErrGuestMemory = errors.New("instance is out of memory")
	// ErrUnsupportedValue means a script returned something other than what Call is able
	// to carry out of an instance.
	ErrUnsupportedValue = errors.New("unsupported value")
	// ErrResultTooLarge means a script returned more than the caller allowed.
	ErrResultTooLarge = errors.New("result too large")
)

// ScriptError is a JavaScript exception.  The instance that threw it is still usable.
type ScriptError struct {
	Message string // the exception converted to a string, "TypeError: x is not a function"
	Stack   string // the stack QuickJS recorded, empty when the thrown value was not an Error
}

func (se *ScriptError) Error() string { return se.Message }

// the QuickJS C API as the embedded engine exports it, everything the binding calls
var usedExports = []string{
	"malloc", "free",
	"JS_NewRuntime", "JS_SetMemoryLimit", "JS_SetMaxStackSize", "JS_NewContext",
	"JS_Eval", "JS_Call", "JS_ExecutePendingJob",
	"JS_GetException", "JS_HasException", "JS_IsError", "JS_FreeValue",
	"JS_NewStringLen", "JS_NewUint8ArrayCopy",
	"JS_ToCStringLen2", "JS_FreeCString", "JS_GetUint8Array",
	"JS_GetGlobalObject", "JS_GetPropertyStr", "JS_GetPropertyUint32",
	"JS_GetLength", "JS_IsArray", "JS_IsFunction",
	"JS_ComputeMemoryUsage", "JS_RunGC",
}

// A JSValue is 64 bits wide on a 32 bit target: the tag is the upper half and the payload,
// an integer or a pointer into linear memory, is the lower half.
const (
	tagString     = -7
	tagStringRope = -6
	tagObject     = -1
	tagInt        = 0
	tagBool       = 1
	tagNull       = 2
	tagUndefined  = 3
	tagException  = 6
	tagFloat64    = 8 // and every tag above it

	jsUndefined = uint64(tagUndefined) << 32

	evalGlobalStrict = 1 << 3 // JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_STRICT
	evalCompileOnly  = 1 << 5 // JS_EVAL_FLAG_COMPILE_ONLY

	maxErrorText = 8 * 1024 // an exception message or stack longer than this is cut
	scratchSize  = 256      // must hold a JSMemoryUsage, 26 int64
)

func tagOf(v uint64) int32 { return int32(uint32(v >> 32)) }

func isString(v uint64) bool {
	t := tagOf(v)
	return t == tagString || t == tagStringRope
}

func isPrimitive(v uint64) bool {
	t := tagOf(v)
	return t == tagInt || t == tagBool || t >= tagFloat64 || t < -9
}

// wasmFunc is an exported function and whether what it returns is 32 bits wide.  wazero
// hands every result back in a uint64 and does not promise anything about the upper half
// of a 32 bit one, so those are masked before anything looks at them.
type wasmFunc struct {
	fn     api.Function
	narrow bool
}

func newWasmFunc(f api.Function) wasmFunc {
	rt := f.Definition().ResultTypes()
	return wasmFunc{fn: f, narrow: len(rt) == 1 && rt[0] == api.ValueTypeI32}
}

// Instance is one JavaScript runtime and context in a WebAssembly module instance of its
// own.  It is not safe for use from more than one goroutine at a time.
//
// Every method that can run JavaScript takes a context.  When that context ends while the
// script is still running the whole instance is torn down, the call returns an error that
// wraps ErrKilled and the context's error, and every later call returns the same thing.
// A dead instance can only be closed.
type Instance struct {
	mod     api.Module
	mem     api.Memory
	fns     map[string]wasmFunc
	rt, ctx uint64
	scratch uint32 // a few bytes of guest memory for out parameters
	stackP  uint32 // the C string "stack"
	dead    error
}

// Func is a handle on a JavaScript function inside an Instance.
type Func struct{ v uint64 }

// Arg is a value handed to a JavaScript function.
type Arg struct {
	text   string
	bytes  []byte
	binary bool
}

// Text is an argument that arrives in JavaScript as a string.
func Text(s string) Arg { return Arg{text: s} }

// TextBytes is an argument that arrives in JavaScript as a string, for a caller that
// holds the text as bytes and would rather not copy it into a string first.
func TextBytes(b []byte) Arg { return Arg{bytes: b} }

// Binary is an argument that arrives in JavaScript as a Uint8Array.
func Binary(b []byte) Arg { return Arg{bytes: b, binary: true} }

// Part is one value a JavaScript function returned.
type Part struct {
	Data   []byte
	Binary bool // the value was a Uint8Array, otherwise it was a string, number or boolean
}

// raw calls an exported function.  Any failure here is the engine failing, not a script
// throwing, and it leaves the instance dead.
func (i *Instance) raw(ctx context.Context, name string, args ...uint64) (uint64, error) {
	if i.dead != nil {
		return 0, i.dead
	}
	f := i.fns[name]
	res, err := f.fn.Call(ctx, args...)
	if err != nil {
		return 0, i.fail(ctx, name, err)
	}
	if len(res) == 0 {
		return 0, nil
	}
	if f.narrow {
		return uint64(uint32(res[0])), nil
	}
	return res[0], nil
}

// quiet calls an exported function that cannot run JavaScript.  It is called without a
// cancelable context, which spares wazero from starting a watcher for it.  A script that
// cannot run cannot overstay.
func (i *Instance) quiet(name string, args ...uint64) (uint64, error) {
	return i.raw(context.Background(), name, args...)
}

func (i *Instance) fail(ctx context.Context, name string, err error) error {
	var ee *sys.ExitError
	switch {
	case errors.As(err, &ee) && ee.ExitCode() == sys.ExitCodeDeadlineExceeded:
		i.dead = fmt.Errorf("%w: %w", ErrKilled, context.DeadlineExceeded)
	case errors.As(err, &ee) && ee.ExitCode() == sys.ExitCodeContextCanceled:
		i.dead = fmt.Errorf("%w: %w", ErrKilled, context.Canceled)
	case ctx.Err() != nil:
		i.dead = fmt.Errorf("%w: %w", ErrKilled, ctx.Err())
	default:
		i.dead = fmt.Errorf("%w in %s: %v", ErrTrap, name, err)
	}
	return i.dead
}

// Err returns why the instance is dead, or nil while it is usable.
func (i *Instance) Err() error { return i.dead }

// MemoryBytes is the size of the instance's linear memory.  It only ever grows.
func (i *Instance) MemoryBytes() uint32 {
	if i.mem == nil {
		return 0
	}
	return i.mem.Size()
}

// HeapUsage is what the JavaScript heap of an instance currently holds.
type HeapUsage struct {
	MallocSize int64 // bytes the engine has allocated for the heap
	Limit      int64 // the instance's MemoryLimit, -1 when there is none
	UsedSize   int64 // bytes in live objects
}

// HeapUsage asks the engine how much the JavaScript heap holds.
func (i *Instance) HeapUsage() (hu HeapUsage, err error) {
	if err = i.ensureScratch(); err != nil {
		return
	}
	if _, err = i.quiet("JS_ComputeMemoryUsage", i.rt, uint64(i.scratch)); err != nil {
		return
	}
	a, ok1 := i.mem.ReadUint64Le(i.scratch)
	b, ok2 := i.mem.ReadUint64Le(i.scratch + 8)
	c, ok3 := i.mem.ReadUint64Le(i.scratch + 16)
	if !ok1 || !ok2 || !ok3 {
		return hu, i.fail(context.Background(), "JS_ComputeMemoryUsage", errors.New("result is outside linear memory"))
	}
	return HeapUsage{MallocSize: int64(a), Limit: int64(b), UsedSize: int64(c)}, nil
}

// GC runs a full garbage collection.
func (i *Instance) GC() error {
	_, err := i.quiet("JS_RunGC", i.rt)
	return err
}

// Close tears the instance down and releases its memory.  It is safe to call more than
// once and on a dead instance.
func (i *Instance) Close(ctx context.Context) (err error) {
	if i == nil || i.mod == nil {
		return nil
	}
	// the memory goes with the module, there is nothing to gain from walking the heap
	// to free it object by object first
	err = i.mod.Close(context.WithoutCancel(ctx))
	i.mod, i.mem = nil, nil
	if i.dead == nil {
		i.dead = ErrClosed
	}
	return
}

func (i *Instance) ensureScratch() (err error) {
	if i.dead != nil {
		return i.dead
	}
	if i.scratch != 0 {
		return nil
	}
	if i.scratch, err = i.alloc(scratchSize); err != nil {
		return
	}
	if i.stackP, err = i.cstring("stack"); err != nil {
		return
	}
	return nil
}

func (i *Instance) alloc(n uint32) (uint32, error) {
	if n == 0 {
		n = 1
	}
	p, err := i.quiet("malloc", uint64(n))
	if err != nil {
		return 0, err
	}
	if p == 0 {
		return 0, ErrGuestMemory
	}
	return uint32(p), nil
}

func (i *Instance) free(p uint32) {
	if p != 0 && i.dead == nil {
		i.quiet("free", uint64(p))
	}
}

// cstring copies a NUL terminated string into the instance, the caller frees it.
func (i *Instance) cstring(s string) (uint32, error) {
	if uint64(len(s)) >= 0xffffffff {
		return 0, ErrGuestMemory
	}
	p, err := i.alloc(uint32(len(s)) + 1)
	if err != nil {
		return 0, err
	}
	if !i.mem.WriteString(p, s) || !i.mem.WriteByte(p+uint32(len(s)), 0) {
		i.free(p)
		return 0, i.fail(context.Background(), "malloc", errors.New("allocation is outside linear memory"))
	}
	return p, nil
}

func (i *Instance) freeValue(v uint64) {
	if tagOf(v) < 0 && i.dead == nil { // only reference counted values have anything to free
		i.quiet("JS_FreeValue", i.ctx, v)
	}
}

// newValue turns an argument into a JavaScript value the caller owns.
func (i *Instance) newValue(a Arg) (v uint64, err error) {
	n := len(a.text)
	if a.bytes != nil {
		n = len(a.bytes)
	}
	if uint64(n) >= 0x7fffffff {
		return 0, ErrGuestMemory
	}
	p, err := i.alloc(uint32(n) + 1)
	if err != nil {
		return 0, err
	}
	defer i.free(p)
	ok := true
	if a.bytes != nil {
		ok = i.mem.Write(p, a.bytes)
	} else {
		ok = i.mem.WriteString(p, a.text)
	}
	if !ok || !i.mem.WriteByte(p+uint32(n), 0) {
		return 0, i.fail(context.Background(), "malloc", errors.New("allocation is outside linear memory"))
	}
	fn := "JS_NewStringLen"
	if a.binary {
		fn = "JS_NewUint8ArrayCopy"
	}
	if v, err = i.quiet(fn, i.ctx, uint64(p), uint64(n)); err != nil {
		return 0, err
	}
	if tagOf(v) == tagException {
		// the only way these fail is the heap limit, and there is no script on the
		// stack to deliver the exception to
		i.dropException()
		return 0, ErrGuestMemory
	}
	return v, nil
}

// dropException clears a pending exception nobody is going to look at.
func (i *Instance) dropException() {
	if ex, err := i.quiet("JS_GetException", i.ctx); err == nil {
		i.freeValue(ex)
	}
}

// readString copies a string value out of the instance.  It must only be handed strings
// and primitives: converting an object to a string runs whatever toString it carries.
func (i *Instance) readString(v uint64, limit int) ([]byte, error) {
	p, err := i.quiet("JS_ToCStringLen2", i.ctx, uint64(i.scratch), v, 0)
	if err != nil {
		return nil, err
	}
	if p == 0 {
		i.dropException()
		return nil, ErrGuestMemory
	}
	defer i.quiet("JS_FreeCString", i.ctx, p)
	n, ok := i.mem.ReadUint32Le(i.scratch)
	if !ok {
		return nil, i.fail(context.Background(), "JS_ToCStringLen2", errors.New("length is outside linear memory"))
	}
	if limit >= 0 && uint64(n) > uint64(limit) {
		return nil, ErrResultTooLarge
	}
	view, ok := i.mem.Read(uint32(p), n)
	if !ok {
		return nil, i.fail(context.Background(), "JS_ToCStringLen2", errors.New("string is outside linear memory"))
	}
	return append(make([]byte, 0, n), view...), nil
}

// exception collects the pending exception into a ScriptError.  Turning a thrown value
// into text can run script, so it is done under the caller's context like any other call.
func (i *Instance) exception(ctx context.Context) error {
	ex, err := i.quiet("JS_GetException", i.ctx)
	if err != nil {
		return err
	}
	defer i.freeValue(ex)
	se := &ScriptError{Message: `exception could not be converted to a string`}
	if msg, ok, err := i.stringify(ctx, ex); err != nil {
		return err
	} else if ok {
		se.Message = msg
	}
	isErr, err := i.quiet("JS_IsError", ex)
	if err != nil {
		return err
	}
	if isErr != 0 {
		st, err := i.raw(ctx, "JS_GetPropertyStr", i.ctx, ex, uint64(i.stackP))
		if err != nil {
			return err
		}
		if isString(st) {
			if b, err := i.readString(st, -1); err == nil {
				se.Stack = clip(strings.TrimRight(string(b), "\n"))
			} else if i.dead != nil {
				return i.dead
			}
		} else if tagOf(st) == tagException {
			i.dropException()
		}
		i.freeValue(st)
	}
	return se
}

// stringify converts any value to text the way String(v) would.
func (i *Instance) stringify(ctx context.Context, v uint64) (s string, ok bool, err error) {
	p, err := i.raw(ctx, "JS_ToCStringLen2", i.ctx, uint64(i.scratch), v, 0)
	if err != nil {
		return ``, false, err
	}
	if p == 0 {
		i.dropException() // its toString threw
		return ``, false, nil
	}
	defer i.quiet("JS_FreeCString", i.ctx, p)
	n, _ := i.mem.ReadUint32Le(i.scratch)
	if n > maxErrorText {
		n = maxErrorText
	}
	view, rok := i.mem.Read(uint32(p), n)
	if !rok {
		return ``, false, nil
	}
	return clip(strings.ToValidUTF8(string(view), `?`)), true, nil
}

func clip(s string) string {
	if len(s) > maxErrorText {
		s = strings.ToValidUTF8(s[:maxErrorText], ``) + `...`
	}
	return s
}

// Eval runs source as a strict mode script in the global scope.  The name is what shows
// up in stack traces.  A script that throws yields a *ScriptError.
func (i *Instance) Eval(ctx context.Context, name, source string) (err error) {
	return i.eval(ctx, name, source, evalGlobalStrict)
}

// Compile parses source the way Eval does and runs none of it.  A script that does not
// parse yields the same *ScriptError that Eval would.
func (i *Instance) Compile(ctx context.Context, name, source string) (err error) {
	return i.eval(ctx, name, source, evalGlobalStrict|evalCompileOnly)
}

func (i *Instance) eval(ctx context.Context, name, source string, flags uint64) (err error) {
	if err = i.ensureScratch(); err != nil {
		return
	}
	src, err := i.cstring(source)
	if err != nil {
		return err
	}
	defer i.free(src)
	nm, err := i.cstring(name)
	if err != nil {
		return err
	}
	defer i.free(nm)
	v, err := i.raw(ctx, "JS_Eval", i.ctx, uint64(src), uint64(len(source)), uint64(nm), flags)
	if err != nil {
		return err
	}
	if tagOf(v) == tagException {
		return i.exception(ctx)
	}
	i.freeValue(v)
	return nil
}

// Global looks a function up by name on the global object.  The handle stays valid for as
// long as the instance does, whatever a script later does to the global of that name.
func (i *Instance) Global(ctx context.Context, name string) (f Func, err error) {
	if err = i.ensureScratch(); err != nil {
		return
	}
	nm, err := i.cstring(name)
	if err != nil {
		return f, err
	}
	defer i.free(nm)
	g, err := i.quiet("JS_GetGlobalObject", i.ctx)
	if err != nil {
		return f, err
	}
	defer i.freeValue(g)
	v, err := i.raw(ctx, "JS_GetPropertyStr", i.ctx, g, uint64(nm))
	if err != nil {
		return f, err
	}
	if tagOf(v) == tagException {
		return f, i.exception(ctx)
	}
	isFn, err := i.quiet("JS_IsFunction", i.ctx, v)
	if err != nil {
		return f, err
	}
	if isFn == 0 {
		i.freeValue(v)
		return f, fmt.Errorf("global %q is not a function", name)
	}
	return Func{v: v}, nil // the reference is kept for the life of the instance
}

// Call calls a function and copies what it returned out of the instance.
//
// A function may return a string, a number, a boolean or a Uint8Array, which comes back
// as one Part, an Array of those, which comes back as one Part per element, or undefined
// or null, which comes back as no parts.  Anything else is ErrUnsupportedValue.  limit is
// the most bytes that will be copied out in total, a negative limit means no limit.
//
// A function that throws yields a *ScriptError.
func (i *Instance) Call(ctx context.Context, f Func, limit int, args ...Arg) (parts []Part, err error) {
	if err = i.ensureScratch(); err != nil {
		return
	}
	if f.v == 0 {
		return nil, errors.New("call of a nil function")
	}
	var argv uint32
	vals := make([]uint64, 0, len(args))
	defer func() {
		for _, v := range vals {
			i.freeValue(v)
		}
		i.free(argv)
	}()
	for _, a := range args {
		v, err := i.newValue(a)
		if err != nil {
			return nil, err
		}
		vals = append(vals, v)
	}
	if len(vals) > 0 {
		if argv, err = i.alloc(uint32(len(vals)) * 8); err != nil {
			return nil, err
		}
		for n, v := range vals {
			if !i.mem.WriteUint64Le(argv+uint32(n)*8, v) {
				return nil, i.fail(ctx, "malloc", errors.New("allocation is outside linear memory"))
			}
		}
	}
	ret, err := i.raw(ctx, "JS_Call", i.ctx, f.v, jsUndefined, uint64(len(vals)), uint64(argv))
	if err != nil {
		return nil, err
	}
	if tagOf(ret) == tagException {
		return nil, i.exception(ctx)
	}
	defer i.freeValue(ret)
	return i.parts(ctx, ret, limit)
}

// maxParts is the most elements a returned array may have.  Every one costs the host
// memory that no limit on the instance counts, and a sparse array claims millions of them
// for nothing.  It is above the most the host ever asks for, a drain of 101,000 operations.
const maxParts = 1 << 17

// parts copies a returned value out of the instance, see Call.
func (i *Instance) parts(ctx context.Context, v uint64, limit int) (parts []Part, err error) {
	switch t := tagOf(v); {
	case t == tagUndefined || t == tagNull:
		return nil, nil
	case t != tagObject:
		p, err := i.part(ctx, v, &limit)
		if err != nil {
			return nil, err
		}
		return []Part{p}, nil
	}
	isArr, err := i.quiet("JS_IsArray", v)
	if err != nil {
		return nil, err
	}
	if isArr == 0 {
		p, err := i.part(ctx, v, &limit)
		if err != nil {
			return nil, err
		}
		return []Part{p}, nil
	}
	if r, err := i.raw(ctx, "JS_GetLength", i.ctx, v, uint64(i.scratch)); err != nil {
		return nil, err
	} else if int32(uint32(r)) < 0 {
		return nil, i.exception(ctx)
	}
	n, _ := i.mem.ReadUint64Le(i.scratch)
	if n > maxParts {
		return nil, fmt.Errorf("%w: array of %d elements", ErrResultTooLarge, n)
	}
	parts = make([]Part, 0, n)
	for idx := range n {
		el, err := i.raw(ctx, "JS_GetPropertyUint32", i.ctx, v, idx)
		if err != nil {
			return nil, err
		}
		if tagOf(el) == tagException {
			return nil, i.exception(ctx)
		}
		p, err := i.part(ctx, el, &limit)
		i.freeValue(el)
		if err != nil {
			return nil, err
		}
		parts = append(parts, p)
	}
	return parts, nil
}

// part copies one string, primitive or Uint8Array out of the instance.
func (i *Instance) part(ctx context.Context, v uint64, limit *int) (p Part, err error) {
	switch {
	case isString(v) || isPrimitive(v):
		if p.Data, err = i.readString(v, *limit); err != nil {
			return
		}
	case tagOf(v) == tagObject:
		ptr, err := i.raw(ctx, "JS_GetUint8Array", i.ctx, uint64(i.scratch), v)
		if err != nil {
			return p, err
		}
		// a null pointer is either an empty array or a refusal, and only a refusal
		// leaves an exception behind
		if ptr == 0 {
			threw, err := i.quiet("JS_HasException", i.ctx)
			if err != nil {
				return p, err
			}
			if threw != 0 {
				i.dropException()
				return p, fmt.Errorf("%w: object is not a Uint8Array", ErrUnsupportedValue)
			}
			p.Binary = true
			return p, nil
		}
		n, _ := i.mem.ReadUint32Le(i.scratch)
		if *limit >= 0 && uint64(n) > uint64(*limit) {
			return p, ErrResultTooLarge
		}
		view, ok := i.mem.Read(uint32(ptr), n)
		if !ok {
			return p, i.fail(ctx, "JS_GetUint8Array", errors.New("array is outside linear memory"))
		}
		p.Data, p.Binary = append(make([]byte, 0, n), view...), true
	default:
		return p, fmt.Errorf("%w: tag %d", ErrUnsupportedValue, tagOf(v))
	}
	if *limit >= 0 {
		*limit -= len(p.Data)
	}
	return p, nil
}

// RunJobs runs queued promise reactions until none are left and reports how many ran.
func (i *Instance) RunJobs(ctx context.Context) (n int, err error) {
	if err = i.ensureScratch(); err != nil {
		return
	}
	for {
		r, err := i.raw(ctx, "JS_ExecutePendingJob", i.rt, uint64(i.scratch))
		if err != nil {
			return n, err
		}
		switch rv := int32(uint32(r)); {
		case rv == 0:
			return n, nil
		case rv < 0:
			return n, i.exception(ctx)
		}
		n++
	}
}
