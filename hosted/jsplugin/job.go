/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/quickjs"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/sdk"
	"github.com/gravwell/gravwell/v4/ingest/entry"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

const (
	// maxDrainBytes is the most one drain may carry out of an instance.
	maxDrainBytes = 64 << 20
	// maxDrainOps is the most operations one drain may carry.  The prelude stops a plugin
	// at 100,000 and lets operations that are awaited go 1,000 past that.
	maxDrainOps = 101000
	// recycleNum/recycleDen is the share of its heap limit an instance's linear memory may
	// reach before the instance is replaced after the poll.  Linear memory never shrinks,
	// so without this one large page would be paid for until the process ends.
	recycleNum, recycleDen = 3, 4
)

var (
	// ErrStalled means a plugin's poll is waiting on a promise that nothing will ever
	// settle.  The instance is replaced.
	ErrStalled = errors.New("plugin stalled: poll is waiting on something that cannot complete")
	// ErrProtocol means the instance handed the host something it could not make sense
	// of, which a plugin can only manage by tampering with the prelude.
	ErrProtocol = errors.New("plugin broke the host protocol")
	// ErrWrite means an entry could not be written.  The poll is abandoned so that
	// nothing queued after the entry, a checkpoint above all, takes effect.
	ErrWrite = errors.New("entry write failed")
	// ErrJobClosed is returned by a Job that has been closed.
	ErrJobClosed = errors.New("plugin job closed")
)

// PluginError is a plugin's own code failing: poll threw, or the promise it returned was
// rejected, or an exception got out of the plugin some other way.  The plugin will be
// polled again.
type PluginError struct {
	Message string
	Stack   string
	Code    string // the code of a GwError, when that is what the plugin let through
	// broken is set when the exception did not arrive as poll's own outcome.  That
	// happens when the engine could not deliver it there, which is what running out of
	// memory looks like, and it leaves the instance in a state nobody can vouch for.
	broken bool
}

func (pe *PluginError) Error() string { return `plugin error: ` + pe.Message }

// guest is a loaded plugin: an engine instance with the prelude and the plugin evaluated,
// and handles on the three functions the host drives it with.
type guest struct {
	inst    *quickjs.Instance
	start   quickjs.Func
	drain   quickjs.Func
	resolve quickjs.Func
	loadOps *drained // what the plugin queued while loading, delivered with the first poll
}

// Stats is a snapshot of what a Job has been doing.
type Stats struct {
	Polls       uint64        // polls started
	Failures    uint64        // polls that ended in an error
	Reloads     uint64        // times the instance was thrown away and the plugin loaded again
	LastPoll    time.Duration // how long the last poll took, host operations included
	MemoryBytes uint32        // linear memory of the current instance, 0 when there is none
}

// Job is one configured instance of a JavaScript plugin.  It implements hosted.Job.
type Job struct {
	host   *Host
	plugin *Plugin
	cfg    *Config
	name   string
	http   *httpClient
	limits limits

	mu     sync.Mutex
	guest  *guest
	loaded bool // the plugin has been loaded for a poll at least once
	stats  Stats
	closed bool
}

var _ hosted.Job = (*Job)(nil)

// Ingester wraps the job for a hosted.NativeRunner.  syncFn, when not nil, is called
// after every clean poll.  The engine instance is released when Run returns, so a runner
// that is stopped or reloaded does not leave one behind.
func (j *Job) Ingester(syncFn func() error) hosted.Ingester {
	var inner hosted.Ingester
	if syncFn != nil {
		inner = hosted.WrapJobWithSync(j, syncFn)
	} else {
		inner = hosted.WrapJob(j)
	}
	return &jobIngester{job: j, inner: inner}
}

type jobIngester struct {
	job   *Job
	inner hosted.Ingester
}

func (ji *jobIngester) Run(ctx context.Context, rt hosted.Runtime) error {
	defer ji.job.release()
	return ji.inner.Run(ctx, rt)
}

// Close releases the job's engine instance and connections for good.
func (j *Job) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	j.discard()
	j.http.close()
	return nil
}

// release drops the engine instance but leaves the job usable, the next poll loads the
// plugin again.
func (j *Job) release() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.discard()
	j.http.close()
}

// discard throws the engine instance away.  The caller holds the lock.
func (j *Job) discard() {
	if j.guest != nil {
		j.guest.inst.Close(context.Background())
		j.guest = nil
	}
}

// Stats returns a snapshot of the job's counters.
func (j *Job) Stats() Stats {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.stats
	if j.guest != nil {
		s.MemoryBytes = j.guest.inst.MemoryBytes()
	}
	return s
}

// load creates an engine instance and evaluates the prelude and the plugin in it.
func (j *Job) load(ctx context.Context) (g *guest, err error) {
	m := j.plugin.Manifest
	inst, err := j.host.engine.NewInstance(ctx, quickjs.InstanceConfig{MemoryLimit: j.limits.memory})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			inst.Close(ctx)
		}
	}()
	// loading is plugin code running, it gets a slice like any other
	ctx, cancel := context.WithTimeout(ctx, j.limits.slice)
	defer cancel()
	if err = inst.Eval(ctx, `gravwell-prelude.js`, sdk.Prelude); err != nil {
		return nil, fmt.Errorf("prelude: %w", err)
	}
	g = &guest{inst: inst}
	var initFn quickjs.Func
	for name, dst := range map[string]*quickjs.Func{
		`__gw_init`: &initFn, `__gw_start`: &g.start, `__gw_drain`: &g.drain, `__gw_resolve`: &g.resolve,
	} {
		if *dst, err = inst.Global(ctx, name); err != nil {
			return nil, fmt.Errorf("prelude: %w", err)
		}
	}
	init, err := json.Marshal(map[string]any{
		`config`: j.cfg.guestValues(),
		`plugin`: map[string]any{
			`kind`:     m.Kind,
			`id`:       m.ID,
			`version`:  m.Version,
			`instance`: j.name,
			`tags`:     j.cfg.streamTags(),
		},
		`limits`: map[string]any{
			`maxEntryBytes`:      maxEntryBytes,
			`maxValues`:          maxEntryValues,
			`maxValueBytes`:      entry.MaxEvDataLength,
			`maxValueNameBytes`:  entry.MaxEvNameLength,
			`maxValuesBytes`:     maxEntryValueBytes,
			`maxStateValueBytes`: maxStateValue,
			`maxResponseBytes`:   j.http.maxResponse,
		},
	})
	if err != nil {
		return nil, err
	}
	if _, err = inst.Call(ctx, initFn, 0, quickjs.TextBytes(init)); err != nil {
		return nil, fmt.Errorf("prelude: %w", err)
	}
	if err = inst.Eval(ctx, m.Kind+`.js`, j.plugin.Source); err != nil {
		return nil, describeScriptError(err)
	}
	// promise reactions the script queued while loading run before it is looked at
	if _, err = inst.RunJobs(ctx); err != nil {
		return nil, describeScriptError(err)
	}
	d, err := j.drainGuest(ctx, g)
	if err != nil {
		return nil, err
	}
	if !d.meta.Registered {
		return nil, errors.New("the script never called gw.register")
	}
	g.loadOps = d
	return g, nil
}

// describeScriptError puts the stack of a script error into its message, which is the
// only place a load failure has to show it.
func describeScriptError(err error) error {
	var se *quickjs.ScriptError
	if errors.As(err, &se) && se.Stack != `` {
		return fmt.Errorf("%w\n%s", err, se.Stack)
	}
	return err
}

// Handle implements hosted.Job: it runs the plugin's poll function to completion and
// turns what it resolved with into a continuation.
func (j *Job) Handle(ctx context.Context, rt hosted.Runtime) (cont *hosted.Continuation, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil, ErrJobClosed
	}
	start := time.Now()
	j.stats.Polls++
	defer func() {
		j.stats.LastPoll = time.Since(start)
		if err != nil {
			j.stats.Failures++
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, j.limits.tick)
	defer cancel()
	if j.guest == nil {
		if j.guest, err = j.load(ctx); err != nil {
			return nil, fmt.Errorf("failed to load plugin: %w", err)
		}
		if j.loaded {
			j.stats.Reloads++
		}
		j.loaded = true
	}
	g := j.guest
	cont, err = j.poll(ctx, rt, g)
	if err != nil {
		// a plugin that threw is intact.  After anything else, a kill, a trap, a stall,
		// a failed write, there is an async function parked in the instance that will
		// never be resumed, and the only clean state to go back to is a new instance.
		var pe *PluginError
		if !errors.As(err, &pe) || pe.broken || g.inst.Err() != nil {
			j.discard()
		}
		return nil, err
	}
	if uint64(g.inst.MemoryBytes()) > j.limits.memory/recycleDen*recycleNum {
		rt.Debug("replacing plugin instance, its memory has grown",
			log.KV("bytes", g.inst.MemoryBytes()), log.KV("limit", j.limits.memory))
		j.discard()
	}
	return cont, nil
}

// drained is one drain of an instance's queue: the descriptor and the payloads beside it.
type drained struct {
	meta     guestMeta
	payloads []quickjs.Part
}

type guestMeta struct {
	Ops []guestOp `json:"o"`
	// Values are the sets of enumerated values the entries among Ops refer to by index.
	Values     []json.RawMessage `json:"v"`
	Outcome    *guestOutcome     `json:"d"`
	Registered bool              `json:"r"`
}

// guestOp is one queued operation, [id, name, args, payloadIndex] on the wire.  An id of
// zero is an operation that gets no answer.
type guestOp struct {
	ID      uint64
	Name    string
	Args    json.RawMessage
	Payload int
}

func (op *guestOp) UnmarshalJSON(b []byte) error {
	var raw [4]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if err := json.Unmarshal(raw[0], &op.ID); err != nil {
		return err
	}
	if err := json.Unmarshal(raw[1], &op.Name); err != nil {
		return err
	}
	op.Args = raw[2]
	return json.Unmarshal(raw[3], &op.Payload)
}

type guestOutcome struct {
	OK    bool   `json:"ok"`
	Error string `json:"e"`
	Stack string `json:"s"`
	Code  string `json:"c"`
	Value struct {
		DelayMs *float64 `json:"delayMs"`
		Stop    bool     `json:"stop"`
	} `json:"v"`
}

// drainGuest collects what the instance has queued.  Everything that comes back is the
// plugin's to say and none of it is trusted: it is parsed here and checked again where it
// is used.
func (j *Job) drainGuest(ctx context.Context, g *guest) (*drained, error) {
	parts, err := g.inst.Call(ctx, g.drain, maxDrainBytes)
	if err != nil {
		if errors.Is(err, quickjs.ErrResultTooLarge) {
			return nil, fmt.Errorf("%w: more than %d bytes queued between host calls", ErrProtocol, maxDrainBytes)
		}
		return nil, err
	}
	if len(parts) == 0 || parts[0].Binary {
		return nil, fmt.Errorf("%w: drain returned no descriptor", ErrProtocol)
	}
	d := &drained{payloads: parts[1:]}
	if err = json.Unmarshal(parts[0].Data, &d.meta); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	if len(d.meta.Ops) > maxDrainOps {
		return nil, fmt.Errorf("%w: %d operations queued", ErrProtocol, len(d.meta.Ops))
	}
	return d, nil
}

// poll runs one call of the plugin's poll function.
//
// The instance cannot call the host, so this is a loop the host drives: let the plugin
// run until it has nothing left to do, collect what it queued, do that work here, hand
// back the answers, and go round again until poll has settled and the queue is empty.
// Plugin code only ever runs inside a slice, a context with its own deadline, so that
// time spent here waiting on an HTTP server is not held against it.
func (j *Job) poll(ctx context.Context, rt hosted.Runtime, g *guest) (*hosted.Continuation, error) {
	ex := newExecutor(j, rt)
	defer ex.finish()
	if g.loadOps != nil {
		// whatever the plugin logged while loading has been waiting for a runtime
		d := g.loadOps
		g.loadOps = nil
		if _, _, err := ex.run(ctx, d); err != nil {
			return nil, err
		}
	}
	slice, cancel := context.WithTimeout(ctx, j.limits.slice)
	_, err := g.inst.Call(slice, g.start, 0)
	for {
		if err == nil {
			_, err = g.inst.RunJobs(slice)
		}
		var d *drained
		if err == nil {
			d, err = j.drainGuest(slice, g)
		}
		cancel()
		if err != nil {
			return nil, j.pollError(ctx, err)
		}
		answers, args, err := ex.run(ctx, d)
		if err != nil {
			return nil, j.pollError(ctx, err)
		}
		if len(d.meta.Ops) == 0 {
			if d.meta.Outcome == nil {
				return nil, ErrStalled
			}
			return j.outcome(rt, d.meta.Outcome)
		}
		// plugin code runs again from here, on a fresh slice
		slice, cancel = context.WithTimeout(ctx, j.limits.slice)
		if len(answers) > 0 {
			_, err = g.inst.Call(slice, g.resolve, 0, args...)
		}
	}
}

// pollError says why a poll was abandoned in terms of the limit that was hit.
func (j *Job) pollError(ctx context.Context, err error) error {
	var se *quickjs.ScriptError
	switch {
	case errors.As(err, &se):
		// An exception came out of a call into the instance instead of out of poll.  A
		// script that runs the heap dry gets here, because the engine then has nothing
		// left to build the rejection with, and so does one that broke the prelude.
		return &PluginError{Message: clipText(se.Message, maxLogMessage), Stack: clipText(se.Stack, maxLogMessage), broken: true}
	case errors.Is(ctx.Err(), context.DeadlineExceeded) && errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("poll took more than %s: %w", j.limits.tick, err)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("poll took more than %s: %w: %w", j.limits.tick, context.DeadlineExceeded, err)
	case errors.Is(err, quickjs.ErrKilled) && ctx.Err() == nil:
		return fmt.Errorf("plugin code ran for more than %s without returning to the host: %w", j.limits.slice, err)
	}
	return err
}

// outcome turns what poll settled with into a continuation.
func (j *Job) outcome(rt hosted.Runtime, o *guestOutcome) (*hosted.Continuation, error) {
	if !o.OK {
		pe := &PluginError{Message: clipText(o.Error, maxLogMessage), Stack: clipText(o.Stack, maxLogMessage), Code: o.Code}
		if pe.Stack != `` {
			// the caller logs the message, the stack would be lost with it
			rt.Error("plugin poll failed", log.KV("error", pe.Message), log.KV("stack", pe.Stack))
		}
		return nil, pe
	}
	switch v := o.Value; {
	case v.Stop:
		return hosted.Stop(), nil
	case v.DelayMs == nil:
		return hosted.ContinueAfter(j.plugin.Manifest.DefaultInterval()), nil
	case *v.DelayMs <= 0:
		return hosted.ContinueNow(), nil
	default:
		// a delay is at most a day: what is waited on is an API, not a calendar
		ms := min(*v.DelayMs, float64(24*time.Hour/time.Millisecond))
		return hosted.ContinueAfter(time.Duration(ms * float64(time.Millisecond))), nil
	}
}
