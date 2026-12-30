/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package jstest is for testing a JavaScript plugin without a runner or an indexer.
//
// A Harness loads a plugin from its directory, gives it a configuration and an in-memory
// Runtime, and polls it on demand.  Point the plugin's configuration at an httptest
// server and assert on the entries, state and log lines the Runtime collected:
//
//	srv := httptest.NewServer(handler)
//	h := jstest.New(t, ".", map[string]any{"Base-URL": srv.URL, "Api-Key": "k"})
//	h.MustPoll()
//	if got := h.RT.Entries(); len(got) != 3 { ... }
package jstest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/rfc5424"
	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/storage"
	"github.com/gravwell/gravwell/v4/ingest/entry"
)

const (
	// ManifestFile and SourceFile are the names a plugin's two files have in its directory.
	ManifestFile = `manifest.json`
	SourceFile   = `plugin.js`
)

// Entry is an entry a plugin wrote, with its tag resolved back to a name.
type Entry struct {
	Tag  string
	TS   time.Time
	Data string
	// Values are the enumerated values the entry carries, by name, each as the Go value
	// the ingest library reads it back as: a string, an int64, a net.IP and so on.  It
	// is nil for an entry that carries none.
	Values map[string]any
}

// LogLine is one line a plugin, or the host on its behalf, logged.
type LogLine struct {
	Level  string
	Msg    string
	Fields map[string]string
}

// Runtime is an in-memory hosted.Runtime that remembers everything done to it.
type Runtime struct {
	hosted.StatusTracker
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	entries []Entry
	store   map[string]string
	tags    map[string]entry.EntryTag
	names   map[entry.EntryTag]string
	logs    []LogLine

	// FailWrites is the number of Write calls, counted from now, that should fail.
	FailWrites int
	// OnWrite, when set, is handed each entry before it is recorded, as the runtime
	// received it.  What it does to the entry is recorded, which is how a test stands
	// in for a runtime that attaches values of its own.
	OnWrite func(*entry.Entry)
	// Discard, when set, has entries counted and not kept, for a benchmark that would
	// otherwise be measuring this type.
	Discard bool
	written int
	// NegotiateErr, when set, is returned by every NegotiateTag call.
	NegotiateErr error
	// PutErr, when set, is returned by every state write.
	PutErr error
	// Dead makes Alive report false.
	Dead bool
}

var _ hosted.Runtime = (*Runtime)(nil)

// NewRuntime returns an empty Runtime whose context is derived from ctx.
func NewRuntime(ctx context.Context) *Runtime {
	ctx, cancel := context.WithCancel(ctx)
	return &Runtime{
		ctx:    ctx,
		cancel: cancel,
		store:  map[string]string{},
		tags:   map[string]entry.EntryTag{},
		names:  map[entry.EntryTag]string{},
	}
}

// Cancel ends the runtime's context, the way a runner shutting down does.
func (r *Runtime) Cancel() { r.cancel() }

func (r *Runtime) Alive() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.Dead
}

func (r *Runtime) Context() context.Context { return r.ctx }

func (r *Runtime) Sleep(d time.Duration) bool {
	tmr := time.NewTimer(d)
	defer tmr.Stop()
	select {
	case <-tmr.C:
		return false
	case <-r.ctx.Done():
		return true
	}
}

func (r *Runtime) log(level, msg string, sds []rfc5424.SDParam) {
	ll := LogLine{Level: level, Msg: msg, Fields: make(map[string]string, len(sds))}
	for _, sd := range sds {
		ll.Fields[sd.Name] = sd.Value
	}
	r.mu.Lock()
	r.logs = append(r.logs, ll)
	r.mu.Unlock()
}

func (r *Runtime) Debug(msg string, sds ...rfc5424.SDParam)    { r.log(`debug`, msg, sds) }
func (r *Runtime) Info(msg string, sds ...rfc5424.SDParam)     { r.log(`info`, msg, sds) }
func (r *Runtime) Warn(msg string, sds ...rfc5424.SDParam)     { r.log(`warn`, msg, sds) }
func (r *Runtime) Error(msg string, sds ...rfc5424.SDParam)    { r.log(`error`, msg, sds) }
func (r *Runtime) Critical(msg string, sds ...rfc5424.SDParam) { r.log(`critical`, msg, sds) }

func (r *Runtime) Write(e entry.Entry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.FailWrites > 0 {
		r.FailWrites--
		return errors.New("write failed")
	}
	if r.OnWrite != nil {
		r.OnWrite(&e)
	}
	if r.written++; r.Discard {
		return nil
	}
	ent := Entry{Tag: r.names[e.Tag], TS: e.TS.StandardTime(), Data: string(e.Data)}
	if evs := e.EnumeratedValues(); len(evs) > 0 {
		ent.Values = make(map[string]any, len(evs))
		for _, ev := range evs {
			ent.Values[ev.Name] = ev.Value.Interface()
		}
	}
	r.entries = append(r.entries, ent)
	return nil
}

func (r *Runtime) NegotiateTag(name string) (entry.EntryTag, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.NegotiateErr != nil {
		return 0, r.NegotiateErr
	}
	if t, ok := r.tags[name]; ok {
		return t, nil
	}
	t := entry.EntryTag(len(r.tags) + 1)
	r.tags[name], r.names[t] = t, name
	return t, nil
}

func (r *Runtime) Get(key string) ([]byte, error) {
	s, err := r.GetString(key)
	return []byte(s), err
}

func (r *Runtime) Put(key string, value []byte) error { return r.PutString(key, string(value)) }

func (r *Runtime) GetString(key string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.store[key]
	if !ok {
		return ``, storage.ErrStorageNotFound
	}
	return v, nil
}

func (r *Runtime) PutString(key, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.PutErr != nil {
		return r.PutErr
	}
	r.store[key] = value
	return nil
}

func (r *Runtime) GetInt64(key string) (v int64, err error) {
	s, err := r.GetString(key)
	if err == nil {
		_, err = fmt.Sscanf(s, "%d", &v)
	}
	return
}

func (r *Runtime) PutInt64(key string, v int64) error { return r.PutString(key, fmt.Sprint(v)) }

func (r *Runtime) GetTime(key string) (time.Time, error) {
	s, err := r.GetString(key)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, s)
}

func (r *Runtime) PutTime(key string, v time.Time) error {
	return r.PutString(key, v.Format(time.RFC3339Nano))
}

// Written returns how many entries have been written, kept or not.
func (r *Runtime) Written() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.written
}

// Entries returns every entry written so far, in order.
func (r *Runtime) Entries() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Entry(nil), r.entries...)
}

// EntriesFor returns the entries written to one tag, in order.
func (r *Runtime) EntriesFor(tag string) (out []Entry) {
	for _, e := range r.Entries() {
		if e.Tag == tag {
			out = append(out, e)
		}
	}
	return
}

// EntriesWith returns the entries written so far that carry an enumerated value of this
// name equal to value.  It is how the entries of one dataset are picked out of a tag that
// several datasets share: EntriesWith("_source", "incidents").
func (r *Runtime) EntriesWith(name string, value any) (out []Entry) {
	for _, e := range r.Entries() {
		if v, ok := e.Values[name]; ok && reflect.DeepEqual(v, value) {
			out = append(out, e)
		}
	}
	return
}

// Reset forgets the entries and log lines collected so far.  State is kept.
func (r *Runtime) Reset() {
	r.mu.Lock()
	r.entries, r.logs = nil, nil
	r.mu.Unlock()
}

// Tags returns the name of every tag that has been negotiated, sorted.
func (r *Runtime) Tags() (out []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range r.tags {
		out = append(out, name)
	}
	sort.Strings(out)
	return
}

// State returns a copy of the state store.
func (r *Runtime) State() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]string, len(r.store))
	for k, v := range r.store {
		out[k] = v
	}
	return out
}

// SetState writes a state value, as if an earlier run had left it.
func (r *Runtime) SetState(key, value string) {
	r.mu.Lock()
	r.store[key] = value
	r.mu.Unlock()
}

// Logs returns every line logged so far, in order.
func (r *Runtime) Logs() []LogLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]LogLine(nil), r.logs...)
}

// LogsAt returns the lines logged at one level.
func (r *Runtime) LogsAt(level string) (out []LogLine) {
	for _, l := range r.Logs() {
		if l.Level == level {
			out = append(out, l)
		}
	}
	return
}

var (
	hostOnce sync.Once
	hostVal  *jsplugin.Host
	hostErr  error
)

// SharedHost returns a Host that every test in the process shares.  Compiling the engine
// is the slow part of creating one, and a Host is safe to share.
func SharedHost(t testing.TB) *jsplugin.Host {
	t.Helper()
	hostOnce.Do(func() {
		hostVal, hostErr = jsplugin.NewHost(context.Background(), jsplugin.HostOptions{})
	})
	if hostErr != nil {
		t.Fatalf("failed to create plugin host: %v", hostErr)
	}
	return hostVal
}

// LoadDir loads the plugin in a directory: manifest.json and the plugin.js it pins.
func LoadDir(dir string) (*jsplugin.Plugin, error) {
	mf, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return nil, err
	}
	src, err := os.ReadFile(filepath.Join(dir, SourceFile))
	if err != nil {
		return nil, err
	}
	return jsplugin.Load(mf, src)
}

// Options adjust how a Harness is built.
type Options struct {
	// Host is the host to run on, SharedHost when nil.
	Host *jsplugin.Host
	// Instance is what the operator would decide for the instance.  When HTTP is left
	// at its zero value a Harness allows plain http and private addresses, which is what
	// talking to an httptest server takes.
	Instance *jsplugin.InstanceOptions
	// Name is the instance name, "test" when empty.
	Name string
}

// Harness is a plugin instance wired to an in-memory Runtime.
type Harness struct {
	T      testing.TB
	Plugin *jsplugin.Plugin
	Config *jsplugin.Config
	Job    *jsplugin.Job
	RT     *Runtime
}

// New loads the plugin in dir, configures it with values and returns a Harness for it.
// The test fails if any of that does not work.
func New(t testing.TB, dir string, values map[string]any, opts ...Options) *Harness {
	t.Helper()
	p, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("failed to load plugin from %s: %v", dir, err)
	}
	return NewPlugin(t, p, values, opts...)
}

// NewPlugin is New for a plugin that is already loaded.
func NewPlugin(t testing.TB, p *jsplugin.Plugin, values map[string]any, opts ...Options) *Harness {
	t.Helper()
	h, err := Build(t, p, values, opts...)
	if err != nil {
		t.Fatalf("failed to start plugin: %v", err)
	}
	return h
}

// Build is NewPlugin that hands back the error instead of failing the test, for tests
// that are about a configuration or a plugin being refused.
func Build(t testing.TB, p *jsplugin.Plugin, values map[string]any, opts ...Options) (*Harness, error) {
	t.Helper()
	var o Options
	if len(opts) > 0 {
		o = opts[0]
	}
	if o.Host == nil {
		o.Host = SharedHost(t)
	}
	if o.Instance == nil {
		o.Instance = &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: -1}}
	}
	if o.Name == `` {
		o.Name = `test`
	}
	cfg, err := jsplugin.NewConfig(p.Manifest, values)
	if err != nil {
		return nil, err
	}
	job, err := o.Host.NewJob(context.Background(), p, cfg, o.Name, *o.Instance)
	if err != nil {
		return nil, err
	}
	h := &Harness{T: t, Plugin: p, Config: cfg, Job: job, RT: NewRuntime(context.Background())}
	t.Cleanup(func() {
		h.RT.Cancel()
		job.Close()
	})
	return h, nil
}

// Poll runs the plugin's poll function once.
func (h *Harness) Poll() (*hosted.Continuation, error) {
	return h.Job.Handle(h.RT.Context(), h.RT)
}

// MustPoll runs poll once, fails the test if it returned an error, and returns the delay
// it asked for.  A plugin that asked to be stopped yields a negative delay.
func (h *Harness) MustPoll() time.Duration {
	h.T.Helper()
	cont, err := h.Poll()
	if err != nil {
		h.T.Fatalf("poll failed: %v", err)
	}
	if cont == nil {
		return -1
	}
	return cont.Delay
}

// Drain polls for as long as the plugin asks to be polled again at once, which is how a
// plugin works through pages, and returns the number of polls it took and the delay the
// last one asked for.  The test fails on an error or if limit polls are not enough.
func (h *Harness) Drain(limit int) (polls int, delay time.Duration) {
	h.T.Helper()
	for polls < limit {
		polls++
		if delay = h.MustPoll(); delay != 0 {
			return
		}
	}
	h.T.Fatalf("plugin still wants to be polled at once after %d polls", limit)
	return
}
