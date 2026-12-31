/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package jsplugin runs hosted ingester plugins written in JavaScript.
//
// A plugin is a script and a manifest.  The script runs in a QuickJS engine that is
// itself WebAssembly running on wazero, one engine instance per plugin instance, and can
// reach nothing but the JavaScript language and the gw object: an HTTP client that only
// talks to the hosts its manifest names, the instance's state store, entries and logs,
// its own configuration, and the clock.  See plugin-runtime-plan.md at the top of the
// repository for the design and sdk/gravwell.d.ts for the API a plugin sees.
//
// The pieces, outermost first: a Host owns the compiled engine and is shared by every
// plugin in the process.  Load checks a manifest and the source it pins.  NewConfig
// checks an instance's configuration against the manifest.  Host.NewJob puts the two
// together into a Job, which implements hosted.Job, and Job.Ingester wraps it for a
// hosted.NativeRunner.
package jsplugin

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/quickjs"
)

const (
	defaultMemoryMB    = 64
	defaultMaxMemoryMB = 256
	defaultSlice       = 30 * time.Second
	defaultMaxSlice    = 5 * time.Minute
	defaultTick        = 10 * time.Minute
	defaultMaxTick     = time.Hour
)

// HostOptions sets the ceilings for every plugin a Host runs.  A manifest asks for
// resources and is given the lesser of what it asks for and what is set here.  The zero
// value is usable.
type HostOptions struct {
	// CacheDir is where the engine's compiled native code is kept between starts, see
	// quickjs.EngineConfig.  Empty compiles in memory at every start.
	CacheDir string
	// MaxMemoryMB is the most JavaScript heap a plugin may be given, and the hard
	// ceiling on an instance's linear memory.  Default 256.
	MaxMemoryMB int
	// DefaultMemoryMB is the heap a plugin gets when its manifest asks for none.
	// Default 64.
	DefaultMemoryMB int
	// MaxSlice is the longest a plugin's code may be allowed to run without returning
	// to the host.  Default 5 minutes.
	MaxSlice time.Duration
	// DefaultSlice is the slice a plugin gets when its manifest asks for none.
	// Default 30 seconds.
	DefaultSlice time.Duration
	// MaxTick is the longest one poll may be allowed to take.  Default 1 hour.
	MaxTick time.Duration
	// DefaultTick is the tick a plugin gets when its manifest asks for none.
	// Default 10 minutes.
	DefaultTick time.Duration

	// unsafeNoDeadline is for benchmarks, see quickjs.EngineConfig.UnsafeNoDeadline.
	unsafeNoDeadline bool
}

func (o *HostOptions) applyDefaults() {
	if o.MaxMemoryMB <= 0 {
		o.MaxMemoryMB = defaultMaxMemoryMB
	}
	o.MaxMemoryMB = max(o.MaxMemoryMB, MinMemoryMB)
	if o.DefaultMemoryMB <= 0 {
		o.DefaultMemoryMB = defaultMemoryMB
	}
	o.DefaultMemoryMB = max(min(o.DefaultMemoryMB, o.MaxMemoryMB), MinMemoryMB)
	if o.MaxSlice <= 0 {
		o.MaxSlice = defaultMaxSlice
	}
	if o.DefaultSlice <= 0 {
		o.DefaultSlice = defaultSlice
	}
	o.DefaultSlice = min(o.DefaultSlice, o.MaxSlice)
	if o.MaxTick <= 0 {
		o.MaxTick = defaultMaxTick
	}
	if o.DefaultTick <= 0 {
		o.DefaultTick = defaultTick
	}
	o.DefaultTick = min(o.DefaultTick, o.MaxTick)
}

// Host runs JavaScript plugins.  One Host is enough for a process: it holds the compiled
// engine, and every Job it makes gets an engine instance of its own.
type Host struct {
	engine *quickjs.Engine
	opts   HostOptions
}

// NewHost compiles the engine, which takes a few hundred milliseconds unless a
// compilation cache is warm.
func NewHost(ctx context.Context, opts HostOptions) (*Host, error) {
	opts.applyDefaults()
	// the hard ceiling sits above the largest heap a plugin may be given: the engine's
	// own code and stack, and the copies made while a value crosses the boundary, live
	// in the same linear memory as the heap but are not counted against it
	pages := min(uint64(opts.MaxMemoryMB)*16*3/2, 65536)
	eng, err := quickjs.NewEngine(ctx, quickjs.EngineConfig{
		CacheDir:         opts.CacheDir,
		MaxMemoryPages:   uint32(pages),
		UnsafeNoDeadline: opts.unsafeNoDeadline,
	})
	if err != nil {
		return nil, err
	}
	return &Host{engine: eng, opts: opts}, nil
}

// Close releases the engine.  Every Job made from the host is dead afterwards.
func (h *Host) Close() error {
	if h == nil || h.engine == nil {
		return nil
	}
	return h.engine.Close(context.Background())
}

// InstanceOptions is what the operator of the runner decides about one plugin instance.
type InstanceOptions struct {
	// HTTP is the operator's side of the HTTP policy.
	HTTP HTTPOptions
}

// limits are a plugin instance's resource limits once the manifest's requests have been
// held against the host's ceilings.
type limits struct {
	memory uint64
	slice  time.Duration
	tick   time.Duration
}

func (h *Host) limitsFor(m *Manifest) (l limits) {
	mb := h.opts.DefaultMemoryMB
	if m.Limits.MemoryMB > 0 {
		mb = min(m.Limits.MemoryMB, h.opts.MaxMemoryMB)
	}
	l.memory = uint64(mb) << 20
	l.slice = h.opts.DefaultSlice
	if m.Limits.SliceSeconds > 0 {
		l.slice = min(time.Duration(m.Limits.SliceSeconds)*time.Second, h.opts.MaxSlice)
	}
	l.tick = h.opts.DefaultTick
	if m.Limits.TickSeconds > 0 {
		l.tick = min(time.Duration(m.Limits.TickSeconds)*time.Second, h.opts.MaxTick)
	}
	return
}

// NewJob builds the job for one configured instance of a plugin.  name is the name the
// instance was configured under.  The plugin is loaded into a fresh engine instance here,
// so a script that does not parse, throws while loading or never registers is refused
// now instead of at the first poll.
func (h *Host) NewJob(ctx context.Context, p *Plugin, cfg *Config, name string, opts InstanceOptions) (*Job, error) {
	j, err := h.newJob(p, cfg, name, opts)
	if err != nil {
		return nil, err
	}
	// The plugin is loaded once here to find out whether it loads, and the instance is
	// given straight back.  A job may be built and never run, and nothing would ever
	// release an instance it was still holding; the first poll loads the plugin again.
	g, err := j.load(ctx)
	if err != nil {
		j.http.close()
		return nil, fmt.Errorf("%s plugin %s failed to load: %w", p.Manifest.Kind, name, err)
	}
	g.inst.Close(ctx)
	return j, nil
}

// CheckSource finds out whether a plugin's script parses, without running any of it.
// Whether it also loads depends on the configuration it is given, see NewJob.
func (h *Host) CheckSource(ctx context.Context, p *Plugin) error {
	if h == nil || h.engine == nil {
		return errors.New("host is not ready")
	} else if p == nil || p.Manifest == nil {
		return errors.New("nil plugin")
	}
	l := h.limitsFor(p.Manifest)
	inst, err := h.engine.NewInstance(ctx, quickjs.InstanceConfig{MemoryLimit: l.memory})
	if err != nil {
		return err
	}
	defer inst.Close(context.Background())
	ctx, cancel := context.WithTimeout(ctx, l.slice)
	defer cancel()
	if err = inst.Compile(ctx, p.Manifest.Kind+`.js`, p.Source); err != nil {
		return fmt.Errorf("the script does not compile: %w", describeScriptError(err))
	}
	return nil
}

// newJob is NewJob without loading the plugin to see whether it loads.
func (h *Host) newJob(p *Plugin, cfg *Config, name string, opts InstanceOptions) (*Job, error) {
	if h == nil || h.engine == nil {
		return nil, errors.New("host is not ready")
	} else if p == nil || p.Manifest == nil {
		return nil, errors.New("nil plugin")
	} else if cfg == nil {
		return nil, errors.New("nil config")
	} else if cfg.manifest.Digest() != p.Manifest.Digest() {
		return nil, errors.New("config was built against a different manifest")
	} else if name == `` {
		return nil, errors.New("missing instance name")
	}
	hc, err := newHTTPClient(cfg, opts.HTTP)
	if err != nil {
		return nil, fmt.Errorf("%s plugin %s: %w", p.Manifest.Kind, name, err)
	}
	return &Job{
		host:   h,
		plugin: p,
		cfg:    cfg,
		name:   name,
		http:   hc,
		limits: h.limitsFor(p.Manifest),
	}, nil
}

// Builder adapts a plugin instance to the shape the hosted runner builds ingesters from,
// plugins.IngesterBuilder, so that a JavaScript plugin is created and run exactly the
// way a native one is.
type Builder struct {
	host   *Host
	plugin *Plugin
	cfg    *Config
	name   string
	opts   InstanceOptions
}

// NewBuilder returns the builder for one configured instance of a plugin.
func (h *Host) NewBuilder(p *Plugin, cfg *Config, name string, opts InstanceOptions) *Builder {
	return &Builder{host: h, plugin: p, cfg: cfg, name: name, opts: opts}
}

func (b *Builder) UUID() uuid.UUID { return b.cfg.UUID() }
func (b *Builder) Kind() string    { return b.plugin.Manifest.Kind }
func (b *Builder) ID() string      { return b.plugin.Manifest.ID }
func (b *Builder) Version() string { return b.plugin.Manifest.Version }
func (b *Builder) Config() any     { return b.cfg }

// Build returns the plugin as an ingester.  syncFn is called after every clean poll to
// flush state to disk.
//
// The script is not evaluated here.  A runner builds every ingester it has from the one
// goroutine that also starts, reloads and stops them, and a script may take as long to
// load as its time limit lets it.  It is loaded by the first poll, in the ingester's own
// goroutine and under the ingester's own context, where a failure is that ingester's
// alone and is tried again.  NewJob is the way to find out beforehand.
func (b *Builder) Build(_ hosted.TagNegotiator, syncFn func() error) (hosted.Ingester, error) {
	j, err := b.host.newJob(b.plugin, b.cfg, b.name, b.opts)
	if err != nil {
		return nil, err
	}
	return j.Ingester(syncFn), nil
}
