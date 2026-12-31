/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package delivery is the ingester's side of plugins that arrive from a webserver: it
// decides whether one may be run, keeps the ones that may, and describes them to the
// dynamic configuration manager as kinds.
//
// Nothing a webserver sends is believed.  A plugin is run only when every one of these
// holds, checked in this order and before any of its source is evaluated:
//
//  1. its manifest hashes to the digest that was asked for;
//  2. its signature is one the ingester's own configuration file trusts, or that file
//     says unsigned plugins are allowed;
//  3. its source is the one its manifest pins;
//  4. its manifest is valid, is for the kind and API it was offered as, and can be a
//     config section.
//
// Last, where whoever made the Loader gave it an engine to ask, its source has to parse.
//
// A Loader holds no engine of its own, see Options.CheckSource and Options.CheckConfig.
// The checks above and describing a configuration need none, which is what lets them be
// tested, and a refusal be reported, without one.
package delivery

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

const (
	dirMode  = 0700
	fileMode = 0600

	// indexName lists what the last Sync left loaded, which is what a start with no
	// webserver loads again.
	indexName = `current.json`

	// retryRefused is how long a plugin or a configuration that was refused stays refused
	// without being looked at again.  What decided it does not change by itself, so this
	// only bounds how long a refusal outlives a cause that was the host's and has passed.
	retryRefused = 15 * time.Minute
)

// ErrTag refuses a configuration that would have a delivered plugin write to a tag the
// ingester's operator did not allow one to.
var ErrTag = errors.New("a delivered plugin may not write to that tag")

// Options is how an ingester's own configuration bears on delivered plugins.  All of it
// comes from the ingester's configuration file.
type Options struct {
	// Dir is where accepted plugins are kept between starts.  It is created readable by
	// its owner alone.
	Dir string
	// Trust is whose plugins are run, see bundle.Trust.
	Trust bundle.Trust
	// TagPrefixes, when any are given, are the only beginnings a tag written by a
	// delivered plugin may have.
	TagPrefixes []string

	// CheckSource asks the engine whether a plugin's source parses.  It is asked about a
	// plugin that was just fetched and has passed every other check, so that a version
	// which cannot run is refused while the version before it is still there to go on with.
	// Nil accepts a plugin without asking.
	CheckSource func(p *jsplugin.Plugin) error
	// CheckConfig asks the engine to load a plugin with one configuration, which is the
	// only way to find out what the plugin's own source refuses.  name is the name it is
	// configured under.  Nil leaves that to be found out when the configuration is run.
	CheckConfig func(ctx context.Context, p *jsplugin.Plugin, cfg *jsplugin.Config, name string) error
}

// Loaded is a plugin that passed every check.
type Loaded struct {
	Plugin  *jsplugin.Plugin
	Info    dynamic.PluginInfo
	Verdict bundle.Verdict
}

// Loader implements dynamic.PluginLoader for JavaScript plugins.
type Loader struct {
	opts Options

	mtx    sync.Mutex
	loaded map[string]Loaded // by kind
	// refused is what was fetched and turned down, by the offer it came with.  It is not
	// fetched again until the offer changes, as it does when a signature is added, or
	// retryRefused has gone by.
	refused map[dynamic.PluginInfo]refusal

	// tried is what CheckConfig last said of each configuration.  It has a lock of its own,
	// which is never held while the engine is asked: loading a plugin can take a while.
	tryMtx sync.Mutex
	tried  map[uuid.UUID]trial

	now func() time.Time
}

// refusal is why something was turned down, and when.
type refusal struct {
	err error
	at  time.Time
}

// trial is one answer from CheckConfig and everything it was asked about.
type trial struct {
	refusal
	digest string
	name   string
	cfg    *jsplugin.Config
}

var _ dynamic.PluginLoader = (*Loader)(nil)

// NewLoader prepares the cache directory.  Nothing is loaded until Cached or Sync.
func NewLoader(opts Options) (*Loader, error) {
	if opts.Dir == `` {
		return nil, errors.New("no directory to keep plugins in")
	}
	if slices.Contains(opts.TagPrefixes, ``) {
		return nil, errors.New("an empty tag prefix would allow every tag")
	}
	if err := os.MkdirAll(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("failed to create the plugin directory %w", err)
	}
	// MkdirAll leaves a directory that already existed as it found it
	if err := os.Chmod(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("failed to restrict the plugin directory %w", err)
	}
	return &Loader{
		opts:    opts,
		loaded:  map[string]Loaded{},
		refused: map[dynamic.PluginInfo]refusal{},
		tried:   map[uuid.UUID]trial{},
		now:     time.Now,
	}, nil
}

// Engine and APIs are what this loader's plugins are written for.
func (l *Loader) Engine() string { return manifest.Engine }
func (l *Loader) APIs() []int    { return []int{manifest.APIVersion} }

// Plugin is the loaded plugin for a kind.
func (l *Loader) Plugin(kind string) (Loaded, bool) {
	l.mtx.Lock()
	defer l.mtx.Unlock()
	ld, ok := l.loaded[kind]
	return ld, ok
}

// Config turns a configuration of a plugin kind, as the dynamic configuration manager
// loaded it, into the configuration the plugin runs with.  It applies every check the
// plugin's manifest and the ingester's tag restriction make.
func (l *Loader) Config(kind string, cfg any) (*jsplugin.Config, error) {
	ld, ok := l.Plugin(kind)
	if !ok {
		return nil, fmt.Errorf("no plugin is loaded for kind %s", kind)
	}
	return l.config(ld.Plugin.Manifest, cfg)
}

func (l *Loader) config(m *manifest.Manifest, cfg any) (*jsplugin.Config, error) {
	c, err := jsplugin.ConfigFromStruct(m, cfg)
	if err != nil {
		return nil, err
	}
	if err = l.checkTags(c.Tags()); err != nil {
		return nil, err
	}
	return c, nil
}

// checkTags holds a configuration's tags to the prefixes the operator allowed.
func (l *Loader) checkTags(tags []string) error {
	if len(l.opts.TagPrefixes) == 0 {
		return nil
	}
	for _, tag := range tags {
		if !slices.ContainsFunc(l.opts.TagPrefixes, func(p string) bool { return strings.HasPrefix(tag, p) }) {
			return fmt.Errorf("%w: %q does not start with any of %s", ErrTag, tag, strings.Join(l.opts.TagPrefixes, `, `))
		}
	}
	return nil
}

// path is where a plugin version is kept.  The name is the digest and nothing a webserver
// or a manifest chose: digest has been checked to be 64 hex digits by the time this is
// called.
func (l *Loader) path(digest string) string {
	return filepath.Join(l.opts.Dir, digest+bundle.Extension)
}

// accept runs every check on a package that is meant to be the version want names, and
// returns it loaded.
func (l *Loader) accept(want dynamic.PluginInfo, pkg bundle.Package) (ld Loaded, err error) {
	if !dynamic.ValidPluginDigest(want.Digest) {
		return ld, errors.New("the plugin was offered with no digest")
	}
	// 1. it is the plugin that was asked for
	if subtle.ConstantTimeCompare([]byte(pkg.Digest()), []byte(want.Digest)) != 1 {
		return ld, fmt.Errorf("what was sent is plugin %s, %s was asked for", pkg.Digest(), want.Digest)
	}
	// 2. somebody this ingester trusts vouches for it
	if ld.Verdict, err = l.opts.Trust.Verify(pkg); err != nil {
		return ld, err
	}
	// 3. the source is the one the manifest pins, and 4. the manifest is a valid one
	m, err := pkg.Check()
	if err != nil {
		return ld, err
	}
	if m.Kind != want.Kind {
		return ld, fmt.Errorf("the plugin is for kind %s, it was offered as %s", m.Kind, want.Kind)
	} else if !slices.Contains(l.APIs(), m.API) {
		return ld, fmt.Errorf("the plugin is written for API %d, which this ingester does not have", m.API)
	}
	ld.Plugin = &jsplugin.Plugin{Manifest: m, Source: string(pkg.Source)}
	if ld.Info, _, _, err = pkg.Info(m); err != nil {
		return ld, err
	}
	return ld, nil
}

// kind describes a loaded plugin to the dynamic configuration manager.
func (l *Loader) kind(ld Loaded) (pk dynamic.PluginKind, err error) {
	m := ld.Plugin.Manifest
	if pk.Definition, err = m.RunnerDefinition(); err != nil {
		return pk, err
	}
	// a description: the manifest's defaults are applied when a configuration is built,
	// they are not what a field is offered as
	for i := range pk.Definition.Variables {
		pk.Definition.Variables[i].Value = nil
	}
	md := dynamic.RunnerMetadata{}
	if pk.Definition.Metadata != nil {
		md = *pk.Definition.Metadata
	}
	md.Version = ld.Info.CanonicalVersion()
	md.Plugin = &dynamic.PluginSource{ID: ld.Info.ID, Digest: ld.Info.Digest}
	pk.Definition.Metadata = &md
	pk.Prototype = m.ConfigPrototype()
	pk.Verify = func(cfg any) error {
		_, err := l.config(m, cfg)
		return err
	}
	if l.opts.CheckConfig != nil {
		pk.Try = func(ctx context.Context, name string, cfg any) error {
			c, err := l.config(m, cfg)
			if err != nil {
				return err
			}
			return l.try(ctx, ld, c, name)
		}
	}
	return pk, nil
}

// try asks the engine about a configuration, unless it was already asked about exactly
// this one.  A manager asks at every poll about every configuration it is sent, and
// loading a plugin each time would cost more than running it.
func (l *Loader) try(ctx context.Context, ld Loaded, c *jsplugin.Config, name string) error {
	id, digest := c.UUID(), ld.Info.Digest
	l.tryMtx.Lock()
	last, ok := l.tried[id]
	l.tryMtx.Unlock()
	if ok && last.digest == digest && last.name == name && last.cfg.Equal(c) &&
		(last.err == nil || l.now().Sub(last.at) < retryRefused) {
		return last.err
	}
	err := l.opts.CheckConfig(ctx, ld.Plugin, c, name)
	if ctx.Err() != nil {
		return nil // stopped before there was an answer, which is no reason to refuse it
	}
	l.tryMtx.Lock()
	l.tried[id] = trial{err: err, at: l.now(), digest: digest, name: name, cfg: c}
	l.tryMtx.Unlock()
	return err
}

// forget drops the answers about plugin versions that are no longer loaded, and refusals
// of offers that are no longer made.  The caller holds the lock.
func (l *Loader) forget(wanted []dynamic.PluginInfo, keep map[string]bool) {
	for offer := range l.refused {
		if !slices.Contains(wanted, offer) {
			delete(l.refused, offer)
		}
	}
	l.tryMtx.Lock()
	defer l.tryMtx.Unlock()
	for id, tr := range l.tried {
		if !keep[tr.digest] {
			delete(l.tried, id)
		}
	}
}

// status is what is reported about one plugin.
func status(want dynamic.PluginInfo, ld Loaded, err error) dynamic.PluginStatus {
	st := dynamic.PluginStatus{PluginInfo: want, KeyID: ld.Verdict.KeyID}
	if err != nil {
		st.State, st.Error = dynamic.PluginRefused, err.Error()
		return st
	}
	st.PluginInfo = ld.Info
	st.State, st.Trusted = dynamic.PluginLoaded, ld.Verdict.Trusted
	return st
}

// Sync makes the loader hold the plugins in wanted and no others, see
// dynamic.PluginLoader.  A plugin already kept from an earlier Sync is read from disk and
// checked again rather than fetched; one that is not, or that no longer checks out, is
// fetched.  What is no longer wanted is removed from disk.
//
// A version that is refused, or that could not be fetched, does not take the version
// before it down with it.  While the kind is still offered, the version already loaded
// goes on being run and is reported as loaded beside the refusal.  It passed every check
// itself, and the alternative is that one upload signed with the wrong key, or one failed
// fetch, stops every runner of the kind.
func (l *Loader) Sync(wanted []dynamic.PluginInfo, fetch func(digest string) (dynamic.PluginPackage, error)) (kinds []dynamic.PluginKind, statuses []dynamic.PluginStatus) {
	l.mtx.Lock()
	defer l.mtx.Unlock()

	next := map[string]Loaded{}
	keep := map[string]bool{}
	for _, want := range wanted {
		ld, err := l.obtain(want, fetch)
		if err == nil {
			if _, dup := next[want.Kind]; dup {
				err = fmt.Errorf("two plugins were offered for kind %s", want.Kind)
			}
		}
		var pk dynamic.PluginKind
		if err == nil {
			pk, err = l.kind(ld)
		}
		if err != nil {
			old, running := l.loaded[want.Kind]
			_, taken := next[want.Kind]
			oldKind, kerr := dynamic.PluginKind{}, error(nil)
			if running && !taken {
				oldKind, kerr = l.kind(old)
			}
			if !running || taken || kerr != nil {
				statuses = append(statuses, status(want, ld, err))
				continue
			}
			// the version that was wanted may be the one that is running, with only its
			// file or the webserver out of reach: then there is nothing to report refused
			if old.Info.Digest != want.Digest {
				statuses = append(statuses, status(want, ld, err))
			}
			ld, pk, err = old, oldKind, nil
		}
		statuses = append(statuses, status(ld.Info, ld, nil))
		next[want.Kind], keep[ld.Info.Digest] = ld, true
		kinds = append(kinds, pk)
	}
	l.loaded = next
	l.prune(keep)
	l.forget(wanted, keep)
	l.writeIndex()
	return
}

// obtain gets a wanted plugin from disk if it is there and good, and otherwise from the
// webserver, keeping it if it passes.
func (l *Loader) obtain(want dynamic.PluginInfo, fetch func(string) (dynamic.PluginPackage, error)) (ld Loaded, err error) {
	if !dynamic.ValidPluginDigest(want.Digest) {
		return ld, errors.New("the plugin was offered with no digest")
	}
	if pkg, rerr := l.read(want.Digest); rerr == nil {
		if ld, err = l.accept(want, pkg); err == nil {
			return ld, nil
		}
		// what is on disk no longer passes.  If that is the signature, the copy the
		// webserver holds may have been signed since, so it is worth asking again.
	}
	if fetch == nil {
		if err == nil {
			err = errors.New("the plugin is not held and there is no webserver to fetch it from")
		}
		return ld, err
	}
	if r, ok := l.refused[want]; ok && l.now().Sub(r.at) < retryRefused {
		return ld, r.err
	}
	sent, ferr := fetch(want.Digest)
	if ferr != nil {
		return ld, fmt.Errorf("failed to fetch the plugin %w", ferr)
	}
	// from here on it is the plugin itself that is turned down, and fetching the same one
	// again would end the same way
	defer func() {
		if err != nil {
			l.refused[want] = refusal{err: err, at: l.now()}
		}
	}()
	// bounded before anything is done with it
	if total := len(sent.Manifest) + len(sent.Source) + len(sent.Signature); total > bundle.MaxSize {
		return ld, fmt.Errorf("%w: what was sent is %d bytes, the limit is %d", bundle.ErrTooLarge, total, bundle.MaxSize)
	}
	pkg := bundle.FromWire(sent)
	if ld, err = l.accept(want, pkg); err != nil {
		return ld, err
	}
	if l.opts.CheckSource != nil {
		if err = l.opts.CheckSource(ld.Plugin); err != nil {
			return ld, err
		}
	}
	delete(l.refused, want)
	// A plugin that cannot be kept is still good and still loaded, it just will not
	// survive a restart without the webserver.  That is not worth refusing it over.
	_ = l.write(want.Digest, pkg)
	return ld, nil
}

// read loads a kept plugin version.  The archive is read into memory and never unpacked.
func (l *Loader) read(digest string) (pkg bundle.Package, err error) {
	fi, err := os.Lstat(l.path(digest))
	if err != nil {
		return pkg, err
	} else if !fi.Mode().IsRegular() {
		return pkg, errors.New("not a regular file")
	} else if fi.Size() > bundle.MaxSize {
		return pkg, bundle.ErrTooLarge
	}
	archive, err := os.ReadFile(l.path(digest))
	if err != nil {
		return pkg, err
	}
	pkg, _, err = bundle.Open(archive)
	return pkg, err
}

// write keeps a plugin version, as one archive, readable by its owner alone.  It is
// written beside its final name and renamed, so a reader never sees half of one.
func (l *Loader) write(digest string, pkg bundle.Package) error {
	archive, err := pkg.Pack()
	if err != nil {
		return err
	}
	return writeFile(l.path(digest), archive)
}

func writeFile(pth string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(pth), `.tmp-*`)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once it has been renamed
	if err = tmp.Chmod(fileMode); err == nil {
		_, err = tmp.Write(data)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), pth)
}

// prune removes every kept plugin that is not in keep, and anything half written.
func (l *Loader) prune(keep map[string]bool) {
	dents, err := os.ReadDir(l.opts.Dir)
	if err != nil {
		return
	}
	for _, dent := range dents {
		name := dent.Name()
		digest, isPlugin := strings.CutSuffix(name, bundle.Extension)
		if (isPlugin && !keep[digest]) || strings.HasPrefix(name, `.tmp-`) {
			os.Remove(filepath.Join(l.opts.Dir, name))
		}
	}
}

// index is what current.json holds.
type index struct {
	Plugins []dynamic.PluginInfo `json:"plugins"`
}

// writeIndex records what is loaded, for Cached.  The caller holds the lock.
func (l *Loader) writeIndex() {
	var idx index
	for _, ld := range l.loaded {
		idx.Plugins = append(idx.Plugins, ld.Info)
	}
	slices.SortFunc(idx.Plugins, func(a, b dynamic.PluginInfo) int { return strings.Compare(a.Kind, b.Kind) })
	if blob, err := json.Marshal(idx); err == nil {
		writeFile(filepath.Join(l.opts.Dir, indexName), blob)
	}
}

// Cached loads what the last Sync left on disk, checking each plugin again against the
// ingester's configuration as it is now, see dynamic.PluginLoader.  A plugin that no
// longer passes, because the key that signed it is no longer listed for one, is refused
// and stays refused until a webserver is asked.
//
// The index only says what to look for.  It is a file in a directory this process owns,
// and a plugin it names still has to hash to the digest it is named by and pass every
// other check before it is run.
func (l *Loader) Cached() (kinds []dynamic.PluginKind, statuses []dynamic.PluginStatus) {
	blob, err := os.ReadFile(filepath.Join(l.opts.Dir, indexName))
	if err != nil {
		return nil, nil
	}
	var idx index
	if err = json.Unmarshal(blob, &idx); err != nil {
		return nil, nil
	}
	l.mtx.Lock()
	defer l.mtx.Unlock()
	next := map[string]Loaded{}
	for _, want := range idx.Plugins {
		ld, err := l.obtain(want, nil)
		if err == nil {
			if _, dup := next[want.Kind]; dup {
				err = fmt.Errorf("two plugins are kept for kind %s", want.Kind)
			}
		}
		var pk dynamic.PluginKind
		if err == nil {
			pk, err = l.kind(ld)
		}
		statuses = append(statuses, status(want, ld, err))
		if err != nil {
			continue
		}
		next[want.Kind] = ld
		kinds = append(kinds, pk)
	}
	l.loaded = next
	return
}
