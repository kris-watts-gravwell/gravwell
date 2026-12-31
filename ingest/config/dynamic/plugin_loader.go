/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package dynamic

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"unicode"
	"uuid"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/ingest/config"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// This file is the ingester's half of delivered plugins as far as configuration goes: a
// manager asks its webserver which plugins it should hold, hands the list to whatever
// runs plugins, and registers the kinds that come back exactly as it registers the kinds
// compiled into the ingester.  From there a runner of a plugin kind is a runner like any
// other: validated, written to the storage directory, reported on.
//
// What a plugin is, whether one is trusted, and how one is run are not this package's
// business.  They belong to the PluginLoader.

// PluginKind is a kind an ingester runs from a delivered plugin.
type PluginKind struct {
	// Definition is the kind as the plugin's manifest describes it.  Its metadata's
	// Plugin says which version of which plugin this is.
	Definition RunnerDefinition

	// Prototype is a value of the struct type one configuration of the kind is loaded
	// into, the plugin's counterpart to a compiled-in plugin's config struct.
	Prototype any

	// Verify is the plugin's word on a loaded configuration, given a pointer to a filled
	// in Prototype.  It stands where a compiled-in config's Verify method stands: a
	// struct made at runtime has no methods to carry one.
	Verify func(cfg any) error

	// Try is what only running the plugin can say about a configuration Verify passed: it
	// loads the plugin with it.  It may be nil.  It runs plugin code and can take as long
	// as that code is allowed to, so it is asked where a definition arrives from a
	// webserver, on the goroutine that talks to one and with no lock held, and never by
	// Load, which an ingester calls from its main loop.  When ctx ends before there is an
	// answer the answer is nil.
	Try func(ctx context.Context, name string, cfg any) error
}

// PluginLoader is whatever runs delivered plugins for an ingester.  A manager given one
// asks its webserver for plugins; a manager given none never mentions them.
type PluginLoader interface {
	// Engine and APIs say what can be run, in the terms a plugin is written for.  A
	// webserver offers only plugins that match.
	Engine() string
	APIs() []int

	// Sync makes the loader hold the plugins in wanted and no others, fetching what it
	// does not have with fetch, and says what became of each one.  Everything about
	// whether a plugin is acceptable is decided in here and against the ingester's own
	// configuration: fetch returns bytes from a webserver and none of them are believed.
	//
	// kinds are the plugins that are ready to run.  statuses has one entry for every
	// plugin in wanted, loaded or refused with the reason.  A loader that refuses a new
	// version of a plugin it is already running keeps the version it has, and reports
	// that one as loaded as well.
	Sync(wanted []PluginInfo, fetch func(digest string) (PluginPackage, error)) (kinds []PluginKind, statuses []PluginStatus)

	// Cached is Sync with nobody to ask: what the last Sync left the loader holding,
	// checked again.  It is how an ingester that starts with its webserver unreachable
	// still runs the plugins its stored configurations need.
	Cached() (kinds []PluginKind, statuses []PluginStatus)
}

// PluginRunner is one configuration of a plugin kind, loaded from the storage directory.
type PluginRunner struct {
	Kind string
	Name string
	UUID uuid.UUID
	// Config is a pointer to a filled in value of the kind's Prototype type, already
	// passed by the kind's Verify.
	Config any
}

// PluginBeatsCompiled is the rule for an ingester that has a kind compiled in and is
// offered a plugin of the same name: the plugin is run only when its version is strictly
// higher.  At the same version, or a lower one, the compiled-in code runs.  A compiled-in
// plugin that declares no version counts as 0.0.0.
func PluginBeatsCompiled(plugin, compiled types.CanonicalVersion) bool {
	return compiled.Compare(plugin) > 0
}

// pluginState is what a manager holds about delivered plugins.  It is guarded by the
// embedded NopManager's mutex, with the kind list it changes.
type pluginState struct {
	loader PluginLoader

	// kinds are the plugin kinds currently registered, by kind.
	kinds map[string]PluginKind
	// shadowed are the compiled-in kinds a plugin of a higher version has taken the place
	// of.  They are kept so that the compiled-in kind comes back when the plugin goes.
	shadowed map[string]registeredKind
	// statuses is what became of every plugin the webserver last offered.
	statuses []PluginStatus
	// runners are the configurations of plugin kinds found at the last Load.
	runners []PluginRunner
	// refusedOnce stops a webserver that holds no plugins from being logged every poll.
	refusedOnce bool
	// lostKind says a plugin kind has been withdrawn since the last poll that asked for
	// runners, see refresh.
	lostKind bool
}

// SetPluginLoader gives the manager something that runs delivered plugins, and registers
// whatever it can already run from its cache.  Call it after the compiled-in kinds are
// registered, so the version rule has something to compare against, and before Load, so
// that configurations of a cached plugin's kind have a kind to be loaded as.
func (dcm *DynamicConfigManager) SetPluginLoader(l PluginLoader) error {
	if l == nil {
		return errors.New("nil plugin loader")
	} else if l.Engine() == `` || len(l.APIs()) == 0 {
		return errors.New("plugin loader names no engine and API")
	}
	dcm.mtx.Lock()
	if dcm.plug.loader != nil {
		dcm.mtx.Unlock()
		return errors.New("a plugin loader is already set")
	}
	dcm.plug.loader = l
	dcm.mtx.Unlock()

	kinds, statuses := l.Cached()
	dcm.mtx.Lock()
	compiled := dcm.compiledVersionsLocked()
	dcm.mtx.Unlock()
	kinds = supersedeCached(kinds, statuses, compiled)
	dcm.applyPlugins(kinds, statuses)
	return nil
}

// supersedeCached holds plugins that were kept from an earlier run to the rule offered
// ones are held to, see supersede.  The ingester may have been upgraded since and now have
// the kind compiled in at a version that is equal or higher.  The kinds that lose are left
// out of what is returned, and their entries in statuses say so.
func supersedeCached(kinds []PluginKind, statuses []PluginStatus, compiled map[string]types.CanonicalVersion) (keep []PluginKind) {
	for _, pk := range kinds {
		var v types.CanonicalVersion
		if pk.Definition.Metadata != nil {
			v = pk.Definition.Metadata.Version
		}
		cv, ok := compiled[pk.Definition.Kind]
		if !ok || PluginBeatsCompiled(v, cv) {
			keep = append(keep, pk)
			continue
		}
		digest := pluginDigest(pk.Definition)
		for i := range statuses {
			if statuses[i].Kind == pk.Definition.Kind && statuses[i].Digest == digest {
				_, lost := supersede([]PluginInfo{statuses[i].PluginInfo}, compiled)
				if len(lost) == 1 {
					statuses[i] = lost[0]
				}
			}
		}
	}
	return
}

// SetPluginLoader on a manager that talks to no webserver is refused: there is nobody to
// be delivered a plugin by.
func (n *NopManager) SetPluginLoader(PluginLoader) error {
	return errors.New("dynamic configuration is off, delivered plugins need it")
}

// PluginRunners is the configurations of plugin kinds found at the last Load.
func (dcm *DynamicConfigManager) PluginRunners() []PluginRunner {
	dcm.mtx.Lock()
	defer dcm.mtx.Unlock()
	return slices.Clone(dcm.plug.runners)
}

// PluginRunners on a manager with no webserver is always empty.
func (n *NopManager) PluginRunners() []PluginRunner { return nil }

// pluginReport is what this ingester says about delivered plugins when it registers, or
// nil when it does not take them.
func (dcm *DynamicConfigManager) pluginReport() *PluginReport {
	dcm.mtx.Lock()
	defer dcm.mtx.Unlock()
	if dcm.plug.loader == nil {
		return nil
	}
	return &PluginReport{
		Engine:  dcm.plug.loader.Engine(),
		APIs:    slices.Clone(dcm.plug.loader.APIs()),
		Plugins: slices.Clone(dcm.plug.statuses),
	}
}

// compiledVersionsLocked is the version of every compiled-in kind, including the ones a
// plugin currently stands in for.  The caller holds the lock.
func (dcm *DynamicConfigManager) compiledVersionsLocked() map[string]types.CanonicalVersion {
	out := map[string]types.CanonicalVersion{}
	version := func(rd RunnerDefinition) (v types.CanonicalVersion) {
		if rd.Metadata != nil {
			v = rd.Metadata.Version
		}
		return
	}
	for _, rk := range dcm.Available {
		if _, plugin := dcm.plug.kinds[rk.Kind]; !plugin {
			out[rk.Kind] = version(rk.RunnerDefinition)
		}
	}
	for kind, rk := range dcm.plug.shadowed {
		out[kind] = version(rk.RunnerDefinition)
	}
	return out
}

// supersede splits offered plugins into the ones to load and the ones this ingester will
// not run because it has the kind compiled in at a version that is equal or higher.
func supersede(offered []PluginInfo, compiled map[string]types.CanonicalVersion) (wanted []PluginInfo, superseded []PluginStatus) {
	for _, pi := range offered {
		if cv, ok := compiled[pi.Kind]; ok && !PluginBeatsCompiled(pi.CanonicalVersion(), cv) {
			st := PluginStatus{PluginInfo: pi, State: PluginSuperseded}
			if cv.Enabled() {
				st.CompiledVersion = cv.String()
			}
			superseded = append(superseded, st)
			continue
		}
		wanted = append(wanted, pi)
	}
	return
}

// pluginField is the Go struct field a kind's config section is loaded through.  gcfg
// matches a section to a field by name, so the kind has to be able to be one.
func pluginField(kind string) (string, error) {
	if kind == `` || !unicode.IsLetter(rune(kind[0])) {
		return ``, fmt.Errorf("kind %q cannot be a config section, it has to start with a letter", kind)
	}
	return strings.ToUpper(kind[:1]) + strings.ReplaceAll(kind[1:], `-`, `_`), nil
}

// applyPlugins makes the registered plugin kinds exactly the ones given, and reports
// whether anything a webserver or the ingester's runtime would care about changed.
//
// A plugin kind takes the place of a compiled-in kind of the same name, which the caller
// has already established it outranks, and the compiled-in kind comes back when the
// plugin goes.  A kind whose definition or prototype cannot be used is turned into a
// refusal rather than registered.
func (dcm *DynamicConfigManager) applyPlugins(kinds []PluginKind, statuses []PluginStatus) (changed bool) {
	dcm.mtx.Lock()
	defer dcm.mtx.Unlock()

	// the compiled-in kinds come back first, so the new set is laid over a clean list
	before := map[string]string{}
	for kind, pk := range dcm.plug.kinds {
		before[kind] = pluginDigest(pk.Definition)
	}
	dcm.Available = slices.DeleteFunc(dcm.Available, func(rk registeredKind) bool {
		_, plugin := dcm.plug.kinds[rk.Kind]
		return plugin
	})
	for _, rk := range dcm.plug.shadowed {
		dcm.Available = append(dcm.Available, rk)
	}
	dcm.plug.kinds, dcm.plug.shadowed = map[string]PluginKind{}, map[string]registeredKind{}

	after := map[string]string{}
	refuse := func(pk PluginKind, err error) {
		digest := pluginDigest(pk.Definition)
		for i := range statuses {
			if statuses[i].Digest == digest && statuses[i].Kind == pk.Definition.Kind {
				statuses[i].State, statuses[i].Error = PluginRefused, err.Error()
				return
			}
		}
	}
	for _, pk := range kinds {
		rd := pk.Definition
		rd.Name, rd.UUID, rd.Assigned, rd.CredentialID = ``, uuid.Nil(), nil, uuid.Nil()
		typ := derefType(reflect.TypeOf(pk.Prototype))
		switch {
		case pluginDigest(rd) == ``:
			refuse(pk, errors.New("the loader did not say which plugin version this is"))
			continue
		case typ == nil || typ.Kind() != reflect.Struct:
			refuse(pk, errors.New("the plugin has no configuration type"))
			continue
		}
		if _, err := pluginField(rd.Kind); err != nil {
			refuse(pk, err)
			continue
		}
		if _, dup := dcm.plug.kinds[rd.Kind]; dup {
			refuse(pk, fmt.Errorf("two plugins were offered for kind %s", rd.Kind))
			continue
		}
		if i := slices.IndexFunc(dcm.Available, func(rk registeredKind) bool { return rk.Kind == rd.Kind }); i >= 0 {
			dcm.plug.shadowed[rd.Kind] = dcm.Available[i]
			// a webserver sees only the plugin's registration of the kind, so it is told
			// here that the kind has somewhere to run without the plugin
			var cv types.CanonicalVersion
			if md := dcm.Available[i].Metadata; md != nil {
				cv = md.Version
			}
			for j := range statuses {
				if statuses[j].Kind == rd.Kind && statuses[j].State == PluginLoaded {
					statuses[j].CompiledVersion = cv.String()
				}
			}
			dcm.Available = slices.Delete(dcm.Available, i, i+1)
		}
		dcm.Available = append(dcm.Available, registeredKind{RunnerDefinition: rd, typ: typ, verify: pk.Verify, try: pk.Try})
		dcm.plug.kinds[rd.Kind] = pk
		after[rd.Kind] = pluginDigest(rd)
	}
	// a stable order, so that two syncs which changed nothing compare equal
	sort.SliceStable(statuses, func(i, j int) bool {
		if statuses[i].Kind != statuses[j].Kind {
			return statuses[i].Kind < statuses[j].Kind
		}
		return statuses[i].Digest < statuses[j].Digest
	})
	changed = !mapsEqual(before, after) || !slices.Equal(dcm.plug.statuses, statuses)
	dcm.plug.statuses = statuses
	for kind := range before {
		if _, still := after[kind]; !still {
			dcm.plug.lostKind = true
		}
	}
	return
}

// lostLastKind reports, once, that a plugin kind was withdrawn and nothing is registered
// any more.
func (dcm *DynamicConfigManager) lostLastKind() bool {
	dcm.mtx.Lock()
	defer dcm.mtx.Unlock()
	lost := dcm.plug.lostKind && len(dcm.Available) == 0
	dcm.plug.lostKind = false
	return lost
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// pluginDigest is the plugin version a definition says it is run from, or nothing.
func pluginDigest(rd RunnerDefinition) string {
	if rd.Metadata == nil || rd.Metadata.Plugin == nil {
		return ``
	}
	return rd.Metadata.Plugin.Digest
}

// syncPlugins asks the webserver which plugins this ingester should hold and brings the
// loader and the registered kinds in line with the answer.  It reports whether anything
// changed, in which case the kinds have to be declared again and whatever runs the
// plugins has to look again.
//
// Only an answer changes anything.  A webserver that refuses the question, because it
// holds no plugins or predates them, or because it cannot check this ingester's credential
// just now, leaves what is loaded as it is: the same rule a refused poll follows.  A
// plugin stops being run when a webserver that was asked says it is no longer offered.
func (dcm *DynamicConfigManager) syncPlugins(sess *rpc.Session) (changed bool, err error) {
	dcm.mtx.Lock()
	loader := dcm.plug.loader
	compiled := dcm.compiledVersionsLocked()
	dcm.mtx.Unlock()
	if loader == nil {
		return false, nil
	}

	var list PluginList
	ctx, cf := context.WithTimeout(dcm.ctx, callTimeout)
	err = sess.Call(ctx, MethodListPlugins, ListPluginsRequest{Engine: loader.Engine(), APIs: loader.APIs()}, &list)
	cf()
	if err != nil {
		if !refused(err) {
			return false, err
		}
		dcm.mtx.Lock()
		first := !dcm.plug.refusedOnce
		dcm.plug.refusedOnce = true
		dcm.mtx.Unlock()
		if first {
			dcm.lgr.Warn("dynamic config: the webserver would not list plugins, keeping what is loaded", log.KVErr(err))
		}
		return false, nil
	}
	dcm.mtx.Lock()
	dcm.plug.refusedOnce = false
	dcm.mtx.Unlock()

	wanted, statuses := supersede(list.Plugins, compiled)
	fetch := func(digest string) (pkg PluginPackage, ferr error) {
		ctx, cf := context.WithTimeout(dcm.ctx, callTimeout)
		defer cf()
		ferr = sess.Call(ctx, MethodGetPlugin, GetPluginRequest{Digest: digest}, &pkg)
		return
	}
	kinds, loaded := loader.Sync(wanted, fetch)
	if changed = dcm.applyPlugins(kinds, append(statuses, loaded...)); changed {
		dcm.lgr.Info("dynamic config: delivered plugins changed", log.KV("offered", len(list.Plugins)), log.KV("loaded", len(kinds)))
	}
	return changed, nil
}

// loadPluginRunner reads one configuration file of a plugin kind into a value of the
// kind's prototype type, and asks the kind's Verify about it.
func loadPluginRunner(pk PluginKind, pth string) (name string, cfg any, err error) {
	field, err := pluginField(pk.Definition.Kind)
	if err != nil {
		return ``, nil, err
	}
	typ := derefType(reflect.TypeOf(pk.Prototype))
	if typ == nil || typ.Kind() != reflect.Struct {
		return ``, nil, errors.New("the plugin has no configuration type")
	}
	fi, err := os.Stat(pth)
	if err != nil {
		return ``, nil, err
	} else if fi.Size() > maxConfigBytes {
		return ``, nil, fmt.Errorf("configuration is %d bytes, over the %d byte limit", fi.Size(), maxConfigBytes)
	}
	blob, err := os.ReadFile(pth)
	if err != nil {
		return ``, nil, err
	}
	// struct{ Kind map[string]*T }, the shape gcfg maps a named section onto
	holder := reflect.New(reflect.StructOf([]reflect.StructField{{
		Name: field,
		Type: reflect.MapOf(reflect.TypeFor[string](), reflect.PointerTo(typ)),
	}}))
	if err = config.LoadConfigBytes(holder.Interface(), blob); err != nil {
		return ``, nil, err
	}
	set := holder.Elem().Field(0)
	if set.Len() != 1 {
		return ``, nil, fmt.Errorf("the file holds %d configurations, want 1", set.Len())
	}
	key := set.MapKeys()[0]
	cur := set.MapIndex(key)
	if cur.IsNil() {
		return ``, nil, errors.New("the file holds no configuration")
	}
	cfg = cur.Interface()
	if pk.Verify != nil {
		if err = safeVerify(pk.Verify, cfg); err != nil {
			return ``, nil, err
		}
	}
	return key.String(), cfg, nil
}

// safeVerify calls a plugin kind's Verify and turns a panic in it into a refusal: it is
// code this package does not own, run on whatever a webserver sent.
func safeVerify(verify func(any) error, cfg any) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("checking it panicked: %v", r)
		}
	}()
	return verify(cfg)
}

// triedConfig is what a plugin's own code said about one definition, and which version of
// the plugin said it.
type triedConfig struct {
	digest string
	err    error
}

// tryRunners asks the plugins about the definitions of their kinds, see PluginKind.Try.
// The caller must not hold the lock.  A definition with no entry in the answer is one no
// plugin was asked about, because its kind has no such check or because it is already
// refused by a check that needs no code to be run.
func (dcm *DynamicConfigManager) tryRunners(remote []RunnerDefinition) map[uuid.UUID]triedConfig {
	kinds := map[string]registeredKind{}
	dcm.mtx.Lock()
	for _, rk := range dcm.Available {
		if rk.try != nil {
			kinds[rk.Kind] = rk
		}
	}
	dcm.mtx.Unlock()
	tried := map[uuid.UUID]triedConfig{}
	for _, rd := range remote {
		rk, ok := kinds[rd.Kind]
		if !ok || rd.UUID == uuid.Nil() || dcm.ctx.Err() != nil {
			continue
		}
		if err := safeTry(dcm.ctx, rk, rd); err != nil {
			tried[rd.UUID] = triedConfig{digest: pluginDigest(rk.RunnerDefinition), err: err}
		}
	}
	return tried
}

// safeTry loads one definition the way validateLocked does and asks the plugin about it.
// A definition that does not get that far is left for validateLocked to refuse.
func safeTry(ctx context.Context, rk registeredKind, rd RunnerDefinition) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: loading the plugin with it panicked: %v", ErrInvalidRunner, r)
		}
	}()
	cfg, err := probeConfig(rk, rd)
	if err != nil || (rk.verify != nil && rk.verify(cfg) != nil) {
		return nil
	}
	if err = rk.try(ctx, rd.Name, cfg); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRunner, err)
	}
	return nil
}
