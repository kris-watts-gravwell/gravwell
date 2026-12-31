/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/delivery"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/hosted/plugins"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// canaryPackage is the canary plugin written for the JavaScript runtime.
func canaryPackage(t *testing.T) bundle.Package {
	t.Helper()
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(`..`, `jsplugin`, `plugins`, `canary`, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return bundle.Package{Manifest: read(bundle.ManifestName), Source: read(bundle.SourceName)}
}

// TestPluginTrust covers reading whose plugins an ingester runs out of its configuration.
func TestPluginTrust(t *testing.T) {
	pub, _, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := pluginTrust(dynamic.Config{Plugin_Signing_Key: []string{pub.String()}})
	if err != nil || len(trust.Keys) != 1 || trust.Keys[0].ID() != pub.ID() || trust.AllowUnsigned {
		t.Errorf("one listed key was read as %+v (%v)", trust, err)
	}
	if trust, err = pluginTrust(dynamic.Config{Allow_Unsigned_Plugins: true}); err != nil || !trust.AllowUnsigned || len(trust.Keys) != 0 {
		t.Errorf("Allow-Unsigned-Plugins was read as %+v (%v)", trust, err)
	}
	// a key that cannot be read stops the ingester, it is not skipped: skipping it would
	// quietly refuse every plugin it signed
	if _, err = pluginTrust(dynamic.Config{Plugin_Signing_Key: []string{pub.String(), `not a key`}}); err == nil ||
		!strings.Contains(err.Error(), `Plugin-Signing-Key`) {
		t.Errorf("a signing key that cannot be read: %v", err)
	}
}

// TestNoPluginRuntimeBuildsNothing covers the default.  With no Remote-Plugins there is no
// plugin runtime, and the runner's builders are exactly the compiled-in ones.
func TestNoPluginRuntimeBuildsNothing(t *testing.T) {
	var none *pluginRuntime
	for name := range none.builders() {
		t.Errorf("a runner with no plugin runtime built %s", name)
	}
	if err := none.Close(); err != nil {
		t.Errorf("closing no plugin runtime: %v", err)
	}
	rm := &runtimeManager{}
	for name := range rm.builders(&cfgType{}) {
		t.Errorf("an empty configuration built %s", name)
	}
}

// TestRunnerStartsACachedPlugin is a start with no webserver to ask.  A plugin kept from
// an earlier run is checked again and registered, a configuration of its kind on disk is
// loaded through it, and the runner gets a builder for it that the engine can build.
func TestRunnerStartsACachedPlugin(t *testing.T) {
	storage := t.TempDir()
	pkg := canaryPackage(t)
	m, err := manifest.Parse(pkg.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	// an earlier run fetched the plugin and kept it
	earlier, err := delivery.NewLoader(delivery.Options{Dir: filepath.Join(storage, pluginDir), Trust: bundle.Trust{AllowUnsigned: true}})
	if err != nil {
		t.Fatal(err)
	}
	want := dynamic.PluginInfo{Kind: m.Kind, ID: m.ID, Version: m.Version, Digest: pkg.Digest(), Engine: manifest.Engine, API: m.API}
	if kinds, st := earlier.Sync([]dynamic.PluginInfo{want}, func(string) (dynamic.PluginPackage, error) { return pkg.Wire(), nil }); len(kinds) != 1 {
		t.Fatalf("the plugin was not kept to begin with: %+v", st)
	}

	// this run: nothing answers at the webserver's address
	cfg := dynamic.Config{
		Webserver:              []string{`127.0.0.1:1`},
		Credential_File:        testCredentialFile(t),
		Storage:                storage,
		Remote_Plugins:         true,
		Allow_Unsigned_Plugins: true,
	}
	if err = cfg.Verify(); err != nil {
		t.Fatal(err)
	}
	self := uuid.New()
	dm, err := dynamic.NewDynamicConfigManager(context.TODO(), cfg, self, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dm.Close()
	if err = registerDynamicPluginTypes(dm); err != nil {
		t.Fatal(err)
	}
	plug, err := newPluginRuntime(cfg, dm, log.NewDiscardLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer plug.Close()
	if plug.host != nil {
		t.Error("the engine was started before any plugin had anything to run")
	}

	// the configuration the webserver sent before, written the way a sync writes one.
	// Every delivered plugin is a singleton, so it is pinned to this ingester alone.
	rd := dynamic.RunnerDefinition{
		Kind: m.Kind, Name: `prod`, UUID: uuid.New(), Singleton: true,
		Assigned: &dynamic.Assignment{UUIDs: []uuid.UUID{self}},
		Variables: []dynamic.Variable{
			{Name: `Domain`, Type: dynamic.ValueType(`string`), Value: `example.canary.tools`},
			{Name: `Token`, Type: dynamic.ValueType(`secret`), Value: `abc123`},
			{Name: `Api`, Type: dynamic.ValueType(`[]string`), Value: []string{`incident`, `audit`}},
		},
	}
	dcm := dm.(*dynamic.DynamicConfigManager)
	// unpinned it is refused, whatever the definition says of itself: the kind is a
	// singleton because it is run from a plugin
	loose := rd
	loose.Assigned, loose.Singleton = nil, false
	if err = dcm.Sync([]dynamic.RunnerDefinition{loose}); err != nil {
		t.Fatal(err)
	}
	if st := dcm.Statuses(); len(st) != 1 || !strings.Contains(st[0].Error, `singleton`) {
		t.Fatalf("an unpinned configuration of a delivered plugin was not refused as a singleton: %+v", st)
	}
	if err = dcm.Sync([]dynamic.RunnerDefinition{rd}); err != nil {
		t.Fatal(err)
	}
	if st := dcm.Statuses(); len(st) != 1 || !st[0].OK() {
		t.Fatalf("the plugin's configuration was not accepted: %+v", st)
	}

	// the runner loads its configuration, and the plugin's runner is not in it: the
	// runner's own config type has no member for a kind it was not built with
	var loaded cfgType
	if err = dm.Load(&loaded); err != nil {
		t.Fatal(err)
	}
	if n := loaded.IngesterCount(); n != 0 {
		t.Errorf("the runner's own configuration holds %d ingesters, the plugin's should not be one of them", n)
	}
	rm := &runtimeManager{plugins: plug}
	built := map[string]plugins.IngesterBuilder{}
	for name, b := range rm.builders(&loaded) {
		built[name] = b
	}
	b, ok := built[`prod`]
	if !ok || len(built) != 1 {
		t.Fatalf("the runner has builders for %v, want the plugin's one configuration", built)
	}
	if b.Kind() != m.Kind || b.UUID() != rd.UUID || b.Version() != m.Version || b.ID() != m.ID {
		t.Errorf("the builder is %s %s %s %v", b.Kind(), b.ID(), b.Version(), b.UUID())
	}
	if plug.host == nil {
		t.Fatal("the engine was not started for a plugin that has something to run")
	}
	// and the engine builds it into something that can be run
	ig, err := b.Build(nil, func() error { return nil })
	if err != nil {
		t.Fatalf("the engine could not build the plugin: %v", err)
	}
	if ig == nil {
		t.Fatal("building the plugin produced no ingester")
	}
}
