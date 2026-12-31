/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package plugins holds the JavaScript hosted ingester plugins, one directory each, and
// the checks that apply to every one of them.
package plugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// TestEveryPlugin holds each plugin in the tree to what a runner would need of it: its
// manifest is valid and pins the script beside it, it is described to the dynamic
// configuration system without complaint, and it does not collide with another plugin.
func TestEveryPlugin(t *testing.T) {
	manifests, err := filepath.Glob(filepath.Join("*", jstest.ManifestFile))
	if err != nil || len(manifests) == 0 {
		t.Fatalf("no plugins found: %v", err)
	}
	kinds, ids, uuids := map[string]string{}, map[string]string{}, map[string]string{}
	icons := map[string]string{}
	repoLicense, err := os.ReadFile(filepath.Join(`..`, `..`, `..`, bundle.LicenseName))
	if err != nil {
		t.Fatal(err)
	}
	mgr := &dynamic.NopManager{}
	for _, mf := range manifests {
		dir := filepath.Dir(mf)
		t.Run(dir, func(t *testing.T) {
			p, err := jstest.LoadDir(dir)
			if err != nil {
				t.Fatalf("does not load (run gwjs pin after editing any of its files): %v", err)
			}
			m := p.Manifest
			pkg, err := bundle.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pkg.Pack(); err != nil {
				t.Errorf("does not pack (run gwjs pin after editing any of its files): %v", err)
			}
			if string(pkg.License) != string(repoLicense) {
				t.Error("its license is not the repository's")
			}
			if other, dup := icons[string(pkg.Icon)]; dup {
				t.Errorf("it has the same icon as %s", other)
			}
			icons[string(pkg.Icon)] = dir
			for what, seen := range map[string]map[string]string{m.Kind: kinds, m.ID: ids, m.DefaultUUID: uuids} {
				if other, dup := seen[strings.ToLower(what)]; dup {
					t.Errorf("%q is also used by %s", what, other)
				}
				seen[strings.ToLower(what)] = dir
			}
			if m.DefaultUUID == `` {
				t.Error("no defaultUUID: two instances without an Ingester-UUID could not be told apart from another plugin's")
			}
			if m.Description == `` {
				t.Error("no description")
			}
			if len(m.HTTP.AllowedHosts) == 0 {
				t.Error("no allowed hosts, the plugin cannot make a request")
			}
			for _, h := range m.HTTP.AllowedHosts {
				if strings.HasPrefix(h, "*.") && strings.Count(h, ".") < 2 {
					t.Errorf("allowed host %q covers a whole top level domain", h)
				}
			}
			if _, err = m.RunnerDefinition(); err != nil {
				t.Errorf("runner definition: %v", err)
			}
			if err = mgr.RegisterKind(m.Kind, true, m.ConfigPrototype()); err != nil {
				t.Errorf("does not register as a dynamic kind: %v", err)
			}
			src, _ := os.ReadFile(filepath.Join(dir, jstest.SourceFile))
			if !strings.Contains(string(src), "// @ts-check") {
				t.Error("plugin.js does not ask for type checking")
			}
			if _, err = os.Stat(filepath.Join(dir, "plugin_test.go")); err != nil {
				t.Error("no plugin_test.go")
			}
		})
	}
}
