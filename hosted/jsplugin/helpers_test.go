/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

const testUUID = `2f0d7c5e-58a3-4c11-9d0e-6b9e3a1f4c77`

// baseManifest is the manifest the inline test plugins share.  A test changes what it
// needs to through the function it hands to inlinePlugin.
func baseManifest() map[string]any {
	return map[string]any{
		"schema":           1,
		"kind":             "TestPlugin",
		"id":               "test.ingesters.gravwell.io",
		"version":          "1.2.3",
		"description":      "A plugin for tests.",
		"licenseSHA256":    jsplugin.Digest([]byte("license")),
		"iconSHA256":       jsplugin.Digest([]byte("icon")),
		"streams":          []string{"events", "audit"},
		"defaultTagPrefix": "test",
		"defaultUUID":      testUUID,
		"config": []map[string]any{
			{"name": "Base-URL", "type": "string", "description": "Where the API lives."},
			{"name": "Other-URL", "type": "string"},
			{"name": "Api-Key", "type": "secret"},
			{"name": "Page-Size", "type": "int", "default": 3, "min": 1, "max": 100},
			{"name": "Datasets", "type": "[]string", "enum": []string{"a", "b", "c"}},
			{"name": "Verbose", "type": "bool"},
		},
		"http": map[string]any{"allowedHosts": []string{"{host:Base-URL}"}},
	}
}

// inlinePlugin builds a plugin from source held in a test, pinning it as a real manifest
// would.
func inlinePlugin(t testing.TB, source string, mod func(m map[string]any)) *jsplugin.Plugin {
	t.Helper()
	m := baseManifest()
	if mod != nil {
		mod(m)
	}
	if _, ok := m["sha256"]; !ok {
		m["sha256"] = jsplugin.Digest([]byte(source))
	}
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p, err := jsplugin.Load(mb, []byte(source))
	if err != nil {
		t.Fatalf("failed to load inline plugin: %v", err)
	}
	return p
}

// run builds a harness for an inline plugin on the shared host.
func run(t testing.TB, source string, values map[string]any) *jstest.Harness {
	t.Helper()
	return jstest.NewPlugin(t, inlinePlugin(t, source, nil), values)
}

var (
	tightOnce sync.Once
	tightHost *jsplugin.Host
	tightErr  error
)

// tight is a host with limits small enough for a test to run into them quickly.
func tight(t testing.TB) *jsplugin.Host {
	t.Helper()
	tightOnce.Do(func() {
		tightHost, tightErr = jsplugin.NewHost(context.Background(), jsplugin.HostOptions{
			MaxMemoryMB:     32,
			DefaultMemoryMB: 16,
			MaxSlice:        300 * time.Millisecond,
			MaxTick:         2 * time.Second,
		})
	})
	if tightErr != nil {
		t.Fatal(tightErr)
	}
	return tightHost
}

func tightOptions(t testing.TB) jstest.Options {
	return jstest.Options{Host: tight(t)}
}
