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
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"uuid"
)

const testPluginKind = `delivered`

type pluginConfig struct {
	Ingester_UUID string
	Domain        string
}

type compiledOld struct{ pluginConfig }
type compiledSame struct{ pluginConfig }
type compiledNew struct{ pluginConfig }

func (*compiledOld) RunnerMetadata() *RunnerMetadata {
	return &RunnerMetadata{Version: Version(`0.5.0`)}
}
func (*compiledSame) RunnerMetadata() *RunnerMetadata {
	return &RunnerMetadata{Version: Version(`1.0.0`)}
}
func (*compiledNew) RunnerMetadata() *RunnerMetadata {
	return &RunnerMetadata{Version: Version(`2.0.0`)}
}

// heldLoader is a loader that has one plugin, version 1.0.0, from an earlier run.
type heldLoader struct {
	digest string
	try    func(ctx context.Context, name string, cfg any) error
}

func (heldLoader) Engine() string { return `test` }
func (heldLoader) APIs() []int    { return []int{1} }

func (h heldLoader) Cached() ([]PluginKind, []PluginStatus) {
	info := PluginInfo{Kind: testPluginKind, ID: `test`, Version: `1.0.0`, Digest: h.digest}
	return []PluginKind{{
		Definition: RunnerDefinition{Kind: testPluginKind, Singleton: true,
			Metadata:  &RunnerMetadata{Version: Version(`1.0.0`), Plugin: &PluginSource{ID: `test`, Digest: h.digest}},
			Variables: []Variable{{Name: `Domain`, Type: typeString}}},
		Prototype: pluginConfig{},
		Try:       h.try,
	}}, []PluginStatus{{PluginInfo: info, State: PluginLoaded}}
}

func (h heldLoader) Sync([]PluginInfo, func(string) (PluginPackage, error)) ([]PluginKind, []PluginStatus) {
	return h.Cached()
}

var testDigest = strings.Repeat(`ab`, 32)

// TestACachedPluginIsHeldToTheVersionRule covers an ingester that was upgraded and starts
// with no webserver to ask.  A plugin it kept from before is run only if it still beats
// what is compiled in, and the report says what there is besides it.
func TestACachedPluginIsHeldToTheVersionRule(t *testing.T) {
	for name, tc := range map[string]struct {
		compiled any
		plugin   bool
		state    string
		version  string
	}{
		`compiled in at 2.0.0`: {compiledNew{}, false, PluginSuperseded, `2.0.0`},
		`compiled in at 1.0.0`: {compiledSame{}, false, PluginSuperseded, `1.0.0`},
		`compiled in at 0.5.0`: {compiledOld{}, true, PluginLoaded, `0.5.0`},
		`no version declared`:  {pluginConfig{}, true, PluginLoaded, `0.0.0`},
		`not compiled in`:      {nil, true, PluginLoaded, ``},
	} {
		dcm := newLoadManager(t, t.TempDir())
		if tc.compiled != nil {
			if err := dcm.RegisterKind(testPluginKind, true, tc.compiled); err != nil {
				t.Fatal(err)
			}
		}
		if err := dcm.SetPluginLoader(heldLoader{digest: testDigest}); err != nil {
			t.Fatal(err)
		}
		kinds := dcm.Kinds()
		if len(kinds) != 1 || (pluginDigest(kinds[0]) != ``) != tc.plugin {
			t.Errorf("%s: registered %+v, want the plugin's kind: %v", name, kinds, tc.plugin)
		}
		if st := dcm.pluginReport().Plugins; len(st) != 1 || st[0].State != tc.state || st[0].CompiledVersion != tc.version {
			t.Errorf("%s: the plugin is reported as %+v", name, st)
		}
	}
}

// TestThePluginsCodeIsAskedAboutADefinition covers a configuration that only the plugin's
// own code can refuse, arriving by poll and by push.  The code runs with the manager
// unlocked, because the ingester's main loop needs the lock and the code may be slow.
func TestThePluginsCodeIsAskedAboutADefinition(t *testing.T) {
	dcm := newLoadManager(t, t.TempDir())
	var asked []string
	try := func(_ context.Context, name string, cfg any) error {
		if !dcm.mtx.TryLock() {
			t.Error("the manager is locked while the plugin's code runs")
		} else {
			dcm.mtx.Unlock()
		}
		domain := cfg.(*pluginConfig).Domain
		asked = append(asked, name+` `+domain)
		switch domain {
		case `bad`:
			return errors.New("the script says no")
		case `panic`:
			panic("the script broke something")
		}
		return nil
	}
	if err := dcm.SetPluginLoader(heldLoader{digest: testDigest, try: try}); err != nil {
		t.Fatal(err)
	}
	rd := RunnerDefinition{Kind: testPluginKind, Name: `prod`, UUID: uuid.New(), Assigned: &Assignment{UUIDs: []uuid.UUID{dcm.guid}}}
	with := func(domain string) RunnerDefinition {
		r := rd
		r.Variables = []Variable{{Name: `Domain`, Type: typeString, Value: domain}}
		return r
	}
	for _, tc := range []struct{ domain, want string }{
		{`good`, ``}, {`bad`, `the script says no`}, {`panic`, `panicked`}, {`good`, ``},
	} {
		if err := dcm.Sync([]RunnerDefinition{with(tc.domain)}); err != nil {
			t.Fatal(err)
		}
		st := dcm.Statuses()
		if len(st) != 1 || (tc.want == ``) != st[0].OK() || !strings.Contains(st[0].Error, tc.want) {
			t.Errorf("polled with %q: %+v", tc.domain, st)
		}
		blob, err := json.Marshal(with(tc.domain))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = dcm.applyConfig(context.Background(), blob); (tc.want == ``) != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("pushed with %q: %v", tc.domain, err)
		}
	}
	if len(asked) != 8 || asked[0] != `prod good` {
		t.Errorf("the plugin was asked about %v", asked)
	}
	// a definition refused without running anything is not put to the code
	asked = nil
	undeclared := with(`good`)
	undeclared.Variables = append(undeclared.Variables, Variable{Name: `Sneaky`, Type: typeString, Value: `x`})
	if err := dcm.Sync([]RunnerDefinition{undeclared}); err != nil {
		t.Fatal(err)
	}
	if st := dcm.Statuses(); len(st) != 1 || st[0].OK() || len(asked) != 0 {
		t.Errorf("an undeclared member: %+v, asked %v", st, asked)
	}
	// nor is an answer about a version that has been replaced since used
	tried := map[uuid.UUID]triedConfig{rd.UUID: {digest: strings.Repeat(`cd`, 32), err: errors.New("old news")}}
	dcm.mtx.Lock()
	err := dcm.syncLocked([]RunnerDefinition{with(`good`)}, tried, true)
	dcm.mtx.Unlock()
	if st := dcm.Statuses(); err != nil || len(st) != 1 || !st[0].OK() {
		t.Errorf("another version's answer was used: %+v %v", st, err)
	}
}
