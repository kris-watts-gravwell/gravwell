/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// TestPluginPrototype covers what a stored plugin version gives its kind, whatever a
// store was handed with it: a description and nothing more, always a singleton, marked
// with the version it came from.
func TestPluginPrototype(t *testing.T) {
	pv, _ := pluginOf(`okta`, `okta.example`, `1.4.2`)
	// a store that was handed more than a description
	pv.Prototype.Singleton = false
	pv.Prototype.Name, pv.Prototype.UUID, pv.Prototype.CredentialID = `smuggled`, uuid.New(), uuid.New()
	pv.Prototype.Assigned = &dynamic.Assignment{Pool: `east`}
	pv.Prototype.Variables = []dynamic.Variable{
		{Name: `Interval`, Type: dynamic.ValueType(`int`), Value: 60},
		{Name: `Token`, Type: dynamic.ValueType(`secret`), Value: `hunter2`, Metadata: map[string]string{`secret`: `stored-one`}},
	}
	pv.Prototype.Metadata = &dynamic.RunnerMetadata{Description: `from the manifest`, Version: dynamic.Version(`9.9.9`)}

	rd := PluginPrototype(pv)
	if !rd.Singleton {
		t.Error("a plugin kind is not a singleton")
	}
	if rd.Name != `` || rd.UUID != uuid.Nil() || rd.CredentialID != uuid.Nil() || rd.Assigned != nil {
		t.Errorf("a plugin's prototype carries an identity: %+v", rd)
	}
	for _, v := range rd.Variables {
		if v.Value != nil || v.Metadata != nil {
			t.Errorf("a plugin's prototype offers a value or a secret binding for %s", v.Name)
		}
	}
	if len(rd.Variables) != 2 || rd.Variables[1].Type != dynamic.ValueType(`secret`) {
		t.Errorf("the variables did not come through as declared: %+v", rd.Variables)
	}
	md := rd.Metadata
	if md == nil || md.Description != `from the manifest` {
		t.Fatalf("the manifest's description was lost: %+v", md)
	}
	// the version is the stored version's, not whatever the prototype's metadata said
	if md.Version.String() != `1.4.2` {
		t.Errorf("the prototype is marked version %s, the plugin version is 1.4.2", md.Version)
	}
	if md.Plugin == nil || md.Plugin.ID != pv.ID || md.Plugin.Digest != pv.Digest {
		t.Errorf("the prototype does not say which plugin version it came from: %+v", md.Plugin)
	}
	// and the stored version is left as it was
	if pv.Prototype.Variables[0].Value != 60 || pv.Prototype.Metadata.Plugin != nil || pv.Prototype.Name != `smuggled` {
		t.Error("building a prototype modified the stored version")
	}
}

// TestOfferedTo covers who a plugin is offered to.  Nobody is "every credential" by
// accident: not the nil credential, and not a plugin restricted to an empty list.
func TestOfferedTo(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	for name, tc := range map[string]struct {
		p    Plugin
		cred uuid.UUID
		want bool
	}{
		`everyone, a credential`:           {Plugin{OfferAll: true}, a, true},
		`everyone, the nil credential`:     {Plugin{OfferAll: true}, uuid.Nil(), false},
		`listed`:                           {Plugin{Credentials: []uuid.UUID{a}}, a, true},
		`not listed`:                       {Plugin{Credentials: []uuid.UUID{a}}, b, false},
		`an empty list`:                    {Plugin{}, a, false},
		`a list naming the nil credential`: {Plugin{Credentials: []uuid.UUID{uuid.Nil()}}, uuid.Nil(), false},
	} {
		if got := tc.p.OfferedTo(tc.cred); got != tc.want {
			t.Errorf("%s: offered %v, want %v", name, got, tc.want)
		}
	}
}

// TestPluginBeatsCompiled is the version rule as the ingester applies it to itself.
func TestPluginBeatsCompiled(t *testing.T) {
	for _, tc := range []struct {
		plugin, compiled string
		want             bool
	}{
		{`1.2.0`, `1.1.9`, true},
		{`1.2.0`, `1.2.0`, false}, // a tie goes to compiled-in
		{`1.2.0`, `1.2.1`, false},
		{`2.0.0`, `1.99.99`, true},
		{`0.0.1`, ``, true}, // a compiled-in plugin with no version counts as 0.0.0
		{`1.0.0`, `not a version`, true},
	} {
		if got := PluginBeatsCompiled(dynamic.Version(tc.plugin), dynamic.Version(tc.compiled)); got != tc.want {
			t.Errorf("plugin %q against compiled-in %q: %v, want %v", tc.plugin, tc.compiled, got, tc.want)
		}
	}
}

// TestDescribeKindIgnoresAnotherPluginsRegistration covers a registration left over from a
// plugin that no longer holds the kind.  It does not make a different plugin count as
// loaded.
func TestDescribeKindIgnoresAnotherPluginsRegistration(t *testing.T) {
	current, _ := pluginOf(`okta`, `okta.example`, `2.0.0`)
	old, _ := pluginOf(`okta`, `retired.example`, `1.0.0`)
	if rd, ok := DescribeKind([]dynamic.RunnerDefinition{loadedDef(old)}, &current); ok {
		t.Errorf("a registration made from another plugin made this one describe the kind: %+v", rd.Metadata)
	}
	if _, ok := DescribeKind([]dynamic.RunnerDefinition{loadedDef(old), loadedDef(current)}, &current); !ok {
		t.Error("a plugin an ingester has loaded does not describe its kind")
	}
	if _, ok := DescribeKind(nil, &current); ok {
		t.Error("a plugin nobody registered describes its kind")
	}
	if _, ok := DescribeKind(nil, nil); ok {
		t.Error("nothing at all describes a kind")
	}
}
