/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/ingest/config"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

const okSource = `gw.register({ poll() {} });`

func manifestJSON(t *testing.T, mod func(m map[string]any)) []byte {
	t.Helper()
	m := baseManifest()
	m["sha256"] = jsplugin.Digest([]byte(okSource))
	if mod != nil {
		mod(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadVerifiesThePin(t *testing.T) {
	mb := manifestJSON(t, nil)
	p, err := jsplugin.Load(mb, []byte(okSource))
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.Kind != "TestPlugin" || p.Source != okSource || p.Manifest.API != 1 {
		t.Fatalf("loaded %+v", p.Manifest)
	}
	// one byte of difference in the source is a refusal
	_, err = jsplugin.Load(mb, []byte(okSource+" "))
	if !errors.Is(err, jsplugin.ErrPinMismatch) {
		t.Fatalf("a modified source was loaded: %v", err)
	}
	if _, err = jsplugin.Load(mb, nil); err == nil {
		t.Fatal("an empty source was loaded")
	}
	big := make([]byte, jsplugin.MaxSourceSize+1)
	if _, err = jsplugin.Load(manifestJSON(t, func(m map[string]any) { m["sha256"] = jsplugin.Digest(big) }), big); err == nil || errors.Is(err, jsplugin.ErrPinMismatch) {
		t.Fatalf("an oversized source was not refused for its size: %v", err)
	}
}

func TestManifestValidation(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	cfg := func(vars ...map[string]any) func(map[string]any) { return set("config", vars) }
	hosts := func(h ...string) func(map[string]any) {
		return set("http", map[string]any{"allowedHosts": h})
	}
	for name, mod := range map[string]func(map[string]any){
		"unknown member": set("alowedHosts", []string{"*"}),
		// a version is compared as three 32 bit numbers, one that does not fit is refused
		// rather than compared as no version
		"version part too large": set("version", "4294967296.0.0"),
		"version with a prefix":  set("version", "v1.0.0"),
		"version of two parts":   set("version", "1.0"),
		// every plugin is a singleton, so there is no member to say so, or to say otherwise
		"singleton true":         set("singleton", true),
		"singleton false":        set("singleton", false),
		"schema":                 set("schema", 2),
		"api":                    set("api", 99),
		"kind with space":        set("kind", "My Plugin"),
		"kind too long":          set("kind", strings.Repeat("k", 101)),
		"kind with bracket":      set("kind", "x]\n[Global"),
		"missing id":             set("id", ""),
		"version":                set("version", "v1"),
		"sha length":             set("sha256", "abc"),
		"license not pinned":     func(m map[string]any) { delete(m, "licenseSHA256") },
		"icon not pinned":        func(m map[string]any) { delete(m, "iconSHA256") },
		"license pin":            set("licenseSHA256", strings.Repeat("A", 64)),
		"icon pin":               set("iconSHA256", "abc"),
		"an icon in it":          set("icon", "<svg/>"),
		"sha case":               set("sha256", strings.Repeat("A", 64)),
		"no streams":             set("streams", []string{}),
		"stream case":            set("streams", []string{"Events"}),
		"stream twice":           set("streams", []string{"a", "a"}),
		"stream chars":           set("streams", []string{"a b"}),
		"tag prefix":             set("defaultTagPrefix", "bad tag!"),
		"no tag prefix":          set("defaultTagPrefix", ""),
		"uuid":                   set("defaultUUID", "not-a-uuid"),
		"no uuid":                set("defaultUUID", ""),
		"interval":               set("defaultIntervalSeconds", -1),
		"memory":                 set("limits", map[string]any{"memoryMB": -1}),
		"memory too small":       set("limits", map[string]any{"memoryMB": 2}),
		"var lower case":         cfg(map[string]any{"name": "api-key", "type": "string"}),
		"var underscore":         cfg(map[string]any{"name": "_Hidden", "type": "string"}),
		"var name":               cfg(map[string]any{"name": "bad name", "type": "string"}),
		"var type":               cfg(map[string]any{"name": "X", "type": "map"}),
		"var twice":              cfg(map[string]any{"name": "Api-Key", "type": "string"}, map[string]any{"name": "api_key", "type": "string"}),
		"var reserved":           cfg(map[string]any{"name": "Tag-Name", "type": "string"}),
		"var reserved uuid":      cfg(map[string]any{"name": "Ingester_UUID", "type": "string"}),
		"secret default":         cfg(map[string]any{"name": "K", "type": "secret", "default": "hunter2"}),
		"default type":           cfg(map[string]any{"name": "N", "type": "int", "default": "many"}),
		"default fraction":       cfg(map[string]any{"name": "N", "type": "int", "default": 1.5}),
		"default and required":   cfg(map[string]any{"name": "N", "type": "int", "default": 1, "required": true}),
		"enum on int":            cfg(map[string]any{"name": "N", "type": "int", "enum": []string{"1"}}),
		"min on string":          cfg(map[string]any{"name": "S", "type": "string", "min": 1}),
		"min above max":          cfg(map[string]any{"name": "N", "type": "int", "min": 5, "max": 1}),
		"requiredWhen unknown":   cfg(map[string]any{"name": "S", "type": "string", "requiredWhen": map[string]any{"Field": "Nope", "Values": []string{"x"}}}),
		"requiredWhen no values": cfg(map[string]any{"name": "A", "type": "string"}, map[string]any{"name": "S", "type": "string", "requiredWhen": map[string]any{"Field": "A"}}),
		"streamsFrom unknown":    set("streamsFrom", "Nope"),
		"streamsFrom not a list": set("streamsFrom", "Base-URL"),
		"streamsFrom not stream": set("streamsFrom", "Datasets"),
		"streamTags not stream":  set("streamTags", map[string]string{"nope": "family"}),
		"streamTags case":        set("streamTags", map[string]string{"events": "Family"}),
		"streamTags chars":       set("streamTags", map[string]string{"events": "a b"}),
		"streamTags empty":       set("streamTags", map[string]string{"events": ""}),
		"streamTags not text":    set("streamTags", map[string]any{"events": 1}),
		"host any":               hosts("*"),
		"host tld wildcard":      hosts("*.com"),
		"host one label":         hosts("localhost"),
		"host scheme":            hosts("https://api.example.com"),
		"host path":              hosts("api.example.com/v1"),
		"host inner wildcard":    hosts("api.*.example.com"),
		"host port":              hosts("api.example.com:99999"),
		"host unknown var":       hosts("{Nope}.example.com"),
		"host secret var":        hosts("{host:Api-Key}"),
		"host var as domain":     hosts("api.{Base-URL}.com"),
		"host var as tld":        hosts("api.example.{Base-URL}"),
		"host all vars":          hosts("{Base-URL}.{Other-URL}"),
		"host ipv6":              hosts("[::1]:443"),
		"doc link":               set("docs", []map[string]any{{"name": "docs", "link": "http://plain.example.com"}}),
	} {
		if _, err := jsplugin.ParseManifest(manifestJSON(t, mod)); !errors.Is(err, jsplugin.ErrManifest) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	if _, err := jsplugin.ParseManifest(append(manifestJSON(t, nil), []byte(`{"schema":1}`)...)); err == nil {
		t.Error("trailing data after the manifest was accepted")
	}
	if _, err := jsplugin.ParseManifest([]byte(`{`)); err == nil {
		t.Error("truncated JSON was accepted")
	}
	// and the forms that are meant to be accepted are
	for name, mod := range map[string]func(map[string]any){
		"no hosts at all": hosts(),
		"wildcard":        hosts("*.example.com"),
		"port":            hosts("api.example.com:8443"),
		"label variable":  hosts("{Other-URL}.example.com", "{Other-URL}-api.eu.example.com"),
		"whole variable":  hosts("{host:Base-URL}"),
		"limits":          set("limits", map[string]any{"memoryMB": 128, "sliceSeconds": 10, "tickSeconds": 60}),
		"docs":            set("docs", []map[string]any{{"name": "documentation", "link": "https://docs.gravwell.io/x"}}),
		"no config at all": func(m map[string]any) {
			m["config"] = nil
			m["http"] = map[string]any{"allowedHosts": []string{"api.example.com"}}
		},
	} {
		if _, err := jsplugin.ParseManifest(manifestJSON(t, mod)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	p, err := jsplugin.Load(manifestJSON(t, func(m map[string]any) {
		m["config"] = append(m["config"].([]map[string]any),
			map[string]any{"name": "Auth", "type": "string", "enum": []string{"basic", "oauth"}, "default": "basic"},
			map[string]any{"name": "Client-Id", "type": "string", "requiredWhen": map[string]any{"Field": "Auth", "Values": []string{"oauth"}}},
			map[string]any{"name": "User", "type": "string", "requiredWhen": map[string]any{"Field": "Auth", "Values": []string{"basic", ""}}},
			map[string]any{"name": "Subscription", "type": "string", "requiredWhen": map[string]any{"Field": "Datasets", "Values": []string{"c"}}},
			map[string]any{"name": "Ratio", "type": "float"},
			map[string]any{"name": "Count", "type": "uint"},
			map[string]any{"name": "Must", "type": "string", "required": true},
		)
	}), []byte(okSource))
	if err != nil {
		t.Fatal(err)
	}
	m := p.Manifest
	good := map[string]any{"Must": "x", "User": "u"}
	with := func(kv ...any) map[string]any {
		out := map[string]any{}
		maps.Copy(out, good)
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(out, kv[i].(string))
			} else {
				out[kv[i].(string)] = kv[i+1]
			}
		}
		return out
	}
	if _, err = jsplugin.NewConfig(m, good); err != nil {
		t.Fatalf("a good config was refused: %v", err)
	}
	// a variable required alongside one entry of a list is not required alongside the others
	if _, err = jsplugin.NewConfig(m, with("Datasets", []string{"a", "b"})); err != nil {
		t.Fatalf("a list without the entry in question made the variable required: %v", err)
	}
	if _, err = jsplugin.NewConfig(m, with("Datasets", []string{"c"}, "Subscription", "s")); err != nil {
		t.Fatalf("the variable being set was not enough: %v", err)
	}
	for name, vals := range map[string]map[string]any{
		"missing required":      with("Must", nil),
		"empty required":        with("Must", ""),
		"unknown variable":      with("Nope", 1),
		"wrong type":            with("Page-Size", "many"),
		"fraction":              with("Page-Size", 2.5),
		"below min":             with("Page-Size", 0),
		"above max":             with("Page-Size", 101),
		"negative uint":         with("Count", -1),
		"not in enum":           with("Auth", "kerberos"),
		"list not in enum":      with("Datasets", []string{"a", "z"}),
		"list of numbers":       with("Datasets", []any{1, 2}),
		"bool":                  with("Verbose", "maybe"),
		"required when oauth":   with("Auth", "oauth"),
		"required when default": with("User", nil),
		"required when in list": with("Datasets", []string{"a", "c"}),
		"set twice":             with("Page-Size", 5, "page_size", 6),
		"bad uuid":              with("Ingester-UUID", "nope"),
		"uuid type":             with("Ingester-UUID", 5),
		"tag name and prefix":   with("Tag-Name", "one", "Tag-Prefix", "two"),
		"tag name, two streams": with("Tag-Name", "one"),
		"bad tag prefix":        with("Tag-Prefix", "no spaces allowed"),
	} {
		if _, err := jsplugin.NewConfig(m, vals); !errors.Is(err, hosted.ErrInvalidConfigValue) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// a refusal names the variable and never repeats the value, which may be a secret
	_, err = jsplugin.NewConfig(m, with("Api-Key", 12345678))
	if err == nil || !strings.Contains(err.Error(), "Api-Key") || strings.Contains(err.Error(), "12345678") {
		t.Fatalf("refusal of a secret: %v", err)
	}
	// values arrive as text from a config file and as float64 from JSON, both are read
	c, err := jsplugin.NewConfig(m, map[string]any{
		"must": "x", "USER": "u", "page_size": "25", "Verbose": "true", "Ratio": json.Number("0.5"), "Count": float64(7),
		"Datasets": []any{"a", "b"}, "Api-Key": "k", "Base-URL": "https://api.example.com", "Tag-Prefix": "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"Auth": "basic", "Base-URL": "https://api.example.com", "Count": uint64(7), "Datasets": []string{"a", "b"},
		"Ingester-UUID": testUUID, "Must": "x", "Page-Size": int64(25), "Ratio": 0.5, "Tag-Prefix": "acme", "User": "u", "Verbose": true,
	}
	// the sanitized form is everything but the secret
	if got := c.SanitizedConfig(); !reflect.DeepEqual(got, want) {
		t.Fatalf("sanitized config:\n got %#v\nwant %#v", got, want)
	}
	if tags := c.Tags(); len(tags) != 2 || tags[0] != "acme-events" || tags[1] != "acme-audit" {
		t.Fatalf("tags %v", tags)
	}
	if c.UUID().String() != testUUID || !c.Singleton() || c.RunnerMetadata().Description != "A plugin for tests." {
		t.Fatalf("identity: %s", c.UUID())
	}
	// Equal sees a changed value, a changed secret and a changed plugin
	same, _ := jsplugin.NewConfig(m, map[string]any{
		"Must": "x", "User": "u", "Page-Size": 25, "Verbose": true, "Ratio": 0.5, "Count": 7,
		"Datasets": []string{"a", "b"}, "Api-Key": "k", "Base-URL": "https://api.example.com", "Tag-Prefix": "acme",
	})
	if !c.Equal(same) || !same.Equal(c) {
		t.Fatal("the same configuration written two ways is not equal")
	}
	for _, change := range [][2]any{{"Api-Key", "other"}, {"Page-Size", 26}, {"Tag-Prefix", "x"}, {"Datasets", []string{"a"}}} {
		vals := map[string]any{"Must": "x", "User": "u", "Page-Size": 25, "Verbose": true, "Ratio": 0.5, "Count": 7,
			"Datasets": []string{"a", "b"}, "Api-Key": "k", "Base-URL": "https://api.example.com", "Tag-Prefix": "acme"}
		vals[change[0].(string)] = change[1]
		other, err := jsplugin.NewConfig(m, vals)
		if err != nil {
			t.Fatal(err)
		}
		if c.Equal(other) {
			t.Errorf("a changed %s compares equal", change[0])
		}
	}
	if c.Equal(nil) || c.Equal("x") || c.Equal((*jsplugin.Config)(nil)) {
		t.Error("a config equals something that is not a config")
	}
	p2, _ := jsplugin.Load(manifestJSON(t, func(m map[string]any) { m["sha256"] = jsplugin.Digest([]byte(okSource + "//")) }), []byte(okSource+"//"))
	if c2, _ := jsplugin.NewConfig(p2.Manifest, nil); c2 != nil {
		c3, _ := jsplugin.NewConfig(inlinePlugin(t, okSource, nil).Manifest, nil)
		if c2.Equal(c3) {
			t.Error("configs of two different builds of a plugin compare equal")
		}
	}
	// a single stream plugin may take a Tag-Name
	one := inlinePlugin(t, okSource, func(m map[string]any) { m["streams"] = []string{"only"} })
	c1, err := jsplugin.NewConfig(one.Manifest, map[string]any{"Tag-Name": "custom"})
	if err != nil || c1.TagFor("only") != "custom" || len(c1.Tags()) != 1 {
		t.Fatalf("Tag-Name: %v %v", c1, err)
	}
}

// TestRegistersAsDynamicKind takes a manifest through the dynamic configuration system the
// way a native plugin's config struct goes: registered as a kind, described to a
// webserver, a filled in definition validated, rendered to a config file section, loaded
// back, and turned into the configuration the plugin runs with.
func TestRegistersAsDynamicKind(t *testing.T) {
	p, err := jsplugin.Load(manifestJSON(t, func(m map[string]any) {
		m["config"] = append(m["config"].([]map[string]any),
			map[string]any{"name": "Auth", "type": "string", "enum": []string{"basic", "oauth"}, "required": true},
			map[string]any{"name": "Client-Id", "type": "string", "requiredWhen": map[string]any{"Field": "Auth", "Values": []string{"oauth"}}},
		)
		m["docs"] = []map[string]any{{"name": "documentation", "link": "https://docs.gravwell.io/x"}}
	}), []byte(okSource))
	if err != nil {
		t.Fatal(err)
	}
	m := p.Manifest

	// the prototype built straight from the manifest is a valid definition with metadata
	direct, err := m.RunnerDefinition()
	if err != nil {
		t.Fatal(err)
	}
	if direct.Kind != "TestPlugin" || !direct.Singleton || direct.Metadata == nil || direct.Metadata.Description != "A plugin for tests." ||
		len(direct.Metadata.Documentation) != 1 || !direct.Metadata.Version.Enabled() {
		t.Fatalf("direct definition: %+v %+v", direct, direct.Metadata)
	}
	byName := map[string]dynamic.Variable{}
	for _, v := range direct.Variables {
		if err = v.Validate(); err != nil {
			t.Errorf("variable %s: %v", v.Name, err)
		}
		byName[v.Name] = v
	}
	if v := byName["Api-Key"]; v.Type != "secret" || v.Value != nil {
		t.Errorf("secret: %+v", v)
	}
	if v := byName["Page-Size"]; v.Type != "int" || v.Value != int64(3) {
		t.Errorf("default: %+v", v)
	}
	if v := byName["Base-URL"]; v.Description != "Where the API lives." {
		t.Errorf("description: %+v", v)
	}
	if v := byName["Client-Id"]; v.RequiredWhen == nil || v.RequiredWhen.Field != "Auth" {
		t.Errorf("requiredWhen: %+v", v)
	}
	if _, ok := byName["Tag-Prefix"]; !ok {
		t.Error("the host's own Tag-Prefix is not offered")
	}

	// the struct form registers with the manager exactly as a native config does
	mgr := &dynamic.NopManager{}
	if err = mgr.RegisterKind(m.Kind, true, m.ConfigPrototype()); err != nil {
		t.Fatalf("RegisterKind: %v", err)
	}
	kinds := mgr.Kinds()
	if len(kinds) != 1 || kinds[0].Kind != "TestPlugin" || !kinds[0].Singleton {
		t.Fatalf("kinds: %+v", kinds)
	}
	// and describes the same variables the direct form does
	reg := map[string]dynamic.Variable{}
	for _, v := range kinds[0].Variables {
		reg[v.Name] = v
	}
	if len(reg) != len(byName) {
		t.Fatalf("registered kind has %d variables, the manifest describes %d", len(reg), len(byName))
	}
	for name, want := range byName {
		got, ok := reg[name]
		if !ok {
			t.Errorf("%s is missing from the registered kind", name)
			continue
		}
		if got.Type != want.Type || got.Required != want.Required || !reflect.DeepEqual(got.Enum, want.Enum) ||
			!reflect.DeepEqual(got.RequiredWhen, want.RequiredWhen) {
			t.Errorf("%s: registered %+v, manifest %+v", name, got, want)
		}
	}

	// a definition a webserver filled in is validated by the manager...
	filled := dynamic.RunnerDefinition{Kind: m.Kind, Name: "prod", Variables: []dynamic.Variable{
		{Name: "Base-URL", Type: "string", Value: "https://api.example.com"},
		{Name: "Api-Key", Type: "secret", Value: "s3cr3t"},
		{Name: "Auth", Type: "string", Value: "oauth"},
		{Name: "Client-Id", Type: "string", Value: "abc"},
		{Name: "Page-Size", Type: "int", Value: float64(50)},
		{Name: "Datasets", Type: "[]string", Value: []any{"a", "c"}},
		{Name: "Tag-Prefix", Type: "string", Value: "acme"},
	}}
	if err = mgr.Validate(filled); err != nil {
		t.Fatalf("a good definition was refused: %v", err)
	}
	undeclared := filled
	undeclared.Variables = append(append([]dynamic.Variable(nil), filled.Variables...), dynamic.Variable{Name: "Sneaky", Type: "string", Value: "x"})
	if err = mgr.Validate(undeclared); err == nil {
		t.Fatal("a definition with an undeclared member was accepted")
	}
	// ...and becomes a configuration directly...
	c1, err := jsplugin.ConfigFromDefinition(m, filled)
	if err != nil {
		t.Fatal(err)
	}
	// ...or by way of the config file section the manager writes for it
	ini, err := filled.INI()
	if err != nil {
		t.Fatal(err)
	}
	holder := reflect.New(reflect.StructOf([]reflect.StructField{{
		Name: m.Kind,
		Type: reflect.MapOf(reflect.TypeFor[string](), reflect.PointerTo(reflect.TypeOf(m.ConfigPrototype()))),
	}}))
	if err = config.LoadConfigBytes(holder.Interface(), []byte(ini)); err != nil {
		t.Fatalf("loading the rendered section failed: %v\n%s", err, ini)
	}
	loaded := holder.Elem().Field(0).MapIndex(reflect.ValueOf("prod"))
	if !loaded.IsValid() {
		t.Fatalf("section was not loaded:\n%s", ini)
	}
	c2, err := jsplugin.ConfigFromStruct(m, loaded.Interface())
	if err != nil {
		t.Fatal(err)
	}
	if !c1.Equal(c2) {
		t.Fatalf("the two roads give different configurations:\n%#v\n%#v", c1.SanitizedConfig(), c2.SanitizedConfig())
	}
	if c2.TagFor("events") != "acme-events" {
		t.Fatalf("tag %s", c2.TagFor("events"))
	}
	// what the plugin's own rules refuse is refused on both roads
	bad := filled
	bad.Variables = append([]dynamic.Variable(nil), filled.Variables...)
	bad.Variables[4] = dynamic.Variable{Name: "Page-Size", Type: "int", Value: float64(5000)}
	if _, err = jsplugin.ConfigFromDefinition(m, bad); err == nil {
		t.Fatal("a value over the manifest's max was accepted")
	}
	wrongKind := filled
	wrongKind.Kind = "Other"
	if _, err = jsplugin.ConfigFromDefinition(m, wrongKind); err == nil {
		t.Fatal("a definition for another kind was accepted")
	}
	if _, err = jsplugin.ConfigFromStruct(m, struct{ X int }{}); err == nil {
		t.Fatal("a foreign struct was accepted as the plugin's config")
	}
}

// TestZeroIsNotUnset covers a configuration file that sets a variable to 0 or false where
// the manifest's default is something else.  What was written is what is used, and only a
// variable the file leaves out takes its default.
func TestZeroIsNotUnset(t *testing.T) {
	p := inlinePlugin(t, `gw.register({poll(){}});`, func(m map[string]any) {
		m["http"] = map[string]any{"allowedHosts": []any{"api.example.com"}}
		m["config"] = []any{
			map[string]any{"name": "Count", "type": "int", "default": 24},
			map[string]any{"name": "Limit", "type": "uint", "default": 5},
			map[string]any{"name": "Rate", "type": "float", "default": 1.5},
			map[string]any{"name": "Scan", "type": "bool", "default": true},
		}
	})
	m := p.Manifest
	load := func(ini string) *jsplugin.Config {
		t.Helper()
		holder := reflect.New(reflect.StructOf([]reflect.StructField{{
			Name: m.Kind,
			Type: reflect.MapOf(reflect.TypeFor[string](), reflect.PointerTo(m.ConfigType())),
		}}))
		if err := config.LoadConfigBytes(holder.Interface(), []byte(ini)); err != nil {
			t.Fatal(err)
		}
		c, err := jsplugin.ConfigFromStruct(m, holder.Elem().Field(0).MapIndex(reflect.ValueOf("prod")).Interface())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	want := func(values map[string]any) *jsplugin.Config {
		t.Helper()
		c, err := jsplugin.NewConfig(m, values)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	rd := dynamic.RunnerDefinition{Kind: m.Kind, Name: "prod", Variables: []dynamic.Variable{
		{Name: "Count", Type: "int", Value: float64(0)},
		{Name: "Limit", Type: "uint", Value: float64(0)},
		{Name: "Rate", Type: "float", Value: float64(0)},
		{Name: "Scan", Type: "bool", Value: false},
	}}
	ini, err := rd.INI()
	if err != nil {
		t.Fatal(err)
	}
	zero := map[string]any{"Count": 0, "Limit": 0, "Rate": 0.0, "Scan": false}
	defaults := map[string]any{"Count": 24, "Limit": 5, "Rate": 1.5, "Scan": true}
	if got := load(ini); !got.Equal(want(zero)) {
		t.Errorf("zeros in the file were loaded as %#v", got.SanitizedConfig())
	}
	if got := load("[" + m.Kind + " \"prod\"]\n"); !got.Equal(want(defaults)) || got.Equal(want(zero)) {
		t.Errorf("an empty section was loaded as %#v", got.SanitizedConfig())
	}
}
