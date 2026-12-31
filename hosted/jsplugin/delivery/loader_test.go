/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package delivery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// plugin is one of the real plugins in ../plugins, as a package.
func plugin(t *testing.T, name string) bundle.Package {
	t.Helper()
	read := func(file string) []byte {
		b, err := os.ReadFile(filepath.Join(`..`, `plugins`, name, file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return bundle.Package{Manifest: read(bundle.ManifestName), Source: read(bundle.SourceName)}
}

func signer(t *testing.T) (bundle.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signed(t *testing.T, priv ed25519.PrivateKey, p bundle.Package) bundle.Package {
	t.Helper()
	sig, err := bundle.Sign(priv, p.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	p.Signature = sig
	return p
}

// offer is how a webserver names a plugin it wants an ingester to hold.
func offer(t *testing.T, p bundle.Package) dynamic.PluginInfo {
	t.Helper()
	m, err := manifest.Parse(p.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	return dynamic.PluginInfo{Kind: m.Kind, ID: m.ID, Version: m.Version, Digest: p.Digest(), Engine: manifest.Engine, API: m.API}
}

// webserver answers fetches from a set of packages by digest and counts them.
type webserver struct {
	holds   map[string]bundle.Package
	fetches int
}

func serving(pkgs ...bundle.Package) *webserver {
	w := &webserver{holds: map[string]bundle.Package{}}
	for _, p := range pkgs {
		w.holds[p.Digest()] = p
	}
	return w
}

func (w *webserver) fetch(digest string) (dynamic.PluginPackage, error) {
	w.fetches++
	p, ok := w.holds[digest]
	if !ok {
		return dynamic.PluginPackage{}, errors.New("not found")
	}
	return p.Wire(), nil
}

func newLoader(t *testing.T, dir string, trust bundle.Trust, tagPrefixes ...string) *Loader {
	t.Helper()
	l, err := NewLoader(Options{Dir: dir, Trust: trust, TagPrefixes: tagPrefixes})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// kept is the plugin archives in a loader's directory.
func kept(t *testing.T, dir string) (names []string) {
	t.Helper()
	dents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dents {
		if strings.HasSuffix(d.Name(), bundle.Extension) {
			names = append(names, d.Name())
		}
	}
	return
}

// TestSyncAcceptsAndKeeps covers the ordinary path.  A plugin signed by a listed key is
// loaded, described as a kind, and kept on disk so that the next sync, and the next start,
// do not need the webserver for it.
func TestSyncAcceptsAndKeeps(t *testing.T) {
	pub, priv := signer(t)
	p := signed(t, priv, plugin(t, `canary`))
	dir := filepath.Join(t.TempDir(), `plugins`)
	l := newLoader(t, dir, bundle.Trust{Keys: []bundle.PublicKey{pub}})
	ws := serving(p)

	kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, p)}, ws.fetch)
	if len(kinds) != 1 || len(statuses) != 1 {
		t.Fatalf("one good plugin gave %d kinds and %d statuses: %+v", len(kinds), len(statuses), statuses)
	}
	st := statuses[0]
	if st.State != dynamic.PluginLoaded || !st.Trusted || st.KeyID != pub.ID() || st.Error != `` || st.Digest != p.Digest() || st.Size == 0 {
		t.Errorf("the plugin is reported as %+v", st)
	}
	def := kinds[0].Definition
	if def.Kind != `ThinkstCanary` || !def.Singleton || def.Name != `` {
		t.Errorf("the kind is described as %+v", def)
	}
	if def.Metadata == nil || def.Metadata.Plugin == nil || def.Metadata.Plugin.Digest != p.Digest() ||
		def.Metadata.Plugin.ID != `thinkst.ingesters.gravwell.io` || def.Metadata.Version.String() != `1.0.0` {
		t.Errorf("the kind does not say which plugin version it is run from: %+v", def.Metadata)
	}
	for _, v := range def.Variables {
		if v.Value != nil {
			t.Errorf("the kind's description carries a value for %s", v.Name)
		}
	}
	if rt := reflect.TypeOf(kinds[0].Prototype); rt == nil || rt.Kind() != reflect.Struct {
		t.Errorf("the kind has no configuration type: %v", rt)
	}
	if ld, ok := l.Plugin(`ThinkstCanary`); !ok || ld.Plugin.Source != string(p.Source) {
		t.Error("the loaded plugin is not there to be run")
	}

	// kept, by digest, readable by nobody else
	if got := kept(t, dir); len(got) != 1 || got[0] != p.Digest()+bundle.Extension {
		t.Fatalf("the plugin directory holds %v", got)
	}
	for _, pth := range []string{dir, filepath.Join(dir, p.Digest()+bundle.Extension), filepath.Join(dir, indexName)} {
		fi, err := os.Stat(pth)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm&0077 != 0 {
			t.Errorf("%s is mode %o, anybody but its owner can reach it", filepath.Base(pth), perm)
		}
	}

	// again: nothing is fetched, the kept copy is checked and used
	if kinds, statuses = l.Sync([]dynamic.PluginInfo{offer(t, p)}, ws.fetch); len(kinds) != 1 || statuses[0].State != dynamic.PluginLoaded {
		t.Errorf("a second sync lost the plugin: %+v", statuses)
	}
	if ws.fetches != 1 {
		t.Errorf("the plugin was fetched %d times over two syncs, want once", ws.fetches)
	}
	// and a start with no webserver runs it from disk
	fresh := newLoader(t, dir, bundle.Trust{Keys: []bundle.PublicKey{pub}})
	if kinds, statuses = fresh.Cached(); len(kinds) != 1 || len(statuses) != 1 || statuses[0].State != dynamic.PluginLoaded || !statuses[0].Trusted {
		t.Errorf("a start with no webserver did not load the kept plugin: %+v", statuses)
	}

	// no longer offered: unloaded, and gone from disk
	if kinds, statuses = l.Sync(nil, ws.fetch); len(kinds) != 0 || len(statuses) != 0 {
		t.Errorf("a plugin that is no longer offered is still loaded: %+v", statuses)
	}
	if _, ok := l.Plugin(`ThinkstCanary`); ok {
		t.Error("a plugin that is no longer offered can still be run")
	}
	if got := kept(t, dir); len(got) != 0 {
		t.Errorf("a plugin that is no longer offered is still on disk: %v", got)
	}
	if kinds, _ = newLoader(t, dir, bundle.Trust{Keys: []bundle.PublicKey{pub}}).Cached(); len(kinds) != 0 {
		t.Error("a start with no webserver loaded a plugin that was withdrawn")
	}
}

// TestSyncRefuses is everything a webserver can send that is not run.  Each is reported
// with the reason, none of it is evaluated, and none of it is written to disk.
func TestSyncRefuses(t *testing.T) {
	pub, priv := signer(t)
	_, otherPriv := signer(t)
	good := signed(t, priv, plugin(t, `canary`))
	plain := plugin(t, `canary`)
	foreign := signed(t, otherPriv, plain)
	hubspot := signed(t, priv, plugin(t, `hubspot`))
	trust := bundle.Trust{Keys: []bundle.PublicKey{pub}}

	// signed by us, with the source swapped afterwards
	swapped := good
	swapped.Source = append(bytes.Clone(good.Source), "\n// more"...)
	// unsigned, and with the source swapped: two things wrong at once
	unsignedSwapped := plain
	unsignedSwapped.Source = swapped.Source
	// our signature for canary, attached to hubspot
	moved := plugin(t, `hubspot`)
	moved.Signature = good.Signature
	// far too much of it
	huge := plain
	huge.Source = make([]byte, bundle.MaxSize)

	for name, tc := range map[string]struct {
		offer dynamic.PluginInfo
		sent  *bundle.Package // what the webserver answers the fetch with, nil for an error
		want  string
	}{
		`another plugin than the one asked for`: {offer(t, good), &hubspot, `was asked for`},
		`no signature`:                          {offer(t, plain), &plain, `not signed`},
		`a key that is not listed`:              {offer(t, foreign), &foreign, `not trusted`},
		`a signature made for another plugin`:   {offer(t, moved), &moved, `does not match`},
		`a source the manifest does not pin`:    {offer(t, swapped), &swapped, `sha256`},
		// the order of the checks: the signature is asked about before the source is
		`unsigned and a swapped source`: {offer(t, unsignedSwapped), &unsignedSwapped, `not signed`},
		// and that it is the right plugin at all before either
		`the wrong plugin, unsigned`: {offer(t, good), &plain, `not signed`},
		`offered as another kind`: {func() dynamic.PluginInfo {
			o := offer(t, good)
			o.Kind = `Okta`
			return o
		}(), &good, `it was offered as Okta`},
		`more than a plugin may be`:       {offer(t, plain), &huge, `limit`},
		`a fetch the webserver refuses`:   {offer(t, good), nil, `failed to fetch`},
		`an offer with no digest`:         {dynamic.PluginInfo{Kind: `ThinkstCanary`}, &good, `no digest`},
		`an offer whose digest is a path`: {dynamic.PluginInfo{Kind: `ThinkstCanary`, Digest: `../../../etc/cron.d/x`}, &good, `no digest`},
	} {
		dir := filepath.Join(t.TempDir(), `plugins`)
		l := newLoader(t, dir, trust)
		fetch := func(string) (dynamic.PluginPackage, error) {
			if tc.sent == nil {
				return dynamic.PluginPackage{}, errors.New("the server said no")
			}
			return tc.sent.Wire(), nil
		}
		kinds, statuses := l.Sync([]dynamic.PluginInfo{tc.offer}, fetch)
		if len(kinds) != 0 {
			t.Errorf("%s: it was loaded", name)
		}
		if len(statuses) != 1 || statuses[0].State != dynamic.PluginRefused {
			t.Errorf("%s: reported as %+v, want one refusal", name, statuses)
			continue
		}
		if !strings.Contains(statuses[0].Error, tc.want) {
			t.Errorf("%s: refused with %q, want it to say %q", name, statuses[0].Error, tc.want)
		}
		if statuses[0].Trusted {
			t.Errorf("%s: a refused plugin is reported as signed", name)
		}
		if _, ok := l.Plugin(tc.offer.Kind); ok {
			t.Errorf("%s: it can be run", name)
		}
		if got := kept(t, dir); len(got) != 0 {
			t.Errorf("%s: something was written to disk: %v", name, got)
		}
	}
	// `the wrong plugin, unsigned` above is refused for its signature only because the
	// plain canary is the same manifest as the signed one.  With a different manifest the
	// digest is what stops it, before anybody is asked whether it is signed.
	l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), trust)
	unsignedHubspot := plugin(t, `hubspot`)
	_, statuses := l.Sync([]dynamic.PluginInfo{offer(t, good)}, serving().fetchAs(unsignedHubspot))
	if len(statuses) != 1 || !strings.Contains(statuses[0].Error, `was asked for`) {
		t.Errorf("an unsigned plugin sent in place of another was refused with %+v, want the digest to be what stops it", statuses)
	}

	// one bad plugin does not cost the good one beside it
	l = newLoader(t, filepath.Join(t.TempDir(), `plugins`), trust)
	kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, plain), offer(t, hubspot)}, serving(plain, hubspot).fetch)
	if len(kinds) != 1 || kinds[0].Definition.Kind != `HubSpot` || len(statuses) != 2 {
		t.Errorf("a refused plugin took the good one with it: %d kinds, %+v", len(kinds), statuses)
	}
}

// fetchAs answers every fetch with one package, whatever was asked for.
func (w *webserver) fetchAs(p bundle.Package) func(string) (dynamic.PluginPackage, error) {
	return func(string) (dynamic.PluginPackage, error) { return p.Wire(), nil }
}

// TestUnsignedIsTheOperatorsChoice covers Allow-Unsigned-Plugins.  It runs a plugin nobody
// vouches for, and says so.  It does not run one whose signature is wrong.
func TestUnsignedIsTheOperatorsChoice(t *testing.T) {
	pub, priv := signer(t)
	plain := plugin(t, `canary`)
	loose := bundle.Trust{Keys: []bundle.PublicKey{pub}, AllowUnsigned: true}

	l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), loose)
	kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, plain)}, serving(plain).fetch)
	if len(kinds) != 1 || statuses[0].State != dynamic.PluginLoaded {
		t.Fatalf("an unsigned plugin was refused where unsigned plugins are allowed: %+v", statuses)
	}
	if statuses[0].Trusted || statuses[0].KeyID != `` {
		t.Errorf("an unsigned plugin is reported as signed: %+v", statuses[0])
	}

	tampered := signed(t, priv, plugin(t, `hubspot`))
	tampered.Manifest = bytes.Replace(tampered.Manifest, []byte(`"version": "1.0.0"`), []byte(`"version": "1.0.1"`), 1)
	l = newLoader(t, filepath.Join(t.TempDir(), `plugins`), loose)
	if kinds, statuses = l.Sync([]dynamic.PluginInfo{offer(t, tampered)}, serving(tampered).fetch); len(kinds) != 0 ||
		!strings.Contains(statuses[0].Error, `does not match`) {
		t.Errorf("a plugin altered after it was signed was run because unsigned plugins are allowed: %+v", statuses)
	}
}

// TestCachedChecksAgain covers a start with no webserver.  What is on disk is checked the
// way what a webserver sends is: against the configuration as it is now, and against the
// digest it is filed under.
func TestCachedChecksAgain(t *testing.T) {
	pub, priv := signer(t)
	p := signed(t, priv, plugin(t, `canary`))
	other := signed(t, priv, plugin(t, `hubspot`))
	trust := bundle.Trust{Keys: []bundle.PublicKey{pub}}
	dir := filepath.Join(t.TempDir(), `plugins`)
	if kinds, _ := newLoader(t, dir, trust).Sync([]dynamic.PluginInfo{offer(t, p)}, serving(p).fetch); len(kinds) != 1 {
		t.Fatal("the plugin was not loaded to begin with")
	}

	// the key is taken out of the configuration file
	kinds, statuses := newLoader(t, dir, bundle.Trust{}).Cached()
	if len(kinds) != 0 || len(statuses) != 1 || statuses[0].State != dynamic.PluginRefused || !strings.Contains(statuses[0].Error, `not trusted`) {
		t.Errorf("a kept plugin was run after its key was removed: %+v", statuses)
	}
	// another plugin's archive is put where this one's was
	swap, err := other.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, p.Digest()+bundle.Extension), swap, 0600); err != nil {
		t.Fatal(err)
	}
	if kinds, statuses = newLoader(t, dir, trust).Cached(); len(kinds) != 0 || len(statuses) != 1 || statuses[0].State != dynamic.PluginRefused {
		t.Errorf("a kept file that is not the plugin it is filed as was run: %+v", statuses)
	}
	// with a webserver to ask, the same situation repairs itself
	ws := serving(p)
	l := newLoader(t, dir, trust)
	if kinds, statuses = l.Sync([]dynamic.PluginInfo{offer(t, p)}, ws.fetch); len(kinds) != 1 || ws.fetches != 1 {
		t.Errorf("a damaged kept plugin was not fetched again: %d fetches, %+v", ws.fetches, statuses)
	}
	if ld, _ := l.Plugin(`ThinkstCanary`); ld.Plugin == nil || ld.Plugin.Source != string(p.Source) {
		t.Error("after the repair the loaded plugin is not the one that was asked for")
	}
	// a damaged or missing index is no plugins, not a failure
	if err = os.WriteFile(filepath.Join(dir, indexName), []byte(`{`), 0600); err != nil {
		t.Fatal(err)
	}
	if kinds, statuses = newLoader(t, dir, trust).Cached(); len(kinds) != 0 || len(statuses) != 0 {
		t.Errorf("a damaged index loaded something: %+v", statuses)
	}
}

// filled is a configuration of a kind's prototype type with members set by name.
func filled(t *testing.T, pk dynamic.PluginKind, set map[string]any) any {
	t.Helper()
	v := reflect.New(reflect.TypeOf(pk.Prototype))
	for name, val := range set {
		f := v.Elem().FieldByName(name)
		if !f.IsValid() {
			t.Fatalf("the configuration type has no member %s", name)
		}
		f.Set(reflect.ValueOf(val))
	}
	return v.Interface()
}

// TestKindVerifiesConfigurations covers the check a kind carries for its configurations,
// which is the plugin's own and, on top of it, the tags the ingester's operator allows a
// delivered plugin to write to.
func TestKindVerifiesConfigurations(t *testing.T) {
	p := plugin(t, `canary`)
	ok := map[string]any{`Domain`: `example.canary.tools`, `Token`: `abc`, `Api`: []string{`incident`}}
	for name, tc := range map[string]struct {
		prefixes []string
		set      map[string]any
		want     error
		say      string
	}{
		`a good configuration`:               {nil, ok, nil, ``},
		`a missing required member`:          {nil, map[string]any{`Domain`: `example.canary.tools`, `Api`: []string{`incident`}}, nil, `Token`},
		`a value the plugin does not offer`:  {nil, map[string]any{`Domain`: `example.canary.tools`, `Token`: `abc`, `Api`: []string{`everything`}}, nil, `Api`},
		`its default tag, tags restricted`:   {[]string{`corp-`}, ok, ErrTag, `thinkst-incident`},
		`its default tag, allowed`:           {[]string{`corp-`, `thinkst-`}, ok, nil, ``},
		`a tag prefix the operator allows`:   {[]string{`corp-`}, map[string]any{`Domain`: `example.canary.tools`, `Token`: `abc`, `Api`: []string{`incident`}, `Tag_Prefix`: `corp-canary`}, nil, ``},
		`a tag name outside what is allowed`: {[]string{`corp-`}, map[string]any{`Domain`: `example.canary.tools`, `Token`: `abc`, `Api`: []string{`incident`}, `Tag_Name`: `gravwell`}, ErrTag, `gravwell`},
	} {
		l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), bundle.Trust{AllowUnsigned: true}, tc.prefixes...)
		kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, p)}, serving(p).fetch)
		if len(kinds) != 1 {
			t.Fatalf("%s: the plugin did not load: %+v", name, statuses)
		}
		cfg := filled(t, kinds[0], tc.set)
		err := kinds[0].Verify(cfg)
		switch {
		case tc.want == nil && tc.say == `` && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != nil && !errors.Is(err, tc.want):
			t.Errorf("%s: answered %v, want %v", name, err, tc.want)
		case tc.say != `` && (err == nil || !strings.Contains(err.Error(), tc.say)):
			t.Errorf("%s: answered %v, want a refusal that mentions %q", name, err, tc.say)
		}
		// Config is the same check, and hands back what the plugin runs with
		c, cerr := l.Config(`ThinkstCanary`, cfg)
		if (cerr == nil) != (err == nil) {
			t.Errorf("%s: Verify said %v and Config said %v", name, err, cerr)
		}
		if cerr == nil && len(c.Tags()) == 0 {
			t.Errorf("%s: the built configuration writes to no tag", name)
		}
	}
	if _, err := newLoader(t, t.TempDir(), bundle.Trust{}).Config(`ThinkstCanary`, nil); err == nil {
		t.Error("a configuration was built for a kind no plugin is loaded for")
	}
	if _, err := NewLoader(Options{Dir: t.TempDir(), TagPrefixes: []string{`corp-`, ``}}); err == nil {
		t.Error("an empty tag prefix, which would allow every tag, was accepted")
	}
	if _, err := NewLoader(Options{}); err == nil {
		t.Error("a loader was made with nowhere to keep plugins")
	}
}
