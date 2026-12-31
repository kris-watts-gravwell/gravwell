/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

// TestPluginStore and TestPluginCatalog are the conformance suites for a backend that
// holds delivered plugins.  They are in a regular file for the reason TestStore is: a
// backend in another package has to be able to run them.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// TestPluginStore runs every rule the PluginStore interface states against one
// implementation.  newStore must hand back an empty store each time it is called.
func TestPluginStore(t *testing.T, newStore func(t *testing.T) PluginStore) {
	t.Helper()
	for _, tc := range []struct {
		name string
		fn   func(*testing.T, PluginStore)
	}{
		{`Empty`, testPluginsEmpty},
		{`PutAndRead`, testPluginsPutAndRead},
		{`RepeatAndSign`, testPluginsRepeatAndSign},
		{`Conflicts`, testPluginsConflicts},
		{`Update`, testPluginsUpdate},
		{`Delete`, testPluginsDelete},
		{`Reports`, testPluginsReports},
		{`ForgetCredential`, testPluginsForgetCredential},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

// TestPluginCatalog covers what a kind's catalog entry is once plugins are involved.  It
// needs both stores because the answer comes from both: newStores hands back the two
// halves of one backend, empty.
func TestPluginCatalog(t *testing.T, newStores func(t *testing.T) (Store, PluginStore)) {
	t.Helper()
	for _, tc := range []struct {
		name string
		fn   func(*testing.T, Store, PluginStore)
	}{
		{`HighestCompiledVersion`, testCatalogHighestCompiled},
		{`PluginAgainstCompiled`, testCatalogPluginAgainstCompiled},
		{`PluginNeedsARegistration`, testCatalogPluginNeedsARegistration},
		{`PluginOfferIsPerCredential`, testCatalogOfferPerCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ps := newStores(t)
			tc.fn(t, s, ps)
		})
	}
}

// --- fixtures -------------------------------------------------------------------------

// suiteEngine is the engine every plugin in the suite is written for.
const suiteEngine = `quickjs`

// pluginOf is a version of a plugin and a package to go with it.  The package is not a
// real one, a store keeps bytes and does not read them; the digest is over the stand-in
// manifest so that two versions made with different arguments never share one.
func pluginOf(kind, id, version string) (PluginVersion, dynamic.PluginPackage) {
	pkg := dynamic.PluginPackage{
		Manifest: []byte(`{"kind":"` + kind + `","id":"` + id + `","version":"` + version + `"}`),
		Source:   []byte(`gw.register({ poll() {} }); // ` + kind + ` ` + version),
		License:  []byte(`Do as you like with ` + kind + ` ` + version),
		Icon:     []byte(`<svg><desc>` + kind + ` ` + version + `</desc></svg>`),
	}
	sum := sha256.Sum256(pkg.Manifest)
	proto := dynamic.RunnerDefinition{
		Kind:      kind,
		Singleton: true,
		Variables: []dynamic.Variable{{Name: `From-Plugin-` + version[:1], Type: dynamic.ValueType(`string`)}},
		Metadata:  &dynamic.RunnerMetadata{Description: `plugin ` + version},
	}
	return PluginVersion{
		Kind: kind, ID: id, Version: version, Digest: hex.EncodeToString(sum[:]),
		Engine: suiteEngine, API: 1, Size: pkg.Size(),
		Prototype: proto,
	}, pkg
}

// signedBy is a version and package as they are once a key has signed them.
func signedBy(pv PluginVersion, pkg dynamic.PluginPackage, keyID string) (PluginVersion, dynamic.PluginPackage) {
	pv.KeyID = keyID
	pkg.Signature = []byte(`{"key":"` + keyID + `"}`)
	return pv, pkg
}

func mustPut(t *testing.T, ps PluginStore, pv PluginVersion, pkg dynamic.PluginPackage) PluginVersion {
	t.Helper()
	stored, created, err := ps.PutPluginVersion(pv, pkg)
	if err != nil {
		t.Fatalf("failed to store %s %s: %v", pv.Kind, pv.Version, err)
	} else if !created {
		t.Fatalf("storing %s %s for the first time did not create it", pv.Kind, pv.Version)
	}
	return stored
}

func mustEnable(t *testing.T, ps PluginStore, kind, digest string, offerAll bool, credentials ...uuid.UUID) {
	t.Helper()
	if err := ps.UpdatePlugin(Plugin{Kind: kind, Enabled: digest, OfferAll: offerAll, Credentials: credentials}); err != nil {
		t.Fatalf("failed to update plugin %s: %v", kind, err)
	}
}

// compiledDef is a registration made from compiled-in code at a version.
func compiledDef(kind, version string) dynamic.RunnerDefinition {
	rd := kindDef(kind)
	rd.Metadata = &dynamic.RunnerMetadata{Description: `compiled ` + version}
	if version != `` {
		rd.Metadata.Version = dynamic.Version(version)
	}
	return rd
}

// loadedDef is what an ingester running a kind from a plugin registers for it.
func loadedDef(pv PluginVersion) dynamic.RunnerDefinition {
	rd := kindDef(pv.Kind)
	rd.Metadata = &dynamic.RunnerMetadata{
		Version: pv.CanonicalVersion(),
		Plugin:  &dynamic.PluginSource{ID: pv.ID, Digest: pv.Digest},
	}
	return rd
}

func described(t *testing.T, s Store, kind string, credential uuid.UUID) string {
	t.Helper()
	rd, err := s.Kind(kind, credential)
	if errors.Is(err, ErrNotFound) {
		return `nothing`
	} else if err != nil {
		t.Fatalf("failed to read kind %s: %v", kind, err)
	}
	if rd.Metadata == nil {
		return `an entry with no metadata`
	}
	return rd.Metadata.Description
}

// --- the plugin store -------------------------------------------------------------------

func testPluginsEmpty(t *testing.T, ps PluginStore) {
	if all, err := ps.Plugins(); err != nil || len(all) != 0 {
		t.Errorf("an empty store lists %d plugins (%v)", len(all), err)
	}
	if all, err := ps.PluginVersions(); err != nil || len(all) != 0 {
		t.Errorf("an empty store lists %d versions (%v)", len(all), err)
	}
	if all, err := ps.PluginReports(); err != nil || len(all) != 0 {
		t.Errorf("an empty store lists %d reports (%v)", len(all), err)
	}
	pv, _ := pluginOf(`okta`, `okta.example`, `1.0.0`)
	if _, err := ps.PluginVersion(pv.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("PluginVersion on an empty store: %v, want ErrNotFound", err)
	}
	if _, err := ps.PluginPackage(pv.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("PluginPackage on an empty store: %v, want ErrNotFound", err)
	}
	if _, err := ps.Plugin(`okta`); !errors.Is(err, ErrNotFound) {
		t.Errorf("Plugin on an empty store: %v, want ErrNotFound", err)
	}
	for what, err := range map[string]error{
		`UpdatePlugin`:        ps.UpdatePlugin(Plugin{Kind: `okta`}),
		`DeletePlugin`:        ps.DeletePlugin(`okta`),
		`DeletePluginVersion`: ps.DeletePluginVersion(pv.Digest),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s on an empty store: %v, want ErrNotFound", what, err)
		}
	}
}

// testPluginsPutAndRead covers storing: the version and its bytes come back as they went
// in, and a plugin's first version makes its record, disabled and offered to everyone.
func testPluginsPutAndRead(t *testing.T, ps PluginStore) {
	pv, pkg := pluginOf(`okta`, `okta.example`, `1.0.0`)
	stored := mustPut(t, ps, pv, pkg)
	if stored.Uploaded.IsZero() {
		t.Error("a stored version has no upload time")
	}
	got, err := ps.PluginVersion(pv.Digest)
	if err != nil {
		t.Fatalf("failed to read the version back: %v", err)
	}
	if got.PluginInfo != pv.PluginInfo {
		t.Errorf("the version came back as %+v, want %+v", got.PluginInfo, pv.PluginInfo)
	}
	if got.Prototype.Kind != `okta` || len(got.Prototype.Variables) != 1 || got.Prototype.Variables[0].Name != `From-Plugin-1` ||
		got.Prototype.Metadata == nil || got.Prototype.Metadata.Description != `plugin 1.0.0` {
		t.Errorf("the prototype did not survive storage: %+v", got.Prototype)
	}
	if got.Signed() {
		t.Error("an unsigned version reads back as signed")
	}
	back, err := ps.PluginPackage(pv.Digest)
	if err != nil {
		t.Fatalf("failed to read the package back: %v", err)
	}
	if !SamePackage(back, pkg) || back.Signature != nil {
		t.Error("the package did not come back as the bytes that were stored")
	}
	// the store kept its own copy: what the caller does with theirs afterwards is theirs
	pkg.Source[0] ^= 0xff
	pkg.License[0] ^= 0xff
	pkg.Icon[0] ^= 0xff
	if again, _ := ps.PluginPackage(pv.Digest); bytes.Equal(again.Source, pkg.Source) || bytes.Equal(again.License, pkg.License) || bytes.Equal(again.Icon, pkg.Icon) {
		t.Error("the store holds the caller's slice rather than a copy of it")
	}

	p, err := ps.Plugin(`okta`)
	if err != nil {
		t.Fatalf("storing a plugin's first version did not make its record: %v", err)
	}
	if p.Kind != `okta` || p.ID != `okta.example` || p.Enabled != `` || !p.OfferAll || len(p.Credentials) != 0 {
		t.Errorf("a new plugin's record is %+v, want it disabled and offered to every credential", p)
	}

	// a second version is a second version of the same plugin, and enables nothing
	next, nextPkg := pluginOf(`okta`, `okta.example`, `1.1.0`)
	mustPut(t, ps, next, nextPkg)
	if all, _ := ps.Plugins(); len(all) != 1 {
		t.Errorf("two versions of one plugin made %d plugin records", len(all))
	}
	if all, _ := ps.PluginVersions(); len(all) != 2 {
		t.Errorf("two versions were stored and %d are listed", len(all))
	}
	if p, _ = ps.Plugin(`okta`); p.Enabled != `` {
		t.Error("uploading a newer version enabled it")
	}

	// a version a store must not hold
	for why, mod := range map[string]func(*PluginVersion){
		`no digest`:                   func(v *PluginVersion) { v.Digest = `` },
		`a digest that is not one`:    func(v *PluginVersion) { v.Digest = `../../etc/passwd` },
		`no ID`:                       func(v *PluginVersion) { v.ID = `` },
		`no engine`:                   func(v *PluginVersion) { v.Engine = `` },
		`no API`:                      func(v *PluginVersion) { v.API = 0 },
		`a prototype of another kind`: func(v *PluginVersion) { v.Prototype.Kind = `wiz` },
		`a kind that is not a name`:   func(v *PluginVersion) { v.Kind, v.Prototype.Kind = `ok ta`, `ok ta` },
	} {
		bad, badPkg := pluginOf(`jamf`, `jamf.example`, `1.0.0`)
		mod(&bad)
		if _, _, err := ps.PutPluginVersion(bad, badPkg); err == nil {
			t.Errorf("a version with %s was stored", why)
		}
	}
	if _, err := ps.Plugin(`jamf`); !errors.Is(err, ErrNotFound) {
		t.Error("a refused version left a plugin record behind")
	}
}

// testPluginsRepeatAndSign covers a digest that is already stored.  It is not an error and
// changes nothing, except that a signature can be added to a version stored without one:
// the signature is outside the digest so that signing does not rename a version.
func testPluginsRepeatAndSign(t *testing.T, ps PluginStore) {
	pv, pkg := pluginOf(`okta`, `okta.example`, `1.0.0`)
	first := mustPut(t, ps, pv, pkg)

	again, created, err := ps.PutPluginVersion(pv, pkg)
	if err != nil || created {
		t.Fatalf("storing the same version twice: created %v, %v", created, err)
	}
	if !again.Uploaded.Equal(first.Uploaded) {
		t.Error("a repeat upload restamped the version")
	}

	spv, spkg := signedBy(pv, pkg, `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`)
	if got, created, err := ps.PutPluginVersion(spv, spkg); err != nil || created {
		t.Fatalf("adding a signature to a stored version: created %v, %v", created, err)
	} else if got.KeyID != spv.KeyID {
		t.Errorf("after signing the version names key %q", got.KeyID)
	}
	if got, _ := ps.PluginVersion(pv.Digest); !got.Signed() || got.KeyID != spv.KeyID {
		t.Errorf("the stored version did not become signed: %+v", got)
	}
	if got, _ := ps.PluginPackage(pv.Digest); !bytes.Equal(got.Signature, spkg.Signature) || !bytes.Equal(got.Manifest, pkg.Manifest) {
		t.Error("the stored package did not take the signature, or lost its manifest doing so")
	}
	// the same signature again, and the unsigned package again, change nothing
	for what, in := range map[string]struct {
		pv  PluginVersion
		pkg dynamic.PluginPackage
	}{`the signed package again`: {spv, spkg}, `the unsigned package again`: {pv, pkg}} {
		if _, created, err := ps.PutPluginVersion(in.pv, in.pkg); err != nil || created {
			t.Errorf("%s: created %v, %v", what, created, err)
		}
		if got, _ := ps.PluginPackage(pv.Digest); !bytes.Equal(got.Signature, spkg.Signature) {
			t.Errorf("%s changed the stored signature", what)
		}
	}
	// a different signature is refused, and the one that is stored stays
	opv, opkg := signedBy(pv, pkg, `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`)
	if _, _, err := ps.PutPluginVersion(opv, opkg); !errors.Is(err, ErrPluginConflict) {
		t.Errorf("a second, different signature: %v, want ErrPluginConflict", err)
	}
	if got, _ := ps.PluginVersion(pv.Digest); got.KeyID != spv.KeyID {
		t.Errorf("a refused signature replaced the stored one, the version now names %q", got.KeyID)
	}
	if all, _ := ps.PluginVersions(); len(all) != 1 {
		t.Errorf("repeat uploads left %d versions, want 1", len(all))
	}
}

// testPluginsConflicts covers what may not be stored beside what already is.
func testPluginsConflicts(t *testing.T, ps PluginStore) {
	pv, pkg := pluginOf(`okta`, `okta.example`, `1.0.0`)
	mustPut(t, ps, pv, pkg)

	// the same ID and version with other contents: a version is published once
	republished, rpkg := pluginOf(`okta`, `okta.example`, `1.0.0`)
	rpkg.Manifest = append(rpkg.Manifest, ' ')
	sum := sha256.Sum256(rpkg.Manifest)
	republished.Digest = hex.EncodeToString(sum[:])
	// a version of the same plugin under another kind
	moved, mpkg := pluginOf(`wiz`, `okta.example`, `2.0.0`)
	// another plugin taking the kind
	squat, spkg := pluginOf(`okta`, `other.example`, `9.0.0`)

	for why, in := range map[string]struct {
		pv  PluginVersion
		pkg dynamic.PluginPackage
	}{
		`the same version with other contents`:            {republished, rpkg},
		`a version that moves the plugin to another kind`: {moved, mpkg},
		`another plugin for a kind that is taken`:         {squat, spkg},
	} {
		if _, _, err := ps.PutPluginVersion(in.pv, in.pkg); !errors.Is(err, ErrPluginConflict) {
			t.Errorf("%s: %v, want ErrPluginConflict", why, err)
		}
		if _, err := ps.PluginVersion(in.pv.Digest); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s was stored all the same", why)
		}
	}
	if _, err := ps.Plugin(`wiz`); !errors.Is(err, ErrNotFound) {
		t.Error("a refused version made a plugin record for its kind")
	}
	if p, _ := ps.Plugin(`okta`); p.ID != `okta.example` {
		t.Errorf("a refused version changed who holds the kind, it is now %q", p.ID)
	}
}

// testPluginsUpdate covers the one record that says which version is current and whom the
// plugin is offered to.
func testPluginsUpdate(t *testing.T, ps PluginStore) {
	v1, p1 := pluginOf(`okta`, `okta.example`, `1.0.0`)
	v2, p2 := pluginOf(`okta`, `okta.example`, `1.1.0`)
	other, op := pluginOf(`wiz`, `wiz.example`, `1.0.0`)
	mustPut(t, ps, v1, p1)
	mustPut(t, ps, v2, p2)
	mustPut(t, ps, other, op)
	a, b := mustUUID(t), mustUUID(t)

	mustEnable(t, ps, `okta`, v1.Digest, false, a)
	p, _ := ps.Plugin(`okta`)
	if p.Enabled != v1.Digest || p.OfferAll || !slices.Equal(p.Credentials, []uuid.UUID{a}) {
		t.Errorf("after enabling for one credential the plugin is %+v", p)
	}
	if !p.OfferedTo(a) || p.OfferedTo(b) || p.OfferedTo(uuid.Nil()) {
		t.Errorf("a plugin restricted to one credential is offered to: it %v, another %v, none %v", p.OfferedTo(a), p.OfferedTo(b), p.OfferedTo(uuid.Nil()))
	}
	// one write moves a fleet to another version, or back
	mustEnable(t, ps, `okta`, v2.Digest, true)
	if p, _ = ps.Plugin(`okta`); p.Enabled != v2.Digest || !p.OfferAll || !p.OfferedTo(b) {
		t.Errorf("after switching version the plugin is %+v", p)
	}
	mustEnable(t, ps, `okta`, ``, true)
	if p, _ = ps.Plugin(`okta`); p.Enabled != `` {
		t.Errorf("a disabled plugin still names version %s", p.Enabled)
	}
	// the ID is the plugin's, an update does not rename it
	if err := ps.UpdatePlugin(Plugin{Kind: `okta`, ID: `someone.else`, Enabled: v1.Digest, OfferAll: true}); err != nil {
		t.Fatalf("failed to update: %v", err)
	}
	if p, _ = ps.Plugin(`okta`); p.ID != `okta.example` {
		t.Errorf("an update renamed the plugin to %q", p.ID)
	}

	for why, bad := range map[string]Plugin{
		`a version that is not stored`:   {Kind: `okta`, Enabled: hex.EncodeToString(make([]byte, 32))},
		`a version of another plugin`:    {Kind: `okta`, Enabled: other.Digest},
		`an offer to the nil credential`: {Kind: `okta`, Enabled: v1.Digest, Credentials: []uuid.UUID{a, uuid.Nil()}},
	} {
		if err := ps.UpdatePlugin(bad); err == nil {
			t.Errorf("%s was accepted", why)
		}
		if p, _ = ps.Plugin(`okta`); p.Enabled != v1.Digest || !p.OfferAll {
			t.Errorf("%s was refused and still changed the plugin to %+v", why, p)
		}
	}
	if err := ps.UpdatePlugin(Plugin{Kind: `nonesuch`, OfferAll: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("updating a plugin that does not exist: %v, want ErrNotFound", err)
	}
}

// testPluginsDelete covers removal: the enabled version stays until something else is,
// a plugin's last version cannot be taken away on its own, and deleting a plugin takes
// everything.
func testPluginsDelete(t *testing.T, ps PluginStore) {
	v1, p1 := pluginOf(`okta`, `okta.example`, `1.0.0`)
	v2, p2 := pluginOf(`okta`, `okta.example`, `1.1.0`)
	keep, kp := pluginOf(`wiz`, `wiz.example`, `1.0.0`)
	mustPut(t, ps, v1, p1)
	mustPut(t, ps, v2, p2)
	mustPut(t, ps, keep, kp)
	mustEnable(t, ps, `okta`, v2.Digest, true)

	if err := ps.DeletePluginVersion(v2.Digest); !errors.Is(err, ErrPluginInUse) {
		t.Errorf("deleting the enabled version: %v, want ErrPluginInUse", err)
	}
	if _, err := ps.PluginVersion(v2.Digest); err != nil {
		t.Fatalf("a refused delete removed the version: %v", err)
	}
	if err := ps.DeletePluginVersion(v1.Digest); err != nil {
		t.Fatalf("failed to delete a version that is not enabled: %v", err)
	}
	if _, err := ps.PluginPackage(v1.Digest); !errors.Is(err, ErrNotFound) {
		t.Error("a deleted version's package is still held")
	}
	if err := ps.DeletePluginVersion(v1.Digest); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting a version twice: %v, want ErrNotFound", err)
	}
	// The last version does not go on its own, even with the plugin disabled.  A plugin
	// with no version left is a deleted plugin, and deleting a plugin is where the
	// runners that depend on it are asked about, see RemovePlugin: this would be the way
	// round that.
	mustEnable(t, ps, `okta`, ``, true)
	if err := ps.DeletePluginVersion(v2.Digest); !errors.Is(err, ErrPluginInUse) {
		t.Errorf("deleting a disabled plugin's last version: %v, want ErrPluginInUse", err)
	}
	if _, err := ps.PluginVersion(v2.Digest); err != nil {
		t.Fatalf("a refused delete removed the plugin's last version: %v", err)
	}
	if p, err := ps.Plugin(`okta`); err != nil || p.ID != `okta.example` {
		t.Fatalf("a refused delete removed or changed the plugin's record: %+v, %v", p, err)
	}
	// deleting the plugin is how it goes, and that frees the kind
	if err := ps.DeletePlugin(`okta`); err != nil {
		t.Fatalf("failed to delete a plugin with one version left: %v", err)
	}
	if _, err := ps.PluginVersion(v2.Digest); !errors.Is(err, ErrNotFound) {
		t.Error("deleting the plugin left its last version")
	}
	taken, tp := pluginOf(`okta`, `other.example`, `1.0.0`)
	mustPut(t, ps, taken, tp)

	// deleting a plugin takes every version, enabled or not, and nothing else
	v3, p3 := pluginOf(`okta`, `other.example`, `1.1.0`)
	mustPut(t, ps, v3, p3)
	mustEnable(t, ps, `okta`, v3.Digest, true)
	if err := ps.DeletePlugin(`okta`); err != nil {
		t.Fatalf("failed to delete a plugin: %v", err)
	}
	for _, digest := range []string{taken.Digest, v3.Digest} {
		if _, err := ps.PluginVersion(digest); !errors.Is(err, ErrNotFound) {
			t.Error("deleting a plugin left one of its versions")
		}
	}
	if _, err := ps.Plugin(`wiz`); err != nil {
		t.Errorf("deleting one plugin took another: %v", err)
	}
	if _, err := ps.PluginVersion(keep.Digest); err != nil {
		t.Errorf("deleting one plugin took another's version: %v", err)
	}
	if err := ps.DeletePlugin(`okta`); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting a plugin twice: %v, want ErrNotFound", err)
	}
}

// testPluginsReports covers what ingesters say about the plugins they were offered: filed
// by record like everything else an ingester reports, the complete set each time.
func testPluginsReports(t *testing.T, ps PluginStore) {
	id, other := mustUUID(t), mustUUID(t)
	a, b := rec(id), IngesterKey{UUID: id, Credential: other}
	pv, _ := pluginOf(`okta`, `okta.example`, `1.0.0`)
	loaded := dynamic.PluginStatus{PluginInfo: pv.PluginInfo, State: dynamic.PluginLoaded, Trusted: true, KeyID: `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`}
	refused := dynamic.PluginStatus{PluginInfo: pv.PluginInfo, State: dynamic.PluginRefused, Error: `it is not signed`}

	if err := ps.ReplacePluginReport(a, &dynamic.PluginReport{Engine: suiteEngine, APIs: []int{1}, Plugins: []dynamic.PluginStatus{loaded}}); err != nil {
		t.Fatalf("failed to store a report: %v", err)
	}
	if err := ps.ReplacePluginReport(b, &dynamic.PluginReport{Engine: suiteEngine, APIs: []int{1, 2}, Plugins: []dynamic.PluginStatus{refused}}); err != nil {
		t.Fatalf("failed to store a second report: %v", err)
	}
	rows, err := ps.PluginReports()
	if err != nil {
		t.Fatalf("failed to list reports: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("one UUID reporting under two credentials left %d reports, want 2", len(rows))
	}
	for _, row := range rows {
		if row.Ingester != id || row.Updated.IsZero() || row.Report.Engine != suiteEngine || len(row.Report.Plugins) != 1 {
			t.Errorf("a report came back as %+v", row)
			continue
		}
		got := row.Report.Plugins[0]
		switch row.Credential {
		case suiteCredential:
			if got != loaded || !slices.Equal(row.Report.APIs, []int{1}) {
				t.Errorf("the first credential's report is %+v", row.Report)
			}
		case other:
			if got != refused || !slices.Equal(row.Report.APIs, []int{1, 2}) {
				t.Errorf("the second credential's report is %+v", row.Report)
			}
		default:
			t.Errorf("a report is filed under credential %v", row.Credential)
		}
	}
	// the complete set each time, and none at all means the ingester takes no plugins
	if err = ps.ReplacePluginReport(a, &dynamic.PluginReport{Engine: suiteEngine, APIs: []int{1}}); err != nil {
		t.Fatal(err)
	}
	if err = ps.ReplacePluginReport(b, nil); err != nil {
		t.Fatal(err)
	}
	if rows, _ = ps.PluginReports(); len(rows) != 1 || rows[0].Credential != suiteCredential || len(rows[0].Report.Plugins) != 0 {
		t.Errorf("after replacing one report and withdrawing the other the store holds %+v", rows)
	}
	for _, bad := range []IngesterKey{{UUID: id}, {Credential: other}} {
		if err = ps.ReplacePluginReport(bad, &dynamic.PluginReport{Engine: suiteEngine}); err == nil {
			t.Errorf("a report was filed under the incomplete record %+v", bad)
		}
	}

	// forgetting an ingester takes its reports under every credential
	if err = ps.ReplacePluginReport(b, &dynamic.PluginReport{Engine: suiteEngine}); err != nil {
		t.Fatal(err)
	}
	stays := rec(mustUUID(t))
	if err = ps.ReplacePluginReport(stays, &dynamic.PluginReport{Engine: suiteEngine}); err != nil {
		t.Fatal(err)
	}
	if err = ps.ForgetPluginIngester(id); err != nil {
		t.Fatalf("failed to forget an ingester's reports: %v", err)
	}
	if rows, _ = ps.PluginReports(); len(rows) != 1 || rows[0].Ingester != stays.UUID {
		t.Errorf("after forgetting an ingester the store holds %+v, want only the other ingester's", rows)
	}
	if err = ps.ForgetPluginIngester(mustUUID(t)); err != nil {
		t.Errorf("forgetting an ingester that never reported failed: %v", err)
	}
}

// testPluginsForgetCredential covers a deleted credential.  Its reports go, and it leaves
// every offer list.  A list that loses its last credential offers the plugin to nobody: it
// must never turn into an offer to everyone.
func testPluginsForgetCredential(t *testing.T, ps PluginStore) {
	gone, kept := mustUUID(t), mustUUID(t)
	only, op := pluginOf(`okta`, `okta.example`, `1.0.0`)
	both, bp := pluginOf(`wiz`, `wiz.example`, `1.0.0`)
	all, ap := pluginOf(`jamf`, `jamf.example`, `1.0.0`)
	mustPut(t, ps, only, op)
	mustPut(t, ps, both, bp)
	mustPut(t, ps, all, ap)
	mustEnable(t, ps, `okta`, only.Digest, false, gone)
	mustEnable(t, ps, `wiz`, both.Digest, false, gone, kept)
	mustEnable(t, ps, `jamf`, all.Digest, true)
	id := mustUUID(t)
	for _, key := range []IngesterKey{{UUID: id, Credential: gone}, {UUID: id, Credential: kept}} {
		if err := ps.ReplacePluginReport(key, &dynamic.PluginReport{Engine: suiteEngine}); err != nil {
			t.Fatal(err)
		}
	}

	if err := ps.ForgetPluginCredential(gone); err != nil {
		t.Fatalf("failed to forget a credential: %v", err)
	}
	if rows, _ := ps.PluginReports(); len(rows) != 1 || rows[0].Credential != kept {
		t.Errorf("after forgetting a credential the reports are %+v, want only the other credential's", rows)
	}
	p, _ := ps.Plugin(`okta`)
	if p.OfferAll || len(p.Credentials) != 0 {
		t.Errorf("a plugin whose only credential was deleted is now %+v, want it offered to nobody", p)
	}
	if p.OfferedTo(kept) || p.OfferedTo(gone) {
		t.Error("a plugin whose only credential was deleted is offered to someone")
	}
	if p.Enabled != only.Digest {
		t.Error("forgetting a credential disabled a plugin")
	}
	if p, _ = ps.Plugin(`wiz`); !slices.Equal(p.Credentials, []uuid.UUID{kept}) {
		t.Errorf("the other credential's offer was disturbed: %+v", p)
	}
	if p, _ = ps.Plugin(`jamf`); !p.OfferAll {
		t.Error("forgetting a credential withdrew a plugin offered to everyone")
	}
	if err := ps.ForgetPluginCredential(mustUUID(t)); err != nil {
		t.Errorf("forgetting a credential nothing names failed: %v", err)
	}
	if err := ps.ForgetPluginCredential(uuid.Nil()); err == nil {
		t.Error("forgetting the nil credential was accepted")
	}
}

// --- the catalog ------------------------------------------------------------------------

// testCatalogHighestCompiled covers two builds on one credential that disagree: the kind
// is described by the higher version, whichever registered last.
func testCatalogHighestCompiled(t *testing.T, s Store, _ PluginStore) {
	older, newer := rec(mustUUID(t)), rec(mustUUID(t))
	register := func(key IngesterKey, version string) {
		t.Helper()
		if err := s.ReplaceKinds(key, `hosted`, []dynamic.RunnerDefinition{compiledDef(`okta`, version)}); err != nil {
			t.Fatal(err)
		}
	}
	register(older, `1.0.0`)
	register(newer, `1.2.0`)
	if got := described(t, s, `okta`, suiteCredential); got != `compiled 1.2.0` {
		t.Errorf("with the higher version registered last the kind is described by %s", got)
	}
	register(older, `1.0.0`)
	if got := described(t, s, `okta`, suiteCredential); got != `compiled 1.2.0` {
		t.Errorf("with the lower version registered last the kind is described by %s, the answer followed who connected last", got)
	}
	// a build that declares no version is lower than every build that does
	register(older, ``)
	if got := described(t, s, `okta`, suiteCredential); got != `compiled 1.2.0` {
		t.Errorf("a build with no version outranked one with a version: %s", got)
	}
}

// testCatalogPluginAgainstCompiled is the version rule between the two sources.  A plugin
// describes the kind only when its version is strictly higher than the highest compiled-in
// version registered under the credential, and it is described by the stored manifest.
func testCatalogPluginAgainstCompiled(t *testing.T, s Store, ps PluginStore) {
	v12, p12 := pluginOf(`okta`, `okta.example`, `1.2.0`)
	v20, p20 := pluginOf(`okta`, `okta.example`, `2.0.0`)
	mustPut(t, ps, v12, p12)
	mustPut(t, ps, v20, p20)
	mustEnable(t, ps, `okta`, v12.Digest, true)
	onPlugin, onCompiled := rec(mustUUID(t)), rec(mustUUID(t))
	if err := s.ReplaceKinds(onPlugin, `hosted`, []dynamic.RunnerDefinition{loadedDef(v12)}); err != nil {
		t.Fatal(err)
	}
	compiled := func(version string) {
		t.Helper()
		if err := s.ReplaceKinds(onCompiled, `hosted`, []dynamic.RunnerDefinition{compiledDef(`okta`, version)}); err != nil {
			t.Fatal(err)
		}
	}

	// nobody has it compiled in: the plugin, from the manifest the server holds and not
	// from what the ingester registered
	rd, err := s.Kind(`okta`, suiteCredential)
	if err != nil {
		t.Fatalf("a loaded, enabled plugin does not describe its kind: %v", err)
	}
	if len(rd.Variables) != 1 || rd.Variables[0].Name != `From-Plugin-1` {
		t.Errorf("a plugin kind is described by %+v, want the stored manifest's variables", rd.Variables)
	}
	if !rd.Singleton {
		t.Error("a plugin kind is not a singleton")
	}
	if rd.Metadata == nil || rd.Metadata.Plugin == nil || rd.Metadata.Plugin.Digest != v12.Digest || rd.Metadata.Plugin.ID != v12.ID {
		t.Errorf("a plugin kind does not say which plugin version describes it: %+v", rd.Metadata)
	}
	if rd.CredentialID != suiteCredential {
		t.Errorf("the entry is filed under %v", rd.CredentialID)
	}

	for _, tc := range []struct{ compiled, want string }{
		{`1.0.0`, `plugin 1.2.0`},   // lower: the plugin
		{`1.2.0`, `compiled 1.2.0`}, // a tie goes to compiled-in
		{`1.3.0`, `compiled 1.3.0`}, // higher: compiled-in
		{``, `plugin 1.2.0`},        // no version is the lowest there is
	} {
		compiled(tc.compiled)
		if got := described(t, s, `okta`, suiteCredential); got != tc.want {
			t.Errorf("plugin 1.2.0 against compiled-in %q: the kind is described by %s, want %s", tc.compiled, got, tc.want)
		}
	}
	// the catalog lists the kind once for the credential, whichever source won
	compiled(`1.3.0`)
	kinds, err := s.Kinds()
	if err != nil {
		t.Fatal(err)
	}
	if len(kinds) != 1 || kinds[0].Metadata == nil || kinds[0].Metadata.Description != `compiled 1.3.0` || kinds[0].Metadata.Plugin != nil {
		t.Errorf("with both sources registered the catalog is %+v, want the one winning entry", kinds)
	}

	// enabling a higher plugin version flips it back, though the ingester on the plugin
	// has not moved to it yet: the stored manifest describes the kind
	mustEnable(t, ps, `okta`, v20.Digest, true)
	if got := described(t, s, `okta`, suiteCredential); got != `plugin 2.0.0` {
		t.Errorf("plugin 2.0.0 against compiled-in 1.3.0: described by %s", got)
	}
	// disabled, the plugin is out of it, and so is the registration that was made from it
	mustEnable(t, ps, `okta`, ``, true)
	if got := described(t, s, `okta`, suiteCredential); got != `compiled 1.3.0` {
		t.Errorf("with the plugin disabled the kind is described by %s", got)
	}
	if err := s.ReplaceKinds(onCompiled, `hosted`, nil); err != nil {
		t.Fatal(err)
	}
	if got := described(t, s, `okta`, suiteCredential); got != `nothing` {
		t.Errorf("a registration made from a disabled plugin still describes the kind: %s", got)
	}
}

// testCatalogPluginNeedsARegistration covers a plugin nobody has loaded.  Like a
// compiled-in kind nobody has registered, it is not in the catalog: nothing could run a
// runner of it.
func testCatalogPluginNeedsARegistration(t *testing.T, s Store, ps PluginStore) {
	pv, pkg := pluginOf(`okta`, `okta.example`, `2.0.0`)
	mustPut(t, ps, pv, pkg)
	mustEnable(t, ps, `okta`, pv.Digest, true)
	if got := described(t, s, `okta`, suiteCredential); got != `nothing` {
		t.Errorf("an enabled plugin no ingester has loaded is in the catalog: %s", got)
	}
	// with only compiled-in ingesters it is still theirs, however high the plugin's version
	key := rec(mustUUID(t))
	if err := s.ReplaceKinds(key, `hosted`, []dynamic.RunnerDefinition{compiledDef(`okta`, `1.0.0`)}); err != nil {
		t.Fatal(err)
	}
	if got := described(t, s, `okta`, suiteCredential); got != `compiled 1.0.0` {
		t.Errorf("a plugin no ingester has loaded describes the kind: %s", got)
	}
	// once one ingester under the credential runs it, it competes
	if err := s.ReplaceKinds(rec(mustUUID(t)), `hosted`, []dynamic.RunnerDefinition{loadedDef(pv)}); err != nil {
		t.Fatal(err)
	}
	if got := described(t, s, `okta`, suiteCredential); got != `plugin 2.0.0` {
		t.Errorf("a loaded plugin with the higher version does not describe the kind: %s", got)
	}
}

// testCatalogOfferPerCredential covers a plugin offered to one credential and not another.
// It describes the kind only where it is offered.
func testCatalogOfferPerCredential(t *testing.T, s Store, ps PluginStore) {
	other := mustUUID(t)
	pv, pkg := pluginOf(`okta`, `okta.example`, `2.0.0`)
	mustPut(t, ps, pv, pkg)
	mustEnable(t, ps, `okta`, pv.Digest, false, suiteCredential)
	for _, key := range []IngesterKey{rec(mustUUID(t)), {UUID: mustUUID(t), Credential: other}} {
		if err := s.ReplaceKinds(key, `hosted`, []dynamic.RunnerDefinition{loadedDef(pv)}); err != nil {
			t.Fatal(err)
		}
	}
	if got := described(t, s, `okta`, suiteCredential); got != `plugin 2.0.0` {
		t.Errorf("the credential the plugin is offered to sees %s", got)
	}
	if got := described(t, s, `okta`, other); got != `nothing` {
		t.Errorf("a credential the plugin is not offered to sees %s", got)
	}
	mustEnable(t, ps, `okta`, pv.Digest, false)
	if got := described(t, s, `okta`, suiteCredential); got != `nothing` {
		t.Errorf("a plugin offered to nobody still describes the kind: %s", got)
	}
}
