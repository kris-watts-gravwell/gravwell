/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// pluginDir is where the plugins written for the JavaScript runtime live.
var pluginDir = filepath.Join(`..`, `..`, `..`, `..`, `hosted`, `jsplugin`, `plugins`)

// realPlugin is one of those plugins as a package.
func realPlugin(t *testing.T, name string) bundle.Package {
	t.Helper()
	read := func(file string) []byte {
		b, err := os.ReadFile(filepath.Join(pluginDir, name, file))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return bundle.Package{Manifest: read(bundle.ManifestName), Source: read(bundle.SourceName)}
}

// reversion is a plugin with its version changed, which is another version of the same
// plugin: a different manifest pinning the same source.
func reversion(t *testing.T, p bundle.Package, from, to string) bundle.Package {
	t.Helper()
	was := []byte(`"version": "` + from + `"`)
	if !bytes.Contains(p.Manifest, was) {
		t.Fatalf("the manifest is not version %s", from)
	}
	p.Manifest = bytes.Replace(p.Manifest, was, []byte(`"version": "`+to+`"`), 1)
	return p
}

func packed(t *testing.T, p bundle.Package) []byte {
	t.Helper()
	b, err := p.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// upload stores a plugin through the same check an upload gets.
func (h *harness) upload(t *testing.T, p bundle.Package) server.PluginVersion {
	t.Helper()
	pv, _, err := h.store.AddPlugin(packed(t, p))
	if err != nil {
		t.Fatalf("failed to store the plugin: %v", err)
	}
	return pv
}

func (h *harness) enable(t *testing.T, pv server.PluginVersion, offerAll bool, credentials ...uuid.UUID) {
	t.Helper()
	if err := h.store.UpdatePlugin(server.Plugin{Kind: pv.Kind, Enabled: pv.Digest, OfferAll: offerAll, Credentials: credentials}); err != nil {
		t.Fatal(err)
	}
}

func rpcCall(t *testing.T, s *rpc.Session, method string, params, result any) error {
	t.Helper()
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	return s.Call(ctx, method, params, result)
}

// canRun is what an ingester with the JavaScript engine says it can run.
var canRun = dynamic.ListPluginsRequest{Engine: manifest.Engine, APIs: []int{manifest.APIVersion}}

func pluginsOffered(t *testing.T, s *rpc.Session, req dynamic.ListPluginsRequest) (kinds []string) {
	t.Helper()
	var list dynamic.PluginList
	if err := rpcCall(t, s, dynamic.MethodListPlugins, req, &list); err != nil {
		t.Fatalf("listPlugins failed: %v", err)
	}
	for _, pi := range list.Plugins {
		kinds = append(kinds, pi.Kind+` `+pi.Version)
	}
	return
}

// TestAddPlugin covers the upload check.  What is stored is exactly what was uploaded,
// described from its manifest, and an archive an ingester would not read is not stored.
func TestAddPlugin(t *testing.T) {
	s := NewStore()
	p := realPlugin(t, `canary`)
	pv, created, err := s.AddPlugin(packed(t, p))
	if err != nil || !created {
		t.Fatalf("a real plugin was not stored: created %v, %v", created, err)
	}
	if pv.Kind != `ThinkstCanary` || pv.ID != `thinkst.ingesters.gravwell.io` || pv.Version != `1.0.0` ||
		pv.Digest != p.Digest() || pv.Engine != manifest.Engine || pv.API != manifest.APIVersion || pv.Signed() {
		t.Errorf("stored as %+v", pv.PluginInfo)
	}
	if pv.Size != len(p.Manifest)+len(p.Source) {
		t.Errorf("stored size %d, the plugin is %d bytes", pv.Size, len(p.Manifest)+len(p.Source))
	}
	if !pv.Prototype.Singleton {
		t.Error("a plugin was stored as something other than a singleton")
	}
	// the manifest gives Lookback a default of 24.  It is not carried into the catalog as
	// a value: defaults are the plugin host's to apply, not a form's to start from.
	var sawLookback bool
	for _, v := range pv.Prototype.Variables {
		sawLookback = sawLookback || v.Name == `Lookback`
		if v.Value != nil {
			t.Errorf("the stored prototype carries a value for %s: %v", v.Name, v.Value)
		}
	}
	if !sawLookback {
		t.Fatalf("the prototype has no Lookback: %+v", pv.Prototype.Variables)
	}
	pkg, err := s.PluginPackage(pv.Digest)
	if err != nil || !bytes.Equal(pkg.Manifest, p.Manifest) || !bytes.Equal(pkg.Source, p.Source) || pkg.Signature != nil {
		t.Errorf("the stored package is not the bytes that were uploaded (%v)", err)
	}
	if _, created, err = s.AddPlugin(packed(t, p)); err != nil || created {
		t.Errorf("the same upload again: created %v, %v", created, err)
	}

	// signed later, by its author: the same version, now carrying the signature
	pub, priv, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signed := p
	if signed.Signature, err = bundle.Sign(priv, p.Manifest); err != nil {
		t.Fatal(err)
	}
	if pv, created, err = s.AddPlugin(packed(t, signed)); err != nil || created || pv.KeyID != pub.ID() {
		t.Errorf("signing a stored version: created %v, key %q, %v", created, pv.KeyID, err)
	}

	for why, archive := range map[string][]byte{
		`not an archive`:        []byte(`gw.register({ poll() {} });`),
		`an empty upload`:       nil,
		`a manifest on its own`: p.Manifest,
		`an oversized upload`:   make([]byte, bundle.MaxSize+1),
	} {
		if _, _, err := s.AddPlugin(archive); err == nil {
			t.Errorf("%s was stored", why)
		}
	}
	if all, _ := s.PluginVersions(); len(all) != 1 {
		t.Errorf("the store holds %d versions after one plugin and four refusals", len(all))
	}
}

// TestPluginsAreOfferedByCredentialAndEngine covers what an ingester is told it should
// hold.  A plugin has to be enabled, offered to the credential the ingester connected
// with, and written for an engine and API the ingester has.  The credential is the
// session's: nothing in the request widens what is listed or what is sent.
func TestPluginsAreOfferedByCredentialAndEngine(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	canary := h.upload(t, realPlugin(t, `canary`))
	hubspot := h.upload(t, realPlugin(t, `hubspot`))
	n8n := h.upload(t, realPlugin(t, `n8n`))
	ours := h.dial(t, nil)
	theirs := h.dialWith(t, other, uuid.New(), `test`, nil)

	// stored and not enabled is offered to nobody
	if got := pluginsOffered(t, ours, canRun); len(got) != 0 {
		t.Fatalf("plugins that are not enabled were offered: %v", got)
	}
	h.enable(t, canary, true)              // everyone
	h.enable(t, hubspot, false, h.cred.ID) // us only
	h.enable(t, n8n, false, other.ID)      // them only
	if got := pluginsOffered(t, ours, canRun); !slices.Equal(got, []string{`HubSpot 1.0.0`, `ThinkstCanary 1.0.0`}) {
		t.Errorf("our credential was offered %v", got)
	}
	if got := pluginsOffered(t, theirs, canRun); !slices.Equal(got, []string{`N8n 1.0.0`, `ThinkstCanary 1.0.0`}) {
		t.Errorf("the other credential was offered %v", got)
	}
	// an ingester is offered only what it can run
	for why, req := range map[string]dynamic.ListPluginsRequest{
		`another engine`:  {Engine: `wasm`, APIs: []int{manifest.APIVersion}},
		`no engine`:       {APIs: []int{manifest.APIVersion}},
		`another API`:     {Engine: manifest.Engine, APIs: []int{manifest.APIVersion + 1}},
		`no API versions`: {Engine: manifest.Engine},
	} {
		if got := pluginsOffered(t, ours, req); len(got) != 0 {
			t.Errorf("an ingester with %s was offered %v", why, got)
		}
	}

	// fetching: what is offered to us, exactly as stored
	var pkg dynamic.PluginPackage
	if err := rpcCall(t, ours, dynamic.MethodGetPlugin, dynamic.GetPluginRequest{Digest: hubspot.Digest}, &pkg); err != nil {
		t.Fatalf("fetching a plugin offered to us failed: %v", err)
	}
	want := realPlugin(t, `hubspot`)
	if !bytes.Equal(pkg.Manifest, want.Manifest) || !bytes.Equal(pkg.Source, want.Source) {
		t.Error("the plugin that was sent is not the plugin that was stored")
	}
	if got, m, err := bundle.Open(packed(t, bundle.FromWire(pkg))); err != nil || m.Kind != `HubSpot` || got.Digest() != hubspot.Digest {
		t.Errorf("what was sent does not check out as the plugin that was asked for: %v", err)
	}
	// and nothing else: knowing a digest is not being offered the plugin
	older := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `0.9.0`))
	for why, digest := range map[string]string{
		`a plugin offered to another credential`:       n8n.Digest,
		`a stored version that is not the enabled one`: older.Digest,
		`a digest nothing is stored under`:             strings.Repeat(`0`, 64),
		`something that is not a digest`:               `../` + hubspot.Digest,
		`no digest`:                                    ``,
	} {
		var got dynamic.PluginPackage
		err := rpcCall(t, ours, dynamic.MethodGetPlugin, dynamic.GetPluginRequest{Digest: digest}, &got)
		if err == nil || got.Manifest != nil || got.Source != nil {
			t.Errorf("%s was sent (%v)", why, err)
		} else if !strings.Contains(err.Error(), server.ErrNotFound.Error()) {
			t.Errorf("%s was refused with %v, which says more than that it was not found", why, err)
		}
	}
	// withdrawn from us, it stops being sent
	h.enable(t, hubspot, false, other.ID)
	if err := rpcCall(t, ours, dynamic.MethodGetPlugin, dynamic.GetPluginRequest{Digest: hubspot.Digest}, &pkg); err == nil {
		t.Error("a plugin withdrawn from our credential was still sent")
	}
	if got := pluginsOffered(t, ours, canRun); !slices.Equal(got, []string{`ThinkstCanary 1.0.0`}) {
		t.Errorf("after the withdrawal our credential was offered %v", got)
	}
}

// loadedKind is what an ingester running a plugin registers for its kind: the digest, and
// whatever it likes for the rest.
func loadedKind(pv server.PluginVersion) dynamic.RunnerDefinition {
	return dynamic.RunnerDefinition{
		Kind:      pv.Kind,
		Variables: []dynamic.Variable{{Name: `Made-Up`, Type: dynamic.ValueType(`string`), Required: true}},
		Metadata: &dynamic.RunnerMetadata{
			Description: `whatever the ingester said`,
			Plugin:      &dynamic.PluginSource{ID: pv.ID, Digest: pv.Digest},
		},
	}
}

// TestPluginKindIsDescribedByTheStoredManifest covers a registration that says a kind is
// run from a plugin.  The claim is checked against what is stored, and the kind is then
// described by the stored manifest: nothing the ingester said about it is kept.  A claim
// that does not hold drops that kind and leaves the rest of the registration alone.
func TestPluginKindIsDescribedByTheStoredManifest(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	canary := h.upload(t, realPlugin(t, `canary`))
	older := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `0.9.0`))
	n8n := h.upload(t, realPlugin(t, `n8n`))
	h.enable(t, canary, true)
	h.enable(t, n8n, false, other.ID)

	id := uuid.New()
	sess := h.dialID(t, id)
	register := func(kinds ...dynamic.RunnerDefinition) (dropped []string) {
		t.Helper()
		var res struct{ Dropped []string }
		req := dynamic.RegisterKindsRequest{Kinds: kinds, Plugins: &dynamic.PluginReport{Engine: manifest.Engine, APIs: []int{1}}}
		if err := rpcCall(t, sess, dynamic.MethodRegisterKinds, req, &res); err != nil {
			t.Fatalf("the registration failed: %v", err)
		}
		return res.Dropped
	}
	registered := func() (names []string) {
		t.Helper()
		kinds, err := h.store.IngesterKinds(h.key(id))
		if err != nil {
			t.Fatal(err)
		}
		for _, rd := range kinds {
			names = append(names, rd.Kind)
		}
		return
	}

	if dropped := register(loadedKind(canary), proto(t)); len(dropped) != 0 {
		t.Fatalf("a genuine plugin kind was dropped: %v", dropped)
	}
	rd, err := h.store.Kind(canary.Kind, h.cred.ID)
	if err != nil {
		t.Fatalf("the plugin's kind is not in the catalog: %v", err)
	}
	var names []string
	for _, v := range rd.Variables {
		names = append(names, v.Name)
	}
	if slices.Contains(names, `Made-Up`) || !slices.Contains(names, `Domain`) || !slices.Contains(names, `Token`) {
		t.Errorf("the plugin kind is described by %v, want the manifest's variables and none of the ingester's", names)
	}
	if !rd.Singleton || rd.Metadata == nil || rd.Metadata.Description == `whatever the ingester said` ||
		rd.Metadata.Plugin == nil || rd.Metadata.Plugin.Digest != canary.Digest || rd.Metadata.Version.String() != `1.0.0` {
		t.Errorf("the plugin kind's entry is %+v with metadata %+v", rd, rd.Metadata)
	}
	// and what the ingester itself is recorded as having registered is the same
	own, _ := h.store.IngesterKinds(h.key(id))
	for _, k := range own {
		if k.Kind == canary.Kind && (len(k.Variables) == 1 || !k.Singleton) {
			t.Errorf("the ingester's own record of the plugin kind kept what it sent: %+v", k)
		}
	}
	if rows, _ := h.store.PluginReports(); len(rows) != 1 || rows[0].Ingester != id || rows[0].Report.Engine != manifest.Engine {
		t.Errorf("the plugin report that came with the registration was not stored: %+v", rows)
	}

	// a version that is stored and not the enabled one is still accepted: mid rollout
	// some ingesters are on the previous version, and their kind must not vanish
	if dropped := register(loadedKind(older)); len(dropped) != 0 || !slices.Equal(registered(), []string{canary.Kind}) {
		t.Errorf("an ingester still on the previous version lost its kind: dropped %v, registered %v", dropped, registered())
	}

	// claims that do not hold
	wrongKind := loadedKind(canary)
	wrongKind.Kind = `testplugin`
	unknown := loadedKind(canary)
	unknown.Metadata.Plugin = &dynamic.PluginSource{ID: canary.ID, Digest: strings.Repeat(`a`, 64)}
	junk := loadedKind(canary)
	junk.Metadata.Plugin = &dynamic.PluginSource{Digest: `not a digest`}
	for why, claim := range map[string]dynamic.RunnerDefinition{
		`a plugin version stored for another kind`: wrongKind,
		`a digest nothing is stored under`:         unknown,
		`something that is not a digest`:           junk,
		`a plugin not offered to this credential`:  loadedKind(n8n),
	} {
		dropped := register(claim, proto(t))
		if len(dropped) != 1 || !strings.HasPrefix(dropped[0], claim.Kind+`:`) {
			t.Errorf("%s: dropped %v, want just that kind with a reason", why, dropped)
		}
		if got := registered(); !slices.Equal(got, []string{`testplugin`}) {
			t.Errorf("%s: the ingester is registered for %v, want only its compiled-in kind", why, got)
		}
		if why == `a plugin version stored for another kind` {
			// the compiled-in testplugin is what is registered, not the plugin's description
			if k, _ := h.store.Kind(`testplugin`, h.cred.ID); k.Metadata != nil && k.Metadata.Plugin != nil {
				t.Error("a plugin's description was filed under a kind the plugin is not for")
			}
		}
	}

	// an ingester that stops taking plugins sends no report, and the stored one goes
	if err := rpcCall(t, sess, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{proto(t)}}, nil); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.store.PluginReports(); len(rows) != 0 {
		t.Errorf("a registration with no plugin report left the old one: %+v", rows)
	}
}

// TestServerWithoutPluginsOffersNone covers a server that was given no plugin store.  It
// has nothing to check a plugin kind against, so it keeps none, and it offers none: an
// empty list, which has an ingester let go of any it kept from before rather than go on
// declaring a kind this server will drop.
func TestServerWithoutPluginsOffersNone(t *testing.T) {
	ra := newRigAuth(t)
	store := NewStore()
	api := server.NewAPI(store, nil)
	sess := rigSession(t, ra, api)

	var list dynamic.PluginList
	err := rpcCall(t, sess, dynamic.MethodListPlugins, canRun, &list)
	if err != nil || len(list.Plugins) != 0 {
		t.Errorf("listPlugins on a server without plugins answered %+v, %v", list, err)
	}
	err = rpcCall(t, sess, dynamic.MethodGetPlugin, dynamic.GetPluginRequest{Digest: strings.Repeat(`a`, 64)}, nil)
	if err == nil || !strings.Contains(err.Error(), server.ErrNoPlugins.Error()) {
		t.Errorf("getPlugin on a server without plugins answered %v", err)
	}
	claim := loadedKind(server.PluginVersion{Kind: `ThinkstCanary`, ID: `x`, Digest: strings.Repeat(`a`, 64)})
	var res struct{ Dropped []string }
	if err = rpcCall(t, sess, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{claim, proto(t)}}, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Dropped) != 1 {
		t.Errorf("a server without plugins dropped %v, want the plugin kind", res.Dropped)
	}
	kinds, _ := store.Kinds()
	if len(kinds) != 1 || kinds[0].Kind != `testplugin` {
		t.Errorf("a server without plugins kept %+v", kinds)
	}
}

// TestForgettingTakesPluginState covers the two forgets reaching the plugin half: an
// ingester's report goes with the ingester, and a deleted credential leaves every offer.
func TestForgettingTakesPluginState(t *testing.T) {
	h := newHarness(t)
	gone := newCred(t, h.creds, `gone`)
	canary := h.upload(t, realPlugin(t, `canary`))
	h.enable(t, canary, false, gone.ID)
	id := uuid.New()
	for _, cred := range []uuid.UUID{h.cred.ID, gone.ID} {
		key := server.IngesterKey{UUID: id, Credential: cred}
		if err := h.store.ReplaceKinds(key, `edge`, []dynamic.RunnerDefinition{proto(t)}); err != nil {
			t.Fatal(err)
		}
		if err := h.store.ReplacePluginReport(key, &dynamic.PluginReport{Engine: manifest.Engine}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.api().ForgetCredential(gone.ID); err != nil {
		t.Fatal(err)
	}
	if p, _ := h.store.Plugin(canary.Kind); p.OfferAll || len(p.Credentials) != 0 || p.OfferedTo(h.cred.ID) {
		t.Errorf("after its only credential was forgotten the plugin is offered as %+v", p)
	}
	if rows, _ := h.store.PluginReports(); len(rows) != 1 || rows[0].Credential != h.cred.ID {
		t.Errorf("after forgetting a credential the reports are %+v", rows)
	}
	if err := h.api().ForgetIngester(id); err != nil {
		t.Fatal(err)
	}
	if rows, _ := h.store.PluginReports(); len(rows) != 0 {
		t.Errorf("after forgetting the ingester its plugin report is still held: %+v", rows)
	}
}

// TestRemovePlugin covers deleting a plugin that runners depend on.  A runner whose kind
// could never be delivered again without the plugin stops the delete unless the caller
// asks for those runners to go too.  A runner whose credential also has the kind compiled
// in is not in the way and is not touched.
func TestRemovePlugin(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	canary := h.upload(t, realPlugin(t, `canary`))
	h.enable(t, canary, true)
	// our credential runs it from the plugin, theirs has it compiled in
	if err := h.store.ReplaceKinds(h.key(uuid.New()), `edge`, []dynamic.RunnerDefinition{loadedKind(canary)}); err != nil {
		t.Fatal(err)
	}
	compiledIn := dynamic.RunnerDefinition{Kind: canary.Kind, Variables: canary.Prototype.Variables}
	if err := h.store.ReplaceKinds(server.IngesterKey{UUID: uuid.New(), Credential: other.ID}, `edge`, []dynamic.RunnerDefinition{compiledIn}); err != nil {
		t.Fatal(err)
	}
	stranded, safe, unrelated := uuid.New(), uuid.New(), uuid.New()
	for id, rd := range map[uuid.UUID]dynamic.RunnerDefinition{
		stranded:  {Kind: canary.Kind, Name: `ours`, CredentialID: h.cred.ID},
		safe:      {Kind: canary.Kind, Name: `theirs`, CredentialID: other.ID},
		unrelated: {Kind: `testplugin`, Name: `else`, CredentialID: h.cred.ID},
	} {
		rd.UUID = id
		if err := h.store.PutRunner(rd); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := server.RemovePlugin(h.store, h.store, canary.Kind, false); !errors.Is(err, server.ErrPluginInUse) || n != 0 {
		t.Fatalf("deleting a plugin a runner depends on: deleted %d runners, %v", n, err)
	}
	if _, err := h.store.Plugin(canary.Kind); err != nil {
		t.Fatalf("a refused delete removed the plugin: %v", err)
	}
	if _, err := h.store.Runner(stranded); err != nil {
		t.Fatalf("a refused delete removed a runner: %v", err)
	}
	n, err := server.RemovePlugin(h.store, h.store, canary.Kind, true)
	if err != nil || n != 1 {
		t.Fatalf("deleting the plugin with its runners: deleted %d, %v", n, err)
	}
	if _, err = h.store.Runner(stranded); !errors.Is(err, server.ErrNotFound) {
		t.Error("the runner that depended on the plugin is still there")
	}
	for name, id := range map[string]uuid.UUID{`a runner whose credential has the kind compiled in`: safe, `a runner of another kind`: unrelated} {
		if _, err = h.store.Runner(id); err != nil {
			t.Errorf("%s was deleted with the plugin: %v", name, err)
		}
	}
	if _, err = h.store.Plugin(canary.Kind); !errors.Is(err, server.ErrNotFound) {
		t.Error("the plugin is still stored")
	}
	if _, err = server.RemovePlugin(h.store, h.store, canary.Kind, true); !errors.Is(err, server.ErrNotFound) {
		t.Errorf("deleting a plugin that is not stored: %v, want ErrNotFound", err)
	}
}

// rigSession stands an API up behind its own RPC server, with no credential records and
// no web interface, and connects one ingester to it.
func rigSession(t *testing.T, ra rigAuth, api *server.API) *rpc.Session {
	t.Helper()
	mux, err := api.Mux()
	if err != nil {
		t.Fatal(err)
	}
	rsrv, err := rpc.NewServer(rpc.ServerConfig{Identity: ra.identity, Handlers: mux, AuthRateWindow: -1, OnSession: api.OnSession})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(rsrv)
	t.Cleanup(ts.Close)
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	s, err := rpc.Dial(ctx, rpc.ClientConfig{Webserver: ts.URL, Path: client.INGESTERS_CONTROL_URL, Credential: ra.cred, ID: uuid.New(), PingInterval: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestLastVersionCannotBeDeletedAroundTheRunnerRule covers the way round RemovePlugin that
// deleting versions one at a time would be.  A runner that depends on the plugin stops the
// plugin from being deleted; disabling the plugin and deleting its only version must not
// get to the same place without that question being asked.
func TestLastVersionCannotBeDeletedAroundTheRunnerRule(t *testing.T) {
	h := newHarness(t)
	canary := h.upload(t, realPlugin(t, `canary`))
	h.enable(t, canary, true)
	if err := h.store.ReplaceKinds(h.key(uuid.New()), `edge`, []dynamic.RunnerDefinition{loadedKind(canary)}); err != nil {
		t.Fatal(err)
	}
	rd := dynamic.RunnerDefinition{Kind: canary.Kind, Name: `prod`, UUID: uuid.New(), CredentialID: h.cred.ID}
	if err := h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}

	if err := h.store.UpdatePlugin(server.Plugin{Kind: canary.Kind, OfferAll: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.DeletePluginVersion(canary.Digest); !errors.Is(err, server.ErrPluginInUse) {
		t.Fatalf("deleting a disabled plugin's only version: %v, want ErrPluginInUse", err)
	}
	if _, body, _ := h.post(t, `/ui/plugins/delete-version?digest=`+canary.Digest, nil); !strings.Contains(body, `class="note bad"`) || !strings.Contains(body, `delete the plugin`) {
		t.Errorf("the page deleted a plugin's only version, or did not say what to do instead:\n%s", body)
	}
	if _, err := h.store.Plugin(canary.Kind); err != nil {
		t.Fatalf("the plugin is gone: %v", err)
	}
	// and the plugin delete still asks about the runner
	if _, err := server.RemovePlugin(h.store, h.store, canary.Kind, false); !errors.Is(err, server.ErrPluginInUse) {
		t.Errorf("deleting the plugin with a runner depending on it: %v, want ErrPluginInUse", err)
	}
	if _, err := h.store.Runner(rd.UUID); err != nil {
		t.Errorf("the runner was removed: %v", err)
	}
}

// TestRemovePluginVersionInUse covers deleting a version an ingester is still running, which
// is what one that refused an upgrade does.  Deleting it would have the server drop that
// ingester's kind, so it is refused unless the caller insists.
func TestRemovePluginVersionInUse(t *testing.T) {
	h := newHarness(t)
	v1 := h.upload(t, realPlugin(t, `canary`))
	v2 := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `1.1.0`))
	v3 := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `1.2.0`))
	h.enable(t, v3, true)
	report := func(id uuid.UUID, sts ...dynamic.PluginStatus) {
		t.Helper()
		if err := h.store.ReplacePluginReport(h.key(id), &dynamic.PluginReport{Engine: manifest.Engine, Plugins: sts}); err != nil {
			t.Fatal(err)
		}
	}
	st := func(pv server.PluginVersion, state string) dynamic.PluginStatus {
		return dynamic.PluginStatus{PluginInfo: pv.PluginInfo, State: state}
	}
	stuck := uuid.New()
	report(stuck, st(v3, dynamic.PluginRefused), st(v1, dynamic.PluginLoaded))
	// neither of these is running 1.1.0
	report(uuid.New(), st(v2, dynamic.PluginRefused))
	report(uuid.New(), st(v2, dynamic.PluginSuperseded))

	err := server.RemovePluginVersion(h.store, v1.Digest, false)
	if !errors.Is(err, server.ErrPluginInUse) || !strings.Contains(err.Error(), `1 ingester(s)`) || !strings.Contains(err.Error(), `1.0.0`) {
		t.Fatalf("deleting a version an ingester is running: %v", err)
	}
	if _, err = h.store.PluginVersion(v1.Digest); err != nil {
		t.Fatalf("a refused delete removed the version: %v", err)
	}
	if err = server.RemovePluginVersion(h.store, v2.Digest, false); err != nil {
		t.Errorf("a version nobody runs could not be deleted: %v", err)
	}
	// the page says who is running it, and its button deletes knowing that
	if _, panel := h.get(t, `/ui/plugins`); !strings.Contains(panel, v1.Digest+`&amp;force=true`) || !strings.Contains(panel, `1 ingester(s) are still running v1.0.0`) {
		t.Errorf("the panel does not warn that a version is running:\n%s", panel)
	}
	if _, body, _ := h.post(t, `/ui/plugins/delete-version?digest=`+v1.Digest, nil); !refusedNote(body) {
		t.Errorf("the page deleted a running version without being told to:\n%s", body)
	}
	// the enabled version is refused whatever is insisted on
	if err = server.RemovePluginVersion(h.store, v3.Digest, true); !errors.Is(err, server.ErrPluginInUse) {
		t.Errorf("force deleted the enabled version: %v", err)
	}
	if err = server.RemovePluginVersion(h.store, v1.Digest, true); err != nil {
		t.Errorf("force did not delete a running version: %v", err)
	}
	// and so is the last one, with a reason force has nothing to do with
	h.enable(t, server.PluginVersion{Kind: canaryKind}, true)
	report(stuck, st(v3, dynamic.PluginLoaded))
	for _, force := range []bool{false, true} {
		if err = server.RemovePluginVersion(h.store, v3.Digest, force); !errors.Is(err, server.ErrPluginInUse) || !strings.Contains(err.Error(), `only version`) {
			t.Errorf("deleting the last version with force %v: %v", force, err)
		}
	}
	if err = server.RemovePluginVersion(h.store, v1.Digest, true); !errors.Is(err, server.ErrNotFound) {
		t.Errorf("deleting a version that is not stored: %v, want ErrNotFound", err)
	}
}

// TestRemovePluginCountsWhatItStandsInFor covers ingesters that run the plugin in place of
// an older kind they have compiled in.  Their registration is the plugin's, and only their
// report says the kind goes on without it.
func TestRemovePluginCountsWhatItStandsInFor(t *testing.T) {
	h := newHarness(t)
	pluginOnly := newCred(t, h.creds, `plugin only`)
	canary := h.upload(t, realPlugin(t, `canary`))
	h.enable(t, canary, true)
	for cred, compiled := range map[uuid.UUID]string{h.cred.ID: `0.5.0`, pluginOnly.ID: ``} {
		key := server.IngesterKey{UUID: uuid.New(), Credential: cred}
		if err := h.store.ReplaceKinds(key, `edge`, []dynamic.RunnerDefinition{loadedKind(canary)}); err != nil {
			t.Fatal(err)
		}
		if err := h.store.ReplacePluginReport(key, &dynamic.PluginReport{Engine: canary.Engine, Plugins: []dynamic.PluginStatus{
			{PluginInfo: canary.PluginInfo, State: dynamic.PluginLoaded, CompiledVersion: compiled},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	shadowed, stranded, unbound := uuid.New(), uuid.New(), uuid.New()
	for id, cred := range map[uuid.UUID]uuid.UUID{shadowed: h.cred.ID, stranded: pluginOnly.ID, unbound: uuid.Nil()} {
		if err := h.store.PutRunner(dynamic.RunnerDefinition{Kind: canary.Kind, Name: id.String(), UUID: id, CredentialID: cred}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := server.RemovePlugin(h.store, h.store, canary.Kind, true); err != nil || n != 1 {
		t.Fatalf("deleted %d runners, %v, want the one with nowhere to run", n, err)
	}
	if _, err := h.store.Runner(stranded); !errors.Is(err, server.ErrNotFound) {
		t.Errorf("the runner with nowhere to run is still there: %v", err)
	}
	for name, id := range map[string]uuid.UUID{`a runner the compiled-in kind takes over`: shadowed, `a runner bound to no credential`: unbound} {
		if _, err := h.store.Runner(id); err != nil {
			t.Errorf("%s was deleted with the plugin: %v", name, err)
		}
	}
}
