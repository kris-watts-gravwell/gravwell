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
	"crypto/ed25519"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/delivery"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// These tests are delivery end to end: a real webserver holding a plugin, a real ingester
// side manager asking for it, and the real loader deciding whether it runs.  The only thing
// that is not here is the engine, which none of this needs.

const canaryKind = `ThinkstCanary`

// pluginIngester is an ingester that takes delivered plugins.
type pluginIngester struct {
	id      uuid.UUID
	m       *dynamic.DynamicConfigManager
	loader  *delivery.Loader
	storage string
}

// newPluginIngester builds the manager and its loader the way the hosted runner does, and
// starts it.  compiled runs before the loader is set, for the kinds this build has
// compiled in.
func newPluginIngester(t *testing.T, h *harness, trust bundle.Trust, compiled func(dynamic.Manager)) *pluginIngester {
	t.Helper()
	pi := &pluginIngester{id: uuid.New(), storage: t.TempDir()}
	cfg := dynamic.Config{
		Webserver:       []string{h.ts.URL},
		Credential_File: h.cred.path(t),
		Storage:         pi.storage,
		Class:           `edge`,
		// an hour, so that everything that arrives inside a test came from a refresh
		Poll_Interval:          `1h`,
		Remote_Plugins:         true,
		Allow_Unsigned_Plugins: trust.AllowUnsigned,
	}
	for _, k := range trust.Keys {
		cfg.Plugin_Signing_Key = append(cfg.Plugin_Signing_Key, k.String())
	}
	m, err := dynamic.NewDynamicConfigManager(context.TODO(), cfg, pi.id, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	pi.m = m.(*dynamic.DynamicConfigManager)
	if compiled != nil {
		compiled(m)
	}
	if pi.loader, err = delivery.NewLoader(delivery.Options{Dir: filepath.Join(pi.storage, `plugins`), Trust: trust}); err != nil {
		t.Fatal(err)
	}
	if err = m.SetPluginLoader(pi.loader); err != nil {
		t.Fatal(err)
	}
	if err = m.Start(); err != nil {
		t.Fatal(err)
	}
	return pi
}

// report is what the webserver holds of this ingester's word on plugins.
func (pi *pluginIngester) report(t *testing.T, h *harness) (st []dynamic.PluginStatus, ok bool) {
	t.Helper()
	rows, err := h.store.PluginReports()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Ingester == pi.id {
			return row.Report.Plugins, true
		}
	}
	return nil, false
}

// registered is the kinds the webserver holds for this ingester, each marked with the
// plugin digest it is run from when there is one.
func (pi *pluginIngester) registered(t *testing.T, h *harness) map[string]string {
	t.Helper()
	kinds, err := h.store.IngesterKinds(h.key(pi.id))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, rd := range kinds {
		out[rd.Kind] = ``
		if rd.Metadata != nil && rd.Metadata.Plugin != nil {
			out[rd.Kind] = rd.Metadata.Plugin.Digest
		}
	}
	return out
}

func signedPlugin(t *testing.T, name string) (bundle.Package, bundle.PublicKey) {
	t.Helper()
	pub, priv, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signWith(t, priv, realPlugin(t, name)), pub
}

func signWith(t *testing.T, priv ed25519.PrivateKey, p bundle.Package) bundle.Package {
	t.Helper()
	sig, err := bundle.Sign(priv, p.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	p.Signature = sig
	return p
}

// canaryRunner is a configuration of the canary plugin, pinned to one ingester as every
// configuration of a delivered plugin has to be.
func canaryRunner(h *harness, name string, ingester uuid.UUID) dynamic.RunnerDefinition {
	return dynamic.RunnerDefinition{
		Kind: canaryKind, Name: name, UUID: uuid.New(), CredentialID: h.cred.ID,
		Assigned: &dynamic.Assignment{UUIDs: []uuid.UUID{ingester}},
		Variables: []dynamic.Variable{
			{Name: `Domain`, Type: dynamic.ValueType(`string`), Value: `example.canary.tools`},
			{Name: `Token`, Type: dynamic.ValueType(`secret`), Value: `abc123`},
			{Name: `Api`, Type: dynamic.ValueType(`[]string`), Value: []string{`incident`}},
		},
	}
}

// TestPluginIsDeliveredAndConfigured is the whole path.  A signed plugin is uploaded and
// enabled; an ingester that lists the signing key fetches it, checks it and registers its
// kind; a runner of that kind is delivered, loads through the plugin's own configuration
// type and is reported on; and when the plugin is disabled the ingester lets go of all of
// it.
func TestPluginIsDeliveredAndConfigured(t *testing.T) {
	h := newHarness(t)
	pkg, pub := signedPlugin(t, `canary`)
	pv := h.upload(t, pkg)
	h.enable(t, pv, true)
	pi := newPluginIngester(t, h, bundle.Trust{Keys: []bundle.PublicKey{pub}}, nil)

	waitFor(t, `the plugin's kind to be registered`, func() bool { return pi.registered(t, h)[canaryKind] == pv.Digest })
	st, ok := pi.report(t, h)
	if !ok || len(st) != 1 || st[0].State != dynamic.PluginLoaded || !st[0].Trusted || st[0].KeyID != pub.ID() || st[0].Digest != pv.Digest {
		t.Fatalf("the ingester's report on the plugin is %+v", st)
	}
	entry, err := h.store.Kind(canaryKind, h.cred.ID)
	if err != nil {
		t.Fatalf("the plugin's kind is not in the catalog: %v", err)
	}
	if !entry.Singleton || entry.Metadata == nil || entry.Metadata.Plugin == nil || entry.Metadata.Plugin.Digest != pv.Digest {
		t.Errorf("the catalog entry for the plugin's kind is %+v, metadata %+v", entry, entry.Metadata)
	}

	// a runner of the kind is delivered like any other
	rd := canaryRunner(h, `prod`, pi.id)
	if err = h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}
	if n, errs := h.api().Push(rd); n != 1 || len(errs) != 0 {
		t.Fatalf("pushing the runner delivered to %d with errors %v", n, errs)
	}
	waitFor(t, `the runner's configuration to be written`, func() bool { return len(confFiles(t, pi.storage)) == 1 })

	// and loads through the plugin's configuration type rather than the ingester's own
	var own struct{}
	if err = pi.m.Load(&own); err != nil {
		t.Fatal(err)
	}
	runners := pi.m.PluginRunners()
	if len(runners) != 1 || runners[0].Kind != canaryKind || runners[0].Name != `prod` || runners[0].UUID != rd.UUID {
		t.Fatalf("the plugin runners found on disk are %+v", runners)
	}
	cfg, err := pi.loader.Config(canaryKind, runners[0].Config)
	if err != nil {
		t.Fatalf("the delivered configuration is not one the plugin accepts: %v", err)
	}
	if cfg.UUID() != rd.UUID || !slices.Equal(cfg.Tags(), []string{`thinkst-incident`}) {
		t.Errorf("the configuration built from it has UUID %v and tags %v", cfg.UUID(), cfg.Tags())
	}
	waitFor(t, `the ingester to report the runner as accepted`, func() bool {
		rows, _ := h.store.RunnerStatuses(rd.UUID)
		return len(rows) == 1 && rows[0].OK()
	})

	// a configuration the plugin itself refuses is refused on arrival, with the reason
	bad := canaryRunner(h, `broken`, pi.id)
	bad.Variables[2].Value = []string{`everything`}
	if err = h.store.PutRunner(bad); err != nil {
		t.Fatal(err)
	}
	if n, errs := h.api().Push(bad); n != 0 || len(errs) != 1 || !strings.Contains(errs[0], `Api`) {
		t.Errorf("a configuration the plugin does not accept: delivered to %d, errors %v", n, errs)
	}
	if err = h.store.DeleteRunner(bad.UUID); err != nil {
		t.Fatal(err)
	}

	// disabled: the ingester drops the kind, the runner and the plugin itself
	if err = h.store.UpdatePlugin(server.Plugin{Kind: canaryKind, OfferAll: true}); err != nil {
		t.Fatal(err)
	}
	h.api().Refresh(nil)
	waitFor(t, `the kind to be withdrawn`, func() bool {
		_, still := pi.registered(t, h)[canaryKind]
		return !still
	})
	waitFor(t, `the runner's configuration to be removed`, func() bool { return len(confFiles(t, pi.storage)) == 0 })
	if _, ok := pi.loader.Plugin(canaryKind); ok {
		t.Error("the ingester still holds a plugin that was disabled")
	}
	if st, _ := pi.report(t, h); len(st) != 0 {
		t.Errorf("the ingester still reports on a plugin that is no longer offered: %+v", st)
	}
}

// TestIngesterDecidesWhatItRuns covers the checks that are the ingester's alone.  The
// webserver offers the same plugin to all three; which of them run it is settled by each
// one's own configuration, and each says why.
func TestIngesterDecidesWhatItRuns(t *testing.T) {
	h := newHarness(t)
	unsigned := h.upload(t, realPlugin(t, `canary`))
	h.enable(t, unsigned, true)
	other, _, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	strict := newPluginIngester(t, h, bundle.Trust{Keys: []bundle.PublicKey{other}}, nil)
	loose := newPluginIngester(t, h, bundle.Trust{AllowUnsigned: true}, nil)
	// and one that never asked for delivered plugins at all
	plain, _ := newManager(t, h, uuid.New(), `edge`)
	if err = plain.RegisterKind(`testplugin`, false, pluginConfig{}); err != nil {
		t.Fatal(err)
	}

	waitFor(t, `the ingester that allows unsigned plugins to load it`, func() bool { return loose.registered(t, h)[canaryKind] == unsigned.Digest })
	if st, _ := loose.report(t, h); len(st) != 1 || st[0].State != dynamic.PluginLoaded || st[0].Trusted {
		t.Errorf("the ingester that allows unsigned plugins reports %+v", st)
	}
	waitFor(t, `the ingester that requires a signature to say so`, func() bool {
		st, _ := strict.report(t, h)
		return len(st) == 1 && st[0].State == dynamic.PluginRefused
	})
	st, _ := strict.report(t, h)
	if !strings.Contains(st[0].Error, `not signed`) {
		t.Errorf("the refusal reads %q, want it to say the plugin is not signed", st[0].Error)
	}
	if _, has := strict.registered(t, h)[canaryKind]; has {
		t.Error("an ingester that refused the plugin registered its kind")
	}
	if got := confFiles(t, filepath.Join(strict.storage, `plugins`)); len(got) != 0 {
		t.Errorf("an ingester that refused the plugin kept something of it: %v", got)
	}
	// the catalog entry exists because one ingester on the credential runs it
	if _, err = h.store.Kind(canaryKind, h.cred.ID); err != nil {
		t.Errorf("the kind is not in the catalog though an ingester runs it: %v", err)
	}
	// the ingester that never opted in says nothing about plugins and was sent none
	rows, _ := h.store.PluginReports()
	if len(rows) != 2 {
		t.Errorf("%d ingesters reported on plugins, want the two that take them", len(rows))
	}
}

// nativeCanary is a compiled-in plugin with the same kind name as the delivered one.
type nativeCanary struct {
	Ingester_UUID string
	Domain        string
	version       string
}

type nativeCanaryOld struct{ nativeCanary }
type nativeCanaryNew struct{ nativeCanary }

func (*nativeCanaryOld) RunnerMetadata() *dynamic.RunnerMetadata {
	return &dynamic.RunnerMetadata{Version: dynamic.Version(`0.5.0`), Description: `compiled in, 0.5.0`}
}
func (*nativeCanaryNew) RunnerMetadata() *dynamic.RunnerMetadata {
	return &dynamic.RunnerMetadata{Version: dynamic.Version(`1.0.0`), Description: `compiled in, 1.0.0`}
}

// TestVersionDecidesBetweenCompiledAndDelivered covers an ingester that has a kind
// compiled in and is offered a plugin of the same name.  It runs the plugin only when the
// plugin's version is higher; at the same version it runs what it was built with and says
// the plugin was superseded.  When the plugin goes, the compiled-in kind is back.
func TestVersionDecidesBetweenCompiledAndDelivered(t *testing.T) {
	h := newHarness(t)
	pv := h.upload(t, realPlugin(t, `canary`)) // version 1.0.0
	h.enable(t, pv, true)
	trust := bundle.Trust{AllowUnsigned: true}

	older := newPluginIngester(t, h, trust, func(m dynamic.Manager) {
		if err := m.RegisterKind(canaryKind, true, nativeCanaryOld{}); err != nil {
			t.Fatal(err)
		}
	})
	same := newPluginIngester(t, h, trust, func(m dynamic.Manager) {
		if err := m.RegisterKind(canaryKind, true, nativeCanaryNew{}); err != nil {
			t.Fatal(err)
		}
	})

	// compiled in at 0.5.0, offered 1.0.0: the plugin
	waitFor(t, `the older build to take the plugin`, func() bool { return older.registered(t, h)[canaryKind] == pv.Digest })
	if st, _ := older.report(t, h); len(st) != 1 || st[0].State != dynamic.PluginLoaded || st[0].CompiledVersion != `0.5.0` {
		t.Errorf("the older build reports %+v", st)
	}
	// compiled in at 1.0.0, offered 1.0.0: what it was built with
	waitFor(t, `the build at the same version to report on the plugin`, func() bool {
		st, _ := same.report(t, h)
		return len(st) == 1
	})
	st, _ := same.report(t, h)
	if st[0].State != dynamic.PluginSuperseded || st[0].CompiledVersion != `1.0.0` || st[0].Error != `` {
		t.Errorf("the build at the same version reports %+v, want the plugin superseded by 1.0.0", st[0])
	}
	if digest, has := same.registered(t, h)[canaryKind]; !has || digest != `` {
		t.Errorf("the build at the same version registered the kind as %q, want its own compiled-in kind", digest)
	}
	if _, ok := same.loader.Plugin(canaryKind); ok {
		t.Error("a superseded plugin was fetched and loaded anyway")
	}
	// the catalog: plugin 1.0.0 against compiled-in 1.0.0 is a tie, and compiled-in has it
	entry, err := h.store.Kind(canaryKind, h.cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Metadata == nil || entry.Metadata.Description != `compiled in, 1.0.0` {
		t.Errorf("with both sources on the credential the kind is described by %+v", entry.Metadata)
	}

	// the plugin is withdrawn: the older build goes back to what it has compiled in
	if err = h.store.UpdatePlugin(server.Plugin{Kind: canaryKind, OfferAll: true}); err != nil {
		t.Fatal(err)
	}
	h.api().Refresh(nil)
	waitFor(t, `the older build to go back to its compiled-in kind`, func() bool {
		digest, has := older.registered(t, h)[canaryKind]
		return has && digest == ``
	})
	kinds, _ := h.store.IngesterKinds(h.key(older.id))
	if len(kinds) != 1 || kinds[0].Metadata == nil || kinds[0].Metadata.Description != `compiled in, 0.5.0` {
		t.Errorf("after the plugin went the older build is registered as %+v", kinds)
	}
}

// TestARefusedUpgradeKeepsRunnersGoing enables a version the ingester will not run.  The
// version it has stays registered, its runner stays configured, and the webserver is told
// both what was refused and what is running.
func TestARefusedUpgradeKeepsRunnersGoing(t *testing.T) {
	h := newHarness(t)
	pkg, pub := signedPlugin(t, `canary`)
	v1 := h.upload(t, pkg)
	h.enable(t, v1, true)
	pi := newPluginIngester(t, h, bundle.Trust{Keys: []bundle.PublicKey{pub}}, nil)
	waitFor(t, `the first version to be registered`, func() bool { return pi.registered(t, h)[canaryKind] == v1.Digest })
	rd := canaryRunner(h, `prod`, pi.id)
	if err := h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}
	h.api().Push(rd)
	waitFor(t, `the runner's configuration to be written`, func() bool { return len(confFiles(t, pi.storage)) == 1 })

	v2 := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `1.1.0`)) // not signed
	h.enable(t, v2, true)
	h.api().Refresh(nil)
	states := func() map[string]string {
		out := map[string]string{}
		st, _ := pi.report(t, h)
		for _, s := range st {
			out[s.Digest] = s.State
		}
		return out
	}
	waitFor(t, `the refusal to be reported`, func() bool { return states()[v2.Digest] == dynamic.PluginRefused })
	if got := states(); got[v1.Digest] != dynamic.PluginLoaded {
		t.Errorf("the version still running is not reported as loaded: %v", got)
	}
	if got := pi.registered(t, h)[canaryKind]; got != v1.Digest {
		t.Errorf("after refusing an upgrade the kind is registered from %q, want the version it had", got)
	}
	// a poll later, so that a runner about to be taken away has been
	h.api().Refresh(nil)
	waitFor(t, `the runner to be reported on again`, func() bool {
		rows, _ := h.store.RunnerStatuses(rd.UUID)
		return len(rows) == 1 && rows[0].OK()
	})
	if n := len(confFiles(t, pi.storage)); n != 1 {
		t.Errorf("refusing an upgrade left %d runner configurations, want the one that was running", n)
	}
}

// TestWebserverWithoutPluginsLeavesTheCompiledInKind covers an ingester that kept a plugin
// from before and now talks to a webserver that holds none, which is a supported way to run
// one.  The plugin stood in for a compiled-in kind of a lower version.  Nothing offers it any
// more, so the compiled-in kind has to come back: if the ingester went on declaring the
// plugin the webserver would drop the claim, and the kind would be gone altogether.
func TestWebserverWithoutPluginsLeavesTheCompiledInKind(t *testing.T) {
	creds, err := NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	ident, err := creds.Authority().IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	api := server.NewAPI(store, nil, server.WithCredentials(creds)) // no plugin store
	mux, err := api.Mux()
	if err != nil {
		t.Fatal(err)
	}
	rsrv, err := rpc.NewServer(rpc.ServerConfig{Identity: ident, VerifyPeer: api.VerifyPeer, Handlers: mux, OnSession: api.OnSession, AuthRateWindow: -1})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(rsrv)
	t.Cleanup(ts.Close)
	h := &harness{ts: ts, store: store, theAPI: api, creds: creds, cred: newCred(t, creds, `default`)}

	pkg := realPlugin(t, `canary`)
	trust := bundle.Trust{AllowUnsigned: true}
	pi := newPluginIngester(t, h, trust, func(m dynamic.Manager) {
		if err := m.RegisterKind(canaryKind, true, nativeCanaryOld{}); err != nil {
			t.Fatal(err)
		}
		// what an earlier run, against a webserver that did hold plugins, left behind
		dir := filepath.Join(m.(*dynamic.DynamicConfigManager).Storage, `plugins`)
		l, err := delivery.NewLoader(delivery.Options{Dir: dir, Trust: trust})
		if err != nil {
			t.Fatal(err)
		}
		pv := dynamic.PluginInfo{Kind: canaryKind, ID: `thinkst.ingesters.gravwell.io`, Version: `1.0.0`, Digest: pkg.Digest()}
		if kinds, st := l.Sync([]dynamic.PluginInfo{pv}, func(string) (dynamic.PluginPackage, error) { return pkg.Wire(), nil }); len(kinds) != 1 {
			t.Fatalf("the plugin was not kept to begin with: %+v", st)
		}
	})
	waitFor(t, `the compiled-in kind to be registered`, func() bool {
		digest, has := pi.registered(t, h)[canaryKind]
		return has && digest == ``
	})
	if _, ok := pi.loader.Plugin(canaryKind); ok {
		t.Error("the ingester still runs a plugin no webserver offers it")
	}
}
