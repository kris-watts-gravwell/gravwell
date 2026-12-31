/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package delivery

import (
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// withSource is a plugin with its source and version replaced and its manifest made to match.
func withSource(p bundle.Package, version, src string) bundle.Package {
	p.Source = []byte(src)
	m := regexp.MustCompile(`"sha256": "[0-9a-f]+"`).ReplaceAll(p.Manifest, []byte(`"sha256": "`+manifest.Digest(p.Source)+`"`))
	p.Manifest = regexp.MustCompile(`"version": "[0-9.]+"`).ReplaceAll(m, []byte(`"version": "`+version+`"`))
	return p
}

// TestARefusedPluginIsNotFetchedAgain covers an ingester that is offered a plugin it will
// not run, at every poll for as long as it stays enabled.  It is fetched once, reported as
// refused every time, and fetched again when the offer is a different one, as it is once
// the plugin has been signed, or after a while.
func TestARefusedPluginIsNotFetchedAgain(t *testing.T) {
	pub, priv := signer(t)
	plain := plugin(t, `canary`)
	l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), bundle.Trust{Keys: []bundle.PublicKey{pub}})
	now := time.Now()
	l.now = func() time.Time { return now }
	ws := serving(plain)
	first := offer(t, plain)
	first.Size = plain.Wire().Size()
	refused := func(fetches int, when string) {
		t.Helper()
		kinds, st := l.Sync([]dynamic.PluginInfo{first}, ws.fetch)
		if len(kinds) != 0 || len(st) != 1 || st[0].State != dynamic.PluginRefused || !strings.Contains(st[0].Error, `not signed`) {
			t.Errorf("%s: reported %+v", when, st)
		}
		if ws.fetches != fetches {
			t.Errorf("%s: fetched %d times, want %d", when, ws.fetches, fetches)
		}
	}
	for range 5 {
		refused(1, `polling`)
	}
	now = now.Add(retryRefused)
	refused(2, `after the wait`)

	// signing it changes nothing about its digest, but it is a larger download
	good := signed(t, priv, plain)
	second := first
	second.Size += len(good.Signature)
	ws.holds[good.Digest()] = good
	kinds, st := l.Sync([]dynamic.PluginInfo{second}, ws.fetch)
	if len(kinds) != 1 || ws.fetches != 3 {
		t.Errorf("once signed: %d kinds after %d fetches, %+v", len(kinds), ws.fetches, st)
	}
	if len(l.refused) != 0 {
		t.Errorf("a refusal of an offer nobody makes any more is still held: %v", l.refused)
	}

	// a webserver that cannot be reached is not a refusal, it is asked every time
	l = newLoader(t, filepath.Join(t.TempDir(), `plugins`), bundle.Trust{AllowUnsigned: true})
	calls := 0
	for range 3 {
		l.Sync([]dynamic.PluginInfo{first}, func(string) (dynamic.PluginPackage, error) {
			calls++
			return dynamic.PluginPackage{}, errors.New("busy")
		})
	}
	if calls != 3 {
		t.Errorf("a fetch that failed was tried %d times in 3 syncs", calls)
	}
}

// TestASourceThatDoesNotParseIsRefused covers an upgrade to a version that cannot run.  It
// is refused like any other bad upgrade, and the version before it goes on being run.
func TestASourceThatDoesNotParseIsRefused(t *testing.T) {
	v1 := plugin(t, `canary`)
	broken := withSource(v1, `1.1.0`, `this is not javascript (`)
	host, err := jsplugin.NewHost(context.Background(), jsplugin.HostOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	dir := filepath.Join(t.TempDir(), `plugins`)
	l, err := NewLoader(Options{Dir: dir, Trust: bundle.Trust{AllowUnsigned: true},
		CheckSource: func(p *jsplugin.Plugin) error { return host.CheckSource(context.Background(), p) }})
	if err != nil {
		t.Fatal(err)
	}
	if kinds, st := l.Sync([]dynamic.PluginInfo{offer(t, v1)}, serving(v1).fetch); len(kinds) != 1 {
		t.Fatalf("the first version did not load: %+v", st)
	}
	kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, broken)}, serving(broken).fetch)
	if len(kinds) != 1 || kinds[0].Definition.Metadata.Plugin.Digest != v1.Digest() {
		t.Fatalf("the version that was running was given up: %+v", statuses)
	}
	for _, st := range statuses {
		if st.Digest == broken.Digest() && (st.State != dynamic.PluginRefused || !strings.Contains(st.Error, `SyntaxError`)) {
			t.Errorf("the broken version is reported as %+v", st)
		}
	}
	if got := kept(t, dir); len(got) != 1 || got[0] != v1.Digest()+bundle.Extension {
		t.Errorf("the directory holds %v", got)
	}
}

// TestTryAsksOncePerConfiguration covers the check that runs a plugin's code.  A manager
// asks at every poll, so the same question is answered from memory.
func TestTryAsksOncePerConfiguration(t *testing.T) {
	p := plugin(t, `canary`)
	var asked int
	var answer error
	l, err := NewLoader(Options{Dir: filepath.Join(t.TempDir(), `plugins`), Trust: bundle.Trust{AllowUnsigned: true},
		CheckConfig: func(context.Context, *jsplugin.Plugin, *jsplugin.Config, string) error { asked++; return answer }})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	l.now = func() time.Time { return now }
	kinds, _ := l.Sync([]dynamic.PluginInfo{offer(t, p)}, serving(p).fetch)
	if len(kinds) != 1 || kinds[0].Try == nil {
		t.Fatal("the kind carries no way to try a configuration")
	}
	cfg := func(domain string) any {
		return filled(t, kinds[0], map[string]any{`Domain`: domain, `Token`: `abc`, `Api`: []string{`incident`}})
	}
	try := func(ctx context.Context, name, domain string, want int, wantErr error) {
		t.Helper()
		if err := kinds[0].Try(ctx, name, cfg(domain)); !errors.Is(err, wantErr) {
			t.Errorf("answered %v, want %v", err, wantErr)
		}
		if asked != want {
			t.Errorf("the engine was asked %d times, want %d", asked, want)
		}
	}
	ctx := context.Background()
	try(ctx, `prod`, `a.canary.tools`, 1, nil)
	now = now.Add(2 * retryRefused)
	try(ctx, `prod`, `a.canary.tools`, 1, nil)
	bad := errors.New("needs another setting")
	answer = bad
	try(ctx, `prod`, `b.canary.tools`, 2, bad) // changed, so asked again
	try(ctx, `prod`, `b.canary.tools`, 2, bad)
	try(ctx, `renamed`, `b.canary.tools`, 3, bad)
	now = now.Add(retryRefused)
	try(ctx, `renamed`, `b.canary.tools`, 4, bad)
	// stopping is not an answer, and is not remembered as one
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	try(stopped, `prod`, `c.canary.tools`, 5, nil)
	try(ctx, `prod`, `c.canary.tools`, 6, bad)
	// nothing is remembered of a version that is gone
	l.Sync(nil, nil)
	if len(l.tried) != 0 {
		t.Errorf("%d answers are held for a plugin that was withdrawn", len(l.tried))
	}
}

// TestDeliveredKindHasTheIcon covers what an ingester registers, and a webserver that
// hands out a signed plugin with somebody else's icon or license in it.
func TestDeliveredKindHasTheIcon(t *testing.T) {
	pub, priv := signer(t)
	p := signed(t, priv, plugin(t, `canary`))
	l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), bundle.Trust{Keys: []bundle.PublicKey{pub}})
	kinds, st := l.Sync([]dynamic.PluginInfo{offer(t, p)}, serving(p).fetch)
	if len(kinds) != 1 || kinds[0].Definition.Metadata.Icon != string(p.Icon) {
		t.Fatalf("the kind is registered without its icon: %+v", st)
	}
	hubspot := plugin(t, `hubspot`)
	for name, swap := range map[string]func(*dynamic.PluginPackage){
		`another icon`:    func(w *dynamic.PluginPackage) { w.Icon = hubspot.Icon },
		`another license`: func(w *dynamic.PluginPackage) { w.License = []byte(`All yours`) },
		`no license`:      func(w *dynamic.PluginPackage) { w.License = nil },
	} {
		l := newLoader(t, filepath.Join(t.TempDir(), `plugins`), bundle.Trust{Keys: []bundle.PublicKey{pub}})
		sent := p.Wire()
		swap(&sent)
		if kinds, st := l.Sync([]dynamic.PluginInfo{offer(t, p)}, func(string) (dynamic.PluginPackage, error) { return sent, nil }); len(kinds) != 0 || st[0].State != dynamic.PluginRefused {
			t.Errorf("%s: %+v", name, st)
		}
	}
}
