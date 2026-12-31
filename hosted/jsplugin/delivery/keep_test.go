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
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// TestARefusedUpgradeKeepsTheOldVersion covers a new version this ingester will not run.
// The version it has goes on being run, and both are reported: what was refused and why,
// and what is running instead.  Dropping the old one would turn an upload signed with the
// wrong key, or a fetch that failed once, into an outage of every runner of the kind.
func TestARefusedUpgradeKeepsTheOldVersion(t *testing.T) {
	pub, priv := signer(t)
	_, otherPriv := signer(t)
	v1 := signed(t, priv, plugin(t, `canary`))
	next := plugin(t, `canary`)
	next.Manifest = bytes.Replace(next.Manifest, []byte(`"version": "1.0.0"`), []byte(`"version": "1.1.0"`), 1)
	badKey, goodKey := signed(t, otherPriv, next), signed(t, priv, next)
	trust := bundle.Trust{Keys: []bundle.PublicKey{pub}}
	down := func(string) (dynamic.PluginPackage, error) {
		return dynamic.PluginPackage{}, errors.New("the webserver is busy")
	}

	for name, fetch := range map[string]func(string) (dynamic.PluginPackage, error){
		`signed by a key that is not listed`: serving(badKey).fetch,
		`a fetch that fails`:                 down,
	} {
		dir := filepath.Join(t.TempDir(), `plugins`)
		l := newLoader(t, dir, trust)
		if kinds, st := l.Sync([]dynamic.PluginInfo{offer(t, v1)}, serving(v1).fetch); len(kinds) != 1 {
			t.Fatalf("%s: the first version did not load: %+v", name, st)
		}
		kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, next)}, fetch)
		if len(kinds) != 1 || kinds[0].Definition.Metadata.Plugin.Digest != v1.Digest() {
			t.Errorf("%s: the ingester stopped running the version it had: %d kinds, %+v", name, len(kinds), statuses)
			continue
		}
		states := map[string]string{}
		for _, st := range statuses {
			states[st.Digest] = st.State
		}
		if len(statuses) != 2 || states[next.Digest()] != dynamic.PluginRefused || states[v1.Digest()] != dynamic.PluginLoaded {
			t.Errorf("%s: reported %+v, want the new version refused and the old one loaded", name, statuses)
		}
		if ld, ok := l.Plugin(`ThinkstCanary`); !ok || ld.Info.Digest != v1.Digest() {
			t.Errorf("%s: the old version cannot be run", name)
		}
		// it survives a restart with no webserver too
		if kinds, _ = newLoader(t, dir, trust).Cached(); len(kinds) != 1 || kinds[0].Definition.Metadata.Plugin.Digest != v1.Digest() {
			t.Errorf("%s: the old version was not kept on disk", name)
		}
		// and the next good offer replaces it.  This one is told from the refused one by
		// nothing but time, see TestARefusedPluginIsNotFetchedAgain.
		l.now = func() time.Time { return time.Now().Add(2 * retryRefused) }
		if kinds, statuses = l.Sync([]dynamic.PluginInfo{offer(t, next)}, serving(goodKey).fetch); len(kinds) != 1 ||
			kinds[0].Definition.Metadata.Plugin.Digest != next.Digest() || len(statuses) != 1 {
			t.Errorf("%s: a good upgrade did not take over: %+v", name, statuses)
		}
		if got := kept(t, dir); len(got) != 1 || got[0] != next.Digest()+bundle.Extension {
			t.Errorf("%s: after the upgrade the directory holds %v", name, got)
		}
		// withdrawn is withdrawn: nothing is kept for a kind that is not offered at all
		if kinds, _ = l.Sync(nil, down); len(kinds) != 0 || len(kept(t, dir)) != 0 {
			t.Errorf("%s: a withdrawn plugin was kept", name)
		}
	}

	// the file of a loaded plugin goes missing while the webserver cannot be reached.  It
	// is the version that is wanted, already checked and loaded, and stays so.
	dir := filepath.Join(t.TempDir(), `plugins`)
	l := newLoader(t, dir, trust)
	l.Sync([]dynamic.PluginInfo{offer(t, v1)}, serving(v1).fetch)
	if err := os.Remove(filepath.Join(dir, v1.Digest()+bundle.Extension)); err != nil {
		t.Fatal(err)
	}
	kinds, statuses := l.Sync([]dynamic.PluginInfo{offer(t, v1)}, down)
	if len(kinds) != 1 || len(statuses) != 1 || statuses[0].State != dynamic.PluginLoaded {
		t.Errorf("a loaded plugin was dropped because its file was gone: %+v", statuses)
	}
}
