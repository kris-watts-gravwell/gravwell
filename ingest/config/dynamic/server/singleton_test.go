/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
)

// inbox is the ingester's half of a push: every configuration it was sent, as it arrived,
// and how many times it was asked to poll.
type inbox struct {
	mtx       sync.Mutex
	applied   map[string]dynamic.RunnerDefinition
	refreshes atomic.Int32
}

func (in *inbox) mux(t *testing.T) *rpc.Mux {
	t.Helper()
	m := rpc.NewMux()
	if err := m.Register(dynamic.MethodApplyConfig, func(_ context.Context, params json.RawMessage) (any, error) {
		var rd dynamic.RunnerDefinition
		if err := json.Unmarshal(params, &rd); err != nil {
			return nil, err
		}
		in.mtx.Lock()
		defer in.mtx.Unlock()
		if in.applied == nil {
			in.applied = map[string]dynamic.RunnerDefinition{}
		}
		in.applied[rd.Name] = rd
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Register(dynamic.MethodRefresh, func(context.Context, json.RawMessage) (any, error) {
		in.refreshes.Add(1)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// got is a configuration this ingester was pushed, by name.
func (in *inbox) got(name string) (rd dynamic.RunnerDefinition, ok bool) {
	in.mtx.Lock()
	defer in.mtx.Unlock()
	rd, ok = in.applied[name]
	return
}

// singletonDef is a registration that declares its kind a singleton.
func singletonDef(kind string) dynamic.RunnerDefinition {
	rd := kindDef(kind)
	rd.Singleton = true
	return rd
}

// registerDefs is register for a test that cares what the registrations say.
func registerDefs(t *testing.T, sess *rpc.Session, defs ...dynamic.RunnerDefinition) {
	t.Helper()
	mustCall(t, sess, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: defs}, nil)
}

// polled is what a poll for okta hands an ingester, by name.
func polled(t *testing.T, cli *rpc.Session) map[string]dynamic.RunnerDefinition {
	t.Helper()
	var set dynamic.RunnerSet
	mustCall(t, cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set)
	r := map[string]dynamic.RunnerDefinition{}
	for _, rd := range set.Runners {
		r[rd.Name] = rd
	}
	return r
}

func namesOf(set map[string]dynamic.RunnerDefinition) (r []string) {
	for name := range set {
		r = append(r, name)
	}
	sort.Strings(r)
	return
}

// storeAsIs puts a runner into the fake exactly as given, flag and all, the way a backend
// holding rows written before the flag stopped being stored would hand them back.
func (h *harness) storeAsIs(rd dynamic.RunnerDefinition) {
	h.store.mtx.Lock()
	defer h.store.mtx.Unlock()
	h.store.runners[rd.UUID] = rd
}

// TestAStoredSingletonFlagIsNotBelieved covers the flag a runner used to carry.  It was
// written when the runner was saved and nothing ever cleared it, so a runner could still be
// held to the singleton rule long after no registration said its kind was one.  Whatever
// the store hands back, and whatever a caller of Push passes in, the answer is the
// catalog's: this credential's registration says okta is not a singleton, so an unpinned
// runner of it is delivered, and it goes down the wire saying so.
func TestAStoredSingletonFlagIsNotBelieved(t *testing.T) {
	h := newHarness(t, true)
	cred, credID := h.issue(t)
	var in inbox
	cli, _ := h.dial(t, cred, uuid.New(), ``, in.mux(t))
	register(t, cli, `okta`)

	stale := runnerDef(`okta`, `stale`, uuid.New())
	stale.CredentialID, stale.Singleton = credID, true
	h.storeAsIs(stale)

	got := polled(t, cli)
	if rd, ok := got[`stale`]; !ok {
		t.Fatal("a runner was withheld on the strength of a stored singleton flag its kind's registration does not back")
	} else if rd.Singleton {
		t.Error("the stored singleton flag was sent down to the ingester, which refuses an unpinned singleton")
	}
	if n, errs := h.api.Push(stale); n != 1 || len(errs) != 0 {
		t.Fatalf("pushing it delivered to %d with errors %v, want 1 and none", n, errs)
	}
	if rd, ok := in.got(`stale`); !ok {
		t.Error("the push did not arrive")
	} else if rd.Singleton {
		t.Error("the push carried the caller's singleton flag rather than the catalog's answer")
	}
}

// TestTheCatalogDecidesSingletonsForEveryIngesterOnACredential covers two builds sharing a
// credential that disagree about a kind.  The catalog's answer, the newest registration
// under the credential, holds for every runner of the kind bound to it, so an ingester
// whose own build does not call the kind a singleton is still not handed one unpinned.
// When the newest says it is not a singleton, the ingester whose own build says it is
// still refuses: the reading that delivers to fewer wins.
func TestTheCatalogDecidesSingletonsForEveryIngesterOnACredential(t *testing.T) {
	h := newHarness(t, true)
	cred, credID := h.issue(t)
	strict, plain := uuid.New(), uuid.New()
	var strictIn, plainIn inbox
	cliStrict, _ := h.dial(t, cred, strict, ``, strictIn.mux(t))
	cliPlain, _ := h.dial(t, cred, plain, ``, plainIn.mux(t))
	registerDefs(t, cliPlain, kindDef(`okta`))
	registerDefs(t, cliStrict, singletonDef(`okta`)) // the newest, so the catalog's answer

	loose := h.boundRunner(t, `okta`, `loose`, credID, nil)
	pinned := h.boundRunner(t, `okta`, `pinned`, credID, &dynamic.Assignment{UUIDs: []uuid.UUID{plain}})

	if got := namesOf(polled(t, cliStrict)); len(got) != 0 {
		t.Errorf("the ingester that calls okta a singleton was listed %v, want nothing", got)
	}
	got := polled(t, cliPlain)
	if !slices.Equal(namesOf(got), []string{`pinned`}) {
		t.Fatalf("the other ingester was listed %v, want only the runner pinned to it: the catalog says okta is a singleton", namesOf(got))
	}
	if !got[`pinned`].Singleton {
		t.Error("a singleton was delivered without saying it is one, so the ingester cannot check the pin itself")
	}
	if n, _ := h.api.Push(loose); n != 0 {
		t.Errorf("an unpinned singleton was pushed to %d ingesters", n)
	}
	if n, errs := h.api.Push(pinned); n != 1 || len(errs) != 0 {
		t.Fatalf("pushing the pinned singleton delivered to %d with errors %v, want 1 and none", n, errs)
	}
	if rd, ok := plainIn.got(`pinned`); !ok {
		t.Error("the pinned singleton did not reach the ingester it is pinned to")
	} else if !rd.Singleton {
		t.Error("the pushed singleton did not say it is one")
	}
	if _, ok := strictIn.got(`pinned`); ok {
		t.Error("a singleton pinned to one ingester was pushed to another")
	}

	// the other build registers again and is now the newest: okta is not a singleton as
	// far as the catalog goes, and the ingester whose own build says otherwise still
	// takes nothing that is not pinned to it alone
	registerDefs(t, cliPlain, kindDef(`okta`))
	if got := namesOf(polled(t, cliPlain)); !slices.Equal(got, []string{`loose`, `pinned`}) {
		t.Errorf("with the newest registration not a singleton the plain ingester was listed %v, want both", got)
	}
	if got := namesOf(polled(t, cliStrict)); len(got) != 0 {
		t.Errorf("an ingester whose own build calls okta a singleton was listed %v, want nothing", got)
	}
}

// TestAnotherCredentialCannotMakeAKindASingleton is the boundary the catalog was scoped
// for.  A holder of one credential registers a kind as a singleton, before and after the
// other credential's ingester registers it as an ordinary one.  Nothing about the other
// credential's runners changes: unpinned ones are still delivered, by poll and by push,
// and are not marked.
func TestAnotherCredentialCannotMakeAKindASingleton(t *testing.T) {
	h := newHarness(t, true)
	ours, oursID := h.issue(t)
	theirs, _ := h.issue(t)
	var in inbox
	cliTheirs, _ := h.dial(t, theirs, uuid.New(), ``, nil)
	registerDefs(t, cliTheirs, singletonDef(`okta`))
	cliOurs, _ := h.dial(t, ours, uuid.New(), ``, in.mux(t))
	registerDefs(t, cliOurs, kindDef(`okta`))
	rd := h.boundRunner(t, `okta`, `ours`, oursID, nil)

	for _, when := range []string{`with ours registered last`, `with theirs registered last`} {
		got := polled(t, cliOurs)
		if one, ok := got[`ours`]; !ok {
			t.Fatalf("%s: another credential's registration withheld our runner", when)
		} else if one.Singleton {
			t.Errorf("%s: another credential's registration marked our runner a singleton", when)
		}
		if n, errs := h.api.Push(rd); n != 1 || len(errs) != 0 {
			t.Fatalf("%s: pushing our runner delivered to %d with errors %v, want 1 and none", when, n, errs)
		}
		if one, _ := in.got(`ours`); one.Singleton {
			t.Errorf("%s: the push marked our runner a singleton", when)
		}
		registerDefs(t, cliTheirs, singletonDef(`okta`))
	}
}

// TestAnUnreadableCatalogDeliversNothing covers a store that cannot say whether a runner
// is a singleton.  Guessing that it is not would hand one configuration to every ingester
// that can run it, so the poll fails and the push sends nothing, asking the ingester to
// poll instead.  When the store answers again so does the poll.
func TestAnUnreadableCatalogDeliversNothing(t *testing.T) {
	h := newHarness(t, true)
	cred, credID := h.issue(t)
	var in inbox
	cli, _ := h.dial(t, cred, uuid.New(), ``, in.mux(t))
	register(t, cli, `okta`)
	rd := h.boundRunner(t, `okta`, `one`, credID, nil)

	down := errors.New("the registry is down")
	h.store.failKinds(down)
	var set dynamic.RunnerSet
	err := call(cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set)
	if err == nil {
		t.Fatalf("a poll was answered with %d runners while the catalog could not be read", len(set.Runners))
	} else if !strings.Contains(err.Error(), down.Error()) {
		t.Errorf("the poll failed with %v, want it to say why", err)
	}
	if n, errs := h.api.Push(rd); n != 0 || len(errs) != 0 {
		t.Errorf("a push delivered to %d with errors %v while the catalog could not be read, want none of either", n, errs)
	}
	waitFor(t, `the ingester to be asked to poll`, func() bool { return in.refreshes.Load() == 1 })
	if _, ok := in.got(`one`); ok {
		t.Error("a configuration was pushed while the catalog could not be read")
	}

	h.store.failKinds(nil)
	if got := namesOf(polled(t, cli)); !slices.Equal(got, []string{`one`}) {
		t.Errorf("after the catalog came back the poll listed %v, want the runner", got)
	}
}
