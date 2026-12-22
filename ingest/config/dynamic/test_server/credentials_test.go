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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/plugins/tester"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// These cover the credential an ingester connects with: what it lets that ingester see
// and say, and how it is withdrawn, replaced and kept.
//
// A credential is the trust boundary.  Every holder of one is trusted alike and may state
// any UUID and class it likes, so nothing an ingester says about itself may carry it past
// its credential to what is bound to another.  In all of these A is the harness's
// credential, h.cred, and B is a second one from the same authority.

// credSpy is an ingester that records what the server pushes down to it.
type credSpy struct {
	sess    *rpc.Session
	mtx     sync.Mutex
	applied []uuid.UUID
}

// spyOn connects holding cred, stating id and class, and registers that it can run Tester.
func (h *harness) spyOn(t *testing.T, cred testCred, id uuid.UUID, class string) *credSpy {
	t.Helper()
	sp := &credSpy{}
	mux := rpc.NewMux()
	if err := mux.Register(dynamic.MethodApplyConfig, func(_ context.Context, params json.RawMessage) (any, error) {
		var rd dynamic.RunnerDefinition
		if err := json.Unmarshal(params, &rd); err != nil {
			return nil, err
		}
		sp.mtx.Lock()
		sp.applied = append(sp.applied, rd.UUID)
		sp.mtx.Unlock()
		return map[string]any{`ok`: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := mux.Register(dynamic.MethodRefresh, func(context.Context, json.RawMessage) (any, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	sp.sess = h.dialWith(t, cred, id, class, mux)
	if err := register(sp.sess, testerKind); err != nil {
		t.Fatal(err)
	}
	return sp
}

// got is the runners pushed to the ingester so far.
func (sp *credSpy) got() []uuid.UUID {
	sp.mtx.Lock()
	defer sp.mtx.Unlock()
	return slices.Clone(sp.applied)
}

// polled asks for runners over a session with exactly the body given, and returns the
// UUIDs of what came back.
func polled(t *testing.T, s *rpc.Session, q dynamic.RunnerQuery) (ids []uuid.UUID) {
	t.Helper()
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	var set dynamic.RunnerSet
	if err := s.Call(ctx, dynamic.MethodListRunners, q, &set); err != nil {
		t.Fatal(err)
	}
	for _, rd := range set.Runners {
		ids = append(ids, rd.UUID)
	}
	return
}

// report sends a status report over a session.
func report(s *rpc.Session, statuses ...dynamic.RunnerStatus) error {
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	return s.Call(ctx, dynamic.MethodReportStatus, dynamic.ReportStatusRequest{Statuses: statuses}, nil)
}

// ended waits for a session to end, which is how an ingester learns it was cut off.
func ended(t *testing.T, s *rpc.Session, what string) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatalf("%s is still open", what)
	}
}

// alive checks that a session still answers.
func alive(t *testing.T, s *rpc.Session, what string) {
	t.Helper()
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("%s is not open: %v", what, err)
	}
}

// refused checks that a credential file can no longer get a session.
func (h *harness) refused(t *testing.T, cred testCred, what string) {
	t.Helper()
	s, err := h.tryDial(cred, uuid.New(), `test`, nil)
	if err == nil {
		s.Close()
		t.Fatalf("%s connected", what)
	} else if !errors.Is(err, rpc.ErrAuthFailed) {
		t.Errorf("%s was refused with %v, want %v", what, err, rpc.ErrAuthFailed)
	}
}

// put stores a Tester runner bound to a credential, the nil one for a runner bound to
// nothing.
func (h *harness) put(t *testing.T, name string, credential uuid.UUID) dynamic.RunnerDefinition {
	t.Helper()
	rd := testerRunner(t, uuid.New(), name, `1s`)
	rd.CredentialID = credential
	if err := h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}
	return rd
}

// TestPollListsOnlyTheSessionsCredential is isolation on the poll.  A runner bound to A is
// handed to an ingester on A and never to one on B, whatever the B ingester says about
// itself: here it states the same UUID, class and kinds as the A ingester, and names A's
// credential in the body of its request as well.
func TestPollListsOnlyTheSessionsCredential(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	ofA := h.put(t, `for-a`, h.cred.ID)
	ofB := h.put(t, `for-b`, credB.ID)

	id := uuid.New()
	a := h.spyOn(t, h.cred, id, `edge`)
	b := h.spyOn(t, credB, id, `edge`)

	// the control: an honest poll on A is handed A's runner, so the runner is deliverable
	// and whatever B is refused below is refused for its credential
	if got := polled(t, a.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{ofA.UUID}) {
		t.Fatalf("the ingester on A was handed %v, want just %v", got, ofA.UUID)
	}
	// B asks as A in every way a body can
	claim := dynamic.RunnerQuery{ID: id, Class: `edge`, Kinds: []string{testerKind}, CredentialID: h.cred.ID}
	if got := polled(t, b.sess, claim); !slices.Equal(got, []uuid.UUID{ofB.UUID}) {
		t.Errorf("an ingester on B naming A's credential was handed %v, want just its own %v", got, ofB.UUID)
	}
	// and A naming B's is no better off for it
	claim.CredentialID = credB.ID
	if got := polled(t, a.sess, claim); !slices.Equal(got, []uuid.UUID{ofA.UUID}) {
		t.Errorf("an ingester on A naming B's credential was handed %v, want just its own %v", got, ofA.UUID)
	}
}

// TestPushReachesOnlyTheRunnersCredential is isolation on the push, which is the path a
// save takes.  The B ingester states the UUID and class of the A one, so only the
// credential tells them apart.
func TestPushReachesOnlyTheRunnersCredential(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	id := uuid.New()
	a := h.spyOn(t, h.cred, id, `edge`)
	b := h.spyOn(t, credB, id, `edge`)
	waitFor(t, `both sessions to be tracked`, func() bool { return len(h.api().Connected()) == 2 })

	// Push returns once every ingester it chose has answered, so what each spy holds
	// when it returns is everything that push sent
	ofA := h.put(t, `for-a`, h.cred.ID)
	if delivered, errs := h.api().Push(ofA); delivered != 1 || len(errs) != 0 {
		t.Fatalf("pushing A's runner delivered to %d with errors %v, want 1 and none", delivered, errs)
	}
	if got := a.got(); !slices.Equal(got, []uuid.UUID{ofA.UUID}) {
		t.Fatalf("the ingester on A was pushed %v, want %v", got, ofA.UUID)
	}
	if got := b.got(); len(got) != 0 {
		t.Fatalf("an ingester on B was pushed A's runner: %v", got)
	}

	// and the other way, which also shows the B session was there to be pushed to
	ofB := h.put(t, `for-b`, credB.ID)
	if delivered, errs := h.api().Push(ofB); delivered != 1 || len(errs) != 0 {
		t.Fatalf("pushing B's runner delivered to %d with errors %v, want 1 and none", delivered, errs)
	}
	if got := b.got(); !slices.Equal(got, []uuid.UUID{ofB.UUID}) {
		t.Errorf("the ingester on B was pushed %v, want %v", got, ofB.UUID)
	}
	if got := a.got(); !slices.Equal(got, []uuid.UUID{ofA.UUID}) {
		t.Errorf("the ingester on A was pushed %v, want only its own %v", got, ofA.UUID)
	}
}

// TestUnboundRunnerReachesNobody covers a runner bound to no credential.  It is not a
// runner for everybody, it is a runner for nobody: by poll, by push, and in what the
// interface says it is tasked to.
func TestUnboundRunnerReachesNobody(t *testing.T) {
	h := newHarness(t)
	unbound := h.put(t, `unbound`, uuid.Nil())
	bound := h.put(t, `bound`, h.cred.ID)
	a := h.spyOn(t, h.cred, uuid.New(), `edge`)
	waitFor(t, `the session to be tracked`, func() bool { return len(h.api().Connected()) == 1 })

	// the bound one arriving is what shows the ingester could have been handed either
	if got := polled(t, a.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{bound.UUID}) {
		t.Errorf("the poll returned %v, want just the bound runner %v", got, bound.UUID)
	}
	// a body that names no credential, or the nil one, does not make the two match
	if got := polled(t, a.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}, CredentialID: uuid.Nil()}); slices.Contains(got, unbound.UUID) {
		t.Errorf("a poll naming the nil credential was handed the unbound runner")
	}

	if delivered, errs := h.api().Push(unbound); delivered != 0 || len(errs) != 0 {
		t.Errorf("pushing an unbound runner delivered to %d with errors %v, want nobody", delivered, errs)
	}
	if delivered, errs := h.api().Push(bound); delivered != 1 || len(errs) != 0 {
		t.Fatalf("pushing the bound runner delivered to %d with errors %v, want 1 and none", delivered, errs)
	}
	if got := a.got(); !slices.Equal(got, []uuid.UUID{bound.UUID}) {
		t.Errorf("the ingester was pushed %v, want just the bound runner %v", got, bound.UUID)
	}

	// The interface works out tasking with the same rule, from the credential each
	// ingester record is filed under.  A record on a credential nothing is bound to can run
	// the kind and still must not be shown as tasked.
	ghost := uuid.New()
	if err := h.store.ReplaceKinds(server.IngesterKey{UUID: ghost, Credential: uuid.New()}, `edge`, []dynamic.RunnerDefinition{{Kind: testerKind}}); err != nil {
		t.Fatal(err)
	}
	_, body := h.get(t, `/ui/runnerstatus?uuid=`+bound.UUID.String())
	if !strings.Contains(body, a.sess.ID().String()) {
		t.Fatalf("the bound runner is not shown as tasked to the ingester on its credential:\n%s", body)
	}
	if strings.Contains(body, ghost.String()) {
		t.Errorf("the bound runner is shown as tasked to an ingester on another credential:\n%s", body)
	}
	_, body = h.get(t, `/ui/runnerstatus?uuid=`+unbound.UUID.String())
	if strings.Contains(body, ghost.String()) || strings.Contains(body, a.sess.ID().String()) {
		t.Errorf("the unbound runner is shown as tasked to somebody:\n%s", body)
	}
}

// TestSameUUIDUnderTwoCredentials covers a UUID stated under two credentials.  A UUID is
// a statement and is not tied to a credential, so both sessions are accepted, and the
// second must not cost the first its session: tracked by UUID alone, any holder of B
// could close an ingester on A just by naming it.  Within one credential a newer session
// still replaces the older.
func TestSameUUIDUnderTwoCredentials(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	id := uuid.New()

	a := h.dialWith(t, h.cred, id, `edge`, nil)
	if err := register(a, testerKind); err != nil {
		t.Fatal(err)
	}
	waitFor(t, `the session on A to be tracked`, func() bool { return len(h.api().Connected()) == 1 })

	b := h.dialWith(t, credB, id, `edge`, nil)
	// both tracked is the signal that the server has dealt with the second session, the
	// point at which it would have closed the first
	waitFor(t, `both sessions to be tracked`, func() bool { return len(h.api().Connected()) == 2 })
	// each still gets its calls served, which is where a replaced session is refused
	if err := register(b, testerKind); err != nil {
		t.Fatalf("the session on B was refused: %v", err)
	}
	if err := register(a, testerKind); err != nil {
		t.Fatalf("the session on A was refused after B connected with its UUID: %v", err)
	}
	alive(t, a, `the session on A, after B connected with its UUID,`)
	alive(t, b, `the session on B`)

	tracked := func() (r map[uuid.UUID]*rpc.Session) {
		r = map[uuid.UUID]*rpc.Session{}
		for _, s := range h.api().Connected() {
			if s.ID() != id {
				t.Errorf("tracking a session for %v, only %v ever connected", s.ID(), id)
			}
			r[s.Credential()] = s
		}
		return
	}
	if got := tracked(); len(got) != 2 || got[h.cred.ID] == nil || got[credB.ID] == nil {
		t.Fatalf("tracked sessions are on credentials %v, want one each on A and B", got)
	}
	// each credential's registration is a record of its own: B registering again
	// replaces only B's
	if err := register(b, `Other`); err != nil {
		t.Fatal(err)
	}
	if kinds, err := h.store.IngesterKinds(h.key(id)); err != nil {
		t.Fatal(err)
	} else if len(kinds) != 1 || kinds[0].Kind != testerKind {
		t.Errorf("B registering replaced A's record with %v", kinds)
	}
	if kinds, err := h.store.IngesterKinds(server.IngesterKey{UUID: id, Credential: credB.ID}); err != nil {
		t.Fatal(err)
	} else if len(kinds) != 1 || kinds[0].Kind != `Other` {
		t.Errorf("B's record has %v, want [Other]", kinds)
	}
	if ings, err := h.store.Ingesters(); err != nil {
		t.Fatal(err)
	} else if len(ings) != 2 {
		t.Errorf("one UUID on two credentials is %d records, want 2", len(ings))
	}
	// while it is connected under any credential it is not forgotten
	if err := h.api().ForgetIngester(id); !errors.Is(err, server.ErrIngesterConnected) {
		t.Errorf("forgetting the ingester returned %v, want %v", err, server.ErrIngesterConnected)
	}

	// a second session on A for the UUID is the same ingester again as far as A goes: it
	// replaces the first A session and leaves B's alone
	before := tracked()
	a2 := h.dialWith(t, h.cred, id, `edge`, nil)
	ended(t, a, `the older session on A, after a newer one for its UUID on A,`)
	waitFor(t, `the newer session on A to be the tracked one`, func() bool {
		now := tracked()
		return len(now) == 2 && now[h.cred.ID] != before[h.cred.ID]
	})
	if now := tracked(); now[credB.ID] != before[credB.ID] {
		t.Error("the session on B was replaced by a new session on A")
	}
	alive(t, a2, `the newer session on A`)
	alive(t, b, `the session on B, after A reconnected,`)
}

// TestStatusesAreHeldToTheReportersCredential covers what a session may say about
// runners.  A status for a runner bound to another credential is dropped, or any holder
// of B could mark A's runners failed or healthy.  Its status for a runner of its own is
// kept, and so is its status for a runner the server holds no definition for, which is
// how an orphan left on an ingester gets noticed.
func TestStatusesAreHeldToTheReportersCredential(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	ofA := h.put(t, `for-a`, h.cred.ID)
	ofB := h.put(t, `for-b`, credB.ID)
	orphan := uuid.New()

	idA, idB := uuid.New(), uuid.New()
	a := h.spyOn(t, h.cred, idA, `edge`)
	b := h.spyOn(t, credB, idB, `edge`)

	rows := func(runner uuid.UUID) []server.StatusRow {
		t.Helper()
		r, err := h.store.RunnerStatuses(runner)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// what A says about its own runner is the record B must not be able to touch
	if err := report(a.sess, dynamic.RunnerStatus{UUID: ofA.UUID, Kind: testerKind, Name: ofA.Name, Error: `a real failure`}); err != nil {
		t.Fatal(err)
	}
	was := rows(ofA.UUID)
	if len(was) != 1 || was[0].Ingester != idA || was[0].Error != `a real failure` {
		t.Fatalf("A's report on its own runner was stored as %+v", was)
	}

	if err := report(b.sess,
		dynamic.RunnerStatus{UUID: ofA.UUID, Kind: testerKind, Name: ofA.Name, Error: `planted by b`},
		dynamic.RunnerStatus{UUID: ofB.UUID, Kind: testerKind, Name: ofB.Name, Error: `b says no`},
		dynamic.RunnerStatus{UUID: orphan, Kind: testerKind, Name: `left-behind`, Error: `no such runner here`},
	); err != nil {
		t.Fatal(err)
	}
	// the two that are kept, which shows the report was taken at all
	if got := rows(ofB.UUID); len(got) != 1 || got[0].Ingester != idB || got[0].Error != `b says no` {
		t.Fatalf("B's status for its own runner was stored as %+v, want its one report", got)
	}
	if got := rows(orphan); len(got) != 1 || got[0].Ingester != idB || got[0].Error != `no such runner here` {
		t.Errorf("B's status for a runner the server does not hold was stored as %+v, want its one report", got)
	}
	// and the one that is not: A's runner says exactly what it said before
	if got := rows(ofA.UUID); !reflect.DeepEqual(got, was) {
		t.Errorf("after B reported on A's runner its statuses are %+v, want them unchanged at %+v", got, was)
	}

	// Stating A's UUID does not get B's word in either.  The report replaces everything
	// held under that UUID, as its kinds do, so what A said goes with it; what must not
	// appear is anything B said about A's runner.
	b2 := h.dialWith(t, credB, idA, `edge`, nil)
	if err := report(b2,
		dynamic.RunnerStatus{UUID: ofA.UUID, Kind: testerKind, Name: ofA.Name, Error: `planted by b as a`},
		dynamic.RunnerStatus{UUID: ofB.UUID, Kind: testerKind, Name: ofB.Name},
	); err != nil {
		t.Fatal(err)
	}
	// its status for its own runner being kept is what shows this report was taken too
	if !slices.ContainsFunc(rows(ofB.UUID), func(r server.StatusRow) bool { return r.Ingester == idA }) {
		t.Fatalf("the report B made under A's UUID was not stored: %+v", rows(ofB.UUID))
	}
	for _, r := range rows(ofA.UUID) {
		if r.Error != `a real failure` {
			t.Errorf("a status from a session on B stands against A's runner: %+v", r)
		}
	}
}

// TestRevokeClosesSessionsAndRefusesTheFile is revocation the way the interface does it:
// the record first, then the sessions.  The ingester is cut off at once and its file gets
// it nowhere afterwards, and none of that touches another credential.
func TestRevokeClosesSessionsAndRefusesTheFile(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	a := h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	a2 := h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	b := h.dialWith(t, credB, uuid.New(), `edge`, nil)
	waitFor(t, `the sessions to be tracked`, func() bool { return len(h.api().Connected()) == 3 })

	if err := h.creds.Revoke(h.cred.ID); err != nil {
		t.Fatal(err)
	}
	if closed := h.api().CloseCredential(h.cred.ID); closed != 2 {
		t.Errorf("CloseCredential closed %d sessions, want the 2 on the revoked credential", closed)
	}
	ended(t, a, `a session on the revoked credential`)
	ended(t, a2, `the other session on the revoked credential`)
	h.refused(t, h.cred, `an ingester holding a revoked credential`)

	alive(t, b, `a session on a credential that was not revoked`)
	h.dialWith(t, credB, uuid.New(), `edge`, nil)
	waitFor(t, `only the sessions on B to be left`, func() bool {
		c := h.api().Connected()
		return len(c) == 2 && c[0].Credential() == credB.ID && c[1].Credential() == credB.ID
	})
}

// TestRevokedCredentialFailsItsNextCall covers a credential withdrawn where nobody closed
// its sessions, which is what a revocation made through another webserver looks like from
// here.  Every call checks the credential again: the next one is refused, does nothing,
// and ends the session.
func TestRevokedCredentialFailsItsNextCall(t *testing.T) {
	listed := func(s *rpc.Session, _ dynamic.RunnerDefinition) error {
		ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
		defer cf()
		var set dynamic.RunnerSet
		if err := s.Call(ctx, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{testerKind}}, &set); err != nil {
			return err
		} else if len(set.Runners) != 1 {
			return errors.New("the call was served but the runner was not listed")
		}
		return nil
	}
	for _, tc := range []struct {
		name string
		// before is the call made while the credential stands, the control, and after
		// the same method once it is revoked
		before, after func(*rpc.Session, dynamic.RunnerDefinition) error
		// landed reports whether the call made after did what it asked anyway
		landed func(*harness, uuid.UUID, dynamic.RunnerDefinition) bool
	}{
		{name: dynamic.MethodListRunners, before: listed, after: listed},
		{
			name:   dynamic.MethodRegisterKinds,
			before: func(s *rpc.Session, _ dynamic.RunnerDefinition) error { return register(s, testerKind) },
			after:  func(s *rpc.Session, _ dynamic.RunnerDefinition) error { return register(s, `Late`) },
			landed: func(h *harness, id uuid.UUID, _ dynamic.RunnerDefinition) bool {
				kinds, _ := h.store.IngesterKinds(h.key(id))
				return len(kinds) != 1 || kinds[0].Kind != testerKind
			},
		},
		{
			name:   dynamic.MethodReportStatus,
			before: func(s *rpc.Session, _ dynamic.RunnerDefinition) error { return report(s) },
			after: func(s *rpc.Session, rd dynamic.RunnerDefinition) error {
				return report(s, dynamic.RunnerStatus{UUID: rd.UUID, Kind: testerKind, Name: rd.Name, Error: `late`})
			},
			landed: func(h *harness, _ uuid.UUID, rd dynamic.RunnerDefinition) bool {
				rows, _ := h.store.RunnerStatuses(rd.UUID)
				return len(rows) != 0
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			rd := h.put(t, `beat`, h.cred.ID)
			id := uuid.New()
			s := h.dialWith(t, h.cred, id, `edge`, nil)
			if err := register(s, testerKind); err != nil {
				t.Fatal(err)
			}
			waitFor(t, `the session to be tracked`, func() bool { return len(h.api().Connected()) == 1 })
			if err := tc.before(s, rd); err != nil {
				t.Fatalf("the call was refused while the credential stood: %v", err)
			}

			if err := h.creds.Revoke(h.cred.ID); err != nil {
				t.Fatal(err)
			}
			// revoking the record closes nothing on its own, the next call is what does
			alive(t, s, `an idle session, before its next call,`)

			if err := tc.after(s, rd); err == nil {
				t.Fatal("a call on a revoked credential was served")
			}
			ended(t, s, `the session, after a call on its revoked credential,`)
			waitFor(t, `the session to be untracked`, func() bool { return len(h.api().Connected()) == 0 })
			if tc.landed != nil && tc.landed(h, id, rd) {
				t.Error("the refused call was carried out anyway")
			}
		})
	}
}

// TestSweepClosesAnIdleRevokedSession covers the session that makes no calls.  Nothing
// would ever check it, so the sweep does, and it closes only what is no longer current.
func TestSweepClosesAnIdleRevokedSession(t *testing.T) {
	h := newHarness(t)
	credB := newCred(t, h.creds, `b`)
	a := h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	b := h.dialWith(t, credB, uuid.New(), `edge`, nil)
	waitFor(t, `both sessions to be tracked`, func() bool { return len(h.api().Connected()) == 2 })

	if closed := h.api().Sweep(); closed != 0 {
		t.Fatalf("a sweep with nothing revoked closed %d sessions", closed)
	}
	alive(t, a, `a session on a credential in good standing, after a sweep,`)

	if err := h.creds.Revoke(h.cred.ID); err != nil {
		t.Fatal(err)
	}
	if closed := h.api().Sweep(); closed != 1 {
		t.Errorf("the sweep closed %d sessions, want the 1 on the revoked credential", closed)
	}
	ended(t, a, `an idle session on a revoked credential, after a sweep,`)
	alive(t, b, `a session on a credential that was not revoked`)
	waitFor(t, `only the session on B to be left`, func() bool {
		c := h.api().Connected()
		return len(c) == 1 && c[0].Credential() == credB.ID
	})
}

// TestPushSkipsARevokedSession covers the push, which checks the credential like a call
// does: a configuration is not sent down a session whose credential has been withdrawn,
// and finding one is the end of it.
func TestPushSkipsARevokedSession(t *testing.T) {
	h := newHarness(t)
	rd := h.put(t, `beat`, h.cred.ID)
	a := h.spyOn(t, h.cred, uuid.New(), `edge`)
	waitFor(t, `the session to be tracked`, func() bool { return len(h.api().Connected()) == 1 })
	if delivered, errs := h.api().Push(rd); delivered != 1 || len(errs) != 0 {
		t.Fatalf("the push before the revocation delivered to %d with errors %v, want 1 and none", delivered, errs)
	}

	if err := h.creds.Revoke(h.cred.ID); err != nil {
		t.Fatal(err)
	}
	if delivered, errs := h.api().Push(rd); delivered != 0 || len(errs) != 0 {
		t.Errorf("a push to a revoked credential delivered to %d with errors %v, want nobody", delivered, errs)
	}
	ended(t, a.sess, `a session the push found on a revoked credential`)
	if got := a.got(); len(got) != 1 {
		t.Errorf("the ingester was pushed %d configurations, want only the one from before the revocation", len(got))
	}
}

// TestRegenerateReplacesTheFile covers regenerating a credential.  The file issued before
// stops working, for a session already open on it as much as for a new one, and the new
// file takes its place: same credential, so everything bound to it is delivered again.
// A revocation is cleared, which is how a revoked credential is brought back.
func TestRegenerateReplacesTheFile(t *testing.T) {
	h := newHarness(t)
	rd := h.put(t, `beat`, h.cred.ID)
	old := h.cred
	onOld := h.spyOn(t, old, uuid.New(), `edge`)
	if got := polled(t, onOld.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{rd.UUID}) {
		t.Fatalf("before anything changed the ingester was handed %v, want %v", got, rd.UUID)
	}
	before, err := h.creds.Get(old.ID)
	if err != nil {
		t.Fatal(err)
	}

	rec, file, err := h.creds.Regenerate(old.ID)
	if err != nil {
		t.Fatal(err)
	}
	fresh := parseCred(t, file)
	if rec.ID != old.ID || fresh.ID != old.ID {
		t.Fatalf("regenerating changed the credential's ID: record %v, file %v, was %v", rec.ID, fresh.ID, old.ID)
	}
	if rec.Name != before.Name {
		t.Errorf("regenerating renamed the credential to %q", rec.Name)
	}
	if rec.Fingerprint == before.Fingerprint || rec.Fingerprint != fresh.Cred.Fingerprint() {
		t.Errorf("the record's fingerprint is %s; the old file's is %s and the new file's %s", rec.Fingerprint, before.Fingerprint, fresh.Cred.Fingerprint())
	}
	if bytes.Equal(file, old.File) {
		t.Fatal("regenerating handed back the same file")
	}

	// the session open on the old file is caught at its next call, nobody closed it
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	var set dynamic.RunnerSet
	if err = onOld.sess.Call(ctx, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{testerKind}}, &set); err == nil {
		t.Errorf("a session on the old file was still served, and handed %d runners", len(set.Runners))
	}
	ended(t, onOld.sess, `a session on the file issued before the credential was regenerated`)
	h.refused(t, old, `an ingester holding the file issued before the credential was regenerated`)

	onNew := h.spyOn(t, fresh, uuid.New(), `edge`)
	if got := polled(t, onNew.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{rd.UUID}) {
		t.Errorf("an ingester on the new file was handed %v, want the runner bound to the credential, %v", got, rd.UUID)
	}

	// revoked, and regenerated again: the revocation is cleared and the newest file works
	if err = h.creds.Revoke(old.ID); err != nil {
		t.Fatal(err)
	}
	if closed := h.api().CloseCredential(old.ID); closed != 1 {
		t.Errorf("CloseCredential closed %d sessions, want the 1 on the revoked credential", closed)
	}
	ended(t, onNew.sess, `a session on the revoked credential`)
	h.refused(t, fresh, `an ingester holding a revoked credential`)
	if rec, file, err = h.creds.Regenerate(old.ID); err != nil {
		t.Fatal(err)
	}
	if rec.Revoked() {
		t.Error("the record regenerating returned is still revoked")
	}
	if cur, err := h.creds.Get(old.ID); err != nil {
		t.Fatal(err)
	} else if cur.Revoked() {
		t.Error("regenerating a revoked credential left it revoked")
	}
	h.refused(t, fresh, `an ingester holding the file from before the second regeneration`)
	h.refused(t, old, `an ingester holding the first file`)
	newest := parseCred(t, file)
	onNewest := h.spyOn(t, newest, uuid.New(), `edge`)
	if got := polled(t, onNewest.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{rd.UUID}) {
		t.Errorf("after the revoked credential was regenerated its ingester was handed %v, want %v", got, rd.UUID)
	}
	if delivered, errs := h.api().Push(rd); delivered != 1 || len(errs) != 0 {
		t.Errorf("a push after regenerating delivered to %d with errors %v, want 1 and none", delivered, errs)
	}
}

// TestUnknownCredentialCannotDial covers a credential the authority really did sign and
// that the server has no record of: one that was deleted, or one issued by something else
// holding the authority's key.  A good signature is not enough, the record is what says a
// credential is in service.
func TestUnknownCredentialCannotDial(t *testing.T) {
	h := newHarness(t)
	h.put(t, `beat`, h.cred.ID)
	cred, err := h.creds.Authority().IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	file, err := cred.PEM()
	if err != nil {
		t.Fatal(err)
	}
	unknown := parseCred(t, file)
	if _, err = h.creds.Get(unknown.ID); !errors.Is(err, server.ErrNotFound) {
		t.Fatalf("the test's credential is on record: %v", err)
	}
	// the control: the same authority's credential that is on record connects
	h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	h.refused(t, unknown, `an ingester holding a credential the server has no record of`)

	// and one that claims the ID of a credential in service, but is not the certificate
	// on record for it, is no better: this is a file from before a regeneration
	stale, err := h.creds.Authority().IssueCredential(h.cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	if file, err = stale.PEM(); err != nil {
		t.Fatal(err)
	}
	h.refused(t, parseCred(t, file), `an ingester holding a certificate that is not the one on record for its credential`)
	if n := len(h.api().Connected()); n != 1 {
		t.Errorf("tracking %d sessions, want only the control", n)
	}
}

// privateKeys returns the DER of every private key PEM block in data.
func privateKeys(data []byte) (keys [][]byte) {
	for {
		var blk *pem.Block
		if blk, data = pem.Decode(data); blk == nil {
			return
		}
		if strings.Contains(blk.Type, `PRIVATE KEY`) {
			keys = append(keys, blk.Bytes)
		}
	}
}

// keyMarks are strings that appear wherever a private key has been written down as text:
// each full line of its PEM encoding, which is also what its unbroken base64 is made of,
// and its hex.
func keyMarks(t *testing.T, der []byte) (marks []string) {
	t.Helper()
	body := pem.EncodeToMemory(&pem.Block{Type: `PRIVATE KEY`, Bytes: der})
	for _, line := range strings.Split(string(body), "\n") {
		if len(line) == 64 && !strings.HasPrefix(line, `-----`) {
			marks = append(marks, line)
		}
	}
	if len(marks) == 0 {
		t.Fatal("the private key is too short to look for")
	}
	return append(marks, hex.EncodeToString(der))
}

// strings in a decoded JSON document, wherever they sit
func jsonStrings(v any) (r []string) {
	switch x := v.(type) {
	case string:
		r = append(r, x)
	case []any:
		for _, e := range x {
			r = append(r, jsonStrings(e)...)
		}
	case map[string]any:
		for k, e := range x {
			r = append(r, k)
			r = append(r, jsonStrings(e)...)
		}
	}
	return
}

// TestServerKeepsNoCredentialKey covers what the server holds once a credential has been
// handed out: its fingerprint, and not its key.  The file an operator downloads is the
// only copy, so a server that is read, or backed up, or stolen gives up the authority and
// no ingester's credential.
func TestServerKeepsNoCredentialKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), `credentials.json`)
	creds, err := OpenCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	cred := newCred(t, creds, `edge-fleet`)
	// regenerated too, the other time a key is made
	_, file, err := creds.Regenerate(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	var handedOut [][]byte
	for _, f := range [][]byte{cred.File, file} {
		keys := privateKeys(f)
		if len(keys) != 1 {
			t.Fatalf("a credential file holds %d private keys, want its own and no other", len(keys))
		}
		handedOut = append(handedOut, keys[0])
	}
	if bytes.Equal(handedOut[0], handedOut[1]) {
		t.Fatal("regenerating a credential kept its key")
	}

	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// every private key on disk, wherever in the document it is
	var doc any
	if err = json.Unmarshal(disk, &doc); err != nil {
		t.Fatalf("the credentials file is not the JSON this test knows how to search: %v", err)
	}
	var kept [][]byte
	for _, s := range jsonStrings(doc) {
		kept = append(kept, privateKeys([]byte(s))...)
	}
	if len(kept) != 1 {
		t.Fatalf("the credentials file holds %d private keys, want exactly one, the authority's", len(kept))
	}
	if n := bytes.Count(disk, []byte(`PRIVATE KEY-----`)); n != 2 { // one BEGIN and one END
		t.Errorf("the credentials file mentions a private key %d times, want the 2 lines around the authority's", n)
	}
	// and that one is the authority's
	authPEM, err := creds.Authority().PEM()
	if err != nil {
		t.Fatal(err)
	}
	if authKeys := privateKeys(authPEM); len(authKeys) != 1 || !bytes.Equal(authKeys[0], kept[0]) {
		t.Error("the private key in the credentials file is not the authority's")
	}
	for i, key := range handedOut {
		if bytes.Equal(key, kept[0]) || bytes.Contains(disk, key) {
			t.Errorf("the key of credential file %d is kept on disk", i)
		}
		for _, mark := range keyMarks(t, key) {
			if bytes.Contains(disk, []byte(mark)) {
				t.Errorf("the credentials file contains the private key of credential file %d", i)
				break
			}
		}
	}
	// the search above has to be able to find a key that is there: the authority's is
	if !bytes.Contains(disk, []byte(keyMarks(t, kept[0])[0])) {
		t.Fatal("the search for a private key in the credentials file cannot find the one that is in it")
	}

	// what the server will say about a credential carries no key either
	rec, err := creds.Get(cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	for what, v := range map[string]any{`List`: creds.List(), `Get`: rec} {
		if where := findKey(reflect.ValueOf(v), what, handedOut); where != `` {
			t.Errorf("%s exposes key material at %s", what, where)
		}
	}
	if rec.Fingerprint != identity.Fingerprint(parseCred(t, file).Cred.Certificate) {
		t.Errorf("the record's fingerprint %s is not the current file's", rec.Fingerprint)
	}
	// findKey has to be able to see one: a credential, which is what a record would
	// hold if it kept the key, is full of them
	if where := findKey(reflect.ValueOf(cred.Cred), `Credential`, handedOut); where == `` {
		t.Fatal("the search for key material cannot find the key in a credential")
	}
}

// findKey walks a value and returns where it first finds key material: any value of a
// type named PrivateKey, or bytes or text that carry one of the given keys or a PEM
// private key.  Empty means there is none.
func findKey(v reflect.Value, path string, keys [][]byte) string {
	holds := func(b []byte) bool {
		if bytes.Contains(b, []byte(`PRIVATE KEY`)) {
			return true
		}
		for _, k := range keys {
			if bytes.Contains(b, k) || bytes.Contains(b, []byte(hex.EncodeToString(k))) {
				return true
			}
		}
		return false
	}
	if !v.IsValid() {
		return ``
	}
	if strings.Contains(v.Type().Name(), `PrivateKey`) {
		return path
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return ``
		}
		return findKey(v.Elem(), path, keys)
	case reflect.String:
		if holds([]byte(v.String())) {
			return path
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, v.Len())
			for i := range b {
				b[i] = byte(v.Index(i).Uint())
			}
			if holds(b) {
				return path
			}
			return ``
		}
		for i := range v.Len() {
			if where := findKey(v.Index(i), path+`[]`, keys); where != `` {
				return where
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if where := findKey(it.Value(), path+`[]`, keys); where != `` {
				return where
			}
		}
	case reflect.Struct:
		// time.Time and the like are walked too, they hold nothing this looks for
		for i := range v.NumField() {
			if where := findKey(v.Field(i), path+`.`+v.Type().Field(i).Name, keys); where != `` {
				return where
			}
		}
	}
	return ``
}

// TestCredentialsSurviveARestart covers -credentials.  A downloaded file is only any use
// after a restart if the authority that signed it and the record that says it is in
// service both come back, and a revocation that did not come back would quietly restore
// access.  The file holds the authority's key, so nobody but its owner reads it.
func TestCredentialsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), `credentials.json`)
	mode := func(when string) {
		t.Helper()
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0600 {
			t.Errorf("%s the credentials file is mode %04o, want 0600", when, perm)
		}
	}
	first, err := OpenCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	mode(`when it is first made`)
	kept := newCred(t, first, `kept`)
	revoked := newCred(t, first, `revoked`)
	regenerated := newCred(t, first, `regenerated`)
	_, file, err := first.Regenerate(regenerated.ID)
	if err != nil {
		t.Fatal(err)
	}
	current := parseCred(t, file)
	if err = first.Revoke(revoked.ID); err != nil {
		t.Fatal(err)
	}
	mode(`after credentials were issued and one revoked,`)
	if ents, err := os.ReadDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	} else if len(ents) != 1 {
		t.Errorf("saving left %d files beside the credentials file, want none", len(ents)-1)
	}

	// the server before the restart, as the control
	h1 := newHarnessOn(t, first)
	h1.dialWith(t, kept, uuid.New(), `edge`, nil)
	h1.refused(t, revoked, `before the restart, an ingester holding the revoked credential`)

	// the restart: the same file, a new process's worth of everything else
	second, err := OpenCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if second.Authority().Fingerprint() != first.Authority().Fingerprint() {
		t.Fatal("reopening the credentials file produced a different authority")
	}
	if got, want := second.List(), first.List(); !sameRecords(got, want) {
		t.Errorf("the credentials read back are\n%+v\nwant\n%+v", got, want)
	}
	h2 := newHarnessOn(t, second)
	h2.dialWith(t, kept, uuid.New(), `edge`, nil)
	h2.dialWith(t, current, uuid.New(), `edge`, nil)
	if rec, err := second.Get(revoked.ID); err != nil {
		t.Fatal(err)
	} else if !rec.Revoked() {
		t.Error("a revocation did not survive the restart")
	}
	h2.refused(t, revoked, `after the restart, an ingester holding the revoked credential`)
	h2.refused(t, regenerated, `after the restart, an ingester holding the file from before a regeneration`)
	mode(`after being reopened`)

	// a change made after the restart is kept as well
	if err = second.Delete(kept.ID); err != nil {
		t.Fatal(err)
	}
	mode(`after a change following the restart,`)
	third, err := OpenCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = third.Get(kept.ID); !errors.Is(err, server.ErrNotFound) {
		t.Errorf("a credential deleted after the restart came back: %v", err)
	}
}

// TestManagersReceiveOnlyTheirCredentialsRunners is the whole of it with the real ingester
// side: two managers, each started with a Credential-File an operator downloaded from the
// page, each handed the runner bound to its own credential and never the other's.
func TestManagersReceiveOnlyTheirCredentialsRunners(t *testing.T) {
	h := newHarness(t)
	credA := h.download(t, `site-a`)
	credB := h.download(t, `site-b`)
	idA, idB := uuid.New(), uuid.New()
	mA, dirA := newManagerOn(t, h, credA, idA, `edge`)
	mB, dirB := newManagerOn(t, h, credB, idB, `edge`)
	for _, m := range []dynamic.Manager{mA, mB} {
		if err := m.RegisterKind(testerKind, false, tester.Config{}); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, `both registrations to reach the server`, func() bool {
		ka, _ := h.store.IngesterKinds(server.IngesterKey{UUID: idA, Credential: credA.ID})
		kb, _ := h.store.IngesterKinds(server.IngesterKey{UUID: idB, Credential: credB.ID})
		return len(ka) == 1 && len(kb) == 1
	})
	ings, err := h.store.Ingesters()
	if err != nil {
		t.Fatal(err)
	}
	for _, ing := range ings {
		if want := map[uuid.UUID]uuid.UUID{idA: credA.ID, idB: credB.ID}[ing.UUID]; ing.Credential != want {
			t.Errorf("ingester %v is on record under credential %v, want %v", ing.UUID, ing.Credential, want)
		}
	}

	ofA := h.put(t, `for-a`, credA.ID)
	ofB := h.put(t, `for-b`, credB.ID)
	// A second runner each, stored last.  A manager reports on everything it holds once
	// a poll has been applied, so a report that names one of these came from a poll made
	// when all four runners existed: whatever that manager lacks, it was not handed.
	lastA := h.put(t, `last-for-a`, credA.ID)
	lastB := h.put(t, `last-for-b`, credB.ID)
	reported := func() map[uuid.UUID][]uuid.UUID {
		t.Helper()
		rows, err := h.store.Statuses()
		if err != nil {
			t.Fatal(err)
		}
		r := map[uuid.UUID][]uuid.UUID{}
		for _, row := range rows {
			r[row.Ingester] = append(r[row.Ingester], row.Runner)
		}
		return r
	}
	waitFor(t, `each manager to report on the last runner bound to its credential`, func() bool {
		r := reported()
		return slices.Contains(r[idA], lastA.UUID) && slices.Contains(r[idB], lastB.UUID)
	})

	fileOf := func(rd dynamic.RunnerDefinition) string {
		return testerKind + `_` + rd.Name + `_` + rd.UUID.String() + `.conf`
	}
	if got, want := confFiles(t, dirA), []string{fileOf(ofA), fileOf(lastA)}; !sameSet(got, want) {
		t.Errorf("the manager on A holds %v, want exactly %v", got, want)
	}
	if got, want := confFiles(t, dirB), []string{fileOf(ofB), fileOf(lastB)}; !sameSet(got, want) {
		t.Errorf("the manager on B holds %v, want exactly %v", got, want)
	}
	// and the server heard about each runner from the ingester on its credential alone
	r := reported()
	for id, want := range map[uuid.UUID][]uuid.UUID{idA: {ofA.UUID, lastA.UUID}, idB: {ofB.UUID, lastB.UUID}} {
		got := slices.Clone(r[id])
		slices.SortFunc(got, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
		slices.SortFunc(want, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
		if !slices.Equal(got, want) {
			t.Errorf("ingester %v reported on %v, want exactly %v", id, got, want)
		}
	}
}

// sameRecords compares credential records by what they say, times by the instant.
func sameRecords(a, b []CredentialRecord) bool {
	return slices.EqualFunc(a, b, func(x, y CredentialRecord) bool {
		if (x.RevokedAt == nil) != (y.RevokedAt == nil) {
			return false
		} else if x.RevokedAt != nil && !x.RevokedAt.Equal(*y.RevokedAt) {
			return false
		}
		return x.ID == y.ID && x.Name == y.Name && x.Fingerprint == y.Fingerprint &&
			x.CreatedAt.Equal(y.CreatedAt) && x.IssuedAt.Equal(y.IssuedAt)
	})
}

// sameSet reports whether two lists hold the same strings, in any order.
func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
