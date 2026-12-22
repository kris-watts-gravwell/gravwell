/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package server

import (
	"errors"
	"slices"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// TestStoreOutageRefusesWithoutDisconnecting covers a credential store that cannot answer.
//
// Nothing has said the credential is bad, only that nobody could be asked.  So the request
// that asked is refused, which is failing closed, and the session is left open.  Closing it
// would turn a brief outage of the registry into every ingester being disconnected, with
// none able to get back in until the registry did, because the handshake asks the same
// question and is refused the same way.
func TestStoreOutageRefusesWithoutDisconnecting(t *testing.T) {
	h := newHarness(t, true)
	cred, credID := h.issue(t)
	ingester := uuid.New()
	rd := h.boundRunner(t, `okta`, `mine`, credID, nil)
	cli, srv := h.dial(t, cred, ingester, ``, nil)
	register(t, cli, `okta`)

	h.creds.fail(errors.New("the registry is down"))

	// refused while the store cannot answer, by call, by push and at the handshake
	var set dynamic.RunnerSet
	if err := call(cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set); err == nil {
		t.Fatal("a call was answered while the credential could not be checked")
	} else if len(set.Runners) != 0 {
		t.Fatalf("a call handed out %d runners while the credential could not be checked", len(set.Runners))
	}
	if err := call(cli, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{kindDef(`wiz`)}}, nil); err == nil {
		t.Fatal("a registration was accepted while the credential could not be checked")
	}
	if kinds := h.store.kindsOf(IngesterKey{UUID: ingester, Credential: credID}); !slices.Equal(kinds, []string{`okta`}) {
		t.Errorf("the registration became %v while the credential could not be checked", kinds)
	}
	if delivered, _ := h.api.Push(rd); delivered != 0 {
		t.Errorf("a push was delivered to %d sessions while the credential could not be checked", delivered)
	}
	if n := h.api.Sweep(); n != 0 {
		t.Errorf("a sweep closed %d sessions over a store that could not answer", n)
	}
	if s, err := h.try(cred, uuid.New(), ``, nil); err == nil {
		s.Close()
		t.Error("a new connection was accepted while the credential could not be checked")
	}

	// and through all of that the session that was already accepted is still open
	if isClosed(srv) || isClosed(cli) {
		t.Fatal("the session was closed because the store could not answer")
	}

	// when the store is back the same session carries on, nobody has to reconnect
	h.creds.fail(nil)
	mustCall(t, cli, dynamic.MethodListRunners, dynamic.RunnerQuery{Kinds: []string{`okta`}}, &set)
	if len(set.Runners) != 1 {
		t.Errorf("after the store came back the session was handed %d runners, want 1", len(set.Runners))
	}

	// a settled answer still ends it: this is the case the outage must not be mistaken for
	h.creds.revoke(credID)
	if n := h.api.Sweep(); n != 1 {
		t.Errorf("a sweep closed %d sessions on a revoked credential, want 1", n)
	}
	waitFor(t, `the session on the revoked credential to be closed`, func() bool { return isClosed(srv) })
}
