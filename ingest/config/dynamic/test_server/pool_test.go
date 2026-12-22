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
	"encoding/json"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// TestPoolPinnedRunnerReachesOnlyMembers pins a runner to a pool and checks both delivery
// paths against the membership the server was given.  Membership comes from
// WithPoolMembership alone: an ingester that names the pool in its poll body is not a
// member for saying so.
func TestPoolPinnedRunnerReachesOnlyMembers(t *testing.T) {
	member, outsider := uuid.New(), uuid.New()
	pools := map[uuid.UUID][]string{member: {`east`}}
	store := NewStore()
	api := server.NewAPI(store, nil, server.WithPoolMembership(func(id uuid.UUID) ([]string, error) {
		return pools[id], nil
	}))
	mux, err := api.Mux()
	if err != nil {
		t.Fatal(err)
	}
	auth := newRigAuth(t)
	rsrv, err := rpc.NewServer(rpc.ServerConfig{Identity: auth.identity, Handlers: mux, AuthRateWindow: -1, OnSession: api.OnSession})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(rsrv)
	t.Cleanup(ts.Close)

	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	pushed := map[uuid.UUID]*atomic.Int32{member: {}, outsider: {}}
	dial := func(id uuid.UUID) *rpc.Session {
		t.Helper()
		m := rpc.NewMux()
		if err := m.Register(dynamic.MethodApplyConfig, func(context.Context, json.RawMessage) (any, error) {
			pushed[id].Add(1)
			return map[string]any{`ok`: true}, nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := m.Register(dynamic.MethodRefresh, func(context.Context, json.RawMessage) (any, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
		s, err := rpc.Dial(ctx, rpc.ClientConfig{Webserver: ts.URL, Path: client.INGESTERS_CONTROL_URL, Credential: auth.cred, ID: id, Class: `edge`, Handlers: m, PingInterval: -1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		if err = s.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{{Kind: testerKind}}}, nil); err != nil {
			t.Fatal(err)
		}
		return s
	}
	sessions := map[uuid.UUID]*rpc.Session{member: dial(member), outsider: dial(outsider)}
	waitFor(t, `both sessions to be tracked`, func() bool { return len(api.Connected()) == 2 })

	rd := testerRunner(t, uuid.New(), `pooled`, `1s`)
	rd.Assigned = &dynamic.Assignment{Pool: `east`}
	// both ingesters hold the credential the runner is bound to, so the pool is the only
	// thing that tells them apart
	rd.CredentialID = auth.credID
	if err = store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}

	// the poll: both claim the pool in the body, only the server's answer counts
	for id, want := range map[uuid.UUID]int{member: 1, outsider: 0} {
		var set dynamic.RunnerSet
		q := dynamic.RunnerQuery{Kinds: []string{testerKind}, Pools: []string{`east`}}
		if err = sessions[id].Call(ctx, dynamic.MethodListRunners, q, &set); err != nil {
			t.Fatal(err)
		}
		if len(set.Runners) != want {
			t.Errorf("ingester %v was handed %d pool-pinned runners, want %d", id, len(set.Runners), want)
		} else if want == 1 && set.Runners[0].Assigned.Pool != `east` {
			t.Errorf("the runner arrived assigned to pool %q, want east", set.Runners[0].Assigned.Pool)
		}
	}

	// the push: the same rule
	if delivered, errs := api.Push(rd); delivered != 1 || len(errs) != 0 {
		t.Fatalf("Push delivered to %d ingesters with errors %v, want 1 and none", delivered, errs)
	}
	if n := pushed[member].Load(); n != 1 {
		t.Errorf("the pool member was pushed the runner %d times, want 1", n)
	}
	if n := pushed[outsider].Load(); n != 0 {
		t.Errorf("an ingester outside the pool was pushed the runner %d times", n)
	}
}
