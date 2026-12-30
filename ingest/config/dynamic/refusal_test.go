/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package dynamic

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
)

// refusingServer is a webserver's control route that can be told to refuse calls the way
// server.API does while it cannot reach its credential records: the call is answered with
// an error and the session is left open.  It never closes a session itself, so every
// handshake after the first is the ingester's doing.
type refusingServer struct {
	// refuseRegister and refusePoll make the matching call fail while they are set
	refuseRegister, refusePoll atomic.Bool
	// runners is what an answered poll hands out
	runners atomic.Pointer[[]RunnerDefinition]

	// last is the newest session, so a test can end one from the webserver's side
	last atomic.Pointer[rpc.Session]

	handshakes                        atomic.Int32
	registered, registerRefused       atomic.Int32
	polled, pollRefused, statusReport atomic.Int32
}

var errRegistryDown = errors.New("credential is not current: the registry is down")

func newRefusingServer(t *testing.T) (rs *refusingServer, endpoint string, credential []byte) {
	t.Helper()
	rs = &refusingServer{}
	auth := newAuthority(t)
	ident, err := auth.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	mux := rpc.NewMux()
	for method, h := range map[string]rpc.Handler{
		MethodRegisterKinds: func(context.Context, json.RawMessage) (any, error) {
			if rs.refuseRegister.Load() {
				rs.registerRefused.Add(1)
				return nil, errRegistryDown
			}
			rs.registered.Add(1)
			return map[string]any{`ok`: true}, nil
		},
		MethodListRunners: func(context.Context, json.RawMessage) (any, error) {
			if rs.refusePoll.Load() {
				rs.pollRefused.Add(1)
				return nil, errRegistryDown
			}
			rs.polled.Add(1)
			var set RunnerSet
			if r := rs.runners.Load(); r != nil {
				set.Runners = *r
			}
			return set, nil
		},
		MethodReportStatus: func(context.Context, json.RawMessage) (any, error) {
			rs.statusReport.Add(1)
			return map[string]any{`ok`: true}, nil
		},
	} {
		if err = mux.Register(method, h); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := rpc.NewServer(rpc.ServerConfig{
		Identity:       ident,
		Handlers:       mux,
		AuthRateWindow: -1,
		VerifyPeer:     func(rpc.Peer) error { rs.handshakes.Add(1); return nil },
		OnSession:      func(s *rpc.Session) { rs.last.Store(s) },
	})
	if err != nil {
		t.Fatal(err)
	}
	hm := http.NewServeMux()
	hm.Handle(client.INGESTERS_CONTROL_URL, srv)
	ts := httptest.NewServer(hm)
	t.Cleanup(ts.Close)
	_, credential = issueCredential(t, auth)
	return rs, ts.URL, credential
}

// startPollingManager runs a manager that can run the mock kind and polls every few
// milliseconds, holding whatever configurations preload names as ones a webserver sent.
func startPollingManager(t *testing.T, endpoint string, credential []byte, preload ...RunnerDefinition) (dcm *DynamicConfigManager, dir string) {
	t.Helper()
	t.Setenv(envIngestControlCredential, ``)
	dir = t.TempDir()
	m, err := NewDynamicConfigManager(t.Context(), Config{
		Webserver:       []string{endpoint},
		Credential_File: writeCredentialFile(t, credential),
		Storage:         dir,
	}, uuid.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	dcm = m.(*DynamicConfigManager)
	dcm.pollInterval = 10 * time.Millisecond
	if err = dcm.RegisterKind(`mock`, false, mockRunner{}); err != nil {
		t.Fatal(err)
	}
	if len(preload) > 0 {
		if err = dcm.Sync(preload); err != nil {
			t.Fatal(err)
		}
	}
	if err = dcm.Start(); err != nil {
		t.Fatal(err)
	}
	return dcm, dir
}

// TestRefusedPollKeepsTheSession covers a webserver that cannot check credentials for a
// while.  It refuses every poll and keeps the session open, so that nobody has to
// reconnect when it can check again, and reconnecting would not work anyway: the handshake
// asks the same records.  The ingester has to stay on the session it has, keep running what
// it was given, and carry on when its polls are answered again.
func TestRefusedPollKeepsTheSession(t *testing.T) {
	rs, endpoint, credential := newRefusingServer(t)
	def := syncDef(t, `prod`, uuid.New(), `tag`)
	rs.runners.Store(&[]RunnerDefinition{def})

	dcm, dir := startPollingManager(t, endpoint, credential)
	waitFor(t, `the configuration to be delivered`, func() bool { return len(confNames(t, dir)) == 1 })
	// registering the kind before the session was up left a nudge to redeclare it; let
	// that be dealt with, so that any registration counted after this is the outage's doing
	waitFor(t, `the startup nudge to be taken`, func() bool { return len(dcm.nudge) == 0 })
	settled := rs.statusReport.Load()
	waitFor(t, `the session to settle into polling`, func() bool { return rs.statusReport.Load() >= settled+2 })
	registrations := rs.registered.Load()

	rs.refusePoll.Store(true)
	waitFor(t, `several polls to be refused`, func() bool { return rs.pollRefused.Load() >= 5 })
	if n := rs.handshakes.Load(); n != 1 {
		t.Fatalf("the ingester connected %d times while its polls were refused, it must keep the session it had", n)
	}
	if got := confNames(t, dir); len(got) != 1 {
		t.Fatalf("a refused poll changed what the ingester runs: %v", got)
	}

	answered := rs.polled.Load()
	reported := rs.statusReport.Load()
	rs.refusePoll.Store(false)
	waitFor(t, `a poll to be answered once the webserver can check again`, func() bool { return rs.polled.Load() > answered })
	waitFor(t, `a status report after the outage`, func() bool { return rs.statusReport.Load() > reported })
	if n := rs.handshakes.Load(); n != 1 {
		t.Fatalf("the ingester connected %d times, the session from before the outage should have carried on", n)
	}
	if n := rs.registered.Load(); n != registrations {
		t.Errorf("the ingester registered %d more times over the outage, nothing about what it can run changed", n-registrations)
	}
	if got := confNames(t, dir); len(got) != 1 {
		t.Fatalf("after the outage the ingester holds %v, want the one configuration", got)
	}
}

// TestRefusedRegistrationKeepsTheSession covers the same outage met at the start of a
// session, where the first call, the registration, is the one refused.  The session stays
// up and the registration is tried again.  Until it is accepted the ingester must not poll:
// a webserver that holds no kinds for an ingester answers a poll with no runners, and
// applying that answer would remove every configuration the webserver had sent before.
func TestRefusedRegistrationKeepsTheSession(t *testing.T) {
	rs, endpoint, credential := newRefusingServer(t)
	rs.refuseRegister.Store(true)
	// what a webserver with no kinds on record for this ingester says: nothing
	rs.runners.Store(&[]RunnerDefinition{})

	// the ingester comes up holding a configuration a webserver sent it earlier
	def := syncDef(t, `prod`, uuid.New(), `tag`)
	_, dir := startPollingManager(t, endpoint, credential, def)
	if got := confNames(t, dir); len(got) != 1 {
		t.Fatalf("the ingester starts with %v, want one configuration", got)
	}

	waitFor(t, `several registrations to be refused`, func() bool { return rs.registerRefused.Load() >= 5 })
	if n := rs.handshakes.Load(); n != 1 {
		t.Fatalf("the ingester connected %d times while its registration was refused, it must keep the session it had", n)
	}
	if n := rs.polled.Load() + rs.pollRefused.Load(); n != 0 {
		t.Fatalf("the ingester polled %d times before its registration was accepted", n)
	}
	if got := confNames(t, dir); len(got) != 1 {
		t.Fatalf("a refused registration changed what the ingester runs: %v", got)
	}

	// the webserver can check again, and still has the runner for this ingester
	rs.runners.Store(&[]RunnerDefinition{def})
	rs.refuseRegister.Store(false)
	waitFor(t, `the registration to be accepted`, func() bool { return rs.registered.Load() >= 1 })
	waitFor(t, `a poll after the registration`, func() bool { return rs.polled.Load() >= 1 })
	if n := rs.handshakes.Load(); n != 1 {
		t.Fatalf("the ingester connected %d times, the session from before should have carried on", n)
	}
	if got := confNames(t, dir); len(got) != 1 {
		t.Fatalf("after the outage the ingester holds %v, want the one configuration", got)
	}
}

// TestClosedSessionStillReconnects checks that only a refusal is ridden out.  A webserver
// that closes the session, which is how it ends one whose credential was withdrawn, still
// sends the ingester round its reconnect loop, and neither a closed session nor a timeout
// is taken for a refusal.
func TestClosedSessionStillReconnects(t *testing.T) {
	rs, endpoint, credential := newRefusingServer(t)
	dcm, _ := startPollingManager(t, endpoint, credential)
	waitFor(t, `the first poll`, func() bool { return rs.polled.Load() >= 1 })
	waitFor(t, `the webserver to hold the session`, func() bool { return rs.last.Load() != nil })

	rs.last.Load().Close()
	waitFor(t, `the ingester to connect again after the webserver closed its session`, func() bool { return rs.handshakes.Load() >= 2 })

	if !refused(rpc.RemoteError{Method: MethodListRunners, Message: `no`}) {
		t.Error("an answer that says no is not counted as a refusal")
	}
	sess, err := dcm.dial(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	sess.Close()
	if err = sess.Call(t.Context(), MethodListRunners, RunnerQuery{}, nil); err == nil {
		t.Fatal("a call on a closed session succeeded")
	} else if refused(err) {
		t.Errorf("a closed session was taken for a refusal, the loop would never reconnect: %v", err)
	}
	if refused(context.DeadlineExceeded) {
		t.Error("a timeout was taken for a refusal")
	}
}
