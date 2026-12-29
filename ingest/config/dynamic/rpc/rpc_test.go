/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package rpc

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

type echoArgs struct {
	Value string
}

// testHarness is a running server plus whatever the test needs to dial it.
type testHarness struct {
	srv      *httptest.Server
	sessions chan *Session // sessions the server accepted
}

func newHarness(t *testing.T, srvMux *Mux) *testHarness {
	t.Helper()
	return newHarnessWith(t, ServerConfig{Handlers: srvMux})
}

// newHarnessWith is newHarness for a test that has something to say about the server's
// configuration.  The identity defaults to testIdentity, and the throttle and the session
// callback are the harness's own whatever is passed.
func newHarnessWith(t *testing.T, cfg ServerConfig) *testHarness {
	t.Helper()
	h := &testHarness{sessions: make(chan *Session, 8)}
	if cfg.Identity == nil {
		cfg.Identity = testIdentity
	}
	// the throttle is exercised by its own tests, everything else here reconnects
	// from 127.0.0.1 far faster than a real client ever would
	cfg.AuthRateWindow = -1
	cfg.OnSession = func(sess *Session) {
		select {
		case h.sessions <- sess:
		default:
		}
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.srv = httptest.NewServer(s)
	t.Cleanup(h.srv.Close)
	return h
}

// accepted is the next session the server surfaced.
func (h *testHarness) accepted(t *testing.T) *Session {
	t.Helper()
	select {
	case s := <-h.sessions:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal(`the server never surfaced a session`)
	}
	return nil
}

// noneAccepted fails the test if the server surfaced a session.  It is only meaningful
// once the server has given its verdict, which every caller has in hand: the callback
// runs after the acceptance is sent, so it is given a moment to arrive.
func (h *testHarness) noneAccepted(t *testing.T) {
	t.Helper()
	select {
	case s := <-h.sessions:
		t.Errorf("the server accepted a session for credential %v, ID %v, class %q", s.Credential(), s.ID(), s.Class())
	case <-time.After(50 * time.Millisecond):
	}
}

func (h *testHarness) dial(t *testing.T, cfg ClientConfig) (*Session, error) {
	t.Helper()
	if cfg.Webserver == `` {
		cfg.Webserver = h.srv.URL
	}
	if cfg.Credential == nil {
		cfg.Credential = testCredential
	}
	cfg.PingInterval = -1 // no keepalive unless a test wants one
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	return Dial(ctx, cfg)
}

func echoMux(t *testing.T) *Mux {
	t.Helper()
	m := NewMux()
	if err := m.Register(`echo`, func(_ context.Context, params json.RawMessage) (any, error) {
		var a echoArgs
		if len(params) > 0 {
			if err := json.Unmarshal(params, &a); err != nil {
				return nil, err
			}
		}
		return echoArgs{Value: a.Value}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Register(`boom`, func(context.Context, json.RawMessage) (any, error) {
		return nil, errors.New("this method always fails")
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Register(`panic`, func(context.Context, json.RawMessage) (any, error) {
		panic(`a handler should not be able to take the session down`)
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestAuthRoundTrip is the happy path: dial, authenticate, call.  The test server is
// plain HTTP, so this is also the whole of it working over ws:// with no TLS under it,
// which is the case the handshake's own encryption exists for.
func TestAuthRoundTrip(t *testing.T) {
	h := newHarness(t, echoMux(t))
	if !strings.HasPrefix(h.srv.URL, `http://`) {
		t.Fatalf("the test server is at %s, this is meant to run without TLS", h.srv.URL)
	}
	id := uuid.New()
	sess, err := h.dial(t, ClientConfig{ID: id, Class: `edge`})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	var reply echoArgs
	if err = sess.Call(context.Background(), `echo`, echoArgs{Value: `hello`}, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Value != `hello` {
		t.Errorf("echo returned %q", reply.Value)
	}

	// what the client stated is covered by its signature, so the server ends up holding
	// exactly what was stated, and next to it the credential that was proven
	ss := h.accepted(t)
	if ss.ID() != id {
		t.Errorf("server session ID = %v, want %v", ss.ID(), id)
	}
	if ss.Class() != `edge` {
		t.Errorf("server session Class = %q, want edge", ss.Class())
	}
	if want := credentialID(t, testCredential); ss.Credential() != want {
		t.Errorf("server session Credential = %v, want %v", ss.Credential(), want)
	}
	// and in the other direction over the same session
	if err = ss.Ping(context.Background()); err != nil {
		t.Errorf("server to client ping: %v", err)
	}
}

// TestNothingPrivateOnTheWire is what TestTokenNeverTransmitted was for the shared token.
// There is no shared secret to leak any more, so the property is the one the new
// handshake promises instead: over a connection with no TLS, nothing the client holds and
// nothing that says which ingester it is can be read by whoever is watching.  Every byte
// either end writes during a handshake and a call is captured and searched.
//
// The server's certificate is sent in the clear, deliberately: the client has to check it
// before it says anything.  It doubles as the control here, a certificate that did cross
// the wire has to be found by the same search that says the client's did not.
func TestNothingPrivateOnTheWire(t *testing.T) {
	// values made of distinctive patterns so they cannot hide in the noise
	const (
		class  = `CANARY-CLASS-THAT-SAYS-WHAT-THIS-INGESTER-IS`
		canary = `CANARY-PAYLOAD-OF-AN-RPC-CALL-AND-ITS-ANSWER`
	)
	cred := newCredential(t)
	id := uuid.New()
	ts, rec := newRecordingServer(t, ServerConfig{Identity: testIdentity, Handlers: echoMux(t)})

	sess, err := Dial(context.Background(), ClientConfig{
		Webserver:    ts.URL,
		Credential:   cred,
		ID:           id,
		Class:        class,
		PingInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	var reply echoArgs
	if err = sess.Call(context.Background(), `echo`, echoArgs{Value: canary}, &reply); err != nil {
		t.Fatal(err)
	} else if reply.Value != canary {
		t.Fatalf("echo returned %q, the canary never made the round trip", reply.Value)
	}
	sess.Close()

	// decoded and unmasked, this is what each peer actually got to see, and with it
	// everything that can be decoded out of that without a key
	payloads := rec.Payloads()
	got := rec.Joined()
	if got == `` {
		t.Fatal(`captured no traffic, the test proves nothing`)
	}
	// the capture really does contain the handshake, otherwise the search below is
	// looking at nothing
	for _, field := range []string{`Nonce`, `Share`, `Certificate`, `Signature`, `Sealed`} {
		if !strings.Contains(got, field) {
			t.Fatalf("the capture does not look like a handshake, it has no %s: %q", field, got)
		}
	}
	views := wireViews(payloads...)
	if !inViews(views, testIdentity.Certificate.Raw) {
		t.Fatal(`the server's certificate was not found in the capture, the search cannot see a certificate that was sent`)
	}

	key, err := x509.MarshalPKCS8PrivateKey(cred.Key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := cred.PEM()
	if err != nil {
		t.Fatal(err)
	}
	seed := cred.Key.Bytes()
	for _, tc := range []struct {
		name  string
		probe []byte
	}{
		{`the client's private key`, key},
		{`the client's private key seed`, seed},
		{`the client's private key seed in hex`, []byte(hex.EncodeToString(seed))},
		{`the client's credential file`, file},
		{`the client's certificate`, cred.Certificate.Raw},
		{`the client's certificate fingerprint`, []byte(cred.Fingerprint())},
		{`the client's public key`, cred.Key.PublicKey().Bytes()},
		{`the credential ID`, []byte(credentialID(t, cred).String())},
		{`the UUID the client stated`, []byte(id.String())},
		{`the UUID the client stated, as bytes`, id[:]},
		{`the class the client stated`, []byte(class)},
		{`the class the client stated, lowercased`, []byte(strings.ToLower(class))},
		{`the payload of a call`, []byte(canary)},
	} {
		if len(tc.probe) == 0 {
			t.Fatalf("%s: nothing to search for", tc.name)
		}
		if inViews(views, tc.probe) {
			t.Errorf("%s was readable on the wire", tc.name)
		}
	}
	// the server's key has no more business on the wire than the client's
	if inViews(views, testIdentity.Key.Bytes()) {
		t.Error(`the server's private key seed was readable on the wire`)
	}

	// frames after the handshake are sealed, so not even the shape of a call shows
	for _, field := range []string{`"Method"`, `"Params"`, `"Result"`, `"Value"`} {
		if bytes.Contains([]byte(got), []byte(field)) {
			t.Errorf("%s was readable on the wire, session frames are not encrypted", field)
		}
	}
}

// TestForeignCredentialRejected is what TestWrongTokenRejected was: a client that does not
// belong is refused.  Belonging is now a matter of which authority issued what.
//
// Note what each case does and does not prove.  The real client checks the server first,
// so a client whose credential file names another authority hangs up before the server
// ever looks at anything, and a server that accepted everything would still pass those
// cases.  The cases where the client trusts this server and the server has to do the
// refusing say so, and the server's verification is covered properly, step by step, by
// TestServerRejectsBadClientIdentity, which drives it with a client that does not play
// along.
func TestForeignCredentialRejected(t *testing.T) {
	h := newHarness(t, nil)
	other := newForeign(t)
	for _, tc := range []struct {
		name string
		cred *identity.Credential
	}{
		// refused by the client: this server is not one of its authority's
		{`a credential from another authority`, other.credential},
		{`our credential with another authority's certificate to trust`, &identity.Credential{
			Key: testCredential.Key, Certificate: testCredential.Certificate, Roots: other.credential.Roots,
		}},
		// refused by the server: the client trusts it, and holds nothing it issued
		{`another authority's credential that trusts this server`, &identity.Credential{
			Key: other.credential.Key, Certificate: other.credential.Certificate, Roots: testCredential.Roots,
		}},
		{`a webserver certificate from another authority`, &identity.Credential{
			Key: other.identity.Key, Certificate: other.identity.Certificate, Roots: testCredential.Roots,
		}},
		{`this authority's webserver certificate used as a credential`, newServerIdentity(t)},
	} {
		// a credential that is missing or broken never reaches the wire, Dial refuses
		// it, that is covered by TestServerConfig
		sess, err := h.dial(t, ClientConfig{Credential: tc.cred, ID: uuid.New()})
		if err == nil {
			sess.Close()
			t.Errorf("%s: authenticated", tc.name)
		} else if !errors.Is(err, ErrAuthFailed) {
			t.Errorf("%s: got %v, want ErrAuthFailed", tc.name, err)
		}
	}
	h.noneAccepted(t)
	// the control: the harness does accept a client that belongs, with or without a
	// credential of its own issue
	for _, cred := range []*identity.Credential{testCredential, newCredential(t)} {
		sess, err := h.dial(t, ClientConfig{Credential: cred, ID: uuid.New()})
		if err != nil {
			t.Fatalf("a client holding a credential from the test authority was refused: %v", err)
		}
		sess.Close()
	}
}

// TestNoncesAreFresh checks that a captured handshake cannot be replayed, which rests
// entirely on the server never reusing a nonce.
func TestNoncesAreFresh(t *testing.T) {
	seen := map[string]bool{}
	for range 32 {
		n, err := newNonce()
		if err != nil {
			t.Fatal(err)
		}
		if !validNonce(n) {
			t.Fatalf("nonce is %d bytes, want %d", len(n), nonceLen)
		}
		k := fmt.Sprintf("%x", n)
		if seen[k] {
			t.Fatal(`a nonce repeated`)
		}
		seen[k] = true
	}
}

// TestRPCErrors covers what comes back when a method fails, is unknown, or panics.
func TestRPCErrors(t *testing.T) {
	h := newHarness(t, echoMux(t))
	sess, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	ctx := context.Background()

	// a method that ran and failed is a RemoteError, distinct from the transport dying
	if err = sess.Call(ctx, `boom`, nil, nil); err == nil {
		t.Error(`a failing method should return an error`)
	} else if re, ok := errors.AsType[RemoteError](err); !ok {
		t.Errorf("got %T %v, want a RemoteError", err, err)
	} else if !strings.Contains(re.Message, `always fails`) {
		t.Errorf("RemoteError did not carry the reason: %v", re)
	}

	if err = sess.Call(ctx, `nope`, nil, nil); err == nil {
		t.Error(`an unknown method should return an error`)
	} else if !strings.Contains(err.Error(), ErrUnknownMethod.Error()) {
		t.Errorf("got %v, want an unknown method error", err)
	}

	if err = sess.Call(ctx, ``, nil, nil); !errors.Is(err, ErrEmptyMethod) {
		t.Errorf("got %v, want ErrEmptyMethod", err)
	}

	// a panicking handler answers with an error rather than hanging the caller or
	// taking the connection down
	if err = sess.Call(ctx, `panic`, nil, nil); err == nil {
		t.Error(`a panicking handler should return an error`)
	}
	// and the session still works afterwards
	var reply echoArgs
	if err = sess.Call(ctx, `echo`, echoArgs{Value: `still here`}, &reply); err != nil {
		t.Fatalf("the session did not survive a panicking handler: %v", err)
	} else if reply.Value != `still here` {
		t.Errorf("echo returned %q", reply.Value)
	}
}

// TestBidirectional covers the server calling the client, which is how a config push
// reaches an ingester that is behind a firewall.
func TestBidirectional(t *testing.T) {
	clientMux := NewMux()
	var got string
	var mtx sync.Mutex
	if err := clientMux.Register(`applyConfig`, func(_ context.Context, params json.RawMessage) (any, error) {
		var a echoArgs
		if err := json.Unmarshal(params, &a); err != nil {
			return nil, err
		}
		mtx.Lock()
		got = a.Value
		mtx.Unlock()
		return echoArgs{Value: `applied`}, nil
	}); err != nil {
		t.Fatal(err)
	}

	h := newHarness(t, nil) // the server serves nothing, it only calls
	sess, err := h.dial(t, ClientConfig{ID: uuid.New(), Handlers: clientMux})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	srvSess := h.accepted(t)

	var reply echoArgs
	if err = srvSess.Call(context.Background(), `applyConfig`, echoArgs{Value: `new config`}, &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Value != `applied` {
		t.Errorf("client replied %q", reply.Value)
	}
	mtx.Lock()
	defer mtx.Unlock()
	if got != `new config` {
		t.Errorf("the client handler saw %q", got)
	}
}

// TestConcurrentCalls checks that responses are matched to their own callers.
func TestConcurrentCalls(t *testing.T) {
	h := newHarness(t, echoMux(t))
	sess, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	const n = 64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			want := fmt.Sprintf("call-%d", i)
			var reply echoArgs
			if err := sess.Call(context.Background(), `echo`, echoArgs{Value: want}, &reply); err != nil {
				errs <- err
			} else if reply.Value != want {
				errs <- fmt.Errorf("call %d got %q, want %q", i, reply.Value, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestSessionClose checks that a closed session fails its callers rather than hanging.
func TestSessionClose(t *testing.T) {
	h := newHarness(t, echoMux(t))
	sess, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	if err = sess.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = sess.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sess.Done():
	case <-time.After(5 * time.Second):
		t.Fatal(`Done was never closed`)
	}
	if sess.Err() == nil {
		t.Error(`a closed session should report why`)
	}
	if err = sess.Call(context.Background(), `echo`, echoArgs{}, nil); err == nil {
		t.Error(`a call on a closed session should fail`)
	}
	if err = sess.Close(); err != nil {
		t.Errorf("Close should be idempotent, got %v", err)
	}

	// a caller whose own context expires gives up without disturbing the session
	live, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	ctx, cf := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cf()
	if err = live.Call(ctx, `echo`, echoArgs{}, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want a deadline error", err)
	}
	if err = live.Ping(context.Background()); err != nil {
		t.Errorf("the session should still be usable: %v", err)
	}
}

// TestServerConfig covers the configuration guards.  Both ends refuse to start with a
// credential that could not work rather than finding out at the first connection.
func TestServerConfig(t *testing.T) {
	other := newForeign(t)
	spare := newCredential(t)
	for _, tc := range []struct {
		name string
		id   *identity.Credential
	}{
		{`no identity`, nil},
		{`an empty identity`, &identity.Credential{}},
		// a credential proves a client, a server that presented one would be refused
		// by every client it ever met
		{`a client credential`, testCredential},
		{`no private key`, &identity.Credential{Certificate: testIdentity.Certificate, Roots: testIdentity.Roots}},
		{`no certificate`, &identity.Credential{Key: testIdentity.Key, Roots: testIdentity.Roots}},
		{`no authority`, &identity.Credential{Key: testIdentity.Key, Certificate: testIdentity.Certificate}},
		{`a key that is not the certificate's`, &identity.Credential{Key: spare.Key, Certificate: testIdentity.Certificate, Roots: testIdentity.Roots}},
		// the Roots are what clients are checked against, an identity that does not
		// chain to them belongs to some other deployment
		{`a certificate its own authority did not issue`, &identity.Credential{Key: testIdentity.Key, Certificate: testIdentity.Certificate, Roots: other.identity.Roots}},
	} {
		if s, err := NewServer(ServerConfig{Identity: tc.id}); !errors.Is(err, ErrNoIdentity) {
			t.Errorf("a server with %s should be refused, got %v", tc.name, err)
		} else if s != nil {
			t.Errorf("a server with %s was refused and returned anyway", tc.name)
		}
	}
	if _, err := NewServer(ServerConfig{Identity: testIdentity}); err != nil {
		t.Error(err)
	}
	if _, err := NewServer(ServerConfig{Identity: other.identity}); err != nil {
		t.Errorf("another authority's webserver is a perfectly good server of its own: %v", err)
	}

	// port 1 answers nothing, a dial that got as far as trying it would fail some other way
	for _, tc := range []struct {
		name string
		cred *identity.Credential
	}{
		{`no credential`, nil},
		{`an empty credential`, &identity.Credential{}},
		{`no private key`, &identity.Credential{Certificate: testCredential.Certificate, Roots: testCredential.Roots}},
		{`no certificate`, &identity.Credential{Key: testCredential.Key, Roots: testCredential.Roots}},
		// with no authority certificate there would be nothing to check the server against
		{`no authority`, &identity.Credential{Key: testCredential.Key, Certificate: testCredential.Certificate}},
		{`a key that is not the certificate's`, &identity.Credential{Key: spare.Key, Certificate: testCredential.Certificate, Roots: testCredential.Roots}},
	} {
		if s, err := Dial(context.Background(), ClientConfig{Webserver: `http://127.0.0.1:1`, Credential: tc.cred}); !errors.Is(err, ErrNoCredential) {
			t.Errorf("a client with %s should be refused, got %v", tc.name, err)
		} else if s != nil {
			t.Errorf("a client with %s was refused and returned a session anyway", tc.name)
		}
	}
	// a class the server would refuse is refused here first, it is a configuration
	// mistake and not something to find out from a failed handshake
	if _, err := Dial(context.Background(), ClientConfig{
		Webserver: `http://127.0.0.1:1`, Credential: testCredential, Class: strings.Repeat(`x`, maxClassLen+1),
	}); err == nil || !strings.Contains(err.Error(), `class`) {
		t.Errorf("a client with an overlong class should be refused for it, got %v", err)
	}
}

// TestWSURL covers the endpoint translation, the client is handed the same normalized
// form Config.Verify produces.
func TestWSURL(t *testing.T) {
	for _, tc := range []struct {
		in   string
		path string
		want string
	}{
		{`http://10.0.0.1:8080`, ``, `ws://10.0.0.1:8080` + DefaultPath},
		{`https://gw.example.com`, ``, `wss://gw.example.com` + DefaultPath},
		{`10.0.0.1:8080`, ``, `ws://10.0.0.1:8080` + DefaultPath},
		{`http://10.0.0.1:8080`, `/custom`, `ws://10.0.0.1:8080/custom`},
		{`ws://10.0.0.1:8080`, ``, `ws://10.0.0.1:8080` + DefaultPath},
		{`wss://gw.example.com`, ``, `wss://gw.example.com` + DefaultPath},
	} {
		got, err := ClientConfig{Webserver: tc.in, Path: tc.path}.wsURL()
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
		} else if got != tc.want {
			t.Errorf("%q -> %q, want %q", tc.in, got, tc.want)
		}
	}
	for _, bad := range []string{``, `ftp://foo`, `http://`} {
		if got, err := (ClientConfig{Webserver: bad}).wsURL(); err == nil {
			t.Errorf("%q should not translate, got %q", bad, got)
		}
	}
}

// TestMux covers the method registry.
func TestMux(t *testing.T) {
	m := NewMux()
	h := func(context.Context, json.RawMessage) (any, error) { return nil, nil }
	if err := m.Register(`a`, h); err != nil {
		t.Fatal(err)
	}
	if err := m.Register(`a`, h); !errors.Is(err, ErrDuplicateMethod) {
		t.Errorf("got %v, want ErrDuplicateMethod", err)
	}
	if err := m.Register(``, h); !errors.Is(err, ErrEmptyMethod) {
		t.Errorf("got %v, want ErrEmptyMethod", err)
	}
	if err := m.Register(`b`, nil); err == nil {
		t.Error(`a nil handler should be refused`)
	}
	if names := m.Methods(); len(names) != 1 || names[0] != `a` {
		t.Errorf("Methods = %v", names)
	}
	// a nil Mux serves nothing rather than panicking, an end that only calls out is a
	// legitimate configuration
	var nilMux *Mux
	if _, ok := nilMux.lookup(`a`); ok {
		t.Error(`a nil mux should serve nothing`)
	}
	if names := nilMux.Methods(); len(names) != 0 {
		t.Errorf("a nil mux listed %v", names)
	}
}

// TestPingAlwaysAnswered checks that liveness works even against an end that registered
// no methods at all.
func TestPingAlwaysAnswered(t *testing.T) {
	h := newHarness(t, nil)
	sess, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	for i := range 3 {
		if err = sess.Ping(context.Background()); err != nil {
			t.Fatalf("ping %d: %v", i, err)
		}
	}
	// and in the other direction
	if err = h.accepted(t).Ping(context.Background()); err != nil {
		t.Errorf("server to client ping: %v", err)
	}
}

// TestIdleTimeoutAndKeepalive covers how a dead peer is noticed.  The websocket library
// here gives us no ping control frames, so liveness rests entirely on the built in ping
// method and the server's read deadline.
func TestIdleTimeoutAndKeepalive(t *testing.T) {
	srv, err := NewServer(ServerConfig{
		Identity:       testIdentity,
		IdleTimeout:    300 * time.Millisecond,
		AuthRateWindow: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// a client that keeps pinging well inside the idle timeout stays connected
	live, err := Dial(context.Background(), ClientConfig{
		Webserver:    ts.URL,
		Credential:   testCredential,
		ID:           uuid.New(),
		PingInterval: 40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if live.RemoteAddr() == `` {
		t.Error(`a session should know its peer address`)
	}
	if live.Context() == nil {
		t.Error(`a session should expose a context`)
	}
	time.Sleep(time.Second) // several idle timeouts worth
	select {
	case <-live.Done():
		t.Fatalf("a session with a keepalive was dropped: %v", live.Err())
	default:
	}
	if err = live.Ping(context.Background()); err != nil {
		t.Errorf("the session should still work: %v", err)
	}

	// a client that says nothing is dropped by the server
	quiet, err := Dial(context.Background(), ClientConfig{
		Webserver:    ts.URL,
		Credential:   testCredential,
		ID:           uuid.New(),
		PingInterval: -1, // no keepalive
	})
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	select {
	case <-quiet.Done():
	case <-time.After(5 * time.Second):
		t.Error(`an idle session was never dropped, a dead ingester would hold the socket forever`)
	}
}
