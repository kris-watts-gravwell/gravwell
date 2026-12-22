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
	"crypto/cipher"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"uuid"
)

// These tests put an endpoint that holds no key between the client and the real server: a
// proxy that terminates TLS, or anything at all on a plain ws:// connection.  The real
// server answers any hello with a valid challenge, so the endpoint can always get the
// client past its check of the server by relaying, and can go on to relay the client's
// response and the server's verdict.  What has to hold is that it gets nothing for it: it
// cannot give the verdict itself, cannot say anything in the session, and cannot read
// anything in it.

// newRelay starts an endpoint that sits between a client and the real server.  All it has
// is a connection to each side and whatever crosses them.  The returned channel is closed
// when it has finished with a connection.
func newRelay(t *testing.T, upstream *httptest.Server, run func(victim, up *websocket.Conn)) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	done := make(chan struct{}, 8)
	ts := httptest.NewServer(websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: websocket.Handler(func(victim *websocket.Conn) {
			defer func() { done <- struct{}{} }()
			defer victim.Close()
			victim.SetDeadline(time.Now().Add(10 * time.Second))
			uri := `ws` + strings.TrimPrefix(upstream.URL, `http`) + DefaultPath
			up, err := websocket.Dial(uri, ``, upstream.URL)
			if err != nil {
				t.Errorf("the relay could not reach the real server: %v", err)
				return
			}
			defer up.Close()
			up.SetDeadline(time.Now().Add(10 * time.Second))
			run(victim, up)
		}),
	})
	t.Cleanup(ts.Close)
	return ts, done
}

// relayFinished waits for the relay to be done with a connection.
func relayFinished(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal(`the relay never finished`)
	}
}

// relayHandshake forwards the first n messages of the handshake, which alternate starting
// with the client's hello, and returns them as they crossed.
func relayHandshake(victim, up *websocket.Conn, n int) (msgs []json.RawMessage, ok bool) {
	for i := range n {
		from, to := victim, up
		if i%2 == 1 {
			from, to = up, victim
		}
		var m json.RawMessage
		if websocket.JSON.Receive(from, &m) != nil || websocket.JSON.Send(to, m) != nil {
			return msgs, false
		}
		msgs = append(msgs, m)
	}
	return msgs, true
}

// untilHungUp reads and discards until the other end goes away.
func untilHungUp(conn *websocket.Conn) {
	var frame []byte
	for websocket.Message.Receive(conn, &frame) == nil {
	}
}

// publicKeys are the best keys an endpoint in the path can come up with.  The transcript
// hash to the challenge is made of nothing but what crossed in the clear, so it has that
// exactly right.  What it does not have is either shared secret.
func publicKeys(hello, challenge json.RawMessage) (hk handshakeKeys, sum []byte, err error) {
	var h clientHello
	var sc serverChallenge
	if err = json.Unmarshal(hello, &h); err != nil {
		return
	} else if err = json.Unmarshal(challenge, &sc); err != nil {
		return
	}
	tr := newTranscript()
	tr.addHello(h)
	tr.addChallenge(sc)
	sum = tr.sum()
	hk, err = deriveKeys(make([]byte, 32), make([]byte, 32), sum)
	return
}

// TestClientRefusesAnUnprovenVerdict is the endpoint that borrows the real server's
// challenge, takes the client's response, and then gives the verdict itself.  It is the
// last thing standing between a relay and a client that takes configuration from it.
func TestClientRefusesAnUnprovenVerdict(t *testing.T) {
	real := newHarness(t, nil)
	// a server that turns the client away, for the relay that would rather it had not
	refusing := newHarnessWith(t, ServerConfig{VerifyPeer: func(Peer) error {
		return errors.New("this credential has been revoked")
	}})

	for _, tc := range []struct {
		name     string
		upstream *testHarness
		// verdict is what the relay tells the client, having relayed the hello, the
		// challenge and, when it wants the server's verdict to work from, the response
		verdict func(t *testing.T, msgs []json.RawMessage, up *websocket.Conn) authResult
	}{
		{`a bare acceptance`, real, func(*testing.T, []json.RawMessage, *websocket.Conn) authResult {
			return authResult{OK: true}
		}},
		{`an acceptance confirmed with the best keys a relay can derive`, real, func(t *testing.T, msgs []json.RawMessage, _ *websocket.Conn) authResult {
			hk, sum, err := publicKeys(msgs[0], msgs[1])
			if err != nil {
				t.Error(err)
			}
			return authResult{OK: true, Sealed: sealWith(t, hk.hsServer, sum, sum)}
		}},
		{`an acceptance confirmed with the client's own sealed response`, real, func(t *testing.T, msgs []json.RawMessage, _ *websocket.Conn) authResult {
			var cr clientResponse
			if err := json.Unmarshal(msgs[2], &cr); err != nil || len(cr.Sealed) == 0 {
				t.Errorf("the relay did not get the client's response: %v", err)
			}
			return authResult{OK: true, Sealed: cr.Sealed}
		}},
		{`the real server's refusal turned into an acceptance`, refusing, func(t *testing.T, msgs []json.RawMessage, up *websocket.Conn) authResult {
			var res authResult
			if err := websocket.JSON.Receive(up, &res); err != nil || res.OK {
				t.Errorf("the real server was meant to refuse this client: %v %+v", err, res)
			}
			res.OK, res.Error = true, ``
			return res
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			impostor, done := newRelay(t, tc.upstream.srv, func(victim, up *websocket.Conn) {
				msgs, ok := relayHandshake(victim, up, 3)
				if !ok {
					t.Error(`the relay did not get the client's response, this case did not test the verdict`)
					return
				}
				if websocket.JSON.Send(victim, tc.verdict(t, msgs, up)) != nil {
					return
				}
				// and carry on as if the session were open, in the clear and under the
				// keys it made up
				body, _ := json.Marshal(message{Type: msgRequest, ID: 1, Method: `applyConfig`})
				websocket.Message.Send(victim, body)
				if hk, _, err := publicKeys(msgs[0], msgs[1]); err == nil {
					websocket.Message.Send(victim, sealFrame(hk.server, 1, body))
				}
				untilHungUp(victim)
			})

			called := make(chan struct{}, 4)
			mux := NewMux()
			mux.Register(`applyConfig`, func(context.Context, json.RawMessage) (any, error) {
				called <- struct{}{}
				return nil, nil
			})
			ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
			defer cf()
			sess, err := Dial(ctx, ClientConfig{
				Webserver: impostor.URL, Credential: testCredential, ID: uuid.New(), Class: `prod`,
				Handlers: mux, PingInterval: -1,
			})
			if err == nil {
				sess.Close()
				t.Fatal("the client accepted a verdict the server never proved")
			} else if !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("expected an authentication failure, got %v", err)
			}
			relayFinished(t, done)
			select {
			case <-called:
				t.Fatal("the impostor's call ran on the client")
			default:
			}
		})
	}
}

// TestClientRefusesAReplayedVerdict is the relay with a little patience.  It lets one
// handshake through untouched and keeps the server's acceptance, which is a genuine one
// made for this very client and credential, and offers it on the client's next
// connection.  The confirmation is sealed under that connection's keys over that
// connection's transcript, so it is good exactly once.
func TestClientRefusesAReplayedVerdict(t *testing.T) {
	real := newHarness(t, nil)
	var mtx sync.Mutex
	var captured json.RawMessage
	impostor, done := newRelay(t, real.srv, func(victim, up *websocket.Conn) {
		mtx.Lock()
		verdict := captured
		mtx.Unlock()
		if verdict == nil {
			// the first connection is relayed whole and its verdict kept
			if msgs, ok := relayHandshake(victim, up, 4); ok {
				mtx.Lock()
				captured = msgs[3]
				mtx.Unlock()
				pump(victim, up, nil)
			}
			return
		}
		if _, ok := relayHandshake(victim, up, 3); ok {
			websocket.JSON.Send(victim, verdict)
			untilHungUp(victim)
		}
	})

	id := uuid.New()
	dial := func() (*Session, error) {
		ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
		defer cf()
		return Dial(ctx, ClientConfig{
			Webserver: impostor.URL, Credential: testCredential, ID: id, Class: `prod`, PingInterval: -1,
		})
	}
	first, err := dial()
	if err != nil {
		t.Fatalf("a handshake relayed untouched is expected to complete: %v", err)
	}
	if err = first.Ping(context.Background()); err != nil {
		t.Fatalf("a session relayed untouched is expected to work: %v", err)
	}
	first.Close()
	relayFinished(t, done)
	mtx.Lock()
	verdict := captured
	mtx.Unlock()
	var kept authResult
	if err = json.Unmarshal(verdict, &kept); err != nil || !kept.OK || len(kept.Sealed) == 0 {
		t.Fatalf("the relay did not capture an acceptance, the replay below proves nothing: %v %s", err, verdict)
	}

	// the same client, the same credential, the same ID and class, a new connection
	second, err := dial()
	if err == nil {
		second.Close()
		t.Fatal("the client accepted a verdict that was given on another connection")
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected an authentication failure, got %v", err)
	}
}

// pump forwards frames in both directions until either side goes away, handing each to
// see first.  It is what a relay does once the handshake is through.
func pump(victim, up *websocket.Conn, see func(fromClient bool, frame []byte)) {
	var wg sync.WaitGroup
	for _, hop := range []struct {
		from, to   *websocket.Conn
		fromClient bool
	}{{victim, up, true}, {up, victim, false}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// either side going away ends both directions
			defer hop.from.Close()
			defer hop.to.Close()
			for {
				var frame []byte
				if websocket.Message.Receive(hop.from, &frame) != nil {
					return
				}
				if see != nil {
					see(hop.fromClient, frame)
				}
				if websocket.Message.Send(hop.to, frame) != nil {
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestRelayedSessionRefusesInjectedFrames relays the whole handshake, which is as far as
// an endpoint in the path can get, and then has it speak in both directions.  Each end
// has to drop the session rather than run what it was handed.
func TestRelayedSessionRefusesInjectedFrames(t *testing.T) {
	toServer, _ := json.Marshal(message{Type: msgRequest, ID: 1, Method: `listRunners`})
	toClient, _ := json.Marshal(message{Type: msgRequest, ID: 1, Method: `applyConfig`})

	for _, tc := range []struct {
		name string
		// frame is what the relay sends for a request body, given the keys it worked
		// out from what it saw
		frame func(key cipher.AEAD, body []byte) []byte
	}{
		// the session as it would be with no frame protection at all
		{`a request in the clear`, func(_ cipher.AEAD, body []byte) []byte { return body }},
		{`a request in the clear behind a sequence number`, func(_ cipher.AEAD, body []byte) []byte {
			return append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, body...)
		}},
		// the right transcript and the right labels, without the secrets
		{`a request sealed with the best key a relay can derive`, func(key cipher.AEAD, body []byte) []byte {
			return sealFrame(key, 1, body)
		}},
		{`a sequence number and nothing else`, func(cipher.AEAD, []byte) []byte {
			return []byte{0, 0, 0, 0, 0, 0, 0, 1}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvMux := NewMux()
			srvCalled := make(chan struct{}, 4)
			srvMux.Register(`listRunners`, func(context.Context, json.RawMessage) (any, error) {
				srvCalled <- struct{}{}
				return nil, nil
			})
			real := newHarness(t, srvMux)
			cliCalled := make(chan struct{}, 4)
			cliMux := NewMux()
			cliMux.Register(`applyConfig`, func(context.Context, json.RawMessage) (any, error) {
				cliCalled <- struct{}{}
				return nil, nil
			})

			impostor, done := newRelay(t, real.srv, func(victim, up *websocket.Conn) {
				msgs, ok := relayHandshake(victim, up, 4)
				if !ok {
					return
				}
				hk, _, err := publicKeys(msgs[0], msgs[1])
				if err != nil {
					t.Error(err)
					return
				}
				// to each end, under the key of the direction it reads
				websocket.Message.Send(up, tc.frame(hk.client, toServer))
				websocket.Message.Send(victim, tc.frame(hk.server, toClient))
				// stay until both ends have hung up, so that what ends each session
				// is the frame and not the relay going away
				go untilHungUp(up)
				untilHungUp(victim)
			})

			ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
			defer cf()
			sess, err := Dial(ctx, ClientConfig{
				Webserver: impostor.URL, Credential: testCredential, ID: uuid.New(), Class: `prod`,
				Handlers: cliMux, PingInterval: -1,
			})
			if err != nil {
				t.Fatalf("a relayed handshake is expected to complete, the frames are what fail: %v", err)
			}
			defer sess.Close()
			srvSess := real.accepted(t)

			for name, s := range map[string]*Session{`client`: sess, `server`: srvSess} {
				select {
				case <-s.Done():
					if !errors.Is(s.Err(), ErrBadFrame) {
						t.Errorf("%s session ended with %v, expected %v", name, s.Err(), ErrBadFrame)
					}
				case <-time.After(5 * time.Second):
					t.Errorf("%s session kept running after an injected frame", name)
				}
				// the read loop has stopped and every handler it started has returned,
				// so a handler that was going to run has
				s.Wait()
			}
			relayFinished(t, done)
			select {
			case <-cliCalled:
				t.Error("the injected applyConfig ran on the client")
			case <-srvCalled:
				t.Error("the injected listRunners ran on the server")
			default:
			}
		})
	}
}

// TestRelayedSessionRefusesReplayedFrames is the relay that makes nothing up.  It has one
// genuine frame, the client's first, sealed by the client with the real key, and it sends
// it where it was not meant to go: to the server a second time, and back to the client
// that wrote it.  Both arrive at exactly the sequence number the receiver expects next or
// has just used, so what refuses them is the sequence in one case and the direction's key
// in the other.
func TestRelayedSessionRefusesReplayedFrames(t *testing.T) {
	var ran atomic.Int32
	srvMux := NewMux()
	srvMux.Register(`deleteOne`, func(context.Context, json.RawMessage) (any, error) {
		ran.Add(1)
		return nil, nil
	})
	real := newHarness(t, srvMux)
	var reflected atomic.Int32
	cliMux := NewMux()
	cliMux.Register(`deleteOne`, func(context.Context, json.RawMessage) (any, error) {
		reflected.Add(1)
		return nil, nil
	})

	impostor, done := newRelay(t, real.srv, func(victim, up *websocket.Conn) {
		if _, ok := relayHandshake(victim, up, 4); !ok {
			return
		}
		var frame []byte
		if websocket.Message.Receive(victim, &frame) != nil {
			t.Error(`the relay never saw the client's call`)
			return
		}
		// once as intended, once more, and once back where it came from.  The client
		// has not been sent anything yet, so its own frame carries the very sequence
		// number it is waiting for.
		websocket.Message.Send(up, frame)
		websocket.Message.Send(up, frame)
		websocket.Message.Send(victim, frame)
		go untilHungUp(up)
		untilHungUp(victim)
	})

	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	sess, err := Dial(ctx, ClientConfig{
		Webserver: impostor.URL, Credential: testCredential, ID: uuid.New(), Class: `prod`,
		Handlers: cliMux, PingInterval: -1,
	})
	if err != nil {
		t.Fatalf("a relayed handshake is expected to complete, the frames are what fail: %v", err)
	}
	defer sess.Close()
	srvSess := real.accepted(t)

	// the call itself fails, its answer is never relayed, what matters is what it set off
	if err = sess.Call(ctx, `deleteOne`, nil, nil); err == nil {
		t.Error(`a call whose answer was never relayed returned`)
	}
	for name, s := range map[string]*Session{`client`: sess, `server`: srvSess} {
		select {
		case <-s.Done():
			if !errors.Is(s.Err(), ErrBadFrame) {
				t.Errorf("%s session ended with %v, expected %v", name, s.Err(), ErrBadFrame)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s session kept running after a replayed frame", name)
		}
		s.Wait()
	}
	relayFinished(t, done)
	// the control and the point in one: the frame was genuine, so it ran, and it ran once
	if n := ran.Load(); n != 1 {
		t.Errorf("the client called once and the server ran it %d times", n)
	}
	if n := reflected.Load(); n != 0 {
		t.Errorf("the client ran its own call %d times when it was sent back to it", n)
	}
}

// TestRelayCannotReadTheSession relays everything faithfully and keeps a copy.  The
// session works, which is the control, and the copy is searched for what went through it:
// who the client is, and what was said.
func TestRelayCannotReadTheSession(t *testing.T) {
	const (
		class  = `CANARY-CLASS-A-RELAY-SHOULD-NOT-LEARN`
		canary = `CANARY-PAYLOAD-A-RELAY-SHOULD-NOT-READ`
	)
	real := newHarness(t, echoMux(t))
	var mtx sync.Mutex
	var handshake []json.RawMessage
	var fromClient, fromServer [][]byte
	impostor, done := newRelay(t, real.srv, func(victim, up *websocket.Conn) {
		msgs, ok := relayHandshake(victim, up, 4)
		mtx.Lock()
		handshake = msgs
		mtx.Unlock()
		if !ok {
			return
		}
		pump(victim, up, func(client bool, frame []byte) {
			mtx.Lock()
			defer mtx.Unlock()
			if client {
				fromClient = append(fromClient, bytes.Clone(frame))
			} else {
				fromServer = append(fromServer, bytes.Clone(frame))
			}
		})
	})

	cred := newCredential(t)
	id := uuid.New()
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	sess, err := Dial(ctx, ClientConfig{
		Webserver: impostor.URL, Credential: cred, ID: id, Class: class, PingInterval: -1,
	})
	if err != nil {
		t.Fatalf("a handshake relayed untouched is expected to complete: %v", err)
	}
	var reply echoArgs
	if err = sess.Call(ctx, `echo`, echoArgs{Value: canary}, &reply); err != nil || reply.Value != canary {
		t.Fatalf("a session relayed untouched is expected to work: %q %v", reply.Value, err)
	}
	// the server is told what the relay must not find out, so it was all in there
	if ss := real.accepted(t); ss.Class() != class || ss.ID() != id || ss.Fingerprint() != cred.Fingerprint() {
		t.Fatalf("the server holds class %q ID %v, not what the client stated", ss.Class(), ss.ID())
	}
	sess.Close()
	relayFinished(t, done)

	mtx.Lock()
	defer mtx.Unlock()
	if len(handshake) != 4 || len(fromClient) == 0 || len(fromServer) == 0 {
		t.Fatalf("the relay saw %d handshake messages and %d and %d frames, it was not in the path of the call",
			len(handshake), len(fromClient), len(fromServer))
	}
	var seen []string
	for _, m := range handshake {
		seen = append(seen, string(m))
	}
	for _, f := range append(append([][]byte{}, fromClient...), fromServer...) {
		seen = append(seen, string(f))
	}
	views := wireViews(seen...)
	// the control on the search: the server's certificate did cross in the clear
	if !inViews(views, testIdentity.Certificate.Raw) {
		t.Fatal(`the server's certificate was not found in what the relay saw, the search cannot see what is there`)
	}
	for name, probe := range map[string][]byte{
		`the payload of the call`:                []byte(canary),
		`the class the client stated`:            []byte(class),
		`the UUID the client stated`:             []byte(id.String()),
		`the UUID the client stated, as bytes`:   id[:],
		`the client's certificate`:               cred.Certificate.Raw,
		`the client's certificate fingerprint`:   []byte(cred.Fingerprint()),
		`the ID of the client's credential`:      []byte(credentialID(t, cred).String()),
		`the name of the method that was called`: []byte(`"Method"`),
	} {
		if inViews(views, probe) {
			t.Errorf("%s was readable by the relay", name)
		}
	}

	// and it cannot open what it kept with the best keys it can derive, in either
	// direction's place
	hk, _, err := publicKeys(handshake[0], handshake[1])
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]cipher.AEAD{
		`client session`: hk.client, `server session`: hk.server,
		`client handshake`: hk.hsClient, `server handshake`: hk.hsServer,
	} {
		for _, frame := range [][]byte{fromClient[0], fromServer[0]} {
			if body, err := openFrame(key, 1, frame); err == nil {
				t.Errorf("the relay opened a frame with its %s key: %q", name, body)
			}
		}
	}
}

// TestFrameAuthentication covers the frame checks one at a time, against a frame that
// does open.  The keys are the real derivation over made up secrets: two ends of one
// connection, and a second connection that differs only in its transcript.
func TestFrameAuthentication(t *testing.T) {
	x, m := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	hk, err := deriveKeys(x, m, []byte(`the transcript of one connection`))
	if err != nil {
		t.Fatal(err)
	}
	otherConn, err := deriveKeys(x, m, []byte(`the transcript of another connection`))
	if err != nil {
		t.Fatal(err)
	}
	cli, srv, other := hk.session(true), hk.session(false), otherConn.session(true)
	body := []byte(`{"Type":1,"ID":1,"Method":"ping"}`)

	// the control, in both directions and at more than one point in the sequence
	for _, seq := range []uint64{1, 2, 1 << 40} {
		if got, err := openFrame(srv.recv, seq, sealFrame(cli.send, seq, body)); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("a good client frame %d did not open: %q %v", seq, got, err)
		}
		if got, err := openFrame(cli.recv, seq, sealFrame(srv.send, seq, body)); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("a good server frame %d did not open: %q %v", seq, got, err)
		}
	}
	if got, err := openFrame(srv.recv, 1, sealFrame(cli.send, 1, nil)); err != nil || len(got) != 0 {
		t.Fatalf("a good frame with an empty body did not open: %q %v", got, err)
	}
	// and the body is not in it
	if bytes.Contains(sealFrame(cli.send, 1, body), []byte(`ping`)) {
		t.Error(`a sealed frame carries its body in the clear`)
	}

	good := func() []byte { return sealFrame(cli.send, 1, body) }
	flip := func(i int) []byte {
		f := good()
		if i < 0 {
			i += len(f)
		}
		f[i] ^= 1
		return f
	}
	// the sequence number rewritten to the one the receiver wants.  The number in front
	// is only a claim, the one the frame was sealed under is what has to match.
	renumbered := good()
	renumbered[frameSeqLen-1] = 2
	for name, tc := range map[string]struct {
		key   cipher.AEAD
		seq   uint64
		frame []byte
	}{
		`replayed`:                  {srv.recv, 2, good()},
		`skipped ahead`:             {srv.recv, 1, sealFrame(cli.send, 2, body)},
		`replayed and renumbered`:   {srv.recv, 2, renumbered},
		`other direction`:           {srv.recv, 1, sealFrame(srv.send, 1, body)},
		`reflected to its sender`:   {cli.recv, 1, good()},
		`other connection`:          {srv.recv, 1, sealFrame(other.send, 1, body)},
		`handshake key`:             {srv.recv, 1, sealFrame(hk.hsClient, 1, body)},
		`tampered body`:             {srv.recv, 1, flip(frameSeqLen)},
		`tampered tag`:              {srv.recv, 1, flip(-1)},
		`tampered sequence number`:  {srv.recv, 1, flip(0)},
		`truncated by a byte`:       {srv.recv, 1, good()[:len(good())-1]},
		`extended by a byte`:        {srv.recv, 1, append(good(), 0)},
		`body cut out`:              {srv.recv, 1, append(good()[:frameSeqLen], good()[len(good())-cli.send.Overhead():]...)},
		`shorter than a tag`:        {srv.recv, 1, good()[:frameSeqLen+cli.send.Overhead()-1]},
		`shorter than the sequence`: {srv.recv, 1, good()[:frameSeqLen-1]},
		`not sealed`:                {srv.recv, 1, append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, body...)},
		`empty`:                     {srv.recv, 1, nil},
	} {
		if got, err := openFrame(tc.key, tc.seq, tc.frame); !errors.Is(err, ErrBadFrame) {
			t.Errorf("%s: expected %v, got %q %v", name, ErrBadFrame, got, err)
		}
	}
}

// TestFrameNonceNeverRepeats covers the one thing about a sealed frame that no receiver
// can check.  AES-GCM under one key is only as good as its nonces being distinct: seal two
// frames with the same one and whoever is watching learns the difference between the two
// bodies, and enough to forge.  A key here is one direction of one connection, so the
// sequence number is what has to make every nonce different, all 64 bits of it.
func TestFrameNonceNeverRepeats(t *testing.T) {
	seen := map[string]uint64{}
	for _, seq := range []uint64{0, 1, 2, 255, 256, 1 << 16, 1 << 31, 1 << 32, 1<<32 + 1, 1 << 48, 1<<63 + 1, 1<<64 - 1} {
		n := frameNonce(seq)
		if len(n) != 12 {
			t.Fatalf("the nonce for frame %d is %d bytes, AES-GCM takes 12", seq, len(n))
		}
		if prev, ok := seen[string(n)]; ok {
			t.Errorf("frames %d and %d share a nonce", prev, seq)
		}
		seen[string(n)] = seq
	}

	// and that the nonce is what the frame is actually sealed with: the same body sealed
	// at two points in the sequence must not come out as the same ciphertext, which is
	// what a repeated nonce looks like from the wire
	hk, err := deriveKeys(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), []byte(`the transcript`))
	if err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte(`the same thing said twice `), 4)
	one, two := sealFrame(hk.client, 1, body), sealFrame(hk.client, 2, body)
	ct := func(frame []byte) []byte { return frame[frameSeqLen : frameSeqLen+len(body)] }
	if bytes.Equal(ct(one), ct(two)) {
		t.Error(`two frames with the same body carry the same ciphertext, the nonce was reused`)
	}
	if !bytes.Equal(sealFrame(hk.client, 1, body), one) {
		t.Error(`sealing is not deterministic for a sequence number, the comparison above proves nothing`)
	}
}
