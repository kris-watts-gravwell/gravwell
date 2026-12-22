/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package rpc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"golang.org/x/net/websocket"
)

// TestStalledPeerReleasesCallersAndEnds covers a peer that stops reading.  Its socket
// buffers fill, one write blocks in the codec, and everything else queues behind it: a
// caller has to be able to give up with its context, and the session has to end once a
// write has been stuck for the write timeout rather than holding everyone forever.
func TestStalledPeerReleasesCallersAndEnds(t *testing.T) {
	h := newHarness(t, nil)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	cliMux := NewMux()
	cliMux.Register(`block`, func(ctx context.Context, _ json.RawMessage) (any, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil
	})
	// one handler slot: the first call occupies it and the second parks the client's
	// read loop, which is a peer that has stopped reading
	cli, err := h.dial(t, ClientConfig{ID: uuid.New(), Handlers: cliMux, MaxInflight: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-h.sessions
	srv.writeTimeout = 500 * time.Millisecond

	big := strings.Repeat(`x`, 1<<20)
	for range 16 {
		go srv.Call(context.Background(), `block`, big, nil)
	}
	time.Sleep(200 * time.Millisecond) // let the buffers fill and a write block

	ctx, cf := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cf()
	start := time.Now()
	if err := srv.Call(ctx, `block`, nil, nil); err == nil {
		t.Fatal("a call to a peer that is not reading succeeded")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("a caller with a 300ms context was held for %v", d)
	}
	select {
	case <-srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the session is still open long after a write stalled past the write timeout")
	}
}

// TestDialGivesUpOnASilentEndpoint is an endpoint that accepts the connection and never
// answers the upgrade.  The dial has to give up with its context.
func TestDialGivesUpOnASilentEndpoint(t *testing.T) {
	ln, err := net.Listen(`tcp`, `127.0.0.1:0`)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // hold it open, say nothing
		}
	}()
	ctx, cf := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cf()
	start := time.Now()
	_, err = Dial(ctx, ClientConfig{Webserver: `http://` + ln.Addr().String(), Credential: testCredential, ID: uuid.New(), PingInterval: -1})
	if err == nil {
		t.Fatal("dialed a silent endpoint")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the dial ignored its 500ms context and took %v", d)
	}
}

// TestServerRefusesAnOversizedHello covers the hello, which the server reads before the
// peer has proven anything.  It is under two kilobytes, so the server reads no more than
// the handshake limit of one rather than buffering a configuration sized message.
//
// The hello says nothing about the client any more, so the only fields with any room in
// them are the key shares.  A share that is simply too long would be refused for being a
// bad share whether or not there was a limit, so the case that shows the limit is the
// last one: a hello that is valid in every respect and only padded, which a server with
// no limit would answer with a signed challenge.
func TestServerRefusesAnOversizedHello(t *testing.T) {
	h := newHarness(t, nil)
	cnonce, _ := newNonce()
	_, share, err := newClientShare()
	if err != nil {
		t.Fatal(err)
	}
	// base64 decoding skips newlines, so a share padded with them decodes to the same
	// share.  The message is hand written because the encoder would not produce it.
	padded := func(pad int) string {
		return fmt.Sprintf(`{"Version":%d,"Nonce":%q,"Share":{"X25519":%q,"MLKEM":"%s%s"}}`,
			ProtocolVersion, base64.StdEncoding.EncodeToString(cnonce),
			base64.StdEncoding.EncodeToString(share.X25519),
			strings.Repeat(`\n`, pad), base64.StdEncoding.EncodeToString(share.MLKEM))
	}
	marshal := func(hello clientHello) string {
		b, err := json.Marshal(hello)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// the control: the padded form is a hello the server answers when it fits, so the
	// refusals below are about size and nothing else
	conn := rawDial(t, h.srv)
	if err = websocket.Message.Send(conn, padded(16)); err != nil {
		t.Fatal(err)
	}
	var sc serverChallenge
	if err = websocket.JSON.Receive(conn, &sc); err != nil || len(sc.Signature) == 0 {
		t.Fatalf("a padded hello inside the limit was not answered, the cases below prove nothing: %v", err)
	}
	conn.Close()

	big := make([]byte, handshakeMaxPayload)
	for _, tc := range []struct {
		name  string
		hello string
	}{
		{`an oversized X25519 share`, marshal(clientHello{Version: ProtocolVersion, Nonce: cnonce, Share: keyShare{X25519: big, MLKEM: share.MLKEM}})},
		{`an oversized ML-KEM share`, marshal(clientHello{Version: ProtocolVersion, Nonce: cnonce, Share: keyShare{X25519: share.X25519, MLKEM: big}})},
		{`a valid hello padded past the limit`, padded(handshakeMaxPayload)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.hello) <= handshakeMaxPayload {
				t.Fatalf("the hello is %d bytes, which is not oversized", len(tc.hello))
			}
			conn := rawDial(t, h.srv)
			defer conn.Close()
			if err := websocket.Message.Send(conn, tc.hello); err != nil {
				return // the server may already have hung up
			}
			expectNoChallenge(t, conn)
		})
	}
}

// TestServerRefusesAnUpgradeItCannotTakeOver covers an HTTP/2 request, or one through
// middleware that wraps the response writer, either of which cannot hand the connection
// over.  It gets an error status rather than a panic inside the websocket library.
func TestServerRefusesAnUpgradeItCannotTakeOver(t *testing.T) {
	s, err := NewServer(ServerConfig{Identity: testIdentity, AuthRateWindow: -1})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, DefaultPath, nil)
	r.Header.Set(`Upgrade`, `websocket`)
	r.Header.Set(`Connection`, `Upgrade`)
	w := httptest.NewRecorder() // implements no http.Hijacker, as an HTTP/2 writer does not
	s.ServeHTTP(w, r)
	if w.Code != http.StatusHTTPVersionNotSupported {
		t.Errorf("got status %d, want %d", w.Code, http.StatusHTTPVersionNotSupported)
	}
}
