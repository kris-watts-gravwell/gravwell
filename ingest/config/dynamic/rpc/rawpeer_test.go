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
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

// These tests drive one end of the handshake by hand.  Running the real client against
// the real server only ever proves that the two agree with each other: a client whose
// credential names another authority refuses the server's certificate and hangs up before
// the server gets to check anything, so a server that accepted everything would still
// look correct.  Each side has to be tested against a peer that does not play along.

// rawDial opens a websocket to a test server without doing any authentication.
func rawDial(t *testing.T, ts *httptest.Server) *websocket.Conn {
	t.Helper()
	uri := `ws` + strings.TrimPrefix(ts.URL, `http`) + DefaultPath
	conn, err := websocket.Dial(uri, ``, ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// rawClient is the client half of the handshake done by hand, a step at a time, so that a
// test can get any one step wrong on purpose.  It checks nothing the server sends, a
// test that cares does that itself.
type rawClient struct {
	conn  *websocket.Conn
	hello clientHello
	share clientShare
	sc    serverChallenge
	sum   []byte        // the transcript hash to the challenge
	hk    handshakeKeys // the keys an honest client derives from it
}

// newRawHello is a hello an honest client would send and the private half of its share.
func newRawHello(t *testing.T) (hello clientHello, share clientShare) {
	t.Helper()
	var err error
	hello.Version = ProtocolVersion
	if hello.Nonce, err = newNonce(); err != nil {
		t.Fatal(err)
	}
	if share, hello.Share, err = newClientShare(); err != nil {
		t.Fatal(err)
	}
	return
}

// rawHello sends a hello, reads the challenge and derives what an honest client would.
func rawHello(t *testing.T, ts *httptest.Server, hello clientHello, share clientShare) *rawClient {
	t.Helper()
	rc := &rawClient{conn: rawDial(t, ts), hello: hello, share: share}
	if err := websocket.JSON.Send(rc.conn, hello); err != nil {
		t.Fatal(err)
	}
	if err := websocket.JSON.Receive(rc.conn, &rc.sc); err != nil {
		t.Fatalf("no challenge to an honest hello: %v", err)
	}
	tr := newTranscript()
	tr.addHello(hello)
	tr.addChallenge(rc.sc)
	rc.sum = tr.sum()
	xs, ms, err := share.secrets(rc.sc.Share)
	if err != nil {
		t.Fatalf("the server's key share is unusable: %v", err)
	}
	if rc.hk, err = deriveKeys(xs, ms, rc.sum); err != nil {
		t.Fatal(err)
	}
	return rc
}

// openRaw is rawHello with a fresh honest hello.
func openRaw(t *testing.T, ts *httptest.Server) *rawClient {
	t.Helper()
	hello, share := newRawHello(t)
	return rawHello(t, ts, hello, share)
}

// sign is the signature the holder of key puts on ci in this handshake.
func (rc *rawClient) sign(t *testing.T, key *mldsa.PrivateKey, ci clientIdentity) []byte {
	t.Helper()
	return signWith(t, key, signed(clientSigLabel, identitySum(rc.sum, rc.sc.Signature, ci)))
}

// signWith signs a message exactly as both ends of the handshake do.  It is called from
// the fake server's handler as well as from tests, so a failure is reported, not fatal.
func signWith(t *testing.T, key *mldsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	sig, err := key.Sign(nil, msg, nil)
	if err != nil {
		t.Error(err)
	}
	return sig
}

// identity is what an honest holder of cred sends: its certificate, what it states, and
// its signature over this handshake.
func (rc *rawClient) identity(t *testing.T, cred *identity.Credential, id uuid.UUID, class string) clientIdentity {
	t.Helper()
	ci := clientIdentity{Certificate: cred.Certificate.Raw, ID: id, Class: class}
	ci.Signature = rc.sign(t, cred.Key, ci)
	return ci
}

// seal seals an identity the way the real client does.
func (rc *rawClient) seal(t *testing.T, ci clientIdentity) clientResponse {
	t.Helper()
	return clientResponse{Sealed: sealWith(t, rc.hk.hsClient, ci, rc.sum)}
}

// sealWith seals a handshake message under a key and a transcript hash of the test's
// choosing, which need not be the right ones.
func sealWith(t *testing.T, key cipher.AEAD, v any, aad []byte) []byte {
	t.Helper()
	sealed, err := sealHandshake(key, v, aad)
	if err != nil {
		t.Error(err)
	}
	return sealed
}

// verdict sends a response and returns what the server made of it.  An error means the
// server hung up without answering.
func (rc *rawClient) verdict(t *testing.T, cr clientResponse) (res authResult, err error) {
	t.Helper()
	if err = websocket.JSON.Send(rc.conn, cr); err != nil {
		t.Fatalf("failed to send the response: %v", err)
	}
	err = websocket.JSON.Receive(rc.conn, &res)
	return
}

// accepted reports whether a verdict is one the real client would take: an acceptance
// carrying the confirmation that only the end that derived the keys can produce.
func (rc *rawClient) accepted(ci clientIdentity, res authResult) bool {
	idSum := identitySum(rc.sum, rc.sc.Signature, ci)
	var confirm []byte
	return res.OK && openHandshake(rc.hk.hsServer, res.Sealed, idSum, &confirm) == nil && bytes.Equal(confirm, idSum)
}

// expectRefused fails the test unless the server turned the peer away, and did it without
// saying which step was wrong: every refusal is the same few bytes.
func expectRefused(t *testing.T, res authResult, err error) {
	t.Helper()
	if err != nil {
		return // hung up on without a word
	}
	if res.OK {
		t.Error(`the server accepted it`)
		return
	}
	if len(res.Sealed) > 0 {
		t.Error(`a refusal carried a confirmation`)
	}
	if res.Error != ErrAuthFailed.Error() {
		t.Errorf("the refusal says %q, a peer that is turned away is told only %q", res.Error, ErrAuthFailed)
	}
}

// expectNoChallenge reads whatever the server says to a hello it should not accept and
// fails the test if that is a challenge, or anything else a peer could carry on with.
// Hanging up and sending a refusal are both fine.
func expectNoChallenge(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	var raw json.RawMessage
	if err := websocket.JSON.Receive(conn, &raw); err != nil {
		return // hung up on
	}
	var sc serverChallenge
	if json.Unmarshal(raw, &sc) == nil && (len(sc.Signature) > 0 || len(sc.Certificate) > 0 ||
		len(sc.Nonce) > 0 || len(sc.Share.X25519) > 0 || len(sc.Share.MLKEM) > 0) {
		t.Errorf("the server issued a challenge: %s", raw)
	}
	var res authResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Errorf("the server answered with something that is not a refusal: %s", raw)
	} else if res.OK || len(res.Sealed) > 0 {
		t.Errorf("the server answered with an acceptance: %s", raw)
	}
}

// TestServerAcceptsAnHonestRawClient is the control for everything below it.  The raw
// client is only worth anything as a tool for getting one step wrong if, with every step
// right, the server takes it for a real client: otherwise every refusal in this file
// could be the server refusing the tool.  It is also where the server's half is checked
// from the outside: its challenge is signed by its certificate's key over this exchange,
// and its acceptance and its session keys are the ones the transcript says they must be.
func TestServerAcceptsAnHonestRawClient(t *testing.T) {
	h := newHarness(t, nil)
	rc := openRaw(t, h.srv)

	if !bytes.Equal(rc.sc.Certificate, testIdentity.Certificate.Raw) {
		t.Error(`the server did not present its own certificate`)
	}
	if err := verifySignature(testIdentity.Certificate, signed(serverSigLabel, rc.sum), rc.sc.Signature); err != nil {
		t.Errorf("the server's signature does not cover this exchange: %v", err)
	}

	id := uuid.New()
	ci := rc.identity(t, testCredential, id, `edge`)
	res, err := rc.verdict(t, rc.seal(t, ci))
	if err != nil {
		t.Fatalf("an honest client by hand was hung up on, every refusal in this file is suspect: %v", err)
	} else if !res.OK {
		t.Fatalf("an honest client by hand was refused, every refusal in this file is suspect: %+v", res)
	}
	if !rc.accepted(ci, res) {
		t.Error(`the acceptance does not carry the confirmation the client insists on`)
	}

	ss := h.accepted(t)
	if ss.ID() != id || ss.Class() != `edge` {
		t.Errorf("the server holds ID %v class %q, the client stated %v and edge", ss.ID(), ss.Class(), id)
	}
	if ss.Credential() != credentialID(t, testCredential) || ss.Fingerprint() != testCredential.Fingerprint() {
		t.Errorf("the server holds credential %v fingerprint %s, not the one that was proven", ss.Credential(), ss.Fingerprint())
	}

	// and the keys the transcript gives are the ones the session runs on
	keys := rc.hk.session(true)
	body, _ := json.Marshal(message{Type: msgRequest, ID: 7, Method: MethodPing})
	if err = websocket.Message.Send(rc.conn, sealFrame(keys.send, 1, body)); err != nil {
		t.Fatal(err)
	}
	var frame []byte
	if err = websocket.Message.Receive(rc.conn, &frame); err != nil {
		t.Fatalf("no answer to a ping sealed with the session key: %v", err)
	}
	var m message
	if body, err = openFrame(keys.recv, 1, frame); err != nil {
		t.Fatalf("the server's frame does not open with the session key: %v", err)
	} else if err = json.Unmarshal(body, &m); err != nil || m.Type != msgResponse || m.ID != 7 || m.Error != `` {
		t.Errorf("the ping was answered with %s (%v)", body, err)
	}
}

// TestServerRejectsBadClientIdentity drives the server with a client that does not check
// anything and presents whatever it likes.  This is the test that actually exercises the
// server's verification, one check at a time: every case is a complete, well formed
// handshake that is wrong in exactly one respect.
func TestServerRejectsBadClientIdentity(t *testing.T) {
	h := newHarness(t, nil)
	other := newForeign(t)
	spare := newCredential(t)
	id := uuid.New()

	for _, tc := range []struct {
		name     string
		response func(t *testing.T, rc *rawClient) clientResponse
	}{
		// who issued the certificate
		{`a credential from another authority`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, other.credential, id, `edge`))
		}},
		{`a webserver certificate from another authority`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, other.identity, id, `edge`))
		}},
		// what the certificate is for.  A webserver's certificate is from the right
		// authority, so only its purpose keeps it from being a credential.  These come
		// with the key that goes with them: it is a webserver's identity turned around
		{`this webserver's own certificate presented as a credential`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, testIdentity, id, `edge`))
		}},
		{`another webserver certificate of this authority`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, newServerIdentity(t), id, `edge`))
		}},
		{`the authority's own certificate`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testAuthority.Certificate().Raw, ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, testCredential.Key, ci)
			return rc.seal(t, ci)
		}},
		{`a certificate that does not parse`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: []byte(`not a certificate`), ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, testCredential.Key, ci)
			return rc.seal(t, ci)
		}},
		{`no certificate`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, testCredential.Key, ci)
			return rc.seal(t, ci)
		}},
		// whether the peer holds the certificate's key.  A certificate is public to
		// anyone who has ever been shown it, the signature is the proof
		{`a valid certificate with a signature made by a different key`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, spare.Key, ci)
			return rc.seal(t, ci)
		}},
		{`a valid certificate with a signature made by another authority's credential`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, other.credential.Key, ci)
			return rc.seal(t, ci)
		}},
		{`a valid certificate with a signature made by the webserver's key`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, testIdentity.Key, ci)
			return rc.seal(t, ci)
		}},
		{`a valid certificate with no signature`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`})
		}},
		{`a valid certificate with a garbage signature`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, clientIdentity{
				Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`,
				Signature: make([]byte, mldsa.MLDSA65SignatureSize),
			})
		}},
		{`the server's own signature handed back`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, clientIdentity{
				Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`, Signature: rc.sc.Signature,
			})
		}},
		// what the signature covers.  The key is the right one in all of these
		{`the ID changed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.ID = uuid.New()
			return rc.seal(t, ci)
		}},
		{`the ID removed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.ID = uuid.Nil()
			return rc.seal(t, ci)
		}},
		{`the class changed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.Class = `core`
			return rc.seal(t, ci)
		}},
		{`a class added after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, ``)
			ci.Class = `edge`
			return rc.seal(t, ci)
		}},
		{`the class removed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.Class = ``
			return rc.seal(t, ci)
		}},
		{`the certificate swapped for another valid one after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.Certificate = spare.Certificate.Raw
			return rc.seal(t, ci)
		}},
		{`signed under the server's label`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = signWith(t, testCredential.Key, signed(serverSigLabel, identitySum(rc.sum, rc.sc.Signature, ci)))
			return rc.seal(t, ci)
		}},
		{`signed over the exchange alone, not over what the client states`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = signWith(t, testCredential.Key, signed(clientSigLabel, rc.sum))
			return rc.seal(t, ci)
		}},
		{`signed over what the client states with no label`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = signWith(t, testCredential.Key, identitySum(rc.sum, rc.sc.Signature, ci))
			return rc.seal(t, ci)
		}},
		{`signed over a server signature that is not this connection's`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			elsewhere := signWith(t, testIdentity.Key, signed(serverSigLabel, []byte(`some other exchange`)))
			ci.Signature = signWith(t, testCredential.Key, signed(clientSigLabel, identitySum(rc.sum, elsewhere, ci)))
			return rc.seal(t, ci)
		}},
		{`signed over an exchange that is not this connection's`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			elsewhere := newTranscript()
			elsewhere.addHello(rc.hello)
			ci.Signature = signWith(t, testCredential.Key, signed(clientSigLabel, identitySum(elsewhere.sum(), rc.sc.Signature, ci)))
			return rc.seal(t, ci)
		}},
		// how the response is sealed.  What is inside is an honest identity every time
		{`a response sealed with the server's handshake key`, func(t *testing.T, rc *rawClient) clientResponse {
			return clientResponse{Sealed: sealWith(t, rc.hk.hsServer, rc.identity(t, testCredential, id, `edge`), rc.sum)}
		}},
		{`a response sealed with the session key`, func(t *testing.T, rc *rawClient) clientResponse {
			return clientResponse{Sealed: sealWith(t, rc.hk.client, rc.identity(t, testCredential, id, `edge`), rc.sum)}
		}},
		{`a response sealed with a key from secrets the server does not share`, func(t *testing.T, rc *rawClient) clientResponse {
			// everything about the exchange that is public, and none of what is not
			hk, err := deriveKeys(make([]byte, 32), make([]byte, 32), rc.sum)
			if err != nil {
				t.Fatal(err)
			}
			return clientResponse{Sealed: sealWith(t, hk.hsClient, rc.identity(t, testCredential, id, `edge`), rc.sum)}
		}},
		{`a response sealed against a different exchange`, func(t *testing.T, rc *rawClient) clientResponse {
			elsewhere := newTranscript()
			elsewhere.addHello(rc.hello)
			return clientResponse{Sealed: sealWith(t, rc.hk.hsClient, rc.identity(t, testCredential, id, `edge`), elsewhere.sum())}
		}},
		{`a sealed response with one bit flipped`, func(t *testing.T, rc *rawClient) clientResponse {
			cr := rc.seal(t, rc.identity(t, testCredential, id, `edge`))
			cr.Sealed[len(cr.Sealed)/2] ^= 1
			return cr
		}},
		{`an honest identity sent without sealing it`, func(t *testing.T, rc *rawClient) clientResponse {
			body, err := json.Marshal(rc.identity(t, testCredential, id, `edge`))
			if err != nil {
				t.Fatal(err)
			}
			return clientResponse{Sealed: body}
		}},
		{`garbage instead of a sealed response`, func(*testing.T, *rawClient) clientResponse {
			return clientResponse{Sealed: bytes.Repeat([]byte{0xa5}, 4096)}
		}},
		{`an empty response`, func(*testing.T, *rawClient) clientResponse {
			return clientResponse{}
		}},
		{`something sealed that is not an identity`, func(t *testing.T, rc *rawClient) clientResponse {
			return clientResponse{Sealed: sealWith(t, rc.hk.hsClient, `let me in`, rc.sum)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := openRaw(t, h.srv)
			defer rc.conn.Close()
			res, err := rc.verdict(t, tc.response(t, rc))
			expectRefused(t, res, err)
		})
	}
	h.noneAccepted(t)
}

// TestServerBoundsTheStatedClass covers the class, which is the one free form thing a
// client states and which the server keeps for as long as the session lives.  Each case
// is honestly signed by a credential the server accepts, so the length is all that
// decides it.
func TestServerBoundsTheStatedClass(t *testing.T) {
	h := newHarness(t, nil)
	for _, tc := range []struct {
		name string
		n    int
		ok   bool
	}{
		{`no class`, 0, true},
		{`a class at the limit`, maxClassLen, true},
		{`a class one byte over the limit`, maxClassLen + 1, false},
		{`a class far over the limit`, 8 * maxClassLen, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := openRaw(t, h.srv)
			defer rc.conn.Close()
			ci := rc.identity(t, testCredential, uuid.New(), strings.Repeat(`x`, tc.n))
			res, err := rc.verdict(t, rc.seal(t, ci))
			if !tc.ok {
				expectRefused(t, res, err)
				h.noneAccepted(t)
			} else if err != nil || !rc.accepted(ci, res) {
				t.Errorf("refused: %v %+v", err, res)
			} else if got := h.accepted(t).Class(); len(got) != tc.n {
				t.Errorf("the server holds a class of %d bytes, the client stated %d", len(got), tc.n)
			}
		})
	}
}

// TestServerRejectsMalformedHello covers the guards ahead of the challenge.  A hello the
// server cannot complete an exchange with gets no challenge: a challenge is a signature
// and a key exchange, and nothing a peer could do with one made against a bad hello is to
// the server's advantage.
func TestServerRejectsMalformedHello(t *testing.T) {
	h := newHarness(t, nil)
	good, _ := newRawHello(t)
	nonce, share := good.Nonce, good.Share
	// the right length for an ML-KEM-768 encapsulation key, and not one: every
	// coefficient is out of range
	badKEM := bytes.Repeat([]byte{0xff}, len(share.MLKEM))

	for _, tc := range []struct {
		name  string
		hello any
	}{
		{`wrong version`, clientHello{Version: ProtocolVersion + 1, Nonce: nonce, Share: share}},
		{`zero version`, clientHello{Nonce: nonce, Share: share}},
		{`negative version`, clientHello{Version: -ProtocolVersion, Nonce: nonce, Share: share}},
		{`no nonce`, clientHello{Version: ProtocolVersion, Share: share}},
		{`short nonce`, clientHello{Version: ProtocolVersion, Nonce: nonce[:8], Share: share}},
		{`nonce one byte short`, clientHello{Version: ProtocolVersion, Nonce: nonce[:nonceLen-1], Share: share}},
		{`long nonce`, clientHello{Version: ProtocolVersion, Nonce: append(bytes.Clone(nonce), nonce...), Share: share}},
		{`no key share`, clientHello{Version: ProtocolVersion, Nonce: nonce}},
		{`no X25519 share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{MLKEM: share.MLKEM}}},
		{`no ML-KEM share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.X25519}}},
		{`short X25519 share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.X25519[:31], MLKEM: share.MLKEM}}},
		{`long X25519 share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: append(bytes.Clone(share.X25519), 0), MLKEM: share.MLKEM}}},
		// the all zero point is the right size and has no usable exchange: the shared
		// secret it gives is the same whatever the server's key is
		{`low order X25519 share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: make([]byte, 32), MLKEM: share.MLKEM}}},
		{`short ML-KEM share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.X25519, MLKEM: share.MLKEM[:len(share.MLKEM)-1]}}},
		{`long ML-KEM share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.X25519, MLKEM: append(bytes.Clone(share.MLKEM), 0)}}},
		{`malformed ML-KEM share`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.X25519, MLKEM: badKEM}}},
		{`the two shares in each other's place`, clientHello{Version: ProtocolVersion, Nonce: nonce, Share: keyShare{X25519: share.MLKEM, MLKEM: share.X25519}}},
		{`a hello that is not an object`, `hello`},
		{`an empty object`, struct{}{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := rawDial(t, h.srv)
			defer conn.Close()
			if err := websocket.JSON.Send(conn, tc.hello); err != nil {
				t.Fatal(err)
			}
			// the server must refuse rather than issue a challenge it would then accept
			// an answer to
			expectNoChallenge(t, conn)
		})
	}

	// the control: the hello every case above is one change away from is answered
	conn := rawDial(t, h.srv)
	if err := websocket.JSON.Send(conn, good); err != nil {
		t.Fatal(err)
	}
	var sc serverChallenge
	if err := websocket.JSON.Receive(conn, &sc); err != nil || len(sc.Signature) == 0 {
		t.Errorf("the well formed hello the cases were built from was not answered: %v", err)
	}
}

// TestServerRejectsReplayedResponse captures a response from a real handshake and replays
// it on a fresh connection, opened with the very same hello.  This is what the server's
// per connection nonce and key share are for.
//
// It is replayed two ways.  Verbatim is what something watching the wire could do, and
// fails because the new connection has new keys.  The second is stronger than anything a
// watcher could do: the signed identity from inside the old response, sealed correctly
// for the new connection.  That gets past the seal and has to be stopped by the signature,
// which covers the exchange it was made in.
func TestServerRejectsReplayedResponse(t *testing.T) {
	h := newHarness(t, nil)
	id := uuid.New()

	// a complete, legitimate handshake, holding on to everything that crossed the wire
	hello, share := newRawHello(t)
	first := rawHello(t, h.srv, hello, share)
	ci := first.identity(t, testCredential, id, `edge`)
	captured := first.seal(t, ci)
	if res, err := first.verdict(t, captured); err != nil || !first.accepted(ci, res) {
		t.Fatalf("the legitimate handshake did not succeed, the replay below proves nothing: %v %+v", err, res)
	}
	first.conn.Close()
	<-h.accepted(t).Done()

	for _, tc := range []struct {
		name     string
		response func(t *testing.T, rc *rawClient) clientResponse
	}{
		{`the sealed response verbatim`, func(*testing.T, *rawClient) clientResponse { return captured }},
		{`the signed identity sealed again for this connection`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, ci)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// the same hello, byte for byte: same nonce, same key shares
			replay := rawHello(t, h.srv, hello, share)
			defer replay.conn.Close()
			if bytes.Equal(replay.sc.Nonce, first.sc.Nonce) {
				t.Fatal(`the server reused its nonce, every captured response is replayable`)
			}
			if bytes.Equal(replay.sc.Share.X25519, first.sc.Share.X25519) || bytes.Equal(replay.sc.Share.MLKEM, first.sc.Share.MLKEM) {
				t.Fatal(`the server reused its key share, a captured session can be replayed into`)
			}
			if bytes.Equal(replay.sum, first.sum) || bytes.Equal(replay.sc.Signature, first.sc.Signature) {
				t.Fatal(`two connections share a transcript`)
			}
			res, err := replay.verdict(t, tc.response(t, replay))
			expectRefused(t, res, err)
		})
	}
	h.noneAccepted(t)
}

// fakeServer is a route handler that speaks the server half of the protocol by hand so
// that the client can be tested against a server that is not the real one.  It does the
// key exchange honestly, so the only things wrong with it are the ones a test asks for.
type fakeServer struct {
	// cert is the certificate the fake presents
	cert []byte
	// sign produces the signature it presents.  It is handed the challenge as it will be
	// sent and the transcript hash a genuine server would sign.  nil presents none.
	sign func(hello clientHello, sc serverChallenge, sum []byte) []byte
	// mutate changes the challenge before the transcript is taken, so a fake that signs
	// honestly still signs what it sends
	mutate func(sc *serverChallenge)
	// verdict answers a client response, nil hangs up instead
	verdict func(fs fakeState) authResult

	// gotResponse is signalled if the client ever sends a clientResponse
	gotResponse chan clientResponse
	// done is signalled when the fake has finished with the connection, which is when
	// gotResponse says all it is going to
	done chan struct{}
}

// fakeState is what a genuine server would be holding when it gives its verdict.
type fakeState struct {
	hk    handshakeKeys
	sum   []byte         // the transcript hash to the challenge
	ci    clientIdentity // what the client sent, when it opened
	idSum []byte         // the hash the client signed, when it opened
}

// genuine signs the way the real server does, with the key of id.
func genuine(t *testing.T, id *identity.Credential) func(clientHello, serverChallenge, []byte) []byte {
	return func(_ clientHello, _ serverChallenge, sum []byte) []byte {
		return signWith(t, id.Key, signed(serverSigLabel, sum))
	}
}

// confirm is the verdict the real server gives a client it accepts.
func confirm(t *testing.T) func(fakeState) authResult {
	return func(fs fakeState) authResult {
		return authResult{OK: true, Sealed: sealWith(t, fs.hk.hsServer, fs.idSum, fs.idSum)}
	}
}

func newFakeServer(t *testing.T, f *fakeServer) *httptest.Server {
	t.Helper()
	f.gotResponse = make(chan clientResponse, 1)
	f.done = make(chan struct{}, 1)
	ts := httptest.NewServer(websocket.Server{
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler:   websocket.Handler(f.handler),
	})
	t.Cleanup(ts.Close)
	return ts
}

func (f *fakeServer) handler(conn *websocket.Conn) {
	defer func() {
		conn.Close()
		select {
		case f.done <- struct{}{}:
		default:
		}
	}()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var hello clientHello
	if err := websocket.JSON.Receive(conn, &hello); err != nil {
		return
	}
	sc := serverChallenge{Version: ProtocolVersion, Certificate: f.cert}
	var err error
	if sc.Nonce, err = newNonce(); err != nil {
		return
	}
	var xs, ms []byte
	if sc.Share, xs, ms, err = answerShare(hello.Share); err != nil {
		return
	}
	if f.mutate != nil {
		f.mutate(&sc)
	}
	tr := newTranscript()
	tr.addHello(hello)
	tr.addChallenge(sc)
	fs := fakeState{sum: tr.sum()}
	if f.sign != nil {
		sc.Signature = f.sign(hello, sc, fs.sum)
	}
	if fs.hk, err = deriveKeys(xs, ms, fs.sum); err != nil {
		return
	}
	if err = websocket.JSON.Send(conn, sc); err != nil {
		return
	}
	// a client that refuses the challenge hangs up, which ends this read at once.  The
	// deadline only matters to a client that is wrongly still thinking about it.
	var cr clientResponse
	if err = websocket.JSON.Receive(conn, &cr); err != nil {
		return
	}
	select {
	case f.gotResponse <- cr:
	default:
	}
	if f.verdict == nil {
		return
	}
	if openHandshake(fs.hk.hsClient, cr.Sealed, fs.sum, &fs.ci) == nil {
		fs.idSum = identitySum(fs.sum, sc.Signature, fs.ci)
	}
	if err = websocket.JSON.Send(conn, f.verdict(fs)); err != nil {
		return
	}
	// stay until the client goes, so that one which took the verdict has a live session
	// and one which refused it is seen to have hung up
	var frame []byte
	websocket.Message.Receive(conn, &frame)
}

// finished waits for the fake to be done with its one connection.
func (f *fakeServer) finished(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		t.Fatal(`the fake server never finished with the client`)
	}
}

// dialFake dials a fake server as the real client holding testCredential.
func dialFake(t *testing.T, ts *httptest.Server, id uuid.UUID, class string, mux *Mux) (*Session, error) {
	t.Helper()
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()
	return Dial(ctx, ClientConfig{
		Webserver: ts.URL, Credential: testCredential, ID: id, Class: class, Handlers: mux, PingInterval: -1,
	})
}

// TestClientNeverAnswersAnImpostor is the property that matters most on the client side.
// The client accepts configuration from whatever it connects to, and its response says
// which credential it holds and which ingester it is, so it must not send one to an
// endpoint that has not proven itself to be a webserver of its own authority, on this
// connection.  Every case is a complete challenge with an honest key exchange behind it
// that is wrong in one respect, and in every case the client has to hang up having said
// nothing.
func TestClientNeverAnswersAnImpostor(t *testing.T) {
	other := newForeign(t)
	spare := newCredential(t)
	twin := newServerIdentity(t)
	ours := testIdentity.Certificate.Raw
	// a signature by the genuine key over a transcript that differs from the real one
	// in one respect, which is what is left to an endpoint that can get the genuine
	// server to sign something but cannot make it sign this connection
	resigned := func(change func(hello *clientHello, sc *serverChallenge)) func(clientHello, serverChallenge, []byte) []byte {
		return func(hello clientHello, sc serverChallenge, _ []byte) []byte {
			hello.Nonce, sc.Nonce = bytes.Clone(hello.Nonce), bytes.Clone(sc.Nonce)
			hello.Share = keyShare{X25519: bytes.Clone(hello.Share.X25519), MLKEM: bytes.Clone(hello.Share.MLKEM)}
			sc.Share = keyShare{X25519: bytes.Clone(sc.Share.X25519), MLKEM: bytes.Clone(sc.Share.MLKEM)}
			change(&hello, &sc)
			tr := newTranscript()
			tr.addHello(hello)
			tr.addChallenge(sc)
			return signWith(t, testIdentity.Key, signed(serverSigLabel, tr.sum()))
		}
	}

	for _, tc := range []struct {
		name string
		f    fakeServer
		want error // ErrAuthFailed when nil
	}{
		// no proof
		{name: `no signature`, f: fakeServer{cert: ours}},
		{name: `a garbage signature`, f: fakeServer{cert: ours, sign: func(clientHello, serverChallenge, []byte) []byte {
			return make([]byte, mldsa.MLDSA65SignatureSize)
		}}},
		{name: `our webserver's certificate with a signature made by a different key`, f: fakeServer{cert: ours, sign: genuine(t, twin)}},
		{name: `our webserver's certificate with a signature made by a credential's key`, f: fakeServer{cert: ours, sign: genuine(t, spare)}},
		// the wrong certificate, with the key that goes with it
		{name: `no certificate`, f: fakeServer{sign: genuine(t, testIdentity)}},
		{name: `a certificate that does not parse`, f: fakeServer{cert: []byte(`not a certificate`), sign: genuine(t, testIdentity)}},
		{name: `a webserver certificate from another authority`, f: fakeServer{cert: other.identity.Certificate.Raw, sign: genuine(t, other.identity)}},
		{name: `a credential from another authority`, f: fakeServer{cert: other.credential.Certificate.Raw, sign: genuine(t, other.credential)}},
		// any holder of a credential file has a certificate from the right authority
		// and its key, which must not be enough to stand in for the webserver
		{name: `a client credential presented as the server`, f: fakeServer{cert: spare.Certificate.Raw, sign: genuine(t, spare)}},
		{name: `the client's own credential presented as the server`, f: fakeServer{cert: testCredential.Certificate.Raw, sign: genuine(t, testCredential)}},
		// the right certificate and the right key, signing something else
		{name: `a signature covering a different client nonce`, f: fakeServer{cert: ours, sign: resigned(func(h *clientHello, _ *serverChallenge) {
			h.Nonce[0] ^= 1
		})}},
		{name: `a signature covering a different client X25519 share`, f: fakeServer{cert: ours, sign: resigned(func(h *clientHello, _ *serverChallenge) {
			h.Share.X25519[0] ^= 1
		})}},
		{name: `a signature covering a different client ML-KEM share`, f: fakeServer{cert: ours, sign: resigned(func(h *clientHello, _ *serverChallenge) {
			h.Share.MLKEM[0] ^= 1
		})}},
		{name: `a signature covering a different protocol version`, f: fakeServer{cert: ours, sign: resigned(func(h *clientHello, _ *serverChallenge) {
			h.Version++
		})}},
		{name: `a signature covering a different server nonce`, f: fakeServer{cert: ours, sign: resigned(func(_ *clientHello, sc *serverChallenge) {
			sc.Nonce[0] ^= 1
		})}},
		{name: `a signature covering a different server X25519 share`, f: fakeServer{cert: ours, sign: resigned(func(_ *clientHello, sc *serverChallenge) {
			sc.Share.X25519[0] ^= 1
		})}},
		{name: `a signature covering a different server ML-KEM share`, f: fakeServer{cert: ours, sign: resigned(func(_ *clientHello, sc *serverChallenge) {
			sc.Share.MLKEM[0] ^= 1
		})}},
		{name: `a signature covering a different certificate`, f: fakeServer{cert: ours, sign: resigned(func(_ *clientHello, sc *serverChallenge) {
			sc.Certificate = twin.Certificate.Raw
		})}},
		{name: `a signature under the client's label`, f: fakeServer{cert: ours, sign: func(_ clientHello, _ serverChallenge, sum []byte) []byte {
			return signWith(t, testIdentity.Key, signed(clientSigLabel, sum))
		}}},
		{name: `a signature over the transcript with no label`, f: fakeServer{cert: ours, sign: func(_ clientHello, _ serverChallenge, sum []byte) []byte {
			return signWith(t, testIdentity.Key, sum)
		}}},
		// a genuine server that does not speak this protocol is refused as well, for
		// what it is rather than as an impostor
		{name: `a different protocol version`, want: ErrBadVersion, f: fakeServer{cert: ours, sign: genuine(t, testIdentity), mutate: func(sc *serverChallenge) {
			sc.Version = ProtocolVersion + 1
		}}},
		{name: `a short nonce`, want: ErrBadNonce, f: fakeServer{cert: ours, sign: genuine(t, testIdentity), mutate: func(sc *serverChallenge) {
			sc.Nonce = sc.Nonce[:nonceLen-1]
		}}},
		{name: `no nonce`, want: ErrBadNonce, f: fakeServer{cert: ours, sign: genuine(t, testIdentity), mutate: func(sc *serverChallenge) {
			sc.Nonce = nil
		}}},
		{name: `an unusable X25519 share`, want: ErrBadKeyShare, f: fakeServer{cert: ours, sign: genuine(t, testIdentity), mutate: func(sc *serverChallenge) {
			sc.Share.X25519 = make([]byte, 32)
		}}},
		{name: `an unusable ML-KEM share`, want: ErrBadKeyShare, f: fakeServer{cert: ours, sign: genuine(t, testIdentity), mutate: func(sc *serverChallenge) {
			sc.Share.MLKEM = sc.Share.MLKEM[:len(sc.Share.MLKEM)-1]
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			ts := newFakeServer(t, &f)
			want := tc.want
			if want == nil {
				want = ErrAuthFailed
			}
			sess, err := dialFake(t, ts, uuid.New(), `edge`, nil)
			if err == nil {
				sess.Close()
				t.Error(`the client authenticated against an impostor`)
			} else if !errors.Is(err, want) {
				t.Errorf("got %v, want %v", err, want)
			}

			// the fake reads until the client hangs up, so once it is done it has seen
			// everything the client was ever going to send
			f.finished(t)
			select {
			case cr := <-f.gotResponse:
				t.Errorf("the client sent its response, %d bytes, to an endpoint that had not proven itself", len(cr.Sealed))
			default:
			}
		})
	}
}

// TestClientAnswersAGenuineServer is the control for the test above.  Without it a client
// that never sent a response under any circumstances would pass, and so would a fake
// server that got the exchange wrong.  It is also where the client's half is checked from
// the outside: what it sends opens only with the handshake key, and is its certificate,
// what it was configured to state, and a signature by its key over all of it.
func TestClientAnswersAGenuineServer(t *testing.T) {
	seen := make(chan fakeState, 1)
	f := fakeServer{cert: testIdentity.Certificate.Raw, sign: genuine(t, testIdentity), verdict: func(fs fakeState) authResult {
		seen <- fs
		return confirm(t)(fs)
	}}
	ts := newFakeServer(t, &f)

	const class = `CANARY-CLASS-OF-A-GENUINE-CLIENT`
	id := uuid.New()
	sess, err := dialFake(t, ts, id, class, nil)
	if err != nil {
		t.Fatalf("the client refused a server that proved itself, every refusal in this file is suspect: %v", err)
	}
	defer sess.Close()

	var cr clientResponse
	select {
	case cr = <-f.gotResponse:
	case <-time.After(5 * time.Second):
		t.Fatal(`the client never answered a server that proved itself first`)
	}
	fs := <-seen
	if fs.idSum == nil {
		t.Fatal(`the client's response does not open with the handshake key`)
	}
	if !bytes.Equal(fs.ci.Certificate, testCredential.Certificate.Raw) {
		t.Error(`the client did not present its certificate`)
	}
	if fs.ci.ID != id || fs.ci.Class != class {
		t.Errorf("the client stated ID %v class %q, it was configured with %v and %q", fs.ci.ID, fs.ci.Class, id, class)
	}
	if err = verifySignature(testCredential.Certificate, signed(clientSigLabel, fs.idSum), fs.ci.Signature); err != nil {
		t.Errorf("the client's signature does not cover the exchange and what it stated: %v", err)
	}
	// who the client is goes to the server it verified and to nobody on the way there
	views := wireViews(string(cr.Sealed))
	for name, probe := range map[string][]byte{
		`certificate`: testCredential.Certificate.Raw, `ID`: []byte(id.String()), `class`: []byte(class),
	} {
		if inViews(views, probe) {
			t.Errorf("the client's %s is readable in its response without a key", name)
		}
	}
}

// TestClientRefusesAnUnprovenAcceptance covers the last message.  The server here is
// genuine as far as the challenge goes, which is exactly the position of an endpoint in
// the path that relayed a real server's challenge: the client has verified the server and
// answered.  What comes back has to be an acceptance made with the keys that exchange
// produced, or the client is talking to whoever is in the middle.  relay_test.go does the
// same with a real relay, this is every way of getting the confirmation wrong.
func TestClientRefusesAnUnprovenAcceptance(t *testing.T) {
	for _, tc := range []struct {
		name    string
		verdict func(fs fakeState) authResult
	}{
		{`an acceptance with no confirmation`, func(fakeState) authResult {
			return authResult{OK: true}
		}},
		{`an acceptance with a garbage confirmation`, func(fakeState) authResult {
			return authResult{OK: true, Sealed: bytes.Repeat([]byte{0xa5}, 64)}
		}},
		{`the hash the client signed, not sealed at all`, func(fs fakeState) authResult {
			body, _ := json.Marshal(fs.idSum)
			return authResult{OK: true, Sealed: body}
		}},
		{`a confirmation sealed with the client's handshake key`, func(fs fakeState) authResult {
			return authResult{OK: true, Sealed: sealWith(t, fs.hk.hsClient, fs.idSum, fs.idSum)}
		}},
		{`a confirmation sealed with the session key`, func(fs fakeState) authResult {
			return authResult{OK: true, Sealed: sealWith(t, fs.hk.server, fs.idSum, fs.idSum)}
		}},
		{`a confirmation sealed with a key from secrets the client does not share`, func(fs fakeState) authResult {
			hk, err := deriveKeys(make([]byte, 32), make([]byte, 32), fs.sum)
			if err != nil {
				t.Error(err)
			}
			return authResult{OK: true, Sealed: sealWith(t, hk.hsServer, fs.idSum, fs.idSum)}
		}},
		{`a confirmation of the challenge, not of what the client signed`, func(fs fakeState) authResult {
			return authResult{OK: true, Sealed: sealWith(t, fs.hk.hsServer, fs.sum, fs.idSum)}
		}},
		{`a confirmation sealed against the challenge, not what the client signed`, func(fs fakeState) authResult {
			return authResult{OK: true, Sealed: sealWith(t, fs.hk.hsServer, fs.idSum, fs.sum)}
		}},
		{`a confirmation with one bit flipped`, func(fs fakeState) authResult {
			res := confirm(t)(fs)
			res.Sealed[len(res.Sealed)/2] ^= 1
			return res
		}},
		{`a refusal`, func(fakeState) authResult {
			return authResult{Error: ErrAuthFailed.Error()}
		}},
		{`a refusal with no reason`, func(fakeState) authResult {
			return authResult{}
		}},
		{`a refusal carrying a good confirmation`, func(fs fakeState) authResult {
			res := confirm(t)(fs)
			res.OK = false
			return res
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fakeServer{cert: testIdentity.Certificate.Raw, sign: genuine(t, testIdentity), verdict: tc.verdict}
			ts := newFakeServer(t, &f)
			sess, err := dialFake(t, ts, uuid.New(), `edge`, nil)
			if err == nil {
				sess.Close()
				t.Error(`the client took the verdict`)
			} else if !errors.Is(err, ErrAuthFailed) {
				t.Errorf("got %v, want ErrAuthFailed", err)
			}
			f.finished(t)
			// the case is about the verdict, so the client has to have got that far
			select {
			case <-f.gotResponse:
			default:
				t.Error(`the client never answered the challenge, this case did not test the verdict`)
			}
		})
	}
}
