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
	"crypto/cipher"
	"errors"
	"testing"

	"uuid"
)

// These tests are what TestProofBinding was for the shared token: the handshake holds
// only as long as everything that is signed, and everything a key is derived from, is
// bound to one direction of one connection and to exactly what was said on it.  The
// rawpeer tests show a peer being refused for getting any of it wrong.  These show why:
// each input on its own changes the thing that is signed or the keys that come out.

// TestTranscriptBinding checks that the running hash both signatures and all four keys
// hang from changes with every field of the two messages that go into it, and that no two
// exchanges that differ only in where one field ends and the next begins hash the same.
func TestTranscriptBinding(t *testing.T) {
	hello, _ := newRawHello(t)
	sc := serverChallenge{Version: ProtocolVersion, Certificate: testIdentity.Certificate.Raw}
	var err error
	if sc.Nonce, err = newNonce(); err != nil {
		t.Fatal(err)
	}
	if sc.Share, _, _, err = answerShare(hello.Share); err != nil {
		t.Fatal(err)
	}
	sum := func(h clientHello, c serverChallenge) []byte {
		tr := newTranscript()
		tr.addHello(h)
		tr.addChallenge(c)
		return tr.sum()
	}
	base := sum(hello, sc)
	flipped := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
		return b
	}

	for _, tc := range []struct {
		name string
		got  []byte
	}{
		{`other protocol version`, sum(clientHello{Version: hello.Version + 1, Nonce: hello.Nonce, Share: hello.Share}, sc)},
		{`other client nonce`, sum(clientHello{Version: hello.Version, Nonce: flipped(hello.Nonce), Share: hello.Share}, sc)},
		{`other client X25519 share`, sum(clientHello{Version: hello.Version, Nonce: hello.Nonce, Share: keyShare{X25519: flipped(hello.Share.X25519), MLKEM: hello.Share.MLKEM}}, sc)},
		{`other client ML-KEM share`, sum(clientHello{Version: hello.Version, Nonce: hello.Nonce, Share: keyShare{X25519: hello.Share.X25519, MLKEM: flipped(hello.Share.MLKEM)}}, sc)},
		{`other server nonce`, sum(hello, serverChallenge{Nonce: flipped(sc.Nonce), Share: sc.Share, Certificate: sc.Certificate})},
		{`other server X25519 share`, sum(hello, serverChallenge{Nonce: sc.Nonce, Share: keyShare{X25519: flipped(sc.Share.X25519), MLKEM: sc.Share.MLKEM}, Certificate: sc.Certificate})},
		{`other server ML-KEM share`, sum(hello, serverChallenge{Nonce: sc.Nonce, Share: keyShare{X25519: sc.Share.X25519, MLKEM: flipped(sc.Share.MLKEM)}, Certificate: sc.Certificate})},
		{`other server certificate`, sum(hello, serverChallenge{Nonce: sc.Nonce, Share: sc.Share, Certificate: newServerIdentity(t).Certificate.Raw})},
		{`the two nonces in each other's place`, sum(clientHello{Version: hello.Version, Nonce: sc.Nonce, Share: hello.Share}, serverChallenge{Nonce: hello.Nonce, Share: sc.Share, Certificate: sc.Certificate})},
	} {
		if bytes.Equal(tc.got, base) {
			t.Errorf("%s produced the same transcript, it is not bound", tc.name)
		}
	}
	// and it is stable for the same inputs, otherwise nothing would ever authenticate
	if !bytes.Equal(sum(hello, sc), base) {
		t.Error(`the same exchange produced a different transcript`)
	}

	// length prefixing: without the prefixes each pair here would hash the same bytes
	a := sum(clientHello{Version: 1, Nonce: []byte(`nonce`), Share: keyShare{X25519: []byte(`ab`), MLKEM: []byte(`c`)}}, serverChallenge{})
	b := sum(clientHello{Version: 1, Nonce: []byte(`nonce`), Share: keyShare{X25519: []byte(`a`), MLKEM: []byte(`bc`)}}, serverChallenge{})
	if bytes.Equal(a, b) {
		t.Error(`the client's key shares are not unambiguously separated`)
	}
	a = sum(clientHello{Version: 1, Nonce: []byte(`nonce`), Share: keyShare{MLKEM: []byte(`ab`)}}, serverChallenge{Nonce: []byte(`c`)})
	b = sum(clientHello{Version: 1, Nonce: []byte(`nonce`), Share: keyShare{MLKEM: []byte(`a`)}}, serverChallenge{Nonce: []byte(`bc`)})
	if bytes.Equal(a, b) {
		t.Error(`the hello and the challenge are not unambiguously separated`)
	}
	a = sum(clientHello{}, serverChallenge{Share: keyShare{MLKEM: []byte(`ab`)}, Certificate: []byte(`c`)})
	b = sum(clientHello{}, serverChallenge{Share: keyShare{MLKEM: []byte(`a`)}, Certificate: []byte(`bc`)})
	if bytes.Equal(a, b) {
		t.Error(`the server's key share and certificate are not unambiguously separated`)
	}

	// both ends take the hash part way through and carry on, which must not disturb it
	tr := newTranscript()
	tr.addHello(hello)
	mid := tr.sum()
	if !bytes.Equal(mid, tr.sum()) {
		t.Error(`taking the hash twice gave two answers`)
	}
	tr.addChallenge(sc)
	if !bytes.Equal(tr.sum(), base) {
		t.Error(`taking the hash part way through changed where it ended up`)
	}
	if bytes.Equal(mid, base) {
		t.Error(`the challenge did not change the transcript`)
	}
}

// TestSignedBinding checks that what a signature is made over is good for exactly one
// direction of one exchange, which is what stops a server's signature being handed back
// as a client's and a signature from one connection being used on another.
func TestSignedBinding(t *testing.T) {
	sum, other := []byte(`the transcript of one connection`), []byte(`the transcript of another connection`)
	base := signed(clientSigLabel, sum)
	for _, tc := range []struct {
		name string
		got  []byte
	}{
		{`other direction`, signed(serverSigLabel, sum)},
		{`other transcript`, signed(clientSigLabel, other)},
		{`no label`, signed(``, sum)},
		{`no transcript`, signed(clientSigLabel, nil)},
	} {
		if bytes.Equal(tc.got, base) {
			t.Errorf("%s produced the same message to sign, it is not bound", tc.name)
		}
	}
	if !bytes.Equal(signed(clientSigLabel, sum), base) {
		t.Error(`the same inputs produced a different message to sign`)
	}
	if bytes.Equal(signed(`ab`, []byte(`c`)), signed(`a`, []byte(`bc`))) {
		t.Error(`the label and the transcript are not unambiguously separated`)
	}
	if serverSigLabel == clientSigLabel {
		t.Fatal(`both directions sign under one label`)
	}

	// and that is what a real signature inherits: made by the server over one exchange,
	// it verifies as exactly that and as nothing else
	sig := signWith(t, testIdentity.Key, signed(serverSigLabel, sum))
	if err := verifySignature(testIdentity.Certificate, signed(serverSigLabel, sum), sig); err != nil {
		t.Fatalf("a good signature did not verify, the refusals below prove nothing: %v", err)
	}
	for name, err := range map[string]error{
		`as a client's signature`:           verifySignature(testIdentity.Certificate, signed(clientSigLabel, sum), sig),
		`over another transcript`:           verifySignature(testIdentity.Certificate, signed(serverSigLabel, other), sig),
		`over the bare transcript`:          verifySignature(testIdentity.Certificate, sum, sig),
		`under another certificate's key`:   verifySignature(newServerIdentity(t).Certificate, signed(serverSigLabel, sum), sig),
		`under the authority's certificate`: verifySignature(testAuthority.Certificate(), signed(serverSigLabel, sum), sig),
		`with nothing for a signature`:      verifySignature(testIdentity.Certificate, signed(serverSigLabel, sum), nil),
	} {
		if err == nil {
			t.Errorf("the server's signature verified %s", name)
		}
	}
}

// TestIdentitySumBinding checks that the hash a client signs changes with everything the
// server goes on to believe about it, and with the connection it was said on.  This is
// what makes the ID and the class something a holder of the credential said, on this
// connection, to this server, and not something that can be edited or moved afterwards.
func TestIdentitySumBinding(t *testing.T) {
	challengeSum, otherSum := []byte(`the transcript of one connection`), []byte(`the transcript of another connection`)
	serverSig := signWith(t, testIdentity.Key, signed(serverSigLabel, challengeSum))
	otherSig := signWith(t, testIdentity.Key, signed(serverSigLabel, otherSum))
	id := uuid.New()
	ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
	base := identitySum(challengeSum, serverSig, ci)

	for _, tc := range []struct {
		name string
		got  []byte
	}{
		{`other certificate`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: newCredential(t).Certificate.Raw, ID: id, Class: `edge`})},
		{`no certificate`, identitySum(challengeSum, serverSig, clientIdentity{ID: id, Class: `edge`})},
		{`other ID`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, ID: uuid.New(), Class: `edge`})},
		{`no ID`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, Class: `edge`})},
		{`other class`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, ID: id, Class: `core`})},
		{`class in another case`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, ID: id, Class: `Edge`})},
		{`longer class`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, ID: id, Class: `edge `})},
		{`no class`, identitySum(challengeSum, serverSig, clientIdentity{Certificate: ci.Certificate, ID: id})},
		{`other server signature`, identitySum(challengeSum, otherSig, ci)},
		{`no server signature`, identitySum(challengeSum, nil, ci)},
		{`other challenge`, identitySum(otherSum, serverSig, ci)},
		{`other challenge and its signature`, identitySum(otherSum, otherSig, ci)},
	} {
		if bytes.Equal(tc.got, base) {
			t.Errorf("%s produced the same hash to sign, it is not bound", tc.name)
		}
	}
	// and it is stable for the same inputs, otherwise nothing would ever authenticate
	if !bytes.Equal(identitySum(challengeSum, serverSig, ci), base) {
		t.Error(`the same inputs produced a different hash to sign`)
	}
	// the signature is what proves the hash, it cannot also be part of it
	signedCI := ci
	signedCI.Signature = []byte(`a signature`)
	if !bytes.Equal(identitySum(challengeSum, serverSig, signedCI), base) {
		t.Error(`the hash a client signs depends on the signature it has not made yet`)
	}

	// length prefixing: every pair below is the same bytes end to end, cut in different
	// places.  Without the prefixes each pair would hash the same.
	var idA, idB uuid.UUID
	copy(idA[:], `0123456789abcdef`)
	copy(idB[:], `X0123456789abcde`)
	for _, tc := range []struct {
		name string
		a, b []byte
	}{
		{`the challenge and the server's signature`,
			identitySum([]byte(`ab`), []byte(`c`), ci),
			identitySum([]byte(`a`), []byte(`bc`), ci)},
		{`the server's signature and the certificate`,
			identitySum(challengeSum, []byte(`ab`), clientIdentity{Certificate: []byte(`c`), ID: id, Class: `edge`}),
			identitySum(challengeSum, []byte(`a`), clientIdentity{Certificate: []byte(`bc`), ID: id, Class: `edge`})},
		// the ID is a fixed sixteen bytes, so a byte can only move across it by going in
		// one side and out the other: certX then 0123456789abcdef then class, against
		// cert then X0123456789abcde then fclass
		{`the certificate, the ID and the class`,
			identitySum(challengeSum, serverSig, clientIdentity{Certificate: []byte(`certX`), ID: idA, Class: `class`}),
			identitySum(challengeSum, serverSig, clientIdentity{Certificate: []byte(`cert`), ID: idB, Class: `fclass`})},
	} {
		if bytes.Equal(tc.a, tc.b) {
			t.Errorf("%s are not unambiguously separated", tc.name)
		}
	}
}

// TestDeriveKeysBinding checks what the session keys depend on.  They have to change with
// the transcript, so that keys belong to one connection, and with each of the two shared
// secrets separately, which is the whole reason there are two: whoever breaks one
// exchange and not the other has to be left with nothing.  And the four keys that come
// out have to be four keys, or something sealed for one purpose opens for another.
func TestDeriveKeysBinding(t *testing.T) {
	x, m := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	sum := []byte(`the transcript of one connection`)
	derive := func(x, m, sum []byte) handshakeKeys {
		t.Helper()
		hk, err := deriveKeys(x, m, sum)
		if err != nil {
			t.Fatal(err)
		}
		return hk
	}
	four := func(hk handshakeKeys) map[string]cipher.AEAD {
		return map[string]cipher.AEAD{
			`client handshake`: hk.hsClient, `server handshake`: hk.hsServer,
			`client session`: hk.client, `server session`: hk.server,
		}
	}
	body := []byte(`{"Type":1,"ID":1,"Method":"ping"}`)
	// two keys are the same key exactly when a frame sealed with one opens with the other
	same := func(a, b cipher.AEAD) bool {
		got, err := openFrame(b, 1, sealFrame(a, 1, body))
		return err == nil && bytes.Equal(got, body)
	}
	base := derive(x, m, sum)

	// the same inputs give the same keys, which is all that lets two ends talk
	for name, key := range four(derive(bytes.Clone(x), bytes.Clone(m), bytes.Clone(sum))) {
		if !same(four(base)[name], key) {
			t.Fatalf("the same inputs gave a different %s key, the comparisons below prove nothing", name)
		}
	}

	flipped := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[0] ^= 1
		return b
	}
	for _, tc := range []struct {
		name string
		hk   handshakeKeys
	}{
		{`other transcript`, derive(x, m, []byte(`the transcript of another connection`))},
		{`one bit of the transcript`, derive(x, m, flipped(sum))},
		{`no transcript`, derive(x, m, nil)},
		{`other X25519 secret`, derive(flipped(x), m, sum)},
		{`other ML-KEM secret`, derive(x, flipped(m), sum)},
		{`the two secrets in each other's place`, derive(m, x, sum)},
		{`the X25519 secret alone`, derive(x, nil, sum)},
		{`the ML-KEM secret alone`, derive(nil, m, sum)},
		{`the X25519 secret and a blank ML-KEM secret`, derive(x, make([]byte, 32), sum)},
		{`a blank X25519 secret and the ML-KEM secret`, derive(make([]byte, 32), m, sum)},
	} {
		// against every one of the four, so a key cannot turn up under another name
		for name, key := range four(tc.hk) {
			for baseName, baseKey := range four(base) {
				if same(baseKey, key) || same(key, baseKey) {
					t.Errorf("%s: its %s key is the %s key of the original, the keys are not bound to it", tc.name, name, baseName)
				}
			}
		}
	}

	// the four are distinct: each opens what it sealed and nothing any other sealed
	for an, a := range four(base) {
		for bn, b := range four(base) {
			if got := same(a, b); got != (an == bn) {
				t.Errorf("a frame sealed with the %s key opening with the %s key: %v", an, bn, got)
			}
		}
	}

	// each end sends with the key the other receives with, and with no other
	cli, srv := base.session(true), base.session(false)
	if !same(cli.send, srv.recv) || !same(srv.send, cli.recv) {
		t.Error(`the two ends of a session do not hold the same keys the other way around`)
	}
	if same(cli.send, cli.recv) || same(srv.send, srv.recv) || same(cli.send, srv.send) {
		t.Error(`one key serves both directions of a session`)
	}
}

// TestHandshakeSealBinding covers the two sealed handshake messages.  The seal is what
// keeps a client's identity off the wire and what makes an acceptance something only the
// server could have said, so it has to hold to its key and to the transcript it was made
// against.
func TestHandshakeSealBinding(t *testing.T) {
	hk, err := deriveKeys(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), []byte(`the transcript`))
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte(`the transcript of one connection`)
	ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: uuid.New(), Class: `CANARY-CLASS`}
	sealed, err := sealHandshake(hk.hsClient, ci, aad)
	if err != nil {
		t.Fatal(err)
	}
	var got clientIdentity
	if err = openHandshake(hk.hsClient, sealed, aad, &got); err != nil {
		t.Fatalf("a good sealed message did not open: %v", err)
	}
	if !bytes.Equal(got.Certificate, ci.Certificate) || got.ID != ci.ID || got.Class != ci.Class {
		t.Errorf("a sealed message came back as %+v", got)
	}
	if inViews(wireViews(string(sealed)), []byte(ci.Class)) || inViews(wireViews(string(sealed)), ci.Certificate) {
		t.Error(`a sealed message is readable without its key`)
	}

	tampered := bytes.Clone(sealed)
	tampered[len(tampered)/2] ^= 1
	for name, tc := range map[string]struct {
		key    cipher.AEAD
		sealed []byte
		aad    []byte
	}{
		`the other direction's handshake key`: {hk.hsServer, sealed, aad},
		`the session key`:                     {hk.client, sealed, aad},
		`another transcript`:                  {hk.hsClient, sealed, []byte(`the transcript of another connection`)},
		`no transcript`:                       {hk.hsClient, sealed, nil},
		`a flipped bit`:                       {hk.hsClient, tampered, aad},
		`a truncated message`:                 {hk.hsClient, sealed[:len(sealed)-1], aad},
		`nothing`:                             {hk.hsClient, nil, aad},
	} {
		var out clientIdentity
		if err := openHandshake(tc.key, tc.sealed, tc.aad, &out); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("%s: expected %v, got %v", name, ErrAuthFailed, err)
		} else if len(out.Certificate) > 0 || out.Class != `` {
			t.Errorf("%s: a message that did not open was decoded anyway: %+v", name, out)
		}
	}
}
