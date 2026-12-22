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
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

// These tests cover what a server knows about a client once the handshake is done, and
// the say the application has in it.  A certificate proves which credential a client
// holds.  It does not prove which ingester it is, credentials are shared, so the ID and
// class are a statement, and whether the credential is still welcome is not something the
// certificate can say at all: nothing here expires, so that is the application's call on
// every connection.

// TestVerifyPeerSeesWhatWasProvenAndWhatWasStated checks what the application is handed
// to make that call with.  The credential and fingerprint come from the certificate the
// client proved, the ID and class from what it stated, and the two must not be confused:
// the client here states an ID that is not its credential's.
func TestVerifyPeerSeesWhatWasProvenAndWhatWasStated(t *testing.T) {
	var mtx sync.Mutex
	var peers []Peer
	h := newHarnessWith(t, ServerConfig{VerifyPeer: func(p Peer) error {
		mtx.Lock()
		peers = append(peers, p)
		mtx.Unlock()
		return nil
	}})
	cred := newCredential(t)
	id := uuid.New()
	sess, err := h.dial(t, ClientConfig{Credential: cred, ID: id, Class: `edge`})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	mtx.Lock()
	defer mtx.Unlock()
	if len(peers) != 1 {
		t.Fatalf("VerifyPeer was asked %d times about one client", len(peers))
	}
	p := peers[0]
	if want := credentialID(t, cred); p.Credential != want {
		t.Errorf("Credential = %v, want %v, the ID in the certificate", p.Credential, want)
	}
	if p.Credential == id {
		t.Error(`the credential is reported as the ID the client stated`)
	}
	if p.Fingerprint != cred.Fingerprint() || len(p.Fingerprint) != 64 {
		t.Errorf("Fingerprint = %q, want %q", p.Fingerprint, cred.Fingerprint())
	}
	if p.ID != id {
		t.Errorf("ID = %v, want %v, what the client stated", p.ID, id)
	}
	if p.Class != `edge` {
		t.Errorf("Class = %q, want edge", p.Class)
	}
	if p.Certificate == nil || !bytes.Equal(p.Certificate.Raw, cred.Certificate.Raw) {
		t.Error(`Certificate is not the certificate the client proved`)
	}
	// and the session the server goes on to hold says the same
	ss := h.accepted(t)
	if ss.Credential() != p.Credential || ss.Fingerprint() != p.Fingerprint || ss.ID() != p.ID || ss.Class() != p.Class {
		t.Errorf("the session holds credential %v fingerprint %s ID %v class %q, VerifyPeer was asked about %+v",
			ss.Credential(), ss.Fingerprint(), ss.ID(), ss.Class(), p)
	}
}

// TestVerifyPeerRefusal is revocation.  The client holds a genuine credential from the
// right authority and proves it perfectly, and the application says no.  It has to be
// refused, and it has to be told exactly what a client with a forged signature is told:
// the reason is the server's business, and a refusal that explained itself would tell
// someone holding a stolen file that the file had been noticed.
func TestVerifyPeerRefusal(t *testing.T) {
	const reason = `REASON-THE-CLIENT-MUST-NOT-LEARN: this credential was revoked`
	revoked := newCredential(t)
	var refused atomic.Int32
	h := newHarnessWith(t, ServerConfig{Handlers: echoMux(t), VerifyPeer: func(p Peer) error {
		if p.Fingerprint == revoked.Fingerprint() {
			refused.Add(1)
			return errors.New(reason)
		}
		return nil
	}})

	sess, err := h.dial(t, ClientConfig{Credential: revoked, ID: uuid.New(), Class: `edge`})
	if err == nil {
		sess.Close()
		t.Fatal(`a client the application refused was let in`)
	} else if !errors.Is(err, ErrAuthFailed) {
		t.Errorf("got %v, want ErrAuthFailed", err)
	}
	if strings.Contains(err.Error(), reason) || strings.Contains(err.Error(), `revoked`) {
		t.Errorf("the client was told why: %v", err)
	}
	if n := refused.Load(); n != 1 {
		t.Fatalf("VerifyPeer refused %d times, it is what was meant to do the refusing here", n)
	}
	h.noneAccepted(t)

	// the same by hand, to see exactly what the server put on the wire, next to what it
	// tells a client whose credential it could not verify at all
	rc := openRaw(t, h.srv)
	res, err := rc.verdict(t, rc.seal(t, rc.identity(t, revoked, uuid.New(), `edge`)))
	if err != nil {
		t.Fatalf("the server hung up without a verdict: %v", err)
	}
	expectRefused(t, res, err)
	stranger := openRaw(t, h.srv)
	strange, err := stranger.verdict(t, stranger.seal(t, stranger.identity(t, newForeign(t).credential, uuid.New(), `edge`)))
	if err != nil {
		t.Fatalf("the server hung up without a verdict: %v", err)
	}
	if res.OK != strange.OK || res.Error != strange.Error || !bytes.Equal(res.Sealed, strange.Sealed) {
		t.Errorf("a refused credential is told %+v and an unknown one %+v, the difference says which it was", res, strange)
	}
	if n := refused.Load(); n != 2 {
		t.Errorf("VerifyPeer refused %d times after two attempts with the revoked credential", n)
	}

	// the control: the refusal is of that credential, the server is otherwise working
	ok, err := h.dial(t, ClientConfig{ID: uuid.New()})
	if err != nil {
		t.Fatalf("a client the application accepts was refused: %v", err)
	}
	defer ok.Close()
	var reply echoArgs
	if err = ok.Call(context.Background(), `echo`, echoArgs{Value: `hello`}, &reply); err != nil || reply.Value != `hello` {
		t.Errorf("echo returned %q %v", reply.Value, err)
	}
}

// TestVerifyPeerIsNotAskedAboutAnUnprovenClient keeps the application's records out of
// reach of anyone who cannot prove a credential.  VerifyPeer is told a credential ID and a
// fingerprint and is entitled to believe them: an application that looked up, logged or
// counted against a credential on the say of a peer that merely presented its
// certificate, which is public to everyone who has ever been sent it, would be handing
// out an oracle and a way to frame a credential.
func TestVerifyPeerIsNotAskedAboutAnUnprovenClient(t *testing.T) {
	var asked atomic.Int32
	h := newHarnessWith(t, ServerConfig{VerifyPeer: func(Peer) error {
		asked.Add(1)
		return nil
	}})
	other := newForeign(t)
	spare := newCredential(t)
	id := uuid.New()

	for _, tc := range []struct {
		name     string
		response func(t *testing.T, rc *rawClient) clientResponse
	}{
		{`a credential from another authority`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, other.credential, id, `edge`))
		}},
		{`a webserver certificate presented as a credential`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, testIdentity, id, `edge`))
		}},
		{`a valid certificate with a signature made by a different key`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`}
			ci.Signature = rc.sign(t, spare.Key, ci)
			return rc.seal(t, ci)
		}},
		{`a valid certificate with no signature`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, clientIdentity{Certificate: testCredential.Certificate.Raw, ID: id, Class: `edge`})
		}},
		{`the ID changed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.ID = uuid.New()
			return rc.seal(t, ci)
		}},
		{`the class changed after signing`, func(t *testing.T, rc *rawClient) clientResponse {
			ci := rc.identity(t, testCredential, id, `edge`)
			ci.Class = `core`
			return rc.seal(t, ci)
		}},
		{`an honest identity with a class over the limit`, func(t *testing.T, rc *rawClient) clientResponse {
			return rc.seal(t, rc.identity(t, testCredential, id, strings.Repeat(`x`, maxClassLen+1)))
		}},
		{`a response that does not open`, func(t *testing.T, rc *rawClient) clientResponse {
			return clientResponse{Sealed: sealWith(t, rc.hk.hsServer, rc.identity(t, testCredential, id, `edge`), rc.sum)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := asked.Load()
			rc := openRaw(t, h.srv)
			defer rc.conn.Close()
			res, err := rc.verdict(t, tc.response(t, rc))
			expectRefused(t, res, err)
			// the server asks before it answers, so by the time there is a verdict to
			// read it has asked if it was ever going to
			if asked.Load() != before {
				t.Error(`VerifyPeer was asked about a client that proved nothing`)
			}
		})
	}

	// the control: it is asked about a client that does prove its credential, by the
	// same hand
	rc := openRaw(t, h.srv)
	ci := rc.identity(t, testCredential, id, `edge`)
	if res, err := rc.verdict(t, rc.seal(t, ci)); err != nil || !rc.accepted(ci, res) {
		t.Fatalf("an honest client was refused: %v %+v", err, res)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("VerifyPeer was asked %d times in all, once is the one proven client", n)
	}
}

// TestSessionCarriesTheProvenCredential checks the one thing about a client a server can
// rely on when it decides what a session may see.  Two clients with credentials from the
// same authority are told apart, and a credential that has been regenerated keeps its ID
// and is told apart from its old file by fingerprint, which is how a server knows a
// session is on a file that was meant to have stopped working.
func TestSessionCarriesTheProvenCredential(t *testing.T) {
	h := newHarness(t, nil)
	a, b := newCredential(t), newCredential(t)
	regenerated, err := testAuthority.IssueCredential(credentialID(t, a))
	if err != nil {
		t.Fatal(err)
	}

	// every client states the same ID and class, so nothing but the credential differs
	id := uuid.New()
	connect := func(cred *identity.Credential) *Session {
		t.Helper()
		sess, err := h.dial(t, ClientConfig{Credential: cred, ID: id, Class: `edge`})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sess.Close() })
		ss := h.accepted(t)
		if want := credentialID(t, cred); ss.Credential() != want {
			t.Errorf("server session Credential = %v, want %v", ss.Credential(), want)
		}
		if ss.Fingerprint() != cred.Fingerprint() {
			t.Errorf("server session Fingerprint = %q, want %q", ss.Fingerprint(), cred.Fingerprint())
		}
		if ss.ID() != id || ss.Class() != `edge` {
			t.Errorf("server session holds ID %v class %q, the client stated %v and edge", ss.ID(), ss.Class(), id)
		}
		// the client's own session reports the credential it dialed with
		if sess.Credential() != ss.Credential() || sess.Fingerprint() != ss.Fingerprint() {
			t.Errorf("the client's session reports credential %v fingerprint %s, the server saw %v %s",
				sess.Credential(), sess.Fingerprint(), ss.Credential(), ss.Fingerprint())
		}
		return ss
	}
	sa, sb, sr := connect(a), connect(b), connect(regenerated)

	if sa.Credential() == sb.Credential() || sa.Fingerprint() == sb.Fingerprint() {
		t.Error(`two clients holding different credentials are not told apart`)
	}
	if sa.Credential() != sr.Credential() {
		t.Error(`a regenerated credential did not keep its ID`)
	}
	if sa.Fingerprint() == sr.Fingerprint() {
		t.Error(`a session on a regenerated credential is not told apart from one on the old file`)
	}
}

// TestSharedCredential is the deployment the design is for: one credential file on any
// number of ingesters.  Each says who it is, all are accepted at once, and the server sees
// one credential behind all of them.  That includes two that state the same ID and one
// that states nothing: the ID is a statement, and it is not for this layer to decide that
// a second ingester saying it is the first is lying.
func TestSharedCredential(t *testing.T) {
	h := newHarness(t, echoMux(t))
	cred := newCredential(t)
	one, two := uuid.New(), uuid.New()

	for _, tc := range []struct {
		name  string
		id    uuid.UUID
		class string
	}{
		{`the first ingester`, one, `edge`},
		{`a second with its own ID and class`, two, `core`},
		{`a third stating the first one's ID`, one, `edge`},
		{`a fourth stating nothing`, uuid.Nil(), ``},
	} {
		sess, err := h.dial(t, ClientConfig{Credential: cred, ID: tc.id, Class: tc.class})
		if err != nil {
			t.Fatalf("%s was refused: %v", tc.name, err)
		}
		// held open to the end, they are all connected at once
		defer sess.Close()
		ss := h.accepted(t)
		if ss.ID() != tc.id || ss.Class() != tc.class {
			t.Errorf("%s: the server holds ID %v class %q, it stated %v and %q", tc.name, ss.ID(), ss.Class(), tc.id, tc.class)
		}
		if ss.Credential() != credentialID(t, cred) || ss.Fingerprint() != cred.Fingerprint() {
			t.Errorf("%s: the server holds credential %v, not the shared one", tc.name, ss.Credential())
		}
		var reply echoArgs
		if err = sess.Call(context.Background(), `echo`, echoArgs{Value: tc.name}, &reply); err != nil || reply.Value != tc.name {
			t.Errorf("%s: echo returned %q %v", tc.name, reply.Value, err)
		}
		// the server reaches each of them on its own session
		if err = ss.Ping(context.Background()); err != nil {
			t.Errorf("%s: server to client ping: %v", tc.name, err)
		}
	}
}
