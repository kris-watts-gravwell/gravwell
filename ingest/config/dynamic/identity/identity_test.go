/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package identity

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
	"time"
	"uuid"
)

func newAuthority(t *testing.T) *Authority {
	t.Helper()
	a, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestCredentialFileRoundTrip writes a credential the way an operator downloads it and
// reads it back the way an ingester does.
func TestCredentialFileRoundTrip(t *testing.T) {
	a := newAuthority(t)
	id := uuid.New()
	c, err := a.IssueCredential(id)
	if err != nil {
		t.Fatal(err)
	}
	file, err := c.PEM()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	if got.Fingerprint() != c.Fingerprint() || len(got.Fingerprint()) != 64 {
		t.Errorf("fingerprint %q came back as %q", c.Fingerprint(), got.Fingerprint())
	}
	if !got.Key.Equal(c.Key) {
		t.Error("the private key did not survive the file")
	}
	if len(got.Roots) != 1 || Fingerprint(got.Roots[0]) != a.Fingerprint() {
		t.Error("the file does not carry the authority certificate")
	}
	gid, err := VerifyCredential(got.Certificate, got.Roots)
	if err != nil || gid != id {
		t.Errorf("VerifyCredential = %v, %v, want %v", gid, err, id)
	}
	if !got.Certificate.NotAfter.Equal(noExpiry) {
		t.Errorf("the credential expires at %v, it should not expire", got.Certificate.NotAfter)
	}
	if got.Certificate.PublicKeyAlgorithm.String() != `ML-DSA` {
		t.Errorf("credential key algorithm is %v", got.Certificate.PublicKeyAlgorithm)
	}
}

// TestParseRefusesABrokenFile covers the ways a credential file can be unusable.  Each is
// refused when the file is read, which is at startup, rather than at the first connection.
func TestParseRefusesABrokenFile(t *testing.T) {
	a := newAuthority(t)
	one, _ := a.IssueCredential(uuid.New())
	two, _ := a.IssueCredential(uuid.New())

	mixed := &Credential{Key: two.Key, Certificate: one.Certificate, Roots: one.Roots}
	if _, err := mixed.PEM(); !errors.Is(err, ErrWrongKey) {
		t.Errorf("a key that is not the certificate's: %v, want %v", err, ErrWrongKey)
	}
	file, _ := one.PEM()
	keyEnd := bytes.Index(file, []byte(`-----BEGIN CERTIFICATE`))
	if _, err := Parse(file[keyEnd:]); !errors.Is(err, ErrNoKey) {
		t.Errorf("no private key: %v, want %v", err, ErrNoKey)
	}
	if _, err := Parse(file[:keyEnd]); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("no certificate: %v, want %v", err, ErrNoCertificate)
	}
	noRoot := &Credential{Key: one.Key, Certificate: one.Certificate}
	if err := noRoot.Validate(); !errors.Is(err, ErrNoAuthority) {
		t.Errorf("no authority certificate: %v, want %v", err, ErrNoAuthority)
	}
	if _, err := Parse([]byte(`not a credential`)); err == nil {
		t.Error("a file with nothing in it parsed")
	}
}

// TestCertificatesAreHeldToTheirPurpose keeps a credential from being presented as a
// webserver and a webserver's certificate from being presented as a credential.  Both are
// signed by the same authority, so only what each says it is for tells them apart.
func TestCertificatesAreHeldToTheirPurpose(t *testing.T) {
	a := newAuthority(t)
	roots := []*x509.Certificate{a.Certificate()}
	cred, _ := a.IssueCredential(uuid.New())
	srvID := uuid.New()
	srv, err := a.IssueServer(srvID)
	if err != nil {
		t.Fatal(err)
	}

	if err = VerifyServer(srv.Certificate, roots); err != nil {
		t.Errorf("a webserver certificate was refused as one: %v", err)
	}
	if id, err := ServerID(srv.Certificate); err != nil || id != srvID {
		t.Errorf("ServerID = %v, %v", id, err)
	}
	if err = VerifyServer(cred.Certificate, roots); !errors.Is(err, ErrNotServer) {
		t.Errorf("a credential presented as a webserver: %v, want %v", err, ErrNotServer)
	}
	if _, err = VerifyCredential(srv.Certificate, roots); !errors.Is(err, ErrNotCredential) {
		t.Errorf("a webserver certificate presented as a credential: %v, want %v", err, ErrNotCredential)
	}
	// the authority's own certificate is neither
	if _, err = VerifyCredential(a.Certificate(), roots); err == nil {
		t.Error("the authority certificate was accepted as a credential")
	}
}

// TestAnotherAuthorityIsRefused is the point of having an authority at all.
func TestAnotherAuthorityIsRefused(t *testing.T) {
	ours, theirs := newAuthority(t), newAuthority(t)
	cred, _ := theirs.IssueCredential(uuid.New())
	srv, _ := theirs.IssueServer(uuid.New())
	roots := []*x509.Certificate{ours.Certificate()}
	if _, err := VerifyCredential(cred.Certificate, roots); !errors.Is(err, ErrUntrusted) {
		t.Errorf("a credential from another authority: %v, want %v", err, ErrUntrusted)
	}
	if err := VerifyServer(srv.Certificate, roots); !errors.Is(err, ErrUntrusted) {
		t.Errorf("a webserver certificate from another authority: %v, want %v", err, ErrUntrusted)
	}
	if _, err := VerifyCredential(cred.Certificate, nil); !errors.Is(err, ErrUntrusted) {
		t.Errorf("no authorities at all: %v, want %v", err, ErrUntrusted)
	}
}

// TestAuthorityRoundTrip stores an authority and loads it again, which is what a webserver
// does across restarts: credentials issued before have to verify against it after.
func TestAuthorityRoundTrip(t *testing.T) {
	a := newAuthority(t)
	before, _ := a.IssueCredential(uuid.New())
	stored, err := a.PEM()
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadAuthority(stored)
	if err != nil {
		t.Fatal(err)
	}
	if b.Fingerprint() != a.Fingerprint() {
		t.Fatal("the authority changed across a store and load")
	}
	roots := []*x509.Certificate{b.Certificate()}
	if _, err = VerifyCredential(before.Certificate, roots); err != nil {
		t.Errorf("a credential issued before the reload no longer verifies: %v", err)
	}
	after, err := b.IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyCredential(after.Certificate, []*x509.Certificate{a.Certificate()}); err != nil {
		t.Errorf("a credential issued after the reload does not verify: %v", err)
	}
	if bytes.Contains(a.CertificatePEM(), []byte(`PRIVATE KEY`)) {
		t.Error("the public certificate PEM carries the key")
	}
	if _, err = LoadAuthority(a.CertificatePEM()); !errors.Is(err, ErrNoKey) {
		t.Errorf("an authority with no key loaded: %v", err)
	}
	// a credential file is not an authority
	file, _ := before.PEM()
	if _, err = LoadAuthority(file); err == nil {
		t.Error("a credential file loaded as an authority")
	}
}

// TestRegeneratingKeepsTheIDAndChangesTheKey is what a webserver relies on to make an old
// file stop working: same credential ID, different certificate.
func TestRegeneratingKeepsTheIDAndChangesTheKey(t *testing.T) {
	a := newAuthority(t)
	id := uuid.New()
	first, _ := a.IssueCredential(id)
	second, _ := a.IssueCredential(id)
	if first.Fingerprint() == second.Fingerprint() {
		t.Fatal("two issues for one ID share a fingerprint")
	}
	if first.Key.Equal(second.Key) {
		t.Fatal("two issues for one ID share a key")
	}
	for _, c := range []*Credential{first, second} {
		if got, err := CredentialID(c.Certificate); err != nil || got != id {
			t.Errorf("CredentialID = %v, %v, want %v", got, err, id)
		}
	}
	if _, err := a.IssueCredential(uuid.Nil()); err == nil {
		t.Error("a credential with no ID was issued")
	}
}

// redated signs cert again with a different start date and returns the result.  It is how
// a test gets a certificate whose start is ahead of this host's clock, which is what a good
// certificate looks like from a host whose clock is behind.
func redated(t *testing.T, cert, issuer *x509.Certificate, issuerKey *mldsa.PrivateKey, notBefore time.Time) *x509.Certificate {
	t.Helper()
	tpl := *cert
	tpl.NotBefore = notBefore
	parent := issuer
	if issuer == nil {
		parent = &tpl // self signed, the authority's own certificate
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, parent, cert.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestVerificationDoesNotConsultTheClock covers a host whose clock is behind.
//
// The certificates are dated ahead of this host, the authority by two days and what it
// issued by three, so to this host none of them has begun.  That is exactly what a good
// credential and a good webserver certificate look like from an ingester, or a webserver,
// whose clock is slow, and they have to be accepted: nothing here expires, so the dates
// carry no meaning and a wrong clock must not look like a bad credential.
func TestVerificationDoesNotConsultTheClock(t *testing.T) {
	a := newAuthority(t)
	cred, err := a.IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := a.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := redated(t, a.cert, nil, a.key, now.Add(48*time.Hour))
	credCert := redated(t, cred.Certificate, root, a.key, now.Add(72*time.Hour))
	srvCert := redated(t, srv.Certificate, root, a.key, now.Add(72*time.Hour))
	roots := []*x509.Certificate{root}

	// the test only means something if the stock check would have refused these
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err = srvCert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("a certificate dated three days ahead verified against the clock, the test proves nothing")
	}

	if err = VerifyServer(srvCert, roots); err != nil {
		t.Errorf("a host whose clock is behind refused a good webserver certificate: %v", err)
	}
	if id, err := VerifyCredential(credCert, roots); err != nil {
		t.Errorf("a host whose clock is behind refused a good credential: %v", err)
	} else if want, _ := CredentialID(cred.Certificate); id != want {
		t.Errorf("verified credential %v, want %v", id, want)
	}
	// an authority dated after what it issued is no different, a clock that was put right
	// between the two must not strand what was issued before
	late := redated(t, a.cert, nil, a.key, now.Add(96*time.Hour))
	if err = VerifyServer(srvCert, []*x509.Certificate{late}); err != nil {
		t.Errorf("a certificate dated before its authority was refused: %v", err)
	}

	// what makes a certificate good is unchanged: another authority's is still refused,
	// and so is one presented for the wrong purpose
	other := newAuthority(t)
	if err = VerifyServer(srvCert, []*x509.Certificate{other.Certificate()}); !errors.Is(err, ErrUntrusted) {
		t.Errorf("another authority's webserver certificate: %v, want %v", err, ErrUntrusted)
	}
	if _, err = VerifyCredential(srvCert, roots); !errors.Is(err, ErrNotCredential) {
		t.Errorf("a webserver certificate presented as a credential: %v, want %v", err, ErrNotCredential)
	}
}

// TestCertificatesDoNotRecordTheIssuersClock checks that every certificate carries the one
// fixed start date and no expiry.  A start taken from the issuing host's clock is what a
// host with a slower clock, running a build that still compares dates, refuses.
func TestCertificatesDoNotRecordTheIssuersClock(t *testing.T) {
	a := newAuthority(t)
	cred, err := a.IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := a.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	for name, cert := range map[string]*x509.Certificate{
		`the authority`: a.Certificate(), `a credential`: cred.Certificate, `a webserver certificate`: srv.Certificate,
	} {
		if !cert.NotBefore.Equal(validFrom) {
			t.Errorf("%s starts at %v, want the fixed %v", name, cert.NotBefore, validFrom)
		}
		if !cert.NotAfter.Equal(noExpiry) {
			t.Errorf("%s ends at %v, want %v", name, cert.NotAfter, noExpiry)
		}
	}
}
