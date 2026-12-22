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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

// The fixtures every test here authenticates with.  They are made once: generating an
// authority and issuing from it is a handful of ML-DSA key generations and signatures,
// which is cheap but not free, and nothing about them is changed by being used.
//
// testIdentity is what the webserver proves itself with and testCredential is what a
// client holds, both from testAuthority, which is how a real deployment is laid out.  A
// test that needs a peer that does not belong mints one with the helpers below.
var (
	testAuthority  *identity.Authority
	testIdentity   *identity.Credential // the webserver's certificate
	testCredential *identity.Credential // an ingester credential
)

func init() {
	var err error
	if testAuthority, err = identity.NewAuthority(); err != nil {
		panic(fmt.Sprintf("failed to generate the test authority: %v", err))
	}
	if testIdentity, err = testAuthority.IssueServer(uuid.New()); err != nil {
		panic(fmt.Sprintf("failed to issue the test webserver identity: %v", err))
	}
	if testCredential, err = testAuthority.IssueCredential(uuid.New()); err != nil {
		panic(fmt.Sprintf("failed to issue the test credential: %v", err))
	}
}

// newCredential issues another credential from the test authority, with an ID of its own.
// The test server accepts it exactly as it accepts testCredential.
func newCredential(t *testing.T) *identity.Credential {
	t.Helper()
	c, err := testAuthority.IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newServerIdentity issues another webserver certificate from the test authority.  A
// client holding testCredential accepts it exactly as it accepts testIdentity.
func newServerIdentity(t *testing.T) *identity.Credential {
	t.Helper()
	c, err := testAuthority.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// foreign is a second deployment: an authority that has nothing to do with the test
// authority, a webserver identity from it and a credential from it.  Everything in it is
// well formed and correctly signed, it is simply somebody else's.
type foreign struct {
	authority  *identity.Authority
	identity   *identity.Credential
	credential *identity.Credential
}

func newForeign(t *testing.T) (f foreign) {
	t.Helper()
	var err error
	if f.authority, err = identity.NewAuthority(); err != nil {
		t.Fatal(err)
	}
	if f.identity, err = f.authority.IssueServer(uuid.New()); err != nil {
		t.Fatal(err)
	}
	if f.credential, err = f.authority.IssueCredential(uuid.New()); err != nil {
		t.Fatal(err)
	}
	return
}

// credentialID is the ID a credential's certificate was issued for.
func credentialID(t *testing.T, c *identity.Credential) uuid.UUID {
	t.Helper()
	id, err := identity.CredentialID(c.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// wireViews is everything that can be read out of captured payloads without a key.
//
// A substring search of the payloads alone is not enough to say something stayed private.
// Byte fields travel as base64 inside JSON, and the client's response is a base64 field
// whose content, were it ever sent unsealed, would itself be JSON with base64 fields in
// it.  So each payload is returned as it is, and every JSON string in it is also returned
// decoded, and what it decodes to is walked the same way.
func wireViews(payloads ...string) (views [][]byte) {
	for _, p := range payloads {
		views = appendViews(views, []byte(p), 0)
	}
	return
}

func appendViews(views [][]byte, b []byte, depth int) [][]byte {
	views = append(views, b)
	if depth > 4 {
		return views
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return views
	}
	var walk func(any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for _, e := range tv {
				walk(e)
			}
		case []any:
			for _, e := range tv {
				walk(e)
			}
		case string:
			views = append(views, []byte(tv))
			if dec, err := base64.StdEncoding.DecodeString(tv); err == nil && len(dec) > 0 {
				views = appendViews(views, dec, depth+1)
			}
		}
	}
	walk(v)
	return views
}

// inViews reports whether a probe is readable in any view.
func inViews(views [][]byte, probe []byte) bool {
	for _, v := range views {
		if bytes.Contains(v, probe) {
			return true
		}
	}
	return false
}

// TestWireViewsSeeThroughEncodings guards the guard.  The tests that say a certificate, an
// ID or a class never crosses the wire are only as good as the search, so this hands the
// search a client response that was not sealed at all and requires it to find everything
// in it.
func TestWireViewsSeeThroughEncodings(t *testing.T) {
	id := uuid.New()
	ci := clientIdentity{
		Certificate: testCredential.Certificate.Raw,
		ID:          id,
		Class:       `CANARY-CLASS`,
		Signature:   []byte(`CANARY-SIGNATURE`),
	}
	inner, err := json.Marshal(ci)
	if err != nil {
		t.Fatal(err)
	}
	outer, err := json.Marshal(clientResponse{Sealed: inner})
	if err != nil {
		t.Fatal(err)
	}
	// the premise: none of it is findable in the payload as sent
	for _, probe := range [][]byte{ci.Certificate, []byte(id.String()), []byte(ci.Class)} {
		if bytes.Contains(outer, probe) {
			t.Fatal(`the payload is readable as it is, this test proves nothing about decoding`)
		}
	}
	views := wireViews(string(outer))
	for name, probe := range map[string][]byte{
		`certificate`: ci.Certificate,
		`ID`:          []byte(id.String()),
		`class`:       []byte(ci.Class),
		`signature`:   ci.Signature,
	} {
		if !inViews(views, probe) {
			t.Errorf("the %s of an unsealed response was not found, the capture tests cannot see it either", name)
		}
	}
	if inViews(views, []byte(`NOT-IN-THERE`)) {
		t.Error(`found something that was never sent`)
	}
}
