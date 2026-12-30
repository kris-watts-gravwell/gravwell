/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// These cover the credentials panel: the pages an operator creates, replaces, withdraws
// and deletes a credential from, and the one time its file is shown.

// offeredFile is a credential file as a create or regenerate response offers it, both
// ways the page does: the text in the box, and the download link.
type offeredFile struct {
	text []byte // what the textarea holds
	link []byte // what the download link's data URL decodes to
	name string // the file name the link offers
}

// attrOf reads one attribute out of a tag, decoded the way a browser decodes it.
func attrOf(t *testing.T, tag, name string) string {
	t.Helper()
	marker := ` ` + name + `="`
	i := strings.Index(tag, marker)
	if i < 0 {
		t.Fatalf("no %s attribute in %s", name, tag)
	}
	rest := tag[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		t.Fatalf("unterminated %s attribute in %s", name, tag)
	}
	return html.UnescapeString(rest[:j])
}

// offered pulls the credential file out of a response.  ok is false when the response
// offers none, which is what a refusal looks like.
func offered(t *testing.T, body string) (of offeredFile, ok bool) {
	t.Helper()
	const dataURL = `data:application/x-pem-file;base64,`
	i := strings.Index(body, `<textarea`)
	k := strings.Index(body, `id="credential-download"`)
	if i < 0 && k < 0 {
		return of, false
	} else if i < 0 || k < 0 {
		t.Fatalf("the response offers the file one way and not the other:\n%s", body)
	}

	// the box
	open := strings.Index(body[i:], `>`)
	end := strings.Index(body[i:], `</textarea>`)
	if open < 0 || end < open {
		t.Fatalf("the textarea is not closed:\n%s", body)
	}
	of.text = []byte(html.UnescapeString(body[i+open+1 : i+end]))

	// the link: the whole tag around the id
	start := strings.LastIndex(body[:k], `<a `)
	stop := strings.Index(body[k:], `>`)
	if start < 0 || stop < 0 {
		t.Fatalf("the download link is not a link:\n%s", body)
	}
	tag := body[start : k+stop+1]
	of.name = attrOf(t, tag, `download`)
	href := attrOf(t, tag, `href`)
	if !strings.HasPrefix(href, dataURL) {
		t.Fatalf("the download link goes to %.60q, want a %s URL", href, dataURL)
	}
	// a data URL is still a URL, anything the page percent encoded decodes here
	payload, err := url.PathUnescape(strings.TrimPrefix(href, dataURL))
	if err != nil {
		t.Fatalf("the download link's data URL does not decode: %v", err)
	}
	if of.link, err = base64.StdEncoding.DecodeString(payload); err != nil {
		t.Fatalf("the download link's data URL is not base64: %v", err)
	}
	return of, true
}

// download makes a credential the way an operator does, on the page, and returns the file
// the page handed over.
func (h *harness) download(t *testing.T, name string) testCred {
	t.Helper()
	code, body, _ := h.post(t, `/ui/credentials/create`, url.Values{`name`: {name}})
	if code != http.StatusOK {
		t.Fatalf("POST /ui/credentials/create = %d: %s", code, body)
	}
	of, ok := offered(t, body)
	if !ok {
		t.Fatalf("creating %q offered no file:\n%s", name, body)
	}
	return parseCred(t, of.text)
}

// record finds a credential's record by name.
func (h *harness) record(t *testing.T, name string) CredentialRecord {
	t.Helper()
	var found []CredentialRecord
	for _, rec := range h.creds.List() {
		if rec.Name == name {
			found = append(found, rec)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d credentials are named %q, want 1", len(found), name)
	}
	return found[0]
}

// credRow is the part of the credentials panel that draws one credential.
func credRow(t *testing.T, panel string, id uuid.UUID) string {
	t.Helper()
	for _, row := range strings.Split(panel, `<div class="row cred">`)[1:] {
		// the form to make a new one follows the last row and is not part of it
		if i := strings.Index(row, `<form`); i >= 0 {
			row = row[:i]
		}
		if strings.Contains(row, `/ui/credentials/regenerate?id=`+id.String()) {
			return row
		}
	}
	t.Fatalf("credential %v is not in the panel:\n%s", id, panel)
	return ``
}

// TestUICreateCredential walks creating a credential on the page through to an ingester
// connecting with it.  The response is the only time the file exists outside the
// operator's hands, so it is checked for being usable, for being the same file both ways
// it is offered, for matching what the server recorded, and for not being left in a cache.
func TestUICreateCredential(t *testing.T) {
	h := newHarness(t)
	code, body, hdr := h.post(t, `/ui/credentials/create`, url.Values{`name`: {`edge-fleet`}})
	if code != http.StatusOK {
		t.Fatalf("POST /ui/credentials/create = %d: %s", code, body)
	}
	if cc := hdr.Get(`Cache-Control`); !slices.Contains(strings.Split(strings.ReplaceAll(cc, ` `, ``), `,`), `no-store`) {
		t.Errorf("the response carrying a private key has Cache-Control %q, want no-store", cc)
	}
	if !strings.Contains(hdr.Get(`X-Refresh`), `#credentials`) {
		t.Errorf("creating a credential does not refresh the credentials panel: X-Refresh %q", hdr.Get(`X-Refresh`))
	}
	of, ok := offered(t, body)
	if !ok {
		t.Fatalf("the response offers no credential file:\n%s", body)
	}
	if !bytes.Equal(of.text, of.link) {
		t.Errorf("the file in the box and the file behind the download link differ:\n%s\n%s", of.text, of.link)
	}
	if of.name != `ingester-credential-edge-fleet.pem` {
		t.Errorf("the download is offered as %q", of.name)
	}

	// it is a credential an ingester can load, from this server's authority
	cred, err := identity.Parse(of.text)
	if err != nil {
		t.Fatalf("the file the page handed over is not a usable credential: %v\n%s", err, of.text)
	}
	if len(cred.Roots) != 1 || !cred.Roots[0].Equal(h.creds.Authority().Certificate()) {
		t.Error("the file does not carry this server's authority certificate as the one to trust")
	}
	id, err := identity.VerifyCredential(cred.Certificate, []*x509.Certificate{h.creds.Authority().Certificate()})
	if err != nil {
		t.Fatalf("the file's certificate is not a credential from this server's authority: %v", err)
	}

	// and it is the one on record, by ID and by fingerprint
	rec := h.record(t, `edge-fleet`)
	if rec.ID != id {
		t.Errorf("the file is for credential %v, the record is %v", id, rec.ID)
	}
	if rec.Fingerprint != cred.Fingerprint() {
		t.Errorf("the record's fingerprint is %s, the file's is %s", rec.Fingerprint, cred.Fingerprint())
	}
	if !strings.Contains(body, cred.Fingerprint()) {
		t.Error("the page does not show the fingerprint of the file it handed over")
	}
	if rec.Revoked() {
		t.Error("a new credential is revoked")
	}

	// an ingester holding it connects, and is handed what is bound to it
	rd := h.put(t, `beat`, rec.ID)
	sp := h.spyOn(t, parseCred(t, of.text), uuid.New(), `edge`)
	if got := polled(t, sp.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{rd.UUID}) {
		t.Errorf("the ingester on the new credential was handed %v, want %v", got, rd.UUID)
	}

	// the file was shown once: nothing the server serves afterwards has the key in it
	keys := privateKeys(of.text)
	if len(keys) != 1 {
		t.Fatalf("the file holds %d private keys, want 1", len(keys))
	}
	for _, pth := range []string{`/`, `/ui/credentials`, `/ui/authority.pem`, `/ui/ingesters`, `/ui/runners`, `/ui/edit?uuid=` + rd.UUID.String()} {
		code, page := h.get(t, pth)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d", pth, code)
		}
		if strings.Contains(page, `PRIVATE KEY`) {
			t.Errorf("GET %s serves a private key", pth)
		}
		for _, mark := range keyMarks(t, keys[0]) {
			if strings.Contains(page, mark) {
				t.Errorf("GET %s serves the credential's private key", pth)
				break
			}
		}
	}

	// a name that is taken, however it is typed, or that is no name at all, is refused
	// and makes nothing
	count := len(h.creds.List())
	for _, name := range []string{`edge-fleet`, `EDGE-fleet`, `  edge-fleet `, ``, " \t "} {
		code, body, _ = h.post(t, `/ui/credentials/create`, url.Values{`name`: {name}})
		if code != http.StatusOK {
			t.Errorf("name %q: status %d, the UI should render the refusal", name, code)
		}
		if !strings.Contains(body, `class="note bad"`) {
			t.Errorf("name %q was not refused:\n%s", name, body)
		}
		if _, ok = offered(t, body); ok || strings.Contains(body, `PRIVATE KEY`) {
			t.Errorf("name %q was handed a credential file", name)
		}
		if n := len(h.creds.List()); n != count {
			t.Fatalf("name %q left %d credentials on record, want the %d there were", name, n, count)
		}
	}
	// no name field at all is the empty name
	if _, body, _ = h.post(t, `/ui/credentials/create`, url.Values{}); !strings.Contains(body, `class="note bad"`) || len(h.creds.List()) != count {
		t.Errorf("a create with no name was not refused:\n%s", body)
	}
}

// TestUISaveRequiresACredential covers the runner form.  A runner bound to no credential
// would be stored and reach nobody, and one bound to a credential that does not exist
// could never be delivered, so the save refuses both where the operator can see why.
func TestUISaveRequiresACredential(t *testing.T) {
	h := newHarness(t)
	h.register(t, proto(t))
	gone := newCred(t, h.creds, `gone`)
	if err := h.creds.Delete(gone.ID); err != nil {
		t.Fatal(err)
	}

	// a new runner's form is for one credential, the one its kind was picked under, and
	// carries it: there is no form without one, and none for one that does not exist
	_, body := h.get(t, h.newForm(`testplugin`))
	if !strings.Contains(body, `<input type="hidden" name="credential" value="`+h.cred.ID.String()+`">`) {
		t.Errorf("the runner form does not carry the credential it was drawn for:\n%s", body)
	}
	if !strings.Contains(body, `<span class="fixed">default</span>`) {
		t.Errorf("the runner form does not say which credential it is for:\n%s", body)
	}
	if strings.Contains(body, gone.ID.String()) {
		t.Error("the runner form offers a deleted credential")
	}
	for name, pth := range map[string]string{
		`no credential`:                  `/ui/new?kind=testplugin`,
		`a credential that is not an ID`: `/ui/new?kind=testplugin&credential=default`,
		`a deleted credential`:           h.newFormFor(`testplugin`, gone.ID),
		`a credential nobody created`:    h.newFormFor(`testplugin`, uuid.New()),
	} {
		if _, body = h.get(t, pth); !strings.Contains(body, `class="note bad"`) || !strings.Contains(body, `credential`) || strings.Contains(body, `<form`) {
			t.Errorf("%s: a runner form was drawn:\n%s", name, body)
		}
	}

	id := uuid.New()
	base := func() url.Values {
		f := url.Values{}
		f.Set(`kind`, `testplugin`)
		f.Set(`uuid`, id.String())
		f.Set(`name`, `prod`)
		f.Set(`var.Tag-Name`, `testtag`)
		return f
	}
	with := func(credential string) url.Values {
		f := base()
		f.Set(`credential`, credential)
		return f
	}
	// h.post, not h.save: these are about what the form carries
	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{`no credential field`, base()},
		{`an empty credential`, with(``)},
		{`a credential that is not an ID`, with(`default`)},
		{`the nil credential`, with(uuid.Nil().String())},
		{`a credential nobody created`, with(uuid.New().String())},
		{`a deleted credential`, with(gone.ID.String())},
	} {
		code, body, _ := h.post(t, `/ui/save`, tc.form)
		if code != http.StatusOK {
			t.Errorf("%s: status %d, the UI should render the refusal", tc.name, code)
		}
		if !strings.Contains(body, `class="note bad"`) || !strings.Contains(body, `credential`) || strings.Contains(body, `Saved`) {
			t.Errorf("%s: the save was not refused over the credential:\n%s", tc.name, body)
		}
		if runners, _ := h.store.Runners(); len(runners) != 0 {
			t.Fatalf("%s: a refused save stored %+v", tc.name, runners)
		}
	}

	// the same form naming a credential that exists is saved, bound to it
	code, body, _ := h.post(t, `/ui/save`, with(h.cred.ID.String()))
	if code != http.StatusOK || !strings.Contains(body, `Saved`) {
		t.Fatalf("a save naming a credential was refused: %d\n%s", code, body)
	}
	stored, err := h.store.Runner(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.CredentialID != h.cred.ID {
		t.Errorf("the runner is bound to %v, want %v", stored.CredentialID, h.cred.ID)
	}
	// and the form comes back with it picked, so saving again does not move the runner
	_, body = h.get(t, `/ui/edit?uuid=`+id.String())
	if !strings.Contains(body, `<option value="`+h.cred.ID.String()+`" selected>default</option>`) {
		t.Errorf("the edit form does not show the credential the runner is bound to:\n%s", body)
	}
}

// TestUIDeleteCredential covers deleting a credential.  While a runner is bound to it the
// delete is refused, or that runner would be left bound to nothing and reach nobody with
// no sign of why.  Once nothing is, it goes: its sessions are closed, its file is
// worthless, and the ingester records filed under it are removed, while the same UUID's
// record under another credential stays.
func TestUIDeleteCredential(t *testing.T) {
	h := newHarness(t)
	doomed := h.download(t, `doomed`)
	rd := h.put(t, `beat`, doomed.ID)
	// one UUID on both credentials, each registering under its own
	id := uuid.New()
	s := h.dialWith(t, doomed, id, `edge`, nil)
	other := h.dialWith(t, h.cred, id, `edge`, nil)
	for _, sess := range []*rpc.Session{s, other} {
		if err := register(sess, testerKind); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, `the sessions to be tracked`, func() bool { return len(h.api().Connected()) == 2 })
	doomedKey := server.IngesterKey{UUID: id, Credential: doomed.ID}
	del := `/ui/credentials/delete?id=` + doomed.ID.String()

	code, body, _ := h.post(t, del, nil)
	if code != http.StatusOK {
		t.Fatalf("POST %s = %d", del, code)
	}
	if !strings.Contains(body, `class="note bad"`) || !strings.Contains(body, `1 runner still bound`) {
		t.Errorf("deleting a credential a runner is bound to was not refused:\n%s", body)
	}
	if _, err := h.creds.Get(doomed.ID); err != nil {
		t.Fatalf("the refused delete removed the credential: %v", err)
	}
	alive(t, s, `a session on the credential, after a refused delete,`)

	// a delete that names nothing, or nothing that exists, changes nothing
	count := len(h.creds.List())
	for _, pth := range []string{`/ui/credentials/delete`, `/ui/credentials/delete?id=nope`, `/ui/credentials/delete?id=` + uuid.New().String()} {
		if _, body, _ = h.post(t, pth, nil); !strings.Contains(body, `class="note bad"`) {
			t.Errorf("POST %s was not refused:\n%s", pth, body)
		}
		if n := len(h.creds.List()); n != count {
			t.Fatalf("POST %s left %d credentials, want %d", pth, n, count)
		}
	}

	if err := h.store.DeleteRunner(rd.UUID); err != nil {
		t.Fatal(err)
	}
	code, body, hdr := h.post(t, del, nil)
	if code != http.StatusOK || !strings.Contains(body, `class="note ok"`) || !strings.Contains(body, `Deleted`) {
		t.Fatalf("deleting a credential nothing is bound to was refused: %d\n%s", code, body)
	}
	if !strings.Contains(body, `1 session closed`) {
		t.Errorf("the delete does not say it closed the session on the credential:\n%s", body)
	}
	if !strings.Contains(hdr.Get(`X-Refresh`), `#credentials`) {
		t.Errorf("deleting a credential does not refresh the credentials panel: X-Refresh %q", hdr.Get(`X-Refresh`))
	}
	if _, err := h.creds.Get(doomed.ID); !errors.Is(err, server.ErrNotFound) {
		t.Errorf("the credential is still on record after the delete: %v", err)
	}
	ended(t, s, `a session on the deleted credential`)
	h.refused(t, doomed, `an ingester holding a deleted credential`)
	if _, panel := h.get(t, `/ui/credentials`); strings.Contains(panel, `doomed`) || strings.Contains(panel, doomed.ID.String()) {
		t.Errorf("the deleted credential is still listed:\n%s", panel)
	}
	// what was registered under it is gone, and what the same UUID registered under the
	// other credential is not
	if kinds, err := h.store.IngesterKinds(doomedKey); err != nil {
		t.Fatal(err)
	} else if len(kinds) != 0 {
		t.Errorf("the deleted credential's record still registers %v", kinds)
	}
	if kinds, err := h.store.IngesterKinds(h.key(id)); err != nil {
		t.Fatal(err)
	} else if len(kinds) != 1 {
		t.Errorf("deleting one credential took the other credential's record, it registers %v", kinds)
	}
	if ings, err := h.store.Ingesters(); err != nil {
		t.Fatal(err)
	} else if len(ings) != 1 || ings[0].Credential != h.cred.ID {
		t.Errorf("after the delete the ingester records are %+v, want only the one on the other credential", ings)
	}

	// none of which touched the other credential
	alive(t, other, `a session on another credential`)
	h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	// and it cannot be deleted twice
	if _, body, _ = h.post(t, del, nil); !strings.Contains(body, `class="note bad"`) {
		t.Errorf("deleting a credential that is gone was not refused:\n%s", body)
	}
}

// TestUIRevokeAndRegenerate covers the two buttons that withdraw a file.  Both change the
// record and then close what is connected, so an ingester is cut off when the operator
// clicks and not at its next call.  Regenerating hands over the new file the same one
// time way creating does.
func TestUIRevokeAndRegenerate(t *testing.T) {
	h := newHarness(t)
	first := h.download(t, `fleet`)
	rd := h.put(t, `beat`, first.ID)
	other := h.dialWith(t, h.cred, uuid.New(), `edge`, nil)
	s := h.dialWith(t, first, uuid.New(), `edge`, nil)
	waitFor(t, `the sessions to be tracked`, func() bool { return len(h.api().Connected()) == 2 })

	// revoke
	code, body, _ := h.post(t, `/ui/credentials/revoke?id=`+first.ID.String(), nil)
	if code != http.StatusOK || !strings.Contains(body, `class="note ok"`) || !strings.Contains(body, `1 session closed`) {
		t.Fatalf("revoking did not report closing the session: %d\n%s", code, body)
	}
	ended(t, s, `a session on a credential revoked on the page`)
	h.refused(t, first, `an ingester holding a credential revoked on the page`)
	if !h.record(t, `fleet`).Revoked() {
		t.Error("the record is not revoked")
	}
	if _, err := h.store.Runner(rd.UUID); err != nil {
		t.Errorf("revoking the credential lost the runner bound to it: %v", err)
	}

	// regenerate: a new file, the same credential, no longer revoked
	code, body, hdr := h.post(t, `/ui/credentials/regenerate?id=`+first.ID.String(), nil)
	if code != http.StatusOK || !strings.Contains(body, `Regenerated`) {
		t.Fatalf("regenerating was refused: %d\n%s", code, body)
	}
	if cc := hdr.Get(`Cache-Control`); !strings.Contains(cc, `no-store`) {
		t.Errorf("the response carrying a private key has Cache-Control %q, want no-store", cc)
	}
	of, ok := offered(t, body)
	if !ok {
		t.Fatalf("regenerating offered no file:\n%s", body)
	}
	if !bytes.Equal(of.text, of.link) {
		t.Error("the file in the box and the file behind the download link differ")
	}
	second := parseCred(t, of.text)
	rec := h.record(t, `fleet`)
	if second.ID != first.ID || rec.ID != first.ID {
		t.Fatalf("regenerating changed the credential: file %v, record %v, was %v", second.ID, rec.ID, first.ID)
	}
	if rec.Revoked() {
		t.Error("regenerating left the credential revoked")
	}
	if rec.Fingerprint != second.Cred.Fingerprint() || rec.Fingerprint == first.Cred.Fingerprint() {
		t.Errorf("the record's fingerprint %s is not the new file's %s", rec.Fingerprint, second.Cred.Fingerprint())
	}
	h.refused(t, first, `an ingester holding the file from before the regeneration`)
	sp := h.spyOn(t, second, uuid.New(), `edge`)
	if got := polled(t, sp.sess, dynamic.RunnerQuery{Kinds: []string{testerKind}}); !slices.Equal(got, []uuid.UUID{rd.UUID}) {
		t.Errorf("the ingester on the regenerated credential was handed %v, want %v", got, rd.UUID)
	}

	// regenerate again with that ingester connected: it is closed there and then
	waitFor(t, `the session on the new file to be tracked`, func() bool { return len(h.api().Connected()) == 2 })
	if _, body, _ = h.post(t, `/ui/credentials/regenerate?id=`+first.ID.String(), nil); !strings.Contains(body, `1 session on it was closed`) {
		t.Errorf("regenerating does not say it closed the session on the old file:\n%s", body)
	}
	ended(t, sp.sess, `a session on the file from before a regeneration on the page`)
	h.refused(t, second, `an ingester holding the file from before the second regeneration`)

	// a credential that does not exist is not revoked or regenerated into being
	count := len(h.creds.List())
	for _, pth := range []string{
		`/ui/credentials/revoke`, `/ui/credentials/revoke?id=` + uuid.New().String(),
		`/ui/credentials/regenerate`, `/ui/credentials/regenerate?id=` + uuid.New().String(),
	} {
		_, body, _ = h.post(t, pth, nil)
		if !strings.Contains(body, `class="note bad"`) {
			t.Errorf("POST %s was not refused:\n%s", pth, body)
		}
		if _, ok = offered(t, body); ok {
			t.Errorf("POST %s was handed a credential file", pth)
		}
	}
	if n := len(h.creds.List()); n != count {
		t.Errorf("%d credentials on record, want the %d there were", n, count)
	}
	alive(t, other, `a session on a credential none of this touched`)
}

// TestAuthorityCertificateIsServedWithoutItsKey covers the one piece of the authority
// that is public.  The certificate is what a credential file tells an ingester to trust;
// the key beside it in the server's own storage signs credentials and must never leave.
func TestAuthorityCertificateIsServedWithoutItsKey(t *testing.T) {
	h := newHarness(t)
	resp, err := http.Get(h.ts.URL + `/ui/authority.pem`)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ui/authority.pem = %d", resp.StatusCode)
	}
	if cd := resp.Header.Get(`Content-Disposition`); !strings.Contains(cd, `attachment`) || !strings.Contains(cd, `.pem`) {
		t.Errorf("the certificate is not offered as a .pem download: Content-Disposition %q", cd)
	}

	// exactly one block, a certificate, and nothing else in the response
	blk, rest := pem.Decode(body)
	if blk == nil {
		t.Fatalf("the response is not PEM:\n%s", body)
	}
	if blk.Type != `CERTIFICATE` {
		t.Fatalf("the response holds a %s", blk.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("the response holds more than the certificate:\n%s", rest)
	}
	if !bytes.Equal(blk.Bytes, h.creds.Authority().Certificate().Raw) {
		t.Error("the certificate served is not the authority's")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !cert.IsCA {
		t.Error("the certificate served is not an authority certificate")
	}
	// it is the one a credential file carries, and the one whose fingerprint is shown
	if !h.cred.Cred.Roots[0].Equal(cert) {
		t.Error("the certificate served is not the one a credential file says to trust")
	}
	if _, panel := h.get(t, `/ui/credentials`); !strings.Contains(panel, identity.Fingerprint(cert)) {
		t.Errorf("the panel does not show the fingerprint of the certificate it links to:\n%s", panel)
	}

	// and no key: none at all, and in particular not the authority's
	if len(privateKeys(body)) != 0 || bytes.Contains(body, []byte(`PRIVATE KEY`)) {
		t.Fatal("the authority's certificate is served with a private key")
	}
	authPEM, err := h.creds.Authority().PEM()
	if err != nil {
		t.Fatal(err)
	}
	keys := privateKeys(authPEM)
	if len(keys) != 1 {
		t.Fatalf("the authority holds %d private keys", len(keys))
	}
	for _, pth := range []string{`/ui/authority.pem`, `/ui/credentials`, `/`} {
		_, page := h.get(t, pth)
		for _, mark := range keyMarks(t, keys[0]) {
			if strings.Contains(page, mark) {
				t.Errorf("GET %s serves the authority's private key", pth)
				break
			}
		}
	}
}

// TestCredentialsPanel covers the list an operator reads to know what is in service: each
// credential by name, whether it is revoked, and how much hangs off it.
func TestCredentialsPanel(t *testing.T) {
	h := newHarness(t)
	if _, body := h.get(t, `/`); !strings.Contains(body, `hx-get="/ui/credentials"`) {
		t.Error("the page does not wire up the credentials panel")
	}
	standing := newCred(t, h.creds, `standing`)
	withdrawn := newCred(t, h.creds, `withdrawn`)
	if err := h.creds.Revoke(withdrawn.ID); err != nil {
		t.Fatal(err)
	}
	h.put(t, `beat`, standing.ID)
	h.spyOn(t, standing, uuid.New(), `edge`)
	waitFor(t, `the session to be tracked`, func() bool { return len(h.api().Connected()) == 1 })

	code, panel := h.get(t, `/ui/credentials`)
	if code != http.StatusOK {
		t.Fatalf("GET /ui/credentials = %d", code)
	}
	for _, want := range []string{
		identity.Algorithm,
		h.creds.Authority().Fingerprint(),
		`href="/ui/authority.pem"`,
		`hx-post="/ui/credentials/create"`,
	} {
		if !strings.Contains(panel, want) {
			t.Errorf("the panel is missing %q:\n%s", want, panel)
		}
	}
	if strings.Contains(panel, `PRIVATE KEY`) {
		t.Error("the panel carries a private key")
	}

	const revokedChip = `<span class="chip off">revoked</span>`
	row := credRow(t, panel, standing.ID)
	for _, want := range []string{
		`standing`,
		h.record(t, `standing`).Fingerprint,
		`1 runner &middot; 1 ingester &middot; 1 connected`,
		`class="dot on"`,
		`/ui/credentials/revoke?id=` + standing.ID.String(),
		`/ui/credentials/delete?id=` + standing.ID.String(),
	} {
		if !strings.Contains(row, want) {
			t.Errorf("the row for a credential in service is missing %q:\n%s", want, row)
		}
	}
	if strings.Contains(row, revokedChip) || strings.Contains(row, `title="revoked"`) {
		t.Errorf("a credential in service is shown as revoked:\n%s", row)
	}

	row = credRow(t, panel, withdrawn.ID)
	for _, want := range []string{
		`withdrawn`,
		revokedChip,
		`title="revoked"`,
		`0 runners &middot; 0 ingesters &middot; 0 connected`,
		`class="dot off"`,
	} {
		if !strings.Contains(row, want) {
			t.Errorf("the row for a revoked credential is missing %q:\n%s", want, row)
		}
	}
	if strings.Contains(row, `/ui/credentials/revoke`) {
		t.Errorf("a revoked credential is offered for revoking again:\n%s", row)
	}

	// the harness's own is there as well, and nobody is on it
	if row = credRow(t, panel, h.cred.ID); !strings.Contains(row, `default`) || strings.Contains(row, revokedChip) || !strings.Contains(row, `0 connected`) {
		t.Errorf("the row for the third credential is wrong:\n%s", row)
	}

	// the state shown follows the record
	if err := h.creds.Revoke(standing.ID); err != nil {
		t.Fatal(err)
	}
	_, panel = h.get(t, `/ui/credentials`)
	if row = credRow(t, panel, standing.ID); !strings.Contains(row, revokedChip) {
		t.Errorf("a credential revoked since the panel was drawn is not shown as revoked:\n%s", row)
	}
	// and the runner form warns about it too.  A revoked credential keeps its
	// registrations, so its kinds are still offered and a form can still be drawn for it.
	if err := h.store.ReplaceKinds(server.IngesterKey{UUID: uuid.New(), Credential: standing.ID}, `edge`,
		[]dynamic.RunnerDefinition{proto(t)}); err != nil {
		t.Fatal(err)
	}
	if _, form := h.get(t, h.newFormFor(`testplugin`, standing.ID)); !strings.Contains(form, `<span class="fixed">standing (revoked)</span>`) {
		t.Errorf("the runner form does not mark a revoked credential:\n%s", form)
	}
}

// safeFileName is what a download may be offered as: nothing a browser or a shell could
// read as a path, an option or markup.
var safeFileName = regexp.MustCompile(`^ingester-credential-[A-Za-z0-9_-]+\.pem$`)

// TestCredentialNamesAreEscaped covers a credential's name, which is whatever an operator
// typed and is drawn in markup, in attributes, and into a file name.  It is escaped
// everywhere it is shown, and the file name is built only from characters that are safe.
func TestCredentialNamesAreEscaped(t *testing.T) {
	const name = `<script>alert(1)</script>"'`
	const escaped = `&lt;script&gt;alert(1)&lt;/script&gt;&#34;&#39;`
	h := newHarness(t)
	h.register(t, proto(t))

	// markup shows the name escaped and never raw.  The quotes matter as much as the
	// tag: the name sits inside attributes on the panel.
	shown := func(where, page string) {
		t.Helper()
		if !strings.Contains(page, escaped) {
			t.Errorf("%s does not show the name escaped:\n%s", where, page)
		}
		for _, raw := range []string{`<script>alert`, `</script>"`, `&lt;/script&gt;"`, `&#34;'`} {
			if strings.Contains(page, raw) {
				t.Errorf("%s carries the name unescaped, found %q:\n%s", where, raw, page)
			}
		}
	}

	code, body, _ := h.post(t, `/ui/credentials/create`, url.Values{`name`: {name}})
	if code != http.StatusOK {
		t.Fatalf("POST /ui/credentials/create = %d", code)
	}
	of, ok := offered(t, body)
	if !ok {
		t.Fatalf("creating the credential offered no file:\n%s", body)
	}
	// the name is kept as typed, it is the drawing of it that has to be careful
	rec := h.record(t, name)
	cred := parseCred(t, of.text)
	if cred.ID != rec.ID {
		t.Fatalf("the file is for %v, the record is %v", cred.ID, rec.ID)
	}
	shown(`the create response`, body)
	if !safeFileName.MatchString(of.name) {
		t.Errorf("the download is offered as %q", of.name)
	}
	if !strings.Contains(body, `Credential-File=/opt/gravwell/etc/`+of.name) {
		t.Errorf("the configuration hint does not name the file the download is offered as:\n%s", body)
	}

	_, panel := h.get(t, `/ui/credentials`)
	shown(`the credentials panel`, panel)
	// its ingesters register a kind, so the name is drawn in the kinds panel, on a new
	// runner's form and in the picker of an existing runner's
	h.registerAs(t, cred, proto(t))
	_, kinds := h.get(t, `/ui/kinds`)
	shown(`the kinds panel`, kinds)
	_, form := h.get(t, h.newFormFor(`testplugin`, rec.ID))
	shown(`the runner form`, form)
	saved := url.Values{`kind`: {`testplugin`}, `uuid`: {uuid.New().String()}, `name`: {`prod`}, `credential`: {rec.ID.String()}}
	if _, form, _ = h.post(t, `/ui/save`, saved); !strings.Contains(form, `Saved`) {
		t.Fatalf("a runner on the credential was not saved:\n%s", form)
	}
	shown(`the saved runner's form`, form)
	// and in the refusal that names it, for a kind its ingesters never registered
	saved.Set(`kind`, `nonesuch`)
	saved.Set(`uuid`, uuid.New().String())
	_, form, _ = h.post(t, `/ui/save`, saved)
	shown(`the refusal of an unregistered kind`, form)
	// the fleet list names the credential an ingester connected with
	sp := h.spyOn(t, cred, uuid.New(), `edge`)
	_, fleet := h.get(t, `/ui/ingesters`)
	if !strings.Contains(fleet, sp.sess.ID().String()) {
		t.Fatalf("the ingester is not in the fleet list:\n%s", fleet)
	}
	shown(`the fleet list`, fleet)
	// and regenerating draws it again
	_, body, _ = h.post(t, `/ui/credentials/regenerate?id=`+rec.ID.String(), nil)
	shown(`the regenerate response`, body)
	if of, ok = offered(t, body); !ok || !safeFileName.MatchString(of.name) {
		t.Errorf("the regenerated download is offered as %q", of.name)
	}

	// names that would mean something as a file name
	for _, hostile := range []string{
		`../../etc/passwd`,
		`..`,
		`a b` + "\t" + `c`,
		`-rf`,
		`naïve/名前`,
		"x.pem\r\nSet-Cookie: a=b",
		`fleet.pem; rm -rf ~`,
		`%2e%2e%2f`,
	} {
		_, body, _ = h.post(t, `/ui/credentials/create`, url.Values{`name`: {hostile}})
		if of, ok = offered(t, body); !ok {
			t.Errorf("name %q: no file was offered:\n%s", hostile, body)
			continue
		}
		if !safeFileName.MatchString(of.name) {
			t.Errorf("name %q: the download is offered as %q", hostile, of.name)
		}
		if _, err := identity.Parse(of.text); err != nil {
			t.Errorf("name %q: the file is not a usable credential: %v", hostile, err)
		}
	}
}
