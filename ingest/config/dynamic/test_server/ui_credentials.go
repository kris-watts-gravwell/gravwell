/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package main

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

// credentialView is one credential as the list draws it.
type credentialView struct {
	ID          string
	Name        string
	Fingerprint string
	Short       string // enough of the fingerprint to tell two apart at a glance
	Issued      string
	Revoked     bool
	Runners     int // runners bound to it
	Ingesters   int // ingester UUIDs that have registered with it
	Connected   int // sessions on it right now
}

// credentialsView is the credentials panel: the authority, and what it has issued.
type credentialsView struct {
	Algorithm   string
	Fingerprint string
	List        []credentialView
}

// credentialFileView is the one time an operator sees a credential's file.
type credentialFileView struct {
	Name        string
	Fingerprint string
	FileName    string
	File        string
	// Href is the same file as a data URL, so the page can offer it as a download
	// without the server keeping the key around to serve from a second request.
	Href        template.URL
	Regenerated bool
	Closed      int // sessions on the old file that were closed
}

// credentials draws the credentials panel.
func (u *UI) credentials(w http.ResponseWriter, r *http.Request) {
	runners, err := u.store.Runners()
	if err != nil {
		u.fail(w, err)
		return
	}
	bound := map[uuid.UUID]int{}
	for _, rd := range runners {
		bound[rd.CredentialID]++
	}
	known, err := u.store.Ingesters()
	if err != nil {
		u.fail(w, err)
		return
	}
	// a record per UUID and credential, so this counts each UUID once per credential
	used := map[uuid.UUID]int{}
	for _, ing := range known {
		used[ing.Credential]++
	}
	live := map[uuid.UUID]int{}
	for _, s := range u.api.Connected() {
		live[s.Credential()]++
	}
	cv := credentialsView{Algorithm: identity.Algorithm, Fingerprint: u.creds.Authority().Fingerprint()}
	for _, rec := range u.creds.List() {
		cv.List = append(cv.List, credentialView{
			ID:          rec.ID.String(),
			Name:        rec.Name,
			Fingerprint: rec.Fingerprint,
			Short:       rec.Fingerprint[:min(16, len(rec.Fingerprint))],
			Issued:      rec.IssuedAt.Format(time.RFC3339),
			Revoked:     rec.Revoked(),
			Runners:     bound[rec.ID],
			Ingesters:   used[rec.ID],
			Connected:   live[rec.ID],
		})
	}
	u.render(w, `credentials`, cv)
}

// credentialFileName turns a credential's name into a file name that is safe to offer.
func credentialFileName(name string) string {
	var sb strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('-')
		}
	}
	if sb.Len() == 0 {
		sb.WriteString(`credential`)
	}
	return `ingester-credential-` + sb.String() + `.pem`
}

func (u *UI) renderCredentialFile(w http.ResponseWriter, rec CredentialRecord, file []byte, regenerated bool, closed int) {
	w.Header().Set(`X-Refresh`, refreshLists)
	// the page holds the only copy of a private key, so nothing along the way keeps it
	w.Header().Set(`Cache-Control`, `no-store`)
	u.render(w, `credentialfile`, credentialFileView{
		Name:        rec.Name,
		Fingerprint: rec.Fingerprint,
		FileName:    credentialFileName(rec.Name),
		File:        string(file),
		Href:        template.URL(`data:application/x-pem-file;base64,` + base64.StdEncoding.EncodeToString(file)),
		Regenerated: regenerated,
		Closed:      closed,
	})
}

// credentialCreate makes a credential and shows its file, once.
func (u *UI) credentialCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		u.fail(w, err)
		return
	}
	rec, file, err := u.creds.Create(r.Form.Get(`name`))
	if err != nil {
		u.fail(w, err)
		return
	}
	u.renderCredentialFile(w, rec, file, false, 0)
}

func credentialID(r *http.Request) (uuid.UUID, error) {
	id, err := uuid.Parse(r.URL.Query().Get(`id`))
	if err != nil {
		return id, fmt.Errorf("invalid credential id %w", err)
	}
	return id, nil
}

// credentialRegenerate issues a new file for a credential.  The old file stops working at
// once: the record changes first, so nothing new is accepted on it, and then the sessions
// already open on it are closed.
func (u *UI) credentialRegenerate(w http.ResponseWriter, r *http.Request) {
	id, err := credentialID(r)
	if err != nil {
		u.fail(w, err)
		return
	}
	rec, file, err := u.creds.Regenerate(id)
	if err != nil {
		u.fail(w, err)
		return
	}
	u.renderCredentialFile(w, rec, file, true, u.api.CloseCredential(id))
}

// credentialRevoke withdraws a credential and closes the sessions on it.  The credential
// and the runners bound to it are kept, so those runners reach nobody until it is
// regenerated.
func (u *UI) credentialRevoke(w http.ResponseWriter, r *http.Request) {
	id, err := credentialID(r)
	if err != nil {
		u.fail(w, err)
		return
	}
	if err = u.creds.Revoke(id); err != nil {
		u.fail(w, err)
		return
	}
	closed := u.api.CloseCredential(id)
	w.Header().Set(`X-Refresh`, refreshLists)
	u.render(w, `note`, note{Class: `ok`, Text: fmt.Sprintf("Revoked. %s closed. Its runners reach no ingester until the credential is regenerated.", plural(closed, `session`))})
}

// credentialDelete removes a credential that nothing is bound to.
func (u *UI) credentialDelete(w http.ResponseWriter, r *http.Request) {
	id, err := credentialID(r)
	if err != nil {
		u.fail(w, err)
		return
	}
	runners, err := u.store.Runners()
	if err != nil {
		u.fail(w, err)
		return
	}
	var bound int
	for _, rd := range runners {
		if rd.CredentialID == id {
			bound++
		}
	}
	if bound > 0 {
		u.fail(w, fmt.Errorf("%s still bound to this credential, move or delete those first", plural(bound, `runner`)))
		return
	}
	if err = u.creds.Delete(id); err != nil {
		u.fail(w, err)
		return
	}
	// deleted first, so nothing can connect with it or write under it while the records
	// filed under it are removed
	closed, err := u.api.ForgetCredential(id)
	if err != nil {
		u.fail(w, fmt.Errorf("deleted, but the ingester records filed under it were not removed: %w", err))
		return
	}
	w.Header().Set(`X-Refresh`, refreshLists)
	u.render(w, `note`, note{Class: `ok`, Text: fmt.Sprintf("Deleted. %s closed.", plural(closed, `session`))})
}

// authorityPEM serves the authority's certificate, which is public.  Never the key.
func (u *UI) authorityPEM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(`Content-Type`, `application/x-pem-file`)
	w.Header().Set(`Content-Disposition`, `attachment; filename="ingester-authority.pem"`)
	w.Write(u.creds.Authority().CertificatePEM())
}
