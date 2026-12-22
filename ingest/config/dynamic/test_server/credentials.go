/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// ErrCredentialName refuses a credential whose name is empty or already taken.
var ErrCredentialName = errors.New("credential name is empty or already in use")

// CredentialRecord is what the server keeps about one credential.  The private key is not
// in it and is not kept anywhere: it leaves in the file an operator downloads when the
// credential is created or regenerated, and after that only the fingerprint of its
// certificate is known here.
type CredentialRecord struct {
	ID          uuid.UUID
	Name        string
	Fingerprint string
	CreatedAt   time.Time
	IssuedAt    time.Time
	RevokedAt   *time.Time `json:",omitempty"`
}

// Revoked reports whether the credential is currently withdrawn.
func (cr CredentialRecord) Revoked() bool { return cr.RevokedAt != nil }

// Credentials is the ingester certificate authority and the credentials it has issued.
// It is the test server's stand in for what a webserver keeps in its registry, and it is
// the server.CredentialStore the API asks on every connection, call and push.
type Credentials struct {
	mtx  sync.RWMutex
	auth *identity.Authority
	byID map[uuid.UUID]*CredentialRecord
	// path is where all of it is kept, empty to keep nothing
	path string
}

var _ server.CredentialStore = (*Credentials)(nil)

// NewCredentials makes a fresh authority with no credentials, kept in memory only.
func NewCredentials() (*Credentials, error) {
	auth, err := identity.NewAuthority()
	if err != nil {
		return nil, err
	}
	return &Credentials{auth: auth, byID: map[uuid.UUID]*CredentialRecord{}}, nil
}

// credentialsFile is what OpenCredentials keeps on disk.  It holds the authority's
// private key, so it is written readable by its owner alone.
type credentialsFile struct {
	Authority   string
	Credentials []CredentialRecord
}

// OpenCredentials loads the authority and credentials kept at path, or makes a new
// authority there if the file does not exist.  A credential file an operator downloaded
// keeps working across a restart only if the authority and its records do, which is what
// this is for.
func OpenCredentials(path string) (*Credentials, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		c, cerr := NewCredentials()
		if cerr != nil {
			return nil, cerr
		}
		c.path = path
		return c, c.saveLocked()
	} else if err != nil {
		return nil, err
	}
	var cf credentialsFile
	if err = json.Unmarshal(data, &cf); err != nil {
		return nil, fmt.Errorf("failed to read %s %w", path, err)
	}
	auth, err := identity.LoadAuthority([]byte(cf.Authority))
	if err != nil {
		return nil, fmt.Errorf("failed to load the authority in %s %w", path, err)
	}
	c := &Credentials{auth: auth, byID: map[uuid.UUID]*CredentialRecord{}, path: path}
	for i := range cf.Credentials {
		rec := cf.Credentials[i]
		c.byID[rec.ID] = &rec
	}
	return c, nil
}

// saveLocked writes everything to path, if there is one.  The caller holds the lock, or
// is the only one that knows the value exists yet.
func (c *Credentials) saveLocked() error {
	if c.path == `` {
		return nil
	}
	pem, err := c.auth.PEM()
	if err != nil {
		return err
	}
	cf := credentialsFile{Authority: string(pem), Credentials: c.listLocked()}
	data, err := json.MarshalIndent(cf, ``, "\t")
	if err != nil {
		return err
	}
	tmp := c.path + `.tmp`
	if err = os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Authority is the certificate authority, for issuing the server's own certificate and
// for showing its fingerprint.
func (c *Credentials) Authority() *identity.Authority { return c.auth }

func (c *Credentials) nameFreeLocked(name string, except uuid.UUID) bool {
	for id, rec := range c.byID {
		if id != except && strings.EqualFold(rec.Name, name) {
			return false
		}
	}
	return true
}

// Create makes a named credential and returns its record and the file to hand out.  The
// file is the only copy of the key.
func (c *Credentials) Create(name string) (rec CredentialRecord, file []byte, err error) {
	name = strings.TrimSpace(name)
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if name == `` || !c.nameFreeLocked(name, uuid.Nil()) {
		return rec, nil, fmt.Errorf("%w: %q", ErrCredentialName, name)
	}
	id := uuid.New()
	var cred *identity.Credential
	if cred, err = c.auth.IssueCredential(id); err != nil {
		return
	}
	if file, err = cred.PEM(); err != nil {
		return
	}
	now := time.Now().UTC()
	rec = CredentialRecord{ID: id, Name: name, Fingerprint: cred.Fingerprint(), CreatedAt: now, IssuedAt: now}
	c.byID[id] = &rec
	if err = c.saveLocked(); err != nil {
		delete(c.byID, id)
		return CredentialRecord{}, nil, err
	}
	return rec, file, nil
}

// Regenerate issues a new key and certificate for a credential and returns the new file.
// The file issued before stops working, and a revocation is cleared: the credential's ID,
// name and everything bound to it stay as they were.
func (c *Credentials) Regenerate(id uuid.UUID) (rec CredentialRecord, file []byte, err error) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	cur, ok := c.byID[id]
	if !ok {
		return rec, nil, fmt.Errorf("credential %v %w", id, server.ErrNotFound)
	}
	var cred *identity.Credential
	if cred, err = c.auth.IssueCredential(id); err != nil {
		return
	}
	if file, err = cred.PEM(); err != nil {
		return
	}
	prev := *cur
	cur.Fingerprint, cur.IssuedAt, cur.RevokedAt = cred.Fingerprint(), time.Now().UTC(), nil
	if err = c.saveLocked(); err != nil {
		*cur = prev
		return CredentialRecord{}, nil, err
	}
	return *cur, file, nil
}

// Revoke withdraws a credential and keeps it, with whatever is bound to it, so that
// regenerating it brings everything back.  Revoking one that is already revoked changes
// nothing.
func (c *Credentials) Revoke(id uuid.UUID) error {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	cur, ok := c.byID[id]
	if !ok {
		return fmt.Errorf("credential %v %w", id, server.ErrNotFound)
	} else if cur.RevokedAt != nil {
		return nil
	}
	now := time.Now().UTC()
	cur.RevokedAt = &now
	if err := c.saveLocked(); err != nil {
		cur.RevokedAt = nil
		return err
	}
	return nil
}

// Delete removes a credential.  Whether anything is still bound to it is the caller's to
// check, and so is removing the ingester records filed under it, see
// server.API.ForgetCredential: this type knows about neither runners nor ingesters.
func (c *Credentials) Delete(id uuid.UUID) error {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	cur, ok := c.byID[id]
	if !ok {
		return fmt.Errorf("credential %v %w", id, server.ErrNotFound)
	}
	delete(c.byID, id)
	if err := c.saveLocked(); err != nil {
		c.byID[id] = cur
		return err
	}
	return nil
}

// Get returns one credential's record.
func (c *Credentials) Get(id uuid.UUID) (CredentialRecord, error) {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	if cur, ok := c.byID[id]; ok {
		return *cur, nil
	}
	return CredentialRecord{}, fmt.Errorf("credential %v %w", id, server.ErrNotFound)
}

// List returns every credential, by name.
func (c *Credentials) List() []CredentialRecord {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	return c.listLocked()
}

func (c *Credentials) listLocked() []CredentialRecord {
	r := make([]CredentialRecord, 0, len(c.byID))
	for _, rec := range c.byID {
		r = append(r, *rec)
	}
	sort.Slice(r, func(i, j int) bool {
		if r[i].Name != r[j].Name {
			return r[i].Name < r[j].Name
		}
		return r[i].ID.String() < r[j].ID.String()
	})
	return r
}

// Credential implements server.CredentialStore.
func (c *Credentials) Credential(id uuid.UUID) (server.CredentialState, error) {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	cur, ok := c.byID[id]
	if !ok {
		return server.CredentialState{}, fmt.Errorf("credential %v %w", id, server.ErrNotFound)
	}
	return server.CredentialState{Fingerprint: cur.Fingerprint, Revoked: cur.RevokedAt != nil}, nil
}
