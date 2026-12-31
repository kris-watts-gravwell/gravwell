/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package server

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// SweepInterval is how often Run checks the sessions it holds against the credential
// records.  It bounds how long a session on a credential that was revoked, regenerated or
// deleted through another webserver can sit idle before it is closed here.
const SweepInterval = 30 * time.Second

// ErrCredentialNotCurrent refuses a session whose credential is unknown, revoked, or has
// been regenerated since its certificate was issued.
var ErrCredentialNotCurrent = errors.New("credential is not current")

// CredentialState is what a server holds about one credential.
type CredentialState struct {
	// Fingerprint is the fingerprint of the certificate currently issued for the
	// credential.  Regenerating a credential changes it, which is what makes the file
	// issued before stop working.
	Fingerprint string
	// Revoked is set while the credential is withdrawn.
	Revoked bool
}

// CredentialStore is what the API needs to know about credentials.  It is separate from
// Store because it is asked on every connection, call and push, and because a caller that
// only wants the protocol served should not have to implement credential management to
// get there.
type CredentialStore interface {
	// Credential returns what is held about one credential.  An unknown credential, one
	// that was deleted for instance, is an error wrapping ErrNotFound.
	Credential(id uuid.UUID) (CredentialState, error)
}

// WithCredentials teaches the API which credentials are current.  Without it every
// credential the authority ever issued is accepted for as long as its certificate
// verifies, which is forever: nothing could be revoked.  A server that hands out
// credentials wants this.
func WithCredentials(cs CredentialStore) Option {
	return func(a *API) { a.creds = cs }
}

// VerifyPeer is the check for rpc.ServerConfig.VerifyPeer: a client whose certificate and
// signature are good is accepted only while that certificate is the current one for its
// credential and the credential is not revoked.
func (a *API) VerifyPeer(p rpc.Peer) error {
	return a.credentialCurrent(p.Credential, p.Fingerprint)
}

// credentialCurrent is the one rule every path asks: the handshake, each call from an
// ingester, each push to one, and the sweep.
func (a *API) credentialCurrent(id uuid.UUID, fingerprint string) error {
	err, _ := a.checkCredential(id, fingerprint)
	return err
}

// checkCredential is credentialCurrent that also says whether a refusal is settled.
//
// A credential that is unknown, revoked or regenerated is settled: the records say it is
// not good.  A store that could not answer is not: nothing has said the credential is bad,
// only that nobody could be asked.  Both are refusals, failing closed, but only a settled
// one is a reason to end a session that was already accepted, see sessionCurrent.
func (a *API) checkCredential(id uuid.UUID, fingerprint string) (err error, settled bool) {
	if a.creds == nil {
		return nil, true
	}
	st, err := a.creds.Credential(id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: %v is not known", ErrCredentialNotCurrent, id), true
		}
		// failing closed: a store that cannot answer has not said the credential is good
		return fmt.Errorf("%w: %w", ErrCredentialNotCurrent, err), false
	}
	if st.Revoked {
		return fmt.Errorf("%w: %v is revoked", ErrCredentialNotCurrent, id), true
	} else if st.Fingerprint == `` || st.Fingerprint != fingerprint {
		return fmt.Errorf("%w: %v has been regenerated", ErrCredentialNotCurrent, id), true
	}
	return nil, true
}

// sessionCurrent checks a live session and closes it if its credential is no longer good.
//
// A session is closed only on a settled refusal.  When the store cannot answer, the call
// or push that asked is refused and the session is left open: closing it would turn a
// brief outage of the registry into every ingester being disconnected, and none of them
// could get back in until the registry did, because the handshake asks the same question.
func (a *API) sessionCurrent(s *rpc.Session) error {
	err, settled := a.checkCredential(s.Credential(), s.Fingerprint())
	if err == nil {
		return nil
	}
	if !settled {
		a.lgr.Error("could not check a session's credential, refusing this request and leaving the session open",
			log.KV("id", s.ID()),
			log.KV("credential", s.Credential()),
			log.KVErr(err))
		return err
	}
	a.lgr.Warn("closing a session whose credential is no longer current",
		log.KV("id", s.ID()),
		log.KV("credential", s.Credential()),
		log.KV("remote", s.RemoteAddr()),
		log.KVErr(err))
	s.Close()
	return err
}

// CloseCredential closes every session this server holds on a credential and reports how
// many there were.  Call it after revoking, regenerating or deleting a credential in the
// store, so the sessions this server holds end at once rather than at the next sweep.
func (a *API) CloseCredential(id uuid.UUID) (closed int) {
	for _, s := range a.Connected() {
		if s.Credential() == id {
			s.Close()
			closed++
		}
	}
	if closed > 0 {
		a.lgr.Info("closed the sessions on a credential", log.KV("credential", id), log.KV("sessions", closed))
	}
	return
}

// ForgetCredential closes every session this server holds on a deleted credential and
// removes every ingester record filed under it, see Store.ForgetCredential.  Call it after
// deleting the credential from the CredentialStore, so that nothing can connect with it or
// write under it again while its records are being removed.
//
// The records go because nothing can update them any more: no ingester can connect with a
// deleted credential, so its kinds would be offered as pin targets and its statuses shown
// against runners forever.  The same UUIDs' records under other credentials stay.
func (a *API) ForgetCredential(id uuid.UUID) (closed int, err error) {
	if a.full == nil {
		return 0, errors.New("this store serves the protocol only, it cannot forget a credential")
	} else if id == uuid.Nil() {
		return 0, errors.New("no credential")
	}
	closed = a.CloseCredential(id)
	// under the lock that every write holds for reading, so a write already under way on
	// one of those sessions lands before the records go rather than after, and hold refuses
	// any that comes later because the session is closed
	a.mtx.Lock()
	defer a.mtx.Unlock()
	if a.plugins != nil {
		if err = a.plugins.ForgetPluginCredential(id); err != nil {
			return
		}
	}
	if err = a.full.ForgetCredential(id); err != nil {
		return
	}
	a.lgr.Info("forgot the ingester records on a credential", log.KV("credential", id))
	return
}

// Sweep closes every session whose credential is no longer current and reports how many
// it closed.  A session that is making calls is caught at its next call; this is for the
// ones sitting idle.  A session whose credential could not be checked is left open, see
// sessionCurrent.
func (a *API) Sweep() (closed int) {
	for _, s := range a.Connected() {
		a.sessionCurrent(s)
		select {
		case <-s.Done():
			closed++
		default:
		}
	}
	return
}

// Run sweeps every SweepInterval until ctx is done.  A webserver that shares its
// credential records with others runs this, so a credential withdrawn through another
// webserver stops working here within one interval.
func (a *API) Run(ctx context.Context) {
	tckr := time.NewTicker(SweepInterval)
	defer tckr.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tckr.C:
			a.Sweep()
		}
	}
}
