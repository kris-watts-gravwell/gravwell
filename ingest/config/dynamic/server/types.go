/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package server is the webserver half of the dynamic ingester configuration protocol.
//
// It holds everything a server has to do that is not deployment policy: answering an
// ingester's registration and poll, pushing a configuration to the ingesters it is meant
// for, and the rules for what gets persisted.  What backs that storage is the caller's
// business — the Gravwell webserver uses its own registry, the test server under
// test_server uses SQLite, and the conformance suite in this package is what keeps the two
// from drifting.
//
// The transport lives in ingest/config/dynamic/rpc and the wire types in
// ingest/config/dynamic.  Building the rpc.Server itself is left to the caller: timeouts,
// logging and TrustedProxies are deployment decisions, not protocol.
package server

import (
	"errors"
	"time"
	"uuid"
)

// ErrNotFound is returned when a lookup names something the store does not hold.
var ErrNotFound = errors.New("not found")

// IngesterKey names one ingester record: the UUID an ingester stated and the credential it
// proved.
//
// Both are part of the key on purpose.  A UUID is only a statement by some holder of a
// credential, so if records were filed by UUID alone a holder of one credential could state
// the UUID of an ingester on another and replace what that ingester registered and
// reported.  Filed this way the same UUID under two credentials is two records, and each
// credential's holders can only ever write their own.
//
// The management side still speaks in UUIDs.  Forgetting an ingester, putting it in a pool
// or pinning a runner to it names the UUID, and forgetting covers every credential's record
// for it.
type IngesterKey struct {
	UUID       uuid.UUID
	Credential uuid.UUID
}

// Check refuses a key a store must not file anything under: one with no ingester UUID or
// no credential.
func (k IngesterKey) Check() error {
	if k.UUID == uuid.Nil() {
		return errors.New("no ingester UUID")
	} else if k.Credential == uuid.Nil() {
		return errors.New("no credential")
	}
	return nil
}

// Ingester is what an interface needs to offer an assignment target: an ingester the
// server has heard from, the credential it was heard from on, and what it said it could
// run.  One UUID heard from on two credentials is two of these, see IngesterKey.
//
// It comes out of storage rather than out of a live session, which is the point.  An
// operator asking "what can run here" needs an answer while the fleet is switched off.
type Ingester struct {
	UUID       uuid.UUID
	Credential uuid.UUID
	Class      string
	Kinds      []string
	LastSeen   time.Time
}

// Key is the record this ingester is filed under.
func (i Ingester) Key() IngesterKey { return IngesterKey{UUID: i.UUID, Credential: i.Credential} }

// StatusRow is one ingester's last word about one configured runner, filed under the
// ingester record that reported it.
//
// Error is empty when that ingester accepted the configuration, which is how a runner that
// has come good is told apart from one nobody has reported on.  Since and Updated are both
// the server's clock, see MergeStatuses.
type StatusRow struct {
	Runner     uuid.UUID
	Ingester   uuid.UUID
	Credential uuid.UUID // the credential the reporting ingester connected with
	Kind       string
	Name       string
	Error      string
	Since      time.Time
	Updated    time.Time
}

// Key is the ingester record this row was reported under.
func (sr StatusRow) Key() IngesterKey {
	return IngesterKey{UUID: sr.Ingester, Credential: sr.Credential}
}

// OK reports whether the reporting ingester accepted the configuration.
func (sr StatusRow) OK() bool { return sr.Error == `` }
