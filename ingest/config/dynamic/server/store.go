/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// ProtocolStore is the part of storage the protocol half actually touches: what an
// ingester registers, what it reports, and what it should be running.
//
// It is separate from Store because NewAPI needs only this.  A caller that wants to serve
// ingesters without also serving a management interface implements five methods instead of
// sixteen, and the split says plainly which of them the wire depends on.
//
// Two rules run through the whole thing and are the caller's to honour, not the backend's
// to invent:
//
//   - The Replace methods replace the complete set held for one ingester.  They never
//     merge.  That is what lets a kind dropped from a build disappear, and a runner that
//     has come good clear itself without anyone having to send a retraction.
//   - Identity is the authenticated session's.  A store is never handed an ingester UUID
//     that came out of a request body.
//   - What an ingester registers and reports is filed under IngesterKey, its UUID and its
//     credential together, never under the UUID alone.  The UUID is only a statement, and
//     filing by it alone would let a holder of one credential overwrite the record of an
//     ingester on another.
type ProtocolStore interface {
	// ReplaceKinds records the complete set one ingester record says it can run, and
	// stamps that record's class and last-seen.  The records of the same UUID under other
	// credentials are untouched.  Definitions are normalized first, see NormalizeKind.  A
	// key that fails IngesterKey.Check is an error.
	ReplaceKinds(key IngesterKey, class string, kinds []dynamic.RunnerDefinition) error

	// ReplaceStatuses records one ingester record's complete set of verdicts, leaving the
	// same UUID's rows under other credentials alone.  The since carry-forward is not the
	// backend's to invent, see MergeStatuses.  A key that fails IngesterKey.Check is an
	// error.
	ReplaceStatuses(key IngesterKey, statuses []dynamic.RunnerStatus) error

	// IngesterKinds is what one ingester record registered.  Served from storage rather
	// than from the live session, which is what lets push targeting and the poll agree,
	// and lets an interface answer with the fleet switched off.
	IngesterKinds(key IngesterKey) ([]dynamic.RunnerDefinition, error)

	// Runners is every configured runner.  The server filters with
	// dynamic.RunnerQuery.Matches rather than asking the backend to understand
	// assignments.
	Runners() ([]dynamic.RunnerDefinition, error)

	// Kind is the registration of one kind under one credential, with CredentialID set to
	// that credential, or ErrNotFound when no ingester record filed under the credential
	// has registered the kind.  The nil credential has no registrations, so it is
	// ErrNotFound too.
	//
	// A registration is never found by its kind alone.  It is written by whoever holds a
	// credential, and a runner is bound to one credential and delivered only to ingesters
	// that connected with it, so the registration that describes a runner is the one made
	// under the runner's own credential and no other.  Answering from another credential's
	// registration would let its holders decide the types, the required members and the
	// singleton rule of runners that are not theirs.
	//
	// Where several records under one credential have registered the kind, and where a
	// delivered plugin of the kind is enabled for the credential, which one describes
	// the kind is DescribeKind's to say and is not the store's to invent: the highest
	// version, compiled-in code ahead of a plugin at the same version, the newer of two
	// registrations otherwise.  Holders of one credential are trusted alike, so among
	// registrations that is a choice between equals, and a plugin is described by the
	// manifest the server holds.  A store that holds no plugins passes DescribeKind none.
	//
	// It is here rather than on Store because the protocol half reads it: whether a runner
	// is a singleton is this registration's word, see Singleton.
	Kind(kind string, credential uuid.UUID) (dynamic.RunnerDefinition, error)
}

// Store is everything the server half needs persisted: the protocol's five, plus what a
// management interface reads and writes.
//
// It is deliberately not a SQL interface.  The Gravwell webserver backs this with the
// asset registry and the test server backs it with SQLite; nothing here should be easier
// to implement with one than the other.  TestStore in this package is the contract, and
// running it is how a new backend finds out it disagrees.
type Store interface {
	ProtocolStore

	// --- the catalog: what can be configured ---

	// Kinds is the catalog: one definition for each kind under each credential that has
	// registered it, the same one Kind returns for that pair, with CredentialID saying
	// which credential it belongs to.  A kind registered under two credentials is two
	// entries, and neither is merged into or shadowed by the other: an interface lists
	// them apart and reads a runner's icon, description and links from the entry for the
	// runner's own credential.  A kind that ships no metadata has a nil Metadata rather
	// than an empty one.
	Kinds() ([]dynamic.RunnerDefinition, error)

	// KindIngesters is the ingester records that have registered a kind, under any
	// credential.  A UUID registered under two credentials appears once for each.  The
	// legal pin targets for a runner are the ones filed under the runner's own
	// credential: pinning to a record under another, or to one that has not registered
	// the kind, produces a runner that is never delivered.
	KindIngesters(kind string) ([]Ingester, error)

	// --- the fleet: who can run what ---

	// Ingesters is every ingester record that has ever registered, newest first.  A UUID
	// registered under two credentials appears once for each.
	Ingesters() ([]Ingester, error)

	// Classes is the distinct classes that have been seen, so an interface can offer them
	// rather than asking an operator to remember what they called things.
	Classes() ([]string, error)

	// ForgetIngester removes one ingester UUID's records under every credential: the
	// records themselves, their registrations and the statuses they reported, all of it or
	// none of it, in one transaction.  A forgotten ingester is not listed by Ingesters and
	// is not offered as a target for any kind.  Pools are not the store's and are kept.
	//
	// Runners are not touched.  A runner pinned to this UUID keeps its pin and is reported
	// as naming an unknown target, the same as any other pin to an ingester that has not
	// registered the kind.  Forgetting a box that has gone away must not quietly rewrite
	// what an operator asked for.
	//
	// Forgetting is not a ban.  The ingester's next registerKinds puts all of it back.
	//
	// Returns ErrNotFound when no such ingester was known, having still removed any
	// registrations or statuses orphaned under that UUID — that cleanup is the whole point
	// on that path, because orphaned rows are exactly how a UUID ends up with no record
	// and registrations anyway.
	ForgetIngester(id uuid.UUID) error

	// ForgetCredential removes every ingester record filed under one credential, with the
	// registrations and statuses in them, in one transaction.  It is for a credential that
	// has been deleted: nothing can connect with it again, so nothing would ever update or
	// clear those records.  The same UUIDs' records under other credentials are untouched,
	// and runners are not touched.  Forgetting a credential that nothing is filed under is
	// not an error; a nil credential is.
	ForgetCredential(credential uuid.UUID) error

	// --- the runners themselves ---

	// Runner is one configured runner, or ErrNotFound.
	Runner(id uuid.UUID) (dynamic.RunnerDefinition, error)

	// PutRunner stores a configured runner, replacing any with the same UUID.
	//
	// Kind and Name together must be unique, and enforcing that is the backend's job.  In
	// the SQLite store it falls out of a unique index, which makes it invisible from here;
	// a registry backed implementation has to do it deliberately.  Kind, Name and UUID are
	// all required.
	//
	// Metadata is not stored.  An icon and a version describe a plugin, not one
	// configuration of it, and the registration already holds them.
	//
	// Singleton is not stored either, and Runner and Runners always answer with it
	// false.  Whether a runner is a singleton is what its credential's registration of
	// its kind says at the moment it is asked, see Singleton.  A copy kept on the runner
	// outlives the registration that justified it, and nothing could ever clear it.
	PutRunner(rd dynamic.RunnerDefinition) error

	// DeleteRunner removes a runner and, in the same transaction, every status any
	// ingester reported about it.  Leaving those behind strands an error against a runner
	// that no longer exists, and nothing can ever clear it: an ingester only reports on
	// runners it was handed, so it will never mention this one again.  ErrNotFound when
	// the UUID is unknown.
	DeleteRunner(id uuid.UUID) error

	// --- status ---

	// Statuses is every status row, newest report first.
	Statuses() ([]StatusRow, error)

	// RunnerStatuses is what every ingester has said about one runner, failures first so
	// the thing an operator opened the page to read is at the top.
	RunnerStatuses(id uuid.UUID) ([]StatusRow, error)
}
