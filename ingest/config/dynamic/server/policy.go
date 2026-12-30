/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// The rules in this file are protocol policy that used to live inside SQL.  They are here
// because a second backend reimplementing either one by hand would get it subtly wrong and
// nobody would notice for months.

// MergeStatuses computes the rows that replace one ingester record's current set.
//
// existing is what the backend holds for that record, incoming is what it just reported,
// now is the server's clock.  Since is carried forward while a row's error is unchanged, so
// a row answers "how long has this been broken" and not just "is it broken now"; a
// different error, or an error where there was none, restarts it.  Both stamps are the
// server's, because an operator comparing two ingesters needs one clock rather than two
// that disagree by however wrong those hosts are.
//
// A status with a nil runner UUID is dropped: there is nothing to key it on, and the
// ingester has already logged it.
//
// The caller runs this inside whatever transaction its read-modify-write needs.  Handing
// the merge out rather than the transaction is what lets a registry backend and a SQL one
// share the rule without sharing a storage model.
func MergeStatuses(existing []StatusRow, incoming []dynamic.RunnerStatus,
	key IngesterKey, now time.Time) []StatusRow {
	// what is already held, so an unchanged state keeps its clock running
	prior := make(map[uuid.UUID]StatusRow, len(existing))
	for _, row := range existing {
		prior[row.Runner] = row
	}
	out := make([]StatusRow, 0, len(incoming))
	seen := make(map[uuid.UUID]int, len(incoming))
	for _, rs := range incoming {
		if rs.UUID == uuid.Nil() {
			continue
		}
		row := StatusRow{
			Runner:     rs.UUID,
			Ingester:   key.UUID,
			Credential: key.Credential,
			Kind:       rs.Kind,
			Name:       rs.Name,
			Error:      rs.Error,
			Since:      now,
			Updated:    now,
		}
		if was, ok := prior[rs.UUID]; ok && was.Error == rs.Error {
			row.Since = was.Since // same state as last time, the clock keeps running
		}
		// one row per runner: a report that names a runner twice keeps the last, rather
		// than handing a backend keyed on (runner, ingester record) two rows for one key
		if i, dup := seen[rs.UUID]; dup {
			out[i] = row
			continue
		}
		seen[rs.UUID] = len(out)
		out = append(out, row)
	}
	return out
}

// NormalizeKind prepares a registration for storage.
//
// A registration describes a type, and it is written by whoever holds a credential, so it
// is held to being a description and nothing more:
//
//   - It carries no identity.  Name, UUID, assignment and credential belong to a runner, and
//     anything that wandered in is stripped.
//   - It carries no values.  A prototype is mapped from a zero config, so an honest one has
//     none, and a value left in would be offered to an operator as the default for a runner
//     that may be bound to another credential.  The same goes for a variable's metadata,
//     which is where a runner says which stored secret fills a member.
//   - Its kind and every variable name and type have to be ones a config file can carry,
//     and no variable may be declared twice.  A registration that fails is refused whole
//     rather than stored in part.
//
// What a registration says about its members' types, requirements and allowed values is
// still its own word, see HoldSecrets for the one place that word is not taken.
//
// The caller's definition is not modified.
func NormalizeKind(rd dynamic.RunnerDefinition) (dynamic.RunnerDefinition, error) {
	if rd.Kind == `` {
		return rd, errors.New("registration has no kind")
	} else if err := dynamic.CheckKindName(rd.Kind); err != nil {
		return rd, fmt.Errorf("registration refused: %w", err)
	}
	rd.Name = ``
	rd.UUID = uuid.Nil()
	rd.Assigned = nil
	rd.CredentialID = uuid.Nil()
	if len(rd.Variables) > 0 {
		vars := make([]dynamic.Variable, len(rd.Variables))
		declared := make(map[string]bool, len(vars))
		for i, v := range rd.Variables {
			v.Value, v.Metadata = nil, nil
			if err := v.Validate(); err != nil {
				return rd, fmt.Errorf("registration of %s refused: variable %q: %w", rd.Kind, v.Name, err)
			} else if declared[v.Name] {
				return rd, fmt.Errorf("registration of %s refused: variable %q is declared twice", rd.Kind, v.Name)
			}
			declared[v.Name] = true
			vars[i] = v
		}
		rd.Variables = vars
	}
	return rd, nil
}

// secretType is how a variable that holds a secret is typed.
const secretType dynamic.ValueType = `secret`

// HoldSecrets returns proto with every member that the stored runner holds as a secret
// typed as a secret, whatever proto says it is.
//
// A kind's prototype is whatever its most recent registration said, and a registration is
// written by a holder of a credential.  A runner's values are read back, drawn into forms
// and returned by an API according to the prototype's types, so a registration that types
// a member as a plain string where a stored runner holds a secret would have that secret
// shown in the clear.  Whichever of the two says secret wins.  Call it with the stored
// runner wherever a prototype decides how that runner's values are shown or accepted; a
// nil stored runner, a new one being created, changes nothing.
//
// The caller's prototype is not modified.
func HoldSecrets(proto dynamic.RunnerDefinition, stored *dynamic.RunnerDefinition) dynamic.RunnerDefinition {
	if stored == nil {
		return proto
	}
	secrets := map[string]bool{}
	for _, v := range stored.Variables {
		if v.Type == secretType {
			secrets[v.Name] = true
		}
	}
	if len(secrets) == 0 {
		return proto
	}
	vars := make([]dynamic.Variable, len(proto.Variables))
	for i, v := range proto.Variables {
		if secrets[v.Name] && v.Type != secretType {
			// a secret has no list of allowed values to draw, and no default
			v.Type, v.Enum = secretType, nil
		}
		vars[i] = v
	}
	proto.Variables = vars
	return proto
}

// KindReader is the one catalog read the rules below need: a kind's registration under one
// credential.  Every ProtocolStore is one.
type KindReader interface {
	Kind(kind string, credential uuid.UUID) (dynamic.RunnerDefinition, error)
}

// Singleton reports whether a runner is a singleton, which is whatever the registration
// of its kind under its own credential says right now.
//
// It is read rather than remembered.  The flag used to be written onto a runner when it
// was saved and was kept from then on, so a runner saved while some registration called
// its kind a singleton stayed one after that registration was gone, and one saved while
// the catalog was shared between credentials could have been marked by a credential it
// was never bound to.  Asked this way there is nothing to go stale, and nothing another
// credential's holders can say changes the answer.
//
// A runner bound to no credential, or to one that has no registration of its kind, is not
// a singleton.  Neither is delivered to anybody while that lasts, so nothing runs twice
// for want of the flag.
func Singleton(s KindReader, rd dynamic.RunnerDefinition) (bool, error) {
	if rd.CredentialID == uuid.Nil() {
		return false, nil
	}
	proto, err := s.Kind(rd.Kind, rd.CredentialID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("failed to read the registration of %s %w", rd.Kind, err)
	}
	return proto.Singleton, nil
}

// MarkSingletons sets Singleton on every runner in the set to what Singleton says of it,
// replacing whatever each one carried.  The catalog is read once for each kind and
// credential rather than once for each runner.  On an error the set is left partly
// marked and must not be used.
func MarkSingletons(s KindReader, set []dynamic.RunnerDefinition) error {
	type pair struct {
		kind       string
		credential uuid.UUID
	}
	known := map[pair]bool{}
	for i := range set {
		p := pair{kind: set[i].Kind, credential: set[i].CredentialID}
		single, ok := known[p]
		if !ok {
			var err error
			if single, err = Singleton(s, set[i]); err != nil {
				return err
			}
			known[p] = single
		}
		set[i].Singleton = single
	}
	return nil
}

// ErrKindNotRegistered refuses putting a runner on a credential that has no registration
// of the runner's kind.  It is the caller's mistake rather than a missing thing: an
// interface answers it the way it answers any other bad request.
var ErrKindNotRegistered = errors.New("no ingester has registered the kind")

// RunnerSchema is the definition a runner is drawn and checked against when it is created
// or changed: its kind's registration under the credential it is to be bound to.
//
// kind and credential are what the runner will be saved with, and stored is the runner as
// it stands, nil for one being created.  There are three answers:
//
//   - The credential has registered the kind.  That registration is the schema, with
//     HoldSecrets applied for the stored runner, and registered is true.
//   - It has not, and the runner already exists under that same credential, or exists
//     bound to none and is staying that way.  The schema is the runner's own saved
//     variables, as a description with the values taken out, and registered is false.
//     A runner must stay editable while its ingesters are offline, upgraded or forgotten,
//     and what it was saved with came from its own credential in the first place.
//   - Anything else is refused with ErrKindNotRegistered: a new runner, or one being
//     moved to a credential that has not registered the kind.  Another credential's
//     registration is never borrowed to describe it.
//
// A schema that is not a registration says nothing about singletons, see Singleton.
func RunnerSchema(s KindReader, kind string, credential uuid.UUID,
	stored *dynamic.RunnerDefinition) (schema dynamic.RunnerDefinition, registered bool, err error) {
	if credential != uuid.Nil() {
		if schema, err = s.Kind(kind, credential); err == nil {
			return HoldSecrets(schema, stored), true, nil
		} else if !errors.Is(err, ErrNotFound) {
			return dynamic.RunnerDefinition{}, false, fmt.Errorf("failed to read the registration of %s %w", kind, err)
		}
	}
	if stored != nil && stored.Kind == kind && stored.CredentialID == credential {
		return savedSchema(*stored), false, nil
	}
	if credential == uuid.Nil() {
		return dynamic.RunnerDefinition{}, false, fmt.Errorf("%w %q: the runner names no ingester credential", ErrKindNotRegistered, kind)
	}
	return dynamic.RunnerDefinition{}, false, fmt.Errorf("%w %q with ingester credential %v", ErrKindNotRegistered, kind, credential)
}

// savedSchema describes a runner's kind from the runner itself: its variables as they were
// declared when it was saved, without the values or the secret bindings, which belong to
// the runner and are read from it.
func savedSchema(rd dynamic.RunnerDefinition) dynamic.RunnerDefinition {
	schema := dynamic.RunnerDefinition{Kind: rd.Kind, CredentialID: rd.CredentialID}
	if len(rd.Variables) > 0 {
		schema.Variables = make([]dynamic.Variable, len(rd.Variables))
		for i, v := range rd.Variables {
			v.Value, v.Metadata = nil, nil
			schema.Variables[i] = v
		}
	}
	return schema
}
