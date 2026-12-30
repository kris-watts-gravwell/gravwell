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
