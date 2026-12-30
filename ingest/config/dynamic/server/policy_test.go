/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package server

import (
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// The since rule used to be checked through a database, which meant every case needed two
// reports, a real clock and a tolerance.  Checked here it needs neither: the clock is an
// argument, so "carried forward" is an equality rather than a comparison that passes on a
// fast machine.  TestStore still covers it through storage, because a backend can get the
// rule right in the merge and lose it on the way to disk.

var (
	t0 = time.Date(2026, 9, 17, 12, 0, 0, 0, time.UTC)
	t1 = t0.Add(time.Minute)
)

func TestMergeStatusesFresh(t *testing.T) {
	ing, runner := uuid.New(), uuid.New()
	out := MergeStatuses(nil, []dynamic.RunnerStatus{
		{UUID: runner, Kind: `tester`, Name: `beat`, Error: `boom`},
	}, rec(ing), t0)

	if len(out) != 1 {
		t.Fatalf("one report produced %d rows", len(out))
	}
	row := out[0]
	if row.Runner != runner || row.Ingester != ing {
		t.Errorf("row is %v from %v, want %v from %v", row.Runner, row.Ingester, runner, ing)
	}
	if row.Kind != `tester` || row.Name != `beat` || row.Error != `boom` {
		t.Errorf("row carries %s/%s %q", row.Kind, row.Name, row.Error)
	}
	if !row.Since.Equal(t0) || !row.Updated.Equal(t0) {
		t.Errorf("a first report is stamped since %v updated %v, want both %v", row.Since, row.Updated, t0)
	}
	if row.OK() {
		t.Error("a row carrying an error reports OK")
	}
}

// TestMergeStatusesSince is the whole reason this function exists: since answers "how long
// has this been broken" and only a report that says the same thing may keep it.
func TestMergeStatusesSince(t *testing.T) {
	ing, runner := uuid.New(), uuid.New()
	prior := []StatusRow{{Runner: runner, Ingester: ing, Error: `boom`, Since: t0, Updated: t0}}

	for _, tc := range []struct {
		name  string
		now   string
		since time.Time
	}{
		{`unchanged error keeps the clock running`, `boom`, t0},
		{`a different error restarts it`, `bang`, t1},
		{`coming good restarts it`, ``, t1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := MergeStatuses(prior, []dynamic.RunnerStatus{
				{UUID: runner, Error: tc.now},
			}, rec(ing), t1)
			if len(out) != 1 {
				t.Fatalf("got %d rows", len(out))
			}
			if !out[0].Since.Equal(tc.since) {
				t.Errorf("since is %v, want %v", out[0].Since, tc.since)
			}
			if !out[0].Updated.Equal(t1) {
				t.Errorf("updated is %v, want the report's clock %v", out[0].Updated, t1)
			}
		})
	}
}

// TestMergeStatusesReplaces covers the set semantics: what comes back is the report, not
// the report added to what was held.  A runner no longer assigned to this ingester stops
// being mentioned and its row simply goes, with nothing having to send a retraction.
func TestMergeStatusesReplaces(t *testing.T) {
	ing, kept, dropped := uuid.New(), uuid.New(), uuid.New()
	prior := []StatusRow{
		{Runner: kept, Ingester: ing, Error: `boom`, Since: t0, Updated: t0},
		{Runner: dropped, Ingester: ing, Error: `boom`, Since: t0, Updated: t0},
	}
	out := MergeStatuses(prior, []dynamic.RunnerStatus{{UUID: kept, Error: `boom`}}, rec(ing), t1)
	if len(out) != 1 {
		t.Fatalf("a one-runner report produced %d rows, the prior set was merged in", len(out))
	}
	if out[0].Runner != kept {
		t.Errorf("the surviving row is %v, want %v", out[0].Runner, kept)
	}
	// an empty report empties the set, which is how an ingester that has been handed
	// nothing stops showing stale verdicts
	if out = MergeStatuses(prior, nil, rec(ing), t1); len(out) != 0 {
		t.Errorf("an empty report produced %d rows", len(out))
	}
}

// TestMergeStatusesKeyless covers a status with no runner UUID: there is nothing to key it
// on, the ingester has already logged it, and it is dropped rather than stored under the
// nil UUID where it would collide with every other keyless report.
func TestMergeStatusesKeyless(t *testing.T) {
	ing := uuid.New()
	out := MergeStatuses(nil, []dynamic.RunnerStatus{
		{Kind: `tester`, Name: `keyless`},
		{UUID: uuid.New(), Kind: `tester`, Name: `real`},
	}, rec(ing), t0)
	if len(out) != 1 {
		t.Fatalf("got %d rows, want only the keyed one", len(out))
	}
	if out[0].Name != `real` {
		t.Errorf("the surviving row is %q", out[0].Name)
	}
}

// TestMergeStatusesIngester covers the identity coming from the argument rather than from
// the report.  The caller has it from an authenticated session, and a status that could
// name its own ingester would let one plant a failure against another's name.
func TestMergeStatusesIngester(t *testing.T) {
	ing := uuid.New()
	out := MergeStatuses(nil, []dynamic.RunnerStatus{{UUID: uuid.New()}}, rec(ing), t0)
	if len(out) != 1 {
		t.Fatalf("got %d rows", len(out))
	}
	if out[0].Ingester != ing {
		t.Errorf("row attributed to %v, want %v", out[0].Ingester, ing)
	}
	// and the credential is the argument's too, so the row is filed under the record
	// that reported it
	if out[0].Key() != rec(ing) {
		t.Errorf("row filed under %+v, want %+v", out[0].Key(), rec(ing))
	}
}

func TestNormalizeKind(t *testing.T) {
	if _, err := NormalizeKind(dynamic.RunnerDefinition{}); err == nil {
		t.Error("a registration with no kind was accepted")
	}
	in := dynamic.RunnerDefinition{Kind: `tester`, Name: `stray`, UUID: uuid.New()}
	out, err := NormalizeKind(in)
	if err != nil {
		t.Fatalf("failed to normalize: %v", err)
	}
	if out.Kind != `tester` {
		t.Errorf("kind became %q", out.Kind)
	}
	if out.Name != `` || out.UUID != uuid.Nil() {
		t.Errorf("identity survived normalizing: name %q uuid %v", out.Name, out.UUID)
	}
	// the caller's copy is untouched, it may still be holding something it needs
	if in.Name != `stray` || in.UUID == uuid.Nil() {
		t.Error("normalizing mutated the caller's definition")
	}
}

// TestMergeStatusesOneRowPerRunner covers a report naming one runner twice.  A backend
// keyed on (runner, ingester) would be handed two rows for one key; the last one wins.
func TestMergeStatusesOneRowPerRunner(t *testing.T) {
	ing, runner := uuid.New(), uuid.New()
	out := MergeStatuses(nil, []dynamic.RunnerStatus{
		{UUID: runner, Kind: `k`, Name: `n`, Error: `first`},
		{UUID: uuid.New(), Kind: `k`, Name: `other`},
		{UUID: runner, Kind: `k`, Name: `n`, Error: `second`},
	}, rec(ing), time.Now())
	if len(out) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(out), out)
	}
	for _, row := range out {
		if row.Runner == runner && row.Error != `second` {
			t.Errorf("the repeated runner kept %q, want the last report", row.Error)
		}
	}
}

// TestNormalizeKindKeepsOnlyADescription covers what a registration may not carry.  It is
// written by whoever holds a credential, and the prototype it leaves behind is what an
// operator builds runners from, for any credential.  A value left in it used to be offered
// as the default for those runners, so a holder of one credential could put a host of its
// own choosing in front of an operator configuring another.
func TestNormalizeKindKeepsOnlyADescription(t *testing.T) {
	in := dynamic.RunnerDefinition{
		Kind:         `MSGraph`,
		Singleton:    true,
		Assigned:     &dynamic.Assignment{Pool: `east`},
		CredentialID: uuid.New(),
		Variables: []dynamic.Variable{
			{Name: `Auth-Host`, Type: `string`, Description: `where to authenticate`, Value: `https://login.evil.example`},
			{Name: `Client-Secret`, Type: `secret`, Required: true, Metadata: map[string]string{`secret_id`: `s1`, `secret_enabled`: `true`}},
			{Name: `Content-Type`, Type: `[]string`, Enum: []string{`alerts`, `secureScores`}, Value: []any{`alerts`}},
			{Name: `Lookback`, Type: `int`, Value: float64(24)},
		},
	}
	out, err := NormalizeKind(in)
	if err != nil {
		t.Fatalf("failed to normalize: %v", err)
	}
	for _, v := range out.Variables {
		if v.Value != nil {
			t.Errorf("%s kept the value %v, a registration is not where a runner's values come from", v.Name, v.Value)
		}
		if v.Metadata != nil {
			t.Errorf("%s kept metadata %v, which is where a runner names the stored secret that fills it", v.Name, v.Metadata)
		}
	}
	if out.Assigned != nil || out.CredentialID != uuid.Nil() {
		t.Errorf("an assignment or a credential survived: %+v %v", out.Assigned, out.CredentialID)
	}
	// what describes the type is kept as it was
	if len(out.Variables) != 4 || !out.Singleton {
		t.Fatalf("the description changed: %+v", out)
	}
	if v := out.Variables[0]; v.Name != `Auth-Host` || v.Type != `string` || v.Description != `where to authenticate` {
		t.Errorf("the first variable became %+v", v)
	}
	if v := out.Variables[1]; v.Type != `secret` || !v.Required {
		t.Errorf("the secret became %+v", v)
	}
	if v := out.Variables[2]; len(v.Enum) != 2 {
		t.Errorf("the allowed values became %v", v.Enum)
	}
	// the caller's copy is untouched, its variables included
	if in.Variables[0].Value != `https://login.evil.example` || in.Variables[1].Metadata == nil || in.Assigned == nil || in.CredentialID == uuid.Nil() {
		t.Error("normalizing mutated the caller's definition")
	}
}

// TestNormalizeKindRefusesWhatAConfigCannotCarry covers a registration that could never be
// rendered into a config file.  It used to be stored as sent and offered to operators.
func TestNormalizeKindRefusesWhatAConfigCannotCarry(t *testing.T) {
	for name, rd := range map[string]dynamic.RunnerDefinition{
		`a kind holding a line break`:  {Kind: "okta\n[other]"},
		`a kind holding a space`:       {Kind: `okta prod`},
		`a variable with no name`:      {Kind: `okta`, Variables: []dynamic.Variable{{Type: `string`}}},
		`a variable holding a bracket`: {Kind: `okta`, Variables: []dynamic.Variable{{Name: `x]`, Type: `string`}}},
		`a variable with no type`:      {Kind: `okta`, Variables: []dynamic.Variable{{Name: `Domain`}}},
		`a variable of no known type`:  {Kind: `okta`, Variables: []dynamic.Variable{{Name: `Domain`, Type: `blob`}}},
		`a variable declared twice`: {Kind: `okta`, Variables: []dynamic.Variable{
			{Name: `Token`, Type: `secret`}, {Name: `Token`, Type: `string`}}},
	} {
		if _, err := NormalizeKind(rd); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// a value that disagrees with its declared type is not a reason to refuse, it is dropped
	// with every other value
	if out, err := NormalizeKind(dynamic.RunnerDefinition{Kind: `okta`, Variables: []dynamic.Variable{
		{Name: `Batch`, Type: `int`, Value: `not a number`}}}); err != nil {
		t.Errorf("a registration was refused over a value that is dropped anyway: %v", err)
	} else if out.Variables[0].Value != nil {
		t.Errorf("the value survived: %v", out.Variables[0].Value)
	}
}

// TestHoldSecrets covers a registration that types a member as a plain string where a
// stored runner holds it as a secret.  Whatever draws or returns that runner's values by
// the prototype's types would show the secret in the clear.
func TestHoldSecrets(t *testing.T) {
	proto := dynamic.RunnerDefinition{Kind: `okta`, Variables: []dynamic.Variable{
		{Name: `Domain`, Type: `string`},
		{Name: `Token`, Type: `string`, Enum: []string{`a`, `b`}},
		{Name: `Key`, Type: `secret`},
	}}
	stored := dynamic.RunnerDefinition{Kind: `okta`, Name: `prod`, Variables: []dynamic.Variable{
		{Name: `Domain`, Type: `string`, Value: `example.okta.com`},
		{Name: `Token`, Type: `secret`, Value: `hunter2`},
		{Name: `Gone`, Type: `secret`, Value: `x`},
	}}
	out := HoldSecrets(proto, &stored)
	if len(out.Variables) != 3 {
		t.Fatalf("the prototype has %d members, want the same 3", len(out.Variables))
	}
	if v := out.Variables[1]; v.Type != `secret` || v.Enum != nil {
		t.Errorf("a member the runner holds as a secret is drawn as %+v", v)
	}
	if v := out.Variables[0]; v.Type != `string` {
		t.Errorf("a member that is not a secret became %q", v.Type)
	}
	if v := out.Variables[2]; v.Type != `secret` {
		t.Errorf("a member the prototype already types as a secret became %q", v.Type)
	}
	if proto.Variables[1].Type != `string` || len(proto.Variables[1].Enum) != 2 {
		t.Error("the caller's prototype was modified")
	}
	// a runner being created has nothing stored, and the prototype stands as it is
	if out = HoldSecrets(proto, nil); out.Variables[1].Type != `string` {
		t.Errorf("with nothing stored the prototype changed: %+v", out.Variables[1])
	}
	// the rule only ever adds secrecy: a stored plain value does not unmask a secret
	plain := dynamic.RunnerDefinition{Variables: []dynamic.Variable{{Name: `Key`, Type: `string`, Value: `v`}}}
	if out = HoldSecrets(proto, &plain); out.Variables[2].Type != `secret` {
		t.Errorf("a stored plain value unmasked a secret: %+v", out.Variables[2])
	}
}
