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
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// countingKinds counts the catalog reads made through it.
type countingKinds struct {
	KindReader
	reads int
}

func (c *countingKinds) Kind(kind string, credential uuid.UUID) (dynamic.RunnerDefinition, error) {
	c.reads++
	return c.KindReader.Kind(kind, credential)
}

// catalogOf is a store with one ingester registered under each credential given.
func catalogOf(t *testing.T, by map[uuid.UUID][]dynamic.RunnerDefinition) *memStore {
	t.Helper()
	m := newMemStore()
	for cred, defs := range by {
		if err := m.ReplaceKinds(IngesterKey{UUID: uuid.New(), Credential: cred}, ``, defs); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// TestSingleton covers the one question: does the runner's own credential's registration
// of its kind say singleton.  Nothing the runner carries, and nothing another credential
// registered, changes the answer.
func TestSingleton(t *testing.T) {
	strict, plain, empty := uuid.New(), uuid.New(), uuid.New()
	m := catalogOf(t, map[uuid.UUID][]dynamic.RunnerDefinition{
		strict: {singletonDef(`okta`)},
		plain:  {kindDef(`okta`)},
	})
	bound := func(cred uuid.UUID, carried bool) dynamic.RunnerDefinition {
		rd := runnerDef(`okta`, `n`, uuid.New())
		rd.CredentialID, rd.Singleton = cred, carried
		return rd
	}
	for _, tc := range []struct {
		why  string
		rd   dynamic.RunnerDefinition
		want bool
	}{
		{`its credential registered the kind as a singleton`, bound(strict, false), true},
		{`its credential registered the kind as an ordinary one, and the runner carries a stale flag`, bound(plain, true), false},
		{`its credential registered the kind as an ordinary one`, bound(plain, false), false},
		{`its credential has no registration of the kind, though another calls it a singleton`, bound(empty, true), false},
		{`it is bound to no credential`, bound(uuid.Nil(), true), false},
	} {
		if got, err := Singleton(m, tc.rd); err != nil {
			t.Errorf("%s: %v", tc.why, err)
		} else if got != tc.want {
			t.Errorf("%s: Singleton is %v, want %v", tc.why, got, tc.want)
		}
	}

	// a catalog that cannot be read is an error, never a quiet "no"
	down := errors.New("the registry is down")
	m.failKinds(down)
	if _, err := Singleton(m, bound(strict, false)); !errors.Is(err, down) {
		t.Errorf("an unreadable catalog answered %v, want the store's error", err)
	}
	// except for a runner bound to nothing, which there is nothing to ask about
	if got, err := Singleton(m, bound(uuid.Nil(), true)); err != nil || got {
		t.Errorf("an unbound runner over an unreadable catalog answered %v, %v, want false and no error", got, err)
	}
}

// TestMarkSingletons covers the set form: every runner ends up with the catalog's answer
// whatever it carried, and the catalog is asked once for each kind and credential.
func TestMarkSingletons(t *testing.T) {
	strict, plain := uuid.New(), uuid.New()
	m := catalogOf(t, map[uuid.UUID][]dynamic.RunnerDefinition{
		strict: {singletonDef(`okta`), kindDef(`wiz`)},
		plain:  {kindDef(`okta`)},
	})
	mk := func(kind string, cred uuid.UUID, carried bool) dynamic.RunnerDefinition {
		rd := runnerDef(kind, uuid.New().String(), uuid.New())
		rd.CredentialID, rd.Singleton = cred, carried
		return rd
	}
	set := []dynamic.RunnerDefinition{
		mk(`okta`, strict, false), mk(`okta`, strict, false), mk(`okta`, strict, true),
		mk(`okta`, plain, true), mk(`okta`, plain, false),
		mk(`wiz`, strict, true),
		mk(`okta`, uuid.Nil(), true),
	}
	want := []bool{true, true, true, false, false, false, false}
	counted := &countingKinds{KindReader: m}
	if err := MarkSingletons(counted, set); err != nil {
		t.Fatal(err)
	}
	for i, rd := range set {
		if rd.Singleton != want[i] {
			t.Errorf("runner %d (%s under %v) was marked %v, want %v", i, rd.Kind, rd.CredentialID, rd.Singleton, want[i])
		}
	}
	// three pairs have a credential to ask about; the unbound runner needs no read
	if counted.reads != 3 {
		t.Errorf("the catalog was read %d times for 3 kind and credential pairs", counted.reads)
	}

	down := errors.New("the registry is down")
	m.failKinds(down)
	if err := MarkSingletons(m, set); !errors.Is(err, down) {
		t.Errorf("an unreadable catalog answered %v, want the store's error", err)
	}
}

// TestRunnerSchema covers which definition a runner is drawn and checked against.  It is
// its own credential's registration, or failing that what it was saved with, and never
// another credential's.
func TestRunnerSchema(t *testing.T) {
	ours, theirs, empty := uuid.New(), uuid.New(), uuid.New()
	oursDef := kindDef(`okta`)
	oursDef.Variables = append(oursDef.Variables, dynamic.Variable{Name: `Token`, Type: dynamic.ValueType(`string`)})
	theirsDef := singletonDef(`okta`)
	theirsDef.Variables = []dynamic.Variable{{Name: `Planted`, Type: dynamic.ValueType(`string`), Required: true}}
	m := catalogOf(t, map[uuid.UUID][]dynamic.RunnerDefinition{
		ours:   {oursDef},
		theirs: {theirsDef, kindDef(`wiz`)},
	})
	names := func(rd dynamic.RunnerDefinition) string {
		var r []string
		for _, v := range rd.Variables {
			r = append(r, v.Name+`:`+string(v.Type))
		}
		return strings.Join(r, `,`)
	}
	// a runner saved under our credential, holding a secret and a secret binding
	saved := runnerDef(`okta`, `mine`, uuid.New())
	saved.CredentialID, saved.Singleton = ours, true
	saved.Variables = []dynamic.Variable{
		{Name: `Target`, Type: dynamic.ValueType(`string`), Value: `https://example.invalid`},
		{Name: `Token`, Type: dynamic.ValueType(`secret`), Value: `hunter2`, Metadata: map[string]string{`secret`: `okta-token`}},
	}

	// a new runner takes its credential's registration and nobody else's
	if got, registered, err := RunnerSchema(m, `okta`, ours, nil); err != nil || !registered {
		t.Fatalf("a new runner on a credential that registered the kind: registered %v, %v", registered, err)
	} else if names(got) != `Target:string,Token:string` || got.Singleton || got.CredentialID != ours {
		t.Errorf("a new runner was given %s (singleton %v, credential %v), want our registration", names(got), got.Singleton, got.CredentialID)
	}
	if got, registered, err := RunnerSchema(m, `okta`, theirs, nil); err != nil || !registered {
		t.Fatalf("a new runner on the other credential: registered %v, %v", registered, err)
	} else if names(got) != `Planted:string` || !got.Singleton {
		t.Errorf("a new runner on the other credential was given %s, want that credential's registration", names(got))
	}

	// an existing runner is checked against its credential's registration, with what it
	// holds as a secret still a secret whatever the registration now calls it
	if got, registered, err := RunnerSchema(m, `okta`, ours, &saved); err != nil || !registered {
		t.Fatalf("an update with the kind registered: registered %v, %v", registered, err)
	} else if names(got) != `Target:string,Token:secret` {
		t.Errorf("an update was given %s, want the registration with the stored secret held", names(got))
	}

	// nothing is borrowed: a credential that has not registered the kind refuses a new
	// runner and a rebind, though another credential has the kind
	for why, stored := range map[string]*dynamic.RunnerDefinition{`a new runner`: nil, `a rebind`: &saved} {
		_, _, err := RunnerSchema(m, `okta`, empty, stored)
		if !errors.Is(err, ErrKindNotRegistered) {
			t.Errorf("%s onto a credential without the kind: %v, want ErrKindNotRegistered", why, err)
		} else if !strings.Contains(err.Error(), `"okta"`) || !strings.Contains(err.Error(), empty.String()) {
			t.Errorf("%s was refused with %q, which does not name the kind and the credential", why, err)
		}
	}
	if _, _, err := RunnerSchema(m, `wiz`, ours, nil); !errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("a new runner of a kind only another credential registered: %v, want ErrKindNotRegistered", err)
	}
	// a rebind onto a credential that has the kind is checked against that credential's
	if got, registered, err := RunnerSchema(m, `okta`, theirs, &saved); err != nil || !registered {
		t.Fatalf("a rebind onto a credential with the kind: registered %v, %v", registered, err)
	} else if names(got) != `Planted:string` {
		t.Errorf("a rebind was given %s, want the new credential's registration", names(got))
	}
	// and one with no credential at all is refused unless that is how the runner is stored
	if _, _, err := RunnerSchema(m, `okta`, uuid.Nil(), nil); !errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("a new runner bound to no credential: %v, want ErrKindNotRegistered", err)
	}
	if _, _, err := RunnerSchema(m, `okta`, uuid.Nil(), &saved); !errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("unbinding a runner: %v, want ErrKindNotRegistered", err)
	}

	// the credential drops the kind: the runner stays editable against what it was saved
	// with, as a description, and that says nothing about singletons
	for _, ing := range mustIngesters(t, m) {
		if ing.Credential == ours {
			if err := m.ReplaceKinds(ing.Key(), ``, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, registered, err := RunnerSchema(m, `okta`, ours, &saved)
	if err != nil {
		t.Fatalf("an update after the credential dropped the kind: %v", err)
	}
	if registered {
		t.Error("a schema taken from the saved runner was reported as a registration")
	}
	if names(got) != `Target:string,Token:secret` {
		t.Errorf("the saved schema is %s, want the runner's own variables", names(got))
	}
	if got.Singleton || got.Name != `` || got.UUID != uuid.Nil() || got.CredentialID != ours {
		t.Errorf("the saved schema carries more than a description: %+v", got)
	}
	for _, v := range got.Variables {
		if v.Value != nil || v.Metadata != nil {
			t.Errorf("the saved schema kept the value or the secret binding of %s", v.Name)
		}
	}
	if saved.Variables[1].Value != `hunter2` || saved.Variables[1].Metadata == nil {
		t.Error("taking a schema from a runner modified the runner")
	}
	// a new runner still cannot be made there, and a runner of another kind cannot lend
	// its variables
	if _, _, err = RunnerSchema(m, `okta`, ours, nil); !errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("a new runner after the credential dropped the kind: %v, want ErrKindNotRegistered", err)
	}
	if _, _, err = RunnerSchema(m, `wiz`, ours, &saved); !errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("a stored runner of another kind was used as the schema: %v", err)
	}
	// a runner stored bound to nothing is edited against itself while it stays that way
	unbound := saved
	unbound.CredentialID = uuid.Nil()
	if got, registered, err = RunnerSchema(m, `okta`, uuid.Nil(), &unbound); err != nil || registered {
		t.Errorf("an unbound runner staying unbound: registered %v, %v", registered, err)
	} else if names(got) != `Target:string,Token:secret` {
		t.Errorf("an unbound runner was given %s, want its own variables", names(got))
	}

	// a store that cannot answer is an error of its own, not a refusal and not a fallback
	down := errors.New("the registry is down")
	m.failKinds(down)
	if _, _, err = RunnerSchema(m, `okta`, ours, &saved); !errors.Is(err, down) || errors.Is(err, ErrKindNotRegistered) {
		t.Errorf("an unreadable catalog answered %v, want the store's error", err)
	}
}
