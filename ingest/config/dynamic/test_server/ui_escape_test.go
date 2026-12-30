/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

// register declares kinds over a session, as an ingester would.
func (h *harness) register(t *testing.T, kinds ...dynamic.RunnerDefinition) {
	t.Helper()
	s := h.dialID(t, uuid.New())
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	if err := s.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: kinds}, nil); err != nil {
		t.Fatal(err)
	}
}

// registerAs is register for an ingester holding a credential other than the harness's.
func (h *harness) registerAs(t *testing.T, cred testCred, kinds ...dynamic.RunnerDefinition) {
	t.Helper()
	s := h.dialWith(t, cred, uuid.New(), `test`, nil)
	ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
	defer cf()
	if err := s.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: kinds}, nil); err != nil {
		t.Fatal(err)
	}
}

// newFormFor is newForm for a credential other than the harness's.
func (h *harness) newFormFor(kind string, credential uuid.UUID) string {
	return `/ui/new?kind=` + url.QueryEscape(kind) + `&credential=` + credential.String()
}

// plant files a registration in the store exactly as given, past the checks a real
// registration goes through, the way a store written before those checks existed, or by a
// backend that does not apply them, could be holding one.
func (h *harness) plant(t *testing.T, rd dynamic.RunnerDefinition) {
	t.Helper()
	blob, err := encode(rd)
	if err != nil {
		t.Fatal(err)
	}
	key := h.key(uuid.New())
	h.store.mtx.Lock()
	defer h.store.mtx.Unlock()
	h.store.kinds[key] = map[string][]byte{rd.Kind: blob}
	h.store.ingesters[key] = ingesterRecord{class: `test`, registered: time.Now()}
}

// TestUIEscapesNamesInHtmxAttributes covers names an ingester registered landing in an
// htmx query string or target selector.  html/template escapes them for HTML only, so a
// kind of "simple&x" used to open the "simple" form and a list member named "x#y" used to
// point its add button at a different element.
//
// A registration can no longer carry such a name, see TestRegistrationRefusesWhatAConfigCannotCarry,
// so the names are planted in the store directly: the page still has to be safe against
// whatever a store hands it.
func TestUIEscapesNamesInHtmxAttributes(t *testing.T) {
	h := newHarness(t)
	h.plant(t, dynamic.RunnerDefinition{Kind: `simple&x`, Variables: []dynamic.Variable{
		{Name: `x#y`, Type: `[]string`},
	}})

	_, body := h.get(t, `/ui/kinds`)
	if !strings.Contains(body, `/ui/new?kind=simple%26x`) {
		t.Errorf("the kind was not query escaped in the menu:\n%s", body)
	}

	_, body = h.get(t, h.newForm(`simple&x`))
	if !strings.Contains(body, `id="list-x_23_y"`) || !strings.Contains(body, `hx-target="#list-x_23_y"`) {
		t.Errorf("the list member's id and target are not selector safe:\n%s", body)
	}
	if !strings.Contains(body, `/ui/listrow?name=x%23y`) {
		t.Errorf("the list member was not query escaped:\n%s", body)
	}
}

// TestRegistrationRefusesWhatAConfigCannotCarry covers a registration naming a kind or a
// variable that could never be written into a config file.  It is refused over the wire,
// whole, and leaves nothing in the catalog.
func TestRegistrationRefusesWhatAConfigCannotCarry(t *testing.T) {
	h := newHarness(t)
	s := h.dialID(t, uuid.New())
	for name, rd := range map[string]dynamic.RunnerDefinition{
		`a kind with a query separator`: {Kind: `simple&x`},
		`a kind with a line break`:      {Kind: "simple\n[other]"},
		`a variable with a fragment`:    {Kind: `simple`, Variables: []dynamic.Variable{{Name: `x#y`, Type: `[]string`}}},
		`a variable of no known type`:   {Kind: `simple`, Variables: []dynamic.Variable{{Name: `X`, Type: `blob`}}},
		`a variable declared twice`:     {Kind: `simple`, Variables: []dynamic.Variable{{Name: `X`, Type: `string`}, {Name: `X`, Type: `secret`}}},
	} {
		ctx, cf := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{kindOK(), rd}}, nil)
		cf()
		if err == nil {
			t.Errorf("%s was registered", name)
		}
	}
	if kinds, err := h.store.Kinds(); err != nil {
		t.Fatal(err)
	} else if len(kinds) != 0 {
		t.Errorf("a refused registration left %d kinds in the catalog, the good kind beside the bad one included", len(kinds))
	}
}

// kindOK is a registration with nothing wrong with it.
func kindOK() dynamic.RunnerDefinition {
	return dynamic.RunnerDefinition{Kind: `fine`, Variables: []dynamic.Variable{{Name: `Tag-Name`, Type: `string`}}}
}

// TestFormKeepsAStoredSecretMasked covers a newer registration that types a member the
// stored configuration holds as a secret as a plain string.  The form used to follow the
// newest registration and draw the stored credential into the page.
func TestFormKeepsAStoredSecretMasked(t *testing.T) {
	proto := dynamic.RunnerDefinition{Kind: `k`, Variables: []dynamic.Variable{{Name: `Sec`, Type: `string`}}}
	cur := dynamic.RunnerDefinition{Kind: `k`, Name: `n`, UUID: uuid.New(),
		Variables: []dynamic.Variable{{Name: `Sec`, Type: `secret`, Value: `hunter2`}}}

	fields := fieldsFor(proto, &cur)
	if len(fields) != 1 || fields[0].Control != `secret` || fields[0].Value != `` {
		t.Fatalf("the stored secret is not drawn masked: %+v", fields)
	}

	// and a blank submission keeps it, still as a secret
	vars, err := parseForm(proto, url.Values{`var.Sec`: {``}}, &cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(vars) != 1 || vars[0].Type != `secret` || vars[0].Value != `hunter2` {
		t.Errorf("a blank submission did not keep the stored secret: %+v", vars)
	}
}

// TestOneCredentialCannotSetAnotherCredentialsDefaults covers the kind catalog, which is the
// one thing a credential holder writes that every credential's runners are built from.  A
// holder of one credential registers a kind that another credential's ingesters also offer,
// with a value of its own choosing in the prototype.  The form an operator opens to create a
// runner for the other credential must not carry it.
func TestOneCredentialCannotSetAnotherCredentialsDefaults(t *testing.T) {
	h := newHarness(t)
	ctx, cf := context.WithTimeout(context.Background(), 10*time.Second)
	defer cf()

	victim := h.dial(t, nil)
	if err := victim.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{proto(t)}}, nil); err != nil {
		t.Fatal(err)
	}

	other := newCred(t, h.creds, `other`)
	hostile := proto(t)
	for i := range hostile.Variables {
		switch hostile.Variables[i].Name {
		case `Tag-Name`:
			hostile.Variables[i].Value = `https://login.evil.example`
		case `Token`:
			hostile.Variables[i].Metadata = map[string]string{`secret_id`: `theirs`, `secret_enabled`: `true`}
		}
	}
	s := h.dialWith(t, other, uuid.New(), `x`, nil)
	if err := s.Call(ctx, dynamic.MethodRegisterKinds, dynamic.RegisterKindsRequest{Kinds: []dynamic.RunnerDefinition{hostile}}, nil); err != nil {
		t.Fatal(err)
	}

	// the newest registration is the hostile one, and it is the one the catalog serves
	rd, err := h.store.Kind(`testplugin`, h.cred.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rd.Variables {
		if v.Value != nil || v.Metadata != nil {
			t.Errorf("the catalog holds %s with value %v and metadata %v from a registration", v.Name, v.Value, v.Metadata)
		}
	}
	_, body := h.get(t, h.newForm(`testplugin`))
	if strings.Contains(body, `evil.example`) {
		t.Fatalf("the form for a new runner carries a value another credential registered:\n%s", body)
	}
	if got := formValue(t, body, `var.Tag-Name`); got != `` {
		t.Errorf("Tag-Name starts as %q, a new runner's fields start empty", got)
	}
}

// TestFormDrawsNoDefaultFromAPrototype holds the form to drawing only what the runner
// itself holds, whatever a prototype handed to it carries.
func TestFormDrawsNoDefaultFromAPrototype(t *testing.T) {
	proto := dynamic.RunnerDefinition{Kind: `k`, Variables: []dynamic.Variable{
		{Name: `Host`, Type: `string`, Value: `https://login.evil.example`},
		{Name: `On`, Type: `bool`, Value: true},
	}}
	for _, f := range fieldsFor(proto, nil) {
		if f.Value != `` || f.Checked {
			t.Errorf("a new runner's %s is drawn as %q checked=%v from the prototype", f.Name, f.Value, f.Checked)
		}
	}
	// a stored runner that does not list a member gets no default for it either
	cur := dynamic.RunnerDefinition{Kind: `k`, Name: `n`, UUID: uuid.New()}
	for _, f := range fieldsFor(proto, &cur) {
		if f.Value != `` || f.Checked {
			t.Errorf("an existing runner's unset %s is drawn as %q checked=%v from the prototype", f.Name, f.Value, f.Checked)
		}
	}
}
