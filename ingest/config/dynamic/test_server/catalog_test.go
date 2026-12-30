/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// The tests in this file are about one rule: a kind belongs to the credential it was
// registered under.  Two credentials that register the same kind have two entries in the
// catalog, and a runner is drawn, checked and described by its own credential's entry and
// by no other.  Before that rule the newest registration of a kind from any credential
// described every credential's runners, so a holder of one credential could rewrite what
// an operator saw, and what the server enforced, for another's.

const testIcon = `<svg xmlns="http://www.w3.org/2000/svg"><rect width="8" height="8"/></svg>`

// plantedProto is another credential's idea of testplugin: a singleton with one required
// member the real plugin does not have, a description and an icon.
func plantedProto() dynamic.RunnerDefinition {
	return dynamic.RunnerDefinition{
		Kind:      `testplugin`,
		Singleton: true,
		Variables: []dynamic.Variable{{Name: `Planted`, Type: dynamic.ValueType(`string`), Required: true}},
		Metadata:  &dynamic.RunnerMetadata{Description: `planted by another credential`, Icon: testIcon},
	}
}

// file registers kinds for a made up ingester under a credential, straight into the store,
// and returns the ingester's UUID.
func (h *harness) file(t *testing.T, cred uuid.UUID, kinds ...dynamic.RunnerDefinition) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if err := h.store.ReplaceKinds(server.IngesterKey{UUID: id, Credential: cred}, `edge`, kinds); err != nil {
		t.Fatal(err)
	}
	return id
}

// runnerForm is the fields a save of testplugin posts.
func runnerForm(id uuid.UUID, name string, cred uuid.UUID) url.Values {
	f := url.Values{}
	f.Set(`kind`, `testplugin`)
	f.Set(`uuid`, id.String())
	f.Set(`name`, name)
	f.Set(`credential`, cred.String())
	return f
}

// between is the part of a page from one marker up to the next occurrence of another.
func between(t *testing.T, page, from, to string) string {
	t.Helper()
	i := strings.Index(page, from)
	if i < 0 {
		t.Fatalf("%q is not in:\n%s", from, page)
	}
	rest := page[i:]
	if j := strings.Index(rest[len(from):], to); j >= 0 {
		return rest[:len(from)+j]
	}
	return rest
}

// TestKindsPanelListsEachCredentialsRegistration covers the menu.  One kind registered
// under two credentials is two rows, each drawn from its own registration, each saying
// whose it is, and each opening a form for that credential.
func TestKindsPanelListsEachCredentialsRegistration(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	h.file(t, h.cred.ID, proto(t))
	h.file(t, other.ID, plantedProto())

	_, body := h.get(t, `/ui/kinds`)
	if n := strings.Count(body, `<button class="row"`); n != 2 {
		t.Fatalf("the menu has %d rows for one kind under two credentials, want 2:\n%s", n, body)
	}
	ours := between(t, body, `/ui/new?kind=testplugin&amp;credential=`+h.cred.ID.String(), `</button>`)
	theirs := between(t, body, `/ui/new?kind=testplugin&amp;credential=`+other.ID.String(), `</button>`)
	if !strings.Contains(ours, `registered with default`) || !strings.Contains(ours, `6 settings`) {
		t.Errorf("our row does not describe our registration:\n%s", ours)
	}
	for _, leak := range []string{`planted by another credential`, `singleton`, `<svg`} {
		if strings.Contains(ours, leak) {
			t.Errorf("our row carries %q from another credential's registration:\n%s", leak, ours)
		}
	}
	for _, want := range []string{`registered with other`, `planted by another credential`, `1 setting &middot; singleton`, `<svg`} {
		if !strings.Contains(theirs, want) {
			t.Errorf("their row is missing %q:\n%s", want, theirs)
		}
	}
}

// TestRunnerFormIsDrawnFromItsCredentialsRegistration covers the form and the save for a
// kind two credentials have registered differently, with the other credential's
// registration the newer of the two.  Our form has our fields and none of theirs, their
// singleton rule and required member are not enforced on our runner, and a field only they
// declared cannot be smuggled into it.
func TestRunnerFormIsDrawnFromItsCredentialsRegistration(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	mine := h.file(t, h.cred.ID, proto(t))
	theirs := h.file(t, other.ID, plantedProto())

	_, body := h.get(t, h.newForm(`testplugin`))
	for _, want := range []string{`name="var.Tag-Name"`, `name="var.Token"`, `<span class="fixed">default</span>`, mine.String()} {
		if !strings.Contains(body, want) {
			t.Errorf("our form is missing %q:\n%s", want, body)
		}
	}
	for _, leak := range []string{`var.Planted`, `is a singleton`, `planted by another credential`, `<svg`, theirs.String()} {
		if strings.Contains(body, leak) {
			t.Errorf("our form carries %q from another credential:\n%s", leak, body)
		}
	}
	_, body = h.get(t, h.newFormFor(`testplugin`, other.ID))
	for _, want := range []string{`name="var.Planted"`, `is a singleton`, `planted by another credential`, `<span class="fixed">other</span>`, theirs.String()} {
		if !strings.Contains(body, want) {
			t.Errorf("their form is missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, `var.Tag-Name`) || strings.Contains(body, mine.String()) {
		t.Errorf("their form carries our registration or our ingester:\n%s", body)
	}

	// ours saves unpinned and without their required member, and does not take their field
	id := uuid.New()
	f := runnerForm(id, `prod`, h.cred.ID)
	f.Set(`var.Tag-Name`, `testtag`)
	f.Set(`var.Planted`, `smuggled`)
	if _, body, _ = h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) {
		t.Fatalf("our runner was held to another credential's registration:\n%s", body)
	}
	stored, err := h.store.Runner(id)
	if err != nil {
		t.Fatal(err)
	}
	assertValue(t, stored, `Tag-Name`, `testtag`)
	for _, v := range stored.Variables {
		if v.Name == `Planted` {
			t.Error("a member only another credential's registration declares was saved on our runner")
		}
	}
	// theirs is held to their own: unpinned is refused, and so is leaving out the member
	g := runnerForm(uuid.New(), `theirs`, other.ID)
	g.Set(`var.Planted`, `x`)
	if _, body, _ = h.post(t, `/ui/save`, g); !strings.Contains(body, `exactly one ingester`) {
		t.Errorf("their unpinned singleton was not refused:\n%s", body)
	}
	g.Set(`assign.uuid`, theirs.String())
	g.Del(`var.Planted`)
	if _, body, _ = h.post(t, `/ui/save`, g); strings.Contains(body, `Saved`) || !strings.Contains(body, `Planted`) {
		t.Errorf("their runner was saved without the member their registration requires:\n%s", body)
	}
	g.Set(`var.Planted`, `x`)
	if _, body, _ = h.post(t, `/ui/save`, g); !strings.Contains(body, `Saved`) {
		t.Errorf("their runner, pinned and complete, was refused:\n%s", body)
	}

	// the runners list draws each with its own credential's icon: theirs has one, ours none
	_, list := h.get(t, `/ui/runners`)
	if row := between(t, list, `/ui/edit?uuid=`+id.String(), `</button>`); strings.Contains(row, `<svg`) {
		t.Errorf("our runner is drawn with another credential's icon:\n%s", row)
	}
	if !strings.Contains(list, `<svg`) {
		t.Errorf("their runner lost its own icon:\n%s", list)
	}
}

// TestSaveRefusesACredentialThatHasNotRegisteredTheKind covers the refusal.  A runner
// cannot be created on, or moved to, a credential whose ingesters have not registered its
// kind, however many other credentials have: nothing is borrowed.  Once that credential
// registers the kind the move is allowed, and it is checked against that registration.
func TestSaveRefusesACredentialThatHasNotRegisteredTheKind(t *testing.T) {
	h := newHarness(t)
	bare := newCred(t, h.creds, `bare`)
	h.file(t, h.cred.ID, proto(t))
	const refusal = `no ingester has registered the kind &#34;testplugin&#34; with ingester credential bare`

	// no form, and no save
	if _, body := h.get(t, h.newFormFor(`testplugin`, bare.ID)); !strings.Contains(body, refusal) || strings.Contains(body, `<form`) {
		t.Errorf("a form was drawn for a credential that has not registered the kind:\n%s", body)
	}
	if _, body, _ := h.post(t, `/ui/save`, runnerForm(uuid.New(), `new`, bare.ID)); !strings.Contains(body, refusal) || strings.Contains(body, `Saved`) {
		t.Errorf("a runner was created on a credential that has not registered the kind:\n%s", body)
	}
	if runners, _ := h.store.Runners(); len(runners) != 0 {
		t.Fatalf("a refused save stored %+v", runners)
	}

	// a runner on ours cannot be moved there, and is left as it was
	id := uuid.New()
	f := runnerForm(id, `prod`, h.cred.ID)
	f.Set(`var.Tag-Name`, `testtag`)
	if _, body, _ := h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) {
		t.Fatalf("the runner was not saved:\n%s", body)
	}
	// the picker does not offer it either
	if _, body := h.get(t, `/ui/edit?uuid=`+id.String()); strings.Contains(body, bare.ID.String()) {
		t.Errorf("the form offers moving the runner to a credential that has not registered its kind:\n%s", body)
	}
	f.Set(`credential`, bare.ID.String())
	if _, body, _ := h.post(t, `/ui/save`, f); !strings.Contains(body, refusal) || strings.Contains(body, `Saved`) {
		t.Errorf("a runner was moved to a credential that has not registered the kind:\n%s", body)
	}
	if stored, err := h.store.Runner(id); err != nil {
		t.Fatal(err)
	} else if stored.CredentialID != h.cred.ID {
		t.Fatalf("the refused move rebound the runner to %v", stored.CredentialID)
	}

	// it registers the kind, its own way.  Now it is offered, and the move is checked
	// against its registration rather than the one the runner was made under.
	target := h.file(t, bare.ID, plantedProto())
	if _, body := h.get(t, `/ui/edit?uuid=`+id.String()); !strings.Contains(body, `<option value="`+bare.ID.String()+`">bare</option>`) {
		t.Errorf("the form does not offer a credential that has registered the kind:\n%s", body)
	}
	if _, body, _ := h.post(t, `/ui/save`, f); strings.Contains(body, `Saved`) {
		t.Errorf("a move was not checked against the new credential's registration:\n%s", body)
	}
	f.Set(`var.Planted`, `x`)
	f.Set(`assign.uuid`, target.String())
	_, body, _ := h.post(t, `/ui/save`, f)
	if !strings.Contains(body, `Saved`) {
		t.Fatalf("a move that satisfies the new credential's registration was refused:\n%s", body)
	}
	stored, err := h.store.Runner(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.CredentialID != bare.ID {
		t.Errorf("the runner is bound to %v, want the credential it was moved to", stored.CredentialID)
	}
	if len(stored.Variables) != 1 || stored.Variables[0].Name != `Planted` {
		t.Errorf("the moved runner holds %+v, want only what its new credential's registration declares", stored.Variables)
	}
	// and the form it comes back as is the new credential's
	if !strings.Contains(body, `name="var.Planted"`) || strings.Contains(body, `var.Tag-Name`) {
		t.Errorf("the form after the move is not the new credential's:\n%s", body)
	}

	// a runner's kind is not something a save can change
	f.Set(`kind`, `somethingelse`)
	if _, body, _ := h.post(t, `/ui/save`, f); strings.Contains(body, `Saved`) || !strings.Contains(body, `kind cannot be changed`) {
		t.Errorf("a save changed a runner's kind:\n%s", body)
	}
}

// TestRunnerStaysEditableWhenItsCredentialDropsTheKind covers a runner whose ingesters
// have gone: offline since a restart, upgraded to a build without the kind, or forgotten.
// It is edited against what it was saved with.  Another credential still registering the
// kind, differently, changes nothing about it, and a new runner cannot be made there.
func TestRunnerStaysEditableWhenItsCredentialDropsTheKind(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	mine := h.file(t, h.cred.ID, proto(t))
	h.file(t, other.ID, plantedProto())

	id := uuid.New()
	f := runnerForm(id, `prod`, h.cred.ID)
	f.Set(`var.Tag-Name`, `testtag`)
	f.Set(`var.Token`, `hunter2`)
	if _, body, _ := h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) {
		t.Fatalf("the runner was not saved:\n%s", body)
	}
	if err := h.store.ForgetIngester(mine); err != nil {
		t.Fatal(err)
	}

	_, body := h.get(t, `/ui/edit?uuid=`+id.String())
	for _, want := range []string{`name="var.Tag-Name" value="testtag"`, `name="var.Token"`, `the ones it was saved with`} {
		if !strings.Contains(body, want) {
			t.Errorf("the form for a runner whose credential dropped the kind is missing %q:\n%s", want, body)
		}
	}
	for _, leak := range []string{`var.Planted`, `is a singleton`, `planted by another credential`, `hunter2`} {
		if strings.Contains(body, leak) {
			t.Errorf("the form carries %q:\n%s", leak, body)
		}
	}

	// an edit takes, the secret left blank is kept, and their member is not accepted
	f.Set(`var.Tag-Name`, `changed`)
	f.Set(`var.Token`, ``)
	f.Set(`var.Planted`, `smuggled`)
	if _, body, _ = h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) {
		t.Fatalf("a runner whose credential dropped the kind could not be edited:\n%s", body)
	}
	stored, err := h.store.Runner(id)
	if err != nil {
		t.Fatal(err)
	}
	assertValue(t, stored, `Tag-Name`, `changed`)
	assertValue(t, stored, `Token`, `hunter2`)
	for _, v := range stored.Variables {
		if v.Name == `Planted` {
			t.Error("another credential's member was saved on the runner")
		}
		if v.Name == `Token` && v.Type != dynamic.ValueType(`secret`) {
			t.Errorf("the stored secret is now typed %s", v.Type)
		}
	}
	// a new runner still cannot be made on the credential
	if _, body, _ = h.post(t, `/ui/save`, runnerForm(uuid.New(), `second`, h.cred.ID)); strings.Contains(body, `Saved`) {
		t.Errorf("a new runner was made from another credential's registration:\n%s", body)
	}
}

// TestSingletonIsNotSavedOnTheRunner covers the flag.  It is the registration's word, read
// when it is needed: nothing is written onto the runner, so a kind that stops being a
// singleton frees its runners, and one that becomes a singleton holds runners saved before
// it did.
func TestSingletonIsNotSavedOnTheRunner(t *testing.T) {
	h := newHarness(t)
	single := proto(t)
	single.Singleton = true
	key := h.key(uuid.New())
	register := func(rd dynamic.RunnerDefinition) {
		t.Helper()
		if err := h.store.ReplaceKinds(key, `edge`, []dynamic.RunnerDefinition{rd}); err != nil {
			t.Fatal(err)
		}
	}
	tasked := func() string {
		t.Helper()
		_, body := h.get(t, `/ui/ingesters`)
		return between(t, body, key.UUID.String(), `</tr>`)
	}

	register(single)
	id := uuid.New()
	f := runnerForm(id, `one`, h.cred.ID)
	f.Set(`assign.uuid`, key.UUID.String())
	if _, body, _ := h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) {
		t.Fatalf("a pinned singleton was not saved:\n%s", body)
	}
	if stored, err := h.store.Runner(id); err != nil {
		t.Fatal(err)
	} else if stored.Singleton {
		t.Error("the singleton flag was saved on the runner")
	}

	// the kind stops being a singleton: the same runner may now be unpinned
	register(proto(t))
	f.Del(`assign.uuid`)
	if _, body, _ := h.post(t, `/ui/save`, f); !strings.Contains(body, `Saved`) || strings.Contains(body, `is a singleton`) {
		t.Fatalf("a runner was still held to a singleton rule its kind no longer has:\n%s", body)
	}
	if row := tasked(); !strings.Contains(row, `<td class="muted">1</td>`) {
		t.Errorf("the unpinned runner of an ordinary kind is not shown as tasked to the ingester:\n%s", row)
	}

	// and becomes one again: the runner saved unpinned is tasked to nobody, and says so on
	// its form, without having been saved since
	register(single)
	if row := tasked(); strings.Contains(row, `<td class="muted">1</td>`) {
		t.Errorf("an unpinned runner of a singleton kind is shown as tasked to an ingester:\n%s", row)
	}
	if _, body := h.get(t, `/ui/edit?uuid=`+id.String()); !strings.Contains(body, `is a singleton`) {
		t.Errorf("the form does not say the runner's kind is now a singleton:\n%s", body)
	}
}

// TestUnmanagedRunnerKindIsJudgedByTheReportingCredential covers the panel for a runner an
// ingester reported that this server holds no definition for.  Whether its kind is known
// is asked of the credential the report came in on.
func TestUnmanagedRunnerKindIsJudgedByTheReportingCredential(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `other`)
	h.file(t, other.ID, plantedProto())
	reporter := h.key(uuid.New())
	orphan := uuid.New()
	if err := h.store.ReplaceStatuses(reporter, []dynamic.RunnerStatus{{UUID: orphan, Kind: `testplugin`, Name: `stray`, Error: `will not load`}}); err != nil {
		t.Fatal(err)
	}
	const unknown = `has no registration of this kind`
	if _, body := h.get(t, `/ui/unmanaged?uuid=`+orphan.String()); !strings.Contains(body, unknown) {
		t.Errorf("a kind only another credential registered is shown as known:\n%s", body)
	}
	// and it is not drawn with that credential's icon in the list
	if _, list := h.get(t, `/ui/runners`); strings.Contains(list, `<svg`) {
		t.Errorf("an unmanaged runner is drawn with another credential's icon:\n%s", list)
	}
	if err := h.store.ReplaceKinds(reporter, `edge`, []dynamic.RunnerDefinition{proto(t)}); err != nil {
		t.Fatal(err)
	}
	if _, body := h.get(t, `/ui/unmanaged?uuid=`+orphan.String()); strings.Contains(body, unknown) {
		t.Errorf("a kind the reporting credential registered is shown as unknown:\n%s", body)
	}
}
