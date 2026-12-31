/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/action"
	"github.com/spf13/cobra"
)

func TestClean(t *testing.T) {
	tests := map[string]string{
		"plain text":                 "plain text",
		"hosted":                     "hosted",
		"naïve — ünïcödé ✓":          "naïve — ünïcödé ✓",
		"\x1b[31mred\x1b[0m":         "[31mred[0m",
		"\x1b]0;title\x07":           "]0;title",
		"clear\x1b[2Jscreen":         "clear[2Jscreen",
		"line1\nline2\r\n\tindented": "line1 line2   indented",
		"back\bspace\x7f":            "backspace",
		"nul\x00byte":                "nulbyte",
		"\u202Eevil\u202C":           "evil",          // right-to-left override
		"\u2066isolate\u2069":        "isolate",       // bidirectional isolates
		"zero\u200Bwidth":            "zerowidth",     // zero width space
		"c1\u009Bcontrol":            "c1control",     // the 8-bit form of ESC [
		"bad\xffutf8":                "bad\ufffdutf8", // an invalid byte becomes the replacement character
		"":                           "",
	}
	for in, want := range tests {
		if got := clean(in); got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanAll(nil); got == nil || len(got) != 0 {
		t.Errorf("cleanAll(nil) = %#v, want an empty list", got)
	}
}

func ingesterJSON(id string, connected bool) string {
	return `{"UUID":"` + id + `","Connected":` + jsonOf(connected) + `,"LastSeen":"2026-12-01T00:00:00Z","Tasked":3,
		"Pools":["east"],"Registrations":[
		{"CredentialID":"` + credA + `","Class":` + jsonOf("hosted"+esc) + `,"Kinds":["Okta",` + jsonOf("Slack"+esc) + `],
		 "Connected":` + jsonOf(connected) + `,"LastSeen":"2026-12-01T00:00:00Z","Tasked":2},
		{"CredentialID":"` + credB + `","Class":"edge","Kinds":["Okta"],"Connected":false,"LastSeen":"2026-11-01T00:00:00Z","Tasked":1}]}`
}

func newIngesterFake(t *testing.T) *fakeAPI {
	t.Helper()
	f := newFake(t)
	f.on("POST /api/list/dynamic-ingesters", list(ingesterJSON(ingA, true), ingesterJSON(ingB, false)))
	f.on("GET /api/dynamic-ingesters/"+ingA, ingesterJSON(ingA, true))
	f.on("GET /api/dynamic-ingesters/"+ingB, ingesterJSON(ingB, false))
	return f
}

func TestToIngesterRow(t *testing.T) {
	row := toIngesterRow(types.DynamicIngester{
		UUID: ingA, Connected: true, Tasked: 3, Pools: []string{"east"},
		Registrations: []types.DynamicIngesterRegistration{
			{CredentialID: credA, Class: "hosted", Kinds: []string{"Slack", "Okta"}},
			{CredentialID: credB, Class: "hosted", Kinds: []string{"Okta", "n8n"}},
			{CredentialID: "c3", Class: "", Kinds: nil},
		},
	})
	if !slices.Equal(row.Credentials, []string{credA, credB, "c3"}) {
		t.Errorf("credentials %v", row.Credentials)
	}
	// what is the same under two credentials is listed once, and an undeclared class isn't listed at all
	if !slices.Equal(row.Classes, []string{"hosted"}) {
		t.Errorf("classes %q", row.Classes)
	}
	if !slices.Equal(row.Kinds, []string{"Okta", "Slack", "n8n"}) {
		t.Errorf("kinds %q", row.Kinds)
	}

	empty := toIngesterRow(types.DynamicIngester{UUID: ingA})
	if empty.Pools == nil || empty.Credentials == nil || empty.Classes == nil || empty.Kinds == nil {
		t.Errorf("an ingester with nothing must still render empty lists: %#v", empty)
	}
}

// Classes and kinds are whatever an ingester says they are. None of it may reach the terminal as control codes.
func TestIngesterOutputIsCleaned(t *testing.T) {
	newIngesterFake(t)
	calls := map[string]func() string{
		"list table": func() string { return mustRun(t, listIngesters()) },
		"list csv":   func() string { return mustRun(t, listIngesters(), "--csv", "--all-columns") },
		"get pretty": func() string { return mustRun(t, getIngesters(), ingA) },
		"get table":  func() string { return mustRun(t, getIngesters(), "--table", ingA, ingB) },
		"get csv":    func() string { return mustRun(t, getIngesters(), "--csv", ingA) },
	}
	for name, do := range calls {
		out := do()
		if strings.ContainsAny(out, "\x1b\x07") {
			t.Errorf("%s: escape sequences reached the terminal: %q", name, out)
		}
		// a table wraps long cells, so look for the parts that stay on one line
		if !strings.Contains(out, ingA[:9]) || !strings.Contains(out, "host") {
			t.Errorf("%s: the ingester is missing:\n%s", name, out)
		}
	}

	// the pretty view names each credential and keeps the two registrations apart
	out := mustRun(t, getIngesters(), ingA)
	for _, want := range []string{"edge-hosts", "branch", credA, credB, "east"} {
		if !strings.Contains(out, want) {
			t.Errorf("the pretty view lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "Registration") != 2 {
		t.Errorf("want one section for each credential:\n%s", out)
	}

	mustFail(t, getIngesters())
	if msg := mustFail(t, getIngesters(), "00000000-0000-4000-8000-000000000000"); !strings.Contains(msg, "not a known dynamic ingester") {
		t.Errorf("an unknown ingester: %s", msg)
	}
}

func TestForgetIngesters(t *testing.T) {
	f := newIngesterFake(t)
	f.on("PUT /api/dynamic-ingesters/"+ingB+"/forget", ``)
	f.fail("PUT /api/dynamic-ingesters/"+ingA+"/forget", http.StatusConflict) // it is connected

	// the connected one is refused by the server; the other is still forgotten, and the command fails
	msg := mustFail(t, forgetIngesters(), ingA, ingB)

	want := []string{"PUT /api/dynamic-ingesters/" + ingA + "/forget", "PUT /api/dynamic-ingesters/" + ingB + "/forget"}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent %v", got)
	}
	if !strings.Contains(msg, "the server said no") || !strings.Contains(msg, "forgot ingester "+ingB) {
		t.Errorf("output: %s", msg)
	}

	f = newIngesterFake(t)
	mustFail(t, forgetIngesters())
	if msg := mustFail(t, forgetIngesters(), "00000000-0000-4000-8000-000000000000"); !strings.Contains(msg, "not a known dynamic ingester") {
		t.Errorf("an unknown ingester: %s", msg)
	}
}

func TestDeleteIngesters(t *testing.T) {
	f := newIngesterFake(t)
	f.on("DELETE /api/dynamic-ingesters/"+ingB, ``)

	mustRun(t, deleteIngesters(), "--dryrun", ingB)
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a dry run deleted: %v", got)
	}
	mustRun(t, deleteIngesters(), ingB)
	if got := f.writes(); !slices.Equal(got, []string{"DELETE /api/dynamic-ingesters/" + ingB}) {
		t.Fatalf("sent %v", got)
	}
}

func TestPoolArgs(t *testing.T) {
	tests := []struct {
		args  []string
		id    string
		pools []string
	}{
		{nil, "", []string{}},
		{[]string{ingA}, ingA, []string{}},
		{[]string{ingA, "east", "edge"}, ingA, []string{"east", "edge"}},
		{[]string{ingA, "east, edge", ",", " west "}, ingA, []string{"east", "edge", "west"}},
	}
	for _, tt := range tests {
		id, pools := poolArgs(tt.args)
		if id != tt.id || !slices.Equal(pools, tt.pools) || pools == nil {
			t.Errorf("poolArgs(%q) = %q, %#v; want %q, %#v", tt.args, id, pools, tt.id, tt.pools)
		}
	}
}

func TestSetPools(t *testing.T) {
	f := newIngesterFake(t)
	f.on("PUT /api/dynamic-ingesters/"+ingA+"/pools", `{"Pools":["east","edge"]}`)

	out := mustRun(t, setPools(), ingA, "east,edge", "east")
	// duplicates are the server's to drop: it trims and de-duplicates before it stores
	if got := f.writes(); !slices.Equal(got, []string{"PUT /api/dynamic-ingesters/" + ingA + `/pools {"Pools":["east","edge","east"]}`}) {
		t.Fatalf("sent %v", got)
	}
	if !strings.Contains(out, "east, edge") {
		t.Errorf("the stored pools aren't reported: %s", out)
	}

	f = newIngesterFake(t)
	f.on("PUT /api/dynamic-ingesters/"+ingA+"/pools", `{"Pools":[]}`)
	out = mustRun(t, setPools(), "--clear", ingA)
	if got := f.writes(); !slices.Equal(got, []string{"PUT /api/dynamic-ingesters/" + ingA + `/pools {"Pools":[]}`}) {
		t.Fatalf("sent %v", got)
	}
	if !strings.Contains(out, "no pools") {
		t.Errorf("output: %s", out)
	}

	// naming no pools must not quietly take the ingester out of all of them
	f = newIngesterFake(t)
	f.on("PUT /api/dynamic-ingesters/"+ingA+"/pools", `{"Pools":[]}`)
	for _, args := range [][]string{{ingA}, {ingA, " , "}, {}, {"--clear"}, {"--clear", ingA, "east"}} {
		mustFail(t, setPools(), args...)
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a refused change reached the server: %v", got)
	}
}

func TestListPoolsAndClasses(t *testing.T) {
	f := newFake(t)
	f.on("POST /api/list/ingester-pools", list(`{"Name":"east"}`, `{"Name":`+jsonOf("edge"+esc)+`}`))
	f.on("POST /api/list/ingester-classes", list(`{"Name":`+jsonOf("hosted"+esc)+`}`))

	for name, out := range map[string]string{
		"pools":   mustRun(t, listPools(), "--csv"),
		"classes": mustRun(t, listClasses(), "--csv"),
	} {
		if strings.ContainsAny(out, "\x1b\x07") {
			t.Errorf("%s: escape sequences reached the terminal: %q", name, out)
		}
	}
	if out := mustRun(t, listPools(), "--csv"); !strings.Contains(out, "east") || !strings.Contains(out, "edge") {
		t.Errorf("pools:\n%s", out)
	}
}

func TestKinds(t *testing.T) {
	f := newFake(t)
	kind := `{"Kind":"Okta","CredentialID":"` + credA + `","Plugin":{"PluginID":"okta.example.com","Version":"1.2.0","Digest":"ab"},"Singleton":true,"Metadata":{"Description":` + jsonOf("Collects the Okta system log."+esc) + `,
		"Documentation":[{"Name":"Hosted ingesters","Link":"https://docs.gravwell.io/ingesters/hosted.html"}],"Icon":"<svg/>","Version":"1.2.0"},
		"Variables":[
		{"Name":"Domain","Type":"string","Description":` + jsonOf("The Okta domain."+esc) + `,"Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Value":""},
		{"Name":"Token","Type":"secret","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":{"Field":"Auth","Values":["token",""]},"Set":false},
		{"Name":"Auth","Type":"string","Description":"","Enum":["token","oauth"],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":""}]}`
	// the same kind as ingesters on the other credential registered it: not a singleton, and one variable
	theirs := `{"Kind":"Okta","CredentialID":"` + credB + `","Singleton":false,"Metadata":{"Description":"","Documentation":[],"Icon":"","Version":"0.9.0"},
		"Variables":[{"Name":"Tenant","Type":"string","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":""}]}`
	f.on("POST /api/list/ingester-credential-kinds", list(kind, theirs))
	f.on("GET /api/ingester-credentials/"+credA+"/kinds/Okta", kind)
	f.on("GET /api/ingester-credentials/"+credB+"/kinds/Okta", theirs)
	f.on("GET /api/ingester-credentials/"+credB+"/kinds/Tenable", strings.Replace(theirs, "Okta", "Tenable", 1))

	// a kind is listed once for each credential, each row saying whose it is
	out := mustRun(t, listKinds(), "--csv", "--all-columns")
	for _, want := range []string{"Okta", "1.2.0", "Domain", "Collects the Okta system log.", "edge-hosts", credA, "branch", credB, "0.9.0", "delivered", "compiled-in"} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}
	if got := f.calls(http.MethodPost); len(got) == 0 || strings.Contains(strings.Join(got, "\n"), "CredentialID") {
		t.Errorf("a list of every kind was filtered: %v", got)
	}
	// --credential asks the server for one credential's kinds, by the ID its name resolves to
	f.seen = nil
	mustRun(t, listKinds(), "--csv", "--credential", "edge-hosts")
	filter := `"Filters":[{"Key":"CredentialID","Operation":"=","Values":["` + credA + `"]}]`
	var filtered bool
	for _, c := range f.calls(http.MethodPost) {
		if strings.HasPrefix(c, "POST /api/list/ingester-credential-kinds ") {
			filtered = strings.Contains(c, filter)
		}
	}
	if !filtered {
		t.Errorf("--credential did not filter the listing: %v", f.calls(http.MethodPost))
	}
	if msg := mustFail(t, listKinds(), "--csv", "--credential", "nope"); !strings.Contains(msg, "not a known ingester credential") {
		t.Errorf("an unknown credential: %s", msg)
	}

	// a kind is read as one credential's ingesters registered it, so the credential has to be given
	if msg := mustFail(t, getKinds(), "Okta"); !strings.Contains(msg, "--credential is required") {
		t.Errorf("a kind was read without a credential: %s", msg)
	}
	if got := mustRun(t, getKinds(), "--csv", "--credential", "branch", "Okta"); !strings.Contains(got, "Tenant") || strings.Contains(got, "Domain") {
		t.Errorf("the other credential's Okta is not its own registration:\n%s", got)
	}
	pretty := mustRun(t, getKinds(), "--credential", "edge-hosts", "Okta")
	for _, want := range []string{"Domain", "required", `required when Auth is "token" or ""`, "one of: token, oauth", "docs.gravwell.io", "edge-hosts", credA} {
		if !strings.Contains(pretty, want) {
			t.Errorf("the pretty view lacks %q:\n%s", want, pretty)
		}
	}
	// the icon is markup for a browser and has no place in a terminal
	if strings.Contains(pretty, "<svg") {
		t.Errorf("the icon was printed:\n%s", pretty)
	}
	for name, o := range map[string]string{"list": out, "pretty": pretty, "csv": mustRun(t, getKinds(), "--csv", "--all-columns", "--credential", credA, "Okta")} {
		if strings.ContainsAny(o, "\x1b\x07") {
			t.Errorf("%s: a plugin author's text reached the terminal with its escape sequences: %q", name, o)
		}
	}

	if msg := mustFail(t, getKinds(), "--credential", "edge-hosts", "Nope"); !strings.Contains(msg, "not a known ingester kind") {
		t.Errorf("an unknown kind: %s", msg)
	}
	// a kind only the other credential's ingesters registered is unknown here, and the refusal says where it looked
	msg := mustFail(t, getKinds(), "--credential", "edge-hosts", "Tenable")
	for _, want := range []string{`"Tenable" is not a known ingester kind for credential edge-hosts`, "kinds list --credential"} {
		if !strings.Contains(msg, want) {
			t.Errorf("a kind registered with another credential only: the refusal lacks %q: %s", want, msg)
		}
	}
	if mustRun(t, getKinds(), "--csv", "--credential", "branch", "Tenable") == "" {
		t.Error("the credential that registered the kind could not read it")
	}
}

// Every route under this nav is admin-only, so every command must say so: gwcli hides and refuses commands
// by these annotations before a request is ever made.
func TestEveryCommandIsAdminOnly(t *testing.T) {
	nav := NewNav()
	var walk func(*cobra.Command, string)
	seen := map[string]bool{}
	walk = func(c *cobra.Command, path string) {
		path = strings.TrimSpace(path + " " + c.Name())
		seen[path] = true
		if c.Annotations["user_is_admin"] == "" {
			t.Errorf("%s doesn't require an admin", path)
		}
		for _, sub := range c.Commands() {
			walk(sub, path)
		}
	}
	walk(nav, "")

	for _, want := range []string{
		"ingesters list", "ingesters get", "ingesters forget", "ingesters delete", "ingesters classes", "ingesters ca",
		"ingesters credentials list", "ingesters credentials get", "ingesters credentials create",
		"ingesters credentials rename", "ingesters credentials regenerate", "ingesters credentials revoke",
		"ingesters credentials delete",
		"ingesters kinds list", "ingesters kinds get",
		"ingesters plugins list", "ingesters plugins get", "ingesters plugins manifest", "ingesters plugins upload",
		"ingesters plugins enable", "ingesters plugins disable", "ingesters plugins offer",
		"ingesters plugins delete-version", "ingesters plugins delete",
		"ingesters pools list", "ingesters pools set",
		"ingesters runners list", "ingesters runners get", "ingesters runners create", "ingesters runners update",
		"ingesters runners delete",
	} {
		if !seen[want] {
			t.Errorf("command %q is missing; have %v", want, seen)
		}
	}
}

// The same actions run from gwcli's interactive prompt, where the typed line reaches the action as tokens
// through its model and not through cobra. A flag or an argument must mean the same thing there.
func TestActionsFromThePrompt(t *testing.T) {
	f := newRunnerFake(t, false, false)
	f.on("PUT /api/ingester-credentials/"+credA+"/revoke", ``)
	f.on("PUT /api/dynamic-ingesters/"+ingA+"/pools", `{"Pools":["east"]}`)

	prompt := func(pair action.Pair, tokens ...string) (invalid string) {
		t.Helper()
		if err := pair.Model.Reset(); err != nil {
			t.Fatal(err)
		}
		invalid, _, err := pair.Model.SetArgs(nil, tokens, 80, 24)
		if err != nil {
			t.Fatalf("%v: %v", tokens, err)
		}
		if invalid == "" {
			pair.Model.Update(nil)
			if !pair.Model.Done() {
				t.Fatalf("%v: the action didn't finish", tokens)
			}
		}
		return invalid
	}

	if inv := prompt(revokeCredentials(), "edge-hosts"); inv != "" {
		t.Fatalf("refused: %s", inv)
	}
	if inv := prompt(updateRunner(), "--set", "Batch-Size=500", "--unbind", "okta-production"); inv != "" {
		t.Fatalf("refused: %s", inv)
	}
	if inv := prompt(setPools(), ingA, "east"); inv != "" {
		t.Fatalf("refused: %s", inv)
	}
	want := []string{
		"PUT /api/ingester-credentials/" + credA + "/revoke",
		"PATCH /api/ingester-runners/" + runnerA + ` {"CredentialID":null,"Variables":[{"Name":"Domain","Value":"example.okta.com"},` +
			`{"Name":"Token"},{"Name":"Batch-Size","Value":500}],"Version":7}`,
		"PUT /api/dynamic-ingesters/" + ingA + `/pools {"Pools":["east"]}`,
	}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
	}

	// what is refused from a script is refused at the prompt, before anything is sent
	f = newRunnerFake(t, false, false)
	for _, inv := range []string{
		prompt(setPools(), ingA),
		prompt(revokeCredentials()),
		prompt(updateRunner()),
		prompt(createRunner(), "--name", "r"),
		prompt(renameCredential(), "edge-hosts"),
	} {
		if inv == "" {
			t.Error("a bad line was accepted at the prompt")
		}
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a refused line reached the server: %v", got)
	}

	// a second run of the same action must not see the first run's flags
	pair := updateRunner()
	f = newRunnerFake(t, false, false)
	prompt(pair, "--unbind", runnerA)
	prompt(pair, "--name", "again", runnerA)
	want = []string{
		"PATCH /api/ingester-runners/" + runnerA + ` {"CredentialID":null}`,
		"PATCH /api/ingester-runners/" + runnerA + ` {"Name":"again"}`,
	}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
	}
}
