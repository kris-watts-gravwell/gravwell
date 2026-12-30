/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"encoding/json"
	"encoding/json/jsontext"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
)

func variable(name, typ, value string) types.IngesterConfigVariable {
	v := types.IngesterConfigVariable{Name: name, Type: typ, Enum: []string{}, Metadata: map[string]string{}}
	if value != "" {
		v.Value = jsontext.Value(value)
	}
	return v
}

// oktaVariables is a kind's worth of variables as a runner holds them: some set, some not.
func oktaVariables() []types.IngesterConfigVariable {
	token := variable("Token", types.IngesterVarSecret, "")
	token.Set = true
	stored := variable("Stored", types.IngesterVarSecret, "")
	stored.Set = true
	stored.Metadata = map[string]string{types.IngesterVarSecretID: "s1", types.IngesterVarSecretEnabled: "true"}
	return []types.IngesterConfigVariable{
		variable("Domain", types.IngesterVarString, `"example.okta.com"`),
		token,
		stored,
		variable("Batch-Size", types.IngesterVarInt, `9007199254740993`),
		variable("Verify", types.IngesterVarBool, `false`),
		variable("Tags", types.IngesterVarStringList, `["a","b"]`),
		variable("Proxy", types.IngesterVarString, `""`),
		variable("Ratio", types.IngesterVarFloat, `null`),
		variable("Nested", types.IngesterVarStruct, `[{"Name":"x"}]`),
	}
}

// encode renders request variables as the API would receive them.
func encode(t *testing.T, vars []types.IngesterRunnerRequestVariable) string {
	t.Helper()
	b, err := json.Marshal(vars)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildVariablesForCreate(t *testing.T) {
	got, err := buildVariables("Okta", oktaVariables(), variableChanges{
		set: []assignment{
			{"Domain", "new.okta.com"}, {"Batch-Size", "500"}, {"Verify", "true"}, {"Tags", "x, y"}, {"Ratio", "0.5"}, {"Token", "s3cr3t"},
		},
		secrets: []assignment{{"Stored", " s9 "}},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	// only what was asked for, in the kind's order, each as its own JSON type
	want := `[{"Name":"Domain","Value":"new.okta.com"},{"Name":"Token","Value":"s3cr3t"},` +
		`{"Name":"Stored","Metadata":{"secret_enabled":"true","secret_id":"s9"}},` +
		`{"Name":"Batch-Size","Value":500},{"Name":"Verify","Value":true},{"Name":"Tags","Value":["x","y"]},{"Name":"Ratio","Value":0.5}]`
	if enc := encode(t, got); enc != want {
		t.Fatalf("got\n  %s\nwant\n  %s", enc, want)
	}
}

// An update's Variables replaces every value the runner sets, so what isn't changed has to be sent back as read.
func TestBuildVariablesForUpdateKeepsTheRest(t *testing.T) {
	got, err := buildVariables("Okta", oktaVariables(), variableChanges{
		set:   []assignment{{"Proxy", "http://proxy:3128"}},
		unset: []string{"Tags"},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"Name":"Domain","Value":"example.okta.com"},` +
		// a secret is never returned, and is kept by sending no Value
		`{"Name":"Token"},{"Name":"Stored"},` +
		// an integer past 2^53 goes back digit for digit
		`{"Name":"Batch-Size","Value":9007199254740993},` +
		// false is a value, and must not be dropped as if it were unset
		`{"Name":"Verify","Value":false},` +
		`{"Name":"Tags"},` +
		`{"Name":"Proxy","Value":"http://proxy:3128"},` +
		`{"Name":"Ratio"}]` // the struct variable can't be configured and is left out
	if enc := encode(t, got); enc != want {
		t.Fatalf("got\n  %s\nwant\n  %s", enc, want)
	}
}

func TestBuildVariablesSecrets(t *testing.T) {
	// leaving a secret's Value out keeps it, so clearing one takes an empty string
	got, err := buildVariables("Okta", oktaVariables(), variableChanges{unset: []string{"Token"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if enc := encode(t, got); !strings.Contains(enc, `{"Name":"Token","Value":"","Metadata":{}}`) {
		t.Fatalf("unsetting a secret must send an empty value: %s", enc)
	}

	// a literal value replaces a reference to a stored secret; the two can't be held together
	got, err = buildVariables("Okta", oktaVariables(), variableChanges{set: []assignment{{"Stored", "typed"}}}, true)
	if err != nil {
		t.Fatal(err)
	}
	if enc := encode(t, got); !strings.Contains(enc, `{"Name":"Stored","Value":"typed","Metadata":{}}`) {
		t.Fatalf("a literal secret must clear the stored-secret reference: %s", enc)
	}

	// commas and equals signs in a secret are part of it
	got, err = buildVariables("Okta", oktaVariables(), variableChanges{set: []assignment{{"Token", "a,b=c "}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if enc := encode(t, got); enc != `[{"Name":"Token","Value":"a,b=c "}]` {
		t.Fatalf("a secret was altered: %s", enc)
	}
}

func TestBuildVariablesRefusals(t *testing.T) {
	tests := []struct {
		name string
		ch   variableChanges
		want string
	}{
		{"a name the kind doesn't have", variableChanges{set: []assignment{{"Domian", "x"}}}, `no variable "Domian"`},
		{"names are case-sensitive", variableChanges{set: []assignment{{"domain", "x"}}}, `no variable "domain"`},
		{"an unknown name to unset", variableChanges{unset: []string{"Nope"}}, `no variable "Nope"`},
		{"a struct", variableChanges{set: []assignment{{"Nested", "x"}}}, "can't be configured"},
		{"a number that isn't one", variableChanges{set: []assignment{{"Batch-Size", "lots"}}}, "takes a int"},
		{"a boolean that isn't one", variableChanges{set: []assignment{{"Verify", "maybe"}}}, "takes a bool"},
		{"set twice", variableChanges{set: []assignment{{"Domain", "a"}, {"Domain", "b"}}}, "more than once"},
		{"set and unset", variableChanges{set: []assignment{{"Domain", "a"}}, unset: []string{"Domain"}}, "more than once"},
		{"set and filled from a stored secret", variableChanges{set: []assignment{{"Token", "a"}}, secrets: []assignment{{"Token", "s1"}}}, "more than once"},
		{"a stored secret for a plain variable", variableChanges{secrets: []assignment{{"Domain", "s1"}}}, "only a secret"},
		{"a stored secret with no ID", variableChanges{secrets: []assignment{{"Token", "  "}}}, "needs the ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := buildVariables("Okta", oktaVariables(), tt.ch, true)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want an error holding %q", err, tt.want)
			}
		})
	}

	// a value that doesn't fit may be a secret typed against the wrong variable: it stays out of the message
	_, err := buildVariables("Okta", oktaVariables(), variableChanges{set: []assignment{{"Batch-Size", "hunter2"}}}, true)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("the rejected value was echoed: %v", err)
	}
}

func TestParseAssignments(t *testing.T) {
	got, err := parseAssignments("set", []string{"A=1", " B = two=2 ", "C="})
	if err != nil {
		t.Fatal(err)
	}
	want := []assignment{{"A", "1"}, {"B", " two=2 "}, {"C", ""}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"novalue", "=x", " =x", ""} {
		if _, err := parseAssignments("set", []string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestReadValueFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	got, err := readValueFiles("set-file", []assignment{
		{"Unix", write("a", "tok\n")},
		{"Windows", write("b", "tok\r\n")},
		{"Bare", write("c", "tok")},
		{"Inner", write("d", "line1\nline2\n\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []assignment{{"Unix", "tok"}, {"Windows", "tok"}, {"Bare", "tok"}, {"Inner", "line1\nline2\n"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := readValueFiles("set-file", []assignment{{"Token", filepath.Join(dir, "missing")}}); err == nil {
		t.Fatal("a missing file was accepted")
	}
}

const kindJSON = `{"Kind":"Okta","CredentialID":"` + credA + `","Singleton":false,"Metadata":{"Description":"","Documentation":[],"Icon":"","Version":"1.2.0"},"Variables":[
 {"Name":"Domain","Type":"string","Description":"","Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Value":""},
 {"Name":"Token","Type":"secret","Description":"","Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Set":false},
 {"Name":"Batch-Size","Type":"int","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":null}]}`

func runnerJSON(singleton, orphaned bool) string {
	return `{"ID":"` + runnerA + `","Name":"okta-production","Kind":"Okta","CredentialID":"` + credA + `","Singleton":` + jsonOf(singleton) +
		`,"Running":true,"Orphaned":` + jsonOf(orphaned) + `,"Fault":"","Version":7,"UpdatedAt":"2026-12-01T00:00:00Z",
		"Assigned":{"Classes":["hosted"],"Pool":"","UUIDs":[]},"Tasked":["` + ingA + `"],
		"Statuses":[{"Ingester":"` + ingA + `","CredentialID":"` + credA + `","Class":"hosted","Connected":true,"Reported":true,
			"Error":` + jsonOf("bad token"+esc) + `,"Since":"2026-12-01T00:00:00Z","Updated":"2026-12-01T00:00:00Z"}],
		"Variables":[
		 {"Name":"Domain","Type":"string","Description":"","Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Value":"example.okta.com"},
		 {"Name":"Token","Type":"secret","Description":"","Enum":[],"Metadata":{},"Required":true,"RequiredNow":true,"RequiredWhen":null,"Set":true},
		 {"Name":"Batch-Size","Type":"int","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":100}]}`
}

// newRunnerFake seeds the kind and one runner.
func newRunnerFake(t *testing.T, singleton, orphaned bool) *fakeAPI {
	t.Helper()
	f := newFake(t)
	r := runnerJSON(singleton, orphaned)
	// ingesters on both credentials have registered Okta
	f.on("GET /api/ingester-credentials/"+credA+"/kinds/Okta", kindJSON)
	f.on("GET /api/ingester-credentials/"+credB+"/kinds/Okta", strings.Replace(kindJSON, credA, credB, 1))
	f.on("POST /api/list/ingester-runners", list(r))
	f.on("GET /api/ingester-runners/"+runnerA, r)
	f.on("POST /api/ingester-runners", r)
	f.on("PATCH /api/ingester-runners/"+runnerA, r)
	f.on("DELETE /api/ingester-runners/"+runnerA, ``)
	return f
}

func TestCreateRunner(t *testing.T) {
	f := newRunnerFake(t, false, false)
	tokenFile := filepath.Join(t.TempDir(), "okta.token")
	if err := os.WriteFile(tokenFile, []byte("s3cr3t\n"), 0600); err != nil {
		t.Fatal(err)
	}

	out := mustRun(t, createRunner(),
		"--name", "okta-production", "--kind", "Okta", "--credential", "edge-hosts",
		"--set", "Domain=example.okta.com", "--set", "Batch-Size=500", "--set-file", "Token="+tokenFile,
		"--class", "hosted,edge", "--pool", "east", "--ingester", strings.ToUpper(ingA))

	want := `POST /api/ingester-runners {"Name":"okta-production","Kind":"Okta","CredentialID":"` + credA + `",` +
		`"Variables":[{"Name":"Domain","Value":"example.okta.com"},{"Name":"Token","Value":"s3cr3t"},{"Name":"Batch-Size","Value":500}],` +
		`"Assigned":{"Classes":["hosted","edge"],"Pool":"east","UUIDs":["` + ingA + `"]}}`
	if got := f.writes(); !slices.Equal(got, []string{want}) {
		t.Fatalf("sent\n  %v\nwant\n  %s", got, want)
	}
	if strings.Contains(out, "s3cr3t") {
		t.Fatalf("a secret was printed: %s", out)
	}
	if !strings.Contains(out, runnerA) {
		t.Errorf("output lacks the runner's ID: %s", out)
	}
}

// With no filter given, no assignment is sent, and the server applies its own default.
func TestCreateRunnerWithoutAssignment(t *testing.T) {
	f := newRunnerFake(t, false, false)

	// the credential is revoked: the runner is made, and the operator is told it reaches nothing
	out := mustRun(t, createRunner(), "--name", "r", "--kind", "Okta", "--credential", credB)

	want := `POST /api/ingester-runners {"Name":"r","Kind":"Okta","CredentialID":"` + credB + `"}`
	if got := f.writes(); !slices.Equal(got, []string{want}) {
		t.Fatalf("sent\n  %v\nwant\n  %s", got, want)
	}
	if !strings.Contains(out, "revoked") {
		t.Errorf("nothing says the credential is revoked: %s", out)
	}
}

// A runner is built from the kind as its own credential's ingesters registered it. A credential whose
// ingesters have not registered the kind can't have a runner of it, whoever else has, and its variables are
// never taken from another credential's registration.
func TestCreateRunnerReadsTheKindUnderItsCredential(t *testing.T) {
	f := newFake(t)
	f.on("GET /api/ingester-credentials/"+credA+"/kinds/Okta", kindJSON)
	// the other credential's Okta has no Domain, and one variable of its own
	f.on("GET /api/ingester-credentials/"+credB+"/kinds/Okta", `{"Kind":"Okta","CredentialID":"`+credB+`","Singleton":false,
		"Metadata":{"Description":"","Documentation":[],"Icon":"","Version":""},"Variables":[
		{"Name":"Tenant","Type":"string","Description":"","Enum":[],"Metadata":{},"Required":false,"RequiredNow":false,"RequiredWhen":null,"Value":""}]}`)
	f.on("POST /api/ingester-runners", runnerJSON(false, false))

	mustRun(t, createRunner(), "--name", "r", "--kind", "Okta", "--credential", "branch", "--set", "Tenant=acme")
	want := `POST /api/ingester-runners {"Name":"r","Kind":"Okta","CredentialID":"` + credB + `","Variables":[{"Name":"Tenant","Value":"acme"}]}`
	if got := f.writes(); !slices.Equal(got, []string{want}) {
		t.Fatalf("sent\n  %v\nwant\n  %s", got, want)
	}
	// a variable only the other credential's registration has is not one of this credential's
	f.seen = nil
	if msg := mustFail(t, createRunner(), "--name", "r", "--kind", "Okta", "--credential", "branch", "--set", "Domain=x"); !strings.Contains(msg, `no variable "Domain"`) {
		t.Errorf("a variable from another credential's registration: %s", msg)
	}
	// and a kind only another credential registered is refused before anything is sent
	f.on("GET /api/ingester-credentials/"+credA+"/kinds/Slack", strings.Replace(kindJSON, "Okta", "Slack", 1))
	msg := mustFail(t, createRunner(), "--name", "r", "--kind", "Slack", "--credential", "branch")
	if !strings.Contains(msg, `"Slack" is not a known ingester kind for credential branch`) {
		t.Errorf("a kind the credential has not registered: %s", msg)
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a refused create sent %v", got)
	}
	for _, c := range f.calls(http.MethodGet) {
		if strings.Contains(c, credA+"/kinds/") {
			t.Errorf("the kind was read under a credential the runner is not bound to: %s", c)
		}
	}
}

func TestCreateRunnerRefusals(t *testing.T) {
	base := []string{"--name", "r", "--kind", "Okta", "--credential", "edge-hosts"}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no name", []string{"--kind", "Okta", "--credential", "edge-hosts"}, "--name is required"},
		{"no kind", []string{"--name", "r", "--credential", "edge-hosts"}, "--kind is required"},
		{"no credential", []string{"--name", "r", "--kind", "Okta"}, "--credential is required"},
		{"a stray argument", append(slices.Clone(base), "extra"), "unexpected argument"},
		{"an unknown kind", []string{"--name", "r", "--kind", "Nope", "--credential", "edge-hosts"}, "not a known ingester kind"},
		{"an unknown credential", []string{"--name", "r", "--kind", "Okta", "--credential", "nope"}, "not a known ingester credential"},
		// the API would ignore the name and store a runner without the value
		{"a mistyped variable", append(slices.Clone(base), "--set", "Domian=x"), `no variable "Domian"`},
		{"a value of the wrong type", append(slices.Clone(base), "--set", "Batch-Size=many"), "takes a int"},
		{"not NAME=VALUE", append(slices.Clone(base), "--set", "Domain"), "NAME=VALUE"},
		{"an ingester that isn't a UUID", append(slices.Clone(base), "--ingester", "web-01"), "UUID"},
		{"a missing value file", append(slices.Clone(base), "--set-file", "Token=/no/such/file"), "no such file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRunnerFake(t, false, false)
			msg := mustFail(t, createRunner(), tt.args...)
			if !strings.Contains(msg, tt.want) {
				t.Errorf("got %q, want it to hold %q", msg, tt.want)
			}
			if got := f.writes(); len(got) != 0 {
				t.Fatalf("a refused runner reached the server: %v", got)
			}
		})
	}
}

func TestUpdateRunner(t *testing.T) {
	patch := func(body string) []string {
		return []string{"PATCH /api/ingester-runners/" + runnerA + " " + body}
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"rename, by name", []string{"--name", "okta-eu", "okta-production"}, `{"Name":"okta-eu"}`},
		{"rebind", []string{"--credential", "branch", runnerA}, `{"CredentialID":"` + credB + `"}`},
		{"unbind sends null", []string{"--unbind", runnerA}, `{"CredentialID":null}`},
		{"replace a filter", []string{"--class", "edge", "--pool", "east", runnerA}, `{"Assigned":{"Classes":["edge"],"Pool":"east"}}`},
		{"remove filters", []string{"--any-class", "--any-pool", "--any-ingester", runnerA}, `{"Assigned":{"Classes":[],"Pool":"","UUIDs":[]}}`},
		{"pin to ingesters", []string{"--ingester", ingA + "," + ingB, runnerA}, `{"Assigned":{"UUIDs":["` + ingA + `","` + ingB + `"]}}`},
		// the other values go back as read, the secret is kept by sending no Value,
		// and the version read makes the update conditional
		{"change one variable", []string{"--set", "Batch-Size=500", runnerA},
			`{"Variables":[{"Name":"Domain","Value":"example.okta.com"},{"Name":"Token"},{"Name":"Batch-Size","Value":500}],"Version":7}`},
		{"unset a variable", []string{"--unset", "Batch-Size", runnerA},
			`{"Variables":[{"Name":"Domain","Value":"example.okta.com"},{"Name":"Token"},{"Name":"Batch-Size"}],"Version":7}`},
		// a change that sends no values must not carry a version: a moved pin would refuse it for no reason
		{"no version without variables", []string{"--name", "x", "--any-pool", runnerA}, `{"Name":"x","Assigned":{"Pool":""}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRunnerFake(t, false, false)
			mustRun(t, updateRunner(), tt.args...)
			if got, want := f.writes(), patch(tt.want); !slices.Equal(got, want) {
				t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
			}
		})
	}
}

func TestUpdateRunnerRefusals(t *testing.T) {
	tests := []struct {
		name      string
		singleton bool
		orphaned  bool
		args      []string
		want      string
	}{
		{"nothing to change", false, false, []string{runnerA}, "nothing to change"},
		{"no runner", false, false, []string{"--name", "x"}, "exactly 1 argument"},
		{"an unknown runner", false, false, []string{"--name", "x", "nope"}, "not a known runner"},
		{"an empty name", false, false, []string{"--name", " ", runnerA}, "can't be empty"},
		{"bind and unbind", false, false, []string{"--unbind", "--credential", "branch", runnerA}, "not both"},
		{"set and remove a filter", false, false, []string{"--class", "a", "--any-class", runnerA}, "not both"},
		{"an empty class", false, false, []string{"--class", " ", runnerA}, "--any-class"},
		{"a mistyped variable", false, false, []string{"--set", "Domian=x", runnerA}, `no variable "Domian"`},
		{"an unknown credential", false, false, []string{"--credential", "nope", runnerA}, "not a known ingester credential"},
		// for a singleton an empty list keeps the pin: the command would report success and change nothing
		{"unpinning a singleton", true, false, []string{"--any-ingester", runnerA}, "singleton"},
		{"two pins for a singleton", true, false, []string{"--ingester", ingA + "," + ingB, runnerA}, "exactly one"},
		{"an orphaned runner", false, true, []string{"--name", "x", runnerA}, "orphaned"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRunnerFake(t, tt.singleton, tt.orphaned)
			msg := mustFail(t, updateRunner(), tt.args...)
			if !strings.Contains(msg, tt.want) {
				t.Errorf("got %q, want it to hold %q", msg, tt.want)
			}
			if got := f.writes(); len(got) != 0 {
				t.Fatalf("a refused update reached the server: %v", got)
			}
		})
	}

	// a singleton can be moved to one ingester
	f := newRunnerFake(t, true, false)
	mustRun(t, updateRunner(), "--ingester", ingB, runnerA)
	if got := f.writes(); !slices.Equal(got, []string{"PATCH /api/ingester-runners/" + runnerA + ` {"Assigned":{"UUIDs":["` + ingB + `"]}}`}) {
		t.Fatalf("sent %v", got)
	}

	// the runner was stored since it was read: the server refuses, and so must the command
	f = newRunnerFake(t, false, false)
	f.fail("PATCH /api/ingester-runners/"+runnerA, http.StatusPreconditionFailed)
	mustFail(t, updateRunner(), "--set", "Batch-Size=1", runnerA)
}

// Two kinds can each have a runner of the same name, and a name must not pick one of them at random.
func TestResolveRunnerAmbiguousName(t *testing.T) {
	f := newRunnerFake(t, false, false)
	other := strings.Replace(strings.Replace(runnerJSON(false, false), runnerA, ingB, 1), `"Kind":"Okta"`, `"Kind":"Slack"`, 1)
	f.on("POST /api/list/ingester-runners", list(runnerJSON(false, false), other))

	msg := mustFail(t, updateRunner(), "--name", "x", "okta-production")
	for _, want := range []string{"2 runners are named", runnerA, ingB, "Slack"} {
		if !strings.Contains(msg, want) {
			t.Errorf("got %q, want it to hold %q", msg, want)
		}
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("an ambiguous update reached the server: %v", got)
	}
}

func TestGetRunnerNeverShowsASecretOrAnEscape(t *testing.T) {
	newRunnerFake(t, false, false)

	for _, args := range [][]string{{runnerA}, {"--csv", "--all-columns", runnerA}, {"--table", runnerA}} {
		out := mustRun(t, getRunners(), args...)
		if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\x07') {
			t.Errorf("%v: an ingester's text reached the terminal with its escape sequences: %q", args, out)
		}
		// a table wraps a long value, so look for the part that stays on one line
		if !strings.Contains(out, "example.okta") {
			t.Errorf("%v: the runner's values are missing:\n%s", args, out)
		}
		if !strings.Contains(out, "(set)") {
			t.Errorf("%v: nothing says the secret is set:\n%s", args, out)
		}
	}
	out := mustRun(t, getRunners(), runnerA)
	for _, want := range []string{"failed to load", "edge-hosts", ingA, "running"} {
		if !strings.Contains(out, want) {
			t.Errorf("the pretty view lacks %q:\n%s", want, out)
		}
	}
}

func TestShownValue(t *testing.T) {
	leaked := variable("Token", types.IngesterVarSecret, `"hunter2"`)
	leaked.Set = true
	if got := shownValue(leaked); got != "(set)" {
		t.Fatalf("a secret's value was rendered: %q", got)
	}
	stored := leaked
	stored.Metadata = map[string]string{types.IngesterVarSecretEnabled: "true", types.IngesterVarSecretID: "s1", types.IngesterVarSecretName: "okta" + esc}
	if got := shownValue(stored); got != "(set from stored secret okta[2J]0;owned)" {
		t.Fatalf("got %q", got)
	}
	if got := shownValue(variable("Token", types.IngesterVarSecret, "")); got != "" {
		t.Fatalf("an unset secret rendered as %q", got)
	}
	if got := shownValue(variable("Tags", types.IngesterVarStringList, `["a","b"]`)); got != "a,b" {
		t.Fatalf("got %q", got)
	}
}

func TestListAndDeleteRunners(t *testing.T) {
	f := newRunnerFake(t, false, false)

	out := mustRun(t, listRunners(), "--csv")
	for _, want := range []string{runnerA, "okta-production", "Okta"} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}

	mustRun(t, deleteRunners(), runnerA)
	if got := f.writes(); !slices.Equal(got, []string{"DELETE /api/ingester-runners/" + runnerA}) {
		t.Fatalf("sent %v", got)
	}
}
