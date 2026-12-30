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
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/gwcli/action"
)

// inTempDir moves the test into an empty directory, where default credential paths land.
func inTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(des))
	for i, de := range des {
		names[i] = de.Name()
	}
	return names
}

// ownerOnly fails the test if anyone but the owner can read the file.
func ownerOnly(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return // permission bits don't describe access there
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("%s holds a private key and has mode %o, want 600", path, perm)
	}
}

func TestCreateCredential(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	f.on("POST /api/ingester-credentials", withValue(credentialJSON(credA, "edge-hosts", `null`)))

	out := mustRun(t, createCredential(), "--name", "edge-hosts")

	if got := f.calls(http.MethodPost); !slices.Equal(got, []string{`POST /api/ingester-credentials {"Name":"edge-hosts"}`}) {
		t.Fatalf("requests: %v", got)
	}
	path := filepath.Join(dir, "edge-hosts.pem")
	if got := readFile(t, path); got != fakePEM {
		t.Fatalf("the file holds %q, want the credential file", got)
	}
	ownerOnly(t, path)
	// the key goes to the file and nowhere else
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "MIIPfake") {
		t.Fatalf("the private key was printed: %s", out)
	}
	for _, want := range []string{credA, "edge-hosts.pem", "3b7e19c4"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
}

func TestCreateCredentialAtPath(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	f.on("POST /api/ingester-credentials", withValue(credentialJSON(credA, "edge-hosts", `null`)))
	path := filepath.Join(dir, "sub", "cred.pem")
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}

	mustRun(t, createCredential(), "--name", "edge-hosts", "--path", path)

	if got := readFile(t, path); got != fakePEM {
		t.Fatalf("the file holds %q", got)
	}
	ownerOnly(t, path)
	if got := entries(t, dir); !slices.Equal(got, []string{"sub"}) {
		t.Fatalf("a file was also written to the working directory: %v", got)
	}
}

// A file that can't be written must be found out before a credential is made, or the credential exists with
// its only key lost.
func TestCreateCredentialRefusesToOverwrite(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	f.on("POST /api/ingester-credentials", withValue(credentialJSON(credA, "edge-hosts", `null`)))
	path := filepath.Join(dir, "edge-hosts.pem")
	if err := os.WriteFile(path, []byte("an older credential"), 0600); err != nil {
		t.Fatal(err)
	}

	msg := mustFail(t, createCredential(), "--name", "edge-hosts")

	if !strings.Contains(msg, "will not be overwritten") {
		t.Errorf("the refusal doesn't say why: %s", msg)
	}
	if got := readFile(t, path); got != "an older credential" {
		t.Fatalf("the existing file was changed to %q", got)
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a credential was created with nowhere to put its key: %v", got)
	}
}

func TestCreateCredentialUnwritablePath(t *testing.T) {
	f := newFake(t)
	inTempDir(t)
	f.on("POST /api/ingester-credentials", withValue(credentialJSON(credA, "edge-hosts", `null`)))

	mustFail(t, createCredential(), "--name", "edge-hosts", "--path", filepath.Join("no-such-dir", "cred.pem"))

	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a credential was created with nowhere to put its key: %v", got)
	}
}

// If Gravwell refuses, the file made ready for the key must not be left behind, empty, looking like a credential.
func TestCreateCredentialServerFailureLeavesNoFile(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	f.fail("POST /api/ingester-credentials", http.StatusConflict)

	msg := mustFail(t, createCredential(), "--name", "edge-hosts")

	if !strings.Contains(msg, "the server said no") {
		t.Errorf("the server's reason was lost: %s", msg)
	}
	if got := entries(t, dir); len(got) != 0 {
		t.Fatalf("files were left behind: %v", got)
	}
}

// A credential's name is free text. The default file must land in the working directory whatever it holds.
// An answer that names the credential but carries no file must not leave an empty file behind and call it a
// credential. For a regeneration the old file is already dead, so the message has to say what to do next.
func TestCredentialAnswerWithoutAFile(t *testing.T) {
	for name, tc := range map[string]struct {
		route  string
		answer string
		action func() action.Pair
		args   []string
	}{
		"create": {
			route:  "POST /api/ingester-credentials",
			answer: credentialJSON(credA, "edge-hosts", `null`),
			action: createCredential,
			args:   []string{"--name", "edge-hosts"},
		},
		"regenerate": {
			route:  "POST /api/ingester-credentials/" + credA + "/regenerate",
			answer: credentialJSON(credA, "edge-hosts", `null`),
			action: regenerateCredential,
			args:   []string{"edge-hosts"},
		},
		"regenerate, blank file": {
			route:  "POST /api/ingester-credentials/" + credA + "/regenerate",
			answer: strings.TrimSuffix(credentialJSON(credA, "edge-hosts", `null`), "}") + `,"Value":" \n"}`,
			action: regenerateCredential,
			args:   []string{"edge-hosts"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			dir := inTempDir(t)
			f.on(tc.route, tc.answer)

			msg := mustFail(t, tc.action(), tc.args...)

			if got := entries(t, dir); len(got) != 0 {
				t.Fatalf("files were left behind: %v", got)
			}
			if strings.Contains(msg, "credential file written") {
				t.Fatalf("the command claimed it wrote a file: %s", msg)
			}
			for _, want := range []string{"without its file", "regenerate", credA} {
				if !strings.Contains(msg, want) {
					t.Errorf("the message has no %q: %s", want, msg)
				}
			}
		})
	}
}

func TestFileNameFor(t *testing.T) {
	tests := map[string]string{
		"edge-hosts":         "edge-hosts.pem",
		"Edge Hosts #2":      "Edge_Hosts__2.pem",
		"../../etc/cron.d/x": "_.._etc_cron.d_x.pem", // separators are replaced, then leading dots are trimmed
		"/etc/passwd":        "_etc_passwd.pem",
		`C:\Windows\x`:       "C__Windows_x.pem",
		"...":                "ingester-credential.pem",
		"":                   "ingester-credential.pem",
		".hidden":            "hidden.pem",
		"a\x00b\nc":          "a_b_c.pem",
		"über":               "_ber.pem",
	}
	for name, want := range tests {
		got := fileNameFor(name)
		if got != want {
			t.Errorf("fileNameFor(%q) = %q, want %q", name, got, want)
		}
		if filepath.Base(got) != got || strings.HasPrefix(got, ".") || strings.ContainsAny(got, `/\`) {
			t.Errorf("fileNameFor(%q) = %q is not a plain, visible file name", name, got)
		}
	}
}

func TestCreateCredentialNameCannotEscapeTheDirectory(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	name := "../escaped"
	f.on("POST /api/ingester-credentials", withValue(credentialJSON(credA, name, `null`)))

	mustRun(t, createCredential(), "--name", name)

	if got := entries(t, dir); len(got) != 1 {
		t.Fatalf("expected one file in the working directory, got %v", got)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escaped.pem")); err == nil {
		t.Fatal("the credential was written outside the working directory")
	}
}

func TestRegenerateCredential(t *testing.T) {
	f := newFake(t)
	dir := inTempDir(t)
	f.on("POST /api/ingester-credentials/"+credA+"/regenerate", withValue(credentialJSON(credA, "edge-hosts", `null`)))

	// by name, which resolves to the ID
	out := mustRun(t, regenerateCredential(), "edge-hosts")

	if got := f.writes(); !slices.Equal(got, []string{"POST /api/ingester-credentials/" + credA + "/regenerate"}) {
		t.Fatalf("requests: %v", got)
	}
	path := filepath.Join(dir, "edge-hosts.pem")
	if got := readFile(t, path); got != fakePEM {
		t.Fatalf("the file holds %q", got)
	}
	ownerOnly(t, path)
	if strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("the private key was printed: %s", out)
	}
	if !strings.Contains(out, "restart") {
		t.Errorf("the output doesn't say the ingesters need the new file and a restart: %s", out)
	}
}

// Regenerating makes the old file stop working at once. If the new one has nowhere to go, the credential
// must be left alone: otherwise every ingester on it is cut off and no usable key exists anywhere.
func TestRegenerateCredentialRefusesBeforeInvalidating(t *testing.T) {
	t.Run("the file exists", func(t *testing.T) {
		f := newFake(t)
		dir := inTempDir(t)
		f.on("POST /api/ingester-credentials/"+credA+"/regenerate", withValue(credentialJSON(credA, "edge-hosts", `null`)))
		path := filepath.Join(dir, "edge-hosts.pem")
		if err := os.WriteFile(path, []byte("the working credential"), 0600); err != nil {
			t.Fatal(err)
		}

		mustFail(t, regenerateCredential(), credA)

		if got := f.writes(); len(got) != 0 {
			t.Fatalf("the credential was regenerated with nowhere to put its key: %v", got)
		}
		if got := readFile(t, path); got != "the working credential" {
			t.Fatalf("the working credential file was changed to %q", got)
		}
	})
	t.Run("the credential is unknown", func(t *testing.T) {
		f := newFake(t)
		dir := inTempDir(t)

		msg := mustFail(t, regenerateCredential(), "no-such-credential")

		if !strings.Contains(msg, "not a known ingester credential") {
			t.Errorf("the refusal doesn't say the credential is unknown: %s", msg)
		}
		if got := f.writes(); len(got) != 0 {
			t.Fatalf("requests were made: %v", got)
		}
		if got := entries(t, dir); len(got) != 0 {
			t.Fatalf("files were left behind: %v", got)
		}
	})
	t.Run("the server refuses", func(t *testing.T) {
		f := newFake(t)
		dir := inTempDir(t)
		f.fail("POST /api/ingester-credentials/"+credA+"/regenerate", http.StatusInternalServerError)

		mustFail(t, regenerateCredential(), credA)

		if got := entries(t, dir); len(got) != 0 {
			t.Fatalf("an empty credential file was left behind: %v", got)
		}
	})
}

func TestRevokeCredentials(t *testing.T) {
	f := newFake(t)
	f.on("PUT /api/ingester-credentials/"+credA+"/revoke", ``)
	f.on("PUT /api/ingester-credentials/"+credB+"/revoke", ``)

	out := mustRun(t, revokeCredentials(), "edge-hosts", credB)

	want := []string{"PUT /api/ingester-credentials/" + credA + "/revoke", "PUT /api/ingester-credentials/" + credB + "/revoke"}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("requests: %v", got)
	}
	if !strings.Contains(out, credA) || !strings.Contains(out, credB) {
		t.Errorf("output: %s", out)
	}

	// one bad argument fails the command and doesn't stop the others
	f = newFake(t)
	f.on("PUT /api/ingester-credentials/"+credA+"/revoke", ``)
	mustFail(t, revokeCredentials(), "no-such-credential", "edge-hosts")
	if got := f.writes(); !slices.Equal(got, want[:1]) {
		t.Fatalf("requests: %v", got)
	}

	if msg := mustFail(t, revokeCredentials()); !strings.Contains(msg, "at least 1 argument") {
		t.Errorf("no arguments: %s", msg)
	}
}

func TestRenameCredential(t *testing.T) {
	f := newFake(t)
	f.on("PATCH /api/ingester-credentials/"+credA, credentialJSON(credA, "branch-offices", `null`))

	out := mustRun(t, renameCredential(), "--name", " branch-offices ", "edge-hosts")

	if got := f.writes(); !slices.Equal(got, []string{`PATCH /api/ingester-credentials/` + credA + ` {"Name":"branch-offices"}`}) {
		t.Fatalf("requests: %v", got)
	}
	if !strings.Contains(out, "branch-offices") {
		t.Errorf("output: %s", out)
	}

	f = newFake(t)
	for _, args := range [][]string{{"edge-hosts"}, {"--name", "  ", "edge-hosts"}, {"--name", "x"}, {"--name", "x", "a", "b"}} {
		mustFail(t, renameCredential(), args...)
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a bad rename reached the server: %v", got)
	}
}

func TestDeleteCredentials(t *testing.T) {
	f := newFake(t)
	f.on("DELETE /api/ingester-credentials/"+credA, ``)

	mustRun(t, deleteCredentials(), credA)
	if got := f.writes(); !slices.Equal(got, []string{"DELETE /api/ingester-credentials/" + credA}) {
		t.Fatalf("requests: %v", got)
	}

	// a dry run looks and doesn't touch
	f = newFake(t)
	f.on("DELETE /api/ingester-credentials/"+credA, ``)
	mustRun(t, deleteCredentials(), "--dryrun", credA)
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a dry run deleted: %v", got)
	}

	// a credential with runners bound to it is refused by the server, and the command must fail
	f = newFake(t)
	f.fail("DELETE /api/ingester-credentials/"+credA, http.StatusConflict)
	mustFail(t, deleteCredentials(), credA)
}

func TestGetCredentials(t *testing.T) {
	newFake(t)

	out := mustRun(t, getCredentials(), "--csv", "edge-hosts", credB)
	for _, want := range []string{credA, credB, "edge-hosts", "branch", "3b7e19c4"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	out = mustRun(t, getCredentials(), credB)
	if !strings.Contains(out, "REVOKED") {
		t.Errorf("a revoked credential isn't shown as revoked:\n%s", out)
	}
	out = mustRun(t, getCredentials(), credA)
	if strings.Contains(out, "REVOKED") || !strings.Contains(out, "active") {
		t.Errorf("a credential that isn't revoked is shown wrongly:\n%s", out)
	}

	mustFail(t, getCredentials(), "no-such-credential")
	mustFail(t, getCredentials())
}

func TestShowCA(t *testing.T) {
	const cert = "-----BEGIN CERTIFICATE-----\nMIICA\n-----END CERTIFICATE-----\n"
	f := newFake(t)
	dir := inTempDir(t)
	f.on("GET /api/info/ingester-ca", `{"Algorithm":"ML-DSA-65","Fingerprint":"abc123","Certificate":`+jsonOf(cert)+`}`)

	out := mustRun(t, showCA())
	for _, want := range []string{"ML-DSA-65", "abc123", "BEGIN CERTIFICATE"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	path := filepath.Join(dir, "ca.pem")
	out = mustRun(t, showCA(), "--output", path)
	if got := readFile(t, path); got != cert {
		t.Fatalf("the file holds %q", got)
	}
	if strings.Contains(out, "BEGIN CERTIFICATE") || !strings.Contains(out, "abc123") {
		t.Errorf("output: %s", out)
	}

	if msg := mustFail(t, showCA(), "--output", path); !strings.Contains(msg, "will not be overwritten") {
		t.Errorf("an existing file: %s", msg)
	}
}
