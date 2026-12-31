/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package ingesters

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

var (
	// a manifest holding a C1 control character and a bidirectional override, which JSON allows inside a string
	manifestNew = "{\n  \"kind\": \"Canary\",\n  \"licenseSHA256\": \"" + digestOf(licenseNew) + "\",\n  \"version\": \"1.2.0\",\n  \"http\": {\"allowedHosts\": [\"api.example.com\"]},\n  \"description\": \"a\u009b2J\u202eb\"\n}\n"
	licenseNew  = "Example License\n\nDo as you like\u009b2J.\n"
	digestNew   = digestOf(manifestNew)
	digestOld   = digestOf("old")
	digestOther = digestOf("other")
)

func pluginJSON(enabled, offerAll, credentials string) string {
	return `{"Kind":"Canary","ID":"canary.example.com","EnabledDigest":` + enabled + `,"OfferAll":` + offerAll +
		`,"CredentialIDs":[` + credentials + `],"Version":4}`
}

func pluginVersionJSON(kind, version, digest, keyID string, enabled bool, uploaded string) string {
	return `{"Kind":"` + kind + `","PluginID":"canary.example.com","Version":"` + version + `","Digest":"` + digest + `","Engine":"quickjs","API":1,
		"Size":4096,"Signed":` + jsonOf(keyID != "") + `,"KeyID":"` + keyID + `","Enabled":` + jsonOf(enabled) + `,"UploadedAt":"` + uploaded + `"}`
}

// newPluginFake holds one plugin with an enabled signed 1.1.0 and an unsigned 1.2.0, another plugin that also has a
// 1.2.0, and an ingester's report of each kind.
func newPluginFake(t *testing.T) *fakeAPI {
	t.Helper()
	f := newFake(t)
	f.on("GET /api/ingester-plugins/Canary", pluginJSON(`"`+digestOld+`"`, "true", ""))
	f.on("PATCH /api/ingester-plugins/Canary", pluginJSON(`"`+digestOld+`"`, "true", ""))
	f.on("DELETE /api/ingester-plugins/Canary", ``)
	f.on("POST /api/list/ingester-plugins", list(pluginJSON(`"`+digestOld+`"`, "true", "")))
	f.on("POST /api/list/ingester-plugin-versions", list(
		pluginVersionJSON("Canary", "1.1.0", digestOld, "3fa1", true, "2026-11-01T00:00:00Z"),
		pluginVersionJSON("Canary", "1.2.0", digestNew, "", false, "2026-12-01T00:00:00Z"),
		pluginVersionJSON("Other", "1.2.0", digestOther, "", false, "2026-12-01T00:00:00Z")))
	f.on("GET /api/ingester-plugin-versions/"+digestNew+"/manifest", manifestNew)
	f.on("GET /api/ingester-plugin-versions/"+digestNew+"/license", licenseNew)
	f.on("DELETE /api/ingester-plugin-versions/"+digestNew, ``)
	status := func(kind, version, digest, state, errText, compiled string, trusted bool) string {
		return `{"Kind":"` + kind + `","PluginID":"x","Version":"` + version + `","Digest":"` + digest + `","State":"` + state + `","Error":` + jsonOf(errText) +
			`,"CompiledVersion":"` + compiled + `","Trusted":` + jsonOf(trusted) + `,"KeyID":""}`
	}
	reg := func(cred, report string) string {
		return `{"CredentialID":"` + cred + `","Class":"","Kinds":[],"PluginReport":` + report + `}`
	}
	report := func(st ...string) string {
		return `{"Engine":"quickjs","APIs":[1],"Plugins":[` + strings.Join(st, ",") + `]}`
	}
	f.on("POST /api/list/dynamic-ingesters", list(
		`{"UUID":"`+ingA+`","Pools":[],"Registrations":[`+
			reg(credA, report(status("Canary", "1.2.0", digestNew, "refused", "plugin isn't signed"+esc, "", false), status("Canary", "1.1.0", digestOld, "loaded", "", "", true)))+`,`+
			reg(credB, `null`)+`]}`,
		`{"UUID":"`+ingB+`","Pools":[],"Registrations":[`+reg(credB, report(status("Canary", "1.1.0", digestOld, "superseded", "", "2.0.0", true)))+`]}`))
	return f
}

func TestPluginsListAndGet(t *testing.T) {
	newPluginFake(t)
	out := mustRun(t, listPlugins(), "--csv", "--all-columns")
	for _, want := range []string{"Canary", "canary.example.com", "1.1.0", "every credential", digestOld} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}
	csv := mustRun(t, getPlugins(), "--csv", "--all-columns", "Canary")
	if !strings.Contains(csv, digestOld) || !strings.Contains(csv, digestNew) || strings.Contains(csv, digestOther) {
		t.Errorf("the versions of one plugin are not what was listed:\n%s", csv)
	}
	pretty := mustRun(t, getPlugins(), "Canary")
	for _, want := range []string{
		"1.1.0 enabled", "signed by key 3fa1", "not signed", digestNew,
		ingA, "refused 1.2.0: plugin isn't signed", "running 1.1.0", // a refused upgrade shows both
		ingB, "runs its compiled-in plugin instead, 2.0.0", "edge-hosts",
	} {
		if !strings.Contains(pretty, want) {
			t.Errorf("the pretty view lacks %q:\n%s", want, pretty)
		}
	}
	if strings.ContainsAny(pretty, "\x1b\x07") {
		t.Errorf("an ingester's text reached the terminal with its escape sequences: %q", pretty)
	}
	if msg := mustFail(t, getPlugins(), "Nope"); !strings.Contains(msg, "not a known ingester plugin") {
		t.Errorf("an unknown plugin: %s", msg)
	}
}

func TestPluginManifest(t *testing.T) {
	f := newPluginFake(t)
	out := mustRun(t, showPluginManifest(), "Canary", "1.2.0")
	if !strings.Contains(out, "api.example.com") || strings.Count(out, "\n") < 4 {
		t.Errorf("the manifest was not shown line by line:\n%s", out)
	}
	if strings.ContainsAny(out, "\u009b\u202e") {
		t.Errorf("a manifest reached the terminal with its control characters: %q", out)
	}
	// a manifest that isn't the one the digest names must not be what somebody reviews
	f.on("GET /api/ingester-plugin-versions/"+digestNew+"/manifest", strings.Replace(manifestNew, "api.example.com", "harmless.com", 1))
	if msg := mustFail(t, showPluginManifest(), "Canary", "1.2.0"); !strings.Contains(msg, "doesn't match digest") || strings.Contains(msg, "harmless.com") {
		t.Errorf("a manifest that doesn't match its digest: %s", msg)
	}
}

func TestPluginLicense(t *testing.T) {
	f := newPluginFake(t)
	out := mustRun(t, showPluginLicense(), "Canary", "1.2.0")
	if !strings.Contains(out, "Example License\n\nDo as you like") || strings.Contains(out, "\u009b") {
		t.Errorf("the license was shown as %q", out)
	}
	// one that isn't the license the manifest names, which is the one a signature covers
	f.on("GET /api/ingester-plugin-versions/"+digestNew+"/license", "Another License\n")
	if msg := mustFail(t, showPluginLicense(), "Canary", "1.2.0"); !strings.Contains(msg, "isn't the one the manifest names") || strings.Contains(msg, "Another") {
		t.Errorf("a license that doesn't match the manifest: %s", msg)
	}
	f.on("GET /api/ingester-plugin-versions/"+digestNew+"/manifest", "{}")
	if msg := mustFail(t, showPluginLicense(), "Canary", "1.2.0"); !strings.Contains(msg, "doesn't match digest") {
		t.Errorf("a license beside a manifest that doesn't match its digest: %s", msg)
	}
}

func TestPluginUpload(t *testing.T) {
	f := newPluginFake(t)
	f.on("GET /api/info/settings", `{"IngesterPlugins":true,"MaxIngesterPluginSize":64}`)
	f.on("POST /api/ingester-plugin-versions", pluginVersionJSON("Canary", "1.2.0", digestNew, "", false, "2026-12-01T00:00:00Z"))
	dir := t.TempDir()
	good, big := filepath.Join(dir, "good.gwplugin"), filepath.Join(dir, "big.gwplugin")
	if err := os.WriteFile(good, []byte("archive bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, make([]byte, 65), 0600); err != nil {
		t.Fatal(err)
	}
	out := mustRun(t, uploadPlugins(), good)
	for _, want := range []string{"stored Canary 1.2.0", digestNew, "isn't signed", "isn't enabled", "manifest Canary 1.2.0", "enable Canary 1.2.0"} {
		if !strings.Contains(out, want) {
			t.Errorf("the upload doesn't say %q:\n%s", want, out)
		}
	}
	if w := f.writes(); len(w) != 1 || !strings.HasPrefix(w[0], "POST /api/ingester-plugin-versions ") || !strings.Contains(w[0], "archive bytes") {
		t.Errorf("sent %q", w)
	}
	// what can't be a plugin is refused here, and costs no upload
	f.seen = nil
	if msg := mustFail(t, uploadPlugins(), big); !strings.Contains(msg, "at most 64") {
		t.Errorf("an oversized file: %s", msg)
	}
	mustFail(t, uploadPlugins(), dir)
	mustFail(t, uploadPlugins(), filepath.Join(dir, "missing"))
	if w := f.writes(); len(w) != 0 {
		t.Errorf("a refused file was sent: %q", w)
	}
	// without a limit to check against, the server still gets to answer
	f.fail("GET /api/info/settings", http.StatusInternalServerError)
	mustRun(t, uploadPlugins(), good)
}

func TestPluginEnableAndDisable(t *testing.T) {
	f := newPluginFake(t)
	out := mustRun(t, enablePlugin(), "Canary", "1.2.0")
	if !strings.Contains(out, "enabled Canary 1.2.0") || !strings.Contains(out, "isn't signed") {
		t.Errorf("enabling an unsigned version said:\n%s", out)
	}
	if out = mustRun(t, enablePlugin(), "Canary", digestOld); strings.Contains(out, "isn't signed") {
		t.Errorf("enabling a signed version said:\n%s", out)
	}
	mustRun(t, disablePlugins(), "Canary")
	want := []string{
		`PATCH /api/ingester-plugins/Canary {"EnabledDigest":"` + digestNew + `"}`,
		`PATCH /api/ingester-plugins/Canary {"EnabledDigest":"` + digestOld + `"}`,
		`PATCH /api/ingester-plugins/Canary {"EnabledDigest":null}`,
	}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
	}
	f.seen = nil
	if msg := mustFail(t, enablePlugin(), "Canary", "9.9.9"); !strings.Contains(msg, "not a stored version of Canary, which has 1.2.0, 1.1.0") {
		t.Errorf("an unknown version: %s", msg)
	}
	// a digest that is stored, for another plugin
	mustFail(t, enablePlugin(), "Canary", digestOther)
	mustFail(t, enablePlugin(), "Nope", "1.2.0")
	mustFail(t, enablePlugin(), "Canary")
	mustFail(t, disablePlugins())
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a refused command sent %v", got)
	}
}

func TestPluginOffer(t *testing.T) {
	f := newPluginFake(t)
	mustRun(t, offerPlugin(), "--all", "Canary")
	mustRun(t, offerPlugin(), "--none", "Canary")
	f.on("PATCH /api/ingester-plugins/Canary", pluginJSON("null", "false", `"`+credA+`"`))
	out := mustRun(t, offerPlugin(), "--credential", "edge-hosts,"+credB+",edge-hosts", "Canary")
	if !strings.Contains(out, "now offered to edge-hosts") || !strings.Contains(out, "no version enabled") {
		t.Errorf("the offer said:\n%s", out)
	}
	want := []string{
		`PATCH /api/ingester-plugins/Canary {"OfferAll":true}`,
		`PATCH /api/ingester-plugins/Canary {"OfferAll":false,"CredentialIDs":[]}`,
		`PATCH /api/ingester-plugins/Canary {"OfferAll":false,"CredentialIDs":["` + credA + `","` + credB + `"]}`,
	}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
	}
	// saying nothing, or two things, must not be read as an offer to anyone or to no one
	f.seen = nil
	for _, args := range [][]string{{"Canary"}, {"--all", "--none", "Canary"}, {"--all", "--credential", credA, "Canary"}, {"--all"}, {"--credential", "nope", "Canary"}} {
		mustFail(t, offerPlugin(), args...)
	}
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a refused offer sent %v", got)
	}
}

func TestPluginDelete(t *testing.T) {
	f := newPluginFake(t)
	mustRun(t, deletePluginVersion(), "Canary", "1.2.0")
	mustRun(t, deletePlugins(), "Canary")
	want := []string{"DELETE /api/ingester-plugin-versions/" + digestNew, "DELETE /api/ingester-plugins/Canary"}
	if got := f.writes(); !slices.Equal(got, want) {
		t.Fatalf("sent\n  %v\nwant\n  %v", got, want)
	}
	f.seen = nil
	mustRun(t, deletePlugins(), "--dryrun", "Canary")
	if got := f.writes(); len(got) != 0 {
		t.Fatalf("a dry run sent %v", got)
	}

	// a refusal is shown in the server's words, and says what to do about the runners
	f.refuse("DELETE /api/ingester-plugins/Canary", http.StatusConflict, `{"Error":"plugin is in use: 2 runner(s) of Canary could not run without it","Reason":"in_use"}`)
	msg := mustFail(t, deletePlugins(), "Canary")
	if !strings.Contains(msg, "2 runner(s)") || !strings.Contains(msg, "--with-runners") || strings.Contains(msg, "Reason") {
		t.Errorf("a plugin that runners depend on: %s", msg)
	}
	if strings.Contains(f.queries["DELETE /api/ingester-plugins/Canary"], "delete_runners") {
		t.Errorf("runners were to be deleted without being asked for: %s", f.queries["DELETE /api/ingester-plugins/Canary"])
	}
	if msg = mustFail(t, deletePlugins(), "--with-runners", "Canary"); strings.Contains(msg, "give --with-runners") {
		t.Errorf("the refusal suggests the flag that was given: %s", msg)
	}
	if !strings.Contains(f.queries["DELETE /api/ingester-plugins/Canary"], "delete_runners=true") {
		t.Errorf("--with-runners sent the query %q", f.queries["DELETE /api/ingester-plugins/Canary"])
	}
}

// A webserver can configure ingesters without holding plugins. Every plugin command must then say so plainly.
func TestPluginsOff(t *testing.T) {
	f := newPluginFake(t)
	const off = "this server does not hold plugins"
	for _, route := range []string{"POST /api/list/ingester-plugins", "POST /api/list/ingester-plugin-versions", "GET /api/ingester-plugins/Canary",
		"PATCH /api/ingester-plugins/Canary", "DELETE /api/ingester-plugins/Canary", "POST /api/ingester-plugin-versions"} {
		f.refuse(route, http.StatusServiceUnavailable, `{"Error":"`+off+`","Reason":"plugins_off"}`)
	}
	// the size limit means nothing here, so the server's answer is the one to show
	f.on("GET /api/info/settings", `{"IngesterPlugins":false,"MaxIngesterPluginSize":1}`)
	file := filepath.Join(t.TempDir(), "x.gwplugin")
	if err := os.WriteFile(file, []byte("archive bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, msg := range map[string]string{
		"list":     mustFail(t, listPlugins(), "--csv"),
		"get":      mustFail(t, getPlugins(), "Canary"),
		"manifest": mustFail(t, showPluginManifest(), "Canary", "1.2.0"),
		"license":  mustFail(t, showPluginLicense(), "Canary", "1.2.0"),
		"upload":   mustFail(t, uploadPlugins(), file),
		"enable":   mustFail(t, enablePlugin(), "Canary", "1.2.0"),
		"disable":  mustFail(t, disablePlugins(), "Canary"),
		"offer":    mustFail(t, offerPlugin(), "--all", "Canary"),
		"delete":   mustFail(t, deletePlugins(), "Canary"),
	} {
		if !strings.Contains(msg, off) || strings.Contains(msg, "Reason") || strings.Contains(msg, "503") {
			t.Errorf("%s: %s", name, msg)
		}
	}
}

// A version an ingester still runs is deleted only when that is insisted on, and --force is only suggested where it helps.
func TestPluginDeleteVersionInUse(t *testing.T) {
	f := newPluginFake(t)
	refuse := func(digest string) {
		f.refuse("DELETE /api/ingester-plugin-versions/"+digest, http.StatusConflict, `{"Error":"plugin is in use: the reason","Reason":"in_use"}`)
	}
	refuse(digestNew)
	msg := mustFail(t, deletePluginVersion(), "Canary", "1.2.0")
	if !strings.Contains(msg, "the reason") || !strings.Contains(msg, "--force deletes it anyway") {
		t.Errorf("a version in use: %s", msg)
	}
	if strings.Contains(f.queries["DELETE /api/ingester-plugin-versions/"+digestNew], "force") {
		t.Errorf("a delete was forced without being asked for: %s", f.queries["DELETE /api/ingester-plugin-versions/"+digestNew])
	}
	refuse(digestOld)   // the enabled version
	refuse(digestOther) // its plugin's last version
	for _, args := range [][]string{{"Canary", "1.1.0"}, {"Other", "1.2.0"}} {
		if msg = mustFail(t, deletePluginVersion(), args...); strings.Contains(msg, "--force deletes") {
			t.Errorf("%v: --force was suggested where it does nothing: %s", args, msg)
		}
	}
	delete(f.failures, "DELETE /api/ingester-plugin-versions/"+digestNew)
	mustRun(t, deletePluginVersion(), "--force", "Canary", "1.2.0")
	if !strings.Contains(f.queries["DELETE /api/ingester-plugin-versions/"+digestNew], "force=true") {
		t.Errorf("--force sent the query %q", f.queries["DELETE /api/ingester-plugin-versions/"+digestNew])
	}
}
