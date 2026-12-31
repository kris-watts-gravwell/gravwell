/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
)

const testDigest = `9b1e4c7a2f6d3e8b0a5c1f7e2d9b4a6c3e8f1d0b7a2c5e9f4d6b1a3c8e7f2d05`

// TestIngesterPluginRoutes checks the method, path and body of every call, and that a failure comes back as an error.
func TestIngesterPluginRoutes(t *testing.T) {
	const list = `{"Type":"x","TotalCount":0,"Results":[]}`
	digest := testDigest
	tests := []struct {
		name   string
		answer string
		do     func(*Client) error
		want   string
	}{
		{"list plugins", list, func(c *Client) error { _, err := c.ListIngesterPlugins(types.QueryOptions{}); return err },
			`POST /api/list/ingester-plugins`},
		{"get plugin", `{}`, func(c *Client) error { _, err := c.GetIngesterPlugin("Canary"); return err },
			`GET /api/ingester-plugins/Canary`},
		{"enable", `{}`, func(c *Client) error {
			_, err := c.UpdateIngesterPlugin("Canary", types.IngesterPluginPatch{EnabledDigest: types.NewOptional(&digest), Version: 4})
			return err
		}, `PATCH /api/ingester-plugins/Canary {"EnabledDigest":"` + testDigest + `","Version":4}`},
		// a null disables the plugin, and leaving the member out would change nothing
		{"disable", `{}`, func(c *Client) error {
			_, err := c.UpdateIngesterPlugin("Canary", types.IngesterPluginPatch{EnabledDigest: types.NewOptional[*string](nil)})
			return err
		}, `PATCH /api/ingester-plugins/Canary {"EnabledDigest":null}`},
		// an empty list offers the plugin to no one, so it has to be sent as one
		{"offer to no one", `{}`, func(c *Client) error {
			_, err := c.UpdateIngesterPlugin("Canary", types.IngesterPluginPatch{
				OfferAll: types.NewOptional(false), CredentialIDs: types.NewOptional([]string{})})
			return err
		}, `PATCH /api/ingester-plugins/Canary {"OfferAll":false,"CredentialIDs":[]}`},
		{"delete plugin", ``, func(c *Client) error { return c.DeleteIngesterPlugin("Canary", false) },
			`DELETE /api/ingester-plugins/Canary`},
		{"list versions", list, func(c *Client) error {
			_, err := c.ListIngesterPluginVersions(types.QueryOptions{})
			return err
		}, `POST /api/list/ingester-plugin-versions`},
		{"get version", `{}`, func(c *Client) error { _, err := c.GetIngesterPluginVersion(testDigest); return err },
			`GET /api/ingester-plugin-versions/` + testDigest},
		{"get manifest", `{}`, func(c *Client) error { _, err := c.GetIngesterPluginManifest(testDigest); return err },
			`GET /api/ingester-plugin-versions/` + testDigest + `/manifest`},
		{"get license", `x`, func(c *Client) error { _, err := c.GetIngesterPluginLicense(testDigest); return err },
			`GET /api/ingester-plugin-versions/` + testDigest + `/license`},
		{"download", `x`, func(c *Client) error { _, err := c.DownloadIngesterPluginVersion(testDigest); return err },
			`GET /api/ingester-plugin-versions/` + testDigest + `/content`},
		{"delete version", ``, func(c *Client) error { return c.DeleteIngesterPluginVersion(testDigest, false) },
			`DELETE /api/ingester-plugin-versions/` + testDigest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, rest, _ := strings.Cut(tt.want, " ")
			path, _, _ := strings.Cut(rest, " ")
			r, c := newRecorder(t)
			r.on(method, path, tt.answer)
			if err := tt.do(c); err != nil {
				t.Fatalf("call failed: %v", err)
			}
			got := r.only().String()
			if strings.HasPrefix(path, "/api/list/") {
				got = r.only().method + " " + r.only().path
			}
			if got != tt.want {
				t.Fatalf("sent\n  %s\nwant\n  %s", got, tt.want)
			}
			r, c = newRecorder(t)
			if err := tt.do(c); err == nil {
				t.Fatal("a 404 did not come back as an error")
			}
		})
	}
}

// Both overrides delete something the server would otherwise protect, so each is sent only when it was asked for.
func TestIngesterPluginDeleteOverrides(t *testing.T) {
	for _, on := range []bool{false, true} {
		queries := map[string]string{}
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(_ http.ResponseWriter, r *http.Request) { queries[r.URL.Path] = r.URL.RawQuery })
		c := newTestClient(t, mux)
		if err := errors.Join(c.DeleteIngesterPlugin("Canary", on), c.DeleteIngesterPluginVersion(testDigest, on)); err != nil {
			t.Fatal(err)
		}
		for path, param := range map[string]string{
			"/api/ingester-plugins/Canary":                "delete_runners=true",
			"/api/ingester-plugin-versions/" + testDigest: "force=true",
		} {
			if got := strings.Contains(queries[path], param); got != on {
				t.Errorf("override %v sent %s the query %q", on, path, queries[path])
			}
		}
	}
}

// The archive goes up as the one part the API reads, byte for byte.
func TestUploadIngesterPluginVersion(t *testing.T) {
	archive := []byte("\x1f\x8b\x00\xff\r\n--not a boundary\r\n")
	var got []byte
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/ingester-plugin-versions", func(w http.ResponseWriter, r *http.Request) {
		f, _, err := r.FormFile("Package")
		if err != nil {
			t.Errorf("the upload has no Package part: %v", err)
			return
		}
		defer f.Close()
		got, _ = io.ReadAll(f)
		io.WriteString(w, `{"Kind":"Canary","PluginID":"canary.example.com","Version":"1.2.0","Digest":"`+testDigest+`","Engine":"quickjs",
			"API":1,"Size":41237,"Signed":true,"KeyID":"3fa1","Enabled":false,"UploadedAt":"2026-12-31T10:15:02Z"}`)
	})
	pv, err := newTestClient(t, mux).UploadIngesterPluginVersion(archive)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, archive) {
		t.Errorf("the server received %q", got)
	}
	if pv.Kind != "Canary" || pv.PluginID != "canary.example.com" || pv.Version != "1.2.0" || pv.Digest != testDigest ||
		pv.API != 1 || pv.Size != 41237 || !pv.Signed || pv.KeyID != "3fa1" || pv.Enabled || pv.UploadedAt.IsZero() {
		t.Errorf("decoded %+v", pv)
	}
}

// A refusal keeps its reason, so a caller can tell one from another without reading English.
func TestIngesterPluginErrors(t *testing.T) {
	answer := func(status int, body string) error {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			io.WriteString(w, body)
		})
		_, err := newTestClient(t, mux).UploadIngesterPluginVersion([]byte("x"))
		if err == nil {
			t.Fatalf("status %d did not come back as an error", status)
		}
		return err
	}
	pe, ok := AsIngesterPluginError(answer(http.StatusRequestEntityTooLarge, `{"Error":"plugin is too large","Reason":"too_large"}`))
	if !ok || pe.Reason != types.IngesterPluginTooLarge || pe.Error != "plugin is too large" {
		t.Errorf("read %+v, %v", pe, ok)
	}
	pe, ok = AsIngesterPluginError(answer(http.StatusServiceUnavailable, `{"Error":"this server does not hold plugins","Reason":"plugins_off"}`))
	if !ok || pe.Reason != types.IngesterPluginsOff {
		t.Errorf("read %+v, %v", pe, ok)
	}
	for name, err := range map[string]error{
		"no reason": answer(http.StatusServiceUnavailable, `{"Error":"ingester configuration is not enabled"}`),
		"not JSON":  answer(http.StatusBadGateway, `<html>`),
		"no body":   answer(http.StatusForbidden, ``),
		"not ours":  errors.New("connection refused"),
		"nil":       nil,
	} {
		if pe, ok := AsIngesterPluginError(err); ok {
			t.Errorf("%s: read as the refusal %+v", name, pe)
		}
	}
	if err := answer(http.StatusUnauthorized, ``); !errors.Is(err, ErrNotAuthed) {
		t.Errorf("a 401 came back as %v", err)
	}
}

func TestIngesterPluginIDs(t *testing.T) {
	r, c := newRecorder(t)
	for name, do := range map[string]func() error{
		"get plugin":     func() error { _, err := c.GetIngesterPlugin(""); return err },
		"update plugin":  func() error { _, err := c.UpdateIngesterPlugin("", types.IngesterPluginPatch{Version: 1}); return err },
		"delete plugin":  func() error { return c.DeleteIngesterPlugin("", true) },
		"get version":    func() error { _, err := c.GetIngesterPluginVersion(""); return err },
		"get manifest":   func() error { _, err := c.GetIngesterPluginManifest(""); return err },
		"get license":    func() error { _, err := c.GetIngesterPluginLicense(""); return err },
		"download":       func() error { _, err := c.DownloadIngesterPluginVersion(""); return err },
		"delete version": func() error { return c.DeleteIngesterPluginVersion("", true) },
	} {
		if err := do(); !errors.Is(err, ErrEmptyID) {
			t.Errorf("%s with no ID: %v, want ErrEmptyID", name, err)
		}
	}
	if len(r.calls) != 0 {
		t.Fatalf("requests were sent for an empty ID: %v", r.calls)
	}
	// a kind or digest stays in its own path segment
	r.on(http.MethodDelete, "/api/ingester-plugins/..%2Fingester-runners%2Fx", ``)
	if err := c.DeleteIngesterPlugin("../ingester-runners/x", false); err != nil {
		t.Fatal(err)
	}
}

func TestIngesterPluginDecoding(t *testing.T) {
	r, c := newRecorder(t)
	r.on(http.MethodGet, "/api/ingester-plugins/Canary",
		`{"Kind":"Canary","ID":"canary.example.com","EnabledDigest":null,"OfferAll":false,"CredentialIDs":["`+testCred+`"],"Version":4}`)
	p, err := c.GetIngesterPlugin("Canary")
	if err != nil {
		t.Fatal(err)
	}
	if p.Enabled() || p.EnabledDigest != "" || p.OfferAll || !slices.Equal(p.CredentialIDs, []string{testCred}) || p.Version != 4 {
		t.Errorf("a disabled plugin decoded as %+v", p)
	}

	r.on(http.MethodGet, "/api/dynamic-ingesters/"+testIng, `{"UUID":"`+testIng+`","Pools":[],"Registrations":[
		{"CredentialID":"a","Class":"","Kinds":[],"PluginReport":null},
		{"CredentialID":"b","Class":"","Kinds":[],"PluginReport":{"Engine":"quickjs","APIs":[1],"Plugins":[
			{"Kind":"Canary","PluginID":"canary.example.com","Version":"1.2.0","Digest":"`+testDigest+`","State":"superseded",
			 "Error":"","CompiledVersion":"2.0.0","Trusted":true,"KeyID":"3fa1"}]}}]}`)
	di, err := c.GetDynamicIngester(testIng)
	if err != nil {
		t.Fatal(err)
	}
	// nil means the ingester takes no delivered plugins, which is not the same as having been offered none
	if di.Registrations[0].PluginReport != nil {
		t.Error("a null report decoded as a report")
	}
	rep := di.Registrations[1].PluginReport
	if rep == nil || rep.Engine != "quickjs" || !slices.Equal(rep.APIs, []int{1}) || len(rep.Plugins) != 1 {
		t.Fatalf("report %+v", rep)
	}
	if st := rep.Plugins[0]; st.State != types.IngesterPluginSuperseded || st.CompiledVersion != "2.0.0" || !st.Trusted || st.Digest != testDigest {
		t.Errorf("status %+v", st)
	}

	kinds := "/api/ingester-credentials/" + testCred + "/kinds/"
	r.on(http.MethodGet, kinds+"Canary", `{"Kind":"Canary","Plugin":{"PluginID":"canary.example.com","Version":"1.2.0","Digest":"`+testDigest+`"}}`)
	r.on(http.MethodGet, kinds+"Okta", `{"Kind":"Okta","Plugin":null}`)
	if k, err := c.GetIngesterKind(testCred, "Canary"); err != nil || k.Plugin == nil || k.Plugin.Digest != testDigest || k.Plugin.Version != "1.2.0" {
		t.Errorf("a delivered plugin's kind decoded as %+v, %v", k, err)
	}
	if k, err := c.GetIngesterKind(testCred, "Okta"); err != nil || k.Plugin != nil {
		t.Errorf("a compiled-in kind decoded as %+v, %v", k, err)
	}
}
