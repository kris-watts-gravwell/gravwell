/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// uploadAs posts a body as a multipart form with one file part, the way the page does.
func (h *harness) uploadAs(t *testing.T, part string, body []byte) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(part, `plugin.gwplugin`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err = mw.Close(); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(h.ts.URL+`/ui/plugins/upload`, mw.FormDataContentType(), &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /ui/plugins/upload = %d: %s", resp.StatusCode, out)
	}
	return string(out)
}

func refusedNote(body string) bool {
	return strings.Contains(body, `class="note bad"`) && !strings.Contains(body, `class="note ok"`)
}

// TestPluginUpload covers the upload route.  It stores a real plugin, says whether it is
// signed, and stores nothing that is not a plugin archive.
func TestPluginUpload(t *testing.T) {
	h := newHarness(t)
	p := realPlugin(t, `canary`)
	body := h.uploadAs(t, uploadPart, packed(t, p))
	if !strings.Contains(body, `Stored version 1.0.0 of ThinkstCanary`) || !strings.Contains(body, `not signed`) {
		t.Fatalf("uploading a plugin answered:\n%s", body)
	}
	if pv, err := h.store.PluginVersion(p.Digest()); err != nil || pv.Kind != canaryKind {
		t.Fatalf("the uploaded plugin is not stored: %v", err)
	}
	// it is drawn with the icon it came with, rebuilt, and its license can be read
	if _, panel := h.get(t, `/ui/plugins`); !strings.Contains(panel, `<title>Honeypot</title>`) || strings.Contains(panel, string(p.Icon)) {
		t.Errorf("the panel does not draw the plugin's icon:\n%s", panel)
	}
	if code, text := h.get(t, `/ui/plugins/license?digest=`+p.Digest()); code != http.StatusOK || text != string(p.License) {
		t.Errorf("the license reads:\n%s", text)
	}
	// stored is not enabled
	if pl, _ := h.store.Plugin(canaryKind); pl.Enabled != `` {
		t.Error("uploading a plugin enabled it")
	}
	if body = h.uploadAs(t, uploadPart, packed(t, p)); !strings.Contains(body, `already stored`) {
		t.Errorf("uploading the same plugin again answered:\n%s", body)
	}
	signed, pub := signedPlugin(t, `canary`)
	if body = h.uploadAs(t, uploadPart, packed(t, signed)); !strings.Contains(body, `signed by key `+pub.ID()) {
		t.Errorf("uploading the signed plugin answered:\n%s", body)
	}

	stored, _ := h.store.PluginVersions()
	for why, upload := range map[string]struct {
		part string
		body []byte
	}{
		`something that is not an archive`: {uploadPart, []byte(`gw.register({ poll() {} });`)},
		`an empty file`:                    {uploadPart, nil},
		`a file over the limit`:            {uploadPart, make([]byte, bundle.MaxSize+1)},
		`a file far over the limit`:        {uploadPart, make([]byte, 4*bundle.MaxSize)},
		`the wrong part name`:              {`file`, packed(t, realPlugin(t, `hubspot`))},
	} {
		if body = h.uploadAs(t, upload.part, upload.body); !refusedNote(body) {
			t.Errorf("%s was not refused:\n%s", why, body)
		}
	}
	if resp, err := http.Post(h.ts.URL+`/ui/plugins/upload`, `application/octet-stream`, bytes.NewReader(packed(t, realPlugin(t, `hubspot`)))); err != nil {
		t.Fatal(err)
	} else {
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !refusedNote(string(out)) {
			t.Errorf("an upload that is not a multipart form was not refused:\n%s", out)
		}
	}
	if after, _ := h.store.PluginVersions(); len(after) != len(stored) {
		t.Errorf("refused uploads left %d versions stored, there were %d", len(after), len(stored))
	}
}

// TestPluginPanel covers the panel and the actions on it: what is stored, which version is
// current, who is offered it, and what ingesters said, with everything that came from a
// manifest or an ingester escaped.
func TestPluginPanel(t *testing.T) {
	h := newHarness(t)
	other := newCred(t, h.creds, `branch`)
	if _, body := h.get(t, `/`); !strings.Contains(body, `hx-get="/ui/plugins"`) {
		t.Fatal("the page has no plugins panel")
	}
	if _, body := h.get(t, `/ui/plugins`); !strings.Contains(body, `No plugin has been uploaded`) ||
		!strings.Contains(body, `enctype="multipart/form-data"`) || !strings.Contains(body, `name="Package"`) {
		t.Fatalf("the empty panel is:\n%s", body)
	}
	signed, pub := signedPlugin(t, `canary`)
	v1 := h.upload(t, signed)
	v09 := h.upload(t, reversion(t, realPlugin(t, `canary`), `1.0.0`, `0.9.0`))

	post := func(pth string, form url.Values) string {
		t.Helper()
		code, body, hdr := h.post(t, pth, form)
		if code != http.StatusOK {
			t.Fatalf("POST %s = %d: %s", pth, code, body)
		}
		if strings.Contains(body, `class="note ok"`) && !strings.Contains(hdr.Get(`X-Refresh`), `#plugins`) {
			t.Errorf("POST %s changed something and did not have the panel redrawn", pth)
		}
		return body
	}
	_, panel := h.get(t, `/ui/plugins`)
	for _, want := range []string{`ThinkstCanary`, `disabled`, `v1.0.0`, `v0.9.0`, `offered to every credential`,
		`signed, key`, pub.ID(), `not signed`, v1.Digest, v09.Digest, `> default<`, `> branch<`} {
		if !strings.Contains(panel, want) {
			t.Errorf("the panel is missing %q:\n%s", want, panel)
		}
	}

	// enable one version, then the other: one current version at a time
	post(`/ui/plugins/enable?kind=ThinkstCanary&digest=`+v09.Digest, nil)
	if p, _ := h.store.Plugin(canaryKind); p.Enabled != v09.Digest {
		t.Fatalf("after enabling 0.9.0 the enabled version is %s", p.Enabled)
	}
	post(`/ui/plugins/enable?kind=ThinkstCanary&digest=`+v1.Digest, nil)
	if p, _ := h.store.Plugin(canaryKind); p.Enabled != v1.Digest {
		t.Fatalf("after enabling 1.0.0 the enabled version is %s", p.Enabled)
	}
	// the enabled version cannot be deleted, the other can
	if body := post(`/ui/plugins/delete-version?digest=`+v1.Digest, nil); !refusedNote(body) {
		t.Errorf("deleting the enabled version was not refused:\n%s", body)
	}
	if body := post(`/ui/plugins/enable?kind=ThinkstCanary&digest=`+strings.Repeat(`0`, 64), nil); !refusedNote(body) {
		t.Errorf("enabling a version that is not stored was not refused:\n%s", body)
	}
	if p, _ := h.store.Plugin(canaryKind); p.Enabled != v1.Digest {
		t.Error("a refused change disturbed the enabled version")
	}
	post(`/ui/plugins/delete-version?digest=`+v09.Digest, nil)
	if _, err := h.store.PluginVersion(v09.Digest); !errors.Is(err, server.ErrNotFound) {
		t.Error("the deleted version is still stored")
	}

	// who it is offered to
	post(`/ui/plugins/offer?kind=ThinkstCanary`, url.Values{`credential`: {other.ID.String()}})
	p, _ := h.store.Plugin(canaryKind)
	if p.OfferAll || !p.OfferedTo(other.ID) || p.OfferedTo(h.cred.ID) || p.Enabled != v1.Digest {
		t.Errorf("after restricting the offer the plugin is %+v", p)
	}
	if _, panel = h.get(t, `/ui/plugins`); !strings.Contains(panel, `offered to branch`) {
		t.Errorf("the panel does not say who the plugin is offered to:\n%s", panel)
	}
	for why, form := range map[string]url.Values{
		`a credential that does not exist`:   {`credential`: {uuid.New().String()}},
		`something that is not a credential`: {`credential`: {`everyone`}},
	} {
		if body := post(`/ui/plugins/offer?kind=ThinkstCanary`, form); !refusedNote(body) {
			t.Errorf("offering the plugin to %s was not refused:\n%s", why, body)
		}
	}
	// nobody ticked is nobody, not everybody
	post(`/ui/plugins/offer?kind=ThinkstCanary`, url.Values{})
	if p, _ = h.store.Plugin(canaryKind); p.OfferAll || len(p.Credentials) != 0 {
		t.Errorf("an offer with nothing ticked left the plugin offered as %+v", p)
	}
	post(`/ui/plugins/offer?kind=ThinkstCanary`, url.Values{`all`: {`true`}})

	// what ingesters said, in their own words and escaped
	const hostile = `<script>alert(1)</script>"'`
	loaded, refused, superseded := uuid.New(), uuid.New(), uuid.New()
	for id, st := range map[uuid.UUID]dynamic.PluginStatus{
		loaded:     {PluginInfo: v1.PluginInfo, State: dynamic.PluginLoaded, Trusted: true, KeyID: pub.ID()},
		refused:    {PluginInfo: v1.PluginInfo, State: dynamic.PluginRefused, Error: hostile},
		superseded: {PluginInfo: v1.PluginInfo, State: dynamic.PluginSuperseded, CompiledVersion: `2.0.0`},
	} {
		if err := h.store.ReplacePluginReport(h.key(id), &dynamic.PluginReport{Engine: `quickjs`, APIs: []int{1}, Plugins: []dynamic.PluginStatus{st}}); err != nil {
			t.Fatal(err)
		}
	}
	_, panel = h.get(t, `/ui/plugins`)
	for _, want := range []string{
		loaded.String() + ` on default: running v1.0.0`,
		refused.String() + ` on default: refused v1.0.0: &lt;script&gt;alert(1)&lt;/script&gt;&#34;&#39;`,
		superseded.String() + ` on default: not used, it has the kind compiled in at v2.0.0`,
	} {
		if !strings.Contains(panel, want) {
			t.Errorf("the panel is missing %q:\n%s", want, panel)
		}
	}
	if strings.Contains(panel, `<script>alert`) {
		t.Errorf("an ingester's words reached the page unescaped:\n%s", panel)
	}

	// deleting: refused while a runner depends on it, unless the runners are to go too
	if err := h.store.ReplaceKinds(h.key(loaded), `edge`, []dynamic.RunnerDefinition{loadedKind(v1)}); err != nil {
		t.Fatal(err)
	}
	rd := canaryRunner(h, `prod`, loaded)
	if err := h.store.PutRunner(rd); err != nil {
		t.Fatal(err)
	}
	if _, kinds := h.get(t, `/ui/kinds`); !strings.Contains(kinds, `delivered plugin`) {
		t.Errorf("the kinds panel does not say the kind is a delivered plugin:\n%s", kinds)
	}
	if body := post(`/ui/plugins/delete?kind=ThinkstCanary`, nil); !refusedNote(body) || !strings.Contains(body, `1 runner`) {
		t.Errorf("deleting a plugin a runner depends on was not refused:\n%s", body)
	}
	if body := post(`/ui/plugins/delete?kind=ThinkstCanary&runners=true`, nil); !strings.Contains(body, `1 runner(s)`) {
		t.Errorf("deleting a plugin with its runners answered:\n%s", body)
	}
	if _, err := h.store.Plugin(canaryKind); !errors.Is(err, server.ErrNotFound) {
		t.Error("the deleted plugin is still stored")
	}
	if _, err := h.store.Runner(rd.UUID); !errors.Is(err, server.ErrNotFound) {
		t.Error("the runner that depended on the deleted plugin is still stored")
	}
	if body := post(`/ui/plugins/delete?kind=ThinkstCanary`, nil); !refusedNote(body) {
		t.Errorf("deleting a plugin that is not stored was not refused:\n%s", body)
	}
}
