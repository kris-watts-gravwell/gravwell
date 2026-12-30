/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin_test

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin"
	"github.com/gravwell/gravwell/v4/hosted/jsplugin/jstest"
)

// probe is a plugin that performs whatever request its state tells it to and reports what
// happened, so that one script serves every HTTP policy test.
const probe = `
	gw.register({
		async poll() {
			const reqs = await gw.state.getJSON("requests");
			const out = await Promise.all(reqs.map(async (req) => {
				try {
					if (req.bodyBytes) req.body = new Uint8Array(req.bodyBytes);
					if (req.bodyRepeat) req.body = "x".repeat(req.bodyRepeat);
					const res = await gw.http.request(req);
					const body = res.body instanceof Uint8Array ? { bytes: Array.from(res.body.subarray(0, 16)), length: res.body.length } : res.body.length > 200 ? { length: res.body.length } : res.body;
					return { status: res.status, body, url: res.url, type: res.headers["content-type"], extra: res.headers["x-extra"] };
				} catch (e) {
					return { error: e.code, message: e.message, name: e.name };
				}
			}));
			gw.emit("events", out);
		},
	});`

type probeResult struct {
	Status  int
	Body    any
	URL     string
	Type    string
	Extra   string
	Error   string
	Message string
	Name    string
}

// probeWith runs the probe plugin with the given configuration and requests.
func probeWith(t *testing.T, values map[string]any, opts jstest.Options, mod func(map[string]any), reqs ...map[string]any) []probeResult {
	t.Helper()
	h := jstest.NewPlugin(t, inlinePlugin(t, probe, mod), values, opts)
	rb, _ := json.Marshal(reqs)
	h.RT.SetState("requests", string(rb))
	h.MustPoll()
	var out []probeResult
	if err := json.Unmarshal([]byte(h.RT.Entries()[0].Data), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != len(reqs) {
		t.Fatalf("%d results for %d requests", len(out), len(reqs))
	}
	return out
}

// counted is a test server that counts the requests it gets.
type counted struct {
	*httptest.Server
	hits atomic.Int32
}

func newCounted(h http.HandlerFunc) *counted {
	c := &counted{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		if h != nil {
			h(w, r)
		} else {
			fmt.Fprint(w, "hello from "+r.URL.Path)
		}
	}))
	return c
}

func TestHTTPRequestShapes(t *testing.T) {
	srv := newCounted(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Add("X-Extra", "one")
		w.Header().Add("X-Extra", "two")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		switch r.URL.Path {
		case "/binary":
			w.Write([]byte{0, 1, 2, 0xff, 0xfe, 0x80})
		case "/status":
			w.WriteHeader(http.StatusTeapot)
			fmt.Fprint(w, "short and stout")
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			fmt.Fprintf(w, "%s %s?%s ct=%s x=%s body=%q", r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"), r.Header.Get("X-Custom"), body)
		}
	})
	defer srv.Close()
	u := srv.URL
	res := probeWith(t, map[string]any{"Base-URL": u}, jstest.Options{}, nil,
		map[string]any{"url": u + "/a", "query": map[string]any{"q": "a b&c", "n": 5, "skip": nil, "list": []any{"x", "y"}}},
		map[string]any{"url": u + "/b?x=1", "query": map[string]any{"y": "ü"}, "method": "post", "body": "raw", "headers": map[string]any{"X-Custom": "v"}},
		map[string]any{"url": u + "/c", "method": "PUT", "json": map[string]any{"k": []int{1, 2}}},
		map[string]any{"url": u + "/d", "method": "POST", "form": map[string]any{"grant_type": "client_credentials", "scope": "a b"}},
		map[string]any{"url": u + "/e", "method": "PATCH", "bodyBytes": []int{0, 255, 7}},
		map[string]any{"url": u + "/binary", "responseType": "bytes"},
		map[string]any{"url": u + "/binary"},
		map[string]any{"url": u + "/status", "method": "DELETE"},
		map[string]any{"url": u + "/empty", "method": "HEAD"},
	)
	want := []string{
		`GET /a?list=x&list=y&n=5&q=a%20b%26c ct= x= body=""`,
		`POST /b?x=1&y=%C3%BC ct= x=v body="raw"`,
		`PUT /c? ct=application/json x= body="{\"k\":[1,2]}"`,
		`POST /d? ct=application/x-www-form-urlencoded x= body="grant_type=client_credentials&scope=a%20b"`,
		`PATCH /e? ct= x= body="\x00\xff\a"`,
	}
	for i, w := range want {
		if res[i].Status != 200 || res[i].Body != w {
			t.Errorf("request %d: %+v\n want %s", i, res[i], w)
		}
	}
	if res[0].Extra != "one, two" || res[0].Type != "text/plain; charset=utf-8" || res[0].URL != u+"/a?list=x&list=y&n=5&q=a%20b%26c" {
		t.Errorf("response metadata: %+v", res[0])
	}
	// bytes come through untouched, text has what is not UTF-8 replaced
	bin, _ := json.Marshal(res[5].Body)
	if string(bin) != `{"bytes":[0,1,2,255,254,128],"length":6}` {
		t.Errorf("binary body: %s", bin)
	}
	if res[6].Body != "\x00\x01\x02\uFFFD" {
		t.Errorf("text body of binary data: %q", res[6].Body)
	}
	// a status is not an error
	if res[7].Status != 418 || res[7].Body != "short and stout" || res[7].Error != `` {
		t.Errorf("teapot: %+v", res[7])
	}
	if res[8].Status != 204 || res[8].Body != `` {
		t.Errorf("empty: %+v", res[8])
	}
	// bad requests are refused in the plugin, before anything is queued
	for _, bad := range []map[string]any{
		{"url": u, "method": "TRACE"},
		{"url": u, "body": "a", "json": 1},
		{"url": u, "responseType": "blob"},
		{"url": 5},
	} {
		if r := probeWith(t, map[string]any{"Base-URL": u}, jstest.Options{}, nil, bad)[0]; r.Name != "TypeError" {
			t.Errorf("%v was not refused: %+v", bad, r)
		}
	}
}

// TestHTTPDisallowedHostIsRefused: a host the manifest does not name gets no request.
func TestHTTPDisallowedHostIsRefused(t *testing.T) {
	allowed, other := newCounted(nil), newCounted(nil)
	defer allowed.Close()
	defer other.Close()
	res := probeWith(t, map[string]any{"Base-URL": allowed.URL}, jstest.Options{}, nil,
		map[string]any{"url": allowed.URL + "/ok"},
		map[string]any{"url": other.URL + "/secret"},
		map[string]any{"url": "http://elsewhere.invalid/"},
		map[string]any{"url": "http://user:pass@" + strings.TrimPrefix(allowed.URL, "http://") + "/"},
		map[string]any{"url": "ftp://" + strings.TrimPrefix(allowed.URL, "http://") + "/"},
		map[string]any{"url": "file:///etc/passwd"},
		map[string]any{"url": "/relative"},
		map[string]any{"url": allowed.URL + "/x", "headers": map[string]any{"Host": "other.example.com"}},
		map[string]any{"url": allowed.URL + "/x", "headers": map[string]any{"X-Bad": "a\r\nInjected: 1"}},
	)
	if res[0].Status != 200 {
		t.Fatalf("the allowed host was refused: %+v", res[0])
	}
	for i, want := range map[int]string{1: "EPOLICY", 2: "EPOLICY", 3: "EPOLICY", 4: "EPOLICY", 5: "EPOLICY", 6: "EINVAL", 7: "EPOLICY", 8: "EINVAL"} {
		if res[i].Error != want || res[i].Name != "GwError" {
			t.Errorf("request %d: expected %s, got %+v", i, want, res[i])
		}
	}
	if !strings.Contains(res[1].Message, "not in the plugin's allowed hosts") {
		t.Errorf("message: %s", res[1].Message)
	}
	if other.hits.Load() != 0 {
		t.Fatalf("the disallowed host received %d requests", other.hits.Load())
	}
	if allowed.hits.Load() != 1 {
		t.Fatalf("the allowed host received %d requests, want 1", allowed.hits.Load())
	}
}

// TestHTTPRedirectToDisallowedHostIsRefused: the allow list is applied to every hop, a
// redirect is not a way around it.
func TestHTTPRedirectToDisallowedHostIsRefused(t *testing.T) {
	other := newCounted(nil)
	defer other.Close()
	var allowed *counted
	allowed = newCounted(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/out":
			http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
		case "/chain":
			http.Redirect(w, r, allowed.URL+"/out", http.StatusMovedPermanently)
		case "/in":
			http.Redirect(w, r, "/landing", http.StatusTemporaryRedirect)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			fmt.Fprint(w, "landed on "+r.URL.Path)
		}
	})
	defer allowed.Close()
	res := probeWith(t, map[string]any{"Base-URL": allowed.URL}, jstest.Options{}, nil,
		map[string]any{"url": allowed.URL + "/out"},
		map[string]any{"url": allowed.URL + "/chain"},
		map[string]any{"url": allowed.URL + "/in"},
		map[string]any{"url": allowed.URL + "/out", "redirect": "manual"},
		map[string]any{"url": allowed.URL + "/loop"},
	)
	for _, i := range []int{0, 1} {
		if res[i].Error != "EPOLICY" || !strings.Contains(res[i].Message, "not in the plugin's allowed hosts") {
			t.Errorf("request %d followed a redirect off the allow list: %+v", i, res[i])
		}
	}
	if other.hits.Load() != 0 {
		t.Fatalf("the disallowed host received %d requests", other.hits.Load())
	}
	if res[2].Status != 200 || res[2].Body != "landed on /landing" || res[2].URL != allowed.URL+"/landing" {
		t.Errorf("a redirect within the allowed host was not followed: %+v", res[2])
	}
	if res[3].Status != 302 {
		t.Errorf("manual redirect: %+v", res[3])
	}
	if res[4].Error != "EPOLICY" || !strings.Contains(res[4].Message, "redirects") {
		t.Errorf("redirect loop: %+v", res[4])
	}
}

// TestHTTPPrivateAddressesAreRefused: without the operator's say so a plugin cannot reach
// loopback, link-local or private addresses, whether it names one, a name resolves to
// one, or an allowed host redirects to one.
func TestHTTPPrivateAddressesAreRefused(t *testing.T) {
	srv := newCounted(nil)
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	strict := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowInsecureHTTP: true}}}
	allow := func(hosts ...string) func(map[string]any) {
		return func(m map[string]any) { m["http"] = map[string]any{"allowedHosts": hosts} }
	}
	// every one of these is on the manifest's allow list, the address is what is refused
	res := probeWith(t, map[string]any{"Base-URL": srv.URL, "Other-URL": "http://localhost" + port}, strict,
		allow("{host:Base-URL}", "{host:Other-URL}", "metadata.example.com"),
		map[string]any{"url": srv.URL + "/direct"},
		map[string]any{"url": "http://localhost" + port + "/by-name"},
	)
	for i, r := range res {
		if r.Error != "EPOLICY" || !strings.Contains(r.Message, "not a public address") {
			t.Errorf("request %d reached a loopback address: %+v", i, r)
		}
	}
	for _, addr := range []string{"http://10.1.2.3/", "http://192.168.1.1/", "http://172.16.0.1/", "http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/", "http://0.0.0.0/", "http://[::1]/", "http://[fd00::1]/", "http://[fe80::1]/", "http://[::ffff:127.0.0.1]/"} {
		r := probeWith(t, map[string]any{"Base-URL": addr}, strict, nil, map[string]any{"url": addr, "timeoutMs": 2000})[0]
		if r.Error != "EPOLICY" || !strings.Contains(r.Message, "not a public address") {
			t.Errorf("%s was not refused as a private address: %+v", addr, r)
		}
	}
	if srv.hits.Load() != 0 {
		t.Fatalf("the loopback server received %d requests", srv.hits.Load())
	}
	// the operator allowing it is what makes the same request go through
	open := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowInsecureHTTP: true, AllowPrivate: true}}}
	if r := probeWith(t, map[string]any{"Base-URL": srv.URL}, open, nil, map[string]any{"url": srv.URL + "/direct"})[0]; r.Status != 200 {
		t.Fatalf("an allowed private address was refused: %+v", r)
	}
}

func TestHTTPRequiresHTTPS(t *testing.T) {
	srv := newCounted(nil)
	defer srv.Close()
	noHTTP := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowPrivate: true}}}
	r := probeWith(t, map[string]any{"Base-URL": srv.URL}, noHTTP, nil, map[string]any{"url": srv.URL})[0]
	if r.Error != "EPOLICY" || !strings.Contains(r.Message, "only https") || srv.hits.Load() != 0 {
		t.Fatalf("plain http was allowed: %+v", r)
	}
	// and https works against a server the operator's roots vouch for
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secure") }))
	defer tls.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tls.Certificate())
	withRoots := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowPrivate: true, RootCAs: pool}}}
	if r = probeWith(t, map[string]any{"Base-URL": tls.URL}, withRoots, nil, map[string]any{"url": tls.URL})[0]; r.Status != 200 || r.Body != "secure" {
		t.Fatalf("https request: %+v", r)
	}
	// a certificate nobody vouches for is a transport failure
	if r = probeWith(t, map[string]any{"Base-URL": tls.URL}, noHTTP, nil, map[string]any{"url": tls.URL})[0]; r.Error != "EIO" {
		t.Fatalf("an unverified certificate was accepted: %+v", r)
	}
	// https to an allowed host that redirects down to http is refused at the redirect
	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/plain", http.StatusFound)
	}))
	defer down.Close()
	pool.AddCert(down.Certificate())
	r = probeWith(t, map[string]any{"Base-URL": down.URL, "Other-URL": srv.URL}, withRoots,
		func(m map[string]any) {
			m["http"] = map[string]any{"allowedHosts": []string{"{host:Base-URL}", "{host:Other-URL}"}}
		},
		map[string]any{"url": down.URL})[0]
	if r.Error != "EPOLICY" || srv.hits.Load() != 0 {
		t.Fatalf("a downgrade redirect was followed: %+v", r)
	}
}

func TestHTTPSizeCaps(t *testing.T) {
	srv := newCounted(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Write(bytes.Repeat([]byte("a"), 300<<10))
		case "/exact":
			w.Write(bytes.Repeat([]byte("a"), 256<<10))
		case "/bomb":
			// 64MiB of zeros is about 64KiB on the wire
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			zw.Write(make([]byte, 64<<20))
			zw.Close()
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			zw.Write([]byte(`{"compressed":true}`))
			zw.Close()
		default:
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprint(w, n)
		}
	})
	defer srv.Close()
	u := srv.URL
	capped := func(m map[string]any) {
		m["http"] = map[string]any{"allowedHosts": []string{"{host:Base-URL}"}, "maxResponseBytes": 256 << 10}
	}
	res := probeWith(t, map[string]any{"Base-URL": u}, jstest.Options{}, capped,
		map[string]any{"url": u + "/big"},
		map[string]any{"url": u + "/exact"},
		map[string]any{"url": u + "/bomb"},
		map[string]any{"url": u + "/gzip"},
		map[string]any{"url": u + "/upload", "method": "POST", "bodyRepeat": 1 << 20},
		map[string]any{"url": u + "/upload", "method": "POST", "bodyRepeat": 1<<20 + 1},
	)
	for _, i := range []int{0, 2} {
		if res[i].Error != "ETOOBIG" {
			t.Errorf("request %d: an oversized response was let through: %+v", i, res[i])
		}
	}
	if b, _ := json.Marshal(res[1].Body); res[1].Status != 200 || string(b) != `{"length":262144}` {
		t.Errorf("a response exactly at the cap was refused: %+v", res[1])
	}
	if res[3].Body != `{"compressed":true}` {
		t.Errorf("gzip transfer encoding was not undone: %+v", res[3])
	}
	if res[4].Body != "1048576" {
		t.Errorf("a request body at the cap was refused: %+v", res[4])
	}
	if res[5].Error != "ETOOBIG" {
		t.Errorf("an oversized request body was sent: %+v", res[5])
	}
}

func TestHTTPTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := newCounted(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer srv.Close()
	defer close(release)
	start := time.Now()
	res := probeWith(t, map[string]any{"Base-URL": srv.URL}, jstest.Options{}, nil,
		map[string]any{"url": srv.URL + "/slow", "timeoutMs": 150})
	if res[0].Error != "ETIMEDOUT" {
		t.Fatalf("expected a timeout, got %+v", res[0])
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("a 150ms timeout took %v", took)
	}
	// the manifest's timeout caps what a plugin may ask for
	short := func(m map[string]any) {
		m["http"] = map[string]any{"allowedHosts": []string{"{host:Base-URL}"}, "timeoutSeconds": 1}
	}
	start = time.Now()
	res = probeWith(t, map[string]any{"Base-URL": srv.URL}, jstest.Options{}, short,
		map[string]any{"url": srv.URL + "/slow", "timeoutMs": 600000})
	if res[0].Error != "ETIMEDOUT" || time.Since(start) > 4*time.Second {
		t.Fatalf("the manifest's timeout was not applied: %+v after %v", res[0], time.Since(start))
	}
}

// TestHTTPConcurrency: requests issued together run together, up to the instance's cap.
func TestHTTPConcurrency(t *testing.T) {
	var mu sync.Mutex
	var cur, peak int
	srv := newCounted(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cur++
		peak = max(peak, cur)
		mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		cur--
		mu.Unlock()
		fmt.Fprint(w, r.URL.Path)
	})
	defer srv.Close()
	var reqs []map[string]any
	for i := range 12 {
		reqs = append(reqs, map[string]any{"url": fmt.Sprintf("%s/%d", srv.URL, i)})
	}
	start := time.Now()
	res := probeWith(t, map[string]any{"Base-URL": srv.URL}, jstest.Options{}, nil, reqs...)
	took := time.Since(start)
	for i, r := range res {
		if r.Body != fmt.Sprintf("/%d", i) {
			t.Fatalf("answer %d went to the wrong request: %+v", i, r)
		}
	}
	if peak != 4 {
		t.Fatalf("peak concurrency was %d, the cap is 4", peak)
	}
	if took > 600*time.Millisecond {
		t.Fatalf("12 requests of 50ms took %v, they did not run concurrently", took)
	}
}

func TestHTTPRateLimit(t *testing.T) {
	srv := newCounted(nil)
	defer srv.Close()
	limited := jstest.Options{Instance: &jsplugin.InstanceOptions{HTTP: jsplugin.HTTPOptions{AllowPrivate: true, AllowInsecureHTTP: true, RatePerSecond: 20}}}
	var reqs []map[string]any
	for range 50 {
		reqs = append(reqs, map[string]any{"url": srv.URL})
	}
	start := time.Now()
	probeWith(t, map[string]any{"Base-URL": srv.URL}, limited, nil, reqs...)
	// a burst of 40 and then 20 a second: the last ten take half a second
	if took := time.Since(start); took < 400*time.Millisecond {
		t.Fatalf("50 requests at 20/s with a burst of 40 took only %v", took)
	}
}

// TestHTTPErrorsDoNotLeakTheURL: a query string is where API keys travel, so what the
// plugin is told about a failed request, which it may well log, never repeats it.
func TestHTTPErrorsDoNotLeakTheURL(t *testing.T) {
	srv := newCounted(nil)
	u := srv.URL
	srv.Close() // nothing is listening any more
	for _, req := range []map[string]any{
		{"url": u + "/x?api_key=TOPSECRET"},
		{"url": "http://elsewhere.invalid/x?api_key=TOPSECRET"},
		{"url": "http://[bad/x?api_key=TOPSECRET"},
	} {
		r := probeWith(t, map[string]any{"Base-URL": u}, jstest.Options{}, nil, req)[0]
		if r.Error == `` || strings.Contains(r.Message, "TOPSECRET") {
			t.Errorf("%v: %+v", req, r)
		}
	}
}
