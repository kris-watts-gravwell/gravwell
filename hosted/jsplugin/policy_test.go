/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// policyManifest builds a manifest with the given allowed hosts.  These tests look at the
// policy's decisions directly and never send a request, so they are free to name hosts
// that exist.
func policyManifest(t *testing.T, hosts ...string) *Manifest {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"schema": 1, "kind": "Policy", "id": "policy.test", "version": "1.0.0",
		"sha256":        strings.Repeat("0", 64),
		"licenseSHA256": strings.Repeat("0", 64), "iconSHA256": strings.Repeat("0", 64),
		"streams": []string{"s"}, "defaultTagPrefix": "p",
		"defaultUUID": "2f0d7c5e-58a3-4c11-9d0e-6b9e3a1f4c77",
		"config": []map[string]any{
			{"name": "Base-URL", "type": "string"},
			{"name": "Tenant", "type": "string"},
		},
		"http": map[string]any{"allowedHosts": hosts},
	})
	m, err := ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAllowedHostMatching(t *testing.T) {
	for _, tc := range []struct {
		hosts  []string
		values map[string]any
		url    string
		ok     bool
	}{
		{[]string{"api.example.com"}, nil, "https://api.example.com/v1", true},
		{[]string{"api.example.com"}, nil, "https://API.Example.COM./v1", true},
		{[]string{"api.example.com"}, nil, "https://api.example.com:443/v1", true},
		{[]string{"api.example.com"}, nil, "https://other.example.com/", false},
		{[]string{"api.example.com"}, nil, "https://api.example.com.evil.net/", false},
		{[]string{"api.example.com"}, nil, "https://evil.net/api.example.com", false},
		{[]string{"api.example.com"}, nil, "https://evil.net/?api.example.com", false},
		{[]string{"api.example.com"}, nil, "https://api.example.com@evil.net/", false},
		{[]string{"api.example.com"}, nil, "https://evil.net#@api.example.com/", false},
		// a rule without a port covers the default port and no other
		{[]string{"api.example.com"}, nil, "https://api.example.com:8443/", false},
		{[]string{"api.example.com:8443"}, nil, "https://api.example.com:8443/", true},
		{[]string{"api.example.com:8443"}, nil, "https://api.example.com/", false},
		{[]string{"api.example.com:443"}, nil, "https://api.example.com/", true},
		// a wildcard covers what is under a name, not the name and not a lookalike
		{[]string{"*.example.com"}, nil, "https://api.example.com/", true},
		{[]string{"*.example.com"}, nil, "https://a.b.example.com/", true},
		{[]string{"*.example.com"}, nil, "https://example.com/", false},
		{[]string{"*.example.com"}, nil, "https://evilexample.com/", false},
		{[]string{"*.example.com"}, nil, "https://example.com.evil.net/", false},
		// a configured label
		{[]string{"{Tenant}.example.com"}, map[string]any{"Tenant": "acme"}, "https://acme.example.com/", true},
		{[]string{"{Tenant}.example.com"}, map[string]any{"Tenant": "acme"}, "https://other.example.com/", false},
		{[]string{"{Tenant}-api.example.com"}, map[string]any{"Tenant": "acme"}, "https://acme-api.example.com/", true},
		// an entry whose variable is not set allows nothing
		{[]string{"{Tenant}.example.com"}, nil, "https://.example.com/", false},
		{[]string{"{Tenant}.example.com"}, nil, "https://example.com/", false},
		// a wholly configured host, with and without a port and a path
		{[]string{"{host:Base-URL}"}, map[string]any{"Base-URL": "https://n8n.corp.example.com:5678/api/v1"}, "https://n8n.corp.example.com:5678/x", true},
		{[]string{"{host:Base-URL}"}, map[string]any{"Base-URL": "https://n8n.corp.example.com:5678/api/v1"}, "https://n8n.corp.example.com/x", false},
		{[]string{"{host:Base-URL}"}, map[string]any{"Base-URL": "acme.service-now.com"}, "https://acme.service-now.com/api", true},
		{[]string{"{host:Base-URL}"}, map[string]any{"Base-URL": "acme.service-now.com"}, "https://evil.service-now.com/api", false},
		{[]string{"{host:Base-URL}"}, map[string]any{"Base-URL": "https://[2001:db8::1]:8443/"}, "https://[2001:db8::1]:8443/x", true},
		{[]string{"{host:Base-URL}"}, nil, "https://anything.example.com/", false},
		// schemes
		{[]string{"api.example.com"}, nil, "http://api.example.com/", false},
		{[]string{"api.example.com"}, nil, "ftp://api.example.com/", false},
		{[]string{"api.example.com"}, nil, "file:///etc/passwd", false},
		{[]string{"api.example.com"}, nil, "javascript:alert(1)", false},
	} {
		cfg, err := NewConfig(policyManifest(t, tc.hosts...), tc.values)
		if err != nil {
			t.Fatalf("hosts %v values %v: %v", tc.hosts, tc.values, err)
		}
		hc, err := newHTTPClient(cfg, HTTPOptions{})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		if err = hc.checkURL(u); (err == nil) != tc.ok {
			t.Errorf("hosts %v values %v url %s: allowed=%v, want %v (%v)", tc.hosts, tc.values, tc.url, err == nil, tc.ok, err)
		}
	}
	// http is its own switch and its default port is its own
	cfg, _ := NewConfig(policyManifest(t, "api.example.com"), nil)
	hc, _ := newHTTPClient(cfg, HTTPOptions{AllowInsecureHTTP: true})
	for raw, ok := range map[string]bool{"http://api.example.com/": true, "http://api.example.com:80/": true, "http://api.example.com:443/": false} {
		u, _ := url.Parse(raw)
		if err := hc.checkURL(u); (err == nil) != ok {
			t.Errorf("%s: allowed=%v, want %v", raw, err == nil, ok)
		}
	}
}

func TestConfiguredHostValuesAreChecked(t *testing.T) {
	// a value dropped into the middle of a host name must not be able to change which
	// host it is
	for _, bad := range []string{"evil.com/", "evil.com#", "a.b", "a b", "-lead", "trail-", "a@b", "a:1", "ü", "a/../b", strings.Repeat("a", 64)} {
		if _, err := NewConfig(policyManifest(t, "{Tenant}.example.com"), map[string]any{"Tenant": bad}); err == nil {
			t.Errorf("Tenant %q was accepted as a host label", bad)
		}
	}
	for _, bad := range []string{"https://user:pw@host.example.com/", "https:///nohost", "ht!tp://x", "https://bad host/"} {
		if _, err := NewConfig(policyManifest(t, "{host:Base-URL}"), map[string]any{"Base-URL": bad}); err == nil {
			t.Errorf("Base-URL %q was accepted", bad)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for addr, public := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "93.184.216.34": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "127.255.255.254": false, "10.0.0.1": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "100.127.255.255": false, "0.0.0.0": false,
		"0.1.2.3": false, "224.0.0.1": false, "239.255.255.255": false, "255.255.255.255": false, "240.0.0.1": false,
		"192.0.0.1": false, "192.0.2.1": false, "198.18.0.1": false, "198.51.100.1": false, "203.0.113.1": false,
		"::1": false, "::": false, "fe80::1": false, "fc00::1": false, "fd12:3456::1": false, "ff02::1": false,
		"::ffff:127.0.0.1": false, "::ffff:10.0.0.1": false, "::ffff:8.8.8.8": true,
		"64:ff9b::7f00:1": false, "2002:7f00:1::": false, "2001:db8::1": false, "2001::1": false, "fec0::1": false,
		"172.32.0.1": true, "100.128.0.1": true, "169.255.0.1": true, "11.0.0.1": true,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("%s: public=%v, want %v", addr, got, public)
		}
	}
	// the dial hook is where it is applied
	cfg, _ := NewConfig(policyManifest(t, "api.example.com"), nil)
	strict, _ := newHTTPClient(cfg, HTTPOptions{})
	open, _ := newHTTPClient(cfg, HTTPOptions{AllowPrivate: true})
	for addr, ok := range map[string]bool{"8.8.8.8:443": true, "127.0.0.1:443": false, "[::1]:443": false, "10.0.0.1:80": false, "not an address": false} {
		if err := strict.dialControl("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("strict dial to %s: allowed=%v, want %v", addr, err == nil, ok)
		}
	}
	if err := open.dialControl("tcp", "127.0.0.1:443", nil); err != nil {
		t.Errorf("a private address was refused with AllowPrivate set: %v", err)
	}
}

func TestHTTPLimitsFromManifestOnlyTighten(t *testing.T) {
	m := policyManifest(t, "api.example.com")
	m.HTTP.TimeoutSeconds, m.HTTP.MaxResponseBytes = 3600, 1<<40
	cfg, _ := NewConfig(m, nil)
	hc, _ := newHTTPClient(cfg, HTTPOptions{})
	if hc.maxTimeout != defaultMaxHTTPTimeout || hc.maxResponse != defaultMaxResponseBytes {
		t.Fatalf("a manifest raised the host's caps: %v %d", hc.maxTimeout, hc.maxResponse)
	}
	m.HTTP.TimeoutSeconds, m.HTTP.MaxResponseBytes = 5, 1024
	hc, _ = newHTTPClient(cfg, HTTPOptions{})
	if hc.maxTimeout.Seconds() != 5 || hc.timeout.Seconds() != 5 || hc.maxResponse != 1024 {
		t.Fatalf("a manifest could not lower the caps: %v %v %d", hc.maxTimeout, hc.timeout, hc.maxResponse)
	}
}
