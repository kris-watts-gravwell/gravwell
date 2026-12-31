/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package jsplugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/time/rate"
)

const (
	defaultHTTPTimeout      = 30 * time.Second
	defaultMaxHTTPTimeout   = 5 * time.Minute
	defaultMaxRequestBytes  = 1 << 20
	defaultMaxResponseBytes = 16 << 20
	defaultMaxConcurrent    = 4
	defaultRatePerSecond    = 20
	maxRedirects            = 5
	maxResponseHeaderBytes  = 64 << 10
	maxRequestHeaders       = 64
	maxRequestHeaderBytes   = 32 << 10
	maxURLBytes             = 16 << 10
)

// HTTPOptions is the part of the HTTP policy that belongs to whoever operates the runner.
// A manifest says which hosts a plugin talks to; nothing a manifest says can widen what
// is set here.  The zero value is the strict default.
type HTTPOptions struct {
	// AllowPrivate lets requests connect to loopback, link-local, private and other
	// addresses that are not on the public internet.  A plugin that polls something
	// inside the network needs it, nothing else does.
	AllowPrivate bool
	// AllowInsecureHTTP lets requests use http as well as https.
	AllowInsecureHTTP bool
	// RootCAs, when set, replaces the system roots for verifying servers.
	RootCAs *x509.CertPool
	// MaxRequestBytes caps a request body, default 1MiB.
	MaxRequestBytes int64
	// MaxResponseBytes caps a response body after decompression, default 16MiB.  A
	// manifest may ask for less.
	MaxResponseBytes int64
	// MaxTimeout caps how long one request may take, default 5 minutes.  A manifest may
	// ask for less.
	MaxTimeout time.Duration
	// MaxConcurrent caps how many of an instance's requests run at once, default 4.
	MaxConcurrent int
	// RatePerSecond caps how fast an instance may issue requests, default 20, with a
	// burst of twice that.  A negative value turns the cap off.
	RatePerSecond float64
}

// opError is a failed host operation, as the plugin gets to see it: a code it can branch
// on and a message for a person.
type opError struct {
	Code string `json:"c"`
	Msg  string `json:"m"`
}

func (e *opError) Error() string { return e.Code + `: ` + e.Msg }

func opErr(code, format string, args ...any) *opError {
	return &opError{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// policyError marks a refusal so that it can be told apart from a transport failure after
// net/http has wrapped it.
type policyError struct{ msg string }

func (e *policyError) Error() string { return e.msg }

type httpRequest struct {
	Method   string
	URL      string
	Headers  map[string]string
	Body     []byte
	Timeout  time.Duration
	Binary   bool // hand the body over as bytes and do not touch it
	NoFollow bool // return a redirect instead of following it
}

type httpResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	URL     string            `json:"url"`
	Body    []byte            `json:"-"`
	Binary  bool              `json:"-"`
}

type noFollowKey struct{}

// httpClient is the HTTP client of one plugin instance, with that instance's policy.
type httpClient struct {
	rules       []hostRule
	opts        HTTPOptions
	timeout     time.Duration // default for a request that names none
	maxTimeout  time.Duration
	maxResponse int64
	userAgent   string
	client      *http.Client
	limiter     *rate.Limiter
}

// newHTTPClient builds the client for one instance from the manifest's side of the policy
// and the operator's.
func newHTTPClient(c *Config, opts HTTPOptions) (*httpClient, error) {
	rules, err := c.allowedHosts()
	if err != nil {
		return nil, err
	}
	m := c.manifest
	if opts.MaxRequestBytes <= 0 {
		opts.MaxRequestBytes = defaultMaxRequestBytes
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = defaultMaxResponseBytes
	}
	if opts.MaxTimeout <= 0 {
		opts.MaxTimeout = defaultMaxHTTPTimeout
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = defaultMaxConcurrent
	}
	if opts.RatePerSecond == 0 {
		opts.RatePerSecond = defaultRatePerSecond
	}
	hc := &httpClient{
		rules:       rules,
		opts:        opts,
		timeout:     defaultHTTPTimeout,
		maxTimeout:  opts.MaxTimeout,
		maxResponse: opts.MaxResponseBytes,
		userAgent:   `gravwell-hosted-plugin/` + m.Version + ` (` + m.ID + `)`,
	}
	// a manifest may tighten the caps and never loosen them
	if t := time.Duration(m.HTTP.TimeoutSeconds) * time.Second; t > 0 {
		hc.maxTimeout = min(hc.maxTimeout, t)
		hc.timeout = hc.maxTimeout
	}
	hc.timeout = min(hc.timeout, hc.maxTimeout)
	if m.HTTP.MaxResponseBytes > 0 {
		hc.maxResponse = min(hc.maxResponse, m.HTTP.MaxResponseBytes)
	}
	if opts.RatePerSecond > 0 {
		hc.limiter = rate.NewLimiter(rate.Limit(opts.RatePerSecond), max(1, int(opts.RatePerSecond*2)))
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
		// Control runs once the name has been resolved, with the address the socket is
		// about to connect to.  Checking there, and not when the URL is looked at, is
		// what makes the address rule hold for DNS answers and redirects alike.
		Control: hc.dialControl,
	}
	tr := &http.Transport{
		// no proxy, not even from the environment: with one in the way the address this
		// client connects to is the proxy's, and the check above would be checking that
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opts.RootCAs},
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		MaxIdleConns:           8,
		MaxIdleConnsPerHost:    opts.MaxConcurrent,
		MaxConnsPerHost:        opts.MaxConcurrent * 2,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    15 * time.Second,
		ExpectContinueTimeout:  time.Second,
	}
	hc.client = &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.Context().Value(noFollowKey{}) != nil {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return &policyError{fmt.Sprintf("more than %d redirects", maxRedirects)}
			}
			// every hop is a new request to a host the plugin did not choose
			return hc.checkURL(req.URL)
		},
	}
	return hc, nil
}

func (hc *httpClient) close() {
	if hc != nil && hc.client != nil {
		hc.client.CloseIdleConnections()
	}
}

// dialControl refuses a connection to an address that is not on the public internet.
func (hc *httpClient) dialControl(network, address string, _ syscall.RawConn) error {
	if hc.opts.AllowPrivate {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &policyError{fmt.Sprintf("refusing to connect to %q: not an address", address)}
	}
	if !publicAddr(ap.Addr()) {
		return &policyError{fmt.Sprintf("refusing to connect to %s: not a public address", ap.Addr())}
	}
	return nil
}

var nonPublic = func() (r []netip.Prefix) {
	for _, s := range []string{
		`0.0.0.0/8`,         // this network
		`100.64.0.0/10`,     // carrier grade NAT
		`192.0.0.0/24`,      // IETF protocol assignments
		`192.0.2.0/24`,      // documentation
		`198.18.0.0/15`,     // benchmarking
		`198.51.100.0/24`,   // documentation
		`203.0.113.0/24`,    // documentation
		`240.0.0.0/4`,       // reserved, and broadcast
		`64:ff9b::/96`,      // NAT64, reaches IPv4 by another name
		`64:ff9b:1::/48`,    // local use NAT64
		`2001:db8::/32`,     // documentation
		`2002::/16`,         // 6to4, embeds an IPv4 address
		`2001::/32`,         // Teredo
		`fec0::/10`,         // site local, deprecated
		`100::/64`,          // discard
		`::/128`, `::1/128`, // unspecified and loopback
	} {
		r = append(r, netip.MustParsePrefix(s))
	}
	return
}()

// publicAddr reports whether an address is one on the public internet.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsUnspecified() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// checkURL applies the part of the policy that can be decided from a URL: the scheme and
// whether the manifest allows the host.
func (hc *httpClient) checkURL(u *url.URL) error {
	switch u.Scheme {
	case `https`:
	case `http`:
		if !hc.opts.AllowInsecureHTTP {
			return &policyError{`refusing http, only https is allowed`}
		}
	default:
		return &policyError{fmt.Sprintf("refusing scheme %q, only https is allowed", u.Scheme)}
	}
	if u.User != nil {
		return &policyError{`refusing a URL that carries credentials`}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), `.`)
	if host == `` {
		return &policyError{`refusing a URL with no host`}
	}
	port := u.Port()
	defPort := `443`
	if u.Scheme == `http` {
		defPort = `80`
	}
	if port == `` {
		port = defPort
	}
	for _, r := range hc.rules {
		want := r.port
		if want == `` {
			want = defPort
		}
		if port != want {
			continue
		}
		// a wildcard covers what is under a name and not the name itself
		if (!r.wildcard && host == r.host) || (r.wildcard && strings.HasSuffix(host, `.`+r.host)) {
			return nil
		}
	}
	return &policyError{fmt.Sprintf("refusing %s: host is not in the plugin's allowed hosts", u.Host)}
}

// headers a plugin has no business setting: they belong to the connection or would let a
// request claim to be for a host other than the one it is sent to
var forbiddenHeaders = map[string]bool{
	`host`: true, `content-length`: true, `transfer-encoding`: true, `connection`: true,
	`keep-alive`: true, `proxy-authorization`: true, `proxy-connection`: true, `te`: true,
	`trailer`: true, `upgrade`: true, `expect`: true,
}

func validHeaderName(s string) bool {
	if s == `` {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}

// do performs one request under the instance's policy.  budget, when not nil, is the
// number of response body bytes the caller can still hold; what this response takes is
// taken from it, and a response that does not fit in what is left is refused.
func (hc *httpClient) do(ctx context.Context, req httpRequest, budget *atomic.Int64) (*httpResponse, *opError) {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil, opErr(`EINVAL`, "unsupported method %q", req.Method)
	}
	if len(req.URL) > maxURLBytes {
		return nil, opErr(`ETOOBIG`, "URL is %d bytes, the limit is %d", len(req.URL), maxURLBytes)
	}
	u, err := url.Parse(req.URL)
	if err != nil || !u.IsAbs() {
		// the URL is not echoed back, a query string is where API keys live
		return nil, opErr(`EINVAL`, "not a valid absolute URL")
	}
	if err = hc.checkURL(u); err != nil {
		return nil, opErr(`EPOLICY`, "%v", err)
	}
	if int64(len(req.Body)) > hc.opts.MaxRequestBytes {
		return nil, opErr(`ETOOBIG`, "request body is %d bytes, the limit is %d", len(req.Body), hc.opts.MaxRequestBytes)
	}
	if len(req.Headers) > maxRequestHeaders {
		return nil, opErr(`ETOOBIG`, "%d request headers, the limit is %d", len(req.Headers), maxRequestHeaders)
	}
	// waiting for a turn is not the request being slow, so it happens ahead of the
	// request's own clock
	if hc.limiter != nil {
		if err = hc.limiter.Wait(ctx); err != nil {
			return nil, hc.classify(ctx, err)
		}
	}
	timeout := hc.timeout
	if req.Timeout > 0 {
		timeout = min(req.Timeout, hc.maxTimeout)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if req.NoFollow {
		ctx = context.WithValue(ctx, noFollowKey{}, true)
	}
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, req.Method, u.String(), body)
	if err != nil {
		return nil, opErr(`EINVAL`, "not a valid request")
	}
	hr.Header.Set(`User-Agent`, hc.userAgent)
	var hdrBytes int
	for k, v := range req.Headers {
		if !validHeaderName(k) || !validHeaderValue(v) {
			return nil, opErr(`EINVAL`, "header %q is not valid", k)
		} else if forbiddenHeaders[strings.ToLower(k)] {
			return nil, opErr(`EPOLICY`, "header %q cannot be set by a plugin", k)
		}
		if hdrBytes += len(k) + len(v); hdrBytes > maxRequestHeaderBytes {
			return nil, opErr(`ETOOBIG`, "request headers are over %d bytes", maxRequestHeaderBytes)
		}
		hr.Header.Set(k, v)
	}
	resp, err := hc.client.Do(hr)
	if err != nil {
		return nil, hc.classify(ctx, err)
	}
	defer resp.Body.Close()
	// one more than the cap is read so that a body exactly at the cap is told apart
	// from one over it.  A body over the cap is an error and never a truncation: half a
	// page of records would be ingested as if it were all of them.
	limit := hc.maxResponse
	if budget != nil {
		// no more is read than the caller has room left for
		limit = min(limit, max(budget.Load(), 0))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, hc.classify(ctx, err)
	}
	if int64(len(data)) > hc.maxResponse {
		return nil, opErr(`ETOOBIG`, "response body is over the limit of %d bytes", hc.maxResponse)
	}
	if budget != nil && (int64(len(data)) > limit || budget.Add(-int64(len(data))) < 0) {
		return nil, opErr(`ETOOBIG`, "responses to requests issued together are larger than the plugin's memory limit")
	}
	out := &httpResponse{
		Status:  resp.StatusCode,
		Headers: make(map[string]string, len(resp.Header)),
		URL:     resp.Request.URL.String(),
		Body:    data,
		Binary:  req.Binary,
	}
	for k, vs := range resp.Header {
		out.Headers[strings.ToLower(k)] = strings.Join(vs, `, `)
	}
	if !req.Binary && !utf8.Valid(out.Body) {
		// the plugin asked for text, give it text: what is not UTF-8 becomes U+FFFD
		// here, where it is visible, instead of however the engine would have read it
		out.Body = bytes.ToValidUTF8(out.Body, []byte("\uFFFD"))
	}
	return out, nil
}

// classify turns a failure from net/http into what the plugin is told.  The error text of
// a url.Error holds the whole URL, query string included, so only the cause is passed on.
func (hc *httpClient) classify(ctx context.Context, err error) *opError {
	if pe, ok := errors.AsType[*policyError](err); ok {
		return opErr(`EPOLICY`, "%s", pe.msg)
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return opErr(`ETIMEDOUT`, "request timed out")
	case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		return opErr(`ECANCELED`, "request was cancelled")
	}
	if ue, ok := errors.AsType[*url.Error](err); ok {
		err = ue.Err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return opErr(`ETIMEDOUT`, "request timed out")
	}
	return opErr(`EIO`, "request failed: %v", err)
}
