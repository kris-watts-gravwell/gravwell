/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package rpc

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"uuid"

	"golang.org/x/net/websocket"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

const (
	defaultDialTimeout = 10 * time.Second

	// defaultPingInterval keeps the session warm and is how the client notices a server
	// that has gone away without closing.  It must be comfortably inside the server's
	// idle timeout.
	defaultPingInterval = 30 * time.Second
)

// ClientConfig configures a dial.
type ClientConfig struct {
	// Webserver is the endpoint to connect to, in the normalized form Config.Verify
	// produces, e.g. http://10.0.0.1:8080 or https://gravwell.example.com.  REQUIRED.
	// The scheme is translated to ws or wss.
	Webserver string

	// Credential is the credential file this ingester was given: its key, its
	// certificate, and the authority certificates the webserver's certificate is checked
	// against.  REQUIRED.
	Credential *identity.Credential

	// Path is the route the server handler is mounted on.  Optional, defaults to
	// DefaultPath.
	Path string

	// ID and Class are what this ingester says it is.  Both are covered by the handshake
	// signature, so a session cannot later claim to be something else, but they are a
	// statement by a holder of the credential and not something the credential proves.
	// Both optional.
	ID    uuid.UUID
	Class string

	// Handlers are the methods this client exposes to the server, which is how the
	// server pushes work down rather than the client polling for it.  Optional.
	Handlers *Mux

	// TLSConfig is used for wss connections.  Optional.
	TLSConfig *tls.Config

	// Logger is used for session level events.  Optional, defaults to discarding.
	Logger *log.Logger

	// DialTimeout, HandshakeTimeout, PingInterval, MaxPayloadBytes and MaxInflight are
	// all optional and have sane defaults.
	//
	// PingInterval follows the same rule as the server's IdleTimeout, and for the same
	// reason: zero takes the default, negative disables the keepalive.  A client that
	// silently stopped pinging because its caller left the field alone would be dropped
	// by any server with an idle timeout, which is every server by default.
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	PingInterval     time.Duration
	MaxPayloadBytes  int
	MaxInflight      int
}

// wsURL translates the configured webserver endpoint into the websocket URL to dial.
func (c ClientConfig) wsURL() (r string, err error) {
	if c.Webserver == `` {
		err = fmt.Errorf("empty webserver endpoint")
		return
	}
	ws := c.Webserver
	if !strings.Contains(ws, `://`) {
		ws = `http://` + ws
	}
	var u *url.URL
	if u, err = url.Parse(ws); err != nil {
		err = fmt.Errorf("invalid webserver endpoint %q %w", c.Webserver, err)
		return
	} else if u.Host == `` {
		err = fmt.Errorf("invalid webserver endpoint %q missing host", c.Webserver)
		return
	}
	switch u.Scheme {
	case `http`, `ws`:
		u.Scheme = `ws`
	case `https`, `wss`:
		u.Scheme = `wss`
	default:
		err = fmt.Errorf("invalid webserver endpoint %q unsupported scheme %q", c.Webserver, u.Scheme)
		return
	}
	if c.Path != `` {
		u.Path = c.Path
	} else {
		u.Path = DefaultPath
	}
	r = u.String()
	return
}

// Dial connects to a route handler, checks the webserver's certificate, proves this
// ingester's credential, and returns the authenticated session.  The returned session is live, its read loop is running, and
// the caller owns closing it.
//
// The context bounds the dial and the handshake.  The dial, including the HTTP upgrade, is
// run under it; the handshake that follows is enforced with deadlines on the connection.
func Dial(ctx context.Context, cfg ClientConfig) (s *Session, err error) {
	if err = cfg.Credential.Validate(); err != nil {
		err = fmt.Errorf("%w: %w", ErrNoCredential, err)
		return
	} else if err = ValidClass(cfg.Class); err != nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err = ctx.Err(); err != nil {
		return
	}
	lgr := cfg.Logger
	if lgr == nil {
		lgr = log.NewDiscardLogger()
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultDialTimeout
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = defaultHandshakeTimeout
	}
	if cfg.MaxPayloadBytes <= 0 {
		cfg.MaxPayloadBytes = defaultMaxPayloadBytes
	}

	var uri string
	if uri, err = cfg.wsURL(); err != nil {
		return
	}
	var wcfg *websocket.Config
	if wcfg, err = websocket.NewConfig(uri, uri); err != nil {
		err = fmt.Errorf("failed to build websocket config %w", err)
		return
	}
	wcfg.TlsConfig = cfg.TLSConfig
	wcfg.Header = make(http.Header)

	dialTimeout := cfg.DialTimeout
	if dl, ok := ctx.Deadline(); ok {
		if d := time.Until(dl); d < dialTimeout {
			dialTimeout = d
		}
	}
	if dialTimeout <= 0 {
		err = context.DeadlineExceeded
		return
	}
	wcfg.Dialer = &net.Dialer{Timeout: dialTimeout}

	// the dialer's timeout covers only the TCP and TLS connect, the upgrade request after
	// it would otherwise wait forever on an endpoint that accepts and says nothing
	dctx, dcf := context.WithTimeout(ctx, dialTimeout)
	defer dcf()
	var conn *websocket.Conn
	if conn, err = wcfg.DialContext(dctx); err != nil {
		if conn != nil {
			conn.Close()
		}
		err = fmt.Errorf("failed to dial %s %w", uri, err)
		return
	}
	// a small limit until the server has authenticated, see handshakeMaxPayload
	conn.MaxPayloadBytes = handshakeMaxPayload

	var keys sessionKeys
	if keys, err = authenticateClient(ctx, conn, cfg); err != nil {
		conn.Close()
		return
	}
	conn.MaxPayloadBytes = cfg.MaxPayloadBytes

	s = newSession(conn, cfg.Handlers, lgr, cfg.ID, cfg.Class, keys, cfg.MaxInflight, 0)
	// a client's session carries its own credential, the same one the server sees
	s.credential, _ = identity.CredentialID(cfg.Credential.Certificate)
	s.fingerprint = cfg.Credential.Fingerprint()
	go s.serve()

	if interval := resolvePingInterval(cfg.PingInterval); interval > 0 {
		go s.keepalive(interval)
	}
	return
}

// resolvePingInterval applies the documented rule: zero takes the default, negative
// disables the keepalive, anything else is used as given.  A zero return means no
// keepalive goroutine at all.
func resolvePingInterval(d time.Duration) time.Duration {
	switch {
	case d == 0:
		return defaultPingInterval
	case d < 0:
		return 0
	}
	return d
}

// authenticateClient runs the client half of the handshake.
//
// The server's certificate and signature are checked before the client sends anything
// about itself, so an endpoint that is not a webserver of our authority learns nothing
// from us, not even which ingester it was talking to.
//
// The verdict is checked too: an acceptance has to carry a confirmation sealed with the
// keys the handshake derived, which an endpoint that merely relayed the handshake does
// not have.
func authenticateClient(ctx context.Context, conn *websocket.Conn, cfg ClientConfig) (keys sessionKeys, err error) {
	deadline := time.Now().Add(cfg.HandshakeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err = conn.SetDeadline(deadline); err != nil {
		return
	}
	defer conn.SetDeadline(time.Time{})

	hello := clientHello{Version: ProtocolVersion}
	if hello.Nonce, err = newNonce(); err != nil {
		return
	}
	var share clientShare
	if share, hello.Share, err = newClientShare(); err != nil {
		return keys, fmt.Errorf("failed to generate key shares %w", err)
	}
	if err = websocket.JSON.Send(conn, hello); err != nil {
		return keys, fmt.Errorf("failed to send hello %w", err)
	}
	ts := newTranscript()
	ts.addHello(hello)

	var sc serverChallenge
	if err = websocket.JSON.Receive(conn, &sc); err != nil {
		return keys, fmt.Errorf("failed to read challenge %w", err)
	}
	if sc.Version != ProtocolVersion {
		return keys, ErrBadVersion
	} else if !validNonce(sc.Nonce) {
		return keys, ErrBadNonce
	}
	ts.addChallenge(sc)
	challengeSum := ts.sum()

	// verify the server before saying anything about ourselves
	var srvCert *x509.Certificate
	if srvCert, err = x509.ParseCertificate(sc.Certificate); err != nil {
		return keys, fmt.Errorf("%w, the server's certificate does not parse", ErrAuthFailed)
	}
	if err = identity.VerifyServer(srvCert, cfg.Credential.Roots); err != nil {
		return keys, fmt.Errorf("%w, the server is not a webserver of our authority: %w", ErrAuthFailed, err)
	}
	if err = verifySignature(srvCert, signed(serverSigLabel, challengeSum), sc.Signature); err != nil {
		return keys, fmt.Errorf("%w, the server does not hold its certificate's key", ErrAuthFailed)
	}

	var xs, ms []byte
	if xs, ms, err = share.secrets(sc.Share); err != nil {
		return
	}
	var hk handshakeKeys
	if hk, err = deriveKeys(xs, ms, challengeSum); err != nil {
		return keys, fmt.Errorf("failed to derive session keys %w", err)
	}

	ci := clientIdentity{Certificate: cfg.Credential.Certificate.Raw, ID: cfg.ID, Class: cfg.Class}
	idSum := identitySum(challengeSum, sc.Signature, ci)
	if ci.Signature, err = cfg.Credential.Key.Sign(rand.Reader, signed(clientSigLabel, idSum), nil); err != nil {
		return keys, fmt.Errorf("failed to sign the handshake %w", err)
	}
	var cr clientResponse
	if cr.Sealed, err = sealHandshake(hk.hsClient, ci, challengeSum); err != nil {
		return keys, fmt.Errorf("failed to seal the response %w", err)
	}
	if err = websocket.JSON.Send(conn, cr); err != nil {
		return keys, fmt.Errorf("failed to send response %w", err)
	}

	var res authResult
	if err = websocket.JSON.Receive(conn, &res); err != nil {
		return keys, fmt.Errorf("failed to read auth result %w", err)
	}
	if !res.OK {
		if res.Error != `` {
			return keys, fmt.Errorf("%w: %s", ErrAuthFailed, res.Error)
		}
		return keys, ErrAuthFailed
	}
	var confirm []byte
	if err = openHandshake(hk.hsServer, res.Sealed, idSum, &confirm); err != nil || !sameSum(confirm, idSum) {
		return keys, fmt.Errorf("%w, the acceptance was not made by the server that proved itself", ErrAuthFailed)
	}
	keys = hk.session(true)
	return keys, nil
}

// keepalive pings the server until the session ends.  This is what notices a server that
// went away without closing cleanly, and it keeps the server's idle timeout from firing.
func (s *Session) keepalive(interval time.Duration) {
	tckr := time.NewTicker(interval)
	defer tckr.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tckr.C:
			ctx, cf := context.WithTimeout(s.ctx, interval)
			err := s.Ping(ctx)
			cf()
			if err != nil {
				s.lgr.Error("dynamic rpc keepalive failed", log.KVErr(err))
				s.closeWith(fmt.Errorf("keepalive failed %w", err))
				return
			}
		}
	}
}
