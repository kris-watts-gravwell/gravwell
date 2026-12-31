/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// authRateWindow is how often one address may attempt to authenticate.  It is a variable
// rather than a constant so the tests can turn it off: they stand several ingesters up
// back to back from 127.0.0.1, which a throttle is supposed to refuse.
var authRateWindow = 100 * time.Millisecond

// NewServer wires the RPC route and the web interface onto one handler.  It is built
// separately from main so that the tests can stand the whole thing up in process.
// The API is handed back alongside the handler because it is the server side of the
// protocol, and the parts of it that matter most, pushing a configuration to the
// ingesters it is meant for, are reachable only from inside.  A caller that only wants to
// serve can ignore it.
//
// creds is the ingester certificate authority and the credentials it has issued.  The
// server's own certificate is issued from it here, fresh each time: nothing remembers a
// webserver's certificate, an ingester only checks that the authority signed it.
//
// trustedProxies are the reverse proxies or tunnels in front of the server whose
// forwarding headers the authentication throttle may believe.  None by default: the
// server binds to loopback, so trusting loopback would make every client a trusted proxy
// and let any of them choose its own throttle key with an X-Forwarded-For header.
func NewServer(store *Store, creds *Credentials, lgr *log.Logger, trustedProxies ...string) (h http.Handler, api *server.API, err error) {
	if lgr == nil {
		lgr = log.NewDiscardLogger()
	}
	if creds == nil {
		return nil, nil, errors.New("no credentials, the server has no authority to check ingesters against")
	}
	var ident *identity.Credential
	if ident, err = creds.Authority().IssueServer(uuid.New()); err != nil {
		return nil, nil, fmt.Errorf("failed to issue the server's certificate %w", err)
	}
	api = server.NewAPI(store, lgr, server.WithCredentials(creds), server.WithPlugins(store))

	var mux *rpc.Mux
	if mux, err = api.Mux(); err != nil {
		return nil, nil, fmt.Errorf("failed to build the RPC method set %w", err)
	}
	var rsrv *rpc.Server
	if rsrv, err = rpc.NewServer(rpc.ServerConfig{
		Identity: ident,
		// the certificate is genuine by the time this is asked, what it says is whether
		// the credential is still the current one and has not been revoked
		VerifyPeer: api.VerifyPeer,
		Handlers:   mux,
		OnSession:  api.OnSession,
		Logger:     lgr,
		// a development rig gets reconnected at constantly while something is being
		// worked on, so the throttle is loosened rather than left at the production
		// default of one attempt per second
		AuthRateWindow: authRateWindow,
		// a test server usually sits behind nothing; one behind a tunnel or a reverse
		// proxy on a dev box names it with -trusted-proxies
		TrustedProxies: trustedProxies,
	}); err != nil {
		return nil, nil, fmt.Errorf("failed to build the RPC server %w", err)
	}

	ui, err := NewUI(api, store, creds, lgr)
	if err != nil {
		return nil, nil, err
	}

	smux := http.NewServeMux()
	smux.Handle(client.INGESTERS_CONTROL_URL, rsrv)
	ui.Register(smux)
	return smux, api, nil
}

// contextWithTimeout is a tiny helper so main does not have to import context.
func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
