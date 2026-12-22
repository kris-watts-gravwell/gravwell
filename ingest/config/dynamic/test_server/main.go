/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Command test_server is a stand in webserver for developing and testing the dynamic
// ingester configuration system.  It speaks the server half of the dynamic config RPC
// protocol, keeps what ingesters report in memory, and serves a small web interface for
// creating and editing runner configurations.
//
// It is a development tool, not a product.  It has no user authentication on the web
// interface, so bind it to a loopback address or a trusted network.  Runners and what
// ingesters report do not outlive the process: stopping it is how you reset it.
//
//	test_server -bind 127.0.0.1:8080 -credentials /tmp/test_server.credentials
//
// The server keeps an ingester certificate authority.  Create a credential on the web
// interface, download its file, and point an ingester's Credential-File at it.  Ingesters
// connect to ws://<bind>/api/ingesters/control and prove that credential, see the rpc
// package for how.  With -credentials the authority and the credentials it issued are
// kept in that file, so a downloaded credential keeps working across a restart; without
// it they are forgotten with everything else.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 5 * time.Second
)

var (
	bind     = flag.String(`bind`, `127.0.0.1:8080`, "address:port to serve the HTTP interface on")
	credPath = flag.String(`credentials`, ``, "file to keep the ingester certificate authority and the issued credentials in, created if missing; without it they live in memory and every downloaded credential stops working when the server restarts")
	// none by default, see NewServer
	proxies = flag.String(`trusted-proxies`, ``, "comma separated addresses or CIDR prefixes of reverse proxies in front of this server, whose forwarding headers may be believed")
)

func main() {
	flag.Parse()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func run() (err error) {
	lgr, err := log.NewStderrLogger(``)
	if err != nil {
		return fmt.Errorf("failed to build a logger %w", err)
	}
	defer lgr.Close()

	store := NewStore()
	defer store.Close()

	var trusted []string
	for p := range strings.SplitSeq(*proxies, `,`) {
		if p = strings.TrimSpace(p); p != `` {
			trusted = append(trusted, p)
		}
	}
	var creds *Credentials
	if *credPath != `` {
		creds, err = OpenCredentials(*credPath)
	} else {
		creds, err = NewCredentials()
	}
	if err != nil {
		return fmt.Errorf("failed to set up the certificate authority %w", err)
	}
	srv, _, err := NewServer(store, creds, lgr, trusted...)
	if err != nil {
		return err
	}

	hsrv := &http.Server{
		Addr:              *bind,
		Handler:           srv,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	// serve in the background so that a signal can shut it down cleanly and connected
	// ingesters are told rather than left waiting on a socket that has gone
	errCh := make(chan error, 1)
	go func() {
		lgr.Info("serving", log.KV("bind", *bind), log.KV("rpc", client.INGESTERS_CONTROL_URL))
		kept := `in memory, downloaded credentials stop working at restart`
		if *credPath != `` {
			kept = *credPath
		}
		fmt.Printf("dynamic config test server\n  web interface  http://%s/\n  ingester RPC   ws://%s%s\n  storage        in memory, nothing is persisted\n  credentials    %s\n  authority      %s %s\n",
			*bind, *bind, client.INGESTERS_CONTROL_URL, kept, identity.Algorithm, creds.Authority().Fingerprint())
		if lerr := hsrv.ListenAndServe(); lerr != nil && !errors.Is(lerr, http.ErrServerClosed) {
			errCh <- lerr
		}
		close(errCh)
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case err = <-errCh:
		if err != nil {
			return fmt.Errorf("failed to serve %w", err)
		}
	case s := <-sig:
		lgr.Info("shutting down", log.KV("signal", s.String()))
	}

	ctx, cf := contextWithTimeout(shutdownTimeout)
	defer cf()
	if err = hsrv.Shutdown(ctx); err != nil {
		return fmt.Errorf("failed to shut down cleanly %w", err)
	}
	return nil
}
