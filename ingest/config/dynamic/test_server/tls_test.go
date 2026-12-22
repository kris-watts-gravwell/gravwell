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
	"net/http/httptest"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/hosted/plugins/tester"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/server"
)

// TestManagerOverSelfSignedTLS runs the manager against a webserver whose certificate no
// CA vouches for.  With Insecure-Skip-TLS-Verify it connects and registers what it can
// run; without it, it never gets that far.
func TestManagerOverSelfSignedTLS(t *testing.T) {
	store := NewStore()
	creds, err := NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	hnd, _, err := NewServer(store, creds, nil)
	if err != nil {
		t.Fatal(err)
	}
	cred := newCred(t, creds, `default`)
	credFile := cred.path(t)
	ts := httptest.NewTLSServer(hnd)
	t.Cleanup(ts.Close)

	start := func(insecure bool) uuid.UUID {
		id := uuid.New()
		m, err := dynamic.NewDynamicConfigManager(context.TODO(), dynamic.Config{
			Webserver:                []string{ts.URL},
			Credential_File:          credFile,
			Storage:                  t.TempDir(),
			Insecure_Skip_TLS_Verify: insecure,
		}, id, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		if err = m.RegisterKind(testerKind, true, tester.Config{}); err != nil {
			t.Fatal(err)
		}
		if err = m.Start(); err != nil {
			t.Fatal(err)
		}
		return id
	}

	verified := start(false)
	skipped := start(true)
	waitFor(t, `the insecure manager to register over TLS`, func() bool {
		k, _ := store.IngesterKinds(server.IngesterKey{UUID: skipped, Credential: cred.ID})
		return len(k) == 1
	})
	// the insecure one is connected, so the verifying one has had the same time to try
	time.Sleep(500 * time.Millisecond)
	if k, _ := store.IngesterKinds(server.IngesterKey{UUID: verified, Credential: cred.ID}); len(k) != 0 {
		t.Fatalf("a manager verifying certificates registered with a self signed webserver: %v", k)
	}
}
