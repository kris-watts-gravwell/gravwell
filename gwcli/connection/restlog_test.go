/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package connection_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/gwcli/connection"
)

// TestRestLogHoldsNoSecret sends a secret and receives one through the client gwcli builds,
// then reads the REST log file back. The calls must be in it and the secrets must not.
func TestRestLogHoldsNoSecret(t *testing.T) {
	const (
		tokenValue  = "tok-SECRET-9f3c"
		secretValue = "value-SECRET-hunter2"
	)
	var gotSecret string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/tokens", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ID":"t1","Name":"ci-token","Value":"`+tokenValue+`"}`)
	})
	mux.HandleFunc("POST /api/secrets", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotSecret = string(b)
		io.WriteString(w, `{"ID":"s1","Name":"db-password"}`)
	})
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Shutdown(context.Background()) })

	logPath := filepath.Join(t.TempDir(), "rest.log")
	if err := connection.Initialize(l.Addr().String(), false, true, logPath); err != nil {
		t.Fatal(err)
	}
	if err := connection.Client.ImportLoginToken("test-token"); err != nil {
		t.Fatal(err)
	}

	tf, err := connection.Client.CreateToken(types.Token{CommonFields: types.CommonFields{Name: "ci-token"}})
	if err != nil {
		t.Fatal(err)
	} else if tf.Value != tokenValue {
		t.Fatalf("the token's value did not reach the caller: %+v", tf)
	}
	sc := types.SecretCreate{CommonFields: types.CommonFields{Name: "db-password"}, Value: secretValue}
	if _, err := connection.Client.CreateSecret(sc); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(gotSecret, secretValue) {
		t.Fatalf("the secret's value did not reach the API: %s", gotSecret)
	}

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	for _, want := range []string{"WEB REQ POST /api/tokens", "WEB REQ POST /api/secrets", "ci-token", "db-password"} {
		if !strings.Contains(log, want) {
			t.Errorf("the REST log has no %q:\n%s", want, log)
		}
	}
	for _, secret := range []string{tokenValue, secretValue} {
		if strings.Contains(log, secret) {
			t.Errorf("%q is in the REST log:\n%s", secret, log)
		}
	}
}
