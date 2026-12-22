/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package dynamic

import (
	"os"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/log"
)

// TestManagerWarnsAboutAReadableCredentialFile covers a credential file that other
// accounts on the host can read.  The file is a private key, so that is worth a line in
// the log, and only a line: a secret mounted into a container is often group or world
// readable there, and refusing to start over it would be the wrong call to make for the
// operator.
func TestManagerWarnsAboutAReadableCredentialFile(t *testing.T) {
	t.Setenv(envIngestControlCredential, ``)
	_, data := issueCredential(t, newAuthority(t))
	for _, tc := range []struct {
		mode os.FileMode
		warn bool
	}{
		{0600, false},
		{0400, false},
		{0640, true},
		{0644, true},
		{0604, true},
	} {
		pth := writeCredentialFile(t, data)
		if err := os.Chmod(pth, tc.mode); err != nil {
			t.Fatal(err)
		}
		var lb logBuffer
		lgr := log.New(&lb)
		if err := lgr.SetLevel(log.INFO); err != nil {
			t.Fatal(err)
		}
		m, err := NewDynamicConfigManager(t.Context(), Config{
			Webserver:       []string{`10.0.0.1:8080`},
			Credential_File: pth,
			Storage:         t.TempDir(),
		}, uuid.New(), lgr)
		if err != nil {
			t.Fatalf("mode %v: a readable credential file must warn, not refuse: %v", tc.mode, err)
		}
		m.Close()
		warned := strings.Contains(lb.String(), `readable by other accounts`)
		if warned != tc.warn {
			t.Errorf("mode %v: warned = %v, want %v\n%s", tc.mode, warned, tc.warn, lb.String())
		}
		if tc.warn && !strings.Contains(lb.String(), pth) {
			t.Errorf("mode %v: the warning does not name the file", tc.mode)
		}
	}
}

// TestClassThatCannotBeStatedIsRefusedByVerify reports a class the handshake could not
// carry when the configuration is read, where it names the setting, rather than leaving
// it to fail every connection.
func TestClassThatCannotBeStatedIsRefusedByVerify(t *testing.T) {
	for _, class := range []string{"caf\xe9", strings.Repeat(`x`, 257)} {
		c := testConfig(t)
		c.Class = class
		err := c.Verify()
		if err == nil {
			t.Errorf("class %q validated", class)
		} else if !strings.Contains(err.Error(), `Class`) {
			t.Errorf("class %q: the refusal does not name the setting: %v", class, err)
		}
	}
	c := testConfig(t)
	c.Class = "café"
	if err := c.Verify(); err != nil {
		t.Errorf("a class with a multibyte character was refused: %v", err)
	}
}
