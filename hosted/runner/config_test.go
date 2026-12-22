/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyKeepsEnvironment(t *testing.T) {
	t.Setenv("GRAVWELL_INGEST_SECRET", "envsecret")
	t.Setenv("GRAVWELL_CLEARTEXT_TARGETS", "127.0.0.1:4023")
	c := &cfgType{State: storage.BoltConfig{Path: filepath.Join(t.TempDir(), "state.db")}}
	require.NoError(t, c.Verify())
	assert.Equal(t, "envsecret", c.Ingest_Secret)
	assert.Equal(t, []string{"127.0.0.1:4023"}, c.Cleartext_Backend_Target)
}

// TestReportedConfigCarriesNoSecrets marshals the configuration the way the ingest muxer
// does to report it to the indexers, see IngestMuxer.SetRawConfiguration.  The webserver
// shows that report to users, so nothing in it may be a secret: the ingest secret, or
// the dynamic credential, which is good for connecting as any ingester that shares it and
// being handed every configuration bound to it.
//
// The configuration is read from a file and verified the way the runner does both at
// startup, because that is what puts the credential in memory: Verify loads it into the
// very object that is then marshalled.
func TestReportedConfigCarriesNoSecrets(t *testing.T) {
	const ingestSecret = "INGEST-SECRET-VALUE"

	for _, source := range []string{"a credential file", "the environment"} {
		t.Run(source, func(t *testing.T) {
			cred, pemText := issueTestCredential(t)
			dir := t.TempDir()
			credPath := filepath.Join(dir, "credential.pem")
			credLine := ""
			if source == "a credential file" {
				// set, and empty, so that only the file can be what was loaded
				t.Setenv(envIngestControlCredential, "")
				require.NoError(t, os.WriteFile(credPath, pemText, 0600))
				credLine = fmt.Sprintf("\tCredential-File=%q\n", credPath)
			} else {
				t.Setenv(envIngestControlCredential, string(pemText))
			}
			confPath := filepath.Join(dir, "hosted_runner.conf")
			conf := "[Global]\n" +
				"\tIngest-Secret=" + ingestSecret + "\n" +
				"\tCleartext-Backend-Target=127.0.0.1:4023\n" +
				fmt.Sprintf("[State]\n\tPath=%q\n", filepath.Join(dir, "state.db")) +
				"[Dynamic]\n" +
				"\tWebserver=https://gravwell.example\n" +
				credLine +
				fmt.Sprintf("\tStorage=%q\n", filepath.Join(dir, "dynamic")) +
				"\tClass=hosted\n"
			require.NoError(t, os.WriteFile(confPath, []byte(conf), 0600))

			c, err := GetConfig(confPath, filepath.Join(dir, "conf.d"))
			require.NoError(t, err)
			require.NoError(t, c.Verify())

			// the premise: both secrets are in the object about to be marshalled, so
			// their absence from the report is not for want of anything to report
			require.Equal(t, ingestSecret, c.Ingest_Secret)
			loaded := c.Dynamic.Credential()
			require.NotNil(t, loaded, "Verify did not load the credential, the report proves nothing")
			require.Equal(t, cred.Fingerprint(), loaded.Fingerprint())

			probes := credentialSecrets(t, cred, pemText)
			// by pointer, which is what the runner hands the muxer, and by value
			for name, obj := range map[string]any{"pointer": c, "value": *c} {
				b, err := json.Marshal(obj)
				require.NoError(t, err)
				report := string(b)
				assert.NotContains(t, report, ingestSecret, "the ingest secret is in the reported configuration (%s)", name)
				for what, probe := range probes {
					// Contains rather than assert.NotContains: a failure must name what
					// leaked without printing the key into the test log
					if strings.Contains(report, probe) {
						t.Errorf("%s is in the reported configuration (%s)", what, name)
					}
				}

				// the rest of the block is still reported, it is what an operator reads
				// to see how an ingester is set up
				assert.Contains(t, report, "https://gravwell.example")
				assert.Contains(t, report, `"Class":"hosted"`)
				if source == "a credential file" {
					// where the credential was read from is fine to report, and wanted
					assert.Contains(t, report, credPath, "the path of the credential file is missing from the report")
				}
			}
		})
	}
}

// TestCredentialSecretsFindALeak guards the guard above.  A search that could not find
// the credential in a report that held it would pass whatever was reported, so this
// hands it reports that do hold it and requires each to be caught.
func TestCredentialSecretsFindALeak(t *testing.T) {
	cred, pemText := issueTestCredential(t)
	probes := credentialSecrets(t, cred, pemText)
	seed := cred.Key.Bytes()

	for name, leaky := range map[string]any{
		// the member Verify fills, had it been exported
		"the loaded credential as a member": struct{ Credential any }{cred},
		"the PEM text as a string":          struct{ Credential string }{string(pemText)},
		"the key seed as bytes":             struct{ Key []byte }{seed},
		"the key seed as hex":               struct{ Key string }{hex.EncodeToString(seed)},
	} {
		b, err := json.Marshal(leaky)
		require.NoError(t, err, name)
		var found int
		for _, probe := range probes {
			if strings.Contains(string(b), probe) {
				found++
			}
		}
		assert.NotZero(t, found, "%s was not found, the report test cannot see it either", name)
	}
	// and a report that holds none of it is not accused
	clean := `{"Dynamic":{"Webserver":["https://gravwell.example"],"Credential_File":"/opt/gravwell/etc/credential.pem"}}`
	for what, probe := range probes {
		assert.False(t, strings.Contains(clean, probe), "%s was found in a report that holds none of it", what)
	}
}
