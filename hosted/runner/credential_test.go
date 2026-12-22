/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/stretchr/testify/require"
)

// envIngestControlCredential is the variable an ingester with nowhere to keep a file is
// handed its credential in.  The dynamic package does not export the name, and it is
// spelled out here on purpose: it is what operators put in a container definition, so a
// rename that these tests did not notice would be an outage for them.
const envIngestControlCredential = "GRAVWELL_INGEST_CONTROL_CREDENTIAL"

// issueTestCredential makes an authority of its own and issues one credential from it,
// returned with the PEM an operator would download.
func issueTestCredential(t testing.TB) (*identity.Credential, []byte) {
	t.Helper()
	a, err := identity.NewAuthority()
	require.NoError(t, err)
	c, err := a.IssueCredential(uuid.New())
	require.NoError(t, err)
	pemText, err := c.PEM()
	require.NoError(t, err)
	return c, pemText
}

// testCredentialFile writes a credential that verifies where a dynamic.Config can name
// it, readable by nobody else, and returns the path.
func testCredentialFile(t testing.TB) string {
	t.Helper()
	_, pemText := issueTestCredential(t)
	pth := filepath.Join(t.TempDir(), "credential.pem")
	require.NoError(t, os.WriteFile(pth, pemText, 0600))
	return pth
}

// credentialSecrets is every form the credential could take in a report, keyed by a
// name a failure can print.  The values never are.
//
// The key is looked for as its seed, which is all an ML-DSA private key is, in hex and
// in the base64 a []byte becomes in JSON.  The file is looked for by its label and line
// by line: a PEM body is one base64 string wrapped at 64 columns, so a line of it is also
// a run of the unwrapped base64 of the key or certificate it encodes.
func credentialSecrets(t testing.TB, cred *identity.Credential, pemText []byte) map[string]string {
	t.Helper()
	seed := cred.Key.Bytes()
	require.NotEmpty(t, seed)
	probes := map[string]string{
		"the PEM label of a private key":        "PRIVATE KEY",
		"the PEM armour of the credential file": "-----BEGIN",
		"the key seed in hex":                   hex.EncodeToString(seed),
		"the key seed in upper case hex":        strings.ToUpper(hex.EncodeToString(seed)),
		"the key seed in base64":                base64.StdEncoding.EncodeToString(seed),
		"the key seed in unpadded base64":       base64.RawStdEncoding.EncodeToString(seed),
		"the key seed in URL base64":            base64.URLEncoding.EncodeToString(seed),
		"the key seed in unpadded URL base64":   base64.RawURLEncoding.EncodeToString(seed),
	}
	var lines int
	for i, line := range strings.Split(string(pemText), "\n") {
		line = strings.TrimSpace(line)
		// the last line of a block can be a few characters, short enough to turn up in
		// a path by accident.  The lines before it are not.
		if len(line) < 32 || strings.HasPrefix(line, "-----") {
			continue
		}
		probes[fmt.Sprintf("line %d of the credential file", i+1)] = line
		lines++
	}
	require.GreaterOrEqual(t, lines, 3, "too little of the credential file is long enough to search for")
	return probes
}
