/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package dynamic

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gravwell/gravwell/v4/client"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/rpc"
	"github.com/gravwell/gravwell/v4/ingest/log"
)

// The credential every test that only needs a Config to verify is given.  It is made
// once, the first time something asks: generating an authority and issuing from it is a
// handful of ML-DSA key generations, which is cheap but not free, and most tests here
// build several configs.  A test that cares which authority or which credential it holds
// makes its own with the helpers below.
var fixture struct {
	once       sync.Once
	err        error
	authority  *identity.Authority
	credential *identity.Credential
	pem        []byte
}

func loadFixture(t testing.TB) {
	t.Helper()
	fixture.once.Do(func() {
		if fixture.authority, fixture.err = identity.NewAuthority(); fixture.err != nil {
			return
		}
		if fixture.credential, fixture.err = fixture.authority.IssueCredential(uuid.New()); fixture.err != nil {
			return
		}
		fixture.pem, fixture.err = fixture.credential.PEM()
	})
	if fixture.err != nil {
		t.Fatalf("failed to make the test credential: %v", fixture.err)
	}
}

// testCredentialFile writes the shared credential where a Config can name it and returns
// the path.
func testCredentialFile(t testing.TB) string {
	t.Helper()
	loadFixture(t)
	return writeCredentialFile(t, fixture.pem)
}

// writeCredentialFile writes a credential file the way an operator would keep one, in a
// directory of its own and readable by nobody else.
func writeCredentialFile(t testing.TB, data []byte) string {
	t.Helper()
	pth := filepath.Join(t.TempDir(), `credential.pem`)
	if err := os.WriteFile(pth, data, 0600); err != nil {
		t.Fatal(err)
	}
	return pth
}

// newAuthority makes an authority that has nothing to do with any other.
func newAuthority(t testing.TB) *identity.Authority {
	t.Helper()
	a, err := identity.NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// issueCredential issues a credential with an ID of its own and returns it with its PEM.
func issueCredential(t testing.TB, a *identity.Authority) (*identity.Credential, []byte) {
	t.Helper()
	c, err := a.IssueCredential(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	return c, credentialPEM(t, c)
}

func credentialPEM(t testing.TB, c *identity.Credential) []byte {
	t.Helper()
	b, err := c.PEM()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// credentialIDOf is the ID a credential's certificate was issued for.
func credentialIDOf(t testing.TB, c *identity.Credential) uuid.UUID {
	t.Helper()
	id, err := identity.CredentialID(c.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// pemBlocks renders blocks as one PEM file.
func pemBlocks(blocks ...*pem.Block) (out []byte) {
	for _, b := range blocks {
		out = append(out, pem.EncodeToMemory(b)...)
	}
	return
}

func keyBlock(t testing.TB, c *identity.Credential) *pem.Block {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.Key)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: `PRIVATE KEY`, Bytes: der}
}

func certBlock(c *x509.Certificate) *pem.Block {
	return &pem.Block{Type: `CERTIFICATE`, Bytes: c.Raw}
}

// waitFor polls until cond holds, and fails the test if it never does.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestCredentialFileLoads is the path every ingester takes at startup: the file an
// operator downloaded is named in the configuration, and Verify loads it.
func TestCredentialFileLoads(t *testing.T) {
	// what is in the environment must not be what makes this pass
	t.Setenv(envIngestControlCredential, ``)
	cred, data := issueCredential(t, newAuthority(t))
	c := Config{
		Webserver:       []string{`10.0.0.1:8080`},
		Credential_File: writeCredentialFile(t, data),
		Storage:         t.TempDir(),
	}
	if c.Credential() != nil {
		t.Fatal("a config holds a credential before Verify has loaded one")
	}
	if err := c.Verify(); err != nil {
		t.Fatalf("a good credential file was refused: %v", err)
	}
	got := c.Credential()
	if got == nil {
		t.Fatal("Verify accepted the credential file and loaded nothing")
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("the loaded credential is not usable: %v", err)
	}
	if got.Fingerprint() != cred.Fingerprint() {
		t.Errorf("loaded the credential %s, the file holds %s", got.Fingerprint(), cred.Fingerprint())
	}
	if id := credentialIDOf(t, got); id != credentialIDOf(t, cred) {
		t.Errorf("the loaded credential is %v, the file holds %v", id, credentialIDOf(t, cred))
	}
	if !got.Key.Equal(cred.Key) {
		t.Error("the loaded key is not the one in the file")
	}
	if len(got.Roots) != 1 || !got.Roots[0].Equal(cred.Roots[0]) {
		t.Error("the authority certificate the webserver is checked against did not load")
	}
}

// TestCredentialFileRefused covers every file that must not be taken for a credential.
// Each is refused by Verify, at startup, with an error that names the setting an operator
// has to go and fix, and leaves the config holding no credential at all.
func TestCredentialFileRefused(t *testing.T) {
	// with the environment empty a refused file has nothing to fall back on, the case
	// where it is set is TestCredentialFromEnvironment
	t.Setenv(envIngestControlCredential, ``)

	a := newAuthority(t)
	cred, good := issueCredential(t, a)
	other, _ := issueCredential(t, a)
	srv, err := a.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}

	// a key block whose base64 is intact and whose contents are not a key
	badKey := keyBlock(t, cred)
	badKey.Bytes = append([]byte(nil), badKey.Bytes...)
	for i := range badKey.Bytes {
		badKey.Bytes[i] ^= 0xff
	}

	for _, tc := range []struct {
		name string
		data []byte
		// path overrides data, for the file that is not there at all
		path string
		// want is the reason, where identity gives one a name.  Checking it is what
		// keeps a case from passing because the file was refused for something else.
		want error
	}{
		{name: `a missing file`, path: filepath.Join(t.TempDir(), `nothing-here.pem`), want: os.ErrNotExist},
		{name: `an empty file`, data: []byte{}, want: identity.ErrNoKey},
		{name: `a file that is not PEM`, data: []byte("this is not a credential\n"), want: identity.ErrNoKey},
		// cut off partway through, the way an interrupted download is: inside the key,
		// which is the first and much the shortest block, and inside the certificate
		{name: `a file truncated inside the key`, data: good[:60], want: identity.ErrNoKey},
		{name: `a file truncated inside the certificate`, data: good[:len(good)/8], want: identity.ErrNoCertificate},
		{name: `a damaged key`, data: pemBlocks(badKey, certBlock(cred.Certificate), certBlock(cred.Roots[0]))},
		{name: `a damaged certificate`, data: pemBlocks(keyBlock(t, cred),
			&pem.Block{Type: `CERTIFICATE`, Bytes: cred.Certificate.Raw[:len(cred.Certificate.Raw)/2]},
			certBlock(cred.Roots[0]))},
		{name: `a key that does not belong to the certificate`,
			data: pemBlocks(keyBlock(t, other), certBlock(cred.Certificate), certBlock(cred.Roots[0])),
			want: identity.ErrWrongKey},
		{name: `no private key`,
			data: pemBlocks(certBlock(cred.Certificate), certBlock(cred.Roots[0])),
			want: identity.ErrNoKey},
		{name: `no certificate`, data: pemBlocks(keyBlock(t, cred)), want: identity.ErrNoCertificate},
		{name: `no authority certificate`,
			data: pemBlocks(keyBlock(t, cred), certBlock(cred.Certificate)),
			want: identity.ErrNoAuthority},
		// complete, well formed and issued by the right authority, for the wrong job
		{name: `a webserver certificate`, data: credentialPEM(t, srv), want: identity.ErrNotCredential},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pth := tc.path
			if pth == `` {
				pth = writeCredentialFile(t, tc.data)
			}
			c := Config{
				Webserver:       []string{`10.0.0.1:8080`},
				Credential_File: pth,
				Storage:         t.TempDir(),
			}
			err := c.Verify()
			if err == nil {
				t.Fatal("the file was accepted as a credential")
			}
			if !strings.Contains(err.Error(), `Credential-File`) {
				t.Errorf("the refusal does not name Credential-File: %v", err)
			}
			if !strings.Contains(err.Error(), pth) {
				t.Errorf("the refusal does not say which file: %v", err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("refused with %v, want %v", err, tc.want)
			}
			if c.Credential() != nil {
				t.Error("a refused file left a credential in the config, the manager would dial with it")
			}
			// and nothing can be built on top of it
			if m, merr := NewDynamicConfigManager(context.Background(), c, uuid.New(), nil); merr == nil {
				m.Close()
				t.Error("a manager was built on a credential file that does not verify")
			}
		})
	}
}

// TestCredentialFromEnvironment covers handing the credential over in the environment,
// which is for an ingester with nowhere to keep a file, and where it stands against the
// file.
func TestCredentialFromEnvironment(t *testing.T) {
	a := newAuthority(t)
	envCred, envPEM := issueCredential(t, a)
	fileCred, filePEM := issueCredential(t, a)
	if envCred.Fingerprint() == fileCred.Fingerprint() {
		t.Fatal("the two credentials are the same one, nothing below could tell them apart")
	}

	t.Run(`used when no file is named`, func(t *testing.T) {
		t.Setenv(envIngestControlCredential, string(envPEM))
		c := Config{Webserver: []string{`127.0.0.1:80`}, Storage: t.TempDir()}
		if err := c.Verify(); err != nil {
			t.Fatalf("a config whose credential comes from the environment was refused: %v", err)
		}
		if got := c.Credential(); got == nil {
			t.Fatal("the credential in the environment was not loaded")
		} else if got.Fingerprint() != envCred.Fingerprint() {
			t.Fatalf("loaded %s, the environment holds %s", got.Fingerprint(), envCred.Fingerprint())
		}
		if c.Credential_File != `` {
			t.Errorf("Credential_File became %q, the environment is not a file", c.Credential_File)
		}
	})

	t.Run(`the file wins`, func(t *testing.T) {
		// the same precedence as every other secret: the environment supplies what the
		// configuration left out, it does not override what an operator wrote down
		t.Setenv(envIngestControlCredential, string(envPEM))
		c := Config{
			Webserver:       []string{`127.0.0.1:80`},
			Credential_File: writeCredentialFile(t, filePEM),
			Storage:         t.TempDir(),
		}
		if err := c.Verify(); err != nil {
			t.Fatal(err)
		}
		if got := c.Credential(); got == nil {
			t.Fatal("no credential was loaded")
		} else if got.Fingerprint() != fileCred.Fingerprint() {
			t.Fatalf("loaded %s, the environment overrode the file's %s", got.Fingerprint(), fileCred.Fingerprint())
		}
	})

	t.Run(`a file that cannot be used is not replaced by the environment`, func(t *testing.T) {
		// winning means winning: an operator who named a file and got it wrong is told
		// so, rather than running on a different credential than the one they named
		t.Setenv(envIngestControlCredential, string(envPEM))
		c := Config{
			Webserver:       []string{`127.0.0.1:80`},
			Credential_File: filepath.Join(t.TempDir(), `nothing-here.pem`),
			Storage:         t.TempDir(),
		}
		if err := c.Verify(); err == nil {
			t.Fatal("a missing Credential-File was quietly replaced by the environment")
		} else if !strings.Contains(err.Error(), `Credential-File`) {
			t.Errorf("the refusal does not name Credential-File: %v", err)
		}
		if c.Credential() != nil {
			t.Error("the environment's credential was loaded in place of the file that was named")
		}
	})

	t.Run(`still required when neither supplies it`, func(t *testing.T) {
		for _, env := range []string{``, " \n\t"} {
			t.Setenv(envIngestControlCredential, env)
			c := Config{Webserver: []string{`127.0.0.1:80`}, Storage: t.TempDir()}
			err := c.Verify()
			if err == nil {
				t.Fatalf("a config with no credential from either source was accepted (environment %q)", env)
			}
			// it names both places a credential can come from
			for _, want := range []string{`Credential-File`, envIngestControlCredential} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not name %s: %v", want, err)
				}
			}
			if c.Credential() != nil {
				t.Error("a credential was loaded from nowhere")
			}
		}
	})

	t.Run(`an unusable value is refused and named`, func(t *testing.T) {
		t.Setenv(envIngestControlCredential, `not a credential`)
		c := Config{Webserver: []string{`127.0.0.1:80`}, Storage: t.TempDir()}
		err := c.Verify()
		if err == nil {
			t.Fatal("text that is not a credential was accepted from the environment")
		}
		if !strings.Contains(err.Error(), envIngestControlCredential) {
			t.Errorf("the refusal does not name the variable: %v", err)
		}
		if c.Credential() != nil {
			t.Error("a refused value left a credential in the config")
		}
	})

	t.Run(`a webserver certificate is refused from the environment too`, func(t *testing.T) {
		srv, err := a.IssueServer(uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(envIngestControlCredential, string(credentialPEM(t, srv)))
		c := Config{Webserver: []string{`127.0.0.1:80`}, Storage: t.TempDir()}
		if err = c.Verify(); !errors.Is(err, identity.ErrNotCredential) {
			t.Fatalf("a webserver certificate in the environment: got %v, want %v", err, identity.ErrNotCredential)
		}
		if c.Credential() != nil {
			t.Error("a webserver certificate was left in the config as a credential")
		}
	})

	t.Run(`the environment alone does not enable dynamic config`, func(t *testing.T) {
		// an ingester whose configuration never asked for dynamic config must not be
		// switched into it by an environment variable that happens to be set
		t.Setenv(envIngestControlCredential, string(envPEM))
		var c Config
		if c.Enabled() {
			t.Fatal("an empty config reports itself enabled")
		}
		if err := c.Verify(); err != nil {
			t.Fatalf("verifying a disabled config failed: %v", err)
		}
		if c.Enabled() {
			t.Fatal("verifying an empty config with the variable set enabled it")
		}
		if c.Credential() != nil {
			t.Fatal("a disabled config picked up a credential from the environment")
		}
		if c.Credential_File != `` || len(c.Webserver) != 0 || c.Storage != `` {
			t.Fatalf("verifying a disabled config filled it in: %+v", c)
		}
		// and a manager cannot be conjured out of it either
		if m, err := NewDynamicConfigManager(context.Background(), c, uuid.New(), nil); err == nil {
			m.Close()
			t.Fatal("the environment variable alone produced a running manager")
		}
	})
}

// TestCredentialFileAloneIsNotIgnored follows the rule on Enabled: a block holding only
// the credential is half filled in, and has to be reported rather than read as off.
func TestCredentialFileAloneIsNotIgnored(t *testing.T) {
	t.Setenv(envIngestControlCredential, ``)
	c := Config{Credential_File: testCredentialFile(t)}
	if !c.Enabled() {
		t.Fatal("a block with only Credential-File reads as disabled, Verify would never look at it")
	}
	err := c.Verify()
	if err == nil {
		t.Fatal("a block with only Credential-File validated")
	}
	if !strings.Contains(strings.ToLower(err.Error()), `webserver`) {
		t.Errorf("the refusal does not say the webserver is missing: %v", err)
	}
	// a path that names nothing counts just the same, Enabled does not read the file
	if !(Config{Credential_File: `/nonexistent/credential.pem`}).Enabled() {
		t.Error("a block naming a credential file that is not there reads as disabled")
	}
}

// credentialProbes is every form the private half of a credential, or the file it came
// in, could take in something that was marshalled or logged.  The names are what a
// failure reports, the values are never printed.
//
// The key is searched for as its seed, which is all an ML-DSA private key is, in the
// encodings a marshaller reaches for: hex, and the base64 a []byte becomes in JSON.  The
// file is searched for by its label and line by line.  A PEM body is one long base64
// string wrapped at 64 columns, so a line of it is also a run of the unwrapped base64 of
// the block: finding a line finds the key or a certificate however it was wrapped.
func credentialProbes(t testing.TB, cred *identity.Credential, pemText []byte) map[string]string {
	t.Helper()
	seed := cred.Key.Bytes()
	if len(seed) == 0 {
		t.Fatal("the credential's key has no seed to look for")
	}
	probes := map[string]string{
		`the PEM label of a private key`:        `PRIVATE KEY`,
		`the key seed in hex`:                   hex.EncodeToString(seed),
		`the key seed in upper case hex`:        strings.ToUpper(hex.EncodeToString(seed)),
		`the key seed in base64`:                base64.StdEncoding.EncodeToString(seed),
		`the key seed in unpadded base64`:       base64.RawStdEncoding.EncodeToString(seed),
		`the key seed in URL base64`:            base64.URLEncoding.EncodeToString(seed),
		`the key seed in unpadded URL base64`:   base64.RawURLEncoding.EncodeToString(seed),
		`the certificate in base64`:             base64.StdEncoding.EncodeToString(cred.Certificate.Raw),
		`the authority certificate in base64`:   base64.StdEncoding.EncodeToString(cred.Roots[0].Raw),
		`the PEM armour of the credential file`: `-----BEGIN`,
	}
	var lines int
	for i, line := range strings.Split(string(pemText), "\n") {
		line = strings.TrimSpace(line)
		// the last line of a block can be a few characters long, short enough to turn
		// up in a path by accident.  The lines before it are not.
		if len(line) < 32 || strings.HasPrefix(line, `-----`) {
			continue
		}
		probes[fmt.Sprintf("line %d of the credential file", i+1)] = line
		lines++
	}
	if lines < 3 {
		t.Fatalf("only %d lines of the credential file are long enough to search for", lines)
	}
	return probes
}

// leakedIn names the probes that can be read in blob.
func leakedIn(blob []byte, probes map[string]string) (found []string) {
	for name, probe := range probes {
		if bytes.Contains(blob, []byte(probe)) {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	return
}

// TestCredentialProbesFindALeak guards the guard.  The tests that say a credential never
// leaves through marshalling or a log line are only as good as the search, so this hands
// the search the mistakes it exists to catch and requires it to find each one.
func TestCredentialProbesFindALeak(t *testing.T) {
	cred, data := issueCredential(t, newAuthority(t))
	probes := credentialProbes(t, cred, data)
	seed := cred.Key.Bytes()

	for _, tc := range []struct {
		name string
		v    any
		want string // a probe that has to be among those found
	}{
		// the member Verify fills, had it been exported
		{`the loaded credential as an exported member`, struct {
			Config
			Cred *identity.Credential
		}{Cred: cred}, `the certificate in base64`},
		// the text of the file kept in the config
		{`the PEM text kept in a string`, struct{ Credential string }{string(data)}, `the PEM label of a private key`},
		{`the PEM text kept in a string, by its body`, struct{ Credential string }{string(data)}, `line 2 of the credential file`},
		{`the PEM text kept in bytes`, struct{ Credential []byte }{data}, `the PEM armour of the credential file`},
		{`the key seed as bytes`, struct{ Key []byte }{seed}, `the key seed in base64`},
		{`the key seed as hex`, struct{ Key string }{hex.EncodeToString(seed)}, `the key seed in hex`},
		{`the encoded key as bytes`, struct{ Key []byte }{keyBlock(t, cred).Bytes}, `line 2 of the credential file`},
	} {
		blob, err := json.Marshal(tc.v)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		// a []byte holding PEM is base64 of text, which no probe matches as it stands:
		// what would be read back out of it is what has to be searched
		blob = append(blob, decodedStrings(blob)...)
		found := leakedIn(blob, probes)
		if len(found) == 0 {
			t.Errorf("%s: nothing was found, the marshalling tests cannot see it either", tc.name)
			continue
		}
		var hit bool
		for _, f := range found {
			hit = hit || f == tc.want
		}
		if !hit {
			t.Errorf("%s: found %v, which does not include %s", tc.name, found, tc.want)
		}
	}
	if found := leakedIn([]byte(`{"Webserver":["http://10.0.0.1:8080"],"Credential_File":"/opt/gravwell/etc/credential.pem"}`), probes); len(found) != 0 {
		t.Errorf("found %v in a report that holds none of it", found)
	}
}

// decodedStrings is what every base64 string in a JSON document decodes to, joined, so a
// search sees through one layer of the encoding a []byte member is given.
func decodedStrings(blob []byte) (out []byte) {
	var v any
	if json.Unmarshal(blob, &v) != nil {
		return
	}
	var walk func(any)
	walk = func(v any) {
		switch tv := v.(type) {
		case map[string]any:
			for _, e := range tv {
				walk(e)
			}
		case []any:
			for _, e := range tv {
				walk(e)
			}
		case string:
			if dec, err := base64.StdEncoding.DecodeString(tv); err == nil {
				out = append(append(out, '\n'), dec...)
			}
		}
	}
	walk(v)
	return
}

// TestCredentialIsNeverMarshalled covers the report.  An ingester's configuration is
// marshalled and sent to the indexers, see IngestMuxer.SetRawConfiguration, and shown to
// users from there, so whatever Verify loaded must not be in it.  Where the credential
// was read from is fine to report and is what an operator wants to see; what was read is
// good for connecting as any ingester that shares it.
func TestCredentialIsNeverMarshalled(t *testing.T) {
	a := newAuthority(t)
	check := func(t *testing.T, c *Config, cred *identity.Credential, data []byte) []byte {
		t.Helper()
		if err := c.Verify(); err != nil {
			t.Fatal(err)
		}
		// the premise: it is loaded, so there is something that could leak
		if got := c.Credential(); got == nil || got.Fingerprint() != cred.Fingerprint() {
			t.Fatal("the credential was not loaded, marshalling the config proves nothing")
		}
		probes := credentialProbes(t, cred, data)
		// by pointer and by value: the manager and the hosted runner both hold a copy
		for name, v := range map[string]any{`pointer`: c, `value`: *c, `embedded`: struct{ Dynamic Config }{*c}} {
			blob, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			blob = append(blob, decodedStrings(blob)...)
			if found := leakedIn(blob, probes); len(found) != 0 {
				t.Errorf("marshalling the config (%s) gives away %v", name, found)
			}
		}
		blob, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		// the rest of the block is still reported
		if !strings.Contains(string(blob), `http://10.0.0.1:8080`) {
			t.Errorf("the webserver is missing from the report: %s", blob)
		}
		return blob
	}

	t.Run(`loaded from a file`, func(t *testing.T) {
		t.Setenv(envIngestControlCredential, ``)
		cred, data := issueCredential(t, a)
		pth := writeCredentialFile(t, data)
		c := &Config{Webserver: []string{`10.0.0.1:8080`}, Credential_File: pth, Storage: t.TempDir()}
		blob := check(t, c, cred, data)
		// the path is reported, it is how an operator knows which file is in use
		want, err := json.Marshal(pth)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(blob, want) {
			t.Errorf("the path of the credential file is missing from the report: %s", blob)
		}
	})

	t.Run(`loaded from the environment`, func(t *testing.T) {
		cred, data := issueCredential(t, a)
		t.Setenv(envIngestControlCredential, string(data))
		c := &Config{Webserver: []string{`10.0.0.1:8080`}, Storage: t.TempDir()}
		check(t, c, cred, data)
	})
}

// logBuffer lets a buffer stand in for a log file.
type logBuffer struct {
	mtx sync.Mutex
	buf bytes.Buffer
}

func (lb *logBuffer) Write(b []byte) (int, error) {
	lb.mtx.Lock()
	defer lb.mtx.Unlock()
	return lb.buf.Write(b)
}

func (lb *logBuffer) Close() error { return nil }

func (lb *logBuffer) String() string {
	lb.mtx.Lock()
	defer lb.mtx.Unlock()
	return lb.buf.String()
}

// TestManagerLogsWhichCredentialItHolds covers the line an operator reads to know which
// file an ingester is really running with: it carries the credential's ID and the
// fingerprint the webserver shows for it, and nothing of the key.
func TestManagerLogsWhichCredentialItHolds(t *testing.T) {
	t.Setenv(envIngestControlCredential, ``)
	cred, data := issueCredential(t, newAuthority(t))
	var lb logBuffer
	lgr := log.New(&lb)
	if err := lgr.SetLevel(log.INFO); err != nil {
		t.Fatal(err)
	}
	m, err := NewDynamicConfigManager(t.Context(), Config{
		Webserver:       []string{`10.0.0.1:8080`},
		Credential_File: writeCredentialFile(t, data),
		Storage:         t.TempDir(),
	}, uuid.New(), lgr)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	out := lb.String()
	if !strings.Contains(out, cred.Fingerprint()) {
		t.Errorf("the fingerprint is not in the startup log, an operator cannot tell which credential this is:\n%s", out)
	}
	if !strings.Contains(out, credentialIDOf(t, cred).String()) {
		t.Errorf("the credential ID is not in the startup log:\n%s", out)
	}
	// the fingerprint is public and wanted here, the key and the file are not
	if found := leakedIn([]byte(out), credentialProbes(t, cred, data)); len(found) != 0 {
		t.Errorf("the startup log gives away %v", found)
	}
}

// TestRunnerQueryMatchesCredential covers the rule that comes before every other one: a
// runner exists only for ingesters that connected with the credential it is bound to.
//
// The UUID, class and pools are what an ingester says they are, so every case that must
// not match is built to pass all of them.  A match there would mean something an ingester
// merely stated got it a configuration its credential does not entitle it to.
func TestRunnerQueryMatchesCredential(t *testing.T) {
	mine, other := uuid.New(), uuid.New()
	credA, credB := uuid.New(), uuid.New()
	var none uuid.UUID

	query := func(cred uuid.UUID) RunnerQuery {
		return RunnerQuery{ID: mine, Class: `edge`, Kinds: []string{`okta`}, Pools: []string{`eu`}, CredentialID: cred}
	}
	// pinned to this ingester by UUID, class and pool at once: everything it states agrees
	pinned := &Assignment{UUIDs: []uuid.UUID{mine}, Classes: []string{`edge`}, Pool: `eu`}
	runner := func(cred uuid.UUID, a *Assignment) RunnerDefinition {
		return RunnerDefinition{Kind: `okta`, Name: `n`, UUID: uuid.New(), Assigned: a, CredentialID: cred}
	}
	single := func(cred uuid.UUID, a *Assignment) RunnerDefinition {
		rd := runner(cred, a)
		rd.Singleton = true
		return rd
	}

	for _, tc := range []struct {
		name string
		q    RunnerQuery
		rd   RunnerDefinition
		want bool
	}{
		// a runner bound to no credential is handed to nobody
		{`runner bound to nothing, unassigned`, query(credA), runner(none, nil), false},
		{`runner bound to nothing, pinned to us every way`, query(credA), runner(none, pinned), false},
		{`runner bound to nothing, singleton pinned to us`, query(credA), single(none, pinned), false},
		// a query that carries no credential is handed nothing
		{`query with no credential, unassigned runner`, query(none), runner(credA, nil), false},
		{`query with no credential, pinned to us every way`, query(none), runner(credA, pinned), false},
		// and two nothings do not make a match
		{`neither carries a credential, unassigned`, query(none), runner(none, nil), false},
		{`neither carries a credential, pinned to us every way`, query(none), runner(none, pinned), false},
		// a different credential, whatever else agrees
		{`another credential, unassigned`, query(credA), runner(credB, nil), false},
		{`another credential, pinned to us every way`, query(credA), runner(credB, pinned), false},
		{`another credential, singleton pinned to us`, query(credA), single(credB, &Assignment{UUIDs: []uuid.UUID{mine}}), false},
		{`another credential, the other way round`, query(credB), runner(credA, pinned), false},

		// the same credential, and now the rest of the rules decide
		{`same credential, unassigned`, query(credA), runner(credA, nil), true},
		{`same credential, pinned to us every way`, query(credA), runner(credA, pinned), true},
		{`same credential, singleton pinned to us`, query(credA), single(credA, &Assignment{UUIDs: []uuid.UUID{mine}}), true},
		// each of them can still say no
		{`same credential, a kind we cannot run`, query(credA),
			RunnerDefinition{Kind: `wiz`, Name: `n`, CredentialID: credA}, false},
		{`same credential, pinned to another UUID`, query(credA),
			runner(credA, &Assignment{UUIDs: []uuid.UUID{other}}), false},
		{`same credential, another class`, query(credA),
			runner(credA, &Assignment{Classes: []string{`core`}}), false},
		{`same credential, a pool we are not in`, query(credA),
			runner(credA, &Assignment{Pool: `us`}), false},
		{`same credential, an unpinned singleton`, query(credA), single(credA, nil), false},
		{`same credential, a singleton pinned to two`, query(credA),
			single(credA, &Assignment{UUIDs: []uuid.UUID{mine, other}}), false},
	} {
		if got := tc.q.Matches(tc.rd); got != tc.want {
			t.Errorf("%s: Matches = %v, want %v", tc.name, got, tc.want)
		}
	}

	// a singleton kind named by the query is held to the credential like any other
	q := query(credA)
	q.SingletonKinds = []string{`okta`}
	if q.Matches(runner(credB, &Assignment{UUIDs: []uuid.UUID{mine}})) {
		t.Error("a runner of a singleton kind bound to another credential matched because it was pinned to our UUID")
	}
	if !q.Matches(runner(credA, &Assignment{UUIDs: []uuid.UUID{mine}})) {
		t.Error("a runner of a singleton kind bound to our credential and pinned to us did not match")
	}
}

// TestRunnerDefinitionCredentialID covers where the binding travels and where it does
// not.  It is the webserver's record of who may have a configuration, so it survives
// JSON, which is how a store keeps a runner and how one is listed.  It is no part of the
// configuration itself, so it is never written to a config file.
func TestRunnerDefinitionCredentialID(t *testing.T) {
	cred := uuid.New()
	rd, err := MapRunnerDefinition(`mock`, `prod`, mockRunner{Tag_Name: `tag`, Count: 3, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rd.UUID = uuid.New()
	rd.CredentialID = cred
	rd.Assigned = &Assignment{UUIDs: []uuid.UUID{uuid.New()}}

	t.Run(`survives JSON`, func(t *testing.T) {
		b, err := json.Marshal(rd)
		if err != nil {
			t.Fatal(err)
		}
		// the name is part of the wire format and of every stored runner
		if !strings.Contains(string(b), `"CredentialID":"`+cred.String()+`"`) {
			t.Fatalf("the credential is not encoded as CredentialID: %s", b)
		}
		var got RunnerDefinition
		if err = json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if got.CredentialID != cred {
			t.Fatalf("the credential came back %v, want %v", got.CredentialID, cred)
		}
		if got.UUID != rd.UUID {
			t.Fatalf("the runner's own UUID came back %v, want %v", got.UUID, rd.UUID)
		}
		// a definition bound to nothing says nothing, rather than naming the nil UUID
		unbound := rd
		unbound.CredentialID = uuid.Nil()
		if b, err = json.Marshal(unbound); err != nil {
			t.Fatal(err)
		} else if strings.Contains(string(b), `CredentialID`) {
			t.Errorf("a runner bound to no credential still encodes one: %s", b)
		}
		got = RunnerDefinition{}
		if err = json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		} else if got.CredentialID != uuid.Nil() {
			t.Errorf("a runner bound to no credential decoded as bound to %v", got.CredentialID)
		}
	})

	t.Run(`is never written to a config`, func(t *testing.T) {
		ini, err := rd.INI()
		if err != nil {
			t.Fatal(err)
		}
		// the premise: the runner's own UUID is written, so the search below can see a
		// UUID in this output when one is there
		if !strings.Contains(ini, rd.UUID.String()) {
			t.Fatalf("the runner's own UUID is not in its config, the check below proves nothing:\n%s", ini)
		}
		if strings.Contains(ini, cred.String()) {
			t.Errorf("the credential ID was written to the config:\n%s", ini)
		}
		if strings.Contains(strings.ToLower(ini), `credential`) {
			t.Errorf("the config mentions a credential:\n%s", ini)
		}
		// binding a runner must not change what lands on disk at all, or every ingester
		// would rewrite its files and restart its runners when a runner is rebound
		unbound := rd
		unbound.CredentialID = uuid.Nil()
		if plain, err := unbound.INI(); err != nil {
			t.Fatal(err)
		} else if plain != ini {
			t.Errorf("the credential changed the config:\n%s\nwithout it:\n%s", ini, plain)
		}
	})

	t.Run(`is never written by a sync`, func(t *testing.T) {
		dir := t.TempDir()
		dcm := newLoadManager(t, dir)
		if err := dcm.RegisterKind(`mock`, false, mockRunner{}); err != nil {
			t.Fatal(err)
		}
		def := syncDef(t, `prod`, uuid.New(), `tag`)
		def.CredentialID = cred
		if err := dcm.Sync([]RunnerDefinition{def}); err != nil {
			t.Fatal(err)
		}
		names := confNames(t, dir)
		if len(names) != 1 {
			t.Fatalf("the sync wrote %v, want one config", names)
		}
		body, err := os.ReadFile(filepath.Join(dir, names[0]))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(names[0], cred.String()) || bytes.Contains(body, []byte(cred.String())) {
			t.Errorf("the credential ID reached the storage directory: %s\n%s", names[0], body)
		}
	})
}

// controlServer is a webserver's control route, served in process by the real rpc server
// with an identity from an authority of its own.  It records every call that got through
// authentication and who made it.
type controlServer struct {
	authority *identity.Authority
	srv       *rpc.Server

	mtx      sync.Mutex
	calls    []controlCall
	verified []uuid.UUID // the credential of every peer VerifyPeer was asked about
}

type controlCall struct {
	method     string
	ingester   uuid.UUID
	credential uuid.UUID
}

func newControlServer(t *testing.T) *controlServer {
	t.Helper()
	cs := &controlServer{authority: newAuthority(t)}
	ident, err := cs.authority.IssueServer(uuid.New())
	if err != nil {
		t.Fatal(err)
	}
	record := func(method string, result any) rpc.Handler {
		return func(ctx context.Context, _ json.RawMessage) (any, error) {
			s, ok := rpc.SessionFrom(ctx)
			if !ok {
				return nil, errors.New("no session")
			}
			cs.mtx.Lock()
			cs.calls = append(cs.calls, controlCall{method: method, ingester: s.ID(), credential: s.Credential()})
			cs.mtx.Unlock()
			return result, nil
		}
	}
	mux := rpc.NewMux()
	for method, result := range map[string]any{
		MethodRegisterKinds: map[string]any{`ok`: true},
		MethodListRunners:   RunnerSet{},
		MethodReportStatus:  map[string]any{`ok`: true},
	} {
		if err = mux.Register(method, record(method, result)); err != nil {
			t.Fatal(err)
		}
	}
	if cs.srv, err = rpc.NewServer(rpc.ServerConfig{
		Identity: ident,
		Handlers: mux,
		VerifyPeer: func(p rpc.Peer) error {
			cs.mtx.Lock()
			cs.verified = append(cs.verified, p.Credential)
			cs.mtx.Unlock()
			return nil
		},
		// every client here comes from the loopback address, and the throttle would
		// hold all but the first of them off for a second
		AuthRateWindow: -1,
	}); err != nil {
		t.Fatal(err)
	}
	return cs
}

// front puts the control route behind a listener of its own, so that what one manager did
// can be told from what another did before either has authenticated.  finished counts the
// connections the server is completely done with.
func (cs *controlServer) front(t *testing.T) (endpoint string, finished *atomic.Int32) {
	t.Helper()
	finished = new(atomic.Int32)
	hm := http.NewServeMux()
	hm.HandleFunc(client.INGESTERS_CONTROL_URL, func(w http.ResponseWriter, r *http.Request) {
		cs.srv.ServeHTTP(w, r) // holds for the life of the connection
		finished.Add(1)
	})
	ts := httptest.NewServer(hm)
	t.Cleanup(ts.Close)
	return ts.URL, finished
}

// callsBy is every call that got through from one ingester.
func (cs *controlServer) callsBy(id uuid.UUID) (r []controlCall) {
	cs.mtx.Lock()
	defer cs.mtx.Unlock()
	for _, c := range cs.calls {
		if c.ingester == id {
			r = append(r, c)
		}
	}
	return
}

func (cs *controlServer) registered(id uuid.UUID) bool {
	for _, c := range cs.callsBy(id) {
		if c.method == MethodRegisterKinds {
			return true
		}
	}
	return false
}

func (cs *controlServer) wasVerified(cred uuid.UUID) bool {
	cs.mtx.Lock()
	defer cs.mtx.Unlock()
	for _, id := range cs.verified {
		if id == cred {
			return true
		}
	}
	return false
}

// startManager runs a manager against one endpoint with the credential in data.
func startManager(t *testing.T, endpoint string, data []byte) *DynamicConfigManager {
	t.Helper()
	m, err := NewDynamicConfigManager(t.Context(), Config{
		Webserver:       []string{endpoint},
		Credential_File: writeCredentialFile(t, data),
		Storage:         t.TempDir(),
	}, uuid.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if err = m.Start(); err != nil {
		t.Fatal(err)
	}
	return m.(*DynamicConfigManager)
}

// TestManagerConnectsWithItsCredential runs the manager's own client loop against a real
// control route.  A manager holding a credential from the webserver's authority gets in
// and registers.  One that does not never makes a call, whichever end has to be the one
// that says no.
func TestManagerConnectsWithItsCredential(t *testing.T) {
	t.Setenv(envIngestControlCredential, ``)
	cs := newControlServer(t)

	// the ingester an operator set up: a credential the webserver's authority issued
	goodCred, goodPEM := issueCredential(t, cs.authority)
	goodURL, _ := cs.front(t)

	// somebody else's deployment, complete and correctly signed.  Its file trusts its
	// own authority, so it is the manager that refuses the webserver.
	strangerCred, strangerPEM := issueCredential(t, newAuthority(t))
	strangerURL, strangerDone := cs.front(t)

	// the same foreign credential with the webserver's authority certificate, which is
	// public, swapped in as the one it trusts.  The manager now accepts the webserver,
	// so it is the webserver that has to refuse a certificate its authority never signed.
	forged := &identity.Credential{
		Key:         strangerCred.Key,
		Certificate: strangerCred.Certificate,
		Roots:       []*x509.Certificate{cs.authority.Certificate()},
	}
	forgedURL, forgedDone := cs.front(t)

	good := startManager(t, goodURL, goodPEM)
	stranger := startManager(t, strangerURL, strangerPEM)
	forger := startManager(t, forgedURL, credentialPEM(t, forged))

	// the good one first, so that what follows is not passing because nothing has
	// happened yet
	waitFor(t, `the manager holding the webserver's credential to register its kinds`, func() bool {
		return cs.registered(good.guid)
	})
	for _, c := range cs.callsBy(good.guid) {
		if c.credential != credentialIDOf(t, goodCred) {
			t.Errorf("the session is filed under credential %v, the manager holds %v", c.credential, credentialIDOf(t, goodCred))
		}
	}
	if !cs.wasVerified(credentialIDOf(t, goodCred)) {
		t.Error("the webserver was never asked whether the good credential is current")
	}

	// then each of the others has been all the way through an attempt: the server is
	// done with at least one connection from it, so a call it was going to be allowed
	// to make on that connection has been made
	waitFor(t, `the stranger's first connection to be over`, func() bool { return strangerDone.Load() >= 1 })
	waitFor(t, `the forger's first connection to be over`, func() bool { return forgedDone.Load() >= 1 })

	for name, m := range map[string]*DynamicConfigManager{`a credential from another authority`: stranger, `a forged credential file`: forger} {
		if calls := cs.callsBy(m.guid); len(calls) != 0 {
			t.Errorf("%s got %d calls through: %+v", name, len(calls), calls)
		}
		// and it is not only the loop that is kept out: the dial itself fails, which is
		// what leaves the loop with nothing to make a call on
		u := map[*DynamicConfigManager]string{stranger: strangerURL, forger: forgedURL}[m]
		s, err := m.dial(u)
		if s != nil {
			s.Close()
		}
		if err == nil {
			t.Errorf("%s dialed the webserver", name)
		} else if !errors.Is(err, rpc.ErrAuthFailed) {
			t.Errorf("%s was turned away with %v, want %v", name, err, rpc.ErrAuthFailed)
		}
	}
	// the foreign credential never got as far as being asked about: its certificate does
	// not chain to the webserver's authority, which is decided before the records are
	if cs.wasVerified(credentialIDOf(t, strangerCred)) {
		t.Error("a certificate the webserver's authority never signed was accepted as genuine")
	}
	// nobody but the good manager has made a call of any kind
	cs.mtx.Lock()
	defer cs.mtx.Unlock()
	for _, c := range cs.calls {
		if c.ingester != good.guid || c.credential != credentialIDOf(t, goodCred) {
			t.Errorf("a call got through from %v on credential %v: %s", c.ingester, c.credential, c.method)
		}
	}
}
