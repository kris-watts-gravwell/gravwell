/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
)

func gwjs(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return out.String(), err
}

func mustGwjs(t *testing.T, args ...string) string {
	t.Helper()
	out, err := gwjs(t, args...)
	if err != nil {
		t.Fatalf("gwjs %s: %v", strings.Join(args, ` `), err)
	}
	return out
}

// TestKeygenSignPackVerify is an author's whole path: a key, a signed plugin, one archive,
// and the check an ingester will make on it.
func TestKeygenSignPackVerify(t *testing.T) {
	dir := writePlugin(t)
	mustGwjs(t, `pin`, dir)
	work := t.TempDir()
	key := filepath.Join(work, `release`)

	out := mustGwjs(t, `keygen`, `-out`, key)
	pubText, err := os.ReadFile(key + pubExt)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := bundle.ParsePublicKey(string(pubText))
	if err != nil {
		t.Fatalf("the public key file does not hold a public key: %v", err)
	}
	for _, want := range []string{pub.ID(), `Remote-Plugins=true`, `Plugin-Signing-Key=` + pub.String()} {
		if !strings.Contains(out, want) {
			t.Errorf("keygen did not print %q:\n%s", want, out)
		}
	}
	if fi, err := os.Stat(key + keyExt); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("the private key is mode %o, anybody but its owner can read it", fi.Mode().Perm())
	}
	// a key is never written over
	before, _ := os.ReadFile(key + keyExt)
	if _, err = gwjs(t, `keygen`, `-out`, key); err == nil || !strings.Contains(err.Error(), `already exists`) {
		t.Errorf("keygen over an existing key: %v", err)
	}
	if after, _ := os.ReadFile(key + keyExt); !bytes.Equal(before, after) {
		t.Fatal("a refused keygen replaced the key")
	}

	// unsigned: it packs, and says so
	plain := filepath.Join(work, `plain.gwplugin`)
	if out = mustGwjs(t, `pack`, dir, `-o`, plain); !strings.Contains(out, `not signed`) || !strings.Contains(out, `CliTest 0.1.0`) {
		t.Errorf("packing an unsigned plugin printed:\n%s", out)
	}
	if out = mustGwjs(t, `verify`, plain); !strings.Contains(out, `not signed`) || !strings.Contains(out, `no key was given`) {
		t.Errorf("verifying an unsigned archive with no key printed:\n%s", out)
	}
	if _, err = gwjs(t, `verify`, plain, `-key`, key+pubExt); err == nil || !strings.Contains(err.Error(), `not signed`) {
		t.Errorf("an unsigned archive verified against a key: %v", err)
	}

	// signed
	if out = mustGwjs(t, `sign`, dir, `-key`, key+keyExt); !strings.Contains(out, pub.ID()) {
		t.Errorf("sign did not say which key it used:\n%s", out)
	}
	signedPath := filepath.Join(work, `signed.gwplugin`)
	if out = mustGwjs(t, `pack`, dir, `-o`, signedPath); !strings.Contains(out, `signed by key `+pub.ID()) {
		t.Errorf("packing a signed plugin printed:\n%s", out)
	}
	archive, err := os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	pkg, m, err := bundle.Open(archive)
	if err != nil {
		t.Fatalf("the packed archive is not one an ingester would read: %v", err)
	}
	if m.Kind != `CliTest` || pkg.Signature == nil {
		t.Errorf("the archive holds %s, signature present %v", m.Kind, pkg.Signature != nil)
	}
	if v, err := (bundle.Trust{Keys: []bundle.PublicKey{pub}}).Verify(pkg); err != nil || !v.Trusted {
		t.Errorf("the signature in the archive does not verify: %v", err)
	}
	// both forms of -key: the file, and the key itself
	for _, k := range []string{key + pubExt, pub.String()} {
		if out = mustGwjs(t, `verify`, signedPath, `-key`, k); !strings.Contains(out, `signature good, key `+pub.ID()) {
			t.Errorf("verify -key %s printed:\n%s", k, out)
		}
	}
	// another key does not vouch for it
	other := filepath.Join(work, `other`)
	mustGwjs(t, `keygen`, `-out`, other)
	if _, err = gwjs(t, `verify`, signedPath, `-key`, other+pubExt); err == nil || !strings.Contains(err.Error(), `not trusted`) {
		t.Errorf("an archive verified against a key that did not sign it: %v", err)
	}
	// with no -o the archive is named for the plugin
	t.Chdir(work)
	if out = mustGwjs(t, `pack`, dir); !strings.Contains(out, `CliTest-0.1.0.gwplugin`) {
		t.Errorf("pack with no -o printed:\n%s", out)
	}
	if _, err = os.Stat(filepath.Join(work, `CliTest-0.1.0.gwplugin`)); err != nil {
		t.Errorf("pack with no -o did not write the archive: %v", err)
	}

	// the source changes after signing: the plugin no longer loads, so it is not packed,
	// and once it is pinned again the old signature is for another manifest
	if err = os.WriteFile(filepath.Join(dir, sourceFile), []byte(testSource+"// changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = gwjs(t, `pack`, dir, `-o`, filepath.Join(work, `stale.gwplugin`)); err == nil {
		t.Error("a plugin whose source no longer matches its manifest was packed")
	}
	mustGwjs(t, `pin`, dir)
	stale := filepath.Join(work, `stale.gwplugin`)
	mustGwjs(t, `pack`, dir, `-o`, stale)
	if _, err = gwjs(t, `verify`, stale, `-key`, key+pubExt); err == nil || !strings.Contains(err.Error(), `does not match`) {
		t.Errorf("a signature made before the plugin changed still verified: %v", err)
	}
}

// TestPackTakesPlainFilesOnly covers what pack will read.  A plugin is a few plain files
// in its own directory, and a name that is a link or a directory is refused rather than
// followed: an archive never ends up holding something from somewhere else.
func TestPackTakesPlainFilesOnly(t *testing.T) {
	work := t.TempDir()
	out := filepath.Join(work, `out.gwplugin`)

	linked := writePlugin(t)
	mustGwjs(t, `pin`, linked)
	secret := filepath.Join(work, `secret.js`)
	if err := os.WriteFile(secret, []byte(testSource), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(linked, sourceFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(linked, sourceFile)); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if _, err := gwjs(t, `pack`, linked, `-o`, out); err == nil || !strings.Contains(err.Error(), `not a plain file`) {
		t.Errorf("a source that is a link was packed: %v", err)
	}

	nested := writePlugin(t)
	mustGwjs(t, `pin`, nested)
	if err := os.Mkdir(filepath.Join(nested, signatureFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := gwjs(t, `pack`, nested, `-o`, out); err == nil || !strings.Contains(err.Error(), `not a plain file`) {
		t.Errorf("a signature that is a directory was packed: %v", err)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused pack wrote an archive")
	}

	// other files in the directory are not the plugin and do not go in
	extra := writePlugin(t)
	mustGwjs(t, `pin`, extra)
	if err := os.WriteFile(filepath.Join(extra, `notes.txt`), []byte(`not part of it`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(extra, `lib`), 0o755); err != nil {
		t.Fatal(err)
	}
	mustGwjs(t, `pack`, extra, `-o`, out)
	archive, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = bundle.Open(archive); err != nil {
		t.Errorf("the archive is not one an ingester would read: %v", err)
	}
	if bytes.Contains(archive, []byte(`not part of it`)) {
		t.Error("a file that is not part of the plugin was packed")
	}
}

// TestLicenseAndIconAreRequired covers an author who left one out, or whose icon is more
// than a drawing.  Every command that would make something of the plugin says so.
func TestLicenseAndIconAreRequired(t *testing.T) {
	work := t.TempDir()
	key := filepath.Join(work, `k`)
	mustGwjs(t, `keygen`, `-out`, key)
	refused := func(dir, want string) {
		t.Helper()
		for _, args := range [][]string{{`pin`, dir}, {`check`, dir}, {`sign`, dir, `-key`, key + keyExt}, {`pack`, dir, `-o`, filepath.Join(work, `x`)}} {
			if _, err := gwjs(t, args...); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("gwjs %s: %v, want %q", args[0], err, want)
			}
		}
	}
	for _, name := range []string{licenseFile, iconFile} {
		dir := writePlugin(t)
		mustGwjs(t, `pin`, dir)
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		refused(dir, name)
	}
	dir := writePlugin(t)
	mustGwjs(t, `pin`, dir)
	if err := os.WriteFile(filepath.Join(dir, iconFile), []byte(strings.Replace(testIcon, `<circle`, `<circle onclick="x()"`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	refused(dir, `onclick`)

	// an edit to either has to be pinned, like one to the source
	dir = writePlugin(t)
	mustGwjs(t, `pin`, dir)
	if err := os.WriteFile(filepath.Join(dir, licenseFile), []byte(`Another License`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gwjs(t, `check`, dir); err == nil || !strings.Contains(err.Error(), `LICENSE is `) {
		t.Errorf("an edited license that was not pinned: %v", err)
	}
	mustGwjs(t, `pin`, dir)
	if out := mustGwjs(t, `check`, dir); !strings.Contains(out, `"Another License"`) {
		t.Errorf("check does not say what the license is:\n%s", out)
	}
}

// TestPackageCommandUsage covers the commands refusing what they cannot act on.
func TestPackageCommandUsage(t *testing.T) {
	dir := writePlugin(t)
	mustGwjs(t, `pin`, dir)
	notKey := filepath.Join(t.TempDir(), `notakey`)
	if err := os.WriteFile(notKey, []byte(`hello`), 0o600); err != nil {
		t.Fatal(err)
	}
	notArchive := filepath.Join(t.TempDir(), `x.gwplugin`)
	if err := os.WriteFile(notArchive, []byte(testSource), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{`keygen`}, {`keygen`, `-out`}, {`keygen`, `-out`, `x`, `extra`},
		{`sign`}, {`sign`, dir}, {`sign`, dir, `-key`, notKey}, {`sign`, dir, `-key`, filepath.Join(dir, `missing`)},
		{`pack`}, {`pack`, filepath.Join(dir, `missing`)}, {`pack`, dir, `-o`},
		{`verify`}, {`verify`, notArchive}, {`verify`, filepath.Join(dir, `missing`)},
	} {
		if _, err := gwjs(t, args...); err == nil {
			t.Errorf("gwjs %s succeeded", strings.Join(args, ` `))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, signatureFile)); err == nil {
		t.Error("a refused sign wrote a signature")
	}
}
