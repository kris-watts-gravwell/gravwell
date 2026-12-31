/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
)

// canary is a real plugin, the one in ../plugins/canary, as a package.
func canary(t *testing.T) Package {
	t.Helper()
	p, err := ReadDir(filepath.Join(`..`, `plugins`, `canary`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// reworded is the canary's manifest with its description changed: a different manifest,
// and so a different plugin version, that still pins the same source.
func reworded(t *testing.T, p Package) Package {
	t.Helper()
	const was = `Polls a Thinkst Canary console`
	if !bytes.Contains(p.Manifest, []byte(was)) {
		t.Fatal("the canary manifest no longer says what this test edits")
	}
	p.Manifest = bytes.Replace(p.Manifest, []byte(was), []byte(`Reads a Thinkst Canary console`), 1)
	return p
}

type rawEntry struct {
	hdr  tar.Header
	body []byte
}

func file(name string, body []byte) rawEntry {
	return rawEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0644, Size: int64(len(body))}, body: body}
}

// rawTar writes entries exactly as given, with none of the checks Pack makes.  after is
// written into the tar stream behind the end marker.
func rawTar(t *testing.T, entries []rawEntry, after []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("header %q: %v", e.hdr.Name, err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatalf("body %q: %v", e.hdr.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	buf.Write(after)
	return buf.Bytes()
}

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestPackOpen covers the ordinary path: a plugin packs, reads back as the same bytes,
// and is named by its manifest's digest.
func TestPackOpen(t *testing.T) {
	p := canary(t)
	archive, err := p.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := p.Pack(); err != nil || !bytes.Equal(again, archive) {
		t.Errorf("packing the same plugin twice gave different archives (%v)", err)
	}
	got, m, err := Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Manifest, p.Manifest) || !bytes.Equal(got.Source, p.Source) || !bytes.Equal(got.License, p.License) ||
		!bytes.Equal(got.Icon, p.Icon) || got.Signature != nil {
		t.Error("the plugin did not come back out of its archive as it went in")
	}
	if m.Kind != `ThinkstCanary` || m.Version != `1.0.0` {
		t.Errorf("opened %s %s", m.Kind, m.Version)
	}
	if got.Digest() != manifest.Digest(p.Manifest) || got.Digest() != m.Digest() {
		t.Errorf("the package is named %s, its manifest's digest is %s", got.Digest(), m.Digest())
	}

	// the padding a tar writer adds after the end marker is not content
	padded := gz(t, rawTar(t, []rawEntry{file(ManifestName, p.Manifest), file(SourceName, p.Source), file(LicenseName, p.License), file(IconName, p.Icon)}, make([]byte, 10240)))
	if _, _, err = Open(padded); err != nil {
		t.Errorf("an archive with ordinary tar padding was refused: %v", err)
	}
	// order does not matter, the names do
	swapped := gz(t, rawTar(t, []rawEntry{file(IconName, p.Icon), file(LicenseName, p.License), file(SourceName, p.Source), file(ManifestName, p.Manifest)}, nil))
	if _, _, err = Open(swapped); err != nil {
		t.Errorf("an archive with the source first was refused: %v", err)
	}
}

// TestOpenRefuses is the list of things an archive may not be.  Nothing is unpacked to
// disk, so none of these can write a file anywhere, and they are refused all the same: a
// plugin is exactly its manifest, the files that manifest pins, and a signature.
func TestOpenRefuses(t *testing.T) {
	p := canary(t)
	mf, src := file(ManifestName, p.Manifest), file(SourceName, p.Source)
	lic, ico := file(LicenseName, p.License), file(IconName, p.Icon)
	typed := func(flag byte, name, link string) rawEntry {
		return rawEntry{hdr: tar.Header{Typeflag: flag, Name: name, Linkname: link, Mode: 0755}}
	}
	long := strings.Repeat(`d`, 120) + `/` + SourceName // forces an extended header to carry it
	other := reworded(t, p)
	wrongPin := other
	wrongPin.Source = append(bytes.Clone(p.Source), ' ')
	random := make([]byte, MaxSize+1)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	// a megabyte and a half of zeros is a few kilobytes compressed
	bomb := make([]byte, MaxSize+MaxSize/2)

	// a header that claims a terabyte, with nothing behind it.  The claim has to be
	// refused before anything is set aside to read it into.
	var claim bytes.Buffer
	ctw := tar.NewWriter(&claim)
	if err := ctw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: ManifestName, Mode: 0644, Size: 1 << 40}); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		archive []byte
		want    error
	}{
		`an entry that claims a terabyte`:     {gz(t, claim.Bytes()), ErrTooLarge},
		`a directory`:                         {gz(t, rawTar(t, []rawEntry{typed(tar.TypeDir, `lib/`, ``), mf, src}, nil)), ErrArchive},
		`a file in a directory`:               {gz(t, rawTar(t, []rawEntry{mf, file(`lib/`+SourceName, p.Source)}, nil)), ErrArchive},
		`a parent path`:                       {gz(t, rawTar(t, []rawEntry{mf, src, file(`../`+ManifestName, p.Manifest)}, nil)), ErrArchive},
		`an absolute path`:                    {gz(t, rawTar(t, []rawEntry{file(`/`+ManifestName, p.Manifest), src}, nil)), ErrArchive},
		`a dot path`:                          {gz(t, rawTar(t, []rawEntry{mf, file(`./`+SourceName, p.Source)}, nil)), ErrArchive},
		`a backslash path`:                    {gz(t, rawTar(t, []rawEntry{mf, file(`lib\`+SourceName, p.Source)}, nil)), ErrArchive},
		`a path in an extended name`:          {gz(t, rawTar(t, []rawEntry{mf, file(long, p.Source)}, nil)), ErrArchive},
		`a file that is not part of a plugin`: {gz(t, rawTar(t, []rawEntry{mf, src, file(`README`, []byte(`hello`))}, nil)), ErrArchive},
		`a second source under another name`:  {gz(t, rawTar(t, []rawEntry{mf, src, file(`helper.js`, p.Source)}, nil)), ErrArchive},
		`the manifest twice`:                  {gz(t, rawTar(t, []rawEntry{mf, src, file(ManifestName, other.Manifest)}, nil)), ErrArchive},
		`the source twice`:                    {gz(t, rawTar(t, []rawEntry{mf, src, src}, nil)), ErrArchive},
		`a symlink for the source`:            {gz(t, rawTar(t, []rawEntry{mf, typed(tar.TypeSymlink, SourceName, `/etc/passwd`)}, nil)), ErrArchive},
		`a hard link for the source`:          {gz(t, rawTar(t, []rawEntry{mf, typed(tar.TypeLink, SourceName, ManifestName)}, nil)), ErrArchive},
		`a device`:                            {gz(t, rawTar(t, []rawEntry{mf, src, typed(tar.TypeChar, SignatureName, ``)}, nil)), ErrArchive},
		`no source`:                           {gz(t, rawTar(t, []rawEntry{mf}, nil)), ErrArchive},
		`no manifest`:                         {gz(t, rawTar(t, []rawEntry{src}, nil)), ErrArchive},
		`nothing`:                             {gz(t, rawTar(t, nil, nil)), ErrArchive},
		`a tar that is not compressed`:        {rawTar(t, []rawEntry{mf, src}, nil), ErrArchive},
		`not an archive`:                      {[]byte(`{"schema":1}`), ErrArchive},
		`compressed text`:                     {gz(t, []byte(strings.Repeat(`not a tar archive `, 200))), ErrArchive},
		`empty`:                               {nil, ErrArchive},
		`data after the last entry`:           {gz(t, rawTar(t, []rawEntry{mf, src}, append(make([]byte, 1024), `extra`...))), ErrArchive},
		`a second compressed member`:          {append(gz(t, rawTar(t, []rawEntry{mf, src}, nil)), gz(t, rawTar(t, []rawEntry{file(`helper.js`, p.Source)}, nil))...), ErrArchive},
		`bytes after the compressed archive`:  {append(gz(t, rawTar(t, []rawEntry{mf, src}, nil)), `extra`...), ErrArchive},
		`a truncated archive`:                 {gz(t, rawTar(t, []rawEntry{mf, src}, nil)[:1024]), ErrArchive},
		`a signature that is not one`:         {gz(t, rawTar(t, []rawEntry{mf, src, lic, ico, file(SignatureName, []byte(`trust me`))}, nil)), ErrSignature},
		`an empty signature`:                  {gz(t, rawTar(t, []rawEntry{mf, src, lic, ico, file(SignatureName, nil)}, nil)), ErrSignature},
		`an oversized signature`:              {gz(t, rawTar(t, []rawEntry{mf, src, file(SignatureName, make([]byte, maxSignatureSize+1))}, nil)), ErrArchive},
		`a source the manifest does not pin`:  {gz(t, rawTar(t, []rawEntry{mf, file(SourceName, wrongPin.Source)}, nil)), manifest.ErrPinMismatch},
		`a manifest that is not valid`:        {gz(t, rawTar(t, []rawEntry{file(ManifestName, []byte(`{"schema":1}`)), src}, nil)), manifest.ErrManifest},
		`no license`:                          {gz(t, rawTar(t, []rawEntry{mf, src, ico}, nil)), ErrLicense},
		`an empty license`:                    {gz(t, rawTar(t, []rawEntry{mf, src, ico, file(LicenseName, nil)}, nil)), ErrLicense},
		`an oversized license`:                {gz(t, rawTar(t, []rawEntry{mf, src, ico, file(LicenseName, bytes.Repeat([]byte(`x`), MaxLicenseSize+1))}, nil)), ErrLicense},
		`a license under another name`:        {gz(t, rawTar(t, []rawEntry{mf, src, ico, file(`LICENSE.txt`, p.License)}, nil)), ErrArchive},
		`another license than the pinned one`: {gz(t, rawTar(t, []rawEntry{mf, src, ico, file(LicenseName, []byte(`All yours`))}, nil)), manifest.ErrPinMismatch},
		`no icon`:                             {gz(t, rawTar(t, []rawEntry{mf, src, lic}, nil)), ErrIcon},
		`an oversized icon`:                   {gz(t, rawTar(t, []rawEntry{mf, src, lic, file(IconName, make([]byte, MaxIconSize+1))}, nil)), ErrIcon},
		`an icon with a script in it`:         {gz(t, rawTar(t, []rawEntry{mf, src, lic, file(IconName, bytes.Replace(p.Icon, []byte(`</svg>`), []byte(`<script>x()</script></svg>`), 1))}, nil)), ErrIcon},
		`another icon than the pinned one`:    {gz(t, rawTar(t, []rawEntry{mf, src, lic, file(IconName, append(bytes.Clone(p.Icon), ' '))}, nil)), manifest.ErrPinMismatch},
		`a license that is a link`:            {gz(t, rawTar(t, []rawEntry{mf, src, ico, typed(tar.TypeSymlink, LicenseName, `/etc/passwd`)}, nil)), ErrArchive},
		`a source over the limit`:             {gz(t, rawTar(t, []rawEntry{mf, file(SourceName, bomb)}, nil)), ErrTooLarge},
		`files that add up past the limit`:    {gz(t, rawTar(t, []rawEntry{file(ManifestName, bomb[:MaxSize/2+1]), file(SourceName, bomb[:MaxSize/2+1])}, nil)), ErrTooLarge},
		`padding without end`:                 {gz(t, rawTar(t, []rawEntry{mf, src}, bomb)), ErrTooLarge},
		`an archive over the limit`:           {random, ErrTooLarge},
	} {
		pkg, m, err := Open(tc.archive)
		if err == nil {
			t.Errorf("%s: opened, as %s", name, m.Kind)
		} else if !errors.Is(err, tc.want) {
			t.Errorf("%s: refused with %v, want %v", name, err, tc.want)
		}
		if pkg.Manifest != nil || pkg.Source != nil || m != nil {
			t.Errorf("%s: a refused archive still handed back contents", name)
		}
	}

	// and Pack does not make what Open refuses
	if _, err := wrongPin.Pack(); !errors.Is(err, manifest.ErrPinMismatch) {
		t.Errorf("packing a source the manifest does not pin: %v", err)
	}
	big := p
	big.Signature = make([]byte, MaxSize)
	if _, err := big.Pack(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("packing a plugin over the limit: %v", err)
	}
}

// TestCheckName is the rule for an entry's name on its own, which is also what a packer
// asks before it adds a file.
func TestCheckName(t *testing.T) {
	for _, ok := range []string{ManifestName, SourceName, LicenseName, IconName, SignatureName} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		``, `.`, `..`, `/`, `/manifest.json`, `./manifest.json`, `../manifest.json`, `a/manifest.json`, `a\manifest.json`,
		`manifest.json/`, `C:manifest.json`, `C:\manifest.json`, "manifest.json\x00", `Manifest.json`, `plugin.mjs`, `license`, `Icon.svg`, `icon.png`, `README.md`,
		`manifest.json `, ` plugin.js`,
	} {
		if err := CheckName(bad); !errors.Is(err, ErrArchive) {
			t.Errorf("%q was accepted as an entry name (%v)", bad, err)
		}
	}
}

func newKey(t *testing.T) (PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func sign(t *testing.T, priv ed25519.PrivateKey, p Package) Package {
	t.Helper()
	sig, err := Sign(priv, p.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	p.Signature = sig
	return p
}

// TestVerify is who gets believed.  A plugin is run on a trusted key's signature, or, only
// where the ingester's operator has said so, with nobody vouching for it.  A signature
// that names a trusted key and does not check out is refused either way.
func TestVerify(t *testing.T) {
	ours, oursPriv := newKey(t)
	_, theirsPriv := newKey(t)
	theirs := PublicKey(theirsPriv.Public().(ed25519.PublicKey))
	plain := canary(t)
	good := sign(t, oursPriv, plain)
	foreign := sign(t, theirsPriv, plain)

	// signed for one manifest, attached to another
	moved := reworded(t, plain)
	moved.Signature = good.Signature
	// made by another key and labelled as ours
	var relabel Signature
	if err := json.Unmarshal(foreign.Signature, &relabel); err != nil {
		t.Fatal(err)
	}
	relabel.KeyID = ours.ID()
	relabelled := plain
	relabelled.Signature, _ = json.Marshal(relabel)
	// our key over the bare digest, without the context a plugin signature is made with
	sum := sha256.Sum256(plain.Manifest)
	bare := plain
	bare.Signature, _ = json.Marshal(Signature{Algorithm: Algorithm, KeyID: ours.ID(), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(oursPriv, sum[:]))})
	garbled := plain
	garbled.Signature = []byte(`{"alg":"ed25519"}`)

	strict, loose := Trust{Keys: []PublicKey{theirs[:8], ours}}, Trust{Keys: []PublicKey{ours}, AllowUnsigned: true}
	nobody, anybody := Trust{}, Trust{AllowUnsigned: true}

	for name, tc := range map[string]struct {
		trust  Trust
		pkg    Package
		want   error // nil for accepted
		signed bool
		key    string
	}{
		`trusted key`:                            {strict, good, nil, true, ours.ID()},
		`trusted key, unsigned allowed`:          {loose, good, nil, true, ours.ID()},
		`no signature`:                           {strict, plain, ErrUnsigned, false, ``},
		`no signature, unsigned allowed`:         {loose, plain, nil, false, ``},
		`no signature, nobody trusted`:           {nobody, plain, ErrUnsigned, false, ``},
		`unknown key`:                            {strict, foreign, ErrUnknownKey, false, theirs.ID()},
		`unknown key, unsigned allowed`:          {loose, foreign, nil, false, theirs.ID()},
		`any key, nobody trusted`:                {nobody, good, ErrUnknownKey, false, ours.ID()},
		`any key, anybody allowed`:               {anybody, good, nil, false, ours.ID()},
		`signature moved to another manifest`:    {strict, moved, ErrBadSignature, false, ours.ID()},
		`moved signature, unsigned allowed`:      {loose, moved, ErrBadSignature, false, ours.ID()},
		`another key's signature labelled ours`:  {strict, relabelled, ErrBadSignature, false, ours.ID()},
		`relabelled signature, unsigned allowed`: {loose, relabelled, ErrBadSignature, false, ours.ID()},
		`a signature over the digest alone`:      {strict, bare, ErrBadSignature, false, ours.ID()},
		`a signature that cannot be read`:        {strict, garbled, ErrSignature, false, ``},
		`unreadable signature, unsigned allowed`: {loose, garbled, ErrSignature, false, ``},
	} {
		v, err := tc.trust.Verify(tc.pkg)
		if tc.want == nil && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		} else if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: answered %v, want %v", name, err, tc.want)
		}
		if tc.want != nil && !errors.Is(err, ErrSignature) {
			t.Errorf("%s: the refusal %v is not marked as being about the signature", name, err)
		}
		if v.Trusted != tc.signed {
			t.Errorf("%s: reported signed=%v, want %v", name, v.Trusted, tc.signed)
		}
		if v.KeyID != tc.key {
			t.Errorf("%s: reported key %q, want %q", name, v.KeyID, tc.key)
		}
		if tc.want != nil && tc.key != `` && !strings.Contains(err.Error(), tc.key) {
			t.Errorf("%s: the refusal %q does not say which key", name, err)
		}
	}

	// a signed plugin survives its archive, and the signature is no part of its name
	archive, err := good.Pack()
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := strict.Verify(back); err != nil || !v.Trusted {
		t.Errorf("a signed plugin did not verify after a round trip through its archive: %v", err)
	}
	if back.Digest() != plain.Digest() {
		t.Error("signing a plugin changed the digest it is named by")
	}
}

// TestKeys covers the forms keys are written in.
func TestKeys(t *testing.T) {
	pub, priv := newKey(t)
	text := pub.String()
	if !strings.HasPrefix(text, `ed25519:`) {
		t.Errorf("a public key is written as %q", text)
	}
	for _, in := range []string{text, "  " + text + "\n"} {
		back, err := ParsePublicKey(in)
		if err != nil || !bytes.Equal(back, pub) {
			t.Errorf("a written public key did not read back from %q: %v", in, err)
		}
	}
	if len(pub.ID()) != 32 || pub.ID() != strings.ToLower(pub.ID()) {
		t.Errorf("key ID %q is not 16 bytes of lower case hex", pub.ID())
	}
	other, _ := newKey(t)
	if other.ID() == pub.ID() {
		t.Error("two keys share an ID")
	}
	for _, bad := range []string{
		``, strings.TrimPrefix(text, `ed25519:`), `rsa:` + strings.TrimPrefix(text, `ed25519:`), `ed25519:`, `ed25519:not base64!`,
		`ed25519:` + base64.StdEncoding.EncodeToString(pub[:31]), `ed25519:` + base64.StdEncoding.EncodeToString(append(bytes.Clone(pub), 0)),
	} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("%q was read as a public key", bad)
		}
	}

	file, err := MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePrivateKey(file)
	if err != nil || !back.Equal(priv) {
		t.Fatalf("a written private key did not read back: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	for name, bad := range map[string][]byte{
		`nothing`:       nil,
		`text`:          []byte(text),
		`an RSA key`:    pem.EncodeToMemory(&pem.Block{Type: privatePEMType, Bytes: rsaDER}),
		`two keys`:      append(bytes.Clone(file), file...),
		`another PEM`:   pem.EncodeToMemory(&pem.Block{Type: `CERTIFICATE`, Bytes: []byte(`x`)}),
		`a damaged key`: pem.EncodeToMemory(&pem.Block{Type: privatePEMType, Bytes: []byte(`x`)}),
	} {
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Errorf("%s was read as a signing key", name)
		}
	}
	if _, err := Sign(priv[:10], []byte(`{}`)); err == nil {
		t.Error("a short key signed something")
	}
}

// TestCheckLicense is what a license may be: any text file, and nothing that is not one.
func TestCheckLicense(t *testing.T) {
	for name, ok := range map[string]string{
		`one line`:              `MIT`,
		`page breaks and tabs`:  "Page 1\r\n\f\tPage 2\n",
		`other languages`:       `Lizenz für Müller © 2026`,
		`as large as it may be`: strings.Repeat(`x`, MaxLicenseSize),
	} {
		if err := checkLicense([]byte(ok)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, bad := range map[string]string{
		`nothing`: ``, `white space`: " \n\t\n", `too much`: strings.Repeat(`x`, MaxLicenseSize+1),
		`not UTF-8`: "Lizenz f\xfcr", `a binary`: "%PDF-1.7\x00\x01", `an escape sequence`: "MIT\x1b[2J",
	} {
		if err := checkLicense([]byte(bad)); !errors.Is(err, ErrLicense) {
			t.Errorf("%s: %v, want ErrLicense", name, err)
		}
	}
}

// TestSignatureCoversEveryFile covers what a signature is for.  Swapping any file of a
// signed plugin is caught, whether or not the manifest is changed to match.
func TestSignatureCoversEveryFile(t *testing.T) {
	pub, priv, err := GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := canary(t)
	if p.Signature, err = Sign(priv, p.Manifest); err != nil {
		t.Fatal(err)
	}
	trust := Trust{Keys: []PublicKey{pub}}
	for name, swap := range map[string]func(*Package) *[]byte{
		`source`:  func(p *Package) *[]byte { return &p.Source },
		`license`: func(p *Package) *[]byte { return &p.License },
		`icon`:    func(p *Package) *[]byte { return &p.Icon },
	} {
		q := p
		f := swap(&q)
		was := manifest.Digest(*f)
		*f = append(bytes.Clone(*f), '\n')
		if _, err := q.Check(); !errors.Is(err, manifest.ErrPinMismatch) {
			t.Errorf("another %s: %v, want ErrPinMismatch", name, err)
		}
		q.Manifest = bytes.Replace(q.Manifest, []byte(was), []byte(manifest.Digest(*f)), 1)
		if _, err := q.Check(); err != nil {
			t.Errorf("another %s, pinned: %v", name, err)
		}
		if _, err := trust.Verify(q); err == nil {
			t.Errorf("another %s, pinned, passed with the old signature", name)
		}
	}
}

// TestInfoCarriesTheIcon covers the kind's description, which is where the icon is served
// from, and the wire form, which has to carry every file.
func TestInfoCarriesTheIcon(t *testing.T) {
	p := canary(t)
	m, err := p.Check()
	if err != nil {
		t.Fatal(err)
	}
	info, proto, _, err := p.Info(m)
	if err != nil {
		t.Fatal(err)
	}
	if proto.Metadata.Icon != string(p.Icon) {
		t.Errorf("the kind is described with the icon %q", proto.Metadata.Icon)
	}
	if want := len(p.Manifest) + len(p.Source) + len(p.License) + len(p.Icon); info.Size != want {
		t.Errorf("size %d, want %d", info.Size, want)
	}
	if _, err = FromWire(p.Wire()).Check(); err != nil {
		t.Errorf("a package does not survive being sent: %v", err)
	}
}
