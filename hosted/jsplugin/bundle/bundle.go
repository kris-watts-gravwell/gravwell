/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

// Package bundle is a JavaScript ingester plugin as it is stored, uploaded and delivered:
// one archive holding the manifest, the source the manifest pins and, when the plugin is
// signed, a signature over the manifest.
//
// The archive is a gzip-compressed tar and is only ever read into memory.  Nothing in
// this package writes an entry to disk under the name the archive gave it, and an archive
// is held to being exactly the files a plugin is made of: no directories, no links, no
// entry whose name is anything but one of the three this package knows, and none of them
// twice.  A manifest decides what a plugin may do, so anything that rides along beside it
// is refused rather than ignored.
//
// Like the manifest package this one has no engine in it.  A webserver checks an upload
// with Open, an ingester checks what it was sent with the same call, and neither
// evaluates anything.
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/manifest"
	"github.com/gravwell/gravwell/v4/ingest/config/dynamic"
)

const (
	// Extension is what a packed plugin's file name ends in.
	Extension = `.gwplugin`

	// MediaType is what an archive is served and uploaded as.
	MediaType = `application/gzip`

	// ManifestName, SourceName and SignatureName are the only entries an archive may
	// hold.  The first two are required.
	ManifestName  = `manifest.json`
	SourceName    = `plugin.js`
	SignatureName = `manifest.sig`

	// MaxSize is the most a plugin may come to: its files added together, and separately
	// the archive that carries them.  It is well under what the control channel carries
	// in one message, so a plugin is always delivered whole.
	MaxSize = 1024 * 1024

	// maxSignatureSize bounds the one entry nothing else bounds.
	maxSignatureSize = 4096

	// maxPadding is how many zero bytes may follow the archive inside the compressed
	// stream.  tar writers pad to a block factor, commonly 10 KiB.
	maxPadding = 64 * 1024
)

var (
	// ErrArchive is wrapped by every refusal of an archive's form.
	ErrArchive = errors.New("invalid plugin archive")
	// ErrTooLarge is wrapped when an archive or its contents pass MaxSize.
	ErrTooLarge = errors.New("plugin is too large")
)

// Package is one version of one plugin.
//
// Manifest is the manifest exactly as its author wrote it.  The bytes matter: a plugin
// version is named by their digest and a signature is made over them, so they are never
// re-encoded.
type Package struct {
	Manifest  []byte
	Source    []byte
	Signature []byte // the contents of manifest.sig, nil when the plugin is not signed
}

// Open reads an archive and checks everything about it that can be checked without
// deciding whom to trust: its form, its size, that the manifest is a valid one and that
// the source is the one the manifest pins.  A signature is checked for form only, see
// Trust.Verify for whether it is believed.
//
// It returns the package and the parsed manifest.  Nothing is evaluated.
func Open(archive []byte) (pkg Package, m *manifest.Manifest, err error) {
	if pkg, err = unpack(archive); err != nil {
		return Package{}, nil, err
	}
	if m, err = pkg.Check(); err != nil {
		return Package{}, nil, err
	}
	return pkg, m, nil
}

// Check is the part of Open that is about the contents rather than the archive, for a
// package that arrived as its parts.
func (p Package) Check() (*manifest.Manifest, error) {
	if total := len(p.Manifest) + len(p.Source) + len(p.Signature); total > MaxSize {
		return nil, fmt.Errorf("%w: its files come to %d bytes, the limit is %d", ErrTooLarge, total, MaxSize)
	}
	loaded, err := manifest.Load(p.Manifest, p.Source)
	if err != nil {
		return nil, err
	}
	if p.Signature != nil {
		if _, err = ParseSignature(p.Signature); err != nil {
			return nil, err
		}
	}
	return loaded.Manifest, nil
}

// Digest names this version of the plugin: the hex SHA-256 of the manifest's bytes.  The
// manifest pins the source, so the one digest covers both.
func (p Package) Digest() string { return manifest.Digest(p.Manifest) }

// Pack writes a package as an archive.  The package is checked first, so Pack does not
// produce an archive that Open would refuse.
//
// The output depends on the package and nothing else: no time, user or host name goes
// into it, so packing the same plugin twice gives the same bytes.
func (p Package) Pack() ([]byte, error) {
	if _, err := p.Check(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	entries := []struct {
		name string
		body []byte
	}{{ManifestName, p.Manifest}, {SourceName, p.Source}}
	if p.Signature != nil {
		entries = append(entries, struct {
			name string
			body []byte
		}{SignatureName, p.Signature})
	}
	for _, e := range entries {
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: e.name, Mode: 0644, Size: int64(len(e.body)), Format: tar.FormatUSTAR}
		if err = tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err = tw.Write(e.body); err != nil {
			return nil, err
		}
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	if err = zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > MaxSize {
		return nil, fmt.Errorf("%w: the archive is %d bytes, the limit is %d", ErrTooLarge, buf.Len(), MaxSize)
	}
	return buf.Bytes(), nil
}

// CheckName reports whether a name is one an archive entry may have.  It is exported for
// whatever builds an archive from files, so that it refuses a path before it packs one
// rather than producing something Open will not read.
//
// An entry is named by a bare file name.  A name with a separator of either kind in it, an
// absolute one, a dot name or a volume is a path, and a path in an archive is how a file
// ends up somewhere its author chose rather than where its reader meant.  Nothing here
// writes entries to disk, and the name is refused all the same.
func CheckName(name string) error {
	if name == `` {
		return fmt.Errorf("%w: an entry has no name", ErrArchive)
	}
	if strings.ContainsAny(name, `/\`) || name == `.` || name == `..` || !filepath.IsLocal(name) ||
		filepath.VolumeName(name) != `` || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: entry %q is a path, an archive holds plain files only", ErrArchive, name)
	}
	switch name {
	case ManifestName, SourceName, SignatureName:
		return nil
	}
	return fmt.Errorf("%w: entry %q is not part of a plugin", ErrArchive, name)
}

// unpack reads the entries of an archive into memory.
func unpack(archive []byte) (pkg Package, err error) {
	if len(archive) > MaxSize {
		return pkg, fmt.Errorf("%w: the archive is %d bytes, the limit is %d", ErrTooLarge, len(archive), MaxSize)
	}
	src := bytes.NewReader(archive)
	zr, err := gzip.NewReader(src)
	if err != nil {
		return pkg, fmt.Errorf("%w: not gzip-compressed: %w", ErrArchive, err)
	}
	// one compressed member and nothing after it.  A second member would be content that
	// some readers see and others do not.
	zr.Multistream(false)
	// everything read out of the decompressor is counted, whatever it turns out to be, so
	// a small archive that expands without end is stopped at the limit rather than at
	// whatever memory the host has
	budget := &io.LimitedReader{R: zr, N: MaxSize + maxPadding + 1}
	tr := tar.NewReader(budget)

	seen := map[string]bool{}
	left := int64(MaxSize)
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		} else if terr != nil {
			return pkg, bad(budget, "not a tar archive: %w", terr)
		}
		// a regular file and nothing else: no directory, link, device or extended header
		// has any business in a plugin
		if hdr.Typeflag != tar.TypeReg {
			return pkg, fmt.Errorf("%w: entry %q is not a regular file", ErrArchive, hdr.Name)
		}
		if err = CheckName(hdr.Name); err != nil {
			return pkg, err
		}
		if seen[hdr.Name] {
			return pkg, fmt.Errorf("%w: entry %q appears twice", ErrArchive, hdr.Name)
		}
		seen[hdr.Name] = true
		if hdr.Size < 0 || hdr.Size > left {
			return pkg, fmt.Errorf("%w: its files come to more than %d bytes", ErrTooLarge, MaxSize)
		} else if hdr.Name == SignatureName && hdr.Size > maxSignatureSize {
			return pkg, fmt.Errorf("%w: %s is %d bytes, the limit is %d", ErrArchive, SignatureName, hdr.Size, maxSignatureSize)
		}
		left -= hdr.Size
		body := make([]byte, hdr.Size)
		if _, err = io.ReadFull(tr, body); err != nil {
			return pkg, bad(budget, "entry %q is cut short: %w", hdr.Name, err)
		}
		switch hdr.Name {
		case ManifestName:
			pkg.Manifest = body
		case SourceName:
			pkg.Source = body
		case SignatureName:
			pkg.Signature = body
		}
	}
	// what follows the archive's end marker may only be the zero padding tar writers add
	pad, err := io.ReadAll(budget)
	if err != nil {
		return pkg, fmt.Errorf("%w: %w", ErrArchive, err)
	} else if budget.N <= 0 {
		return pkg, fmt.Errorf("%w: it unpacks to more than %d bytes", ErrTooLarge, MaxSize)
	}
	for _, b := range pad {
		if b != 0 {
			return pkg, fmt.Errorf("%w: there is data after the last entry", ErrArchive)
		}
	}
	if src.Len() != 0 {
		return pkg, fmt.Errorf("%w: there is data after the compressed archive", ErrArchive)
	}
	if !seen[ManifestName] {
		return pkg, fmt.Errorf("%w: it has no %s", ErrArchive, ManifestName)
	} else if !seen[SourceName] {
		return pkg, fmt.Errorf("%w: it has no %s", ErrArchive, SourceName)
	}
	return pkg, nil
}

// bad words a failure to read the archive, which is a size refusal when the reason the
// read failed is that the unpacking budget ran out.
func bad(budget *io.LimitedReader, format string, args ...any) error {
	if budget.N <= 0 {
		return fmt.Errorf("%w: it unpacks to more than %d bytes", ErrTooLarge, MaxSize)
	}
	return fmt.Errorf("%w: "+format, append([]any{ErrArchive}, args...)...)
}

// Info describes a checked package for something that stores or offers it: what names
// it, the kind as its manifest describes it, and the key its signature names, which is
// empty for a package with no signature.  m is the manifest Open or Check returned for it.
//
// The definition is a description only.  A manifest's defaults are not in it: they are
// applied by the plugin's host when a runner leaves a variable unset, and are not offered
// to an operator as what a field starts as.
func (p Package) Info(m *manifest.Manifest) (info dynamic.PluginInfo, proto dynamic.RunnerDefinition, keyID string, err error) {
	if m == nil || m.Digest() != p.Digest() {
		return info, proto, ``, errors.New("that is not this package's manifest")
	}
	if proto, err = m.RunnerDefinition(); err != nil {
		return info, proto, ``, err
	}
	for i := range proto.Variables {
		proto.Variables[i].Value = nil
	}
	if p.Signature != nil {
		sig, serr := ParseSignature(p.Signature)
		if serr != nil {
			return info, proto, ``, serr
		}
		keyID = sig.KeyID
	}
	info = dynamic.PluginInfo{
		Kind: m.Kind, ID: m.ID, Version: m.Version, Digest: p.Digest(),
		Engine: manifest.Engine, API: m.API,
		Size: len(p.Manifest) + len(p.Source) + len(p.Signature),
	}
	return info, proto, keyID, nil
}

// Wire is the package in the form it is sent to an ingester in.
func (p Package) Wire() dynamic.PluginPackage {
	return dynamic.PluginPackage{Manifest: p.Manifest, Source: p.Source, Signature: p.Signature}
}

// FromWire is a package as it arrived from a webserver.  Nothing about it has been
// checked.
func FromWire(w dynamic.PluginPackage) Package {
	p := Package{Manifest: w.Manifest, Source: w.Source}
	if len(w.Signature) > 0 {
		p.Signature = w.Signature
	}
	return p
}
