/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gravwell/gravwell/v4/hosted/jsplugin/bundle"
)

// The commands in this file are what gets a plugin from an author's directory to an
// ingester that will run it: a key to sign with, a signature, and the one archive a
// webserver stores and hands out.
//
//	gwjs keygen -out <name>              make a signing key: <name>.key and <name>.pub
//	gwjs sign   <dir> -key <name>.key    write manifest.sig beside the manifest
//	gwjs pack   <dir> [-o file]          write the plugin as one .gwplugin archive
//	gwjs verify <file> [-key <pub>]...   check an archive, and its signature against keys

const (
	signatureFile = bundle.SignatureName

	keyExt = `.key`
	pubExt = `.pub`
)

// keygen makes a signing key.  The private half is written readable by its owner alone
// and is never written over one that exists: a key that has signed plugins is not
// something to lose to a repeated command.
func keygen(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(`keygen`, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String(`out`, ``, "write the key to <out>.key and <out>.pub")
	if err := fs.Parse(args); err != nil || *out == `` || fs.NArg() != 0 {
		return errors.New("usage: gwjs keygen -out <name>")
	}
	pub, priv, err := bundle.GenerateKey(nil)
	if err != nil {
		return err
	}
	pemBytes, err := bundle.MarshalPrivateKey(priv)
	if err != nil {
		return err
	}
	if err = writeNew(*out+keyExt, pemBytes, 0o600); err != nil {
		return err
	}
	if err = writeNew(*out+pubExt, []byte(pub.String()+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "key ID  %s\n", pub.ID())
	fmt.Fprintf(stdout, "private %s  (keep this one, it is what signs)\n", *out+keyExt)
	fmt.Fprintf(stdout, "public  %s\n\n", *out+pubExt)
	fmt.Fprintf(stdout, "An ingester runs plugins signed with this key when its configuration has:\n\n")
	fmt.Fprintf(stdout, "\tRemote-Plugins=true\n\tPlugin-Signing-Key=%s\n", pub.String())
	return nil
}

// writeNew writes a file that must not already exist.
func writeNew(pth string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(pth, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists, it is not written over", pth)
		}
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// readPlain reads one of a plugin's files, which has to be a plain file in the plugin's
// own directory: not a link to somewhere else and not a directory.
func readPlain(dir, name string) ([]byte, error) {
	pth := filepath.Join(dir, name)
	fi, err := os.Lstat(pth)
	if err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", pth)
	}
	return os.ReadFile(pth)
}

// packageOf reads a plugin directory as a package.  The signature is optional.
func packageOf(dir string) (pkg bundle.Package, err error) {
	if pkg.Manifest, err = readPlain(dir, manifestFile); err != nil {
		return
	}
	if pkg.Source, err = readPlain(dir, sourceFile); err != nil {
		return
	}
	sig, serr := readPlain(dir, signatureFile)
	if serr == nil {
		pkg.Signature = sig
	} else if !errors.Is(serr, os.ErrNotExist) {
		return pkg, serr
	}
	return pkg, nil
}

// sign writes a plugin's signature beside its manifest.  The plugin is checked first: a
// signature says the signer stands behind this manifest and the source it pins, so one is
// not made for a plugin that would not load.
func sign(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gwjs sign <dir> -key <name>.key")
	}
	dir := args[0]
	fs := flag.NewFlagSet(`sign`, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyPath := fs.String(`key`, ``, "the private key to sign with")
	if err := fs.Parse(args[1:]); err != nil || *keyPath == `` || fs.NArg() != 0 {
		return errors.New("usage: gwjs sign <dir> -key <name>.key")
	}
	keyBytes, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	priv, err := bundle.ParsePrivateKey(keyBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", *keyPath, err)
	}
	pkg, err := packageOf(dir)
	if err != nil {
		return err
	}
	pkg.Signature = nil // whatever was there is being replaced
	if _, err = pkg.Check(); err != nil {
		return fmt.Errorf("the plugin is not valid, it was not signed: %w", err)
	}
	sig, err := bundle.Sign(priv, pkg.Manifest)
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, signatureFile), sig, 0o644); err != nil {
		return err
	}
	parsed, _ := bundle.ParseSignature(sig)
	fmt.Fprintf(stdout, "signed %s with key %s\n", pkg.Digest(), parsed.KeyID)
	return nil
}

// pack writes a plugin as the one archive that is uploaded.
//
// The archive holds the manifest, the source and, if the plugin has been signed, the
// signature, by those names and nothing else.  There is nothing to pack a directory
// structure from: the three files are read by name from the plugin's own directory, and a
// name that turns out to be a link or a directory is refused rather than followed.
func pack(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gwjs pack <dir> [-o file]")
	}
	dir := args[0]
	fs := flag.NewFlagSet(`pack`, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	out := fs.String(`o`, ``, "the archive to write, <kind>-<version>.gwplugin when not given")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errors.New("usage: gwjs pack <dir> [-o file]")
	}
	pkg, err := packageOf(dir)
	if err != nil {
		return err
	}
	m, err := pkg.Check()
	if err != nil {
		return err
	}
	archive, err := pkg.Pack()
	if err != nil {
		return err
	}
	if *out == `` {
		*out = m.Kind + `-` + m.Version + bundle.Extension
	}
	if err = os.WriteFile(*out, archive, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s  %s %s, %d bytes, %s\n", *out, m.Kind, m.Version, len(archive), signedBy(pkg))
	fmt.Fprintf(stdout, "digest %s\n", pkg.Digest())
	return nil
}

// signedBy says in words whether a package carries a signature.  It does not say the
// signature is good: only a key can say that, see verify.
func signedBy(pkg bundle.Package) string {
	if pkg.Signature == nil {
		return `not signed`
	}
	sig, err := bundle.ParseSignature(pkg.Signature)
	if err != nil {
		return `with a signature that cannot be read`
	}
	return `signed by key ` + sig.KeyID
}

// keyList gathers the -key flags of verify.
type keyList []string

func (k *keyList) String() string     { return strings.Join(*k, `,`) }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

// verify checks an archive the way an ingester checks what it is sent, and, when keys are
// given, that one of them signed it.  With no key it says who the signature claims to be
// from and that nothing checked it.
func verify(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gwjs verify <file> [-key <pub>]...")
	}
	file := args[0]
	fs := flag.NewFlagSet(`verify`, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var keys keyList
	fs.Var(&keys, `key`, "a public key, or a file holding one; may be given more than once")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return errors.New("usage: gwjs verify <file> [-key <pub>]...")
	}
	fi, err := os.Stat(file)
	if err != nil {
		return err
	} else if fi.Size() > bundle.MaxSize {
		return fmt.Errorf("%w: %s is %d bytes, the limit is %d", bundle.ErrTooLarge, file, fi.Size(), bundle.MaxSize)
	}
	archive, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pkg, m, err := bundle.Open(archive)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s %s (%s)\ndigest %s\n", m.Kind, m.Version, m.ID, pkg.Digest())
	if len(keys) == 0 {
		fmt.Fprintf(stdout, "%s, and no key was given to check that against\n", signedBy(pkg))
		return nil
	}
	var trust bundle.Trust
	for _, k := range keys {
		text := k
		if b, rerr := os.ReadFile(k); rerr == nil {
			text = string(b)
		}
		pub, perr := bundle.ParsePublicKey(text)
		if perr != nil {
			return fmt.Errorf("-key %s: %w", k, perr)
		}
		trust.Keys = append(trust.Keys, pub)
	}
	v, err := trust.Verify(pkg)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signature good, key %s\n", v.KeyID)
	return nil
}
