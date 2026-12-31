/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package bundle

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

// A plugin is signed so that the thing which distributes it does not have to be the thing
// that is trusted.  A webserver stores plugins and hands them out; with signatures it
// cannot get one run that was not signed by a key the ingester's own operator put in the
// ingester's own configuration file, and neither can anybody who takes the webserver over.
//
// The signature is Ed25519 over the manifest's digest.  The manifest pins the other files, so
// signing the one covers the other.  It is kept beside the manifest rather than inside it:
// a plugin version is named by the manifest's digest, and that name must not change when a
// version that was stored unsigned is signed later.

const (
	// Algorithm is the only signature algorithm there is.
	Algorithm = `ed25519`

	// keyPrefix starts a public key written as text, in a key file or a config file.
	keyPrefix = Algorithm + `:`

	// signContext is signed ahead of the digest, so that a signature made here can never
	// be mistaken for one over anything else a key might be used for.
	signContext = "gravwell ingester plugin v1\x00"

	privatePEMType = `PRIVATE KEY`
)

var (
	// ErrSignature is wrapped by every refusal that is about a signature.
	ErrSignature = errors.New("plugin signature refused")
	// ErrUnsigned refuses a plugin with no signature where one is required.
	ErrUnsigned = fmt.Errorf("%w: the plugin is not signed", ErrSignature)
	// ErrUnknownKey refuses a plugin signed by a key that is not trusted.
	ErrUnknownKey = fmt.Errorf("%w: it is signed by a key that is not trusted here", ErrSignature)
	// ErrBadSignature refuses a signature that a trusted key did not make over this
	// manifest.  It is never waived: it means the plugin or the signature was altered.
	ErrBadSignature = fmt.Errorf("%w: the signature does not match the plugin", ErrSignature)
)

// PublicKey is a key a plugin's signature is checked against.
type PublicKey ed25519.PublicKey

// ParsePublicKey reads a public key written as "ed25519:" and the base64 of its 32 bytes,
// which is how String writes one and how an ingester's configuration file lists them.
func ParsePublicKey(s string) (PublicKey, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), keyPrefix)
	if !ok {
		return nil, fmt.Errorf("a plugin signing key starts with %q", keyPrefix)
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("plugin signing key is not base64: %w", err)
	} else if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("plugin signing key is %d bytes, an %s key is %d", len(raw), Algorithm, ed25519.PublicKeySize)
	}
	return PublicKey(raw), nil
}

// String is the key as text, the form ParsePublicKey reads.
func (k PublicKey) String() string {
	return keyPrefix + base64.StdEncoding.EncodeToString(k)
}

// ID names a key without being the key: the first 16 bytes of its SHA-256, in hex.  It is
// what a signature says it was made with, and what an interface shows an operator.
func (k PublicKey) ID() string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:16])
}

// GenerateKey makes a new signing key.
func GenerateKey(random io.Reader) (PublicKey, ed25519.PrivateKey, error) {
	if random == nil {
		random = rand.Reader
	}
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, nil, err
	}
	return PublicKey(pub), priv, nil
}

// MarshalPrivateKey writes a signing key as PKCS #8 in PEM, which is what a key file
// holds.  Whoever writes it to disk makes the file readable by its owner alone.
func MarshalPrivateKey(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: privatePEMType, Bytes: der}), nil
}

// ParsePrivateKey reads a key file written by MarshalPrivateKey.
func ParsePrivateKey(b []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(b)
	if block == nil || block.Type != privatePEMType {
		return nil, errors.New("not a PEM private key")
	} else if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the key file holds more than one key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the key is a %T, a plugin is signed with an %s key", key, Algorithm)
	}
	return priv, nil
}

// Signature is what manifest.sig holds.
type Signature struct {
	Algorithm string `json:"alg"`
	// KeyID says which key made the signature, see PublicKey.ID.  It is a hint for
	// finding the key and for telling an operator which one is missing.  It proves
	// nothing: a signature is believed because a trusted key verifies it.
	KeyID string `json:"key"`
	Sig   string `json:"sig"` // base64
}

// signed is what a key signs for a manifest.
func signed(manifestBytes []byte) []byte {
	sum := sha256.Sum256(manifestBytes)
	return append([]byte(signContext), sum[:]...)
}

// Sign makes the contents of manifest.sig for a manifest.
func Sign(priv ed25519.PrivateKey, manifestBytes []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("not a signing key")
	}
	pub := PublicKey(priv.Public().(ed25519.PublicKey))
	out, err := json.Marshal(Signature{
		Algorithm: Algorithm,
		KeyID:     pub.ID(),
		Sig:       base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signed(manifestBytes))),
	})
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParseSignature reads the contents of manifest.sig and checks its form.
func ParseSignature(b []byte) (sig Signature, err error) {
	if len(b) > maxSignatureSize {
		return sig, fmt.Errorf("%w: it is %d bytes, the limit is %d", ErrSignature, len(b), maxSignatureSize)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&sig); err != nil {
		return sig, fmt.Errorf("%w: it cannot be read: %w", ErrSignature, err)
	}
	if _, err = dec.Token(); err != io.EOF {
		return sig, fmt.Errorf("%w: there is data after it", ErrSignature)
	}
	if sig.Algorithm != Algorithm {
		return sig, fmt.Errorf("%w: algorithm %q is not %s", ErrSignature, sig.Algorithm, Algorithm)
	}
	if raw, derr := hex.DecodeString(sig.KeyID); derr != nil || len(raw) != 16 || strings.ToLower(sig.KeyID) != sig.KeyID {
		return sig, fmt.Errorf("%w: it names no key", ErrSignature)
	}
	if raw, derr := base64.StdEncoding.DecodeString(sig.Sig); derr != nil || len(raw) != ed25519.SignatureSize {
		return sig, fmt.Errorf("%w: it is not an %s signature", ErrSignature, Algorithm)
	}
	return sig, nil
}

// Trust is whose plugins an ingester will run.  It comes out of the ingester's own
// configuration file and from nowhere else: nothing a webserver sends adds a key to it or
// switches the requirement off.
type Trust struct {
	// Keys are the keys a plugin may be signed with.
	Keys []PublicKey
	// AllowUnsigned accepts a plugin that no trusted key vouches for: one with no
	// signature, or one signed by a key that is not in Keys.  It makes whoever can upload
	// to the webserver the one who is trusted.
	AllowUnsigned bool
}

// Verdict is what Verify made of a plugin's signature.
type Verdict struct {
	// Trusted says a trusted key signed this plugin.  It is false for a plugin that was
	// accepted only because unsigned plugins are allowed, whether or not it carries a
	// signature.
	Trusted bool
	// KeyID is the key the signature names, whether or not it is trusted, and empty for a
	// plugin with no signature.
	KeyID string
}

// Verify decides whether a package may be run as far as its signature goes.
//
// A signature made by a trusted key over this manifest is accepted.  One that names a
// trusted key and does not verify is refused whatever AllowUnsigned says, because that is
// not an unsigned plugin, it is an altered one.  No signature, or a signature by a key
// that is not trusted, is refused unless AllowUnsigned is set.
func (t Trust) Verify(p Package) (v Verdict, err error) {
	if p.Signature == nil {
		if t.AllowUnsigned {
			return v, nil
		}
		return v, ErrUnsigned
	}
	sig, err := ParseSignature(p.Signature)
	if err != nil {
		return v, err
	}
	v.KeyID = sig.KeyID
	raw, _ := base64.StdEncoding.DecodeString(sig.Sig) // ParseSignature checked it
	for _, k := range t.Keys {
		if len(k) != ed25519.PublicKeySize || k.ID() != sig.KeyID {
			continue
		}
		if !ed25519.Verify(ed25519.PublicKey(k), signed(p.Manifest), raw) {
			return v, fmt.Errorf("%w (key %s)", ErrBadSignature, sig.KeyID)
		}
		v.Trusted = true
		return v, nil
	}
	if t.AllowUnsigned {
		return v, nil
	}
	return v, fmt.Errorf("%w (key %s)", ErrUnknownKey, sig.KeyID)
}
