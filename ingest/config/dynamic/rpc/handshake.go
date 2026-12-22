/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
package rpc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"uuid"

	"github.com/gravwell/gravwell/v4/ingest/config/dynamic/identity"
)

// Every label carries the protocol version, so nothing signed or derived for one version
// is ever accepted by another.  The two signature labels keep the directions distinct: a
// server's signature can never stand in for a client's.
const (
	transcriptLabel = `gravwell dynamic rpc transcript v1`
	serverSigLabel  = `gravwell dynamic rpc server signature v1`
	clientSigLabel  = `gravwell dynamic rpc client signature v1`

	// four keys from one secret, a pair for the rest of the handshake and a pair for the
	// session, one of each per direction so nothing sealed one way opens the other way
	hsClientKeyLabel = `gravwell dynamic rpc handshake client to server key v1`
	hsServerKeyLabel = `gravwell dynamic rpc handshake server to client key v1`
	clientKeyLabel   = `gravwell dynamic rpc client to server key v1`
	serverKeyLabel   = `gravwell dynamic rpc server to client key v1`

	keyLen = 32 // AES-256
)

// keyShare is one side's contribution to the session secret.  A client sends an X25519
// public key and an ML-KEM-768 encapsulation key; a server answers with its own X25519
// public key and the ML-KEM ciphertext for the client's key.
type keyShare struct {
	X25519 []byte
	MLKEM  []byte
}

// clientHello opens the handshake.  It says nothing about who the client is.
type clientHello struct {
	Version int
	Nonce   []byte
	Share   keyShare
}

// serverChallenge answers a hello with the server's nonce and key share, its certificate,
// and its signature over the transcript to that point.
type serverChallenge struct {
	Version     int
	Nonce       []byte
	Share       keyShare
	Certificate []byte
	Signature   []byte
}

// clientResponse carries a clientIdentity sealed under the handshake key, so who the
// client is does not cross the wire in the clear.
type clientResponse struct {
	Sealed []byte
}

// clientIdentity is what a client proves and what it states.  The certificate and the
// signature are proof of the credential.  ID and Class are a statement, covered by the
// signature so they cannot be altered, and no more than that.
type clientIdentity struct {
	Certificate []byte
	ID          uuid.UUID `json:",omitzero"`
	Class       string    `json:",omitempty"`
	Signature   []byte
}

// authResult is the server's verdict.  A rejected client is told only that it failed,
// never which part of the handshake was wrong.
type authResult struct {
	OK    bool
	Error string `json:",omitempty"`
	// Sealed is set on an acceptance only: the transcript hash under the server's
	// handshake key, which shows the acceptance came from the end that derived the keys.
	Sealed []byte `json:",omitempty"`
}

// Peer is what a server knows about a client once its certificate and signature have
// checked out.  Credential and Fingerprint are proven.  ID and Class are what the client
// stated, see the package documentation.
type Peer struct {
	Credential  uuid.UUID
	Fingerprint string
	ID          uuid.UUID
	Class       string
	Certificate *x509.Certificate
}

// transcript is the running hash both sides keep of the handshake.
type transcript struct {
	h hash.Hash
}

func newTranscript() *transcript {
	t := &transcript{h: sha256.New()}
	writeChunk(t.h, []byte(transcriptLabel))
	return t
}

func (t *transcript) add(chunks ...[]byte) {
	for _, c := range chunks {
		writeChunk(t.h, c)
	}
}

func (t *transcript) addHello(h clientHello) {
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(h.Version))
	t.add(v[:], h.Nonce, h.Share.X25519, h.Share.MLKEM)
}

func (t *transcript) addChallenge(sc serverChallenge) {
	var v [8]byte
	binary.BigEndian.PutUint64(v[:], uint64(sc.Version))
	t.add(v[:], sc.Nonce, sc.Share.X25519, sc.Share.MLKEM, sc.Certificate)
}

// sum is the hash so far.  It does not disturb the running state.
func (t *transcript) sum() []byte { return t.h.Sum(nil) }

// signed is the message a signature is made over: its direction's label and a transcript
// hash, length prefixed like everything else.
func signed(label string, sum []byte) []byte {
	h := sha256.New()
	writeChunk(h, []byte(label))
	writeChunk(h, sum)
	return h.Sum(nil)
}

// handshakeKeys are everything derived from the shared secret.
type handshakeKeys struct {
	hsClient, hsServer cipher.AEAD // rest of the handshake
	client, server     cipher.AEAD // the session
}

// deriveKeys turns the two shared secrets into the four keys.  The transcript hash salts
// the extraction, so the keys are bound to both nonces, both key shares and the server's
// certificate.
func deriveKeys(x25519Secret, mlkemSecret, transcriptSum []byte) (k handshakeKeys, err error) {
	secret := make([]byte, 0, len(x25519Secret)+len(mlkemSecret))
	secret = append(append(secret, x25519Secret...), mlkemSecret...)
	var prk []byte
	if prk, err = hkdf.Extract(sha256.New, secret, transcriptSum); err != nil {
		return
	}
	for _, d := range []struct {
		label string
		dst   *cipher.AEAD
	}{
		{hsClientKeyLabel, &k.hsClient}, {hsServerKeyLabel, &k.hsServer},
		{clientKeyLabel, &k.client}, {serverKeyLabel, &k.server},
	} {
		var key []byte
		if key, err = hkdf.Expand(sha256.New, prk, d.label, keyLen); err != nil {
			return
		}
		var blk cipher.Block
		if blk, err = aes.NewCipher(key); err != nil {
			return
		}
		if *d.dst, err = cipher.NewGCM(blk); err != nil {
			return
		}
	}
	return
}

// session returns the session ciphers from one end's point of view.
func (k handshakeKeys) session(client bool) sessionKeys {
	if client {
		return sessionKeys{send: k.client, recv: k.server}
	}
	return sessionKeys{send: k.server, recv: k.client}
}

// clientShare is the private half of what a client offers in its hello.
type clientShare struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

func newClientShare() (cs clientShare, pub keyShare, err error) {
	if cs.x25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return
	}
	if cs.mlkem, err = mlkem.GenerateKey768(); err != nil {
		return
	}
	pub = keyShare{X25519: cs.x25519.PublicKey().Bytes(), MLKEM: cs.mlkem.EncapsulationKey().Bytes()}
	return
}

// secrets completes the exchange on the client with the server's share.
func (cs clientShare) secrets(srv keyShare) (x, m []byte, err error) {
	var peer *ecdh.PublicKey
	if peer, err = ecdh.X25519().NewPublicKey(srv.X25519); err != nil {
		return nil, nil, ErrBadKeyShare
	}
	if x, err = cs.x25519.ECDH(peer); err != nil {
		return nil, nil, ErrBadKeyShare
	}
	if m, err = cs.mlkem.Decapsulate(srv.MLKEM); err != nil {
		return nil, nil, ErrBadKeyShare
	}
	return
}

// answerShare completes the exchange on the server: it produces the share to send back
// and the two secrets.
func answerShare(cli keyShare) (pub keyShare, x, m []byte, err error) {
	var peer *ecdh.PublicKey
	if peer, err = ecdh.X25519().NewPublicKey(cli.X25519); err != nil {
		err = ErrBadKeyShare
		return
	}
	var ek *mlkem.EncapsulationKey768
	if ek, err = mlkem.NewEncapsulationKey768(cli.MLKEM); err != nil {
		err = ErrBadKeyShare
		return
	}
	var priv *ecdh.PrivateKey
	if priv, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return
	}
	if x, err = priv.ECDH(peer); err != nil {
		err = ErrBadKeyShare
		return
	}
	var ct []byte
	m, ct = ek.Encapsulate()
	pub = keyShare{X25519: priv.PublicKey().Bytes(), MLKEM: ct}
	return
}

// the handshake seals exactly one message in each direction, so a fixed nonce under each
// direction's handshake key is used once
var handshakeNonce = make([]byte, 12)

func sealHandshake(key cipher.AEAD, v any, aad []byte) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return key.Seal(nil, handshakeNonce, body, aad), nil
}

func openHandshake(key cipher.AEAD, sealed, aad []byte, v any) error {
	body, err := key.Open(nil, handshakeNonce, sealed, aad)
	if err != nil {
		return ErrAuthFailed
	}
	return json.Unmarshal(body, v)
}

// identitySum is the transcript hash a client signs: the handshake to the challenge, the
// server's signature, and everything the client says about itself.
func identitySum(challengeSum, serverSig []byte, ci clientIdentity) []byte {
	h := sha256.New()
	writeChunk(h, challengeSum)
	writeChunk(h, serverSig)
	writeChunk(h, ci.Certificate)
	writeChunk(h, ci.ID[:])
	writeChunk(h, []byte(ci.Class))
	return h.Sum(nil)
}

// verifySignature checks an ML-DSA signature made with a certificate's key.
func verifySignature(cert *x509.Certificate, msg, sig []byte) error {
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("certificate key is a %T, not %s", cert.PublicKey, identity.Algorithm)
	}
	return mldsa.Verify(pub, msg, sig, nil)
}

// sameSum compares two transcript hashes.  They are not secret, this is a plain compare.
func sameSum(a, b []byte) bool { return bytes.Equal(a, b) }
