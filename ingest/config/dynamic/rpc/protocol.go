/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
// Package rpc implements the websocket transport that a dynamic ingester uses to talk to
// a Gravwell webserver.  A client dials the route handler, both ends prove who they are
// with certificates, and the connection is then used for RPC in either direction with
// every frame encrypted.
//
// # Authentication
//
// Nothing is shared between hosts.  A webserver keeps an ingester certificate authority,
// see the identity package.  An ingester holds a credential that authority issued, and the
// webserver holds a certificate from the same authority.  The handshake is four messages:
//
//	C -> S  clientHello     version, client nonce, the client's key shares
//	S -> C  serverChallenge server nonce, the server's key shares, its certificate, and
//	                        its signature over everything so far
//	C -> S  clientResponse  encrypted: the client's certificate, the UUID and class it
//	                        states, and its signature over everything so far
//	S -> C  authResult      accepted or not, and when accepted a confirmation only the
//	                        holder of the session keys could have produced
//
// The server proves itself first, so a client that has been pointed at an impostor never
// sends its certificate or anything else about itself.  The client checks the server's
// certificate against the authority certificates in its own credential file, which is
// what authenticates the webserver whether or not TLS does.
//
// Both signatures cover both nonces and both sides' key shares, which are fresh for every
// connection, so a signature is worthless on any other connection and neither side's can
// be passed off as the other's.
//
// # What a certificate proves
//
// A credential is shared: any number of ingesters hold the same one.  The certificate
// proves which credential a client holds and nothing more.  The UUID and class are what
// the client says they are, bound into its signature so that they cannot be changed
// afterwards, and a server must treat them as a claim made by some holder of that
// credential.  Access is decided by the credential, see Session.Credential.
//
// # Keys and frames
//
// The key shares are an X25519 exchange and an ML-KEM-768 encapsulation, and the session
// keys are derived from both.  A connection recorded today stays private unless both are
// broken, which is the point of pairing a post-quantum exchange with a classical one: the
// certificates are ML-DSA-65, and signatures that cannot be forged later are little use
// if the traffic they protected can be decrypted later.
//
// From the shared secret come four keys: one per direction for the rest of the handshake
// and one per direction for the session.  Every frame after the handshake is sealed with
// AES-256-GCM under its direction's key, with a sequence number that the receiver insists
// on, so a frame cannot be read, altered, injected, replayed, reordered, or moved to the
// other direction or to another connection.
//
// An endpoint in the path, a proxy that terminates TLS or anything on a plain ws://
// connection, can cut a session off.  It cannot read it and cannot say anything in it.
//
// # What this does not protect against
//
// Whoever holds a credential file is that credential, for as long as the webserver goes
// on accepting it.  The file has to be kept the way any private key is, and a credential
// that may have been copied is regenerated on the webserver, which stops the old file
// working at once.
package rpc

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"unicode/utf8"
)

const (
	// ProtocolVersion is the wire version.  A mismatch is refused at the hello rather
	// than risking a subtly different handshake on either side.
	ProtocolVersion int = 1

	// DefaultPath is the route the handler is expected to be mounted on.
	DefaultPath string = `/api/dynamic/rpc` // TODO FIXME - figure out where this should actually live

	// MethodPing is answered by both ends automatically and is how liveness is checked.
	// The websocket library in use here does not expose ping control frames, so this
	// stands in for them.
	MethodPing string = `ping`

	// nonceLen is the size of each side's nonce.  Both are required to be exactly this
	// long, a short nonce from a peer is a protocol violation rather than something to
	// accommodate.
	nonceLen int = 32

	// frameSeqLen is the sequence number in front of every frame, sent in the clear and
	// authenticated with the body.
	frameSeqLen int = 8

	// handshakeMaxPayload caps each handshake message.  The largest carries an ML-DSA-65
	// certificate and signature, about nine kilobytes before encoding, and the server
	// reads the hello before anyone has proven anything, so the session's limit, sized
	// for configurations, would let any peer that can reach the route make it buffer and
	// decode megabytes per connection.  It is fixed: a session limit configured smaller
	// than a certificate must not make the handshake impossible.
	handshakeMaxPayload int = 32 * 1024

	// maxClassLen bounds the class a client states.  It is a short label.
	maxClassLen int = 256
)

// MaxClassLen is the longest class a client may state, in bytes.
const MaxClassLen = maxClassLen

// ValidClass reports whether a class can be stated in a handshake.
//
// It has to be valid UTF-8 as well as short.  The class is signed as the bytes the client
// holds and then travels as a JSON string, and JSON replaces any byte that is not valid
// UTF-8.  The server would then check the signature against a class the client never
// signed, and a client with a perfectly good credential would be told that authentication
// failed, with nothing pointing at the class.  Refusing it here, as a configuration
// mistake, is the answer that can be acted on.
func ValidClass(class string) error {
	if len(class) > maxClassLen {
		return fmt.Errorf("class is longer than %d bytes", maxClassLen)
	} else if !utf8.ValidString(class) {
		return errors.New("class is not valid UTF-8")
	}
	return nil
}

var (
	ErrBadVersion      = errors.New("unsupported protocol version")
	ErrBadNonce        = errors.New("invalid nonce")
	ErrBadKeyShare     = errors.New("invalid key share")
	ErrAuthFailed      = errors.New("authentication failed")
	ErrNoCredential    = errors.New("no usable credential")
	ErrNoIdentity      = errors.New("no usable webserver identity")
	ErrEmptyMethod     = errors.New("empty method name")
	ErrUnknownMethod   = errors.New("unknown method")
	ErrSessionClosed   = errors.New("session is closed")
	ErrDuplicateMethod = errors.New("method already registered")
	ErrBadFrame        = errors.New("frame failed authentication")
)

// sessionKeys are the two ciphers a session seals its frames with.  send is for this
// end's direction and recv the peer's, so the two ends hold the same pair the other way
// around.
type sessionKeys struct {
	send, recv cipher.AEAD
}

// frameNonce is the AEAD nonce for a sequence number.  A key is used in one direction of
// one connection and the sequence number never repeats within it, so neither does this.
func frameNonce(seq uint64) []byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n[:]
}

// sealFrame encrypts a frame body under its sequence number, which goes in front in the
// clear and is authenticated with it.
func sealFrame(key cipher.AEAD, seq uint64, body []byte) []byte {
	out := make([]byte, frameSeqLen, frameSeqLen+len(body)+key.Overhead())
	binary.BigEndian.PutUint64(out, seq)
	return key.Seal(out, frameNonce(seq), body, out[:frameSeqLen])
}

// openFrame checks a frame against the sequence number it has to carry and returns its
// body.  Any frame that is short, out of order or does not authenticate is refused the
// same way, there is nothing to learn from which check it failed.
func openFrame(key cipher.AEAD, seq uint64, frame []byte) (body []byte, err error) {
	if len(frame) < frameSeqLen+key.Overhead() {
		return nil, ErrBadFrame
	}
	if binary.BigEndian.Uint64(frame[:frameSeqLen]) != seq {
		return nil, ErrBadFrame
	}
	if body, err = key.Open(nil, frameNonce(seq), frame[frameSeqLen:], frame[:frameSeqLen]); err != nil {
		return nil, ErrBadFrame
	}
	return body, nil
}

// writeChunk writes a length prefixed chunk into a hash.  hash.Hash never returns an
// error from Write, so there is nothing to check.
func writeChunk(h hash.Hash, b []byte) {
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(b)))
	h.Write(l[:])
	h.Write(b)
}

// newNonce returns a fresh nonce.  A failure here means the system entropy source is
// broken, which is fatal to the handshake rather than something to work around.
func newNonce() (b []byte, err error) {
	b = make([]byte, nonceLen)
	if _, err = rand.Read(b); err != nil {
		err = fmt.Errorf("failed to generate nonce %w", err)
		b = nil
	}
	return
}

// validNonce reports whether a peer supplied nonce is the right size.
func validNonce(b []byte) bool {
	return len(b) == nonceLen
}

// msgType distinguishes the two things that travel over an authenticated session.
type msgType uint8

const (
	msgRequest  msgType = 1
	msgResponse msgType = 2
)

// message is the RPC envelope.  Requests and responses share one envelope because the
// session is symmetric, either end may call the other.
type message struct {
	Type   msgType
	ID     uint64
	Method string          `json:",omitempty"`
	Params json.RawMessage `json:",omitempty"`
	Error  string          `json:",omitempty"`
	Result json.RawMessage `json:",omitempty"`
}

// RemoteError is returned by Call when the peer ran the method and the method failed.
// It is distinct from a transport error so that a caller can tell "the other end said no"
// apart from "the other end is gone".
type RemoteError struct {
	Method  string
	Message string
}

func (re RemoteError) Error() string {
	return fmt.Sprintf("remote method %s failed: %s", re.Method, re.Message)
}
