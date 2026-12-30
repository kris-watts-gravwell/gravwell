/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/
// Package identity holds the keys and certificates dynamic ingester configuration
// authenticates with.
//
// A webserver keeps an ingester certificate authority.  With it an operator generates
// named credentials: each is an ML-DSA-65 key and a certificate the authority signed, and
// is handed out as one PEM file that any number of ingesters may share.  The webserver
// holds a certificate from the same authority, so an ingester checks the webserver against
// the authority certificate that came in its credential file and the webserver checks the
// ingester's credential against the authority it keeps.
//
// Nothing here expires.  A credential stops working when the webserver that issued it
// stops accepting its certificate, which is a decision the webserver makes against its own
// records on every connection, see rpc.ServerConfig.VerifyPeer.
//
// Nothing here depends on a clock either.  A certificate's dates say nothing about whether
// it is good, so they are never compared with the time on the host that checks it: an
// ingester whose clock is wrong is still an ingester that holds its credential.
package identity

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
	"uuid"
)

const (
	// Algorithm names the signature scheme every key and certificate here uses.
	Algorithm = `ML-DSA-65`

	// the URI a certificate carries in its subject alternative names says what it is for
	// and which credential or webserver it belongs to
	credentialURN = `urn:gravwell:ingester-credential:`
	serverURN     = `urn:gravwell:webserver:`

	pemKey  = `PRIVATE KEY`
	pemCert = `CERTIFICATE`
)

var (
	ErrNoKey         = errors.New("credential has no private key")
	ErrNoCertificate = errors.New("credential has no certificate")
	ErrNoAuthority   = errors.New("credential carries no authority certificate")
	ErrWrongKey      = errors.New("the private key does not belong to the certificate")
	ErrNotCredential = errors.New("certificate is not an ingester credential")
	ErrNotServer     = errors.New("certificate is not a webserver certificate")
	ErrUntrusted     = errors.New("certificate was not issued by a trusted authority")
)

// noExpiry is the date X.509 reserves for a certificate with no well defined expiry.
var noExpiry = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// validFrom is the start date every certificate here carries.  It is fixed, and long past,
// so it does not record the clock of the host that issued the certificate and no clock
// that checks one can be behind it.  A build from before verify stopped consulting the
// clock accepts it too.
var validFrom = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// Credential is a private key, the certificate issued for it, and the authority
// certificates its holder trusts.  An ingester's credential and a webserver's identity are
// both one of these; what tells them apart is what the certificate says it is for.
type Credential struct {
	Key         *mldsa.PrivateKey
	Certificate *x509.Certificate
	Roots       []*x509.Certificate
}

// Fingerprint is the SHA-256 of a certificate, in lowercase hex.  It is what an operator
// compares and what a webserver records to know which certificate is current.
func Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ``
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Fingerprint is the fingerprint of the credential's own certificate.
func (c *Credential) Fingerprint() string {
	if c == nil {
		return ``
	}
	return Fingerprint(c.Certificate)
}

// Validate checks that a credential is complete and that its key is the one its
// certificate was issued for.
func (c *Credential) Validate() error {
	if c == nil || c.Key == nil {
		return ErrNoKey
	} else if c.Certificate == nil {
		return ErrNoCertificate
	} else if len(c.Roots) == 0 {
		return ErrNoAuthority
	}
	pub, ok := c.Certificate.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: certificate key is a %T, not %s", ErrWrongKey, c.Certificate.PublicKey, Algorithm)
	} else if !pub.Equal(c.Key.Public()) {
		return ErrWrongKey
	}
	return nil
}

// PEM renders the credential as the file an operator downloads: the private key, the
// certificate, then the authority certificates.
func (c *Credential) PEM() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(c.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the private key %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: pemKey, Bytes: der})
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: c.Certificate.Raw})...)
	for _, r := range c.Roots {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: r.Raw})...)
	}
	return out, nil
}

// Parse reads a credential file.  The first certificate is the credential's own and every
// one after it is an authority the holder trusts.
func Parse(data []byte) (*Credential, error) {
	var c Credential
	for {
		var blk *pem.Block
		if blk, data = pem.Decode(data); blk == nil {
			break
		}
		switch blk.Type {
		case pemKey:
			if c.Key != nil {
				return nil, errors.New("credential holds more than one private key")
			}
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse the private key %w", err)
			}
			mk, ok := k.(*mldsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("private key is a %T, not %s", k, Algorithm)
			}
			c.Key = mk
		case pemCert:
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse a certificate %w", err)
			}
			if c.Certificate == nil {
				c.Certificate = cert
			} else {
				c.Roots = append(c.Roots, cert)
			}
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// CredentialID is the ID of the credential a certificate was issued for.
func CredentialID(cert *x509.Certificate) (uuid.UUID, error) {
	return idFrom(cert, credentialURN, ErrNotCredential)
}

// ServerID is the ID of the webserver a certificate was issued for.
func ServerID(cert *x509.Certificate) (uuid.UUID, error) {
	return idFrom(cert, serverURN, ErrNotServer)
}

func idFrom(cert *x509.Certificate, urn string, miss error) (id uuid.UUID, err error) {
	if cert == nil {
		return id, miss
	}
	for _, u := range cert.URIs {
		if s := u.String(); strings.HasPrefix(s, urn) {
			if id, err = uuid.Parse(strings.TrimPrefix(s, urn)); err != nil {
				return id, fmt.Errorf("%w: %w", miss, err)
			}
			return id, nil
		}
	}
	return id, miss
}

// VerifyCredential checks that a certificate is an ingester credential issued by one of
// the given authorities and returns the ID of the credential.  Whether that credential is
// still current, or revoked, is for the caller's records to say.
func VerifyCredential(cert *x509.Certificate, roots []*x509.Certificate) (uuid.UUID, error) {
	id, err := CredentialID(cert)
	if err != nil {
		return id, err
	}
	return id, verify(cert, roots, x509.ExtKeyUsageClientAuth)
}

// VerifyServer checks that a certificate is a webserver certificate issued by one of the
// given authorities.
func VerifyServer(cert *x509.Certificate, roots []*x509.Certificate) error {
	if _, err := ServerID(cert); err != nil {
		return err
	}
	return verify(cert, roots, x509.ExtKeyUsageServerAuth)
}

func verify(cert *x509.Certificate, roots []*x509.Certificate, usage x509.ExtKeyUsage) error {
	if _, ok := cert.PublicKey.(*mldsa.PublicKey); !ok {
		return fmt.Errorf("%w: certificate key is not %s", ErrUntrusted, Algorithm)
	}
	// The chain is checked as of a moment every certificate in it had begun by, never as
	// of now: left to itself Verify compares the dates with this host's clock, and a host
	// whose clock is behind then refuses a good certificate as not yet valid.  The dates
	// are not what makes a certificate good here, see the package documentation.
	pool := x509.NewCertPool()
	at := cert.NotBefore
	for _, r := range roots {
		pool.AddCert(r)
		if r.NotBefore.After(at) {
			at = r.NotBefore
		}
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{usage}, CurrentTime: at}); err != nil {
		return fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	return nil
}

// Authority is an ingester certificate authority: the key that signs credentials and
// webserver certificates, and its own certificate.
type Authority struct {
	key  *mldsa.PrivateKey
	cert *x509.Certificate
}

// NewAuthority generates a certificate authority.
func NewAuthority() (*Authority, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("failed to generate the authority key %w", err)
	}
	tpl, err := template(`Gravwell ingester authority`)
	if err != nil {
		return nil, err
	}
	tpl.IsCA = true
	tpl.BasicConstraintsValid = true
	tpl.MaxPathLenZero = true
	tpl.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("failed to sign the authority certificate %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Authority{key: key, cert: cert}, nil
}

// LoadAuthority reads an authority back from the PEM that Authority.PEM produced.
func LoadAuthority(data []byte) (*Authority, error) {
	var a Authority
	for {
		var blk *pem.Block
		if blk, data = pem.Decode(data); blk == nil {
			break
		}
		switch blk.Type {
		case pemKey:
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse the authority key %w", err)
			}
			mk, ok := k.(*mldsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("authority key is a %T, not %s", k, Algorithm)
			}
			a.key = mk
		case pemCert:
			cert, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse the authority certificate %w", err)
			}
			a.cert = cert
		}
	}
	if a.key == nil {
		return nil, ErrNoKey
	} else if a.cert == nil {
		return nil, ErrNoCertificate
	}
	if pub, ok := a.cert.PublicKey.(*mldsa.PublicKey); !ok || !pub.Equal(a.key.Public()) {
		return nil, ErrWrongKey
	} else if !a.cert.IsCA {
		return nil, errors.New("certificate is not an authority certificate")
	}
	return &a, nil
}

// PEM renders the authority, private key included, for a webserver to keep.  It is the
// one secret in this package that is stored: whoever holds it can issue credentials.
func (a *Authority) PEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the authority key %w", err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: pemKey, Bytes: der})
	return append(out, pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: a.cert.Raw})...), nil
}

// Certificate is the authority's own certificate, which is public.
func (a *Authority) Certificate() *x509.Certificate { return a.cert }

// CertificatePEM is the authority's certificate as PEM, never the key.
func (a *Authority) CertificatePEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemCert, Bytes: a.cert.Raw})
}

// Fingerprint is the fingerprint of the authority's certificate.
func (a *Authority) Fingerprint() string { return Fingerprint(a.cert) }

// IssueCredential generates a new key and a certificate for the credential with the given
// ID.  The key is returned in the credential and kept nowhere else, so the caller hands it
// to the operator once and records only the certificate's fingerprint.
func (a *Authority) IssueCredential(id uuid.UUID) (*Credential, error) {
	if id == uuid.Nil() {
		return nil, errors.New("credential has no ID")
	}
	return a.issue(`Gravwell ingester credential `+id.String(), credentialURN+id.String(), x509.ExtKeyUsageClientAuth)
}

// IssueServer generates a key and certificate for a webserver, which is what it proves
// itself to ingesters with.
func (a *Authority) IssueServer(id uuid.UUID) (*Credential, error) {
	if id == uuid.Nil() {
		return nil, errors.New("webserver has no ID")
	}
	return a.issue(`Gravwell webserver `+id.String(), serverURN+id.String(), x509.ExtKeyUsageServerAuth)
}

func (a *Authority) issue(name, urn string, usage x509.ExtKeyUsage) (*Credential, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("failed to generate a key %w", err)
	}
	u, err := url.Parse(urn)
	if err != nil {
		return nil, err
	}
	tpl, err := template(name)
	if err != nil {
		return nil, err
	}
	tpl.URIs = []*url.URL{u}
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, key.Public(), a.key)
	if err != nil {
		return nil, fmt.Errorf("failed to sign a certificate %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Credential{Key: key, Certificate: cert, Roots: []*x509.Certificate{a.cert}}, nil
}

// template is what every certificate here starts from: a random serial, a fixed start and
// no expiry.
func template(name string) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, fmt.Errorf("failed to generate a serial number %w", err)
	}
	return &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    validFrom,
		NotAfter:     noExpiry,
	}, nil
}
