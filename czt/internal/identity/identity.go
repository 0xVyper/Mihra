// Package identity holds the per-install Ed25519 key, the self-signed
// certificate derived from it, and the pubkey allowlist.
//
// There is no CA. A peer is who it is because it proved possession of a
// private key whose public half is pinned by the other side.
//
// The seed lives in secmem for the life of the process. Signing follows
// RFC 8032 directly over filippo.io/edwards25519 instead of
// crypto/ed25519: the standard library expands the key into a cache that
// stays on the heap until the next GC, and it requires the key slice to be
// heap memory at all. Here every expansion is a stack/heap temporary wiped
// before Sign returns.
package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"time"

	"filippo.io/edwards25519"

	"czt/internal/secmem"
)

const pemType = "PRIVATE KEY" // PKCS#8

// Key is an Ed25519 private key whose seed is in protected memory. It
// implements crypto.Signer for crypto/tls and crypto/x509.
type Key struct {
	seed *secmem.Buffer // 32 bytes
	pub  ed25519.PublicKey
}

func Generate() (*Key, error) {
	seed, err := secmem.New(ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, seed.Bytes()); err != nil {
		seed.Destroy()
		return nil, err
	}
	return fromSeed(seed)
}

// fromSeed derives the public key; the scalar is wiped before returning.
func fromSeed(seed *secmem.Buffer) (*Key, error) {
	h := sha512.Sum512(seed.Bytes())
	defer secmem.Zero(h[:])
	var s edwards25519.Scalar
	defer func() { s = edwards25519.Scalar{} }()
	if _, err := s.SetBytesWithClamping(h[:32]); err != nil {
		seed.Destroy()
		return nil, err
	}
	pub := new(edwards25519.Point).ScalarBaseMult(&s).Bytes()
	return &Key{seed: seed, pub: ed25519.PublicKey(pub)}, nil
}

// Save writes the key as PKCS#8 PEM with mode 0600, refusing to overwrite.
// The heap copies needed for encoding are wiped.
func (k *Key) Save(path string) error {
	full := make([]byte, ed25519.PrivateKeySize)
	defer secmem.Zero(full)
	copy(full, k.seed.Bytes())
	copy(full[ed25519.SeedSize:], k.pub)
	der, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(full))
	if err != nil {
		return err
	}
	defer secmem.Zero(der)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: pemType, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load parses the PEM file, moves the seed into protected memory and wipes
// every intermediate heap copy (file bytes, DER, parser output).
func Load(path string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer secmem.Zero(raw)
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != pemType {
		return nil, fmt.Errorf("identity: %s: not a PKCS#8 PEM private key", path)
	}
	defer secmem.Zero(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("identity: %s: %w", path, err)
	}
	heapKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity: %s: key is %T, want Ed25519", path, parsed)
	}
	defer secmem.Zero(heapKey)
	seed, err := secmem.New(ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	copy(seed.Bytes(), heapKey.Seed())
	return fromSeed(seed)
}

func (k *Key) Public() crypto.PublicKey     { return k.pub }
func (k *Key) PublicKey() ed25519.PublicKey { return k.pub }
func (k *Key) Mode() secmem.Mode            { return k.seed.Mode() }
func (k *Key) Close()                       { k.seed.Destroy() }

// Sign implements pure Ed25519 (RFC 8032 §5.1.6). opts must select the
// unhashed variant, which is all TLS 1.3 and X.509 use.
func (k *Key) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("identity: only pure Ed25519 is supported")
	}
	h := sha512.Sum512(k.seed.Bytes())
	defer secmem.Zero(h[:])
	var s, r, hk edwards25519.Scalar
	defer func() { s, r, hk = edwards25519.Scalar{}, edwards25519.Scalar{}, edwards25519.Scalar{} }()
	if _, err := s.SetBytesWithClamping(h[:32]); err != nil {
		return nil, err
	}
	prefix := h[32:]

	mh := sha512.New()
	mh.Write(prefix)
	mh.Write(message)
	rDigest := mh.Sum(nil)
	defer secmem.Zero(rDigest)
	if _, err := r.SetUniformBytes(rDigest); err != nil {
		return nil, err
	}
	R := new(edwards25519.Point).ScalarBaseMult(&r).Bytes()

	kh := sha512.New()
	kh.Write(R)
	kh.Write(k.pub)
	kh.Write(message)
	if _, err := hk.SetUniformBytes(kh.Sum(nil)); err != nil {
		return nil, err
	}
	S := new(edwards25519.Scalar).MultiplyAdd(&hk, &s, &r)

	sig := make([]byte, 0, ed25519.SignatureSize)
	sig = append(sig, R...)
	return append(sig, S.Bytes()...), nil
}

func Encode(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func Decode(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("identity: bad public key: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("identity: public key is %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// Certificate builds an in-memory self-signed leaf for k. Nothing in it is
// trusted by peers except the public key; validity and subject are filler
// required by TLS.
func Certificate(k *Key) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "czt"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.pub, k)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
}

// PeerKey extracts the Ed25519 key from a raw TLS leaf. Exactly one
// certificate is accepted: chains mean nothing without a CA.
func PeerKey(rawCerts [][]byte) (ed25519.PublicKey, error) {
	if len(rawCerts) != 1 {
		return nil, fmt.Errorf("identity: peer sent %d certificates, want 1", len(rawCerts))
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("identity: peer certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("identity: peer key is not Ed25519")
	}
	return pub, nil
}
