package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// The hand-rolled signer must be bit-identical to crypto/ed25519 (Ed25519
// is deterministic) and round-trip through PKCS#8 so keys made by either
// side interoperate.
func TestSignMatchesStdlib(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := k.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	block, _ := pem.Decode(raw)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	std := parsed.(ed25519.PrivateKey)
	if !bytes.Equal(std.Public().(ed25519.PublicKey), k.PublicKey()) {
		t.Fatal("public key differs from stdlib derivation")
	}
	for _, n := range []int{0, 1, 63, 64, 65, 1000} {
		msg := make([]byte, n)
		rand.Read(msg)
		ours, err := k.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours, ed25519.Sign(std, msg)) {
			t.Fatalf("signature differs from stdlib for len %d", n)
		}
		if !ed25519.Verify(k.PublicKey(), msg, ours) {
			t.Fatalf("stdlib rejects our signature for len %d", n)
		}
	}
	if _, err := k.Sign(nil, []byte("x"), crypto.SHA512); err == nil {
		t.Fatal("accepted Ed25519ph")
	}
}

func TestLoadRoundTrip(t *testing.T) {
	k, _ := Generate()
	defer k.Close()
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := k.Save(path); err != nil {
		t.Fatal(err)
	}
	if err := k.Save(path); err == nil {
		t.Fatal("Save overwrote an existing key")
	}
	l, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !bytes.Equal(l.PublicKey(), k.PublicKey()) {
		t.Fatal("loaded key differs")
	}
	a, _ := k.Sign(nil, []byte("m"), crypto.Hash(0))
	b, _ := l.Sign(nil, []byte("m"), crypto.Hash(0))
	if !bytes.Equal(a, b) {
		t.Fatal("loaded key signs differently")
	}
}
