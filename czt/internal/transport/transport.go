// Package transport configures QUIC + TLS 1.3 with mutual pubkey pinning.
//
// Both roles share one policy: TLS 1.3 only, hybrid X25519+ML-KEM-768 only
// (both ends are this binary, so no classical fallback), exactly one Ed25519
// leaf per side, 0-RTT disabled.
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"

	"czt/internal/identity"
)

const ALPN = "czt/1"

// Verifier decides whether a peer key may complete the handshake. It runs
// inside the TLS handshake, before any stream exists.
type Verifier func(peer ed25519.PublicKey) error

func base(cert tls.Certificate, verify Verifier) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:       []string{ALPN},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pub, err := identity.PeerKey(raw)
			if err != nil {
				return err
			}
			return verify(pub)
		},
	}
}

func ServerTLS(cert tls.Certificate, verify Verifier) *tls.Config {
	c := base(cert, verify)
	// RequireAnyClientCert: crypto/tls skips chain building; our
	// VerifyPeerCertificate is the whole policy.
	c.ClientAuth = tls.RequireAnyClientCert
	return c
}

func ClientTLS(cert tls.Certificate, verify Verifier) *tls.Config {
	c := base(cert, verify)
	// No CA to verify against; the pin in VerifyPeerCertificate replaces it.
	c.InsecureSkipVerify = true
	return c
}

func QUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  10 * time.Second,
		MaxIdleTimeout:        60 * time.Second,
		KeepAlivePeriod:       20 * time.Second,
		MaxIncomingUniStreams: -1, // protocol uses bidirectional streams only
		Allow0RTT:             false,
	}
}

func Listen(addr string, tlsConf *tls.Config) (*quic.Listener, error) {
	return quic.ListenAddr(addr, tlsConf, QUICConfig())
}

func Dial(ctx context.Context, addr string, tlsConf *tls.Config) (*quic.Conn, error) {
	return quic.DialAddr(ctx, addr, tlsConf, QUICConfig())
}

// PeerKey returns the authenticated key of the remote end of an established
// connection. The handshake already ran the Verifier on this same leaf.
func PeerKey(conn *quic.Conn) (ed25519.PublicKey, error) {
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) != 1 {
		return nil, fmt.Errorf("transport: %d peer certificates on live connection", len(certs))
	}
	pub, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("transport: peer key is not Ed25519")
	}
	return pub, nil
}
