package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"testing"
	"time"

	"czt/internal/identity"
)

func newIdentity(t *testing.T) (*identity.Key, tls.Certificate) {
	t.Helper()
	k, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	cert, err := identity.Certificate(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, cert
}

func pinTo(want ed25519.PublicKey) Verifier {
	return func(got ed25519.PublicKey) error {
		if !bytes.Equal(got, want) {
			return errors.New("pin mismatch")
		}
		return nil
	}
}

// handshake runs one client/server handshake over loopback plus a one-byte
// application round-trip, and returns the client-side error (nil on success)
// plus the negotiated key exchange. The round-trip matters: in TLS 1.3 the
// client finishes before the server has judged its certificate, so a
// rejection only surfaces on the first stream I/O.
func handshake(t *testing.T, serverVerify, clientVerify Verifier) (error, tls.CurveID) {
	t.Helper()
	srvKey, srvCert := newIdentity(t)
	cliKey, cliCert := newIdentity(t)
	if serverVerify == nil {
		serverVerify = pinTo(cliKey.PublicKey())
	}
	if clientVerify == nil {
		clientVerify = pinTo(srvKey.PublicKey())
	}
	ln, err := Listen("127.0.0.1:0", ServerTLS(srvCert, serverVerify))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer c.CloseWithError(0, "")
		st, err := c.AcceptStream(ctx)
		if err != nil {
			return
		}
		var b [1]byte
		if _, err := st.Read(b[:]); err == nil {
			st.Write(b[:])
		}
		<-done
	}()
	conn, err := Dial(ctx, ln.Addr().String(), ClientTLS(cliCert, clientVerify))
	if err != nil {
		return err, 0
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err, 0
	}
	if _, err := st.Write([]byte{42}); err != nil {
		return err, 0
	}
	var b [1]byte
	st.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := st.Read(b[:]); err != nil {
		return err, 0
	}
	return nil, conn.ConnectionState().TLS.CurveID
}

func TestHandshakeUsesHybridPQ(t *testing.T) {
	err, kex := handshake(t, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if kex != tls.X25519MLKEM768 {
		t.Fatalf("key exchange = %v, want X25519MLKEM768", kex)
	}
}

func TestServerRejectsUnpinnedClient(t *testing.T) {
	reject := func(ed25519.PublicKey) error { return errors.New("unknown peer") }
	if err, _ := handshake(t, reject, nil); err == nil {
		t.Fatal("handshake succeeded with a client the server does not know")
	}
}

func TestClientRejectsUnpinnedServer(t *testing.T) {
	other, _ := identity.Generate()
	defer other.Close()
	if err, _ := handshake(t, nil, pinTo(other.PublicKey())); err == nil {
		t.Fatal("handshake succeeded against a server with the wrong key")
	}
}
