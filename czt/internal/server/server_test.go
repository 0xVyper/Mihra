package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"czt/internal/client"
	"czt/internal/identity"
	"czt/internal/proto"
	"czt/internal/transport"
)

// startServer runs a server on loopback whose allowlist grants the returned
// client every command, and returns the connected client.
func startServer(t *testing.T) *client.Client {
	t.Helper()
	srvKey, _ := identity.Generate()
	cliKey, _ := identity.Generate()
	t.Cleanup(func() { srvKey.Close(); cliKey.Close() })
	allow := filepath.Join(t.TempDir(), "allow")
	line := identity.Encode(cliKey.PublicKey()) + " cmd=* # test\n"
	if err := os.WriteFile(allow, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{
		Key:            srvKey,
		Allowlist:      allow,
		DefaultTimeout: 5 * time.Second,
		MaxTimeout:     10 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tlsConf, err := s.TLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := transport.Listen("127.0.0.1:0", tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); ln.Close() })
	go s.Serve(ctx, ln)
	return &client.Client{
		Key:  cliKey,
		Peer: srvKey.PublicKey(),
		Addr: ln.Addr().String(),
	}
}

func TestExecPipes(t *testing.T) {
	c := startServer(t)
	var stdout, stderr bytes.Buffer
	code, err := c.Exec(context.Background(),
		proto.ExecRequest{Argv: []string{"/bin/sh", "-c", "cat; echo err >&2; exit 3"}},
		client.ExecIO{Stdin: strings.NewReader("via stdin\n"), Stdout: &stdout, Stderr: &stderr})
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || stdout.String() != "via stdin\n" || stderr.String() != "err\n" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestExecPTY(t *testing.T) {
	c := startServer(t)
	resize := make(chan client.Size, 1)
	pr, pw := io.Pipe()
	go func() {
		// Wait for the first size to be echoed, then resize and ask again.
		pw.Write([]byte("stty size\n"))
		time.Sleep(300 * time.Millisecond)
		resize <- client.Size{Rows: 50, Cols: 120}
		time.Sleep(300 * time.Millisecond)
		pw.Write([]byte("stty size; echo TERM=$TERM; exit 7\n"))
	}()
	var out bytes.Buffer
	code, err := c.Exec(context.Background(),
		proto.ExecRequest{Argv: []string{"/bin/sh"}, PTY: true, Rows: 30, Cols: 100, Term: "vt100"},
		client.ExecIO{Stdin: pr, Stdout: &out, Stderr: io.Discard, Resize: resize})
	if err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if code != 7 {
		t.Fatalf("code=%d out=%q", code, got)
	}
	for _, want := range []string{"30 100\r\n", "50 120\r\n", "TERM=vt100\r\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q:\n%q", want, got)
		}
	}
}

func TestExecTimeoutKillsSession(t *testing.T) {
	c := startServer(t)
	start := time.Now()
	_, err := c.Exec(context.Background(),
		proto.ExecRequest{Argv: []string{"/bin/sh", "-c", "sleep 30"}, Timeout: 500 * time.Millisecond, PTY: true, Rows: 1, Cols: 1},
		client.ExecIO{Stdout: io.Discard, Stderr: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("err = %v, want timeout rejection", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("timeout took %v; process group not killed", time.Since(start))
	}
}
