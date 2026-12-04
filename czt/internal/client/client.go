// Package client dials a pinned server and runs commands, one per QUIC
// stream, over a single connection.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"

	"github.com/quic-go/quic-go"

	"czt/internal/identity"
	"czt/internal/proto"
	"czt/internal/transport"
)

var ErrRejected = errors.New("server rejected request")

type Client struct {
	Key  *identity.Key
	Peer ed25519.PublicKey // pinned server key
	Addr string
}

// Session is one authenticated connection. Exec may be called concurrently;
// each call is its own stream.
type Session struct {
	conn *quic.Conn
}

func (c *Client) Dial(ctx context.Context) (*Session, error) {
	cert, err := identity.Certificate(c.Key)
	if err != nil {
		return nil, err
	}
	pin := func(pub ed25519.PublicKey) error {
		if !bytes.Equal(pub, c.Peer) {
			return errors.New("server key does not match pin")
		}
		return nil
	}
	conn, err := transport.Dial(ctx, c.Addr, transport.ClientTLS(cert, pin))
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	return &Session{conn: conn}, nil
}

func (s *Session) Close() error { return s.conn.CloseWithError(0, "") }

// Exec dials, runs one command and closes. For several commands on one
// connection use Dial and Session.Exec.
func (c *Client) Exec(ctx context.Context, req proto.ExecRequest, eio ExecIO) (int, error) {
	s, err := c.Dial(ctx)
	if err != nil {
		return -1, err
	}
	defer s.Close()
	return s.Exec(ctx, req, eio)
}

// ExecIO wires local streams to the remote process.
type ExecIO struct {
	Stdin  io.Reader // nil = no stdin; the stream is half-closed at once
	Stdout io.Writer
	Stderr io.Writer
	// Resize delivers new terminal sizes while a PTY session runs. Optional.
	Resize <-chan Size
	// Slash enables local slash commands on a PTY session: a line that
	// starts with '/' right after Enter is handled by the mod registry and
	// never reaches the remote shell. Requires req.PTY and a raw terminal.
	Slash bool
}

type Size struct{ Rows, Cols uint16 }

// Exec runs req on the server and returns the remote exit code.
func (s *Session) Exec(ctx context.Context, req proto.ExecRequest, eio ExecIO) (int, error) {
	body, err := req.Append(nil)
	if err != nil {
		return -1, err
	}
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return -1, err
	}
	defer st.CancelRead(0)
	out := proto.NewSyncWriter(st)
	if err := out.Frame(proto.TExec, body); err != nil {
		return -1, err
	}
	switch {
	case eio.Stdin == nil:
		st.Close()
	case eio.Slash && req.PTY:
		f := newSlashFilter(s, out, eio.Stdout)
		go pumpStdin(st, eio.Stdin, f.feed)
	default:
		go pumpStdin(st, eio.Stdin, func(p []byte) error { return out.Frame(proto.TStdin, p) })
	}
	if eio.Resize != nil {
		go func() {
			for sz := range eio.Resize {
				if out.Frame(proto.TWinch, proto.AppendWinch(nil, sz.Rows, sz.Cols)) != nil {
					return
				}
			}
		}()
	}

	var buf []byte
	for {
		typ, body, next, err := proto.ReadFrame(st, buf)
		buf = next
		if err != nil {
			if err == io.EOF {
				return -1, errors.New("stream closed before exit status")
			}
			return -1, err
		}
		switch typ {
		case proto.TStdout:
			if _, err := eio.Stdout.Write(body); err != nil {
				return -1, err
			}
		case proto.TStderr:
			if _, err := eio.Stderr.Write(body); err != nil {
				return -1, err
			}
		case proto.TExit:
			code, err := proto.ParseExit(body)
			if err != nil {
				return -1, err
			}
			return int(code), nil
		case proto.TError:
			return -1, fmt.Errorf("%w: %s", ErrRejected, body)
		default:
			return -1, fmt.Errorf("unexpected frame type %d", typ)
		}
	}
}

// pumpStdin feeds each chunk read from r to sink until EOF, then
// half-closes the stream. A sink error means the server stopped reading
// (process exited); stop quietly.
func pumpStdin(st *quic.Stream, r io.Reader, sink func([]byte) error) {
	buf := make([]byte, proto.Chunk)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if sink(buf[:n]) != nil {
				return
			}
		}
		if err != nil {
			st.Close()
			return
		}
	}
}
