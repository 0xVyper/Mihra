// Package server accepts pinned mTLS QUIC connections and runs authorized
// commands, one per stream.
//
// Authorization happens twice from a fresh read of the allowlist: at the
// handshake (is this key known?) and at each exec request (may this key run
// this path?). Deleting a line revokes without restart.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"czt/internal/identity"
	"czt/internal/proto"
	"czt/internal/secmem"
	"czt/internal/transport"
)

const (
	codeDone     quic.StreamErrorCode = 0
	codeProtocol quic.StreamErrorCode = 1

	appProtocol quic.ApplicationErrorCode = 1

	firstFrameTimeout = 10 * time.Second
	waitDelay         = 2 * time.Second
)

// childEnv is the whole environment a command sees. Nothing from the server
// process leaks in.
var childEnv = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}

type Server struct {
	Key            *identity.Key
	Allowlist      string // path, re-read on every decision
	Listen         string
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	Log            *slog.Logger
}

// Run hardens the process, binds s.Listen and serves until ctx is done.
func (s *Server) Run(ctx context.Context) error {
	if err := secmem.Harden(); err != nil {
		return err
	}
	tlsConf, err := s.TLSConfig()
	if err != nil {
		return err
	}
	ln, err := transport.Listen(s.Listen, tlsConf)
	if err != nil {
		return err
	}
	defer ln.Close()
	return s.Serve(ctx, ln)
}

func (s *Server) TLSConfig() (*tls.Config, error) {
	cert, err := identity.Certificate(s.Key)
	if err != nil {
		return nil, err
	}
	return transport.ServerTLS(cert, s.verify), nil
}

func (s *Server) Serve(ctx context.Context, ln *quic.Listener) error {
	s.Log.Info("listening", "addr", ln.Addr().String())
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.serveConn(ctx, conn)
	}
}

// verify runs inside the TLS handshake. A missing or unparsable allowlist
// denies everyone.
func (s *Server) verify(pub ed25519.PublicKey) error {
	a, err := identity.LoadAllowlist(s.Allowlist)
	if err != nil {
		s.Log.Error("allowlist unreadable", "err", err)
		return errors.New("allowlist unavailable")
	}
	if _, ok := a.Lookup(pub); !ok {
		return errors.New("unknown peer")
	}
	return nil
}

func (s *Server) serveConn(ctx context.Context, conn *quic.Conn) {
	peer, err := transport.PeerKey(conn)
	if err != nil {
		conn.CloseWithError(appProtocol, "")
		return
	}
	for {
		st, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleStream(ctx, peer, st)
	}
}

func reject(st *quic.Stream, reason string) {
	proto.WriteFrame(st, proto.TError, []byte(reason))
	st.Close()
	st.CancelRead(codeProtocol)
}

func (s *Server) handleStream(ctx context.Context, peer ed25519.PublicKey, st *quic.Stream) {
	st.SetReadDeadline(time.Now().Add(firstFrameTimeout))
	typ, body, buf, err := proto.ReadFrame(st, nil)
	if err != nil || typ != proto.TExec {
		reject(st, "expected exec request")
		return
	}
	req, err := proto.ParseExec(body)
	if err != nil {
		reject(st, "malformed exec request")
		return
	}
	st.SetReadDeadline(time.Time{})

	a, err := identity.LoadAllowlist(s.Allowlist)
	if err != nil {
		s.Log.Error("allowlist unreadable", "err", err)
		reject(st, "not authorized")
		return
	}
	entry, ok := a.Lookup(peer)
	path := req.Argv[0]
	if !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path || !entry.AllowsCommand(path) {
		s.Log.Warn("exec denied", "peer", entry.Label, "cmd", path)
		reject(st, "not authorized")
		return
	}

	timeout := req.Timeout
	if timeout == 0 {
		timeout = s.DefaultTimeout
	}
	timeout = min(timeout, s.MaxTimeout)

	start := time.Now()
	code, err := s.runExec(ctx, st, req, timeout, buf)
	s.Log.Info("exec", "peer", entry.Label, "cmd", path, "code", code, "err", err, "dur", time.Since(start).Round(time.Millisecond))
}

// runExec streams the process until exit. buf is the read buffer inherited
// from the exec frame.
func (s *Server) runExec(ctx context.Context, st *quic.Stream, req proto.ExecRequest, timeout time.Duration, buf []byte) (int, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, req.Argv[0], req.Argv[1:]...)
	cmd.Env = childEnv
	cmd.Dir = "/"
	out := proto.NewSyncWriter(st)

	var (
		stdin    io.WriteCloser // where TStdin bytes go
		master   *os.File       // PTY mode only
		pumpDone chan struct{}
	)
	if req.PTY {
		m, slave, err := openPTY(req.Rows, req.Cols)
		if err != nil {
			reject(st, "pty unavailable")
			return -1, err
		}
		master = m
		defer master.Close()
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if req.Term != "" {
			cmd.Env = append(slices.Clone(childEnv), "TERM="+req.Term)
		}
		// Session leader: on timeout take the whole group, not just the shell.
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		err = cmd.Start()
		slave.Close() // parent must not hold the slave, or master never sees EIO
		if err != nil {
			reject(st, "exec failed: "+err.Error())
			return -1, err
		}
		stdin = master
		pumpDone = make(chan struct{})
		go func() {
			defer close(pumpDone)
			b := make([]byte, proto.Chunk)
			for {
				n, err := master.Read(b)
				if n > 0 {
					if out.Frame(proto.TStdout, b[:n]) != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	} else {
		cmd.WaitDelay = waitDelay // bounds Wait if a grandchild keeps stdout open
		cmd.Stdout = &frameWriter{out: out, t: proto.TStdout}
		cmd.Stderr = &frameWriter{out: out, t: proto.TStderr}
		pipe, err := cmd.StdinPipe()
		if err != nil {
			reject(st, "exec setup failed")
			return -1, err
		}
		if err := cmd.Start(); err != nil {
			reject(st, "exec failed: "+err.Error())
			return -1, err
		}
		stdin = pipe
	}

	// Client -> process. Ends on client half-close (EOF), on a bad frame, or
	// when CancelRead below makes Read fail after exit. Pipe mode closes the
	// pipe on EOF so the child sees it; a PTY has no EOF to forward.
	go func() {
		if master == nil {
			defer stdin.Close()
		}
		for {
			typ, body, next, err := proto.ReadFrame(st, buf)
			buf = next
			if err != nil {
				return
			}
			switch typ {
			case proto.TStdin:
				if _, err := stdin.Write(body); err != nil {
					st.CancelRead(codeDone)
					return
				}
			case proto.TWinch:
				rows, cols, err := proto.ParseWinch(body)
				if master == nil || err != nil {
					cancel()
					return
				}
				resizePTY(master, rows, cols)
			default:
				cancel()
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	if pumpDone != nil {
		// Drain what the shell wrote before exiting; give up if a grandchild
		// still holds the slave open.
		select {
		case <-pumpDone:
		case <-time.After(waitDelay):
			master.Close()
			<-pumpDone
		}
	}
	st.CancelRead(codeDone)

	var exitErr *exec.ExitError
	switch {
	case cctx.Err() == context.DeadlineExceeded:
		out.Frame(proto.TError, []byte("timeout"))
		st.Close()
		return -1, context.DeadlineExceeded
	case waitErr == nil, errors.As(waitErr, &exitErr), errors.Is(waitErr, exec.ErrWaitDelay):
		code := cmd.ProcessState.ExitCode()
		out.Frame(proto.TExit, proto.AppendExit(nil, int32(code)))
		st.Close()
		return code, nil
	default:
		reject(st, "exec failed")
		return -1, fmt.Errorf("wait: %w", waitErr)
	}
}

// frameWriter turns Write calls from exec's stdout/stderr copiers into frames.
type frameWriter struct {
	out *proto.SyncWriter
	t   proto.Type
}

func (w *frameWriter) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		c := min(len(p), proto.Chunk)
		if err := w.out.Frame(w.t, p[:c]); err != nil {
			return n, err
		}
		n += c
		p = p[c:]
	}
	return n, nil
}
