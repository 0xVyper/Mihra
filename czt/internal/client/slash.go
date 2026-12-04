package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"czt/internal/proto"
	"czt/mod"
)

// slashFilter sits between the local raw terminal and the remote PTY. It
// forwards bytes untouched except for one case: a '/' typed as the first
// byte after Enter (or at session start) opens a local line editor. That
// line is dispatched to the mod registry and never leaves this process, so
// the remote shell and its history never see it.
//
// Editing keys: Backspace, Esc/^C cancel, Enter runs. "//" at line start
// sends a literal '/' to the remote. While a command runs, input is
// swallowed except ^C, which cancels it.
type slashFilter struct {
	sess *Session
	out  *proto.SyncWriter // remote stdin
	term io.Writer         // local raw terminal
	crlf io.Writer         // term with "\n" -> "\r\n"

	mu        sync.Mutex
	state     slashState
	lineStart bool
	line      []byte
	fwd       []byte // bytes to forward from the current chunk
	cancel    context.CancelFunc
}

type slashState uint8

const (
	passthrough slashState = iota
	editing
	running
)

func newSlashFilter(sess *Session, out *proto.SyncWriter, term io.Writer) *slashFilter {
	return &slashFilter{sess: sess, out: out, term: term, crlf: crlfWriter{term}, lineStart: true}
}

func (f *slashFilter) feed(p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fwd = f.fwd[:0]
	for i := 0; i < len(p); i++ {
		b := p[i]
		switch f.state {
		case passthrough:
			if f.lineStart && b == '/' {
				f.state, f.line = editing, f.line[:0]
				f.term.Write([]byte{'/'})
				continue
			}
			f.fwd = append(f.fwd, b)
			f.lineStart = b == '\r' || b == '\n'
		case editing:
			if b == 0x1b && i < len(p)-1 {
				// Escape sequence (arrow keys etc.): swallow it whole.
				i = len(p)
				continue
			}
			f.edit(b)
		case running:
			if b == 0x03 && f.cancel != nil {
				f.cancel()
			}
		}
	}
	if len(f.fwd) > 0 {
		return f.out.Frame(proto.TStdin, f.fwd)
	}
	return nil
}

func (f *slashFilter) leave() {
	f.state, f.lineStart = passthrough, true
}

func (f *slashFilter) edit(b byte) {
	switch {
	case b == '\r' || b == '\n':
		f.term.Write([]byte("\r\n"))
		if len(bytes.TrimSpace(f.line)) == 0 {
			f.leave()
			return
		}
		f.start()
	case b == 0x7f || b == 0x08:
		f.term.Write([]byte("\b \b"))
		if len(f.line) == 0 {
			f.leave()
			return
		}
		f.line = f.line[:len(f.line)-1]
	case b == 0x1b || b == 0x03:
		f.term.Write([]byte("\r\n"))
		clear(f.line)
		f.leave()
	case b == '/' && len(f.line) == 0:
		f.term.Write([]byte("\b \b"))
		f.fwd = append(f.fwd, '/')
		f.state, f.lineStart = passthrough, false
	case b >= 0x20 && b < 0x7f:
		f.line = append(f.line, b)
		f.term.Write([]byte{b})
	}
}

// start runs the edited line in the background; input is swallowed until
// it finishes. Called with mu held.
func (f *slashFilter) start() {
	ctx, cancel := context.WithCancel(context.Background())
	f.state, f.cancel = running, cancel
	line := f.line
	go func() {
		defer cancel()
		f.dispatch(ctx, line)
		f.mu.Lock()
		clear(line)
		f.cancel = nil
		f.leave()
		f.mu.Unlock()
	}()
}

func (f *slashFilter) dispatch(ctx context.Context, line []byte) {
	fields := strings.Fields(string(line))
	name, args := fields[0], fields[1:]
	if name == "help" {
		fmt.Fprintln(f.crlf, "/help                 list commands")
		for _, c := range mod.Commands() {
			fmt.Fprintf(f.crlf, "/%-20s %s\n", c.Name, c.Usage)
		}
		return
	}
	cmd, ok := mod.Lookup(name)
	if !ok {
		fmt.Fprintf(f.crlf, "czt: unknown command /%s (try /help)\n", name)
		return
	}
	if err := cmd.Run(ctx, modSession{f}, args); err != nil {
		fmt.Fprintf(f.crlf, "/%s: %v\n", name, err)
	}
}

// modSession is the mod.Session handed to commands.
type modSession struct{ f *slashFilter }

func (m modSession) Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return m.f.sess.Exec(ctx, proto.ExecRequest{Argv: argv}, ExecIO{Stdin: stdin, Stdout: stdout, Stderr: stderr})
}
func (m modSession) Out() io.Writer { return m.f.crlf }

// crlfWriter makes "\n" render correctly on a terminal with OPOST off.
type crlfWriter struct{ w io.Writer }

func (c crlfWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			_, err := c.w.Write(p)
			return n, err
		}
		if _, err := c.w.Write(p[:i]); err != nil {
			return 0, err
		}
		if _, err := c.w.Write([]byte("\r\n")); err != nil {
			return 0, err
		}
		p = p[i+1:]
	}
	return n, nil
}
