package client

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"czt/internal/proto"
	"czt/mod"
)

var (
	calls   = make(chan []string, 8)
	regOnce sync.Once
)

func newTestFilter(t *testing.T) (*slashFilter, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	regOnce.Do(func() {
		mod.Register(mod.Command{Name: "t", Usage: "test", Run: func(_ context.Context, s mod.Session, args []string) error {
			io.WriteString(s.Out(), "ran\n")
			calls <- args
			return nil
		}})
	})
	remote, term := &bytes.Buffer{}, &bytes.Buffer{}
	return newSlashFilter(nil, proto.NewSyncWriter(remote), term), remote, term
}

// forwarded decodes every TStdin frame written to the remote.
func forwarded(t *testing.T, remote *bytes.Buffer) string {
	t.Helper()
	var out []byte
	r := bytes.NewReader(remote.Bytes())
	for r.Len() > 0 {
		typ, body, _, err := proto.ReadFrame(r, nil)
		if err != nil || typ != proto.TStdin {
			t.Fatalf("bad frame: %v %v", typ, err)
		}
		out = append(out, body...)
	}
	return string(out)
}

func waitCall(t *testing.T) []string {
	t.Helper()
	select {
	case args := <-calls:
		return args
	case <-time.After(2 * time.Second):
		t.Fatal("command did not run")
		return nil
	}
}

func settle(f *slashFilter) {
	for i := 0; i < 200; i++ {
		f.mu.Lock()
		s := f.state
		f.mu.Unlock()
		if s == passthrough {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSlashLineNeverForwarded(t *testing.T) {
	f, remote, term := newTestFilter(t)
	f.feed([]byte("ls\r"))
	f.feed([]byte("/t secret-arg\r"))
	if got := waitCall(t); len(got) != 1 || got[0] != "secret-arg" {
		t.Fatalf("args = %q", got)
	}
	settle(f)
	f.feed([]byte("pwd\r"))
	if got := forwarded(t, remote); got != "ls\rpwd\r" {
		t.Fatalf("remote saw %q", got)
	}
	if !strings.Contains(term.String(), "ran\r\n") {
		t.Fatalf("local output missing: %q", term.String())
	}
	if bytes.Contains(remote.Bytes(), []byte("secret")) || !bytes.Equal(f.line, make([]byte, len(f.line))) {
		t.Fatal("slash line leaked to remote or left in buffer")
	}
}

func TestSlashOnlyAtLineStart(t *testing.T) {
	f, remote, _ := newTestFilter(t)
	f.feed([]byte("cat a/b\r"))
	if got := forwarded(t, remote); got != "cat a/b\r" {
		t.Fatalf("remote saw %q", got)
	}
}

func TestDoubleSlashEscapes(t *testing.T) {
	f, remote, _ := newTestFilter(t)
	f.feed([]byte("//bin/ls\r"))
	if got := forwarded(t, remote); got != "/bin/ls\r" {
		t.Fatalf("remote saw %q", got)
	}
}

func TestBackspaceAndEscapeCancel(t *testing.T) {
	f, remote, _ := newTestFilter(t)
	f.feed([]byte("/\x7fecho\r")) // backspace on empty line leaves command mode
	f.feed([]byte("/abc\x1b"))    // Esc discards the line
	f.feed([]byte("/abc\x1b[A"))  // arrow key while editing is swallowed
	f.feed([]byte("\x03"))        // ^C discards
	f.feed([]byte("pwd\r"))
	if got := forwarded(t, remote); got != "echo\rpwd\r" {
		t.Fatalf("remote saw %q", got)
	}
	select {
	case args := <-calls:
		t.Fatalf("cancelled line ran with %q", args)
	default:
	}
}

func TestUnknownCommandReportsLocally(t *testing.T) {
	f, remote, term := newTestFilter(t)
	f.feed([]byte("/nope\r"))
	settle(f)
	if !strings.Contains(term.String(), "unknown command /nope") || remote.Len() != 0 {
		t.Fatalf("term=%q remote=%d bytes", term.String(), remote.Len())
	}
}
