package proto

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestExecRoundTrip(t *testing.T) {
	in := ExecRequest{Argv: []string{"/usr/bin/echo", "", "héllo wörld"}, Timeout: 1500 * time.Millisecond}
	body, err := in.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseExec(body)
	if err != nil {
		t.Fatal(err)
	}
	if out.Timeout != in.Timeout || len(out.Argv) != len(in.Argv) {
		t.Fatalf("got %+v want %+v", out, in)
	}
	for i := range in.Argv {
		if out.Argv[i] != in.Argv[i] {
			t.Fatalf("argv[%d] = %q want %q", i, out.Argv[i], in.Argv[i])
		}
	}
}

func TestExecRejectsEmptyArgv(t *testing.T) {
	if _, err := (ExecRequest{}).Append(nil); err == nil {
		t.Fatal("encoder accepted empty argv")
	}
	if _, err := ParseExec([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("decoder accepted argc=0")
	}
}

func TestExecPTYRoundTrip(t *testing.T) {
	in := ExecRequest{Argv: []string{"/bin/bash", "-l"}, PTY: true, Rows: 50, Cols: 132, Term: "xterm-kitty"}
	body, err := in.Append(nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseExec(body)
	if err != nil {
		t.Fatal(err)
	}
	if !out.PTY || out.Rows != 50 || out.Cols != 132 || out.Term != "xterm-kitty" {
		t.Fatalf("got %+v", out)
	}
	if _, err := (ExecRequest{Argv: []string{"/bin/true"}, Rows: 1}).Append(nil); err == nil {
		t.Fatal("encoder accepted terminal size without PTY")
	}
	body[4] = 0 // clear PTY flag but keep rows/cols/term
	if _, err := ParseExec(body); err == nil {
		t.Fatal("decoder accepted terminal fields without PTY")
	}
}

func TestReadFrameLimits(t *testing.T) {
	var buf []byte
	if _, _, _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 0}), buf); err != ErrEmptyFrame {
		t.Fatalf("zero length: %v", err)
	}
	if _, _, _, err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), buf); err != ErrFrameTooLarge {
		t.Fatalf("huge length: %v", err)
	}
	if _, _, _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 5, 1, 2}), buf); err != io.ErrUnexpectedEOF {
		t.Fatalf("truncated body: %v", err)
	}
}

func FuzzReadFrame(f *testing.F) {
	f.Add(AppendFrame(nil, TStdout, []byte("hi")))
	f.Add([]byte{0, 0, 0, 1, 9})
	f.Fuzz(func(t *testing.T, data []byte) {
		typ, body, _, err := ReadFrame(bytes.NewReader(data), nil)
		if err != nil {
			return
		}
		re := AppendFrame(nil, typ, body)
		if !bytes.Equal(re, data[:len(re)]) {
			t.Fatalf("re-encode mismatch")
		}
	})
}

func FuzzParseExec(f *testing.F) {
	seed, _ := (ExecRequest{Argv: []string{"/bin/true", "x"}, Timeout: time.Second}).Append(nil)
	f.Add(seed)
	seed, _ = (ExecRequest{Argv: []string{"/bin/bash"}, PTY: true, Rows: 24, Cols: 80, Term: "xterm"}).Append(nil)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, body []byte) {
		e, err := ParseExec(body)
		if err != nil {
			return
		}
		re, err := e.Append(nil)
		if err != nil {
			t.Fatalf("parsed request does not re-encode: %v", err)
		}
		if !bytes.Equal(re, body) {
			t.Fatalf("non-canonical encoding accepted")
		}
	})
}
