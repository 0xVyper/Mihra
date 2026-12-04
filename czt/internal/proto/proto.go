// Package proto is the wire format carried inside a QUIC stream.
//
// Every frame is: u32 length (big-endian, counts type+body) | u8 type | body.
// Schemas are fixed and canonical: a body that parses must re-encode to the
// same bytes. Decoders never panic on arbitrary input (see proto_test.go).
//
// Exec stream, client -> server: Exec, then zero or more Stdin (and Winch
// when a PTY was requested), then the client closes its write side.
// Server -> client: Error (and close) or any number of Stdout/Stderr
// followed by exactly one Exit.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

type Type uint8

const (
	TExec   Type = 1 // client -> server: ExecRequest
	TStdin  Type = 2 // client -> server: raw bytes
	TStdout Type = 3 // server -> client: raw bytes
	TStderr Type = 4 // server -> client: raw bytes
	TExit   Type = 5 // server -> client: i32 exit code
	TError  Type = 6 // server -> client: UTF-8 reason
	TWinch  Type = 7 // client -> server: u16 rows | u16 cols (PTY only)
)

const (
	// MaxFrame bounds a single frame (type + body) so a peer cannot force a
	// large allocation before authorization.
	MaxFrame = 1 << 20
	// Chunk is the body size used when streaming stdio.
	Chunk = 32 << 10

	MaxArgs   = 256
	MaxArgLen = 64 << 10
	headerLen = 4
)

var (
	ErrFrameTooLarge = errors.New("proto: frame exceeds MaxFrame")
	ErrEmptyFrame    = errors.New("proto: empty frame")
	ErrMalformed     = errors.New("proto: malformed body")
)

// AppendFrame appends an encoded frame to dst and returns the extended slice.
func AppendFrame(dst []byte, t Type, body []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(1+len(body)))
	dst = append(dst, byte(t))
	return append(dst, body...)
}

// WriteFrame writes one frame with a single Write call, so callers that
// serialize Writes with a mutex get atomic frames.
func WriteFrame(w io.Writer, t Type, body []byte) error {
	if 1+len(body) > MaxFrame {
		return ErrFrameTooLarge
	}
	buf := make([]byte, 0, headerLen+1+len(body))
	_, err := w.Write(AppendFrame(buf, t, body))
	return err
}

// ReadFrame reads one frame. buf is reused when large enough; the returned
// body aliases it and is only valid until the next call.
func ReadFrame(r io.Reader, buf []byte) (Type, []byte, []byte, error) {
	var hdr [headerLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, buf, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return 0, nil, buf, ErrEmptyFrame
	}
	if n > MaxFrame {
		return 0, nil, buf, ErrFrameTooLarge
	}
	if cap(buf) < int(n) {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, buf, err
	}
	return Type(buf[0]), buf[1:], buf, nil
}

// ExecRequest is the body of a TExec frame.
//
// Encoding: u32 timeout_ms | u8 flags | u16 rows | u16 cols |
// u16 termlen | term | u16 argc | argc × (u16 len | bytes).
//
// With PTY set the server runs the command on a pseudo-terminal sized
// rows×cols with TERM=term; stdout and stderr arrive merged as TStdout and
// the client may resize with TWinch. Without PTY, rows/cols/term must be
// zero/empty.
type ExecRequest struct {
	Argv    []string
	Timeout time.Duration // 0 = server default
	PTY     bool
	Rows    uint16
	Cols    uint16
	Term    string
}

const (
	flagPTY    = 1 << 0
	MaxTermLen = 64
)

func (e ExecRequest) Append(dst []byte) ([]byte, error) {
	if len(e.Argv) == 0 || len(e.Argv) > MaxArgs {
		return dst, fmt.Errorf("proto: argc %d out of range", len(e.Argv))
	}
	ms := e.Timeout.Milliseconds()
	if ms < 0 || ms > int64(^uint32(0)) {
		return dst, fmt.Errorf("proto: timeout %v out of range", e.Timeout)
	}
	if !e.PTY && (e.Rows != 0 || e.Cols != 0 || e.Term != "") {
		return dst, errors.New("proto: terminal fields set without PTY")
	}
	if len(e.Term) > MaxTermLen {
		return dst, fmt.Errorf("proto: TERM of %d bytes exceeds MaxTermLen", len(e.Term))
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(ms))
	var flags byte
	if e.PTY {
		flags |= flagPTY
	}
	dst = append(dst, flags)
	dst = binary.BigEndian.AppendUint16(dst, e.Rows)
	dst = binary.BigEndian.AppendUint16(dst, e.Cols)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(e.Term)))
	dst = append(dst, e.Term...)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(e.Argv)))
	for _, a := range e.Argv {
		if len(a) > MaxArgLen {
			return dst, fmt.Errorf("proto: arg of %d bytes exceeds MaxArgLen", len(a))
		}
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(a)))
		dst = append(dst, a...)
	}
	return dst, nil
}

func ParseExec(body []byte) (ExecRequest, error) {
	var e ExecRequest
	if len(body) < 11 {
		return e, ErrMalformed
	}
	e.Timeout = time.Duration(binary.BigEndian.Uint32(body)) * time.Millisecond
	flags := body[4]
	if flags&^flagPTY != 0 {
		return e, ErrMalformed
	}
	e.PTY = flags&flagPTY != 0
	e.Rows = binary.BigEndian.Uint16(body[5:])
	e.Cols = binary.BigEndian.Uint16(body[7:])
	tl := int(binary.BigEndian.Uint16(body[9:]))
	body = body[11:]
	if tl > MaxTermLen || tl > len(body) {
		return e, ErrMalformed
	}
	e.Term = string(body[:tl])
	body = body[tl:]
	if !e.PTY && (e.Rows != 0 || e.Cols != 0 || tl != 0) {
		return e, ErrMalformed
	}
	if len(body) < 2 {
		return e, ErrMalformed
	}
	argc := int(binary.BigEndian.Uint16(body))
	if argc == 0 || argc > MaxArgs {
		return e, ErrMalformed
	}
	body = body[2:]
	e.Argv = make([]string, 0, argc)
	for range argc {
		if len(body) < 2 {
			return e, ErrMalformed
		}
		n := int(binary.BigEndian.Uint16(body))
		body = body[2:]
		if n > len(body) {
			return e, ErrMalformed
		}
		e.Argv = append(e.Argv, string(body[:n]))
		body = body[n:]
	}
	if len(body) != 0 {
		return e, ErrMalformed
	}
	return e, nil
}

// AppendWinch encodes a TWinch body: u16 rows | u16 cols.
func AppendWinch(dst []byte, rows, cols uint16) []byte {
	dst = binary.BigEndian.AppendUint16(dst, rows)
	return binary.BigEndian.AppendUint16(dst, cols)
}

func ParseWinch(body []byte) (rows, cols uint16, err error) {
	if len(body) != 4 {
		return 0, 0, ErrMalformed
	}
	return binary.BigEndian.Uint16(body), binary.BigEndian.Uint16(body[2:]), nil
}

func AppendExit(dst []byte, code int32) []byte {
	return binary.BigEndian.AppendUint32(dst, uint32(code))
}

func ParseExit(body []byte) (int32, error) {
	if len(body) != 4 {
		return 0, ErrMalformed
	}
	return int32(binary.BigEndian.Uint32(body)), nil
}

// SyncWriter serializes whole frames from several goroutines onto one
// stream (stdout and stderr copiers, stdin and resize senders).
type SyncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func NewSyncWriter(w io.Writer) *SyncWriter { return &SyncWriter{w: w} }

func (s *SyncWriter) Frame(t Type, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return WriteFrame(s.w, t, body)
}
