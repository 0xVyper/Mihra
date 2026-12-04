//go:build !linux

package secmem

import "errors"

var errUnsupported = errors.New("secmem: unsupported platform")

type Buffer struct{ b []byte }

// New falls back to ordinary heap memory: no protection is available.
func New(n int) (*Buffer, error) {
	if n <= 0 {
		return nil, errUnsupported
	}
	return &Buffer{b: make([]byte, n)}, nil
}

func (b *Buffer) Bytes() []byte { return b.b }
func (b *Buffer) Mode() Mode    { return ModeNone }
func (b *Buffer) Destroy()      { clear(b.b); b.b = nil }
func Harden() error             { return nil }
