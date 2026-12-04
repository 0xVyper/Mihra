//go:build !linux

package server

import (
	"errors"
	"os"
)

func openPTY(rows, cols uint16) (*os.File, *os.File, error) {
	return nil, nil, errors.New("pty: unsupported platform")
}

func resizePTY(*os.File, uint16, uint16) error { return errors.New("pty: unsupported platform") }
