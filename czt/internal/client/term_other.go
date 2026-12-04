//go:build !linux

package client

import "errors"

var errNoTTY = errors.New("terminal control unsupported on this platform")

func IsTerminal(int) bool         { return false }
func MakeRaw(int) (func(), error) { return nil, errNoTTY }
func TermSize(int) (Size, error)  { return Size{}, errNoTTY }
