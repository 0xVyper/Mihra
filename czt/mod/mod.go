// Package mod is the registry for compiled-in slash commands.
//
// A command is a Go package that calls Register from init and is linked in
// by an explicit blank import in mods/mods.go. There is no runtime loading:
// a module is a dependency, reviewed and compiled by whoever builds the
// binary, and runs in the same process as the operator's private key. The
// Session interface is the intended surface, not a security boundary.
//
// Slash lines are handled on the client and never sent to the remote
// shell, so they do not reach its history. Everything a command runs on the
// server still goes through the server's per-key allowlist by argv[0].
package mod

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Session is what a command can do.
type Session interface {
	// Exec runs argv on the server over the live connection, in pipe mode
	// (no PTY). argv[0] must be an absolute path allowed for this key.
	// stdin may be nil.
	Exec(ctx context.Context, argv []string, stdin io.Reader, stdout, stderr io.Writer) (int, error)
	// Out is the local terminal. Newlines are translated for raw mode.
	Out() io.Writer
}

type Command struct {
	Name  string // typed after '/', no spaces
	Usage string // one line, shown by /help
	Run   func(ctx context.Context, s Session, args []string) error
}

var (
	mu       sync.RWMutex
	registry = map[string]Command{}
)

// Register adds a command. It panics on an invalid name, a duplicate, or a
// nil Run, so mistakes fail at startup rather than at the prompt.
func Register(c Command) {
	if c.Name == "" || strings.ContainsAny(c.Name, " \t/") || c.Run == nil {
		panic(fmt.Sprintf("mod: invalid command %q", c.Name))
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[c.Name]; dup {
		panic("mod: duplicate command " + c.Name)
	}
	registry[c.Name] = c
}

func Lookup(name string) (Command, bool) {
	mu.RLock()
	defer mu.RUnlock()
	c, ok := registry[name]
	return c, ok
}

// Commands returns every registered command sorted by name.
func Commands() []Command {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]Command, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
