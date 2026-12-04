package identity

import (
	"bufio"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Entry is one allowlist line:
//
//	<base64 pubkey> [cmd=/abs/path[,/abs/path...] | cmd=*] [# label]
//
// A key with no cmd= may connect but is denied every exec. Unknown options
// fail the whole file: an unparsed option must never widen access.
type Entry struct {
	Key   ed25519.PublicKey
	Cmds  []string // absolute, cleaned paths
	Any   bool     // cmd=*
	Label string   // trailing comment, used for logs instead of key/IP
}

func (e Entry) AllowsCommand(path string) bool {
	if e.Any {
		return true
	}
	for _, c := range e.Cmds {
		if c == path {
			return true
		}
	}
	return false
}

type Allowlist struct {
	byKey map[string]Entry
}

func LoadAllowlist(path string) (*Allowlist, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	a, err := ParseAllowlist(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

func ParseAllowlist(r io.Reader) (*Allowlist, error) {
	a := &Allowlist{byKey: map[string]Entry{}}
	sc := bufio.NewScanner(r)
	for ln := 1; sc.Scan(); ln++ {
		line := sc.Text()
		var label string
		if i := strings.IndexByte(line, '#'); i >= 0 {
			label = strings.TrimSpace(line[i+1:])
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		e := Entry{Label: label}
		var err error
		if e.Key, err = Decode(fields[0]); err != nil {
			return nil, fmt.Errorf("line %d: %w", ln, err)
		}
		for _, opt := range fields[1:] {
			name, val, ok := strings.Cut(opt, "=")
			if !ok || name != "cmd" {
				return nil, fmt.Errorf("line %d: unknown option %q", ln, opt)
			}
			if val == "*" {
				e.Any = true
				continue
			}
			for _, p := range strings.Split(val, ",") {
				if !filepath.IsAbs(p) || filepath.Clean(p) != p {
					return nil, fmt.Errorf("line %d: cmd %q must be an absolute, clean path", ln, p)
				}
				e.Cmds = append(e.Cmds, p)
			}
		}
		k := string(e.Key)
		if _, dup := a.byKey[k]; dup {
			return nil, fmt.Errorf("line %d: duplicate key", ln)
		}
		a.byKey[k] = e
	}
	return a, sc.Err()
}

func (a *Allowlist) Lookup(pub ed25519.PublicKey) (Entry, bool) {
	e, ok := a.byKey[string(pub)]
	return e, ok
}
