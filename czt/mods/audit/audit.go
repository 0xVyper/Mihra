// Package audit is the /audit slash command: it runs `czt audit hiding` on
// the server and prints the report locally.
//
// The server binary path defaults to this client's own executable, on the
// single-binary assumption that both ends deploy the same czt at the same
// path; pass another path as the argument otherwise. Whatever the path, it
// has to be in the server allowlist for this key.
package audit

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"czt/mod"
)

func init() {
	mod.Register(mod.Command{
		Name:  "audit",
		Usage: "process/kernel hiding checks on the server: /audit [/path/to/czt] [-json]",
		Run:   run,
	})
}

func run(ctx context.Context, s mod.Session, args []string) error {
	bin := ""
	argv := []string{"", "audit", "hiding"}
	for _, a := range args {
		switch {
		case a == "-json":
			argv = append(argv, a)
		case filepath.IsAbs(a) && bin == "":
			bin = a
		default:
			return fmt.Errorf("usage: /audit [/path/to/czt] [-json]")
		}
	}
	if bin == "" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		bin = self
	}
	argv[0] = bin
	code, err := s.Exec(ctx, argv, nil, s.Out(), s.Out())
	if err != nil {
		return err
	}
	switch code {
	case 0:
		fmt.Fprintf(s.Out(), "clean\n")
	case 1:
		fmt.Fprintf(s.Out(), "findings rated medium or higher\n")
	default:
		fmt.Fprintf(s.Out(), "exit %d\n", code)
	}
	return nil
}
