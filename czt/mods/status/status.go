// Package status is the reference slash command: /status runs a few
// read-only probes on the server and prints them locally. Each probe is an
// explicit argv; the server allows or denies it per key.
package status

import (
	"context"
	"fmt"

	"czt/mod"
)

var probes = [][]string{
	{"/usr/bin/uptime"},
	{"/usr/bin/df", "-h", "/"},
	{"/usr/bin/free", "-h"},
}

func init() {
	mod.Register(mod.Command{
		Name:  "status",
		Usage: "uptime, disk and memory of the server",
		Run:   run,
	})
}

func run(ctx context.Context, s mod.Session, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("takes no arguments")
	}
	for _, argv := range probes {
		fmt.Fprintf(s.Out(), "== %s\n", argv[0])
		code, err := s.Exec(ctx, argv, nil, s.Out(), s.Out())
		if err != nil {
			fmt.Fprintf(s.Out(), "   %v\n", err)
			continue
		}
		if code != 0 {
			fmt.Fprintf(s.Out(), "   exit %d\n", code)
		}
	}
	return nil
}
