// Package lab is the hiding lab as slash commands: /ld_preload, /ebpf and
// /masq, each with start|stop|status. The verb runs `labkit <scenario>
// <verb>` on the server, then `czt audit hiding` on the same host, and
// prints both one under the other: what the attacker side did, what the
// audit saw.
//
// Everything lives in /tmp/czt-lab, built by lab/lab.sh on the server host;
// labkit and czt there must be in the allowlist for this key. The audit is
// scoped to the lab: skipped checks (what the audit could not see, usually
// for lack of root), findings that name the lab directory or a pid labkit
// reported, and a count of everything else, which is the host's baseline
// and belongs to /audit.
package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"czt/internal/audit"
	"czt/mod"
)

const (
	dir    = "/tmp/czt-lab"
	labkit = dir + "/labkit"
	czt    = dir + "/czt"
)

func init() {
	mod.Register(mod.Command{
		Name:  "ld_preload",
		Usage: "lab: LD_PRELOAD readdir hook hiding a comm from libc readers: /ld_preload start [comm] | stop | status",
		Run:   scenario("preload"),
	})
	mod.Register(mod.Command{
		Name:  "ebpf",
		Usage: "lab: eBPF getdents64 rootkit hiding a pid via bpf_probe_write_user, server root: /ebpf start [pid] | stop | status",
		Run:   scenario("bpf"),
	})
	mod.Register(mod.Command{
		Name:  "masq",
		Usage: "lab: process disguised as a kernel thread: /masq start [name] | stop | status",
		Run:   scenario("masq"),
	})
}

// pidWords matches the pids labkit prints ("pids [12 34]", "pid 12 ...");
// targetWord the target it echoes back, so a user-chosen comm or pid is
// kept in the audit view.
var (
	pidWords   = regexp.MustCompile(`\bpids? \[?([0-9 ]+)`)
	targetWord = regexp.MustCompile(`target="([^"]*)"`)
)

func scenario(name string) func(context.Context, mod.Session, []string) error {
	return func(ctx context.Context, s mod.Session, args []string) error {
		argv := []string{labkit, name}
		switch {
		case len(args) == 1 && (args[0] == "stop" || args[0] == "status"),
			len(args) >= 1 && len(args) <= 2 && args[0] == "start":
			argv = append(argv, args...)
		default:
			return fmt.Errorf("usage: start [target] | stop | status")
		}
		fmt.Fprintf(s.Out(), "== labkit %s\n", strings.Join(argv[1:], " "))
		var kit bytes.Buffer
		code, err := s.Exec(ctx, argv, nil, io.MultiWriter(s.Out(), &kit), s.Out())
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("labkit exit %d", code)
		}
		pids := map[string]bool{}
		for _, m := range pidWords.FindAllStringSubmatch(kit.String(), -1) {
			for _, p := range strings.Fields(m[1]) {
				pids["pid "+p+" "] = true
			}
		}
		target := ""
		if m := targetWord.FindStringSubmatch(kit.String()); m != nil {
			target = m[1]
		}
		if _, err := strconv.Atoi(target); err == nil {
			pids["pid "+target+" "] = true
		}

		fmt.Fprintf(s.Out(), "== czt audit hiding\n")
		var buf bytes.Buffer
		code, err = s.Exec(ctx, []string{czt, "audit", "hiding", "-json"}, nil, &buf, s.Out())
		if err != nil {
			return err
		}
		if code != 0 && code != 1 { // 1 = findings, still a report
			return fmt.Errorf("audit exit %d", code)
		}
		var r audit.Report
		if err := json.Unmarshal(buf.Bytes(), &r); err != nil {
			return fmt.Errorf("audit report: %w", err)
		}
		labRelated := func(f audit.Finding) bool {
			if strings.Contains(f.Evidence, dir) || strings.Contains(f.Subject, dir) {
				return true
			}
			if target != "" && strings.Contains(f.Subject, "comm="+target) {
				return true
			}
			for p := range pids {
				if strings.HasPrefix(f.Subject+" ", p) {
					return true
				}
			}
			return false
		}
		omitted := r.WriteFindings(s.Out(), labRelated)
		var max audit.Severity
		for _, c := range r.Checks {
			for _, f := range c.Findings {
				if labRelated(f) && f.Severity > max {
					max = f.Severity
				}
			}
		}
		fmt.Fprintf(s.Out(), "verdict: %s for the lab on %s (uid %d); %d host findings hidden, see /audit\n", max, r.Host, r.UID, omitted)
		return nil
	}
}
