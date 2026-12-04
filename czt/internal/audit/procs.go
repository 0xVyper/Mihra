package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// proc is one /proc/<pid> as a non-root reader sees it. exe, environ and
// maps need ptrace access to the target (same uid or root); their errors
// are kept so the check can count what it could not see.
type proc struct {
	pid, ppid, tracer int
	comm              string
	cmdline0          string // argv[0], empty for kernel threads
	exe               string
	exeErr            error
	ldPreload         string // value of LD_PRELOAD in the initial environment
	envErr            error
	libs              []string // mapped shared objects outside system roots
	mapsErr           error
}

func (p *proc) subject() string { return fmt.Sprintf("pid %d comm=%s", p.pid, p.comm) }

// scanProcs reads every listed /proc/<pid>. seen is the set of all PIDs and
// TIDs that readdir exposes, used by hiddenPIDs to tell a hidden process
// from an ordinary thread.
func scanProcs() ([]*proc, map[int]struct{}) {
	seen := map[int]struct{}{}
	var procs []*proc
	for _, pid := range listPIDs("/proc") {
		seen[pid] = struct{}{}
		for _, tid := range listPIDs(fmt.Sprintf("/proc/%d/task", pid)) {
			seen[tid] = struct{}{}
		}
		p := readProc(pid)
		if p != nil {
			procs = append(procs, p)
		}
	}
	return procs, seen
}

func listPIDs(dir string) []int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	pids := make([]int, 0, len(ents))
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			pids = append(pids, n)
		}
	}
	return pids
}

func readProc(pid int) *proc {
	dir := fmt.Sprintf("/proc/%d", pid)
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return nil // exited between readdir and now
	}
	p := &proc{pid: pid}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			p.comm = v
		case "PPid":
			p.ppid, _ = strconv.Atoi(v)
		case "TracerPid":
			p.tracer, _ = strconv.Atoi(v)
		}
	}
	if b, err := os.ReadFile(dir + "/cmdline"); err == nil {
		p.cmdline0, _, _ = strings.Cut(string(b), "\x00")
	}
	p.exe, p.exeErr = os.Readlink(dir + "/exe")
	if env, err := os.ReadFile(dir + "/environ"); err != nil {
		p.envErr = err
	} else {
		for _, kv := range bytes.Split(env, []byte{0}) {
			if v, ok := bytes.CutPrefix(kv, []byte("LD_PRELOAD=")); ok {
				p.ldPreload = string(v)
			}
		}
	}
	if maps, err := os.ReadFile(dir + "/maps"); err != nil {
		p.mapsErr = err
	} else {
		p.libs = oddLibs(maps)
	}
	return p
}

// systemRoots are where a distro, a package manager or a sandbox runtime
// puts shared objects. Anything else is worth a look.
var systemRoots = []string{"/usr/", "/lib/", "/lib64/", "/opt/", "/nix/", "/snap/", "/var/lib/", "/app/", "/etc/"}

func oddLibs(maps []byte) []string {
	var out []string
	last := ""
	for _, line := range strings.Split(string(maps), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[5], "/") {
			continue
		}
		path := strings.Join(f[5:], " ")
		if path == last {
			continue
		}
		last = path
		base := filepath.Base(strings.TrimSuffix(path, " (deleted)"))
		if !strings.Contains(base, ".so") {
			continue
		}
		if strings.HasSuffix(path, " (deleted)") || !hasAnyPrefix(path, systemRoots) {
			out = append(out, path)
		}
	}
	return out
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func unreadable(errs ...error) int {
	n := 0
	for _, err := range errs {
		if errors.Is(err, fs.ErrPermission) {
			n++
		}
	}
	return n
}

func preloadEnv(procs []*proc) Check {
	c := Check{Name: "LD_PRELOAD in process environment", Ref: "§4.1", Scanned: len(procs)}
	denied := 0
	for _, p := range procs {
		denied += unreadable(p.envErr)
		if p.ldPreload == "" {
			continue
		}
		// A bare name resolves through the normal library path (Firefox's
		// sandbox does this); an absolute path outside system roots is a
		// dropper.
		if strings.HasPrefix(p.ldPreload, "/") && !hasAnyPrefix(p.ldPreload, systemRoots) {
			c.add(High, p.subject(), "LD_PRELOAD=%s", p.ldPreload)
		} else {
			c.add(Medium, p.subject(), "LD_PRELOAD=%s (resolved from the system library path; verify the library)", p.ldPreload)
		}
	}
	if denied > 0 {
		c.Note = fmt.Sprintf("%d processes of other users unreadable (environ needs root)", denied)
	}
	return c
}

// volatileDirs are where droppers put things: world-writable or gone at
// reboot.
var volatileDirs = []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/"}

func injectedLibs(procs []*proc) Check {
	c := Check{Name: "shared objects mapped from unusual paths", Ref: "§4.1, §4.4", Scanned: len(procs)}
	denied := 0
	for _, p := range procs {
		denied += unreadable(p.mapsErr)
		for _, lib := range p.libs {
			switch {
			case strings.HasSuffix(lib, " (deleted)"):
				c.add(Medium, p.subject(), "mapped %s (file unlinked after load)", lib)
			case hasAnyPrefix(lib, volatileDirs):
				c.add(Medium, p.subject(), "mapped %s", lib)
			default:
				c.add(Low, p.subject(), "mapped %s (outside system roots)", lib)
			}
		}
	}
	if denied > 0 {
		c.Note = fmt.Sprintf("%d processes of other users unreadable (maps needs root)", denied)
	}
	return c
}

// kthreadNames are comm prefixes of real kernel threads, which attackers
// borrow because `ps` shows nothing else. A real one has PPid 2 (kthreadd).
var kthreadNames = regexp.MustCompile(`^(kworker|kthreadd|ksoftirqd|kswapd|migration|rcu_|cpuhp|irq/|watchdog|khugepaged|kcompactd|oom_reaper|jbd2|kblockd|kauditd|khungtaskd|ksmd|kdevtmpfs|scsi_|nvme|ata_)`)

func masquerade(procs []*proc) Check {
	c := Check{Name: "processes disguised as kernel threads or running from volatile paths", Ref: "§4.4", Scanned: len(procs)}
	denied := 0
	for _, p := range procs {
		denied += unreadable(p.exeErr)
		kthread := p.pid == 2 || p.ppid == 2
		if !kthread && kthreadNames.MatchString(p.comm) {
			c.add(High, p.subject(), "comm imitates a kernel thread but parent is pid %d, not kthreadd", p.ppid)
		}
		if !kthread && strings.HasPrefix(p.cmdline0, "[") && strings.HasSuffix(p.cmdline0, "]") {
			c.add(High, p.subject(), "cmdline %q imitates a kernel thread", p.cmdline0)
		}
		if kthread && (p.exe != "" || p.cmdline0 != "") {
			c.add(High, p.subject(), "claims kthreadd parent but has exe=%q cmdline=%q", p.exe, p.cmdline0)
		}
		switch {
		case p.exeErr != nil:
		case strings.HasSuffix(p.exe, " (deleted)"):
			c.add(High, p.subject(), "exe %s: binary unlinked after exec", p.exe)
		case strings.HasPrefix(p.exe, "/memfd:"):
			c.add(High, p.subject(), "exe %s: fileless execution", p.exe)
		case hasAnyPrefix(p.exe, volatileDirs):
			c.add(Medium, p.subject(), "exe %s", p.exe)
		}
	}
	if denied > 0 {
		c.Note = fmt.Sprintf("%d processes of other users unreadable (exe needs root); comm/cmdline checks still applied", denied)
	}
	return c
}

func tracers(procs []*proc) Check {
	c := Check{Name: "processes with a ptrace tracer attached", Ref: "§4.4", Scanned: len(procs)}
	byPID := make(map[int]*proc, len(procs))
	for _, p := range procs {
		byPID[p.pid] = p
	}
	for _, p := range procs {
		if p.tracer == 0 {
			continue
		}
		who := "unknown"
		if t := byPID[p.tracer]; t != nil {
			who = t.comm
		}
		c.add(Info, p.subject(), "TracerPid=%d (%s)", p.tracer, who)
	}
	return c
}
