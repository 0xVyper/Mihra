package audit

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// hiddenPIDs asks the kernel about every possible PID with kill(pid, 0),
// which answers from the PID table and never touches /proc. A PID that is
// alive (nil or EPERM) but absent from readdir(/proc) is hidden from every
// tool that lists /proc: ps, top, pgrep. This is what `unhide sys` does.
func hiddenPIDs(seen map[int]struct{}) Check {
	c := Check{Name: "PIDs alive for the kernel but missing from /proc listing", Ref: "§4.2"}
	b, err := os.ReadFile("/proc/sys/kernel/pid_max")
	if err != nil {
		c.skip(err)
		return c
	}
	pidMax, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	c.Scanned = pidMax

	var candidates []int
	for pid := 1; pid <= pidMax; pid++ {
		if _, ok := seen[pid]; ok {
			continue
		}
		if err := unix.Kill(pid, 0); !errors.Is(err, unix.ESRCH) {
			candidates = append(candidates, pid)
		}
	}
	if len(candidates) == 0 {
		return c
	}

	// Processes that started during the sweep are the expected cause.
	// Re-list and keep only what is still alive and still unlisted.
	_, now := scanProcs()
	for _, pid := range candidates {
		if _, ok := now[pid]; ok {
			continue
		}
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			continue
		}
		// Most hooks filter readdir only; the entry is still reachable by
		// path. When it is not, the hiding is deeper (DKOM, IDR removal).
		if comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
			c.add(High, fmt.Sprintf("pid %d", pid), "not listed by readdir(/proc) but /proc/%d/comm=%s reachable by path: readdir filtering", pid, strings.TrimSpace(string(comm)))
		} else {
			c.add(High, fmt.Sprintf("pid %d", pid), "alive (kill(pid,0)) but /proc/%d unreachable: kernel-level hiding", pid)
		}
	}
	return c
}
