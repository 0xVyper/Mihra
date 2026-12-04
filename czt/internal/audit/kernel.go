package audit

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

var procPIDMount = regexp.MustCompile(`^/proc/[0-9]+(/|$)`)

// procMounts looks for anything mounted over /proc: a bind mount of an
// empty dir on /proc/<pid> hides one process with a single command, an
// overlay replaces the whole view. hidepid is reported so the reader knows
// the audit itself may be blinded.
func procMounts() Check {
	c := Check{Name: "mounts over /proc", Ref: "§4.3"}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		c.skip(err)
		return c
	}
	for _, line := range strings.Split(string(b), "\n") {
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		f := strings.Fields(pre)
		g := strings.Fields(post)
		if len(f) < 5 || len(g) < 3 {
			continue
		}
		c.Scanned++
		point := mountEscapes.Replace(f[4])
		fstype, superOpts := g[0], g[2]
		switch {
		case point == "/proc":
			if fstype != "proc" {
				c.add(High, point, "filesystem type %s, not proc", fstype)
			}
			if i := strings.Index(superOpts, "hidepid="); i >= 0 {
				c.add(Info, point, "mounted with %s: other users' processes are invisible to this audit unless run as root", superOpts[i:])
			}
		case procPIDMount.MatchString(point):
			c.add(High, point, "%s mounted over a process directory (src %s): hides that pid from /proc readers", fstype, mountEscapes.Replace(f[3]))
		case strings.HasPrefix(point, "/proc/") && point != "/proc/sys/fs/binfmt_misc":
			c.add(Medium, point, "%s mounted inside /proc (src %s)", fstype, mountEscapes.Replace(f[3]))
		}
	}
	return c
}

// hiddenModules compares two views the kernel keeps of loaded modules.
// /proc/modules walks the module list, which a rootkit unlinks itself from
// (list_del); /sys/module/<name>/initstate exists only for loadable modules
// and lives in a kobject most rootkits forget to remove.
func hiddenModules() Check {
	c := Check{Name: "kernel modules in /sys/module but not in /proc/modules", Ref: "§4.2"}
	b, err := os.ReadFile("/proc/modules")
	if err != nil {
		c.skip(err)
		return c
	}
	listed := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if name, _, ok := strings.Cut(line, " "); ok {
			listed[name] = true
		}
	}
	ents, err := os.ReadDir("/sys/module")
	if err != nil {
		c.skip(err)
		return c
	}
	for _, e := range ents {
		state, err := os.ReadFile("/sys/module/" + e.Name() + "/initstate")
		if err != nil {
			continue // built-in: no initstate
		}
		c.Scanned++
		if !listed[e.Name()] {
			c.add(High, e.Name(), "initstate=%s in sysfs but absent from /proc/modules (unlinked from the module list)", strings.TrimSpace(string(state)))
		}
	}
	return c
}

// taintFlags follows Documentation/admin-guide/tainted-kernels.rst.
const taintFlags = "PFSRMBUDAWCIOELKXTN"

func taint() Check {
	c := Check{Name: "kernel taint and lockdown", Ref: "§4.2"}
	b, err := os.ReadFile("/proc/sys/kernel/tainted")
	if err != nil {
		c.skip(err)
		return c
	}
	c.Scanned = 1
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	var flags []byte
	for i := 0; i < len(taintFlags); i++ {
		if n&(1<<i) != 0 {
			flags = append(flags, taintFlags[i])
		}
	}
	if len(flags) > 0 {
		sev := Info
		if strings.ContainsAny(string(flags), "OEF") {
			sev = Low // out-of-tree, unsigned or force-loaded module: how a rootkit LKM shows up
		}
		c.add(sev, "tainted", "%d flags=%s (P proprietary, O out-of-tree, E unsigned, F forced load)", n, flags)
	}
	if ld, err := os.ReadFile("/sys/kernel/security/lockdown"); err == nil {
		s := strings.TrimSpace(string(ld))
		if strings.Contains(s, "[none]") {
			c.add(Low, "lockdown", "%s: unsigned modules and /dev/mem access allowed", s)
		} else {
			c.add(Info, "lockdown", "%s", s)
		}
	}
	return c
}

// posture reports the sysctls that decide how hard each hiding technique
// is on this host. Weak values are Low, not findings of compromise.
func posture() Check {
	c := Check{Name: "kernel hardening sysctls", Ref: "§4.2, §4.5"}
	keys := []struct {
		path, want, why string
	}{
		{"kernel/unprivileged_bpf_disabled", "1", "any user can load eBPF"},
		{"kernel/yama/ptrace_scope", "1", "any process can ptrace its peers"},
		{"kernel/modules_disabled", "1", "modules can still be loaded (expected on most hosts)"},
		{"kernel/dmesg_restrict", "1", "kernel log readable by all users"},
		{"kernel/kptr_restrict", "1", "kernel addresses exposed in kallsyms"},
		{"kernel/io_uring_disabled", "2", "io_uring bypasses syscall tracing"},
	}
	for _, k := range keys {
		b, err := os.ReadFile("/proc/sys/" + k.path)
		if err != nil {
			continue
		}
		c.Scanned++
		v := strings.TrimSpace(string(b))
		name := strings.ReplaceAll(k.path, "/", ".")
		if v == "0" {
			c.add(Low, name, "%s (want %s): %s", v, k.want, k.why)
		} else {
			c.add(Info, name, "%s", v)
		}
	}
	return c
}

func fmtList(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s, … %d more", strings.Join(items[:limit], ", "), len(items)-limit)
}
