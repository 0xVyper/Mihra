package audit

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

// ftraceHooks lists kernel functions with an ftrace callback registered.
// Rootkits that hook via ftrace_ops (Reptile, Brokepkg) appear here under
// the function they hijacked; so do legitimate kprobes and live patches.
// Empty is the baseline on a host without tracing.
func ftraceHooks() Check {
	c := Check{Name: "kernel functions with ftrace callbacks", Ref: "§4.2"}
	b, err := os.ReadFile("/sys/kernel/tracing/enabled_functions")
	if err != nil {
		b, err = os.ReadFile("/sys/kernel/debug/tracing/enabled_functions")
	}
	if err != nil {
		c.skip(fmt.Errorf("%w (needs root)", err))
		return c
	}
	var fns []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			fns = append(fns, f[0])
		}
	}
	c.Scanned = len(fns)
	if len(fns) > 0 {
		c.add(Medium, "enabled_functions", "%s", fmtList(fns, 20))
	}
	return c
}

// dangerousHelpers are the helpers a tracing program needs to alter what
// user space sees or does; observability tools never call them.
var dangerousHelpers = map[asm.BuiltinFunc]string{
	asm.FnProbeWriteUser: "bpf_probe_write_user (rewrites user memory, e.g. getdents64 buffers)",
	asm.FnOverrideReturn: "bpf_override_return (changes syscall results)",
	asm.FnSendSignal:     "bpf_send_signal (kills processes from the kernel)",
}

// bpfPrograms enumerates every loaded eBPF program and disassembles it
// looking for the helpers above. Equivalent to `bpftool prog list` plus
// `bpftool prog dump xlated`. Needs CAP_SYS_ADMIN for the instructions.
func bpfPrograms() Check {
	c := Check{Name: "loaded eBPF programs", Ref: "§4.2"}
	id := ebpf.ProgramID(0)
	for {
		var err error
		id, err = ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return c
		}
		if err != nil {
			c.skip(fmt.Errorf("bpf(): %w (needs root)", err))
			return c
		}
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			c.skip(fmt.Errorf("bpf(): %w (needs root)", err))
			return c
		}
		c.Scanned++
		info, err := p.Info()
		if err != nil {
			p.Close()
			c.add(Low, fmt.Sprintf("prog %d", id), "info unavailable: %v", err)
			continue
		}
		subject := fmt.Sprintf("prog %d %s name=%q", id, info.Type, info.Name)
		uid, _ := info.CreatedByUID()
		var found []string
		insns, ierr := info.Instructions()
		for _, in := range insns {
			if in.IsBuiltinCall() {
				if why, bad := dangerousHelpers[asm.BuiltinFunc(in.Constant)]; bad {
					found = append(found, why)
				}
			}
		}
		p.Close()
		switch {
		case ierr != nil:
			c.add(Low, subject, "uid=%d tag=%s; bytecode unreadable (%v)", uid, info.Tag, ierr)
		case len(found) > 0:
			c.add(High, subject, "uid=%d tag=%s calls %s", uid, info.Tag, strings.Join(found, "; "))
		default:
			c.add(Info, subject, "uid=%d tag=%s %d insns, observe-only helpers", uid, info.Tag, len(insns))
		}
	}
}

// kernelLog reads the whole kmsg ring. The verifier prints a warning the
// moment a program using bpf_probe_write_user is loaded; it is the
// highest-fidelity signal there is for an eBPF rootkit, and it survives
// the program being unloaded.
func kernelLog() Check {
	c := Check{Name: "kernel log markers", Ref: "§4.2"}
	fd, err := unix.Open("/dev/kmsg", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		c.skip(fmt.Errorf("open /dev/kmsg: %w (needs root or dmesg_restrict=0)", err))
		return c
	}
	defer unix.Close(fd)
	buf := make([]byte, 8192)
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EAGAIN) {
			return c
		}
		if errors.Is(err, unix.EPIPE) {
			continue // ring overwrote our position; keep going
		}
		if err != nil || n == 0 {
			return c
		}
		c.Scanned++
		_, msg, ok := strings.Cut(string(buf[:n]), ";")
		if !ok {
			continue
		}
		msg = strings.TrimSpace(msg)
		switch {
		case strings.Contains(msg, "bpf_probe_write_user"):
			c.add(High, "kmsg", "%s", msg)
		case strings.Contains(msg, "module verification failed"),
			strings.Contains(msg, "taints kernel"):
			c.add(Low, "kmsg", "%s", msg)
		}
	}
}
