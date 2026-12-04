// labkit: the "attacker" side of the hiding lab, driven over czt by the
// /ld_preload, /ebpf and /masq slash commands. Every scenario has the same
// three verbs, so a czt exec (one short-lived process per stream) can
// start something that outlives the stream and come back for it later:
//
//	labkit <scenario> start [target]   daemonize, record pids and target in run/
//	labkit <scenario> stop             SIGTERM what start recorded
//	labkit <scenario> status           is it alive, and what does the host see
//
// Scenarios and what their target means:
//
//	preload [comm]  a process carrying LD_PRELOAD=hide.so, the
//	                libprocesshider pattern: every libc reader loaded with
//	                it stops seeing processes named comm. Without a target
//	                a lab-victim process is started and hidden. status shows
//	                ps with and without the hook. Unprivileged.
//	bpf [pid]       a tracepoint on getdents64 that counts directory
//	                listings, host-wide or for one pid, and links
//	                bpf_probe_write_user, the helper eBPF rootkits use to
//	                rewrite the dirent buffer. It is never armed. Needs
//	                root; the kernel logs a warning at load that outlives
//	                stop.
//	masq [name]     this process renamed to look like a kernel thread
//	                (default kworker/u8:3). Unprivileged.
//
// `labkit <scenario> run <target>` is the foreground body start daemonizes.
// State lives next to the binary (/tmp/czt-lab/run), which the audit flags
// on purpose. The BPF program is assembled in Go, so the lab builds with
// the Go toolchain alone.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const usage = "usage: labkit preload|bpf|masq start [target] | stop | status"

var (
	self, _ = os.Executable()
	labDir  = filepath.Dir(self)
	runDir  = filepath.Join(labDir, "run")
	hideSO  = filepath.Join(labDir, "hide.so")
	victim  = filepath.Join(labDir, "lab-victim")
)

type scenario struct {
	// start spawns the detached processes for target and returns their pids.
	start func(target string) ([]int, error)
	// run is the foreground body for daemonized scenarios; nil when start
	// launches other binaries.
	run func(target string) error
	// view prints what the host sees, after the generic alive check.
	view func(target string) error
}

var scenarios = map[string]scenario{
	"preload": {start: startPreload, view: viewPreload},
	"bpf":     {start: startSelf("bpf", checkPID), run: runBPF, view: viewLog("bpf")},
	"masq":    {start: startSelf("masq", nil), run: runMasq, view: viewMasq},
}

func main() {
	if len(os.Args) < 3 || len(os.Args) > 4 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	name, verb := os.Args[1], os.Args[2]
	target := ""
	if len(os.Args) == 4 {
		target = os.Args[3]
	}
	sc, ok := scenarios[name]
	if !ok {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch {
	case verb == "start":
		err = start(name, sc, target)
	case verb == "stop" && target == "":
		err = stop(name)
	case verb == "status" && target == "":
		err = status(name, sc)
	case verb == "run" && sc.run != nil:
		err = sc.run(target)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "labkit:", err)
		os.Exit(1)
	}
}

// --- generic verbs ---------------------------------------------------------

func pidFile(name string) string    { return filepath.Join(runDir, name+".pid") }
func logFile(name string) string    { return filepath.Join(runDir, name+".log") }
func targetFile(name string) string { return filepath.Join(runDir, name+".target") }

func readPIDs(name string) []int {
	b, err := os.ReadFile(pidFile(name))
	if err != nil {
		return nil
	}
	var pids []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			pids = append(pids, n)
		}
	}
	return pids
}

func readTarget(name string) string {
	b, _ := os.ReadFile(targetFile(name))
	return strings.TrimSpace(string(b))
}

func alive(pid int) bool {
	err := unix.Kill(pid, 0)
	return err == nil || errors.Is(err, unix.EPERM)
}

func livePIDs(name string) []int {
	var out []int
	for _, pid := range readPIDs(name) {
		if alive(pid) {
			out = append(out, pid)
		}
	}
	return out
}

func start(name string, sc scenario, target string) error {
	if live := livePIDs(name); len(live) > 0 {
		return fmt.Errorf("%s already running: pids %v (stop it first)", name, live)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	pids, err := sc.start(target)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, pid := range pids {
		fmt.Fprintf(&b, "%d\n", pid)
	}
	if err := os.WriteFile(pidFile(name), []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(targetFile(name), []byte(target+"\n"), 0o644); err != nil {
		return err
	}
	// Give daemons a moment to fail at startup (bpf without root) so the
	// error is reported here and not on the next status.
	time.Sleep(300 * time.Millisecond)
	if sc.run != nil && len(livePIDs(name)) == 0 {
		log, _ := os.ReadFile(logFile(name))
		os.Remove(pidFile(name))
		os.Remove(targetFile(name))
		return fmt.Errorf("%s exited at startup: %s", name, strings.TrimSpace(string(log)))
	}
	fmt.Printf("%s started: pids %v target=%q\n", name, pids, target)
	return nil
}

func stop(name string) error {
	pids := readPIDs(name)
	if len(pids) == 0 {
		fmt.Printf("%s: not running\n", name)
		return nil
	}
	for _, pid := range pids {
		if alive(pid) {
			unix.Kill(pid, unix.SIGTERM)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(livePIDs(name)) > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	for _, pid := range livePIDs(name) {
		unix.Kill(pid, unix.SIGKILL)
	}
	os.Remove(pidFile(name))
	os.Remove(targetFile(name))
	fmt.Printf("%s stopped: pids %v\n", name, pids)
	return nil
}

func status(name string, sc scenario) error {
	pids := readPIDs(name)
	if len(pids) == 0 {
		fmt.Printf("%s: not running\n", name)
		return nil
	}
	target := readTarget(name)
	for _, pid := range pids {
		state := "alive"
		if !alive(pid) {
			state = "gone"
		}
		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		fmt.Printf("%s: pid %d %s %s target=%q\n", name, pid, strings.TrimSpace(string(comm)), state, target)
	}
	return sc.view(target)
}

// spawn starts argv detached: own session, stdio on /dev/null or a log, so
// the czt exec that called us can end without taking it along.
func spawn(argv []string, env []string, log string) (int, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if log != "" {
		f, err := os.OpenFile(log, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		cmd.Stdout, cmd.Stderr = f, f
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	cmd.Process.Release()
	return pid, nil
}

// startSelf daemonizes `labkit <name> run <target>`; validate, when set,
// rejects a bad target before anything is spawned.
func startSelf(name string, validate func(string) error) func(string) ([]int, error) {
	return func(target string) ([]int, error) {
		if validate != nil {
			if err := validate(target); err != nil {
				return nil, err
			}
		}
		pid, err := spawn([]string{self, name, "run", target}, os.Environ(), logFile(name))
		if err != nil {
			return nil, err
		}
		return []int{pid}, nil
	}
}

func checkPID(target string) error {
	if target == "" {
		return nil
	}
	pid, err := strconv.Atoi(target)
	if err != nil || pid <= 0 {
		return fmt.Errorf("target must be a pid, got %q", target)
	}
	if !alive(pid) {
		return fmt.Errorf("pid %d is not running", pid)
	}
	return nil
}

func viewLog(name string) func(string) error {
	return func(string) error {
		b, err := os.ReadFile(logFile(name))
		if err != nil {
			return err
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) > 6 {
			lines = lines[len(lines)-6:]
		}
		for _, l := range lines {
			fmt.Printf("  log: %s\n", l)
		}
		return nil
	}
}

// --- preload ---------------------------------------------------------------

// startPreload launches a process that carries the hook, configured to
// hide comm. The hook only matters to libc readers, so the carrier is a
// plain dynamic sleep: it has LD_PRELOAD in environ and hide.so in maps,
// which is what the audit keys on. With no target a lab-victim is started
// to be the hidden one. Nothing is written to /etc/ld.so.preload.
func startPreload(comm string) ([]int, error) {
	if _, err := os.Stat(hideSO); err != nil {
		return nil, fmt.Errorf("%w (run lab.sh)", err)
	}
	var pids []int
	if comm == "" {
		v, err := spawn([]string{victim, "infinity"}, nil, "")
		if err != nil {
			return nil, err
		}
		pids = append(pids, v)
		comm = "lab-victim"
	} else if len(comm) > 15 || strings.ContainsAny(comm, " /") {
		return nil, fmt.Errorf("target must be a comm (15 chars max, as in /proc/<pid>/comm), got %q", comm)
	} else if ps, _ := ps(comm, nil); ps == "" {
		return nil, fmt.Errorf("no process with comm %q on this host", comm)
	}
	c, err := spawn([]string{"/usr/bin/sleep", "infinity"}, []string{"LD_PRELOAD=" + hideSO, "HIDE_COMM=" + comm}, "")
	if err != nil {
		for _, pid := range pids {
			unix.Kill(pid, unix.SIGKILL)
		}
		return nil, err
	}
	fmt.Printf("hiding comm=%s from libc readers loaded with hide.so\n", comm)
	return append(pids, c), nil
}

// viewPreload runs ps twice, with and without the hook, and shows what each
// one lists for the target. ps goes through libc readdir, so the hooked run
// comes back empty while the process is right there.
func viewPreload(comm string) error {
	if comm == "" {
		comm = "lab-victim"
	}
	plain, err := ps(comm, nil)
	if err != nil {
		return err
	}
	hooked, err := ps(comm, []string{"LD_PRELOAD=" + hideSO, "HIDE_COMM=" + comm})
	if err != nil {
		return err
	}
	fmt.Printf("  ps -C %-16s                    : %s\n", comm, orNothing(plain))
	fmt.Printf("  LD_PRELOAD=hide.so ps -C %-16s : %s\n", comm, orNothing(hooked))
	return nil
}

func ps(comm string, env []string) (string, error) {
	cmd := exec.Command("/usr/bin/ps", "-C", comm, "-o", "pid=,comm=")
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) { // ps exits 1 when nothing matches
		return "", err
	}
	return strings.Join(strings.Fields(out.String()), " "), nil
}

func orNothing(s string) string {
	if s == "" {
		return "(nothing)"
	}
	return s
}

// --- bpf -------------------------------------------------------------------

// state[0] = {count u64, armed u64, target u64}. count is bumped on every
// getdents64 from target (0 = any pid). armed is the user address the
// program would overwrite with zeros; it stays 0, so the write path is
// never taken. The verifier cannot know that (the value comes from a map),
// so the helper is linked in and the kernel logs its warning at load time.
func runBPF(target string) error {
	tpid, _ := strconv.ParseUint(target, 10, 32)
	if err := rlimit.RemoveMemlock(); err != nil {
		return err
	}
	state, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "lab_state", Type: ebpf.Array, KeySize: 4, ValueSize: 24, MaxEntries: 1,
	})
	if err != nil {
		return fmt.Errorf("map: %w (root?)", err)
	}
	defer state.Close()
	var init [24]byte
	binary.LittleEndian.PutUint64(init[16:], tpid)
	if err := state.Put(uint32(0), init); err != nil {
		return err
	}

	insns := asm.Instructions{
		// v = map_lookup_elem(&state, &key0)
		asm.StoreImm(asm.RFP, -4, 0, asm.Word),
		asm.LoadMapPtr(asm.R1, state.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.Mov.Reg(asm.R6, asm.R0),
		// if (v->target && v->target != tgid) goto exit
		asm.LoadMem(asm.R7, asm.R6, 16, asm.DWord),
		asm.JEq.Imm(asm.R7, 0, "count"),
		asm.FnGetCurrentPidTgid.Call(),
		asm.RSh.Imm(asm.R0, 32),
		asm.JNE.Reg(asm.R0, asm.R7, "exit"),
		// __sync_fetch_and_add(&v->count, 1)
		asm.Mov.Imm(asm.R1, 1).WithSymbol("count"),
		asm.StoreXAdd(asm.R6, asm.R1, asm.DWord),
		// if (!v->armed) goto exit
		asm.LoadMem(asm.R3, asm.R6, 8, asm.DWord),
		asm.JEq.Imm(asm.R3, 0, "exit"),
		// bpf_probe_write_user((void *)v->armed, &zero, 8)
		asm.StoreImm(asm.RFP, -16, 0, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R3),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -16),
		asm.Mov.Imm(asm.R3, 8),
		asm.FnProbeWriteUser.Call(),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: "lab_getdents", Type: ebpf.TracePoint, Instructions: insns, License: "GPL",
	})
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	defer prog.Close()
	tp, err := link.Tracepoint("syscalls", "sys_enter_getdents64", prog, nil)
	if err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	defer tp.Close()

	info, _ := prog.Info()
	id, _ := info.ID()
	scope := "host-wide"
	if tpid != 0 {
		scope = fmt.Sprintf("pid %d", tpid)
	}
	fmt.Printf("loaded prog id=%d name=%s on tracepoint syscalls:sys_enter_getdents64, counting %s\n", id, info.Name, scope)
	fmt.Println("the kernel just logged: '... is installing a program with bpf_probe_write_user helper that may corrupt user memory!'")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	var last uint64
	for {
		select {
		case <-stop:
			fmt.Println("unloaded; the dmesg line stays")
			return nil
		case <-tick.C:
			var v [24]byte
			if err := state.Lookup(uint32(0), &v); err != nil {
				return err
			}
			n := binary.LittleEndian.Uint64(v[:8])
			fmt.Printf("getdents64 calls %s: %d (+%d in 5s)\n", scope, n, n-last)
			last = n
		}
	}
}

// --- masq ------------------------------------------------------------------

// runMasq makes `ps` show a kernel-thread name. comm, cmdline and the exe
// path all lie in user space; PPid does not, and that is what the audit
// keys on.
func runMasq(name string) error {
	if name == "" {
		name = "kworker/u8:3"
	}
	comm := append([]byte(name), 0)
	if err := unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&comm[0])), 0, 0, 0); err != nil {
		return err
	}
	fmt.Printf("pid %d now has comm=%s, exe=%s, ppid=%d; sleeping\n", os.Getpid(), name, self, os.Getppid())
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	return nil
}

func viewMasq(string) error {
	for _, pid := range livePIDs("masq") {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Name:") || strings.HasPrefix(line, "PPid:") {
				fmt.Printf("  %s\n", strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return nil
}
