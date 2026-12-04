# Memória — eBPF e LD_PRELOAD: mecanismo, Go, e o que muda no czt

Data: 2026-12-04. Complementa `memoria-desenho.md` (desenho do canal) e `paper-anti-antidebug-unpacking-process-hiding.md` (§1.1 escada de análise, §4 process hiding). Decisão de contexto: czt segue como ferramenta blue team / auditoria, sem módulos ofensivos.

## 1. Os dois mecanismos

Ambos ficam entre o programa e o que ele acha que está vendo, em camadas diferentes.

### 1.1 LD_PRELOAD — hook em espaço de usuário

Binário dinâmico não chama `read()` no kernel; chama `read@libc`. O `ld.so` resolve símbolos na ordem das bibliotecas carregadas. `LD_PRELOAD=/x/evil.so` (por processo, via env) ou `/etc/ld.so.preload` (global, sem env) carrega a lib antes da libc. Se ela exporta `readdir`, todo `readdir` do processo cai nela; ela chama a original via `dlsym(RTLD_NEXT, "readdir")`, filtra e devolve.

```c
struct dirent *readdir(DIR *d) {
    static struct dirent *(*real)(DIR *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "readdir");
    struct dirent *e;
    while ((e = real(d)) && strcmp(e->d_name, "4242") == 0) ;  // PID 4242 some
    return e;
}
```

Isso é um rootkit de userland inteiro (libprocesshider ~50 linhas). `ps` lê `/proc` via `readdir` e não vê o PID.

Limites:
- Só afeta processos dinâmicos que passam pela libc. Estático não tem `ld.so`. Go sem cgo faz syscall direto (`os.ReadDir` → `getdents64`).
- Vive no processo: `.so` aparece em `/proc/<pid>/maps`, variável em `environ`, `/etc/ld.so.preload` é um arquivo. Detecção trivial.
- Não esconde de caminho direto: `stat("/proc/4242")` não passa por `readdir`.

Uso legítimo: `fake_ptrace.so` (paper §2.1), `libfaketime`, `jemalloc`, `torsocks`, sanitizers.

### 1.2 eBPF — hook dentro do kernel, sem módulo

VM dentro do kernel. Programa pequeno (C restrito → bytecode) carregado via `bpf()`; o verifier prova que termina e não lê memória inválida; JIT compila pra nativo. Anexa-se a um ponto: `tracepoint`, `kprobe` (qualquer função do kernel), `uprobe` (qualquer função de binário de usuário), LSM hooks, sockets, XDP. No evento, o kernel roda o programa inline; ele lê argumentos, registradores, memória do processo (`bpf_probe_read_user`) e escreve em mapa/ringbuf que o userland consome.

```sh
# ver packer desembrulhar (paper §3)
bpftrace -e 'tracepoint:syscalls:sys_enter_mprotect /pid == 4242/ { printf("%lx prot=%d\n", args->start, args->prot); }'

# ler argumento de função Go antes de cifrar (paper §3, strings do garble)
bpftrace -e 'uprobe:./alvo:runtime.slicebytetostring { printf("%s\n", str(reg("si"))) }'
```

Por que é um degrau abaixo de LD_PRELOAD e ptrace:
- Não toca o processo. Nada em `maps`/`environ`, `TracerPid` = 0, `PTRACE_TRACEME` do alvo tem sucesso. Anti-debug clássico é cego (paper §2.2.d, tabela §2.7).
- Pega estático, Go, qualquer coisa: hook é no kernel ou no endereço de instrução.
- Também ofensivo: `bpf_probe_write_user()` reescreve o buffer que `getdents64` devolveu. Rootkit sem módulo, sem taint (ebpfkit, TripleCross, paper §4.2.6). O kernel loga em `dmesg` quando um programa usa esse helper — detecção de maior fidelidade.

Limites:
- `CAP_BPF`/`CAP_SYS_ADMIN`. `kernel.unprivileged_bpf_disabled=1` é padrão.
- Visível pra quem olha o kernel: `bpftool prog list`, `bpftool link list`, auditd `-S bpf`. Invisível pro processo alvo, não pro host.
- Verifier limita o programa. Esconder de verdade vira gambiarra; LKM é mais poderoso e mais detectável (lockdown, assinatura).
- `io_uring` escapa de hooks `sys_enter_*` (paper §4.5). Resposta: hook em LSM (BPF LSM `file_open`, `socket_connect`), abaixo de syscall e io_uring.

### 1.3 A escada

```
LD_PRELOAD      → engana quem usa libc          | visível em maps/environ/ld.so.preload
ptrace/gdb      → engana o processo             | TracerPid, PPID, timing
eBPF            → kernel observa, processo cego | visível em bpftool/dmesg/auditd
LKM rootkit     → kernel mente pro kernel       | lockdown/LKRG/Volatility
VM introspecção → host observa, guest cego      | nada dentro do guest vê
```

Cada degrau não vê o de baixo. Quem defende escolhe onde estar (eBPF/LSM é onde Falco, Tetragon, Tracee vivem); quem ataca escolhe onde esconder.

Ligação com o desenho: anti-debug foi rejeitado porque eBPF o torna inútil. `memfd_secret()` (Camada 2) é a única mitigação de memória que afeta eBPF de verdade: página fora do direct map, `bpf_probe_read_user` falha nela.

## 2. Em Go

Resumo: eBPF em Go é o padrão da indústria; LD_PRELOAD em Go é possível e má ideia.

### 2.1 LD_PRELOAD — Go como alvo (o que importa pro czt)

Go sem cgo é estático e imune. Depende de `CGO_ENABLED=0`: com cgo (default quando há gcc), `net` e `os/user` linkam libc pra DNS/`getpwnam`, o binário vira dinâmico e obedece `ld.so.preload`. czt depende só de `x/sys`, `quic-go`, `edwards25519` — nada exige cgo.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' ./cmd/czt
file czt   # "statically linked"
```

Compra imunidade ao paper §4.1 inteiro e é pré-requisito do build reprodutível.

### 2.2 LD_PRELOAD — Go como hook

Dá com `-buildmode=c-shared`:

```go
package main

/*
#define _GNU_SOURCE
#include <dlfcn.h>
#include <dirent.h>
*/
import "C"

//export readdir
func readdir(d *C.DIR) *C.struct_dirent { /* dlsym(RTLD_NEXT) + filtro */ }

func main() {}
```

Funciona em demo, quebra em produção: a `.so` carrega o runtime Go inteiro em cada processo (threads, handlers `SIGURG`/`SIGPROF`, GC), interfere com `fork()` sem `exec`, `init` do runtime roda antes do `main` do hospedeiro. C de 50 linhas é a ferramenta certa. Nenhum rootkit de userland real é em Go.

### 2.3 eBPF — modelo

O programa BPF não é Go: C restrito compilado pelo clang (ou Rust via `aya`). Go é o loader/controlador: carrega, verifier, anexa, lê mapas/ringbuf. Tracee, Tetragon, Cilium, Inspektor Gadget, Pixie.

Bibliotecas:
- `cilium/ebpf` — Go puro, sem libbpf, sem cgo. `bpf2go` compila o C e gera Go com objetos embutidos (`go:embed`). CO-RE/BTF. Escolha.
- `aquasecurity/libbpfgo` — cgo sobre libbpf (Tracee). Perde o estático.
- `iovisor/gobpf` — BCC, morto.

### 2.4 eBPF — exemplo mínimo: `mprotect` de um PID

`mprotect.c`:
```c
//go:build ignore
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct ev { u32 pid; u64 addr; u64 len; u32 prot; };

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 16); } events SEC(".maps");
const volatile u32 target_pid = 0;

SEC("tracepoint/syscalls/sys_enter_mprotect")
int on_mprotect(struct trace_event_raw_sys_enter *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid && pid != target_pid) return 0;
    struct ev *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return 0;
    e->pid = pid; e->addr = ctx->args[0]; e->len = ctx->args[1]; e->prot = ctx->args[2];
    bpf_ringbuf_submit(e, 0);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
```

`main.go`:
```go
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target amd64 mprotect mprotect.c

func main() {
    rlimit.RemoveMemlock()
    spec, _ := loadMprotect()
    spec.Variables["target_pid"].Set(uint32(pid))      // constante do .rodata, antes do load
    var objs mprotectObjects
    spec.LoadAndAssign(&objs, nil)                      // bpf(BPF_PROG_LOAD) → verifier → JIT
    defer objs.Close()
    tp, _ := link.Tracepoint("syscalls", "sys_enter_mprotect", objs.OnMprotect, nil)
    defer tp.Close()
    rd, _ := ringbuf.NewReader(objs.Events)
    for {
        rec, _ := rd.Read()
        e := (*ev)(unsafe.Pointer(&rec.RawSample[0]))
        fmt.Printf("pid=%d addr=%x len=%d prot=%d\n", e.Pid, e.Addr, e.Len, e.Prot)
    }
}
```

`go generate && CGO_ENABLED=0 go build` → binário estático com `.o` embutido. Build: clang + `vmlinux.h` (`bpftool btf dump file /sys/kernel/btf/vmlinux format c`). Runtime: kernel com BTF, `CAP_BPF`+`CAP_PERFMON` (ou root).

Uprobe em função Go: `link.OpenExecutable("./alvo").Uprobe("runtime.slicebytetostring", prog, nil)`. Package `asm` do cilium/ebpf monta programa em Go puro sem clang; só vale pra ~10 instruções.

### 2.5 eBPF — auditor sem carregar programa

Enumerar o que outros carregaram é só `bpf()` syscall:

```go
for id, err := ebpf.ProgramGetNextID(0); err == nil; id, err = ebpf.ProgramGetNextID(id) {
    p, _ := ebpf.NewProgramFromID(id)
    info, _ := p.Info()
    insns, _ := info.Instructions()
    for _, in := range insns {
        if in.IsBuiltinCall() && asm.BuiltinFunc(in.Constant) == asm.FnProbeWriteUser {
            // candidato a rootkit: escreve em memória de usuário
        }
    }
}
```

É `bpftool prog list` + `dump xlated` (paper §4.2) em Go puro. Exige `CAP_SYS_ADMIN`.

## 3. O que muda no czt

1. **Build:** `CGO_ENABLED=0` obrigatório e verificado (`file` no CI). Não está fixado hoje.
2. **Onde roda o coletor:** `mod` roda no cliente (`mod.Session.Exec` manda argv pro servidor), mas o alvo da inspeção é o servidor. Coletor = subcomando `czt audit ...` no mesmo binário, chamado via `Exec` com `argv[0]` na allowlist. Mesmo padrão de `serve`/`connect`/`keygen`.
3. **Privilégio:** `DynamicUser=yes` + `NoNewPrivileges` (Camada 1) vs `CAP_BPF`/`CAP_SYS_ADMIN`. Dois níveis:
   - *Sem privilégio* (sob o `DynamicUser`): `/etc/ld.so.preload`; bruteforce de PID `kill(pid,0)` vs `readdir /proc`; bind-mounts em `/proc/` via `mountinfo`; `exe → (deleted)`/`memfd`; `comm` vs `maps` de "kworker". Cobre paper §4.1, §4.3, §4.4 e boa parte de §4.2 sem eBPF. Só `x/sys`.
   - *Privilegiado* (unit separada, `AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN`, só `audit`): enumeração de programas BPF (§2.5), `/sys/kernel/tracing/enabled_functions`, `kallsyms` vs syscall table, opcionalmente sensores residentes (`sched_process_exec`, LSM `file_open`). Adiciona `cilium/ebpf`, Go puro, mantém estático.
4. **Próximo passo proposto:** `czt audit hiding`, nível sem privilégio, saída JSON, zero dependência nova, zero capability.
