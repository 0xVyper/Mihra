# Contornando anti-debug, packers e process hiding em Linux: um guia técnico para o analista defensivo

Versão 1.0 — 2026-12-04
Escopo: Linux x86-64 (kernel ≥ 5.x), binários nativos (C/C++/Go/Rust), com notas sobre ARM64 onde diverge.
Público: analistas de malware, DFIR, detection engineering.

---

## Resumo

Técnicas de anti-análise — detecção de debugger, packers com auto-decifração, ocultação de processo — têm uma propriedade em comum: a decisão é tomada **na máquina do analista**, em código que o analista controla. Isso as torna, sem exceção, contornáveis. Este documento cataloga as técnicas encontradas em malware Linux e em software comercial, o mecanismo exato de cada uma, e o contorno correspondente com comandos reproduzíveis. A segunda metade inverte o ponto de vista: como detectar, em produção, que um processo está tentando se esconder ou resistir a análise, e como transformar cada técnica em telemetria. A tese central: a presença de anti-análise é, por si só, um indicador — software legítimo raramente precisa dela.

---

## 1. Modelo e princípios

### 1.1 Por que anti-análise sempre perde

Um binário em execução depende de três coisas que o analista controla totalmente:

1. **O kernel** — toda syscall passa por ele; pode ser instrumentado (ptrace, eBPF, ftrace, auditd), modificado (módulo, patch) ou substituído (emulação, VM com introspecção).
2. **O loader e as bibliotecas** — `ld.so`, `libc`; podem ser hookadas (`LD_PRELOAD`), substituídas, ou o binário pode ser relinkado.
3. **A memória do processo** — tem que estar em claro na RAM e nos registradores no momento do uso; pode ser lida (ptrace, `/proc/pid/mem`, core dump, snapshot de VM) e escrita (patch de instruções).

Cada técnica de anti-análise verifica uma dessas superfícies. Contorno = agir uma camada abaixo da verificação. A escada, do mais barato ao mais robusto:

```
patch estático (1 byte)
  → hook de biblioteca (LD_PRELOAD)
    → interceptação de syscall (gdb catch syscall, strace -e inject, seccomp)
      → instrumentação dinâmica (Frida, eBPF uprobes)
        → gravação determinística (rr)
          → emulação (QEMU-user, Qiling, Unicorn)
            → introspecção de VM (LibVMI, snapshot + Volatility)
```

Cada degrau abaixo é invisível aos degraus acima. Anti-debug via `ptrace` não vê eBPF; anti-VM não vê um hipervisor que não se anuncia; nenhum deles vê um snapshot de memória tirado pelo host.

### 1.2 Ambiente mínimo

- VM descartável (snapshot antes de cada execução), sem rede ou com rede simulada (INetSim / FakeNet-NG).
- Kernel com `CONFIG_DEBUG_INFO_BTF`, `CONFIG_BPF_SYSCALL`, `CONFIG_FTRACE`, `CONFIG_KPROBES`.
- `sysctl kernel.yama.ptrace_scope=0` na VM de análise.
- Ferramentas: `gdb` + `gef`/`pwndbg`, `rr`, `strace`, `ltrace`, `bpftrace`, `bpftool`, `frida`, `radare2`/`rizin`, Ghidra, `binwalk`, `upx`, `pyelftools`, `volatility3`, `unhide`.
- Para Go: Ghidra ≥ 11 (analisador Go nativo), `GoReSym`, `redress`, `delve`.

---

## 2. Anti-debug: técnicas e contornos

### 2.1 `ptrace(PTRACE_TRACEME)` — auto-trace

**Mecanismo.** Um processo só pode ter um tracer. O binário chama `ptrace(PTRACE_TRACEME, 0, 0, 0)`; se retorna `-1`/`EPERM`, já há um debugger anexado. Variantes: fork de um filho que faz `PTRACE_ATTACH` no pai (ocupa o slot de tracer); chamar `ptrace` via `syscall()` direto para fugir de hooks em libc; verificar várias vezes ao longo da execução.

**Contornos.**

*a) Hook em libc (binários dinâmicos):*
```c
// fake_ptrace.c
long ptrace(int request, ...) { return 0; }
```
```sh
gcc -shared -fPIC -o fake_ptrace.so fake_ptrace.c
LD_PRELOAD=./fake_ptrace.so gdb ./alvo
```
Falha se o binário é estático (Go por padrão, `-static`) ou invoca `syscall(SYS_ptrace, ...)`.

*b) Interceptar a syscall no gdb:*
```
(gdb) catch syscall ptrace
(gdb) run
# para na entrada; continue até o retorno
(gdb) continue
# no retorno: rax = valor de retorno
(gdb) set $rax = 0
(gdb) continue
```
Automatizável com `commands`:
```
(gdb) catch syscall ptrace
(gdb) commands
> silent
> if $rax == -1
>   set $rax = 0
> end
> continue
> end
```
Em ARM64 o registrador de retorno é `x0`.

*c) `strace` com injeção:*
```sh
strace -f -e inject=ptrace:retval=0 ./alvo
```
Útil para observar o fluxo sem debugger, já que `strace` ocupa o slot de tracer e injeta o retorno falso.

*d) Patch estático:* localizar a comparação após a chamada (`cmp rax, -1` / `test rax, rax`) e inverter o salto ou trocar por `nop`. Em Go, procurar `syscall.Syscall` com `SYS_PTRACE` (101 em x86-64) como primeiro argumento.

*e) Fugir do ptrace:* usar eBPF (`bpftrace -e 'uprobe:./alvo:funcao { ... }'`) ou Frida, que não usam ptrace para a instrumentação em si (Frida usa ptrace só para injeção inicial e depois desanexa — o `PTRACE_TRACEME` posterior do alvo vai ter sucesso).

*f) Variante fork+attach:* o filho que anexa o pai pode ser morto, ou interceptado com `catch syscall clone` / `set follow-fork-mode child` para falsificar o `PTRACE_ATTACH` dele também.

### 2.2 `/proc/self/status` — `TracerPid`

**Mecanismo.** Lê `/proc/self/status`, procura `TracerPid:\t` e compara com 0. Variantes: `/proc/self/stat` campo 4 (PPID) comparado a nomes conhecidos; `/proc/self/task/*/status`; ler via `openat` + `read` em syscall direta.

**Contornos.**

*a) Hook de `fopen`/`open`/`read` via `LD_PRELOAD`* que, ao detectar o caminho, devolve conteúdo com `TracerPid:\t0`. Trabalhoso e frágil.

*b) Namespace de mount com `/proc` falso:*
```sh
# dentro de um unshare -m, bind-mount um arquivo preparado sobre /proc/<pid>/status
# não funciona para /proc/self (symlink resolvido no kernel), mas funciona para
# bind-mounts sobre /proc inteiro via FUSE que reescreve 'TracerPid'
```
Há implementações FUSE prontas (ex.: projetos "fake-proc") que interceptam só o arquivo `status`.

*c) Breakpoint na comparação:* `catch syscall openat` com condição no caminho (`$_streq((char*)$rsi, "/proc/self/status")`), depois breakpoint após o `read` e edição do buffer em memória.

*d) Não usar ptrace:* eBPF/Frida/rr não alteram `TracerPid` (rr usa ptrace — não serve aqui; Frida pós-injeção não). Emulação com Qiling: o `/proc` é virtualizado, `TracerPid` é sempre 0.

### 2.3 Verificação do processo pai

**Mecanismo.** `getppid()` → lê `/proc/<ppid>/comm` ou `cmdline`, compara com `gdb`, `strace`, `ltrace`, `lldb`, `rr`, `frida`.

**Contorno.** Lançar o alvo via `exec` a partir de um shell com nome inofensivo, ou renomear o binário do debugger (`cp $(which gdb) ./bash`). No gdb, `set startup-with-shell on` faz o pai imediato ser `/bin/sh`; muitas checagens só olham o pai direto. Ou patch da string de comparação.

### 2.4 Detecção por ambiente

**Mecanismo.** gdb exporta `LINES` e `COLUMNS` para o inferior; `LD_PRELOAD` presente no `environ`; `/proc/self/maps` contendo `frida-agent`, `libdl` de injeção, `linux-vdso` ausente (emulação); fds abertos além de 0/1/2 (gdb herda alguns).

**Contornos.**
```
(gdb) unset environment LINES
(gdb) unset environment COLUMNS
(gdb) set startup-with-shell off
```
Para `LD_PRELOAD`, o hook pode apagar a própria entrada de `environ` no construtor (`__attribute__((constructor))`) e `unsetenv`. Para `/proc/self/maps`, a resposta é o mesmo FUSE de 2.2 ou renomear a biblioteca injetada.

### 2.5 Timing (`rdtsc`, `clock_gettime`)

**Mecanismo.** Mede ciclos/tempo entre dois pontos; single-stepping ou breakpoints inflam o delta em ordens de grandeza. Variantes: `rdtscp`, `CLOCK_MONOTONIC_RAW`, comparar `rdtsc` com `clock_gettime` (detecta emulação de só um deles).

**Contornos.**

*a) `rr` (record and replay):* grava uma execução sem breakpoints (`rr record ./alvo`), depois depura o replay (`rr replay`) com breakpoints, reverse-step, watchpoints — o tempo observado pelo programa é o da gravação. `rr` intercepta `rdtsc` via `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` e emula de forma determinística.

*b) Hardware breakpoints* (`hbreak`, `watch`) em vez de `int3`: não alteram o código, e o custo só aparece quando disparam. Para checagens de timing que envolvem a região inteira, não basta.

*c) Patch:* a constante do threshold (`cmp rax, 0x1000` típico) é localizável; trocar por `0x7fffffff`.

*d) Em VM:* `rdtsc` pode ser interceptado pelo hipervisor (KVM: `tsc-deadline`, `rdtsc exiting`); em QEMU com TCG o TSC é virtual. Qiling permite hook em `rdtsc`.

### 2.6 Detecção de breakpoints em software (`0xCC`)

**Mecanismo.** Calcula checksum do próprio `.text` (ou de funções críticas) e compara com valor embutido; ou varre em busca de `0xCC`. `int3` inserido pelo debugger altera o byte.

**Contornos.**
- Hardware breakpoints (`hbreak` — 4 disponíveis em x86, registradores DR0–DR3). Não tocam a memória.
- Breakpoint no cálculo do checksum e substituição do resultado (`set $rax = <esperado>`).
- `rr`: o replay não insere `int3` no código do alvo visto por ele? Insere, mas `rr` pode ser instruído a usar hardware breakpoints; além disso o checksum na *gravação* foi correto, e o replay reproduz o resultado gravado da syscall, mas o cálculo em userland acontece de novo — use `hbreak` no replay.
- Descobrir a função de checksum: `watch` (hardware watchpoint de leitura) numa página do `.text` revela quem a lê.

### 2.7 Manipuladores de sinal (`SIGTRAP`, `SIGSEGV`, `SIGILL`)

**Mecanismo.** Instala handler de `SIGTRAP` e executa `int3` deliberadamente; sem debugger o handler roda e seta uma flag; com debugger, o gdb consome o sinal e o handler nunca vê. Variante: instrução inválida (`ud2`) com handler de `SIGILL`; acesso a `NULL` com handler de `SIGSEGV`; `raise(SIGTRAP)`.

**Contorno.**
```
(gdb) handle SIGTRAP nostop noprint pass
(gdb) handle SIGILL  nostop noprint pass
(gdb) handle SIGSEGV nostop noprint pass
```
Perde-se a parada em breakpoints de software legítimos quando `SIGTRAP` é passado — usar `hbreak` para os seus. `rr` lida com isso nativamente.

### 2.8 `prctl(PR_SET_DUMPABLE, 0)` e Yama

**Mecanismo.** `PR_SET_DUMPABLE=0` torna o processo não-dumpável: sem core dump, `/proc/<pid>/*` passa a pertencer a root, `PTRACE_ATTACH` por outro processo do mesmo UID falha. Yama `ptrace_scope`: 0 = clássico, 1 = só descendentes (default Ubuntu), 2 = só `CAP_SYS_PTRACE`, 3 = ninguém, irrevogável até reboot.

**Contornos.**
- Root com `CAP_SYS_PTRACE` ignora dumpable=0 e Yama 2.
- Yama 3 só impede *attach*; lançar o alvo **a partir** do debugger (`gdb ./alvo`, `starti`) continua funcionando, porque o tracer é o pai.
- `catch syscall prctl` e trocar `$rdi` (opção) ou o retorno antes de executar.
- `/proc/sys/kernel/yama/ptrace_scope` → 0 na VM de análise.
- Anexar antes do `prctl`: `gdb -ex 'starti' ./alvo` para e espera no primeiro instruction.

### 2.9 `memfd_secret()` e páginas fora do direct map

**Mecanismo.** `memfd_secret(2)` (kernel ≥ 5.14, exige `secretmem.enable=1` na cmdline) cria um fd cujas páginas são removidas do direct map do kernel. `get_user_pages()` recusa folios de secretmem → `ptrace(PEEKDATA)`, `/proc/<pid>/mem`, `process_vm_readv`, core dump e swap falham para essas páginas. Só o processo que mapeou lê.

**Contornos.** É o mais forte dos mecanismos em userland, e ainda assim:
- **Registradores.** O processo *usa* o segredo — carrega em registradores para assinar/decifrar. Breakpoint (hardware) na função que consome o segredo, `info registers`, `x/32xb $rsp`. A chave AES vai aparecer nas round keys em `xmm0–xmm15` ou em memória comum derivada.
- **Watchpoint de hardware** no endereço do segredo não funciona para leitura (o kernel não consegue ler a página para o gdb), mas o single-step a partir da instrução que o acessa funciona: `si` e inspecionar o registrador destino.
- **Instrumentação dentro do processo.** Frida (código injetado roda *no* processo, logo no mesmo contexto que tem acesso à página) lê o conteúdo normalmente.
- **Hipervisor.** Secretmem remove do direct map do *guest*. O host (`virsh dump`, LibVMI, `qemu-monitor dump-guest-memory`) vê a memória física inteira. Depois: Volatility 3 `linux.proc.Maps` + `linux.elfs`.
- **Boot sem `secretmem.enable`:** a syscall retorna `ENOSYS`; software bem escrito faz fallback para `mlock`, que não oferece a proteção.
- **Módulo de kernel:** `set_direct_map_default_noflush()` reinsere a página no direct map.

### 2.10 Anti-análise específica de Go

- `runtime.Breakpoint()` só emite `int3`; sem relevância.
- Go estático ignora `LD_PRELOAD`; use `catch syscall` ou patch.
- Checagens costumam ler `/proc/self/status` com `os.ReadFile` → breakpoint em `os.ReadFile`/`syscall.openat` e edição do buffer `[]byte` retornado (`set {char}(<ptr>+<off>) = '0'`).
- `delve` (`dlv exec ./alvo`) entende goroutines e tipos; gdb com `runtime-gdb.py` do toolchain cobre o básico.
- Timing em Go: `time.Now()` usa vDSO `clock_gettime`; `rr` cobre.

### 2.11 Tabela resumo — anti-debug

| Técnica | Sinal que o alvo usa | Contorno mais barato | Contorno robusto |
|---|---|---|---|
| `PTRACE_TRACEME` | retorno −1 | `catch syscall ptrace` + `$rax=0` | eBPF/Frida/emulação |
| `TracerPid` | `/proc/self/status` | breakpoint pós-`read` + patch buffer | Qiling / FUSE sobre /proc |
| PPID | `/proc/ppid/comm` | renomear debugger | `startup-with-shell` |
| `LINES`/`COLUMNS`/`LD_PRELOAD` | `environ` | `unset environment` | — |
| Timing | `rdtsc`, `clock_gettime` | patch threshold | `rr` |
| Checksum `.text` | `0xCC` | `hbreak` | `rr` + `hbreak` |
| Handler `SIGTRAP` | sinal consumido | `handle ... pass` | `rr` |
| `PR_SET_DUMPABLE` / Yama | attach falha | lançar do gdb, root | `catch syscall prctl` |
| `memfd_secret` | `/proc/pid/mem` falha | breakpoint na função de uso | snapshot de VM |

---

## 3. Packers e binários auto-decifrantes

### 3.1 Princípio

Um packer cifra ou comprime o payload e adiciona um *stub* que, em runtime, decifra/descomprime para a memória e salta para o OEP (original entry point). O payload **precisa** estar em claro na memória para executar. Logo: deixe o stub trabalhar, pare no momento certo, dumpe.

Famílias em Linux:
- **Compressão** (UPX e derivados com header modificado): stub descomprime in-place, `mprotect` para RX, salta.
- **Cifra com chave embutida**: stub tem a chave (ofuscada ou não); payload cifrado em seção de dados.
- **Cifra com chave derivada do ambiente** (hostname, MAC, hardware, `/etc/machine-id`, hash de um arquivo): só decifra na vítima — "environmental keying". É o único caso onde dump não basta sem reproduzir o ambiente.
- **Execução em memória** (fileless): payload escrito em `memfd_create()` e executado via `fexecve()`/`execveat(AT_EMPTY_PATH)`; ou `dlopen` de um `.so` em memfd; ou mapeamento manual de ELF (reflective loading).
- **Stubs em camadas / polimórficos**: várias rodadas, cada uma destrói a anterior.

### 3.2 Identificação

```sh
file alvo
readelf -hlS alvo          # poucas seções, segmentos RWX, entry fora de .text
binwalk -e alvo            # assinaturas embutidas
strings -n 8 alvo | head   # UPX!, $Info, nomes de stub
ent alvo                   # entropia > 7.2 ≈ cifrado/comprimido
upx -t alvo                # testa UPX íntegro
```
`readelf -S` vazio ou sem section headers (`e_shnum = 0`) com `e_phnum` válido é típico: o kernel só precisa dos program headers para carregar.

### 3.3 UPX e variantes

```sh
upx -d alvo -o alvo.unpacked
```
Falha comum: header `UPX!` sobrescrito ou `l_info`/`p_info` corrompidos de propósito. Opções:
- Restaurar a assinatura: localizar os quatro bytes do magic (normalmente nos primeiros 0x100 bytes e também no fim do arquivo) e escrever `UPX!` de volta; `upx -d` costuma voltar a funcionar.
- Se o `p_info` foi zerado, reconstruir a partir do tamanho da seção comprimida (há scripts públicos para isso).
- Ou seguir o caminho genérico (3.4).

### 3.4 Dump genérico no OEP

**Passo 1 — achar a transição.** O stub termina com um salto para código que acabou de virar executável. Três gatilhos:

```
(gdb) catch syscall mprotect     # stub torna região RX
(gdb) catch syscall mmap         # stub aloca região para o payload
(gdb) catch syscall munmap       # stub libera a si mesmo
```
Condição útil: parar só quando `prot` inclui `PROT_EXEC` (`$rdx & 4` no `mprotect`).

Alternativa sem gdb:
```sh
bpftrace -e '
tracepoint:syscalls:sys_enter_mprotect /pid == $1/ { printf("mprotect %lx len %d prot %d\n", args->start, args->len, args->prot); }
tracepoint:syscalls:sys_enter_mmap     /pid == $1/ { printf("mmap len %d prot %d\n", args->len, args->prot); }' <pid>
```

**Passo 2 — chegar ao OEP.** Após o último `mprotect`, `finish`/`ni` até o salto indireto (`jmp rax`, `jmp [mem]`, `ret` para endereço empilhado, `call rax`). O destino é o OEP. Watchpoint de hardware na região recém-protegida (`hbreak *<addr>` no início dela) também para na primeira execução.

**Passo 3 — dumpar.**
```
(gdb) info proc mappings
(gdb) dump memory payload.bin 0x<start> 0x<end>
# ou tudo:
(gdb) gcore -a payload.core
```
`gcore` respeita a flag `dd` (`VM_DONTDUMP`) de `/proc/<pid>/smaps` por padrão — stubs que usam `madvise(MADV_DONTDUMP)` ficam fora. Forçar:
```
(gdb) set dump-excluded-mappings on
```
Leitura via `ptrace`/`/proc/<pid>/mem` usa `FOLL_FORCE`: ignora `PROT_NONE`. Um stub que faz `mprotect(PROT_NONE)` em regiões "ociosas" não impede o dump.

Fora do gdb:
```sh
# ler uma região direto
dd if=/proc/<pid>/mem bs=1 skip=$((0x<start>)) count=$((0x<end>-0x<start>)) of=payload.bin
# ou gcore <pid>
```

**Passo 4 — reconstruir ELF.** O dump é a imagem em memória, não o arquivo. Para análise estática:
- Se o payload era um ELF inteiro mapeado (reflective loading, memfd): o header ELF está no início da região; `pyelftools` ou `readelf` funcionam direto; reconstruir section headers não é necessário para Ghidra.
- Se é a imagem do processo: usar a base dos program headers em `/proc/<pid>/maps` para recriar os `PT_LOAD`. Ferramentas: `elfkickers` (`elftoc`), scripts com `pyelftools`/`lief`, Ghidra "Import → Raw Binary" com base address correta.
- Imports: binário estático não tem; dinâmico precisa de `DT_NEEDED`/GOT resolvidos — anotar a GOT em runtime (`x/64gx <got>`) e mapear endereços para símbolos via `info symbol`.

### 3.5 Execução em memória (`memfd_create`)

```
(gdb) catch syscall memfd_create
(gdb) catch syscall execveat
(gdb) catch syscall fexecve     # glibc implementa via execveat
```
Após o `memfd_create` retornar o fd, o payload é escrito com `write`/`sendfile`. Antes do `execveat`:
```sh
cp /proc/<pid>/fd/<n> payload.elf
```
Funciona porque o memfd é um arquivo em tmpfs anônimo, legível via o link de `/proc`. Em produção, o mesmo princípio vale para resposta a incidente: `ls -l /proc/*/exe 2>/dev/null | grep memfd` localiza processos rodando de memfd (`/memfd:<nome> (deleted)`).

Com `PTRACE_O_TRACEEXEC`, o gdb para automaticamente no novo `execve` (`catch exec`), já com a nova imagem.

Para `dlopen` de memfd: `catch syscall openat` com `$_regex((char*)$rsi, "/proc/self/fd/.*")` ou breakpoint em `dlopen`.

### 3.6 Chave derivada do ambiente

O stub coleta `gethostname`, `/etc/machine-id`, `ioctl(SIOCGIFHWADDR)`, `cpuid`, `uname`, `/sys/class/dmi/id/*`, e deriva a chave. Dump da vítima real não está disponível; opções:

- Reproduzir os valores: `strace -e trace=openat,ioctl,uname` mostra o que é lido; configurar a VM de análise com os mesmos valores (hostname, machine-id, MAC via `ip link set`).
- Patch da função de derivação para devolver a chave conhecida, se houve recuperação do segredo em outra fonte (memória da vítima, tráfego).
- Força bruta se o espaço é pequeno (ex.: chave derivada só do hostname, lista de hostnames da organização).
- Symbolic execution (`angr`) sobre o stub para expressar a chave em função das entradas e resolver com constraints conhecidas.

### 3.7 Snapshot de VM como atalho universal

Para qualquer packer sem anti-VM eficaz: executar o alvo na VM, aguardar o payload rodar (observar `mprotect` via bpftrace ou simplesmente esperar comportamento de rede), tirar snapshot:
```sh
virsh dump --memory-only --format elf <dom> mem.elf
# ou via QEMU monitor: dump-guest-memory
```
Volatility 3:
```sh
vol -f mem.elf linux.pslist
vol -f mem.elf linux.proc.Maps --pid <pid>
vol -f mem.elf linux.elfs --pid <pid> --dump
```
Nada no guest consegue detectar ou impedir esse caminho. É o que anula `memfd_secret`, `MADV_DONTDUMP`, dumpable=0, Yama 3 e qualquer anti-debug de uma vez.

### 3.8 Emulação

- **Qiling** (sobre Unicorn): emula syscalls Linux, `/proc` virtual, permite hooks em qualquer endereço e syscall; stubs de descompressão rodam sem kernel real; dump de memória via API.
- **QEMU user-mode** (`qemu-x86_64 -g 1234 ./alvo`): gdbserver embutido, sem ptrace no guest; `TracerPid` é 0; útil contra anti-debug de syscall, inútil contra anti-emulação (vDSO ausente, `cpuid` com assinatura TCG).
- **Unicorn** puro: para rodar só a rotina de decifração isolada, dado o estado inicial dos registradores e a região de dados.
- **angr**: symbolic/concolic para stubs com condições complexas.

### 3.9 Go: ofuscação com `garble` e recuperação

`garble` remove nomes de símbolos, renomeia pacotes, opcionalmente cifra strings literais (`-literals`), remove `pclntab` legível e `buildinfo`. Não cifra o código.
- Ghidra ≥ 11 reconstrói tipos e funções Go a partir do que resta do `pclntab` e das `moduledata`; `GoReSym` extrai o que sobreviver.
- Strings cifradas com `-literals` são decifradas por funções geradas, inline, antes do uso → breakpoint em `runtime.slicebytetostring`/`runtime.concatstrings` ou uprobe nelas (`bpftrace -e 'uprobe:./alvo:runtime.slicebytetostring { printf("%s\n", str(reg("si"))) }'` — ajustar registrador para a ABI interna do Go, que passa args em `ax, bx, cx, di, si, ...`).
- Alternativa: Frida com `Interceptor.attach` nas mesmas funções, ou dump de heap após inicialização e `strings`.
- Nomes de funções da stdlib e de dependências podem ser recuperados por *function signature matching* (Ghidra FID, `redress -sym`), já que o código em si é idêntico ao de qualquer outro binário com a mesma versão de Go.

### 3.10 Tabela resumo — packers

| Tipo | Como reconhecer | Contorno |
|---|---|---|
| UPX | magic `UPX!`, seções `UPX0/1` | `upx -d`; restaurar magic |
| Stub + cifra embutida | entropia alta, poucos segmentos, entry em região de dados | `catch syscall mprotect` → dump no OEP |
| Em memória (`memfd`) | `memfd_create` + `execveat` | `cp /proc/pid/fd/N` |
| Reflective ELF loading | `mmap RWX` + cópia de PT_LOAD manual | `hbreak` na região + `dump memory` |
| Environmental keying | lê `machine-id`, MAC, hostname | reproduzir ambiente / angr |
| Anti-dump (`DONTDUMP`, `PROT_NONE`) | `madvise`, `mprotect` fora de hora | `set dump-excluded-mappings on`; `/proc/pid/mem` ignora `PROT_NONE` |
| Qualquer um sem anti-VM | — | snapshot de VM + Volatility |

---

## 4. Process hiding: mecanismos, contorno na análise, detecção em produção

Esta seção serve às duas pontas: o analista que quer *ver* o processo escondido, e o engenheiro de detecção que quer *alertar* quando alguém tenta esconder.

### 4.1 Camada de usuário: `LD_PRELOAD` e `/etc/ld.so.preload`

**Mecanismo.** Biblioteca injetada em todos os processos dinâmicos via `/etc/ld.so.preload` (global) hooka `readdir`/`readdir64`, filtrando entradas de `/proc` com o PID alvo; às vezes também `fopen` (para `/proc/net/tcp`), `stat`, `open` (esconder arquivos), `getdents64` via wrapper de libc. Exemplos: libprocesshider, Azazel, Jynx, BEURK, Umbreon.

**Ver o escondido.**
- Qualquer binário **estático** ignora `LD_PRELOAD`/`ld.so.preload`: `busybox` estático (`busybox ps`, `busybox ls /proc`) ou um `ls` compilado com `-static`.
- Syscall direta: `getdents64` em `/proc` sem passar pela libc (Python `os.listdir` passa pela libc; Go não — `os.ReadDir("/proc")` em Go estático é imune).
- Força bruta de PIDs: `for p in $(seq 1 $(cat /proc/sys/kernel/pid_max)); do [ -d /proc/$p ] && echo $p; done` — `stat` em caminho explícito não passa por `readdir`. `unhide proc`/`unhide brute` automatiza.
- Comparar visões: `ps` vs `/proc` vs `/sys/fs/cgroup/*/cgroup.procs` vs `pgrep`.

**Detectar em produção.**
- `/etc/ld.so.preload` existe e não é vazio → alerta imediato. Monitorar com inotify/auditd (`-w /etc/ld.so.preload -p wa`).
- Variável `LD_PRELOAD` em `/proc/<pid>/environ` de daemons.
- `/proc/<pid>/maps` com `.so` fora de `/usr/lib`, `/lib`, ou de caminho `(deleted)`.
- `ldd /bin/ls` listando biblioteca inesperada.
- eBPF (Falco, Tetragon, Tracee) em `sched_process_exec` com comparação de `getdents64` visto pelo kernel vs. retornado ao usuário.

### 4.2 Camada de kernel: módulos (LKM) rootkit

**Mecanismos**, do mais comum ao mais sofisticado:
1. **Hook da syscall table** (`sys_call_table[__NR_getdents64]`), escrevendo sobre a tabela após desabilitar WP no CR0. Diamorphine, Reptile (parcial).
2. **ftrace hooks**: registra `ftrace_ops` em `__x64_sys_getdents64`, `proc_pid_readdir` etc. Mais limpo, não toca a tabela. Reptile, Brokepkg, Reveng_rtkit.
3. **Hook de `iterate_shared`/`filldir` de `/proc`**: filtra entradas no VFS.
4. **DKOM**: desenlaça `task_struct` da `init_task.tasks`. Em kernels modernos `/proc` itera pelo **IDR de PIDs** (`find_ge_pid`), não pela lista de tasks — DKOM na lista sozinho já não esconde de `/proc`; precisa também remover do IDR/hash, e aí `kill(pid, 0)` passa a falhar, mas o escalonador continua rodando a task.
5. **Ocultação do próprio módulo**: `list_del(&THIS_MODULE->list)` (some de `lsmod`/`/proc/modules`), `kobject_del` (some de `/sys/module`).
6. **eBPF rootkits** (ebpfkit, TripleCross, *Boopkit*): programas `tracepoint`/`kprobe` em `sys_exit_getdents64` usam `bpf_probe_write_user()` para reescrever o buffer de `dirent` no espaço do usuário, removendo entradas. Sem módulo, sem taint.

**Ver o escondido.**
- Força bruta de PIDs com syscalls que não dependem de `/proc`: `kill(pid, 0)`, `sched_getaffinity(pid)`, `getpriority(PRIO_PROCESS, pid)`. Um PID que responde mas não aparece em `/proc` está escondido. `unhide sys` faz isso.
- `/proc/<pid>` por caminho direto ainda funciona em muitos rootkits (só `readdir` é filtrado).
- `/sys/kernel/debug/tracing/enabled_functions` (ou `/sys/kernel/tracing/`): lista funções com callbacks ftrace registrados — hooks ftrace aparecem aqui, inclusive os do rootkit.
- `cat /proc/kallsyms | grep sys_call_table` e comparar endereços das entradas com os símbolos `__x64_sys_*`: entrada apontando para endereço fora de `_stext–_etext` ou dentro de um módulo = hook. Scripts: `rkspotter`, `kjackal`, `Tyton`.
- Módulos: `lsmod` vs `/proc/modules` vs `/sys/module/` vs `kallsyms` (`grep '\[nome\]' /proc/kallsyms` mostra símbolos de um módulo cujo nome sumiu de todo o resto). `dmesg | grep -i taint`; `/proc/sys/kernel/tainted`.
- eBPF: `bpftool prog list` (programas `kprobe`/`tracepoint` carregados por quem?), `bpftool prog dump xlated id N`, `bpftool map`. Programas que chamam `bpf_probe_write_user` geram uma linha em `dmesg`: `"... is installing a program with bpf_probe_write_user helper that may corrupt user memory!"` — grep nisso é detecção de alta fidelidade. `bpftool link list` mostra attachments.
- **Memória do kernel via snapshot**: Volatility 3 `linux.pslist` (lista `tasks`), `linux.pidhashtable` (IDR), `linux.psscan` (carving por assinatura de `task_struct`), `linux.check_syscall`, `linux.check_modules`, `linux.hidden_modules`, `linux.check_afinfo`, `linux.tty_check`. Discrepância entre qualquer par = ocultação. Também detecta ftrace hooks via `linux.check_ftrace` (quando disponível na versão).
- **LKRG** (Linux Kernel Runtime Guard): verifica integridade da syscall table, de `ftrace_ops`, de credenciais de processos; detecta e opcionalmente mata. Open source; a resposta prática mais sólida para hosts que não podem rodar kernel lockdown.

**Detectar em produção.**
- Kernel **lockdown** (`lockdown=integrity`) + Secure Boot + assinatura de módulos: LKM não assinado não carrega. Fecha 1–5 inteiro em frotas gerenciadas.
- `kernel.modules_disabled=1` após boot (irrevogável até reboot).
- `kernel.unprivileged_bpf_disabled=1`; auditar `bpf()` syscall via auditd (`-a always,exit -F arch=b64 -S bpf`); alerta em `bpf_probe_write_user` no journal.
- `auditd`/eBPF em `init_module`, `finit_module`, `delete_module`.
- Baseline de `/sys/kernel/tracing/enabled_functions` (vazio em hosts sem tracing ativo).
- Comparação periódica de `pslist` vs `psscan` via LiME + Volatility em hosts críticos, ou via agente que faz o bruteforce de PID (`unhide` agendado).

### 4.3 Namespaces, mounts e `hidepid`

**Mecanismos.**
- `unshare -p -f --mount-proc`: processo em novo PID namespace com `/proc` próprio; invisível para quem olha o `/proc` **dentro** daquele namespace, mas visível no namespace raiz (PIDs diferentes).
- `mount --bind /tmp/dir_vazio /proc/<pid>`: esconde um processo específico de quem lê `/proc` (o diretório some ou fica vazio). Rootkit de "um comando", sem código.
- `mount -o remount,hidepid=2 /proc`: usuários só veem seus processos. Defensivo quando aplicado pelo admin, ofensivo quando o atacante usa para cegar um agente que roda como usuário.
- Overlay sobre `/proc`, `/sys`, `/dev` em container privilegiado.

**Ver o escondido.**
- `findmnt /proc` e `cat /proc/self/mountinfo | grep proc`: bind-mounts sobre `/proc/<pid>` aparecem como montagens extras.
- `nsenter -t 1 -m -p ps aux`: executar no namespace do PID 1.
- `ls -la /proc/<pid>/ns/` e `lsns`: processos em namespaces diferentes do padrão.
- `/sys/fs/cgroup/*/cgroup.procs` lista PIDs independentemente de `/proc`.
- `unhide` detecta bind-mounts.

**Detectar.** auditd em `mount` (`-a always,exit -F arch=b64 -S mount -F a0!=... `), `unshare`, `setns`; Falco tem regras prontas (`Mount Launched in Privileged Container`, `Linux Kernel Module Injection`). Alertar em qualquer montagem com destino prefixado `/proc/`.

### 4.4 Disfarce (masquerading) sem ocultação

**Mecanismos.**
- `prctl(PR_SET_NAME, "kworker/0:1")`: altera `comm` (15 chars); `ps` e `top` mostram o nome falso.
- Sobrescrever `argv[0]` e o restante de `argv` em memória: altera `/proc/<pid>/cmdline`. Também `[kworker/u8:3]` entre colchetes, imitando thread de kernel.
- Executar de caminho apagado, de `/dev/shm`, de `/tmp`, ou via `memfd` (`exe` → `/memfd:x (deleted)`).
- Nome de arquivo com caractere Unicode confundível, espaço no final, `.` inicial.
- Injeção em processo legítimo (`ptrace` + `mmap` + escrita de shellcode; ou `LD_PRELOAD` em serviço reiniciado; ou `/proc/<pid>/mem` escrito diretamente, que é permitido para o próprio UID com dumpable=1).

**Ver / detectar.**
- `comm` vs `cmdline` vs `readlink /proc/<pid>/exe` vs primeira linha de `/proc/<pid>/maps`: threads reais de kernel têm `exe` vazio (`ENOENT`), `maps` vazio e PPID 2 (`kthreadd`). Um "kworker" com `maps` preenchido é userland.
- `/proc/<pid>/exe` → `(deleted)` ou `/memfd:` → alerta.
- `stat -L /proc/<pid>/exe` em `/dev/shm`, `/tmp`, `/run/user`.
- Injeção: `/proc/<pid>/maps` com região `rwxp` anônima; `/proc/<pid>/status` → `TracerPid` ≠ 0 em daemon (alguém anexado); auditd em `ptrace` (`-a always,exit -F arch=b64 -S ptrace`), `process_vm_writev`; Yama `ptrace_scope ≥ 1` como baseline.
- eBPF `sched_process_exec` com `filename`, `comm`, e checagem do dentry (deleted/memfd) na origem: Tracee, Tetragon, Falco (`Execution from /dev/shm`, `Fileless execution via memfd_create`).

### 4.5 Evasão de syscall-tracing: `io_uring`

**Mecanismo.** Operações de arquivo, rede e `openat` submetidas via anéis compartilhados com o kernel, sem `syscall` por operação. Agentes baseados em hook de syscall/tracepoint `sys_enter_*` não veem (PoC "Curing", ARMO, 2025).

**Detectar.** `io_uring_setup` é uma syscall e pode ser auditada/bloqueada por seccomp; `/proc/<pid>/fdinfo` de fds `anon_inode:[io_uring]`; monitorar em camada de LSM (BPF LSM, `file_open`, `socket_connect`) em vez de syscall; `kernel.io_uring_disabled=2` (≥ 6.6) em hosts que não precisam.

### 4.6 Tabela resumo — process hiding

| Técnica | ATT&CK | Ver | Detectar |
|---|---|---|---|
| `ld.so.preload` hook `readdir` | T1574.006 | binário estático, bruteforce PID | inotify/auditd em `/etc/ld.so.preload` |
| Hook syscall table / ftrace | T1014 | `enabled_functions`, kallsyms vs tabela, Volatility | lockdown, LKRG, auditd `init_module` |
| DKOM | T1014 | `psscan` vs `pslist`, `kill(pid,0)` | LKRG, memória periódica |
| eBPF `bpf_probe_write_user` | T1014 | `bpftool prog/link list`, dmesg | `unprivileged_bpf_disabled`, auditd `bpf` |
| bind-mount sobre `/proc/pid` | T1564 | `findmnt /proc`, `nsenter -t 1` | auditd `mount` com alvo `/proc/` |
| PID namespace | T1564 | `lsns`, cgroup.procs | auditd `unshare`/`clone(CLONE_NEWPID)` |
| `PR_SET_NAME` / argv | T1036.005 | `comm` vs `exe` vs `maps` | regra: "kthread" com `maps` não vazio |
| memfd / deleted exe | T1620 | `/proc/*/exe` → memfd | eBPF exec de memfd/deleted |
| Injeção ptrace | T1055.008 | `rwxp` anônimo, `TracerPid` | auditd `ptrace`, Yama |
| `io_uring` | T1562 | `fdinfo` `io_uring` | LSM hooks, `io_uring_disabled` |

---

## 5. Instrumentação defensiva: transformar anti-análise em telemetria

Software legítimo raramente chama `ptrace(PTRACE_TRACEME)`, lê o próprio `TracerPid`, executa `rdtsc` em laço de verificação, chama `memfd_create` + `execveat`, ou faz `mprotect(PROT_EXEC)` em página que escreveu. Cada uma é um evento de baixa frequência e alta fidelidade.

### 5.1 Regras auditd (base)

```
# ptrace de qualquer tipo (TRACEME é a0=0)
-a always,exit -F arch=b64 -S ptrace -k antidebug
# execução fileless
-a always,exit -F arch=b64 -S memfd_create -k fileless
-a always,exit -F arch=b64 -S execveat -k fileless
# write+exec
-a always,exit -F arch=b64 -S mprotect -F a2&4 -k wx
# módulos e eBPF
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k lkm
-a always,exit -F arch=b64 -S bpf -k bpf
# montagens sobre /proc e preload
-a always,exit -F arch=b64 -S mount -k mount
-w /etc/ld.so.preload -p wa -k preload
-a always,exit -F arch=b64 -S prctl -F a0=4 -k dumpable   # PR_SET_DUMPABLE
-a always,exit -F arch=b64 -S memfd_secret -k secretmem
```
`mprotect` é ruidoso (JITs, loaders); filtrar por `a2&4` (PROT_EXEC) e excluir browsers/JVM/Node por `exe`.

### 5.2 Sigma (exemplo, `process_creation`/`syscall` em Linux)

```yaml
title: Linux Process Self-Tracing (Anti-Debug)
status: experimental
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: SYSCALL
    SYSCALL: ptrace
    a0: '0'          # PTRACE_TRACEME
  filter_known:
    exe|startswith:
      - /usr/bin/gdb
      - /usr/bin/strace
      - /usr/bin/ltrace
      - /usr/bin/rr
  condition: selection and not filter_known
level: high
tags:
  - attack.defense_evasion
  - attack.t1622
```

```yaml
title: Linux Fileless Execution via memfd
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|contains: 'memfd:'
  condition: selection
level: high
tags:
  - attack.t1620
```

### 5.3 eBPF (bpftrace) para triagem rápida em host suspeito

```sh
bpftrace -e '
tracepoint:syscalls:sys_enter_ptrace /args->request == 0/ { printf("TRACEME pid=%d comm=%s\n", pid, comm); }
tracepoint:syscalls:sys_enter_memfd_create { printf("memfd pid=%d comm=%s name=%s\n", pid, comm, str(args->uname)); }
tracepoint:syscalls:sys_enter_mprotect /args->prot & 4/ { printf("mprotect+X pid=%d comm=%s\n", pid, comm); }
tracepoint:syscalls:sys_enter_init_module,tracepoint:syscalls:sys_enter_finit_module { printf("LKM load pid=%d comm=%s\n", pid, comm); }
tracepoint:syscalls:sys_enter_bpf /args->cmd == 5/ { printf("BPF_PROG_LOAD pid=%d comm=%s\n", pid, comm); }'
```

### 5.4 Checklist de triagem de host (ordem de custo)

1. `cat /etc/ld.so.preload`; `env | grep LD_PRELOAD` em serviços.
2. `ls -l /proc/*/exe 2>/dev/null | grep -E 'deleted|memfd'`.
3. `findmnt /proc`; `lsns -t pid`.
4. `unhide sys; unhide proc; unhide brute` (binário estático, de mídia confiável).
5. `cat /sys/kernel/tracing/enabled_functions`; `lsmod` vs `/proc/modules` vs `ls /sys/module`.
6. `bpftool prog list; bpftool link list; dmesg | grep bpf_probe_write_user`.
7. `cat /proc/sys/kernel/tainted`; `dmesg | grep -i -E 'taint|module'`.
8. Para "kworker"/"kthreadd" suspeitos: `readlink /proc/<pid>/exe; wc -l /proc/<pid>/maps`.
9. Se qualquer um acusar: aquisição de memória (LiME ou snapshot do hipervisor) **antes** de qualquer contenção, depois Volatility `linux.pslist`/`psscan`/`pidhashtable`/`check_syscall`/`hidden_modules`.

---

## 6. Implicações para quem constrói software legítimo

Decorrência direta das seções 2–4, relevante para serviços open-source que precisam proteger segredos em runtime:

- **Anti-debug não protege nada** contra quem tem root na máquina; custa minutos para contornar e gera alertas em qualquer EDR razoável (5.1). Em open-source, ainda sinaliza "temos algo a esconder" e dificulta auditoria.
- **Packers idem**, e tornam o binário indistinguível de malware para scanners.
- **O que funciona** é reduzir o valor do que pode ser extraído: segredos de curta duração (certs com TTL de minutos/horas, rotação automática), credenciais de bootstrap single-use, autorização por operação no servidor, topologia need-to-know. Um dump de memória que vale 45 minutos não vale o esforço.
- **Proteções de memória** (`PR_SET_DUMPABLE=0`, `memfd_secret`, `mlock`, `MADV_DONTDUMP`) continuam válidas como *higiene*: impedem vazamento acidental em core dumps, swap, logs de crash, e elevam o custo para atacante não-root. Devem ser usadas sem a expectativa de resistir a root.
- **Hardening via systemd** (`ProtectProc=invisible`, `ProcSubset=pid`, `NoNewPrivileges`, `SystemCallFilter`, `MemoryDenyWriteExecute`) reduz o que um processo comprometido *vizinho* consegue ver e fazer — é a mesma primitiva que rootkits abusam, usada a favor.

---

## 7. Mapeamento ATT&CK

| ID | Nome | Seções |
|---|---|---|
| T1622 | Debugger Evasion | 2 |
| T1497 | Virtualization/Sandbox Evasion | 2.5, 3.8 |
| T1027.002 | Obfuscated Files: Software Packing | 3 |
| T1027.009 | Embedded Payloads | 3.5 |
| T1620 | Reflective Code Loading | 3.5 |
| T1014 | Rootkit | 4.2 |
| T1574.006 | Hijack Execution Flow: Dynamic Linker Hijacking | 4.1 |
| T1564 | Hide Artifacts | 4.3 |
| T1036.005 | Masquerading: Match Legitimate Name or Location | 4.4 |
| T1055.008 | Process Injection: Ptrace System Calls | 4.4 |
| T1562.001/.006 | Impair Defenses | 4.5 |

---

## 8. Referências

- `ptrace(2)`, `prctl(2)`, `memfd_create(2)`, `memfd_secret(2)`, `proc(5)`, `core(5)` — man-pages do Linux.
- Documentação do kernel: `Documentation/admin-guide/LSM/Yama.rst`, `Documentation/trace/ftrace.rst`, `Documentation/bpf/`, `Documentation/security/lockdown`.
- Mozilla `rr` — https://rr-project.org (interceptação de `rdtsc` em `docs/`).
- GDB manual: "Catchpoints", "Core File Generation" (`dump-excluded-mappings`).
- Volatility 3 — plugins `linux.*`: https://volatility3.readthedocs.io
- LKRG — https://lkrg.org
- `unhide` — https://github.com/YJesus/Unhide
- Qiling — https://qiling.io; Unicorn — https://www.unicorn-engine.org; angr — https://angr.io
- GoReSym (Mandiant) — https://github.com/mandiant/GoReSym; `garble` — https://github.com/burrowers/garble
- Falco rules (`falco_rules.yaml`), Tetragon, Tracee — detecção eBPF em Linux.
- ARMO, "Curing: io_uring-based rootkit" (2025) — evasão de syscall-hooking.
- MITRE ATT&CK v16 — Enterprise, matriz Linux.
- Sikorski & Honig, *Practical Malware Analysis* (cap. anti-debugging, conceitos portáveis).
- Song, Wagner, Tian, "Timing Analysis of Keystrokes and Timing Attacks on SSH" (USENIX 2001) — contexto para análise de tráfego citada na memória de desenho.
