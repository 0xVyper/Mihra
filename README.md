<a href="https://github.com/0xVyper/Mihra"><img src="assets/header.svg" width="100%" alt="MIHRA — authenticated channel · process-hiding audit · detection lab"></a>

<img src="assets/stats.svg" width="100%" alt="6 hiding check areas · 3 lab scenarios · CGO disabled, static · 1 binary, three modes">

<br>

<sub><code>00 —</code> <b>WHAT IT IS</b> &nbsp;<sup>概要</sup></sub>

`czt` is a single static binary that does three things:

1. **A zero-trust channel** — run one allowlisted command on a remote host over a mutually-authenticated Ed25519 connection, in pipe mode or on a PTY, without a shell and without a login.
2. **A read-only hiding audit** (`czt audit hiding`) — detect process- and kernel-level hiding on a host (LD_PRELOAD, hidden PIDs, masqueraded kernel threads, eBPF rootkits, ftrace hooks, hidden modules, …), meant to be run on the server end over the channel.
3. **Slash commands** — small, compiled-in client-side tools (`/status`, `/audit`, `/ld_preload`, `/ebpf`, `/masq`) that drive the server end of a PTY session without the line ever reaching the remote shell or its history.

Alongside it, **`labkit`** is a hiding lab: faithful implementations of three hiding techniques whose only purpose is to be caught by the audit, so you can validate detection coverage.

<sub><code>01 —</code> <b>WHY</b> &nbsp;<sup>設計理由</sup></sub>

A channel you use to inspect a possibly-compromised host must not itself be subvertible by what it is inspecting, and it must not hand the peer a shell.

| | |
|:--|:--|
| **no libc** | built `CGO_ENABLED=0` — no `ld.so`, syscalls go straight to the kernel; immune to `LD_PRELOAD` / `/etc/ld.so.preload` injection, the very first thing the audit looks for |
| **no implicit shell** | every action on the server goes through a per-key **allowlist keyed by `argv[0]`**: a key may run `/usr/bin/uptime`, or `labkit` and `czt`, or nothing |
| **locked key material** | the private key lives in `mlock`, `MADV_DONTDUMP`, `MADV_WIPEONFORK` memory — kept out of swap, core dumps and forked children |
| **closed command set** | slash commands are compiled in by an explicit list, not discovered at runtime — each is a reviewed dependency running in the client process next to the key |

<sub><code>02 —</code> <b>BUILD</b> &nbsp;<sup>構築</sup></sub>

Requires the Go toolchain only.

```sh
cd czt && ./build.sh          # -> ./czt, statically linked, reproducible
```

`build.sh` uses `CGO_ENABLED=0 -trimpath -ldflags='-s -w -buildid='` and prints `file czt`; it must say **statically linked**.

<sub><code>03 —</code> <b>CHANNEL USAGE</b> &nbsp;<sup>通信路</sup></sub>

```
czt keygen  [-key PATH]                         # generate an Ed25519 key (PKCS#8 PEM)
czt pubkey  [-key PATH]                          # print this key's public line
czt serve   [-key PATH] -allow FILE [-listen ADDR] [-timeout D] [-max-timeout D]
czt connect [-key PATH] -to HOST:PORT -peer PUBKEY [-timeout D] [-n | -t] /abs/cmd [args...]
czt audit   hiding [-json]
```

The key defaults to `$CREDENTIALS_DIRECTORY/key` (systemd credentials) or `~/.config/czt/key.pem`.

- `-n` runs the command in pipe mode (no PTY).
- `-t` runs it on a remote PTY with the local terminal in raw mode, like `ssh -t`. In a `-t` session, a line that starts with `/` right after Enter is a **local slash command** (`/help` lists them); it never reaches the remote shell. Type `//` to send a literal `/`.

`connect` mirrors `ssh` exit semantics: the remote exit code, or `255` for any connection-level failure.

**Allowlist** — `serve -allow FILE` points at one line per authorized key:

```
<peer-pubkey> cmd=/abs/path/one,/abs/path/two,/bin/bash   # comment
```

`argv[0]` of anything the peer runs must be an absolute path present in that key's `cmd=` list. Nothing else is permitted.

**Example**

```sh
# server
czt serve -allow ./allow.txt -listen 127.0.0.1:4433

# client — run one command
czt connect -to 127.0.0.1:4433 -peer <server-pubkey> /usr/bin/uptime

# client — interactive PTY with slash commands
czt connect -t -to 127.0.0.1:4433 -peer <server-pubkey> /bin/bash -l
# then type: /help
```

<sub><code>04 —</code> <b>THE AUDIT</b> &nbsp;<sup>監査</sup></sub> &nbsp;`czt audit hiding`

Read-only host checks that run on the server through an allowlisted `argv`, so a peer can inspect a host over the channel without a shell. Nothing here loads code into the kernel or writes anywhere; privileged checks degrade to **skipped** without root instead of silently returning nothing. Each check records what it scanned, so an empty result is distinguishable from no coverage.

Findings are rated **Info / Low / Medium / High**. `-json` emits a machine-readable report; the command exits `1` when anything is rated Medium or higher.

| Area | Checks |
|:--|:--|
| Userland injection | `/etc/ld.so.preload`, `LD_PRELOAD` in process environ, injected libraries from volatile dirs (`/tmp`, `/dev/shm`, …) |
| Process masquerade | processes wearing kernel-thread names (`kworker/…`) whose `PPid` is not `kthreadd`; attached tracers |
| Hidden PIDs | PIDs alive for the kernel (`kill(pid,0)`) but missing from `readdir(/proc)` — what `unhide` finds |
| Kernel view | mounts over `/proc`, modules in `/sys/module` but not `/proc/modules`, kernel taint flags |
| Tracing / eBPF | `ftrace` callbacks on kernel functions, loaded eBPF programs calling `bpf_probe_write_user` / `bpf_override_return` / `bpf_send_signal`, `/dev/kmsg` markers |
| Posture | sysctls that decide how hard each technique is on this host |

Run it directly on a host, or over the channel with `/audit` (below).

<sub><code>05 —</code> <b>SLASH COMMANDS</b> &nbsp;<sup>補助コマンド</sup></sub>

Compiled in from an explicit list (`czt/mods/`). Each runs in the client next to the private key; everything it executes on the server still goes through that key's allowlist.

| Command | What it does |
|:--|:--|
| `/help` | list commands |
| `/status` | `uptime`, `df -h /`, `free -h` on the server |
| `/audit [/path/to/czt] [-json]` | run `czt audit hiding` on the server, print the report locally |
| `/ld_preload start [comm] \| stop \| status` | lab: `LD_PRELOAD` `readdir` hook hiding a comm from libc readers |
| `/ebpf start [pid] \| stop \| status` | lab: eBPF `getdents64` rootkit hiding a pid via `bpf_probe_write_user` (server root) |
| `/masq start [name] \| stop \| status` | lab: a process disguised as a kernel thread |

Each lab verb runs `labkit <scenario> <verb>` on the server, then `czt audit hiding` on the same host, and prints both: what the attacker side did, and what the audit saw — scoped to the lab (findings naming the lab dir or a pid `labkit` reported), with the host's baseline hidden behind `/audit`.

<sub><code>06 —</code> <b>THE LAB</b> &nbsp;<sup>検証場</sup></sub> &nbsp;`labkit`

The "attacker" side. Build everything into `/tmp/czt-lab` (a volatile path, on purpose — the audit flags it):

```sh
cd lab && ./lab.sh
```

This produces `/tmp/czt-lab/{czt,labkit,hide.so,lab-victim}` and prints an allowlist line for the lab key. Each scenario has the same three verbs — `start [target]`, `stop`, `status` — so a short-lived `czt` exec can start something that outlives the stream and come back for it later.

| Scenario | Technique | Priv |
|:--|:--|:--|
| `preload [comm]` | A carrier process holding `LD_PRELOAD=hide.so` (the *libprocesshider* pattern): every libc reader loaded with it stops seeing processes named `comm`. `status` shows `ps` with and without the hook. | user |
| `bpf [pid]` | A real eBPF `getdents64` rootkit: an *enter* tracepoint stashes the `readdir` buffer, an *exit* tracepoint rewrites it with `bpf_probe_write_user`, extending the previous dirent over the target so the pid vanishes from `ls /proc`, `ps`, `pgrep` and the audit scan — while `kill(pid,0)` and `/proc/<pid>` by path still reach it. With no target a `lab-victim` is started and hidden. | root |
| `masq [name]` | A process renamed to a kernel-thread comm (default `kworker/u8:3`); `comm`, `cmdline` and the `exe` path all lie, but `PPid` does not — which is what the audit keys on. | user |

With no target, `preload` and `bpf` spawn a `lab-victim` and hide it. The eBPF program is hand-assembled in Go, so the lab builds with the Go toolchain alone; it scans up to 512 dirents per `getdents64` return (a verifier-complexity trade-off) and leaves the kernel's `bpf_probe_write_user` taint warning intact so the audit can detect it.

> **Scope.** The lab exists to validate detection. It hides only a named target or a spawned `lab-victim`, needs root for the eBPF scenario, touches only the local host, writes nothing to `/etc/ld.so.preload`, and never evades the paired audit. Run it only on hosts you own.

<sub><code>07 —</code> <b>LAYOUT</b> &nbsp;<sup>構成</sup></sub>

```
czt/                      zero-trust channel + audit (module: czt)
  cmd/czt/                the single binary: serve/connect/keygen/pubkey/audit
  internal/
    identity/             Ed25519 keys, per-key allowlist
    server/  client/      serve side, connect side + slash dispatch, PTY
    transport/  proto/    authenticated transport and wire framing
    secmem/               locked, non-dumpable memory for the private key
    audit/                czt audit hiding — the read-only host checks
  mod/   mods/            slash-command registry and the commands
  build.sh                static reproducible build

lab/                      the hiding lab (module: czt-lab)
  cmd/labkit/             preload / bpf / masq scenarios
  preload/hide.c          the LD_PRELOAD readdir hook
  lab.sh                  builds everything into /tmp/czt-lab
```

<sub><code>08 —</code> <b>SECURITY NOTES</b> &nbsp;<sup>留意点</sup></sub>

- Run `serve` only with an allowlist you control; an over-broad `cmd=` entry (e.g. `/bin/bash`) is a shell by another name.
- The audit is read-only and safe to run anywhere, but several checks need root to see kernel state; without it they report **skipped**, not clean.
- `labkit` implements real techniques. Keep it on lab hosts.

<sub><code>09 —</code> <b>STACK</b> &nbsp;<sup>基盤</sup></sub>

<img src="https://skillicons.dev/icons?i=go,linux,bash,docker&theme=dark" height="28">

<br><br>

<p align="right"><sub><a href="https://github.com/0xVyper">0xVyper</a> &nbsp;·&nbsp; <a href="https://duality.zip">duality.zip</a> &nbsp;·&nbsp; a channel that inspects should not be the thing it fails to catch</sub></p>
