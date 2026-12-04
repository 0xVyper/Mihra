#!/bin/sh
# Static, reproducible build. CGO_ENABLED=0 is what makes the binary immune
# to LD_PRELOAD / ld.so.preload: no libc, no ld.so, syscalls go straight to
# the kernel. `file` must say "statically linked".
set -eu
cd "$(dirname "$0")"
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -buildid=' -o czt ./cmd/czt
file czt
