#!/bin/sh
# Builds every lab piece into /tmp/czt-lab: the volatile path is on
# purpose, it is one of the things the audit flags.
set -eu
LAB=/tmp/czt-lab
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$LAB/run"
gcc -shared -fPIC -O2 -o "$LAB/hide.so" "$here/preload/hide.c"
(cd "$here" && CGO_ENABLED=0 go build -o "$LAB/labkit" ./cmd/labkit)
"$here/../czt/build.sh" >/dev/null && cp "$here/../czt/czt" "$LAB/czt"
cp /usr/bin/sleep "$LAB/lab-victim"
echo "built: $LAB/{czt,labkit,hide.so,lab-victim}"
echo "allowlist line for the lab key: <pubkey> cmd=$LAB/labkit,$LAB/czt,/bin/bash # lab"
echo "then: czt connect -t -to 127.0.0.1:4433 -peer <server pubkey> /bin/bash -l  and type /help"
