#!/bin/sh
# Require a runnable, nonempty build output within the 2 MiB cap.
#
# Usage: scripts/check-binary-size.sh <binary> [max_bytes]
#
# build.zig passes the path the binary was actually installed to (it follows --prefix). The old
# inline check always read zig-out/bin/phora, so a build with --prefix measured a different file.
set -u
bin=${1:?usage: check-binary-size.sh <binary> [max_bytes]}
max=${2:-2097152}

if [ ! -f "$bin" ] || [ ! -s "$bin" ] || [ ! -x "$bin" ]; then
  echo "BUILD FAILED: expected a nonempty executable at $bin" >&2
  exit 1
fi
size=$(stat -f%z "$bin" 2>/dev/null) || { echo "BUILD FAILED: cannot read $bin"; exit 1; }
if [ "$size" -gt "$max" ]; then
  echo "BUILD FAILED: binary is $size bytes (max $max): $bin"
  exit 1
fi
echo "Binary size OK: $size bytes"
