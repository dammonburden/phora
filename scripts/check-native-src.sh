#!/bin/sh
# Native-code gate for `zig build verify`. Fails if the Zig sources:
#   - reference a compat shim (compat.zig / @import(...compat...) / compat.), or
#   - call raw std.c file/time functions or std.Thread.spawn
#     (one allowlisted stderr write in src/main.zig).
#
# Usage: scripts/check-native-src.sh [src_dir]   (default: src)
#
# Use the system grep so this check also works in a minimal build environment.
# Check each exit status explicitly. Only exit 1 means a successful search with no matches.
set -u
GREP=/usr/bin/grep
src=${1:-src}
[ -d "$src" ] || { echo "verify-native: FAILED, $src/ not found"; exit 1; }

hits=$("$GREP" -rnE --include='*.zig' 'compat\.zig|@import\(.*compat|compat\.' "$src")
rc=$?
[ "$rc" -le 1 ] || { echo "verify-native: FAILED, grep error (exit $rc)"; exit 1; }
if [ -n "$hits" ]; then
  printf '%s\n' "$hits"
  echo "verify-native: FAILED, compat shim reference(s) above"
  exit 1
fi

hits=$("$GREP" -rnE --include='*.zig' 'std\.c\.(open|read|write|lseek|fstat|gettimeofday|unlink)|std\.Thread\.spawn' "$src")
rc=$?
[ "$rc" -le 1 ] || { echo "verify-native: FAILED, grep error (exit $rc)"; exit 1; }
hits=$(printf '%s\n' "$hits" | "$GREP" -vE "^$src/main\.zig:[0-9]+:    _ = std\.c\.write\(stderr_fd, msg\.ptr, msg\.len\);\$" | "$GREP" -v '^$')
if [ -n "$hits" ]; then
  printf '%s\n' "$hits"
  echo "verify-native: FAILED, raw std.c / std.Thread.spawn use(s) above"
  exit 1
fi
echo "verify-native: OK"
