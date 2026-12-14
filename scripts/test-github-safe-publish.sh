#!/usr/bin/env bash
set -euo pipefail

# Exercise export/cache behavior without compiling code or contacting a remote.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/phora-export-cache-test.XXXXXX")"
trap 'rm -rf "$TEST_ROOT"' EXIT
TEST_ROOT="$(cd "$TEST_ROOT" && pwd -P)"
FAKE_ZIG="$TEST_ROOT/fake zig"
SHARED_CACHE="$TEST_ROOT/shared cache"
TEST_SOURCE="$TEST_ROOT/source tree"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

# Check the size gate separately from the fake compiler. A failed link can
# leave a zero-length file at the expected installation path.
probe="$TEST_ROOT/size probe"
size_gate="$SCRIPT_DIR/check-binary-size.sh"
: > "$probe"
chmod +x "$probe"
if sh "$size_gate" "$probe" >/dev/null 2>&1; then fail "empty binary accepted"; fi
printf '#!/bin/sh\nexit 0\n' > "$probe"
chmod -x "$probe"
if sh "$size_gate" "$probe" >/dev/null 2>&1; then fail "non-executable accepted"; fi
chmod +x "$probe"
if sh "$size_gate" "$probe" 1 >/dev/null 2>&1; then fail "oversized binary accepted"; fi
sh "$size_gate" "$probe" >/dev/null || fail "valid executable rejected"

# Build a PATH without Git, even on developer machines with Git installed.
mkdir "$TEST_ROOT/bin" "$TEST_SOURCE"
for program in bash cat chmod cp dirname du env find grep ln mkdir mktemp mv python3 rm rmdir sed sh sort touch uname; do
  ln -s "$(command -v "$program")" "$TEST_ROOT/bin/$program"
done
export PATH="$TEST_ROOT/bin"
if command -v git >/dev/null 2>&1; then fail "Git available in test PATH"; fi

# Use the actual release manifest, then trim the Zig bodies for the fake
# compiler. Leave realistic private material beside the allowlisted files.
"$ROOT/scripts/github-safe-audit.sh" "$ROOT" --copy-to "$TEST_SOURCE" >/dev/null
python3 -I -B - "$TEST_SOURCE" <<'PYTHON'
from pathlib import Path
import sys
for source in (Path(sys.argv[1]) / "src").rglob("*.zig"):
    source.write_text("// Fake compiler fixture.\n", encoding="utf-8")
PYTHON
for rel in .mcp.json .zig-cache/data zig-out/bin/phora benchmark-results/local.json \
  benchmarks/results/run.json scripts/__pycache__/local.pyc reports/private.md; do
  mkdir -p "$TEST_SOURCE/$(dirname "$rel")"
  printf 'local fixture\n' >"$TEST_SOURCE/$rel"
done
PUBLISH_SCRIPT="$TEST_SOURCE/scripts/github-safe-publish.sh"
AUDIT="$TEST_SOURCE/scripts/github-safe-audit.sh"

cat >"$FAKE_ZIG" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2 $3" = "build test install" ]
shift 3
local_cache=""
prefix=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --cache-dir) local_cache="$2"; shift 2 ;;
    --prefix) prefix="$2"; shift 2 ;;
    *) printf 'unexpected argument: %s\n' "$1" >&2; exit 98 ;;
  esac
done
[ -d "$local_cache" ]
[ "$local_cache" = "$ZIG_LOCAL_CACHE_DIR" ]
[ -d "$prefix" ]
[ -x scripts/check-binary-size.sh ] && [ -x scripts/check-native-src.sh ] || exit 95
[ ! -e .git ] || exit 96
[ -d "$ZIG_GLOBAL_CACHE_DIR" ]
warm=cold
[ ! -e "$ZIG_GLOBAL_CACHE_DIR/fake-zig-cache-marker" ] || warm=warm
touch "$ZIG_GLOBAL_CACHE_DIR/fake-zig-cache-marker"
printf '%s\n' "$ZIG_GLOBAL_CACHE_DIR" "$local_cache" "$prefix" "$warm" >"$PHORA_TEST_CALL_LOG"
case "${PHORA_TEST_MUTATION:-}" in
  cache) mkdir .zig-cache ;;
  cache-files) mkdir -p .zig-cache/tmp; touch .zig-cache/tmp/keep ;;
  cache-link) mkdir -p "$ZIG_GLOBAL_CACHE_DIR/tmp"; ln -s "$ZIG_GLOBAL_CACHE_DIR" .zig-cache ;;
  changed) printf 'modified\n' >>README.md ;;
  *) mkdir -p .zig-cache/tmp ;;
esac
exit "${PHORA_TEST_ZIG_EXIT:-0}"
EOF
chmod +x "$FAKE_ZIG"

assert_clean_run() {
  local name="$1"
  local expected_cache="$2"
  local expected_warm="$3"
  local call_log="$TEST_ROOT/$name.call"
  [ "$(sed -n '1p' "$call_log")" = "$expected_cache" ] || fail "$name: wrong global cache"
  [ "$(sed -n '4p' "$call_log")" = "$expected_warm" ] || fail "$name: cache reuse mismatch"
  [ ! -e "$(sed -n '2p' "$call_log")" ] || fail "$name: local cache survived"
  [ ! -e "$(sed -n '3p' "$call_log")" ] || fail "$name: install prefix survived"
  [ -f "$expected_cache/fake-zig-cache-marker" ] || fail "$name: global cache was removed"
  [ ! -e "$TEST_ROOT/$name export/.zig-cache" ] || fail "$name: local cache in export"
  [ ! -e "$TEST_ROOT/$name export/zig-out" ] || fail "$name: build output in export"
  [ -z "$(find "$TEST_ROOT/$name export" -name fake-zig-cache-marker -print -quit)" ] || fail "$name: global cache in export"
}

run_success() {
  local name="$1"
  shift
  env ZIG="$FAKE_ZIG" PHORA_TEST_ZIG_EXIT=0 PHORA_TEST_CALL_LOG="$TEST_ROOT/$name.call" "$@" \
    "$PUBLISH_SCRIPT" --require-tests --export-dir "$TEST_ROOT/$name export" \
    >"$TEST_ROOT/$name.log" 2>&1 || { cat "$TEST_ROOT/$name.log" >&2; fail "$name: export failed"; }
  [ ! -e "$TEST_ROOT/$name export/.git" ] || fail "$name: unexpected Git metadata"
}

run_failure() {
  local name="$1"
  local expected_error="$2"
  shift 2
  if env PHORA_TEST_CALL_LOG="$TEST_ROOT/$name.call" "$@" \
    "$PUBLISH_SCRIPT" --require-tests --export-dir "$TEST_ROOT/$name export" \
    >"$TEST_ROOT/$name.log" 2>&1; then
    fail "$name: export unexpectedly succeeded"
  fi
  grep -F "$expected_error" "$TEST_ROOT/$name.log" >/dev/null || { cat "$TEST_ROOT/$name.log" >&2; fail "$name: wrong failure"; }
  [ ! -e "$TEST_ROOT/$name export/.git" ] || fail "$name: failed export initialized Git"
}

# Reject HTTP remotes containing user info, a query or a fragment before
# creating an export or running Git. Diagnostics must omit the remote.
for suffix in 'fixture@example.invalid/project' 'example.invalid/project?fixture' 'example.invalid/project#fixture'; do
  if "$PUBLISH_SCRIPT" --push --confirm-public-repo --remote "HtTpS://$suffix" \
    --export-dir "$TEST_ROOT/url export" >"$TEST_ROOT/url.log" 2>&1; then
    fail 'non-plain HTTP remote accepted'
  fi
  grep -F 'plain HTTP remote' "$TEST_ROOT/url.log" >/dev/null || fail 'wrong remote diagnostic'
  if grep -F "$suffix" "$TEST_ROOT/url.log" >/dev/null; then fail 'remote printed'; fi
  [ ! -e "$TEST_ROOT/url export" ] || fail 'rejected remote created an export'
done

run_success first PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE" ZIG_GLOBAL_CACHE_DIR="$TEST_ROOT/unused cache"
assert_clean_run first "$SHARED_CACHE" cold
run_success second PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE" ZIG_GLOBAL_CACHE_DIR="$TEST_ROOT/unused cache"
assert_clean_run second "$SHARED_CACHE" warm
[ "$(sed -n '2p' "$TEST_ROOT/first.call")" != "$(sed -n '2p' "$TEST_ROOT/second.call")" ] || fail 'local cache was reused'
[ ! -e "$TEST_ROOT/unused cache" ] || fail 'override precedence failed'

run_success inherited PHORA_EXPORT_ZIG_CACHE_DIR= ZIG_GLOBAL_CACHE_DIR="$SHARED_CACHE"
assert_clean_run inherited "$SHARED_CACHE" warm
run_success xdg PHORA_EXPORT_ZIG_CACHE_DIR= ZIG_GLOBAL_CACHE_DIR= XDG_CACHE_HOME="$TEST_ROOT/xdg cache"
assert_clean_run xdg "$TEST_ROOT/xdg cache/phora/zig-export" cold
(
  cd "$TEST_ROOT"
  run_success relative PHORA_EXPORT_ZIG_CACHE_DIR='relative cache' ZIG_GLOBAL_CACHE_DIR=
)
assert_clean_run relative "$TEST_ROOT/relative cache" cold

run_failure failed 'zig build test install failed in the sanitized export' \
  ZIG="$FAKE_ZIG" PHORA_TEST_ZIG_EXIT=37 PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE"
assert_clean_run failed "$SHARED_CACHE" warm
run_failure missing 'Zig is unavailable:' ZIG="$TEST_ROOT/missing zig" PHORA_EXPORT_ZIG_CACHE_DIR="$TEST_ROOT/not created"
[ ! -e "$TEST_ROOT/missing.call" ] || fail 'missing compiler was invoked'
[ ! -e "$TEST_ROOT/not created" ] || fail 'missing compiler created a cache'
run_failure source-cache 'Zig global cache must be outside' ZIG="$FAKE_ZIG" PHORA_EXPORT_ZIG_CACHE_DIR="$TEST_SOURCE/.zig-cache/phora-export-regression"
[ ! -e "$TEST_ROOT/source-cache.call" ] || fail 'source-tree cache reached compiler'
run_failure export-cache 'Zig global cache must be outside' ZIG="$FAKE_ZIG" PHORA_EXPORT_ZIG_CACHE_DIR="$TEST_ROOT/export-cache export/global cache"
[ ! -e "$TEST_ROOT/export-cache.call" ] || fail 'export-tree cache reached compiler'

# The default mode needs neither Zig nor Git, even with an unused remote.
snapshot="$TEST_ROOT/default export"
ZIG="$TEST_ROOT/no zig" "$PUBLISH_SCRIPT" --export-dir "$snapshot" --remote https://example.invalid/unused \
  >"$TEST_ROOT/default.log"
grep -F 'unverified' "$TEST_ROOT/default.log" >/dev/null || fail 'missing Zig was not reported'
for rel in .git .mcp.json .zig-cache zig-out benchmark-results benchmarks/results scripts/__pycache__ reports; do
  [ ! -e "$snapshot/$rel" ] || fail "local material leaked: $rel"
done
for rel in check-binary-size.sh check-native-src.sh bench-phora.py bench-throughput.py test-bench-phora.py \
  github-safe-audit.sh github-safe-publish.sh test-github-safe-publish.sh; do
  [ -x "$snapshot/scripts/$rel" ] || fail "missing executable: $rel"
done
[ -f "$snapshot/RELEASE.md" ] || fail 'missing release notes'
TMPDIR="$TEST_ROOT" ZIG="$TEST_ROOT/no zig" "$PUBLISH_SCRIPT" >"$TEST_ROOT/auto.log"
for auto_export in "$TEST_ROOT"/phora-github-export.*; do
  "$AUDIT" "$auto_export" >/dev/null || fail 'automatic snapshot was not clean'
done

if ZIG="$FAKE_ZIG" "$PUBLISH_SCRIPT" --export-dir "$TEST_SOURCE/nested export" >"$TEST_ROOT/nested.log" 2>&1; then
  fail 'export inside the source tree succeeded'
fi
[ ! -e "$TEST_SOURCE/nested export" ] || fail 'nested export modified source tree'

# All source checks must finish before copying anything into the destination.
printf '// local test\n' >"$TEST_SOURCE/src/extra.zig"
run_failure extra 'unexpected publish path: src/extra.zig' ZIG="$FAKE_ZIG"
rm "$TEST_SOURCE/src/extra.zig"
mv "$TEST_SOURCE/scripts/check-binary-size.sh" "$TEST_ROOT/saved-size-check"
run_failure incomplete 'missing required files: scripts/check-binary-size.sh' ZIG="$FAKE_ZIG"
ln -s "$TEST_ROOT/saved-size-check" "$TEST_SOURCE/scripts/check-binary-size.sh"
run_failure symlink 'expected a regular file without links' ZIG="$FAKE_ZIG"
rm "$TEST_SOURCE/scripts/check-binary-size.sh"
mv "$TEST_ROOT/saved-size-check" "$TEST_SOURCE/scripts/check-binary-size.sh"
mv "$TEST_SOURCE/src/util" "$TEST_ROOT/util"
ln -s "$TEST_ROOT/util" "$TEST_SOURCE/src/util"
run_failure symlink-dir 'missing or symlinked directory: src/util' ZIG="$FAKE_ZIG"
rm "$TEST_SOURCE/src/util"
mv "$TEST_ROOT/util" "$TEST_SOURCE/src/util"
printf '/%s/%s/secret.txt\n' Users example >>"$TEST_SOURCE/README.md"
run_failure private 'possible local path or credential: README.md' ZIG="$FAKE_ZIG"
[ ! -e "$TEST_ROOT/private export/README.md" ] || fail 'private source was copied before rejection'
cp "$snapshot/README.md" "$TEST_SOURCE/README.md"
printf '// std.Thread.spawn\n' >>"$TEST_SOURCE/src/main.zig"
run_failure native 'verify-native: FAILED' ZIG="$FAKE_ZIG"
[ ! -e "$TEST_ROOT/native.call" ] || fail 'source rejected by native check reached compiler'
cp "$snapshot/src/main.zig" "$TEST_SOURCE/src/main.zig"

mkdir "$TEST_ROOT/existing export"
printf 'keep\n' >"$TEST_ROOT/existing export/existing"
run_failure existing 'expected an empty, real export directory' ZIG="$FAKE_ZIG"
grep -Fx keep "$TEST_ROOT/existing export/existing" >/dev/null || fail 'existing destination changed'
ln -s "$TEST_ROOT/existing export" "$TEST_ROOT/link export"
run_failure link 'export directory cannot be a symlink' ZIG="$FAKE_ZIG"
run_failure cache-added 'unexpected publish path: .zig-cache' \
  ZIG="$FAKE_ZIG" PHORA_TEST_MUTATION=cache PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE"
run_failure cache-files 'unexpected test artifacts in .zig-cache' \
  ZIG="$FAKE_ZIG" PHORA_TEST_MUTATION=cache-files PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE"
[ -f "$TEST_ROOT/cache-files export/.zig-cache/tmp/keep" ] || fail 'test artifacts were removed'
run_failure cache-link 'unexpected publish path: .zig-cache' \
  ZIG="$FAKE_ZIG" PHORA_TEST_MUTATION=cache-link PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE"
[ -d "$SHARED_CACHE/tmp" ] || fail 'cleanup followed a cache symlink'
run_failure changed 'snapshot content changed' \
  ZIG="$FAKE_ZIG" PHORA_TEST_MUTATION=changed PHORA_EXPORT_ZIG_CACHE_DIR="$SHARED_CACHE"

# The standalone audit must inspect ignored entries, links and file contents.
reject_snapshot() {
  if "$AUDIT" "$snapshot" >"$TEST_ROOT/audit.log" 2>&1; then
    fail "audit accepted: $1"
  fi
  grep -F "$1" "$TEST_ROOT/audit.log" >/dev/null || { cat "$TEST_ROOT/audit.log" >&2; fail 'wrong audit failure'; }
}
for rel in .mcp.json benchmark-results .git scripts/tmp.py src/misc.zig; do
  touch "$snapshot/$rel"
  reject_snapshot "unexpected publish path: $rel"
  rm "$snapshot/$rel"
done
printf '{"mcpServers":{"phora":{"command":"/opt/local/phora"}}}\n' >"$snapshot/.mcp.example.json"
reject_snapshot 'expected the placeholder-only .mcp.example.json'
cp "$TEST_SOURCE/.mcp.example.json" "$snapshot/.mcp.example.json"
rm "$snapshot/README.md"
ln -s "$TEST_SOURCE/README.md" "$snapshot/README.md"
reject_snapshot 'expected a regular file without links'
rm "$snapshot/README.md"
printf 'a\0b' >"$snapshot/README.md"
reject_snapshot 'empty or binary content'
printf 'api_key="%s"\n' 'synthetic-testing-key' >"$snapshot/README.md"
reject_snapshot 'possible local path or credential'
# Assemble negative examples at runtime so the tests themselves remain public.
for suffix in 'user:private-fixture@example.invalid/path' \
  'private-fixture@example.invalid/path' \
  'example.invalid/path?view=full&api%5Fkey=private-fixture' \
  'example.invalid/#access_token=private-fixture' \
  'example.invalid/path?X-Amz-Signature=private-fixture'; do
  printf '%s://%s\n' https "$suffix" >"$snapshot/README.md"
  reject_snapshot 'possible local path or credential: README.md'
  if grep -F 'private-fixture' "$TEST_ROOT/audit.log" >/dev/null; then fail 'URL value printed'; fi
done
for provider in GMail.com icloud.com outlook.com proton.me; do
  printf 'mailto:%s@%s\n' 'private-fixture+audit' "$provider" >"$snapshot/README.md"
  reject_snapshot 'possible personal email address: README.md'
  if grep -F 'private-fixture' "$TEST_ROOT/audit.log" >/dev/null; then fail 'email address printed'; fi
done
printf '/private/var/folders/%s/%s/T/file\n' ab 0123456789abcdefghij >"$snapshot/README.md"
reject_snapshot 'possible local path or credential: README.md'
cat >"$snapshot/README.md" <<'PUBLIC'
https://github.com/example/project/releases/latest
ssh://git@github.com/example/project.git
https://docs.example.org/token/guide?topic=api_key
https://example.invalid/?api_key=YOUR_API_KEY
https://user:$PASSWORD@example.invalid/download
contact@example.invalid 123+project@users.noreply.github.com
support@project.example demo@gmail.com.example.org
PUBLIC
"$AUDIT" "$snapshot" >/dev/null || fail 'public links, contacts or placeholders rejected'
python3 -I -B -c 'import sys; open(sys.argv[1], "wb").truncate(2097153)' "$snapshot/README.md"
reject_snapshot 'file exceeds 2 MiB limit'
cp "$TEST_SOURCE/README.md" "$snapshot/README.md"
"$snapshot/scripts/github-safe-audit.sh" "$snapshot" >/dev/null

printf 'PASS: Git-free exports, complete manifest, private files, symlinks, cache isolation, cache reuse and strict failures (fake compiler)\n'
