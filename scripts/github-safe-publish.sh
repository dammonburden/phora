#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"

EXPORT_DIR=""
REMOTE=""
BRANCH="main"
PUSH=0
CONFIRM_PRIVATE=0
CONFIRM_PUBLIC=0
BUILD_TMP=""
REQUIRE_TESTS=0
ZIG="${ZIG:-zig}"
AUDIT="$SCRIPT_DIR/github-safe-audit.sh"

usage() {
  cat <<'EOF'
Usage: scripts/github-safe-publish.sh [options]

Options:
  --export-dir PATH          Create the source snapshot at an empty PATH.
  --remote URL               Destination for an initial export.
  --branch NAME              Initial branch name. Default: main.
  --push                     Create a new remote branch after all checks pass.
  --require-tests            Fail the export if tests fail or Zig is unavailable.
  --confirm-private-repo     Required with --push to a private repo.
  --confirm-public-repo      Required with --push to a public repo.
  -h, --help                 Show this help.

Local export requires Bash and Python 3, with no Git operations. When Zig is
available, build and test the snapshot with temporary outputs. Only --push
initializes Git, commits, or contacts a remote. It always requires tests.
Use an audited local export for updates to an existing branch.

Environment:
  ZIG                         Zig executable. Default: zig.
  PHORA_EXPORT_ZIG_CACHE_DIR   Persistent global cache for export tests.
                              Falls back to ZIG_GLOBAL_CACHE_DIR, then the
                              user cache directory under phora/zig-export.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

note() {
  printf '%s\n' "$*"
}

is_inside_source_tree() {
  local path="$1"

  case "$path" in
    "$ROOT"|"$ROOT"/*) return 0 ;;
  esac

  return 1
}

resolve_existing_parent() {
  local target="$1"
  local dir
  local next

  dir="$(dirname "$target")"
  while [ ! -e "$dir" ]; do
    next="$(dirname "$dir")"
    [ "$next" != "$dir" ] || die "cannot resolve export parent: $target"
    dir="$next"
  done

  [ -d "$dir" ] || die "nearest existing export parent is not a directory: $dir"
  (cd "$dir" && pwd -P)
}

check_global_cache_location() {
  local path="$1"

  case "$path" in
    "$ROOT"|"$ROOT"/*|"$EXPORT_DIR"|"$EXPORT_DIR"/*)
      die "Zig global cache must be outside the source and export trees: $path"
      ;;
  esac
}

resolve_global_cache() {
  local cache_path
  local cache_parent

  if [ -n "${PHORA_EXPORT_ZIG_CACHE_DIR:-}" ]; then
    cache_path="$PHORA_EXPORT_ZIG_CACHE_DIR"
  elif [ -n "${ZIG_GLOBAL_CACHE_DIR:-}" ]; then
    cache_path="$ZIG_GLOBAL_CACHE_DIR"
  elif [ -n "${XDG_CACHE_HOME:-}" ]; then
    cache_path="$XDG_CACHE_HOME/phora/zig-export"
  elif [ "$(uname -s)" = "Darwin" ]; then
    cache_path="$HOME/Library/Caches/phora/zig-export"
  else
    cache_path="$HOME/.cache/phora/zig-export"
  fi

  # Resolve relative overrides before the test process enters the export.
  case "$cache_path" in
    /*) ;;
    *) cache_path="$PWD/$cache_path" ;;
  esac
  cache_parent="$(resolve_existing_parent "$cache_path")" || return
  check_global_cache_location "$cache_parent"
  if [ -e "$cache_path" ]; then
    [ -d "$cache_path" ] || die "Zig global cache is not a directory: $cache_path"
    cache_path="$(cd "$cache_path" && pwd -P)" || return
    check_global_cache_location "$cache_path"
  else
    mkdir -p "$cache_path" || return
    cache_path="$(cd "$cache_path" && pwd -P)" || return
    check_global_cache_location "$cache_path"
  fi
  printf '%s\n' "$cache_path"
}

cleanup() {
  if [ -n "$BUILD_TMP" ] && [ -d "$BUILD_TMP" ]; then
    rm -rf "$BUILD_TMP"
  fi
}
trap cleanup EXIT

while [ "$#" -gt 0 ]; do
  case "$1" in
    --export-dir)
      [ "$#" -ge 2 ] || die "--export-dir requires a path"
      [ -n "$2" ] || die "--export-dir cannot be empty"
      EXPORT_DIR="$2"
      shift 2
      ;;
    --remote)
      [ "$#" -ge 2 ] || die "--remote requires a URL"
      REMOTE="$2"
      shift 2
      ;;
    --branch)
      [ "$#" -ge 2 ] || die "--branch requires a branch name"
      BRANCH="$2"
      shift 2
      ;;
    --push)
      PUSH=1
      shift
      ;;
    --require-tests)
      REQUIRE_TESTS=1
      shift
      ;;
    --confirm-private-repo)
      CONFIRM_PRIVATE=1
      shift
      ;;
    --confirm-public-repo)
      CONFIRM_PUBLIC=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[ -n "$BRANCH" ] || die "--branch cannot be empty"

if [ "$PUSH" -eq 1 ]; then
  REQUIRE_TESTS=1
  [ -n "$REMOTE" ] || die "--push requires --remote"
  case "$REMOTE" in
    -*) die "invalid remote" ;;
    [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*)
      case "$REMOTE" in
        *@*|*\?*|*\#*) die "use a plain HTTP remote URL with a Git credential helper" ;;
      esac
      ;;
    /*|*:*) ;; # Absolute path, URL or SSH remote.
    *) REMOTE="$PWD/$REMOTE" ;;
  esac
  if [ "$CONFIRM_PRIVATE" -eq 1 ] && [ "$CONFIRM_PUBLIC" -eq 1 ]; then
    die "--push requires exactly one visibility confirmation flag"
  fi
  if [ "$CONFIRM_PRIVATE" -ne 1 ] && [ "$CONFIRM_PUBLIC" -ne 1 ]; then
    die "--push requires --confirm-private-repo or --confirm-public-repo"
  fi
fi

[ ! -L "$AUDIT" ] && [ -x "$AUDIT" ] || die "missing or symlinked audit script: $AUDIT"
[ -f "$ROOT/build.zig" ] || die "must be run from the Phora source tree"

TEMP_PARENT="$(cd "${TMPDIR:-/tmp}" && pwd -P)"
if is_inside_source_tree "$TEMP_PARENT"; then
  die "temporary directory must be outside the Phora source tree"
fi
if [ -z "$EXPORT_DIR" ]; then
  EXPORT_DIR="$(mktemp -d "$TEMP_PARENT/phora-github-export.XXXXXX")"
else
  case "$EXPORT_DIR" in
    /*) ;;
    *) EXPORT_DIR="$PWD/$EXPORT_DIR" ;;
  esac
  while [ "$EXPORT_DIR" != / ] && [ "${EXPORT_DIR%/}" != "$EXPORT_DIR" ]; do
    EXPORT_DIR="${EXPORT_DIR%/}"
  done
  [ ! -L "$EXPORT_DIR" ] || die "export directory cannot be a symlink: $EXPORT_DIR"
  resolved_export_parent="$(resolve_existing_parent "$EXPORT_DIR")"
  if is_inside_source_tree "$resolved_export_parent"; then
    die "--export-dir must be outside the Phora source tree: $EXPORT_DIR"
  fi
  mkdir -p "$EXPORT_DIR"
fi
EXPORT_DIR="$(cd "$EXPORT_DIR" && pwd -P)"
if is_inside_source_tree "$EXPORT_DIR"; then
  die "--export-dir must be outside the Phora source tree: $EXPORT_DIR"
fi
case "$TEMP_PARENT" in
  "$EXPORT_DIR"|"$EXPORT_DIR"/*) die "temporary directory must be outside the export tree" ;;
esac

note "Creating sanitized source export at: $EXPORT_DIR"
snapshot="$("$AUDIT" "$ROOT" --copy-to "$EXPORT_DIR")"
note "$snapshot"

audit_snapshot() {
  local actual
  actual="$("$AUDIT" "$1")"
  [ "$actual" = "$snapshot" ] || die "snapshot content changed: $1"
}

# Never run the working tree's checks in place of the ones just exported.
(cd "$EXPORT_DIR" && sh scripts/check-native-src.sh src)
if command -v "$ZIG" >/dev/null 2>&1; then
  case "$ZIG" in
    /*) ;;
    */*) ZIG="$PWD/$ZIG" ;;
  esac
  note "Running zig build test install in sanitized export..."
  EXPORT_ZIG_CACHE="$(resolve_global_cache)"
  note "Zig global cache: $EXPORT_ZIG_CACHE"
  BUILD_TMP="$(mktemp -d "$TEMP_PARENT/phora-zig-build.XXXXXX")"
  mkdir -p "$BUILD_TMP/cache" "$BUILD_TMP/prefix"
  build_status=0
  (
    cd "$EXPORT_DIR" &&
    ZIG_GLOBAL_CACHE_DIR="$EXPORT_ZIG_CACHE" ZIG_LOCAL_CACHE_DIR="$BUILD_TMP/cache" \
      "$ZIG" build test install --cache-dir "$BUILD_TMP/cache" --prefix "$BUILD_TMP/prefix"
  ) || build_status=$?
  # std.testing.tmpDir uses .zig-cache/tmp under the current directory
  # independently of --cache-dir. Only remove its two empty parents.
  test_cache="$EXPORT_DIR/.zig-cache"
  if [ ! -L "$test_cache" ] && [ ! -L "$test_cache/tmp" ] && [ -d "$test_cache/tmp" ]; then
    rmdir "$test_cache/tmp" "$test_cache" || die "unexpected test artifacts in .zig-cache"
  fi
  if [ "$build_status" -ne 0 ]; then
    if [ "$REQUIRE_TESTS" -eq 1 ]; then
      die "zig build test install failed in the sanitized export"
    fi
    note "WARNING: build or tests failed. This local snapshot is unverified."
  fi
elif [ "$REQUIRE_TESTS" -eq 1 ]; then
  die "Zig is unavailable: $ZIG"
else
  note "Skipping build and tests: Zig is unavailable. This local snapshot is unverified."
fi

audit_snapshot "$EXPORT_DIR"
note "Publish candidate files:"
(cd "$EXPORT_DIR" && find . -type f | LC_ALL=C sort)
note "Export directory:"
note "$EXPORT_DIR"
du -sh "$EXPORT_DIR"

if [ "$PUSH" -eq 0 ]; then
  if [ -n "$REMOTE" ]; then
    note "Remote was ignored because --push was not provided."
  fi
  note "No Git operations performed. Publishing requires --push, --remote URL and a visibility confirmation."
  exit 0
fi

# Only the explicitly confirmed publishing branch touches Git. Isolate it from
# inherited worktree/index settings and audit the staged bytes before commit.
unset GIT_DIR GIT_COMMON_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
git check-ref-format "refs/heads/$BRANCH" >/dev/null || die "invalid branch"
if git -C "$EXPORT_DIR" ls-remote --exit-code --heads "$REMOTE" "refs/heads/$BRANCH" >/dev/null; then
  die "branch already exists, use the audited export to update its current history"
else
  [ "$?" -eq 2 ] || die "could not check the remote branch"
fi
git -C "$EXPORT_DIR" init -b "$BRANCH" >/dev/null
# A workstation's default Git identity can include a personal address or
# hostname. Use a fixed public identity for this initial export only.
export GIT_AUTHOR_NAME="Phora Safe Publish" GIT_AUTHOR_EMAIL="phora-safe-publish@example.invalid"
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
git -C "$EXPORT_DIR" add -A
mkdir "$BUILD_TMP/staged"
git -C "$EXPORT_DIR" checkout-index -a --prefix="$BUILD_TMP/staged/"
audit_snapshot "$BUILD_TMP/staged"
git -C "$EXPORT_DIR" commit --no-gpg-sign -m "Initial Phora source export" >/dev/null
if [ "$CONFIRM_PUBLIC" -eq 1 ]; then
  note "Pushing branch '$BRANCH' to public remote..."
else
  note "Pushing branch '$BRANCH' to private remote..."
fi
git -C "$EXPORT_DIR" push "$REMOTE" "HEAD:refs/heads/$BRANCH"
