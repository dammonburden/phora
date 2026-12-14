#!/usr/bin/env bash
set -euo pipefail

# Python 3 standard library only, like the benchmark scripts. Inspect the actual
# filesystem, including ignored files, without relying on Git or a staging area.
exec python3 -I -B - "$@" <<'PY'
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
from urllib.parse import parse_qsl, unquote, urlsplit

parser = argparse.ArgumentParser(prog="scripts/github-safe-audit.sh",
                                 description="Audit a complete Phora source snapshot.")
parser.add_argument("root", nargs="?", type=Path, default=Path("."))
parser.add_argument("--copy-to", type=Path, help="copy reviewed files from a working tree to an empty directory")
args = parser.parse_args()

# One manifest for exporting and for auditing. Review additions here before
# releasing them. A new scratch file under src/ must never ship by extension.
files = set("""
    .gitattributes .gitignore .mcp.example.json LICENSE README.md RELEASE.md SECURITY.md build.zig
    benchmarks/cases.json scripts/bench-phora.py scripts/bench-throughput.py scripts/test-bench-phora.py
    scripts/check-binary-size.sh scripts/check-native-src.sh
    scripts/github-safe-audit.sh scripts/github-safe-publish.sh scripts/test-github-safe-publish.sh
""".split())
modules = {
    "src": """
        main psp_nids runtime server tools types
        test_analysis test_branch_predicate test_context_flow test_evidence test_execution_view
        test_integration test_jump_recovery test_loops test_performance test_project_lifecycle
        test_register_flow test_type_abi_recovery
    """,
    "src/analysis": """
        abi arm64_addressing arm64_affine arm64_arithmetic arm64_bitfield arm64_branch_predicate
        arm64_jumptable arm64_loop_state arm64_pair arm64_semantics arm64_steps cfg context_cache
        disassembler jumptable keywords load_pool loops objc parallel pipeline procedures
        register_flow strings structure swift types xref
    """,
    "src/arch": "arm32 arm64 mips32 x86_64",
    "src/lifter": "ir lift patterns",
    "src/lifter/passes": "call_arg_fixup const_fold dead_store fp_alias pass_util reg_to_var stack_slot",
    "src/loaders": "dyld_cache elf macho pe",
    "src/store": "database",
    "src/util": "http json",
}
for directory, names in modules.items():
    files.update(f"{directory}/{name}.zig" for name in names.split())
directories = {str(parent) for name in files for parent in Path(name).parents}

# Catch accidental machine paths and common credential formats without printing
# the matched text. Phora's tests also contain short, synthetic marker strings.
private = re.compile(
    r"/(?:Users|home)/[\w.-]+|[A-Za-z]:[\\/]+Users[\\/]+[\w.-]+"
    r"|/(?:private/)?var/folders/[\w-]{2}/[\w-]{20,}/"
    r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s*(?:$|[A-Za-z0-9+/]{8})"
    r"|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})"
    r"|(?i:authorization:\s*bearer\s+[\w./+-]{12,})"
    r"""|(?i:(?:token|api[_-]?key|password|secret)['"]?\s*[:=]\s*['"][\w./+-]{12,})"""
    r"|(?i:^\s*(?:export\s+)?[\w-]*(?:token|api[_-]?key|password|secret)=[\w./+-]{12,})",
    re.MULTILINE,
)

# Match complete consumer mailbox domains. Project contacts, GitHub's
# noreply aliases and example domains can appear in public documentation.
personal_email = re.compile(
    r"(?<![\w.+%-])[\w.+%-]{1,64}@(?:gmail\.com|googlemail\.com|icloud\.com|me\.com|mac\.com"
    r"|(?:outlook|hotmail|live|msn|yahoo|aol|fastmail|protonmail)\.com|proton\.me|pm\.me)"
    r"(?![\w-]|\.[\w-])", re.IGNORECASE,
)
url = re.compile(r"""(?i)\b(?:https?|ftps?|ssh|postgres(?:ql)?|mysql|rediss?)://[^\s<>"'\x60]+""")
secret_parameters = {
    "access_token", "refresh_token", "token", "api_key", "apikey", "api-key", "password",
    "client_secret", "x-amz-signature", "x-goog-signature",
}
placeholder = re.compile(
    r"(?i)(?:\$[a-z_]\w*|\$?\{[\w.-]+\}|redacted|replace[-_]me|your[-_](?:api[-_]?key|token|password)(?:[-_]here)?)"
)


def credential_url(text):
    # Only inspect the authority and named URL parameters. A normal link
    # may mention tokens in its path, or use a public SSH login name.
    for match in url.finditer(text):
        try:
            parts = urlsplit(match.group().rstrip(").,;"))
        except ValueError:
            continue  # A partial URL in a parser or documentation fragment.
        if parts.password and not placeholder.fullmatch(unquote(parts.password)):
            return True
        if parts.scheme in ("http", "https") and parts.username and not parts.password:
            user = unquote(parts.username)
            if len(user) >= 12 and not placeholder.fullmatch(user):
                return True
        for field in (parts.query, parts.fragment):
            for name, value in parse_qsl(field):
                if name.lower() in secret_parameters and not placeholder.fullmatch(value):
                    return True
    return False


def fail(message):
    raise SystemExit(f"ERROR: {message}")


def inspect_tree(root, source=False):
    if root.is_symlink() or not root.is_dir():
        fail(f"expected a real directory: {root}")
    found = set()
    for directory in sorted(directories):
        path = root / directory
        if path.is_symlink() or not path.is_dir():
            fail(f"missing or symlinked directory: {directory}")
        for child in path.iterdir():
            name = str(child.relative_to(root))
            if name in files:
                found.add(name)
            elif name not in directories and (not source or directory.startswith("src")):
                fail(f"unexpected publish path: {name}")
    missing = files - found
    if missing:
        fail("missing required files: " + ", ".join(sorted(missing)))

    contents = {}
    for name in sorted(files):
        path = root / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            fail(f"expected a regular file without links: {name}")
        if info.st_size > 2 * 1024 * 1024:
            fail(f"file exceeds 2 MiB limit: {name}")
        if not source and bool(info.st_mode & 0o111) != name.startswith("scripts/"):
            fail(f"unexpected executable permissions: {name}")
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            fail(f"non-UTF-8 content: {name}")
        if not data or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]", data):
            fail(f"empty or binary content: {name}")
        if private.search(text) or credential_url(text):
            fail(f"possible local path or credential: {name}")
        if personal_email.search(text):
            fail(f"possible personal email address: {name}")
        if name == ".mcp.example.json":
            # Do not ship a local MCP configuration renamed as the example.
            example = {"command": "/absolute/path/to/phora/zig-out/bin/phora", "args": ["serve", "--stdio"]}
            try:
                if json.loads(text) != {"mcpServers": {"phora": example}}:
                    fail("expected the placeholder-only .mcp.example.json")
            except json.JSONDecodeError:
                fail("invalid .mcp.example.json")
        contents[name] = data
    return contents


# Validate every input before writing any output. Recreate files from the
# inspected bytes, leaving extended attributes and local metadata behind.
try:
    contents = inspect_tree(args.root, source=args.copy_to is not None)
    if args.copy_to is not None:
        dest = args.copy_to
        if dest.is_symlink() or not dest.is_dir() or any(dest.iterdir()):
            fail(f"expected an empty, real export directory: {dest}")
        if args.root.resolve() in dest.resolve().parents:
            fail("export directory must be outside the source tree")
        for directory in sorted(directories - {"."}):
            (dest / directory).mkdir()
        for name, data in contents.items():
            path = dest / name
            with path.open("xb") as output:
                output.write(data)
            path.chmod(0o755 if name.startswith("scripts/") else 0o644)
except OSError as exc:
    fail(str(exc))

# The publisher compares this fingerprint before and after building to ensure
# that the candidate still contains exactly the files that were tested.
digest = hashlib.sha256()
for name, data in contents.items():
    digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
print(f"Audit passed: {len(contents)} files, SHA-256 {digest.hexdigest()}")
PY
