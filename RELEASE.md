# Phora 7.18.1

Phora 7.18.1 fixes project restoration, tag removal and size reporting for large files. Native macOS downloads are available for Apple Silicon and Intel. Both builds use Zig 0.17.1 and its standard library, with no additional runtime packages.

## Reopening projects

An unchanged PBP containing an ELF could trigger a false source-change warning. Reading bytes from the restored project could then return part of the container. The loader, CLI and project reader now use the embedded DATA.PSP image for analysis. Its offsets and SHA-256 digest stay valid if an unrelated section changes or the same image moves.

Open existing projects directly with `load_project`. If an affected project is already open, close it and reopen it in 7.18.1. Keep the source file at its saved path. If the image itself changed or is missing, Phora warns you. Use `load_binary` to rebuild the analysis from a changed file.

PS-X EXE and metadata-only ZIP projects keep their formats after a restart. The CLI also recognizes PS-X EXE files and reads their MIPS entry points.

## Tags and repeated loads

- `remove_tag` removes all copies of the specified tag at that address, including duplicates left by earlier versions. Comments, other tags and other addresses are preserved. A missing tag is a successful no-op. `applied` counts accepted operations.
- An indexed regular file larger than 50 MiB keeps `large_binary` and `file_size_mb` on subsequent loads, including duplicate rows in a batch and completed background jobs. The size refers to the whole file, rounded down to MiB. Pending and metadata-only previews keep their existing response format.

## Verification

The benchmark scores expected clues in the configured query results. Strict runs check the call sequence, success of every result, agreement between text and structured JSON, and consistency between reported instructions and entry bytes. The supplied cases cover both Mac architectures. Negative tests run with `zig build verify`.

The previous release introduced parallel loading and context reuse. Its [performance measurements and methodology](https://github.com/dammonburden/phora/blob/v7.18.0/RELEASE.md) compare 7.18.0 with 7.17.0.

## Downloads

Both executable archives target macOS 15 or later. Run `uname -m` in a native terminal to identify the architecture.

| Mac | Archive |
| --- | --- |
| Apple Silicon | `phora-v7.18.1-macos-arm64.tar.gz` |
| Intel | `phora-v7.18.1-macos-x86_64.tar.gz` |

The executables have ad hoc signatures and no Apple notarization. The source archive contains the reviewed public files. Download the matching archive and `SHA256SUMS.txt` into the same directory. This example verifies the archive, extracts it and prints the version.

```sh
package="phora-v7.18.1-macos-$(uname -m)"
awk -v name="$package.tar.gz" '$2 == name' SHA256SUMS.txt | shasum -a 256 -c - &&
  tar -xzf "$package.tar.gz" &&
  "./$package/phora" version
```

From the same directory, run `"./$package/phora" serve --stdio` to start a local MCP session. The [README](README.md) covers installation, build commands and batch indexing.
