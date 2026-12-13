# Phora 7.18.0

Phora now indexes files concurrently, returns a preview while indexing and reuses context while a document stays open. The new code runs on the CPU and uses Zig 0.17.1 and its standard library. It adds no runtime packages, services, GPU requirement or build-time package downloads.

## Measured performance

On an Apple M4 with 24 GiB of memory running macOS 27.2.1, loading 12 files and requesting the first context for each took **286 ms**, down from **6,194 ms** with the published 7.17.0 build. The difference was much smaller for six tiny system utilities.

| Inputs | Measured runs per build | 7.17.0 load + first context | 7.18.0 load + first context | Speedup |
| --- | ---: | ---: | ---: | ---: |
| Six small system utilities, 0.89 MiB | 9 | 4.16 ms | 3.92 ms | 1.06× |
| Twelve development tools and executables, 33.50 MiB | 6 | 6,194.44 ms | 286.10 ms | 21.65× |
| One `clangd` binary, 52.15 MiB | 3 | 7,319.39 ms | 609.96 ms | 12.00× |

For the 12-file workload, each row below is a separate median. The full cycle includes loading, a first and a repeated context query for each file, and closing all documents.

| Phase | 7.17.0 | 7.18.0 with one worker | 7.18.0 default |
| --- | ---: | ---: | ---: |
| Batch load | 1,884.56 ms | 175.75 ms | 45.10 ms |
| First context queries | 4,252.43 ms | 224.23 ms | 241.71 ms |
| Repeated queries | 2,728.98 ms | 5.44 ms | 5.84 ms |
| Full cycle | 8,680.14 ms | 405.94 ms | 292.44 ms |

Each trial used a fresh stdio MCP process. The benchmark rotated the run order and excluded one warmup per configuration. It timed local calls through response parsing and excluded startup, shutdown and result validation. The system file cache was left intact. The returned data matched after normalizing IDs and excluding timing fields and the new cache-hit marker.

These medians describe one machine. For the 12-file batch, load plus first context ranged from 5.58 to 9.53 seconds with 7.17.0 and from 0.25 to 0.44 seconds with 7.18.0. For `clangd`, load plus first context ranged from 6.09 to 10.04 seconds with 7.17.0 and from 0.59 to 0.63 seconds with 7.18.0. A single input uses one indexing worker in both configurations.

In three additional runs per configuration on the same 12 files, the median peak resident size of the server process fell from 636 MiB to 138 MiB. The one-worker median was 140 MiB. The measurements use macOS `ru_maxrss`. Memory requirements vary with the input.

Time-limited searches can return different rankings when the faster build reaches more procedures. For a separate `get_remake_frontier` query on `clangd`, 7.17.0 hit the time limit and 7.18.0 reached the 50,000-procedure cap. The results matched at equal scan budgets of 1,024 and 2,048 procedures. Check `meta.scanned_procedures` and `meta.time_aborted` when comparing searches.

## Using the new loader

- Pass an array of paths to `load_binary`. Results follow input order. Check each row's `success` flag. A ZIP or APK row contains a nested result for its native members.
- Each distinct path gets one job. Batches with only reused or failed inputs skip the scan for duplicate names. Clients receive list-change notifications only when documents are added, including successful archive members.
- Across requests, Phora can reuse an unchanged regular file opened with the same path and options. Modified files open separately so the old document stays consistent.
- Set `options.analysis` to `false` to skip indexing. The returned ID supports byte and segment queries. Load the file with default options to get an indexed document.
- Set `options.background` to `true` for one local binary. An existing index can return immediately. Otherwise follow `next_call` and poll `get_binary_context` while `analysis_status` is `pending`. Close a pending document to discard the result. Use foreground loading for archives and shared-cache images.
- Set `PHORA_LOAD_WORKERS=1` for serial indexing. The default is up to six workers, capped by CPU count. On macOS, `PHORA_MAX_RSS_MB` controls admission using the current footprint and an estimate for files in flight. One large analysis may exceed that estimate.
- Use `PHORA_TRACE_LOAD=1` to see every load phase on stderr. The server still reports slow phases by default.

## Indexes and memory

Phora builds contiguous cross-reference tables ordered by source and target. The document adopts the tables without replaying each edge. Context generation counts import references in one pass, ranks a bounded list of strings and imports, and classifies only selected functions. Loop analysis now visits changed blocks using a worklist.

Each document can retain four completed context or frontier results and up to 512 KiB of keys and payloads. A hit adds `metadata.cache_hit` and a fresh request duration. A nested `meta.elapsed_ms` describes the original scan. Edits invalidate affected results. Closing a document releases its cache. Use `save_project` and `load_project` to resume after a restart.

Stdio and HTTP release request memory after sending responses. Annotations, names, indexes and copied archive members live with their documents. Stdio remains the recommended transport.

## Build and reproduce

The build installs the executable produced by Zig 0.17.1 directly and uses the standard macOS shell tools to check its size. The development checks use Python 3.8 or later and its standard library. The executable has a 2 MiB size limit. The packaged target is Apple M1 and macOS 15.0. Runtime tests used an Apple M4 running macOS 27.2.1.

```sh
zig build verify -j2
zig build -Dtarget=aarch64-macos.15.0 -Dcpu=apple_m1 -j2
./zig-out/bin/phora serve --stdio
```

To reproduce the 12-file workload, set `old` to the macOS ARM64 executable from [v7.17.0](https://github.com/dammonburden/phora/releases/tag/v7.17.0). This example uses a shell with brace expansion and the standalone Command Line Tools installation. Tool versions and input sizes vary by machine.

```sh
old=/path/to/phora-7.17.0/phora
tools=/Library/Developer/CommandLineTools/usr/bin
python3 scripts/bench-throughput.py --phora ./zig-out/bin/phora \
  --baseline "$old" --repeat 6 --warmup 1 \
  "$tools"/{llvm-size,clang-cas-test,clang-format,swift-driver,llvm-readtapi} \
  "$tools"/{ld,tapi-analyze,swift-help,lldb-dap,swift-demangle} \
  "$old" /usr/bin/sqlite3
```

For the small-file comparison omit the path list and use `--repeat 9`. For the single large file use `--repeat 3` and pass only `"$tools/clangd"`.

## Distribution

The source archive contains the audited public files. The macOS ARM64 archive includes the executable and documentation. The executable has an ad hoc signature and no Apple notarization. To check the downloads, place both archives, `BUILD-INFO.json` and `SHA256SUMS.txt` together and run `shasum -a 256 -c SHA256SUMS.txt`. The local source export needs no Git checkout.
