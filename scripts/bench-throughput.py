#!/usr/bin/env python3
"""Compare Phora batch loads and first and repeated MCP context calls."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import runpy
import statistics
import sys

sys.dont_write_bytecode = True
bench = runpy.run_path(str(Path(__file__).with_name("bench-phora.py")))
DEFAULT_PATHS = ("/usr/bin/true", "/usr/bin/false", "/bin/echo", "/bin/pwd",
                 "/usr/bin/dirname", "/usr/bin/basename")
PHASES = ("load", "first", "repeat", "close")
TIMINGS = {"execution_time_ms", "elapsed_ms", "time_ms"}


class Session(bench["McpSession"]):
    """Isolate worker settings without changing the benchmark driver's environment."""

    def __init__(self, binary, workers, timeout):
        env = os.environ.copy()
        env.pop("PHORA_LOAD_WORKERS", None)
        if workers is not None:
            env["PHORA_LOAD_WORKERS"] = str(workers)
        super().__init__(binary, timeout, env=env)


def normalize(value, ids):
    """Keep array order and all non-timing fields. Map IDs to input positions."""
    if isinstance(value, list):
        return [normalize(item, ids) for item in value]
    if isinstance(value, dict):
        return {
            key: ids.get(item, item) if key == "doc_id" else normalize(item, ids)
            for key, item in value.items() if key not in TIMINGS
        }
    return value


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def signature(payload, ids):
    normalized = normalize(payload, ids)
    # Record both hashes. Metadata changes, including cache_hit, remain visible
    # even when the actual tool output and the rest of the envelope are equal.
    response_hash = digest(normalized)
    metadata = [row.pop("metadata", None) for row in normalized["results"]]
    fields = {f"results[{i}].{key}": digest(value)
              for i, row in enumerate(normalized["results"])
              if isinstance(row.get("result"), dict)
              for key, value in row["result"].items()}
    return {"response_sha256": response_hash, "output_sha256": digest(normalized),
            "metadata": metadata, "fields": fields}


def exercise(client, paths, trial):
    ids = {}
    docs = {}
    errors = trial["errors"]
    trial["version"] = client.initialize()["result"]["serverInfo"]["version"]

    def call(phase, tool, arguments, path=None):
        label = f"{phase} {path}" if path else phase
        try:
            raw, elapsed = client.call_tool(tool, arguments)
        except Exception as exc:
            raise RuntimeError(f"{label} failed ({exc})") from exc
        trial["ms"][phase] += elapsed
        payload, evidence = bench["extract_tool_payload"](raw)
        if not evidence["has_structuredContent"] or not evidence["content0_text_json_valid"]:
            raise ValueError(f"{label} has an invalid MCP envelope")
        if json.loads(raw["result"]["content"][0]["text"]) != payload:
            errors.append(f"{label} text differs from structuredContent")
        rows = payload.get("results", [])
        expected = len(paths) if phase == "load" else 1
        if len(rows) != expected or payload.get("summary") != {
            "total": expected, "succeeded": expected, "failed": 0
        } or payload.get("success") is not True or raw["result"].get("isError"):
            errors.append(f"{label} expected {expected} successes, got {payload.get('summary')}")
        for index, row in enumerate(rows):
            item = row.get("result")
            if row.get("success") is not True or not isinstance(item, dict):
                errors.append(f"{label} {row.get('input')} failed ({row.get('error')})")
                continue
            doc_id = item.get("doc_id")
            if phase == "load":
                source = row.get("input")
                if index >= len(paths) or source != paths[index] or item.get("path") != source:
                    errors.append(f"load row {index} returned an unexpected input or path")
                if type(doc_id) is not int or doc_id <= 0:
                    errors.append(f"{source} has no valid document ID")
                    continue
                if doc_id in docs and docs[doc_id] != source:
                    errors.append(f"{source} reused the document ID for {docs[doc_id]}")
                docs[doc_id] = source
                ids.setdefault(doc_id, index + 1)
            elif phase == "close":
                if item.get("closed") is not True:
                    errors.append(f"{label} did not close")
            else:
                if doc_id is None and isinstance(item.get("frontier"), dict):
                    doc_id = item["frontier"].get("doc_id")
                if doc_id != arguments["doc_id"] or not item.get("strategy"):
                    errors.append(f"{label} returned an unexpected document or missing strategy")
        trial["calls"][phase].append({"path": path, "ms": elapsed, **signature(payload, ids)})

    call("load", "load_binary", {"path": paths})
    for phase in ("first", "repeat"):
        for doc_id, path in docs.items():
            call(phase, "get_binary_context", {"doc_id": doc_id, "mode": "auto", "max_chars": 120000}, path)
    for doc_id, path in docs.items():
        call("close", "close_document", {"doc_id": doc_id}, path)


def run_trial(variant, binary, workers, paths, iteration, timeout):
    trial = {"variant": variant, "iteration": iteration, "warmup": iteration <= 0,
             "ms": dict.fromkeys(PHASES, 0.0), "calls": {k: [] for k in PHASES}, "errors": []}
    client = None
    try:
        client = Session(binary, workers, timeout)
        exercise(client, paths, trial)
    except Exception as exc:
        trial["errors"].append(str(exc))
    finally:
        if client is not None:
            try:
                client.close()
            except bench["McpError"] as exc:
                trial["errors"].append(str(exc))
            if trial["errors"] and client.tail:
                trial["stderr_tail"] = client.tail.decode(errors="replace")
    ms = trial["ms"]
    ms["total"] = sum(ms.values())
    ms["load_first"] = ms["load"] + ms["first"]
    return trial


def compare(left, right, repeat_only=False):
    changes = []
    for phase in ("repeat",) if repeat_only else PHASES:
        before = left["calls"]["first" if repeat_only else phase]
        after = right["calls"][phase]
        if len(before) != len(after):
            changes.append({"phase": phase, "kind": "call count", "counts": [len(before), len(after)]})
        for a, b in zip(before, after):
            if a["response_sha256"] == b["response_sha256"] and a["path"] == b["path"]:
                continue
            same_output = a["output_sha256"] == b["output_sha256"] and a["path"] == b["path"]
            changes.append({"phase": phase, "path": b["path"],
                            "kind": "metadata" if same_output else "output",
                            "changed_fields": sorted(key for key in a["fields"].keys() | b["fields"].keys()
                                                     if a["fields"].get(key) != b["fields"].get(key)),
                            "metadata_before": a["metadata"], "metadata_after": b["metadata"]})
    return {"reference": f"{left['variant']}#{left['iteration']}" + (" first" if repeat_only else ""),
            "trial": f"{right['variant']}#{right['iteration']}", "differences": changes,
            "output_equal": all(c["kind"] == "metadata" for c in changes),
            "response_equal": not changes}


def summarize(report):
    trials = report["trials"]
    comparisons = report["comparisons"] = []
    medians = report["medians_ms"] = {}
    for variant in report["variants"]:
        good = [t for t in trials if t["variant"] == variant and not t["warmup"] and not t["errors"]]
        if not good:
            continue
        medians[variant] = {key: statistics.median(t["ms"][key] for t in good) for key in good[0]["ms"]}
        for trial in good:
            comparisons.append(compare(trial, trial, repeat_only=True))
            if trial is not good[0]:
                comparisons.append(compare(good[0], trial))
    for iteration in range(1, report["repeat"] + 1):
        by_variant = {t["variant"]: t for t in trials if t["iteration"] == iteration and not t["errors"]}
        for a, b in (("baseline", "serial"), ("baseline", "default"), ("serial", "default")):
            if a in by_variant and b in by_variant:
                comparisons.append(compare(by_variant[a], by_variant[b]))
    report["failures"] = sum(bool(t["errors"]) for t in trials)
    report["output_equal"] = not report["failures"] and all(c["output_equal"] for c in comparisons)
    report["response_equal"] = not report["failures"] and all(c["response_equal"] for c in comparisons)
    report["speedup"] = {}
    for other in ("baseline", "serial"):
        if "default" in medians and other in medians:
            report["speedup"][f"default_vs_{other}"] = {
                k: medians[other][k] / v for k, v in medians["default"].items() if v > 0
            }
    for trial in trials:
        for calls in trial["calls"].values():
            for call in calls:
                del call["fields"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phora", type=Path, default=bench["DEFAULT_PHORA"], help="Candidate executable")
    parser.add_argument("--baseline", type=Path, help="Optional previous executable")
    parser.add_argument("--repeat", type=int, default=3, help="Measured trials per variant (default 3)")
    parser.add_argument("--warmup", type=int, default=1, help="Unmeasured trials per variant (default 1)")
    parser.add_argument("--timeout-s", type=float, default=120, help="Per-request timeout in seconds")
    parser.add_argument("--json", type=Path, help="Write a new JSON report, or use - for stdout")
    parser.add_argument("paths", type=Path, nargs="*", help="Files for one batch (default six small system tools)")
    args = parser.parse_args()
    if args.repeat < 1 or args.warmup < 0 or not math.isfinite(args.timeout_s) or args.timeout_s <= 0:
        parser.error("repeat and timeout must be positive, warmup must be nonnegative")
    variants = {}
    if args.baseline:
        variants["baseline"] = (args.baseline.resolve(), None)
    variants["serial"] = (args.phora.resolve(), 1)
    variants["default"] = (args.phora.resolve(), None)
    for binary, _ in variants.values():
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"cannot execute {binary}")
    paths = [str(Path(p).resolve()) for p in (args.paths or DEFAULT_PATHS)]
    for path in paths:
        if not Path(path).is_file():
            parser.error(f"not a regular file: {path}")
    stdout_json = args.json == Path("-")
    if args.json and not stdout_json and args.json.exists():
        parser.error(f"report already exists: {args.json}")

    def log(message):
        print(message, file=sys.stderr if stdout_json else sys.stdout, flush=True)

    report = {"paths": paths, "repeat": args.repeat, "warmup": args.warmup,
              "variants": {k: {"executable": str(p), "PHORA_LOAD_WORKERS": n}
                           for k, (p, n) in variants.items()}, "trials": []}
    names = list(variants)
    log(f"One batch of {len(paths)} files per fresh MCP session. "
        "Times sum MCP call latencies in ms, excluding startup, teardown and validation.")
    for iteration in range(1 - args.warmup, args.repeat + 1):
        # Rotate order so each variant gets the first position across three trials.
        for name in names:
            trial = run_trial(name, *variants[name], paths, iteration, args.timeout_s)
            report["trials"].append(trial)
            stage = f"run {iteration}" if iteration > 0 else "warmup"
            times = " ".join(f"{k}={trial['ms'][k]:.2f}" for k in PHASES)
            log(f"{stage:7} {name:8} v{trial.get('version', '?')} {times}")
            for error in trial["errors"]:
                log(f"  FAIL {error}")
            if trial.get("stderr_tail"):
                log(trial["stderr_tail"])
        names = names[1:] + names[:1]
    summarize(report)
    for name, times in report["medians_ms"].items():
        log(f"median  {name:8} " + " ".join(f"{k}={v:.2f}" for k, v in times.items()))
    if report["speedup"] and not report["output_equal"]:
        log("Unverified ratios below. At least one trial failed or produced different output.")
    for name, factors in report["speedup"].items():
        log(f"{name} " + " ".join(f"{k}={v:.2f}x" for k, v in factors.items()))
    log(f"Failed trials={report['failures']}  output_equal={report['output_equal']}  "
        f"response_equal={report['response_equal']}")
    metadata = []
    for pair in report["comparisons"]:
        for change in pair["differences"]:
            if change["kind"] == "metadata":
                metadata.append(change)
            else:
                log(f"  {pair['reference']} vs {pair['trial']}  {change}")
    if metadata:
        sample = metadata[0]
        log(f"Metadata alone differed in {len(metadata)} call comparisons. "
            f"First example {sample['metadata_before']} -> {sample['metadata_after']}")
    if args.json:
        encoded = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if stdout_json:
            sys.stdout.write(encoded)
        else:
            with args.json.open("x", encoding="utf-8") as out:
                out.write(encoded)
    return 0 if report["output_equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
