#!/usr/bin/env python3
"""Dev-only known-answer benchmark runner for Phora's MCP surface."""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import datetime as dt
import json
import os
import pathlib
import select
import subprocess
import sys
import threading
import time
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_CASES = ROOT / "benchmarks" / "cases.json"
DEFAULT_PHORA = ROOT / "zig-out" / "bin" / "phora"
DEFAULT_OUT_DIR = ROOT / "benchmark-results"
REQUIRED_TOOL_NAMES = {
    "load_binary",
    "get_binary_context",
    "get_imports",
    "get_strings",
    "read_bytes",
    "disassemble_range",
    "close_document",
    "get_segments",
    "get_embedded_resources",
    "get_remake_frontier",
    "get_semantic_slice",
    "save_project",
    "load_project",
    "list_documents",
    "search",
    "annotate",
}
BUILTIN_CASES = {"phora-self-context", "system-ls-auto-context", "system-wc-manifest", "system-echo-segments"}
STRICT_SELF_FORBIDDEN_RUNTIME_LABELS = {"asar", "cpython"}


class McpError(RuntimeError):
    pass


class McpSession:
    def __init__(self, phora: pathlib.Path, timeout_s: float, *, env: dict[str, str] | None = None):
        self.timeout_s = timeout_s
        self.next_id = 1
        self.pending = bytearray()
        self.tail = b""
        self.closed = False
        self.proc = subprocess.Popen(
            [str(phora), "serve", "--stdio"],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        try:
            os.set_blocking(self.proc.stdin.fileno(), False)
            self.reader = threading.Thread(target=self._drain_stderr, daemon=True)
            self.reader.start()
        except BaseException:
            self.proc.kill()
            self.proc.wait()
            self.proc.stdin.close()
            self.proc.stdout.close()
            self.proc.stderr.close()
            raise

    def _drain_stderr(self) -> None:
        with self.proc.stderr as pipe:
            while chunk := pipe.read(8192):
                self.tail = (self.tail + chunk)[-4096:]

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            # EOF allows Phora to finish teardown. Drain trailing notifications
            # so even a full stdout pipe cannot stall a normal exit.
            self.proc.stdin.close()
            deadline = time.monotonic() + min(3.0, max(0.1, self.timeout_s))
            while self.proc.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([self.proc.stdout], [], [], remaining)[0]:
                    break
                if not self.proc.stdout.read(65536):
                    break
            try:
                status = self.proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise McpError("MCP process did not exit after stdin closed") from exc
            if status != 0:
                raise McpError(f"MCP process exited with status {status}")
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()
            self.pending.clear()
            self.reader.join(timeout=3)

    def _send(self, message: dict[str, Any]) -> float:
        deadline = time.monotonic() + self.timeout_s
        data = memoryview((json.dumps(message, separators=(",", ":")) + "\n").encode())
        pipe = self.proc.stdin
        while data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [pipe], [], remaining)[1]:
                raise McpError(f"timeout sending MCP {message['method']}")
            try:
                sent = pipe.write(data)
            except BrokenPipeError as exc:
                raise McpError(f"MCP stdin closed while sending {message['method']}") from exc
            if sent:
                data = data[sent:]
        return deadline

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = self.next_id
        self.next_id += 1
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            req["params"] = params
        deadline = self._send(req)
        # A single read may contain both notifications and the response.
        # Check buffered lines before polling the pipe for more data.
        start = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(f"timeout waiting for MCP response to {method}")
            end = self.pending.find(b"\n", start)
            if end < 0:
                if not select.select([self.proc.stdout], [], [], remaining)[0]:
                    raise McpError(f"timeout waiting for MCP response to {method}")
                chunk = self.proc.stdout.read(65536)
                if not chunk:
                    raise McpError(f"MCP stdout closed while waiting for {method}")
                start = len(self.pending)
                self.pending.extend(chunk)
                continue
            line = self.pending[:end]
            del self.pending[:end + 1]
            start = 0
            if not line or line.isspace():
                continue
            resp = json.loads(line)
            if resp.get("id") == req_id:
                if "error" in resp:
                    raise McpError(json.dumps(resp["error"], sort_keys=True))
                return resp

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._send(msg)

    def initialize(self) -> dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "phora-benchmark", "version": "1"},
            },
        )
        self.notify("notifications/initialized")
        return resp

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], float]:
        start = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        return resp, (time.perf_counter() - start) * 1000.0


def load_cases(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if data.get("schema_version") != 1 or not isinstance(data.get("cases"), list) or not data["cases"]:
        raise SystemExit(f"invalid benchmark case file: {path}")
    return data


def resolve_target(case: dict[str, Any], phora: pathlib.Path = DEFAULT_PHORA) -> pathlib.Path | None:
    if case["id"] == "phora-self-context":
        return phora.resolve() if phora.is_file() else None
    for raw in case.get("targets", []):
        target = pathlib.Path(raw)
        if not target.is_absolute():
            target = ROOT / target
        if target.exists():
            return target
    return None


def macho_arch(target: pathlib.Path, options: dict[str, Any]) -> str | None:
    """Read the target's CPU type independently of the Python host and MCP."""
    cpus = {0x01000007: "x86_64", 0x0100000C: "arm64"}
    with target.open("rb") as binary:
        header = binary.read(8)
        for order in ("little", "big"):
            magic = int.from_bytes(header[:4], order)
            value = int.from_bytes(header[4:], order)
            if magic == 0xFEEDFACF:
                return cpus.get(value)
            if magic in (0xCAFEBABE, 0xCAFEBABF):
                width = 20 if magic == 0xCAFEBABE else 32
                slices = {cpus.get(int.from_bytes(binary.read(width)[:4], order)) for _ in range(min(value, 16))}
                preferred = options.get("fat_arch") or options.get("arch")
                preferred = preferred.lower() if isinstance(preferred, str) else None
                for arch in (preferred, "arm64", "x86_64"):
                    if arch and arch in slices:
                        return arch
    return None


def replace_doc_id(value: Any, doc_id: Any) -> Any:
    if isinstance(value, str):
        return str(doc_id) if value == "{doc_id}" else value
    if isinstance(value, list):
        return [replace_doc_id(v, doc_id) for v in value]
    if isinstance(value, dict):
        return {k: replace_doc_id(v, doc_id) for k, v in value.items()}
    return value


def response_evidence(resp: dict[str, Any]) -> dict[str, Any]:
    result = resp.get("result")
    evidence: dict[str, Any] = {
        "has_result_object": isinstance(result, dict),
        "has_structuredContent": False,
        "content0_text_json_valid": False,
        "content0_text_present": False,
    }
    if not isinstance(result, dict):
        return evidence

    evidence["has_structuredContent"] = "structuredContent" in result
    content = result.get("content")
    if isinstance(content, list) and content:
        first = content[0]
        if isinstance(first, dict) and isinstance(first.get("text"), str):
            evidence["content0_text_present"] = True
            try:
                json.loads(first["text"])
                evidence["content0_text_json_valid"] = True
            except json.JSONDecodeError as exc:
                evidence["content0_text_json_error"] = str(exc)
    return evidence


def extract_tool_payload(resp: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
    evidence = response_evidence(resp)
    result = resp.get("result", {})
    if isinstance(result, dict):
        if "structuredContent" in result:
            return result["structuredContent"], evidence
        content = result.get("content")
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    try:
                        return json.loads(item["text"]), evidence
                    except json.JSONDecodeError:
                        return item["text"], evidence
    return result, evidence


def tool_payload(resp: dict[str, Any]) -> Any:
    payload, _ = extract_tool_payload(resp)
    return payload


def tool_names_from_tools_list(resp: dict[str, Any]) -> list[str]:
    result = resp.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return []
    names = []
    for tool in tools:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            names.append(tool["name"])
    return sorted(names)


def parse_address(value: Any) -> int | None:
    if type(value) is int:
        return value if value >= 0 else None
    if isinstance(value, str):
        raw = value.strip()
        try:
            number = int(raw, 16) if raw.lower().startswith("0x") else int(raw, 10)
            return number if number >= 0 else None
        except ValueError:
            return None
    return None


def find_key(value: Any, key: str) -> Any:
    if isinstance(value, dict):
        if key in value:
            return value[key]
        for child in value.values():
            found = find_key(child, key)
            if found is not None:
                return found
    elif isinstance(value, list):
        for child in value:
            found = find_key(child, key)
            if found is not None:
                return found
    return None


def append_tool_call(
    report: dict[str, Any],
    session: McpSession,
    name: str,
    tool: str,
    arguments: dict[str, Any],
) -> Any:
    resp, elapsed_ms = session.call_tool(tool, arguments)
    payload, evidence = extract_tool_payload(resp)
    report["calls"].append(
        {
            "name": name,
            "tool": tool,
            "elapsed_ms": round(elapsed_ms, 2),
            "payload": payload,
            "evidence": evidence,
            "raw_response": resp,
        }
    )
    return payload


def run_strict_probes(report: dict[str, Any], session: McpSession, doc_id: Any, load_payload: Any) -> None:
    entry = parse_address(find_key(load_payload, "entry_point"))
    append_tool_call(
        report,
        session,
        "strict-get-strings",
        "get_strings",
        {"doc_id": doc_id, "max_results": 1, "group_contiguous": False},
    )
    if entry is not None and entry > 0:
        address = f"0x{entry:x}"
        append_tool_call(
            report,
            session,
            "strict-read-bytes",
            "read_bytes",
            {"doc_id": doc_id, "address": address, "length": 16, "encoding": "hex_compact"},
        )
        append_tool_call(
            report,
            session,
            "strict-disassemble-range",
            "disassemble_range",
            {"doc_id": doc_id, "start": address, "byte_length": 16},
        )
    else:
        report.setdefault("strict_warnings", []).append("entry_point missing or zero; skipped read_bytes/disassemble_range probes")
    append_tool_call(report, session, "strict-close-document", "close_document", {"doc_id": doc_id})


def run_case(
    phora: pathlib.Path,
    case: dict[str, Any],
    label: str,
    timeout_s: float,
    strict: bool,
    repeat_index: int,
) -> dict[str, Any]:
    target = resolve_target(case, phora)
    report: dict[str, Any] = {
        "case_id": case["id"],
        "agent": label,
        "agent_base": label.split("-r", 1)[0],
        "repeat": repeat_index,
        "target": str(target) if target else None,
        "skipped": target is None,
        "strict": strict,
        "valid_json": True,
        "calls": [],
    }
    if target is None:
        report["error"] = "no target candidate exists"
        return report

    session = McpSession(phora, timeout_s)
    try:
        init_resp = session.initialize()
        report["initialize"] = {
            "raw_response": init_resp,
        }
        tools_resp = session.request("tools/list")
        tool_names = tool_names_from_tools_list(tools_resp)
        report["tools_list"] = {
            "tool_names": tool_names,
            "missing_required_tools": sorted(REQUIRED_TOOL_NAMES - set(tool_names)),
            "raw_response": tools_resp,
        }
        prompts_resp = session.request("prompts/list")
        report["prompts_list"] = {
            "raw_response": prompts_resp,
        }

        load_args = copy.deepcopy(case.get("load", {}).get("arguments", {}))
        load_args["path"] = str(target)
        if case["id"] == "phora-self-context":
            report["target_arch"] = macho_arch(target, load_args.get("options", {}))
        load_resp, load_ms = session.call_tool("load_binary", load_args)
        load_payload, load_evidence = extract_tool_payload(load_resp)
        report["load_ms"] = round(load_ms, 2)
        report["load"] = load_payload
        report["load_evidence"] = load_evidence
        report["load_raw_response"] = load_resp
        doc_id = find_key(load_payload, "doc_id")
        if doc_id is None:
            raise McpError("load_binary response did not contain doc_id")

        for call in case.get("calls", []):
            args = replace_doc_id(copy.deepcopy(call.get("arguments", {})), doc_id)
            append_tool_call(report, session, call.get("name", call["tool"]), call["tool"], args)

        if strict:
            run_strict_probes(report, session, doc_id, load_payload)
    except Exception as exc:
        report["valid_json"] = False
        report["error"] = str(exc)
    finally:
        try:
            session.close()
        except McpError as exc:
            report["valid_json"] = False
            report["error"] = f"{report['error']}. {exc}" if "error" in report else str(exc)
        if "error" in report and session.tail:
            report["stderr_tail"] = session.tail.decode(errors="replace")

    score_case(report, case)
    return report


def compact_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def checked_rows(tool: str, raw: Any, strict: bool) -> list[Any]:
    """Validate the wire response, ignoring stale report payloads and scores."""
    if not isinstance(raw, dict) or "error" in raw or not isinstance(raw.get("result"), dict):
        raise McpError(f"{tool} has a missing or failed JSON-RPC response")
    result = raw["result"]
    if result.get("isError", False) is not False:
        raise McpError(f"{tool} reported an MCP tool error")

    # Older servers can return text alone. Strict runs require both forms.
    payload = result.get("structuredContent")
    if strict and "structuredContent" not in result:
        raise McpError(f"{tool} response missing structuredContent")
    if strict or "content" in result:
        content = result.get("content")
        if not isinstance(content, list) or not content or not isinstance(content[0], dict):
            raise McpError(f"{tool} response missing content[0]")
        first = content[0]
        if first.get("type") != "text" or not isinstance(first.get("text"), str):
            raise McpError(f"{tool} response missing content[0].text")
        try:
            decoded = json.loads(first["text"])
            if "structuredContent" in result and compact_json(decoded) != compact_json(payload):
                raise McpError(f"{tool} text differs from structuredContent")
            payload = decoded
        except ValueError as exc:
            raise McpError(f"{tool} response contains invalid JSON") from exc

    # Paginated tools put their batch envelope inside a page of results.
    if isinstance(payload, dict) and isinstance(payload.get("results"), dict):
        if payload.get("success", True) is not True or payload.get("error") is not None or payload.get("truncated"):
            raise McpError(f"{tool} returned a failed or truncated page")
        payload = payload["results"]
    if (not isinstance(payload, dict) or payload.get("success") is not True
            or payload.get("error") is not None or payload.get("truncated")):
        raise McpError(f"{tool} did not return a complete success")
    rows = payload.get("results")
    if not isinstance(rows, list) or not rows:
        raise McpError(f"{tool} has no result rows")
    summary = payload.get("summary")
    expected = {"total": len(rows), "succeeded": len(rows), "failed": 0}
    if not isinstance(summary, dict) or any(
        type(summary.get(k)) is not int or summary[k] != v for k, v in expected.items()
    ):
        raise McpError(f"{tool} summary does not match {len(rows)} successful results")
    for row in rows:
        if (not isinstance(row, dict) or row.get("success") is not True
                or row.get("error") is not None or row.get("result") is None):
            raise McpError(f"{tool} returned a failed or missing result")
    return [row["result"] for row in rows]


def check_known_results(report: dict[str, Any], outputs: dict[str, list[Any]], strict: bool) -> None:
    """Validate the specific queries in the shipped cases, without prescribing a custom case's answers."""
    def single(tool: str) -> dict[str, Any]:
        rows = outputs.get(tool, [])
        if len(rows) != 1 or not isinstance(rows[0], dict):
            raise McpError(f"{tool} expected one object")
        return rows[0]

    doc = single("load_binary")
    entry = parse_address(doc.get("entry_point"))
    stats = doc.get("stats")
    if (not entry or not isinstance(stats, dict) or doc.get("path") != report.get("target")
            or type(doc.get("doc_id")) is not int or not doc.get("arch") or not doc.get("format")):
        raise McpError("load_binary returned an invalid target, document or entry point")

    if "get_binary_context" in outputs:
        context = single("get_binary_context")
        strategy = context.get("strategy")
        if (strategy not in ("full", "manifest", "frontier (delegated)")
                or (report["case_id"] == "system-wc-manifest" and strategy != "manifest")):
            raise McpError("get_binary_context returned the wrong strategy")
        delegated = strategy == "frontier (delegated)"
        summary = context.get("doc_summary") if delegated else context
        frontier = context.get("frontier") if delegated else {}
        if not isinstance(summary, dict) or not isinstance(frontier, dict):
            raise McpError("get_binary_context returned a malformed summary or frontier")
        ids = [part["doc_id"] for part in (context, summary, frontier) if "doc_id" in part]
        if not ids or any(type(i) is not int or i != doc["doc_id"] for i in ids):
            raise McpError("get_binary_context returned a different or missing document ID")
        if (summary.get("format") != doc["format"] or summary.get("arch") != doc["arch"]
                or parse_address(summary.get("entry_point")) != entry
                or type(summary.get("procedure_count")) is not int
                or summary["procedure_count"] != stats.get("procedure_count")):
            raise McpError("get_binary_context does not describe the loaded document")
        segments = context.get("segments")
    else:
        rows = outputs.get("get_segments", [])
        segments = rows[0] if len(rows) == 1 else None

    def maps_entry(segment: Any) -> bool:
        if not isinstance(segment, dict) or not isinstance(segment.get("permissions"), dict):
            return False
        start, size = parse_address(segment.get("start")), segment.get("length")
        return (start is not None and type(size) is int and start <= entry < start + size
                and segment["permissions"].get("execute") is True)

    if not isinstance(segments, list) or not any(maps_entry(s) for s in segments):
        raise McpError("missing an executable segment containing the entry point")

    if "get_imports" in outputs:
        result = single("get_imports")
        groups = result.get("groups")
        if (not isinstance(groups, dict) or type(result.get("total_count")) is not int
                or result["total_count"] < 1 or result["total_count"] != stats.get("import_count")):
            raise McpError("get_imports returned inconsistent library groups")
        names = [
            item.get("name") for group in groups.values()
            if isinstance(group, dict) and isinstance(group.get("imports"), list)
            for item in group["imports"] if isinstance(item, dict)
        ]
        if result.get("returned_count") != 1 or len(names) != 1 or not isinstance(names[0], str) or not names[0]:
            raise McpError("get_imports expected one named import")

    if not strict:
        return
    string = single("get_strings")
    if (not isinstance(string.get("value"), str) or not string["value"]
            or type(string.get("length")) is not int or string["length"] <= 0
            or not parse_address(string.get("address"))):
        raise McpError("get_strings expected a nonempty string and address")

    read = single("read_bytes")
    data, offset = read.get("hex"), read.get("file_offset")
    if (parse_address(read.get("address")) != entry or type(offset) is not int or offset < 0
            or read.get("length") != 16 or read.get("returned_length") != 16 or read.get("requested_length") != 16
            or read.get("partial") is not False or read.get("document_architecture") != doc["arch"]
            or not isinstance(data, str) or len(data) != 32 or any(c not in "0123456789abcdefABCDEF" for c in data)):
        raise McpError("read_bytes expected 16 complete bytes from the entry point")

    # A variable-length decoder may end before the final byte. Every emitted
    # instruction must still match a contiguous prefix of the independent read.
    instructions = outputs["disassemble_range"]
    data = data.lower()
    consumed = 0
    for row in instructions:
        size = row.get("size") if isinstance(row, dict) else None
        if (type(size) is not int or size <= 0 or consumed + size > 16
                or parse_address(row.get("address")) != entry + consumed or row.get("file_offset") != offset + consumed
                or not isinstance(row.get("mnemonic"), str) or not row["mnemonic"]
                or not isinstance(row.get("bytes"), str)
                or row["bytes"].lower() != data[2 * consumed:2 * (consumed + size)]):
            raise McpError("disassemble_range instruction does not match the entry bytes")
        consumed += size
    page = next(call["raw_response"]["result"]["structuredContent"] for call in report["calls"]
                if call["tool"] == "disassemble_range")
    if (page.get("total_instructions") != len(instructions) or page.get("covered_bytes") != consumed
            or page.get("partial") is not (consumed < 16)
            or (consumed < 16 and parse_address(page.get("next_address")) != entry + consumed)):
        raise McpError("disassemble_range reported inconsistent instruction coverage")


def checked_case(report: dict[str, Any], strict: bool) -> tuple[list[Any], list[Any]]:
    """Require every configured query and probe, but score only the configured answers."""
    loaded = checked_rows("load_binary", report.get("load_raw_response"), strict)
    doc_id = find_key(loaded, "doc_id")
    if type(doc_id) is not int or doc_id <= 0:
        raise McpError("load_binary did not return a positive document ID")
    arch = report.get("target_arch")
    if arch and find_key(loaded, "arch") != arch:
        raise McpError(f"load_binary architecture differs from the executable ({arch})")

    queries = report.get("expected_calls")
    if not isinstance(queries, list):
        raise McpError("missing case query plan")
    expected = [(query["name"], query["tool"]) for query in queries]
    if strict:
        expected.extend((f"strict-{tool.replace('_', '-')}", tool) for tool in
                        ("get_strings", "read_bytes", "disassemble_range", "close_document"))
    calls = report.get("calls")
    if not isinstance(calls, list) or any(not isinstance(call, dict) for call in calls):
        raise McpError("missing or invalid call list")
    actual = [(call.get("name"), call.get("tool")) for call in calls]
    if actual != expected:
        raise McpError(f"expected calls {expected}, got {actual}")

    answers = []
    outputs = {"load_binary": loaded}
    for index, call in enumerate(calls):
        tool = call["tool"]
        rows = checked_rows(tool, call.get("raw_response"), strict)
        outputs[tool] = rows
        if index < len(queries):
            if arch and tool == "get_binary_context" and find_key(rows, "arch") != arch:
                raise McpError(f"get_binary_context architecture differs from the executable ({arch})")
            answers.extend(rows)
        elif tool == "close_document" and find_key(rows, "closed") is not True:
            raise McpError("close_document did not close the document")
    if report.get("case_id") in BUILTIN_CASES:
        check_known_results(report, outputs, strict)
    return loaded, answers if queries else loaded


def score_case(report: dict[str, Any], case: dict[str, Any]) -> None:
    report["expected_calls"] = [
        {"name": call.get("name", call["tool"]), "tool": call["tool"]} for call in case.get("calls", [])
    ]
    report.pop("validation_error", None)
    try:
        loaded, answers = checked_case(report, report.get("strict", False))
        blob = compact_json(answers).lower()
        # A false runtime diagnosis in load_binary still matters, even when
        # clues must come from the follow-up queries.
        diagnostics = compact_json(loaded).lower() + blob
    except (McpError, ValueError) as exc:
        report["validation_error"] = str(exc)
        blob = diagnostics = ""
    expected = case.get("expected_clues", [])
    forbidden = case.get("forbidden_clues", [])
    hits = [clue for clue in expected if clue.lower() in blob]
    forbidden_hits = [clue for clue in forbidden if clue.lower() in diagnostics]
    score = (len(hits) / len(expected)) if expected else 1.0
    report["score"] = 0.0 if report.get("validation_error") else round(score, 3)
    report["expected_hits"] = hits
    report["expected_missing"] = [clue for clue in expected if clue not in hits]
    report["forbidden_hits"] = forbidden_hits
    report["passed"] = (
        not report.get("skipped")
        and not report.get("error")
        and not report.get("validation_error")
        and report.get("valid_json") is True
        and score >= float(case.get("min_score", 0.0))
        and not forbidden_hits
    )


def ensure_phora(phora: pathlib.Path, no_build: bool) -> None:
    if phora.exists():
        return
    if no_build:
        raise SystemExit(f"Phora binary not found: {phora}")
    subprocess.run(["zig", "build"], cwd=ROOT, check=True)
    if not phora.exists():
        raise SystemExit(f"zig build finished but Phora binary is missing: {phora}")


def select_cases(data: dict[str, Any], wanted: list[str] | None) -> list[dict[str, Any]]:
    cases = data["cases"]
    if not wanted:
        return cases
    wanted_set = set(wanted)
    selected = [case for case in cases if case.get("id") in wanted_set]
    missing = wanted_set - {case.get("id") for case in selected}
    if missing:
        raise SystemExit(f"unknown case id(s): {', '.join(sorted(missing))}")
    return selected


def print_dry_run(cases: list[dict[str, Any]], phora: pathlib.Path = DEFAULT_PHORA) -> None:
    for case in cases:
        target = resolve_target(case, phora)
        status = "ready" if target else "skip"
        print(f"{status:5} {case['id']} -> {target or case.get('targets', [])}")


def result_signature(result: dict[str, Any]) -> dict[str, Any]:
    load = result.get("load", {})
    return {
        "passed": bool(result.get("passed")),
        "valid_json": bool(result.get("valid_json")),
        "error_present": bool(result.get("error")),
        "format": find_key(load, "format"),
        "arch": find_key(load, "arch"),
        "runtime": find_key(load, "runtime"),
        "expected_missing": sorted(result.get("expected_missing", [])),
        "forbidden_hits": sorted(result.get("forbidden_hits", [])),
        "missing_required_tools": sorted(result.get("tools_list", {}).get("missing_required_tools", [])),
        "call_tools": [call.get("tool") for call in result.get("calls", [])],
        "call_names": [call.get("name") for call in result.get("calls", [])],
    }


def compare_two_agents(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_case: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for result in results:
        by_case.setdefault((result["case_id"], int(result.get("repeat", 1))), []).append(result)
    comparisons = []
    for (case_id, repeat_index), pair in sorted(by_case.items()):
        if len(pair) != 2:
            continue
        a, b = sorted(pair, key=lambda item: item["agent"])
        sig_a = result_signature(a)
        sig_b = result_signature(b)
        comparisons.append(
            {
                "case_id": case_id,
                "repeat": repeat_index,
                "agents": [a["agent"], b["agent"]],
                "both_passed": bool(a.get("passed") and b.get("passed")),
                "score_delta": round(abs(float(a.get("score", 0)) - float(b.get("score", 0))), 3),
                "valid_json_agreement": a.get("valid_json") == b.get("valid_json"),
                "error_agreement": bool(a.get("error")) == bool(b.get("error")),
                "strict_agreement": sig_a == sig_b,
                "agent_a_signature": sig_a,
                "agent_b_signature": sig_b,
            }
        )
    return comparisons


def compare_repeats(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_case_agent: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for result in results:
        key = (result["case_id"], result.get("agent_base", result["agent"]))
        by_case_agent.setdefault(key, []).append(result)

    comparisons = []
    for (case_id, agent_base), group in sorted(by_case_agent.items()):
        if len(group) < 2:
            continue
        ordered = sorted(group, key=lambda item: int(item.get("repeat", 1)))
        baseline = result_signature(ordered[0])
        divergent = [
            int(item.get("repeat", 1))
            for item in ordered[1:]
            if result_signature(item) != baseline
        ]
        comparisons.append(
            {
                "case_id": case_id,
                "agent_base": agent_base,
                "repeat_count": len(ordered),
                "strict_agreement": not divergent,
                "divergent_repeats": divergent,
            }
        )
    return comparisons


def strict_failures(
    results: list[dict[str, Any]],
    agent_comparisons: list[dict[str, Any]],
    repeat_comparisons: list[dict[str, Any]],
) -> list[str]:
    failures: list[str] = []
    for result in sorted(results, key=lambda item: (item["case_id"], item.get("repeat", 1), item["agent"])):
        prefix = f"{result['case_id']} {result['agent']}"
        if result.get("skipped"):
            failures.append(f"{prefix}: target was skipped")
        if result.get("error"):
            failures.append(f"{prefix}: {result['error']}")
        if not result.get("valid_json"):
            failures.append(f"{prefix}: MCP JSON exchange failed")
        if not result.get("passed"):
            failures.append(f"{prefix}: score/clue gate failed")
        for warning in result.get("strict_warnings", []):
            failures.append(f"{prefix}: {warning}")

        missing_tools = result.get("tools_list", {}).get("missing_required_tools", [])
        if missing_tools:
            failures.append(f"{prefix}: tools/list missing required tools: {', '.join(missing_tools)}")

        try:
            loaded, answers = checked_case(result, strict=True)
        except McpError as exc:
            failures.append(f"{prefix}: {exc}")
            continue

        if result.get("case_id") == "phora-self-context":
            blob = compact_json([loaded, answers]).lower()
            for runtime_label in sorted(STRICT_SELF_FORBIDDEN_RUNTIME_LABELS):
                if f"\"runtime\":\"{runtime_label}\"" in blob:
                    failures.append(f"{prefix}: false self runtime label detected: {runtime_label}")

    for comparison in agent_comparisons:
        if not comparison.get("both_passed"):
            failures.append(f"{comparison['case_id']} repeat {comparison.get('repeat')}: not both agents passed")
        if not comparison.get("strict_agreement"):
            failures.append(f"{comparison['case_id']} repeat {comparison.get('repeat')}: agent signatures diverged")

    for comparison in repeat_comparisons:
        if not comparison.get("strict_agreement"):
            failures.append(
                f"{comparison['case_id']} {comparison['agent_base']}: repeat signatures diverged at {comparison['divergent_repeats']}"
            )

    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=pathlib.Path, default=DEFAULT_CASES)
    parser.add_argument("--phora", type=pathlib.Path, default=DEFAULT_PHORA)
    parser.add_argument("--case", action="append", dest="case_ids")
    parser.add_argument("--two-agent", action="store_true", help="Run two isolated MCP sessions per case")
    parser.add_argument("--strict", action="store_true", help="Fail on MCP envelope, runtime-label, tool-surface, or agreement defects")
    parser.add_argument("--repeat", type=int, default=1, help="Run each selected case N times")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--timeout-s", type=float, default=None)
    parser.add_argument("--out-dir", type=pathlib.Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()
    if args.repeat < 1:
        raise SystemExit("--repeat must be at least 1")

    data = load_cases(args.cases)
    cases = select_cases(data, args.case_ids)
    phora = args.phora if args.phora.is_absolute() else ROOT / args.phora
    if args.dry_run:
        print_dry_run(cases, phora)
        return 0

    ensure_phora(phora, args.no_build)
    timeout_s = args.timeout_s or float(data.get("default_call_timeout_s", 120))

    labels = ["agent-a", "agent-b"] if args.two_agent else ["agent-a"]
    jobs = []
    for repeat_index in range(1, args.repeat + 1):
        for case in cases:
            for label in labels:
                run_label = f"{label}-r{repeat_index}" if args.repeat > 1 else label
                jobs.append((case, run_label, repeat_index))

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(labels)) as pool:
        future_map = {
            pool.submit(run_case, phora, case, label, timeout_s, args.strict, repeat_index): (case["id"], label, repeat_index)
            for case, label, repeat_index in jobs
        }
        for future in concurrent.futures.as_completed(future_map):
            case_id, label, repeat_index = future_map[future]
            try:
                result = future.result()
            except Exception as exc:
                result = {
                    "case_id": case_id,
                    "agent": label,
                    "agent_base": label.split("-r", 1)[0],
                    "repeat": repeat_index,
                    "valid_json": False,
                    "passed": False,
                    "score": 0,
                    "error": str(exc),
                }
            results.append(result)
            status = "PASS" if result.get("passed") else "FAIL"
            if result.get("skipped"):
                status = "SKIP"
            print(f"{status:4} {label} {case_id} score={result.get('score', 0)}")

    agent_comparisons = compare_two_agents(results) if args.two_agent else []
    repeat_comparisons = compare_repeats(results) if args.repeat > 1 else []
    payload = {
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "phora": str(phora),
        "two_agent": args.two_agent,
        "strict": args.strict,
        "repeat": args.repeat,
        "results": sorted(results, key=lambda item: (item["case_id"], item.get("repeat", 1), item["agent"])),
        "comparisons": agent_comparisons,
        "repeat_comparisons": repeat_comparisons,
    }
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_path = args.out_dir / (dt.datetime.now().strftime("phora-bench-%Y%m%d-%H%M%S") + ".json")
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")

    if args.strict:
        failures = strict_failures(results, agent_comparisons, repeat_comparisons)
        if failures:
            print("strict failures:")
            for failure in failures:
                print(f"  - {failure}")
            return 1

    failed = [r for r in results if not r.get("skipped") and not r.get("passed")]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
