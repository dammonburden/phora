#!/usr/bin/env python3
"""Regression checks for the MCP benchmark. Run without a built executable."""

import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest


bench = runpy.run_path(str(Path(__file__).with_name("bench-phora.py")))
CASE = {
    "id": "custom",
    "calls": [{"tool": "get_binary_context", "name": "context"}, {"tool": "get_imports"}],
    "expected_clues": ["needle"],
    "forbidden_clues": ['"runtime":"asar"'],
    "min_score": 1,
}
PROBES = ("get_strings", "read_bytes", "disassemble_range", "close_document")


def reply(value, **page):
    payload = {
        "success": True,
        "results": [{"input": "needle", "success": True, "result": value, "error": None}],
        "summary": {"total": 1, "succeeded": 1, "failed": 0},
    }
    if page:
        payload = dict(page, results=payload)
    return {"result": {
        "structuredContent": payload,
        "content": [{"type": "text", "text": json.dumps(payload)}],
    }}


def sample(strict=True):
    calls = [
        {"tool": "get_binary_context", "name": "context",
         "raw_response": reply({"arch": "x86_64", "answer": "needle"})},
        {"tool": "get_imports", "name": "get_imports", "raw_response": reply({"imports": []})},
    ]
    if strict:
        for tool in PROBES:
            body = {"closed": True} if tool == "close_document" else {"hint": "needle"}
            calls.append({"tool": tool, "name": "strict-" + tool.replace("_", "-"), "raw_response": reply(body)})
    return {
        "agent": "runner", "case_id": CASE["id"], "strict": strict, "valid_json": True,
        "target": "needle", "target_arch": "x86_64",
        "tools_list": {"description": "needle", "runtime": "asar", "missing_required_tools": []},
        "load_raw_response": reply({"doc_id": 1, "arch": "x86_64", "path": "needle"}),
        "calls": calls,
    }


def known_sample(delegated=False):
    report = sample()
    report["case_id"] = "phora-self-context"
    identity = {"arch": "x86_64", "entry_point": "0x1000", "format": "macho"}
    report["load_raw_response"] = reply(dict(identity, doc_id=1, path="needle",
                                             stats={"import_count": 2, "procedure_count": 7}))
    summary = dict(identity, procedure_count=7)
    context = ({"strategy": "frontier (delegated)", "doc_summary": summary, "frontier": {"doc_id": 1}}
               if delegated else dict(summary, strategy="full", doc_id=1, truncated=True))
    context["segments"] = [{"start": "0x1000", "length": 32, "permissions": {"execute": True}}]
    context["answer"] = "needle"
    result = [
        reply(context),
        reply({"groups": {"library": {"imports": [{"name": "example"}]}}, "returned_count": 1, "total_count": 2}),
        reply({"address": "0x1010", "value": "sample", "length": 6}),
        reply({"address": "0x1000", "file_offset": 64, "hex": "ab" * 16, "document_architecture": "x86_64",
               "length": 16, "requested_length": 16, "returned_length": 16, "partial": False}),
        reply({"address": "0x1000", "file_offset": 64, "mnemonic": "sample", "size": 2, "bytes": "abab"},
              total_instructions=1, covered_bytes=2, partial=True, next_address="0x1002"),
    ]
    for call, raw in zip(report["calls"], result):
        call["raw_response"] = raw
    return report


class BenchTests(unittest.TestCase):
    def assert_gate(self, report, passes, case=CASE):
        bench["score_case"](report, case)
        self.assertEqual(report["passed"], passes, report.get("validation_error"))
        if report["strict"]:
            errors = bench["strict_failures"]([report], [], [])
            self.assertEqual(not errors, passes, errors)

    def test_only_configured_results_can_supply_clues(self):
        report = sample()
        self.assert_gate(report, True)
        answer = report["calls"][0]
        answer["payload"] = {"stale": "needle"}
        answer["raw_response"] = reply({"arch": "x86_64"})
        self.assert_gate(report, False)
        self.assertEqual(report["expected_missing"], ["needle"])
        self.assertNotIn("validation_error", report)

    def test_load_only_cases_and_false_runtime(self):
        report = sample()
        report["calls"] = report["calls"][2:]
        self.assert_gate(report, True, dict(CASE, calls=[]))
        report = sample()
        report["load_raw_response"] = reply({"doc_id": 1, "arch": "x86_64", "runtime": "asar"})
        self.assert_gate(report, False)
        self.assertEqual(report["forbidden_hits"], CASE["forbidden_clues"])

    def test_validate_query_and_probe_sequence(self):
        for index in range(len(sample()["calls"])):
            with self.subTest(index=index):
                report = sample()
                del report["calls"][index]
                self.assert_gate(report, False)
        report = sample()
        report["calls"].reverse()
        self.assert_gate(report, False)
        report["calls"].clear()
        self.assert_gate(report, False)

    def test_stale_pass_cannot_mask_an_mcp_error(self):
        for index in range(-1, len(sample()["calls"])):
            with self.subTest(index=index):
                report = sample()
                self.assert_gate(report, True)
                raw = report["load_raw_response"] if index < 0 else report["calls"][index]["raw_response"]
                raw["result"]["isError"] = True
                self.assertTrue(bench["strict_failures"]([report], [], []))
                self.assert_gate(report, False)

    def test_failed_and_incomplete_rows(self):
        for mutate in (
            lambda p: p.update(success=False),
            lambda p: p.update(truncated=True),
            lambda p: p.update(results=[]),
            lambda p: p["summary"].update(failed=1),
            lambda p: p["summary"].update(total=2),
            lambda p: p["results"][0].update(success=False),
            lambda p: p["results"][0].update(error="failed"),
            lambda p: p["results"][0].update(result=None),
        ):
            report = sample()
            result = report["calls"][1]["raw_response"]["result"]
            mutate(result["structuredContent"])
            result["content"][0]["text"] = json.dumps(result["structuredContent"])
            self.assert_gate(report, False)

    def test_paginated_probes_require_successful_inner_rows(self):
        report = sample()
        result = report["calls"][2]["raw_response"]["result"]
        inner = result["structuredContent"]
        page = {"has_more": True, "results": inner}
        result["structuredContent"] = page
        result["content"][0]["text"] = json.dumps(page)
        self.assert_gate(report, True)
        inner["results"][0]["success"] = False
        result["content"][0]["text"] = json.dumps(page)
        self.assert_gate(report, False)

    def test_bad_envelopes_and_disagreeing_text(self):
        for mutate in (
            lambda raw: raw.update(error={"code": -1}),
            lambda raw: raw["result"].pop("content"),
            lambda raw: raw["result"].pop("structuredContent"),
            lambda raw: raw["result"]["content"][0].update(text="["),
            lambda raw: raw["result"]["content"][0].update(text="{}"),
            lambda raw: raw["result"]["structuredContent"].update(success=1),
        ):
            report = sample()
            mutate(report["calls"][1]["raw_response"])
            self.assert_gate(report, False)

    def test_legacy_text_still_needs_a_successful_response(self):
        report = sample(strict=False)
        raw = report["calls"][0]["raw_response"]
        del raw["result"]["structuredContent"]
        self.assert_gate(report, True)
        raw["result"]["isError"] = True
        self.assert_gate(report, False)

    def test_documents_and_architectures(self):
        report = sample()
        report["load_raw_response"] = reply({"doc_id": 0, "arch": "x86_64"})
        self.assert_gate(report, False)
        report = sample()
        report["calls"][-1]["raw_response"] = reply({"closed": False})
        self.assert_gate(report, False)
        report = sample()
        report["target_arch"] = "arm64"
        self.assert_gate(report, False)
        report["load_raw_response"] = reply({"doc_id": 1, "arch": "arm64"})
        self.assert_gate(report, False)

    def test_context_must_describe_the_loaded_document(self):
        for delegated in (False, True):
            report = known_sample(delegated)
            self.assert_gate(report, True)
            raw = report["calls"][0]["raw_response"]
            context = raw["result"]["structuredContent"]["results"][0]["result"]
            context.get("frontier", context)["doc_id"] = 999
            report["calls"][0]["raw_response"] = reply(context)
            self.assert_gate(report, False)
            report["calls"][0]["raw_response"] = report["load_raw_response"]
            self.assert_gate(report, False)
            self.assertIn("strategy", report["validation_error"])

    def test_known_queries_and_probes_need_data(self):
        for index in range(1, 5):
            report = known_sample()
            report["calls"][index]["raw_response"] = reply({})
            self.assert_gate(report, False)
        report = known_sample()
        report["calls"][1]["raw_response"] = reply({"groups": {}, "total_count": 2, "returned_count": 1})
        self.assert_gate(report, False)

    def test_probe_bytes_and_addresses_must_agree(self):
        for index, change in (
            (2, {"value": ""}), (3, {"address": "0x1001"}), (3, {"partial": True}),
            (3, {"hex": "", "returned_length": 0}), (3, {"hex": "xx" * 16}),
            (4, {"address": "0x1001"}), (4, {"file_offset": 65}), (4, {"bytes": "abcd"}),
        ):
            with self.subTest(index=index, change=change):
                report = known_sample()
                result = report["calls"][index]["raw_response"]["result"]
                data = result["structuredContent"]
                envelope = data["results"] if index == 4 else data
                envelope["results"][0]["result"].update(change)
                result["content"][0]["text"] = json.dumps(data)
                self.assert_gate(report, False)

    def test_thin_and_universal_architecture_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sample"
            intel, arm = 0x01000007, 0x0100000C
            for cpu, name in ((intel, "x86_64"), (arm, "arm64")):
                target.write_bytes(struct.pack("<II", 0xFEEDFACF, cpu))
                self.assertEqual(bench["macho_arch"](target, {}), name)
            for magic, padding in ((0xCAFEBABE, 16), (0xCAFEBABF, 28)):
                for order in (">", "<"):
                    target.write_bytes(struct.pack(order + "II", magic, 2) + b"".join(
                        struct.pack(order + "I", cpu) + bytes(padding) for cpu in (intel, arm)))
                    self.assertEqual(bench["macho_arch"](target, {}), "arm64")
                    for selection in ("x86_64", "X86_64"):
                        self.assertEqual(bench["macho_arch"](target, {"fat_arch": selection}), "x86_64")


if __name__ == "__main__":
    unittest.main()
