"""Deterministic synthetic budget-pressure cases, not a human or LLM benchmark.

Run with the installed package: python examples/evaluate_briefs.py [--out NEW_DIR]
No native tools, target artifacts, external services or model calls are used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from wired2ai import __version__
from wired2ai.report import Report, private_write
from wired2ai.reuse import LoadedReport, parse_report, render_brief


def corpus() -> list[dict]:
    return json.loads(Path(__file__).with_name("brief-corpus.json").read_text(encoding="utf-8"))


def make_report(case: dict) -> LoadedReport:
    limits = {"timeout_seconds_per_process": 10, "output_bytes_per_command": 65536,
              "markdown_bytes": 8192, "target_execution": False, "isolation": "synthetic report fixture"}
    if case["category"] == "web":
        limits.update(max_http_requests=10, http_requests_made=0)
        target = {"kind": "url", "url": "http://127.0.0.1:1/"}
        report = Report("web", target, limits)
        ref = report.observation("synthetic_fixture", {"scope": "Hand-authored report data; no HTTP requests"})
        prefix = "W"
    else:
        limits["max_file_bytes"] = 33554432
        target = {"kind": "file", "name": "synthetic.txt", "size_bytes": 4, "sha256": hashlib.sha256(b"test").hexdigest()}
        report = Report(case["category"], target, limits)
        ref = report.observation("file_snapshot", {"sha256": target["sha256"], "size_bytes": 4,
                                                   "scope": "Synthetic claim; no artifact acquired"})
        report.add("C001", "Synthetic identity", "complete", target, refs=[ref])
        prefix = "C"
    # Put the focal check after verbose context; these two are synthetic checks,
    # not claims that an actual collector produces this amount or shape of data.
    for number, length in ((900, 4500), (901, 1300)):
        report.add(prefix + str(number), "Synthetic background context", "complete", {"background": "." * length}, refs=[ref])
    report.add(case["id"], case.get("title", "Synthetic focal check"), case["status"], case["data"],
               refs=[ref], notes=case.get("notes", ["Hand-authored observation claim; not verified against an artifact."]))
    document = report.to_dict()
    document["started_at"] = "2026-10-24T00:00:00+00:00"
    raw = (json.dumps(document, indent=2) + "\n").encode()
    return LoadedReport(parse_report(raw), hashlib.sha256(raw).hexdigest(), len(raw))


def evaluate(output: Path | None = None) -> dict:
    if output is not None:
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
    rows = []
    for case in corpus():
        loaded = make_report(case)
        row = {"name": case["name"], "category": case["category"], "focal_check": case["id"],
               "expected_band": case["expected_band"], "source_report_sha256": loaded.sha256, "modes": {}}
        if output is not None:
            directory = output / case["name"]
            directory.mkdir(mode=0o700)
            private_write(directory / "report.json", json.dumps(loaded.document, indent=2) + "\n")
        for mode in ("source", "priority"):
            text, receipt = render_brief(loaded, 8192, order=mode)
            detail = next(item for item in receipt["check_details"] if item["id"] == case["id"])
            row["modes"][mode] = {"bytes": len(text.encode()), "rendering": detail["rendering"],
                "marker_retained": case["marker"] in text if "marker" in case else None,
                "inventory_complete": all(f"- {c['id']}: {c['status']} (selected)" in text for c in loaded.document["checks"]),
                "detail_order": receipt["ordering"]["detail_order"]}
            if mode == "priority":
                row["actual_band"] = next(rank["band"] for rank in receipt["ordering"]["ranks"] if rank["id"] == case["id"])
            if output is not None:
                (directory / mode).mkdir(mode=0o700)
                private_write(directory / mode / "context.md", text)
                private_write(directory / mode / "reuse.json", json.dumps(receipt, indent=2) + "\n")
        rows.append(row)
    positives = [row for row in rows if row["expected_band"] != "context"]
    controls = [row for row in rows if row["expected_band"] == "context"]
    result = {"wired2ai": __version__, "budget_bytes": 8192, "case_count": len(rows),
              "positive_cases": len(positives), "negative_controls": len(controls),
              "marker_retention": {mode: sum(row["modes"][mode]["marker_retained"] for row in positives) for mode in ("source", "priority")},
              "negative_controls_promoted": sum(row["actual_band"] != "context" for row in controls),
              "unexpected_bands": sum(row["actual_band"] != row["expected_band"] for row in rows),
              "all_inventories_visible": all(result["inventory_complete"] for row in rows for result in row["modes"].values()),
              "all_within_budget": all(result["bytes"] <= 8192 for row in rows for result in row["modes"].values()),
              "scope": "Synthetic adversarial ordering cases with hand-labeled expectations; not independent real-CTF, analyst-time or LLM-accuracy evidence.",
              "cases": rows}
    if output is not None:
        private_write(output / "evaluation.json", json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Optional new directory for source fixtures, both briefs and receipts")
    args = parser.parse_args()
    previous = os.umask(0o077)
    try:
        print(json.dumps(evaluate(args.out), indent=2))
    finally:
        os.umask(previous)
