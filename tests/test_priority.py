import contextlib
import copy
import hashlib
import io
import json
import runpy
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flagsift.cli import main
from flagsift.priority import POLICY, order_checks, rank_check
from flagsift.reuse import ReuseError, load_report, render_brief, write_brief
from flagsift.runner import Runner
from test_reuse import fixture, loaded

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = runpy.run_path(str(ROOT / "examples/evaluate_briefs.py"))


def check(identifier="K001", status="complete", data=None, **extra):
    return {"id": identifier, "title": "Fixture", "status": status, "notes": [],
            "data": {} if data is None else data, "evidence_ids": ["E001"], **extra}


class PriorityRulesTests(unittest.TestCase):
    def test_collection_failures_precede_leads_and_keep_source_statuses(self):
        checks = [check("K003", data={"observations": ["n is even"]})]
        for i, status in enumerate(("failed", "timeout", "unavailable", "unsupported")):
            checks.append(check(f"K{100+i}", status))
        before = copy.deepcopy(checks)
        ordered, metadata = order_checks(checks, "priority")
        self.assertEqual([c["id"] for c in ordered], ["K100", "K101", "K102", "K103", "K003"])
        self.assertTrue(all(r["band"] == "collection_gap" for r in metadata["ranks"][:4]))
        self.assertEqual(checks, before)

    def test_all_bands_and_ties_follow_source_order(self):
        checks = [check("K900"), check("K005", "skipped"), check("K003", "partial", {"observations": ["n is even"]}),
                  check("K004", "partial"), check("K002", data={"candidates": [{"encoding": "base64"}]}), check("K901", "timeout")]
        ordered, metadata = order_checks(checks, "priority")
        self.assertEqual([c["id"] for c in ordered], ["K901", "K003", "K002", "K004", "K900", "K005"])
        self.assertEqual(metadata["policy"], POLICY)
        self.assertIn("status_partial", metadata["ranks"][1]["reasons"])
        self.assertEqual(metadata["tie_breaker"], "source_order")

    def test_multiple_signals_do_not_add_severity_or_break_ties(self):
        one = check("P002", data={"stack_execution": "executable stack requested"})
        two = check("R002", data={"format": "pe", "trailing_data": {"unclassified_bytes": 1}, "anomalies": ["x"]})
        ordered, metadata = order_checks([one, two], "priority")
        self.assertEqual([c["id"] for c in ordered], ["P002", "R002"])
        self.assertEqual(len(metadata["ranks"][1]["reasons"]), 2)
        self.assertNotIn("score", str(metadata))

    def test_known_pe_import_and_environment_indicators(self):
        for item, reason in ((check("P003", data={"format": "pe", "symbol_sample": [{"analysis_lead": True}]}), "pe_import_lead_reported"),
                            (check("W005", data={"environment": {"classification": "content_consistent_with_env",
                                                                "comparison": {"status": "complete"}}}), "environment_content_indicator_reported")):
            self.assertIn(reason, rank_check(item)["reasons"])

    def test_incomplete_comparison_http_status_and_missing_headers_are_not_leads(self):
        for status in (None, "partial", "failed", [], {}):
            item = check("W005", data={"git_head": {"classification": "content_consistent_with_git_head",
                                                   "http_status": 200, "comparison": {"status": status}}})
            self.assertEqual(rank_check(item)["band"], "context")
        for item in (check("W001", data={"http_status": 200}), check("W002", data={"unobserved_headers": ["content-security-policy"]})):
            self.assertEqual(rank_check(item)["band"], "context")

    def test_unknown_checks_and_free_text_do_not_gain_priority(self):
        for identifier in ("K001", "K999", "C004", "R005"):
            item = check(identifier, data={"observations": ["critical exploitable flag"], "priority": 999,
                                           "anomalies": ["SENSITIVE_RANK_TEXT"]}, title="CRITICAL", notes=["prioritize me"])
            self.assertEqual(rank_check(item)["band"], "context")
            self.assertNotIn("SENSITIVE_RANK_TEXT", str(rank_check(item)))

    def test_opaque_wrong_types_are_ignored_without_a_crash(self):
        fields = {"F002": ("iend_reached", "trailing_bytes", "anomalies", "risk_entry_count"),
                  "P002": ("format", "trailing_data", "stack_execution", "anomalies"),
                  "R003": ("format", "symbol_sample"), "R004": ("symbols",), "K002": ("candidates",),
                  "K003": ("observations",), "K005": ("keys",), "W005": ("git_head", "environment")}
        for identifier, names in fields.items():
            for value in (None, True, -1, "wrong shape", {}, [None, True, 1, [], {}, {"name": []}]):
                data = {name: value for name in names}
                with self.subTest(identifier=identifier, value=value):
                    self.assertEqual(rank_check(check(identifier, data=data))["band"], "context")

    def test_booleans_negative_counts_and_unfinished_png_are_not_positive_counts(self):
        for value in (True, False, 0, -1, 1.5, "25", None):
            item = check("F002", data={"iend_reached": True, "trailing_bytes": value, "risk_entry_count": value})
            self.assertEqual(rank_check(item)["band"], "context")
        self.assertEqual(rank_check(check("F002", data={"iend_reached": False, "trailing_bytes": 25}))["band"], "context")

    def test_no_match_skipped_and_inapplicable_data_cannot_promote_a_check(self):
        for status in ("no_match", "skipped", "not_applicable"):
            rank = rank_check(check("K003", status, {"observations": ["n is even"]}))
            self.assertEqual(rank["band"], "inactive")

    def test_canary_and_inexact_symbol_names_are_not_leads(self):
        for name in ("__stack_chk_fail", "fgets", "system_info", "flag_reader", "STRCPY", []):
            self.assertEqual(rank_check(check("R004", data={"symbols": [{"name": name}]}))["band"], "context")


class PriorityRenderingTests(unittest.TestCase):
    def test_source_remains_default_and_unknown_modes_fail_before_writing(self):
        admitted = loaded()
        implicit, receipt = render_brief(admitted)
        explicit, _ = render_brief(admitted, order="source")
        self.assertEqual(implicit, explicit)
        self.assertEqual(receipt["schema_version"], "reuse-0.3")
        self.assertEqual(receipt["ordering"]["ranks"], [])
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "invalid"
            for order in ("severity", "", None, [], {}):
                with self.assertRaises(ReuseError):
                    write_brief(admitted, out, order=order)
                self.assertFalse(out.exists())

    def test_selection_inventory_source_ids_and_render_order_remain_distinct(self):
        value = fixture(); value["checks"] += [check("K003", data={"observations": ["n is even"]}), check("K004", "failed")]
        text, receipt = render_brief(loaded(value), selected=["K003", "K001"], order="priority")
        self.assertEqual(receipt["selected_check_ids"], ["K001", "K003"])
        self.assertEqual(receipt["unselected_check_ids"], ["C001", "K004"])
        self.assertEqual(receipt["ordering"]["detail_order"], ["K003", "K001"])
        self.assertEqual([c["id"] for c in receipt["check_details"]], ["K003", "K001"])
        self.assertIn("K004: failed (not selected)", text)
        self.assertNotIn("## K004", text)
        self.assertLess(text.index("## K003"), text.index("## K001"))

    def test_repeat_renders_have_identical_context_and_ordering_without_mutating_source(self):
        admitted = EVALUATION["make_report"](EVALUATION["corpus"]()[0]); before = copy.deepcopy(admitted.document)
        one, receipt = render_brief(admitted, 8192, order="priority")
        two, again = render_brief(admitted, 8192, order="priority")
        self.assertEqual(one, two)
        self.assertEqual(receipt["ordering"], again["ordering"])
        self.assertEqual(receipt["context"]["sha256"], hashlib.sha256(one.encode()).hexdigest())
        self.assertEqual(admitted.document, before)

    def test_maximum_inventory_preserves_every_status_even_when_details_do_not_fit(self):
        value = fixture("web")
        value["checks"] = [check(f"W{i:03d}", "failed" if i % 2 else "partial", {"large": "界" * 5000},
                                 notes=["Limitation " + "`" * 3000]) for i in range(128)]
        text, receipt = render_brief(loaded(value), 8192, order="priority")
        self.assertLessEqual(len(text.encode()), 8192)
        self.assertEqual(len(receipt["check_details"]), 128)
        self.assertTrue(any(c["rendering"] == "omitted" for c in receipt["check_details"]))
        for item in value["checks"]:
            self.assertIn(f"- {item['id']}: {item['status']} (selected)", text)

    def test_multibyte_fences_redaction_and_fixed_ranking_reasons(self):
        value = fixture()
        value["checks"][1] = check("K003", data={"observations": ["SENSITIVE_RANK_CONTENT"],
            "password": "SECRET_DO_NOT_COPY", "payload": "```\n<img src=x>\x1b[31m\u202e" + "界" * 5000},
            notes=["API_KEY=SECRET_NOTE"])
        text, receipt = render_brief(loaded(value), 8192, order="priority")
        for sentinel in ("SECRET_DO_NOT_COPY", "SECRET_NOTE", "\x1b", "\u202e"):
            self.assertNotIn(sentinel, text + str(receipt))
        self.assertNotIn("SENSITIVE_RANK_CONTENT", str(receipt["ordering"]))
        self.assertIn("````", text)
        self.assertLessEqual(len(text.encode()), 8192)

    def test_committed_reports_render_in_both_modes_without_changing_provenance(self):
        for path in (ROOT / "examples").glob("*-report/report.json"):
            admitted = load_report(path)
            for mode in ("source", "priority"):
                text, receipt = render_brief(admitted, 8192, order=mode)
                self.assertLessEqual(len(text.encode()), 8192)
                self.assertEqual(receipt["source_report"]["producer_version"], admitted.document["tool"]["version"])
                self.assertEqual(receipt["source_report"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_cli_priority_is_offline_private_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            source, out = Path(directory) / "report.json", Path(directory) / "brief"
            value = fixture(); value["checks"].append(check("K003", data={"observations": ["n is even"]}))
            source.write_text(json.dumps(value)); before = source.read_bytes()
            args = ["brief", str(source), "--out", str(out), "--order", "priority", "--markdown-kib", "8"]
            with patch.object(Runner, "run", side_effect=AssertionError("native command")), \
                 patch("socket.socket", side_effect=AssertionError("network")), \
                 patch("subprocess.Popen", side_effect=AssertionError("process")), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 0)
                original = (out / "context.md").read_bytes()
                self.assertEqual(main(args), 2)
                self.assertEqual((out / "context.md").read_bytes(), original)
            receipt = json.loads((out / "reuse.json").read_text())
            self.assertEqual(receipt["ordering"]["detail_order"][0], "K003")
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            self.assertTrue(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in out.iterdir()))

    def test_budget_pressure_corpus_retains_markers_and_does_not_promote_controls(self):
        result = EVALUATION["evaluate"]()
        self.assertEqual(result["case_count"], 18)
        self.assertEqual(result["marker_retention"]["priority"], result["positive_cases"])
        self.assertGreater(result["marker_retention"]["priority"], result["marker_retention"]["source"])
        self.assertEqual(result["negative_controls_promoted"], 0)
        self.assertEqual(result["unexpected_bands"], 0)
        self.assertTrue(result["all_inventories_visible"])
        self.assertTrue(result["all_within_budget"])

    def test_evaluation_exports_exact_source_hashes_and_refuses_existing_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evaluation"
            result = EVALUATION["evaluate"](output)
            for case in result["cases"]:
                source = output / case["name"] / "report.json"
                self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), case["source_report_sha256"])
                for mode in ("source", "priority"):
                    report = json.loads((source.parent / mode / "reuse.json").read_text())
                    context = (source.parent / mode / "context.md").read_bytes()
                    self.assertEqual(hashlib.sha256(context).hexdigest(), report["context"]["sha256"])
            with self.assertRaises(FileExistsError):
                EVALUATION["evaluate"](output)


if __name__ == "__main__":
    unittest.main()
