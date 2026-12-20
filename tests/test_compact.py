import contextlib
import copy
import hashlib
import io
import json
import runpy
import stat
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from wired2ai.cli import main
from wired2ai.compact import MAX_COMPACT_BYTES, compact_check, value_count
from wired2ai.forensics import inspect_png
from wired2ai.jwk import inspect_jwk
from wired2ai.report import Report, sanitize
from wired2ai.reuse import ReuseError, load_report, render_brief, write_brief
from wired2ai.runner import Runner
from test_reuse import fixture, loaded

ROOT = Path(__file__).resolve().parents[1]
DEMO = runpy.run_path(str(ROOT / "examples/make_compact_demo.py"))


def actual(kind="png", positive=True):
    raw = DEMO["png_bytes"](with_tail=positive) if kind == "png" else DEMO["jwks_bytes"](with_observation=positive)
    limits = {"timeout_seconds_per_process": 10, "output_bytes_per_command": 65536, "markdown_bytes": 32768,
              "max_file_bytes": 33554432, "target_execution": False, "isolation": "in-process parser fixture"}
    target = {"kind": "file", "name": "synthetic", "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw)}
    report = Report("forensics" if kind == "png" else "crypto", target, limits)
    ref = report.observation("file_snapshot", {"sha256": target["sha256"], "size_bytes": len(raw)})
    report.add("C001", "Identity", "complete", target, refs=[ref])
    if kind == "png":
        report.add("F002", "Container", "complete", inspect_png(raw), refs=[ref])
    else:
        status, data, notes = inspect_jwk(raw)
        report.add("K005", "Public JWK", status, data, refs=[ref], notes=notes)
    return loaded(report.to_dict())


def unfence(text):
    lines = text.splitlines()
    return json.loads("\n".join(lines[1:-1]))


def resolve(document, pointer):
    value = document
    for component in pointer.split("/")[1:]:
        component = component.replace("~1", "/").replace("~0", "~")
        value = value[int(component)] if isinstance(value, list) else value[component]
    return value


class CompactProjectionTests(unittest.TestCase):
    def test_png_generator_crc_pixel_and_tail_independently(self):
        raw = DEMO["png_bytes"](); offset = 8; count = 0; pixels = b""
        while True:
            length = struct.unpack_from(">I", raw, offset)[0]
            kind = raw[offset+4:offset+8]; payload = raw[offset+8:offset+8+length]
            crc = struct.unpack_from(">I", raw, offset+8+length)[0]
            self.assertEqual(zlib.crc32(kind + payload) & 0xffffffff, crc)
            count += 1; offset += 12 + length
            if kind == b"IDAT": pixels += payload
            if kind == b"IEND": break
        self.assertEqual(count, 183)
        self.assertEqual(zlib.decompress(pixels), b"\0\0\0\0")
        self.assertEqual(raw[offset:], DEMO["TAIL"])
        self.assertEqual(len(raw[offset:]), 27)

    def test_png_late_fields_lost_in_standard_but_retained_with_exact_pointers(self):
        admitted = actual(); check = admitted.document["checks"][1]
        standard, _ = render_brief(admitted, 32768, ["F002"], order="priority")
        self.assertNotIn('"trailing_bytes": 27', standard)
        content, metadata = compact_check(check, 1, 4096)
        projection = unfence(content)
        fields = {entry["source_pointer"]: entry["value"] for entry in projection["fields"]}
        self.assertEqual(fields["/checks/1/data/trailing_bytes"], 27)
        self.assertEqual(fields["/checks/1/data/trailing_offset"], admitted.document["target"]["size_bytes"] - 27)
        self.assertEqual(fields["/checks/1/data/chunks_seen"], 183)
        self.assertGreater(metadata["coverage"]["omitted_data_values"], 900)
        self.assertFalse(any("/chunks/" in path for path in fields))

    def test_last_jwk_observation_survives_and_array_selection_is_disclosed(self):
        admitted = actual("jwks"); check = admitted.document["checks"][1]
        standard, _ = render_brief(admitted, 32768, ["K005"], order="priority")
        self.assertNotIn("n is a perfect square", standard)
        content, metadata = compact_check(check, 1, 4096)
        projection = unfence(content)
        self.assertIn("n is a perfect square", content)
        self.assertEqual(metadata["selection"]["attempted_key_indices"], [15, 0, 1])
        self.assertEqual(metadata["selection"]["source_key_rows"], 16)
        self.assertEqual(metadata["selection"]["key_rows_without_fields"], 16 - len(metadata["selection"]["key_indices_with_fields"]))
        self.assertGreaterEqual(metadata["selection"]["key_rows_without_fields"], 13)
        self.assertIn("/checks/1/data/keys/15/observations/0", metadata["field_pointers"])
        self.assertEqual(projection["status"], check["status"])

    def test_negative_artifacts_do_not_invent_an_anomaly(self):
        admitted = actual(positive=False)
        content, _ = compact_check(admitted.document["checks"][1], 1, 4096)
        fields = {entry["source_pointer"]: entry["value"] for entry in unfence(content)["fields"]}
        self.assertEqual(fields["/checks/1/data/trailing_bytes"], 0)
        self.assertEqual(fields["/checks/1/data/anomalies_seen"], 0)
        self.assertNotIn("Trailing data", content)
        admitted = actual("jwks", positive=False)
        content, metadata = compact_check(admitted.document["checks"][1], 1, 4096)
        self.assertNotIn("perfect square", content)
        self.assertEqual(metadata["selection"]["attempted_key_indices"], [0, 1, 2])

    def test_every_retained_value_resolves_to_source_with_explicit_sanitization(self):
        for kind in ("png", "jwks"):
            admitted = actual(kind); check = admitted.document["checks"][1]
            check["notes"].append("API_KEY=OMIT_THIS_VALUE")
            content, metadata = compact_check(check, 1, 4096)
            projection = unfence(content)
            entries = projection["fields"] + projection["notes"]
            pointers = [entry["source_pointer"] for entry in entries]
            self.assertEqual(len(pointers), len(set(pointers)))
            self.assertEqual(set(pointers), set(metadata["field_pointers"] + metadata["note_pointers"]))
            for entry in entries:
                original = resolve(admitted.document, entry["source_pointer"])
                self.assertEqual(entry["value"], sanitize(original))
                self.assertEqual(entry.get("sanitized", False), original != entry["value"])
            self.assertNotIn("OMIT_THIS_VALUE", content + str(metadata))
            self.assertTrue(metadata["sanitized_value_pointers"])

    def test_data_counts_include_empty_containers_and_unknown_omitted_fields(self):
        self.assertEqual(value_count({"a": [], "b": {}, "c": [None, 3, {"x": True}]}), 5)
        admitted = actual(); check = admitted.document["checks"][1]
        before = value_count(check["data"])
        check["data"]["unknown"] = {"a": [], "b": [1, 2]}
        content, metadata = compact_check(check, 1, 4096)
        coverage = metadata["coverage"]
        self.assertEqual(coverage["source_data_values"], before + 3)
        self.assertEqual(coverage["retained_data_values"], len(unfence(content)["fields"]))
        self.assertEqual(coverage["omitted_data_values"], coverage["source_data_values"] - coverage["retained_data_values"])
        self.assertNotIn("unknown", content)

    def test_exact_value_byte_cap_uses_utf8_and_does_not_cut_values(self):
        for characters, retained in ((170, True), (171, False)):
            check = actual().document["checks"][1]
            check["notes"] = ["界" * characters]
            content, metadata = compact_check(check, 1, 4096)
            self.assertEqual(bool(unfence(content)["notes"]), retained)
            self.assertEqual(metadata["selection"]["omitted_oversized_values"], int(not retained))

    def test_notes_and_evidence_caps_are_explicit(self):
        check = actual().document["checks"][1]
        check["notes"] = [f"limitation {i}" for i in range(10)]
        check["evidence_ids"] = [f"E{i:03d}" for i in range(1, 21)]
        content, metadata = compact_check(check, 1, 4096)
        coverage = metadata["coverage"]
        self.assertEqual(coverage["retained_notes"], 4)
        self.assertEqual(coverage["omitted_notes"], 6)
        self.assertEqual(coverage["retained_evidence_ids"], 8)
        self.assertEqual(coverage["omitted_evidence_ids"], 12)
        self.assertEqual(len(unfence(content)["evidence_ids"]), 8)

    def test_fences_controls_and_budgets_include_all_projection_metadata(self):
        check = actual().document["checks"][1]
        check["notes"] = ["`" * 450, "\x1b[31m\u202e\n<img src=x>"]
        for budget in (0, 700, 1500, 2048, 4096, 262144):
            content, metadata = compact_check(check, 1, budget)
            self.assertLessEqual(len(content.encode()), min(budget, MAX_COMPACT_BYTES))
            self.assertNotIn("\x1b", content); self.assertNotIn("\u202e", content)
            if content:
                unfence(content)
            else:
                self.assertFalse(metadata["rendered"])
                self.assertEqual(metadata["coverage"]["retained_data_values"], 0)
                self.assertEqual(metadata["coverage"]["retained_evidence_ids"], 0)
                self.assertEqual(metadata["reason"], "insufficient_compact_budget")

    def test_malformed_known_fields_do_not_crash_or_claim_valid_data(self):
        for value in (None, True, -1, "wrong", [], {}):
            check = actual().document["checks"][1]
            check["data"].update(trailing_bytes=value, dimensions=value, anomalies=value, chunks_seen=value)
            content, metadata = compact_check(check, 1, 4096)
            self.assertGreater(metadata["selection"]["profile_paths_missing_or_invalid"], 0)
            fields = {entry["source_pointer"]: entry["value"] for entry in unfence(content)["fields"]}
            if value is not None:
                self.assertNotIn("/checks/1/data/trailing_bytes", fields)
            check = actual("jwks").document["checks"][1]
            check["data"]["keys"] = [value]
            content, metadata = compact_check(check, 1, 4096)
            self.assertGreater(metadata["selection"]["profile_paths_missing_or_invalid"], 0)

    def test_missing_profiles_or_uncollected_statuses_use_standard_detail(self):
        for kind in ("png", "jwks"):
            check = actual(kind).document["checks"][1]
            for status in ("failed", "timeout", "unavailable", "unsupported", "skipped", "not_applicable", "no_match"):
                bad = {**check, "status": status}
                self.assertIsNone(compact_check(bad, 1, 4096))
            bad = copy.deepcopy(check)
            bad["data"]["chunks" if kind == "png" else "keys"] = None
            self.assertIsNone(compact_check(bad, 1, 4096))

    def test_partial_results_and_failed_key_notes_stay_explicit(self):
        check = actual("jwks").document["checks"][1]
        check["status"] = "partial"
        check["notes"] = ["Only 16 of 20 keys inspected; later keys unknown."]
        check["data"]["keys"][7].update(status="failed", notes=["Malformed public modulus"])
        content, metadata = compact_check(check, 1, 4096)
        self.assertEqual(unfence(content)["status"], "partial")
        self.assertIn("Malformed public modulus", content)
        self.assertIn("later keys unknown", content)
        self.assertEqual(metadata["selection"]["attempted_key_indices"], [7, 15, 0])

    def test_private_and_unknown_key_members_are_never_projected(self):
        check = actual("jwks").document["checks"][1]
        check["data"]["keys"][15]["parameters"]["d"] = {"decimal": "PRIVATE_COMPONENT_SENTINEL"}
        check["data"]["keys"][15]["private_dump"] = "RAW_KEY_SENTINEL"
        check["data"]["keys"][15]["parameters"]["n"]["unexpected"] = "UNKNOWN_MEMBER_SENTINEL"
        content, metadata = compact_check(check, 1, 4096)
        for word in ("PRIVATE_COMPONENT_SENTINEL", "RAW_KEY_SENTINEL", "UNKNOWN_MEMBER_SENTINEL"):
            self.assertNotIn(word, content + str(metadata))

    def test_reported_invalid_decimal_is_not_projected_as_a_public_integer(self):
        check = actual("jwks").document["checks"][1]
        check["data"]["keys"][15]["parameters"]["n"]["decimal"] = "NOT_A_NUMBER"
        content, metadata = compact_check(check, 1, 4096)
        self.assertNotIn("NOT_A_NUMBER", content)
        self.assertGreater(metadata["selection"]["profile_paths_missing_or_invalid"], 0)


class CompactRenderingTests(unittest.TestCase):
    def test_compact_is_opt_in_independent_of_order_and_preserves_source(self):
        admitted = actual(); before = copy.deepcopy(admitted.document)
        self.assertEqual(render_brief(admitted)[0], render_brief(admitted, detail="standard")[0])
        for order in ("source", "priority"):
            text, receipt = render_brief(admitted, 8192, ["F002"], order=order, detail="compact")
            self.assertEqual(receipt["schema_version"], "reuse-0.3")
            self.assertEqual(receipt["detail_policy"]["policy"], "compact-fields-0.1")
            self.assertEqual(receipt["check_details"][0]["rendering"], "compact")
            self.assertIn("C001: complete (not selected)", text)
            self.assertIn("Incomplete or omitted check details", text)
            self.assertEqual(receipt["source_report"]["sha256"], admitted.sha256)
            self.assertEqual(receipt["context"]["sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(admitted.document, before)

    def test_unsupported_checks_have_an_explicit_standard_fallback(self):
        text, receipt = render_brief(loaded(), detail="compact")
        for check in receipt["check_details"]:
            self.assertEqual(check["rendering"], "full")
            self.assertFalse(check["projection"]["rendered"])
            self.assertEqual(check["projection"]["reason"], "unsupported_profile_or_status")
        self.assertIn("## K001", text)

    def test_invalid_detail_mode_creates_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "invalid"
            for detail in ("full", "", None, [], {}):
                with self.assertRaises(ReuseError):
                    write_brief(loaded(), out, detail=detail)
                self.assertFalse(out.exists())

    def test_repeat_rendering_is_deterministic(self):
        admitted = actual("jwks")
        first, one = render_brief(admitted, 8192, detail="compact", order="priority")
        second, two = render_brief(admitted, 8192, detail="compact", order="priority")
        self.assertEqual(first, second)
        self.assertEqual(one["check_details"], two["check_details"])

    def test_maximum_inventory_preserves_unrendered_and_failed_checks(self):
        value = actual().document
        for i in range(3, 129):
            value["checks"].append({"id": f"F{i:03d}", "title": "Large", "status": "failed", "data": {},
                                    "notes": ["界" * 5000], "evidence_ids": ["E001"]})
        text, receipt = render_brief(loaded(value), 8192, detail="compact", order="priority")
        self.assertLessEqual(len(text.encode()), 8192)
        self.assertEqual(len(receipt["check_details"]), 128)
        for check in value["checks"]:
            self.assertIn(f"- {check['id']}: {check['status']} (selected)", text)

    def test_large_metadata_can_exhaust_compact_space_without_false_retention(self):
        admitted = actual("jwks")
        admitted.document["target"]["padding"] = "x" * 1000
        admitted.document["checks"][0]["data"]["padding"] = "x" * 4500
        text, receipt = render_brief(admitted, 8192, detail="compact")
        self.assertLessEqual(len(text.encode()), 8192)
        item = receipt["check_details"][1]
        self.assertEqual(receipt["check_details"][0]["rendering"], "full")
        self.assertEqual(item["rendering"], "notes_only")
        self.assertFalse(item["projection"]["rendered"])
        self.assertEqual(item["projection"]["coverage"]["retained_data_values"], 0)
        self.assertEqual(item["projection"]["reason"], "insufficient_compact_budget")

    def test_cli_compact_is_offline_private_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root / "report.json"; output = root / "brief"
            source.write_text(json.dumps(actual().document)); before = source.read_bytes()
            args = ["brief", str(source), "--out", str(output), "--detail", "compact", "--order", "priority"]
            with patch.object(Runner, "run", side_effect=AssertionError("native command")), \
                 patch("socket.socket", side_effect=AssertionError("network")), \
                 patch("subprocess.Popen", side_effect=AssertionError("process")), \
                 contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 0)
                content = (output / "context.md").read_bytes()
                self.assertEqual(main(args), 2)
                self.assertEqual(content, (output / "context.md").read_bytes())
            self.assertEqual(source.read_bytes(), before)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
            self.assertTrue(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in output.iterdir()))

    def test_committed_reports_admit_and_render_with_both_detail_modes(self):
        for source in (ROOT / "examples").glob("*-report/report.json"):
            admitted = load_report(source)
            for detail in ("standard", "compact"):
                text, receipt = render_brief(admitted, 8192, detail=detail, order="priority")
                self.assertLessEqual(len(text.encode()), 8192)
                self.assertEqual(receipt["source_report"]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())

    def test_generator_refuses_overwrite_and_creates_only_two_private_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "inputs"
            DEMO["write_inputs"](output)
            self.assertEqual({p.name for p in output.iterdir()}, {"compact-demo.png", "compact-jwks.json"})
            self.assertTrue(all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in output.iterdir()))
            with self.assertRaises(FileExistsError):
                DEMO["write_inputs"](output)


if __name__ == "__main__":
    unittest.main()
