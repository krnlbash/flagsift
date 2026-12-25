import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import tempfile
import time
import types
import unittest
from unittest.mock import patch
import zipfile

from flagsift import ziplayout
from flagsift.carve import carve_range
from flagsift.cli import main
from flagsift.compact import compact_check
from flagsift.files import identify
from flagsift.forensics import collect_forensics, find_embedded_zip, inspect_png, inspect_whole_zip, inspect_zip
from flagsift.priority import rank_check
from flagsift.report import Report
from flagsift.reuse import load_report

ROOT = Path(__file__).resolve().parents[1]
DEMO = runpy.run_path(str(ROOT / "examples/make_zip_demo.py"))
make_zip, make_png, TAIL = DEMO["zip_bytes"], DEMO["png_bytes"], DEMO["TAIL"]
JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")
PDF = b"%PDF-1.7\n" + b"\x00" * 50


def end_record(count, size, offset, comment=b""):
    return struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, count, count, size, offset, len(comment)) + comment


def with_comment(archive, comment):
    return archive[:-2] + struct.pack("<H", len(comment)) + comment


def shifted(archive, amount):
    """Rewrite recorded offsets as `zip -A` does for a prefixed archive."""
    data = bytearray(archive)
    end = data.rfind(b"PK\x05\x06")
    count, _, start = struct.unpack_from("<HII", data, end + 10)
    cursor = start
    for _ in range(count):
        struct.pack_into("<I", data, cursor + 42, struct.unpack_from("<I", data, cursor + 42)[0] + amount)
        cursor += 46 + sum(struct.unpack_from("<HHH", data, cursor + 28))
    struct.pack_into("<I", data, end + 16, start + amount)
    return bytes(data)


def triage(data, hint=None):
    """Run the forensics collector on bytes with a stand-in for native tools."""
    report = Report("forensics", {"kind": "file", "name": "fixture", "size_bytes": len(data)}, {})
    report.observation("file_snapshot", {"size_bytes": len(data)})
    source = types.SimpleNamespace(data=data, path=Path("fixture"), workdir=Path("."),
                                   profile={"format_hint": hint or identify(data), "private_key_marker": False}, flag_names=(), deep=False)
    result = types.SimpleNamespace(status="unavailable", stdout="")
    with patch.object(Report, "command", lambda self, runner, argv, cwd: (result, "E001")):
        collect_forensics(report, source, None)
    return report, next(item for item in report.checks if item["id"] == "F002")


class LocationTests(unittest.TestCase):
    def one(self, data):
        found = ziplayout.locate_archives(data)
        self.assertEqual(len(found["archives"]), 1)
        self.assertEqual(found["archives_seen"], 1)
        return found["archives"][0]

    def test_exact_ranges_open_independently(self):
        archive = make_zip()
        for prefix in (b"", b"\x00", b"P" * 64, make_png(), JPEG):
            for tail in (b"", b"\x00", TAIL):
                with self.subTest(prefix=len(prefix), tail=len(tail)):
                    data = prefix + archive + tail
                    found = self.one(data)
                    self.assertEqual((found.offset, found.end), (len(prefix), len(prefix) + len(archive)))
                    with zipfile.ZipFile(io.BytesIO(data[found.offset:found.end])) as copy:
                        self.assertIsNone(copy.testzip())
                        self.assertEqual(len(copy.namelist()), found.entry_count)

    def test_archive_comment_is_inside_range(self):
        archive = with_comment(make_zip(), b"a comment")
        found = self.one(b"x" * 9 + archive + TAIL)
        self.assertEqual((found.end - found.offset, found.comment_bytes), (len(archive), 9))

    def test_adjusted_offsets_are_located_but_flagged(self):
        archive = shifted(make_zip(), 64)
        data = b"P" * 64 + archive
        found = self.one(data)
        self.assertEqual((found.offset, found.end, found.offset_base), (64, len(data), 0))
        located, _ = find_embedded_zip(data)
        self.assertFalse(located["layout"]["archives"][0]["offsets_fit_copy"])

    def test_nested_stored_archive_is_not_a_second_candidate(self):
        outer = make_zip((("inner.zip", make_zip()), ("other.txt", b"x")))
        found = self.one(JPEG + outer)
        self.assertEqual((found.offset, found.entry_count, found.nested), (len(JPEG), 2, 1))

    def test_archive_hidden_in_comment_belongs_to_outer(self):
        outer = with_comment(make_zip(), make_zip((("hidden.txt", b"x"),)))
        found = self.one(outer)
        self.assertEqual((found.offset, found.end, found.nested), (0, len(outer), 1))

    def test_separate_archives_are_both_reported(self):
        first, second = make_zip(), make_zip((("second.txt", b"2"),))
        located, _ = find_embedded_zip(first + b"gap" + second)
        self.assertEqual([row["archive_offset"] for row in located["layout"]["archives"]], [0, len(first) + 3])
        self.assertEqual([row["archive_index"] for row in located["entries"]], [0, 0, 1])
        self.assertIn("none was preferred", located["anomalies"][0])

    def test_overlapping_ranges_are_ambiguous_and_partial(self):
        first = make_zip()
        # The first archive's comment claims bytes that begin the second archive.
        second = make_zip()
        data = with_comment(first, second[:10]) + second[10:]
        located, notes = find_embedded_zip(data)
        self.assertEqual(located["layout"]["overlaps"], 1)
        self.assertIn("ambiguous", located["anomalies"][0])
        self.assertTrue(any("overlap" in note for note in notes))
        self.assertEqual(triage(data)[1]["status"], "partial")

    def test_stray_signatures_and_damage_are_rejected(self):
        archive = make_zip()
        end = archive.rfind(b"PK\x05\x06")
        directory = struct.unpack_from("<I", archive, end + 16)[0]
        damaged = {"signature only": b"PK\x05\x06", "zero record": end_record(0, 0, 0), "random size": end_record(1, 46, 0),
                   "truncated record": archive[:-1], "missing directory": archive[end:],
                   "comment past end": archive[:-2] + b"\xff\xff"}
        for label, position, value in (("directory", directory, b"XX"), ("local header", 0, b"XX"),
                                       ("count", end + 8, b"\x03\x00\x03\x00"), ("name length", directory + 28, b"\xff\xff"),
                                       ("disk", end + 4, b"\x01\x00"), ("header offset", directory + 42, b"\xf0\xff\xff\x7f"),
                                       ("directory offset", end + 16, b"\xff\xff\xff\x7f")):
            data = bytearray(archive); data[position:position + len(value)] = value
            damaged[label] = bytes(data)
        for label, data in damaged.items():
            with self.subTest(label=label):
                self.assertEqual(ziplayout.locate_archives(JPEG + data)["archives"], [])
        self.assertEqual(ziplayout.locate_archives(b"")["signatures_examined"], 0)

    def test_every_truncation_is_safe_and_never_accepted(self):
        archive = make_zip()
        for size in range(len(archive)):
            self.assertEqual(ziplayout.locate_archives(archive[:size])["archives"], [])

    def test_single_byte_changes_never_raise(self):
        data = b"xy" + make_zip() + b"z"
        for position in range(len(data)):
            for value in (0, 0xff):
                changed = bytearray(data); changed[position] = value
                located, _ = find_embedded_zip(bytes(changed))
                if located:
                    row = located["layout"]["archives"][0]
                    self.assertLessEqual(row["archive_end_exclusive"], len(data))

    def test_zip64_is_reported_as_unsupported_not_absent(self):
        data = PDF + b"PK\x06\x07" + bytes(16) + end_record(0xffff, 0xffffffff, 0xffffffff)
        located, notes = find_embedded_zip(data)
        self.assertIsNone(located)
        self.assertIn("ZIP64=1", notes[0])
        _, check = triage(data)
        self.assertEqual(check["status"], "unsupported")
        self.assertTrue(any("ZIP64=1" in note for note in check["notes"]))

    def test_entry_and_archive_limits_are_disclosed(self):
        with patch.object(ziplayout, "MAX_ENTRIES", 1):
            self.assertEqual(ziplayout.locate_archives(make_zip())["unsupported"], {"directory limits": 1})
        with patch.object(ziplayout, "MAX_ENTRIES_WALKED", 1):
            self.assertTrue(ziplayout.locate_archives(make_zip())["scan_limited"])
        located, notes = find_embedded_zip(b"".join(make_zip(((f"{i}.txt", b"x"),)) for i in range(10)))
        self.assertEqual((len(located["layout"]["archives"]), located["layout"]["archives_seen"]), (8, 10))
        self.assertIn("8 of 10", notes[0])

    def test_signature_flood_is_bounded_and_last_archive_survives(self):
        data = b"PK\x05\x06" * 200000 + make_zip()
        started = time.monotonic()
        found = ziplayout.locate_archives(data)
        self.assertLess(time.monotonic() - started, 10)
        self.assertTrue(found["scan_limited"])
        self.assertEqual(found["signatures_examined"], ziplayout.MAX_SIGNATURES)
        self.assertEqual(len(found["archives"]), 1)


class CollectorTests(unittest.TestCase):
    def test_plain_zip_output_keeps_previous_shape(self):
        archive = make_zip()
        self.assertEqual(set(inspect_zip(archive)), {"entries", "entry_count", "risk_entry_count", "declared_total_bytes",
                                                     "selection_truncated", "limit"})
        self.assertEqual(inspect_zip(archive), inspect_whole_zip(archive))
        _, check = triage(archive)
        self.assertEqual((check["status"], check["notes"]), ("complete", []))

    def test_joined_archives_with_matching_layout_are_not_mistaken_for_one(self):
        first, second = make_zip((("one.txt", b"1"),)), make_zip((("two.txt", b"2"),))
        self.assertEqual(inspect_whole_zip(first + second)["entry_count"], 1)
        _, check = triage(first + second)
        self.assertEqual(sorted(row["name"] for row in check["data"]["entries"]), ["one.txt", "two.txt"])
        self.assertEqual(check["data"]["layout"]["archives_seen"], 2)

    def test_zip_with_tail_lists_entries_and_tail(self):
        archive = make_zip((("../escaped.txt", b"x"), ("safe.txt", b"y")))
        report, check = triage(archive + TAIL)
        data = check["data"]
        self.assertEqual((check["status"], data["entry_count"], data["risk_entry_count"]), ("complete", 2, 1))
        self.assertEqual((data["layout"]["trailing_offset"], data["layout"]["trailing_bytes"]), (len(archive), len(TAIL)))
        self.assertIn("trailing bytes", data["whole_file_error"])
        self.assertEqual(rank_check(check)["band"], "reported_lead")
        self.assertIn(f"{len(TAIL)} bytes after the last", report.markdown())

    def test_unknown_and_pdf_carriers_report_exact_offset(self):
        archive = make_zip()
        for prefix, hint in ((b"\x00\xff" * 32, "unknown"), (PDF, "pdf")):
            with self.subTest(hint=hint):
                report, check = triage(prefix + archive)
                row = check["data"]["layout"]["archives"][0]
                self.assertEqual((check["status"], check["data"]["format_hint"]), ("complete", hint))
                self.assertEqual((row["archive_offset"], row["archive_bytes"]), (len(prefix), len(archive)))
                self.assertIn("surrounding", check["notes"][0])
                self.assertIn(f"at offset {len(prefix)}, length {len(archive)}", report.markdown())

    def test_carrier_without_zip_stays_unsupported(self):
        _, check = triage(PDF)
        self.assertEqual((check["status"], check["data"]), ("unsupported", {"format_hint": "pdf"}))

    def test_png_keeps_trailer_lead_and_adds_archive(self):
        png, archive = make_png(), make_zip()
        report, check = triage(png + archive + TAIL)
        data = check["data"]
        self.assertEqual((check["status"], data["trailing_offset"]), ("complete", len(png)))
        self.assertIn("after IEND", data["anomalies"][0])
        self.assertIn("ZIP archive located", data["anomalies"][1])
        self.assertEqual(data["embedded_zip"]["layout"]["archives"][0]["archive_offset"], len(png))
        self.assertEqual(data["anomalies_seen"], len(data["anomalies"]))
        markdown = report.markdown()
        self.assertIn("bytes after IEND", markdown)
        self.assertIn(f"ZIP archive 0 at offset {len(png)}", markdown)
        compact, _ = compact_check(check, 0, 4096)
        self.assertIn("ZIP archive located", compact)

    def test_jpeg_keeps_structure_and_adds_archive(self):
        archive = make_zip()
        report, check = triage(JPEG + archive)
        data = check["data"]
        self.assertEqual((data["format"], data["trailing_offset"]), ("jpeg", len(JPEG)))
        self.assertEqual(data["embedded_zip"]["layout"]["archives"][0]["archive_offset"], len(JPEG))
        self.assertIn(f"at offset {len(JPEG)}, length {len(archive)}", report.markdown())

    def test_png_without_zip_is_unchanged(self):
        png = make_png() + TAIL
        self.assertEqual(triage(png)[1]["data"], inspect_png(png))

    def test_broken_png_stays_failed_but_keeps_archive(self):
        png = make_png()[:20]
        _, check = triage(png + make_zip())
        self.assertEqual(check["status"], "failed")
        self.assertEqual(check["data"]["embedded_zip"]["layout"]["archives"][0]["archive_offset"], len(png))

    def test_capture_and_json_policies_are_not_searched(self):
        archive = make_zip((("PAYLOAD_NAME.txt", b"x"),))
        capture = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1)
        capture += struct.pack("<IIII", 1, 0, len(archive), len(archive)) + archive
        for data, hint in ((capture, "pcap"), (b"{}" + archive, "json")):
            with self.subTest(hint=hint), patch("flagsift.forensics.find_embedded_zip", side_effect=AssertionError):
                report, _ = triage(data, hint)
                self.assertNotIn("PAYLOAD_NAME", json.dumps(report.to_dict()))

    def test_member_bytes_are_never_read_or_exported(self):
        archive = make_zip((("a.txt", b"MEMBER_BODY_SENTINEL"),))
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError), \
             patch.object(zipfile.ZipFile, "extract", side_effect=AssertionError):
            report, _ = triage(JPEG + archive + TAIL)
        self.assertNotIn("MEMBER_BODY_SENTINEL", json.dumps(report.to_dict()))

    def test_cli_report_is_admitted_for_reuse_and_names_the_range(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["triage", str(ROOT / "examples/zip-demo.png"), "--out", str(output)]), 0)
            loaded = load_report(output / "report.json").document
            check = next(item for item in loaded["checks"] if item["id"] == "F002")
            row = check["data"]["embedded_zip"]["layout"]["archives"][0]
            self.assertEqual((loaded["category"], check["status"]), ("forensics", "complete"))
            self.assertEqual((row["archive_offset"], row["archive_bytes"]), (72, len(make_zip())))
            self.assertIn("ZIP archive 0 at offset 72", (output / "context.md").read_text(encoding="utf-8"))


class DemoTests(unittest.TestCase):
    def test_committed_evaluation_matches_current_parsers(self):
        saved = json.loads((ROOT / "examples/zip-evaluation.json").read_text(encoding="utf-8"))
        current = json.loads(json.dumps(DEMO["evaluate"]()))
        self.assertEqual(saved.pop("flagsift"), "0.10.0a1")
        current.pop("flagsift")
        self.assertEqual(saved, current)

    def test_committed_png_matches_generator(self):
        self.assertEqual((ROOT / "examples/zip-demo.png").read_bytes(), DEMO["cases"]()["png-zip.png"])

    def test_generator_refuses_existing_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "inputs"
            DEMO["write_inputs"](output)
            self.assertEqual({path.name for path in output.iterdir()}, set(DEMO["cases"]()))
            with self.assertRaises(FileExistsError):
                DEMO["write_inputs"](output)

    def test_reported_range_carves_to_a_working_archive(self):
        source = ROOT / "examples/zip-demo.png"
        located, _ = find_embedded_zip(source.read_bytes())
        row = located["layout"]["archives"][0]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "carved"
            carve_range(source, row["archive_offset"], row["archive_bytes"], output)
            self.assertEqual((output / "artifact.bin").read_bytes(), make_zip())


if __name__ == "__main__":
    unittest.main()
