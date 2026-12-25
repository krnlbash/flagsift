"""What was not checked must be visible, and must never turn into a negative conclusion."""

import contextlib
import io
import json
import random
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift import layout as maps  # noqa: E402
from flagsift.cli import main  # noqa: E402
from flagsift.reason import check_rule  # noqa: E402
from flagsift.why import explain  # noqa: E402

ROWS = {f"{number}.csv": f"id,value\n{number},{number * 7919 % 1000:03}\n".encode() * 4 for number in range(1, 251)}


def pack(names, contents=ROWS, method=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(stream, "w", method) as archive:
        warnings.simplefilter("ignore")  # duplicate names are intended in one test
        for name in names:
            archive.writestr(zipfile.ZipInfo(name), contents[name] if isinstance(contents, dict) else contents, method)
    return stream.getvalue()


def ask(data, *findings):
    result = explain(data, "x.zip", [("file", f"f{number}", finding) for number, finding in enumerate(findings)])
    return [row.status for row in result["findings"]], result


class ArchiveTests(unittest.TestCase):
    def test_every_member_matches_in_any_order(self):
        names = list(ROWS)
        orders = [names, names[::-1], ["201.csv", *(name for name in names if name != "201.csv")]]
        for limit in (maps.MAX_VIEW_BYTES, 3000):  # the small limit leaves most members unread at first
            for order in orders:
                with patch.object(maps, "MAX_VIEW_BYTES", limit):
                    found, result = ask(pack(order), ROWS["201.csv"], ROWS["200.csv"], ROWS["1.csv"])
                self.assertEqual(found, ["explained"] * 3, (limit, order[0]))
                self.assertIn("201.csv", result["findings"][0].why)
                contents = result["coverage"]["contents"]
                self.assertEqual(contents["read"] + sum(contents["skipped"].values()), contents["total"])
                self.assertEqual(contents["total"], 250)

    def test_decoy_is_only_rejected_after_everything_was_compared(self):
        near = ROWS["201.csv"][:-2] + b"x\n"
        decoy = random.Random(3).randbytes(len(near))
        with patch.object(maps, "MAX_VIEW_BYTES", 3000):
            self.assertEqual(ask(pack(ROWS), near)[0], ["inconclusive"])
            found, result = ask(pack(ROWS), decoy)
            self.assertEqual((found, result["coverage"]["all_contents_compared"]), (["unexplained"], True))
            with patch.object(maps, "MAX_EXTRA_BYTES", 500):
                data = pack(ROWS)
                mapped = maps.map_file(data)
                mapped.budget = 500
                with patch("flagsift.why.map_file", return_value=mapped):
                    found, result = ask(data, decoy)
            self.assertEqual((found, result["coverage"]["all_contents_compared"]), (["inconclusive"], False))
            self.assertFalse(ask(pack(ROWS))[1]["coverage"]["all_contents_compared"])

    def test_locked_and_damaged_members_block_a_negative_answer(self):
        data = pack(["1.csv", "2.csv", "3.csv"])
        locked = bytearray(data)
        for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            locked[data.index(signature) + offset] |= 1
        body = data.index(b"PK\x03\x04") + 30 + len("1.csv")
        damaged = data[:body] + b"\xff" * 12 + data[body + 12:]
        for broken, reason in ((bytes(locked), "password"), (damaged, "damaged or packed in an unsupported way")):
            found, result = ask(broken, b"something else entirely", ROWS["2.csv"])
            self.assertEqual(found, ["inconclusive", "explained"], reason)
            self.assertEqual(result["coverage"]["contents"]["skipped"], {reason: 1})

    def test_wrong_size_in_the_header_does_not_hide_a_match(self):
        data = bytearray(pack(["1.csv", "2.csv"]))
        for start in (data.index(b"PK\x03\x04") + 22, data.index(b"PK\x01\x02") + 24):
            struct.pack_into("<I", data, start, 5)
        with patch.object(maps, "MAX_VIEW_BYTES", 0):
            self.assertEqual(ask(bytes(data), ROWS["1.csv"])[0], ["explained"])

    def test_same_content_and_same_names(self):
        why = ask(pack(["a", "b", "c"], b"the same content here"), b"the same content here")[1]["findings"][0].why
        self.assertIn("could come from any of them", why)
        why = ask(pack(["a", "a"], b"twice the same name"), b"twice the same name")[1]["findings"][0].why
        self.assertIn("a (entry 1)", why)
        self.assertIn("a (entry 2)", why)

    def test_complete_archive_has_no_warning(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(out):
            path = Path(directory, "a.zip")
            path.write_bytes(pack(["1.csv", "2.csv"]))
            self.assertEqual(main(["why", str(path)]), 0)
        self.assertNotIn("Not everything", out.getvalue())


class RuleTests(unittest.TestCase):
    def test_skipped_lines_are_counted_and_named(self):
        hint = check_rule("n % 2 == 0", "n % 2 == 0", "2\nmissing\n4\n")
        self.assertEqual((hint.coverage["lines_total"], hint.coverage["lines_checked"], hint.coverage["first_not_checkable"]), (3, 2, [2]))
        self.assertEqual(hint.coverage["generated_examples"], 30000)
        self.assertIn("line 2", hint.notes[0])
        self.assertIn("could not be checked first", hint.nudge)

    def test_skipped_lines_are_also_reported_with_a_counterexample(self):
        hint = check_rule("n > 2", "n > 3", "3\nx\n\n9\n")
        self.assertEqual((hint.status, hint.coverage["lines_not_checkable"], hint.coverage["generated_examples"]), ("contradicted", 2, 0))
        with patch("flagsift.reason.MAX_LINES", 2):
            hint = check_rule("n > 2", "n > 2", "3\n4\n5\n")
        self.assertEqual(hint.coverage["lines_over_limit"], 1)


class JsonTests(unittest.TestCase):
    def run_json(self, *argv, stdin=b"", expect=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))):
            code = main(list(argv))
        if expect is not None:
            self.assertEqual(code, expect, argv)
        return json.loads(out.getvalue())

    def test_every_error_is_one_json_document(self):
        for argv in (("why", "--json"), ("why", "--answer", "a", "--json"), ("why", "--json", "--bogus"), ("why", "missing.png", "--json"), ("why", "--rule", "n >", "--mine", "n", "--json"),
                     ("why", "a", "--max-file-mib", "0", "--json"), ("scan", "--json"), ("--json", "--bogus"), ("--json", "http://a.example/", "b")):
            result = self.run_json(*argv, expect=2)
            self.assertEqual(result["status"], "error", argv)
            self.assertTrue(result["error"]["message"], argv)

    def test_normal_usage_errors_are_unchanged(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as caught:
            main(["why", "--bogus"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("unrecognized arguments", err.getvalue())

    def test_known_text_and_menu_are_json(self):
        result = self.run_json("why", "JVBERi0", "--json", expect=0)
        self.assertEqual(result["findings"][0]["status"], "explained")
        with patch("builtins.input", side_effect=AssertionError("must not ask")):
            self.run_json("why", "--json")

    def test_unreadable_finding_does_not_hide_the_others(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, folder = Path(directory, "a.zip"), Path(directory, "out")
            archive.write_bytes(pack(["1.csv"]))
            folder.mkdir()
            (folder / "1.csv").write_bytes(ROWS["1.csv"])
            (folder / "big").write_bytes(bytes(1024 * 1024 + 1))
            result = self.run_json("why", str(archive), str(folder), "--json", "--max-file-mib", "1")
        self.assertEqual({row["label"]: row["status"] for row in result["findings"]}, {"1.csv": "explained", "big": "inconclusive"})
        self.assertEqual(result["coverage"]["findings_not_read"], 1)

    def test_tool_output_limits(self):
        with tempfile.TemporaryDirectory() as directory, patch("flagsift.why.MAX_OUTPUT", 400), patch("flagsift.why.MAX_LINES", 3):
            path = Path(directory, "a.zip")
            path.write_bytes(pack(["1.csv"]))
            result = self.run_json("why", str(path), "-", "--json", stdin=b"0 0x0 Zip archive data\nwhat is this\n" * 20)
        self.assertTrue(result["coverage"]["tool_output_cut"])
        self.assertGreater(result["coverage"]["tool_lines_over_limit"], 0)
        self.assertEqual(result["coverage"]["tool_lines_ignored"], 1)

    def test_scan_says_what_it_read(self):
        size = 1024 * 1024
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "big.bin")
            path.write_bytes(random.Random(1).randbytes(size) + b"x")
            coverage = self.run_json("--json", "--max-file-mib", "1", str(path))["results"][0]["coverage"]
            self.assertEqual((coverage["bytes_read"], coverage["bytes_total"], coverage["complete"]), (size, size + 1, False))
        coverage = self.run_json("--json", "--max-file-mib", "1", "-", stdin=bytes(size + 5))["results"][0]["coverage"]
        self.assertEqual((coverage["bytes_total"], coverage["complete"]), (None, False))
        coverage = self.run_json("--json", "--text", "just a few words")["results"][0]["coverage"]
        self.assertTrue(coverage["complete"])


if __name__ == "__main__":
    unittest.main()
