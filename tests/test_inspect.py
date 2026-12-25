"""flagsift inspect, metadata and archives as a first input."""

import contextlib
import gzip
import io
import json
import os
import random
import re
import runpy
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift import archives, scan  # noqa: E402
from flagsift.archives import Budget, open_archive  # noqa: E402
from flagsift.cli import main  # noqa: E402
from flagsift.inspector import find_strings, parse_range  # noqa: E402
from flagsift.metadata import exif, read_metadata  # noqa: E402

FLASK = b"from flask import Flask, request, render_template_string\ndef i():\n    return render_template_string(request.args['q'])\n"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def make_zip(files, comment=b""):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.comment = comment
    return stream.getvalue()


def make_tar(files, mode="w:gz"):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode=mode) as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return stream.getvalue()


def make_exif(order="<"):
    """A TIFF block with a camera, a software field and a position."""
    def entry(tag, kind, count, value):
        return struct.pack(order + "HHI", tag, kind, count) + (value if isinstance(value, bytes) else struct.pack(order + "I", value)).ljust(4, b"\0")
    maker, place = b"Old Camera\0", struct.pack(order + "6I", 38, 1, 43, 1, 1800, 100)
    first = 8 + 2 + 3 * 12 + 4
    gps = first + len(maker) + len(place)
    main_block = struct.pack(order + "H", 3) + entry(0x010F, 2, len(maker), first) + entry(0x0131, 2, 4, b"abc\0") + entry(0x8825, 4, 1, gps) + bytes(4)
    gps_block = struct.pack(order + "H", 2) + entry(1, 2, 2, b"S\0") + entry(2, 5, 3, first + len(maker)) + bytes(4)
    return (b"II*\0" if order == "<" else b"MM\0*") + struct.pack(order + "I", 8) + main_block + maker + place + gps_block


def png(*chunks):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + b"".join(chunk(*item) for item in chunks) + chunk(b"IDAT", zlib.compress(bytes(4))) + chunk(b"IEND", b"")


class MetadataTests(unittest.TestCase):
    def test_exif_in_both_byte_orders(self):
        for order in "<>":
            rows = {name: value for _, name, value in exif(make_exif(order))}
            self.assertEqual((rows["Camera maker"], rows["Software"], rows["Latitude"]), ("Old Camera", "abc", "-38.721667"))

    def test_png_and_pdf(self):
        rows, _ = read_metadata(png((b"tEXt", b"Comment\0look closer"), (b"zTXt", b"Note\0\0" + zlib.compress(b"packed")), (b"eXIf", make_exif())))
        found = {name: value for _, name, value in rows}
        self.assertEqual((found["Comment"], found["Note"], found["Camera maker"]), ("look closer", "packed", "Old Camera"))
        profile = f"\nexif\n    {len(make_exif()) + 6}\n{(b'Exif' + bytes(2) + make_exif()).hex()}\n".encode()
        rows, _ = read_metadata(png((b"zTXt", b"Raw profile type exif\0\0" + zlib.compress(profile))))
        self.assertIn(("EXIF", "Camera maker", "Old Camera"), rows)
        rows, _ = read_metadata(rb"%PDF-1.5 /Author (A \(b\)) /Title (\376)")
        self.assertIn(("PDF", "Author", "A (b)"), rows)

    def test_damaged_input_never_raises(self):
        chooser = random.Random(8)
        samples = [make_exif(), png((b"tEXt", b"a\0b"), (b"eXIf", make_exif())), b"\xff\xd8\xff\xe1" + struct.pack(">H", len(make_exif()) + 8) + b"Exif\0\0" + make_exif() + b"\xff\xd9", make_zip({"docProps/core.xml": "<a>b</a>"}),
                   b"ID3\x04\0\0\0\0\0\x20TIT2\0\0\0\x05\0\0\x03abcd" + bytes(30), gzip.compress(b"x")]
        for sample in samples:
            for _ in range(200):
                data = bytearray(sample[:chooser.randrange(1, len(sample) + 1)])
                for _ in range(3):
                    data[chooser.randrange(len(data))] = chooser.randrange(256)
                read_metadata(bytes(data))


class InspectTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return str(path)

    def test_strings_have_offsets_and_can_be_piped_into_why(self):
        data = png() + b"look behind the picture\n" + "wide text".encode("utf-16-le")
        path = self.put("a.png", data)
        rows = {text: (at, encoding) for at, encoding, text in find_strings(data, 6)[0]}
        self.assertEqual(data[rows["look behind the picture"][0]:][:4], b"look")
        self.assertEqual(rows["wide text"][1], "utf-16")
        _, listing, _ = run("inspect", path, "--strings", "--min", "8")
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(listing.encode()))):
            _, out, _ = run("why", path, "-")
        self.assertIn("UNEXPLAINED", out)
        self.assertIn("look behind the picture", out)

    def test_range(self):
        path = self.put("a", bytes(range(256)))
        for text in ("0x20:4", "32-36", "32:4"):
            self.assertIn("00000020  20 21 22 23 ", run("inspect", path, "--range", text)[1])
        self.assertEqual(parse_range("250:100", 256), (250, 6))
        for bad in ("9999", "5-5", "x", "-3:2"):
            self.assertEqual(run("inspect", path, f"--range={bad}")[0], 2, bad)

    def test_range_works_beyond_the_read_limit(self):
        path = self.root / "big"
        with open(path, "wb") as stream:
            stream.seek(3 * 1024 * 1024)
            stream.write(b"far away")
        self.assertIn("far away", run("inspect", str(path), "--range", "0x300000:8", "--max-file-mib", "1")[1])
        result = json.loads(run("inspect", str(path), "--json", "--max-file-mib", "1")[1])
        self.assertEqual((result["coverage"]["complete"], result["sha256"]), (False, None))

    def test_members_of_nested_archives(self):
        inner = make_zip({"deep.txt": b"hello there"})
        path = self.put("a.tgz", make_tar({"x/inner.zip": inner, "x/a.txt": b"text"}))
        rows = json.loads(run("inspect", path, "--members", "--json")[1])["members"]
        self.assertEqual([row["name"] for row in rows], ["x/inner.zip", "x/inner.zip/deep.txt", "x/a.txt"])
        self.assertTrue(all(row["status"] == "read" and row["sha256"] for row in rows))

    def test_compare(self):
        first, second = self.put("a.png", png((b"tEXt", b"a\0one"))), self.put("b.png", png((b"tEXt", b"a\0two")))
        code, out, _ = run("inspect", first, "--compare", second)
        self.assertEqual(code, 1)
        self.assertIn("Changed: tEXt chunk\n", out)
        code, out, _ = run("inspect", first, "--compare", first)
        self.assertEqual(code, 0)
        self.assertIn("Exactly the same", out)

    def test_overview_and_errors(self):
        path = self.put("a.png", png((b"tEXt", b"Comment\0hi\x1b[31m")))
        code, out, _ = run("inspect", path)
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b", out)
        self.assertRegex(out, r"meta   Comment +hi")
        for argv in ((str(self.root),), ("missing",)):
            self.assertEqual(json.loads(run("inspect", *argv, "--json")[1])["status"], "error")
        self.assertEqual(run("inspect", str(self.root))[0], 2)


class SingleFileTests(unittest.TestCase):
    def test_one_file_build_runs_and_keeps_exit_codes(self):
        build = runpy.run_path(str(ROOT / "examples/build_single_file.py"))["build"]
        self.assertEqual(build(), build())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "flagsift.pyz")
            path.write_bytes(build())
            environment = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"}
            for argv, expected in ((["--version"], 0), (["why", "--answer", "1", "--expected", "2"], 1), (["inspect", "missing"], 2)):
                done = subprocess.run([sys.executable, str(path), *argv], cwd=directory, env=environment, capture_output=True, text=True)
                self.assertEqual(done.returncode, expected, done.stderr)


class ArchiveScanTests(unittest.TestCase):
    def scan(self, name, data, *options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, name)
            path.write_bytes(data)
            code, out, _ = run(str(path), *options)
            self.assertEqual([item.name for item in Path(directory).iterdir()], [name])  # nothing is unpacked to disk
        return code, out

    def test_download_is_described_as_one_challenge(self):
        files = {"shop/app.py": FLASK, "shop/Dockerfile": b"FROM python\n"}
        for name, data in (("a.zip", make_zip(files, b"good luck")), ("a.tar.gz", make_tar(files)), ("a.tar", make_tar(files, "w")), ("a.tar.xz", make_tar(files, "w:xz")), ("a.tar.bz2", make_tar(files, "w:bz2"))):
            code, out = self.scan(name, data)
            self.assertEqual(code, 1, name)
            self.assertIn("likely web", out, name)
            self.assertTrue(re.search(r"Start with \S+[\\/]shop[\\/]app\.py", out), out)
            self.assertIn("2 files scanned", out, name)

    def test_flag_in_a_nested_archive(self):
        code, out = self.scan("a.zip", make_zip({"b.tgz": make_tar({"c.gz": gzip.compress(b"it is flag{deep_enough}")})}))
        self.assertEqual(code, 0)
        self.assertIn("FLAG   flag{deep_enough}", out)

    def test_locked_files_are_named_and_not_searched(self):
        data = bytearray(make_zip({"secret.txt": b"x" * 40, "b.txt": b"hello"}))
        for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            data[data.index(signature) + offset] |= 1
        _, out = self.scan("a.zip", bytes(data))
        self.assertIn("locked: needs a password", out)
        self.assertIn("1 only checked in part", out)

    def test_same_content_is_scanned_once(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "a.zip").write_bytes(make_zip({"app.py": FLASK}))
            Path(directory, "app.py").write_bytes(FLASK)
            self.assertIn("the same as", run(directory)[1])

    def test_documents_and_apps_are_not_split_up(self):
        for marker in ("[Content_Types].xml", "AndroidManifest.xml", "META-INF/MANIFEST.MF"):
            self.assertIsNone(open_archive("a", make_zip({marker: b"x"}), Budget()))

    def test_limits_hold(self):
        bomb = gzip.compress(bytes(40 * 1024 * 1024))
        with patch.object(archives, "MAX_MEMBER_BYTES", 1024 * 1024):
            archive, members = open_archive("a.gz", bomb, Budget())
            member = next(members)
            self.assertEqual(len(member.data), 1024 * 1024)
            self.assertGreater(member.size, len(member.data))
            self.assertTrue(archive.notes)
        budget = Budget(members=3)
        archive, members = open_archive("a.zip", make_zip({str(number): b"x" for number in range(9)}), budget)
        self.assertEqual(len(list(members)), 3)
        self.assertIn("limit", archive.notes[0])

    def test_names_stay_labels_and_damage_is_survived(self):
        archive, members = open_archive("a.tar", make_tar({"../../etc/x": b"1", "/abs": b"2"}, "w"), Budget())
        self.assertEqual([member.name for member in members], ["etc/x", "abs"])
        chooser = random.Random(6)
        for sample in (make_zip({"a": b"b" * 50, "c": b"d"}), make_tar({"a": b"b" * 50}), make_tar({"a": b"b"}, "w:xz"), make_tar({"a": b"b"}, "w")):
            for _ in range(80):
                data = bytearray(sample[:chooser.randrange(4, len(sample) + 1)])
                data[chooser.randrange(len(data))] = chooser.randrange(256)
                opened = open_archive("a", bytes(data), Budget())
                if opened:
                    list(opened[1])

    def test_folder_is_not_held_in_memory(self):
        with tempfile.TemporaryDirectory() as directory:
            for number in range(5):
                Path(directory, str(number)).write_bytes(bytes([65 + number]) * 10)
            order = []
            read, inspect = scan._read, scan.scan_bytes
            with patch.object(scan, "_read", side_effect=lambda *a: (order.append("read"), read(*a))[1]), patch.object(scan, "scan_bytes", side_effect=lambda *a, **k: (order.append("scan"), inspect(*a, **k))[1]):
                run(directory)
        self.assertEqual(order, ["read", "scan"] * 5)


if __name__ == "__main__":
    unittest.main()
