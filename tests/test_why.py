"""flagsift why: normal structure is explained, planted data stays open, wrong claims are contradicted."""

import contextlib
import gzip
import io
import json
import random
import struct
import sys
import tempfile
import unittest
import wave
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.cli import main  # noqa: E402
from flagsift.layout import PASSES, map_file  # noqa: E402
from flagsift.why import explain  # noqa: E402

R = random.Random(5)
SECRET = b"this was planted by someone"


def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(width=48, height=40, *, interlace=0, extra_rows=0, after_stream=b"", chunks=b"", split=2000, tail=b""):
    if interlace:
        rows = b"".join(b"\0" + R.randbytes(3 * len(range(x, width, dx))) for x, y, dx, dy in PASSES for _ in range(y, height, dy) if len(range(x, width, dx)))
    else:
        rows = b"".join(b"\0" + R.randbytes(3 * width) for _ in range(height + extra_rows))
    stream = zlib.compress(rows) + after_stream
    image = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, interlace)) + chunks
             + b"".join(chunk(b"IDAT", stream[at:at + split]) for at in range(0, len(stream), split)) + chunk(b"IEND", b""))
    return image + tail, rows, stream


def segment(marker, body):
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


TABLE = bytes(range(0x25, 0x2B)) + bytes(range(0x34, 0x3B)) + bytes(range(0x43, 0x4B)) + bytes(range(0x53, 0x5B)) + bytes(range(0x63, 0x6B)) + bytes(range(0x73, 0x7B))
THUMB = b"\xff\xd8" + segment(0xDB, bytes(65)) + b"\xff\xd9"
JPEG = (b"\xff\xd8" + segment(0xE0, b"JFIF\0" + bytes(9)) + segment(0xE1, b"Exif\0\0II*\0" + bytes(20) + THUMB) + segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x W5M0MpCehiHzreSzNTczkc9d>")
        + segment(0xDB, bytes(65)) + segment(0xC0, bytes(15)) + segment(0xC4, TABLE) + segment(0xDA, bytes(10)) + bytes(R.randrange(255) for _ in range(3000)) + b"\xff\xd9")
GIF = b"GIF89a" + struct.pack("<HHBBB", 2, 2, 0x80, 0, 0) + bytes(6) + b"\x21\xff\x0bNETSCAPE2.0\x03\x01\0\0\0" + b"\x2c" + bytes(8) + b"\0\x02\x03abc\0" + b"\x3b"


def make_zip(prefix=b"", comment=b""):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("notes.txt", "hello there " * 30)
        archive.writestr("b/c.bin", bytes(range(256)))
        archive.comment = comment
    return prefix + stream.getvalue()


def gapped_zip():
    """A valid ZIP with bytes between the last file and the directory."""
    data = make_zip()
    directory, end = data.index(b"PK\x01\x02"), data.index(b"PK\x05\x06")
    moved = data[end:end + 16] + struct.pack("<I", directory + len(SECRET)) + data[end + 20:]
    return data[:directory] + SECRET + data[directory:end] + moved


def make_wav():
    stream = io.BytesIO()
    with wave.open(stream, "wb") as sound:
        sound.setnchannels(1), sound.setsampwidth(1), sound.setframerate(8000)
        sound.writeframes(bytes(200))
    return stream.getvalue()


ORDINARY = {"png": png()[0], "interlaced png": png(interlace=1)[0], "jpeg": JPEG, "gif": GIF, "zip": make_zip(), "zip comment": make_zip(comment=b"hi"), "gzip": gzip.compress(b"hello " * 50), "wav": make_wav(),
            "pdf": b"%PDF-1.4\n1 0 obj<<>>stream\n" + zlib.compress(b"BT text ET" * 20) + b"\nendstream endobj\n%%EOF\n", "pe": (ROOT / "examples/pe-demo.bin").read_bytes()[:-17],
            "pcap": (ROOT / "examples/packet-demo.pcap").read_bytes()}


def statuses(data, *findings):
    return [(row.status, row.why) for row in explain(data, "x", list(findings))["findings"]]


class MapTests(unittest.TestCase):
    def test_ordinary_files_are_fully_explained(self):
        for name, data in ORDINARY.items():
            layout = map_file(data)
            self.assertEqual([region.name for region in layout.regions if not region.normal], [], name)
            self.assertEqual(layout.problems, [], name)

    def test_every_byte_belongs_to_one_region_even_when_damaged(self):
        for name, data in ORDINARY.items():
            for _ in range(60):
                broken = bytearray(data[:R.randrange(1, len(data) + 1)])
                for _ in range(3):
                    broken[R.randrange(len(broken))] = R.randrange(256)
                regions = map_file(bytes(broken)).regions
                self.assertEqual((regions[0].start, regions[-1].end), (0, len(broken)), name)
                self.assertTrue(all(first.end == second.start for first, second in zip(regions, regions[1:])), name)

    def test_data_after_any_ordinary_file_is_reported(self):
        for name, data in ORDINARY.items():
            if name != "pcap":
                last = map_file(data + SECRET).regions[-1]
                self.assertEqual((last.normal, last.end), (False, len(data) + len(SECRET)), name)

    def test_data_hidden_inside_is_reported(self):
        for name, data in (("extra rows", png(extra_rows=3)[0]), ("after the stream", png(after_stream=SECRET)[0]), ("odd chunk", png(chunks=chunk(b"seCr", SECRET))[0]),
                           ("odd segment", JPEG[:2] + segment(0xF3, SECRET) + JPEG[2:]), ("before the archive", gapped_zip())):
            self.assertTrue(explain(data, "x", [])["open"], name)
        changed = bytearray(png()[0])
        changed[23] -= 5  # a lower height hides rows; the checksum breaks as well
        self.assertIn("hide rows", " ".join(row.why for row in explain(bytes(changed), "x", [])["open"]))

    def test_filler_is_not_reported(self):
        self.assertTrue(all(region.normal for region in map_file(JPEG + bytes(64)).regions))


class FindingTests(unittest.TestCase):
    def test_outputs_of_the_same_picture_are_one_finding(self):
        data, rows, stream = png(tail=SECRET)
        found = statuses(data, ("file", "29", rows), ("file", "29.zlib", data[0x29:]), ("file", "idat", stream), ("file", "copy", data), ("file", "part", rows[:3000]))
        self.assertEqual([status for status, _ in found], ["explained", "duplicate", "duplicate", "explained", "duplicate"])
        self.assertIn("did not know where the data ends", found[1][1])
        self.assertIn("still open", found[1][1])

    def test_unrelated_changed_and_tiny_files_are_not_explained(self):
        data, rows, _ = png()
        other = png()[1]
        found = [status for status, _ in statuses(data, ("file", "other", other), ("file", "half", rows[:2000] + bytes(500)), ("file", "tiny", b"abc"), ("file", "empty", b""))]
        self.assertEqual(found, ["unexplained", "inconclusive", "inconclusive", "explained"])

    def test_copy_of_the_open_part_stays_unexplained(self):
        data = png(tail=SECRET)[0]
        self.assertEqual(statuses(data, ("file", "tail", SECRET))[0][0], "unexplained")

    def test_archive_members_and_thumbnail(self):
        self.assertEqual(statuses(ORDINARY["zip"], ("file", "notes.txt", b"hello there " * 30))[0][0], "explained")
        status, why = statuses(JPEG, ("file", "thumb.jpg", THUMB))[0]
        self.assertEqual(status, "explained")
        self.assertIn("thumbnail", why)

    def test_binwalk_rows(self):
        data = png(tail=make_zip())[0]
        end = data.index(b"PK\x03\x04")
        output = ("DECIMAL       HEXADECIMAL     DESCRIPTION\n" + "-" * 60 + "\n0             0x0             PNG image, 48 x 40\n"
                  "41            0x29            Zlib compressed data, default compression\n1500          0x5DC           LZMA compressed data, properties: 0x5D\n"
                  f"{end}          0x{end:X}          Zip archive data, at least v2.0 to extract\n")
        rows = {row.label.split("  ")[1][:4]: row.status for row in explain(data, "x", [("output", "", output)])["findings"]}
        self.assertEqual(rows, {"PNG ": "explained", "Zlib": "explained", "LZMA": "contradicted", "Zip ": "unexplained"})

    def test_strings_output_in_hex_and_decimal(self):
        data = png(tail=SECRET)[0]
        at = data.index(SECRET)
        for form in ("{:7x} {}", "{:7d} {}"):
            output = form.format(at, SECRET.decode()) + "\n" + form.format(12, "IHDR") + "\n"
            self.assertEqual([status for status, _ in statuses(data, ("output", "", output))], ["unexplained", "explained"], form)

    def test_zsteg_rows(self):
        output = ("b1,rgb,lsb,xy       .. file: OpenPGP Public Key\nb2,g,msb,xy         .. text: \"UUUUUUUUUUUU\"\n"
                  "b1,r,lsb,xy         .. text: \"meet me at the old harbour\"\nb1,b,lsb,xy         .. file: Zip archive data, at least v2.0 to extract\n")
        self.assertEqual([status for status, _ in statuses(png()[0], ("output", "", output))], ["inconclusive", "explained", "unexplained", "unexplained"])

    def test_text(self):
        for text, expected in (("CDEFGHIJSTUVWXYZcdefghijstuvwxyz", "JPEG decoding tables"), ("W5M0MpCehiHzreSzNTczkc9d", "XMP")):
            status, why = statuses(JPEG, ("text", "", text))[0]
            self.assertEqual(status, "explained")
            self.assertIn(expected, why)
        data = png()[0]
        self.assertEqual(statuses(data, ("text", "", "not in there at all"))[0][0], "inconclusive")
        short = data[2100:2103].decode("latin-1").encode("latin-1")
        self.assertEqual(explain(data, "x", [("offset", 2100, "")])["findings"][0].status, "explained", short)
        long_text = b"a readable sentence inside compressed data"
        planted = JPEG[:-1000] + long_text + JPEG[-1000:]
        self.assertEqual(statuses(planted, ("text", "", long_text.decode()))[0][0], "unexplained")

    def test_offset_outside_and_unknown_type(self):
        self.assertEqual(explain(ORDINARY["gif"], "x", [("offset", 10 ** 6, "")])["findings"][0].status, "inconclusive")
        self.assertEqual(explain(R.randbytes(900), "x", [("offset", 5, "")])["findings"][0].status, "inconclusive")


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv, stdin=b""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))), \
                patch("flagsift.cli.platform.system", return_value="Darwin"):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_folder_pipe_json_and_exit_codes(self):
        data, rows, _ = png(tail=SECRET)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cat.png").write_bytes(data)
            (root / "plain.png").write_bytes(png()[0])
            (root / "out").mkdir()
            (root / "out" / "29").write_bytes(rows)
            (root / "out" / "29.zlib").write_bytes(data[0x29:])
            before = sorted(path.name for path in root.rglob("*"))
            code, out, _ = self.run_cli("why", str(root / "cat.png"), str(root / "out"))
            self.assertEqual(code, 1)
            for expected in ("EXPLAINED     29", "DUPLICATE     29.zlib", f"{len(SECRET)} bytes at 0x", "--offset", "Compare: A black 8x8 PNG", "1 unexplained, 1 explained, 1 duplicate."):
                self.assertIn(expected, out)
            code, out, _ = self.run_cli("why", str(root / "plain.png"))
            self.assertEqual(code, 0)
            self.assertIn("Normal structure can still carry a hidden message", out)
            code, out, _ = self.run_cli("why", str(root / "cat.png"), "-", stdin=b"41 0x29 Zlib compressed data\nnonsense\n")
            self.assertIn("EXPLAINED     0x29", out)
            result = json.loads(self.run_cli("why", "--json", str(root / "cat.png"), "0x29")[1])
            self.assertEqual((result["findings"][0]["status"], result["accounted"]), ("explained", len(data) - len(SECRET)))
            self.assertEqual(self.run_cli("why", str(root / "cat.png"), "missing.bin")[0], 2)
            self.assertEqual(self.run_cli("why", str(root / "missing.png"))[0], 2)
            self.assertEqual(sorted(path.name for path in root.rglob("*")), before)

    def test_known_text_without_a_file(self):
        code, out, _ = self.run_cli("why", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(code, 0)
        self.assertIn("hash of nothing", out)
        self.assertIn("a ZIP archive", self.run_cli("why", "UEsDBBQAAAAIAA")[1])

    def test_terminal_control_characters_are_not_printed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "a.png")
            path.write_bytes(png(tail=b"\x1b[31mred")[0])
            self.assertNotIn("\x1b", self.run_cli("why", str(path), "--text", "\x1b[31mred")[1])


if __name__ == "__main__":
    unittest.main()
