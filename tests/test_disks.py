"""Disk images, email attachments, and AES or RC4 with a known key."""

import base64
import contextlib
import io
import lzma
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.cli import main  # noqa: E402
from flagsift.disks import BytesSource, RunSource, SparseSource, open_disk  # noqa: E402
from flagsift.keys import aes, attempts, rc4  # noqa: E402

FLAG = "flag{below_the_surface}"


def make_fat(files, deleted=(), clusters=5000):
    """A small FAT16 volume. Files longer than one cluster are stored in two separate pieces."""
    sector, fat_sectors, root = 512, 20, 64
    boot = bytearray(512)
    struct.pack_into("<HBHBHHBH", boot, 11, sector, 1, 1, 1, root, 0, 0xF8, fat_sectors)
    struct.pack_into("<I", boot, 32, 1 + fat_sectors + root // 16 + clusters)
    boot[510:] = b"\x55\xaa"
    fat, area, entries, following = bytearray(fat_sectors * sector), bytearray(clusters * sector), b"", 2
    for name, content in files.items():
        count = max(1, -(-len(content) // sector))
        gap = 0 if name in deleted else 3
        chain = [following + number + (gap if number >= count // 2 and count > 1 else 0) for number in range(count)]
        following = chain[-1] + 1
        for number, cluster in enumerate(chain):
            area[(cluster - 2) * sector:(cluster - 1) * sector] = content[number * sector:(number + 1) * sector].ljust(sector, b"\0")
            struct.pack_into("<H", fat, 2 * cluster, 0 if name in deleted else chain[number + 1] if number + 1 < count else 0xFFFF)
        base, _, ending = name.partition(".")
        first = b"\xe5" + base.encode()[1:] if name in deleted else base.encode()
        entries += first.ljust(8) + ending.encode().ljust(3) + bytes([0x20]) + bytes(14) + struct.pack("<HI", chain[0], len(content))
    return bytes(boot) + bytes(fat) + entries.ljust(root * 32, b"\0") + bytes(area)


def with_table(volume, start=2048):
    table = bytearray(512)
    struct.pack_into("<B3xB3xII", table, 446, 0, 6, start, len(volume) // 512)
    table[510:] = b"\x55\xaa"
    return bytes(table) + bytes((start - 1) * 512) + volume


def listing(data):
    disk = open_disk(BytesSource(data))
    return {item.path: (item.deleted, item.source.read(0, item.source.size)) for _, files in disk.volumes for item in files} if disk else None


def run(name, data, *options):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory, name)
        path.write_bytes(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([str(path), *options])
        assert os.listdir(directory) == [name]
    return code, out.getvalue()


class DiskTests(unittest.TestCase):
    big = random.Random(1).randbytes(3000)

    def test_fat_files_in_pieces_and_deleted(self):
        image = make_fat({"NOTE.TXT": b"hello", "BIG.BIN": self.big, "GONE.TXT": self.big[:1200]}, deleted=("GONE.TXT",))
        expected = {"NOTE.TXT": (False, b"hello"), "BIG.BIN": (False, self.big), "_ONE.TXT": (True, self.big[:1200])}
        self.assertEqual(listing(image), expected)
        self.assertEqual(listing(with_table(image)), expected)

    def test_flag_in_a_deleted_file_of_a_compressed_partitioned_image(self):
        inner = with_table(make_fat({"A.TXT": b"nothing", "KEY.TXT": base64.b64encode(FLAG.encode())}, deleted=("KEY.TXT",)))
        for name, data in (("d.img", inner), ("d.img.xz", lzma.compress(inner)), ("big.img.xz", lzma.compress(inner + bytes(40 << 20)))):
            code, out = run(name, data)
            self.assertEqual(code, 0, name)
            self.assertIn("[deleted] _EY.TXT", out, name)
            self.assertIn("disk image, FAT", out, name)
            self.assertIn(f"FLAG   {FLAG}", out, name)

    def test_disk_inside_a_disk(self):
        inner = make_fat({"KEY.TXT": FLAG.encode()})
        self.assertIn(FLAG, run("d.img", make_fat({"IN.VHD": inner}, clusters=9000))[1])

    def test_large_image_is_read_piece_by_piece(self):
        image = with_table(make_fat({"KEY.TXT": FLAG.encode()}), start=6000) + bytes(1 << 20)
        code, out = run("d.img", image, "--max-file-mib", "1")
        self.assertEqual(code, 0)
        self.assertIn(FLAG, out)

    def test_sparse_and_run_sources(self):
        data = bytes(200_000) + self.big + bytes(500_000) + b"end"
        source = SparseSource(lzma.compress(data), "xz")
        self.assertEqual((source.size, source.complete), (len(data), True))
        for at, count in ((0, 10), (199_990, 3100), (len(data) - 5, 99), (len(data), 4), (0, len(data))):
            self.assertEqual(source.read(at, count), data[at:at + count])
        pieces = RunSource(BytesSource(b"0123456789"), [(3, 7), (2, None), (4, 0)], 8)
        self.assertEqual(pieces.read(0, 99), b"789\0\0" + b"012")
        self.assertEqual(pieces.read(2, 4), b"9\0\0" + b"0")

    def test_damaged_images_never_raise(self):
        chooser = random.Random(2)
        image = make_fat({"NOTE.TXT": b"hello", "BIG.BIN": self.big})
        ext = bytearray(8192)
        struct.pack_into("<II", ext, 1024, 100, 100)
        struct.pack_into("<IIIIII", ext, 1024 + 20, 0, 1, 1, 8192, 8192, 64)
        ext[1024 + 56:1024 + 58] = b"\x53\xef"
        ntfs = bytearray(20000)
        ntfs[3:11], ntfs[510:512] = b"NTFS    ", b"\x55\xaa"
        struct.pack_into("<HB", ntfs, 11, 512, 8)
        struct.pack_into("<Qxxxxxxxxb", ntfs, 48, 1, -10)
        for sample in (image, with_table(image, 8), bytes(ext), bytes(ntfs)):
            for _ in range(80):
                data = bytearray(sample[:chooser.randrange(600, len(sample) + 1)])
                for _ in range(6):
                    data[chooser.randrange(min(len(data), 16000))] = chooser.randrange(256)
                listing(bytes(data))

    @unittest.skipUnless(sys.platform == "linux" and (shutil.which("mke2fs") or os.path.exists("/usr/sbin/mke2fs")), "needs mke2fs")
    def test_real_ext_file_systems(self):
        tool = shutil.which("mke2fs") or "/usr/sbin/mke2fs"
        with tempfile.TemporaryDirectory() as directory:
            tree = Path(directory, "tree")
            (tree / "a/b").mkdir(parents=True)
            (tree / "a/b/big").write_bytes(random.Random(3).randbytes(2_000_000))
            with open(tree / "a/hole", "wb") as stream:
                stream.seek(3_000_000)
                stream.write(b"end")
            for number in range(200):
                (tree / f"a/file{number}").write_text(str(number))
            want = {path.relative_to(tree).as_posix(): path.read_bytes() for path in tree.rglob("*") if path.is_file()}
            for options in (("-t", "ext2", "-b", "1024"), ("-t", "ext4", "-b", "4096"), ("-t", "ext4", "-O", "64bit,metadata_csum")):
                image = Path(directory, "image")
                image.write_bytes(b"")
                os.truncate(image, 24 << 20)
                subprocess.run([tool, "-q", "-F", *options, "-d", str(tree), str(image)], check=True, capture_output=True)
                self.assertEqual({path: content for path, (gone, content) in listing(image.read_bytes()).items() if not gone}, want, options)


class MailTests(unittest.TestCase):
    def test_attachments_are_opened(self):
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = "a@example.com", "b@example.com", "invoice"
        message.set_content("See the attached file.")
        message.add_attachment(make_fat({"KEY.TXT": FLAG.encode()}), maintype="application", subtype="octet-stream", filename="../disk.img")
        _, out = run("mail.eml", message.as_bytes())
        self.assertIn("email message, 1 attachment", out)
        self.assertIn(FLAG, out)
        self.assertNotIn("..", out.split("Challenge:")[0])


class KeyTests(unittest.TestCase):
    def test_published_values(self):
        value = bytes.fromhex
        for size, block in ((16, "69c4e0d86a7b0430d8cdb78070b4c55a"), (24, "dda97ca4864cdfe06eaf70a0ec0d7191"), (32, "8ea2b7ca516745bfeafc49904b496089")):  # FIPS 197
            self.assertEqual(aes(value(block), bytes(range(size)), "ecb").hex(), "00112233445566778899aabbccddeeff")
        key = value("2b7e151628aed2a6abf7158809cf4f3c")  # NIST SP 800-38A
        self.assertEqual(aes(value("874d6191b620e3261bef6864990db6ce"), key, "ctr", value("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")).hex(), "6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(aes(value("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"), key, "cbc", bytes(range(16))).hex(),
                         "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
        self.assertEqual(rc4(b"Plaintext", b"Key").hex(), "bbf316e8d940af0ad3")

    def test_key_from_the_command_line(self):
        secret = rc4(FLAG.encode(), b"lantern")
        text = "note: " + base64.b64encode(secret).decode()
        self.assertIn("rc4, key lantern", run("a.txt", text.encode(), "--key", "lantern")[1])
        self.assertNotIn(FLAG, run("a.txt", text.encode(), "--key", "lanterns")[1])

    def test_wrong_keys_give_nothing(self):
        chooser = random.Random(5)
        found = sum(len(list(attempts(chooser.randbytes(48), [chooser.randbytes(16).hex(), "sixteen byte key"], [chooser.randbytes(16).hex()]))) for _ in range(150))
        self.assertEqual(found, 0)


if __name__ == "__main__":
    unittest.main()
