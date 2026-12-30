"""Short notes, histories and documents are shown in the output."""

import base64
import io
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]
from flagsift.excerpts import excerpt, office_text, rank, shorten  # noqa: E402
from test_disks import make_fat, run  # noqa: E402
from test_real_lessons import run as run_folder  # noqa: E402


def office(parts):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        for name, text in parts.items():
            archive.writestr(name, text)
    return stream.getvalue()


WORD = office({"word/document.xml": "<w:p><w:r><w:t>The password is the &amp; name</w:t></w:r></w:p><w:p><w:r><w:t>flag{spl</w:t></w:r><w:r><w:t>it_by_f0rmat}</w:t></w:r></w:p>"})


class ExcerptTests(unittest.TestCase):
    def test_office_text(self):
        self.assertEqual(office_text(WORD), "The password is the & name\nflag{split_by_f0rmat}")
        sheet = office({"xl/sharedStrings.xml": "<si><t>Batch</t></si><si><t>Status</t></si>", "xl/worksheets/sheet1.xml": '<row><c t="s"><v>0</v></c><c><v>2704</v></c><c><v>7</v></c></row>'})
        self.assertEqual(office_text(sheet), "Batch\nStatus\n2704 7")
        for damaged in (b"", b"PK\x03\x04", WORD[:200], WORD[:-30]):
            office_text(damaged)

    def test_flag_split_by_formatting_is_found(self):
        code, out = run("a.docx", WORD)
        self.assertEqual(code, 0)
        self.assertIn("The password is the & name", out)
        self.assertIn("flag{split_by_f0rmat}", out)
        self.assertIn("document text", out)

    def test_notes_on_a_disk_are_shown_with_deleted_ones_first(self):
        image = make_fat({"TODO.TXT": b"1. hide the key", "OLD.TXT": b"meet me at the harbour", "KEY.TXT": base64.b64encode(b"no flag here, only a hint")}, deleted=("OLD.TXT", "KEY.TXT"))
        _, out = run("d.img", image)
        story = out.split("Worth reading:")[1]
        self.assertLess(story.index("meet me at the harbour"), story.index("1. hide the key"))
        self.assertIn("| " + base64.b64encode(b"no flag here, only a hint").decode()[:20], story)
        self.assertIn("Read the texts above", story)

    def test_what_stays_out(self):
        for name, data, what in (("LICENSE", b"MIT", "short text"), ("a.txt", b"x" * 9000, "readable text"), ("app.py", b"print()", "Python source code"), ("key.txt", b"aGVsbG8gdGhlcmU=", "encoded text"),
                                 ("d.img/etc/hosts", b"127.0.0.1", "short text")):
            self.assertEqual(excerpt(name, data, what), "", name)
        _, out = run_folder({"app.py": "import flask\n", "requirements.txt": "flask\n", "LICENSE": "MIT\n"})
        self.assertNotIn("Worth reading", out)

    def test_order_and_length(self):
        names = ["d/a.txt", "d/notes.txt", "d/[deleted] x.bin", "d/log.txt:secret"]
        self.assertEqual(set(sorted(names, key=rank)[:2]), {"d/[deleted] x.bin", "d/log.txt:secret"})
        rows, cut = shorten("word " * 400)
        self.assertEqual((len(rows), cut), (6, True))
        self.assertLessEqual(max(map(len, rows)), 110)
        self.assertEqual(shorten("a\n\nb"), (["a", "b"], False))

    def test_control_characters_are_not_printed(self):
        self.assertNotIn("\x1b", run_folder({"notes.txt": "hello \x1b[31mred there", "b.txt": "plain words here"})[1])


if __name__ == "__main__":
    unittest.main()
