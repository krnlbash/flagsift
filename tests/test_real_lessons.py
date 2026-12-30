"""Techniques and mistakes that the first real competition set brought up, with made-up data."""

import base64
import codecs
import contextlib
import io
import random
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift import archives  # noqa: E402
from flagsift.cli import main  # noqa: E402
from flagsift.flags import BASE45, _base45, decode_layers  # noqa: E402
from flagsift.recon import look  # noqa: E402
from flagsift.scan import scan_bytes  # noqa: E402
from unittest.mock import patch  # noqa: E402

FLAG = "flag{made_up_f0r_this}"


def base45(data):
    out = ""
    for at in range(0, len(data), 2):
        part = data[at:at + 2]
        value = int.from_bytes(part, "big")
        for _ in range(3 if len(part) == 2 else 2):
            out += BASE45[value % 45]
            value //= 45
    return out


def strong(data, extra=()):
    data = data.encode() if isinstance(data, str) else data
    return {row["text"]: row["method"] for row in scan_bytes(data, extra)["flags"] if row["confidence"] == "strong"}


def run(files, *options):
    with tempfile.TemporaryDirectory() as directory:
        for name, content in files.items():
            Path(directory, name).write_bytes(content if isinstance(content, bytes) else content.encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([directory, *options])
    return code, out.getvalue()


class DecodingTests(unittest.TestCase):
    def test_base45_and_ascii85(self):
        self.assertEqual(_base45("QED8WEX0"), b"ietf!")  # example from RFC 9285
        for data in (b"a", b"ab", b"hello there"):
            self.assertEqual(_base45(base45(data)), data)
        link = "https://a.example/x?session=" + base64.b64encode(base45(FLAG.encode()).encode()).decode() + "&ref=1"
        self.assertEqual(strong(link)[FLAG], "base64 > base45")
        self.assertEqual(strong(base64.a85encode(FLAG.encode()))[FLAG], "ascii85")

    def test_value_stored_as_utf16_in_a_binary(self):
        data = random.Random(1).randbytes(3000) + base64.a85encode(FLAG.encode()).decode().encode("utf-16-le") + b"\xff" * 50
        self.assertEqual(strong(data)[FLAG], "utf-16 > ascii85")

    def test_joined_character_codes(self):
        packed = base64.b64encode(FLAG.encode()).decode()
        macro = "s = " + " & ".join(f"Chr({ord(char)})" for char in packed[:6]) + f' & "{packed[6:]}"'
        self.assertEqual(strong(macro)[FLAG], "joined Chr() > base64")
        self.assertIn(FLAG, strong("eval(String.fromCharCode(" + ", ".join(str(ord(char)) for char in FLAG) + "))"))

    def test_data_split_over_host_names_in_a_log(self):
        packed = base64.b32encode(FLAG.encode()).decode().rstrip("=")
        lines = [f"10:0{number} query: {packed[at:at + 8]}.x.evil-example.com IN TXT" for number, at in enumerate(range(0, len(packed), 8))]
        noise = ["10:00 query: www.example.org IN A", "10:01 query: cdn.example.org IN A"]
        self.assertEqual(strong("\n".join(line for pair in zip(lines, noise * 9) for line in pair))[FLAG], "joined host names > base32")

    def test_zero_width_characters_inside_a_binary(self):
        bits = "".join(f"{byte:08b}" for byte in base64.b64encode(FLAG.encode()))
        data = b"%PDF\0\x10JFIF\xff\xfe\x80" + bits.replace("0", "\u200b").replace("1", "\u200c").encode()
        self.assertIn(FLAG, strong(data))

    def test_decoded_value_with_an_unknown_name(self):
        for name in ("BluRange", "uiuctf-2026"):
            text = name + "{an_0dd_name}"
            result = scan_bytes(b"x = " + base64.b64encode(text.encode()))
            self.assertEqual(result["flags"][0]["text"], text)
            self.assertIn(f"--flag-format {name}", " ".join(result["notes"]))
        for text in ("body{color:red}", "func main{}", "a{b}", "set{12345678}"):
            self.assertEqual(strong(base64.b64encode(text.encode())), {}, text)

    def test_line_that_already_looks_like_a_flag_is_not_shuffled(self):
        self.assertEqual(strong("BluRange{DECOY_NOT_THE_HANDOFF}\n"), {})  # its letters are not shuffled into a flag
        self.assertEqual(strong("body{color:red}\nmain{return;}\n"), {})

    def test_value_glued_to_a_name(self):
        text = "BluRange{gl00d_to_it}"
        self.assertIn(text, strong('{"TaskName": "Updater_' + base64.b64encode(text.encode()).decode() + '"}'))

    def test_ordinary_data_is_not_joined_into_something(self):
        chooser = random.Random(3)
        for _ in range(60):
            decode = decode_layers(chooser.randbytes(20000))
            self.assertEqual(decode["flags"], [])
        text = "\n".join(f"GET /{number} from host{number}.example.com and node{number * 7}.example.com" for number in range(300))
        self.assertEqual(strong(text), {})


class DecoyTests(unittest.TestCase):
    def test_names_that_give_themselves_away(self):
        for body in ("DECOY_NOT_THE_HANDOFF", "nice_try_but_no", "value_here", "???_but_not_forgotten", "[a-zA-Z0-9_]+", "u_got_tricked_l00k_d33per", "wr0ng_rabbit_h0le", "NOT_THIS_ONE_CHIEF", "this_is_not_the_flag"):
            self.assertEqual(strong(f"flag{{{body}}}"), {}, body)
        for body in ("knot_theory_rocks", "n0t_so_h4rd_after_all", "whatever_wrong_turn", "recoy_l1ne"):
            self.assertIn(f"flag{{{body}}}", strong(f"flag{{{body}}}"), body)

    def test_plain_flags_keep_the_directions(self):
        code, out = run({"a.txt": f"token {FLAG}\n"})
        self.assertEqual(code, 0)
        self.assertIn("in plain sight", out)
        self.assertIn("Start here:", out)
        _, out = run({"a.txt": "flag{one_of_them} and flag{an0ther_one}"})
        self.assertIn("More than one candidate", out)
        _, out = run({"a.txt": base64.b64encode(FLAG.encode())})
        self.assertNotIn("plain sight", out)


class DescriptionTests(unittest.TestCase):
    def test_files_that_were_read_in_part_are_never_called_the_same(self):
        one, two = bytes(5000) + b"a", bytes(5000) + b"b"
        with patch.object(archives, "MAX_MEMBER_BYTES", 4000):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("one.bin", one)
                archive.writestr("two.bin", two)
            _, out = run({"a.zip": stream.getvalue()})
        self.assertNotIn("the same as", out)

    def test_evidence_files_are_recognised(self):
        event = '{"EventID": 4720, "TimeCreated": "2026-01-01T00:00:00Z"}\n'
        for text, expected in (("Volatility 2.6 - Framework\nProfile: x\n", "Volatility"), ("Dump\n\nKey: HKLM\\SOFTWARE\\Run\nData: x\n", "registry"), (event * 4, "Windows event log"),
                               ("=== GPS DUMP ===\n" + "".join(f"Seen at 2026-05-06 1{n}:00:00 somewhere\n" for n in range(6)), "records with times")):
            view = look("a.txt", text.encode(), text)
            self.assertIn(expected, view["what"])
            self.assertEqual(view["category"], "forensics")

    def test_a_memo_is_not_an_email(self):
        memo = "+-----+\n| REPORT |\nTo: the analyst\nFrom: the boss\nSubject: an incident\nDate: today\n"
        self.assertNotIn("email", look("a.txt", memo.encode(), memo)["what"])

    def test_misleading_names(self):
        self.assertIn("the name says PNG", look("a.png", b"\xff\xd8\xff\xe0", None)["facts"][0])
        self.assertIn("changed signature", look("a.pdf", b"%PDF\0\x10JFIF\0\1\1" + bytes(20), None)["what"])
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("a.js", "x")
        self.assertIn("is really an archive", run({"banner.jpg": stream.getvalue()})[1])
        self.assertIn("shortcut", " ".join(look("a.lnk", b"L\0\0\0\x01\x14\x02\0" + bytes(90), None)["directions"]))
        self.assertEqual(codecs.decode("synt", "rot13"), "flag")


if __name__ == "__main__":
    unittest.main()
