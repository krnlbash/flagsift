import base64
import codecs
import contextlib
import gzip
import io
import json
import math
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

from flagsift import flags, members, rsa
from flagsift.cli import main
from flagsift.crypto import rsa_parameters
from flagsift.flags import decode_layers, flag_name, inspect_flags, search_flags
from flagsift.images import _pack, _unfilter, inspect_jpeg, inspect_png_content
from flagsift.members import search_members
from flagsift.priority import rank_check
from flagsift.report import Report
from flagsift.reuse import load_report
from flagsift.rsa import integer_root, probable_prime, solve_rsa

ROOT = Path(__file__).resolve().parents[1]
DEMO = runpy.run_path(str(ROOT / "examples/make_practice.py"))
png, archive, jpeg = DEMO["png"], DEMO["archive"], DEMO["jpeg"]
FLAG = b"picoCTF{layers_1n_layers}"


def texts(rows, confidence="strong"):
    return [row["text"] for row in rows if row["confidence"] == confidence]


class FlagSearchTests(unittest.TestCase):
    def assertFound(self, data, method, offset):
        row = next(row for row in search_flags(data) if row["method"] == method)
        self.assertEqual((row["text"], row["offset"], row["confidence"]), (FLAG.decode(), offset, "strong"))
        return row

    def test_transforms_report_method_and_original_offset(self):
        pad = b"\x01\x02\x03"
        self.assertFound(pad + FLAG + pad, "plain", 3)
        self.assertFound(pad + FLAG[::-1] + pad, "reversed", 3)
        self.assertFound(pad + codecs.encode(FLAG.decode(), "rot13").encode() + pad, "caesar", 3)
        self.assertFound(pad + FLAG.translate(flags.ROT47) + pad, "rot47", 3)
        for prefix in (b"", b"a", b"ab", b"abc"):
            self.assertFound(prefix + FLAG.decode().encode("utf-16le"), "utf-16", len(prefix))
        for key in (1, 0x42, 0x5a, 0xff):
            with self.subTest(key=key):
                hidden = bytes(b ^ key for b in b" : " + FLAG + b" ;")
                self.assertEqual(self.assertFound(hidden, "xor", 3)["key"], f"0x{key:02x}")

    def test_zero_padding_does_not_extend_xor_names(self):
        # Compiled programs surround constants with zero bytes; 0 ^ 0x33 is "3".
        data = bytes(16) + bytes(b ^ 0x33 for b in FLAG) + bytes(16)
        self.assertEqual([(r["text"], r["offset"]) for r in search_flags(data)], [(FLAG.decode(), 16)])

    def test_exact_format_trims_xor_neighbours(self):
        hidden = bytes(b ^ 0x42 for b in b"XY" + FLAG)
        self.assertEqual(texts(search_flags(hidden)), ["XYpicoCTF{layers_1n_layers}"])
        self.assertEqual(texts(search_flags(hidden, ("picoCTF",))), [FLAG.decode()])

    def test_every_caesar_shift(self):
        for amount in range(1, 26):
            shifted = flags._shift(FLAG.decode(), amount).encode()
            self.assertIn(FLAG.decode(), texts(search_flags(shifted)), amount)

    def test_custom_format_and_validation(self):
        self.assertEqual(search_flags(b"DH{custom_value}"), [])
        self.assertEqual(texts(search_flags(b"DH{custom_value}", ("DH",))), ["DH{custom_value}"])
        self.assertEqual([flag_name(v) for v in ("DH", "DH{", "DH{...}")], ["DH"] * 3)
        for value in ("", "a", "a b", "x" * 33, "{", "fl\nag", "é1"):
            with self.assertRaises(ValueError):
                flag_name(value)

    def test_code_and_placeholders_are_not_strong(self):
        code = b"for{i} h1{color:red} try{run()} x=flag[index1] {flag: 1} submit flag{...}"
        self.assertEqual(texts(search_flags(code)), [])
        self.assertEqual(texts(search_flags(code), "weak"), ["flag{...}"])

    def test_limits_are_disclosed(self):
        many = b" ".join(b"flag{number_%d}" % i for i in range(50))
        status, data, notes = inspect_flags(many)
        self.assertEqual((status, len(data["flags"]), data["flags_seen"]), ("partial", 20, 50))
        self.assertIn("20 of 50", notes[0])
        with patch.object(flags, "MAX_TRANSFORM_BYTES", 8):
            self.assertTrue(any("Transformed searches" in note for note in inspect_flags(b"x" * 64)[2]))
        self.assertEqual(inspect_flags(b"")[0], "no_match")


class DecodingTests(unittest.TestCase):
    def test_chain_steps(self):
        value = gzip.compress(base64.b64encode(FLAG).hex().encode(), mtime=0)
        result = decode_layers(b"payload " + base64.b64encode(value) + b"\n")
        self.assertEqual(result["flags"][0]["method"], "base64 > gzip > hex > base64")
        self.assertEqual(result["flags"][0]["offset"], 8)
        self.assertTrue(result["chains"][0]["flag_found"])

    def test_individual_encodings(self):
        cases = {"binary": " ".join(f"{b:08b}" for b in FLAG), "decimal": " ".join(map(str, FLAG)), "hex": FLAG.hex(" "),
                 "url": "".join(f"%{b:02x}" for b in FLAG), "base32": base64.b32encode(FLAG).decode(),
                 "base64": base64.b64encode(FLAG).decode().rstrip("="), "ascii85": base64.a85encode(FLAG, adobe=True).decode()}
        for method, text in cases.items():
            with self.subTest(method=method):
                self.assertIn(method, [row["method"] for row in decode_layers(text.encode())["flags"]])

    def test_decompression_is_bounded(self):
        bomb = gzip.compress(bytes(20 * 1024 * 1024), mtime=0)
        self.assertEqual([len(out) for _, out in flags._inflate(bomb)], [flags.MAX_LAYER_BYTES])
        decode_layers(bomb)

    def test_node_limit_and_damaged_streams(self):
        with patch.object(flags, "MAX_NODES", 1):
            self.assertTrue(decode_layers(base64.b64encode(base64.b64encode(b"readable text here")))["limits_reached"])
        for data in (b"\x1f\x8b\x08broken", b"\x78\x9cxx", b"BZh9xx", b"\xfd7zXZ\x00xx"):
            self.assertEqual(decode_layers(data)["flags"], [])

    def test_decoded_key_and_json_previews_stay_suppressed(self):
        for secret in (b"-----BEGIN RSA PRIVATE KEY-----\nSENTINEL_BODY\n", b'{"d": "SENTINEL_BODY"}'):
            encoded = base64.b64encode(base64.b64encode(secret))
            result = decode_layers(encoded)
            self.assertTrue(result["chains"])
            self.assertNotIn("SENTINEL_BODY", json.dumps(result))


class RSATests(unittest.TestCase):
    message = int.from_bytes(FLAG, "big")

    def solve(self, n, e):
        return solve_rsa(n, e, pow(self.message, e, n))

    def test_primitives(self):
        for value in (0, 1, 7, 8, 9, 26, 27, 28, 10 ** 60 - 1, 10 ** 60):
            root = integer_root(value, 3)
            self.assertTrue(root ** 3 <= value < (root + 1) ** 3)
        self.assertEqual([n for n in range(60) if probable_prime(n)], [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59])
        self.assertFalse(probable_prime(3215031751))

    def test_weaknesses_recover_plaintext(self):
        p, q, near = DEMO["P"], DEMO["Q"], (DEMO["NEAR_P"], DEMO["NEAR_Q"])
        cases = {"small-exponent root (k=0)": (p * q, 3), "Fermat close primes": (near[0] * near[1], 65537),
                 "prime modulus": (p, 65537), "trial division": (p * 65537, 257)}
        for method, (n, e) in cases.items():
            with self.subTest(method=method):
                status, data, _ = self.solve(n, e)
                self.assertEqual((status, data["method"]), ("complete", method))
                self.assertEqual(data["plaintext"]["text"], FLAG.decode())
                self.assertEqual(texts(data["flags"]), [FLAG.decode()])

    def test_square_modulus_and_small_private_exponent(self):
        self.assertEqual(self.solve(DEMO["P"] ** 2, 65537)[1]["plaintext"]["text"], FLAG.decode())
        p, q, d = DEMO["P"], DEMO["Q"], (1 << 127) - 1
        phi = (p - 1) * (q - 1)
        self.assertEqual(math.gcd(d, phi), 1)
        status, data, _ = self.solve(p * q, pow(d, -1, phi))
        self.assertEqual((status, data["method"]), ("complete", "Wiener small private exponent"))
        self.assertEqual(data["plaintext"]["text"], FLAG.decode())

    def test_failures_are_not_overstated(self):
        self.assertEqual(solve_rsa(None, 3, 5)[0], "not_applicable")
        self.assertEqual(solve_rsa(1 << 9000, 3, 5)[0], "unsupported")
        status, data, notes = solve_rsa(11 * 31, 5, 7)  # e divides phi
        self.assertEqual((status, data["factors"], data["plaintext"]), ("complete", ["11", "31"], None))
        self.assertIn("no inverse", notes[0])
        with patch.object(rsa, "TIME_LIMIT", -1):
            status, data, notes = solve_rsa(DEMO["P"] * DEMO["Q"], 65537, 5)
        self.assertEqual((status, data["method"]), ("partial", None))
        self.assertIn("Stopped", notes[-1])

    def test_parameter_labels(self):
        found = rsa_parameters(b"N = 0xFF\nExponent: 3\nciphertext = 8\n")["parameters"]
        self.assertEqual({key: row["decimal"] for key, row in found.items()}, {"n": "255", "e": "3", "c": "8"})


class ImageTests(unittest.TestCase):
    def test_low_bits_text_and_control(self):
        status, data, _ = inspect_png_content(png(FLAG))
        self.assertEqual((status, texts(data["flags"])), ("complete", [FLAG.decode()]))
        self.assertIn("rgb bit 0 msb-first", data["flags"][0]["method"])
        self.assertEqual(texts(inspect_png_content(png(text=FLAG))[1]["flags"]), [FLAG.decode()])
        status, data, _ = inspect_png_content(png())
        self.assertEqual((status, data["low_bits"]["findings"]), ("no_match", []))

    def test_unfilter_reverses_every_filter(self):
        stride, step = 12, 3
        rows = [bytes((x * 7 + y * 31) & 255 for x in range(stride)) for y in range(5)]
        raw, previous = b"", bytes(stride)
        for kind, row in enumerate(rows):
            raw += bytes([kind])
            for i in range(stride):
                a, b, c = (row[i - step], previous[i], previous[i - step]) if i >= step else (0, previous[i], 0)
                p = a + b - c
                paeth = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2]
                raw += bytes([(row[i] - (0, a, b, (a + b) // 2, paeth)[kind]) & 255])
            previous = row
        self.assertEqual(_unfilter(raw, stride, step), b"".join(rows))
        self.assertEqual(_pack(bytes((0, 1, 0, 0, 0, 0, 0, 1)), 0), b"A")

    def test_damaged_and_unsupported_png(self):
        image = png(FLAG)
        for size in range(0, len(image), 7):
            inspect_png_content(image[:size])
        changed = bytearray(image); changed[24] = 16  # bit depth
        status, data, notes = inspect_png_content(bytes(changed))
        self.assertEqual((status, data["low_bits"]["inspected"]), ("partial", False))
        self.assertIn("8-bit", notes[0])

    def test_jpeg_structure_comment_and_tail(self):
        scan = b"\xff\xda\x00\x02" + b"\x12\xff\x00\x34\xff\xd0\x56"
        data = jpeg(b"hello")[:-2] + scan + b"\xff\xd9"
        result = inspect_jpeg(data + b"TAIL")
        self.assertEqual((result["trailing_offset"], result["trailing_bytes"]), (len(data), 4))
        self.assertEqual(result["comments"][0]["text"], "hello")
        self.assertFalse(inspect_jpeg(data[:-2])["eoi_reached"])
        # An embedded thumbnail's end marker must not end the outer image.
        thumbnail = b"\xff\xd8\xff\xe1\x00\x08\xff\xd8\xff\xd9\x00\x00\xff\xd9"
        self.assertEqual(inspect_jpeg(thumbnail)["trailing_bytes"], 0)
        for damaged in (b"", b"\xff\xd8\x00", b"\xff\xd8\xff\xe0\x00", b"\xff\xd8\xff\xe0\xff\xff"):
            with self.assertRaises(ValueError):
                inspect_jpeg(damaged)


class MemberTests(unittest.TestCase):
    def test_nested_and_displaced_members(self):
        inner = archive([("flag.txt", FLAG)])
        status, data, _ = search_members(b"\xff" * 9 + archive([("inner.zip", inner)]) + b"tail")
        self.assertEqual((status, texts(data["flags"])), ("complete", [FLAG.decode()]))
        self.assertEqual(data["flags"][0]["member"], "inner.zip > flag.txt")

    def test_encrypted_and_damaged_members_are_counted(self):
        data = bytearray(archive([("flag.txt", FLAG)]))
        locked = bytearray(data); locked[locked.rfind(b"PK\x01\x02") + 8] |= 1
        status, result, notes = search_members(bytes(locked))
        self.assertEqual((status, result["encrypted_members"], result["flags"]), ("partial", 1, []))
        self.assertIn("no password", notes[0])
        data[40:44] = b"\xff" * 4
        self.assertEqual(search_members(bytes(data))[1]["members"][0]["status"], "unreadable")
        self.assertEqual(search_members(b"no archive")[0], "not_applicable")

    def test_size_and_count_limits(self):
        with patch.object(members, "MAX_MEMBER_BYTES", 1000):
            status, data, notes = search_members(archive([("big", bytes(50000))]))
        self.assertEqual((status, data["members"][0]["bytes"], data["members"][0]["status"]), ("partial", 1000, "truncated"))
        with patch.object(members, "MAX_MEMBERS", 3):
            data = search_members(archive([(f"{i}", b"x") for i in range(9)]))
        self.assertEqual((data[1]["members_seen"], data[0]), (3, "partial"))


class ReportingTests(unittest.TestCase):
    def test_candidates_are_ranked_highlighted_and_sanitized(self):
        report = Report("crypto", {"kind": "file"}, {})
        report.observation("file_snapshot", {})
        row = {"text": "flag{abc}\u202e```", "method": "plain", "offset": 1, "confidence": "strong"}
        check = report.add("C005", "Flags", "complete", {"flags": [row]}, refs=["E001"])
        self.assertEqual(rank_check(check), {"id": "C005", "band": "reported_lead", "reasons": ["flag_candidate_reported"]})
        markdown = report.markdown()
        self.assertIn("## Flag candidates", markdown)
        self.assertNotIn("\u202e", markdown)
        self.assertIn("````", markdown)
        weak = {**check, "data": {"flags": [{**row, "confidence": "weak"}]}}
        self.assertEqual(rank_check(weak)["band"], "context")

    def test_private_key_capture_and_json_inputs_are_not_searched(self):
        capture = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, len(FLAG), len(FLAG)) + FLAG
        inputs = {"key.txt": b"-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----\n" + FLAG,
                  "data.json": b'{"note": "' + FLAG + b'"}', "net.pcap": capture}
        for name, data in inputs.items():
            for category in ("crypto", "forensics"):
                with self.subTest(name=name, category=category), tempfile.TemporaryDirectory() as directory:
                    source, output = Path(directory) / name, Path(directory) / "run"
                    source.write_bytes(data)
                    with contextlib.redirect_stdout(io.StringIO()) as printed:
                        self.assertEqual(main(["triage", str(source), "--category", category, "--deep", "--out", str(output)]), 0)
                    report = load_report(output / "report.json").document
                    self.assertEqual(next(c for c in report["checks"] if c["id"] == "C005")["status"], "skipped")
                    self.assertNotIn("Possible flag", printed.getvalue())

    def test_member_search_is_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "a.zip"
            source.write_bytes(archive([("flag.txt", FLAG)]))
            for number, options in enumerate(([], ["--deep"])):
                output = Path(directory) / f"run{number}"
                with contextlib.redirect_stdout(io.StringIO()) as printed:
                    main(["triage", str(source), "--out", str(output), *options])
                self.assertEqual("Possible flag" in printed.getvalue(), bool(options))
                self.assertEqual(load_report(output / "report.json").document["limits"]["zip_member_search"], bool(options))

    def test_practice_set_finds_every_flag_and_no_control(self):
        result = DEMO["evaluate"]()
        self.assertEqual([row["name"] for row in result["cases"] if row["flag_expected"] != row["flag_found"]], [])
        self.assertEqual(result["controls_with_candidates"], 0)
        saved = json.loads((ROOT / "examples/practice-results.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["cases"], json.loads(json.dumps(result["cases"])))


if __name__ == "__main__":
    unittest.main()
