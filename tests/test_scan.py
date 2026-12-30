import contextlib
import io
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from flagsift import ciphers
from flagsift.cli import main
from flagsift.english import letters, score
from flagsift.scan import scan_bytes

FLAG = "picoCTF{m4ny_l4y3rs_d33p}"
PROSE = ("The harbour was quiet when the first boats came back with the morning tide. Nobody on the wall spoke, "
         "because everyone could see that one of them was missing. An old man counted the masts twice and then sat "
         "down on a coil of rope. He had taught half of those sailors how to read the wind. ")


def shift_letters(text, amounts):
    out, index = [], 0
    for char in text:
        if char.isalpha():
            base = 65 if char.isupper() else 97
            char = chr(base + (ord(char) - base + amounts[index % len(amounts)]) % 26)
            index += 1
        out.append(char)
    return "".join(out)


def vigenere(text, key):
    return shift_letters(text, [ord(char) - 97 for char in key])


def swap(text, table):
    return "".join(table.get(char.lower(), char).upper() if char.isupper() else table.get(char, char) for char in text)


def strong(rows):
    return [row["text"] for row in rows if row["confidence"] == "strong"]


def scan(data, **options):
    return strong(scan_bytes(data if isinstance(data, bytes) else data.encode(), **options)["flags"])


class CipherTests(unittest.TestCase):
    def test_short_vigenere_uses_the_flag_name(self):
        self.assertEqual(scan(vigenere("the flag: " + FLAG, "key")), [FLAG])
        self.assertEqual(scan(vigenere(FLAG, "lemon")), [FLAG])

    def test_unproven_vigenere_key_is_only_a_weak_candidate(self):
        rows = ciphers.vigenere_crib(vigenere(FLAG, "orange"))
        self.assertEqual([(row["text"], row["confidence"]) for row in rows], [(FLAG, "weak")])

    def test_long_vigenere_needs_no_known_name(self):
        for key in ("lemon", "cryptography"):
            with self.subTest(key=key):
                self.assertEqual(scan(vigenere(PROSE + FLAG, key)), [FLAG])
        rows = ciphers.vigenere_statistics(vigenere(PROSE, "lemon"))
        self.assertEqual((rows[0]["text"], rows[0]["decoded"]), (PROSE, True))

    def test_substitution(self):
        alphabet = "abcdefghijklmnopqrstuvwxyz"
        for seed in range(3):
            table = dict(zip(alphabet, random.Random(seed).sample(alphabet, 26)))
            with self.subTest(seed=seed):
                self.assertEqual(scan(swap(PROSE + FLAG, table)), [FLAG])

    def test_substitution_with_little_support_is_not_called_likely(self):
        table = dict(zip("abcdefghijklmnopqrstuvwxyz", random.Random(9).sample("abcdefghijklmnopqrstuvwxyz", 26)))
        flag = "picoCTF{jazzy_quokka_vex}"  # letters that the prose hardly contains
        self.assertEqual(scan(swap(PROSE + flag, table)), [])

    def test_affine_atbash_and_transpositions(self):
        table = {chr(97 + v): chr(97 + (5 * v + 8) % 26) for v in range(26)}
        self.assertEqual(scan(swap(FLAG, table)), [FLAG])
        atbash = {chr(97 + v): chr(122 - v) for v in range(26)}
        rows = ciphers.affine(swap(FLAG, atbash))
        self.assertEqual((rows[0]["text"], rows[0]["method"]), (FLAG, "atbash"))
        rails = [[], [], []]
        for index, char in enumerate(FLAG):
            rails[min(index % 4, 4 - index % 4)].append(char)
        self.assertEqual(scan("".join(map("".join, rails))), [FLAG])
        self.assertEqual(scan("".join(FLAG[start::5] for start in range(5))), [FLAG])

    def test_repeating_xor(self):
        for key in (b"ab", b"\x13\x37\xba", b"secret", b"s3cr3t!!"):
            with self.subTest(key=key):
                self.assertEqual(scan(ciphers.xor(FLAG.encode(), key)), [FLAG])
                self.assertEqual(scan(ciphers.xor(FLAG.encode(), key).hex()), [FLAG])
        long_key = bytes(range(130, 154))
        self.assertEqual(scan(ciphers.xor((PROSE + FLAG).encode(), long_key)), [FLAG])
        noise = random.Random(1).randbytes(5001)
        self.assertEqual(scan(noise + ciphers.xor(FLAG.encode(), b"key") + noise), [FLAG])

    def test_xor_keeps_a_longer_event_name(self):
        data = ciphers.xor((PROSE + "springCTF{t1de_t4ble}").encode(), b"tide")
        self.assertEqual(scan(data), ["springCTF{t1de_t4ble}"])
        self.assertEqual(scan(ciphers.xor(b"xxpicoCTF{t1de_t4ble}", b"tide"), extra=("picoCTF",)), ["picoCTF{t1de_t4ble}"])

    def test_constant_runs_do_not_become_xor_flags(self):
        for filler in (0, 65, 255):
            data = b"\x01\x99" + ciphers.xor(b"HTB{", b"ShTB") + bytes([filler]) * 300
            self.assertEqual(ciphers.xor_crib(data), [])

    def test_supplied_key(self):
        cipher = vigenere(FLAG, "platypus")
        self.assertEqual(scan(cipher), [])
        self.assertEqual(scan(cipher, keys=("platypus",)), [FLAG])
        data = ciphers.xor(FLAG.encode(), b"a much longer key than the name")
        self.assertEqual(scan(data, keys=("a much longer key than the name",)), [FLAG])
        self.assertEqual(scan(data, keys=(b"a much longer key than the name".hex(),)), [FLAG])

    def test_ordinary_text_and_noise_are_left_alone(self):
        self.assertEqual(scan_bytes(PROSE.encode())["flags"], [])
        self.assertEqual(scan_bytes(PROSE.encode())["decoded"], [])
        chooser = random.Random(5)
        self.assertEqual(ciphers.substitution("".join(chooser.sample(PROSE, len(PROSE))), seconds=2), [])
        for size in [30, 100, 400, 2000] * 15:
            self.assertEqual(scan(chooser.randbytes(size)), [])

    def test_english_score_separates_prose_from_noise(self):
        chooser = random.Random(2)
        self.assertGreater(score(letters(PROSE)), 47)
        self.assertLess(score([chooser.randrange(26) for _ in range(500)]), 30)
        self.assertEqual(score([]), 0)


class CodeTests(unittest.TestCase):
    def test_morse_numbers_and_bacon(self):
        codes = {char: code for code, char in ciphers.MORSE.items()}
        message = " / ".join(" ".join(codes[char] for char in word) for word in ("THE", "FLAG", "IS", "HERE"))
        self.assertEqual(ciphers.morse(message), "THE FLAG IS HERE")
        self.assertIsNone(ciphers.morse("------------"[:4]))
        self.assertEqual(scan("16 9 3 15 3 20 6 { 20 8 5 14 21 13 2 5 18 19 }"), ["PICOCTF{THENUMBERS}"])
        self.assertIsNone(ciphers.letter_numbers("192 168 0 1 10 20 30"))
        marks = "".join(f"{ord(char) - 65:05b}" for char in "THETREASUREISHERE").replace("0", "A").replace("1", "B")
        self.assertEqual(ciphers.bacon(marks), "THETREASUREISHERE")

    def test_unusual_digits_and_code_do_not_confuse_the_solvers(self):
        self.assertIsNone(ciphers.letter_numbers("1 2 3 4 5 6 \u00b2 \u0663"))
        code = "return RQV{'fetch'/Inner.vl'}\nurl = '%7Bx%7D%2F' + name{path/to:'item'}\n" * 5
        self.assertEqual(scan(code), [])

    def test_brainfuck_is_interpreted_with_limits(self):
        program = "".join("+" * byte + ".>" for byte in FLAG.encode())
        self.assertEqual(scan(program), [FLAG])
        self.assertIsNone(ciphers.brainfuck("+[]." + "+" * 30, steps=1000))
        self.assertIsNone(ciphers.brainfuck("+" * 30 + ".]"))

    def test_hidden_text(self):
        bits = "".join(f"{byte:08b}" for byte in FLAG.encode())
        invisible = bits.replace("0", "\u200b").replace("1", "\u200c")
        self.assertEqual(scan("Nothing to see" + invisible + " here."), [FLAG])
        self.assertEqual(scan("\n".join("word" + bits[i:i + 8].replace("0", " ").replace("1", "\t") for i in range(0, len(bits), 8))), [FLAG])
        self.assertEqual(scan(bits.replace("0", "\u2003").replace("1", " ")), [FLAG])


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv, stdin=b""):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin))):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_file_is_the_default_command_and_works_on_any_system(self):
        with tempfile.TemporaryDirectory() as directory, patch("flagsift.cli.platform.system", return_value="Darwin"):
            path = Path(directory) / "task.txt"
            path.write_text(vigenere(FLAG, "key"))
            code, out, _ = self.run_cli(str(path))
            self.assertEqual(code, 0)
            self.assertIn(FLAG, out)
            self.assertIn("vigenere key=key", out)
            self.assertEqual(os.listdir(directory), ["task.txt"])

    def test_text_standard_input_and_json(self):
        self.assertIn(FLAG, self.run_cli("--text", FLAG[::-1])[1])
        self.assertIn(FLAG, self.run_cli("-", stdin=FLAG.encode())[1])
        code, out, _ = self.run_cli("--json", "--text", FLAG)
        self.assertEqual((code, json.loads(out)["results"][0]["flags"][0]["text"]), (0, FLAG))

    def test_folder_is_described_as_one_challenge(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sub").mkdir()
            (root / "sub" / "a.txt").write_text(FLAG)
            (root / "b.txt").write_text("nothing here")
            code, out, _ = self.run_cli(directory)
            self.assertEqual(code, 0)
            self.assertIn(f"in {os.path.join('sub', 'a.txt')}, found by: plain", out)
            self.assertIn("b.txt", out)
            self.assertIn("2 files scanned, 1 with a likely flag", out)

    def test_exit_codes_and_next_steps(self):
        code, out, _ = self.run_cli("--text", "just some words")
        self.assertEqual(code, 1)
        self.assertIn("No flag found yet.", out)
        self.assertIn("Start here:", out)
        code, _, err = self.run_cli("missing-file-example")
        self.assertEqual(code, 2)
        self.assertIn("--text", err)
        self.assertEqual(self.run_cli("scan")[0], 2)

    def test_terminal_control_characters_are_not_printed(self):
        _, out, _ = self.run_cli("--text", "flag{abc_def} \x1b[31mred")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x1b", self.run_cli("--text", ciphers.xor(b"x", b"x").decode() + "\x1b]0;title\x07 plain")[1])

    def test_capture_payloads_are_searched(self):
        source = Path(__file__).resolve().parents[1] / "examples/packet-demo.pcap"
        result = scan_bytes(source.read_bytes())
        self.assertEqual(result["type"], "pcap")  # the demo has no flag, but it must not crash or refuse
        self.assertNotIn("not searched", " ".join(result["notes"]))


if __name__ == "__main__":
    unittest.main()
