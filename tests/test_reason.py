"""flagsift why: rules, answers, assembly paths and repositories. A wrong hint is worse than none."""

import contextlib
import io
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.cli import main  # noqa: E402
from flagsift.reason import check_answer, check_count, check_repository, check_rule, check_trace, find_repository, parse_rule  # noqa: E402
from flagsift.trace import Machine, Unsupported, parse  # noqa: E402
from flagsift.why import menu  # noqa: E402

RULE = "zeros % 3 == 0 or ones % 2 == 0"
# The part of picoGym's Bit-O-Asm-4 listing that public write-ups show.
ASM4 = """   <+15>:    mov    DWORD PTR [rbp-0x4],0x9fe1a
   <+22>:    cmp    DWORD PTR [rbp-0x4],0x2710
   <+29>:    jle    0x55555555514e <main+37>
   <+31>:    sub    DWORD PTR [rbp-0x4],0x65
   <+35>:    jmp    0x555555555152 <main+41>
   <+37>:    add    DWORD PTR [rbp-0x4],0x65
   <+41>:    mov    eax,DWORD PTR [rbp-0x4]
"""


def everything(hint):
    return " ".join([hint.nudge, *hint.explain, *hint.prove])


class RuleTests(unittest.TestCase):
    def test_all_zero_lines_are_the_counterexample(self):
        data = "\n".join(["0000000000", "1101", "0110", "0000000000", "10111"]) + "\n"
        hint = check_rule(RULE, f"({RULE}) and ones > 0", data)
        self.assertEqual(hint.status, "contradicted")
        self.assertIn("leaves out 2 that count", hint.nudge)
        self.assertNotIn("0000000000", hint.nudge)
        self.assertIn("Line 1: 0000000000", hint.explain[0])
        self.assertIn("ones % 2 == 0: ones = 0, the left side is 0, so yes", everything(hint))

    def test_smallest_example_without_data(self):
        hint = check_rule("n % 3 == 0 or n % 5 == 0", "(n % 3 == 0) != (n % 5 == 0)", None)
        self.assertIn("'0'", hint.explain[0])
        hint = check_rule("n > 10", "n >= 10", None)
        self.assertIn("'10'", hint.explain[0])
        self.assertIn("counts something that should not", hint.nudge)

    def test_same_rules_and_harmless_differences(self):
        self.assertEqual(check_rule(RULE, "ones % 2 == 0 or zeros % 3 == 0", "0101\n111\n").status, "inconclusive")
        hint = check_rule("length > 3", "length >= 3", "aaaa\nbb\n")
        self.assertIn("not why your count is off", everything(check_rule("n > 10", "n >= 10", "11\n5\n")))
        self.assertIn(hint.status, ("consistent", "inconclusive"))

    def test_rules_cannot_run_code(self):
        for text in ("__import__('os').system('x')", "line.upper()", "(lambda: 1)()", "[1 for x in line]", "open('x')", "9**9**9", "line[0]", "f'{line}'", "x > 1", "1.5 > 1", "a b", "1 << 99999999"):
            with self.assertRaises(ValueError, msg=text):
                parse_rule(text)


CHOOSER = random.Random(4)


class CountTests(unittest.TestCase):
    DATA = "head 00\n" + "".join(CHOOSER.choice(("0101", "000", "1", "10", "00", "0000", "1010101", "01110")) + "\n" for _ in range(300))

    def programs(self, rule, lines):
        """Really buggy programs, written apart from the code under test."""
        fits = lambda line: eval(rule, {}, {"zeros": line.count("0"), "ones": line.count("1"), "length": len(line)})  # noqa: E731
        return {"first line": sum(fits(x) for x in lines[1:]), "last line is": sum(fits(x) for x in lines[:-1]), "only counted once": sum(fits(x) for x in set(lines)),
                "right after each other": sum(fits(x) for i, x in enumerate(lines) if not i or lines[i - 1] != x), "line break": sum(fits(x + "\n") for x in lines),
                "do not fit": sum(not fits(x) for x in lines), "every line": len(lines)}

    def test_part_whole_and_none(self):
        data = "0101\n0011\n0000\n"
        mine = f"ones > 0 and ({RULE})"
        self.assertIn("whole difference", check_count(RULE, mine, data, 2).nudge)
        partly = check_count(RULE, mine, data, 1)
        self.assertIn("only part", partly.nudge)
        self.assertIn("off by 2. The rule accounts for 1 too few, the program for 1 too few", partly.explain[0])
        self.assertEqual(check_count(RULE, None, data, 3).status, "consistent")
        self.assertIn("not the reason", check_count("n > 10", "n >= 10", "11\n12\n5\n", 1).nudge)
        self.assertEqual(check_count(RULE, mine, data, 3).status, "inconclusive")

    def test_real_bugs_are_among_the_explanations(self):
        lines = self.DATA.splitlines()
        for rule in ("zeros % 3 == 0 or ones % 2 == 0", "length > 3", "zeros > ones", "length % 2 == 0 and ones > 0"):
            right = check_count(rule, None, self.DATA, 0).prove[0]
            for name, got in self.programs(rule, lines).items():
                hint = check_count(rule, None, self.DATA, got)
                if f"gives {got}," in right:
                    self.assertEqual(hint.status, "consistent")
                else:
                    self.assertIn(name, " ".join(hint.explain), (rule, name, got))

    def test_and_or_and_boundary_slips(self):
        lines = self.DATA.splitlines()
        both = sum(x.count("0") % 3 == 0 and x.count("1") % 2 == 0 for x in lines)
        self.assertIn("uses and where the rule says or", " ".join(check_count(RULE, None, self.DATA, both).explain))
        self.assertIn("length >= 4 instead of length > 4", " ".join(check_count("length > 4", None, self.DATA, sum(len(x) >= 4 for x in lines)).explain))

    def test_random_counts_rarely_get_a_cause(self):
        chooser, named = random.Random(9), 0
        data = "\n".join("".join(chooser.choice("01") for _ in range(chooser.randrange(1, 12))) for _ in range(1500))
        for _ in range(200):
            named += "exactly" in check_count(RULE, None, data, chooser.randrange(1501)).nudge
        self.assertLessEqual(named, 5)

    def test_small_data_is_not_oversold(self):
        hint = check_count(RULE, None, "0101\n0011\n0000\n", 0)
        self.assertIn("could also be luck", hint.nudge)
        self.assertNotIn("exactly", hint.nudge)

    def test_right_count_is_only_shown_as_proof(self):
        lines = self.DATA.splitlines()
        right = sum(x.count("0") % 3 == 0 or x.count("1") % 2 == 0 for x in lines)
        for hint in (check_count(RULE, None, self.DATA, 7), check_rule(RULE, f"({RULE}) and ones > 0", self.DATA)):
            self.assertNotRegex(" ".join([hint.nudge, *hint.explain, *hint.notes]), rf"\b{right}\b")
            self.assertRegex(" ".join(hint.prove), rf"\b{right}\b")


class AnswerTests(unittest.TestCase):
    def test_known_causes(self):
        for mine, right, expected in (
                (b"abc\r\n", b"abc\n", "line endings"), (b"ABC", b"abc", "case"), (b"41", b"42", "off by one"), (b"40", b"42", "edge cases"), (b"4294967295", b"-1", "number type"),
                (b"305419896", b"2018915346", "wrong order"), (b"10", b"16", "hexadecimal"), (b"0x10", b"16", "Same number"), (b"68656c6c6f", b"hello", "still encoded"), (b"aGVsbG8=", b"hello", "still encoded"),
                (b"hello", b"68656c6c6f", "too far"), (b"olleh", b"hello", "backwards"), (b"b\na\nc", b"a\nb\nc", "order is not"), (b"a\nb", b"a\nb\nc", "miss some lines"), (b"a\nb\nx\nd", b"a\nb\nc\nd", "before line 3"),
                (bytes(b ^ 7 for b in b"hello there"), b"hello there", "same change"), (bytes((b + 3) % 256 for b in b"hello there"), b"hello there", "same shift"), (b"hello th", b"hello there", "too short"),
                (b"hello wXYZq", b"hello world", "first 7 bytes")):
            hint = check_answer(mine, right)
            self.assertEqual(hint.status, "contradicted", (mine, right))
            self.assertIn(expected, hint.nudge, (mine, right))
        self.assertEqual(check_answer(b"x", b"x").status, "consistent")

    def test_unrelated_results_get_no_invented_cause(self):
        chooser = random.Random(2)
        wrong = 0
        for _ in range(2000):
            size = chooser.randrange(8, 40)
            wrong += check_answer(chooser.randbytes(size), chooser.randbytes(size)).status != "inconclusive"
            a, b = chooser.randrange(10 ** 9), chooser.randrange(10 ** 9)
            wrong += check_answer(str(a).encode(), str(b).encode()).status != "inconclusive" and str(a)[:4] != str(b)[:4] and len(str(a)) == len(str(b))
        self.assertLessEqual(wrong, 2)


class TraceTests(unittest.TestCase):
    def test_skipped_instruction_is_the_first_wrong_step(self):
        hint = check_trace(ASM4, [29, 31, 35, 37, 41], {})
        self.assertEqual(hint.status, "contradicted")
        self.assertIn("right up to +35", hint.nudge)
        self.assertNotIn("+41", hint.nudge)
        self.assertIn("It really goes to +41", hint.explain[0])
        self.assertIn("always goes to +41", hint.prove[0])
        self.assertFalse(re.search(r"0x9fdb5|654773", everything(hint)))  # the answer stays with the player

    def test_right_path_and_wrong_branch(self):
        self.assertEqual(check_trace(ASM4, [15, 22, 29, 31, 35, 41], {}).status, "consistent")
        hint = check_trace(ASM4, [15, 22, 29, 37, 41], {})
        self.assertIn("654874 was compared with 10000", everything(hint))

    def test_unknown_values_are_not_guessed(self):
        listing = "<+0>: cmp edi,0x5\n<+3>: jg 0x9 <f+9>\n<+5>: mov eax,0x1\n<+9>: mov eax,0x2\n"
        self.assertEqual(check_trace(listing, [0, 3, 9], {}).status, "inconclusive")
        self.assertEqual(check_trace(listing, [0, 3, 9], {"edi": 9}).status, "consistent")
        self.assertEqual(check_trace(listing, [0, 3, 9], {"edi": 2}).status, "contradicted")
        for bad in ("<+0>: mov %eax,%ebx\n", "nothing here", "<+0>: vaddps xmm0,xmm1,xmm2\n<+4>: nop\n"):
            with self.assertRaises(Unsupported):
                check_trace(bad, [0, 4], {})

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc") and shutil.which("objdump"), "needs Linux, gcc and objdump")
    def test_matches_real_programs(self):
        """Follow compiled functions to their end and compare the result with really running them."""
        chooser, sources, cases = random.Random(11), [], []

        def value(depth=0):
            if depth > 2 or chooser.random() < 0.35:
                return chooser.choice(("a", "b", "s", "i", str(chooser.randrange(-90, 90)), str(chooser.randrange(1 << 30))))
            return f"({value(depth + 1)} {chooser.choice(('+', '-', '*', '^', '&', '|'))} {value(depth + 1)})"

        def test():
            return f"{value(2)} {chooser.choice(('<', '<=', '>', '>=', '==', '!='))} {value(2)}"
        for number in range(150):
            kind = chooser.choice(("int", "unsigned"))
            sources.append(f"__attribute__((noinline)) {kind} f{number}({kind} a, {kind} b) {{ {kind} s = {chooser.randrange(50)}; for (int i = 0; i < {chooser.randrange(1, 9)}; i++) {{ "
                           f"if ({test()}) s += {value()}; else if ({test()}) s ^= {value()}; else s -= i; s = s >> {chooser.randrange(1, 5)}; if (s % {chooser.randrange(2, 9)} == 1 && {test()}) s++; }} return s; }}")
            cases.append((chooser.randrange(-500, 500), chooser.randrange(-500, 500)))
        calls = "".join(f'printf("%u\\n", (unsigned)f{number}({a}, {b}));' for number, (a, b) in enumerate(cases))
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "a.c").write_text("#include <stdio.h>\n" + "\n".join(sources) + "\nint main(void) {" + calls + "return 0; }\n")
            for level in ("-O0", "-O1"):
                program = str(Path(directory, "a" + level))
                subprocess.run(["gcc", "-w", "-fwrapv", level, "-fno-inline", "-o", program, str(Path(directory, "a.c"))], check=True)
                expected = [int(line) for line in subprocess.run([program], capture_output=True, text=True, check=True).stdout.split()]
                listing = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", program], capture_output=True, text=True, check=True).stdout
                followed = refused = 0
                for number, (a, b) in enumerate(cases):
                    body = re.search(rf"<f{number}>:\n(.*?)(?:\n\n|\Z)", listing, re.S)[1]
                    steps, relative = parse(body)
                    machine = Machine(steps, relative, {"edi": a, "esi": b, "rbp": 0x7ffe0000, "rsp": 0x7ffd0000})
                    at, result = steps[0].at, None
                    try:
                        for _ in range(100_000):
                            step = machine.steps[at]
                            if step.operation == "ret":
                                result = machine.read("eax")
                                break
                            at, _, certain = machine.run(step)
                            if not certain:
                                break
                    except Unsupported:
                        pass
                    if result is None:
                        refused += 1
                    else:
                        followed += 1
                        self.assertEqual(result, expected[number], (level, sources[number], a, b))
                print(f"{level}: followed {followed}, refused {refused}", file=sys.stderr)
                self.assertGreater(followed, 100 if level == "-O0" else 10)


class RepositoryTests(unittest.TestCase):
    def make(self, root, packed=False):
        git = root / "drop-in" / ".git"
        (git / "refs/heads/feature").mkdir(parents=True)
        (git / "objects").mkdir()
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        names = {"refs/heads/main": "1", "refs/heads/feature/part-1": "2", "refs/heads/feature/part-2": "3", "refs/heads/feature/part-3": "4"}
        if packed:
            (git / "packed-refs").write_text("# pack-refs with: peeled\n" + "".join(f"{digit * 40} {name}\n" for name, digit in names.items()))
        else:
            for name, digit in names.items():
                (git / name).write_text(digit * 40 + "\n")
        return git

    def test_unseen_branches(self):
        for packed in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                self.make(Path(directory), packed)
                hint = check_repository(find_repository(Path(directory)))
                self.assertEqual(hint.status, "incomplete")
                self.assertIn("1 of 4 versions", hint.nudge)
                self.assertNotIn("part-1", hint.nudge)
                self.assertIn("feature/part-3", " ".join(hint.explain))

    def test_branch_with_the_same_commit_is_not_a_new_version(self):
        with tempfile.TemporaryDirectory() as directory:
            git = self.make(Path(directory))
            for number in (1, 2, 3):
                (git / f"refs/heads/feature/part-{number}").write_text("1" * 40)
            self.assertEqual(check_repository(git).status, "inconclusive")

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_real_repository(self):
        with tempfile.TemporaryDirectory() as directory:
            def git(*argv):
                subprocess.run(["git", "-c", "user.name=a", "-c", "user.email=a@example.com", *argv], cwd=directory, check=True, capture_output=True)
            git("init", "-q", "-b", "main")
            for name in ("one", "two"):
                Path(directory, "f").write_text(name)
                git("add", "f")
                git("commit", "-q", "-m", name)
                git("tag", name)
            git("reset", "-q", "--hard", "HEAD~1")
            git("tag", "-d", "two")
            hint = check_repository(find_repository(Path(directory)))
            self.assertIn("only one version", hint.nudge)
            self.assertIn("1 earlier commits", " ".join(hint.explain))


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["why", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_levels_reveal_more_only_on_request(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "asm.txt")
            path.write_text(ASM4)
            nudge, explain, prove = (self.run_cli(str(path), "--path", "29,31,35,37,41", *level)[1] for level in ((), ("--explain",), ("--prove",)))
        self.assertNotIn("+41", nudge)
        self.assertIn("Add --explain or --prove", nudge)
        self.assertIn("+41", explain)
        self.assertNotIn("always goes", explain)
        self.assertIn("always goes", prove)

    def test_errors_and_exit_codes(self):
        self.assertEqual(self.run_cli("--answer", "41", "--expected", "42")[0], 1)
        self.assertEqual(self.run_cli("--answer", "42", "--expected", "42")[0], 0)
        for argv in (("--rule", "n > 1"), ("--answer", "1"), ("--path", "1,2"), ("--rule", "n >", "--mine", "n"), ("--got", "3"), ("--got", "3", "--rule", "n > 1"), ("missing.txt", "--path", "1,2"), (str(ROOT / "docs"),)):
            code, _, err = self.run_cli(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("flagsift:", err)

    def test_menu(self):
        with patch("flagsift.why.sys.stdin.isatty", return_value=True, create=True), contextlib.redirect_stdout(io.StringIO()) as out:
            answers = iter(["2", "41", "42"])
            self.assertEqual(menu(lambda _: next(answers)), ["why", "--answer=41", "--expected=42"])
            self.assertIsNone(menu(lambda _: "9"))
        self.assertIn("What are you stuck on?", out.getvalue())


if __name__ == "__main__":
    unittest.main()
