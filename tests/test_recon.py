"""First-look descriptions: file types, category estimates and whole challenge folders."""

import contextlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.cli import main  # noqa: E402
from flagsift.elf import read_elf  # noqa: E402
from flagsift.recon import _leads, detect, look, overview  # noqa: E402

FLASK = "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n@app.route('/')\ndef i():\n    return render_template_string(request.args['q'])\n"
CIPHER = "from Crypto.Cipher import AES\nimport os\nfrom secret import FLAG\ncipher = AES.new(os.urandom(16), AES.MODE_ECB)\nprint(cipher.encrypt(FLAG).hex())\n"
OVERFLOW = "#include <stdio.h>\nchar *gets(char *);\nvoid win(void){puts(\"yes\");}\nint main(void){char b[32];gets(b);printf(b);return 0;}\n"
CRACKME = ("#include <stdio.h>\n#include <string.h>\nint check(char *s){return strcmp(s,\"abc\")==0;}\n"
           "int main(void){char b[32];if(!fgets(b,32,stdin))return 1;puts(check(b)?\"Correct!\":\"Wrong password\");return 0;}\n")


def view(name, content):
    data = content.encode() if isinstance(content, str) else content
    try:
        text = data.decode()
    except UnicodeDecodeError:
        text = None
    return look(name, data, text)


def folder(**files):
    return overview([(name.replace("__", "."), view(name.replace("__", "."), content)) for name, content in files.items()])


def make_zip(*names):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in names:
            archive.writestr(name, "x")
    return stream.getvalue()


class LookTests(unittest.TestCase):
    def test_source_code_categories_and_reasons(self):
        for name, content, category, reason in (
                ("app.py", FLASK, "web", "template"), ("enc.py", CIPHER, "crypto", "ECB"), ("vuln.c", OVERFLOW, "pwn", "unbounded"),
                ("a.php", "<?php include($_GET['page']); ?>", "web", "includes a file"), ("Setup.sol", "contract Setup { function isSolved() public {} }", "blockchain", "contract"),
                ("jail.py", "while True:\n    print(eval(input('> ')))\n", "misc", "evaluates")):
            result = view(name, content)
            self.assertEqual((result["type"], result["category"]), ("source", category), name)
            self.assertIn(reason, " ".join(result["facts"]), name)
            self.assertTrue(result["directions"], name)

    def test_function_names_are_matched_by_word(self):
        names = ["win", "ret2win", "print_flag", "getFlag", "give_shell", "check_key", "validatePin", "check_flag",
                 "draw_window", "parse_flags", "rewind_tape", "feof_unlocked", "_win", "std::flag"]
        self.assertEqual(_leads(names), (["win", "ret2win", "print_flag", "getFlag", "give_shell"], ["check_key", "validatePin", "check_flag"]))

    def test_common_formats(self):
        for data, kind, category in ((b"RIFF\x24\0\0\0WAVEfmt \x10\0\0\0\1\0\1\0\x44\xac\0\0\x88\x58\1\0\2\0\x10\0", "wav", "stego"),
                                     (b"SQLite format 3\0" + bytes(84), "sqlite", "forensics"), (b"\0asm\1\0\0\0", "wasm", "re"),
                                     (b"ElfFile\0" + bytes(100), "evtx", "forensics"), (bytes(0x438) + b"\x53\xef" + bytes(900), "disk", "forensics"),
                                     (b"Salted__" + bytes(24), "openssl", "crypto"), (b"%PDF-1.7 /EmbeddedFile", "pdf", "forensics")):
            result = view("file", data)
            self.assertEqual((result["type"], result["category"]), (kind, category))
        self.assertEqual(view("a", make_zip("AndroidManifest.xml", "classes.dex"))["category"], "re")
        self.assertIn("macros", view("a", make_zip("[Content_Types].xml", "word/vbaProject.bin"))["facts"][0])
        self.assertIn("Git", " ".join(view("a", make_zip("site/.git/HEAD"))["facts"]))

    def test_text_kinds(self):
        for text, expected in (("5f4dcc3b5aa765d61d8327deb882cf99", "MD5"), ("eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.abcdefgh", "JWT"),
                               ("n = 3233\ne = 17\nc = 855", "RSA"), ('{"token": "x"}', "JSON"),
                               ("The old man looked at the sea and thought about the boats that had gone out in the morning and not come back.", "readable")):
            self.assertIn(expected, view("task", text)["what"])

    def test_real_sample_files(self):
        self.assertIn("KERNEL32.dll", view("a", (ROOT / "examples/pe-demo.bin").read_bytes())["facts"][0])
        self.assertIn("8 packets", view("a", (ROOT / "examples/packet-demo.pcap").read_bytes())["facts"])

    def test_random_and_damaged_input_never_raises(self):
        chooser = random.Random(4)
        samples = [(ROOT / "examples" / name).read_bytes() for name in ("pe-demo.bin", "packet-demo.pcap", "pcapng-demo.pcapng", "zip-demo.png")]
        samples.append(b"\x7fELF\2\1\1" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 64, 0, 64, 56, 3, 64, 3, 1) + bytes(400))
        for sample in samples:
            for _ in range(150):
                data = bytearray(sample[:chooser.randrange(1, len(sample) + 1)])
                for _ in range(4):
                    data[chooser.randrange(len(data))] = chooser.randrange(256)
                self.assertIn("what", view("x", bytes(data)))
        self.assertEqual(sum(detect(chooser.randbytes(2048)) is not None for _ in range(500)), 0)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc"), "needs Linux and gcc")
    def test_compiled_programs(self):
        with tempfile.TemporaryDirectory() as directory:
            def build(code, *options):
                source, output = Path(directory, "a.c"), Path(directory, "a.out")
                source.write_text(code)
                subprocess.run(["gcc", "-w", *options, "-o", str(output), str(source)], check=True, capture_output=True)
                return output.read_bytes()
            weak = build(OVERFLOW, "-fno-stack-protector", "-no-pie", "-z", "execstack")
            facts = read_elf(weak)
            self.assertEqual((facts["pie"], facts["canary"], facts["stack"], facts["stripped"]), (False, False, "executable", False))
            result = view("a", weak)
            self.assertEqual(result["category"], "pwn")
            self.assertIn("win", " ".join(result["directions"]))
            hard = read_elf(build(OVERFLOW, "-fstack-protector-all", "-pie", "-fPIE", "-Wl,-z,relro,-z,now", "-s"))
            self.assertEqual((hard["pie"], hard["canary"], hard["relro"], hard["stripped"], hard["stack"]), (True, True, "full", True, "not executable"))
            self.assertEqual(view("a", build(CRACKME, "-pie", "-fPIE"))["category"], "re")
            libc = next((path for path in ("/lib/x86_64-linux-gnu/libc.so.6", "/lib64/libc.so.6") if Path(path).exists()), None)
            if libc:
                result = view("a", Path(libc).read_bytes())
                self.assertIn("C library", result["what"])
                self.assertRegex(result["facts"][0], r"^version \d+\.\d+ \(")
            self.assertEqual(view("a", build(CRACKME, "-pie", "-fPIE", "-s"))["category"], "re")


class ChallengeTests(unittest.TestCase):
    def test_folders(self):
        web = folder(app__py=FLASK, Dockerfile="FROM python\nEXPOSE 5000\n", requirements__txt="flask==2.0\n", logo__png=b"\x89PNG\r\n\x1a\n")
        self.assertEqual(web["category"], "web")
        self.assertEqual(web["directions"][0], "Start with app.py.")
        self.assertIn("Build the container and work against your own copy first.", web["directions"])
        self.assertIn("app.py line 5: renders a template from a string", web["facts"])
        crypto = folder(chall__py=CIPHER, output__txt="8f3a" * 16)
        self.assertEqual(crypto["category"], "crypto")
        self.assertIn("Start with chall.py: the output", crypto["directions"][0])
        self.assertEqual(folder(vuln__c=OVERFLOW, libc__so=b"\x7fELF")["category"], "pwn")
        self.assertIsNone(folder(notes__txt="", b__txt="")["category"])

    def test_large_files_are_described_from_their_start(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "disk.img")
            with open(path, "wb") as stream:
                stream.write(bytes(0x438) + b"\x53\xef" + b"flag{in_the_start}")
                stream.truncate(3 * 1024 * 1024)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--max-file-mib", "1", str(path)])
        self.assertEqual(code, 0)
        for expected in ("(3145728 bytes)", "ext disk image", "only the first 1 MiB", "flag{in_the_start}"):
            self.assertIn(expected, out.getvalue())
        self.assertIn("Linux program", look("a", b"\x7fELF" + bytes(100), None, partial=True)["what"])

    def test_placeholder_flags_are_not_reported_as_found(self):
        def run(*argv):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                return main(list(argv)), out.getvalue()

        for text in ("flag{fake_flag_for_testing}", "HTB{f4k3_fl4g_f0r_t3st1ng}", "flag{test}", "picoCTF{REDACTED}", "flag{...}", "flag{your_flag_here}"):
            code, out = run("--text", text)
            self.assertEqual(code, 1, text)
            self.assertNotIn("  FLAG ", out, text)
        for text in ("picoCTF{c0nt3st_w1nn3r}", "flag{the_latest_attestation}", "HTB{r34l_0n3}"):
            self.assertEqual(run("--text", text)[0], 0, text)
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "Dockerfile").write_text("FROM python\nENV FLAG=flag{fake_one}\n")
            Path(directory, "app.py").write_text(FLASK)
            code, out = run(directory)
            self.assertEqual(code, 1)
            self.assertIn("flag{fake_one} in Dockerfile looks like a placeholder", out)
            Path(directory, "flag.txt").write_text("flag{n1c3_w0rk}")
            code, out = run(directory)
        self.assertEqual(code, 0)
        for expected in ("  FLAG   flag{n1c3_w0rk}", "may not be the real one", "Start with app.py."):
            self.assertIn(expected, out)

    def test_folder_named_like_a_command(self):
        before = Path.cwd()
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "web").mkdir()
            Path(directory, "web", "app.py").write_text(FLASK)
            try:
                os.chdir(directory)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = main(["web"])
            finally:
                os.chdir(before)
        self.assertEqual(code, 1)
        self.assertIn("Start with app.py.", out.getvalue())

    def test_json_has_the_overview(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_text(FLASK)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--json", directory])
            result = json.loads(out.getvalue())
        self.assertEqual((code, result["overview"]["category"], result["results"][0]["recon"]["category"]), (1, "web", "web"))

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("curl"), "needs Linux and curl")
    def test_url(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "session=abc")
                self.end_headers()
                self.wfile.write(b"<title>Shop</title><!-- x --><form action=/login></form><script src=a.js></script>")

            def log_message(self, *_):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([f"http://127.0.0.1:{server.server_port}/"])
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual((code, requests), (1, ["/"]))
        for expected in ("title: Shop", "sets cookies: session", "1 forms", "1 HTML comments", "Start here:"):
            self.assertIn(expected, out.getvalue())


if __name__ == "__main__":
    unittest.main()
