"""Typical CTF downloads: the category and the first file flagsift points to."""

import contextlib
import gzip
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from flagsift.cli import main  # noqa: E402

NOISE = random.Random(7).randbytes(70000)
DOCKER = "FROM python:3.12\nCOPY . /app\nENV FLAG=flag{fake_flag_for_testing}\nEXPOSE 5000\n"
COMPOSE = "services:\n  app:\n    build: .\n"
READ = '#include <stdio.h>\n#include <unistd.h>\nint main(void){char b[64];setvbuf(stdout,0,2,0);puts("name?");read(0,b,512);return 0;}\n'
HEAP = ('#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\nchar*p[9];int main(void){int c,i;setvbuf(stdout,0,2,0);for(;;){'
        'puts("1. add\\n2. delete\\n3. show");scanf("%d %d",&c,&i);if(c==1){p[i]=malloc(64);read(0,p[i],64);}else if(c==2)free(p[i]);'
        'else if(c==3)puts(p[i]);else return 0;}}\n')
ECHO = '#include <stdio.h>\nint main(void){char b[64];fgets(b,64,stdin);printf(b);return 0;}\n'
CRACK = ('#include <stdio.h>\n#include <string.h>\nint main(void){char b[40];int i;fgets(b,40,stdin);for(i=0;b[i];i++)b[i]^=7;'
         'puts(memcmp(b,"dcdc",4)?"Wrong!":"Correct!");return 0;}\n')
CHECK = ('#include <stdio.h>\n#include <string.h>\nint check_flag(char*s){return !strncmp(s,"abcd",4);}\n'
         'int main(void){char b[40];scanf("%39s",b);puts(check_flag(b)?"Nice":"Nope");return 0;}\n')
WINDOW = ('#include <stdio.h>\nint draw_window(int a){return a+1;}int parse_flags(int a){return a*2;}'
          'int main(int c,char**v){printf("%d\\n",draw_window(parse_flags(c)));return 0;}\n')
CUSTOM = ('#include <stdio.h>\nstatic const unsigned char want[]={3,9,27,81};\nint main(void){char b[40];int i,bad=0;fgets(b,40,stdin);'
          'for(i=0;i<4;i++)bad|=(b[i]*3+i)^want[i];puts(bad?"Try again":"Congratulations!");return 0;}\n')
SERVICE = '#include <stdio.h>\nint main(void){char b[64];setvbuf(stdout,0,2,0);for(;;){if(!fgets(b,64,stdin))return 0;printf(b);}}\n'
GETS = '#include <stdio.h>\nchar*gets(char*);int main(void){char b[64];puts("go");gets(b);return 0;}\n'
MODULE = ('__attribute__((section(".modinfo"),used)) static const char info[]="vermagic=6.1.0 SMP";\n'
          'long device_ioctl(void*f,unsigned c,unsigned long a){return c+a;}\n')


def make_zip(**names):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, content in names.items():
            archive.writestr(name, content)
    return stream.getvalue()


def kernel_image():
    image = bytearray(b"MZ" + bytes(0x1000))
    image[0x202:0x206], image[0x3c:0x40], image[0x80:0x84] = b"HdrS", struct.pack("<I", 0x80), b"PE\0\0"
    return bytes(image)


FLASK = "import os\nfrom flask import Flask, request, render_template_string\napp = Flask(__name__)\n@app.route('/')\ndef i():\n    return render_template_string(request.args['q'])\n"
RSA = ("from Crypto.Util.number import getPrime, bytes_to_long\nfrom secret import FLAG\np, q = getPrime(1024), getPrime(1024)\n"
       "n, e = p * q, 65537\nprint(f'n = {n}\\ne = {e}\\nc = {pow(bytes_to_long(FLAG), e, n)}')\n")
BIG = int.from_bytes(NOISE[:255], "big") | 1
PROSE = "We captured this machine after the incident. What was the user doing before the capture was taken?\n"

# name: (expected category, file to start with or None, files)
FIRST = {
    "pwn_kernel": ("pwn", None, {"bzImage": kernel_image(), "initramfs.cpio.gz": gzip.compress(b"070701" + b"0" * 104 + b"init\0"),
                                 "run.sh": "#!/bin/sh\nqemu-system-x86_64 -kernel bzImage -initrd initramfs.cpio.gz -append 'kaslr' -nographic\n"}),
    "rev_apk": ("re", "app.apk", {"app.apk": make_zip(**{"AndroidManifest.xml": "x", "classes.dex": "dex\n035", "lib/arm64-v8a/libnative.so": "x"})}),
    "rev_wasm": ("re", "check.wasm", {"index.html": "<!doctype html><script src=main.js></script>", "check.wasm": b"\0asm\1\0\0\0" + bytes(50),
                                      "main.js": "WebAssembly.instantiateStreaming(fetch('check.wasm')).then(m=>window.check=m.instance.exports.check)"}),
    "web_flask": ("web", "app.py", {"app.py": FLASK, "templates/index.html": "<html><body>{{ x }}</body></html>",
                                    "static/jquery.min.js": "/*! jQuery */!function(e){e.innerHTML='';eval(e)}(window);" * 40,
                                    "static/logo.png": b"\x89PNG\r\n\x1a\n" + bytes(40), "Dockerfile": DOCKER, "docker-compose.yml": COMPOSE,
                                    "requirements.txt": "flask\n", "flag.txt": "HTB{f4k3_fl4g_f0r_t3st1ng}\n"}),
    "web_php": ("web", "index.php", {"src/index.php": "<?php session_start(); include 'db.php'; $r = $db->query(\"SELECT * FROM users WHERE name='$_POST[name]'\"); ?>",
                                     "src/db.php": "<?php $db = new mysqli('db','root','root','app'); ?>", "docker-compose.yml": COMPOSE,
                                     "init.sql": "CREATE TABLE users(id int);\nINSERT INTO users VALUES(1);\n"}),
    "web_node": ("web", "index.js", {"package.json": '{"name":"app","dependencies":{"express":"4.17.1"}}', "package-lock.json": '{"lockfileVersion":2,"packages":{}}',
                                     "index.js": "const express = require('express');\nconst app = express();\napp.get('/', (q, r) => r.send(q.query.a));\n",
                                     "views/index.ejs": "<h1><%= a %></h1>"}),
    "web_java": ("web", "Home.java", {"pom.xml": "<project><dependencies/></project>", "src/main/java/app/Home.java":
                                      "package app;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Home {\n  @GetMapping(\"/\") String i(@RequestParam String q) { return q; }\n}\n"}),
    "crypto_rsa": ("crypto", "chall.py", {"chall.py": RSA, "output.txt": f"n = {BIG}\ne = 65537\nc = {BIG // 3}\n"}),
    "crypto_server": ("crypto", "server.py", {"server.py": "import os, socketserver\nfrom Crypto.Cipher import AES\nKEY = os.urandom(16)\nFLAG = os.environ['FLAG']\ndef enc(m, iv):\n    return AES.new(KEY, AES.MODE_CBC, iv).encrypt(m)\n",
                                              "Dockerfile": DOCKER, "requirements.txt": "pycryptodome\n"}),
    "crypto_sage": ("crypto", "chall.sage", {"chall.sage": "p = random_prime(2^256)\nE = EllipticCurve(GF(p), [1, 2])\nG = E.gen(0)\nprint(G.order())\n",
                                             "output.txt": "115792089237316195423570985008687907853269984665640564039457584007913129639936\n"}),
    "crypto_files": ("crypto", None, {"public.pem": "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAK\n-----END PUBLIC KEY-----\n", "flag.enc": NOISE[:256]}),
    "for_memory": ("forensics", "memory.raw", {"memory.raw": NOISE + bytes(200000), "readme.txt": PROSE}),
    "for_vmem": ("forensics", "dump.vmem", {"dump.vmem": bytes(4096) + NOISE[:9000]}),
    "for_e01": ("forensics", "disk.E01", {"disk.E01": b"EVF\x09\x0d\x0a\xff\0" + bytes(900)}),
    "for_qcow": ("forensics", "disk.qcow2", {"disk.qcow2": b"QFI\xfb\0\0\0\3" + bytes(900)}),
    "for_logs": ("forensics", None, {"access.log": '10.0.0.1 - - [10/Oct/2025:13:55:36 +0000] "GET / HTTP/1.1" 200 1\n' * 30,
                                     "auth.log": "Oct 10 13:55:36 web sshd[812]: Failed password for root from 10.0.0.9 port 4422 ssh2\n" * 30}),
    "for_mail": ("forensics", "message.eml", {"message.eml": "Return-Path: <a@example.com>\nFrom: a@example.com\nTo: b@example.com\nSubject: invoice\nMIME-Version: 1.0\nContent-Type: text/plain\n\nHello there\n"}),
    "misc_jail": ("misc", "jail.py", {"jail.py": "banned = ['import', 'os']\ncode = input('> ')\nif not any(b in code for b in banned):\n    print(eval(code, {'__builtins__': {}}))\n", "Dockerfile": DOCKER}),
    "chain": ("blockchain", None, {"Setup.sol": "pragma solidity ^0.8.0;\nimport './Vault.sol';\ncontract Setup { Vault public v; function isSolved() external view returns (bool) { return address(v).balance == 0; } }\n",
                                   "Vault.sol": "pragma solidity ^0.8.0;\ncontract Vault { mapping(address=>uint) b; function withdraw() external { (bool ok,) = msg.sender.call{value:b[msg.sender]}(''); b[msg.sender]=0; } }\n",
                                   "foundry.toml": "[profile.default]\nsrc='src'\n"}),
}
SECOND = {
    "pwn2_source": ("pwn", "vuln.c", {"vuln.c": "#include <string.h>\nint main(int c, char **v) {\n    char b[16];\n    strcpy(b, v[1]);\n    return 0;\n}\n"}),
    "rev2_exe": ("re", "crackme.exe", {"crackme.exe": (ROOT / "examples/pe-demo.bin").read_bytes(), "notes.txt": "Find the serial number.\n"}),
    "rev2_python": ("re", "chall.py", {"chall.py": "import base64, zlib\nexec(zlib.decompress(base64.b64decode(b'eJwrKMrMK9FQSkxKVtIEABb7A6c=')))\n"}),
    "rev2_script": ("re", "script.js", {"index.html": "<!doctype html><html><input id=p><script src=script.js></script></html>",
                                        "script.js": "const _0x3f2a=['value','length'];function check(_0x51ab2c){return _0x51ab2c[_0x3f2a[0]][_0x3f2a[1]]===0x1b;}"}),
    "rev2_dis": ("re", "bytecode.txt", {"bytecode.txt": "  1           0 LOAD_CONST               0 (0)\n              2 LOAD_CONST               1 (None)\n              4 IMPORT_NAME              0 (sys)\n              6 STORE_NAME               0 (sys)\n\n  3           8 LOAD_NAME                1 (input)\n             10 CALL_FUNCTION            0\n             12 STORE_NAME               2 (x)\n             14 LOAD_CONST               1 (None)\n             16 RETURN_VALUE\n"}),
    "rev2_asm": ("re", "code.txt", {"code.txt": "main:\n  push rbp\n  mov rbp, rsp\n  sub rsp, 16\n  mov DWORD PTR [rbp-4], 5\n  mov eax, DWORD PTR [rbp-4]\n  xor eax, 3\n  cmp eax, 6\n  jne .L2\n  call puts\n.L2:\n  leave\n  ret\n"}),
    "rev2_jar": ("re", "app.jar", {"app.jar": make_zip(**{"META-INF/MANIFEST.MF": "Main-Class: A\n", "A.class": b"\xca\xfe\xba\xbe"})}),
    "web2_go": ("web", "main.go", {"main.go": "package main\n\nimport (\n\t\"fmt\"\n\t\"net/http\"\n)\n\nfunc main() {\n\thttp.HandleFunc(\"/\", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.URL.Query().Get(\"q\")) })\n\thttp.ListenAndServe(\":80\", nil)\n}\n",
                                   "go.mod": "module app\n\ngo 1.22\n", "Dockerfile": "FROM golang:1.22\nCOPY . .\n"}),
    "web2_ruby": ("web", "app.rb", {"app.rb": "require 'sinatra'\nget '/' do\n  ERB.new(params[:t]).result\nend\n", "Gemfile": "source 'https://rubygems.org'\ngem 'sinatra'\n"}),
    "web2_type": ("web", "server.ts", {"src/server.ts": "import express from 'express';\nconst app = express();\napp.post('/login', (req, res) => res.json(req.body));\n",
                                       "package.json": '{"name":"x","scripts":{"start":"node ."}}', "tsconfig.json": '{"compilerOptions":{"strict":true}}'}),
    "web2_django": ("web", None, {"manage.py": "import os, sys\nfrom django.core.management import execute_from_command_line\nexecute_from_command_line(sys.argv)\n",
                                  "shop/views.py": "from django.db import connection\nfrom django.http import HttpResponse\ndef item(request):\n    cursor = connection.cursor()\n    cursor.execute(\"SELECT * FROM item WHERE id = %s\" % request.GET['id'])\n    return HttpResponse(cursor.fetchall())\n",
                                  "shop/settings.py": "SECRET_KEY = 'change'\nDEBUG = True\nINSTALLED_APPS = ['django.contrib.auth']\n", "requirements.txt": "django==3.2\n"}),
    "crypto2_xor": ("crypto", "enc.py", {"enc.py": "import os\nflag = open('flag.txt', 'rb').read()\nkey = os.urandom(5)\nprint(bytes(a ^ key[i % 5] for i, a in enumerate(flag)).hex())\n", "out.txt": NOISE[:40].hex() + "\n"}),
    "crypto2_hash": ("crypto", "server.py", {"server.py": "import hashlib, os\nSECRET = os.urandom(16)\ndef sign(m):\n    return hashlib.md5(SECRET + m).hexdigest()\nwhile True:\n    message = bytes.fromhex(input('message: '))\n    print(sign(message))\n"}),
    "crypto2_lfsr": ("crypto", "chall.py", {"chall.py": "from secret import FLAG, SEED\nclass LFSR:\n    def __init__(self, state, taps):\n        self.state, self.taps = state, taps\n    def bit(self):\n        out = self.state[0]\n        new = 0\n        for tap in self.taps:\n            new ^= self.state[tap]\n        self.state = self.state[1:] + [new]\n        return out\n", "output.txt": "0110100110010110" * 20 + "\n"}),
    "crypto2_ssh": ("crypto", None, {"id_rsa.pub": "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDXm4kVd2Wc7m0vY user@host\n", "message.enc": NOISE[300:556]}),
    "for2_tls": ("forensics", None, {"capture.pcapng": (ROOT / "examples/pcapng-demo.pcapng").read_bytes(),
                                     "keys.log": "CLIENT_RANDOM " + NOISE[:32].hex() + " " + NOISE[40:88].hex() + "\n"}),
    "for2_events": ("forensics", None, {"Security.evtx": b"ElfFile\0" + bytes(5000), "System.evtx": b"ElfFile\0" + bytes(5000)}),
    "for2_disk": ("forensics", "disk.img", {"disk.img": bytes(0x438) + b"\x53\xef" + bytes(9000), "hint.txt": "Something was deleted.\n"}),
    "for2_office": ("forensics", "invoice.docm", {"invoice.docm": make_zip(**{"[Content_Types].xml": "x", "word/document.xml": "x", "word/vbaProject.bin": "x"})}),
    "for2_syslog": ("forensics", "app.log", {"app.log": "2025-03-04T10:11:12Z INFO started worker 4\n2025-03-04T10:11:13Z WARN login failed for bob\n" * 20}),
    "for2_browser": ("forensics", None, {"History": b"SQLite format 3\0" + bytes(4000), "Cookies": b"SQLite format 3\0" + bytes(4000)}),
    "stego2_image": ("stego", "cat.png", {"cat.png": (ROOT / "examples/zip-demo.png").read_bytes(), "README.txt": "My cat is hiding something from me. Can you find out what it is?\n"}),
    "stego2_audio": ("stego", "song.wav", {"song.wav": b"RIFF\x24\x10\0\0WAVEfmt \x10\0\0\0\1\0\1\0\x44\xac\0\0\x88\x58\1\0\2\0\x10\0data\0\x10\0\0" + bytes(4096)}),
    "misc2_python": ("misc", "main.py", {"main.py": "import re\ncode = input('>>> ')\nif re.search(r'[a-z]', code):\n    exit('no')\nexec(code)\n", "Dockerfile": DOCKER, "flag.txt": "flag{redacted}\n"}),
    "misc2_shell": ("misc", "jail.sh", {"jail.sh": "#!/bin/bash\nwhile read -r cmd; do\n  if [[ $cmd =~ [a-z] ]]; then echo no; continue; fi\n  eval \"$cmd\"\ndone\n"}),
    "chain2": ("blockchain", "Challenge.sol", {"contracts/Challenge.sol": "pragma solidity 0.8.20;\ncontract Challenge { address public owner; function solve() external { require(tx.origin != msg.sender); owner = msg.sender; } }\n",
                                               "README.md": "Become the owner of the contract to solve this challenge and get the flag.\n"}),
}
# Distributions differ in their compiler defaults, so every program is built both ways.
BUILDS = {"unprotected": ("-fno-stack-protector", "-no-pie", "-Wl,-z,lazy"),
          "hardened": ("-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong", "-fPIE", "-pie", "-Wl,-z,relro,-z,now")}
# name: (expected category, file to start with, (program name, source, compiler options), extra files)
PROGRAMS = {
    "pwn_libc": ("pwn", "chall", ("chall", READ, ()), {"libc.so.6": "libc", "ld-linux-x86-64.so.2": "loader", "Dockerfile": DOCKER, "flag.txt": "flag{fake_flag_for_testing}\n"}),
    "pwn_heap": ("pwn", "menu", ("menu", HEAP, ("-s", "-fstack-protector-all", "-pie", "-fPIE", "-Wl,-z,relro,-z,now")), {}),
    "pwn_format": ("pwn", "echo", ("echo", ECHO, ()), {}),
    "pwn_static": ("pwn", "srv", ("srv", READ, ("-static", "-no-pie", "-s")), {}),
    "pwn_source": ("pwn", None, ("chall", READ, ()), {"chall.c": READ, "Makefile": "all:\n\tgcc chall.c -o chall\n"}),
    "rev_crackme": ("re", "crackme", ("crackme", CRACK, ("-s",)), {}),
    "rev_tool": ("re", "tool", ("tool", WINDOW, ("-fstack-protector-strong", "-fPIE", "-pie")), {}),
    "pwn2_rop": ("pwn", "rop", ("rop", GETS, ("-no-pie", "-fno-stack-protector")), {"libc.so.6": "libc", "README.md": "Connect with nc 127.0.0.1 1337 and read the flag.\n"}),
    "rev2_check": ("re", "checker", ("checker", CHECK, ()), {}),
    "rev2_custom": ("re", "guess", ("guess", CUSTOM, ("-s",)), {}),
    "pwn2_service": ("pwn", "service", ("service", SERVICE, ("-s",)), {"Dockerfile": DOCKER}),
    "pwn2_module": ("pwn", None, ("vuln.ko", MODULE, ("-c",)), {"bzImage": kernel_image(), "start.sh": "#!/bin/sh\nqemu-system-x86_64 -kernel bzImage -append 'nokaslr'\n"}),
}


class LayoutTests(unittest.TestCase):
    def describe(self, files, program=None):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory, "task")
            folder.mkdir()
            if program:
                name, source, options = program
                Path(directory, "a.c").write_text(source)
                subprocess.run(["gcc", "-w", *options, "-o", str(folder / name), str(Path(directory, "a.c"))], check=True, capture_output=True)
            for name, content in files.items():
                path = folder / name
                path.parent.mkdir(parents=True, exist_ok=True)
                if content in ("libc", "loader"):
                    content = Path(os.path.realpath("/lib64/ld-linux-x86-64.so.2" if content == "loader" else LIBC)).read_bytes()
                path.write_bytes(content if isinstance(content, bytes) else content.encode())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--json", str(folder)])
        result = json.loads(out.getvalue())
        return code, result["overview"], [row for item in result["results"] for row in item["flags"] if row["confidence"] == "strong"]

    def check(self, layouts):
        for name, (category, start, files) in layouts.items():
            with self.subTest(name):
                self.expect(category, start, *self.describe(files))

    def expect(self, category, start, code, view, flags):
        self.assertEqual((view["category"], code, flags), (category, 1, []), view["directions"])
        self.assertTrue(view["directions"])
        if start:
            self.assertRegex(view["directions"][0], rf"[\\/ ]{start}\b", view["directions"])

    def test_first_set(self):
        self.check(FIRST)

    def test_second_set(self):
        self.check(SECOND)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("gcc") and os.path.exists("/lib64/ld-linux-x86-64.so.2"), "needs x86-64 Linux and gcc")
    def test_compiled_programs(self):
        for name, (category, start, (program, source, options), files) in PROGRAMS.items():
            for build, defaults in BUILDS.items():
                with self.subTest(name, build=build):
                    self.expect(category, start, *self.describe(files, (program, source, (*defaults, *options))))


LIBC = next((path for path in ("/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/libc.so.6", "/lib64/libc.so.6") if os.path.exists(path)), "")

if __name__ == "__main__":
    unittest.main()
