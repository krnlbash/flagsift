#!/usr/bin/env python3
"""Record real flagsift output and draw it as the README's demo GIF.

  python examples/make_demo_gif.py record docs/demo.json     # needs Linux and gcc
  python examples/make_demo_gif.py record-why docs/why.json
  python examples/make_demo_gif.py record-disk docs/disk.json
  python examples/make_demo_gif.py draw docs/demo.json docs/demo.gif --font MONO.ttf   # needs Pillow

The challenges are made up here. The recorded text is what flagsift printed; nothing is edited.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "examples"))

VAULT = """#include <stdio.h>
#include <stdlib.h>
char *gets(char *);
void win(void) { system("cat flag.txt"); }
int main(void) { char name[64]; puts("Name?"); gets(name); return 0; }
"""
SHOP = """import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)
FLAG = open("/flag.txt").read()


@app.route("/hello")
def hello():
    return render_template_string("Hi " + request.args["name"])


@app.route("/item")
def item():
    return str(sqlite3.connect("shop.db").execute(f"SELECT * FROM items WHERE id = {request.args['id']}").fetchall())
"""


def record(output: Path) -> None:
    from make_practice import challenges
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "vault.c").write_text(VAULT)
        subprocess.run(["gcc", "-w", "-fno-stack-protector", "-no-pie", "-o", str(root / "vault"), str(root / "vault.c")], check=True)
        (root / "shop").mkdir()
        (root / "shop" / "app.py").write_text(SHOP)
        (root / "shop" / "Dockerfile").write_text("FROM python:3.12\nCOPY . /app\nEXPOSE 5000\n")
        (root / "shop" / "requirements.txt").write_text("flask==3.0.0\n")
        (root / "traffic.pcap").write_bytes((ROOT / "examples/packet-demo.pcap").read_bytes())
        (root / "secret.txt").write_bytes(challenges()["vigenere.txt"][0])
        environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        scenes = []
        for target in ("vault", "shop", "traffic.pcap", "secret.txt"):
            run = subprocess.run([sys.executable, "-m", "flagsift", target], cwd=root, env=environment, capture_output=True, text=True)
            scenes.append({"command": f"flagsift {target}", "output": run.stdout.splitlines()})
    output.write_text(json.dumps(scenes, indent=1) + "\n", encoding="utf-8")


def record_why(output: Path) -> None:
    """The picture and the two extracted files are made here, in the way extraction tools cut them."""
    import random
    import struct
    import zlib

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + random.Random(row).randbytes(3 * 96) for row in range(64))
    picture = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 96, 64, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows))
               + chunk(b"IEND", b"") + b"look behind the picture")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "cat.png").write_bytes(picture)
        (root / "extracted").mkdir()
        (root / "extracted" / "29").write_bytes(rows)
        (root / "extracted" / "29.zlib").write_bytes(picture[0x29:])
        (root / "flagsift").write_text(f'#!/bin/sh\nPYTHONPATH="{ROOT / "src"}" exec "{sys.executable}" -m flagsift "$@"\n')
        (root / "flagsift").chmod(0o755)
        environment = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}"}
        scenes = []
        for command in ("flagsift why cat.png extracted/", "strings -t x cat.png | flagsift why cat.png -", "flagsift why W5M0MpCehiHzreSzNTczkc9d"):
            run = subprocess.run(["sh", "-c", command], cwd=root, env=environment, capture_output=True, text=True)
            scenes.append({"command": command, "output": run.stdout.splitlines()})
    output.write_text(json.dumps(scenes, indent=1) + "\n", encoding="utf-8")


def record_disk(output: Path) -> None:
    """A made-up 1 GiB disk with a deleted ZIP. It is mostly empty, so it compresses to almost nothing."""
    import base64
    import io
    import lzma
    import zipfile
    sys.path.insert(0, str(ROOT / "tests"))
    from test_disks import make_fat, with_table
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("readme.txt", "Backup of the important things. Remove it from the laptop before Monday.\n")
        archive.writestr("secret.txt", base64.b64encode(b"flag{deleted_is_not_gone}"))
    files = {"NOTES.TXT": b"Meeting moved to Friday. Remember to clean the laptop before you hand it back.\n", "TODO.TXT": b"1. return the badge\n2. delete the backup\n",
             "PHOTO.PNG": (ROOT / "examples/compact-demo.png").read_bytes(), "BACKUP.ZIP": packed.getvalue()}
    image = with_table(make_fat(files, deleted=("BACKUP.ZIP",)))
    with tempfile.TemporaryDirectory() as directory:
        compressor = lzma.LZMACompressor(preset=1)
        with open(Path(directory, "laptop.img.xz"), "wb") as stream:
            stream.write(compressor.compress(image))
            for _ in range(1024 - 8):
                stream.write(compressor.compress(bytes(1 << 20)))
            stream.write(compressor.compress(bytes((8 << 20) - len(image) % (8 << 20))) + compressor.flush())
        environment = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        run = subprocess.run([sys.executable, "-m", "flagsift", "laptop.img.xz"], cwd=directory, env=environment, capture_output=True, text=True)
    output.write_text(json.dumps([{"command": "flagsift laptop.img.xz", "output": run.stdout.splitlines()}], indent=1) + "\n", encoding="utf-8")


def draw(source: Path, output: Path, font_path: str) -> None:
    from PIL import Image, ImageDraw, ImageFont
    scenes = json.loads(source.read_text(encoding="utf-8"))
    columns, size, line, margin = 92, 17, 25, 22
    font = ImageFont.truetype(font_path, size)
    step = font.getlength("M")
    wrapped = []
    for scene in scenes:
        rows = []
        for text in scene["output"]:
            first, indent = True, len(text) - len(text.lstrip()) + (3 if text.lstrip()[:2] in ("1.", "2.", "3.", "4.", "5.", "6.") else 7)
            while text:
                cut = len(text) if len(text) <= columns else text.rfind(" ", indent + 1, columns)
                cut = cut if cut > 0 else columns
                rows.append((text[:cut], first))
                text, first = text[cut:].strip(), False
                text = " " * indent + text if text else ""
        wrapped.append(rows)
    width = int(columns * step) + 2 * margin
    height = 44 + (max(map(len, wrapped)) + 2) * line + margin
    colours = {"FLAG": "#7ee787", "likely": "#ffb454", "what": "#79c0ff", "seen": "#8b949e", "note": "#8b949e", "maybe": "#ffb454",
               "EXPLAINED": "#7ee787", "DUPLICATE": "#8b949e", "CONTRADICTED": "#79c0ff", "UNEXPLAINED": "#ffb454", "INCONCLUSIVE": "#ffb454"}
    frames, times = [], []

    def frame(command, rows, milliseconds, cursor=False):
        image = Image.new("RGB", (width, height), "#0d1117")
        pen = ImageDraw.Draw(image)
        pen.rectangle((0, 0, width, 34), fill="#161b22")
        for index, colour in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
            pen.ellipse((16 + 22 * index, 11, 28 + 22 * index, 23), fill=colour)
        pen.text((margin, 44), "$ ", font=font, fill="#7ee787")
        pen.text((margin + 2 * step, 44), command + ("\u2588" if cursor else ""), font=font, fill="#f0f6fc")
        for index, (text, _) in enumerate(rows):
            word = text.split()[0] if text.split() else ""
            y = 44 + (index + 1.3) * line
            if word in colours and text.startswith("  " + word):
                split = 16 if word.isupper() and word != "FLAG" else 9
                pen.text((margin, y), text[:split], font=font, fill=colours[word])
                bright = word in ("FLAG", "likely")
                pen.text((margin + split * step, y), text[split:], font=font, fill=colours[word] if bright else "#c9d1d9")
            elif "[deleted] " in text:
                pen.text((margin, y), text, font=font, fill="#ffb454")
            else:
                pen.text((margin, y), text, font=font, fill="#f0f6fc" if text.endswith(":") else "#c9d1d9")
        frames.append(image)
        times.append(milliseconds)

    for scene, rows in zip(scenes, wrapped):
        command = scene["command"]
        for end in range(0, len(command) + 1, 2):
            frame(command[:end], [], 70, True)
        frame(command, [], 250, True)
        for end in range(3, len(rows), 3):
            frame(command, rows[:end], 60)
        frame(command, rows, 1800 + 260 * len(rows))
    palette = max(frames, key=lambda image: len(image.getcolors(1 << 20))).quantize(64)
    finished = [image.quantize(palette=palette, dither=0) for image in frames]
    finished[0].save(output, save_all=True, append_images=finished[1:], duration=times, loop=0, optimize=True, disposal=1)


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    options.add_argument("action", choices=("record", "record-why", "record-disk", "draw"))
    options.add_argument("paths", nargs="+", type=Path)
    options.add_argument("--font", default="DejaVuSansMono.ttf")
    chosen = options.parse_args()
    if chosen.action == "record":
        record(chosen.paths[0])
    elif chosen.action == "record-why":
        record_why(chosen.paths[0])
    elif chosen.action == "record-disk":
        record_disk(chosen.paths[0])
    else:
        draw(chosen.paths[0], chosen.paths[1], chosen.font)
