"""Create harmless practice challenges with known flags, plus decoy controls."""

from __future__ import annotations

import argparse
import base64
import gzip
import io
import json
import os
from pathlib import Path
import struct
import zipfile
import zlib


def _flag(name: str) -> bytes:
    return b"practiceCTF{" + name.replace("-", "_").encode() + b"}"


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff)


def png(message: bytes = b"", *, text: bytes = b"", size: int = 48) -> bytes:
    """Return a gradient RGB image, optionally with row-order RGB low-bit data."""
    pixels = bytearray((x * 5 + y * 3 + channel * 40) & 254 for y in range(size) for x in range(size) for channel in range(3))
    for index, bit in enumerate("".join(f"{byte:08b}" for byte in message)):
        pixels[index] |= int(bit)
    rows = b"".join(b"\0" + bytes(pixels[y * size * 3:(y + 1) * size * 3]) for y in range(size))
    extra = _chunk(b"zTXt", b"Comment\0\0" + zlib.compress(text)) if text else b""
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + extra
            + _chunk(b"IDAT", zlib.compress(rows)) + _chunk(b"IEND", b""))


def archive(members) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as output:
        for name, body in members:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.create_system, info.compress_type = 3, zipfile.ZIP_DEFLATED
            output.writestr(info, body)
    return stream.getvalue()


def jpeg(comment: bytes = b"") -> bytes:
    """Return marker-valid JPEG structure; it is not a viewable picture."""
    segment = b"\xff\xfe" + struct.pack(">H", len(comment) + 2) + comment if comment else b""
    return bytes.fromhex("ffd8ffe000104a46494600010100000100010000") + segment + b"\xff\xd9"


def _shift(text: bytes, amount: int) -> bytes:
    return bytes((b - 65 + amount) % 26 + 65 if 65 <= b <= 90 else (b - 97 + amount) % 26 + 97 if 97 <= b <= 122 else b for b in text)


# Fixed synthetic primes; far too small or too close for real use.
P, Q = (1 << 521) - 1, (1 << 607) - 1
NEAR_P = (1 << 255) - 31
NEAR_Q = (1 << 255) - 19


def _rsa(n: int, e: int, name: str) -> bytes:
    return f"N = {n}\ne = {e}\nct = {pow(int.from_bytes(_flag(name), 'big'), e, n)}\n".encode()


PROSE = ("The harbour was quiet when the first boats came back with the morning tide. Nobody on the wall spoke, "
         "because everyone could see that one of them was missing. An old man counted the masts twice and then sat "
         "down on a coil of rope. He had taught half of those sailors how to read the wind.\n")


def _letters(text: bytes, change) -> bytes:
    """Apply change(value, index) to the letters only."""
    out, index = [], 0
    for char in text.decode():
        if char.isalpha():
            base = 65 if char.isupper() else 97
            char = chr(base + change(ord(char) - base, index) % 26)
            index += 1
        out.append(char)
    return "".join(out).encode()


def _vigenere(text: bytes, key: str) -> bytes:
    return _letters(text, lambda value, index: value + ord(key[index % len(key)]) - 97)


def _substitute(text: bytes) -> bytes:
    order = "qmzfwxtdrkhavosynbpjiuclge"
    return _letters(text, lambda value, _: ord(order[value]) - 97)


def _rails(text: str, rails: int) -> bytes:
    cycle, rows = 2 * rails - 2, [""] * rails
    for index, char in enumerate(text):
        rows[min(index % cycle, cycle - index % cycle)] += char
    return "".join(rows).encode()


def _bits(message: bytes, zero: str, one: str) -> str:
    return "".join(f"{byte:08b}" for byte in message).replace("0", zero).replace("1", one)


def challenges() -> dict[str, tuple[bytes, bool, list[str]]]:
    """Map filename to content, whether a flag is expected, and extra CLI options."""
    noise = bytes((i * 73 + 41) & 255 for i in range(400))
    onion = _flag("onion")
    for step in (base64.b64encode, lambda v: v.hex().encode(), lambda v: gzip.compress(v, mtime=0), base64.b32encode, base64.b64encode):
        onion = step(onion)
    nested = archive([("flag.txt", _flag("zip-nested"))])
    for level in range(4):
        nested = archive([(f"level{level}.zip", nested)])
    return {
        "plain.bin": (noise + _flag("plain") + noise, True, []),
        "utf16.bin": (noise + _flag("utf16").decode().encode("utf-16le") + noise, True, []),
        "reversed.txt": (b"read me backwards: " + _flag("reversed")[::-1] + b"\n", True, []),
        "rot13.txt": (_shift(_flag("rot13"), 13) + b"\n", True, []),
        "caesar7.txt": (_shift(_flag("caesar7"), 7) + b"\n", True, []),
        "xor-byte.bin": (noise + bytes(b ^ 0x5a for b in _flag("xor-byte")) + noise, True, []),
        "onion.txt": (onion + b"\n", True, []),
        "binary.txt": (" ".join(f"{b:08b}" for b in _flag("binary")).encode() + b"\n", True, []),
        "rsa-cube.txt": (_rsa(P * Q, 3, "rsa-cube"), True, []),
        "rsa-close.txt": (_rsa(NEAR_P * NEAR_Q, 65537, "rsa-close"), True, []),
        "png-text.png": (png(text=_flag("png-text")), True, []),
        "png-lsb.png": (png(_flag("png-lsb")), True, []),
        "jpeg-comment.jpg": (jpeg(_flag("jpeg-comment")), True, []),
        "zip-member.zip": (archive([("readme.txt", b"look deeper\n"), ("flag.txt", _flag("zip-member"))]), True, ["--deep"]),
        "zip-nested.zip": (nested, True, ["--deep"]),
        "png-zip.png": (png() + archive([("flag.txt", _flag("png-zip"))]), True, ["--deep"]),
        "vigenere.txt": (_vigenere(PROSE.encode() + _flag("vigenere"), "lantern"), True, []),
        "substitution.txt": (_substitute(PROSE.encode() + _flag("substitution")), True, []),
        "atbash.txt": (_letters(_flag("atbash"), lambda value, _: 25 - value), True, ["--flag-format", "practiceCTF"]),
        "rail-fence.txt": (_rails(_flag("rail-fence").decode(), 3), True, []),
        "xor-key.bin": (bytes(byte ^ b"tide"[i % 4] for i, byte in enumerate(PROSE.encode() + _flag("xor-key"))), True, []),
        "brainfuck.txt": ("".join("+" * byte + ".>" for byte in _flag("brainfuck")).encode(), True, []),
        "invisible.txt": (("Nothing here" + _bits(_flag("invisible"), "\u200b", "\u200c") + ".\n").encode(), True, []),
        "control-prose.txt": (PROSE.encode(), False, []),
        "control-code.txt": (b"for{i} h1{color:red} try{run()} if(flag[index]) config{debug:true}\nmap = {flag: 1}\n", False, []),
        "control-noise.bin": (b"".join(zlib.crc32(struct.pack(">I", i)).to_bytes(4, "big") for i in range(50000)), False, []),
        "control-image.png": (png(), False, []),
        "control-zip.zip": (archive([("notes.txt", b"nothing to find here\n")]), False, ["--deep"]),
    }


def expected_flag(filename: str) -> str:
    return _flag(filename.rsplit(".", 1)[0]).decode()


def evaluate(triage: bool = True) -> dict:
    """Run scan, and optionally triage, on every challenge in a temporary directory."""
    import contextlib
    import tempfile
    from flagsift import __version__
    from flagsift.cli import main
    rows = []
    with tempfile.TemporaryDirectory(prefix="flagsift-practice-") as directory:
        inputs = Path(directory) / "inputs"
        write_inputs(inputs)
        for name, (_, has_flag, options) in challenges().items():
            output = Path(directory) / ("run-" + name)
            with contextlib.redirect_stdout(io.StringIO()):
                status = main(["triage", str(inputs / name), "--out", str(output), *options]) if triage else 0
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                main(["--json", *(option for option in options if option != "--deep"), str(inputs / name)])
            scanned = [row for row in [flag for item in json.loads(printed.getvalue())["results"] for flag in item["flags"]] if row["confidence"] == "strong"]
            checks = json.loads((output / "report.json").read_text(encoding="utf-8"))["checks"] if triage else []
            in_report = any(row["text"] == expected_flag(name) for check in checks for row in check["data"].get("flags", []))
            match = next((row["method"] for row in scanned if row["text"] == expected_flag(name)), None)
            rows.append({"name": name, "options": options, "flag_expected": has_flag, "exit": status,
                         "flag_found": match is not None, "method": match, "also_found_by_triage": in_report,
                         "other_strong_candidates": sum(row["text"] != expected_flag(name) for row in scanned)})
    return {"flagsift": __version__, "scope": "Constructed practice files; not a measure of success on real challenges.",
            "found": sum(row["flag_found"] for row in rows), "expected": sum(row["flag_expected"] for row in rows),
            "controls_with_candidates": sum(row["other_strong_candidates"] > 0 for row in rows if not row["flag_expected"]), "cases": rows}


def write_inputs(output: Path) -> None:
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, (data, _, _) in challenges().items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", type=Path, help="New directory for the practice files")
    group.add_argument("--evaluate", action="store_true", help="Run flagsift on every file and print the results as JSON")
    args = parser.parse_args()
    if args.evaluate:
        print(json.dumps(evaluate(), indent=2))
    else:
        write_inputs(args.out)
        print(f"Created {len(challenges())} practice files. Expected flags look like practiceCTF{{name_of_file}}.")
