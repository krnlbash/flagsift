"""Create harmless files whose ZIP archive is surrounded by other bytes."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import struct
import zipfile
import zlib

TAIL = b"FLAGSIFT_ZIP_DEMO_TAIL\n"


def zip_bytes(members=(("notes/readme.txt", b"Harmless flagsift ZIP demo.\n"), ("marker.txt", b"SYNTHETIC_MARKER\n"))) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_STORED) as archive:
        for name, body in members:
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.create_system = 3  # identical bytes on every host
            info.external_attr = 0o600 << 16
            archive.writestr(info, body)
    return stream.getvalue()


def png_bytes() -> bytes:
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    # A stored deflate block avoids differences between zlib builds.
    pixels = b"\0\0\0\0"
    stored = b"\x78\x01\x01" + struct.pack("<HH", len(pixels), len(pixels) ^ 0xffff) + pixels + struct.pack(">I", zlib.adler32(pixels))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", stored) + chunk(b"IEND", b""))


def cases() -> dict[str, bytes]:
    archive = zip_bytes()
    jpeg_markers = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")  # markers only, not a viewable image
    return {"plain.zip": archive, "tail.zip": archive + TAIL, "prefix.bin": b"\x00\xff" * 32 + archive,
            "png-zip.png": png_bytes() + archive + TAIL, "jpeg-zip.jpg": jpeg_markers + archive,
            "two-zips.zip": archive + zip_bytes((("second.txt", b"Second synthetic archive.\n"),))}


def evaluate() -> dict:
    """Run only the built-in parsers in memory; no collectors or extraction."""
    from flagsift import __version__
    from flagsift.files import identify
    from flagsift.forensics import find_embedded_zip, inspect_whole_zip
    rows = []
    for name, data in cases().items():
        try:
            whole = {"entry_count": inspect_whole_zip(data)["entry_count"]}
        except ValueError as exc:
            whole = {"error": str(exc)}
        located, notes = find_embedded_zip(data)
        rows.append({"name": name, "size_bytes": len(data), "format_hint": identify(data), "whole_file_parser": whole,
                     "located": {"entry_names": [row["name"] for row in located["entries"]], "layout": located["layout"],
                                 "anomalies": located["anomalies"], "notes": notes}})
    return {"flagsift": __version__, "scope": "Constructed inputs; built-in parsers only, not a collection report.", "cases": rows}


def write_inputs(output: Path) -> None:
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, data in cases().items():
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", type=Path, help="New directory for the six synthetic inputs")
    group.add_argument("--evaluate", action="store_true", help="Print located layouts as JSON without writing files")
    args = parser.parse_args()
    if args.evaluate:
        print(json.dumps(evaluate(), indent=2))
    else:
        previous = os.umask(0o077)
        try:
            write_inputs(args.out)
            print("Created six synthetic inputs; no collectors, extraction or network requests ran.")
        finally:
            os.umask(previous)
