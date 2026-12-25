"""Create harmless artifacts whose useful fields occur late in a long check."""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import struct
import zlib

TAIL = b"FLAGSIFT_COMPACT_DEMO_TAIL\n"


def png_bytes(*, with_tail: bool = True) -> bytes:
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    for i in range(180):
        data += chunk(b"tEXt", b"Comment\0synthetic-" + str(i).encode("ascii"))
    data += chunk(b"IDAT", zlib.compress(b"\0\0\0\0")) + chunk(b"IEND", b"")
    return data + (TAIL if with_tail else b"")


def jwks_bytes(*, with_observation: bool = True) -> bytes:
    def encoded(value):
        return base64.urlsafe_b64encode(value.to_bytes((value.bit_length() + 7) // 8, "big")).rstrip(b"=").decode("ascii")
    keys = [{"kty": "RSA", "n": encoded(3233), "e": encoded(17)} for _ in range(16)]
    if with_observation:
        keys[-1] = {"kty": "RSA", "n": encoded(49), "e": encoded(3)}
    return (json.dumps({"keys": keys}, indent=2) + "\n").encode()


def write_inputs(output: Path) -> None:
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, data in (("compact-demo.png", png_bytes()), ("compact-jwks.json", jwks_bytes())):
        fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="New directory for the PNG and public-only JWKS")
    args = parser.parse_args()
    previous = os.umask(0o077)
    try:
        write_inputs(args.out)
        print("Created compact-demo.png and compact-jwks.json; no collectors or network requests ran.")
    finally:
        os.umask(previous)
