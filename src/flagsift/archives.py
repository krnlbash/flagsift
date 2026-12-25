"""Open downloads in memory: ZIP, tar, and single gzip, bzip2 or xz files.

Nothing is written to disk. Members are read one at a time with limits on their size, number,
total and nesting. Documents and apps that only use ZIP as a container are not opened here.
"""

from __future__ import annotations

import bz2
import io
import lzma
import posixpath
import re
import struct
import tarfile
import zlib
from dataclasses import dataclass, field

from .members import read_member
from .ziplayout import locate_archives

MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_STREAM_BYTES = 1024 * 1024 * 1024  # how far a compressed tar is followed
MAX_MEMBERS = 500
MAX_NESTING = 3
# A ZIP with one of these is an Office file, app, Java archive, e-book or model, not a wrapper.
WHOLE = re.compile(r"\[Content_Types\]\.xml|AndroidManifest\.xml|META-INF/MANIFEST\.MF|mimetype|(?:[^/]+/)?data\.pkl", re.I)
NAMES = {b"\x1f\x8b\x08": "gzip", b"BZh": "bzip2", b"\xfd7zXZ\0": "xz"}
SUFFIXES = {"gzip": (".gz", ".gzip"), "bzip2": (".bz2",), "xz": (".xz",)}


@dataclass
class Budget:
    """What is left for one run, shared by all archives in it."""
    members: int = MAX_MEMBERS
    total: int = MAX_TOTAL_BYTES


@dataclass
class Member:
    name: str
    data: bytes = b""
    size: int = 0
    problem: str = ""     # why the content could not be read
    identity: str = ""    # stands in for the content when there is a problem


@dataclass
class Archive:
    what: str
    names: list = field(default_factory=list)   # what is inside, including folders and links
    dates: list = field(default_factory=list)   # times, owners and modes
    comment: bytes = b""
    around: bytes = b""                         # bytes before and after the archive
    notes: list = field(default_factory=list)


def _clean_name(name: str, used: set) -> str:
    """Turn a stored name into a relative label. It is never used as a path on disk."""
    label = posixpath.normpath("/" + name.replace("\\", "/")).lstrip("/")[:400] or "unnamed"
    unique, number = label, 2
    while unique in used:
        unique, number = f"{label}#{number}", number + 1
    used.add(unique)
    return unique


def _expand(data: bytes, kind: str, limit: int) -> tuple[bytes, bool]:
    """Decompress at most limit bytes; the flag says whether the end was reached."""
    if kind == "gzip":
        output, rest = bytearray(), data
        while rest[:2] == b"\x1f\x8b" and len(output) < limit:  # gzip files can be joined
            stream = zlib.decompressobj(31)
            output += stream.decompress(rest, limit - len(output))
            if not stream.eof:
                return bytes(output), False
            rest = stream.unused_data
        return bytes(output), rest[:2] != b"\x1f\x8b"
    stream = bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor(memlimit=256 * 1024 * 1024)
    return stream.decompress(data, limit), stream.eof


def _zip_members(data: bytes, located: list, archive: Archive, budget: Budget):
    used: set = set()
    for item in located:
        for info in item.infos:
            if info.is_dir():
                continue
            if budget.members <= 0 or budget.total <= 0:
                archive.notes.append("Stopped at a limit: not every file inside was read.")
                return
            budget.members -= 1
            name, stored = _clean_name(info.filename, used), f"crc {info.CRC:08x} size {info.file_size}"
            if info.flag_bits & 1:
                header = item.offset_base + info.header_offset
                raw = "" if info.CRC else data[header:header + 60 + min(info.compress_size, 4096)].hex()  # some locked files store no checksum
                yield Member(name, size=info.file_size, problem="needs a password", identity=stored + raw)
                continue
            try:
                body, cut = read_member(data, item, info, min(MAX_MEMBER_BYTES, budget.total))
            except (ValueError, struct.error, zlib.error):
                yield Member(name, size=info.file_size, problem="could not be unpacked", identity=stored)
                continue
            budget.total -= len(body)
            yield Member(name, body, max(info.file_size, len(body) + 1) if cut else len(body))


def _tar_members(data: bytes, archive: Archive, budget: Budget):
    used: set = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as source:
            for info in source:
                archive.names.append((info.name, info.type.decode("latin-1"), info.linkname))
                archive.dates.append((info.name, int(info.mtime), info.uid, info.gid, info.uname, info.gname, info.mode))
                if len(archive.names) > 20 * MAX_MEMBERS or info.offset_data + info.size > MAX_STREAM_BYTES:
                    archive.notes.append("Stopped at a limit: not every file inside was read.")
                    return
                if not info.isreg():
                    continue
                if budget.members <= 0 or budget.total <= 0:
                    archive.notes.append("Stopped at a limit: not every file inside was read.")
                    return
                budget.members -= 1
                body = source.extractfile(info).read(min(MAX_MEMBER_BYTES, budget.total))
                budget.total -= len(body)
                yield Member(_clean_name(info.name, used), body, max(info.size, len(body)))
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error, lzma.LZMAError):
        archive.notes.append("The archive is damaged: files after the damage are missing.")


def _single_member(name: str, data: bytes, kind: str, archive: Archive, budget: Budget):
    body, complete = _expand(data, kind, min(MAX_MEMBER_BYTES, budget.total))
    budget.members -= 1
    budget.total -= len(body)
    label = posixpath.basename(name.replace("\\", "/"))
    for suffix in SUFFIXES[kind]:
        if label.lower().endswith(suffix) and len(label) > len(suffix):
            label = label[:-len(suffix)]
            break
    else:
        label = "content"
    if not complete:
        archive.notes.append("Only the beginning was unpacked: the rest is damaged or over the limit.")
    yield Member(label, body, len(body) + (not complete))


def open_archive(name: str, data: bytes, budget: Budget, depth: int = 0):
    """Return (archive, member iterator), or None when data is not a wrapper this can open."""
    if depth >= MAX_NESTING or budget.members <= 0 or budget.total <= 0:
        return None
    if data[:4] == b"PK\x03\x04":
        located = locate_archives(data)["archives"]
        infos = [info for item in located for info in item.infos]
        if not infos or any(WHOLE.fullmatch(info.filename) for info in infos):
            return None
        files = sum(not info.is_dir() for info in infos)
        archive = Archive(f"ZIP archive, {files} file{'s' * (files != 1)}", [(info.filename,) for info in infos],
                          [(info.filename, *info.date_time, info.external_attr, info.extra.hex()) for info in infos],
                          b"".join(data[item.end - item.comment_bytes:item.end] for item in located if item.comment_bytes),
                          data[:located[0].offset] + data[max(item.end for item in located):])
        return archive, _zip_members(data, located, archive, budget)
    kind = next((label for magic, label in NAMES.items() if data.startswith(magic)), None)
    start = data[:512]
    if kind:
        try:
            start = _expand(data, kind, 512)[0]
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError, MemoryError):
            return None
    if start[257:262] == b"ustar":
        archive = Archive("tar archive" + (f" ({kind})" if kind else ""))
        return archive, _tar_members(data, archive, budget)
    if kind and start:
        archive = Archive(f"{kind} compressed file")
        if kind == "gzip":
            archive.dates.append(struct.unpack_from("<I", data, 4))
        try:
            return archive, iter(list(_single_member(name, data, kind, archive, budget)))
        except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError, MemoryError):
            return None
    return None
