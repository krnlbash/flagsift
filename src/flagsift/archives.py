"""Open downloads in memory: ZIP, tar, and single gzip, bzip2 or xz files.

Nothing is written to disk. Members are read one at a time with limits on their size, number,
total and nesting. Documents and apps that only use ZIP as a container are not opened here.
"""

from __future__ import annotations

import bz2
import email
import email.policy
import io
import lzma
import posixpath
import re
import struct
import tarfile
import zlib
from dataclasses import dataclass, field

from .disks import BytesSource, FileSource, Source, SparseSource, looks_like_disk, open_disk
from .members import read_member
from .ziplayout import locate_archives

MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_STREAM_BYTES = 1024 * 1024 * 1024  # how far a compressed tar is followed
MAX_MEMBERS = 500
MAX_NESTING = 5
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
    source: Source | None = None    # random access, for content that is larger than data


@dataclass
class Archive:
    what: str
    names: list = field(default_factory=list)   # what is inside, including folders and links
    dates: list = field(default_factory=list)   # times, owners and modes
    comment: bytes = b""
    around: bytes = b""                         # bytes before and after the archive
    notes: list = field(default_factory=list)
    facts: list = field(default_factory=list)
    wrapper: bool = True                        # False when the container itself is evidence, such as a disk


# Files that belong to the operating system come last when not everything can be read.
SYSTEM = re.compile(r"(?i)(?:\$Extend|System Volume Information|Windows|Program Files(?: \(x86\))?|usr|lib|lib64|bin|sbin|boot|proc|sys)/")


def _disk_members(disk, archive: Archive, budget: Budget):
    items = [item for _, files in disk.volumes for item in files]
    archive.notes += disk.notes
    gone, hidden = sum(item.deleted for item in items), sum(item.note == "hidden stream" for item in items)
    archive.facts.append(f"{len(items)} files" + (f", {gone} of them deleted" if gone else "") + (f", {hidden} hidden streams" if hidden else ""))
    if not items and not archive.notes:
        archive.notes.append("No files could be listed: the file system is empty or damaged.")
    items.sort(key=lambda item: (SYSTEM.match(item.path) is not None, not (item.deleted or item.note), item.source.size > MAX_MEMBER_BYTES))
    used: set = set()
    for item in items:
        if budget.members <= 0 or budget.total <= 0:
            archive.notes.append("Stopped at a limit: not every file on the disk was read.")
            return
        budget.members -= 1
        large = item.source.size > MAX_MEMBER_BYTES
        # Large files are usually filler or another disk, so their beginning is enough to tell.
        body = item.source.read(0, min(1 << 20 if large else item.source.size, budget.total))
        budget.total -= len(body)
        name = _clean_name(item.path, used)
        yield Member(("[deleted] " if item.deleted else "") + name, body, item.source.size, source=item.source if large else None)


MAIL = re.compile(rb"(?:From |[A-Za-z][A-Za-z-]+: )")


def _mail_members(message, archive: Archive, budget: Budget):
    used: set = set()
    for number, part in enumerate(message.walk(), 1):
        if part.is_multipart():
            continue
        if budget.members <= 0 or budget.total <= 0:
            archive.notes.append("Stopped at a limit: not every part of the email was read.")
            return
        body = (part.get_payload(decode=True) or b"")[:min(MAX_MEMBER_BYTES, budget.total)]
        budget.members -= 1
        budget.total -= len(body)
        name = part.get_filename() or f"body-{number}" + (".html" if part.get_content_type() == "text/html" else ".txt" if part.get_content_maintype() == "text" else ".bin")
        yield Member(_clean_name(name, used), body, len(body))


def _open_mail(data: bytes):
    """Return a parsed email when it has parts that need decoding."""
    head = data[:16384]
    if not MAIL.match(head) or not re.search(rb"(?mi)^Subject: ", head) or not re.search(rb"(?mi)^(?:From|To|Received|Return-Path): ", head):
        return None
    message = email.message_from_bytes(data)
    encoded = any((part.get("Content-Transfer-Encoding") or "").lower() in ("base64", "quoted-printable") for part in message.walk())
    return message if message.is_multipart() or encoded else None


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
    source = SparseSource(data, kind) if not complete and looks_like_disk(body) else None
    if source:  # an image that is mostly empty is read in full
        archive.notes.clear()
        if not source.complete:
            archive.notes.append("The image is damaged or over the limit: its end is missing.")
    yield Member(label, body, source.size if source else len(body) + (not complete), source=source)


def open_archive(name: str, data: bytes, budget: Budget, depth: int = 0, source: Source | None = None):
    """Return (archive, member iterator), or None when data is not a wrapper this can open.

    source gives access to the whole input when data is only its beginning.
    """
    if depth >= MAX_NESTING or budget.members <= 0 or budget.total <= 0:
        return None
    if looks_like_disk(data):
        disk = open_disk(source or BytesSource(data))
        if disk:
            archive = Archive(disk.what, wrapper=False)
            return archive, _disk_members(disk, archive, budget)
    if source is not None:
        return None  # only disks can be read piece by piece
    message = _open_mail(data)
    if message is not None:
        attachments = sum(bool(part.get_filename()) for part in message.walk())
        archive = Archive("email message" + (f", {attachments} attachment{'s' * (attachments != 1)}" if attachments else ""), wrapper=False)
        return archive, _mail_members(message, archive, budget)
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
