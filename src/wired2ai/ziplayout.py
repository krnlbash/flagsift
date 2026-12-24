"""Bounded location of ZIP archives that share a file with other bytes.

Archives are accepted from their directory structure, never from a signature
alone. Nothing is extracted or decompressed, and no candidate is preferred when
several fit: every outermost archive is reported with absolute file offsets.
"""

from __future__ import annotations

import io
import struct
import zipfile
from dataclasses import dataclass, field

METHOD = "zip-layout-0.1"
EOCD = b"PK\x05\x06"
CENTRAL = b"PK\x01\x02"
LOCAL = b"PK\x03\x04"
MAX_ENTRIES = 2000
MAX_DIRECTORY_BYTES = 4 * 1024 * 1024
MAX_SIGNATURES = 4096
MAX_ENTRIES_WALKED = 20000
MAX_ARCHIVES = 8


@dataclass
class Archive:
    offset: int              # first local file header
    end: int                 # exclusive; includes the archive comment
    directory_offset: int
    directory_bytes: int
    eocd_offset: int
    offset_base: int         # file position that recorded ZIP offsets are relative to
    entry_count: int
    comment_bytes: int
    nested: int = 0
    infos: list = field(default_factory=list, repr=False)


class _Unsupported(ValueError):
    """A plausible archive outside this parser's scope, as opposed to stray bytes."""


def _admit(data: bytes, eocd: int, allowance: int) -> tuple[Archive | None, int]:
    """Validate one end record; return the archive and directory entries walked."""
    if eocd + 22 > len(data):
        return None, 0
    disk, cd_disk, disk_count, count, size, recorded, comment = struct.unpack_from("<4H2IH", data, eocd + 4)
    end = eocd + 22 + comment
    if end > len(data):
        return None, 0
    if count == 0xffff or size == 0xffffffff or recorded == 0xffffffff:
        # Only call it ZIP64 when its locator is where the format requires it.
        if eocd >= 20 and data[eocd - 20:eocd - 16] == b"PK\x06\x07":
            raise _Unsupported("ZIP64")
        return None, 0
    if disk or cd_disk or disk_count != count or not count:
        return None, 0
    # The directory must end where the end record starts, so its real position
    # is known even when recorded offsets ignore the bytes in front.
    directory = eocd - size
    base = directory - recorded
    if size < 46 or directory < 0 or base < 0 or data[directory:directory + 4] != CENTRAL:
        return None, 0
    if count > MAX_ENTRIES or size > MAX_DIRECTORY_BYTES:
        raise _Unsupported("directory limits")
    if count > allowance:
        raise _Unsupported("scan budget")
    cursor, first = directory, directory
    for walked in range(1, count + 1):
        if cursor + 46 > eocd or data[cursor:cursor + 4] != CENTRAL:
            return None, walked
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, cursor + 28)
        header = struct.unpack_from("<I", data, cursor + 42)[0]
        if header == 0xffffffff:
            raise _Unsupported("ZIP64")
        header += base
        if header + 30 > directory or data[header:header + 4] != LOCAL:
            return None, walked
        first = min(first, header)
        cursor += 46 + name_len + extra_len + comment_len
    if cursor != eocd:
        return None, count
    return Archive(first, end, directory, size, eocd, base, count, comment), count


def _read_directory(data: bytes, archive: Archive) -> list[zipfile.ZipInfo]:
    """Decode entry metadata from the directory only; member bytes are not passed on."""
    end_record = struct.pack("<4s4H2IH", EOCD, 0, 0, archive.entry_count, archive.entry_count,
                             archive.directory_bytes, 0, 0)
    directory = data[archive.directory_offset:archive.eocd_offset]
    with zipfile.ZipFile(io.BytesIO(directory + end_record)) as parsed:
        infos = parsed.infolist()
    if len(infos) != archive.entry_count:
        raise ValueError("ZIP directory entry count mismatch")
    return infos


def locate_archives(data: bytes) -> dict:
    """Return outermost archives in file order plus explicit scan accounting."""
    accepted, unsupported = [], {}
    signatures = walked = 0
    limited = False
    # Work backwards: a real end record is usually near the end of the file.
    position = data.rfind(EOCD)
    while position >= 0:
        if signatures >= MAX_SIGNATURES or walked >= MAX_ENTRIES_WALKED:
            limited = True
            break
        signatures += 1
        try:
            archive, steps = _admit(data, position, MAX_ENTRIES_WALKED - walked)
            walked += steps
            if archive is not None:
                accepted.append(archive)
        except _Unsupported as exc:
            reason = str(exc)
            if reason == "scan budget":
                limited = True
            else:
                unsupported[reason] = unsupported.get(reason, 0) + 1
        position = data.rfind(EOCD, 0, position + 3) if position else -1

    accepted.sort(key=lambda item: (item.offset, -item.end))
    outer, overlaps, widest = [], 0, None
    for archive in accepted:
        # A stored inner ZIP, or one inside a comment, belongs to its container.
        # Sorted starts make the furthest end sufficient to detect containment.
        if widest is not None and archive.end <= widest.end:
            widest.nested += 1
            continue
        if widest is not None and archive.offset < widest.end:
            overlaps += 1
        outer.append(archive)
        widest = archive

    archives, unreadable = [], 0
    for archive in outer[:MAX_ARCHIVES]:
        try:
            archive.infos = _read_directory(data, archive)
        except (ValueError, struct.error, zipfile.BadZipFile, NotImplementedError):
            unreadable += 1
            continue
        archives.append(archive)
    return {"archives": archives, "archives_seen": len(outer), "overlaps": overlaps,
            "unreadable": unreadable, "unsupported": unsupported,
            "signatures_examined": signatures, "scan_limited": limited}


def describe_layout(located: dict, size: int) -> dict:
    """Turn located archives into report fields; no names or payload bytes."""
    archives = located["archives"]
    rows = [{"archive_index": index, "archive_offset": item.offset, "archive_bytes": item.end - item.offset,
             "archive_end_exclusive": item.end, "directory_offset": item.directory_offset,
             "end_record_offset": item.eocd_offset, "comment_bytes": item.comment_bytes,
             "entry_count": item.entry_count, "nested_archives": item.nested,
             "offset_base": item.offset_base, "offsets_fit_copy": item.offset_base == item.offset}
            for index, item in enumerate(archives)]
    last = max(item.end for item in archives)
    return {"method": METHOD, "archives": rows, "archives_seen": located["archives_seen"],
            "overlaps": located["overlaps"], "unreadable_archives": located["unreadable"],
            "unsupported_candidates": located["unsupported"],
            "leading_bytes": min(item.offset for item in archives),
            "trailing_offset": last, "trailing_bytes": size - last,
            "signatures_examined": located["signatures_examined"], "scan_limited": located["scan_limited"],
            "limit": "Directory-validated, non-ZIP64, non-empty archives only. Offsets are absolute in the original file. "
                     "offsets_fit_copy is false when recorded ZIP offsets would not match a copy of only that range."}


def layout_messages(layout: dict) -> list[str]:
    messages = []
    for row in layout["archives"]:
        messages.append(f"ZIP archive located at offset {row['archive_offset']}: {row['archive_bytes']} bytes, "
                        f"{row['entry_count']} entries")
    if layout["archives_seen"] > 1:
        messages.insert(0, f"{layout['archives_seen']} separate ZIP archives fit this file; none was preferred")
    if layout["overlaps"]:
        messages.insert(0, f"{layout['overlaps']} ZIP archive ranges overlap; boundaries are ambiguous")
    if layout["trailing_bytes"]:
        messages.append(f"{layout['trailing_bytes']} bytes follow the last located ZIP archive at offset {layout['trailing_offset']}")
    return messages


def layout_incomplete(layout: dict) -> bool:
    return bool(layout["scan_limited"] or layout["overlaps"] or layout["unreadable_archives"]
                or layout["unsupported_candidates"] or layout["archives_seen"] > len(layout["archives"]))


def layout_notes(layout: dict) -> list[str]:
    notes = []
    if layout["archives_seen"] > len(layout["archives"]):
        notes.append(f"Described {len(layout['archives'])} of {layout['archives_seen']} located ZIP archives (selection limit {MAX_ARCHIVES}).")
    if layout["overlaps"]:
        notes.append("Located ZIP ranges overlap; compare each candidate manually before relying on a boundary.")
    notes.extend(search_notes({"unsupported": layout["unsupported_candidates"], "scan_limited": layout["scan_limited"]}))
    return notes


def search_notes(located: dict) -> list[str]:
    """Explain incomplete searches even when no archive was located."""
    notes = []
    if located["unsupported"]:
        found = ", ".join(f"{name}={count}" for name, count in sorted(located["unsupported"].items()))
        notes.append(f"ZIP end records outside the supported scope were not described: {found}.")
    if located["scan_limited"]:
        notes.append(f"ZIP search stopped at its limit ({MAX_SIGNATURES} end-record signatures or {MAX_ENTRIES_WALKED} "
                     "directory entries); archives earlier in the file may be missing.")
    return notes
