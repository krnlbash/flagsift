"""Opt-in, in-memory search of ZIP members; nothing is written or executed."""

from __future__ import annotations

import struct
import zlib

from .flags import decode_layers, merge_flags, search_flags
from .images import inspect_png_content
from .ziplayout import LOCAL, locate_archives

MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MEMBERS = 200
MAX_NESTING = 8


def _read_member(data: bytes, archive, info, limit: int) -> tuple[bytes, bool]:
    """Return a bounded member prefix and whether it was cut."""
    header = archive.offset_base + info.header_offset
    if data[header:header + 4] != LOCAL:
        raise ValueError("local header missing")
    name_bytes, extra_bytes = struct.unpack_from("<HH", data, header + 26)
    start = header + 30 + name_bytes + extra_bytes
    if start + info.compress_size > archive.directory_offset:
        raise ValueError("member data outside archive")
    packed = data[start:start + info.compress_size]
    if info.compress_type == 0:
        return packed[:limit], len(packed) > limit
    if info.compress_type != 8:
        raise ValueError("unsupported compression method")
    stream = zlib.decompressobj(-15)
    body = stream.decompress(packed, limit)
    return body, not stream.eof


def search_members(data: bytes, extra=()) -> tuple[str, dict, list[str]]:
    rows, flags, notes = [], [], []
    encrypted = unreadable = cut = seen = 0
    remaining = MAX_TOTAL_BYTES
    stopped = False
    queue = [(data, "", 0)]
    while queue and not stopped:
        blob, prefix, depth = queue.pop(0)
        for index, archive in enumerate(locate_archives(blob)["archives"]):
            label = f"{prefix}[{index}] " if index else prefix
            for info in archive.infos:
                if info.is_dir():
                    continue
                if seen >= MAX_MEMBERS or remaining <= 0:
                    stopped = True
                    break
                seen += 1
                name = (label + info.filename)[:500]
                if info.flag_bits & 1:
                    encrypted += 1
                    rows.append({"member": name, "status": "encrypted"})
                    continue
                try:
                    body, truncated = _read_member(blob, archive, info, min(MAX_MEMBER_BYTES, remaining))
                except (ValueError, struct.error, zlib.error):
                    unreadable += 1
                    rows.append({"member": name, "status": "unreadable"})
                    continue
                remaining -= len(body)
                cut += truncated
                found = [row for row in search_flags(body, extra) if row["confidence"] == "strong"]
                found += decode_layers(body, extra)["flags"]
                if body.startswith(b"\x89PNG\r\n\x1a\n"):
                    found += inspect_png_content(body, extra)[1]["flags"]
                flags.extend({**row, "method": "zip member > " + row["method"], "member": name,
                              "offset_scope": "member content"} for row in found)
                rows.append({"member": name, "status": "truncated" if truncated else "searched", "bytes": len(body)})
                if b"PK\x05\x06" in body:
                    if depth + 1 < MAX_NESTING:
                        queue.append((body, name + " > ", depth + 1))
                    else:
                        stopped = True
    if encrypted:
        notes.append(f"{encrypted} encrypted members were not read; no password was attempted.")
    if unreadable:
        notes.append(f"{unreadable} members could not be read or use an unsupported compression method.")
    if cut:
        notes.append(f"{cut} members were cut at a size limit; only their beginning was searched.")
    if stopped:
        notes.append(f"Stopped at a limit: {MAX_MEMBERS} members, {MAX_TOTAL_BYTES} bytes or {MAX_NESTING} nested levels.")
    flags, count = merge_flags(flags)
    if count > len(flags):
        notes.append(f"Kept {len(flags)} of {count} flag candidates.")
    result = {"members": rows[:100], "members_seen": seen, "encrypted_members": encrypted, "flags": flags,
              "limit": "In-memory search only. Members are not written to disk, executed or CRC-checked."}
    if not seen:
        return "not_applicable", result, ["No supported non-empty ZIP archive was located."]
    return "partial" if notes or seen > 100 else "complete", result, notes
