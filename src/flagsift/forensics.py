"""Read-only bounded container and metadata inspection."""

from __future__ import annotations

import io
import re
import stat
import struct
import zipfile
import zlib
from pathlib import PurePosixPath
from collections.abc import Callable

from .crypto import byte_statistics, sampling_notes
from .files import FileInput
from .pcapng import UnsupportedPcapng, inspect_pcapng
from .images import inspect_jpeg, inspect_png_content
from .members import search_members
from .packets import PacketSummary
from .report import Report
from .runner import Runner
from .ziplayout import (describe_layout, layout_incomplete, layout_messages, layout_notes,
                        locate_archives, search_notes)


def inspect_png(data: bytes) -> dict:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("PNG signature missing")
    offset, chunks, anomalies = 8, [], []
    anomalies_seen = 0

    def anomaly(message: str) -> None:
        nonlocal anomalies_seen
        anomalies_seen += 1
        if len(anomalies) < 80:
            anomalies.append(message)

    dimensions = None
    idat_seen = False
    idat_closed = False
    ended = False
    count = 0
    while offset < len(data):
        count += 1
        if count > 4096:
            anomaly("Stopped after 4096 chunks")
            break
        if offset + 12 > len(data):
            raise ValueError(f"Truncated PNG chunk header at offset {offset}")
        length = struct.unpack_from(">I", data, offset)[0]
        kind = data[offset + 4:offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError(f"Chunk at offset {offset} exceeds input length")
        expected = struct.unpack_from(">I", data, offset + 8 + length)[0]
        actual = zlib.crc32(memoryview(data)[offset + 4:offset + 8 + length]) & 0xffffffff
        valid_crc = expected == actual
        # PNG names contain ASCII letters; escape every invalid byte losslessly.
        label = "".join(chr(byte) if 65 <= byte <= 90 or 97 <= byte <= 122 else f"\\x{byte:02x}" for byte in kind)
        if len(chunks) < 256:
            chunks.append({"type": label, "type_hex": kind.hex(), "offset": offset, "length": length, "crc_valid": valid_crc})
        if not all(65 <= byte <= 90 or 97 <= byte <= 122 for byte in kind):
            anomaly(f"Invalid PNG chunk type {label} at offset {offset}")
        if not valid_crc:
            anomaly(f"CRC mismatch for {label} at offset {offset}")
        if count == 1 and kind != b"IHDR":
            anomaly("First chunk is not IHDR")
        if kind == b"IHDR":
            if length != 13:
                anomaly("IHDR length is not 13")
            else:
                w, h, depth, colour, compression, filtering, interlace = struct.unpack_from(">IIBBBBB", data, offset + 8)
                dimensions = {"width": w, "height": h, "bit_depth": depth, "colour_type": colour,
                              "compression": compression, "filter": filtering, "interlace": interlace}
                if w == 0 or h == 0:
                    anomaly("Zero PNG dimension")
        if kind == b"IDAT":
            if idat_closed:
                anomaly("Non-consecutive IDAT chunks observed")
            idat_seen = True
        elif idat_seen:
            idat_closed = True
        offset = end
        if kind == b"IEND":
            ended = True
            if length != 0:
                anomaly("IEND payload is not empty")
            break
    if not idat_seen:
        anomaly("No IDAT chunk observed")
    if not ended:
        anomaly("IEND not reached")
    trailing_bytes = len(data) - offset if ended else None
    if trailing_bytes:
        anomalies_seen += 1
        # Keep this lead even when earlier chunk anomalies filled the display cap.
        anomalies.insert(0, f"Trailing data: {trailing_bytes} bytes after IEND at offset {offset}")
        del anomalies[80:]
    return {"dimensions": dimensions, "chunks": chunks, "chunks_seen": min(count, 4096),
            "iend_reached": ended, "trailing_offset": offset if ended else None,
            "trailing_bytes": trailing_bytes, "scan_limited": count > 4096,
            "anomalies": anomalies, "anomalies_seen": anomalies_seen,
            "selection_truncated": count > 256 or anomalies_seen > len(anomalies),
            "limit": "Chunk and CRC inspection only; image data is never decompressed. Multiple consecutive IDAT chunks are valid."}


def _zip_listing(groups: list[tuple[int | None, list[zipfile.ZipInfo]]]) -> dict:
    """Summarize directory metadata; an archive index is added only when supplied."""
    entries = []
    for archive_index, infos in groups:
        names = set()
        for info in infos:
            name = info.filename
            normalized = name.replace("\\", "/")
            mode = (info.external_attr >> 16) & 0xffff
            risks = []
            if normalized.startswith("/") or ".." in PurePosixPath(normalized).parts or re.match(r"^[A-Za-z]:", normalized):
                risks.append("unsafe extraction path")
            if stat.S_ISLNK(mode):
                risks.append("symbolic link")
            if name in names:
                risks.append("duplicate name")
            if info.file_size > max(1, info.compress_size) * 100:
                risks.append("high declared expansion ratio")
            names.add(name)
            entry = {"name": name, "compressed_bytes": info.compress_size, "declared_bytes": info.file_size,
                     "encrypted": bool(info.flag_bits & 1), "risks": risks}
            entries.append(entry if archive_index is None else {"archive_index": archive_index, **entry})
    risky = [entry for entry in entries if entry["risks"]]
    selected = (risky + [entry for entry in entries if not entry["risks"]])[:100]
    return {"entries": selected, "entry_count": len(entries), "risk_entry_count": len(risky),
            "declared_total_bytes": sum(entry["declared_bytes"] for entry in entries),
            "selection_truncated": len(entries) > 100,
            "limit": "Directory metadata only; no extraction, decompression, member CRC check, or password attempts."}


def find_embedded_zip(data: bytes) -> tuple[dict | None, list[str]]:
    """Locate ZIP archives among other bytes; notes disclose an incomplete search."""
    located = locate_archives(data)
    if not located["archives"]:
        return None, search_notes(located)
    layout = describe_layout(located, len(data))
    listing = _zip_listing([(index, item.infos) for index, item in enumerate(located["archives"])])
    messages = layout_messages(layout)
    return {**listing, "layout": layout, "anomalies": messages, "anomalies_seen": len(messages)}, layout_notes(layout)


def inspect_zip(data: bytes) -> dict:
    """Inspect a whole-file ZIP; fall back to bounded location if extra bytes surround it."""
    listing, failure = None, None
    try:
        listing = inspect_whole_zip(data)
        # Joined archives with matching layouts can validate against the first
        # directory while the final end record belongs to another archive.
        size, offset = struct.unpack_from("<II", data, data.rfind(b"PK\x05\x06") + 12)
        if offset + size == data.rfind(b"PK\x05\x06"):
            return listing
        reason = "ZIP directory does not end at the final end record"
    except (ValueError, struct.error, zipfile.BadZipFile, NotImplementedError) as exc:
        failure, reason = exc, str(exc)
    located, _ = find_embedded_zip(data)
    if located is not None:
        return {**located, "whole_file_error": reason}
    if failure is not None:
        raise failure
    return listing


def inspect_whole_zip(data: bytes) -> dict:
    # Preflight the EOCD before ZipFile materializes an attacker-controlled directory.
    tail_start = max(0, len(data) - 65557)
    eocd = data.rfind(b"PK\x05\x06", tail_start)
    if eocd < 0 or eocd + 22 > len(data):
        raise ValueError("ZIP end-of-central-directory record missing or truncated")
    _, disk, cd_disk, disk_count, count, cd_size, cd_offset, comment = struct.unpack_from("<4s4H2IH", data, eocd)
    if eocd + 22 + comment != len(data):
        raise ValueError("ZIP trailing bytes or inconsistent comment; this bounded parser cannot resolve the directory confidently")
    if disk or cd_disk or disk_count != count:
        raise ValueError("Multi-disk ZIP archives are unsupported")
    if count == 0xffff or cd_size == 0xffffffff or cd_offset == 0xffffffff:
        raise ValueError("ZIP64 is deferred in this alpha")
    if count > 2000 or cd_size > 4 * 1024 * 1024 or cd_offset + cd_size > eocd:
        raise ValueError("ZIP directory exceeds limits or points outside the archive")
    # Validate actual entry count instead of trusting the EOCD count alone.
    cursor = cd_offset
    actual_count = 0
    while cursor < cd_offset + cd_size:
        if cursor + 46 > cd_offset + cd_size or data[cursor:cursor + 4] != b"PK\x01\x02":
            raise ValueError("Invalid ZIP central-directory entry")
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", data, cursor + 28)
        cursor += 46 + name_len + extra_len + comment_len
        actual_count += 1
        if actual_count > 2000:
            raise ValueError("ZIP directory has too many entries")
    if cursor != cd_offset + cd_size or actual_count != count:
        raise ValueError("ZIP directory size/count mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return _zip_listing([(None, archive.infolist())])


def inspect_pcap(data: bytes, *, on_packet: Callable[[dict, int], None] | None = None) -> dict:
    magic = data[:4]
    if magic not in {b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}:
        raise ValueError("Classic PCAP magic is missing")
    if len(data) < 24:
        raise ValueError("Truncated classic PCAP global header")
    endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">"
    nano = magic in {b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"}
    major, minor, _, _, snaplen, network = struct.unpack_from(endian + "HHiiII", data, 4)
    if (major, minor) != (2, 4):
        raise ValueError("Unsupported classic PCAP version")
    if network & 0x0BFF0000:
        raise ValueError("Nonzero reserved bits in classic PCAP link-type field")
    link_type = network & 0xFFFF
    cursor, packets, anomalies = 24, 0, []
    anomalies_seen = 0
    first, last = None, None
    while cursor < len(data) and packets < 100000:
        if cursor + 16 > len(data):
            raise ValueError(f"Truncated PCAP packet header at offset {cursor}")
        secs, fraction, captured, original = struct.unpack_from(endian + "IIII", data, cursor)
        if captured > len(data) - cursor - 16:
            raise ValueError(f"PCAP packet at offset {cursor} exceeds capture length")
        if captured > snaplen or captured > original or fraction >= (1000000000 if nano else 1000000):
            anomalies_seen += 1
            if len(anomalies) < 20:
                anomalies.append(f"Inconsistent packet length or timestamp at offset {cursor}")
        stamp = {"seconds": secs, "fraction": fraction}
        first = stamp if first is None else first
        last = stamp
        if on_packet is not None:
            on_packet({"record_index": packets, "offset": cursor, "payload_offset": cursor + 16,
                       "captured_bytes": captured, "original_bytes": original,
                       "section_index": 0, "interface_id": 0}, link_type)
        packets += 1
        cursor += 16 + captured
    return {"format": "pcap", "version": f"{major}.{minor}", "byte_order": "little" if endian == "<" else "big",
            "timestamp_resolution": "nanoseconds" if nano else "microseconds", "snaplen": snaplen,
            "link_type_field": network, "link_type": link_type,
            "fcs_declared_bytes": 2 * (network >> 28) if network & 0x04000000 else None,
            "packet_records": packets, "first_record_timestamp": first,
            "last_record_timestamp": last, "anomalies": anomalies, "anomalies_seen": anomalies_seen,
            "scan_limited": cursor < len(data),
            "selection_truncated": cursor < len(data) or anomalies_seen > len(anomalies),
            "inspected_bytes": cursor, "total_bytes": len(data),
            "limit": "F002 is record metadata only; F004 reports a separate bounded header summary. No replay or resolution. FCS is declared, not verified."}


def container_selection_notes(kind: str, structure: dict) -> list[str]:
    if kind == "pcapng":
        return structure["notes"]
    if kind == "zip" and "layout" in structure:
        notes = layout_notes(structure["layout"])
        if structure["selection_truncated"]:
            notes.append(f"Kept {len(structure['entries'])} of {structure['entry_count']} ZIP directory entries (selection limit 100; risk entries first).")
        return notes
    if not structure["selection_truncated"]:
        return []
    if kind == "png":
        notes = [f"Kept {len(structure['chunks'])} of {structure['chunks_seen']} inspected PNG chunks (selection limit 256)."]
        if structure["scan_limited"]:
            notes.append("Chunk scan stopped at 4096; the total chunk count is unknown.")
        if structure["anomalies_seen"] > len(structure["anomalies"]):
            notes.append(f"Kept {len(structure['anomalies'])} of {structure['anomalies_seen']} observed anomalies (selection limit 80).")
        return notes
    if kind == "jpeg":
        return [f"Kept {len(structure['segments'])} of {structure['segments_seen']} JPEG segments (selection limit 256)."]
    if kind == "zip":
        return [f"Kept {len(structure['entries'])} of {structure['entry_count']} ZIP directory entries (selection limit 100; risk entries first)."]
    notes = []
    if structure["scan_limited"]:
        notes.append(f"Inspected {structure['packet_records']} PCAP records covering {structure['inspected_bytes']} of "
                     f"{structure['total_bytes']} bytes; the 100000-record scan limit was reached and the total record count is unknown.")
    if structure["anomalies_seen"] > len(structure["anomalies"]):
        notes.append(f"Kept {len(structure['anomalies'])} of {structure['anomalies_seen']} PCAP anomaly details.")
    return notes


def container_incomplete(structure: dict) -> bool:
    return structure["selection_truncated"] or ("layout" in structure and layout_incomplete(structure["layout"]))


def attach_embedded_zip(structure: dict, embedded: dict) -> None:
    """Add a located archive to image observations, keeping existing leads first."""
    structure["embedded_zip"] = embedded
    position = 1 if structure["trailing_bytes"] else 0
    structure["anomalies"][position:position] = embedded["anomalies"]
    structure["anomalies_seen"] += embedded["anomalies_seen"]
    if len(structure["anomalies"]) > 80:
        del structure["anomalies"][80:]
        structure["selection_truncated"] = True


def collect_forensics(report: Report, source: FileInput, runner: Runner) -> None:
    stats = byte_statistics(source.data)
    report.add("F001", "Byte distribution", "partial" if stats["sample_truncated"] else "complete", stats,
               refs=["E001"], notes=sampling_notes(stats))
    kind = source.profile["format_hint"]
    parsers = {"png": inspect_png, "jpeg": inspect_jpeg, "zip": inspect_zip, "pcap": inspect_pcap, "pcapng": inspect_pcapng}
    summary = PacketSummary(source.data) if kind in {"pcap", "pcapng"} else None
    structure = None
    # Captures and JSON keep their metadata-only policies: member names could expose
    # payload-derived text. A ZIP input is searched by its own parser when needed.
    embedded, search = None, []
    if kind not in {"zip", "pcap", "pcapng", "json", "empty"}:
        embedded, search = find_embedded_zip(source.data)
        if embedded:
            search = container_selection_notes("zip", embedded)
    if kind in parsers:
        try:
            structure = parsers[kind](source.data, on_packet=summary.observe) if summary else parsers[kind](source.data)
            if embedded:
                attach_embedded_zip(structure, embedded)
            incomplete = container_incomplete(structure) or bool(search) or bool(embedded and container_incomplete(embedded))
            report.add("F002", "Container structure", "partial" if incomplete else "complete", structure,
                       refs=["E001"], notes=container_selection_notes(kind, structure) + search)
        except UnsupportedPcapng as exc:
            report.add("F002", "Container structure", "unsupported", {"error": str(exc)}, refs=["E001"])
        except (ValueError, struct.error, zipfile.BadZipFile, NotImplementedError) as exc:
            report.add("F002", "Container structure", "failed",
                       {"error": str(exc), **({"embedded_zip": embedded} if embedded else {})}, refs=["E001"], notes=search)
    elif embedded:
        report.add("F002", "Container structure", "partial" if container_incomplete(embedded) else "complete",
                   {"format_hint": kind, **embedded}, refs=["E001"],
                   notes=[f"Only the located ZIP was parsed; the surrounding {kind} content has no built-in structural parser here.", *search])
    else:
        report.add("F002", "Container structure", "unsupported", {"format_hint": kind},
                   notes=["Built-in structural parsers cover PNG, JPEG, bounded non-ZIP64 ZIP directories, classic PCAP and PCAPNG 1.0 metadata. Disk/memory images are deferred.", *search])
    if kind in {"pcap", "pcapng"}:
        report.add("F003", "Metadata fields", "skipped", notes=[
            "Capture metadata-only export: generic ExifTool output is suppressed; bounded observations are in F002/F004."])
    elif kind == "json":
        report.add("F003", "Metadata fields", "skipped", notes=[
            "JSON export guard: generic metadata extraction may expose private or symmetric key material."])
    elif source.profile["private_key_marker"]:
        report.add("F003", "Metadata fields", "skipped", notes=["Private-key marker: generic metadata extraction suppressed."])
    else:
        result, ref = report.command(runner, ["exiftool", "-j", "-G", "-s", str(source.path)], source.workdir)
        report.add("F003", "Metadata fields", result.status, {"metadata_excerpt": result.stdout}, refs=[ref],
                   notes=["Metadata may contain personal information; inspect before sharing. ExifTool reads the temporary snapshot: filesystem timestamps there are not evidence timestamps; see C001."])

    if summary is None:
        report.add("F004", "Packet protocol summary", "not_applicable", notes=["Requires a recognized PCAP or PCAPNG capture."])
    elif structure is None:
        report.add("F004", "Packet protocol summary", "skipped", refs=["E001"], notes=[
            "Container parsing failed or is unsupported; accumulated header observations were discarded (see F002)."])
    else:
        status, data, notes = summary.finish(structure)
        report.add("F004", "Packet protocol summary", status, data, refs=["E001"], notes=notes)

    if kind == "png" and not source.profile["private_key_marker"]:
        status, data, notes = inspect_png_content(source.data, source.flag_names)
        report.add("F005", "PNG text and low-bit data", status, data, refs=["E001"], notes=notes)
    else:
        report.add("F005", "PNG text and low-bit data", "skipped" if kind == "png" else "not_applicable",
                   notes=["Private-key marker: image text export suppressed." if kind == "png" else "Requires a PNG input."])
    if kind in {"pcap", "pcapng", "json"}:
        report.add("F006", "ZIP member search", "skipped", notes=["Capture and JSON inputs keep their metadata-only export policies."])
    elif not source.deep:
        report.add("F006", "ZIP member search", "skipped", notes=["Opt-in: use --deep to search inside ZIP members in memory."])
    else:
        status, data, notes = search_members(source.data, source.flag_names)
        report.add("F006", "ZIP member search", status, data, refs=["E001"], notes=notes)
