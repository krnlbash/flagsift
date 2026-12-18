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
from .packets import PacketSummary
from .report import Report
from .runner import Runner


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


def inspect_zip(data: bytes) -> dict:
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
        entries = []
        names = set()
        for info in archive.infolist():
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
            entries.append({"name": name, "compressed_bytes": info.compress_size, "declared_bytes": info.file_size,
                            "encrypted": bool(info.flag_bits & 1), "risks": risks})
        risky = [entry for entry in entries if entry["risks"]]
        selected = (risky + [entry for entry in entries if not entry["risks"]])[:100]
        return {"entries": selected, "entry_count": len(entries), "risk_entry_count": len(risky),
                "declared_total_bytes": sum(entry["declared_bytes"] for entry in entries),
                "selection_truncated": len(entries) > 100,
                "limit": "Directory metadata only; no extraction, decompression, member CRC check, or password attempts."}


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
    if not structure["selection_truncated"]:
        return []
    if kind == "png":
        notes = [f"Kept {len(structure['chunks'])} of {structure['chunks_seen']} inspected PNG chunks (selection limit 256)."]
        if structure["scan_limited"]:
            notes.append("Chunk scan stopped at 4096; the total chunk count is unknown.")
        if structure["anomalies_seen"] > len(structure["anomalies"]):
            notes.append(f"Kept {len(structure['anomalies'])} of {structure['anomalies_seen']} observed anomalies (selection limit 80).")
        return notes
    if kind == "zip":
        return [f"Kept {len(structure['entries'])} of {structure['entry_count']} ZIP directory entries (selection limit 100; risk entries first)."]
    notes = []
    if structure["scan_limited"]:
        notes.append(f"Inspected {structure['packet_records']} PCAP records covering {structure['inspected_bytes']} of "
                     f"{structure['total_bytes']} bytes; the 100000-record scan limit was reached and the total record count is unknown.")
    if structure["anomalies_seen"] > len(structure["anomalies"]):
        notes.append(f"Kept {len(structure['anomalies'])} of {structure['anomalies_seen']} PCAP anomaly details.")
    return notes


def collect_forensics(report: Report, source: FileInput, runner: Runner) -> None:
    stats = byte_statistics(source.data)
    report.add("F001", "Byte distribution", "partial" if stats["sample_truncated"] else "complete", stats,
               refs=["E001"], notes=sampling_notes(stats))
    kind = source.profile["format_hint"]
    parsers = {"png": inspect_png, "zip": inspect_zip, "pcap": inspect_pcap, "pcapng": inspect_pcapng}
    summary = PacketSummary(source.data) if kind in {"pcap", "pcapng"} else None
    structure = None
    if kind in parsers:
        try:
            structure = parsers[kind](source.data, on_packet=summary.observe) if summary else parsers[kind](source.data)
            report.add("F002", "Container structure", "partial" if structure["selection_truncated"] else "complete", structure,
                       refs=["E001"], notes=container_selection_notes(kind, structure))
        except UnsupportedPcapng as exc:
            report.add("F002", "Container structure", "unsupported", {"error": str(exc)}, refs=["E001"])
        except (ValueError, struct.error, zipfile.BadZipFile, NotImplementedError) as exc:
            report.add("F002", "Container structure", "failed", {"error": str(exc)}, refs=["E001"])
    else:
        report.add("F002", "Container structure", "unsupported", {"format_hint": kind},
                   notes=["Built-in structural parsers cover PNG, bounded non-ZIP64 ZIP directories, classic PCAP and PCAPNG 1.0 metadata. Disk/memory images are deferred."])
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
