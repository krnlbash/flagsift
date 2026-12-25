"""Bounded JPEG structure and PNG text/low-bit observations."""

from __future__ import annotations

import re
import struct
import zlib

from .flags import merge_flags, search_flags

MAX_SEGMENTS = 256
MAX_TEXTS = 20
MAX_TEXT_BYTES = 64 * 1024
MAX_TEXT_CHARS = 500
LOW_BIT_BYTES = 4096
MAX_ROW_BYTES = 8 * 1024 * 1024
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
LAYOUTS = {1: {"value": (0,)}, 2: {"value": (0,), "alpha": (1,), "value+alpha": (0, 1)},
           3: {"rgb": (0, 1, 2), "bgr": (2, 1, 0), "r": (0,), "g": (1,), "b": (2,)},
           4: {"rgb": (0, 1, 2), "rgba": (0, 1, 2, 3), "bgr": (2, 1, 0), "r": (0,), "g": (1,), "b": (2,), "a": (3,)}}
FRAME_MARKERS = set(range(0xC0, 0xD0)) - {0xC4, 0xC8, 0xCC}


def inspect_jpeg(data: bytes) -> dict:
    """Walk JPEG markers to the end-of-image marker without decoding pixels."""
    if not data.startswith(b"\xff\xd8"):
        raise ValueError("JPEG start marker missing")
    segments, comments, dimensions = [], [], None
    seen, cursor, end = 0, 2, None
    while cursor < len(data):
        if data[cursor] != 0xFF:
            raise ValueError(f"Expected a JPEG marker at offset {cursor}")
        start = cursor
        while cursor < len(data) and data[cursor] == 0xFF:
            cursor += 1  # fill bytes
        if cursor >= len(data):
            break
        marker = data[cursor]
        cursor += 1
        if marker == 0xD9:
            end = cursor
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if cursor + 2 > len(data):
            raise ValueError(f"Truncated JPEG segment at offset {start}")
        length = struct.unpack_from(">H", data, cursor)[0]
        if length < 2 or cursor + length > len(data):
            raise ValueError(f"Invalid JPEG segment length at offset {start}")
        body = data[cursor + 2:cursor + length]
        seen += 1
        if len(segments) < MAX_SEGMENTS:
            segments.append({"marker": f"0x{marker:02x}", "offset": start, "length": length})
        if marker == 0xFE and len(comments) < MAX_TEXTS:
            comments.append({"offset": start, "bytes": len(body), "text": body[:MAX_TEXT_CHARS].decode("utf-8", "replace")})
        if marker in FRAME_MARKERS and len(body) >= 6 and dimensions is None:
            depth, height, width, channels = struct.unpack_from(">BHHB", body)
            dimensions = {"width": width, "height": height, "bit_depth": depth, "components": channels}
        cursor += length
        if marker == 0xDA:
            # In scan data FF00 is stuffing and FFD0-FFD7 are restart markers.
            following = re.compile(rb"\xff+[^\x00\xd0-\xd7\xff]").search(data, cursor)
            if following is None:
                cursor = len(data)
                break
            cursor = following.start()
    trailing = len(data) - end if end is not None else None
    anomalies = []
    if trailing:
        anomalies.append(f"Trailing data: {trailing} bytes after EOI at offset {end}")
    if end is None:
        anomalies.append("EOI not reached")
    if comments:
        anomalies.append(f"{len(comments)} JPEG comment segments retained")
    return {"format": "jpeg", "dimensions": dimensions, "segments": segments, "segments_seen": seen, "comments": comments,
            "eoi_reached": end is not None, "trailing_offset": end, "trailing_bytes": trailing,
            "anomalies": anomalies, "anomalies_seen": len(anomalies), "selection_truncated": seen > len(segments),
            "limit": "Marker walk only; no pixel decoding or EXIF interpretation. Phones and cameras can append legitimate data after EOI."}


def _chunks(data: bytes):
    offset = 8
    for _ in range(100000):
        if offset + 12 > len(data):
            return
        length = struct.unpack_from(">I", data, offset)[0]
        if offset + 12 + length > len(data):
            return
        kind = data[offset + 4:offset + 8]
        yield offset, kind, data[offset + 8:offset + 8 + length]
        if kind == b"IEND":
            return
        offset += 12 + length


def _inflate(parts, limit: int) -> bytes:
    """Decompress no more than the requested prefix."""
    stream, output = zlib.decompressobj(), bytearray()
    for part in parts:
        output += stream.decompress(part, limit - len(output))
        if len(output) >= limit or stream.eof:
            break
    return bytes(output)


def _text_chunk(kind: bytes, body: bytes) -> tuple[str, bytes] | None:
    keyword, separator, rest = body.partition(b"\0")
    if not separator:
        return None
    if kind == b"zTXt":
        return keyword.decode("latin-1"), _inflate([rest[1:]], MAX_TEXT_BYTES)
    if kind == b"iTXt":
        if len(rest) < 2:
            return None
        parts = rest[2:].split(b"\0", 2)
        if len(parts) != 3:
            return None
        return keyword.decode("latin-1"), _inflate([parts[2]], MAX_TEXT_BYTES) if rest[0] else parts[2][:MAX_TEXT_BYTES]
    return keyword.decode("latin-1"), rest[:MAX_TEXT_BYTES]


def _unfilter(raw: bytes, stride: int, step: int) -> bytes:
    """Reverse PNG row filters for complete rows."""
    previous, output = bytearray(stride), bytearray()
    for start in range(0, len(raw) - stride, stride + 1):
        kind, row = raw[start], bytearray(raw[start + 1:start + 1 + stride])
        if kind == 1:
            for i in range(step, stride):
                row[i] = (row[i] + row[i - step]) & 255
        elif kind == 2:
            for i in range(stride):
                row[i] = (row[i] + previous[i]) & 255
        elif kind == 3:
            for i in range(stride):
                row[i] = (row[i] + ((row[i - step] if i >= step else 0) + previous[i]) // 2) & 255
        elif kind == 4:
            for i in range(stride):
                a, b, c = (row[i - step], previous[i], previous[i - step]) if i >= step else (0, previous[i], 0)
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                row[i] = (row[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        elif kind:
            raise ValueError("Invalid PNG row filter")
        output += row
        previous = row
    return bytes(output)


def _pack(samples: bytes, bit: int) -> bytes:
    """Pack one bit of each sample, first sample in the most significant bit."""
    samples = samples[:len(samples) // 8 * 8]
    if not samples:
        return b""
    digits = samples.translate(bytes(49 if value >> bit & 1 else 48 for value in range(256)))
    return int(digits, 2).to_bytes(len(samples) // 8, "big")


def _text_run(stream: bytes) -> tuple[int, str] | None:
    """Accept readable text near the start; flat pixels repeat too few characters."""
    match = re.search(rb"[\x20-\x7e\r\n\t]{16,}", stream)
    if match and match.start() <= 64 and len(set(match.group()[:64])) >= 6:
        return match.start(), match.group()[:MAX_TEXT_CHARS].decode("ascii")
    return None


def inspect_low_bits(header: tuple, parts, extra=()) -> tuple[dict, list[dict], str | None]:
    width, height, depth, colour, _, _, interlace = header
    if depth != 8 or colour not in CHANNELS or interlace or not width or not height:
        return {"inspected": False}, [], "Low-bit search supports non-interlaced 8-bit PNG images."
    step = CHANNELS[colour]
    stride = width * step
    rows = min(height, -(-LOW_BIT_BYTES * 8 // width))
    if (stride + 1) * rows > MAX_ROW_BYTES:
        rows = MAX_ROW_BYTES // (stride + 1)
    if not rows:
        return {"inspected": False}, [], "One PNG row exceeds the low-bit search limit."
    raw = _inflate(parts, (stride + 1) * rows)
    pixels = _unfilter(raw, stride, step)
    findings, flags = [], []
    for layout, channels in LAYOUTS[step].items():
        if len(channels) == 1:
            samples = pixels[channels[0]::step]
        else:
            mixed = bytearray(len(pixels) // step * len(channels))
            for position, channel in enumerate(channels):
                mixed[position::len(channels)] = pixels[channel::step]
            samples = bytes(mixed)
        for bit in (0, 1):
            packed = _pack(samples[:LOW_BIT_BYTES * 8], bit)
            for order in ("msb-first", "lsb-first"):
                stream = packed if order == "msb-first" else bytes(int(f"{byte:08b}"[::-1], 2) for byte in packed)
                source = f"{layout} bit {bit} {order}"
                found = [row for row in search_flags(stream, extra, transforms=False) if row["confidence"] == "strong"]
                text = _text_run(stream)
                container = next((name for magic, name in ((b"PK\x03\x04", "zip"), (b"\x89PNG\r\n\x1a\n", "png"),
                                                           (b"\x1f\x8b\x08", "gzip"), (b"%PDF-", "pdf")) if stream.startswith(magic)), None)
                flags.extend({**row, "method": "png low bits: " + source, "offset_scope": "extracted bit stream"} for row in found)
                if found or text or container:
                    findings.append({"source": source, "text_offset": text[0] if text else None,
                                     "text": text[1] if text else None, "container_hint": container})
    return {"inspected": True, "rows_inspected": len(pixels) // stride, "height": height, "findings": findings[:12],
            "findings_seen": len(findings), "bytes_per_stream": LOW_BIT_BYTES}, flags, None


def inspect_png_content(data: bytes, extra=()) -> tuple[str, dict, list[str]]:
    header, parts, texts, flags, notes, seen = None, [], [], [], [], 0
    for offset, kind, body in _chunks(data):
        if kind == b"IHDR" and len(body) == 13:
            header = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            parts.append(body)
        elif kind in (b"tEXt", b"zTXt", b"iTXt"):
            seen += 1
            if len(texts) >= MAX_TEXTS:
                continue
            try:
                parsed = _text_chunk(kind, body)
            except zlib.error:
                parsed = None
            if parsed is None:
                notes.append(f"Text chunk at offset {offset} could not be decoded.")
                continue
            keyword, value = parsed
            texts.append({"type": kind.decode(), "offset": offset, "keyword": keyword[:79], "bytes": len(value),
                          "text": value[:MAX_TEXT_CHARS].decode("utf-8", "replace"), "truncated": len(value) > MAX_TEXT_CHARS})
            flags.extend({**row, "method": f"png {kind.decode()} > {row['method']}", "offset": offset, "offset_scope": "chunk"}
                         for row in search_flags(value, extra) if row["confidence"] == "strong")
    if seen > len(texts) and len(texts) >= MAX_TEXTS:
        notes.append(f"Kept {len(texts)} of {seen} PNG text chunks (selection limit {MAX_TEXTS}).")
    low_bits, unsupported = {"inspected": False}, None
    if header and parts:
        try:
            low_bits, found, unsupported = inspect_low_bits(header, parts, extra)
            flags.extend(found)
        except (zlib.error, ValueError):
            notes.append("PNG image data could not be decoded for the low-bit search.")
    if unsupported:
        notes.append(unsupported)
    flags, _ = merge_flags(flags)
    result = {"text_chunks": texts, "text_chunks_seen": seen, "low_bits": low_bits, "flags": flags,
              "limit": f"Row-order low bits of each channel, first {LOW_BIT_BYTES} bytes per stream. Column order, keyed, "
                       "palette-order and transform-domain hiding are not covered."}
    if notes:
        return "partial", result, notes
    return "complete" if texts or low_bits.get("findings") else "no_match", result, []
