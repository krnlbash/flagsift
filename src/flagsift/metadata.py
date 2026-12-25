"""Read the metadata that common files carry, without outside tools."""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib

from .images import _chunks, _text_chunk
from .layout import map_file

MAX_ROWS = 200
MAX_VALUE = 2000
TAGS = {0x010E: "Description", 0x010F: "Camera maker", 0x0110: "Camera model", 0x0112: "Orientation", 0x0131: "Software", 0x0132: "Changed", 0x013B: "Artist", 0x8298: "Copyright",
        0x9003: "Taken", 0x9004: "Digitised", 0x9286: "Comment", 0x927C: "Maker note", 0x9C9B: "Title", 0x9C9C: "Comment", 0x9C9D: "Author", 0x9C9E: "Keywords", 0x9C9F: "Subject",
        0xA420: "Image ID", 0xA430: "Owner", 0xA431: "Serial number", 0xA434: "Lens", 0x829A: "Exposure", 0x829D: "Aperture", 0x8827: "ISO", 0x920A: "Focal length", 0xA002: "Width", 0xA003: "Height"}
GPS = {1: "latitude side", 2: "latitude", 3: "longitude side", 4: "longitude", 6: "altitude", 7: "time", 29: "date", 18: "map datum", 27: "method"}
SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 9: 4, 10: 8}


def _text(data: bytes) -> str:
    for encoding in ("utf-8", "latin-1"):
        try:
            return data.rstrip(b"\0").decode(encoding)[:MAX_VALUE]
        except UnicodeDecodeError:
            continue
    return ""


def exif(data: bytes) -> list[tuple[str, str, str]]:
    """Parse a TIFF block: main fields, camera fields and position. Unknown fields keep their number."""
    order = {b"II": "<", b"MM": ">"}.get(data[:2])
    if order is None or len(data) < 8:
        return []
    rows, gps, seen, waiting = [], {}, set(), [("EXIF", struct.unpack_from(order + "I", data, 4)[0], TAGS)]
    while waiting and len(rows) < MAX_ROWS:
        group, at, names = waiting.pop(0)
        if at in seen or at + 2 > len(data):
            continue
        seen.add(at)
        count = struct.unpack_from(order + "H", data, at)[0]
        for index in range(min(count, 200)):
            entry = at + 2 + 12 * index
            if entry + 12 > len(data):
                break
            tag, kind, amount = struct.unpack_from(order + "HHI", data, entry)
            size = SIZES.get(kind, 0) * amount
            if not size:
                continue
            start = entry + 8 if size <= 4 else struct.unpack_from(order + "I", data, entry + 8)[0]
            raw = data[start:start + size]
            if len(raw) < size:
                continue
            if tag in (0x8769, 0x8825) and kind == 4:
                waiting.append(("EXIF", struct.unpack(order + "I", raw[:4])[0], TAGS) if tag == 0x8769 else ("GPS", struct.unpack(order + "I", raw[:4])[0], GPS))
                continue
            if kind == 2:
                value: object = _text(raw)
            elif tag in (0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F):
                value = raw.decode("utf-16-le", "replace").rstrip("\0")[:MAX_VALUE]
            elif tag == 0x9286:
                value = _text(raw[8:]).strip() if raw[:8] in (b"ASCII\0\0\0", bytes(8)) else raw[8:].decode("utf-16", "replace")[:MAX_VALUE]
            elif kind in (5, 10):
                pairs = struct.unpack(order + ("II" if kind == 5 else "ii") * min(amount, 8), raw[:8 * min(amount, 8)])
                value = [top / bottom if bottom else 0 for top, bottom in zip(pairs[::2], pairs[1::2])]
            elif kind in (3, 4, 9):
                value = list(struct.unpack(order + {3: "H", 4: "I", 9: "i"}[kind] * min(amount, 8), raw[:SIZES[kind] * min(amount, 8)]))
            else:
                value = f"{len(raw)} bytes: {raw[:16].hex(' ')}" + (" ..." if len(raw) > 16 else "") if group != "GPS" or tag != 27 else _text(raw[8:])
            if group == "GPS":
                gps[tag] = value
                continue
            shown = ", ".join(f"{item:g}" if isinstance(item, float) else str(item) for item in value) if isinstance(value, list) else str(value)
            if shown.strip():
                rows.append((group, names.get(tag, f"tag 0x{tag:04x}"), shown))
    for side, place, name in ((1, 2, "Latitude"), (3, 4, "Longitude")):
        value = gps.pop(place, None)
        reference = str(gps.pop(side, ""))
        if isinstance(value, list) and len(value) == 3:
            degrees = (value[0] + value[1] / 60 + value[2] / 3600) * (-1 if reference[:1] in ("S", "W") else 1)
            rows.append(("GPS", name, f"{degrees:.6f}"))
    rows += [("GPS", GPS.get(tag, f"tag {tag}").capitalize(), ", ".join(f"{item:g}" for item in value) if isinstance(value, list) else str(value)) for tag, value in gps.items() if tag not in (0, 5)]
    return rows


def _xmp(text: str) -> list[tuple[str, str, str]]:
    """List simple XMP values; structure is left out."""
    rows = [("XMP", name, value) for name, value in re.findall(r"\s((?!xmlns)[\w]+:[\w]+)=\"([^\"]{1,2000})\"", text)]
    rows += [("XMP", name, value.strip()) for name, value in re.findall(r"<((?!rdf:|x:)[\w]+:[\w]+)[^>]*>\s*(?:<rdf:\w+>\s*<rdf:li[^>]*>)?([^<>]{1,2000})<", text) if value.strip()]
    return rows


def _raw_profile(name: str, body: bytes) -> list[tuple[str, str, str]]:
    """Decode metadata that some programs store in PNG text as a name, a length and hex digits."""
    match = re.match(rb"\s*\w+\s+(\d+)\s+([0-9a-fA-F\s]+)", body)
    try:
        data = bytes.fromhex(match[2].decode("ascii")) if match else b""
    except ValueError:
        data = b""
    if not data:
        return [("PNG text", name, _text(body))]
    if data[:6] == b"Exif\0\0":
        return exif(data[6:])
    if b"<x:xmpmeta" in data or b"<rdf:RDF" in data:
        return _xmp(data.decode("utf-8", "replace"))
    text = b" ".join(re.findall(rb"[\x20-\x7e]{4,}", data))
    return [("PNG text", name, f"{len(data)} bytes" + (f", readable: {_text(text)}" if text else ""))]


def read_metadata(data: bytes) -> tuple[list[tuple[str, str, str]], list[str]]:
    """Return (group, name, value) rows and notes about what was not read."""
    rows, notes = [], []
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        for offset, kind, body in _chunks(data):
            if kind == b"IHDR" and len(body) == 13:
                width, height, depth, colour, _, _, interlace = struct.unpack(">IIBBBBB", body)
                rows.append(("PNG", "Size", f"{width} x {height}, {depth} bit, colour type {colour}" + (", interlaced" if interlace else "")))
            elif kind in (b"tEXt", b"zTXt", b"iTXt"):
                try:
                    parsed = _text_chunk(kind, body)
                except zlib.error:
                    parsed = None
                if not parsed:
                    notes.append(f"The {kind.decode()} chunk at 0x{offset:x} could not be read.")
                elif parsed[0] == "XML:com.adobe.xmp":
                    rows += _xmp(_text(parsed[1]) if len(parsed[1]) < MAX_VALUE else parsed[1].decode("utf-8", "replace"))
                elif parsed[0].startswith("Raw profile type "):
                    rows += _raw_profile(parsed[0], parsed[1])
                else:
                    rows.append(("PNG text", parsed[0], _text(parsed[1])))
            elif kind == b"tIME" and len(body) == 7:
                rows.append(("PNG", "Changed", "%04d-%02d-%02d %02d:%02d:%02d UTC" % struct.unpack(">HBBBBB", body)))
            elif kind == b"pHYs" and len(body) == 9:
                rows.append(("PNG", "Pixels per metre", "%d x %d" % struct.unpack(">II", body[:8])))
            elif kind == b"eXIf":
                rows += exif(body)
    elif data.startswith(b"\xff\xd8\xff"):
        for region in map_file(data).regions:
            body = data[region.start + 4:region.end]
            if region.key == "frame" and len(body) >= 5:
                height, width = struct.unpack_from(">HH", body, 1)
                rows.append(("JPEG", "Size", f"{width} x {height}"))
            elif region.key == "exif":
                rows += exif(body[6:])
            elif region.key == "comment":
                rows.append(("JPEG", "Comment", _text(body)))
            elif region.key == "xmp":
                rows += _xmp(body.decode("utf-8", "replace"))
    elif data[:4] in (b"II*\0", b"MM\0*"):
        rows += exif(data)
    elif data[:4] == b"GIF8" and len(data) >= 10:
        rows.append(("GIF", "Size", "%d x %d" % struct.unpack_from("<HH", data, 6)))
        for region in map_file(data).regions:
            if region.key == "comment":
                body, at, text = data[region.start + 2:region.end], 0, b""
                while at < len(body) and body[at]:
                    text, at = text + body[at + 1:at + 1 + body[at]], at + 1 + body[at]
                rows.append(("GIF", "Comment", _text(text)))
    elif data[:4] == b"RIFF":
        for region in map_file(data).regions:
            body = data[region.start + 8:region.end]
            if region.key == "fmt" and len(body) >= 16:
                _, channels, rate, _, _, bits = struct.unpack_from("<HHIIHH", body)
                rows.append(("WAV", "Sound", f"{channels} channel(s), {rate} Hz, {bits} bit"))
            elif region.key == "LIST" and body[:4] == b"INFO":
                at = 4
                while at + 8 <= len(body):
                    size = struct.unpack_from("<I", body, at + 4)[0]
                    rows.append(("WAV", {b"INAM": "Title", b"IART": "Artist", b"ICMT": "Comment", b"ISFT": "Software", b"ICRD": "Date"}.get(body[at:at + 4], body[at:at + 4].decode("latin-1")), _text(body[at + 8:at + 8 + size])))
                    at += 8 + size + (size & 1)
            elif region.key == "EXIF":
                rows += exif(body[6:] if body[:4] == b"Exif" else body)
            elif region.key == "XMP":
                rows += _xmp(body.decode("utf-8", "replace"))
    elif data[:5] == b"%PDF-":
        rows.append(("PDF", "Version", _text(data[5:8])))
        for name, value in re.findall(rb"/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate)\s*\(((?:[^()\\]|\\.){0,2000})\)", data):
            value = re.sub(rb"\\([()\\])", rb"\1", value)
            rows.append(("PDF", name.decode(), value.decode("utf-16", "replace") if value[:2] in (b"\xfe\xff", b"\xff\xfe") else _text(value)))
        if b"/ObjStm" in data:
            notes.append("This PDF stores some objects compressed, so fields in there are not listed.")
    elif data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if archive.comment:
                    rows.append(("ZIP", "Comment", _text(archive.comment)))
                for name in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
                    if name in archive.namelist() and archive.getinfo(name).file_size < 1 << 20:
                        text = archive.read(name).decode("utf-8", "replace")
                        rows += [("Document", field, value) for field, value in re.findall(r"<(?:\w+:)?(\w+)[^>]*>([^<>]{1,2000})</", text)]
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, zlib.error, ValueError):
            notes.append("The ZIP directory could not be read.")
    elif data[:3] == b"\x1f\x8b\x08" and len(data) > 10:
        stamp = struct.unpack_from("<I", data, 4)[0]
        if data[3] & 8 and not data[3] & 4:
            rows.append(("gzip", "Original name", _text(data[10:data.find(b"\0", 10)])))
        if stamp:
            rows.append(("gzip", "Time", f"{stamp} seconds after 1970"))
    if data[:3] == b"ID3" and len(data) > 10:
        at, end = 10, min(len(data), 10 + sum((byte & 127) << shift for byte, shift in zip(data[6:10], (21, 14, 7, 0))))
        while data[3] >= 3 and at + 10 <= end and data[at:at + 4].strip(b"\0"):
            size = sum((byte & 127) << shift for byte, shift in zip(data[at + 4:at + 8], (21, 14, 7, 0))) if data[3] == 4 else int.from_bytes(data[at + 4:at + 8], "big")
            body = data[at + 10:at + 10 + size]
            if data[at:at + 1] == b"T" and body:
                rows.append(("ID3", {b"TIT2": "Title", b"TPE1": "Artist", b"TALB": "Album", b"TSSE": "Encoder"}.get(data[at:at + 4], data[at:at + 4].decode("latin-1")),
                             body[1:].decode({1: "utf-16", 2: "utf-16-be", 3: "utf-8"}.get(body[0], "latin-1"), "replace").strip("\0")[:MAX_VALUE]))
            at += 10 + size
    unique = list(dict.fromkeys((group, name, value) for group, name, value in rows if value.strip()))
    if len(unique) > MAX_ROWS:
        notes.append(f"Listed {MAX_ROWS} of {len(unique)} fields.")
    return unique[:MAX_ROWS], notes
