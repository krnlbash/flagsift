"""Account for every byte of a file: which structure it belongs to and whether that is normal.

A region is "normal" when the file format itself explains it. That says nothing about what
the content means. Bytes that no known structure claims stay open. Nothing here is executed.
"""

from __future__ import annotations

import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field

from .images import _unfilter
from .members import read_member
from .pcapng import inspect_pcapng
from .forensics import inspect_pcap
from .pe import PEImage
from .ziplayout import locate_archives

MAX_VIEW_BYTES = 64 * 1024 * 1024
MAX_PIXEL_BYTES = 4 * 1024 * 1024
MAX_REGIONS = 200_000
MAX_VIEWS = 5000
MAX_EXTRA_BYTES = 256 * 1024 * 1024   # read on demand for one command


@dataclass
class Region:
    start: int
    end: int
    key: str        # short stable name, also used to compare with an ordinary file
    name: str
    why: str
    normal: bool = True


@dataclass
class View:
    """Content that a tool can legitimately produce from the file, such as unpacked picture rows."""
    name: str
    data: bytes
    group: str      # views of the same underlying data share a group


@dataclass
class Layout:
    what: str
    regions: list = field(default_factory=list)
    views: list = field(default_factory=list)
    problems: list = field(default_factory=list)   # findings that are not a byte range
    complete: bool = True                          # False when the map or the views stopped at a limit
    contents: dict = field(default_factory=dict)   # how much packed content is available to compare
    unread: list = field(default_factory=list)     # readers for content that was left out only because of a limit
    extra: int = 0                                 # contents read on demand
    budget: int = MAX_EXTRA_BYTES
    unchecked: int = 0                             # still not read after the last comparison

    def skip(self, reason: str) -> None:
        self.contents["skipped"][reason] = self.contents["skipped"].get(reason, 0) + 1
        self.complete = False

    def more_views(self, size: int):
        """Read what was left out, likely matches first. Declared sizes only decide the order.

        Nothing is kept, so memory stays bounded. unchecked says how much could not be read.
        """
        self.unchecked = len(self.unread)
        for _, read in sorted(self.unread, key=lambda item: size not in item[0]):
            if self.budget <= 0:
                return
            views, used = read(self.budget)
            self.budget -= max(used, 1)
            if views is not None:
                self.unchecked -= 1
                self.extra += 1
                yield from views

    @property
    def all_compared(self) -> bool:
        """True when nothing that the format can unpack was left out of the last comparison."""
        return self.complete or self.extra > 0 and not self.unchecked and set(self.contents.get("skipped", ())) == {"size limit"}

    def at(self, offset: int) -> Region | None:
        low, high = 0, len(self.regions)
        while low < high:
            middle = (low + high) // 2
            if self.regions[middle].end <= offset:
                low = middle + 1
            else:
                high = middle
        return self.regions[low] if low < len(self.regions) and self.regions[low].start <= offset else None


CHUNKS = {
    b"IHDR": "size and colour type of the picture", b"PLTE": "the colour palette", b"tRNS": "transparency",
    b"gAMA": "brightness correction", b"cHRM": "colour calibration", b"sRGB": "says that normal sRGB colours are used",
    b"iCCP": "a colour profile. It is zlib compressed, and its texts are standard", b"pHYs": "print resolution", b"sBIT": "original colour depth",
    b"bKGD": "suggested background colour", b"hIST": "palette statistics", b"tIME": "last change time", b"sPLT": "a suggested palette",
    b"tEXt": "a text field", b"zTXt": "a compressed text field", b"iTXt": "a Unicode text field, often XMP metadata", b"eXIf": "EXIF metadata",
    b"acTL": "animation settings", b"fcTL": "animation frame settings", b"fdAT": "an animation frame, zlib compressed", b"oFFs": "print position",
    b"cICP": "colour space", b"mDCV": "screen brightness data", b"cLLI": "screen brightness data", b"vpAg": "canvas size, written by ImageMagick",
    b"caNv": "canvas size, written by ImageMagick", b"orNT": "orientation, written by ImageMagick", b"npTc": "stretch areas of an Android image",
    b"npOl": "outline of an Android image", b"npLb": "layout bounds of an Android image", b"CgBI": "marks an iPhone-optimised picture", b"iDOT": "written by macOS screenshots",
    b"prVW": "a Fireworks preview", b"mkBF": "Fireworks editing data", b"mkBS": "Fireworks editing data", b"mkBT": "Fireworks editing data", b"mkTS": "Fireworks editing data",
    b"caBX": "content credentials: a signed record of how the picture was made", b"IEND": "marks the end of the picture"}
PASSES = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4), (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def _unpack(data: bytes, wbits: int = 15) -> tuple[bytes, bytes, bool]:
    """Return output, bytes after the stream, and whether the stream ended."""
    stream = zlib.decompressobj(wbits)
    return stream.decompress(data, MAX_VIEW_BYTES), stream.unused_data, stream.eof


def _png(data: bytes) -> Layout:
    layout, at, packed, header, names = Layout("PNG image", [Region(0, 8, "signature", "PNG signature", "marks the file as PNG")]), 8, [], None, {}
    ended = False
    while at + 12 <= len(data) and len(layout.regions) < MAX_REGIONS:
        size, kind = struct.unpack_from(">I4s", data, at)
        end = at + 12 + size
        if end > len(data) or not re.fullmatch(rb"[A-Za-z]{4}", kind):
            break
        body, label = data[at + 8:end - 4], kind.decode()
        if zlib.crc32(data[at + 4:end - 4]) != int.from_bytes(data[end - 4:end], "big"):
            layout.problems.append((at, f"The checksum of the {label} chunk at 0x{at:x} is wrong, so the chunk was changed after it was made."))
        if kind == b"IHDR" and size == 13 and header is None:
            header = struct.unpack(">IIBBBBB", body)
        if kind == b"IDAT":
            packed.append(body)
            last = layout.regions[-1]
            if last.key == "picture":
                last.end, at = end, end
                continue
            layout.regions.append(Region(at, end, "picture", "picture data (IDAT)",
                                         "every PNG stores its picture as zlib data, so tools report zlib here"))
        elif kind in CHUNKS:
            names[kind] = names.get(kind, 0) + 1
            layout.regions.append(Region(at, end, label, f"{label} chunk", CHUNKS[kind]))
            if kind in (b"zTXt", b"iCCP") and b"\0" in body[:80]:
                try:
                    layout.views.append(View(f"the unpacked {label} chunk", _unpack(body[body.index(b"\0") + 2:])[0], f"{label}@{at}"))
                except zlib.error:
                    layout.problems.append((at, f"The {label} chunk at 0x{at:x} does not unpack."))
        else:
            layout.regions.append(Region(at, end, "unknown chunk", f"{label} chunk", "not a chunk that ordinary PNG programs write", False))
        at = end
        if kind == b"IEND":
            ended = True
            break
    if at < len(data):
        layout.regions.append(Region(at, len(data), "tail", "data after the picture" if ended else "unreadable rest of the PNG",
                                     "a PNG stops at its IEND chunk" if ended else "the chunk structure is broken here", False))
    if header and packed:
        _png_rows(layout, header, b"".join(packed), bool(names.get(b"CgBI")))
    return layout


def _png_rows(layout: Layout, header: tuple, stream: bytes, raw: bool) -> None:
    """Compare the unpacked picture with the size its header promises."""
    width, height, depth, colour, _, _, interlace = header
    if colour not in CHANNELS or not width or not height:
        layout.problems.append((8, "The picture header holds impossible values."))
        return
    bits = CHANNELS[colour] * depth
    passes = [(len(range(x, width, dx)), len(range(y, height, dy))) for x, y, dx, dy in (PASSES if interlace else ((0, 0, 1, 1),))]
    expected = sum((1 + (columns * bits + 7) // 8) * rows for columns, rows in passes if columns and rows)
    try:
        rows, rest, ended = _unpack(stream, -15 if raw else 15)
    except zlib.error:
        layout.problems.append((8, "The picture data does not unpack: it is damaged or not really a picture."))
        return
    layout.views += [View("the picture data, still compressed", stream, "picture"), View("the picture's rows, unpacked", rows, "picture")]
    if expected > MAX_VIEW_BYTES:
        layout.complete = False
    elif len(rows) > expected:
        layout.problems.append((8, f"The picture data holds {len(rows) - expected} more bytes than a {width}x{height} picture needs. "
                                   "The height in the header may have been lowered to hide rows."))
    elif len(rows) < expected:
        layout.problems.append((8, f"The picture data is {expected - len(rows)} bytes short for a {width}x{height} picture."))
    elif interlace:
        single = (1 + (width * bits + 7) // 8) * height
        layout.interlace = (single, expected)
    if ended and rest:
        layout.problems.append((8, f"{len(rest)} bytes follow the compressed picture inside its own chunks."))
        layout.views.append(View("the bytes after the compressed picture", rest, "picture rest"))
    if not interlace and len(rows) == expected <= MAX_PIXEL_BYTES:
        try:
            layout.views.append(View("the raw pixels", _unfilter(rows, (width * bits + 7) // 8, max(1, bits // 8)), "picture"))
        except ValueError:
            layout.problems.append((8, "A picture row uses a filter that does not exist."))


SEGMENTS = {0xC4: ("huffman", "Huffman tables", "decoding tables. The standard ones contain readable runs such as 456789:CDEFGHIJSTUVWXYZ"),
            0xDB: ("quant", "quantisation tables", "compression settings"), 0xDD: ("restart", "restart interval", "decoder setting"),
            0xDA: ("scan", "picture data", "compressed picture data. Short readable strings here are chance"),
            0xCC: ("arith", "arithmetic coding settings", "decoder setting")}


def _app_segment(marker: int, body: bytes) -> tuple[str, str, str]:
    for start, key, name, why in (
            (b"JFIF", "jfif", "JFIF header", "present in most JPEG files"), (b"JFXX", "jfif", "JFIF extension", "a thumbnail"),
            (b"Exif", "exif", "EXIF metadata", "camera data in TIFF format, often with a small JPEG thumbnail, so tools report TIFF and JPEG here"),
            (b"http://ns.adobe.com/", "xmp", "XMP metadata", "an XML text used by editors and cameras, with standard web addresses in it"),
            (b"ICC_PROFILE", "icc", "colour profile", "standard colour data. Its copyright text belongs to the profile"),
            (b"Photoshop 3.0", "photoshop", "Photoshop data", "editing data, sometimes with a JPEG thumbnail"),
            (b"Adobe", "adobe", "Adobe marker", "says how colours are stored"), (b"MPF", "mpf", "multi-picture index", "lists extra pictures after the main one"),
            (b"Ducky", "ducky", "Photoshop web export marker", "holds the quality setting"), (b"HDR", "hdr", "HDR data", "extra brightness data")):
        if body.startswith(start):
            return key, name, why
    return "app", f"APP{marker - 0xE0} segment", "a place where programs store their own data. Read it if nothing else explains the finding"


def _jpeg(data: bytes) -> Layout:
    layout, at, multi = Layout("JPEG image", [Region(0, 2, "signature", "JPEG signature", "marks the file as JPEG")]), 2, False
    while at < len(data):
        start = at
        while at < len(data) and data[at] == 0xFF:
            at += 1
        if at == start or at >= len(data):
            break
        marker = data[at]
        at += 1
        if marker == 0xD9:
            layout.regions.append(Region(start, at, "end", "end marker", "marks the end of the picture"))
            if at < len(data):
                extra = multi and data[at:].lstrip(b"\0")[:2] == b"\xff\xd8"
                layout.regions.append(Region(at, len(data), "more pictures" if extra else "tail", "extra pictures" if extra else "data after the picture",
                                             "phones store previews and depth pictures here and list them in the header" if extra else
                                             "a JPEG stops at its end marker", extra))
            return layout
        if marker == 1 or 0xD0 <= marker <= 0xD7:
            layout.regions.append(Region(start, at, "restart", "restart marker", "decoder setting"))
            continue
        if at + 2 > len(data):
            break
        end = at + struct.unpack_from(">H", data, at)[0]
        if end < at + 2 or end > len(data):
            break
        body = data[at + 2:end]
        if marker == 0xFE:
            key, name, why = "comment", "comment", "a free text field: read it"
        elif 0xE0 <= marker <= 0xEF:
            key, name, why = _app_segment(marker, body)
            multi |= key == "mpf"
            thumb = body.find(b"\xff\xd8\xff", 1)
            if key in ("exif", "photoshop") and thumb > 0:
                stop = body.rfind(b"\xff\xd9")
                layout.views.append(View("the thumbnail in the metadata", body[thumb:stop + 2 if stop > thumb else None], f"thumbnail@{start}"))
            if key == "exif":
                layout.views.append(View("the EXIF metadata", body[6:], f"exif@{start}"))
            if key == "icc":
                layout.views.append(View("the colour profile", body[14:], f"icc@{start}"))
        elif marker in SEGMENTS:
            key, name, why = SEGMENTS[marker]
        elif 0xC0 <= marker <= 0xCF:
            key, name, why = "frame", "picture header", "size and colour setup"
        else:
            layout.regions.append(Region(start, end, "unknown segment", f"segment 0x{marker:02x}", "not a segment that ordinary JPEG programs write", False))
            at = end
            continue
        if marker == 0xDA:
            following = re.compile(rb"\xff+[^\x00\xd0-\xd7\xff]").search(data, end)
            end = following.start() if following else len(data)
        layout.regions.append(Region(start, end, key, name, why))
        at = end
    if layout.regions[-1].end < len(data):
        layout.regions.append(Region(layout.regions[-1].end, len(data), "tail", "unreadable rest of the JPEG", "the segment structure is broken here", False))
    else:
        layout.problems.append((len(data), "The picture has no end marker: the file was cut off or edited."))
    return layout


def _gif(data: bytes) -> Layout:
    layout = Layout("GIF image", [Region(0, 6, "signature", "GIF signature", "marks the file as GIF")])
    at = 6
    try:
        flags = data[10]
        at = 13 + (3 << (flags & 7) + 1 if flags & 0x80 else 0)
        layout.regions.append(Region(6, at, "header", "screen size and palette", "size and colours of the picture"))

        def blocks(cursor):
            while data[cursor]:
                cursor += data[cursor] + 1
            return cursor + 1

        while len(layout.regions) < MAX_REGIONS:
            start, kind = at, data[at]
            if kind == 0x3B:
                layout.regions.append(Region(at, at + 1, "end", "end marker", "marks the end of the picture"))
                at += 1
                break
            if kind == 0x2C:
                flags = data[at + 9]
                at = blocks(at + 10 + (3 << (flags & 7) + 1 if flags & 0x80 else 0) + 1)
                region = ("picture", "picture frame", "compressed picture data. Short readable strings here are chance")
            elif kind == 0x21:
                label = data[at + 1]
                name = data[at + 3:at + 14]
                at = blocks(at + 2)
                region = {0xF9: ("timing", "frame timing", "delay and transparency of the next frame"), 0xFE: ("comment", "comment", "a free text field: read it"),
                          0x01: ("plain text", "text overlay", "rarely used: read it")}.get(label, ("application", "application data",
                          "says how often the animation repeats" if name.startswith((b"NETSCAPE2.0", b"ANIMEXTS1.0")) else "data of the program that made it, such as XMP"))
            else:
                break
            if region[0] == layout.regions[-1].key == "picture":
                layout.regions[-1].end = at
            else:
                layout.regions.append(Region(start, at, *region))
    except IndexError:
        layout.problems.append((len(data), "The picture ends in the middle of a block: the file was cut off or edited."))
        at = min(at, len(data))
    if at < len(data):
        layout.regions.append(Region(at, len(data), "tail", "data after the picture", "a GIF stops at its end marker", False))
    return layout


def _riff(data: bytes) -> Layout:
    form = data[8:12]
    known = {b"WAVE": {b"fmt ": "sample rate and channels", b"data": "the sound itself. Short readable strings here are chance", b"LIST": "title, artist and program name",
                       b"fact": "number of samples", b"cue ": "markers", b"smpl": "loop points", b"inst": "instrument settings", b"bext": "broadcast details",
                       b"JUNK": "padding", b"PAD ": "padding", b"id3 ": "ID3 tags", b"ID3 ": "ID3 tags", b"PEAK": "loudest sample", b"_PMX": "XMP metadata", b"iXML": "recorder details",
                       b"acid": "loop tempo", b"afsp": "program details", b"minf": "Pro Tools details", b"elm1": "Pro Tools details", b"regn": "Pro Tools details", b"umid": "Pro Tools details",
                       b"CDif": "present in many sounds that ship with Windows"},
             b"WEBP": {b"VP8 ": "the picture", b"VP8L": "the picture", b"VP8X": "picture features", b"ALPH": "transparency", b"ANIM": "animation settings",
                       b"ANMF": "an animation frame", b"ICCP": "a colour profile", b"EXIF": "EXIF metadata", b"XMP ": "XMP metadata"}}[form]
    layout = Layout("WAV audio" if form == b"WAVE" else "WebP image", [Region(0, 12, "signature", "RIFF header", "marks the file type and size")])
    at = 12
    while at + 8 <= len(data):
        kind, size = struct.unpack_from("<4sI", data, at)
        if kind not in known and not re.fullmatch(rb"[ -~]{4}", kind) or at + 8 + size > len(data):
            break
        end = min(len(data), at + 8 + size + (size & 1))
        label = kind.decode("latin-1").strip()
        layout.regions.append(Region(at, end, label if kind in known else "unknown chunk", f"{label} chunk",
                                     known.get(kind, "not a chunk that ordinary programs write"), kind in known))
        at = end
        if at >= 8 + struct.unpack_from("<I", data, 4)[0]:
            break
    if at < len(data):
        layout.regions.append(Region(at, len(data), "tail", "data after the last chunk", "the file header does not account for these bytes", False))
    return layout


def _on_demand(reader, limit: int):
    views, size = reader(limit)
    return (None if isinstance(views, str) else views), size


def _member_reader(data: bytes, archive, info, body: int, label: str, group: str):
    """Return a function that unpacks one archive member completely, or not at all."""
    def read(limit: int):
        try:
            content, cut = read_member(data, archive, info, limit)
        except (ValueError, struct.error, zlib.error):
            return "damaged or packed in an unsupported way", 0
        if cut:
            return ("size limit" if len(content) >= limit else "damaged or packed in an unsupported way"), len(content)
        views = [View(f"the file {label}, unpacked", content, group)]
        if info.compress_type and info.compress_size:
            views.append(View(f"the file {label}, still compressed", data[body:body + info.compress_size], group))
        return views, len(content)
    return read


def _zip(data: bytes) -> Layout:
    layout, located = Layout("ZIP archive"), locate_archives(data)
    if not located["archives"] or located["scan_limited"]:
        return _unmapped(data, "ZIP archive")
    layout.contents = {"kind": "archive members", "total": 0, "read": 0, "skipped": {}}
    counted = Counter(info.filename for archive in located["archives"] for info in archive.infos)
    used = 0
    for archive in located["archives"]:
        for number, info in sorted(enumerate(archive.infos, 1), key=lambda item: item[1].header_offset):
            start = archive.offset_base + info.header_offset
            name_bytes, extra_bytes = struct.unpack_from("<HH", data, start + 26)
            body = start + 30 + name_bytes + extra_bytes
            end = body + info.compress_size
            if info.flag_bits & 8:  # a streaming writer stores sizes after the data
                for size in (24, 20, 16, 12):
                    record = data[end:end + size]
                    if len(record) == size and struct.pack("<I", info.CRC) in (record[:4], record[4:8]) and (size in (16, 24)) == (record[:4] == b"PK\x07\x08"):
                        end += size
                        break
            label = info.filename[:80] + (f" (entry {number})" if counted[info.filename] > 1 else "")
            layout.regions.append(Region(start, end, "member", f"the file {label}", "a packed file and its header. Extra fields hold times and owners"))
            if info.is_dir():
                continue
            layout.contents["total"] += 1
            if info.flag_bits & 1:
                layout.skip("password")
                continue
            reader = _member_reader(data, archive, info, body, label, f"member@{start}")
            views, size = ("size limit", 0) if used >= MAX_VIEW_BYTES or len(layout.views) >= MAX_VIEWS else reader(MAX_VIEW_BYTES - used)
            if isinstance(views, str):
                layout.skip(views)
                if views == "size limit":
                    layout.unread.append(((info.file_size, info.compress_size), lambda limit, reader=reader: _on_demand(reader, limit)))
                continue
            used += size
            layout.contents["read"] += 1
            layout.views += views
        end = archive.eocd_offset + 22
        layout.regions += [Region(archive.directory_offset, archive.eocd_offset, "directory", "list of files", "every ZIP repeats its file names at the end"),
                           Region(archive.eocd_offset, end, "end record", "end record", "tools report it as the end of a ZIP archive")]
        if archive.comment_bytes:
            layout.regions.append(Region(end, end + archive.comment_bytes, "comment", "archive comment", "a free text field: read it"))
    names = {info.filename.lower() for archive in located["archives"] for info in archive.infos}
    if "[content_types].xml" in names:
        layout.what = "Office document (a ZIP archive inside)"
    elif "androidmanifest.xml" in names:
        layout.what = "Android app (a ZIP archive inside)"
    elif "meta-inf/manifest.mf" in names:
        layout.what = "Java archive (a ZIP archive inside)"
    return layout


def _gzip(data: bytes) -> Layout:
    layout, at, outputs = Layout("gzip file"), 0, []
    while data[at:at + 2] == b"\x1f\x8b" and len(layout.regions) < MAX_REGIONS:
        try:
            output, rest, ended = _unpack(data[at:], 31)
        except zlib.error:
            break
        end = len(data) - len(rest) if ended else len(data)
        layout.regions.append(Region(at, end, "content", "compressed content", "a gzip header with name and time, then deflate data"))
        outputs.append(output)
        layout.complete &= ended
        at = end
    if outputs:
        layout.views.append(View("the unpacked content", b"".join(outputs)[:MAX_VIEW_BYTES], "content"))
    if at < len(data):
        layout.regions.append(Region(at, len(data), "tail", "data after the compressed content", "gzip data ends before these bytes", False))
    return layout


def _pdf(data: bytes) -> Layout:
    layout, at, total = Layout("PDF document"), 0, 0
    layout.contents = {"kind": "PDF streams", "total": 0, "read": 0, "skipped": {}}
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", data, re.S):
        if match.start() > at:
            layout.regions.append(Region(at, match.start(), "objects", "PDF objects", "the document's structure as text"))
        layout.regions.append(Region(match.start(), match.end(), "stream", "PDF stream", "text, fonts and pictures are stored compressed, so tools report zlib or JPEG here"))
        at = match.end()
        body = match.group(1)
        layout.contents["total"] += 1
        if len(layout.views) < MAX_VIEWS and total < MAX_VIEW_BYTES:
            group = f"stream@{match.start()}"
            layout.views.append(View("a PDF stream, still compressed", body, group))
            layout.contents["read"] += 1
            try:
                output = _unpack(body)[0]
                total += len(output)
                layout.views.append(View("a PDF stream, unpacked", output, group))
            except zlib.error:
                pass
        else:
            layout.skip("size limit")
    final = data.rfind(b"%%EOF")
    end = final + 5 if final >= at else len(data)
    if final < 0:
        layout.problems.append((len(data), "The end mark %%EOF is missing: the file was cut off or edited."))
    layout.regions.append(Region(at, end, "objects", "PDF objects", "the document's structure as text"))
    rest = data[end:]
    if rest.strip(b"\r\n\t \0"):
        layout.regions.append(Region(end, len(data), "tail", "data after the document", "a PDF stops at its last %%EOF mark", False))
    elif rest:
        layout.regions[-1].end = len(data)
    return layout


def _elf(data: bytes) -> Layout:
    wide, order = data[4] == 2, "<" if data[5] == 1 else ">"
    layout, spans = Layout("Linux program or library"), []
    try:
        phoff, shoff = struct.unpack_from(order + ("QQ" if wide else "II"), data, 32 if wide else 28)
        _, phsize, phnum, shsize, shnum, names = struct.unpack_from(order + "6H", data, 52 if wide else 40)
        spans.append((0, 64 if wide else 52, "header", "ELF header", "describes the program"))
        spans.append((phoff, phoff + phsize * phnum, "header", "program headers", "describe how to load the program"))
        spans.append((shoff, shoff + shsize * shnum, "header", "section headers", "describe the parts of the file"))
        form, sections = order + ("IIQQQQ" if wide else "IIIIII"), []
        for index in range(shnum):
            name, tag, flags, _, start, size = struct.unpack_from(form, data, shoff + index * shsize)
            sections.append((name, tag, flags, start, size))
        table = sections[names][3] if names < len(sections) else 0
        for name, tag, flags, start, size in sections:
            if tag in (0, 8) or not size:
                continue
            label = data[table + name:data.find(b"\0", table + name)][:40].decode("latin-1")
            spans.append((start, start + size, "code" if flags & 4 else "section", f"section {label}", "machine code: short readable strings here are chance" if flags & 4 else
                          "debug information or symbol names" if label.startswith((".debug", ".symtab", ".strtab", ".shstrtab")) else "constants, tables or texts of the program"))
        form = order + ("IIQQQQ" if wide else "IIIIIII")
        for index in range(phnum):
            row = struct.unpack_from(form, data, phoff + index * phsize)
            tag, start, size = (row[0], row[2], row[5]) if wide else (row[0], row[1], row[4])
            if tag == 1:
                spans.append((start, start + size, "segment", "loaded part of the program", "code or data that is loaded into memory"))
    except (struct.error, OverflowError):
        layout.problems.append((0, "The program headers are damaged or point outside the file."))
    return _fill(layout, data, spans, "data after the program", "the program's own headers do not account for these bytes")


def _pe(data: bytes) -> Layout:
    try:
        image = PEImage(data)
        layout, spans = Layout("Windows program or library"), [(0, image.header_size, "header", "PE headers", "include the text 'This program cannot be run in DOS mode'")]
        for row in image.sections:
            spans.append((row["raw_offset"], row["raw_offset"] + row["raw_bytes"], "code" if row["execute"] else "section", f"section {row['name']}",
                          "machine code: short readable strings here are chance" if row["execute"] else
                          "icons, dialogs and version texts. PADDINGXX is filler" if row["name"] == ".rsrc" else "constants, tables or texts of the program"))
        certificate = image.directory(4)
        if certificate["size"]:
            spans.append((certificate["address"], certificate["address"] + certificate["size"], "signature data", "digital signature", "certificates of the publisher, with company names and web addresses"))
        if image.symbol_pointer:
            size = image.symbol_pointer + 18 * image.symbol_count
            spans.append((image.symbol_pointer, size + (struct.unpack_from("<I", data, size)[0] if size + 4 <= len(data) else 0), "section", "symbol table", "function names"))
    except (ValueError, struct.error):
        return _unmapped(data, "DOS or damaged Windows program")
    return _fill(layout, data, spans, "data after the program", "the headers do not account for these bytes. Installers and bundled scripts keep their content here")


def _bmp(data: bytes) -> Layout:
    layout, pixels = Layout("BMP image"), struct.unpack_from("<I", data, 10)[0]
    width, height, _, bits, compression, size = struct.unpack_from("<iiHHII", data, 18)
    if compression in (0, 3):
        size = (abs(width) * bits + 31) // 32 * 4 * abs(height)
    spans = [(0, pixels, "header", "BMP header and palette", "size and colours of the picture"), (pixels, pixels + size, "picture", "picture data", "the pixels")]
    return _fill(layout, data, spans, "data after the picture", "the header does not account for these bytes")


def _capture(data: bytes) -> Layout:
    layout, packets = Layout("network capture"), []
    run = inspect_pcap if data[:4] != b"\x0a\x0d\x0d\x0a" else inspect_pcapng
    try:
        run(data, on_packet=lambda item, _: packets.append((item["payload_offset"], item["payload_offset"] + item["captured_bytes"])))
    except (ValueError, struct.error) as exc:
        layout.problems.append((len(data), f"The capture is damaged: {exc}"))
    at = 0
    for start, end in packets[:MAX_REGIONS]:
        if start > at:
            layout.regions.append(Region(at, start, "record", "capture record", "times and lengths"))
        layout.regions.append(Region(start, end, "packet", "packet", "captured network traffic. Files sent over the network show up here"))
        at = end
    if at < len(data):
        layout.regions.append(Region(at, len(data), "record", "capture record", "times, lengths and interface details", not layout.problems))
    return layout


def _fill(layout: Layout, data: bytes, spans: list, tail: str, why: str) -> Layout:
    """Turn overlapping spans into ordered regions; earlier spans win, gaps are padding or open."""
    size, edges = len(data), {0, len(data)}
    spans = [(max(0, start), min(size, end), *rest) for start, end, *rest in spans if start < min(size, end)]
    for start, end, *_ in spans:
        edges |= {start, end}
    points, last = sorted(edges), max((end for _, end, *_ in spans), default=0)
    for start, end in zip(points, points[1:]):
        owner = next((span for span in spans if span[0] <= start and end <= span[1]), None)
        if owner:
            region = Region(start, end, *owner[2:])
        elif start >= last:
            region = Region(start, end, "tail", tail, why, False)
        elif not data[start:end].strip(b"\0\x90\xcc"):
            region = Region(start, end, "padding", "padding", "filler between parts")
        else:
            region = Region(start, end, "gap", "unclaimed bytes between parts", "no header mentions them", False)
        previous = layout.regions[-1] if layout.regions else None
        if previous and (previous.key, previous.name) == (region.key, region.name):
            previous.end = end
        else:
            layout.regions.append(region)
    return layout


def _unmapped(data: bytes, what: str) -> Layout:
    return Layout(what, [Region(0, len(data), "unmapped", "the file", "flagsift cannot map this file type yet", False)], complete=False)


def map_file(data: bytes, what: str = "file") -> Layout:
    """Return a layout whose regions cover the whole input in order, without gaps."""
    readers = ((data[:8] == b"\x89PNG\r\n\x1a\n", _png), (data[:3] == b"\xff\xd8\xff", _jpeg), (data[:4] == b"GIF8", _gif),
               (data[:4] == b"RIFF" and data[8:12] in (b"WAVE", b"WEBP"), _riff), (data[:4] == b"PK\x03\x04", _zip), (data[:3] == b"\x1f\x8b\x08", _gzip),
               (data[:5] == b"%PDF-", _pdf), (data[:4] == b"\x7fELF" and len(data) >= 52, _elf), (data[:2] == b"MZ", _pe),
               (data[:2] == b"BM" and len(data) >= 54 and struct.unpack_from("<I", data, 14)[0] in (40, 52, 56, 108, 124), _bmp),
               (data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"), _capture))
    reader = next((function for fits, function in readers if fits), None)
    if reader is None:
        return _unmapped(data, what)
    try:
        layout = reader(data)
    except (struct.error, IndexError, KeyError, OverflowError, zlib.error):
        return _unmapped(data, what)
    ordered, at = [], 0
    for region in sorted(layout.regions, key=lambda item: (item.start, item.end)):
        start, end = max(region.start, at), min(region.end, len(data))
        if start > at:
            special = b"APK Sig Block 42" in data[at:start][-16:]
            filler = not data[at:start].strip(b"\0")
            ordered.append(Region(at, start, "signing block" if special else "padding" if filler else "gap", "app signature" if special else "padding" if filler else "unclaimed bytes",
                                  "certificates that Android checks" if special else "filler between parts" if filler else "no structure in the file mentions them", special or filler))
        if end > start:
            ordered.append(Region(start, end, region.key, region.name, region.why, region.normal))
            at = end
    if at < len(data):
        filler = not data[at:].strip(b"\0")
        ordered.append(Region(at, len(data), "padding" if filler else "tail", "padding" if filler else "data after the end", "filler" if filler else "no structure in the file mentions them", filler))
    for region in ordered:
        if region.key == "tail" and not data[region.start:region.end].strip(b"\0\r\n \xff"):
            region.key, region.name, region.why, region.normal = "padding", "padding at the end", "only filler bytes, usually left by a program", True
    layout.regions = ordered
    return layout
