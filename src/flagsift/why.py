"""Tell a player whether a confusing finding is normal for the file it came from.

Findings can be files a tool produced, offsets, pieces of text, or the output of tools such as
binwalk, strings and zsteg. Every verdict rests on bytes in the original file. "Explained" means
that the file format accounts for a finding; "unexplained" is a question, never a solution.
"""

from __future__ import annotations

import bz2
import gzip
import io
import itertools
import json
import lzma
import re
import struct
import sys
import wave
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .layout import Layout, map_file
from .reason import Hint, check_answer, check_count, check_repository, check_rule, check_trace, find_repository
from .recon import look
from .report import clean_text

EXPLAINED, DUPLICATE, CONTRADICTED, UNEXPLAINED, INCONCLUSIVE = "explained", "duplicate", "contradicted", "unexplained", "inconclusive"
ORDER = (UNEXPLAINED, INCONCLUSIVE, CONTRADICTED, EXPLAINED, DUPLICATE)
MAX_FILES = 300
MAX_LINES = 50_000
MAX_OUTPUT = 8 * 1024 * 1024
MAX_JSON_REGIONS = 2000
MAX_CARVE = 16 * 1024 * 1024
# Compressed or executable bytes, where short text and weak signatures turn up by chance.
NOISY = {"picture", "scan", "data", "member", "stream", "content", "code", "fdAT", "VP8", "VP8L", "ALPH", "ANMF", "packet", "signature data"}

# Text that players often chase, although a standard put it there.
KNOWN_TEXT = (
    (r"W5M0MpCehiHzreSzNTczkc9d", "the fixed ID at the start of every XMP metadata block. It looks like base64 but means nothing"),
    (r"456789:CDEFGHIJSTUVWXYZ|&'\(\)\*56789:CDEFGHIJ|cdefghijstuvwxyz", "part of the standard JPEG decoding tables. Most JPEG files contain it"),
    (r"PADDINGXX|XXPADDING", "filler that Windows programs get when their resources are updated"),
    (r"^U{8,}|LAME3\.\d+", "filler and version text of the LAME MP3 encoder"),
    (r"This program cannot be run in DOS mode", "a standard message at the start of every Windows program"),
    (r"NETSCAPE2\.0|ANIMEXTS1\.0", "the GIF setting for repeating an animation"),
    (r"sRGB IEC61966|Hewlett-Packard Company|IEC http://www\.iec\.ch", "text of the standard sRGB colour profile"),
    (r"http://ns\.adobe\.com|www\.w3\.org/1999/02/22-rdf-syntax-ns|purl\.org/dc/elements", "a standard address inside XMP metadata"),
    (r"^(?:JFIF|Exif|IHDR|IDAT|IEND|PLTE|sRGB|gAMA|pHYs|tEXt|IDATx.*|8BIM|Photoshop 3\.0|ICC_PROFILE)$", "a structure name from the image format"),
    (r"^Lavf\d|^Lavc\d", "the version of the FFmpeg program that made the file"),
    (r"^GCC: \(|^\.(?:symtab|strtab|shstrtab|note\.gnu|gnu\.hash)|^/lib(?:64)?/ld-", "text that the compiler and linker put into Linux programs"),
    (r"APK Sig Block 42", "the signature mark of Android apps"),
)
KNOWN_VALUES = {
    "d41d8cd98f00b204e9800998ecf8427e": "MD5", "da39a3ee5e6b4b0d3255bfef95601890afd80709": "SHA-1",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": "SHA-256", "31d6cfe0d16ae931b73c59d7e0c089c0": "NTLM"}
PREFIXES = (("iVBORw0KGgo", "a PNG image"), ("/9j/", "a JPEG image"), ("UEsDB", "a ZIP archive"), ("H4sI", "gzip data"), ("TVqQ", "a Windows program"),
            ("f0VMR", "a Linux program"), ("JVBERi0", "a PDF document"), ("R0lGOD", "a GIF image"), ("eyJ", "JSON, often a login token"))
# file(1) recognises these from one or two bytes, so random data matches them all the time.
WEAK_TYPES = re.compile(r"OpenPGP|PGP (?:Secret|symmetric)|GPG|PEX Binary|MPEG ADTS|Targa|AIX|dBase|5View|TTComp|Dyalog|Motorola|S-Record|COM executable|\(COM\)|"
                        r"DOS executable|VAX|SVR2|ddis|amd 29k|raw G3|Applesoft|zlib compressed|StarOffice|Matlab|shared library|GEM Image|Novell|0420 Alliant|"
                        r"lif file|ISO-8859|Non-ISO|data$|Windows Precompiled|Tower/XP|AmigaOS|Atari|locale|Spectrum|MacBinary|Sendmail|BS image|Hitachi|PDP-11", re.I)


@dataclass
class Verdict:
    label: str
    status: str
    why: str
    group: str = ""
    start: int | None = None
    end: int | None = None
    chance: tuple | None = None   # region name, region size and text length


def _hex(offset: int) -> str:
    return f"0x{offset:x}"


def _bytes(count: int) -> str:
    return f"{count} byte{'s' * (count != 1)}"


def _zlib_starts(part: bytes) -> bool:
    """Accept a stream that another structure interrupts, as PNG chunks do."""
    stream, total = zlib.decompressobj(), 0
    try:
        for start in range(0, min(len(part), 1 << 20), 256):
            total += len(stream.decompress(part[start:start + 256]))
            if stream.eof or total >= 4096:
                return True
    except zlib.error:
        pass
    return total >= 512


def _claim_holds(claim: str, data: bytes, at: int) -> bool | None:
    """Check whether the claimed format really starts at this offset; None when there is no test."""
    part, name = data[at:], claim.lower()
    try:
        if "zlib" in name:
            return _zlib_starts(part)
        if "gzip" in name:
            return bool(zlib.decompressobj(31).decompress(part, 4096))
        if "bzip2" in name:
            return bool(bz2.BZ2Decompressor().decompress(part[:1 << 20], 4096))
        if "lzma" in name or "xz compressed" in name:
            return len(lzma.LZMADecompressor(memlimit=1 << 28).decompress(part[:1 << 20], 4096)) >= 256
    except (zlib.error, OSError, lzma.LZMAError, EOFError, ValueError, MemoryError):
        return False
    if "7-zip" in name or "7z" in name.split():
        return part[:6] == b"7z\xbc\xaf\x27\x1c" and len(part) >= 32 and zlib.crc32(part[12:32]) == struct.unpack_from("<I", part, 8)[0]
    for word, marks in (("end of zip", (b"PK\x05\x06",)), ("zip archive", (b"PK\x03\x04", b"PK\x05\x06")), ("png image", (b"\x89PNG\r\n\x1a\n",)), ("jpeg image", (b"\xff\xd8\xff",)),
                        ("gif image", (b"GIF87a", b"GIF89a")), ("pdf document", (b"%PDF-",)), ("elf", (b"\x7fELF",)), ("tiff image", (b"II*\0", b"MM\0*")), ("rar archive", (b"Rar!\x1a\x07",))):
        if word in name:
            return part.startswith(marks)
    return None


def _strong(claim: str) -> bool:
    return bool(re.search(r"zip archive|7-zip|png image|jpeg image|pdf document|\belf\b|rar archive|gzip|gif image", claim, re.I))


def explain_offset(data: bytes, layout: Layout, at: int, claim: str = "", label: str = "") -> Verdict:
    label = label or _hex(at) + (f"  {claim}" if claim else "")
    region = layout.at(at)
    if region and region.key == "picture" and at == region.start + 8 and "zlib" in claim.lower():
        claim = ""  # the unpacked picture has already been checked against its size
    if region is None:
        return Verdict(label, INCONCLUSIVE, f"The file has only {_bytes(len(data))}, so this offset is outside it. Was the tool run on another version of the file?")
    holds, place = _claim_holds(claim, data, at) if claim else None, f"{region.name} ({_hex(region.start)} to {_hex(region.end)})"
    if holds is False:
        return Verdict(label, CONTRADICTED, f"The bytes here are not what the tool says: they fail a check of that format. They lie in the {place}.", "", at)
    if region.key == "unmapped":
        return Verdict(label, INCONCLUSIVE, "flagsift cannot map this file type yet, so it cannot say what belongs here.", "", at)
    if not region.normal:
        return Verdict(label, UNEXPLAINED, f"It lies in the {place}: {region.why}.", f"open@{region.start}", at)
    if holds and _strong(claim) and region.key in NOISY and at > region.start + 16 and region.key not in ("member", "stream", "packet"):
        return Verdict(label, UNEXPLAINED, f"It really starts here, inside the {place}, where only compressed or program data is expected.", "", at)
    if at == 0 and claim:
        return Verdict(label, EXPLAINED, "This is the file itself.", "start", at)
    return Verdict(label, EXPLAINED, f"It lies in the {place}: {region.why}.", f"{region.key}@{region.start}", at)


def _shared(first: bytes, second: bytes) -> int:
    """Length of the common beginning."""
    low, high = 0, min(len(first), len(second))
    while low < high:
        middle = (low + high + 1) // 2
        if first[:middle] == second[:middle]:
            low = middle
        else:
            high = middle - 1
    return low


def _copy_verdict(label: str, data: bytes, layout: Layout, start: int, end: int, name: str) -> Verdict:
    regions = [region for region in layout.regions if region.start < end and region.end > start]
    first, opened = regions[0], [region for region in regions if not region.normal]
    span = f"bytes {_hex(start)} to {_hex(end)} of {name}"
    if first.key == "unmapped":
        return Verdict(label, INCONCLUSIVE, f"An exact copy of {span}. flagsift cannot map this file type yet, so it cannot say more.", "", start, end)
    if opened and first in opened:
        return Verdict(label, UNEXPLAINED, f"An exact copy of {span}. They lie in the {first.name}: {first.why}.", f"open@{first.start}", start, end)
    text = f"An exact copy of {span}, starting in the {first.name}: {first.why}."
    if end == len(data) and first is not regions[-1]:
        text += " The tool did not know where the data ends, so it copied everything up to the end of the file."
    if opened:
        text += f" It also carries the {_bytes(sum(region.end - region.start for region in opened))} that are still open below."
    return Verdict(label, EXPLAINED, text, "picture" if first.key == "picture" else f"{first.key}@{first.start}", start, end)


def explain_file(data: bytes, layout: Layout, name: str, label: str, finding: bytes) -> Verdict:
    if not finding:
        return Verdict(label, EXPLAINED, "It is empty: the tool created a file but found nothing to put in it.", "empty")
    if finding == data:
        return Verdict(label, EXPLAINED, f"It is a complete copy of {name}.", "whole")
    if len(finding) < 8:
        return Verdict(label, INCONCLUSIVE, f"Only {_bytes(len(finding))}: too short to tell a match from chance.")
    same = [view for view in layout.views if finding == view.data]
    if same:
        return _exact(label, name, same)
    start = data.find(finding)
    if start >= 0:
        return _copy_verdict(label, data, layout, start, start + len(finding), name)
    best, shared = None, 0
    for view in itertools.chain(layout.views, layout.more_views(len(finding))):
        if finding == view.data:  # content that was read only now
            return _exact(label, name, [view], layout.unchecked > 0)
        if len(view.data) >= 16:
            position = view.data.find(finding) if len(finding) >= 16 else -1
            if position >= 0:
                part = "the beginning" if position == 0 else f"a part, from byte {position},"
                return Verdict(label, EXPLAINED, f"It is {part} of {view.name} ({len(finding)} of {_bytes(len(view.data))}).", view.group)
            same = _shared(finding, view.data)
            if same > shared:
                best, shared = view, same
    if best and shared >= 64 and shared * 2 >= len(finding):
        return Verdict(label, INCONCLUSIVE, f"Its first {_bytes(shared)} are {best.name}, but the other {len(finding) - shared} differ. "
                                             "The tool may have run past the end of the data, or the file was changed.", best.group)
    what = look(label, finding, None)
    if not layout.all_compared or any(region.key == "unmapped" for region in layout.regions):
        return Verdict(label, INCONCLUSIVE, f"No match in what flagsift could compare, but it could not unpack everything in {name}. It is: {what['what']}.")
    return Verdict(label, UNEXPLAINED, f"It appears neither in {name} nor in anything its format unpacks to. It is: {what['what']}. "
                                       "Check which file and which tool option produced it.")


def _exact(label: str, name: str, views: list, partial: bool = False) -> Verdict:
    others = list(dict.fromkeys(view.name for view in views[1:]))
    text = f"It is exactly {views[0].name}: normal content of {name}, not a second file."
    if others:
        text += f" The same bytes are also {', '.join(others[:3])}{' and more' if len(others) > 3 else ''}, so it could come from any of them."
    elif partial:
        text += " Other parts were not compared, so there may be more copies."
    return Verdict(label, EXPLAINED, text, views[0].group)


def _known_text(text: str) -> str | None:
    value = text.strip()
    if value.lower() in KNOWN_VALUES:
        return f"the {KNOWN_VALUES[value.lower()]} hash of nothing: a tool hashed empty input. There is nothing to crack"
    return next((why for pattern, why in KNOWN_TEXT if re.search(pattern, value)), None)


def _random_runs(size: int, length: int) -> float:
    """Expected number of readable runs of at least this length in random bytes."""
    return size * (96 / 256) ** length * (160 / 256)


def _chance(lengths: list[int], name: str, size: int) -> str:
    expected = _random_runs(size, min(lengths))
    amount = f"about {expected:.0f}" if expected >= 1 else f"a {expected:.0%} chance of one"
    many = len(lengths) > 1
    text = f"{'They lie' if many else 'It lies'} in the {name}, which is close to random. Random data of that size gives {amount} readable run{'s' * (expected >= 1.5)} of {min(lengths)} or more characters"
    return text + (f", and here there are {len(lengths)}." if many else ".")


def explain_text(data: bytes, layout: Layout, text: str, at: int | None = None) -> Verdict:
    label, raw = f'"{text}"' if at is None else f'{_hex(at)}  "{text}"', text.encode("utf-8", "surrogateescape")
    if at is None:
        at = data.find(raw)
        if at < 0:
            wide = text.encode("utf-16-le", "surrogatepass")
            at, raw = data.find(wide), wide
    known = _known_text(text)
    if at < 0:
        view = next((view for view in layout.views if len(raw) and text.encode("utf-8", "surrogateescape") in view.data), None)
        if view:
            return Verdict(label, EXPLAINED if known else UNEXPLAINED, f"It is {known}." if known else f"It is inside {view.name}. That is content, not structure: read what is around it.", view.group)
        if known:
            return Verdict(label, EXPLAINED, f"It is {known}.", known)
        rest = "" if layout.complete else " flagsift also could not unpack everything in this file."
        return Verdict(label, INCONCLUSIVE, "It does not appear in the file as plain text. Another tool may have decoded or changed it." + rest)
    region = layout.at(at)
    if region is None:
        return Verdict(label, INCONCLUSIVE, "This offset is outside the file.")
    if known and region.normal:
        return Verdict(label, EXPLAINED, f"It is {known}.", known, at)
    if region.normal and region.key in NOISY:
        if _random_runs(region.end - region.start, len(raw)) >= 0.05:
            return Verdict(label, EXPLAINED, _chance([len(raw)], region.name, region.end - region.start), f"chance@{region.start}", at, None, (region.name, region.end - region.start, len(raw)))
        return Verdict(label, UNEXPLAINED, f"It lies in the {region.name}, and it is too long to be chance there.", "", at)
    verdict = explain_offset(data, layout, at, label=label)
    return verdict


def _parse_output(text: str, data: bytes) -> tuple[list[tuple], int, int]:
    """Read findings from tool output; return (kind, offset, text) rows and lines that say nothing."""
    rows, ignored, base = [], 0, None
    lines = text.splitlines()
    cut, lines = max(0, len(lines) - MAX_LINES), lines[:MAX_LINES]
    numbered = [match for match in (re.match(r"\s*([0-9a-f]+) (.{4,})$", line) for line in lines[:400]) if match]
    if numbered:  # strings -t x or -t d: find the base whose offsets really hold the text
        def hits(radix):
            total = 0
            for match in numbered[:50]:
                try:
                    at = int(match[1], radix)
                except ValueError:
                    continue
                total += data[at:at + 4] == match[2].encode("utf-8", "replace")[:4]
            return total
        base = max((16, 10), key=hits)
        base = base if hits(base) * 2 >= len(numbered[:50]) else None
    plain = not base and not re.search(r"(?m)^\s*\d+\s+0x[0-9A-Fa-f]+\s|\.\. (?:text|file|zlib):|0x[0-9A-Fa-f]+", text)
    for line in lines:
        binwalk = re.match(r"\s*(\d+)\s+0x([0-9A-Fa-f]+)\s+(\S.*)$", line)
        zsteg = re.match(r"\s*(\S+)\s+(?:\[=+\]\s*)?\.\. (text|file|zlib): (.*)$", line)
        offset = re.search(r"\b0x([0-9A-Fa-f]{1,10})\b", line)
        listed = re.match(r"\s*([0-9a-f]+) (.{4,})$", line) if base else None
        if binwalk and int(binwalk[1]) == int(binwalk[2], 16):
            rows.append(("offset", int(binwalk[1]), binwalk[3].strip()))
        elif zsteg:
            rows.append(("zsteg", zsteg[1], f"{zsteg[2]}: {zsteg[3]}"))
        elif listed and re.fullmatch(r"[0-9]+" if base == 10 else r"[0-9a-f]+", listed[1]):
            rows.append(("text", int(listed[1], base), listed[2]))
        elif base is None and not plain and offset:
            rows.append(("offset", int(offset[1], 16), re.sub(r"\s+", " ", line.replace(offset[0], "")).strip()[:120]))
        elif plain and len(line.strip()) >= 4:
            rows.append(("text", None, line))
        else:
            ignored += bool(line.strip()) and not re.match(r"\s*(?:DECIMAL|-{5,}|Analyzed|/|\[)", line)
    return rows, ignored, cut


def _explain_zsteg(place: str, found: str, layout: Layout) -> Verdict:
    label, (kind, _, value) = f"{place}  {found}", found.partition(": ")
    tail = next((region for region in layout.regions if not region.normal), None)
    if place.startswith("extradata"):
        if tail:
            return Verdict(label, UNEXPLAINED, f"It is the {tail.name}: {tail.why}.", f"open@{tail.start}", tail.start)
        return Verdict(label, INCONCLUSIVE, "zsteg saw extra data, but flagsift finds none in this file. Was it run on another file?")
    if kind == "file":
        if WEAK_TYPES.search(value):
            return Verdict(label, INCONCLUSIVE, "This file type is recognised from only a few bytes, so random low bits match it often. "
                                                "Ignore it unless the extracted data really opens as that type.", "weak type")
        return Verdict(label, UNEXPLAINED, "This file type has a clear signature. Extract it and try to open it.")
    shown = value.strip().strip('"')
    if len(set(re.sub(r"\\[nrtx][0-9a-fA-F]{0,2}", "~", shown))) <= 2:
        return Verdict(label, EXPLAINED, "The same character over and over comes from areas of one flat colour.", "flat")
    if len(shown) <= 8:
        return Verdict(label, EXPLAINED, "Short text in low bits is usually chance: zsteg reads many combinations of bits.", "short low bits")
    return Verdict(label, UNEXPLAINED, "This is longer than chance usually gives. Read the whole output of this channel.")


def _ordinary(what: str, key: str) -> str | None:
    """Make a plain file of the same type and look for the same structure in it."""
    stream = io.BytesIO()
    if what == "PNG image":
        def chunk(kind, body):
            return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        sample, name = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(200))) + chunk(b"IEND", b""), "black 8x8 PNG"
    elif what.startswith("ZIP archive") or what.endswith("(a ZIP archive inside)"):
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("hello.txt", "hello " * 20)
        sample, name = stream.getvalue(), "ZIP with one text file"
    elif what == "gzip file":
        sample, name = gzip.compress(b"hello " * 20), "gzip of a short text"
    elif what == "WAV audio":
        with wave.open(stream, "wb") as sound:
            sound.setnchannels(1), sound.setsampwidth(1), sound.setframerate(8000)
            sound.writeframes(bytes(80))
        sample, name = stream.getvalue(), "silent WAV"
    elif what == "PDF document":
        body = zlib.compress(b"BT ET " * 10)
        sample, name = b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode/Length " + str(len(body)).encode() + b">>stream\n" + body + b"\nendstream endobj\n%%EOF", "one-object PDF"
    else:
        return None
    region = next((region for region in map_file(sample).regions if region.key == key and region.normal), None)
    if region is None:
        return None
    holds = " and it unpacks as zlib data" if key == "picture" and _claim_holds("zlib", sample, region.start + 8) else ""
    part = region.name if region.name.startswith("the ") else "its " + region.name
    return f"A {name} that flagsift made just now has {part} at {_hex(region.start)}{holds}."


def _open_regions(data: bytes, layout: Layout) -> list[Verdict]:
    rows = []
    for region in layout.regions:
        if not region.normal and region.key != "unmapped":
            body = data[region.start:region.end]
            what = look("", body, None)
            shape = "" if what["type"] in ("unknown", "empty") else f" It looks like: {what['what']}."
            rows.append(Verdict(f"{_bytes(len(body))} at {_hex(region.start)}", UNEXPLAINED, f"This is the {region.name}: {region.why}.{shape}", f"open@{region.start}", region.start, region.end))
    rows += [Verdict("structure" if at in (0, 8, len(data)) else f"structure at {_hex(at)}", UNEXPLAINED, text, f"problem@{at}", at) for at, text in layout.problems[:20]]
    return rows


def explain(data: bytes, name: str, findings: list[tuple]) -> dict:
    """findings holds (kind, label or offset, content) rows; see why_command."""
    layout, rows, ignored, cut, unread = map_file(data, look(name, data, None)["what"]), [], 0, 0, 0
    for kind, label, content in findings:
        if kind == "file":
            rows.append(explain_file(data, layout, name, label, content))
        elif kind == "offset":
            rows.append(explain_offset(data, layout, label))
        elif kind == "text":
            rows.append(explain_text(data, layout, content))
        elif kind == "unread":
            unread += 1
            rows.append(Verdict(label, INCONCLUSIVE, f"It was not checked: {content}."))
        else:
            parsed, skipped, over = _parse_output(content, data)
            ignored += skipped
            cut += over
            for sort, place, text in parsed:
                rows.append(explain_offset(data, layout, place, text) if sort == "offset" else
                            _explain_zsteg(place, text, layout) if sort == "zsteg" else explain_text(data, layout, text, place))
    seen: dict = {}
    files = {label for kind, label, _ in findings if kind == "file"}
    for row in rows:  # several files made from the same data are one finding
        if row.label in files and row.status == EXPLAINED and row.group:
            if row.group in seen:
                row.status, row.why = DUPLICATE, f"The same underlying data as {seen[row.group]}. {row.why}"
            else:
                seen[row.group] = row.label
    covered = {row.group for row in rows if row.status == UNEXPLAINED}
    still = [row for row in _open_regions(data, layout) if row.group not in covered]
    groups = {row.group.split("@")[0] for row in rows if row.status in (EXPLAINED, DUPLICATE)} or ({region.key for region in layout.regions if region.normal} if not findings else set())
    normal = next((text for key in ("picture", "directory", "end record", "member", "content", "stream", "data") if key in groups and (text := _ordinary(layout.what, key))), None)
    return {"file": name, "what": layout.what, "bytes": len(data), "mapped": all(region.key != "unmapped" for region in layout.regions),
            "accounted": sum(region.end - region.start for region in layout.regions if region.normal), "layout": layout,
            "findings": rows, "open": still, "ordinary": normal, "lines_ignored": ignored,
            "coverage": {"structure": "complete" if all(region.key != "unmapped" for region in layout.regions) else "none",
                         "contents": {**layout.contents, "read_on_demand": layout.extra} if layout.contents else None, "all_contents_compared": layout.all_compared,
                         "findings_not_read": unread, "tool_lines_ignored": ignored, "tool_lines_over_limit": cut, "tool_output_cut": False, "files_over_limit": 0}}


def _line(text: str, size: int = 400) -> str:
    flat = clean_text(" ".join(text.split()))
    return flat if len(flat) <= size else flat[:size] + " ..."


def _name(label: str, size: int = 70) -> str:
    """Shorten a long path from the front, so that the file name stays visible."""
    flat = clean_text(" ".join(label.split()))
    return flat if len(flat) <= size or not re.fullmatch(r"\S*[\\/]\S+", flat) else "..." + flat[-size + 3:]


def _wrap(text: str, indent: int, width: int = 88) -> str:
    lines, current = [], ""
    for word in text.split(" "):
        if current and len(current) + len(word) + 1 > width - indent:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    return ("\n" + " " * indent).join([*lines, current])


def _coverage_notes(coverage: dict) -> list[str]:
    """Say in plain words what was not looked at."""
    notes, contents = [], coverage["contents"]
    if contents and contents["skipped"]:
        reasons = ", ".join(f"{count} because of {'a ' if reason == 'password' else 'the ' if reason == 'size limit' else ''}{reason}" if reason in ("password", "size limit") else f"{count} {reason}"
                            for reason, count in contents["skipped"].items())
        text = f"Not everything was unpacked: {contents['read']} of {contents['total']} {contents['kind']} were read at first ({reasons})."
        if contents["read_on_demand"]:
            text += " The ones left out by the limit were compared with your files afterwards." if coverage["all_contents_compared"] else " Some of the rest were compared with your files afterwards."
        notes.append(text)
    if coverage["tool_lines_over_limit"]:
        notes.append(f"{coverage['tool_lines_over_limit']} more lines of tool output were over the limit and not read.")
    if coverage["tool_output_cut"]:
        notes.append("The tool output was longer than 8 MiB. The rest was not read.")
    if coverage["files_over_limit"]:
        notes.append(f"{coverage['files_over_limit']} more files in the folder were over the limit and not read.")
    return notes


def fail(message: str, as_json: bool, code: str = "input") -> int:
    """Report an error once: as JSON on standard output when asked for, else on standard error."""
    if as_json:
        print(json.dumps({"flagsift": __version__, "status": "error", "error": {"code": code, "message": _line(message)}}, indent=2, ensure_ascii=True))
    else:
        print(f"flagsift: {_line(message)}", file=sys.stderr)
    return 2


def show(result: dict) -> None:
    print(f"{_line(result['file'])}  ({result['what']}, {_bytes(result['bytes'])})")
    grouped: dict = {}
    for row in sorted(result["findings"], key=lambda item: ORDER.index(item.status)):
        grouped.setdefault((row.status, row.why if row.group.split("@")[0] != "chance" else row.group), []).append(row)
    for (status, _), rows in grouped.items():
        shown = "; ".join(_line(_name(row.label), 70) for row in rows[:3]) + (f" and {len(rows) - 3} more" if len(rows) > 3 else "")
        why = _chance([row.chance[2] for row in rows], *rows[0].chance[:2]) if rows[0].chance else rows[0].why
        print(f"  {status.upper():13} {_wrap(shown, 16)}\n{' ' * 16}{_wrap(_line(why), 16)}")
    if not result["findings"]:
        merged: list = []
        for region in result["layout"].regions:
            if region.normal and merged and merged[-1][2] == region.name:
                merged[-1][1] = region.end
            elif region.normal:
                merged.append([region.start, region.end, region.name, region.why])
        for start, end, name, why in merged[:12]:
            print(f"  {_hex(start):>9}  {_wrap(_line(f'{name}: {why}', 200), 13)}")
        if len(merged) > 12:
            print(f"  {'':9}  ... and {len(merged) - 12} more normal parts")
    if result["open"]:
        print("  Still open in this file:" if result["findings"] else "  Not explained by the format:")
        for row in result["open"][:8]:
            print(f"  {'UNEXPLAINED':13} {_line(row.label)}\n{' ' * 16}{_wrap(_line(row.why), 16)}")
            if row.end and row.end - row.start <= MAX_CARVE and row.group.startswith("open"):
                print(f"{' ' * 16}Look at it: flagsift carve {_line(result['file'])} --offset {row.start} --length {row.end - row.start} --out extra")
        if len(result["open"]) > 8:
            print(f"  ... and {len(result['open']) - 8} more. Use --json to see all.")
    if result["ordinary"]:
        print(f"  Compare: {_wrap(result['ordinary'], 11)}")
    counts = {status: sum(row.status == status for row in result["findings"]) for status in ORDER}
    counts[UNEXPLAINED] += len(result["open"])
    if not result["mapped"]:
        print("  flagsift cannot map this file type yet, so it can only find exact copies.")
    elif not result["findings"]:
        print(f"  {result['accounted']} of {_bytes(result['bytes'])} are accounted for by the format.")
    print("  " + (", ".join(f"{count} {status}" for status, count in counts.items() if count) or "Nothing unusual in the structure") + ".")
    if result["mapped"] and not counts[UNEXPLAINED]:
        print("  Normal structure can still carry a hidden message in its content, such as pixels or text.")
    for text in _coverage_notes(result["coverage"]):
        print(f"  {_wrap(text, 2)}")
    if result["lines_ignored"]:
        print(f"  {result['lines_ignored']} lines of the tool output were not understood.")


def show_hint(hint: Hint, level: int, as_json: bool) -> int:
    """Print the smallest useful hint; more only when asked for."""
    explain, prove = hint.explain if level > 0 else [], hint.prove if level > 1 else []
    if as_json:
        print(json.dumps({"flagsift": __version__, "status": hint.status, "nudge": hint.nudge, "explain": explain, "prove": prove, "coverage": hint.coverage}, indent=2, ensure_ascii=True))
        return int(hint.status in ("contradicted", "incomplete"))
    print(f"  {hint.status.upper():13} {_wrap(_line(hint.nudge), 16)}")
    for title, rows in (("Why:", explain), ("Proof:", prove)):
        if rows:
            print(f"  {title}")
            for row in rows:  # keep the columns of listings and calculations
                print(f"    {_wrap(clean_text(row)[:300], 6)}")
    for note in hint.notes:
        print(f"  {_wrap(_line(note), 2)}")
    more = [name for name, rows, shown in (("--explain", hint.explain, explain), ("--prove", hint.prove, prove)) if rows and not shown]
    if more:
        print(f"  Want more? Add {' or '.join(more)}.")
    return int(hint.status in ("contradicted", "incomplete"))


MENU = (("A tool shows something I don't understand", "flagsift why FILE FINDING", (("The original file", ""), ("What you found: a file, folder, offset or text", ""))),
        ("My answer is wrong, and I have a correct sample", "flagsift why --answer MINE --expected RIGHT", (("Your result, or a file with it", "--answer"), ("The expected result, or a file with it", "--expected"))),
        ("My count or filter is off", "flagsift why DATA --rule THEIRS --mine YOURS --got COUNT", (("The challenge's rule, such as: zeros % 3 == 0 or ones % 2 == 0", "--rule"), ("Your rule (Enter if you think it is the same)", "--mine"), ("The data file", ""), ("The count your program gave (Enter to skip)", "--got"))),
        ("My assembly result is wrong", "flagsift why LISTING --path 15,22,29", (("The file with the listing", ""), ("The offsets in the order you followed them", "--path"))),
        ("I think the challenge is broken or incomplete", "flagsift why FOLDER", (("The challenge folder", ""),)))


def menu(ask=input) -> list[str] | None:
    """Ask what the player is stuck on and return the matching arguments."""
    print("What are you stuck on?\n")
    for number, (text, usage, _) in enumerate(MENU, 1):
        print(f"  {number}. {text}\n     {usage}")
    if not sys.stdin.isatty():
        return None
    try:
        choice = ask("\nNumber: ").strip()
        if not choice.isdigit() or not 1 <= int(choice) <= len(MENU):
            return None
        arguments = ["why"]
        for question, option in MENU[int(choice) - 1][2]:
            answer = ask(f"{question}: ").strip()
            if answer:
                arguments += [f"{option}={answer}"] if option else [answer]
    except EOFError:
        return None
    print()
    return arguments


def _reasoning(args, read) -> Hint | None:
    """Run the reasoning check that the arguments ask for, if any."""
    source = Path(args.file) if args.file else None
    if args.got is not None:
        if args.rule is None or not source:
            raise ValueError("--got needs the data file and --rule with the challenge's rule")
        return check_count(args.rule, args.mine, read(source).decode("utf-8", "replace"), args.got)
    if args.rule is not None or args.mine is not None:
        if args.rule is None or args.mine is None:
            raise ValueError("give both rules: --rule for the challenge's rule and --mine for yours")
        return check_rule(args.rule, args.mine, read(source).decode("utf-8", "replace") if source else None)
    if args.answer is not None or args.expected is not None:
        if args.answer is None or args.expected is None:
            raise ValueError("give both results: --answer for yours and --expected for the right one")
        return check_answer(*(read(Path(value)) if len(value) < 500 and Path(value).is_file() else value.encode("utf-8", "surrogateescape") for value in (args.answer, args.expected)))
    if args.path is not None:
        if not source:
            raise ValueError("give the file with the listing")
        text = read(source).decode("utf-8", "replace")
        relative = bool(re.search(r"\+\d+>:", text))
        offsets = [int(item.lstrip("+"), 10 if relative else 16) for item in re.split(r"[\s,>-]+", args.path.strip()) if item]
        values = {}
        for item in args.set:
            name, _, value = item.partition("=")
            values[name.strip()] = int(value, 0)
        if len(offsets) < 2:
            raise ValueError("a path needs at least two offsets")
        return check_trace(text, offsets, values)
    if source and source.is_dir():
        git = find_repository(source)
        if git is None:
            raise ValueError("no Git repository in this folder. For a first look at it, run flagsift FOLDER")
        return check_repository(git)
    return None


def why_command(args) -> int:
    limit = args.max_file_mib * 1024 * 1024

    def read(path: Path) -> bytes:
        with open(path, "rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"{path.name} is larger than {args.max_file_mib} MiB; raise --max-file-mib")
        return data

    try:
        hint = _reasoning(args, read)
        if hint:
            return show_hint(hint, 2 if args.prove else int(args.explain), args.json)
        source = Path(args.file)
        if not source.is_file():
            known, start = _known_text(args.file), next((what for prefix, what in PREFIXES if args.file.startswith(prefix)), None)
            if args.findings or args.text or not (known or start):
                raise ValueError(f"no such file: {args.file}. Usage: flagsift why FILE [FINDING ...]")
            if args.json:
                row = Verdict(args.file[:500], EXPLAINED, f"It is {known}." if known else f"Base64 that starts like this is {start}. Decode it first.")
                print(json.dumps({"flagsift": __version__, "file": None, "findings": [vars(row)], "open": []}, indent=2, ensure_ascii=True))
                return 0
            print(f'  EXPLAINED     "{_line(args.file, 80)}"\n{" " * 16}' + _wrap(f"It is {known}." if known else f"Base64 that starts like this is {start}. Decode it first.", 16))
            return 0
        data, findings, piped, over = read(source), [], False, 0

        def read_finding(path: Path, label: str) -> tuple:
            try:
                return "file", label, read(path)
            except (OSError, ValueError) as exc:  # one bad file must not hide the others
                return "unread", label, getattr(exc, "strerror", None) or str(exc)
        for item in args.findings:
            path = Path(item)
            if item == "-":
                output = sys.stdin.buffer.read(MAX_OUTPUT + 1)
                piped |= len(output) > MAX_OUTPUT
                findings.append(("output", "", output[:MAX_OUTPUT].decode("utf-8", "replace")))
            elif path.is_dir():
                files = sorted(entry for entry in path.rglob("*") if entry.is_file() and not entry.is_symlink())
                findings += [read_finding(entry, entry.relative_to(path).as_posix()) for entry in files[:MAX_FILES]]
                over += max(0, len(files) - MAX_FILES)
            elif path.is_file():
                findings.append(read_finding(path, item))
            elif re.fullmatch(r"0[xX][0-9a-fA-F]{1,12}|[0-9]{1,14}", item):
                findings.append(("offset", int(item, 0) if item.lower().startswith("0x") else int(item), ""))
            elif re.fullmatch(r"\S+[\\/]\S+|\S+\.(?:bin|zlib|png|jpg|zip|dat|raw|txt|out)", item):
                raise ValueError(f"no such file: {item}. To ask about this text itself, use --text")
            else:
                findings.append(("text", item, item))
        findings += [("text", text, text) for text in args.text]
    except (OSError, ValueError) as exc:
        return fail(getattr(exc, "strerror", None) or str(exc), args.json)
    result = explain(data, source.name, findings)
    result["coverage"].update(tool_output_cut=piped, files_over_limit=over)
    if args.json:
        layout = result.pop("layout")
        result["regions"] = [vars(region) for region in layout.regions[:MAX_JSON_REGIONS]]
        result["coverage"].update(regions_total=len(layout.regions), regions_listed=len(result["regions"]))
        result["findings"], result["open"] = [vars(row) for row in result["findings"]], [vars(row) for row in result["open"]]
        print(json.dumps({"flagsift": __version__, **result}, indent=2, ensure_ascii=True))
        return int(any(row["status"] == UNEXPLAINED for row in result["findings"] + result["open"]))
    show(result)
    return int(any(row.status == UNEXPLAINED for row in result["findings"] + result["open"]))
