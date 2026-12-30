"""flagsift inspect: metadata, strings, bytes and archive contents, and a comparison of two files."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import __version__
from .archives import Budget, open_archive
from .disks import FileSource, looks_like_disk
from .layout import map_file
from .metadata import read_metadata
from .recon import look
from .report import clean_text
from .why import _bytes, _line, fail

MAX_RANGE = 64 * 1024
MAX_STRINGS = 100_000
SHOWN = 200


def find_strings(data: bytes, minimum: int) -> tuple[list[tuple[int, str, str]], bool]:
    """Return offset, encoding and text in file order; the flag says whether the limit was hit."""
    rows = []
    for encoding, pattern in (("ascii", rb"[\x20-\x7e\t]{%d,}"), ("utf-16", rb"(?:[\x20-\x7e]\0){%d,}")):
        for match in re.finditer(pattern % minimum, data):
            rows.append((match.start(), encoding, match.group().decode("ascii" if encoding == "ascii" else "utf-16-le")))
            if len(rows) >= MAX_STRINGS:
                return sorted(rows), True
    return sorted(rows), False


def list_members(name: str, data: bytes, budget: Budget, depth: int = 0, source=None) -> tuple[list[dict], list[str]] | None:
    opened = open_archive(name, data, budget, depth, source)
    if opened is None:
        return None
    archive, members = opened
    rows, notes = [], []
    for member in members:
        row = {"name": member.name, "depth": depth, "bytes": member.size, "status": member.problem or ("read in part" if member.size > len(member.data) else "read"), "what": "", "sha256": None}
        rows.append(row)
        if not member.problem:
            row["what"] = look(member.name, member.data, None, partial=member.size > len(member.data))["what"]
            if row["status"] == "read":
                row["sha256"] = hashlib.sha256(member.data).hexdigest()
            if row["status"] == "read" or member.source:
                inner = list_members(member.name, member.data, budget, depth + 1, member.source)
                if inner:
                    rows += [{**item, "name": f"{member.name}/{item['name']}"} for item in inner[0]]
                    notes += inner[1]
    return rows, [*archive.notes, *notes]


def parse_range(text: str, size: int) -> tuple[int, int]:
    match = re.fullmatch(r"(0x[0-9a-f]+|\d+)(?:([:-])(0x[0-9a-f]+|\d+))?", text.strip().lower())
    if not match:
        raise ValueError("a range looks like 0x20:64 (start:length) or 0x20-0x60 (start-end)")
    start = int(match[1], 0)
    length = 256 if not match[2] else int(match[3], 0) if match[2] == ":" else int(match[3], 0) - start
    if start >= size:
        raise ValueError(f"the file has only {_bytes(size)}, so nothing starts at {match[1]}")
    if length <= 0:
        raise ValueError("the range is empty")
    return start, min(length, size - start)


def dump(data: bytes, start: int) -> list[str]:
    return [f"{start + at:08x}  {data[at:at + 16].hex(' '):<47}  {''.join(chr(byte) if 32 <= byte < 127 else '.' for byte in data[at:at + 16])}" for at in range(0, len(data), 16)]


def compare(first: bytes, second: bytes) -> dict:
    """Say where two files differ and which structure that is in."""
    if first == second:
        return {"same": True}
    shared = min(len(first), len(second))
    low, high = 0, shared
    while low < high:  # length of the common beginning
        middle = (low + high + 1) // 2
        low, high = (middle, high) if first[:middle] == second[:middle] else (low, middle - 1)
    result = {"same": False, "bytes": [len(first), len(second)], "first_difference": low,
              "different_bytes": sum(a != b for a, b in zip(first, second)) if len(first) == len(second) else None}
    layouts = [map_file(first), map_file(second)]
    if all(region.key != "unmapped" for layout in layouts for region in layout.regions) and layouts[0].what == layouts[1].what:
        parts = [{}, {}]
        for data, layout, found in zip((first, second), layouts, parts):
            for region in layout.regions:
                found.setdefault(region.name, hashlib.sha256()).update(data[region.start:region.end])
        digests = [{name: value.digest() for name, value in found.items()} for found in parts]
        result["parts"] = {"changed": [name for name in digests[0] if name in digests[1] and digests[0][name] != digests[1][name]], "only_first": [name for name in digests[0] if name not in digests[1]],
                           "only_second": [name for name in digests[1] if name not in digests[0]], "same": sum(digests[1].get(name) == value for name, value in digests[0].items())}
    return result


def inspect_command(args) -> int:
    limit, path = args.max_file_mib * 1024 * 1024, Path(args.file)
    try:
        size = os.stat(path).st_size
        if not path.is_file():
            raise ValueError("inspect needs one file. For a folder, run flagsift FOLDER")
        with open(path, "rb") as stream:
            if args.range:  # works for files of any size
                start, length = parse_range(args.range, size)
                stream.seek(start)
                piece = stream.read(min(length, MAX_RANGE))
            data = b"" if args.range else stream.read(limit)
        other = None
        if args.compare:
            with open(args.compare, "rb") as stream:
                other = stream.read(limit + 1)
            if len(other) > limit or size > limit:
                raise ValueError(f"both files must be at most {args.max_file_mib} MiB; raise --max-file-mib")
    except (OSError, ValueError) as exc:
        return fail(getattr(exc, "strerror", None) and f"{exc.strerror}: {exc.filename}" or str(exc), args.json)

    complete, notes = args.range is not None or len(data) == size, []
    result: dict = {"flagsift": __version__, "file": path.name, "bytes": size}
    if not complete:
        notes.append(f"Only the first {args.max_file_mib} of {size / 1048576:.0f} MiB were read. --max-file-mib raises that, and --range works anywhere in the file.")
    overview = not (args.meta or args.strings or args.members or args.range or args.compare)
    if args.range:
        result["range"] = {"start": start, "bytes": len(piece), "requested": length, "hex": piece.hex()}
        if len(piece) < length:
            notes.append(f"A range shows at most {MAX_RANGE // 1024} KiB. To save more, use flagsift carve.")
    if overview:
        view = look(path.name, data, None, partial=not complete)
        result |= {"what": view["what"], "sha256": hashlib.sha256(data).hexdigest() if complete else None}
    if overview or args.meta:
        rows, extra = read_metadata(data)
        result["metadata"] = [{"group": group, "name": name, "value": value} for group, name, value in rows]
        notes += extra
    if overview or args.members:
        listed = None
        if complete:
            listed = list_members(path.name, data, Budget())
        elif looks_like_disk(data):
            with open(path, "rb") as stream:
                listed = list_members(path.name, data, Budget(), 0, FileSource(stream, size))
        result["members"] = listed[0] if listed else None
        notes += listed[1] if listed else []
    if overview or args.strings:
        rows, cut = find_strings(data, args.min)
        result["strings"] = {"found": len(rows), "minimum": args.min, **({} if overview else {"rows": [{"offset": at, "encoding": encoding, "text": text} for at, encoding, text in rows]})}
        if cut:
            notes.append(f"Stopped after {MAX_STRINGS} strings.")
    if args.compare:
        result["compare"] = {"with": Path(args.compare).name, **compare(data, other)}
    result["coverage"] = {"bytes_read": len(piece) if args.range else len(data), "complete": complete, "notes": notes}
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=True))
    else:
        show(result, args, overview, data, other, piece if args.range else b"")
        for note in notes:
            print(f"  note   {_line(note)}")
    return int(bool(args.compare) and not result["compare"]["same"])


def show(result: dict, args, overview: bool, data: bytes, other: bytes | None, piece: bytes) -> None:
    if args.strings:  # plain rows, so they can be piped into flagsift why FILE -
        rows = result["strings"]["rows"]
        for row in rows if args.all else rows[:SHOWN]:
            print(f"{row['offset']:8x} {clean_text(row['text'])[:2000]}")
        if len(rows) > SHOWN and not args.all:
            print(f"... {len(rows) - SHOWN} more. Use --all to see them, or --min 8 for longer ones only.")
        return
    if args.range:
        print("\n".join(dump(piece, result["range"]["start"])))
        return
    print(f"{_line(result['file'])}  ({_bytes(result['bytes'])})")
    if overview:
        print(f"  what   {_line(result['what'])}")
        if result["sha256"]:
            print(f"  sha256 {result['sha256']}")
    if overview or args.meta:
        rows = result["metadata"]
        width = min(24, max((len(row["name"]) for row in rows), default=0))
        for row in rows[:12] if overview else rows:
            print(f"  meta   {_line(row['name'], 40):{width}}  {_line(row['value'], 200 if overview else 2000)}")
        if overview and len(rows) > 12:
            print(f"         {len(rows) - 12} more: --meta")
        if args.meta and not rows:
            print("  No metadata that flagsift can read.")
    if (overview or args.members) and result["members"] is not None:
        rows = result["members"]
        for row in rows[:12] if overview else rows:
            status = "" if row["status"] == "read" else f"  ({row['status']})"
            print(f"  file   {row['bytes']:>10}  {_line(row['name'], 90)}  {_line(row['what'], 60)}{status}")
        if overview and len(rows) > 12:
            print(f"         {len(rows) - 12} more: --members")
    elif args.members:
        print("  Not an archive that flagsift can open. It reads ZIP, tar, gzip, bzip2, xz, emails and disk images with FAT, ext or NTFS.")
    if args.compare:
        found = result["compare"]
        if found["same"]:
            print(f"  Exactly the same as {_line(found['with'])}.")
            return
        at = found["first_difference"]
        print(f"  Compared with {_line(found['with'])}: {found['bytes'][0]} and {_bytes(found['bytes'][1])}. The first difference is at 0x{at:x}.")
        if found["different_bytes"]:
            print(f"  {_bytes(found['different_bytes'])} differ in total.")
        for title, names in ((("Changed", found["parts"]["changed"]), ("Only in the first", found["parts"]["only_first"]), ("Only in the second", found["parts"]["only_second"])) if "parts" in found else ()):
            if names:
                print(f"  {title}: {_line(', '.join(names[:8]) + (' and more' if len(names) > 8 else ''))}")
        start = max(0, at // 16 * 16 - 16)
        for content in (data, other):
            print("\n".join("    " + row for row in dump(content[start:start + 48], start)) + "\n")
    if overview:
        print("\n".join("  bytes  " + row for row in dump(data[:48], 0)))
        print(f"  {result['strings']['found']} strings of {result['strings']['minimum']} or more characters: --strings. Any bytes: --range 0x20:64")
