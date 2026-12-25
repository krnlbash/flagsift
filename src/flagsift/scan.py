"""One-command scan: run every offline search on some bytes and explain the result.

Reads input only. Nothing is written, executed or sent anywhere, and no native tool is
called, so this command also works on Windows and macOS.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import zlib
from pathlib import Path

from . import __version__
from . import ciphers
from .crypto import rsa_parameters
from .files import identify
from .flags import decode_layers, search_flags
from .images import inspect_jpeg, inspect_png_content
from .members import search_members
from .report import clean_text
from .rsa import solve_rsa

MAX_FILES = 500
MAX_OPAQUE = 24
MAX_DERIVED = 40
MAX_SHOWN = 8
CAPTURES = {"pcap", "pcapng"}

HINTS = {
    "png": ["Look at the picture itself, then try zsteg or a bit-plane viewer.", "Check the metadata: exiftool FILE"],
    "jpeg": ["Look at the picture itself.", "Check the metadata: exiftool FILE"],
    "zip": ["List the contents: unzip -l FILE. Look for a password hint elsewhere in the task."],
    "pdf": ["Open it, select all the text, and check for hidden layers or attachments."],
    "elf": ["Run flagsift triage FILE --category pwn for protections and symbols.", "Open it in Ghidra and start from main."],
    "pe_candidate": ["Run flagsift triage FILE --category re for imports and sections.", "Open it in Ghidra. If it is .NET, use ILSpy."],
    "pcap": ["Open it in Wireshark and follow the TCP and UDP streams.", "Run flagsift triage FILE for a protocol summary."],
    "text": ["If it is a cipher, look for a key in the task text and pass it with --key."],
    "json": ["Check for encoded values, and tokens in three parts separated by dots."],
    "unknown": ["Check the first bytes against a list of file signatures; the header may be damaged.",
                "Look for a key in the task text and pass it with --key."],
}
HINTS["pcapng"] = HINTS["pcap"]


def _text(data: bytes) -> str | None:
    if not data or len(data) > ciphers.MAX_TEXT:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if all(char.isprintable() or char.isspace() or char in ciphers.INVISIBLE for char in text) else None


def _solve_text(text: str, extra) -> tuple[list[dict], list[tuple[str, bytes]]]:
    """Return candidate rows and derived byte strings worth another look."""
    rows, derived = [], list(ciphers.hidden_text(text))
    for method, value in (("morse code", ciphers.morse(text)), ("letter numbers", ciphers.letter_numbers(text)),
                          ("bacon cipher", ciphers.bacon(text))):
        if value:
            derived.append((method, value.encode()))
    program = ciphers.brainfuck(text)
    if program:
        derived.append(("brainfuck output", program))
    rows += ciphers.affine(text, extra) + ciphers.transpositions(text, extra)
    rows += ciphers.vigenere_crib(text, extra)
    if not any(row["confidence"] == "strong" for row in rows):
        rows += ciphers.vigenere_statistics(text, extra) or ciphers.substitution(text, extra)
    return rows, derived


def scan_bytes(data: bytes, extra=(), keys=()) -> dict:
    kind = identify(data)
    result = {"type": kind, "bytes": len(data), "flags": [], "decoded": [], "notes": [], "next_steps": []}
    flags, decoded = [], []
    if kind == "empty":
        result["notes"].append("The input is empty.")
        return result
    if kind in CAPTURES:
        result["notes"].append("Packet contents are not searched by this version.")
        result["next_steps"] = HINTS[kind]
        return result

    def take(rows, prefix=()):
        for row in rows:
            if row["method"].split(" > ")[-1] in ("xor", "caesar", "rot47", "reversed") and not ciphers.TIDY.fullmatch(row["text"]):
                row = {**row, "confidence": "weak"}  # simple transforms of other data often imitate code
            row = {**row, "method": " > ".join((*prefix, row["method"]))}
            (decoded if row.pop("decoded", False) else flags).append(row)

    readable = _text(data) is not None
    opaque = [((), data)] if kind == "unknown" and not readable else []
    texts = [((), _text(data))] if readable else []

    def collect(path, output):
        text = _text(output)
        if text is not None and len(texts) < MAX_DERIVED:
            texts.append((path, text))
        elif text is None and len(output) <= 65536 and len(opaque) < MAX_OPAQUE:
            opaque.append((path, output))

    take(search_flags(data, extra))
    take(decode_layers(data, extra, on_output=collect)["flags"])
    position = 0
    while position < len(texts):
        path, text = texts[position]
        position += 1
        if any(row["confidence"] == "strong" and row["method"] == "plain" for row in flags):
            break  # readable flags need no cipher guesses
        rows, derived = _solve_text(text, extra)
        take(rows, path)
        for method, value in derived:
            found = search_flags(value, extra) + decode_layers(value, extra)["flags"]
            take([row for row in found if row["confidence"] == "strong"], (*path, method))
            if not found:
                decoded.append({"text": value[:2000].decode("latin-1"), "method": " > ".join((*path, method)), "confidence": "weak"})
    if not any(row["confidence"] == "strong" for row in flags):
        for path, blob in opaque:
            rows = ciphers.xor_crib(blob, extra)
            if not any(row["confidence"] == "strong" for row in rows):
                rows = ciphers.xor_statistics(blob, extra) or rows
            take(rows, path)
    if keys:
        for path, blob in [*([] if readable or opaque else [((), data)]), *opaque, *((path, text.encode()) for path, text in texts)]:
            take(ciphers.keyed(blob, keys, extra), path)
    if kind == "png":
        _, content, notes = inspect_png_content(data, extra)
        take(content["flags"])
        decoded += [{"text": row["text"], "method": f"png text {row['keyword']}", "confidence": "weak"} for row in content["text_chunks"]]
        decoded += [{"text": row["text"], "method": "png low bits: " + row["source"], "confidence": "weak"}
                    for row in content["low_bits"].get("findings", []) if row["text"]]
        end = data.rfind(b"IEND") + 8
        if 8 < end < len(data):
            result["notes"].append(f"{len(data) - end} bytes follow the image, starting at offset {end}.")
            result["next_steps"].append(f"Cut out the extra data: flagsift carve FILE --offset {end} --length {len(data) - end} --out tail")
    elif kind == "jpeg":
        try:
            layout = inspect_jpeg(data)
            decoded += [{"text": row["text"], "method": "jpeg comment", "confidence": "weak"} for row in layout["comments"]]
            if layout["trailing_bytes"]:
                end, size = layout["trailing_offset"], layout["trailing_bytes"]
                result["notes"].append(f"{size} bytes follow the image, starting at offset {end}.")
                result["next_steps"].append(f"Cut out the extra data: flagsift carve FILE --offset {end} --length {size} --out tail")
        except ValueError as exc:
            result["notes"].append(f"The JPEG structure is damaged: {exc}")
    if b"PK\x05\x06" in data:
        _, members, notes = search_members(data, extra)
        take(members["flags"])
        names = [row["member"] for row in members["members"]]
        if names:
            result["notes"].append(f"ZIP contents: {', '.join(names[:8])}{' ...' if len(names) > 8 else ''}")
        if members["encrypted_members"]:
            result["notes"].append(f"{members['encrypted_members']} ZIP members need a password.")
    if kind in {"text", "json"}:
        values = {key: int(row["decimal"]) for key, row in rsa_parameters(data).get("parameters", {}).items()}
        if "n" in values:
            _, solved, notes = solve_rsa(values["n"], values.get("e"), values.get("c"), extra)
            take(solved.get("flags", []))
            if solved.get("method"):
                result["notes"].append(f"Weak RSA: {solved['method']}.")
                plain = solved.get("plaintext") or {}
                if plain.get("text") and not solved["flags"]:
                    decoded.append({"text": plain["text"], "method": "rsa", "confidence": "weak"})
            else:
                result["notes"].append("RSA values found, but the common weaknesses did not apply.")

    best = {}
    for row in flags:
        current = best.get(row["text"])
        if current is None or (row["confidence"] == "strong") > (current["confidence"] == "strong"):
            best[row["text"]] = row
    result["flags"] = sorted(best.values(), key=lambda row: row["confidence"] != "strong")[:50]
    shown = {row["text"] for row in result["flags"]}
    for row in decoded:
        if row["text"].strip() and row["text"] not in shown:
            shown.add(row["text"])
            result["decoded"].append({"text": row["text"], "method": row["method"]})
    result["decoded"] = result["decoded"][:20]
    if not any(row["confidence"] == "strong" for row in result["flags"]):
        result["next_steps"] += HINTS.get(kind, HINTS["unknown"])
    else:
        result["next_steps"] = []
    return result


def _read(path: Path, limit: int) -> bytes:
    if not stat.S_ISREG(os.stat(path).st_mode):
        raise ValueError("not a regular file")
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"larger than {limit // 1048576} MiB; raise --max-file-mib")
    return data


def _inputs(targets, limit: int):
    """Yield display name, bytes and error for files, folders and standard input."""
    count = 0
    for target in targets:
        if target == "-":
            data = sys.stdin.buffer.read(limit + 1)
            yield "standard input", data[:limit], None
            continue
        path = Path(target)
        if path.is_dir():
            paths = sorted(item for item in path.rglob("*") if item.is_file() and not item.is_symlink())
        else:
            paths = [path]
        for item in paths:
            if count >= MAX_FILES:
                yield str(target), None, f"stopped after {MAX_FILES} files"
                return
            count += 1
            try:
                yield str(item), _read(item, limit), None
            except (OSError, ValueError) as exc:
                reason = "no such file; to scan the text itself, use --text" if isinstance(exc, FileNotFoundError) else (
                    getattr(exc, "strerror", None) or str(exc))
                yield str(item), None, reason


def _line(text: str, size: int = 300) -> str:
    flat = clean_text(" ".join(text.split()))
    return flat if len(flat) <= size else flat[:size] + " ..."


def show(name: str, result: dict, *, many: bool) -> None:
    strong = [row for row in result["flags"] if row["confidence"] == "strong"]
    maybe = [row for row in result["flags"] if row["confidence"] != "strong"]
    if many and not strong:
        return  # folders list only files with a likely flag
    print(f"{_line(name)}  ({result['type'].replace('_candidate', '')}, {result['bytes']} bytes)")
    for row in strong[:MAX_SHOWN]:
        print(f"  FLAG   {_line(row['text'])}\n         found by: {_line(row['method'])}")
    if len(strong) > MAX_SHOWN:
        print(f"  {len(strong) - MAX_SHOWN} more likely flags; use --json to see all")
    if many:
        return
    for row in [] if strong else maybe[:MAX_SHOWN]:
        print(f"  maybe  {_line(row['text'])}\n         found by: {_line(row['method'])}")
    for row in [] if strong else result["decoded"][:4]:
        print(f"  text   {_line(row['text'])}\n         decoded by: {_line(row['method'])}")
    for note in result["notes"]:
        print(f"  note   {_line(note)}")
    if result["next_steps"]:
        if not strong and not maybe:
            print("  No flag found.")
        print("  Try next:")
        for step in result["next_steps"]:
            print(f"   - {_line(step.replace('FILE', name))}")


def scan_command(args) -> int:
    limit, extra = args.max_file_mib * 1024 * 1024, tuple(args.flag_format)
    if not args.targets and args.text is None:
        print("flagsift: give a file, a folder, - for standard input, or --text", file=sys.stderr)
        return 2
    many = len(args.targets) > 1 or any(target != "-" and Path(target).is_dir() for target in args.targets)
    entries, found, failed, scanned = [], 0, 0, 0
    sources = [("text", args.text.encode("utf-8", "surrogateescape"), None)] if args.text is not None else _inputs(args.targets, limit)
    for name, data, error in sources:
        if error:
            failed += 1
            entries.append({"input": name, "error": error})
            print(f"flagsift: {_line(name)}: {error}", file=sys.stderr)
            continue
        scanned += 1
        try:
            result = scan_bytes(data, extra, args.key)
        except (ValueError, zlib.error, RecursionError) as exc:
            failed += 1
            entries.append({"input": name, "error": f"could not be scanned: {type(exc).__name__}"})
            print(f"flagsift: {_line(name)}: could not be scanned ({type(exc).__name__})", file=sys.stderr)
            continue
        found += any(row["confidence"] == "strong" for row in result["flags"])
        entries.append({"input": name, **result})
        if not args.json:
            show(name, result, many=many)
    if args.json:
        print(json.dumps({"flagsift": __version__, "results": entries}, indent=2, ensure_ascii=True))
    elif many:
        print(f"{scanned} files scanned, {found} with a likely flag.")
    if found:
        return 0
    return 2 if failed and not scanned else 1
