"""One-command first look: say what an input is, search it for flags and suggest a start.

Reads input only. Nothing is written, executed or sent anywhere, and no native tool is
called for files, so this also works on Windows and macOS. A URL is fetched once with curl.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import zlib
from pathlib import Path

from . import __version__
from . import ciphers
from .capture import search_capture
from .archives import Budget, open_archive
from .disks import FileSource, looks_like_disk
from .excerpts import excerpt, office_text, rank, shorten
from .crypto import rsa_parameters
from .files import identify
from .flags import decode_layers, search_flags
from .images import inspect_jpeg, inspect_png_content
from .keys import attempts
from .members import search_members
from .recon import CATEGORIES, detect, look, overview
from .report import Report, clean_text
from .rsa import solve_rsa
from .runner import Runner
from .web import HTMLSignals, WebClient, validate_url

MAX_FILES = 500
MAX_OPAQUE = 24
MAX_DERIVED = 40
MAX_SHOWN = 8
MAX_LISTED = 20
MAX_TEXTS = 8
UNKNOWN_FLAG = re.compile(r"([A-Za-z][\w-]{2,19})\{(?=[^{}]*[A-Za-z])(?![a-z-]+:)[\w!?@$.+=:,'-]{6,120}\}")
CAPTURES = {"pcap", "pcapng"}
# Downloads often contain a stand-in such as flag{fake_flag}; the real one is on the server.
PLACEHOLDER = re.compile(r"""(?ix)\{ (?: flag | [.*x?_-]{3,} | [^}]* (?: f[a4@]k[e3] | placeholder | r[e3]d[a4]ct[e3]d | [e3]x[a4]mple | dummy
    | \bdecoy | decoy_ | _decoy | nice[_ -]?try | value[_ -]?here | \?\?\? | \[[a-z0-9_]+-[^\]]*\] | u[_ -]?got[_ -]?tricked | wr[o0]ng[_ -]?(?:fl[a4]g|r[a4]bb[i1]t|w[a4]y)
    | n[o0]t[_ -]?(?:th[e3]|th[i1]s|a)[_ -]?(?:real[_ -]?)?(?:fl[a4]g|[o0]n[e3]|answer|h[a4]nd[o0]ff)?(?![a-z]) | your[_ -]?flag | flag[_ -]?(?:here|goes) | change[_ -]?me | replace[_ -]?(?:me|this) | n[o0]t[_ -]?(?:th[e3][_ -]?)?r[e3][a4][l1]
    | l[o0]c[a4][l1][_ -]?(?:fl[a4]g|t[e3][s5]t) | (?<![a-z0-9])t[e3][s5]t(?:[i1]ng)?(?![a-z0-9]) ) [^}]* ) \}""")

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


def _mark_placeholders(rows: list[dict]) -> list[dict]:
    return [{**row, "confidence": "weak", "placeholder": True, "method": row["method"] + "; looks like a placeholder or decoy"}
            if PLACEHOLDER.search(row["text"]) else row for row in rows]


def scan_bytes(data: bytes, extra=(), keys=(), name="", size=None, opened=False, ivs=()) -> dict:
    """Describe and search data. size is the full input size when data is only its start.

    opened means that the files inside this archive are scanned one by one elsewhere.
    """
    kind, partial = identify(data), size is not None and size > len(data)
    result = {"type": kind, "bytes": size if partial else len(data), "flags": [], "decoded": [], "notes": [], "next_steps": [],
              "recon": look(name, data, _text(data), partial=partial)}
    result["coverage"] = {"bytes_read": len(data), "bytes_total": size if size is not None else len(data), "complete": True, "limits": []}
    if partial:
        result["coverage"].update(complete=False, limits=["only the beginning was read, and only plain flags were searched"])
        result["notes"].append(f"Large input: only the first {len(data) // 1048576} MiB were read, and only plain flags were searched.")
        result["flags"] = _mark_placeholders([row for row in search_flags(data, extra) if row["method"] == "plain"][:50])
        strong = any(row["confidence"] == "strong" for row in result["flags"])
        result["next_steps"] = [] if strong else result["recon"]["directions"]
        return result
    flags, decoded, limits = [], [], []
    if kind == "empty":
        result["notes"].append("The input is empty.")
        return result
    if kind in CAPTURES:
        found = search_capture(data, extra, keys)
        result["flags"] = sorted(_mark_placeholders(found["flags"]), key=lambda row: row["confidence"] != "strong")[:50]
        result["decoded"] = [{"text": row["text"], "method": row["method"]} for row in found["decoded"]][:20]
        result["recon"]["facts"] = found["facts"] + result["recon"]["facts"]
        result["capture_texts"] = found["texts"]
        result["notes"] += found["notes"]
        strong = any(row["confidence"] == "strong" for row in result["flags"])
        result["coverage"].update(complete=not found["limited"], limits=found["notes"])
        result["next_steps"] = [] if strong else result["recon"]["directions"]
        return result

    def take(rows, prefix=()):
        for row in rows:
            if row["method"].split(" > ")[-1] in ("xor", "caesar", "rot47", "reversed") and not ciphers.TIDY.fullmatch(row["text"]):
                row = {**row, "confidence": "weak"}  # simple transforms of other data often imitate code
            row = {**row, "method": " > ".join((*prefix, row["method"]))}
            (decoded if row.pop("decoded", False) else flags).append(row)

    readable = _text(data) is not None
    opaque = [((), data)] if kind == "unknown" and not readable and detect(data) is None else []
    texts = [((), _text(data))] if readable else []

    def collect(path, output):
        text = _text(output)
        # A decoded value that is nothing but NAME{...} is a flag, even with an unknown name.
        whole = UNKNOWN_FLAG.fullmatch(text.strip()) if text else None
        if whole and not search_flags(output, extra, transforms=False):
            flags.append({"text": whole[0], "method": " > ".join(path), "offset": 0, "confidence": "strong", "unknown_name": whole[1]})
        if text is not None and len(texts) < MAX_DERIVED:
            texts.append((path, text))
        elif text is None and len(output) <= 65536 and len(opaque) < MAX_OPAQUE:
            opaque.append((path, output))

    take(search_flags(data, extra))
    layers = decode_layers(data, extra, on_output=collect)
    take(layers["flags"])
    limits += layers["limits_reached"]
    if kind in ("text", "json") and len(data) > ciphers.MAX_TEXT:
        limits.append(f"Ciphers were not tried: the text is longer than {ciphers.MAX_TEXT} bytes.")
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
            for method, plain in attempts(blob, keys, ivs):
                found = [row for row in search_flags(plain, extra) if row["confidence"] == "strong"]
                take(found, (*path, method))
                if not found:
                    decoded.append({"text": plain[:2000].decode("utf-8", "replace"), "method": " > ".join((*path, method)), "confidence": "weak"})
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
    if b"PK\x05\x06" in data and not opened:
        _, members, notes = search_members(data, extra)
        take(members["flags"])
        limits += [note for note in notes if "encrypted" not in note and "No supported" not in note]
        names = [row["member"] for row in members["members"]]
        if names:
            result["notes"].append(f"ZIP contents: {', '.join(names[:8])}{' ...' if len(names) > 8 else ''}")
        if members["encrypted_members"]:
            result["notes"].append(f"{members['encrypted_members']} ZIP members need a password.")
    if result["recon"]["what"] == "Office document":  # formatting can split a flag over several tags
        words = office_text(data)
        take([{**row, "method": "document text > " + row["method"]} for row in search_flags(words.encode(), extra) + decode_layers(words.encode(), extra)["flags"]])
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
    result["flags"] = sorted(_mark_placeholders(list(best.values())), key=lambda row: row["confidence"] != "strong")[:50]
    shown = {row["text"] for row in result["flags"]}
    for row in decoded:
        if row["text"].strip() and row["text"] not in shown:
            shown.add(row["text"])
            result["decoded"].append({"text": row["text"], "method": row["method"]})
    names = sorted({row["unknown_name"] for row in result["flags"] if row.get("unknown_name")})
    if names and result["flags"]:
        result["notes"].append(f"The flag name {', '.join(names[:3])} is new to flagsift. If it is the format here, add --flag-format {names[0]} to search deeper.")
    if len(best) > 50 or len(result["decoded"]) > 20:
        limits.append(f"Listed 50 of {len(best)} flag candidates and 20 of {len(result['decoded'])} decoded texts at most.")
    result["decoded"] = result["decoded"][:20]
    result["coverage"].update(complete=not limits, limits=limits)
    result["notes"] += [f"Not fully checked: {text}" for text in limits]
    if not any(row["confidence"] == "strong" for row in result["flags"]):
        result["next_steps"] += result["recon"]["directions"]
    else:
        result["next_steps"] = []
    return result


def _read(path: Path, limit: int) -> tuple[bytes, int]:
    """Return at most limit bytes and the full size."""
    status = os.stat(path)
    if not stat.S_ISREG(status.st_mode):
        raise ValueError("not a regular file")
    with open(path, "rb") as stream:
        data = stream.read(limit)
    return data, max(status.st_size, len(data))


def _inputs(targets, limit: int):
    """Yield display name, (bytes, full size) and error for files, folders and standard input."""
    count = 0
    for target in targets:
        if target == "-":
            data = sys.stdin.buffer.read(limit + 1)
            yield "standard input", (data[:limit], len(data)), None
            continue
        path = Path(target)
        if path.is_dir():
            paths = sorted((item for item in path.rglob("*") if item.is_file() and not item.is_symlink()),
                           key=lambda item: (".git" in item.parts, item))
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


def _expand(name: str, data: bytes, size: int | None, budget: Budget, depth: int = 0, source=None):
    """Yield (name, content, size, archive, problem) for an input and for the files inside it."""
    opened = open_archive(name, data, budget, depth, source) if source is not None or size is None or size <= len(data) else None
    if opened is None:
        yield name, data, size, None, ""
        return
    archive, members = opened
    children = []  # at most one archive's worth, limited by the budget
    for member in members:
        path = f"{name}/{member.name}"
        if member.problem:
            children.append((path, b"", member.size, None, member.problem))
        else:
            children += _expand(path, member.data, member.size, budget, depth + 1, member.source)
    # A disk without readable files is better described as what it is.
    yield name, data, size, archive if children or archive.wrapper else None, ""
    yield from children


def _special(data: bytes, size: int | None, archive, problem: str, twin: str | None) -> dict | None:
    """Result for inputs that need no scan of their own: locked files and repeated content."""
    if not problem and not twin:
        return None
    what = f"locked: {problem}" if problem else f"the same as {twin}"
    steps = ["Look for the password in the task text, file names and other files."] if problem == "needs a password" else []
    limits = [f"not read: {problem}"] if problem else []
    return {"type": "locked" if problem else "duplicate", "bytes": size if problem else len(data), "flags": [], "decoded": [], "notes": [], "next_steps": steps,
            "coverage": {"bytes_read": 0 if problem else len(data), "bytes_total": size if problem else len(data), "complete": not problem, "limits": limits},
            "recon": {"type": "locked" if problem else "duplicate", "what": what, "category": None, "facts": [], "directions": steps, "role": "extra"}}


def _shorten(path: str, size: int = 70) -> str:
    """Cut a long path at the front: the end says which file it is."""
    flat = clean_text(" ".join(path.split()))
    if len(flat) <= size:
        return flat
    mark = "[deleted] " if "[deleted] " in flat[:-size + 13] else ""
    return mark + "..." + flat[-size + 3 + len(mark):]


def _line(text: str, size: int = 300) -> str:
    flat = clean_text(" ".join(text.split()))
    return flat if len(flat) <= size else flat[:size] + " ..."


def _category(view: dict) -> str | None:
    if view["category"] in (None, "misc"):
        return None
    text = CATEGORIES[view["category"]]
    return text + (f", or {CATEGORIES[view['maybe_also']]}" if view.get("maybe_also") not in (None, "misc") else "")


def _steps(steps) -> None:
    if steps:
        print("  Start here:")
        for number, step in enumerate(steps, 1):
            print(f"   {number}. {_line(step)}")


def _quote(name: str, text: str, lines: int = 6) -> None:
    rows, cut = shorten(text, lines)
    print(f"  {name}")
    for row in rows:
        print(f"    | {clean_text(row)}")
    if cut:
        print("    | ...")


def show(name: str, result: dict) -> None:
    strong = [row for row in result["flags"] if row["confidence"] == "strong"]
    maybe = [row for row in result["flags"] if row["confidence"] != "strong"]
    view = result["recon"]
    print(f"{_line(name)}  ({result['bytes']} bytes)")
    print(f"  what   {_line(view['what'])}")
    if _category(view):
        print(f"  likely {_category(view)}")
    for fact in view["facts"]:
        print(f"  seen   {_line(fact)}")
    for note in result["notes"]:
        print(f"  note   {_line(note)}")
    if result.get("text") and view["what"] == "Office document":
        _quote("Its text:", result["text"], 12)
    for row in strong[:MAX_SHOWN]:
        print(f"  FLAG   {_line(row['text'])}\n         found by: {_line(row['method'])}")
    if len(strong) > MAX_SHOWN:
        print(f"  {len(strong) - MAX_SHOWN} more likely flags; use --json to see all")
    if strong:
        return
    for row in maybe[:MAX_SHOWN]:
        print(f"  maybe  {_line(row['text'])}\n         found by: {_line(row['method'])}")
    for row in result["decoded"][:4]:
        print(f"  text   {_line(row['text'])}\n         decoded by: {_line(row['method'])}")
    if not maybe:
        print("  No flag found yet.")
    _steps([step.replace("FILE", name) for step in result["next_steps"]])


def _short_names(paths: list[str]) -> list[str]:
    """Shorten paths by the folder they share."""
    try:
        root = os.path.commonpath([os.path.dirname(path) for path in paths])
    except ValueError:
        root = ""
    return [os.path.relpath(path, root) if root else path for path in paths]


def show_many(entries: list[dict], view: dict) -> None:
    """Describe several files as one challenge."""
    done = [entry for entry in entries if "recon" in entry]
    shown = [entry for entry in done if ".git" not in Path(entry["input"]).parts]
    names = dict(zip((entry["input"] for entry in done), _short_names([entry["input"] for entry in done])))

    def short(entry):
        return _shorten(names[entry["input"]])

    containers = {entry["input"] for entry in done if entry.get("container")}

    def branch(entry) -> str:
        """Show a file below the container it is in."""
        path, depth, start = entry["input"], 0, 0
        for at, char in enumerate(path):
            if char == "/" and path[:at] in containers:
                depth, start = depth + 1, at + 1
        return "  " * depth + _shorten(path[start:] if depth else names[path], 60 - 2 * depth)
    comments = [fact for entry in done if entry["recon"]["type"] == "archive" for fact in entry["recon"]["facts"]]
    locked = sum(entry["recon"]["type"] == "locked" for entry in done)
    print("Files:")
    width = min(56, max((len(branch(entry)) for entry in shown[:MAX_LISTED]), default=0))
    for entry in shown[:MAX_LISTED]:
        print(f"  {branch(entry):{width}}  {_line(entry['recon']['what'], 100)}")
    if len(done) > len(shown[:MAX_LISTED]):
        print(f"  ... and {len(done) - len(shown[:MAX_LISTED])} more")
    print("Challenge:")
    print(f"  likely {_category(view) or 'not clear from these files'}")
    for fact in view["facts"]:
        print(f"  seen   {_line(fact)}")
    for comment in comments[:3]:
        print(f"  note   {'archive ' if comment.startswith('comment:') else ''}{_line(comment)}")
    unknown = sorted({row["unknown_name"] for entry in done for row in entry["flags"] if row.get("unknown_name")})
    if unknown:
        print(f"  note   The flag name {_line(unknown[0])} is new to flagsift. If it is the format here, add --flag-format {_line(unknown[0])} to search deeper.")
    if locked:
        print(f"  note   {locked} file{'s' * (locked != 1)} in the archive could not be read, usually because of a password")
    for text in list(dict.fromkeys(text for entry in done if entry["recon"]["type"] in ("archive", "disk") for text in entry["coverage"]["limits"]))[:3]:
        print(f"  note   {_line(text)}")
    found, seen = 0, set()
    for entry in done:
        for row in entry["flags"]:
            if row["confidence"] == "strong" and row["text"] not in seen:
                seen.add(row["text"])
                found += 1
                if found <= 40:
                    print(f"  FLAG   {_line(row['text'])}\n         in {short(entry)}, found by: {_line(row['method'])}")
    if found > 40:
        print(f"  {found - 40} more likely flags; use --json to see all")
    stand_ins = {row["text"]: short(entry) for entry in done for row in entry["flags"] if row.get("placeholder")}
    for text, name in list(stand_ins.items())[:3]:
        print(f"  note   {_line(text)} in {name} looks like a placeholder or decoy")
    if found and view["container"]:
        print("  note   This challenge runs on a server, so a flag in its files may not be the real one.")
    texts = sorted((entry for entry in shown if entry.get("text")), key=lambda entry: rank(entry["input"]))
    if texts:
        print("Worth reading:")
        # Loose files are easy to open, files inside a disk or archive are not.
        limit = MAX_TEXTS if any(entry["input"].startswith(path + "/") for entry in texts for path in containers) else 3
        for entry in texts[:limit]:
            _quote(branch(entry).strip(), entry["text"])
        if len(texts) > limit:
            print(f"  ... and {len(texts) - limit} more short texts. --json has them all.")
    capture_texts = [(short(entry), block) for entry in done for block in entry.get("capture_texts", [])]
    if capture_texts:
        print("In the capture:" if not texts else "Also in the capture:")
        for _, (title, lines) in capture_texts[:6]:
            print(f"  {title}:")
            for line in lines[:6]:
                print(f"    | {clean_text(line)[:150]}")
        if len(capture_texts) > 6:
            print(f"  ... and {len(capture_texts) - 6} more streams. --json has them all.")
    # A flag that lies around in plain text is often bait, so keep the directions.
    plain = found and all(row["method"] == "plain" for entry in done for row in entry["flags"] if row["confidence"] == "strong")
    if found > 1:
        print("  note   More than one candidate. Usually at most one is real, so check where each comes from.")
    elif plain and not view["container"]:
        print("  note   It was in plain sight. In harder challenges that can be a decoy.")
    if not found or view["container"] or plain:
        _steps([step.replace("Read the documents and notes of the users first: they usually tell the story.", "Read the texts above: they usually tell the story.") if texts else step
                for step in view["directions"]])


def scan_url(url: str, extra=()) -> dict:
    """Fetch one page, following redirects inside its scope, and describe it."""
    target = validate_url(url)
    with tempfile.TemporaryDirectory(prefix="flagsift-web-") as directory:
        client = WebClient(target, Report("web", {"kind": "url"}, {}), Runner(timeout=10, max_output=1024 * 1024), Path(directory), 5)
        page = client.get(client.target)
    if page.http_status is None:
        raise ValueError(f"the page could not be fetched: {page.note or page.status}")
    facts, steps = [f"HTTP {page.http_status}"], []
    for header in ("server", "x-powered-by"):
        if page.header(header):
            facts.append(f"{header}: {page.header(header)}")
    cookies = [value.split("=")[0].strip() for name, value in page.headers if name == "set-cookie"]
    if cookies:
        facts.append("sets cookies: " + ", ".join(cookies[:6]))
        steps.append("Decode the cookies: a session may be readable, or signed with a weak secret.")
    if "html" in page.header("content-type").lower():
        parser = HTMLSignals()
        parser.feed(page.body.decode("utf-8", "replace"))
        if parser.title:
            facts.append(f"title: {parser.title}")
        if parser.forms:
            facts.append(f"{len(parser.forms)} forms")
            steps.append("Send ordinary input through each form first and watch the requests, then test how odd input is handled.")
        if parser.scripts:
            facts.append(f"{len(parser.scripts)} scripts")
            steps.append("Read the site's own scripts: they often name other endpoints.")
        if parser.comment_count:
            facts.append(f"{parser.comment_count} HTML comments")
            steps.insert(0, "View the page source and read its comments.")
    steps += ["Check robots.txt and exposed files: flagsift web URL --probe-paths",
              "If the source code is supplied, run flagsift on that folder: it shows where to look first."]
    flags = search_flags(page.body, extra)
    for name, value in page.headers:
        flags += [{**row, "method": f"header {name}"} for row in search_flags(value.encode(), extra)]
    return {"type": "url", "bytes": len(page.body), "coverage": {"bytes_read": len(page.body), "bytes_total": len(page.body), "complete": page.status == "complete", "limits": ["one page only"]}, "flags": _mark_placeholders(flags), "decoded": [], "notes": [page.note] if page.note else [],
            "next_steps": steps, "recon": {"type": "url", "what": "web page", "category": "web", "facts": facts, "directions": steps}}


def _fail(message: str, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"flagsift": __version__, "status": "error", "error": {"code": "usage", "message": message}}, indent=2))
    else:
        print("flagsift: " + message, file=sys.stderr)
    return 2


def scan_command(args) -> int:
    limit, extra = args.max_file_mib * 1024 * 1024, tuple(args.flag_format)
    if not args.targets and args.text is None:
        return _fail("give a file, a folder, a URL, - for standard input, or --text", args.json)
    urls = [target for target in args.targets if target.lower().startswith(("http://", "https://"))]
    if urls and (sys.platform != "linux" or len(args.targets) > 1):
        return _fail("give one URL at a time" if len(args.targets) > 1 else "URLs need Linux", args.json)
    many = len(args.targets) > 1 or any(target != "-" and Path(target).is_dir() for target in args.targets)
    budget, seen = Budget(), {}
    entries, found, failed, scanned = [], 0, 0, 0
    sources = [("text", (args.text.encode("utf-8", "surrogateescape"), None), None)] if args.text is not None else (
        [(urls[0], (b"", None), None)] if urls else _inputs(args.targets, limit))
    single = urls or args.text is not None

    def inputs():
        """Yield one input at a time, so that a folder is never in memory as a whole."""
        for name, data, error in sources:
            if error:
                yield (name, b"", None, None, ""), None, error
            else:
                if single:
                    yield (name, data[0], data[1], None, ""), data, None
                elif data[1] is not None and data[1] > len(data[0]) and looks_like_disk(data[0]) and name != "standard input":
                    with open(name, "rb") as stream:  # a large image is read piece by piece
                        for part in _expand(name, data[0], data[1], budget, 0, FileSource(stream, data[1])):
                            yield part, data, None
                else:
                    for part in _expand(name, data[0], data[1], budget):
                        yield part, data, None

    for (name, content, size, archive, problem), data, error in inputs():
        if error:
            failed += 1
            entries.append({"input": name, "error": error})
            print(f"flagsift: {_line(name)}: {error}", file=sys.stderr)
            continue
        many |= archive is not None  # an archive is described as one challenge
        try:
            if urls:
                result = scan_url(name, extra)
            else:
                # Content that was only read in part cannot be called the same.
                digest = hashlib.sha256(content).digest() if many and content and (size is None or size <= len(content)) else None
                result = _special(content, size, archive, problem, seen.get(digest)) or scan_bytes(content, extra, args.key, name, size, archive is not None, args.iv)
                if digest:
                    seen.setdefault(digest, name)
                if archive is not None:
                    if not archive.wrapper:  # a disk or email stays a description of its own
                        view = result["recon"]
                        view.update(what=archive.what, category="forensics", facts=archive.facts + [fact for fact in view["facts"] if "lines" not in fact])
                        view.setdefault("type", "disk")
                        if archive.what.startswith("disk"):
                            view.update(type="disk", directions=["Read the documents and notes of the users first: they usually tell the story.",
                                                                 "Then look at deleted files, hidden streams and shell history.", "To unpack everything, use Autopsy or fls and icat."])
                        result["next_steps"] = []
                        result["coverage"].update(complete=not archive.notes, limits=list(archive.notes))
                        result["notes"] = [note for note in result["notes"] if not note.startswith("Large input")]
                    comment = [f"comment: {archive.comment[:200].decode('utf-8', 'replace')}"] if archive.comment else []
                    if archive.wrapper:
                        result["recon"] = {"type": "archive", "what": archive.what, "category": None, "facts": comment, "directions": [], "role": "extra"}
                    result["next_steps"] = []
                    if re.search(r"(?i)\.(?:png|jpe?g|gif|pdf|txt|mp3|wav|mp4|bmp)$", name):
                        result["recon"]["facts"].append(f"{name} is really an archive, whatever its name says")
                    if archive.notes:
                        result["coverage"].update(complete=False, limits=result["coverage"]["limits"] + archive.notes)
        except (OSError, ValueError, zlib.error, RecursionError) as exc:
            failed += 1
            reason = str(exc) if urls else f"could not be scanned: {type(exc).__name__}"
            entries.append({"input": name, "error": reason})
            print(f"flagsift: {_line(name)}: {_line(reason)}", file=sys.stderr)
            continue
        scanned += archive is None or not archive.wrapper
        if urls:
            result["next_steps"] = [step.replace("URL", name) for step in result["next_steps"]]
        found += any(row["confidence"] == "strong" for row in result["flags"])
        if name == "standard input" and not result["coverage"]["complete"] and data[1] is not None and data[1] > len(data[0]):
            result["coverage"]["bytes_total"] = None  # the input went on, nobody knows for how long
        text = "" if urls or archive is not None or problem or result["type"] == "duplicate" else excerpt(name, content, result["recon"]["what"])
        if text:
            result["text"] = text
        entries.append({"input": name, **({"container": True} if archive is not None else {}), **result})
        if not args.json and not many:
            show(name, result)
    done = [entry for entry in entries if "recon" in entry]
    view = overview(list(zip(_short_names([entry["input"] for entry in done]), (entry["recon"] for entry in done)))) if many else None
    if args.json:
        print(json.dumps({"flagsift": __version__, "results": entries, **({"overview": view} if view else {})}, indent=2, ensure_ascii=True))
    elif many:
        if scanned:
            show_many(entries, view)
        partly = sum(not entry.get("coverage", {"complete": True})["complete"] for entry in entries)
        print(f"{scanned} files scanned, {found} with a likely flag." + (f" {failed} could not be read." if failed else "") + (f" {partly} only checked in part." if partly else ""))
    if found:
        return 0
    return 2 if failed and not scanned else 1
