"""Bounded flag-pattern search and layered decoding over untrusted bytes.

Results are candidates. A decoy, an example in a task description or a coincidence can
match; nothing here submits, verifies or executes anything.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import hashlib
import lzma
import re
import zlib
from urllib.parse import unquote_to_bytes

DEFAULT_NAMES = ("flag", "ctf", "htb", "thm")
MAX_FLAGS = 20
MAX_TRANSFORM_BYTES = 32 * 1024 * 1024
MAX_HITS = 20000
MAX_TEXT_SAMPLE = 1024 * 1024
MAX_TOKENS = 400
MAX_NODES = 1200
MAX_DEPTH = 12
MAX_LAYER_BYTES = 1024 * 1024
MAX_CHAINS = 10
NAME = re.compile(r"[A-Za-z0-9_-]{2,32}")
# The literal first byte keeps this scan fast on large binaries.
BODY = re.compile(rb"\{[\x20-\x7a\x7c\x7e]{2,200}\}")
TAIL = re.compile(rb"[A-Za-z0-9_-]{2,32}\Z")
BASE45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
ROT47 = bytes((33 + (b - 33 + 47) % 94) if 33 <= b <= 126 else b for b in range(256))
TEXT_BYTES = bytes(range(32, 127)) + b"\t\r\n"


def flag_name(value: str) -> str:
    """Accept NAME, NAME{ or NAME{...}; the braces are implied."""
    name = value.split("{", 1)[0]
    if not NAME.fullmatch(name):
        raise ValueError("Flag format must be a 2-32 character name such as picoCTF or picoCTF{...}")
    return name


def _names(extra) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*DEFAULT_NAMES, *(name.lower() for name in extra)]))


def _confidence(body: str, strong: bool) -> str:
    return "strong" if strong and sum(char.isalnum() for char in body) >= 3 else "weak"


def _braced(data: bytes):
    """Yield start, name and body for each NAME{printable} group."""
    for count, match in enumerate(BODY.finditer(data)):
        if count >= MAX_HITS:
            return
        name = TAIL.search(data, max(0, match.start() - 32), match.start())
        if name:
            yield name.start(), name.group().decode("ascii"), match.group().decode("ascii")


def _plain(data: bytes, names) -> list[tuple[int, str, str]]:
    found = []
    for start, name, body in _braced(data):
        if name.lower().endswith(names):
            found.append((start, name + body, _confidence(body, True)))
    return found


def _shift(text: str, amount: int) -> str:
    result = []
    for char in text:
        if "a" <= char <= "z" or "A" <= char <= "Z":
            base = 65 if char <= "Z" else 97
            char = chr(base + (ord(char) - base + amount) % 26)
        result.append(char)
    return "".join(result)


def _caesar(data: bytes, names):
    for start, name, body in _braced(data):
        lowered = name.lower()
        for known in names:
            if len(lowered) < len(known) or not known.isalpha() or lowered.endswith(known):
                continue
            tail = lowered[-len(known):]
            amount = (ord(known[0]) - ord(tail[0])) % 26
            if tail.isalpha() and amount and _shift(tail, amount) == known:
                # Three letters before a brace collide with ordinary code and CSS.
                strong = len(known) >= 4 or len(name) >= 5
                yield start, _shift(name + body, amount), (-amount) % 26, _confidence(body, strong and " " not in body)
                break


def _xor(data: bytes, names, exact=()):
    """Find one-byte XOR using adjacent-byte differences, which cancel the key."""
    if len(data) < 6:
        return
    size = len(data) - 1
    delta = (int.from_bytes(data[:-1], "big") ^ int.from_bytes(data[1:], "big")).to_bytes(size, "big")
    seen = set()
    # An exact caller-supplied name comes first and is never extended backwards.
    for known in sorted(names, key=lambda name: name in DEFAULT_NAMES):
        for spelling in dict.fromkeys((known, known.upper(), known.capitalize(), *(name for name in exact if name.lower() == known))):
            needle = (spelling + "{").encode("ascii")
            pattern = bytes(a ^ b for a, b in zip(needle, needle[1:]))
            position, hits = delta.find(pattern), 0
            while position >= 0 and hits < MAX_HITS:
                hits += 1
                key = data[position] ^ needle[0]
                # 0x20 only swaps case and brackets, so code like flag[x] would match.
                if key not in (0, 0x20):
                    table = bytes(byte ^ key for byte in range(256))
                    window = data[position + len(needle) - 1:position + len(needle) + 202].translate(table)
                    body = BODY.match(window)
                    if body and len(body.group()) >= 6:
                        start = position
                        # Zero padding would decode to the key itself, so it ends the name.
                        while known in DEFAULT_NAMES and start and position - start < 16 and data[start - 1] and re.fullmatch(rb"\w", bytes([data[start - 1] ^ key]), re.A):
                            start -= 1
                        brace = position + len(known)
                        if (brace, key) not in seen:
                            seen.add((brace, key))
                            name = data[start:brace].translate(table).decode("ascii")
                            text = body.group().decode("ascii")
                            yield start, name + text, key, _confidence(text, True)
                position = delta.find(pattern, position + 1)


def search_flags(data: bytes, extra=(), *, transforms: bool = True) -> list[dict]:
    """Return de-duplicated candidates with method and offset, strongest first."""
    names, rows, seen = _names(extra), [], set()

    def add(method, offset, text, confidence, **details):
        if (method, text) not in seen:
            seen.add((method, text))
            rows.append({"text": text, "method": method, "offset": offset, "confidence": confidence, **details})

    for offset, text, confidence in _plain(data, names):
        add("plain", offset, text, confidence)
    if transforms:
        sample = data[:MAX_TRANSFORM_BYTES]
        for lane in (0, 1):
            half, other = sample[lane::2], sample[1 - lane::2]
            for start, text, confidence in _plain(half, names):
                # The zero byte follows each character in UTF-16LE and precedes it in
                # UTF-16BE; drop leading characters that are not paired that way.
                for pair in ((start, start - 1) if lane == 0 else (start + 1, start)):
                    zeros = other[max(0, pair):max(0, pair) + len(text) - 1]
                    skip = len(zeros.rstrip(b"\0")) if pair >= 0 else len(text)
                    kept = text[skip:]
                    if kept.split("{", 1)[0].lower().endswith(names) and "{" in kept:
                        add("utf-16", 2 * (start + skip) + lane, kept, confidence)
                        break
        for start, text, confidence in _plain(sample[::-1].translate(bytes.maketrans(b"{}", b"}{")), names):
            # Some tools mirror the braces while reversing, giving {txet}galf.
            add("reversed", len(sample) - start - len(text), text, confidence)
        for start, text, confidence in _plain(sample[::-1], names):
            add("reversed", len(sample) - start - len(text), text, confidence)
        for start, text, confidence in _plain(sample.translate(ROT47), names):
            add("rot47", start, text, confidence)
        for start, text, amount, confidence in _caesar(sample, names):
            add("caesar", start, text, confidence, shift=amount)
        for start, text, key, confidence in _xor(sample, names, extra):
            add("xor", start, text, confidence, key=f"0x{key:02x}")
    rows.sort(key=lambda row: row["confidence"] != "strong")
    return rows


def _readable(data: bytes) -> bool:
    return len(data) >= 4 and len(data.translate(None, TEXT_BYTES)) * 20 <= len(data)


def _inflate(data: bytes):
    """Yield bounded decompression results; oversized output is cut, not refused."""
    try:
        if data[:2] == b"\x1f\x8b":
            yield "gzip", zlib.decompressobj(31).decompress(data, MAX_LAYER_BYTES)
        elif data[:1] == b"\x78" and len(data) > 2 and int.from_bytes(data[:2], "big") % 31 == 0:
            yield "zlib", zlib.decompressobj().decompress(data, MAX_LAYER_BYTES)
        elif data[:3] == b"BZh":
            yield "bzip2", bz2.BZ2Decompressor().decompress(data, MAX_LAYER_BYTES)
        elif data[:6] == b"\xfd7zXZ\x00":
            yield "xz", lzma.LZMADecompressor(memlimit=64 * 1024 * 1024).decompress(data, MAX_LAYER_BYTES)
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError, MemoryError):
        return


def _decoders(data: bytes):
    """Yield every plausible one-step decoding of a complete token or layer."""
    yield from _inflate(data)
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return
    if len(text) < 8:
        return
    compact = "".join(text.split())
    if re.fullmatch(r"[01]+", compact) and len(compact) % 8 == 0 and len(compact) >= 16:
        yield "binary", int(compact, 2).to_bytes(len(compact) // 8, "big")
        return
    numbers = re.fullmatch(r"\[?\s*\d{1,3}(?:[\s,]+\d{1,3}){3,}\s*\]?", text)
    if numbers:
        values = [int(value) for value in re.findall(r"\d+", text)]
        if max(values) < 256:
            yield "decimal", bytes(values)
    hexadecimal = re.sub(r"0x|\\x|[\s:,]", "", text, flags=re.I)
    if re.fullmatch(r"[0-9a-fA-F]+", hexadecimal) and len(hexadecimal) % 2 == 0:
        yield "hex", bytes.fromhex(hexadecimal)
    if len(re.findall(r"%[0-9a-fA-F]{2}", text)) >= 2:
        yield "url", unquote_to_bytes(text)
    if re.fullmatch(r"[A-Z2-7]+=*", compact) and len(compact.rstrip("=")) % 8 in (0, 2, 4, 5, 7):
        body = compact.rstrip("=")
        try:
            yield "base32", base64.b32decode(body + "=" * (-len(body) % 8))
        except binascii.Error:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", compact) and len(compact.rstrip("=")) % 4 != 1:
        body = compact.rstrip("=").translate(str.maketrans("-_", "+/"))
        try:
            yield "base64", base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except (ValueError, binascii.Error):
            pass
    if re.fullmatch(r"={1,2}[A-Za-z0-9+/]{11,}", compact) and len(compact) % 4 == 0:  # base64 written backwards
        try:
            yield "reversed base64", base64.b64decode(compact[::-1], validate=True)
        except (ValueError, binascii.Error):
            pass
    # These alphabets also fit ordinary text, so only readable results count.
    if 12 <= len(text) <= 20000 and len(text) % 3 != 1 and re.fullmatch(r"[0-9A-Z $%*+\-./:]+", text):
        output = _base45(text)
        if output and _readable(output):
            yield "base45", output
    if 16 <= len(text) <= 20000 and re.fullmatch(r"[!-uz]+", text):
        try:
            output = base64.a85decode(text)
            if _readable(output):
                yield "ascii85", output
        except ValueError:
            pass
    if text.startswith("<~") and text.endswith("~>"):
        try:
            yield "ascii85", base64.a85decode(text, adobe=True)
        except ValueError:
            pass


def _known_container(data: bytes) -> str | None:
    for magic, name in ((b"\x89PNG\r\n\x1a\n", "png"), (b"PK\x03\x04", "zip"), (b"\x7fELF", "elf"),
                        (b"%PDF-", "pdf"), (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif")):
        if data.startswith(magic):
            return name
    return None


def _guarded(data: bytes) -> bool:
    """Keep the existing key/JSON preview policy for decoded layers."""
    return bool(re.search(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----", data)) or data.lstrip()[:1] in (b"{", b"[")


def _tokens(data: bytes):
    sample = data[:MAX_TEXT_SAMPLE]
    if _readable(sample) or next(_inflate(sample), None):
        yield 0, sample
    for count, match in enumerate(re.finditer(rb"[A-Za-z0-9+/_%-]{16,}={0,6}", sample)):
        if count >= MAX_TOKENS:
            return
        yield match.start(), match.group()
        name, _, rest = match.group().partition(b"_")  # an encoded value glued to a name, as in Task_aGVsbG8...
        if len(rest) >= 16 and name.isalnum():
            yield match.start() + len(name) + 1, rest


def _base45(text: str) -> bytes | None:
    output = bytearray()
    for at in range(0, len(text), 3):
        digits = [BASE45.index(char) for char in text[at:at + 3]]
        value = sum(digit * 45 ** place for place, digit in enumerate(digits))
        size = len(digits) - 1
        if not size or value >= 1 << 8 * size:
            return None
        output += value.to_bytes(size, "big")
    return bytes(output)


def _group_decodings(joined: bytes):
    """Try the common encodings on data gathered from split-up labels, strictest first."""
    stripped = re.sub(rb"[-_]", b"", joined)
    if re.fullmatch(rb"[0-9a-fA-F]+", stripped) and len(stripped) % 2 == 0:
        yield "hex", bytes.fromhex(stripped.decode())
    if re.fullmatch(rb"[A-Za-z2-7]+=*", stripped):
        try:
            yield "base32", base64.b32decode(stripped.upper() + b"=" * (-len(stripped) % 8))
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(rb"[A-Za-z0-9+/_-]+", joined) and len(joined) % 4 != 1:
        body = joined.translate(bytes.maketrans(b"-_", b"+/"))
        try:
            yield "base64", base64.b64decode(body + b"=" * (-len(body) % 4), validate=True)
        except (binascii.Error, ValueError):
            pass


def _assembled(data: bytes):
    """Yield (offset, how, content) for data that was split up or stored in an unusual way."""
    count = 0
    # "Chr(72) & Chr(105)" and String.fromCharCode(72, 105), as used by macros and scripts
    for match in re.finditer(rb'(?:Chr[WB]?\$?\(\s*\d+\s*\)|"[^"\r\n]{0,4000}")(?:\s*(?:[&+]|_\r?\n)\s*(?:Chr[WB]?\$?\(\s*\d+\s*\)|"[^"\r\n]{0,4000}")){2,}', data[:MAX_TEXT_SAMPLE], re.I):
        parts = re.findall(rb'\(\s*(\d+)\s*\)|"([^"]*)"', match.group())
        if sum(bool(number) for number, _ in parts) >= 2:
            yield match.start(), "joined Chr()", b"".join(bytes([int(number) & 255]) if number else text for number, text in parts)
    for match in re.finditer(rb"fromCharCode\(((?:\s*(?:0x[0-9a-f]+|\d+)\s*,){3,}\s*(?:0x[0-9a-f]+|\d+)\s*)\)", data[:MAX_TEXT_SAMPLE], re.I):
        yield match.start(), "fromCharCode", bytes(int(value, 0) & 255 for value in match.group(1).decode().split(",") if re.fullmatch(r"\s*(?:0x[0-9a-fA-F]+|0|[1-9]\d*)\s*", value))
    # Names under one domain that carry data, as left in logs and captures by DNS exfiltration.
    # Labels are plain data, or numbered like 042-deadbeef, which is put back in order. The encoding
    # is not guessed from single labels (hex digits often look like base32), but tried on the group.
    if b"\0" not in data[:4096]:
        groups: dict = {}
        for match in re.finditer(rb"(?<![\w.-])([A-Za-z0-9][A-Za-z0-9_-]{1,62})((?:\.[A-Za-z0-9_-]{1,63})*\.[A-Za-z0-9-]{1,63}\.[A-Za-z]{2,12})(?![\w.-])", data[:MAX_TRANSFORM_BYTES]):
            numbered = re.fullmatch(rb"(\d{1,8})[-_.]?([A-Za-z0-9+/_-]+)", match.group(1))
            sequence, label = (int(numbered.group(1)), numbered.group(2)) if numbered else (None, match.group(1))
            if len(label) < 2:
                continue
            domain = b".".join(match.group(2).lower().rsplit(b".", 2)[-2:])
            # One bucket per domain; a name that repeats (query and reply) is counted once.
            bucket = groups.setdefault((domain, sequence is not None), {})
            marker = sequence if sequence is not None else label
            if marker not in bucket and len(bucket) < 5000:
                bucket[marker] = (sequence if sequence is not None else len(bucket), label, match.start())
        for bucket in groups.values():
            items = list(bucket.values())
            if sum(len(label) >= 4 for _, label, _ in items) < 3:
                continue
            ordered = sorted(items, key=lambda item: item[0])
            joined = b"".join(label for _, label, _ in ordered)
            for kind, output in _group_decodings(joined):
                if output and _readable(output) and len(output) >= 6:
                    yield ordered[0][2], f"joined host names > {kind}", output
                    break
    # Numbered fragments like [1/3]:data or part 2: data, reassembled in order and decoded as a whole.
    fragments: dict = {}
    for match in re.finditer(rb"(?:\[\s*(\d{1,4})\s*/\s*(\d{1,4})\s*\]|(?i:part|chunk|frag|seq)\s*(\d{1,4})(?:\s*/\s*(\d{1,4}))?)[:=\s]*([A-Za-z0-9+/=_-]{2,512})", data[:MAX_TRANSFORM_BYTES]):
        number = int(match.group(1) or match.group(3))
        total = match.group(2) or match.group(4)
        group = fragments.setdefault(int(total) if total else 0, {})
        if number not in group and len(group) < 2000:
            group[number] = (match.group(5), match.start())
    for group in fragments.values():
        if len(group) >= 3:
            parts = sorted(group.items())
            yield parts[0][1][1], "joined fragments", b"".join(part for _, (part, _) in parts)

    # Zero-width characters inside a file that is not text as a whole
    marks = re.findall(rb"\xe2\x80[\x8b\x8c]", data[:MAX_TRANSFORM_BYTES])
    if len(marks) >= 32:
        bits = "".join("0" if mark[2] == 0x8B else "1" for mark in marks[:8 * MAX_LAYER_BYTES])
        for text, name in ((bits, "zero-width characters"), (bits.translate(str.maketrans("01", "10")), "zero-width characters, swapped")):
            output = int(text[:len(text) // 8 * 8], 2).to_bytes(len(text) // 8, "big")
            if _readable(output):
                yield data.find(marks[0]), name, output
    # Encoded values stored as UTF-16, as in Windows event logs and programs
    seen = set()
    for match in re.finditer(rb"(?:[!-~]\0){20,400}", data[:MAX_TRANSFORM_BYTES]):
        value = match.group()[::2]
        if value in seen:
            continue
        seen.add(value)
        count += 1
        if count > 20000:
            return
        for method, output in _decoders(value):
            if output and _readable(output):
                yield match.start(), f"utf-16 > {method}", output


def decode_layers(data: bytes, extra=(), on_output=None) -> dict:
    """Follow decodings from the whole input and long tokens, breadth first."""
    chains, flags, seen, nodes = [], [], set(), 0
    limited = len(data) > MAX_TEXT_SAMPLE
    reasons = [f"Layered decoding read the first {MAX_TEXT_SAMPLE} of {len(data)} bytes."] if limited else []
    queue = [(offset, token, ()) for offset, token in _tokens(data)]

    def accept(offset, path, output):
        """Search one decoded result and queue it for further decoding."""
        nonlocal nodes
        digest = hashlib.sha256(output).digest()
        if digest in seen:
            return
        seen.add(digest)
        nodes += 1
        if on_output is not None:
            on_output(path, output)
        strong = [row for row in search_flags(output, extra) if row["confidence"] == "strong"]
        container = _known_container(output)
        plausible = _readable(output) or container or next(_inflate(output), None) is not None
        for row in strong:
            flags.append({**row, "method": " > ".join((*path, *(() if row["method"] == "plain" else (row["method"],)))),
                          "offset": offset, "offset_scope": "encoded token"})
        if strong or container or (_readable(output) and len(path) >= 2):
            guarded = _guarded(output)
            chains.append({"source_offset": offset, "steps": list(path), "output_bytes": len(output),
                           "output_sha256": digest.hex(), "container_hint": container,
                           "preview": "[SUPPRESSED KEY/JSON CONTAINER]" if guarded else
                           (output[:200].decode("ascii", "replace") if _readable(output) else None),
                           "preview_truncated": len(output) > 200, "flag_found": bool(strong)})
        if plausible and len(path) < MAX_DEPTH and nodes < MAX_NODES:
            queue.append((offset, output, path))

    for offset, method, output in _assembled(data):
        accept(offset, (method,), output)
    if len(queue) >= MAX_TOKENS:
        reasons.append(f"Layered decoding considered the first {MAX_TOKENS} long tokens.")
    position = 0
    while position < len(queue):
        offset, value, steps = queue[position]
        queue[position] = None  # release large layers as soon as they are processed
        position += 1
        for method, output in _decoders(value):
            if not output:
                continue
            accept(offset, (*steps, method), output)
        if nodes >= MAX_NODES:
            reasons.append(f"Layered decoding stopped after {MAX_NODES} decoded results.")
            break
    # Prefer chains that ended in a flag, then the deepest ones.
    chains.sort(key=lambda row: (not row["flag_found"], -len(row["steps"])))
    return {"chains": chains[:MAX_CHAINS], "chains_seen": len(chains), "flags": flags, "limits_reached": reasons}


def merge_flags(*groups) -> tuple[list[dict], int]:
    """Combine candidates, one row per text, keeping the first explanation."""
    rows, seen = [], set()
    for row in (row for group in groups for row in group):
        if row["text"] not in seen:
            seen.add(row["text"])
            rows.append(row)
    rows.sort(key=lambda row: row["confidence"] != "strong")
    return rows[:MAX_FLAGS], len(rows)


def inspect_flags(data: bytes, extra=()) -> tuple[str, dict, list[str]]:
    direct, layers = search_flags(data, extra), decode_layers(data, extra)
    flags, seen = merge_flags(direct, layers["flags"])
    notes = list(layers["limits_reached"])
    if len(data) > MAX_TRANSFORM_BYTES:
        notes.append(f"Transformed searches covered the first {MAX_TRANSFORM_BYTES} of {len(data)} bytes; the plain search covered all.")
    if seen > len(flags):
        notes.append(f"Kept {len(flags)} of {seen} flag candidates (selection limit {MAX_FLAGS}).")
    if layers["chains_seen"] > len(layers["chains"]):
        notes.append(f"Kept {len(layers['chains'])} of {layers['chains_seen']} decoded chains (selection limit {MAX_CHAINS}).")
    result = {"flags": flags, "flags_seen": seen, "decoded_chains": layers["chains"],
              "formats": [name + "{...}" for name in _names(extra)],
              "methods": ["plain", "utf-16", "reversed", "rot47", "caesar", "single-byte xor", "layered decoding"],
              "limit": "Pattern candidates only; decoys and quoted examples also match. Compressed members, images' pixels and "
                       "multi-byte keys are not covered here."}
    status = "partial" if notes else ("complete" if flags or layers["chains"] else "no_match")
    return status, result, notes
