"""Bounded solvers for classical ciphers, repeating-key XOR and text codes.

Each solver returns rows of {"text", "method", "confidence"}. "strong" needs evidence
beyond a chance match; everything else is "weak". Nothing here runs target code.
"""

from __future__ import annotations

import random
import re
import time

from .english import FREQUENCY, TRIGRAMS, coincidence, letters, score
from .flags import BODY, DEFAULT_NAMES, _braced, search_flags

KNOWN = ("picoCTF", "flag", "FLAG", "HTB", "THM", "CTF", "ctf")
ENGLISH = 42.0
MAX_TEXT = 200_000
MAX_XOR = 1 << 20
MORSE = dict(zip((".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
                  "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. .-.-.- --..-- ..--.. -..-. -.--. -.--.- .-..-. "
                  "---... -.-.-. -...- .-.-. -....- ..--.- .--.-. -.-.--").split(),
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?/()\":;=+-_@!"))


# Cipher guesses only count as likely when the flag body looks like a flag, not code.
TIDY = re.compile(r"[^{]*\{[A-Za-z0-9_!?@$.+=-]+\}")


def _row(text, method, strong=True, **details):
    return {"text": text, "method": method, "confidence": "strong" if strong else "weak", **details}


def cribs(extra=()) -> tuple[str, ...]:
    return tuple(dict.fromkeys([*extra, *KNOWN]))


def _flags_in(text: str, method: str, extra) -> list[dict]:
    return [_row(row["text"], method + ("" if row["method"] == "plain" else " > " + row["method"]))
            for row in search_flags(text.encode("latin-1", "replace"), extra, transforms=False)
            if row["confidence"] == "strong"]


def _map_letters(text: str, change) -> str:
    """Apply change(letter value, letter index) to letters only, keeping case."""
    out, index = [], 0
    for char in text:
        if "a" <= char <= "z" or "A" <= char <= "Z":
            base = 97 if char >= "a" else 65
            char = chr(base + change(ord(char) - base, index) % 26)
            index += 1
        out.append(char)
    return "".join(out)


def vigenere(text: str, key: str) -> str:
    shifts = letters(key)
    return _map_letters(text, lambda value, index: value - shifts[index % len(shifts)]) if shifts else text


def beaufort(text: str, key: str) -> str:
    shifts = letters(key)
    return _map_letters(text, lambda value, index: shifts[index % len(shifts)] - value) if shifts else text


def affine(text: str, extra=()) -> list[dict]:
    """Recover affine keys, including Atbash, from a flag name before a brace."""
    rows, names = [], [name.lower() for name in cribs(extra) if len(name) >= 4 and name.isalpha()]
    for count, (_, name, body) in enumerate(_braced(text[:MAX_TEXT].encode("latin-1", "replace"))):
        if count >= 40:
            break
        lowered = name.lower()
        if not lowered.isalpha() or " " in body:
            continue
        for known in names:
            if len(known) != len(lowered) or known == lowered:
                continue
            for a in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):  # a = 1 is Caesar
                inverse = pow(a, -1, 26)
                b = (ord(lowered[0]) - 97 - a * (ord(known[0]) - 97)) % 26
                if all((a * (ord(k) - 97) + b) % 26 == ord(c) - 97 for k, c in zip(known, lowered)):
                    plain = _map_letters(name + body, lambda value, _: (value - b) * inverse)
                    rows.append(_row(plain, "atbash" if (a, b) == (25, 25) else f"affine a={a} b={b}", TIDY.fullmatch(plain) is not None))
    return rows


def _named_groups(text: str):
    """Yield (letters before the group, name, body)."""
    for count, (start, name, body) in enumerate(_braced(text.encode("latin-1", "replace"))):
        if count >= 40:
            return
        yield len(re.findall(r"[A-Za-z]", text[:start])), name, body


def _case_shape(name: str) -> str:
    return "".join("U" if char.isupper() else "l" for char in name)


def vigenere_crib(text: str, extra=()) -> list[dict]:
    """Use a known flag name as plaintext to recover a short repeating key."""
    rows = []
    for before, name, body in _named_groups(text[:MAX_TEXT]):
        for known in cribs(extra):
            if len(known) != len(name) or not (known + name).isalpha() or known.lower() == name.lower():
                continue
            shifts = [(c - k) % 26 for c, k in zip(letters(name), letters(known))]
            for period in range(2, len(shifts) + 1):
                if any(shifts[i] != shifts[i + period] for i in range(len(shifts) - period)) or len(set(shifts[:period])) == 1:
                    continue
                key = [0] * period
                for index in range(period):
                    key[(before + index) % period] = shifts[index]
                word = "".join(chr(97 + value) for value in key)
                plain = _map_letters(name + body, lambda value, index: value - shifts[index % period])
                inside = letters(plain[len(name):])
                spelled = len(inside) >= 8 and score(inside) >= ENGLISH
                checks = len(shifts) - period
                same_case = _case_shape(known) == _case_shape(name)
                # A mixed-case name such as picoCTF is itself evidence for the match.
                shaped = same_case and len(set(_case_shape(known))) == 2
                if checks >= 3 or spelled or shaped and (checks or score(shifts) >= 36):
                    strong = same_case and len(known) > 3 and TIDY.fullmatch(name + body) is not None and (checks >= 3 or checks >= 1 and spelled or checks >= 2 and shaped)
                    rows.append(_row(known + plain[len(known):], f"vigenere key={word}", strong))
                break  # longer periods of the same shifts are weaker explanations
    return rows


def _column_shift(column: list[int]) -> int:
    counts = [column.count(value) for value in range(26)]
    return max(range(26), key=lambda shift: sum(counts[(value + shift) % 26] * FREQUENCY[value] for value in range(26)))


def vigenere_statistics(text: str, extra=()) -> list[dict]:
    """Solve longer Vigenere text from letter frequencies alone."""
    values = letters(text[:20000])
    if len(values) < 60 or score(values) >= ENGLISH or coincidence(values) > 0.06:
        return []
    best = None
    for period in range(2, min(24, len(values) // 12) + 1):
        key = [_column_shift(values[start::period]) for start in range(period)]
        plain = [(value - key[index % period]) % 26 for index, value in enumerate(values)]
        quality = score(plain)
        # Refine each letter with trigram context; short columns mislead single letters.
        if quality > 30:
            sample = values[:1200]
            for _ in range(2):
                for column in range(period):
                    def rate(shift, column=column):
                        trial = key[:column] + [shift] + key[column + 1:]
                        return score([(value - trial[index % period]) % 26 for index, value in enumerate(sample)])
                    key[column] = max(range(26), key=rate)
            quality = score([(value - key[index % period]) % 26 for index, value in enumerate(values)])
        if quality >= ENGLISH and (best is None or quality > best[0] + 1):
            best = (quality, key)
    if best is None:
        return []
    word = "".join(chr(97 + value) for value in best[1])
    plain, method = vigenere(text, word), f"vigenere key={word}"
    return _flags_in(plain, method, extra) or [_row(plain[:2000], method, False, decoded=True)]


def substitution(text: str, extra=(), seconds: float = 8.0) -> list[dict]:
    """Hill-climb a monoalphabetic substitution using trigram weights."""
    values = letters(text[:4000])
    if len(values) < 90 or coincidence(values) < 0.055 or score(values) >= ENGLISH:
        return []
    deadline, chooser = time.monotonic() + seconds, random.Random(0)
    triples: dict[tuple, int] = {}
    for triple in zip(values, values[1:], values[2:]):
        triples[triple] = triples.get(triple, 0) + 1
    touching = [[item for item in triples.items() if letter in item[0]] for letter in range(26)]
    common = sorted(range(26), key=lambda letter: -FREQUENCY[letter])
    order = sorted(range(26), key=lambda letter: -values.count(letter))

    def weigh(items, key):
        return sum(count * TRIGRAMS[(key[a] * 26 + key[b]) * 26 + key[c]] for (a, b, c), count in items)

    def climb(key, pinned=frozenset()):
        improved = True
        while improved and time.monotonic() < deadline:
            improved = False
            for a in range(26):
                for b in range(a + 1, 26):
                    if a in pinned or b in pinned:
                        continue
                    affected = touching[a] + [item for item in touching[b] if a not in item[0]]
                    if not affected:
                        continue
                    before = weigh(affected, key)
                    key[a], key[b] = key[b], key[a]
                    if weigh(affected, key) > before:
                        improved = True
                    else:
                        key[a], key[b] = key[b], key[a]

    best_total, best_key, agreed = -1, None, 0
    for attempt in range(60):
        key = [0] * 26
        for cipher, plain in zip(order, common):
            key[cipher] = plain
        for _ in range(0 if attempt == 0 else 6 + attempt % 12):
            a, b = chooser.sample(range(26), 2)
            key[a], key[b] = key[b], key[a]
        climb(key)
        total = weigh(triples.items(), key)
        if total > best_total:
            best_total, best_key, agreed = total, key[:], 1
        elif total == best_total:
            agreed += 1
        if agreed >= 3 or time.monotonic() >= deadline:
            break
    if best_total / (len(values) - 2) < ENGLISH + 4:
        return []
    # Rare letters are guesses. A known flag name in the text settles some of them.
    named = False
    for _, name, _ in _named_groups(text):
        for known in cribs(extra):
            pairs = dict(zip(letters(name), letters(known)))
            if (len(known) != len(name) or len(known) < 4 or not (known + name).isalpha() or _case_shape(known) != _case_shape(name)
                    or [pairs[c] for c in letters(name)] != letters(known) or len(set(pairs.values())) != len(pairs)):
                continue
            key = best_key[:]
            for cipher, plain in pairs.items():
                other = key.index(plain)
                key[cipher], key[other] = plain, key[cipher]
            pinned, free = frozenset(pairs), [letter for letter in range(26) if letter not in pairs]
            climb(key, pinned)
            for _ in range(12):
                trial = key[:]
                for _ in range(4):
                    a, b = chooser.sample(free, 2)
                    trial[a], trial[b] = trial[b], trial[a]
                climb(trial, pinned)
                if weigh(triples.items(), trial) > weigh(triples.items(), key):
                    key = trial
            if weigh(triples.items(), key) >= best_total * 0.97:
                best_key, named = key, True
                break
        if named:
            break
    # A letter never seen in the sample keeps an arbitrary value, so mark it.
    seen = set(values)
    plain = "".join(char if not ("a" <= char.lower() <= "z") else
                    "?" if ord(char.lower()) - 97 not in seen else
                    (chr(65 + best_key[ord(char) - 65]) if char.isupper() else chr(97 + best_key[ord(char) - 97]))
                    for char in text)
    found = _flags_in(plain, "substitution cipher; check rare letters", extra)
    # Letters seen only a few times stay uncertain, and so does a flag that uses them.
    trusted = {chr(97 + best_key[letter]) for letter in range(26) if values.count(letter) >= 3}
    for row in found:
        name, _, body = row["text"].partition("{")
        if not set(re.findall("[a-z]", (body if named else name + body).lower())) <= trusted:
            row["confidence"] = "weak"
    return found or [_row(plain[:2000], "substitution cipher", False, decoded=True)]


def _rails(size: int, rails: int) -> list[int]:
    cycle = 2 * (rails - 1)
    return sorted(range(size), key=lambda i: (min(i % cycle, cycle - i % cycle), i))


def _plausible_name(name: str) -> bool:
    """Shuffled letters can end in "flag" by luck; real names do not mix upper and lower case at random."""
    start = re.sub(r"(?i)(?:ctf|flag|htb|thm)$", "", name)
    return 4 <= len(name) <= 24 and re.fullmatch(r"[a-z0-9_-]*|[A-Z0-9_-]*|(?:[A-Z][a-z0-9]+){1,3}", start) is not None


def transpositions(text: str, extra=()) -> list[dict]:
    """Try rail fence and unkeyed columns on short text that holds both braces."""
    rows = []
    for line in dict.fromkeys([text.strip(), *text.splitlines()]):
        line = line.strip()
        if not 10 <= len(line) <= 400 or line.count("{") != 1 or line.count("}") != 1 or "\n" in line:
            continue
        if any(name.lower() + "{" in line.lower() for name in cribs(extra)):
            continue
        size, orders = len(line), []
        orders += [(f"rail fence rails={rails}", _rails(size, rails)) for rails in range(2, min(size // 2, 13))]
        orders += [(f"columns={width}", [i for start in range(width) for i in range(start, size, width)])
                   for width in range(2, size // 2 + 1)]
        for method, order in orders:
            decoded = [""] * size
            for source, target in enumerate(order):
                decoded[target] = line[source]
            rows += [row for row in _flags_in("".join(decoded), method, extra) if TIDY.fullmatch(row["text"]) and _plausible_name(row["text"].split("{")[0])]
    return rows


# --- Repeating-key XOR ---------------------------------------------------------------

_ALLOWED = bytes(byte for byte in range(256) if 32 <= byte < 127 or byte in (9, 10, 13))


def xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    stream = (key * (len(data) // len(key) + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(len(data), "big")


def _show(key: bytes) -> str:
    return repr(key.decode("ascii")) if all(32 <= byte < 127 for byte in key) else "0x" + key.hex()


def _smallest_period(key: bytes) -> bytes:
    for size in range(1, len(key)):
        if len(key) % size == 0 and key[:size] * (len(key) // size) == key:
            return key[:size]
    return key


def xor_crib(data: bytes, extra=()) -> list[dict]:
    """Slide each flag prefix over the data and accept keys that explain the whole flag."""
    data, rows, best = data[:MAX_XOR], [], {}
    if len(data) < 8 or len(data.translate(None, _ALLOWED)) * 10 < len(data):
        return rows  # already readable
    for known in cribs(extra):
        crib = known.encode() + b"{"
        for period in range(2, len(crib) + 1):
            repeats = len(crib) - period
            if repeats:
                size = len(data) - period
                if size < 1:
                    continue
                delta = (int.from_bytes(data[:-period], "big") ^ int.from_bytes(data[period:], "big")).to_bytes(size, "big")
                pattern = bytes(a ^ b for a, b in zip(crib, crib[period:]))
                spots, at = [], delta.find(pattern)
                while at >= 0 and len(spots) < 4000:
                    spots.append(at)
                    at = delta.find(pattern, at + 1)
            else:
                spots = range(len(data) - len(crib) + 1) if len(data) <= 4096 else ()
            for at in spots:
                key = bytes(a ^ b for a, b in zip(data[at:at + period], crib))
                if len(set(key)) == 1:
                    continue  # one-byte keys are covered by the flag search
                window = xor(data[at:at + 220], key)
                body = BODY.match(window, len(crib) - 1)
                if not body or len(body.group()) < 6:
                    continue
                # Runs of one byte just print the key back, so they prove nothing.
                raw = data[at + len(crib):at + len(crib) - 2 + len(body.group())]
                if len(set(raw)) < 5 or max(map(raw.count, set(raw))) * 5 > len(raw) * 2:
                    continue
                # Printable bytes give about 1.4 bits each, repeated crib bytes 8 bits.
                whole = xor(data, key[-(at % period):] + key[:-(at % period)] if at % period else key)
                readable = not whole.translate(None, _ALLOWED)
                tidy = re.fullmatch(rb"\{[\w!?@$.,:;'+*#&%=/-]+\}", body.group()) is not None
                proof = 8 * repeats + (1.75 if tidy else 1.4) * (len(body.group()) - 2)
                if readable:
                    proof += 1.4 * (len(data) - len(crib) - len(body.group()))
                if not repeats and not readable:
                    continue  # any bytes fit a key as long as the name
                if proof < len(data).bit_length() + 14:
                    continue
                offset_key = bytes(key[(index - at) % period] for index in range(period))
                lead = re.search(rb"[A-Za-z0-9]{1,16}\Z", whole[max(0, at - 16):at]) if readable and known not in extra else None
                text = (lead.group().decode("ascii") if lead else "") + known + body.group().decode("ascii")
                # Keep one explanation for each closing brace: the best supported one.
                end = at + len(crib) - 1 + len(body.group())
                # 2: the whole input reads as English, 1: it is printable, 0: neither.
                words = letters(whole[:4000].decode("latin-1")) if readable else []
                tier = 2 if len(words) >= 40 and score(words) >= ENGLISH else int(readable)
                if (tier, proof) > best.get(end, (0, 0))[:2]:
                    if not tidy and not readable:
                        continue
                    best[end] = (tier, proof, _row(text, f"repeating xor key={_show(_smallest_period(offset_key))}",
                                     proof >= len(data).bit_length() + (20 if readable else 28) and (tidy or tier == 2), offset=at))
    ranked = sorted(best.values(), key=lambda item: (-item[0], item[2]["confidence"] != "strong", -item[1]))
    return [row for tier, proof, row in ranked[:3] if tier == ranked[0][0] and proof >= ranked[0][1] - 12]


_BYTE_SCORE = [-60.0] * 256
for _byte in range(32, 127):
    _BYTE_SCORE[_byte] = 0.0
for _letter in range(26):
    _BYTE_SCORE[97 + _letter] = 4 + FREQUENCY[_letter]
    _BYTE_SCORE[65 + _letter] = 1 + FREQUENCY[_letter] / 4
for _byte, _value in ((32, 18.0), (10, 1.0), (13, 0.0), (9, 0.0), (44, 2.0), (46, 2.0), (95, 1.0), (0, -20.0)):
    _BYTE_SCORE[_byte] = _value

_PRINTABLE_KEYS = [{byte ^ char for char in _ALLOWED} for byte in range(256)]

def xor_statistics(data: bytes, extra=()) -> list[dict]:
    """Solve repeating-key XOR over readable text without a known prefix."""
    data = data[:20000]
    if len(data) < 48:
        return []
    # Bytes one key length apart share a key byte, so equal text cancels it.
    spread = []
    for period in range(1, min(48, len(data) // 8) + 1):
        same = (int.from_bytes(data[:-period], "big") ^ int.from_bytes(data[period:], "big")).to_bytes(len(data) - period, "big")
        spread.append((-same.count(0) / len(same), period))
    periods = sorted({period for _, period in sorted(spread)[:6]})
    for period in periods:
        key, choices = bytearray(), []
        for start in range(period):
            column = data[start::period]
            counts = {byte: column.count(byte) for byte in set(column)}
            # Only keys that make the whole column printable qualify; noise has none.
            options = set(range(256))
            for byte in counts:
                options &= _PRINTABLE_KEYS[byte]
                if not options:
                    break
            if not options:
                break
            ranked = sorted(sorted(options), key=lambda k: -sum(count * _BYTE_SCORE[byte ^ k] for byte, count in counts.items()))
            key.append(ranked[0])
            choices.append(ranked[:6])
        if len(key) < period:
            continue
        sample = data[:1500]
        if score(letters(xor(sample, bytes(key)).decode("latin-1"))) > 30:
            for index, options in enumerate(choices):
                def rate(k, index=index):
                    trial = xor(sample, bytes(key[:index]) + bytes([k]) + bytes(key[index + 1:]))
                    return score(letters(trial.decode("latin-1"))) + sum(map(_BYTE_SCORE.__getitem__, trial[index::period])) / len(trial)
                key[index] = max(options, key=rate)
        plain = xor(data, bytes(key))
        text = plain.decode("latin-1")
        if not any(key) or score(letters(text)) < ENGLISH or len(letters(text)) * 2 < len(text):
            continue
        method = f"repeating xor key={_show(_smallest_period(bytes(key)))}"
        return _flags_in(text, method, extra) or [_row(text[:2000], method, False, decoded=True)]
    return []


# --- Codes ---------------------------------------------------------------------------

def morse(text: str) -> str | None:
    text = text.strip().translate(str.maketrans({"·": ".", "•": ".", "−": "-", "–": "-", "—": "-", "_": "-", "|": "/"}))
    if len(text) < 8 or set(text) - set(".-/ \r\n\t") or not {".", "-"} & set(text):
        return None
    words = re.split(r"\s*/\s*|\s{3,}|\n+", text)
    decoded = " ".join("".join(MORSE.get(code, "?") for code in word.split()) for word in words)
    return decoded if len(decoded) >= 3 and decoded.count("?") * 5 <= len(decoded) else None


def letter_numbers(text: str) -> str | None:
    """Decode A1Z26, allowing braces between the numbers."""
    tokens = re.findall(r"[0-9]+|[{}_]|[^\s0-9{}_,.-]", text)
    numbers = [int(token) for token in tokens if token.isdecimal() and token.isascii()]
    if len(numbers) < 6 or any(not 1 <= number <= 26 for number in numbers) or any(not (t.isdecimal() and t.isascii() or t in "{}_") for t in tokens):
        return None
    return "".join(chr(64 + int(token)) if token.isdecimal() else token for token in tokens)


def bacon(text: str) -> str | None:
    marks = re.sub(r"\s", "", text).upper()
    if len(marks) < 25 or len(marks) % 5 or len(set(marks)) != 2 or not set(marks) <= set("AB01"):
        return None
    bits = marks.replace("A", "0").replace("B", "1")
    values = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    if max(values) < 26 and score(values) >= 36:
        return "".join(chr(65 + value) for value in values)
    old = "ABCDEFGHIKLMNOPQRSTUWXYZ"  # I/J and U/V share a code
    return "".join(old[value] for value in values) if max(values) < 24 and score(letters("".join(old[v] for v in values))) >= 36 else None


def brainfuck(text: str, steps: int = 3_000_000) -> bytes | None:
    """Interpret a small Brainfuck program with fixed memory, steps and output."""
    code = [char for char in text if char in "+-<>[].,"]
    if len(code) < 20 or "." not in code or len(code) * 10 < len(re.sub(r"\s", "", text)) * 9:
        return None
    jumps, stack = {}, []
    for index, char in enumerate(code):
        if char == "[":
            stack.append(index)
        elif char == "]":
            if not stack:
                return None
            jumps[index] = stack.pop()
            jumps[jumps[index]] = index
    if stack:
        return None
    tape, cell, at, output = bytearray(30000), 0, 0, bytearray()
    while at < len(code) and steps and len(output) < 65536:
        steps -= 1
        char = code[at]
        if char == "+":
            tape[cell] = (tape[cell] + 1) & 255
        elif char == "-":
            tape[cell] = (tape[cell] - 1) & 255
        elif char == ">":
            cell = (cell + 1) % 30000
        elif char == "<":
            cell = (cell - 1) % 30000
        elif char == ".":
            output.append(tape[cell])
        elif char == "[" and not tape[cell] or char == "]" and tape[cell]:
            at = jumps[at]
        at += 1
    return bytes(output) or None


INVISIBLE = "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e"


def _bits(marks: str):
    """Yield byte strings for a two-symbol sequence, trying both meanings."""
    symbols = sorted(set(marks))
    if len(symbols) != 2 or len(marks) < 24:
        return
    for zero, one in (symbols, symbols[::-1]):
        bits = marks.translate({ord(zero): "0", ord(one): "1"})
        for width in (8, 7):
            values = bytes(int(bits[i:i + width], 2) for i in range(0, len(bits) - width + 1, width))
            stripped = values.strip(b"\0")
            if len(stripped) >= 3 and not stripped.translate(None, _ALLOWED):
                yield f"{width}-bit", stripped


def hidden_text(text: str) -> list[tuple[str, bytes]]:
    """Read invisible characters, trailing whitespace and two-symbol text as bits."""
    rows = []
    for label, marks in (
            ("invisible characters", "".join(char for char in text if char in INVISIBLE)),
            ("trailing spaces and tabs", "".join(re.findall(r"[ \t]+(?=\r?\n|\Z)", text))),
            ("two symbols", re.sub(r"[\r\n]", "", text)),
            ("two symbols", re.sub(r"\s", "", text))):
        rows += [(f"{label} as {width} bits", value) for width, value in _bits(marks)]
    return rows


def keyed(data: bytes, keys, extra=()) -> list[dict]:
    """Apply keys supplied by the user."""
    rows, text = [], data[:MAX_TEXT].decode("latin-1")
    for key in keys:
        shown = key[:60]
        options = [("xor", xor(data[:MAX_XOR], key.encode()).decode("latin-1"))]
        if re.fullmatch(r"(?:0x)?(?:[0-9a-fA-F]{2})+", key):
            options.append(("xor (hex key)", xor(data[:MAX_XOR], bytes.fromhex(key.removeprefix("0x"))).decode("latin-1")))
        if letters(key):
            options += [("vigenere", vigenere(text, key)), ("beaufort", beaufort(text, key))]
        for method, plain in options:
            rows += _flags_in(plain, f"{method} key={shown}", extra)
    return rows
