"""AES and RC4 decryption with a key that the player already has. No key is searched for."""

from __future__ import annotations

import re


def _tables() -> tuple[bytes, bytes, list[bytes]]:
    exponent, log, value = [0] * 512, [0] * 256, 1
    for index in range(255):
        exponent[index], log[value] = value, index
        value ^= (value << 1) ^ (0x11B if value & 0x80 else 0)
        value &= 0xFF
    exponent[255:510] = exponent[:255]

    def times(a, b):
        return exponent[log[a] + log[b]] if a and b else 0
    box = bytearray(256)
    for number in range(256):
        inverse = exponent[255 - log[number]] if number else 0
        box[number] = inverse ^ 0x63
        for shift in range(1, 5):
            box[number] ^= (inverse << shift | inverse >> 8 - shift) & 0xFF
    reverse = bytearray(256)
    for number, value in enumerate(box):
        reverse[value] = number
    return bytes(box), bytes(reverse), [bytes(times(number, factor) for number in range(256)) for factor in (2, 3, 9, 11, 13, 14)]


BOX, REVERSE, (BY2, BY3, BY9, BY11, BY13, BY14) = _tables()


def _expand(key: bytes) -> list[bytes]:
    size, rounds = len(key) // 4, len(key) // 4 + 6
    words, constant = [key[at:at + 4] for at in range(0, len(key), 4)], 1
    while len(words) < 4 * (rounds + 1):
        word = words[-1]
        if len(words) % size == 0:
            word = bytes(BOX[byte] for byte in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant = BY2[constant]
        elif size > 6 and len(words) % size == 4:
            word = bytes(BOX[byte] for byte in word)
        words.append(bytes(a ^ b for a, b in zip(word, words[-size])))
    return [b"".join(words[at:at + 4]) for at in range(0, len(words), 4)]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _decrypt(block: bytes, keys: list[bytes]) -> bytes:
    state = _xor(block, keys[-1])
    for number in range(len(keys) - 2, -1, -1):
        state = _xor(bytes(REVERSE[state[(at - 4 * (at % 4)) % 16]] for at in range(16)), keys[number])
        if number:
            state = b"".join(bytes((BY14[a] ^ BY11[b] ^ BY13[c] ^ BY9[d], BY9[a] ^ BY14[b] ^ BY11[c] ^ BY13[d], BY13[a] ^ BY9[b] ^ BY14[c] ^ BY11[d], BY11[a] ^ BY13[b] ^ BY9[c] ^ BY14[d]))
                             for a, b, c, d in (state[at:at + 4] for at in range(0, 16, 4)))
    return state


def _encrypt(block: bytes, keys: list[bytes]) -> bytes:
    state = _xor(block, keys[0])
    for number in range(1, len(keys)):
        state = bytes(BOX[state[(at + 4 * (at % 4)) % 16]] for at in range(16))
        if number < len(keys) - 1:
            state = b"".join(bytes((BY2[a] ^ BY3[b] ^ c ^ d, a ^ BY2[b] ^ BY3[c] ^ d, a ^ b ^ BY2[c] ^ BY3[d], BY3[a] ^ b ^ c ^ BY2[d]))
                             for a, b, c, d in (state[at:at + 4] for at in range(0, 16, 4)))
        state = _xor(state, keys[number])
    return state


def aes(data: bytes, key: bytes, mode: str, iv: bytes = bytes(16)) -> bytes:
    keys, blocks = _expand(key), [data[at:at + 16] for at in range(0, len(data), 16)]
    if mode == "ctr":
        start = int.from_bytes(iv, "big")
        return b"".join(_xor(block, _encrypt(((start + number) % (1 << 128)).to_bytes(16, "big"), keys)) for number, block in enumerate(blocks))
    plain = [_decrypt(block, keys) for block in blocks]
    return b"".join(plain) if mode == "ecb" else b"".join(_xor(block, previous) for block, previous in zip(plain, [iv, *blocks]))


def rc4(data: bytes, key: bytes) -> bytes:
    state, j = list(range(256)), 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) % 256
        state[i], state[j] = state[j], state[i]
    output, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        output.append(byte ^ state[(state[i] + state[j]) % 256])
    return bytes(output)


def forms(text: str, sizes: tuple) -> list[bytes]:
    """A key or IV as typed, and as hex when it is hex."""
    found = [text.encode()] if len(text.encode()) in sizes else []
    digits = text.lower().removeprefix("0x")
    if re.fullmatch(r"(?:[0-9a-f]{2})+", digits) and len(digits) // 2 in sizes:
        found.append(bytes.fromhex(digits))
    return found


def _readable(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return len(text) >= 4 and all(char.isprintable() or char in "\r\n\t" for char in text)


def attempts(data: bytes, keys, ivs):
    """Yield (method, content) for every way the given keys turn data into readable text."""
    if not 4 <= len(data) <= 65536:
        return
    for text in keys:
        for key in forms(text, (16, 24, 32)):
            ways = []
            if len(data) % 16 == 0:
                ways += [("aes-ecb", data, "ecb", bytes(16)), ("aes-cbc", data, "cbc", bytes(16))]
                ways += [("aes-cbc, IV in front", data[16:], "cbc", data[:16])] if len(data) > 16 else []
            for iv in (value for item in ivs for value in forms(item, (16,))):
                ways += [("aes-cbc with IV", data, "cbc", iv)] if len(data) % 16 == 0 else []
                ways.append(("aes-ctr with IV", data, "ctr", iv))
            for name, body, mode, iv in ways:
                plain = aes(body, key, mode, iv)
                last = plain[-1]
                if mode != "ctr" and 1 <= last <= 16 and plain.endswith(bytes([last]) * last):
                    plain = plain[:-last]
                if _readable(plain):
                    yield f"{name}, key {text}", plain
        for key in dict.fromkeys([text.encode(), *forms(text, tuple(range(1, 257)))]):
            if key and len(data) >= 8 and _readable(plain := rc4(data, key)):
                yield f"rc4, key {text}", plain
