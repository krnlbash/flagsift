"""Bounded, local attempts on deliberately weak textbook RSA values."""

from __future__ import annotations

import math
import time

from .flags import merge_flags, search_flags

MAX_BITS = 8192
TRIAL_LIMIT = 100000
FERMAT_STEPS = 50000
SMOOTH_BOUND = 30000
WRAP_LIMIT = 2000
TIME_LIMIT = 15.0


class _Deadline(Exception):
    pass


def integer_root(value: int, degree: int) -> int:
    """Largest r with r**degree <= value."""
    if value < 2:
        return value
    if degree == 2:
        return math.isqrt(value)
    high = 1 << (value.bit_length() + degree - 1) // degree
    while True:
        step = ((degree - 1) * high + value // high ** (degree - 1)) // degree
        if step >= high:
            return high
        high = step


def probable_prime(value: int) -> bool:
    if value < 2:
        return False
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if any(value % prime == 0 for prime in bases):
        return value in bases
    odd, twos = value - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for base in bases:
        x = pow(base, odd, value)
        if x in (1, value - 1):
            continue
        for _ in range(twos - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def _primes(limit: int):
    sieve = bytearray([1]) * (limit + 1)
    for number in range(2, math.isqrt(limit) + 1):
        if sieve[number]:
            sieve[number * number::number] = bytes(len(range(number * number, limit + 1, number)))
    return [number for number in range(2, limit + 1) if sieve[number]]


def _trial(n, check):
    for index, prime in enumerate(_primes(TRIAL_LIMIT)):
        if n % prime == 0 and n != prime:
            return prime
        if index % 512 == 0:
            check()
    return None


def _fermat(n, check):
    if n % 2 == 0:
        return None
    a = math.isqrt(n)
    a += a * a < n
    for step in range(FERMAT_STEPS):
        remainder = a * a - n
        root = math.isqrt(remainder)
        if root * root == remainder:
            return a - root if 1 < a - root < n else None
        a += 1
        if step % 256 == 0:
            check()
    return None


def _smooth(n, check):
    """Pollard p-1 with one fixed bound."""
    value = 2
    for index, prime in enumerate(_primes(SMOOTH_BOUND)):
        value = pow(value, prime ** int(math.log(SMOOTH_BOUND, prime)), n)
        if index % 64 == 0:
            check()
            factor = math.gcd(value - 1, n)
            if factor == n:
                return None
            if factor > 1:
                return factor
    factor = math.gcd(value - 1, n)
    return factor if 1 < factor < n else None


def _rho(n, check):
    for constant in (1, 3, 5):
        x = y = 2
        for step in range(400000):
            x = (x * x + constant) % n
            y = (y * y + constant) % n
            y = (y * y + constant) % n
            factor = math.gcd(x - y, n)
            if factor == n:
                break
            if factor > 1:
                return factor
            if step % 1024 == 0:
                check()
    return None


def _wiener(n, e, check):
    """Recover p from a small private exponent through continued fractions."""
    numerator, denominator = e % n, n
    k0, k1, d0, d1 = 0, 1, 1, 0
    count = 0
    while denominator:
        quotient, rest = divmod(numerator, denominator)
        numerator, denominator = denominator, rest
        k0, k1 = k1, quotient * k1 + k0
        d0, d1 = d1, quotient * d1 + d0
        if k1 and (e * d1 - 1) % k1 == 0:
            total = n - (e * d1 - 1) // k1 + 1
            square = total * total - 4 * n
            if square >= 0:
                root = math.isqrt(square)
                if root * root == square and (total + root) % 2 == 0 and 1 < (total - root) // 2 < n:
                    return (total - root) // 2
        count += 1
        if count % 64 == 0:
            check()
    return None


def _message(value: int, extra) -> dict:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    body = raw
    if raw[:1] == b"\x02" and b"\x00" in raw[9:]:
        body = raw[raw.index(b"\x00", 9) + 1:]  # PKCS#1 v1.5 encryption padding
    printable = bool(body) and all(32 <= byte < 127 or byte in b"\t\r\n" for byte in body)
    return {"bytes": len(raw), "text": body[:500].decode("ascii") if printable else None,
            "hex_preview": raw[:64].hex(), "truncated": len(body) > 500 if printable else len(raw) > 64,
            "padding_removed": body is not raw,
            "flags": [{**row, "method": "rsa" if row["method"] == "plain" else "rsa > " + row["method"]}
                      for row in search_flags(body, extra) if row["confidence"] == "strong"]}


def solve_rsa(n: int | None, e: int | None, c: int | None, extra=()) -> tuple[str, dict, list[str]]:
    if n is None or n < 6 or (e is not None and e < 1):
        return "not_applicable", {}, ["Requires a literal modulus n of at least 6 and, for decryption, e and c (see K003)."]
    if n.bit_length() > MAX_BITS:
        return "unsupported", {}, [f"Bounded RSA attempts are limited to {MAX_BITS}-bit moduli."]
    started, tried, notes = time.monotonic(), [], []

    def check():
        if time.monotonic() - started > TIME_LIMIT:
            raise _Deadline

    factor = method = message = None
    if c is not None and c >= n:
        notes.append("c is not below n; values may be mislabeled.")
    try:
        if e is not None and c is not None and 2 <= e <= 17:
            tried.append("small-exponent root")
            for wraps in range(WRAP_LIMIT):
                root = integer_root(c + wraps * n, e)
                if root > 1 and root ** e == c + wraps * n:
                    message, method = root, f"small-exponent root (k={wraps})"
                    break
                if wraps % 64 == 0:
                    check()
        if message is None and probable_prime(n):
            method = "prime modulus"
        elif message is None:
            attempts = [("trial division", _trial)]
            if n.bit_length() <= 80:
                attempts.append(("Pollard rho", _rho))
            attempts.append(("Fermat close primes", _fermat))
            if e is not None and e.bit_length() * 2 > n.bit_length():
                attempts.append(("Wiener small private exponent", lambda n, check: _wiener(n, e, check)))
            attempts.append(("Pollard p-1", _smooth))
            for name, attempt in attempts:
                tried.append(name)
                factor = attempt(n, check)
                if factor:
                    method = name
                    break
    except _Deadline:
        notes.append(f"Stopped at the {TIME_LIMIT:g}-second limit; later attempts were not completed.")
    factors, phi = [], n - 1 if method == "prime modulus" else None
    if factor:
        factors = sorted((factor, n // factor))
        if all(probable_prime(value) for value in factors):
            p, q = factors
            phi = p * (p - 1) if p == q else (p - 1) * (q - 1)
        else:
            notes.append("At least one recovered factor is composite; decryption was not attempted.")
    if message is None and phi and e is not None and c is not None:
        if math.gcd(e, phi) == 1:
            message = pow(c, pow(e, -1, phi), n)
        else:
            notes.append("e has no inverse for the recovered factors; decryption was not attempted.")
    plaintext = _message(message, extra) if message is not None else None
    flags, _ = merge_flags(plaintext.pop("flags")) if plaintext else ([], 0)
    data = {"modulus_bits": n.bit_length(), "attempted": tried, "method": method,
            "factors": [str(value) for value in factors], "plaintext": plaintext, "flags": flags,
            "limit": "Fixed-bound local attempts for textbook CTF weaknesses. No match does not show a modulus is strong. "
                     "Padding and plaintext meaning are unverified."}
    if method:
        return "complete", data, notes
    return "partial" if notes and "Stopped" in notes[-1] else "no_match", data, notes
