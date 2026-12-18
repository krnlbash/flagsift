"""Bounded local JWK/JWKS inspection. Only RSA public integers leave this module."""

from __future__ import annotations

import base64
import binascii
import json
import math
import re

MAX_JSON_BYTES = 262144
MAX_DEPTH = 16
MAX_DELIMITERS = 8192
MAX_STRING_CHARS = 32768
MAX_KEYS = 16
MAX_INTEGER_BYTES = 1024
SECRET_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
EXPORT_NOTE = ("Only RSA public n/e are exported. Private/symmetric values, metadata values and unknown "
               "members are omitted. No URL fetch, key loading, signature verification or trust validation.")


class JSONLimit(ValueError):
    """An input exceeds this collector's documented scope."""


class JSONRejected(ValueError):
    """A fixed diagnostic that never includes a target-provided value."""


def looks_like_json(data: bytes) -> bool:
    # This is an export gate, not format validation. Malformed containers stay gated.
    if re.match(rb"(?:\xef\xbb\xbf)?[ \r\n\t]*[\{\[]", data):
        return True
    if data.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        return True  # unsupported UTF-16/32 must not fall through to raw strings
    prefix = data[:512]
    return b"\x00" in prefix and prefix.replace(b"\x00", b"").lstrip(b" \r\n\t").startswith((b"{", b"["))


def _preflight(text: str) -> None:
    depth = delimiters = string_chars = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if not escaped and char == '"':
                quoted = False
                continue
            string_chars += 1
            if string_chars > MAX_STRING_CHARS:
                raise JSONLimit(f"JSON string exceeds {MAX_STRING_CHARS} source characters")
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
        elif char == '"':
            quoted, string_chars = True, 0
        elif char in "{}[]:,":
            delimiters += 1
            if delimiters > MAX_DELIMITERS:
                raise JSONLimit(f"JSON exceeds {MAX_DELIMITERS} structural delimiters")
            if char in "{[":
                depth += 1
                if depth > MAX_DEPTH:
                    raise JSONLimit(f"JSON nesting exceeds {MAX_DEPTH} containers")
            elif char in "}]":
                depth -= 1
    # JSON grammar and balanced delimiters are checked by json.loads, below.


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            # Never echo a member name or raw decoder exception: either may contain secrets.
            raise JSONRejected("Duplicate JSON member names; entire document rejected")
        result[key] = value
    return result


def _integer(text: str) -> int:
    # Preserve the existing literal-RSA decimal intake, with an explicit conversion bound.
    if len(text.lstrip("-")) > 4096:
        raise JSONLimit("JSON integer exceeds 4096 decimal digits")
    return int(text)


def _constant(_text: str):
    raise JSONRejected("Non-finite JSON constants are not accepted; entire document rejected")


def public_uint(value) -> int:
    """Decode a canonical, minimally encoded RFC 7518 Base64urlUInt."""
    if not isinstance(value, str) or not value:
        raise ValueError("requires a nonempty base64url string")
    if len(value) > (MAX_INTEGER_BYTES * 8 + 5) // 6:
        raise JSONLimit(f"public integer exceeds {MAX_INTEGER_BYTES * 8} bits")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("requires unpadded base64url without whitespace")
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("invalid base64url length") from None
    if base64.urlsafe_b64encode(decoded).decode().rstrip("=") != value:
        raise ValueError("noncanonical base64url unused bits")
    if len(decoded) > MAX_INTEGER_BYTES:
        raise JSONLimit(f"public integer exceeds {MAX_INTEGER_BYTES * 8} bits")
    if len(decoded) > 1 and decoded[0] == 0:
        raise ValueError("integer has a redundant leading zero octet")
    return int.from_bytes(decoded, "big")


def rsa_observations(n: int | None, e: int | None, c: int | None = None) -> list[str]:
    findings = []
    if n is not None:
        if n <= 1:
            findings.append("n is not a valid positive RSA modulus greater than 1")
        else:
            if n % 2 == 0:
                findings.append("n is even; divisibility by 2 observed")
            if math.isqrt(n) ** 2 == n:
                findings.append("n is a perfect square")
            if e is not None:
                if e <= 1 or e >= n:
                    findings.append("e is outside the conventional 1 < e < n range")
                divisor = math.gcd(e, n)
                if 1 < divisor < n:
                    findings.append(f"gcd(e, n) reveals a nontrivial divisor: {divisor}")
            if c is not None and c >= n:
                findings.append("c is outside the usual ciphertext representative range 0 <= c < n")
    if e is not None and e in {3, 5, 7}:
        findings.append("Small public exponent observed; exploitation depends on padding and message conditions")
    return findings


def _inspect_key(key, source: str) -> dict:
    row = {"source": source, "status": "failed", "parameters": {}, "observations": [], "notes": []}
    if not isinstance(key, dict):
        row["notes"] = ["Key entry must be a JSON object"]
        return row
    row["secret_fields_present"] = [name for name in SECRET_FIELDS if name in key]
    row["other_members_omitted"] = len(set(key) - {"kty", "n", "e", *SECRET_FIELDS})
    kty = key.get("kty")
    if not isinstance(kty, str) or not kty:
        row["notes"] = ["kty must be a nonempty string"]
        return row
    row["key_type"] = kty if kty in {"RSA", "EC", "OKP", "oct"} else "unrecognized"
    if kty != "RSA":
        row["status"] = "unsupported"
        row["notes"] = ["Only RSA public parameters are supported; no values exported for this key type"]
        return row
    values = {}
    for name in ("n", "e"):
        try:
            values[name] = public_uint(key.get(name))
        except JSONLimit as exc:
            row["status"] = "unsupported"
            row["notes"] = [f"{source}.{name}: {exc}"]
            return row
        except ValueError as exc:
            row["notes"] = [f"{source}.{name}: {exc}"]
            return row
    row["parameters"] = {name: {"decimal": str(value), "bits": value.bit_length(),
                                "source": f"{source}.{name}"} for name, value in values.items()}
    row["observations"] = rsa_observations(values["n"], values["e"])
    row["status"] = "complete"
    return row


def inspect_jwk(data: bytes) -> tuple[str, dict, list[str]]:
    """Inspect a JSON container without exposing raw JSON or arbitrary member names."""
    result = {"format": "json", "keys": [], "key_count": None, "keys_inspected": 0,
              "rsa_keys_exported": 0, "selection_truncated": False,
              "limits": {"json_bytes": MAX_JSON_BYTES, "nesting": MAX_DEPTH,
                         "structural_delimiters": MAX_DELIMITERS, "string_source_characters": MAX_STRING_CHARS,
                         "keys": MAX_KEYS, "public_integer_bits": MAX_INTEGER_BYTES * 8}}
    if len(data) > MAX_JSON_BYTES:
        return "unsupported", result, [f"JSON exceeds {MAX_JSON_BYTES} bytes; no prefix parsing or raw export", EXPORT_NOTE]
    if data.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff")):
        return "unsupported", result, ["JWK intake requires UTF-8 JSON; UTF-16/32 is not supported", EXPORT_NOTE]
    try:
        text = data.decode("utf-8-sig", "strict")
        _preflight(text)
        parsed = json.loads(text, object_pairs_hook=_unique_object, parse_int=_integer,
                            parse_float=lambda _value: None, parse_constant=_constant)
    except JSONLimit as exc:
        return "unsupported", result, [str(exc) + "; entire document omitted", EXPORT_NOTE]
    except JSONRejected as exc:
        return "failed", result, [str(exc), EXPORT_NOTE]
    except UnicodeDecodeError:
        return "failed", result, ["Invalid UTF-8 encoding; entire document rejected", EXPORT_NOTE]
    except json.JSONDecodeError as exc:
        return "failed", result, [f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}; entire document rejected", EXPORT_NOTE]
    except (ValueError, RecursionError):
        return "unsupported", result, ["JSON decoder conversion or recursion limit; entire document omitted", EXPORT_NOTE]
    if not isinstance(parsed, dict):
        return "unsupported", result, ["Expected a top-level JWK object or a JWKS object containing a keys array", EXPORT_NOTE]
    if "kty" not in parsed and "keys" not in parsed:
        return "not_applicable", result, ["No top-level kty or keys member; literal RSA intake remains separate", EXPORT_NOTE]
    if "keys" in parsed:
        result["format"] = "jwks"
        if "kty" in parsed or not isinstance(parsed["keys"], list):
            return "failed", result, ["Ambiguous key/set object or keys is not an array; no public parameters exported", EXPORT_NOTE]
        keys = parsed["keys"]
        paths = [f"$.keys[{i}]" for i in range(min(len(keys), MAX_KEYS))]
    else:
        result["format"] = "jwk"
        keys, paths = [parsed], ["$"]
    result["key_count"] = len(keys)
    result["selection_truncated"] = len(keys) > MAX_KEYS
    result["keys"] = [_inspect_key(key, path) for key, path in zip(keys[:MAX_KEYS], paths)]
    result["keys_inspected"] = len(result["keys"])
    result["rsa_keys_exported"] = sum(key["status"] == "complete" for key in result["keys"])
    counts = {status: sum(key["status"] == status for key in result["keys"])
              for status in ("complete", "failed", "unsupported")}
    result["entry_status_counts"] = counts
    notes = [EXPORT_NOTE]
    if result["selection_truncated"]:
        notes.append(f"Inspected {result['keys_inspected']} of {len(keys)} keys; remaining entries were not analyzed")
    incomplete = counts["failed"] + counts["unsupported"]
    if incomplete:
        notes.append(f"Of {result['keys_inspected']} inspected keys: {counts['complete']} public RSA exports, "
                     f"{counts['failed']} invalid and {counts['unsupported']} unsupported; see per-key notes")
    if result["selection_truncated"] or (incomplete and len(set(key["status"] for key in result["keys"])) > 1):
        status = "partial"
    elif not keys:
        status = "no_match"
    else:
        status = result["keys"][0]["status"]
    return status, result, notes
