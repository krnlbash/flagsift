"""Bounded encoding, public-parameter, and key-container triage."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from collections import Counter

from .files import FileInput, contains_private_key
from .jwk import inspect_jwk, looks_like_json, rsa_observations
from .report import Report
from .rsa import solve_rsa
from .runner import Runner


RSA_TITLE = "Bounded weak-RSA attempts"


def byte_statistics(data: bytes) -> dict:
    sample = data[:1048576]
    counts = Counter(sample)
    entropy = -sum((count / len(sample)) * math.log2(count / len(sample)) for count in counts.values()) if sample else 0.0
    return {"sample_offset": 0, "sample_bytes": len(sample), "total_bytes": len(data),
            "shannon_entropy_bits_per_byte": round(entropy, 5),
            "printable_ascii_fraction": round(sum(32 <= byte < 127 for byte in sample) / len(sample), 5) if sample else 0,
            "unique_byte_values": len(counts), "sample_truncated": len(sample) != len(data),
            "interpretation": "Descriptive statistics only; high entropy does not identify encryption, compression, or a cipher."}


def sampling_notes(stats: dict) -> list[str]:
    return ([f"Analyzed {stats['sample_bytes']} of {stats['total_bytes']} bytes; statistics cover the initial sample only."]
            if stats["sample_truncated"] else [])


def encoding_candidates(data: bytes) -> dict:
    sample = data[:65536]
    text = sample.decode("ascii", "replace")
    candidates = []
    candidates_seen = 0
    # One decoding layer. No execution, file creation, or recursive decompression.
    for match in re.finditer(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{8,}(?![A-Za-z0-9+/=_-])", text):
        token = match.group()
        if len(token) > 32768:
            continue
        variants = []
        if re.fullmatch(r"[0-9a-fA-F]+", token) and len(token) % 2 == 0:
            variants.append(("hex", bytes.fromhex(token)))
        if len(token) % 4 == 0:
            try:
                decoded = base64.b64decode(token, altchars=b"-_", validate=True)
                # Ensure canonical padding/unused bits, not merely permissive decoding.
                canonical = base64.b64encode(decoded).decode()
                if canonical == token.translate(str.maketrans("-_", "+/")):
                    variants.append(("base64", decoded))
            except (ValueError, binascii.Error):
                pass
        for encoding, decoded in variants:
            candidates_seen += 1
            if len(candidates) == 12:
                continue
            preview = ("[SUPPRESSED KEY/JSON CONTAINER]" if contains_private_key(decoded) or looks_like_json(decoded)
                       else decoded[:160].decode("utf-8", "replace"))
            candidates.append({"encoding": encoding, "source_offset": match.start(), "source_length": len(token),
                               "decoded_length": len(decoded), "decoded_sha256": hashlib.sha256(decoded).hexdigest(),
                               "decoded_preview": preview, "preview_truncated": len(decoded) > 160})
    return {"candidates": candidates, "candidates_seen": candidates_seen, "selection_limit": 12,
            "selection_truncated": candidates_seen > 12 or len(data) > len(sample),
            "sample_bytes": len(sample), "total_bytes": len(data), "sample_truncated": len(data) > len(sample),
            "note": "Encoding compatibility is not proof of intended encoding; unpadded base64 is not inferred."}


def encoding_selection_notes(encodings: dict) -> list[str]:
    if not encodings["selection_truncated"]:
        return []
    notes = [f"Kept {len(encodings['candidates'])} of {encodings['candidates_seen']} decoding candidates "
             f"found in the scanned sample (selection limit {encodings['selection_limit']})."]
    if encodings["sample_truncated"]:
        notes.append(f"Scanned {encodings['sample_bytes']} of {encodings['total_bytes']} bytes; candidates beyond this prefix are unknown.")
    return notes


PARAMETER_ALIASES = {"modulus": "n", "exponent": "e", "ct": "c", "cipher": "c", "ciphertext": "c"}


def rsa_parameters(data: bytes) -> dict:
    if len(data) > 1048576:
        return {"parameters": {}, "reason": "Text parameter parser limited to 1 MiB"}
    text = data.decode("utf-8", "replace")
    values = {}
    locations = {}
    duplicate_json_keys = []

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                duplicate_json_keys.append(key)
            result[key] = value
        return result

    try:
        parsed = json.loads(text, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        parsed = None
    if duplicate_json_keys:
        return {"parameters": {}, "reason": "Duplicate JSON keys are ambiguous; parameter analysis skipped",
                "duplicate_json_keys": duplicate_json_keys[:20]}
    if isinstance(parsed, dict):
        entries = [(key, parsed[key], f"$.{key}") for key in ("n", "e", "c") if key in parsed]
    else:
        entries = []
        for line_number, line in enumerate(text.splitlines(), 1):
            match = re.fullmatch(r"\s*([nec]|modulus|exponent|ct|cipher|ciphertext)\s*[:=]\s*(0x[0-9a-fA-F]+|[0-9]+)\s*", line, re.I)
            if match:
                label = match[1].lower()
                entries.append((PARAMETER_ALIASES.get(label, label), match[2].lower(), f"line {line_number}"))
    duplicates = []
    for key, value, location in entries:
        if key in values:
            duplicates.append(key)
            continue
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            continue
        representation = str(value)
        if len(representation) > 4096 or not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", representation):
            continue
        number = int(representation, 16 if representation.startswith("0x") else 10)
        # A 4096-character hex input can exceed Python's decimal conversion guard.
        if number.bit_length() > 13600:
            continue
        values[key] = number
        locations[key] = location
    findings = rsa_observations(values.get("n"), values.get("e"), values.get("c"))
    return {"parameters": {key: {"decimal": str(value), "bits": value.bit_length(), "source": locations[key]}
                           for key, value in values.items()}, "observations": findings,
            "duplicate_assignments_ignored": duplicates,
            "limits": "Only literal n/e/c in flat JSON or assignment lines; at most 4096 input characters and 13600 bits per integer. No eval, import or padding verification; K006 makes separate bounded attempts."}


def add_rsa_attempts(report: Report, params: dict, source: FileInput) -> None:
    values = {key: int(row["decimal"]) for key, row in params.get("parameters", {}).items()}
    status, data, notes = solve_rsa(values.get("n"), values.get("e"), values.get("c"), source.flag_names)
    report.add("K006", RSA_TITLE, status, data, refs=["E001"], notes=notes)


def collect_crypto(report: Report, source: FileInput, runner: Runner) -> None:
    stats = byte_statistics(source.data)
    report.add("K001", "Byte distribution", "partial" if stats["sample_truncated"] else "complete", stats,
               refs=["E001"], notes=sampling_notes(stats))
    if source.profile["format_hint"] in {"pcap", "pcapng"}:
        for check_id, title in (("K002", "Encoding candidates"), ("K003", "Literal RSA parameter checks"),
                                ("K004", "PEM public components or certificate metadata"),
                                ("K005", "JWK/JWKS public RSA parameters"), ("K006", RSA_TITLE)):
            report.add(check_id, title, "skipped", notes=[
                "Capture metadata-only export applies across category overrides; use --category forensics for capture structure."])
        return
    if source.profile["format_hint"] == "json":
        status, data, notes = inspect_jwk(source.data)
        report.add("K002", "Encoding candidates", "skipped", notes=[
            "JSON export guard: arbitrary encoded values and decoded previews are suppressed."])
        if status == "not_applicable":
            params = rsa_parameters(source.data)
            report.add("K003", "Literal RSA parameter checks", "complete" if params["parameters"] else
                       ("skipped" if "reason" in params else "no_match"), params, refs=["E001"])
            add_rsa_attempts(report, params, source)
        else:
            report.add("K006", RSA_TITLE, "skipped", notes=["JWK or unadmitted JSON: no key recovery is attempted."])
            report.add("K003", "Literal RSA parameter checks", "skipped", notes=[
                "JWK or unadmitted JSON: public parameter analysis is confined to K005."])
        report.add("K004", "PEM public components or certificate metadata", "skipped", notes=[
            "JSON export guard: no native key parser is invoked."])
        report.add("K005", "JWK/JWKS public RSA parameters", status, data, refs=["E001"], notes=notes)
        return
    report.add("K005", "JWK/JWKS public RSA parameters", "not_applicable", notes=[
        "Requires a local JSON object/array prefix or .json/.jwk/.jwks extension; encoded or embedded JWKs are not unpacked."])
    if source.profile["private_key_marker"]:
        report.add("K002", "Encoding candidates", "skipped", notes=["Private-key container: payload previews suppressed."])
        report.add("K003", "Literal RSA parameter checks", "skipped", notes=["Private-key container: only public-component export is attempted."])
        report.add("K006", RSA_TITLE, "skipped", notes=["Private-key container: no key recovery is attempted."])
    else:
        encodings = encoding_candidates(source.data)
        report.add("K002", "Encoding candidates", "partial" if encodings["selection_truncated"] else
                   ("complete" if encodings["candidates"] else "no_match"), encodings,
                   refs=["E001"], notes=encoding_selection_notes(encodings))
        params = rsa_parameters(source.data)
        report.add("K003", "Literal RSA parameter checks", "complete" if params["parameters"] else
                   ("skipped" if "reason" in params else "no_match"), params, refs=["E001"])
        add_rsa_attempts(report, params, source)
    data = source.data
    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in data or re.search(rb"Proc-Type:\s*4,ENCRYPTED", data, re.I):
        report.add("K004", "PEM public components or certificate metadata", "skipped",
                   notes=["Encrypted private-key container detected; no passphrase request or decryption attempt."])
        return
    if b"-----BEGIN CERTIFICATE-----" in data:
        args = ["openssl", "x509", "-in", str(source.path), "-noout", "-subject", "-issuer", "-dates", "-serial"]
    elif re.search(rb"-----BEGIN (?:RSA )?PUBLIC KEY-----", data) or source.profile["private_key_marker"]:
        args = ["openssl", "pkey", "-in", str(source.path), "-noout", "-text_pub", "-passin", "pass:"]
        if not source.profile["private_key_marker"]:
            args.append("-pubin")
    else:
        report.add("K004", "PEM public components or certificate metadata", "not_applicable",
                   notes=["Supported: PEM public/private keys and X.509 certificates. DER and OpenSSH containers are not inferred."])
        return
    result, ref = report.command(runner, args, source.workdir)
    report.add("K004", "PEM public components or certificate metadata", result.status,
               {"public_description": result.stdout}, refs=[ref],
               notes=["Public components only. No certificate trust validation. Encrypted keys are not unlocked or prompted for."])
