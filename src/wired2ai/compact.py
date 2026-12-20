"""Bounded field projections of admitted report claims; no collection or inference."""

from __future__ import annotations

import json
import re

from .report import fence, sanitize

POLICY = "compact-fields-0.1"
MAX_COMPACT_BYTES = 4096  # Includes the dynamic Markdown fence.
MAX_VALUE_BYTES = 512    # Complete sanitized scalar, encoded as JSON.
MAX_NOTES = 4
MAX_MESSAGES = 4
MAX_KEYS = 3
MAX_REFS = 8
MISSING = object()


def value_count(value) -> int:
    """Count scalar values and empty containers, not object member names."""
    stack, count = [value], 0
    while stack:
        item = stack.pop()
        if isinstance(item, dict) and item:
            stack.extend(item.values())
        elif isinstance(item, list) and item:
            stack.extend(item)
        else:
            count += 1
    return count


def _get(value, parts):
    for part in parts:
        if isinstance(part, int):
            if not isinstance(value, list) or not 0 <= part < len(value):
                return MISSING
            value = value[part]
        else:
            if not isinstance(value, dict) or part not in value:
                return MISSING
            value = value[part]
    return value


def _uint(value):
    return type(value) is int and value >= 0


def _text(value):
    return isinstance(value, str)


def _flag(value):
    return type(value) is bool


def _optional_uint(value):
    return value is None or _uint(value)


def _decimal(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]+", value) is not None


def _pointer(index: int, parts: tuple) -> str:
    return f"/checks/{index}/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _key_band(row) -> int:
    if not isinstance(row, dict):
        return 0
    if row.get("status") in ("failed", "unsupported"):
        return 0
    messages = row.get("observations")
    if isinstance(messages, list) and any(isinstance(s, str) and s.strip() for s in messages):
        return 1
    return 2


def compact_check(check: dict, index: int, budget: int) -> tuple[str, dict] | None:
    """Project PNG F002 or public JWK K005; None means use the standard renderer.

    Input must have passed report admission. An empty returned string means the
    compact envelope did not fit; its metadata records zero rendered values.
    """
    data = check["data"]
    if check["status"] not in ("complete", "partial"):
        return None
    if check["id"] == "F002" and type(data.get("iend_reached")) is bool and isinstance(data.get("chunks"), list):
        profile = "png-fields-0.1"
    elif check["id"] == "K005" and data.get("format") in ("jwk", "jwks") and isinstance(data.get("keys"), list):
        profile = "jwk-fields-0.1"
    else:
        return None
    budget = min(budget, MAX_COMPACT_BYTES)
    candidates, missing_or_invalid = [], 0

    def add(parts, predicate):
        nonlocal missing_or_invalid
        value = _get(check, parts)
        if value is MISSING or not predicate(value):
            missing_or_invalid += 1
        else:
            candidates.append((parts, value))

    def messages(parts, limit=MAX_MESSAGES):
        nonlocal missing_or_invalid
        values = _get(check, parts)
        if not isinstance(values, list):
            missing_or_invalid += 1
            return
        for i in range(min(len(values), limit)):
            add((*parts, i), _text)

    # Check limitations come first. Long notes are omitted whole, never silently
    # presented as complete truncated text. Counts disclose every missing note.
    messages(("notes",), MAX_NOTES)
    attempted_keys = []
    if profile == "png-fields-0.1":
        add(("data", "limit"), _text)
        for name, predicate in (("trailing_bytes", _optional_uint), ("trailing_offset", _optional_uint),
                                ("iend_reached", _flag)):
            add(("data", name), predicate)
        messages(("data", "anomalies"))
        for name, predicate in (("anomalies_seen", _uint), ("chunks_seen", _uint),
                                ("scan_limited", _flag), ("selection_truncated", _flag)):
            add(("data", name), predicate)
        for name in ("width", "height", "bit_depth", "colour_type"):
            add(("data", "dimensions", name), _uint)
    else:
        for name, predicate in (("format", _text), ("key_count", _optional_uint), ("keys_inspected", _uint),
                                ("rsa_keys_exported", _uint), ("selection_truncated", _flag)):
            add(("data", name), predicate)
        keys = data["keys"]
        for name in ("keys", "json_bytes", "public_integer_bits"):
            add(("data", "limits", name), _uint)
        attempted_keys = sorted(range(len(keys)), key=lambda i: _key_band(keys[i]))[:MAX_KEYS]
        for i in attempted_keys:
            base = ("data", "keys", i)
            for name in ("source", "status", "key_type"):
                add((*base, name), _text)
            messages((*base, "notes"), 2)
            messages((*base, "observations"))
            # Only named public n/e members. Private/unknown members never enter
            # the projection, even in an edited report that passed the envelope.
            for parameter in ("n", "e"):
                for field, predicate in (("decimal", _decimal), ("bits", _uint), ("source", _text)):
                    add((*base, "parameters", parameter, field), predicate)
        for status in ("complete", "failed", "unsupported"):
            add(("data", "entry_status_counts", status), _uint)

    eligible, oversized = [], 0
    for parts, raw in candidates:
        safe = sanitize(raw)
        if len(json.dumps(safe, ensure_ascii=False).encode("utf-8")) > MAX_VALUE_BYTES:
            oversized += 1
            continue
        entry = {"source_pointer": _pointer(index, parts), "value": safe}
        if safe != raw:
            entry["sanitized"] = True
        eligible.append((parts, entry))

    retained = []
    total_values = value_count(data)
    total_notes = len(check["notes"])
    total_refs = len(check["evidence_ids"])

    def state(rendered: bool):
        rows = retained if rendered else []
        fields = [entry for parts, entry in rows if parts[0] == "data"]
        notes = [entry for parts, entry in rows if parts[0] == "notes"]
        refs = check["evidence_ids"][:MAX_REFS] if rendered else []
        coverage = {"source_data_values": total_values, "retained_data_values": len(fields),
                    "omitted_data_values": total_values - len(fields),
                    "source_notes": total_notes, "retained_notes": len(notes), "omitted_notes": total_notes - len(notes),
                    "source_evidence_ids": total_refs, "retained_evidence_ids": len(refs),
                    "omitted_evidence_ids": total_refs - len(refs)}
        selection = {"candidate_values": len(candidates), "omitted_oversized_values": oversized,
                     "omitted_budget_values": len(eligible) - len(rows),
                     "profile_paths_missing_or_invalid": missing_or_invalid}
        if profile == "jwk-fields-0.1":
            visible_keys = sorted({parts[2] for parts, _ in rows if parts[:2] == ("data", "keys")})
            selection.update(source_key_rows=len(data["keys"]), attempted_key_indices=attempted_keys,
                             key_indices_with_fields=visible_keys, key_rows_without_fields=len(data["keys"]) - len(visible_keys))
        document = {"id": check["id"], "status": check["status"], "profile": profile,
                    "source_check_pointer": f"/checks/{index}", "evidence_ids": refs,
                    "notes": notes, "fields": fields, "coverage": coverage, "selection": selection,
                    "scope": "Selected unverified source fields; counts refer to imported JSON, not the original artifact. Consult the original report for omitted detail."}
        metadata = {"profile": profile, "rendered": rendered, "source_check_pointer": f"/checks/{index}",
                    "field_pointers": [e["source_pointer"] for e in fields],
                    "note_pointers": [e["source_pointer"] for e in notes],
                    "sanitized_value_pointers": [e["source_pointer"] for _, e in rows if e.get("sanitized")],
                    "coverage": coverage, "selection": selection}
        return fence(json.dumps(document, indent=2, ensure_ascii=False), "json"), metadata

    text, metadata = state(True)
    if len(text.encode()) > budget:
        metadata = state(False)[1]
        metadata["reason"] = "insufficient_compact_budget"
        return "", metadata
    for candidate in eligible:
        retained.append(candidate)
        attempt, _ = state(True)
        if len(attempt.encode()) > budget:
            retained.pop()
    return state(True)
