"""Bounded missing-path comparisons; similarity is a caution, never proof."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import quote, unquote, urlsplit

if TYPE_CHECKING:
    from .web import Response

MAX_BODY_BYTES = 65536
MAX_TOKENS = 8192
MIN_TOKENS = 32
MIN_SHINGLES = 16
SIMILARITY_PERCENT = 90
CONTROL_STATUSES = {200, 404, 410}


@dataclass
class Features:
    normalized: str
    tokens: int
    shingles: set[tuple[str, ...]]
    changes: dict[str, int]


def text_features(response: Response) -> Features:
    if len(response.body) > MAX_BODY_BYTES:
        raise ValueError("Body exceeds the 65536-byte comparison limit; no prefix-only verdict")
    try:
        text = response.body.decode("utf-8-sig", "strict")
    except UnicodeDecodeError as exc:
        raise ValueError("Body is not valid UTF-8 text; normalized comparison is unavailable") from exc
    changes = {}
    parsed = urlsplit(response.url)
    paths = {response.url, parsed.path, unquote(parsed.path), parsed.path.rsplit("/", 1)[-1]}
    variants = {variant for path in paths if path for variant in
                (path, html.escape(path, quote=True), quote(path, safe=""), path.replace("/", r"\/"))}
    for path in sorted(variants, key=lambda value: (-len(value), value)):
        # A short basename must not rewrite substrings inside unrelated words,
        # IDs or longer paths (for example a basename "1" inside "word150").
        text, count = re.subn(r"(?<![\w./%\-])" + re.escape(path) + r"(?![\w./%\-])", "[request-path]", text)
        if count:
            changes["request_reflections"] = changes.get("request_reflections", 0) + count
    patterns = (
        ("iso_timestamps", r"\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:?\d{2})?\b"),
        ("uuids", r"\b[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b"),
        ("long_hex", r"\b[0-9a-fA-F]{16,}\b"),
        ("decimal_ids", r"\b\d{6,20}\b"),
    )
    for name, pattern in patterns:
        text, count = re.subn(pattern, "[" + name + "]", text)
        if count:
            changes[name] = count
    text = re.sub(r"\s+", " ", text).strip()
    tokens = []
    for match in re.finditer(r"\w+|[^\w\s]", text):
        if len(tokens) >= MAX_TOKENS:
            raise ValueError("Body exceeds the 8192-token comparison limit; no prefix-only verdict")
        tokens.append(match.group())
    shingles = {tuple(tokens[index:index + 3]) for index in range(max(0, len(tokens) - 2))}
    return Features(text, len(tokens), shingles, changes)


def relationship(left: Response, right: Response, a: Features, b: Features) -> dict:
    if left.body == right.body:
        return {"relationship": "exact", "jaccard_percent": None}
    if a.normalized == b.normalized:
        return {"relationship": "normalized", "jaccard_percent": None}
    if min(a.tokens, b.tokens) < MIN_TOKENS or min(len(a.shingles), len(b.shingles)) < MIN_SHINGLES:
        return {"relationship": "different", "jaccard_percent": None}
    intersection = len(a.shingles & b.shingles)
    union = len(a.shingles | b.shingles)
    score = 100 * intersection // union
    return {"relationship": "similar" if score >= SIMILARITY_PERCENT else "different", "jaccard_percent": score}


def compare_missing_responses(response: Response, controls: list[Response]) -> dict:
    """Export methods/counts/references only; body features stay in memory."""
    result = {
        "algorithm": "bounded-text-v1", "status": "unavailable", "reason": "",
        "required_controls": 2, "controls_received": len(controls),
        "probe_evidence_ids": response.refs,
        "control_evidence_ids": [item.refs for item in controls],
        "control_http_statuses": [item.http_status for item in controls],
        "control_consistency": "unavailable", "matching_controls": [], "probe_comparisons": [],
        "limits": {"body_bytes": MAX_BODY_BYTES, "tokens": MAX_TOKENS, "shingle_width": 3,
                   "minimum_similarity_tokens": MIN_TOKENS, "minimum_unique_shingles": MIN_SHINGLES,
                   "similarity_threshold_percent": SIMILARITY_PERCENT},
    }
    if len(controls) != 2:
        result["reason"] = "Two missing-path controls are required"
        return result
    if controls[0].url == controls[1].url:
        result["reason"] = "Two distinct missing-path control URLs are required"
        return result
    samples = [response, *controls]
    if any(item.status != "complete" or item.http_status is None for item in samples):
        result["reason"] = "Probe or control response is incomplete, failed or unrequested"
        return result
    if any(item.http_status not in CONTROL_STATUSES for item in controls):
        result["reason"] = "Missing-path controls must return HTTP 200, 404 or 410; authentication, redirects and server errors are inconclusive"
        return result
    try:
        features = [text_features(item) for item in samples]
    except ValueError as exc:
        result.update(status="limited", reason=str(exc))
        return result
    result.update(status="complete", normalization_changes=[item.changes for item in features])
    same_metadata = (controls[0].http_status == controls[1].http_status and
                     controls[0].header("content-type").split(";", 1)[0].strip().lower() ==
                     controls[1].header("content-type").split(";", 1)[0].strip().lower())
    pair = relationship(controls[0], controls[1], features[1], features[2])
    result["control_consistency"] = pair["relationship"] if same_metadata else "metadata_mismatch"
    result["control_jaccard_percent"] = pair["jaccard_percent"]
    for index, control in enumerate(controls, start=1):
        comparison = relationship(response, control, features[0], features[index])
        result["probe_comparisons"].append({"control": index, **comparison})
        if comparison["relationship"] != "different":
            result["matching_controls"].append(index)
    if result["matching_controls"]:
        result["reason"] = "Probe resembles a missing-path response; possible fallback/soft 404"
    elif result["control_consistency"] in {"different", "metadata_mismatch"}:
        result["reason"] = "Missing-path controls are inconsistent; no stable baseline was established"
    else:
        result["reason"] = "Probe differs from two consistent missing-path controls; this alone does not establish exposure"
    return result
