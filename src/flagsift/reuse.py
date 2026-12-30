"""Bounded, offline admission and rendering of untrusted report.json files."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .compact import POLICY as COMPACT_POLICY, compact_check
from .files import snapshot_input
from .priority import order_checks
from .report import STATUSES, clean_text, fence, private_write, sanitize

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_DEPTH = 32
MAX_NODES = 100000
MAX_STRING_CHARS = 1048576
MAX_CHECKS = 128
MAX_EVIDENCE = 1024
MAX_DETAIL_BYTES = 6000
SUPPORTED_VERSIONS = {"0.1.0a1", "0.1.0a2", "0.2.0a1", "0.2.0a2", "0.2.0a3",
                      "0.3.0a1", "0.3.0a2", "0.3.0a3", "0.4.0a1", "0.4.0a2", "0.4.0a3", "0.4.0a4", "0.4.0a5", "0.4.0a6", "0.4.0a7", "0.5.0a1", "0.6.0a1", "0.7.0a1", "0.8.0a1", "0.9.0a1", "0.9.0a2", "0.10.0a1", "0.11.0a1", "0.12.0b1", "0.13.0b1", "0.14.0b1", "0.15.0b1"}
# Reports saved before the 0.5.0a1 rename carry the old tool name.
PRODUCERS = {"flagsift", "wired2ai"}
CATEGORY_PREFIX = {"web": "W", "pwn": "P", "re": "R", "crypto": "K", "forensics": "F"}
ENVELOPE = {"schema_version", "tool", "category", "started_at", "target", "limits", "checks", "evidence", "handling"}
CHECK_FIELDS = {"id", "title", "status", "data", "evidence_ids", "notes"}
REF_FIELDS = {"evidence_id", "evidence_ids", "evidence_ref", "tls_trust_ref",
              "probe_evidence_ids", "control_evidence_ids"}
BOUNDARIES = [
    "Structural and reference validation only; authenticity, observation truth and collector completeness are unverified.",
    "Only the supplied JSON is read; source artifacts, URLs and sibling evidence files are not opened or compared.",
    "Recorded limits and versions are claims by the source report, not independently verified execution evidence.",
]


class ReuseError(ValueError):
    def __init__(self, message: str, status: str = "invalid"):
        super().__init__(message)
        self.status = status


@dataclass
class LoadedReport:
    document: dict
    sha256: str
    size_bytes: int


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ReuseError(message)


def _preflight(text: str) -> None:
    depth = delimiters = length = 0
    quoted = escaped = False
    for char in text:
        if quoted:
            if not escaped and char == '"':
                quoted = False
                continue
            length += 1
            if length > MAX_STRING_CHARS:
                raise ReuseError("JSON string exceeds the source-character limit", "unsupported")
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
        elif char == '"':
            quoted, length = True, 0
        elif char in "{}[]:,":
            delimiters += 1
            if delimiters > MAX_NODES:
                raise ReuseError("JSON structural delimiter limit exceeded", "unsupported")
            if char in "{[":
                depth += 1
                if depth > MAX_DEPTH:
                    raise ReuseError("JSON nesting limit exceeded", "unsupported")
            elif char in "}]":
                depth -= 1


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "Duplicate JSON member names; entire report rejected")
        result[key] = value
    return result


def _integer(text: str) -> int:
    if len(text.lstrip("-")) > 128:
        raise ReuseError("JSON numeric literal exceeds 128 digits", "unsupported")
    return int(text)


def _float(text: str) -> float:
    value = float(text)
    _require(math.isfinite(value), "Non-finite JSON numbers are not accepted")
    return value


def _constant(_text: str):
    raise ReuseError("Non-finite JSON constants are not accepted")


def _walk(value):
    stack = [value]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise ReuseError("JSON value/member-name limit exceeded", "unsupported")
        if isinstance(item, str):
            _require(not any(0xd800 <= ord(c) <= 0xdfff for c in item), "Unpaired Unicode surrogate in JSON")
        elif isinstance(item, dict):
            names = [clean_text(key) for key in item]
            _require(len(names) == len(set(names)), "JSON member names collide after control-character escaping")
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        yield item


def _string(value, maximum: int = MAX_STRING_CHARS) -> bool:
    return isinstance(value, str) and len(value) <= maximum


def _int(value, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _evidence_id(value) -> bool:
    return _string(value, 32) and re.fullmatch(r"E[0-9]{3,}", value) is not None


def _refs(value, evidence: dict, allowed: set | None = None, nullable: bool = False) -> None:
    if value is None and nullable:
        return
    if isinstance(value, list):
        for child in value:
            _refs(child, evidence, allowed)
        return
    _require(_evidence_id(value) and value in evidence, "Missing or malformed evidence reference")
    if allowed is not None:
        _require(value in allowed, "Embedded reference is absent from the check's evidence_ids")


def _embedded_refs(value, evidence: dict, allowed: set | None = None) -> None:
    # Values are already bounded and have no cyclic objects (loaded strictly from JSON).
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for name, child in item.items():
                if name in REF_FIELDS:
                    if name == "control_evidence_ids":
                        _require(isinstance(child, list) and all(isinstance(group, list) and all(_evidence_id(r) for r in group)
                                                                  for group in child), "Invalid control evidence reference groups")
                    elif name in {"evidence_ids", "probe_evidence_ids"}:
                        _require(isinstance(child, list) and all(_evidence_id(r) for r in child), "Invalid embedded evidence reference list")
                    else:
                        _require(_evidence_id(child) or (name == "tls_trust_ref" and child is None), "Invalid embedded evidence reference")
                    _refs(child, evidence, allowed, nullable=name == "tls_trust_ref")
                    if name == "tls_trust_ref" and child is not None:
                        _require(evidence[child]["kind"] == "tls_trust_configuration",
                                 "TLS reference does not identify trust configuration")
                else:
                    stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def validate_document(report: dict) -> None:
    """Validate the supported envelope and selected cross-field contracts, not every collector payload."""
    _require(isinstance(report, dict) and set(report) == ENVELOPE, "Report envelope fields are missing or unexpected")
    if report["schema_version"] != "0.1":
        raise ReuseError("Unsupported report schema_version; expected 0.1", "unsupported")
    tool = report["tool"]
    _require(isinstance(tool, dict) and set(tool) == {"name", "version"} and _string(tool["name"], 32) and tool["name"] in PRODUCERS,
             "Invalid report tool identity")
    if not _string(tool["version"], 32) or tool["version"] not in SUPPORTED_VERSIONS:
        raise ReuseError("Unsupported producer version; use a compatible flagsift reader", "unsupported")
    category = report["category"]
    _require(_string(category, 16) and category in CATEGORY_PREFIX, "Invalid report category")
    started = report["started_at"]
    _require(_string(started, 64) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", started) is not None,
             "started_at must be a timezone-qualified timestamp")
    if not started.endswith("Z"):
        _require(int(started[-5:-3]) <= 23 and int(started[-2:]) <= 59, "Invalid started_at timezone offset")
    try:
        datetime.fromisoformat(started.replace("Z", "+00:00"))
    except ValueError:
        raise ReuseError("Invalid started_at calendar timestamp") from None
    for field in ("target", "limits", "handling"):
        _require(isinstance(report[field], dict), f"{field} must be an object")
    limits, target = report["limits"], report["target"]
    timeout = limits.get("timeout_seconds_per_process")
    _require(type(timeout) in (int, float) and math.isfinite(timeout) and 0.1 <= timeout <= 60, "Invalid recorded process timeout")
    for name, low, high in (("output_bytes_per_command", 16384, 1048576), ("markdown_bytes", 8192, 262144)):
        _require(_int(limits.get(name), low, high), f"Invalid recorded {name}")
    _require(limits.get("target_execution") is False, "Report must declare target_execution false")
    _require(_string(limits.get("isolation")), "Missing recorded isolation description")
    checks, records = report["checks"], report["evidence"]
    _require(isinstance(checks, list) and len(checks) <= MAX_CHECKS, "Invalid checks array or check count limit exceeded")
    _require(isinstance(records, list) and len(records) <= MAX_EVIDENCE, "Invalid evidence array or evidence count limit exceeded")
    evidence = {}
    for record in records:
        _require(isinstance(record, dict), "Evidence entry must be an object")
        identifier, kind = record.get("id"), record.get("kind")
        _require(_evidence_id(identifier) and identifier not in evidence, "Malformed or duplicate evidence ID")
        _require(_string(kind, 80) and bool(kind), "Evidence kind must be a nonempty string")
        if "status" in record:
            _require(_string(record["status"], 32) and record["status"] in STATUSES, "Invalid evidence status")
        evidence[identifier] = record
    seen = set()
    for check in checks:
        _require(isinstance(check, dict) and set(check) == CHECK_FIELDS, "Check fields are missing or unexpected")
        identifier = check["id"]
        _require(_string(identifier, 4) and re.fullmatch(r"[CPRKFW][0-9]{3}", identifier) is not None,
                 "Malformed check ID")
        _require(identifier not in seen, "Duplicate check ID")
        _require(identifier[0] in ({"W"} if category == "web" else {"C", CATEGORY_PREFIX[category]}),
                 "Check ID prefix conflicts with report category")
        seen.add(identifier)
        _require(_string(check["title"], 4096), "Invalid check title")
        _require(_string(check["status"], 32) and check["status"] in STATUSES, "Invalid check status")
        _require(isinstance(check["data"], dict), "Check data must be an object")
        _require(isinstance(check["notes"], list) and len(check["notes"]) <= 128 and all(_string(n) for n in check["notes"]),
                 "Invalid check notes")
        refs = check["evidence_ids"]
        _require(isinstance(refs, list) and len(refs) <= MAX_EVIDENCE and all(_evidence_id(r) for r in refs),
                 "Invalid check evidence_ids")
        _require(len(refs) == len(set(refs)), "Repeated evidence ID within a check")
        _refs(refs, evidence)
        _embedded_refs(check["data"], evidence, set(refs))
    _embedded_refs(target, evidence)
    for record in records:
        _embedded_refs(record, evidence)
        trust = record.get("tls_trust_ref")
        if trust is not None:
            _require(evidence[trust]["kind"] == "tls_trust_configuration", "TLS reference does not identify trust configuration")
    tls = target.get("tls")
    if isinstance(tls, dict) and "evidence_ref" in tls:
        _require(evidence[tls["evidence_ref"]]["kind"] == "tls_trust_configuration", "Target TLS reference has the wrong evidence kind")
    if category == "web":
        _require(target.get("kind") == "url" and _string(target.get("url"), 8192), "Web target must contain a URL string")
        _require(_int(limits.get("max_http_requests"), 1, 20), "Invalid recorded HTTP request limit")
        requests = sum(item["kind"] == "http_response" for item in records)
        _require(requests <= limits["max_http_requests"], "HTTP evidence exceeds the recorded request budget")
        if "http_requests_made" in limits:
            _require(_int(limits["http_requests_made"], 0, 20) and limits["http_requests_made"] == requests,
                     "Recorded HTTP count differs from the HTTP evidence count")
    else:
        _require(_int(limits.get("max_file_bytes"), 1048576, 268435456), "Invalid recorded file size limit")
        _require(target.get("kind") == "file" and _string(target.get("name"), 4096), "File target identity is missing")
        _require(_string(target.get("sha256"), 64) and re.fullmatch(r"[0-9a-f]{64}", target["sha256"]) is not None,
                 "File target SHA-256 must be 64 lowercase hexadecimal characters")
        _require(_int(target.get("size_bytes"), 0, limits["max_file_bytes"]), "Target size exceeds its recorded file limit")
        snapshots = [item for item in records if item["kind"] == "file_snapshot"]
        _require(len(snapshots) == 1, "File report must contain exactly one snapshot identity")
        snapshot = snapshots[0]
        _require(snapshot.get("sha256") == target["sha256"] and type(snapshot.get("size_bytes")) is int
                 and snapshot["size_bytes"] == target["size_bytes"], "Snapshot identity differs from the target identity")
        identity = next((check for check in checks if check["id"] == "C001"), None)
        _require(identity is not None and snapshot["id"] in identity["evidence_ids"], "C001 must reference the snapshot identity")
        _require(identity["data"].get("sha256") == target["sha256"] and type(identity["data"].get("size_bytes")) is int
                 and identity["data"]["size_bytes"] == target["size_bytes"], "C001 identity differs from the target identity")


class JSONNumber(str):
    """A comparison-only JSON number token, distinct from a JSON string."""


def _literal_integer(text: str) -> JSONNumber:
    _integer(text)
    return JSONNumber(text)


def _literal_float(text: str) -> JSONNumber:
    if len(text) > 128:
        raise ReuseError("JSON floating-point token exceeds 128 characters", "unsupported")
    _float(text)
    return JSONNumber(text)


def decode_json(data: bytes, *, literal_numbers: bool = False):
    """Bounded JSON admission, optionally preserving exact number spelling.

    Literal-number trees are comparison-only and must not be serialized as reports.
    """
    if len(data) > MAX_REPORT_BYTES:
        raise ReuseError("Report exceeds the 8 MiB input limit", "unsupported")
    try:
        text = data.decode("utf-8-sig", "strict")
        _preflight(text)
        document = json.loads(text, object_pairs_hook=_unique,
                              parse_int=_literal_integer if literal_numbers else _integer,
                              parse_float=_literal_float if literal_numbers else _float,
                              parse_constant=_constant)
    except ReuseError:
        raise
    except UnicodeDecodeError:
        raise ReuseError("Report is not UTF-8 JSON") from None
    except json.JSONDecodeError as exc:
        raise ReuseError(f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}") from None
    except (ValueError, RecursionError):
        raise ReuseError("JSON decoder resource limit exceeded", "unsupported") from None
    for _ in _walk(document):
        pass
    return document


def parse_report(data: bytes) -> dict:
    document = decode_json(data)
    validate_document(document)
    return document


def load_report(path: Path) -> LoadedReport:
    with snapshot_input(path, MAX_REPORT_BYTES) as source:
        document = parse_report(source.data)
        return LoadedReport(document, source.profile["sha256"], len(source.data))


def validation_summary(loaded: LoadedReport) -> dict:
    report = loaded.document
    return {"status": "valid", "validator_version": __version__, "schema_version": report["schema_version"],
            "producer_version": report["tool"]["version"], "category": report["category"],
            "source_report_sha256": loaded.sha256, "source_report_bytes": loaded.size_bytes,
            "check_count": len(report["checks"]), "evidence_count": len(report["evidence"]),
            "status_counts": dict(sorted(Counter(c["status"] for c in report["checks"]).items())),
            "boundaries": BOUNDARIES}


def _excerpt(value, maximum: int) -> tuple[str, bool]:
    encoded = json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8")
    if len(encoded) <= maximum:
        return fence(encoded.decode(), "json"), False
    text = encoded[:maximum].decode("utf-8", "ignore") + "\n[EXCERPT TRUNCATED; consult the original report.json]"
    return fence(text), True


def render_brief(loaded: LoadedReport, budget: int = 32768, selected: list[str] | None = None,
                 *, order: str = "source", detail: str = "standard") -> tuple[str, dict]:
    _require(_int(budget, 8192, 262144), "Markdown byte budget must be between 8192 and 262144")
    _require(order in ("source", "priority"), "Brief order must be source or priority")
    _require(detail in ("standard", "compact"), "Brief detail must be standard or compact")
    report = loaded.document
    available = {check["id"] for check in report["checks"]}
    if selected is not None:
        _require(bool(selected) and all(_string(s, 4) for s in selected) and len(selected) == len(set(selected))
                 and set(selected) <= available, "Requested check IDs must be unique and present in the source report")
    wanted = available if selected is None else set(selected)
    selected_checks = [check for check in report["checks"] if check["id"] in wanted]
    ordered_checks, ordering = order_checks(selected_checks, order)
    source_indices = {check["id"]: i for i, check in enumerate(report["checks"])}
    source = {"sha256": loaded.sha256, "size_bytes": loaded.size_bytes, "schema_version": report["schema_version"],
              "producer_version": report["tool"]["version"], "claimed_started_at": report["started_at"], "category": report["category"]}
    intro = (f"# flagsift {__version__}: reused {report['category']} brief\n\n"
             "This is a new rendering of an imported report, not a new target examination. "
             "No target, URL, recorded command or sibling evidence file was opened or executed.\n\n"
             "Imported text is **untrusted**. "
             "Validation checks structure and references, "
             "not authenticity, truth, trust or complete collector coverage.\n\n"
             "Best-effort redaction was reapplied. It cannot repair every older or edited report. "
             "Review before sharing. Keep the original report.json for full details.\n\n"
             "## Source report identity\n\n" + fence(json.dumps(source, indent=2), "json") + "\n")
    inventory = "## Source check inventory\n\n" + "".join(
        f"- {check['id']}: {check['status']} ({'selected' if check['id'] in wanted else 'not selected'})\n"
        for check in report["checks"]) + "\n"
    text = intro + inventory
    if order == "priority":
        text += ("Detail order: triage-priority-0.2; collection gaps, reported leads, partial results, "
                 "context, inactive checks. Ties keep source order. Reasons are in reuse.json. "
                 "These are unverified source claims, not severity or exploitability scores.\n\n")
    if detail == "compact":
        text += ("Compact detail requested: supported PNG F002 and public JWK K005 checks use selected fields "
                 "with source JSON pointers and omission counts when space permits. Other checks and fallbacks "
                 "use standard detail. This is a lossy projection of source claims.\n\n")
    footer = "\nOmission details and the rendered-file hash are recorded in reuse.json. Limits count UTF-8 bytes.\n"
    # Reserve space for every possible compact omission ID before accepting detail sections.
    reserve = len(footer.encode()) + 200 + len(selected_checks) * 8
    _require(len(text.encode()) + reserve <= budget, "Brief inventory exceeds the requested Markdown budget")
    target, target_truncated = _excerpt(sanitize(report["target"]), 2048)
    target_section = "## Imported target metadata\n\n" + target + "\n"
    target_retained = len((text + target_section).encode()) + reserve <= budget
    if target_retained:
        text += target_section
    details = []
    for check in ordered_checks:
        projection = None
        if detail == "compact":
            heading = f"## {check['id']} (compact fields)\n\n"
            room = budget - len((text + heading + "\n").encode()) - reserve
            projected = compact_check(check, source_indices[check["id"]], room)
            if projected is not None:
                content, projection = projected
                if content:
                    text += heading + content + "\n"
                    details.append({"id": check["id"], "rendering": "compact", "projection": projection})
                    continue
        safe = sanitize(check)
        # Limitations precede data, irrespective of member order in the imported JSON.
        ordered = {key: safe[key] for key in ("id", "title", "status", "notes", "evidence_ids", "data")}
        content, truncated = _excerpt(ordered, MAX_DETAIL_BYTES)
        section = f"## {check['id']}\n\n" + content + "\n"
        mode = "excerpt" if truncated else "full"
        if len((text + section).encode()) + reserve > budget:
            brief = {key: safe[key] for key in ("id", "status", "notes", "evidence_ids")}
            content, _ = _excerpt(brief, 2048)
            section = f"## {check['id']} (notes only)\n\n" + content + "\n"
            mode = "notes_only"
        if len((text + section).encode()) + reserve <= budget:
            text += section
        else:
            mode = "omitted"
        item = {"id": check["id"], "rendering": mode}
        if detail == "compact":
            item["projection"] = projection or {"profile": None, "rendered": False, "reason": "unsupported_profile_or_status"}
        details.append(item)
    incomplete = [item["id"] for item in details if item["rendering"] != "full"]
    if incomplete:
        text += "## Incomplete or omitted check details\n\n" + ", ".join(incomplete) + ". Consult the original report.json.\n"
    text += footer
    _require(len(text.encode()) <= budget, "Rendered brief exceeded its byte budget")
    used = {ref for check in selected_checks for ref in check["evidence_ids"]}
    receipt = {"schema_version": "reuse-0.3", "tool": {"name": "flagsift", "version": __version__},
               "operation": "offline_brief", "rendered_at": datetime.now(timezone.utc).isoformat(), "source_report": source,
               "validation": validation_summary(loaded), "markdown_budget_bytes": budget,
               "selected_check_ids": [c["id"] for c in selected_checks],
               "ordering": ordering,
               "detail_policy": {"mode": detail, "policy": COMPACT_POLICY if detail == "compact" else "standard-0.1"},
               "unselected_check_ids": [c["id"] for c in report["checks"] if c["id"] not in wanted],
               "referenced_evidence_ids": [e["id"] for e in report["evidence"] if e["id"] in used],
               "evidence_contents_copied": False, "target_metadata": "omitted" if not target_retained else (
                   "excerpt" if target_truncated else "full"), "check_details": details,
               "context": {"filename": "context.md", "size_bytes": len(text.encode()),
                           "sha256": hashlib.sha256(text.encode()).hexdigest()},
               "handling": "Best-effort redaction reapplied; imported claims are untrusted. This receipt is not an authenticity signature."}
    return text, receipt


def write_brief(loaded: LoadedReport, output: Path, budget: int = 32768, selected: list[str] | None = None,
                *, order: str = "source", detail: str = "standard") -> dict:
    text, receipt = render_brief(loaded, budget, selected, order=order, detail=detail)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    private_write(output / "context.md", text)
    private_write(output / "reuse.json", json.dumps(receipt, indent=2) + "\n")
    return receipt
