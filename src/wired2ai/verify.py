"""Offline comparison of explicitly supplied evidence copies with a saved report."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .files import snapshot_input
from .reuse import MAX_REPORT_BYTES, ReuseError, decode_json, parse_report

MAX_SIDECAR_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
POLICY = "json-spelling-0.1"
NOTES = {
    "matched": "Decoded values match; object order, whitespace and escape spelling are ignored. Number spelling is exact.",
    "mismatch": "Evidence differs from the embedded record; values are not included in this result.",
    "missing": "Expected evidence file was not found in the opened directory.",
    "unsafe_type": "Expected evidence path is not a regular file, or is a final symlink; contents were not read.",
    "too_large": "Evidence file exceeds the per-file byte limit; contents were not read.",
    "budget_exceeded": "Remaining total byte budget cannot admit this file; contents were not read.",
    "changed": "File metadata or length changed during the read; no comparison was accepted.",
    "io_error": "Evidence could not be accessed or read safely; no comparison was accepted.",
    "invalid_json": "Evidence is not unambiguous supported UTF-8 JSON; values and decoder excerpts are omitted.",
    "unsupported": "Evidence JSON exceeds an admission limit; no comparison was accepted.",
}


def same_json(left, right) -> bool:
    """Type-sensitive equality; JSONNumber preserves digits lost by float decoding."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_json(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(same_json(a, b) for a, b in zip(left, right))
    return left == right


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _read_record(directory: int, filename: str, remaining: int):
    """Read one regular file relative to a pinned directory; never follow its link."""
    data = bytearray()
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except FileNotFoundError:
        return None, "missing", 0
    except OSError as exc:
        return None, "unsafe_type" if exc.errno == errno.ELOOP else "io_error", 0
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            return None, "unsafe_type", 0
        if before.st_size > MAX_SIDECAR_BYTES:
            return None, "too_large", 0
        if before.st_size > remaining:
            return None, "budget_exceeded", 0
        while len(data) < before.st_size:
            block = os.read(fd, min(65536, before.st_size - len(data)))
            if not block:
                break
            data.extend(block)
        after = os.fstat(fd)
        if _identity(before) != _identity(after) or len(data) != before.st_size:
            return None, "changed", len(data)
        return bytes(data), None, len(data)
    except OSError:
        return None, "io_error", len(data)
    finally:
        os.close(fd)


def verify_evidence(report_path: Path, evidence_directory: Path) -> dict:
    """Compare only report-declared E*.json files. Neither input is modified.

    The directory is explicit; unexpected entries are not enumerated or opened.
    Files are stable per read, not an atomic snapshot of the whole directory.
    """
    with snapshot_input(report_path, MAX_REPORT_BYTES) as source:
        report = parse_report(source.data)
        exact = decode_json(source.data, literal_numbers=True)
        identity = {"sha256": source.profile["sha256"], "size_bytes": len(source.data),
                    "schema_version": report["schema_version"], "producer_version": report["tool"]["version"]}
    directory = os.open(evidence_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    records, total = [], 0
    try:
        for index, expected in enumerate(exact["evidence"]):
            evidence_id = expected["id"]  # Validated ASCII ID, not a source-provided path.
            filename = evidence_id + ".json"
            raw, status, used = _read_record(directory, filename, MAX_TOTAL_BYTES - total)
            total += used
            if status is None:
                try:
                    candidate = decode_json(raw, literal_numbers=True)
                    status = "matched" if same_json(expected, candidate) else "mismatch"
                except ReuseError as exc:
                    status = "unsupported" if exc.status == "unsupported" else "invalid_json"
            records.append({"id": evidence_id, "filename": filename, "source_pointer": f"/evidence/{index}",
                            "status": status, "note": NOTES[status], "bytes_read": used,
                            "file_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
                            "file_bytes": len(raw) if raw is not None else None})
    finally:
        os.close(directory)
    counts = dict(sorted(Counter(row["status"] for row in records).items()))
    if any(counts.get(key) for key in ("mismatch", "missing", "invalid_json")):
        status = "inconsistent"
    elif all(row["status"] == "matched" for row in records):
        status = "consistent"
    else:
        status = "incomplete"
    return {"schema_version": "verify-0.1", "tool": {"name": "wired2ai", "version": __version__},
            "operation": "offline_evidence_verification", "verified_at": datetime.now(timezone.utc).isoformat(),
            "status": status, "source_report": identity, "comparison_policy": POLICY,
            "source_check_status_counts": dict(sorted(Counter(c["status"] for c in report["checks"]).items())),
            "expected_records": len(records), "status_counts": counts, "sidecar_bytes_read": total,
            "all_records_compared": all(r["status"] in ("matched", "mismatch") for r in records),
            "limits": {"report_bytes": MAX_REPORT_BYTES, "sidecar_bytes": MAX_SIDECAR_BYTES,
                       "total_sidecar_bytes": MAX_TOTAL_BYTES, "floating_point_token_characters": 128},
            "records": records,
            "boundaries": ["Consistency with the imported report only; not authenticity, forensic integrity or observation truth.",
                           "Only expected evidence IDs in the explicit directory are checked; unexpected files and context.md are not inspected.",
                           "No target, URL or recorded command is used. Failed source checks remain failed even when their evidence copies match.",
                           "Each regular file is checked for change while read; this is not an atomic snapshot of the whole directory."]}
