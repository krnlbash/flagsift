"""Explicit bounded byte-range copying with source and derivative provenance."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .files import identify, snapshot_input

DEFAULT_SOURCE_BYTES = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024


def _write_at(directory: int, name: str, data: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        if stream.write(data) != len(data):
            raise OSError("Incomplete derivative write")


def carve_range(source_path: Path, offset: int, length: int, output: Path,
                max_source_bytes: int = DEFAULT_SOURCE_BYTES) -> dict:
    """Copy exactly one caller-selected range; no decoding or target execution.

    The output directory must be new. It contains raw, unredacted bytes and a
    metadata-only receipt. A write failure may leave an incomplete directory.
    """
    if type(offset) is not int or not 0 <= offset < MAX_SOURCE_BYTES:
        raise ValueError("Offset must be a nonnegative integer below the 256 MiB source ceiling")
    if type(length) is not int or not 1 <= length <= MAX_ARTIFACT_BYTES:
        raise ValueError("Length must be an integer from 1 byte through 16 MiB")
    if type(max_source_bytes) is not int or not 1 <= max_source_bytes <= MAX_SOURCE_BYTES:
        raise ValueError("Source byte limit must be an integer from 1 byte through 256 MiB")
    if output.exists() or output.is_symlink():
        raise ValueError("Output path already exists; choose a new directory")
    with snapshot_input(source_path, max_source_bytes) as source:
        end = offset + length
        if end > len(source.data):
            raise ValueError("Requested range exceeds the complete source snapshot; no prefix was carved")
        artifact = source.data[offset:end]
        source_identity = {key: source.profile[key] for key in
                           ("sha256", "size_bytes", "hash_scope", "format_hint", "source_mtime_ns",
                            "source_ctime_ns", "ctime_meaning")}
        receipt = {"schema_version": "derive-0.1", "tool": {"name": "wired2ai", "version": __version__},
                   "operation": "byte_range_carve", "created_at": datetime.now(timezone.utc).isoformat(),
                   "source": source_identity,
                   "selection": {"offset": offset, "length": length, "end_offset_exclusive": end},
                   "artifact": {"filename": "artifact.bin", "size_bytes": len(artifact),
                                "sha256": hashlib.sha256(artifact).hexdigest(), "format_hint": identify(artifact)},
                   "limits": {"max_source_bytes": max_source_bytes, "max_artifact_bytes": MAX_ARTIFACT_BYTES},
                   "handling": {"artifact": "Raw unredacted selected bytes; may contain sensitive or malicious content.",
                                "execution": "No target execution, decompression, native tools or network requests.",
                                "source": "Contents are not rewritten; reading can update access time.",
                                "provenance": "Hashes identify the observed bytes; not authentication or chain of custody.",
                                "format": "Signature hints only; no claim that the selected range is a valid object."}}
        encoded = (json.dumps(receipt, indent=2) + "\n").encode("utf-8")
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        directory = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            _write_at(directory, "artifact.bin", artifact)
            _write_at(directory, "derive.json", encoded)
            pinned, current = os.fstat(directory), os.stat(output, follow_symlinks=False)
            if (pinned.st_dev, pinned.st_ino) != (current.st_dev, current.st_ino):
                raise OSError("Output directory changed during carving")
        finally:
            os.close(directory)
    return receipt
