"""Bounded, certificate-only trust bundles for explicit HTTPS collection."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .files import contains_private_key, snapshot_input

MAX_CA_BYTES = 1024 * 1024
MAX_CA_CERTIFICATES = 256
BEGIN = b"-----BEGIN CERTIFICATE-----"
END = b"-----END CERTIFICATE-----"


def _allowed_gap(data: bytes) -> bool:
    for line in data.splitlines():
        line = line.strip(b" \t\r")
        if line and not (line.startswith(b"#") and all(byte == 9 or 32 <= byte <= 126 for byte in line)):
            return False
    return True


def certificate_count(data: bytes) -> int:
    """Check syntax locally; this does not establish trust in any peer or CA."""
    if len(data) > MAX_CA_BYTES:
        raise ValueError("CA bundle exceeds the 1 MiB limit")
    if contains_private_key(data):
        raise ValueError("CA bundle must not contain private-key material")
    count = 0
    body_lines = None
    # Consume each line once. Searching for an END with a lazy wildcard can
    # repeatedly rescan a large input containing many unmatched BEGIN markers.
    for line in data.split(b"\n"):
        line = line.removesuffix(b"\r")
        if body_lines is None:
            if line == BEGIN:
                count += 1
                if count > MAX_CA_CERTIFICATES:
                    raise ValueError("CA bundle exceeds the 256-certificate limit")
                body_lines = []
            elif not _allowed_gap(line):
                raise ValueError("CA bundle must contain only PEM certificates, whitespace and # comment lines")
            continue
        if line != END:
            if not re.fullmatch(rb"[A-Za-z0-9+/= \t]*", line):
                raise ValueError("CA bundle contains a malformed PEM certificate")
            body_lines.append(line)
            continue
        try:
            body = re.sub(rb"[ \t]", b"", b"".join(body_lines))
            base64.b64decode(body, validate=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cadata=b"\n".join([BEGIN, *body_lines, END]).decode("ascii"))
        except (ValueError, UnicodeError, binascii.Error, ssl.SSLError) as exc:
            raise ValueError("CA bundle contains a malformed PEM certificate") from exc
        body_lines = None
    if body_lines is not None:
        raise ValueError("CA bundle contains an unterminated PEM certificate")
    if not count:
        raise ValueError("CA bundle must contain at least one PEM certificate")
    return count


@dataclass(frozen=True)
class CABundle:
    path: Path
    empty_directory: Path
    sha256: str
    size_bytes: int
    certificate_blocks: int

    def metadata(self) -> dict:
        return {"sha256": self.sha256, "size_bytes": self.size_bytes,
                "certificate_blocks": self.certificate_blocks,
                "hash_scope": "complete certificate-only PEM snapshot"}


def prepare_ca_bundle(source: Path, workdir: Path) -> CABundle:
    """Acquire once and keep a private copy for every request in this run.

    The caller owns workdir and must remove it after collection. No original
    filename, certificate content or parser exception is exported as evidence.
    """
    try:
        with snapshot_input(source, MAX_CA_BYTES) as snapshot:
            data = snapshot.data
    except (OSError, ValueError) as exc:
        raise ValueError("Cannot read CA bundle: use a stable regular file, not a final symlink, pipe or device, at most 1 MiB") from exc
    count = certificate_count(data)
    fd, name = tempfile.mkstemp(prefix="ca-", suffix=".pem", dir=workdir)
    path = Path(name)
    empty_directory = None
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        empty_directory = Path(tempfile.mkdtemp(prefix="ca-empty-", dir=workdir))
        return CABundle(path, empty_directory, hashlib.sha256(data).hexdigest(), len(data), count)
    except BaseException:
        path.unlink(missing_ok=True)
        if empty_directory is not None:
            empty_directory.rmdir()
        raise
