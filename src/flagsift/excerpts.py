"""Pick the short texts that tell the story of a challenge: notes, histories, messages, documents."""

from __future__ import annotations

import html
import io
import re
import zipfile
import zlib

MAX_TEXT = 4000        # longer texts are for reading in an editor
MAX_PART = 4 << 20
OFFICE = re.compile(r"word/document\d*\.xml|word/comments\.xml|xl/sharedStrings\.xml|xl/worksheets/sheet\d+\.xml|ppt/slides/slide\d+\.xml|content\.xml")
TELLING = re.compile(r"(?i)note|read_?me|todo|hint|history|message|memo|mail|body-|chat|diary|journal|important|instruction|brief|story|password|secret|draft|final|plan")
DULL = re.compile(r"(?i)licen[cs]e|copying|changelog|contributing|authors|desktop\.ini|\.(?:css|svg|lock|map|po)$|(?:^|/)(?:usr|etc|lib|node_modules|\$Extend|System Volume Information)/")


def office_text(data: bytes) -> str:
    """Return the visible text of a Word, Excel, PowerPoint or OpenDocument file."""
    parts = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in sorted(archive.infolist(), key=lambda item: item.filename):
                if OFFICE.fullmatch(info.filename) and not info.flag_bits & 1 and len(parts) < 60:
                    with archive.open(info) as stream:
                        text = stream.read(MAX_PART).decode("utf-8", "replace")
                    text = re.sub(r"</(?:w:p|a:p|text:p|si|row|table:table-row)>|<w:br/>", "\n", text)
                    if info.filename.startswith("xl/worksheets"):  # numbers there point into the shared texts
                        text = re.sub(r"<c [^>]*t=\"s\"[^>]*>.*?</c>", "", text, flags=re.S)
                        text = text.replace("</c>", " ")
                    parts.append(html.unescape(re.sub(r"<[^>]*>", "", text)))
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, zlib.error, ValueError, EOFError):
        pass
    return "\n".join(line.strip() for part in parts for line in part.splitlines() if line.strip())


def excerpt(name: str, data: bytes, what: str) -> str:
    """Return the text worth showing for one file, or nothing."""
    if DULL.search(name):
        return ""
    if what == "Office document":
        return office_text(data)[:MAX_TEXT]
    # Something short that was deleted or put into a hidden stream is worth a look even when encoded.
    hidden = not rank(name)[0] and len(data) <= 300
    if what not in ("readable text", "short text", *(("encoded text", "hex text") if hidden else ())) or len(data) > MAX_TEXT:
        return ""
    text = re.sub(r"<(?:style|script)\b.*?</(?:style|script)>|<[^>]{1,2000}>", " ", data.decode("utf-8", "replace"), flags=re.S | re.I) if name.lower().endswith((".html", ".htm")) else data.decode("utf-8", "replace")
    return text.strip()


def rank(name: str) -> tuple:
    """Deleted and hidden files first, then names that promise a story."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return "[deleted] " not in name and ":" not in base, not TELLING.search(base), name.count("/")


def shorten(text: str, lines: int = 6, width: int = 110) -> tuple[list[str], bool]:
    """Cut a text to a few lines; the flag says whether something was left out."""
    rows, cut = [], False
    for line in (" ".join(line.split()) for line in text.splitlines()):
        if not re.search(r"\w", line):
            continue  # rulers and boxes
        while line and len(rows) < lines:
            at = len(line) if len(line) <= width else line.rfind(" ", 20, width)
            at = at if at > 0 else width
            rows.append(line[:at])
            line = line[at:].strip()
        cut |= bool(line)
    return rows, cut
