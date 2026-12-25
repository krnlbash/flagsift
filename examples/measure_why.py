#!/usr/bin/env python3
"""Measure flagsift why on ordinary files: false alarms, and planted data it must not miss.

  find /usr/share -name "*.png" | python examples/measure_why.py

For each file it imitates a signature scanner such as binwalk, asks why about every hit, then
plants data in a copy and checks that it is reported. Prints totals only, never file names.
"""

import re
import sys
import zlib
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from flagsift.layout import map_file  # noqa: E402
from flagsift.why import explain_file, explain_offset  # noqa: E402

SIGNATURES = ((rb"\x78[\x01\x5e\x9c\xda]", "Zlib compressed data"), (rb"\x5d\0\0[\0-\x80]\0", "LZMA compressed data"), (rb"\x1f\x8b\x08", "gzip compressed data"),
              (rb"PK\x03\x04", "Zip archive data"), (rb"PK\x05\x06", "End of Zip archive"), (rb"\xff\xd8\xff[\xe0\xe1\xdb]", "JPEG image data"), (rb"\x89PNG\r\n\x1a\n", "PNG image"),
              (rb"II\*\0|MM\0\*", "TIFF image data"), (rb"BZh[1-9]", "bzip2 compressed data"), (rb"Copyright", "Copyright string"), (rb"%PDF-", "PDF document"))
SECRET = b"PK\x03\x04 this is planted data that no format explains " + zlib.compress(bytes(range(256)) * 3)


def measure(path: str):
    try:
        with open(path, "rb") as stream:
            data = stream.read(8 * 1024 * 1024 + 1)
    except OSError:
        return None
    if not data or len(data) > 8 * 1024 * 1024:
        return None
    layout = map_file(data)
    if any(region.key == "unmapped" for region in layout.regions):
        return "not mapped", 0, Counter(), 0, 0, 0
    hits = Counter()
    for pattern, claim in SIGNATURES:
        for number, match in enumerate(re.finditer(pattern, data)):
            if number == 60:
                break
            hits[explain_offset(data, layout, match.start(), claim).status] += 1
    planted = data + SECRET
    found = any(not region.normal and region.end == len(planted) and region.start <= len(data) for region in map_file(planted).regions)
    views = [view for view in layout.views if len(view.data) >= 8][:4]
    named = sum(explain_file(data, layout, "file", "part", view.data).status == "explained" for view in views)
    return layout.what, int(any(not region.normal for region in layout.regions) or bool(layout.problems)), hits, int(found), named, len(views)


if __name__ == "__main__":
    rows: dict = {}
    with ProcessPoolExecutor(4) as pool:
        for row in pool.map(measure, (line.rstrip("\n") for line in sys.stdin), chunksize=8):
            if row:
                rows.setdefault(row[0], []).append(row)
    print(f"{'type':40} {'files':>6} {'open':>5} {'planted found':>14} {'parts named':>12}   scanner hits")
    for what, items in sorted(rows.items(), key=lambda item: -len(item[1])):
        hits = sum((row[2] for row in items), Counter())
        print(f"{what:40} {len(items):6} {sum(row[1] for row in items):5} {sum(row[3] for row in items):8}/{len(items):<5} {sum(row[4] for row in items):6}/{sum(row[5] for row in items):<5}   {dict(hits)}")
