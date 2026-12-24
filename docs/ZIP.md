# ZIP archives surrounded by other bytes

Version 0.4.0a6 lets the forensics check F002 locate a ZIP that has bytes after
it, before it, or both, such as an archive appended to an image. It reports
directory metadata and exact file offsets. It does not extract, decompress,
check member CRCs, try passwords or run anything. To search inside members, see
`--deep` in [FLAGS.md](FLAGS.md).

```bash
wired2ai triage examples/zip-demo.png --category forensics --out ./runs/zip-demo
wired2ai carve examples/zip-demo.png --offset 72 --length 271 --out ./runs/zip-copy
```

The committed file is a synthetic one-pixel PNG (72 bytes), a two-entry ZIP (271
bytes) and a 23-byte text tail. The second command copies only the ZIP range.

## The gap this closes

In 0.4.0a5 the whole-file ZIP parser required the archive to end exactly at the
end of the file and its offsets to start at byte zero. These constructed inputs
are reproduced by `python examples/make_zip_demo.py --evaluate`:

| Input | 0.4.0a5 ZIP parser | 0.4.0a6 |
| --- | --- | --- |
| Plain ZIP | Entries listed | Same output |
| ZIP plus 23-byte tail | Failed; no entries | Entries, tail offset and length |
| 64 bytes, then ZIP | Not recognized as a ZIP | Entries and archive offset |
| PNG, ZIP and tail | PNG trailer only | PNG trailer plus archive and entries |
| JPEG markers, then ZIP | Unsupported container | Archive offset and entries |
| Two joined ZIPs | Failed, or only one directory listed | Both archives listed |

The last row includes a silent miss: joined archives with matching layouts could
pass 0.4.0a5 as one complete archive. F002 now locates archives whenever the
accepted directory does not end at the final end record.

## How an archive is accepted

A `PK` signature alone is never enough. Working back from each end-of-central-
directory record, the directory must end exactly where that record starts; every
entry must be well formed; the entry count must match; and every entry must point
to a local file header before the directory. The archive starts at its first
local header and ends after its comment.

Member data, compressed sizes, CRCs and local-header names are not checked. An
accepted archive can still be damaged, encrypted or misleading.

| Situation | Result |
| --- | --- |
| Stored ZIP inside another ZIP, or inside its comment | Counted in `nested_archives` of the outer archive |
| Several separate archives | All listed by `archive_index`; none is preferred |
| Overlapping ranges | All listed; F002 is `partial` and the boundary is called ambiguous |
| ZIP64 end record or oversized directory | Not described; disclosed in the notes. F002 is `partial` if another archive was located |
| Empty archive among other bytes | Not located; 22 mostly zero bytes are weak evidence |
| Split archive or truncated end record | Not located |

## Fields

A plain ZIP keeps its earlier F002 fields. Otherwise F002 adds `layout`,
`anomalies` and `anomalies_seen`; a ZIP input also has `whole_file_error`, the
reason whole-file parsing was not used. For PNG and, since 0.4.0a7, JPEG inputs the same object
is under `embedded_zip`, beside the image structure, and is kept even if image parsing fails.

- `archive_offset`, `archive_bytes`, `archive_end_exclusive`: the archive range.
  Offsets are absolute and zero-based, so the first two can be given to `carve`.
- `offsets_fit_copy`: false when the ZIP's recorded offsets are not relative to
  `archive_offset`, for example after `zip -A`. A carved copy is still exact, but
  some tools will need to repair it.
- `leading_bytes`, `trailing_offset`, `trailing_bytes`: bytes before the first and
  after the last described archive. Gaps between archives follow from the ranges.
- `unsupported_candidates`, `scan_limited`: reasons the search may be incomplete.

Located archives appear in the Markdown highlights and in `anomalies`, which the
existing priority policy already ranks as a reported lead. The report envelope
`0.1` is unchanged.

## Bounds and scope

| Bound | Value |
| --- | --- |
| End-record signatures examined | 4,096, from the end of the file |
| Directory entries walked | 20,000 in total |
| One archive | 2,000 entries and a 4 MiB directory |
| Archives described / entries kept | 8 / 100, risky entries first |

The search covers the complete snapshot in the forensics category. PCAP, PCAPNG
and JSON inputs are excluded, keeping their metadata-only export policies. Text
and executables are sent to other categories by `--category auto`; choose
`--category forensics` to search them. Without a located archive, an unsupported
container stays `unsupported`; for PNG, no `embedded_zip` field is added.

Entry names come from the target: treat them as untrusted, and review them before
sharing. `carve` output is raw and capped at 16 MiB. See [CARVE.md](CARVE.md).

These are constructed fixtures. Usefulness on real challenges and manual Kali
acceptance remain unmeasured; see [VALIDATION.md](VALIDATION.md).
