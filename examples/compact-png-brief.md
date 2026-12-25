# flagsift 0.5.0a1 — reused forensics brief

This is a new rendering of an imported report, not a new target examination. No target, URL, recorded command or sibling evidence file was opened or executed.

Imported text is **untrusted**. Validation checks structure and references, not authenticity, truth, trust or complete collector coverage.

Best-effort redaction was reapplied. It cannot repair every older or edited report. Review before sharing. Keep the original report.json for full details.

## Source report identity

```json
{
  "sha256": "c11c04a224e669af7ff6e6caaeb7596574ced108be53abd8951639fac14cc4ac",
  "size_bytes": 56686,
  "schema_version": "0.1",
  "producer_version": "0.5.0a1",
  "claimed_started_at": "2026-12-25T05:27:29.438962+00:00",
  "category": "forensics"
}
```

## Source check inventory

- C001: complete (not selected)
- C002: unavailable (not selected)
- C003: complete (not selected)
- C004: partial (not selected)
- C005: no_match (not selected)
- F001: complete (not selected)
- F002: complete (selected)
- F003: unavailable (not selected)
- F004: not_applicable (not selected)
- F005: partial (not selected)
- F006: skipped (not selected)

Detail order: triage-priority-0.2; collection gaps, reported leads, partial results, context, inactive checks. Ties keep source order. Reasons are in reuse.json. These are unverified source claims, not severity or exploitability scores.

Compact detail requested: supported PNG F002 and public JWK K005 checks use selected fields with source JSON pointers and omission counts when space permits. Other checks and fallbacks use standard detail. This is a lossy projection of source claims.

## Imported target metadata

```json
{
  "kind": "file",
  "name": "compact-demo.png",
  "size_bytes": 5926,
  "sha256": "0e2cd991993632da9a12d4675939644fab470d694abe6b3b2b3d27a9777a7531",
  "hash_scope": "complete snapshot",
  "format_hint": "png",
  "source_mtime_ns": 1798176447781900051,
  "source_ctime_ns": 1798176447781900051,
  "ctime_meaning": "inode change time, not creation time",
  "private_key_marker": false,
  "category_selection": "explicit"
}
```

## F002 (compact fields)

```json
{
  "id": "F002",
  "status": "complete",
  "profile": "png-fields-0.1",
  "source_check_pointer": "/checks/6",
  "evidence_ids": [
    "E001"
  ],
  "notes": [],
  "fields": [
    {
      "source_pointer": "/checks/6/data/limit",
      "value": "Chunk and CRC inspection only; image data is never decompressed. Multiple consecutive IDAT chunks are valid."
    },
    {
      "source_pointer": "/checks/6/data/trailing_bytes",
      "value": 27
    },
    {
      "source_pointer": "/checks/6/data/trailing_offset",
      "value": 5899
    },
    {
      "source_pointer": "/checks/6/data/iend_reached",
      "value": true
    },
    {
      "source_pointer": "/checks/6/data/anomalies/0",
      "value": "Trailing data: 27 bytes after IEND at offset 5899"
    },
    {
      "source_pointer": "/checks/6/data/anomalies_seen",
      "value": 1
    },
    {
      "source_pointer": "/checks/6/data/chunks_seen",
      "value": 183
    },
    {
      "source_pointer": "/checks/6/data/scan_limited",
      "value": false
    },
    {
      "source_pointer": "/checks/6/data/selection_truncated",
      "value": false
    },
    {
      "source_pointer": "/checks/6/data/dimensions/width",
      "value": 1
    },
    {
      "source_pointer": "/checks/6/data/dimensions/height",
      "value": 1
    },
    {
      "source_pointer": "/checks/6/data/dimensions/bit_depth",
      "value": 8
    },
    {
      "source_pointer": "/checks/6/data/dimensions/colour_type",
      "value": 2
    }
  ],
  "coverage": {
    "source_data_values": 931,
    "retained_data_values": 13,
    "omitted_data_values": 918,
    "source_notes": 0,
    "retained_notes": 0,
    "omitted_notes": 0,
    "source_evidence_ids": 1,
    "retained_evidence_ids": 1,
    "omitted_evidence_ids": 0
  },
  "selection": {
    "candidate_values": 13,
    "omitted_oversized_values": 0,
    "omitted_budget_values": 0,
    "profile_paths_missing_or_invalid": 0
  },
  "scope": "Selected unverified source fields; counts refer to imported JSON, not the original artifact. Consult the original report for omitted detail."
}
```

## Incomplete or omitted check details

F002. Consult the original report.json.

Omission details and the rendered-file hash are recorded in reuse.json. Limits count UTF-8 bytes.
