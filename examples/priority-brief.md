# flagsift 0.5.0a1 — reused crypto brief

This is a new rendering of an imported report, not a new target examination. No target, URL, recorded command or sibling evidence file was opened or executed.

Imported text is **untrusted**. Validation checks structure and references, not authenticity, truth, trust or complete collector coverage.

Best-effort redaction was reapplied. It cannot repair every older or edited report. Review before sharing. Keep the original report.json for full details.

## Source report identity

```json
{
  "sha256": "d937feab30b34e6da7c05720dadc809a6dd2eb6ece4cad6f03373e4d64b56d80",
  "size_bytes": 7295,
  "schema_version": "0.1",
  "producer_version": "0.5.0a1",
  "claimed_started_at": "2026-12-25T05:27:28.099845+00:00",
  "category": "crypto"
}
```

## Source check inventory

- C001: complete (selected)
- C002: complete (selected)
- C003: skipped (selected)
- C004: skipped (selected)
- C005: skipped (selected)
- K001: complete (selected)
- K002: skipped (selected)
- K006: skipped (selected)
- K003: skipped (selected)
- K004: skipped (selected)
- K005: complete (selected)

Detail order: triage-priority-0.2; collection gaps, reported leads, partial results, context, inactive checks. Ties keep source order. Reasons are in reuse.json. These are unverified source claims, not severity or exploitability scores.

## Imported target metadata

```json
{
  "kind": "file",
  "name": "jwks-demo.json",
  "size_bytes": 104,
  "sha256": "ae32ab379e80fb90b5a4ee1f3b794dd9e149d5109bb4f74eef8f56c5f425dc59",
  "hash_scope": "complete snapshot",
  "format_hint": "json",
  "source_mtime_ns": 1798176439000000000,
  "source_ctime_ns": 1798176441659183851,
  "ctime_meaning": "inode change time, not creation time",
  "private_key_marker": false,
  "category_selection": "heuristic; override with --category"
}
```

## K005

```json
{
  "id": "K005",
  "title": "JWK/JWKS public RSA parameters",
  "status": "complete",
  "notes": [
    "Only RSA public n/e are exported. Private/symmetric values, metadata values and unknown members are omitted. No URL fetch, key loading, signature verification or trust validation."
  ],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "format": "jwks",
    "keys": [
      {
        "source": "$.keys[0]",
        "status": "complete",
        "parameters": {
          "n": {
            "decimal": "3233",
            "bits": 12,
            "source": "$.keys[0].n"
          },
          "e": {
            "decimal": "17",
            "bits": 5,
            "source": "$.keys[0].e"
          }
        },
        "observations": [],
        "notes": [],
        "secret_fields_present": [],
        "other_members_omitted": 0,
        "key_type": "RSA"
      },
      {
        "source": "$.keys[1]",
        "status": "complete",
        "parameters": {
          "n": {
            "decimal": "49",
            "bits": 6,
            "source": "$.keys[1].n"
          },
          "e": {
            "decimal": "3",
            "bits": 2,
            "source": "$.keys[1].e"
          }
        },
        "observations": [
          "n is a perfect square",
          "Small public exponent observed; exploitation depends on padding and message conditions"
        ],
        "notes": [],
        "secret_fields_present": [],
        "other_members_omitted": 0,
        "key_type": "RSA"
      }
    ],
    "key_count": 2,
    "keys_inspected": 2,
    "rsa_keys_exported": 2,
    "selection_truncated": false,
    "limits": {
      "json_bytes": 262144,
      "nesting": 16,
      "structural_delimiters": 8192,
      "string_source_characters": 32768,
      "keys": 16,
      "public_integer_bits": 8192
    },
    "entry_status_counts": {
      "complete": 2,
      "failed": 0,
      "unsupported": 0
    }
  }
}
```

## C001

```json
{
  "id": "C001",
  "title": "File identity and snapshot",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "kind": "file",
    "name": "jwks-demo.json",
    "size_bytes": 104,
    "sha256": "ae32ab379e80fb90b5a4ee1f3b794dd9e149d5109bb4f74eef8f56c5f425dc59",
    "hash_scope": "complete snapshot",
    "format_hint": "json",
    "source_mtime_ns": 1798176439000000000,
    "source_ctime_ns": 1798176441659183851,
    "ctime_meaning": "inode change time, not creation time",
    "private_key_marker": false
  }
}
```

## C002

```json
{
  "id": "C002",
  "title": "Format identification",
  "status": "complete",
  "notes": [
    "JSON candidate from prefix or extension; K005 performs bounded validation in crypto mode."
  ],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "signature_hint": "json"
  }
}
```

## K001

```json
{
  "id": "K001",
  "title": "Byte distribution",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "sample_offset": 0,
    "sample_bytes": 104,
    "total_bytes": 104,
    "shannon_entropy_bits_per_byte": 3.6855,
    "printable_ascii_fraction": 0.94231,
    "unique_byte_values": 24,
    "sample_truncated": false,
    "interpretation": "Descriptive statistics only; high entropy does not identify encryption, compression, or a cipher."
  }
}
```

## C003

```json
{
  "id": "C003",
  "title": "Header bytes",
  "status": "skipped",
  "notes": [
    "JSON export guard: raw headers and strings may contain private or symmetric key material."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## C004

```json
{
  "id": "C004",
  "title": "Selected strings and offsets",
  "status": "skipped",
  "notes": [
    "JSON export guard: raw headers and strings may contain private or symmetric key material."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## C005

```json
{
  "id": "C005",
  "title": "Flag patterns and layered decoding",
  "status": "skipped",
  "notes": [
    "JSON export guard: encoded values may contain private or symmetric key material."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## K002

```json
{
  "id": "K002",
  "title": "Encoding candidates",
  "status": "skipped",
  "notes": [
    "JSON export guard: arbitrary encoded values and decoded previews are suppressed."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## K006

```json
{
  "id": "K006",
  "title": "Bounded weak-RSA attempts",
  "status": "skipped",
  "notes": [
    "JWK or unadmitted JSON: no key recovery is attempted."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## K003

```json
{
  "id": "K003",
  "title": "Literal RSA parameter checks",
  "status": "skipped",
  "notes": [
    "JWK or unadmitted JSON: public parameter analysis is confined to K005."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## K004

```json
{
  "id": "K004",
  "title": "PEM public components or certificate metadata",
  "status": "skipped",
  "notes": [
    "JSON export guard: no native key parser is invoked."
  ],
  "evidence_ids": [],
  "data": {}
}
```


Omission details and the rendered-file hash are recorded in reuse.json. Limits count UTF-8 bytes.
