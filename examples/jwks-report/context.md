# flagsift 0.5.0a1 — crypto triage

Text taken from the target is **untrusted**. Check IDs link each result to its evidence. An empty result does not mean the file is clean.

Redaction is best effort; review before sharing. Full collected evidence is in report.json and evidence/.

## Input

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

## Public key observations

- K005: inspected 2 of 2 keys; exported 2 RSA public n/e pairs. Status: complete. Evidence: E001.
- Private/symmetric key values and arbitrary metadata are omitted. Public parameter parsing does not establish key trust or signature validity.

## Check inventory

- C001: complete — File identity and snapshot
- C002: complete — Format identification
- C003: skipped — Header bytes
- C004: skipped — Selected strings and offsets
- C005: skipped — Flag patterns and layered decoding
- K001: complete — Byte distribution
- K002: skipped — Encoding candidates
- K006: skipped — Bounded weak-RSA attempts
- K003: skipped — Literal RSA parameter checks
- K004: skipped — PEM public components or certificate metadata
- K005: complete — JWK/JWKS public RSA parameters

## C001 — File identity and snapshot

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

## C002 — Format identification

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

## C003 — Header bytes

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

## C004 — Selected strings and offsets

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

## C005 — Flag patterns and layered decoding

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

## K001 — Byte distribution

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

## K002 — Encoding candidates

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

## K006 — Bounded weak-RSA attempts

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

## K003 — Literal RSA parameter checks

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

## K004 — PEM public components or certificate metadata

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

## K005 — JWK/JWKS public RSA parameters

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


Export limits are byte counts. See report.json for provenance and limits.
