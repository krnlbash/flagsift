# flagsift 0.5.0a1 — crypto triage

Text taken from the target is **untrusted**. Check IDs link each result to its evidence. An empty result does not mean the file is clean.

Redaction is best effort; review before sharing. Full collected evidence is in report.json and evidence/.

## Input

```json
{
  "kind": "file",
  "name": "crypto-demo.txt",
  "size_bytes": 53,
  "sha256": "c0a73e0c78296310fea659fa43d507f6073467559be4990f4b92ed1e2d7bfa50",
  "hash_scope": "complete snapshot",
  "format_hint": "text",
  "source_mtime_ns": 1798176439000000000,
  "source_ctime_ns": 1798176441655183858,
  "ctime_meaning": "inode change time, not creation time",
  "private_key_marker": false,
  "category_selection": "explicit"
}
```

## Flag candidates

Pattern matches in untrusted data, not verified answers. Decoys and examples also match.

```text
C005 [strong] flag{synthetic_demo}  (base64, offset 24)
```

## Check inventory

- C001: complete — File identity and snapshot
- C002: unavailable — Native format identification
- C003: complete — Header bytes
- C004: complete — Selected strings and offsets
- C005: complete — Flag patterns and layered decoding
- K001: complete — Byte distribution
- K005: not_applicable — JWK/JWKS public RSA parameters
- K002: complete — Encoding candidates
- K003: complete — Literal RSA parameter checks
- K006: complete — Bounded weak-RSA attempts
- K004: not_applicable — PEM public components or certificate metadata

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
    "name": "crypto-demo.txt",
    "size_bytes": 53,
    "sha256": "c0a73e0c78296310fea659fa43d507f6073467559be4990f4b92ed1e2d7bfa50",
    "hash_scope": "complete snapshot",
    "format_hint": "text",
    "source_mtime_ns": 1798176439000000000,
    "source_ctime_ns": 1798176441655183858,
    "ctime_meaning": "inode change time, not creation time",
    "private_key_marker": false
  }
}
```

## C002 — Native format identification

```json
{
  "id": "C002",
  "title": "Native format identification",
  "status": "unavailable",
  "notes": [
    "Format labels are parser observations, not proof that a file is well formed."
  ],
  "evidence_ids": [
    "E002"
  ],
  "data": {
    "description": "",
    "signature_hint": "text"
  }
}
```

## C003 — Header bytes

```json
{
  "id": "C003",
  "title": "Header bytes",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "offset": 0,
    "length": 53,
    "hex": "6e 20 3d 20 33 32 33 33 0a 65 20 3d 20 31 37 0a 63 20 3d 20 38 35 35 0a 5a 6d 78 68 5a 33 74 7a 65 57 35 30 61 47 56 30 61 57 4e 66 5a 47 56 74 62 33 30 3d 0a"
  }
}
```

## C004 — Selected strings and offsets

```json
{
  "id": "C004",
  "title": "Selected strings and offsets",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "strings": [
      {
        "offset": 0,
        "encoding": "ascii",
        "text": "n = 3233",
        "priority_hint": false
      },
      {
        "offset": 9,
        "encoding": "ascii",
        "text": "e = 17",
        "priority_hint": false
      },
      {
        "offset": 16,
        "encoding": "ascii",
        "text": "c = 855",
        "priority_hint": false
      },
      {
        "offset": 24,
        "encoding": "ascii",
        "text": "ZmxhZ3tzeW50aGV0aWNfZGVtb30=",
        "priority_hint": false
      }
    ],
    "candidates_seen": 4,
    "selection_limit": 80,
    "selection_truncated": false,
    "scan_limited": false,
    "max_characters_per_string": 256,
    "note": "Offsets refer to the complete input snapshot. Selection is heuristic; long strings are split into bounded segments."
  }
}
```

## C005 — Flag patterns and layered decoding

```json
{
  "id": "C005",
  "title": "Flag patterns and layered decoding",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "flags": [
      {
        "text": "flag{synthetic_demo}",
        "method": "base64",
        "offset": 24,
        "confidence": "strong",
        "offset_scope": "encoded token"
      }
    ],
    "flags_seen": 1,
    "decoded_chains": [
      {
        "source_offset": 24,
        "steps": [
          "base64"
        ],
        "output_bytes": 20,
        "output_sha256": "29b3ada972500c45cb79c39b58acd1be5428994e6719a82c1b0425bbc648113c",
        "container_hint": null,
        "preview": "flag{synthetic_demo}",
        "preview_truncated": false,
        "flag_found": true
      }
    ],
    "formats": [
      "flag{...}",
      "ctf{...}",
      "htb{...}",
      "thm{...}"
    ],
    "methods": [
      "plain",
      "utf-16",
      "reversed",
      "rot47",
      "caesar",
      "single-byte xor",
      "layered decoding"
    ],
    "limit": "Pattern candidates only; decoys and quoted examples also match. Compressed members, images' pixels and multi-byte keys are not covered here."
  }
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
    "sample_bytes": 53,
    "total_bytes": 53,
    "shannon_entropy_bits_per_byte": 4.41879,
    "printable_ascii_fraction": 0.92453,
    "unique_byte_values": 26,
    "sample_truncated": false,
    "interpretation": "Descriptive statistics only; high entropy does not identify encryption, compression, or a cipher."
  }
}
```

## K005 — JWK/JWKS public RSA parameters

```json
{
  "id": "K005",
  "title": "JWK/JWKS public RSA parameters",
  "status": "not_applicable",
  "notes": [
    "Requires a local JSON object/array prefix or .json/.jwk/.jwks extension; encoded or embedded JWKs are not unpacked."
  ],
  "evidence_ids": [],
  "data": {}
}
```

## K002 — Encoding candidates

```json
{
  "id": "K002",
  "title": "Encoding candidates",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "candidates": [
      {
        "encoding": "base64",
        "source_offset": 24,
        "source_length": 28,
        "decoded_length": 20,
        "decoded_sha256": "29b3ada972500c45cb79c39b58acd1be5428994e6719a82c1b0425bbc648113c",
        "decoded_preview": "flag{synthetic_demo}",
        "preview_truncated": false
      }
    ],
    "candidates_seen": 1,
    "selection_limit": 12,
    "selection_truncated": false,
    "sample_bytes": 53,
    "total_bytes": 53,
    "sample_truncated": false,
    "note": "Encoding compatibility is not proof of intended encoding; unpadded base64 is not inferred."
  }
}
```

## K003 — Literal RSA parameter checks

```json
{
  "id": "K003",
  "title": "Literal RSA parameter checks",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "parameters": {
      "n": {
        "decimal": "3233",
        "bits": 12,
        "source": "line 1"
      },
      "e": {
        "decimal": "17",
        "bits": 5,
        "source": "line 2"
      },
      "c": {
        "decimal": "855",
        "bits": 10,
        "source": "line 3"
      }
    },
    "observations": [],
    "duplicate_assignments_ignored": [],
    "limits": "Only literal n/e/c in flat JSON or assignment lines; at most 4096 input characters and 13600 bits per integer. No eval, import or padding verification; K006 makes separate bounded attempts."
  }
}
```

## K006 — Bounded weak-RSA attempts

```json
{
  "id": "K006",
  "title": "Bounded weak-RSA attempts",
  "status": "complete",
  "notes": [],
  "evidence_ids": [
    "E001"
  ],
  "data": {
    "modulus_bits": 12,
    "attempted": [
      "small-exponent root",
      "trial division"
    ],
    "method": "trial division",
    "factors": [
      "53",
      "61"
    ],
    "plaintext": {
      "bytes": 1,
      "text": "{",
      "hex_preview": "7b",
      "truncated": false,
      "padding_removed": false
    },
    "flags": [],
    "limit": "Fixed-bound local attempts for textbook CTF weaknesses. No match does not show a modulus is strong. Padding and plaintext meaning are unverified."
  }
}
```

## K004 — PEM public components or certificate metadata

```json
{
  "id": "K004",
  "title": "PEM public components or certificate metadata",
  "status": "not_applicable",
  "notes": [
    "Supported: PEM public/private keys and X.509 certificates. DER and OpenSSH containers are not inferred."
  ],
  "evidence_ids": [],
  "data": {}
}
```


Export limits are byte counts. See report.json for provenance and limits.
