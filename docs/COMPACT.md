# Compact field projections

Version 0.4.0a3 adds `brief --detail compact`. It reads a saved report and creates
a new brief; no collector, recorded command, target URL or original artifact is
accessed. `--detail standard` remains the default. Detail selection and
`--order source|priority` are independent options.

```bash
wired2ai brief ./runs/png/report.json --checks F002 --detail compact --order priority --markdown-kib 8 --out ./runs/png-compact
wired2ai brief ./runs/jwks/report.json --checks K005 --detail compact --markdown-kib 8 --out ./runs/jwks-compact
```

## The problem demonstrated

Ordering a check first does not ensure that a useful field late in that check
survives its 6,000-byte standard excerpt. Two harmless generated artifacts
reproduce that loss in installed 0.4.0a2, even with only the focal check selected
and a 32 KiB overall budget:

- A one-pixel PNG has 180 text chunks and 27 bytes after IEND. F002 is complete
  and reports the trailing data after its 183-entry chunk table; the standard
  reused brief cuts off before the trailing-byte fields.
- A public JWKS has 16 toy RSA keys. Only its last key has n=49/e=3. K005 is
  complete, but its standard reused excerpt ends before that key's square
  observation. The live collector still collected the observation correctly.

The compact view explicitly chooses a subset of named fields, rather than a
prefix of their serialized representation. It does not repair collection gaps,
discover new findings or summarize arbitrary collector data with an LLM.

## Initial profiles and limits

Only these `complete` or `partial` source checks are eligible:

| Profile | Shape and retained field candidates |
| --- | --- |
| `png-fields-0.1` | F002 with a Boolean `iend_reached` and a `chunks` array. Recorded parser-scope note, trailing bytes/offset, IEND state, up to four anomaly strings, anomaly/chunk counts, scan/selection limits and width/height/bit depth/colour type. Chunk rows and other fields are omitted. |
| `jwk-fields-0.1` | K005 with `format: jwk` or `jwks` and a `keys` array. Set counts/selection flag, recorded key/JSON-byte/public-integer limits, selected key source/status/type, up to two key notes and four key observations, literal public n/e decimal/bit/source fields, and entry-status counts. |

JWK selection considers all rows already present in the **imported report**, then
attempts at most three. Rows reporting failed/unsupported status (and malformed
non-object rows) come first, followed by rows containing an observation string,
then remaining rows. Ties keep their source array order. This does not inspect
keys the original collector omitted. Budget limits may retain only some fields
from an attempted key. A malformed row can consume an attempted slot without
yielding any fields; this is disclosed, not silently replaced by another row.

Key parameters are restricted to the named public n/e members. The projector
does not copy arbitrary private/unknown members. It does not recheck arithmetic,
key ownership, signatures or source claims. Invalid known field types are omitted;
`profile_paths_missing_or_invalid` counts requested paths that could not be used.
Unknown/malformed profile shapes and other source statuses use standard detail.

| Bound | Value |
| --- | --- |
| One compact block, including dynamic fences and all its metadata | 4,096 UTF-8 bytes, or the smaller remaining brief space |
| One complete sanitized scalar serialized as JSON | 512 UTF-8 bytes; larger values are omitted whole |
| Check-level notes attempted | First four source notes |
| Evidence IDs shown inside one compact block | First eight; remaining counts are explicit |
| JWK rows attempted | Three, in the documented order |
| Per-key notes / observations attempted | First two / first four |
| PNG anomalies attempted | First four |

Check-level notes are attempted before data. Each candidate is admitted only if
the complete resulting fenced block fits. A smaller later field may fit after a
larger earlier one is omitted. This is a deterministic greedy projection; useful
values can still be left out. Long public moduli, for example, may be omitted
while their bit lengths and source locations remain visible.

If even the compact envelope does not fit, the check falls back to the standard
full/excerpt, notes-only, then omitted strategy. Its receipt records
`rendered: false` and `reason: insufficient_compact_budget`. Unsupported profiles
or statuses record `unsupported_profile_or_status`. All original check statuses
remain in the source inventory. Compact details are always listed among
incomplete/omitted details because they deliberately select only part of a check.

## Source locations and omission accounting

Every displayed note and data field has a `source_pointer`, for example
`/checks/5/data/trailing_bytes`. These are JSON Pointer paths into the **original
imported report**, with zero-based array indices. They are not paths to read from
the filesystem, and reordered check presentation does not change them.
The source report SHA-256 in the brief/receipt binds the locations to the exact
bytes imported. This identifies the document; it does not authenticate its claims.
Pointer syntax follows [RFC 6901](https://www.rfc-editor.org/rfc/rfc6901).

Existing best-effort sanitization is applied to each candidate value. An entry
changed by that processing contains `sanitized: true`; its displayed value can
therefore differ from the value at the original pointer. Long values are omitted,
not shortened into apparently complete values. Imported text remains fenced and
untrusted. A numeric or encoded secret can still evade the existing patterns.

`coverage` reports:

- `source_data_values`, `retained_data_values`, `omitted_data_values`: count scalar
  values and empty containers in source `data`. Object names and nonempty
  containers do not count. Every projected data entry is a scalar, so retained
  count equals the number of displayed data fields. Unknown/unselected fields
  contribute to the omitted count; these are counts of the report, not counts of
  bytes, packets, keys or observations in the original artifact.
- Source/retained/omitted counts for check-level notes and evidence IDs.

`selection` reports candidate value counts, oversized/budget omissions, unusable
known paths, and (for JWK) available rows, attempted indices, indices with any
retained fields and rows with no retained fields. A row with some fields is not
claimed to be a complete retained key. Array-selection caps and unknown fields
are reflected in aggregate omission counts even if they never became candidates.

These counts do not grade significance. Omitting 900 repetitive chunk fields
does not imply that those fields are worthless or that all important evidence
survived. Inspect the full report when the omitted material matters.

## Receipt changes

New briefs write `reuse-0.3`. The report envelope remains `0.1`, and source
reports are never rewritten. The receipt adds `detail_policy` with `standard`
or `compact` mode and a versioned policy (`standard-0.1` or `compact-fields-0.1`).

For a compact attempt, each `check_details` item includes `projection` metadata:
profile, rendered state, source check pointer, retained field/note pointers,
sanitized-value pointers, coverage and selection counts. The receipt contains
no projected values. Evidence bodies and recorded commands remain excluded.
The existing top-level evidence-ID inventory remains complete for selected checks.
Standard detail retains its earlier behavior; earlier receipts are left unchanged.

## Reproduce the harmless cases

The generator writes only the two inputs, with private permissions and no
overwrite. It needs only the Python standard library:

```bash
python examples/make_compact_demo.py --out ./runs/compact-inputs
wired2ai triage ./runs/compact-inputs/compact-demo.png --category forensics --out ./runs/compact-png
wired2ai triage ./runs/compact-inputs/compact-jwks.json --category crypto --out ./runs/compact-jwks
wired2ai brief ./runs/compact-png/report.json --checks F002 --order priority --markdown-kib 32 --out ./runs/png-standard
wired2ai brief ./runs/compact-png/report.json --checks F002 --order priority --detail compact --markdown-kib 8 --out ./runs/png-compact
wired2ai brief ./runs/compact-jwks/report.json --checks K005 --order priority --markdown-kib 32 --out ./runs/jwks-standard
wired2ai brief ./runs/compact-jwks/report.json --checks K005 --order priority --detail compact --markdown-kib 8 --out ./runs/jwks-compact
```

The PNG block should retain `trailing_bytes: 27` as a pointed field; the JWK block
should retain the last key's `n is a perfect square` observation. Source array
indices and paths depend on the original report. Inputs are also committed as
[compact-demo.png](../examples/compact-demo.png) and
[compact-jwks.json](../examples/compact-jwks.json). The
[comparison record](../examples/compact-evaluation.json) describes actual runs,
and [compact-png-brief.md](../examples/compact-png-brief.md) is a copied output.

These are reproducible synthetic-artifact regressions with actual collector
reports, not independent real-CTF usefulness measurements. No model accuracy or
time-saving claim follows. Manual Kali acceptance remains pending; see
[VALIDATION.md](VALIDATION.md).
