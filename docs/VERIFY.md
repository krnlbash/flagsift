# Offline evidence-copy verification

Version 0.4.0a4 adds `verify`. A valid `report.json` can have missing or changed
files beside it: `validate` intentionally reads only that report. The new
command compares an explicitly selected evidence directory with its embedded
records, helping check copied or downloaded run packages.

```bash
wired2ai verify ./runs/crypto-01/report.json --evidence-dir ./runs/crypto-01/evidence
wired2ai verify examples/crypto-report/report.json --evidence-dir examples/crypto-report/evidence --json
```

`--evidence-dir` is required. No collector, recorded command, challenge file,
target URL or LLM is used. No native tools are required. Results go to stdout;
neither input is rewritten. Reads can update access times. The report uses the
existing private temporary snapshot and normal cleanup, not secure erasure.

## Comparison policy

Source admission uses the same supported report envelope and limits as
`validate`. Policy `json-spelling-0.1` compares complete decoded JSON:

- Object order, insignificant whitespace, UTF-8 BOM and equivalent string
  escape spelling are ignored. Unicode text is not normalized.
- Member names, value types, array order and string values must match. Added
  or removed members differ; Boolean `true` is not numeric `1`.
- Number tokens must have **exactly the same spelling**: `1`, `1.0` and `1e0`
  differ, as do `0` and `-0`. This avoids losing decimal precision through
  floating-point conversion. A harmless reserializer can cause a mismatch;
  a mismatch does not establish malicious alteration.
- Duplicate names, including escaped aliases, malformed UTF-8/JSON, non-finite
  numbers, unpaired surrogates and control-escaped name collisions are rejected.
  Admitted JSON arrays/scalars instead of the expected object are mismatches.

Comparison happens before redaction, which could otherwise hide differences
behind identical replacement strings. Output contains no evidence values,
command arguments, arbitrary imported names or diffs. It includes fixed reasons,
validated IDs, `/evidence/INDEX` source pointers, counts and hashes.

The source SHA-256 covers its exact imported bytes. Each completely read
sidecar also receives a raw-byte SHA-256, including a sidecar with invalid JSON.
Incomplete or changed reads receive no accepted hash. Equivalent JSON can have
different raw file hashes. These hashes identify bytes; they do not authenticate
the source or copies.

## Bounds and filesystem behavior

| Bound | Value |
| --- | --- |
| Complete report / declared evidence records | 8 MiB / 1,024 |
| Complete sidecar / aggregate sidecar reads | 8 MiB / 16 MiB |
| JSON depth / delimiters / decoded values plus member names | 32 / 100,000 / 100,000 per document |
| Source characters within one string | 1,048,576 |
| Integer digits excluding sign / floating-token characters | 128 / 128 |

There are no limit-increase options. The extra floating-token bound applies to
verification; report-only admission retains its earlier finite-float handling.
Large legitimate exports can exceed these conservative bounds and be refused.

The explicit directory is opened once and pinned by its descriptor. Only names
constructed from validated evidence IDs, such as `E001.json`, are opened beneath
it. Replacing its pathname cannot redirect subsequent reads. Final report,
directory and sidecar symlinks are refused. Sidecars must be regular files;
pipes are nonblocking and rejected before content reads. Regular hard links
are allowed. Parent components resolve normally; use a trusted parent directory.

Device/inode, size and modification/change-time metadata are checked before
and after each read. Short or changed reads cannot match. This is not an atomic
directory snapshot or protection against all privileged manipulation; use
stable copies. Unexpected filenames and `context.md` are not enumerated or
inspected. This command is not a complete package manifest.

Oversized and over-budget entries are reported without content reads. Invalid
JSON and changed reads still consume the aggregate budget. A later smaller
record can fit after a larger record was refused. Every expected ID remains
in the result; a read prefix is never treated as a complete comparison.

## Results and exits

The JSON format is `verify-0.1`; report envelope `0.1` and brief receipt
`reuse-0.3` are unchanged. Results preserve original check-status counts and
producer/hash identity, and add verifier version/time, policy, bounds, bytes
read and per-record outcomes. `all_records_compared` is true only when every
record is either `matched` or `mismatch`.

| Record status | Meaning |
| --- | --- |
| `matched` | Values match under the policy |
| `mismatch` | Complete admitted JSON differs |
| `missing` | Expected filename absent in the opened directory |
| `invalid_json` | Complete bytes read, but JSON malformed or ambiguous |
| `unsafe_type` | Final symlink or nonregular file; contents unread |
| `too_large`, `budget_exceeded`, `unsupported` | File, aggregate or JSON limit prevented comparison |
| `changed`, `io_error` | Stable complete comparison could not be performed |

| Overall status | Exit | Meaning |
| --- | --- | --- |
| `consistent` | 0 | Every expected record matched |
| `inconsistent` | 1 | At least one missing, mismatching or invalid JSON copy; other records can also be incomplete |
| `incomplete` | 1 | No confirmed inconsistency, but some records could not be compared |
| `invalid`, `unsupported`, `error` | 2 | Source report admission or opening the explicit directory failed |

Argument errors exit 2; interruption exits 130. Invalid sources fail before
evidence access. A missing directory is an operational error; a missing file
inside an opened directory is an inconsistency. Read the record counts for
mixed results. Errors use fixed diagnostics, not imported values or paths.
An admitted web report declaring no evidence yields `consistent` with zero
records and no sidecar reads; that does not establish completeness.

## Reproduce the copy checks

```bash
python examples/make_verify_demo.py --out ./runs/verify-demo
wired2ai validate ./runs/verify-demo/missing/report.json --json
wired2ai verify ./runs/verify-demo/missing/report.json --evidence-dir ./runs/verify-demo/missing/evidence --json
```

The generator copies the harmless historical crypto report into a new private
directory. It runs no collectors or network requests and refuses overwrite.

| Constructed case | Report-only validation | Verification |
| --- | --- | --- |
| All copies present | Valid | Consistent |
| E002 removed | Valid | Inconsistent: missing |
| E002 stdout changed | Valid | Inconsistent: mismatch |

Its `evaluation.json` saves the actual results. A copy is committed as
[verification-demo.json](../examples/verification-demo.json).

Matching report/copy pairs can be fabricated together. Verification does not
establish authorship, acquisition history, original artifact integrity,
collector accuracy, redaction completeness or CTF usefulness. Failed source
checks remain failed even when their evidence copies match. Trusted signatures
or external hash records would be separate requirements. Manual Kali acceptance
remains pending; see [VALIDATION.md](VALIDATION.md).
