# Offline report validation and reuse

Version 0.4.0a1 adds two commands that read an existing `report.json`. They run
no collectors and do not reopen the original challenge file, contact its URL,
execute its recorded commands or read its sibling `evidence/` directory.
They do not require the native tools installed for fresh triage.

```bash
flagsift validate ./runs/crypto-01/report.json
flagsift validate ./runs/crypto-01/report.json --json
flagsift brief ./runs/crypto-01/report.json --out ./runs/crypto-brief
flagsift brief examples/jwks-report/report.json --checks K005 --markdown-kib 8 --out ./runs/jwks-brief
flagsift brief examples/jwks-report/report.json --order priority --markdown-kib 8 --out ./runs/jwks-priority
```

The output directory must be new. Input/output filesystem protections and the
Linux-only CLI requirement are unchanged. The source report's contents are
never rewritten. Reading it can update its access time.

## What validation means

The reader accepts envelope schema `0.1` from flagsift producer versions
`0.1.0a1`, `0.1.0a2`, `0.2.0a1` to `0.2.0a3`, `0.3.0a1` to `0.3.0a3` `0.4.0a1` to `0.4.0a7`
`0.5.0a1`, `0.6.0a1`, `0.7.0a1`, `0.8.0a1`, `0.9.0a1`, `0.9.0a2`, `0.10.0a1`, `0.11.0a1`, `0.12.0b1`, `0.13.0b1`, `0.14.0b1` and `0.15.0b1`. Versions before 0.5.0a1 were named wired2ai; both names are accepted.
Unknown schema or producer versions are refused rather than interpreted under
an assumed future contract. This is a deliberately restricted import profile,
not a general JSON Schema validator or a complete collector-data validator.

Validation checks:

- Required envelope/check fields and types, known categories/statuses, producer
  identity and a calendar-valid, timezone-qualified source timestamp.
- Unique, formatted check and evidence IDs; check prefixes consistent with the
  category; references to existing evidence; no repeated ID within a check's
  declared reference list.
- Embedded reference fields named `evidence_id`, `evidence_ids`, `evidence_ref`,
  `tls_trust_ref`, `probe_evidence_ids` and `control_evidence_ids`. References in
  check data must also be declared in that check's `evidence_ids`. TLS references
  must identify a `tls_trust_configuration` record.
- The CLI ranges for recorded timeout, command-output, Markdown and file/request
  limits; explicit `target_execution: false`. Boolean values are not integers.
- For file reports, agreement between target size/hash, the single snapshot
  identity and C001; C001 must reference that snapshot. For web reports, recorded
  HTTP response counts must fit the request budget and agree with
  `http_requests_made` when present.

Collector-specific `data` remains opaque beyond these reference/identity checks.
An edited K005 object with missing RSA fields can pass the envelope profile;
the reused brief renders it as data without running the live collector's
specialized summary code. A supported version label is an unverified claim.
The reader does not prove that every expected collector ran or every result is true.

The complete **imported report file** is SHA-256 hashed. That hash identifies
the exact JSON bytes read, including whitespace. It is separate from the
report's claimed challenge-file hash. No original artifact hash is recomputed,
and matching internal identities do not authenticate an edited report.
Sibling evidence files may be absent or inconsistent; they are explicitly
outside this reader's scope. The embedded evidence array is the reference source.

Version 0.4.0a4 adds a separate `verify REPORT --evidence-dir PATH` command for
comparing those copies. `validate` and `brief` retain their report-only scope.
See [evidence-copy verification](VERIFY.md).

## Admission limits

| Bound | Value |
| --- | --- |
| Complete source report | 8 MiB; no prefix parsing |
| JSON container depth | 32; checked before decoding |
| Structural delimiters outside strings | 100,000 braces, brackets, commas and colons |
| Decoded values plus object member names | 100,000 total |
| Characters inside one source JSON string | 1,048,576; escape characters count |
| JSON integer literals | 128 digits; long public RSA decimals remain strings |
| Checks / evidence records | 128 / 1,024 |
| Check title / notes per check | 4,096 characters / 128 notes |
| Evidence ID length | 32 characters, matching `E` plus at least three digits |
| Reused Markdown | 8 to 256 KiB; default 32 KiB |

The file must be regular; final symlinks, directories and named pipes are
rejected without reading their contents. A private snapshot is acquired with
the existing size/change checks. Normal cleanup is not secure erasure.
UTF-8 with an optional leading BOM is accepted. Duplicate member names after
JSON escape decoding, trailing data, non-finite numbers, unpaired surrogates
and member-name collisions after control-character escaping are rejected.
Errors identify fixed field names or numeric syntax positions; they do not
quote arbitrary imported names, values or decoder excerpts.

These are conservative import bounds. A valid report produced with unusually
large collection settings can exceed them. The reader refuses it; it does not
silently import an incomplete prefix or infer that the source collection failed.

## A fresh brief and its receipt

`brief` creates only:

- `context.md`: a new bounded rendering with source identity, the full source
  check inventory and selected details. Imported titles, target metadata, notes
  and data stay inside dynamic fenced blocks. Inventory labels use validated
  IDs/statuses. Partial/failed statuses are preserved.
- `reuse.json`: a `reuse-0.3` rendering receipt containing source report hash,
  source producer version/time, new renderer version/time, requested budget,
  selected/unselected check IDs, referenced evidence IDs, detail omissions and
  the rendered Markdown's actual hash and byte length. Version 0.4.0a2 adds
  `ordering` with mode, policy, tie breaker, detail order and fixed ranking reasons.
  Version 0.4.0a3 adds `detail_policy` and optional per-check `projection`
  metadata. Earlier receipts remain historical artifacts and are not rewritten.

The receipt is a separate format, not another triage report and not an
authenticity signature. `validate` expects the original `report.json`, not
`reuse.json`. Source filenames/paths, evidence bodies, command arrays and the
source's handling instructions are not copied to the receipt or replayed.
Original target metadata can still contain paths, URLs or sensitive values.

Without `--checks`, all source checks are selected. With it, pass one or more
unique IDs present in the source; source order is the default. Other IDs
remain visible as not selected. Invalid selections fail before output creation.
Each selected standard detail gets up to 6,000 JSON-content bytes. Target metadata gets
up to 2,048. If a detail does not fit the remaining budget, a notes-only excerpt
is attempted, otherwise the detail is omitted. `reuse.json` records `full`,
`excerpt`, `notes_only` or `omitted` for every selected standard check. Compact
projections use `compact` with explicit per-field coverage. Even notes-only
text may be excerpted, with an explicit marker. The receipt retains all IDs.

## Optional priority ordering

Version 0.4.0a2 adds `--order priority`. The default `--order source` retains
the previous order and rendering algorithm. Selecting IDs with `--checks`
still happens first; the ranker never adds an unselected check to the details.

Policy `triage-priority-0.2` attempts details in these bands, in order:

| Band | Recorded condition |
| --- | --- |
| `collection_gap` | `failed`, `timeout`, `unavailable` or `unsupported` status |
| `reported_lead` | `complete` or `partial` with at least one recognized signal below |
| `partial_result` | Other `partial` checks |
| `context` | Remaining `complete` checks |
| `inactive` | `no_match`, `not_applicable` or `skipped` |

Ties retain source order, including ties with different numbers of signals.
There is no severity score. Every source check and status remains in the
inventory, including failed or unselected checks. The compact inventory does
not promise that every error note or data field fits the budget.

The initial signal allowlist is deliberately narrow:

| Check | Fields that can cause earlier placement |
| --- | --- |
| C005, F005, F006, K006 | A `strong` row in `flags`; a K006 `method`; F005 low-bit `findings` |
| F002 | `iend_reached: true` with a positive integer `trailing_bytes`; a nonempty string in `anomalies`; positive integer `risk_entry_count` |
| P002/R002 | Exact executable-stack-request label; for `format: pe`, positive `trailing_data.unclassified_bytes` or a nonempty anomaly string |
| P003/R003 | PE `symbol_sample` row with `analysis_lead: true` |
| P004/R004 | Exact selected ELF symbol name: gets, strcpy, strcat, sprintf, vsprintf, scanf, sscanf, system, popen, execve, win, flag or vuln |
| K002 | A candidate row with `encoding` equal to `hex` or `base64` |
| K003 | A nonempty string in `observations` |
| K005 | A key row with `status: complete` and a nonempty observation string |
| W005 | Recorded Git/environment content-indicator classification with `comparison.status: complete` |

These rules recognize claims; they do not re-parse artifacts, verify an RSA
observation, prove a dangerous function is reachable or repeat web controls.
Negative/inconclusive web classifications, HTTP 200 by itself, missing headers,
canary-only symbols and arbitrary urgency in titles/notes do not receive a
lead band. Unknown IDs/fields/shapes remain in their status band. Boolean
counts are not positive integers. An edited report can still forge a recognized
signal. The complete collector payload remains outside structural validation.

`ordering.detail_order` records all selected checks in attempted rendering
order, including ones whose details are ultimately omitted. `ordering.ranks`
records a band and fixed reason codes for each selected check in priority mode;
it is empty in source mode. `selected_check_ids` and `unselected_check_ids`
retain source order; `check_details` follows the actual attempt order. The
policy identifier is versioned so future rule changes can be distinguished.
Identical input/arguments/version produce identical Markdown and ordering;
the receipt's new `rendered_at` timestamp varies.

Ranking changes check order only. It does not move observations within a large
check, adapt the 6,000-byte detail excerpt, optimize a token budget or guarantee
that important detail survives. The existing greedy full/excerpt, notes-only,
then omitted fallback remains in use. The priority-mode explanatory paragraph
also consumes bytes and can change which later context blocks fit. Use a larger
budget or `--checks` when necessary and inspect the receipt.

Version 0.4.0a3 separately adds `--detail compact` for selected PNG F002/JWK K005
fields, with source locations and omission counts. It addresses two reproduced
within-check losses without changing the ordering policy. Standard detail stays
the default; unsupported shapes/statuses and space-limited projections fall back
explicitly. See [compact profiles and their limits](COMPACT.md).

The [synthetic corpus](../examples/brief-corpus.json) and
[evaluation script](../examples/evaluate_briefs.py) provide 18 hand-authored
report cases at 8 KiB, including six negative controls. The committed
[evaluation result](../examples/priority-evaluation.json) records both modes,
marker retention, bands, bytes and inventory checks. These constructed cases
exercise the policy under verbose preceding context; they are not a sample of
real CTF workloads or evidence of analyst-time improvement.

```bash
python examples/evaluate_briefs.py --out ./runs/brief-evaluation
```

The optional new output directory contains every synthetic source report, both
Markdown variants and their receipts, plus `evaluation.json`. No source
artifact exists or is examined in these synthetic report cases. Existing output
paths are refused. Use the installed package or `PYTHONPATH=src`.

## Rendering limits

The byte budget includes fences, headings and omission notices.

Output files use mode 0600 and the new directory uses 0700. Existing paths,
including symlinks, are not overwritten. An operational write failure may leave
an incomplete new directory; inspect the error and choose a new destination.

## Exit codes and machine output

`validate` and `brief` return 0 on successful admission/rendering. A source
report containing failed checks can still validate successfully: validation
does not rerun those checks or change their statuses. There is no `--strict`
option for reuse; automation can inspect `status_counts` and selected statuses.

Exit 2 means invalid input, an unsupported report/profile, an invalid selection
or an input/output error. Interruption returns 130. `validate --json` returns
structured `status: valid` metadata on success, or `invalid`, `unsupported` or
`error` with a fixed explanation. Argument-parser errors still use normal CLI
usage text. Non-Linux execution is rejected before these operations.

## Data handling and compatibility limits

The current best-effort redaction patterns are reapplied to rendered check and
target data. The original JSON remains unchanged. Reuse cannot retroactively
apply every format-specific omission rule to older/edited reports, nor identify
all encoded or mislabeled secrets. Read the input and output before sharing.
An imported instruction remains untrusted text, even when its envelope is valid.

The parser runs in-process with bounded input. It is not an OS sandbox, a
forensic chain-of-custody system, a signature verifier or an audit of all
collector formats. Manual Kali acceptance remains pending; current regression
results and archived-example checks are recorded in [VALIDATION.md](VALIDATION.md).

The committed [single-check example](../examples/jwks-brief.md) is actual output
from selecting K005 from the accompanying public JWKS report. It was copied
from `context.md`; reproduce the command above to obtain its full `reuse.json`
receipt. Hashes and timestamps describe that one documented run.
