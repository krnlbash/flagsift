# Validation record

Results belong to a specific version and environment. A passing regression suite
is not a security audit, full format-conformance result or proof of CTF usefulness.
Maintainer-reported Kali observations below are distinguished from checks run in
the development environment; the underlying Kali logs/artifacts were not supplied
with that report for independent replay.

| Version / state | Environment | Evidence and result |
| --- | --- | --- |
| 0.1.0a1 original | Ubuntu 24.04.3, Python 3.12.14; 2026-10-11 UTC | Installed package: 59 tests passed, no skips |
| 0.1.0a1 original, then local curl patch | Kali rolling, Python 3.14.7; maintainer report dated 2026-10-15, Asia/Karachi | Maintainer reports 59/59 original tests, then 60/60 with the curl diagnostic regression |
| 0.1.0a2 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-14 UTC (2026-10-15 Asia/Karachi) | Fresh installed package: 72 tests passed, no skips; Kali rerun pending |
| 0.2.0a1 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-20 UTC | Fresh installed package: 94 tests passed, no skips; Kali and independent PCAPNG-reader comparison pending |
| 0.2.0a2 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-21 UTC | Fresh installed package: 126 tests passed, no skips; combined Kali acceptance deferred |
| 0.2.0a3 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-22 UTC | Fresh installed package: 158 tests passed, no skips; manual Kali and independent packet-reader comparison deferred |
| 0.3.0a1 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-22 UTC | Installed final wheel: 180 tests passed, no skips; custom-CA HTTPS fixtures verified; combined Kali acceptance deferred |
| 0.3.0a2 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-23 UTC | Fresh installed wheel: 211 tests passed, no skips; dynamic-fallback regressions and demo verified; manual Kali testing pending |
| 0.3.0a3 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-23 UTC | Fresh installed wheel: 243 tests passed, no skips; public JWK/JWKS and private-field omission fixtures verified; manual Kali testing pending |
| 0.4.0a1 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-24 UTC | Fresh installed wheel: 279 tests passed, no skips; 18 archived reports admitted/rendered; manual Kali acceptance pending |
| 0.4.0a2 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-24 Asia/Karachi | Fresh installed wheel: 298 tests passed, no skips; 18 synthetic ordering cases and 25 archived reports checked; manual Kali acceptance pending |
| 0.4.0a3 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-25 Asia/Karachi | Fresh installed wheel: 321 tests passed, no skips; actual generated PNG/JWKS loss cases, 100 archived-report renderings and unchanged standard output checked; manual Kali acceptance pending |
| 0.4.0a4 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-25 Asia/Karachi | Fresh installed wheel: 349 tests passed, no skips; 25 archived reports / 83 evidence copies and 28 unchanged briefs checked; manual Kali pending |
| 0.4.0a5 | Ubuntu 24.04.3, Python 3.12.14; 2026-10-25 Asia/Karachi | Fresh installed wheel: 375 tests passed, no skips; exact PNG trailer/hashes, seven saved reports and 28 unchanged briefs checked; manual Kali pending |
| 0.4.0a6 | Windows 11, Python 3.12.10; 2026-12-23 Asia/Karachi | Source tree, partial coverage only: 27 of 28 new tests passed with Linux flags approximated; complete Linux suite and manual Kali pending |
| 0.4.0a7 | Kali rolling 2026.3 under WSL 2, Python 3.14.11; 2026-12-25 Asia/Karachi | Installed package: 432 tests passed; 16 of 16 constructed flags found; `file` and ExifTool absent; manual maintainer acceptance pending |

## Environment details

| Component | Development host, directly observed | Kali, as reported by maintainer |
| --- | --- | --- |
| OS | Ubuntu 24.04.3 LTS, Linux x86_64 | Kali Linux rolling, 2026-10-15 |
| Python | 3.12.14 | 3.14.7 |
| file | 5.45 | 5.47 |
| GNU readelf | Binutils 2.42 | Binutils 2.47 |
| OpenSSL CLI / curl TLS backend | 3.0.13 / OpenSSL 3.0.13 | CLI 3.6.4; curl backend not supplied |
| Python ssl library (0.3.0a1–0.4.0a5 runs) | OpenSSL 3.5.8 | Not supplied |
| curl | 8.5.0 | 8.22.0 |
| ExifTool | Not installed; unavailable handling exercised | 13.55, found by doctor; forensic category runs reported successful |
| Installation | Offline wheel build, fresh venv, installed wheel | git clone, venv, pip install .; later editable installation |

The Kali installation method does not change the maintainer's publishing
preference: all GitHub updates and releases use the browser.

## 0.4.0a7 development verification

Installed from the source ZIP into a fresh virtual environment on Kali rolling
2026.3 under WSL 2, with Python 3.14.11, GNU readelf 2.47.50, OpenSSL 3.6.3 and
curl 8.21.0. `file` and ExifTool were not installed, so their collectors were only
tested as unavailable. These checks were automated, not a manual maintainer session.

```text
wired2ai 0.4.0a7
Ran 432 tests
OK
```

The first run had three failures. Those tests expected `--strict` to exit 0, but it
correctly exits 1 when `file` is missing; the tests now account for that. With a
stand-in `file` program the same tests also passed with exit 0.

The CLI found 16 of 16 expected practice flags and gave no strong candidate for four
controls; results match
[examples/practice-results.json](../examples/practice-results.json). Separate inputs
made with `gzip`, `base64`, `tr`, OpenSSL primes and `gcc` were also solved, and a ZIP
carved from a PNG opened correctly. A compiled XOR example exposed zero padding being
added to a flag name; this is fixed and has a regression test.

Scans of 706 ordinary Kali files (700 programs and 6 PNG images) and 209 Python files
on Windows produced no candidates. A strong 2,048-bit RSA modulus was reported as
`no_match` in about 1.5 seconds. Timings are from one computer.

The practice files were written alongside the features, so the result shows that the
techniques work, not how often they help. Real-CTF usefulness remains unmeasured.
The release contains 138 files: 68 example files and 70 remaining files.

## 0.4.0a6 development verification

This increment was developed on Windows 11 with Python 3.12.10, without a local
Linux host. wired2ai targets Linux, so **these results are not a complete suite
run**. No wheel was built. Check the hosted Linux result for the release commit.

The new tests ran from the source tree with missing Linux open flags stubbed and
the platform check bypassed. 27 of the 28 new methods passed; the remaining one
carves a reported range and needs Linux directory descriptors. The 0.4.0a5 and
0.4.0a6 suites were run the same way: no inherited test that passed for 0.4.0a5
failed for 0.4.0a6. Inherited tests that need Linux failed for both versions.

Covered cases include exact ranges for 15 prefix/tail combinations, independently
opened with Python's `zipfile`; comments; adjusted offsets; nested, separate and
overlapping archives; every truncation length; two changed values at every byte
of a small fixture; a 200,000-signature flood; ZIP64; limits; and capture/JSON
exclusion. Stubbed member-access methods confirm that no member is opened.

F002 parser output matched 0.4.0a5 exactly for the 13 published source ZIPs and
`examples/compact-demo.png`. Parser results for six constructed inputs are in
[examples/zip-evaluation.json](../examples/zip-evaluation.json). They come from the
built-in parsers, not a collection report. See [ZIP.md](ZIP.md).

Real-CTF usefulness, manual Kali acceptance and every earlier pending gate remain
open. The release contains 130 files: 66 example files and 64 remaining files.

## 0.4.0a5 development verification

Verified on 2026-10-25; the installed suite finished at
21:37:58 Asia/Karachi (16:37:58 UTC).

Built a wheel offline and installed it into a fresh virtual environment. Tests
ran outside the repository with `PYTHONPATH` unset; package imports resolved
to that environment's `site-packages` installation.

```text
wired2ai 0.4.0a5
Ran 375 tests in 7.506s
OK
```

All 375 tests passed without skips. The 26 new methods exercise exact first,
middle, last and complete-file ranges; independent hashes; decimal/hex counts;
invalid input; the actual 16 MiB artifact boundary and one extra byte; whole-source
limits; symlinks/FIFOs/directories; refusal to overwrite; private file modes;
source preservation; directory replacement; failed writes; CLI exits and receipt
separation. Socket/subprocess doubles reject any attempted network or native
command use. Crafted private-marker, JSON and capture bytes remain exact in
explicit raw artifacts but absent from receipts. An archive with a `../` member
is copied only as raw bytes, without member extraction.

An independent chunk/CRC walk in the suite locates the committed PNG's IEND end
at offset 5899. Its complete size is 5926 bytes. The installed CLI copied the
following 27 bytes into [examples/png-carve/](../examples/png-carve/) and recorded
the complete source SHA-256, selected interval and artifact SHA-256. Independent
hash/slice checks matched; source bytes, permissions and observed modification/
change times were unchanged. A 28-byte request from the same offset returned
exit 2 and created no output directory. A fresh installed forensics collection's
F002 trailing offset/length agreed with the selection. This is a constructed
fixture, not independently established usefulness on a real challenge.

All seven historical collection examples still passed evidence-copy verification.
Their briefs matched installed 0.4.0a4 except for the version heading under both
orders and both detail modes (28 comparisons). Existing collector code and
historical example artifacts were unchanged. This increment does not repeat or
extend the broader archived-corpus claims recorded under previous releases.

The release contains 124 files: 63 example files and 61 remaining files. Packaging
compares all 21 runtime modules with the tested wheel, checks relative links and
the new example hashes, and verifies ZIP bytes and Windows attributes.

Manual Kali acceptance remains **pending**, including previous increments.
ExifTool is unavailable on this host and hosted GitHub Actions is unverified.
Carved bytes are raw and unredacted; no safe-to-run claim follows from mode 0600
or a hash. Output writes are not atomic and may leave partial files on failure.
No automatic boundary discovery, archive decompression, acquisition guarantees,
real-CTF usefulness or model-accuracy claim is validated. See [CARVE.md](CARVE.md).

## 0.4.0a4 development verification

Verified on 2026-10-25; the final installed suite finished at
13:59:32 Asia/Karachi (08:59:32 UTC).

Built a wheel offline and installed it into a fresh environment. Tests ran
outside the repository with `PYTHONPATH` unset; imports resolved to the new
`site-packages` installation.

```text
wired2ai 0.4.0a4
Ran 349 tests in 7.374s
OK
```

All 349 tests passed without skips. The 28 new methods cover actual example
copies, missing/changed records, byte hashes, explicit-directory scope, unknown
file non-enumeration, input immutability, JSON and read limits, literal numbers,
malformed inputs, directory-descriptor pinning, change/short-read handling,
1,024-record inventories, CLI exits and private demo files. Socket/subprocess
doubles enforce offline operation. This is regression evidence, not an audit
or performance benchmark.

Boundary cases include exactly 8 MiB per sidecar, one extra byte, and exactly
16 MiB aggregate reads. Invalid bytes consume budget too. Symlinks, FIFOs and
directories receive no content reads. The decimal regression compares
9007199254740992.0 and 9007199254740993.0: normal float decoding equates them,
but verification preserves the original tokens and reports a difference.

Installed 0.4.0a3 was restored from its saved archive for the baseline. All three
harmless copied-run reports pass its report-only validation. Installed 0.4.0a4
produced these actual CLI results:

| Case | Expected-copy result | Overall status / exit |
| --- | --- | --- |
| Clean | Two matches | Consistent / 0 |
| E002 missing | One match, one missing | Inconsistent / 1 |
| E002 stdout changed | One match, one mismatch | Inconsistent / 1 |

`examples/verification-demo.json` contains actual generated results, reproduced
by `examples/make_verify_demo.py`. Source producer fields remain historical
0.4.0a1 data. No collector was rerun for those copies.

Archived-run checks covered 39 report occurrences across six preserved
0.3.0a1–0.4.0a3 archives, representing 25 distinct reports and 83 evidence records.
Every expected copy matched. All seven current collection examples also rendered
identically to installed 0.4.0a3 except for the version heading, under both orders
and both detail modes (28 comparisons). Earlier example artifacts stay unchanged.

The release contains 119 files: 61 example files and 58 remaining files. Packaging
compares all 20 runtime modules with the tested wheel, validates relative links
and example hashes, and checks ZIP content bytes and Windows attributes.

Manual Kali acceptance remains **pending**, including earlier increments.
Hosted GitHub Actions and ExifTool on this host remain unverified. A consistent
report/copy pair can be fabricated together. Unexpected files, authenticity,
real-CTF usefulness, model accuracy and analyst time savings are outside these
results. See [VERIFY.md](VERIFY.md).

## 0.4.0a3 development verification

Verified on 2026-10-25; the installed suite finished at 09:45:55 Asia/Karachi
(04:45:55 UTC). Built a wheel offline and installed it into a fresh virtual
environment. Tests ran outside the source repository with `PYTHONPATH` unset;
imports resolved to that environment's `site-packages`.

```text
wired2ai 0.4.0a3
Ran 321 tests in 7.029s
OK
```

All 321 tests passed, with no skips. The 23 new methods cover actual parser
outputs, independent PNG CRC/pixel/trailer verification, positive and negative
projection cases, original JSON pointers and sanitization markers, omission
counts, malformed fields, whole-value byte caps, notes/reference/row limits,
dynamic fences, tight-budget fallback, complete 128-check inventories, stable
selection and ordering, default behavior, offline operation, private output
permissions and no overwrite. The elapsed test time is not a performance claim.

Before implementation, installed 0.4.0a2 reproduced within-check detail loss
using two generated inputs: a valid one-pixel PNG with 183 chunks and a 27-byte
trailer, and a 16-key public JWKS with a square-modulus observation on the last
key. Both focal checks were complete. Their standard excerpts lost those fields
even when each was the only selected check under a 32 KiB overall budget.

The installed 0.4.0a3 CLI collected fresh reports from the committed inputs,
validated both, and rendered each in standard/compact detail at 8 and 32 KiB:

| Focal check | Standard, 8 KiB | Standard, 32 KiB | Compact, either budget |
| --- | --- | --- | --- |
| PNG F002 | 2,250-byte notes-only brief; trailer missing | 8,198-byte excerpt brief; trailer missing | 4,501-byte brief; trailer fields retained |
| JWK K005 | 2,454-byte notes-only brief; square observation missing | 8,213-byte excerpt brief; square observation missing | 6,493-byte brief; last-key observation retained |

Sizes count the complete Markdown, not just the compact block. All eight briefs
fit their requested budgets and retained the full source status inventory.
Every displayed source pointer resolved to the expected sanitized value: 13 PNG
data fields, and 28 JWK data fields plus one check note. PNG omitted 918 of 931
source data values; JWK omitted 195 of 223. The JWK profile attempted three key
rows but retained fields from only two, explicitly reporting 14 rows without
fields. These counts concern the imported JSON, not complete original artifacts.
Source report bytes and hashes remained unchanged. Output hashes were recomputed.

The full PNG collection had five complete, one partial, one not-applicable and
one unavailable check; ExifTool is absent on this host. Its focal F002 was
complete. The JWKS collection had four complete and five intentionally skipped
checks. These fixture results do not imply that every category check completed.
The generator, actual PNG brief and per-case comparisons are in `examples/`;
see [COMPACT.md](COMPACT.md) for reproduction and the exact projection contract.

Compatibility checks admitted 32 archived report occurrences from the five
preserved 0.3.0a1–0.4.0a2 ZIPs, representing 25 distinct report hashes. All 25
rendered within 8 KiB in both orders and both detail modes (100 renderings),
preserving producer provenance and source inventories. The seven current
collection examples rendered byte-identically to installed 0.4.0a2 in both
orders after changing only the renderer version in the opening heading
(14 comparisons). Existing collection examples remain historical 0.4.0a1 data.
The earlier 18-case priority evaluation retained its 2/12 versus 12/12 positive
marker counts, with no negative controls promoted and no changed expected bands.

The release includes 114 source files. Packaging compares all 19 runtime modules
against the tested wheel, checks relative documentation links and example
hash/reference consistency, and audits archive bytes and Windows attributes.
Browser publishing uses two batches: 59 example files and 55 remaining files.

Manual Kali acceptance remains **pending**, including earlier increments.
These are constructed regression cases, not independent real-CTF measurements.
The compact profiles cover PNG and public JWK fields only, can omit useful
material, and do not authenticate source claims or improve collector coverage.
Hosted GitHub Actions, ExifTool on this host, model accuracy and analyst time
savings remain unverified.

## 0.4.0a2 development verification

Verified on 2026-10-24; the installed suite and environment checks finished at
17:17:55 Asia/Karachi (12:17:55 UTC). Built a wheel offline and installed it into
a fresh virtual environment. Tests ran outside the source repository with
`PYTHONPATH` unset; imports resolved to that environment's `site-packages`.

```text
wired2ai 0.4.0a2
Ran 298 tests in 5.517s
OK
```

All 298 tests passed, with no skips. Nineteen new test methods cover priority
bands and stable ties; failures versus leads; unknown and malformed field types;
strict integer/boolean distinctions; negative controls for missing headers,
HTTP 200, inexact names and canary-only symbols; selection versus rendering
order; default-source compatibility; redaction and Markdown fences; all 128
source statuses under an 8 KiB budget; repeat-render determinism; private
outputs and no overwrite. Socket/subprocess test doubles enforce offline CLI
operation. The test duration is one regression result, not a timing benchmark.

The installed package ran the committed 18-case synthetic report evaluation:

| Metric at an 8 KiB budget | Source order | Priority order |
| --- | --- | --- |
| Positive-case exact markers retained | 2 / 12 | 12 / 12 |
| Negative controls promoted to a lead/gap band | Not ranked | 0 / 6 |
| Complete source status inventories | 18 / 18 | 18 / 18 |
| Outputs within the complete byte budget | 18 / 18 | 18 / 18 |

Expected bands were hand-labeled before running the comparison; all 18 matched.
The corpus intentionally puts verbose background context before a focal check.
It demonstrates this policy's behavior under constructed budget pressure, not
representative task performance. Priority adds an explanatory paragraph; in two
negative web cases that overhead reduces the focal detail to notes-only. The
greedy fallback can also allow a later small check when an earlier large one
does not fit. It is not a globally optimal selection algorithm. No model was
called, and hallucination reduction or analyst time savings were not measured.

Reproduce the result with the installed interpreter:

```bash
.venv/bin/python examples/evaluate_briefs.py --out ./runs/brief-evaluation
```

The committed `examples/priority-evaluation.json` includes per-case results.
The optional output directory retains all synthetic source reports, both
rendered variants and their receipts. Tests recompute source/Markdown hashes.

The installed reader also validated 25 actual reports from preserved archives:
five from 0.3.0a1, six from 0.3.0a2, seven from 0.3.0a3 and seven from 0.4.0a1.
All rendered in both orders at 8 KiB (50 renderings) with original provenance.
For the seven committed collection examples, the source-order Markdown was
byte-identical to the installed 0.4.0a1 renderer after changing only the renderer
version in the opening heading. This is fixture compatibility, not proof that
every old report fits the import bounds or has valid collector-specific data.

The new actual JWKS priority example is 6,563 bytes, puts K005 first, retains
all nine check details and identifies the saved producer as 0.4.0a1. Source and
Markdown hashes match its receipt. The seven existing collection reports and
old single-check brief remain unchanged as historical compatibility fixtures.
No fresh category collection claim is made for those examples in this release;
the full integration suite still exercises the category collectors.

The release includes 106 source files. Packaging checks all 18 runtime modules
against the tested wheel, validates relative documentation links and example
hash/reference consistency, and audits ZIP contents and Windows attributes.
Browser publishing uses two batches: 54 example files and 52 remaining files.

Manual Kali acceptance stays **pending**, including the earlier increments.
Hosted GitHub Actions, ExifTool on this host, independent real-CTF prioritization
and model-accuracy/time-saving claims remain unverified. The ranker reads source
claims; it does not authenticate or independently recheck them.

## 0.4.0a1 development verification

Verified on 2026-10-24 UTC; the final installed suite finished at 07:18:08 UTC.
Built the final wheel offline and installed it into a new virtual environment.
Tests ran outside the source repository with `PYTHONPATH` unset; the imported
package path was the new environment's `site-packages`. Packaging compared all
runtime module bytes against that tested wheel.

```text
wired2ai 0.4.0a1
Ran 279 tests in 4.565s
OK
```

All 279 tests passed without skips, including 36 new admission, rendering and CLI
test methods. The duration is one regression result, not a benchmark. Coverage:

- Current seven example reports and supported producer-version/category envelope
  fixtures; unsupported versions and missing/extra fields are refused.
- Duplicate JSON names including escaped aliases, malformed UTF-8/JSON,
  non-finite numbers, surrogate characters and escaped-name collisions.
- Exact/over boundaries for 8 MiB input, 32-container depth, 1,048,576-character
  strings, 128 checks and 1,024 evidence records; node/delimiter and numeric caps.
- Unique/category-consistent check IDs, evidence existence and cardinality,
  nested probe/control references, TLS evidence kinds and declared reference sets.
- Boolean-versus-integer recorded limits, request counts/budgets, timestamp
  calendars/timezones and target/snapshot/C001 hash/size agreement.
- Untrusted collector shapes render generically without depending on live
  collector summaries. Validation remains narrower than full collector-data
  correctness; malformed category payloads are not all detected.
- Check selection, source ordering, complete UTF-8 byte budgets, long Unicode
  metadata/notes, extreme backtick runs, HTML/control text, excerpt/omission
  records and independent recomputation of the rendered-file hash.
- Reapplication of best-effort secret patterns, unchanged input contents,
  explicit producer-versus-renderer identity, private output permissions and
  no overwrite. Invalid imports/selections create no output directory.
- Subprocess and socket creation are blocked by test doubles during reuse.
  Recorded command sentinels never execute; invalid sibling evidence links
  are not read. Missing inputs, directories, symlinks and FIFOs fail promptly.
- Source failed-check statuses remain failed while structural validation can
  still succeed. Machine JSON distinguishes invalid, unsupported and I/O errors.

The final installed reader also admitted and rendered real report bytes from
three preserved source archives, with an 8 KiB brief budget each:

| Archived producer | Reports checked |
| --- | --- |
| 0.3.0a1 | 5 |
| 0.3.0a2 | 6 |
| 0.3.0a3 | 7 |

All 18 passed the supported import profile and rendered within budget with their
original producer version retained. This is compatibility for those archived
examples, not proof that every possible older report fits the import bounds.
Earlier 0.1/0.2 producer labels were exercised with envelope fixtures; original
archives from those versions were not replayed in this session.

The final installed CLI regenerated all seven collection examples, then validated
the new reports through `validate --json`. Results remain:

| Example | Actual collection statuses |
| --- | --- |
| Literal crypto | 7 complete, 2 not applicable |
| Public JWKS | 4 complete, 5 skipped |
| PCAPNG | 5 complete, 3 skipped |
| PE / RE | 9 complete |
| Packet headers | 4 complete, 3 skipped, 1 partial |
| Local HTTPS with explicit CA | 5 complete; nine evidence records |
| Dynamic soft-404 | 5 complete; eight HTTP records; both W005 classifications inconclusive |

The installed `brief` command selected only K005 from the new JWKS report with
an 8 KiB budget. The actual `context.md` was 3,766 bytes, contained the complete
selected check and listed the other eight as unselected. Its receipt matched
the source report hash and the rendered-file hash. That Markdown is committed
as `examples/jwks-brief.md`; the command reproduces the accompanying receipt.
Packaging checks the committed example sidecars and references separately;
the importer intentionally does not open arbitrary sibling evidence files.

The release contains 100 source files. Archive entries, relative documentation
links, example input hashes, output budgets and runtime-wheel byte agreement
were checked during packaging. No external JSON Schema validator, full JOSE
validator or complete collector-data audit is claimed.

Manual Kali acceptance stays **pending** at the maintainer's request, including
all earlier increments. Hosted GitHub Actions and ExifTool on this development
host remain unverified. The new importer is bounded and offline, not an OS
sandbox, authenticity verifier or demonstration of LLM accuracy/time savings.

## 0.3.0a3 development verification

Verified on 2026-10-23 UTC; the final installed suite finished at 16:01:07 UTC.
Built the final wheel offline and installed it into a fresh virtual environment.
Ran the suite outside the repository with `PYTHONPATH` unset and confirmed the
import came from that environment's `site-packages`. Runtime source bytes were
compared against the tested wheel during packaging.

```text
wired2ai 0.3.0a3
Ran 243 tests in 4.056s
OK
```

All 243 tests passed with no skips. This adds 31 JWK test methods and one
literal-RSA integer-serialization regression to the previous 211. Tests cover:

- Single JWK and indexed JWKS public RSA values, bit lengths and JSON paths;
  canonical base64url, zero, leading zeroes, unused bits, padding and wrong types.
- Exact and over-limit cases for 256 KiB JSON, 16-level nesting, 8,192 structural
  delimiters, 32,768-character strings, 16-key selection and 8,192-bit integers.
- Duplicate names after escape decoding, duplicates in unknown/unselected data,
  malformed UTF-8/JSON, non-finite constants, UTF-8 BOM and unsupported UTF-16/32.
- Empty/mixed/invalid/unsupported key sets, strict-mode exit semantics, bounded
  Markdown summaries and references to the complete E001 snapshot.
- Omission of private/symmetric fields and arbitrary metadata values/names from
  JSON, Markdown, evidence files and CLI output across all file categories.
  JSON runs are checked with a runner that rejects any native-tool invocation.
- Flat literal n/e/c JSON remains available; long hex integers cannot overflow
  the decimal conversion guard. Existing literal and JWK arithmetic agree.
- OpenSSL generates a disposable 1024-bit test RSA key. Its PKCS#1 DER integers
  supply an independent serialization fixture: the report's public n/e match,
  and neither base64url nor decimal forms of the private components appear in
  any export. This is a format test, not a key-strength recommendation.

A separate previous-version replay used the committed 0.3.0a2 CLI on the same
harmless synthetic JSON object with a sentinel in its `d` field. The sentinel
appeared in the old generic string export and was absent from 0.3.0a3 exports.
This demonstrates the specific JSON omission regression; it is not proof of
universal secret detection or a broad privacy audit. Encoded/embedded containers
outside the gate remain an explicit limitation.

The installed CLI regenerated all seven documentation reports:

| Example | Actual results |
| --- | --- |
| Literal crypto | 7 complete, 2 not applicable |
| Public JWKS | 4 complete, 5 skipped; one evidence record |
| PCAPNG | 5 complete, 3 skipped |
| PE / RE | 9 complete |
| Packet headers | 4 complete, 3 skipped, 1 partial |
| Local HTTPS with explicit CA | 5 complete; nine evidence records |
| Dynamic soft-404 | 5 complete; eight HTTP records; both W005 classifications inconclusive |

The new public JWKS fixture exports n/e=3233/17 and 49/3, with a perfect-square
observation for the second modulus. Private keys used by tests were temporary;
the committed example contains only public toy parameters. JSON example hashes,
evidence references and Markdown budgets were checked during packaging. No full
JOSE conformance validation or external JSON Schema validator is claimed.

Manual Kali testing is **pending**, as requested. The current automated results
are from Ubuntu/Python 3.12; they do not extend the maintainer's historical Kali
result to this version. ExifTool was unavailable on this host, hosted GitHub
Actions has not been observed, and real-world JWK/CTF effectiveness, other key
types, signature/trust verification and universal secret detection remain unverified.

## 0.3.0a2 development verification

Verified on 2026-10-23 UTC; the installed suite finished at 05:40:36 UTC.
Built a wheel offline, installed it in a new virtual environment, and ran the
suite outside the source repository with `PYTHONPATH` unset. The imported
package was the new environment's `site-packages`. Runtime source bytes were
compared with the tested wheel during packaging.

```text
wired2ai 0.3.0a2
Ran 211 tests in 3.636s
OK
```

All 211 tests passed with no skips, including 31 new soft-404 test methods.
This duration is one regression result, not a throughput benchmark. Tests cover:

- Exact and normalized fallback matches, reflected paths/URLs/basenames and
  percent/JSON-slash forms, selected timestamps/UUIDs/hex/decimal identifiers.
- Long-body three-token-group similarity and exclusion of short/repetitive
  bodies from fuzzy scoring. A short path basename cannot rewrite unrelated words.
- Rotating Git-HEAD-shaped hex and environment-shaped error responses; distinct
  artifacts against stable 404/410 controls still retain content indicators.
- Inconsistent control bodies/status/media types, controls that themselves
  match artifact formats, duplicate/insufficient controls and non-200 probes.
- Authentication/redirect/rate-limit/server-error controls, failed/partial
  requests, strict UTF-8 admission and actual 65,536/65,537-byte and
  8,192/8,193-token boundaries. No prefix-only exposure verdict is produced.
- Real loopback runs with four distinct controls, correct directory/suffix
  placement, no control redirects followed, request-budget omissions and
  completed network responses with limited comparisons.
- Assignment-name selection at 51 names retaining 50, explicit partial notes,
  per-request evidence references, no body/value/feature export and W005
  classifications retained in an 8 KiB brief. Strict mode does not mistake
  a completed inconclusive result for a process failure.

The committed 0.3.0a1 web classifier was also loaded separately and applied to
fixed synthetic response objects using its original single-control interface.
The same probe/control bytes produced these before/after results:

| Fixture | 0.3.0a1 classifier | 0.3.0a2 classifier |
| --- | --- | --- |
| Different rotating 40-hex responses | Git HEAD content indicator | Inconclusive |
| Reflected-path assignments with changing request identifiers | Environment content indicator | Inconclusive |

This comparison exercises the old/new classification logic; it is not a replay
of an entire old-package HTTP run or a measured real-world detection rate.
All integration servers were disposable loopback fixtures. The new installed
CLI regenerated the six documentation examples:

| Example | Actual results |
| --- | --- |
| Crypto | 7 complete, 1 not applicable |
| PCAPNG | 5 complete, 3 skipped |
| PE RE | 9 complete |
| Packet PCAP | 4 complete, 3 skipped, 1 partial |
| Custom-CA HTTPS | 5 complete; 8 requests, 9 evidence records; distinct Git/environment indicators |
| Dynamic soft-404 | 5 complete; 8 requests, 8 evidence records; both W005 classifications inconclusive |

The inherited TLS tests were updated for the eight-request probe plan and still
verify snapshot reuse, hostname/expiry/issuer rejection, environment isolation
and redirect scope. No TLS trust bypass or new runtime dependency was added.
Report/reference/hash and package-integrity checks were performed; no external
JSON Schema validator is installed. Hosted GitHub Actions and ExifTool on this
host remain unverified. Manual Kali testing is explicitly **pending** at the
maintainer's request, including all accumulated changes. See
[web-control limits](WEB-CONTROLS.md); this heuristic still permits false positives
and false negatives and requires manual interpretation.

## 0.3.0a1 development verification

Verified on 2026-10-22 UTC; final suite finished at 06:52:34 UTC. Built the wheel
without a package-index connection and installed it in a new virtual environment.
After the final PEM-framing fix, rebuilt/reinstalled the wheel and reran the
suite outside the source repository with `PYTHONPATH` unset. The imported package
was the environment's `site-packages`, and packaged runtime bytes were checked
against the final source before release packaging.

```text
wired2ai 0.3.0a1
Ran 180 tests in 6.903s
OK
```

All 180 tests passed with no skips, including 22 added TLS test methods. The
6.903-second duration describes one regression run, not a performance benchmark.
The new tests generate disposable local CA/server certificates with OpenSSL and
use only loopback HTTPS. They cover:

- Correct-CA success and default/unrelated-CA rejection, with no HTTP GET received
  by the fixture on failed verification; wrong-host and expired leaf rejection.
- Successful scoped redirects, refusal of directory escape/origin changes/HTTP
  downgrade, request-budget enforcement and the same snapshot on all five probes.
- Replacement of the original bundle after acquisition, controlled CA environment,
  private file/directory permissions, exact bytes/hash/size and certificate counts.
- Multiple certificate blocks, comments, CRLF, malformed/truncated/foreign content,
  private-key material, symlink/FIFO/directory/size rejection, and 256 versus 257
  certificate blocks. Repeated unmatched BEGIN markers are rejected by a linear
  line-framing pass instead of repeatedly searching for a missing END marker.
- Input failure before any curl call/report creation; HTTPS-only CLI admission;
  curl option/CA-load failure reporting without a weaker retry; strict exit codes.
- Trust-to-response/check references, unique reference lists and omission of CA
  contents, original/private paths and synthetic secret values across every
  exported file. An 8 KiB Markdown budget remains enforced.

Python's SSL parser uses OpenSSL 3.5.8 on this host; curl 8.5.0 performs requests
with OpenSSL 3.0.13. These are distinct libraries, recorded separately above.
No Windows/macOS TLS backend, live public endpoint or custom revocation behavior
was validated. This does not close the manual Kali gate or establish broad
certificate/backend compatibility.

The installed CLI regenerated the existing crypto, PCAPNG, PE and packet reports
and added a report from `examples/make_https_demo.py`:

| Example | Actual check results |
| --- | --- |
| Crypto | 7 complete, 1 not applicable |
| PCAPNG | 5 complete, 3 skipped |
| PE RE | 9 complete |
| Packet PCAP | 4 complete, 3 skipped, 1 partial |
| Local HTTPS with explicit CA | 5 complete; six evidence records, including the trust configuration |

The HTTPS report retains a hash of its disposable CA and five verified curl
responses. The demo's keys/certificates are temporary and not included in the
repository. Ports, CA hashes and timings change between runs. Earlier fixture
bytes and their coverage limits are retained. Structural report/reference checks
were performed; no external JSON Schema validator is installed on this host.
Hosted GitHub Actions, ExifTool on this host, and combined manual Kali acceptance
remain unverified. See [TLS scope and reproduction](TLS.md).

## 0.2.0a3 development verification

The packet-header phase was verified locally on 2026-10-22 UTC. Manual Kali
acceptance remains deferred at the maintainer's request. Built a wheel offline,
installed it in a fresh virtual environment and ran tests outside the source
repository with `PYTHONPATH` unset. The imported package was the new environment's
`site-packages`, not the source tree.

```text
wired2ai 0.2.0a3
Ran 158 tests in 2.509s
OK
```

All 158 tests passed with no skips. The 32 added packet tests cover:

- A literal UDP wire fixture with independently specified byte offsets/ports;
  six supported link types, both classic-PCAP byte orders and timestamp units.
- PCAPNG mixed-endian sections and Enhanced/Simple/obsolete Packet Block forms;
  counts extending beyond F002's retained packet sample.
- VLAN and IPv6-extension count/byte bounds, IPv4 options and invalid lengths,
  fragments, IPv6 atomic/repeated fragment headers, and unsupported protocols.
- Truncated header prefixes, declared IP bounds versus Ethernet padding,
  incomplete captured payload with retained header evidence, UDP/TCP lengths,
  ARP framing and ICMP common prefixes.
- The actual 10,000/10,001-packet boundary, container scan limits, capped port/link
  tables, continuing counts for retained keys and late packet-issue provenance.
- Malformed containers discarding earlier header results, omission across all
  category overrides, absence of fixture addresses/payload markers in every
  exported file, and compact observations within an 8 KiB Markdown budget.

The installed CLI regenerated four documentation examples:

| Example | Actual check results |
| --- | --- |
| Crypto | 7 complete, 1 not applicable |
| PCAPNG | 5 complete, 3 skipped; F004 observes two IPv4/UDP packets |
| PE RE | 9 complete |
| Packet PCAP | 4 complete, 3 skipped, 1 partial; eight records and three packet issues |

The 647-byte packet fixture has five decoded, one fragmented, one truncated and
one unsupported record. Six records have decoded supported headers, including
the packet with a missing payload suffix. Ports and offsets agree with the
fixture's declared layout. Source hashes and report/evidence references were
checked during packaging; examples are actual CLI output, not hand-written
expected-result files.

The 2.509-second run is a regression result, not a performance benchmark. The
host has no tcpdump, tshark or capinfos, so independent packet-reader comparison
and broad real-capture compatibility remain pending. No network traffic was
captured or replayed; existing web integration tests use disposable loopback
servers. Existing ELF/PE integration checks remain in the same suite. The JSON
data schema is included as a field contract; no external JSON Schema validator
was installed for this run. See [packet scope](PACKETS.md) for limits.

## 0.2.0a2 development verification

The next phase expands static PE triage while retaining PCAPNG and earlier
reporting fixes. At the maintainer's request, manual VM testing is grouped into
a later session. Developer regression checks below do not close that gate.

Built the wheel offline and installed it into a fresh virtual environment.
The test process ran outside the repository with `PYTHONPATH` unset, importing
the package from the new environment's `site-packages`.

```text
wired2ai 0.2.0a2
Ran 126 tests in 2.211s
OK
```

All 126 tests passed with no skips, including 32 new PE test methods. The existing
header-only fixture was updated to declare its header extent explicitly, matching
the stricter supported PE admission checks. New coverage includes:

- PE32/PE32+ field and thunk widths; file-backed versus virtual-only mappings;
  overlapping mappings; entry-point absence; raw overlaps and section permissions.
- Every truncated prefix before the synthetic fixture's last raw section byte,
  hostile offsets/counts and optional-header/section bounds.
- Named/ordinal imports, an unbound IAT fallback, unresolved bound IATs,
  terminators, reserved thunk bits, unterminated/capped names and late API leads.
- A global 4,096-thunk cap across multiple DLLs and the exact 128-descriptor
  boundary, including verified terminators and explicit incomplete-count notes.
- Named, unnamed and forwarded exports, empty slots, invalid ordinal indices,
  null array RVAs, ordinal overflow, oversized counts and bounded aliases/details.
- Certificate addresses treated as file offsets, table framing/range failures,
  the 64-entry cap and conservative trailing-data classification.
- Section entropy provenance, escaped section names, independent collector
  failures and compact observations within an 8 KiB brief.

GNU objdump 2.42 independently decoded both synthetic PE variants and reported
the expected DLL/name/ordinal and forwarded-export declarations. Separate tests
used GNU as/objcopy/ld to build PE32 and PE32+ fixtures, then parsed their header,
entry-point and export evidence. No resulting PE file was executed. These are
independent construction/reader checks, not broad Windows-loader validation.

The installed CLI regenerated all three examples. Crypto produced seven complete
checks and one not applicable; PCAPNG produced four complete and three deliberately
skipped checks; PE RE triage produced nine complete checks. The PE input is 3,105
bytes, with two sections, two imports, three nonempty exports and 17 unclassified
trailing bytes after excluding its 16-byte framed synthetic certificate table.
Regeneration produced byte-identical input. The fake certificate payload is not
an Authenticode signature and was never described as trusted.

This run took 2.211 seconds; that is one regression run, not a benchmark. Real
MSVC/MinGW, packed/obfuscated, signed and malicious PE coverage remains pending,
as does the combined Kali session. Hosted GitHub CI remains unverified here.
See [PE scope](PE.md) for exact limits and deferred structures.

## 0.2.0a1 development verification

Built a wheel offline from the changed source with no runtime dependencies,
installed it into a fresh virtual environment, and ran the suite from outside
the source directory with `PYTHONPATH` unset. The import path was the fresh
environment's `site-packages`.

```text
wired2ai 0.2.0a1
Ran 94 tests in 2.212s
OK
```

All 94 tests passed with no skips. The 22 added PCAPNG test methods cover:

- A literal section-header fixture, both byte orders, mixed-endian sections,
  section-local interface resets, multiple interfaces and declared boundaries.
- Decimal/binary resolutions, negative offsets, 64-bit ticks, extreme allowed
  resolution exponents and exact integer arithmetic. File order is distinguished
  from chronological order; Simple Packet Blocks have no invented timestamp.
- Enhanced, Simple and obsolete Packet Blocks; inconsistent length observations;
  missing interfaces; malformed option lengths and duplicate timestamp options.
- Every nonempty truncated prefix of a small supported capture, corrupted
  lengths/trailers/magic and attacker-controlled oversized declarations.
- Actual traversal to the 100,000-block cap with distinct unknown types; section,
  interface, per-block option and global option caps; retained-sample counts.
- Opaque/decryption-secrets block omission and complete report export checks
  across auto/forensics/crypto/re/pwn category selections. The native runner is
  forbidden in this test to verify that generic collectors cannot bypass the
  PCAPNG metadata-only gate.
- CLI failed/unsupported/partial statuses, strict exit behavior and a compact
  capture summary within an 8 KiB Markdown budget.

The installed CLI generated both example reports in that release. Crypto produced
seven complete checks and one not-applicable check. PCAPNG produced four complete
checks and three explicitly skipped raw/native collectors, with two packet
records across two interfaces, 138 captured bytes, all 288 input bytes inspected,
no anomalies and no decryption-secrets blocks. Regenerating the synthetic capture
produced identical bytes and SHA-256:

```text
d51eefc5f087c47f0c16b5d46bb49fb0e7e1e1d95e00c001babbbb447d01766f
```

The demo contains synthetic Ethernet/IPv4/UDP bytes; this parser does not dissect
those protocols. No real traffic was captured or replayed. The host has no
Wireshark/capinfos/dumpcap installation, so no independent reader comparison is
claimed. The previous Kali real-capture test exercised 0.1.0a1's unsupported
status and does not validate this new parser. Duration above is one regression
run, not a throughput or security guarantee. See [PCAPNG scope](PCAPNG.md).

## 0.1.0a2 development verification

The package was built from the changed source without a package-index connection,
using build tooling already installed on the development host. The resulting
wheel was installed in a fresh virtual environment. The test process imported
`wired2ai` from that environment's `site-packages`, not from `src/`.

```text
wired2ai 0.1.0a2
Ran 72 tests in 1.872s
OK
```

All 72 tests passed and none were skipped. Duration describes this single local
run, not a performance guarantee. The suite includes 13 new test methods beyond
the original 59, plus strengthened existing assertions. New regression
assertions were first run against the old implementation and reproduced the
reported missing notes, diagnostic, byte-preservation and trailer issues.

This update verifies:

- Actual loopback connection refusal reports curl exit 7 and sends no optional
  probes. The test keeps an unlistening socket bound to avoid a port-reuse race.
- Stubbed DNS/transport failures exercise the error mapping without contacting
  public services; HTTP 403 still permits scoped probes on the local fixture.
- Request-budget exhaustion gives a completed/attempted count and reasons for
  incomplete exposure probes. Existing header, form, script, Git HEAD and
  secret-omission assertions inspect report contents, not only completion status.
- PNG trailing bytes appear in anomalies and a Markdown highlight with an offset
  and evidence reference. The lead survives an anomaly cap and an 8 KiB brief.
- Invalid PNG type bytes, including non-ASCII, NUL, escape and backslash bytes,
  retain escaped labels and exact hexadecimal bytes.
- String notes distinguish selecting 80 of 81 candidates from stopping a scan at
  2,000 candidates. Encoding tests cover exactly 12, 13 and 30 candidates and
  input beyond the 64 KiB sample boundary.
- Native output caps reach check notes. Partial notes precede data and can be
  retained alone when a long check does not fit the Markdown budget.

The included synthetic crypto example was regenerated using the installed
0.1.0a2 CLI: seven checks completed and one PEM check was not applicable.
The 0.1.0a2 archive contains that actual report. The current examples were
regenerated with the current package; each report records its own tool version and run time.

The TLS fixture now handles an expected `ConnectionResetError` during rejection
of its self-signed certificate. Unrelated server exceptions remain visible. No
server traceback appeared in this local run; the reported Python 3.14 noise fix
still needs confirmation on Kali.

## Maintainer's 0.1.0a1 Kali validation

The maintainer reports all 59 original tests passing. After applying the supplied
curl-error patch locally, a new regression failed without the patch, passed with
it, and the full suite passed at 60/60. The self-signed TLS rejection test passed
but emitted a server-thread `ConnectionResetError` traceback.

### Pwn and reverse engineering

`/bin/ls` was identified as a stripped PIE x86-64 ELF with full RELRO indicators,
a non-executable stack and an observed `__stack_chk_fail` symbol. The declared
libraries were `libselinux.so.1` and `libc.so.6`. `strcpy` was an imported-symbol
lead, not a vulnerability claim. `symtab_observed: false` and
`dynsym_observed: true` were consistent with the observed stripped file.

This manual run did not cover non-PIE, no-canary, executable-stack or PE samples.
Static indicators do not establish runtime mitigation coverage.

### Cryptography

| Input | Maintainer's observation |
| --- | --- |
| Base64 text | Six complete, one no_match, one not_applicable; K002 content was not inspected |
| Public PEM | K004 complete; K003 no_match, as expected |
| Private PEM | Generic header/strings/encoding/RSA previews suppressed; no private-key marker or selected key-body line found in output; K004 contained modulus and exponent, not private components |
| X.509 certificate | CN=test.local subject/issuer, dates and serial; no trust claim; K002 partial with unexplained selection cap in a1 |
| AES-256 encrypted PEM | No prompt or hang; most checks skipped |
| Literal n=3233, e=17, c=2790 in text and JSON | Consistent observations with source locations (line number versus JSON path) |
| n=49, e=3, c=80 | Perfect-square modulus, out-of-range ciphertext and conservatively worded small-exponent observation |

The private-key checks establish what those inspections found for those samples;
they do not establish complete secret-redaction coverage.

### Web

Testing used a local `http.server`. Both a clean fixture page and a server serving
the repository produced five completed checks with probes enabled. Logs showed
the entry page, robots, random missing-path control, Git HEAD and environment
requests. The first failure was reproduced as a server-not-listening case.
Closed-port results remained failed/partial/skipped rather than falsely complete.

The main failure note was too vague: `Incomplete HTTP response headers` obscured
curl's connection failure. The supplied patch and 60th test surfaced curl exit 7.
That fix is integrated in 0.1.0a2, which additionally skips optional probes on
DNS/connect failures without a response. The a1 failed-probe observations do not
describe a2's new skip policy.

The manual session did not inspect W003 forms/scripts, W005's Git HEAD 200
classification or header observations, and did not test redirects or a successful
trusted TLS connection. Local automated fixtures cover several of these paths;
that is separate evidence from the manual Kali run.

### Digital forensics

| Input | Maintainer's observation |
| --- | --- |
| Clean PNG | Seven chunks, valid CRCs, no trailing bytes |
| PNG with appended data | 25 trailing bytes at offset 14249; a synthetic flag string appeared among strings; a1 left anomalies empty |
| PNG with byte 40 overwritten | CRC mismatch at chunk offset 33; the invalid chunk-name byte rendered as a replacement character in a1 |
| PNG with byte 60 overwritten | CRC mismatch for pHYs at offset 51 |
| ZIP containing a.txt | Entry listed, no risks, no extraction; only a trivial ZIP was tested manually |
| Classic tcpdump PCAP | 17 records, link-type field 276 (LINUX_SLL2), plausible timestamps, no reported anomalies |
| Hand-built and real PCAPNG | F002 unsupported with an explanation; six other checks completed; no crash |

PNG trailing-data visibility and raw type-byte preservation are corrected in a2.
PCAPNG was explicitly unsupported in a1 and a2. Support starts in 0.2.0a1;
the historical Kali result above is not a test of the new parser.

## Earlier regression coverage retained

The original suite covers regular-file admission, symlink/FIFO/size rejection,
private snapshots and hashing, subprocess output/time limits and environment
isolation, redaction/fences/report permissions, real compiled ELF fixtures,
public-only private-key export, malformed PNG/ZIP/PCAP, scoped local HTTP probes,
redirect limits and rejection of a self-signed certificate. The ELF fixture uses
a sentinel to detect accidental target execution; no sentinel was created.

These checks do not replace a corpus of independently reviewed real challenges.

## Remaining coverage and release gates

- Run the complete 0.4.0a7 package on Kali, including ExifTool, the inherited
  a2 reporting fixes, probe skipping and the TLS test log. Record the installed
  OS/Python/tool versions; the new work does not close the earlier Kali gate.
- Inspect real dumpcap PCAPNG files, multiple interfaces/sections, snaplen
  truncation and decryption-secrets block omission. Compare supported counts
  and exact timestamps against an independent reader; retain harmless fixtures.
- Inspect custom-CA HTTPS behavior using the disposable demo, then a permitted
  lab CA. Repeat wrong-CA/wrong-host/expired-certificate and redirect checks, and
  inspect `target.tls`, W001–W005 and trust references manually on Kali.
- Run the soft-404 demo and inspect both W005 classifications, control request
  URLs and comparison metadata. Confirm eight requests without redirects,
  explicit partial results with a smaller budget, and the 50-name selection note.
- Broaden forensic fixtures: unsafe/absolute ZIP paths, encrypted and ZIP64
  containers, truncated PCAP, files near the 32 MiB limit and EXIF-rich images.
  ZIP64 is outside the current bounded parser's support; validate its rejection.
- Broaden binary fixtures: non-PIE, no-RELRO, executable-stack, no-canary and
  representative PE variants; absence of one symbol is not proof of no canaries.
- Compare PE imports/exports and section offsets on permitted MSVC/MinGW samples;
  include signed files and packed/overlapping layouts. Verify that unsupported
  structures and certificate trust remain explicit rather than inferred.
- Inspect actual base64/hex K002 observations and duplicate/oversized RSA input
  behavior manually; unit tests alone do not complete that acceptance task.
- Inspect public, private, malformed and mixed local JWK/JWKS on Kali. Confirm
  K005 public paths/counts, private/symmetric field omission in every export,
  JSON guards under category overrides and explicit limit/unsupported statuses.
  Keep test keys disposable and never upload their source or raw values.
- Run offline `validate` and `brief` on current and preserved local reports.
  Confirm source contents remain unchanged, invalid references/versions are
  refused, selected statuses survive, and receipt hashes match. Inspect output
  before sharing; validation is not authenticity or complete payload validation.
- Compare `brief --order source` and `brief --order priority` on the same saved
  reports. Inspect the versioned ranks, preserved statuses and omission records;
  reproduce the synthetic evaluation, then evaluate permitted real reports with
  independently labeled useful observations before making usefulness claims.
- Compare standard and compact detail on the generated PNG/JWKS inputs, then
  on permitted real reports. Inspect source pointers and omissions, especially
  partial JWK rows and large scalar fields; retain the original reports.
- Repeat explicit byte-range carving on Kali with the synthetic PNG and a
  permitted real artifact. Check source/artifact hashes and exact ranges
  independently; inspect invalid-range, existing-output and raw-data behavior.
- Triage `examples/zip-demo.png` on Kali, carve the reported range and open the copy
  with an independent ZIP tool. Repeat with a permitted real carrier file, and
  check overlapping, ZIP64 and `zip -A` inputs.
- Run `examples/make_practice.py --evaluate` on Kali, then try solved real challenges
  and record hits, misses and misleading candidates separately.
- A passing hosted GitHub Actions run remains unverified here. Check the actual
  Actions result after uploading this release.
- ARM Linux, other Python versions, parser fuzzing, strong isolation, forensic
  acquisition/chain of custody and secure erasure are not validated.
- Time savings, model accuracy, hallucination reduction and prompt-injection
  resistance remain unmeasured. No result here supports claims about them.

## Combined Kali acceptance session — pending

When ready, download/extract the updated source and create a virtual environment using the
README. From the folder containing `pyproject.toml`, install from source and run:

```bash
.venv/bin/python -m pip install .
.venv/bin/wired2ai --version
.venv/bin/wired2ai doctor --json
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/wired2ai triage /bin/ls --category pwn
.venv/bin/wired2ai triage /bin/ls --category re
.venv/bin/wired2ai triage examples/pe-demo.bin --category pwn
.venv/bin/wired2ai triage examples/pe-demo.bin --category re
.venv/bin/wired2ai triage examples/crypto-demo.txt --category crypto
.venv/bin/wired2ai triage examples/jwks-demo.json --category crypto
.venv/bin/wired2ai triage examples/pcapng-demo.pcapng --category forensics
.venv/bin/wired2ai triage examples/packet-demo.pcap --category forensics
.venv/bin/python examples/make_https_demo.py --out ./runs/https-acceptance
.venv/bin/python examples/make_soft404_demo.py --out ./runs/soft404-acceptance
.venv/bin/wired2ai validate examples/jwks-report/report.json --json
.venv/bin/wired2ai brief examples/jwks-report/report.json --checks K005 --markdown-kib 8 --out ./runs/reuse-acceptance
.venv/bin/wired2ai brief examples/jwks-report/report.json --order priority --markdown-kib 8 --out ./runs/priority-acceptance
.venv/bin/python examples/evaluate_briefs.py --out ./runs/brief-evaluation
.venv/bin/python examples/make_compact_demo.py --out ./runs/compact-inputs
.venv/bin/wired2ai triage ./runs/compact-inputs/compact-demo.png --category forensics --out ./runs/compact-png
.venv/bin/wired2ai triage ./runs/compact-inputs/compact-jwks.json --category crypto --out ./runs/compact-jwks
.venv/bin/wired2ai brief ./runs/compact-png/report.json --checks F002 --order priority --detail compact --markdown-kib 8 --out ./runs/png-compact
.venv/bin/wired2ai brief ./runs/compact-jwks/report.json --checks K005 --order priority --detail compact --markdown-kib 8 --out ./runs/jwks-compact
.venv/bin/wired2ai verify examples/crypto-report/report.json --evidence-dir examples/crypto-report/evidence --json
.venv/bin/python examples/make_verify_demo.py --out ./runs/verify-demo
.venv/bin/wired2ai carve examples/compact-demo.png --offset 5899 --length 27 --out ./runs/png-tail
.venv/bin/wired2ai triage examples/zip-demo.png --category forensics --out ./runs/zip-demo
.venv/bin/wired2ai carve examples/zip-demo.png --offset 72 --length 271 --out ./runs/zip-copy
.venv/bin/python examples/make_practice.py --evaluate
```

The version should be `0.4.0a7`; the suite currently contains 432 tests. Record any
skips as reduced coverage. Repeat the PNG trailer/invalid-byte and capped-result
cases and inspect both JSON and Markdown. Save the actual environment and test
results before claiming that this release has been validated on Kali. These
steps can wait until the maintainer resumes VM testing. For source editing,
use `.venv/bin/python -m pip install -e .`; ordinary installation copies code and
must be repeated after edits.

The full suite includes disposable loopback HTTP/TLS fixtures for the web
category; no public endpoint is needed. Manual web checks should use a permitted
local challenge with known headers/forms/scripts and inspect W001–W005 contents.
For PCAPNG, check the documented example counts/timestamps and then a real capture
with an independent reader. For PE, compare P/R001–004 to the expectations in
`docs/PE.md`; do not mistake a complete check or framed certificate for a security
verdict. For packet headers, compare F004 against `docs/PACKETS.md`, then compare
permitted real captures with a current independent reader. Include Linux SLL2,
fragments, snaplen truncation and unsupported link types. This one session can
cover the accumulated reporting, PCAPNG, PE, packet-summary, custom-CA and
soft-404, public JWK, offline reuse, priority ordering and compact-field work.
For the dynamic-fallback demo, expect a completed W005 with both
classifications inconclusive; a successful process exit does not mean exposure.

For JWK, compare K005 with `docs/JWK.md`: two public pairs from the example,
with n=49 flagged as a square. Check every generated file when repeating private
field omission cases; a complete K005 does not mean a trusted or secure key.

For report reuse, inspect `reuse.json` as documented in `docs/REUSE.md`. Verify
its source and Markdown hashes independently; distinguish the original producer
version/time from the new renderer version/time. A valid envelope can still
contain untrue observations or sensitive content. This check remains deferred
until the combined manual Kali session.

For compact detail, verify the 27-byte PNG trailer and the last public key's
square observation against their original reports. Follow `docs/COMPACT.md` to
compare the standard 32 KiB briefs. Confirm JSON pointers resolve, omission
counts remain explicit and unsupported profiles keep standard detail. Check the
source and rendered-file hashes; a pointer identifies a claim, not its truth.

For evidence verification during the pending Kali session, inspect the demo's
clean/missing/changed results and repeat the commands in `docs/VERIFY.md`.
Expect exit 0 for clean copies, and exit 1 for both deliberate inconsistencies.
Matching failed-command evidence does not establish successful collection.

For carving, use the independent hash/range snippet in `docs/CARVE.md` against
`./runs/png-tail`. Confirm the exact 27-byte trailer and repeat an out-of-range
request into a different new path: expect exit 2 with no new output directory.
Retrying into the successful output path must also fail without altering its
files. Treat a selected real artifact as raw data; inspect before sharing and
keep source copies unchanged. These manual Kali checks remain pending.
