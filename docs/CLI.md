# CLI reference

## Commands

| Command | Meaning |
| --- | --- |
| `flagsift FILE...` | Short for `flagsift scan FILE...` |
| `flagsift scan [FILE...] [--text TEXT] [--key KEY] [--iv IV] [--flag-format NAME] [--json]` | Describe files, a folder, one URL (Linux), text or `-` (standard input), search for flags and suggest a start; saves nothing. Exit 0: likely flag, 1: none, 2: error |
| `flagsift why FILE [FINDING...] [--text TEXT] [--json]` | Ask if a finding is normal for FILE. A finding is a file, a folder, an offset, text, or `-` for piped tool output. Saves nothing. Exit 0: nothing unexplained, 1: something is, 2: error. See [WHY.md](WHY.md) |
| `flagsift why [DATA] --rule RULE --mine RULE` | Find an input where two rules disagree |
| `flagsift why DATA --rule RULE [--mine RULE] --got COUNT` | Say how much of a wrong count your rule explains, and which common bug gives the rest |
| `flagsift why LISTING --path OFFSETS [--set REG=VALUE]` | Find the first wrong step through an x86 listing |
| `flagsift why --answer MINE --expected RIGHT` | Recognise why two results differ |
| `flagsift why FOLDER` | Show versions in a Git repository that are not checked out |
| `--json` for `scan` and `why` | Always one JSON document on standard output. Errors have `status` set to `error` and exit with 2 |
| `flagsift inspect FILE [--meta \| --strings \| --members \| --range START:LENGTH \| --compare OTHER] [--min N] [--all] [--json]` | Show metadata, strings, contents or bytes, or compare two files. Saves nothing. Exit 1 only if compared files differ |
| `flagsift --version` | Show the package version |
| `flagsift validate REPORT.json [--json]` | Validate an existing supported report offline |
| `flagsift verify REPORT.json --evidence-dir PATH [--json]` | Compare expected evidence copies with embedded records, offline |
| `flagsift carve FILE --offset BYTES --length BYTES --out PATH [--max-file-mib N]` | Copy one explicit raw byte range with a provenance receipt |
| `flagsift brief REPORT.json --out PATH [--checks ID ...] [--markdown-kib N] [--order source\|priority] [--detail standard\|compact]` | Render selected observations into a new brief and receipt |
| `flagsift doctor [--json]` | Inspect Linux/Python and installed native tools |
| `flagsift triage FILE [--category auto\|pwn\|re\|crypto\|forensics]` | Snapshot a file and collect one category |
| `flagsift web URL [--probe-paths] [--ca-bundle FILE]` | Collect one explicitly supplied HTTP(S) endpoint |

No "deep" profile, plugin loader, daemon, remote service or automatic
exploit mode exists in this release. Web is a separate command because it performs
network I/O; file triage does not intentionally request a network resource.

`validate` and `brief` run no collectors and make no network requests. They accept
a bounded local `report.json`, preserve source version/hash provenance and treat
all imported claims as untrusted. See [offline reuse](REUSE.md) for the detailed
import contract. The process/network options below apply to fresh `triage`/`web`
runs; reuse supports only the options shown in its command row.

For `brief`, `--order source` is the default. `--order priority` orders selected
checks by versioned rules and records its reasons in `reuse.json`; source order
breaks ties. Selection and all original statuses remain explicit. Priority is
not a vulnerability score or an authenticity check. The new receipt format is
`reuse-0.3`; report envelope `0.1` is unchanged. See [ordering rules](REUSE.md#optional-priority-ordering).

`--detail standard` is the default. `--detail compact` projects selected fields
from supported PNG F002 and JWK K005 checks, with source JSON pointers and
omission counts. It can be combined with either order. Other checks and limited
projection fallbacks keep standard detail. See [compact field contracts](COMPACT.md).

`verify` requires an explicit `--evidence-dir`, compares only expected `E*.json`
files and exports fixed metadata without evidence values. It runs no collectors
and does not inspect unexpected files or `context.md`. See [VERIFY.md](VERIFY.md).

`carve` accepts unsigned decimal or `0x` hex offsets/lengths. Both are required;
zero-based offsets address the complete original file. The exact range must fit.
It writes raw `artifact.bin` and metadata-only `derive.json` in a new directory,
with no native tools, decompression or automatic analysis. The 16 MiB artifact
limit is fixed. See [CARVE.md](CARVE.md).

## Options

| Option | Default | Accepted range / behavior |
| --- | --- | --- |
| `--out PATH` | Unique for triage/web; required for carve/brief | PATH must not already exist |
| `--timeout SECONDS` | 10 | 0.1 to 60, finite; each native process/request |
| `--max-output-kib N` | 64 | 16 to 1024, combined stdout/stderr per command |
| `--markdown-kib N` | 32 | 8 to 256; UTF-8 byte budget, not tokens |
| `--flag-format NAME` | flag, ctf, htb, thm endings | Triage only; 2 to 32 characters, repeatable; searches NAME{...} |
| `--deep` | Off | Triage/forensics; search unencrypted ZIP members in memory |
| `--max-file-mib N` | 32 | 1 to 256; triage/carve; complete snapshot required |
| `--max-requests N` | 10 | 1 to 20; web only; redirects count |
| `--probe-paths` | Off | Up to seven extra scoped GETs: robots, two Git controls + HEAD, two environment controls + .env |
| `--ca-bundle FILE` | curl default trust | HTTPS only; certificate-only PEM, at most 1 MiB and 256 blocks; bounded private snapshot |
| `--strict` | Off | Exit 1 for failed/timeout/unavailable checks |

Tool-version probes have the same command guard but do not count as HTTP
requests. The overall run can take longer than `--timeout` because it contains
multiple sequential subprocesses. HTTP headers count against curl's combined
output limit, so a body may be shorter than that configured limit.

Optional probes are skipped when the main request has no HTTP status and curl
returns 6 (DNS resolution) or 7 (connection failure). The skip notes reference
the main request's evidence. HTTP 403/404 responses do not trigger this gate;
paths other than the entry page can remain accessible. Other failure types keep
the existing bounded probe behavior. No automatic retry is introduced.

Custom CA mode keeps certificate and hostname verification enabled, requires
curl 8.2+ with the CA options, and never falls back to insecure TLS. Invalid
bundles or an HTTP target exit 2 before curl runs or a report is created. TLS
verification failures write failed HTTP evidence; `--strict` then exits 1.
Trust policy and bundle hash are recorded separately from handshake results.
See [TLS scope, evidence fields and demo](TLS.md).

A complete probe run now costs eight GETs before entry-page redirects. Each
artifact requires two distinct, usable missing-path responses. W005 can finish
with `inconclusive` classifications; `complete` does not establish exposure.
Unusable/limited comparisons or capped assignment-name selection make it partial.
See [web controls](WEB-CONTROLS.md) for request order, fixed comparison thresholds,
evidence fields and false-positive/false-negative limits.

## Check statuses and exit codes

| Status | Meaning |
| --- | --- |
| `complete` | Collector completed within its stated scope |
| `no_match` | A bounded search completed without the specified match |
| `partial` | Truncated/limited or dependent evidence incomplete |
| `timeout` | Process/request timed out |
| `failed` | Tool or parser failed; inspect its error evidence |
| `unavailable` | Required native tool was not found |
| `unsupported` | Input type is outside the collector's implemented coverage |
| `not_applicable` | Collector does not apply to the observed input |
| `skipped` | A configured gate or safety/data-handling rule prevented collection |

Exit 0 means reports were written, possibly with incomplete checks. Exit 1 means
reports were written but `--strict` found failed, timed-out or unavailable checks.
`partial`, `unsupported`, `not_applicable` and `skipped` do not by themselves fail
strict mode; automation should inspect JSON when it needs stronger acceptance
criteria. Exit 2 indicates invalid input/arguments or an operational error.
Exit 130 indicates interruption. `doctor` returns 0 even when optional tools are
missing; inspect its JSON for coverage decisions.

For `validate`/`brief`, exit 0 means supported input was admitted (and a brief
was written if requested), even when source checks failed. Exit 2 indicates
invalid/unsupported input or an operational error. `--strict` is not a reuse
option; inspect validation `status_counts` and original check statuses.

For `verify`, exit 0 means every expected copy matches. Exit 1 means an
inconsistency or incomplete comparison; inspect individual records. Exit 2
means source admission or opening the explicit directory failed. JSON uses
`verify-0.1`. Matching failed-command evidence does not establish successful
collection or authenticate the source.

For `carve`, exit 0 means both the artifact and `derive-0.1` receipt were written.
Exit 2 means invalid input or I/O failure; exit 130 means interruption. Invalid
ranges create no output; write failures can leave partial files. There is no
`--strict`, `--json`, inferred range or overwrite mode for carving.

## Current check IDs

- C001 to C004: snapshot identity, format identification, header bytes, selected strings.
- C005: flag patterns and layered decoding; see [flag search](FLAGS.md).
- P001 to P004: ELF header, mitigation indicators, declared dependencies, symbols.
- R001 to R004: corresponding RE binary observations; R005: selected string groups.
- K001 to K004: statistics, encoding candidates, literal RSA checks, public PEM/X.509 data.
- K005: bounded local JWK/JWKS RSA public parameters with JSON paths; see [JWK scope](JWK.md).
- K006: bounded weak-RSA attempts using K003 values.
- F001 to F003: statistics, supported container structure, optional ExifTool metadata.
- F004: bounded packet-header summary for recognized PCAP/PCAPNG; not applicable to other files.
- F005: PNG text and low-bit data. F006: ZIP member search with `--deep`.
- W001 to W005: response/redirects, headers, HTML, optional robots, optional exposure indicators with two controls per artifact.

For PE inputs, P/R001 is the header check, P/R002 covers layout and mitigation
declarations, P/R003 covers ordinary imports and P/R004 covers exports. A header
admission failure skips its dependent checks; later collector failures are
independent. R005 still groups selected strings. The envelope remains schema 0.1,
with format-specific check data; check `tool.version` when consuming evolving
fields of this release. These are not the IDs from the earlier planning catalog.

F002 includes classic PCAP and bounded PCAPNG 1.0 metadata. Either capture signature routes
`--category auto` to forensics, regardless of the filename extension. For this
capture family, C002 is a built-in signature observation; C003/C004/F003 are skipped
with a metadata-only explanation. A forced crypto category also skips
K002 to K005. There is no payload-export switch in this release.
See [PCAPNG coverage](PCAPNG.md) for container fields and [packet summaries](PACKETS.md)
for F004 header fields, caps and status semantics. F004 starts automatically in
forensics. Failed/unsupported container parsing skips F004 and discards any
accumulated header results. Packet-level issues make F004 partial without making
a structurally valid F002 fail. Both formats omit payloads and addresses.

F002 also locates ZIP archives among other bytes in ZIP, PNG, JPEG and other
non-capture, non-JSON inputs, and reports ranges usable with `carve`. No option is
needed beyond the forensics category. Overlapping archives, unsupported candidates
or a stopped search make it partial. See [ZIP location](ZIP.md).

PE names/ordinals, section permissions, entropy samples, RVA mappings, forwarders
and certificate/trailing-data fields are documented in [PE coverage](PE.md).
No deep-mode switch is needed. Auto category selection routes MZ candidates to
RE; the PE parser still validates the signature and supported header structure.

W005 adds per-artifact `comparison` metadata and explicit references for the
probe and both controls. Body features stay in memory. Environment names are
limited to 50, with observed/retained counts and a truncation flag; values are
omitted. The Markdown brief preserves a compact classification summary.

## Export behavior

All data retained by collectors is present in `report.json`. This does **not**
mean every byte of input/native output was retained. Each collector has limits,
native output is bounded, and exports are sanitized. The Markdown export also
caps individual check excerpts and omits sections when its total budget is full.
JSON remains valid even when a Markdown excerpt is truncated.

Partial-check notes identify the limiting condition. String notes report how
many candidates were kept from those considered; when a per-encoding scan cap
is hit, the full candidate count is explicitly unknown. Encoding notes give the
kept/found count within the first 65,536 bytes and state how much of the input
was sampled. At most 12 decoding previews are retained; exactly 12 candidates
is not a partial result when the complete input was scanned. Counts include
separate hex/base64 interpretations of the same token. Tokens outside the
bounded 8 to 32,768 character encoding search are not decoded.

Notes precede long check data. When a full partial-check section exceeds the
Markdown budget, a notes-only section is retained if it fits; otherwise its ID
is listed among the omissions. JSON always retains all collected check notes.
PNG trailing data gets a separate compact highlight with check/evidence IDs,
byte count and offset. PNG `type` escapes invalid chunk-name bytes as `\xNN`;
`type_hex` preserves all four bytes. A trailing-data finding is a lead for
inspection, not a claim that a flag or exploit exists.

PCAPNG has a separate compact capture summary before check details, including
inspected byte counts, supported packet counts and observed decryption-secrets
blocks. F002 notes distinguish retained samples from stopped scans. Timestamp
values use integer seconds plus a numerator/denominator; no float conversion or
clock-accuracy claim is made. First/last timestamps describe file order, not
chronological extrema. A Simple Packet Block has a null timestamp.

PE briefs preserve compact format/import/export/tail observations before check
details. Counts describe the inspected scope; ordinary imports exclude deferred
delay-import tables. Long names retain a bounded escaped prefix with a truncation
marker. A bound IAT without an original lookup table is partial with unknown
symbol counts. `no_match` for PE imports/exports means no ordinary directory was
declared, not proof of no dynamic API usage. Framed certificate ranges can be
excluded from the trailing-data count without validating their contents or trust.

UTF-16 string detection is heuristic and may report overlapping interpretations.
ASCII/UTF-16 scans consider at most 2,000 candidates per encoding, select at most
80 across them, and split long strings into segments of at most 256 characters.
An absent selected string does not prove it is absent from the artifact.

JSON candidates use built-in C002 identification and skip C003/C004 raw exports.
Crypto skips K002/K004, admits flat literal JSON separately for K003, and uses
K005 for JWK/JWKS. F003 and R005 also remain skipped under category overrides.
No native key/parser subprocess is needed for a JSON run. See [JWK scope](JWK.md)
for prefix/extension detection, JSON bounds, per-key statuses and omission limits.
