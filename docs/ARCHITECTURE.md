# Architecture

The CLI validates the command and limits. A file run acquires a complete bounded
snapshot in a private temporary directory, records its hash and source metadata,
then invokes shared collectors and one category module. A web run validates one
origin/directory scope and passes every request through a bounded curl runner.
An explicit HTTPS CA bundle is admitted and snapshotted once before that runner
is invoked; every redirect/probe shares the same trust choice.
Collectors append structured observations and evidence records to `Report`.
Serialization applies defensive text handling and best-effort redaction before
writing the JSON, evidence files and size-bounded Markdown brief.

## Modules

| Module | Responsibility |
| --- | --- |
| `cli.py` | Argument validation, category routing, output paths, exit semantics |
| `files.py` | File admission, snapshot, SHA-256, magic hints and strings |
| `runner.py` | Trusted tool lookup, argv-only execution, versions, timeout/output bounds |
| `binary.py` | ELF/static mitigation observations, PE dispatch and shared RE string groups |
| `pe.py` | Bounded PE headers, RVA mapping, layout, import/export declarations and certificate framing |
| `jwk.py` | JSON export-gate detection, bounded JWK/JWKS admission, public RSA decoding and shared RSA arithmetic observations |
| `crypto.py` | Descriptive statistics, encoding derivation, literal public parameters, key containers |
| `forensics.py` | PNG, limited ZIP directory and classic PCAP parsers; ExifTool integration |
| `packets.py` | Bounded numeric packet-header summaries for admitted PCAP/PCAPNG records; no address/payload export |
| `pcapng.py` | Bounded PCAPNG sections/interfaces/packet metadata, exact timestamps and numeric DSB observations |
| `web.py` | HTTP(S) scope, redirects, trust-policy evidence, metadata, HTML structure and optional probes |
| `tls.py` | Bounded certificate-only CA admission, private snapshot and bundle metadata |
| `soft404.py` | Bounded text normalization, control consistency and numeric similarity metadata; no body-feature export |
| `reuse.py` | Bounded report admission, identity/reference/limit checks and a generic offline brief renderer with a separate receipt |
| `priority.py` | Opt-in deterministic ordering of admitted checks by status and allowlisted source claims; fixed reason codes |
| `compact.py` | Optional bounded PNG/JWK scalar projections, exact source locations, sanitization markers and omission counts |
| `report.py` | Common check/evidence contract, redaction, private files and Markdown budget |
| `verify.py` | Bounded offline comparison of explicit evidence copies with embedded records |
| `scan.py` | The one-step command: first look plus the offline searches, in memory |
| `recon.py` | Identifies an input, estimates its category and suggests where to start |
| `layout.py` | Accounts for every byte of a file: which structure owns it, and what tools can unpack from it |
| `why.py` | Explains findings by tracing them back to that byte map |
| `reason.py` | Checks a player's rule, answer, path or view of a repository against the evidence |
| `trace.py` | Follows x86 listings with known values only; never runs them |
| `inspector.py` | `inspect`: strings, byte ranges, archive contents and comparisons |
| `metadata.py` | Reads EXIF, XMP, PNG, PDF, Office and sound metadata |
| `archives.py` | Opens ZIP, tar, gzip, bzip2 and xz in memory with limits |
| `disks.py` | Reads FAT, ext and NTFS images, compressed ones too, through random access in memory |
| `excerpts.py` | Picks short texts worth showing and reads the text of Office files |
| `capture.py` | Follows TCP/UDP streams in a pcap/pcapng and searches their contents |
| `keys.py` | AES and RC4 decryption with keys given by the player |
| `elf.py` | Reads ELF protections and symbol names |
| `ciphers.py` | Classical cipher, repeating-key XOR and text-code solvers |
| `english.py` | Letter statistics used to choose between keys |
| `flags.py` | Flag patterns, simple transforms and bounded layered decoding |
| `rsa.py` | Bounded weak-RSA attempts and textbook decryption |
| `images.py` | JPEG markers, PNG text chunks and low-bit streams |
| `members.py` | Opt-in in-memory ZIP member search |
| `ziplayout.py` | Bounded, structure-validated location of ZIP archives among other bytes; no member access |
| `carve.py` | Explicit bounded byte copying from a complete snapshot, with derivative hashes and a separate receipt |

There is intentionally no general-purpose plugin loader in this release.
Collector interfaces can evolve before external plugins depend on them. JSON
Schema `schemas/report.schema.json` specifies the public envelope, with flexible
category data. No cloud provider SDK or Python runtime package is required.

## Observation versus conclusion

- An imported `gets` symbol is a lead; its presence does not establish reachability
  or a usable overflow. `fgets` is not matched as `gets`.
- `DT_NEEDED` is a declaration, not proof a particular library will be loaded.
- A GNU stack program header and RELRO/NOW indicators describe static properties.
  ASLR and per-function canary coverage are not established.
- PE DLL-characteristic flags are declarations, not verified mitigation coverage.
  An import can be unused; a forwarded export is not a resolved function. Framed
  certificate data is not proof of a valid signature or trusted publisher.
- A valid base64 decoding is a candidate interpretation. Entropy is descriptive,
  not a reliable cipher classifier.
- A decoded JWK public pair establishes only field interpretation. Private fields are
  omitted, and key/signature trust is unverified. See [JWK intake](JWK.md).
- HTTP 200 is not an exposed-secret verdict. Git/environment checks require
  recognizable content and two consistent missing-path controls per artifact.
  Similarity suppresses a content lead; it never proves exposure. Completed
  comparisons can be inconclusive. See [web controls](WEB-CONTROLS.md).
- Loading a CA bundle proves only local syntax acceptance. The requested TLS
  policy is separate from each curl handshake result; it is not a vulnerability verdict.
- PNG CRCs and ZIP/PCAP/PCAPNG structure checks are limited parser observations, not
  complete format conformance or malware detection.

## Dependency strategy

`file`, `readelf`, `openssl`, `curl` and `exiftool` are optional at application
startup. Each affected collector reports `unavailable` when its tool is absent.
`curl` is necessary for web collection; `readelf` for detailed ELF collection.
Custom CA mode also requires curl 8.2+ CA-option support; Python `ssl` performs
bounded local certificate parsing without an OpenSSL CLI runtime dependency.
See [TLS scope](TLS.md). No fallback silently substitutes a weaker result. Tool version probes are cached
within the run. Missing ExifTool does not prevent built-in forensic parsing.
Recognized PCAP/PCAPNG inputs need no native collector: built-in signature/structure
checks replace generic format extraction, and raw-content collectors are gated
before category dispatch. This prevents a forced crypto category from exposing
capture contents through encoding previews. See [PCAPNG](PCAPNG.md).
PE structure parsing is implemented in Python. Shared `file` identification is
still optional; missing it does not stop PE collectors. GNU build/inspection tools
are used only in tests, not by the PE collector. See [PE scope](PE.md).

Tools are looked up in a fixed system PATH, not the challenge directory or the
inherited environment. Their output is collected through pipes. The runner
terminates the process group when a deadline/output cap is reached and records
the reason. This is a resource guard, not a security isolation boundary.

## Technical references

The implementation was checked against these primary references:

- [Python 3.11 subprocess](https://docs.python.org/3.11/library/subprocess.html)
- [GNU readelf](https://sourceware.org/binutils/docs/binutils/readelf.html)
- [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [OpenSSL pkey](https://docs.openssl.org/3.5/man1/openssl-pkey/)
- [curl options and response handling](https://curl.se/docs/manpage.html)
- [curl error code meanings](https://curl.se/libcurl/c/libcurl-errors.html)
- [PNG Third Edition](https://www.w3.org/TR/png-3/)
- [Python zipfile](https://docs.python.org/3/library/zipfile.html)
- [PCAPNG format draft -06](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.html)
  (versioned Internet-Draft, work in progress; not a final RFC)

Consult the installed tool versions and their manuals when a new platform differs
from the tested host. A reference to a specification does not mean this release
implements its complete validation requirements.

## Capture collector integration

F002 container parsers invoke an internal callback after admitting each packet
record. F004 receives snapshot offsets and a link type, with no separate file
read or native tool. It continues aggregate counts beyond F002 display samples,
within its own 10,000-packet prefix. Container failure discards the accumulated
summary. Packet-level problems retain numeric provenance and fixed error messages.
The dedicated [packet schema](../schemas/packet-summary.schema.json) documents
F004 data; the general report envelope remains schema 0.1. See
[packet scope and primary references](PACKETS.md).

## JSON collector integration

JSON candidate detection occurs before raw file collectors or category dispatch.
All candidates use built-in identification and omit raw/native metadata, including
parse failures and unsupported containers. K005 performs size/depth/structure
preflight, strict whole-document JSON admission, then bounded key selection.
Only RSA n/e and fixed structural metadata leave the parser. K003 can still
read admitted non-JWK literal JSON; generic K002 previews remain suppressed.
See [JWK boundaries and primary references](JWK.md).

## Offline report reuse

The `validate` and `brief` paths branch before runner creation or collector
dispatch. A complete size-limited report snapshot is hashed, JSON is admitted
with depth/string/node limits, and the supported envelope plus selected
cross-field references/limits are checked. No paths, URLs or recorded commands
inside that document are followed. Collector data is opaque except for explicit
reference/identity contracts; a generic fenced renderer avoids live-collector
shape assumptions. The original report is never rewritten or relabeled as a new
collection. `reuse.json` describes the new rendering and its omissions/hashes;
it is a separate format from report envelope 0.1. See [reuse](REUSE.md).

`brief --order priority` passes only selected, admitted checks to the pure
`priority.py` rules. No collector is called. Known field types and exact indicator
labels can promote a check; unknown shapes fall back to its status band. Stable
ties follow the source sequence. The renderer keeps its existing per-check
excerpt/fallback strategy, and the receipt includes ordering metadata.
Ranking does not validate or reinterpret the underlying collector data.

`brief --detail compact` passes admitted PNG/JWK checks and their original
array indices to `compact.py`. Named fields are type-checked, sanitized and
placed into a complete fenced block only while the remaining budget permits.
It produces no new observation and never follows a source pointer or URL from
the imported text. Pointers are constructed from fixed field names and source
indices. Exact counts describe scalar values/empty containers in the source
JSON, not unseen artifact contents. `reuse-0.3` adds a detail policy and projection
metadata; [COMPACT.md](COMPACT.md) specifies scope, bounds and fallbacks.

`verify` branches before collector dispatch. Shared `decode_json` retains the
existing bounded JSON guards; `parse_report` adds envelope checks. A separate
comparison-only tree preserves literal number spelling so float rounding cannot
hide changed decimals. These trees are never serialized as reports. Comparison
is type-sensitive and ignores object order and insignificant whitespace.

Validated IDs become filenames under a pinned, explicit directory descriptor.
Final symlinks, nonregular files and changed reads cannot match. Per-file and
aggregate byte caps bound work. Fixed result metadata includes hashes and source
pointers without evidence values. No directory enumeration or automatic sibling
traversal occurs. See [VERIFY.md](VERIFY.md) for the exact policy.

`carve` branches before collector/runner creation. After validating arguments
and output absence, it snapshots/hashes the complete source and copies exactly
one in-bounds slice. Fixed child names use exclusive descriptor-relative writes
beneath a new private directory; final directory identity is checked. Raw bytes
are written before the metadata-only `derive-0.1` receipt. Failure can leave
partial output; this is not atomic. Collector redaction/omission policies do not
transform this explicit raw copy. No archive names, decompression or automatic
follow-up analysis are used.

F002 first tries the whole-file ZIP parser. If that fails, or the accepted
directory does not end at the final end record, `ziplayout.py` locates archives
from their directory structure. PNG, JPEG and unrecognized inputs use the same
locator; captures and JSON do not. Entry metadata is decoded from directory
bytes only. Several valid layouts are all reported, never resolved by guessing.
See [ZIP.md](ZIP.md).
