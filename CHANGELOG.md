# Changelog

## 0.15.0b1 (2026-12-30)

**Searches the contents of a capture you already have.**

- `flagsift capture.pcap` (or `.pcapng`) follows the TCP and UDP streams, reads the DNS query names, and
  searches all of it for flags. It shows readable text such as HTTP requests, FTP commands and messages
  under "In the capture". It reads a file you give it; it does not capture traffic or decrypt TLS.
- Decodes data split across DNS names, including sequence-numbered labels like `042-deadbeef`.
- Reassembles numbered fragments such as `[1/3]:...` `[2/3]:...` and decodes the whole.
- `--key` and `--iv` now also try AES and RC4 on stream contents and on what they decode to.
- Fixed a bug this turned up: repeated DNS names in a log were counted twice.

The detailed `triage` report still exports packet metadata only, not contents.

## 0.14.0b1 (2026-12-30)

**Shows you the notes, not only that there are some.**

- Short texts found in disks, archives, emails and folders are printed under "Worth reading": notes, to-do
  lists, shell histories, messages. Deleted and hidden ones come first.
- Reads the text of Word, Excel, PowerPoint and OpenDocument files, also when you run it on one file.
- Finds flags in documents even when formatting splits them up.
- `--json` has the texts in the `text` field.

## 0.13.0b1 (2026-12-30)

**Opens disk images and emails, and decrypts AES and RC4 when you have the key.**

- `flagsift disk.img` lists and searches the files on FAT, ext2/3/4 and NTFS, with MBR or GPT
  partitions. Deleted files and hidden NTFS streams are included and marked.
- Works on `disk.img.xz`, `.gz` and `.bz2` too, and on a disk inside a disk. Nothing is written to your
  disk, and empty space takes no memory.
- Emails are opened like archives, so attachments are searched as well.
- `--key` now also tries AES (ECB, CBC, CTR) and RC4. Add `--iv` if you have one. No key is guessed.
- Decodes base64 that was written backwards.
- Files inside archives and disks are shown as a tree.
- Fixed: a decoy with an unknown flag name could be shuffled into a nonsense flag.

## 0.12.0b1 (2026-12-30)

**First beta. Tested on a real competition for the first time, and fixed what it got wrong.**

On the 27 challenges of BluRange CTF 2026 that I have files for, it went from 3 flags to 8, and from 6
challenges with a decoy shown as the flag to 4. No new commands in this one.

- New decodings: base45, ascii85 without markers, `Chr()` and `fromCharCode` strings from macros, data
  split over DNS names in logs, zero-width characters inside binary files, encoded values stored as UTF-16
  and values glued to a name.
- A decoded value that is exactly `NAME{...}` counts as a flag even if the name is unknown, and it
  suggests the matching `--flag-format`.
- Flags such as `DECOY`, `nice_try` or `value_here` are marked as decoys. With several candidates, or
  one in plain sight, it warns you and keeps the directions.
- Fixed: two files could be called the same although only their beginning was compared.
- Recognises Volatility output, registry exports, JSON event logs and records with times. A memo is no
  longer taken for an email.
- Says when a file's name doesn't match its content, or when a JPEG has a changed signature.
- Better directions for Windows shortcuts and for captures without IP traffic.

## 0.11.0a1 (2026-12-27)

**Give `flagsift why` the count your program printed, and it tells you what's really behind it.**

- `--got COUNT` works out if your rule explains all of the difference, only part of it, or none.
- For the rest it tries common bugs: skipping the first or last line, counting repeated lines once, a line
  break left at the end, `and` instead of `or`, `<` instead of `<=` and more. It names the ones that give
  exactly your count.
- `--mine` is optional with `--got`, for when you think the rule is the same.
- On small data it warns that a match can be luck.
- `--explain` no longer prints the right count, because that can be the answer. `--prove` still does.

## 0.10.0a1 (2026-12-25)

**Look inside anything with `flagsift inspect`, and run flagsift right on the download.**

- `flagsift inspect FILE` shows type, metadata, archive contents and bytes. Use `--meta`, `--strings`,
  `--range`, `--members` or `--compare OTHER` for one of them in full.
- Reads EXIF with GPS, XMP, PNG text, PDF, Office, WAV and MP3 tags without ExifTool.
- `flagsift handout.zip` describes the files inside as one challenge. Works for ZIP, tar, gzip, bzip2
  and xz, also nested, all in memory. Locked files are named.
- The same content in a folder and its archive is only looked at once.
- New one-file version: download `flagsift.pyz` and run it with Python. No installation.
- `why` keeps the file name visible when a path is long.

In `--json`, an archive now gives one result per file inside it.

## 0.9.0a2 (2026-12-25)

**Fixes for `flagsift why`: same answer in any order, and it tells you what it didn't check.**

- A file from a big ZIP was only recognised if it came early enough in the archive. Now anything left
  out at first is compared when you ask about a file.
- "Not in there" is only said after everything was really compared. Locked, damaged or too large
  members give inconclusive.
- If the same bytes are in the archive more than once, it says so and doesn't pick one.
- Rules: lines that could not be checked are counted and named. They were silently skipped before.
- `--json` always prints one JSON document now, also for errors and known texts. Errors look like
  `{"status": "error", "error": {"code", "message"}}` and exit with 2.
- New `coverage` field in the JSON of `why` and `scan`: what was read, skipped and why.
- One unreadable file in a folder no longer stops the others from being explained.
- `scan` names the limits it ran into, such as text too long for the cipher solvers.

## 0.9.0a1 (2026-12-25)

**`flagsift why` now finds mistakes in your reasoning too, not only odd findings.**

- `--rule` and `--mine` find an input where your rule and the challenge's rule disagree, in your data
  or the smallest one it can build.
- `--path` finds the first wrong step in the order you followed through x86 assembly.
- `--answer` and `--expected` recognise common causes: off by one, number type, byte order, one
  encoding step too many or too few, line order, a constant XOR or shift.
- `flagsift why FOLDER` shows Git branches, tags and stashes you may have missed. It never runs Git.
- Hints come in three levels: a nudge, `--explain` and `--prove`.
- `flagsift why` without anything asks what you are stuck on.

## 0.8.0a1 (2026-12-25)

**New: `flagsift why`. Ask if a weird finding is normal before you waste an hour on it.**

- Give it the original file plus whatever confused you: files a tool extracted, an offset, some
  text, or the piped output of binwalk, strings or zsteg.
- Each finding gets a verdict: explained, duplicate, contradicted, unexplained or inconclusive,
  with the exact bytes it is based on.
- Without a finding, it accounts for every byte of the file and shows what is left over.
- Knows PNG, JPEG, GIF, WebP, BMP, WAV, ZIP, Office, APK, JAR, gzip, PDF, ELF, PE, PCAP and PCAPNG.
- Checks short strings against the number you would expect in random data of that size.
- Makes a plain PNG, ZIP, gzip, WAV or PDF on the spot to show that the same thing is normal there.
- Works on Windows too. It only reads files and never saves anything.

## 0.7.0a1 (2026-12-25)

**flagsift is now a first look at any challenge, not only a flag search.**

- Say what an input is, which category it suggests, what stands out and where to start.
  Covers programs, source code, web pages, captures, disk and memory images, documents,
  media, archives, smart contracts, keys, tokens and hashes.
- Describe a folder as one challenge, with its files and the source lines to read first.
- Accept a URL (Linux): one page is fetched, plus redirects.
- Read ELF protections, symbols and the libc version without `readelf`, also on Windows.
- Describe files over the 32 MiB read limit from their start instead of refusing them.
- Add `recon` to each result in `--json`, and `overview` for folders.
- Mark placeholders such as `flag{fake_flag}` instead of reporting them as the flag.
- Folder output now lists files without a flag too.
- `flagsift web` scans a folder called `web` if there is one.
- Add a demo GIF drawn from recorded output.

## 0.6.0a1 (2026-12-25)

- **`flagsift FILE` just works.** It scans files, folders, `--text` or standard input, prints
  likely flags with how each was found, and suggests next steps when there is none.
- Solve Vigenere, monoalphabetic substitution, affine, Atbash, rail fence and column ciphers
  without a key. Try your own keys with `--key`.
- Solve repeating-key XOR from the flag format or from English text.
- Decode Morse, A1Z26, Bacon, Brainfuck, invisible characters and trailing whitespace.
- The scan command also runs on Windows. It should run on macOS, but that is untested.
- Extend the practice set to 23 challenges and five decoys.

`triage` and its report format are unchanged; the new solvers are in the scan command only.

## 0.5.0a1 (2026-12-25)

**wired2ai is now flagsift.** The command, Python package and default output folder
(`flagsift-runs/`) have the new name. Reports saved by wired2ai still open.

- Rename the `doctor --json` version field to `flagsift`. Update scripts that read it.
- Rewrite the README around what the tool finds; move the detailed reference to `docs/USAGE.md`.
- Shorten the notices printed after a run and at the top of `context.md`.
- Add package keywords and project links. Remove the old publishing guide.
- Regenerate the samples and shorten the roadmap and test record.

## 0.4.0a7 (2026-12-24)

Flag-finding and solving increment; release label `v0.4.0-alpha.7`.

- Add C005 for every file category: search for flags in plain, UTF-16, reversed, ROT47, Caesar and single-byte XOR text, and follow layered encodings and compression. Print possible flags after triage and list them first in Markdown.
- Add `--flag-format NAME` for event-specific formats.
- Add K006: bounded weak-RSA attempts with decryption (small exponent, prime modulus, small or close factors, Wiener, p-1). K003 also accepts uppercase labels, `ct` and similar names.
- Add JPEG structure, comments and trailing data to F002, and F005 for PNG text chunks and low-bit data.
- Add opt-in `--deep` (F006) to search unencrypted ZIP members, including nested ZIPs, in memory.
- Advance the ordering policy to `triage-priority-0.2` so strong candidates and RSA weaknesses rank as leads. Keep the report envelope `0.1`. Each file report has two more checks.
- **Changed scope:** K006 can export recovered factors and plaintext, and `--deep` decompresses members in memory. JPEG files with an appended ZIP now report it under `embedded_zip`, as PNG does.
- Stop three strict-mode tests from assuming the optional `file` program is installed.
- Add 28 regression/integration methods and a 20-file practice generator with actual results.

Candidates are pattern matches, not verified answers. Practice files are
constructed; real-CTF usefulness is unmeasured. The complete suite passed on Kali
under WSL 2; the maintainer's manual Kali acceptance remains **pending**.

## 0.4.0a6 (2026-12-23)

ZIP location increment for forensics; release label `v0.4.0-alpha.6`.

- Locate ZIP archives that have bytes before or after them in forensics F002, including archives appended to PNG, JPEG or unrecognized files. Report entries, absolute offset, length and surrounding byte counts that can be passed to `carve`.
- Reproduce the 0.4.0a5 gap: a 23-byte tail or any prefix made ZIP inspection fail with no entries. Also fix joined archives with matching layouts being reported as one complete archive.
- Accept archives from validated directory structure, not signatures. List separate archives without preferring one, count nested archives, and mark overlapping ranges as ambiguous and partial.
- Bound the search and disclose ZIP64, oversized directories and reached limits. Exclude PCAP/PCAPNG and JSON inputs to keep their export policies.
- Keep plain ZIP and ordinary PNG results, the report envelope `0.1` and the priority policy unchanged. No extraction, decompression, member CRC check or password attempts.
- Add 28 regression/integration methods, a six-case synthetic generator, its actual parser results and a demo PNG.

Manual Kali acceptance remains **pending**. Development checks ran on Windows,
which cannot run the complete suite; see `docs/VALIDATION.md`.

## 0.4.0a5 (2026-10-25)

First bounded artifact-derivation increment; release label `v0.4.0-alpha.5`.

- Add `carve FILE --offset BYTES --length BYTES --out NEWDIR` for one explicit, exact byte range. Accept decimal and hexadecimal counts; reject overruns rather than silently shortening output.
- Reuse the complete regular-file snapshot boundary (32 MiB default, configurable through 256 MiB) and cap the derivative at 16 MiB. No target execution, native tools, network, decompression or automatic follow-up triage.
- Write private, fixed-name `artifact.bin` and metadata-only `derive.json` under a pinned output directory. Refuse existing output; record source/artifact SHA-256, exact offsets, observed source times and limits. Write failures can leave incomplete output.
- Explicitly distinguish the raw, unredacted byte copy from collector export guards. Payload values and source paths are excluded from the receipt; raw artifacts are not automatically safe to share or run.
- Add 26 regression/integration methods and an actual installed-package carve of the existing synthetic PNG's 27-byte trailer. Keep historical reports and collector behavior unchanged.

Manual Kali acceptance remains **pending**. This is explicit byte copying, not
automatic object recovery, archive extraction or authenticated forensic acquisition.

## 0.4.0a4 (2026-10-25)

Fourth report-reuse increment; release label `v0.4.0-alpha.4`.

- Add `verify REPORT --evidence-dir PATH [--json]` to compare expected evidence copies with embedded records, without rerunning collectors or following recorded commands/paths.
- Reproduce clean/missing/changed copy cases that all pass report-only validation. Preserve exact number spelling to prevent floating-point rounding hiding differences; ignore JSON formatting and object order.
- Pin the explicit directory, reject final symlinks/nonregular files and changed reads, and cap each sidecar at 8 MiB and aggregate reads at 16 MiB. Retain every expected ID in results.
- Emit `verify-0.1` with fixed reasons, source/sidecar hashes, source pointers, counts and incomplete states, without evidence values or diffs. Report `0.1` and brief receipt `reuse-0.3` stay unchanged.
- Add 28 regression/integration methods, the harmless three-case generator and actual verification results. Existing collectors and historical examples remain unchanged.

Manual Kali acceptance stays **pending**. Consistent copies do not establish
authenticity, collection correctness or real-CTF usefulness.

## 0.4.0a3 (2026-10-25)

Third report-reuse increment; release label `v0.4.0-alpha.3`.

- Add opt-in `brief --detail compact` for complete/partial PNG F002 and public JWK K005 checks. Keep standard detail and source order as independent defaults.
- Reproduce two actual collector-report losses in 0.4.0a2: a PNG trailer after a long chunk table and a late JWKS key observation both disappear from a 6,000-byte check excerpt even under a 32 KiB brief budget.
- Retain typed, allowlisted scalar fields with source JSON pointers and sanitization markers. Cap complete fenced blocks at 4 KiB, scalar JSON values at 512 bytes, check notes at four, local evidence references at eight and attempted JWK rows at three.
- Record exact source/retained/omitted value counts, key-row selection and oversized/budget omissions. Preserve source statuses; disclose standard fallbacks for unsupported profiles or insufficient space.
- Advance rendering receipts to `reuse-0.3` with detail policy and per-check projection metadata; keep report envelope `0.1`, original provenance and the prior priority policy unchanged.
- Add 23 regression/integration methods, harmless PNG/public-JWKS generator inputs, an actual compact brief, comparison results and scope documentation. No category collector changes.

Manual Kali acceptance remains **pending**. Synthetic-artifact regressions do not
establish real-CTF usefulness or time savings.

## 0.4.0a2 (2026-10-24)

Second report-reuse increment; release label `v0.4.0-alpha.2`.

- Add opt-in `brief --order priority` with policy `triage-priority-0.1`: collection gaps, a narrow allowlist of reported leads, other partial results, context and inactive checks. Keep source order by default and break priority ties by source order.
- Preserve every source status and explicit selection/omission records. Use fixed ranking reasons; do not infer severity, execute recorded commands or repeat collection.
- Advance the rendering receipt to `reuse-0.2` with mode, policy, attempted detail order and per-check bands/reasons. Keep the triage envelope at `0.1` and preserve original source provenance.
- Add 19 regression/integration tests and 18 synthetic evaluation cases across five categories, with six negative controls. Document both source/priority retention results and the limits of this constructed evaluation.
- Keep the seven actual 0.4.0a1 collection reports and its single-check brief as compatibility examples; add an actual 0.4.0a2 priority brief and evaluation result. Category collectors remain unchanged.

Manual Kali testing remains **pending**. Real-CTF usefulness and
time savings have not been measured.

## 0.4.0a1 (2026-10-24)

First report-reuse increment; release label `v0.4.0-alpha.1`.

- Add offline `validate REPORT.json [--json]` for a bounded supported envelope, unique IDs, evidence references, recorded-limit consistency and snapshot identity agreement. Reject unsupported source versions and malformed/ambiguous JSON with fixed diagnostics.
- Add `brief REPORT.json --out DIR [--checks ID ...] [--markdown-kib N]` to render selected checks without native commands, network requests or source-artifact/sibling-evidence reads. Keep original check statuses and source order.
- Write a separate `reuse.json` receipt with source hash/version/time, renderer version/time, selected/omitted IDs and the actual Markdown hash/byte length. Never rewrite or relabel the source as a new collection.
- Use a generic fenced renderer for untrusted collector data, reapply best-effort redaction, keep explicit truncation/omission records and enforce the complete UTF-8 byte budget. Do not copy evidence bodies or imported handling instructions.
- Add 36 regression/integration test methods for malformed/oversized imports, reference/type errors, offline behavior, source preservation, permissions and rendering bounds. Refresh all seven existing examples and add a single-check reused brief.
- Keep previous category collectors unchanged.

Validation is structural/reference checking, not authenticity, observation-truth
or complete collector-data verification. Manual Kali testing remains **pending**.

## 0.3.0a3 (2026-10-23)

Third web/crypto increment; release label `v0.3.0-alpha.3`.

- Add K005 for local JWK/JWKS RSA public n/e with decimal values, bit lengths, JSON paths and E001 snapshot provenance. Reuse conservative literal-RSA arithmetic observations.
- Admit bounded UTF-8 JSON before selecting up to 16 keys; reject ambiguous duplicates, malformed encodings and oversized integers without guessing. Report mixed sets and selection limits with explicit counts/statuses.
- Apply a JSON export guard before raw collectors across all file categories. Omit private/symmetric fields, arbitrary metadata and unknown values, including when JSON parsing fails; call no native parser for JSON candidates.
- Retain flat literal n/e/c JSON via K003 after admission. Bound literal integer serialization so long hex inputs cannot overflow Python's decimal conversion guard. Suppress JSON content in one-layer decoded previews; this does not remove every encoded secret from other generic outputs.
- Preserve a compact public-key summary in Markdown, add format/bounds documentation and a public toy JWKS example with its actual report.
- Add 32 regression/integration tests, including an OpenSSL-generated private-key omission fixture. Refresh all examples; retain previous web, packet, PE and forensics capabilities.

Manual Kali testing remains **pending** at the maintainer's request. Local
installed-package verification is recorded separately in `docs/VALIDATION.md`.

## 0.3.0a2 (2026-10-23)

Second web/crypto increment; release label `v0.3.0-alpha.2`.

- Give Git HEAD and environment probes two distinct missing-path controls each, scoped to the corresponding directory/suffix. A full run uses eight requests before entry redirects; the default cap remains ten.
- Add bounded whole-body UTF-8 comparison, reflection/volatile-field normalization and conservative three-token-group similarity. Require consistent control status, media type and bodies before emitting a distinct content indicator.
- Mark matching, unstable or artifact-shaped controls inconclusive. Treat unusable controls and comparison byte/token limits as partial with reasons; do not infer exposure from a truncated prefix.
- Tighten the supported environment subset to single-line assignments plus blank/comment lines. Export at most 50 names with observed/retained counts and an explicit partial note; never export values.
- Link each assessment to its probe and controls, retain numeric method metadata, and surface classifications in the bounded Markdown brief without exporting normalized bodies or token groups.
- Add 31 regression/integration tests and a disposable dynamic-fallback demo. Reproduce two misleading indicators with the prior classifier and verify the new inconclusive results while retaining distinct artifact fixtures.
- Refresh all examples. Keep custom-CA HTTPS, PCAPNG, PE, packet summaries and prior reporting fixes.

Manual Kali testing remains pending at the maintainer's request. Local package
verification and the heuristic's limits are recorded separately in the docs.

## 0.3.0a1 (2026-10-22)

First increment of the web/crypto milestone; release label `v0.3.0-alpha.1`.

- Add HTTPS-only `--ca-bundle FILE`, with a 1 MiB/256-certificate admission limit, certificate-only PEM validation, final-symlink/nonregular-file rejection and private-key-marker rejection before requests.
- Snapshot the selected bundle once, reuse it for all allowed redirects/probes, and record its complete SHA-256, byte size and block count. Original paths and certificate contents are omitted from reports.
- Keep peer/hostname verification enabled. Custom mode explicitly replaces the CA file/directory and disables native trust; it requires curl 8.2+ option support. No weaker fallback is attempted.
- Add run-local TLS trust-configuration evidence and response references. Distinguish requested policy from handshake results, preserve scope/budgets, and surface curl CA-loading/option failures without private work paths.
- Add 22 tests for bundle admission and real loopback HTTPS, including signed success, wrong issuer, hostname mismatch, expiry, environment isolation, redirects, request budgets, source replacement and report omission.
- Add a disposable HTTPS demonstration and actual report. Refresh all existing examples with the installed package; retain previous PCAPNG, PE, packet and reporting capabilities.

Local package validation is separate from the deferred combined Kali session.
Stronger soft-404 controls and richer crypto formats remain future increments.

## 0.2.0a3 (2026-10-22)

- Add F004 packet-header summaries for classic PCAP and PCAPNG: bounded Ethernet/VLAN, Linux SLL/SLL2, raw IPv4/IPv6, TCP/UDP/ICMP and ARP observations.
- Report protocol/flag counts, directional numeric port pairs and snapshot offsets. Explicitly account for fragments, missing captured bytes, malformed and unsupported headers, and scan/detail/table caps.
- Connect F004 to admitted container records rather than the F002 display sample; discard header summaries if container parsing later fails.
- Apply the existing PCAPNG raw-content omission policy to classic PCAP, including category overrides and malformed captures. Payloads, addresses, names and secret values are not exported.
- Decode classic PCAP link-type flags separately, reject reserved bits and explain capped anomaly details.
- Add a dedicated F004 data schema, synthetic eight-record PCAP, generated report and 32 regression tests. Prior PE and PCAPNG capabilities are retained.

Manual combined Kali acceptance and independent packet-reader comparison remain
deferred; local development verification is recorded in `docs/VALIDATION.md`.

## 0.2.0a2 (2026-10-21)

Second incremental 0.2.0 expansion; release label `v0.2.0-alpha.2`.

- Replace the basic PE-only header path with independent PE32/PE32+ header, layout, ordinary import and export checks in both pwn and RE categories.
- Add section permissions, offset-bearing section maps, bounded entropy samples, entry-point mappings, and conservative static mitigation declarations.
- Resolve file-backed RVAs with explicit bounds and reject overlapping/ambiguous mappings. Preserve invalid section-name bytes with escaped text and hexadecimal evidence.
- Collect named/ordinal imports, bounded exact API leads, named/unnamed exports and forwarded-export declarations. Report unknown bound-IAT names and deferred delay/bound import tables explicitly.
- Validate certificate-table framing using file offsets and exclude only fully framed table ranges from trailing-data accounting. No Authenticode or trust validation is claimed.
- Add per-collector limits, partial notes and compact PE observations in the Markdown brief. A failed import/export table does not erase other completed PE checks.
- Add 32 PE test methods, a reproducible synthetic PE fixture and example report. Compare fixture declarations with GNU objdump and parse independently linked PE32/PE32+ fixtures without executing them.
- Retain PCAPNG support and earlier fixes. Consolidate later Kali acceptance steps.

No application runtime dependency was added. Local regression results and the
deferred combined Kali test session are recorded separately in `docs/VALIDATION.md`.

## 0.2.0a1 (2026-10-20)

First incremental forensics expansion; release label `v0.2.0-alpha.1`.

- Add bounded PCAPNG 1.0 section, interface and packet metadata for Enhanced, Simple and obsolete Packet Blocks, including mixed-endian sections and interface ID resets.
- Preserve raw timestamp ticks and exact seconds/fractions with decimal/binary interface resolutions and signed offsets. Simple packets retain an explicit absent timestamp.
- Validate block framing, section boundaries, packet bounds and supported option layouts. Distinguish malformed input, unsupported versions, scan limits and retained-sample limits.
- Add per-interface aggregate counts, byte counts, offset-bearing packet samples and length anomalies. Opaque blocks are counted with an explicit scope note.
- Observe decryption-secrets block presence/type/length without exporting values. Suppress generic raw/native PCAPNG exports and crypto previews across category overrides.
- Add a compact Markdown capture summary, 22 PCAPNG regression/integration tests and a deterministic two-interface synthetic capture with its generator and actual report.
- Retain all 0.1.0a2 fixes and record separate validation of this package.

Packet dissection, replay, address/name extraction and richer PE analysis remain
deferred. This release adds no runtime dependency. Kali acceptance is pending;
the maintainer's earlier Kali report remains specific to 0.1.0a1.

## 0.1.0a2 (2026-10-15)

Reporting fixes following the maintainer's Kali validation of 0.1.0a1;
release label `v0.1.0-alpha.2`. Date is in the maintainer's Asia/Karachi timezone.

- Applied the maintainer's curl-error diagnostic fix and connection-refused regression. Transport reasons now reach check notes while evidence retains stderr, return codes and header-parse errors.
- Skip optional web probes after curl DNS/connect failures (6/7) without an HTTP response. HTTP 403/404 responses still permit probes. Incomplete probe sets include counts and reasons.
- Flag PNG trailing bytes as an anomaly and a Markdown highlight with the offset and evidence reference, even when earlier anomalies or check details are capped.
- Preserve PNG chunk-name bytes using escaped labels plus `type_hex`; invalid type bytes are explicitly flagged.
- Explain partial string, encoding, statistics, container and native-tool results. Keep-versus-found counts distinguish result selection from incomplete scans. Markdown retains compact partial notes when the full section does not fit.
- Fix the encoding result boundary: exactly 12 candidates no longer implies truncation. Count compatible interpretations throughout the bounded 64 KiB sample while retaining at most 12 previews.
- Handle expected connection resets in the self-signed TLS test server without suppressing unrelated exceptions.
- Record the maintainer-reported Kali/Python 3.14.7 results, remaining manual coverage gaps, editable installation instructions and separate validation of this update.
- Add `runs/` to `.gitignore`; retain the existing `wired2ai-runs/` rule. Refresh the harmless example report.

The Kali report covers 0.1.0a1 and its locally patched 60-test state, not a Kali
run of this release. The updated package still requires a Kali rerun. No new
CTF category or extraction/exploitation feature was added.

## 0.1.0a1 (2026-10-11)

First working alpha; Git tag `v0.1.0-alpha.1`.

- Added a Python CLI for web, pwn, RE, cryptography and digital-forensics triage.
- Added bounded private input snapshots, full-snapshot SHA-256 and offset-bearing strings.
- Added native-command provenance, explicit collector statuses, process timeouts and output limits.
- Added static ELF and basic PE observations, bounded crypto preprocessing, PNG/ZIP/PCAP structure checks and optional ExifTool metadata.
- Added scoped GET requests, redirect/request limits, content-aware exposure indicators and environment-value omission.
- Added private JSON/Markdown reports, a Markdown byte budget and best-effort redaction.
- Added local regression/integration tests, documentation, release history and a proposed GitHub CI workflow.

Validation and remaining limitations are recorded in `docs/VALIDATION.md`.
This release does not implement the full planned check catalog.
