# Usage guide

Install the tool first; see the [README](../README.md#install). Commands below assume
the virtual environment is at `.venv`. For every option, see the [CLI reference](CLI.md).

## Current coverage

| Category | Implemented | Deliberate limits |
| --- | --- | --- |
| Web exploitation | GET response/redirect evidence, explicit custom CA trust, selected headers, HTML forms/scripts, optional robots/Git HEAD/environment probes with two missing-path controls per artifact | No crawler, authenticated session, JavaScript execution, fuzzing, repository download or automatic exploit validation |
| Pwn | ELF headers, static NX/PIE/RELRO/canary indicators, libraries and selected symbols; PE32/PE32+ headers, sections, mitigation declarations, imports/exports and trailing-data accounting | No `ldd`, target execution, gadget discovery, DLL resolution or runtime protection claims |
| Reverse engineering | ELF/PE evidence plus grouped strings/offsets and language/runtime hints; PE named/ordinal imports, exports and forwarders | No decompiler, call graph, emulator, unpacker or signature verification |
| Cryptography | Byte statistics, bounded one-layer hex/base64 candidates, literal RSA n/e/c sanity checks, PEM public components/X.509 metadata, local RSA JWK/JWKS public n/e with field provenance, layered decoding, Caesar/XOR flag search, bounded weak-RSA attempts | No factoring service, password brute force, private-key dump, trust verification or encrypted-key unlocking |
| Digital forensics | File identity, PNG chunks/CRC/trailing data/text/low bits, JPEG segments/comments/trailing data, opt-in ZIP member search, ZIP directory risks, ZIP archives located before, after or between other bytes, classic PCAP/PCAPNG structure plus bounded Ethernet/SLL/raw-IP and TCP/UDP/ICMP/ARP header summaries; separate explicit byte-range carving | No automatic extraction to disk, disk/memory-image analysis, collector payload export, reassembly or application detection |

During triage, file categories share a complete snapshot SHA-256, source filesystem timestamps,
native format identification, a 64-byte header preview and selected ASCII/UTF-16
strings where export policy permits them. JSON candidates suppress raw/native
previews across category overrides; K005 exports only admitted RSA public n/e.
Malformed or oversized candidates remain guarded. See [JWK scope and bounds](JWK.md).
Private-key PEM markers suppress generic header/string previews.
PCAP and PCAPNG use built-in identification and suppress raw header/string previews,
generic native metadata and crypto payload previews, including category
overrides. They report numeric capture structure and selected protocol fields without
exporting packet bodies, addresses, text options or embedded decryption secrets.
See [capture structure](PCAPNG.md) and [packet summaries](PACKETS.md).

PE parsing is built in and bounded. It distinguishes file offsets from relative
virtual addresses, rejects ambiguous mappings, and reports import/export failures
independently. Section entropy is a sampled statistic. Certificate-table framing
does not establish a valid signature. See [PE coverage and limits](PE.md).

## Use

```bash
.venv/bin/flagsift triage ./challenge --category pwn --out ./runs/pwn-01
.venv/bin/flagsift triage ./challenge --category re --out ./runs/re-01
.venv/bin/flagsift triage examples/pe-demo.bin --category re --out ./runs/pe-01
.venv/bin/flagsift triage ./cipher.txt --category crypto --out ./runs/crypto-01
.venv/bin/flagsift triage examples/jwks-demo.json --out ./runs/jwks-01
.venv/bin/flagsift triage ./capture.pcap --category forensics --out ./runs/forensics-01
.venv/bin/flagsift triage examples/pcapng-demo.pcapng --out ./runs/pcapng-01
.venv/bin/flagsift triage examples/packet-demo.pcap --out ./runs/packets-01
.venv/bin/flagsift web 'http://127.0.0.1:8000/app/' --probe-paths --out ./runs/web-01
.venv/bin/python examples/make_https_demo.py --out ./runs/https-demo
.venv/bin/python examples/make_soft404_demo.py --out ./runs/soft404-demo
```

The web example assumes **your own running local challenge server**. Tests create
their own loopback server; no public target is needed to validate the release.
The HTTPS demo creates its own disposable local CA and server, then writes a real
report using `--ca-bundle`. It needs no public target or persistent trust change.
The soft-404 demo shows changing fallback pages being classified as inconclusive.
Only inspect systems you are authorized to test.

Without `--probe-paths`, web collection requests the supplied page and bounded
redirects only. Additional probes use the **directory of the original URL**:
`https://host/app/` probes inside `/app/`; `https://host/app` has `/` as its
directory. Include the trailing slash when a directory scope is intended.
Redirects cannot change scheme, host, effective port, or leave that directory.
Each artifact has two random controls: names inside `.git/` and names ending in
`.env` beside the target. A full probe run uses eight requests before entry-page
redirects, within the default budget of ten. Probe/control requests do not follow
redirects. IP/private-address targets are permitted
for local CTFs; this is not an SSRF filtering service.

If the main request fails to resolve or connect to the host (curl exit 6 or 7,
with no HTTP status), optional probes are skipped with an explanation. An HTTP
403/404 is still a response and does not suppress probes; other paths may work.
Other failures retain the bounded probe behavior. Curl transport reasons appear
in the check note; evidence retains the return code, stderr and any header-parse
error separately.

For private-CA HTTPS labs, use `--ca-bundle ./lab-ca.pem`. Peer and hostname
verification remain enabled. The certificate-only bundle is bounded, snapshotted
once, hashed and used for every allowed redirect/probe. Invalid bundles fail
before a request; no private keys or certificate bodies are copied into reports.
Custom mode requires curl 8.2+ with the relevant CA options; Linux/OpenSSL is
the validated backend. See [HTTPS trust and limits](TLS.md).

W005 compares bounded whole bodies, normalizes reflected paths and selected
volatile fields, and checks control consistency before emitting content leads.
Changing or artifact-shaped fallback pages produce `inconclusive`; completed
checks can still be inconclusive. Byte/token limits, unavailable controls and
capped name selection produce partial results with reasons. The brief surfaces
both classifications. See [web controls and limits](WEB-CONTROLS.md).

`--category auto` selects RE for ELF/MZ inputs, crypto for text/JSON candidates, and forensics for
other files. This is a convenience heuristic; specify the category when you know
the challenge. Pwn and RE intentionally share their low-level ELF collectors.
An existing `--out` path is always rejected. For triage/web, omitting it creates
a unique directory under `flagsift-runs/`; carving and brief reuse require it.

## Reuse an existing report

Validate a saved report or make a smaller brief from selected checks without
revisiting the target:

```bash
.venv/bin/flagsift validate ./runs/jwks-01/report.json --json
.venv/bin/flagsift brief ./runs/jwks-01/report.json --checks K005 --markdown-kib 8 --out ./runs/jwks-brief
.venv/bin/flagsift brief ./runs/jwks-01/report.json --order priority --markdown-kib 8 --out ./runs/jwks-priority
.venv/bin/flagsift brief ./runs/jwks-01/report.json --checks K005 --detail compact --markdown-kib 8 --out ./runs/jwks-compact
```

The new directory contains `context.md` and `reuse.json`, a receipt with the
source report hash/version, selection/omission records and rendered-file hash.
Validation checks supported structure, evidence references and recorded limits;
it does not authenticate the source or verify its claims. No commands, URLs or
sibling evidence files from the report are opened. See [report reuse](REUSE.md)
for import bounds, supported versions and exit codes.

Source order remains the default. `--order priority` puts collection gaps first,
then a small allowlist of reported leads, other partial results, context and
inactive checks. Ties keep source order; all check statuses stay in the inventory.
The `reuse-0.3` receipt records the policy, fixed ranking reasons, actual detail
order and omissions. Ranking uses unverified report claims, not severity or
exploitability scores, and can still omit useful details under a small budget.
The [18-case synthetic evaluation](../examples/priority-evaluation.json) measures
marker retention, not real-world time savings. Reproduce it with
`python examples/evaluate_briefs.py` using the installed package.

`--detail compact` adds optional field projections for PNG container checks
(F002) and JWK/JWKS public-component checks (K005). This retains selected useful
fields that can occur beyond a standard excerpt's cutoff, with source JSON
pointers and explicit data/note/reference omission counts. Every other check
uses standard detail, which remains the default. The two included synthetic
artifacts reproduce the earlier loss of a PNG trailer and a late-key RSA
observation. See [compact scope, limits and reproduction](COMPACT.md).

## Read the result

To copy an explicitly selected range into a separate artifact:

```bash
.venv/bin/flagsift carve examples/compact-demo.png --offset 5899 --length 27 --out ./runs/png-tail
```

`carve` writes exact bytes to `artifact.bin` and records the complete source hash,
range and artifact hash in `derive.json`. Output must be new; ranges are never
silently shortened. The source limit defaults to 32 MiB; derivatives are capped
at 16 MiB. **The artifact is raw and unredacted**, separate from collector guards.
No execution, decompression or automatic analysis occurs. See
[carving scope and failures](CARVE.md).

Forensics triage also locates ZIP archives appended to an image or surrounded by
other bytes. It lists directory entries and the exact range to give `carve`:

```bash
.venv/bin/flagsift triage examples/zip-demo.png --category forensics --out ./runs/zip-demo
```

Nothing is extracted. See [ZIP location rules and limits](ZIP.md).

Check copied or downloaded evidence files against their saved report:

```bash
.venv/bin/flagsift verify ./runs/crypto-01/report.json --evidence-dir ./runs/crypto-01/evidence --json
.venv/bin/python examples/make_verify_demo.py --out ./runs/verify-demo
```

`verify` detects missing, changed or unreadable copies through bounded offline
reads. It requires an explicit directory and exports no evidence values. A match
means consistency with the report, not authenticity or successful collection.
Unexpected files and `context.md` are outside its scope. See
[verification policy and limits](VERIFY.md).

Each fresh triage/web run creates:

- `context.md`: a Markdown brief within a byte budget, with a check inventory and explicit omissions.
- `report.json`: all collected structured observations, evidence references, tool versions and limits.
- `evidence/E001.json`, etc.: individual sanitized evidence records.

Read the check statuses first. `complete` means the collector finished; it does
not mean the target is safe or exploitable. Missing tools, timeouts, unsupported
formats, skipped checks and partial results are distinct states. A HTTP 404 is a
completed response, not a connection failure. Use [CLI reference](CLI.md) for
the full status and exit-code definitions.

Partial results now explain selection, sampling or dependency limits in `notes`.
Counts describe the scanned region; a stopped scan does not claim to know the
whole-file candidate total. PNG bytes after IEND are flagged in `anomalies` and
highlighted near the top of `context.md`, including when check details are omitted
by its byte budget. Invalid PNG chunk-name bytes use escaped labels and a raw
`type_hex` field. These are analysis leads, not a steganography verdict.

PCAPNG reports include interface and packet counts, exact rational timestamps,
file offsets, length anomalies and a compact capture summary. The first 32
packet records are retained; aggregate counts continue until a scan limit or
the end of the file. Malformed supported structure is `failed`, an unsupported
section version is `unsupported`, and capped scans or selections are `partial`.
Opaque block bodies are counted and explicitly disclosed, not interpreted.

Both capture formats now add F004: protocol counts, numeric port pairs, TCP flag
counts and packet offsets. It inspects at most 10,000 packet records, retains 32
packet details and reports incomplete/unsupported headers explicitly. Port pairs
are not flows or application detection. Payloads and addresses are omitted;
classic PCAP now receives the same omission policy as PCAPNG.

PE reports keep a compact summary near the top of the brief: format, import/export
counts and trailing-data accounting. Flags and imported API names are observations,
not proof of exploitability. PE headers, layout, ordinary imports and exports each
have their own status and E001 snapshot reference.

The input is copied to a temporary private snapshot, bounded by the configured
file-size limit. Native tools read that snapshot, not the original path. Hashes
cover the **complete snapshot**, not a prefix. Snapshot files are removed on
normal exit; reports use mode 0600 and their run directory uses mode 0700.
The tool does not modify the input's contents, but reading it can update access
time. This is a CTF triage utility, not a forensic acquisition system.

## Limits and trust

Defaults are a 32 MiB input limit, 10 seconds per native process, 64 KiB combined
stdout/stderr per command, a 32 KiB Markdown brief and 10 web requests including
redirects. A
large file is rejected instead of silently hashing or analyzing only its prefix.

Collector/report output is treated as untrusted data. Markdown fences and terminal control
characters are handled defensively, and familiar secret patterns are redacted.
Web environment probes export variable names only; raw response bodies are not
saved. **Redaction can miss secrets, personal data or obfuscated material. Review
every export before sharing it.** Sanitized evidence is not a lossless copy of
native output.

The process runner uses argument arrays, a controlled environment and process-group
timeouts. It is **not a sandbox**: a vulnerable native parser can still access
resources available to your account. Use an isolated VM for hostile artifacts.
No application-level promise of offline collection replaces an OS network policy.
See [security model](../SECURITY.md) and [architecture](ARCHITECTURE.md).
