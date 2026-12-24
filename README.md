# wired2ai

Local CTF triage with traceable evidence for analysts and LLMs.

**Version: 0.4.0a7 — flag search, layered decoding and weak-RSA solving.** Maintainer: **krnlbash**.
Target platform: Kali Linux; Python 3.11+. The maintainer reports successful
0.1.0a1 testing on Kali rolling with Python 3.14.7, including all 59 original
tests and 60 after a local curl-diagnostic regression was added. Later changes
are validated separately on Ubuntu 24.04/Python 3.12.
The new package's Kali rerun is pending. See the environment-specific
[validation record](docs/VALIDATION.md).

wired2ai turns a challenge file or an explicitly supplied web URL into a bounded
Markdown brief and a structured JSON report. It collects observations and records
where they came from. It does not execute challenge programs, generate exploits,
send anything to an LLM, or guarantee that an LLM's conclusions are correct.

## Quick start

```bash
wired2ai triage challenge.bin                          # any file; possible flags are printed
wired2ai triage challenge.bin --flag-format picoCTF    # exact event format
wired2ai triage archive.zip --deep                     # also look inside ZIP members
wired2ai triage rsa.txt --category crypto              # n, e, c on separate lines
```

It tries common encodings, simple ciphers, weak RSA and hidden image data. Results
are candidates to check, not verified answers. See
[what is tried and what is not](docs/FLAGS.md).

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
Malformed or oversized candidates remain guarded. See [JWK scope and bounds](docs/JWK.md).
Private-key PEM markers suppress generic header/string previews.
PCAP and PCAPNG use built-in identification and suppress raw header/string previews,
generic native metadata and crypto payload previews, including category
overrides. They report numeric capture structure and selected protocol fields without
exporting packet bodies, addresses, text options or embedded decryption secrets.
See [capture structure](docs/PCAPNG.md) and [packet summaries](docs/PACKETS.md).

PE parsing is built in and bounded. It distinguishes file offsets from relative
virtual addresses, rejects ambiguous mappings, and reports import/export failures
independently. Section entropy is a sampled statistic. Certificate-table framing
does not establish a valid signature. See [PE coverage and limits](docs/PE.md).

## Install on Kali

Install the host prerequisites if they are not already available:

```bash
sudo apt update
sudo apt install python3 python3-venv file binutils openssl curl libimage-exiftool-perl
```

Download the project using GitHub's **Code → Download ZIP** button and extract
it. Open a terminal in the folder containing `pyproject.toml`, then run:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/wired2ai doctor
```

There are **no third-party Python runtime dependencies**. Installing from source
requires setuptools >= 77 and may download build dependencies. You can also run
directly with `PYTHONPATH=src python3 -m wired2ai --help`.
Installing OS packages requires privileges; running wired2ai does not.

For development, use `.venv/bin/python -m pip install -e .` so edits under
`src/` are used by the installed CLI immediately. With a regular `pip install .`,
repeat that command after source changes to refresh the installed copy.
Reports written to `runs/` or `wired2ai-runs/` are ignored by Git; review any
custom output directory before committing files or uploading through a browser.
Do not rely on `.gitignore` to filter files you select for a browser upload;
the prepared source ZIP already excludes generated runs and local environments.

## Use

```bash
.venv/bin/wired2ai triage ./challenge --category pwn --out ./runs/pwn-01
.venv/bin/wired2ai triage ./challenge --category re --out ./runs/re-01
.venv/bin/wired2ai triage examples/pe-demo.bin --category re --out ./runs/pe-01
.venv/bin/wired2ai triage ./cipher.txt --category crypto --out ./runs/crypto-01
.venv/bin/wired2ai triage examples/jwks-demo.json --out ./runs/jwks-01
.venv/bin/wired2ai triage ./capture.pcap --category forensics --out ./runs/forensics-01
.venv/bin/wired2ai triage examples/pcapng-demo.pcapng --out ./runs/pcapng-01
.venv/bin/wired2ai triage examples/packet-demo.pcap --out ./runs/packets-01
.venv/bin/wired2ai web 'http://127.0.0.1:8000/app/' --probe-paths --out ./runs/web-01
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
the validated backend. See [HTTPS trust and limits](docs/TLS.md).

W005 compares bounded whole bodies, normalizes reflected paths and selected
volatile fields, and checks control consistency before emitting content leads.
Changing or artifact-shaped fallback pages produce `inconclusive`; completed
checks can still be inconclusive. Byte/token limits, unavailable controls and
capped name selection produce partial results with reasons. The brief surfaces
both classifications. See [web controls and limits](docs/WEB-CONTROLS.md).

`--category auto` selects RE for ELF/MZ inputs, crypto for text/JSON candidates, and forensics for
other files. This is a convenience heuristic; specify the category when you know
the challenge. Pwn and RE intentionally share their low-level ELF collectors.
An existing `--out` path is always rejected. For triage/web, omitting it creates
a unique directory under `wired2ai-runs/`; carving and brief reuse require it.

## Reuse an existing report

Validate a saved report or make a smaller brief from selected checks without
revisiting the target:

```bash
.venv/bin/wired2ai validate ./runs/jwks-01/report.json --json
.venv/bin/wired2ai brief ./runs/jwks-01/report.json --checks K005 --markdown-kib 8 --out ./runs/jwks-brief
.venv/bin/wired2ai brief ./runs/jwks-01/report.json --order priority --markdown-kib 8 --out ./runs/jwks-priority
.venv/bin/wired2ai brief ./runs/jwks-01/report.json --checks K005 --detail compact --markdown-kib 8 --out ./runs/jwks-compact
```

The new directory contains `context.md` and `reuse.json`, a receipt with the
source report hash/version, selection/omission records and rendered-file hash.
Validation checks supported structure, evidence references and recorded limits;
it does not authenticate the source or verify its claims. No commands, URLs or
sibling evidence files from the report are opened. See [report reuse](docs/REUSE.md)
for import bounds, supported versions and exit codes.

Source order remains the default. `--order priority` puts collection gaps first,
then a small allowlist of reported leads, other partial results, context and
inactive checks. Ties keep source order; all check statuses stay in the inventory.
The `reuse-0.3` receipt records the policy, fixed ranking reasons, actual detail
order and omissions. Ranking uses unverified report claims, not severity or
exploitability scores, and can still omit useful details under a small budget.
The [18-case synthetic evaluation](examples/priority-evaluation.json) measures
marker retention, not real-world time savings or LLM accuracy. Reproduce it with
`python examples/evaluate_briefs.py` using the installed package.

`--detail compact` adds optional field projections for PNG container checks
(F002) and JWK/JWKS public-component checks (K005). This retains selected useful
fields that can occur beyond a standard excerpt's cutoff, with source JSON
pointers and explicit data/note/reference omission counts. Every other check
uses standard detail, which remains the default. The two included synthetic
artifacts reproduce the earlier loss of a PNG trailer and a late-key RSA
observation. See [compact scope, limits and reproduction](docs/COMPACT.md).

## Read the result

To copy an explicitly selected range into a separate artifact:

```bash
.venv/bin/wired2ai carve examples/compact-demo.png --offset 5899 --length 27 --out ./runs/png-tail
```

`carve` writes exact bytes to `artifact.bin` and records the complete source hash,
range and artifact hash in `derive.json`. Output must be new; ranges are never
silently shortened. The source limit defaults to 32 MiB; derivatives are capped
at 16 MiB. **The artifact is raw and unredacted**, separate from collector guards.
No execution, decompression or automatic analysis occurs. See
[carving scope and failures](docs/CARVE.md).

Forensics triage also locates ZIP archives appended to an image or surrounded by
other bytes. It lists directory entries and the exact range to give `carve`:

```bash
.venv/bin/wired2ai triage examples/zip-demo.png --category forensics --out ./runs/zip-demo
```

Nothing is extracted. See [ZIP location rules and limits](docs/ZIP.md).

Check copied or downloaded evidence files against their saved report:

```bash
.venv/bin/wired2ai verify ./runs/crypto-01/report.json --evidence-dir ./runs/crypto-01/evidence --json
.venv/bin/python examples/make_verify_demo.py --out ./runs/verify-demo
```

`verify` detects missing, changed or unreadable copies through bounded offline
reads. It requires an explicit directory and exports no evidence values. A match
means consistency with the report, not authenticity or successful collection.
Unexpected files and `context.md` are outside its scope. See
[verification policy and limits](docs/VERIFY.md).

Each fresh triage/web run creates:

- `context.md`: a Markdown brief within a byte budget, with a check inventory and explicit omissions.
- `report.json`: all collected structured observations, evidence references, tool versions and limits.
- `evidence/E001.json`, etc.: individual sanitized evidence records.

Read the check statuses first. `complete` means the collector finished; it does
not mean the target is safe or exploitable. Missing tools, timeouts, unsupported
formats, skipped checks and partial results are distinct states. A HTTP 404 is a
completed response, not a connection failure. Use [CLI reference](docs/CLI.md) for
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
redirects. These are byte/time limits, not model-specific token guarantees. A
large file is rejected instead of silently hashing or analyzing only its prefix.

Collector/report output is treated as untrusted data. Markdown fences and terminal control
characters are handled defensively, and familiar secret patterns are redacted.
Web environment probes export variable names only; raw response bodies are not
saved. **Redaction can miss secrets, personal data or obfuscated material. Review
every export before sharing it.** Sanitized evidence is not a lossless copy of
native output. A Markdown label cannot stop prompt injection in an LLM.

The process runner uses argument arrays, a controlled environment and process-group
timeouts. It is **not a sandbox**: a vulnerable native parser can still access
resources available to your account. Use an isolated VM for hostile artifacts.
No application-level promise of offline collection replaces an OS network policy.
See [security model](SECURITY.md) and [architecture](docs/ARCHITECTURE.md).

## Develop and test

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Tests use Python's standard library. `gcc`, `readelf`, `openssl` and `curl` enable
the corresponding integration tests; absent tools cause explicit test skips.
Install `gcc` for the compiled ELF fixture. Test-generated private keys and all
web fixtures are disposable local data.
GNU `objdump` checks the synthetic PE fixture independently; `as`, `objcopy` and
`ld` with PE emulations build additional static fixtures. These tools are supplied
by binutils on the tested host and add no application runtime dependency. No test
runs a generated PE image. Combined Kali acceptance can be done later using the
version-specific steps in [VALIDATION.md](docs/VALIDATION.md).

The GitHub CI workflow uses Ubuntu 24.04 and runs installation and tests. Check
the repository's **Actions** tab for the actual hosted run status; the presence
of a workflow file is not evidence of a passing run. The repository includes a [changelog](CHANGELOG.md),
[roadmap](docs/ROADMAP.md), [contribution guide](CONTRIBUTING.md) and JSON Schema.

## Publishing through the browser

The maintainer's workflow is **GitHub browser uploads for every version**.
The browser-upload ZIP contains all 138 repository files, including
`pyproject.toml`, `.gitignore`, and `.github/workflows/ci.yml`. Extract it on
Windows and use GitHub's **Add file → Upload files** page in two batches:
upload the `examples` folder first, then all remaining top-level contents.
Keep `examples` as a folder in the first batch. `README.md`, `pyproject.toml`, and `src/`
must be directly at the repository root.

The archive is source-only: everything inside is intended for the repository.
Installation uses the source command above. Uploading extracted files creates
GitHub commits; it does not import a separate local Git history or tag. Create
the alpha tag and pre-release through GitHub's Releases page when ready.
The Python version `0.4.0a7` corresponds to the release label
`v0.4.0-alpha.7`. See the [browser release guide](docs/RELEASING.md) for the
complete procedure and updates to later versions.

This initial implementation was developed with Codex assistance; project
maintenance belongs to krnlbash. The
portfolio value will come from understanding the code, reproducing results,
fixing real failures and documenting useful improvements.

License: [MIT](LICENSE).
