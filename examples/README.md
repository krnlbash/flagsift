# Harmless examples

The seven collection reports and `jwks-brief.md` are preserved actual 0.4.0a1
outputs. Their recorded producer versions are intentionally unchanged in this
release, so offline reuse can demonstrate old-source/new-renderer provenance.
The priority brief and synthetic ordering evaluation below were produced with
the installed 0.4.0a2 package. They remain historical fixtures; the compact
example and its comparison record were produced with installed 0.4.0a3.

## Crypto

`crypto-demo.txt` contains toy RSA public parameters and a base64-encoded
synthetic flag string. There is no real challenge secret or private key.

```bash
wired2ai triage examples/crypto-demo.txt --category crypto --out ./demo-run
```

`crypto-report/` is the actual report produced by installed wired2ai 0.4.0a1
during validation on the documented Ubuntu host. Its source timestamps and tool
versions describe that one run.
Your timestamps may differ after downloading/extracting the example. The input
hash and deterministic content observations should agree.

## PCAPNG

`pcapng-demo.pcapng` is a 288-byte synthetic capture with one section, two
interfaces and two packet records. The interfaces use different timestamp
resolutions. It contains no real network traffic or keys.

```bash
wired2ai triage examples/pcapng-demo.pcapng --category forensics --out ./pcapng-demo-run
```

`pcapng-report/` is the actual installed 0.4.0a1 report. The expected F002 result
is two packets, two interfaces, 138 captured packet bytes, no anomalies and no
decryption-secrets blocks. Five checks complete and three generic raw/native
collectors are deliberately skipped. F004 additionally observes two IPv4/UDP packets and numeric port pair 55000→4242.
Packet bodies and addresses are omitted.

`make_pcapng_demo.py` reproduces the input bytes without wired2ai imports,
third-party packages, live capture or network I/O:

```bash
python3 examples/make_pcapng_demo.py /tmp/wired2ai-demo.pcapng
sha256sum examples/pcapng-demo.pcapng /tmp/wired2ai-demo.pcapng
```

Choose a new output path; the generator refuses an existing file. See
[PCAPNG coverage](../docs/PCAPNG.md) for timestamp expectations and limits.

## PE

`pe-demo.bin` is a 3,105-byte synthetic PE32+ fixture for static inspection.
It declares two sections, two imports and three exports. Its certificate entry
contains the text `DEMO`, not a real signature; a 17-byte trailer follows it.
Do not execute the fixture. The generator and collector never load it or its DLLs.

```bash
wired2ai triage examples/pe-demo.bin --category re --out ./pe-demo-run
```

`pe-report/` is the actual installed 0.4.0a1 RE report: nine checks complete on
the documented host. Expected import names, ordinals, forwarded exports, byte
offsets and interpretation limits are listed in [PE coverage](../docs/PE.md).

Recreate the default 64-bit fixture or generate its 32-bit counterpart:

```bash
python3 examples/make_pe_demo.py /tmp/wired2ai-pe64.bin
python3 examples/make_pe_demo.py /tmp/wired2ai-pe32.bin --bits 32
sha256sum examples/pe-demo.bin /tmp/wired2ai-pe64.bin
```

Choose new output paths; existing files are refused. Source timestamps in the
reports describe the validation run and can differ after downloading the files.

These reports are documentation fixtures, not proof of solving unfamiliar CTFs.

## Packet headers

`packet-demo.pcap` is a 647-byte synthetic Ethernet capture with eight records.
It combines TCP, UDP, ICMPv6 and ARP headers with an IPv4 fragment, truncated
captured payload and unsupported EtherType. No live traffic is included.

```bash
wired2ai triage examples/packet-demo.pcap --out ./packet-demo-run
python3 examples/make_packet_demo.py /tmp/wired2ai-packets.pcap
```

`packet-report/` is the actual installed 0.4.0a1 report: four complete, three
skipped and one partial check. F004 is deliberately partial because three
packets require follow-up. Expected counts, offsets, export policy and
limitations are documented in [packet coverage](../docs/PACKETS.md).

## HTTPS with a disposable CA

```bash
.venv/bin/python examples/make_https_demo.py --out ./runs/https-demo
```

`make_https_demo.py` creates a temporary CA and server certificate, starts a
loopback HTTPS server, and runs the installed CLI with `--ca-bundle` and all
probes. It requires OpenSSL/curl and removes temporary keys on normal exit.
It does not install a CA in any trust store or contact a public target.

`https-report/` is actual installed 0.4.0a1 output: five complete checks, nine
evidence records (one trust configuration and eight HTTP responses). Git HEAD
and environment content are synthetic indicators; no real secret is present.
The environment value is omitted. Ports, CA hashes, timestamps and timings
differ on each run. See [TLS scope](../docs/TLS.md) for failure cases and limits.

## Dynamic soft-404 responses

```bash
.venv/bin/python examples/make_soft404_demo.py --out ./runs/soft404-demo
```

`make_soft404_demo.py` runs a disposable loopback server returning changing
artifact-shaped fallback text. `soft404-report/` is actual installed 0.4.0a1
output: five completed checks and eight HTTP records. W005's Git HEAD and
environment classifications are both inconclusive because their bodies match
normalized missing-path controls. The brief surfaces these results explicitly.
Random path names, fallback identifiers, ports and hashes vary between runs;
raw fallback values are omitted. See [web controls](../docs/WEB-CONTROLS.md).

## Local public JWK set

`jwks-demo.json` contains two toy public RSA pairs and no private key fields.

```bash
wired2ai triage examples/jwks-demo.json --out ./jwks-demo-run
```

`jwks-report/` is actual installed 0.4.0a1 output: four complete and five skipped
checks, with E001 as the only evidence record. K005 exports n/e for both keys
and flags n=49 as a perfect square. Public integers retain JSON-path provenance.
The shared raw/native collectors stay skipped even for this public-only example.
See [JWK scope, expected values and limits](../docs/JWK.md).

## Reusing a report offline

```bash
wired2ai validate examples/jwks-report/report.json --json
wired2ai brief examples/jwks-report/report.json --checks K005 --markdown-kib 8 --out ./jwks-brief-run
```

`jwks-brief.md` is actual installed 0.4.0a1 output, copied from the new directory’s
`context.md`. Only K005 details are selected; the source inventory still lists
the other eight checks. The command also creates `reuse.json` with source/rendered
hashes and selection/omission records. The original report and evidence are not
rewritten or recollected. See [reuse scope](../docs/REUSE.md).

## Priority ordering and its evaluation

```bash
wired2ai brief examples/jwks-report/report.json --order priority --markdown-kib 8 --out ./priority-brief-run
python examples/evaluate_briefs.py --out ./runs/brief-evaluation
```

`priority-brief.md` is actual 0.4.0a2 output from the first command, copied from
`context.md`. It selects all nine checks and places K005 first because its saved
JWK observation matches the versioned policy. The original 0.4.0a1 producer
identity remains visible. This 6,563-byte example retains every check in full;
it demonstrates ordering and provenance, not a budget-pressure improvement.
Run the command to obtain its `reuse-0.2` receipt with fixed ranking reasons.

`brief-corpus.json` contains 18 hand-authored report cases across all five
categories. `evaluate_briefs.py` constructs verbose synthetic context before a
focal check, admits the report, renders both orders at 8 KiB and checks exact
markers, rank bands, byte lengths and complete status inventories. No original
artifact or HTTP transaction exists for those synthetic report claims.

`priority-evaluation.json` is the installed package's reproducible result:
priority order retains the specified marker in 12/12 positive cases, versus
2/12 with source order. None of six negative controls is promoted; every
inventory is complete and every output stays within 8 KiB. Two negative web
controls lose full detail with priority mode's extra explanatory text, while
some other context blocks fit differently due to the greedy fallback. This
policy is not universally better for every field under every budget.

These constructed cases are policy regression fixtures, not independent
real-CTF usefulness, analyst-time or LLM-accuracy measurements. See the full
scope in [report reuse](../docs/REUSE.md). The optional evaluation output
directory contains each generated source report, both variants and hash receipts;
it is excluded from the release ZIP and must not be uploaded with project files.

## Compact PNG/JWK fields

`compact-demo.png` is a harmless 1x1 RGB image containing 180 text chunks and a
27-byte synthetic trailer. `compact-jwks.json` contains 16 toy public RSA keys;
the last has n=49/e=3. No private key material or real challenge data is present.

```bash
python examples/make_compact_demo.py --out ./runs/compact-inputs
```

The generator writes only those two inputs. It refuses an existing output
directory and creates private files. Collect and compare the reports using the
commands in [compact scope and reproduction](../docs/COMPACT.md).

`compact-png-brief.md` is actual output from installed 0.4.0a3 selecting F002
with `--detail compact --order priority --markdown-kib 8`. It shows exact source
locations, retains the trailer fields and discloses omitted chunk-table values.
`compact-evaluation.json` records actual collector/renderer comparisons on both
generated artifacts, including source hashes, output sizes, omitted values and
source-pointer verification. The ordinary excerpts lose both focal observations
even at 32 KiB; the compact projections retain them within 8 KiB.

These cases exercise actual collectors on generated artifacts. They do not
establish usefulness on independently reviewed real CTFs or LLM accuracy.
Original reports and full rendering receipts can be reproduced with the commands
above; development run directories are excluded from the release ZIP.

## Evidence-copy verification

```bash
python examples/make_verify_demo.py --out ./runs/verify-demo
```

The generator copies the harmless historical crypto report into three private
runs: clean, missing E002, and altered E002 stdout. It runs no collectors or
native tools and refuses overwrite. Report-only validation accepts all three;
verification reports consistent, inconsistent (missing), and inconsistent
(mismatch), respectively.

`verification-demo.json` is the actual installed 0.4.0a4 result. Generated run
directories are excluded from this source archive. See [verification scope and
limits](../docs/VERIFY.md). These comparisons do not authenticate the report,
inspect extra files or close the pending manual Kali gate.

## Explicit PNG trailer carving

```bash
wired2ai carve examples/compact-demo.png --offset 5899 --length 27 --out ./runs/png-tail
```

`png-carve/artifact.bin` and `png-carve/derive.json` are actual installed
0.4.0a5 output from that selection. The artifact contains the harmless synthetic
`WIRED2AI_COMPACT_DEMO_TAIL` marker plus a newline. An independent PNG chunk/CRC
walk locates IEND at offset 5899; the complete input is 5926 bytes.

The receipt records the complete source hash, selected range, artifact hash,
limits and observed source times without a payload preview or source path.
Creation/source times can differ on rerun; hashes match unchanged bytes.
The committed example is safe synthetic data, but the command itself makes a
**raw, unredacted** byte copy. It does not discover object boundaries, decompress
archives, run the derivative or automatically triage it. See
[carving scope and independent verification](../docs/CARVE.md).

## ZIP archives among other bytes

```bash
python examples/make_zip_demo.py --out ./runs/zip-inputs
python examples/make_zip_demo.py --evaluate
wired2ai triage examples/zip-demo.png --category forensics --out ./runs/zip-demo
```

The generator writes six harmless inputs: a plain ZIP, a ZIP with a tail, a ZIP
with a prefix, a PNG with a ZIP and tail, JPEG markers with a ZIP, and two joined
ZIPs. `zip-demo.png` is the PNG case: the archive starts at offset 72, is 271 bytes
long and is followed by 23 bytes.

`zip-evaluation.json` is actual 0.4.0a6 output of `--evaluate`. It compares the
whole-file parser with archive location in memory; it is not a triage report.
Running the generator from a source tree with `--evaluate` needs wired2ai installed
or `PYTHONPATH=src`. See [location rules and limits](../docs/ZIP.md).

## Practice challenges

```bash
python examples/make_practice.py --out ./practice
python examples/make_practice.py --evaluate
```

This creates 16 small files whose flags look like `practiceCTF{name_of_file}`, plus
four decoys. `--evaluate` runs the installed CLI on each file; it needs Linux.
`practice-results.json` is actual 0.4.0a7 output, reproduced on Kali. The files are constructed to match implemented techniques and
do not measure success on real challenges. See [flag search](../docs/FLAGS.md).
