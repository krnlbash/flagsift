# Harmless examples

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
