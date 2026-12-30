# Examples

Harmless synthetic inputs and the reports flagsift produced for them on Kali.
None contains a real secret, private key or captured traffic. The `file` program was
not installed on that machine, so C002 is `unavailable` in some reports.

## Practice challenges

```bash
python examples/make_practice.py --out ./practice     # 23 challenges and 5 decoys
python examples/make_practice.py --evaluate           # run flagsift on all of them
```

Flags look like `practiceCTF{name_of_file}`. `practice-results.json` holds the results of
`flagsift FILE`, and shows which flags `triage` finds too.
The files were built to match what flagsift tries, so they do not measure success on
real challenges. See [flag search](../docs/FLAGS.md).

## Sample reports

Start with a report's `context.md`.

| Input | Report | Shows |
| --- | --- | --- |
| `crypto-demo.txt` | `crypto-report/` | Toy RSA values and an encoded string |
| `jwks-demo.json` | `jwks-report/` | Public RSA keys, one with n=49 |
| `pe-demo.bin` | `pe-report/` | PE headers, imports, exports and trailing data. Do not run this file |
| `packet-demo.pcap` | `packet-report/` | TCP, UDP, ICMPv6, ARP and incomplete packets |
| `pcapng-demo.pcapng` | `pcapng-report/` | Two interfaces with different clocks |
| `make_https_demo.py` | `https-report/` | A local HTTPS server with its own temporary CA |
| `make_soft404_demo.py` | `soft404-report/` | A local server whose fake 404 pages look like leaks |

```bash
flagsift triage examples/crypto-demo.txt --category crypto --out ./demo
python examples/make_https_demo.py --out ./https-demo
```

Timestamps, ports and random paths change on every run.

## Demo GIF

`make_demo_gif.py` records real output into [demo.json](../docs/demo.json) and draws
[demo.gif](../docs/demo.gif) from it. Drawing needs Pillow and a monospace font.
`record-why` and `record-disk` do the same for [why.gif](../docs/why.gif) and
[disk.gif](../docs/disk.gif). The disk in it is made up. `measure_why.py` counts false alarms
and missed data on your own files.

## Other outputs

| File | Made with |
| --- | --- |
| `zip-demo.png` | A PNG with a ZIP at offset 72, 271 bytes long; `make_zip_demo.py --out DIR` |
| `zip-evaluation.json` | `make_zip_demo.py --evaluate` |
| `png-carve/` | `flagsift carve examples/compact-demo.png --offset 5899 --length 27 --out DIR` |
| `jwks-brief.md` | `flagsift brief examples/jwks-report/report.json --checks K005 --markdown-kib 8 --out DIR` |
| `priority-brief.md` | The same report with `--order priority --markdown-kib 8` |
| `compact-demo.png`, `compact-jwks.json` | `make_compact_demo.py --out DIR` |
| `compact-png-brief.md` | A forensics report of `compact-demo.png`, with `--checks F002 --detail compact --order priority --markdown-kib 8` |
| `brief-corpus.json`, `priority-evaluation.json` | Cases and results for `evaluate_briefs.py` |
| `verification-demo.json` | `make_verify_demo.py --out DIR` |

Generators never overwrite existing paths. `make_pe_demo.py`, `make_packet_demo.py` and
`make_pcapng_demo.py` rebuild their input files byte for byte.
