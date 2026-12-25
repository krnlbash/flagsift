# flagsift

[![tests](https://github.com/krnlbash/flagsift/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/flagsift/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Point it at a CTF challenge file. It runs the boring first checks and shows you any flag it finds.**

```console
$ flagsift onion.txt
onion.txt  (text, 129 bytes)
  FLAG   practiceCTF{onion}
         found by: base64 > base32 > gzip > hex > base64

$ flagsift substitution.txt
substitution.txt  (text, 314 bytes)
  FLAG   practiceCTF{substitution}
         found by: substitution cipher; check rare letters

$ flagsift xor-key.bin
xor-key.bin  (unknown, 309 bytes)
  FLAG   practiceCTF{xor_key}
         found by: repeating xor key='tide'
```

One command, no Python dependencies, and it never runs the challenge file. If it finds
nothing, it tells you what to try next.

## What it does

| Category | Checks |
| --- | --- |
| **Any file** | Flags in plain, reversed, UTF-16, Caesar/ROT13, ROT47 and single-byte XOR text; stacked encodings such as base64 > base32 > gzip > hex |
| **Classic ciphers** | Vigenere, substitution, affine, Atbash, rail fence and columns, **without the key**; repeating-key XOR; `--key` for keys you already know |
| **Text codes** | Morse, A1Z26, Bacon, Brainfuck, invisible characters, trailing spaces and tabs |
| **Crypto** | Weak RSA: small exponent, small or close primes, Wiener, Pollard p-1, then decryption; PEM, X.509 and JWK public keys |
| **Forensics** | PNG text and low-bit data, JPEG comments, data after the image end, ZIPs hidden in other files, PCAP/PCAPNG summaries |
| **Pwn / reversing** | ELF and PE headers, NX/PIE/RELRO/canary indicators, imports, exports, strings with offsets |
| **Web** | Headers, redirects, forms, scripts; optional `robots.txt`, `.git` and `.env` probes that account for fake 404 pages |

## Install

On Kali, Debian or Ubuntu:

```bash
sudo apt install python3-venv git file binutils openssl curl libimage-exiftool-perl
git clone https://github.com/krnlbash/flagsift
cd flagsift
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/flagsift doctor
```

Needs Python 3.11+. The main `flagsift FILE` command also works on Windows and macOS;
`triage`, `web` and the report commands need Linux. `doctor` shows which optional tools were found; a
missing one only skips its own check. Run `source .venv/bin/activate` to use the
shorter `flagsift` command below.

## Usage

```bash
flagsift challenge.bin                                # any file, ZIP members included
flagsift ./downloads                                  # every file in a folder
flagsift --text 'cGljb0NURntoZWxsb193MHJsZH0='        # pasted text
flagsift cipher.txt --key lemon                       # a key from the task description
flagsift challenge.bin --flag-format DH               # another flag format: DH{...}
flagsift triage ./chall --category pwn                # detailed report: protections, symbols
flagsift web http://127.0.0.1:8000/ --probe-paths     # web challenge
flagsift carve stego.png --offset 5899 --length 27 --out tail   # cut out bytes
```

No challenge at hand? Generate 23 practice files and five decoys:

```bash
python examples/make_practice.py --out practice
flagsift practice --flag-format practiceCTF
```

`flagsift FILE` only prints its results. It exits with 0 if it found a likely flag, 1 if not
and 2 on errors, and `--json` gives the details. `triage` writes a new folder with `context.md` (a readable summary),
`report.json` (everything found) and `evidence/`. See the [usage guide](docs/USAGE.md)
and [CLI reference](docs/CLI.md).

## Good to know

- `FLAG` means well supported and `maybe` means a guess. Neither is a verified answer.
- It is for first-pass triage. It does not crack passwords, search packet
  payloads or write exploits.
- Native tools such as `readelf` do read the file. Use a VM for hostile samples.
- Reports can contain secrets or recovered RSA factors. Review them before sharing.
- Only scan web targets you are allowed to test.

This is alpha software. It finds every flag in its own practice set, but success on
real competition challenges has not been measured yet.

## Contributing

**Found a challenge it should have solved?** [Open an issue](https://github.com/krnlbash/flagsift/issues)
with the technique and a small example. Misses decide what gets built next. See
[CONTRIBUTING.md](CONTRIBUTING.md) and the [roadmap](docs/ROADMAP.md).

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

More: [flag search](docs/FLAGS.md) · [ZIP](docs/ZIP.md) · [PE](docs/PE.md) ·
[packets](docs/PACKETS.md) · [web checks](docs/WEB-CONTROLS.md) ·
[architecture](docs/ARCHITECTURE.md) · [security](SECURITY.md) ·
[test record](docs/VALIDATION.md) · [changelog](CHANGELOG.md)

## License

[MIT](LICENSE) © krnlbash
