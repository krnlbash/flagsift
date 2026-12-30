# flagsift

[![tests](https://github.com/krnlbash/flagsift/actions/workflows/ci.yml/badge.svg)](https://github.com/krnlbash/flagsift/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

You've downloaded the challenge. It has no extension, a cheerful name and no explanation.
Now what?

**Run this first.** Give flagsift a file, a folder or a URL. It tells
you what you are looking at, which category it looks like, what stands out and where to
start. If the flag is within reach, it hands you the flag. And when a tool spits out something
weird, ask it `why`.

![flagsift describing a program, a web challenge and a network capture, then solving a cipher](docs/demo.gif)

One command, no Python dependencies, and it never runs the challenge file.

## What it tells you

| Category | First look |
| --- | --- |
| **Pwn** | NX, PIE, RELRO and canary; risky functions such as `gets`; interesting function names; a supplied libc and its version |
| **Reversing** | Linux, Windows, .NET, Android, Java, Python and WebAssembly files; UPX and PyInstaller; Go and Rust; which tool to open it with |
| **Web** | Source code: the framework and the lines worth reading first (templates, SQL, commands, file paths). URL: headers, cookies, forms, scripts, comments |
| **Crypto** | What a script uses (AES mode, random numbers, curves); RSA values, hashes, tokens; whether text looks like a simple or keyed cipher |
| **Forensics** | Captures: protocols and unusual ports. Disk and memory images, event logs, registry hives, databases, archives, Git history |
| **Stego** | Image and audio details, data after the end of an image, PNG text and low bits, JPEG comments |
| **Blockchain / misc** | Solidity contracts, Python jails, container setups |

The category is an estimate from structure and names. The steps point at places to check;
they do not prove a weakness.

## Look inside

A 1 GB disk image, still compressed. No mounting, no unpacking. You see the notes, the shell history,
the text of Word and Excel files, and the deleted ZIP:

![flagsift listing the files on a compressed disk image, showing its notes and finding a flag in a deleted ZIP](docs/disk.gif)

Need a closer look at one file? That's `inspect`:

```bash
flagsift inspect photo.jpg                            # type, metadata, contents, first bytes
flagsift inspect photo.jpg --meta                     # EXIF, GPS, XMP, PNG text, PDF, Office, sound tags
flagsift inspect photo.jpg --strings                  # readable text with offsets
flagsift inspect disk.img --range 0x438:64            # any bytes, in a file of any size
flagsift inspect handout.tar.gz --members             # what's inside, nested archives too
flagsift inspect old.png --compare new.png            # where two files differ, and in which part
```

## Is this a rabbit hole?

binwalk found zlib data in your PNG. strings printed 200 lines. Is any of it real? Just ask:

```bash
flagsift why cat.png                                  # what is normal here and what is not
flagsift why cat.png extracted/                       # files a tool pulled out of it
binwalk cat.png | flagsift why cat.png -              # every line of a tool's output
flagsift why cat.png 0x29                             # one offset
flagsift why cat.png "W5M0MpCehiHzreSzNTczkc9d"       # some text you found
```

![flagsift explaining two extracted files as normal picture data and pointing at 23 bytes that are not](docs/why.gif)

| Verdict | Meaning |
| --- | --- |
| **EXPLAINED** | The file format puts it there. Move on |
| **DUPLICATE** | Same data as another finding, so it is one clue and not two |
| **CONTRADICTED** | The tool's guess does not hold up when you check the bytes |
| **UNEXPLAINED** | The format does not account for it. Look here, but it is not proof of anything |
| **INCONCLUSIVE** | Not enough to tell |

Explained only covers the structure. A message can still sit in the pixels or the text itself.
More in [docs/WHY.md](docs/WHY.md).

## Where did I go wrong?

Sometimes the tools are fine and your idea is off. Run `flagsift why` on its own and it asks what
you're stuck on. Or go straight to it:

```bash
# my count is off: compare the challenge's rule with mine
flagsift why data.txt --rule "zeros % 3 == 0 or ones % 2 == 0" --mine "zeros % 3 == 0 or (ones % 2 == 0 and ones > 0)"
# my program printed 398: is my rule the whole problem?
flagsift why data.txt --rule "zeros % 3 == 0 or ones % 2 == 0" --mine "zeros % 3 == 0" --got 398
# my assembly result is wrong: check the order I followed
flagsift why listing.txt --path 15,22,29,31,35,37,41
# my output doesn't match the sample
flagsift why --answer mine.txt --expected sample.txt
# this challenge looks broken: did I miss a Git branch?
flagsift why ./challenge
```

```console
$ flagsift why listing.txt --path 15,22,29,31,35,37,41
  CONTRADICTED  Your path is right up to +35. Look again at what happens after that
                instruction.
  Want more? Add --explain or --prove.
```

You get a nudge first, so it doesn't spoil the fun. `--explain` shows why and `--prove` shows the
calculation. Every hint is calculated, there's no guessing. If it can't tell, it says so.

## What it can solve

| Area | Techniques |
| --- | --- |
| **Encodings** | Flags in plain, reversed, UTF-16, Caesar/ROT13, ROT47 and single-byte XOR text; stacked encodings such as base64 > base32 > gzip > hex |
| **Classic ciphers** | Vigenere, substitution, affine, Atbash, rail fence and columns, **without the key**; repeating-key XOR; `--key` for keys you already know |
| **Text codes** | Morse, A1Z26, Bacon, Brainfuck, invisible characters, trailing spaces and tabs |
| **Crypto** | Weak RSA: small exponent, small or close primes, Wiener, Pollard p-1, then decryption; PEM, X.509 and JWK public keys |
| **Hidden data** | PNG text and low bits, JPEG comments, files inside ZIPs, ZIPs hidden in other files |

`flagsift triage` and `flagsift web` save a detailed report with evidence for each finding.

## Install

Quickest way: one file, nothing to install. Needs Python 3.11+.

```bash
curl -LO https://github.com/krnlbash/flagsift/releases/download/v0.14.0-beta.1/flagsift.pyz
python3 flagsift.pyz challenge.bin
```

Or as a normal command with [pipx](https://pipx.pypa.io) (`sudo apt install pipx` on Kali):

```bash
pipx install git+https://github.com/krnlbash/flagsift
flagsift challenge.bin
```

`flagsift`, `why` and `inspect` work on Linux and Windows, and should work on macOS (not tested yet).
URLs, `triage`, `web`, `carve` and the report commands need Linux. For those, also run
`sudo apt install file binutils openssl curl libimage-exiftool-perl`. `flagsift doctor` shows what's
missing.

## Usage

```bash
flagsift challenge.bin                                # any file
flagsift handout.zip                                  # a download, no need to unpack it
flagsift disk.img.xz                                  # a disk image, deleted files included
flagsift ./challenge                                  # a folder, described as one challenge
flagsift http://127.0.0.1:8000/                       # one page (Linux)
flagsift --text 'cGljb0NURntoZWxsb193MHJsZH0='        # pasted text
flagsift cipher.txt --key lemon                       # a key from the task description
flagsift mail.eml --key 2b7e1516... --iv 1234567890123456   # AES, with a key you found
flagsift capture.pcap                                 # follow the streams, read the DNS names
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
- Stand-ins such as `flag{fake_flag}` in a download are marked as placeholders, not reported as found.
- By default it reads the first 32 MiB of a file. Larger files get a first look and a search
  for plain flags in that part; `--max-file-mib` raises the limit, up to 256.
- It gives you a direction, not a solution to every task. It does not crack passwords, search packet
  payloads or write exploits.
- Native tools such as `readelf` do read the file. Use a VM for hostile samples.
- Reports can contain secrets or recovered RSA factors. Review them before sharing.
- Only scan web targets you are allowed to test.

## How good is it really?

I ran it on [BluRange CTF 2026](https://github.com/krnlbash/blurange-ctf-2026), a real competition I
played. I have the files for 27 of its 29 challenges.

| | Flag found | Decoy shown as a flag |
| --- | --- | --- |
| 0.11, before I changed anything | 3 of 27 | 6 challenges |
| 0.12, after learning from the misses | 8 of 27 | 4 challenges |
| 0.15, with disk and capture reading | 10 of 27 | 4 challenges |

That's with `--flag-format BluRange` and `BlueRange`. Without it, 0.12 finds 6 and 0.15 finds 8, both with no decoys. The
second row isn't a fair test, because the new rules came from these same challenges. Expect something
closer to the first row on an event it has never seen.

0.13 opens disk images and emails, and 0.14 shows you the short notes and documents in them. That didn't add a flag to the count, because those flags are
encrypted. But on 4 of the 6 disk images you now see every file right away, deleted ones too. In one
of them the output alone tells you all three parts of the password. And one more challenge falls once
you give it the AES key and IV.

It's good at encodings, hidden data and pointing you at the right file. It won't find keys, read custom
disk formats, or reassemble out-of-order TCP for you. This is beta software.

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
