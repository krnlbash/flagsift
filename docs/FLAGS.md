# Finding flags and hidden data

Version 0.4.0a7 adds checks aimed at common beginner and intermediate CTF tasks.
Possible flags are printed when `triage` finishes and appear first in `context.md`.

```bash
wired2ai triage challenge.bin
wired2ai triage challenge.bin --flag-format picoCTF
wired2ai triage archive.zip --deep
```

A candidate is a **pattern match, not a verified answer**. Decoys and examples in
prompts match too. `strong` means the name and body fit the pattern well; `weak`
covers placeholders such as `flag{...}` and short coincidental names.

## What runs

| Check | When | What it tries |
| --- | --- | --- |
| C005 | Every file category | Plain, UTF-16, reversed, ROT47, all Caesar shifts, single-byte XOR; layered base64, base32, hex, binary, decimal, URL, Ascii85, gzip, zlib, bzip2 and xz |
| K006 | Crypto, when K003 finds n | Small-exponent root, prime modulus, trial division, Pollard rho (up to 80 bits), Fermat close primes, Wiener, Pollard p-1 |
| F002 | Forensics | JPEG segments, comments and data after the image end, added to PNG, ZIP and captures |
| F005 | Forensics, PNG only | tEXt/zTXt/iTXt contents; low bits 0 and 1 per channel, both bit orders |
| F006 | Forensics with `--deep` | Unencrypted ZIP members, including nested ZIPs, in memory |

## Flag formats

Names ending in `flag`, `ctf`, `htb` or `thm` are built in, ignoring case, so
`picoCTF{...}` works without options. Add others with `--flag-format NAME`, which
is repeatable. `DH`, `DH{` and `DH{...}` are equivalent. Bodies must be 2–200
printable characters without inner braces.

Give the real name when you know it. For XOR, bytes in front of a flag can decode
to extra leading letters; an exact name avoids that.

## RSA input

K003 reads flat JSON `n`, `e`, `c` or one assignment per line. Labels ignore case,
and `modulus`, `exponent`, `ct`, `cipher` and `ciphertext` are accepted.

```text
N = 0xc3a1...
e = 3
ct = 12345...
```

K006 reports the method, factors and decrypted bytes. **Factors are private-key
material**; use it only on challenge keys. It never runs for private keys, JWKs or
captures. No match does not mean a key is strong.

## Bounds

| Bound | Value |
| --- | --- |
| Transformed search | First 32 MiB; the plain search covers the whole file |
| Layered decoding | First 1 MiB of input, 400 long tokens, 12 layers, 1 MiB per layer, 1,200 results |
| Reported | 20 flags and 10 decoded chains per check |
| RSA | 8,192-bit modulus, 15 seconds in total |
| PNG low bits | 4,096 bytes per stream; 8-bit, non-interlaced images |
| `--deep` | 200 members, 8 MiB each, 64 MiB in total, 8 nested levels |

Reached limits make the check `partial` and are listed in its notes.

## Safety and privacy

Nothing is executed, uploaded or written outside the report directory. Without
`--deep`, ZIP members are never decompressed. C005, F005 and K006 are skipped for
files with a private-key marker, and capture and
JSON inputs keep their metadata-only policies. That means **flags inside PCAP
payloads or JSON files are not searched**. Decoded key and JSON previews are
suppressed. Redaction still applies, so a flag containing text such as
`password:value` can be partly hidden; check the original file.

## Not covered

Multi-byte XOR, Vigenere, substitution ciphers, AES/DES, hash cracking, password-
protected archives, column-order or keyed steganography, audio, PDF streams,
packet payloads and any remote service.

## Practice set

```bash
python examples/make_practice.py --out ./practice
python examples/make_practice.py --evaluate
```

The generator creates 16 files with known flags and four decoys. In
[practice-results.json](../examples/practice-results.json), 0.4.0a7 found all 16 flags
and reported no strong candidate for a decoy. These files were built to match the
implemented techniques, so this checks that features work. **It does not predict
success on real challenges.** See [VALIDATION.md](VALIDATION.md).
