# Finding flags and hidden data

These checks target common beginner and intermediate CTF tasks.
Possible flags are printed when `triage` finishes and appear first in `context.md`.

```bash
flagsift challenge.bin                 # scan: every offline search, printed
flagsift triage challenge.bin --deep   # triage: a saved report with evidence
```

## Ciphers and codes (scan only)

| Technique | What it needs |
| --- | --- |
| Vigenere | A flag name in the text with a key up to its length, or about 60 letters of English for longer keys |
| Substitution | About 90 letters of English. Rare letters can be wrong, so flags that use them are only `maybe` |
| Affine, Atbash | A flag name of at least four letters |
| Rail fence, columns | One line with a complete flag |
| Repeating-key XOR | A flag format with a key up to its length, or readable English at least eight times as long as the key (48 bytes at most) |
| Morse, A1Z26, Bacon, Brainfuck | The whole input in that code |
| Invisible characters, trailing whitespace | Two symbols, read as 8-bit or 7-bit text |

Flags that look like stand-ins, such as `flag{fake_flag}` or `CTF{REDACTED}`, are marked as
placeholders and do not count as found.

These also run on decoded layers, for example base64 around repeating-key XOR. `--key`
tries your key as XOR, Vigenere and Beaufort. For event names that end in something other
than `CTF`, `flag`, `HTB` or `THM`, pass `--flag-format`.

A candidate is a **pattern match, not a verified answer**. Decoys and quoted
examples match too. `strong` means the name and body fit the pattern well; `weak`
covers placeholders such as `flag{...}` and short coincidental names.

## What triage runs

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
is repeatable. `DH`, `DH{` and `DH{...}` are equivalent. Bodies must be 2 to 200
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
JSON files are not searched**. Decoded key and JSON previews are
suppressed. Redaction still applies, so a flag containing text such as
`password:value` can be partly hidden; check the original file.

## Not covered

AES/DES, hash cracking, password-
protected archives, column-order or keyed steganography, audio, PDF streams,
any remote service. (The first-look `flagsift FILE` does search capture payloads; `triage` does not.)

## Practice set

```bash
python examples/make_practice.py --out ./practice
python examples/make_practice.py --evaluate
```

The generator creates 23 files with known flags and five decoys. In
[practice-results.json](../examples/practice-results.json), 0.6.0a1 found all 23 flags
and reported no likely flag for a decoy. These files were built to match the
implemented techniques, so this checks that features work. **It does not predict
success on real challenges.** See [VALIDATION.md](VALIDATION.md).
