# Test record

What was actually run for the current version, and what was not. Results for older
versions are in this file at [earlier tags](https://github.com/krnlbash/flagsift/tags).

## 0.6.0a1

Run on 2026-12-25 on Kali rolling 2026.3 under WSL 2, with Python 3.14.11. `file` and
ExifTool were not installed there.

| Check | Result |
| --- | --- |
| Full test suite against the installed package | 455 tests passed |
| 23 constructed practice challenges | All flags found |
| Five decoys | No likely flag |
| 1,823 ordinary Kali files (programs, documents, configuration, images) | No likely flag; four files with a `maybe` |
| 20 random substitution ciphers over one text of about 260 letters | 20 right, none wrong |
| Scan tests on Windows 11 with Python 3.12 | Passed |

An earlier build reported false flags in some of those Kali files. The causes were fixed
before this result, so treat it as tuned on that system, not as an independent measurement.

## Run it yourself

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/flagsift doctor
.venv/bin/python -m unittest discover -s tests
.venv/bin/python examples/make_practice.py --evaluate
```

GitHub Actions runs the suite on Ubuntu 24.04 for each push, with `file` and ExifTool
installed. Missing `gcc`, `openssl` or `curl` causes related tests to be skipped.

## Not tested yet

- Success on real CTF challenges.
- macOS, ARM Linux, and Python versions other than those above and Ubuntu 24.04's 3.12.
- Real packet captures and PE files built by MSVC or MinGW.
- Hostile files designed to attack native parsers. Use a VM for those.
