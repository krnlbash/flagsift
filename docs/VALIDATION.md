# Test record

What was actually run for the current version, and what was not. Results for older
versions are in this file at [earlier tags](https://github.com/krnlbash/flagsift/tags).

## 0.5.0a1

Run on 2026-12-25 on Kali rolling 2026.3 under WSL 2, with Python 3.14.11, GNU readelf
2.47.50, OpenSSL 3.6.3 and curl 8.21.0. `file` and ExifTool were not installed there.

| Check | Result |
| --- | --- |
| Full test suite against the installed package | 433 tests passed |
| 16 constructed practice challenges | All 16 flags found |
| Four decoys | No strong candidate |
| All committed sample reports | Regenerated, accepted by `validate`, evidence matched by `verify` |

These were run on 0.4.0a7, the last version named wired2ai. The search code has not
changed since:

| Check | Result |
| --- | --- |
| 706 ordinary Kali programs and images | No candidates |
| 209 Python library files on Windows | No candidates |
| Strong 2,048-bit RSA key | Reported as `no_match`, about 1.5 seconds |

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
- ARM Linux, macOS, and Python versions other than those above and Ubuntu 24.04's 3.12.
- Real packet captures and PE files built by MSVC or MinGW.
- Hostile files designed to attack native parsers. Use a VM for those.
