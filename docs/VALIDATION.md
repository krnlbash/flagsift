# Test record

What was actually run for the current version, and what was not. Results for older
versions are in this file at [earlier tags](https://github.com/krnlbash/flagsift/tags).

## 0.15.0b1

Run on 2026-12-30 on Kali rolling 2026.3 under WSL 2, with Python 3.14.11. `file` and
ExifTool were not installed there.

### Real challenges

[BluRange CTF 2026](https://github.com/krnlbash/blurange-ctf-2026), 27 challenges with files. The flag
counts if flagsift shows it as `FLAG`, whatever the prefix. The 0.11.0a1 rows are the released version,
unchanged. Its first run was done before looking at any solution.

| Run | Flag found | Challenges with a wrong `FLAG` |
| --- | --- | --- |
| 0.11.0a1 | 1 | 0 |
| 0.11.0a1 with `--flag-format` | 3 | 6 |
| 0.12.0b1 to 0.14.0b1 | 6 | 0 |
| 0.15.0b1 | 6 | 0 |
| 0.12.0b1 to 0.14.0b1 with `--flag-format` | 8 | 4 |
| 0.15.0b1 with `--flag-format` | 10 | 4 |

The later rules and readers were written because of these misses, so the progress rows do not show what to
expect elsewhere. The four wrong ones are decoys that look like any other flag. Five of the 27
challenges were not fully solved by the author either.

Since 0.15.0b1 it also searches network captures. Of the four capture challenges it finds the flag in two
(DNS exfil and fragmented telemetry). In a third it shows the FTP login and HTTP requests, but not the flag.
The fourth only has spanning tree traffic, which it can't search.
Since 0.13.0b1 it lists all files on four of the six disk images. One of the other two has a custom format, and
the header of the other is rejected by `debugfs` too. With the AES key and IV from the writeup it also decrypts
one more. Without any key, 0.15.0b1 finds 10 flags with the right flag format, up from 8.

### Everything else

| Check | Result |
| --- | --- |
| Full test suite | 582 tests passed |
| 57 typical challenge folders built for this check, twelve with programs compiled both with and without protections | Right category and starting file for all; no placeholder reported as a flag |
| 27 files on two real FAT32 images, compared with a separate reader | No differences, deleted files included |
| 463 files on six kinds of ext2, ext3 and ext4, compared with the originals | No differences |
| AES and RC4 | Match the published test values of FIPS 197, NIST SP 800-38A and RC4 |
| Protections, symbols and libraries of 742 installed ELF files, compared with `readelf` | No differences |
| `why` on 3,232 ordinary Kali and Windows files | Nothing left open in 3,225. The other seven are four Windows programs with extra data and three sounds with rare chunks |
| Planted data added to the end of each of those files | Reported in all 3,232 |
| Size and metadata of 2,498 real pictures, compared with Pillow 13 | All sizes and all 791 fields agree |
| Scan of an 800 MB folder with 40 files | 154 MB of memory at most |
| One-file version on Kali, pipx install on Windows | Both work |
| `--got` with seven kinds of real bugs under four rules | The real bug is always among the ones named |
| `--got` with unrelated counts | A bug was named by luck in 2 of 300 tries on 1,000 lines and in 66 of 292 on 20 lines, there always with a warning |
| Three files from a ZIP with 250 members, in three orders, with and without the size limit in the way | Recognised every time |
| Following 300 randomly generated C functions, compiled and really run | 188 followed to the end, all with the right result. 112 refused, all of them optimised code |
| 4,000 pairs of unrelated results | At most two got a cause that was not there |
| 23 constructed practice challenges | All flags found |
| Five decoys | No likely flag |
| 1,865 ordinary Kali files (programs, documents, configuration, images) | No likely flag; four files with a `maybe` |
| First look over 1,600 real Kali files (programs, libraries, images, bytecode, scripts, documents) | No crashes; categories were not scored |
| 750 damaged program, capture and image files | No crashes |
| First-look, scan and `why` tests on Windows 11 with Python 3.12 | Passed |

An earlier build reported false flags in some of those Kali files. The causes were fixed
before this result, so treat it as tuned on that system, not as an independent measurement.

The same goes for the challenge folders. On the first run with 55 of them, the category was
wrong for 25 and placeholder flags were reported as real in five. The rules were then fixed
until all passed, so they guard against regressions but do not predict results on real
challenges.

For `why`, a few chunk names were added after a first look at such files, so expect slightly more
false alarms on files from elsewhere. binwalk and zsteg were not installed: their output formats are
tested with sample lines. Whether it saves players time has not been measured.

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

- An event that had no influence on the rules.
- macOS, ARM Linux, and Python versions other than those above and Ubuntu 24.04's 3.12.
- NTFS on more than one real image.
- `why` with real binwalk and zsteg output.
- Real packet captures and PE files built by MSVC or MinGW.
- Hostile files designed to attack native parsers. Use a VM for those.
