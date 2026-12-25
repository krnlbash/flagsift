# Roadmap

flagsift is alpha software. Real challenges it misses decide what comes next, so
[reports of misses](https://github.com/krnlbash/flagsift/issues) are the most useful help.

## Next

1. **Measure it on real challenges.** Run it on solved, redistributable CTF tasks and
   publish wrong categories, hits, misses and misleading results.
2. **Common misses:** an opt-in packet payload search, 7z and RAR.
3. **More reasoning checks:** only where the answer can be calculated. Tell me which mistakes cost you time.
4. **Try `why` with players:** does it get people off a wrong lead faster? Nobody has measured that.
5. **Pick up where you left off:** remember what was checked, and what an updated handout changes.
6. **Explain the whole difference:** does fixing your rule account for all of the wrong count, or only part?
7. **PyPI package** once the command line settles.

## Before 1.0

- Stable command line and report format, with a compatibility policy.
- Published results on real challenges, not only constructed files.
- Tested Python and Linux versions listed clearly.

## Out of scope

Running challenge programs, automatic exploitation, password cracking and scanning
targets you did not name.
