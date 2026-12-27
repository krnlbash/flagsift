# flagsift why

Two kinds of help: is this finding normal, and [where did my reasoning go wrong](#where-did-i-go-wrong).

You found something odd. Before you chase it, check if the file format puts it there anyway.

## How it decides

1. It maps the original file, so every byte belongs to a structure or is left open.
2. It unpacks what tools usually unpack: picture rows, raw pixels, thumbnails, archive members, PDF
   streams and gzip content.
3. It traces each finding back to those bytes. A file is only explained when its bytes match.
4. Claims such as "LZMA data" are tested on the spot. If the bytes fail the test, the claim is
   contradicted.

## Things that fool people

| You see | What it usually is |
| --- | --- |
| Zlib data at 0x29 or 0x5B in a PNG | The picture. Every PNG stores it as zlib |
| `29` and `29.zlib` after extraction | The same picture twice: once unpacked, once cut out up to the end of the file |
| TIFF or a second JPEG inside a photo | EXIF data and its thumbnail |
| `456789:CDEFGHIJSTUVWXYZ` in a JPEG | The standard decoding tables |
| `W5M0MpCehiHzreSzNTczkc9d` | The fixed ID of XMP metadata. Not base64 |
| `PADDINGXXPADDING` in an EXE | Filler from a Windows tool |
| `d41d8cd9...` or `e3b0c442...` | The hash of nothing |
| `OpenPGP Public Key` from zsteg | A guess from very few bytes. Random bits match it often |

## Short strings

Compressed data is close to random, and random data is full of short readable runs. So flagsift works
out how many to expect and shows it next to how many there are. Text that is too long to be luck is
reported as unexplained.

## What was not checked

A finding that isn't checked is not a finding that's wrong, so `why` tells you what it left out: archive
members it couldn't unpack, lines your rules don't work on, files over the limit. With `--json` it's all
in `coverage`:

- `contents`: how many archive members or PDF streams there are, how many were read at first, how many
  were skipped and why, and how many were read later to compare them with your files.
- `all_contents_compared`: only when this is true does "no match" mean it's really not in there.
- For rules: `lines_total`, `lines_checked`, `lines_not_checkable` and `generated_examples`. Examples that
  flagsift made up never count as lines of your data.

## Limits

- It covers PNG, JPEG, GIF, WebP, BMP, WAV, ZIP, Office, APK, JAR, gzip, PDF, ELF, PE, PCAP and
  PCAPNG. For other types it only finds exact copies, and says so.
- Normal structure can still carry a message in its content. It does not judge pixels, sound or text.
- zsteg lines are judged by their description. flagsift does not extract that channel again.
- The binwalk and zsteg formats are tested with sample lines, not with those programs installed.
- Files must fit in the limit: 32 MiB by default, up to 256 with `--max-file-mib`.

## Where did I go wrong?

Hints come in three levels. The default is a nudge, `--explain` adds the reason and `--prove` adds the
calculation. It never prints the final answer on purpose, but `--explain` and `--prove` can get close.

### Rules

Write the challenge's rule and yours as an expression about one line of the data.

- Values: `line`, `zeros`, `ones`, `length`, and `n` for the line as a whole number.
- Functions: `count('x')`, `startswith('x')`, `endswith('x')`, `len()`, `abs()`, `int()`, `digitsum()`.
- Operators: `and or not`, `== != < <= > >= in`, `+ - * // % & | ^`.

If the rules agree on everything it tried, that's not a proof, and it says so. It also trusts that you
wrote down the challenge's rule correctly.

### Counts

Add `--got` with the count your program printed. You learn which of these it is:

- Your rule explains the whole difference. Fix the rule and you're done.
- Your rule explains part of it. Your program also does something else than you think.
- Your rule is fine. The bug is in the program.

For a bug in the program it recounts the data with common mistakes built in and names the ones that give
exactly your number. That's a strong hint on big files and a weak one on small files: with 1,000 lines an
unrelated count matched by luck in 2 of 300 tries, with 20 lines in 66 of 292. So it warns you when the
data is small.

### Assembly paths

Give it gdb or objdump output in Intel syntax and the offsets in the order you followed them. It uses
only values the listing shows. If a jump depends on something else, add it with `--set edi=5`, or it
tells you it can't decide. It knows common integer instructions, and stops at ones it doesn't.

### Answers

Use a sample where you know the right result, not the flag. It tests common causes and only names one
that fits exactly. If nothing fits, you get no made-up reason.

### Repositories

It lists branches, tags and stashes with other content than what's checked out. It can't know which ones
you already looked at.

### What it can't do

It can't read a challenge text or your thoughts, so it won't notice that you misread the question. That
takes language understanding, and a confident wrong hint costs more time than no hint.
