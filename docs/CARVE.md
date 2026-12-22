# Explicit byte-range carving

Version 0.4.0a5 adds one controlled derivation primitive: copy exactly a chosen
range of a regular file into a new private output directory. It does not infer
object boundaries, extract archive members, decompress, recover deleted data,
run native tools or execute the source/derivative.

```bash
wired2ai carve examples/compact-demo.png --offset 5899 --length 27 --out ./runs/png-tail
```

The committed PNG has 183 chunks followed by a 27-byte synthetic trailer. This
range starts immediately after IEND and produces `WIRED2AI_COMPACT_DEMO_TAIL`
plus a newline. It is a harmless constructed example, not proof of useful
hidden content in an arbitrary PNG.

## Inputs and range rules

`FILE`, `--offset`, `--length` and `--out` are required. Offsets are zero-based
absolute file offsets, not relative virtual addresses, packet numbers or offsets
inside decoded/decompressed content. The copied interval is
`[offset, offset + length)`: the end offset is exclusive.

Offset and length accept unsigned decimal bytes or `0x`/`0X` hexadecimal values.
Leading-zero decimal values stay decimal (`016` means 16). Signs, fractions,
scientific notation, separators, whitespace and counts longer than 16 characters
are rejected. There is no implicit "to end of file" mode.

| Bound | Behavior |
| --- | --- |
| Source snapshot | Complete file, default 32 MiB; `--max-file-mib` accepts 1–256 |
| Artifact | 1 byte through 16 MiB; fixed ceiling |
| Offset | Nonnegative and below the 256 MiB source ceiling |
| End | Must be within the acquired source; no clamping or prefix success |
| Output | One new directory with two fixed filenames |

The source limit applies to the whole input even for a tiny requested range.
The complete private snapshot is hashed before slicing. Empty inputs, final
symlinks, directories, devices and named pipes are rejected by the existing
snapshot boundary. Ordinary changes detected during acquisition fail. Parents
resolve normally; this is not a filesystem jail or forensic acquisition system.
Keep stable copies. Reading can update access time; source contents and
permissions are not rewritten.

## Output and provenance

- `artifact.bin`: exact selected bytes, mode 0600, no execute permission.
- `derive.json`: `derive-0.1` metadata receipt, mode 0600.

The output directory requests mode 0700. The CLI's private umask also protects
new parents. Existing files, directories and final output symlinks are refused.
Children are opened exclusively beneath a pinned directory descriptor using
fixed names; embedded filenames and archive paths are never used. A replaced
directory pathname causes failure rather than success for the wrong location.
Use a trusted parent directory.

The receipt contains the tool version/time, operation `byte_range_carve`,
complete source SHA-256/size, format hint and observed modification/change
timestamps. It records the selected offset/length/exclusive end, artifact
filename/SHA-256/size/hint, bounds and handling statements. Source filenames,
paths and payload previews are excluded.

Format hints are not full format validation; the source hint also honors declared
JSON/JWK/JWKS suffixes, as in triage. Timestamps are observations, not
trusted creation dates. Hashes identify bytes, not authenticity or chain of
custody. `derive.json` is separate from triage reports, brief receipts and
evidence-copy results. `validate`, `brief` and `verify` do not admit it.

## Raw data is deliberate

**`artifact.bin` is raw and unredacted.** A selection can contain secrets,
packet contents, private-key bytes or malicious data. The collector guards for
PEM/JSON/captures still apply to `triage`; they do not transform this explicitly
requested byte copy. The CLI/receipt do not preview the payload. A carved file
is not declared safe to execute or share. No upload, follow-up triage or LLM
request occurs automatically.

## Errors and verification

Exit 0 means both files were written and the output directory still identified
the opened directory at the final check. Exit 2 means invalid input/arguments
or I/O failure; interruption exits 130. Invalid ranges and source failures
create no output directory. An I/O error or interruption **during writing** can
leave partial files. This is not an atomic transaction or durability guarantee.
Inspect partial output and choose a new directory for a retry; existing output
is never merged or overwritten. The receipt is written after the artifact.

Independently check hashes and ranges when provenance matters:

```bash
python - <<'PY'
from pathlib import Path
import hashlib, json
source = Path('examples/compact-demo.png').read_bytes()
out = Path('runs/png-tail')
receipt = json.loads((out / 'derive.json').read_text())
artifact = (out / 'artifact.bin').read_bytes()
selection = receipt['selection']
assert hashlib.sha256(source).hexdigest() == receipt['source']['sha256']
assert selection['end_offset_exclusive'] == selection['offset'] + selection['length']
assert artifact == source[selection['offset']:selection['end_offset_exclusive']]
assert len(artifact) == selection['length'] == receipt['artifact']['size_bytes']
assert hashlib.sha256(artifact).hexdigest() == receipt['artifact']['sha256']
print('Exact selected bytes and both hashes match.')
PY
```

Actual installed-package output is committed under
[examples/png-carve/](../examples/png-carve/). Source times and receipt creation
time can differ on rerun; hashes should match unchanged inputs. Manual Kali
acceptance remains pending in [VALIDATION.md](VALIDATION.md).
