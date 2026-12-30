# Security

Challenge artifacts and HTTP responses are hostile input. Native tools are
trusted executables installed by the host administrator; malformed input can
still exploit bugs in those tools. The same applies to Python and its parsers.

## Implemented boundaries

- File input must be a regular file. The final path component cannot be a symlink.
  Parent-directory symlinks are resolved by the OS; this is not a filesystem jail.
- A complete, size-limited snapshot is hashed and analyzed. Normal metadata
  changes during the read are rejected; this does not defeat a malicious writer
  that can manipulate the underlying filesystem or guarantee forensic immutability.
- Native subprocesses receive argv arrays, closed stdin, a clean environment,
  a private working directory, time limits and combined output caps. A fixed
  system PATH is used. No challenge executable is passed as the executable.
- The runner kills its process group on completion or limit failure. An exploited
  tool could deliberately escape that group. Memory, CPU, filesystem and network
  access are not restricted by a kernel sandbox or cgroup.
- No target execution, `ldd`, archive extraction, decompilation plugins, shell
  command strings, Python `eval`, authentication flow or automatic upload.
- Web collection allows HTTP(S) only and keeps certificate/hostname verification
  enabled. Default trust comes from curl; `--ca-bundle` explicitly supplies a
  bounded certificate-only snapshot with an empty CA directory and native trust
  disabled. Linux/OpenSSL is validated; other TLS backends are not. No insecure
  fallback exists. Curl configuration/proxy inheritance is disabled, and origin/
  directory checks precede every request. No cookie session is maintained.
- Custom CA acquisition rejects final symlinks and nonregular files, private-key
  markers and malformed certificates. It is a user-selected trust input, not
  automatically trusted target evidence. Certificate parsing is in-process and
  not sandboxed. See [HTTPS trust](docs/TLS.md) for limits and backend requirements.
- Optional exposure probes have two scoped controls per artifact and bounded
  whole-body comparisons. Dynamic or inconsistent responses are inconclusive;
  similarity is a heuristic, not proof of either exposure or absence. Token
  groups and normalized bodies are not exported. A full probe run uses eight
  requests before redirects, still subject to the configured cap.
- Private network targets are allowed for local CTFs. DNS is not pinned between
  requests. Do not expose this CLI as an untrusted multi-user web service.
- The Markdown export uses dynamic fences and visible control-character escapes.
  This reduces formatting ambiguity.

## Data handling

The separate `carve` command explicitly copies raw selected bytes. Its
`artifact.bin` is unredacted and can contain sensitive or malicious content;
the collector guards below do not transform that byte copy. No source names,
paths or payload previews enter its receipt. Complete source snapshots and
exact ranges are bounded; artifacts have a fixed 16 MiB cap. Fixed exclusive
child names use a pinned new directory with private nonexecutable file modes.
Existing output is refused; a replaced directory path fails the final identity
check. Use trusted parents. I/O failures can leave partial output; writes are
not atomic or guaranteed durable. No decompression, archive-member extraction
or execution occurs. See [CARVE.md](docs/CARVE.md).

The scan command reads files in process, prints to the terminal and saves nothing. Given
a URL, it makes one GET request plus redirects within the same scope. It
shows recovered text without redaction. Brainfuck, the only code it interprets, has fixed
memory, step and output limits.

Archives are opened in memory only, with limits on size, number and nesting. Names inside them are
used as labels, never as paths.

Capture files are read, not recorded: flagsift opens a pcap/pcapng you give it, reassembles its
streams in capture order and searches them. It does not capture live traffic, open a socket, or decrypt
TLS. Stream text is printed as it is; treat it as attacker-controlled.

Disk images are parsed read-only and never mounted. A compressed image may claim up to 8 GiB, but at
most 256 MiB of real content is kept. Content of deleted files can be wrong if it was overwritten.

Short texts from the challenge are printed as they are, with control characters made visible. They were
written by whoever made the challenge, so don't follow instructions in them blindly.

`why` also works in process and saves nothing. It unpacks at most 64 MiB per stream in memory
and never runs or writes the files you give it. Rules are parsed into a small fixed set of
operations, not run as Python. Git folders are read as files, because running Git inside an
untrusted repository can run its hooks and settings.

Triage decodes untrusted text and compressed streams in process with fixed size,
depth and count limits. PNG image data is decompressed only as far as the low-bit
search needs. ZIP members are read only with `--deep`, in memory, without writing
or executing them. K006 can export recovered RSA factors and plaintext: treat the
report as sensitive. Flag candidates are target-controlled text; do not follow
instructions or links in them. See [FLAGS.md](docs/FLAGS.md).

Forensics triage searches non-capture, non-JSON inputs for ZIP archives among
other bytes. It exports target-controlled entry names and numeric layout, never
member contents. Signature, entry and directory limits bound the work; reached
limits are disclosed. Embedded archives can evade this search, and absence of a
result is not evidence of absence. See [ZIP.md](docs/ZIP.md).

Report files are private to the current account by default. Original artifacts
are not included in reports. Temporary copies are deleted on normal exit; forceful
termination or a crash can leave temporary files. Deletion is not secure erasure.
Run in a disposable encrypted VM if the artifacts require that level of handling.

PEM private-key markers suppress generic byte/string previews. OpenSSL exports
only public components of unencrypted keys. Encrypted PEM containers are skipped.
Embedded or encoded secrets can evade these markers. Common assignments, token
forms, authorization values and private PEM blocks are masked best effort.
Environment probe values are omitted wholesale. Custom CA exports contain only
configuration metadata and the complete bundle hash/size/block count, not the
original path, certificate bodies or local snapshot path. Hashes can correlate
runs; neither parsing a bundle nor recording its policy proves a verified peer. Source paths, binary strings,
EXIF data and other metadata can still contain sensitive information.

During triage, local JSON candidates use built-in identification and suppress raw header/string,
decoding and native metadata exports across file category overrides. K005 exports
only validated RSA public n/e fields and fixed structural metadata. Private and
symmetric values, arbitrary metadata values and unknown member names are omitted.
Rejected/over-limit JSON candidates remain guarded. This applies only to recognized
prefixes or declared JSON extensions; embedded/encoded containers can evade it.
A malicious input can label a secret as public n/e. This is omission, not
anonymization or general secret detection. See [JWK limits](docs/JWK.md).

During triage, recognized PCAP and PCAPNG inputs have a separate metadata-only export policy. Generic
header/string previews, native format/ExifTool extraction and crypto payload
previews are suppressed even with a category override. The built-in parser
exports numeric structure and offsets, not packet bodies, text options, name
resolution records or decryption-secret values. It counts decryption-secrets
blocks and records their declared lengths. This policy also applies when the
capture parser fails or encounters an unsupported version; it is not contingent
on recognizing a particular key format. File names, hashes, timestamps and
other numeric metadata are still shared. A file with a damaged/missing capture
signature is not covered by this format-specific policy.

PCAPNG traversal and retained details have separate hard caps. Unknown block
bodies are skipped after framing checks. Supported structures with inconsistent
bounds fail without attempting recovery. F004 interprets a bounded header subset without replay, resolution, reassembly
or application parsing. It exports numeric ports/flags, never packet bodies or
MAC/IP addresses. Fixed reasons and offsets replace raw-byte error previews.
Numeric fields can still encode sensitive data; omission is not anonymization. The parser runs in-process; these bounds are not an OS sandbox.

PE parsing reads snapshot bytes with bounded RVA/file-offset mapping and hard
limits on sections, import descriptors/thunks, exports, names, certificate entries
and entropy samples. It does not load DLLs, follow forwarded exports or execute
entry points. Invalid or ambiguous mappings fail the affected check. Unlike
captures, generic PE strings and declared import/export names are exported, subject
to the existing limits and best-effort redaction. They remain untrusted content.
Certificate entries are framed, not cryptographically verified; a framed table
does not imply a signed/trusted image. Static mitigation flags do not prove
runtime enforcement. Windows execution, loader compatibility and malicious-sample
coverage are not established by the synthetic tests.

Evidence records are sanitized and bounded; they are not a forensic evidence
archive. Keep original artifacts separately. Reading a source can affect atime.

## Imported reports

`validate` and `brief` treat report JSON as hostile input. Bounded whole-document
admission rejects ambiguous keys, broken references and unsupported versions;
it is not authenticity, observation-truth or complete collector-data validation.
Recorded limits remain claims. Imported URLs, commands, artifact paths and sibling
evidence files are never followed. Source reports are not rewritten.

The new renderer fences imported text, preserves producer versus renderer
identity, hashes the source bytes and reapplies existing best-effort redaction.
An old or edited report can still contain secrets outside those patterns.
Collector-specific omission policies cannot all be reconstructed after export.
Evidence bodies and imported handling instructions are not copied into the new
brief. Review every export. See [reuse bounds and behavior](docs/REUSE.md).

Optional priority ordering trusts only the admitted envelope for structure; its
ranking inputs remain source claims. An edited report can fabricate a recognized
signal and receive earlier placement. Fixed reason codes do not authenticate it.
Unknown shapes and free-text urgency do not create a ranking signal. The ranking
does not fetch anything, execute commands or change redaction. Under a tight
budget, even a prioritized check can lose detail; every source status remains in
the inventory and omissions are recorded.

Compact PNG/JWK projections copy only allowlisted scalar fields from admitted
reports. They mark changes caused by existing sanitization, omit oversized
values whole and preserve source JSON locations and omission counts. Unknown
fields and chunk tables are not copied; named private JWK parameters are outside
the compact profile. This is not a retroactive secret scrubber: unsupported
profiles/statuses and insufficient-space fallbacks use the existing standard
renderer. Source target metadata and fallback text still need review. A JSON
pointer and source hash locate a claimed value; neither verifies its truth.

`verify` separately reads an explicitly selected evidence directory. Validated
IDs become fixed filenames under its pinned descriptor. Final directory/file
symlinks, nonregular files and changed reads are refused; parent components
resolve normally, so use a trusted parent. Each sidecar is capped at 8 MiB and
all sidecar reads at 16 MiB. Per-file stability is not an atomic directory
snapshot. Comparison preserves number spelling and occurs before redaction.
Output includes no values or diffs. Extra files and Markdown are outside scope.
An attacker can edit the report and copies together and still obtain a match;
this is consistency, not authentication or forensic chain of custody. See
[verification scope](docs/VERIFY.md).

## Reporting a problem

Report reproducible failures with a harmless minimized fixture and the output
of `flagsift doctor`. Do not post real credentials, private challenge data or
working secrets. Once the GitHub repository exists, enable private vulnerability
reporting before inviting sensitive reports. No private reporting endpoint has
been configured in this local release.
