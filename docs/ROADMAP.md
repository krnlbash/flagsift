# Roadmap

Ship improvements when a real fixture demonstrates the need. Version numbers
represent coherent capabilities, not a schedule for generating GitHub activity.

| Milestone | Deliverable | Release gate |
| --- | --- | --- |
| 0.1.0 alpha | Five small category modules, local reports, bounds and provenance | Local regression suite, usable package and honest coverage documentation |
| 0.1.0a2 | Kali-driven reporting fixes: curl reasons, PNG leads, explicit partial counts | Local regression suite and package validation; Kali rerun pending |
| 0.2.0a1 | First forensics expansion: bounded PCAPNG 1.0 metadata and safe exports | Installed-package regression suite, reproducible synthetic capture; Kali/real-capture acceptance pending |
| 0.2.0a2 | Static PE expansion: section layout, imports/exports, flags and certificate/tail accounting | Installed-package suite, independent objdump/linker fixtures; combined Kali acceptance deferred |
| 0.2.0a3 | Bounded PCAP/PCAPNG packet-header summaries and consistent capture export policy | Local regression/package checks; independent reader and combined Kali acceptance deferred |
| 0.3.0a1 | Explicit certificate-only HTTPS CA bundles, traceable trust choice and strict TLS fixtures | Installed-package suite and local HTTPS demo; manual Kali/custom-backend acceptance deferred |
| 0.3.0a2 | Two missing-path controls per artifact, bounded dynamic-body comparison and explicit inconclusive findings | Installed-package regression suite, prior-version false-positive fixtures and local demo; combined Kali testing pending |
| 0.3.0a3 | Local RSA JWK/JWKS public n/e, bounded JSON admission and export guards | Installed-package suite, generated-key omission fixtures and public example; manual Kali testing pending |
| 0.4.0a1 | Offline report validation and selected-check brief reuse, with source/rendered identity receipts | Installed-package suite, malformed/import omission fixtures and archived-report compatibility checks; manual Kali testing pending |
| 0.4.0a2 | Opt-in versioned priority ordering and a reproducible 18-case synthetic retention evaluation | Installed-package suite, negative controls, bounded rendering and saved-report compatibility; manual Kali and real-workload usefulness pending |
| 0.4.0a3 | Optional compact PNG/JWK field projections with source pointers and exact omission counts | Reproduced within-check loss on generated artifacts, installed-package suite and provenance/limit checks; manual Kali and independent usefulness pending |
| 0.4.0a4 | Explicit offline evidence-copy verification with bounded reads and exact-number comparison | Missing/changed-copy, hostile-input, installed-suite and archived-run checks; manual Kali pending |
| 0.4.0a5 | Explicit bounded byte-range carving with source/artifact hashes and a separate metadata receipt | Exact-range, limit, no-overwrite and filesystem tests; reproducible PNG trailer; manual Kali pending |
| 0.4.0a6 | ZIP archives located before, after or between other bytes, with exact ranges for carving | Reproduced a5 failures and joined-archive miss, damage/ambiguity/limit fixtures, unchanged plain results; hosted Linux suite and manual Kali pending |
| 0.4.0a7 | Flag search, layered decoding, weak-RSA attempts, JPEG/PNG hidden data and opt-in ZIP member search | Full suite on Kali under WSL 2, 16 constructed challenges and four controls; manual acceptance and real challenges pending |
| 0.1.0 stable / 0.1.x | Kali validation, parser compatibility fixes, sharper failure reporting | Reproduced installation on a clean Kali VM, recorded doctor output, no unresolved critical regression |
| 0.2.0 | Deeper forensics/RE: PCAPNG, selected packet dissection, improved PE detail | Bounded malformed-input fixtures and useful evidence beyond the alpha |
| 0.3.0 | Better web/crypto: explicit custom CA support, stronger soft-404 handling, richer crypto formats | Negative controls, no secret-export regression, reproducible examples |
| 0.4.0 | Controlled derived artifacts/extraction, report reuse and improved context selection | Path/link/bomb limits; provenance for every derived artifact; evaluated report usefulness |
| 1.0.0 | Stable schema/collector interfaces and published support matrix | Independent use, compatibility policy and measured time/accuracy results |

## Next concrete issues

1. Validate the current 0.4.0a7 package together on Kali when the maintainer is
   ready, including the inherited reporting fixes, ExifTool, PCAPNG, PE, packet-header, custom-CA HTTPS, soft-404, JWK, offline reuse, priority order, compact fields, evidence-copy verification, byte-range carving, ZIP location and the 0.4.0a7 solving checks.
   The maintainer's 0.1.0a1 validation is recorded in `docs/VALIDATION.md`;
   retain version-specific results and inspect the JSON/Markdown contents.
2. Add the first false-positive or missed-observation regression from a real,
   redistributable CTF artifact. Include its expected evidence, not only a flag.
3. Evaluate 10–20 permitted fixtures against manual triage: collection time,
   useful observations, misleading observations and report size. If using an
   LLM, compare the same model/settings with and without the report; do not
   claim reduced hallucination without measurement.
4. Tighten redaction and collector-data schema contracts before expanding collectors.
   Evidence-copy verification detects missing/changed copies but does not authenticate
   a report or establish observation truth.
5. The first deterministic priority policy now has synthetic budget-pressure
   fixtures. Next, obtain redistributable reports with independently labeled
   useful observations and missed leads before broadening it. PNG/JWK compact
   projections now address two generated-artifact losses beyond standard excerpt
   limits, with field provenance and omission counts. Candidate future profiles
   for PE or capture metadata require their own reproducible loss cases and
   precise field contracts; do not generalize from the first two profiles.
   Keep archive-member extraction and external plugins deferred until their boundaries
   have fixtures; imported report commands remain data only.
   Further packet decoding and deeper PE structures need independent-reader
   comparisons and representative redistributable captures/binaries first.

0.2.0a1, a2 and a3 are incremental parts of the 0.2.0 milestone, not completion of
that milestone or stable releases. 0.3.0a1–a3 advance the web/crypto milestone
with custom CA support, stronger soft-404 controls and local public RSA JWK/JWKS
intake. Full JOSE verification, other key types and authenticated web sessions
remain outside this increment. Advancing development does not close the pending
Kali gate. Test real dumpcap captures with multiple interfaces
and compare counts/timestamps against an independent reader before making broader
compatibility claims.
The maintainer has chosen to group VM testing into a later session. Local
developer checks continue to catch regressions; they are not labeled as Kali
acceptance. The same later session should cover permitted MSVC/MinGW PE samples.

0.4.0a1 begins report reuse with a deliberately restricted import profile.
0.4.0a2 adds an opt-in priority policy with synthetic retention measurements;
real-world usefulness and model accuracy remain unmeasured. Neither increment
implements artifact extraction or complete collector-data validation, and no
pending manual gate is closed.

0.4.0a3 adds only the initial PNG/JWK compact projection profiles. Synthetic
artifacts exercise the actual collectors, but independent real-CTF usefulness,
extraction and full collector-data validation remain outside this increment.

The earlier 200-entry catalog is a planning backlog. It is not a shipped feature
count or an obligation to implement every proposed check.

0.4.0a4 compares expected evidence copies with a saved report through an explicit
directory argument. Extra-file manifests, authentication, extraction and real
Kali acceptance remain outside this increment.

0.4.0a5 starts controlled derivation with a caller-selected byte range. It reuses
the existing snapshot boundary and writes raw bytes plus source/artifact hashes.
It does not infer boundaries, extract archive members, decompress or execute
anything. Before broader derivation, require real missed-observation fixtures,
explicit output/redaction contracts and independent checks of boundaries. No
previous manual acceptance gate is closed by this increment.

0.4.0a6 locates ZIP archives among other bytes and reports ranges for explicit
carving. Archive-member extraction, ZIP64 and JPEG segment parsing remain outside
this increment, and its fixtures are constructed rather than real challenges. No
previous manual acceptance gate is closed.

0.4.0a7 moves from observation toward solving simple tasks. It reverses two earlier
limits deliberately: bounded RSA factoring, and in-memory member decompression with
`--deep`. Next candidates are an opt-in packet-payload search, repeating-key XOR and
Vigenere. Choose them from real challenges that this release misses.
