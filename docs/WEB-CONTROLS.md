# Missing-path controls and exposure indicators

Version 0.3.0a2 strengthens W005, the optional Git HEAD/environment check.
Some servers return HTTP 200 and plausible text for every unknown URL. A rotating
hex identifier can look like a detached Git HEAD; an error page containing
`ERROR_PATH=...` can look like an environment file. One exact-body comparison
does not catch those responses when paths, timestamps or request IDs change.

## Request plan

`--probe-paths` uses this fixed order, within the existing request budget:

1. Main page and its permitted redirects.
2. Directory-relative `robots.txt`.
3. Two distinct random missing names inside `.git/`, then `.git/HEAD`.
4. Two distinct random names ending in `.env` beside the target, then `.env`.

Each name has a 128-bit random suffix. A root-directory run therefore stays at
the origin root; an `/app/` run stays inside `/app/`. All probes and controls use
GET without following redirects. No content is written to the target.

Without entry-page redirects, a full probe run now costs **eight requests**,
up from five in 0.3.0a1. The default cap remains ten. Three followed redirects
can exhaust that cap before the last probe; request-budget omissions are
explicit. There is no retry or automatic budget increase. Omitting
`--probe-paths` still makes only the entry request and allowed redirects.

Controls are chosen to resemble each artifact's parent directory or suffix.
They are presumed missing, not proven absent: catch-all routing, wildcard
resources, cache behavior and access controls can affect the result.

## Bounded comparison

Each artifact is compared with its own pair of controls. The pair must contain
two distinct URLs, completed responses and HTTP 200, 404 or 410. Authentication
failures, redirects, rate limits, server errors, truncated responses and missing
requests cannot establish a usable baseline.

Comparison uses whole response bodies up to 65,536 bytes each, decoded as strict
UTF-8 with an optional BOM. It considers at most 8,192 lexical tokens. Crossing
either limit, or encountering invalid UTF-8, produces an explicit comparison
limit and an inconclusive result for a completed HTTP-200 probe. It does not
compare just a convenient prefix and then claim a distinct artifact.

The `bounded-text-v1` algorithm compares:

- Exact body bytes.
- Text with reflected request URLs/paths/basenames, selected volatile fields,
  and whitespace normalized. Reflections must occur at token/path boundaries;
  a short basename is not removed from unrelated words or longer paths.
  Recognized volatile forms are ISO-style timestamps, UUID-shaped strings,
  hexadecimal runs of at least 16 characters and decimal runs of 6 to 20 digits.
- Sets of consecutive three-token groups. A Jaccard overlap of at least 90%
  counts as similar only when both bodies have at least 32 tokens and 16
  distinct groups. Short or repetitive bodies do not receive a fuzzy score.

The controls must also agree on HTTP status and media type. If their bodies
remain different, the baseline is inconsistent. Matching either control makes
the probe inconclusive. A control that itself matches the expected artifact
format also prevents a positive content indicator, even when its values vary.

Only a distinct, format-matching HTTP-200 probe against two consistent controls
can produce `content_consistent_with_git_head` or `content_consistent_with_env`.
Neither label proves repository readability, sensitive secrets or exploitability.
The environment recognizer accepts a small subset: blank/comment lines and
single-line `NAME=value` assignments, optionally prefixed by `export`. Unrelated
error text mixed with an assignment is rejected. Full dotenv grammar, multiline
values, escaping and shell interpretation are not implemented.
At most 50 assignment names are retained, with the total observed count and an
explicit truncation flag. Hitting that selection cap makes W005 partial with a
kept/observed count; values are always omitted.

## Reading W005

Each artifact has its own classification, reason and `comparison` object:

| Field | Meaning |
| --- | --- |
| `status` | Comparison completed, was unavailable, or hit a text/size limit |
| `probe_evidence_ids`, `control_evidence_ids` | Links to the requests and any shared TLS policy |
| `control_http_statuses` | The two control status codes |
| `control_consistency` | Exact, normalized, similar, different, metadata mismatch, or unavailable |
| `matching_controls` | One-based indexes of controls resembling the probe |
| `probe_comparisons` | Relationship and optional integer Jaccard percentage per control |
| `normalization_changes` | Counts for probe, control 1 and control 2, in that order |
| `limits` | Versioned byte/token/overlap thresholds used for this assessment |

Normalized text, token groups and control values stay in memory. Reports retain
counts, reasons and references; HTTP evidence retains the existing bounded body
hash/length, never a raw body. Environment values are omitted even when a content
indicator is emitted. The Markdown brief includes a compact W005 classification
summary before potentially omitted check details.

W005 is `complete` when its six artifact/control requests and both comparisons
finish. Its classifications can still be `inconclusive`. Failed/unrequested
responses, capped name selection or unavailable/limited comparisons make W005 `partial` with reasons
and request counts where applicable. A probe returning HTTP 403/404 remains
`not_confirmed`; that does not prove the artifact is absent or protected.
`--strict` retains the existing exit rules: complete/inconclusive and partial
checks do not independently cause exit 1. Automation must inspect classifications
and comparison status when it needs stronger acceptance criteria.

## Limits of the heuristic

Two requests cannot characterize every server response. Normalization can hide
meaningful differences and similarity can suppress a genuine artifact that
shares a large error-page template. Unrecognized dynamic fields can make the
baseline inconsistent. Carefully crafted or path-specific responses can still
produce misleading indicators. The 90% threshold is a documented heuristic,
not a measured probability or an independently calibrated detection rate.

There is no general crawler, JavaScript execution, challenge bypass, generic
fuzzing or extra path enumeration. The existing TLS policy, scope checks,
redaction, per-request bounds and overall budget still apply. All real findings
require manual verification. The combined Kali session remains pending.

## Reproduce the failure case

```bash
.venv/bin/python examples/make_soft404_demo.py --out ./runs/soft404-demo
```

This disposable loopback server returns a rotating 40-character identifier for
every `.git/` path and dynamic assignment-shaped text for other missing paths.
The actual [example report](../examples/soft404-report/context.md) has five
completed checks, eight HTTP evidence records and **two inconclusive W005
classifications**. It does not export the fallback values. Ports, random names,
body hashes and timings change between runs.

The previous 0.3.0a1 classifier emits Git HEAD/environment content indicators
for equivalent changing-body fixtures. The regression suite checks that a2
suppresses those indicators while retaining distinct synthetic artifacts with
stable controls. This establishes those fixture results, not a general accuracy
or time-saving claim. See [validation](VALIDATION.md).
