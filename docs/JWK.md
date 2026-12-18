# JWK/JWKS public RSA triage

K005 reads a local single JWK object or a JWKS object with a `keys` array.
It exports only RSA public `n` and `e`, their decimal values, bit lengths and
JSON paths. E001 identifies the complete snapshot that supplied those fields.
It makes no network requests and adds no third-party runtime dependency.

```bash
wired2ai triage examples/jwks-demo.json --category crypto --out ./runs/jwks-01
```

The example contains two deliberately tiny public RSA pairs. K005 completes,
reports `$.keys[0].n` as 3233 and `$.keys[1].n` as 49, and observes that 49 is a
perfect square. The second exponent, 3, receives a conditional small-exponent
note. These are toy challenge parameters, not keys for protecting data.

## Accepted scope

The `kty` value must be the case-sensitive string `RSA`; both `n` and `e` must
be strings. Public integers use canonical, unpadded base64url, unsigned big-endian
bytes, and no redundant leading zero octet. The single zero byte `AA` is decoded
as zero and then reported as an invalid RSA modulus if used for `n`.
Invalid encodings never receive a guessed decimal interpretation.

The collector supports UTF-8, with an optional leading UTF-8 BOM. JSON member
names are compared after escape decoding. Duplicate names anywhere, including
unknown fields and unselected key entries, reject the entire document. This is
an intentionally strict duplicate-handling policy. Trailing non-whitespace data,
invalid UTF-8 and non-JSON constants such as NaN are also rejected.

`EC`, `OKP`, `oct` and unknown key types are unsupported. No key values from them
are exported. Nested JWKs, bare arrays of keys, JWT/JWS/JWE parsing, remote
`jku`/`x5u` retrieval, certificate chains, signatures, key use/algorithm agreement
and trust validation are outside this increment. Other metadata values and
unknown member names/values are omitted rather than interpreted.

## Fixed limits

| Bound | Value / behavior |
| --- | --- |
| Complete JSON bytes | 262,144 (256 KiB); larger documents are not prefix-parsed |
| Container nesting | 16; checked before JSON decoding |
| Structural delimiters outside strings | 8,192 braces, brackets, commas and colons combined |
| Characters inside each JSON source string | 32,768; escape characters count toward this bound |
| JSON decimal integer literals | 4,096 digits; applies even to omitted metadata |
| Key entries inspected | First 16; total array length still reported after full bounded JSON admission |
| Each RSA public integer | 1,024 decoded bytes / 8,192 bits |

JSON syntax is admitted for the whole document before key selection. JSON-level
limit failures omit all keys. A per-key encoding/type error or integer limit
omits that key's public pair while allowing other admitted entries to be inspected.
Private fields are never base64-decoded or checked for mathematical consistency.

K003 remains the separate literal decimal/hex `n/e/c` collector. Flat non-JWK
JSON can still reach it after bounded JSON admission. Literal integers are
limited to 4,096 input characters and 13,600 bits to keep decimal serialization
bounded. A skipped literal is absent from `parameters`, not implicitly zero.

## Output and status

- `format`: `jwk`, `jwks`, or `json` when a key container was not established.
- `key_count`, `keys_inspected`, `rsa_keys_exported`, `selection_truncated`:
  counts for the admitted set; unknown totals are null on admission failure.
- `keys[].source`: `$` or a fixed array path such as `$.keys[1]`.
- `keys[].parameters`: only `n` and `e`, each with `decimal`, `bits`, `source`.
- `keys[].secret_fields_present`: recognized names among `d/p/q/dp/dq/qi/oth/k`;
  their presence is not validation of the values. No secret value is retained.
- `keys[].other_members_omitted`: count of other fields; their names are omitted.
- `keys[].status`, `notes`, `observations`: per-key result and fixed explanations.
  Public-parameter observations reuse K003's even/square/range/GCD/small-exponent
  checks. Arithmetic observations do not establish padding, exploitability or trust.

`complete` means every admitted entry yielded a public RSA pair within the bounds;
it does not certify valid RSA mathematics or a secure key. An empty set is
`no_match`. Uniformly invalid entries are `failed`; uniformly unsupported entries
are `unsupported`. Mixed entry statuses or key selection limits are `partial`,
with counts and reasons. Ordinary non-JWK objects are `not_applicable`.
The existing strict-mode exit policy is unchanged: only failed, timed-out or
unavailable checks trigger exit 1. Inspect K005 JSON to require full coverage.

The Markdown brief retains a compact inspected/total/exported summary and E001
reference, including when long public integers force check details to be omitted.
The report envelope remains schema 0.1; K005 is an additive check ID. Consumers
must inspect `tool.version` and avoid hard-coding the old crypto check count.

## Export guard and limits of omission

Before category dispatch, JSON candidates use built-in identification and skip
raw headers, strings and native metadata. Crypto also skips arbitrary decoding
previews and native PEM processing. A forced RE category marks string grouping
skipped. This applies to public-only JSON too, because raw collectors cannot
safely assume that every member is public.

The gate recognizes a leading object/array after JSON whitespace and an optional
UTF-8 BOM, UTF-16/32 BOMs or an initial NUL-interleaved container prefix, or a
`.json`, `.jwk` or `.jwks` extension (case insensitive). Filename declarations
are hints, not proof of syntax. PCAP/PCAPNG signatures keep their existing
metadata-only policy even with such extensions. All recognized candidates stay
guarded when malformed, unsupported or over the JSON parser limit. The global
file-size admission bound still applies first.

This is not universal secret detection. Arbitrarily embedded/encoded JSON and
files with neither a recognized prefix nor a JSON extension can evade the gate.
K002 suppresses a decoded JSON preview, but original encoded strings elsewhere
in a non-JSON report can remain. Values labeled `n` and `e` are treated as public;
a malicious input can mislabel a secret. Source filenames, hashes, timestamps,
statistics and public numbers are still shared. Review all reports before sharing.
Native parsers and Python itself are not isolated by this in-process guard.

## Primary format references

- [RFC 7517, JWK and JWK Set structure](https://www.rfc-editor.org/rfc/rfc7517#section-4)
- [RFC 7518, Base64urlUInt](https://www.rfc-editor.org/rfc/rfc7518#section-2)
- [RFC 7518, RSA parameters](https://www.rfc-editor.org/rfc/rfc7518#section-6.3)

This limited triage parser is not a JOSE verifier or full conformance validator.
