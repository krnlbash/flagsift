# HTTPS trust and custom CA bundles

Starting in 0.3.0a1, an HTTPS target can use an explicitly supplied PEM trust
bundle. This is useful for permitted CTF/lab servers whose certificates are
signed by a private CA. The option does not disable peer or hostname verification.

```bash
.venv/bin/flagsift web 'https://ctf.lab/app/' \
  --ca-bundle ./lab-ca.pem --probe-paths --out ./runs/https-01
```

Obtain the intended trust certificates from the lab operator. A bundle is a
trust decision, not a file to collect automatically from an untrusted server.
The option is HTTPS-only; combining it with HTTP is an input error. It is not a
client certificate, private key, certificate pin, or encrypted-key password.

## Acquisition and bounds

- A stable regular file, at most 1 MiB; final-component symlinks, devices,
  directories and named pipes are rejected. Parent-directory symlinks are not
  a containment boundary.
- Between 1 and 256 PEM `CERTIFICATE` blocks. ASCII whitespace and `#` comment
  lines may separate certificates. CRLF and LF line endings are accepted.
  Private-key markers, other PEM types, trailing text and malformed certificates
  are rejected before curl is invoked. Duplicate blocks count toward the limit.
- The existing snapshot reader bounds acquisition and detects size/mtime/ctime
  changes during the read. Each block is parsed locally with Python's `ssl`
  module. Parsing does not establish issuer trust, CA capability or peer identity.
- One byte-preserving, mode-0600 snapshot is used throughout the run. Its hash
  includes whitespace and comments. Later changes to the original file do not
  change trust for redirects or probes. The private work directory is removed on
  normal exit; this is not secure erasure or protection from same-user tampering.

No new Python package or OpenSSL CLI dependency is introduced for web collection.
Python's SSL library parses the supplied bundle; curl's TLS backend performs the
actual connection and verification. Their accepted certificate encodings can
differ, so preflight parsing is not a promise that a handshake will succeed.

## Request policy

Without the option, curl uses its compiled/default trust configuration. With the
option, each request supplies `--cacert` for the snapshot, `--capath` for an
empty private directory, and `--no-ca-native`. On the validated Linux/OpenSSL
backend, this replaces the default CA file and directory instead of silently
adding the custom bundle to them. Other TLS backends are not validated here.

Custom CA mode requires curl 8.2.0 or later with `--no-ca-native` support and a
backend supporting the supplied CA options. An unsupported option fails; there
is no retry with weaker trust settings. Certificate signatures, validity and
hostname checks remain curl's responsibility. There is no `--insecure` switch,
automatic CA download, trust-on-first-use, custom revocation/OCSP validation or
mutual-TLS support.

The runner does not inherit `CURL_CA_BUNDLE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, or
proxy environment variables. `--disable` stays curl's first option to suppress
curlrc configuration. A custom CA does not change URL scope: redirects must keep
the original scheme, host and effective port and stay within the original URL's
directory. HTTPS-to-HTTP redirects are rejected before a second request. All
requests, including redirects and optional probes, share the existing budget.

The existing probe rule is unchanged: a main request failing with curl 6/7 and
no HTTP status suppresses probes. Other failures, including TLS failures, retain
bounded optional probes. No failed TLS response is called complete.

## Evidence and failures

For HTTPS, `target.tls` describes the requested policy and references a
`tls_trust_configuration` evidence record. Custom mode adds the bundle's SHA-256,
byte size and certificate-block count. Each `http_response` has a
`tls_trust_ref`; check evidence references include the trust configuration.
Evidence IDs are run-local, so HTTP responses no longer necessarily start at E001.
Plain HTTP records `tls.mode: not_applicable` and a null response trust reference.

These are configuration observations, not a separate claim that a remote peer
passed verification. Inspect each response's status, HTTP status, return code
and error. The tool does not retain a peer certificate chain, TLS version,
cipher suite or certificate subjects. No supplied certificate contents, original
CA path or private-work-directory path are deliberately exported. A bundle hash
is an identifier and can correlate runs using the same trust material.

| Condition | Result |
| --- | --- |
| Missing/invalid/oversized bundle, private-key material, or HTTP target | Exit 2 before curl or report creation; correct the supplied input |
| Untrusted, expired, or wrong-host server certificate | Failed response, normally curl 60; `--strict` exits 1 after writing the report |
| curl cannot read the prepared CA material | Failed response with curl 77 and an explicit trust-material error |
| curl rejects a required option | Failed response, normally curl 2; no fallback |
| Successful HTTPS response | Normal W001 to W005 observations under the configured trust and scope |

`complete` remains a collector status, not a vulnerability or overall security
verdict. Best-effort report redaction and hostile native-parser limitations still
apply; see [SECURITY.md](../SECURITY.md).

## Reproduce locally

```bash
.venv/bin/python examples/make_https_demo.py --out ./runs/https-demo
```

The demo creates a disposable CA and matching loopback server certificate,
starts a server on an OS-selected loopback port, then invokes the installed CLI
with the CA and all optional probes. It cleans up the server and keys on normal
exit. No public service is contacted or persistent trust store modified.
It requires the OpenSSL CLI for fixture generation. Inspect `target.tls`, W001 to W005
and the evidence links in the resulting report.

The committed [HTTPS report](../examples/https-report/context.md) is actual output
from this script. Ports, generated CA hashes, timestamps and timings differ on
each run; the temporary CA cannot be recovered from the report. Private keys and
certificates are not repository fixtures. Unit/integration tests independently
cover wrong issuers, hostname mismatch, expiry, trust-environment isolation,
redirect scope and source-file replacement. The combined manual Kali session
remains pending.

## Primary references

- [curl certificate verification](https://curl.se/docs/sslcerts.html)
- [curl --cacert](https://curl.se/docs/manpage.html#--cacert)
- [curl --capath](https://curl.se/docs/manpage.html#--capath)
- [curl --ca-native and its disabling form](https://curl.se/docs/manpage.html#--ca-native)
