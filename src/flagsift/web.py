"""Small GET-only web collector with explicit origins and bounded redirects."""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from . import __version__
from .report import Report
from .runner import Runner
from .soft404 import MAX_BODY_BYTES, compare_missing_responses
from .tls import prepare_ca_bundle

SECRET_HEADERS = {"set-cookie", "cookie", "authorization", "proxy-authorization", "www-authenticate"}
CURL_ERRORS = {
    2: "curl initialization or option error",
    6: "could not resolve host",
    7: "connection refused or host unreachable",
    28: "operation timed out",
    35: "TLS handshake failed",
    52: "empty reply from server",
    56: "failure receiving network data",
    60: "TLS certificate verification failed",
    63: "response body exceeded the size limit",
    77: "could not load CA trust material",
}


def validate_url(url: str) -> str:
    if len(url) > 4096 or any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise ValueError("URL contains whitespace/control characters, backslashes, or exceeds 4096 characters")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL authority or port") from exc
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError("Only explicit http:// and https:// URLs are supported")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in URLs are rejected")
    if parsed.fragment:
        raise ValueError("URL fragments are not sent to servers; remove the fragment")
    if port == 0:
        raise ValueError("Port 0 is not supported")
    if "%" in parsed.netloc or any(char in parsed.netloc for char in "{}[]") and ":" not in host:
        raise ValueError("Ambiguous URL authority")
    decoded = unquote(parsed.path)
    if re.search(r"%[0-9a-fA-F]{2}", decoded):
        raise ValueError("Nested percent-encoded paths are not supported")
    if "\\" in decoded or any(part in {".", ".."} for part in decoded.split("/")) or any(ord(c) < 32 for c in decoded):
        raise ValueError("Dot segments or encoded control characters in URL paths are rejected")
    host = host.encode("idna").decode("ascii").lower()
    authority = f"[{host}]" if ":" in host else host
    if port is not None:
        authority += f":{port}"
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="%/:?@!$&'()*+,;=-._~")
    return urlunsplit((parsed.scheme.lower(), authority, path, query, ""))


def origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)


def display_url(url: str) -> str:
    parsed = urlsplit(url)
    # Query values often carry tokens without recognizable parameter names.
    query = "&".join(part.split("=", 1)[0] + "=[REDACTED]" for part in parsed.query.split("&")) if parsed.query else ""
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))


def parse_http(raw: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
    for _ in range(6):
        boundary = raw.find(b"\r\n\r\n")
        if boundary < 0:
            raise ValueError("Incomplete HTTP response headers")
        lines = raw[:boundary].decode("iso-8859-1").split("\r\n")
        match = re.fullmatch(r"HTTP/\S+\s+(\d{3})(?:\s+.*)?", lines[0])
        if not match:
            raise ValueError("Invalid HTTP status line")
        status = int(match.group(1))
        headers = []
        for line in lines[1:]:
            if ":" not in line or line.startswith((" ", "\t")):
                raise ValueError("Malformed or folded response header")
            name, value = line.split(":", 1)
            headers.append((name.lower(), value.strip()))
        raw = raw[boundary + 4:]
        if 100 <= status < 200 and status != 101:
            continue
        return status, headers, raw
    raise ValueError("Too many interim HTTP responses")


@dataclass
class Response:
    url: str
    status: str
    http_status: int | None
    headers: list[tuple[str, str]]
    body: bytes
    refs: list[str]
    note: str = ""
    returncode: int | None = None

    def header(self, name: str) -> str:
        return next((value for key, value in self.headers if key == name.lower()), "")


class WebClient:
    def __init__(self, target: str, report: Report, runner: Runner, workdir: Path, max_requests=10,
                 *, ca_bundle: Path | None = None):
        self.target = validate_url(target)
        self.origin = origin(self.target)
        parsed = urlsplit(self.target)
        self.base_path = parsed.path.rsplit("/", 1)[0] + "/"
        self.base = urlunsplit((parsed.scheme, parsed.netloc, self.base_path, "", ""))
        self.report, self.runner, self.workdir = report, runner, workdir
        self.max_requests = max_requests
        self.requests = 0
        self.ca_bundle = None
        self.trust_ref = None
        if ca_bundle is not None:
            if parsed.scheme != "https":
                raise ValueError("--ca-bundle requires an HTTPS target")
            self.ca_bundle = prepare_ca_bundle(ca_bundle, workdir)
        if parsed.scheme == "https":
            policy = {"mode": "custom_ca_bundle" if self.ca_bundle else "curl_default",
                      "certificate_verification_requested": True,
                      "hostname_verification_requested": True,
                      "scope": "every HTTPS request, including allowed redirects and probes",
                      "note": "Trust configuration only; loading certificates does not verify a peer. Consult each HTTP response result."}
            if self.ca_bundle:
                policy.update(bundle=self.ca_bundle.metadata(), ca_directory="empty private directory",
                              native_ca_store_requested=False)
            self.trust_ref = report.observation("tls_trust_configuration", policy)
            report.target["tls"] = {**policy, "evidence_ref": self.trust_ref}
        else:
            report.target["tls"] = {"mode": "not_applicable", "reason": "HTTP target; no TLS handshake"}

    def allowed(self, url: str) -> bool:
        return origin(url) == self.origin and unquote(urlsplit(url).path).startswith(unquote(self.base_path))

    def get(self, url: str, follow=True) -> Response:
        refs = [self.trust_ref] if self.trust_ref else []
        for hop in range(4):
            try:
                url = validate_url(url)
            except ValueError as exc:
                return Response(url, "skipped", None, [], b"", refs, str(exc))
            if not self.allowed(url):
                return Response(url, "skipped", None, [], b"", refs, "Redirect/request left the original origin or directory scope")
            if self.requests >= self.max_requests:
                return Response(url, "skipped", None, [], b"", refs, "Run request budget exhausted")
            self.requests += 1
            version = self.runner.version("curl", self.workdir)
            args = ["curl", "--disable", "--silent", "--show-error", "--include", "--globoff",
                    "--proto", "=http,https", "--noproxy", "*", "--max-time", str(self.runner.timeout),
                    "--connect-timeout", str(min(5, self.runner.timeout)), "--max-filesize", str(self.runner.max_output),
                    "--header", "Accept-Encoding: identity", "--user-agent", f"flagsift/{__version__}"]
            if self.ca_bundle:
                args.extend(["--cacert", str(self.ca_bundle.path), "--capath", str(self.ca_bundle.empty_directory),
                             "--no-ca-native"])
            args.extend(["--", url])
            result = self.runner.run(args, self.workdir)
            try:
                code, headers, body = parse_http(result.stdout_bytes)
            except ValueError as exc:
                code, headers, body = None, [], b""
                error = str(exc)
            else:
                error = ""
            parse_error = error
            if result.returncode in CURL_ERRORS:
                error = f"curl exit {result.returncode}: {CURL_ERRORS[result.returncode]}"
                if result.returncode == 2 and self.ca_bundle:
                    error += "; custom CA mode requires --no-ca-native support"
            elif result.output_truncated:
                error = "Combined curl output limit reached; response is incomplete"
            elif result.status == "timeout":
                error = "Process time limit reached before curl completed"
            elif result.status == "unavailable":
                error = "curl is not installed"
            status = result.status
            if result.returncode == 28:
                status = "timeout"
            elif result.returncode == 63:  # curl's body-size guard
                status = "partial"
            if code is None and status == "complete":
                status = "failed"
            safe_headers = []
            for name, value in headers:
                if name in SECRET_HEADERS:
                    value = "[REDACTED]"
                elif name == "location":
                    value = display_url(urljoin(url, value))
                safe_headers.append([name, value])
            ref = self.report.observation("http_response", {
                "method": "GET", "url": display_url(url), "tool_version": version,
                "status": status, "http_status": code, "headers": safe_headers,
                "body_excerpt_bytes": len(body), "body_excerpt_sha256": hashlib.sha256(body).hexdigest(),
                "body_complete": status == "complete", "duration_ms": result.duration_ms,
                "returncode": result.returncode, "error": error,
                "http_parse_error": parse_error, "output_truncated": result.output_truncated,
                "stderr": result.stderr.replace(url, display_url(url)).replace(str(self.workdir), "<private-workdir>"),
                "tls_trust_ref": self.trust_ref,
                "body_retention": "Raw body not exported. Only selected structural observations are retained.",
            })
            refs.append(ref)
            response = Response(url, status, code, headers, body, refs, error, returncode=result.returncode)
            if follow and code in {301, 302, 303, 307, 308} and response.header("location"):
                if status != "complete":
                    return response
                if hop == 3:
                    response.status, response.note = "partial", "Redirect limit reached"
                    return response
                url = urljoin(url, response.header("location"))
                continue
            return response
        raise AssertionError("Redirect loop should always terminate")


class HTMLSignals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.scripts, self.comments = [], [], []
        self.title = ""
        self.in_title = False
        self.comment_count = 0

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "title":
            self.in_title = True
        elif tag == "form" and len(self.forms) < 30:
            self.forms.append({"method": values.get("method", "get"),
                               "action": display_url(values.get("action") or "")})
        elif tag == "script" and values.get("src") and len(self.scripts) < 40:
            self.scripts.append(display_url(values["src"]))

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title = (self.title + data)[:200]

    def handle_comment(self, data):
        self.comment_count += 1
        # Comments can contain secrets; count them without copying their contents.


def artifact_content(response: Response, kind: str) -> dict:
    """Recognize a small text subset, without exporting environment values."""
    if len(response.body) > MAX_BODY_BYTES:
        return {"reason": "Body exceeds the bounded artifact text limit"}
    try:
        text = response.body.decode("utf-8-sig", "strict")
    except UnicodeDecodeError:
        return {"reason": "Expected artifact is not valid UTF-8 text"}
    if "html" in response.header("content-type").lower() or re.search(r"<\s*(?:html|!doctype)", text, re.I):
        return {"reason": "HTML response is not the expected artifact"}
    if kind == "git":
        if re.fullmatch(r"(?:ref: refs/[A-Za-z0-9._/-]+|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\s*", text):
            return {"classification": "content_consistent_with_git_head", "head_reference": text.strip()}
        return {"reason": "Body does not match a Git HEAD representation"}
    names = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=([^\r\n]*)", line)
        if not match:
            return {"reason": "Body is outside the supported single-line environment assignment format"}
        names.append(match[1])
    if names:
        return {"classification": "content_consistent_with_env", "variable_names": names[:50],
                "assignment_count": len(names), "variable_names_retained": min(len(names), 50),
                "variable_names_limit": 50, "variable_names_truncated": len(names) > 50, "values": "all omitted"}
    return {"reason": "No conventional environment assignments found"}


def exposure_assessment(response: Response, controls: list[Response], kind: str) -> dict:
    comparison = compare_missing_responses(response, controls)
    data = {"http_status": response.http_status, "classification": "not_confirmed", "comparison": comparison}
    if response.status != "complete":
        data["reason"] = "Incomplete or failed response cannot validate exposure"
        return data
    if response.http_status != 200:
        data["reason"] = "Expected content was not returned with HTTP 200; this does not prove absence"
        return data
    if comparison["status"] != "complete":
        data["classification"] = "inconclusive"
        data["reason"] = comparison["reason"]
        return data
    if comparison["matching_controls"]:
        data["classification"] = "inconclusive"
        data["reason"] = comparison["reason"]
        return data
    content = artifact_content(response, kind)
    if "classification" not in content:
        data.update(content)
        return data
    if any("classification" in artifact_content(item, kind) for item in controls):
        data.update(classification="inconclusive", reason="A missing-path control also matches the expected artifact format; cannot attribute exposure")
    elif comparison["control_consistency"] in {"different", "metadata_mismatch"}:
        data.update(classification="inconclusive", reason=comparison["reason"])
    else:
        data.update(content)
    return data


def collect_web(report: Report, target: str, runner: Runner, workdir: Path, probe_paths: bool, max_requests: int,
                *, ca_bundle: Path | None = None) -> None:
    client = WebClient(target, report, runner, workdir, max_requests, ca_bundle=ca_bundle)
    report.target.update(url=display_url(client.target), scope_origin=list(client.origin),
                         scope_directory=client.base_path, probe_paths_enabled=probe_paths)
    entry = client.get(client.target)
    report.add("W001", "HTTP response and bounded redirect chain", entry.status,
               {"final_url": display_url(entry.url), "http_status": entry.http_status, "note": entry.note}, refs=entry.refs,
               notes=[entry.note] if entry.note else [])
    names = {name for name, _ in entry.headers}
    interesting = {name: entry.header(name) for name in ("content-type", "server", "x-powered-by", "content-security-policy",
                  "strict-transport-security", "x-content-type-options", "x-frame-options") if name in names}
    report.add("W002", "Response header observations", entry.status if entry.http_status is not None else "skipped",
               {"selected_headers": interesting,
                "unobserved_headers": [name for name in ("content-security-policy", "x-content-type-options") if name not in names]},
               refs=entry.refs, notes=["Header presence/absence alone is not a vulnerability verdict; headers may differ across endpoints.",
                                      *([entry.note] if entry.note else [])])
    if entry.http_status is not None and "html" in entry.header("content-type").lower():
        parser = HTMLSignals()
        try:
            parser.feed(entry.body.decode("utf-8", "replace"))
            report.add("W003", "HTML structure", entry.status,
                       {"title": parser.title, "forms": parser.forms, "script_sources": parser.scripts,
                        "comment_count": parser.comment_count, "charset_assumption": "UTF-8 with replacement"}, refs=entry.refs,
                       notes=["Bounded initial HTML only. JavaScript is not executed; forms and links are not followed.",
                              *([entry.note] if entry.note else [])])
        except ValueError as exc:
            report.add("W003", "HTML structure", "failed", {"error": str(exc)}, refs=entry.refs)
    else:
        report.add("W003", "HTML structure", "not_applicable", notes=["No HTML content type observed."])
    if not probe_paths:
        report.add("W004", "Directory-relative robots.txt", "skipped", notes=["Enable --probe-paths to make additional scoped GET requests."])
        report.add("W005", "Git/environment exposure indicators", "skipped", notes=["Enable --probe-paths; no automatic repository download or secret export."])
    elif entry.http_status is None and entry.returncode in {6, 7}:
        note = f"Main request failed ({entry.note}); probes not attempted because the origin could not be reached."
        report.add("W004", "Directory-relative robots.txt", "skipped", refs=entry.refs, notes=[note])
        report.add("W005", "Git/environment exposure indicators", "skipped", refs=entry.refs, notes=[note])
    else:
        robots = client.get(urljoin(client.base, "robots.txt"), follow=False)
        directives = []
        if robots.http_status == 200 and "html" not in robots.header("content-type").lower():
            for line in robots.body.decode("utf-8", "replace").splitlines():
                if re.match(r"(?i)^\s*(user-agent|allow|disallow|sitemap)\s*:", line):
                    directives.append(line[:300])
                    if len(directives) == 50:
                        break
        report.add("W004", "Directory-relative robots.txt", robots.status,
                   {"http_status": robots.http_status, "directives": directives, "note": robots.note}, refs=robots.refs,
                   notes=["Only /robots.txt at the origin root has standard robots semantics; a scoped subdirectory file is just an artifact. Paths are not crawled.",
                          *([robots.note] if robots.note else [])])
        responses, assessments = [], {}
        for kind, label, probe_path in (("git", "git_head", ".git/HEAD"), ("env", "environment", ".env")):
            controls = []
            for index in range(2):
                name = ".flagsift-missing-" + secrets.token_hex(16)
                path = ".git/" + name if kind == "git" else name + ".env"
                control = client.get(urljoin(client.base, path), follow=False)
                controls.append(control)
                responses.append((f"{label} control {index + 1}", control))
            probe = client.get(urljoin(client.base, probe_path), follow=False)
            responses.append((label, probe))
            assessments[label] = exposure_assessment(probe, controls, kind)
        complete = sum(item.status == "complete" for _, item in responses)
        limited = [label for label, item in assessments.items() if item["comparison"]["status"] != "complete"]
        selected = [label for label, item in assessments.items() if item.get("variable_names_truncated")]
        status = "complete" if complete == 6 and not limited and not selected else "partial"
        notes = ["HTTP 200 alone is never called a leak. Each artifact has two scoped missing-path controls. Similarity and format matches remain indicators, not proof of exposure."]
        if complete < 6:
            notes.append(f"Completed {complete} of 6 exposure/control requests.")
            notes.extend(f"{name}: {item.status}; {item.note or 'see referenced HTTP evidence'}."
                         for name, item in responses if item.status != "complete")
        for label, item in assessments.items():
            if label in selected:
                notes.append(f"{label}: kept {item['variable_names_retained']} of {item['assignment_count']} assignment names (limit {item['variable_names_limit']}).")
            if label in limited:
                notes.append(f"{label} comparison {item['comparison']['status']}: {item['comparison']['reason']}.")
            elif item["classification"] == "inconclusive":
                notes.append(f"{label}: {item['reason']}.")
        report.add("W005", "Git/environment exposure indicators", status,
                   assessments,
                   refs=list(dict.fromkeys(ref for _, item in responses for ref in item.refs)),
                   notes=notes)
    report.limits["http_requests_made"] = client.requests
