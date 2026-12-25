import contextlib
import hashlib
import io
import json
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

from flagsift.cli import main
from flagsift.report import Report
from flagsift.runner import Runner
from flagsift.soft404 import MAX_BODY_BYTES, MAX_TOKENS, compare_missing_responses
from flagsift.web import Response, collect_web, exposure_assessment


def sample(body=b"not found", *, path="missing-one", code=404, status="complete", content_type="text/plain", ref="E001"):
    if isinstance(body, str):
        body = body.encode()
    return Response("http://fixture.invalid/app/" + path, status, code, [("content-type", content_type)], body, [ref])


def controls(body=b"not found", **kwargs):
    return [sample(body, path="missing-one", ref="E001", **kwargs), sample(body, path="missing-two", ref="E002", **kwargs)]


class MissingPathTests(unittest.TestCase):
    def test_real_git_content_with_consistent_404_and_410_controls(self):
        for code in (404, 410):
            with self.subTest(code=code):
                result = exposure_assessment(sample("ref: refs/heads/main\n", path=".git/HEAD", code=200), controls(code=code), "git")
                self.assertEqual(result["classification"], "content_consistent_with_git_head")
                self.assertEqual(result["comparison"]["control_consistency"], "exact")

    def test_real_env_comments_export_crlf_and_values_omitted(self):
        response = sample('# demo\r\nexport MODE="SECRET_VALUE"\r\nPORT=1234\r\n', path=".env", code=200)
        result = exposure_assessment(response, controls(), "env")
        self.assertEqual(result["classification"], "content_consistent_with_env")
        self.assertEqual(result["variable_names"], ["MODE", "PORT"])
        self.assertEqual(result["assignment_count"], 2)
        self.assertNotIn("SECRET_VALUE", json.dumps(result))
        self.assertNotIn("1234", json.dumps(result))

    def test_exact_fallback_is_inconclusive_even_with_different_status(self):
        result = exposure_assessment(sample("A=value", path=".env", code=200), controls("A=value"), "env")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(result["comparison"]["matching_controls"], [1, 2])
        self.assertTrue(all(item["relationship"] == "exact" for item in result["comparison"]["probe_comparisons"]))

    def test_reflected_paths_urls_basenames_and_encodings(self):
        for form in (lambda url: url, lambda url: urlsplit(url).path,
                     lambda url: urlsplit(url).path.rsplit("/", 1)[-1],
                     lambda url: quote(urlsplit(url).path, safe=""),
                     lambda url: urlsplit(url).path.replace("/", r"\/")):
            samples = [sample(path=path, code=200) for path in (".env", "missing-one", "missing-two")]
            for item in samples:
                item.body = ("ERROR_PATH=" + form(item.url) + "\n").encode()
            result = exposure_assessment(samples[0], samples[1:], "env")
            self.assertEqual(result["classification"], "inconclusive")
            self.assertEqual(result["comparison"]["control_consistency"], "normalized")

    def test_known_volatile_fields_normalize_without_export(self):
        values = ("2026-10-23T09:01:02Z 123456 11111111-2222-3333-4444-555555555555 abcdef1234567890",
                  "2026-10-23T09:02:03Z 234567 22222222-3333-4444-5555-666666666666 fedcba0987654321",
                  "2026-10-23T09:03:04Z 345678 33333333-4444-5555-6666-777777777777 0123456789abcdef")
        responses = [sample("ERROR=" + value, path=path, code=200) for path, value in zip((".env", "one", "two"), values)]
        result = exposure_assessment(responses[0], responses[1:], "env")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(result["comparison"]["control_consistency"], "normalized")
        for key in ("iso_timestamps", "uuids", "long_hex", "decimal_ids"):
            self.assertGreater(result["comparison"]["normalization_changes"][0][key], 0)
        for value in values:
            self.assertNotIn(value, json.dumps(result))

    def test_rotating_hex_fallback_is_not_a_detached_head_indicator(self):
        items = [sample(hashlib.sha1(str(i).encode()).hexdigest(), path=str(i), code=200) for i in range(3)]
        result = exposure_assessment(items[0], items[1:], "git")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertNotIn("head_reference", result)

    def test_different_artifact_shaped_controls_are_inconclusive(self):
        for kind, bodies in (("env", ("A=probe", "B=first", "C=second")),
                             ("git", ("ref: refs/heads/main", "ref: refs/heads/first", "ref: refs/heads/second"))):
            items = [sample(body, path=str(i), code=200) for i, body in enumerate(bodies)]
            result = exposure_assessment(items[0], items[1:], kind)
            self.assertEqual(result["classification"], "inconclusive")
            self.assertIn("control also matches", result["reason"])

    def test_similar_long_fallback_uses_bounded_shingles(self):
        common = "# " + " ".join(f"word{i}" for i in range(150)) + "\n"
        items = [sample(common + tail, path=str(i), code=200) for i, tail in enumerate(("A=probe", "B=first", "C=second"))]
        result = exposure_assessment(items[0], items[1:], "env")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(result["comparison"]["control_consistency"], "similar")
        self.assertGreaterEqual(result["comparison"]["probe_comparisons"][0]["jaccard_percent"], 90)

    def test_short_or_repetitive_bodies_do_not_get_similarity_scores(self):
        for prefix in ("", "common " * 100):
            items = [sample(prefix + tail, path=str(i), code=200) for i, tail in enumerate(("probe", "first", "second"))]
            result = compare_missing_responses(items[0], items[1:])
            self.assertEqual(result["control_consistency"], "different")
            self.assertIsNone(result["control_jaccard_percent"])

    def test_inconsistent_control_bodies_block_an_otherwise_valid_lead(self):
        first, second = controls()
        second.body = b"a completely unrelated fallback"
        result = exposure_assessment(sample("A=probe", path=".env", code=200), [first, second], "env")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertIn("inconsistent", result["reason"])

    def test_inconsistent_control_status_or_media_type(self):
        for change in ("status", "type"):
            first, second = controls()
            if change == "status":
                second.http_status = 200
            else:
                second.headers = [("content-type", "application/json")]
            result = exposure_assessment(sample("A=probe", path=".env", code=200), [first, second], "env")
            self.assertEqual(result["classification"], "inconclusive")
            self.assertEqual(result["comparison"]["control_consistency"], "metadata_mismatch")

    def test_control_auth_redirect_rate_limit_and_server_errors(self):
        for code in (301, 302, 401, 403, 429, 500, 503):
            result = exposure_assessment(sample("A=value", path=".env", code=200), controls(code=code), "env")
            self.assertEqual(result["classification"], "inconclusive")
            self.assertEqual(result["comparison"]["status"], "unavailable")

    def test_failed_or_partial_control_cannot_validate_exposure(self):
        for status in ("failed", "partial", "timeout", "skipped", "unavailable"):
            result = exposure_assessment(sample("A=value", path=".env", code=200), controls(status=status), "env")
            self.assertEqual(result["classification"], "inconclusive")
            self.assertEqual(result["comparison"]["status"], "unavailable")

    def test_non_200_probe_is_never_an_exposure_indicator(self):
        for code in (None, 204, 302, 403, 404, 500):
            result = exposure_assessment(sample("A=value", path=".env", code=code), controls(), "env")
            self.assertEqual(result["classification"], "not_confirmed")

    def test_incomplete_probe_is_not_confirmed(self):
        result = exposure_assessment(sample("A=value", path=".env", code=200, status="partial"), controls(), "env")
        self.assertEqual(result["classification"], "not_confirmed")
        self.assertIn("Incomplete", result["reason"])

    def test_actual_body_byte_boundary(self):
        for size, expected in ((MAX_BODY_BYTES, "complete"), (MAX_BODY_BYTES + 1, "limited")):
            body = b"x" * size
            result = compare_missing_responses(sample(body, path=".env", code=200), controls(body))
            self.assertEqual(result["status"], expected)
            if expected == "limited":
                self.assertIn("no prefix-only", result["reason"])

    def test_actual_token_boundary(self):
        for count, expected in ((MAX_TOKENS, "complete"), (MAX_TOKENS + 1, "limited")):
            body = b"word " * count
            result = compare_missing_responses(sample(body, path=".env", code=200), controls(body))
            self.assertEqual(result["status"], expected)

    def test_invalid_utf8_is_an_explicit_comparison_limit(self):
        result = exposure_assessment(sample("A=value", path=".env", code=200), controls(b"\xff"), "env")
        self.assertEqual(result["classification"], "inconclusive")
        self.assertEqual(result["comparison"]["status"], "limited")
        self.assertIn("UTF-8", result["reason"])

    def test_mixed_error_text_and_assignments_is_not_a_supported_env(self):
        result = exposure_assessment(sample("Error: missing\nMODE=oops", path=".env", code=200), controls(), "env")
        self.assertEqual(result["classification"], "not_confirmed")
        self.assertNotIn("variable_names", result)

    def test_html_is_not_an_env_artifact(self):
        result = exposure_assessment(sample("MODE=value", path=".env", code=200, content_type="text/html"), controls(), "env")
        self.assertEqual(result["classification"], "not_confirmed")

    def test_control_count_and_distinctness_are_required(self):
        first, second = controls()
        for samples in ([], [first], [first, first], [first, second, first]):
            result = compare_missing_responses(sample("A=value", path=".env", code=200), samples)
            self.assertEqual(result["status"], "unavailable")

    def test_no_control_content_or_features_exported(self):
        secret = "CONTROL_SENTINEL_NEVER_EXPORT"
        result = compare_missing_responses(sample("A=value", path=".env", code=200, ref="E003"), controls(secret))
        serialized = json.dumps(result)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("A=value", serialized)
        self.assertNotIn("shingles\": [", serialized)
        self.assertEqual(result["probe_evidence_ids"], ["E003"])
        self.assertEqual(result["control_evidence_ids"], [["E001"], ["E002"]])


class FallbackHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.seen.append(self.path)
        mode = self.path.split("/")[1]
        probe = self.path.endswith(("/.git/HEAD", "/.env"))
        control = ".flagsift-missing-" in self.path
        code, media, body = 404, "text/plain", b"not found"
        if self.path.endswith("/app/"):
            code, media, body = 200, "text/html", b"<title>Fallback fixture</title>"
        elif self.path.endswith("/robots.txt"):
            code, body = 200, b"User-agent: *\nDisallow: /private\n"
        elif mode == "dynamic":
            code = 200
            nonce = hashlib.sha1(str(len(self.server.seen)).encode()).hexdigest()
            body = (nonce if "/.git/" in self.path else f"ERROR_PATH={self.path}\nREQUEST_ID={nonce}\n").encode()
        elif probe:
            code, body = 200, b"ref: refs/heads/main\n" if self.path.endswith("HEAD") else b"MODE=PROBE_VALUE_NEVER_EXPORT\n"
            if mode == "many" and self.path.endswith("/.env"):
                body = "".join(f"NAME_{index}=PROBE_VALUE_NEVER_EXPORT\n" for index in range(51)).encode()
        elif control:
            if mode == "unstable":
                body = b"first fallback" if len(self.server.seen) % 2 else b"different fallback"
            elif mode == "blocked":
                code = 503
            elif mode == "redirect":
                code = 302
            elif mode == "huge":
                body = b"x" * (MAX_BODY_BYTES + 1)
        self.send_response(code)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        if code == 302:
            self.send_header("Location", "/outside")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


@unittest.skipUnless(shutil.which("curl"), "curl is required for local HTTP fixtures")
class MissingPathIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FallbackHandler)
        cls.server.daemon_threads = True
        cls.server.seen = []
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def collect(self, mode, directory, budget=10):
        self.server.seen.clear()
        url = f"http://127.0.0.1:{self.server.server_port}/{mode}/app/"
        report = Report("web", {}, {})
        collect_web(report, url, Runner(max_output=131072), Path(directory), True, budget)
        return report, next(item for item in report.checks if item["id"] == "W005")

    def test_dynamic_fallbacks_are_inconclusive_and_summary_is_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("dynamic", directory)
            self.assertEqual(report.limits["http_requests_made"], 8)
            self.assertEqual(check["status"], "complete")
            for item in check["data"].values():
                self.assertEqual(item["classification"], "inconclusive")
                self.assertEqual(item["comparison"]["control_consistency"], "normalized")
            report.write(Path(directory) / "export", 8192)
            brief = (Path(directory) / "export/context.md").read_text()
            self.assertIn("W005 Git HEAD: inconclusive", brief)
            self.assertIn("W005 Environment: inconclusive", brief)
            self.assertLessEqual(len(brief.encode()), 8192)
            for file in (Path(directory) / "export").rglob("*"):
                if file.is_file():
                    self.assertNotIn("ERROR_PATH=", file.read_text())
                    self.assertNotIn("REQUEST_ID=", file.read_text())

    def test_real_indicators_use_two_distinct_controls_per_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("real", directory)
            self.assertEqual(check["status"], "complete")
            self.assertEqual(check["data"]["git_head"]["classification"], "content_consistent_with_git_head")
            self.assertEqual(check["data"]["environment"]["classification"], "content_consistent_with_env")
            missing = [path for path in self.server.seen if ".flagsift-missing-" in path]
            self.assertEqual(len(set(missing)), 4)
            self.assertEqual(sum("/.git/" in path for path in missing), 2)
            self.assertEqual(sum(path.endswith(".env") for path in missing), 2)
            self.assertTrue(all(path.startswith("/real/app/") for path in self.server.seen))
            self.assertNotIn("PROBE_VALUE_NEVER_EXPORT", json.dumps(report.to_dict()))
            ids = {item["id"] for item in report.evidence}
            for item in check["data"].values():
                refs = item["comparison"]["probe_evidence_ids"] + sum(item["comparison"]["control_evidence_ids"], [])
                self.assertEqual(len(refs), 3)
                self.assertTrue(set(refs) <= ids)

    def test_unstable_controls_keep_completed_check_inconclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            _, check = self.collect("unstable", directory)
            self.assertEqual(check["status"], "complete")
            self.assertTrue(all(item["classification"] == "inconclusive" for item in check["data"].values()))
            self.assertIn("inconsistent", " ".join(check["notes"]))

    def test_blocked_controls_make_check_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            _, check = self.collect("blocked", directory)
            self.assertEqual(check["status"], "partial")
            self.assertIn("server errors", " ".join(check["notes"]))
            self.assertTrue(all(item["classification"] == "inconclusive" for item in check["data"].values()))

    def test_control_redirects_are_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("redirect", directory)
            self.assertEqual(check["status"], "partial")
            self.assertEqual(report.limits["http_requests_made"], 8)
            self.assertNotIn("/outside", self.server.seen)

    def test_completed_large_controls_explain_partial_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("huge", directory)
            self.assertTrue(all(item["status"] == "complete" for item in report.evidence))
            self.assertEqual(check["status"], "partial")
            self.assertIn("65536-byte comparison limit", " ".join(check["notes"]))

    def test_request_budget_preserves_finished_artifact_and_explains_missing_one(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("real", directory, budget=5)
            self.assertEqual(report.limits["http_requests_made"], 5)
            self.assertEqual(check["status"], "partial")
            self.assertIn("Completed 3 of 6", " ".join(check["notes"]))
            self.assertIn("budget", " ".join(check["notes"]))
            self.assertEqual(check["data"]["git_head"]["classification"], "content_consistent_with_git_head")
            self.assertEqual(check["data"]["environment"]["classification"], "not_confirmed")

    def test_environment_name_selection_has_counts_and_partial_note(self):
        with tempfile.TemporaryDirectory() as directory:
            report, check = self.collect("many", directory)
            self.assertEqual(check["status"], "partial")
            item = check["data"]["environment"]
            self.assertEqual(item["classification"], "content_consistent_with_env")
            self.assertEqual(item["assignment_count"], 51)
            self.assertEqual(len(item["variable_names"]), 50)
            self.assertTrue(item["variable_names_truncated"])
            self.assertIn("kept 50 of 51", " ".join(check["notes"]))
            self.assertNotIn("PROBE_VALUE_NEVER_EXPORT", json.dumps(report.to_dict()))

    def test_cli_retains_inconclusive_result_without_failing_strict_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            url = f"http://127.0.0.1:{self.server.server_port}/dynamic/app/"
            output = Path(directory) / "out"
            with contextlib.redirect_stdout(io.StringIO()):
                code = main(["web", url, "--probe-paths", "--strict", "--out", str(output)])
            self.assertEqual(code, 0)
            report = json.loads((output / "report.json").read_text())
            check = next(item for item in report["checks"] if item["id"] == "W005")
            self.assertEqual(check["status"], "complete")
            self.assertTrue(all(item["classification"] == "inconclusive" for item in check["data"].values()))
