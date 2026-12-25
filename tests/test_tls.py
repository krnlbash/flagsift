"""Disposable local CA fixtures; no committed keys or external HTTPS requests."""

import contextlib
import hashlib
import io
import json
import os
import shutil
import ssl
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from flagsift.cli import main, parser
from flagsift.report import Report
from flagsift.runner import CommandResult, Runner
from flagsift.tls import MAX_CA_BYTES, certificate_count, prepare_ca_bundle
from flagsift.web import WebClient, collect_web
from test_web import FixtureHandler, TLSFixtureServer


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=15)


def setUpModule():
    global fixtures, root
    if not shutil.which("openssl"):
        return
    fixtures = tempfile.TemporaryDirectory(prefix="flagsift-tls-tests-")
    root = Path(fixtures.name)
    for name in ("root", "unrelated"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "2", "-subj", f"/CN=flagsift {name} fixture",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", root / f"{name}.key", "-out", root / f"{name}.pem")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", "/CN=fixture", "-keyout", root / "server.key", "-out", root / "server.csr")
    for serial, (name, san) in enumerate((("server", "IP:127.0.0.1,DNS:localhost"),
                                        ("wrong-host", "DNS:wrong.invalid")), start=2):
        ext = root / f"{name}.ext"
        ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                       f"extendedKeyUsage=serverAuth\nsubjectAltName={san}\n")
        openssl("x509", "-req", "-in", root / "server.csr", "-CA", root / "root.pem",
                "-CAkey", root / "root.key", "-set_serial", serial, "-days", "2", "-extfile", ext,
                "-out", root / f"{name}.pem")
    (root / "index").touch()
    (root / "serial").write_text("10\n")
    (root / "ca.cnf").write_text(
        f"[ca]\ndefault_ca=issuer\n[issuer]\ndatabase={root / 'index'}\n"
        f"serial={root / 'serial'}\nnew_certs_dir={root}\ncertificate={root / 'root.pem'}\n"
        f"private_key={root / 'root.key'}\ndefault_md=sha256\npolicy=subject\n"
        "[subject]\ncommonName=supplied\n[leaf]\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    openssl("ca", "-batch", "-notext", "-config", root / "ca.cnf", "-extensions", "leaf",
            "-startdate", "20000101000000Z", "-enddate", "20010101000000Z",
            "-in", root / "server.csr", "-out", root / "expired.pem")


def tearDownModule():
    if "fixtures" in globals():
        fixtures.cleanup()


class HTTPSHandler(FixtureHandler):
    def do_GET(self):
        destinations = {"/app/redirect": "/app/", "/app/escape": "/outside",
                        "/app/cross": f"https://localhost:{self.server.server_port}/app/",
                        "/app/downgrade": f"http://127.0.0.1:{self.server.server_port}/app/"}
        if self.path not in destinations:
            return super().do_GET()
        self.server.seen.append(self.path)
        self.send_response(302)
        self.send_header("Location", destinations[self.path])
        self.send_header("Content-Length", "0")
        self.end_headers()


@contextlib.contextmanager
def https_server(certificate="server"):
    server = TLSFixtureServer(("127.0.0.1", 0), HTTPSHandler)
    server.seen, server.daemon_threads = [], True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / f"{certificate}.pem", root / "server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server, f"https://127.0.0.1:{server.server_port}/app/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required to generate test certificates")
class CABundleTests(unittest.TestCase):
    def test_bundle_snapshot_hash_permissions_and_source_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source = work / "source.pem"
            data = b"# local trust fixture\n\n" + (root / "root.pem").read_bytes()
            source.write_bytes(data)
            bundle = prepare_ca_bundle(source, work)
            source.write_bytes(b"changed after acquisition")
            self.assertEqual(bundle.path.read_bytes(), data)
            self.assertEqual(bundle.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(bundle.size_bytes, len(data))
            self.assertEqual(bundle.certificate_blocks, 1)
            self.assertEqual(stat.S_IMODE(bundle.path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(bundle.empty_directory.stat().st_mode), 0o700)
            self.assertEqual(list(bundle.empty_directory.iterdir()), [])
            self.assertNotIn(str(source), json.dumps(bundle.metadata()))

    def test_multiple_certificates_comments_and_crlf(self):
        data = b"# first\r\n" + (root / "root.pem").read_bytes() + b"\n\t# next\n" + (root / "unrelated.pem").read_bytes()
        self.assertEqual(certificate_count(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")), 2)

    def test_empty_foreign_text_and_malformed_pem_are_rejected(self):
        valid = (root / "root.pem").read_bytes()
        for data in (b"", b"# empty\n", b"garbage", b"prefix\n" + valid, valid + b"trailing garbage",
                     b"-----BEGIN CERTIFICATE-----\n?\n-----END CERTIFICATE-----\n",
                     b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n",
                     valid[:-40], valid.replace(b"END CERTIFICATE", b"END PUBLIC KEY"),
                     b"-----BEGIN CERTIFICATE-----\n" * 20000):
            with self.subTest(data_length=len(data)), self.assertRaises(ValueError):
                certificate_count(data)

    def test_certificate_with_private_key_is_rejected_without_payload(self):
        with self.assertRaisesRegex(ValueError, "private-key") as failure:
            certificate_count((root / "root.pem").read_bytes() + (root / "root.key").read_bytes())
        self.assertNotIn("BEGIN", str(failure.exception))

    def test_actual_certificate_count_bound(self):
        data = (root / "root.pem").read_bytes()
        self.assertEqual(certificate_count(data * 256), 256)
        with self.assertRaisesRegex(ValueError, "256-certificate"):
            certificate_count(data * 257)

    def test_nonregular_missing_and_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "link").symlink_to(root / "root.pem")
            os.mkfifo(work / "pipe")
            (work / "large").write_bytes(b"x" * (MAX_CA_BYTES + 1))
            for source in (work / "link", work / "pipe", work / "missing", work, work / "large"):
                with self.subTest(kind=source.name), self.assertRaisesRegex(ValueError, "Cannot read CA bundle"):
                    prepare_ca_bundle(source, work)

    def test_http_target_rejects_ca_option_before_open_or_request(self):
        with tempfile.TemporaryDirectory() as directory, patch("flagsift.web.prepare_ca_bundle") as prepare, patch.object(Runner, "run") as run:
            with self.assertRaisesRegex(ValueError, "requires an HTTPS"):
                WebClient("http://fixture.invalid/", Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "root.pem")
            prepare.assert_not_called()
            run.assert_not_called()

    def test_invalid_bundle_prevents_all_curl_commands(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(Runner, "run") as run:
            source = Path(directory) / "invalid.pem"
            source.write_text("not a certificate")
            with self.assertRaises(ValueError):
                WebClient("https://fixture.invalid/", Report("web", {}, {}), Runner(), Path(directory), ca_bundle=source)
            run.assert_not_called()

    def test_cli_bundle_admission_failure_creates_no_report(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(Runner, "run") as run:
            work = Path(directory)
            with contextlib.redirect_stderr(io.StringIO()) as output:
                code = main(["web", "https://fixture.invalid/", "--ca-bundle", str(work / "missing.pem"), "--out", str(work / "out")])
            self.assertEqual(code, 2)
            self.assertFalse((work / "out").exists())
            self.assertNotIn(str(work), output.getvalue())
            run.assert_not_called()

    def test_ca_option_is_web_only(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            parser().parse_args(["triage", "sample", "--ca-bundle", "ca.pem"])
        self.assertEqual(failure.exception.code, 2)

    def test_ca_read_failure_is_reported_without_snapshot_path(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            report, runner = Report("web", {}, {}), Runner()
            client = WebClient("https://fixture.invalid/", report, runner, work, ca_bundle=root / "root.pem")
            result = CommandResult(["curl"], "failed", returncode=77, stderr=f"error setting CAfile: {client.ca_bundle.path}")
            with patch.object(runner, "version", return_value="fixture"), patch.object(runner, "run", return_value=result):
                response = client.get(client.target)
            self.assertEqual(response.status, "failed")
            self.assertIn("curl exit 77", response.note)
            self.assertIn("<private-workdir>", report.evidence[-1]["stderr"])
            self.assertNotIn(str(work), json.dumps(report.to_dict()))

    def test_unsupported_curl_option_fails_without_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            runner, report = Runner(), Report("web", {}, {})
            client = WebClient("https://fixture.invalid/", report, runner, Path(directory), ca_bundle=root / "root.pem")
            result = CommandResult(["curl"], "failed", returncode=2)
            with patch.object(runner, "version", return_value="fixture"), patch.object(runner, "run", return_value=result) as run:
                response = client.get(client.target)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(response.status, "failed")
            self.assertIn("--no-ca-native", response.note)


@unittest.skipUnless(shutil.which("openssl") and shutil.which("curl"), "curl/OpenSSL required for local HTTPS fixtures")
class CustomCAIntegrationTests(unittest.TestCase):
    def test_signed_https_requires_explicit_trust(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            default = WebClient(url, Report("web", {}, {}), Runner(), Path(directory))
            self.assertEqual(default.get(url).returncode, 60)
            self.assertEqual(server.seen, [])
            custom = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "root.pem")
            response = custom.get(url)
            self.assertEqual((response.status, response.http_status), ("complete", 200))
            self.assertEqual(server.seen, ["/app/"])

    def test_unrelated_ca_is_not_accepted(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "unrelated.pem")
            self.assertEqual(client.get(url).returncode, 60)
            self.assertEqual(server.seen, [])

    def test_hostname_verification_remains_enabled(self):
        with https_server("wrong-host") as (server, url), tempfile.TemporaryDirectory() as directory:
            client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "root.pem")
            response = client.get(url)
            self.assertEqual((response.status, response.returncode), ("failed", 60))
            self.assertEqual(server.seen, [])

    def test_expired_certificate_is_rejected(self):
        with https_server("expired") as (server, url), tempfile.TemporaryDirectory() as directory:
            client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "root.pem")
            self.assertEqual(client.get(url).returncode, 60)
            self.assertEqual(server.seen, [])

    def test_ca_environment_cannot_supply_hidden_trust(self):
        env = {"CURL_CA_BUNDLE": str(root / "root.pem"), "SSL_CERT_FILE": str(root / "root.pem"),
               "SSL_CERT_DIR": str(root)}
        with patch.dict(os.environ, env), https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            for bundle in (None, root / "unrelated.pem"):
                client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=bundle)
                self.assertEqual(client.get(url).returncode, 60)
            self.assertEqual(server.seen, [])

    def test_source_change_does_not_change_redirect_trust(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source = work / "supplied.pem"
            source.write_bytes((root / "root.pem").read_bytes())
            client = WebClient(url, Report("web", {}, {}), Runner(), work, ca_bundle=source)
            source.write_bytes((root / "unrelated.pem").read_bytes())
            response = client.get(url + "redirect")
            self.assertEqual((response.status, response.http_status), ("complete", 200))
            self.assertEqual(server.seen, ["/app/redirect", "/app/"])
            self.assertEqual(len(response.refs), 3)  # trust configuration + two responses

    def test_https_redirect_scope_origin_and_downgrade_guards(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            for path in ("escape", "cross", "downgrade"):
                server.seen.clear()
                client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), ca_bundle=root / "root.pem")
                response = client.get(url + path)
                self.assertEqual(response.status, "skipped")
                self.assertEqual(server.seen, ["/app/" + path])
                self.assertEqual(client.requests, 1)

    def test_https_redirect_respects_request_budget(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            client = WebClient(url, Report("web", {}, {}), Runner(), Path(directory), max_requests=1, ca_bundle=root / "root.pem")
            response = client.get(url + "redirect")
            self.assertEqual(response.status, "skipped")
            self.assertIn("budget", response.note)
            self.assertEqual(server.seen, ["/app/redirect"])

    def test_every_probe_uses_snapshot_and_evidence_links_omit_material(self):
        with https_server() as (server, url), tempfile.TemporaryDirectory() as directory:
            work, report, runner = Path(directory), Report("web", {}, {}), Runner()
            with patch.object(runner, "run", wraps=runner.run) as run:
                collect_web(report, url, runner, work, True, 10, ca_bundle=root / "root.pem")
            self.assertEqual(len(server.seen), 8)
            self.assertTrue(all(check["status"] == "complete" for check in report.checks))
            commands = [call.args[0] for call in run.call_args_list if "--cacert" in call.args[0]]
            self.assertEqual(len(commands), 8)
            paths = {args[args.index("--cacert") + 1] for args in commands}
            self.assertEqual(len(paths), 1)
            for args in commands:
                self.assertEqual(args[:2], ["curl", "--disable"])
                self.assertIn("--no-ca-native", args)
                self.assertEqual(list(Path(args[args.index("--capath") + 1]).iterdir()), [])
                self.assertNotIn("--insecure", args)
                self.assertNotIn("-k", args)
            trust = report.evidence[0]
            self.assertEqual(trust["kind"], "tls_trust_configuration")
            self.assertEqual(trust["bundle"]["sha256"], hashlib.sha256((root / "root.pem").read_bytes()).hexdigest())
            for item in report.evidence[1:]:
                self.assertEqual(item["tls_trust_ref"], trust["id"])
            for check in report.checks:
                self.assertIn(trust["id"], check["evidence_ids"])
                self.assertEqual(len(check["evidence_ids"]), len(set(check["evidence_ids"])))
            report.write(work / "export", 8192)
            for file in (work / "export").rglob("*"):
                if file.is_file():
                    text = file.read_text()
                    for omitted in ("BEGIN CERTIFICATE", "PRIVATE KEY", str(root), str(work), "DB_SECRET_VALUE", "ANOTHER_SECRET_VALUE"):
                        self.assertNotIn(omitted, text)
            self.assertLessEqual((work / "export/context.md").stat().st_size, 8192)

    def test_cli_custom_ca_success_and_strict_failure(self):
        with https_server() as (_, url), tempfile.TemporaryDirectory() as directory:
            for name, expected in (("root", 0), ("unrelated", 1)):
                output = Path(directory) / name
                with contextlib.redirect_stdout(io.StringIO()):
                    code = main(["web", url, "--ca-bundle", str(root / f"{name}.pem"), "--strict", "--out", str(output)])
                self.assertEqual(code, expected)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["target"]["tls"]["mode"], "custom_ca_bundle")
                self.assertEqual(report["checks"][0]["status"], "complete" if expected == 0 else "failed")
