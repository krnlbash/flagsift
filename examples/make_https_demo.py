"""Generate disposable certificates, serve loopback HTTPS and save a real report.

Usage: python examples/make_https_demo.py --out runs/https-demo
Requires an installed flagsift package and the OpenSSL/curl command-line tools.
Certificates and private keys stay in a private temporary directory and are
removed on normal exit. The HTTPS server accepts only loopback connections.
"""

import argparse
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from flagsift.cli import main
from flagsift.runner import Runner


class DemoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        fixtures = {
            "/app/": (200, "text/html", b'<title>HTTPS CTF fixture</title><form method="post" action="/app/login"></form><script src="/app/client.js"></script>'),
            "/app/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /app/private\n"),
            "/app/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n"),
            "/app/.env": (200, "text/plain", b"DEMO_MODE=synthetic-value\n"),
        }
        status, content_type, body = fixtures.get(self.path, (404, "text/plain", b"fixture not found\n"))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


class DemoServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exception(), ConnectionResetError):
            super().handle_error(request, client_address)


def run_demo(output: Path) -> int:
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new output directory")
    with tempfile.TemporaryDirectory(prefix="flagsift-https-demo-") as directory:
        root, runner = Path(directory), Runner(timeout=15, max_output=8192)

        def generate(*args):
            result = runner.run(["openssl", *map(str, args)], root)
            if result.status != "complete":
                raise ValueError("Demo certificate generation failed; check the OpenSSL installation")

        generate("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-days", "1", "-subj", "/CN=flagsift disposable demo CA",
                 "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                 "-keyout", root / "ca.key", "-out", root / "ca.pem")
        generate("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                 "-subj", "/CN=localhost", "-keyout", root / "server.key", "-out", root / "server.csr")
        (root / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                      "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n")
        generate("x509", "-req", "-in", root / "server.csr", "-CA", root / "ca.pem", "-CAkey", root / "ca.key",
                 "-set_serial", "2", "-days", "1", "-extfile", root / "leaf.ext", "-out", root / "server.pem")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "server.pem", root / "server.key")
        with DemoServer(("127.0.0.1", 0), DemoHandler) as server:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                return main(["web", f"https://127.0.0.1:{server.server_port}/app/", "--ca-bundle", str(root / "ca.pem"),
                             "--probe-paths", "--strict", "--out", str(output)])
            finally:
                server.shutdown()
                thread.join(timeout=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="New report directory")
    args = parser.parse_args()
    previous = os.umask(0o077)
    try:
        code = run_demo(args.out)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"HTTPS demo: {exc}", file=sys.stderr)
        code = 2
    finally:
        os.umask(previous)
    raise SystemExit(code)
