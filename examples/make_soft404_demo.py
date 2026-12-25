"""Serve synthetic dynamic fallback pages and save a real flagsift report.

Usage: python examples/make_soft404_demo.py --out runs/soft404-demo
The server binds only to loopback. No public target or real secret is involved.
"""

import argparse
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from flagsift.cli import main


class FallbackHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        media = "text/plain"
        if self.path == "/app/":
            media, body = "text/html", b"<title>Dynamic fallback demonstration</title>"
        elif self.path == "/app/robots.txt":
            body = b"User-agent: *\nDisallow: /app/private\n"
        elif self.path.startswith("/app/.git/"):
            # A rotating 40-character identifier resembles a detached Git HEAD.
            body = (secrets.token_hex(20) + "\n").encode()
        else:
            # Every missing path returns assignment-shaped text with HTTP 200.
            body = f"ERROR_PATH={self.path}\nREQUEST_ID={secrets.token_hex(16)}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def run_demo(output: Path) -> int:
    if output.exists() or output.is_symlink():
        raise ValueError("Choose a new output directory")
    with ThreadingHTTPServer(("127.0.0.1", 0), FallbackHandler) as server:
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            return main(["web", f"http://127.0.0.1:{server.server_port}/app/", "--probe-paths",
                         "--strict", "--out", str(output)])
        finally:
            server.shutdown()
            thread.join(timeout=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="New report directory")
    args = parser.parse_args()
    previous = os.umask(0o077)
    try:
        code = run_demo(args.out)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Soft-404 demo: {exc}\n")
    finally:
        os.umask(previous)
    raise SystemExit(code)
