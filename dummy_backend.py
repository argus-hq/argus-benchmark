"""Lightweight multi-threaded HTTP/1.1 dummy backend for WAF benchmarking.

Usage:
  # Pure 200 OK upstream behind a reverse-proxy WAF:
  python dummy_backend.py --host 127.0.0.1 --port 8080

  # Built-in toy mock WAF (returns 403 on naive regex hits) for self-testing run_benchmark.py:
  python dummy_backend.py --host 127.0.0.1 --port 8080 --mock-waf
"""
from __future__ import annotations

import argparse
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_MOCK_WAF_RE = re.compile(
    rb"(?i)(<script|onerror\s*=|onload\s*=|union\s+(all\s+)?select|\.\./|\.\.\\|/etc/passwd|;cat\s|\$\(|jndi:|<!entity)"
)


class DummyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    mock_waf: bool = False

    def log_message(self, format: str, *args) -> None:
        return  # silent for high-throughput benchmarking

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length > 0 else b""
        if self.mock_waf:
            blob = self.path.encode("latin-1", "replace") + b"\n" + body
            for k, v in self.headers.items():
                if k.lower() not in ("host", "content-length", "connection"):
                    blob += b"\n" + k.encode("latin-1", "replace") + b": " + v.encode("latin-1", "replace")
            if _MOCK_WAF_RE.search(blob):
                resp = b"Blocked\n"
                self.send_response(403)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(resp)))
                self.send_header("X-WAF-Block", "mock")
                self.end_headers()
                self.wfile.write(resp)
                return

        resp = b"OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_PATCH = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle


class FastThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().server_bind()


def main() -> None:
    ap = argparse.ArgumentParser(description="Fast HTTP/1.1 dummy backend for WAF benchmarking.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--mock-waf", action="store_true", help="Enable toy regex 403 blocker for testing")
    args = ap.parse_args()

    DummyHandler.mock_waf = args.mock_waf
    srv = FastThreadingHTTPServer((args.host, args.port), DummyHandler)
    mode = "MOCK-WAF (403 on naive regex)" if args.mock_waf else "200 OK upstream"
    print(f"Dummy backend listening on http://{args.host}:{args.port} [{mode}]", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
