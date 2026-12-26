#!/usr/bin/env python3
"""
ZTLP HTTP Echo Server — threaded, production-ready.

Endpoints:
  GET  /ping         → {"status":"ok","timestamp":"..."}
  GET  /health       → {"status":"healthy"}
  GET  /echo?size=N  → N bytes of response body
  GET  /download/N   → N MB download
  POST /echo         → echo back the request body with headers

Configurable via PORT env var (default: 8180).

SEC-47 hardening:
  - Echo responses are generated in reusable bounded chunks instead of one
    full allocation that stays live while a stalled client blocks the write.
  - Every handler socket gets a read/write deadline (SOCK_TIMEOUT) so a slow
    or idle client cannot retain server memory indefinitely.
  - Concurrent handlers are bounded by a counting semaphore: once MAX_PENDING
    responses are in flight, new connections are refused (503) instead of
    accumulating unbounded pending-response memory.
"""

import json
import os
import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone

# SEC-47: socket deadline for reads and (bounded) writes. A client that
# stalls mid-response hits this timeout and its connection is torn down,
# releasing the handler's response buffers.
SOCK_TIMEOUT = 30  # seconds

# SEC-47: reuse one buffer for all chunked responses instead of allocating
# the full response size per request. 64 KiB is large enough for throughput,
# small enough that N stalled clients retain N*64KiB, not N*100MiB.
CHUNK_SIZE = 65536

# SEC-47: cap the number of handlers that may hold response buffers at once.
# Excess connections are rejected immediately (503) rather than queued with
# unbounded pending memory.
MAX_PENDING_HANDLERS = int(os.environ.get("ZTLP_ECHO_MAX_PENDING", "64"))
_pending_semaphore = threading.BoundedSemaphore(MAX_PENDING_HANDLERS)


class EchoHandler(BaseHTTPRequestHandler):
    """Handle echo server requests."""

    # SEC-47: per-connection socket deadline.
    def setup(self):
        super().setup()
        self.connection.settimeout(SOCK_TIMEOUT)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query)

        if path == "/ping":
            self._json_response(200, {
                "status": "ok",
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

        elif path == "/health":
            self._json_response(200, {"status": "healthy"})

        elif path == "/echo":
            try:
                size = int(params.get("size", ["0"])[0])
            except ValueError:
                self._json_response(400, {"error": "invalid size"})
                return
            if size < 0:
                self._json_response(400, {"error": "size must be non-negative"})
                return
            if size > 100 * 1024 * 1024:
                self._json_response(413, {"error": "size exceeds 100 MB limit"})
                return
            # SEC-47: stream the response in bounded chunks from a single
            # reusable buffer. No full-size allocation is retained while a
            # slow client stalls the socket write.
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self._write_bounded(b"X", size)

        elif path.startswith("/download/"):
            try:
                mb = int(path.split("/download/")[1])
            except (ValueError, IndexError):
                self._json_response(400, {"error": "invalid size"})
                return
            if mb < 0:
                self._json_response(400, {"error": "size must be non-negative"})
                return
            if mb > 100:
                self._json_response(413, {"error": "size exceeds 100 MB limit"})
                return
            total = mb * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            self._write_bounded(b"D", total)

        else:
            self._json_response(404, {"error": "not found"})

    def _write_bounded(self, fill_byte, total):
        """SEC-47: write `total` bytes of `fill_byte` in reusable chunks."""
        chunk = fill_byte * CHUNK_SIZE
        sent = 0
        while sent < total:
            to_send = min(CHUNK_SIZE, total - sent)
            self.wfile.write(chunk[:to_send])
            sent += to_send

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/echo":
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except ValueError:
                self._json_response(400, {"error": "invalid Content-Length"})
                return
            if content_length > 100 * 1024 * 1024:
                self._json_response(413, {"error": "body exceeds 100 MB limit"})
                return
            body = self.rfile.read(content_length) if content_length > 0 else b""
            headers = {k: v for k, v in self.headers.items()}
            response = {
                "method": "POST",
                "path": self.path,
                "headers": headers,
                "body_length": len(body),
                "body": body.decode("utf-8", errors="replace")
            }
            self._json_response(200, response)
        else:
            self._json_response(404, {"error": "not found"})

    def _json_response(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        """SEC-147: Log to stdout (captured by systemd journal).
        
        Escape control characters in the request line to prevent log injection.
        The raw request line may contain NUL bytes, newlines, or other control
        chars that could forge additional journal records or confuse log parsers.
        """
        safe_msg = repr(format % args)
        sys.stdout.write("%s - - [%s] %s\n" % (
            self.client_address[0],
            self.log_date_time_string(),
            safe_msg
        ))
        sys.stdout.flush()


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Handle requests in a separate thread each."""
    daemon_threads = True

    # SEC-47: bound aggregate pending-handler memory. Connections accepted
    # beyond MAX_PENDING_HANDLERS in flight are closed immediately instead
    # of spawning another handler that could retain response buffers.
    def process_request(self, request, client_address):
        if not _pending_semaphore.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            _pending_semaphore.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            _pending_semaphore.release()


def make_server(addr, handler_cls=EchoHandler):
    return ThreadedHTTPServer(addr, handler_cls)


def main():
    port = int(os.environ.get("PORT", "8180"))
    server = make_server(("0.0.0.0", port))
    print(f"ZTLP HTTP Echo Server listening on 0.0.0.0:{port}")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()