# SPDX-License-Identifier: Apache-2.0
"""Loopback stand-ins for two https hosts, to test how a client treats redirects.

``configured.example`` redirects every request to ``other.example``. Both give
the same reply, the first in the body of its redirect, so a client that follows
the redirect or reads its body gets an answer it could act on.
"""
import http.client
import os
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from unittest.mock import patch

REDIRECTS = (301, 302, 303, 307, 308)


@contextmanager
def redirecting_hosts(reply: bytes):
    """Yields ``status``, to set, and ``received``: (host, method, authorization)."""
    hosts = SimpleNamespace(status=302, received=[])

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            host = self.headers["Host"]
            hosts.received.append((host, self.command, self.headers.get("Authorization")))
            self.send_response(hosts.status if host == "configured.example" else 200)
            if host == "configured.example":
                self.send_header("Location", "https://other.example" + self.path)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_GET = do_POST = _answer

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()

    def https_open(handler, request):
        # Connects to loopback instead of the named host; urllib does the rest.
        def connect(_host, timeout=None):
            return http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=timeout)

        return handler.do_open(connect, request)

    try:
        with patch("urllib.request.HTTPSHandler.https_open", https_open), \
                patch.dict(os.environ, {"no_proxy": "*"}):
            yield hosts
    finally:
        server.shutdown()
        server.server_close()
