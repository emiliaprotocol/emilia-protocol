"""The client's default settings against stand-ins for the production hosts."""

from __future__ import annotations

import http.client
import os
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from emilia_protocol import EPClient


class _QuietHandler(BaseHTTPRequestHandler):
    def _read_body(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def log_message(self, *args: Any) -> None:
        pass


class _BareDomain(_QuietHandler):
    """Answers every request as emiliaprotocol.ai does: 308 to www."""

    def _redirect(self) -> None:
        self._read_body()
        self.send_response(308)
        self.send_header("Location", "https://www.emiliaprotocol.ai" + self.path)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = _redirect


class _StandInHosts(urllib.request.HTTPSHandler):
    """Connects to loopback instead of the named host; urllib does the rest."""

    def __init__(self, ports: Dict[str, int]) -> None:
        super().__init__()
        self._ports = ports

    def https_open(self, req: urllib.request.Request) -> Any:
        def connect(host: str, timeout: Any = None) -> http.client.HTTPConnection:
            return http.client.HTTPConnection("127.0.0.1", self._ports[host], timeout=timeout)

        return self.do_open(connect, req)


class TestDefaultHost(unittest.TestCase):
    def setUp(self) -> None:
        self.received: List[Tuple[str, str, Optional[str]]] = []
        received = self.received

        class Www(_QuietHandler):
            def _answer(self) -> None:
                self._read_body()
                received.append((self.command, self.path, self.headers.get("Authorization")))
                body = b'{"decision": "allow", "handshake_id": "hs_1"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _StandInHosts(
                {
                    "emiliaprotocol.ai": self._serve(_BareDomain),
                    "www.emiliaprotocol.ai": self._serve(Www),
                }
            ),
        )
        urlopen = patch("urllib.request.urlopen", opener.open)
        urlopen.start()
        self.addCleanup(urlopen.stop)

    def _serve(self, handler: type) -> int:
        server = HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_reads_and_writes_reach_the_api_with_the_key(self) -> None:
        # urllib raises HTTPError 308 for a redirected POST, so the default has
        # to be a host that answers without redirecting.
        with patch.dict(os.environ):
            os.environ.pop("EP_BASE_URL", None)
            client = EPClient(api_key="secret", retries=0)
        client.get_handshake("hs_1")
        gate = client.gate("entity-1", "purchase")

        self.assertEqual(gate.decision, "allow")
        self.assertEqual(
            self.received,
            [
                ("GET", "/api/handshake/hs_1", "Bearer secret"),
                ("POST", "/api/trust/gate", "Bearer secret"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
