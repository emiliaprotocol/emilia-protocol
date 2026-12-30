"""The client against loopback stand-ins for the API's hosts."""

from __future__ import annotations

import http.client
import os
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from emilia_protocol import EPClient, EPError


class _Handler(BaseHTTPRequestHandler):
    server: _Host

    def _answer(self) -> None:
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.received.append(
            (self.command, self.path, self.headers.get("Authorization"))
        )
        body = b'{"decision": "allow", "handshake_id": "hs_1"}'
        self.send_response(self.server.status)
        if self.server.location is not None:
            self.send_header("Location", self.server.location + self.path)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer

    def log_message(self, *args: Any) -> None:
        pass


class _Host(HTTPServer):
    """Records what it is sent; answers as the API, or redirects to ``location``."""

    def __init__(self, status: int = 200, location: Optional[str] = None) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.status = status
        self.location = location
        self.received: List[Tuple[str, str, Optional[str]]] = []


class _LoopbackTestCase(unittest.TestCase):
    def setUp(self) -> None:
        # A proxy configured on this machine must not get the loopback requests.
        self.start(patch.dict(os.environ, {"no_proxy": "*"}))

    def start(self, patcher: Any) -> None:
        patcher.start()
        self.addCleanup(patcher.stop)

    def serve(self, status: int = 200, location: Optional[str] = None) -> _Host:
        host = _Host(status, location)
        threading.Thread(target=host.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(host.server_close)
        self.addCleanup(host.shutdown)
        return host


def _connect_to(hosts: Dict[str, _Host]) -> Callable[..., Any]:
    """Connects to loopback instead of the named host; urllib does the rest."""

    def https_open(
        handler: urllib.request.HTTPSHandler, request: urllib.request.Request
    ) -> Any:
        def connect(name: str, timeout: Any = None) -> http.client.HTTPConnection:
            return http.client.HTTPConnection(
                "127.0.0.1", hosts[name].server_port, timeout=timeout
            )

        return handler.do_open(connect, request)

    return https_open


def _read_and_write(client: EPClient) -> List[Tuple[str, str, Callable[[], Any]]]:
    return [
        ("GET", "/api/handshake/hs_1", lambda: client.get_handshake("hs_1")),
        ("POST", "/api/trust/gate", lambda: client.gate("entity-1", "purchase")),
    ]


class TestProductionHosts(_LoopbackTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.www = self.serve()
        # emiliaprotocol.ai answers every request with a 308 to www.
        bare = self.serve(308, "https://www.emiliaprotocol.ai")
        hosts = {"emiliaprotocol.ai": bare, "www.emiliaprotocol.ai": self.www}
        self.start(patch("urllib.request.HTTPSHandler.https_open", _connect_to(hosts)))

    def test_default_reads_and_writes_reach_the_api_with_the_key(self) -> None:
        # The client refuses redirects, so the default has to be a host that
        # answers without one.
        with patch.dict(os.environ):
            os.environ.pop("EP_BASE_URL", None)
            client = EPClient(api_key="secret", retries=0)
        client.get_handshake("hs_1")
        gate = client.gate("entity-1", "purchase")

        self.assertEqual(gate.decision, "allow")
        self.assertEqual(
            self.www.received,
            [
                ("GET", "/api/handshake/hs_1", "Bearer secret"),
                ("POST", "/api/trust/gate", "Bearer secret"),
            ],
        )

    def test_the_bare_domain_fails_with_the_address_to_use(self) -> None:
        client = EPClient(base_url="https://emiliaprotocol.ai", api_key="secret")
        for method, _path, call in _read_and_write(client):
            with self.subTest(method=method):
                with self.assertRaisesRegex(EPError, "to https://www.emiliaprotocol.ai;"):
                    call()
        self.assertEqual(self.www.received, [])


class TestRedirects(_LoopbackTestCase):
    def test_a_redirect_is_refused_and_its_target_gets_nothing(self) -> None:
        other = self.serve()
        target = "http://localhost:{0}".format(other.server_port)
        for status in (301, 302, 303, 307, 308):
            configured = self.serve(status, target)
            client = EPClient(
                base_url="http://127.0.0.1:{0}".format(configured.server_port),
                api_key="secret",
            )
            for method, path, call in _read_and_write(client):
                with self.subTest(status=status, method=method):
                    configured.received.clear()
                    other.received.clear()
                    with self.assertRaises(EPError) as raised:
                        call()
                    self.assertEqual(other.received, [])
                    # Asked once: a refused redirect is not retried.
                    self.assertEqual(configured.received, [(method, path, "Bearer secret")])
                    self.assertEqual(raised.exception.status, status)
                    self.assertEqual(raised.exception.code, "redirect_refused")
                    self.assertIn(target, str(raised.exception))

        # The target answers and records requests, so its silence above counts.
        EPClient(base_url=target, api_key="other").get_handshake("hs_1")
        self.assertEqual(other.received, [("GET", "/api/handshake/hs_1", "Bearer other")])

    def test_the_error_names_only_the_origin_of_the_target(self) -> None:
        for location, named in (
            ("https://user:pass@other.example:8443/x?token=t", "https://other.example:8443"),
            ("//other.example", "http://other.example"),
            ("/moved", "http://127.0.0.1:{port}"),
            ("http://[not-an-address", "an invalid address"),
            ("mailto:someone@other.example", "an invalid address"),
            (None, "an invalid address"),
        ):
            with self.subTest(location=location):
                port = self.serve(302, location).server_port
                client = EPClient(
                    base_url="http://127.0.0.1:{0}".format(port), api_key="secret"
                )
                with self.assertRaises(EPError) as raised:
                    client.get_handshake("hs_1")
                self.assertEqual(raised.exception.code, "redirect_refused")
                self.assertIn(
                    "redirected to {0};".format(named.format(port=port)),
                    str(raised.exception),
                )


if __name__ == "__main__":
    unittest.main()
