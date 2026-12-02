"""D3 (v2.2.1) regression — crlf_scanner.scan() end-to-end against a local
loopback server (Python 3.10-3.12).

Pre-2.2.1, scan() crashed on Python 3.12 with
``http.client.InvalidURL: URL can't contain control characters`` because
InvalidURL inherits from http.client.HTTPException, NOT ValueError, so
_send()'s except-clause missed it — and the raw CRLF probe never reached
the wire at all. The fix dispatches raw TCP/TLS requests for
control-character URLs and catches http.client.HTTPException cleanly.

The SSRF hop-0 gate must stay intact: the fixture server listens on
loopback, so the tests explicitly allow the loopback lab via the module
guard (patching tools.safe_http._is_blocked_redirect_target) for the
end-to-end cases, and separately assert the gate still blocks unpatched.
"""
import http.server
import os
import socket
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest  # noqa: E402

from tools import crlf_scanner, safe_http  # noqa: E402

CANARY = crlf_scanner.CANARY
CANARY_HEADER = crlf_scanner.CANARY_HEADER


class _Reflector(http.server.BaseHTTPRequestHandler):
    """Reflects the canary Set-Cookie when the REQUEST carried it — the
    encoded variant arrives inside the request line (path), the raw CRLF
    variant arrives as a real injected header (request smuggling shape)."""

    def do_GET(self):
        reflected = (CANARY in self.requestline) or (CANARY in str(self.headers))
        body = b"ok"
        self.send_response(200)
        if reflected:
            self.send_header(CANARY_HEADER, f"{CANARY}=1")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args, **kwargs):  # silence the test log
        pass


@pytest.fixture
def reflector():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Reflector)
    thread = __import__("threading").Thread(target=server.serve_forever,
                                            daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/base"
    server.shutdown()
    server.server_close()


@pytest.fixture
def allow_loopback_lab(monkeypatch):
    """The loopback fixture server would be blocked by the SSRF hop-0 gate;
    allow it for these end-to-end cases only."""
    monkeypatch.setattr(safe_http, "_is_blocked_redirect_target",
                        lambda hostname: False)


def test_scan_end_to_end_encoded_crlf(reflector, allow_loopback_lab):
    findings = crlf_scanner.scan(reflector, timeout=5)
    assert findings, "no CRLF finding — the probes never reached the server"
    assert all(f.vector == "query" for f in findings)
    assert all(CANARY in f.evidence for f in findings)
    payloads = {f.payload for f in findings}
    assert any("%0d%0a" in p for p in payloads), "encoded CRLF variant missing"
    assert any(p.startswith("\r\n") for p in payloads), (
        "raw CRLF variant missing — the raw-socket dispatch did not run")


def test_raw_crlf_payload_reaches_the_wire(reflector, allow_loopback_lab):
    """The literal \\r\\n payload must produce a real response with the
    injected header reflected (raw-socket dispatch), not an InvalidURL."""
    url = reflector + "/\r\n" + f"{CANARY_HEADER}:{CANARY}=1"
    hdrs = crlf_scanner._send(url, None, 5)
    assert hdrs, "raw CRLF probe got no response"
    assert crlf_scanner.detect_injection(hdrs) is not None, (
        "server did not reflect the raw CRLF-injected header")


def test_send_never_raises_on_dead_target():
    """http.client.InvalidURL / HTTPException (py3.12) must be swallowed
    as 'no usable response' — scan() keeps running and returns []."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]
    url = f"http://127.0.0.1:{dead_port}/x"
    assert crlf_scanner._send(url, None, 2) == {}
    findings = crlf_scanner.scan(url, timeout=2)
    assert findings == []


def test_raw_socket_path_respects_ssrf_hop0_gate():
    """Without the loopback-lab patch, a control-character URL aimed at
    loopback must be blocked BEFORE any socket is opened (fail-closed)."""
    url = f"http://127.0.0.1:9/x\r\n{CANARY_HEADER}:{CANARY}=1"
    assert safe_http.initial_host_blocked(url)
    assert crlf_scanner._raw_request(url, None, 2) == {}
