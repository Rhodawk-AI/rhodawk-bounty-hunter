"""test_proxy_3plane.py — v2.2.0 3-Plane scope-proxy suite (offline-safe).

Covers the three enforcement planes added in v2.2.0 with ZERO external
network traffic:

  Plane 1b — passive-intel read-only allowlist (Gate 3b) + explicit
             collab hosts (Gate 3c): GET/HEAD allowed with NO X-Bug-Bounty
             stamping, mutations 403 PASSIVE_INTEL_MUTATION_FORBIDDEN,
             manifest exclusions always beat the passive-intel lists.
  Plane 2  — ScopedDNSServer on a live loopback socket (UDP + TCP) with an
             injected mock upstream: in-scope + passive-intel queries
             resolve, out-of-scope/excluded queries REFUSED with ZERO
             upstream calls, poisoned answers (IMDS / RFC1918 / SaaS
             CNAME) scrubbed to REFUSED.
  Plane 3  — ScopedSOCKS5Server on a live loopback socket with a local TCP
             echo origin: in-scope connect allowed + IP-pinned,
             out-of-scope/excluded/IMDS/RFC1918 denied (0x02), CDN edge
             non-web port blocked while the web port stays allowed.
  Ledger   — concurrent multi-plane (http + dns + l4) writes produce ONE
             strictly valid SHA-256 chain; a 1-byte tamper fails.
  Addon    — the child-env builder never falls back to raw os.environ.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from proxy.audit import (  # noqa: E402
    AuditChainWriter,
    verify_audit_chain,
)
from proxy.addon import strict_minimal_env  # noqa: E402
from proxy.config import ProxyConfig, ProxyPolicyOverlay  # noqa: E402
from proxy.policy import ProxyPolicyEngine, ProxyRequestContext  # noqa: E402
from proxy.dns_guard import classify_ip_safety  # noqa: E402
from proxy.dns_server import (  # noqa: E402
    ScopedDNSServer,
    parse_query,
    DnsWireError,
    RCODE_REFUSED,
    RCODE_SERVFAIL,
)
from proxy.socks_server import ScopedSOCKS5Server  # noqa: E402

# RFC 5737 fixture geometry (no real traffic is possible anywhere).
IN_SCOPE_WILD = "*.p3plane.example"
EXCLUDED_HOST = "excluded.p3plane.example"
DOC_IP = "198.51.100.10"
DOC_CIDR = "198.51.100.0/24"
CDN_EDGE_IP = "198.51.100.70"
CDN_EDGE_CIDR = "198.51.100.64/28"


class MockResolver:
    """Deterministic offline resolver — zero external DNS queries."""

    def __init__(self, ips=None, cnames=None):
        self.ips = dict(ips or {})
        self.cnames = dict(cnames or {})

    def resolve_cname(self, name: str):
        return self.cnames.get(name.lower())

    def resolve_ips(self, name: str):
        return list(self.ips.get(name.lower(), []))


# Default mock-resolver entries: passive-intel hosts + the loopback echo
# origin (RFC 5737 documentation IPs — nothing is reachable anywhere).
DEFAULT_MOCK_IPS = {
    "crt.sh": ["198.51.100.80"],
    "api.github.com": ["198.51.100.81"],
    "oob.collab.example": ["198.51.100.90"],
    "api.p3plane.example": [DOC_IP],
    "echo.p3plane.example": ["127.0.0.1"],
}


def _make_engine(tmp_path, overlay=None, ips=None, cnames=None,
                 allow_loopback=False, allow_doc_ranges=True):
    manifest = CompiledScopeManifest(
        program_handle="p3plane-test",
        allow_patterns=[IN_SCOPE_WILD, DOC_CIDR],
        exclude_patterns=[EXCLUDED_HOST],
        mandatory_headers={"X-Bug-Bounty": "p3plane"},
        max_rps=1000.0,
    )
    manifest_path = manifest.save(tmp_path / "compiled_scope.json")
    config = ProxyConfig(manifest_path=manifest_path,
                         audit_log_path=tmp_path / "audit" /
                         "audit_chain.jsonl")
    overlay = overlay or ProxyPolicyOverlay()
    merged_ips = dict(DEFAULT_MOCK_IPS)
    merged_ips.update(ips or {})
    engine = ProxyPolicyEngine(
        config, overlay=overlay, allow_doc_ranges=allow_doc_ranges,
        resolver=MockResolver(merged_ips, cnames))
    if allow_loopback:
        # allow_loopback is a DnsGuard construction flag, not an overlay
        # field: relax it programmatically exactly like the hermetic
        # fixtures do (never via an env var).
        engine.dns_guard.allow_loopback = True
    return engine, manifest, config


# ── Plane 1b: passive-intel allowlist (Gate 3b) ──────────────────────────────

class TestPlane1bPassiveIntel:
    def test_default_preset_active(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        assert "crt.sh" in engine.passive_intel_hosts_all
        assert "api.github.com" in engine.passive_intel_hosts_all
        assert "rdap.arin.net" in engine.passive_intel_hosts_all

    def test_get_head_allowed_without_header_stamping(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "crt.sh", 443, "/?q=x.example",
            headers={"host": "crt.sh"}))
        assert d.allowed, d.reason
        assert d.extra.get("category") == "passive_intel"
        # NO mandatory X-Bug-Bounty stamping on third-party OSINT hosts.
        assert d.inject_headers == {}
        assert d.pinned_ip  # DNSGuard still pinned

    def test_mutations_blocked_403(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            d = engine.evaluate_request(ProxyRequestContext(
                method, "https", "api.github.com", 443, "/x",
                headers={"host": "api.github.com"}))
            assert not d.allowed, (method, d.reason)
            assert d.reason.startswith("PASSIVE_INTEL_MUTATION_FORBIDDEN")
            assert d.status_code == 403
            assert d.extra.get("category") == "passive_intel"

    def test_dns_guard_still_runs_on_passive_intel(self, tmp_path):
        # A passive-intel host whose DNS answer pivots into IMDS fails
        # closed on Gate 3b's DNSGuard leg.
        engine, _m, _c = _make_engine(
            tmp_path,
            ips={"crt.sh": ["169.254.169.254"]})
        d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "crt.sh", 443, "/",
            headers={"host": "crt.sh"}))
        assert not d.allowed
        assert d.reason.startswith("BLOCKED_")

    def test_manifest_exclusion_beats_passive_intel(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", EXCLUDED_HOST, 443, "/",
            headers={"host": EXCLUDED_HOST}))
        assert not d.allowed
        # Gate 1 fired BEFORE Gate 3b could ever consider the host.
        assert d.reason.startswith("EXPLICIT_SCOPE_EXCLUSION")

    def test_disable_switch(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, overlay=ProxyPolicyOverlay(allow_passive_intel=False))
        assert engine.passive_intel_hosts_all == ()
        d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "crt.sh", 443, "/", headers={"host": "crt.sh"}))
        assert not d.allowed
        assert d.reason.startswith("HOST_NOT_IN_ALLOWLIST")

    def test_replacement_preset(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path,
            overlay=ProxyPolicyOverlay(
                replace_passive_intel_hosts=["osint.lab.example"],
                passive_intel_hosts=["extra.lab.example"]))
        assert "crt.sh" not in engine.passive_intel_hosts_all
        assert "osint.lab.example" in engine.passive_intel_hosts_all
        assert "extra.lab.example" in engine.passive_intel_hosts_all


# ── Plane 1b: explicit collab hosts (Gate 3c) ────────────────────────────────

class TestPlane1cCollabHosts:
    def test_collab_only_when_configured(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "oob.collab.example", 443, "/poll",
            headers={"host": "oob.collab.example"}))
        assert not d.allowed
        assert d.reason.startswith("HOST_NOT_IN_ALLOWLIST")

        engine2, _m2, _c2 = _make_engine(
            tmp_path / "cfg2",
            overlay=ProxyPolicyOverlay(collab_hosts=["oob.collab.example"]))
        d2 = engine2.evaluate_request(ProxyRequestContext(
            "GET", "https", "oob.collab.example", 443, "/poll",
            headers={"host": "oob.collab.example"}))
        assert d2.allowed, d2.reason
        assert d2.extra.get("category") == "collab"
        assert d2.inject_headers == {}   # never stamped either

    def test_dns_gate_includes_collab(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, overlay=ProxyPolicyOverlay(
                collab_hosts=["oob.collab.example"]))
        assert engine.is_dns_query_allowed("oob.collab.example")[0] is True
        assert engine.is_dns_query_allowed("nope.collab.example")[0] is False


# ── Plane 2: Scoped DNS forwarder ────────────────────────────────────────────

def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in str(name).rstrip(".").split("."):
        raw = label.encode("ascii", errors="strict")[:63]
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _wire_a_reply(qname: str, ip: str) -> bytes:
    import ipaddress
    name = _encode_name(qname)
    header = struct.pack(">6H", 0x0BAD, 0x8180, 1, 1, 0, 0)
    question = name + struct.pack(">HH", 1, 1)
    answer = name + struct.pack(">HHIH", 1, 1, 60, 4) + \
        ipaddress.IPv4Address(ip).packed
    return header + question + answer


def _wire_cname_reply(qname: str, target: str) -> bytes:
    name = _encode_name(qname)
    target_wire = _encode_name(target)
    header = struct.pack(">6H", 0x0BAD, 0x8180, 1, 1, 0, 0)
    question = name + struct.pack(">HH", 5, 1)
    answer = name + struct.pack(">HHIH", 5, 1, 60, len(target_wire)) + \
        target_wire
    return header + question + answer


class _MockUpstream:
    def __init__(self):
        self.calls = 0

    async def __call__(self, query_bytes: bytes):
        self.calls += 1
        parsed = parse_query(query_bytes)
        qname = parsed["qname"]
        poisoned = {
            "imds-trap.p3plane.example": "169.254.169.254",
            "loop-trap.p3plane.example": "127.0.0.1",
            "priv-trap.p3plane.example": "10.0.0.1",
        }
        if qname in poisoned:
            return _wire_a_reply(qname, poisoned[qname])
        if qname == "saas-trap.p3plane.example":
            return _wire_cname_reply(qname, "trap-host.zendesk.com")
        known = {
            "api.p3plane.example": DOC_IP,
            "crt.sh": "198.51.100.80",
            "api.github.com": "198.51.100.81",
            "oob.collab.example": "198.51.100.90",
        }
        if qname in known:
            return _wire_a_reply(qname, known[qname])
        header = struct.pack(">6H", 0x0BAD, 0x8183, 1, 0, 0, 0)
        return header + _encode_name(qname) + struct.pack(">HH", 1, 1)


def _dns_query_wire(name: str, qtype: int = 1) -> bytes:
    q = _encode_name(name) + struct.pack(">HH", qtype, 1)
    return struct.pack(">6H", 0x1111, 0x0100, 1, 0, 0, 0) + q


class _DNSTestHarness:
    def __init__(self, engine, audit_path):
        self.engine = engine
        self.audit = AuditChainWriter(
            audit_path,
            manifest_sha256=engine.manifest.manifest_sha256)
        self.upstream = _MockUpstream()
        self.server = ScopedDNSServer(
            engine, self.audit, host="127.0.0.1", port=0, upstreams=(),
            upstream_wire=self.upstream)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self._loop = None
        self._started = threading.Event()

    def _run(self):
        asyncio.run(self._serve())

    async def _serve(self):
        self._loop = asyncio.get_running_loop()
        await self.server.start()
        self._started.set()
        await self._stop_evt.wait()
        await self.server.stop()

    def __enter__(self):
        self._stop_evt = asyncio.Event()
        self.thread.start()
        assert self._started.wait(timeout=10), "DNS fixture did not start"
        return self

    def __exit__(self, *exc):
        if self._loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    self._signal_stop(), self._loop).result(timeout=10)
            except RuntimeError:
                pass
        self.thread.join(timeout=10)

    async def _signal_stop(self):
        self._stop_evt.set()

    def query_udp(self, name: str, qtype: int = 1, timeout: float = 3.0):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(_dns_query_wire(name, qtype),
                     ("127.0.0.1", self.server.bound_udp_port))
            data, _ = s.recvfrom(4096)
            return data[3] & 0x0F if len(data) >= 4 else -1
        except (socket.timeout, OSError):
            return None
        finally:
            s.close()

    def query_tcp(self, name: str, qtype: int = 1, timeout: float = 3.0):
        try:
            s = socket.create_connection(
                ("127.0.0.1", self.server.bound_tcp_port), timeout=timeout)
            s.settimeout(timeout)
            q = _dns_query_wire(name, qtype)
            s.sendall(struct.pack(">H", len(q)) + q)
            length_bytes = s.recv(2)
            if len(length_bytes) < 2:
                return None
            length = struct.unpack(">H", length_bytes)[0]
            data = b""
            while len(data) < length:
                chunk = s.recv(length - len(data))
                if not chunk:
                    break
                data += chunk
            s.close()
            return data[3] & 0x0F if len(data) >= 4 else -1
        except (OSError, ValueError):
            return None


class TestPlane2ScopedDNS:
    def test_wire_parse_roundtrip(self):
        parsed = parse_query(_dns_query_wire("api.p3plane.example"))
        assert parsed["qname"] == "api.p3plane.example"
        assert parsed["qtype"] == 1
        with pytest.raises(DnsWireError):
            parse_query(b"\x00" * 8)          # shorter than the header
        with pytest.raises(DnsWireError):
            pkt = bytearray(_dns_query_wire("x.example"))
            pkt[2] |= 0x80                     # QR=1: not a query
            parse_query(bytes(pkt))

    def test_in_scope_and_passive_intel_resolve(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        with _DNSTestHarness(engine, tmp_path / "dns_chain.jsonl") as harness:
            assert harness.query_udp("api.p3plane.example") == 0
            # passive-intel names are resolvable through Plane 2 too
            assert harness.query_udp("crt.sh") == 0
            assert harness.query_tcp("api.p3plane.example") == 0
            assert harness.upstream.calls >= 3

    def test_out_of_scope_refused_with_zero_upstream(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        with _DNSTestHarness(engine, tmp_path / "dns_chain.jsonl") as harness:
            before = harness.upstream.calls
            assert harness.query_udp("secret.evil.invalid") == RCODE_REFUSED
            assert harness.query_udp("excluded.p3plane.example") == \
                RCODE_REFUSED
            assert harness.query_udp("notreal.invalid") == RCODE_REFUSED
            assert harness.upstream.calls == before   # ZERO upstream packets

    def test_poisoned_answers_scrubbed(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        with _DNSTestHarness(engine, tmp_path / "dns_chain.jsonl") as harness:
            before = harness.upstream.calls
            assert harness.query_udp("imds-trap.p3plane.example") == \
                RCODE_REFUSED
            assert harness.query_udp("loop-trap.p3plane.example") == \
                RCODE_REFUSED
            assert harness.query_udp("priv-trap.p3plane.example") == \
                RCODE_REFUSED
            assert harness.query_udp("saas-trap.p3plane.example") == \
                RCODE_REFUSED
            # Every trap DID hit the upstream (that is where the poison
            # came from) — but the runner never received a single byte.
            assert harness.upstream.calls == before + 4

    def test_audit_chain_covers_dns_events(self, tmp_path):
        engine, manifest, _c = _make_engine(tmp_path)
        with _DNSTestHarness(engine, tmp_path / "audit2" / "dns_chain.jsonl") as harness:
            harness.query_udp("api.p3plane.example")
            harness.query_udp("secret.evil.invalid")
        result = verify_audit_chain(tmp_path / "audit2" / "dns_chain.jsonl")
        assert result.valid
        assert result.total_entries >= 2
        lines = [json.loads(line) for line in
                 (tmp_path / "audit2" / "dns_chain.jsonl")
                 .read_text().splitlines() if line.strip()]
        assert any(entry.get("plane") == "dns" and
                   entry.get("action") == "DNS_ALLOW" for entry in lines)
        assert any(entry.get("plane") == "dns" and
                   entry.get("action") == "DNS_BLOCK" for entry in lines)


# ── Plane 3: Scoped SOCKS5 forwarder ─────────────────────────────────────────

class _SOCKSTestHarness:
    def __init__(self, engine, audit_path):
        self.engine = engine
        self.audit = AuditChainWriter(
            audit_path,
            manifest_sha256=engine.manifest.manifest_sha256)
        self.server = ScopedSOCKS5Server(engine, self.audit,
                                         host="127.0.0.1", port=0)
        self.echo_port = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self._loop = None
        self._started = threading.Event()

    def _run(self):
        asyncio.run(self._serve())

    async def _serve(self):
        self._loop = asyncio.get_running_loop()
        await self.server.start()
        echo = await asyncio.start_server(self._echo, "127.0.0.1", 0)
        self.echo_port = echo.sockets[0].getsockname()[1]
        self._echo_server = echo
        self._started.set()
        await self._stop_evt.wait()
        await self.server.stop()
        echo.close()

    @staticmethod
    async def _echo(reader, writer):
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def __enter__(self):
        self._stop_evt = asyncio.Event()
        self.thread.start()
        assert self._started.wait(timeout=10), "SOCKS fixture did not start"
        return self

    def __exit__(self, *exc):
        if self._loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    self._signal_stop(), self._loop).result(timeout=10)
            except RuntimeError:
                pass
        self.thread.join(timeout=10)

    async def _signal_stop(self):
        self._stop_evt.set()

    def connect(self, host, port, atyp=3, timeout=3.0):
        s = socket.create_connection(("127.0.0.1", self.server.bound_port),
                                     timeout=timeout)
        s.settimeout(timeout)
        try:
            s.sendall(b"\x05\x01\x00")
            greet = s.recv(2)
            if len(greet) < 2 or greet[1] != 0x00:
                return 0xFF
            if atyp == 1:
                import ipaddress
                packed = ipaddress.IPv4Address(host).packed
                req = b"\x05\x01\x00\x01" + packed + struct.pack(">H", port)
            elif atyp == 4:
                import ipaddress
                packed = ipaddress.IPv6Address(host.strip("[]")).packed
                req = b"\x05\x01\x00\x04" + packed + struct.pack(">H", port)
            else:
                raw = host.encode("ascii", "strict")
                req = b"\x05\x01\x00\x03" + bytes([len(raw)]) + raw + \
                    struct.pack(">H", port)
            s.sendall(req)
            rep = s.recv(10)
            return rep[1] if len(rep) >= 2 else 0xFF
        finally:
            s.close()


class TestPlane3ScopedSOCKS5:
    def test_in_scope_allowed_and_pinned(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, ips={"api.p3plane.example": [DOC_IP]})
        d = engine.evaluate_l4_connect("api.p3plane.example", 443)
        assert d.allowed, d.reason
        assert d.pinned_ip == DOC_IP
        assert d.extra.get("plane") == "l4"

    def test_oos_imds_rfc1918_excluded_blocked(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, ips={"api.p3plane.example": [DOC_IP]})
        for host, port in (("169.254.169.254", 80), ("203.0.113.5", 443),
                           (EXCLUDED_HOST, 443), ("evil.invalid", 443)):
            d = engine.evaluate_l4_connect(host, port)
            assert not d.allowed, (host, port, d.reason)
        # literal IMDS is caught even before DNS via the allowlist, and the
        # DnsGuard classifies it when in-scope names point at it
        ok, reason = classify_ip_safety("169.254.169.254")
        assert not ok and reason.startswith("BLOCKED_NON_PUBLIC_IP")

    def test_cdn_edge_non_web_port_blocked_web_allowed(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path,
            overlay=ProxyPolicyOverlay(cdn_edge_cidrs=[CDN_EDGE_CIDR]))
        d22 = engine.evaluate_l4_connect(CDN_EDGE_IP, 22)
        assert not d22.allowed
        assert d22.reason == "CDN_NON_WEB_PORT_FORBIDDEN"
        d443 = engine.evaluate_l4_connect(CDN_EDGE_IP, 443)
        assert d443.allowed, d443.reason
        # non-CDN in-scope IPs keep every port (nmap -sT path)
        d8080 = engine.evaluate_l4_connect(DOC_IP, 8080)
        assert d8080.allowed, d8080.reason

    def test_passive_intel_http_only_l4(self, tmp_path):
        engine, _m, _c = _make_engine(tmp_path)
        d = engine.evaluate_l4_connect("crt.sh", 22)
        assert not d.allowed
        assert d.reason.startswith("PASSIVE_INTEL_L4_PORT_FORBIDDEN")
        d443 = engine.evaluate_l4_connect("crt.sh", 443)
        assert d443.allowed

    def test_live_socks5_deny_allow_cycle(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, ips={"api.p3plane.example": [DOC_IP]},
            allow_loopback=True)
        with _SOCKSTestHarness(engine, tmp_path / "socks_chain.jsonl") as harness:
            # denies -> SOCKS5 0x02 (connection not allowed by ruleset)
            assert harness.connect("169.254.169.254", 80, atyp=1) == 0x02
            assert harness.connect("127.0.0.1", 22, atyp=1) == 0x02
            assert harness.connect(EXCLUDED_HOST, 443) == 0x02
            assert harness.connect("evil.invalid", 443) == 0x02
            # allows -> granted AND the relay reaches the loopback echo
            granted = harness.connect("echo.p3plane.example",
                                      harness.echo_port)
            assert granted == 0x00, hex(granted)

    def test_socks_audit_l4_entries(self, tmp_path):
        engine, _m, _c = _make_engine(
            tmp_path, ips={"api.p3plane.example": [DOC_IP]},
            allow_loopback=True)
        with _SOCKSTestHarness(engine, tmp_path / "audit3" / "socks_chain.jsonl") as harness:
            harness.connect("169.254.169.254", 80, atyp=1)
            harness.connect("echo.p3plane.example", harness.echo_port)
        result = verify_audit_chain(tmp_path / "audit3" / "socks_chain.jsonl")
        assert result.valid
        lines = [json.loads(line) for line in
                 (tmp_path / "audit3" / "socks_chain.jsonl")
                 .read_text().splitlines() if line.strip()]
        assert any(e.get("plane") == "l4" and e.get("action") == "L4_BLOCK"
                   for e in lines)
        assert any(e.get("plane") == "l4" and e.get("action") == "L4_ALLOW"
                   for e in lines)


# ── Unified multi-process audit ledger ───────────────────────────────────────

class TestUnifiedAuditLedger:
    def test_concurrent_multi_plane_writes_form_one_chain(self, tmp_path):
        log = tmp_path / "unified" / "audit_chain.jsonl"
        writer = AuditChainWriter(log, manifest_sha256="ab" * 32)
        writer.boot()

        def worker(plane, action, n):
            for i in range(n):
                writer.write("ALLOW" if i % 2 else "BLOCK",
                             f"{plane}-{i}", plane=plane, action=action,
                             host=f"{plane}.example", port=1)

        threads = [threading.Thread(target=worker, args=("http", "HTTP_T", 40)),
                   threading.Thread(target=worker, args=("dns", "DNS_T", 40)),
                   threading.Thread(target=worker, args=("l4", "L4_T", 40))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        result = verify_audit_chain(log)
        assert result.valid, result.error
        assert result.total_entries == 1 + 120   # boot + 3 x 40
        planes = {json.loads(line).get("plane") for line in
                  log.read_text().splitlines() if line.strip()}
        assert planes == {"http", "dns", "l4"}

    def test_cross_writer_reconciliation_never_forks(self, tmp_path):
        log = tmp_path / "recon" / "audit_chain.jsonl"
        w1 = AuditChainWriter(log, manifest_sha256="cd" * 32)
        w1.write("ALLOW", "w1-first", plane="http")
        w2 = AuditChainWriter(log, manifest_sha256="cd" * 32)
        w2.write("BLOCK", "w2", plane="dns", action="DNS_BLOCK")
        entry = w1.write("ALLOW", "w1-after", plane="l4", action="L4_ALLOW")
        result = verify_audit_chain(log)
        assert result.valid
        assert entry["curr_hash"] == result.tip_hash

    def test_one_byte_tamper_detected(self, tmp_path):
        log = tmp_path / "tamper" / "audit_chain.jsonl"
        writer = AuditChainWriter(log, manifest_sha256="ef" * 32)
        writer.write("ALLOW", "intact", plane="dns", action="DNS_ALLOW")
        writer.write("BLOCK", "intact2", plane="l4", action="L4_BLOCK")
        assert verify_audit_chain(log).valid
        text = log.read_text().replace("intact2", "intactX")
        log.write_text(text)
        result = verify_audit_chain(log)
        assert not result.valid
        assert result.failed_line is not None

    def test_legacy_chains_without_plane_still_verify(self, tmp_path):
        # Simulate a PRE-2.2.0 ledger byte-for-byte: no "plane" field. The
        # unified verifier must treat absent plane as "http" (backward
        # compatible) — writing one requires the historical entry format.
        from proxy.audit import AUDIT_GENESIS_HASH, compute_entry_hash
        log = tmp_path / "legacy" / "audit_chain.jsonl"
        entry = {
            "seq": 1, "ts": 1.0, "manifest_sha256": "12" * 32,
            "program_handle": "legacy", "decision": "ALLOW",
            "reason": "pre-2.2.0 entry", "client_ip": "", "method": "GET",
            "scheme": "https", "host": "old.example", "port": 443,
            "path": "/", "pinned_ip": None, "extra": {"k": 1},
            "prev_hash": AUDIT_GENESIS_HASH,
        }
        entry["curr_hash"] = compute_entry_hash(entry)
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(json.dumps(entry, sort_keys=True,
                                  separators=(",", ":")) + "\n",
                       encoding="utf-8")
        result = verify_audit_chain(log)
        assert result.valid
        assert json.loads(log.read_text().splitlines()[0])["decision"] == \
            "ALLOW"


# ── addon.py fail-closed child env ───────────────────────────────────────────

class TestFailClosedChildEnv:
    def test_strict_minimal_env_never_carries_secrets(self, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
        monkeypatch.setenv("NVIDIA_API_KEY", "nv-secret")
        monkeypatch.setenv("H1_API_TOKEN", "h1-secret")
        monkeypatch.setenv("GITHUB_PAT", "ghp-secret")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
        monkeypatch.setenv("RHODAWK_PROXY_PORT", "8080")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", "/tmp/m.json")
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        env = strict_minimal_env({"RHODAWK_PROXY_AUDIT_LOG": "/tmp/a.jsonl"})
        for secret in ("OPENAI_API_KEY", "NVIDIA_API_KEY", "H1_API_TOKEN",
                       "GITHUB_PAT", "AWS_SECRET_ACCESS_KEY"):
            assert secret not in env
        assert env["RHODAWK_PROXY_PORT"] == "8080"
        assert env["RHODAWK_PROXY_AUDIT_LOG"] == "/tmp/a.jsonl"
        assert env["PATH"] == "/usr/bin:/bin"
        base = {"PATH", "HOME", "LANG", "TZ", "TMPDIR", "SHELL", "TERM"}
        assert all(k.startswith("RHODAWK_") or k in base for k in env)
        assert env["RHODAWK_PROXY_PORT"] == "8080"

    def test_source_no_raw_environ_fallback(self):
        source = (RHODAWK_DIR / "proxy" / "addon.py").read_text(
            encoding="utf-8")
        assert "os.environ.copy()" not in source.split(
            "def run_local_proxy")[1].split("return subprocess.call")[0]
        assert "strict_minimal_env(overrides)" in source
