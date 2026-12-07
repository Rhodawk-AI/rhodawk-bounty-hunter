"""v2.2.2 enclave allow-path & audit-integrity hotfix — regression suite.

Covers every P0/P1/P2 defect confirmed by the two live Docker E2E audits,
all deterministic and offline (loopback asyncio only, RFC 2606/5737 fixtures).
Dependency-free by design: the async plane tests use plain asyncio.run (CI's
requirements-dev.txt carries no pytest-asyncio) and the mitmproxy-dependent
addon tests stub mitmproxy.http so they EXECUTE even without the [proxy]
extra (where MITMPROXY_AVAILABLE=False would silently no-op every handler).

  P0-1  SOCKS5 relay: real ScopedSOCKS5Server + real loopback HTTP upstream,
        full request/response round-trip through CONNECT (the old relay
        pumped a StreamWriter as a reader and died on the first allowed
        session); out-of-scope CONNECT still refused with L4_BLOCK.
  P0-2  addon._ctx_from_flow resolves the LOGICAL host when req.host was
        pinned to an IP by server_connect; genuine domain fronting and
        explicit client Host:<ip> smuggling still fail closed.
  P1-1  mitmdump resolved from the active venv/pipx bin dir (not just PATH);
        supervisor.main exits 1 with ONE actionable line when it is missing;
        --dns-port/--socks-port + RHODAWK_PROXY_*_PORT plane overrides.
  P1-2  fusion: 0 live hosts AND 0 urls => EMPTY_SURFACE tool_health row +
        status DEGRADED (never a false green); wildcard allow-pattern echo
        lines are ignored, not quarantined as OOS.
  P1-3  `rhodawk report` gate rejection prints an honest blocked message and
        exits 1 (never "[+] Report written." + exit 0).
  P1-4  ::ffff:127.0.0.1 / mapped-IPv6 classification is interpreter-
        independent (Python 3.10–3.12.3 vs 3.12.4+).
  P2    $RHODAWK_CONFIG_FILE parity, Python-side SCOPE_BLOCK audit.jsonl
        records, scope-compiler stderr failure line.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import stat
import sys
import types
from pathlib import Path

import pytest

from rhodawk import engine as rhodawk_engine
from rhodawk.proxy import addon as proxy_addon
from rhodawk.proxy import supervisor as proxy_supervisor
from rhodawk.proxy.addon import ScopeEnforcementAddon
from rhodawk.proxy.audit import AuditChainWriter
from rhodawk.proxy.chaos_egress_test import (
    EXCLUDED_HOST_A,
    _build_hermetic_engine,
)
from rhodawk.proxy.dns_guard import classify_ip_safety
from rhodawk.proxy.socks_server import (
    REP_GRANTED,
    REP_NOT_ALLOWED,
    ScopedSOCKS5Server,
)
from rhodawk.tools import recon_fusion as rf


# ── P0-1: Plane 3 SOCKS5 relay ──────────────────────────────────────────────


class _AllowAllL4:
    """Duck-typed L4 authority: every CONNECT allowed, no pin override."""

    def evaluate_l4_connect(self, host, port, client_ip=""):
        return types.SimpleNamespace(allowed=True, reason="TEST_ALLOW",
                                     pinned_ip=None, extra={})


def _audit_writer(tmp_path: Path) -> AuditChainWriter:
    return AuditChainWriter(tmp_path / "audit.jsonl",
                            manifest_sha256="a" * 64,
                            program_handle="v222-test", fsync=False)


def test_socks5_allowed_connect_relays_http_end_to_end(tmp_path):
    """The mandatory live regression: a REAL loopback HTTP upstream + a REAL
    ScopedSOCKS5Server. The old relay assigned client_writer (a StreamWriter,
    no .read()) as the client->upstream pump source, so the first allowed
    session died with AttributeError -> Broken pipe before any payload moved.
    The full response body must now come back intact. Plain pytest +
    asyncio.run (no pytest-asyncio plugin needed in CI/dev)."""
    async def _scenario(tmp_path):
        served = asyncio.Event()

        async def _upstream_handler(reader, writer):
            await reader.read(65536)                 # the HTTP request
            writer.write(b"HTTP/1.0 200 OK\r\n"
                         b"Content-Type: text/plain\r\n"
                         b"Content-Length: 12\r\n"
                         b"\r\n"
                         b"hello-relay!")
            await writer.drain()
            served.set()
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        upstream = await asyncio.start_server(_upstream_handler,
                                              "127.0.0.1", 0)
        up_port = upstream.sockets[0].getsockname()[1]
        srv = ScopedSOCKS5Server(_AllowAllL4(), _audit_writer(tmp_path),
                                 host="127.0.0.1", port=0,
                                 connect_timeout=5.0, idle_timeout=10.0)
        await srv.start()
        try:
            c_reader, c_writer = await asyncio.open_connection(
                "127.0.0.1", srv.bound_port)
            # RFC 1928 greeting (NOAUTH) + CONNECT 127.0.0.1:<up_port>
            c_writer.write(b"\x05\x01\x00")
            await c_writer.drain()
            assert await c_reader.readexactly(2) == b"\x05\x00"
            c_writer.write(b"\x05\x01\x00\x01" + bytes([127, 0, 0, 1])
                           + up_port.to_bytes(2, "big"))
            await c_writer.drain()
            reply = await c_reader.readexactly(4)
            assert reply[0] == 0x05 and reply[1] == REP_GRANTED
            await c_reader.readexactly(6)            # BND.ADDR + BND.PORT
            # The actual HTTP request payload through the tunnel.
            c_writer.write(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            await c_writer.drain()
            body = await asyncio.wait_for(c_reader.read(-1), timeout=10)
            assert b"200 OK" in body, body
            assert b"hello-relay!" in body, \
                "response body truncated by the relay"
            assert srv.stats["allowed"] == 1
            assert srv.stats["relay_fail"] == 0
            assert srv.stats["denied"] == 0
            c_writer.close()
        finally:
            await srv.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_scenario(tmp_path))


def test_socks5_out_of_scope_connect_refused_with_l4_block(tmp_path):
    """Zero-leakage invariant: the relay fix must not soften the deny path —
    an excluded target is refused pre-connect with REP 0x02 and an L4_BLOCK
    audit row."""
    async def _scenario(tmp_path):
        engine, _manifest, _config, tmp = _build_hermetic_engine()
        audit = AuditChainWriter(
            Path(tmp) / "audit-l4.jsonl",
            manifest_sha256=engine.manifest.manifest_sha256,
            program_handle=engine.manifest.program_handle, fsync=False)
        srv = ScopedSOCKS5Server(engine, audit, host="127.0.0.1", port=0)
        await srv.start()
        try:
            c_reader, c_writer = await asyncio.open_connection(
                "127.0.0.1", srv.bound_port)
            c_writer.write(b"\x05\x01\x00")
            await c_writer.drain()
            assert await c_reader.readexactly(2) == b"\x05\x00"
            host_bytes = EXCLUDED_HOST_A.encode("ascii")
            c_writer.write(b"\x05\x01\x00\x03" + bytes([len(host_bytes)])
                           + host_bytes + (80).to_bytes(2, "big"))
            await c_writer.drain()
            reply = await c_reader.readexactly(4)
            assert reply[1] == REP_NOT_ALLOWED       # 0x02 ruleset refusal
            assert srv.stats["denied"] == 1
            assert srv.stats["allowed"] == 0
            c_writer.close()
        finally:
            await srv.stop()
        return tmp

    tmp = asyncio.run(_scenario(tmp_path))
    ledger = (Path(tmp) / "audit-l4.jsonl").read_text(encoding="utf-8")
    assert '"action":"L4_BLOCK"' in ledger
    assert "EXPLICIT_SCOPE_EXCLUSION" in ledger


# ── P0-2: Plane 1 in-scope HTTPS (pinned-IP SNI false positive) ─────────────


class _FakeRequest:
    def __init__(self, host, pretty_host, headers, port=443, path="/"):
        self.host = host
        self.pretty_host = pretty_host
        self.headers = headers
        self.port = port
        self.path = path
        self.method = "GET"
        self.scheme = "https"
        self.pretty_url = f"https://{pretty_host}{path}"


class _FakeConn:
    def __init__(self, sni):
        self.sni = sni
        self.peername = ("127.0.0.1", 55555)


class _FakeFlow:
    def __init__(self, request, sni):
        self.request = request
        self.client_conn = _FakeConn(sni)
        self.server_conn = _FakeConn(sni)
        self.metadata = {}
        self.response = None


_PINNED = "198.51.100.10"          # inside the manifest allow CIDR
_LOGICAL = "app.inscope.example"
_HEADERS = {"host": _LOGICAL, "x-bug-bounty": "chaos-local"}


def _bare_addon() -> ScopeEnforcementAddon:
    """Instance without __init__ (no audit boot) — _ctx_from_flow only uses
    self._client_ip."""
    return ScopeEnforcementAddon.__new__(ScopeEnforcementAddon)


class TestCtxHostResolutionP0P2:
    def test_pinned_ip_resolves_to_logical_host(self):
        flow = _FakeFlow(_FakeRequest(_PINNED, _LOGICAL, dict(_HEADERS)),
                         sni=_LOGICAL)
        ctx = _bare_addon()._ctx_from_flow(flow)
        assert ctx.host == _LOGICAL
        assert ctx.sni_host == _LOGICAL

    def test_client_sent_ip_host_is_kept(self):
        """A client that EXPLICITLY sent `Host: <ip>` keeps the IP as the
        policy target (pretty_host == the same IP) — fail closed."""
        flow = _FakeFlow(_FakeRequest(_PINNED, _PINNED,
                                      {"host": _PINNED,
                                       "x-bug-bounty": "chaos-local"}),
                         sni=_LOGICAL)
        ctx = _bare_addon()._ctx_from_flow(flow)
        assert ctx.host == _PINNED

    def test_plain_hostname_untouched(self):
        flow = _FakeFlow(_FakeRequest(_LOGICAL, _LOGICAL, dict(_HEADERS)),
                         sni=_LOGICAL)
        ctx = _bare_addon()._ctx_from_flow(flow)
        assert ctx.host == _LOGICAL


class _StubMitmResponse:
    """Minimal mitmproxy.http.Response stand-in for the synthetic 403s."""

    def __init__(self, status_code, content):
        self.status_code = status_code
        self.content = content
        self.headers = {}


class _StubMitmHTTP:
    @staticmethod
    def make(status_code, body, headers=None):
        return _StubMitmResponse(status_code, body)


class TestAddonRequestGateP0P2:
    """Full addon.request() over the hermetic engine: the pinned-connection
    shape must be ALLOWED; both fronting shapes still BLOCKED."""

    @pytest.fixture()
    def addon(self, tmp_path, monkeypatch):
        """ScopeEnforcementAddon over the hermetic engine, WITH a stubbed
        mitmproxy.http module: CI and a bare dev venv run pytest WITHOUT the
        [proxy] extra, where MITMPROXY_AVAILABLE=False would silently no-op
        the flow handlers (the entire suite would pass vacuously). The stub
        covers the only mitmproxy API the blocked path uses
        (http.Response.make), so the P0-2 gate tests actually EXECUTE
        everywhere."""
        engine, _manifest, config, _tmp = _build_hermetic_engine()
        stub_pkg = types.ModuleType("mitmproxy")
        stub_http = types.ModuleType("mitmproxy.http")
        stub_http.Response = _StubMitmHTTP
        stub_pkg.http = stub_http
        monkeypatch.setitem(sys.modules, "mitmproxy", stub_pkg)
        monkeypatch.setitem(sys.modules, "mitmproxy.http", stub_http)
        monkeypatch.setattr(proxy_addon, "MITMPROXY_AVAILABLE", True)
        return ScopeEnforcementAddon(config=config, engine=engine)

    def test_pinned_connection_allowed(self, addon):
        flow = _FakeFlow(_FakeRequest(_PINNED, _LOGICAL, dict(_HEADERS)),
                         sni=_LOGICAL)
        addon.request(flow)
        assert flow.response is None, "pinned in-scope HTTPS must NOT be blocked"
        assert flow.metadata.get("rhodawk_orig_host") == _LOGICAL

    def test_domain_fronting_host_vs_sni_blocked(self, addon):
        flow = _FakeFlow(
            _FakeRequest("evil.example.org", "evil.example.org",
                         {"host": "evil.example.org",
                          "x-bug-bounty": "chaos-local"}),
            sni=_LOGICAL)
        addon.request(flow)
        assert flow.response is not None
        assert flow.response.status_code == 403
        assert b"SNI_HOST_MISMATCH" in flow.response.content

    def test_raw_ip_host_with_mismatched_sni_blocked(self, addon):
        flow = _FakeFlow(_FakeRequest(_PINNED, _PINNED,
                                      {"host": _PINNED,
                                       "x-bug-bounty": "chaos-local"}),
                         sni=_LOGICAL)
        addon.request(flow)
        assert flow.response is not None
        assert flow.response.status_code == 403
        assert b"SNI_HOST_MISMATCH" in flow.response.content


# ── P1-1: mitmdump resolution + plane port overrides ────────────────────────


class TestMitmdumpResolution:
    def test_active_interpreter_bindir_wins(self, tmp_path, monkeypatch):
        bindir = tmp_path / "bin"
        bindir.mkdir()
        fake = bindir / "mitmdump"
        fake.write_text("#!/bin/sh\n", encoding="utf-8")
        fake.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(bindir / "python"))
        monkeypatch.setattr(shutil, "which", lambda _n: "/path/mitmdump")
        assert proxy_addon.resolve_mitmdump() == str(fake)

    def test_falls_back_to_path(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
        monkeypatch.setattr(shutil, "which", lambda _n: "/usr/bin/mitmdump")
        assert proxy_addon.resolve_mitmdump() == "/usr/bin/mitmdump"

    def test_missing_binary_returns_none(self, tmp_path, monkeypatch):
        monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
        monkeypatch.setattr(shutil, "which", lambda _n: None)
        assert proxy_addon.resolve_mitmdump() is None

    def test_supervisor_missing_binary_clean_exit_1(self, tmp_path,
                                                    monkeypatch, capsys):
        from rhodawk.contracts.scope import CompiledScopeManifest
        manifest = CompiledScopeManifest(
            program_handle="acme",
            allow_patterns=["*.inscope.example"],
            exclude_patterns=[],
            mandatory_headers={},
            max_rps=5.0,
        )
        mpath = manifest.save(tmp_path / "compiled_scope.json")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(mpath))
        monkeypatch.setattr(proxy_supervisor, "resolve_mitmdump",
                            lambda: None)
        rc = proxy_supervisor.main([])
        assert rc == 1, "missing mitmdump must exit 1 (clean, non-traceback)"
        err = capsys.readouterr().err
        assert "mitmdump not found" in err
        assert "pipx install" in err            # the actionable fix line
        assert "Traceback" not in err


class TestPlanePortOverrides:
    def test_cli_flag_beats_env_and_default(self, monkeypatch):
        monkeypatch.setenv("RHODAWK_PROXY_DNS_PORT", "5353")
        assert rhodawk_engine._resolve_plane_port(
            0, "RHODAWK_PROXY_DNS_PORT", 53) == 5353
        assert rhodawk_engine._resolve_plane_port(
            9999, "RHODAWK_PROXY_DNS_PORT", 53) == 9999

    def test_env_used_when_no_flag(self, monkeypatch):
        monkeypatch.setenv("RHODAWK_PROXY_SOCKS_PORT", "2090")
        assert rhodawk_engine._resolve_plane_port(
            0, "RHODAWK_PROXY_SOCKS_PORT", 1080) == 2090

    def test_default_without_flag_or_env(self, monkeypatch):
        monkeypatch.delenv("RHODAWK_PROXY_DNS_PORT", raising=False)
        assert rhodawk_engine._resolve_plane_port(
            0, "RHODAWK_PROXY_DNS_PORT", 53) == 53

    def test_invalid_env_port_exits_2(self, monkeypatch):
        monkeypatch.setenv("RHODAWK_PROXY_SOCKS_PORT", "not-a-port")
        with pytest.raises(SystemExit) as exc:
            rhodawk_engine._resolve_plane_port(
                0, "RHODAWK_PROXY_SOCKS_PORT", 1080)
        assert exc.value.code == 2


# ── P1-2: fusion empty-surface + wildcard quarantine ────────────────────────


class TestEmptySurfaceDegraded:
    def test_candidates_but_zero_surface_degrades(self, tmp_path,
                                                  monkeypatch):
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = tmp_path / "recon"
        (recon_dir / "subdomains").mkdir(parents=True)
        (recon_dir / "subdomains" / "all.txt").write_text(
            "app.lab.test\nwww.lab.test\n", encoding="utf-8")
        rf.main(["fuse", "--recon-dir", str(recon_dir),
                 "--target", "t.example.com"])
        truth = json.loads(
            (recon_dir / "recon_truth.json").read_text(encoding="utf-8"))
        assert truth["status"] == rf.STATUS_DEGRADED
        rows = [h for h in truth["tool_health"]
                if h.get("capability_id") == "EMPTY_SURFACE"]
        assert rows, "vacuous run must carry an explicit EMPTY_SURFACE row"
        assert rows[0]["status"] == "EMPTY_SURFACE"
        assert truth["counts"]["live_hosts"] == 0
        assert truth["counts"]["unique_urls"] == 0

    def test_no_candidates_stays_ok(self, tmp_path, monkeypatch):
        """Backwards-compat contract (v2.2.1 B7): an empty/missing-input run
        with no enumerated candidates is NOT degraded."""
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = tmp_path / "recon"
        recon_dir.mkdir()
        rf.main(["fuse", "--recon-dir", str(recon_dir),
                 "--target", "t.example.com"])
        truth = json.loads(
            (recon_dir / "recon_truth.json").read_text(encoding="utf-8"))
        assert truth["status"] == rf.STATUS_OK
        assert not [h for h in truth["tool_health"]
                    if h.get("capability_id") == "EMPTY_SURFACE"]


class TestWildcardEchoNotQuarantined:
    def test_wildcard_pattern_ignored_oos_still_quarantined(self, tmp_path):
        rtw = tmp_path / "rtw"
        (rtw / "subdomains").mkdir(parents=True)
        (rtw / "subdomains" / "subdomains.txt").write_text(
            "*.example.com\noos.example.org\n", encoding="utf-8")

        class _BlockAll:
            def explain(self, probe):
                return {"in_scope": False}

        ingested = rf.ingest_reconftw_dir(rtw, _BlockAll(),
                                          target="example.com")
        quarantined_values = [q["value"] for q in ingested["quarantined"]]
        assert "oos.example.org" in quarantined_values
        assert not any("*.example.com" in v for v in quarantined_values), \
            "the target's own allow-pattern echo must never be quarantined"
        assert "*.example.com" not in ingested["subdomains"]
        assert ingested["stats"]["lines_wildcard_echo"] == 1

    def test_rtw_empty_surface_degrades(self, tmp_path):
        rtw = tmp_path / "rtw"
        (rtw / "subdomains").mkdir(parents=True)
        (rtw / "subdomains" / "subdomains.txt").write_text(
            "a.example.com\n", encoding="utf-8")
        home = tmp_path / "home"
        truth, _delta = rf.fuse_reconftw_outputs(
            rtw, "example.com", scope_checker=None, home=home, quiet=True)
        assert truth["status"] == rf.STATUS_DEGRADED
        # counts["live_hosts"] stays len(hosts) (enumerated names — internal
        # contract with test_recon_fusion_rtw.py); the degrade is driven by
        # LIVE-PROBE evidence: no probed host carried a status/title/tech.
        assert all(h["status_code"] is None and not h["title"] and not h["tech"]
                   for h in truth["hosts"])
        assert truth["counts"]["unique_urls"] == 0
        assert [h for h in truth["tool_health"]
                if h.get("capability_id") == "EMPTY_SURFACE"]


# ── P1-3: honest report-gate exit ───────────────────────────────────────────


class _FakeBrain:
    # B4-05: cmd_report checks brain.enabled up front to report an
    # unavailable provider accurately — the fake models a WORKING brain.
    enabled = True

    def __init__(self, ret):
        self.ret = ret

    def write_report(self, findings_dir, recon_dir=""):
        return self.ret


_GATE_NOTE = ("NO_REPORTS\nReport gate blocked: no validation.json found. "
              "Set RHODAWK_ALLOW_UNVALIDATED_REPORT=1 to override.")


class TestReportGateExit:
    def test_gate_blocked_exits_1_and_never_says_written(self, tmp_path,
                                                         capsys,
                                                         monkeypatch):
        monkeypatch.setattr(rhodawk_engine, "_get_brain",
                            lambda: _FakeBrain(_GATE_NOTE))
        # B4-05: cmd_report validates the findings dir up front — seed one
        # artifact so the gate/exit flow under test is reached.
        (tmp_path / "finding_01.json").write_text('{"title": "x"}\n',
                                                  encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            rhodawk_engine.cmd_report(
                argparse.Namespace(findings_dir=str(tmp_path)))
        assert exc.value.code == 1
        out = capsys.readouterr().out
        assert "Report written." not in out
        assert "BLOCKED by the report gate" in out
        assert "NOT a submission report" in out

    def test_successful_report_exits_0(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(rhodawk_engine, "_get_brain",
                            lambda: _FakeBrain("# REPORT 1\nAll good."))
        (tmp_path / "finding_01.json").write_text('{"title": "x"}\n',
                                                  encoding="utf-8")
        rhodawk_engine.cmd_report(
            argparse.Namespace(findings_dir=str(tmp_path)))
        out = capsys.readouterr().out
        assert "Report written." in out

    def test_empty_output_exits_1(self, tmp_path, capsys, monkeypatch):
        monkeypatch.setattr(rhodawk_engine, "_get_brain",
                            lambda: _FakeBrain(""))
        (tmp_path / "finding_01.json").write_text('{"title": "x"}\n',
                                                  encoding="utf-8")
        with pytest.raises(SystemExit) as exc:
            rhodawk_engine.cmd_report(
                argparse.Namespace(findings_dir=str(tmp_path)))
        assert exc.value.code == 1
        assert "No report output" in capsys.readouterr().out


# ── P1-4: mapped-IPv6 classification is interpreter-independent ─────────────


class TestMappedIpv6Classification:
    def test_mapped_loopback_relaxed_with_allow_loopback(self):
        allowed, reason = classify_ip_safety("::ffff:127.0.0.1",
                                             allow_loopback=True)
        assert allowed, reason

    def test_mapped_loopback_blocked_without_relax(self):
        allowed, reason = classify_ip_safety("::ffff:127.0.0.1")
        assert not allowed
        assert reason.startswith("BLOCKED_NON_PUBLIC_IP")

    def test_mapped_imds_blocked_even_with_relax(self):
        allowed, reason = classify_ip_safety("::ffff:169.254.169.254",
                                             allow_loopback=True)
        assert not allowed
        assert reason.startswith("BLOCKED_NON_PUBLIC_IP")

    def test_mapped_rfc1918_blocked(self):
        allowed, _ = classify_ip_safety("::ffff:10.0.0.1")
        assert not allowed

    def test_mapped_doc_range_relaxed_only_with_flag(self):
        allowed, _ = classify_ip_safety("::ffff:203.0.113.9",
                                        allow_doc_ranges=True)
        assert allowed
        allowed, reason = classify_ip_safety("::ffff:203.0.113.9")
        assert not allowed
        assert reason.startswith("BLOCKED_NON_PUBLIC_IP")

    def test_mapped_public_allowed(self):
        allowed, reason = classify_ip_safety("::ffff:8.8.8.8")
        assert allowed, reason


# ── P2: config parity + scope-block audit trail ─────────────────────────────


class TestConfigFileParity:
    def test_env_override_read_and_write(self, tmp_path, monkeypatch):
        cfg = tmp_path / "custom" / "config.json"
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(cfg))
        rhodawk_engine.save_config({"provider": "ollama", "k": "v"})
        assert cfg.is_file()
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600
        assert rhodawk_engine.load_config() == {"provider": "ollama",
                                                "k": "v"}

    def test_default_path_when_env_absent(self, tmp_path, monkeypatch):
        monkeypatch.delenv("RHODAWK_CONFIG_FILE", raising=False)
        assert rhodawk_engine._config_file_path() \
            == rhodawk_engine.CONFIG


class TestScopeBlockAuditTrail:
    def test_block_appends_audit_jsonl_row(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rhodawk_engine, "DATA_HOME",
                            tmp_path / "data-home")
        rhodawk_engine._audit_scope_block(
            "oos.example.net", "HOST_NOT_IN_ALLOWLIST:oos.example.net",
            "/recon/acme/scope/compiled_scope.json")
        audit_file = tmp_path / "data-home" / "hunt-memory" / "audit.jsonl"
        rows = [json.loads(ln) for ln in
                audit_file.read_text(encoding="utf-8").splitlines() if ln]
        assert len(rows) == 1
        row = rows[0]
        assert row["event"] == "SCOPE_BLOCK"
        assert row["source"] == "engine"
        assert row["target"] == "oos.example.net"
        assert row["reason"].startswith("HOST_NOT_IN_ALLOWLIST")
        assert row["manifest"].endswith("compiled_scope.json")
        assert row["ts"]

    def test_audit_failure_never_breaks_the_block(self, tmp_path,
                                                  monkeypatch):
        # DATA_HOME pointed at a FILE: mkdir fails, the helper must swallow
        # it (auditing is best-effort; the exit-3 refusal already happened).
        blocker = tmp_path / "not-a-dir"
        blocker.write_text("x", encoding="utf-8")
        monkeypatch.setattr(rhodawk_engine, "DATA_HOME", blocker)
        rhodawk_engine._audit_scope_block("t.example", "X")  # must not raise
