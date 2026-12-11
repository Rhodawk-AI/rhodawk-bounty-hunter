"""Regression tests for the 7 live-VPS pipeline & agent bugs.

Bugs pinned here (all diagnosed against main after PR #59):

 1. Float ``-rate-limit`` passed to httpx by ``rhodawk-agent`` — the integer
    ceiling export/coercion shipped in PR #55 is pinned by
    tests/test_live_hunt_rate_limit_and_sessions.py; THIS file covers the
    second half: a scanner subprocess that fails mid-run must never clobber
    the previous run's recon outputs (recon_truth.json used to be rewritten
    with empty results).
 2. Headless ``katana`` SPA crawl returning 0 URLs / 0 JS files: the managed
    Chromium was only exported as CHROME_BIN/CHROME_PATH while katana selects
    the browser via ``-scp`` (-system-chrome-path); root/container runs need
    ``-nos`` (--no-sandbox); stderr was discarded so the failure was silent.
 3. ``http_probe`` loopback denylist contradicting an explicit scope-compile
    manifest: a SHA-256-verified manifest that explicitly names a pure
    loopback identity (127.0.0.1/32) must be honored, while IMDS/metadata
    and non-loopback private ranges stay blocked and chaos-test / pi-test
    containment is unchanged.
 4. ReAct minimum-step floor spin-loop: blocked finish + identical
    ``update_working_memory`` repeats used to burn LLM turns until
    max_steps; both paths now terminate gracefully.
 5. ``recon_truth.json`` fusion dropping origin and port counts on
    local/port-pinned runs (dig absent / DNS-failed lab names).
 6. Phase 2 consolidation omitting Phase 1 Nuclei findings (and the
    ``grep -c … || echo 0`` "0\n0" crash that killed summary.json).
 7. Stale reconFTW ``CAP_*`` capability rows printed on local runs (the
    health table projected the PERSISTENT rtw_manifest.json without a
    current-run gate).
"""

import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE = REPO_ROOT / "rhodawk" / "tools" / "recon_engine.sh"
VULN_SCANNER = REPO_ROOT / "rhodawk" / "tools" / "vuln_scanner.sh"

for _p in (str(RHODAWK_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import recon_fusion as rf  # noqa: E402
from tools.safe_http import (  # noqa: E402
    is_loopback_host, is_metadata_host, safe_urlopen, scoped_loopback_allowed)


# ══════════════════════════════════════════════════════════════════════════════
# Bug 3 — scoped-loopback seam (SSRF protection stays default-on)
# ══════════════════════════════════════════════════════════════════════════════

class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"lab-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):  # silence the test server
        pass


@pytest.fixture
def lab_server():
    srv = HTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def loopback_manifest(tmp_path, monkeypatch):
    """Operator-compiled lab program: ONLY loopback is explicitly authorized."""
    from contracts.scope import CompiledScopeManifest
    from tools.scope_checker import ScopeChecker
    manifest = CompiledScopeManifest(
        program_handle="loopback-lab",
        program_name="local lab (RFC2606 fixtures + loopback)",
        allow_patterns=["127.0.0.1/32", "localhost"],
        max_rps=10.0,
    )
    path = tmp_path / "compiled_scope.json"
    manifest.save(path)
    checker = ScopeChecker.from_manifest(str(path))
    return checker


class TestScopedLoopbackSeam:
    def test_helpers_classify_loopback_vs_metadata(self):
        assert is_loopback_host("127.0.0.1")
        assert is_loopback_host("localhost")
        assert is_loopback_host("::1")
        assert is_loopback_host("foo.localhost")
        assert not is_loopback_host("169.254.169.254")
        assert not is_loopback_host("10.0.0.5")
        assert not is_loopback_host("example.com")
        assert is_metadata_host("169.254.169.254")
        assert not is_loopback_host("")

    def test_manifest_loopback_rule_allowed(self, loopback_manifest):
        assert scoped_loopback_allowed(
            "http://127.0.0.1:8099/api/status", loopback_manifest)
        assert scoped_loopback_allowed(
            "http://localhost:8099/", loopback_manifest)

    def test_no_authorization_still_blocked(self, loopback_manifest,
                                            tmp_path, monkeypatch):
        monkeypatch.delenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", raising=False)
        assert not scoped_loopback_allowed("http://127.0.0.1:1/", None)
        # a plain CLI --domain checker carries NO verified manifest — the
        # seam must not open for it
        from tools.scope_checker import ScopeChecker
        plain = ScopeChecker(domains=["127.0.0.1"])
        assert not scoped_loopback_allowed("http://127.0.0.1:1/", plain)
        # a manifest WITHOUT an explicit loopback rule must not open the seam
        from contracts.scope import CompiledScopeManifest
        other = CompiledScopeManifest(
            program_handle="web-program",
            allow_patterns=["*.goodscope.example"],
            max_rps=5.0)
        other_path = tmp_path / "other_scope.json"
        other.save(other_path)
        other_checker = ScopeChecker.from_manifest(str(other_path))
        assert not scoped_loopback_allowed("http://127.0.0.1:1/",
                                           other_checker)

    def test_imds_and_rfc1918_never_allowed_via_seam(self, loopback_manifest):
        for url in ("http://169.254.169.254/latest/meta-data/",
                    "http://metadata.google.internal/computeMetadata/v1/",
                    "http://10.0.0.5/admin",
                    "http://192.168.1.10/"):
            assert not scoped_loopback_allowed(url, loopback_manifest), url

    def test_env_opt_in_allows_loopback_only(self, monkeypatch):
        monkeypatch.setenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", "1")
        assert scoped_loopback_allowed("http://127.0.0.1:8080/", None)
        assert not scoped_loopback_allowed(
            "http://169.254.169.254/", None)
        assert not scoped_loopback_allowed("http://10.0.0.5/", None)
        monkeypatch.setenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", "0")
        assert not scoped_loopback_allowed("http://127.0.0.1:8080/", None)

    def test_http_probe_allows_explicitly_scoped_loopback(self, lab_server,
                                                          loopback_manifest,
                                                          monkeypatch):
        monkeypatch.delenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", raising=False)
        from tools import hunt
        out = hunt.http_probe(f"http://127.0.0.1:{lab_server}/api/status",
                              checker=loopback_manifest)
        assert out["ok"] is True, out
        assert out["status"] == 200
        assert "lab-ok" in out.get("body", "")

    def test_http_probe_blocks_loopback_without_authorization(self, lab_server,
                                                              monkeypatch):
        monkeypatch.delenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", raising=False)
        from tools import hunt
        out = hunt.http_probe(f"http://127.0.0.1:{lab_server}/api/status",
                              checker=None)
        assert out["blocked"] is True and out["ok"] is False
        assert out["layer"] == "safe_http"
        assert out["reason"].startswith("BLOCKED_HOST:127.0.0.1")

    def test_http_probe_imds_always_blocked_even_if_manifest_allows_it(
            self, tmp_path, monkeypatch):
        """169.254.169.254 is ALWAYS blocked — even when an operator manifest
        (foolishly) allowlists it. The seam is loopback-only."""
        monkeypatch.delenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", raising=False)
        from contracts.scope import CompiledScopeManifest
        from tools.scope_checker import ScopeChecker
        from tools import hunt
        manifest = CompiledScopeManifest(
            program_handle="bad-lab",
            allow_patterns=["127.0.0.1/32", "169.254.169.254/32"],
            max_rps=5.0)
        path = tmp_path / "bad_scope.json"
        manifest.save(path)
        checker = ScopeChecker.from_manifest(str(path))
        out = hunt.http_probe("http://169.254.169.254/latest/meta-data/",
                              checker=checker)
        assert out["blocked"] is True and out["ok"] is False
        assert out["reason"].startswith("BLOCKED_HOST:169.254.169.254")

    def test_safe_urlopen_loopback_redirect_seam(self, lab_server):
        """A loopback-authorized fetch may follow a 127.0.0.1 -> localhost
        redirect; the default (no authorization) still refuses it."""
        holder = {}

        class RedirectOnce(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header(
                        "Location", f"http://localhost:{holder['port']}/end")
                    self.end_headers()
                else:
                    body = b"after-redirect"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv2 = HTTPServer(("127.0.0.1", 0), RedirectOnce)
        holder["port"] = srv2.server_address[1]
        t = threading.Thread(target=srv2.serve_forever, daemon=True)
        t.start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{holder['port']}/start")
            # default: a redirect to localhost is on the SSRF denylist ->
            # refused
            with pytest.raises(urllib.error.URLError):
                safe_urlopen(req, timeout=5)
            # with the explicit seam the same hop is allowed
            req2 = urllib.request.Request(
                f"http://127.0.0.1:{holder['port']}/start")
            resp = safe_urlopen(req2, timeout=5, allow_scoped_loopback=True)
            assert b"after-redirect" in resp.read()
        finally:
            srv2.shutdown()
            srv2.server_close()


# ══════════════════════════════════════════════════════════════════════════════
# Bug 4 — ReAct early termination (no token-burning spin-loop)
# ══════════════════════════════════════════════════════════════════════════════

import agent as agent_mod  # noqa: E402
from agent import (  # noqa: E402
    AgentTurnResponse, HuntMemory, ReActAgent, ToolDispatcher, TokenUsage)
from tools.scope_checker import ScopeChecker  # noqa: E402


class ScriptedClient:
    """Deterministic provider client: returns scripted AgentTurnResponses."""

    provider = "scripted-fixture"
    model = "bug4-fixture"

    def __init__(self, turns):
        self.turns = list(turns)
        self.n = 0

    def chat(self, messages, tools=None, temperature=0.1, max_tokens=1024,
             **kwargs):
        self.n += 1
        idx = min(self.n, len(self.turns)) - 1
        return self.turns[idx]


def _turn(name, args=None):
    return AgentTurnResponse(
        text="", tool_calls=[{"id": f"c{n()}", "name": name,
                              "arguments": args or {}}],
        usage=TokenUsage(prompt_tokens=64, completion_tokens=8),
        provider="scripted", model="bug4-fixture", latency_ms=1)


_COUNTER = {"n": 0}


def n():
    _COUNTER["n"] += 1
    return _COUNTER["n"]


def _make_agent(tmp_path, client):
    memory = HuntMemory(str(tmp_path / "session.json"))
    checker = ScopeChecker(domains=["target.com", "*.target.com"])
    dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
    return ReActAgent("target.com", memory, dispatcher, max_steps=15,
                      provider_client=client)


class TestReActEarlyTermination:
    def test_blocked_finish_then_noop_spin_terminates_gracefully(
            self, tmp_path, monkeypatch):
        """THE bug: finish at step 3 blocked -> identical
        update_working_memory repeats -> a second finish attempt must be
        ACCEPTED (graceful exit) instead of burning turns to max_steps."""
        monkeypatch.delenv("RHODAWK_ALLOW_LOOPBACK_TARGETS", raising=False)
        client = ScriptedClient([
            _turn("finish", {"verdict": "nothing actionable"}),
            _turn("update_working_memory", {"notes": "no targets"}),
            _turn("update_working_memory", {"notes": "no targets"}),
            _turn("finish", {"verdict": "nothing actionable"}),
        ])
        ag = _make_agent(tmp_path, client)
        result = ag.run()
        assert ag.done is True
        assert result["status"] == "early_exit_no_actionable_targets"
        assert "no actionable" in ag.verdict.lower()
        # 4 LLM turns consumed — NOT 15 (max_steps)
        assert client.n <= 5

    def test_pure_noop_spin_loop_terminates_gracefully(self, tmp_path):
        """An agent that answers every step with the SAME no-op call stops
        at the loop threshold instead of spinning to max_steps."""
        client = ScriptedClient([
            _turn("update_working_memory", {"notes": "stuck"})
            for _ in range(15)
        ])
        ag = _make_agent(tmp_path, client)
        result = ag.run()
        assert ag.done is True
        assert result["status"] == "early_exit_loop"
        assert client.n < 15

    def test_repeated_noop_exit_threshold_direct(self, tmp_path):
        """Exactly NOOP_EARLY_EXIT_AT identical no-op calls -> done."""
        client = ScriptedClient([
            _turn("update_working_memory", {"notes": "stuck"})
            for _ in range(10)
        ])
        ag = _make_agent(tmp_path, client)
        for _ in range(10):
            if ag.done:
                break
            ag.step()
        assert ag.done is True
        assert ag.status == "early_exit_loop"

    def test_finish_floor_still_blocks_lazy_agents(self, tmp_path):
        """The persistence floor is intact: a single early finish attempt is
        still refused when the agent has run zero tools."""
        client = ScriptedClient([
            _turn("finish", {"verdict": "lazy"}),
            _turn("run_recon", {}),
            _turn("run_vuln_scan", {"quick": True}),
            _turn("run_vuln_scan", {"quick": True}),
            _turn("finish", {"verdict": "lazy"}),
            _turn("finish", {"verdict": "lazy"}),
        ])
        ag = _make_agent(tmp_path, client)
        obs1 = ag.step()
        assert ag.done is False
        assert "Too early to finish" in obs1
        assert ag._finish_block_count == 1

    def test_loop_detector_consecutive_identical(self):
        ld = agent_mod.LoopDetector()
        assert ld.consecutive_identical() == ("", 0)
        ld.record("run_recon", {"a": 1})
        ld.record("update_working_memory", {"notes": "x"})
        ld.record("update_working_memory", {"notes": "x"})
        tool, run = ld.consecutive_identical()
        assert (tool, run) == ("update_working_memory", 2)
        ld.record("update_working_memory", {"notes": "DIFFERENT"})
        tool, run = ld.consecutive_identical()
        assert (tool, run) == ("update_working_memory", 1)
        ld.reset()
        assert ld.consecutive_identical() == ("", 0)


# ══════════════════════════════════════════════════════════════════════════════
# Bug 5 — recon_truth.json fusion: origins + ports on local/port-pinned runs
# ══════════════════════════════════════════════════════════════════════════════

def _write(tmp_file, text):
    tmp_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_file.write_text(text, encoding="utf-8")


@pytest.fixture
def fusion_home(tmp_path, monkeypatch):
    home = tmp_path / "rh-home"
    home.mkdir()
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    monkeypatch.delenv("RTW_RAN_THIS_RUN", raising=False)
    monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
    return home


class TestFusionOriginPortCounts:
    def test_hostname_without_dns_still_counts_origin(self, tmp_path,
                                                      fusion_home):
        """dig absent / hosts(5)-only lab name: resolution.txt ip column is
        empty. Phase 2.5 says '1 first-party origin(s)'; fusion must not
        contradict it with origins=0."""
        rd = tmp_path / "recon"
        _write(rd / "live" / "httpx_full.txt",
               "http://lab.example.test [200] [Lab] [nginx] [100]\n")
        _write(rd / "hosts" / "resolution.txt", "lab.example.test\t\t\n")
        _write(rd / "hosts" / "host_classes.txt",
               "lab.example.test\t\tFIRST_PARTY_ORIGIN\t\n")
        truth, _ = rf.build_truth(rd, "lab.example.test"), None
        t = truth
        assert t["counts"]["live_hosts"] == 1
        assert t["counts"]["origin_ips"] == 1, t["counts"]

    def test_ip_literal_port_pinned_run_fuses_origin_and_port(self, tmp_path,
                                                              fusion_home):
        """THE live symptom: Phase 2.5 '1 first-party origin(s)' + Phase 3
        'Open ports: 1' fused to origins=0, ports=0. After the fix both
        count, and the single IP-literal host ATTRIBUTES its port."""
        rd = tmp_path / "recon"
        _write(rd / "live" / "httpx_full.txt",
               "http://127.0.0.1:3028 [200] [Lab] [nginx] [100]\n")
        _write(rd / "hosts" / "resolution.txt", "127.0.0.1\t\t\n")
        _write(rd / "hosts" / "host_classes.txt",
               "127.0.0.1\t\tFIRST_PARTY_ORIGIN\t\n")
        _write(rd / "ports" / "nmap_greppable.txt",
               "Host: 127.0.0.1 () Ports: 3028/open/tcp//http///\n")
        truth, _ = rf.build_truth(rd, "127.0.0.1:3028"), None
        t = truth
        assert t["counts"]["origin_ips"] == 1, t["counts"]
        assert t["counts"]["open_ports"] == 1, t["counts"]
        assert t["counts"]["open_ports_unattributed"] == 0
        assert t["ports"][0]["host"] == "127.0.0.1"
        assert t["ports"][0]["port"] == 3028

    def test_shared_loopback_stays_unattributed(self, tmp_path, fusion_home):
        """E9 regression: two hosts resolving to the SAME loopback IP never
        borrow the port rows; the total still tells the truth."""
        rd = tmp_path / "recon"
        _write(rd / "live" / "httpx_full.txt",
               "http://a.lab.test [200] [] [] []\n"
               "http://b.lab.test [200] [] [] []\n")
        _write(rd / "hosts" / "resolution.txt",
               "a.lab.test\t127.0.0.1\t\nb.lab.test\t127.0.0.1\t\n")
        _write(rd / "ports" / "nmap_greppable.txt",
               "Host: 127.0.0.1 () Ports: 80/open/tcp//http///\n")
        truth, _ = rf.build_truth(rd, "a.lab.test"), None
        t = truth
        assert t["counts"]["open_ports"] == 1
        assert t["counts"]["open_ports_unattributed"] == 1
        assert t["ports"] == []

    def test_scanner_failure_marker_surfaces_in_truth(self, tmp_path,
                                                      fusion_home):
        rd = tmp_path / "recon"
        _write(rd / "live" / "httpx_full.txt",
               "http://lab.example.test [200] [Lab] [nginx] [100]\n")
        _write(rd / "hosts" / "resolution.txt", "lab.example.test\t\t\n")
        _write(rd / "hosts" / "host_classes.txt",
               "lab.example.test\t\tFIRST_PARTY_ORIGIN\t\n")
        _write(rd / "live" / ".scanner_failure",
               "scanner=httpx rc=2 date=2026-01-01T00:00:00Z\n")
        truth, _ = rf.build_truth(rd, "lab.example.test"), None
        assert truth["status"] == "DEGRADED"
        caps = {row["capability_id"] for row in truth["tool_health"]}
        assert "SCANNER_FAILURE" in caps

    def test_stale_rtw_rows_suppressed_when_gapfill_did_not_run(
            self, tmp_path, fusion_home, monkeypatch):
        """Pipeline bug 7 (fusion side): RTW_RAN_THIS_RUN=0 (engine contract
        for local/skipped runs) must suppress stale manifest rows."""
        manifest_dir = fusion_home / "recon" / "lab.example.test"
        manifest_dir.mkdir(parents=True)
        (manifest_dir / "rtw_manifest.json").write_text(json.dumps({
            "version": 1, "ttl_days": 7, "entries": [
                {"capability_id": "CAP_DNS_PERMUT",
                 "rtw_function": "sub_permut", "status": "DEGRADED",
                 "duration_secs": 0.4, "net_new_count": 2,
                 "reason": "skip marker 'command not found' in reconftw "
                           "output: _is_behind_nat: command not found"}],
        }), encoding="utf-8")
        rd = tmp_path / "recon"
        _write(rd / "live" / "httpx_full.txt",
               "http://lab.example.test [200] [Lab] [nginx] [100]\n")
        monkeypatch.setenv("RTW_RAN_THIS_RUN", "0")
        truth, _ = rf.build_truth(rd, "lab.example.test"), None
        ids = [row["capability_id"] for row in truth["tool_health"]]
        assert "CAP_DNS_PERMUT" not in ids
        assert "RTW_GAPFILL" in ids
        skipped = next(r for r in truth["tool_health"]
                       if r["capability_id"] == "RTW_GAPFILL")
        assert skipped["status"] == "SKIPPED"
        # explicit "1" keeps the manifest mirror (current-run semantics)
        monkeypatch.setenv("RTW_RAN_THIS_RUN", "1")
        truth2, _ = rf.build_truth(rd, "lab.example.test"), None
        ids2 = [row["capability_id"] for row in truth2["tool_health"]]
        assert "CAP_DNS_PERMUT" in ids2
        assert "RTW_GAPFILL" not in ids2


# ══════════════════════════════════════════════════════════════════════════════
# Bug 6 — Phase 2 consolidation ingests Phase 1 nuclei findings
# ══════════════════════════════════════════════════════════════════════════════

def _scanner_env(tmp_path, extra=None):
    env = {k: v for k, v in os.environ.items()
           if k not in ("RHODAWK_HOME", "RHODAWK_SCOPE_MANIFEST",
                        "RHODAWK_SCOPE_UNSAFE", "FINDINGS_OUT_DIR",
                        "RTW_RAN_THIS_RUN")}
    env["RHODAWK_HOME"] = str(tmp_path / "rh-home")
    env.update(extra or {})
    return env


class TestPhase2Consolidation:
    def test_summary_ingests_nuclei_findings(self, tmp_path):
        recon = tmp_path / "rh-home" / "recon" / "unscoped.test"
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            "https://unscoped.test/page\n", encoding="utf-8")
        findings = recon / "nuclei"
        findings.mkdir(parents=True)
        rows = [
            {"template-id": "cve-2024-1", "severity": "critical",
             "host": "https://unscoped.test", "type": "http"},
            {"template-id": "exposure", "severity": "high",
             "host": "https://unscoped.test", "type": "http"},
            {"template-id": "exposure-2", "severity": "high",
             "host": "https://unscoped.test", "type": "http"},
            {"template-id": "info-leak", "severity": "medium",
             "host": "https://unscoped.test", "type": "http"},
        ]
        (findings / "findings.jsonl").write_text(
            "\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n",
            encoding="utf-8")  # nuclei -jsonl emits COMPACT json
        findings_dir = tmp_path / "findings-out"
        env = _scanner_env(tmp_path, {
            "RHODAWK_SCOPE_UNSAFE": "1",
            "FINDINGS_OUT_DIR": str(findings_dir),
        })
        proc = subprocess.run(
            ["bash", str(VULN_SCANNER), str(recon), "--quick"],
            env=env, capture_output=True, text=True,
            cwd=str(REPO_ROOT), timeout=300)
        assert proc.returncode == 0, proc.stderr[-600:]
        summary = (findings_dir / "summary.txt").read_text(encoding="utf-8")
        # Phase 1 nuclei hits are IN the consolidated summary
        assert "Total nuclei findings       : 4" in summary
        assert "Critical                    : 1" in summary
        assert "High                        : 2" in summary
        assert "Medium                      : 1" in summary
        assert "TOTAL FINDINGS:" in summary
        total = int(summary.rsplit("TOTAL FINDINGS:", 1)[1].strip().split("\n")[0])
        assert total >= 4
        # summary.json parses (the old "0\n0" grep crash skipped writing it)
        payload = json.loads((findings_dir / "summary.json").read_text(
            encoding="utf-8"))
        assert payload["counts"]["nuclei"]["total"] == 4
        assert payload["counts"]["nuclei"]["high"] == 2
        assert payload["counts"]["nuclei"]["critical"] == 1
        assert payload["artifacts"]["nuclei_findings_jsonl"].endswith(
            "nuclei/findings.jsonl")

    def test_zero_hit_files_still_produce_clean_json(self, tmp_path):
        """THE "0\\n0" grep bug: an existing-but-empty counted file used to
        crash the summary.json builder (int('0\\n0'))."""
        recon = tmp_path / "rh-home" / "recon" / "unscoped.test"
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            "https://unscoped.test/page\n", encoding="utf-8")
        findings_dir = tmp_path / "findings-out-zero"
        env = _scanner_env(tmp_path, {
            "RHODAWK_SCOPE_UNSAFE": "1",
            "FINDINGS_OUT_DIR": str(findings_dir),
        })
        proc = subprocess.run(
            ["bash", str(VULN_SCANNER), str(recon), "--quick"],
            env=env, capture_output=True, text=True,
            cwd=str(REPO_ROOT), timeout=300)
        assert proc.returncode == 0, proc.stderr[-600:]
        summary = (findings_dir / "summary.txt").read_text(encoding="utf-8")
        # every zero row is a clean single-line value, never "0\n0"
        assert "  XSS (dalfox, unconfirmed)   : 0\n" in summary
        assert "TOTAL FINDINGS: 0\n" in summary
        payload = json.loads((findings_dir / "summary.json").read_text(
            encoding="utf-8"))
        assert payload["counts"]["nuclei"]["total"] == 0


# ══════════════════════════════════════════════════════════════════════════════
# Bugs 1, 2, 7 — recon_engine.sh end-to-end (stubbed scanners, hermetic)
# ══════════════════════════════════════════════════════════════════════════════

STUB_RECONFTW = r"""#!/bin/bash
if [[ "${1:-}" == "--source-only" ]]; then
    sub_asn()        { :; }
    sub_permut()     { :; }
    cdnprovider()    { :; }
    jschecks()       { :; }
    virtualhosts()   { :; }
    tls_ip_pivots()  { :; }
    favirecon_tech() { :; }
    return 0 2>/dev/null || exit 0
fi
exit 0
"""


@pytest.fixture
def engine_env(tmp_path, monkeypatch):
    """Hermetic engine sandbox: stubbed scanners, isolated homes."""
    repo = tmp_path / "rtw"
    repo.mkdir()
    script = repo / "reconftw.sh"
    script.write_text(STUB_RECONFTW)
    script.chmod(0o755)

    stub_bin = tmp_path / "stub-bin"
    stub_bin.mkdir()
    curl_stub = stub_bin / "curl"
    curl_stub.write_text("#!/bin/bash\nexit 7\n")
    curl_stub.chmod(0o755)
    for _tool in ("subfinder", "amass", "nmap", "dig", "katana", "gau",
                  "ffuf", "nuclei", "naabu", "dnsx", "waybackurls", "anew"):
        _stub = stub_bin / _tool
        _stub.write_text("#!/bin/bash\nexit 0\n")
        _stub.chmod(0o755)
    # katana stub: record argv, emit nothing by default
    katana_args = tmp_path / "katana_args.txt"
    katana = stub_bin / "katana"
    katana.write_text(
        "#!/bin/bash\n"
        f'printf "%s\\n" "$@" > "{katana_args}"\n'
        'out=""; while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; esac; shift; done\n'
        '[[ -n "$out" ]] && : > "$out"\n'
        "exit 0\n")
    katana.chmod(0o755)

    home = tmp_path / "rh-home"
    home.mkdir()
    recon_out = tmp_path / "recon-out"
    recon_out.mkdir()
    marker = tmp_path / "rtw_stub_marker"

    monkeypatch.setenv("RHODAWK_SKIP_DEPS", "1")
    monkeypatch.setenv("RHODAWK_NO_BIN_PATH", "1")
    monkeypatch.setenv("RTW_HOME", str(repo))
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                       str(home / "capabilities.json"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("RECON_OUT_DIR", str(recon_out))
    monkeypatch.setenv("RTW_STUB_MARKER", str(marker))
    monkeypatch.setenv("RHODAWK_KATANA_ARGS_FILE", str(katana_args))
    monkeypatch.setenv("PATH", f"{stub_bin}:{os.environ.get('PATH', '')}")
    return {"home": home, "recon_out": recon_out, "stub_bin": stub_bin,
            "katana_args": katana_args}


def run_engine(args, timeout=300):
    env = os.environ.copy()
    env["RHODAWK_SKIP_DEPS"] = "1"
    return subprocess.run(
        ["bash", str(ENGINE), *args],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True,
        timeout=timeout)


class TestEngineClobberGuard:
    """Bug 1 (second half): a failed httpx must not clobber prior outputs."""

    def _httpx_stub(self, path, fail_flag, emit_host):
        stub = path
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'if [ -f "%s" ]; then echo "stub httpx: simulated flag parse error" >&2; exit 2; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do [[ -z "$h" ]] && continue; '
            'echo "$h [200] [Welcome] [nginx] [2048]"; done < "$list" > "$out"\n'
            "exit 0\n" % fail_flag)
        stub.chmod(0o755)
        return stub

    def test_failed_httpx_restores_prior_live_evidence(self, tmp_path,
                                                       engine_env,
                                                       monkeypatch):
        fail_flag = tmp_path / "httpx_fail_now"
        httpx_stub = self._httpx_stub(engine_env["stub_bin"] / "httpx",
                                      str(fail_flag), "target.goodscope.example")
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(httpx_stub))

        # Run 1: healthy — 1 live host + fused truth
        r1 = run_engine(["--scope-domain", "*.goodscope.example",
                         "target.goodscope.example"])
        assert r1.returncode == 0, r1.stderr[-800:]
        rd = engine_env["recon_out"]
        assert (rd / "live" / "urls.txt").read_text().strip()
        truth1 = json.loads((rd / "recon_truth.json").read_text())
        assert truth1["counts"]["live_hosts"] == 1

        # Run 2: httpx FAILS (simulated Go flag parse error, rc=2)
        fail_flag.write_text("1")
        r2 = run_engine(["--scope-domain", "*.goodscope.example",
                         "target.goodscope.example"])
        assert r2.returncode == 0, r2.stderr[-800:]
        assert "restoring prior run" in r2.stdout
        assert (rd / "live" / ".scanner_failure").is_file()
        assert (rd / "live" / ".restored_from_prev_run").is_file()
        assert (rd / "live" / "urls.txt").read_text().strip(), \
            "prior live evidence must survive a failed scanner"
        truth2 = json.loads((rd / "recon_truth.json").read_text())
        assert truth2["counts"]["live_hosts"] == 1, \
            "recon_truth.json must NOT be clobbered with zeros"
        assert truth2["status"] == "DEGRADED"  # SCANNER_FAILURE visible
        ids = {row["capability_id"] for row in truth2["tool_health"]}
        assert "SCANNER_FAILURE" in ids and "EVIDENCE_RESTORED" in ids

    def test_clean_zero_result_is_not_restored(self, tmp_path, engine_env,
                                               monkeypatch):
        """httpx exiting 0 with 0 live hosts = a REAL all-dead target: no
        restore, no fake evidence."""
        stub = engine_env["stub_bin"] / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" ]] && : > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub))
        r1 = run_engine(["--scope-domain", "*.goodscope.example",
                         "target.goodscope.example"])
        assert r1.returncode == 0
        rd = engine_env["recon_out"]
        # run 1 had a live host (subdomains matched *.goodscope.example);
        # run 2's httpx is healthy but silent -> 0 live hosts, no restore
        r2 = run_engine(["--scope-domain", "*.goodscope.example",
                         "target.goodscope.example"])
        assert r2.returncode == 0
        assert "restoring prior run" not in r2.stdout
        assert not (rd / "live" / ".restored_from_prev_run").exists()
        truth2 = json.loads((rd / "recon_truth.json").read_text())
        assert truth2["counts"]["live_hosts"] == 0


class TestKatanaHeadlessFlags:
    """Bug 2: the managed Chromium must actually reach katana."""

    def _enable_chromium(self, engine_env, tmp_path):
        chrome = tmp_path / "managed-chromium"
        chrome.write_text("#!/bin/bash\nexit 0\n")
        chrome.chmod(0o755)
        caps = engine_env["home"] / "capabilities.json"
        caps.parent.mkdir(parents=True, exist_ok=True)
        caps.write_text(json.dumps({"chromium_path": str(chrome)}))
        return chrome

    def test_managed_chromium_reaches_katana_via_scp(self, tmp_path,
                                                     engine_env,
                                                     monkeypatch):
        chrome = self._enable_chromium(engine_env, tmp_path)
        monkeypatch.setenv("RHODAWK_KATANA_NO_SANDBOX", "1")
        stub = engine_env["stub_bin"] / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do [[ -z "$h" ]] && continue; '
            'echo "$h [200] [Welcome] [nginx] [2048]"; done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub))
        r = run_engine(["--scope-domain", "*.goodscope.example",
                        "target.goodscope.example"])
        assert r.returncode == 0, r.stderr[-800:]
        args = engine_env["katana_args"].read_text().split("\n")
        assert args, "katana stub must have been invoked"
        # the managed binary is passed EXPLICITLY (was env-only before)
        assert "-scp" in args and str(chrome) in args
        assert "-headless" in args and "-system-chrome" in args
        # root/container sandbox opt-out is forwarded
        assert "-nos" in args
        # request-error log is retained on disk (was discarded into /dev/null)
        assert "-elog" in args
        assert any("katana_errors.log" in a for a in args)

    def test_zero_url_crawl_warns_loudly(self, tmp_path, engine_env,
                                         monkeypatch):
        self._enable_chromium(engine_env, tmp_path)
        stub = engine_env["stub_bin"] / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do [[ -z "$h" ]] && continue; '
            'echo "$h [200] [Welcome] [nginx] [2048]"; done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub))
        r = run_engine(["--scope-domain", "*.goodscope.example",
                        "target.goodscope.example"])
        assert r.returncode == 0
        assert "katana discovered 0 URLs" in r.stdout
        rd = engine_env["recon_out"]
        assert (rd / "urls" / "katana.stderr.log").is_file()


class TestStaleCapabilityTable:
    """Bug 7: stale CAP_* rows must never print on local/skipped runs."""

    def _seed_stale_manifest(self, engine_env, target_key):
        manifest_dir = engine_env["home"] / "recon" / target_key
        manifest_dir.mkdir(parents=True, exist_ok=True)
        (manifest_dir / "rtw_manifest.json").write_text(json.dumps({
            "version": 1, "ttl_days": 7, "entries": [
                {"capability_id": "CAP_DNS_PERMUT",
                 "rtw_function": "sub_permut", "status": "DEGRADED",
                 "duration_secs": 0.4, "net_new_count": 2,
                 "reason": "skip marker 'command not found' in reconftw "
                           "output: /root/Tools/reconftw/modules/utils.sh: "
                           "line 1493: _is_behind_nat: command not found"},
                {"capability_id": "CAP_ASN_ENUM",
                 "rtw_function": "sub_asn", "status": "COMPLETED_EMPTY",
                 "duration_secs": 0.1, "net_new_count": 0,
                 "reason": "function completed, no net-new output lines"}],
        }), encoding="utf-8")

    def test_local_run_prints_skipped_not_stale_rows(self, tmp_path,
                                                     engine_env):
        self._seed_stale_manifest(engine_env, "127.0.0.1")
        r = run_engine(["127.0.0.1:8099"])
        assert r.returncode == 0, r.stderr[-800:]
        assert "SKIPPED (local target" in r.stdout
        # the stale rows from the earlier (unrelated) run are GONE
        assert "CAP_DNS_PERMUT" not in r.stdout
        assert "_is_behind_nat" not in r.stdout
        assert "DEGRADED" not in r.stdout
        # the truth document mirrors the same suppression
        truth = json.loads(
            (engine_env["recon_out"] / "recon_truth.json").read_text())
        ids = [row["capability_id"] for row in truth["tool_health"]]
        assert "CAP_DNS_PERMUT" not in ids
        assert "RTW_GAPFILL" in ids

    def test_domain_run_with_gapfill_still_prints_table(self, tmp_path,
                                                        engine_env,
                                                        monkeypatch):
        """When reconFTW DOES run this run, the honest table still prints
        (no regression to the Step 1B fix)."""
        self._seed_stale_manifest(engine_env, "target.goodscope.example")
        caps = engine_env["home"] / "capabilities.json"
        caps.write_text(json.dumps({
            cap: "RTW_AVAILABLE"
            for cap in ("CAP_ASN_ENUM", "CAP_DNS_PERMUT", "CAP_CDN_ISOLATE",
                        "CAP_JS_SOURCEMAPS", "CAP_VHOSTS", "CAP_TLS_PIVOTS",
                        "CAP_FAVICON")}))
        stub = engine_env["stub_bin"] / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do [[ -z "$h" ]] && continue; '
            'echo "$h [200] [Welcome] [nginx] [2048]"; done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub))
        r = run_engine(["--scope-domain", "*.goodscope.example",
                        "target.goodscope.example"])
        assert r.returncode == 0, r.stderr[-800:]
        assert "Capability" in r.stdout and "CAP_ASN_ENUM" in r.stdout


class TestNucleiArchiveSurvivesRerun:
    """Bug 6 (engine side): a re-run must not silently destroy nuclei hits."""

    def test_nuclei_archived_to_prev_run(self, tmp_path, engine_env,
                                         monkeypatch):
        stub = engine_env["stub_bin"] / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do [[ -z "$h" ]] && continue; '
            'echo "$h [200] [Welcome] [nginx] [2048]"; done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub))
        # seed a Phase 9 nuclei artifact the way the engine itself writes it
        rd = engine_env["recon_out"]
        nuc = rd / "nuclei"
        nuc.mkdir(parents=True)
        (nuc / "findings.jsonl").write_text(
            '{"template-id":"x","severity":"high","host":"h"}\n',
            encoding="utf-8")
        r = run_engine(["--scope-domain", "*.goodscope.example",
                        "target.goodscope.example"])
        assert r.returncode == 0, r.stderr[-800:]
        # current run has no nuclei stub output; the PREVIOUS findings must
        # be archived (not deleted)
        assert (rd / ".prev_run" / "nuclei" / "findings.jsonl").is_file()
