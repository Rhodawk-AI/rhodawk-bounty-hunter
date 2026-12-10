"""Live end-to-end QA fixes (PR #55) — `rhodawk-agent --target
127.0.0.1:3028 --scope agentscope-lab --scope-lock` uncovered 3 real bugs:

  1. Integer rate-limit coercion for CLI scanners: agent.py exported
     RHODAWK_RATE_LIMIT=str(manifest.max_rps) (a float, e.g. "5.0"); PD
     httpx -rate-limit / ffuf -rate are Go flag INTs and rejected it with
     `invalid value "5.0" for flag -rate-limit: parse error` → 0 live hosts
     on every scoped agent run. Fixed in BOTH places (defense in depth):
     agent.py exports an integer ceiling, and recon_engine.sh normalizes
     RATE_LIMIT (ceiling, min 1) AFTER the scope-manifest export block.
  2. recon_engine.sh run-isolation cleanup wiped $RECON_DIR/sessions/ —
     the RUNNING agent's session dir (agent_trace.jsonl, agent_bump.txt,
     evidence.jsonl, agent_session.json). sessions/ is now preserved
     alongside .prev_run/ and scope/.
  3. LoopDetector counted exact (tool, args) signatures only, so re-running
     run_recon with jittered args (`max_urls=100` vs `200`) looped 7+
     minutes. Heavyweight sweep tools now ALSO carry an args-agnostic
     per-tool budget (warn at 2, must_break at 3), and the run_recon tool
     return embeds a compact recon_truth.json one-liner
     (status/live_hosts/urls/open_ports) so the LLM sees the sweep result
     immediately instead of guessing.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE = RHODAWK_DIR / "tools" / "recon_engine.sh"
TESTS_DIR = Path(__file__).resolve().parent

if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import agent as agent_mod  # noqa: E402
from agent import HuntMemory, LoopDetector, ToolDispatcher  # noqa: E402
from test_recon_and_mcp_hardening import (  # noqa: E402  — shared engine harness
    engine_env,
    run_engine,
)


def _write_manifest(home: Path, handle: str, allow, max_rps: float) -> Path:
    """SHA-256-sealed CompiledScopeManifest at the scope-mirror location the
    agent loader reads (same pattern as tests/test_agent_multiprovider.py)."""
    from contracts.scope import CompiledScopeManifest
    manifest = CompiledScopeManifest(
        program_handle=handle,
        program_name=handle,
        allow_patterns=list(allow),
        max_rps=max_rps,
    )
    out_dir = home / "scope"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{handle}_compiled_scope.json"
    manifest.save(path)
    return path


# ──────────────────────────────────────────────────────────────────────────────
# 1a. agent.py exports an INTEGER RHODAWK_RATE_LIMIT from float max_rps
# ──────────────────────────────────────────────────────────────────────────────

class TestAgentIntegerRateLimitExport:
    @pytest.mark.parametrize("max_rps,expected", [
        (5.0, "5"),    # the agentscope-lab QA case ("5.0" broke httpx)
        (2.5, "3"),    # ceiling, not truncation
        (6.4, "7"),    # ceiling, not truncation
        (0.4, "1"),    # minimum 1
        (150.0, "150"),
    ])
    def test_float_max_rps_exported_as_integer_ceiling(
            self, tmp_path, monkeypatch, max_rps, expected):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.delenv("RHODAWK_RATE_LIMIT", raising=False)
        path = _write_manifest(tmp_path, "acme", ["*.target.com"], max_rps)
        saved = dict(os.environ)
        try:
            checker, manifest_path = agent_mod._load_scope_from_manifest(
                "acme", "sub.target.com")
            assert manifest_path == str(path)
            # the float precision stays on the manifest for Python-internal
            # limiters; the env export is an integer string, never "5.0"
            assert checker.manifest.max_rps == float(max_rps)
            assert os.environ.get("RHODAWK_RATE_LIMIT") == expected
            assert "." not in os.environ["RHODAWK_RATE_LIMIT"]
        finally:
            os.environ.clear()
            os.environ.update(saved)


# ──────────────────────────────────────────────────────────────────────────────
# 1b. recon_engine.sh normalizes RATE_LIMIT to a positive integer AFTER the
#     manifest export (line 361 reads it BEFORE that block can export)
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def rate_env(tmp_path, engine_env, monkeypatch):
    """engine_env + httpx stub that logs every invocation's argv, one arg per
    line, so tests can assert the exact -rate-limit value that reached the
    scanner (never the raw float)."""
    args_log = tmp_path / "httpx_args.log"
    monkeypatch.setenv("HTTPX_ARGS_LOG", str(args_log))
    httpx_stub = engine_env["stub_bin"] / "httpx"
    body = httpx_stub.read_text()
    body = body.replace(
        "#!/bin/bash\n",
        '#!/bin/bash\nprintf \'%s\\n\' "$@" >> "${HTTPX_ARGS_LOG:-/dev/null}"\n',
        1)
    httpx_stub.write_text(body)
    engine_env["args_log"] = args_log
    return engine_env


def _httpx_rate_limit_values(args_log: Path) -> list[str]:
    """All values handed to httpx immediately after a -rate-limit flag."""
    args = args_log.read_text().splitlines()
    return [args[i + 1] for i, a in enumerate(args) if a == "-rate-limit"]


class TestEngineRateLimitCoercion:
    def test_env_float_5_0_coerced_to_5(self, rate_env, monkeypatch):
        """RHODAWK_RATE_LIMIT=5.0 (what agent.py used to export) must reach
        httpx as 5 — never as the Go-flag-invalid "5.0"."""
        monkeypatch.setenv("RHODAWK_RATE_LIMIT", "5.0")
        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Rate limit: RATE_LIMIT=5/s" in out
        values = _httpx_rate_limit_values(rate_env["args_log"])
        assert values, "httpx never received a -rate-limit flag"
        assert set(values) == {"5"}, values
        assert "5.0" not in values, "float leaked through to the scanner"

    def test_env_float_2_5_ceiled_to_3(self, rate_env, monkeypatch):
        monkeypatch.setenv("RHODAWK_RATE_LIMIT", "2.5")
        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Rate limit: RATE_LIMIT=3/s" in out, \
            "ceiling semantics required (2.5 -> 3, not truncation to 2)"
        values = _httpx_rate_limit_values(rate_env["args_log"])
        assert set(values) == {"3"}, values

    def test_rate_limit_updated_after_manifest_export(self, rate_env, tmp_path,
                                                      monkeypatch):
        """Line 361 reads RATE_LIMIT before the manifest block (lines 644-661)
        can export its integer ceiling — the post-block normalization must
        pick the manifest value UP (3), not leave the pre-export default
        (150) in place."""
        monkeypatch.delenv("RHODAWK_RATE_LIMIT", raising=False)
        manifest_path = _write_manifest(
            tmp_path / "mf", "acme",
            ["*.goodscope.example", "goodscope.example"], max_rps=2.5)
        proc = run_engine(
            ["target.goodscope.example", "--scope-manifest", str(manifest_path)])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        # the manifest block exported the integer ceiling of max_rps=2.5 ...
        assert "exported RHODAWK_RATE_LIMIT=3" in out
        # ... and the post-block normalization adopted it (not the 150
        # default read at line 361, before the export existed)
        assert "Rate limit: RATE_LIMIT=3/s" in out
        values = _httpx_rate_limit_values(rate_env["args_log"])
        assert set(values) == {"3"}, values

    def test_non_numeric_falls_back_to_default_150(self, rate_env,
                                                   monkeypatch):
        monkeypatch.setenv("RHODAWK_RATE_LIMIT", "abc")
        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Rate limit: RATE_LIMIT=150/s" in out
        values = _httpx_rate_limit_values(rate_env["args_log"])
        assert set(values) == {"150"}, values

    def test_zero_coerced_to_minimum_1(self, rate_env, monkeypatch):
        monkeypatch.setenv("RHODAWK_RATE_LIMIT", "0")
        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Rate limit: RATE_LIMIT=1/s" in out
        values = _httpx_rate_limit_values(rate_env["args_log"])
        assert set(values) == {"1"}, values


# ──────────────────────────────────────────────────────────────────────────────
# 2. run-isolation cleanup preserves sessions/ (the live agent's trace)
# ──────────────────────────────────────────────────────────────────────────────

class TestEnginePreservesSessions:
    SESSION_FILES = {
        "agent_trace.jsonl": '{"event": "tool_call", "tool": "run_recon"}\n',
        "agent_bump.txt": "bump: recon finished\n",
        "evidence.jsonl": '{"id": "EV-1"}\n',
        "agent_session.json": '{"session_id": "20260101T000000-abcd1234"}\n',
    }

    def test_sessions_dir_survives_run_isolation_wipe(self, engine_env):
        recon_out = engine_env["recon_out"]
        session_dir = recon_out / "sessions" / "20260101T000000-abcd1234"
        session_dir.mkdir(parents=True)
        for name, content in self.SESSION_FILES.items():
            (session_dir / name).write_text(content, encoding="utf-8")
        # stale artifacts from the previous run that MUST still be wiped
        (recon_out / "stale_previous_run.txt").write_text("old\n")
        (recon_out / "subdomains").mkdir()
        (recon_out / "subdomains" / "all.txt").write_text(
            "dead.example\n", encoding="utf-8")

        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]

        # the running agent's session survived byte-for-byte ...
        for name, content in self.SESSION_FILES.items():
            fp = session_dir / name
            assert fp.is_file(), f"sessions/<id>/{name} was deleted by the wipe"
            assert fp.read_text(encoding="utf-8") == content
        # ... while the run-isolation wipe itself still did its job
        assert not (recon_out / "stale_previous_run.txt").exists()
        assert "dead.example" not in (recon_out / "subdomains" / "all.txt").read_text()

    def test_wipe_condition_still_fires_on_populated_dir(self, engine_env):
        """Guard the guard: the preservation must come from the -not -name
        clause, not from the cleanup block never running."""
        recon_out = engine_env["recon_out"]
        recon_out.mkdir(parents=True, exist_ok=True)
        (recon_out / "old_run_marker.txt").write_text("x\n")
        proc = run_engine(
            ["target.goodscope.example", "--scope-domain", "*.goodscope.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert not (recon_out / "old_run_marker.txt").exists(), \
            "run-isolation wipe never executed — test is vacuous"


# ──────────────────────────────────────────────────────────────────────────────
# 3. LoopDetector breaks arg-jittered run_recon loops (warn@2, break@3)
# ──────────────────────────────────────────────────────────────────────────────

class TestLoopDetectorRunReconJitter:
    def test_breaks_at_3_with_varying_args(self):
        """The exact QA failure: 3 run_recon calls, all with different args,
        must hit must_break at the third call."""
        ld = LoopDetector()
        assert ld.record("run_recon", {"max_urls": 100}) == (False, False)
        assert ld.record("run_recon", {"max_urls": 200}) == (True, False)
        assert ld.record(
            "run_recon", {"scope_lock": True, "max_urls": 200}) == (True, True)

    def test_identical_args_still_warn_and_break(self):
        ld = LoopDetector()
        assert ld.record("run_recon", {}) == (False, False)
        assert ld.record("run_recon", {}) == (True, False)   # per-tool warn@2
        assert ld.record("run_recon", {}) == (True, True)    # per-tool break@3

    def test_lightweight_tools_keep_exact_signature_ceilings(self):
        """Non-sweep tools are unaffected by per-tool tracking: warn at 3
        IDENTICAL calls, break at 5 — varying args never trips them."""
        ld = LoopDetector()
        expected = [(False, False), (False, False), (True, False),
                    (True, False), (True, True)]
        for i, want in enumerate(expected):
            got = ld.record("http_get", {"url": "https://same.example"})
            assert got == want, f"call {i + 1}: {got} != {want}"

    def test_varying_args_of_lightweight_tools_never_trip(self):
        ld = LoopDetector()
        for i in range(11):
            warn, must_break = ld.record(
                "http_get", {"url": f"https://h{i}.example"})
            assert not must_break
            assert not warn

    def test_window_eviction_releases_sweep_budget(self):
        """The per-tool budget follows the same sliding window as the
        signature counts — run_recon calls falling out of the window release
        their slot, so a LATER sweep (after unrelated work) starts fresh."""
        ld = LoopDetector()
        ld.record("run_recon", {})                    # per-tool budget 1
        ld.record("run_recon", {})                    # budget 2 -> warn
        for i in range(10):                           # window: rr, rr, h0..h9
            assert ld.record(
                "http_get", {"url": f"https://h{i}.example"}) == (False, False)
        # 13th append evicts the FIRST run_recon signature -> budget 1
        assert ld.record("http_get", {"url": "https://h10.example"}) == \
            (False, False)
        # 14th append evicts the SECOND run_recon signature -> budget 0
        assert ld.record("http_get", {"url": "https://h11.example"}) == \
            (False, False)
        # a fresh run_recon starts from 1 — no warn, no break: the window
        # eviction released the sweep budget (without the per-tool decrement
        # this record would be budget 3 -> must_break)
        assert ld.record("run_recon", {"max_urls": 999}) == (False, False)

    def test_reset_clears_per_tool_budget(self):
        ld = LoopDetector()
        ld.record("run_recon", {})
        ld.record("run_recon", {})
        ld.reset()
        assert ld.record("run_recon", {}) == (False, False)


# ──────────────────────────────────────────────────────────────────────────────
# 3b. run_recon tool return carries a recon_truth.json one-liner
# ──────────────────────────────────────────────────────────────────────────────

@pytest.fixture
def truth_env(tmp_path, monkeypatch):
    """Pin hunt.py's data home to tmp_path and force its lazy re-import so
    module-level path constants bind to this test's RHODAWK_HOME."""
    monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
    monkeypatch.setenv("RECON_OUT_DIR", str(tmp_path / "recon"))
    monkeypatch.setattr(agent_mod, "_hunt", None)
    return tmp_path


class TestReconTruthSummaryInToolReturn:
    def _dispatcher(self, tmp_path, domain):
        memory = HuntMemory(str(tmp_path / "session.json"))
        return ToolDispatcher(domain, memory)

    def test_summarize_recon_prepends_truth_one_liner(self, truth_env):
        domain = "127.0.0.1:3028"
        h = agent_mod._h()
        recon_dir = Path(h._resolve_recon_dir(domain))
        recon_dir.mkdir(parents=True, exist_ok=True)
        (recon_dir / "recon_truth.json").write_text(json.dumps({
            "status": "OK",
            "counts": {"live_hosts": 3, "unique_urls": 42, "open_ports": 2},
        }), encoding="utf-8")

        dispatcher = self._dispatcher(truth_env, domain)
        out = dispatcher._summarize_recon(domain, True)
        lines = out.splitlines()
        assert lines[0] == "run_recon: OK"
        assert lines[1] == "recon_truth: status=OK live_hosts=3 urls=42 open_ports=2"

    def test_summarize_recon_degraded_status_passes_through(self, truth_env):
        domain = "target.com"
        h = agent_mod._h()
        recon_dir = Path(h._resolve_recon_dir(domain))
        recon_dir.mkdir(parents=True, exist_ok=True)
        (recon_dir / "recon_truth.json").write_text(json.dumps({
            "status": "DEGRADED",
            "counts": {"live_hosts": 0, "unique_urls": 0, "open_ports": 0},
        }), encoding="utf-8")

        dispatcher = self._dispatcher(truth_env, domain)
        out = dispatcher._summarize_recon(domain, True)
        assert "recon_truth: status=DEGRADED live_hosts=0 urls=0 open_ports=0" in out

    def test_no_truth_file_no_one_liner(self, truth_env):
        dispatcher = self._dispatcher(truth_env, "target.com")
        out = dispatcher._summarize_recon("target.com", True)
        assert "run_recon: OK" in out
        assert "recon_truth:" not in out

    def test_corrupt_truth_file_does_not_crash_summary(self, truth_env):
        domain = "target.com"
        h = agent_mod._h()
        recon_dir = Path(h._resolve_recon_dir(domain))
        recon_dir.mkdir(parents=True, exist_ok=True)
        (recon_dir / "recon_truth.json").write_text("{not json", encoding="utf-8")

        dispatcher = self._dispatcher(truth_env, domain)
        out = dispatcher._summarize_recon(domain, True)
        assert "run_recon: OK" in out
        assert "recon_truth:" not in out
