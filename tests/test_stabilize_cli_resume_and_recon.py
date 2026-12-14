"""Regression suite for the agent-resume / provider-timeout / recon-stall /
CLI-consistency stabilization batch.

Covers:
* --resume run identity: the session file persists the EXACT original target
  (never the filesystem slug) and the original scope authority, and the
  resume metadata loader restores them through the slug;
* the step budget is TOTAL across a resumed session (step()/run() stop
  before any LLM call once step_count reaches max_steps);
* agent_providers chat read-timeout honors $RHODAWK_BRAIN_TIMEOUT /
  config.json brain_timeout with the reasoning-model floor (never a
  hardcoded 120s);
* the 7-Question Gate retry budget doubles the EFFECTIVE first budget;
* the scope-manifest ambiguity hint names the CALLER's flag (--scope for
  rhodawk-agent, --scope-manifest for rhodawk);
* the engine metadata pre-flight is unconditional (no RHODAWK_SCOPE_UNSAFE /
  --no-scope-check override, no misleading hint);
* --fast maps to the quick recon pipeline and every recon stage is
  wall-clock bounded;
* proxy-routed scans always exempt loopback from the transport vars;
* rhodawk telemetry hides zero-turn directories unless --all is passed;
* CLI/doc consistency: ollama hint model, pipx reinstall, install.sh help
  newline, install_tools.sh agentscope fast path, capture attribution.
"""

from __future__ import annotations

import argparse
import inspect
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO / "rhodawk"
for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent as agent_mod  # noqa: E402
import agent_providers as ap_mod  # noqa: E402
import engine as engine_mod  # noqa: E402
import telemetry as telemetry_mod  # noqa: E402
from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools.scope_checker import (  # noqa: E402
    ScopeManifestResolutionError,
    resolve_scope_manifest,
)


# ── resume run identity (HuntMemory + metadata loader) ──────────────────────

def test_hunt_memory_persists_target_and_scope_authority(tmp_path):
    session_file = tmp_path / "agent_session.json"
    mem = agent_mod.HuntMemory(
        str(session_file),
        target="127.0.0.1:3028",
        scope_manifest="/labs/lab.json",
        domain_patterns=["*.lab.local"],
        exclude_patterns=["admin.lab.local"],
    )
    mem.save()
    restored = agent_mod.HuntMemory(str(session_file))
    assert restored.target == "127.0.0.1:3028"
    assert restored.scope_manifest == "/labs/lab.json"
    assert restored.domain_patterns == ["*.lab.local"]
    assert restored.exclude_patterns == ["admin.lab.local"]


def test_load_resume_metadata_restores_original_target(tmp_path, monkeypatch):
    monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
    sid = "20260101T000000-abcdef01"
    sdir = tmp_path / "recon" / "127.0.0.1_3028" / "sessions" / sid
    sdir.mkdir(parents=True)
    (sdir / "agent_session.json").write_text(json.dumps({
        "target": "127.0.0.1:3028",
        "domain_patterns": ["*.lab.local"],
        "exclude_patterns": ["admin.lab.local"],
    }))
    meta = agent_mod._load_resume_metadata("127.0.0.1_3028", sid)
    assert meta["target"] == "127.0.0.1:3028"
    assert meta["domain_patterns"] == ["*.lab.local"]
    # target not known yet (plain `--resume <id>`): the scan still finds it
    assert agent_mod._load_resume_metadata(None, sid)["target"] == "127.0.0.1:3028"


# ── step budget is total across a resumed session ───────────────────────────

def _budget_agent(tmp_path, step_count, max_steps):
    mem = agent_mod.HuntMemory(str(tmp_path / "agent_session.json"))
    mem.step_count = step_count
    ag = agent_mod.ReActAgent.__new__(agent_mod.ReActAgent)
    ag.domain = "127.0.0.1:3028"
    ag.memory = mem
    ag.max_steps = max_steps
    ag.done = False
    ag.status = "running"
    ag.verdict = ""
    ag.model = "m"
    ag.provider = "ollama"
    ag.time_start = time.time()
    ag.time_budget_secs = 3600
    ag.tracer = None
    ag.bump_file = ""
    ag._run_cost = 0.0
    ag._budget_spent_24h = None
    ag._budget_limit = None
    ag._finish_block_count = 0
    ag.session_disabled_tools = {}
    ag._blocked_turn_streak = 0
    ag._consecutive_429 = 0
    ag._last_turn_rate_limited = False
    ag.loop_detector = agent_mod.LoopDetector()
    return ag


def test_step_budget_exhausted_stops_before_llm(tmp_path, capsys):
    ag = _budget_agent(tmp_path, step_count=5, max_steps=5)
    assert ag.step() is None
    assert ag.done is True


def test_run_budget_exhausted_returns_without_extra_steps(tmp_path, capsys):
    ag = _budget_agent(tmp_path, step_count=5, max_steps=5)
    result = ag.run()
    assert ag.memory.step_count == 5, "a resumed run must not burn new steps"
    assert result["status"] == "running"


# ── provider chat read-timeout resolution ───────────────────────────────────

def test_resolve_http_timeout_precedence(monkeypatch, tmp_path):
    monkeypatch.delenv("RHODAWK_BRAIN_TIMEOUT", raising=False)
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "missing.json"))
    assert ap_mod.resolve_http_timeout("qwen2.5:14b") == 120.0
    assert (ap_mod.resolve_http_timeout("nvidia/nemotron-3-ultra-550b-a55b")
            == 300.0)
    monkeypatch.setenv("RHODAWK_BRAIN_TIMEOUT", "45")
    assert (ap_mod.resolve_http_timeout("nvidia/nemotron-3-ultra-550b-a55b")
            == 45.0)
    monkeypatch.delenv("RHODAWK_BRAIN_TIMEOUT")
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"brain_timeout": "77"}))
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(cfg))
    assert ap_mod.resolve_http_timeout("qwen2.5:14b") == 77.0
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "missing.json"))
    assert ap_mod.resolve_http_timeout("garbage%%") == 120.0


def test_tool_calling_client_resolves_timeout(monkeypatch, tmp_path):
    monkeypatch.delenv("RHODAWK_BRAIN_TIMEOUT", raising=False)
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test")
    reasoning = ap_mod.ToolCallingClient(
        provider="nvidia", model="nvidia/nemotron-3-ultra-550b-a55b",
        session=object())
    assert reasoning.timeout == 300.0
    plain = ap_mod.ToolCallingClient(
        provider="nvidia", model="openai/gpt-4o-mini", session=object())
    assert plain.timeout == 120.0
    explicit = ap_mod.ToolCallingClient(
        provider="nvidia", model="openai/gpt-4o-mini", timeout=7,
        session=object())
    assert explicit.timeout == 7.0


# ── scope-manifest ambiguity hint follows the caller's CLI flag ─────────────

def _write_manifest(path: Path, handle: str) -> None:
    m = CompiledScopeManifest(
        program_handle=handle,
        program_name=f"ambiguity fixture {handle}",
        allow_patterns=["amb.local", "*.amb.local"],
        exclude_patterns=[],
        mandatory_headers={},
        max_rps=5.0,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    m.save(path)


def test_scope_manifest_ambiguity_hint_follows_caller_flag(tmp_path):
    _write_manifest(tmp_path / "recon" / "alpha" / "scope" /
                    "compiled_scope.json", "alpha")
    _write_manifest(tmp_path / "recon" / "beta" / "scope" /
                    "compiled_scope.json", "beta")
    with pytest.raises(ScopeManifestResolutionError) as ei:
        resolve_scope_manifest("amb.local", data_home=tmp_path)
    assert "--scope-manifest <path>" in str(ei.value)
    with pytest.raises(ScopeManifestResolutionError) as ei2:
        resolve_scope_manifest("amb.local", data_home=tmp_path,
                               flag_hint="--scope")
    assert "--scope <path>" in str(ei2.value)
    assert "--scope-manifest" not in str(ei2.value)


# ── engine metadata pre-flight is unconditional ─────────────────────────────

def test_engine_metadata_preflight_has_no_override(monkeypatch, capsys):
    monkeypatch.setenv("RHODAWK_SCOPE_UNSAFE", "1")
    args = argparse.Namespace(no_scope_check=True)
    with pytest.raises(SystemExit) as ei:
        engine_mod._metadata_target_preflight(args, "169.254.169.254")
    assert ei.value.code == 3
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "metadata target forbidden" in combined
    assert "RHODAWK_SCOPE_UNSAFE" not in combined
    assert "--no-scope-check" not in combined


# ── recon stage caps + --fast quick mapping ─────────────────────────────────

def test_recon_engine_bounds_every_stage():
    src = (RHODAWK_DIR / "tools" / "recon_engine.sh").read_text()
    assert 'timeout "$HTTPX_STAGE_TIMEOUT" "$HTTPX_BIN"' in src
    assert 'timeout "$NMAP_STAGE_TIMEOUT" nmap' in src
    assert 'timeout "$KATANA_STAGE_TIMEOUT" katana' in src
    assert '--timeout "$JS_CRAWL_STAGE_TIMEOUT"' in src
    for var in ("HTTPX_STAGE_TIMEOUT", "NMAP_STAGE_TIMEOUT",
                "KATANA_STAGE_TIMEOUT", "JS_CRAWL_STAGE_TIMEOUT"):
        assert f"{var}=" in src


def test_fast_maps_to_quick_pipeline():
    for fn_name in ("cmd_recon", "cmd_hunt"):
        src = inspect.getsource(getattr(engine_mod, fn_name))
        assert 'getattr(args, "quick", False)' in src
        assert 'or getattr(args, "fast", False)' in src


def test_apply_proxy_env_always_exempts_loopback():
    child = {"NO_PROXY": "internal.corp", "no_proxy": "internal.corp"}
    engine_mod._apply_proxy_env(child, "http://127.0.0.1:8080")
    for var in ("NO_PROXY", "no_proxy"):
        assert "internal.corp" in child[var]
        assert "127.0.0.1" in child[var]
        assert "::1" in child[var]
    fresh = {}
    engine_mod._apply_proxy_env(fresh, "http://127.0.0.1:8080")
    assert fresh["NO_PROXY"] == "localhost,127.0.0.1,::1"
    assert fresh["no_proxy"] == fresh["NO_PROXY"]


# ── telemetry hides stale zero-turn directories unless --all ────────────────

def test_telemetry_summarize_hides_zero_turn_by_default(tmp_path):
    live = telemetry_mod.TokenLedger("live-target", home=tmp_path)
    live.append(run_id="r1", target="live-target", component="brain",
                provider="ollama", model="qwen2.5:14b",
                prompt_tokens=100, completion_tokens=50)
    stale_dir = tmp_path / "telemetry" / "stale-target"
    stale_dir.mkdir(parents=True)
    (stale_dir / "token_ledger.jsonl").write_text("", encoding="utf-8")
    data = telemetry_mod.summarize(home=tmp_path, days=1)
    names = [t["target"] for t in data["targets"]]
    assert "live-target" in names
    assert "stale-target" not in names
    everything = telemetry_mod.summarize(home=tmp_path, days=1, include_all=True)
    assert "stale-target" in [t["target"] for t in everything["targets"]]


def test_telemetry_cli_accepts_all_flag(tmp_path):
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "HOME": str(tmp_path),
        "RHODAWK_HOME": str(tmp_path),
        "RHODAWK_NO_BIN_PATH": "1",
    }
    for extra in (["--all"], []):
        proc = subprocess.run(
            [sys.executable, str(RHODAWK_DIR / "engine.py"), "telemetry",
             "--json", *extra],
            capture_output=True, text=True, env=env, timeout=120,
            cwd=str(REPO))
        assert proc.returncode == 0, proc.stderr[-500:]
        payload = json.loads(proc.stdout)
        assert payload["targets"] == []


# ── reconftw gate fires before the ASCII banner ─────────────────────────────

def test_reconftw_gate_fires_before_banner(monkeypatch, capsys):
    monkeypatch.delenv("RHODAWK_SANDBOX", raising=False)
    banner_calls = []
    monkeypatch.setattr(engine_mod, "_print_banner",
                        lambda: banner_calls.append(1))
    monkeypatch.setattr(sys, "argv",
                        ["rhodawk", "recon", "example.com",
                         "--engine", "reconftw"])
    with pytest.raises(SystemExit) as ei:
        engine_mod.main()
    assert ei.value.code == 2
    assert banner_calls == []
    assert "--engine reconftw requires --sandbox" in capsys.readouterr().err


# ── script/CLI/doc consistency ───────────────────────────────────────────────

def test_pi_immunity_capture_is_source_attributed():
    src = (REPO / "scripts" /
           "verify_prompt_injection_immunity.sh").read_text()
    assert 'ATTRIB_FILTER="src host ${EXT_IFACE_IP} and "' in src
    assert "noise_probe" in src
    # the control-code prefix match requires a whole token
    assert 'tuple(p + " " for p in prefixes)' in src


def test_agentscope_lab_fast_path_and_gated_banner():
    src = (REPO / "install_tools.sh").read_text()
    fast_start = src.index("# AgentScope lab fast path")
    fast_end = src.index("# ── Homebrew")
    fast = src[fast_start:fast_end]
    assert 'if [ "$INSTALL_AGENTSCOPE_LAB" = "true" ]; then' in fast
    assert "exit 0" in fast
    tail = src[src.index("AGENTSCOPE_LAB_OK=0"):]
    guard = tail.index('if [ "$INSTALL_AGENTSCOPE_LAB" = true ]; then')
    banner = tail.index("AgentScope lab target")
    assert guard < banner, "the banner must print inside the flag guard"


def test_install_help_antigravity_description_on_own_line():
    lines = (REPO / "install.sh").read_text().splitlines()
    line = next(l for l in lines if "--agent antigravity" in l)
    assert "gemini" not in line.lower()


def test_ollama_hints_use_readme_model():
    src = (RHODAWK_DIR / "agent.py").read_text()
    assert "qwen2.5:32b" not in src
    assert src.count("qwen2.5:14b") >= 3


def test_readme_pipx_reinstall_command():
    src = (REPO / "README.md").read_text()
    assert "pipx reinstall 'rhodawk-bounty-hunter[mcp,proxy]' " \
           "--python python3.12" in src
    assert "pipx install --force --python" not in src
    # the documented env vars match what the code enforces
    assert "RHODAWK_BRAIN_TIMEOUT" in src
    assert "RHODAWK_ALLOW_UNVALIDATED_REPORT" in src
    assert "BRAIN_PROVIDER" in src


def test_scope_hint_never_suggests_wildcard_for_local_target():
    from tools.target_normalize import detect_target_type
    assert detect_target_type("127.0.0.1:3028") != "domain"
    assert detect_target_type("10.0.0.5") != "domain"
    assert detect_target_type("example.com") == "domain"
