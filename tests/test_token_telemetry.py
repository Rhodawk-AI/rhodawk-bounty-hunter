"""(Pillar A) — token telemetry + <$5/day budget gate tests.

Covers:
  * 0600 token_ledger.jsonl under $RHODAWK_HOME/telemetry/ (0700 dir)
  * USD cost math (built-in pricing + pricing_overrides.json)
  * usage_estimated fallback (ceil(len/4))
  * cumulative_run / cumulative_24h fields
  * pre-turn BudgetExceededError → exit 4 with --resume checkpoint
  * rhodawk telemetry --json CLI
  * status 1-line spend summary

Offline-deterministic: no network, no LLM.
"""

import json
import math
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from telemetry import (  # noqa: E402
    DEFAULT_MAX_DAILY_COST_USD,
    BudgetExceededError,
    TokenLedger,
    compute_cost_usd,
    estimate_tokens,
    load_pricing_overrides,
    summarize,
    target_slug,
)


# ── ledger persistence + math ────────────────────────────────────────────────

class TestLedgerPersistence:
    def test_ledger_file_0600_dir_0700(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r1", target="target.com", component="agent",
                      provider="openai", model="gpt-4o",
                      prompt_tokens=1000, completion_tokens=500)
        assert ledger.path.is_file()
        base = tmp_path / "telemetry"
        assert stat.S_IMODE(base.stat().st_mode) == 0o700
        assert stat.S_IMODE(ledger.dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(ledger.path.stat().st_mode) == 0o600

    def test_row_schema_complete(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        row = ledger.append(run_id="run-1", target="target.com",
                            component="agent", provider="deepseek",
                            model="deepseek-v4-flash", tier="workhorse",
                            turn=3, prompt_tokens=2000, completion_tokens=800,
                            cached_tokens=100, usage_estimated=False,
                            latency_ms=1500)
        for field in ("ts_utc", "run_id", "target", "component", "provider",
                      "model", "tier", "turn", "prompt_tokens",
                      "completion_tokens", "cached_tokens", "usage_estimated",
                      "estimated_cost_usd", "cumulative_run_cost_usd",
                      "cumulative_24h_target_cost_usd", "latency_ms"):
            assert field in row, f"missing ledger field: {field}"
        assert row["component"] == "agent"
        assert row["tier"] == "workhorse"
        assert row["usage_estimated"] is False
        # one JSON object per line (JSONL)
        lines = ledger.path.read_text().strip().splitlines()
        assert len(lines) == 1
        assert json.loads(lines[0]) == row

    def test_usd_math_openai(self, tmp_path):
        # openai (2.50 in / 10.00 out): 1000 prompt + 500 completion
        cost = compute_cost_usd("openai", "gpt-4o", 1000, 500, home=tmp_path)
        assert cost == pytest.approx((1000 * 2.5 + 500 * 10.0) / 1e6, rel=1e-9)
        assert cost == pytest.approx(0.0075, rel=1e-9)

    def test_usd_math_ollama_zero(self, tmp_path):
        assert compute_cost_usd("ollama", "qwen3:8b", 99999, 99999,
                                home=tmp_path) == 0.0

    def test_cumulative_fields(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        r1 = ledger.append(run_id="run-1", target="target.com",
                           component="agent", provider="deepseek",
                           model="deepseek-v4-flash", prompt_tokens=1_000_000,
                           completion_tokens=0)
        r2 = ledger.append(run_id="run-1", target="target.com",
                           component="agent", provider="deepseek",
                           model="deepseek-v4-flash", prompt_tokens=1_000_000,
                           completion_tokens=0)
        # deepseek in-rate 0.27/1M → each call $0.27
        assert r1["estimated_cost_usd"] == pytest.approx(0.27)
        assert r2["cumulative_run_cost_usd"] == pytest.approx(0.54)
        assert r2["cumulative_24h_target_cost_usd"] == pytest.approx(0.54)
        # separate run_id accumulates in the 24h window but not the run total
        r3 = ledger.append(run_id="run-2", target="target.com",
                           component="brain", provider="deepseek",
                           model="deepseek-v4-flash", prompt_tokens=1_000_000,
                           completion_tokens=0)
        assert r3["cumulative_run_cost_usd"] == pytest.approx(0.27)
        assert r3["cumulative_24h_target_cost_usd"] == pytest.approx(0.81)

    def test_estimate_tokens_fallback(self):
        assert estimate_tokens("") == 0
        assert estimate_tokens("abcd" * 10) == 10  # 40 chars → ceil(40/4)
        assert estimate_tokens("abc") == 1         # ceil(3/4)
        big = "x" * 8001
        assert estimate_tokens(big) == math.ceil(8001 / 4)

    def test_usage_estimated_row(self, tmp_path):
        ledger = TokenLedger("t.local", home=tmp_path)
        prompt = "p" * 400
        completion = "c" * 80
        row = ledger.append(run_id="r", target="t.local", component="agent",
                            provider="nvidia", model="m",
                            prompt_tokens=estimate_tokens(prompt),
                            completion_tokens=estimate_tokens(completion),
                            usage_estimated=True)
        assert row["usage_estimated"] is True
        assert row["prompt_tokens"] == 100
        assert row["completion_tokens"] == 20


# ── pricing overrides ────────────────────────────────────────────────────────

class TestPricingOverrides:
    def test_provider_override(self, tmp_path):
        (tmp_path / "pricing_overrides.json").write_text(
            json.dumps({"deepseek": [1.0, 2.0]}))
        cost = compute_cost_usd("deepseek", "deepseek-v4-flash", 1_000_000, 0,
                                home=tmp_path)
        assert cost == pytest.approx(1.0)

    def test_provider_model_override_wins(self, tmp_path):
        (tmp_path / "pricing_overrides.json").write_text(json.dumps({
            "openai": [1.0, 1.0],
            "openai:gpt-4o": [2.5, 10.0],
        }))
        assert compute_cost_usd("openai", "gpt-4o", 1_000_000, 0,
                                home=tmp_path) == pytest.approx(2.5)
        assert compute_cost_usd("openai", "gpt-4o-mini", 1_000_000, 0,
                                home=tmp_path) == pytest.approx(1.0)

    def test_unknown_provider_uses_default_pricing(self, tmp_path):
        cost = compute_cost_usd("brand-new-provider", "m", 1_000_000, 0,
                                home=tmp_path)
        assert cost == pytest.approx(1.0)  # DEFAULT_PRICING_PER_1M input rate

    def test_corrupt_overrides_file_ignored(self, tmp_path):
        (tmp_path / "pricing_overrides.json").write_text("{not json")
        assert load_pricing_overrides(tmp_path) == {}
        assert compute_cost_usd("deepseek", "m", 1_000_000, 0,
                                home=tmp_path) == pytest.approx(0.27)


# ── budget circuit breaker ───────────────────────────────────────────────────

class TestBudgetGate:
    def test_within_budget_passes(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="deepseek", model="m", prompt_tokens=100_000,
                      completion_tokens=10_000)
        ok, spent = ledger.check_budget(DEFAULT_MAX_DAILY_COST_USD)
        assert ok is True
        assert spent < DEFAULT_MAX_DAILY_COST_USD
        ledger.assert_budget(DEFAULT_MAX_DAILY_COST_USD)  # no raise

    def test_over_budget_raises_before_llm_call(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        # $5.01 of deepseek input tokens → over the default $5.00/day gate
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="deepseek", model="m",
                      prompt_tokens=int(5.01 / 0.27 * 1_000_000),
                      completion_tokens=0)
        ok, spent = ledger.check_budget(DEFAULT_MAX_DAILY_COST_USD)
        assert ok is False
        assert spent >= DEFAULT_MAX_DAILY_COST_USD
        with pytest.raises(BudgetExceededError) as exc:
            ledger.assert_budget(DEFAULT_MAX_DAILY_COST_USD)
        assert "Halting" in str(exc.value)

    def test_current_run_cost_counts_toward_gate(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        # $3 of recorded spend + $2.5 in-flight run cost ≥ $5 gate
        ledger.append(run_id="old", target="target.com", component="brain",
                      provider="deepseek", model="m",
                      prompt_tokens=int(3.0 / 0.27 * 1_000_000),
                      completion_tokens=0)
        with pytest.raises(BudgetExceededError):
            ledger.assert_budget(5.0, current_run_cost=2.5)

    def test_exit4_on_budget_halt(self, tmp_path, monkeypatch):
        """Pre-turn BudgetExceededError → clean exit 4, no over-budget call."""
        import agent
        ledger = TokenLedger("target.local", home=tmp_path)
        ledger.append(run_id="r", target="target.local", component="agent",
                      provider="deepseek", model="m",
                      prompt_tokens=int(6.0 / 0.27 * 1_000_000),
                      completion_tokens=0)

        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "config.json"))
        monkeypatch.setenv("RHODAWK_PROVIDER", "deepseek")
        monkeypatch.setenv("DEEPSEEK_API_KEY", "offline-key")
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--target", "target.local",
                             "--max-steps", "1"])
        calls = []
        raised = BudgetExceededError("24h spend for 'target.local' is $6.00")

        def fake_run(*a, **kw):
            # the real ledger built by main() reads the SAME $RHODAWK_HOME
            calls.append(kw)
            assert kw["max_cost_usd"] == pytest.approx(5.0)
            raise raised

        monkeypatch.setattr(agent, "run_agent_hunt", fake_run)
        # Agent.main() must translate the raise into SystemExit(4)
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 4
        assert calls, "run_agent_hunt must have been invoked (halt happened pre-turn)"

    def test_status_budget_halted_result_contract(self, tmp_path):
        """ReActAgent.run() reports status=budget_halted when the breaker
        fires mid-run (never mid-call: assert runs BEFORE the LLM request)."""
        import agent
        from agent import HuntMemory, ToolDispatcher, ReActAgent
        from tools.scope_checker import ScopeChecker

        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="deepseek", model="m",
                      prompt_tokens=int(6.0 / 0.27 * 1_000_000),
                      completion_tokens=0)
        memory = HuntMemory(str(tmp_path / "s.json"))
        checker = ScopeChecker(domains=["target.com"])
        dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)

        class NeverCalledClient:
            provider = "deepseek"
            model = "m"

            def chat(self, *a, **kw):  # pragma: no cover - must never run
                raise AssertionError("over-budget LLM call was SENT")

        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=NeverCalledClient(),
                        telemetry_ledger=ledger, max_cost_usd=5.0)
        result = ag.run()
        assert result["status"] == "budget_halted"
        assert "Budget" in result["verdict"]
        # resume checkpoint: session file carries the halt marker
        session = json.loads(Path(memory.session_file).read_text())
        assert "BUDGET HALTED" in session["working_memory"]


# ── CLI: rhodawk telemetry + status line ─────────────────────────────────────

def _run_cli(cli_args, home, monkeypatch):
    """Run engine.main() in-process. engine.py freezes its path constants
    (DATA_HOME/RECON/FINDINGS/REPORTS) at IMPORT time, so per-test isolation
    re-points them at the current test's iso_home (the same directory the
    conftest autouse fixture pins RHODAWK_HOME to)."""
    import engine
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(home / "config.json"))
    monkeypatch.setattr(engine, "DATA_HOME", home)
    monkeypatch.setattr(engine, "RECON", home / "recon")
    monkeypatch.setattr(engine, "FINDINGS", home / "findings")
    monkeypatch.setattr(engine, "REPORTS", home / "reports")
    monkeypatch.setattr(engine, "CONFIG", home / "config.json")
    monkeypatch.setattr(sys, "argv", ["rhodawk"] + cli_args)
    engine.main()


@pytest.fixture
def iso_home(tmp_path):
    """The SAME directory the conftest autouse fixture pins RHODAWK_HOME to,
    so engine.DATA_HOME (import-time constant) matches the ledger home."""
    home = tmp_path / "rhodawk-home"
    home.mkdir(parents=True, exist_ok=True)
    return home


class TestTelemetryCLI:
    def test_telemetry_json_reports_spend(self, iso_home, monkeypatch,
                                          capsys):
        ledger = TokenLedger("target-com", home=iso_home)
        ledger.append(run_id="r1", target="target.com", component="agent",
                      provider="openai", model="gpt-4o",
                      prompt_tokens=1_000_000, completion_tokens=200_000)
        ledger.append(run_id="r1", target="target.com", component="brain",
                      provider="ollama", model="qwen3:8b",
                      prompt_tokens=5000, completion_tokens=1000)
        _run_cli(["--no-banner", "telemetry", "--target", "target-com",
                  "--days", "1", "--json"], iso_home, monkeypatch)
        out = capsys.readouterr().out
        data = json.loads(out)
        assert data["targets"], "telemetry --json must report the target"
        t = data["targets"][0]
        assert t["target"] == "target-com"
        assert t["turns"] == 2
        assert t["prompt_tokens"] == 1_005_000
        # openai 2.50/M input + 10.00/M output: 1M + 200k = $2.50 + $2.00
        assert t["estimated_cost_usd"] == pytest.approx(4.5, rel=1e-3)
        assert t["budget_status"] in ("WITHIN_BUDGET", "OVER_BUDGET")
        assert t["by_component"]["agent"] > 0
        assert t["by_component"]["brain"] == 0.0  # ollama is free

    def test_telemetry_json_over_budget_flag(self, iso_home, monkeypatch,
                                             capsys):
        ledger = TokenLedger("expensive", home=iso_home)
        ledger.append(run_id="r", target="expensive.com", component="agent",
                      provider="claude", model="claude-sonnet-4-6",
                      prompt_tokens=1_000_000, completion_tokens=1_000_000)
        _run_cli(["--no-banner", "telemetry", "--target", "expensive",
                  "--json"], iso_home, monkeypatch)
        t = json.loads(capsys.readouterr().out)["targets"][0]
        assert t["estimated_cost_usd"] > DEFAULT_MAX_DAILY_COST_USD
        assert t["budget_status"] == "OVER_BUDGET"

    def test_telemetry_empty_home(self, iso_home, monkeypatch, capsys):
        _run_cli(["--no-banner", "telemetry", "--json"], iso_home, monkeypatch)
        data = json.loads(capsys.readouterr().out)
        assert data["targets"] == []
        assert data["total_cost_usd"] == 0.0

    def test_status_shows_spend_line(self, iso_home, monkeypatch, capsys):
        ledger = TokenLedger("target-com", home=iso_home)
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="openai", model="gpt-4o", prompt_tokens=10_000,
                      completion_tokens=1000)
        _run_cli(["--no-banner", "status"], iso_home, monkeypatch)
        out = capsys.readouterr().out
        assert "Token spend" in out
        assert "WITHIN_BUDGET" in out or "OVER_BUDGET" in out
        assert "target-com" in out


# ── slug safety ──────────────────────────────────────────────────────────────

class TestTargetSlug:
    def test_url_target_slugged(self):
        assert target_slug("https://target.com/path?q=1") == "target.com"
        assert target_slug("http://127.0.0.1:8082") == "127.0.0.1_8082"
        assert target_slug("") == "unknown"
        assert "/" not in target_slug("a/b/c")


# ── BUDGET_HALTED banner shows the REAL rolling 24h spend ─────────────────────

class TestFix5BudgetBannerRealSpend:
    """The final banner must carry the REAL rolling 24h spend — never a
    truncated '24h spend $0.0000 reached --max-cost-usd 0.00' that
    contradicts the breaker's own message ('24h spend for 127.0.0.1_18080
    is $0.0063 against --max-cost-usd 0.000001'). Small non-zero
    thresholds must keep up to 6 decimals."""

    def test_format_cost_usd_small_nonzero_thresholds(self):
        from telemetry import format_cost_usd
        assert format_cost_usd(0.000001) == "$0.000001"
        assert format_cost_usd(0.0063) == "$0.0063"
        assert format_cost_usd(0.009) == "$0.009"
        assert format_cost_usd(2.5) == "$2.50"
        assert format_cost_usd(0) == "$0.00"
        # the agent's banner path uses the same formatter (telemetry present)
        import agent as agent_mod
        assert agent_mod._fmt_cost_usd(0.000001) == "$0.000001"
        assert agent_mod._fmt_cost_usd(0.0063) == "$0.0063"

    def test_budget_error_carries_real_spend_and_micro_limit(self, tmp_path):
        ledger = TokenLedger("127.0.0.1_18080", home=tmp_path)
        # deepseek input rate $0.27/1M → 23,334 tokens ≈ $0.0063 (the live number)
        ledger.append(run_id="r", target="127.0.0.1:18080", component="agent",
                      provider="deepseek", model="m",
                      prompt_tokens=23_334, completion_tokens=0)
        with pytest.raises(BudgetExceededError) as exc:
            ledger.assert_budget(0.000001)
        spent = getattr(exc.value, "spent_24h", None)
        assert spent is not None and spent > 0
        assert spent == pytest.approx(0.0063, rel=1e-3)
        assert getattr(exc.value, "budget_limit", None) == pytest.approx(0.000001)
        assert getattr(exc.value, "target_slug", "") == "127.0.0.1_18080"

    def test_run_result_carries_real_spend_not_run_cost(self, tmp_path):
        """ReActAgent.run() must surface budget_spent_24h_usd ($0.0063 > 0)
        alongside the run-scoped run_cost_usd ($0.0)."""
        import agent
        from agent import HuntMemory, ToolDispatcher, ReActAgent
        from tools.scope_checker import ScopeChecker

        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="deepseek", model="m",
                      prompt_tokens=23_334, completion_tokens=0)
        memory = HuntMemory(str(tmp_path / "s.json"))
        checker = ScopeChecker(domains=["target.com"])
        dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)

        class NeverCalledClient:
            provider = "deepseek"
            model = "m"

            def chat(self, *a, **kw):  # pragma: no cover - must never run
                raise AssertionError("over-budget LLM call was SENT")

        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=NeverCalledClient(),
                        telemetry_ledger=ledger, max_cost_usd=0.000001)
        result = ag.run()
        assert result["status"] == "budget_halted"
        assert result["run_cost_usd"] == 0.0          # run-scoped, the old bug
        assert result["budget_spent_24h_usd"] == pytest.approx(0.0063, rel=1e-3)
        assert result["budget_spent_24h_usd"] > 0     # the REAL rolling spend
        assert result["budget_limit_usd"] == pytest.approx(0.000001)

    def test_budget_halted_banner_prints_real_spend(self, tmp_path, monkeypatch,
                                                    capsys):
        """Full main() path: the banner must print $0.0063 / $0.000001 —
        never the run-scoped $0.0000 / rounded 0.00 threshold."""
        import agent
        home = tmp_path / "home"
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "nope.json"))
        monkeypatch.delenv("RHODAWK_PROVIDER", raising=False)
        monkeypatch.delenv("BRAIN_PROVIDER", raising=False)
        monkeypatch.delenv("BRAIN_MODEL", raising=False)

        # Ollama auto-discovery returns exactly one model
        import requests as _rq

        class _Resp:
            status_code = 200

            def json(self):
                return {"models": [{"name": "qwen3:8b"}]}

            def raise_for_status(self):
                return None

        monkeypatch.setattr(_rq, "get", lambda url, timeout=None, **kw: _Resp())

        session_file = (home / "recon" / "127.0.0.1_18080" / "sessions" /
                        "20261202T000000-abc" / "agent_session.json")
        fake_result = {
            "domain": "127.0.0.1:18080", "status": "budget_halted",
            "backend": "builtin-react", "provider": "ollama",
            "model": "qwen3:8b", "steps": 3, "findings": 0,
            "run_cost_usd": 0.0,                 # what the old banner printed
            "budget_spent_24h_usd": 0.0063,      # the REAL rolling 24h spend
            "budget_limit_usd": 0.000001,
            "session_file": str(session_file),
        }
        monkeypatch.setattr(agent, "run_agent_hunt", lambda *a, **kw: fake_result)
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--target", "127.0.0.1:18080",
                             "--max-cost-usd", "0.000001", "--max-steps", "1"])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 4
        out = capsys.readouterr().out
        assert "24h spend $0.0063 reached --max-cost-usd $0.000001" in out
        assert "$0.0000 " not in out and "$0.0000." not in out  # old banner bug
        assert "--max-cost-usd $0.00." not in out  # threshold never rounds to 0.00


# ── `rhodawk status` prints Token spend exactly once ─────────────────────────

class TestFix6StatusSpendPrefixOnce:
    def test_status_prints_token_spend_once(self, iso_home, monkeypatch, capsys):
        """`rhodawk status` must print the Token spend exactly once — never
        'Token spend: Token spend (last 1d): $0.0063 …'."""
        ledger = TokenLedger("target-com", home=iso_home)
        ledger.append(run_id="r", target="target.com", component="agent",
                      provider="deepseek", model="m", prompt_tokens=23_334,
                      completion_tokens=0)
        _run_cli(["--no-banner", "status"], iso_home, monkeypatch)
        out = capsys.readouterr().out
        assert "Token spend: Token spend" not in out
        assert out.count("Token spend") == 1, (
            f"'Token spend' appears {out.count('Token spend')} times:\n{out}")
        assert "Token spend (last 1d):" in out
        assert "WITHIN_BUDGET" in out or "OVER_BUDGET" in out
