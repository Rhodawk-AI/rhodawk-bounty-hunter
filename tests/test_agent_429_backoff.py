"""Regression tests for the provider-agnostic 429 cooldown & circuit breaker
in the MAIN ``ReActAgent.run()`` loop (live VPS bug 2).

PR #62 gave ``EphemeralEndpointWorker.run()`` an escalating cooldown, a
consecutive-429 counter and a circuit breaker — but the main ReAct loop kept
hitting a rate-limited provider with ZERO sleep: every ``step()`` returned
``"LLM error: ... HTTP 429"`` immediately, 14+ consecutive 429s burned the
whole step budget in ~2 minutes via the blocked-retry force-advance.

The fix reuses the exact PR #62 helpers (``_is_rate_limit_error``,
``_rate_limit_retry_after``, ``_worker_429_cooldown``) inside the main loop:

  * escalating cooldown (``RHODAWK_AGENT_429_COOLDOWN_S`` 5 -> 15 -> 30,
    ``Retry-After`` honored clamped to 120 s, capped at
    ``RHODAWK_AGENT_429_COOLDOWN_CAP_S=30``);
  * a DEDICATED ``consecutive_429`` counter (reset to 0 on any successful
    LLM response) with its own circuit breaker
    (``RHODAWK_AGENT_MAX_CONSECUTIVE_429``, default 5) that exits the loop
    cleanly with a clear rate-limit status;
  * rate-limit turns never consume ``MAX_BLOCKED_RETRIES_PER_STEP`` — the
    two breakers own disjoint failure modes;
  * ``BudgetExceededError`` still propagates untouched and failed calls are
    still logged at $0.00 (tier=workhorse).

All tests are instant (``time.sleep`` captured by a fixture, or 0 s via env)
and 100% provider-agnostic: the scripted client raises duck-typed exceptions
any provider SDK could produce.
"""

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"

for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools"), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent as agent_mod  # noqa: E402
from agent import (  # noqa: E402
    AgentTurnResponse, HuntMemory, ReActAgent, TokenUsage, ToolDispatcher)
from tools.scope_checker import ScopeChecker  # noqa: E402


# ══════════════════════════════════════════════════════════════════════════════
# Shared fixtures / helpers (same harness conventions as the PR #62 tests)
# ══════════════════════════════════════════════════════════════════════════════

_AGENT_429_ENV_KEYS = (
    "RHODAWK_AGENT_429_COOLDOWN_S",
    "RHODAWK_AGENT_429_COOLDOWN_CAP_S",
    "RHODAWK_AGENT_MAX_CONSECUTIVE_429",
)


@pytest.fixture
def agent_429_env(monkeypatch):
    """Guaranteed-clean slate for the agent-level 429 env knobs so tests
    exercise documented defaults (or explicitly set values) instead of
    inheriting whatever the surrounding process left behind."""
    saved = {k: os.environ.get(k) for k in _AGENT_429_ENV_KEYS}
    for k in _AGENT_429_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


@pytest.fixture
def sleep_log(monkeypatch):
    """Capture every time.sleep() the main loop issues — tests stay instant."""
    log = []
    monkeypatch.setattr(agent_mod.time, "sleep",
                        lambda s: log.append(float(s)))
    return log


class _RateLimitError(Exception):
    """Provider-shaped rate-limit exception (duck-typed optional attrs)."""

    def __init__(self, msg="HTTP 429 Too Many Requests", status=None,
                 status_code=None, code=None, retry_after=None,
                 response=None):
        super().__init__(msg)
        if status is not None:
            self.status = status
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        if retry_after is not None:
            self.retry_after = retry_after
        if response is not None:
            self.response = response


class _FakeLedger:
    """Minimal telemetry ledger: records failed-call rows, never bills."""

    def __init__(self):
        self.rows = []

    def append(self, **kw):
        self.rows.append(kw)
        return {"cumulative_run_cost_usd": 0.0}

    def assert_budget(self, *_a, **_kw):
        return None


class _ScriptedClient:
    """Deterministic provider client: each call consumes the next scripted
    outcome. Outcomes: Exception → raise; ("text", s) → plain text turn (no
    tool call); ("finish", verdict) → finish tool-call turn. The last
    outcome repeats once the script is exhausted."""

    provider = "scripted-fixture"
    model = "agent-429-fixture"

    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def chat(self, messages, tools=None, temperature=0.1, max_tokens=1024,
             **kwargs):
        self.calls += 1
        idx = min(self.calls, len(self.script)) - 1
        outcome = self.script[idx]
        if isinstance(outcome, Exception):
            raise outcome
        if isinstance(outcome, tuple) and outcome[0] == "text":
            return AgentTurnResponse(
                text=outcome[1], tool_calls=[],
                usage=TokenUsage(prompt_tokens=64, completion_tokens=8),
                provider=self.provider, model=self.model, latency_ms=1)
        verdict = outcome[1] if (isinstance(outcome, tuple)
                                 and outcome[0] == "finish") else "no findings"
        return AgentTurnResponse(
            text="",
            tool_calls=[{"id": f"c{self.calls}", "name": "finish",
                         "arguments": {"verdict": verdict}}],
            usage=TokenUsage(prompt_tokens=64, completion_tokens=8),
            provider=self.provider, model=self.model, latency_ms=1)


def _make_agent(tmp_path, client, max_steps=20, ledger=None):
    memory = HuntMemory(str(tmp_path / "session.json"))
    checker = ScopeChecker(domains=["target.com"])
    dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
    return ReActAgent("target.com", memory, dispatcher, max_steps=max_steps,
                      provider_client=client, telemetry_ledger=ledger)


# ══════════════════════════════════════════════════════════════════════════════
# Escalating cooldown on HTTP 429
# ══════════════════════════════════════════════════════════════════════════════

class TestAgent429EscalatingCooldown:
    def test_escalating_ladder_then_clean_recovery(
            self, tmp_path, agent_429_env, sleep_log):
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),   # streak 1 -> 5s
            _RateLimitError("HTTP 429"),   # streak 2 -> 15s
            ("finish", "recovered"),       # success -> loop completes
        ])
        ag = _make_agent(tmp_path, client, max_steps=20)
        ag.memory.step_count = 10          # past the persistence floor so the
        ag.memory.completed_steps = ["n"] * 10  # scripted finish is allowed
        result = ag.run()
        assert sleep_log == [5.0, 15.0]           # 5s -> 15s default ladder
        assert result["status"] == "running"      # finish tool ended the run
        assert client.calls == 3                  # recovered on turn 3
        assert ag._consecutive_429 == 0           # reset by the success

    def test_ladder_caps_at_ceiling(self, tmp_path, agent_429_env, sleep_log):
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            ("finish", "recovered"),
        ])
        ag = _make_agent(tmp_path, client)
        ag.run()
        assert sleep_log == [5.0, 15.0, 30.0]     # 5 -> 15 -> 30 (cap)

    def test_retry_after_header_wins_over_ladder(
            self, tmp_path, agent_429_env, sleep_log):
        resp = type("R", (), {})()
        resp.headers = {"Retry-After": "9"}
        client = _ScriptedClient([
            _RateLimitError("HTTP 429", response=resp),
            ("finish", "recovered"),
        ])
        ag = _make_agent(tmp_path, client)
        ag.run()
        assert sleep_log == [9.0]                 # provider hint honored

    def test_env_knobs_reconfigure_ladder(
            self, tmp_path, monkeypatch, agent_429_env, sleep_log):
        monkeypatch.setenv("RHODAWK_AGENT_429_COOLDOWN_S", "2")
        monkeypatch.setenv("RHODAWK_AGENT_429_COOLDOWN_CAP_S", "4")
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            ("finish", "recovered"),
        ])
        ag = _make_agent(tmp_path, client)
        ag.run()
        assert sleep_log == [2.0, 4.0, 4.0]       # 2 -> (2*3=6 capped) 4

    def test_non_rate_limit_errors_never_sleep(
            self, tmp_path, agent_429_env, sleep_log):
        client = _ScriptedClient([Exception("HTTP 503 overloaded"),
                                  ("finish", "done")])
        ag = _make_agent(tmp_path, client)
        ag.memory.step_count = 10          # mid-run: a 503 is a tolerated
        ag.memory.completed_steps = ["n"] * 10  # observation, not fatal
        result = ag.run()
        assert sleep_log == []                    # plain failures burn nothing
        assert result["status"] == "running"

    def test_zero_cooldown_env_keeps_tests_fast(
            self, tmp_path, monkeypatch, agent_429_env, sleep_log):
        monkeypatch.setenv("RHODAWK_AGENT_429_COOLDOWN_S", "0")
        monkeypatch.setenv("RHODAWK_AGENT_429_COOLDOWN_CAP_S", "0")
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            ("finish", "done"),
        ])
        ag = _make_agent(tmp_path, client)
        ag.run()
        assert sleep_log == [0.0, 0.0] or sleep_log == []


# ══════════════════════════════════════════════════════════════════════════════
# consecutive_429 counter + dedicated circuit breaker
# ══════════════════════════════════════════════════════════════════════════════

class TestAgent429CircuitBreaker:
    def test_breaker_trips_cleanly_after_threshold(
            self, tmp_path, monkeypatch, agent_429_env, sleep_log):
        monkeypatch.setenv("RHODAWK_AGENT_MAX_CONSECUTIVE_429", "3")
        client = _ScriptedClient([_RateLimitError("HTTP 429")])  # every call
        ag = _make_agent(tmp_path, client, max_steps=20)
        result = ag.run()
        # breaker, NOT max_steps: exactly 3 LLM calls despite 20-step budget
        assert client.calls == 3
        assert ag.done is True
        assert result["status"] == "rate_limited"
        assert "rate limit" in result["verdict"].lower()
        assert sleep_log == [5.0, 15.0, 30.0]     # full ladder incl. trip
        assert ag.memory.step_count == 0          # no steps burned on spin

    def test_success_resets_counter_so_ladder_restarts(
            self, tmp_path, monkeypatch, agent_429_env, sleep_log):
        monkeypatch.setenv("RHODAWK_AGENT_MAX_CONSECUTIVE_429", "5")
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),   # streak 1 -> 5s
            _RateLimitError("HTTP 429"),   # streak 2 -> 15s
            ("text", "thinking..."),       # SUCCESS (no tool call) -> reset
            _RateLimitError("HTTP 429"),   # streak 1 again -> 5s
            _RateLimitError("HTTP 429"),   # streak 2 -> 15s
            _RateLimitError("HTTP 429"),   # streak 3 -> 30s
            _RateLimitError("HTTP 429"),   # streak 4 -> 30s
            _RateLimitError("HTTP 429"),   # streak 5 -> breaker trips
        ])
        ag = _make_agent(tmp_path, client, max_steps=20)
        result = ag.run()
        assert client.calls == 8                  # reset delayed the trip
        assert sleep_log == [5.0, 15.0, 5.0, 15.0, 30.0, 30.0, 30.0]
        assert result["status"] == "rate_limited"
        assert ag.done is True

    def test_default_threshold_is_5_without_env(
            self, tmp_path, agent_429_env, sleep_log):
        client = _ScriptedClient([_RateLimitError("HTTP 429")])
        ag = _make_agent(tmp_path, client, max_steps=50)
        result = ag.run()
        assert client.calls == 5                  # RHODAWK_AGENT_MAX_...=5
        assert result["status"] == "rate_limited"

    def test_rate_limit_turns_never_burn_the_blocked_retry_cap(
            self, tmp_path, agent_429_env, sleep_log):
        # The two breakers own disjoint failure modes: a 429 turn must not
        # ALSO feed MAX_BLOCKED_RETRIES_PER_STEP, or the blocked-streak
        # force-advance would burn the step counter with zero progress
        # before the dedicated breaker ever trips (the live defect).
        client = _ScriptedClient([_RateLimitError("HTTP 429")])
        ag = _make_agent(tmp_path, client, max_steps=30)
        result = ag.run()
        assert result["status"] == "rate_limited"
        assert ag.memory.step_count == 0          # nothing force-advanced
        assert ag._blocked_turn_streak == 0       # never incremented either

    def test_rate_limit_before_first_turn_is_not_fatal(
            self, tmp_path, agent_429_env, sleep_log):
        # A 429 on turn 1 is a transient capacity signal, not the
        # unresolved-model/rejected-request shape the first-turn fatal guard
        # exists for: the loop cools down and retries (bounded by the
        # dedicated breaker) instead of raising RuntimeError.
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            ("text", "recovering"),       # success — counter resets, no tool
        ])
        ag = _make_agent(tmp_path, client, max_steps=4)
        result = ag.run()                         # must NOT raise
        assert sleep_log == [5.0]                 # exactly one cooldown
        assert ag._consecutive_429 == 0           # reset by the recovery
        assert ag.memory.step_count >= 1          # loop kept making progress

    def test_mixed_429_and_500_keeps_streak_until_success(
            self, tmp_path, monkeypatch, agent_429_env, sleep_log):
        monkeypatch.setenv("RHODAWK_AGENT_MAX_CONSECUTIVE_429", "3")
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),  # streak 1 -> 5s
            Exception("HTTP 500"),        # not a 429 -> streak kept, no sleep
            _RateLimitError("HTTP 429"),  # streak 2 -> 15s
            _RateLimitError("HTTP 429"),  # streak 3 -> trip
        ])
        ag = _make_agent(tmp_path, client, max_steps=20)
        ag.memory.step_count = 10          # mid-run: the 500 is non-fatal
        ag.memory.completed_steps = ["n"] * 10
        result = ag.run()
        assert client.calls == 4
        assert result["status"] == "rate_limited"
        assert sleep_log == [5.0, 15.0, 30.0]


# ══════════════════════════════════════════════════════════════════════════════
# Budget + telemetry invariants
# ══════════════════════════════════════════════════════════════════════════════

class TestBudgetAndTelemetryInvariants:
    def test_budget_exceeded_error_propagates_untouched(
            self, tmp_path, agent_429_env, sleep_log):
        # step() must re-raise BudgetExceededError WITHOUT routing it through
        # the 429 machinery (no cooldown sleep, no rate-limited status) —
        # run() then halts cleanly with the designed budget_halted status.
        client = _ScriptedClient([agent_mod.BudgetExceededError("over $5/day")])
        ag = _make_agent(tmp_path, client)
        with pytest.raises(agent_mod.BudgetExceededError):
            ag.step()
        assert sleep_log == []                    # budget trip is not a 429
        # and the full run() loop converts it into the clean halt status
        ag2 = _make_agent(tmp_path, client)
        result = ag2.run()
        assert result["status"] == "budget_halted"
        assert sleep_log == []
        assert "budget" in result["verdict"].lower()

    def test_failed_429_calls_logged_at_zero_cost(
            self, tmp_path, agent_429_env, sleep_log):
        ledger = _FakeLedger()
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            ("finish", "done"),
        ])
        ag = _make_agent(tmp_path, client, ledger=ledger)
        ag.run()
        rate_rows = [r for r in ledger.rows if "429" in str(r.get("error"))]
        assert rate_rows, "the failed 429 call must land in the ledger"
        row = rate_rows[0]
        assert row["tier"] == "workhorse"
        assert row["prompt_tokens"] == 0 and row["completion_tokens"] == 0
        assert ag._run_cost == 0.0                # never billable

    def test_observation_carries_the_rate_limit_signal(
            self, tmp_path, agent_429_env, sleep_log):
        # The observation a 429 turn hands back to the loop is the tolerant
        # "LLM error ..." shape (the loop continues); once the breaker trips
        # the returned observation is an explicit [SYSTEM] rate-limit notice.
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
            _RateLimitError("HTTP 429"),
        ])
        ag = _make_agent(tmp_path, client, max_steps=10)
        obs1 = ag.step()
        assert obs1.startswith("LLM error") and "429" in obs1
        obs_trip = None
        for _ in range(4):
            obs_trip = ag.step()
        assert obs_trip is not None
        assert obs_trip.startswith("[SYSTEM] Rate-limit circuit breaker")
