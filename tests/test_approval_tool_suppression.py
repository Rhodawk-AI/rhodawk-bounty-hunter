"""Live-VPS bug 4 — universal suppression of approval-blocked tools in
unattended agent runs (ReActAgent + EphemeralEndpointWorker).

Defect (Step 38, live run): tools gated by ``REQUIRES APPROVAL`` (e.g.
``run_api_fuzz``, ``run_sqlmap_targeted``) stayed in the tool schema sent to
the LLM. The model called ``run_api_fuzz`` 8 consecutive turns — even after
the loop detector warned — burning LLM quota and triggering provider 429s
while the step counter never moved (blocked dispatches early-return before
``HuntMemory.add_observation``/``step_count += 1``).

Fixes under test (all provider- and target-agnostic):
  1. Session-disabled tools: any tool whose dispatch returns
     ``REQUIRES APPROVAL`` is removed from the active ``tools`` schema on
     every subsequent turn of that session (main loop AND ephemeral
     workers), and a stale replay of that tool is refused without dispatch.
  2. Pre-filter: tools whose STATIC method the dispatcher's SafeMethodPolicy
     refuses are dropped from the schema at session start (there is no
     interactive approval handler in the dispatch path).
  3. Strict per-step retry cap: after MAX_BLOCKED_RETRIES_PER_STEP
     consecutive non-advancing turns the step counter is force-advanced so
     a single step can never spin indefinitely.
  4. The rejection is persisted into the observation window (the model's
     context), which previously never saw why the tool produced nothing.

All traffic is faked — fully offline-deterministic.
"""

import json
import os
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import agent  # noqa: E402
from agent import (  # noqa: E402
    AgentTurnResponse,
    HuntMemory,
    ReActAgent,
    TokenUsage,
    ToolDispatcher,
    TOOLS,
    _worker_tools,
)
from memory.audit_log import AutopilotGuard  # noqa: E402
from tools.scope_checker import ScopeChecker  # noqa: E402

SCOPE_DOMAINS = ["target.com", "*.target.com"]

# POST-method tools → SafeMethodPolicy (default) refuses them unattended.
POST_TOOLS = {"run_api_fuzz", "run_sqlmap_targeted", "run_cms_exploit",
              "run_rce_scan", "run_post_param_discovery", "run_sqlmap_on_file"}


def n() -> int:
    n._c = getattr(n, "_c", 0) + 1
    return n._c


def _turn(name, args=None):
    """One scripted provider turn carrying a single tool call."""
    return AgentTurnResponse(
        text="",
        tool_calls=[{"id": f"c{n()}", "name": name,
                     "arguments": args or {}}],
        usage=TokenUsage(prompt_tokens=64, completion_tokens=8),
        provider="scripted", model="bug4-fixture", latency_ms=1)


def _text_turn(content):
    return AgentTurnResponse(text=content, tool_calls=[],
                             usage=TokenUsage(1, 1),
                             provider="scripted", model="bug4-fixture")


class ScriptedClient:
    """Deterministic provider client: scripted turns, recorded chat calls."""

    provider = "scripted-fixture"
    model = "bug4-fixture"

    def __init__(self, turns):
        self.turns = list(turns)
        self.n = 0
        self.tools_seen = []   # tools= payload of every chat() call

    def chat(self, messages, tools=None, temperature=0.1, max_tokens=1024,
             **kwargs):
        self.n += 1
        self.tools_seen.append(
            [t["function"]["name"] for t in (tools or [])])
        idx = min(self.n, len(self.turns)) - 1
        return self.turns[idx]


def _make_agent(tmp_path, client, scope=True, max_steps=15):
    memory = HuntMemory(str(tmp_path / "session.json"))
    checker = ScopeChecker(domains=SCOPE_DOMAINS) if scope else None
    dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
    return ReActAgent("target.com", memory, dispatcher,
                      max_steps=max_steps, provider_client=client), memory


def _permissive_dispatcher(memory):
    """Dispatcher whose method policy allows POST — nothing is pre-filtered
    at agent construction (the schema starts intact)."""
    checker = ScopeChecker(domains=SCOPE_DOMAINS)
    dispatcher = ToolDispatcher("target.com", memory, scope_checker=checker)
    dispatcher._guard = AutopilotGuard(scope_checker=checker,
                                       safe_methods_only=False)
    return dispatcher


def _tighten_policy(ag):
    """Swap the dispatcher's guard to the default strict policy AFTER agent
    construction — models an approval source the static pre-filter probe
    cannot predict (operator tightening the policy mid-session, a future
    require_approval source). The runtime suppression must still catch it."""
    checker = ScopeChecker(domains=SCOPE_DOMAINS)
    ag.dispatcher._guard = AutopilotGuard(scope_checker=checker,
                                          safe_methods_only=True)
    return ag


# ── 1. pre-filter: approval-gated tools never reach the schema ───────────────

class TestPrefilterApprovalGatedTools:
    def test_post_tools_absent_get_tools_present_in_first_schema(self, tmp_path):
        """With the default safe-method policy, every POST-method tool is
        pre-filtered from the FIRST LLM call's tools list — the model never
        sees the tools that would always answer REQUIRES APPROVAL."""
        client = ScriptedClient([_turn("update_working_memory", {"notes": "hi"})])
        ag, _ = _make_agent(tmp_path, client)
        for name in POST_TOOLS:
            assert name in ag.session_disabled_tools, name
            assert name not in ag._active_tools()
        ag.step()  # local bookkeeping tool — no traffic
        assert "run_api_fuzz" not in client.tools_seen[0]
        for always_allowed in ("run_recon", "run_vuln_scan", "run_secret_hunt"):
            assert always_allowed in client.tools_seen[0]

    def test_no_scope_checker_still_prefilters(self, tmp_path):
        """Pre-filtering keys on the method policy only — it must work even
        when the dispatcher was built without a scope checker."""
        client = ScriptedClient([_turn("finish", {"verdict": "x"})])
        ag, _ = _make_agent(tmp_path, client, scope=False)
        assert POST_TOOLS <= set(ag.session_disabled_tools)

    def test_permissive_method_policy_prefilters_nothing(self, tmp_path):
        """safe_methods_only=False → the policy allows every method → the
        schema stays intact (no over-suppression)."""
        memory = HuntMemory(str(tmp_path / "perm.json"))
        dispatcher = _permissive_dispatcher(memory)
        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=ScriptedClient([_turn("run_recon")]))
        assert ag.session_disabled_tools == {}
        assert len(ag._active_tools()) == len(TOOLS)

    def test_tools_constant_never_mutated(self, tmp_path):
        """The module-level TOOLS list must never be touched by filtering."""
        snapshot = [t["function"]["name"] for t in TOOLS]
        client = ScriptedClient([_turn("run_recon")])
        ag, _ = _make_agent(tmp_path, client)
        ag._active_tools()
        assert [t["function"]["name"] for t in TOOLS] == snapshot

    def test_prefilter_cannot_disable_a_method_allowed_tool(self, tmp_path):
        """The probe mirrors the dispatcher's own policy: a tool the policy
        would ALLOW must never be pre-disabled (zero false positives)."""
        client = ScriptedClient([
            _turn("update_working_memory", {"notes": "hi"})])
        ag, _ = _make_agent(tmp_path, client)
        policy = ag.dispatcher._guard._method_policy
        for t in TOOLS:
            name = t["function"]["name"]
            method = ag.dispatcher.TOOL_METHODS.get(name, "GET")
            allowed = policy.check(method, "https://target.com")["decision"] == "allow"
            if allowed:
                assert name not in ag.session_disabled_tools, name


# ── 2. runtime suppression: REQUIRES APPROVAL removes the tool ──────────────

class TestRuntimeSuppression:
    def _unfiltered_agent(self, tmp_path, turns, max_steps=15):
        """Agent whose schema starts INTACT (permissive policy at init → the
        pre-filter disables nothing), so a POST tool reaches dispatch and
        answers REQUIRES APPROVAL at runtime — the runtime-suppression
        backstop the spec requires on top of the static pre-filter."""
        memory = HuntMemory(str(tmp_path / "rt.json"))
        dispatcher = _permissive_dispatcher(memory)
        client = ScriptedClient(turns)
        ag = ReActAgent("target.com", memory, dispatcher, max_steps=max_steps,
                        provider_client=client)
        return ag, memory, client

    def test_tool_omitted_from_next_llm_call_after_requires_approval(
            self, tmp_path):
        """THE regression: once a tool returns REQUIRES APPROVAL it is
        omitted from the NEXT LLM call's tools list."""
        client_calls = [
            _turn("run_api_fuzz", {}),    # turn 1 → REQUIRES APPROVAL
            _turn("run_api_fuzz", {}),    # turn 2 → refused without dispatch
        ]
        ag, memory, client = self._unfiltered_agent(tmp_path, client_calls)
        assert "run_api_fuzz" not in ag.session_disabled_tools
        assert "run_api_fuzz" in {t["function"]["name"]
                                  for t in ag._active_tools()}

        _tighten_policy(ag)
        obs1 = ag.step()
        assert obs1 and "REQUIRES APPROVAL" in obs1
        assert "run_api_fuzz" in ag.session_disabled_tools
        assert ag.session_disabled_tools["run_api_fuzz"].startswith(
            "REQUIRES APPROVAL")

        obs2 = ag.step()
        # refused WITHOUT re-entering the gate cycle
        assert obs2.startswith("BLOCKED:")
        assert "removed from your tool list" in obs2
        # ... and the schema no longer advertises it to the model
        assert "run_api_fuzz" not in client.tools_seen[1]
        for other in ("run_recon", "run_vuln_scan", "run_secret_hunt"):
            assert other in client.tools_seen[1]
        # dispatch was attempted exactly once — the replay never re-entered
        # the guard cycle (no second REQUIRES APPROVAL observation)
        approvals = [e for e in memory.observation_buf
                     if e["text"].lstrip().startswith("REQUIRES APPROVAL")]
        assert len(approvals) == 1

    def test_rejection_persisted_into_model_context(self, tmp_path):
        """dispatch() early-returns before add_observation for blocked calls;
        the agent must persist the rejection so the model's context shows
        why the tool produced nothing."""
        ag, memory, _ = self._unfiltered_agent(
            tmp_path, [_turn("run_api_fuzz", {})])
        _tighten_policy(ag)
        ag.step()
        last = memory.observation_buf[-1]
        assert last["tool"] == "run_api_fuzz"
        assert "REQUIRES APPROVAL" in last["text"]

    def test_full_run_cannot_spin_on_approval_blocked_tool(self, tmp_path):
        """A model that answers EVERY turn with the approval-gated tool is
        bounded: schema removal after the first refusal + refusal-without-
        dispatch + the per-step retry cap → the run terminates with the
        counter advanced, far below max_steps, with exactly ONE dispatch."""
        turns = [_turn("run_api_fuzz", {}) for _ in range(8)]
        ag, memory, client = self._unfiltered_agent(
            tmp_path, turns, max_steps=8)
        _tighten_policy(ag)
        result = ag.run()
        # bounded convergence: exactly max_steps LLM turns, never an
        # unbounded spin
        assert client.n == 8
        # exactly one real dispatch attempt — every later turn is refused
        # deterministically without dispatch
        approvals = [e for e in memory.observation_buf
                     if e["text"].lstrip().startswith("REQUIRES APPROVAL")]
        assert len(approvals) == 1
        # every schema shown to the model AFTER the first refusal omits it
        assert "run_api_fuzz" in client.tools_seen[0]
        for schema in client.tools_seen[1:]:
            assert "run_api_fuzz" not in schema
        # the step counter advanced (retry cap) — the run made progress
        assert memory.step_count >= 1
        assert result["steps"] == memory.step_count

    def test_disable_tool_idempotent_and_traced(self, tmp_path):
        ag, memory, _ = self._unfiltered_agent(tmp_path, [_turn("run_recon")])
        trace = os.path.join(os.path.dirname(memory.session_file),
                             "agent_trace.jsonl")
        ag.tracer = agent.AgentTracer(trace)
        assert ag.disable_tool("run_api_fuzz", "REQUIRES APPROVAL: x") is True
        assert ag.disable_tool("run_api_fuzz", "again") is False  # idempotent
        assert ag.session_disabled_tools["run_api_fuzz"] == \
            "REQUIRES APPROVAL: x"
        ag.tracer.close()
        with open(trace) as fh:
            events = [json.loads(line) for line in fh]
        assert any(e.get("event") == "tool_suppressed"
                   and e.get("tool") == "run_api_fuzz" for e in events)

    def test_text_fallback_path_suppresses_too(self, tmp_path):
        """ReAct text-fallback ("Action: run_api_fuzz") must suppress the
        tool exactly like the native tool-calling path."""
        memory = HuntMemory(str(tmp_path / "tf.json"))
        dispatcher = _permissive_dispatcher(memory)
        client = ScriptedClient([
            _text_turn("Action: run_api_fuzz\nAction Input: {}"),
            _text_turn("Action: run_api_fuzz\nAction Input: {}"),
        ])
        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=client)
        _tighten_policy(ag)
        obs1 = ag.step()
        assert "REQUIRES APPROVAL" in obs1
        assert "run_api_fuzz" in ag.session_disabled_tools
        obs2 = ag.step()
        assert obs2.startswith("BLOCKED:")
        assert "removed from your tool list" in obs2


# ── 3. per-step retry cap: a step can never spin indefinitely ────────────────

class TestPerStepRetryCap:
    def _fail_closed_agent(self, tmp_path, turns, max_steps=9):
        """No scope checker → AutopilotGuard fail_closed blocks EVERY network
        tool; run_secret_hunt (GET) therefore never pre-filters but is
        refused at runtime — the pure non-advancing-turn pattern."""
        memory = HuntMemory(str(tmp_path / "cap.json"))
        dispatcher = ToolDispatcher("target.com", memory, scope_checker=None)
        client = ScriptedClient(turns)
        ag = ReActAgent("target.com", memory, dispatcher, max_steps=max_steps,
                        provider_client=client)
        return ag, memory, client

    def test_counter_advances_after_max_blocked_retries(self, tmp_path):
        """Two consecutive blocked turns are tolerated; the third force-
        advances the step counter (max 2 retries before advancing)."""
        turns = [_turn("run_secret_hunt", {}) for _ in range(9)]
        ag, memory, client = self._fail_closed_agent(tmp_path, turns)
        result = ag.run()
        # 9 turns, cap fires every 3rd turn → counter advanced 3 times
        assert memory.step_count == 3
        assert result["steps"] == 3
        assert client.n == 9

    def test_streak_resets_on_progress(self, tmp_path):
        """One advancing turn between blocked turns resets the streak — the
        cap never penalises a run that is making progress. (read_recon_summary
        is a local tool: it executes and advances the counter even though the
        fail-closed guard blocks every network tool.)"""
        turns = [
            _turn("run_secret_hunt", {}),      # blocked   → streak 1
            _turn("run_secret_hunt", {}),      # blocked   → streak 2
            _turn("read_recon_summary", {}),   # advances  → streak reset
            _turn("run_secret_hunt", {}),      # blocked   → streak 1
            _turn("run_secret_hunt", {}),      # blocked   → streak 2
            _turn("run_secret_hunt", {}),      # blocked   → cap → advance
        ]
        ag, memory, client = self._fail_closed_agent(tmp_path, turns,
                                                     max_steps=6)
        result = ag.run()
        # cap fired exactly once (after the 3rd consecutive blocked turn)
        assert memory.step_count == 2
        assert result["steps"] == 2
        assert ag._blocked_turn_streak == 0
        assert client.n == 6

    def test_budget_exceeded_still_propagates_through_cap(self, tmp_path):
        """The retry cap must not swallow BudgetExceededError (the pre-turn
        breaker halts cleanly with status=budget_halted)."""
        from agent import BudgetExceededError

        class BoomClient:
            provider = "boom"
            model = "b"

            def chat(self, *a, **kw):
                raise BudgetExceededError("24h budget spent")

        ag, memory, _ = self._fail_closed_agent(tmp_path, [], max_steps=5)
        ag.provider_client = BoomClient()
        result = ag.run()
        assert result["status"] == "budget_halted"


# ── 4. workers share the session-suppressed tool set ─────────────────────────

class TestWorkerSuppressionSharing:
    def test_worker_tools_filter(self):
        tools = _worker_tools({"run_api_fuzz", "run_secret_hunt"})
        names = {t["function"]["name"] for t in tools}
        assert "run_api_fuzz" not in names
        assert "run_secret_hunt" not in names
        assert "run_recon" not in names          # sweep-class exclusion intact
        assert "run_jwt_audit" in names          # unaffected tool survives
        # unfiltered call keeps the base contract
        base_names = {t["function"]["name"] for t in _worker_tools()}
        assert "run_secret_hunt" in base_names

    def test_worker_approval_refusal_disables_tool_session_wide(
            self, tmp_path, monkeypatch):
        """A worker hitting REQUIRES APPROVAL suppresses the tool for the
        WHOLE session — later workers no longer see it in their schema."""

        class FakeHunt:
            def run_api_fuzz(self, domain, deep=False):
                return True

            def run_jwt_audit(self, domain):
                return True

        memory = HuntMemory(str(tmp_path / "w.json"))
        dispatcher = _permissive_dispatcher(memory)
        monkeypatch.setattr(agent, "_h", lambda: FakeHunt())

        turns_by_endpoint = {"first": [_turn("run_api_fuzz", {})],
                             "second": [_turn("run_jwt_audit", {}),
                                        _turn("finish", {"verdict": "ok"})]}

        class EndpointClient:
            provider = "scripted"
            model = "w"

            def __init__(self):
                self.schemas_seen = []
                self._per_ep = {}

            def chat(self, messages, tools=None, **kw):
                self.schemas_seen.append(
                    {t["function"]["name"] for t in (tools or [])})
                route = messages[1]["content"]
                key = "first" if "first.test" in route else "second"
                idx = self._per_ep.get(key, 0)
                self._per_ep[key] = idx + 1
                turns = turns_by_endpoint[key]
                return turns[min(idx, len(turns) - 1)]

        client = EndpointClient()
        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=client)
        # permissive policy → nothing pre-filtered: the POST tool starts in
        # the worker schema…
        assert "run_api_fuzz" in {t["function"]["name"]
                                  for t in _worker_tools(
                                      ag.session_disabled_tools)}
        # …then the policy tightens before the sweep (runtime backstop)
        _tighten_policy(ag)

        truth = {"urls": [
            {"url": "https://first.test/a", "status": 200},
            {"url": "https://second.test/b", "status": 200},
        ], "hosts": [], "tech": []}
        monkeypatch.setattr(agent, "_load_recon_truth", lambda d: truth)

        worker = agent.EphemeralEndpointWorker(ag, endpoint_budget=3,
                                               max_endpoints=2)
        summary = worker.run()
        assert summary["enabled"] is True
        # the FIRST schema still carried the tool…
        assert "run_api_fuzz" in client.schemas_seen[0]
        # …the approval refusal disabled it mid-sweep…
        assert "run_api_fuzz" in ag.session_disabled_tools
        # …and the LATER schema no longer advertises it session-wide
        assert "run_api_fuzz" not in client.schemas_seen[-1]
        assert "run_jwt_audit" in client.schemas_seen[-1]

    def test_worker_refuses_stale_disabled_tool_without_dispatch(
            self, tmp_path, monkeypatch):
        """A worker replaying a session-disabled tool is refused WITHOUT
        dispatch — mirroring the main loop's stale-call guard."""
        memory = HuntMemory(str(tmp_path / "w2.json"))
        dispatcher = _permissive_dispatcher(memory)
        ag = ReActAgent("target.com", memory, dispatcher,
                        provider_client=ScriptedClient([_turn("run_recon")]))
        ag.disable_tool("run_api_fuzz", "pre-suppressed", quiet=True)

        truth = {"urls": [{"url": "https://only.test/x", "status": 200}],
                 "hosts": [], "tech": []}
        monkeypatch.setattr(agent, "_load_recon_truth", lambda d: truth)

        observed = []
        real_dispatch = dispatcher.dispatch

        def counting_dispatch(name, args_dict):
            observed.append(name)
            return real_dispatch(name, args_dict)

        dispatcher.dispatch = counting_dispatch

        class OneShotClient:
            provider = "scripted"
            model = "w2"

            def chat(self, messages, tools=None, **kw):
                if len(messages) <= 2:
                    return _turn("run_api_fuzz", {})
                return _turn("finish", {"verdict": "done"})

        worker = agent.EphemeralEndpointWorker(ag, endpoint_budget=2,
                                               max_endpoints=1)
        worker.run()
        # run_api_fuzz never re-entered the dispatcher
        assert "run_api_fuzz" not in observed
