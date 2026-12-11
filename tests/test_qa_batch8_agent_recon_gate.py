"""QA Batch 8, Finding 3 regression — agent.py run_recon hygiene.

Three verified day-0 (v2.3.4 walkthrough) defects in the live hunt path:

1.  `rhodawk-agent` re-ran the multi-minute recon sweep even though a fresh
    `recon_truth.json` was already on disk — dispatch() called straight into
    hunt.run_recon with no freshness check. dispatch() now short-circuits
    while the truth document is fresher than a 6h TTL
    ($RHODAWK_RECON_TRUTH_TTL_S override) unless the tool call passes
    force=true (new optional run_recon schema flag), pointing the model at
    read_recon_summary instead.

2.  An LLM hallucinating {"max_urls": 100} escalated the sweep budget past
    the operator's CLI --max-urls. The dispatcher now clamps
    min(model_value, self.max_urls) — the CLI value is a hard ceiling.

3.  EphemeralEndpointWorker could re-enter sweep-class tools
    (run_recon / run_vuln_scan / run_rtw_capability) and dispatched tool
    calls invisibly — nothing reached the session trace. Workers now get a
    filtered tool list, defensively refuse excluded tools, and emit
    tracer.tool_call / tracer.tool_result around every worker dispatch.

Offline-deterministic: hunt._h() and the provider client are fakes; nothing
shells out, no network traffic, no LLM.
"""

import os
import sys
import time
from types import SimpleNamespace

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import agent  # noqa: E402
from agent import HuntMemory, ToolDispatcher  # noqa: E402
from tools.scope_checker import ScopeChecker  # noqa: E402


TRUTH = {
    "target": "target.com",
    "status": "complete",
    "counts": {"live_hosts": 3, "unique_urls": 42, "open_ports": 1},
    "urls": [{"url": "https://target.com/api/v1/orders?user_id=1"}],
}


class FakeHunt:
    def __init__(self, recon_dir):
        self.recon_dir = recon_dir
        self.calls = []

    def run_recon(self, domain, **kwargs):
        self.calls.append(("run_recon", domain, kwargs))
        return True

    def _resolve_recon_dir(self, domain):
        return self.recon_dir


class FakeTracer:
    def __init__(self):
        self.calls = []
        self.results = []

    def tool_call(self, tool, args, step=0):
        self.calls.append((tool, dict(args), step))

    def tool_result(self, tool, result, elapsed, step, evidence_id=None):
        self.results.append((tool, result, elapsed, step))


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Clean TTL env, a scoped dispatcher wired to a FakeHunt, and a recon
    dir under tmp_path."""
    monkeypatch.delenv("RHODAWK_RECON_TRUTH_TTL_S", raising=False)
    monkeypatch.delenv("RHODAWK_HOME", raising=False)
    recon_dir = tmp_path / "recon" / "target.com"
    recon_dir.mkdir(parents=True)
    hunt = FakeHunt(str(recon_dir))
    monkeypatch.setattr(agent, "_h", lambda: hunt)
    memory = HuntMemory(str(tmp_path / "agent_session.json"))
    dispatcher = ToolDispatcher(
        "target.com", memory,
        scope_checker=ScopeChecker(domains=["target.com", "*.target.com"]),
        max_urls=10)
    return SimpleNamespace(monkeypatch=monkeypatch, hunt=hunt,
                           recon_dir=recon_dir, memory=memory,
                           dispatcher=dispatcher)


def _write_truth(recon_dir):
    path = recon_dir / "recon_truth.json"
    path.write_text(__import__("json").dumps(TRUTH), encoding="utf-8")
    return path


# ── freshness gate + max_urls clamp (dispatch) ───────────────────────────────

class TestRunReconFreshnessGate:
    def test_fresh_truth_short_circuits_without_run_recon(self, env):
        """(b) Fresh recon_truth.json → refusal observation naming
        read_recon_summary + force=true; hunt.run_recon never called."""
        _write_truth(env.recon_dir)  # mtime = now → age ~0 < 6h
        obs = env.dispatcher.dispatch("run_recon", {})
        assert "recon data already fresh" in obs
        assert "read_recon_summary" in obs
        assert "force=true" in obs
        assert env.hunt.calls == []

    def test_fresh_gate_reports_the_one_liner(self, env):
        _write_truth(env.recon_dir)
        obs = env.dispatcher.dispatch("run_recon", {})
        assert "recon_truth: status=complete live_hosts=3 urls=42" in obs

    def test_stale_truth_runs(self, env, monkeypatch):
        """(c) Truth older than the TTL → the sweep actually runs."""
        path = _write_truth(env.recon_dir)
        old = time.time() - 7 * 3600
        os.utime(path, (old, old))
        obs = env.dispatcher.dispatch("run_recon", {})
        assert "recon data already fresh" not in obs
        assert [c[0] for c in env.hunt.calls] == ["run_recon"]

    def test_force_true_runs_despite_fresh_truth(self, env):
        """(d) force=true bypasses the gate for deliberate re-runs."""
        _write_truth(env.recon_dir)
        obs = env.dispatcher.dispatch("run_recon", {"force": True})
        assert "recon data already fresh" not in obs
        assert [c[0] for c in env.hunt.calls] == ["run_recon"]

    def test_ttl_env_override(self, env, monkeypatch):
        """$RHODAWK_RECON_TRUTH_TTL_S=0 disables the gate (always runs);
        a short TTL (60s) makes an old-enough document stale."""
        path = _write_truth(env.recon_dir)
        monkeypatch.setenv("RHODAWK_RECON_TRUTH_TTL_S", "0")
        env.dispatcher.dispatch("run_recon", {})
        assert len(env.hunt.calls) == 1
        monkeypatch.setenv("RHODAWK_RECON_TRUTH_TTL_S", "60")
        old = time.time() - 120
        os.utime(path, (old, old))
        env.dispatcher.dispatch("run_recon", {})
        assert len(env.hunt.calls) == 2

    def test_missing_truth_never_blocks(self, env):
        """No recon_truth.json at all → the first sweep runs (the gate can
        only short-circuit when a loadable document exists)."""
        obs = env.dispatcher.dispatch("run_recon", {})
        assert "recon data already fresh" not in obs
        assert [c[0] for c in env.hunt.calls] == ["run_recon"]


class TestMaxUrlsHardCeiling:
    def test_llm_escalation_clamped_to_cli_value(self, env):
        """(a) CLI launched with --max-urls 10; the model asks for 100 →
        hunt.run_recon receives max_urls=10."""
        path = _write_truth(env.recon_dir)
        old = time.time() - 7 * 3600
        os.utime(path, (old, old))  # stale so the gate lets it through
        env.dispatcher.dispatch("run_recon", {"max_urls": 100})
        assert env.hunt.calls[0][2]["max_urls"] == 10

    def test_huge_hallucinated_value_clamped(self, env):
        path = _write_truth(env.recon_dir)
        old = time.time() - 7 * 3600
        os.utime(path, (old, old))
        env.dispatcher.dispatch("run_recon", {"max_urls": 100000})
        assert env.hunt.calls[0][2]["max_urls"] == 10

    def test_force_rerun_still_clamped(self, env):
        """The clamp applies on the force bypass too — no escalation via
        force=true + max_urls."""
        _write_truth(env.recon_dir)
        env.dispatcher.dispatch("run_recon", {"force": True,
                                              "max_urls": 500})
        assert env.hunt.calls[0][2]["max_urls"] == 10

    def test_below_ceiling_value_respected(self, env):
        """A model asking for LESS than the CLI ceiling is honored."""
        path = _write_truth(env.recon_dir)
        old = time.time() - 7 * 3600
        os.utime(path, (old, old))
        env.dispatcher.dispatch("run_recon", {"max_urls": 5})
        assert env.hunt.calls[0][2]["max_urls"] == 5

    def test_schema_documents_ceiling_and_force(self):
        """The run_recon tool schema carries the force flag and the
        --max-urls cap wording so the model knows both rules up front."""
        schema = next(t["function"] for t in agent.TOOLS
                      if t["function"]["name"] == "run_recon")
        props = schema["parameters"]["properties"]
        assert props["force"]["type"] == "boolean"
        assert "Hard-capped by the CLI" in props["max_urls"]["description"]
        assert "force=true" in schema["description"]


# ── worker hygiene + tracing (EphemeralEndpointWorker) ───────────────────────

class _FakeClient:
    """Scripted provider client: pops one response per chat() call."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.chats = []

    def chat(self, messages, tools=None, temperature=None, max_tokens=None):
        self.chats.append({"tools": tools})
        return self.responses.pop(0)


def _worker_agent(tmp_path, hunt, dispatcher, tracer, client, memory):
    return SimpleNamespace(
        domain="target.com",
        dispatcher=dispatcher,
        provider_client=client,
        tracer=tracer,
        memory=memory,
        done=False,
        _assert_budget=lambda: None,
        _log_turn_telemetry=lambda resp, tier=None: None,
        _log_failed_call=lambda exc, tier=None: None,
    )


class TestWorkerToolHygieneAndTracing:
    def _run_worker(self, tmp_path, monkeypatch, responses):
        monkeypatch.setattr(agent, "_load_recon_truth", lambda d: dict(TRUTH))
        hunt = FakeHunt(str(tmp_path / "recon" / "target.com"))
        hunt.recon_dir = str(tmp_path / "recon" / "target.com")
        monkeypatch.setattr(agent, "_h", lambda: hunt)
        memory = HuntMemory(str(tmp_path / "worker_session.json"))
        dispatched = []

        class RecordingDispatcher:
            last_evidence_id = None

            def dispatch(self, name, args):
                dispatched.append((name, dict(args)))
                return f"obs:{name}"

        tracer = FakeTracer()
        client = _FakeClient(responses)
        agent_obj = _worker_agent(tmp_path, hunt, RecordingDispatcher(),
                                  tracer, client, memory)
        worker = agent.EphemeralEndpointWorker(
            agent_obj, endpoint_budget=3, max_endpoints=1)
        summary = worker.run()
        return summary, tracer, dispatched, client

    def test_worker_rejects_run_recon_and_traces_it(self, tmp_path,
                                                    monkeypatch):
        """(e) A worker tool_call for run_recon is refused WITHOUT reaching
        dispatcher.dispatch, and BOTH tracer.tool_call and tracer.tool_result
        are recorded for it."""
        resp1 = SimpleNamespace(
            text="",
            tool_calls=[{"id": "c1", "name": "run_recon",
                         "arguments": {"max_urls": 100}}])
        resp2 = SimpleNamespace(text="", tool_calls=None)
        resp3 = SimpleNamespace(text="", tool_calls=None)
        summary, tracer, dispatched, client = self._run_worker(
            tmp_path, monkeypatch, [resp1, resp2, resp3])

        assert dispatched == [], \
            "run_recon must be refused at the worker, never dispatched"
        assert tracer.calls and tracer.calls[0][0] == "run_recon"
        assert tracer.results and tracer.results[0][0] == "run_recon"
        blocked_obs = tracer.results[0][1]
        assert blocked_obs.startswith("BLOCKED: run_recon")
        assert "main-agent only" in blocked_obs
        # the refusal (not a sweep) went back to the model as the tool msg
        assert "BLOCKED" in tracer.results[0][1][:400]

    def test_worker_tool_list_excludes_sweep_tools(self):
        """_worker_tools() filters run_recon / run_vuln_scan /
        run_rtw_capability out of the schema list the worker sends."""
        names = [t["function"]["name"] for t in agent._worker_tools()]
        assert agent.WORKER_EXCLUDED_TOOLS == \
            {"run_recon", "run_vuln_scan", "run_rtw_capability"}
        for excluded in agent.WORKER_EXCLUDED_TOOLS:
            assert excluded not in names
        assert "http_probe" in names
        assert "finish" in names

    def test_worker_dispatch_still_allowed_and_traced(self, tmp_path,
                                                      monkeypatch):
        """Non-excluded worker tools still dispatch normally — and now land
        in the trace too."""
        resp1 = SimpleNamespace(
            text="",
            tool_calls=[{"id": "c1", "name": "http_probe",
                         "arguments": {"url": "https://target.com/api"}}])
        resp2 = SimpleNamespace(text="", tool_calls=None)
        resp3 = SimpleNamespace(text="", tool_calls=None)
        summary, tracer, dispatched, client = self._run_worker(
            tmp_path, monkeypatch, [resp1, resp2, resp3])

        assert [name for name, _args in dispatched] == ["http_probe"]
        assert tracer.calls[0][0] == "http_probe"
        assert tracer.results[0][0] == "http_probe"
        assert tracer.results[0][1] == "obs:http_probe"

    def test_worker_chat_receives_filtered_tools(self, tmp_path,
                                                 monkeypatch):
        """The client.chat call gets the filtered list, not raw TOOLS."""
        resp = SimpleNamespace(text="", tool_calls=None)
        summary, _tracer, _dispatched, client = self._run_worker(
            tmp_path, monkeypatch, [resp])
        assert client.chats, "worker must chat at least once"
        sent = client.chats[0]["tools"]
        sent_names = {t["function"]["name"] for t in sent}
        assert not (sent_names & agent.WORKER_EXCLUDED_TOOLS)
        assert len(sent) == len(agent._worker_tools())
