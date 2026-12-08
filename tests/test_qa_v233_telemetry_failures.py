"""v2.3.3 QA — BUG-007 regressions: failed LLM calls must be recorded at
$0.0 (never accrue billable spend) and carry an error field; rhodawk-agent
rows must carry the real session/run id instead of "unknown".

The accrual mechanism was: LLMClient.chat swallows transport failures
(HTTP 4xx/5xx, SSL, timeout) and returns "" — Brain._stream then logged a
SUCCESSFUL row whose tokens were estimated from the prompt, so a transient
provider outage accrued estimated prompt cost and could trip the pre-turn
$5/day budget breaker prematurely.

Offline-deterministic: temp ledgers, stubbed clients, no network.
"""

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
for _p in (RHODAWK_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import brain  # noqa: E402
from telemetry import TokenLedger  # noqa: E402


def _rows(ledger):
    return ledger._rows()


class TestBug007FailedCallsZeroCost:
    def test_append_error_row_is_free(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r1", target="target.com", component="agent",
                      provider="openai", model="gpt-test",
                      prompt_tokens=1000, completion_tokens=500,
                      error="ProviderError: HTTP 500 (boom)")
        row = _rows(ledger)[-1]
        assert row["estimated_cost_usd"] == 0.0
        assert row["error"] == "ProviderError: HTTP 500 (boom)"
        assert row["cumulative_run_cost_usd"] == 0.0

    def test_error_rows_do_not_move_spend(self, tmp_path):
        """Transient outages must not trip the $5/day breaker: failed rows
        contribute zero to the rolling 24h window."""
        ledger = TokenLedger("target.com", home=tmp_path)
        before = ledger.query_24h_spend()
        for _ in range(5):
            ledger.append(run_id="r1", target="target.com",
                          component="agent", provider="openai",
                          model="gpt-test", prompt_tokens=5000,
                          completion_tokens=2000,
                          error="HTTP 503 service unavailable")
        assert ledger.query_24h_spend() == before

    def test_success_row_schema_unchanged(self, tmp_path):
        """Successful rows keep the exact previous schema (no error key)."""
        ledger = TokenLedger("target.com", home=tmp_path)
        ledger.append(run_id="r1", target="target.com", component="agent",
                      provider="ollama", model="qwen2.5:14b",
                      prompt_tokens=10, completion_tokens=5)
        row = _rows(ledger)[-1]
        assert row["estimated_cost_usd"] == 0.0  # ollama = free, not failed
        assert "error" not in row

    def test_brain_stream_records_failed_row_not_billed(self, tmp_path,
                                                        monkeypatch):
        """brain._stream over a failing cloud provider (chat() swallowed the
        error and returned "") must write ONE failed row with the error text
        and $0.0 — not a successful estimated-prompt row."""
        ledger = TokenLedger("target.com", home=tmp_path)
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "ledger", ledger)
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "target", "target.com")
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "run_id", "brain-test")

        class FakeLLM:
            provider = "openai"
            # what LLMClient.chat leaves behind after a swallowed failure
            _last_chat_error = "ProviderError: HTTP 410 Gone"

            def chat(self, *a, **k):
                return ""

        b = brain.Brain.__new__(brain.Brain)
        b.enabled = True
        b.model = "m"
        b._llm = FakeLLM()
        b.client = None
        out = b._stream("a fairly long prompt " * 50, "Recon Analysis → t")
        assert out == ""
        rows = _rows(ledger)
        assert len(rows) == 1
        assert rows[0]["estimated_cost_usd"] == 0.0
        assert "HTTP 410 Gone" in rows[0]["error"]
        assert rows[0]["component"] == "brain"

    def test_brain_stream_raising_client_records_failed_row(self, tmp_path,
                                                            monkeypatch):
        ledger = TokenLedger("target.com", home=tmp_path)
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "ledger", ledger)
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "target", "target.com")
        monkeypatch.setitem(brain._BRAIN_TELEMETRY, "run_id", "brain-test")

        class FakeLLM:
            provider = "groq"

            def chat(self, *a, **k):
                raise RuntimeError("SSL: handshake timed out")

        b = brain.Brain.__new__(brain.Brain)
        b.enabled = True
        b.model = "m"
        b._llm = FakeLLM()
        b.client = None
        assert b._stream("prompt", "Chain Builder → t") == ""
        rows = _rows(ledger)
        assert len(rows) == 1
        assert rows[0]["estimated_cost_usd"] == 0.0
        assert "SSL" in rows[0]["error"]

    def test_llmclient_chat_records_last_error(self, tmp_path, monkeypatch):
        """LLMClient.chat keeps its '' contract but records the failure."""
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        client = brain.LLMClient(provider="openai", quiet=True)
        monkeypatch.setattr(
            client, "_chat_openai_compat",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("HTTP 500")))
        assert client.chat("m", "sys", "user") == ""
        assert "HTTP 500" in client._last_chat_error


class TestBug007RealRunId:
    def test_agent_rows_carry_real_run_id(self, tmp_path):
        """run_agent_hunt passes the real session id; ReActAgent rows use it."""
        import agent as agent_mod  # noqa: E402

        ledger = TokenLedger("target.com", home=tmp_path)
        session_file = tmp_path / "agent_session.json"
        memory = agent_mod.HuntMemory(str(session_file))
        dispatcher = agent_mod.ToolDispatcher("target.com", memory)
        stub = type("Stub", (), {"provider": "ollama", "model": "qwen"})()
        a = agent_mod.ReActAgent("target.com", memory, dispatcher,
                                 telemetry_ledger=ledger,
                                 provider_client=stub,
                                 run_id="sess-abc-123")
        assert a.run_id == "sess-abc-123"
        a._log_failed_call("HTTP 500")
        row = _rows(ledger)[-1]
        assert row["run_id"] == "sess-abc-123"
        assert row["estimated_cost_usd"] == 0.0
        assert row["error"] == "HTTP 500"

    def test_agent_run_id_fallback_not_unknown_with_session(self, tmp_path):
        import agent as agent_mod  # noqa: E402

        session_file = tmp_path / "sessions" / "sess-xyz" / "session.json"
        session_file.parent.mkdir(parents=True)
        memory = agent_mod.HuntMemory(str(session_file))
        dispatcher = agent_mod.ToolDispatcher("target.com", memory)
        stub = type("Stub", (), {"provider": "ollama", "model": "qwen"})()
        a = agent_mod.ReActAgent("target.com", memory, dispatcher,
                                 provider_client=stub)
        # the slugified session path is a REAL id — never the "unknown"
        # fallback — and still identifies the session directory
        assert a.run_id != "unknown"
        assert "sess-xyz" in a.run_id
