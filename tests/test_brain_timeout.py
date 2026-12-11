"""QA Batch 8, Finding 2 regression — brain.py chat POST timeout + retry.

Two verified day-0 (v2.3.4 walkthrough) defects on NVIDIA NIM:

1.  `analyze_recon()` never wrote `recon_brief.md` on NIM: the nemotron
    reasoning models deliberate for minutes before the first token, but the
    chat POST was hardcoded `timeout=120` — every call died as
    requests.exceptions.ReadTimeout, chat() returned "" and the brief was
    skipped. The timeout is now resolved per call: $RHODAWK_BRAIN_TIMEOUT /
    config.json ["brain_timeout"] override (honored verbatim, even below the
    reasoning floor), then a >=300s floor for reasoning/ultra/omni model
    families, else the historical 120s default. The NVIDIA default model
    stays nvidia/nemotron-3-ultra-550b-a55b (no churn).

2.  A single transient NIM stall killed the whole analysis. Both the
    OpenAI-compatible path (_chat_openai_compat) and the Claude HTTP
    fallback (_chat_claude) now get ONE bounded retry (~5s backoff) on
    requests.exceptions.ReadTimeout — max 1 retry, never a third call.

Offline-deterministic: the HTTP session is a recording fake; nothing
touches a real provider endpoint and no real sleeping happens.
"""

import importlib
import json
import os
import sys

import pytest
import requests

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture
def brain_module(monkeypatch, tmp_path):
    """Import brain.py with a clean provider environment and an isolated
    RHODAWK_HOME so saved-config lookups never leave tmp_path."""
    for env in ("BRAIN_PROVIDER", "BRAIN_MODEL", "NVIDIA_API_KEY",
                "NVIDIA_NIM_BASE_URL", "RHODAWK_BRAIN_TIMEOUT"):
        monkeypatch.delenv(env, raising=False)
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "config.json"))
    import brain
    importlib.reload(brain)
    return brain


def _bare_client(brain_module, **attrs):
    """LLMClient built via __new__ (no provider probing / network)."""
    client = brain_module.LLMClient.__new__(brain_module.LLMClient)
    client._saved_cfg = {}
    client.provider = "nvidia"
    client.model = None
    client.available = True
    client._http = None
    for key, value in attrs.items():
        setattr(client, key, value)
    return client


# ── _brain_timeout(): resolution precedence ──────────────────────────────────

class TestBrainTimeoutResolution:
    def test_default_120_for_non_reasoning_model(self, brain_module):
        """(a) No override + a plain model → the historical 120s default."""
        client = _bare_client(brain_module)
        assert client._brain_timeout("gpt-4o") == 120
        assert client._brain_timeout("claude-sonnet-4-6") == 120
        assert client._brain_timeout("openai/gpt-oss-120b") == 120
        assert client._brain_timeout(None) == 120

    def test_env_override_honored_even_below_reasoning_floor(
            self, brain_module, monkeypatch):
        """(b) RHODAWK_BRAIN_TIMEOUT=45 wins everywhere — including for the
        nemotron-ultra reasoning model (explicit override beats the floor)."""
        monkeypatch.setenv("RHODAWK_BRAIN_TIMEOUT", "45")
        client = _bare_client(brain_module)
        assert client._brain_timeout("gpt-4o") == 45
        assert client._brain_timeout(
            "nvidia/nemotron-3-ultra-550b-a55b") == 45

    def test_config_json_override(self, brain_module, monkeypatch):
        """config.json ["brain_timeout"] (and the uppercase spelling) is the
        fallback override when the env var is unset; env wins over config."""
        client = _bare_client(brain_module,
                              _saved_cfg={"brain_timeout": "90"})
        assert client._brain_timeout("gpt-4o") == 90
        client_up = _bare_client(brain_module,
                                 _saved_cfg={"BRAIN_TIMEOUT": "75"})
        assert client_up._brain_timeout("gpt-4o") == 75
        monkeypatch.setenv("RHODAWK_BRAIN_TIMEOUT", "45")
        assert client._brain_timeout("gpt-4o") == 45

    def test_reasoning_floor_at_least_300s(self, brain_module):
        """(c) Reasoning / ultra / omni families get a >=300s floor when no
        explicit override is set."""
        client = _bare_client(brain_module)
        for model in ("nvidia/nemotron-3-ultra-550b-a55b",
                      "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
                      "deepseek-r1:32b",
                      "qwen3-thinking",
                      "some-omni-model"):
            assert client._brain_timeout(model) >= 300, model
        assert client._brain_timeout(
            "nvidia/nemotron-3-ultra-550b-a55b") == 300

    def test_invalid_override_values_fall_through(self, brain_module,
                                                  monkeypatch):
        """Garbage / non-positive overrides never shrink the timeout to
        something unusable — they fall through to the model-based value."""
        for bad in ("abc", "0", "-5", "", "  "):
            monkeypatch.setenv("RHODAWK_BRAIN_TIMEOUT", bad)
            client = _bare_client(brain_module)
            assert client._brain_timeout("gpt-4o") == 120
        client = _bare_client(brain_module,
                              _saved_cfg={"brain_timeout": "NaN"})
        assert client._brain_timeout(
            "nvidia/nemotron-3-ultra-550b-a55b") == 300


# ── chat POST plumbing ────────────────────────────────────────────────────────

class _FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


class _RecordingSession:
    """Fake requests.Session: `behaviors` is a list — one entry per call;
    an Exception instance is raised, anything else is returned."""

    def __init__(self, behaviors):
        self.behaviors = list(behaviors)
        self.calls = []

    def post(self, url, data=None, timeout=None, **kwargs):
        self.calls.append({"url": url, "data": data, "timeout": timeout})
        behavior = self.behaviors.pop(0) if self.behaviors else \
            RuntimeError("unexpected extra POST")
        if isinstance(behavior, Exception):
            raise behavior
        return behavior


class TestChatPostTimeoutAndRetry:
    NIM_PAYLOAD = {"choices": [{"message": {"content": "nim-analysis"},
                                "finish_reason": "stop"}]}

    def test_openai_compat_uses_resolved_timeout(self, brain_module):
        client = _bare_client(
            brain_module,
            _http=_RecordingSession([_FakeResponse(self.NIM_PAYLOAD)]),
            _api_base="https://integrate.api.nvidia.com/v1")
        client._chat_openai_compat(
            "nvidia/nemotron-3-ultra-550b-a55b", "sys", "user", 100, 0.1)
        assert client._http.calls[0]["timeout"] == 300
        assert client._http.calls[0]["url"] == \
            "https://integrate.api.nvidia.com/v1/chat/completions"

    def test_first_readtimeout_retries_once_and_succeeds(
            self, brain_module, monkeypatch, tmp_path):
        """(d) First POST ReadTimeout → one ~5s-backoff retry → success, and
        analyze_recon() then writes recon_brief.md."""
        sleeps = []
        monkeypatch.setattr(brain_module.time, "sleep",
                            lambda s: sleeps.append(s))
        session = _RecordingSession([
            requests.exceptions.ReadTimeout("read timed out"),
            _FakeResponse(self.NIM_PAYLOAD),
        ])
        client = _bare_client(
            brain_module, _http=session,
            _api_base="https://integrate.api.nvidia.com/v1")

        b = brain_module.Brain.__new__(brain_module.Brain)
        b.enabled = True
        b.model = "nvidia/nemotron-3-ultra-550b-a55b"
        b.triage_model = b.model
        b._llm = client
        b.client = None

        recon_dir = tmp_path / "recon" / "target.com"
        recon_dir.mkdir(parents=True)
        result = b.analyze_recon(str(recon_dir))

        assert result and "nim-analysis" in result
        assert len(session.calls) == 2, "exactly one retry after ReadTimeout"
        assert all(c["timeout"] == 300 for c in session.calls)
        assert sleeps == [client.BRAIN_TIMEOUT_RETRY_BACKOFF_S]
        brief = recon_dir / "recon_brief.md"
        assert brief.exists(), "recon_brief.md must be written after retry"
        assert "nim-analysis" in brief.read_text(encoding="utf-8")

    def test_max_one_retry_never_a_third_call(self, brain_module,
                                              monkeypatch):
        """(e) ReadTimeout on BOTH attempts → the second timeout propagates
        (chat's "" contract unchanged); exactly 2 POSTs, one backoff sleep."""
        sleeps = []
        monkeypatch.setattr(brain_module.time, "sleep",
                            lambda s: sleeps.append(s))
        session = _RecordingSession([
            requests.exceptions.ReadTimeout("read timed out"),
            requests.exceptions.ReadTimeout("read timed out"),
            requests.exceptions.ReadTimeout("should never be consumed"),
        ])
        client = _bare_client(
            brain_module, _http=session,
            _api_base="https://integrate.api.nvidia.com/v1")
        with pytest.raises(requests.exceptions.ReadTimeout):
            client._chat_openai_compat(
                "nvidia/nemotron-3-ultra-550b-a55b", "sys", "user", 100, 0.1)
        assert len(session.calls) == 2
        assert sleeps == [client.BRAIN_TIMEOUT_RETRY_BACKOFF_S]

    def test_non_timeout_errors_never_retry(self, brain_module):
        """Only ReadTimeout is retried — a connect error / HTTP failure
        propagates on the first attempt (no retry storm)."""
        session = _RecordingSession([
            requests.exceptions.ConnectionError("conn refused"),
            _FakeResponse(self.NIM_PAYLOAD),
        ])
        client = _bare_client(
            brain_module, _http=session,
            _api_base="https://integrate.api.nvidia.com/v1")
        with pytest.raises(requests.exceptions.ConnectionError):
            client._chat_openai_compat("gpt-4o", "sys", "user", 100, 0.1)
        assert len(session.calls) == 1

    def test_claude_http_fallback_parity(self, brain_module, monkeypatch):
        """The Claude HTTP fallback gets the same resolved timeout + one
        bounded ReadTimeout retry."""
        sleeps = []
        monkeypatch.setattr(brain_module.time, "sleep",
                            lambda s: sleeps.append(s))
        session = _RecordingSession([
            requests.exceptions.ReadTimeout("read timed out"),
            _FakeResponse({"content": [{"text": "claude-ok"}]}),
        ])
        client = _bare_client(brain_module, _http=session, provider="claude")
        out = client._chat_claude("claude-sonnet-4-6", "sys", "user", 100, 0.1)
        assert out == "claude-ok"
        assert len(session.calls) == 2
        assert session.calls[0]["timeout"] == 120, \
            "non-reasoning claude model keeps the 120s default"
        assert session.calls[0]["url"] == \
            "https://api.anthropic.com/v1/messages"
        assert sleeps == [client.BRAIN_TIMEOUT_RETRY_BACKOFF_S]


def test_nvidia_default_model_unchanged(brain_module):
    """No churn to the NVIDIA default: reasoning/ultra model stays default so
    existing tests and saved configs keep working."""
    assert brain_module.LLMClient.DEFAULT_MODELS["nvidia"] == \
        "nvidia/nemotron-3-ultra-550b-a55b"
