"""v2.3.3 QA — BUG-006 + B-3 regressions: brain.py must honor custom base
URLs and persisted models exactly like the agent side does.

BUG-006:
  * `openai` in brain.py used to hardcode https://api.openai.com/v1 —
    $OPENAI_BASE_URL and config.json["base_url"] (the rhodawk-agent
    --base-url parity) were ignored.
  * A persisted config model (cfg["model"] / cfg["models"]["nvidia"]) was
    overridden by the static default nvidia/nemotron-3-ultra-550b-a55b in
    Brain.__init__ whenever --model / $BRAIN_MODEL was unset.

B-3: `rhodawk models` used to return the static catalog even when a custom
base URL was configured. Now a custom base ($NVIDIA_NIM_BASE_URL /
$OPENAI_BASE_URL / config.json["base_url"]) is queried LIVE at
{base_url}/models first (parity with agent_providers.py); the static catalog
is only the fallback on error, and the official endpoints keep their curated
lists with zero network traffic.

Offline-deterministic: loopback HTTP fixtures only; no external network.
"""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
for _p in (RHODAWK_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import brain  # noqa: E402


class _FakeModelServer:
    """Loopback OpenAI-compatible /models endpoint with a programmable
    status code and payload."""

    def __init__(self, status=200, payload=None):
        outer = self
        self.status = status
        self.payload = payload

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps(
                    payload if payload is not None
                    else {"data": [{"id": "custom-model-b"},
                                   {"id": "custom-model-a"}]}).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence the test log
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        return False


@pytest.fixture
def config_file(monkeypatch, tmp_path):
    cfg_file = tmp_path / "config.json"
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(cfg_file))
    return cfg_file


class TestBug006BaseUrlHonor:
    def test_openai_honors_openai_base_url_env(self, config_file,
                                               monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.setenv("OPENAI_BASE_URL",
                           "http://127.0.0.1:9/v1  ")  # whitespace trimmed
        client = brain.LLMClient(provider="openai", quiet=True)
        assert client.available
        assert client._api_base == "http://127.0.0.1:9/v1"
        assert "OpenAI-compatible" in client.description

    def test_openai_honors_config_base_url(self, config_file, monkeypatch):
        config_file.write_text(json.dumps({"base_url":
                                           "http://10.1.1.1:8000/v1"}),
                               encoding="utf-8")
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
        client = brain.LLMClient(provider="openai", quiet=True)
        assert client._api_base == "http://10.1.1.1:8000/v1"

    def test_openai_env_wins_over_config(self, config_file, monkeypatch):
        config_file.write_text(json.dumps({"base_url":
                                           "http://from-config/v1"}),
                               encoding="utf-8")
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.setenv("OPENAI_BASE_URL", "http://from-env/v1")
        client = brain.LLMClient(provider="openai", quiet=True)
        assert client._api_base == "http://from-env/v1"

    def test_openai_default_base_unchanged(self, config_file, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
        client = brain.LLMClient(provider="openai", quiet=True)
        assert client._api_base == "https://api.openai.com/v1"
        assert client.description == "OpenAI API"

    def test_nvidia_honors_generic_config_base_url(self, config_file,
                                                   monkeypatch):
        config_file.write_text(json.dumps({"base_url":
                                           "http://nim.internal:8000/v1"}),
                               encoding="utf-8")
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.delenv("NVIDIA_NIM_BASE_URL", raising=False)
        client = brain.LLMClient(provider="nvidia", quiet=True)
        assert client._api_base == "http://nim.internal:8000/v1"


class TestBug006NvidiaModelPersisted:
    def test_persisted_global_model_not_overridden(self, config_file,
                                                   monkeypatch):
        config_file.write_text(json.dumps({
            "provider": "nvidia",
            "model": "custom/nemotron-custom",
            "NVIDIA_API_KEY": "test-key",
        }), encoding="utf-8")
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.delenv("BRAIN_MODEL", raising=False)
        b = brain.Brain(provider="nvidia")
        assert b.enabled
        assert b.model == "custom/nemotron-custom"

    def test_persisted_per_provider_model_not_overridden(self, config_file,
                                                         monkeypatch):
        config_file.write_text(json.dumps({
            "provider": "nvidia",
            # PR48 (fix 4): the EOL qwen/qwen2.5-coder-32b-instruct id
            # (HTTP 410 Gone, retired 2026-05-12) is out of the catalogs —
            # the override round-trip is exercised with an ACTIVE NIM id.
            "models": {"nvidia": "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"},
        }), encoding="utf-8")
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.delenv("BRAIN_MODEL", raising=False)
        b = brain.Brain(provider="nvidia")
        assert b.enabled
        assert b.model == "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"

    def test_default_model_still_applies_without_config(self, config_file,
                                                        monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.delenv("BRAIN_MODEL", raising=False)
        b = brain.Brain(provider="nvidia")
        assert b.enabled
        assert b.model == "nvidia/nemotron-3-ultra-550b-a55b"


class TestB3LiveModelsCustomBase:
    def test_nvidia_custom_base_queries_live(self, config_file, monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        with _FakeModelServer() as srv:
            monkeypatch.setenv("NVIDIA_NIM_BASE_URL", srv.base_url)
            client = brain.LLMClient(provider="nvidia", quiet=True)
            assert client._api_base == srv.base_url
            assert client.list_models() == ["custom-model-a", "custom-model-b"]

    def test_nvidia_live_error_falls_back_to_static(self, config_file,
                                                    monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        with _FakeModelServer(status=500) as srv:
            monkeypatch.setenv("NVIDIA_NIM_BASE_URL", srv.base_url)
            client = brain.LLMClient(provider="nvidia", quiet=True)
            assert client.list_models()[0] == \
                "nvidia/nemotron-3-ultra-550b-a55b"

    def test_nvidia_dead_endpoint_falls_back_to_static(self, config_file,
                                                       monkeypatch):
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.setenv("NVIDIA_NIM_BASE_URL",
                           "http://127.0.0.1:1/v1")  # connection refused
        client = brain.LLMClient(provider="nvidia", quiet=True)
        assert client.list_models()[0] == "nvidia/nemotron-3-ultra-550b-a55b"

    def test_nvidia_default_base_stays_offline_static(self, config_file,
                                                      monkeypatch):
        """No custom base -> curated static catalog, ZERO network calls."""
        monkeypatch.setenv("NVIDIA_API_KEY", "test-key")
        monkeypatch.delenv("NVIDIA_NIM_BASE_URL", raising=False)
        client = brain.LLMClient(provider="nvidia", quiet=True)
        assert client._api_base == "https://integrate.api.nvidia.com/v1"
        assert client.list_models()[0] == "nvidia/nemotron-3-ultra-550b-a55b"

    def test_openai_custom_base_queries_live(self, config_file, monkeypatch):
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        with _FakeModelServer(payload={"data": [
                {"id": "proxy-gpt"}, {"id": "proxy-mini"}]}) as srv:
            monkeypatch.setenv("OPENAI_BASE_URL", srv.base_url)
            client = brain.LLMClient(provider="openai", quiet=True)
            assert client.list_models() == ["proxy-gpt", "proxy-mini"]
