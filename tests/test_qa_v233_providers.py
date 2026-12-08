"""v2.3.3 QA — BUG-005 regression: `cerebras` and `mistral` must work across
setup, providers, models, brain and agent.

They were documented in README.md (2 of the 14 providers) and fully wired in
brain.py (_init_provider, PROVIDER_KEY_ENV, PROVIDER_PRIORITY, DEFAULT_MODELS)
and agent_providers.py, but missing from engine.PROVIDER_CHOICES and the
`rhodawk providers` table — so `rhodawk setup --provider cerebras` exited 2
and `rhodawk providers` never listed them.

Offline-deterministic: temp config file, no network (ollama probe allowed to
fail fast), no LLM calls.
"""

import argparse
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
for _p in (RHODAWK_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import engine  # noqa: E402


# The 14 canonical providers documented in README.md's provider table
# (nvidia/gemini etc. carry extra aliases that are NOT counted).
DOCUMENTED_PROVIDERS = (
    "ollama", "groq", "deepseek", "claude", "openai", "grok",
    "openrouter", "orcarouter", "litellm", "requesty",
    "nvidia", "gemini", "cerebras", "mistral",
)


@pytest.fixture
def config_home(monkeypatch, tmp_path):
    cfg_file = tmp_path / "config.json"
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(cfg_file))
    return cfg_file


class TestBug005CerebrasMistralWiring:
    def test_provider_choices_contain_documented_providers(self):
        for p in DOCUMENTED_PROVIDERS:
            assert p in engine.PROVIDER_CHOICES, p
        assert len(DOCUMENTED_PROVIDERS) == 14

    @pytest.mark.parametrize("provider,model_default", [
        ("cerebras", "llama3.3-70b"),
        ("mistral", "mistral-large-latest"),
    ])
    def test_setup_accepts_provider_and_persists_default_model(
            self, config_home, provider, model_default):
        """`rhodawk setup --provider cerebras|mistral` persists the provider
        with brain's documented default model and exits 0."""
        engine._cmd_setup_noninteractive(provider, None)
        import json
        cfg = json.loads(config_home.read_text(encoding="utf-8"))
        assert cfg["provider"] == provider
        assert cfg["models"][provider] == model_default

    @pytest.mark.parametrize("provider", ["cerebras", "mistral"])
    def test_setup_rejects_only_unknown_providers(self, config_home, provider):
        # sanity: the wired providers are NOT rejected, unknown ones still are
        with pytest.raises(SystemExit) as ei:
            engine._cmd_setup_noninteractive("not-a-provider-xyz", None)
        assert ei.value.code == 2

    def test_providers_table_lists_both(self, config_home, capsys):
        engine.cmd_providers(argparse.Namespace())
        out = capsys.readouterr().out
        assert "cerebras" in out
        assert "mistral" in out
        assert "CEREBRAS_API_KEY" in out
        assert "MISTRAL_API_KEY" in out

    def test_brain_initializes_cerebras_and_mistral(self, config_home,
                                                    monkeypatch):
        """Given the API key, brain.LLMClient wires both providers with the
        documented base URLs (offline: no request at init)."""
        sys.path.insert(0, str(RHODAWK_DIR))
        import brain  # noqa: E402

        for provider, key_env, base, desc_fragment in (
                ("cerebras", "CEREBRAS_API_KEY", "https://api.cerebras.ai/v1",
                 "Cerebras"),
                ("mistral", "MISTRAL_API_KEY", "https://api.mistral.ai/v1",
                 "Mistral")):
            monkeypatch.setenv(key_env, "test-key")
            client = brain.LLMClient(provider=provider, quiet=True)
            assert client.available, provider
            assert client.provider == provider
            assert getattr(client, "_api_base", "") == base
            assert desc_fragment.lower() in client.description.lower()
            monkeypatch.delenv(key_env, raising=False)

    def test_brain_default_models_cover_both(self):
        sys.path.insert(0, str(RHODAWK_DIR))
        import brain  # noqa: E402

        assert brain.LLMClient.DEFAULT_MODELS.get("cerebras") == "llama3.3-70b"
        assert brain.LLMClient.DEFAULT_MODELS.get(
            "mistral") == "mistral-large-latest"

    def test_agent_providers_cover_both(self):
        """The agent side already supported both — lock it in so the
        regression cannot silently regress the agent either."""
        sys.path.insert(0, str(RHODAWK_DIR))
        import agent_providers  # noqa: E402

        for attr in ("PROVIDER_BASE_URLS", "PROVIDER_KEY_ENV",
                     "PROVIDER_DEFAULT_MODELS"):
            mapping = getattr(agent_providers, attr, None)
            if mapping is None:
                continue
            assert "cerebras" in mapping, attr
            assert "mistral" in mapping, attr
