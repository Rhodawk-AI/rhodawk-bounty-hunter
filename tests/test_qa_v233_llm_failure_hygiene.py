"""v2.3.3 QA — BUG-002 / BUG-003 regressions: failed LLM calls must never
clobber valid artifacts or fake success.

BUG-002: `rhodawk recon` on an LLM HTTP 500 / timeout / empty response used
to overwrite an existing valid `recon_brief.md` + `brain/01_recon_analysis.md`
with a blank 56-byte timestamp/model header, print "[+] Saved:" and exit 0.
Now the prior files are preserved untouched, the success line is suppressed
and a clear "[!]" explains the skip (a missing file is not created either).

BUG-003: `rhodawk chain` with all LLM calls failing (HTTP 500, 410 Gone, SSL
error, timeout) used to write an empty 54-byte header to
`03_exploit_chains.md`, print "[+] Saved:" and exit 0. Now `build_chains`
writes nothing on an empty response (existing artifacts preserved) and
`cmd_chain` fails closed (exit 1) with a clear error; a DISABLED brain still
falls through to the legacy standalone prompt mode.

Offline-deterministic: Brain._stream is stubbed; no network, no LLM.
"""

import argparse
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
import engine  # noqa: E402


def _brain(enabled=True):
    """A Brain bypassing __init__ (no provider wiring), mirroring the
    pattern used by tests/test_brain_grounded_artifacts.py."""
    class FakeLLM:
        provider = "ollama"

    b = brain.Brain.__new__(brain.Brain)
    b.enabled = enabled
    b.model = "test-model"
    b.triage_model = "test-model"
    b._llm = FakeLLM()
    b.client = None
    return b


class TestBug002ReconBriefPreserved:
    @pytest.fixture
    def recon_dir(self, tmp_path):
        rd = tmp_path / "recon" / "target.com"
        rd.mkdir(parents=True)
        (rd / "recon_truth.json").write_text(
            json.dumps({"target": "target.com"}), encoding="utf-8")
        return rd

    def test_existing_brief_and_analysis_survive_empty_llm(
            self, recon_dir, capsys, monkeypatch):
        brief = recon_dir / "recon_brief.md"
        brief.write_text("Generated: earlier  Model: m\n\nVALID PRIOR BRIEF",
                         encoding="utf-8")
        analysis = recon_dir / "brain" / "01_recon_analysis.md"
        analysis.parent.mkdir()
        analysis.write_text(
            "Generated: earlier  Model: m\n\nVALID PRIOR ANALYSIS",
            encoding="utf-8")

        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, *a, **k: "")
        result = _brain().analyze_recon(str(recon_dir))
        assert result == ""
        assert "VALID PRIOR BRIEF" in brief.read_text(encoding="utf-8")
        assert "VALID PRIOR ANALYSIS" in analysis.read_text(encoding="utf-8")
        out = capsys.readouterr().out
        assert "[+] Saved:" not in out
        assert "[!]" in out
        assert "keeping the existing" in out

    def test_no_prior_files_nothing_written(self, recon_dir, capsys,
                                            monkeypatch):
        """Whitespace-only LLM output counts as a failure too — and no
        header-only stub file may be created when none exists."""
        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, *a, **k: "   \n")
        assert _brain().analyze_recon(str(recon_dir)) == ""
        assert not (recon_dir / "recon_brief.md").exists()
        assert not (recon_dir / "brain" / "01_recon_analysis.md").exists()
        out = capsys.readouterr().out
        assert "[+] Saved:" not in out
        assert "NOT written" in out

    def test_valid_llm_output_still_writes_both(self, recon_dir, capsys,
                                                monkeypatch):
        """The happy path is unchanged: both artifacts written with the
        usual two "[+] Saved:" lines."""
        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, *a, **k: "REAL ANALYSIS")
        assert _brain().analyze_recon(str(recon_dir)) == "REAL ANALYSIS"
        assert "REAL ANALYSIS" in (recon_dir / "recon_brief.md").read_text(
            encoding="utf-8")
        assert "REAL ANALYSIS" in (recon_dir / "brain"
                                   / "01_recon_analysis.md").read_text(
                                       encoding="utf-8")
        assert capsys.readouterr().out.count("[+] Saved:") == 2


class TestBug003ChainFailClosed:
    @staticmethod
    def _findings(tmp_path):
        fdir = tmp_path / "findings"
        fdir.mkdir()
        (fdir / "finding_01.json").write_text('{"title": "x"}\n',
                                              encoding="utf-8")
        return fdir

    def test_build_chains_writes_nothing_on_empty_llm(self, tmp_path, capsys,
                                                      monkeypatch):
        fdir = self._findings(tmp_path)
        artifact = fdir / "brain" / "03_exploit_chains.md"
        artifact.parent.mkdir()
        artifact.write_text(
            "Generated: earlier  Model: m\n\nVALID PRIOR CHAINS",
            encoding="utf-8")
        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, *a, **k: "")
        assert _brain().build_chains(str(fdir)) == ""
        assert "VALID PRIOR CHAINS" in artifact.read_text(encoding="utf-8")
        out = capsys.readouterr().out
        assert "[+] Saved:" not in out
        assert "[!]" in out

    def test_build_chains_no_prior_file_nothing_written(self, tmp_path,
                                                        capsys, monkeypatch):
        fdir = self._findings(tmp_path)
        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, *a, **k: "")
        assert _brain().build_chains(str(fdir)) == ""
        assert not (fdir / "brain" / "03_exploit_chains.md").exists()
        assert "[+] Saved:" not in capsys.readouterr().out

    def test_cmd_chain_exits_1_on_llm_failure(self, tmp_path, capsys,
                                              monkeypatch):
        fdir = self._findings(tmp_path)

        class _FailingBrain:
            enabled = True

            def build_chains(self, d):
                return ""

        monkeypatch.setattr(engine, "_get_brain", lambda: _FailingBrain())
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_chain(argparse.Namespace(findings_dir=str(fdir),
                                                finding=""))
        assert ei.value.code == 1
        captured = capsys.readouterr()
        assert "Chain analysis FAILED" in captured.out + captured.err
        assert "03_exploit_chains.md was NOT written" in \
            captured.out + captured.err

    def test_cmd_chain_disabled_brain_still_falls_to_standalone(
            self, tmp_path, capsys, monkeypatch):
        """A DISABLED brain (no provider configured) keeps the legacy
        behavior: fall through to the standalone prompt mode, which exits 1
        with the setup hint when no client is available — NOT the new
        fail-closed LLM-failure path.

        Test isolation (v2.3.3 QA follow-up): on a real dev VPS the test
        only unset three API keys, so `_get_client()` picked up the host's
        real /root/.rhodawk config (nvidia + NVIDIA_API_KEY) or a RUNNING
        local Ollama and made a live LLM call instead of exiting. Isolate
        $RHODAWK_HOME / $RHODAWK_CONFIG_FILE to tmp_path, scrub the known
        provider keys, and stub engine._get_client to an unavailable client
        — 100% offline and deterministic, no Ollama probe, no host config."""
        fdir = self._findings(tmp_path)

        class _DisabledBrain:
            enabled = False

            def build_chains(self, d):
                return ""

        monkeypatch.setattr(engine, "_get_brain", lambda: _DisabledBrain())
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        monkeypatch.setattr(engine, "_read_stdin_or_prompt",
                            lambda *a, **k: "a described bug")
        # host-state isolation: no saved config, no running Ollama
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rhodawk-home"))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE",
                           str(tmp_path / "rhodawk-home" / "config.json"))
        # scrub every provider key the auto-detect walk honors (the host VPS
        # carries NVIDIA_API_KEY etc. in its environment)
        for key in ("OPENAI_API_KEY", "GROQ_API_KEY", "ANTHROPIC_API_KEY",
                    "DEEPSEEK_API_KEY", "XAI_API_KEY", "GEMINI_API_KEY",
                    "NVIDIA_API_KEY", "CEREBRAS_API_KEY", "MISTRAL_API_KEY",
                    "OPENROUTER_API_KEY", "ORCAROUTER_API_KEY",
                    "REQUESTY_API_KEY", "LITELLM_API_KEY",
                    "TOGETHER_API_KEY", "PERPLEXITY_API_KEY",
                    "KIMI_DEFAULT_MODEL", "MOONSHOT_API_KEY"):
            monkeypatch.delenv(key, raising=False)
        # deterministic fallback: the standalone prompt mode must see an
        # unavailable client regardless of what the host has installed
        # (running Ollama, saved config, pip packages)
        class _UnavailableClient:
            available = False
            provider = "none"
            description = "unavailable (test stub)"

        monkeypatch.setattr(engine, "_get_client",
                            lambda *a, **k: _UnavailableClient())
        with pytest.raises(SystemExit) as ei:
            engine.cmd_chain(argparse.Namespace(findings_dir=str(fdir),
                                                finding=""))
        assert ei.value.code == 1
        captured = capsys.readouterr()
        assert "No AI provider available. Run: rhodawk setup" in \
            captured.out + captured.err
        assert "Chain analysis FAILED" not in captured.out + captured.err

    def test_cmd_chain_success_path_unchanged(self, tmp_path, monkeypatch):
        fdir = self._findings(tmp_path)

        class _OkBrain:
            enabled = True

            def build_chains(self, d):
                return "chain transcript"

        monkeypatch.setattr(engine, "_get_brain", lambda: _OkBrain())
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        engine.cmd_chain(argparse.Namespace(findings_dir=str(fdir),
                                            finding=""))
