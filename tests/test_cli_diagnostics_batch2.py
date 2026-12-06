"""QA Batch 2-3 (Ubuntu 24.04 CLI/diagnostics bugs) regression tests.

Covers B1-08, B2-01..B2-05, B3-01, B3-02 as reported by independent QA
(`rhodawk-qa-b1`):

- B1-08  install.sh died "RHODAWK_HOME: unbound variable" under set -u when
         the override was absent (default standalone run).
- B2-01  `rhodawk setup < /dev/null` crashed with a raw EOFError traceback at
         the backend-menu prompt, and the menu numbering skipped 12 (11→13).
- B2-02  `rhodawk status` ignored the global -p/-m flags and falsely reported
         a configured-but-offline provider as "not configured".
- B2-03  RHODAWK_CONFIG_FILE override: the write honored the override while
         the confirmation line printed the static ~/.rhodawk/config.json.
- B2-04  `rhodawk providers` omitted the supported litellm / gemini providers.
- B3-01  `rhodawk doctor` trusted the stale cached capabilities.json, so with
         PDCP_API_KEY exported at runtime it still reported 6/7 + a misleading
         `install_tools.sh --rtw-deps` fix instead of live 7/7 [PASS].
- B3-02  `rhodawk telemetry --days 0` / `--days -5` were silently accepted.
- B2-05  `rhodawk models` exited 0 with the provider unavailable, and every
         offline Ollama invocation printed the connection-refused warning
         twice (explicit init + auto-detect fallback walk).
"""

import argparse
import ast
import importlib
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

engine = importlib.import_module("engine")
brain = importlib.import_module("brain")

INSTALL_SH = REPO / "install.sh"


class _DeadOllamaClient:
    """Ollama client stub whose every probe fails like a refused connection."""

    def __init__(self, host=""):
        self.host = host

    def list(self):
        raise OSError("[Errno 111] Connection refused")


def _patch_dead_ollama(monkeypatch):
    """Force the Ollama probe to fail deterministically on any test host."""
    monkeypatch.setattr(
        brain, "_ollama_lib",
        type("_StubOllamaModule", (), {"Client": _DeadOllamaClient}))
    monkeypatch.setattr(brain, "OLLAMA_HOST", "http://127.0.0.1:1")


def _clear_provider_keys(monkeypatch):
    """Pin (not just delete) BRAIN_PROVIDER/BRAIN_MODEL: engine._get_client
    propagates the resolved provider/model through os.environ — a documented
    engine-wide pattern — and monkeypatch only restores keys it SET. Without
    the pin, a status/models test would leak BRAIN_PROVIDER=ollama into
    later tests (e.g. agent's preflight would early-return instead of
    exiting, breaking test_v214's preflight contract)."""
    monkeypatch.setenv("BRAIN_PROVIDER", "")
    monkeypatch.setenv("BRAIN_MODEL", "")
    for env in set(brain.LLMClient.PROVIDER_KEY_ENV.values()):
        monkeypatch.delenv(env, raising=False)


def _seed_config(tmp_path, cfg: dict) -> None:
    """Seed the config file the autouse conftest fixture points at."""
    cfg_path = tmp_path / "no-config.json"
    cfg_path.write_text(__import__("json").dumps(cfg) + "\n",
                        encoding="utf-8")


# ── B1-08: unbound RHODAWK_HOME under set -u ─────────────────────────────────

class TestB108UnboundRhodawkHome:
    def test_vault_path_test_is_setu_safe(self):
        src = INSTALL_SH.read_text(encoding="utf-8")
        assert '[ -n "${RHODAWK_HOME:-}" ]' in src
        # no unguarded test of the variable remains (comments excluded —
        # the fix comment quotes the old idiom)
        code_only = "\n".join(ln for ln in src.splitlines()
                              if not ln.lstrip().startswith("#"))
        assert '[ -n "$RHODAWK_HOME" ]' not in code_only

    def test_vault_display_block_survives_setu_without_override(self, tmp_path):
        """Extract the exact vault-display block from install.sh and run it
        under `set -u` with RHODAWK_HOME unset — the reported crash."""
        src = INSTALL_SH.read_text(encoding="utf-8")
        start = src.index('if [ -n "${RHODAWK_HOME:-}" ]; then')
        # the inner fi is indented 4 spaces (the block sits inside the TTY-
        # gated credential-bootstrap if) — match the indented terminator
        end = src.index("\n    fi\n", start) + len("\n    fi\n")
        block = src[start:end]
        script = f"set -u\nunset RHODAWK_HOME\nHOME={tmp_path}\n{block}\necho OK:$HOME/.rhodawk/.env"
        proc = subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        assert "unbound variable" not in proc.stderr
        assert f"OK:{tmp_path}/.rhodawk/.env" in proc.stdout

    def test_vault_display_block_uses_override_when_set(self, tmp_path):
        src = INSTALL_SH.read_text(encoding="utf-8")
        start = src.index('if [ -n "${RHODAWK_HOME:-}" ]; then')
        end = src.index("\n    fi\n", start) + len("\n    fi\n")
        block = src[start:end]
        custom = tmp_path / "custom-home"
        script = (f"set -u\nexport RHODAWK_HOME={custom}\n"
                  f"HOME={tmp_path}\n{block}\necho \"VAULT=$_vault_display\"")
        proc = subprocess.run(["bash", "-c", script], capture_output=True,
                              text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        assert f"VAULT={custom}/.env" in proc.stdout


# ── B2-01: setup EOFError on non-TTY + menu numbering gap ────────────────────

class _NoTtyStdin:
    def isatty(self):
        return False

    def read(self, *a):
        return ""


class TestB201SetupNonTtyAndMenu:
    def test_setup_without_tty_exits_2_cleanly(self, monkeypatch, capsys):
        """`rhodawk setup < /dev/null` used to crash with an unhandled
        EOFError traceback after the clean no-TTY onboarding note."""
        monkeypatch.setattr(engine.sys, "stdin", _NoTtyStdin())
        with pytest.raises(SystemExit) as exc:
            engine.cmd_setup(argparse.Namespace(
                setup_provider=None, setup_model=None,
                provider=None, model=None))
        assert exc.value.code == 2
        out = capsys.readouterr().out + ""
        assert "interactive setup needs a terminal" in out
        assert "--provider" in out  # actionable zero-prompt alternative

    def test_wizard_input_degrades_cleanly_on_eof(self, monkeypatch):
        monkeypatch.setattr("builtins.input",
                            lambda *a: (_ for _ in ()).throw(EOFError()))
        with pytest.raises(SystemExit) as exc:
            engine._wizard_input("Enter number [1]: ", default=None)
        assert exc.value.code == 2

    def test_wizard_input_returns_default_on_eof(self, monkeypatch):
        monkeypatch.setattr("builtins.input",
                            lambda *a: (_ for _ in ()).throw(EOFError()))
        assert engine._wizard_input("y/N: ", default="n") == "n"

    def test_backend_menu_numbering_is_contiguous(self):
        """The menu jumped 11 -> 13 (entry 12 missing) — keys must be
        strictly sequential 1..12 now (AST-parsed, not regex)."""
        tree = ast.parse((REPO / "rhodawk" / "engine.py").read_text(
            encoding="utf-8"))
        keys = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "cmd_setup":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign) and any(
                            getattr(t, "id", None) == "providers"
                            for t in sub.targets):
                        keys = [k.value for k in sub.value.keys]
        assert keys == [str(i) for i in range(1, 13)], keys


# ── B2-02: status ignores -p/-m + false "not configured" ─────────────────────

class TestB202StatusProviderResolution:
    def _isolate(self, monkeypatch, tmp_path):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        for attr in ("RECON", "FINDINGS", "REPORTS"):
            monkeypatch.setattr(engine, attr, tmp_path / attr.lower())

    def test_configured_provider_offline_shows_offline_not_unconfigured(
            self, monkeypatch, capsys, tmp_path):
        """Config saved (ollama/qwen2.5:14b), Ollama dead → the OLD output
        claimed "not configured — run: rhodawk setup"; now it must say
        "offline / unreachable" with the provider + model named."""
        self._isolate(monkeypatch, tmp_path)
        _seed_config(tmp_path, {"provider": "ollama",
                                "models": {"ollama": "qwen2.5:14b"}})
        engine.cmd_status(argparse.Namespace())
        out = capsys.readouterr().out
        assert "not configured" not in out
        assert "offline / unreachable" in out
        assert "ollama" in out
        assert "qwen2.5:14b" in out

    def test_global_p_m_flags_are_respected(self, monkeypatch, capsys,
                                            tmp_path):
        """`rhodawk -p ollama -m qwen2.5:14b status` ignored the flags —
        they must resolve the provider even with an EMPTY config file."""
        self._isolate(monkeypatch, tmp_path)
        engine.cmd_status(argparse.Namespace(provider="ollama",
                                             model="qwen2.5:14b"))
        out = capsys.readouterr().out
        assert "not configured" not in out
        assert "offline / unreachable" in out
        assert "qwen2.5:14b" in out

    def test_fresh_box_still_says_not_configured(self, monkeypatch, capsys,
                                                 tmp_path):
        """Contract preserved (test_install_ux): nothing configured → the
        clean "not configured — run: rhodawk setup" line."""
        self._isolate(monkeypatch, tmp_path)
        engine.cmd_status(argparse.Namespace())
        out = capsys.readouterr().out
        assert "not configured" in out
        assert "run: rhodawk setup" in out


# ── B2-03: RHODAWK_CONFIG_FILE display path ──────────────────────────────────

class TestB203ConfigPathDisplay:
    def test_noninteractive_setup_reports_override_path(self, monkeypatch,
                                                        capsys, tmp_path):
        custom = tmp_path / "custom_rhodawk_cfg.json"
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(custom))
        engine._cmd_setup_noninteractive("ollama", "qwen2.5:14b")
        out = capsys.readouterr().out
        assert custom.exists()  # the WRITE went to the override (old behavior)
        assert f"config={custom}" in out, out  # the PRINT must match it now
        assert ".rhodawk/config.json" not in out

    def test_providers_reports_override_path(self, monkeypatch, capsys,
                                             tmp_path):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        custom = tmp_path / "custom_providers_cfg.json"
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(custom))
        engine.cmd_providers(argparse.Namespace())
        out = capsys.readouterr().out
        assert f"Config: {custom}" in out


# ── B2-04: providers table omits litellm / gemini ────────────────────────────

class TestB204ProvidersTable:
    def test_litellm_and_gemini_rows_present(self, monkeypatch, capsys,
                                             tmp_path):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        engine.cmd_providers(argparse.Namespace())
        out = capsys.readouterr().out
        assert "litellm" in out
        assert "LITELLM_API_KEY" in out
        assert "gemini" in out
        assert "GEMINI_API_KEY" in out
        # existing rows untouched
        for prov in ("ollama", "groq", "deepseek", "claude", "openai",
                     "grok", "openrouter", "orcarouter", "requesty",
                     "nvidia", "antigravity"):
            assert prov in out, prov

    def test_key_status_is_accurate(self, monkeypatch, capsys, tmp_path):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        monkeypatch.setenv("LITELLM_API_KEY", "sk-test")
        monkeypatch.setenv("GEMINI_API_KEY", "g-test")
        engine.cmd_providers(argparse.Namespace())
        out = capsys.readouterr().out
        assert out.count("key set") >= 2

    def test_setup_env_map_matches_providers_table(self):
        """setup advertises litellm/gemini (PROVIDER_CHOICES + menu); the
        providers table must list every provider that brain.py dispatches."""
        assert "litellm" in engine.PROVIDER_CHOICES
        assert "gemini" in engine.PROVIDER_CHOICES


# ── B3-01: doctor stale capabilities.json with runtime env keys ──────────────

def _patch_capability_registry(monkeypatch, tmp_path, tools_present=True):
    """Patch the SAME module instance engine.cmd_doctor imports
    (tools.capability_registry), so the live evaluation sees controlled
    tool/RTW state without needing real reconFTW binaries."""
    reg = importlib.import_module("tools.capability_registry")
    monkeypatch.setattr(reg, "which_tool",
                        (lambda tool: "/usr/bin/true") if tools_present
                        else (lambda tool: None))
    fake_rtw = {"rtw_home": str(tmp_path / "rtw"),
                "script": tmp_path / "rtw" / "reconftw.sh",
                "executable": True, "commit_matches_pin": True,
                "head_commit": "a" * 40}
    monkeypatch.setattr(reg, "check_rtw_repo", lambda: fake_rtw)
    return reg


class TestB301DoctorLiveCapabilities:
    def _run_doctor(self, monkeypatch, tmp_path, capsys, pdcp=True):
        monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/true")
        _patch_capability_registry(monkeypatch, tmp_path, tools_present=True)
        if pdcp:
            monkeypatch.setenv("PDCP_API_KEY", "dummy")
        else:
            monkeypatch.delenv("PDCP_API_KEY", raising=False)
        with pytest.raises(SystemExit):
            engine.cmd_doctor(argparse.Namespace())
        return capsys.readouterr().out

    def test_binaries_plus_runtime_pdcp_key_is_7_of_7_pass(
            self, monkeypatch, capsys, tmp_path):
        """THE B3-01 scenario: PDCP_API_KEY exported for THIS invocation and
        backing binaries installed — the stale cache said 6/7 + --rtw-deps;
        live evaluation must say 7/7 [PASS] with no installer fix."""
        out = self._run_doctor(monkeypatch, tmp_path, capsys, pdcp=True)
        assert "7/7 ready" in out
        assert "--rtw-deps" not in out

    def test_env_only_gap_never_suggests_rtw_deps(
            self, monkeypatch, capsys, tmp_path):
        """Binaries installed, PDCP_API_KEY unset → the hint must point at
        exports / `rhodawk setup`, never at the binary installer."""
        out = self._run_doctor(monkeypatch, tmp_path, capsys, pdcp=False)
        assert "--rtw-deps" not in out
        assert "set the missing env keys" in out
        assert "PDCP_API_KEY" in out

    def test_missing_binaries_still_suggest_rtw_deps(
            self, monkeypatch, capsys, tmp_path):
        """Genuinely missing backing binaries keep the --rtw-deps fix."""
        monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/true")
        _patch_capability_registry(monkeypatch, tmp_path, tools_present=False)
        monkeypatch.setenv("PDCP_API_KEY", "dummy")
        with pytest.raises(SystemExit):
            engine.cmd_doctor(argparse.Namespace())
        out = capsys.readouterr().out
        assert "--rtw-deps" in out


# ── B3-02: telemetry --days accepts 0 / negative ─────────────────────────────

class TestB302TelemetryDaysValidation:
    @pytest.mark.parametrize("days,as_json", [
        (0, False), (-5, False), (0, True), (-5, True),
    ])
    def test_zero_and_negative_days_exit_2(self, monkeypatch, capsys,
                                           tmp_path, days, as_json):
        with pytest.raises(SystemExit) as exc:
            engine.cmd_telemetry(argparse.Namespace(days=days, target=None,
                                                    json=as_json))
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert "--days must be a positive integer" in captured.out + captured.err
        if as_json:
            # rejected BEFORE any report body (plain or JSON) is produced
            assert "{" not in captured.out

    def test_days_one_runs_cleanly(self, monkeypatch, capsys, tmp_path):
        engine.cmd_telemetry(argparse.Namespace(days=1, target=None,
                                                json=False))
        out = capsys.readouterr().out
        assert "last 1d" in out


# ── B2-05: models exit code + duplicate Ollama probe log ─────────────────────

class TestB205ModelsExitAndDedup:
    def test_models_exits_1_when_provider_unavailable(self, monkeypatch,
                                                      capsys, tmp_path):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        _seed_config(tmp_path, {"provider": "ollama",
                                "models": {"ollama": "qwen2.5:14b"}})
        with pytest.raises(SystemExit) as exc:
            engine.cmd_models(argparse.Namespace())
        assert exc.value.code == 1
        assert "not available" in capsys.readouterr().out

    def test_ollama_connection_failure_prints_once(self, monkeypatch, capsys,
                                                   tmp_path):
        """A configured-but-offline ollama provider is probed by the explicit
        init AND the auto-detect fallback — the warning printed TWICE. Now:
        at most once per invocation."""
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        _seed_config(tmp_path, {"provider": "ollama"})
        client = brain.LLMClient(provider="ollama", quiet=False)
        assert client.available is False
        err = capsys.readouterr().err
        assert err.count("[Brain] Ollama connection failed") == 1, err
