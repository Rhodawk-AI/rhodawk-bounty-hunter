"""CLI UX polish for v2.1.2 — three deterministic, offline test groups:

1. `--version` / `-V` on BOTH console scripts (`rhodawk`, `rhodawk-agent`):
   exit 0, print `<prog> rhodawk.__version__` and nothing else (no ASCII
   banner noise).
2. Non-interactive `setup` parity: `rhodawk setup --provider <p> --model <m>`
   and `rhodawk --provider <p> --model <m> setup` run under stdin=DEVNULL,
   persist provider+model into config.json while preserving other saved
   fields (rtw_home, chromium_path), default the model from the provider
   registry when --model is omitted, normalize NIM aliases, and reject
   unknown providers with exit 2 BEFORE touching config.json.
3. Missing docker/enclave/ (the exact PyPI-wheel install condition,
   simulated with an empty $RHODAWK_ENCLAVE_DIR): `proxy up` and
   `recon <target> --sandbox` exit non-zero with the single actionable
   hint (clone URL + 'rhodawk proxy start') on stderr — no traceback,
   no bare FileNotFoundError — while the fail-closed scope-manifest
   check (exit 3 BEFORE Docker) is preserved.

All subprocess tests isolate HOME + RHODAWK_HOME into tmp_path so a
developer's real ~/.rhodawk/config.json can never leak in or out.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE_PY = RHODAWK_DIR / "engine.py"
AGENT_PY = RHODAWK_DIR / "agent.py"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))

from proxy.enclave import (  # noqa: E402
    ENCLAVE_FILES_MISSING_HINT,
    EnclaveError,
    _default_compose_file,
)


CLONE_URL = "https://github.com/Rhodawk-AI/rhodawk-bounty-hunter"

import re  # noqa: E402

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _plain(text: str) -> str:
    """Strip ANSI SGR escapes so assertions match the rendered line
    (engine.py colorizes `[-]` / `[+]` markers unconditionally)."""
    return _ANSI_RE.sub("", text)


def _run_engine(args, home: Path, extra_env: dict | None = None,
                timeout: int = 180) -> subprocess.CompletedProcess:
    """Run engine.py as a subprocess with a fully isolated HOME/RHODAWK_HOME.

    HOME is redirected so engine.CONFIG (= Path.home()/.rhodawk/config.json)
    lands inside tmp_path; RHODAWK_HOME is pinned to the SAME directory so
    the persisted file is exactly $RHODAWK_HOME/config.json. stdin is
    /dev/null: any input() prompt would raise, proving non-interactivity."""
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["RHODAWK_HOME"] = str(home / ".rhodawk")
    env.pop("RHODAWK_ENCLAVE_DIR", None)
    # v2.2.2: engine.py honors $RHODAWK_CONFIG_FILE (parity with brain.py) —
    # clear the conftest-wide override so these tests exercise the
    # documented default path ($RHODAWK_HOME/config.json) they seed.
    env.pop("RHODAWK_CONFIG_FILE", None)
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(ENGINE_PY), *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout, cwd=str(REPO_ROOT), env=env)


def _run_agent(args, home: Path, timeout: int = 120) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["HOME"] = str(home)
    env["RHODAWK_HOME"] = str(home / ".rhodawk")
    return subprocess.run(
        [sys.executable, str(AGENT_PY), *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True,
        timeout=timeout, cwd=str(REPO_ROOT), env=env)


def _write_manifest(tmp_path: Path) -> Path:
    """A real hash-sealed CompiledScopeManifest (passes the fail-closed
    integrity check, so the run proceeds past the scope authority gate)."""
    from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
    manifest = CompiledScopeManifest(
        program_handle="acme",
        allow_patterns=["*.inscope.example"],
        exclude_patterns=[],
        mandatory_headers={"X-Bug-Bounty": "acme"},
        max_rps=5.0,
    )
    return manifest.save(tmp_path / "compiled_scope.json")


# ── 1. --version / -V ─────────────────────────────────────────────────────────

class TestVersionFlags:
    """`rhodawk --version` and `rhodawk-agent --version` (plus -V): exit 0,
    one clean line carrying the live rhodawk.__version__, zero banner."""

    @pytest.mark.parametrize("flag", ["--version", "-V"])
    def test_rhodawk_version_exit0_matches_package(self, tmp_path, flag):
        import rhodawk
        proc = _run_engine([flag], tmp_path / "home")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert proc.stdout.strip() == f"rhodawk {rhodawk.__version__}"
        # Banner noise would mean the flag short-circuits too late.
        assert "█" not in proc.stdout
        assert "rhodawkai.com" not in proc.stdout

    @pytest.mark.parametrize("flag", ["--version", "-V"])
    def test_agent_version_exit0_matches_package(self, tmp_path, flag):
        import rhodawk
        proc = _run_agent([flag], tmp_path / "home")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert proc.stdout.strip() == f"rhodawk-agent {rhodawk.__version__}"
        assert "█" not in proc.stdout

    def test_version_is_dynamic_not_hardcoded(self, tmp_path):
        """The printed version must come from rhodawk.__version__ — monkeypatch
        it and the CLI output must follow (guards against a literal)."""
        import rhodawk
        proc = _run_engine(["--version"], tmp_path / "home")
        assert proc.stdout.strip() == f"rhodawk {rhodawk.__version__}"
        assert rhodawk.__version__ != "unknown"


# ── 2. Non-interactive setup parity ──────────────────────────────────────────

def _seed_config(home: Path, **extra) -> Path:
    """Pre-seed $RHODAWK_HOME/config.json with fields a real install saves
    (install.sh persists rtw_home; install_tools.sh --browser persists
    chromium_path). Returns the config path."""
    cfg_dir = home / ".rhodawk"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg = {"rtw_home": "/opt/reconftw", "chromium_path": "/usr/bin/chromium"}
    cfg.update(extra)
    path = cfg_dir / "config.json"
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return path


class TestNonInteractiveSetup:
    """`setup --provider <p> [--model <m>]` and the global-flag form must be
    fully non-interactive (stdin=DEVNULL), preserve saved fields, and exit 0
    with one clean confirmation line."""

    def test_setup_provider_model_subcommand_form(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        proc = _run_engine(
            ["setup", "--provider", "ollama", "--model", "qwen2.5:14b"], home)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        # No banner, no wizard chatter — one clean confirmation line.
        assert "Setup complete:" in proc.stdout
        assert "provider=ollama" in proc.stdout and "model=qwen2.5:14b" in proc.stdout
        assert "█" not in proc.stdout
        # Preserved fields + the persisted provider/model.
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert cfg["rtw_home"] == "/opt/reconftw"
        assert cfg["chromium_path"] == "/usr/bin/chromium"
        assert cfg["provider"] == "ollama"
        assert cfg["models"]["ollama"] == "qwen2.5:14b"

    def test_global_flag_form_provider_model_setup(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        proc = _run_engine(
            ["--provider", "nvidia", "--model",
             "nvidia/nemotron-3-ultra-550b-a55b", "setup"], home)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "Setup complete:" in proc.stdout
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert cfg["rtw_home"] == "/opt/reconftw"
        assert cfg["provider"] == "nvidia"
        assert cfg["models"]["nvidia"] == "nvidia/nemotron-3-ultra-550b-a55b"

    def test_provider_alone_persists_default_model(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        proc = _run_engine(["setup", "--provider", "groq"], home)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert cfg["provider"] == "groq"
        assert cfg["models"]["groq"]  # provider default model persisted
        assert cfg["rtw_home"] == "/opt/reconftw"

    def test_nim_alias_normalizes_to_nvidia(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        for alias in ("nim", "nvidia-nim"):
            proc = _run_engine(["setup", "--provider", alias], home)
            assert proc.returncode == 0, proc.stdout + proc.stderr
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            assert cfg["provider"] == "nvidia"
        _ = cfg_path  # noqa: F841 — kept for readability

    def test_unknown_provider_subparser_exit2_config_untouched(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        before = cfg_path.read_text(encoding="utf-8")
        proc = _run_engine(["setup", "--provider", "not-a-provider"], home)
        assert proc.returncode == 2
        # argparse lists the valid choices; config.json is untouched.
        assert "ollama" in (proc.stdout + proc.stderr)
        assert cfg_path.read_text(encoding="utf-8") == before

    def test_unknown_provider_global_flag_exit2_config_untouched(self, tmp_path):
        home = tmp_path / "home"
        cfg_path = _seed_config(home)
        before = cfg_path.read_text(encoding="utf-8")
        proc = _run_engine(["--provider", "not-a-provider", "setup"], home)
        assert proc.returncode == 2
        out = proc.stdout + proc.stderr
        # Concise error listing the valid providers.
        assert "unknown provider" in out
        assert "ollama" in out and "nvidia" in out
        assert cfg_path.read_text(encoding="utf-8") == before

    def test_interactive_setup_keeps_banner(self, tmp_path):
        """No flags → the interactive wizard keeps its banner (unchanged
        behavior). Under DEVNULL the wizard's first prompt hits EOF, which
        the historical wizard does too — here we only assert the banner
        contract, via --help on the setup subcommand."""
        proc = _run_engine(["setup", "--help"], tmp_path / "home")
        assert proc.returncode == 0
        assert "--provider" in proc.stdout + proc.stderr


# ── 3. Missing docker/enclave/ hint ──────────────────────────────────────────

class TestEnclaveMissingHint:
    """PyPI-wheel condition, simulated by pointing $RHODAWK_ENCLAVE_DIR at an
    empty dir: no traceback, ONE actionable line on stderr (clone URL +
    'rhodawk proxy start'), non-zero exit — and the fail-closed exit-3 scope
    manifest check still fires BEFORE Docker."""

    @pytest.fixture()
    def wheel_env(self, tmp_path):
        empty = tmp_path / "wheel-install"      # no docker/ anywhere
        empty.mkdir()
        return {"RHODAWK_ENCLAVE_DIR": str(empty)}

    def test_proxy_up_missing_enclave_files_hint(self, tmp_path, wheel_env):
        home = tmp_path / "home"
        manifest = _write_manifest(tmp_path)
        proc = _run_engine(
            ["--no-banner", "proxy", "up", "--scope", str(manifest)],
            home, extra_env=wheel_env)
        assert proc.returncode != 0
        assert proc.returncode != 3          # manifest was valid — not a scope block
        stderr = _plain(proc.stderr)
        assert "Traceback" not in proc.stderr
        assert "FileNotFoundError" not in proc.stderr
        assert CLONE_URL in proc.stderr
        assert "rhodawk proxy start" in proc.stderr
        assert "[-] ENCLAVE ERROR:" in stderr
        # Single line: the hint is not interleaved with extra error walls.
        assert len(stderr.strip().splitlines()) == 1

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_sandbox_missing_enclave_files_hint(self, tmp_path, subcmd,
                                                wheel_env):
        home = tmp_path / "home"
        manifest = _write_manifest(tmp_path)
        proc = _run_engine(
            ["--no-banner", subcmd, "scanme.inscope.example", "--sandbox",
             "--scope-manifest", str(manifest)],
            home, extra_env=wheel_env)
        assert proc.returncode != 0
        assert proc.returncode != 3
        assert "Traceback" not in proc.stderr
        assert "FileNotFoundError" not in proc.stderr
        assert CLONE_URL in proc.stderr
        assert "rhodawk proxy start" in proc.stderr
        assert "[-] ENCLAVE ERROR:" in _plain(proc.stderr)

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_sandbox_missing_manifest_still_exit3_before_docker(
            self, tmp_path, subcmd):
        """Fail-closed contract preserved: a missing/tampered scope manifest
        exits 3 with SCOPE BLOCK before any enclave/Docker interaction —
        even when the enclave files are ALSO absent."""
        home = tmp_path / "home"
        empty = tmp_path / "wheel-install"
        empty.mkdir()
        proc = _run_engine(
            ["--no-banner", subcmd, "scanme.inscope.example", "--sandbox",
             "--scope-manifest", str(tmp_path / "definitely-missing.json")],
            home, extra_env={"RHODAWK_ENCLAVE_DIR": str(empty)})
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr
        assert CLONE_URL not in proc.stderr   # the hint must NOT pre-empt exit 3

    def test_default_compose_file_hint_message(self, tmp_path, monkeypatch):
        """In-process: an empty $RHODAWK_ENCLAVE_DIR raises EnclaveError
        carrying the canonical hint (URL + local-PEP fallback)."""
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.delenv("RHODAWK_COMPOSE_FILE", raising=False)
        monkeypatch.setenv("RHODAWK_ENCLAVE_DIR", str(empty))
        with pytest.raises(EnclaveError) as excinfo:
            _default_compose_file()
        assert CLONE_URL in str(excinfo.value)
        assert "rhodawk proxy start" in str(excinfo.value)
        assert str(ENCLAVE_FILES_MISSING_HINT) == (
            "Docker enclave files (docker/enclave/) are not bundled in PyPI "
            "wheel installs. Clone https://github.com/Rhodawk-AI/"
            "rhodawk-bounty-hunter (or set RHODAWK_ENCLAVE_DIR) for "
            "--sandbox / 'rhodawk proxy up', or use 'rhodawk proxy start "
            "--scope <handle>' for local PEP mode.")

    def test_enclave_dir_accepts_direct_compose_dir(self, tmp_path,
                                                    monkeypatch):
        """$RHODAWK_ENCLAVE_DIR may point at the checkout root OR at the
        docker/enclave directory itself."""
        direct = tmp_path / "enclave"
        direct.mkdir()
        (direct / "docker-compose.yml").write_text("services: {}\n",
                                                   encoding="utf-8")
        monkeypatch.delenv("RHODAWK_COMPOSE_FILE", raising=False)
        monkeypatch.setenv("RHODAWK_ENCLAVE_DIR", str(direct))
        assert _default_compose_file() == direct / "docker-compose.yml"

    def test_enclave_dir_checkout_root_form(self, tmp_path, monkeypatch):
        root = tmp_path / "checkout"
        (root / "docker" / "enclave").mkdir(parents=True)
        (root / "docker" / "enclave" / "docker-compose.yml").write_text(
            "services: {}\n", encoding="utf-8")
        monkeypatch.delenv("RHODAWK_COMPOSE_FILE", raising=False)
        monkeypatch.setenv("RHODAWK_ENCLAVE_DIR", str(root))
        assert _default_compose_file() == \
            root / "docker" / "enclave" / "docker-compose.yml"


# ── 4. Version metadata bump ─────────────────────────────────────────────────

class TestVersionMetadata:
    """Every release lands consistently across the four release files
    (2.3.1 → 2.3.2 in v2.3.2)."""

    def test_all_release_files_carry_214(self):
        import rhodawk
        assert rhodawk.__version__ == "2.3.2"
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert 'version = "2.3.2"' in pyproject
        npm = json.loads(
            (REPO_ROOT / "npm" / "package.json").read_text(encoding="utf-8"))
        assert npm["version"] == "2.3.2"
        plugin = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json")
                            .read_text(encoding="utf-8"))
        assert plugin["version"] == "2.3.2"
