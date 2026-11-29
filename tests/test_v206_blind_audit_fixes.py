"""v2.0.6 final blind-audit regression tests (B-1, B-3, B-7, B-9, B-10).

Covers the six defects closed after the second (blind) audit pass:

1. B-1 — ``uninstall.sh --agent opencode --yes`` removes installed OpenCode
   agent files (0 orphaned agents) while preserving unrelated user files.
2. B-3 — ``install.sh --no-rtw`` / ``RHODAWK_SKIP_RTW=1`` skips the external
   reconFTW clone cleanly, and ``--help`` documents ``--no-rtw``.
3. B-7 — ``brain.py`` honors the legacy ``BBHUNT_ALLOW_UNVALIDATED_REPORT`` /
   ``BUGHUNTER_ALLOW_UNVALIDATED_REPORT`` aliases via ``_compat.get_env``.
4. B-9 — ``scope_aggregator.sh`` carries zero ``.cache/bbhunt`` references
   and defaults under ``${RHODAWK_HOME:-~/.rhodawk}/cache/scope``.
5. B-10 — ``hook_scope_guard.py`` empty-stdin behavior matches the locked
   contract: empty stdin = Claude Code no-op allow (exit 0, mandated by
   ``tests/test_prompts_and_hooks.py::TestHookScopeGuard::
   test_unparseable_stdin_treated_as_non_target``); a NON-empty unparseable
   payload fails closed (exit 2 + ``SCOPE_HOOK_BLOCK``).

(B-14, minimal-host ensurepip resilience, is exercised directly inside
test_layer1_polish.py / test_layer1b_plugin_mcp_tools.py /
test_wheel_cleanliness.py.)
"""
import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "install.sh"
UNINSTALL = REPO / "uninstall.sh"
HOOK = REPO / "rhodawk" / "tools" / "hook_scope_guard.py"
SCOPE_AGGREGATOR = REPO / "rhodawk" / "tools" / "scope_aggregator.sh"
BASH = shutil.which("bash")

PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")


# ── B-1: OpenCode uninstall removes installed agents, preserves user files ───


class TestOpencodeUninstallNoOrphans:
    def _make_repo_shape(self, repo: Path) -> None:
        """Minimal checkout shape uninstall.sh resolves agents from."""
        agents_src = repo / "rhodawk" / "agents"
        agents_src.mkdir(parents=True)
        (agents_src / "recon-lead.md").write_text("# agent\n")
        (agents_src / "exploit-dev.md").write_text("# agent\n")
        (repo / "commands").mkdir()
        (repo / "commands" / "intel.md").write_text("# command\n")
        skill = repo / "skills" / "recon" / "SKILL.md"
        skill.parent.mkdir(parents=True)
        skill.write_text("# skill\n")

    def test_uninstall_opencode_removes_agents_preserves_user_files(
            self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        shutil.copy2(UNINSTALL, repo / "uninstall.sh")
        self._make_repo_shape(repo)

        home = tmp_path / "home"
        home.mkdir()
        cfg_root = tmp_path / "opencode-config"
        for sub in ("agents", "skills", "commands"):
            (cfg_root / sub).mkdir(parents=True)
        # the two agents install.sh would have installed …
        (cfg_root / "agents" / "recon-lead.md").write_text("installed\n")
        (cfg_root / "agents" / "exploit-dev.md").write_text("installed\n")
        # … plus an unrelated agent the user added themselves
        (cfg_root / "agents" / "user-own.md").write_text("user's own\n")
        (cfg_root / "skills" / "recon").mkdir()
        (cfg_root / "commands" / "intel.md").write_text("installed\n")

        env = {**os.environ, "HOME": str(home),
               "OPENCODE_CONFIG_DIR": str(cfg_root)}
        proc = subprocess.run(
            [str(BASH), str(repo / "uninstall.sh"),
             "--agent", "opencode", "--global", "--yes"],
            cwd=str(repo), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, \
            proc.stdout[-600:] + proc.stderr[-300:]

        out = proc.stdout
        # 0 orphaned agents: every installed agent file is gone …
        assert not (cfg_root / "agents" / "recon-lead.md").exists()
        assert not (cfg_root / "agents" / "exploit-dev.md").exists()
        assert "OpenCode agent" in out, out[-600:]
        # … while the unrelated user file survives (remove_files only ever
        # deletes names that exist in the SOURCE dir).
        assert (cfg_root / "agents" / "user-own.md").read_text() == "user's own\n"
        # skills/commands still uninstall as before
        assert not (cfg_root / "skills" / "recon").exists()
        assert not (cfg_root / "commands" / "intel.md").exists()


# ── B-3: --no-rtw / RHODAWK_SKIP_RTW=1 skips the reconFTW clone cleanly ──────


class TestNoRtwInstallOptOut:
    RTW_TARGET_NAME = "never-cloned-rtw"

    def _install_env(self, tmp_path: Path, **extra) -> dict:
        home = tmp_path / "home"
        (home / ".rhodawk").mkdir(parents=True, exist_ok=True)
        (tmp_path / "bin").mkdir(exist_ok=True)
        env = {
            **os.environ,
            "HOME": str(home),
            "RHODAWK_HOME": str(home / ".rhodawk"),
            "RTW_HOME": str(tmp_path / self.RTW_TARGET_NAME),
            "RHODAWK_BIN_DIR": str(tmp_path / "bin"),
            "RHODAWK_SKIP_DEPS": "1",
        }
        env.update(extra)
        return env

    def test_help_documents_no_rtw(self):
        proc = subprocess.run([str(BASH), str(INSTALL), "--help"],
                              cwd=str(REPO), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr[-300:]
        assert "--no-rtw" in proc.stdout, "usage must document --no-rtw"
        assert "RHODAWK_SKIP_RTW" in proc.stdout

    def test_no_rtw_flag_skips_reconftw_clone(self, tmp_path):
        rtw_target = tmp_path / self.RTW_TARGET_NAME
        env = self._install_env(tmp_path)
        proc = subprocess.run(
            [str(BASH), str(INSTALL), "--agent", "claude", "--no-rtw"],
            cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, \
            proc.stdout[-800:] + proc.stderr[-300:]
        assert not rtw_target.exists(), \
            "--no-rtw must not create/clone the reconFTW checkout"
        assert "skipping reconFTW setup" in proc.stdout

    def test_rhodawk_skip_rtw_env_skips_reconftw_clone(self, tmp_path):
        rtw_target = tmp_path / self.RTW_TARGET_NAME
        env = self._install_env(tmp_path, RHODAWK_SKIP_RTW="1")
        proc = subprocess.run(
            [str(BASH), str(INSTALL), "--agent", "claude"],
            cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, \
            proc.stdout[-800:] + proc.stderr[-300:]
        assert not rtw_target.exists(), \
            "RHODAWK_SKIP_RTW=1 must not create/clone the reconFTW checkout"
        assert "skipping reconFTW setup" in proc.stdout


# ── B-7: brain.py report gate honors legacy env aliases via _compat.get_env ─


class TestBrainLegacyReportGateAlias:
    @staticmethod
    def _clear_gate_env(monkeypatch):
        for var in ("RHODAWK_ALLOW_UNVALIDATED_REPORT",
                    "BBHUNT_ALLOW_UNVALIDATED_REPORT",
                    "BUGHUNTER_ALLOW_UNVALIDATED_REPORT"):
            monkeypatch.delenv(var, raising=False)

    @staticmethod
    def _report_gate(findings_dir: Path):
        """Call Brain._report_gate without constructing a Brain (the gate
        body never touches self)."""
        brain = importlib.import_module("brain")
        return brain.Brain._report_gate(None, str(findings_dir))

    def _empty_findings(self, tmp_path: Path) -> Path:
        findings = tmp_path / "findings"
        findings.mkdir(parents=True, exist_ok=True)
        return findings

    def test_legacy_bbhunt_alias_allows_report_gate(self, tmp_path, monkeypatch):
        self._clear_gate_env(monkeypatch)
        monkeypatch.setenv("BBHUNT_ALLOW_UNVALIDATED_REPORT", "1")
        ready, note = self._report_gate(self._empty_findings(tmp_path))
        assert ready is True, note
        assert note == ""

    def test_legacy_bughunter_alias_allows_report_gate(self, tmp_path, monkeypatch):
        self._clear_gate_env(monkeypatch)
        monkeypatch.setenv("BUGHUNTER_ALLOW_UNVALIDATED_REPORT", "1")
        ready, note = self._report_gate(self._empty_findings(tmp_path))
        assert ready is True, note
        assert note == ""

    def test_current_name_still_allows_report_gate(self, tmp_path, monkeypatch):
        self._clear_gate_env(monkeypatch)
        monkeypatch.setenv("RHODAWK_ALLOW_UNVALIDATED_REPORT", "1")
        ready, note = self._report_gate(self._empty_findings(tmp_path))
        assert ready is True, note
        assert note == ""

    def test_no_alias_still_blocks_fail_closed(self, tmp_path, monkeypatch):
        self._clear_gate_env(monkeypatch)
        ready, note = self._report_gate(self._empty_findings(tmp_path))
        assert ready is False
        assert "NO_REPORTS" in note

    def test_gate_read_routes_through_get_env_not_bare_os_environ(self):
        """Static pin: the RHODAWK_ALLOW_UNVALIDATED_REPORT read must go
        through _compat.get_env (a bare os.environ.get breaks the legacy
        alias contract silently)."""
        text = (REPO / "rhodawk" / "brain.py").read_text(encoding="utf-8")
        assert 'os.environ.get("RHODAWK_ALLOW_UNVALIDATED_REPORT")' not in text
        assert '"BBHUNT_ALLOW_UNVALIDATED_REPORT"' in text
        assert '"BUGHUNTER_ALLOW_UNVALIDATED_REPORT"' in text


# ── B-9: scope_aggregator.sh retires the .cache/bbhunt path ──────────────────


class TestScopeAggregatorCachePath:
    def test_zero_bbhunt_cache_references_in_script(self):
        text = SCOPE_AGGREGATOR.read_text(encoding="utf-8")
        assert ".cache/bbhunt" not in text

    def test_default_cache_under_rhodawk_home_with_override(self):
        text = SCOPE_AGGREGATOR.read_text(encoding="utf-8")
        expected = ('CACHE_DIR="${RHODAWK_CACHE_DIR:-'
                    '${RHODAWK_HOME:-$HOME/.rhodawk}/cache/scope}"')
        assert expected in text, "default must be ${RHODAWK_HOME:-$HOME/.rhodawk}/cache/scope"

    def test_repo_wide_zero_bbhunt_cache_references(self):
        """No tracked file may still point users at the retired path.
        CHANGELOG.md is excluded: documenting the retirement of the old
        location is exactly what a changelog is for. This test file is
        excluded too: the grep pattern itself lives here, so once the
        file is tracked git grep matches it."""
        proc = subprocess.run(
            ["git", "grep", "-F", "-l", "--", ".cache/bbhunt"],
            cwd=str(REPO), capture_output=True, text=True, timeout=60)
        allowed = {"CHANGELOG.md", "tests/test_v206_blind_audit_fixes.py"}
        hits = [ln for ln in proc.stdout.splitlines() if ln.strip()
                and ln not in allowed]
        assert not hits, f"retired .cache/bbhunt path still referenced by: {hits}"


# ── B-10: hook empty-stdin locked contract ───────────────────────────────────


class TestHookEmptyStdinContract:
    def _run_hook(self, stdin_bytes: bytes) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.pop("RHODAWK_SCOPE_MANIFEST", None)  # isolate from developer env
        return subprocess.run(
            [sys.executable, str(HOOK)],
            input=stdin_bytes, capture_output=True, env=env,
            cwd=str(REPO), timeout=120)

    def test_empty_stdin_is_claude_code_noop_allow(self):
        """LOCKED contract (tests/test_prompts_and_hooks.py:335-341,
        TestHookScopeGuard::test_unparseable_stdin_treated_as_non_target):
        empty stdin + no CLI override = nothing to classify = allow (0)."""
        proc = self._run_hook(b"")
        assert proc.returncode == 0, proc.stderr.decode()
        assert b"SCOPE_HOOK_BLOCK" not in proc.stderr

    def test_whitespace_only_stdin_is_still_noop_allow(self):
        proc = self._run_hook(b"   \n")
        assert proc.returncode == 0, proc.stderr.decode()

    def test_unparseable_nonempty_payload_fails_closed(self):
        proc = self._run_hook(b"{definitely-not-json")
        assert proc.returncode == 2
        assert "SCOPE_HOOK_BLOCK" in proc.stderr.decode()

    def test_nonobject_json_payload_fails_closed(self):
        proc = self._run_hook(b'["a", "list"]')
        assert proc.returncode == 2
        assert "SCOPE_HOOK_BLOCK" in proc.stderr.decode()
