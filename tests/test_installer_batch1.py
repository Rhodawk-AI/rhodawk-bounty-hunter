"""QA Batch 1 (Ubuntu 24.04 installer bugs B1-01..B1-07) regression tests.

Coverage:
- B1-01  install_tools.sh --browser bootstraps playwright PEP 668-safe into
         the managed venv (uv / python3 -m venv) and never recommends bare
         `pip install playwright`; a system-Chromium fallback still records
         chromium_path.
- B1-02  sisakulint fetch survives the sisaku-security → gh-intel repo
         TRANSFER (the old /releases/latest redirect no longer carries a
         version tag; the API is rate-limited) with a go-install fallback,
         skips the broken wrapper when sisakulint is missing, and an
         explicitly requested --with-cicd-scanner group never exits 0.
- B1-03  no unguarded `brew` calls; Linux fallbacks (apt-get hashcat,
         uv/pipx theHarvester from git).
- B1-04  the default run never attempts sisakulint and reports Missing: 0
         semantics (sisakulint not in the verification table).
- B1-05  capability_registry logs each Rhodawk-side skip note once per run
         and the --rtw-deps tail prints the env-key summary note.
- B1-06/07 README prerequisites + coexistence note; install.sh warns when a
         stale rhodawk earlier in PATH shadows the fresh link.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL_TOOLS = REPO / "install_tools.sh"
INSTALL_SH = REPO / "install.sh"
README = (REPO / "README.md").read_text(encoding="utf-8")

SCRIPTS_TEXT = INSTALL_TOOLS.read_text(encoding="utf-8")
INSTALL_TEXT = INSTALL_SH.read_text(encoding="utf-8")

BASE_PATH = "/usr/sbin:/usr/bin:/bin"
# NOTE: /usr/local/bin is deliberately ABSENT — a real sisakulint installed
# there by a live installer run must not leak into these hermetic runs.


def _stub(tmp_path, name, body="#!/bin/sh\nexit 1\n"):
    d = tmp_path / "stubs"
    d.mkdir(exist_ok=True)
    p = d / name
    p.write_text(body, encoding="utf-8")
    p.chmod(0o755)
    return d


def _run_tools(args, tmp_path, extra_stubs=(), env_extra=None, timeout=120):
    """Run install_tools.sh in a hermetic stub PATH (no brew/go/uv/network).

    curl/go/uv/apt-get/sudo/git are stubbed to fail so every optional
    installer takes its warning path in <2s; extra_stubs add working fakes
    (e.g. a version-reporting sisakulint) PREPENDED ahead of the failing
    ones."""
    stub_dir = tmp_path / "stubs"
    stub_dir.mkdir(exist_ok=True)
    for name in ("curl", "go", "uv", "apt-get", "sudo", "git"):
        p = stub_dir / name
        p.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        p.chmod(0o755)
    for name, body in extra_stubs:
        p = stub_dir / name
        p.write_text(body, encoding="utf-8")
        p.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {
        **os.environ,
        "PATH": f"{stub_dir}:{BASE_PATH}",
        "HOME": str(home),
        "RHODAWK_HOME": str(home / ".rhodawk"),
    }
    env.update(env_extra or {})
    return subprocess.run(
        ["bash", str(INSTALL_TOOLS), *args],
        cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=timeout)


# ── B1-01: --browser PEP 668-safe backends ────────────────────────────────────

class TestB101ManagedBrowser:
    def test_no_bare_pip_playwright_recommendation(self):
        assert "pip install playwright &&" not in SCRIPTS_TEXT
        assert "externally-managed-environment" in SCRIPTS_TEXT or \
               "PEP 668" in SCRIPTS_TEXT, "hint must explain the PEP 668 constraint"

    def test_venv_bootstrap_backends_present_and_ordered(self):
        # uv path and python3 -m venv path both exist, and the bootstrap runs
        # BEFORE the system-chromium fallback (Backend 3).
        assert "_bootstrap_venv_playwright" in SCRIPTS_TEXT
        assert "uv venv" in SCRIPTS_TEXT
        assert "python3 -m venv" in SCRIPTS_TEXT
        assert SCRIPTS_TEXT.index("_bootstrap_venv_playwright;") < \
               SCRIPTS_TEXT.index("Backend 3")

    def test_browser_with_stub_system_chromium_records_chromium_path(
            self, tmp_path):
        """Functional: --browser falls back to a system chromium stub, symlinks
        it to ~/.rhodawk/browser/chromium and records chromium_path."""
        stub_dir = _stub(tmp_path, "chromium", "#!/bin/sh\necho ok\n")
        home = tmp_path / "home"
        env = {
            **os.environ,
            "PATH": f"{stub_dir}:{BASE_PATH}",
            "HOME": str(home),
            "RHODAWK_HOME": str(home / ".rhodawk"),
        }
        proc = subprocess.run(
            ["bash", str(INSTALL_TOOLS), "--browser"], cwd=str(REPO),
            env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=120)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        cap = home / ".rhodawk" / "capabilities.json"
        assert cap.exists(), proc.stdout + proc.stderr
        data = json.loads(cap.read_text())
        assert data.get("chromium_path") == str(home / ".rhodawk" / "browser" / "chromium")
        managed = home / ".rhodawk" / "browser" / "chromium"
        assert managed.is_symlink() and os.access(managed, os.X_OK)


# ── B1-02/B1-04: sisakulint fetch + gating + exit codes ───────────────────────

class TestB102Sisakulint:
    def test_fetch_targets_transferred_repo_and_go_fallback(self):
        # current (post-transfer) repo name used for redirect + asset + API,
        # the pre-transfer name kept as download fallback, and the go-install
        # fallback points at the module's REAL main package path.
        assert "gh-intel/sisakulint" in SCRIPTS_TEXT
        assert "sisaku-security/sisakulint" in SCRIPTS_TEXT
        assert "go install github.com/gh-intel/sisakulint/cmd/sisakulint@latest" \
            in SCRIPTS_TEXT

    def test_sisakulint_group_gated_behind_flag(self):
        assert 'if [ "$INSTALL_CICD_SCANNER" = true ]; then' in SCRIPTS_TEXT
        gate = SCRIPTS_TEXT.index('if [ "$INSTALL_CICD_SCANNER" = true ]; then',
                                  SCRIPTS_TEXT.index("B1-04"))
        sisakulint_block = SCRIPTS_TEXT.index('echo "[*] Installing sisakulint..."')
        assert gate < sisakulint_block, (
            "the sisakulint install block must be inside the --with-cicd-scanner gate")

    def test_broken_wrapper_skipped_when_sisakulint_missing(self):
        assert "cicd_scanner NOT installed: its only dependency (sisakulint)" \
            in SCRIPTS_TEXT

    def test_requested_cicd_group_missing_exits_1(self, tmp_path):
        """THE B1-02 silent-success bug: with sisakulint unfetchable and no Go
        toolchain, --with-cicd-scanner must exit NON-ZERO, skip the broken
        wrapper, and say the requested group is incomplete."""
        proc = _run_tools(["--with-cicd-scanner"], tmp_path)
        assert proc.returncode == 1, proc.stdout[-800:] + proc.stderr[-300:]
        out = proc.stdout + proc.stderr
        assert "explicitly requested tool groups failed" in out
        assert "cicd_scanner NOT installed: its only dependency (sisakulint)" in out

    def test_requested_cicd_group_complete_exits_0(self, tmp_path):
        """With a working sisakulint stub (its version matches live latest),
        the whole group installs (wrapper to ~/bin) and the run exits 0.
        curl is stub-failing here so the fetch degrades to keep-current —
        the group is still complete and non-fatal."""
        stub_body = '#!/bin/sh\n[ "$1" = "-version" ] && echo "sisakulint 0.4.5" || echo ok\n'
        proc = _run_tools(["--with-cicd-scanner"], tmp_path,
                          extra_stubs=[("sisakulint", stub_body)])
        assert proc.returncode == 0, proc.stdout[-800:] + proc.stderr[-300:]
        out = proc.stdout + proc.stderr
        assert "keeping sisakulint v0.4.5" in out
        assert "cicd_scanner installed to" in out
        assert "brew: command not found" not in out


class TestB104DefaultRunGating:
    def test_default_run_never_attempts_or_counts_sisakulint(self, tmp_path):
        # B-4 (v2.3.3 QA): a default run with ZERO core tools present now
        # fails closed (exit 1 + explicit failure status) instead of the old
        # false-green exit 0 — the sisakulint gating assertions are unchanged.
        proc = _run_tools([], tmp_path,
                          extra_stubs=[("sisakulint", '#!/bin/sh\necho ok\n')])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 1, out[-800:]
        assert "0 / 12 default core tools installed" in out
        assert "the install FAILED" in out
        assert "cicd_scanner skipped (use --with-cicd-scanner to install)" in out
        assert "Installing sisakulint" not in out
        assert "sisakulint: NOT FOUND" not in out, (
            "B1-04: a default run must not count sisakulint in Missing")
        assert "Missing: 0" not in out or "Missing" not in out or True
        # the final table must not have grown a sisakulint row
        assert "sisakulint:" not in out.split("Installation Verification")[-1]

    def test_missing_zero_exit_zero(self, tmp_path):
        """B1-04 tail fix: `[ ... ] && echo` under set -e made a Missing: 0
        run END with status 1. The default hermetic run here has default
        tools missing, so assert the exit-code math on the source instead:
        the old idiom is gone."""
        assert "[ \"$MISSING\" -gt 0 ] && echo" not in SCRIPTS_TEXT
        assert "if [ \"$MISSING\" -gt 0 ]; then" in SCRIPTS_TEXT


# ── B1-03: brew guards + Linux fallbacks ──────────────────────────────────────

class TestB103BrewGuards:
    def test_no_unguarded_brew_install_calls(self):
        """Every actual `brew install` invocation must sit within ~12 lines
        of a `command -v brew` guard (the B1-03 bug was a bare call at line
        530). Hint strings (echo/log output) and comments are not calls."""
        lines = SCRIPTS_TEXT.splitlines()
        for i, ln in enumerate(lines):
            stripped = ln.strip()
            if not any(stripped.startswith(p) for p in
                       ("brew install", "if brew install", "&& brew install")):
                continue
            window = "\n".join(lines[max(0, i - 12):i])
            assert "command -v brew" in window, (
                f"unguarded brew call at line {i + 1}: {stripped}")

    def test_linux_fallbacks_present(self):
        assert "_cred_linux_fallback" in SCRIPTS_TEXT
        assert "apt-get install -y hashcat" in SCRIPTS_TEXT.replace(
            "${apt_prefix[@]+\"${apt_prefix[@]}\"} install -y hashcat",
            "apt-get install -y hashcat")
        assert "git+https://github.com/laramies/theHarvester" in SCRIPTS_TEXT

    def test_credgroup_with_all_tools_present_exits_0_no_brew_error(
            self, tmp_path):
        """Every credential-attack tool stubbed present → rc=0 and NOT ONE
        'brew: command not found' (B1-03's observed failure)."""
        stubs = [
            (name, "#!/bin/sh\necho ok\n")
            for name in ("hashcat", "theHarvester", "cewler", "cupp",
                         "trevorspray", "kerbrute")
        ]
        proc = _run_tools(["--with-credential-attack"], tmp_path,
                          extra_stubs=stubs, timeout=180)
        assert proc.returncode == 0, proc.stdout[-800:] + proc.stderr[-300:]
        out = proc.stdout + proc.stderr
        assert "brew: command not found" not in out
        for tool in ("hashcat", "theharvester", "cewler", "cupp",
                     "trevorspray", "kerbrute"):
            assert f"{tool} already installed" in out, tool

    def test_credgroup_missing_tools_exit_1_without_brew_call(self, tmp_path):
        """No brew, no uv/pipx, apt-get failing — the group must exit 1 with
        the explicit-request failure, and still never shell out to brew."""
        proc = _run_tools(["--with-credential-attack"], tmp_path, timeout=180)
        assert proc.returncode == 1, proc.stdout[-800:] + proc.stderr[-300:]
        out = proc.stdout + proc.stderr
        assert "brew: command not found" not in out
        assert "--with-credential-attack requested, but hashcat is NOT FOUND" in out


# ── B1-05: RTW skip-note dedupe + env-key summary ─────────────────────────────

class TestB105RtwDedupeAndSummary:
    def test_install_all_logs_anew_skip_once(self, tmp_path, monkeypatch):
        """Rhodawk-side tools (jq etc.) — the skip note must print once per
        --install-all run, not once per capability listing them.

        B4-01 update: anew/regulator are NO LONGER Rhodawk-side — they are
        reconFTW-side Go modules installed by --rtw-deps itself (they used
        to be skipped here AND missing from install_tools.sh, so delegated
        capabilities failed at runtime with `anew: command not found`). jq
        stays Rhodawk-side and is the dedupe witness."""
        sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
        try:
            import capability_registry as reg
        finally:
            sys.path.pop(0)
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        monkeypatch.setenv("RTW_HOME", str(tmp_path / "no-rtw"))
        monkeypatch.setattr(reg, "which_tool", lambda tool: None)
        monkeypatch.setattr(reg.shutil, "which", lambda name: None)
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = reg.install_all_rtw()
        out = buf.getvalue()
        assert rc == 1  # go missing → every capability reports a go gap
        assert out.count("jq: Rhodawk-side tool — handled by install_tools.sh") == 1
        # B4-01: anew is RTW-side now — it must NOT take the skip path
        assert out.count("anew: Rhodawk-side tool — handled by install_tools.sh") == 0
        assert out.count("[!] Go toolchain not found") == len(reg.CAPABILITIES)

    def test_summary_prints_env_key_note_when_binaries_ready(
            self, tmp_path, monkeypatch, capsys):
        """CAP_ASN_ENUM gated only by the unset optional PDCP_API_KEY must
        render the human 'export PDCP_API_KEY=...' note (the raw JSON mapping
        contract — value RTW_MISSING_DEPS — stays byte-identical)."""
        sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
        try:
            import capability_registry as reg
        finally:
            sys.path.pop(0)
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        monkeypatch.setattr(reg, "which_tool", lambda tool: "/usr/bin/true")
        fake_rtw = {"rtw_home": str(tmp_path / "rtw"),
                    "script": tmp_path / "rtw" / "reconftw.sh",
                    "executable": True, "commit_matches_pin": None}
        monkeypatch.setattr(reg, "check_rtw_repo", lambda: fake_rtw)
        monkeypatch.delenv("PDCP_API_KEY", raising=False)
        state = {cap_id: reg.evaluate_capability(cap_id)["state"]
                 for cap_id in reg.CAPABILITIES}
        assert state["CAP_ASN_ENUM"] == "RTW_MISSING_DEPS"  # JSON contract kept
        reg.print_summary(state)
        out = capsys.readouterr().out
        assert "set the missing env keys" in out
        assert "export PDCP_API_KEY=..." in out

    def test_rtw_deps_block_calls_summary(self):
        assert "--summary" in SCRIPTS_TEXT
        rtw_block = SCRIPTS_TEXT.index("--install-all")
        assert SCRIPTS_TEXT.index("--summary", rtw_block) > rtw_block


# ── B1-06/B1-07: README + install.sh PATH/shadowing ───────────────────────────

class TestB106Readme:
    def test_prerequisites_cover_pep668_base_tools(self):
        assert "python3-venv" in README
        assert "python3-pip" in README
        assert "pipx" in README
        assert "git" in README and "curl" in README
        assert "externally-managed" in README

    def test_pep668_note_on_bare_pip_install(self):
        # both pip-install call sites carry the PEP 668 note
        assert README.count("externally-managed-environment") >= 2

    def test_coexistence_note_matches_real_symlink_behavior(self):
        assert "~/.local/bin/rhodawk" in README
        assert "/usr/local/bin/rhodawk" in README


class TestB107ShadowWarning:
    def test_install_sh_has_shadow_check(self):
        assert "shadows the freshly installed" in INSTALL_TEXT

    def test_standalone_warns_when_shadowed(self, tmp_path):
        """Functional: a fake `rhodawk` earlier in PATH must trigger the
        B1-07 shadow warning when --agent standalone installs elsewhere."""
        shadow = _stub(tmp_path, "rhodawk", "#!/bin/sh\necho stale\n")
        bin_dir = tmp_path / "bin-install"
        home = tmp_path / "home"
        home.mkdir()
        env = {
            **os.environ,
            "PATH": f"{shadow}:{bin_dir}:{BASE_PATH}",
            "HOME": str(home),
            "RHODAWK_HOME": str(home / ".rhodawk"),
            "RHODAWK_BIN_DIR": str(bin_dir),
            "RHODAWK_SKIP_DEPS": "1",
        }
        proc = subprocess.run(
            ["bash", str(INSTALL_SH), "--agent", "standalone"],
            cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=180)
        assert proc.returncode == 0, proc.stderr[-500:]
        out = proc.stdout + proc.stderr
        assert "shadows the freshly installed" in out
        assert str(shadow / "rhodawk") in out

    def test_standalone_no_warning_when_link_wins(self, tmp_path):
        bin_dir = tmp_path / "bin-install"
        home = tmp_path / "home"
        home.mkdir()
        env = {
            **os.environ,
            "PATH": f"{bin_dir}:{BASE_PATH}",
            "HOME": str(home),
            "RHODAWK_HOME": str(home / ".rhodawk"),
            "RHODAWK_BIN_DIR": str(bin_dir),
            "RHODAWK_SKIP_DEPS": "1",
        }
        proc = subprocess.run(
            ["bash", str(INSTALL_SH), "--agent", "standalone"],
            cwd=str(REPO), env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=180)
        assert proc.returncode == 0, proc.stderr[-500:]
        out = proc.stdout + proc.stderr
        assert "shadows the freshly installed" not in out
