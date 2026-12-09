"""QA Batches 1-5 (Issue 2 + Issue 5 shell half) — interactive prompt audit
and the Phase 6 ffuf deadline.

Issue 2: `./install.sh --agent claude >out.log 2>err.log` inside an SSH
session (stdin on a PTY, stdout/stderr redirected) printed
`Set up Burp MCP now? (y/N):` into err.log and hung until the harness
timeout killed it (rc=124). The Burp prompt only checked stdin; PR #39 had
fixed the same bug class for the credential wizard with `[ -t 0 ] && [ -t 1 ]`
but missed install.sh:451. The uninstallers had the same class (one
stdin-only guard, one with NO TTY guard at all).

The pytest-side proof uses a REAL PTY for stdin (pty.openpty()) with
redirected stdout/stderr — the exact QA topology.

Issue 5: ffuf had no per-run deadline (`-timeout 10` caps a single request),
so Phase 6 could hammer the full wordlist against a dead host until the
harness timeout. `-maxtime` now bounds every invocation.
"""

import os
import pty
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "install.sh"
UNINSTALL = REPO / "uninstall.sh"
UNINSTALL_TOOLS = REPO / "uninstall_tools.sh"
RECON_ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"


@pytest.fixture(scope="module")
def repo_copy(tmp_path_factory):
    """A disposable copy of the repo for install.sh runs.

    `install.sh --project` installs repo-LOCAL artifacts (.claude/commands,
    .claude/agents, .claude/skills + the settings.json PreToolUse hook) into
    the checkout it runs from — running it against REPO would pollute the
    working tree on every test run. All script invocations here use the
    copy; nothing in the assertion set depends on REPO-only state."""
    ignore = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache",
                                    "*.pyc")
    dst = tmp_path_factory.mktemp("repo-copy") / "rhodawk-bounty-hunter"
    shutil.copytree(REPO, dst, ignore=ignore, symlinks=True)
    return dst


# ── Issue 2: no interactive prompt hang with redirected stdout + PTY stdin ───

class TestInstallShNonTtyStdout:
    @staticmethod
    def _run_with_pty_stdin(cmd, cwd, home, timeout=90):
        """Run cmd with stdin on a REAL PTY (QA topology: interactive SSH
        session) while stdout AND stderr are redirected to files.

        BUG-2 (v2.3.4 QA): `home` is mandatory and must live under the
        caller's pytest tmp_path — the helper previously hardcoded a fixed
        /tmp HOME with no cleanup, leaking a full install (~126MB) into
        /tmp on every suite run until small containers hit ENOSPC."""
        master_fd, slave_fd = pty.openpty()
        out_f = os.open("/dev/null", os.O_WRONLY)
        # drain the master so the child never blocks on a full PTY buffer
        chunks = []
        try:
            proc = subprocess.Popen(
                cmd, cwd=str(cwd),
                stdin=slave_fd, stdout=out_f, stderr=out_f,
                env={**os.environ,
                     "HOME": str(home),
                     "RHODAWK_HOME": str(Path(home) / ".rhodawk")},
                start_new_session=True)
            os.close(slave_fd)
            os.close(out_f)
            import selectors
            sel = selectors.DefaultSelector()
            sel.register(master_fd, selectors.EVENT_READ)
            deadline = time.monotonic() + timeout
            while proc.poll() is None and time.monotonic() < deadline:
                for key, _ in sel.select(timeout=0.2):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
                raise AssertionError(
                    "install.sh hung with redirected stdout + PTY stdin "
                    "(the Issue-2 regression) — killed after timeout")
        finally:
            try:
                os.close(master_fd)
            except OSError:
                pass
        return proc.returncode

    @pytest.mark.parametrize("extra_args", [
        ["--agent", "claude"],
        ["--agent", "claude", "--project"],
    ])
    def test_install_with_pty_stdin_and_redirected_output_completes(
            self, repo_copy, tmp_path, extra_args):
        """THE QA reproduction: rc=0 with no hang, no Burp prompt consumed.
        --project runs against a COPY so repo-local .claude installs stay
        out of the real working tree."""
        rc = self._run_with_pty_stdin(
            ["bash", str(repo_copy / "install.sh"),
             "--non-interactive", *extra_args],
            cwd=repo_copy, home=tmp_path / "home", timeout=300)
        assert rc == 0

    def test_install_uses_safe_default_no_burp_prompt_hang(self, repo_copy,
                                                           tmp_path):
        """Interactive-eligible run (PTY stdin + redirected stdout) must SKIP
        the prompt — SETUP_BURP degrades to "no", never blocks."""
        rc = self._run_with_pty_stdin(
            ["bash", str(repo_copy / "install.sh"), "--agent", "claude"],
            cwd=repo_copy, home=tmp_path / "home", timeout=300)
        assert rc == 0

    def test_uninstall_fails_loudly_without_tty(self, repo_copy, tmp_path):
        """uninstall.sh: redirected stdout + PTY stdin must NOT hang on the
        Continue? prompt — it exits 2 telling the operator to pass --yes."""
        rc = self._run_with_pty_stdin(
            ["bash", str(repo_copy / "uninstall.sh"), "--agent", "claude"],
            cwd=repo_copy, home=tmp_path / "home", timeout=60)
        assert rc == 2

    def test_uninstall_tools_fails_loudly_without_tty(self, repo_copy,
                                                      tmp_path):
        """uninstall_tools.sh had NO TTY guard at all (read hit EOF / hung);
        redirected stdout must abort with exit 2 before deleting anything."""
        rc = self._run_with_pty_stdin(
            ["bash", str(repo_copy / "uninstall_tools.sh")],
            cwd=repo_copy, home=tmp_path / "home", timeout=60)
        assert rc == 2

    def test_burp_prompt_guard_checks_stdout_too(self):
        """Static guard: the prompt skip condition covers BOTH channels."""
        script = INSTALL.read_text(encoding="utf-8")
        assert ('[ "$NONINTERACTIVE" = "1" ] || [ ! -t 0 ] || [ ! -t 1 ]'
                in script), "Burp prompt gate lost the stdout check"


# ── Issue 5: Phase 6 ffuf has a bounded per-run deadline ─────────────────────

class TestFfufMaxtimeCap:
    def test_ffuf_invocation_carries_maxtime(self):
        script = RECON_ENGINE.read_text(encoding="utf-8")
        # the Phase 6 ffuf call includes -maxtime before -timeout
        assert "-maxtime" in script
        lines = script.splitlines()
        for i, ln in enumerate(lines):
            if "ffuf -u" in ln:
                block = "\n".join(lines[i:i + 14])
                assert "-maxtime" in block, (
                    "ffuf invocation lost its overall deadline")
                assert "-timeout" in block, (
                    "per-request timeout disappeared from the ffuf call")

    def test_maxtime_is_env_overridable_and_quick_aware(self):
        script = RECON_ENGINE.read_text(encoding="utf-8")
        assert 'FFUF_MAXTIME="${RHODAWK_FFUF_MAXTIME:-120}"' in script
        assert 'QUICK_MODE' in script and 'FFUF_MAXTIME' in script

    def test_bash_syntax_still_valid(self):
        subprocess.run(["bash", "-n", str(RECON_ENGINE)], check=True)
        subprocess.run(["bash", "-n", str(INSTALL)], check=True)
        subprocess.run(["bash", "-n", str(UNINSTALL)], check=True)
        subprocess.run(["bash", "-n", str(UNINSTALL_TOOLS)], check=True)
