"""BUG-5 & BUG-6 (v2.3.4 QA batch 1) regression tests — install.sh UX.

BUG-5: running ./install.sh --agent standalone, then --agent claude
--project, then --agent mcp forced the user through the full 22-field
credential wizard THREE times in a row even though ~/.rhodawk/.env was
already populated. Fixed contract: with an existing non-empty vault the
interactive installer asks ONCE — "Reconfigure credentials now? (y/N):"
— defaults to No, preserves the vault and reminds the user that
`rhodawk setup` reconfigures anytime. --yes / --non-interactive and
non-TTY runs keep skipping the wizard entirely (guard untouched).

BUG-6: the post-install hints printed `claude recon target.com` /
`claude hunt target.com`, which are not valid Claude Code CLI
subcommands. Fixed contract: launch `claude` and run the /recon and
/hunt SLASH commands inside the session, or use plain `rhodawk recon |
hunt target.com` in the terminal.
"""

import os
import pty
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL = REPO / "install.sh"

SENTINEL_VAULT = "# bug5-sentinel — must survive a default-N reconfigure\n" \
                 "HACKERONE_API_KEY=keepme\n"


def _stub_rtw(tmp_path: Path) -> str:
    rtw = tmp_path / "rtw"
    rtw.mkdir(exist_ok=True)
    stub = rtw / "reconftw.sh"
    stub.write_text("#!/bin/bash\nexit 0\n")
    stub.chmod(0o755)
    return str(rtw)


def _base_env(tmp_path: Path) -> dict:
    home = tmp_path / "home"
    (home / ".rhodawk").mkdir(parents=True, exist_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    env = {
        **os.environ,
        "HOME": str(home),
        "RHODAWK_HOME": str(home / ".rhodawk"),
        "RTW_HOME": _stub_rtw(tmp_path),
        "RHODAWK_BIN_DIR": str(tmp_path / "bin"),
    }
    env.pop("RHODAWK_SKIP_DEPS", None)
    return env


def _vault_path(tmp_path: Path) -> Path:
    return tmp_path / "home" / ".rhodawk" / ".env"


def _run_tty(args, env, feed: bytes, timeout=240):
    """Full-run variant: same PTY topology, waits for process exit and
    returns (rc, output). Only usable when no interactive stage can block
    (the default-No path skips the wizard entirely)."""
    import selectors
    import time
    master, slave = pty.openpty()
    try:
        os.write(master, feed)
        proc = subprocess.Popen([str(INSTALL), *args], cwd=REPO, env=env,
                                stdin=slave, stdout=slave, stderr=slave,
                                start_new_session=True)
        os.close(slave)
        sel = selectors.DefaultSelector()
        sel.register(master, selectors.EVENT_READ)
        chunks = []
        deadline = time.monotonic() + timeout
        while proc.poll() is None and time.monotonic() < deadline:
            for key, _ in sel.select(timeout=0.2):
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError:
                    chunks.append(b"")
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        rc = proc.poll()
        if rc is None:
            proc.kill()
            proc.wait(timeout=15)
            rc = -1
        return rc, b"".join(chunks).decode("utf-8", "replace")
    finally:
        try:
            os.close(master)
        except OSError:
            pass


# the decision feed for the reconfigure prompt (y/N)
RECONFIG_YES = b"y\n"


def _run_tty_until(args, env, feed: bytes, marker: str, timeout=150):
    """Run install.sh on a FULL PTY (stdin+stdout+stderr), feed `feed`, and
    return the drained output as soon as `marker` appears. The child is
    killed afterwards.

    Used for the wizard-entry assertions: once the wizard launches it
    blocks on getpass() — a pty slave without a controlling terminal can
    never answer it (CPython getpass falls back to /dev/tty and stalls) —
    so a full wizard completion is unobservable in this topology and NOT
    part of the install.sh contract under test here."""
    import selectors
    import time
    master, slave = pty.openpty()
    killed = True
    try:
        os.write(master, feed)
        proc = subprocess.Popen([str(INSTALL), *args], cwd=REPO, env=env,
                                stdin=slave, stdout=slave, stderr=slave,
                                start_new_session=True)
        os.close(slave)
        sel = selectors.DefaultSelector()
        sel.register(master, selectors.EVENT_READ)
        chunks = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                killed = False
                break
            hit = marker in b"".join(chunks).decode("utf-8", "replace")
            if hit:
                break
            for key, _ in sel.select(timeout=0.2):
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError:
                    chunks.append(b"")
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        out = b"".join(chunks).decode("utf-8", "replace")
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=15)
        return out
    finally:
        try:
            os.close(master)
        except OSError:
            pass


def _run_plain(args, env, timeout=240):
    return subprocess.run([str(INSTALL), *args], cwd=REPO, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=timeout)


@pytest.mark.skipif(not hasattr(pty, "openpty"), reason="pty unavailable")
class TestBug5CredentialReprompt:
    def test_existing_vault_default_no_preserves_vault(self, tmp_path):
        """THE BUG-5 symptom: a second --agent run against a populated vault
        must ask once and default to No — vault untouched, wizard skipped."""
        env = _base_env(tmp_path)
        _vault_path(tmp_path).write_text(SENTINEL_VAULT, encoding="utf-8")
        rc, out = _run_tty(["--agent", "claude", "--no-burp"], env, feed=b"n\n")
        assert rc == 0, f"exit={rc}\nOUT tail:\n{out[-800:]}"
        assert "Reconfigure credentials now?" in out
        assert "Keeping existing credentials" in out
        assert "reconfigure anytime: rhodawk setup" in out
        # the 22-field wizard must NOT have launched
        assert "Press Enter to skip a field" not in out
        # and the existing vault must be byte-identical afterwards
        assert _vault_path(tmp_path).read_text(encoding="utf-8") \
            == SENTINEL_VAULT

    def test_existing_vault_yes_reopens_wizard(self, tmp_path):
        """Answering y must re-run the wizard — the wizard intro proves the
        installer actually launched it (the wizard itself then blocks on
        getpass in this PTY topology, which is not install.sh's contract)."""
        env = _base_env(tmp_path)
        _vault_path(tmp_path).write_text(SENTINEL_VAULT, encoding="utf-8")
        out = _run_tty_until(["--agent", "claude", "--no-burp"], env,
                             feed=RECONFIG_YES,
                             marker="Press Enter to skip a field")
        assert "Reconfigure credentials now?" in out
        assert "Keeping existing credentials" not in out
        assert "Press Enter to skip a field" in out

    def test_fresh_install_runs_wizard_without_reprompt(self, tmp_path):
        """No vault yet → no reprompt question; the wizard starts directly."""
        env = _base_env(tmp_path)
        assert not _vault_path(tmp_path).exists()
        out = _run_tty_until(["--agent", "claude", "--no-burp"], env,
                             feed=b"",
                             marker="Press Enter to skip a field")
        assert "Reconfigure credentials now?" not in out
        assert "Press Enter to skip a field" in out

    def test_noninteractive_run_never_prompts_and_keeps_vault(self, tmp_path):
        """--yes/--non-interactive and non-TTY runs must skip the wizard
        entirely — no reprompt question either (behavior preserved)."""
        env = _base_env(tmp_path)
        _vault_path(tmp_path).write_text(SENTINEL_VAULT, encoding="utf-8")
        proc = _run_plain(["--agent", "claude", "--no-burp", "--yes"], env)
        assert proc.returncode == 0, proc.stdout[-800:]
        assert "Reconfigure credentials now?" not in proc.stdout
        assert "Press Enter to skip a field" not in proc.stdout
        assert _vault_path(tmp_path).read_text(encoding="utf-8") \
            == SENTINEL_VAULT


class TestBug6ValidClaudeCommands:
    def test_install_output_has_no_invalid_claude_subcommands(self, tmp_path):
        """THE BUG-6 symptom: the claude-agent completion output must never
        suggest `claude recon ...` / `claude hunt ...`."""
        env = _base_env(tmp_path)
        proc = _run_plain(["--agent", "claude", "--no-burp", "--yes"], env)
        assert proc.returncode == 0, proc.stdout[-800:]
        assert "claude recon" not in proc.stdout
        assert "claude hunt" not in proc.stdout
        # ...and must offer the valid entry points instead
        assert "/recon target.com" in proc.stdout
        assert "/hunt target.com" in proc.stdout
        assert "rhodawk recon target.com" in proc.stdout

    def test_no_invalid_claude_subcommands_in_active_lines(self):
        """Static sweep: no ACTIVE (non-comment) line of install.sh, README
        or docs may print `claude recon` / `claude hunt` again."""
        targets = [REPO / "install.sh", REPO / "README.md"]
        targets += sorted((REPO / "docs").glob("*.md")) \
            if (REPO / "docs").is_dir() else []
        offenders = []
        for f in targets:
            for i, ln in enumerate(f.read_text(encoding="utf-8")
                                   .splitlines(), 1):
                stripped = ln.strip()
                if stripped.startswith("#"):
                    continue
                if "claude recon" in stripped or "claude hunt" in stripped:
                    offenders.append(f"{f.name}:{i}: {stripped}")
        assert not offenders, f"invalid Claude CLI hints reintroduced: {offenders}"
