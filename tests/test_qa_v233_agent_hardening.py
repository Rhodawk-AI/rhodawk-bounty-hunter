"""v2.3.3 QA — B-7 / B-8 / B-9 regressions.

B-7: `rhodawk-agent --bump <dir> <msg>` must reject EMPTY or nonexistent
session directories with a non-zero exit (an empty arg used to slip past the
is_dir check as "." and drop agent_bump.txt into the CWD).
B-8: bare bracketless IPv6 URLs (http://fd00:ec2::254/) are SSRF-blocked at
hop-0 like their bracketed form.
B-9: `from rhodawk import agent` imports as a plain Python module (the flat
`from tools.*` imports failed without the package dir on sys.path).
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
for _p in (str(RHODAWK_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


class TestB7BumpValidation:
    def _run_bump(self, tmp_path, session_dir):
        child = (
            "import sys\n"
            f"sys.path.insert(0, {str(RHODAWK_DIR)!r})\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
            "import agent\n"
            f"sys.argv = ['rhodawk-agent', '--bump', {session_dir!r}, 'msg']\n"
            "try:\n"
            "    agent.main()\n"
            "except SystemExit as e:\n"
            "    print('RC', e.code)\n"
        )
        return subprocess.run(
            [sys.executable, "-I", "-c", child], capture_output=True,
            text=True, timeout=120, cwd=str(tmp_path),
            env={**os.environ, "RHODAWK_HOME": str(tmp_path)})

    def test_empty_session_dir_rejected(self, tmp_path):
        proc = self._run_bump(tmp_path, "")
        assert "RC 2" in proc.stdout
        assert "Empty session directory" in proc.stdout
        assert not (tmp_path / "agent_bump.txt").exists()

    def test_nonexistent_session_dir_rejected(self, tmp_path):
        proc = self._run_bump(tmp_path, str(tmp_path / "no_such_dir_99"))
        assert "RC 2" in proc.stdout
        assert not (tmp_path / "agent_bump.txt").exists()


class TestB8BareIPv6Blocked:
    def test_bare_ipv6_blocked_hop0(self):
        sys.path.insert(0, str(RHODAWK_DIR))
        from tools.safe_http import initial_host_blocked
        assert initial_host_blocked("http://fd00:ec2::254/") is True
        assert initial_host_blocked("http://[fd00:ec2::254]/") is True
        assert initial_host_blocked("http://fe80::1/") is True
        assert initial_host_blocked("http://example.com/") is False
        assert initial_host_blocked("http://169.254.169.254/") is True


class TestB9PlainImport:
    def test_from_rhodawk_import_agent(self, tmp_path):
        """`from rhodawk import agent` must import withOUT the package dir
        on sys.path (the flat `from tools.*` imports raised
        ModuleNotFoundError: No module named 'tools')."""
        child = (
            "import sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"  # repo root ONLY
            "from rhodawk import agent\n"
            "print('AGENT-IMPORT-OK')\n"
        )
        proc = subprocess.run([sys.executable, "-I", "-c", child],
                              capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stderr[-1500:]
        assert "AGENT-IMPORT-OK" in proc.stdout
