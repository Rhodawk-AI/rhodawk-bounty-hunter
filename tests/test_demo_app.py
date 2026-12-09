"""BUG-3 (v2.3.4 QA batch 1) regression tests — demo/app.py startup UX.

QA symptoms on a port already in use:

1. `Serving on http://127.0.0.1:8080 (Ctrl+C to stop)` was printed BEFORE
   `ThreadingHTTPServer((HOST, PORT), DemoHandler)` bound the socket, so the
   app lied about serving and then crashed with a raw unhandled
   `OSError: [Errno 98] Address already in use` traceback.
2. The module docstring said `DEMO_HOST=0.0.0.0` while the code actually
   reads `APP_HOST` / `APP_PORT` (demo/README.md documents the latter).

Fixed contract: bind first; on EADDRINUSE print one actionable stderr hint
(`APP_PORT=<free-port> python3 demo/app.py`) and exit 1; "Serving on" only
after a successful bind. Nothing about the intentionally-vulnerable routes
(the tutorial target itself) changes.
"""

import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
APP = REPO / "demo" / "app.py"


def _busy_port() -> int:
    """Open a LISTENING socket and return its port (kept open for the
    lifetime of the calling test via the returned socket object)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s, int(s.getsockname()[1])


class TestDemoAppBusyPort:
    def test_busy_port_exits_1_without_serving_line(self):
        """THE BUG-3 symptom: on EADDRINUSE the app must exit 1, print no
        'Serving on' line, and print an actionable stderr hint instead of a
        raw OSError traceback."""
        sock, port = _busy_port()
        try:
            proc = subprocess.run(
                [sys.executable, str(APP)],
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "APP_PORT": str(port)},
                cwd=REPO,
            )
        finally:
            sock.close()
        assert proc.returncode == 1, f"exit {proc.returncode}: {proc.stderr}"
        assert "Serving on" not in proc.stdout
        assert "Traceback" not in proc.stderr
        assert "already in use" in proc.stderr
        assert f"APP_PORT=" in proc.stderr
        assert "python3 demo/app.py" in proc.stderr

    def test_busy_port_hint_suggests_a_reachable_free_port(self):
        """The suggested APP_PORT in the hint must itself be free (the hint
        probes the kernel for an ephemeral port)."""
        sock, port = _busy_port()
        try:
            proc = subprocess.run(
                [sys.executable, str(APP)],
                capture_output=True, text=True, timeout=30,
                env={**os.environ, "APP_PORT": str(port)},
                cwd=REPO,
            )
        finally:
            sock.close()
        import re
        match = re.search(r"APP_PORT=(\d+)", proc.stderr)
        assert match, proc.stderr
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # the suggested port must be bindable right now (free)
            probe.bind(("127.0.0.1", int(match.group(1))))
        finally:
            probe.close()


class TestDemoAppFreePort:
    def test_free_port_binds_then_announces_and_serves(self):
        """Happy path: bind succeeds → 'Serving on' printed → HTTP GET /
        answers 200 from the intentionally-vulnerable lab."""
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        free = int(probe.getsockname()[1])
        probe.close()  # release so the app can bind it
        proc = subprocess.Popen(
            [sys.executable, str(APP)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "APP_PORT": str(free), "PYTHONUNBUFFERED": "1"},
            cwd=REPO,
        )
        try:
            deadline = time.monotonic() + 20
            announced = False
            while time.monotonic() < deadline:
                line = proc.stdout.readline()
                if "Serving on" in line:
                    announced = True
                    break
                if proc.poll() is not None:
                    break
            assert announced, "app did not announce 'Serving on'"
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{free}/", timeout=10) as resp:
                assert resp.status == 200
                body = resp.read().decode("utf-8", "replace")
            assert "demo-lab" in body.lower()
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            proc.stdout.close()
            proc.stderr.close()


class TestDemoAppDocstringEnvVars:
    def test_docstring_documents_app_host_not_demo_host(self):
        """Line-10 env mismatch: the docstring must reference the env vars
        the code actually reads (APP_HOST / APP_PORT) — no stale DEMO_HOST."""
        src = APP.read_text(encoding="utf-8")
        assert "DEMO_HOST" not in src, "stale DEMO_HOST docstring reference"
        assert 'os.environ.get("APP_HOST"' in src
        assert 'os.environ.get("APP_PORT"' in src
        assert "APP_HOST=0.0.0.0" in src

    def test_demo_readme_still_matches_code_env_vars(self):
        """demo/README.md's env table must stay in sync with app.py."""
        readme = (REPO / "demo" / "README.md").read_text(encoding="utf-8")
        assert "`APP_HOST`" in readme
        assert "`APP_PORT`" in readme
        assert "DEMO_HOST" not in readme
