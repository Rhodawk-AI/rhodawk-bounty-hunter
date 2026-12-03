"""v2.3.2 runtime-hardening regression suite (live-VPS E2E batch 1).

Covers the four process-lifecycle defects found during the live VPS run:

* orphaned host-mode ``mitmdump`` PEP processes (``addon.run_local_proxy``
  used a bare ``subprocess.call`` — SIGTERM to the wrapper left the
  mitmdump grandchild running forever);
* ``engine._run_shell``'s unbounded silent-child hang (the wall-clock
  timeout only started after EOF) and wrapper-only kill on timeout;
* ``cmd_doctor``'s ThreadPoolExecutor ``with``-block probe that joined the
  120s HTTP request after ``fut.result(timeout=4)`` had given up.

All tests are hermetic: the PEP child is a fake ``mitmdump`` shell stub,
never a real proxy; no network I/O; no mitmproxy import required.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO / "rhodawk"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))
if str(RHODAWK_DIR / "tools") not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR / "tools"))


# ─────────────────────────────────────────────────────────────────────
# run_local_proxy — SIGTERM to the wrapper tears down the mitmdump group
# ─────────────────────────────────────────────────────────────────────

def _make_fake_mitmdump(tmp_path: Path) -> Path:
    """A mitmdump stand-in: records its pid, sleeps until TERM/INT."""
    fake = tmp_path / "bin" / "mitmdump"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(
        "#!/bin/sh\n"
        f"echo $$ > '{tmp_path / 'mitm.pid'}'\n"
        "trap 'exit 0' TERM INT\n"
        "while :; do sleep 0.2; done\n",
        encoding="utf-8")
    fake.chmod(0o755)
    return fake


def _make_pep_runner(tmp_path: Path) -> Path:
    """A subprocess driver that calls run_local_proxy in its MAIN thread
    (signal.signal is main-thread-only) against the fake mitmdump."""
    runner = tmp_path / "pep_runner.py"
    runner.write_text(textwrap.dedent(f"""
        import sys
        from pathlib import Path
        sys.path.insert(0, {str(REPO)!r})
        from rhodawk.proxy import addon
        from rhodawk.proxy.config import ProxyConfig

        addon.resolve_mitmdump = lambda: {str(tmp_path / 'bin' / 'mitmdump')!r}
        config = ProxyConfig(manifest_path=Path({str(tmp_path / 'manifest.json')!r}))
        rc = addon.run_local_proxy(config)
        print("PEP_RC", rc, flush=True)
    """), encoding="utf-8")
    return runner


def test_run_local_proxy_sigterm_kills_mitmdump_group(tmp_path):
    """THE orphan contract: SIGTERM to `rhodawk proxy start` (here: the
    runner) must leave ZERO surviving mitmdump processes. The old
    subprocess.call implementation leaked one `mitmdump -s .../addon.py`
    per verify-script run."""
    fake = _make_fake_mitmdump(tmp_path)
    runner = _make_pep_runner(tmp_path)
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")

    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
           "RHODAWK_HOME": str(tmp_path / "rhodawk-home"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen(
        [sys.executable, str(runner)], cwd=str(REPO), env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    # Wait for the fake mitmdump to report its pid (i.e. it is running).
    pid_file = tmp_path / "mitm.pid"
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if pid_file.is_file():
            break
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    assert pid_file.is_file(), (
        f"fake mitmdump never started — runner stderr:\n{proc.stderr.read()!r}")
    fake_pid = int(pid_file.read_text().strip())

    # SIGTERM the wrapper — exactly what scripts/verify_*.sh cleanup does.
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=20)

    # The mitmdump grandchild must be gone (bounded re-check loop).
    for _ in range(20):
        try:
            os.kill(fake_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.2)
    else:
        pytest.fail(f"mitmdump pid {fake_pid} SURVIVED the wrapper SIGTERM")

    assert proc.returncode == 0, proc.stdout.read()


# ─────────────────────────────────────────────────────────────────────
# _run_shell — wall-clock timeout + whole-process-group cleanup
# ─────────────────────────────────────────────────────────────────────

def test_run_shell_silent_child_hits_wall_clock_timeout(capsys):
    """A child that produces NO output must still be bounded by `timeout`:
    the old `for line in proc.stdout` blocked forever before
    proc.wait(timeout=...) ever ran."""
    import engine

    start = time.monotonic()
    ok, out = engine._run_shell(
        ["bash", "-c", "exec sleep 30"], timeout=1)
    elapsed = time.monotonic() - start

    assert ok is False
    assert "timed out" in out
    assert elapsed < 15, f"_run_shell returned after {elapsed:.1f}s (unbounded)"


def test_run_shell_timeout_kills_grandchildren():
    """The timeout path must kill the WHOLE process group: the bash wrapper
    AND the sleeping tool grandchild that inherited its stdout pipe."""
    import engine

    marker = "sleep 987654321"
    ok, out = engine._run_shell(
        ["bash", "-c", f"{marker} & wait"], timeout=1)

    assert ok is False and "timed out" in out
    probe = subprocess.run(["pgrep", "-f", marker],
                           capture_output=True, text=True)
    assert probe.returncode != 0, \
        f"grandchild survived the timeout kill: {probe.stdout!r}"


def test_run_shell_success_path_unaffected(tmp_path):
    """No behavior change for healthy children: live output captured, rc
    respected."""
    import engine

    script = tmp_path / "ok.sh"
    script.write_text("echo line-one; echo line-two; exit 0\n", encoding="utf-8")
    ok, out = engine._run_shell(["bash", str(script)], timeout=10)
    assert ok is True
    assert "line-one" in out and "line-two" in out


# ─────────────────────────────────────────────────────────────────────
# _doctor_llm_probe — bounded even against a 60s-sleeping provider
# ─────────────────────────────────────────────────────────────────────

class _SlowChatClient:
    """Simulates an unreachable-but-hanging provider (120s HTTP timeout)."""

    def chat(self, *a, **k):  # noqa: D102 — probe stub
        time.sleep(60)
        return "READY"


class _FastChatClient:
    def chat(self, *a, **k):
        return "  ready \n"


def test_doctor_llm_probe_returns_within_timeout():
    """The <5s doctor contract: a hung client.chat must NOT extend the
    probe past `timeout` (the old executor `with`-block waited for it)."""
    import engine

    start = time.monotonic()
    reply = engine._doctor_llm_probe(_SlowChatClient(), timeout=2)
    elapsed = time.monotonic() - start

    assert reply == ""
    assert elapsed < 10, f"probe blocked {elapsed:.1f}s on the hung client"


def test_doctor_llm_probe_positive_reply():
    import engine
    assert "READY" in engine._doctor_llm_probe(_FastChatClient(), timeout=2)


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_run_local_proxy_forwards_signal_to_child(tmp_path, sig):
    """Both stop signals reach the PEP process group (the wrapper's own
    handlers are replaced by the forwarder, then restored)."""
    fake = _make_fake_mitmdump(tmp_path)
    runner = _make_pep_runner(tmp_path)
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
           "RHODAWK_HOME": str(tmp_path / "rhodawk-home"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen([sys.executable, str(runner)], cwd=str(REPO),
                            env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    pid_file = tmp_path / "mitm.pid"
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not pid_file.is_file():
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    assert pid_file.is_file()
    fake_pid = int(pid_file.read_text().strip())
    proc.send_signal(sig)
    proc.wait(timeout=20)
    for _ in range(20):
        try:
            os.kill(fake_pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.2)
    else:
        pytest.fail(f"mitmdump pid {fake_pid} survived {sig!r}")
