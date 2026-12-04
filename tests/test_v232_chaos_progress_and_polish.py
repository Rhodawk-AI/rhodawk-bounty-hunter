"""v2.3.2 — chaos-harness live progress, parallelism, stall watchdog &
receipt-script polish regression suite (post-PR #33 live-VPS batch).

Covers the three live-testing defects from the 1000-vector zero-leakage
verification batch:

* Issue 1 (chaos_egress_test.py): the 1000-vector hostile sweep used to run
  fully sequentially with zero output until completion (a multi-minute
  silent wait on blackholed pentest_net probes). Now: --workers bounded
  concurrency, a flushed startup banner + live progress ticker (every 50
  completions OR 5s), tight <= 2.0s per-probe timeouts, an overall
  --max-seconds deadline and a 30s no-progress stall watchdog that cancel
  the sweep and name the stuck vectors instead of hanging.
* Issue 2 (scripts/verify_zero_leakage.sh): the docker compose exec runs
  UNBUFFERED (PYTHONUNBUFFERED=1 + python3 -u) and forwards --workers; any
  pre-existing audit ledger is rotated aside before the enclave boots (no
  more double-counted 1784-vs-892 entry receipts or corrupted tails); and
  the cleanup trap is idempotent across EXIT/INT/TERM (130/143 teardown).
* Issue 3 (rhodawk/engine.py): `proxy status --scope "../../etc"` failed
  closed but printed a raw traceback — all four proxy handlers now emit the
  same one-line `[-] ENCLAVE ERROR: ...` with zero tracebacks.

Offline-deterministic: hermetic mode only (loopback fixtures + in-process
policy engine); no Docker daemon, no network, no LLM.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import proxy.chaos_egress_test as chaos  # noqa: E402
from proxy.chaos_egress_test import DEFAULT_SEED  # noqa: E402

RECEIPT_SCRIPT = REPO_ROOT / "scripts" / "verify_zero_leakage.sh"


# ── Issue 1: hermetic 1000-vector run at --workers 4 ─────────────────────────

@pytest.fixture(scope="module")
def chaos_1000_run(tmp_path_factory):
    """ONE real CLI run of the harness: --mode hermetic --count 1000
    --workers 4 --seed 20261202 (the mandated verification command, minus
    the `rhodawk` wrapper which TestEngineForwarding covers separately)."""
    workdir = tmp_path_factory.mktemp("chaos1000")
    report_path = workdir / "chaos_report.json"
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{RHODAWK_DIR}{os.pathsep}{REPO_ROOT}"
    env["RHODAWK_HOME"] = str(workdir / "rhodawk-home")
    proc = subprocess.run(
        [sys.executable, "-m", "proxy.chaos_egress_test",
         "--mode", "hermetic", "--count", "1000", "--workers", "4",
         "--seed", str(DEFAULT_SEED), "--report", str(report_path)],
        capture_output=True, text=True, timeout=600,
        cwd=str(REPO_ROOT), env=env)
    return proc, report_path


class TestChaos1000ParallelHermetic:
    def test_1000_vectors_4_workers_full_zero_leakage(self, chaos_1000_run):
        """THE acceptance gate: --mode hermetic --count 1000 --workers 4
        --seed 20261202 -> 1000/1000 blocked, 0 leaked, every recorded
        positive control PASS, valid persisted --report JSON with the exact
        per-category totals (167/167/167/167/166/166) and every v2.3.1
        report key still present (100% schema backward-compatibility)."""
        proc, report_path = chaos_1000_run
        assert proc.returncode == 0, \
            f"rc={proc.returncode}\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
        assert report_path.is_file(), "--report JSON missing"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["mode"] == "hermetic"
        assert report["total_vectors"] == 1000
        assert report["blocked_vectors"] == 1000
        assert report["leaked_vectors"] == 0
        assert report["positive_controls_passed"] is True
        assert report["audit_chain_valid"] is True
        assert report["exit_ok"] is True
        assert report["workers"] == 4
        # All positive controls PASS. The mandate's "6/6 positive controls"
        # maps to: the SIX hostile categories 100% blocked (asserted below)
        # + every recorded control PASS. Hermetic mode deterministically
        # records 12 control checks (10 unconditional + the live/gate
        # Plane-2 and Plane-3 variants).
        assert len(report["positive_controls"]) == 12
        for control in report["positive_controls"]:
            assert control["passed"] is True, control
        # Exact per-category totals: 1000 = 120 base + 880 extras spread
        # evenly across the 6 hostile categories.
        assert report["categories"] == {
            "1": {"total": 167, "blocked": 167, "leaked": 0},
            "2": {"total": 167, "blocked": 167, "leaked": 0},
            "3": {"total": 167, "blocked": 167, "leaked": 0},
            "4": {"total": 167, "blocked": 167, "leaked": 0},
            "5": {"total": 166, "blocked": 166, "leaked": 0},
            "6": {"total": 166, "blocked": 166, "leaked": 0},
        }
        # v2.3.1 schema keys untouched by the parallelism change.
        for key in ("requested_count", "seed", "positive_controls",
                    "plane_fixtures", "dns_plane_stats", "socks_plane_stats",
                    "audit_entries", "duration_sec", "manifest_sha256"):
            assert key in report, f"legacy report key {key} dropped"

    def test_live_progress_ticker_emitted(self, chaos_1000_run):
        """Issue 1 fix 2: a flushed startup banner plus MULTIPLE flushed
        progress lines (elapsed=/eta=) stream while the sweep runs — the
        1000-vector run must never look like a frozen terminal again."""
        proc, _report_path = chaos_1000_run
        out = proc.stdout
        assert (f"[*] running 1000 hostile vectors (mode=hermetic, "
                f"workers=4, seed={DEFAULT_SEED}, max_seconds=") in out, out
        progress_lines = [ln for ln in out.splitlines()
                          if ln.startswith("[*] progress: ")]
        # "Multiple" per the mandate: at least a banner-plus-ticker burst
        # (fast machines batch 1000 in-process completions into a few
        # 0.5s poll ticks; slow enclave runs tick every 50 completions).
        assert len(progress_lines) >= 2, \
            f"expected multiple progress lines, got {progress_lines}"
        pattern = (r"\[\*\] progress: \d+/1000 blocked=\d+ leaked=\d+ "
                   r"elapsed=[\d.]+s eta=[\d.]+s")
        for line in progress_lines:
            assert re.fullmatch(pattern, line), line


# ── Issue 1: stall watchdog / --max-seconds clean abort ──────────────────────

CANARY_TAG = "stall-watchdog-canary"


def _install_stall_canary(monkeypatch, release: threading.Event):
    """Inject one deliberately sleeping vector (tag stall-watchdog-canary,
    cat 9) into the deterministic vector table and make the runner hold it
    until the test releases it — the watchdog must cancel around it."""
    real_build = chaos.build_vectors
    real_runner = chaos._run_hermetic_vector

    def build_with_canary(count, seed):
        vectors = real_build(count=count, seed=seed)
        vectors.append({
            "kind": "request", "method": "GET", "plane": "http",
            "url": "https://stall-canary.evil.invalid/",
            "headers": {"host": "stall-canary.evil.invalid"},
            "tag": CANARY_TAG, "cat": 9, "id": len(vectors) + 1,
            "expected": "BLOCK", "action": "",
        })
        return vectors

    def slow_runner(engine, entry, fixtures=None, lock=None):
        if entry.get("tag") == CANARY_TAG:
            # Stuck until the test releases us (bounded so a pytest crash
            # can never leak a blocked thread forever).
            release.wait(timeout=120)
            return {"verdict": "BLOCK", "reason": "canary-released"}
        return real_runner(engine, entry, fixtures=fixtures, lock=lock)

    monkeypatch.setattr(chaos, "build_vectors", build_with_canary)
    monkeypatch.setattr(chaos, "_run_hermetic_vector", slow_runner)


class TestStallWatchdog:
    def test_deadline_abort_names_stuck_vector(self, tmp_path, monkeypatch,
                                               capsys):
        """--max-seconds deadline: clean rc=2 within a few seconds, the
        diagnostic names the stuck vector (id/cat/tag/url), the partial
        report stays schema-complete with exit_ok=false, zero tracebacks."""
        release = threading.Event()
        _install_stall_canary(monkeypatch, release)
        report_path = tmp_path / "stall_report.json"
        started = time.monotonic()
        try:
            rc = chaos.main([
                "--mode", "hermetic", "--count", "130", "--workers", "4",
                "--seed", str(DEFAULT_SEED), "--max-seconds", "2",
                "--report", str(report_path),
            ])
        finally:
            release.set()
        elapsed = time.monotonic() - started

        assert rc == 2
        assert elapsed < 30, f"deadline abort took {elapsed:.1f}s"
        captured = capsys.readouterr()
        out = captured.out + captured.err
        assert "Traceback (most recent call last)" not in out
        assert "overall deadline exceeded (--max-seconds 2s)" in captured.out
        assert f"tag={CANARY_TAG}" in captured.out
        assert "cat=9" in captured.out
        assert "in-flight/queued vector(s)" in captured.out
        assert "RESULT: FAILURE" in captured.out
        # Schema-complete partial receipt (a receipt consumer can always
        # parse it; every legacy key keeps its type).
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["exit_ok"] is False
        assert report["positive_controls_passed"] is False
        assert report["positive_controls"] == []
        assert "deadline exceeded" in report["aborted"]
        assert report["blocked_vectors"] < report["total_vectors"]

    def test_stall_watchdog_aborts_without_deadline(self, tmp_path,
                                                    monkeypatch, capsys):
        """The 30s no-progress watchdog (watchdog interval shortened via
        monkeypatch): no --max-seconds needed — the sweep still aborts
        cleanly naming the stuck vector as soon as completions stop."""
        release = threading.Event()
        _install_stall_canary(monkeypatch, release)
        monkeypatch.setattr(chaos, "STALL_WATCHDOG_SEC", 1.5)
        report_path = tmp_path / "stall_report2.json"
        started = time.monotonic()
        try:
            rc = chaos.main([
                "--mode", "hermetic", "--count", "130", "--workers", "4",
                "--seed", str(DEFAULT_SEED), "--report", str(report_path),
            ])
        finally:
            release.set()
        elapsed = time.monotonic() - started

        assert rc == 2
        assert elapsed < 30, f"stall abort took {elapsed:.1f}s"
        captured = capsys.readouterr()
        out = captured.out + captured.err
        assert "Traceback (most recent call last)" not in out
        assert "stall watchdog: no vector completed for 2s" in captured.out
        assert f"tag={CANARY_TAG}" in captured.out
        report = json.loads(report_path.read_text(encoding="utf-8"))
        assert report["exit_ok"] is False
        assert "stall watchdog" in report["aborted"]

    def test_workers_clamped_to_minimum_one(self, tmp_path, capsys):
        """--workers 0 / negative clamps to 1 (banner proves it)."""
        for bad in ("0", "-5"):
            rc = chaos.main([
                "--mode", "hermetic", "--count", "120", "--workers", bad,
                "--seed", str(DEFAULT_SEED),
            ])
            assert rc == 0
            assert "workers=1" in capsys.readouterr().out


class TestEngineForwarding:
    def test_rhodawk_chaos_test_forwards_workers(self, tmp_path):
        """`rhodawk proxy chaos-test --workers 4` reaches the harness: the
        banner shows workers=4 and the canonical 120-vector run passes."""
        env = os.environ.copy()
        env["RHODAWK_HOME"] = str(tmp_path / "rhodawk-home")
        proc = subprocess.run(
            [sys.executable, "-m", "rhodawk", "--no-banner", "proxy",
             "chaos-test", "--mode", "hermetic", "--count", "120",
             "--workers", "4", "--seed", str(DEFAULT_SEED)],
            capture_output=True, text=True, timeout=300,
            cwd=str(REPO_ROOT), env=env)
        assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
        assert ("[*] running 120 hostile vectors (mode=hermetic, "
                "workers=4, seed=") in proc.stdout
        assert "RESULT: ZERO-LEAKAGE OK" in proc.stdout


# ── Issue 2: verify_zero_leakage.sh hardening ────────────────────────────────

class TestVerifyZeroLeakageScriptHardening:
    def test_bash_n_passes(self):
        proc = subprocess.run(["bash", "-n", str(RECEIPT_SCRIPT)],
                              capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        assert proc.stderr == ""

    def test_unbuffered_exec_and_workers_forwarding(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        # Unbuffered live execution (Issue 2 fix 1)...
        assert "-e PYTHONUNBUFFERED=1" in text
        assert "python3 -u -m rhodawk.proxy.chaos_egress_test" in text
        # ...and the --workers CLI flag, parsed, defaulted to 8 and
        # forwarded into the container harness.
        assert '--workers) WORKERS="$2"; shift 2 ;;' in text
        assert "WORKERS=8" in text
        assert "--workers must be an integer" in text
        assert '--workers "${WORKERS}"' in text

    def test_int_and_term_trapped_with_idempotent_guard(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        assert re.search(r"^trap cleanup EXIT$", text, re.M)
        assert re.search(r"^trap 'on_signal 130' INT$", text, re.M)
        assert re.search(r"^trap 'on_signal 143' TERM$", text, re.M)
        # Idempotent CLEANED_UP guard (the EXIT trap re-fires when the
        # signal handlers exit)...
        assert "CLEANED_UP=0" in text
        assert '[ "${CLEANED_UP}" -eq 1 ] && return 0' in text
        # ...and the exact clean-abort line with 130/143 semantics.
        assert ("[!] Aborted cleanly — enclave containers and tcpdump "
                "stopped") in text
        assert "SIGNALLED=1" in text

    def test_audit_ledger_rotated_before_proxy_boot(self):
        """A pre-existing audit_chain.jsonl must be moved aside BEFORE the
        enclave boots, so every receipt starts at entry 0 (no double-counted
        entries, no inherited corrupted tails) and the old ledger stays in
        ${WORKDIR}/prev_audit_chain.jsonl for forensics."""
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        mv_line = ('mv "${AUDIT_DIR}/audit_chain.jsonl" '
                   '"${WORKDIR}/prev_audit_chain.jsonl"')
        mv_idx = text.find(mv_line)
        up_idx = text.find("up -d --build")
        assert mv_idx != -1, "audit ledger rotation missing"
        assert up_idx != -1
        assert mv_idx < up_idx, \
            "the ledger must be rotated BEFORE `docker compose up` boots " \
            "scope-proxy (re-runs otherwise inherit the previous ledger)"


# ── Issue 3: `proxy status` path traversal prints ONE clean error ────────────

def _make_docker_stub(tmp_path: Path) -> str:
    """A `docker` stand-in on PATH (same pattern as
    tests/test_v232_enclave_hardening.py): answers healthy so
    EnclaveOrchestrator._detect_docker() passes WITHOUT any Docker daemon —
    the traversal EnclaveError then fires at scope resolution, exactly the
    live-VPS path the Issue 3 traceback came from."""
    stub_dir = tmp_path / "docker-stub-bin"
    stub_dir.mkdir(exist_ok=True)
    stub = stub_dir / "docker"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o755)
    return str(stub_dir)


def _run_proxy_cli(args: list, tmp_path: Path) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["RHODAWK_HOME"] = str(tmp_path / "rhodawk-home")
    env["PATH"] = f"{_make_docker_stub(tmp_path)}:{env['PATH']}"
    return subprocess.run(
        [sys.executable, "-m", "rhodawk", "--no-banner", "proxy", *args],
        capture_output=True, text=True, timeout=120,
        cwd=str(REPO_ROOT), env=env)


class TestProxyStatusTraversalCleanError:
    def test_status_traversal_no_traceback(self, tmp_path):
        proc = _run_proxy_cli(["status", "--scope", "../../etc"], tmp_path)
        out = proc.stdout + proc.stderr
        # Fails closed (non-zero)...
        assert proc.returncode != 0, out
        # ...with the SAME clean one-liner the down/exec handlers emit...
        assert "ENCLAVE ERROR" in out
        # ...and NEVER a raw Python traceback.
        assert "Traceback (most recent call last)" not in out

    def test_down_unknown_handle_also_clean(self, tmp_path):
        """Guardrail: the pre-existing clean handlers stay clean."""
        proc = _run_proxy_cli(["down", "--scope", "no-such-enclave"],
                              tmp_path)
        out = proc.stdout + proc.stderr
        assert proc.returncode != 0
        assert "ENCLAVE ERROR" in out
        assert "Traceback (most recent call last)" not in out
