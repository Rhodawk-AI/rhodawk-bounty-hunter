#!/usr/bin/env python3
"""Hardened-fixture driver — asserts the internal benchmark fixture stays hardened.

The plan requires confirming live-vs-hardened BEFORE trusting the fixture as a
precision / true-negative benchmark target. `tests/benchmark/_hardened_fixture.py`
ships fully hardened (all 6 bug classes fixed), so it is our PRECISION /
true-negative target: the verifier must reject every probe against it. This
driver boots the fixture directly (no repo-root dependency — the retired
root-level demo app it used to launch is gone) and asserts exactly that, so a future
regression that re-introduces a bug into the fixture (or weakens a verifier
into a false positive) fails loudly.

Usage:
  python3 tests/benchmark/demo.py        # prints per-probe verdicts, exits non-zero on any FP
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _p in (_REPO, os.path.join(_REPO, "rhodawk")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools.validate_core import verify_finding_programmatic  # noqa: E402
from tests.benchmark import cases as bench_cases  # noqa: E402


def _wait(host, port, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.5)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def check_demo_hardened(host="127.0.0.1", port=8095) -> dict:
    # Boot the internal hardened fixture directly — self-contained stdlib
    # script, so no PYTHONPATH seeding and no launcher hop.
    env = {**os.environ, "BENCH_FIXTURE_HOST": host, "BENCH_FIXTURE_PORT": str(port)}
    proc = subprocess.Popen(
        [sys.executable, os.path.join(_REPO, "tests", "benchmark", "_hardened_fixture.py")],
        env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    out = {"false_positives": [], "rejected": []}
    try:
        if not _wait(host, port):
            raise RuntimeError("demo app failed to start")
        base = f"http://{host}:{port}"
        for case in bench_cases.precision_cases(base):
            res = verify_finding_programmatic(case["finding"], log_research=False)
            if res.get("status") == "validated_finding":
                out["false_positives"].append(case["name"])
            else:
                out["rejected"].append(case["name"])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    out["hardened"] = not out["false_positives"]
    return out


def main() -> int:
    out = check_demo_hardened()
    print("demo hardened:", out["hardened"])
    print("  rejected (expected):", ", ".join(out["rejected"]))
    if out["false_positives"]:
        print("  FALSE POSITIVES:", ", ".join(out["false_positives"]))
    return 0 if out["hardened"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
