"""QA Batch 8, Finding 5 regression — Phase 2.5 IP-literal self-resolution
(recon_engine.sh).

Day-0 (v2.3.4 walkthrough) defect: `rhodawk recon 127.0.0.1:3028 --fast`
fused `recon_truth.json` with counts `origins=0, ports=0` even though nmap
found the port. Root cause: Phase 2.5's resolution loop ran `dig` for EVERY
live host — an IP-literal host has no DNS answer, so its resolution row
carried an EMPTY ip column, and fusion's E9 joiner (correctly) refuses to
attribute nmap rows through an empty/ambiguous join. The loop now
self-resolves an IP literal (`host<TAB>host<TAB>` — the literal IS the
address) and only digs for real hostnames.

This test extracts the LIVE loop verbatim from recon_engine.sh and runs it
against a stubbed `dig` (logging argv, answering a fixed A record) —
nothing touches real DNS, nmap, or the network.
"""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"

BASH = shutil.which("bash") or "/bin/bash"

_LOOP_START = 'head -100 "$RECON_DIR/live/urls.txt" | while IFS= read -r live_url; do'


def extract_resolution_loop() -> str:
    """Extract Phase 2.5's resolution loop verbatim (bounded by the matching
    column-4 `done`)."""
    lines = ENGINE.read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(lines) if _LOOP_START in ln)
    out = [lines[start]]
    for ln in lines[start + 1:]:
        out.append(ln)
        if ln == "    done":
            break
    assert out[-1] == "    done", "resolution loop not brace/loop-terminated"
    return "\n".join(out) + "\n"


_DIG_STUB = r"""#!/bin/bash
printf '%s\n' "dig $*" >> "$DIG_LOG"
case "$*" in
    *CNAME*) exit 0 ;;            # no CNAME answer
    *) echo "203.0.113.50" ;;    # A-record answer
esac
"""


def _write_exec(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP
               | stat.S_IXOTH)


def run_loop(tmp_path: Path, urls: str, *, with_dig: bool) -> tuple:
    recon_dir = tmp_path / "recon" / "t"
    hosts_dir = recon_dir / "hosts"
    (recon_dir / "live").mkdir(parents=True, exist_ok=True)
    hosts_dir.mkdir(parents=True, exist_ok=True)
    (recon_dir / "live" / "urls.txt").write_text(urls, encoding="utf-8")

    stub_bin = tmp_path / "stub-bin"
    stub_bin.mkdir(exist_ok=True)
    dig_log = tmp_path / "dig.log"
    if with_dig:
        _write_exec(stub_bin / "dig", _DIG_STUB)

    harness = (
        f'RECON_DIR="{recon_dir}"\n'
        f'HOSTS_DIR="{hosts_dir}"\n'
        f'export DIG_LOG="{dig_log}"\n'
        + extract_resolution_loop()
    )
    harness_path = tmp_path / "harness.sh"
    harness_path.write_text(harness, encoding="utf-8")

    env_path = (f"{stub_bin}:/usr/bin:/bin") if with_dig \
        else "/usr/bin:/bin"
    proc = subprocess.run([BASH, str(harness_path)], capture_output=True,
                          text=True, timeout=60,
                          env={**os.environ, "PATH": env_path})
    resolution = (hosts_dir / "resolution.txt")
    lines = resolution.read_text(encoding="utf-8").splitlines() \
        if resolution.exists() else []
    dig_calls = dig_log.read_text(encoding="utf-8").splitlines() \
        if dig_log.exists() else []
    return proc, lines, dig_calls


class TestPhase25IpLiteralSelfResolution:
    def test_ip_literal_self_resolves_without_dig(self, tmp_path):
        """The IP literal becomes its own A record — and dig is never
        consulted for it."""
        proc, lines, dig_calls = run_loop(
            tmp_path, "https://127.0.0.1:3028\n", with_dig=True)
        assert proc.returncode == 0, proc.stderr
        assert lines == ["127.0.0.1\t127.0.0.1\t"]
        assert all("127.0.0.1" not in c for c in dig_calls), \
            "dig must be skipped for an IP literal"

    def test_hostname_still_uses_dig(self, tmp_path):
        """The self-resolution branch must not change hostname behavior:
        the hostname row carries the stub's A record."""
        proc, lines, dig_calls = run_loop(
            tmp_path, "https://lab.example.test\n", with_dig=True)
        assert proc.returncode == 0, proc.stderr
        assert lines == ["lab.example.test\t203.0.113.50\t"]
        assert len(dig_calls) == 2  # CNAME + A probes for the one hostname

    def test_mixed_run_self_resolves_and_digs(self, tmp_path):
        """A mixed live list (loopback + hostname) resolves both correctly
        in one pass."""
        proc, lines, dig_calls = run_loop(
            tmp_path, "https://127.0.0.1:3028\nhttps://lab.example.test\n",
            with_dig=True)
        assert proc.returncode == 0, proc.stderr
        assert lines == ["127.0.0.1\t127.0.0.1\t",
                         "lab.example.test\t203.0.113.50\t"]
        assert len(dig_calls) == 2

    def test_no_dig_binary_still_self_resolves_the_literal(self, tmp_path):
        """With NO dig on PATH, hostnames keep the empty-ip row (legacy
        behavior) but the IP literal STILL self-resolves — the fix must not
        depend on dig being installed."""
        proc, lines, dig_calls = run_loop(
            tmp_path, "https://127.0.0.1:3028\nhttps://lab.example.test\n",
            with_dig=False)
        assert proc.returncode == 0, proc.stderr
        assert dig_calls == []
        assert lines == ["127.0.0.1\t127.0.0.1\t",
                         "lab.example.test\t\t"]

    def test_engine_loop_contains_the_self_resolution_branch(self):
        """Guard against accidental regression of the source itself."""
        src = ENGINE.read_text(encoding="utf-8")
        assert "QA batch 8 (Finding 5)" in src
        assert re.search(
            r"grep -qE '\^\(\[0-9\]\{1,3\}\\\.\)\{3\}\[0-9\]\{1,3\}\$'",
            src), "the dotted-quad IP-literal probe must stay in the loop"
        assert 'ip="$host"' in src
