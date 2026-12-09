"""BUG-2 (v2.3.4 QA batch 1) regression tests — /tmp hygiene.

QA symptom: running the full pytest suite filled /tmp until
`OSError: [Errno 28] No space left on device`, and the suite was killed by
an external 590s timeout. Profiling per test file showed no single hanging
test — the dominant cause was repeated, NEVER-CLEANED writes into
hardcoded /tmp paths across the suite:

- tests/test_qa_batches_shell_prompts.py ran install.sh with
  HOME=/tmp/rh-qa-install-home (a full install ≈126MB left behind on
  every run);
- tests/test_hook_curl_scope.py + tests/test_security_audit_hardening.py
  pointed RHODAWK_HOME at fixed /tmp paths (shared across runs →
  cross-run state + leak);
- rhodawk/proxy/chaos_egress_test.py leaked its
  tempfile.mkdtemp("rhodawk-chaos-*") scratch dirs on every run (pytest
  AND `proxy chaos-test`), dozens of dirs accumulating across runs.

Contract fixed here: chaos scratch dirs are tracked and removed at
process exit; no test drives a subprocess HOME/RHODAWK_HOME into a fixed
/tmp path anymore (pytest tmp_path / per-call TemporaryDirectory only).
"""

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CHAOS = REPO / "rhodawk" / "proxy" / "chaos_egress_test.py"


class TestChaosScratchDirsTracked:
    def test_tracked_mkdtemp_creates_and_cleanup_removes(self):
        """Functional contract: _mkdtemp_tracked registers the dir and
        _cleanup_chaos_tmp_dirs() really removes it."""
        # import inside the test — the module bootstraps sys.path on import
        if str(CHAOS.parent) not in sys.path:
            sys.path.insert(0, str(CHAOS.parent))
        try:
            import chaos_egress_test as cet
        except ImportError:
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "chaos_egress_test_regr", CHAOS)
            cet = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cet)
        d = cet._mkdtemp_tracked("rhodawk-chaos-regr-")
        assert Path(d).is_dir()
        cet._cleanup_chaos_tmp_dirs()
        assert not Path(d).exists()

    def test_no_untracked_mkdtemp_in_chaos_module(self):
        """Every tempfile.mkdtemp call with a LITERAL prefix must go through
        _mkdtemp_tracked — the tracked helper passes a variable prefix, so
        any literal-prefix call is a fresh bare (leaking) call."""
        src = CHAOS.read_text(encoding="utf-8")
        bare = [ln for ln in src.splitlines()
                if "tempfile.mkdtemp(" in ln and 'prefix="' in ln
                and not ln.strip().startswith("#")]
        assert not bare, f"untracked mkdtemp call(s) re-open BUG-2: {bare}"

    def test_atexit_cleanup_registered(self):
        src = CHAOS.read_text(encoding="utf-8")
        assert "atexit.register(_cleanup_chaos_tmp_dirs)" in src


class TestNoHardcodedTmpHomesInTests:
    def test_no_test_pins_home_or_rhodawk_home_to_fixed_tmp(self):
        """The suite must drive subprocess HOME / RHODAWK_HOME through
        pytest tmp_path / TemporaryDirectory — never a fixed /tmp path
        (the rh-qa-install-home leak pattern: shared across runs, never
        cleaned, eventually ENOSPC in small containers)."""
        offenders = []
        for tf in sorted((REPO / "tests").glob("test_*.py")):
            for i, ln in enumerate(tf.read_text(encoding="utf-8")
                                   .splitlines(), 1):
                if re.search(r'"(HOME|RHODAWK_HOME)":\s*"/tmp/', ln):
                    offenders.append(f"{tf.name}:{i}: {ln.strip()}")
        assert not offenders, \
            f"fixed /tmp HOME leak pattern reintroduced: {offenders}"

    def test_qa_batches_helper_requires_home_argument(self):
        """The PTY install.sh harness must take its HOME from the caller
        (pytest tmp_path) — no default that can silently leak again."""
        src = (REPO / "tests" / "test_qa_batches_shell_prompts.py") \
            .read_text(encoding="utf-8")
        assert "def _run_with_pty_stdin(cmd, cwd, home, timeout=90):" in src
        active = [ln for ln in src.splitlines()
                  if "rh-qa-install-home" in ln
                  and not ln.strip().startswith("#")]
        assert not active, \
            f"hardcoded leak path back in active code: {active}"
