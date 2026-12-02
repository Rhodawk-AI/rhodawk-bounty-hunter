"""D8 (v2.2.1) regression — standalone `rhodawk validate` / `triage` runs
must persist their verdict to
$RHODAWK_HOME/findings/validate_history.jsonl (one JSON object per line),
so the README's "parsed and persisted in code" claim is 100% true for
standalone CLI runs — not only hunt auto-triage's gate_workings.md
worksheet. Uses a mocked LLM response; the offline UNKNOWN fail-closed
exit-1 path must persist too (BEFORE any exit)."""
import argparse
import json
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest  # noqa: E402

from rhodawk import engine  # noqa: E402


class _MockBrain:
    enabled = True

    def triage_finding(self, finding):
        # a realistic rendered verdict (note: embeds the DECISION banner,
        # which cmd_validate must de-duplicate before printing)
        return ("PASS: SUBMIT", "DECISION: PASS: SUBMIT\n"
                "Evidence is concrete, in scope, and reproducible.")


class _OfflineBrain:
    enabled = False

    def triage_finding(self, finding):
        return "UNKNOWN", "no LLM provider available"


def _read_rows(findings_dir):
    path = findings_dir / "validate_history.jsonl"
    assert path.is_file(), "verdict was not persisted"
    return [json.loads(line) for line
            in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_validate_verdict_persisted(monkeypatch, tmp_path):
    findings_dir = tmp_path / "findings"
    monkeypatch.setattr(engine, "FINDINGS", findings_dir)
    monkeypatch.setattr(engine, "_get_brain", lambda: _MockBrain())
    args = argparse.Namespace(
        finding="Reflected XSS in /search?q= on target.com",
        allow_unverified=False)
    engine.cmd_validate(args)
    rows = _read_rows(findings_dir)
    assert rows[-1]["decision"] == "PASS: SUBMIT"
    assert rows[-1]["source"] == "cli"
    assert rows[-1]["llm_enabled"] is True
    assert "Reflected XSS" in rows[-1]["finding_excerpt"]


def test_offline_unknown_verdict_persisted_before_fail_closed(
        monkeypatch, tmp_path):
    findings_dir = tmp_path / "findings"
    monkeypatch.setattr(engine, "FINDINGS", findings_dir)
    monkeypatch.setattr(engine, "_get_brain", lambda: _OfflineBrain())
    args = argparse.Namespace(finding="unverified finding",
                              allow_unverified=False)
    with pytest.raises(SystemExit) as ei:
        engine.cmd_validate(args)
    assert ei.value.code == 1, "offline UNKNOWN must still fail closed"
    rows = _read_rows(findings_dir)
    assert rows[-1]["decision"] == "UNKNOWN"
    assert rows[-1]["llm_enabled"] is False
    assert rows[-1]["allow_unverified"] is False


def test_triage_alias_persists(monkeypatch, tmp_path):
    findings_dir = tmp_path / "findings"
    monkeypatch.setattr(engine, "FINDINGS", findings_dir)
    monkeypatch.setattr(engine, "_get_brain", lambda: _MockBrain())
    args = argparse.Namespace(finding="IDOR on /api/v1/orders/1234",
                              allow_unverified=False)
    engine.cmd_triage(args)
    rows = _read_rows(findings_dir)
    assert rows[-1]["decision"] == "PASS: SUBMIT"
    assert "IDOR" in rows[-1]["finding_excerpt"]
