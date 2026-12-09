"""BUG-4 (v2.3.4 QA batch 1) regression tests — `rhodawk status` findings
counting and byte-odd artifact tolerance.

QA symptoms with two target directories under $RHODAWK_HOME/findings/:

- One dir with NO summary.txt (artifacts in findings.json / findings.jsonl)
  and one dir whose summary.txt lacks `TOTAL FINDINGS: <n>`:
  `rhodawk status` printed `Findings: 2 target(s)` but listed only 1 bullet
  with `? findings` — dirs without a parseable summary were silently
  skipped in the listing loop, so the count and the list disagreed.
- `live.open()` (recon branch) and `summary.read_text()` omitted
  `encoding="utf-8", errors="replace"`, so a stray non-UTF8 byte in a
  scanner artifact crashed the whole command with UnicodeDecodeError
  (subdomains/all.txt already had the guard — v2.3.2 fix 17).

Fixed contract: every target dir is listed; the count resolves
summary.txt → findings.json → findings.jsonl → 0; all reads are
utf-8/replace; non-directory strays are filtered out.
"""

import argparse
import importlib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

engine = importlib.import_module("engine")


def _patch_status_dirs(monkeypatch, tmp_path):
    recon = tmp_path / "recon"
    findings = tmp_path / "findings"
    reports = tmp_path / "reports"
    for d in (recon, findings, reports):
        d.mkdir()
    monkeypatch.setattr(engine, "RECON", recon)
    monkeypatch.setattr(engine, "FINDINGS", findings)
    monkeypatch.setattr(engine, "REPORTS", reports)
    monkeypatch.setattr(engine, "DATA_HOME", tmp_path)
    return findings


def _run_status(capsys):
    import re
    engine.cmd_status(argparse.Namespace())
    out = capsys.readouterr().out
    # strip ANSI color codes so assertions match the visible text
    return re.sub(r"\x1b\[[0-9;]*m", "", out)


class TestFindingsListingMatchesCount:
    def test_two_targets_without_summary_txt_both_listed(self, monkeypatch,
                                                         capsys, tmp_path):
        """THE BUG-4 symptom: 2 target dirs, no summary.txt anywhere —
        both must be listed (count 2 == 2 bullets), each with a clean
        integer count, and no '? findings'."""
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        a = findings / "target-a.com"
        b = findings / "target-b.com"
        a.mkdir()
        b.mkdir()
        # target-a keeps its artifacts in findings.json (list form)
        (a / "findings.json").write_text('[{"id": 1}, {"id": 2}]',
                                         encoding="utf-8")
        out = _run_status(capsys)
        assert "Findings: 2 target(s)" in out
        assert "target-a.com" in out
        assert "target-b.com" in out
        assert "? findings" not in out

    def test_summary_without_total_line_still_listed_with_fallback_count(
            self, monkeypatch, capsys, tmp_path):
        """summary.txt present but no TOTAL FINDINGS line → fall back to
        findings.jsonl line count; the target must NOT vanish from the list."""
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "target-c.com"
        t.mkdir()
        (t / "summary.txt").write_text("Hunt done. Nothing parseable.\n",
                                       encoding="utf-8")
        (t / "findings.jsonl").write_text(
            '{"id": 1}\n\n{"id": 2}\n{"id": 3}\n\n', encoding="utf-8")
        out = _run_status(capsys)
        assert "target-c.com" in out
        assert "target-c.com: 3 findings" in out  # non-empty lines only
        assert "? findings" not in out

    def test_summary_total_line_wins(self, monkeypatch, capsys, tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "target-d.com"
        t.mkdir()
        (t / "summary.txt").write_text(
            "Session report\nTOTAL FINDINGS: 12\n detail\n", encoding="utf-8")
        (t / "findings.json").write_text('[{"id": 1}]', encoding="utf-8")
        out = _run_status(capsys)
        assert "target-d.com: 12 findings" in out

    def test_findings_json_dict_form_uses_findings_key(self, monkeypatch,
                                                       capsys, tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "target-e.com"
        t.mkdir()
        (t / "findings.json").write_text(
            '{"findings": [{"id": 1}, {"id": 2}, {"id": 3}]}',
            encoding="utf-8")
        out = _run_status(capsys)
        assert "target-e.com: 3 findings" in out

    def test_dir_without_any_artifacts_shows_zero(self, monkeypatch, capsys,
                                                  tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        (findings / "empty-target.com").mkdir()
        out = _run_status(capsys)
        assert "Findings: 1 target(s)" in out
        assert "empty-target.com: 0 findings" in out


class TestFindingsTargetFiltering:
    def test_stray_file_not_counted_as_target(self, monkeypatch, capsys,
                                              tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        (findings / "real-target.com").mkdir()
        (findings / "stray-note.txt").write_text("not a dir",
                                                 encoding="utf-8")
        out = _run_status(capsys)
        assert "Findings: 1 target(s)" in out
        assert "stray-note.txt" not in out


class TestByteOddArtifactTolerance:
    def test_non_utf8_summary_does_not_crash(self, monkeypatch, capsys,
                                             tmp_path):
        """THE UnicodeDecodeError symptom: a stray invalid byte in
        summary.txt must degrade to replacement chars, not crash."""
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "byte-odd.com"
        t.mkdir()
        (t / "summary.txt").write_bytes(
            b"\xff\xfe junk \x80 line\nTOTAL FINDINGS: 7\n")
        out = _run_status(capsys)
        assert "byte-odd.com: 7 findings" in out

    def test_non_utf8_jsonl_does_not_crash(self, monkeypatch, capsys,
                                           tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "byte-odd-jsonl.com"
        t.mkdir()
        (t / "findings.jsonl").write_bytes(b"\xff line1\n\x80 line2\n")
        out = _run_status(capsys)
        assert "byte-odd-jsonl.com: 2 findings" in out

    def test_non_utf8_recon_live_urls_does_not_crash(self, monkeypatch,
                                                     capsys, tmp_path):
        """Sibling read: recon branch's live/urls.txt had no encoding guard
        while subdomains/all.txt (v2.3.2 fix 17) already had one."""
        _patch_status_dirs(monkeypatch, tmp_path)
        recon = engine.RECON / "recon-target.com"
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_bytes(b"https://x/\n\xff\x80\n")
        (recon / "subdomains").mkdir()
        (recon / "subdomains" / "all.txt").write_bytes(b"a.com\nb.com\n")
        out = _run_status(capsys)
        assert "recon-target.com: 2 subdomains, 2 live hosts" in out

    def test_non_utf8_broken_json_does_not_crash(self, monkeypatch, capsys,
                                                 tmp_path):
        findings = _patch_status_dirs(monkeypatch, tmp_path)
        t = findings / "broken-json.com"
        t.mkdir()
        (t / "findings.json").write_bytes(b'{"findings": [\xff]')
        out = _run_status(capsys)
        assert "broken-json.com: 0 findings" in out
