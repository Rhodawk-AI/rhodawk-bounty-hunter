"""D5 (v2.2.1) regression — missing CORE recon binaries (subfinder, httpx,
nmap) must never produce a false-green recon_truth.json.

Pre-2.2.1, a recon run on a host without the external arsenal exited 0 and
wrote recon_truth.json with status "OK", 0 hosts and an empty tool_health —
a structurally-valid but vacuous document that downstream consumers (LLM
brief, hunt dashboard, MCP surface) read as a successful run. The fix
records every missing core binary as a MISSING_TOOL tool_health row,
degrades the truth to DEGRADED, and prints an actionable stderr warning
in fuse()."""
import json
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest  # noqa: E402

from tools import recon_fusion as rf  # noqa: E402


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    home = tmp_path / "rhodawk-home"
    home.mkdir()
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    return home


@pytest.fixture
def recon_dir(tmp_path):
    rd = tmp_path / "recon-out" / "t.example.com"
    rd.mkdir(parents=True)
    return rd


def test_missing_core_binaries_degrade_truth(recon_dir, isolated_home,
                                             monkeypatch):
    monkeypatch.setattr(rf, "_missing_core_tools",
                        lambda: ["subfinder", "httpx", "nmap"])
    truth = rf.build_truth(recon_dir, "t.example.com")
    assert truth["status"] == rf.STATUS_DEGRADED
    rows = {h["capability_id"]: h for h in truth["tool_health"]}
    for tool in ("subfinder", "httpx", "nmap"):
        row = rows[f"CORE_BIN_{tool}"]
        assert row["status"] == "MISSING_TOOL"
        assert "not found on PATH" in row["reason"]
        assert "./install_tools.sh" in row["reason"]


def test_present_core_binaries_keep_ok(recon_dir, isolated_home, monkeypatch):
    monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
    truth = rf.build_truth(recon_dir, "t.example.com")
    assert truth["status"] == rf.STATUS_OK
    assert all(not h["capability_id"].startswith("CORE_BIN_")
               for h in truth["tool_health"])


def test_missing_core_binaries_only_degrade_if_core(recon_dir, isolated_home,
                                                    monkeypatch):
    """A missing OPTIONAL binary (amass, katana, ...) must NOT degrade the
    truth — the pipeline degrades gracefully without them."""
    monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
    truth = rf.build_truth(recon_dir, "t.example.com")
    assert truth["status"] == rf.STATUS_OK


def test_fuse_prints_actionable_warning(recon_dir, isolated_home,
                                        monkeypatch, capsys):
    monkeypatch.setattr(rf, "_missing_core_tools", lambda: ["subfinder"])
    truth, _ = rf.fuse(recon_dir, "t.example.com")
    assert truth["status"] == rf.STATUS_DEGRADED
    err = capsys.readouterr().err
    assert "core recon binaries missing: subfinder" in err
    assert "./install_tools.sh" in err
    # the persisted document carries the same verdict (mirror included)
    persisted = json.loads((recon_dir / "recon_truth.json").read_text())
    assert persisted["status"] == rf.STATUS_DEGRADED


def test_missing_core_helper_reflects_path(monkeypatch):
    """The real helper (unpatched) uses shutil.which against PATH."""
    monkeypatch.setenv("PATH", "")
    assert rf._missing_core_tools() == list(rf.CORE_RECON_TOOLS)
