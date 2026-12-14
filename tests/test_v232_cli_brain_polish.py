"""v2.3.2 brain/CLI polish regression suite (batch 4).

Covers the live-VPS validate/triage failures and the CLI-UX polish batch:

* the 7-Question Gate truncated NVIDIA NIM reasoning output
  (finish_reason "length" / reasoning_content-only) into DECISION: UNKNOWN;
* the strict line.startswith("VERDICT:") parser missed decorated verdicts;
* an exception inside _stream_fast left self.model stuck on the triage
  model;
* cmd_validate/cmd_report/cmd_chain re-printed the streamed brain output;
* `rhodawk setup --provider <P>` ran the 15-field vault wizard on a TTY
  despite the documented non-interactive contract;
* `rhodawk telemetry --json` printed the ASCII banner before the JSON;
* standalone validate/triage/chat/chain LLM spend was never metered;
* doctor disagreed with providers on NVIDIA_API_KEY.
"""

from __future__ import annotations

import json
import os
import pty
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO / "rhodawk"
for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import brain as brain_mod  # noqa: E402
import engine as engine_mod  # noqa: E402

ENGINE = RHODAWK_DIR / "engine.py"


def _bare_brain():
    """A Brain instance built via __new__ (no provider probing)."""
    b = brain_mod.Brain.__new__(brain_mod.Brain)
    b.enabled = True
    b.model = "main-model"
    b.triage_model = "nvidia/nemotron-3-ultra-550b-a55b"
    return b


class _StubLLM:
    """OpenAI-compat stand-in: records chat calls; scriptable responses."""

    provider = "nvidia"
    description = "stub nvidia"

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def chat(self, model, system, user, max_tokens=1000, temperature=0.1):
        self.calls.append({"model": model, "max_tokens": max_tokens})
        action = self.script.pop(0) if self.script else ("ok", "VERDICT: DROP")
        if action[0] == "raise":
            raise RuntimeError(action[1])
        if action[0] == "reasoning_truncated":
            self._last_finish_reason = "length"
            self._last_content_empty = True
            return ("Let me think about Q1... Q2... All 7 YES -> "
                    "VERDICT: SUBMIT.")  # truncated mid-deliberation
        self._last_finish_reason = "stop"
        self._last_content_empty = False
        return action[1]


# ─────────────────────────────────────────────────────────────────────
# Fix 14a — reasoning budget + tolerant VERDICT parsing
# ─────────────────────────────────────────────────────────────────────

def test_reasoning_budget_floor():
    assert brain_mod._reasoning_token_budget(
        1000, "nvidia/nemotron-3-ultra-550b-a55b") == 4096
    assert brain_mod._reasoning_token_budget(
        1000, "deepseek-r1") == 4096
    assert brain_mod._reasoning_token_budget(1000, "qwen2.5:14b") == 1000


def test_tolerant_verdict_parsing():
    parse = brain_mod._parse_gate_verdict
    assert parse("**VERDICT:** SUBMIT")[0] == "SUBMIT"
    assert parse("> - VERDICT : CHAIN")[0] == "CHAIN"
    assert parse("verdict: drop")[0] == "DROP"
    assert parse("VERDICT: SUBMITTING")[0] is None  # word boundary
    assert parse("no verdict here")[0] is None
    assert parse("All 7 YES -> VERDICT: SUBMIT.\nBut")[0] is None  # mid-line stays strict


def test_stream_fast_restores_model_on_exception(capsys):
    b = _bare_brain()
    b._llm = _StubLLM([("raise", "boom")])
    result = b._stream_fast("p", "label", 1000)
    assert result == ""          # _stream swallows provider errors
    assert b.model == "main-model"  # restored in finally


def test_triage_finding_retries_truncated_reasoning(capsys):
    """THE live-VPS contract: a reasoning-only, budget-exhausted first call
    retries ONCE with a doubled budget and parses the recovered verdict."""
    brain_mod._BRAIN_TELEMETRY["ledger"] = None
    b = _bare_brain()
    b._llm = _StubLLM([("reasoning_truncated", None),
                       ("ok", "**VERDICT:** SUBMIT\n- Q1 YES ...")])
    verdict, explanation = b.triage_finding("IDOR on /api/users/2")
    assert verdict == "SUBMIT"
    assert len(b._llm.calls) == 2
    # The retry must double the effective (floored) first budget.
    assert b._llm.calls[0]["max_tokens"] == 4096
    assert b._llm.calls[1]["max_tokens"] == 8192
    assert "VERDICT" in explanation
    brain_mod._BRAIN_TELEMETRY["ledger"] = None


def test_triage_finding_unknown_when_never_parsable(capsys):
    brain_mod._BRAIN_TELEMETRY["ledger"] = None
    b = _bare_brain()
    b._llm = _StubLLM([("reasoning_truncated", None),
                       ("reasoning_truncated", None)])
    verdict, _ = b.triage_finding("some finding")
    assert verdict == "UNKNOWN"
    assert len(b._llm.calls) == 2  # exactly ONE retry, never a loop
    brain_mod._BRAIN_TELEMETRY["ledger"] = None


# ─────────────────────────────────────────────────────────────────────
# Fix 14b — single print + fail-closed UNKNOWN in cmd_validate
# ─────────────────────────────────────────────────────────────────────

def test_cmd_validate_prints_streamed_body_once(tmp_path, monkeypatch, capsys):
    brain_mod._BRAIN_TELEMETRY["ledger"] = None
    b = _bare_brain()
    monkeypatch.setattr(engine_mod, "_get_brain", lambda: b)

    def _fake_triage(finding):
        # simulate brain._stream's live transcript print
        print("streamed transcript body", flush=True)
        return "SUBMIT", "streamed transcript body"

    monkeypatch.setattr(b, "triage_finding", _fake_triage)
    args = engine_mod.argparse.Namespace(finding="IDOR on /api/users/2",
                                         allow_unverified=False)
    engine_mod.cmd_validate(args)
    out = capsys.readouterr().out
    assert out.count("DECISION:") == 1
    assert out.count("streamed transcript body") == 1  # no duplicate body
    brain_mod._BRAIN_TELEMETRY["ledger"] = None


def test_cmd_validate_unknown_fails_closed_even_online(tmp_path, monkeypatch,
                                                       capsys):
    """The gate must exit non-zero on UNKNOWN regardless of provider state
    (a truncated-but-enabled run used to fall through to exit 0)."""
    brain_mod._BRAIN_TELEMETRY["ledger"] = None
    b = _bare_brain()
    monkeypatch.setattr(engine_mod, "_get_brain", lambda: b)
    monkeypatch.setattr(b, "triage_finding",
                        lambda finding: ("UNKNOWN", "gibberish"))
    args = engine_mod.argparse.Namespace(finding="x", allow_unverified=False)
    with pytest.raises(SystemExit) as excinfo:
        engine_mod.cmd_validate(args)
    assert excinfo.value.code == 1
    brain_mod._BRAIN_TELEMETRY["ledger"] = None


# ─────────────────────────────────────────────────────────────────────
# Fix 15 — genuinely non-interactive setup
# ─────────────────────────────────────────────────────────────────────

def test_setup_flag_mode_skips_vault_wizard_on_real_tty(tmp_path):
    """PTY contract: `setup --provider nvidia --model m` exits 0 with ZERO
    interactive prompts even when stdin is a real TTY."""
    home = tmp_path / "home"
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, str(ENGINE), "setup", "--provider", "nvidia",
             "--model", "nvidia/nemotron-3-ultra-550b-a55b"],
            stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=str(REPO),
            env={"PATH": "/usr/bin:/bin", "HOME": str(home),
                 "RHODAWK_HOME": str(home),
                 "RHODAWK_CONFIG_FILE": str(home / "config.json"),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        os.close(slave)
        out, err = proc.communicate(timeout=60)
    finally:
        try:
            os.close(master)
        except OSError:
            pass
    combined = out + err
    assert proc.returncode == 0, combined[-1500:]
    assert "H1_API_TOKEN" not in combined   # the wizard never ran
    assert "DEEPSEEK_API_KEY" not in combined
    assert "nvidia" in combined.lower()


# ─────────────────────────────────────────────────────────────────────
# Fix 16 — telemetry: clean --json + metered standalone gate
# ─────────────────────────────────────────────────────────────────────

def test_telemetry_json_parses_without_no_banner(tmp_path):
    """`rhodawk telemetry --days 1 --json` must be valid JSON from line 1
    of stdout — no ASCII banner (the old `| jq` breaker)."""
    home = tmp_path / "home"
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "telemetry", "--days", "1", "--json"],
        capture_output=True, text=True, timeout=60, cwd=str(REPO),
        env={"PATH": "/usr/bin:/bin", "HOME": str(home),
             "RHODAWK_HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr[-500:]
    data = json.loads(proc.stdout)          # raises if a banner leaked
    assert "targets" in data and "total_cost_usd" in data


def test_standalone_validate_writes_metered_ledger_row(tmp_path, monkeypatch):
    """Standalone gate spend is visible in telemetry (component=validate)."""
    brain_mod._BRAIN_TELEMETRY["ledger"] = None
    b = _bare_brain()
    b._llm = _StubLLM([("ok", "VERDICT: DROP")])
    verdict, _ = b.triage_finding("some finding")
    assert verdict == "DROP"
    home = Path(os.environ["RHODAWK_HOME"])
    ledger = home / "telemetry" / "standalone" / "token_ledger.jsonl"
    assert ledger.is_file(), f"missing {ledger}"
    rows = [json.loads(ln) for ln in ledger.read_text().splitlines() if ln]
    assert any(r.get("component") == "validate" for r in rows)
    brain_mod._BRAIN_TELEMETRY["ledger"] = None


# ─────────────────────────────────────────────────────────────────────
# Fix 17 — credential source unification + doc drift
# ─────────────────────────────────────────────────────────────────────

def test_doctor_llm_row_sees_config_json_nvidia_key(tmp_path, monkeypatch):
    """THE doctor/providers disagreement: an NVIDIA key saved ONLY in
    config.json (what `rhodawk setup --provider nvidia` writes) must make
    the credential-vault "LLM providers" row READY."""
    from tools.credentials import status_rows
    home = tmp_path / "home"
    home.mkdir(parents=True)
    (home / "config.json").write_text(
        json.dumps({"provider": "nvidia",
                    "NVIDIA_API_KEY": "test-fake-key-value-not-real"}),
        encoding="utf-8")
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(home / "config.json"))
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    rows = {label: status for label, status, _ in status_rows()}
    assert rows.get("LLM providers") == "READY"


def test_uninstall_usage_lists_antigravity():
    usage = Path(REPO / "uninstall.sh").read_text(encoding="utf-8")
    assert "antigravity" in usage.split("Examples:")[0]
    # and the usage list matches the accepted set
    assert "gemini" in usage.split("Examples:")[0]
