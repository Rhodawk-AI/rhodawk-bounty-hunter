"""D4 (v2.2.1) regression — an explicit ``--engine reconftw`` passed
WITHOUT ``--sandbox`` (and without $RHODAWK_SANDBOX=1) used to be silently
ignored: the native pipeline ran and exited 0, the exact opposite of the
containment the operator asked for. Both ``rhodawk recon`` and
``rhodawk hunt`` must now fail closed BEFORE any scope resolution or
spawn: exit 2 + a clear remediation line on stderr."""
import argparse
import os
import sys

import pytest

from rhodawk import engine


def _args(target="example.com", engine_name="reconftw", sandbox=False):
    return argparse.Namespace(
        target=target, engine=engine_name, sandbox=sandbox, fast=False,
        quick=False, no_scope_check=True, scope_domain=[], scope_exclude=[],
        js_crawl=False, mode="r", proxy_url="")


def test_recon_engine_reconftw_without_sandbox_exits_2(monkeypatch, capsys):
    monkeypatch.delenv("RHODAWK_SANDBOX", raising=False)
    with pytest.raises(SystemExit) as ei:
        engine.cmd_recon(_args())
    assert ei.value.code == 2
    err_out = capsys.readouterr().err
    assert "--engine reconftw requires --sandbox" in err_out
    assert "pass --sandbox or use --fast / --engine native" in err_out


def test_hunt_engine_reconftw_without_sandbox_exits_2(monkeypatch, capsys):
    monkeypatch.delenv("RHODAWK_SANDBOX", raising=False)
    with pytest.raises(SystemExit) as ei:
        engine.cmd_hunt(_args())
    assert ei.value.code == 2
    err_out = capsys.readouterr().err
    assert "--engine reconftw requires --sandbox" in err_out
    assert "pass --sandbox or use --fast / --engine native" in err_out


def test_recon_reconftw_sandbox_env_satisfies_gate(monkeypatch):
    """$RHODAWK_SANDBOX=1 satisfies the enclave requirement — the gate must
    NOT fire and the sandbox pipeline path must be taken."""
    monkeypatch.setenv("RHODAWK_SANDBOX", "1")
    calls = []

    def _fake_sandbox(args, target, phase):
        calls.append(phase)
        raise SystemExit(0)  # _run_pipeline_in_sandbox exits on completion

    monkeypatch.setattr(engine, "_run_pipeline_in_sandbox", _fake_sandbox)
    with pytest.raises(SystemExit) as ei:
        engine.cmd_recon(_args())
    assert ei.value.code != 2, "gate fired despite RHODAWK_SANDBOX=1"
    assert calls == ["recon"]


def test_hunt_reconftw_sandbox_flag_satisfies_gate(monkeypatch):
    monkeypatch.delenv("RHODAWK_SANDBOX", raising=False)
    calls = []

    def _fake_sandbox(args, target, phase):
        calls.append(phase)
        raise SystemExit(0)  # _run_pipeline_in_sandbox exits on completion

    monkeypatch.setattr(engine, "_run_pipeline_in_sandbox", _fake_sandbox)
    with pytest.raises(SystemExit) as ei:
        engine.cmd_hunt(_args(sandbox=True))
    assert ei.value.code != 2, "gate fired despite --sandbox"
    assert calls == ["hunt"]


@pytest.mark.parametrize("engine_name", ["auto", "native", None, ""])
def test_gate_neutral_for_non_reconftw_engines(engine_name):
    """auto / native / fast / unset engines are unaffected by the gate."""
    assert engine._reconftw_requires_sandbox(_args(engine_name=engine_name)) is None
