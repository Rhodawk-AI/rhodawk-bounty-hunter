"""QA Stage-1 regression tests (Bugs 1-4 of the pre-release QA round).

Bugs covered here (the npm-wrapper and credential-vault halves live in
test_packaging_wrapper.py / test_credentials.py):

* Bug 3  — `rhodawk doctor` must be STRICTLY OFFLINE by default (zero
  outbound network packets, even with NVIDIA_API_KEY set) and the live LLM
  readiness probe must be opt-in via --probe-llm. `doctor --strict` must
  exit 0 on a clean, valid, KEYLESS install: optional/keyless/unconfigured
  features are reported as [SKIP] (informational), never as [WARN].
* Bug 4A — every `rhodawk doctor` summary line is terminated with \n.
* Bug 4B — capabilities.json / capabilities_meta.json written under
  $RHODAWK_HOME are mode 0600 (directory 0700), never 0644.
"""
import argparse
import os
import shutil
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO / "rhodawk"))


def _import_engine():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "engine_stage1_qa", REPO / "rhodawk" / "engine.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def keyless_doctor_env(tmp_path, monkeypatch):
    """A deterministic clean keyless environment: every optional feature
    unconfigured, every core binary 'found' (so the only variance left is
    the doctor logic under test), MCP stubbed PASS, no Claude hook file."""
    engine = _import_engine()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rhodawk-home"))
    monkeypatch.setenv("RTW_HOME", str(tmp_path / "no-such-rtw"))
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "no-config.json"))
    monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                       str(tmp_path / "rhodawk-home" / "capabilities.json"))
    for var in ("BRAIN_PROVIDER", "H1_API_TOKEN", "PDCP_API_KEY",
                "CHAOS_API_KEY", "NVIDIA_API_KEY", "GROQ_API_KEY",
                "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    # Deterministic core-binary row: everything present (the QA host had
    # 8/8; the check itself must stay a real WARN when tools ARE missing).
    monkeypatch.setattr(shutil, "which",
                        lambda name: f"/usr/bin/{name}")
    # Deterministic MCP row (the SDK is a core dep, not an optional feature).
    monkeypatch.setattr(engine, "_doctor_mcp_check",
                        lambda: ("PASS", "cli.py imports cleanly", ""))
    return engine


# ── Bug 3A: default doctor is strictly offline ────────────────────────────────

def test_doctor_default_never_probes_llm_or_network(keyless_doctor_env,
                                                    capsys, monkeypatch):
    """With NVIDIA_API_KEY set (the exact QA scenario) the DEFAULT doctor
    must not build a client, not run the live probe, and not touch the
    network at all — any socket creation fails the test."""
    engine = keyless_doctor_env
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-dummy-test")
    monkeypatch.setattr(engine, "_get_client",
                        lambda *a, **k: pytest.fail(
                            "offline doctor must not construct an LLM client"))
    monkeypatch.setattr(engine, "_doctor_llm_probe",
                        lambda *a, **k: pytest.fail(
                            "offline doctor must not run the LLM probe"))

    def _no_sockets(*args, **kwargs):
        pytest.fail("offline doctor must not open any socket")
    monkeypatch.setattr(socket, "socket", _no_sockets)
    monkeypatch.setattr(socket, "create_connection", _no_sockets)

    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=False, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "LLM provider nvidia" in out
    assert "configured (offline check" in out
    assert "responded READY" not in out


def test_doctor_probe_llm_flag_still_runs_live_probe(keyless_doctor_env,
                                                     capsys, monkeypatch):
    """--probe-llm opts back in to the live readiness probe (flag must not
    break the existing CLI conventions and the probe row must render)."""
    engine = keyless_doctor_env
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-dummy-test")

    class _FakeClient:
        available = True
        description = "fake nvidia"

        @staticmethod
        def chat(_model, _sys, _user):
            return "READY"

    monkeypatch.setattr(engine, "_get_client", lambda *a, **k: _FakeClient())

    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=False, quiet=False,
                                             probe_llm=True))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "responded READY" in out


# ── Bug 3B: --strict exits 0 on a clean keyless install ───────────────────────

def test_doctor_strict_exits0_on_clean_keyless_install(keyless_doctor_env,
                                                       capsys):
    """QA Stage-1 (Bug 3B): Managed Chromium, PDCP_API_KEY, CHAOS_API_KEY,
    blank platform credentials and the optional --rtw-deps capabilities are
    [SKIP] rows on a keyless install — --strict must exit 0."""
    engine = keyless_doctor_env
    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=True, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 0, "clean keyless install must pass --strict"
    out = capsys.readouterr().out
    assert "0 FAIL, 0 WARN" in out
    assert "environment ready" in out
    # the optional features are visible — as SKIP, not WARN
    for label in ("Managed Chromium", "PDCP_API_KEY", "CHAOS_API_KEY",
                  "reconFTW capabilities"):
        row = next(line for line in out.splitlines() if label in line)
        assert "[SKIP]" in row, f"{label} must be SKIP, got: {row}"
    assert "[WARN]" not in out


def test_doctor_strict_still_exits1_on_real_warning(keyless_doctor_env,
                                                    capsys, monkeypatch):
    """A REAL warning (present-but-broken reconFTW checkout) still fails
    --strict with exit 1, while the default mode keeps exit 0."""
    engine = keyless_doctor_env
    rtw = keyless_doctor_env and Path(os.environ["RTW_HOME"])
    rtw.mkdir(parents=True)
    script = rtw / "reconftw.sh"
    script.write_text("#!/bin/bash\nexit 0\n")  # NOT executable -> WARN
    monkeypatch.setenv("RTW_HOME", str(rtw))

    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=True, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 1
    out = capsys.readouterr().out
    assert "not executable" in out
    assert "[WARN]" in out

    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=False, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 0


def test_doctor_help_documents_probe_llm_flag(capsys, monkeypatch):
    engine = _import_engine()
    monkeypatch.setattr(sys, "argv", ["rhodawk", "doctor", "--help"])
    with pytest.raises(SystemExit) as exc:
        engine.main()
    assert exc.value.code == 0
    out = " ".join(capsys.readouterr().out.split())
    assert "--probe-llm" in out
    assert "--strict" in out and "--quiet" in out


# ── Bug 4A: summary lines are newline-terminated ──────────────────────────────

def _run_doctor_subprocess(tmp_path: Path, *flags) -> subprocess.CompletedProcess:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["RHODAWK_HOME"] = str(tmp_path / "rhodawk-home")
    env["RHODAWK_CONFIG_FILE"] = str(tmp_path / "no-config.json")
    env["RTW_HOME"] = str(tmp_path / "no-such-reconftw")
    env["HOME"] = str(home)
    return subprocess.run(
        [sys.executable, "-m", "rhodawk.engine", "--no-banner", "doctor",
         *flags],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("flags,expected_exit", [
    ((), 0),
    (("--strict",), None),  # exit depends on host core binaries
    (("--quiet",), 0),
    (("--strict", "--quiet"), None),
])
def test_doctor_summary_always_ends_with_newline(tmp_path, flags,
                                                 expected_exit):
    """Bug 4A: the final summary line of every doctor variant terminates
    with \n (QA observed a truncated last line on their capture)."""
    proc = _run_doctor_subprocess(tmp_path, *flags)
    assert proc.stdout.endswith("\n"), \
        f"doctor output must end with a newline, got: {proc.stdout[-120:]!r}"
    if expected_exit is not None:
        assert proc.returncode == expected_exit
    else:
        assert proc.returncode in (0, 1)
    assert proc.stdout.rstrip("\n").splitlines()[-1].strip()


# ── Bug 4B: state files under $RHODAWK_HOME are 0600 / dir 0700 ───────────────

def test_capabilities_state_files_written_0600(tmp_path, monkeypatch):
    """Bug 4B: capabilities.json and capabilities_meta.json created inside a
    fresh $RHODAWK_HOME must be mode 0600 (directory 0700) — the QA box
    observed 0644 files inside a 0700 directory."""
    sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
    try:
        import capability_registry  # noqa: PLC0415
    finally:
        sys.path.pop(0)
    caps_dir = tmp_path / "fresh-home"
    monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                       str(caps_dir / "capabilities.json"))
    monkeypatch.setenv("RTW_HOME", str(tmp_path / "no-such-rtw"))

    capability_registry.rebuild(write=True)
    capability_registry.record_pin("subfinder", "projectdiscovery/subfinder@v2")

    for name in ("capabilities.json", "capabilities_meta.json"):
        path = caps_dir / name
        assert path.is_file(), f"{name} was not written"
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == 0o600, f"{name} written with mode {oct(mode)}, want 0600"
    assert stat.S_IMODE(os.stat(caps_dir).st_mode) == 0o700

    # a pre-existing looser file is tightened on rewrite too
    os.chmod(caps_dir / "capabilities.json", 0o644)
    capability_registry.rebuild(write=True)
    assert stat.S_IMODE(
        os.stat(caps_dir / "capabilities.json").st_mode) == 0o600


def test_rtwdeps_refresh_preserves_chromium_path(tmp_path, monkeypatch):
    """Fix 1 (QA Stage 2-4, S3): install_tools.sh --browser records
    chromium_path in capabilities.json; a later `install_tools.sh
    --rtw-deps` run (capability_registry rebuild) must NOT wipe it. The
    rebuild is read-modify-write: foreign keys survive, capability IDs are
    re-evaluated, and the file stays 0600."""
    import json  # noqa: PLC0415
    sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
    try:
        import capability_registry  # noqa: PLC0415
    finally:
        sys.path.pop(0)
    caps_dir = tmp_path / "rh-home"
    caps_path = caps_dir / "capabilities.json"
    monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE", str(caps_path))
    monkeypatch.setenv("RTW_HOME", str(tmp_path / "no-such-rtw"))

    # Step 1 — install_tools.sh --browser writes chromium_path (its own
    # read-modify-write; here simulated directly with the same shape).
    caps_dir.mkdir(parents=True)
    caps_path.write_text(json.dumps({"chromium_path": "/opt/rhodawk/chromium"}),
                         encoding="utf-8")

    # Step 2 — install_tools.sh --rtw-deps triggers a capability rebuild.
    mapping = capability_registry.rebuild(write=True)

    # foreign key preserved + capability IDs re-evaluated
    data = json.loads(caps_path.read_text(encoding="utf-8"))
    assert data.get("chromium_path") == "/opt/rhodawk/chromium", \
        f"--rtw-deps refresh clobbered chromium_path: {data}"
    assert mapping, "rebuild must still return the CAP_* mapping"
    for cap_id in mapping:
        assert data.get(cap_id) == mapping[cap_id]
    # mode stays 0600 through the refresh
    assert stat.S_IMODE(os.stat(caps_path).st_mode) == 0o600

    # Step 3 — a corrupt prior file degrades gracefully (rebuilt, still 0600)
    caps_path.write_text("not json at all", encoding="utf-8")
    capability_registry.rebuild(write=True)
    data = json.loads(caps_path.read_text(encoding="utf-8"))
    assert "chromium_path" not in data  # unreadable prior content: rebuilt
    assert stat.S_IMODE(os.stat(caps_path).st_mode) == 0o600


# ── Fix 3: env-only capability gaps point at rhodawk setup, not installers ────

def test_missing_reason_differentiates_tools_from_env():
    """Fix 3 (QA Stage 2-4): --install-capability / --rtw-deps cannot set an
    env key — an env-only gap must direct to exports / `rhodawk setup`."""
    sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
    try:
        import capability_registry  # noqa: PLC0415
    finally:
        sys.path.pop(0)
    # env-only (the exact QA symptom: CAP_ASN_ENUM with all binaries present)
    reason = capability_registry._missing_reason([], ["PDCP_API_KEY"])
    assert "missing env keys: PDCP_API_KEY" in reason
    assert "export PDCP_API_KEY=..." in reason
    assert "rhodawk setup" in reason
    assert "--install-capability" not in reason
    assert "--rtw-deps" not in reason
    # binaries-only keeps the installer hint
    reason = capability_registry._missing_reason(["dnsx"], [])
    assert "missing binaries: dnsx" in reason
    assert "--install-capability" in reason
    # both missing: both halves of the remediation
    reason = capability_registry._missing_reason(["dnsx"], ["PDCP_API_KEY"])
    assert "--install-capability" in reason
    assert "export PDCP_API_KEY=..." in reason
    assert "rhodawk setup" in reason


def test_doctor_capabilities_row_env_only_hint(keyless_doctor_env, capsys):
    """Fix 3: with every backing binary installed and only PDCP_API_KEY /
    CHAOS_API_KEY missing, the doctor capabilities row directs to
    `rhodawk setup` / exports — never to --rtw-deps."""
    engine = keyless_doctor_env
    # An executable (present) reconFTW checkout — the QA scenario had the
    # checkout and all backing binaries installed, only env keys missing.
    # (A missing checkout makes every capability early-return on
    # reconftw.sh, so no env evaluation happens at all.)
    rtw = Path(os.environ["RTW_HOME"])
    rtw.mkdir(parents=True, exist_ok=True)
    script = rtw / "reconftw.sh"
    script.write_text("#!/bin/bash\nexit 0\n")
    script.chmod(0o755)
    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=False, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    row = next(line for line in out.splitlines()
               if "reconFTW capabilities" in line and "ready" in line)
    fix = next(line for line in out.splitlines()
               if "fix:" in line and "rhodawk setup" in line)
    assert "backing binaries" in row
    assert "--rtw-deps" not in out.replace(
        "install_tools.sh --browser", ""), \
        "env-only gap must not suggest --rtw-deps"
    assert "export PDCP_API_KEY=..." in fix


def test_doctor_capabilities_row_tools_missing_hint(tmp_path, monkeypatch,
                                                    capsys):
    """When backing binaries ARE missing, the row keeps the --rtw-deps hint."""
    engine = _import_engine()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rhodawk-home"))
    monkeypatch.setenv("RTW_HOME", str(tmp_path / "no-such-rtw"))
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "no-config.json"))
    monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                       str(tmp_path / "rhodawk-home" / "capabilities.json"))
    for var in ("BRAIN_PROVIDER", "PDCP_API_KEY", "CHAOS_API_KEY",
                "H1_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(engine, "_doctor_mcp_check",
                        lambda: ("PASS", "cli.py imports cleanly", ""))
    with pytest.raises(SystemExit) as exc:
        engine.cmd_doctor(argparse.Namespace(strict=False, quiet=False,
                                             probe_llm=False))
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "install_tools.sh --rtw-deps" in out
