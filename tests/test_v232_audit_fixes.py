"""v2.3.2 audit fixes — regression suite for three verified bugs.

* Bug 1  `rhodawk proxy status` printed a human `[+] enclave ...` summary
         line to stdout AFTER the JSON object — `rhodawk --no-banner proxy
         status --scope demo-local | jq -e .` died with "parse error:
         Invalid numeric literal" although the README documents the output
         as (JSON). The summary now goes to stderr; stdout is strictly valid
         JSON from line 1 to EOF, with or without --no-banner (same contract
         as `telemetry --json`), and every JSON key is unchanged.
* Bug 2  `--no-scope-check` (the documented explicit opt-out for local demo
         testing) still ran auto-manifest discovery over $RHODAWK_HOME: with
         2+ matching compiled manifests `recon`/`hunt` failed closed rc=3
         with the multi-manifest disambiguation error, and loading the
         unrelated manifests surfaced ":port or /path constraint" WARNING
         noise. The opt-out now skips auto-discovery entirely; explicit
         authorities (--scope-manifest / $RHODAWK_SCOPE_MANIFEST) keep their
         fail-closed contract and the default (no opt-out) behavior —
         including the multi-manifest rc=3 — is unchanged.
* Bug 3  `./install.sh --agent claude --project` overwrote global
         /usr/local/bin (or ~/.local/bin) rhodawk / rhodawk-agent symlinks —
         left dangling after cleanup — and blocked indefinitely on the
         interactive prompts when stdin was a pseudo-TTY (CI with a TTY
         allocation); `./uninstall.sh --agent claude --project` removed
         global links. --project is now strictly repo-local on BOTH sides
         and --yes/-y skips every prompt (non-TTY stdin already did).

Network-free: every install/uninstall runs with RHODAWK_SKIP_DEPS=1 +
RHODAWK_SKIP_RTW=1 inside a temp repo copy; the recon/hunt runs only assert
the PRE-FLIGHT scope behavior (they proceed into the offline pipeline which
fails fast without scanner binaries under RHODAWK_NO_BIN_PATH=1).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO / "rhodawk"
for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tools import scope_compiler  # noqa: E402

BASH = shutil.which("bash") or "/bin/bash"
RHODAWK_BIN = shutil.which("rhodawk")
requires_rhodawk = pytest.mark.skipif(
    not RHODAWK_BIN, reason="rhodawk entrypoint not installed")


# ── Bug 1: `proxy status` stdout is strictly JSON, summary lives on stderr ───

class _FakeOrchestrator:
    """Stand-in for EnclaveOrchestrator with one ACTIVE enclave entry —
    mirrors the real status() payload shape (top-level docker/enclaves plus
    per-enclave handle/planes/audit/containers/project/proxy_url/state_file).
    No Docker, no subprocess, fully deterministic."""

    def __init__(self, *args, **kwargs):
        pass

    def status(self, handle=None):
        entry = {
            "handle": "demo-local",
            "state_file": True,
            "project": "rhodawk-enclave-demo-local",
            "proxy_url": "http://10.208.0.2:8080",
            "planes": {"http": "10.208.0.2:8080", "dns": "10.208.0.2:53",
                       "socks5": "10.208.0.2:1080"},
            "containers": ["rhodawk-enclave-demo-local-proxy-1 Up 2 minutes"],
            "audit": {"entries": 42, "valid": True},
        }
        return {
            "docker": True,
            "handle": handle or "demo-local",
            "enclaves": [entry],
            "audit": entry["audit"],
            "containers": list(entry["containers"]),
            "project": entry["project"],
            "proxy_url": entry["proxy_url"],
            "state_file": True,
        }


def _invoke_proxy_status(monkeypatch, capsys, scope="demo-local"):
    import rhodawk.engine as engine_mod
    import rhodawk.proxy.enclave as enclave_mod

    monkeypatch.setattr(enclave_mod, "EnclaveOrchestrator", _FakeOrchestrator)
    engine_mod._proxy_status(argparse.Namespace(scope=scope))
    return capsys.readouterr()


def test_proxy_status_stdout_is_pure_json_summary_on_stderr(monkeypatch, capsys):
    """Bug 1: with an active enclave entry, stdout must parse as ONE JSON
    object with zero trailing non-JSON text; the human [+] summary — if
    emitted — may only appear on stderr. All documented JSON keys survive."""
    captured = _invoke_proxy_status(monkeypatch, capsys)

    payload = json.loads(captured.out)  # raises on ANY trailing stdout text
    for key in ("docker", "enclaves", "handle", "planes", "audit",
                "containers", "project", "proxy_url", "state_file"):
        assert (key in payload
                or any(key in e for e in payload["enclaves"])), key
    assert "[+] enclave" not in captured.out
    assert "[+] enclave demo-local" in captured.err
    assert "HTTP :8080" in captured.err and "SOCKS5 :1080" in captured.err
    assert "http://10.208.0.2:8080" in captured.err


def test_proxy_status_no_enclaves_stdout_still_pure_json(monkeypatch, capsys):
    """Without running enclaves there is no summary at all — and stdout is
    still exactly one JSON object."""
    import rhodawk.proxy.enclave as enclave_mod

    class _EmptyOrchestrator(_FakeOrchestrator):
        def status(self, handle=None):
            return {"docker": True, "enclaves": []}

    monkeypatch.setattr(enclave_mod, "EnclaveOrchestrator", _EmptyOrchestrator)
    import rhodawk.engine as engine_mod
    engine_mod._proxy_status(argparse.Namespace(scope=""))
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["enclaves"] == []
    assert "[+] enclave" not in captured.out + captured.err


@requires_rhodawk
def test_proxy_status_cli_stdout_alone_parses_as_json(tmp_path):
    """Real CLI contract (README: output is "(JSON)"): whatever the payload
    (Docker present or not), stdout ALONE must be valid JSON — `| jq` may
    never see the human summary. Every proxy status failure stays on
    stderr as the one clean ENCLAVE ERROR line."""
    env = {**os.environ, "RHODAWK_HOME": str(tmp_path / "rh")}
    proc = subprocess.run(
        [RHODAWK_BIN, "--no-banner", "proxy", "status"],
        env=env, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=120)
    assert proc.returncode in (0, 1, 2), proc.stderr
    if proc.stdout.strip():
        json.loads(proc.stdout)  # zero trailing non-JSON text on stdout
    assert "[+] enclave" not in proc.stdout


# ── Bug 2: --no-scope-check skips auto-manifest discovery entirely ───────────

@pytest.fixture()
def multi_manifest_home(tmp_path):
    """$RHODAWK_HOME with THREE compiled manifests: two distinct manifests
    that both cover 127.0.0.1 (the ambiguity trigger) plus one carrying a
    :port//path-constrained allow pattern (the WARNING-noise trigger when
    it is loaded by auto-discovery)."""
    home = tmp_path / "rh"
    scope = home / "scope"
    scope.mkdir(parents=True)
    scope_compiler.compile_from_patterns(
        "demo-local", ["127.0.0.1"],
        output=str(scope / "demo-local_compiled_scope.json"))
    scope_compiler.compile_from_patterns(
        "sc-alias", ["127.0.0.1"],
        output=str(scope / "sc-alias_compiled_scope.json"))
    scope_compiler.compile_from_patterns(
        "pathy", ["http://127.0.0.1:9999/api"],
        output=str(scope / "pathy_compiled_scope.json"))
    return home


def _pipeline_env(home: Path) -> dict:
    env = {**os.environ, "RHODAWK_HOME": str(home),
           "RHODAWK_NO_BIN_PATH": "1"}
    env.pop("RHODAWK_SCOPE_MANIFEST", None)
    return env


NOISE_MARKERS = ("SCOPE BLOCK", "distinct compiled scope manifests",
                 "carries a :port or /path constraint")


@requires_rhodawk
@pytest.mark.parametrize("cmd", ["recon", "hunt"])
def test_default_multi_manifest_match_still_fails_closed(multi_manifest_home,
                                                         cmd):
    """Without the opt-out, the pre-existing fail-closed contract is
    untouched: 3 distinct matching manifests => exit 3 with the
    disambiguation error, before anything spawns."""
    proc = subprocess.run(
        [RHODAWK_BIN, "--no-banner", cmd, "http://127.0.0.1:18081",
         "--fast", "--quick"],
        env=_pipeline_env(multi_manifest_home), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=180)
    assert proc.returncode == 3, (proc.returncode, proc.stdout[-500:],
                                  proc.stderr[-500:])
    combined = proc.stdout + proc.stderr
    assert "SCOPE BLOCK" in combined
    assert "distinct compiled scope manifests cover" in combined
    assert "--scope-manifest <path> to disambiguate" in combined


@requires_rhodawk
@pytest.mark.parametrize("cmd", ["recon", "hunt"])
def test_no_scope_check_bypasses_auto_discovery_and_noise(multi_manifest_home,
                                                          cmd):
    """With --no-scope-check (and no explicit authority) the run proceeds
    PAST pre-flight scope resolution: no multi-manifest rc=3, no unrelated
    manifest WARNING noise, no SCOPE BLOCK. (The pipeline then runs offline
    without scanner binaries under RHODAWK_NO_BIN_PATH=1 — its later exit
    code is irrelevant to this bug; rc=3 pre-flight failure is the only
    forbidden outcome.)"""
    proc = subprocess.run(
        [RHODAWK_BIN, "--no-banner", cmd, "http://127.0.0.1:18081",
         "--fast", "--quick", "--no-scope-check"],
        env=_pipeline_env(multi_manifest_home), stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=300)
    assert proc.returncode != 3, (proc.returncode, proc.stdout[-500:],
                                  proc.stderr[-500:])
    combined = proc.stdout + proc.stderr
    for marker in NOISE_MARKERS:
        assert marker not in combined, marker


@requires_rhodawk
def test_no_scope_check_with_explicit_manifest_still_fails_closed(
        multi_manifest_home):
    """The opt-out never weakens an explicit authority: --scope-manifest
    pointing at a MISSING file still fails closed immediately (exit 3),
    even under --no-scope-check."""
    env = _pipeline_env(multi_manifest_home)
    proc = subprocess.run(
        [RHODAWK_BIN, "--no-banner", "recon", "http://127.0.0.1:18081",
         "--fast", "--quick", "--no-scope-check",
         "--scope-manifest", str(multi_manifest_home / "nope.json")],
        env=env, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, timeout=180)
    assert proc.returncode == 3, proc.stdout[-500:] + proc.stderr[-500:]
    assert "--scope-manifest not found" in proc.stdout + proc.stderr


@requires_rhodawk
def test_resolver_skips_discovery_only_for_the_opt_out(multi_manifest_home,
                                                       monkeypatch):
    """Unit contract of the fixed helper: with no_scope_check set (and no
    explicit --scope-manifest / $RHODAWK_SCOPE_MANIFEST) auto-discovery is
    skipped — no manifest is loaded, no ambiguity error is raised — while
    the default path still resolves/fails exactly as before."""
    import rhodawk.engine as engine_mod

    args = argparse.Namespace(scope_manifest="", no_scope_check=True)
    manifest, block = engine_mod._resolve_scope_manifest_for(
        args, "http://127.0.0.1:18081")
    assert manifest == "" and block == ""

    # explicit --scope-manifest keeps its fail-closed contract
    args_missing = argparse.Namespace(
        scope_manifest=str(multi_manifest_home / "nope.json"),
        no_scope_check=True)
    manifest, block = engine_mod._resolve_scope_manifest_for(
        args_missing, "http://127.0.0.1:18081")
    assert manifest == "" and "--scope-manifest not found" in block

    # $RHODAWK_SCOPE_MANIFEST keeps its fail-closed contract under the opt-out
    monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST",
                       str(multi_manifest_home / "nope.json"))
    manifest, block = engine_mod._resolve_scope_manifest_for(
        args, "http://127.0.0.1:18081")
    assert manifest == "" and "$RHODAWK_SCOPE_MANIFEST not found" in block
    monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST")

    # default behavior (no opt-out): ambiguity still fails closed
    args_plain = argparse.Namespace(scope_manifest="", no_scope_check=False)
    manifest, block = engine_mod._resolve_scope_manifest_for(
        args_plain, "http://127.0.0.1:18081")
    assert manifest == ""
    assert "distinct compiled scope manifests cover" in block


# ── Bug 3: install.sh --project is repo-local + non-interactive-safe ─────────

def _temp_repo_copy(tmp_path: Path) -> Path:
    """A full temp copy of the repo so --project installs (which anchor to
    the invocation CWD) never pollute the real checkout."""
    ignore = shutil.ignore_patterns(".venv", ".git", "__pycache__",
                                    "*.egg-info", "dist", "build",
                                    ".pytest_cache", ".claude")
    dest = tmp_path / "repo"
    shutil.copytree(REPO, dest, ignore=ignore, symlinks=True)
    return dest


def _install_env(tmp_path: Path) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    (home / ".rhodawk").mkdir(parents=True, exist_ok=True)
    bindir = tmp_path / "global-bin"
    bindir.mkdir(exist_ok=True)
    rtw = tmp_path / "rtw"
    rtw.mkdir(exist_ok=True)
    stub = rtw / "reconftw.sh"
    stub.write_text("#!/bin/bash\nexit 0\n")
    stub.chmod(0o755)
    return home, bindir, rtw


def _base_env(tmp_path: Path, home: Path, bindir: Path, rtw: Path) -> dict:
    return {**os.environ, "HOME": str(home), "RHODAWK_HOME": str(home
                                                                 / ".rhodawk"),
            "RTW_HOME": str(rtw), "RHODAWK_BIN_DIR": str(bindir),
            "RHODAWK_SKIP_DEPS": "1", "RHODAWK_SKIP_RTW": "1"}


def _run(script: Path, args, env, cwd, stdin=subprocess.DEVNULL,
         timeout=60):
    return subprocess.run([BASH, str(script), *args], cwd=str(cwd), env=env,
                          stdin=stdin, capture_output=True, text=True,
                          timeout=timeout)


def test_install_project_is_repo_local_and_never_hangs(tmp_path):
    """Bug 3a: ./install.sh --agent claude --project exits 0 within 15s with
    DEVNULL stdin, creates ONLY repo-local .claude/ artifacts, and never
    creates or overwrites global rhodawk / rhodawk-agent PATH links."""
    repo = _temp_repo_copy(tmp_path)
    home, bindir, rtw = _install_env(tmp_path)
    env = _base_env(tmp_path, home, bindir, rtw)
    before_usrlb = Path("/usr/local/bin/rhodawk").exists()

    proc = _run(repo / "install.sh", ["--agent", "claude", "--project"],
                env, cwd=repo, timeout=15)

    assert proc.returncode == 0, proc.stdout[-800:] + proc.stderr[-300:]
    assert "--project: global rhodawk / rhodawk-agent PATH links untouched" \
        in proc.stdout
    # strictly repo-local artifacts
    assert (repo / ".claude" / "settings.json").is_file()
    assert (repo / ".claude" / "commands").is_dir()
    # global PATH links untouched: RHODAWK_BIN_DIR stays empty, /usr/local/bin
    # is unchanged, and no ~/.local/bin link appeared either
    assert not any(bindir.iterdir()), \
        f"global bin dir mutated: {sorted(p.name for p in bindir.iterdir())}"
    assert Path("/usr/local/bin/rhodawk").exists() == before_usrlb
    assert not (home / ".local" / "bin" / "rhodawk").exists()
    assert not (home / ".local" / "bin" / "rhodawk-agent").exists()


def test_install_yes_flag_never_blocks_on_tty_stdin(tmp_path):
    """Bug 3b: under a PSEUDO-TTY stdin (the case that used to hang forever
    on 'Set up Burp MCP now? (y/N):' and the end-of-install credential
    wizard), --yes skips every prompt and the install completes 0 within
    the timeout."""
    repo = _temp_repo_copy(tmp_path)
    home, bindir, rtw = _install_env(tmp_path)
    env = _base_env(tmp_path, home, bindir, rtw)
    master, slave = os.openpty()  # stdin IS a tty for the child
    try:
        proc = _run(repo / "install.sh",
                    ["--agent", "claude", "--project", "--yes"],
                    env, cwd=repo, stdin=slave, timeout=25)
    finally:
        os.close(master)
        os.close(slave)
    assert proc.returncode == 0, proc.stdout[-800:] + proc.stderr[-300:]
    assert "Set up Burp MCP now?" not in proc.stdout
    assert "H1_USERNAME" not in proc.stdout  # credential wizard skipped
    assert not any(bindir.iterdir())


def test_uninstall_project_removes_repo_local_only(tmp_path):
    """Bug 3c: ./uninstall.sh --agent claude --project --yes cleanly removes
    the installed .claude/ artifacts, exits 0 within 15s, and NEVER touches
    global /usr/local/bin (or RHODAWK_BIN_DIR) symlinks — a pre-existing
    global link survives untouched."""
    repo = _temp_repo_copy(tmp_path)
    home, bindir, rtw = _install_env(tmp_path)
    env = _base_env(tmp_path, home, bindir, rtw)

    install = _run(repo / "install.sh",
                   ["--agent", "claude", "--project"], env, cwd=repo,
                   timeout=15)
    assert install.returncode == 0, install.stdout[-500:] + install.stderr[-200:]
    assert (repo / ".claude" / "settings.json").is_file()

    # a global link left by some OTHER (standalone) install must survive
    foreign_venv = tmp_path / "some-venv" / "bin"
    foreign_venv.mkdir(parents=True)
    (foreign_venv / "rhodawk").write_text("#!/bin/sh\nexit 0\n")
    os.symlink(str(foreign_venv / "rhodawk"), str(bindir / "rhodawk"))
    usrlb_before = (Path("/usr/local/bin/rhodawk").exists(),
                    Path("/usr/local/bin/rhodawk-agent").exists())

    proc = _run(repo / "uninstall.sh",
                ["--agent", "claude", "--project", "--yes"], env, cwd=repo,
                timeout=15)

    assert proc.returncode == 0, proc.stdout[-800:] + proc.stderr[-300:]
    assert "--project: removed repo-local" in proc.stdout
    # repo-local .claude/ artifacts removed: skills/commands/agents gone and
    # settings.json (deliberately preserved as the operator's file) carries
    # neither the scope-guard hook nor a rhodawk mcpServers entry anymore
    assert not any((repo / ".claude" / "commands").glob("*.md")) \
        if (repo / ".claude" / "commands").is_dir() else True
    settings_path = repo / ".claude" / "settings.json"
    if settings_path.exists():
        settings = json.loads(settings_path.read_text() or "{}")
        rendered = json.dumps(settings)
        assert "hook_scope_guard.py" not in rendered
        assert "rhodawk" not in rendered.lower()
    # global PATH links untouched
    assert (bindir / "rhodawk").is_symlink()
    assert os.readlink(str(bindir / "rhodawk")) == str(foreign_venv
                                                       / "rhodawk")
    usrlb_after = (Path("/usr/local/bin/rhodawk").exists(),
                   Path("/usr/local/bin/rhodawk-agent").exists())
    assert usrlb_after == usrlb_before, \
        "uninstall --project must never touch /usr/local/bin links"
