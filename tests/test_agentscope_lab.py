"""Unit tests for the AgentScope lab launcher (lab/agentscope/).

The launcher's PRE-FLIGHT is stdlib-only by design: `--help`, `--print-bind`,
loopback-only bind resolution, port precedence, the 8080 proxy-collision
refusal, and the EADDRINUSE probe must all work (and be testable) WITHOUT the
agentscope SDK installed — CI installs no AgentScope SDK, and an operator
should get a clean one-line error rather than a traceback when the SDK is
missing. These tests pin that contract:

* bind default      → 127.0.0.1:3028 (never 0.0.0.0, never :8080)
* port precedence   → --port flag > AGENTSCOPE_PORT env > 3028 default
* loopback-only     → non-loopback --host refused (exit 2) unless the
                      AGENTSCOPE_LAB_CONTAINER=1 Docker opt-in is set
* EADDRINUSE        → exit 3, one-line stderr message, no traceback
* SDK laziness      → importing serve_lab pulls no uvicorn/agentscope/fastapi
* start.sh          → bash -n clean, --help works, PEP 668-safe venv install,
                      pinned requirements; compose maps 127.0.0.1 only
"""

from __future__ import annotations

import ast
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LAB = REPO / "lab" / "agentscope"
SERVE_LAB = LAB / "serve_lab.py"
START_SH = LAB / "start.sh"
COMPOSE = LAB / "docker-compose.yml"
DOCKERFILE = LAB / "Dockerfile"
PINNED = LAB / "requirements-pinned.txt"


def _load_serve_lab():
    spec = importlib.util.spec_from_file_location("agentscope_lab_serve_lab",
                                                  SERVE_LAB)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def serve_lab():
    return _load_serve_lab()


# ── SDK laziness: the pre-flight must be testable without the SDK ────────────

def test_module_import_pulls_no_sdk():
    # RELATIVE check: CI's interpreter may legitimately already carry uvicorn
    # in sys.modules (other suites import it) — what this test pins is that
    # LOADING serve_lab.py adds none of the SDK modules.
    before = set(sys.modules)
    _load_serve_lab()
    added = set(sys.modules) - before
    for sdk in ("uvicorn", "fastapi", "agentscope"):
        assert sdk not in added, \
            f"serve_lab.py imported {sdk} at module level — pre-flight must stay SDK-free"


def test_sdk_imports_are_lazy_inside_boot():
    tree = ast.parse(SERVE_LAB.read_text(encoding="utf-8"))
    top_imports = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            top_imports |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            top_imports.add(node.module.split(".")[0])
    for sdk in ("uvicorn", "agentscope", "fastapi"):
        assert sdk not in top_imports, \
            f"{sdk} must be imported lazily inside boot(), not at module top"


# ── Bind resolution: loopback-only default + port precedence ─────────────────

def test_default_bind_is_loopback_3028(serve_lab):
    assert serve_lab.resolve_bind() == ("127.0.0.1", 3028)


def test_default_port_never_collides_with_the_proxy(serve_lab):
    assert serve_lab.DEFAULT_PORT != serve_lab.PROXY_DEFAULT_PORT
    assert serve_lab.DEFAULT_PORT == 3028


def test_agent_scope_port_env_overrides_default(serve_lab):
    assert serve_lab.resolve_bind(env={"AGENTSCOPE_PORT": "4028"}) == \
        ("127.0.0.1", 4028)


def test_cli_flag_beats_env(serve_lab):
    assert serve_lab.resolve_bind(port=5028, env={"AGENTSCOPE_PORT": "4028"}) == \
        ("127.0.0.1", 5028)


def test_localhost_name_is_normalized_to_loopback_ip(serve_lab):
    assert serve_lab.resolve_host("localhost") == "127.0.0.1"


def test_non_loopback_host_is_refused(serve_lab):
    with pytest.raises(SystemExit) as exc:
        serve_lab.resolve_host("0.0.0.0")
    assert exc.value.code == 2
    with pytest.raises(SystemExit):
        serve_lab.resolve_host("192.168.1.10")
    with pytest.raises(SystemExit):
        serve_lab.resolve_host("::")  # unspecified v6 == all interfaces


def test_container_opt_in_allows_in_container_bind_only(serve_lab):
    env = {"AGENTSCOPE_LAB_CONTAINER": "1"}
    assert serve_lab.resolve_host("0.0.0.0", env=env) == "0.0.0.0"
    # even in container mode, non-0.0.0.0 non-loopback binds stay refused
    with pytest.raises(SystemExit):
        serve_lab.resolve_host("192.168.1.10", env=env)


def test_proxy_port_8080_is_refused(serve_lab):
    with pytest.raises(SystemExit) as flag_exc:
        serve_lab.resolve_port(8080)
    assert flag_exc.value.code == 2
    with pytest.raises(SystemExit):
        serve_lab.resolve_port(env={"AGENTSCOPE_PORT": "8080"})


@pytest.mark.parametrize("bad", ["0", "70000", "-1", "abc", "12.5"])
def test_invalid_ports_are_refused(serve_lab, bad):
    with pytest.raises(SystemExit):
        serve_lab.resolve_port(env={"AGENTSCOPE_PORT": bad})


# ── EADDRINUSE probe ─────────────────────────────────────────────────────────

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_port_in_use_probe(serve_lab):
    port = _free_port()
    assert serve_lab.port_in_use("127.0.0.1", port) is False
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", port))
        blocker.listen(1)
        assert serve_lab.port_in_use("127.0.0.1", port) is True


def test_eaddrinuse_exits_3_with_clean_message():
    port = _free_port()
    with socket.socket() as blocker:
        blocker.bind(("127.0.0.1", port))
        blocker.listen(1)
        proc = subprocess.run(
            [sys.executable, str(SERVE_LAB), "--port", str(port)],
            capture_output=True, text=True, timeout=60)
    assert proc.returncode == 3, proc.stderr[-300:]
    assert "already in use" in proc.stderr
    assert "Traceback" not in proc.stderr, \
        "EADDRINUSE must be a clean one-line error, not a stack trace"


# ── Subprocess CLI surface (works without the SDK) ────────────────────────────

def test_help_exits_zero_and_mentions_the_contract():
    proc = subprocess.run([sys.executable, str(SERVE_LAB), "--help"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0
    assert "AgentScope" in proc.stdout
    assert "3028" in proc.stdout


def test_print_bind_default_and_overrides():
    base = [sys.executable, str(SERVE_LAB), "--print-bind"]
    proc = subprocess.run(base, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0 and proc.stdout.strip() == "127.0.0.1:3028"

    env = {**os.environ, "AGENTSCOPE_PORT": "4028"}
    proc = subprocess.run(base, capture_output=True, text=True, env=env, timeout=60)
    assert proc.stdout.strip() == "127.0.0.1:4028"

    proc = subprocess.run([*base, "--port", "5028"], capture_output=True,
                          text=True, env=env, timeout=60)
    assert proc.stdout.strip() == "127.0.0.1:5028"


def test_missing_sdk_boot_fails_cleanly():
    """boot() without the SDK → actionable one-line error, exit 2, no traceback.
    The SDK imports live inside boot(); a subprocess interpreter without
    agentscope (CI, or this sandbox) exercises the real failure path."""
    if _sdk_importable():
        pytest.skip("agentscope SDK importable in this interpreter — "
                    "the missing-SDK path is exercised in CI")
    proc = subprocess.run(
        [sys.executable, str(SERVE_LAB), "--port", str(_free_port())],
        capture_output=True, text=True, timeout=120,
        env={**os.environ, "PYTHONPATH": ""})
    assert proc.returncode == 2, proc.stderr[-300:]
    assert "SDK missing" in proc.stderr or "start.sh" in proc.stderr
    assert "Traceback" not in proc.stderr


def _sdk_importable() -> bool:
    try:
        import agentscope  # noqa: F401
        return True
    except ImportError:
        return False


# ── start.sh: syntax, help, install-only mode, PEP 668 safety ────────────────

def test_start_sh_bash_syntax():
    proc = subprocess.run(["bash", "-n", str(START_SH)], capture_output=True,
                          text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr


def test_start_sh_help_exits_zero_before_any_install():
    proc = subprocess.run(["bash", str(START_SH), "--help"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "3028" in proc.stdout
    assert "--install-only" in proc.stdout


def test_start_sh_is_pep668_safe_and_pinned():
    text = START_SH.read_text(encoding="utf-8")
    # never a bare system pip: everything goes through the isolated venv
    assert "-m venv" in text, "start.sh must create an isolated venv"
    assert "PEP 668" in text, "start.sh must document its PEP 668-safe venv strategy"
    assert "requirements-pinned.txt" in text
    assert "--install-only" in text


def test_pinned_requirements_carry_the_pinned_sdk():
    serve_lab = _load_serve_lab()
    lines = PINNED.read_text(encoding="utf-8").splitlines()
    agentscope_pins = [l for l in lines if l.startswith("agentscope==")]
    assert agentscope_pins == [f"agentscope=={serve_lab.PINNED_VERSION}"], \
        "requirements-pinned.txt must pin exactly the serve_lab.PINNED_VERSION"


def test_compose_publishes_loopback_only():
    text = COMPOSE.read_text(encoding="utf-8")
    assert '"127.0.0.1:3028:3028"' in text, \
        "docker-compose must publish 127.0.0.1:3028 only"
    assert "\n      - \"3028:3028\"" not in text, \
        "no host-wide port publish — that would break the loopback guarantee"


def test_dockerfile_sets_container_opt_in():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "AGENTSCOPE_LAB_CONTAINER=1" in text, \
        "container-mode opt-in env must come from the image, not the operator"


def test_repo_serve_py_delegates_to_the_lab():
    serve = (REPO / "rhodawk" / "serve.py").read_text(encoding="utf-8")
    assert "lab/agentscope/start.sh" in serve
    assert "AGENTSCOPE_PORT" in serve


def test_lab_venv_and_data_are_gitignored():
    gitignore = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert "lab/agentscope/data/" in gitignore, \
        "lab runtime data must never land in git"
    assert ".venv/" in gitignore, \
        "the lab venv (lab/agentscope/.venv) must be covered by the .venv/ rule"


# ── Python >= 3.12 floor + pre-flight :8080 ordering ─────────────────────────

def test_start_sh_enforces_python_3_12_floor():
    text = START_SH.read_text(encoding="utf-8")
    # the floor check is (3, 12) — NOT the old (3, 11)
    assert "sys.version_info >= (3, 12)" in text
    assert "sys.version_info >= (3, 11)" not in text
    # the refusal message names the pinned-SDK reason (av==19.0.2 via aiortc)
    assert "av==19.0.2" in text
    assert "aiortc" in text
    assert "3.12" in text
    # the interpreter preference chain is intact (python3.13 preferred first)
    assert "command -v python3.13" in text
    assert text.index("command -v python3.13") < \
        text.index("command -v python3.12") < \
        text.index("command -v python3.11")


def test_start_sh_preflight_runs_before_venv_and_pip_work():
    """Static ordering pin: the stdlib-only --print-bind validation sits
    right after arg parsing (guarded for --install-only) and ABOVE the
    Python >= 3.12 version gate — so --port 8080 exits 2 with the
    reserved-port message on 3.11 and 3.12+ alike, BEFORE the version gate
    or any venv / pip work."""
    text = START_SH.read_text(encoding="utf-8")
    preflight = text.index('--print-bind "$@" >/dev/null || exit $?')
    guard = text.index('if [ "$INSTALL_ONLY" = 0 ]; then')
    floor = text.index("sys.version_info >= (3, 12)")
    venv = text.index('-m venv "$LAB_VENV"')
    pip = text.index("pip install --quiet")
    assert guard < preflight < floor < venv < pip, \
        "the port validation must run BEFORE the version gate, venv creation and SDK pip install"
    assert preflight < floor, \
        "the pre-flight must precede the Python >= 3.12 floor check (3.11 still exits 2 on :8080)"
    # the validation is skipped when --install-only is set (no server started)
    assert text.index("INSTALL_ONLY=1") < guard


def _prep_lab_copy(tmp_path: Path) -> Path:
    """A disposable copy of the lab dir so start.sh never touches the repo
    (its venv/SDK work all targets SCRIPT_DIR)."""
    lab = tmp_path / "lab"
    lab.mkdir()
    shutil.copy(START_SH, lab / "start.sh")
    shutil.copy(SERVE_LAB, lab / "serve_lab.py")
    # a pinned-requirements file that WOULD fail to install on this host —
    # the pre-flight must exit BEFORE any pip work even when the SDK install
    # is doomed (e.g. an SDK requiring Python >= 3.12 on a 3.11 host)
    (lab / "requirements-pinned.txt").write_text(
        "av==19.0.2  # Requires-Python >=3.12 — install would fail\n",
        encoding="utf-8")
    return lab


def _stub_python_path(tmp_path: Path, stub_body: str) -> str:
    """PATH whose python3.13/3.12/3.11/3 all resolve to one stub interpreter,
    so the floor check is deterministic regardless of the host's interpreters."""
    stub_bin = tmp_path / "pybin"
    stub_bin.mkdir(exist_ok=True)
    stub = stub_bin / "python3.13"
    stub.write_text(stub_body, encoding="utf-8")
    stub.chmod(0o755)
    for name in ("python3.12", "python3.11", "python3"):
        os.symlink(str(stub), str(stub_bin / name))
    return f"{stub_bin}:/usr/bin:/bin"


def test_start_sh_refuses_8080_before_any_venv_or_pip_work(tmp_path):
    """`start.sh --port 8080` exits 2 with the reserved-port message BEFORE
    any venv creation or SDK pip install — even when the pinned SDK install
    would fail (requirements-pinned.txt above is unresolvable on purpose)."""
    lab = _prep_lab_copy(tmp_path)
    stub = ("#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo \"Python 3.12.3\"; exit 0; fi\n"
            "exec /usr/bin/python3 \"$@\"\n")
    proc = subprocess.run(
        ["bash", str(lab / "start.sh"), "--port", "8080"],
        capture_output=True, text=True, timeout=120,
        env={**os.environ, "PATH": _stub_python_path(tmp_path, stub)})
    # serve_lab.py's reserved-port refusal (exit 2) surfaces untouched
    assert proc.returncode == 2, proc.stderr[-400:]
    assert "reserved for `rhodawk proxy start`" in proc.stderr
    assert "Traceback" not in proc.stderr
    # BEFORE any venv creation or SDK pip install
    assert not (lab / ".venv").exists()
    assert "creating isolated venv" not in proc.stdout
    assert "installing pinned SDK" not in proc.stdout


def test_start_sh_refuses_python_3_11_with_pinned_sdk_reason(tmp_path):
    """On a <3.12 interpreter the floor check fires first: exit 1, a clear
    av==19.0.2 / aiortc reason, and zero venv/pip work."""
    lab = _prep_lab_copy(tmp_path)
    stub = ("#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then echo \"Python 3.11.2\"; exit 0; fi\n"
            "if [ \"$1\" = \"-c\" ]; then exit 1; fi\n"
            "exec /usr/bin/python3 \"$@\"\n")
    proc = subprocess.run(
        ["bash", str(lab / "start.sh"), "--port", "8028"],
        capture_output=True, text=True, timeout=120,
        env={**os.environ, "PATH": _stub_python_path(tmp_path, stub)})
    assert proc.returncode == 1, proc.stderr[-400:]
    assert "Python 3.11.2" in proc.stderr
    assert "av==19.0.2" in proc.stderr
    assert "Python >= 3.12" in proc.stderr
    assert not (lab / ".venv").exists()
    assert "installing pinned SDK" not in proc.stdout
