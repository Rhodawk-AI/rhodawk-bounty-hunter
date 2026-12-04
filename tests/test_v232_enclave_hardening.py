"""v2.3.2 enclave/sandbox hardening regression suite (live-VPS E2E batch 2).

Covers the four P0/P1 enclave defects from the dual-agent RCA:

* locked reconFTW bundle never enabled PROXYCHAINS (upstream treats
  proxy_url as Burp-replay-only — proxychains-wrapped tools tried DIRECT
  egress on internal pentest_net and failed);
* URL/port targets were double-prefixed into the locked bundle
  ("https://http://127.0.0.1:18080/" scope evaluation, "-d http://..." for
  reconftw.sh, and a raw-target bundle dir docker cannot bind-mount);
* SIGTERM/SIGINT killed the CLI without running the `finally: down()`
  teardown — all 3 enclave containers stayed running (the RC=124 orphan);
* `proxy up` resolved <handle|path> but status/exec/down took the raw
  value and `down` silently reported rc=0 for an unknown handle.

The docker/compose surface is faked with a stub `docker` binary on PATH;
no Docker daemon is ever contacted.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO / "rhodawk"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))
if str(RHODAWK_DIR / "tools") not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR / "tools"))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from rhodawk.proxy.enclave import (  # noqa: E402
    EnclaveError,
    EnclaveOrchestrator,
)
from tools.reconftw_compiler import compile_bundle  # noqa: E402


@pytest.fixture
def manifest(tmp_path):
    m = CompiledScopeManifest(
        program_handle="v232-fix",
        auth_mode="cli_flags",
        allow_patterns=["127.0.0.1"],
        exclude_patterns=[],
    )
    return Path(m.save(tmp_path / "scope" / "compiled_scope.json"))


@pytest.fixture
def orch(tmp_path):
    return EnclaveOrchestrator(home=tmp_path / "rhodawk-home")


# ─────────────────────────────────────────────────────────────────────
# Locked cfg: PROXYCHAINS=true + offline flags (golden file)
# ─────────────────────────────────────────────────────────────────────

def test_locked_cfg_enables_proxychains_and_offline_flags(tmp_path, manifest):
    bundle = compile_bundle(manifest, "127.0.0.1",
                            home=tmp_path / "rhodawk-home",
                            mode="p")
    cfg = bundle.files["rhodawk_reconftw.cfg"].read_text(encoding="utf-8")
    # Upstream gates scan traffic on PROXYCHAINS (proxy_url is replay-only)
    assert "PROXYCHAINS=true" in cfg
    assert "DNS_RESOLVER=dnsx" in cfg
    # zero-mutation / offline preflight flags stay locked
    for flag in ("update_resolvers=false", "generate_resolvers=false",
                 "upgrade_tools=false", "CHECK_UPDATES=false"):
        assert flag in cfg
    # proxychains.conf rides in the bundle (strict chain → Plane 3 SOCKS5)
    pc = bundle.files["proxychains.conf"].read_text(encoding="utf-8")
    assert "strict_chain" in pc and "proxy_dns" in pc and "socks5 " in pc


def test_locked_cfg_module_disabled_for_passive_mode(tmp_path, manifest):
    bundle = compile_bundle(manifest, "127.0.0.1",
                            home=tmp_path / "rhodawk-home", mode="p")
    cfg = bundle.files["rhodawk_reconftw.cfg"].read_text(encoding="utf-8")
    assert "VULNS_GENERAL=false" in cfg  # recon-side modes force exploit off


# ─────────────────────────────────────────────────────────────────────
# URL / host:port target normalization (fix 8)
# ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected_host", [
    ("http://127.0.0.1:18080", "127.0.0.1"),
    ("https://127.0.0.1/", "127.0.0.1"),
    ("127.0.0.1", "127.0.0.1"),
])
def test_compile_bundle_normalizes_url_targets(tmp_path, manifest,
                                               raw, expected_host):
    bundle = compile_bundle(manifest, raw, home=tmp_path / "rhodawk-home",
                            mode="r")
    assert bundle.target == expected_host
    targets = bundle.files["targets.txt"].read_text(encoding="utf-8").strip()
    assert targets == expected_host
    assert "http://" not in targets and "https://" not in targets
    # the cfg header records the scope-evaluated target (no double prefix)
    cfg = bundle.files["rhodawk_reconftw.cfg"].read_text(encoding="utf-8")
    assert "https://http://" not in cfg


def test_compile_bundle_preserves_port_for_scope_evaluation(tmp_path, manifest):
    # A manifest with a port-narrowed rule must still authorize host:port
    # (and only that port-narrowed form).
    m = CompiledScopeManifest(
        program_handle="port-scope",
        auth_mode="cli_flags",
        allow_patterns=["127.0.0.1:18080"],
        exclude_patterns=[],
    )
    path = Path(m.save(tmp_path / "scope2" / "compiled_scope.json"))
    bundle = compile_bundle(path, "http://127.0.0.1:18080",
                            home=tmp_path / "rhodawk-home", mode="r")
    assert bundle.target == "127.0.0.1"          # -d gets the bare host
    cfg = bundle.files["rhodawk_reconftw.cfg"].read_text(encoding="utf-8")
    assert "# target: 127.0.0.1:18080" in cfg    # scope eval kept the port


# ─────────────────────────────────────────────────────────────────────
# session_dir hardening + shared scope-value resolution (fix 7)
# ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad", ["../escape", "/abs/path.json", "a/b",
                                 "a\\b", "..", "."])
def test_session_dir_rejects_paths_and_traversal(tmp_path, bad):
    orch = EnclaveOrchestrator(home=tmp_path / "h")
    with pytest.raises(EnclaveError):
        orch.session_dir(bad)


def test_session_dir_accepts_safe_handles(tmp_path):
    orch = EnclaveOrchestrator(home=tmp_path / "h")
    assert orch.session_dir("security") == \
        tmp_path / "h" / "proxy" / "security"
    assert orch.session_dir(None) == tmp_path / "h" / "proxy" / "default"


def test_normalize_scope_value_resolves_manifest_path(tmp_path, manifest):
    orch = EnclaveOrchestrator(home=tmp_path / "h")
    assert orch.normalize_scope_value(str(manifest)) == "v232-fix"
    assert orch.normalize_scope_value("security") == "security"
    assert orch.normalize_scope_value(None) is None
    with pytest.raises(EnclaveError):
        orch.normalize_scope_value("/nonexistent/missing.json")


def test_down_unknown_path_fails_closed(tmp_path, orch):
    # A path-shaped --scope that exists nowhere fails at resolution time.
    with pytest.raises(EnclaveError) as excinfo:
        orch.down("/nonexistent/h1_url_scope.json")
    assert "scope manifest file not found" in str(excinfo.value)


def test_down_unknown_handle_fails_closed(tmp_path, orch):
    # The live bug: `proxy down --scope <anything>` printed `[+] enclave
    # down` and exited 0 with zero state — now it raises (engine exits 2).
    with pytest.raises(EnclaveError) as excinfo:
        orch.down("no-such-enclave")
    assert "no enclave state" in str(excinfo.value)


def test_down_all_known_rc0_when_nothing_running(tmp_path, orch):
    assert orch.down(None) == 0


def test_down_with_state_invokes_compose_down_with_profile(tmp_path, orch,
                                                           manifest,
                                                           monkeypatch):
    handle = "v232-fix"
    base = orch._prepare_dirs(handle)
    state = {
        "handle": handle,
        "project": f"rhodawk-enclave-{handle}",
        "compose_file": str(Path("/tmp/fake-compose.yml")),
        "manifest_path": str(manifest),
        "manifest_sha256": "0" * 64,
        "subnet": "10.208.0.0/24",
        "proxy_ip": "10.208.0.2",
        "proxy_port": 8080,
        "dns_port": 53,
        "socks_port": 1080,
        "profile": "reconftw",
        "audit_log_path": str(base / "audit" / "audit_chain.jsonl"),
        "proxy_user": "10001:10001",
        "runner_user": "10002:10002",
    }
    (base / "enclave_state.json").write_text(json.dumps(state),
                                             encoding="utf-8")
    calls = []

    class _Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def _fake_compose(session_obj, *args, **kwargs):
        calls.append(list(args))
        return _Proc()

    monkeypatch.setattr(orch, "_compose", _fake_compose)
    rc = orch.down(str(manifest))  # manifest PATH must resolve to the handle
    assert rc == 0
    assert calls, "compose was never invoked"
    argv = calls[0]
    assert "down" in argv and "--remove-orphans" in argv
    # the up-time profile is mirrored on teardown (orphan-container guard)
    assert "--profile" in argv and "reconftw" in argv


# ─────────────────────────────────────────────────────────────────────
# SIGTERM during a sandboxed reconftw run tears the enclave down (fix 6)
# ─────────────────────────────────────────────────────────────────────

def _make_docker_stub(log_path: Path, tmp_path: Path) -> Path:
    """A `docker` stand-in: records argv, answers healthy, sleeps on exec."""
    stub = tmp_path / "bin" / "docker"
    stub.parent.mkdir(exist_ok=True)
    stub.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$*\" >> '{log_path}'\n"
        "for a in \"$@\"; do\n"
        "  if [ \"$a\" = \"up\" ]; then exit 0; fi\n"
        "  if [ \"$a\" = \"exec\" ]; then sleep 60; exit 0; fi\n"
        "done\n"
        "case \"$*\" in\n"
        '  *"{{.State.Health.Status}}"*) echo "healthy"; exit 0 ;;\n'
        "esac\n"
        "exit 0\n",
        encoding="utf-8")
    stub.chmod(0o755)
    return stub


def test_sigterm_during_run_reconftw_triggers_down(tmp_path, manifest):
    """THE orphaned-containers contract: SIGTERM the process mid-exec and
    the stub compose log MUST show `down --remove-orphans` — the raising
    signal handlers unwind into run_reconftw's finally: down()."""
    compose_log = tmp_path / "docker-log.txt"
    docker_stub = _make_docker_stub(compose_log, tmp_path)
    runner = tmp_path / "run_reconftw_sigterm.py"
    runner.write_text(textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(REPO)!r})
        from rhodawk.proxy.enclave import EnclaveOrchestrator
        orch = EnclaveOrchestrator(home={str(tmp_path / 'rhodawk-home')!r})
        try:
            rc, _bundle, _session = orch.run_reconftw(
                {str(manifest)!r}, "127.0.0.1", mode="r", quiet=True)
            sys.exit(int(rc))
        except KeyboardInterrupt:
            sys.exit(130)
        sys.exit(1)
    """), encoding="utf-8")
    env = {
        "PATH": f"{docker_stub.parent}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "RHODAWK_HOME": str(tmp_path / "rhodawk-home"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.Popen([sys.executable, str(runner)], cwd=str(REPO),
                            env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    # Wait until the (stubbed) compose exec is in flight.
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        log = compose_log.read_text(encoding="utf-8") \
            if compose_log.exists() else ""
        if " exec " in log:
            break
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    time.sleep(0.5)
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=60)
    log = compose_log.read_text(encoding="utf-8") \
        if compose_log.exists() else ""
    assert "down --remove-orphans" in log, (
        f"SIGTERM did not tear the enclave down — compose log:\n{log}\n"
        f"runner stderr:\n{proc.stderr.read()[-3000:]}\n"
        f"runner stdout:\n{proc.stdout.read()[-3000:]}")
    assert proc.returncode == 130, proc.stderr.read()[-3000:]


# ─────────────────────────────────────────────────────────────────────
# Dockerfile / entrypoint / compose static contracts (fix 5)
# ─────────────────────────────────────────────────────────────────────

def test_dockerfile_pins_digest_and_neutralizes_preflight():
    df = (REPO / "docker" / "enclave" / "Dockerfile.reconftw") \
        .read_text(encoding="utf-8")
    # content-digest pin (no bare floating tag default)
    assert "ARG RECONFTW_IMAGE=six2dez/reconftw:main@sha256:" in df
    # git metadata removal + google probe patch + _is_behind_nat stub
    assert 'rm -rf "${RTW_REAL}/.git"' in df
    assert "www\\.google\\.com" in df
    assert "_is_behind_nat() { return 0; }" in df


def test_entrypoint_pre_bakes_plane2_resolvers():
    ep = (REPO / "docker" / "enclave" / "entrypoint-reconftw.sh") \
        .read_text(encoding="utf-8")
    assert "resolvers.txt" in ep
    assert '"${PROXY_IP}"' in ep  # the Plane 2 scoped-DNS address


def test_compose_default_image_is_digest_pinned():
    compose = (REPO / "docker" / "enclave" / "docker-compose.yml") \
        .read_text(encoding="utf-8")
    assert "six2dez/reconftw:main@sha256:" in compose


# ─────────────────────────────────────────────────────────────────────
# Live-VPS fix: -i/-x omitted when the pattern list is empty (0-byte
# files fail upstream's `file` MIME validation before Phase 0 —
# "[FAIL] Out of Scope file is not a text file", rc=3)
# ─────────────────────────────────────────────────────────────────────

def test_bundle_omits_x_when_excludes_empty(tmp_path):
    """exclude_patterns=[] ⇒ the artifact stays on disk but -x is NEVER
    passed (scope still enforced at the 3-plane PEP + recon_fusion)."""
    m = CompiledScopeManifest(program_handle="no-excludes",
                              auth_mode="cli_flags",
                              allow_patterns=["127.0.0.1"],
                              exclude_patterns=[])
    path = Path(m.save(str(tmp_path / "scope" / "no_ex.json")))
    bundle = compile_bundle(path, "127.0.0.1",
                            home=tmp_path / "rhodawk-home", mode="p")
    assert bundle.files["out_of_scope.txt"].is_file()
    assert bundle.files["out_of_scope.txt"].read_text(encoding="utf-8") == ""
    assert bundle.pass_out_of_scope_file is False
    argv = bundle.reconftw_argv()
    assert "-x" not in argv
    # v2.3.3 (Issue 4): -o is NEVER passed (upstream output() deletes the
    # workspace before its post-run writers run) — the out dir travels via
    # RHODAWK_RECONFTW_OUTPUT_DIR to the enclave shim instead.
    assert "-i" in argv and "-f" in argv
    assert "-o" not in argv


def test_bundle_passes_x_when_excludes_present(tmp_path):
    m = CompiledScopeManifest(program_handle="with-excludes",
                              auth_mode="cli_flags",
                              allow_patterns=["127.0.0.1"],
                              exclude_patterns=["excluded.example.com"])
    path = Path(m.save(str(tmp_path / "scope" / "with_ex.json")))
    bundle = compile_bundle(path, "127.0.0.1",
                            home=tmp_path / "rhodawk-home", mode="r")
    content = bundle.files["out_of_scope.txt"].read_text(encoding="utf-8")
    assert content.strip() == "excluded.example.com"  # non-empty TEXT
    assert bundle.pass_out_of_scope_file is True
    argv = bundle.reconftw_argv()
    assert "-x" in argv and "-i" in argv


def test_bundle_omits_i_when_allowlist_empty(tmp_path):
    """The allowlist is mandatory non-empty (fail-closed), but the argv
    guard must never pass a 0-byte -i either."""
    m = CompiledScopeManifest(program_handle="no-allows",
                              auth_mode="cli_flags",
                              allow_patterns=["127.0.0.1"],
                              exclude_patterns=[])
    path = Path(m.save(str(tmp_path / "scope" / "no_al.json")))
    bundle = compile_bundle(path, "127.0.0.1",
                            home=tmp_path / "rhodawk-home", mode="r")
    bundle.pass_in_scope_file = False
    argv = bundle.reconftw_argv()
    assert "-i" not in argv and "-x" not in argv


def test_container_argv_uses_container_paths(tmp_path):
    """run_reconftw rewrites bundle refs to the in-container mount root."""
    m = CompiledScopeManifest(program_handle="paths",
                              auth_mode="cli_flags",
                              allow_patterns=["127.0.0.1"],
                              exclude_patterns=["excluded.example.com"])
    path = Path(m.save(str(tmp_path / "scope" / "p.json")))
    bundle = compile_bundle(path, "127.0.0.1",
                            home=tmp_path / "rhodawk-home", mode="r")
    # v2.3.3 (Issue 4): out_dir stays accepted for backwards compatibility
    # but is NO LONGER rendered onto the argv (no -o) — it reaches the shim
    # via the RHODAWK_RECONFTW_OUTPUT_DIR exec env instead.
    argv = bundle.reconftw_argv(out_dir="/c/run/out", base_dir="/c/run")
    assert argv[argv.index("-f") + 1] == "/c/run/rhodawk_reconftw.cfg"
    assert argv[argv.index("-i") + 1] == "/c/run/in_scope.txt"
    assert argv[argv.index("-x") + 1] == "/c/run/out_of_scope.txt"
    assert "-o" not in argv
