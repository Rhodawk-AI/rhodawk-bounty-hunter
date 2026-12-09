"""test_reconftw_enclave_runtime.py — v2.2.0 live-Docker runtime-fix suite.

The live Ubuntu 24.04 + Docker verification of
``rhodawk recon example.com --sandbox --engine reconftw --mode p``
uncovered three REAL container-runtime bugs (all fixed here, all pinned
by regression tests so they can never come back):

  Bug 1 — runner data mount-root off-by-one: runner_home() returned
    <session>/runner-home/.rhodawk while compose mounts $RHODAWK_RUNNER_DATA_DIR
    (= <session>/runner-home) AT the container's $RHODAWK_HOME. The exec
    argv therefore pointed -f/-i/-x/-o at paths that DO NOT exist inside
    rhodawk-enclave-reconftw (reconftw.sh died before any scan) and
    sync_runner_outputs() read a directory the containers never wrote.
    Contract (verified live): container $RHODAWK_HOME ↔ host
    RHODAWK_RUNNER_DATA_DIR ↔ <session>/runner-home.

  Bug 2 — the LOCKED proxychains.conf was dead code at runtime: the
    compiler stamped RHODAWK_RECONFTW_PROXYCHAINS_CONF (host-side path)
    into bundle.env, run_reconftw() dropped that env entirely, and the
    shim exported a DIFFERENT name doing nothing — so proxychains-wrapped
    tools inside the container used the upstream default conf and Plane 3
    Scoped SOCKS5 was never enforced. Now: run_reconftw passes the
    IN-CONTAINER conf path via compose exec -e; the shim exports it as
    PROXYCHAINS_CONF_FILE (proxychains-ng's own lookup) and FAILS CLOSED
    (exit 4) when the conf is requested but missing. The compiled cfg's
    resolvers paths render at in-container paths via compile_bundle(
    container_base=...) — the old host-absolute paths did not exist in
    the container.

  Bug 3 — the reconFTW checkout was read-only for UID 10002: the
    Dockerfile granted only a+rX, but reconftw.sh writes its own state
    (reconftw.db, logs/, per-run dirs) in its startdir even when -o
    redirects outputs — every run died with "Permission denied" on the
    first runtime action. Now the Dockerfile chowns the resolved checkout
    to the runner UID and verifies `test -w` as UID 10002 at build time.

Offline-safe and deterministic: the shim is executed against a FAKE
reconftw checkout, the orchestrator wiring is captured via monkeypatched
exec_in_runner, no Docker daemon is ever needed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
TOOLS_DIR = RHODAWK_DIR / "tools"
for path in (RHODAWK_DIR, TOOLS_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import proxy.enclave as enclave_mod  # noqa: E402
from contracts.scope import CompiledScopeManifest  # noqa: E402
from proxy.enclave import (  # noqa: E402
    EnclaveError,
    EnclaveOrchestrator,
    EnclaveSession,
)
from tools.reconftw_compiler import compile_bundle  # noqa: E402

DOCKER_DIR = REPO_ROOT / "docker" / "enclave"
SHIM_PATH = DOCKER_DIR / "entrypoint-reconftw.sh"
DOCKERFILE_PATH = DOCKER_DIR / "Dockerfile.reconftw"
COMPOSE_PATH = DOCKER_DIR / "docker-compose.yml"

TARGET = "app.rtwtest.example"
TARGET_SLUG = "app_rtwtest_example"          # run_reconftw's dirname contract
CONTAINER_RUN_DIR = (
    f"{EnclaveOrchestrator.RECONFTW_CONTAINER_HOME}"
    f"/recon/{TARGET_SLUG}/reconftw_run")


def _save_manifest(tmp_path, **overrides) -> Path:
    """Same verified-manifest fixture as test_reconftw_enclave_compiler."""
    payload = dict(
        program_handle="rtw-compiler-test",
        program_name="Compiler test program",
        allow_patterns=["*.rtwtest.example"],
        exclude_patterns=["secret.rtwtest.example"],
        excluded_classes=["brute_force", "osint"],
        mandatory_headers={"X-Bug-Bounty": "rtwtest"},
        max_rps=7.5,
    )
    payload.update(overrides)
    manifest = CompiledScopeManifest(**payload)
    return manifest.save(tmp_path / "compiled_scope.json")


def _fake_session(tmp_path, handle="rtwfix") -> EnclaveSession:
    base = tmp_path / "proxy" / handle
    return EnclaveSession(
        handle=handle, project="rhodawk-enclave",
        compose_file=tmp_path / "docker-compose.yml",
        base_dir=base,
        manifest_path=base / "staging" / "compiled_scope.json",
        subnet="10.208.0.0/24", proxy_ip="10.208.0.2", proxy_port=8080,
        audit_log_path=base / "audit" / "audit_chain.jsonl",
        dns_port=53, socks_port=1080, profile="reconftw",
        proxy_user="10001:10001", runner_user="10002:10002",
    )


# ══════════════════════════════════════════════════════════════════════════════
#  Bug 1: the runner data mount root — runner_home(), _compose_env(), the
#  compose mount target and sync_runner_outputs() must all agree with the
#  LIVE contract: container $RHODAWK_HOME ↔ host <session>/runner-home.
# ══════════════════════════════════════════════════════════════════════════════

class TestRunnerDataMountRoot:
    def test_runner_home_is_the_compose_mount_root(self, tmp_path):
        orch = EnclaveOrchestrator(home=tmp_path)
        root = orch.runner_home("rtwfix")
        assert root == tmp_path / "proxy" / "rtwfix" / "runner-home"
        # the old bug: one EXTRA .rhodawk level below the mount root
        assert ".rhodawk" not in root.name
        assert not str(root).endswith(".rhodawk")

    def test_compose_env_stages_the_same_mount_root(self, tmp_path):
        orch = EnclaveOrchestrator(home=tmp_path)
        session = _fake_session(tmp_path)
        env = orch._compose_env(session)
        assert env["RHODAWK_RUNNER_DATA_DIR"] == \
            str(tmp_path / "proxy" / "rtwfix" / "runner-home")

    def test_compose_mounts_runner_data_at_container_home(self):
        """The compose volume must bind the staged runner data dir exactly
        at RECONFTW_CONTAINER_HOME (the reconftw runner's $RHODAWK_HOME)
        — this pairing is what makes the exec paths resolve in-container."""
        text = COMPOSE_PATH.read_text(encoding="utf-8")
        expected = ("${RHODAWK_RUNNER_DATA_DIR:?RHODAWK_RUNNER_DATA_DIR "
                    "must be set to the runner data dir (host-side, chowned "
                    "to RHODAWK_RUNNER_USER)}"
                    ":/tmp/rhodawk-reconftw-home/.rhodawk:rw")
        assert expected in text, \
            "rhodawk-enclave-reconftw must mount the runner data dir at " \
            "/tmp/rhodawk-reconftw-home/.rhodawk"

    def test_sync_runner_outputs_maps_from_the_mount_root(self, tmp_path):
        orch = EnclaveOrchestrator(home=tmp_path)
        runner_home = orch.runner_home("rtwfix")
        (runner_home / "recon" / "sub").mkdir(parents=True)
        (runner_home / "recon" / "sub" / "urls.txt").write_text("u1\n")
        (runner_home / "findings").mkdir(parents=True)
        (runner_home / "findings" / "f.md").write_text("# finding\n")
        copied = orch.sync_runner_outputs("rtwfix")
        assert copied, "outputs written by the container must map back"
        assert (tmp_path / "recon" / "sub" / "urls.txt").read_text() == "u1\n"
        assert (tmp_path / "findings" / "f.md").is_file()


# ══════════════════════════════════════════════════════════════════════════════
#  Bug 1+2 exec wiring: run_reconftw must exec the reconftw runner with
#  IN-CONTAINER paths (mount-root relative) and must DELIVER the locked
#  proxychains conf path via the exec env.
# ══════════════════════════════════════════════════════════════════════════════

class TestRunReconftwExecWiring:
    def _run(self, tmp_path, monkeypatch, mode="p"):
        orch = EnclaveOrchestrator(home=tmp_path)
        session = _fake_session(tmp_path)
        captured: dict = {}

        def fake_exec(handle, command, extra_env=None, project=None,
                      service="rhodawk-runner"):
            captured.update(handle=handle, command=list(command),
                            extra_env=dict(extra_env or {}),
                            service=service)
            return 0

        monkeypatch.setattr(orch, "up", lambda *a, **k: session)
        monkeypatch.setattr(orch, "down", lambda *a, **k: None)
        monkeypatch.setattr(orch, "sync_runner_outputs", lambda handle: [])
        monkeypatch.setattr(orch, "exec_in_runner", fake_exec)
        monkeypatch.setattr(
            enclave_mod, "verify_audit_chain",
            lambda p: types.SimpleNamespace(valid=True,
                                            summary=lambda: "audit ok"))
        manifest = _save_manifest(tmp_path)
        rc, bundle, _session = orch.run_reconftw(
            str(manifest), TARGET, mode=mode, quiet=True)
        return rc, bundle, session, captured

    def test_mode_p_exec_uses_in_container_paths(self, tmp_path,
                                                 monkeypatch):
        rc, bundle, session, captured = self._run(tmp_path, monkeypatch,
                                                  mode="p")
        assert rc == 0
        assert captured["service"] == "rhodawk-enclave-reconftw"
        shim = EnclaveOrchestrator.RECONFTW_SHIM
        assert captured["command"] == [
            shim,
            "-d", TARGET, "-p",
            "-f", f"{CONTAINER_RUN_DIR}/rhodawk_reconftw.cfg",
            "-i", f"{CONTAINER_RUN_DIR}/in_scope.txt",
            "-x", f"{CONTAINER_RUN_DIR}/out_of_scope.txt",
        ], "every -f/-i/-x path must be the IN-CONTAINER mount path " \
           "(mount root + rel), not the host-side runner-home path"
        # v2.3.3 (Issue 4): -o is NEVER on the argv — upstream modes.sh
        # output() deletes the /reconftw/Recon/<domain> workspace BEFORE its
        # post-run writers (hotlist/.log/report + RESULTS) run. The output
        # dir travels via the exec env for the shim-side sync instead.
        assert "-o" not in captured["command"]

    def test_mode_p_delivers_locked_proxychains_conf(self, tmp_path,
                                                     monkeypatch):
        rc, bundle, session, captured = self._run(tmp_path, monkeypatch,
                                                  mode="p")
        assert rc == 0
        assert captured["extra_env"] == {
            "RHODAWK_RECONFTW_PROXYCHAINS_CONF":
                f"{CONTAINER_RUN_DIR}/proxychains.conf",
            # v2.3.3 (Issue 4): the bind-mounted out dir for the shim-side
            # workspace sync (the argv no longer passes -o).
            "RHODAWK_RECONFTW_OUTPUT_DIR":
                f"{CONTAINER_RUN_DIR}/out",
        }, "the locked strict_chain conf must reach the container via " \
           "compose exec -e (Bug 2: it used to be dropped entirely)"

    def test_bundle_lands_at_the_mount_root_and_cfg_uses_container_paths(
            self, tmp_path, monkeypatch):
        rc, bundle, session, captured = self._run(tmp_path, monkeypatch,
                                                  mode="p")
        assert rc == 0
        host_run_dir = tmp_path / "proxy" / session.handle / "runner-home" \
            / "recon" / TARGET_SLUG / "reconftw_run"
        assert bundle.run_dir == host_run_dir, \
            "the bundle must compile under the runner data MOUNT ROOT"
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        # cfg references resolve INSIDE the container (Bug 2, resolvers)
        assert f"resolvers='{CONTAINER_RUN_DIR}/resolvers.txt'" in cfg
        assert f"resolvers_trusted='{CONTAINER_RUN_DIR}" \
               f"/resolvers_trusted.txt'" in cfg
        # ...and never at host-side paths the container cannot see
        assert str(tmp_path) not in cfg, \
            "no host-absolute path may leak into the compiled cfg"

    def test_fail_closed_on_bundle_path_mismatch(self, tmp_path,
                                                 monkeypatch):
        fake_bundle = types.SimpleNamespace(
            run_dir=tmp_path / "elsewhere", target=TARGET, mode="p",
            files={}, disabled_modules=())
        fake = lambda *a, **k: fake_bundle  # noqa: E731
        # the compiler is importable under BOTH module paths (the package
        # path and the pythonpath= namespace path may coexist as distinct
        # module objects) — patch every imported instance so the
        # function-level `from ... import compile_bundle` inside
        # run_reconftw binds the fake no matter which resolution wins
        import importlib
        for modname in ("tools.reconftw_compiler",
                        "rhodawk.tools.reconftw_compiler"):
            try:
                monkeypatch.setattr(importlib.import_module(modname),
                                    "compile_bundle", fake)
            except ImportError:
                pass
        with pytest.raises(EnclaveError, match="fail-closed path mismatch"):
            self._run(tmp_path, monkeypatch, mode="p")


class TestExecInRunnerEnvDelivery:
    def test_extra_env_becomes_compose_exec_e_flags(self, tmp_path,
                                                    monkeypatch):
        base = tmp_path / "proxy" / "h1"
        base.mkdir(parents=True)
        state = {
            "handle": "h1", "project": "proj",
            "compose_file": str(tmp_path / "c.yml"),
            "manifest_path": str(base / "staging" / "m.json"),
            "subnet": "10.208.0.0/24", "proxy_ip": "10.208.0.2",
            "proxy_port": 8080, "dns_port": 53, "socks_port": 1080,
            "profile": "reconftw",
            "audit_log_path": str(base / "audit" / "audit_chain.jsonl"),
            "proxy_user": "10001:10001", "runner_user": "10002:10002",
        }
        (base / "enclave_state.json").write_text(json.dumps(state))

        captured: dict = {}

        class FakePopen:
            def __init__(self, cmd, env=None, **kwargs):  # start_new_session etc.
                captured["cmd"] = list(cmd)
                captured["env"] = env

            def wait(self):
                return 0

        monkeypatch.setattr(enclave_mod.subprocess, "Popen", FakePopen)
        # v2.3.4 QA (Issue 1): exec_in_runner now runs a fail-closed runner CA
        # guard via subprocess.run BEFORE the user command — stub it healthy
        # so this test keeps pinning the env-delivery plumbing of the exec.
        monkeypatch.setattr(
            enclave_mod.subprocess, "run",
            lambda cmd, **kwargs: subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=b"", stderr=b""))
        orch = EnclaveOrchestrator(home=tmp_path)
        rc = orch.exec_in_runner(
            "h1", ["/usr/local/bin/rhodawk-reconftw-entrypoint.sh",
                   "-d", "example.com", "-p"],
            extra_env={"RHODAWK_RECONFTW_PROXYCHAINS_CONF": "/c/pc.conf"},
            service="rhodawk-enclave-reconftw")
        assert rc == 0
        cmd = captured["cmd"]
        assert cmd[:2] == ["docker", "compose"]
        assert "--project-name" in cmd and "proj" in cmd
        assert "exec" in cmd
        e_at = cmd.index("-e")
        assert cmd[e_at + 1] == "RHODAWK_RECONFTW_PROXYCHAINS_CONF=/c/pc.conf"
        t_at = cmd.index("-T")
        assert cmd[t_at + 1] == "rhodawk-enclave-reconftw"
        assert cmd[t_at + 2] == \
            "/usr/local/bin/rhodawk-reconftw-entrypoint.sh"
        assert cmd[t_at + 3:] == ["-d", "example.com", "-p"]


# ══════════════════════════════════════════════════════════════════════════════
#  Bug 2 (shim side): the entrypoint must lock proxychains via
#  PROXYCHAINS_CONF_FILE and FAIL CLOSED when the conf is requested but
#  missing — executed against a FAKE reconftw checkout (no Docker).
# ══════════════════════════════════════════════════════════════════════════════

class TestEntrypointShimProxychains:
    @pytest.fixture()
    def fake_image(self, tmp_path):
        rtw_dir = tmp_path / "opt" / "reconftw"
        rtw_dir.mkdir(parents=True)
        reconftw = rtw_dir / "reconftw.sh"
        reconftw.write_text(
            "#!/bin/bash\n"
            'echo "RTW_ARGS:$@"\n'
            'echo "PROXYCHAINS_CONF_FILE=${PROXYCHAINS_CONF_FILE:-UNSET}"\n'
            'echo "RHODAWK_RECONFTW_PROXYCHAINS='
            '${RHODAWK_RECONFTW_PROXYCHAINS:-UNSET}"\n'
        )
        reconftw.chmod(0o755)
        ca_pub = tmp_path / "capub"
        ca_pub.mkdir()
        (ca_pub / "mitmproxy-ca-cert.pem").write_text("-----BEGIN CERT-----\n")
        return {"rtw_dir": rtw_dir, "ca_pub": ca_pub, "tmp": tmp_path}

    def _run_shim(self, fake_image, conf_value=None):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(fake_image["tmp"]),
            "RHODAWK_PROXY_CA_PUB_DIR": str(fake_image["ca_pub"]),
            "RHODAWK_RECONFTW_HOME": str(fake_image["rtw_dir"]),
        }
        if conf_value is not None:
            env["RHODAWK_RECONFTW_PROXYCHAINS_CONF"] = conf_value
        return subprocess.run(
            ["bash", str(SHIM_PATH), "-d", "example.com", "-p"],
            env=env, capture_output=True, text=True, timeout=60)

    def test_conf_present_locks_proxychains_and_passes_args(
            self, fake_image):
        conf = fake_image["tmp"] / "reconftw_run" / "proxychains.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text("strict_chain\nproxy_dns\n[ProxyList]\n"
                        "socks5 10.208.0.2 1080\n")
        proc = self._run_shim(fake_image, conf_value=str(conf))
        assert proc.returncode == 0, proc.stderr
        assert f"PROXYCHAINS_CONF_FILE={conf}" in proc.stdout
        assert f"RHODAWK_RECONFTW_PROXYCHAINS={conf}" in proc.stdout
        assert "RTW_ARGS:-d example.com -p" in proc.stdout
        assert "proxychains locked" in proc.stderr

    def test_conf_missing_fails_closed_before_reconftw(self, fake_image):
        absent = str(fake_image["tmp"] / "nope" / "proxychains.conf")
        proc = self._run_shim(fake_image, conf_value=absent)
        assert proc.returncode == 4, proc.stderr
        assert "fail-closed" in proc.stderr
        assert absent in proc.stderr
        assert "RTW_ARGS:" not in proc.stdout, \
            "reconftw.sh must NEVER run without the locked proxychains conf"

    def test_no_conf_keeps_idle_passthrough(self, fake_image):
        proc = self._run_shim(fake_image, conf_value=None)
        assert proc.returncode == 0, proc.stderr
        assert "PROXYCHAINS_CONF_FILE=UNSET" in proc.stdout
        assert "RTW_ARGS:-d example.com -p" in proc.stdout


# ══════════════════════════════════════════════════════════════════════════════
#  Bug 2 (compiler side): container_base renders bundle-internal cfg paths
#  at IN-CONTAINER locations; the default stays host-side (back-compat).
# ══════════════════════════════════════════════════════════════════════════════

class TestCompilerContainerBase:
    def test_container_base_renders_in_container_resolvers_paths(
            self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(
            manifest, TARGET, proxy_ip="10.208.0.2", home=tmp_path,
            container_base=CONTAINER_RUN_DIR)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert f"resolvers='{CONTAINER_RUN_DIR}/resolvers.txt'" in cfg
        assert f"resolvers_trusted='{CONTAINER_RUN_DIR}" \
               f"/resolvers_trusted.txt'" in cfg
        # files still land on the host side, content unchanged
        assert bundle.files["resolvers.txt"].read_text().strip() == \
            "10.208.0.2"
        assert bundle.run_dir.is_dir()
        # and the locked conf stays deterministic byte-for-byte
        again = compile_bundle(
            manifest, TARGET, proxy_ip="10.208.0.2", home=tmp_path,
            container_base=CONTAINER_RUN_DIR)
        assert again.files["rhodawk_reconftw.cfg"].read_bytes() == \
            bundle.files["rhodawk_reconftw.cfg"].read_bytes()

    def test_default_keeps_host_side_paths(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, TARGET, proxy_ip="10.208.0.2",
                                home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert f"resolvers='{bundle.files['resolvers.txt']}'" in cfg
        assert str(CONTAINER_RUN_DIR) not in cfg


# ══════════════════════════════════════════════════════════════════════════════
#  Bug 3: the Dockerfile must chown the resolved checkout to the runner UID
#  (reconftw.sh writes reconftw.db / logs in its startdir) and verify the
#  writability as UID 10002 at build time.
# ══════════════════════════════════════════════════════════════════════════════

class TestDockerfileRunnerOwnedCheckout:
    def test_checkout_is_chowned_to_the_runner(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert 'chown -R "${RECONFTW_UID}:${RECONFTW_UID}" "${RTW_REAL}"' \
            in text, "the resolved checkout must be runner-owned " \
            "(reconftw.sh writes reconftw.db/logs in its startdir)"
        assert 'chmod -R a+rX "${RTW_REAL}"' in text, \
            "the checkout must stay readable+traversable for UID 10002"
        # chown happens AFTER the a+rX pass (both contract lines in the
        # same toolchain-hardening RUN layer, chmod first)
        assert text.index('chmod -R a+rX "${RTW_REAL}"') < \
            text.index('chown -R "${RECONFTW_UID}:${RECONFTW_UID}" '
                       '"${RTW_REAL}"')

    def test_build_time_write_verification_as_uid_10002(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert "test -x '${RTW_REAL}/reconftw.sh'" in text
        assert "test -w '${RTW_REAL}'" in text, \
            "the build must FAIL when the checkout is not writable by " \
            "the runner UID (Live-Docker Fix 3)"
        assert "test -r /usr/local/bin/rhodawk-reconftw-entrypoint.sh" in text

    def test_header_documents_the_writability_contract(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert "reconftw.db" in text, \
            "the Dockerfile must document WHY the checkout is chowned"
        assert "Live-Docker" in text or "Fix 3" in text


# ══════════════════════════════════════════════════════════════════════════════
#  Live-Docker Fix 1/2/3 (final round): PID 1 keep-alive dispatch, $HOME/Tools
#  discovery, profile-aware teardown.
# ══════════════════════════════════════════════════════════════════════════════

class TestDockerfileHomeToolDiscovery:
    """Upstream six2dez/reconftw:main keeps ~45 tools in /root/Tools,
    nuclei templates in /root/nuclei-templates and gf patterns in
    /root/.gf, while reconftw.cfg references $HOME/Tools etc. HOME is
    /tmp/rhodawk-reconftw-home — the Dockerfile must publish those trees
    into $HOME (symlinks, read-only) and provide writable caches."""

    def test_home_symlinks_publish_root_tool_trees(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert "ln -sfn /root/Tools /tmp/rhodawk-reconftw-home/Tools" in text, \
            "reconftw.cfg resolves tools=$HOME/Tools — the ~45 /root/Tools " \
            "must be visible at $HOME/Tools (Live-Docker Fix 2)"
        assert ("ln -sfn /root/nuclei-templates "
                "/tmp/rhodawk-reconftw-home/nuclei-templates") in text
        assert "ln -sfn /root/.gf /tmp/rhodawk-reconftw-home/.gf" in text

    def test_root_trees_readable_and_root_traversable(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert "chmod a+x /root" in text, \
            "/root must be traversable for UID 10002"
        # the a+rX loop covers Tools / nuclei-templates / .gf / .config
        assert "/root/Tools" in text and "/root/nuclei-templates" in text
        assert "/root/.gf" in text and "/root/.config" in text

    def test_writable_caches_for_the_runner(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert ('install -d -m 0755 -o "${RECONFTW_UID}" '
                '-g "${RECONFTW_UID}"') in text
        assert "/tmp/rhodawk-reconftw-home/.config" in text, \
            "subfinder/httpx/dnsx/nuclei/katana write configs under $HOME"
        assert "/tmp/rhodawk-reconftw-home/.cache" in text

    def test_non_root_user_contract_untouched(self):
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        assert 'USER "${RECONFTW_UID}"' in text
        assert text.index("USER \"${RECONFTW_UID}\"") > \
            text.index("ln -sfn /root/Tools "
                       "/tmp/rhodawk-reconftw-home/Tools"), \
            "the symlink layer runs as root BEFORE the non-root USER switch"


class TestDownTeardownProfile:
    """Live-Docker Fix 3 (v2.2.0): compose profiles are NOT persisted
    state — `docker compose up --profile reconftw` starts the reconftw
    runner, and a default-profile `docker compose down --remove-orphans`
    would leave it RUNNING, orphaned on the deleted pentest_net. down()
    must mirror the up-time profile stored in enclave_state.json."""

    @staticmethod
    def _write_state(base: Path, profile: str) -> None:
        state = {
            "handle": "prof1", "project": "proj",
            "compose_file": str(base / "compose.yml"),
            "manifest_path": str(base / "staging" / "m.json"),
            "subnet": "10.208.0.0/24", "proxy_ip": "10.208.0.2",
            "proxy_port": 8080, "dns_port": 53, "socks_port": 1080,
            "profile": profile,
            "audit_log_path": str(base / "audit" / "audit_chain.jsonl"),
            "proxy_user": "10001:10001", "runner_user": "10002:10002",
        }
        (base / "enclave_state.json").write_text(json.dumps(state))

    def test_down_passes_up_time_profile(self, tmp_path, monkeypatch):
        base = tmp_path / "proxy" / "prof1"
        base.mkdir(parents=True)
        self._write_state(base, "reconftw")
        captured = {}

        def fake_compose(_self, session, *args, **kwargs):
            captured["args"] = list(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        monkeypatch.setattr(EnclaveOrchestrator, "_compose", fake_compose)
        orch = EnclaveOrchestrator(home=tmp_path)
        assert orch.down("prof1") == 0
        assert captured["args"][:3] == ["--profile", "reconftw", "down"]
        assert "--remove-orphans" in captured["args"]

    def test_down_without_profile_stays_default(self, tmp_path,
                                                monkeypatch):
        base = tmp_path / "proxy" / "prof1"
        base.mkdir(parents=True)
        self._write_state(base, "")
        captured = {}

        def fake_compose(_self, session, *args, **kwargs):
            captured["args"] = list(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        monkeypatch.setattr(EnclaveOrchestrator, "_compose", fake_compose)
        orch = EnclaveOrchestrator(home=tmp_path)
        assert orch.down("prof1") == 0
        assert captured["args"] == ["down", "--remove-orphans"]
