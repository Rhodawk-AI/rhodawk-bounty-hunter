"""test_v233_live_e2e_hotfixes.py — v2.3.3 live-VPS E2E defect regression
suite (all 8 issues, deterministic + offline).

Every test here reproduces a defect OBSERVED on a live VPS E2E run against
rhodawkai.com and locks the fix:

  Issue 1 (CRITICAL)  rhodawk-agent --sandbox dumped the full host env via
                      repr(EnclaveSession) — env is now repr=False AND an
                      allowlist-scrubbed compose env; the banner prints the
                      handle + plane endpoints, never the session object.
  Issue 2 (HIGH)      EnclaveSession passed where a str handle was expected
                      → "[Errno 36] File name too long" on every tool call
                      and silent teardown skip (orphaned containers) —
                      orchestrator methods coerce, the agent teardown always
                      runs (finally + SIGTERM handler) and verifies
                      audit_chain.jsonl.
  Issue 3 (HIGH)      Enclave reconFTW -r/-z hung at `RUN sub_brute` (6h dnsx
                      bruteforce vs ONE Plane-2 resolver) — SUBBRUTE and the
                      permutation loops are OFF by default; opt-in is capped.
  Issue 4 (HIGH)      Enclave reconFTW -p/-w EMPTY_SURFACE: upstream modes.sh
                      output() (triggered by our -o argv) deleted the
                      workspace before hotlist/.log/report + RESULTS ran —
                      argv no longer passes -o; shim syncs the intact
                      workspace; compose/entrypoint export the TLS trust env;
                      fusion ingests webs/webs_all.txt.
  Issue 5 (MEDIUM)    scope-compile --domain A --domain B dropped A — flags
                      are repeatable + comma-separated everywhere.
  Issue 6 (MEDIUM)    `mitmdump not found` under managed-venv installs /
                      sudo secure_path — sys.executable-relative resolution
                      + script PATH fix.
  Issue 7 (LOW)       CAP_DNS_PERMUT SKIPPED_SILENT (_is_behind_nat undefined
                      in delegated mode) — generated prelude wrapper with a
                      guarded stub + DNS_RESOLVER=dnsx in the override cfg.
  Issue 8 (LOW)       install_tools.sh uv --system vs PEP 668 — managed venv
                      wins when present.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
TOOLS_DIR = RHODAWK_DIR / "tools"
PROXY_DIR = RHODAWK_DIR / "proxy"
for _p in (REPO_ROOT, RHODAWK_DIR, TOOLS_DIR, PROXY_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from proxy.config import ProxyConfig, ProxyPolicyOverlay  # noqa: E402
from proxy.policy import ProxyPolicyEngine, ProxyRequestContext  # noqa: E402
from proxy.enclave import (  # noqa: E402
    EnclaveOrchestrator,
    EnclaveSession,
    _clean_compose_env,
    _coerce_handle,
)
from tools.recon_fusion import (  # noqa: E402
    _RTW_FILE_MAP,
    fuse_reconftw_outputs,
    ingest_reconftw_dir,
)
from tools.reconftw_compiler import (  # noqa: E402
    DNS_RESOLVE_TIMEOUT,
    SUBBRUTE_DEFAULT_THREADS,
    SUBBRUTE_ENV,
    SUBBRUTE_MAX_RATE_LIMIT,
    SUBBRUTE_TIMEOUT,
    compile_bundle,
    main as compiler_main,
)
from tools import capability_registry as reg  # noqa: E402
from tools import rtw_adapter as adp  # noqa: E402
from tools.scope_compiler import (  # noqa: E402
    flatten_cli_patterns,
    main as scope_compiler_main,
)

# The dummy secret values used across the leak assertions. These are NEVER
# real credentials — they exist so a single substring check (SECRET_VALUE)
# proves no host-env value can reach a repr/stdout channel.
SECRET_LLM = "nvapi-SECRET-TEST-0123456789"
SECRET_NIM = "nvapi-SECRET-2"
SECRET_H1 = "h1-SECRET-TOKEN"
SECRET_ANTHROPIC = "sk-ant-SECRET"
ISSUE1_SECRET_ENV = {
    "NVIDIA_API_KEY": SECRET_LLM,
    "NVIDIA_NIM_API_KEY": SECRET_LLM,
    "NIM_KEY_1": SECRET_NIM,
    "NIM_KEY_2": SECRET_NIM,
    "NIM_KEY_3": SECRET_NIM,
    "NIM_KEY_4": SECRET_NIM,
    "NIM_KEY_5": SECRET_NIM,
    "OPENAI_API_KEY": SECRET_ANTHROPIC,
    "ANTHROPIC_API_KEY": SECRET_ANTHROPIC,
    "GROQ_API_KEY": SECRET_ANTHROPIC,
    "H1_API_TOKEN": SECRET_H1,
    "HACKERONE_TOKEN": SECRET_H1,
    "BUGCROWD_TOKEN": SECRET_H1,
    "GH_TOKEN": SECRET_H1,
    "GITHUB_TOKEN": SECRET_H1,
    "AWS_SECRET_ACCESS_KEY": SECRET_H1,
}
ALL_SECRETS = (SECRET_LLM, SECRET_NIM, SECRET_H1, SECRET_ANTHROPIC)

REPO_ENCLAVE_DIR = REPO_ROOT / "docker" / "enclave"


def _save_manifest(tmp_path, **overrides) -> Path:
    payload = dict(
        program_handle="v233-hotfix-test",
        program_name="v2.3.3 hotfix test program",
        allow_patterns=["*.rtwtest.example"],
        exclude_patterns=["secret.rtwtest.example"],
        excluded_classes=[],
        mandatory_headers={"X-Bug-Bounty": "rtwtest"},
        max_rps=7.5,
    )
    payload.update(overrides)
    manifest = CompiledScopeManifest(**payload)
    return manifest.save(tmp_path / "compiled_scope.json")


# ── Issue 1: EnclaveSession env / repr must never expose host secrets ────────

class TestIssue1SecretLeak:
    def test_session_repr_and_str_never_leak_env(self, monkeypatch,
                                                 tmp_path):
        for key, val in ISSUE1_SECRET_ENV.items():
            monkeypatch.setenv(key, val)
        monkeypatch.setenv("RHODAWK_PROXY_IP", "10.208.0.2")
        session = EnclaveSession(
            handle="rhodawkai", project="rhodawk-enclave-rhodawkai",
            compose_file=tmp_path / "docker-compose.yml",
            base_dir=tmp_path, manifest_path=tmp_path / "m.json",
            subnet="10.208.0.0/24", proxy_ip="10.208.0.2", proxy_port=8080,
            audit_log_path=tmp_path / "audit_chain.jsonl",
        )
        session.env = _clean_compose_env()
        rendered = f"{session!r} {session!s} {session.env!r}"
        for secret in ALL_SECRETS:
            assert secret not in rendered
        # and the dataclass itself must structurally strip env from repr
        assert "env" not in repr(session)
        # even a logger-style exception interpolation stays clean
        try:
            raise RuntimeError(f"boot failed for {session!r}")
        except RuntimeError as exc:
            for secret in ALL_SECRETS:
                assert secret not in str(exc)

    def test_clean_compose_env_is_allowlist_not_environ_copy(self,
                                                             monkeypatch):
        for key, val in ISSUE1_SECRET_ENV.items():
            monkeypatch.setenv(key, val)
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        monkeypatch.setenv("HOME", "/root")
        monkeypatch.setenv("DOCKER_HOST", "unix:///run/docker.sock")
        monkeypatch.setenv("COMPOSE_PROJECT_NAME", "rhodawk-enclave-x")
        monkeypatch.setenv("XDG_DATA_HOME", "/tmp/xdg")
        monkeypatch.setenv("RHODAWK_PROXY_IP", "10.208.0.2")
        monkeypatch.setenv("RHODAWK_ENCLAVE_PROJECT", "rhodawk-enclave-x")
        env = _clean_compose_env()
        # every secret family stripped
        for key in ISSUE1_SECRET_ENV:
            assert key not in env, key
        for secret in ALL_SECRETS:
            assert secret not in json.dumps(env)
        # docker/compose plumbing + POSIX basics survive
        for key in ("PATH", "HOME", "DOCKER_HOST", "COMPOSE_PROJECT_NAME",
                    "XDG_DATA_HOME", "RHODAWK_PROXY_IP",
                    "RHODAWK_ENCLAVE_PROJECT"):
            assert env.get(key) == os.environ[key], key

    def test_agent_banner_prints_handle_and_planes_not_repr(self,
                                                            monkeypatch,
                                                            tmp_path,
                                                            capsys):
        """The startup banner interpolates session.handle + plane endpoints —
        never the EnclaveSession object (the live leak vector)."""
        import agent  # heavy module — same flat import as the other suites

        audit_path = tmp_path / "audit" / "audit_chain.jsonl"
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        audit_path.write_text("")
        fake_session = EnclaveSession(
            handle="rhodawkai", project="rhodawk-enclave-rhodawkai",
            compose_file=tmp_path / "dc.yml", base_dir=tmp_path,
            manifest_path=tmp_path / "m.json", subnet="10.208.0.0/24",
            proxy_ip="10.208.0.2", proxy_port=8080,
            audit_log_path=audit_path,
        )
        fake_session.env = dict(ISSUE1_SECRET_ENV)  # what up() used to carry

        class _FakeOrch:
            def __init__(self):
                self.down_calls = []

            def down(self, session):
                self.down_calls.append(session)
                return 0

        fake_orch = _FakeOrch()
        monkeypatch.setenv("OPENAI_API_KEY", SECRET_ANTHROPIC)
        monkeypatch.setattr(agent, "_start_sandbox_enclave",
                            lambda scope, target: (fake_orch, fake_session))
        created = {}

        def _fake_runner_cls(orch, handle):
            created["orch"] = orch
            created["handle"] = handle

            def _runner(tool_name, args, domain):
                return "sandbox ok"

            return _runner

        monkeypatch.setattr(agent, "EnclaveToolRunner", _fake_runner_cls)

        def _fake_hunt(*args, **kwargs):
            raise agent.BudgetExceededError("24h budget exhausted")

        monkeypatch.setattr(agent, "run_agent_hunt", _fake_hunt)
        monkeypatch.setattr(sys, "argv", [
            "rhodawk-agent", "--target", "rhodawkai.com", "--provider",
            "openai", "--model", "m-test", "--sandbox", "--max-steps", "2",
            "--max-cost-usd", "1.0",
        ])

        with pytest.raises(SystemExit) as excinfo:
            agent.main()
        assert excinfo.value.code == 4  # budget halt path
        out = capsys.readouterr().out
        # clean, concise banner: handle + planes, no object repr
        assert ("[Agent] Sandbox: 3-plane enclave 'rhodawkai' up "
                "(http=http://10.208.0.2:8080 dns=10.208.0.2:53 "
                "socks5=socks5://10.208.0.2:1080)") in out
        assert "EnclaveSession(" not in out
        for secret in ALL_SECRETS:
            assert secret not in out
        assert "OPENAI_API_KEY" not in out.split("Provider:")[0]
        # the tool runner received a CLEAN STR HANDLE, not the session object
        assert created["handle"] == "rhodawkai"
        assert isinstance(created["handle"], str)
        assert len(created["handle"]) < 255  # no [Errno 36] possible
        # ...and the teardown ran in the finally block (Issue 2, budget halt)
        assert fake_orch.down_calls == [fake_session]

    def test_agent_banner_source_has_no_session_interpolation(self):
        source = (RHODAWK_DIR / "agent.py").read_text(encoding="utf-8")
        assert "enclave_session.proxy_url()" in source
        assert "enclave_session.dns_addr()" in source
        assert "enclave_session.socks_url()" in source
        # the old leaky form must be gone
        assert "'{handle}' up — " not in source


# ── Issue 2: handle coercion + guaranteed teardown ───────────────────────────

class TestIssue2HandleCoercionAndTeardown:
    @staticmethod
    def _make_orch_with_state(tmp_path, monkeypatch):
        orch = EnclaveOrchestrator(home=tmp_path / "rhodawk-home")
        base = orch.session_dir("coerce1")
        base.mkdir(parents=True, exist_ok=True)
        state = {
            "handle": "coerce1",
            "project": "rhodawk-enclave-coerce1",
            "compose_file": str(tmp_path / "docker-compose.yml"),
            "manifest_path": str(tmp_path / "m.json"),
            "subnet": "10.208.0.0/24",
            "proxy_ip": "10.208.0.2",
            "proxy_port": 8080,
            "dns_port": 53,
            "socks_port": 1080,
            "audit_log_path": str(base / "audit" / "audit_chain.jsonl"),
            "profile": "",
            "proxy_user": "10001:10001",
            "runner_user": "10002:10002",
        }
        (base / "enclave_state.json").write_text(json.dumps(state))

        session = EnclaveSession(
            handle="coerce1", project="rhodawk-enclave-coerce1",
            compose_file=tmp_path / "docker-compose.yml", base_dir=base,
            manifest_path=tmp_path / "m.json", subnet="10.208.0.0/24",
            proxy_ip="10.208.0.2", proxy_port=8080,
            audit_log_path=base / "audit" / "audit_chain.jsonl",
        )
        return orch, session

    def test_coerce_handle_helper(self):
        session = EnclaveSession(
            handle="abc", project="p", compose_file=None, base_dir=None,
            manifest_path=None, subnet="s", proxy_ip="1.2.3.4",
            proxy_port=8080, audit_log_path=None,
        )
        assert _coerce_handle(session) == "abc"
        assert _coerce_handle("abc") == "abc"
        assert _coerce_handle(None) == ""
        assert _coerce_handle("") == ""

    def test_orchestrator_methods_accept_session_objects(self, tmp_path,
                                                         monkeypatch):
        import proxy.enclave as enclave_mod

        orch, session = self._make_orch_with_state(tmp_path, monkeypatch)
        captured = {}

        def _fake_compose(sess, *args, **kwargs):
            captured["project"] = sess.project
            captured["cmd"] = list(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        monkeypatch.setattr(orch, "_compose", _fake_compose)
        monkeypatch.setattr(enclave_mod, "_detect_docker", lambda: None)

        # down(EnclaveSession) — the exact call the agent finally-block makes
        rc = orch.down(session)
        assert rc == 0
        assert captured["project"] == "rhodawk-enclave-coerce1"
        assert "down" in captured["cmd"]
        for part in captured["cmd"]:
            assert len(str(part)) < 255
            assert "EnclaveSession(" not in str(part)

        # status(EnclaveSession) — docker is absent in the test sandbox:
        # fake the `docker ps` probe (the session coercion is the contract)
        def _fake_run(cmd, **kwargs):
            if "ps" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(enclave_mod.subprocess, "run", _fake_run)
        st = orch.status(session)
        assert st["enclaves"][0]["handle"] == "coerce1"

        # runner_home / sync_runner_outputs(EnclaveSession)
        assert orch.runner_home(session).name == "runner-home"
        assert "coerce1" in str(orch.runner_home(session))
        assert orch.sync_runner_outputs(session) == []

        # exec_in_runner(EnclaveSession, ...) — the [Errno 36] crash site:
        # the compose exec argv must stay clean and short.
        popen_cmds = []

        class _FakeProc:
            def __init__(self, cmd):
                self.pid = 4242
                popen_cmds.append(list(cmd))

            def wait(self):
                return 0

        monkeypatch.setattr(enclave_mod.subprocess, "Popen",
                            lambda cmd, **kw: _FakeProc(cmd))
        rc = orch.exec_in_runner(session, ["true"])
        assert rc == 0
        cmd = popen_cmds[0]
        assert "rhodawk-enclave-coerce1" in cmd
        assert "exec" in cmd and "-T" in cmd and "rhodawk-runner" in cmd
        for part in cmd:
            assert len(str(part)) < 255, part
            assert "EnclaveSession(" not in str(part)

    def test_down_always_runs_in_finally(self, monkeypatch, tmp_path,
                                         capsys):
        """(a) normal completion, (b) tool exception, (c) budget halt —
        orch.down MUST run in every path (the orphaned-container bug)."""
        import agent

        audit_path = tmp_path / "audit" / "audit_chain.jsonl"
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        audit_path.write_text("")

        class _FakeOrch:
            def __init__(self):
                self.down_calls = 0

            def down(self, session):
                self.down_calls += 1
                return 0

        def _run_main(scenario, monkeypatch):
            fake_orch = _FakeOrch()
            fake_session = EnclaveSession(
                handle="rhodawkai", project="p",
                compose_file=tmp_path / "dc.yml", base_dir=tmp_path,
                manifest_path=tmp_path / "m.json", subnet="10.208.0.0/24",
                proxy_ip="10.208.0.2", proxy_port=8080,
                audit_log_path=audit_path,
            )
            monkeypatch.setenv("OPENAI_API_KEY", SECRET_ANTHROPIC)
            monkeypatch.setattr(agent, "_start_sandbox_enclave",
                                lambda scope, target:
                                (fake_orch, fake_session))
            monkeypatch.setattr(agent, "EnclaveToolRunner",
                                lambda orch, handle:
                                (lambda *a, **k: "ok"))
            if scenario == "normal":
                def hunt(*a, **k):
                    return {"status": "ok", "domain": "rhodawkai.com",
                            "steps": 1, "findings": 0, "run_cost_usd": 0.0}
            elif scenario == "tool_exc":
                def hunt(*a, **k):
                    raise RuntimeError("tool exploded")
            else:
                def hunt(*a, **k):
                    raise agent.BudgetExceededError("over budget")
            monkeypatch.setattr(agent, "run_agent_hunt", hunt)
            monkeypatch.setattr(sys, "argv", [
                "rhodawk-agent", "--target", "rhodawkai.com", "--provider",
                "openai", "--model", "m-test", "--sandbox",
                "--max-steps", "1", "--max-cost-usd", "1.0",
            ])
            return fake_orch

        # (a) normal completion → exit 0 (no SystemExit)
        fake_orch = _run_main("normal", monkeypatch)
        agent.main()
        assert fake_orch.down_calls == 1
        capsys.readouterr()

        # (b) unhandled tool exception → exit 1, teardown STILL runs
        fake_orch = _run_main("tool_exc", monkeypatch)
        with pytest.raises(SystemExit) as excinfo:
            agent.main()
        assert excinfo.value.code == 1
        assert fake_orch.down_calls == 1
        capsys.readouterr()

        # (c) budget halt → exit 4, teardown STILL runs + audit verified
        fake_orch = _run_main("budget", monkeypatch)
        with pytest.raises(SystemExit) as excinfo:
            agent.main()
        assert excinfo.value.code == 4
        assert fake_orch.down_calls == 1
        out = capsys.readouterr().out
        assert "audit chain" in out  # verified before returning

    def test_sigterm_install_and_restore_wired_in_main(self):
        source = (RHODAWK_DIR / "agent.py").read_text(encoding="utf-8")
        assert "_install_graceful_signal_handlers" in source
        assert "_restore_signal_handlers" in source
        # the finally block must own the teardown + audit verification
        assert "_verify_sandbox_audit_chain" in source


# ── Issue 3: heavy DNS bruteforce off by default, capped when opted in ───────

class TestIssue3Subbrute:
    @pytest.mark.parametrize("mode", ["r", "z", "p", "s", "a"])
    def test_cfg_disables_subbrute_by_default(self, tmp_path, monkeypatch,
                                              mode):
        monkeypatch.delenv(SUBBRUTE_ENV, raising=False)
        manifest = _save_manifest(tmp_path / mode)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", mode=mode,
                                home=tmp_path / mode)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert "SUBBRUTE=false" in cfg, mode
        assert "SUBPERMUTE=false" in cfg, mode
        assert "SUBREGEXPERMUTE=false" in cfg, mode
        # conservative caps for the single Plane-2 forwarder (no 6h loop)
        assert f"DNSX_THREADS={SUBBRUTE_DEFAULT_THREADS}" in cfg
        assert f"DNS_BRUTE_TIMEOUT={SUBBRUTE_TIMEOUT}" in cfg
        assert f"DNS_RESOLVE_TIMEOUT={DNS_RESOLVE_TIMEOUT}" in cfg
        rate_line = [ln for ln in cfg.splitlines()
                     if ln.startswith("DNSX_RATE_LIMIT=")][0]
        assert int(rate_line.split("=", 1)[1]) <= SUBBRUTE_MAX_RATE_LIMIT
        assert bundle.subbrute_enabled is False
        # the opt-in env flag must not be SET by any generated config line
        # (it only appears inside the explanatory comment)
        assert not re.search(rf"^{SUBBRUTE_ENV}=", cfg, re.M)

    def test_opt_in_reenables_with_safe_caps(self, tmp_path, monkeypatch):
        monkeypatch.setenv(SUBBRUTE_ENV, "1")
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", mode="r",
                                home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert "SUBBRUTE=true" in cfg
        # parse the ACTIVE (non-comment) config lines only — the explanatory
        # comment intentionally cites the upstream defaults being capped.
        active = {ln.split("=", 1)[0]: ln.split("=", 1)[1]
                  for ln in cfg.splitlines()
                  if ln and not ln.startswith("#") and "=" in ln}
        assert active.get("SUBBRUTE") == "true"
        assert active.get("DNSX_THREADS") == str(SUBBRUTE_DEFAULT_THREADS)
        assert "DNSX_THREADS=100" not in active.values()
        assert active.get("DNS_BRUTE_TIMEOUT") == SUBBRUTE_TIMEOUT
        assert active.get("DNS_BRUTE_TIMEOUT") != "6h"
        rate = int(active["DNSX_RATE_LIMIT"])
        assert rate <= SUBBRUTE_MAX_RATE_LIMIT
        assert rate <= int(bundle.max_rps)        # never past manifest max_rps
        assert bundle.subbrute_enabled is True

    def test_bundle_locked_line_reports_subbrute_state(self, tmp_path,
                                                       monkeypatch, capsys):
        monkeypatch.delenv(SUBBRUTE_ENV, raising=False)
        manifest = _save_manifest(tmp_path)
        rc = compiler_main(["--scope", str(manifest),
                            "--target", "app.rtwtest.example",
                            "--home", str(tmp_path)])
        assert rc == 0
        out = capsys.readouterr().out
        assert "reconftw bundle locked" in out
        assert "dns bruteforce (subbrute): disabled" in out

        monkeypatch.setenv(SUBBRUTE_ENV, "1")
        manifest2 = _save_manifest(tmp_path / "optin")
        rc = compiler_main(["--scope", str(manifest2),
                            "--target", "app.rtwtest.example",
                            "--home", str(tmp_path / "optin")])
        assert rc == 0
        out = capsys.readouterr().out
        assert "dns bruteforce (subbrute): ENABLED (capped" in out


# ── Issue 4: -o lifecycle, shim sync, TLS trust env, fusion ingestion ────────

class TestIssue4OutputLifecycle:
    def test_reconftw_argv_never_passes_o(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", home=tmp_path)
        for kwargs in ({}, {"base_dir": "/in/container/run"},
                       {"out_dir": tmp_path / "out",
                        "base_dir": "/in/container/run"}):
            argv = bundle.reconftw_argv(**kwargs)
            assert "-o" not in argv, argv
            assert argv[0] == "-d" and argv[1] == "app.rtwtest.example"
            assert argv[2] == "-r"
            assert f"-f" in argv

    def test_run_reconftw_wiring_uses_output_dir_env(self):
        source = (RHODAWK_DIR / "proxy" / "enclave.py").read_text(
            encoding="utf-8")
        # the exec carries the output dir for the shim-side sync…
        assert '"RHODAWK_RECONFTW_OUTPUT_DIR"' in source
        # …and the argv call site no longer passes out_dir (no -o upstream)
        assert 'bundle.reconftw_argv(\n                base_dir=' in source
        assert 'bundle.reconftw_argv(\n                out_dir=' not in source

    def test_shim_syncs_workspace_and_never_deletes_it(self):
        shim = (REPO_ENCLAVE_DIR / "entrypoint-reconftw.sh").read_text(
            encoding="utf-8")
        assert 'RHODAWK_RECONFTW_OUTPUT_DIR' in shim
        # non-exec run so the sync happens AFTER reconftw.sh exits
        assert 'bash ./reconftw.sh "$@"' in shim
        assert 'RTW_RC' in shim
        # the intact default workspace is copied into the bind-mounted dir
        assert 'cp -a "${RTW_WS}/."' in shim
        assert 'RTW_HOME}/Recon/${RTW_DOMAIN}' in shim
        # legacy manual -o still forwarded (never silently dropped)
        assert '-o' in shim
        subprocess.run(["bash", "-n", str(REPO_ENCLAVE_DIR /
                                          "entrypoint-reconftw.sh")],
                       check=True)

    def test_compose_exports_tls_and_proxy_env_for_reconftw(self):
        compose = (REPO_ENCLAVE_DIR / "docker-compose.yml").read_text(
            encoding="utf-8")
        m = re.search(r"^  rhodawk-enclave-reconftw:.*?(?=^  \w|\Z)",
                      compose, re.S | re.M)
        assert m, "reconftw service section not found"
        section = m.group(0)
        for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
                    "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY"):
            assert f"{var}:" in section, var
        assert "/etc/rhodawk/ca/mitmproxy-ca-cert.pem" in section

    def test_entrypoint_exports_tls_and_proxy_env(self):
        shim = (REPO_ENCLAVE_DIR / "entrypoint-reconftw.sh").read_text(
            encoding="utf-8")
        # the shim exports the CA trio in one export line + the proxy pair
        for var in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
                    "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY"):
            assert f"{var}=" in shim, var
        assert "export SSL_CERT_FILE=" in shim
        assert "export HTTP_PROXY=" in shim

    def test_dockerfile_precreates_writable_recon_workspace(self):
        dockerfile = (REPO_ENCLAVE_DIR / "Dockerfile.reconftw").read_text(
            encoding="utf-8")
        assert 'install -d -m 0755 -o "${RECONFTW_UID}"' in dockerfile
        assert '"${RTW_REAL}/Recon"' in dockerfile

    def test_fusion_ingests_webs_all_txt(self, tmp_path):
        assert "webs/webs_all.txt" in _RTW_FILE_MAP["webs"]
        out = tmp_path / "out"
        (out / "subdomains").mkdir(parents=True)
        (out / "webs").mkdir(parents=True)
        (out / "subdomains" / "subdomains.txt").write_text(
            "rhodawkai.com\nsub.rhodawkai.com\n")
        (out / "webs" / "webs_all.txt").write_text(
            "https://rhodawkai.com [200] [Home] [Nginx] [1234]\n"
            "https://sub.rhodawkai.com [404] [] [0]\n")
        (out / "webs" / "url_extract.txt").write_text(
            "https://rhodawkai.com/api/v1/users?utm_source=x\n")
        ingested = ingest_reconftw_dir(out, None, "rhodawkai.com")
        assert len(ingested["subdomains"]) == 2
        assert len(ingested["hosts"]) == 2
        assert len(ingested["urls"]) == 1
        truth, _delta = fuse_reconftw_outputs(out, "rhodawkai.com",
                                              home=tmp_path / "home")
        counts = truth["counts"]
        assert counts["subdomains"] == 2
        assert counts["live_hosts"] == 2
        assert counts["unique_urls"] == 1
        # a live target with real probe evidence is NOT EMPTY_SURFACE
        assert truth["status"] == "OK"
        assert truth["tool_health"] == []
        live = [h for h in truth["hosts"] if h["status_code"] is not None]
        assert len(live) == 2


# ── Issue 5: repeatable + comma-separated --domain / --exclude ───────────────

class TestIssue5ScopeCompileFlags:
    def test_flatten_cli_patterns_unit(self):
        assert flatten_cli_patterns(None) == []
        assert flatten_cli_patterns("") == []
        assert flatten_cli_patterns("a.example,b.example") == \
            ["a.example", "b.example"]
        assert flatten_cli_patterns(["a.example,b.example",
                                     "*.c.example"]) == \
            ["a.example", "b.example", "*.c.example"]
        assert flatten_cli_patterns(["a.example", "b.example"]) == \
            ["a.example", "b.example"]
        # whitespace stripped, empties dropped, dedup preserving order
        assert flatten_cli_patterns([" x.example ,  x.example , ",
                                     "y.example"]) == \
            ["x.example", "y.example"]

    def test_scope_compiler_cli_repeatable_and_comma(self, tmp_path):
        out = tmp_path / "manifest.json"
        rc = scope_compiler_main([
            "--domain", "a.example,b.example",
            "--domain", "*.c.example",
            "--exclude", "x.example",
            "--exclude", "y.example",
            "--handle", "testprog",
            "--output", str(out),
        ])
        assert rc == 0
        manifest = CompiledScopeManifest.load(str(out),
                                              require_valid_hash=False)
        # the manifest normalizes pattern ORDER — presence + count is the
        # Issue 5 contract (nothing dropped, nothing overwritten)
        assert sorted(manifest.allow_patterns) == \
            sorted(["a.example", "b.example", "*.c.example"])
        assert sorted(manifest.exclude_patterns) == \
            sorted(["x.example", "y.example"])

    def test_engine_cmd_scope_compile_repeatable(self, tmp_path, capsys):
        import engine as engine_mod

        out = tmp_path / "engine-manifest.json"
        args = argparse.Namespace(
            patterns=["rhodawkai.com,*.rhodawkai.com", "*.extra.example"],
            exclude=["excluded.rhodawkai.com", "also.excluded.example"],
            handle_override="", output=str(out),
        )
        engine_mod.cmd_scope_compile(args)
        text = capsys.readouterr().out
        assert "allow patterns: 3" in text
        assert "exclude patterns: 2" in text
        manifest = CompiledScopeManifest.load(str(out),
                                              require_valid_hash=False)
        assert sorted(manifest.allow_patterns) == \
            sorted(["rhodawkai.com", "*.rhodawkai.com", "*.extra.example"])
        assert sorted(manifest.exclude_patterns) == \
            sorted(["excluded.rhodawkai.com", "also.excluded.example"])

    def test_engine_argparse_declares_repeatable_flags(self):
        source = (RHODAWK_DIR / "engine.py").read_text(encoding="utf-8")
        # --domain / --exclude on scope-compile are action="append"
        assert re.search(
            r'"--domain", "--patterns", dest="patterns", default=None,\s*'
            r'action="append"', source)
        assert re.search(
            r'"--exclude", dest="exclude", default=None, action="append"',
            source)
        # ...and the help text says repeatable
        assert "repeatable and/or comma-separated allow" in source
        assert "Repeatable and/or comma-separated exclude" in source
        compiler_src = (TOOLS_DIR / "scope_compiler.py").read_text(
            encoding="utf-8")
        assert 'action="append"' in compiler_src


# ── Issue 6: managed-venv mitmdump resolution ────────────────────────────────

class TestIssue6MitmdumpResolution:
    def test_find_mitmdump_resolves_next_to_executable(self, tmp_path,
                                                       monkeypatch):
        import supervisor as supervisor_mod

        fake_bin = tmp_path / "venv" / "bin"
        fake_bin.mkdir(parents=True)
        mitmdump = fake_bin / "mitmdump"
        mitmdump.write_text("#!/bin/sh\n")
        mitmdump.chmod(0o755)
        monkeypatch.setattr(sys, "executable", str(fake_bin / "python"))
        monkeypatch.setenv("PATH", "")  # sudo secure_path scenario
        found = supervisor_mod.find_mitmdump()
        assert found is not None
        assert Path(found).name == "mitmdump"
        assert found.startswith(str(fake_bin))

    def test_find_mitmdump_falls_back_to_path(self, tmp_path, monkeypatch):
        import supervisor as supervisor_mod

        fake_bin = tmp_path / "venv" / "bin"
        fake_bin.mkdir(parents=True)
        monkeypatch.setattr(sys, "executable", str(fake_bin / "python"))
        path_bin = tmp_path / "pathbin"
        path_bin.mkdir()
        mitmdump = path_bin / "mitmdump"
        mitmdump.write_text("#!/bin/sh\n")
        mitmdump.chmod(0o755)
        monkeypatch.setenv("PATH", str(path_bin))
        assert supervisor_mod.find_mitmdump() == str(mitmdump)

    def test_find_mitmdump_none_when_absent_everywhere(self, tmp_path,
                                                       monkeypatch):
        import supervisor as supervisor_mod

        fake_bin = tmp_path / "venv" / "bin"
        fake_bin.mkdir(parents=True)
        monkeypatch.setattr(sys, "executable", str(fake_bin / "python"))
        monkeypatch.setenv("PATH", "")
        assert supervisor_mod.find_mitmdump() is None

    def test_engine_proxy_start_failfast_and_script_path_fix(self):
        engine_src = (RHODAWK_DIR / "engine.py").read_text(encoding="utf-8")
        assert "supervisor_mod.find_mitmdump() is None" in engine_src
        script_src = (REPO_ROOT / "scripts" /
                      "verify_prompt_injection_immunity.sh").read_text(
                          encoding="utf-8")
        assert 'readlink -f "$(command -v rhodawk)"' in script_src
        assert 'export PATH="${_RHODAWK_BIN_DIR}:${PATH}"' in script_src


# ── Issue 7: delegated _is_behind_nat prelude wrapper ────────────────────────

class TestIssue7IsBehindNat:
    def test_override_cfg_pins_dns_resolver(self):
        text = adp.override_cfg_text(reg.CAPABILITIES["CAP_DNS_PERMUT"])
        # auto mode calls _is_behind_nat() — the delegation pins dnsx
        assert "DNS_RESOLVER=dnsx" in text

    def test_delegate_wrapper_text_defines_guarded_stub(self):
        text = adp.delegate_wrapper_text(
            ["bash", "/opt/reconftw/reconftw.sh", "-d", "x.example",
             "-c", "sub_permut", "-f", "/tmp/wd/rtw_override.cfg",
             "-o", "/tmp/wd"])
        # guarded: ONLY defined when upstream didn't already declare it
        assert ("declare -F _is_behind_nat >/dev/null 2>&1 || "
                "_is_behind_nat() { return 1; }") in text
        assert text.count("_is_behind_nat") >= 1
        assert "exec bash /opt/reconftw/reconftw.sh -d x.example" in text
        # argv shell-quoted verbatim, no re-ordering
        assert "-c sub_permut" in text

    def test_wrapper_execution_defines_is_behind_nat_before_module(
            self, tmp_path):
        """Run the generated wrapper for a delegated sub_permut-style call
        and prove _is_behind_nat IS defined inside the child before the
        'module' runs (the exact live failure: 'command not found')."""
        workdir = tmp_path / "wd"
        workdir.mkdir()
        stub = tmp_path / "stub_module.sh"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            "# delegated reconFTW 'module' — reproduces utils.sh's probe\n"
            'if declare -F _is_behind_nat >/dev/null 2>&1; then\n'
            '    echo "NAT_HELPER_DEFINED"\n'
            'else\n'
            '    echo "_is_behind_nat: command not found"\n'
            "fi\n"
            'echo "PRELUDE=${RHODAWK_RTW_DELEGATE_PRELUDE:-unset}"\n'
            'echo "FN=$1"\n'
        )
        stub.chmod(0o755)
        wrapper = adp.write_delegate_wrapper(
            workdir, ["bash", str(stub), "sub_permut"])
        assert wrapper.name == adp.DELEGATE_WRAPPER_NAME
        proc = subprocess.run(["bash", str(wrapper)], capture_output=True,
                              text=True, timeout=30)
        assert proc.returncode == 0
        assert "NAT_HELPER_DEFINED" in proc.stdout
        assert "command not found" not in proc.stdout
        assert "PRELUDE=1" in proc.stdout
        assert "FN=sub_permut" in proc.stdout
        # deterministic regenerated bytes
        wrapper2 = adp.write_delegate_wrapper(
            workdir, ["bash", str(stub), "sub_permut"])
        assert wrapper.read_text() == wrapper2.read_text()

    def test_run_capability_spawns_through_wrapper(self, tmp_path,
                                                   monkeypatch):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                           str(home / "capabilities.json"))
        monkeypatch.setenv("RTW_HOME", str(tmp_path / "rtw"))
        monkeypatch.setenv("HOME", str(tmp_path))
        (home / "capabilities.json").write_text(json.dumps(
            {cap: "RTW_AVAILABLE" for cap in reg.CAPABILITIES}) + "\n")
        repo = tmp_path / "rtw"
        repo.mkdir()
        script = repo / "reconftw.sh"
        script.write_text(
            "#!/bin/bash\n"
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; esac; '
            "shift; done\n"
            'mkdir -p "$out/subdomains"\n'
            'echo "found.goodscope.example" > "$out/subdomains/rtw_stub.txt"\n'
            "exit 0\n"
        )
        script.chmod(0o755)
        recon_dir = tmp_path / "recon"
        (recon_dir / "subdomains").mkdir(parents=True)
        (recon_dir / "subdomains" / "all.txt").write_text(
            "seed.goodscope.example\n")
        real_popen = adp.subprocess.Popen
        spawned = []

        def counting_popen(argv, **kwargs):
            argv = list(argv)
            # snapshot the wrapper TEXT at spawn time — the post-run scope
            # filter rewrites workdir files (net-new-only), so the wrapper
            # on disk is emptied after the run.
            text = ""
            if len(argv) > 1 and str(argv[1]).endswith(
                    adp.DELEGATE_WRAPPER_NAME):
                text = Path(argv[1]).read_text(encoding="utf-8")
            spawned.append((argv, text))
            return real_popen(argv, **kwargs)

        monkeypatch.setattr(adp.subprocess, "Popen", counting_popen)
        result = adp.run_capability(
            "CAP_DNS_PERMUT", "goodscope.example", recon_dir=recon_dir,
            scope_domains=["goodscope.example", "*.goodscope.example"])
        assert result["status"] in ("COMPLETED_WITH_FINDINGS",
                                    "COMPLETED_EMPTY")
        assert len(spawned) == 1
        # spawned THROUGH the prelude wrapper: ["bash", <workdir>/rtw_delegate.sh]
        argv, wrapper_text = spawned[0]
        assert argv[0] == "bash"
        assert argv[1].endswith(adp.DELEGATE_WRAPPER_NAME)
        assert "_is_behind_nat" in wrapper_text
        assert "exec bash" in wrapper_text


# ── Issue 8: install_tools.sh targets the managed venv, not PEP-668 /usr ─────

class TestIssue8InstallToolsVenv:
    def test_bash_syntax_still_valid(self):
        proc = subprocess.run(["bash", "-n",
                               str(REPO_ROOT / "install_tools.sh")],
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr

    def test_managed_venv_checked_before_system(self):
        src = (REPO_ROOT / "install_tools.sh").read_text(encoding="utf-8")
        # managed venv python probed for health FIRST
        assert '"${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python"' in src
        assert "uv pip install --python \"${UV_PIP_TARGET_PY}\"" in src
        # --system only remains the no-venv fallback
        sys_idx = src.index("UV_PIP_ARGS+=(--system)")
        venv_idx = src.index("UV_MANAGED_VENV_PY=")
        assert venv_idx < sys_idx
        # the managed-venv BRANCH does NOT pass --system
        branch_start = src.index('if [ -n "${UV_PIP_TARGET_PY}" ]; then')
        branch_end = src.index("elif uv pip install")
        venv_branch = src[branch_start:branch_end]
        assert "--system" not in venv_branch
        # log line states the target explicitly
        assert "Python dependencies installed (via uv → managed venv)" in src

    def test_install_tools_targets_venv_functionally(self, tmp_path,
                                                     monkeypatch):
        """Extract-and-run the deps decision with a stub `uv` and a healthy
        fake managed venv: the resolved install command MUST carry
        --python <venv python> and NEVER --system."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        venv_bin = tmp_path / "home" / ".rhodawk" / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        venv_py = venv_bin / "python"
        venv_py.write_text("#!/bin/sh\nexit 0\n")
        venv_py.chmod(0o755)
        uv_stub = bin_dir / "uv"
        uv_stub.write_text(
            "#!/bin/sh\n"
            'for a in "$@"; do echo "ARG:$a" >> "$UV_CALLS"; done\n'
            "exit 0\n"
        )
        uv_stub.chmod(0o755)
        req = tmp_path / "requirements.txt"
        req.write_text("requests>=2.0\n")
        calls_file = tmp_path / "uv_calls.txt"
        script = tmp_path / "deps_block.sh"
        src = (REPO_ROOT / "install_tools.sh").read_text(encoding="utf-8")
        start = src.index('echo "[*] Installing Python dependencies..."')
        end = src.index("# Verification")
        block = src[start:end]
        script.write_text(
            "#!/usr/bin/env bash\n"
            "set -u\n"
            f'export UV_CALLS="{calls_file}"\n'
            f'export RHODAWK_HOME="{tmp_path}/home/.rhodawk"\n'
            "log_ok() { echo \"OK:$1\"; }\n"
            "log_warn() { echo \"WARN:$1\"; }\n"
            + block
        )
        proc = subprocess.run(["bash", str(script)], capture_output=True,
                              text=True, timeout=30, env={
                                  "PATH": f"{bin_dir}:{os.environ['PATH']}",
                                  "HOME": str(tmp_path),
                              })
        assert proc.returncode == 0, proc.stderr
        assert calls_file.exists(), f"uv was never called: {proc.stdout}"
        calls = calls_file.read_text().splitlines()
        assert "ARG:--python" in calls
        assert f"ARG:{venv_py}" in calls
        assert "ARG:--system" not in calls
        assert "ARG:-r" in calls


# ── v2.3.3 version parity + changelog ────────────────────────────────────────

class TestV233VersionParity:
    def test_all_four_manifests_and_changelog_bumped(self):
        expected = "2.3.4"
        assert f'version = "{expected}"' in \
            (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        init_src = (RHODAWK_DIR / "__init__.py").read_text(encoding="utf-8")
        assert f'__version__ = "{expected}"' in init_src
        npm = json.loads((REPO_ROOT / "npm" / "package.json").read_text())
        assert npm["version"] == expected
        plugin = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text())
        assert plugin["version"] == expected
        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        assert "## [2.3.4]" in changelog
        # the historical [2.3.3] entry (the 8 live fixes summarized
        # below) stays untouched
        assert "## [2.3.3]" in changelog
        for marker in ("repr(EnclaveSession)", "[Errno 36]",
                       "sub_brute", "EMPTY_SURFACE", "--domain A --domain B",
                       "mitmdump not found", "_is_behind_nat",
                       "install_tools.sh"):
            assert marker in changelog, marker


# ── v2.3.3 follow-up: PD Go tools wired to the Plane 1 HTTP PEP ──────────────

class TestPDProxyConfigs:
    """The last enclave runtime gap: Go tools ignore proxychains4 and the
    pinned httpx/katana/subfinder/urlfinder/nuclei builds ignore
    HTTP_PROXY/HTTPS_PROXY for direct probes — inside air-gapped pentest_net
    webprobe_full produced ZERO plane:"http" audit entries (Web hosts: 0 →
    EMPTY_SURFACE). The shim now writes each tool's default config
    ($HOME/.config/<tool>/config.yaml) with the Plane 1 PEP URL."""

    @staticmethod
    def _mock_shim_env(tmp_path):
        home = tmp_path / "home"
        rtw = tmp_path / "rtw"
        ca = tmp_path / "ca"
        for d in (home, rtw, ca):
            d.mkdir()
        (ca / "mitmproxy-ca-cert.pem").write_text("dummy cert")
        script = rtw / "reconftw.sh"
        script.write_text("#!/bin/bash\nexit 0\n")
        script.chmod(0o755)
        return home, rtw, ca

    @staticmethod
    def _run_shim(tmp_path, home, rtw, ca, argv):
        return subprocess.run(
            ["bash", str(REPO_ENCLAVE_DIR / "entrypoint-reconftw.sh"), *argv],
            capture_output=True, text=True, timeout=60,
            env={
                "HOME": str(home),
                "RHODAWK_RECONFTW_HOME": str(rtw),
                "RHODAWK_PROXY_CA_PUB_DIR": str(ca),
                "RHODAWK_PROXY_IP": "10.208.0.2",
                "RHODAWK_PROXY_PORT": "8080",
                "PATH": os.environ["PATH"],
            })

    def test_shim_writes_pd_proxy_configs(self, tmp_path):
        home, rtw, ca = self._mock_shim_env(tmp_path)
        proc = self._run_shim(tmp_path, home, rtw, ca,
                              ["-d", "app.rtwtest.example", "-r",
                               "-f", str(rtw / "bundle.cfg")])
        assert proc.returncode == 0, proc.stderr
        url = "http://10.208.0.2:8080"
        # exact keys per verified goflags flag types: scalar `proxy:` for the
        # StringVar flags, YAML LIST for nuclei's StringSlice.
        expected = {
            "httpx": f'proxy: "{url}"\n',
            "katana": f'proxy: "{url}"\n',
            "subfinder": f'proxy: "{url}"\n',
            "nuclei": f'proxy:\n  - "{url}"\n',
            "urlfinder": f'proxy: "{url}"\n',
        }
        for tool, content in expected.items():
            cfg = home / ".config" / tool / "config.yaml"
            assert cfg.is_file(), tool
            assert cfg.read_text() == content, tool
            assert url in cfg.read_text(), tool
            assert (cfg.stat().st_mode & 0o777) == 0o600, tool
        # one concise stderr confirmation line
        lock_lines = [ln for ln in proc.stderr.splitlines()
                      if "ProjectDiscovery proxy configs locked" in ln]
        assert len(lock_lines) == 1, proc.stderr

    def test_shim_idle_mode_unbroken(self, tmp_path):
        """`entrypoint-reconftw.sh sleep 0.1` still execs sleep verbatim
        (never reconftw.sh) — configs are written first, rc stays 0."""
        home, rtw, ca = self._mock_shim_env(tmp_path)
        proc = self._run_shim(tmp_path, home, rtw, ca, ["sleep", "0.1"])
        assert proc.returncode == 0, proc.stderr
        assert (home / ".config" / "httpx" / "config.yaml").is_file()
        assert "ProjectDiscovery proxy configs locked" in proc.stderr
        # and the empty-arg idle branch never runs reconftw.sh
        source = (REPO_ENCLAVE_DIR / "entrypoint-reconftw.sh").read_text(
            encoding="utf-8")
        assert 'exec "$@"' in source and "exec sleep infinity" in source

    def test_shim_links_nuclei_templates(self, tmp_path):
        """The live '[FTL] Could not run nuclei: no templates provided for
        scan' — reconftw passes -t "$HOME/nuclei-templates" explicitly, so
        the shim repairs the link from any populated candidate."""
        home, rtw, ca = self._mock_shim_env(tmp_path)
        tpl = rtw / "nuclei-templates"
        tpl.mkdir()
        (tpl / "http-cves.yaml").write_text("id: template\n")
        proc = self._run_shim(tmp_path, home, rtw, ca,
                              ["-d", "app.rtwtest.example", "-r",
                               "-f", str(rtw / "bundle.cfg")])
        assert proc.returncode == 0, proc.stderr
        link = home / "nuclei-templates"
        assert link.is_symlink() and link.resolve() == tpl.resolve()
        assert "nuclei templates linked" in proc.stderr

    def test_compiler_sets_favirecon_proxy_and_templates_path(
            self, tmp_path, monkeypatch):
        monkeypatch.delenv(SUBBRUTE_ENV, raising=False)
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        # favirecon_tech routes through Plane 1 (parameterized PEP URL)
        assert "FAVIRECON_PROXY='http://10.208.0.2:8080'" in cfg
        # nuclei's explicit -t path pinned to the in-container default
        assert 'NUCLEI_TEMPLATES_PATH="$HOME/nuclei-templates"' in cfg

    def test_fusion_ingests_webprobe_tree_status_ok(self, tmp_path):
        """Realistic reconFTW v4.1 webprobe output tree → ingest_reconftw_dir
        produces live HTTP hosts (status/title/tech) + urls, and the truth is
        status OK (no EMPTY_SURFACE)."""
        out = tmp_path / "out"
        for d in ("subdomains", "webs"):
            (out / d).mkdir(parents=True)
        (out / "subdomains" / "subdomains.txt").write_text(
            "rhodawkai.com\nwww.rhodawkai.com\n")
        # webs/webs_all.txt — the merged probe target list (plain URLs)
        (out / "webs" / "webs_all.txt").write_text(
            "https://rhodawkai.com\nhttps://www.rhodawkai.com\n")
        # webs/webs.txt — bracket-form probed lines
        (out / "webs" / "webs.txt").write_text(
            "https://rhodawkai.com [200] [Home] [Nginx] [1234]\n")
        # webs/web_full_info.txt — httpx -json lines (incl. a failed probe)
        (out / "webs" / "web_full_info.txt").write_text(
            '{"url": "https://rhodawkai.com", "status_code": 200, '
            '"title": "Home", "webserver": "Nginx", '
            '"tech": ["Bootstrap"], "content_length": 1234, '
            '"failed": false}\n'
            '{"url": "https://dead.rhodawkai.com", "failed": true}\n'
            '{"url": "https://www.rhodawkai.com", "status_code": 403, '
            '"title": "", "webserver": "", "failed": false}\n')
        # webs/web_full_info_plain.txt — human-readable bracket form
        (out / "webs" / "web_full_info_plain.txt").write_text(
            "https://rhodawkai.com [200] [Home] [Nginx] Bootstrap\n")
        (out / "webs" / "url_extract.txt").write_text(
            "https://rhodawkai.com/api/v1/users?utm_source=x\n")

        ingested = ingest_reconftw_dir(out, None, "rhodawkai.com")
        hosts = {h["host"]: h for h in ingested["hosts"]}
        assert "rhodawkai.com" in hosts and "www.rhodawkai.com" in hosts
        assert hosts["rhodawkai.com"]["status_code"] == 200
        assert hosts["rhodawkai.com"]["title"] == "Home"
        assert hosts["www.rhodawkai.com"]["status_code"] == 403
        assert len(ingested["urls"]) >= 1

        truth, _delta = fuse_reconftw_outputs(out, "rhodawkai.com",
                                              home=tmp_path / "home")
        counts = truth["counts"]
        assert counts["live_hosts"] >= 1
        assert counts["unique_urls"] >= 1
        assert truth["status"] == "OK"
        assert truth["tool_health"] == []


# ── v2.3.3 follow-up 2: dnsx open-stdin hang + CONNECT plane exemptions ──────

class MockResolver:
    """Deterministic offline resolver — zero external DNS queries."""

    def __init__(self, ips=None, cnames=None):
        self.ips = {k.lower(): v for k, v in (ips or {}).items()}
        self.cnames = {k.lower(): v for k, v in (cnames or {}).items()}

    def resolve_cname(self, name: str):
        return self.cnames.get(str(name).lower())

    def resolve_ips(self, name: str):
        return list(self.ips.get(str(name).lower(), []))


# RFC 5737 documentation IPs — nothing is reachable anywhere.
CONNECT_MOCK_IPS = {
    "crt.sh": ["198.51.100.80"],
    "api.github.com": ["198.51.100.81"],
    "oob.collab.example": ["198.51.100.90"],
    "app.p233fix.example": ["198.51.100.10"],
}


def _connect_engine(tmp_path, overlay=None, ips=None):
    manifest = CompiledScopeManifest(
        program_handle="v233-followup2",
        allow_patterns=["*.p233fix.example", "198.51.100.0/24"],
        exclude_patterns=["excluded.p233fix.example"],
        mandatory_headers={"X-Bug-Bounty": "v233"},
        max_rps=1000.0)
    manifest_path = manifest.save(tmp_path / "compiled_scope.json")
    config = ProxyConfig(
        manifest_path=manifest_path,
        audit_log_path=tmp_path / "audit" / "audit_chain.jsonl")
    merged = dict(CONNECT_MOCK_IPS)
    merged.update(ips or {})
    return ProxyPolicyEngine(
        config, overlay=overlay or ProxyPolicyOverlay(),
        allow_doc_ranges=True, resolver=MockResolver(merged))


class TestConnectPlaneExemptions:
    """Every HTTPS passive-intel call opens with `CONNECT crt.sh:443`, so
    Gate 4's allowlist rejection at CONNECT blocked the tunnel BEFORE Gate 3b
    could enforce its read-only rules — crt.sh and every other
    DEFAULT_PASSIVE_INTEL_HOSTS entry were dead on live runs. CONNECT now
    exempts the read-only recon planes (passive-CDN / passive-intel /
    collab); exclusions still win first, redirects stay strict, Gate 6
    (DNSGuard) still runs for every exempt host, and the decrypted requests
    inside the tunnel run the full evaluate_request() chain."""

    def test_connect_passive_intel_host_allowed(self, tmp_path):
        engine = _connect_engine(tmp_path)
        d = engine.evaluate_connect("crt.sh", 443)
        assert d.allowed, d.reason
        assert d.pinned_ip == "198.51.100.80"  # Gate 6 verified + pinned
        assert d.extra.get("category") == "passive_intel"

    def test_connect_passive_intel_blocked_when_disabled_or_excluded(
            self, tmp_path):
        # disabled overlay → plain Gate 4 rejection
        engine = _connect_engine(
            tmp_path, overlay=ProxyPolicyOverlay(allow_passive_intel=False))
        d = engine.evaluate_connect("crt.sh", 443)
        assert not d.allowed
        assert d.reason.startswith("HOST_NOT_IN_ALLOWLIST")
        # a manifest-EXCLUDED host can NEVER ride the exemption — Gate 1
        # runs before the passive-intel match, even when the host is on the
        # passive-intel list.
        engine2 = _connect_engine(
            tmp_path,
            overlay=ProxyPolicyOverlay(
                passive_intel_hosts=["excluded.p233fix.example"]))
        d2 = engine2.evaluate_connect("excluded.p233fix.example", 443)
        assert not d2.allowed
        assert d2.reason.startswith("EXPLICIT_SCOPE_EXCLUSION")

    def test_connect_collab_only_when_configured(self, tmp_path):
        engine = _connect_engine(tmp_path)  # collab_hosts default empty
        d = engine.evaluate_connect("oob.collab.example", 443)
        assert not d.allowed
        assert d.reason.startswith("HOST_NOT_IN_ALLOWLIST")
        engine2 = _connect_engine(
            tmp_path,
            overlay=ProxyPolicyOverlay(collab_hosts=["oob.collab.example"]))
        d2 = engine2.evaluate_connect("oob.collab.example", 443)
        assert d2.allowed, d2.reason
        assert d2.pinned_ip == "198.51.100.90"
        assert d2.extra.get("category") == "collab"

    def test_dns_guard_still_runs_at_connect_for_exempt_planes(self, tmp_path):
        # crt.sh resolving into IMDS fails closed at CONNECT — the plane
        # exemption only opens the allowlist gate, never the IP-safety gate.
        engine = _connect_engine(tmp_path, ips={"crt.sh": ["169.254.169.254"]})
        d = engine.evaluate_connect("crt.sh", 443)
        assert not d.allowed
        assert d.reason.startswith("BLOCKED_")

    def test_redirect_to_passive_intel_or_collab_still_blocked(self, tmp_path):
        # Gate 9 stays strict: allow_connect_planes=False on redirects — an
        # in-scope target cannot 30x into crt.sh / a collab host and
        # inherit their read-only treatment.
        engine = _connect_engine(
            tmp_path,
            overlay=ProxyPolicyOverlay(collab_hosts=["oob.collab.example"]))
        for target in ("https://crt.sh/?q=x", "https://oob.collab.example/"):
            d = engine.evaluate_redirect("https://app.p233fix.example/login",
                                         302, target)
            assert not d.allowed, target
            assert d.action == "BLOCK_REDIRECT"
            assert d.reason.startswith("OUT_OF_SCOPE_REDIRECT_TARGET")
        # the SAME engine still opens the tunnel directly (asymmetry is the
        # design: CONNECT-only exemption)
        assert engine.evaluate_connect("crt.sh", 443).allowed

    def test_tunnel_inner_requests_read_only_no_header_stamping(self,
                                                                tmp_path):
        engine = _connect_engine(tmp_path)
        assert engine.evaluate_connect("crt.sh", 443).allowed
        # GET inside the allowed tunnel: Gate 3b read-only, zero X-Bug-Bounty
        # stamping on third-party OSINT hosts, IP still pinned.
        get_d = engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "crt.sh", 443, "/?q=x",
            headers={"host": "crt.sh"}))
        assert get_d.allowed, get_d.reason
        assert get_d.extra.get("category") == "passive_intel"
        assert get_d.inject_headers == {}
        assert get_d.pinned_ip == "198.51.100.80"
        # POST/PUT/PATCH/DELETE inside the tunnel → 403
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            d = engine.evaluate_request(ProxyRequestContext(
                method, "https", "crt.sh", 443, "/",
                headers={"host": "crt.sh"}))
            assert not d.allowed, method
            assert d.reason.startswith("PASSIVE_INTEL_MUTATION_FORBIDDEN")
            assert d.status_code == 403


class TestStdinFix:
    """Live A/B: `dnsx -l .tmp/subs_no_resolved.txt` hung forever (rc=124,
    0 queries) when stdin was an open pipe; rc=0 with /dev/null stdin. Go
    tools read a non-TTY stdin even when -l/-d is supplied, and BOTH the
    shim (compose exec -T inheritance) and the orchestrator's exec_in_runner
    Popen forwarded the open pipe."""

    def test_shim_redirects_stdin_before_reconftw(self):
        shim = (REPO_ENCLAVE_DIR / "entrypoint-reconftw.sh").read_text(
            encoding="utf-8")
        idx_null = shim.index("exec </dev/null")
        # BOTH run paths inherit EOF stdin: the legacy manual `-o` exec line
        # and the locked no-`-o` run line.
        idx_legacy = shim.index('exec bash ./reconftw.sh "$@"')
        idx_run = shim.rindex('bash ./reconftw.sh "$@"')
        assert idx_null < idx_legacy < idx_run
        # the idle keep-alive branches stay interactive on purpose (they
        # exec BEFORE the redirect)
        assert shim.index("exec sleep infinity") < idx_null
        assert shim.index('exec "$@"') < idx_null

    def test_orchestrator_exec_paths_force_devnull_stdin(self):
        source = (REPO_ROOT / "rhodawk" / "proxy" / "enclave.py").read_text(
            encoding="utf-8")
        # _compose: stdin defaults to DEVNULL (up/down/logs/exec -T callers)
        assert "stdin: int | None = subprocess.DEVNULL" in source
        m = re.search(
            r"subprocess\.Popen\(cmd, env=session\.env,\s*\n"
            r"\s*stdin=subprocess\.DEVNULL,", source)
        assert m, "exec_in_runner Popen must pass stdin=subprocess.DEVNULL"
        # run_reconftw routes through exec_in_runner (the fixed path)
        runfn = source[source.index("def run_reconftw"):]
        assert "self.exec_in_runner(" in runfn



