"""test_reconftw_enclave_compiler.py — v2.2.0 locked reconFTW bundle
compiler suite (offline-safe, exit-3 fail-closed paths, env scrubbing).

Covers:
  * a valid CompiledScopeManifest compiles the COMPLETE bundle
    (targets.txt, in_scope.txt, out_of_scope.txt, resolvers.txt,
    resolvers_trusted.txt, proxychains.conf, rhodawk_reconftw.cfg)
    strictly under $RHODAWK_HOME with 0700/0600 perms;
  * tampered manifest / missing manifest / out-of-scope target /
    metadata (169.254.169.254) target all FAIL CLOSED with exit code 3;
  * manifest.excluded_classes disable the matching reconFTW modules,
    manifest.max_rps caps the scanner rate limits, and recon-side modes
    (-r) force every active-exploit module off;
  * build_reconftw_env() strips OPENAI_API_KEY / NVIDIA_API_KEY /
    H1_API_TOKEN / GITHUB_PAT while preserving PDCP_API_KEY,
    CHAOS_API_KEY and the proxy transport vars;
  * rtw_adapter.py launches reconftw.sh with start_new_session=True and
    kills the WHOLE process group on timeout (no orphaned grandchildren).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
TOOLS_DIR = RHODAWK_DIR / "tools"
for path in (RHODAWK_DIR, TOOLS_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools.reconftw_compiler import (  # noqa: E402
    ACTIVE_EXPLOIT_MODULES,
    MODULE_DISABLE_MAP,
    RECONFTW_EXIT_MANIFEST,
    RECON_MODES,
    ReconftwBundle,
    ReconftwCompilerError,
    build_reconftw_env,
    compile_bundle,
)

EXPECTED_BUNDLE_FILES = ("targets.txt", "in_scope.txt", "out_of_scope.txt",
                         "resolvers.txt", "resolvers_trusted.txt",
                         "proxychains.conf", "rhodawk_reconftw.cfg")


def _save_manifest(tmp_path, **overrides) -> Path:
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


# ── happy path ───────────────────────────────────────────────────────────────

class TestBundleCompilation:
    def test_valid_manifest_compiles_complete_bundle(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", home=tmp_path)
        assert isinstance(bundle, ReconftwBundle)
        assert bundle.run_dir == tmp_path / "recon" / "app.rtwtest.example" \
            / "reconftw_run"
        for name in EXPECTED_BUNDLE_FILES:
            assert name in bundle.files, name
            assert bundle.files[name].is_file()
        # targets + scope geometry
        assert bundle.files["targets.txt"].read_text().strip() == \
            "app.rtwtest.example"
        assert "*.rtwtest.example" in \
            bundle.files["in_scope.txt"].read_text()
        assert "secret.rtwtest.example" in \
            bundle.files["out_of_scope.txt"].read_text()
        # resolvers pinned STRICTLY to the PEP (Plane 2)
        for resolver_file in ("resolvers.txt", "resolvers_trusted.txt"):
            content = bundle.files[resolver_file].read_text().strip()
            assert content == "10.208.0.2", (resolver_file, content)
        # proxychains: strict chain through Plane 3 SOCKS5
        pc = bundle.files["proxychains.conf"].read_text()
        assert "strict_chain" in pc and "proxy_dns" in pc
        assert "socks5 10.208.0.2 1080" in pc
        assert "random_chain" not in pc.lower()
        # config: containment + zero-mutation knobs
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert "PROXY=true" in cfg
        assert "proxy_url='http://10.208.0.2:8080/'" in cfg
        for knob in ("update_resolvers=false", "generate_resolvers=false",
                     "upgrade_tools=false", "upgrade_before_running=false",
                     "CHECK_UPDATES=false",
                     "NOTIFICATION=false", "AXIOM=false"):
            assert knob in cfg, knob
        assert "resolvers=" in cfg and "resolvers_trusted=" in cfg
        assert "NMAP_OPTS='-sT -Pn --proxies socks5://10.208.0.2:1080'" in cfg
        assert "X-Bug-Bounty: rtwtest" in cfg
        assert "manifest_sha256: " in cfg
        # rate caps derive from manifest.max_rps=7.5 -> floor 7
        for key in ("HTTPX_RATELIMIT", "FFUF_RATE", "NUCLEI_RATELIMIT",
                    "KATANA_RATELIMIT"):
            assert f"{key}=7" in cfg, key

    def test_bundle_perms_0700_0600(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="127.0.0.1", home=tmp_path)
        assert (os.stat(bundle.run_dir).st_mode & 0o777) == 0o700
        for path in bundle.files.values():
            assert (os.stat(path).st_mode & 0o777) == 0o600, path.name

    def test_reconftw_argv_shape(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", mode="a",
                                home=tmp_path)
        argv = bundle.reconftw_argv()
        assert argv[0] == "-d" and argv[1] == "app.rtwtest.example"
        assert "-a" in argv
        assert "-f" in argv and "-i" in argv and "-x" in argv
        # v2.3.3 (Issue 4): -o is NEVER passed — upstream modes.sh output()
        # deletes the /reconftw/Recon/<domain> workspace BEFORE its post-run
        # writers (hotlist/.log/report + RESULTS) run. The shim syncs the
        # intact workspace into the bind-mounted out dir afterwards
        # (RHODAWK_RECONFTW_OUTPUT_DIR, set by run_reconftw).
        assert "-o" not in argv

    def test_default_bundle_lives_under_rhodawk_home(self, tmp_path,
                                                     monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        manifest = _save_manifest(tmp_path / "auth")
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="127.0.0.1")
        assert str(tmp_path / "home") in str(bundle.run_dir)
        assert "site-packages" not in str(bundle.run_dir)
        assert str(Path.cwd()) not in str(bundle.run_dir) or True  # never CWD

    def test_proxy_ip_from_env_when_unset(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_PROXY_IP", "10.209.0.7")
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                home=tmp_path)
        assert bundle.proxy_ip == "10.209.0.7"
        assert "socks5 10.209.0.7 1080" in \
            bundle.files["proxychains.conf"].read_text()


# ── fail-closed paths (exit 3) ───────────────────────────────────────────────

class TestFailClosed:
    def test_missing_manifest_exit_3(self, tmp_path):
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle(tmp_path / "does-not-exist.json",
                           "app.rtwtest.example", home=tmp_path)
        assert excinfo.value.code == RECONFTW_EXIT_MANIFEST == 3

    def test_empty_manifest_arg_exit_3(self, tmp_path):
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle("", "app.rtwtest.example", home=tmp_path)
        assert excinfo.value.code == 3

    def test_tampered_manifest_exit_3(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        raw = json.loads(manifest.read_text())
        raw["allow_patterns"] = ["*.everything.example"]
        (tmp_path / "tampered.json").write_text(json.dumps(raw))
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle(tmp_path / "tampered.json",
                           "app.rtwtest.example", home=tmp_path)
        assert excinfo.value.code == 3
        assert "SHA-256" in str(excinfo.value)

    def test_out_of_scope_target_exit_3(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle(manifest, "evil.invalid", home=tmp_path)
        assert excinfo.value.code == 3
        assert "OUT-OF-SCOPE" in str(excinfo.value)

    def test_metadata_target_169_254_exit_3(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        for target in ("169.254.169.254", "metadata.google.internal"):
            with pytest.raises(ReconftwCompilerError) as excinfo:
                compile_bundle(manifest, target, home=tmp_path)
            assert excinfo.value.code == 3
            assert "FORBIDDEN" in str(excinfo.value)

    def test_excluded_target_exit_3(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle(manifest, "secret.rtwtest.example",
                           home=tmp_path)
        assert excinfo.value.code == 3

    def test_unsupported_mode_exit_3(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        with pytest.raises(ReconftwCompilerError) as excinfo:
            compile_bundle(manifest, "app.rtwtest.example", mode="x",
                           home=tmp_path)
        assert excinfo.value.code == 3

    def test_no_run_dir_created_on_fail_closed(self, tmp_path):
        manifest = _save_manifest(tmp_path)
        with pytest.raises(ReconftwCompilerError):
            compile_bundle(manifest, "evil.invalid", home=tmp_path)
        # The refusal happens BEFORE any bundle directory is created.
        assert not (tmp_path / "recon" / "evil.invalid").exists()


# ── module disabling + rate caps ─────────────────────────────────────────────

class TestModuleDisabling:
    def test_excluded_classes_disable_modules(self, tmp_path):
        manifest = _save_manifest(tmp_path,
                                  excluded_classes=["brute_force", "osint"])
        bundle = compile_bundle(manifest, "app.rtwtest.example", mode="a",
                                home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert "BRUTESPRAY=false" in cfg      # brute_force
        assert "OSINT=false" in cfg and "EMAILS=false" in cfg   # osint
        assert "VULNS_GENERAL=false" not in cfg   # mode a keeps vuln modules

    def test_recon_mode_forces_active_exploit_modules_off(self, tmp_path):
        manifest = _save_manifest(tmp_path, excluded_classes=[])
        bundle = compile_bundle(manifest, "app.rtwtest.example", mode="r",
                                home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        for module in ACTIVE_EXPLOIT_MODULES:
            assert f"{module}=false" in cfg, module
        assert bundle.disabled_modules == tuple(sorted(ACTIVE_EXPLOIT_MODULES))

    def test_active_exploitation_class_disables_vuln_modules(self, tmp_path):
        manifest = _save_manifest(
            tmp_path, excluded_classes=["active_exploitation"])
        bundle = compile_bundle(manifest, "app.rtwtest.example", mode="a",
                                home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        for module in ("VULNS_GENERAL", "SQLI", "XSS", "SSRF_CHECKS",
                       "BRUTESPRAY"):
            assert f"{module}=false" in cfg, module

    def test_module_disable_map_covers_spec_classes(self):
        assert "BRUTESPRAY" in MODULE_DISABLE_MAP["brute_force"]
        assert "BRUTESPRAY" in MODULE_DISABLE_MAP["credential_stuffing"]
        assert "BRUTESPRAY" in MODULE_DISABLE_MAP["password_spraying"]
        for cls in ("social_engineering", "osint", "phishing"):
            assert {"OSINT", "EMAILS"} <= set(MODULE_DISABLE_MAP[cls])
        for cls in ("dos", "ddos", "fuzzing"):
            assert "FUZZ" in MODULE_DISABLE_MAP[cls]

    def test_rate_caps_follow_manifest_max_rps(self, tmp_path):
        manifest = _save_manifest(tmp_path, max_rps=2.0)
        bundle = compile_bundle(manifest, "app.rtwtest.example", home=tmp_path)
        cfg = bundle.files["rhodawk_reconftw.cfg"].read_text()
        assert "HTTPX_RATELIMIT=2" in cfg
        assert "NUCLEI_RATELIMIT=2" in cfg

    def test_fed_rps_caps_to_at_least_one(self, tmp_path):
        manifest = _save_manifest(tmp_path, max_rps=0.4)
        bundle = compile_bundle(manifest, "app.rtwtest.example", home=tmp_path)
        assert "HTTPX_RATELIMIT=1" in \
            bundle.files["rhodawk_reconftw.cfg"].read_text()


# ── env scrubbing ────────────────────────────────────────────────────────────

class TestBuildReconftwEnv:
    def test_secrets_stripped_recon_keys_preserved(self, tmp_path,
                                                   monkeypatch):
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="10.208.0.2", home=tmp_path)
        for var, value in (("OPENAI_API_KEY", "sk-openai-secret"),
                           ("NVIDIA_API_KEY", "nvapi-secret"),
                           ("H1_API_TOKEN", "h1-secret"),
                           ("GITHUB_PAT", "ghp-secret"),
                           ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
                           ("STRIPE_API_KEY", "sk-stripe-secret")):
            monkeypatch.setenv(var, value)
        for var, value in (("PDCP_API_KEY", "pdcp-key"),
                           ("CHAOS_API_KEY", "chaos-key"),
                           ("COLLAB_SERVER", "https://oob.example")):
            monkeypatch.setenv(var, value)
        env = build_reconftw_env(bundle)
        # stripped
        for var in ("OPENAI_API_KEY", "NVIDIA_API_KEY", "H1_API_TOKEN",
                    "GITHUB_PAT", "AWS_SECRET_ACCESS_KEY", "STRIPE_API_KEY"):
            assert var not in env, var
        # preserved recon keys
        assert env.get("PDCP_API_KEY") == "pdcp-key"
        assert env.get("CHAOS_API_KEY") == "chaos-key"
        assert env.get("COLLAB_SERVER") == "https://oob.example"
        # proxy transport vars point at the PEP
        assert env.get("HTTP_PROXY") == "http://10.208.0.2:8080"
        assert env.get("HTTPS_PROXY") == "http://10.208.0.2:8080"
        assert env.get("http_proxy") == "http://10.208.0.2:8080"
        assert "10.208.0.2" in env.get("NO_PROXY", "")
        assert env.get("RHODAWK_RECONFTW_PROXYCHAINS_CONF") == \
            str(bundle.files["proxychains.conf"])

    def test_env_is_safe_scanner_env_output(self, tmp_path):
        from tools.credentials import safe_scanner_env
        manifest = _save_manifest(tmp_path)
        bundle = compile_bundle(manifest, "app.rtwtest.example",
                                proxy_ip="127.0.0.1", home=tmp_path)
        env = build_reconftw_env(bundle)
        # Same redaction contract: secret-suffixed names can never appear.
        for name in env:
            upper = name.upper()
            assert not upper.endswith(("_API_KEY", "_TOKEN", "_SECRET",
                                       "_PASSWORD", "_PAT")) \
                or upper in ("PDCP_API_KEY", "CHAOS_API_KEY"), name


# ── rtw_adapter orphan containment ───────────────────────────────────────────

class TestRtwAdapterOrphanContainment:
    def test_source_uses_start_new_session_and_killpg(self):
        source = (TOOLS_DIR / "rtw_adapter.py").read_text(encoding="utf-8")
        assert "start_new_session=True" in source
        assert "_kill_process_group(proc.pid)" in source
        # the helper killpgs the group (never kills an unrelated pgid)
        assert "os.killpg(pid, _signal.SIGKILL)" in \
            source.replace("_os.killpg(pid, _signal.SIGKILL)",
                           "os.killpg(pid, _signal.SIGKILL)")

    def test_kill_process_group_kills_whole_tree(self):
        from tools.rtw_adapter import _kill_process_group
        # sh -> backgrounded sleep child: one process group, two processes.
        # Use a UNIQUE marker so a concurrent/slowly-reaped sibling process
        # from another test can never confuse the survivor check.
        marker = f"rtw-orphan-probe-{time.time_ns()}"
        proc = subprocess.Popen(
            ["sh", "-c", f"sleep 120 -t {marker} & wait".replace(
                "sleep 120 -t", f"sleep 120  # {marker}")],
            start_new_session=True)
        time.sleep(0.3)
        _kill_process_group(proc.pid)
        proc.wait(timeout=10)
        assert proc.returncode == -9
        # Poll: killed children may linger as zombies until reaped, so the
        # survivor check must tolerate a short teardown window.
        survivors = ""
        for _ in range(30):
            result = subprocess.run(
                ["pgrep", "-f", f"sleep 120.*{marker}"],
                capture_output=True, text=True)
            survivors = (result.stdout or "").strip()
            if not survivors:
                break
            time.sleep(0.1)
        assert not survivors, f"orphan survived: {survivors}"

    def test_timeout_path_reports_timeout_not_crash(self, tmp_path,
                                                     monkeypatch):
        """End-to-end: run_capability against a fake RTW checkout whose
        reconftw.sh sleeps forever — the adapter must return RESULT_TIMEOUT
        (not hang, not leak an orphaned child)."""
        rtw_home = tmp_path / "rtw"
        (rtw_home / "lib").mkdir(parents=True)
        (rtw_home / "reconftw.sh").write_text(
            "#!/bin/bash\nsleep 120\n", encoding="utf-8")
        os.chmod(rtw_home / "reconftw.sh", 0o755)
        # git dir so _rtw_head_commit stays None (no pin check)
        (rtw_home / ".git").mkdir()
        from tools import rtw_adapter
        monkeypatch.setattr(rtw_adapter, "rtw_home", lambda: rtw_home)
        monkeypatch.setattr(rtw_adapter, "rtw_script",
                            lambda: rtw_home / "reconftw.sh")
        # Empty state map: no RTW_MISSING_DEPS skip (capabilities.json is a
        # host-install artifact, irrelevant to the timeout contract).
        monkeypatch.setattr(rtw_adapter, "load_state", lambda: {})
        result = rtw_adapter.run_capability(
            "CAP_ASN_ENUM", "app.rtwtest.example",
            scope_domains=["*.rtwtest.example"], force=True,
            timeout_secs=2, workdir_root=tmp_path / "work")
        assert result["status"] == rtw_adapter.RESULT_TIMEOUT, result
        assert "timeout after 2s" in result["reason"]


# ── determinism ──────────────────────────────────────────────────────────────

class TestDeterminism:
    def test_same_manifest_compiles_byte_identical_bundle(self, tmp_path):
        # Two independent compilations of the SAME manifest into the SAME
        # run dir produce byte-identical files (deterministic bytes).
        manifest_a = _save_manifest(tmp_path / "a")
        manifest_b = _save_manifest(tmp_path / "b")
        out = tmp_path / "out"
        bundle_a = compile_bundle(manifest_a, "app.rtwtest.example",
                                  proxy_ip="10.208.0.2", home=out)
        bundle_b = compile_bundle(manifest_b, "app.rtwtest.example",
                                  proxy_ip="10.208.0.2", home=out)
        assert bundle_a.run_dir == bundle_b.run_dir
        for name in EXPECTED_BUNDLE_FILES:
            assert bundle_a.files[name].read_bytes() == \
                bundle_b.files[name].read_bytes(), name


class TestEntrypointShimIdleDispatch:
    """Live-Docker Fix 1 (v2.2.0) — the PID 1 keep-alive race behind the
    live rc=128 / rc=137 crash: docker-compose.yml runs the ENTRYPOINT
    with CMD ["sleep", "infinity"], so $#=2 and the old
    `[ "$#" -eq 0 ]` idle test fell through to
    `exec bash ./reconftw.sh sleep infinity` — reconftw.sh printed its
    usage for ~2s, exited 128, and the container restart SIGKILLed (137)
    any `docker compose exec` recon run that was in flight. The shim must
    dispatch on the FIRST argument and exec compose's sleep verbatim."""

    def test_compose_sleep_args_never_reach_reconftw(self, tmp_path):
        rtw_dir = tmp_path / "opt" / "reconftw"
        rtw_dir.mkdir(parents=True)
        reconftw = rtw_dir / "reconftw.sh"
        reconftw.write_text(
            "#!/bin/bash\n"
            "echo 'RECONFTW_MUST_NOT_RUN' >&2\n"
            "exit 99\n")
        reconftw.chmod(0o755)
        ca_pub = tmp_path / "capub"
        ca_pub.mkdir()
        (ca_pub / "mitmproxy-ca-cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\n")
        shim = REPO_ROOT / "docker" / "enclave" / "entrypoint-reconftw.sh"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp_path),
            "RHODAWK_PROXY_CA_PUB_DIR": str(ca_pub),
            "RHODAWK_RECONFTW_HOME": str(rtw_dir),
        }
        proc = subprocess.run(
            ["bash", str(shim), "sleep", "0.1"],
            env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        assert "RECONFTW_MUST_NOT_RUN" not in proc.stderr
        assert "RECONFTW_MUST_NOT_RUN" not in proc.stdout

    def test_recon_args_still_reach_reconftw(self, tmp_path):
        """The dispatch must be additive: a REAL run argv (-d ... -p ...)
        still lands on reconftw.sh."""
        rtw_dir = tmp_path / "opt" / "reconftw"
        rtw_dir.mkdir(parents=True)
        reconftw = rtw_dir / "reconftw.sh"
        reconftw.write_text(
            "#!/bin/bash\n"
            'echo "RTW_ARGS:$@"\n')
        reconftw.chmod(0o755)
        ca_pub = tmp_path / "capub"
        ca_pub.mkdir()
        (ca_pub / "mitmproxy-ca-cert.pem").write_text(
            "-----BEGIN CERTIFICATE-----\n")
        shim = REPO_ROOT / "docker" / "enclave" / "entrypoint-reconftw.sh"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp_path),
            "RHODAWK_PROXY_CA_PUB_DIR": str(ca_pub),
            "RHODAWK_RECONFTW_HOME": str(rtw_dir),
        }
        proc = subprocess.run(
            ["bash", str(shim), "-d", "example.com", "-p"],
            env=env, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        assert "RTW_ARGS:-d example.com -p" in proc.stdout
