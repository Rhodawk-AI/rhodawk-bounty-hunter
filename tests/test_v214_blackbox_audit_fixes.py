"""v2.1.4 black-box audit fixes — regression suite (all 19 findings).

Offline-safe by construction: every subprocess test isolates HOME +
RHODAWK_HOME into tmp_path (conftest), passes RHODAWK_NO_BIN_PATH=1 so no
external scanner is ever on PATH, and every scope-block path aborts BEFORE
any tool spawn (0 packets, 0 tools). No test performs network I/O.

Group A: #1 explicit scope authority, #2 metadata hard block, #3 env
manifest parity + membership, #4 hunt pre-flight authority, #5 hook
fail-closed tool_name, #6 hook target membership.
Group B: #7 login TTY gate, #8 validate fail-closed, #9 single DECISION
banner, #10 agent clean startup failure, #11 setup ollama probe, #12 proxy
scope path message.
Group C: #13 venv health, #14 uninstall mcp cleanup, #15 npm coexistence.
Group D: #16 fixture warning, #17 doctor readiness row, #18 delta baseline
flag, #19 docs + config parity.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE = RHODAWK_DIR / "engine.py"
AGENT = RHODAWK_DIR / "agent.py"
HOOK = RHODAWK_DIR / "tools" / "hook_scope_guard.py"
SCOPE_CHECKER = RHODAWK_DIR / "tools" / "scope_checker.py"
RECON_ENGINE = RHODAWK_DIR / "tools" / "recon_engine.sh"
UNINSTALL = REPO_ROOT / "uninstall.sh"
INSTALL = REPO_ROOT / "install.sh"

if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))
if str(RHODAWK_DIR / "tools") not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR / "tools"))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools.scope_checker import (  # noqa: E402
    metadata_target_block_reason,
    resolve_scope_manifest,
    suppressed_pattern_warnings,
)


def run_cli(args, home: Path, timeout=90, stdin=None, extra_env=None):
    """Run a rhodawk CLI entry (engine.py / agent.py) fully isolated."""
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "HOME": str(home),
        "RHODAWK_HOME": str(home),
        "RHODAWK_NO_BIN_PATH": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "OLLAMA_HOST": "http://127.0.0.1:1",
    }
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(ENGINE), *args] if ENGINE.name in ("engine.py",)
        else [sys.executable, str(ENGINE), *args],
        capture_output=True, text=True, timeout=timeout,
        input=stdin, env=env, cwd=str(REPO_ROOT),
    )


@pytest.fixture
def iso_home(tmp_path):
    home = tmp_path / "rhodawk-home"
    home.mkdir()
    return home


# Names of the recon/attack binaries whose HOST installs (go install puts
# them in ~/go/bin or /usr/local/bin — both reachable via the run_cli PATH
# or the engine's own PATH re-prepend) turned the bin-less pipeline tests
# into multi-minute live scans on developer VPSes (v2.3.2 hermetic fix).
_SCANNER_BINARIES = (
    "subfinder", "amass", "httpx", "nmap", "nuclei", "ffuf", "dnsx",
    "puredns", "gau", "gotator", "waybackurls", "katana", "anew", "unfurl",
    "subzy", "arjun", "dalfox", "crlfuzz", "gowitness", "naabu",
    "alterx", "cdncheck", "mapcidr", "notify", "google-web-tool",
    # v2.3.2 live-VPS fix: /usr/bin/{curl,wget,dig,host,nslookup} are REAL
    # on an Ubuntu VPS and sit on the test PATH (stub dir is first, but
    # these names were simply missing) — Phase 6.5's config-exposure curl
    # then hit live localhost services and the 90s timeout expired.
    "curl", "wget", "dig", "host", "nslookup",
)


def make_scanner_stubs(tmp_path):
    """A PATH dir whose scanner binaries are instant no-op stubs, so a test
    that intentionally walks the real pipeline (pre-flight opt-out paths,
    Phase 5.75 gating) exercises SHELL CONTROL FLOW — never the host's live
    recon toolset or its localhost services."""
    stub = tmp_path / "scanner-stubs"
    stub.mkdir(exist_ok=True)
    for name in _SCANNER_BINARIES:
        tool = stub / name
        tool.write_text("#!/bin/sh\n# test stub: hermetic no-op scanner\nexit 0\n",
                        encoding="utf-8")
        tool.chmod(0o755)
    return stub


@pytest.fixture
def probe_manifest(tmp_path):
    """A hash-verified compiled manifest covering *.target.local only."""
    m = CompiledScopeManifest(
        program_handle="audit-probe",
        program_name="v2.1.4 audit probe scope",
        auth_mode="cli_flags",
        allow_patterns=["target.local", "*.target.local"],
        exclude_patterns=[],
    )
    path = m.save(tmp_path / "probe_scope" / "compiled_scope.json")
    return path


# ─────────────────────────────────────────────────────────────────────
# Group A — #1 explicit scope authority beats local self-scoping
# ─────────────────────────────────────────────────────────────────────

class TestBug1ExplicitScopeAuthority:
    def test_recon_local_target_with_contradicting_domain_exits_3(self, iso_home):
        proc = run_cli(["recon", "target.local", "--scope-domain", "example.com"],
                       iso_home)
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr
        assert "outside the --scope-domain patterns" in proc.stdout + proc.stderr

    def test_recon_engine_script_gate_respects_explicit_patterns(self, iso_home):
        env = {"HOME": str(iso_home), "RHODAWK_HOME": str(iso_home),
               "RHODAWK_NO_BIN_PATH": "1", "PATH": "/usr/bin:/bin"}
        proc = subprocess.run(
            ["bash", str(RECON_ENGINE), "target.local",
             "--scope-domain", "example.com"],
            capture_output=True, text=True, timeout=60, env=env,
            cwd=str(REPO_ROOT))
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr

    def test_hunt_local_target_contradicting_domain_still_exits_3(self, iso_home):
        proc = run_cli(["hunt", "target.local", "--scope-domain",
                        "example.com", "--quick"], iso_home)
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr


# ─────────────────────────────────────────────────────────────────────
# Group A — #2 link-local / cloud metadata hard block
# ─────────────────────────────────────────────────────────────────────

class TestBug2MetadataHardBlock:
    @pytest.mark.parametrize("target", [
        "169.254.169.254", "169.254.5.6", "fe80::1",
        "fd00:ec2::254", "metadata.google.internal",
        "http://169.254.169.254/latest/meta-data/",
    ])
    def test_forbidden_reasons(self, target):
        assert metadata_target_block_reason(target) != ""

    @pytest.mark.parametrize("target", [
        "target.local", "example.com", "10.0.0.5", "192.168.1.1",
        "localhost", "127.0.0.1",
    ])
    def test_allowed_targets(self, target):
        assert metadata_target_block_reason(target) == ""

    def test_forbidden_target_check_cli_exit_codes(self, iso_home):
        env = {"PATH": "/usr/bin:/bin", "RHODAWK_HOME": str(iso_home)}
        blocked = subprocess.run(
            [sys.executable, str(SCOPE_CHECKER), "--forbidden-target-check",
             "169.254.169.254"], capture_output=True, text=True, env=env,
            cwd=str(REPO_ROOT), timeout=30)
        allowed = subprocess.run(
            [sys.executable, str(SCOPE_CHECKER), "--forbidden-target-check",
             "example.com"], capture_output=True, text=True, env=env,
            cwd=str(REPO_ROOT), timeout=30)
        assert blocked.returncode == 0  # 0 = FORBIDDEN
        assert allowed.returncode == 1  # 1 = not forbidden

    def test_recon_metadata_target_blocked_preflight(self, iso_home):
        proc = run_cli(["recon", "169.254.169.254"], iso_home)
        assert proc.returncode == 3
        assert "link-local/cloud metadata target forbidden" in proc.stdout + proc.stderr

    def test_hunt_metadata_target_blocked_even_when_scoped(self, iso_home):
        proc = run_cli(["hunt", "169.254.169.254", "--scope-domain",
                        "169.254.169.254", "--quick"], iso_home)
        assert proc.returncode == 3
        assert "link-local/cloud metadata target forbidden" in proc.stdout + proc.stderr

    def test_scope_gate_script_blocks_metadata_target(self, iso_home):
        gate = RHODAWK_DIR / "tools" / "_scope_gate.sh"
        env = {"HOME": str(iso_home), "RHODAWK_HOME": str(iso_home),
               "PATH": "/usr/bin:/bin"}
        proc = subprocess.run(
            ["bash", "-c",
             f'source "{gate}" && rhodawk_scope_gate_init "" "169.254.169.254"'],
            capture_output=True, text=True, timeout=60, env=env,
            cwd=str(REPO_ROOT))
        assert proc.returncode == 3
        assert "link-local/cloud metadata target forbidden" in proc.stderr


# ─────────────────────────────────────────────────────────────────────
# Group A — #3 $RHODAWK_SCOPE_MANIFEST parity + membership verification
# ─────────────────────────────────────────────────────────────────────

class TestBug3EnvManifestParity:
    def test_resolver_honors_env_for_any_target(self, monkeypatch, probe_manifest):
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(probe_manifest))
        path, note = resolve_scope_manifest("target.local")
        assert path is not None
        assert Path(path) == probe_manifest

    def test_engine_membership_block_for_uncovered_local_target(
            self, iso_home, probe_manifest):
        # The env authority resolves (parity with public targets) and the
        # membership check fails closed BEFORE recon spawns (exit 3) — the
        # old split-brain ignored the env var on local targets entirely.
        proc = run_cli(["hunt", "sub.other.local"], iso_home,
                       extra_env={"RHODAWK_SCOPE_MANIFEST": str(probe_manifest)})
        assert proc.returncode == 3
        assert "outside the compiled scope manifest" in proc.stdout + proc.stderr
        assert "Phase 1: Recon" not in proc.stdout

    def test_engine_membership_helper(self, probe_manifest):
        from engine import _manifest_membership_block
        assert _manifest_membership_block(str(probe_manifest),
                                          "sub.target.local") == ""
        assert _manifest_membership_block(str(probe_manifest),
                                          "evil.example.com") != ""


# ─────────────────────────────────────────────────────────────────────
# Group A — #4 hunt pre-flight scope authority
# ─────────────────────────────────────────────────────────────────────

class TestBug4HuntPreflightAuthority:
    def test_hunt_without_authority_aborts_before_recon(self, iso_home):
        proc = run_cli(["hunt", "target.local"], iso_home)
        assert proc.returncode == 3
        assert "no scope authority for hunt" in proc.stdout + proc.stderr
        # The point of the fix: recon is NEVER started (no wasted phase).
        assert "Phase 1: Recon" not in proc.stdout

    def test_remediation_hints_present(self, iso_home):
        proc = run_cli(["hunt", "target.local"], iso_home)
        combined = proc.stdout + proc.stderr
        assert "scope-compile" in combined
        assert "--scope-manifest" in combined
        assert "RHODAWK_SCOPE_UNSAFE=1" in combined

    def test_unsafe_opt_out_passes_preflight(self, iso_home, tmp_path):
        # v2.3.2 hermetic fix: with the opt-out the run enters the real
        # pipeline, so PATH must not carry the host's live scanners. run_cli's
        # PATH includes /usr/local/bin (where go-installed recon tools live on
        # a VPS) and RHODAWK_NO_BIN_PATH=1 only stops the engine's own
        # re-prepend — the pipeline then invoked real httpx/nmap/nuclei
        # against target.local and the 90s timeout expired. Point PATH at
        # instant no-op stubs instead: the test asserts shell control flow,
        # not scanner behavior.
        stub = make_scanner_stubs(tmp_path)
        proc = run_cli(["hunt", "target.local"], iso_home,
                       extra_env={"RHODAWK_SCOPE_UNSAFE": "1",
                                  "PATH": f"{stub}:/usr/bin:/bin"},
                       timeout=90)
        # With the explicit opt-out the pre-flight authority check passes;
        # the run then proceeds into the (stubbed) pipeline instead of the
        # pre-flight abort. Assert the pre-flight block is gone.
        assert "no scope authority for hunt" not in (proc.stdout + proc.stderr)


# ─────────────────────────────────────────────────────────────────────
# Group A — #5 PreToolUse hook fail-closed on missing tool_name
# ─────────────────────────────────────────────────────────────────────

def run_hook(payload: str | None, extra_env=None):
    env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp",
           "PYTHONDONTWRITEBYTECODE": "1"}
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(HOOK)], input=payload, capture_output=True,
        text=True, timeout=30, env=env, cwd=str(REPO_ROOT))


class TestBug5HookFailClosedToolName:
    def test_dict_without_tool_name_exits_2(self):
        proc = run_hook('{"tool_input": {"command": "curl -s https://evil.invalid/x"}}')
        assert proc.returncode == 2
        assert "missing/invalid tool_name" in proc.stderr
        assert proc.stderr.startswith("SCOPE_HOOK_BLOCK")

    def test_empty_tool_name_exits_2(self):
        proc = run_hook('{"tool_name": "", "tool_input": {"command": "ls"}}')
        assert proc.returncode == 2

    def test_non_string_tool_name_exits_2(self):
        proc = run_hook('{"tool_name": 42, "tool_input": {"command": "ls"}}')
        assert proc.returncode == 2

    def test_empty_stdin_still_allowed_locked_contract(self):
        proc = run_hook(None)
        assert proc.returncode == 0

    def test_invalid_json_still_exits_2_locked_contract(self):
        proc = run_hook("not json at all")
        assert proc.returncode == 2


# ─────────────────────────────────────────────────────────────────────
# Group A — #6 hook target-membership checks (MCP + Bash CLI shapes)
# ─────────────────────────────────────────────────────────────────────

class TestBug6HookTargetMembership:
    def test_mcp_payload_out_of_scope_blocked(self, probe_manifest):
        payload = json.dumps({
            "tool_name": "mcp__rhodawk-mcp__rhodawk_recon",
            "tool_input": {"target": "example.com",
                           "manifest_path": str(probe_manifest)},
        })
        proc = run_hook(payload)
        assert proc.returncode == 2
        assert "outside the verified scope manifest" in proc.stderr

    def test_mcp_payload_in_scope_allowed(self, probe_manifest):
        payload = json.dumps({
            "tool_name": "mcp__rhodawk-mcp__rhodawk_recon",
            "tool_input": {"target": "sub.target.local",
                           "manifest_path": str(probe_manifest)},
        })
        proc = run_hook(payload)
        assert proc.returncode == 0

    def test_bash_cli_out_of_scope_blocked(self, probe_manifest):
        payload = json.dumps({
            "tool_name": "Bash",
            "tool_input": {"command":
                           f"rhodawk recon example.com --scope-manifest {probe_manifest}"},
        })
        proc = run_hook(payload)
        assert proc.returncode == 2
        assert "outside the verified scope manifest" in proc.stderr

    def test_bash_cli_flag_values_are_skipped(self, probe_manifest):
        # The manifest VALUE after --scope-manifest must never be mistaken
        # for the target; the positional target after --quick decides.
        payload = json.dumps({
            "tool_name": "Bash",
            "tool_input": {"command":
                           f"rhodawk recon --quick target.local "
                           f"--scope-manifest {probe_manifest}"},
        })
        proc = run_hook(payload)
        assert proc.returncode == 0

    def test_bash_cli_provider_model_flags_skipped(self, probe_manifest):
        payload = json.dumps({
            "tool_name": "Bash",
            "tool_input": {"command":
                           f"rhodawk hunt h target.local --provider ollama "
                           f"--model qwen3:14b --scope-manifest {probe_manifest}"},
        })
        proc = run_hook(payload)
        assert proc.returncode == 0


# ─────────────────────────────────────────────────────────────────────
# Group B — #7 login TTY gate
# ─────────────────────────────────────────────────────────────────────

class TestBug7LoginTtyGate:
    def test_non_tty_login_fails_fast_exit_2(self, iso_home):
        proc = subprocess.run(
            [sys.executable, str(ENGINE), "login"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=15, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin", "HOME": str(iso_home),
                 "RHODAWK_HOME": str(iso_home),
                 "PYTHONDONTWRITEBYTECODE": "1"})
        assert proc.returncode == 2  # was: hang > 180s
        assert "interactive terminal" in proc.stdout + proc.stderr

    def test_login_status_stays_noninteractive_safe(self, iso_home):
        proc = run_cli(["login", "--status"], iso_home)
        assert proc.returncode == 0


# ─────────────────────────────────────────────────────────────────────
# Group B — #8/#9 validate fail-closed + single decision banner
# ─────────────────────────────────────────────────────────────────────

class TestBug8ValidateFailClosed:
    def test_offline_validate_exits_1(self, iso_home):
        proc = run_cli(["validate", "test XSS"], iso_home)
        assert proc.returncode == 1
        assert "DECISION: UNKNOWN" in proc.stdout

    def test_allow_unverified_opt_in_exits_0(self, iso_home):
        proc = run_cli(["validate", "test XSS", "--allow-unverified"], iso_home)
        assert proc.returncode == 0

    def test_triage_alias_fail_closed_too(self, iso_home):
        proc = run_cli(["triage", "test XSS"], iso_home)
        assert proc.returncode == 1


class TestBug9SingleDecisionBanner:
    def test_decision_block_renders_exactly_once(self, iso_home):
        proc = run_cli(["validate", "test XSS"], iso_home)
        assert proc.stdout.count("DECISION:") == 1


# ─────────────────────────────────────────────────────────────────────
# Group B — #10 agent clean startup failure
# ─────────────────────────────────────────────────────────────────────

class TestBug10AgentStartupFailure:
    def test_missing_ollama_clean_exit_1_no_traceback(self, iso_home,
                                                      tmp_path):
        # v2.3.0 CONTRACT UPDATE: the builtin ReAct agent no longer needs the
        # `ollama` pip package at all (REST /api/chat via agent_providers).
        # The startup failure that remains is an UNREACHABLE OLLAMA SERVER:
        # this test stubs the package as un-importable anyway (proving the
        # package is truly optional) and pins OLLAMA_HOST to a dead port via
        # the iso_home fixture, so the REST preflight probe fails HERE —
        # ONE actionable line, exit 1, no traceback, no session directory.
        stub_dir = tmp_path / "no-ollama-stub"
        stub_dir.mkdir()
        (stub_dir / "ollama.py").write_text(
            "raise ImportError('test stub: ollama intentionally unavailable')\n",
            encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(AGENT), "--target", "target.local",
             "--max-steps", "1"],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin", "HOME": str(iso_home),
                 "RHODAWK_HOME": str(iso_home),
                 "PYTHONPATH": str(stub_dir),
                 "PYTHONDONTWRITEBYTECODE": "1",
                 # v2.3.2 hermetic fix: pin OLLAMA_HOST to a dead port HERE —
                 # the docstring always claimed the iso_home fixture does this,
                 # but iso_home only creates a directory. On a host running a
                 # real local Ollama on :11434 the preflight probe SUCCEEDED,
                 # the agent walked into the pipeline and the 60s timeout
                 # expired (TimeoutExpired) instead of the clean exit 1.
                 "OLLAMA_HOST": "http://127.0.0.1:1"})
        assert proc.returncode == 1
        assert "Traceback" not in proc.stderr
        combined = proc.stdout + proc.stderr
        assert "Cannot reach the Ollama server" in combined
        # No session directory may be created before the backend check.
        assert not (iso_home / "recon" / "target.local" / "agent_session.json").exists()

    def test_preflight_helper_blocks_without_ollama(self, iso_home,
                                                    monkeypatch):
        import agent
        from agent import _agent_preflight_backend

        # v2.2.2 P2: force the package-missing state in-process too — the
        # active venv may legitimately have `ollama` installed.
        # v2.3.0: with the builtin REST loop the package is optional, so the
        # preflight for an UNNAMED provider still probes the Ollama server
        # (unreachable here via OLLAMA_HOST) and exits 1 with the fix line.
        monkeypatch.setattr(agent, "_OLLAMA_OK", False)
        monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")

        class A:  # minimal args namespace
            langgraph = False
        with pytest.raises(SystemExit) as exc:
            _agent_preflight_backend(A())
        assert exc.value.code == 1


# ─────────────────────────────────────────────────────────────────────
# Group B — #11 setup ollama reachability probe
# ─────────────────────────────────────────────────────────────────────

class TestBug11SetupOllamaProbe:
    def test_setup_persists_fast_and_warns_when_unreachable(self, iso_home):
        proc = run_cli(["setup", "--provider", "ollama",
                        "--model", "qwen3:14b"], iso_home)
        assert proc.returncode == 0
        cfg = iso_home / "config.json"
        assert cfg.is_file()
        mode = stat.S_IMODE(cfg.stat().st_mode)
        assert mode == 0o600
        data = json.loads(cfg.read_text())
        assert data.get("provider") == "ollama"
        # Ollama is not running in the test sandbox -> actionable WARN on
        # stderr, while the run still exits 0 (fast non-interactive path).
        assert "WARN" in proc.stderr
        assert "ollama pull qwen3:14b" in proc.stderr or "ollama serve" in proc.stderr


# ─────────────────────────────────────────────────────────────────────
# Group B — #12 proxy --scope file-not-found message
# ─────────────────────────────────────────────────────────────────────

class TestBug12ProxyScopePathMessage:
    def test_missing_explicit_path_named_exactly(self, iso_home, tmp_path):
        missing = tmp_path / "nope-v214.json"
        proc = run_cli(["proxy", "start", "--scope", str(missing)], iso_home)
        assert proc.returncode == 3
        assert f"scope manifest file not found: {missing}" in (proc.stdout
                                                               + proc.stderr)

    def test_from_manifest_arg_helper(self):
        from proxy.enclave import EnclaveError, resolve_manifest_arg
        with pytest.raises(EnclaveError) as exc:
            resolve_manifest_arg("/tmp/definitely-missing-v214.json",
                                 home=Path("/tmp"))
        assert "scope manifest file not found" in str(exc.value)


# ─────────────────────────────────────────────────────────────────────
# Group C — #13 installer venv health
# ─────────────────────────────────────────────────────────────────────

class TestBug13InstallVenvHealth:
    def test_health_check_tests_pip_not_just_python(self):
        src = INSTALL.read_text(encoding="utf-8")
        assert "-m pip --version" in src

    def test_false_claims_removed(self):
        src = INSTALL.read_text(encoding="utf-8")
        # The old unconditional claims contradicted the "[i] No managed venv"
        # fallback; they must never print for a broken venv now.
        assert "requests + mcp live inside the venv" not in src
        assert 'echo "[+] Reusing existing venv at $venv_dir"' in src  # healthy path only

    def test_half_built_venv_is_removed_on_failure(self):
        src = INSTALL.read_text(encoding="utf-8")
        assert "rm -rf \"$venv_dir\"" in src

    def test_honest_warning_has_remediation(self):
        src = INSTALL.read_text(encoding="utf-8")
        assert "python3-venv" in src
        assert "uv tool install rhodawk-bounty-hunter" in src


# ─────────────────────────────────────────────────────────────────────
# Group C — #14 uninstall.sh MCP cleanup
# ─────────────────────────────────────────────────────────────────────

class TestBug14UninstallMcp:
    def _settings(self, home: Path) -> Path:
        root = home / ".claude"
        root.mkdir(parents=True, exist_ok=True)
        settings = root / "settings.json"
        settings.write_text(json.dumps({
            "permissions": {"allow": ["Bash(ls:*)"]},
            "mcpServers": {
                "rhodawk": {"command": "rhodawk", "args": ["mcp", "serve"]},
                "user-other-mcp": {"command": "other", "args": []},
            },
        }, indent=2))
        (root / "settings.json.bak").write_text(
            json.dumps({"mcpServers": {"rhodawk": {"command": "rhodawk"}}}))
        return settings

    def test_agent_mcp_removes_only_rhodawk_entry(self, tmp_path):
        settings = self._settings(tmp_path)
        proc = subprocess.run(
            ["bash", str(UNINSTALL), "--agent", "mcp", "--yes"],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
                 "RHODAWK_HOME": str(tmp_path / "rhodawk-home")})
        assert proc.returncode == 0
        data = json.loads(settings.read_text())
        assert "rhodawk" not in data.get("mcpServers", {})
        assert data["mcpServers"]["user-other-mcp"]["command"] == "other"
        assert "permissions" in data  # unrelated settings untouched
        assert not (settings.parent / "settings.json.bak").exists()

    def test_agent_mcp_removes_first_merge_bak_without_rhodawk_marker(
            self, tmp_path):
        """QA Stage 2-4 Fix 2 (S12_uninst_mcp_merge): install.sh's atomic
        merge writes settings.json.bak as a snapshot of the PRE-merge file.
        On a first merge into a user file that never contained rhodawk, the
        snapshot carries NO rhodawk string — the old grep -qi rhodawk guard
        skipped it and the .bak survived every --agent mcp uninstall. The
        .bak must be removed while every other user entry stays intact."""
        root = tmp_path / ".claude"
        root.mkdir(parents=True)
        settings = root / "settings.json"
        settings.write_text(json.dumps({
            "permissions": {"allow": ["Bash(ls:*)"]},
            "mcpServers": {
                "rhodawk": {"command": "rhodawk", "args": ["mcp", "serve"]},
                "existing-user-server": {"command": "user-cmd", "args": []},
            },
        }, indent=2))
        # The real installer artifact: pre-merge snapshot WITHOUT any
        # rhodawk reference (the grep guard could never match it).
        (root / "settings.json.bak").write_text(json.dumps({
            "permissions": {"allow": ["Bash(ls:*)"]},
            "mcpServers": {
                "existing-user-server": {"command": "user-cmd", "args": []},
            },
        }, indent=2))
        proc = subprocess.run(
            ["bash", str(UNINSTALL), "--agent", "mcp", "--yes"],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
                 "RHODAWK_HOME": str(tmp_path / "rhodawk-home")})
        assert proc.returncode == 0
        data = json.loads(settings.read_text())
        assert "rhodawk" not in data.get("mcpServers", {})
        assert data["mcpServers"]["existing-user-server"]["command"] == "user-cmd", \
            "existing user MCP server must be preserved"
        assert "permissions" in data
        assert not (root / "settings.json.bak").exists(), \
            "installer-created settings.json.bak residue must be removed"

    def test_unsupported_before_fix_now_supported(self, tmp_path):
        proc = subprocess.run(
            ["bash", str(UNINSTALL), "--agent", "mcp", "--yes"],
            capture_output=True, text=True, timeout=60, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
        assert "Unsupported agent" not in proc.stderr

    def test_help_documents_mcp(self):
        proc = subprocess.run(
            ["bash", str(UNINSTALL), "--help"], capture_output=True,
            text=True, timeout=30, cwd=str(REPO_ROOT),
            env={"PATH": "/usr/bin:/bin"})
        assert "--agent mcp" in proc.stdout


# ─────────────────────────────────────────────────────────────────────
# Group C — #15 npm / standalone coexistence
# ─────────────────────────────────────────────────────────────────────

class TestBug15NpmCoexistenceDocs:
    def test_readme_documents_coexistence(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "EEXIST" in readme
        assert "npm install -g --force @rhodawkai/bounty-hunter" in readme
        assert "npx @rhodawkai/bounty-hunter" in readme

    def test_npm_readme_documents_coexistence(self):
        npm_readme = (REPO_ROOT / "npm" / "README.md").read_text(encoding="utf-8")
        assert "EEXIST" in npm_readme
        assert "npm install -g --force @rhodawkai/bounty-hunter" in npm_readme

    def test_install_sh_detects_npm_wrapper(self):
        src = INSTALL.read_text(encoding="utf-8")
        assert "@rhodawkai/bounty-hunter" in src
        assert "EEXIST" in src


# ─────────────────────────────────────────────────────────────────────
# Group D — #16 hermetic chaos-test fixture warning
# ─────────────────────────────────────────────────────────────────────

class TestBug16FixtureWarningSuppressed:
    def test_hermetic_run_clean_first_line_and_100_blocked(self, iso_home):
        proc = run_cli(["--no-banner", "proxy", "chaos-test",
                        "--mode", "hermetic"], iso_home, timeout=180)
        assert proc.returncode == 0
        out = proc.stdout + proc.stderr
        assert "carries a :port or /path constraint" not in out
        assert "vectors: 120" in out
        assert "blocked: 120" in out

    def test_suppression_context_manager_scoped(self):
        # The suppression must be opt-in: direct construction still warns.
        manifest = CompiledScopeManifest(
            program_handle="warn-probe",
            allow_patterns=["app.inscope.example"],
            exclude_patterns=["app.inscope.example/private"],
        )
        import io
        import contextlib
        from tools.scope_checker import ScopeChecker
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            checker = ScopeChecker.from_manifest(manifest)
        assert "carries a :port or /path constraint" in err.getvalue()
        err2 = io.StringIO()
        with contextlib.redirect_stderr(err2):
            with suppressed_pattern_warnings():
                ScopeChecker.from_manifest(manifest)
        assert "carries a :port or /path constraint" not in err2.getvalue()


# ─────────────────────────────────────────────────────────────────────
# Group D — #17 doctor reconFTW capabilities row
# ─────────────────────────────────────────────────────────────────────

class TestBug17DoctorReadinessRow:
    def test_doctor_prints_capabilities_row(self, iso_home):
        proc = run_cli(["doctor"], iso_home, timeout=120)
        out = proc.stdout + proc.stderr
        assert "reconFTW capabilities" in out
        assert "ready" in out


# ─────────────────────────────────────────────────────────────────────
# Group D — #18 delta.json initial baseline flag
# ─────────────────────────────────────────────────────────────────────

class TestBug18DeltaInitialBaseline:
    @pytest.fixture
    def fusion_dir(self, tmp_path):
        rd = tmp_path / "recon" / "t.example.com"
        for sub in ("subdomains", "live", "ports", "urls", "js", "hosts"):
            (rd / sub).mkdir(parents=True)
        (rd / "subdomains" / "all.txt").write_text("t.example.com\n")
        (rd / "live" / "httpx_full.txt").write_text(
            "https://t.example.com [200] [Example] [nginx] [2048]\n")
        (rd / "live" / "urls.txt").write_text("https://t.example.com\n")
        (rd / "ports" / "nmap_greppable.txt").write_text(
            "Host: 93.184.216.34 () Ports: 80/open/tcp//http///\n")
        (rd / "hosts" / "resolution.txt").write_text(
            "t.example.com\t93.184.216.34\t\n")
        return rd

    def test_initial_run_flags_baseline(self, fusion_dir, monkeypatch, tmp_path):
        from tools import recon_fusion as rf
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        _, delta = rf.fuse(fusion_dir, "t.example.com",
                           scope_domains=["*.t.example.com"])
        assert delta["has_previous_run"] is False
        assert delta["is_initial_baseline"] is True
        on_disk = json.loads((fusion_dir / "delta.json").read_text())
        assert on_disk["is_initial_baseline"] is True

    def test_second_run_not_baseline(self, fusion_dir, monkeypatch, tmp_path):
        from tools import recon_fusion as rf
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        rf.fuse(fusion_dir, "t.example.com",
                scope_domains=["*.t.example.com"])
        _, delta2 = rf.fuse(fusion_dir, "t.example.com",
                            scope_domains=["*.t.example.com"])
        assert delta2["has_previous_run"] is True
        assert delta2["is_initial_baseline"] is False


# ─────────────────────────────────────────────────────────────────────
# Group D — #19 docs + $RHODAWK_HOME config parity
# ─────────────────────────────────────────────────────────────────────

class TestBug19DocsAndConfigParity:
    def test_readme_uninstall_docs_accurate(self):
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "does not have --agent antigravity or --agent mcp" not in readme
        assert "--agent mcp --yes" in readme

    def test_commands_readme_count_is_42(self):
        head = (REPO_ROOT / "commands" / "README.md").read_text(
            encoding="utf-8").splitlines()
        cmd_readme = "\n".join(head[:5])
        assert "42 slash commands" in cmd_readme
        assert "33 slash commands" not in cmd_readme

    def test_opencode_md_install_flag_fixed(self):
        src = (REPO_ROOT / "OPENCODE.md").read_text(encoding="utf-8")
        assert "./install.sh --agent opencode" in src
        assert "install.sh --opencode" not in src

    def test_engine_config_honors_rhodawk_home(self, monkeypatch, tmp_path):
        import importlib
        import engine as engine_mod
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        # v2.2.2: engine.py now honors $RHODAWK_CONFIG_FILE (parity with
        # brain.py) — clear the conftest-wide override so THIS test exercises
        # the $RHODAWK_HOME-derived default path (mirrors the delenv in
        # test_brain_saved_config_honors_rhodawk_home below).
        monkeypatch.delenv("RHODAWK_CONFIG_FILE", raising=False)
        importlib.reload(engine_mod)
        assert engine_mod.CONFIG == (tmp_path / "home" / "config.json")
        # save_config lands in $RHODAWK_HOME and is 0600.
        engine_mod.save_config({"provider": "x"})
        cfg = tmp_path / "home" / "config.json"
        assert cfg.is_file()
        assert stat.S_IMODE(cfg.stat().st_mode) == 0o600

    def test_brain_saved_config_honors_rhodawk_home(self, monkeypatch, tmp_path):
        home = tmp_path / "home"
        home.mkdir(parents=True)
        (home / "config.json").write_text(json.dumps({"provider": "ollama"}))
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.delenv("RHODAWK_CONFIG_FILE", raising=False)
        from brain import LLMClient
        assert LLMClient._load_saved_config().get("provider") == "ollama"

    def test_capability_registry_config_honors_rhodawk_home(
            self, monkeypatch, tmp_path):
        home = tmp_path / "home"
        home.mkdir(parents=True)
        (home / "config.json").write_text(
            json.dumps({"rtw_home": str(tmp_path / "rtw")}))
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.delenv("RHODAWK_CONFIG_FILE", raising=False)
        from tools.capability_registry import _rtw_home_from_config
        assert _rtw_home_from_config() == tmp_path / "rtw"

    def test_mcp_doctor_cli_honors_rhodawk_home(self):
        src = (RHODAWK_DIR / "mcp" / "rhodawk-mcp" / "cli.py").read_text(
            encoding="utf-8")
        assert 'get_env("RHODAWK_HOME")' in src
        # no unconditional home-relative config path anymore
        assert 'Path.home() / ".rhodawk" / "config.json"' not in src

    def test_credentials_vault_already_rhodawk_home_aware(self):
        src = (RHODAWK_DIR / "tools" / "credentials.py").read_text(
            encoding="utf-8")
        assert 'get_env("RHODAWK_HOME")' in src
