"""regression tests — scope-compile → recon → vuln_scanner handoff,
CLI wiring, env redaction denylist, katana install, /recon doc accuracy.

Covers the teardown defects fixed in this release:

1. P0 handoff: the shared resolver ``resolve_scope_manifest()`` (and its
   ``scope_checker.py --resolve-manifest`` CLI) bridges the program-handle
   keyed manifest (``scope-compile acme`` →
   ``$RHODAWK_HOME/recon/acme/scope/compiled_scope.json``) to a
   target-keyed session (``rhodawk recon acme.example``), with fail-closed
   semantics for explicit/env authorities, ambiguity, and tampered-only
   candidates. ``recon_engine.sh`` honors ``$RHODAWK_SCOPE_MANIFEST`` AND
   auto-resolves the ``acme`` manifest for ``acme.example`` (stubbed tools,
   0 real network calls). ``_scope_gate.sh`` / ``vuln_scanner.sh`` resolve
   the same manifest instead of exiting 3.
2. ``--quick`` wiring (revised after review): ``cmd_hunt``/``cmd_recon``
   forward ``--quick`` as an argv flag to ``recon_engine.sh`` /
   ``vuln_scanner.sh`` — no ``tools/hunt.py`` delegation, no
   ``-follow-redirects`` while scope enforcement is on, scope flags
   preserved, and scope-blocked runs exit 3 (never 0).
3. CLI scope-flag handoff (post-``66ca744`` review): ``rhodawk hunt
   --scope-domain/--scope-exclude`` compiles an EPHEMERAL SHA-256
   ``CompiledScopeManifest`` (``tempfile.TemporaryDirectory``
   ``rhodawk-cli-scope-*``, ``finally``-cleaned) and passes it to BOTH
   phases — Case A (``--scope-domain``, no compiled manifest,
   ``auth_mode="cli_flags"``, target membership validated pre-spawn),
   Case B (compiled manifest + ``--scope-exclude`` → narrowed copy,
   ``allow_patterns`` never widened), Case C (no authority → unchanged
   fail-closed exit 3), Case D (``--no-scope-check`` → child-env opt-out
   only). ``vuln_scanner.sh`` drops excluded hosts via its scope filter.
4. Uninstall ownership (post-``66ca744`` review): fallback symlinks to
   ``rhodawk/agent.py`` / ``rhodawk/engine.py`` are recognized managed
   commands; ``uninstall.sh --agent claude`` reclaims the CLI links +
   marker-guarded venv for Claude-only installs, while an explicit
   ``--agent standalone`` install (``.standalone-installed`` marker) keeps
   its links until its own uninstall runs.
5. ``/recon`` offline fallback: the doc snippet tests ``import rhodawk``
   before trusting any Python binary and resolves ``recon_engine.sh`` via
   the linked ``rhodawk`` binary (``readlink -f``) or the repo checkout
   when the venv exists but the package does not (offline install).
6. ``safe_scanner_env()`` strips GITHUB_TOKEN / GH_TOKEN /
   AWS_SECRET_ACCESS_KEY while preserving PDCP_API_KEY.
7. ``install_tools.sh`` installs ``katana``.
8. ``commands/recon.md`` invokes the installed CLI as primary (never a
   repo-relative engine path) and carries zero phantom output-path claims.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE = RHODAWK_DIR / "tools" / "recon_engine.sh"
ENGINE_PY = RHODAWK_DIR / "engine.py"
SCOPE_CHECKER = RHODAWK_DIR / "tools" / "scope_checker.py"
SCOPE_GATE = RHODAWK_DIR / "tools" / "_scope_gate.sh"
VULN_SCANNER = RHODAWK_DIR / "tools" / "vuln_scanner.sh"
INSTALL_TOOLS = REPO_ROOT / "install_tools.sh"
INSTALL_SH = REPO_ROOT / "install.sh"
UNINSTALL_SH = REPO_ROOT / "uninstall.sh"
RECON_DOC = REPO_ROOT / "commands" / "recon.md"

for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools.credentials import safe_scanner_env, secret_env_vars_to_strip  # noqa: E402
from tools.scope_checker import (  # noqa: E402
    ScopeManifestResolutionError,
    resolve_scope_manifest,
)

TARGET = "acme.example"
ALLOW = ["*.acme.example", "acme.example"]


@pytest.fixture(autouse=True)
def _clean_scope_env(monkeypatch):
    """Isolate the resolver from the developer/CI environment."""
    monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
    monkeypatch.delenv("RHODAWK_SCOPE_UNSAFE", raising=False)


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def save_program(home: Path, handle: str = "acme", allow=None,
                 mirror: bool = False):
    """Compile a hash-valid manifest under <home>/recon/<handle>/scope/ (the
    scope-compile layout), optionally plus the <home>/scope mirror copy."""
    manifest = CompiledScopeManifest(
        program_handle=handle,
        program_name=f"{handle} program",
        auth_mode="keyless_public",
        sources=["test"],
        allow_patterns=list(allow if allow is not None else ALLOW),
        max_rps=5.0,
    )
    primary = manifest.save(home / "recon" / handle / "scope"
                            / "compiled_scope.json")
    mirror_path = None
    if mirror:
        mirror_path = manifest.save(home / "scope"
                                    / f"{handle}_compiled_scope.json")
    return primary, mirror_path


def tamper_manifest(path: Path) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    data["allow_patterns"] = list(data.get("allow_patterns", [])) + [
        "*.evil.example"]
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def _stub(tmp_path: Path, name: str, body: str) -> Path:
    p = tmp_path / name
    p.write_text("#!/bin/bash\n" + body)
    p.chmod(0o755)
    return p


NOOP_TOOLS = ("amass", "nmap", "naabu", "nuclei", "katana", "gau", "ffuf",
              "waybackurls", "anew", "dnsx", "dig", "subzy", "arjun")


@pytest.fixture
def handoff_env(tmp_path, monkeypatch):
    """Hermetic recon-engine harness for the handle != target handoff:
    scanners stubbed, curl fails fast (offline), httpx is a PD-shaped stub
    that touches a marker when it runs, RTW_HOME unset."""
    stub_bin = tmp_path / "stub-bin"
    stub_bin.mkdir()
    _stub(stub_bin, "curl", "exit 7\n")
    for tool in NOOP_TOOLS:
        _stub(stub_bin, tool, "exit 0\n")
    _stub(stub_bin, "subfinder",
          'out=""\n'
          'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; esac; shift; done\n'
          'printf "app.acme.example\\napi.acme.example\\n" > "$out"\n'
          'exit 0\n')
    httpx_stub = _stub(stub_bin, "httpx",
                       'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
                       'out=""; list=""\n'
                       'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
                       '[[ -n "$out" && -n "$list" ]] || exit 0\n'
                       'while IFS= read -r h; do\n'
                       '  [[ -z "$h" ]] && continue\n'
                       '  echo "$h [200] [Welcome] [nginx] [2048]"\n'
                       'done < "$list" > "$out"\n'
                       'touch "$HTTPX_STUB_MARKER"\n'
                       'exit 0\n')
    marker = tmp_path / "httpx_ran.marker"
    monkeypatch.setenv("RHODAWK_NO_BIN_PATH", "1")
    monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(httpx_stub))
    monkeypatch.setenv("HTTPX_STUB_MARKER", str(marker))
    monkeypatch.setenv("PATH", f"{stub_bin}:{os.environ.get('PATH', '')}")
    home = tmp_path / "rhodawk-home"
    home.mkdir()
    recon_out = tmp_path / "recon-out"
    recon_out.mkdir()
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("RECON_OUT_DIR", str(recon_out))
    monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "no-config.json"))
    monkeypatch.delenv("RTW_HOME", raising=False)
    monkeypatch.delenv("RHODAWK_AUTH_HEADERS", raising=False)
    monkeypatch.delenv("RHODAWK_RATE_LIMIT", raising=False)
    return {"home": home, "recon_out": recon_out, "marker": marker,
            "stub_bin": stub_bin}


def run_engine(args, timeout=300):
    env = os.environ.copy()
    env["RHODAWK_SKIP_DEPS"] = "1"
    return subprocess.run(
        ["bash", str(ENGINE), *args],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True,
        timeout=timeout,
    )


# ──────────────────────────────────────────────────────────────────────────────
# 1a. resolve_scope_manifest() — the shared Python resolver
# ──────────────────────────────────────────────────────────────────────────────

class TestResolveScopeManifest:
    def test_auto_match_handle_vs_target(self, tmp_path):
        home = tmp_path / "home"
        primary, _ = save_program(home, "acme")
        path, note = resolve_scope_manifest(TARGET, data_home=home)
        assert path == primary
        assert "auto-matched" in note

    def test_target_derived_when_dirname_matches(self, tmp_path):
        home = tmp_path / "home"
        primary, _ = save_program(home, "acme.example")
        path, note = resolve_scope_manifest(TARGET, data_home=home)
        assert path == primary
        assert "target-derived" in note

    def test_mirror_dedup_prefers_primary(self, tmp_path):
        home = tmp_path / "home"
        primary, mirror = save_program(home, "acme", mirror=True)
        assert mirror != primary
        path, _note = resolve_scope_manifest(TARGET, data_home=home)
        assert path == primary, "primary recon/<handle> copy must beat the mirror"

    def test_explicit_missing_fails_closed_never_falls_back(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")  # a matching manifest exists...
        missing = tmp_path / "missing.json"
        with pytest.raises(ScopeManifestResolutionError):
            resolve_scope_manifest(TARGET, explicit_manifest=str(missing),
                                   data_home=home)

    def test_explicit_tampered_fails_closed(self, tmp_path):
        mf, _ = save_program(tmp_path / "home", "acme")
        tamper_manifest(mf)
        with pytest.raises(ScopeManifestResolutionError):
            resolve_scope_manifest(TARGET, explicit_manifest=str(mf))

    def test_explicit_wins_over_auto_match(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")
        other, _ = save_program(tmp_path / "other-home", "beta",
                                allow=["*.beta.example", "beta.example"])
        path, note = resolve_scope_manifest("beta.example",
                                            explicit_manifest=str(other),
                                            data_home=home)
        assert path == other
        assert "explicit" in note

    def test_env_missing_fails_closed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST",
                           str(tmp_path / "missing.json"))
        with pytest.raises(ScopeManifestResolutionError):
            resolve_scope_manifest(TARGET, data_home=tmp_path)

    def test_env_wins_between_flag_absent_and_auto_match(self, tmp_path,
                                                         monkeypatch):
        home = tmp_path / "home"
        save_program(home, "acme")
        other, _ = save_program(tmp_path / "other-home", "beta",
                                allow=["*.beta.example", "beta.example"])
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(other))
        path, note = resolve_scope_manifest("beta.example", data_home=home)
        assert path == other
        assert "RHODAWK_SCOPE_MANIFEST" in note

    def test_ambiguous_auto_match_fails_closed_actionable(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")
        save_program(home, "beta")  # distinct manifest, same coverage
        with pytest.raises(ScopeManifestResolutionError) as excinfo:
            resolve_scope_manifest(TARGET, data_home=home)
        msg = str(excinfo.value)
        assert "acme" in msg and "beta" in msg, "must name the matching handles"
        assert "--scope-manifest" in msg, "must tell the user how to disambiguate"

    def test_tampered_only_match_fails_closed(self, tmp_path):
        home = tmp_path / "home"
        primary, _ = save_program(home, "acme")
        tamper_manifest(primary)
        with pytest.raises(ScopeManifestResolutionError):
            resolve_scope_manifest(TARGET, data_home=home)

    def test_zero_match_returns_none_not_error(self, tmp_path):
        path, note = resolve_scope_manifest("nothing.example",
                                            data_home=tmp_path / "home")
        assert path is None
        assert "no matching manifest" in note


class TestResolveManifestCli:
    """The Bash-facing entry point: scope_checker.py --resolve-manifest."""

    def _run(self, target, home, *extra):
        env = {k: v for k, v in os.environ.items()
               if k != "RHODAWK_SCOPE_MANIFEST"}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(home.parent)
        return subprocess.run(
            [sys.executable, str(SCOPE_CHECKER), "--resolve-manifest", target,
             *extra],
            capture_output=True, text=True, env=env, timeout=120,
            cwd=str(REPO_ROOT))

    def test_exit0_prints_primary_path(self, tmp_path):
        home = tmp_path / "home"
        primary, mirror = save_program(home, "acme", mirror=True)
        proc = self._run(TARGET, home)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip().splitlines()[0] == str(primary)
        assert str(mirror) != proc.stdout.strip().splitlines()[0]

    def test_exit2_when_no_match(self, tmp_path):
        proc = self._run("nothing.example", tmp_path / "home")
        assert proc.returncode == 2

    def test_exit3_ambiguous_lists_handles(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")
        save_program(home, "beta")
        proc = self._run(TARGET, home)
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stderr
        assert "--scope-manifest" in proc.stderr
        assert "acme" in proc.stderr and "beta" in proc.stderr

    def test_exit3_tampered_only(self, tmp_path):
        home = tmp_path / "home"
        primary, _ = save_program(home, "acme")
        tamper_manifest(primary)
        proc = self._run(TARGET, home)
        assert proc.returncode == 3
        assert "SHA-256 integrity" in proc.stderr


# ──────────────────────────────────────────────────────────────────────────────
# 1b. recon_engine.sh — env var + auto-resolve (stubbed tools, 0 real calls)
# ──────────────────────────────────────────────────────────────────────────────

class TestReconEngineHandoff:
    def test_scope_manifest_flag_passes_gate(self, handoff_env, tmp_path):
        primary, _ = save_program(handoff_env["home"], "acme")
        proc = run_engine([TARGET, "--scope-manifest", str(primary)])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "compiled manifest verified" in out

    def test_env_var_authority_honored(self, handoff_env, monkeypatch):
        primary, _ = save_program(handoff_env["home"], "acme")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(primary))
        proc = run_engine([TARGET])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "compiled manifest verified" in out

    def test_env_var_missing_fails_closed(self, handoff_env, monkeypatch):
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST",
                           str(handoff_env["home"] / "missing.json"))
        proc = run_engine([TARGET])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-2000:]
        assert "SCOPE BLOCK" in out
        assert not handoff_env["marker"].is_file(), "probe ran on a broken authority"

    def test_auto_resolves_handle_manifest_for_target(self, handoff_env):
        """The P0 scenario: scope-compile acme → rhodawk recon acme.example."""
        primary, _ = save_program(handoff_env["home"], "acme")
        proc = run_engine([TARGET])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "auto-resolved" in out
        assert str(primary) in out
        assert handoff_env["marker"].is_file(), "engine never reached the probe phase"

    def test_ambiguous_auto_match_blocks_exit3(self, handoff_env):
        save_program(handoff_env["home"], "acme")
        save_program(handoff_env["home"], "beta")
        proc = run_engine([TARGET])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-2500:]
        assert "auto-match failed closed" in out
        assert "--scope-manifest" in out
        assert not handoff_env["marker"].is_file()

    def test_unscoped_target_without_any_manifest_still_blocks(self, handoff_env):
        proc = run_engine([TARGET])
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr


# ──────────────────────────────────────────────────────────────────────────────
# 1c. engine.py CLI wiring — --scope-manifest on recon/hunt parses + fails
#     closed on a broken authority; --quick forwards to the shell phases
#     (no hunt.py delegation, no redirect-following, blocked => exit 3)
# ──────────────────────────────────────────────────────────────────────────────

class TestEngineCliScopeManifest:
    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_help_documents_scope_manifest(self, subcmd):
        proc = subprocess.run(
            [sys.executable, str(ENGINE_PY), subcmd, "--help"],
            capture_output=True, text=True, timeout=120,
            cwd=str(REPO_ROOT), env=dict(os.environ))
        assert proc.returncode == 0, proc.stderr[-800:]
        assert "--scope-manifest" in proc.stdout

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_missing_explicit_manifest_fails_closed_exit3(self, subcmd,
                                                          tmp_path):
        proc = subprocess.run(
            [sys.executable, str(ENGINE_PY), subcmd, TARGET,
             "--scope-manifest", str(tmp_path / "missing.json")],
            capture_output=True, text=True, timeout=180,
            cwd=str(REPO_ROOT), env=dict(os.environ))
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-1500:]
        assert "SCOPE BLOCK" in out
        assert "not found" in out


class TestCmdHuntQuickForward:
    """`--quick` rides the normal phases as an argv flag to recon_engine.sh
    and vuln_scanner.sh. The first 2.0.7 candidate delegated the whole
    pipeline to tools/hunt.py --quick with only --target, which dropped
    --scope-domain/--scope-exclude/--no-scope-check/--js-crawl, let httpx run
    WITH -follow-redirects (an in-scope host could 302 the probe out of
    scope), skipped AI analysis, and exited 0 on scope-blocked runs — every
    one of those is a regression test now."""

    @staticmethod
    def _args(**kw):
        base = dict(target=TARGET, quick=False, no_scope_check=False,
                    scope_manifest="", scope_domain=[], scope_exclude=[],
                    js_crawl=False, cmd_provider=None, cmd_model=None)
        base.update(kw)
        return argparse.Namespace(**base)

    @staticmethod
    def _fake_tools(tmp_path):
        fake_tools = tmp_path / "fake-tools"
        fake_tools.mkdir(exist_ok=True)
        (fake_tools / "recon_engine.sh").write_text("#!/bin/bash\nexit 0\n")
        (fake_tools / "vuln_scanner.sh").write_text("#!/bin/bash\nexit 0\n")
        # hunt.py deliberately absent — no path may delegate to it anymore.
        return fake_tools

    def _run_hunt(self, monkeypatch, tmp_path, *, quick, recon_output="",
                  vuln_output="", **kw):
        from rhodawk import engine

        monkeypatch.setattr(engine, "TOOLS", self._fake_tools(tmp_path))
        monkeypatch.setattr(engine, "RECON", tmp_path / "recon")
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        (tmp_path / "recon" / TARGET).mkdir(parents=True, exist_ok=True)
        home = tmp_path / "home"
        monkeypatch.setenv("RHODAWK_HOME", str(home))

        manifest_path, _ = save_program(home, "acme")
        kw.setdefault("scope_manifest", str(manifest_path))

        spawns = []

        def fake_run_shell(cmd, cwd=None, timeout=3600, env=None,
                           full_env=False):
            spawns.append({"cmd": cmd, "env": env})
            joined = " ".join(str(part) for part in cmd)
            return True, (recon_output if "recon_engine.sh" in joined
                          else vuln_output)

        monkeypatch.setattr(engine, "_run_shell", fake_run_shell)

        class _FakeBrain:
            def interpret_scan(self, *a, **k):
                return None

            def analyze_recon(self, *a, **k):
                return None

        monkeypatch.setattr(engine, "_get_brain", lambda: _FakeBrain())

        exc = None
        try:
            engine.cmd_hunt(self._args(quick=quick, **kw))
        except SystemExit as _exc:
            exc = _exc
        return spawns, manifest_path, exc

    def test_quick_forwards_to_both_shell_phases_not_hunt_py(self, tmp_path,
                                                             monkeypatch):
        spawns, manifest_path, exc = self._run_hunt(
            monkeypatch, tmp_path, quick=True)
        assert exc is None, "a manifest-scoped quick hunt must complete"
        assert len(spawns) == 2, "recon + vuln phases, nothing else"
        recon_cmd = spawns[0]["cmd"]
        vuln_cmd = spawns[1]["cmd"]
        assert "--quick" in recon_cmd, "--quick must reach recon_engine.sh"
        assert "--quick" in vuln_cmd, "--quick must reach vuln_scanner.sh"
        assert "--scope-manifest" in recon_cmd
        assert (recon_cmd[recon_cmd.index("--scope-manifest") + 1]
                == str(manifest_path))
        for spawn in spawns:
            assert not any("hunt.py" in str(part) for part in spawn["cmd"]), \
                "the hunt.py delegation must be gone"
        assert spawns[0]["env"]["RHODAWK_SCOPE_MANIFEST"] == str(manifest_path)
        assert spawns[0]["env"]["SCOPE_ENFORCED"] == "1", \
            "quick mode must keep redirect suppression on"
        assert spawns[1]["env"]["RHODAWK_SCOPE_MANIFEST"] == str(manifest_path)

    def test_quick_preserves_scope_exclude_and_js_crawl_flags(self, tmp_path,
                                                              monkeypatch):
        spawns, _mf, exc = self._run_hunt(
            monkeypatch, tmp_path, quick=True,
            scope_domain=["*.acme.example"],
            scope_exclude=["excluded.acme.example"], js_crawl=True)
        assert exc is None
        cmd = spawns[0]["cmd"]
        for flag, val in (("--scope-domain", "*.acme.example"),
                          ("--scope-exclude", "excluded.acme.example")):
            assert flag in cmd and val in cmd, f"{flag} dropped in quick mode"
        assert "--js-crawl" in cmd, "--js-crawl dropped in quick mode"

    def test_quick_no_scope_check_opt_out_still_flows(self, tmp_path,
                                                      monkeypatch):
        spawns, _mf, exc = self._run_hunt(
            monkeypatch, tmp_path, quick=True, no_scope_check=True,
            scope_manifest="")
        assert exc is None
        recon_cmd, vuln_env = spawns[0]["cmd"], spawns[1]["env"]
        assert "--no-scope-check" in recon_cmd
        assert "SCOPE_ENFORCED" not in spawns[0]["env"]
        assert vuln_env.get("RHODAWK_SCOPE_UNSAFE") == "1"

    def test_non_quick_run_omits_quick_flag(self, tmp_path, monkeypatch):
        spawns, _mf, exc = self._run_hunt(monkeypatch, tmp_path, quick=False)
        assert exc is None and len(spawns) == 2
        for spawn in spawns:
            assert "--quick" not in spawn["cmd"]

    def test_vuln_phase_scope_block_aborts_exit3(self, tmp_path, monkeypatch):
        _, _, exc = self._run_hunt(
            monkeypatch, tmp_path, quick=True,
            vuln_output="SCOPE BLOCK: no compiled scope manifest resolved\n")
        assert exc is not None, "a scope-blocked vuln phase must abort"
        assert exc.code == 3, "blocked runs must not exit 0"

    def test_recon_phase_scope_block_aborts_exit3(self, tmp_path, monkeypatch):
        spawns, _mf, exc = self._run_hunt(
            monkeypatch, tmp_path, quick=True,
            recon_output="SCOPE BLOCK: out of scope\n")
        assert exc is not None and exc.code == 3
        assert len(spawns) == 1, "nothing may run after a blocked recon"

    def test_hunt_quick_with_broken_authority_exits3(self, tmp_path):
        """The reviewer's false-success probe: a blocked --quick run must
        exit 3 (the delegation candidate exited 0)."""
        proc = subprocess.run(
            [sys.executable, str(ENGINE_PY), "hunt", TARGET, "--quick",
             "--scope-manifest", str(tmp_path / "missing.json")],
            capture_output=True, text=True, timeout=180,
            cwd=str(REPO_ROOT), env=dict(os.environ))
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-1500:]
        assert "SCOPE BLOCK" in out

    def test_recon_parses_quick_flag(self, tmp_path):
        """`rhodawk recon target.com --quick` (documented in /recon) must
        parse cleanly — argparse must never exit 2 with 'unrecognized
        arguments'; it still fails closed on the broken authority (exit 3,
        not 2)."""
        proc = subprocess.run(
            [sys.executable, str(ENGINE_PY), "recon", TARGET, "--quick",
             "--scope-manifest", str(tmp_path / "missing.json")],
            capture_output=True, text=True, timeout=180,
            cwd=str(REPO_ROOT), env=dict(os.environ))
        out = proc.stdout + proc.stderr
        assert "unrecognized arguments" not in out
        assert proc.returncode == 3, out[-1500:]
        assert "SCOPE BLOCK" in out


class TestReconEngineQuickMode:
    """Quick mode against the real recon_engine.sh (stubbed tools, 0 network):
    quick engages, the gate stays shut, and scope-enforced runs never let
    httpx follow redirects."""

    @staticmethod
    def _recording_httpx(stub_bin, monkeypatch):
        """Replace the fixture's httpx stub with one that records its argv."""
        args_file = stub_bin / "httpx_args.txt"
        stub = stub_bin / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            "printf '%s\\n' \"$@\" >> \"$HTTPX_ARGS_FILE\"\n"
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do\n'
            '  [[ -z "$h" ]] && continue\n'
            '  echo "$h [200] [Welcome] [nginx] [2048]"\n'
            'done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("HTTPX_ARGS_FILE", str(args_file))
        return args_file

    def test_quick_scope_enforced_never_follows_redirects(self, handoff_env,
                                                          monkeypatch):
        primary, _ = save_program(handoff_env["home"], "acme")
        args_file = self._recording_httpx(handoff_env["stub_bin"], monkeypatch)
        monkeypatch.setenv("SCOPE_ENFORCED", "1")  # engine.py exports this
        proc = run_engine([TARGET, "--quick", "--scope-manifest", str(primary)])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Mode: Quick" in out, "--quick did not engage QUICK_MODE"
        recorded = args_file.read_text()
        assert recorded.strip(), "httpx never ran — probe phase never reached"
        assert "-follow-redirects" not in recorded.splitlines(), \
            "scope-enforced quick run must not follow redirects"

    def test_quick_with_scope_domain_only_stays_safe(self, handoff_env,
                                                     monkeypatch):
        args_file = self._recording_httpx(handoff_env["stub_bin"], monkeypatch)
        monkeypatch.setenv("SCOPE_ENFORCED", "1")
        # Same patterns a real operator passes: the wildcard AND the apex
        # (the bare apex only matches the wildcard's subdomains otherwise).
        proc = run_engine([TARGET, "--quick",
                           "--scope-domain", "*.acme.example",
                           "--scope-domain", "acme.example"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Mode: Quick" in out
        assert "-follow-redirects" not in args_file.read_text().splitlines()

    def test_quick_without_scope_source_exits3_no_probe(self, handoff_env):
        proc = run_engine([TARGET, "--quick"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-2000:]
        assert "SCOPE BLOCK" in out
        assert not handoff_env["marker"].is_file(), \
            "probe ran on a blocked run"

    def test_opted_out_full_mode_still_follows_redirects(self, handoff_env,
                                                         monkeypatch):
        """Contrast: with the explicit scope opt-out (no SCOPE_ENFORCED) the
        engine keeps upstream's -follow-redirects — proving the assertions
        above have teeth and SCOPE_ENFORCED is the policy carrier."""
        save_program(handoff_env["home"], "acme")
        args_file = self._recording_httpx(handoff_env["stub_bin"], monkeypatch)
        proc = run_engine([TARGET, "--no-scope-check"])
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "-follow-redirects" in args_file.read_text().splitlines()


# ──────────────────────────────────────────────────────────────────────────────
# 1d. _scope_gate.sh / vuln_scanner.sh — resolver fallback (exit 0 not 3)
# ──────────────────────────────────────────────────────────────────────────────

class TestScopeGateAutoResolve:
    def _gate_init(self, home, target, recon_dir=""):
        env = {k: v for k, v in os.environ.items()
               if k not in ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_SCOPE_UNSAFE")}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(home.parent)
        script = (
            f'source "{SCOPE_GATE}"\n'
            f'rhodawk_scope_gate_init "{recon_dir}" "{target}"\n'
            'echo "GATE_RC=$?"\n'
        )
        return subprocess.run(["bash", "-c", script], env=env,
                              capture_output=True, text=True, timeout=120,
                              cwd=str(REPO_ROOT))

    def test_gate_resolves_handle_manifest_for_target(self, tmp_path):
        home = tmp_path / "home"
        primary, _ = save_program(home, "acme")
        proc = self._gate_init(home, TARGET)
        assert "GATE_RC=0" in proc.stdout, proc.stderr[-800:]
        assert str(primary) in proc.stdout
        assert "compiled manifest verified" in proc.stdout

    def test_gate_ambiguous_fails_closed(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")
        save_program(home, "beta")
        proc = self._gate_init(home, TARGET)
        assert "GATE_RC=3" in proc.stdout, proc.stderr[-800:]
        assert "auto-match failed closed" in proc.stderr

    def test_gate_without_manifest_still_fails_closed(self, tmp_path):
        proc = self._gate_init(tmp_path / "home", TARGET)
        assert "GATE_RC=3" in proc.stdout
        assert "no compiled scope manifest resolved" in proc.stderr

    def test_vuln_scanner_resolves_acme_for_acme_example(self, tmp_path):
        """End-to-end: vuln_scanner.sh on the target-keyed recon dir exits 0
        (not 3) by auto-resolving the handle-keyed acme manifest."""
        home = tmp_path / "home"
        save_program(home, "acme")
        recon = home / "recon" / TARGET
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            f"https://{TARGET}/page\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k not in ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_SCOPE_UNSAFE",
                            "FINDINGS_OUT_DIR")}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(tmp_path)
        proc = subprocess.run(
            ["bash", str(VULN_SCANNER), str(recon)],
            env=env, capture_output=True, text=True, timeout=300,
            cwd=str(REPO_ROOT))
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, f"expected scan completion, got {proc.returncode}: {out[-1500:]}"
        assert "SCOPE BLOCK" not in out
        assert "compiled manifest verified" in out

    def test_vuln_scanner_quick_flag_keeps_gate(self, tmp_path):
        """`--quick` reaches vuln_scanner.sh as a mode flag without
        weakening or confusing the scope gate (the engine forwards it in
        quick hunts)."""
        home = tmp_path / "home"
        save_program(home, "acme")
        recon = home / "recon" / TARGET
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            f"https://{TARGET}/page\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k not in ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_SCOPE_UNSAFE",
                            "FINDINGS_OUT_DIR")}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(tmp_path)
        proc = subprocess.run(
            ["bash", str(VULN_SCANNER), str(recon), "--quick"],
            env=env, capture_output=True, text=True, timeout=300,
            cwd=str(REPO_ROOT))
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-1500:]
        assert "SCOPE BLOCK" not in out
        assert "compiled manifest verified" in out

    def test_vuln_scanner_ambiguous_still_blocks(self, tmp_path):
        home = tmp_path / "home"
        save_program(home, "acme")
        save_program(home, "beta")
        recon = home / "recon" / TARGET
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            f"https://{TARGET}/page\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k not in ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_SCOPE_UNSAFE",
                            "FINDINGS_OUT_DIR")}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(tmp_path)
        proc = subprocess.run(
            ["bash", str(VULN_SCANNER), str(recon)],
            env=env, capture_output=True, text=True, timeout=180,
            cwd=str(REPO_ROOT))
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-800:]
        assert "auto-match failed closed" in out


# ──────────────────────────────────────────────────────────────────────────────
# 2. safe_scanner_env() denylist expansion (§7)
# ──────────────────────────────────────────────────────────────────────────────

class TestScannerEnvDenylist:
    def test_strip_set_contains_dev_cloud_tokens(self):
        strip = secret_env_vars_to_strip()
        for var in ("GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT",
                    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN", "NPM_TOKEN", "PYPI_API_TOKEN",
                    "TWINE_PASSWORD"):
            assert var in strip, f"{var} must be stripped from scanner env"

    def test_recon_provider_and_auth_session_preserved(self):
        strip = secret_env_vars_to_strip()
        for var in ("PDCP_API_KEY", "CHAOS_API_KEY"):
            assert var not in strip, f"{var} is a recon-provider input"
        assert not any(v.startswith("RHODAWK_AUTH_") for v in strip)

    def test_safe_scanner_env_strips_and_preserves(self, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "ghs_leak_value")
        monkeypatch.setenv("GH_TOKEN", "ghs_leak_value_2")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_leak_value")
        monkeypatch.setenv("PDCP_API_KEY", "pdcp_keep")
        monkeypatch.setenv("RHODAWK_AUTH_HEADERS", "X-Program: acme")
        env = safe_scanner_env()
        assert "GITHUB_TOKEN" not in env
        assert "GH_TOKEN" not in env
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert env["PDCP_API_KEY"] == "pdcp_keep"
        assert env["RHODAWK_AUTH_HEADERS"] == "X-Program: acme"


# ──────────────────────────────────────────────────────────────────────────────
# 3. install_tools.sh katana (§6)
# ──────────────────────────────────────────────────────────────────────────────

class TestInstallToolsKatana:
    def test_katana_in_brew_list(self):
        text = INSTALL_TOOLS.read_text(encoding="utf-8")
        assert '"katana"' in text, "katana missing from the Homebrew tool list"

    def test_katana_go_install_fallback(self):
        text = INSTALL_TOOLS.read_text(encoding="utf-8")
        assert "github.com/projectdiscovery/katana/cmd/katana" in text, \
            "katana missing from the no-brew go-install fallback"
        # brew name list and go fallback name list both carry it
        assert text.count("katana") >= 3


# ──────────────────────────────────────────────────────────────────────────────
# 4. commands/recon.md accuracy (§8)
# ──────────────────────────────────────────────────────────────────────────────

class TestReconDocAccuracy:
    def test_no_repo_relative_engine_invocation(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        assert "bash rhodawk/tools/recon_engine.sh" not in text, \
            "relative engine invocation breaks outside repo checkouts"
        assert "python3 rhodawk/tools/" not in text

    def test_installed_cli_is_primary(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        assert "rhodawk recon target.com --scope-manifest" in text
        assert "rhodawk scope-compile" in text
        assert "compiled_scope.json" in text

    def test_location_independent_fallback_present(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        # The engine fallback must (a) try the managed venv interpreter,
        # (b) TEST `import rhodawk` instead of trusting an executable binary
        # (offline installs create the venv WITHOUT the package), and
        # (c) resolve through the linked rhodawk binary via `readlink -f`.
        assert "${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python" in text
        assert 'import pathlib, rhodawk' in text
        assert 'RECON_SH=""' in text
        assert 'readlink -f' in text
        assert '[ -f "$RECON_SH" ] && break || RECON_SH=""' in text
        assert '[ -f "./rhodawk/tools/recon_engine.sh" ]' in text

    def test_no_unguarded_rhodawk_home_examples(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        assert '"$RHODAWK_HOME/' not in text, \
            "runnable examples must expand ${RHODAWK_HOME:-$HOME/.rhodawk} " \
            "(with RHODAWK_HOME unset the old form collapsed to /recon/...)"

    def test_recon_quick_documented_and_supported(self):
        doc = RECON_DOC.read_text(encoding="utf-8")
        assert "rhodawk recon target.com --quick" in doc
        engine_src = ENGINE_PY.read_text(encoding="utf-8")
        # p_recon carries the flag (argparse exit 2 regression) and both
        # cmd_recon/cmd_hunt forward it (quick_argv).
        assert 'p_recon.add_argument("--quick"' in engine_src
        assert "quick_argv" in engine_src

    def test_zero_phantom_output_paths(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        for phantom in ("nuclei/findings.txt", "api-endpoints.txt",
                        "candidates/{xss"):
            assert phantom not in text, f"phantom output path: {phantom}"

    def test_real_output_paths_documented(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        for real in ("urls/api_endpoints.txt", "nuclei/findings.jsonl",
                     "recon_truth.json", "delta.json"):
            assert real in text, f"real output path missing: {real}"

    def test_zero_phantom_tool_steps(self):
        text = RECON_DOC.read_text(encoding="utf-8")
        for phantom in ("gf", "Arjun", "x8", "Chaos"):
            assert phantom not in text, f"phantom tool reference: {phantom}"


# ──────────────────────────────────────────────────────────────────────────────
# 5. CLI scope flags -> BOTH phases via an ephemeral compiled manifest
#    (post-66ca744 review: vuln_scanner.sh never saw --scope-domain /
#    --scope-exclude and exited 3 with "0 probes sent"; the excludes also
#    never narrowed the scanner when a compiled manifest WAS present)
# ──────────────────────────────────────────────────────────────────────────────

class TestHuntScopeFlagHandoff:
    """`rhodawk hunt --scope-domain/--scope-exclude` must authorize recon
    AND vuln_scanner with the SAME ephemeral SHA-256 CompiledScopeManifest,
    living in a TemporaryDirectory (rhodawk-cli-scope-*) that is cleaned up
    on every exit path — $RHODAWK_HOME/recon/ and $RHODAWK_HOME/scope/ must
    stay untouched."""

    @staticmethod
    def _args(**kw):
        base = dict(target=TARGET, quick=False, no_scope_check=False,
                    scope_manifest="", scope_domain=[], scope_exclude=[],
                    js_crawl=False, cmd_provider=None, cmd_model=None)
        base.update(kw)
        return argparse.Namespace(**base)

    @staticmethod
    def _fake_tools(tmp_path):
        fake_tools = tmp_path / "fake-tools"
        fake_tools.mkdir(exist_ok=True)
        (fake_tools / "recon_engine.sh").write_text("#!/bin/bash\nexit 0\n")
        (fake_tools / "vuln_scanner.sh").write_text("#!/bin/bash\nexit 0\n")
        return fake_tools

    def _run_hunt(self, monkeypatch, tmp_path, capsys, *, quick=False, **kw):
        from rhodawk import engine

        monkeypatch.setattr(engine, "TOOLS", self._fake_tools(tmp_path))
        monkeypatch.setattr(engine, "RECON", tmp_path / "recon")
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        (tmp_path / "recon" / TARGET).mkdir(parents=True, exist_ok=True)
        home = tmp_path / "home"
        home.mkdir(exist_ok=True)
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        monkeypatch.delenv("RHODAWK_SCOPE_UNSAFE", raising=False)

        kept_manifests = []
        spawns = []

        def fake_run_shell(cmd, cwd=None, timeout=3600, env=None,
                           full_env=False):
            spawns.append({"cmd": list(cmd), "env": dict(env or {})})
            # The ephemeral manifest lives in a TemporaryDirectory that the
            # finally: block removes after cmd_hunt returns — snapshot the
            # file NOW so its content/hash can be asserted afterwards.
            mf = (env or {}).get("RHODAWK_SCOPE_MANIFEST")
            if mf and os.path.isfile(mf):
                keep = tmp_path / f"kept-manifest-{len(kept_manifests)}.json"
                shutil.copyfile(mf, keep)
                kept_manifests.append({"path": mf, "snapshot": keep})
            return True, ""

        monkeypatch.setattr(engine, "_run_shell", fake_run_shell)

        class _FakeBrain:
            def interpret_scan(self, *a, **k):
                return None

            def analyze_recon(self, *a, **k):
                return None

        monkeypatch.setattr(engine, "_get_brain", lambda: _FakeBrain())

        exc = None
        try:
            engine.cmd_hunt(self._args(quick=quick, **kw))
        except SystemExit as _exc:
            exc = _exc
        return {"spawns": spawns, "kept": kept_manifests, "exc": exc,
                "home": home, "out": capsys.readouterr().out}

    def _assert_no_leftover_manifests(self, home):
        leftovers = [p for p in home.rglob("compiled_scope.json")]
        assert leftovers == [], \
            f"CLI scope flags must never write manifests under $RHODAWK_HOME: {leftovers}"
        home_parts = len(home.parts)
        leftovers_scope = [p for p in home.rglob("*")
                           if "scope" in p.parts[home_parts:] and p.is_file()]
        assert leftovers_scope == []

    def test_scope_domain_authorizes_both_phases_full(self, tmp_path,
                                                      monkeypatch, capsys):
        """Case A: --scope-domain with NO compiled manifest — both phases run
        cleanly on the same ephemeral cli_flags manifest (the pre-fix run died
        at vuln_scanner.sh with exit 3 / '0 probes sent')."""
        result = self._run_hunt(
            monkeypatch, tmp_path, capsys,
            scope_domain=["*.acme.example", "acme.example"])
        assert result["exc"] is None, result["out"][-1500:]
        assert len(result["spawns"]) == 2, "recon + vuln, nothing else"
        recon_spawn, vuln_spawn = result["spawns"]
        # the SAME authority reaches both phases
        mf_recon = recon_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        mf_vuln = vuln_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        assert mf_recon and mf_recon == mf_vuln
        assert "--scope-manifest" in recon_spawn["cmd"]
        assert (recon_spawn["cmd"][recon_spawn["cmd"].index("--scope-manifest") + 1]
                == mf_recon)
        # scoping is active -> redirect suppression stays ON, no opt-out leak
        assert recon_spawn["env"]["SCOPE_ENFORCED"] == "1"
        assert "RHODAWK_SCOPE_UNSAFE" not in recon_spawn["env"]
        assert "RHODAWK_SCOPE_UNSAFE" not in vuln_spawn["env"]
        # full mode: no --quick anywhere
        assert "--quick" not in recon_spawn["cmd"]
        assert "--quick" not in vuln_spawn["cmd"]
        # the ephemeral manifest is a hash-valid cli_flags manifest
        assert len(result["kept"]) >= 1
        from contracts.scope import CompiledScopeManifest as _MF
        mf = _MF.load(str(result["kept"][0]["snapshot"]), require_valid_hash=True)
        assert mf.auth_mode == "cli_flags"
        assert mf.allow_patterns == ["*.acme.example", "acme.example"]
        # lives outside $RHODAWK_HOME and is gone after cmd_hunt returns
        mf_path = Path(result["kept"][0]["path"])
        assert not mf_path.is_relative_to(result["home"])
        assert not mf_path.exists(), "ephemeral manifest must be cleaned up"
        assert "rhodawk-cli-scope-" in str(mf_path)
        self._assert_no_leftover_manifests(result["home"])

    def test_scope_domain_authorizes_both_phases_quick(self, tmp_path,
                                                       monkeypatch, capsys):
        """Case A + --quick: the blocked-quick regression stays dead — quick
        mode rides the same ephemeral-manifest handoff."""
        result = self._run_hunt(
            monkeypatch, tmp_path, capsys, quick=True,
            scope_domain=["acme.example"])
        assert result["exc"] is None, result["out"][-1500:]
        recon_spawn, vuln_spawn = result["spawns"]
        assert "--quick" in recon_spawn["cmd"]
        assert "--quick" in vuln_spawn["cmd"]
        assert recon_spawn["env"]["RHODAWK_SCOPE_MANIFEST"] == \
            vuln_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        assert recon_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        assert recon_spawn["env"]["SCOPE_ENFORCED"] == "1"
        self._assert_no_leftover_manifests(result["home"])

    def test_scope_exclude_narrows_compiled_manifest_for_scanner(
            self, tmp_path, monkeypatch, capsys):
        """Case B: compiled manifest + --scope-exclude — the scanner receives
        the NARROWED ephemeral manifest (allow never widened, denylist wins),
        not the un-narrowed original (the pre-fix scanner ignored the
        exclusion entirely)."""
        home = tmp_path / "seeded"
        primary, _ = save_program(home, "acme")
        result = self._run_hunt(
            monkeypatch, tmp_path, capsys,
            scope_manifest=str(primary),
            scope_exclude=["excluded.acme.example", "secret.acme.example"])
        assert result["exc"] is None, result["out"][-1500:]
        recon_spawn, vuln_spawn = result["spawns"]
        mf_path = recon_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        assert mf_path == vuln_spawn["env"]["RHODAWK_SCOPE_MANIFEST"]
        assert mf_path != str(primary), \
            "the scanner must receive the narrowed manifest, not the original"
        assert "--scope-manifest" in recon_spawn["cmd"]
        assert (recon_spawn["cmd"][recon_spawn["cmd"].index("--scope-manifest") + 1]
                == mf_path)
        assert len(result["kept"]) >= 1
        from contracts.scope import CompiledScopeManifest as _MF
        mf = _MF.load(str(result["kept"][0]["snapshot"]), require_valid_hash=True)
        assert mf.allow_patterns == sorted(ALLOW), "allow_patterns must never widen"
        assert mf.exclude_patterns == ["excluded.acme.example",
                                       "secret.acme.example"]
        assert mf.program_handle == "acme", "program identity is preserved"
        assert not Path(mf_path).exists(), "ephemeral manifest must be cleaned up"
        self._assert_no_leftover_manifests(tmp_path / "home")

    def test_scope_domain_out_of_scope_target_blocks_pre_spawn(
            self, tmp_path, monkeypatch, capsys):
        """Case A, out-of-scope target: SCOPE BLOCK + exit 3 with 0 spawns —
        validated BEFORE recon, never a partial run."""
        result = self._run_hunt(
            monkeypatch, tmp_path, capsys,
            target="evil.example", scope_domain=["acme.example"])
        assert result["exc"] is not None
        assert result["exc"].code == 3
        assert result["spawns"] == [], "a blocked run must spawn nothing"
        assert "SCOPE BLOCK" in result["out"]

    def test_scope_domain_invalid_pattern_blocks_pre_spawn(
            self, tmp_path, monkeypatch, capsys):
        """Case A, dangerous pattern (wildcard over a public suffix):
        ScopeError -> SCOPE BLOCK + exit 3 with 0 spawns."""
        result = self._run_hunt(
            monkeypatch, tmp_path, capsys,
            scope_domain=["*.com"])
        assert result["exc"] is not None
        assert result["exc"].code == 3
        assert result["spawns"] == []
        assert "SCOPE BLOCK" in result["out"]

    def test_no_scope_check_opt_out_untouched_by_ephemeral_logic(
            self, tmp_path, monkeypatch, capsys):
        """Case D regression: --no-scope-check keeps the exact pre-change
        contract (child-env RHODAWK_SCOPE_UNSAFE=1, no SCOPE_ENFORCED, no
        ephemeral manifest, no exit-3 pre-check)."""
        result = self._run_hunt(monkeypatch, tmp_path, capsys, quick=True,
                                no_scope_check=True)
        assert result["exc"] is None
        recon_spawn, vuln_spawn = result["spawns"]
        assert "--no-scope-check" in recon_spawn["cmd"]
        assert "SCOPE_ENFORCED" not in recon_spawn["env"]
        assert "RHODAWK_SCOPE_MANIFEST" not in recon_spawn["env"]
        assert vuln_spawn["env"].get("RHODAWK_SCOPE_UNSAFE") == "1"
        assert "RHODAWK_SCOPE_MANIFEST" not in vuln_spawn["env"]

    # ── real-shell enforcement of the ephemeral authority ──────────────────

    @staticmethod
    def _recording_httpx(stub_bin, monkeypatch):
        """Replace the fixture's httpx stub with one that records its argv."""
        args_file = stub_bin / "httpx_args.txt"
        stub = stub_bin / "httpx"
        stub.write_text(
            "#!/bin/bash\n"
            'if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi\n'
            "printf '%s\\n' \"$@\" >> \"$HTTPX_ARGS_FILE\"\n"
            'out=""; list=""\n'
            'while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done\n'
            '[[ -n "$out" && -n "$list" ]] || exit 0\n'
            'while IFS= read -r h; do\n'
            '  [[ -z "$h" ]] && continue\n'
            '  echo "$h [200] [Welcome] [nginx] [2048]"\n'
            'done < "$list" > "$out"\n'
            "exit 0\n")
        stub.chmod(0o755)
        monkeypatch.setenv("HTTPX_ARGS_FILE", str(args_file))
        return args_file

    @pytest.fixture
    def stub_bin(self, tmp_path, monkeypatch):
        stub_bin = tmp_path / "stub-bin"
        stub_bin.mkdir()
        _stub(stub_bin, "curl", "exit 7\n")
        for tool in NOOP_TOOLS:
            _stub(stub_bin, tool, "exit 0\n")
        _stub(stub_bin, "subfinder", "exit 0\n")
        return stub_bin

    def test_ephemeral_manifest_quick_run_never_follows_redirects(
            self, stub_bin, monkeypatch, tmp_path):
        """Engine-built ephemeral manifest -> REAL recon_engine.sh --quick:
        quick engages, the gate accepts the cli_flags manifest, and httpx
        never receives -follow-redirects (the redirect-suppression carrier
        SCOPE_ENFORCED=1 stays effective for CLI-flag scope authority)."""
        from rhodawk import engine

        args_file = self._recording_httpx(stub_bin, monkeypatch)
        monkeypatch.setenv("SCOPE_ENFORCED", "1")  # engine.py exports this
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("HOME", str(tmp_path))
        # handoff_env-style pinning: the recording httpx stub + stubbed tools
        monkeypatch.setenv("RHODAWK_NO_BIN_PATH", "1")
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub_bin / "httpx"))
        monkeypatch.setenv("PATH", f"{stub_bin}:{os.environ.get('PATH', '')}")
        manifest_obj, block = engine._build_ephemeral_scope_manifest(
            ["*.acme.example", "acme.example"], [], target=TARGET)
        assert block == "", block
        manifest_path, tmp_dir = engine._save_ephemeral_manifest(manifest_obj)
        try:
            proc = run_engine([TARGET, "--quick", "--scope-manifest",
                               manifest_path])
        finally:
            tmp_dir.cleanup()
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "Mode: Quick" in out, "--quick did not engage QUICK_MODE"
        recorded = args_file.read_text()
        assert recorded.strip(), "httpx never ran — probe phase never reached"
        assert "-follow-redirects" not in recorded.splitlines(), \
            "scope-enforced quick run must not follow redirects"

    def test_scanner_drops_excluded_host_via_ephemeral_manifest(
            self, stub_bin, monkeypatch, tmp_path):
        """Case B end-to-end against the REAL vuln_scanner.sh: the narrowed
        ephemeral manifest drives rhodawk_scope_gate_filter, so the excluded
        host is quarantined to .scope_dropped.txt and never scanned."""
        from rhodawk import engine

        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("HOME", str(tmp_path))
        primary, _ = save_program(home, "acme")
        manifest_obj, block = engine._build_ephemeral_scope_manifest(
            [], ["excluded.acme.example"], base_manifest_path=str(primary))
        assert block == "", block
        manifest_path, tmp_dir = engine._save_ephemeral_manifest(manifest_obj)
        recon = home / "recon" / TARGET
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            f"https://{TARGET}/page\n"
            "https://excluded.acme.example/admin\n", encoding="utf-8")
        env = {k: v for k, v in os.environ.items()
               if k not in ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_SCOPE_UNSAFE",
                            "FINDINGS_OUT_DIR")}
        env["RHODAWK_HOME"] = str(home)
        env["HOME"] = str(tmp_path)
        env["RHODAWK_SCOPE_MANIFEST"] = manifest_path
        env["PATH"] = f"{stub_bin}:{os.environ.get('PATH', '')}"
        try:
            proc = subprocess.run(
                ["bash", str(VULN_SCANNER), str(recon)],
                env=env, capture_output=True, text=True, timeout=300,
                cwd=str(REPO_ROOT))
        finally:
            tmp_dir.cleanup()
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2500:]
        assert "compiled manifest verified" in out
        dropped = home / "findings" / TARGET / ".scope_dropped.txt"
        assert dropped.is_file(), "the excluded host must be quarantined"
        assert "excluded.acme.example" in dropped.read_text(encoding="utf-8")
        ordered = home / "findings" / TARGET / "ordered_scan_targets.txt"
        ordered_text = ordered.read_text(encoding="utf-8")
        assert "excluded.acme.example" not in ordered_text, \
            "the excluded host must never reach the scan set"
        assert TARGET in ordered_text, "the in-scope host must survive filtering"


# ──────────────────────────────────────────────────────────────────────────────
# 6. Uninstall ownership: rhodawk/agent.py fallback links + standalone marker
#    (post-66ca744 review: uninstall.sh left rhodawk-agent -> rhodawk/agent.py
#    orphaned, and uninstall --agent claude left BOTH CLI links behind)
# ──────────────────────────────────────────────────────────────────────────────

def _run_sh(script: Path, args, env, stdin=subprocess.DEVNULL):
    return subprocess.run(["bash", str(script), *args], cwd=str(REPO_ROOT),
                          env=env, stdin=stdin, capture_output=True,
                          text=True, timeout=600)


def _rtw_stub(tmp_path: Path) -> str:
    rtw = tmp_path / "rtw"
    rtw.mkdir(exist_ok=True)
    stub = rtw / "reconftw.sh"
    stub.write_text("#!/bin/bash\nexit 0\n")
    stub.chmod(0o755)
    return str(rtw)


def _install_env(tmp_path: Path) -> dict:
    """Isolated install.sh harness: tmp HOME + RHODAWK_HOME + RHODAWK_BIN_DIR,
    RHODAWK_SKIP_DEPS=1 (offline fallback mode — no venv, raw repo symlinks),
    and a reconftw.sh stub so the post-dispatch block never clones."""
    home = tmp_path / "home"
    (home / ".rhodawk").mkdir(parents=True, exist_ok=True)
    (tmp_path / "bin").mkdir(exist_ok=True)
    return {**os.environ,
            "HOME": str(home),
            "RHODAWK_HOME": str(home / ".rhodawk"),
            "RHODAWK_BIN_DIR": str(tmp_path / "bin"),
            "RTW_HOME": _rtw_stub(tmp_path),
            "RHODAWK_SKIP_DEPS": "1"}


class TestUninstallCliLinkOwnership:
    """is_managed_bughunter() must recognize the offline fallback symlinks
    (rhodawk -> rhodawk/engine.py AND rhodawk-agent -> rhodawk/agent.py), and
    uninstall --agent claude must reclaim the CLI links + marker-guarded venv
    when no standalone install owns them."""

    def _bin(self, tmp_path):
        return tmp_path / "bin"

    def test_agent_py_fallback_link_removed_by_standalone_uninstall(
            self, tmp_path):
        """The exact reported defect: even
        `uninstall.sh --agent standalone --yes` left
        rhodawk-agent -> .../rhodawk/agent.py orphaned on disk."""
        env = _install_env(tmp_path)
        bin_dir = self._bin(tmp_path)
        engine_py = RHODAWK_DIR / "engine.py"
        agent_py = RHODAWK_DIR / "agent.py"
        os.symlink(str(engine_py), str(bin_dir / "rhodawk"))
        os.symlink(str(agent_py), str(bin_dir / "rhodawk-agent"))
        assert (bin_dir / "rhodawk-agent").is_symlink()

        proc = _run_sh(UNINSTALL_SH, ["--agent", "standalone", "--yes"], env)
        assert proc.returncode == 0, proc.stderr[-800:]
        assert not (bin_dir / "rhodawk-agent").is_symlink(), \
            "rhodawk-agent -> rhodawk/agent.py must be recognized and removed"
        assert not (bin_dir / "rhodawk").is_symlink()
        assert "Removed standalone command" in proc.stdout
        # an unrelated command must still be preserved
        os.symlink(str(tmp_path / "unrelated"), str(bin_dir / "rhodawk-agent"))
        proc2 = _run_sh(UNINSTALL_SH, ["--agent", "standalone", "--yes"], env)
        assert proc2.returncode == 0
        assert (bin_dir / "rhodawk-agent").is_symlink(), \
            "a non-managed target must never be removed"
        assert "Preserved unrelated command" in proc2.stdout

    def test_claude_only_install_uninstall_reclaims_both_cli_links(
            self, tmp_path):
        """Offline fallback install (--agent claude, broken/skipped venv pip):
        uninstall --agent claude --yes removes BOTH rhodawk and rhodawk-agent
        symlinks (including the agent.py fallback target)."""
        env = _install_env(tmp_path)
        bin_dir = self._bin(tmp_path)
        inst = _run_sh(INSTALL_SH, ["--agent", "claude"], env)
        assert inst.returncode == 0, inst.stdout[-800:] + inst.stderr[-400:]
        assert (bin_dir / "rhodawk").is_symlink()
        assert (bin_dir / "rhodawk-agent").is_symlink()
        link = os.readlink(str(bin_dir / "rhodawk-agent"))
        assert link.endswith(os.path.join("rhodawk", "agent.py")), link
        # Claude-only: no standalone marker was written
        marker = Path(env["RHODAWK_HOME"]) / ".standalone-installed"
        assert not marker.exists()

        rm = _run_sh(UNINSTALL_SH, ["--agent", "claude", "--yes"], env)
        assert rm.returncode == 0, rm.stderr[-800:]
        assert not (bin_dir / "rhodawk").is_symlink(), \
            "uninstall --agent claude must reclaim the rhodawk link"
        assert not (bin_dir / "rhodawk-agent").is_symlink(), \
            "uninstall --agent claude must reclaim the rhodawk-agent link"
        assert "Removed standalone command" in rm.stdout

    def test_standalone_owns_links_until_its_own_uninstall(self, tmp_path):
        """install --agent standalone (+ claude): the standalone marker makes
        `uninstall --agent claude` PRESERVE the links; only the standalone
        uninstall removes them and the marker."""
        env = _install_env(tmp_path)
        bin_dir = self._bin(tmp_path)
        home_rh = Path(env["RHODAWK_HOME"])
        marker = home_rh / ".standalone-installed"

        sa = _run_sh(INSTALL_SH, ["--agent", "standalone"], env)
        assert sa.returncode == 0, sa.stdout[-800:] + sa.stderr[-400:]
        assert marker.is_file(), \
            "install --agent standalone must record .standalone-installed"
        assert (bin_dir / "rhodawk").is_symlink()

        cl = _run_sh(INSTALL_SH, ["--agent", "claude"], env)
        assert cl.returncode == 0, cl.stdout[-800:] + cl.stderr[-400:]
        assert (bin_dir / "rhodawk").is_symlink()
        assert (bin_dir / "rhodawk-agent").is_symlink()

        rm_claude = _run_sh(UNINSTALL_SH, ["--agent", "claude", "--yes"], env)
        assert rm_claude.returncode == 0, rm_claude.stderr[-800:]
        assert (bin_dir / "rhodawk").is_symlink(), \
            "a standalone-owned install must keep its links on claude uninstall"
        assert (bin_dir / "rhodawk-agent").is_symlink()
        assert marker.is_file(), "the marker survives a claude uninstall"
        assert "Preserved rhodawk CLI links" in rm_claude.stdout

        rm_sa = _run_sh(UNINSTALL_SH, ["--agent", "standalone", "--yes"], env)
        assert rm_sa.returncode == 0, rm_sa.stderr[-800:]
        assert not (bin_dir / "rhodawk").is_symlink()
        assert not (bin_dir / "rhodawk-agent").is_symlink()
        assert not marker.exists(), \
            "the standalone uninstall must release ownership (remove the marker)"

    def test_claude_uninstall_removes_marker_guarded_venv(self, tmp_path):
        """Claude-only install with a rhodawk-managed venv: uninstall claude
        removes the marker-guarded venv too (user data survives)."""
        env = _install_env(tmp_path)
        home_rh = Path(env["RHODAWK_HOME"])
        venv_dir = home_rh / "venv"
        (venv_dir / "bin").mkdir(parents=True)
        (venv_dir / ".rhodawk-managed-venv").touch()
        (venv_dir / "bin" / "python").write_text("#!/bin/sh\nexit 0\n")
        (venv_dir / "bin" / "python").chmod(0o755)
        data_file = home_rh / "config.json"
        data_file.write_text("{}\n", encoding="utf-8")

        rm = _run_sh(UNINSTALL_SH, ["--agent", "claude", "--yes"], env)
        assert rm.returncode == 0, rm.stderr[-800:]
        assert not venv_dir.exists(), \
            "the marker-guarded venv must be removed with the Claude-only install"
        assert data_file.exists(), "user data must be preserved"


# ──────────────────────────────────────────────────────────────────────────────
# 7. /recon offline fallback snippet — executed, not just documented
# ──────────────────────────────────────────────────────────────────────────────

class TestReconDocFallbackSnippet:
    """The offline-install defect: `${RHODAWK_HOME}/venv/bin/python` EXISTS
    and is executable after an offline install, but `pip install -e .` failed,
    so it cannot `import rhodawk` — the old snippet trusted the binary and
    resolved nothing (or a stale engine). The new snippet tests the import and
    falls back to the linked `rhodawk` binary (readlink -f) and the repo."""

    @staticmethod
    def _snippet():
        text = RECON_DOC.read_text(encoding="utf-8")
        m = re.search(r"```bash\n(RECON_SH=\"\".*?)\n```", text, re.DOTALL)
        assert m, "RECON_SH fallback snippet missing from commands/recon.md"
        return m.group(1)

    def _offline_env(self, tmp_path, bin_dir):
        home = tmp_path / "home"
        venv_py = home / ".rhodawk" / "venv" / "bin" / "python"
        venv_py.parent.mkdir(parents=True, exist_ok=True)
        # exists + executable, but importing rhodawk always fails
        venv_py.write_text("#!/bin/sh\ncase \"$1 $2\" in *import*) exit 1;; esac\nexit 0\n")
        venv_py.chmod(0o755)
        return {"PATH": f"{bin_dir}:/usr/bin:/bin",
                "HOME": str(home),
                "RHODAWK_HOME": str(home / ".rhodawk"),
                "PYTHONNOUSERSITE": "1"}

    def test_resolves_via_linked_rhodawk_when_all_imports_fail(self, tmp_path):
        """venv python cannot import rhodawk, system python3 cannot either,
        CWD is /tmp (no repo checkout) — the snippet must still resolve
        recon_engine.sh through the LINKED rhodawk binary."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        os.symlink(str(RHODAWK_DIR / "engine.py"), str(bin_dir / "rhodawk"))
        env = self._offline_env(tmp_path, bin_dir)
        proc = subprocess.run(
            ["bash", "-c",
             self._snippet() + '\nprintf "RESOLVED=%s\\n" "$RECON_SH"'],
            cwd="/tmp", env=env, capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stderr[-800:]
        resolved = [ln for ln in proc.stdout.splitlines()
                    if ln.startswith("RESOLVED=")]
        assert resolved, proc.stdout[-500:]
        engine_sh = resolved[0].split("=", 1)[1]
        assert engine_sh == str(RHODAWK_DIR / "tools" / "recon_engine.sh"), \
            "the snippet must resolve the engine via the linked rhodawk binary"
        assert Path(engine_sh).is_file()

    def test_venv_python_that_imports_wins_over_the_link_fallback(
            self, tmp_path):
        """The managed-venv-first ordering still works: a venv interpreter
        that CAN import rhodawk resolves the engine before the readlink
        fallback is ever consulted."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        expected = RHODAWK_DIR / "tools" / "recon_engine.sh"
        home = tmp_path / "home"
        venv_py = home / ".rhodawk" / "venv" / "bin" / "python"
        venv_py.parent.mkdir(parents=True, exist_ok=True)
        venv_py.write_text(
            "#!/bin/sh\n"
            'case "$1" in -c) case "$2" in "import pathlib, rhodawk"*) '
            f'printf "%s\\n" "{expected}" ;; esac ;; esac\n'
            "exit 0\n")
        venv_py.chmod(0o755)
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(home),
               "RHODAWK_HOME": str(home / ".rhodawk"),
               "PYTHONNOUSERSITE": "1"}
        proc = subprocess.run(
            ["bash", "-c",
             self._snippet() + '\nprintf "RESOLVED=%s\\n" "$RECON_SH"'],
            cwd="/tmp", env=env, capture_output=True, text=True, timeout=120)
        assert proc.returncode == 0, proc.stderr[-800:]
        resolved = [ln for ln in proc.stdout.splitlines()
                    if ln.startswith("RESOLVED=")]
        assert resolved and resolved[0] == f"RESOLVED={expected}", proc.stdout

    def test_snippet_never_trusts_an_unimportable_python(self, tmp_path):
        """Pin the regression exactly: with the OLD snippet, an executable
        venv python that cannot import rhodawk yields an EMPTY resolution and
        the readlink fallback never runs. The new snippet must not produce an
        empty RECON_SH while a linked rhodawk binary exists."""
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        os.symlink(str(RHODAWK_DIR / "engine.py"), str(bin_dir / "rhodawk"))
        env = self._offline_env(tmp_path, bin_dir)
        proc = subprocess.run(
            ["bash", "-c",
             self._snippet() + '\n[ -n "$RECON_SH" ] && printf "NONEMPTY\\n"'],
            cwd="/tmp", env=env, capture_output=True, text=True, timeout=120)
        assert "NONEMPTY" in proc.stdout, \
            "RECON_SH must not stay empty when a linked rhodawk binary exists"
