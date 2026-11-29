"""v2.0.7 regression tests — scope-compile → recon → vuln_scanner handoff,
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
2. ``cmd_hunt`` forwards ``--quick`` to ``tools/hunt.py``.
3. ``safe_scanner_env()`` strips GITHUB_TOKEN / GH_TOKEN /
   AWS_SECRET_ACCESS_KEY while preserving PDCP_API_KEY.
4. ``install_tools.sh`` installs ``katana``.
5. ``commands/recon.md`` invokes the installed CLI as primary (never a
   repo-relative engine path) and carries zero phantom output-path claims.
"""

from __future__ import annotations

import argparse
import json
import os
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
#     closed on a broken authority; cmd_hunt forwards --quick to hunt.py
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
    @staticmethod
    def _args(**kw):
        base = dict(target=TARGET, quick=False, no_scope_check=False,
                    scope_manifest="", scope_domain=[], scope_exclude=[],
                    js_crawl=False, cmd_provider=None, cmd_model=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_quick_delegates_to_hunt_py_with_manifest_env(self, tmp_path,
                                                          monkeypatch):
        from rhodawk import engine

        fake_tools = tmp_path / "fake-tools"
        fake_tools.mkdir()
        (fake_tools / "hunt.py").write_text("# pipeline entry point\n")
        monkeypatch.setattr(engine, "TOOLS", fake_tools)

        manifest_path, _ = save_program(tmp_path / "home", "acme")

        spawns = []

        def fake_run_shell(cmd, cwd=None, timeout=3600, env=None,
                           full_env=False):
            spawns.append({"cmd": cmd, "env": env})
            return True, ""

        monkeypatch.setattr(engine, "_run_shell", fake_run_shell)
        monkeypatch.setattr(
            engine, "_get_brain",
            lambda: (_ for _ in ()).throw(
                AssertionError("brain must not run in the quick path")))

        engine.cmd_hunt(self._args(quick=True,
                                   scope_manifest=str(manifest_path)))

        assert len(spawns) == 1, "quick path must delegate exactly once"
        cmd = spawns[0]["cmd"]
        assert cmd[0] == sys.executable
        assert str(fake_tools / "hunt.py") in cmd
        assert "--target" in cmd and TARGET in cmd
        assert cmd[-1] == "--quick", "--quick must reach hunt.py"
        assert not any(str(ENGINE) in part for part in cmd), \
            "quick path must not run recon_engine.sh directly"
        env = spawns[0]["env"]
        assert env["RHODAWK_SCOPE_MANIFEST"] == str(manifest_path)

    def test_non_quick_path_does_not_spawn_hunt_py(self, tmp_path,
                                                   monkeypatch):
        from rhodawk import engine

        fake_tools = tmp_path / "fake-tools"
        fake_tools.mkdir()
        (fake_tools / "recon_engine.sh").write_text("#!/bin/bash\nexit 0\n")
        monkeypatch.setattr(engine, "TOOLS", fake_tools)

        manifest_path, _ = save_program(tmp_path / "home", "acme")

        spawns = []

        def fake_run_shell(cmd, cwd=None, timeout=3600, env=None,
                           full_env=False):
            spawns.append({"cmd": cmd, "env": env})
            return True, ""

        monkeypatch.setattr(engine, "_run_shell", fake_run_shell)

        class _FakeBrain:
            def interpret_scan(self, *a, **k):
                return None

            def analyze_recon(self, *a, **k):
                return None

        monkeypatch.setattr(engine, "_get_brain", lambda: _FakeBrain())

        engine.cmd_hunt(self._args(quick=False,
                                   scope_manifest=str(manifest_path)))
        assert spawns, "non-quick path must run the recon engine"
        cmd = spawns[0]["cmd"]
        assert "--quick" not in cmd, "--quick must not leak into non-quick runs"
        assert "--scope-manifest" in cmd
        assert cmd[cmd.index("--scope-manifest") + 1] == str(manifest_path)
        assert spawns[0]["env"]["RHODAWK_SCOPE_MANIFEST"] == str(manifest_path)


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
        assert ('python3 -c \'import pathlib, rhodawk; '
                'print(pathlib.Path(rhodawk.__file__).parent / "tools" / '
                '"recon_engine.sh")\'') in text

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
