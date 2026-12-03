"""v2.3.2 scope-compiler + native-recon hygiene regression suite (batch 3).

Covers the five batch-3 defects from the live VPS run:

* Bugcrowd/Intigriti/YesWeHack scope-compile was 100% broken: the non-H1
  branch passed the H1 handle-matcher (`fetch_bounty_targets_program`) as
  `fetch_bounty_targets_entry`'s HTTP fetch_fn, so the DATASET URL was
  searched as a HANDLE and every compile failed;
* pattern-mode manifest compilation + `--sandbox` accepting
  `--scope-domain` did not exist (private targets had no route to a
  sandbox-usable authority);
* path/port-constrained allow patterns re-printed the same WARNING on
  every ScopeChecker construction (fail-closed semantics stay untouched);
* native Phase 1.5 ran sub_permut on IP targets and DEGRADED/SKIPPED_SILENT
  delegate output was published + merged anyway (2,550 bogus probe hosts);
* `scheme://host:port` targets bled onto the bare host (httpx probed :80,
  ffuf/nuclei fuzzed the wrong service).

All network-touching paths use stubbed fetchers / fake reconftw.sh — no
live HTTP, no Docker.
"""

from __future__ import annotations

import json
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

from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools import scope_compiler  # noqa: E402
from tools import rtw_adapter  # noqa: E402
from tools.scope_checker import ScopeChecker  # noqa: E402

ENGINE = RHODAWK_DIR / "engine.py"
DOCKER_AVAILABLE = shutil.which("docker") is not None


# ─────────────────────────────────────────────────────────────────────
# Fix 9 — non-H1 scope-compile fetch_fn swap
# ─────────────────────────────────────────────────────────────────────

_PLATFORM_FIXTURES = {
    "bugcrowd_data.json": [
        {"url": "https://bugcrowd.com/engagements/example-test",
         "name": "Example Test", "intended_disclosure": "full"},
        {"url": "https://bugcrowd.com/engagements/other", "name": "Other"},
    ],
    "intigriti_data.json": [
        {"handle": "example-test", "id": "it-1"},
    ],
    "yeswehack_data.json": [
        {"id": "example-test", "url": "https://yeswehack.com/programs/example-test"},
    ],
}


@pytest.mark.parametrize("url,filename,expected_handle", [
    ("https://bugcrowd.com/engagements/example-test", "bugcrowd_data.json",
     "example-test"),
    ("https://app.intigriti.com/researcher/program/x/example-test",
     "intigriti_data.json", "example-test"),
    ("https://yeswehack.com/programs/example-test", "yeswehack_data.json",
     "example-test"),
])
def test_non_h1_scope_compile_fetches_own_dataset(monkeypatch, url, filename,
                                                  expected_handle):
    """THE fix-9 contract: the per-platform dump is fetched ONCE with the
    DEFAULT HTTP fetcher — never hackerone_data.json, never the dataset URL
    searched as a handle."""
    fetched_urls = []

    def _fake_rest(target, *a, **k):
        fetched_urls.append(str(target))
        name = str(target).rsplit("/", 1)[-1]
        return _PLATFORM_FIXTURES.get(name, [])

    monkeypatch.setattr(scope_compiler, "_rest_request", _fake_rest)
    result = scope_compiler.fetch_program_scope(url)
    assert result["handle"] == expected_handle
    assert fetched_urls and fetched_urls[0].endswith(filename)
    assert not any(u.endswith("hackerone_data.json") for u in fetched_urls)


def test_missing_non_h1_handle_error_names_the_handle(monkeypatch):
    """The error message names the HANDLE (not the dataset URL — the live
    bug printed 'program https://raw.githubusercontent.com/.../bugcrowd_data
    .json not found')."""
    def _fake_rest(target, *a, **k):
        return _PLATFORM_FIXTURES.get(str(target).rsplit("/", 1)[-1], [])

    monkeypatch.setattr(scope_compiler, "_rest_request", _fake_rest)
    with pytest.raises(scope_compiler.ProgramNotFoundError) as excinfo:
        scope_compiler.fetch_bounty_targets_entry("nope-test", "bugcrowd")
    msg = str(excinfo.value)
    assert "'nope-test'" in msg and "bugcrowd_data.json" in msg
    assert "raw.githubusercontent.com" not in msg


# ─────────────────────────────────────────────────────────────────────
# Fix 10 — pattern-mode manifests + sandbox --scope-domain
# ─────────────────────────────────────────────────────────────────────

def test_compile_from_patterns_seals_valid_manifest(tmp_path):
    summary = scope_compiler.compile_from_patterns(
        "private", ["lab.local", "*.lab.local"], ["secret.lab.local"],
        output=str(tmp_path / "compiled_scope.json"))
    assert summary["auth_mode"] == "cli_flags"
    manifest = CompiledScopeManifest.load(str(tmp_path / "compiled_scope.json"),
                                          require_valid_hash=True)
    assert sorted(manifest.allow_patterns) == ["*.lab.local", "lab.local"]
    assert manifest.exclude_patterns == ["secret.lab.local"]


def test_compile_from_patterns_rejects_empty_allowlist(tmp_path):
    with pytest.raises(ValueError):
        scope_compiler.compile_from_patterns("private", [], [],
                                             output=str(tmp_path / "m.json"))


def test_engine_scope_compile_pattern_mode(tmp_path, iso_home=None):
    """CLI contract: `scope-compile --domain ...` seals a manifest offline
    (no platform fetch) and the handle is optional in this mode."""
    out = tmp_path / "scope" / "compiled_scope.json"
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "scope-compile",
         "--domain", "lab.local,*.lab.local",
         "--exclude", "secret.lab.local",
         "--handle", "private", "--output", str(out)],
        capture_output=True, text=True, timeout=60, cwd=str(REPO),
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
             "RHODAWK_HOME": str(tmp_path / "home"),
             "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr[-800:]
    assert out.is_file()
    raw = json.loads(out.read_text(encoding="utf-8"))
    assert raw["auth_mode"] == "cli_flags"
    assert "lab.local" in raw["allow_patterns"]


def test_engine_scope_compile_without_handle_or_patterns_errors(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "scope-compile"],
        capture_output=True, text=True, timeout=60, cwd=str(REPO),
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path),
             "RHODAWK_HOME": str(tmp_path / "home"),
             "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 2
    assert "--domain" in (proc.stdout + proc.stderr)


@pytest.mark.skipif(DOCKER_AVAILABLE, reason="docker present — sandbox path would really compose")
def test_sandbox_accepts_scope_domain(tmp_path):
    """recon --sandbox --scope-domain now seals a persistent manifest under
    $RHODAWK_HOME/scope/ BEFORE the sandbox machinery needs Docker (the run
    then fails cleanly on the missing daemon — exit 1, never the old
    'no scope authority' exit 3)."""
    home = tmp_path / "home"
    proc = subprocess.run(
        [sys.executable, str(ENGINE), "recon", "127.0.0.1", "--sandbox",
         "--scope-domain", "127.0.0.1", "--fast"],
        capture_output=True, text=True, timeout=120, cwd=str(REPO),
        env={"PATH": "/usr/bin:/bin", "HOME": str(home),
             "RHODAWK_HOME": str(home),
             "PYTHONDONTWRITEBYTECODE": "1"})
    combined = proc.stdout + proc.stderr
    assert proc.returncode != 3, combined[-800:]
    assert "no scope authority" not in combined
    sealed = home / "scope" / "cli_127.0.0.1_compiled_scope.json"
    assert sealed.is_file(), combined[-800:]
    CompiledScopeManifest.load(str(sealed), require_valid_hash=True)


def test_sandbox_manifest_helper_seals_and_blocks(tmp_path):
    import engine
    import argparse

    args = argparse.Namespace(scope_domain=["lab.local", "*.lab.local"],
                              scope_exclude=["secret.lab.local"],
                              scope_manifest="")
    path, block = engine._sandbox_manifest_from_scope_flags(
        args, "lab.local")
    assert block == "" and Path(path).is_file()
    CompiledScopeManifest.load(path, require_valid_hash=True)

    args2 = argparse.Namespace(scope_domain=[], scope_exclude=[],
                               scope_manifest="")
    path2, block2 = engine._sandbox_manifest_from_scope_flags(args2, "lab.local")
    assert path2 == "" and "no scope authority" in block2

    args3 = argparse.Namespace(scope_domain=["lab.local"],
                               scope_exclude=[], scope_manifest="")
    path3, block3 = engine._sandbox_manifest_from_scope_flags(
        args3, "out-of-scope.example")
    assert path3 == "" and block3  # target outside the patterns fails closed


# ─────────────────────────────────────────────────────────────────────
# Fix 11 — constrained-pattern warning dedup (semantics untouched)
# ─────────────────────────────────────────────────────────────────────

def test_constrained_pattern_warning_printed_once(capsys):
    from tools import scope_checker
    scope_checker._SEEN_PATTERN_WARNINGS.clear()
    ScopeChecker(domains=["https://hackerone.com/mcp"])
    ScopeChecker(domains=["https://hackerone.com/mcp"])
    ScopeChecker(domains=["https://hackerone.com/mcp"])
    err = capsys.readouterr().err
    assert err.count("https://hackerone.com/mcp") == 1
    scope_checker._SEEN_PATTERN_WARNINGS.clear()


def test_constrained_pattern_fail_closed_semantics_unchanged():
    """THE guardrail: a path-constrained allow pattern NEVER promotes the
    bare host to host-level scope."""
    checker = ScopeChecker(domains=["https://hackerone.com/mcp"])
    assert checker.is_in_scope("https://hackerone.com/mcp/api/x")
    assert not checker.is_in_scope("https://hackerone.com/")
    assert not checker.is_in_scope("https://hackerone.com/other")
    assert not checker.is_in_scope("https://evil-hackerone.com/mcp")


# ─────────────────────────────────────────────────────────────────────
# Fix 12 — Phase 1.5 IP guard, harvest exclusions, DEGRADED gate
# ─────────────────────────────────────────────────────────────────────

def test_run_phase_15_skips_ip_targets(monkeypatch, tmp_path):
    """DNS permutation / ASN / CDN delegation must not spawn reconftw.sh for
    an IP/loopback target — the adapter skips the whole group."""
    monkeypatch.setattr(rtw_adapter, "run_capability",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("run_capability must not be called")))
    results = rtw_adapter.run_phase("1.5", "127.0.0.1", recon_dir=tmp_path)
    assert results and all(r["status"] == "SKIPPED" for r in results)
    assert all("domain-only" in r["reason"] for r in results)


def test_run_phase_15_still_runs_for_domains(monkeypatch, tmp_path):
    monkeypatch.setattr(rtw_adapter, "load_state", lambda: {})
    # NB: avoid ".local" names — target_normalize classifies them as local.
    results = rtw_adapter.run_phase("1.5", "sub.example.com",
                                    recon_dir=tmp_path)
    # state empty → capabilities unavailable → SKIPPED for that reason
    assert results and all("Phase 1.5 DNS/ASN" not in r["reason"]
                           for r in results)


def test_harvest_excludes_dot_scratch_dirs(tmp_path):
    (tmp_path / "results.txt").write_text("ok.local\n", encoding="utf-8")
    (tmp_path / ".tmp").mkdir()
    (tmp_path / ".tmp" / "gotator1.txt").write_text("127.0.0.1.localhost\n",
                                                    encoding="utf-8")
    (tmp_path / ".called_fn").mkdir()
    (tmp_path / ".called_fn" / "status_x").write_text("1\n", encoding="utf-8")
    (tmp_path / ".log").mkdir()
    (tmp_path / ".log" / "run.log").write_text("noise\n", encoding="utf-8")
    (tmp_path / "rtw_override.cfg").write_text("k=v\n", encoding="utf-8")
    assert rtw_adapter.harvest_outputs(tmp_path) == ["results.txt"]


def _fake_rtw_env(tmp_path, monkeypatch, script_body):
    """Point the adapter at a fake reconftw checkout: RTW script + state."""
    rtw = tmp_path / "reconftw"
    rtw.mkdir(parents=True)
    (rtw / "reconftw.sh").write_text(script_body, encoding="utf-8")
    (rtw / "reconftw.sh").chmod(0o755)
    monkeypatch.setattr(rtw_adapter, "load_state",
                        lambda: {"CAP_DNS_PERMUT": "RTW_AVAILABLE"})
    monkeypatch.setattr(rtw_adapter, "rtw_home", lambda: rtw)
    monkeypatch.setattr(rtw_adapter, "rtw_script",
                        lambda: rtw / "reconftw.sh")
    return rtw


def test_degraded_capability_never_publishes(monkeypatch, tmp_path):
    """THE live bug contract: a sub_permut run that emits UNRESOLVED
    .tmp/gotator1.txt output plus '_is_behind_nat: command not found' must
    be marked DEGRADED and publish NOTHING into <recon_dir>/rtw/."""
    _fake_rtw_env(tmp_path, monkeypatch,
                  "#!/bin/bash\n"
                  "mkdir -p .tmp\n"
                  "printf '127.0.0.1.localhost\\n' > .tmp/gotator1.txt\n"
                  "printf 'ok.local\\n' > results.txt\n"
                  "echo 'modules/utils.sh: line 1493: _is_behind_nat: "
                  "command not found' >&2\n"
                  "exit 0\n")
    recon_dir = tmp_path / "recon" / "ok.local"
    result = rtw_adapter.run_capability(
        "CAP_DNS_PERMUT", "ok.local", recon_dir=recon_dir,
        scope_domains=["ok.local"], timeout_secs=30)
    assert result["status"] == "DEGRADED"
    entry = result.get("entry") or {}
    assert entry.get("published") == []
    assert entry.get("standard_outputs") == {}
    assert not (recon_dir / "rtw" / "sub_permut").exists()


def test_healthy_capability_still_publishes(monkeypatch, tmp_path):
    _fake_rtw_env(tmp_path, monkeypatch,
                  "#!/bin/bash\n"
                  "printf 'a.ok.local\\nb.ok.local\\n' > results.txt\n"
                  "exit 0\n")
    recon_dir = tmp_path / "recon" / "ok.local"
    result = rtw_adapter.run_capability(
        "CAP_DNS_PERMUT", "ok.local", recon_dir=recon_dir,
        scope_domains=["ok.local", "*.ok.local"], timeout_secs=30)
    assert result["status"] == "COMPLETED_WITH_FINDINGS"
    assert result.get("entry", {}).get("standard_outputs", {}) \
        .get("subdomains", 0) >= 2


def test_ip_target_with_domain_only_scope_is_blocked_with_actionable_reason(
        monkeypatch, tmp_path):
    _fake_rtw_env(tmp_path, monkeypatch, "#!/bin/bash\nexit 0\n")
    result = rtw_adapter.run_capability(
        "CAP_DNS_PERMUT", "127.0.0.1", recon_dir=tmp_path / "recon" / "x",
        scope_domains=["example.com"], timeout_secs=30)
    assert result["status"] == "SKIPPED"
    assert result.get("blocked") is True
    assert "IP target 127.0.0.1" in result["reason"]
    assert "CIDR" in result["reason"]


# ─────────────────────────────────────────────────────────────────────
# Fix 13 — port-scope bleed guard (sourced shell helper)
# ─────────────────────────────────────────────────────────────────────

def _run_pin(tmp_path, kind, content):
    f = tmp_path / f"pin_{kind}.txt"
    f.write_text(content, encoding="utf-8")
    script = (
        f"export TARGET=127.0.0.1 TARGET_PORT=18080; "
        f"source '{RHODAWK_DIR / 'tools' / '_port_pin.sh'}'; "
        f"_rhodawk_pin_target_port '{f}' '{kind}'; "
        f"export TARGET_PORT=''; _rhodawk_pin_target_port '{f}' '{kind}'"
    )
    subprocess.run(["bash", "-c", script], check=True,
                   capture_output=True, text=True, timeout=30)
    return f.read_text(encoding="utf-8")


def test_port_pin_host_list(tmp_path):
    out = _run_pin(tmp_path, "host",
                   "127.0.0.1\nsub.127.0.0.1\n127.0.0.1:80\n")
    lines = out.splitlines()
    assert lines[0] == "127.0.0.1:18080"   # bare target pinned
    assert lines[1] == "sub.127.0.0.1"     # subdomains untouched
    assert lines[2] == "127.0.0.1:80"      # explicit other entry untouched


def test_port_pin_urls(tmp_path):
    out = _run_pin(
        tmp_path, "url",
        "http://127.0.0.1/\n"
        "https://127.0.0.1/admin\n"
        "http://127.0.0.1:18080/x\n"
        "http://127.0.0.1:80/wrong\n"      # wrong explicit port → DROPPED
        "http://sub.127.0.0.1:80/keep\n")  # different host → untouched
    lines = out.splitlines()
    assert "http://127.0.0.1:18080/" in lines
    assert "https://127.0.0.1:18080/admin" in lines
    assert "http://127.0.0.1:18080/x" in lines
    assert all(":80/wrong" not in ln for ln in lines)
    assert "http://sub.127.0.0.1:80/keep" in lines


def test_engine_forwards_port_pin_calls():
    script = (RHODAWK_DIR / "tools" / "recon_engine.sh").read_text(encoding="utf-8")
    # probe-list pin (post Phase 1.5 merge, pre-httpx) + live-corpus pins
    assert script.count('_rhodawk_pin_target_port "$RECON_DIR/subdomains/all.txt" "host"') == 1
    assert script.count('_rhodawk_pin_target_port "$RECON_DIR/live/urls.txt" "url"') == 2
    # Phase 1.5 skips non-domain targets in the engine too (defense in depth)
    assert '"$TARGET_TYPE" = "ip" ] || [ "$TARGET_TYPE" = "local" ]' in script
    assert '"$TARGET_TYPE" = "cidr"' in script
