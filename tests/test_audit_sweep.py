"""v2.0.8 final audit sweep — runtime probes for the three live-audit defects
(REALITY_CHECK_AUDIT.md §3.1, §3.2, §3.3):

1. §3.1 spawn redaction: ``hunt.run_cmd()`` and ``hunt.run_zero_day_fuzzer()``
   must hand every child a ``safe_scanner_env()`` env — injected
   ``GITHUB_TOKEN`` / ``H1_API_TOKEN`` / ``UNLISTED_CORP_SECRET`` never reach
   child stdout or the ``Popen`` ``env=`` kwarg, while ``PDCP_API_KEY`` does.
2. §3.1 pattern stripping: ``safe_scanner_env()`` strips unlisted secret-like
   names (``UNLISTED_CORP_SECRET``, ``STRIPE_API_KEY``, ``GITLAB_TOKEN``,
   ``DB_PASSWORD``, ``CUSTOM_PRIVATE_KEY``) while preserving the documented
   allowlist (``PDCP_API_KEY``, ``CHAOS_API_KEY``, ``RHODAWK_AUTH_HEADERS``)
   and runtime wiring (``RHODAWK_HOME``, ``RHODAWK_SCOPE_MANIFEST``, ``PATH``).
3. §3.2 shell-interpolation sinks: the ``recon_engine.sh`` crt.sh parser
   passes the target via ``sys.argv[1]`` (a target full of single quotes and
   ``$(echo PWNED)`` is pure DATA — zero command execution), and a static
   sweep over every tracked ``*.sh`` finds zero double-quoted ``python3 -c``
   bodies that interpolate shell variables.
4. §3.3 hook mirror-manifest parity: a valid manifest living ONLY at
   ``$RHODAWK_HOME/scope/<handle>_compiled_scope.json`` lets the PreToolUse
   hook allow an in-scope scanner call (exit 0) and block out-of-scope /
   tampered-only / ambiguous sets (exit 2), matching
   ``scope_checker.resolve_scope_manifest()``. ``Path.cwd()`` stays untrusted
   outside ``$RHODAWK_HOME`` (B-4 unchanged): every hook probe runs from a
   cwd outside the data home.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from contracts.scope import CompiledScopeManifest

REPO = Path(__file__).resolve().parents[1]
ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"
HOOK = REPO / "rhodawk" / "tools" / "hook_scope_guard.py"
CRTSH_START = "# crt.sh (certificate transparency)"

INJECTED_SECRETS = {
    "GITHUB_TOKEN": "ghs_v208-sweep-token",
    "H1_API_TOKEN": "h1_v208-sweep-token",
    "UNLISTED_CORP_SECRET": "corp_v208-sweep-token",
}
PATTERN_SECRET_NAMES = (
    "UNLISTED_CORP_SECRET", "STRIPE_API_KEY", "GITLAB_TOKEN",
    "DB_PASSWORD", "CUSTOM_PRIVATE_KEY",
)
PATTERN_KEEP_NAMES = (
    "PDCP_API_KEY", "CHAOS_API_KEY", "RHODAWK_AUTH_HEADERS",
    "RHODAWK_HOME", "RHODAWK_SCOPE_MANIFEST", "PATH",
)


# ── helpers ──────────────────────────────────────────────────────────────

def run_hook(command: str, home: Path, cwd: Path,
             tool_input_extra: dict | None = None) -> subprocess.CompletedProcess:
    """Run hook_scope_guard.py exactly as a PreToolUse hook would: stdin JSON,
    $RHODAWK_HOME pointing at the isolated data home, cwd OUTSIDE the data
    home (B-4: an untrusted cwd is never a glob root)."""
    env = dict(os.environ)
    env.pop("RHODAWK_SCOPE_MANIFEST", None)  # isolate from developer env
    env["RHODAWK_HOME"] = str(home)
    tool_input = {"command": command}
    if tool_input_extra:
        tool_input.update(tool_input_extra)
    payload = {"tool_name": "Bash", "tool_input": tool_input}
    return subprocess.run(
        [sys.executable, str(HOOK)],
        input=json.dumps(payload).encode("utf-8"), capture_output=True,
        env=env, cwd=str(cwd), timeout=120,
    )


def write_mirror_manifest(home: Path, handle: str = "acme",
                          allow=("acme.example", "*.acme.example")) -> Path:
    """Save a hash-valid manifest ONLY at the mirror location
    <home>/scope/<handle>_compiled_scope.json (no recon/ copy) — the
    custom-`--output` layout from audit §3.3."""
    manifest = CompiledScopeManifest(
        program_handle=handle,
        program_name=f"{handle} program",
        auth_mode="keyless_public",
        sources=["test"],
        allow_patterns=list(allow),
        max_rps=5.0,
    )
    return manifest.save(home / "scope" / f"{handle}_compiled_scope.json")


def extract_crtsh_block() -> str:
    """Slice the crt.sh block (comment header through its log_done line) out
    of recon_engine.sh so the probe executes EXACTLY the shipped code."""
    src = ENGINE.read_text(encoding="utf-8")
    lines = src.splitlines(keepends=True)
    starts = [i for i, ln in enumerate(lines) if ln.strip() == CRTSH_START]
    assert len(starts) == 1, "crt.sh block header comment not found in recon_engine.sh"
    s = starts[0]
    ends = [i for i in range(s, len(lines))
            if lines[i].startswith('log_done "crt.sh:')]
    assert ends, "crt.sh log_done line not found after the block start"
    return "".join(lines[s:ends[0] + 1])


# ── §3.1 / Fix 1: hunt.py spawns are redacted ────────────────────────────

class TestHuntSpawnRedaction:
    def test_run_cmd_child_env_redacted(self, monkeypatch):
        """Injected secrets never appear in a run_cmd child's stdout;
        the recon-provider allowlist key passes through."""
        from tools.hunt import run_cmd

        for k, v in INJECTED_SECRETS.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("PDCP_API_KEY", "pdcp-keep")

        ok, out = run_cmd(["bash", "-c", "env"])
        assert ok, out
        for k in INJECTED_SECRETS:
            assert k not in out, f"{k} leaked into run_cmd child stdout"
            assert INJECTED_SECRETS[k] not in out
        assert "PDCP_API_KEY" in out, "recon-provider key must pass through"
        assert "pdcp-keep" in out

    def test_run_cmd_explicit_env_honored_verbatim(self):
        """A caller-supplied env dict replaces the child env verbatim (the
        existing redaction contract: the caller owns full replacement)."""
        from tools.hunt import run_cmd

        marker = "explicit-env-contract-v208"
        ok, out = run_cmd(
            ["bash", "-c", 'printf "%s" "$V208_MARKER"'],
            env={"V208_MARKER": marker, "PATH": os.environ.get("PATH", "")},
        )
        assert ok
        assert marker in out

    def test_run_zero_day_fuzzer_popen_env_redacted(self, monkeypatch, tmp_path):
        """run_zero_day_fuzzer() must pass a redacted env= dict to
        subprocess.Popen (mocked here; kwargs["env"] inspected)."""
        from tools import hunt

        captured = {}

        class _FakeProc:
            returncode = 0

            def wait(self, timeout=None):
                return 0

            def kill(self):
                pass

        def _fake_popen(cmd, shell=False, cwd=None, env=None, **kw):
            captured["cmd"] = cmd
            captured["env"] = env
            return _FakeProc()

        monkeypatch.setattr(hunt.subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(hunt, "RECON_DIR", str(tmp_path / "recon"))
        for k, v in INJECTED_SECRETS.items():
            monkeypatch.setenv(k, v)
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(tmp_path / "m.json"))

        ok = hunt.run_zero_day_fuzzer("example.com")
        assert ok is True
        env = captured["env"]
        assert env is not None, "Popen got no env= — child inherits os.environ"
        for k in INJECTED_SECRETS:
            assert k not in env, f"{k} leaked into zero-day fuzzer child env"
        assert env.get("RHODAWK_SCOPE_MANIFEST") == str(tmp_path / "m.json"), \
            "scope wiring must survive redaction"
        assert env.get("PATH"), "PATH must survive redaction"


# ── §3.1 / Fix 1b: pattern-based unlisted-secret stripping ───────────────

class TestPatternBasedSecretStripping:
    def test_safe_scanner_env_strips_unlisted_secret_names(self, monkeypatch):
        from tools.credentials import safe_scanner_env

        for name in PATTERN_SECRET_NAMES:
            monkeypatch.setenv(name, "v208-synthetic-secret")
        env = safe_scanner_env()
        for name in PATTERN_SECRET_NAMES:
            assert name not in env, \
                f"unlisted secret-like var {name} reached the scanner env"

    def test_safe_scanner_env_preserves_allowlist_and_runtime(
            self, monkeypatch, tmp_path):
        from tools.credentials import safe_scanner_env

        expected = {
            "PDCP_API_KEY": "pdcp-keep",
            "CHAOS_API_KEY": "chaos-keep",
            "RHODAWK_AUTH_HEADERS": "Authorization: Bearer v208",
            "RHODAWK_HOME": str(tmp_path),
            "RHODAWK_SCOPE_MANIFEST": str(tmp_path / "m.json"),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        for k, v in expected.items():
            monkeypatch.setenv(k, v)
        env = safe_scanner_env()
        for k, v in expected.items():
            assert env.get(k) == v, f"allowlist/runtime var {k} must survive"

    def test_pattern_match_is_case_insensitive(self):
        from tools.credentials import _matches_secret_pattern

        assert _matches_secret_pattern("stripe_api_key")
        assert _matches_secret_pattern("Stripe_Api_Key")
        assert _matches_secret_pattern("gitlab_token")
        assert _matches_secret_pattern("db_password")
        assert _matches_secret_pattern("TOKEN")   # bare exact form
        assert _matches_secret_pattern("PASSWORD")
        assert not _matches_secret_pattern("PDCP_API_KEY")
        assert not _matches_secret_pattern("CHAOS_API_KEY")
        assert not _matches_secret_pattern("RHODAWK_AUTH_HEADERS")
        assert not _matches_secret_pattern("RHODAWK_SCOPE_MANIFEST")
        assert not _matches_secret_pattern("PATH")

    def test_redact_env_never_mutates_input(self):
        from tools.credentials import redact_env_for_scanners

        env = {"PATH": "/bin", "DB_PASSWORD": "x", "PDCP_API_KEY": "pdcp"}
        snapshot = dict(env)
        out = redact_env_for_scanners(env)
        assert env == snapshot, "input dict must never be mutated"
        assert "DB_PASSWORD" not in out
        assert out["PDCP_API_KEY"] == "pdcp"


# ── §3.2 / Fix 2: zero shell-interpolated python3 -c sinks ───────────────

def _double_quoted_python_c_bodies(src: str) -> list:
    """Extract every `python3 -c "..."` double-quoted body (bash semantics:
    \\-escapes honored, everything else literal until the closing quote)."""
    bodies = []
    for m in re.finditer(r"python3?\s+-c\s+\"", src):
        i = m.end()
        buf = []
        while i < len(src):
            ch = src[i]
            if ch == "\\" and i + 1 < len(src):
                buf.append(src[i:i + 2])
                i += 2
                continue
            if ch == '"':
                break
            buf.append(ch)
            i += 1
        bodies.append("".join(buf))
    return bodies


class TestNoShellInterpolatedPythonC:
    def test_crtsh_parser_is_single_quoted_with_sysargv(self):
        """The crt.sh block passes the target via sys.argv[1] as a trailing
        argv element and never interpolates $TARGET into the Python source."""
        block = extract_crtsh_block()
        assert "sys.argv[1]" in block, "target must be read from sys.argv[1]"
        assert '"$TARGET" > "$RECON_DIR/subdomains/crtsh.txt"' in block, \
            "target must be passed as the trailing python3 argv element"
        assert "endswith('.$TARGET')" not in block, \
            "old interpolated sink still present"
        assert 'python3 -c "' not in block, \
            "crt.sh parser must be a single-quoted python3 -c"
        assert "python3 -c '" in block

    def test_no_double_quoted_python_c_interpolates_shell_vars(self):
        """Static sweep over every tracked *.sh: no double-quoted `python3 -c`
        body may contain shell expansion syntax ($var, ${...}, $(...), `...`)."""
        import re

        tracked = subprocess.run(
            ["git", "ls-files", "*.sh"], cwd=str(REPO),
            capture_output=True, text=True, timeout=60,
        ).stdout.split()
        assert tracked, "git ls-files found no tracked shell scripts"
        offenders = []
        for rel in tracked:
            src = (REPO / rel).read_text(encoding="utf-8", errors="replace")
            for body in _double_quoted_python_c_bodies(src):
                # \-escaped dollars/backticks are literal, not expansion
                effective = body.replace("\\$", "").replace("\\`", "")
                if "$" in effective or "`" in effective:
                    offenders.append(rel)
        assert not offenders, (
            "double-quoted python3 -c bodies interpolate shell variables: "
            + ", ".join(sorted(set(offenders)))
        )

    def _run_crtsh_block(self, tmp_path: Path, target: str) -> tuple:
        """Execute the SHIPPED crt.sh block in a hermetic harness: stubbed
        curl feeds sample crt.sh JSON, TARGET comes from a file (no shell
        quoting games), log helpers stubbed. Returns (crtsh.txt text, marker
        path) — the marker would only exist if the target's embedded payload
        EXECUTED."""
        block = extract_crtsh_block()
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(parents=True)
        # Stubbed curl: two crt.sh entries; \n inside JSON strings is a
        # two-character sequence here (quoted heredoc → JSON name separator).
        (bin_dir / "curl").write_text(
            "#!/bin/sh\n"
            "cat <<'JSON'\n"
            "[{\"name_value\": \"app.acme.example\\napi.acme.example"
            "\\n*.wild.acme.example\"}, "
            "{\"name_value\": \"evil.example\\napp.acme.example\"}]\n"
            "JSON\n",
            encoding="utf-8",
        )
        (bin_dir / "curl").chmod(0o755)

        target_file = tmp_path / "target.txt"
        target_file.write_text(target, encoding="utf-8")
        marker = tmp_path / "PWNED_MARKER"

        harness = tmp_path / "harness.sh"
        harness.write_text(
            "set +e\n"
            f'TARGET=$(cat "{target_file}")\n'
            f'RECON_DIR="{tmp_path / "recon"}"\n'
            'mkdir -p "$RECON_DIR/subdomains"\n'
            'log_step() { :; }\n'
            'log_done() { :; }\n'
            f'PATH="{bin_dir}:$PATH"\n'
            + block +
            "\nexit 0\n",
            encoding="utf-8",
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(tmp_path),
        }
        proc = subprocess.run(["bash", str(harness)], env=env,
                              cwd=str(tmp_path), capture_output=True,
                              text=True, timeout=120)
        out_file = tmp_path / "recon" / "subdomains" / "crtsh.txt"
        text = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
        return text, marker

    def test_crtsh_parser_clean_target_still_parses(self, tmp_path):
        """Functionality intact: names under the target are kept (sorted,
        deduped), wildcard names dropped, non-matching '.' names kept —
        exactly the inherited parser contract."""
        text, _marker = self._run_crtsh_block(tmp_path, "acme.example")
        assert text.splitlines() == [
            "api.acme.example",
            "app.acme.example",
            "evil.example",
        ]

    def test_crtsh_parser_quote_and_cmdsubst_target_is_data_only(
            self, tmp_path):
        """A target containing single quotes AND $(echo PWNED) must never be
        expanded into the python source: the parser still runs (output well
        formed), 'PWNED' never appears, and no command executes."""
        text, _marker = self._run_crtsh_block(
            tmp_path, "x'; $(echo PWNED); 'y")
        assert "PWNED" not in text
        # the parser ran to completion over the sample JSON (all '.'-names
        # kept via the elif branch — none end with the hostile target)
        assert "app.acme.example" in text

    def test_crtsh_parser_python_level_payload_never_executes(
            self, tmp_path):
        """The classic quote-break payload (`x') or __import__('os').system(
        'touch MARKER') or ('y`) must stay ARGV DATA: under the fixed
        single-quoted parser the marker file is never created. (Under the old
        double-quoted sink this exact payload expanded into executable python
        source and created the marker.)"""
        marker = tmp_path / "PWNED_MARKER"
        payload = ("x') or __import__('os').system('touch "
                   f"{marker}') or ('y")
        text, _ = self._run_crtsh_block(tmp_path, payload)
        assert not marker.exists(), \
            "quote-break payload executed as python source — sink is live"
        assert "app.acme.example" in text  # parser still functioned


# ── §3.3 / Fix 3: hook mirror-manifest auto-match parity ─────────────────

class TestHookMirrorManifestParity:
    def test_mirror_only_manifest_allows_in_scope(self, tmp_path):
        """A valid manifest ONLY at $RHODAWK_HOME/scope/acme_compiled_scope.json
        (no recon/ copy) must let the hook ALLOW an in-scope scanner call."""
        home = tmp_path / "home"
        mirror = write_mirror_manifest(home)
        assert mirror.is_file()
        assert not (home / "recon").exists(), "precondition: recon/ copy absent"
        proc = run_hook("nuclei -target acme.example", home,
                        cwd=tmp_path)  # cwd OUTSIDE the data home (B-4)
        assert proc.returncode == 0, (
            f"expected exit 0, got {proc.returncode}: "
            f"stderr={proc.stderr.decode(errors='replace')[-500:]}")

    def test_mirror_only_manifest_blocks_out_of_scope(self, tmp_path):
        home = tmp_path / "home"
        write_mirror_manifest(home)
        proc = run_hook("nuclei -target evil.example", home, cwd=tmp_path)
        assert proc.returncode == 2, proc.stderr.decode(errors="replace")[-500:]
        assert b"SCOPE_HOOK_BLOCK" in proc.stderr

    def test_corrupted_mirror_blocks_fail_closed(self, tmp_path):
        home = tmp_path / "home"
        mirror = write_mirror_manifest(home)
        data = bytearray(mirror.read_bytes())
        data[len(data) // 2] ^= 0x20  # corrupt exactly 1 byte
        mirror.write_bytes(bytes(data))
        proc = run_hook("nuclei -target acme.example", home, cwd=tmp_path)
        assert proc.returncode == 2, proc.stderr.decode(errors="replace")[-500:]
        assert b"SCOPE_HOOK_BLOCK" in proc.stderr

    def test_tampered_only_mirror_blocks(self, tmp_path):
        """A manifest whose allowlist was widened AFTER compile (SHA mismatch)
        is the ONLY candidate — tampered-only candidates must fail closed."""
        home = tmp_path / "home"
        mirror = write_mirror_manifest(home)
        data = json.loads(mirror.read_text(encoding="utf-8"))
        data["allow_patterns"] = list(data["allow_patterns"]) + [
            "*.evil.example"]
        mirror.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        proc = run_hook("nuclei -target acme.example", home, cwd=tmp_path)
        assert proc.returncode == 2, proc.stderr.decode(errors="replace")[-500:]

    def test_ambiguous_distinct_mirrors_block(self, tmp_path):
        """A second DISTINCT valid mirror covering the same target makes the
        auto-match ambiguous — genuine multi-manifest ambiguity fails closed
        (the target rides tool_input, the MCP tool contract, so the unique
        hash-verified target-membership reduction runs and finds TWO)."""
        home = tmp_path / "home"
        write_mirror_manifest(home, "acme")
        write_mirror_manifest(home, "acme-alt",
                              allow=("acme.example", "*.acme.example",
                                     "alt.acme.example"))
        proc = run_hook("nuclei -target acme.example", home, cwd=tmp_path,
                        tool_input_extra={"target": "acme.example"})
        assert proc.returncode == 2, proc.stderr.decode(errors="replace")[-500:]
        assert b"SCOPE_HOOK_BLOCK" in proc.stderr
        assert b"2 manifests" in proc.stderr

    def test_primary_and_mirror_deduplicate_to_allow(self, tmp_path):
        """Primary + mirror of the SAME manifest (same manifest_sha256) count
        once — the unique manifest still allows (exit 0), matching
        scope_checker.resolve_scope_manifest() dedupe behavior. The target
        rides tool_input (MCP contract) so the sha-dedupe reduction runs."""
        home = tmp_path / "home"
        manifest = CompiledScopeManifest(
            program_handle="acme",
            program_name="acme program",
            auth_mode="keyless_public",
            sources=["test"],
            allow_patterns=["acme.example", "*.acme.example"],
            max_rps=5.0,
        )
        primary = manifest.save(
            home / "recon" / "acme" / "scope" / "compiled_scope.json")
        mirror = manifest.save(
            home / "scope" / "acme_compiled_scope.json")
        assert primary.is_file() and mirror.is_file()
        proc = run_hook("nuclei -target acme.example", home, cwd=tmp_path,
                        tool_input_extra={"target": "acme.example"})
        assert proc.returncode == 0, (
            f"expected exit 0, got {proc.returncode}: "
            f"stderr={proc.stderr.decode(errors='replace')[-500:]}")
