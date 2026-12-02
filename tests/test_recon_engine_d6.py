"""D6 (v2.2.1) regression — the contradictory "--scope-domain patterns
IGNORED (manifest wins)" warning must NOT fire when the manifest itself
was compiled FROM those same --scope-domain flags (the engine builds an
ephemeral manifest with auth_mode == "cli_flags" before invoking
recon_engine.sh). The warning stays for the genuine conflict: a
platform-compiled manifest (authenticated_rest / keyless_public) while
CLI patterns are also passed."""
import json
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"

WARN_FRAGMENTS = [
    "Scope filter: --scope-domain patterns IGNORED",
    "Scope authority: --scope-domain patterns present alongside a manifest",
]


def _gating_condition(script_text: str, warn_fragment: str) -> str:
    lines = script_text.splitlines()
    for i, ln in enumerate(lines):
        if warn_fragment in ln:
            for j in range(i - 1, max(i - 6, -1), -1):
                if lines[j].strip().startswith("if "):
                    return lines[j].strip()
            raise AssertionError(f"no 'if' gate found above warning line {i}")
    raise AssertionError(f"warning text not found in engine: {warn_fragment}")


def test_both_scope_warnings_gated_on_cli_flags_auth_mode():
    script = ENGINE.read_text(encoding="utf-8")
    for fragment in WARN_FRAGMENTS:
        cond = _gating_condition(script, fragment)
        assert "MF_AUTH_MODE" in cond, fragment
        assert '"cli_flags"' in cond, fragment


def _run_auth_mode_probe(manifest_text: str | None) -> str:
    """Run the EXACT auth-mode probe block the engine embeds (verbatim),
    against a fixture manifest."""
    if manifest_text is not None:
        fixture = Path("/tmp/d6_probe_manifest.json")
        fixture.write_text(manifest_text, encoding="utf-8")
        manifest_arg = f'"{fixture}"'
    else:
        manifest_arg = '"/tmp/d6_probe_manifest_does_not_exist.json"'
    bash = f'''
set -u
SCOPE_MANIFEST={manifest_arg}
MF_AUTH_MODE=""
MF_AUTH_MODE="$(python3 - "$SCOPE_MANIFEST" <<'PYEOF_D6'
import json, sys
try:
    m = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    sys.exit(0)
v = m.get("auth_mode") or ""
if isinstance(v, str):
    print(v)
PYEOF_D6
)" || MF_AUTH_MODE=""
printf '%s' "$MF_AUTH_MODE"
'''
    proc = subprocess.run(["bash", "-c", bash], capture_output=True,
                          text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def test_probe_reads_cli_flags_auth_mode():
    manifest = json.dumps({"auth_mode": "cli_flags",
                           "scope": {"domains": ["*.target.com"]}})
    assert _run_auth_mode_probe(manifest) == "cli_flags"


def test_probe_reads_platform_auth_mode():
    manifest = json.dumps({"auth_mode": "authenticated_rest"})
    assert _run_auth_mode_probe(manifest) == "authenticated_rest"


def test_probe_fails_soft_on_garbage_and_missing_manifest():
    assert _run_auth_mode_probe("not json at all {{{") == ""
    assert _run_auth_mode_probe(None) == ""


def test_warning_condition_truth_table():
    """[ "${MF_AUTH_MODE:-}" != "cli_flags" ] must be the exact gate:
    warn for platform manifests / unknown auth mode / empty, stay silent
    for cli_flags."""
    bash = r'''
warn_fired=0
MF_AUTH_MODE="$1"
SCOPE_DOMAIN_ARGS=("--scope-domain" "*.target.com")
if [ ${#SCOPE_DOMAIN_ARGS[@]} -gt 0 ] && [ "${MF_AUTH_MODE:-}" != "cli_flags" ]; then
    warn_fired=1
fi
printf '%s' "$warn_fired"
'''
    def fired(mode):
        proc = subprocess.run(["bash", "-c", bash, "--", mode],
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stderr
        return proc.stdout.strip() == "1"

    assert not fired("cli_flags"), "cli_flags manifest must NOT warn"
    assert fired("authenticated_rest")
    assert fired("keyless_public")
    assert fired("")
