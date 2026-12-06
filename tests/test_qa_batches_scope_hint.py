"""QA Batches 1-5 (Issue 3 + Issue 4) — wildcard apex scope UX & doc drift.

Issue 3: `--scope-domain '*.example.com'` deliberately does NOT authorize the
apex (fail-closed, tested by test_scope_checker.py::test_wildcard_does_not_
match_apex_alone) — but README examples showed exactly that combination, and
the rc=3 SCOPE BLOCK named the patterns without explaining the mismatch.

The matching SEMANTICS must stay strict; what changes is (a) the README
examples now include the apex and (b) every engine SCOPE BLOCK message gains
an actionable hint when the apex is blocked while its own *.apex wildcard IS
authorized.

Issue 4: --h1scope-csv / --huntdeck-db / --bbscope-cache are
reconciliation-only and require a primary scope (positional <handle> or
--domain); the exit-2 error names that requirement explicitly now.
"""

import importlib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
TOOLS_DIR = str(REPO / "rhodawk" / "tools")
for p in (PKG_DIR, TOOLS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

engine = importlib.import_module("engine")
scope_checker = importlib.import_module("scope_checker")


# ── apex_wildcard_hint helper ─────────────────────────────────────────────────

class TestApexWildcardHint:
    def test_hint_when_apex_blocked_under_its_own_wildcard(self):
        hint = scope_checker.apex_wildcard_hint(
            "example.com", ["*.example.com"])
        assert hint, "expected a hint"
        assert "'*.example.com' matches subdomains only" in hint
        assert "'example.com,*.example.com'" in hint

    def test_no_hint_when_subdomain_target(self):
        # a.b.example.com MATCHES *.example.com → never blocked → no hint
        assert scope_checker.apex_wildcard_hint(
            "a.b.example.com", ["*.example.com"]) == ""

    def test_no_hint_for_unrelated_wildcard(self):
        assert scope_checker.apex_wildcard_hint(
            "other.net", ["*.example.com"]) == ""

    def test_no_hint_without_patterns(self):
        assert scope_checker.apex_wildcard_hint("example.com", []) == ""
        assert scope_checker.apex_wildcard_hint("example.com", None) == ""

    def test_no_hint_for_ip_targets(self):
        assert scope_checker.apex_wildcard_hint(
            "127.0.0.1", ["*.127.0.0.1"]) == ""

    def test_hint_survives_scheme_port_path_decoration(self):
        hint = scope_checker.apex_wildcard_hint(
            "https://example.com:8080/", ["*.example.com"])
        assert "matches subdomains only" in hint

    def test_matching_semantics_unchanged_fail_closed(self):
        """GUARD: the hint must never come with relaxed matching — the apex
        stays OUT of a wildcard-only scope (Case A preserved)."""
        sc = scope_checker.ScopeChecker(["*.example.com"])
        assert sc.is_in_scope("https://example.com") is False
        assert sc.is_in_scope("https://sub.example.com") is True
        # both patterns authorize the apex — the documented fix works
        # (comma flattening happens at the CLI layer; ScopeChecker takes items)
        sc2 = scope_checker.ScopeChecker(["example.com", "*.example.com"])
        assert sc2.is_in_scope("https://example.com") is True


# ── engine block-message wiring ───────────────────────────────────────────────

class TestEngineBlockMessages:
    def test_ephemeral_manifest_block_carries_hint(self):
        manifest, block = engine._build_ephemeral_scope_manifest(
            ["*.example.com"], ["blog.example.com"], target="example.com")
        assert manifest is None
        assert "is outside the --scope-domain patterns" in block
        assert "matches subdomains only" in block
        assert "'example.com,*.example.com'" in block

    def test_ephemeral_manifest_block_no_hint_for_other_targets(self):
        _m, block = engine._build_ephemeral_scope_manifest(
            ["*.example.com"], [], target="other.net")
        assert "outside the --scope-domain" in block
        assert "matches subdomains only" not in block

    def test_membership_block_carries_hint_for_compiled_manifest(self, tmp_path):
        from tools import scope_compiler
        summary = scope_compiler.compile_from_patterns(
            "qa-lab", ["*.example.com"], ["blog.example.com"],
            output=str(tmp_path / "compiled_scope.json"))
        assert summary["manifest"]
        block = engine._manifest_membership_block(
            summary["manifest"], "example.com")
        assert "outside the compiled scope manifest" in block
        assert "matches subdomains only" in block

    def test_membership_block_clean_for_in_scope_target(self, tmp_path):
        from tools import scope_compiler
        summary = scope_compiler.compile_from_patterns(
            "qa-lab", ["example.com", "*.example.com"], [],
            output=str(tmp_path / "compiled_scope.json"))
        assert engine._manifest_membership_block(
            summary["manifest"], "example.com") == ""


# ── scope-compile reconciliation-only flags (Issue 4) ────────────────────────

class TestReconciliationFlagsRequirePrimaryScope:
    @pytest.mark.parametrize("flag", ["--h1scope-csv", "--huntdeck-db",
                                      "--bbscope-cache"])
    def test_bare_reconciliation_flag_exits_2_with_actionable_error(
            self, monkeypatch, capsys, tmp_path, flag):
        """QA Batch 4: `scope-compile --h1scope-csv f.csv --handle h` (no
        positional handle, no --domain) exits 2 — the error must say the
        flag reconciles an EXISTING scope and name the primary-scope options."""
        monkeypatch.setattr(sys, "argv", [
            "rhodawk", "scope-compile", flag, str(tmp_path / "x.csv"),
            "--handle", "qa-h1"])
        with pytest.raises(SystemExit) as exc:
            engine.main()
        assert exc.value.code == 2
        out = capsys.readouterr().out  # engine.err() prints to stdout
        assert "reconcile an EXISTING primary scope" in out
        assert flag in out
        assert "--domain" in out

    def test_plain_missing_handle_keeps_generic_error(
            self, monkeypatch, capsys, tmp_path):
        monkeypatch.setattr(sys, "argv", ["rhodawk", "scope-compile"])
        with pytest.raises(SystemExit) as exc:
            engine.main()
        assert exc.value.code == 2
        out = capsys.readouterr().out  # engine.err() prints to stdout
        assert "no program handle given" in out
        assert "pattern mode" in out


# ── README no longer drifts from the CLI (Issue 3 + Issue 4) ─────────────────

README = (REPO / "README.md").read_text(encoding="utf-8")


class TestReadmeWildcardExamples:
    def test_recon_examples_with_wildcard_include_the_apex(self):
        # the two QA-flagged Workflow examples must carry both patterns
        for line in README.splitlines():
            if "recon target.com --scope-domain" in line \
                    and "--scope-exclude blog.target.com" in line:
                assert "target.com,*.target.com" in line
            if "recon target.com --scope-domain" in line \
                    and "--sandbox" in line:
                assert "target.com,*.target.com" in line

    def test_scope_semantics_documented(self):
        assert "matches **subdomains only**" in README

    def test_scope_compile_row_documents_reconciliation_only_flags(self):
        assert "reconciliation-only" in README
        assert "--dns-port" in README and "--socks-port" in README
