"""BUG-7 (v2.3.4 QA batch 1) regression tests — README install docs.

Missing from README.md's Install section:
1. the existing ./install.sh flags (--non-interactive, --yes/-y,
   --no-burp, --yes-burp, --no-rtw) had no user-facing documentation;
2. adding an optional extra ([proxy]/[mcp]/[agent]) on top of an existing
   `pipx install rhodawk-bounty-hunter` fails without --force (pipx venvs
   are immutable after creation), which was never mentioned under
   Option A.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
README = (REPO / "README.md").read_text(encoding="utf-8")


class TestReadmeDocumentsInstallFlags:
    def test_all_five_flags_documented(self):
        for flag in ("--non-interactive", "`--yes`, `-y`", "--no-burp",
                     "--yes-burp", "--no-rtw"):
            assert flag in README, \
                f"README Install docs missing the {flag} flag"

    def test_flags_section_under_install_path(self):
        """The flags table must live in the install walkthrough (after the
        Option C header, before Uninstall)."""
        opt_c = README.find("Option C")
        uninstall = README.find("### 🧹 Uninstall")
        flags = README.find("install.sh` flags")
        assert -1 not in (opt_c, uninstall, flags)
        assert opt_c < flags < uninstall

    def test_flag_descriptions_match_install_sh_help(self):
        """Keep README and `./install.sh --help` honest against each other:
        every documented flag must exist in the installer and vice versa
        (for the five flags in the QA bug)."""
        help_text = (REPO / "install.sh").read_text(encoding="utf-8")
        for flag in ("--non-interactive", "--yes", "-y", "--no-burp",
                     "--yes-burp", "--no-rtw"):
            assert flag in help_text, f"install.sh lost the {flag} flag"


class TestReadmeDocumentsPipxForceNote:
    def test_option_a_documents_force_for_extras(self):
        assert "pipx install --force 'rhodawk-bounty-hunter[mcp,proxy]'" \
            in README
        assert "already" in README and "installed" in README  # rationale

    def test_force_note_is_in_option_a_block(self):
        opt_a = README.find("Option A")
        opt_b = README.find("Option B")
        note = README.find("pipx install --force")
        assert -1 not in (opt_a, opt_b, note)
        assert opt_a < note < opt_b


class TestReadmeMcpProxyRequiresPython312:
    """QA Batch 1-8 (Issue 2): installing ``[mcp,proxy]`` in ONE environment
    resolves ONLY on Python >= 3.12 — on 3.10-3.11 mitmproxy 11.x pins
    ``h11<=0.14`` while ``mcp>=2.2.0`` requires ``h11>=0.16`` (pipx dies with
    ``resolution-too-deep``, uv silently downgrades the package to 2.0.8
    with BOTH extras missing). README + pyproject + runtime warnings must
    all carry the qualifier and the fast-fail remedy."""

    def test_option_a_claim_carries_the_python_312_qualifier(self):
        idx = README.find(
            "pipx install --force 'rhodawk-bounty-hunter[mcp,proxy]'")
        assert idx != -1
        window = README[idx:idx + 1000]
        assert "3.12" in window, \
            "the [mcp,proxy] install claim must be qualified with Python >= 3.12"
        assert "h11" in window, "the h11 pin clash must be explained"
        assert "resolution-too-deep" in window, "pipx failure mode named"
        assert "2.0.8" in window, "uv silent-downgrade mode named"
        assert "--python python3.12" in window, "the documented remedy"

    def test_install_matrix_row_carries_the_qualifier(self):
        idx = README.find("| MCP server extra |")
        assert idx != -1
        row = README[idx:README.find("\n", idx)]
        assert "[mcp,proxy]" in row
        assert "3.12" in row
        assert "h11" in row

    def test_pyproject_proxy_extra_carries_marker_pair(self):
        text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        line = re.search(r"^proxy = \[.*\]$", text, re.M)
        assert line, "pyproject.toml must declare the proxy extra"
        value = line.group(0)
        assert "python_version<'3.12'" in value, \
            "the <3.12 arm must pin mitmproxy deterministically"
        assert "python_version>='3.12'" in value, \
            "the >=3.12 arm must stay unconstrained"
        assert "dnspython>=2.6.0" in value
        # the global floor is UNCHANGED — the core stays installable on 3.10
        assert 'requires-python = ">=3.10"' in text

    def test_install_sh_warns_when_python_below_3_12(self):
        text = (REPO / "install.sh").read_text(encoding="utf-8")
        assert "version_info >= (3, 12)" in text, \
            "install_mcp must probe the interpreter version"
        assert "[mcp,proxy]" in text
        assert "resolution-too-deep" in text

    def test_mcp_cli_doctor_warns_when_running_below_3_12(self):
        cli_src = (REPO / "rhodawk" / "mcp" / "rhodawk-mcp" / "cli.py"
                   ).read_text(encoding="utf-8")
        assert "sys.version_info < (3, 12)" in cli_src, \
            "doctor must probe sys.version_info at runtime"
        assert "[mcp,proxy]" in cli_src
        assert "resolution-too-deep" in cli_src

    def test_doctor_prints_the_warning_on_python_3_11(self, monkeypatch,
                                                      capsys):
        """Behavioral: with the interpreter pinned to 3.11, cmd_doctor must
        print the [mcp,proxy] >=3.12 warning (and still complete)."""
        import importlib.util
        import sys
        cli_path = REPO / "rhodawk" / "mcp" / "rhodawk-mcp" / "cli.py"
        spec = importlib.util.spec_from_file_location("rhodawk_mcp_cli_qa",
                                                      cli_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        monkeypatch.setattr(sys, "version_info", (3, 11, 2, "final", 0))
        rc = mod.cmd_doctor()
        out = capsys.readouterr().out
        assert "Python < 3.12 detected" in out
        assert "[mcp,proxy]" in out and "3.12" in out
        assert rc in (0, 1)
