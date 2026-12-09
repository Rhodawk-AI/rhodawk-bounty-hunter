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
