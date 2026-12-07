"""QA Batch 9 (Ubuntu 24.04) regression tests — scripts & uninstaller.

Covers the 2 verified bugs:

- B9-01 (Low): `--help` in verify_zero_leakage.sh / verify_prompt_injection_immunity.sh
  piped a `grep '^#' "$0" | head -N` pipeline under `set -euo pipefail` —
  head closed the pipe before grep finished writing, so a captured/piped
  `--help` intermittently died with SIGPIPE (rc=141). Both scripts now use
  a single pipe-free awk that stops after exactly N comment lines, which
  can never out-write a `head -N` consumer.
- B9-02 (Medium): uninstall_tools.sh only listed gau/dalfox/subjack as Go
  binaries, silently leaving subfinder/httpx/nuclei/katana/ffuf/amass/dnsx/
  anew (installed by install_tools.sh's no-Homebrew fallback and @latest
  extras) behind in $GOPATH/bin — and the verification pass used
  `command -v` alone, printing "[+] <tool>: removed" while the binary
  still existed in $GOPATH/bin (which is often NOT on PATH). The Go list
  is now kept in sync with install_tools.sh and the verification checks
  both PATH and $GOPATH/bin/<tool>.
"""

import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
UNINSTALL = REPO / "uninstall_tools.sh"
INSTALL = REPO / "install_tools.sh"
ZERO_LEAK = REPO / "scripts" / "verify_zero_leakage.sh"
PI_IMMUNE = REPO / "scripts" / "verify_prompt_injection_immunity.sh"

# install_tools.sh's authoritative Go-binary sets (fallback + pinned +
# @latest extras) — the uninstaller list must stay a superset of this.
INSTALL_GO_TOOLS = {
    # GO_FALLBACK_NAMES (no-Homebrew Linux path)
    "subfinder", "httpx", "nuclei", "katana", "ffuf", "amass",
    # GO_TOOL_NAMES (pinned installs)
    "gau", "dalfox", "subjack",
    # @latest extras installed unconditionally
    "dnsx", "anew",
}


# ── B9-01: SIGPIPE-free --help ───────────────────────────────────────────────

class TestB901HelpSigpipe:
    @pytest.mark.parametrize("script,count", [
        (ZERO_LEAK, 40),
        (PI_IMMUNE, 45),
    ])
    def test_help_uses_pipe_free_awk(self, script, count):
        """The `grep | head` pipeline must be gone and replaced by the
        single awk that exits after `count` comment lines."""
        src = script.read_text(encoding="utf-8")
        code = re.sub(r"^\s*#.*$", "", src, flags=re.M)  # ignore comments
        assert "grep '^#' \"$0\" | head" not in code, \
            f"{script.name}: the SIGPIPE-prone grep|head pipeline is back"
        expected = (
            f"awk '/^#/ {{ print; if (++n == {count}) exit }}' \"$0\"; exit 0")
        assert expected in src, \
            f"{script.name}: expected the pipe-free awk help form ({expected})"

    @pytest.mark.parametrize("script,count", [
        (ZERO_LEAK, 40),
        (PI_IMMUNE, 45),
    ])
    def test_help_piped_to_head_exits_clean(self, script, count):
        """THE B9-01 repro: `--help | head -N` under pipefail must exit 0.

        awk emits exactly N lines (the consumer's full appetite), so the
        pipe can never be closed while the producer still writes — with the
        old grep|head this intermittently killed the pipeline with
        SIGPIPE (rc=141) when stdout was captured."""
        for _ in range(5):  # the old failure was intermittent
            proc = subprocess.run(
                ["bash", "-c",
                 f"set -o pipefail; '{script}' --help | head -{count}"],
                capture_output=True, timeout=60)
            assert proc.returncode == 0, proc.stderr.decode()[:400]
            lines = proc.stdout.decode().splitlines()
            assert len(lines) == count
            assert all(line.startswith("#") for line in lines)

    def test_help_uncaptured_output_is_the_comment_header(self):
        proc = subprocess.run([str(PI_IMMUNE), "--help"],
                              capture_output=True, timeout=60)
        assert proc.returncode == 0
        assert proc.stdout.decode().startswith("#")
        assert len(proc.stdout.decode().splitlines()) == 45

    def test_help_still_prints_usage_not_the_whole_file(self):
        """Sanity: the awk only prints comment lines — never script code."""
        proc = subprocess.run([str(ZERO_LEAK), "--help"],
                              capture_output=True, timeout=60)
        out = proc.stdout.decode()
        assert proc.returncode == 0
        assert "case " not in out and "esac" not in out


# ── B9-02: uninstaller Go-binary coverage & honest verification ─────────────

def _uninstaller_go_names(src: str) -> set[str]:
    """Parse the GO_TOOL_NAMES=( ... ) array out of uninstall_tools.sh."""
    m = re.search(r"^GO_TOOL_NAMES=\(\n(.*?)^\)$", src, re.S | re.M)
    assert m, "GO_TOOL_NAMES array not found"
    return {line.strip() for line in m.group(1).splitlines()
            if line.strip()}


class TestB902UninstallerGoCoverage:
    def test_go_tool_names_cover_every_install_tools_go_binary(self):
        """B9-02: uninstall_tools.sh must list EVERY binary install_tools.sh
        can `go install` into $GOPATH/bin on Linux (the old 3-entry list
        left six behind on Ubuntu 24.04)."""
        src = UNINSTALL.read_text(encoding="utf-8")
        names = _uninstaller_go_names(src)
        missing = INSTALL_GO_TOOLS - names
        assert not missing, \
            f"uninstall_tools.sh GO_TOOL_NAMES missing: {sorted(missing)}"

    def test_install_tools_go_sets_match_the_test_contract(self):
        """Guard the test contract itself: install_tools.sh must still
        install exactly the tool set this test demands coverage for
        (the sync check above silently rots if this drifts)."""
        src = INSTALL.read_text(encoding="utf-8")
        m = re.search(r"GO_FALLBACK_NAMES=\(([^)]*)\)", src)
        assert m and {"subfinder", "httpx", "nuclei", "katana", "ffuf",
                      "amass"} <= set(m.group(1).split())
        m = re.search(r"^GO_TOOL_NAMES=\(\n(.*?)^\)$", src, re.S | re.M)
        assert m and {"gau", "dalfox", "subjack"} == {
            line.strip().strip('"')
            for line in m.group(1).splitlines() if line.strip()}
        assert "go install github.com/projectdiscovery/dnsx/cmd/dnsx" in src
        assert "go install github.com/tomnomnom/anew@latest" in src

    def test_verification_checks_path_and_gopath_bin(self):
        """The verification pass must check $GOPATH/bin/<tool> directly —
        command -v alone misses leftovers in a bin dir that is not on PATH,
        which is what produced the false "[+] <tool>: removed"."""
        src = UNINSTALL.read_text(encoding="utf-8")
        assert "$GOPATH/bin/$tool" in src
        assert "[+] $tool: removed" not in src, \
            "the unconditional removed-claim must stay replaced by the " \
            "PATH+GOPATH double check"

    def test_verification_list_covers_the_expanded_tools(self):
        src = UNINSTALL.read_text(encoding="utf-8")
        m = re.search(r"^ALL_TOOLS=\((.*?)\)", src, re.S | re.M)
        assert m, "ALL_TOOLS array not found"
        listed = set(m.group(1).split())
        assert {"katana", "dnsx", "anew", "cicd_scanner"} <= listed, \
            "verification list must include the previously unchecked tools"

    def test_sisakulint_gopath_location_is_removed_too(self):
        """install_tools.sh's go-install fallback for sisakulint lands in
        $GOPATH/bin — the uninstaller removed only /usr/local/bin."""
        src = UNINSTALL.read_text(encoding="utf-8")
        assert 'remove_path "$GOPATH/bin/sisakulint"' in src

    def test_bash_n_passes_for_all_touched_scripts(self):
        """QA checklist: `bash -n uninstall_tools.sh
        scripts/verify_zero_leakage.sh scripts/verify_prompt_injection_immunity.sh`"""
        proc = subprocess.run(
            ["bash", "-n", str(UNINSTALL), str(ZERO_LEAK), str(PI_IMMUNE)],
            capture_output=True, timeout=60)
        assert proc.returncode == 0, proc.stderr.decode()[:400]


class TestB902UninstallerLiveSeeded:
    """End-to-end on Linux: seeded $GOPATH/bin — everything removed, and the
    verification tells the truth in both directions."""

    @pytest.fixture()
    def seeded_home(self, tmp_path):
        """A fake HOME with every Go binary + sisakulint seeded in
        $HOME/go/bin and cicd_scanner in ~/bin — plus a failing `sudo` shim
        so removal cannot silently succeed through privilege escalation."""
        home = tmp_path / "home"
        go_bin = home / "go" / "bin"
        go_bin.mkdir(parents=True)
        shim = tmp_path / "shim"
        shim.mkdir()
        (shim / "sudo").write_text("#!/bin/sh\nexit 1\n")
        (shim / "sudo").chmod(0o755)
        all_tools = sorted(INSTALL_GO_TOOLS | {"sisakulint"})
        for tool in all_tools:
            b = go_bin / tool
            b.write_text(f"#!/bin/sh\necho {tool}\n")
            b.chmod(0o755)
        home_bin = home / "bin"
        home_bin.mkdir()
        (home_bin / "cicd_scanner").write_text("#!/bin/sh\necho cicd\n")
        (home_bin / "cicd_scanner").chmod(0o755)
        return {"home": home, "go_bin": go_bin, "shim": str(shim),
                "tools": all_tools}

    def _run_uninstaller(self, seeded_home, env_extra=None):
        env = {
            "HOME": str(seeded_home["home"]),
            "GOPATH": str(seeded_home["home"] / "go"),
            "PATH": seeded_home["shim"] + ":/usr/bin:/bin",
        }
        env.update(env_extra or {})
        return subprocess.run([str(UNINSTALL), "--yes"],
                              capture_output=True, env=env, timeout=120)

    def test_all_seeded_go_binaries_are_removed(self, seeded_home):
        """QA checklist: `./uninstall_tools.sh --yes` removes ALL seeded Go
        binaries in ~/go/bin (the old script left 6 of them behind)."""
        proc = self._run_uninstaller(seeded_home)
        assert proc.returncode == 0, proc.stderr.decode()[:400]
        leftovers = list(seeded_home["go_bin"].iterdir())
        assert leftovers == [], \
            f"leftovers in $GOPATH/bin: {[p.name for p in leftovers]}"
        assert not (seeded_home["home"] / "bin" / "cicd_scanner").exists()
        out = proc.stdout.decode()
        assert "Failed" not in out.split("Verification")[0]

    def test_verification_reports_removal_honestly(self, seeded_home):
        """After a clean removal every checked tool is reported removed —
        including the previously unlisted katana/dnsx/anew."""
        proc = self._run_uninstaller(seeded_home)
        out = proc.stdout.decode()
        verification = out.split("Verification")[1]
        for tool in sorted(INSTALL_GO_TOOLS | {"sisakulint",
                                               "cicd_scanner"}):
            assert f"{tool}: removed" in verification, \
                f"{tool} not reported as removed"

    def test_leftover_binary_is_never_reported_removed(self, tmp_path):
        """THE B9-02 false-positive: a binary that cannot be removed (a
        read-only $GOPATH/bin, no working sudo) must surface as
        "[!] <tool> still present at: $GOPATH/bin/<tool>" — the old
        `command -v`-only check printed "[+] <tool>: removed" while the
        file was still on disk."""
        home = tmp_path / "home"
        go_bin = home / "go" / "bin"
        go_bin.mkdir(parents=True)
        shim = tmp_path / "shim"
        shim.mkdir()
        (shim / "sudo").write_text("#!/bin/sh\nexit 1\n")
        (shim / "sudo").chmod(0o755)
        leftovers = ["subfinder", "httpx", "nuclei"]
        for tool in leftovers:
            (go_bin / tool).write_text("stub")
            (go_bin / tool).chmod(0o755)
        # read-only bin dir + failing sudo → rm -f fails for every entry
        go_bin.chmod(go_bin.stat().st_mode & ~stat.S_IWUSR & ~stat.S_IWGRP
                     & ~stat.S_IWOTH)
        try:
            proc = subprocess.run(
                [str(UNINSTALL), "--yes"], capture_output=True, timeout=120,
                env={"HOME": str(home), "GOPATH": str(home / "go"),
                     "PATH": str(shim) + ":/usr/bin:/bin"})
        finally:
            go_bin.chmod(0o755)  # let tmp_path cleanup work
        out = proc.stdout.decode()
        verification = out.split("Verification")[1]
        for tool in leftovers:
            assert f"{tool} still present at: {go_bin / tool}" in \
                verification, \
                f"leftover {tool} was not honestly reported"
            assert f"{tool}: removed" not in verification, \
                f"FALSE POSITIVE: {tool} reported removed while on disk"
