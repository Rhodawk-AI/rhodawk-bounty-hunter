"""v2.3.3 QA — B-4/B-5 regressions for install_tools.sh's verification loop.

B-4 (false green):
  * A pip-installed PYTHON httpx CLI on PATH used to be "verified" as the
    Go ProjectDiscovery httpx (its -version output does NOT contain
    "projectdiscovery") — the installer counted it INSTALLED while live-host
    probing was silently broken. The verification loop now reuses
    recon_engine.sh's ProjectDiscovery identity check.
  * A TOTAL failure (0 of the default core tools present) used to print the
    green "Installed: 0 / 12" banner and exit 0.

B-5 (false red): pipx/uv tool installs land in ~/.local/bin, which is not on
PATH in non-interactive/piped shells — --with-credential-attack tools (e.g.
trevorspray) were verified with a PATH that could never contain them.
"""

import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
INSTALL_TOOLS = REPO / "install_tools.sh"

SRC = INSTALL_TOOLS.read_text(encoding="utf-8")


def _extract_pd_httpx_fns() -> str:
    """Extract the identity helper + _pd_httpx_ok (PR47 fix 6a: the
    explicit-pin branch delegates to _pd_httpx_bin_is_pd)."""
    m_h = re.search(r"^_pd_httpx_bin_is_pd\(\) \{\n(.*?)^\}$", SRC, re.S | re.M)
    m_ok = re.search(r"^_pd_httpx_ok\(\) \{\n(.*?)^\}$", SRC, re.S | re.M)
    assert m_ok, "_pd_httpx_ok function not found in install_tools.sh"
    out = ""
    if m_h:
        out += f"_pd_httpx_bin_is_pd() {{\n{m_h.group(1)}}}\n"
    return out + f"_pd_httpx_ok() {{\n{m_ok.group(1)}}}"


def _make_stub(bin_dir: Path, name: str, version_line: str,
               executable: bool = True) -> Path:
    stub = bin_dir / name
    stub.write_text(f"#!/bin/sh\ncat <<'EOF'\n{version_line}\nEOF\n",
                    encoding="utf-8")
    if executable:
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    return stub


class TestB4HttpxIdentityCheck:
    # Test isolation (v2.3.3 QA follow-up): the candidate walk in
    # _pd_httpx_ok also probes $HOME/go/bin/httpx and `command -v httpx`.
    # On a real dev VPS (/root/go/bin/httpx present) the un-isolated
    # subprocess fell through the rejected Python stub to the HOST's real
    # PD binary and returned PD. Both tests run with HOME pointing at the
    # tmp_path (no $HOME/go/bin) and a minimal PATH (no host httpx) so the
    # verdict depends ONLY on RHODAWK_HTTPX_BIN.
    ISOLATED_ENV = {"HOME": None, "PATH": "/usr/bin:/bin"}  # filled per-test

    @staticmethod
    def _isolated_env(tmp_path) -> dict:
        env = dict(TestB4HttpxIdentityCheck.ISOLATED_ENV)
        env["HOME"] = str(tmp_path)
        return env

    def test_python_httpx_stub_is_rejected(self, tmp_path):
        """A non-ProjectDiscovery httpx (the Python CLI's -version output)
        must NOT verify as the Go tool — even on hosts that HAVE a real PD
        httpx under $HOME/go/bin (isolated HOME + PATH)."""
        stub = _make_stub(tmp_path, "httpx",
                          "2.3.2 — python httpx CLI (encode/httpx)")
        fn = _extract_pd_httpx_fns()
        proc = subprocess.run(
            ["bash", "-c",
             f"{fn}\n"
             f"RHODAWK_HTTPX_BIN={stub}\n"
             f"if _pd_httpx_ok >/dev/null 2>&1; then echo PD; else echo NOTPD; fi"],
            capture_output=True, text=True, timeout=60,
            env=self._isolated_env(tmp_path))
        assert proc.returncode == 0, proc.stderr
        assert "NOTPD" in proc.stdout

    def test_projectdiscovery_stub_is_accepted(self, tmp_path):
        stub = _make_stub(tmp_path, "httpx",
                          "Current Version: 1.7.0 (projectdiscovery.io)")
        fn = _extract_pd_httpx_fns()
        proc = subprocess.run(
            ["bash", "-c",
             f"{fn}\n"
             f"RHODAWK_HTTPX_BIN={stub}\n"
             f"_pd_httpx_ok"],
            capture_output=True, text=True, timeout=60,
            env=self._isolated_env(tmp_path))
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.strip() == str(stub)

    def test_explicit_pin_is_authoritative_no_fallthrough(self, tmp_path):
        """PR47 (fix 6a): when RHODAWK_HTTPX_BIN is explicitly pinned, ONLY
        that path is validated. A rejected pin must NOT silently fall
        through to a REAL PD httpx under $HOME/go/bin (or /usr/local/bin —
        the hardcoded candidates) — the old loop 'found' the host binary
        behind the operator's back."""
        py_stub = _make_stub(tmp_path, "httpx",
                             "2.3.2 — python httpx CLI (encode/httpx)")
        go_bin = tmp_path / "go" / "bin"
        go_bin.mkdir(parents=True)
        _make_stub(go_bin, "httpx",
                   "Current Version: 1.7.0 (projectdiscovery.io)")
        fn = _extract_pd_httpx_fns()
        env = self._isolated_env(tmp_path)  # HOME already contains go/bin/httpx
        proc = subprocess.run(
            ["bash", "-c",
             f"{fn}\n"
             f"RHODAWK_HTTPX_BIN={py_stub}\n"
             f"if _pd_httpx_ok >/dev/null 2>&1; then echo PD; else echo NOTPD; fi"],
            capture_output=True, text=True, timeout=60, env=env)
        assert proc.returncode == 0, proc.stderr
        assert "NOTPD" in proc.stdout, (
            "an explicit non-PD pin must fail closed — never fall through "
            "to the host's real PD httpx")

    def test_identity_helper_direct(self, tmp_path):
        """PR47 (fix 6a): _pd_httpx_bin_is_pd accepts the PD Go binary's
        -version output and rejects the python CLI, missing and
        non-executable candidates."""
        pd_stub = _make_stub(tmp_path, "pd_httpx",
                             "Current Version: 1.7.0 (projectdiscovery.io)")
        py_stub = _make_stub(tmp_path, "py_httpx",
                             "2.3.2 — python httpx CLI (encode/httpx)")
        plain = tmp_path / "plain_httpx"
        plain.write_text("#!/bin/sh\necho nothing\n")
        fn = _extract_pd_httpx_fns()
        for name, expected in ((pd_stub, "PD"), (py_stub, "NOTPD"),
                               (plain, "NOTPD")):
            proc = subprocess.run(
                ["bash", "-c",
                 f"{fn}\n"
                 f"if _pd_httpx_bin_is_pd '{name}'; then echo PD; "
                 f"else echo NOTPD; fi\n"
                 f"if _pd_httpx_bin_is_pd ''; then echo BAD_EMPTY; fi"],
                capture_output=True, text=True, timeout=60,
                env=self._isolated_env(tmp_path))
            assert proc.returncode == 0, proc.stderr
            assert expected in proc.stdout, (name, proc.stdout, proc.stderr)
        assert "BAD_EMPTY" not in proc.stdout

    def test_verification_loop_uses_identity_check(self):
        """The verification loop must special-case httpx with the identity
        check (mirroring recon_engine.sh), not a bare `command -v httpx`.
        PR47 (fix 6a): the explicit-pin branch must fail closed (return 1)
        instead of continuing to the hardcoded fallback candidates."""
        assert "_pd_httpx_ok" in SRC
        assert SRC.count("_pd_httpx_ok") >= 2  # definition + verification loop
        assert "_pd_httpx_bin_is_pd" in SRC
        assert 'grep -qi "projectdiscovery"' in SRC
        # explicit pin is authoritative: the pin branch short-circuits the
        # candidate loop and returns 1 on a rejected pin
        m = re.search(
            r"if \[ -n \"\$\{RHODAWK_HTTPX_BIN:-\}\" \]; then.*?return 1",
            SRC, re.S)
        assert m, ("an explicit RHODAWK_HTTPX_BIN pin must be validated "
                   "ALONE (fail-closed return 1) before any fallback "
                   "candidate is consulted")
        assert "/usr/local/bin/httpx" not in m.group(0)
        # the go-install fallback must not count a Python httpx as installed
        assert "fall through to go install" in SRC

    def test_zero_installed_fails_closed(self):
        """0 / 12 installed must exit 1 instead of the false-green exit 0."""
        assert "if [ \"$INSTALLED\" -eq 0 ]" in SRC
        m = re.search(
            r"if \[ \"\$INSTALLED\" -eq 0 \].*?exit 1", SRC, re.S)
        assert m, "0-installed fail-closed gate missing"
        assert "install FAILED" in m.group(0)


class TestB5LocalBinOnPath:
    def test_verification_puts_user_bin_dir_on_path(self):
        assert "$HOME/.local/bin" in SRC
        m = re.search(
            r"B-5 \(v2\.3\.3 QA\).*?PATH=\"\$_user_bin:\$PATH\"", SRC, re.S)
        assert m, "verification pass must prepend the pipx/uv bin dir"

    def test_credential_attack_gate_checks_user_bin(self, tmp_path):
        """The --with-credential-attack gate sees tools installed into
        ~/.local/bin: a stub trevorspray there is FOUND by the gate's
        command -v (PATH extended before verification)."""
        # simulate the gate: PATH extended exactly as the script does, then
        # command -v over a stub installed in ~/.local/bin
        user_bin = tmp_path / ".local" / "bin"
        user_bin.mkdir(parents=True)
        _make_stub(user_bin, "trevorspray", "#!/bin/sh")
        proc = subprocess.run(
            ["bash", "-c",
             f'for _user_bin in "$HOME/.local/bin" "$HOME/bin"; do\n'
             f'    if [ -d "$_user_bin" ] && ! printf \'%s\' ":$PATH:" | '
             f'grep -q ":$_user_bin:"; then\n'
             f'        PATH="$_user_bin:$PATH"\n'
             f'    fi\n'
             f'done\n'
             f'export HOME={tmp_path}\n'
             f'if command -v trevorspray >/dev/null 2>&1; '
             f'then echo FOUND; else echo MISSING; fi'],
            capture_output=True, text=True, timeout=60,
            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
        assert proc.returncode == 0, proc.stderr
        assert "FOUND" in proc.stdout
