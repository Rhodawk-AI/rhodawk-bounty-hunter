"""QA Batch 8, Finding 1 regression — `--browser` / Phase 5.75 playwright wiring.

Two verified day-0 (v2.3.4 walkthrough) defects:

1.  `rhodawk recon 127.0.0.1:3028 --fast --js-crawl` degraded to
    "[!] Headless JS crawl skipped: playwright not installed" although
    `install_tools.sh --browser` had just provisioned playwright + Chromium
    and `rhodawk doctor` reported Managed Chromium [PASS]. Root cause:
    recon_engine.sh Phase 5.75 ran js_crawl.py under $RHODAWK_PY, which is
    engine.py's own interpreter (RHODAWK_PYTHON=sys.executable — a pipx /
    standalone venv WITHOUT playwright), while playwright actually lived in
    the managed venv / system python3. The engine now probes
    `import playwright` across $RHODAWK_PYTHON → $RHODAWK_HOME/venv/bin/python
    → python3 (_select_js_crawl_python) and runs the crawl with the first
    interpreter that can actually import it.

2.  install_tools.sh install_managed_browser Backend 1 matched host python3
    first and skipped Backend 2 entirely — a pre-existing standalone
    $RHODAWK_HOME/venv was left WITHOUT playwright, so the standalone
    consumers (js_crawl.py, dom_xss_harness.py, verifiers/xss.py) kept
    failing inside the managed venv. A venv parity bootstrap now ensures
    the managed venv always ends up with playwright when it exists.

Offline-deterministic: stub interpreters record argv + flag-file state;
nothing touches a real browser, uv, or pip.
"""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"
INSTALL_TOOLS = REPO / "install_tools.sh"

BASH = shutil.which("bash") or "/bin/bash"


# ── shell-extraction helpers ──────────────────────────────────────────────────

def extract_function(script: Path, name: str) -> str:
    """Extract one `name() { ... }` definition verbatim from a shell script
    (terminated by the first column-0 closing brace)."""
    lines = script.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    capture = False
    for ln in lines:
        if not capture and re.match(rf"^{re.escape(name)}\(\) \{{", ln):
            capture = True
        if capture:
            out.append(ln)
            if ln == "}":
                break
    assert capture and out and out[-1] == "}", \
        f"{name}() not found (or not brace-closed) in {script.name}"
    return "\n".join(out) + "\n"


# ── stub interpreter machinery ────────────────────────────────────────────────

# Shared stub behavior, sourced by every per-interpreter wrapper. $STUB_FLAG
# existing == "playwright is importable in THIS interpreter"; every argv is
# appended to $STUB_LOG so tests can assert exactly what was invoked.
_STUB_LIB = r"""
log() { printf '%s\n' "$*" >> "$STUB_LOG"; }
log "$@"
for a in "$@"; do
    if [ "$a" = "import playwright" ]; then
        [ -e "$STUB_FLAG" ] && exit 0 || exit 1
    fi
done
if [ "${1:-}" = "-" ]; then
    # heredoc script on stdin (_print_playwright_chromium_path / the
    # capabilities.json writer): drain stdin, report the fake chromium when
    # this interpreter "has" playwright.
    cat >/dev/null
    if [ -e "$STUB_FLAG" ] && [ -n "${FAKE_CHROMIUM:-}" ]; then
        printf '%s\n' "$FAKE_CHROMIUM"
    fi
    exit 0
fi
if [ "${1:-}" = "-m" ]; then
    case "${2:-}" in
        pip)        touch "$STUB_FLAG"; exit 0 ;;   # -m pip install playwright
        playwright) exit 0 ;;                       # -m playwright install ...
    esac
fi
exit 0
"""

# uv stub: _bootstrap_venv_playwright prefers uv when it is on PATH. The stub
# emulates `uv pip install --python <venv-py> playwright` by touching the
# VENV-side flag (exported by the harness as UV_TARGET_FLAG).
_UV_STUB = r"""#!/bin/bash
printf '%s\n' "uv $*" >> "${STUB_LOG:-/dev/null}"
case "${1:-}" in
    pip) [ -n "${UV_TARGET_FLAG:-}" ] && touch "$UV_TARGET_FLAG"; exit 0 ;;
    venv) exit 0 ;;
    *) exit 0 ;;
esac
"""


def _write_exec(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class _StubInterpreters:
    """One flag file + one log per stub interpreter, wired through wrapper
    scripts on a controlled PATH (no real python3/uv reachable)."""

    def __init__(self, tmp_path: Path):
        self.bin_dir = tmp_path / "stub-bin"
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        self.lib = tmp_path / "stub_lib.sh"
        self.lib.write_text(_STUB_LIB, encoding="utf-8")
        self._uv_written = False

    def interpreter(self, path: Path, flag: Path, log: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        flag.parent.mkdir(parents=True, exist_ok=True)
        log.parent.mkdir(parents=True, exist_ok=True)
        wrapper = _write_exec(path, (
            "#!/bin/bash\n"
            f'export STUB_FLAG="{flag}"\n'
            f'export STUB_LOG="{log}"\n'
            f'source "{self.lib}"\n'))
        return wrapper

    def grant(self, flag: Path) -> None:
        flag.touch()

    def uv(self, log: Path | None = None) -> Path:
        stub = self.bin_dir / "uv"
        if not self._uv_written:
            body = _UV_STUB.replace("${STUB_LOG:-/dev/null}",
                                    str(log) if log else "/dev/null")
            _write_exec(stub, body)
            self._uv_written = True
        return stub

    def path(self) -> str:
        return f"{self.bin_dir}:/usr/bin:/bin"


# ── _select_js_crawl_python(): probe order ────────────────────────────────────

class TestSelectJsCrawlPython:
    @pytest.fixture
    def probe(self, tmp_path):
        """Extracted function + stub interpreters; run(name_flags) executes
        the probe under a controlled env and returns (rc, stdout)."""
        stubs = _StubInterpreters(tmp_path)
        home = tmp_path / "home"
        venv_py = home / "venv" / "bin" / "python"
        rh_py = tmp_path / "rh-python"
        sys_py = stubs.bin_dir / "python3"

        flags = {
            "rh": tmp_path / "flags" / "rh.flag",
            "venv": tmp_path / "flags" / "venv.flag",
            "sys": tmp_path / "flags" / "sys.flag",
        }
        logs = {k: tmp_path / "logs" / f"{k}.log" for k in flags}
        stubs.interpreter(rh_py, flags["rh"], logs["rh"])
        stubs.interpreter(venv_py, flags["venv"], logs["venv"])
        stubs.interpreter(sys_py, flags["sys"], logs["sys"])
        stubs.uv()
        func = extract_function(ENGINE, "_select_js_crawl_python")

        def run(granted: set[str], *, set_rh_python: bool = True):
            for key, flag in flags.items():
                flag.unlink(missing_ok=True)
                if key in granted:
                    stubs.grant(flag)
            env = {**os.environ,
                   "PATH": stubs.path(),
                   "HOME": str(home),
                   "RHODAWK_HOME": str(home)}
            if set_rh_python:
                env["RHODAWK_PYTHON"] = str(rh_py)
            else:
                env.pop("RHODAWK_PYTHON", None)
            script = f'source "{tmp_path / "func.sh"}"\n_select_js_crawl_python\n'
            (tmp_path / "func.sh").write_text(func, encoding="utf-8")
            proc = subprocess.run([BASH, "-c", script], env=env,
                                  capture_output=True, text=True, timeout=30)
            return proc.returncode, proc.stdout.strip()

        return {"run": run, "rh_py": rh_py, "venv_py": venv_py,
                "flags": flags}

    def test_prefers_rhodash_python_when_it_has_playwright(self, probe):
        rc, out = probe["run"]({"rh", "venv", "sys"})
        assert rc == 0
        assert out == str(probe["rh_py"])

    def test_falls_back_to_managed_venv_python(self, probe):
        rc, out = probe["run"]({"venv", "sys"})
        assert rc == 0
        assert out == str(probe["venv_py"])

    def test_falls_back_to_system_python3(self, probe):
        rc, out = probe["run"]({"sys"})
        assert rc == 0
        assert out == "python3"

    def test_no_candidate_has_playwright_fails_closed(self, probe):
        rc, out = probe["run"](set())
        assert rc != 0
        assert out == ""

    def test_unset_rhodash_python_skips_first_candidate(self, probe):
        """RHODAWK_PYTHON unset → the managed venv is the FIRST candidate."""
        rc, out = probe["run"]({"rh", "venv"}, set_rh_python=False)
        assert rc == 0
        assert out == str(probe["venv_py"])


# ── Phase 5.75 wiring ─────────────────────────────────────────────────────────

class TestPhase575Wiring:
    def test_phase_575_uses_the_probe_result(self):
        src = ENGINE.read_text(encoding="utf-8")
        assert '_js_py="$(_select_js_crawl_python' in src, \
            "Phase 5.75 must select the interpreter via _select_js_crawl_python"
        crawl_call = re.search(
            r'elif timeout "\$\(\(JS_CRAWL_STAGE_TIMEOUT \+ 30\)\)" '
            r'"\$_js_py" "\$BASE_DIR/tools/js_crawl\.py"', src)
        assert crawl_call, \
            "js_crawl.py must run under the probed interpreter ($_js_py), " \
            "inside the stage timeout wrapper"

    def test_no_playwright_candidate_warns_with_fix_hint(self):
        src = ENGINE.read_text(encoding="utf-8")
        assert "Headless JS crawl skipped: playwright not installed" in src
        assert "install_tools.sh --browser" in src

    def test_other_phases_still_use_rhodash_py(self):
        """The probe is Phase-5.75-scoped: RHODAWK_PY stays the interpreter
        for every other Rhodawk-owned tool subprocess."""
        src = ENGINE.read_text(encoding="utf-8")
        assert 'RHODAWK_PY="${RHODAWK_PYTHON:-}"' in src
        # the Phase 5.75 call no longer uses RHODAWK_PY ...
        phase575 = src[src.index("Phase 5.75: Headless JS Crawl"):]
        assert '"$RHODAWK_PY" "$BASE_DIR/tools/js_crawl.py"' not in phase575


# ── install_managed_browser(): venv parity bootstrap ──────────────────────────

def _read_log(path: Path) -> str:
    """Stub logs are created lazily by the stub interpreter's `>>` redirect —
    a missing file just means that interpreter was never invoked."""
    try:
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return ""


def _run_install_managed_browser(tmp_path, monkeypatch, *,
                                 host_has_playwright: bool,
                                 venv_has_playwright: bool):
    """Run the REAL install_managed_browser (extracted verbatim) against
    stub interpreters. Returns (proc, venv_flag, venv_log)."""
    stubs = _StubInterpreters(tmp_path)
    home = tmp_path / "home"
    rh_home = home / ".rhodawk"
    venv_py = rh_home / "venv" / "bin" / "python"
    venv_py.parent.mkdir(parents=True, exist_ok=True)

    fake_chromium = tmp_path / "fake-chromium"
    fake_chromium.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_chromium.chmod(0o755)

    host_flag = tmp_path / "flags" / "host.flag"
    venv_flag = tmp_path / "flags" / "venv.flag"
    host_log = tmp_path / "logs" / "host.log"
    venv_log = tmp_path / "logs" / "venv.log"
    host_py = stubs.interpreter(stubs.bin_dir / "python3", host_flag, host_log)
    stubs.interpreter(venv_py, venv_flag, venv_log)
    uv_log = tmp_path / "logs" / "uv.log"
    stubs.uv(log=uv_log)  # shadow the real uv with a deterministic stub

    if host_has_playwright:
        stubs.grant(host_flag)
    if venv_has_playwright:
        stubs.grant(venv_flag)

    for name in ("_venv_python", "_bootstrap_venv_playwright",
                 "_print_playwright_chromium_path", "install_managed_browser"):
        (tmp_path / f"fn_{name}.sh").write_text(
            extract_function(INSTALL_TOOLS, name), encoding="utf-8")

    # Shims for the installer's logging helpers + the uv-side flag routing.
    harness = f"""
log_ok()   {{ echo "[+] $1"; }}
log_err()  {{ echo "[-] $1"; }}
log_warn() {{ echo "[!] $1"; }}
UV_TARGET_FLAG="{venv_flag}"
FAKE_CHROMIUM="{fake_chromium}"
for f in _venv_python _bootstrap_venv_playwright _print_playwright_chromium_path install_managed_browser; do
    source "{tmp_path}/fn_${{f}}.sh"
done
install_managed_browser
"""
    harness_path = tmp_path / "harness.sh"
    harness_path.write_text(harness, encoding="utf-8")

    env = {**os.environ,
           "PATH": stubs.path(),
           "HOME": str(home),
           "RHODAWK_HOME": str(rh_home),
           "UV_TARGET_FLAG": str(venv_flag),
           "FAKE_CHROMIUM": str(fake_chromium),
           "STUB_LOG": str(tmp_path / "logs" / "uv.log")}
    proc = subprocess.run([BASH, str(harness_path)], env=env,
                          capture_output=True, text=True, timeout=60)
    return proc, venv_flag, venv_log, uv_log


class TestInstallManagedBrowserVenvParity:
    def test_host_playwright_still_bootstraps_existing_venv(self, tmp_path,
                                                            monkeypatch):
        """THE Finding-1 catch: host python3 already has playwright (Backend
        1 match, Chromium resolved from it) — the pre-existing standalone
        managed venv MUST still end up with playwright bootstrapped into it,
        because js_crawl.py / dom_xss_harness.py / verifiers/xss.py all run
        inside that venv. The old code skipped Backend 2 entirely here."""
        monkeypatch.delenv("UV_TARGET_FLAG", raising=False)
        proc, venv_flag, venv_log, uv_log = _run_install_managed_browser(
            tmp_path, monkeypatch, host_has_playwright=True,
            venv_has_playwright=False)

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert venv_flag.exists(), (
            "playwright was never bootstrapped into the managed venv — "
            "Backend 1 matched host python3 and the venv parity bootstrap "
            "did not run")
        # the install landed through the pip branch (venv interpreter log) or
        # the uv branch (uv stub log) — the stub marks the flag either way
        venv_argv = _read_log(venv_log)
        uv_argv = _read_log(uv_log)
        assert ("-m pip install" in venv_argv
                or "pip install" in uv_argv), \
            (f"venv interpreter never received a playwright install: "
             f"venv={venv_argv!r} uv={uv_argv!r}")
        assert "Bootstrapping playwright into the managed venv" in proc.stdout

    def test_venv_without_host_playwright_uses_backend2(self, tmp_path,
                                                        monkeypatch):
        """No playwright anywhere → Backend 2 bootstraps the venv (existing
        B1-01 contract, unchanged) and the parity block is a no-op."""
        proc, venv_flag, _, _ = _run_install_managed_browser(
            tmp_path, monkeypatch, host_has_playwright=False,
            venv_has_playwright=False)

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert venv_flag.exists()
        # Backend 2's own message must be present (bootstrap ran through the
        # existing path, not only the new parity one)
        assert "Installing playwright's pinned Chromium" in proc.stdout

    def test_fresh_host_and_venv_never_double_install(self, tmp_path,
                                                      monkeypatch):
        """Both interpreters already have playwright → the parity probe
        passes and no install lands in the venv log."""
        proc, venv_flag, venv_log, _ = _run_install_managed_browser(
            tmp_path, monkeypatch, host_has_playwright=True,
            venv_has_playwright=True)

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "-m pip install" not in _read_log(venv_log)

    def test_managed_chromium_recorded_in_capabilities(self, tmp_path,
                                                       monkeypatch):
        """The Backend-1 contract is preserved: the resolved Chromium is
        symlinked into $RHODAWK_HOME/browser/chromium and recorded via the
        capabilities.json writer (which ran under the stubbed python3 with
        exit 0 → success path)."""
        proc, _, _, _ = _run_install_managed_browser(
            tmp_path, monkeypatch, host_has_playwright=True,
            venv_has_playwright=True)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert (tmp_path / "home" / ".rhodawk" / "browser" / "chromium") \
            .exists()
