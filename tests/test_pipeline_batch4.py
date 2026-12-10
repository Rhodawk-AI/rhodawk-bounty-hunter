"""QA Batch 4 (Ubuntu 24.04 hunting-pipeline bugs) regression tests.

Covers B4-01..B4-06 as reported by independent QA (`rhodawk-qa-b1`):

- B4-01  install_tools.sh never installed `anew` (or `regulator`) while
         --rtw-deps skipped them as "Rhodawk-side", so delegated reconFTW
         capabilities hard-failed at runtime (`axiom.sh: line 103: anew:
         command not found`) despite doctor reporting them ready.
- B4-02  Phase 5.75 (js_crawl.py) invoked bare system `python3`, which has
         no `playwright` on managed-venv standalone installs — the headless
         JS crawl always skipped even when Managed Chromium was [PASS].
- B4-03  `scope-compile` pattern mode silently ignored --h1scope-csv/
         --huntdeck-db/--bbscope-cache (exit 0, exclusions dropped, missing
         files never validated) although the reconcile-hint error told
         operators to use exactly that combination.
- B4-04  `rhodawk validate < /dev/null` ran the 7-Question Gate (and logged
         a verdict row) on an EMPTY finding instead of failing fast.
- B4-05  `rhodawk report --findings-dir <missing>` made an LLM attempt and
         then blamed "findings directory has data"; an unavailable provider
         was reported as an empty-findings problem (cmd_chain validated
         nothing either).
- B4-06  The recon "Next:" block printed relative ./tools/... commands that
         fail outside the repo root, and the offline-LLM hint pointed at
         the undocumented "Set BRAIN_PROVIDER" instead of `rhodawk setup`.

Scope/integrity contracts preserved: exit 3 on out-of-scope/tampered
manifests, exit 1 on unverified validate without --allow-unverified.
"""

import argparse
import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

engine = importlib.import_module("engine")
brain = importlib.import_module("brain")

RECON_ENGINE = REPO / "rhodawk" / "tools" / "recon_engine.sh"
INSTALL_TOOLS = REPO / "install_tools.sh"


class _DeadOllamaClient:
    def __init__(self, host=""):
        self.host = host

    def list(self):
        raise OSError("[Errno 111] Connection refused")


def _patch_dead_ollama(monkeypatch):
    monkeypatch.setattr(
        brain, "_ollama_lib",
        type("_StubOllamaModule", (), {"Client": _DeadOllamaClient}))
    monkeypatch.setattr(brain, "OLLAMA_HOST", "http://127.0.0.1:1")


def _clear_provider_keys(monkeypatch):
    # Pin (not delete) the propagated vars — engine._get_client writes them
    # into os.environ; monkeypatch only restores keys it SET.
    monkeypatch.setenv("BRAIN_PROVIDER", "")
    monkeypatch.setenv("BRAIN_MODEL", "")
    for env in set(brain.LLMClient.PROVIDER_KEY_ENV.values()):
        monkeypatch.delenv(env, raising=False)


def _forbid_brain(monkeypatch):
    """Any LLM attempt after these validations is a regression."""
    monkeypatch.setattr(
        engine, "_get_brain",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("LLM brain must not be constructed here")))
    monkeypatch.setattr(
        engine, "_get_client",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("LLM client must not be constructed here")))


# ── B4-01: anew / regulator installation gap ─────────────────────────────────

class TestB401AnewRegulator:
    def test_install_tools_installs_and_verifies_anew(self):
        src = INSTALL_TOOLS.read_text(encoding="utf-8")
        assert "go install github.com/tomnomnom/anew@latest" in src
        assert ("ALL_TOOLS=(subfinder httpx nuclei ffuf nmap amass gau "
                "dalfox subjack dnsx anew h1scope)") in src
        # regulator check (B4-01): NOT a PATH tool — reconFTW git-clones
        # crampet/regulator (Python repo tool) and runs it from the cloned
        # dir; it must NOT take a go-install entry
        assert "github.com/cramppet/regulator" not in src

    def test_rtw_deps_installs_anew_when_missing(self, monkeypatch, tmp_path,
                                                 capsys):
        """THE B4-01 mechanism: --rtw-deps used to print "[*] anew:
        Rhodawk-side tool — handled by install_tools.sh (skipped here)"
        while install_tools.sh never installed it. Now anew takes the
        go-install path like every other reconFTW-side binary."""
        sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
        try:
            import capability_registry as reg
        finally:
            sys.path.pop(0)
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        monkeypatch.setattr(reg, "which_tool", lambda tool: None)
        # go IS present on this simulated box; every probe fails
        monkeypatch.setattr(reg.shutil, "which", lambda name: "/usr/bin/go")
        installed = []

        def _fake_run(cmd, **kwargs):
            installed.append(" ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(reg.subprocess, "run", _fake_run)
        rc = reg.install_capability("CAP_FAVICON")
        assert rc == 0
        out = capsys.readouterr().out
        assert any("tomnomnom/anew" in c for c in installed)
        assert "anew: Rhodawk-side tool — handled by install_tools.sh" not in out
        # every capability's required tools still get installed
        assert any("favirecon" in c for c in installed)

    def test_registry_lists_anew_as_rtw_side_not_regulator(self):
        """anew is a go-installable reconFTW-side binary; regulator is a
        git-cloned PYTHON repo tool (crampet/regulator, no go.mod/setup.py)
        that reconFTW invokes from its cloned directory — it must NOT take
        a go-install entry (verified live: tomnomnom/regulator does not
        exist and crampet/regulator contains no Go packages)."""
        sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
        try:
            import capability_registry as reg
        finally:
            sys.path.pop(0)
        assert "anew" in reg.RTW_TOOL_MODULES
        assert "tomnomnom/anew" in reg.RTW_TOOL_MODULES["anew"]
        assert "regulator" not in reg.RTW_TOOL_MODULES
        # regulator stays an optional tool of CAP_DNS_PERMUT (repo tool)
        spec = reg.CAPABILITIES["CAP_DNS_PERMUT"]
        assert "regulator" in spec.optional_tools
        assert "regulator" not in spec.required_tools


# ── B4-02: Phase 5.75 managed-venv python ────────────────────────────────────

class _FakeCompleted:
    def __init__(self):
        self.stdout = ""
        self.stderr = ""
        self.returncode = 0


class TestB402JsCrawlInterpreter:
    def test_recon_engine_prefers_rhodawk_python(self, tmp_path):
        """Extract the interpreter resolver from recon_engine.sh and check
        the preference chain: $RHODAWK_PYTHON -> managed venv -> python3."""
        src = RECON_ENGINE.read_text(encoding="utf-8")
        start = src.index("RHODAWK_PY=\"${RHODAWK_PYTHON:-}\"")
        end = src.index("\nfi\n", start) + len("\nfi\n")
        block = src[start:end]

        venv_bin = tmp_path / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        (venv_bin / "python").write_text("#!/bin/sh\nexit 0\n")
        (venv_bin / "python").chmod(0o755)

        # 1. explicit env wins (must be executable — the resolver checks -x)
        custom_py = tmp_path / "custom-py"
        custom_py.write_text("#!/bin/sh\nexit 0\n")
        custom_py.chmod(0o755)
        script = (f"RHODAWK_PYTHON={custom_py}\n"
                  f"RHODAWK_HOME={tmp_path / 'rh'}\nHOME={tmp_path}\n"
                  f"{block}\necho \"PY=$RHODAWK_PY\"")
        out = subprocess.run(["bash", "-c", script], capture_output=True,
                             text=True, timeout=30)
        assert out.returncode == 0, out.stderr
        assert f"PY={custom_py}" in out.stdout

        # 2. managed venv python next (RHODAWK_PYTHON unset/not executable) —
        # the resolver looks at $RHODAWK_HOME/venv/bin/python
        script = (f"unset RHODAWK_PYTHON\nRHODAWK_HOME={tmp_path}\n"
                  f"HOME={tmp_path}\n{block}\necho \"PY=$RHODAWK_PY\"")
        out = subprocess.run(["bash", "-c", script], capture_output=True,
                             text=True, timeout=30)
        assert f"PY={venv_bin}/python" in out.stdout

        # 3. python3 fallback
        script = (f"unset RHODAWK_PYTHON\nRHODAWK_HOME={tmp_path / 'no-venv'}\n"
                  f"HOME={tmp_path}\n{block}\necho \"PY=$RHODAWK_PY\"")
        out = subprocess.run(["bash", "-c", script], capture_output=True,
                             text=True, timeout=30)
        assert "PY=python3" in out.stdout

    def test_js_crawl_no_longer_runs_under_bare_python3(self):
        src = RECON_ENGINE.read_text(encoding="utf-8")
        assert 'python3 "$BASE_DIR/tools/js_crawl.py"' not in src
        # QA batch 8 Finding 1: B4-02's "run under RHODAWK_PY" is refined —
        # Phase 5.75 now binds js_crawl.py to $_js_py, the first interpreter
        # (RHODAWK_PYTHON → managed venv → python3) that can actually import
        # playwright, so it can never degrade to a playwright-less
        # interpreter. A bare hardcoded python3 call is still forbidden.
        assert '"$_js_py" "$BASE_DIR/tools/js_crawl.py"' in src
        # the other tool subprocesses share the interpreter
        assert 'python3 "$RTW_ADAPTER"' not in src
        assert 'python3 "$BASE_DIR/tools/scope_checker.py"' not in src

    def test_engine_exports_rhodawk_python_to_recon_children(self):
        src = (REPO / "rhodawk" / "engine.py").read_text(encoding="utf-8")
        assert src.count('child_env["RHODAWK_PYTHON"] = sys.executable') == 2


# ── B4-03: scope-compile pattern-mode reconciliation ─────────────────────────

def _scope_args(tmp_path, extra=None):
    base = dict(handle="", handle_override="", patterns=["*.csvlab.local"],
                exclude=[], output=str(tmp_path / "out.json"),
                h1scope_csv=None, huntdeck_db=None, bbscope_cache=None)
    base.update(extra or {})
    return argparse.Namespace(**base)


class TestB403ScopeCompileReconciliation:
    def _compile(self, monkeypatch, tmp_path, extra=None):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        args = _scope_args(tmp_path, extra)
        engine.cmd_scope_compile(args)
        return json.loads((tmp_path / "out.json").read_text(
            encoding="utf-8"))

    @pytest.mark.parametrize("flag,attr", [
        ("--h1scope-csv", "h1scope_csv"),
        ("--huntdeck-db", "huntdeck_db"),
        ("--bbscope-cache", "bbscope_cache"),
    ])
    def test_missing_reconciliation_file_fails_closed_exit2(
            self, monkeypatch, tmp_path, capsys, flag, attr):
        """THE B4-03 symptom: --domain + --h1scope-csv /tmp/does_not_exist
        used to exit 0 with `sources: cli-patterns`, ignoring the flag
        entirely. Now: clear error, exit 2, no manifest written."""
        missing = tmp_path / "does_not_exist_999"
        with pytest.raises(SystemExit) as ei:
            self._compile(monkeypatch, tmp_path,
                          {attr: str(missing)})
        assert ei.value.code == 2
        captured = capsys.readouterr()
        assert f"{flag} file not found or unreadable" in captured.out + captured.err
        assert not (tmp_path / "out.json").exists()

    def test_csv_reconciliation_applied_in_pattern_mode(self, monkeypatch,
                                                        tmp_path):
        """A valid CSV with an excluded asset must reach the sealed manifest
        (sources + exclude patterns + allowlist intersection)."""
        csv_path = tmp_path / "h1scope.csv"
        csv_path.write_text(
            "asset_identifier,eligible_for_submission\n"
            "*.csvlab.local,yes\n"
            "oos.csvlab.local,no\n",
            encoding="utf-8")
        manifest = self._compile(monkeypatch, tmp_path,
                                 {"h1scope_csv": str(csv_path)})
        assert any(s.startswith("h1scope-csv:") for s in manifest["sources"])
        assert "oos.csvlab.local" in manifest["exclude_patterns"]

    def test_handle_mode_also_validates_missing_file(self, monkeypatch,
                                                     tmp_path, capsys):
        """B4-03 fix 1 covers BOTH modes — handle mode validated nothing
        either (generic compile failure after the network fetch)."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        args = _scope_args(tmp_path, {})
        args = argparse.Namespace(
            handle="test", handle_override="", patterns=[], exclude=[],
            output=str(tmp_path / "out.json"),
            h1scope_csv=str(tmp_path / "nope.csv"), huntdeck_db=None,
            bbscope_cache=None)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_scope_compile(args)
        assert ei.value.code == 2
        captured = capsys.readouterr()
        assert "not found or unreadable" in captured.out + captured.err

    def test_empty_intersection_fails_closed(self, monkeypatch, tmp_path,
                                             capsys):
        """A reconciliation source that overlaps NOTHING must not seal an
        empty allowlist (fail-closed, mirroring the compile_and_save
        contract)."""
        csv_path = tmp_path / "foreign.csv"
        csv_path.write_text(
            "asset_identifier,eligible_for_submission\n"
            "other.example,yes\n",
            encoding="utf-8")
        with pytest.raises(SystemExit) as ei:
            self._compile(monkeypatch, tmp_path,
                          {"h1scope_csv": str(csv_path)})
        assert ei.value.code == 2
        captured = capsys.readouterr()
        assert "allowlist intersection dropped" in captured.out + captured.err


# ── B4-04: validate/triage empty input fail-fast ─────────────────────────────

class TestB404ValidateEmptyInput:
    def test_empty_stdin_exits_2_before_any_llm_or_history(
            self, monkeypatch, tmp_path, capsys):
        """`rhodawk validate < /dev/null` used to print "[*] Finding:" blank
        and proceed to the LLM. Now: exit 2, no brain, no history row."""
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        _forbid_brain(monkeypatch)

        class _EmptyStdin:
            def isatty(self):
                return False

            def read(self):
                return ""

        monkeypatch.setattr(engine.sys, "stdin", _EmptyStdin())
        with pytest.raises(SystemExit) as ei:
            engine.cmd_validate(argparse.Namespace(
                finding="", allow_unverified=False))
        assert ei.value.code == 2
        captured = capsys.readouterr()
        assert 'No finding provided — pass "<finding>" or pipe text via stdin' \
            in captured.out + captured.err
        assert not (tmp_path / "findings" / "validate_history.jsonl").exists()

    def test_whitespace_only_finding_rejected(self, monkeypatch, tmp_path):
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        _forbid_brain(monkeypatch)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_validate(argparse.Namespace(
                finding="   \n\t  ", allow_unverified=False))
        assert ei.value.code == 2

    def test_valid_finding_still_persists_to_documented_path(
            self, monkeypatch, tmp_path):
        """B4-04 part 2: the documented $RHODAWK_HOME/findings/
        validate_history.jsonl row is still written for a valid finding —
        including the --allow-unverified UNKNOWN verdict path."""
        findings_dir = tmp_path / "findings"
        monkeypatch.setattr(engine, "FINDINGS", findings_dir)

        class _OfflineBrain:
            enabled = False

            def triage_finding(self, _f):
                return "UNKNOWN", "no LLM provider available"

        monkeypatch.setattr(engine, "_get_brain", lambda: _OfflineBrain())
        # --allow-unverified: exit 0 on UNKNOWN, verdict row persisted first
        engine.cmd_validate(argparse.Namespace(
            finding="   XSS in search   ", allow_unverified=True))
        rows = [json.loads(line) for line in
                (findings_dir / "validate_history.jsonl").read_text(
                    encoding="utf-8").splitlines() if line.strip()]
        assert rows[-1]["decision"] == "UNKNOWN"
        assert rows[-1]["allow_unverified"] is True
        assert "XSS in search" in rows[-1]["finding_excerpt"]

    def test_triage_alias_shares_the_empty_guard(self, monkeypatch, tmp_path):
        _forbid_brain(monkeypatch)
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")

        class _EmptyStdin:
            def isatty(self):
                return False

            def read(self):
                return ""

        monkeypatch.setattr(engine.sys, "stdin", _EmptyStdin())
        with pytest.raises(SystemExit) as ei:
            engine.cmd_triage(argparse.Namespace(
                finding="", allow_unverified=False))
        assert ei.value.code == 2


# ── B4-05: report/chain findings-dir validation ──────────────────────────────

class _DisabledBrain:
    enabled = False

    def write_report(self, *_a, **_k):  # never reached
        return ""


class TestB405FindingsDirValidation:
    def test_report_missing_dir_exits_2_with_zero_llm_calls(
            self, monkeypatch, tmp_path, capsys):
        _forbid_brain(monkeypatch)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_report(argparse.Namespace(
                findings_dir=str(tmp_path / "no_such_dir_999")))
        assert ei.value.code == 2
        captured = capsys.readouterr()
        assert "Findings directory not found:" in captured.out + captured.err
        assert "no_such_dir_999" in captured.out + captured.err

    def test_report_populated_dir_offline_provider_gives_accurate_error(
            self, monkeypatch, tmp_path, capsys):
        """THE misleading-error symptom: findings present + provider off used
        to print "[!] No report output — ensure findings directory has
        data". Now: the same accurate line cmd_chain/cmd_chat print."""
        fdir = tmp_path / "findings"
        fdir.mkdir()
        (fdir / "finding_01.json").write_text('{"title": "x"}\n',
                                              encoding="utf-8")
        monkeypatch.setattr(engine, "_get_brain", lambda: _DisabledBrain())
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        with pytest.raises(SystemExit) as ei:
            engine.cmd_report(argparse.Namespace(findings_dir=str(fdir)))
        assert ei.value.code == 1
        captured = capsys.readouterr()
        assert "No AI provider available. Run: rhodawk setup" in \
            captured.out + captured.err
        assert "ensure findings directory has data" not in \
            captured.out + captured.err

    def test_report_empty_dir_exits_1_before_llm(self, monkeypatch, tmp_path,
                                                 capsys):
        fdir = tmp_path / "empty_findings"
        fdir.mkdir()
        _forbid_brain(monkeypatch)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_report(argparse.Namespace(findings_dir=str(fdir)))
        assert ei.value.code == 1
        assert "No findings found in" in capsys.readouterr().out

    def test_chain_missing_dir_exits_2(self, monkeypatch, tmp_path, capsys):
        _forbid_brain(monkeypatch)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_chain(argparse.Namespace(
                findings_dir=str(tmp_path / "no_such_dir_999"),
                finding=""))
        assert ei.value.code == 2
        assert "Findings directory not found:" in capsys.readouterr().out

    def test_chain_empty_dir_exits_1_before_llm(self, monkeypatch, tmp_path):
        fdir = tmp_path / "empty_chain"
        fdir.mkdir()
        _forbid_brain(monkeypatch)
        with pytest.raises(SystemExit) as ei:
            engine.cmd_chain(argparse.Namespace(findings_dir=str(fdir),
                                                finding=""))
        assert ei.value.code == 1

    def test_chain_populated_dir_still_builds(self, monkeypatch, tmp_path):
        """A valid dir + working brain must still take the chain path."""
        fdir = tmp_path / "findings"
        fdir.mkdir()
        (fdir / "finding_01.json").write_text('{"title": "x"}\n',
                                              encoding="utf-8")

        class _OkBrain:
            enabled = True
            calls = []

            def build_chains(self, d):
                _OkBrain.calls.append(d)
                return "chain transcript"

        ok_brain = _OkBrain()
        monkeypatch.setattr(engine, "_get_brain", lambda: ok_brain)
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        engine.cmd_chain(argparse.Namespace(findings_dir=str(fdir),
                                            finding=""))
        assert _OkBrain.calls == [str(fdir)]


# ── B4-06: absolute tool hints + rhodawk setup LLM hint ──────────────────────

class TestB406HintsAndPaths:
    def test_next_block_uses_absolute_paths(self):
        src = RECON_ENGINE.read_text(encoding="utf-8")
        assert "./tools/vuln_scanner.sh" not in src
        assert "./tools/takeover_scanner.sh" not in src
        assert "./tools/secrets_hunter.sh" not in src
        assert "$BASE_DIR/tools/vuln_scanner.sh" in src
        assert "$BASE_DIR/tools/takeover_scanner.sh" in src
        assert "$BASE_DIR/tools/secrets_hunter.sh" in src
        # BASE_DIR itself is cd-resolved to an absolute path
        assert 'BASE_DIR="$(cd "$(dirname "$0")/.." && pwd)"' in src

    def test_offline_llm_hint_names_rhodawk_setup(self):
        src = (REPO / "rhodawk" / "brain.py").read_text(encoding="utf-8")
        assert "Set BRAIN_PROVIDER and API key, or start Ollama." not in src
        assert "run: rhodawk setup" in src
        assert "rhodawk providers" in src
        # the override stays documented in the hint
        assert "BRAIN_PROVIDER" in src

    def test_offline_brain_prints_the_new_hint(self, monkeypatch, tmp_path,
                                               capsys):
        _patch_dead_ollama(monkeypatch)
        _clear_provider_keys(monkeypatch)
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rh"))
        client = brain.LLMClient(provider="ollama", quiet=True)
        assert client.available is False
        # Brain wraps the unavailable client and prints the actionable hint
        b = brain.Brain(provider="ollama")
        assert b.enabled is False
        err_out = capsys.readouterr().out + capsys.readouterr().err
        assert "run: rhodawk setup" in err_out
