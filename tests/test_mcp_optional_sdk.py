"""BUG-1 (v2.3.4 QA batch 1) regression tests — optional `mcp` SDK hygiene.

QA symptom: `pip install -e ".[test]"` (WITHOUT the optional `[mcp]` extra)
followed by a bare `pytest` aborted COLLECTION for the entire suite with
`INTERNALERROR` (`SystemExit: 2`), because
tests/test_agent_mcp_proxy_batch5_7.py eagerly executed
rhodawk/mcp/rhodawk-mcp/server.py at module import time
(`mcp_server = _load_mcp_server()`), and server.py raises `SystemExit(2)`
when `mcp.server.mcpserver` is missing. A second sibling of the same
pattern (tests/test_recon_and_mcp_hardening.py) did not crash collection
but ERROR-ed 16 tests at fixture setup time without the SDK.

Contract fixed here (nothing about SHA-256 manifests / fail-closed gates /
enclave containment changes — only SDK-availability plumbing):

1. Importing the batch5/7 test module with the SDK absent must not raise
   SystemExit — `_load_mcp_server()` catches (ImportError, SystemExit),
   cleans up sys.modules and returns None.
2. The MCP-dependent test class carries a module-level
   `skipif(mcp_server is None)` mark so only MCP tests skip.
3. requirements.txt mirrors pyproject [project].dependencies (mcp stays out
   of core runtime deps — BUG-001), and requirements-dev.txt keeps `mcp` so
   CI still RUNS the MCP suites instead of silently skipping everything.
"""

import importlib.util
import re
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
B57_PATH = REPO_ROOT / "tests" / "test_agent_mcp_proxy_batch5_7.py"
MCP_SERVER_PATH = REPO_ROOT / "rhodawk" / "mcp" / "rhodawk-mcp" / "server.py"


def _block_mcp_sdk(monkeypatch):
    """Make `import mcp` raise ImportError, as on an install without the
    optional extra (same trick tests/test_install_ux.py uses)."""
    for name in ("mcp", "mcp.server", "mcp.server.mcpserver", "mcp.types"):
        monkeypatch.setitem(sys.modules, name, None)


def _fresh_exec_b57(monkeypatch):
    """Execute tests/test_agent_mcp_proxy_batch5_7.py from scratch under a
    unique module name with the SDK blocked — this is exactly what pytest
    collection does to every test module, and what used to SystemExit(2)."""
    # Hide any already-loaded rhodawk-mcp server copies so the loader takes
    # the exec path instead of the sys.modules fast path, then restore them.
    hidden = ("server", "rhodawk_mcp_server_b57", "rhodawk_mcp_server",
              "rhodawk_mcp_server_c3")
    saved = {n: sys.modules.pop(n, None) for n in hidden}
    _block_mcp_sdk(monkeypatch)
    spec = importlib.util.spec_from_file_location(
        "test_agent_mcp_proxy_b57_nosdk", B57_PATH)
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "test_agent_mcp_proxy_b57_nosdk", mod)
    spec.loader.exec_module(mod)  # must NOT raise SystemExit
    return mod


class TestCollectionSurvivesMissingMcpSdk:
    def test_b57_module_imports_without_sdk_no_systemexit(self, monkeypatch):
        """THE BUG-1 symptom: fresh import of the batch5/7 test module with
        the SDK absent must not SystemExit(2) and must yield mcp_server=None."""
        mod = _fresh_exec_b57(monkeypatch)
        assert mod.mcp_server is None
        # the non-MCP (agent/proxy) tests must all still be present
        for cls_name in ("TestB601BumpValidation", "TestB602DomainExcludePreflight",
                         "TestB604ResumeAndListModels",
                         "TestB501ChaosEnclaveHostGuard"):
            assert hasattr(mod, cls_name), cls_name

    def test_b57_loader_cleans_sys_modules_on_failure(self, monkeypatch):
        """A failed load must not leave the half-initialized server module
        behind in sys.modules (that would poison later loaders)."""
        _fresh_exec_b57(monkeypatch)
        assert "rhodawk_mcp_server_b57" not in sys.modules

    def test_b701_class_has_sdk_skipif_mark(self, monkeypatch):
        """Only the MCP-dependent class skips; the mark must exist even when
        the SDK IS present (the mark is static, the condition is dynamic)."""
        mod = _fresh_exec_b57(monkeypatch)
        marks = getattr(mod.TestB701McpExcludePatterns, "pytestmark", [])
        assert any(getattr(m, "name", None) == "skipif" for m in marks), \
            "TestB701McpExcludePatterns must carry skipif(mcp_server is None)"

    def test_sibling_hardening_fixture_skips_without_sdk(self, monkeypatch):
        """Sibling pattern (BUG-1 audit): tests/test_recon_and_mcp_hardening.py
        must SKIP — not ERROR — when the SDK is absent."""
        hardening = REPO_ROOT / "tests" / "test_recon_and_mcp_hardening.py"
        for name in ("rhodawk_mcp_server_c3", "rhodawk_mcp_server", "server"):
            monkeypatch.delitem(sys.modules, name, raising=False)
        _block_mcp_sdk(monkeypatch)
        spec = importlib.util.spec_from_file_location(
            "test_recon_hardening_nosdk_probe", hardening)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with pytest.raises(pytest.skip.Exception):
            mod._load_mcp_server()

    def test_server_py_still_fails_closed_on_missing_sdk(self, monkeypatch,
                                                         capsys):
        """server.py's own contract is unchanged: without the SDK it prints
        an actionable install hint to stderr and exits 2 (fail-closed — a
        server that cannot load its policy SDK must never half-start)."""
        _block_mcp_sdk(monkeypatch)
        for name in ("rhodawk_mcp_server_b57", "rhodawk_mcp_server", "server"):
            monkeypatch.delitem(sys.modules, name, raising=False)
        spec = importlib.util.spec_from_file_location(
            "rhodawk_mcp_server_nosdk_probe", MCP_SERVER_PATH)
        mod = importlib.util.module_from_spec(spec)
        with pytest.raises(SystemExit) as excinfo:
            spec.loader.exec_module(mod)
        assert excinfo.value.code == 2
        err = capsys.readouterr().err
        assert "pip install 'mcp>=2.2.0'" in err

    def test_b2_plain_clone_probe_skips_without_sdk(self):
        """PR #50 CI follow-up: the B-2 subprocess version probe in
        tests/test_security_audit_hardening.py must guard itself with
        pytest.importorskip('mcp.server') — its child env is a deliberate
        allowlist, so a PYTHONPATH-exposed SDK used to be invisible to the
        subprocess and the test failed instead of skipping. The allowlist
        must stay (no wholesale os.environ pass-through: secrets), with
        PYTHONPATH as the one preserved path variable."""
        src = (REPO_ROOT / "tests" / "test_security_audit_hardening.py") \
            .read_text(encoding="utf-8")
        start = src.find("def test_b2_server_version_resolves_in_plain_clone")
        assert start != -1
        body = src[start:src.find("\ndef ", start + 1)]
        assert 'pytest.importorskip("mcp.server")' in body, \
            "b2 plain-clone probe lost its optional-SDK skip guard"
        assert 'env["PYTHONPATH"] = os.environ["PYTHONPATH"]' in body
        assert "env=os.environ" not in body, \
            "probe must not leak the full parent environment (secrets) into the child"


class TestDependencyDeclarationsConsistent:
    def test_requirements_txt_mirrors_pyproject_core_deps(self):
        """requirements.txt must mirror [project].dependencies exactly —
        the optional `mcp` extra must never leak back in as a hard runtime
        dependency (BUG-001 regression)."""
        pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r"^dependencies\s*=\s*\[(.*?)\]", pyproject,
                          re.S | re.M)
        assert match, "pyproject [project].dependencies not found"
        core = set(re.findall(r'"([^"]+)"', match.group(1)))
        assert core, "pyproject core dependencies parsed empty"
        req_lines = [
            ln.strip() for ln
            in (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
            .splitlines()
            if ln.strip() and not ln.strip().startswith(("#", "-"))
        ]
        assert set(req_lines) == core, \
            f"requirements.txt {sorted(req_lines)} != pyproject core {sorted(core)}"

    def test_mcp_stays_out_of_runtime_requirements(self):
        def _req_lines(path):
            return [ln.strip() for ln
                    in path.read_text(encoding="utf-8").splitlines()
                    if ln.strip() and not ln.strip().startswith(("#", "-"))]
        runtime = _req_lines(REPO_ROOT / "requirements.txt")
        dev = (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        assert not any(ln.startswith("mcp") for ln in runtime), \
            "mcp is an OPTIONAL extra (BUG-001) — must not be a runtime dep"
        assert re.search(r"^mcp>=", dev, re.M), \
            "requirements-dev.txt must keep mcp so CI RUNS the MCP suites"

    def test_sdk_present_yields_loaded_server_module(self):
        """Happy path: with the SDK importable, the loader returns the
        executed server module (skipped automatically on installs without
        the optional extra)."""
        pytest.importorskip("mcp.server.mcpserver")
        spec = importlib.util.spec_from_file_location(
            "test_agent_mcp_proxy_batch5_7_sdkprobe", B57_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.mcp_server is not None
        assert hasattr(mod.mcp_server, "rhodawk_scope_check")
