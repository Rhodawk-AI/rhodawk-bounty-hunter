"""MCP self-authorization transparency (DD follow-up).

rhodawk_run_rtw_capability lets the MCP CALLER supply scope_domains
(server.py POLICY.set_scope(scope_domains or [target])) — the server
trusts the caller's scope declaration. Behavior is unchanged by design,
but the caller-supplied scope must be (a) documented and (b) logged to
the audit log.
"""

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_DIR = REPO_ROOT / "rhodawk" / "mcp" / "rhodawk-mcp"


def _load_server():
    for p in (str(REPO_ROOT), str(MCP_DIR)):
        if p not in sys.path:
            sys.path.insert(0, p)
    # unique module name: other MCP tests import a *different* server.py
    # (hackerone-mcp) under the plain "server" name — never reuse that cache
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "rhodawk_mcp_server", MCP_DIR / "server.py")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except SystemExit as exc:
        # server.py exits with its own guarded error when the installed
        # `mcp` SDK predates the MCPServer API (repo pins mcp>=2.2.0). That
        # is purely an upstream SDK-version mismatch, not a bug in the code
        # under test — skip (same pattern as tests/test_mcp_rtw.py) instead
        # of failing. The audited function is a pure audit-log writer.
        pytest.skip(f"mcp MCPServer API unavailable in this environment: {exc}")
    return mod


def test_docs_mcp_documents_caller_supplied_scope():
    docs = (REPO_ROOT / "docs" / "mcp.md").read_text()
    assert "scope_domains" in docs
    assert "caller" in docs.lower()
    assert "self-author" in docs.lower() or "trusts the caller" in docs.lower()


def test_caller_supplied_scope_logged_to_audit(tmp_path, monkeypatch):
    server = _load_server()
    audit = tmp_path / "hunt-memory" / "audit.jsonl"
    monkeypatch.setenv("RHODAWK_AUDIT_FILE", str(audit))
    server._audit_caller_scope(
        "rhodawk_run_rtw_capability", "CAP_DNS_PERMUT",
        "target.goodscope.example", ["*.goodscope.example"])
    entry = json.loads(audit.read_text().splitlines()[-1])
    assert entry["caller_scope_domains"] == ["*.goodscope.example"]
    assert entry["capability_id"] == "CAP_DNS_PERMUT"
    assert "rhodawk_run_rtw_capability" in entry["error"]


def test_audit_failure_never_raises(tmp_path, monkeypatch):
    server = _load_server()
    monkeypatch.setenv("RHODAWK_AUDIT_FILE",
                       str(tmp_path / "nope" / "dir" / "audit.jsonl"))
    # parent dir does not exist and cannot be created (file in the way)
    blocker = tmp_path / "nope"
    blocker.write_text("not a dir")
    server._audit_caller_scope("t", "CAP_X", "x.example", ["*.x.example"])


# ── B-2 (v2.3.3 QA): the audit moved into the shared scope-resolution path ───

ACTIVE_TOOLS = ("rhodawk_recon", "rhodawk_hunt", "rhodawk_hunt_class",
                "rhodawk_research", "rhodawk_run_rtw_capability")


@pytest.mark.parametrize("tool", ACTIVE_TOOLS)
def test_caller_supplied_scope_audited_for_every_active_tool(
        tmp_path, monkeypatch, tool):
    """B-2: `_resolve_scope` — the shared scope-resolution path — writes the
    caller-supplied-scope audit row for ALL 5 active tools. Previously only
    rhodawk_run_rtw_capability audited the declaration and the other four
    ran self-authorized with zero audit trail."""
    server = _load_server()
    audit = tmp_path / "hunt-memory" / "audit.jsonl"
    monkeypatch.setenv("RHODAWK_AUDIT_FILE", str(audit))
    domains, source, denied = server._resolve_scope(
        ["*.goodscope.example"], None,
        tool=tool,
        capability_id=("CAP_DNS_PERMUT"
                       if tool == "rhodawk_run_rtw_capability" else ""),
        target="target.goodscope.example",
        audit_caller_scope=True)
    assert denied is None
    assert source == "domains"
    entry = json.loads(audit.read_text().splitlines()[-1])
    assert entry["caller_scope_domains"] == ["*.goodscope.example"]
    assert tool in entry["error"]
    assert entry["scope_check"] == "caller-supplied-scope"


def test_caller_scope_audit_disabled_by_default(tmp_path, monkeypatch):
    """Read-only / un-flagged scope resolution (the default) writes NO audit
    row — the audit is strictly opt-in per active tool."""
    server = _load_server()
    audit = tmp_path / "hunt-memory" / "audit.jsonl"
    monkeypatch.setenv("RHODAWK_AUDIT_FILE", str(audit))
    domains, source, denied = server._resolve_scope(
        ["*.goodscope.example"], None)
    assert denied is None
    assert source == "domains"
    assert not audit.exists()


def test_manifest_scope_never_audited_as_caller_supplied(tmp_path,
                                                         monkeypatch):
    """Manifest scope is authorized from the SHA-256-verified artifact, not
    caller self-authorization — no caller-supplied-scope audit row."""
    server = _load_server()
    sys.path.insert(0, str(REPO_ROOT / "rhodawk"))
    from contracts.scope import CompiledScopeManifest
    manifest_path = tmp_path / "compiled_scope.json"
    CompiledScopeManifest(
        program_handle="mcp-audit-test",
        program_name="MCP audit test",
        allow_patterns=["*.goodscope.example"],
        exclude_patterns=[],
        mandatory_headers={},
        max_rps=10.0,
    ).save(manifest_path)
    audit = tmp_path / "hunt-memory" / "audit.jsonl"
    monkeypatch.setenv("RHODAWK_AUDIT_FILE", str(audit))
    domains, source, denied = server._resolve_scope(
        None, str(manifest_path), tool="rhodawk_hunt",
        target="target.goodscope.example", audit_caller_scope=True)
    assert denied is None
    assert source == "manifest"
    assert not audit.exists()
