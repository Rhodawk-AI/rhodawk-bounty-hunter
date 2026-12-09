"""CLI helpers: rhodawk mcp serve | doctor | tools."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
try:
    from rhodawk._compat import get_env, ensure_home_migrated
except ImportError:  # flat / script execution — resolve package dir
    import os as _compat_os, sys as _compat_sys
    _compat_dir = _compat_os.path.abspath(__file__)
    for _ in range(3):
        _compat_dir = _compat_os.path.dirname(_compat_dir)
    if _compat_dir not in _compat_sys.path:
        _compat_sys.path.insert(0, _compat_dir)
    from _compat import get_env, ensure_home_migrated

_DIR = Path(__file__).resolve().parent
# B-2: _DIR.parents[1] is the rhodawk/ PACKAGE dir (needed for the flat
# `tools.*` imports below and for listing sibling integrations under
# <pkg>/mcp/), while the actual repository root is parents[2] — doctor used
# to print the package dir labeled as "repo:".
_PKG_DIR = _DIR.parents[1]
_REPO = _DIR.parents[2]


def cmd_tools() -> int:
    sys.path.insert(0, str(_DIR))
    from policy.tool_meta import list_tool_catalog

    rows = list_tool_catalog()
    print(f"{'TOOL':<28} {'SCOPE':<6} {'APPROVAL':<10} {'ACTIVE':<7} {'RO'}")
    print("-" * 70)
    for r in rows:
        print(
            f"{r['tool']:<28} "
            f"{'yes' if r['requires_scope'] else 'no':<6} "
            f"{r['approval_level']:<10} "
            f"{'yes' if r['active_testing'] else 'no':<7} "
            f"{'yes' if r['read_only'] else 'no'}"
        )
    return 0


def cmd_doctor() -> int:
    print("RhodawkAI Bounty Hunter MCP doctor")
    print(f"repo: {_REPO}")
    # v2.3.4 QA (Issue 2): '[mcp,proxy]' combined in ONE environment resolves
    # ONLY on Python >= 3.12 (mitmproxy 11.x pins h11<=0.14 while mcp>=2.2.0
    # requires h11>=0.16 — pipx fails with resolution-too-deep and uv
    # silently downgrades the package to 2.0.8). Surface it here so an
    # operator on an older interpreter sees the remedy, not a resolver traceback.
    if sys.version_info < (3, 12):
        print("[!] Python < 3.12 detected: installing '[mcp,proxy]' together in "
              "ONE environment requires Python >= 3.12 (mitmproxy 11.x pins "
              "h11<=0.14 while mcp>=2.2.0 requires h11>=0.16 — pipx fails with "
              "resolution-too-deep and uv silently downgrades to 2.0.8). Use "
              "'pipx install --python python3.12 ...' or keep [mcp] and "
              "[proxy] in separate venvs.")
    if str(_REPO) not in sys.path:
        sys.path.insert(0, str(_REPO))
    if str(_PKG_DIR) not in sys.path:
        sys.path.insert(0, str(_PKG_DIR))
    ok = True

    # SDK
    try:
        from mcp.server.mcpserver import MCPServer  # noqa: F401
        print("[+] mcp SDK (MCPServer) import OK")
    except Exception as exc:
        print(f"[!] mcp SDK missing: {exc}")
        print("    pip install 'mcp>=2.2.0'")
        ok = False

    # server file
    server = _DIR / "server.py"
    print(f"[+] server: {server}" if server.exists() else "[!] server.py missing")
    ok = ok and server.exists()

    # core deps
    for mod in ("tools.scope_checker", "tools.lead_board", "memory.audit_log"):
        try:
            __import__(mod)
            print(f"[+] {mod}")
        except Exception as e:
            print(f"[!] {mod}: {e}")
            ok = False

    # memory / config — resolve through the same root adapters.py reads and
    # writes (explicit RHODAWK_MEMORY_DIR wins, else the data home +
    # /hunt-memory). The old CWD-relative "hunt-memory" default reported a
    # path no runtime ever populated (v2.0.4).
    if str(_DIR) not in sys.path:
        sys.path.insert(0, str(_DIR))
    try:
        from adapters import _memory_root  # flat/script execution
        mem = _memory_root()
    except ImportError:  # pragma: no cover — mirror of adapters._memory_root
        _env = get_env("RHODAWK_MEMORY_DIR")
        _home = get_env("RHODAWK_HOME")
        _base = Path(_home).expanduser() if _home else Path.home() / ".rhodawk"
        mem = Path(_env).expanduser() if _env else _base / "hunt-memory"
    print(f"[*] RHODAWK_MEMORY_DIR={mem} exists={mem.exists()}")
    # v2.1.4 Bug #19: provider config honors $RHODAWK_HOME like every other
    # runtime write (parity with engine.CONFIG / brain._load_saved_config).
    _cfg_home = get_env("RHODAWK_HOME")
    _cfg_base = Path(_cfg_home).expanduser() if _cfg_home else Path.home() / ".rhodawk"
    cfg = _cfg_base / "config.json"
    print(f"[*] provider config {cfg} exists={cfg.exists()}")

    # sibling integrations
    for name in ("burp-mcp-client", "caido-mcp-client", "hackerone-mcp"):
        p = _PKG_DIR / "mcp" / name
        print(f"[*] sibling {name}: {'ok' if p.exists() else 'missing'}")

    print("[+] approve env RHODAWK_MCP_APPROVE=" + os.environ.get("RHODAWK_MCP_APPROVE", "(unset)"))
    print("OK" if ok else "ISSUES FOUND")
    return 0 if ok else 1


def cmd_serve() -> int:
    server = _DIR / "server.py"
    # Re-exec as the server module for clean stdio
    os.execv(sys.executable, [sys.executable, str(server)])
    return 0  # pragma: no cover


def main(argv: list[str] | None = None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] in {"-h", "--help", "help"}:
        print("Usage: rhodawk mcp [serve|doctor|tools]")
        return 0
    cmd = argv[0]
    if cmd == "serve":
        return cmd_serve()
    if cmd == "doctor":
        return cmd_doctor()
    if cmd == "tools":
        return cmd_tools()
    print(f"Unknown mcp subcommand: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
