#!/usr/bin/env python3
"""Launch the official AgentScope service as the local authorized lab target.

This is the replacement for the retired root-level demo app: a real,
pinned AgentScope service (``agentscope[service,storage-sql]==2.0.13``,
built on the official ``agentscope.app.create_app`` FastAPI factory with
SQLite storage, an in-memory message bus and a local workspace manager)
running as an authorized local practice target for scoped recon.

Contract (unit-tested in tests/test_agentscope_lab.py WITHOUT the SDK —
the pre-flight below is stdlib-only; the SDK imports are lazy in boot()):

* Loopback-only by design: the default and the only permitted non-container
  bind is ``127.0.0.1``. ``--host`` accepts loopback addresses only
  (``localhost`` is normalized to ``127.0.0.1``); anything else exits 2.
  Container images opt into a ``0.0.0.0`` bind via ``AGENTSCOPE_LAB_CONTAINER=1``
  (set inside the Dockerfile) — the loopback guarantee then comes from the
  host-side port mapping in docker-compose.yml (``127.0.0.1:3028:3028``).
* Port precedence: ``--port`` > ``AGENTSCOPE_PORT`` env > ``3028`` (default).
  Port ``8080`` is refused (exit 2): it collides with ``rhodawk proxy start``.
* ``EADDRINUSE`` is detected by a bind probe BEFORE the SDK loads and exits 3
  with a clean one-line message — no traceback, no half-started server.
* ``--help`` / ``--version`` / ``--print-bind`` work without the SDK installed.

Usage:
  ./lab/agentscope/start.sh                    # isolated venv + pinned SDK + launch
  python3 lab/agentscope/serve_lab.py --port 4028
  AGENTSCOPE_PORT=4028 python3 lab/agentscope/serve_lab.py
"""

from __future__ import annotations

import argparse
import os
import socket
import sys

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 3028
# `rhodawk proxy start` owns :8080 by default (see README "Port note") — the
# lab must never grab it out from under the proxy.
PROXY_DEFAULT_PORT = 8080
LOOPBACK_HOSTS = {"127.0.0.1", "::1"}
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
PORT_ENV_VAR = "AGENTSCOPE_PORT"
CONTAINER_ENV_VAR = "AGENTSCOPE_LAB_CONTAINER"
PINNED_VERSION = "2.0.13"

EXIT_USAGE = 2      # bad host / bad port / 8080 collision
EXIT_ADDRINUSE = 3  # port already bound — clean, no traceback


def _fail(message: str, code: int = EXIT_USAGE) -> None:
    print(f"[agentscope-lab] {message}", file=sys.stderr)
    raise SystemExit(code)


def resolve_port(explicit: int | None = None, env: dict | None = None) -> int:
    """--port flag > AGENTSCOPE_PORT env > DEFAULT_PORT, then validate."""
    env = os.environ if env is None else env
    raw = None
    if explicit is not None:
        raw = str(explicit)
    elif env.get(PORT_ENV_VAR, "").strip():
        raw = env[PORT_ENV_VAR].strip()
    if raw is None:
        return DEFAULT_PORT
    try:
        port = int(raw)
    except ValueError:
        _fail(f"invalid {PORT_ENV_VAR} / --port value {raw!r} — must be an integer")
    if not (1 <= port <= 65535):
        _fail(f"port {port} out of range (1-65535)")
    if port == PROXY_DEFAULT_PORT:
        _fail(f"port {port} is reserved for `rhodawk proxy start` — pick another "
              f"port (e.g. --port {DEFAULT_PORT + 1000})")
    return port


def resolve_host(explicit: str | None = None, env: dict | None = None) -> str:
    """Loopback-only bind unless AGENTSCOPE_LAB_CONTAINER=1 (Docker image)."""
    env = os.environ if env is None else env
    host = (explicit or DEFAULT_HOST).strip()
    if host in LOOPBACK_NAMES:
        return "127.0.0.1"
    if env.get(CONTAINER_ENV_VAR) == "1" and host == "0.0.0.0":
        # Container mode: the Dockerfile sets the env var; docker-compose
        # keeps the host-side exposure loopback-only via the port mapping.
        return host
    _fail(f"the lab target binds loopback only (refusing {host!r}) — "
          f"use {DEFAULT_HOST} or localhost; container images set "
          f"{CONTAINER_ENV_VAR}=1 and publish via 127.0.0.1 port mappings")


def resolve_bind(host: str | None = None, port: int | None = None,
                 env: dict | None = None) -> tuple[str, int]:
    return resolve_host(host, env), resolve_port(port, env)


def port_in_use(host: str, port: int) -> bool:
    """True when something already listens on host:port (bind probe)."""
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
        except OSError:
            return True
    return False


def boot(host: str, port: int) -> int:
    """SDK-dependent launch — imports stay lazy so pre-flight tests run
    without agentscope installed (CI installs no AgentScope SDK)."""
    try:
        import uvicorn
        import agentscope
        from agentscope.app import create_app
        from agentscope.app.message_bus import InMemoryMessageBus
        from agentscope.app.storage import AsyncSQLAlchemyStorage
        from agentscope.app.workspace_manager import LocalWorkspaceManager
    except ImportError as exc:
        _fail(f"AgentScope SDK missing ({exc}) — run ./lab/agentscope/start.sh "
              f"(installs the pinned SDK into an isolated venv, PEP 668-safe)")
    if agentscope.__version__ != PINNED_VERSION:
        print(f"[agentscope-lab] warning: agentscope {agentscope.__version__} != "
              f"pinned {PINNED_VERSION} (requirements-pinned.txt) — lab behavior "
              f"is only validated on the pinned release", file=sys.stderr)
    from pathlib import Path
    data = Path(__file__).resolve().parent / "data"
    (data / "workspaces").mkdir(parents=True, exist_ok=True)
    app = create_app(
        storage=AsyncSQLAlchemyStorage(
            f"sqlite+aiosqlite:///{data / 'agentscope-lab.db'}"),
        message_bus=InMemoryMessageBus(),
        workspace_manager=LocalWorkspaceManager(basedir=str(data / "workspaces")),
    )
    print(f"[agentscope-lab] AgentScope {agentscope.__version__} lab target on "
          f"http://{host}:{port}  (OpenAPI: /docs, spec: /openapi.json)")
    print(f"[agentscope-lab] authorized LOCAL target — loopback-only bind, "
          f"data under {data}")
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="serve_lab.py",
        description="Launch the pinned AgentScope service as the local "
                    "authorized lab target (loopback-only, default port 3028).")
    parser.add_argument("--port", type=int, default=None,
                        help=f"TCP port (default: {PORT_ENV_VAR} env, else "
                             f"{DEFAULT_PORT}; {PROXY_DEFAULT_PORT} is refused — "
                             f"rhodawk proxy start owns it)")
    parser.add_argument("--host", default=None,
                        help=f"bind address, loopback-only (default {DEFAULT_HOST})")
    parser.add_argument("--print-bind", action="store_true",
                        help="resolve and print 'host:port', then exit (no server)")
    parser.add_argument("--version", action="version",
                        version=f"agentscope-lab (pinned agentscope=={PINNED_VERSION})")
    args = parser.parse_args(argv)
    host, port = resolve_bind(args.host, args.port)
    if args.print_bind:
        print(f"{host}:{port}")
        return 0
    if port_in_use(host, port):
        _fail(f"port {port} on {host} is already in use — free it or pick "
              f"another port (--port N / {PORT_ENV_VAR})", EXIT_ADDRINUSE)
    return boot(host, port)


if __name__ == "__main__":
    sys.exit(main())
