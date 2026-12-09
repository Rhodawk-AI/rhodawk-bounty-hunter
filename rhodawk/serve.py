#!/usr/bin/env python3
"""Launch the local AgentScope lab target (authorized, loopback-only).

Replaces the retired root demo launcher: `python3 rhodawk/serve.py [--port N]`
delegates to `lab/agentscope/start.sh` — the pinned AgentScope service
(agentscope==2.0.13, official `agentscope.app.create_app` FastAPI factory)
bound to 127.0.0.1:3028 by default. Port precedence and the loopback-only
contract live in lab/agentscope/serve_lab.py (--port > AGENTSCOPE_PORT > 3028;
port 8080 is refused — `rhodawk proxy start` owns it; EADDRINUSE exits 3 with
a clean message).

Requires Python >= 3.12: the pinned lab SDK pulls av==19.0.2 via aiortc,
which publishes no wheels for 3.11 or older. start.sh enforces the floor and
pre-flights --port/--host (incl. the 8080 refusal) BEFORE any venv or pip
work, so a bad port fails fast even when the SDK install would fail.

The lab ships only in a git clone (never in the PyPI wheel / npm package):
this shim prints how to get it when it is absent.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LAB_START = REPO / "lab" / "agentscope" / "start.sh"


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="serve.py",
        description="Launch the local AgentScope lab target "
                    "(127.0.0.1:3028 by default — see lab/agentscope/README.md).")
    parser.add_argument("--port", type=int, default=None,
                        help="TCP port (default: AGENTSCOPE_PORT env, else 3028)")
    parser.add_argument("--host", default=None,
                        help="bind address — loopback-only (default 127.0.0.1)")
    args, forward = parser.parse_known_args()

    if not LAB_START.is_file():
        print("[serve] the local practice lab is not shipped in the installed "
              "package — it lives in a git clone of the repository:", file=sys.stderr)
        print("         git clone https://github.com/Rhodawk-AI/rhodawk-bounty-hunter.git",
              file=sys.stderr)
        print("         then: ./install_tools.sh --agentscope-lab && ./lab/agentscope/start.sh",
              file=sys.stderr)
        return 2

    env = dict(os.environ)
    if args.port is not None:
        env["AGENTSCOPE_PORT"] = str(args.port)
    elif env.get("PORT") and not env.get("AGENTSCOPE_PORT"):
        # honor the legacy generic PORT env var the old launcher accepted
        env["AGENTSCOPE_PORT"] = env["PORT"]
    cmd = ["bash", str(LAB_START)]
    if args.host is not None:
        cmd += ["--host", args.host]
    cmd += forward
    return subprocess.run(cmd, env=env).returncode


if __name__ == "__main__":
    sys.exit(main())
