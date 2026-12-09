#!/usr/bin/env bash
# =============================================================================
# AgentScope local authorized lab target — launcher
# Installs the PINNED AgentScope SDK into an ISOLATED venv (PEP 668-safe:
# never touches the system Python) and starts the loopback-only lab service
# on 127.0.0.1:3028 (override via --port / AGENTSCOPE_PORT; 8080 refused —
# `rhodawk proxy start` owns it). Requires Python >= 3.12 (the pinned SDK's
# av==19.0.2 / aiortc floor); the bind/port pre-flight runs BEFORE any venv
# or pip work.
#
# Usage: ./lab/agentscope/start.sh [--port N] [--host 127.0.0.1] [serve_lab flags]
#        ./lab/agentscope/start.sh --help
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_VENV="$SCRIPT_DIR/.venv"
PINNED_REQ="$SCRIPT_DIR/requirements-pinned.txt"

usage() {
  cat <<'EOF'
AgentScope lab — local authorized target (pinned agentscope 2.0.13)

Usage:
  ./lab/agentscope/start.sh [--port N] [--host 127.0.0.1] [serve_lab.py flags]

What it does:
  1. Enforces the Python >= 3.12 floor (pinned SDK's av==19.0.2 via aiortc)
     and pre-flights the bind/port (--port/--host validation incl. the 8080
     refusal) BEFORE any venv or pip work.
  2. Creates an isolated venv at lab/agentscope/.venv (PEP 668-safe — the
     system Python is never touched; no sudo, no pip install outside the venv).
  3. Installs the exact pinned SDK set from lab/agentscope/requirements-pinned.txt
     (first run only — needs network; later runs are offline-safe and skip
     straight to launch when the venv already has the SDK).
  4. Executes lab/agentscope/serve_lab.py: loopback-only bind on
     127.0.0.1:3028 (AGENTSCOPE_PORT / --port override; port 8080 refused).

Requires Python >= 3.12 (av==19.0.2 via aiortc publishes no wheels for 3.11-).

Flags are forwarded to serve_lab.py (see: python3 lab/agentscope/serve_lab.py --help):
  --port N        TCP port (default 3028; AGENTSCOPE_PORT env also works)
  --host ADDR     loopback-only bind (127.0.0.1/localhost; default 127.0.0.1)
  --print-bind    resolve and print "host:port", then exit (no server)
  --install-only  provision the venv + pinned SDK, then exit WITHOUT
                  starting the server (install_tools.sh --agentscope-lab)

Docker alternative:  docker compose -f lab/agentscope/docker-compose.yml up -d
                     (host exposure stays 127.0.0.1-only via the port mapping)
EOF
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac

# --install-only: provision the venv + pinned SDK, then exit WITHOUT starting
# the server (install_tools.sh --agentscope-lab uses this). It is consumed
# here, never forwarded to serve_lab.py.
INSTALL_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --install-only) INSTALL_ONLY=1; shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done

# ── Locate the interpreter ───────────────────────────────────────────────────
# v2.3.4 QA (Issue 3): the pinned SDK set pulls av==19.0.2 via aiortc, and
# av/aiortc 19.x publishes wheels ONLY for Python >= 3.12 — on 3.11 the SDK
# install fails with "No matching distribution found for av==19.0.2
# (Requires-Python >=3.12)". The version gate below refuses older interpreters
# BEFORE any venv/pip work so the operator gets this one-line reason instead
# of a pip traceback. $PY is located first because the stdlib-only pre-flight
# right below needs an interpreter to run serve_lab.py.
PY="$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3 || true)"
if [ -z "$PY" ]; then
  echo "[agentscope-lab] python3 not found on PATH — install Python 3.12+ first" >&2
  exit 1
fi

# ── Pre-flight bind/port validation (stdlib-only, BEFORE the version gate) ────
# serve_lab.py --print-bind resolves and validates --port/--host (8080
# reserved for `rhodawk proxy start`, loopback-only bind, 1-65535 range)
# WITHOUT importing the SDK — so a bad port fails fast (exit 2) on EVERY
# interpreter (3.11 and 3.12+ alike), before the version gate or any venv/pip
# work. QA Issue 3 (Python 3.11 verification): the gate used to run first, so
# `--port 8080` on 3.11 exited 1 with the SDK-floor message instead of the
# reserved-port message. Skipped for --install-only (no server is started).
if [ "$INSTALL_ONLY" = 0 ]; then
  "$PY" "$SCRIPT_DIR/serve_lab.py" --print-bind "$@" >/dev/null || exit $?
fi

# ── Python >= 3.12 (the pinned lab SDK's floor) ──────────────────────────────
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)'; then
  "$PY" --version >&2
  echo "[agentscope-lab] the pinned lab SDK (agentscope==2.0.13 -> av==19.0.2 via aiortc) requires Python >= 3.12" >&2
  echo "[agentscope-lab] (av/aiortc 19.x publishes no wheels for 3.11 or older — the SDK install fails there)." >&2
  echo "[agentscope-lab] Re-run with a 3.12+ interpreter (e.g. python3.12 / python3.13 on PATH)." >&2
  exit 1
fi

# ── Isolated venv (PEP 668-safe: bare pip outside a venv fails on
#    externally-managed systems — Ubuntu 23.04+/Debian 12+ — so never do it).
#    stdlib venv first; `uv venv` as the fallback for interpreters whose
#    ensurepip is missing (uv-managed Pythons); clean actionable error last. ──
PIP_ARGS=()
if [ ! -x "$LAB_VENV/bin/python" ]; then
  echo "[agentscope-lab] creating isolated venv at $LAB_VENV"
  if "$PY" -m venv "$LAB_VENV" 2>/dev/null; then
    PIP_ARGS=()
  elif command -v uv >/dev/null 2>&1; then
    echo "[agentscope-lab] stdlib venv unavailable (ensurepip missing) — falling back to uv"
    rm -rf "$LAB_VENV"   # a failed stdlib venv leaves a partial dir behind
    uv venv "$LAB_VENV"
    PIP_ARGS=(--python "$LAB_VENV/bin/python")
  else
    echo "[agentscope-lab] '$PY -m venv' failed (ensurepip missing)." >&2
    echo "[agentscope-lab] Fix with ONE of:  sudo apt install python3-venv   (Ubuntu/Debian)" >&2
    echo "[agentscope-lab]                     brew install python@3.12          (macOS)" >&2
    echo "[agentscope-lab]                     install uv (https://docs.astral.sh/uv/)" >&2
    exit 1
  fi
fi

# ── Pinned SDK install (skipped when the venv is already provisioned —
#    keeps air-gapped re-runs and offline CI working after the first install) ──
if ! "$LAB_VENV/bin/python" -c "import agentscope" >/dev/null 2>&1; then
  echo "[agentscope-lab] installing pinned SDK (first run — needs network once)"
  if [ "${#PIP_ARGS[@]}" -gt 0 ]; then
    uv pip install --quiet "${PIP_ARGS[@]}" -r "$PINNED_REQ" || LAB_INSTALL_RC=$?
  else
    "$LAB_VENV/bin/python" -m pip install --quiet --disable-pip-version-check \
      -r "$PINNED_REQ" || LAB_INSTALL_RC=$?
  fi
  if [ "${LAB_INSTALL_RC:-0}" -ne 0 ]; then
    echo "[agentscope-lab] SDK install failed — network unavailable? Re-run once" >&2
    echo "[agentscope-lab] online. Nothing outside lab/agentscope/.venv was touched." >&2
    exit 1
  fi
fi

if [ "$INSTALL_ONLY" = 1 ]; then
  "$LAB_VENV/bin/python" -c "import agentscope, agentscope.app, sqlalchemy, aiosqlite, uvicorn, fastapi" \
    && echo "[agentscope-lab] pinned SDK provisioned in $LAB_VENV (run ./lab/agentscope/start.sh to launch)"
  exit 0
fi

exec "$LAB_VENV/bin/python" "$SCRIPT_DIR/serve_lab.py" "$@"
