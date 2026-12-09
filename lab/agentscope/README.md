# AgentScope Lab — Local Authorized Target

A real, pinned [AgentScope](https://github.com/agentscope-ai/agentscope)
service as the toolkit's local practice target. It replaces the retired
root-level intentionally-vulnerable demo app: instead of practicing on fake
bugs, you practice the **scoped recon → surface analysis → report** workflow
against an authentic third-party service running on your own machine, inside
Rhodawk's fail-closed scope gates.

| What | Value |
|---|---|
| Service | `agentscope.app.create_app` — AgentScope's official FastAPI factory (SQLite storage, in-memory message bus, local workspace manager) |
| Pinned version | `agentscope==2.0.13` (+ `agentscope[service,storage-sql]` deps, frozen in `requirements-pinned.txt`) |
| Bind | **`127.0.0.1` only** (loopback; `--host` refuses anything else) |
| Default port | **`3028`** — override with `--port N` or `AGENTSCOPE_PORT=N`; `8080` is refused (reserved for `rhodawk proxy start`) |
| Web surface | `/docs` (Swagger UI), `/openapi.json` (machine-readable API spec), the FastAPI routers behind them |
| Data | `lab/agentscope/data/` (gitignored: SQLite db + workspaces) |
| Isolation | dedicated venv at `lab/agentscope/.venv` (PEP 668-safe — the system Python is never touched) |

## Quickstart (venv, no Docker)

```bash
./lab/agentscope/start.sh
# → [agentscope-lab] AgentScope 2.0.13 lab target on http://127.0.0.1:3028
```

First run creates the venv and installs the pinned SDK (needs network once);
after that the launcher is offline-safe and skips straight to launch.
Requires Python **≥ 3.12** — the pinned SDK set pulls `av==19.0.2` via
`aiortc`, which publishes no wheels for 3.11 or older (the launcher refuses
older interpreters, and validates `--port`/`--host`, BEFORE any venv or pip
work).

`install_tools.sh --agentscope-lab` runs the same script for you (and is
what `uninstall_tools.sh` knows how to clean up).

## Quickstart (Docker)

```bash
docker compose -f lab/agentscope/docker-compose.yml up -d --build
```

The compose file publishes **`127.0.0.1:3028:3028` only** — the service is
unreachable from the LAN even though the in-container process binds
`0.0.0.0` (the `AGENTSCOPE_LAB_CONTAINER=1` opt-in set by the Dockerfile).

## Scope it, then recon it (the point of the lab)

```bash
# 1. Compile a scope manifest for the lab target (pattern mode, loopback):
rhodawk scope-compile --domain '127.0.0.1' --handle agentscope-lab

# 2. Run fast recon against the pinned host:port (nmap pins the hop-0 target):
rhodawk recon 127.0.0.1:3028 --fast

# 3. Browse what recon found: the OpenAPI spec enumerates the real attack
#    surface (routers, schemas, auth flows) the same way a JS crawl maps a
#    browser app.
```

Out-of-scope probes (e.g. `127.0.0.2`, your LAN IP) stay fail-closed: the
scope manifest you compiled covers exactly `127.0.0.1`, and the loopback
SSRF denylist is not weakened anywhere in this repo.

## Port matrix

| Variable / flag | Meaning |
|---|---|
| `AGENTSCOPE_PORT` | env override for the lab port (default `3028`) |
| `--port N` (CLI) | highest precedence, wins over the env var |
| `--host ADDR` | bind address — loopback only (`127.0.0.1`/`localhost`) |
| `AGENTSCOPE_LAB_CONTAINER` | `1` = container mode: allows the in-container `0.0.0.0` bind; host exposure still governed by the compose mapping |

Port `8080` is always refused by the launcher — `rhodawk proxy start`
defaults to it and the two must never fight. If `3028` is taken, the
launcher exits 3 with a one-line message (no traceback).

## Uninstall

```bash
./uninstall_tools.sh            # removes the lab venv + runtime data, among the other tools
rm -rf lab/agentscope/.venv lab/agentscope/data   # manual equivalent
```
