"""enclave.py — end-user Layer 5 enclave orchestrator (Component 6.2).

A clean Python controller so users NEVER hand-run ``docker compose``:

    from rhodawk.proxy.enclave import EnclaveOrchestrator
    orch = EnclaveOrchestrator()
    session = orch.up(manifest_path)                 # scope-proxy + runner
    rc = orch.exec_in_runner(session.handle, cmd)    # inside pentest_net
    orch.down(session.handle)

and the one-shot CLI path used by ``rhodawk recon/hunt --sandbox`` /
``rhodawk proxy up|down|status|exec``.

Fail-closed contract: the scope manifest is resolved and SHA-256-verified
BEFORE Docker is ever touched — a missing/tampered/ambiguous authority
exits with code 3 and zero containers created. All host paths derive from
``rhodawk._compat.data_home()``; all Docker parameters (subnet, proxy IP,
port, project name, images) are env/CLI-configurable with generic RFC 1918
defaults. Zero hardcoded brands/domains.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

try:  # package import
    from rhodawk._compat import data_home
    from rhodawk.proxy.config import ProxyConfig, ProxyPolicyOverlay, \
        load_policy_overlay
    from rhodawk.proxy.audit import verify_audit_chain
except ImportError:  # flat layout (pythonpath=rhodawk)
    from _compat import data_home
    from config import ProxyConfig, ProxyPolicyOverlay, load_policy_overlay
    from audit import verify_audit_chain

__all__ = ["EnclaveOrchestrator", "EnclaveSession", "EnclaveError",
           "resolve_manifest_arg", "MANIFEST_EXIT_CODE"]

MANIFEST_EXIT_CODE = 3          # fail-closed exit for scope authority issues


class EnclaveError(RuntimeError):
    """Actionable enclave orchestration failure (Docker missing, compose
    error, unhealthy proxy...)."""


def _load_manifest_strict(path: Path):
    """Load a manifest with require_valid_hash=True; raises EnclaveError
    on ANY failure (missing/unreadable/tampered). Fail-closed."""
    try:
        from contracts.scope import CompiledScopeManifest
    except ImportError:
        try:
            from rhodawk.contracts.scope import CompiledScopeManifest
        except ImportError as exc:
            raise EnclaveError(f"cannot import CompiledScopeManifest: {exc}") from exc
    try:
        return CompiledScopeManifest.load(str(path), require_valid_hash=True)
    except FileNotFoundError:
        raise EnclaveError(f"scope manifest not found: {path} "
                           "(fail-closed, never falls back)") from None
    except ValueError as exc:
        raise EnclaveError(
            f"scope manifest failed SHA-256 integrity validation: {path} "
            f"({exc})") from None
    except OSError as exc:
        raise EnclaveError(f"scope manifest unreadable: {path} ({exc})") from None


def resolve_manifest_arg(value: str, home: Path | None = None) -> Path:
    """Resolve ``--scope <handle_or_manifest>`` to a verified manifest path.

    Order:
      1. an existing file path (verified immediately — fail closed);
      2. a program-handle match across
         ``<home>/recon/*/scope/compiled_scope.json`` and
         ``<home>/scope/*_compiled_scope.json`` (unique match required;
         ambiguity or tampered-only candidates raise EnclaveError);
      3. anything else (a bare target domain) — delegated to the shared
         ``tools.scope_checker.resolve_scope_manifest`` auto-matcher.

    Raises EnclaveError (= CLI exit 3) for every failure mode.
    """
    value = str(value or "").strip()
    if not value:
        raise EnclaveError("--scope requires a manifest path or program handle")
    home = Path(home) if home is not None else data_home()

    candidate = Path(value).expanduser()
    if candidate.is_file():
        _load_manifest_strict(candidate)
        return candidate

    # Program-handle match over the data home (mirrors the resolver's
    # fail-closed dedup: hash-dedup, primary copy preferred, ambiguity error).
    seen: set = set()
    found: list = []
    tampered: list = []
    for pattern in ("recon/*/scope/compiled_scope.json",
                    "scope/*_compiled_scope.json"):
        try:
            for p in sorted(home.glob(pattern)):
                key = str(p)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    m = _load_manifest_strict(p)
                except EnclaveError:
                    tampered.append(key)
                    continue
                if m.program_handle == value.lower():
                    found.append(p)
        except OSError:
            continue
    if len(found) == 1:
        return found[0]
    if len(found) > 1:
        raise EnclaveError(
            f"{len(found)} manifests share program handle {value!r}: "
            + ", ".join(str(p) for p in found)
            + " — pass the exact manifest path to disambiguate (fail-closed)")
    if tampered:
        raise EnclaveError(
            "candidate scope manifest(s) failed SHA-256 integrity "
            "validation: " + ", ".join(sorted(tampered)))

    # Fall back to the shared target-based auto-matcher (also fail-closed).
    try:
        from tools.scope_checker import (resolve_scope_manifest,
                                         ScopeManifestResolutionError)
    except ImportError:
        try:
            from rhodawk.tools.scope_checker import (
                resolve_scope_manifest, ScopeManifestResolutionError)
        except ImportError as exc:
            raise EnclaveError(
                f"cannot import the scope resolver: {exc}") from exc
    try:
        path, note = resolve_scope_manifest(value, data_home=home)
    except ScopeManifestResolutionError as exc:
        raise EnclaveError(str(exc)) from exc
    if path is None:
        raise EnclaveError(
            f"no compiled scope manifest matches {value!r} under {home} — "
            "compile one with `rhodawk scope-compile <handle>` first "
            "(fail-closed)")
    return Path(path)


def _default_compose_file() -> Path:
    """Locate docker/layer5/docker-compose.yml: $RHODAWK_COMPOSE_FILE, the
    source checkout next to the package, or the installed-package layout
    (docker/ is deliberately NOT shipped in the wheel — a source checkout
    or explicit $RHODAWK_COMPOSE_FILE is required for enclave mode)."""
    env = (os.environ.get("RHODAWK_COMPOSE_FILE") or "").strip()
    if env:
        p = Path(env).expanduser()
        if not p.is_file():
            raise EnclaveError(f"$RHODAWK_COMPOSE_FILE not found: {p}")
        return p
    here = Path(__file__).resolve()
    for base in (*here.parents[:4],):
        candidate = base / "docker" / "layer5" / "docker-compose.yml"
        if candidate.is_file():
            return candidate
    raise EnclaveError(
        "docker/layer5/docker-compose.yml not found — run from a rhodawk "
        "source checkout or set $RHODAWK_COMPOSE_FILE (the Docker enclave "
        "tooling is not shipped inside the wheel)")


def _detect_docker() -> None:
    if shutil.which("docker") is None:
        raise EnclaveError(
            "Docker is not installed — install Docker (docker.com/get-started) "
            "to use the Layer 5 sandbox, or run without --sandbox")
    proc = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise EnclaveError(
            "the Docker daemon is not running or not accessible "
            f"({detail[-1] if detail else 'docker info failed'}) — start it "
            "(systemctl start docker / open Docker Desktop) and retry")


@dataclass
class EnclaveSession:
    handle: str
    project: str
    compose_file: Path
    base_dir: Path
    manifest_path: Path
    subnet: str
    proxy_ip: str
    proxy_port: int
    audit_log_path: Path
    env: dict = field(default_factory=dict)

    def proxy_url(self) -> str:
        return f"http://{self.proxy_ip}:{self.proxy_port}"


class EnclaveOrchestrator:
    """Brings the air-gapped enclave up/down and runs commands inside it."""

    def __init__(self, compose_file: Path | None = None,
                 home: Path | None = None):
        self.compose_file = Path(compose_file) if compose_file else None
        self._home = Path(home) if home is not None else data_home()

    # ── layout ───────────────────────────────────────────────────────────

    def session_dir(self, handle: str) -> Path:
        return self._home / "proxy" / (handle or "default")

    def _prepare_dirs(self, handle: str) -> Path:
        base = self.session_dir(handle)
        for sub, mode in (("ca-priv", 0o700), ("ca-pub", 0o755),
                          ("audit", 0o700), ("runner-home", 0o700),
                          ("policy-staging", 0o700)):
            d = base / sub
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, mode)
            except OSError:
                pass
        try:
            os.chmod(base, 0o700)
        except OSError:
            pass
        return base

    def _write_state(self, base: Path, session: EnclaveSession) -> None:
        state = {
            "handle": session.handle,
            "project": session.project,
            "compose_file": str(session.compose_file),
            "manifest_path": str(session.manifest_path),
            "manifest_sha256": _load_manifest_strict(
                session.manifest_path).manifest_sha256,
            "subnet": session.subnet,
            "proxy_ip": session.proxy_ip,
            "proxy_port": session.proxy_port,
            "audit_log_path": str(session.audit_log_path),
        }
        state_path = base / "enclave_state.json"
        fd = os.open(str(state_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(state, indent=2, sort_keys=True) + "\n")
        os.chmod(state_path, 0o600)

    # ── compose plumbing ─────────────────────────────────────────────────

    def _compose(self, session: EnclaveSession, *args: str,
                 capture: bool = False, timeout: int = 900) -> subprocess.CompletedProcess:
        cmd = ["docker", "compose", "--project-name", session.project,
               "-f", str(session.compose_file), *args]
        return subprocess.run(cmd, env=session.env, capture_output=capture,
                              text=True, timeout=timeout)

    def _compose_env(self, session: EnclaveSession) -> dict:
        env = os.environ.copy()
        env.update({
            "RHODAWK_ENCLAVE_PROJECT": session.project,
            "RHODAWK_SCOPE_MANIFEST": str(session.manifest_path),
            "RHODAWK_PROXY_POLICY_MOUNT": str(
                session.base_dir / "policy-staging"),
            "RHODAWK_PROXY_CA_PRIV_DIR": str(session.base_dir / "ca-priv"),
            "RHODAWK_PROXY_CA_PUB_DIR": str(session.base_dir / "ca-pub"),
            "RHODAWK_PROXY_AUDIT_DIR": str(session.base_dir / "audit"),
            "RHODAWK_RUNNER_DATA_DIR": str(session.base_dir / "runner-home"),
            "RHODAWK_PROXY_SUBNET": session.subnet,
            "RHODAWK_PROXY_IP": session.proxy_ip,
            "RHODAWK_PROXY_PORT": str(session.proxy_port),
            "RHODAWK_BUILD_CONTEXT": str(Path(_default_compose_file())
                                         .parent.parent.parent),
        })
        return env

    # ── lifecycle ────────────────────────────────────────────────────────

    def up(self, manifest_path, policy_path=None, build: bool = False,
           subnet: str | None = None, proxy_ip: str | None = None,
           port: int | None = None, project: str | None = None,
           quiet: bool = False) -> EnclaveSession:
        """Bring up scope-proxy + rhodawk-runner; wait for a healthy PEP."""
        manifest = resolve_manifest_arg(str(manifest_path), self._home)
        manifest_obj = _load_manifest_strict(manifest)   # fail-closed, again
        handle = manifest_obj.program_handle or "default"

        compose_file = self.compose_file or _default_compose_file()
        _detect_docker()

        base = self._prepare_dirs(handle)
        # Stage the optional policy overlay into the mounted dir.
        if policy_path:
            overlay = load_policy_overlay(policy_path)   # strict
            (base / "policy-staging" / "overlay.json").write_text(
                json.dumps(overlay.to_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        else:
            staged = base / "policy-staging" / "overlay.json"
            if staged.exists():
                staged.unlink()

        proxy_port = int(port or os.environ.get("RHODAWK_PROXY_PORT") or 8080)
        session = EnclaveSession(
            handle=handle,
            project=project or f"rhodawk-layer5-{handle}",
            compose_file=compose_file,
            base_dir=base,
            manifest_path=manifest,
            subnet=subnet or os.environ.get("RHODAWK_PROXY_SUBNET")
                    or "172.28.0.0/16",
            proxy_ip=proxy_ip or os.environ.get("RHODAWK_PROXY_IP")
                     or "172.28.0.2",
            proxy_port=proxy_port,
            audit_log_path=base / "audit" / "audit_chain.jsonl",
        )
        session.env = self._compose_env(session)
        self._write_state(base, session)

        up_args = ["up", "-d"]
        if build:
            up_args.append("--build")
        up_args += ["scope-proxy", "rhodawk-runner"]
        proc = self._compose(session, *up_args, capture=quiet)
        if proc.returncode != 0:
            tail = ((proc.stderr or "") + (proc.stdout or "")).strip()[-800:]
            raise EnclaveError(f"docker compose up failed:\n{tail}")

        self._wait_healthy(session, quiet=quiet)
        if not quiet:
            print(f"[+] enclave up: handle={handle} proxy={session.proxy_url()}"
                  f" audit={session.audit_log_path}")
        return session

    def _wait_healthy(self, session: EnclaveSession, timeout: int = 120,
                      quiet: bool = False) -> None:
        """Poll the scope-proxy container's health until healthy."""
        deadline = time.monotonic() + timeout
        container = f"{session.project}-scope-proxy"
        while time.monotonic() < deadline:
            proc = subprocess.run(
                ["docker", "inspect", "--format",
                 "{{.State.Health.Status}}", container],
                capture_output=True, text=True, timeout=30)
            if proc.returncode == 0 and \
                    proc.stdout.strip() == "healthy":
                return
            time.sleep(1.5)
        raise EnclaveError(
            f"scope-proxy did not become healthy within {timeout}s — check "
            f"`docker logs {container}` (a tampered/missing manifest or an "
            "occupied port are the usual causes)")

    def exec_in_runner(self, handle: str, command: list,
                       extra_env: dict | None = None,
                       project: str | None = None) -> int:
        """Run a command inside rhodawk-runner (pentest_net only), streaming
        stdout/stderr live; returns the child's exit code."""
        if not command:
            raise EnclaveError("exec_in_runner: empty command")
        base = self.session_dir(handle)
        state_path = base / "enclave_state.json"
        if not state_path.is_file():
            raise EnclaveError(
                f"no enclave state for handle {handle!r} — run `rhodawk "
                "proxy up --scope <handle>` first")
        state = json.loads(state_path.read_text(encoding="utf-8"))
        session = EnclaveSession(
            handle=state["handle"], project=project or state["project"],
            compose_file=Path(state["compose_file"]), base_dir=base,
            manifest_path=Path(state["manifest_path"]),
            subnet=state["subnet"], proxy_ip=state["proxy_ip"],
            proxy_port=int(state["proxy_port"]),
            audit_log_path=Path(state["audit_log_path"]),
        )
        session.env = self._compose_env(session)
        if extra_env:
            for key, value in extra_env.items():
                if value is None:
                    continue
                # compose exec -e passes into the container environment
                session.env.setdefault("__RHODAWK_EXEC_ENV", "")
                session.env["__RHODAWK_EXEC_ENV"] += f"{key}={value}\n"
        cmd = ["docker", "compose", "--project-name", session.project,
               "-f", str(session.compose_file), "exec"]
        if extra_env:
            for key, value in extra_env.items():
                if value is not None:
                    cmd += ["-e", f"{key}={value}"]
        cmd += ["-T", "rhodawk-runner", *command]
        try:
            proc = subprocess.Popen(cmd, env=session.env)
            return proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            return 130

    def status(self, handle: str | None = None) -> dict:
        """Container + audit-chain status; safe when nothing is running."""
        out: dict = {"docker": False, "enclaves": []}
        try:
            _detect_docker()
            out["docker"] = True
        except EnclaveError as exc:
            out["error"] = str(exc)
            return out
        handles = [handle] if handle else self._known_handles()
        for h in handles:
            base = self.session_dir(h)
            state_path = base / "enclave_state.json"
            entry: dict = {"handle": h, "state_file": state_path.is_file()}
            if state_path.is_file():
                state = json.loads(state_path.read_text(encoding="utf-8"))
                entry["project"] = state["project"]
                entry["proxy_url"] = \
                    f"http://{state['proxy_ip']}:{state['proxy_port']}"
                proc = subprocess.run(
                    ["docker", "ps", "--filter",
                     f"name={state['project']}", "--format",
                     "{{.Names}} {{.Status}}"],
                    capture_output=True, text=True, timeout=30)
                entry["containers"] = [ln for ln in
                                       (proc.stdout or "").splitlines() if ln]
                audit = base / "audit" / "audit_chain.jsonl"
                if audit.is_file():
                    res = verify_audit_chain(audit)
                    entry["audit"] = {"valid": res.valid,
                                      "entries": res.total_entries,
                                      "counts": res.counts}
            out["enclaves"].append(entry)
        return out

    def _known_handles(self) -> list:
        root = self._home / "proxy"
        if not root.is_dir():
            return []
        return sorted(p.name for p in root.iterdir()
                      if (p / "enclave_state.json").is_file())

    def down(self, handle: str | None = None) -> int:
        """Tear the enclave down (containers + network; host dirs retained
        as the tamper-evident audit receipt)."""
        handles = [handle] if handle else self._known_handles()
        rc = 0
        for h in handles:
            base = self.session_dir(h)
            state_path = base / "enclave_state.json"
            if not state_path.is_file():
                continue
            state = json.loads(state_path.read_text(encoding="utf-8"))
            session = EnclaveSession(
                handle=h, project=state["project"],
                compose_file=Path(state["compose_file"]), base_dir=base,
                manifest_path=Path(state["manifest_path"]),
                subnet=state["subnet"], proxy_ip=state["proxy_ip"],
                proxy_port=int(state["proxy_port"]),
                audit_log_path=Path(state["audit_log_path"]),
            )
            session.env = self._compose_env(session)
            proc = self._compose(session, "down", "--remove-orphans",
                                 capture=True, timeout=300)
            if proc.returncode != 0:
                rc = rc or proc.returncode
                print((proc.stderr or proc.stdout or "").strip()[-400:],
                      file=sys.stderr)
        return rc

    # ── one-shot sandboxed command ───────────────────────────────────────

    def run_sandboxed(self, manifest_path, command: list,
                      policy_path=None, build: bool = False,
                      subnet: str | None = None, proxy_ip: str | None = None,
                      port: int | None = None,
                      extra_env: dict | None = None,
                      verify_audit: bool = True) -> int:
        """Context-managed lifecycle: up → exec_in_runner → map outputs
        back → verify audit chain → containment summary → down (in
        finally)."""
        session = self.up(manifest_path, policy_path=policy_path,
                          build=build, subnet=subnet, proxy_ip=proxy_ip,
                          port=port, quiet=True)
        rc = 1
        try:
            print(f"[sandbox] enclave up (handle={session.handle}, "
                  f"proxy={session.proxy_url()})")
            rc = self.exec_in_runner(session.handle, command,
                                     extra_env=extra_env)
            try:
                copied = self.sync_runner_outputs(session.handle)
                if copied:
                    print(f"[sandbox] outputs mapped back: {len(copied)} "
                          "path(s)")
            except OSError as exc:
                print(f"[sandbox] WARN: output mapping failed: {exc}",
                      file=sys.stderr)
            if verify_audit:
                res = verify_audit_chain(session.audit_log_path)
                print(res.summary())
                print("containment summary: "
                      f"ALLOW/BLOCK/RATE_LIMITED decisions chained under "
                      f"manifest {session.manifest_path.name}; "
                      f"audit_chain: {'VALID' if res.valid else 'TAMPERED'}")
                if not res.valid:
                    print("[!] audit chain FAILED verification — treat this "
                          "run as compromised (fail-closed)", file=sys.stderr)
                    rc = rc or 1
            return rc
        finally:
            self.down(session.handle)
            print("[sandbox] enclave down")

    # ── output mapping ───────────────────────────────────────────────────

    def sync_runner_outputs(self, handle: str) -> list:
        """Map runner recon/findings outputs back into $RHODAWK_HOME
        (merge-copy, never deleting host-side data). Returns copied paths."""
        base = self.session_dir(handle)
        runner_home = base / "runner-home" / ".rhodawk"
        copied: list = []
        for sub in ("recon", "findings"):
            src_root = runner_home / sub
            if not src_root.is_dir():
                continue
            dst_root = self._home / sub
            dst_root.mkdir(parents=True, exist_ok=True)
            for child in sorted(src_root.iterdir()):
                dst = dst_root / child.name
                if child.is_dir():
                    shutil.copytree(child, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(child, dst)
                copied.append(str(dst))
        return copied
