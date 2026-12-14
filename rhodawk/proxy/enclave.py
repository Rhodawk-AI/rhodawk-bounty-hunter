"""enclave.py — end-user air-gapped enclave orchestrator (Component 6.2).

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

import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

try:  # package import
    from rhodawk._compat import data_home
    from rhodawk.proxy.config import ProxyConfig, ProxyPolicyOverlay, \
        load_policy_overlay
    from rhodawk.proxy.audit import verify_audit_chain
    from rhodawk.tools.credentials import redact_env_for_scanners
except ImportError:  # flat layout (pythonpath=rhodawk)
    from _compat import data_home
    from config import ProxyConfig, ProxyPolicyOverlay, load_policy_overlay
    from audit import verify_audit_chain
    try:  # tools package next to the flat layout root
        from tools.credentials import redact_env_for_scanners
    except ImportError:  # stdlib-only fallback: compose env stays allowlist-only
        redact_env_for_scanners = None  # type: ignore[assignment]

__all__ = ["EnclaveOrchestrator", "EnclaveSession", "EnclaveError",
           "resolve_manifest_arg", "MANIFEST_EXIT_CODE",
           "ENCLAVE_FILES_MISSING_HINT",
           "derive_proxy_ip", "DEFAULT_PENTEST_SUBNET", "DEFAULT_PROXY_IP",
           "_install_graceful_signal_handlers", "_restore_signal_handlers"]

MANIFEST_EXIT_CODE = 3          # fail-closed exit for scope authority issues

# v2.3.2: handle validation — session dirs live ONLY under <home>/proxy/<h>/.
_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,118}$")

# v2.3.3 (live-VPS Issue 1): the compose child env is an ALLOWLIST, never
# ``os.environ.copy()``. The orchestrator only ever needs docker/compose
# plumbing + POSIX basics; every LLM / bug-bounty-platform / cloud / VCS
# secret in the host environment (NVIDIA_*, NIM_KEY_*, OPENAI_*, ANTHROPIC_*,
# GROQ_*, H1_*, HACKERONE_*, BUGCROWD_*, GH_TOKEN, GITHUB_TOKEN, AWS_*, ...)
# used to ride along inside EnclaveSession.env and leak verbatim through
# repr() into the agent's stdout. Belt-and-braces: the allowlist result is
# additionally passed through credentials.redact_env_for_scanners() so even
# a secret-shaped allowlist entry (RHODAWK_H1_TOKEN-style overrides, docker
# context configs...) can never survive.
_COMPOSE_ENV_BASE_KEYS = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR",
                          "LANG", "TZ", "TERM", "SHELL")
_COMPOSE_ENV_PREFIXES = ("DOCKER_", "COMPOSE_", "XDG_", "RHODAWK_")
_COMPOSE_ENV_EXACT = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                      "http_proxy", "https_proxy", "all_proxy", "no_proxy")


def _clean_compose_env() -> dict:
    """Secret-free child env for every ``docker compose`` invocation.

    Allowlist: POSIX basics, docker/compose plumbing, XDG dirs, RHODAWK_*
    wiring and the proxy-transport vars — then the shared scanner-env
    denylist strips any remaining secret-shaped name. The result is what
    EnclaveSession.env holds, so repr()/str() of a session (or a traceback
    that interpolates one) can never expose host credentials."""
    env = {k: v for k, v in os.environ.items()
           if k in _COMPOSE_ENV_BASE_KEYS or k in _COMPOSE_ENV_EXACT
           or k.startswith(_COMPOSE_ENV_PREFIXES)}
    if redact_env_for_scanners is not None:
        env = redact_env_for_scanners(env)
    return env


def _coerce_handle(value) -> str:
    """Accept either an :class:`EnclaveSession` or a plain handle string.

    v2.3.3 (live-VPS Issue 2): ``agent.py`` used to pass the whole
    EnclaveSession OBJECT where a ``handle: str`` was expected; str() of the
    dataclass produced a multi-kilobyte repr that downstream code then used
    as a filesystem path (``OSError: [Errno 36] File name too long``) and a
    compose scope value (silent teardown skip → orphaned containers).
    Every orchestrator method accepting a handle funnels through here so an
    EnclaveSession can never be coerced into a filename again."""
    if hasattr(value, "handle"):
        return str(value.handle or "")
    return str(value or "").strip()


def _install_graceful_signal_handlers() -> dict:
    """SIGTERM/SIGINT → KeyboardInterrupt so the ``run_reconftw`` /
    ``run_sandboxed`` ``finally: down()`` teardown ALWAYS runs.

    v2.3.2 orphaned-containers fix (live VPS): Python's DEFAULT SIGTERM
    disposition terminates the interpreter WITHOUT unwinding — no ``finally``
    block executes, so the 3 containers kept running after the harness
    killed the CLI (RC=124). Installing raising handlers makes a kill
    unwind into the teardown path; the previous handlers are returned for
    restoration. No-op ({} ) when not on the main thread."""
    def _raise_interrupt(signum, _frame):
        raise KeyboardInterrupt(f"rhodawk: received signal {signum}")

    prev: dict = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                prev[sig] = signal.signal(sig, _raise_interrupt)
            except (ValueError, OSError):
                pass
    return prev


def _restore_signal_handlers(prev: dict) -> None:
    for sig, old in prev.items():
        try:
            signal.signal(sig, old)
        except (ValueError, OSError):
            pass

# v2.1.2 CLI UX: the canonical single-line hint shown whenever
# docker/enclave/docker-compose.yml cannot be located (the exact condition
# of a pipx / uv tool / pip wheel install without a source checkout).
# engine.py prints it verbatim on STDERR as `[-] ENCLAVE ERROR: ...` and
# exits non-zero — never a raw traceback.
ENCLAVE_FILES_MISSING_HINT = (
    "Docker enclave files (docker/enclave/) are not bundled in PyPI wheel "
    "installs. Clone https://github.com/Rhodawk-AI/rhodawk-bounty-hunter "
    "(or set RHODAWK_ENCLAVE_DIR) for --sandbox / 'rhodawk proxy up', or "
    "use 'rhodawk proxy start --scope <handle>' for local PEP mode.")

# Dedicated non-root container UIDs used when the HOST user is root (the
# typical VPS deployment). Containers never run as root; instead the
# host-side bind-mount data dirs are chowned to these UIDs. On non-root
# hosts the invoking uid:gid is used directly (dirs are already user-owned).
ROOT_HOST_PEP_USER = "10001:10001"
ROOT_HOST_HUNTER_USER = "10002:10002"

# v2.3.4 QA (Batch 1-8, Issue 1 — curl rc=77 / CURLE_SSL_CACERT_BADFILE):
# the runner mounts the PUBLIC CA export read-only at /etc/rhodawk/ca and
# curl/requests/python resolve it via CURL_CA_BUNDLE / SSL_CERT_FILE /
# REQUESTS_CA_BUNDLE. When the PEP-side export loop never produced a valid
# PEM (failed cp, half-written cert, stale ca-pub dir), every HTTPS exec
# inside the runner fails with rc=77 and http_code 000. Fail CLOSED instead:
# this stdlib-only `sh` expression runs via `docker compose exec` BEFORE any
# user command; a missing / empty / non-PEM cert aborts the exec with an
# actionable EnclaveError (recreate the enclave to re-export the CA).
RUNNER_CA_GUARD = ("test -s /etc/rhodawk/ca/mitmproxy-ca-cert.pem && "
                   "grep -q 'BEGIN CERTIFICATE' "
                   "/etc/rhodawk/ca/mitmproxy-ca-cert.pem")

# Default pentest_net subnet: 10.208.0.0/24 sits OUTSIDE Docker's default
# auto-IPAM address pool (172.17.0.0/16 .. 172.31.0.0/16), so the enclave
# network can never collide with pre-existing Docker networks on busy hosts
# ("invalid pool request: Pool overlaps with other one on this address
# space" — the live-Docker Fix 3 default). Still 100% configurable via
# RHODAWK_PROXY_SUBNET / RHODAWK_PROXY_IP / --subnet.
DEFAULT_PENTEST_SUBNET = "10.208.0.0/24"
DEFAULT_PROXY_IP = "10.208.0.2"


def derive_proxy_ip(subnet: str) -> str:
    """Derive the PEP's static IP from ``subnet``: the 2nd usable host
    address (``str(ipaddress.ip_network(subnet, strict=False)[2])``).

    Docker reserves the 1st usable address (.1) for the network gateway
    bridge, so the PEP takes the next one — passing ``--subnet 10.209.0.0/24``
    without ``$RHODAWK_PROXY_IP`` yields 10.209.0.2 automatically, and a
    custom subnet can never mismatch the proxy IP. Raises EnclaveError on a
    malformed subnet or one too small to host a gateway + the PEP
    (fail-closed, before Docker is ever invoked).
    """
    try:
        hosts = list(ipaddress.ip_network(str(subnet), strict=False))
    except ValueError as exc:
        raise EnclaveError(
            f"invalid pentest_net subnet {subnet!r}: {exc}") from None
    if len(hosts) < 3:
        raise EnclaveError(
            f"pentest_net subnet {subnet!r} is too small to host a gateway "
            "and the PEP — use a subnet with at least 3 usable addresses "
            "(e.g. a /24)")
    return str(hosts[2])


class EnclaveError(RuntimeError):
    """Actionable enclave orchestration failure (Docker missing, compose
    error, unhealthy proxy...)."""


def _load_manifest_strict(path: Path):
    """Load a manifest with require_valid_hash=True; raises EnclaveError
    on ANY failure (missing/unreadable/tampered). Fail-closed."""
    try:  # package-qualified first (installed wheel exposes only rhodawk.*)
        from rhodawk.contracts.scope import CompiledScopeManifest
    except ImportError:  # flat layout (pythonpath=rhodawk)
        try:
            from contracts.scope import CompiledScopeManifest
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


def _prefers_primary_manifest(a: Path, b: Path) -> bool:
    """True when ``a`` is the primary ``recon/<handle>/scope/...`` copy and
    ``b`` is not (the mirror under ``<home>/scope/*_compiled_scope.json``
    loses); shallower path wins the tiebreak. Mirrors
    ``tools.scope_checker._prefers_primary`` so both resolvers return the
    same canonical artifact for the same layout."""
    a_primary = "recon" in a.parts and a.name == "compiled_scope.json"
    b_primary = "recon" in b.parts and b.name == "compiled_scope.json"
    if a_primary != b_primary:
        return a_primary
    return len(a.parts) <= len(b.parts)


def resolve_manifest_arg(value: str, home: Path | None = None,
                         flag_hint: str = "--scope-manifest") -> Path:
    """Resolve ``--scope <handle_or_manifest>`` to a verified manifest path.

    Order:
      1. an existing file path (verified immediately — fail closed);
      2. a program-handle match across
         ``<home>/recon/*/scope/compiled_scope.json`` and
         ``<home>/scope/*_compiled_scope.json``. Every candidate is
         hash-verified (``require_valid_hash=True``); the scope-compile
         primary+mirror pair (identical ``manifest_sha256``) dedupes to the
         primary copy, while tampered/corrupt candidates or valid copies
         that disagree on the sealed hash raise EnclaveError;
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

    # v2.1.4 Bug #12: an explicit filesystem path that does not exist is a
    # DIFFERENT failure from "no manifest matches this handle/target" — name
    # it exactly that way while still failing closed (exit 3 via
    # EnclaveError), instead of the generic no-manifest-matches message.
    if ("/" in value or "\\" in value or value.lower().endswith(".json")) \
            and not candidate.exists():
        raise EnclaveError(f"scope manifest file not found: {value}")

    # Program-handle match over the data home (mirrors the resolver's
    # fail-closed dedup: hash-dedup, primary copy preferred, ambiguity error).
    # v2.1.2: `rhodawk scope-compile <handle>` writes BOTH the primary
    # recon/<handle>/scope/compiled_scope.json AND the mirror
    # scope/<handle>_compiled_scope.json with an identical manifest_sha256 —
    # that pair is ONE authority, not an ambiguity. Every candidate is still
    # hash-verified (require_valid_hash=True): a tampered/corrupt copy fails
    # closed even when its twin is intact, valid copies that disagree on the
    # sealed hash stay an ambiguity error, and agreeing copies dedupe down
    # to the canonical primary path.
    seen: set = set()
    matches: list = []           # (path, manifest) — hash-verified only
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
                    matches.append((p, m))
        except OSError:
            continue
    if tampered:
        # Fail closed BEFORE any dedupe: a sealed scope authority whose
        # copy diverged is a tamper signal — never a silent skip.
        raise EnclaveError(
            "candidate scope manifest(s) failed SHA-256 integrity "
            "validation: " + ", ".join(sorted(tampered)))
    if len(matches) == 1:
        return matches[0][0]
    if len(matches) > 1:
        # Deduplicate by manifest_sha256; the primary recon/<handle>/scope
        # copy wins over its mirror so the returned path is the canonical
        # artifact (same contract as the target-based auto-matcher).
        by_hash: dict = {}
        for cand, m in matches:
            h = m.manifest_sha256
            keep = by_hash.get(h)
            if keep is None or _prefers_primary_manifest(cand, keep):
                by_hash[h] = cand
        if len(by_hash) == 1:
            return next(iter(by_hash.values()))
        raise EnclaveError(
            f"{len(by_hash)} manifests share program handle {value!r}: "
            + ", ".join(str(p) for p in sorted(by_hash.values(), key=str))
            + " — pass the exact manifest path to disambiguate (fail-closed)")

    # Fall back to the shared target-based auto-matcher (also fail-closed).
    try:  # package-qualified first (installed wheel exposes only rhodawk.*)
        from rhodawk.tools.scope_checker import (resolve_scope_manifest,
                                                 ScopeManifestResolutionError)
    except ImportError:  # flat layout (pythonpath=rhodawk)
        try:
            from tools.scope_checker import (resolve_scope_manifest,
                                             ScopeManifestResolutionError)
        except ImportError as exc:
            raise EnclaveError(
                f"cannot import the scope resolver: {exc}") from exc
    try:
        path, note = resolve_scope_manifest(value, data_home=home,
                                            flag_hint=flag_hint)
    except ScopeManifestResolutionError as exc:
        raise EnclaveError(str(exc)) from exc
    if path is None:
        raise EnclaveError(
            f"no compiled scope manifest matches {value!r} under {home} — "
            "compile one with `rhodawk scope-compile <handle>` first "
            "(fail-closed)")
    return Path(path)


def _default_compose_file() -> Path:
    """Locate docker/enclave/docker-compose.yml: $RHODAWK_COMPOSE_FILE,
    $RHODAWK_ENCLAVE_DIR (a checkout root, or the docker/enclave directory
    itself), the source checkout next to the package, or the
    installed-package layout (docker/ is deliberately NOT shipped in the
    wheel — a source checkout or an explicit override is required for
    enclave mode). When nothing matches, raises EnclaveError carrying the
    canonical ENCLAVE_FILES_MISSING_HINT (clone URL + local-PEP fallback)."""
    env = (os.environ.get("RHODAWK_COMPOSE_FILE") or "").strip()
    if env:
        p = Path(env).expanduser()
        if not p.is_file():
            raise EnclaveError(f"$RHODAWK_COMPOSE_FILE not found: {p}")
        return p
    enclave_dir = (os.environ.get("RHODAWK_ENCLAVE_DIR") or "").strip()
    if enclave_dir:
        base = Path(enclave_dir).expanduser()
        for candidate in (base / "docker" / "enclave" / "docker-compose.yml",
                          base / "docker-compose.yml"):
            if candidate.is_file():
                return candidate
        raise EnclaveError(ENCLAVE_FILES_MISSING_HINT)
    here = Path(__file__).resolve()
    for base in (*here.parents[:4],):
        candidate = base / "docker" / "enclave" / "docker-compose.yml"
        if candidate.is_file():
            return candidate
    raise EnclaveError(ENCLAVE_FILES_MISSING_HINT)


def _detect_docker() -> None:
    if shutil.which("docker") is None:
        raise EnclaveError(
            "Docker is not installed — install Docker (docker.com/get-started) "
            "to use the air-gapped sandbox, or run without --sandbox")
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
    dns_port: int = 53
    socks_port: int = 1080
    profile: str = ""
    # v2.3.3 (live-VPS Issue 1): repr=False — this dict holds the compose
    # child environment; even though _clean_compose_env() strips secrets, a
    # dataclass repr must structurally NEVER be able to dump environment
    # variables (an exception log or debugger that interpolates the session
    # object must not become a credential-dump channel).
    env: dict = field(default_factory=dict, repr=False)
    proxy_user: str = ""
    runner_user: str = ""

    def proxy_url(self) -> str:
        return f"http://{self.proxy_ip}:{self.proxy_port}"

    def dns_addr(self) -> str:
        return f"{self.proxy_ip}:{self.dns_port}"

    def socks_url(self) -> str:
        return f"socks5://{self.proxy_ip}:{self.socks_port}"

    def planes(self) -> dict:
        """The 3-plane PEP endpoint map (HTTP / Scoped DNS / SOCKS5)."""
        return {
            "http": {"ip": self.proxy_ip, "port": self.proxy_port},
            "dns": {"ip": self.proxy_ip, "port": self.dns_port},
            "socks5": {"ip": self.proxy_ip, "port": self.socks_port},
        }


class EnclaveOrchestrator:
    """Brings the air-gapped enclave up/down and runs commands inside it."""

    def __init__(self, compose_file: Path | None = None,
                 home: Path | None = None):
        self.compose_file = Path(compose_file) if compose_file else None
        self._home = Path(home) if home is not None else data_home()

    # ── layout ───────────────────────────────────────────────────────────

    def session_dir(self, handle: str) -> Path:
        """The per-handle state dir under ``<home>/proxy/<handle>/``.

        v2.3.2 fail-closed hardening: handles are validated against
        ``_HANDLE_RE`` — empty handles degrade to ``default`` (unchanged),
        but absolute paths, ``/`` / ``\\`` separators and ``..`` traversal
        segments raise :class:`EnclaveError` instead of silently producing
        nested dirs OUTSIDE the proxy root (the live bug: passing
        ``/path/to/h1_url_scope.json`` to `proxy down` looked for state in
        ``<home>/proxy//path/to/h1_url_scope.json`` and reported success
        while the containers kept running)."""
        h = str(handle or "").strip() or "default"
        if not _HANDLE_RE.match(h) or ".." in h:
            raise EnclaveError(
                f"invalid enclave handle {handle!r} — handles must match "
                f"{_HANDLE_RE.pattern} (no path separators, no '..', "
                "never empty). Pass the program handle or let "
                "`rhodawk proxy up --scope <manifest>` derive it.")
        return self._home / "proxy" / h

    def normalize_scope_value(self, value) -> "str | None":
        """``<handle|manifest path>`` → program handle (v2.3.2, fix 7).

        ONE shared resolution for ``proxy up`` / ``status`` / ``exec`` /
        ``down``: `up` always resolved ``--scope`` via
        :func:`resolve_manifest_arg` and keyed the session dir by
        ``program_handle`` — but ``status``/``exec``/``down`` took the RAW
        value, so passing the manifest PATH back missed the state dir
        (``no enclave state for handle '/path/h1_url_scope.json'``) and
        ``down`` printed ``[+] enclave down`` (rc=0) with both containers
        still running. Path-shaped values (existing files, ``/``- or
        ``\\``-containing, ``*.json``) are resolved through the verified
        manifest; anything else is treated as a plain handle (and remains
        subject to :meth:`session_dir` validation)."""
        v = str(value or "").strip()
        if not v:
            return None
        looks_like_path = ("/" in v or "\\" in v
                           or v.lower().endswith(".json")
                           or os.path.isfile(v))
        if looks_like_path:
            manifest = resolve_manifest_arg(v, self._home)
            handle = str(_load_manifest_strict(manifest).program_handle
                         or "").strip()
            if not handle:
                raise EnclaveError(
                    f"manifest {v} has no program_handle — pass the "
                    "enclave handle used at `proxy up` time instead")
            return handle
        return v

    def _prepare_dirs(self, handle: str) -> Path:
        base = self.session_dir(handle)
        for sub, mode in (("ca-priv", 0o700), ("ca-pub", 0o755),
                          ("audit", 0o700), ("runner-home", 0o700),
                          ("staging", 0o755), ("staging/policy", 0o755)):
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

    # ── UID mapping / staging / bind-mount ownership ─────────────────────

    def _uid_spec(self) -> tuple:
        """(proxy_user, runner_user) as ``uid:gid`` strings, per host user.

        root host (typical VPS)     → fixed dedicated non-root UIDs
                                      10001:10001 / 10002:10002; the
                                      host-side bind-mount dirs are chowned
                                      to match, so containers NEVER run as
                                      root and never widen host perms.
        non-root host (Linux/macOS) → the invoking uid:gid: the bind-mount
                                      dirs are already owned by the
                                      invoking user, so the containers can
                                      write them with zero chown/chmod of
                                      user data (still unprivileged).
        """
        uid, gid = os.getuid(), os.getgid()
        if uid == 0:
            return ROOT_HOST_PEP_USER, ROOT_HOST_HUNTER_USER
        return f"{uid}:{gid}", f"{uid}:{gid}"

    def _stage_authority(self, base: Path, manifest: Path,
                         policy_path=None) -> None:
        """Copy the verified scope authority (and optional policy overlay)
        into a world-readable ``staging/`` dir mounted :ro into BOTH
        containers.

        The user's original ``$RHODAWK_HOME/scope/...`` files are NEVER
        chmod'ed or chown'ed — the container-readable 0644 copies live only
        under the session dir. The staged copy is re-verified against its
        manifest_sha256 (fail-closed if the copy differs in any byte).
        """
        staging = base / "staging"
        staged_manifest = staging / "compiled_scope.json"
        shutil.copyfile(manifest, staged_manifest)     # content only — no
        os.chmod(staged_manifest, 0o644)               # inherited 0600 mode
        _load_manifest_strict(staged_manifest)         # re-verify the copy
        policy_dir = staging / "policy"
        policy_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(policy_dir, 0o755)
        except OSError:
            pass
        if policy_path:
            overlay = load_policy_overlay(policy_path)   # strict
            overlay_file = policy_dir / "overlay.json"
            overlay_file.write_text(
                json.dumps(overlay.to_dict(), indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
            os.chmod(overlay_file, 0o644)
        else:
            staged = policy_dir / "overlay.json"
            if staged.exists():
                staged.unlink()

    def _prepare_ownership(self, base: Path, proxy_user: str,
                           runner_user: str) -> None:
        """Align the host-side bind-mount dirs with the container UID so the
        deliberately non-root containers can actually write them.

        A Docker bind mount enforces the mounted dir's OWN ownership/mode —
        parent traversal never matters — so each bind-mount source below is
        aligned per container identity. No chmod 777, no root containers.

        root host      → chown ``ca-priv/``, ``ca-pub/``, ``audit/`` (plus
                         pre-existing CA material and ``audit_chain.jsonl``)
                         to the PEP uid:gid, ``runner-home/`` to the runner
                         uid:gid; tighten private dirs to 0700, keep the
                         public cert export dir 0755.
        non-root host  → dirs are already owned by the invoking user (= the
                         container uid:gid); only guard against stale
                         root-owned state from a previous sudo run with an
                         actionable error (never chown/chmod files we do
                         not own, never widen permissions).
        """
        proxy_uid, _, proxy_gid = proxy_user.partition(":")
        runner_uid, _, runner_gid = runner_user.partition(":")

        def _chown(path: Path, uid: str, gid: str) -> None:
            try:
                os.chown(path, int(uid), int(gid))
            except OSError as exc:
                raise EnclaveError(
                    f"cannot chown {path} to {uid}:{gid} ({exc}) — fix the "
                    "ownership of the enclave session dir or remove it") from exc

        if os.getuid() == 0:
            for sub, uid, gid, mode in (
                    ("ca-priv", proxy_uid, proxy_gid, 0o700),
                    ("ca-pub", proxy_uid, proxy_gid, 0o755),
                    ("audit", proxy_uid, proxy_gid, 0o700),
                    ("runner-home", runner_uid, runner_gid, 0o700)):
                d = base / sub
                if not d.is_dir():
                    continue
                _chown(d, uid, gid)
                try:
                    os.chmod(d, mode)
                except OSError:
                    pass
                # Pre-existing children from earlier runs (CA key material,
                # exported certs, prior audit chain) follow their dir.
                for child in sorted(d.rglob("*")):
                    if child.is_dir():
                        _chown(child, uid, gid)
                        continue
                    _chown(child, uid, gid)
                    if sub != "runner-home":
                        try:   # private CA/audit material 0600, public 0644
                            os.chmod(child, 0o644 if sub == "ca-pub"
                                     else 0o600)
                        except OSError:
                            pass
        else:
            # v2.3.4 QA (Issue 1): ca-pub is a bind-mount SOURCE too — a
            # stale root-owned ca-pub/ silently broke the PEP's public-CA
            # export (entrypoint cp failed → curl rc=77 in the runner), so
            # it joins the non-root writability check.
            for sub in ("ca-priv", "ca-pub", "audit", "runner-home"):
                d = base / sub
                if d.is_dir() and not os.access(d, os.W_OK | os.X_OK):
                    raise EnclaveError(
                        f"{d} is not writable by uid {os.getuid()} — it is "
                        "likely left over from a previous sudo/root run; "
                        f"run `sudo chown -R {os.getuid()}:{os.getgid()} "
                        f'"{base}"` (or remove the directory) and retry')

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
            "dns_port": session.dns_port,
            "socks_port": session.socks_port,
            "profile": session.profile,
            "audit_log_path": str(session.audit_log_path),
            "proxy_user": session.proxy_user,
            "runner_user": session.runner_user,
        }
        state_path = base / "enclave_state.json"
        fd = os.open(str(state_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(state, indent=2, sort_keys=True) + "\n")
        os.chmod(state_path, 0o600)

    # ── compose plumbing ─────────────────────────────────────────────────

    def _compose(self, session: EnclaveSession, *args: str,
                 capture: bool = False, timeout: int = 900,
                 stdin: int | None = subprocess.DEVNULL) -> subprocess.CompletedProcess:
        cmd = ["docker", "compose", "--project-name", session.project,
               "-f", str(session.compose_file), *args]
        # v2.3.3 follow-up 2 (dnsx open-stdin hang): stdin defaults to
        # DEVNULL. `docker compose exec -T` forwards OUR stdin into the
        # container, and Go tools (dnsx, subfinder, httpx…) read a non-TTY
        # stdin even when `-l <file>`/`-d <domain>` is supplied — an open
        # pipe made `dnsx -l .tmp/subs_no_resolved.txt` wait forever with
        # ZERO queries sent (live A/B: open_stdin_rc=124 vs
        # devnull_stdin_rc=0). No compose invocation in this class is
        # interactive; pass stdin=None explicitly if one ever needs to be.
        return subprocess.run(cmd, env=session.env, capture_output=capture,
                              text=True, timeout=timeout, stdin=stdin)

    def _compose_env(self, session: EnclaveSession) -> dict:
        # v2.3.3 (Issue 1): allowlist-based clean env — NEVER os.environ.copy()
        # (host LLM/platform/cloud secrets must not enter the session object).
        env = _clean_compose_env()
        fallback_proxy, fallback_runner = self._uid_spec()
        env.update({
            "RHODAWK_ENCLAVE_PROJECT": session.project,
            # Container-readable 0644 STAGING copy — the user's original
            # manifest may be 0600 user-owned and unreadable by the
            # container UID, so it is never bind-mounted directly.
            "RHODAWK_SCOPE_MANIFEST": str(
                session.base_dir / "staging" / "compiled_scope.json"),
            "RHODAWK_PROXY_POLICY_MOUNT": str(
                session.base_dir / "staging" / "policy"),
            "RHODAWK_PROXY_CA_PRIV_DIR": str(session.base_dir / "ca-priv"),
            "RHODAWK_PROXY_CA_PUB_DIR": str(session.base_dir / "ca-pub"),
            "RHODAWK_PROXY_AUDIT_DIR": str(session.base_dir / "audit"),
            "RHODAWK_RUNNER_DATA_DIR": str(session.base_dir / "runner-home"),
            # uid:gid the containers run as (see _uid_spec); compose maps
            # these onto the services' `user:` directives.
            "RHODAWK_PROXY_USER": session.proxy_user or fallback_proxy,
            "RHODAWK_RUNNER_USER": session.runner_user or fallback_runner,
            "RHODAWK_PROXY_SUBNET": session.subnet,
            "RHODAWK_PROXY_IP": session.proxy_ip,
            "RHODAWK_PROXY_PORT": str(session.proxy_port),
            # 3-Plane supervisor knobs (v2.2.0): compose interpolates the
            # DNS/SOCKS5 plane ports + reconftw profile image knobs.
            "RHODAWK_PROXY_DNS_PORT": str(session.dns_port),
            "RHODAWK_PROXY_SOCKS_PORT": str(session.socks_port),
            "RHODAWK_BUILD_CONTEXT": str(Path(_default_compose_file())
                                         .parent.parent.parent),
        })
        return env

    # ── compose-failure diagnostics ──────────────────────────────────────

    @staticmethod
    def _stream_tail(text: str | None, limit: int = 800) -> str:
        """Stripped, sensibly-truncated tail of a subprocess stream."""
        cleaned = (text or "").strip()
        if len(cleaned) <= limit:
            return cleaned
        return f"[...truncated...]\n{cleaned[-limit:]}"

    def _up_failure_message(self, session: EnclaveSession,
                            proc: subprocess.CompletedProcess) -> str:
        """Actionable message for a failed ``docker compose up``.

        Includes the captured compose stdout/stderr (empty when it was
        streamed live to the terminal) plus a best-effort tail of the
        scope-proxy container logs — the real root cause (addon fatal,
        unreadable manifest, port clash...) is almost always there. Log
        collection is strictly best-effort: short timeout + broad except so
        it can NEVER mask the original compose failure.
        """
        parts: list = ["docker compose up failed:"]
        tail = self._stream_tail(f"{proc.stderr or ''}\n{proc.stdout or ''}")
        if tail:
            parts.append("-- compose output (tail) --\n" + tail)
        else:
            parts.append("(compose output was streamed to the terminal; "
                         "scope-proxy log tail below)")
        try:
            logs = self._compose(session, "logs", "--tail", "40",
                                 "scope-proxy", capture=True, timeout=15)
            log_tail = self._stream_tail(
                f"{logs.stderr or ''}\n{logs.stdout or ''}", limit=1600)
            if log_tail:
                parts.append(
                    "-- scope-proxy log tail (docker compose logs --tail 40 "
                    "scope-proxy) --\n" + log_tail)
        except Exception:
            pass  # diagnostics only — never mask the original failure
        return "\n".join(parts)

    # ── lifecycle ────────────────────────────────────────────────────────

    def up(self, manifest_path, policy_path=None, build: bool = False,
           subnet: str | None = None, proxy_ip: str | None = None,
           port: int | None = None, project: str | None = None,
           quiet: bool = False, profile: str | None = None,
           dns_port: int | None = None, socks_port: int | None = None,
           flag_hint: str = "--scope-manifest",
           ) -> EnclaveSession:
        """Bring up scope-proxy (+ rhodawk-runner, + the reconFTW runner
        when ``profile="reconftw"``) and wait for a healthy 3-plane PEP."""
        manifest = resolve_manifest_arg(str(manifest_path), self._home,
                                        flag_hint=flag_hint)
        manifest_obj = _load_manifest_strict(manifest)   # fail-closed, again
        handle = manifest_obj.program_handle or "default"

        compose_file = self.compose_file or _default_compose_file()
        _detect_docker()

        base = self._prepare_dirs(handle)
        proxy_user, runner_user = self._uid_spec()
        # Readable 0644 staging copy of the scope authority (+ optional
        # policy overlay); the user's original manifest is never touched.
        self._stage_authority(base, manifest, policy_path)
        # Bind-mount dirs must be writable by the container UID.
        self._prepare_ownership(base, proxy_user, runner_user)

        proxy_port = int(port or os.environ.get("RHODAWK_PROXY_PORT") or 8080)
        dns_port = int(dns_port or os.environ.get("RHODAWK_PROXY_DNS_PORT")
                       or 53)
        socks_port = int(socks_port
                         or os.environ.get("RHODAWK_PROXY_SOCKS_PORT") or 1080)
        # Subnet: --subnet > $RHODAWK_PROXY_SUBNET > 10.208.0.0/24 default
        # (outside Docker's auto-IPAM pool — Fix 3). Proxy IP: an explicit
        # --proxy-ip / $RHODAWK_PROXY_IP always wins; otherwise it is DERIVED
        # from the effective subnet (2nd usable host address), so a custom
        # --subnet can never mismatch the PEP's static IP.
        subnet = (subnet or os.environ.get("RHODAWK_PROXY_SUBNET")
                  or DEFAULT_PENTEST_SUBNET)
        proxy_ip = (proxy_ip or os.environ.get("RHODAWK_PROXY_IP")
                    or derive_proxy_ip(subnet))
        session = EnclaveSession(
            handle=handle,
            project=project or f"rhodawk-enclave-{handle}",
            compose_file=compose_file,
            base_dir=base,
            manifest_path=manifest,
            subnet=subnet,
            proxy_ip=proxy_ip,
            proxy_port=proxy_port,
            dns_port=dns_port,
            socks_port=socks_port,
            audit_log_path=base / "audit" / "audit_chain.jsonl",
            profile=str(profile or ""),
            proxy_user=proxy_user,
            runner_user=runner_user,
        )
        session.env = self._compose_env(session)
        self._write_state(base, session)

        up_args = []
        if profile:
            up_args += ["--profile", str(profile)]
        up_args += ["up", "-d"]
        if build:
            up_args.append("--build")
        up_args += ["scope-proxy", "rhodawk-runner"]
        if profile == "reconftw":
            up_args.append("rhodawk-enclave-reconftw")
        proc = self._compose(session, *up_args, capture=quiet)
        if proc.returncode != 0:
            raise EnclaveError(self._up_failure_message(session, proc))

        try:
            self._wait_healthy(session, quiet=quiet)
        except EnclaveError:
            # v2.3.2: never leave a half-healthy enclave behind — if the PEP
            # never became healthy, tear the (running) containers down
            # before propagating the error; the caller still sees it.
            try:
                self.down(handle)
            except Exception:
                pass
            raise
        if not quiet:
            print(f"[+] enclave up: handle={handle} proxy={session.proxy_url()}"
                  f" dns={session.dns_addr()} socks5={session.socks_url()}"
                  f" audit={session.audit_log_path}"
                  f" containers proxy={proxy_user} runner={runner_user}"
                  + (f" profile={profile}" if profile else ""))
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

    def _session_from_state(self, handle: str,
                            project: str | None = None) -> EnclaveSession:
        """Rebuild an EnclaveSession from the persisted state file (older
        states without the 3-plane keys degrade to the 8080/53/1080
        defaults)."""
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
            dns_port=int(state.get("dns_port") or 53),
            socks_port=int(state.get("socks_port") or 1080),
            profile=str(state.get("profile") or ""),
            audit_log_path=Path(state["audit_log_path"]),
            proxy_user=state.get("proxy_user", ""),
            runner_user=state.get("runner_user", ""),
        )
        session.env = self._compose_env(session)
        return session

    def exec_in_runner(self, handle: str, command: list,
                       extra_env: dict | None = None,
                       project: str | None = None,
                       service: str = "rhodawk-runner") -> int:
        """Run a command inside a runner container (pentest_net only),
        streaming stdout/stderr live; returns the child's exit code.
        ``service`` selects the runner (rhodawk-runner or
        rhodawk-enclave-reconftw).

        v2.3.2 (fix 7): ``handle`` may be a manifest path (resolved via
        :meth:`normalize_scope_value`, same contract as `up`); the docker
        client runs in its own process group; on KeyboardInterrupt the
        LOCAL client is killed AND the runner service is stopped, so the
        exec'd process inside the container dies with it (killing only the
        client used to leave the recon run executing in the container)."""
        if not command:
            raise EnclaveError("exec_in_runner: empty command")
        # v2.3.3 (Issue 2): accept EnclaveSession | str — an EnclaveSession
        # must never reach str() coercion as a compose scope value/path.
        resolved_value = self.normalize_scope_value(_coerce_handle(handle))
        session = self._session_from_state(resolved_value or "",
                                           project=project)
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
        # v2.3.4 QA (Issue 1, rc=77 fail-closed guard): verify the PUBLIC CA
        # cert actually reached the runner (non-empty + PEM) BEFORE running
        # the user command — same `docker compose exec -T <service>` plumbing
        # (and stdin=DEVNULL) as the exec itself. A failed guard raises
        # EnclaveError and NEVER runs the user command: an exec against a
        # CA-less runner would only produce curl rc=77 / SSL handshake
        # failures (and, worse, would happily fall back to plaintext HTTP).
        guard_cmd = cmd + ["-T", service, "sh", "-c", RUNNER_CA_GUARD]
        try:
            guard = subprocess.run(guard_cmd, env=session.env,
                                   stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EnclaveError(
                "runner-side CA guard could not run ({}) — is the enclave "
                "still up? Check `docker compose --project-name {} ps`"
                .format(exc, session.project)) from exc
        if guard.returncode != 0:
            raise EnclaveError(
                "runner-side CA guard FAILED: "
                "/etc/rhodawk/ca/mitmproxy-ca-cert.pem is missing, empty or "
                "not a PEM certificate inside the runner container — every "
                "HTTPS exec would fail with curl rc=77 "
                "(CURLE_SSL_CACERT_BADFILE). Re-export the public CA by "
                "recreating the enclave: `rhodawk proxy down --scope "
                f"{session.handle} && rhodawk proxy up --scope "
                f"{session.handle}`, then re-run the command.")
        cmd += ["-T", service, *command]
        proc = None
        try:
            # v2.3.3 follow-up 2 (dnsx open-stdin hang): exec -T WITHOUT a
            # stdin redirect forwards our open pipe into the container —
            # the entrypoint shim inherits it, reconftw.sh inherits it, and
            # dnsx (`sub_active`) blocks reading it forever with 0 DNS
            # queries sent. exec -T is non-interactive by definition
            # (stdout/stderr still stream live); force EOF stdin.
            proc = subprocess.Popen(cmd, env=session.env,
                                    stdin=subprocess.DEVNULL,
                                    start_new_session=True)
            return proc.wait()
        except KeyboardInterrupt:
            if proc is not None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
            # Stopping the SERVICE kills the in-container exec process too
            # (it lives in the container's PID namespace). The caller's
            # `finally: down()` then tears down the rest of the enclave.
            try:
                subprocess.run(
                    ["docker", "compose", "--project-name", session.project,
                     "-f", str(session.compose_file), "stop", "-t", "10",
                     service],
                    env=session.env, capture_output=True, timeout=60,
                    stdin=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired, Exception):
                pass  # best-effort — down() in the caller remains the guarantee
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
        resolved = self.normalize_scope_value(_coerce_handle(handle))
        handles = [resolved] if resolved else self._known_handles()
        for h in handles:
            try:
                base = self.session_dir(h)
            except EnclaveError as exc:
                out["enclaves"].append({"handle": h, "state_file": False,
                                        "error": str(exc)})
                continue
            state_path = base / "enclave_state.json"
            entry: dict = {"handle": h, "state_file": state_path.is_file()}
            if state_path.is_file():
                state = json.loads(state_path.read_text(encoding="utf-8"))
                entry["project"] = state["project"]
                entry["proxy_url"] = \
                    f"http://{state['proxy_ip']}:{state['proxy_port']}"
                # 3-plane status (v2.2.0): HTTP :8080, DNS :53, SOCKS5 :1080.
                entry["planes"] = {
                    "http": f"{state['proxy_ip']}:{state['proxy_port']}",
                    "dns": (f"{state['proxy_ip']}:"
                            f"{int(state.get('dns_port') or 53)}"),
                    "socks5": (f"{state['proxy_ip']}:"
                               f"{int(state.get('socks_port') or 1080)}"),
                }
                if state.get("profile"):
                    entry["profile"] = state["profile"]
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
        as the tamper-evident audit receipt).

        v2.3.2 (fix 7): an EXPLICIT ``--scope`` (handle or manifest path —
        resolved via :meth:`normalize_scope_value`) that owns no
        ``enclave_state.json`` now FAILS with a non-zero error listing the
        known handles, instead of silently printing ``[+] enclave down``
        with rc=0 while the containers kept running. ``down(None)`` (the
        all-known form) still tears down every recorded enclave and stays
        rc=0 when there is simply nothing to tear down. v2.3.3 (Issue 2):
        ``handle`` may also be the EnclaveSession object itself (coerced
        via :func:`_coerce_handle`) — the agent lifecycle teardown passes
        the session it got from ``up()`` and must never silently skip."""
        resolved = self.normalize_scope_value(_coerce_handle(handle))
        handles = [resolved] if resolved else self._known_handles()
        rc = 0
        for h in handles:
            try:
                base = self.session_dir(h)
            except EnclaveError as exc:
                # A legacy dir name outside the handle charset: skip with a
                # warning instead of blocking teardown of the other enclaves.
                print(f"[-] skipping invalid enclave dir: {exc}",
                      file=sys.stderr)
                continue
            state_path = base / "enclave_state.json"
            if not state_path.is_file():
                if resolved is not None:
                    raise EnclaveError(
                        f"no enclave state for handle {h!r} — nothing to "
                        f"tear down; known enclaves: "
                        f"{', '.join(self._known_handles()) or '(none)'}")
                continue
            state = json.loads(state_path.read_text(encoding="utf-8"))
            session = EnclaveSession(
                handle=h, project=state["project"],
                compose_file=Path(state["compose_file"]), base_dir=base,
                manifest_path=Path(state["manifest_path"]),
                subnet=state["subnet"], proxy_ip=state["proxy_ip"],
                proxy_port=int(state["proxy_port"]),
                dns_port=int(state.get("dns_port") or 53),
                socks_port=int(state.get("socks_port") or 1080),
                audit_log_path=Path(state["audit_log_path"]),
                profile=str(state.get("profile") or ""),
                proxy_user=state.get("proxy_user", ""),
                runner_user=state.get("runner_user", ""),
            )
            session.env = self._compose_env(session)
            down_args = ["down", "--remove-orphans"]
            # Live-Docker Fix 3 (v2.2.0): compose profiles are NOT persisted
            # state — `docker compose up --profile reconftw` starts services
            # that a default-profile `down` would leave RUNNING, orphaned on
            # the deleted pentest_net. Mirror the up-time profile on teardown.
            if state.get("profile"):
                down_args = ["--profile", str(state["profile"]), *down_args]
            proc = self._compose(session, *down_args, capture=True,
                                 timeout=300)
            if proc.returncode != 0:
                rc = rc or proc.returncode
                print((proc.stderr or proc.stdout or "").strip()[-400:],
                      file=sys.stderr)
        return rc

    # ── one-shot sandboxed command ───────────────────────────────────────

    # Inside the reconftw runner container the shared runner data dir is
    # mounted at this exact path (docker-compose.yml: rhodawk-enclave-
    # reconftw environment RHODAWK_HOME). Host-side the SAME directory is
    # the runner data MOUNT ROOT <session>/runner-home — the compose volume
    # mounts $RHODAWK_RUNNER_DATA_DIR (staged as <session>/runner-home)
    # directly AT the container's $RHODAWK_HOME, so a bundle compiled under
    # runner_home()/... exists at RECONFTW_CONTAINER_HOME/<same-relative-
    # path> in the container. The bundle is compiled there, the container
    # writes outputs next to it, and sync_runner_outputs() maps everything
    # back into the canonical $RHODAWK_HOME/recon tree.
    # (Live-Docker Fix 1, v2.2.0: runner_home() previously returned
    # <session>/runner-home/.rhodawk — one level DEEPER than the mount
    # root — so the exec argv pointed -f/-i/-x/-o at paths that did not
    # exist inside the container and sync_runner_outputs() read a
    # directory the containers never wrote.)
    RECONFTW_CONTAINER_HOME = "/tmp/rhodawk-reconftw-home/.rhodawk"
    RECONFTW_SHIM = "/usr/local/bin/rhodawk-reconftw-entrypoint.sh"

    def runner_home(self, handle: str) -> Path:
        """The runner data dir EXACTLY as compose mounts it into the
        containers ($RHODAWK_RUNNER_DATA_DIR ↔ container $RHODAWK_HOME —
        /home/hunter/.rhodawk for rhodawk-runner,
        /tmp/rhodawk-reconftw-home/.rhodawk for rhodawk-enclave-reconftw)."""
        return self.session_dir(_coerce_handle(handle)) / "runner-home"

    def run_reconftw(self, manifest_path, target: str, mode: str = "r",
                     policy_path=None, build: bool = False,
                     subnet: str | None = None, proxy_ip: str | None = None,
                     port: int | None = None,
                     verify_audit: bool = True,
                     quiet: bool = False) -> tuple:
        """Full 80/80 reconFTW run STRICTLY inside the 3-plane enclave.

        Lifecycle: up(profile="reconftw") → compile the LOCKED bundle
        (reconftw_compiler: exit 3 on any scope-authority failure) →
        exec the runner shim with the bundle argv → verify the unified
        audit chain (fail-closed on tamper) → sync outputs back → down.

        Returns ``(rc, bundle, session)``; recon_truth.json/delta.json
        fusion happens in engine.py via recon_fusion.fuse_reconftw_outputs."""
        # Import lazily: the compiler is stdlib-only but keeps enclave.py
        # importable without it (wheel installs keep working).
        try:
            from rhodawk.tools.reconftw_compiler import (compile_bundle,
                                                         ReconftwCompilerError)
        except ImportError:
            from tools.reconftw_compiler import (compile_bundle,
                                                 ReconftwCompilerError)
        try:
            from rhodawk.tools.target_normalize import normalize_target
        except ImportError:
            try:
                from tools.target_normalize import normalize_target
            except ImportError:
                from target_normalize import normalize_target
        # Resolve + verify the manifest FIRST (exit 3 before any Docker).
        manifest = resolve_manifest_arg(str(manifest_path), self._home)
        # v2.3.2 (fix 8): normalize scheme://user@host:port/path inputs ONCE
        # here — reconftw.sh -d only accepts a bare host, the old code built
        # the bundle dir from the RAW target ("http://127.0.0.1:18080".replace
        # → "http://127_0_0_1:18080", a path docker bind-mounts reject) and
        # the compiler wrapped the scheme into "https://http://127.0.0.1:18080/"
        # (guaranteed fail-closed garbage). A trailing :port is dropped for
        # the run (compile_bundle still evaluates scope with the port when
        # given one, and native runs key dirs by recon_dirname).
        _norm_host, _norm_port = normalize_target(str(target or ""))
        run_target = _norm_host or str(target or "").strip().rstrip(".")
        session = None
        bundle = None
        rc = 1
        # v2.3.2 (fix 6): SIGTERM/SIGINT now raise KeyboardInterrupt so the
        # `finally` below ALWAYS tears the enclave down — a harness kill at
        # any point used to orphan all 3 containers (no finally on SIGTERM).
        _prev_handlers = _install_graceful_signal_handlers()
        try:
            session = self.up(manifest, policy_path=policy_path,
                              build=build, subnet=subnet, proxy_ip=proxy_ip,
                              port=port, quiet=True, profile="reconftw")
            # The bundle lives in the runner's mounted data dir so the
            # container reads the SAME bytes the host compiled. The mount
            # root IS the container's $RHODAWK_HOME, so the in-container
            # path of any bundle file is RECONFTW_CONTAINER_HOME/<rel>
            # (rel relative to runner_home()) — computed BEFORE the compile
            # so the cfg can render in-container resolvers paths.
            bundle_out = self.runner_home(session.handle) / "recon" / \
                run_target.replace(".", "_").strip("._-") / "reconftw_run"
            rel = bundle_out.relative_to(self.runner_home(session.handle))
            container_run_dir = f"{self.RECONFTW_CONTAINER_HOME}/{rel}"
            try:
                bundle = compile_bundle(
                    manifest, run_target, proxy_ip=session.proxy_ip,
                    http_port=session.proxy_port, dns_port=session.dns_port,
                    socks_port=session.socks_port,
                    out_dir=bundle_out, mode=mode,
                    overlay_path=policy_path,
                    container_base=container_run_dir)
            except ReconftwCompilerError as exc:
                print(f"[-] RECONFTW BLOCKED: {exc}", file=sys.stderr)
                return int(exc.code), bundle, session
            if bundle.run_dir != bundle_out:
                # Fail-closed: the exec argv below is derived from
                # container_run_dir — a compiler that landed anywhere else
                # would point reconftw.sh at files that do not exist inside
                # the container.
                raise EnclaveError(
                    f"reconftw bundle compiled at {bundle.run_dir} but the "
                    f"exec paths expect {bundle_out} — refusing to run "
                    "(fail-closed path mismatch)")
            # The (deliberately non-root) container UID must be able to
            # read the compiled bundle: align ownership with runner-home.
            runner_uid, _, runner_gid = session.runner_user.partition(":")
            try:
                for path in [bundle_out, *bundle_out.rglob("*")]:
                    os.chown(path, int(runner_uid), int(runner_gid))
            except (OSError, ValueError):
                pass  # non-root host: the invoking uid already owns them
            if not quiet:
                print(f"[sandbox] reconftw bundle locked: {bundle.run_dir} "
                      f"(mode -{bundle.mode}, modules off: "
                      f"{','.join(bundle.disabled_modules) or 'none'}"
                      f", dns subbrute: "
                      f"{'on (capped)' if bundle.subbrute_enabled else 'off'}"
                      ")")
            # Host-side bundle path -> in-container path under the runner
            # data mount (mount root == container $RHODAWK_HOME).
            # v2.3.2 fix (live-VPS): the canonical bundle argv, at the
            # IN-CONTAINER paths — and -i/-x only when the pattern lists are
            # non-empty (0-byte files fail upstream's `file` MIME check
            # before Phase 0: "[FAIL] Out of Scope file is not a text
            # file", rc=3). Scope stays enforced by the 3-plane PEP +
            # recon_fusion regardless of the argv.
            # v2.3.3 (Issue 4): NO `-o` on the argv — upstream modes.sh
            # output() deletes the /reconftw/Recon/<domain> workspace before
            # its post-run writers run (hotlist/.log/report + the RESULTS
            # summary → EMPTY_SURFACE). The workspace stays intact; the shim
            # syncs it into the bind-mounted out dir after reconftw.sh exits
            # (RHODAWK_RECONFTW_OUTPUT_DIR below).
            argv = [self.RECONFTW_SHIM, *bundle.reconftw_argv(
                base_dir=container_run_dir)]
            print(f"[sandbox] running FULL reconFTW inside the enclave "
                  f"(profile=reconftw, mode -{bundle.mode}) ...")
            # Live-Docker Fix 2 (v2.2.0): deliver the LOCKED proxychains
            # conf into the container at its IN-CONTAINER path — the
            # compiled bundle.env points at host-side paths that do not
            # exist there. The shim exports it as PROXYCHAINS_CONF_FILE
            # (proxychains-ng's own lookup) so every proxychains-wrapped
            # tool chains through Plane 3 Scoped SOCKS5, never an upstream
            # default conf.
            rc = self.exec_in_runner(
                session.handle, argv,
                extra_env={"RHODAWK_RECONFTW_PROXYCHAINS_CONF":
                           f"{container_run_dir}/proxychains.conf",
                           "RHODAWK_RECONFTW_OUTPUT_DIR":
                           f"{container_run_dir}/out"},
                service="rhodawk-enclave-reconftw")
            copied = []
            try:
                copied = self.sync_runner_outputs(session.handle)
            except OSError as exc:
                print(f"[sandbox] WARN: output mapping failed: {exc}",
                      file=sys.stderr)
            if not quiet and copied:
                print(f"[sandbox] outputs mapped back: {len(copied)} path(s)")
            if verify_audit:
                res = verify_audit_chain(session.audit_log_path)
                print(res.summary())
                if not res.valid:
                    print("[!] audit chain FAILED verification — treat this "
                          "run as compromised (fail-closed)", file=sys.stderr)
                    rc = rc or 1
            return rc, bundle, session
        finally:
            # Restore the caller's signal disposition FIRST, then tear the
            # enclave down (on a signal-driven KeyboardInterrupt this code
            # runs INSIDE the raise — the teardown itself must not be
            # re-interrupted by our own handler).
            _restore_signal_handlers(_prev_handlers)
            if session is not None:
                self.down(session.handle)
                if not quiet:
                    print("[sandbox] enclave down")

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
        # v2.3.2 (fix 6): same SIGTERM/SIGINT → KeyboardInterrupt contract as
        # run_reconftw — the finally: down() must run on any kill.
        _prev_handlers = _install_graceful_signal_handlers()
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
            _restore_signal_handlers(_prev_handlers)
            self.down(session.handle)
            print("[sandbox] enclave down")

    # ── output mapping ───────────────────────────────────────────────────

    def sync_runner_outputs(self, handle: str) -> list:
        """Map runner recon/findings outputs back into $RHODAWK_HOME
        (merge-copy, never deleting host-side data). Returns copied paths."""
        base = self.session_dir(_coerce_handle(handle))
        runner_home = base / "runner-home"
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
