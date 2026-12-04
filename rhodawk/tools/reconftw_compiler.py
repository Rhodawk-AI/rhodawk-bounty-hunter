#!/usr/bin/env python3
"""reconftw_compiler.py — deterministic manifest-to-reconFTW bundle
compiler (v2.2.0, Component 2B).

Transforms a SHA-256-verified ``CompiledScopeManifest`` into a locked,
self-contained reconFTW run bundle under
``$RHODAWK_HOME/recon/<target_slug>/reconftw_run/`` so FULL 80/80 reconFTW
runs strictly inside the air-gapped 3-Plane enclave with ZERO operator
choices leaking containment:

  Fail-closed verification (exit 3 on every failure mode):
    * manifest missing / unreadable / tampered (require_valid_hash=True);
    * target is a link-local / cloud-metadata endpoint
      (metadata_target_block_reason — 0 packets, 0 tools);
    * target is out of scope (ScopeChecker.from_manifest + explain).

  Generated bundle (0700 dir / 0600 files, deterministic bytes):
    targets.txt          the verified root target(s)
    in_scope.txt         -i allow patterns (manifest.allow_patterns)
    out_of_scope.txt     -x exclusion patterns (manifest.exclude_patterns)
    resolvers.txt        pinned to the PEP ONLY (Plane 2 DNS :53)
    resolvers_trusted.txt same pin, trusted pool slot
    proxychains.conf     strict_chain + proxy_dns + socks5 <pep> :1080
    rhodawk_reconftw.cfg deterministic reconFTW config: proxy on, upgrades
                         off, notifications/axiom off, rate limits capped to
                         manifest.max_rps, NMAP_OPTS TCP-connect through
                         Plane 3, mandatory scope headers recorded, and
                         reconFTW modules DISABLED from
                         manifest.excluded_classes (brute_force ->
                         BRUTESPRAY=false, osint/phishing -> OSINT/EMAILS
                         off, dos/fuzzing -> FUZZ off) and from RECON-only
                         modes (-r/-p/-s/-n/-z force every active-exploit
                         module off).

  build_reconftw_env()   safe_scanner_env()-based child env: LLM/H1/VCS/
                         cloud secrets stripped; approved recon keys
                         (PDCP_API_KEY, CHAOS_API_KEY, COLLAB_SERVER) and
                         the proxy transport vars pass through.

Nothing here touches CWD or site-packages: every output lands under
``$RHODAWK_HOME`` (``data_home()``). Pure stdlib — import-safe from the
lean core wheel.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:  # package import (installed wheel / repo root)
    from rhodawk._compat import data_home
    from rhodawk.contracts.scope import CompiledScopeManifest
    from rhodawk.tools.credentials import safe_scanner_env
    from rhodawk.tools.scope_checker import ScopeChecker, \
        metadata_target_block_reason
except ImportError:  # flat layout / direct script execution
    try:
        from _compat import data_home
        from contracts.scope import CompiledScopeManifest
        from tools.credentials import safe_scanner_env
        from tools.scope_checker import ScopeChecker, \
            metadata_target_block_reason
    except ImportError:
        # Script-mode bootstrap (python3 rhodawk/tools/reconftw_compiler.py):
        # put the package dir AND repo root on sys.path exactly like
        # chaos_egress_test.py does, then re-import.
        _here = Path(__file__).resolve()
        for _parent in (_here.parents[1], _here.parents[2]):
            if str(_parent) not in sys.path:
                sys.path.insert(0, str(_parent))
        from _compat import data_home
        from contracts.scope import CompiledScopeManifest
        from tools.credentials import safe_scanner_env
        from tools.scope_checker import ScopeChecker, \
            metadata_target_block_reason

__all__ = [
    "ReconftwCompilerError",
    "ReconftwBundle",
    "compile_bundle",
    "build_reconftw_env",
    "RECONFTW_EXIT_MANIFEST",
    "MODULE_DISABLE_MAP",
    "RECON_MODES",
    "ACTIVE_EXPLOIT_MODULES",
    "main",
]

# Exit 3 — matches CompiledScopeManifest / EnclaveOrchestrator convention:
# a scope-authority problem NEVER becomes a run with weakened containment.
RECONFTW_EXIT_MANIFEST = 3

# reconFTW run modes (reconftw.sh -<mode>): -r recon, -p passive,
# -s subs, -n osint, -z webscan... see reconFTW docs. The destructive /
# active-exploit modules are FORCED OFF for every recon-side mode;
# -a (all) and -w (webs) keep them UNLESS manifest.excluded_classes
# demands otherwise.
RECON_MODES = ("r", "p", "s", "n", "z")
WEB_MODES = ("w", "a")

# reconFTW config boolean module flags switched off per excluded class.
MODULE_DISABLE_MAP: dict = {
    "brute_force": ("BRUTESPRAY",),
    "credential_stuffing": ("BRUTESPRAY",),
    "password_spraying": ("BRUTESPRAY",),
    "social_engineering": ("OSINT", "EMAILS"),
    "osint": ("OSINT", "EMAILS"),
    "phishing": ("OSINT", "EMAILS"),
    "dos": ("FUZZ",),
    "ddos": ("FUZZ",),
    "fuzzing": ("FUZZ",),
}

# Forced-off module set for active_exploitation classes AND for recon-side
# modes (-r/-p/-s/-n/-z) — recon must never exploit.
ACTIVE_EXPLOIT_MODULES = ("VULNS_GENERAL", "SQLI", "XSS", "SSRF_CHECKS",
                          "BRUTESPRAY")

# Rate-limit config keys reconFTW consumes (capped to manifest.max_rps).
_RATE_KEYS = ("HTTPX_RATELIMIT", "FFUF_RATE", "NUCLEI_RATELIMIT",
              "KATANA_RATELIMIT")

# v2.3.3 (live-VPS Issue 3): upstream reconftw.cfg ships SUBBRUTE=true (and
# SUBPERMUTE/SUBREGEXPERMUTE=true) with DNSX_THREADS=100 / DNSX_RATE_LIMIT=500
# and a 6h DNS_BRUTE_TIMEOUT. Against the enclave's SINGLE Plane-2 DNS
# forwarder that is an unbounded multi-hour hammer (live: `timeout -k 10s 6h
# dnsx ... -t 100 -rl 500` spun at 5% CPU with ZERO audit-chain DNS queries
# while the run hung forever at `RUN sub_brute`). Heavy DNS bruteforce /
# permutation loops are therefore OFF by default and strictly capped when
# explicitly opted in via RHODAWK_RECONFTW_ENABLE_SUBBRUTE=1.
SUBBRUTE_ENV = "RHODAWK_RECONFTW_ENABLE_SUBBRUTE"
SUBBRUTE_DEFAULT_THREADS = 10          # upstream default is 100
SUBBRUTE_MAX_RATE_LIMIT = 50           # and 500 QPS — far past a local PEP
SUBBRUTE_TIMEOUT = "10m"               # upstream default is 6h
DNS_RESOLVE_TIMEOUT = "20m"            # upstream default is 4h


class ReconftwCompilerError(RuntimeError):
    """Fail-closed compiler refusal (manifest/target/policy). The ``code``
    attribute is the process exit code (3 = scope authority)."""

    def __init__(self, message: str, code: int = RECONFTW_EXIT_MANIFEST):
        super().__init__(message)
        self.code = int(code)


@dataclass
class ReconftwBundle:
    """The locked run bundle produced by :func:`compile_bundle`."""

    target: str
    run_dir: Path
    files: dict = field(default_factory=dict)   # name -> Path
    env: dict = field(default_factory=dict)     # build_reconftw_env() output
    proxy_ip: str = ""
    http_port: int = 8080
    dns_port: int = 53
    socks_port: int = 1080
    mode: str = "r"
    disabled_modules: tuple = ()
    manifest_sha256: str = ""
    max_rps: float = 5.0
    # v2.3.3 (live-VPS Issue 3): heavy DNS bruteforce state — False unless
    # RHODAWK_RECONFTW_ENABLE_SUBBRUTE=1 was set at compile time.
    subbrute_enabled: bool = False
    # v2.3.2 fix (live-VPS): reconftw.sh validates -i/-x with a MIME/text
    # check (`file`) that FAILS on 0-byte files ("inode/x-empty") BEFORE
    # Phase 0. A manifest with exclude_patterns=[] produced a 0-byte
    # out_of_scope.txt and every run died with "[FAIL] Out of Scope file is
    # not a text file" (rc=3). The artifact is still written on disk (audit
    # trail); the flag only controls whether it is PASSED on the argv —
    # scope stays fully enforced via the 3-plane PEP + recon_fusion.
    pass_in_scope_file: bool = True
    pass_out_of_scope_file: bool = True

    @property
    def cfg_path(self) -> Path:
        return self.files["rhodawk_reconftw.cfg"]

    @property
    def proxychains_path(self) -> Path:
        return self.files["proxychains.conf"]

    def reconftw_argv(self, out_dir: Path | None = None,
                      base_dir: str | Path | None = None) -> list:
        """The canonical reconftw.sh argument vector for this bundle.

        ``base_dir`` (v2.3.2 Live-Docker): rewrites the bundle-internal file
        references to the path the files live at WHERE THE ARGV IS USED
        (the in-container mount) while keeping the host-side defaults.

        v2.3.2 fix (live-VPS): ``-i`` / ``-x`` are passed ONLY when the
        underlying pattern list is non-empty — upstream validates them with
        a MIME/text check that fails on 0-byte files, so an empty
        ``manifest.exclude_patterns`` crashed the run before Phase 0. The
        files themselves always stay on disk.

        v2.3.3 fix (live-VPS Issue 4): ``-o`` is NEVER passed. Upstream
        modules/modes.sh calls core.sh output() (``cp -r`` + ``rm -rf`` of
        the /reconftw/Recon/<domain> workspace) BEFORE build_hotlist,
        the RESULTS summary, write_perf_summary (.log/) and
        generate_consolidated_report (report/) run — so passing ``-o`` deleted
        the workspace out from under those writers ("mkdir: cannot create
        directory '.tmp'", "hotlist.txt: No such file or directory",
        ".log/perf_summary.json: No such file or directory",
        "[FAIL] Failed to create directories: report") and the RESULTS
        summary read the already-deleted tree (Subdomains: 0 / Web hosts: 0
        → EMPTY_SURFACE). Without ``-o`` reconftw.sh keeps its default
        workspace intact for the WHOLE run; the enclave entrypoint shim
        syncs that workspace into the bind-mounted bundle output dir after
        reconftw.sh exits (RHODAWK_RECONFTW_OUTPUT_DIR, set by
        EnclaveOrchestrator.run_reconftw). ``out_dir`` is still accepted for
        backwards compatibility and only informs the shim via the caller."""
        base = str(base_dir).rstrip("/") if base_dir is not None \
            else str(self.run_dir)
        argv = ["-d", self.target, f"-{self.mode}",
                "-f", f"{base}/rhodawk_reconftw.cfg"]
        if self.pass_in_scope_file:
            argv += ["-i", f"{base}/in_scope.txt"]
        if self.pass_out_of_scope_file:
            argv += ["-x", f"{base}/out_of_scope.txt"]
        return argv


def _slug(target: str) -> str:
    """Safe single path component for the run dir (same contract as
    tools.target_normalize.recon_dirname, mirrored locally so this module
    stays import-standalone)."""
    host = str(target or "").strip().lower().rstrip(".")
    host = host.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("[") and "]" in host:          # IPv6 literal
        host = host[1:host.index("]")]
    elif host.count(":") == 1 and host.rsplit(":", 1)[1].isdigit():
        host = f"{host.rsplit(':', 1)[0]}_{host.rsplit(':', 1)[1]}"
    safe = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in host)
    return safe.strip("._-") or "unknown"


def _quote(value: str) -> str:
    """bash single-quote a value for the generated cfg (deterministic)."""
    return "'" + str(value).replace("'", "'\\''") + "'"


def _disabled_modules(excluded_classes, mode: str) -> tuple:
    """Deterministic set of reconFTW module flags to force off."""
    disabled: list = []
    for cls in excluded_classes or ():
        for module in MODULE_DISABLE_MAP.get(str(cls).strip().lower(), ()):
            if module not in disabled:
                disabled.append(module)
    if "active_exploitation" in {str(c).strip().lower()
                                 for c in (excluded_classes or ())} \
            or str(mode).strip().lower() in RECON_MODES:
        for module in ACTIVE_EXPLOIT_MODULES:
            if module not in disabled:
                disabled.append(module)
    return tuple(sorted(disabled))


def _render_cfg(bundle_meta: dict) -> str:
    """Deterministic rhodawk_reconftw.cfg bytes (sorted, commented)."""
    lines = [
        "# rhodawk_reconftw.cfg — LOCKED config generated by",
        "# rhodawk/tools/reconftw_compiler.py from the SHA-256-verified",
        "# CompiledScopeManifest (deterministic bytes; regenerate, never edit).",
        f"# manifest_sha256: {bundle_meta['manifest_sha256']}",
        f"# target: {bundle_meta['target']}   mode: -{bundle_meta['mode']}",
        "",
        "# ── containment: the 3-Plane PEP is the ONLY egress route ──",
        f"PROXY=true",
        f"proxy_url={_quote(bundle_meta['proxy_url'])}",
        # v2.3.2 (live-VPS P0): upstream reconftw.cfg documents proxy_url as
        # Burp-REPLAY-only — "does not carry scan traffic". The actual scan
        # transport is proxychains, gated by PROXYCHAINS=true: without it,
        # every proxychains-wrapped tool inside the air-gapped runner tried
        # DIRECT egress on internal pentest_net and failed. PROXYCHAINS_CONF
        # stays empty so proxychains' default lookup honors the
        # PROXYCHAINS_CONF_FILE the entrypoint shim exports (the locked
        # bundle conf: strict_chain → socks5 PEP:1080, proxy_dns).
        "PROXYCHAINS=true",
        'PROXYCHAINS_BIN=""',
        'PROXYCHAINS_CONF=""',
        # v2.3.2: pin DNS resolver selection to dnsx (Plane 2) — upstream's
        # "auto" mode calls _is_behind_nat() (undefined in the pinned
        # revision → "command not found" → DEGRADED runs); the enclave also
        # ships a build-time stub, this cfg key removes the caller entirely.
        "DNS_RESOLVER=dnsx",
        "",
        "# ── zero external mutation: no self-upgrade, no resolvers churn ──",
        "update_resolvers=false",
        "generate_resolvers=false",
        "upgrade_tools=false",
        "upgrade_before_running=false",
        "CHECK_UPDATES=false",
        "NOTIFICATION=false",
        "AXIOM=false",
        "",
        "# ── pinned resolvers: Plane 2 Scoped DNS ONLY ──",
        f"resolvers={_quote(bundle_meta['resolvers_path'])}",
        f"resolvers_trusted={_quote(bundle_meta['resolvers_trusted_path'])}",
        "",
        "# ── heavy DNS bruteforce: OFF by default (v2.3.3 live-VPS Issue 3) "
        "──",
        "# The ONLY resolver is the single Plane-2 forwarder — upstream's",
        "# SUBBRUTE=true + DNSX_THREADS=100 + DNSX_RATE_LIMIT=500 + a 6h",
        "# DNS_BRUTE_TIMEOUT hammered it with the full upstream wordlist and",
        "# stalled every -r/-z run at `RUN sub_brute` for hours. Opt in with",
        f"# {SUBBRUTE_ENV}=1 (caps below stay in force).",
        f"SUBBRUTE={'true' if bundle_meta['subbrute_enabled'] else 'false'}",
        "SUBPERMUTE=false",
        "SUBREGEXPERMUTE=false",
        "",
        "# ── dnsx concurrency/timeouts capped for the single Plane-2 "
        "forwarder ──",
        f"DNSX_THREADS={bundle_meta['dnsx_threads']}",
        f"DNSX_RATE_LIMIT={bundle_meta['dnsx_rate_limit']}",
        f"DNS_BRUTE_TIMEOUT={bundle_meta['dns_brute_timeout']}",
        f"DNS_RESOLVE_TIMEOUT={bundle_meta['dns_resolve_timeout']}",
        "",
        "# ── probe routing through Plane 1 (v2.3.3 follow-up) ──",
        "# favirecon_tech honors FAVIRECON_PROXY explicitly (unlike httpx/",
        "# katana/subfinder/nuclei, whose proxy wiring comes from the",
        "# entrypoint shim's $HOME/.config/<tool>/config.yaml files) —",
        "# without it favirecon probes die silently in air-gapped",
        "# pentest_net. NUCLEI_TEMPLATES_PATH pinned to the in-container",
        "# default so the explicit `-t $NUCLEI_TEMPLATES_PATH` reconftw",
        "# passes resolves even if upstream config drifts; the shim",
        "# repairs the $HOME/nuclei-templates link when needed.",
        f"FAVIRECON_PROXY={_quote(bundle_meta['favirecon_proxy'])}",
        'NUCLEI_TEMPLATES_PATH="$HOME/nuclei-templates"',
        "",
        "# ── rate limits capped to manifest.max_rps ──",
    ]
    for key in _RATE_KEYS:
        lines.append(f"{key}={bundle_meta['rates'][key]}")
    lines += [
        "",
        "# ── nmap: non-root TCP-connect scan through Plane 3 SOCKS5 ──",
        f"NMAP_OPTS={_quote(bundle_meta['nmap_opts'])}",
        "",
        "# ── mandatory scope headers (also stamped by the PEP for in-scope"
        " hosts) ──",
        f"RHODAWK_MANDATORY_HEADERS={_quote(bundle_meta['mandatory_headers'])}",
        "",
        "# ── modules force-disabled by manifest.excluded_classes / mode ──",
    ]
    for module in bundle_meta["disabled_modules"]:
        lines.append(f"{module}=false")
    if not bundle_meta["disabled_modules"]:
        lines.append("# (no module exclusions in the manifest for this mode)")
    return "\n".join(lines) + "\n"


def _render_proxychains(proxy_ip: str, socks_port: int) -> str:
    return (
        "# proxychains.conf — LOCKED bundle file (reconftw_compiler.py).\n"
        "# Strict chain: EVERY TCP connection goes through the Plane 3\n"
        "# Scoped SOCKS5 forwarder; proxy_dns resolves through it too so\n"
        "# no tool ever queries an external resolver directly.\n"
        "strict_chain\n"
        "proxy_dns\n"
        "quiet_mode\n"
        "tcp_read_time_out 15000\n"
        "tcp_connect_time_out 8000\n"
        "[ProxyList]\n"
        f"socks5 {proxy_ip} {socks_port}\n"
    )


def compile_bundle(manifest_path, target: str,
                   proxy_ip: str | None = None,
                   http_port: int = 8080, dns_port: int = 53,
                   socks_port: int = 1080,
                   home: Path | None = None,
                   out_dir: Path | None = None,
                   mode: str = "r",
                   overlay_path=None,
                   container_base: str | Path | None = None) -> ReconftwBundle:
    """Verify the scope authority + target, then emit the locked bundle.

    Raises :class:`ReconftwCompilerError` (code 3) on every fail-closed
    path: missing/tampered manifest, metadata target, out-of-scope target,
    missing policy overlay.

    ``container_base`` (Live-Docker Fix 2, v2.2.0): when the bundle is
    compiled FOR a container run, the run dir is bind-mounted at a
    DIFFERENT absolute path inside the container (the runner data mount
    root is the container's $RHODAWK_HOME). Pass that in-container run-dir
    path and the cfg renders bundle-internal references (resolvers,
    resolvers_trusted) at paths that EXIST in the container; the bundle
    files themselves still land on the host-side ``out_dir``. Omit it (or
    pass None) for host-side runs — the cfg then references the host-side
    paths exactly as before (bytes stay deterministic given the same
    inputs + container_base)."""
    mode = str(mode or "r").strip().lower()
    if mode not in RECON_MODES + WEB_MODES:
        raise ReconftwCompilerError(
            f"unsupported reconFTW mode -{mode} (expected one of "
            f"{', '.join(RECON_MODES + WEB_MODES)})", RECONFTW_EXIT_MANIFEST)

    manifest_file = Path(str(manifest_path or "")).expanduser()
    if not str(manifest_path or "").strip():
        raise ReconftwCompilerError(
            "no scope manifest provided — pass --scope <handle|path> "
            "(fail-closed: reconFTW never runs without a verified "
            "manifest)", RECONFTW_EXIT_MANIFEST)
    try:
        manifest = CompiledScopeManifest.load(str(manifest_file),
                                              require_valid_hash=True)
    except FileNotFoundError:
        raise ReconftwCompilerError(
            f"scope manifest not found: {manifest_file} "
            "(fail-closed, never falls back)", RECONFTW_EXIT_MANIFEST) from None
    except ValueError as exc:
        raise ReconftwCompilerError(
            f"scope manifest failed SHA-256 integrity validation: "
            f"{manifest_file} ({exc})", RECONFTW_EXIT_MANIFEST) from None
    except OSError as exc:
        raise ReconftwCompilerError(
            f"scope manifest unreadable: {manifest_file} ({exc})",
            RECONFTW_EXIT_MANIFEST) from None

    # ── target authorization (fail closed BEFORE any file/dir is created)
    raw_target = str(target or "").strip().rstrip(".")
    if not raw_target:
        raise ReconftwCompilerError(
            "no target given — reconftw -d requires the verified root "
            "target", RECONFTW_EXIT_MANIFEST)
    # v2.3.2 (fix 8 / hidden issue H4): normalize scheme://user@host:port/
    # path inputs. The old code evaluated scope as
    # f"https://{raw_target}/" — for `http://127.0.0.1:18080` that rendered
    # the nonsense URL "https://http://127.0.0.1:18080/" (guaranteed
    # fail-closed error) and `-d http://...` which upstream reconftw.sh
    # cannot parse. The bare host drives -d / targets.txt; a preserved
    # :port still participates in scope evaluation so host:port-narrowed
    # manifest rules keep working.
    try:
        from rhodawk.tools.target_normalize import normalize_target
    except ImportError:
        try:
            from tools.target_normalize import normalize_target
        except ImportError:
            from target_normalize import normalize_target
    _norm_host, _norm_port = normalize_target(raw_target)
    if _norm_host:
        if _norm_port and ":" in _norm_host:      # bracketed IPv6
            scope_target = f"[{_norm_host}]:{_norm_port}"
        elif _norm_port:
            scope_target = f"{_norm_host}:{_norm_port}"
        else:
            scope_target = _norm_host
        run_target = _norm_host
    else:
        scope_target = raw_target
        run_target = raw_target
    meta_block = metadata_target_block_reason(scope_target)
    if meta_block:
        raise ReconftwCompilerError(
            f"FORBIDDEN target {scope_target!r}: {meta_block} "
            "(fail-closed: link-local/cloud metadata is never a recon "
            "target)", RECONFTW_EXIT_MANIFEST)
    checker = ScopeChecker.from_manifest(manifest)
    try:
        decision = checker.explain(f"https://{scope_target}/")
    except Exception as exc:
        raise ReconftwCompilerError(
            f"target {scope_target!r} failed scope evaluation: "
            f"{type(exc).__name__}", RECONFTW_EXIT_MANIFEST) from None
    if not decision.get("in_scope"):
        raise ReconftwCompilerError(
            f"OUT-OF-SCOPE target {scope_target!r}: "
            f"{decision.get('reason', 'not on the manifest allowlist')} "
            "(fail-closed: reconFTW never runs against an unauthorized "
            "target)", RECONFTW_EXIT_MANIFEST)
    if overlay_path:
        try:
            from rhodawk.proxy.config import load_policy_overlay
        except ImportError:
            from proxy.config import load_policy_overlay
        load_policy_overlay(overlay_path)   # strict: missing/invalid -> 3

    # ── bundle paths (STRICTLY under $RHODAWK_HOME) ──────────────────────
    base = Path(home).expanduser() if home is not None else data_home()
    run_dir = (Path(out_dir).expanduser() if out_dir
               else base / "recon" / _slug(run_target) / "reconftw_run")
    run_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(run_dir, 0o700)
    except OSError:
        pass

    pep_ip = str(proxy_ip or os.environ.get("RHODAWK_PROXY_IP")
                 or "127.0.0.1").strip()
    http_port = int(http_port)
    dns_port = int(dns_port)
    socks_port = int(socks_port)

    def _write(name: str, content: str) -> Path:
        path = run_dir / name
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path

    files: dict = {}
    files["targets.txt"] = _write("targets.txt", run_target + "\n")
    files["in_scope.txt"] = _write(
        "in_scope.txt",
        "".join(f"{p}\n" for p in manifest.allow_patterns))
    files["out_of_scope.txt"] = _write(
        "out_of_scope.txt",
        "".join(f"{p}\n" for p in manifest.exclude_patterns))
    files["resolvers.txt"] = _write("resolvers.txt", f"{pep_ip}\n")
    files["resolvers_trusted.txt"] = _write(
        "resolvers_trusted.txt", f"{pep_ip}\n")
    files["proxychains.conf"] = _write(
        "proxychains.conf", _render_proxychains(pep_ip, socks_port))

    max_rps = float(manifest.max_rps or 5.0)
    rate_cap = max(1, int(math.floor(max_rps))) if max_rps > 0 else 1
    # v2.3.3 (Issue 3): subbrute opt-in + conservative caps for the single
    # Plane-2 forwarder (env flag ONLY — never a CLI default).
    subbrute_enabled = os.environ.get(SUBBRUTE_ENV, "").strip().lower() \
        in ("1", "true", "yes", "on")
    dnsx_rate_limit = min(rate_cap, SUBBRUTE_MAX_RATE_LIMIT)
    headers = "; ".join(f"{k}: {v}" for k, v in
                        (manifest.mandatory_headers or {}).items())
    # Bundle-internal cfg references must resolve WHERE THE CFG IS READ.
    # For a container run that is the in-container mount path
    # (container_base); for a host-side run the host path (unchanged).
    container_base = str(container_base or "").rstrip("/")
    if container_base:
        resolvers_ref = f"{container_base}/resolvers.txt"
        resolvers_trusted_ref = f"{container_base}/resolvers_trusted.txt"
    else:
        resolvers_ref = str(files["resolvers.txt"])
        resolvers_trusted_ref = str(files["resolvers_trusted.txt"])
    bundle_meta = {
        "manifest_sha256": manifest.manifest_sha256,
        "target": scope_target,
        "mode": mode,
        "proxy_url": f"http://{pep_ip}:{http_port}/",
        # v2.3.3 follow-up: Plane 1 URL for favirecon's FAVIRECON_PROXY
        # (no trailing slash — upstream cfg example form).
        "favirecon_proxy": f"http://{pep_ip}:{http_port}",
        "resolvers_path": resolvers_ref,
        "resolvers_trusted_path": resolvers_trusted_ref,
        "rates": {key: rate_cap for key in _RATE_KEYS},
        "nmap_opts": f"-sT -Pn --proxies socks5://{pep_ip}:{socks_port}",
        "mandatory_headers": headers,
        "disabled_modules": _disabled_modules(manifest.excluded_classes,
                                              mode),
        "subbrute_enabled": subbrute_enabled,
        "dnsx_threads": SUBBRUTE_DEFAULT_THREADS,
        "dnsx_rate_limit": dnsx_rate_limit,
        "dns_brute_timeout": SUBBRUTE_TIMEOUT,
        "dns_resolve_timeout": DNS_RESOLVE_TIMEOUT,
    }
    files["rhodawk_reconftw.cfg"] = _write(
        "rhodawk_reconftw.cfg", _render_cfg(bundle_meta))

    bundle = ReconftwBundle(
        target=run_target, run_dir=run_dir, files=files,
        proxy_ip=pep_ip, http_port=http_port, dns_port=dns_port,
        socks_port=socks_port, mode=mode,
        disabled_modules=bundle_meta["disabled_modules"],
        manifest_sha256=manifest.manifest_sha256, max_rps=max_rps,
        subbrute_enabled=subbrute_enabled,
        pass_in_scope_file=bool(manifest.allow_patterns),
        pass_out_of_scope_file=bool(manifest.exclude_patterns))
    bundle.env = build_reconftw_env(bundle)
    return bundle


def build_reconftw_env(bundle: ReconftwBundle,
                       extra: dict | None = None) -> dict:
    """The reconFTW child env: safe_scanner_env() strips LLM/H1/VCS/cloud
    secrets while approved recon keys (PDCP_API_KEY, CHAOS_API_KEY) and the
    proxy transport vars pass through, then the PEP transport + locked
    bundle wiring is stamped on top."""
    proxy_url = f"http://{bundle.proxy_ip}:{bundle.http_port}"
    env = safe_scanner_env({
        "RHODAWK_SCOPE_MANIFEST": str(bundle.manifest_sha256),
        "RHODAWK_RECONFTW_RUN_DIR": str(bundle.run_dir),
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": f"localhost,127.0.0.1,{bundle.proxy_ip}",
        "no_proxy": f"localhost,127.0.0.1,{bundle.proxy_ip}",
    })
    env["RHODAWK_RECONFTW_PROXYCHAINS_CONF"] = str(
        bundle.files.get("proxychains.conf", ""))
    if extra:
        env.update({k: v for k, v in extra.items() if v is not None})
    return env


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="reconftw_compiler.py",
        description="Compile a verified CompiledScopeManifest into a locked "
                    "reconFTW run bundle (fail-closed, exit 3 on every "
                    "scope-authority failure)")
    parser.add_argument("--scope", required=True,
                        help="Manifest path (SHA-256 verified, fail-closed)")
    parser.add_argument("--target", required=True,
                        help="Verified root target (-d)")
    parser.add_argument("--mode", default="r",
                        help=f"reconftw.sh run mode "
                             f"({', '.join(RECON_MODES + WEB_MODES)}); "
                             "default r")
    parser.add_argument("--proxy-ip", default="",
                        help="PEP IP (default $RHODAWK_PROXY_IP or 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--socks-port", type=int, default=1080)
    parser.add_argument("--home", default="",
                        help="RHODAWK_HOME override (default $RHODAWK_HOME)")
    parser.add_argument("--out-dir", default="",
                        help="Bundle output dir override")
    parser.add_argument("--policy", default="",
                        help="Optional ProxyPolicyOverlay JSON (validated "
                             "strictly)")
    parser.add_argument("--container-base", default="",
                        help="In-container run-dir path (container runs "
                             "only): cfg bundle-internal paths render under "
                             "it; default keeps host-side paths")
    parser.add_argument("--print", action="store_true", dest="print_json",
                        help="Print the bundle summary as JSON")
    args = parser.parse_args(argv)
    try:
        bundle = compile_bundle(
            args.scope, args.target, proxy_ip=args.proxy_ip or None,
            http_port=args.http_port, dns_port=args.dns_port,
            socks_port=args.socks_port,
            home=Path(args.home) if args.home else None,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            mode=args.mode, overlay_path=args.policy or None,
            container_base=args.container_base or None)
    except ReconftwCompilerError as exc:
        print(f"[-] reconftw compile BLOCKED: {exc}", file=sys.stderr)
        return exc.code
    if args.print_json:
        print(json.dumps({
            "target": bundle.target,
            "run_dir": str(bundle.run_dir),
            "files": {k: str(v) for k, v in sorted(bundle.files.items())},
            "mode": bundle.mode,
            "disabled_modules": list(bundle.disabled_modules),
            "manifest_sha256": bundle.manifest_sha256,
            "reconftw_argv": bundle.reconftw_argv(),
        }, indent=2, sort_keys=True))
    else:
        print(f"[+] reconftw bundle locked: {bundle.run_dir}")
        for name, path in sorted(bundle.files.items()):
            print(f"    {name}: {path}")
        if bundle.disabled_modules:
            print(f"    modules disabled: "
                  f"{', '.join(bundle.disabled_modules)}")
        # v2.3.3 (Issue 3): always surface the heavy-DNS-bruteforce state so
        # operator behavior is 100% transparent. (Computed OUTSIDE the
        # f-string — multiline expressions inside braces are a PEP 701
        # py3.12-only syntax and SyntaxError on 3.10/3.11.)
        if bundle.subbrute_enabled:
            subbrute_state = (
                "ENABLED (capped: threads={}, rate={}, timeout={})".format(
                    SUBBRUTE_DEFAULT_THREADS,
                    min(int(bundle.max_rps or 1), SUBBRUTE_MAX_RATE_LIMIT),
                    SUBBRUTE_TIMEOUT))
        else:
            subbrute_state = f"disabled (set {SUBBRUTE_ENV}=1 to opt in)"
        print(f"    dns bruteforce (subbrute): {subbrute_state}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
