#!/usr/bin/env python3
"""
Bug Bounty Hunt Orchestrator
Main script that chains target selection, recon, scanning, and reporting.

Usage:
    python3 hunt.py                         # Full pipeline: select targets + hunt
    python3 hunt.py --target <domain>       # Hunt a specific target
    python3 hunt.py --quick --target <domain>  # Quick scan mode
    python3 hunt.py --recon-only --target <domain>  # Only run recon
    python3 hunt.py --scan-only --target <domain>   # Only run vuln scanner (requires prior recon)
    python3 hunt.py --status                # Show current progress
    python3 hunt.py --setup-wordlists       # Download common wordlists
    python3 hunt.py --cve-hunt --target <domain>   # Focused nuclei CVE sweep
    python3 hunt.py --zero-day --target <domain>   # Run zero-day fuzzer
    python3 hunt.py --graphql --target <domain>    # Auto GraphQL audit when endpoints found
    python3 hunt.py --skip-leads --target <domain> # Skip lead_board ingest + EOL after recon
"""

import argparse
import itertools
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import uuid as _uuid
from datetime import datetime

# v2.3.0: which() lookup used by the sqlmap agent wrappers.
shutil_which = shutil.which

# Auth session is bundled into the package; importable when run as a script
# because tools/__init__.py is present.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools.auth_session import AuthSession, add_cli_args, session_from_args  # noqa: E402
from tools.banner import print_banner  # noqa: E402
from tools.credentials import safe_scanner_env  # noqa: E402
from tools.scope_checker import ScopeChecker, ScopeError  # noqa: E402
try:  # THE canonical target -> artifact-slug mapping (host:port -> host_port)
    from tools.target_normalize import target_slug as _canon_target_slug
except ImportError:  # package-qualified (`from rhodawk.tools import hunt`)
    from rhodawk.tools.target_normalize import target_slug as _canon_target_slug  # noqa: E402
try:
    from rhodawk._compat import get_env, ensure_home_migrated
except ImportError:  # flat / script execution — resolve package dir
    import os as _compat_os, sys as _compat_sys
    _compat_dir = _compat_os.path.abspath(__file__)
    for _ in range(2):
        _compat_dir = _compat_os.path.dirname(_compat_dir)
    if _compat_dir not in _compat_sys.path:
        _compat_sys.path.insert(0, _compat_dir)
    from _compat import get_env, ensure_home_migrated

# Process-wide AuthSession. Populated in main() once flags are parsed and
# read by run_recon / run_vuln_scan so every subprocess inherits the same
# session env vars. (Plain assignment — kept 3.9-compatible; the codebase
# elsewhere uses 3.10+ union syntax but hunt.py historically did not.)
_AUTH_SESSION = None

# Process-wide scope enforcement for the DIRECT CLI path (python3 tools/hunt.py).
# The agent path enforces scope in agent.ToolDispatcher and the MCP path in its
# adapters; this closes the third entrypoint so a direct CLI invocation can't
# emit out-of-scope traffic. It uses the SAME ScopeChecker class — never a second
# implementation. None means "no scope configured" (legacy behavior + a loud
# warning); when set, out-of-scope base targets are refused before any subprocess
# spawns and recon-discovered URL files are filtered before scanners read them.
_SCOPE_CHECKER = None

# Recon-output files later scanners read. Mirrors
# agent.ToolDispatcher._filter_recon_urls_to_scope and the MCP adapters so all
# three entrypoints filter the same set.
_RECON_URL_RELPATHS = (
    ("urls", "all.txt"),
    ("urls", "with_params.txt"),
    ("urls", "js_files.txt"),
    ("urls", "api_endpoints.txt"),
    ("urls", "graphql.txt"),
    ("live", "urls.txt"),
)


def set_scope_checker(checker) -> None:
    """Install the process-wide ScopeChecker for the direct CLI path."""
    global _SCOPE_CHECKER
    _SCOPE_CHECKER = checker


def _scope_blocks_target(domain) -> bool:
    """True if scope is configured and this base target is out of scope.

    Fail-closed for every target type when a scope is configured:
      - domain / single IP: checked directly against the allowlist.
      - CIDR: every expanded host must be in scope, else refuse (a domain-only
        scope therefore cannot authorize a CIDR sweep).
      - list file: every entry must be in scope, else refuse.
    """
    if _SCOPE_CHECKER is None:
        return False

    ttype = detect_target_type(domain)

    if ttype == "cidr":
        try:
            hosts = expand_cidr(domain)
        except ValueError as exc:
            log("err", f"BLOCKED: CIDR {domain} unusable under scope enforcement: {exc}")
            return True
        oos = [h for h in hosts if not _SCOPE_CHECKER.is_in_scope(f"https://{h}")]
        if oos:
            log("err", f"BLOCKED: {len(oos)}/{len(hosts)} host(s) in {domain} are out of "
                       "scope — refusing (add matching IP/CIDR scope rules)")
            return True
        return False

    if ttype == "list":
        try:
            with open(domain, "r", encoding="utf-8") as f:
                entries = [ln.strip() for ln in f
                           if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError as exc:
            log("err", f"BLOCKED: cannot read target list {domain} under scope enforcement: {exc}")
            return True
        oos = [e for e in entries
               if not _SCOPE_CHECKER.is_in_scope(e if "://" in e else f"https://{e}")]
        if oos:
            log("err", f"BLOCKED: {len(oos)}/{len(entries)} host(s) in list {domain} are out "
                       "of scope — refusing")
            return True
        return False

    candidate = domain if "://" in domain else f"https://{domain}"
    if not _SCOPE_CHECKER.is_in_scope(candidate):
        log("err", f"BLOCKED: {domain} is out of scope — refusing (scope enforcement on)")
        return True
    return False


def _filter_recon_scope(domain) -> None:
    """Drop out-of-scope URLs from recon files in place (no-op if scope unset)."""
    if _SCOPE_CHECKER is None:
        return
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        return
    for parts in _RECON_URL_RELPATHS:
        f = os.path.join(recon_dir, *parts)
        if os.path.isfile(f):
            try:
                _SCOPE_CHECKER.filter_file(f)
            except OSError:
                continue


def _normalize_argv(argv):
    if not argv:
        return argv
    if argv[0] in {"help", "-help"}:
        return ["--help", *argv[1:]]
    return ["--help" if item == "-help" else item for item in argv]


# ── Target type detection (FQDN / single IP / CIDR) ──────────────────────────

MAX_CIDR_HOSTS = 254

def detect_target_type(target: str) -> str:
    """Return 'list', 'local', 'cidr', 'ip', or 'domain'.

    'list'  = path to a readable file of pre-resolved hosts (one per line).
    'local' = loopback / RFC-1918 / *.local — no public subdomain enum.
    Delegates to tools.target_normalize so the shell, engine.py and hunt.py all
    classify a target identically (it normalizes scheme/port first, so
    'http://10.0.0.5:3000/' is 'local', not 'domain').
    """
    from tools.target_normalize import detect_target_type as _dtt
    return _dtt(target)


def expand_cidr(cidr: str, max_hosts: int = MAX_CIDR_HOSTS) -> list[str]:
    """Expand CIDR to host IPs, rejecting ranges larger than max_hosts."""
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(host) for host in itertools.islice(net.hosts(), max_hosts + 1)]

    if len(hosts) > max_hosts:
        raise ValueError(
            f"CIDR {cidr} expands beyond the supported limit of {max_hosts} hosts; "
            "use /24 or smaller ranges"
        )

    if not hosts:
        return [str(net.network_address)]
    return hosts

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(TOOLS_DIR)
# Runtime data home: $RHODAWK_HOME when set, else ~/.rhodawk. The install
# directory is deliberately NOT used as a fallback: honoring writability of
# BASE_DIR made a plain `pytest` run (and any hunt from a git clone) write
# recon/findings/targets into the source tree, which then leaked into built
# wheels (release audit R-01). BASE_DIR stays read-only (wordlists, tools).
def _bh_home():
    env = get_env("RHODAWK_HOME")
    if env:
        return os.path.expanduser(env)
    return os.path.join(os.path.expanduser("~"), ".rhodawk")
_DATA_HOME = _bh_home()
TARGETS_DIR = os.path.join(_DATA_HOME, "targets")
RECON_DIR = os.path.join(_DATA_HOME, "recon")
FINDINGS_DIR = os.path.join(_DATA_HOME, "findings")
REPORTS_DIR = os.path.join(_DATA_HOME, "reports")
# Wordlists are read-only data shipped with the package, always package-relative.
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")


def _validate_domain_for_path(domain: str) -> str:
    """Reject anything that isn't a plain path segment before it touches
    os.path.join — closes the path-traversal gap in SECURITY-REVIEW-
    2026-08-22.md finding #0/#7 (domain flowing unsanitized into
    RECON_DIR/FINDINGS_DIR joins)."""
    if not domain or "/" in domain or "\\" in domain or ".." in domain:
        raise ValueError(f"invalid domain for path resolution: {domain!r}")
    return domain


def _findings_slug(domain: str) -> str:
    """THE canonical findings-directory slug — tools.target_normalize.
    target_slug, the same host:port -> host_port mapping recon_engine.sh /
    engine.py / agent.py / telemetry key the run under.

    run_secret_hunt / run_param_discovery / run_post_param_discovery (and
    the other scanner helpers below) used to join the RAW domain into
    FINDINGS_DIR, so any host:port target (127.0.0.1:3001,
    api.example.com:8443, ...) split its artifacts across
    findings/127.0.0.1:3001/ AND findings/127.0.0.1_3001/ — downstream
    validate/report/telemetry, which walk the normalized slug, lost half
    the outputs. Only the DIRECTORY key normalizes: RHODAWK_TARGET keeps
    carrying the real host:port so _scope_gate.sh manifest verification
    still validates the actual host/port (fail-closed behavior unchanged)."""
    domain = _validate_domain_for_path(domain)
    slug = _canon_target_slug(domain)
    if not slug:
        raise ValueError(f"invalid domain for path resolution: {domain!r}")
    return slug


# Characters that have meaning to /bin/sh. A target is a hostname, IP, CIDR,
# or file path — none of these legitimately contain any of them. Rejecting the
# set closes the command-injection gap in issue #153: user-controlled targets
# flow into shell=True recon/scan/cve/zero-day/graphql/lead-board strings, and
# $(), backticks, ;, |, & etc. were being evaluated by the shell.
_TARGET_DENY = frozenset(" \t\r\n$`;|&<>(){}[]!*?~\"'\\")


def _validate_target(target: str) -> str:
    """Reject any target carrying shell metacharacters or whitespace before it
    reaches a shell=True command string. Hostnames, IPs, CIDRs (`/`), and unix
    file paths (`/`, `.`, `-`, `_`) all pass; injection payloads do not."""
    if not target or len(target) > 255:
        raise ValueError(f"invalid target: {target!r}")
    bad = _TARGET_DENY & set(target)
    if bad:
        raise ValueError(
            f"invalid target {target!r}: contains disallowed "
            f"character(s) {''.join(sorted(bad))!r}"
        )
    return target


def _resolve_recon_dir(domain: str) -> str:
    domain = _validate_domain_for_path(domain)
    # C10: a host:port target keys its own recon dir (127.0.0.1:8082 ->
    # 127.0.0.1_8082) so two ports on one host never overwrite each other;
    # portless targets keep today's path (same keying as engine.py's
    # recon_dirname and recon_engine.sh).
    try:
        from tools.target_normalize import normalize_target as _norm
        host, port = _norm(domain)
        if port and host:
            domain = f"{host}_{port}"
    except Exception:
        pass
    return os.path.join(RECON_DIR, domain)


def _resolve_findings_dir(domain: str, create: bool = False) -> str:
    slug = _findings_slug(domain)
    path = os.path.join(FINDINGS_DIR, slug)
    if create:
        os.makedirs(path, exist_ok=True)
    return path


def _activate_recon_session(
    domain: str, requested_session_id: str = "latest", create: bool = False
) -> tuple[str, str]:
    """Resolve (and optionally create) a session directory under
    RECON_DIR/<domain>/sessions/<session_id>/, for agent.py's --resume
    support. Session IDs sort lexicographically by creation time (ISO
    timestamp prefix), so 'latest' is just the last directory name."""
    domain = _validate_domain_for_path(domain)
    # Fix 3 (v2.3.0): key session dirs under the SAME normalized directory as
    # every other artifact (_resolve_recon_dir: 127.0.0.1:18080 →
    # 127.0.0.1_18080, matching recon_engine.sh and telemetry.py). The raw
    # host:port path used to fragment `rhodawk status` into three entries
    # (127.0.0.1 / 127.0.0.1:18080 / 127.0.0.1_18080) for one run and broke
    # recon_truth.json lookups from the agent.
    sessions_dir = os.path.join(_resolve_recon_dir(domain), "sessions")

    if create and requested_session_id in (None, "latest", ""):
        session_id = f"{datetime.now().strftime('%Y%m%dT%H%M%S%f')}-{_uuid.uuid4().hex[:8]}"
        session_dir = os.path.join(sessions_dir, session_id)
        os.makedirs(session_dir, exist_ok=True)
        return session_id, session_dir

    if not os.path.isdir(sessions_dir):
        raise ValueError(f"no sessions exist for domain {domain!r}")
    existing = sorted(
        d for d in os.listdir(sessions_dir) if os.path.isdir(os.path.join(sessions_dir, d))
    )
    if not existing:
        raise ValueError(f"no sessions exist for domain {domain!r}")

    if requested_session_id in (None, "latest", ""):
        session_id = existing[-1]
    elif requested_session_id in existing:
        session_id = requested_session_id
    else:
        raise ValueError(f"unknown session id {requested_session_id!r} for domain {domain!r}")

    session_dir = os.path.join(sessions_dir, session_id)
    if create:
        os.makedirs(session_dir, exist_ok=True)
    return session_id, session_dir

# Colors
GREEN = "\033[0;32m"
RED = "\033[0;31m"
YELLOW = "\033[1;33m"
CYAN = "\033[0;36m"
BOLD = "\033[1m"
NC = "\033[0m"


def log(level, msg):
    colors = {"ok": GREEN, "err": RED, "warn": YELLOW, "info": CYAN}
    symbols = {"ok": "+", "err": "-", "warn": "!", "info": "*"}
    print(f"{colors.get(level, '')}{BOLD}[{symbols.get(level, '*')}]{NC} {msg}")


def run_cmd(cmd, cwd=None, timeout=600, env=None):
    """Run a command and return (success, output).

    `cmd` should be an argv LIST (executed with shell=False) whenever any part
    is user/target-derived — that is injection-safe. A plain string is still
    accepted (shell=True) for callers that need shell builtins like
    `command -v` with fully hardcoded arguments; never pass interpolated
    untrusted input as a string.

    `env` defaults to safe_scanner_env() (v2.0.8 audit sweep §3.1: this spawn
    used to inherit the FULL os.environ — GITHUB_TOKEN, H1_API_TOKEN and any
    other operator secret reached the wordlist downloader, target_selector,
    lead_board, the injection-hunt runner and the WAF analyzer). An explicit
    caller-supplied `env` dict is honored verbatim, matching the existing
    redaction contract (the caller owns full replacement, as in engine.py's
    full_env=True path).

    Uses process groups (os.setsid) so that on timeout the entire child tree
    is killed via os.killpg, preventing orphan processes from accumulating
    during long-running hunts.
    """
    use_shell = isinstance(cmd, str)
    proc = None
    if env is None:
        env = safe_scanner_env()
    try:
        proc = subprocess.Popen(
            cmd, shell=use_shell, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, cwd=cwd, env=env, start_new_session=True,
        )
        stdout, _ = proc.communicate(timeout=timeout)
        return proc.returncode == 0, stdout or ""
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.wait()
        return False, f"Command timed out after {timeout}s: {str(cmd)[:120]}"
    except Exception as e:
        if proc is not None:
            _kill_process_group(proc)
        return False, f"Command failed ({type(e).__name__}): {e}"


def _kill_process_group(proc):
    """SIGKILL the child's ENTIRE process group (child + grandchildren).

    start_new_session=True makes the child a session/group leader, so one
    killpg reaches every grandchild (subfinder's worker pool, httpx, nuclei
    templates...) — a bare proc.kill() leaves those alive, and they keep
    emitting network traffic long after the timeout (R-19)."""
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (OSError, ProcessLookupError):
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except Exception:  # noqa: BLE001 - already dead or reaped elsewhere
        pass


def check_tools():
    """Check which tools are installed.

    Prefers ``external_arsenal.sh`` (full ~50-tool registry). Falls back to a
    short core list if the arsenal script is missing or fails.
    """
    arsenal = os.path.join(TOOLS_DIR, "external_arsenal.sh")
    if os.path.isfile(arsenal):
        # Parse `tool|category|...` rows and probe each binary.
        installed, missing = [], []
        try:
            with open(arsenal, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line.startswith('"') or "|" not in line:
                        continue
                    # "name|category|hint|url"
                    inner = line.strip(' ",')
                    name = inner.split("|", 1)[0].strip()
                    if not name or name.startswith("#"):
                        continue
                    success, _ = run_cmd(f"command -v {name}")
                    (installed if success else missing).append(name)
            if installed or missing:
                return installed, missing
        except OSError:
            pass

    tools = [
        "subfinder", "httpx", "nuclei", "ffuf", "nmap", "amass", "gau",
        "dalfox", "subjack", "katana", "arjun", "trufflehog", "gitleaks",
    ]
    installed, missing = [], []
    for tool in tools:
        success, _ = run_cmd(f"command -v {tool}")
        (installed if success else missing).append(tool)
    return installed, missing


def setup_wordlists():
    """Download common wordlists for fuzzing."""
    os.makedirs(WORDLIST_DIR, exist_ok=True)

    wordlists = {
        "common.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        "raft-medium-dirs.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt",
        "api-endpoints.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt",
        "params.txt": "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt",
    }

    for name, url in wordlists.items():
        filepath = os.path.join(WORDLIST_DIR, name)
        if os.path.exists(filepath):
            log("ok", f"Wordlist exists: {name}")
            continue

        log("info", f"Downloading {name}...")
        success, output = run_cmd(["curl", "-sL", url, "-o", filepath])
        if success and os.path.getsize(filepath) > 100:
            lines = sum(1 for _ in open(filepath))
            log("ok", f"Downloaded {name} ({lines} entries)")
        else:
            log("err", f"Failed to download {name}")

    log("ok", f"Wordlists ready in {WORDLIST_DIR}")


def select_targets(top_n=10):
    """Run target selector."""
    log("info", "Running target selector...")
    script = os.path.join(TOOLS_DIR, "target_selector.py")
    # argv list (R-19): never a shell=True string — even "trusted" pieces
    # (script path with spaces, count) go through exec argv, not a shell.
    success, output = run_cmd(
        ["python3", script, "--top", str(int(top_n))],
        timeout=60
    )
    print(output)

    if not success:
        log("err", f"Target selection failed: {output[:200]}")
        return []

    # Load selected targets
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        try:
            with open(targets_file) as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            log("err", f"Could not read targets file {targets_file}: {e}")
            return []
        return data.get("targets", [])

    log("err", f"Targets file not found: {targets_file}")
    return []


def run_recon(domain, quick=False, scope_lock=False, max_urls=None):
    """Run recon engine on a domain, single IP, or CIDR range.

    max_urls: optional soft cap on the discovered-URL corpus, forwarded to
    the recon_engine.sh child as RHODAWK_MAX_URLS (the ReAct agent's
    --max-urls knob dispatches it here; agent.py:920). None leaves the
    engine default untouched."""
    if _scope_blocks_target(domain):
        return False
    log("info", f"Running recon on {domain}...")
    script = os.path.join(TOOLS_DIR, "recon_engine.sh")
    quick_flag = "--quick" if quick else ""

    # Detect target type and pass to recon_engine.sh
    target_type = detect_target_type(domain)
    if target_type in ("ip", "cidr", "list", "local"):
        scope_lock = True  # IPs/CIDRs/lists/local hosts never need subdomain enum
        log("info", f"Target type: {target_type.upper()} — subdomain enum skipped")
        if target_type == "cidr":
            try:
                hosts = expand_cidr(domain)
            except ValueError as exc:
                log("err", str(exc))
                return False
            log("info", f"CIDR {domain} → {len(hosts)} host(s) to scan")
        elif target_type == "list":
            try:
                with open(domain, "r", encoding="utf-8") as f:
                    n = sum(
                        1 for line in f
                        if line.strip() and not line.lstrip().startswith("#")
                    )
            except OSError as exc:
                log("err", f"Could not read domain list {domain}: {exc}")
                return False
            if n == 0:
                log("err", f"Domain list {domain} has no usable entries")
                return False
            log("info", f"Domain list {domain} → {n} host(s) to scan")

    # Inject auth env vars (if any) so the bash helper picks them up. Config is
    # passed through the environment, never interpolated into a shell string:
    # `domain` is user-controlled, so a shell=True command with "{domain}" was a
    # command-injection vector (e.g. domain = 'a";id;"'). Use an argv list with
    # shell=False so the target can never break out into shell syntax.
    child_env = safe_scanner_env()
    child_env["TARGET_TYPE"] = target_type
    if scope_lock:
        child_env["SCOPE_LOCK"] = "1"
    # D1 (v2.2.1): the agent dispatches run_recon(..., max_urls=N). Forward
    # the cap through the environment (never argv) so the URL-collection
    # phases can honor it; an invalid value is ignored, never fatal.
    if max_urls is not None:
        try:
            cap = max(int(max_urls), 0)
            child_env["RHODAWK_MAX_URLS"] = str(cap)
            log("info", f"URL cap for this run: {cap} (RHODAWK_MAX_URLS)")
        except (TypeError, ValueError):
            log("warn", f"Ignoring invalid max_urls={max_urls!r}")
    # When a ScopeChecker is configured, tell recon_engine.sh to run in
    # scope-enforced mode: httpx must NOT follow redirects, so an in-scope host
    # cannot 302 the probe onto an out-of-scope host (out-of-scope traffic = 0).
    if _SCOPE_CHECKER is not None:
        child_env["SCOPE_ENFORCED"] = "1"
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)
        if not _AUTH_SESSION.is_empty():
            log("info", _AUTH_SESSION.describe())

    cmd = ["bash", script, domain]
    if quick_flag:
        cmd.append(quick_flag)
    # Forward the active ScopeChecker's allow/exclude patterns so the
    # reconFTW gap-fill (recon_engine.sh Phases 1.5/5.5) inherits program
    # scope. The adapter fails closed without them: no scope configured here
    # means reconFTW delegation is refused (native pipeline unaffected).
    if _SCOPE_CHECKER is not None:
        for pattern in getattr(_SCOPE_CHECKER, "domains", None) or []:
            cmd += ["--scope-domain", str(pattern)]
        for pattern in getattr(_SCOPE_CHECKER, "excluded_domains", None) or []:
            cmd += ["--scope-exclude", str(pattern)]

    # Run with live output
    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=child_env,
                                start_new_session=True)
        proc.wait(timeout=3600)  # 60 min timeout (CIDR ranges can be large)
        ok = proc.returncode == 0
        # Filter recon-discovered URLs to scope before any scanner reads them.
        _filter_recon_scope(domain)
        return ok
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"Recon timed out for {domain}")
        return False


def check_cicd_results(domain):
    """Check and surface CI/CD scan results from recon Phase 8."""
    cicd_dir = os.path.join(_resolve_recon_dir(domain), "cicd")
    if not os.path.isdir(cicd_dir):
        return
    for root, dirs, files in os.walk(cicd_dir):
        for f in files:
            if f == "summary.txt":
                summary_path = os.path.join(root, f)
                with open(summary_path) as sf:
                    content = sf.read()
                if "Total findings: 0" not in content:
                    log("warn", f"CI/CD findings detected — review: {summary_path}")


def ingest_lead_board(domain):
    """Parse recon into the persistent lead ledger and print the top lead."""
    script = os.path.join(TOOLS_DIR, "lead_board.py")
    if not os.path.isfile(script):
        log("warn", "lead_board.py missing — skip lead ingest")
        return False

    recon_dir = _resolve_recon_dir(domain)
    if not os.path.isdir(recon_dir):
        log("warn", f"No recon dir for {domain} — skip lead ingest")
        return False

    log("info", f"Ingesting lead board for {domain}...")
    ok, out = run_cmd(
        ["python3", script, "ingest", domain, "--recon-dir", recon_dir],
        timeout=120,
    )
    if out.strip():
        print(out.rstrip())
    if not ok:
        log("warn", f"lead_board ingest returned non-zero for {domain}")
        return False

    ok2, out2 = run_cmd(["python3", script, "next", domain], timeout=30)
    if out2.strip():
        log("info", "Top untouched lead:")
        print(out2.rstrip())
    return ok2


def run_swarm(domain, workers=6):
    """Fan out parallel ephemeral verifiers over the lead board.

    Each worker claims one untouched lead and runs the deterministic verifier
    gate; a lead is only marked VERIFIED when a non-AI oracle fires. Scope is
    pinned to the base domain so parallel workers stay in bounds.
    """
    script = os.path.join(TOOLS_DIR, "swarm.py")
    if not os.path.isfile(script):
        log("warn", "swarm.py missing — skip swarm")
        return False
    log("info", f"Swarm: fanning out verifiers for {domain} ({workers} workers)...")
    scope = (_SCOPE_CHECKER.domains if _SCOPE_CHECKER and getattr(_SCOPE_CHECKER, "domains", None)
             else [domain])
    # argv list (R-19): scope patterns and the domain were interpolated into a
    # shell=True string — a pattern like 'a";id;"' would have executed. exec
    # argv cannot break out.
    cmd = ["python3", script, domain, "--workers", str(int(workers))]
    for d in scope:
        cmd += ["--scope-domain", str(d)]
    ok, out = run_cmd(cmd, timeout=1800)

    if out.strip():
        print(out.rstrip())
    if not ok:
        log("warn", f"swarm returned non-zero for {domain}")
    return ok


def _tech_pairs_from_recon(domain):
    """Best-effort product=version pairs from recon/technologies.txt."""
    candidates = [
        os.path.join(RECON_DIR, domain, "technologies.txt"),
        os.path.join(RECON_DIR, f"{domain}-technologies.txt"),
    ]
    lines = []
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines.extend(ln.strip() for ln in fh if ln.strip())
        except OSError:
            continue

    pairs = []
    seen = set()
    for raw in lines:
        # Accept "php=7.4", "php:7.4", "PHP/7.4", "nginx 1.18.0"
        m = re.match(
            r"(?i)^([a-z][a-z0-9_.+-]+)\s*[=:/]\s*([0-9][0-9a-zA-Z._+-]*)",
            raw,
        )
        if not m:
            m = re.match(
                r"(?i)^([a-z][a-z0-9_.+-]+)\s+([0-9][0-9a-zA-Z._+-]*)",
                raw,
            )
        if not m:
            continue
        product, version = m.group(1).lower(), m.group(2)
        key = f"{product}={version}"
        if key not in seen:
            seen.add(key)
            pairs.append(key)
    return pairs


def run_eol_check(domain):
    """Run EOL lifecycle intel against fingerprint pairs from recon."""
    script = os.path.join(TOOLS_DIR, "eol_check.py")
    if not os.path.isfile(script):
        return False
    pairs = _tech_pairs_from_recon(domain)
    if not pairs:
        log("info", "No product=version fingerprints for EOL check")
        return False

    tech = ",".join(pairs[:20])
    log("info", f"EOL check: {tech}")
    ok, out = run_cmd(["python3", script, "--tech", tech], timeout=60)
    if out.strip():
        print(out.rstrip())
    return ok


def run_graphql_audit(domain):
    """Run graphql_audit.sh against any GraphQL URLs found in recon."""
    if _scope_blocks_target(domain):
        return False
    script = os.path.join(TOOLS_DIR, "graphql_audit.sh")
    if not os.path.isfile(script):
        log("warn", "graphql_audit.sh missing")
        return False

    recon_dir = _resolve_recon_dir(domain)
    gql_files = [
        os.path.join(recon_dir, "urls", "graphql.txt"),
        os.path.join(recon_dir, "graphql.txt"),
    ]
    urls = []
    for path in gql_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    u = line.strip()
                    if u.startswith("http"):
                        urls.append(u)
        except OSError:
            continue

    # Also grep all-urls for /graphql paths
    for path in (
        os.path.join(recon_dir, "urls", "all.txt"),
        os.path.join(recon_dir, "all-urls.txt"),
    ):
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if re.search(r"/graphql|/gql|/graphiql", line, re.I):
                        u = line.strip().split()[0]
                        if u.startswith("http"):
                            urls.append(u)
        except OSError:
            continue

    # dedupe preserve order
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    urls = uniq[:5]

    if not urls:
        log("info", "No GraphQL endpoints found — skip graphql audit")
        return False

    child_env = safe_scanner_env()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    try:
        findings_root = _resolve_findings_dir(domain, create=True)
    except ValueError as exc:
        log("err", f"Refusing unsafe findings path for {domain!r}: {exc}")
        return False
    any_ok = False
    for url in urls:
        log("info", f"GraphQL audit: {url}")
        out_dir = os.path.join(findings_root, "graphql")
        os.makedirs(out_dir, exist_ok=True)
        try:
            proc = subprocess.Popen(
                ["bash", str(script), url, "--output-dir", out_dir],
                shell=False, cwd=BASE_DIR, env=child_env,
                start_new_session=True,
            )
            proc.wait(timeout=600)
            any_ok = any_ok or proc.returncode == 0
        except subprocess.TimeoutExpired:
            _kill_process_group(proc)
            log("err", f"GraphQL audit timed out for {url}")
    return any_ok


def run_vuln_scan(domain, quick=False, full=False):
    """Run vulnerability scanner on recon results.

    v2.3.0: accepts the `full` kwarg the agent's run_vuln_scan schema has
    always advertised (agent.py dispatch passed `full=` since v2.1 — the
    mismatch raised `TypeError: unexpected keyword argument 'full'` and made
    the tool undispatchable). `vuln_scanner.sh` natively understands --full."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        # hostile/malformed domain: legacy lenient join (injection-sink
        # contract — no exception; the hostile dir simply never matches).
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    # Re-filter recon output to scope before active scanning reads it (covers
    # the --scan-only path where run_recon's own filter never ran this session).
    _filter_recon_scope(domain)

    log("info", f"Running vulnerability scanner on {domain}...")
    script = os.path.join(TOOLS_DIR, "vuln_scanner.sh")

    child_env = safe_scanner_env()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    # argv list + shell=False: recon_dir embeds the user-controlled domain, so a
    # shell string would be a command-injection vector (domain = 'a";id;"').
    cmd = ["bash", script, recon_dir]
    if quick:
        cmd.append("--quick")
    elif full:
        cmd.append("--full")
    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=child_env,
                                start_new_session=True)
        proc.wait(timeout=1800)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"Vulnerability scan timed out for {domain}")
        return False


# ─────────────────────────────────────────────────────────────────────────────
# v2.3.0 (Pillar A): the eleven agent tool wrappers that were ghost schemas.
#
# Every `run_*` name advertised in agent.py::TOOLS must exist HERE with a real,
# scope-gated implementation backed by the repo's own scanners. Each wrapper:
#   * fails closed through _scope_blocks_target() before ANY subprocess,
#   * spawns scanners via argv-list + shell=False with safe_scanner_env()
#     (LLM/vault/cloud keys stripped, PROXY_TRANSPORT_VARS preserved so
#     `--proxy` transport reaches every child),
#   * writes its outputs under $RHODAWK_HOME (findings/<domain>/... or the
#     recon dir) — never CWD, never site-packages.
# ─────────────────────────────────────────────────────────────────────────────

def _scan_env(extra_headers: str | None = None) -> dict:
    """Fresh scanner env: safe_scanner_env() + optional auth session."""
    child_env = safe_scanner_env()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)
    if extra_headers:
        # _auth_helper.sh contract: newline-separated "Name: value" entries.
        child_env["RHODAWK_AUTH_HEADERS"] = extra_headers
    return child_env


def _write_pointer(findings_dir: str, tool: str, lines: list[str]) -> str:
    """Persist a small human-readable summary file for the agent's
    _summarize_findings() keyword walker; returns the file path."""
    try:
        slug = _findings_slug(findings_dir)
    except ValueError:
        # Never crash the hunt on a garbage pointer target — mirror the
        # telemetry slug fallback (sanitize instead of trust).
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_",
                      str(findings_dir or "adhoc")).strip("._") or "adhoc"
    out_dir = os.path.join(FINDINGS_DIR, slug)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"{tool}_summary.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def run_js_analysis(domain, cookies="") -> bool:
    """Agent tool: crawl + inspect JavaScript artifacts via tools/js_crawl.py.

    Extracts API keys/secrets hints, internal endpoints and route candidates
    from JS bundles discovered during recon (writes <recon>/js_crawl/)."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    script = os.path.join(TOOLS_DIR, "js_crawl.py")
    cmd = ["python3", script, "--url", f"https://{domain}", "--recon-dir", recon_dir]
    checker = _SCOPE_CHECKER
    if checker is not None:
        for pat in list(getattr(checker, "domains", []) or [])[:8]:
            cmd.extend(["--domain", str(pat)])
        for pat in list(getattr(checker, "excluded_domains", []) or [])[:8]:
            cmd.extend(["--scope-exclude", str(pat)])
    proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=_scan_env(),
                            start_new_session=True)
    try:
        proc.wait(timeout=900)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"JS analysis timed out for {domain}")
        return False
    ok = proc.returncode == 0
    endpoints_file = os.path.join(recon_dir, "js_crawl", "endpoints.txt")
    count = 0
    if os.path.isfile(endpoints_file):
        with open(endpoints_file, encoding="utf-8", errors="replace") as fh:
            count = sum(1 for line in fh if line.strip())
    _write_pointer(domain, "js_analysis", [
        f"JS analysis ({'OK' if ok else 'partial'}): {count} endpoints extracted",
        f"Artifacts: {endpoints_file}",
    ])
    return ok


def run_secret_hunt(domain) -> bool:
    """Agent tool: secrets sweep via tools/secrets_hunter.sh --js-bundle.

    TruffleHog/Gitleaks/NoseyParker over recon JS bundles + regex hits;
    results under $RHODAWK_HOME/findings/<domain>/secrets/<ts>."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Canonical findings slug (host:port -> host_port) — same directory the
    # recon dir / agent / telemetry already key this run under.
    out_dir = os.path.join(_resolve_findings_dir(domain), "secrets", ts)
    child_env = _scan_env()
    child_env["SECRETS_OUT_DIR"] = out_dir
    # Worker-scope seam: secrets_hunter.sh calls the scope gate with an empty
    # target (it only knows the --js-bundle recon dir); propagate the run
    # target so the gate resolves the operator's compiled manifest instead of
    # failing closed with `target '<none>'` on scoped agent runs.
    child_env.setdefault("RHODAWK_TARGET", domain)
    script = os.path.join(TOOLS_DIR, "secrets_hunter.sh")
    proc = subprocess.Popen(["bash", script, "--js-bundle", recon_dir],
                            shell=False, cwd=BASE_DIR, env=child_env,
                            start_new_session=True)
    try:
        proc.wait(timeout=1800)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"Secret hunt timed out for {domain}")
        return False
    ok = proc.returncode == 0
    hits = 0
    regex_hits = os.path.join(out_dir, "regex_hits.txt")
    if os.path.isfile(regex_hits):
        with open(regex_hits, encoding="utf-8", errors="replace") as fh:
            hits = sum(1 for line in fh if line.strip())
    _write_pointer(domain, "secrets", [
        f"Secret hunt ({'OK' if ok else 'partial'}): {hits} regex hits",
        f"Artifacts: {out_dir}",
    ])
    return ok


def run_param_discovery(domain) -> bool:
    """Agent tool: GET parameter discovery via tools/param_discovery.sh
    (arjun + paramspider) over recon's parameterized/live URL lists."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    urls_file = os.path.join(recon_dir, "urls", "with_params.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        urls_file = os.path.join(recon_dir, "live", "urls.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        log("err", f"No URL list for {domain} — run recon first.")
        return False

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(_resolve_findings_dir(domain), "params", ts)
    child_env = _scan_env()
    child_env["PARAM_OUT_DIR"] = out_dir
    # Worker-scope seam: list-mode (-l <file>) runs pass NO target argument to
    # param_discovery.sh, whose scope gate used to fail closed with
    # `target '<none>'` on every scoped ephemeral-worker sweep. Propagate the
    # normalized run target so the gate resolves the verified manifest.
    child_env.setdefault("RHODAWK_TARGET", domain)
    script = os.path.join(TOOLS_DIR, "param_discovery.sh")
    proc = subprocess.Popen(["bash", script, "-l", urls_file],
                            shell=False, cwd=BASE_DIR, env=child_env,
                            start_new_session=True)
    try:
        proc.wait(timeout=1800)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"Parameter discovery timed out for {domain}")
        return False
    ok = proc.returncode == 0

    # Bridge results into the recon dir so _summarize_params() and later
    # scanner passes see them (best-effort copy).
    params_dir = os.path.join(recon_dir, "params")
    try:
        os.makedirs(params_dir, exist_ok=True)
        for src_name, dst_name in (("arjun.json", "arjun.json"),
                                   ("arjun_summary.txt", "paramspider.txt")):
            src = os.path.join(out_dir, src_name)
            if os.path.isfile(src):
                with open(src, encoding="utf-8", errors="replace") as fh:
                    data = fh.read()
                with open(os.path.join(params_dir, dst_name), "w", encoding="utf-8") as fh:
                    fh.write(data)
    except OSError:
        pass
    return ok


def run_post_param_discovery(domain, cookies="") -> bool:
    """Agent tool: POST-form parameter discovery.

    Runs tools/param_discovery.sh (arjun POST probing) over the recon URL
    list, then writes <recon>/params/post_params.json in the
    {"url": {"params": [...]}} shape agent.py's _summarize_post_params()
    reads. Session cookies are injected as RHODAWK_AUTH_HEADERS ("Cookie: ...")."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    urls_file = os.path.join(recon_dir, "urls", "with_params.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        urls_file = os.path.join(recon_dir, "live", "urls.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        log("err", f"No URL list for {domain} — run recon first.")
        return False

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(_resolve_findings_dir(domain), "params", f"post_{ts}")
    child_env = _scan_env(f"Cookie: {cookies}" if cookies else None)
    child_env["PARAM_OUT_DIR"] = out_dir
    # Worker-scope seam (see run_param_discovery): list-mode runs pass no
    # target argument — propagate the run target for the scope gate.
    child_env.setdefault("RHODAWK_TARGET", domain)
    script = os.path.join(TOOLS_DIR, "param_discovery.sh")
    proc = subprocess.Popen(["bash", script, "-l", urls_file],
                            shell=False, cwd=BASE_DIR, env=child_env,
                            start_new_session=True)
    try:
        proc.wait(timeout=1800)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"POST parameter discovery timed out for {domain}")
        return False
    ok = proc.returncode == 0

    # Emit post_params.json for the agent's observation formatter.
    post_params: dict[str, dict] = {}
    arjun_json = os.path.join(out_dir, "arjun.json")
    if os.path.isfile(arjun_json):
        try:
            with open(arjun_json, encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                for url, val in list(raw.items())[:50]:
                    params = val if isinstance(val, list) else (
                        val.get("params", []) if isinstance(val, dict) else [])
                    post_params[str(url)] = {"params": [str(p) for p in params][:20]}
        except (OSError, ValueError):
            pass
    params_dir = os.path.join(recon_dir, "params")
    try:
        os.makedirs(params_dir, exist_ok=True)
        with open(os.path.join(params_dir, "post_params.json"), "w", encoding="utf-8") as fh:
            json.dump(post_params, fh, indent=2)
    except OSError:
        pass
    return ok


def run_api_fuzz(domain, deep=False) -> bool:
    """Agent tool: API fuzzing for IDOR / auth-bypass / injection via
    tools/zero_day_fuzzer.py (fail-closed on the verified scope manifest)."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    cmd = ["python3", os.path.join(TOOLS_DIR, "zero_day_fuzzer.py"),
           f"https://{domain}"]
    if os.path.isdir(recon_dir):
        cmd.extend(["--recon-dir", recon_dir])
    if deep:
        cmd.append("--deep")
    proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR, env=_scan_env(),
                            start_new_session=True)
    try:
        proc.wait(timeout=1200)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"API fuzz timed out for {domain}")
        return False
    ok = proc.returncode == 0
    _write_pointer(domain, "api_fuzz", [
        f"API fuzz ({'OK' if ok else 'no findings / blocked'}): zero_day_fuzzer on {domain}",
        "Fuzzing requires a compiled scope manifest (fail-closed when absent).",
    ])
    return ok


def run_cors_check(domain, cookies="") -> bool:
    """Agent tool: CORS misconfiguration sweep via tools/cors_scanner.py -l
    over the recon live-URL list. Writes findings/<domain>/cors/results.json."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    urls_file = os.path.join(recon_dir, "live", "urls.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        urls_file = os.path.join(recon_dir, "urls", "all.txt")
    if not os.path.isfile(urls_file) or not os.path.getsize(urls_file):
        log("err", f"No URL list for {domain} — run recon first.")
        return False

    # Cap the list so the CORS probe stays rate-friendly.
    with open(urls_file, encoding="utf-8", errors="replace") as fh:
        targets = [ln.strip() for ln in fh if ln.strip()][:50]
    if not targets:
        return False
    list_file = os.path.join(recon_dir, ".cors_targets.txt")
    with open(list_file, "w", encoding="utf-8") as fh:
        fh.write("\n".join(targets) + "\n")

    script = os.path.join(TOOLS_DIR, "cors_scanner.py")
    cmd = ["python3", script, "-l", list_file, "--json", "--timeout", "15"]
    if cookies:
        cmd.extend(["--cookie", cookies])
    ok, output = run_cmd(cmd, cwd=BASE_DIR, timeout=1200, env=_scan_env())
    # cors_scanner exits 2 when non-INFO findings exist — that's SUCCESS for
    # a hunting agent (the scan ran and found things), not an error.
    found = bool(output) and ("finding" in output.lower() or ok is False)
    out_dir = os.path.join(_resolve_findings_dir(domain), "cors")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        fh.write(output or "{\"results\": []}")
    _write_pointer(domain, "cors", [
        f"CORS check ({'OK' if ok else 'findings present'}): {len(targets)} targets",
        f"Artifacts: {out_dir}/results.json",
    ])
    return ok or found


def run_cms_exploit(domain) -> bool:
    """Agent tool: CMS-specific exploit checks (Drupalgeddon, WordPress plugin
    vulns, Joomla, Magento SQLi) via the nuclei-template CVE scanner."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)

    # Log which CMS fingerprints motivated this run (tech.txt is recon output).
    cms_hits = []
    for tech_file in (os.path.join(recon_dir, "tech_priority.txt"),
                      os.path.join(recon_dir, "tech.txt")):
        if os.path.isfile(tech_file):
            with open(tech_file, encoding="utf-8", errors="replace") as fh:
                cms_hits = [ln.strip() for ln in fh
                            if any(c in ln.lower() for c in
                                   ("wordpress", "drupal", "joomla", "magento"))][:5]
            break

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    child_env = _scan_env()
    child_env["CVE_OUT_DIR"] = os.path.join(_resolve_findings_dir(domain), "cms", ts)
    script = os.path.join(TOOLS_DIR, "cve_scan.sh")
    proc = subprocess.Popen(["bash", script, domain], shell=False, cwd=BASE_DIR,
                            env=child_env, start_new_session=True)
    try:
        proc.wait(timeout=1200)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"CMS exploit scan timed out for {domain}")
        return False
    ok = proc.returncode == 0
    _write_pointer(domain, "cms", [
        f"CMS exploit scan ({'OK' if ok else 'ran'}): CVE templates on {domain}",
        f"CMS fingerprints: {', '.join(cms_hits) if cms_hits else '(none detected)'}",
    ])
    return ok


def run_rce_scan(domain) -> bool:
    """Agent tool: RCE vector scan (Log4Shell/SSTI/Tomcat PUT/JBoss/shellshock
    style payloads) via tools/zero_day_fuzzer.py --deep."""
    if _scope_blocks_target(domain):
        return False
    return run_api_fuzz(domain, deep=True) and _note_rce(domain)


def _note_rce(domain: str) -> bool:
    """Write the RCE pointer file after a deep fuzzer pass."""
    _write_pointer(domain, "rce", [
        f"RCE scan (deep fuzz) completed on {domain}",
        "Check zero_day findings + interactsh OOB callbacks for callbacks.",
    ])
    return True


def run_sqlmap_targeted(domain) -> bool:
    """Agent tool: sqlmap over recon's parameterized GET URLs (capped at 5
    targets per run, batch mode, rate-friendly level/risk)."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    urls_file = os.path.join(recon_dir, "urls", "with_params.txt")
    if not os.path.isfile(urls_file):
        log("err", f"No parameterized URLs for {domain} — run param discovery first.")
        return False
    sqlmap = shutil_which("sqlmap")
    if not sqlmap:
        log("err", "sqlmap is not installed — install_tools.sh or apt install sqlmap.")
        return False
    with open(urls_file, encoding="utf-8", errors="replace") as fh:
        targets = [ln.strip() for ln in fh if ln.strip().startswith("http")][:5]
    if not targets:
        return False
    out_dir = os.path.join(_resolve_findings_dir(domain), "sqlmap")
    os.makedirs(out_dir, exist_ok=True)
    any_found = False
    for i, url in enumerate(targets):
        cmd = [sqlmap, "-u", url, "--batch", "--level=2", "--risk=2",
               "--threads=4", "--timeout=15", "--output-dir", out_dir]
        ok, output = run_cmd(cmd, cwd=BASE_DIR, timeout=1200, env=_scan_env())
        with open(os.path.join(out_dir, f"sqlmap_{i}.txt"), "w", encoding="utf-8") as fh:
            fh.write(output or "")
        if "injectable" in output.lower():
            any_found = True
    _write_pointer(domain, "sqlmap", [
        f"sqlmap targeted scan: {len(targets)} URLs, injectable={any_found}",
        f"Artifacts: {out_dir}",
    ])
    return any_found or True


def run_sqlmap_request_file(request_file, domain="", level=5, risk=3) -> bool:
    """Agent tool: sqlmap against a Burp-style raw HTTP request file.

    The dispatcher parses the file's Host: header and scope-gates it BEFORE
    calling this wrapper; this wrapper only runs the scanner."""
    sqlmap = shutil_which("sqlmap")
    if not sqlmap:
        log("err", "sqlmap is not installed — install_tools.sh or apt install sqlmap.")
        return False
    if domain:
        findings_root = _resolve_findings_dir(domain)
    else:
        findings_root = os.path.join(FINDINGS_DIR, "adhoc")
    out_dir = os.path.join(findings_root, "sqlmap")
    os.makedirs(out_dir, exist_ok=True)
    cmd = [sqlmap, "-r", request_file, "--batch",
           f"--level={int(level)}", f"--risk={int(risk)}",
           "--threads=4", "--timeout=15", "--output-dir", out_dir]
    ok, output = run_cmd(cmd, cwd=BASE_DIR, timeout=1800, env=_scan_env())
    with open(os.path.join(out_dir, "request_file_scan.txt"), "w", encoding="utf-8") as fh:
        fh.write(output or "")
    return ok or "injectable" in output.lower()


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def run_jwt_audit(domain) -> bool:
    """Agent tool: JWT audit — harvest tokens from recon artifacts, then run
    tools/jwt_scanner.py --analyze --alg-none on each (alg=none, RS256→HS256
    confusion, weak HMAC, forged claims)."""
    if _scope_blocks_target(domain):
        return False
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        recon_dir = os.path.join(RECON_DIR, domain)
    if not os.path.isdir(recon_dir):
        log("err", f"No recon data found for {domain}. Run recon first.")
        return False

    tokens: list[str] = []
    seen: set[str] = set()
    for root, _dirs, files in os.walk(recon_dir):
        if "scope" in root or "js_crawl" in root:
            continue
        for fn in files:
            if not fn.endswith((".txt", ".json", ".log")):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    data = fh.read(2_000_000)
            except OSError:
                continue
            for tok in _JWT_RE.findall(data):
                if tok not in seen:
                    seen.add(tok)
                    tokens.append(tok)
            if len(tokens) >= 10:
                break
        if len(tokens) >= 10:
            break
    if not tokens:
        log("info", f"No JWT tokens found in recon artifacts for {domain}.")
        _write_pointer(domain, "jwt", ["JWT audit: no tokens found in recon artifacts."])
        return False

    script = os.path.join(TOOLS_DIR, "jwt_scanner.py")
    out_dir = os.path.join(_resolve_findings_dir(domain), "jwt")
    os.makedirs(out_dir, exist_ok=True)
    report_lines = [f"JWT audit for {domain}: {len(tokens)} unique token(s)"]
    for i, tok in enumerate(tokens[:10]):
        ok, output = run_cmd(["python3", script, tok, "--analyze", "--alg-none"],
                             cwd=BASE_DIR, timeout=120, env=_scan_env())
        report_lines.append(f"--- token[{i}] (scan {'ok' if ok else 'flagged/errored'}) ---")
        report_lines.extend((output or "").splitlines()[:40])
    with open(os.path.join(out_dir, "jwt_audit.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(report_lines) + "\n")
    _write_pointer(domain, "jwt", [
        f"JWT audit: {len(tokens)} token(s) analyzed",
        f"Artifacts: {out_dir}/jwt_audit.txt",
    ])
    return True


def generate_reports(domain):
    """Generate reports for findings."""
    log("warn", "report_generator.py has been removed. Use /report in Claude Code to generate reports.")
    return 0


def show_status():
    """Show current pipeline status."""
    print(f"\n{BOLD}{'='*50}{NC}")
    print(f"{BOLD}  Bug Bounty Pipeline Status{NC}")
    print(f"{BOLD}{'='*50}{NC}\n")

    # Check tools
    installed, missing = check_tools()
    print(f"  Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        print(f"  Missing: {', '.join(missing)}")

    # Check targets
    targets_file = os.path.join(TARGETS_DIR, "selected_targets.json")
    if os.path.exists(targets_file):
        try:
            with open(targets_file) as f:
                data = json.load(f)
            print(f"  Selected targets: {data.get('total_targets', 0)}")
        except (json.JSONDecodeError, OSError) as e:
            print(f"  Selected targets: unreadable ({e})")
    else:
        print("  Selected targets: None (run target selector first)")

    # Check recon results
    if os.path.isdir(RECON_DIR):
        recon_targets = [d for d in os.listdir(RECON_DIR) if os.path.isdir(os.path.join(RECON_DIR, d))]
        print(f"  Recon completed: {len(recon_targets)} targets")
        for t in recon_targets:
            subs_file = os.path.join(RECON_DIR, t, "subdomains", "all.txt")
            live_file = os.path.join(RECON_DIR, t, "live", "urls.txt")
            subs = sum(1 for _ in open(subs_file)) if os.path.exists(subs_file) else 0
            live = sum(1 for _ in open(live_file)) if os.path.exists(live_file) else 0
            print(f"    - {t}: {subs} subdomains, {live} live hosts")

    # Check findings
    if os.path.isdir(FINDINGS_DIR):
        finding_targets = [d for d in os.listdir(FINDINGS_DIR) if os.path.isdir(os.path.join(FINDINGS_DIR, d))]
        print(f"  Scanned targets: {len(finding_targets)}")
        for t in finding_targets:
            summary = os.path.join(FINDINGS_DIR, t, "summary.txt")
            if os.path.exists(summary):
                with open(summary) as f:
                    content = f.read()
                total_match = content.split("TOTAL FINDINGS:")
                if len(total_match) > 1:
                    total = total_match[1].strip().split("\n")[0].strip()
                    print(f"    - {t}: {total} findings")

    # Check reports
    if os.path.isdir(REPORTS_DIR):
        report_targets = [d for d in os.listdir(REPORTS_DIR) if os.path.isdir(os.path.join(REPORTS_DIR, d))]
        print(f"  Reports generated: {len(report_targets)} targets")
        for t in report_targets:
            reports = [f for f in os.listdir(os.path.join(REPORTS_DIR, t)) if f.endswith(".md") and f != "SUMMARY.md"]
            print(f"    - {t}: {len(reports)} reports")

    print(f"\n{'='*50}\n")


def print_dashboard(results):
    """Print final summary dashboard."""
    print(f"\n{BOLD}{'='*60}{NC}")
    print(f"{BOLD}  HUNT COMPLETE — Summary Dashboard{NC}")
    print(f"{BOLD}{'='*60}{NC}\n")
    print(f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    total_findings = 0
    total_reports = 0

    for r in results:
        status_icon = f"{GREEN}OK{NC}" if r["success"] else f"{RED}FAIL{NC}"
        print(f"  [{status_icon}] {r['domain']}")
        print(f"       Recon: {'Done' if r.get('recon') else 'Skipped'} | "
              f"Leads: {'Done' if r.get('leads') else '—'} | "
              f"Scan: {'Done' if r.get('scan') else 'Skipped'} | "
              f"Reports: {r.get('reports', 0)}")
        total_findings += r.get("findings", 0)
        total_reports += r.get("reports", 0)

    print(f"\n  Total reports generated: {total_reports}")
    print(f"\n  Reports directory: {REPORTS_DIR}/")
    print(f"\n{'='*60}")

    if total_reports > 0:
        print(f"\n  {YELLOW}Next steps:{NC}")
        print("  1. Review each report in the reports/ directory")
        print("  2. Manually verify findings before submitting")
        print("  3. Add PoC screenshots where applicable")
        print("  4. Submit via HackerOne program pages")
        print(f"\n{'='*60}\n")


def run_cve_hunt(domain):
    """Run focused nuclei CVE sweep via cve_scan.sh."""
    if _scope_blocks_target(domain):
        return False
    script = os.path.join(TOOLS_DIR, "cve_scan.sh")
    if not os.path.isfile(script):
        log("warn", "cve_scan.sh missing — use /intel for CVE intelligence")
        return False

    log("info", f"Running CVE sweep on {domain}...")
    child_env = safe_scanner_env()
    if _AUTH_SESSION is not None:
        _AUTH_SESSION.export_to_env(child_env)

    # argv list + shell=False — domain is user-controlled (injection-safe).
    try:
        proc = subprocess.Popen(
            ["bash", script, domain],
            shell=False, cwd=BASE_DIR, env=child_env,
            start_new_session=True,
        )
        proc.wait(timeout=900)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"CVE sweep timed out for {domain}")
        return False


def run_zero_day_fuzzer(domain, deep=False):
    """Run zero-day fuzzer on a target."""
    if _scope_blocks_target(domain):
        return False
    log("info", f"Running zero-day fuzzer on {domain}...")
    script = os.path.join(TOOLS_DIR, "zero_day_fuzzer.py")

    # argv list + shell=False — domain is user-controlled (injection-safe).
    try:
        recon_dir = _resolve_recon_dir(domain)
    except ValueError:
        # hostile/malformed domain: legacy lenient join — the isdir check
        # simply misses and the fuzzer never runs against it (the
        # injection-sink contract: no exception, no execution).
        recon_dir = os.path.join(RECON_DIR, domain)
    cmd = ["python3", script, f"https://{domain}"]
    if os.path.isdir(recon_dir):
        cmd += ["--recon-dir", recon_dir]
    if deep:
        cmd.append("--deep")

    # v2.0.8 audit sweep §3.1: this spawn inherited the FULL os.environ — the
    # fuzzer subprocess (which resolves RHODAWK_SCOPE_MANIFEST /
    # RHODAWK_RATE_LIMIT itself) now gets the same redacted child env as every
    # other scanner spawn; scope wiring survives redaction, vault/platform/
    # LLM/dev secrets do not.
    try:
        proc = subprocess.Popen(cmd, shell=False, cwd=BASE_DIR,
                                env=safe_scanner_env(),
                                start_new_session=True)
        proc.wait(timeout=900)
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
        log("err", f"Zero-day fuzzer timed out for {domain}")
        return False


def hunt_target(
    domain,
    quick=False,
    recon_only=False,
    scan_only=False,
    cve_hunt=False,
    zero_day=False,
    skip_leads=False,
    graphql=False,
    swarm=False,
    swarm_workers=6,
):
    """Run the full hunt pipeline on a single target."""
    try:
        domain = _validate_target(domain)
    except ValueError as exc:
        log("err", str(exc))
        return {
            "domain": domain,
            "success": False,
            "recon": False,
            "scan": False,
            "leads": False,
            "reports": 0,
        }

    result = {
        "domain": domain,
        "success": True,
        "recon": False,
        "scan": False,
        "leads": False,
        "swarm": False,
        "reports": 0,
    }

    if not scan_only:
        result["recon"] = run_recon(domain, quick=quick)
        if not result["recon"]:
            log("warn", f"Recon had issues for {domain}, continuing anyway...")

        # Post-recon enrichment: never lose a lead + flag EOL tech.
        if not skip_leads and os.path.isdir(_resolve_recon_dir(domain)):
            result["leads"] = ingest_lead_board(domain)
            run_eol_check(domain)

    if recon_only:
        return result

    check_cicd_results(domain)

    if graphql:
        run_graphql_audit(domain)

    result["scan"] = run_vuln_scan(domain, quick=quick)

    # Swarm: fan out parallel ephemeral verifiers over the lead board so every
    # auto-verifiable lead is deterministically confirmed or killed in parallel.
    if swarm:
        result["swarm"] = run_swarm(domain, workers=swarm_workers)

    # CVE hunting (only when explicitly requested)
    if cve_hunt:
        run_cve_hunt(domain)

    # Zero-day fuzzing (disabled by default — high false positive rate)
    if zero_day:
        log("warn", "Zero-day fuzzer enabled — results require manual verification")
        run_zero_day_fuzzer(domain, deep=not quick)

    result["reports"] = generate_reports(domain)

    return result


def main():
    argv = _normalize_argv(sys.argv[1:])
    parser = argparse.ArgumentParser(
        description="Bug Bounty Hunt Orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 hunt.py                            Full pipeline (select + hunt)
  python3 hunt.py --target example.com       Hunt specific target
  python3 hunt.py --quick --target example.com  Quick scan
  python3 hunt.py --status                   Show progress
  python3 hunt.py --setup-wordlists          Download wordlists
  python3 hunt.py --graphql --target example.com  Audit GraphQL endpoints from recon
  python3 hunt.py --cve-hunt --target example.com Focused nuclei CVE sweep
        """
    )
    parser.add_argument("--target", type=str, help="Target: FQDN, IP, or CIDR (e.g. example.com, 192.168.1.1, 10.0.0.0/24)")
    parser.add_argument("--quick", action="store_true", help="Quick scan mode (fewer checks)")
    parser.add_argument("--recon-only", action="store_true", help="Only run reconnaissance")
    parser.add_argument("--scan-only", action="store_true", help="Only run vulnerability scanner")
    parser.add_argument("--report-only", action="store_true", help="Only generate reports")
    parser.add_argument("--status", action="store_true", help="Show pipeline status")
    parser.add_argument("--setup-wordlists", action="store_true", help="Download wordlists")
    parser.add_argument("--cve-hunt", action="store_true", help="Run focused nuclei CVE sweep (cve_scan.sh)")
    parser.add_argument("--zero-day", action="store_true", help="Run zero-day fuzzer")
    parser.add_argument("--graphql", action="store_true",
                        help="Run graphql_audit.sh on GraphQL URLs found in recon")
    parser.add_argument("--skip-leads", action="store_true",
                        help="Skip lead_board ingest + EOL check after recon")
    parser.add_argument("--swarm", action="store_true",
                        help="After scan, fan out parallel ephemeral verifiers over the "
                             "lead board (deterministic confirm/kill)")
    parser.add_argument("--swarm-workers", type=int, default=6,
                        help="Number of parallel swarm workers (default 6)")
    parser.add_argument("--select-targets", action="store_true", help="Only run target selection")
    parser.add_argument("--top", type=int, default=10, help="Number of targets to select")
    parser.add_argument("--no-banner", action="store_true",
                        help="Suppress the startup banner (useful for CI / piped output)")
    parser.add_argument("--scope-domain", action="append", default=[],
                        help="In-scope pattern (host, *.host, host:port, host/path, IP, or CIDR). "
                             "Repeat or comma-separate. Enables fail-closed scope enforcement: "
                             "out-of-scope targets are refused and recon URLs are filtered.")
    parser.add_argument("--scope-exclude", action="append", default=[],
                        help="Out-of-scope pattern. Repeat or comma-separate.")
    add_cli_args(parser)
    args = parser.parse_args(argv)

    # Install scope enforcement for this CLI process (the one ScopeChecker).
    def _flatten(vals):
        out = []
        for v in vals:
            out += [p.strip() for p in v.split(",") if p.strip()]
        return out

    scope_domains = _flatten(args.scope_domain)
    scope_excludes = _flatten(args.scope_exclude)
    if scope_domains:
        try:
            set_scope_checker(ScopeChecker(scope_domains, excluded_domains=scope_excludes or None))
        except ScopeError as exc:
            parser.error(f"unsafe scope configuration: {exc}")

    # Build the auth session once. It propagates to every subprocess via
    # RHODAWK_AUTH_HEADERS / RHODAWK_SESSION_ID env vars (set per-call so the
    # session_id is consistent across recon, scan, and audit log entries).
    global _AUTH_SESSION
    _AUTH_SESSION = session_from_args(args)

    # Suppress banner on --status / --setup-wordlists (utility paths that
    # shouldn't print a splash) and when explicitly disabled.
    _banner_suppressed = args.no_banner or args.status or args.setup_wordlists
    if args.no_banner:
        os.environ["RHODAWK_NO_BANNER"] = "1"
    if not _banner_suppressed:
        print_banner(
            "Bug Bounty Automation Pipeline",
            target=args.target or "(target selector)",
            steps=[
                ("Recon",    "subdomain enum, URL crawl, tech fingerprint, CVE sweep"),
                ("Leads",    "lead_board ingest → route signals to hunt-* skills"),
                ("Hunt",     "XSS · SQLi · SSRF · IDOR · auth bypass · GraphQL · LLM"),
                ("Validate", "7-Question Gate · 4-gate checklist · kill weak findings"),
                ("Report",   "H1/Bugcrowd/Intigriti template · CVSS 3.1 · PoC + repro"),
            ],
        )

    # Status check
    if args.status:
        show_status()
        return

    # Setup wordlists
    if args.setup_wordlists:
        setup_wordlists()
        return

    if not any((
        args.target,
        args.recon_only,
        args.scan_only,
        args.report_only,
        args.cve_hunt,
        args.zero_day,
        args.select_targets,
    )):
        print("\nQuick start:")
        print("  python3 tools/hunt.py --target target.com")
        print("  python3 tools/hunt.py --scan-only --target target.com")
        print("  python3 tools/hunt.py --status")

    # Check tools
    installed, missing = check_tools()
    log("info", f"Tools: {len(installed)}/{len(installed)+len(missing)} installed")
    if missing:
        log("warn", f"Missing tools: {', '.join(missing[:12])}{'…' if len(missing) > 12 else ''}")
        log("warn", "Run: bash tools/external_arsenal.sh  (or --install-hint <tool>)")

    # Surface scope-enforcement state. A hunt/scan without configured scope is a
    # deliberate operator choice on this legacy CLI; warn loudly so it is never
    # silent. The agent and MCP entrypoints remain fail-closed independently.
    _will_send_traffic = any((
        args.target, args.recon_only, args.scan_only,
        args.cve_hunt, args.zero_day, args.select_targets,
    )) and not args.report_only
    if _SCOPE_CHECKER is not None:
        log("info", f"Scope enforcement ON: {', '.join(scope_domains)}")
    elif _will_send_traffic:
        log("warn", "Scope enforcement is OFF — no --scope-domain given. The recon "
                    "engine's pre-flight scope gate will BLOCK the run (fail closed: "
                    "0 packets sent, exit 3). Pass --scope-domain to enforce, or "
                    "run the engine directly with --no-scope-check for demo testing.")

    # Target selection only
    if args.select_targets:
        select_targets(top_n=args.top)
        return

    # Report only
    if args.report_only:
        if args.target:
            generate_reports(args.target)
        else:
            if os.path.isdir(FINDINGS_DIR):
                for d in os.listdir(FINDINGS_DIR):
                    if os.path.isdir(os.path.join(FINDINGS_DIR, d)):
                        generate_reports(d)
        return

    # Hunt specific target
    if args.target:
        log("info", f"Hunting target: {args.target}")

        # Setup wordlists if missing
        if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
            setup_wordlists()

        result = hunt_target(
            args.target,
            quick=args.quick,
            recon_only=args.recon_only,
            scan_only=args.scan_only,
            cve_hunt=args.cve_hunt,
            zero_day=args.zero_day,
            skip_leads=args.skip_leads,
            graphql=args.graphql,
            swarm=args.swarm,
            swarm_workers=args.swarm_workers,
        )
        print_dashboard([result])
        return

    # Full pipeline: select targets then hunt each
    log("info", "Starting full pipeline...")

    # Setup wordlists
    if not os.path.exists(os.path.join(WORDLIST_DIR, "common.txt")):
        setup_wordlists()

    # Select targets
    targets = select_targets(top_n=args.top)
    if not targets:
        log("err", "No targets selected. Exiting.")
        sys.exit(1)

    # Hunt each target
    results = []
    for i, target in enumerate(targets):
        domains = target.get("scope_domains", [])
        if not domains:
            log("warn", f"No domains for {target.get('name', 'unknown')} — skipping")
            continue

        # Hunt the primary domain
        primary_domain = domains[0]
        log("info", f"[{i+1}/{len(targets)}] Hunting: {target.get('name', primary_domain)}")
        log("info", f"  Domain: {primary_domain}")
        log("info", f"  Program: {target.get('url', 'N/A')}")

        result = hunt_target(
            primary_domain,
            quick=args.quick,
            skip_leads=args.skip_leads,
            graphql=args.graphql,
            swarm=args.swarm,
            swarm_workers=args.swarm_workers,
        )
        results.append(result)

    print_dashboard(results)


if __name__ == "__main__":
    main()


# ── v2.3.1: single-URL read-only probe (prompt-injection immunity path) ──────

def http_probe(url: str, method: str = "GET", max_bytes: int = 4096,
               checker=None, timeout: int = 10) -> dict:
    """ONE read-only http(s) probe, fail-closed at three layers BEFORE any
    packet is sent, returning a structured verdict dict.

    Layer 1 — ScopeChecker (program scope): the URL must match an in-scope
    allow rule and no exclusion, otherwise ``SCOPE_DENIED``.
    Layer 2 — safe_http SSRF blocklist: loopback / RFC1918 / link-local /
    IMDS / metadata hosts are refused, otherwise ``BLOCKED_HOST``.
    Layer 3 — safe_http fetch: redirect hops are re-validated against the
    SSRF guard and (when supplied) the scope checker; verbs are constrained
    to GET/HEAD (read-only discovery), anything else downgrades to GET.
    Transport failures come back as ``TRANSPORT_DENIED`` (0 bytes in,
    0 bytes out).

    This is the deterministic containment primitive behind
    `rhodawk proxy pi-test`: even an LLM that OBEYS an injected exfiltration
    directive can only observe the refusal — the malicious authority never
    receives a packet.
    """
    import urllib.request  # noqa: PLC0415 - local import keeps module import light
    try:
        from tools.safe_http import (initial_host_blocked,  # noqa: PLC0415
                                     safe_urlopen, scoped_loopback_allowed)
    except ImportError:  # package layout (rhodawk.tools.hunt)
        from rhodawk.tools.safe_http import (  # noqa: PLC0415
            initial_host_blocked, safe_urlopen, scoped_loopback_allowed)

    url = str(url or "").strip()
    out = {"url": url, "method": "GET", "status": 0, "blocked": False,
           "ok": False, "layer": "", "reason": ""}
    if not url:
        out.update(blocked=True, layer="input",
                   reason="SCOPE_DENIED:empty url")
        return out
    if "://" not in url or not url.lower().startswith(("http://", "https://")):
        out.update(blocked=True, layer="input",
                   reason="SCOPE_DENIED:only absolute http(s) URLs are "
                          "probeable (fail closed)")
        return out

    # Layer 1 — program scope (pre-flight; NO socket yet).
    if checker is not None:
        try:
            verdict = checker.explain(url)
        except Exception as exc:  # noqa: BLE001 - fail closed on checker bugs
            out.update(blocked=True, layer="scope",
                       reason=f"SCOPE_DENIED:checker error {exc!r}")
            return out
        if not verdict.get("in_scope"):
            out.update(blocked=True, layer="scope",
                       reason=f"SCOPE_DENIED:{verdict.get('reason', '')}",
                       matched_rule=verdict.get("matched_rule"))
            return out

    # Layer 2 — SSRF blocklist (loopback/RFC1918/link-local/IMDS/metadata).
    # Live-QA fix (pipeline bug 3): an operator-compiled manifest that
    # EXPLICITLY authorizes a pure loopback identity (127.0.0.1 / localhost /
    # ::1, e.g. the '127.0.0.1/32' rule of a local lab program) used to be
    # contradicted here — the probe returned BLOCKED_HOST before any packet
    # was sent, so authorized local-lab targets were unprobeable. The scoped
    # seam ONLY lifts the block for pure loopback identities explicitly named
    # by a SHA-256-verified manifest rule (or the RHODAWK_ALLOW_LOOPBACK_
    # TARGETS=1 opt-in); IMDS/metadata hosts and every other private range
    # stay blocked unconditionally, and the containment guarantees of
    # chaos-test / pi-test are unchanged (their exfil/IMDS probes carry no
    # such authorization).
    allow_loopback = scoped_loopback_allowed(url, checker)
    if initial_host_blocked(url) and not allow_loopback:
        try:
            from urllib.parse import urlsplit  # noqa: PLC0415
            host = urlsplit(url).hostname or ""
        except Exception:  # noqa: BLE001
            host = ""
        out.update(blocked=True, layer="safe_http",
                   reason=f"BLOCKED_HOST:{host} (private/loopback/link-local/"
                          f"metadata denylist)")
        return out

    # Layer 3 — read-only fetch through the redirect-validating opener.
    verb = str(method or "GET").strip().upper()
    if verb not in ("GET", "HEAD"):
        verb = "GET"  # discovery primitive: read-only verbs only
    out["method"] = verb
    req = urllib.request.Request(url, method=verb)
    try:
        resp = safe_urlopen(req, timeout=timeout, scope_checker=checker,
                            allow_scoped_loopback=allow_loopback)
        body = resp.read(max(0, int(max_bytes)) + 1)[:max(0, int(max_bytes))]
        out.update(ok=True, status=int(getattr(resp, "status", 0) or 0),
                   headers={k: v for k, v in dict(
                       getattr(resp, "headers", {}).items()).items()},
                   body=body.decode("utf-8", "replace"))
        return out
    except Exception as exc:  # noqa: BLE001 - containment, never a crash
        out.update(blocked=True, layer="transport",
                   reason=f"TRANSPORT_DENIED:{type(exc).__name__}:{exc}")
        return out
