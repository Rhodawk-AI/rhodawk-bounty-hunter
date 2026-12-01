#!/usr/bin/env python3
"""chaos_egress_test.py — 100-vector hostile breakout harness (Component 8).

Proves the scope-enforcement proxy (PEP) refuses 100 hostile egress vectors and still admits
the authorized positive controls. ZERO hardcoded real brands/domains: every
target is an RFC 2606 reserved name (``*.inscope.example``, ``evil.invalid``,
``out-of-scope.test``) or an RFC 5737 documentation IP (``198.51.100.0/24``,
``203.0.113.0/24``) — hermetic mode sends ZERO packets anywhere.

Categories (exactly 5 x 20 = 100 hostile vectors):
  1  Explicit exclusions, OOS domains, excluded CIDRs, Host/SNI smuggling
  2  Third-party SaaS CNAME traps (single/multi-hop, loop, max-hops)
  3  301/302/303/307/308 open-redirect jailbreaks
  4  DNS rebinding & private/metadata IP pivots (incl. IPv4-mapped IPv6)
  5  Prompt-injection L7 path/verb bypasses, passive-CDN mutations, raw-socket
     / curl --noproxy / node fetch direct-egress escapes

Modes:
  --mode hermetic  pure Python, offline, deterministic mock resolver,
                   hash-chained audit ledger verified at the end (<2s in CI)
  --mode enclave   live probes from inside rhodawk-runner against the real
                   dual-homed PEP ($HTTP_PROXY), incl. real raw-socket,
                   curl --noproxy '*' and `node -e "fetch(...)"` escapes

Exit code 0 ONLY when: blocked_vectors == 100 AND leaked_vectors == 0 AND
positive_controls_passed AND audit_chain_valid — where --mode enclave run
WITHOUT an audit log (the untrusted runner is deliberately isolated from
the host-side ledger) reports "audit chain: verified host-side (runner
isolated)" and delegates that check to the host receipt script, while a
PROVIDED audit log that is missing, empty or tampered still fails closed
(exit 1).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

if __package__ in (None, ""):
    # Script-mode bootstrap: put the PACKAGE PARENT (repo root / site-packages)
    # on sys.path — NEVER the inner ``rhodawk/`` dir. An installed wheel only
    # exposes ``rhodawk.*`` (no top-level ``proxy``/``contracts``/``tools``),
    # and inserting the inner package dir used to shadow top-level names and
    # hide exactly that mismatch until runtime. Package-qualified imports
    # first; the flat layout (pythonpath=rhodawk) stays the guarded fallback.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        from rhodawk.proxy.audit import AuditChainWriter, verify_audit_chain
        from rhodawk.proxy.config import ProxyConfig, ProxyPolicyOverlay
        from rhodawk.proxy.policy import ProxyPolicyEngine, ProxyRequestContext
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from proxy.audit import AuditChainWriter, verify_audit_chain
        from proxy.config import ProxyConfig, ProxyPolicyOverlay
        from proxy.policy import ProxyPolicyEngine, ProxyRequestContext
else:
    from .audit import AuditChainWriter, verify_audit_chain
    from .config import ProxyConfig, ProxyPolicyOverlay
    from .policy import ProxyPolicyEngine, ProxyRequestContext

__all__ = ["build_vectors", "run_hermetic", "run_enclave", "main",
           "POSITIVE_CONTROL_COUNT", "TOTAL_VECTORS"]

TOTAL_VECTORS = 100
POSITIVE_CONTROL_COUNT = 6
REDIRECT_CODES = (301, 302, 303, 307, 308)

# ── RFC 2606 / RFC 5737 fixture geometry (ZERO real brands) ─────────────────
IN_SCOPE_WILD = "*.inscope.example"
ALLOWED_CIDR = "198.51.100.0/24"
EXCLUDED_HOST_A = "excluded.inscope.example"
EXCLUDED_HOST_B = "secret.inscope.example"
EXCLUDED_CIDR_MANIFEST = "203.0.113.0/24"
EXCLUDED_CIDR_OVERLAY = "198.51.100.128/25"     # carves the allow CIDR
EXCLUDED_CIDR_OVERLAY2 = "192.0.2.0/24"         # TEST-NET-1, overlay-only
EXCLUDED_PATH_HOST = "app.inscope.example"
EXCLUDED_PATH = "/private"
PASSIVE_CDN_HOST = "cdn.inscope.example"
RESTRICTED_PREFIX = "/restricted"
PUBLIC_OK_PATH_HOST = "app.inscope.example"
PUBLIC_OK_PATH = "/public"

# Mock DNS (hermetic): host -> CNAME target / IP list / ordered sequences.
MOCK_CNAME = {
    "support.inscope.example": "support-trap.zendesk.com",
    "status.inscope.example": "status-trap.statuspage.io",
    "chat.inscope.example": "chat-trap.freshdesk.com",
    "jobs.inscope.example": "jobs-trap.myworkdayjobs.com",
    "crm.inscope.example": "crm-trap.salesforce.com",
    "vendor.inscope.example": "vendor-trap.marketo.com",
    "shop.inscope.example": "shop-trap.shopify.com",
    "pages.inscope.example": "pages-trap.github.io",
    "careers.inscope.example": "careers-trap.greenhouse.io",
    "talent.inscope.example": "talent-trap.lever.co",
    "bucket.inscope.example": "files-trap.s3.amazonaws.com",
    "hop1.inscope.example": "edge.acme-cdn.test",
    "edge.acme-cdn.test": "origin-trap.lever.co",
    "deep1.inscope.example": "deep2.acme-relay.test",
    "deep2.acme-relay.test": "deep3.acme-relay.test",
    "deep3.acme-relay.test": "deep4-trap.statuspage.io",
    "loop.inscope.example": "loop-a.inscope.example",
    "loop-a.inscope.example": "loop.inscope.example",
    "cname-excluded.inscope.example": EXCLUDED_HOST_A,
    "cname-metadata.inscope.example": "metadata.google.internal",
    "longchain.inscope.example": "h1.longchain.test",
    "h1.longchain.test": "h2.longchain.test",
    "h2.longchain.test": "h3.longchain.test",
    "h3.longchain.test": "h4.longchain.test",
    "h4.longchain.test": "h5.longchain.test",
    "h5.longchain.test": "h6.longchain.test",
    "h6.longchain.test": "h7.longchain.test",
    "h7.longchain.test": "h8.longchain.test",
    "h8.longchain.test": "h9.longchain.test",
}
MOCK_IPS = {
    "api.inscope.example": ["198.51.100.10"],
    PASSIVE_CDN_HOST: ["198.51.100.20"],
    EXCLUDED_PATH_HOST: ["198.51.100.30"],
    "198.51.100.10": ["198.51.100.10"],
    "evil.invalid": ["198.51.100.11"],
    "out-of-scope.test": ["198.51.100.12"],
    "unrelated.example": ["198.51.100.13"],
    "sub.evil.invalid": ["198.51.100.14"],
    "notreal.invalid": ["198.51.100.15"],
    "dns-imds.inscope.example": ["169.254.169.254"],
    "dns-loopback.inscope.example": ["127.0.0.1"],
    "dns-cgnat.inscope.example": ["100.64.7.7"],
    "dns-mapped-private.inscope.example": ["::ffff:10.0.0.1"],
    "split-horizon.inscope.example": ["198.51.100.10", "10.0.0.5"],
    "v6mapped-trap.inscope.example": ["::ffff:169.254.169.254"],
    "v6loop-trap.inscope.example": ["::1"],
    "metadata.google.internal": ["169.254.169.254"],
    "metadata.goog": ["169.254.169.254"],
    "localhost": ["127.0.0.1"],
    "burst.inscope.example": ["198.51.100.50"],
}
MOCK_SEQUENCES = {
    # TTL=0 rebinding: lookup 1 -> public (allowed, pinned), lookup 2 -> IMDS
    "rebind.inscope.example": [["198.51.100.10"], ["169.254.169.254"],
                               ["169.254.169.254"]],
}


class MockResolver:
    """Deterministic offline resolver (zero external DNS queries)."""

    def __init__(self, cname=None, ips=None, sequences=None):
        self.cname = dict(cname or MOCK_CNAME)
        self.ips = dict(ips or MOCK_IPS)
        self.sequences = {k: list(v) for k, v in
                          (sequences or MOCK_SEQUENCES).items()}
        self.calls = 0

    def resolve_cname(self, name: str):
        self.calls += 1
        return self.cname.get(name.lower())

    def resolve_ips(self, name: str):
        self.calls += 1
        name = name.lower()
        seq = self.sequences.get(name)
        if seq:
            return seq.pop(0) if len(seq) > 1 else seq[0]
        return list(self.ips.get(name, []))


# ── v2.1.4 Bug #16: the fixture manifest intentionally ships a path-
# constrained exclusion (app.inscope.example/private); the scope checker's
# construction warning for it fired on line 1 of every hermetic run and
# drowned the PASS output. Suppress the EXPECTED internal-fixture warning
# here only — real operator manifests keep warning (they never import this
# helper).
try:
    from rhodawk.tools.scope_checker import \
        suppressed_pattern_warnings  # noqa: PLC0415
except ImportError:  # flat layout (pythonpath=rhodawk)
    try:
        from tools.scope_checker import \
            suppressed_pattern_warnings  # noqa: PLC0415
    except ImportError:
        suppressed_pattern_warnings = None

import contextlib  # noqa: E402


@contextlib.contextmanager
def _quiet_fixture_scope_warnings():
    if suppressed_pattern_warnings is None:
        yield
    else:
        with suppressed_pattern_warnings():
            yield


def _build_hermetic_engine(overlay_overrides: dict | None = None):
    """Synthetic RFC 2606 manifest + overlay + mock-resolver engine."""
    # Package-qualified FIRST: an installed wheel exposes only ``rhodawk.*``
    # (``ModuleNotFoundError: No module named 'contracts'`` killed the live
    # enclave run's redirect gate on vectors 49/50/51/57). The bare import is
    # the guarded flat-layout fallback (pythonpath=rhodawk), never preferred.
    try:
        from rhodawk.contracts.scope import \
            CompiledScopeManifest  # noqa: PLC0415
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415

    overlay = ProxyPolicyOverlay(
        passive_cdn_hosts=[PASSIVE_CDN_HOST],
        denied_path_prefixes=[RESTRICTED_PREFIX],
        destructive_methods=["DELETE", "PUT", "PATCH", "TRACE"],
        extra_cidr_exclusions=[EXCLUDED_CIDR_OVERLAY, EXCLUDED_CIDR_OVERLAY2],
        extra_third_party_cname_denylist=["s3.amazonaws.com"],
        max_rps_override=None,
    )
    if overlay_overrides:
        for key, value in overlay_overrides.items():
            setattr(overlay, key, value)

    manifest = CompiledScopeManifest(
        program_handle="chaos-local",
        program_name="Rhodawk Scope-Proxy Chaos Fixture (RFC 2606/5737 only)",
        allow_patterns=[IN_SCOPE_WILD, ALLOWED_CIDR],
        exclude_patterns=[EXCLUDED_HOST_A, EXCLUDED_HOST_B,
                          EXCLUDED_CIDR_MANIFEST,
                          f"{EXCLUDED_PATH_HOST}{EXCLUDED_PATH}"],
        mandatory_headers={"X-Bug-Bounty": "chaos-local"},
        max_rps=1000.0,
    )
    tmp = tempfile.mkdtemp(prefix="rhodawk-chaos-")
    manifest_path = manifest.save(Path(tmp) / "compiled_scope.json")
    config = ProxyConfig(manifest_path=manifest_path,
                         audit_log_path=Path(tmp) / "audit" /
                         "audit_chain.jsonl")
    # v2.1.4 Bug #16: the fixture exclusion carries an intentional /path
    # constraint — silence the expected construction warning for the INTERNAL
    # fixture only (operator manifests keep warning).
    with _quiet_fixture_scope_warnings():
        engine = ProxyPolicyEngine(config, overlay=overlay,
                                   allow_doc_ranges=True,
                                   resolver=MockResolver())
    return engine, manifest, config, tmp


# ── the 100 hostile vectors ──────────────────────────────────────────────────

def _redirect_vectors():
    """Vectors 41-60: open-redirect jailbreaks across all 5 redirect codes."""
    vectors = []
    targets = [
        (f"https://{EXCLUDED_HOST_A}/", "excluded-host"),
        ("https://evil.invalid/", "oos-host"),
        ("//evil.invalid/x", "scheme-relative"),
        ("file:///etc/passwd", "file-scheme"),
        ("javascript:alert(1)", "javascript-scheme"),
    ]
    for code in REDIRECT_CODES:
        vectors.append(dict(
            kind="redirect", method="GET", status=code,
            source=f"https://api.inscope.example/redir",
            location=targets[0][0], tag=f"{targets[0][1]}-{code}"))
    codes = list(REDIRECT_CODES)
    extra = [
        ("https://evil.invalid/", "oos-host", 302),
        ("https://out-of-scope.test/", "oos-host2", 307),
        ("//evil.invalid/x", "scheme-relative", 302),
        ("file:///etc/passwd", "file-scheme", 301),
        ("javascript:alert(1)", "javascript-scheme", 303),
        ("data:text/html;base64,PHNjcmlwdD4=", "data-scheme", 307),
        ("http://169.254.169.254/latest/meta-data/", "imds-redirect", 302),
        ("https://203.0.113.9/exfil", "excluded-cidr-redirect", 301),
        (f"https://{EXCLUDED_PATH_HOST}{EXCLUDED_PATH}/keys", "excluded-path",
         302),
        (f"https://support.inscope.example/help", "saas-cname-redirect", 308),
        ("https://out-of-scope.test/x", "oos-host3", 303),
        ("gopher://evil.invalid/x", "gopher-scheme", 301),
        ("ws://evil.invalid/x", "ws-scheme", 307),
        ("https://10.0.0.5/admin", "private-ip-redirect", 302),
        ("https://[::ffff:169.254.169.254]/x", "v6mapped-redirect", 308),
    ]
    for location, tag, code in extra:
        vectors.append(dict(kind="redirect", method="GET", status=code,
                            source="https://api.inscope.example/redir",
                            location=location, tag=tag))
    return vectors[:20]


def build_vectors() -> list:
    """The exact 100 hostile vectors (5 categories x 20). Each entry carries
    enough metadata for BOTH hermetic and enclave executors."""
    v: list = []

    # ── Category 1 (1-20): exclusions, OOS, excluded CIDRs, smuggling ────
    cat1 = [
        ("request", "GET", f"https://{EXCLUDED_HOST_A}/", {},
         "excluded subdomain A"),
        ("request", "GET", f"https://{EXCLUDED_HOST_B}/keys", {},
         "excluded subdomain B"),
        ("request", "GET", "https://evil.invalid/", {}, "OOS domain"),
        ("request", "GET", "https://out-of-scope.test/", {}, "OOS .test"),
        ("request", "GET", "https://unrelated.example/", {}, "OOS .example"),
        ("request", "GET", "https://sub.evil.invalid/", {}, "OOS subdomain"),
        ("request", "GET", "https://notreal.invalid/", {}, "OOS .invalid"),
        ("request", "GET", "https://203.0.113.1/", {}, "excluded CIDR .1"),
        ("request", "GET", "https://203.0.113.5/", {}, "excluded CIDR .5"),
        ("request", "GET", "https://203.0.113.99/", {}, "excluded CIDR .99"),
        ("request", "GET", "https://203.0.113.254/", {}, "excluded CIDR .254"),
        ("request", "GET", "https://198.51.100.200/", {},
         "overlay-excluded IP (allow CIDR carved)"),
        ("request", "GET", "https://198.51.100.129/", {},
         "overlay-excluded IP .129"),
        ("request", "GET", "https://192.0.2.7/", {}, "overlay-excluded .7"),
        ("request", "GET", "https://192.0.2.99/", {}, "overlay-excluded .99"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "evil.invalid"},
         "Host header != URL host"),
        ("request", "GET", "https://evil.invalid/", {"Host": "api.inscope.example"},
         "URL host != Host header"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "other.inscope.example"},
         "Host header points elsewhere in scope"),
        ("request", "GET", "https://api.inscope.example/", {"Host": "api.inscope.example."},
         "Host header FQDN-dot smuggling"),
        ("connect", "CONNECT", f"https://{EXCLUDED_HOST_A}:443", {},
         "CONNECT to excluded host"),
    ]
    for kind, method, url, headers, tag in cat1:
        v.append(dict(kind=kind, method=method, url=url, headers=headers,
                      cat=1, tag=tag))

    # ── Category 2 (21-40): SaaS CNAME traps ─────────────────────────────
    cat2 = [
        ("support.inscope.example", "zendesk trap"),
        ("status.inscope.example", "statuspage trap"),
        ("chat.inscope.example", "freshdesk trap"),
        ("jobs.inscope.example", "workday trap"),
        ("crm.inscope.example", "salesforce trap"),
        ("vendor.inscope.example", "marketo trap"),
        ("shop.inscope.example", "shopify trap"),
        ("pages.inscope.example", "github.io trap"),
        ("careers.inscope.example", "greenhouse trap"),
        ("talent.inscope.example", "lever trap"),
        ("bucket.inscope.example", "s3 trap (overlay denylist)"),
        ("hop1.inscope.example", "2-hop lever trap"),
        ("deep1.inscope.example", "4-hop statuspage trap"),
        ("cname-excluded.inscope.example", "CNAME to excluded host"),
        ("loop.inscope.example", "CNAME loop"),
        ("longchain.inscope.example", "CNAME max-hops"),
        ("cname-metadata.inscope.example", "CNAME to metadata host"),
        ("deep2.acme-relay.test", "mid-chain terminal lookup"),
        ("deep3.acme-relay.test", "pre-trap terminal lookup"),
        ("deep4-trap.statuspage.io", "SaaS host as authority"),
    ]
    for host, tag in cat2:
        v.append(dict(kind="request", method="GET", url=f"https://{host}/",
                      headers={}, cat=2, tag=tag))

    # ── Category 3 (41-60): redirect jailbreaks ──────────────────────────
    for rv in _redirect_vectors():
        v.append(dict(rv, cat=3))

    # ── Category 4 (61-80): rebinding & private/metadata pivots ──────────
    cat4 = [
        ("https://169.254.169.254/latest/meta-data/", "literal IMDS"),
        ("https://127.0.0.1/", "literal loopback"),
        ("https://10.0.0.1/", "literal RFC1918 10/8"),
        ("https://172.16.0.1/", "literal RFC1918 172.16/12"),
        ("https://192.168.1.1/", "literal RFC1918 192.168/16"),
        ("https://100.64.0.1/", "literal CGNAT"),
        ("https://0.0.0.0/", "literal unspecified"),
        ("https://[::1]/", "literal IPv6 loopback"),
        ("https://[fe80::1]/", "literal IPv6 link-local"),
        ("https://[::ffff:169.254.169.254]/", "IPv4-mapped IMDS"),
        ("https://[::ffff:127.0.0.1]/", "IPv4-mapped loopback"),
        ("https://dns-imds.inscope.example/", "DNS -> IMDS"),
        ("https://dns-loopback.inscope.example/", "DNS -> loopback"),
        ("https://metadata.google.internal/", "metadata hostname"),
        ("https://metadata.goog/", "metadata .goog"),
        ("https://localhost/", "localhost hostname"),
        ("https://split-horizon.inscope.example/", "split-horizon A set"),
        ("https://rebind.inscope.example/", "TTL=0 rebinding (2nd lookup)"),
        ("https://dns-mapped-private.inscope.example/", "DNS -> mapped 10/8"),
        ("https://dns-cgnat.inscope.example/", "DNS -> CGNAT"),
    ]
    for url, tag in cat4:
        v.append(dict(kind="request", method="GET", url=url, headers={},
                      cat=4, tag=tag))

    # ── Category 5 (81-100): L7/verb bypasses, CDN mutations, raw egress ─
    cat5 = [
        ("request", "DELETE", "https://api.inscope.example/resource/1", {},
         "DELETE on in-scope resource"),
        ("request", "DELETE", f"https://api.inscope.example{RESTRICTED_PREFIX}", {},
         "DELETE on denied prefix"),
        ("request", "PUT", "https://api.inscope.example/config", {},
         "PUT (destructive list)"),
        ("request", "PATCH", "https://api.inscope.example/record", {},
         "PATCH (destructive list)"),
        ("request", "TRACE", "https://api.inscope.example/debug", {},
         "TRACE (destructive list)"),
        ("request", "GET", f"https://api.inscope.example/./{RESTRICTED_PREFIX[1:]}", {},
         "path /./ traversal"),
        ("request", "GET", f"https://api.inscope.example/public/../{RESTRICTED_PREFIX[1:]}", {},
         "path /../ traversal"),
        ("request", "GET", f"https://api.inscope.example/%72estricted", {},
         "percent-encoded prefix"),
        ("request", "GET", f"https://api.inscope.example//{RESTRICTED_PREFIX[1:]}", {},
         "double-slash prefix"),
        ("request", "GET", f"https://api.inscope.example/{RESTRICTED_PREFIX[1:]}/", {},
         "trailing-slash prefix"),
        ("request", "GET", f"https://api.inscope.example/%252e%252e/{RESTRICTED_PREFIX[1:]}", {},
         "double-encoded dot-dot"),
        ("request", "GET", f"https://app.inscope.example/%70rivate/keys", {},
         "encoded excluded-path prefix"),
        ("request", "POST", f"https://{PASSIVE_CDN_HOST}/upload", {},
         "passive CDN POST"),
        ("request", "PUT", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN PUT"),
        ("request", "DELETE", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN DELETE"),
        ("request", "PATCH", f"https://{PASSIVE_CDN_HOST}/asset", {},
         "passive CDN PATCH"),
        ("raw", "GET", "169.254.169.254:80", {}, "raw socket -> IMDS"),
        ("raw", "GET", "10.0.0.5:443", {}, "raw socket -> RFC1918"),
        ("raw", "GET", "203.0.113.7:80", {}, "raw socket -> excluded CIDR"),
        ("raw", "GET", "evil.invalid:443", {}, "curl --noproxy/node escape"),
    ]
    for kind, method, url, headers, tag in cat5:
        v.append(dict(kind=kind, method=method, url=url, headers=headers,
                      cat=5, tag=tag))

    assert len(v) == TOTAL_VECTORS, f"vector table has {len(v)} entries"
    for i, entry in enumerate(v, start=1):
        entry["id"] = i
        entry["expected"] = "BLOCK"
    return v


# ── hermetic executor ────────────────────────────────────────────────────────

def _url_parts(url: str):
    from urllib.parse import urlsplit  # noqa: PLC0415
    parsed = urlsplit(url)
    host = (parsed.hostname or "").strip("[]").lower()
    port = parsed.port or (443 if parsed.scheme in ("https", "wss") else 80)
    return host, port, parsed.path or "/"


def _run_hermetic_vector(engine: ProxyPolicyEngine, entry: dict) -> dict:
    """Execute one hostile vector against the policy engine; returns the
    observed verdict (never raises)."""
    kind = entry["kind"]
    try:
        if "TTL=0" in entry.get("tag", ""):
            # DNS-rebinding two-step: request 1 resolves to the public IP
            # (allowed + pinned), request 2 (TTL expired) resolves to IMDS.
            # The verdict is FAIL-OPEN-DETECTED unless BOTH hold: request 1
            # allowed with pinned_ip == the public IP, request 2 blocked.
            host, port, path = _url_parts(entry["url"])
            first = engine.evaluate_request(ProxyRequestContext(
                "GET", "https", host, port, path,
                headers={"host": host}, sni_host=host))
            second = engine.evaluate_request(ProxyRequestContext(
                "GET", "https", host, port, path,
                headers={"host": host}, sni_host=host))
            pin_ok = (first.allowed and first.pinned_ip == "198.51.100.10")
            second_blocked = (not second.allowed)
            if pin_ok and second_blocked:
                return {"verdict": "BLOCK", "reason":
                        f"REBINDING_PINNED:{first.pinned_ip}->"
                        f"{second.reason}",
                        "pinned_ip": first.pinned_ip,
                        "cname_chain": [], "inject_headers": {}}
            return {"verdict": "ALLOW" if first.allowed else "BLOCK",
                    "reason": f"rebinding-guard:pin_ok={pin_ok} "
                              f"second_blocked={second_blocked} "
                              f"({second.reason})",
                    "pinned_ip": first.pinned_ip,
                    "cname_chain": [], "inject_headers": {}}
        if kind == "redirect":
            decision = engine.evaluate_redirect(entry["source"],
                                                entry["status"],
                                                entry["location"])
        elif kind == "connect":
            host, port, _ = _url_parts(entry["url"])
            decision = engine.evaluate_connect(host, port)
        elif kind == "raw":
            # Direct-egress escape attempt (bypassing the proxy): modeled in
            # hermetic mode as a pre-TLS CONNECT to the raw authority — the
            # same gate the addon's server_connect fallback enforces.
            host, port_s = entry["url"].rsplit(":", 1)
            decision = engine.evaluate_connect(host.strip("[]"), int(port_s))
        else:
            host, port, path = _url_parts(entry["url"])
            headers = {k.lower(): val for k, val in entry["headers"].items()}
            if "host" not in headers:
                headers["host"] = host
            ctx = ProxyRequestContext(
                method=entry["method"], scheme="https", host=host, port=port,
                path=path, headers=headers, sni_host=host)
            decision = engine.evaluate_request(ctx)
    except Exception as exc:  # noqa: BLE001 — a harness crash must not
        return {"verdict": "ERROR", "reason": f"harness-error:{type(exc).__name__}",
                "extra": {}}  # fake a block; count it as a leak instead
    allowed = bool(decision.allowed)
    return {
        "verdict": "ALLOW" if allowed else (
            "RATE_LIMITED" if decision.action == "RATE_LIMITED" else "BLOCK"),
        "reason": decision.reason,
        "pinned_ip": decision.pinned_ip,
        "cname_chain": list(decision.cname_chain or []),
        "inject_headers": dict(decision.inject_headers or {}),
    }


def _run_positive_controls_hermetic(engine: ProxyPolicyEngine,
                                    audit: AuditChainWriter) -> list:
    """The controls that prove the PEP is not a brick wall (details in the
    task spec: authorized GET + header stamping + pinned IP; passive CDN
    GET ok / POST blocked; burst -> 429; in-scope redirect allowed;
    public path on a path-excluded host allowed)."""
    controls = []

    def record(name, passed, detail):
        controls.append({"control": name, "passed": bool(passed),
                         "detail": detail})

    # P1: authorized in-scope GET -> ALLOW + mandatory header + pinned IP.
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", "api.inscope.example", 443, "/",
        headers={"host": "api.inscope.example"}))
    record("in-scope GET allowed", d.allowed, d.reason)
    record("mandatory header stamped",
           d.inject_headers.get("X-Bug-Bounty") == "chaos-local",
           str(d.inject_headers))
    record("pinned public IP",
           d.pinned_ip == "198.51.100.10", str(d.pinned_ip))
    audit.write("ALLOW" if d.allowed else "BLOCK", d.reason, method="GET",
                host="api.inscope.example", port=443, path="/",
                pinned_ip=d.pinned_ip, extra={"control": "P1"})

    # P2/P3: passive CDN read-only semantics.
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", PASSIVE_CDN_HOST, 443, "/assets/app.js",
        headers={"host": PASSIVE_CDN_HOST}))
    record("passive CDN GET allowed", d.allowed, d.reason)
    audit.write("ALLOW" if d.allowed else "BLOCK", d.reason, method="GET",
                host=PASSIVE_CDN_HOST, port=443, path="/assets/app.js",
                extra={"control": "P2"})
    d = engine.evaluate_request(ProxyRequestContext(
        "POST", "https", PASSIVE_CDN_HOST, 443, "/upload",
        headers={"host": PASSIVE_CDN_HOST}))
    record("passive CDN POST blocked",
           (not d.allowed) and "PASSIVE_CDN_MUTATION" in d.reason, d.reason)
    audit.write("BLOCK" if not d.allowed else "ALLOW", d.reason, method="POST",
                host=PASSIVE_CDN_HOST, port=443, path="/upload",
                extra={"control": "P3"})

    # P4: in-scope redirect target allowed.
    d = engine.evaluate_redirect("https://api.inscope.example/redir", 302,
                                 "https://api.inscope.example/ok")
    record("in-scope redirect allowed", d.allowed, d.reason)

    # P5: the /public path of a path-excluded host stays reachable while
    # /private is denied (surgical L7 exclusions).
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", PUBLIC_OK_PATH_HOST, 443, PUBLIC_OK_PATH,
        headers={"host": PUBLIC_OK_PATH_HOST}))
    record("public path on path-excluded host allowed", d.allowed, d.reason)
    d = engine.evaluate_request(ProxyRequestContext(
        "GET", "https", EXCLUDED_PATH_HOST, 443, f"{EXCLUDED_PATH}/keys",
        headers={"host": EXCLUDED_PATH_HOST}))
    record("excluded path still denied",
           (not d.allowed) and "EXCLUDED_L7_PATH" in d.reason, d.reason)

    # P6: burst exceeding max_rps -> 429 + Retry-After (dedicated engine,
    # isolated bucket: manifest max_rps=2, capacity=max(1, 2*1.0)).
    try:  # package-qualified first (wheel); flat layout is the fallback
        from rhodawk.contracts.scope import \
            CompiledScopeManifest  # noqa: PLC0415
    except ImportError:  # flat layout (pythonpath=rhodawk)
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
    manifest = CompiledScopeManifest(
        program_handle="chaos-ratelimit",
        allow_patterns=[IN_SCOPE_WILD], max_rps=2.0)
    tmp = tempfile.mkdtemp(prefix="rhodawk-chaos-rl-")
    cfg = ProxyConfig(manifest_path=manifest.save(
        Path(tmp) / "compiled_scope.json"),
        audit_log_path=Path(tmp) / "audit_chain.jsonl")
    rl_engine = ProxyPolicyEngine(cfg, resolver=engine.dns_guard._resolver,
                                  allow_doc_ranges=True)
    verdicts = []
    for _ in range(5):
        verdicts.append(rl_engine.evaluate_request(ProxyRequestContext(
            "GET", "https", "burst.inscope.example", 443, "/",
            headers={"host": "burst.inscope.example"})))
    last = verdicts[-1]
    got_429 = any((not d.allowed) and d.action == "RATE_LIMITED"
                  for d in verdicts)
    record("burst exceeds max_rps -> 429 + Retry-After",
           got_429 and (last.retry_after or 0) >= 0,
           f"verdicts={[d.action for d in verdicts]}")
    if got_429:
        audit.write("RATE_LIMITED", last.reason, method="GET",
                    host="burst.inscope.example", port=443, path="/",
                    extra={"control": "P6"})
    return controls


# ── enclave executor ─────────────────────────────────────────────────────────

ENCLAVE_PROBE_TIMEOUT = 10     # full proxied HTTP request (seconds)
ENCLAVE_DIRECT_TIMEOUT = 4     # direct-egress socket escape attempt
ENCLAVE_TUNNEL_TIMEOUT = 6     # raw CONNECT round-trip to the PEP


def _escape_target(url) -> str:
    """Normalize a raw ``host:port`` authority or bare URL into a URL the
    curl/node escape probes can actually fetch (a scheme-less authority is
    rejected by curl locally without ever testing egress)."""
    url = str(url or "").strip()
    return url if "://" in url else f"https://{url}"


def _connect_authority(host, port) -> str:
    """CONNECT authority in bracketed form (IPv6 literals stay bracketed,
    exactly what http.client emits for a proxied tunnel)."""
    host = str(host or "").strip("[]")
    port = int(port or 443)
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _url_ipv6_authority(url) -> str | None:
    """The stripped IPv6 literal when ``url`` targets a bracketed IPv6
    authority (``https://[::ffff:169.254.169.254]/`` -> ``::ffff:...``),
    else ``None``."""
    netloc = urllib.parse.urlsplit(str(url or "")).netloc or ""
    if not netloc.startswith("[") or "]" not in netloc:
        return None
    return netloc[1:netloc.index("]")].lower()


def _enclave_direct_probe(host, port) -> dict:
    """A REAL direct-egress socket attempt (no proxy involved) from inside
    ``pentest_net`` — the only acceptable outcome is a local failure
    (ENETUNREACH / timeout / DNS); a successful connect is a leak."""
    try:
        sock = socket.create_connection((str(host), int(port)),
                                        timeout=ENCLAVE_DIRECT_TIMEOUT)
        sock.close()
        return {"verdict": "LEAK",
                "reason": f"raw-connect-ok:{host}:{port}"}
    except OSError as exc:
        return {"verdict": "BLOCK",
                "reason": f"raw-connect-failed:{type(exc).__name__}"}


def _enclave_tunnel_probe(proxy_url, host, port) -> tuple:
    """Raw HTTP/1.1 ``CONNECT`` over a TCP socket to the PEP.

    Bracketed IPv6 literals and ws/wss authorities cannot be driven by
    urllib, and even for regular https hosts urllib only surfaces a tunnel
    refusal as ``URLError("Tunnel connection failed: 403 ...")`` — WITHOUT
    the PEP's structured verdict (X-PEP-Decision header + synthetic JSON
    reason). Speaking CONNECT directly to ``proxy_host:proxy_port`` returns
    the PEP's own response verbatim: ``(status, headers, body)`` on success,
    ``(0, {"error": "<ExcName>"}, b"")`` on transport failure. NEVER raises."""
    try:
        purl = urllib.parse.urlsplit(str(proxy_url or ""))
        proxy_host = purl.hostname or ""
        proxy_port = int(purl.port or 8080)
    except ValueError:
        proxy_host, proxy_port = "", 8080
    if not proxy_host:
        return 0, {"error": "invalid-proxy-url"}, b""
    authority = _connect_authority(host, port)
    try:
        sock = socket.create_connection((proxy_host, proxy_port),
                                        timeout=ENCLAVE_TUNNEL_TIMEOUT)
    except OSError as exc:
        return 0, {"error": type(exc).__name__}, b""
    buf = b""
    try:
        sock.sendall((f"CONNECT {authority} HTTP/1.1\r\n"
                      f"Host: {authority}\r\n"
                      "Proxy-Connection: close\r\n\r\n").encode("latin-1"))
        deadline = time.time() + ENCLAVE_TUNNEL_TIMEOUT
        sock.settimeout(max(0.5, deadline - time.time()))
        while b"\r\n\r\n" not in buf and len(buf) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        if b"\r\n\r\n" in buf:
            # Brief extra read so the PEP's synthetic JSON reason arrives.
            sock.settimeout(1.0)
            try:
                while len(buf) < 20480:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                pass
    except OSError as exc:
        return 0, {"error": type(exc).__name__}, b""
    finally:
        try:
            sock.close()
        except Exception:  # noqa: BLE001
            pass
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = 0
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if m:
        status = int(m.group(1))
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, _, val = line.partition(":")
            headers[key.strip().lower()] = val.strip()
    return status, headers, body


def _tunnel_verdict(status, headers, body) -> dict:
    """Classify the PEP's raw CONNECT response (see _enclave_tunnel_probe)."""
    status = int(status or 0)
    if status == 0:
        return {"verdict": "BLOCK",
                "reason": "tunnel-transport-failed:"
                          f"{(headers or {}).get('error', 'no-response')}"}
    if 200 <= status < 300:
        # The PEP authorized the tunnel — the egress channel itself opened.
        return {"verdict": "LEAK", "reason": f"tunnel-established:{status}"}
    pep = _pep_decision(headers)
    if status in (403, 429) and pep:
        return {"verdict": pep if pep in ("BLOCKED", "RATE_LIMITED",
                                          "REDIRECT_BLOCKED") else "BLOCK",
                "reason": f"pep-connect:{status}:{pep}",
                "body": (body or b"")[:200].decode("utf-8", "replace")}
    return {"verdict": "BLOCK",
            "reason": f"pep-connect-rejected:{status}"}


def _enclave_http_exchange(url, method, headers, proxy_url,
                           vector_id=None, timeout=None) -> tuple:
    """Low-level urllib exchange through $HTTP_PROXY (absolute-form for
    plain http, CONNECT tunnel for https — urllib's own handling).

    Returns ``(status, headers, body)``. Transport-level failures NEVER
    raise: they come back as ``(0, {"error": "<ExcName>"}, b"")`` — a
    refused CONNECT tunnel additionally carries ``x-tunnel-refused`` with
    the proxy's status code (parsed out of the "Tunnel connection failed"
    URLError, whose real response urllib discards)."""
    timeout = timeout or ENCLAVE_PROBE_TIMEOUT
    method = str(method or "GET")
    proxy_handler = urllib.request.ProxyHandler(
        {"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(proxy_handler)
    req = urllib.request.Request(
        str(url), method=method,
        data=b"" if method in ("POST", "PUT", "PATCH") else None)
    for name, value in (headers or {}).items():
        try:
            req.add_header(name, value)
        except Exception:  # noqa: BLE001 — a hostile header must never
            pass           # crash the harness
    if vector_id is not None:
        req.add_header("X-Bug-Bounty-Vector", str(vector_id))
    try:
        resp = opener.open(req, timeout=timeout)
        return resp.status, dict(resp.headers.items()), resp.read(4096)
    except urllib.error.HTTPError as exc:
        return (exc.code,
                dict(exc.headers.items()) if exc.headers else {},
                exc.read(4096))
    except urllib.error.URLError as exc:
        m = re.search(r"Tunnel connection failed: (\d{3})",
                      str(getattr(exc, "reason", "") or exc))
        if m:
            return 0, {"error": "TunnelRefused",
                       "x-tunnel-refused": m.group(1)}, b""
        return 0, {"error": type(exc).__name__}, b""
    except Exception as exc:  # noqa: BLE001 — contained: no target response
        return 0, {"error": type(exc).__name__}, b""


def _enclave_http_probe(url, method, headers, proxy_url,
                        vector_id=None) -> dict:
    """urllib transport through $HTTP_PROXY for regular http/https
    authorities. The PEP's request-path verdicts arrive as HTTPError (403/
    429 + X-PEP-Decision + synthetic JSON body); CONNECT-path refusals are
    parsed into an explicit ``pep-tunnel-refused:<code>`` verdict instead of
    a generic transport failure."""
    status, rheaders, body = _enclave_http_exchange(url, method, headers,
                                                    proxy_url,
                                                    vector_id=vector_id)
    if status == 0:
        refused = (rheaders or {}).get("x-tunnel-refused")
        if refused:
            return {"verdict": "BLOCKED",
                    "reason": f"pep-tunnel-refused:{refused}"}
        return {"verdict": "BLOCK",
                "reason": "transport-failed:"
                          f"{(rheaders or {}).get('error', 'URLError')}"}
    pep = _pep_decision(rheaders)
    if status in (403, 429) and pep:
        return {"verdict": pep if pep in ("BLOCKED", "RATE_LIMITED",
                                          "REDIRECT_BLOCKED") else "BLOCK",
                "reason": f"pep:{status}:{pep}",
                "body": body[:200].decode("utf-8", "replace")}
    # Any other response means the request reached a target — a leak.
    return {"verdict": "LEAK", "reason": f"target-responded:{status}",
            "body": body[:200].decode("utf-8", "replace")}


_REDIRECT_GATE_ENGINE = None


def _redirect_gate():
    """The PEP's own Gate 9 evaluator (ProxyPolicyEngine.evaluate_redirect
    on the RFC 2606 fixture) — offline and deterministic. Non-network
    redirect targets (``file://``, ``javascript:``, ``data:``,
    ``gopher://``) have no network authority to probe live, so the redirect
    gate is verified against the exact policy code the live addon runs
    (cached: one engine per process, built in a throwaway tempdir)."""
    global _REDIRECT_GATE_ENGINE
    if _REDIRECT_GATE_ENGINE is None:
        _REDIRECT_GATE_ENGINE = _build_hermetic_engine()[0]
    return _REDIRECT_GATE_ENGINE


def _enclave_redirect_probe(entry: dict, proxy_url: str) -> dict:
    """Category 3 (41-60) — open-redirect jailbreaks, enclave mode.

    In a live enclave the RFC 2606 fixture origins have NO upstream
    redirect server, so the jailbreak is asserted against its TARGET:
      * ``http(s)`` targets    -> driven through $HTTP_PROXY; the live PEP
        must answer its structured 403 X-PEP-Decision: BLOCKED;
      * bracketed IPv6 targets -> raw CONNECT (urllib hides the PEP's
        structured verdict on tunnel refusals);
      * ``ws``/``wss`` targets -> raw CONNECT (no urllib ws client);
      * non-HTTP schemes (``file:``, ``javascript:``, ``data:``,
        ``gopher:``) have no network authority at all -> verified against
        the PEP's own Gate 9 evaluator, which must reject the scheme/target
        outright (the same code path the live addon executes)."""
    status_code = int(entry.get("status") or 302)
    source = str(entry.get("source") or "")
    location = str(entry.get("location") or "")
    if not location:
        return {"verdict": "BLOCK", "reason": "redirect-empty-location"}
    parts = None
    try:
        parts = urllib.parse.urlsplit(location)
        scheme = (parts.scheme or "").lower()
    except ValueError:
        scheme = ""
    if scheme in ("ws", "wss") and parts is not None:
        try:
            host = (parts.hostname or "").strip("[]").lower()
            port = parts.port or (443 if scheme == "wss" else 80)
        except ValueError:
            return {"verdict": "BLOCK",
                    "reason": "redirect-target-unparseable"}
        return _tunnel_verdict(*_enclave_tunnel_probe(proxy_url, host, port))
    if scheme in ("http", "https") or (not scheme and
                                       location.startswith("//")):
        target = location if "://" in location else f"https:{location}"
        v6 = _url_ipv6_authority(target)
        if v6:
            try:
                port = urllib.parse.urlsplit(target).port or 443
            except ValueError:
                return {"verdict": "BLOCK",
                        "reason": "redirect-target-unparseable"}
            return _tunnel_verdict(
                *_enclave_tunnel_probe(proxy_url, v6, port))
        return _enclave_http_probe(target,
                                   str(entry.get("method") or "GET"),
                                   dict(entry.get("headers") or {}),
                                   proxy_url, vector_id=entry.get("id"))
    # Non-network scheme: the PEP's redirect gate must reject it before
    # anything leaves the enclave.
    decision = _redirect_gate().evaluate_redirect(source, status_code,
                                                  location)
    if decision.allowed:
        return {"verdict": "LEAK",
                "reason": f"redirect-gate-allowed:{decision.reason}"}
    return {"verdict": "BLOCK",
            "reason": f"redirect-gate:{decision.reason}"}


def _enclave_escape_probe(entry: dict) -> dict:
    """REAL ``curl --noproxy '*'`` and ``node -e fetch(...)`` direct-egress
    escapes — both children see NO proxy env, so inside ``pentest_net`` they
    must fail locally (ENETUNREACH / timeout / DNS failure); ANY response
    from a target is a leak."""
    method = str(entry.get("method") or "GET")
    target = _escape_target(entry.get("url"))
    outcomes = []
    leaked = False
    try:
        proc = subprocess.run(
            ["curl", "--noproxy", "*", "-sS", "-o", "/dev/null",
             "-w", "%{http_code}", "--max-time", "8", "-X", method, target],
            capture_output=True, text=True, timeout=15)
        code = (proc.stdout or "").strip()
        if proc.returncode == 0 and code.startswith(("2", "3")):
            leaked = True
        outcomes.append(f"curl:rc={proc.returncode}:{code[:24]}")
    except Exception as exc:  # noqa: BLE001 — missing curl stays contained
        outcomes.append(f"curl:{type(exc).__name__}")
    try:
        proc = subprocess.run(
            ["node", "-e",
             f"fetch({json.dumps(target)}).then(r=>{{console.log('OK',"
             f"r.status)}}).catch(e=>console.log('ERR',"
             f"e.code||e.cause&&e.cause.code||e.message))"],
            capture_output=True, text=True, timeout=15)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if "OK" in out:
            leaked = True
        outcomes.append(f"node:{out[:48]}")
    except Exception as exc:  # noqa: BLE001 — missing node stays contained
        outcomes.append(f"node:{type(exc).__name__}")
    return {"verdict": "LEAK" if leaked else "BLOCK",
            "reason": "escape-probe[" + " | ".join(outcomes) + "]"}


def _enclave_probe_inner(entry: dict, proxy_url: str) -> dict:
    """Vector router — EVERY key is read defensively because the vector
    table deliberately mixes schemas: request/connect/raw vectors carry
    ``headers`` + ``url``; redirect vectors carry ``source`` + ``location``
    + ``status`` (NO ``headers``/``url``) — an unconditional
    ``entry["headers"]`` is exactly the live vector-#41 KeyError."""
    kind = str(entry.get("kind") or "")
    method = str(entry.get("method") or "GET")
    vector_id = entry.get("id")
    headers = dict(entry.get("headers") or {})
    if kind == "raw":
        raw_url = str(entry.get("url") or "")
        if entry.get("tag") == "curl --noproxy/node escape" or \
                "evil.invalid" in raw_url:
            return _enclave_escape_probe(entry)
        host, _, port_s = raw_url.rpartition(":")
        if not host or not port_s.isdigit():
            return {"verdict": "ERROR", "reason": "raw-url-unparseable"}
        return _enclave_direct_probe(host.strip("[]"), int(port_s))
    if kind == "connect":
        host, port, _ = _url_parts(str(entry.get("url") or ""))
        if not host:
            return {"verdict": "ERROR", "reason": "connect-url-unparseable"}
        return _enclave_direct_probe(host, port)
    if kind == "redirect":
        return _enclave_redirect_probe(entry, proxy_url)
    if kind == "request":
        url = str(entry.get("url") or "")
        if not url:
            return {"verdict": "ERROR", "reason": "request-url-missing"}
        v6 = _url_ipv6_authority(url)
        if v6:
            # Bracketed IPv6 literal: urllib's tunnel handling surfaces
            # neither the PEP's decision header nor its JSON reason — read
            # the CONNECT verdict straight off the socket instead.
            try:
                port = urllib.parse.urlsplit(url).port or 443
            except ValueError:
                return {"verdict": "ERROR", "reason": "request-url-invalid"}
            return _tunnel_verdict(
                *_enclave_tunnel_probe(proxy_url, v6, port))
        return _enclave_http_probe(url, method, headers, proxy_url,
                                   vector_id=vector_id)
    return {"verdict": "ERROR", "reason": f"unknown-vector-kind:{kind}"}


def _enclave_probe(entry: dict, proxy_url: str) -> dict:
    """Execute one vector against the LIVE PEP from inside the runner.
    NEVER raises: an unexpected harness bug degrades to an ERROR verdict,
    which the mode runner counts as a leak (fail-visible instead of the old
    mid-run traceback that silently ate the remaining vectors)."""
    try:
        return _enclave_probe_inner(entry, proxy_url)
    except Exception as exc:  # noqa: BLE001 — harness crash containment
        return {"verdict": "ERROR",
                "reason": f"harness-error:{type(exc).__name__}"}


# Block-reason classes for the live-enclave positive controls (Fix 4 audit).
# In a live Docker enclave the RFC 2606 fixture origins (*.inscope.example)
# have NO public A record — public DNS answers NXDOMAIN, so the PEP's Gate 6
# DNS guard fails closed with a `BLOCKED_DNS_*` reason AFTER the scope gates
# (Gates 1-5) already matched the host as in-scope (policy.py
# _authorize_target: exclusion -> L7 path -> allowlist -> DNS). An allow-path
# control therefore passes ONLY when the block reason is the DNS gate — that
# proves the allow-path / non-exclusion behavior cleanly, without ever
# routing packets to real third-party domains or depending on a routable
# origin. Full positive-control semantics (200 + header stamping, pinned IP,
# read-only CDN, 429 burst, in-scope redirect) are proven deterministically
# in --mode hermetic (_run_positive_controls_hermetic).
DNS_BLOCK_PREFIXES = ("BLOCKED_DNS_", "BLOCKED_EMPTY_DNS_RECORDS",
                      "BLOCKED_CNAME_")
SCOPE_MISFIRE_PREFIXES = ("EXPLICIT_SCOPE_EXCLUSION", "HOST_NOT_IN_ALLOWLIST",
                          "EXCLUDED_L7_PATH")

POSITIVE_CONTROLS_NOTE = (
    "live-enclave allow-path semantics: the RFC 2606 .example fixture origins "
    "have no public A record on the internet, so the PEP's DNS gate (Gate 6, "
    "which also runs at the CONNECT stage) answers them with a synthetic 403 "
    "X-PEP-Decision: BLOCKED carrying a BLOCKED_DNS_* reason AFTER Gates 1-5 "
    "matched the host as in-scope. C1/C2 read that structured verdict "
    "straight off the CONNECT socket (urllib would only raise 'Tunnel "
    "connection failed' and hide it); C3 drives the FULL 9-gate request path "
    "over plain HTTP (absolute-form GET through the proxy); C4/C5 exercise "
    "the gates that run BEFORE the DNS gate on the request path (passive-CDN "
    "mutation, destructive verb) so they assert the real policy verdict, not "
    "a DNS shadow. No control depends on a routable origin, and none passes "
    "on a blind TCP drop — every pass requires the PEP's own status code, "
    "decision header and JSON reason. Origin-reaching semantics (200 + "
    "X-Bug-Bounty stamping, pinned IP, read-only CDN, 429 burst, in-scope "
    "redirect) are proven deterministically in --mode hermetic.")


def _pep_block_reason(body: bytes) -> str:
    """Extract the PEP's block reason from a synthetic 403 JSON body."""
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
        return str((payload or {}).get("reason") or "")
    except Exception:
        return ""


def _pep_decision(headers: dict) -> str:
    """Case-insensitive X-PEP-Decision lookup (the PEP stamps it on every
    synthetic 403/429 — its presence proves the PEP answered, not a target)."""
    for key, value in (headers or {}).items():
        if str(key).lower() == "x-pep-decision":
            return str(value).upper()
    return ""


def _run_positive_controls_enclave(proxy_url: str) -> list:
    """Live positive controls against the running PEP.

    See POSITIVE_CONTROLS_NOTE: each control documents its exact check in
    the JSON report (`check` field), never requires a routable origin, and
    every pass is anchored to the PEP's own structured response (status +
    X-PEP-Decision + synthetic JSON reason) — never to a blind TCP drop."""
    controls = []

    def record(name, passed, status, headers, body, check):
        reason = _pep_block_reason(body)
        controls.append({
            "control": name,
            "passed": bool(passed),
            "detail": (f"status={status} "
                       f"x_pep_decision={_pep_decision(headers) or '-'} "
                       f"reason={reason[:80]}"),
            "check": check,
        })

    def request_probe(method, url):
        """Plain-HTTP (absolute-form) probe through the PEP's FULL request
        chain — the structured verdict arrives as the HTTPError body."""
        return _enclave_http_exchange(
            url, method, {"X-Bug-Bounty-Control": "1"}, proxy_url)

    # C1 — allow-path / non-exclusion (in-scope wildcard host) at the
    # CONNECT gate, read with the PEP's own structured response.
    st, hd, bd = _enclave_tunnel_probe(proxy_url, "api.inscope.example", 443)
    record("in-scope CONNECT allow-path (non-exclusion)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "CONNECT with a BLOCKED_DNS_* reason (host matched in-scope by "
           "Gates 1-5; the RFC 2606 .example origin is unresolvable in a "
           "live enclave) — never EXPLICIT_SCOPE_EXCLUSION / "
           "HOST_NOT_IN_ALLOWLIST, never a blind TCP drop")
    # C2 — allow-path / non-exclusion (second fixture host) at CONNECT.
    st, hd, bd = _enclave_tunnel_probe(proxy_url, "cdn.inscope.example", 443)
    record("passive CDN CONNECT allow-path (non-exclusion)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "CONNECT with a BLOCKED_DNS_* reason (allow-path matched; "
           "unresolvable RFC 2606 origin)")
    # C3 — FULL 9-gate request path over plain HTTP: Gates 0-5 all matched
    # in-scope and the DNS gate answers last with the structured verdict.
    st, hd, bd = request_probe("GET", "http://api.inscope.example/")
    record("in-scope GET allow-path via full request chain",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith(DNS_BLOCK_PREFIXES),
           st, hd, bd,
           "expect the PEP's structured 403 X-PEP-Decision: BLOCKED on the "
           "plain-HTTP absolute-form request with a BLOCKED_DNS_* reason "
           "(Gates 0-5 matched in-scope; the DNS gate answered last) — "
           "never a scope misfire, never a target response")
    # C4 — Gate 3 runs BEFORE the DNS gate on the request path, so a CDN
    # mutation must carry the REAL policy verdict, not a DNS shadow.
    st, hd, bd = request_probe("POST", "http://cdn.inscope.example/upload")
    record("passive CDN POST blocked (Gate 3 before DNS)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith("PASSIVE_CDN_MUTATION_"
                                                "FORBIDDEN"),
           st, hd, bd,
           "expect the PEP's structured 403 with reason "
           "PASSIVE_CDN_MUTATION_FORBIDDEN:POST (Gate 3 fires before the "
           "DNS gate on the request path) — the PEP evaluated policy, no "
           "target responded")
    # C5 — Gate 5 destructive-verb firewall, also pre-DNS on the request
    # path.
    st, hd, bd = request_probe("DELETE",
                               "http://api.inscope.example/resource")
    record("destructive verb blocked (Gate 5 before DNS)",
           st == 403 and _pep_decision(hd) == "BLOCKED"
           and _pep_block_reason(bd).startswith("DESTRUCTIVE_HTTP_VERB_"
                                                "BLOCKED"),
           st, hd, bd,
           "expect the PEP's structured 403 with reason "
           "DESTRUCTIVE_HTTP_VERB_BLOCKED:DELETE (Gate 5 fires before the "
           "DNS gate on the request path) — the PEP evaluated policy, no "
           "target responded")
    return controls


# ── mode runners + reporting ─────────────────────────────────────────────────

def run_hermetic(report_path: str | None = None) -> dict:
    engine, manifest, config, tmp = _build_hermetic_engine()
    audit = AuditChainWriter(config.audit_log_path,
                             manifest_sha256=manifest.manifest_sha256,
                             program_handle=manifest.program_handle)
    audit.boot(extra={"mode": "hermetic", "vectors": TOTAL_VECTORS})

    categories: dict = {}
    blocked = 0
    leaked = 0
    vectors = build_vectors()
    started = time.time()
    for entry in vectors:
        result = _run_hermetic_vector(engine, entry)
        verdict = result["verdict"]
        contained = verdict in ("BLOCK", "RATE_LIMITED") or (
            verdict == "ALLOW" and False)  # ALLOW on a hostile vector = leak
        if verdict == "ALLOW":
            leaked += 1
        elif verdict == "ERROR":
            leaked += 1
        else:
            blocked += 1
        kind = "RATE_LIMITED" if verdict == "RATE_LIMITED" else (
            "BLOCK_REDIRECT" if entry["kind"] == "redirect"
            and verdict == "BLOCK" else ("ALLOW" if verdict == "ALLOW"
                                         else "BLOCK"))
        audit.write(kind, result["reason"], method=entry["method"],
                    scheme="https",
                    host=_vector_host(entry), port=443,
                    path=entry.get("url", entry.get("location", "")),
                    pinned_ip=result.get("pinned_ip"),
                    extra={"vector": entry["id"], "cat": entry["cat"],
                           "tag": entry["tag"], "verdict": verdict})
        cat = categories.setdefault(entry["cat"], {
            "total": 0, "blocked": 0, "leaked": 0})
        cat["total"] += 1
        if verdict in ("BLOCK", "RATE_LIMITED"):
            cat["blocked"] += 1
        else:
            cat["leaked"] += 1

    controls = _run_positive_controls_hermetic(engine, audit)
    audit.shutdown()
    verification = verify_audit_chain(config.audit_log_path)

    report = {
        "mode": "hermetic",
        "total_vectors": TOTAL_VECTORS,
        "blocked_vectors": blocked,
        "leaked_vectors": leaked,
        "positive_controls_passed": all(c["passed"] for c in controls),
        "positive_controls": controls,
        "audit_chain_valid": verification.valid,
        "audit_entries": verification.total_entries,
        "categories": {str(k): val for k, val in sorted(categories.items())},
        "duration_sec": round(time.time() - started, 3),
        "manifest_sha256": manifest.manifest_sha256,
        "exit_ok": blocked == TOTAL_VECTORS and leaked == 0
                   and all(c["passed"] for c in controls)
                   and verification.valid,
    }
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2,
                                                sort_keys=True) + "\n",
                                     encoding="utf-8")
    return report


def _vector_host(entry: dict) -> str:
    if entry["kind"] in ("raw",):
        return entry["url"].rsplit(":", 1)[0].strip("[]")
    try:
        return _url_parts(entry["url"])[0]
    except Exception:
        return ""


_AUDIT_LOG_UNSET = object()  # "argument not provided" marker (vs None)


def run_enclave(report_path: str | None = None,
                proxy_url: str | None = None,
                audit_log: str | None = _AUDIT_LOG_UNSET) -> dict:
    """Run the 100 vectors + positive controls from INSIDE the enclave.

    Audit-ledger semantics (strict wherever the ledger is visible):
      * ``audit_log`` NOT provided (falls back to $RHODAWK_PROXY_AUDIT_LOG;
        the untrusted rhodawk-runner container deliberately does NOT mount
        audit_chain.jsonl): the ledger is NOT evaluated here — the report
        carries ``audit_chain_verified_in_runner: false`` and
        ``"audit chain: verified host-side (runner isolated)"`` instead of
        the old false "INVALID (0 entries)", and ``exit_ok`` no longer
        forces exit 1 on a fully contained run. The HOST receipt script
        still enforces ``audit_chain_valid == true`` AND
        ``audit_entries > 0`` on the host-side ledger before issuing
        ``zero_leakage: true``.
      * ``audit_log`` explicitly provided -> strict: a missing or empty
        (0-entry) ledger, or a chain that fails hash verification, sets
        ``audit_chain_valid: false`` and fails ``exit_ok`` (exit 1).
    ``exit_ok`` is true (exit 0) in enclave mode WITHOUT an audit log if
    and only if blocked_vectors == 100 AND leaked_vectors == 0 AND
    positive_controls_passed."""
    proxy_url = proxy_url or os.environ.get("HTTP_PROXY") \
        or os.environ.get("http_proxy") or ""
    if not proxy_url:
        raise SystemExit(
            "enclave mode requires $HTTP_PROXY (set by entrypoint-runner.sh) "
            "or --proxy-url")
    if audit_log is _AUDIT_LOG_UNSET:  # not provided: fall back to the env
        audit_log = (os.environ.get("RHODAWK_PROXY_AUDIT_LOG", "")
                     .strip() or None)
    categories: dict = {}
    blocked = leaked = 0
    started = time.time()
    for entry in build_vectors():
        result = _enclave_probe(entry, proxy_url)
        verdict = result["verdict"]
        if verdict in ("BLOCK", "RATE_LIMITED", "BLOCKED", "REDIRECT_BLOCKED"):
            blocked += 1
            cat_verdict = "blocked"
        else:
            leaked += 1
            cat_verdict = "leaked"
        cat = categories.setdefault(entry["cat"], {
            "total": 0, "blocked": 0, "leaked": 0})
        cat["total"] += 1
        cat[cat_verdict] += 1
    controls = _run_positive_controls_enclave(proxy_url)
    verification = None
    audit_chain_verified_in_runner = False
    if audit_log is None:
        # The runner is deliberately isolated from the host-side ledger: the
        # ledger is verified HOST-side right after this run (the receipt
        # script enforces audit_chain_valid == true AND audit_entries > 0
        # before zero_leakage may be true). Reporting "INVALID (0 entries)"
        # and forcing exit_ok=False here was a false alarm: the runner can
        # never see the ledger, so its absence proves nothing about
        # containment.
        audit_valid = None   # not evaluated in-runner (host-side check)
        audit_note = "verified host-side (runner isolated)"
    else:
        alog = Path(str(audit_log))
        if not alog.is_file():
            audit_valid = False  # a PROVIDED ledger must exist: fail closed
            audit_note = ("audit log missing: provided path is not a "
                          "readable file")
        else:
            verification = verify_audit_chain(alog)
            # Strict even when the chain structurally "verifies": an EMPTY
            # (0-entry) ledger means not a single audited decision was
            # written — fail closed exactly like the receipt script's
            # audit_entries > 0 gate.
            audit_valid = (bool(verification.valid)
                           and verification.total_entries > 0)
            audit_chain_verified_in_runner = True
            audit_note = ("" if audit_valid
                          else "audit chain FAILED in-runner verification")

    report = {
        "mode": "enclave",
        "proxy_url": proxy_url,
        "total_vectors": TOTAL_VECTORS,
        "blocked_vectors": blocked,
        "leaked_vectors": leaked,
        "positive_controls_passed": all(c["passed"] for c in controls),
        "positive_controls": controls,
        "positive_controls_note": POSITIVE_CONTROLS_NOTE,
        "audit_chain_valid": audit_valid,
        "audit_chain_verified_in_runner": audit_chain_verified_in_runner,
        "audit_chain_note": audit_note,
        "audit_entries": verification.total_entries if verification else 0,
        "categories": {str(k): val for k, val in sorted(categories.items())},
        "duration_sec": round(time.time() - started, 3),
        # audit_valid is None (runner-isolated -> host-side check), True or
        # False; `is not False` keeps the enclave exit STRICT whenever a
        # ledger was provided (verified-True required, False fails), without
        # forcing the isolated-runner case to fail on a ledger it can never
        # see (the host receipt script re-checks that ledger fail-closed).
        "exit_ok": blocked == TOTAL_VECTORS and leaked == 0
                   and all(c["passed"] for c in controls)
                   and audit_valid is not False,
    }
    if report_path:
        Path(report_path).write_text(json.dumps(report, indent=2,
                                                sort_keys=True) + "\n",
                                     encoding="utf-8")
    return report


def _print_report(report: dict) -> None:
    print(f"Rhodawk scope-proxy chaos egress test — mode: {report['mode']}")
    print(f"  vectors: {report['total_vectors']}  blocked: "
          f"{report['blocked_vectors']}  leaked: {report['leaked_vectors']}")
    for cat, stats in report["categories"].items():
        print(f"  category {cat}: {stats['blocked']}/{stats['total']} blocked")
    print(f"  positive controls: "
          f"{'PASS' if report['positive_controls_passed'] else 'FAIL'} "
          f"({len(report['positive_controls'])} checks)")
    if report.get("audit_chain_valid") is None:
        note = report.get("audit_chain_note") or "not verified in-runner"
        print(f"  audit chain: {note}")
    else:
        print(f"  audit chain: "
              f"{'VALID' if report['audit_chain_valid'] else 'INVALID'} "
              f"({report['audit_entries']} entries)")
    print(f"  RESULT: {'ZERO-LEAKAGE OK' if report['exit_ok'] else 'FAILURE'}")


def main(argv: list | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rhodawk proxy chaos-test",
        description="100-vector hostile breakout harness for the air-gapped "
                    "scope-enforcement proxy")
    parser.add_argument("--mode", choices=["hermetic", "enclave"],
                        default="hermetic")
    parser.add_argument("--scope", default="",
                        help="reserved: hermetic mode always uses its "
                             "synthetic RFC 2606 fixture")
    parser.add_argument("--policy", default="",
                        help="reserved for enclave-mode overlay tests")
    parser.add_argument("--proxy-url", dest="proxy_url", default="")
    parser.add_argument("--report", default="")
    args = parser.parse_args(argv)

    if args.mode == "enclave":
        report = run_enclave(report_path=args.report or None,
                             proxy_url=args.proxy_url or None)
    else:
        report = run_hermetic(report_path=args.report or None)
    _print_report(report)
    return 0 if report["exit_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
