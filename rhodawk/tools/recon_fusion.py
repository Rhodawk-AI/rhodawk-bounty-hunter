#!/usr/bin/env python3
"""recon_fusion.py — canonical single-source-of-truth fusion for the
RhodawkAI Edition recon pipeline (Step 2B/2C of the honest-recon rebuild).

Everything downstream (LLM analysis, human review, run-over-run diffing)
reads ONE artifact — <recon_dir>/recon_truth.json — instead of 20 loose
files. Pure Python, stdlib only, no network at fuse time: it ingests what
recon_engine.sh and the reconFTW gap-fill adapter already wrote on disk.

What it produces:
  <recon_dir>/recon_truth.json
      schema_version "1.0", target, generated_at, scope_patterns
      counts    — subdomains, live_hosts, unique_host_clusters, origin_ips,
                  cdn_edges, open_ports, unique_urls, js_endpoints
      tool_health — per-capability status/duration/net_new_count/reason from
                  rtw_manifest.json (the honest accounting from Step 1B)
      hosts[]   — {host, ips, asset_class, cdn_provider, status_code, title,
                  content_length, tech, simhash, cluster_id, is_cluster_rep,
                  discovered_by[]}
      urls[]    — canonicalized + deduplicated (utm_* stripped, identical
                  parameter-key signatures collapsed), with discovered_by[]
      js_endpoints[] / ports[] — with discovered_by[] provenance
      subdomains[] — the probe list (also the delta baseline)
  <recon_dir>/delta.json — run-to-run diff against the previous truth
      (has_previous_run, new_subdomains, removed_subdomains,
       status_code_flips, new_js_endpoints, new_open_ports); the previous
       truth is archived to recon_truth.prev.json before overwrite.
  mirror copy at ~/.rhodawk/recon/<target>/recon_truth.json (RHODAWK_HOME
  aware) so harness/agent runtimes find the same truth.

Asset classification (shared with recon_engine.sh Phase 2.5/Phase 3 via the
`classify` subcommand): CDN_EDGE (Cloudflare/Vercel/Akamai/Fastly/CloudFront
— via CNAME suffix, cdncheck-style tech column, or httpx headers) vs
THIRD_PARTY_SAAS (Shopify, HubSpot, Zendesk, GitHub Pages, ...) vs
FIRST_PARTY_ORIGIN (everything else). Phase 3 nmaps FIRST_PARTY_ORIGIN only.

Host clustering: deterministic 64-bit SimHash over each live host's
(status_code, normalized title + title tokens, tech stack, content-length
bucket); hosts within Hamming distance <= 3 share a cluster_id and exactly
one host per cluster is is_cluster_rep — the LLM prompt gets reps only
(token-smart).
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SCHEMA_VERSION = "1.0"

CLASS_CDN_EDGE = "CDN_EDGE"
CLASS_SAAS = "THIRD_PARTY_SAAS"
CLASS_ORIGIN = "FIRST_PARTY_ORIGIN"

# Phase 5.75 headless JS crawl: which captured paths surface in
# js_endpoints[] (API-shaped paths only — static assets stay in urls[]).
_API_PATH_RE = re.compile(r"^/(api(/|$)|v[0-9]+/|rest/|graphql)")

# tool_health pseudo-capability recording the canonical-fusion step itself.
# A failed fuse used to be swallowed as a single non-fatal log line; it is now
# persisted as a FAILED row in rtw_manifest.json so recon_truth.json's
# tool_health (and the adapter health-table) surface it until fusion heals.
FUSION_CAPABILITY_ID = "FUSION"

# Truth-level status (B7): "OK" or "DEGRADED" when a required input is
# unparseable. See input_integrity().
STATUS_OK = "OK"
STATUS_DEGRADED = "DEGRADED"

# D5 (v2.2.1): core recon binaries. A run without them produces a
# structurally-valid but VACUOUS truth (0 hosts, empty tool_health) that used
# to read as status "OK" — a false green. Missing CORE binaries are recorded
# in tool_health as MISSING_TOOL rows and degrade the whole truth to
# DEGRADED (fuse() prints the actionable stderr warning). amass/katana/
# nuclei/ffuf stay out of this set: the pipeline degrades gracefully without
# them (subfinder+httpx+nmap are the enumeration/probing/ports spine).
CORE_RECON_TOOLS = ("subfinder", "httpx", "nmap")


def _missing_core_tools() -> List[str]:
    """Core recon binaries absent from PATH (host-dependent; tests patch
    this to isolate from the runner environment)."""
    return [t for t in CORE_RECON_TOOLS if shutil.which(t) is None]

# Recon-dir inputs tracked by the integrity block (B7). A REQUIRED input that
# is present but unparseable (binary garbage / NUL bytes / undecodable)
# degrades the whole truth document — downstream consumers must not treat the
# fused counts as reliable.
_INTEGRITY_INPUTS = (
    "subdomains/all.txt", "live/httpx_full.txt", "live/urls.txt",
    "urls/all.txt", "ports/nmap_greppable.txt", "js/endpoints.txt",
)
_REQUIRED_INPUTS = (
    "subdomains/all.txt", "live/httpx_full.txt", "urls/all.txt",
    "ports/nmap_greppable.txt",
)

# Same status vocabulary as rtw_adapter.py's manifest entries (fusion is
# stdlib-only and must not import the adapter).
RESULT_FAILED = "FAILED"
RESULT_SKIPPED_SILENT = "SKIPPED_SILENT"

# (suffix, provider) — CNAME/apex suffix match (trailing dot stripped first).
_CDN_SUFFIXES: Tuple[Tuple[str, str], ...] = (
    (".cloudflare.net", "Cloudflare"), (".cloudflare.com", "Cloudflare"),
    (".vercel.app", "Vercel"), (".vercel-dns.com", "Vercel"),
    (".akamaiedge.net", "Akamai"), (".akamai.net", "Akamai"),
    (".edgekey.net", "Akamai"), (".edgesuite.net", "Akamai"),
    (".fastly.net", "Fastly"), (".fastlylb.net", "Fastly"),
    (".cloudfront.net", "CloudFront"),
    (".azureedge.net", "Azure CDN"), (".cdn77.org", "CDN77"),
    (".cdn77.net", "CDN77"),
)
_CDN_TECH_TOKENS: Tuple[str, ...] = (
    "cloudflare", "vercel", "akamai", "fastly", "cloudfront", "cdn77",
    "netlify", "imperva", "incapsula",
)
# Proper vendor casing for tech-token matches (token.title() would yield
# "Cloudfront"/"Cdn77").
_CDN_TECH_PROVIDER: Dict[str, str] = {
    "cloudflare": "Cloudflare", "vercel": "Vercel", "akamai": "Akamai",
    "fastly": "Fastly", "cloudfront": "CloudFront", "cdn77": "CDN77",
    "netlify": "Netlify", "imperva": "Imperva", "incapsula": "Imperva",
}
# Third-party SaaS endpoints: probing them tests the vendor, not the program.
_SAAS_SUFFIXES: Tuple[Tuple[str, str], ...] = (
    (".myshopify.com", "Shopify"), (".shopify.com", "Shopify"),
    (".hubspot.net", "HubSpot"), (".hs-sites.com", "HubSpot"),
    (".zendesk.com", "Zendesk"),
    (".github.io", "GitHub Pages"),
    (".netlify.app", "Netlify"), (".netlify-global.com", "Netlify"),
    (".herokuapp.com", "Heroku"), (".herokussl.com", "Heroku"),
    (".wordpress.com", "WordPress.com"),
    (".statuspage.io", "Statuspage"), (".intercom.help", "Intercom"),
    (".helpscout.net", "HelpScout"), (".helpjuice.com", "HelpJuice"),
    (".readme.io", "Readme"), (".webflow.io", "Webflow"),
    (".ghost.io", "Ghost"), (".surge.sh", "Surge"),
    (".pantheonsite.io", "Pantheon"), (".azurewebsites.net", "Azure Web Apps"),
    (".cloudapp.net", "Azure"), (".trafficmanager.net", "Azure"),
    (".tumblr.com", "Tumblr"),
)
_SAAS_TECH_TOKENS: Tuple[str, ...] = (
    "shopify", "hubspot", "zendesk", "github pages", "wix", "squarespace",
)

# Tracking params stripped during URL canonicalization (Step 2B: strip
# utm_* + the common click-id beacons).
_TRACKING_KEY_EXACT = {
    "fbclid", "gclid", "dclid", "msclkid", "yclid", "mc_cid", "mc_eid",
    "_ga", "igshid", "vero_id", "wickedid",
}

_HTTPX_LINE_RE = re.compile(r"^(\S+)\s+((?:\[[^\]]*\]\s*)+)$")
_NMAP_GREP_RE = re.compile(r"Host:\s+(?P<host>\S+)\s+\(\)\s+Ports:\s+(?P<ports>.*)")
_PORT_FIELD_RE = re.compile(r"^(?P<port>\d+)/open/(?P<proto>\w+)//(?P<svc>[^/]*)")


# ── Small pure helpers ────────────────────────────────────────────────────────

def _strip_host(value: str) -> str:
    """URL/host:port -> bare host (lowercased), mirroring rtw_adapter.host_key
    (kept local so this module stays import-standalone)."""
    s = (value or "").strip()
    s = s.split("://", 1)[1] if "://" in s else s
    s = s.rsplit("@", 1)[-1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    elif s.count(":") == 1 and s.rsplit(":", 1)[1].isdigit():
        s = s.rsplit(":", 1)[0]
    return s.rstrip(".").lower()


def canonical_url(url: str) -> str:
    """Canonical form: lowercase scheme/host, '/' path, utm_* + click-id
    tracking params stripped, remaining params sorted, fragment dropped."""
    raw = (url or "").strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if not parts.scheme or not parts.netloc:
        return raw
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if not (k.lower().startswith("utm_") or k.lower() in _TRACKING_KEY_EXACT)]
    query.sort(key=lambda kv: kv[0])
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(),
                       parts.path or "/", urlencode(query), ""))


def param_signature(url: str) -> Tuple[str, str, str, Tuple[str, ...]]:
    """Dedup signature: (scheme, host, path, sorted param KEYS). Two URLs with
    the same signature collapse to one representative."""
    canon = canonical_url(url)
    parts = urlsplit(canon)
    keys = tuple(sorted(k for k, _ in parse_qsl(parts.query, keep_blank_values=True)))
    return (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", keys)


# PR47 (fix 2c): URL-corpus hygiene. Crawled corpus files (gau/wayback/katana
# dumps, urls/all.txt, reconFTW url_extract.txt) regularly contain HTML
# FRAGMENTS scraped from error pages ("</div>", "<body class=...>",
# "</html>") — not URLs. They must never reach the fused URL records or
# recon_truth.json: ffuf/nuclei and the candidate classifiers consume the
# corpus verbatim and would fuzz garbage paths.
_URL_JUNK_CHARS = re.compile(r"[<>\"'`\\{}]")


def is_plausible_url(raw: str) -> bool:
    """True when a corpus line is an absolute http(s):// URL whose host looks
    plausible (a name with a dot, an IPv4/IPv6 literal, or localhost).

    Everything else — HTML fragments (``</div>``, ``<body ...>``), relative
    paths, scheme-less junk, malformed/ambiguous URL syntax — is corpus
    noise and must be rejected BEFORE canonicalization/dedup."""
    s = str(raw or "").strip()
    if not s or len(s.split()) != 1 or _URL_JUNK_CHARS.search(s):
        return False
    try:
        parts = urlsplit(s)
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return False
    host = parts.hostname or ""
    if not host:
        return False
    return ("." in host or host == "localhost" or _is_ip_literal(host))


def classify_host(host: str, cname: str = "", tech: str = "") -> Tuple[str, str]:
    """Asset classification (Step 2A). Returns (asset_class, cdn_provider).
    cname is a CNAME target; tech is the httpx tech-detect column (any text).
    THIRD_PARTY_SAAS wins over CDN_EDGE (a *.myshopify.com behind Cloudflare
    is still the vendor's SaaS endpoint, not the program's origin)."""
    def _norm(text: str) -> str:
        return (text or "").strip().rstrip(".").lower()

    host_n, cname_n, tech_n = _norm(host), _norm(cname), _norm(tech)
    for suffix, provider in _SAAS_SUFFIXES:
        if host_n.endswith(suffix) or (cname_n and cname_n.endswith(suffix)):
            return CLASS_SAAS, provider
    for token in _SAAS_TECH_TOKENS:
        if token in tech_n:
            return CLASS_SAAS, token.title()
    for suffix, provider in _CDN_SUFFIXES:
        if host_n.endswith(suffix) or (cname_n and cname_n.endswith(suffix)):
            return CLASS_CDN_EDGE, provider
    for token in _CDN_TECH_TOKENS:
        if token in tech_n:
            return CLASS_CDN_EDGE, _CDN_TECH_PROVIDER.get(token, token.title())
    return CLASS_ORIGIN, ""


def content_length_bucket(content_length: Optional[int]) -> int:
    """Coarse size bucket so near-identical pages cluster despite ±1 byte."""
    if not content_length or content_length <= 0:
        return 0
    for i, cap in enumerate((1_000, 10_000, 100_000, 1_000_000), start=1):
        if content_length < cap:
            return i
    return 5


def simhash64(features: Iterable[str]) -> int:
    """Deterministic 64-bit SimHash over a feature string iterable (md5-derived)."""
    weights = [0] * 64
    for feature in features:
        digest = hashlib.md5(feature.encode("utf-8", "replace")).digest()
        value = int.from_bytes(digest[:8], "big")
        for bit in range(64):
            weights[bit] += 1 if (value >> bit) & 1 else -1
    return sum(1 << bit for bit in range(64) if weights[bit] > 0)


def hamming_distance(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


def host_features(status_code: Optional[int], title: str,
                  tech: Sequence[str], content_length: Optional[int]) -> List[str]:
    """SimHash feature vector per the Step 2B spec: status_code, normalized
    title (+ tokens), tech stack, content-length bucket. The hostname itself
    is deliberately excluded — near-identical apps on different hosts cluster."""
    norm_title = re.sub(r"\s+", " ", (title or "")).strip().lower()
    feats = [f"status={status_code if status_code is not None else 'none'}",
             f"title={norm_title}"]
    feats += [f"title_tok={t}" for t in re.findall(r"[a-z0-9]+", norm_title)]
    feats += [f"tech={t.strip().lower()}" for t in tech if t.strip()]
    feats.append(f"clbucket={content_length_bucket(content_length)}")
    return feats


def cluster_hosts(hosts: List[dict], threshold: int = 3) -> None:
    """Greedy clustering in place (deterministic: input order sorted upstream).
    Hamming distance <= threshold joins a cluster; the first member of a
    cluster is its representative (is_cluster_rep=True)."""
    clusters: List[dict] = []  # {"cluster_id": str, "simhash": int}
    for rec in hosts:
        h = rec.get("simhash")
        if h is None:
            rec["cluster_id"] = ""
            rec["is_cluster_rep"] = False
            continue
        joined = None
        for cl in clusters:
            if hamming_distance(cl["simhash"], h) <= threshold:
                joined = cl
                break
        if joined is None:
            joined = {"cluster_id": f"c{len(clusters) + 1}",
                      "simhash": h, "members": 0}
            clusters.append(joined)
        joined["members"] += 1
        rec["cluster_id"] = joined["cluster_id"]
        rec["is_cluster_rep"] = joined["members"] == 1


# ── Ingest (best-effort, never raises) ────────────────────────────────────────

def _read_lines(path: Path) -> List[str]:
    try:
        return [line.strip() for line in
                path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()]
    except OSError:
        return []


def _glob_one(recon_dir: Path, pattern: str) -> List[Path]:
    try:
        return sorted(recon_dir.glob(pattern))
    except OSError:
        return []


def parse_httpx_line(line: str) -> Optional[dict]:
    """Parse a PD httpx output line into a record (None for bare lines).

    Live-run fix: the bracket column order varies by httpx version —
    `https://h [200] [Title] [Tech] [5180]` and
    `https://h [200] [5180] [Title] [HSTS,Vercel]` are both seen in the wild.
    The old positional [title][tech][cl] assumption mis-parsed the second
    order (and hosts=0 followed). This parser is order-agnostic: the first
    bracket group must be the 3-digit status; a trailing pure-digit group is
    the content length; a LEADING pure-digit group after status is the
    content length too; the first remaining text group is the title and the
    rest are tech tags."""
    match = _HTTPX_LINE_RE.match(line.strip())
    if not match:
        return None
    url = match.group(1)
    groups = re.findall(r"\[([^\]]*)\]", match.group(2))
    if not groups or len(groups[0]) != 3 and not re.search(r"\d{3}", groups[0]):
        return None
    # Multi-hop status: httpx reports redirect chains in one bracket, e.g.
    # `[308,200]` — the FINAL hop is the live status. The old
    # `int(groups[0])` mis-parsed it, so such hosts degraded to bare rows
    # with status None and delta.json recorded status flips "from": null.
    hops = re.findall(r"\d{3}", groups[0])
    if not hops:
        return None
    status_code = int(hops[-1])
    rest = groups[1:]
    content_length = None
    if rest and rest[-1].isdigit():
        content_length = int(rest[-1])
        rest = rest[:-1]
    while rest and rest[0].isdigit() and content_length is None:
        content_length = int(rest[0])
        rest = rest[1:]
    title = rest[0].strip() if rest else ""
    tech = [t.strip() for t in ",".join(rest[1:]).split(",") if t.strip()] \
        if len(rest) > 1 else []
    return {
        "url": url,
        "status_code": status_code,
        "title": title,
        "tech": tech,
        "content_length": content_length,
    }


def _parse_httpx_json_line(line: str) -> Optional[dict]:
    """Parse a httpx ``-json`` output line into the SAME record shape as
    :func:`parse_httpx_line` (v2.3.3 follow-up).

    reconFTW v4.1's webprobe_full writes ``webs/web_full_info.txt`` /
    ``webs/web_full_info_uncommon.txt`` as httpx JSON lines:
    ``{"url": "...", "status_code": 200, "title": "...", "webserver":
    "nginx", "tech": [...], "content_length": 123, "failed": false}``. The
    plain bracket parser returns None for those, so without this the JSON
    probe evidence was invisible to the truth (hosts=0 from a probed run).
    Returns None for blank/failed/URL-less lines; NEVER raises."""
    raw = (line or "").strip()
    if not raw.startswith("{"):
        return None
    try:
        payload = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    url = str(payload.get("url") or "").strip()
    if "://" not in url or payload.get("failed") is True:
        return None
    status_code = payload.get("status_code")
    status_code = int(status_code) \
        if isinstance(status_code, (int, float)) else None
    content_length = payload.get("content_length")
    content_length = int(content_length) \
        if isinstance(content_length, (int, float)) else None
    tech = payload.get("tech")
    tech = [str(t).strip() for t in tech if str(t).strip()] \
        if isinstance(tech, list) else []
    webserver = str(payload.get("webserver") or "").strip()
    if webserver:
        tech.append(webserver)
    return {
        "url": url,
        "status_code": status_code,
        "title": str(payload.get("title") or ""),
        "tech": tech,
        "content_length": content_length,
    }


def parse_nmap_greppable(lines: List[str]) -> List[dict]:
    """`Host: 1.2.3.4 () Ports: 80/open/tcp//http///, ...` -> port records."""
    out: List[dict] = []
    for line in lines:
        match = _NMAP_GREP_RE.search(line)
        if not match:
            continue
        host = match.group("host")
        for field in match.group("ports").split(","):
            pm = _PORT_FIELD_RE.match(field.strip())
            if pm:
                out.append({"host": host, "port": int(pm.group("port")),
                            "protocol": pm.group("proto"), "service": pm.group("svc")})
    return out


def data_home() -> Path:
    env = os.environ.get("RHODAWK_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".rhodawk"


def _integrity_state(raw: bytes) -> str:
    """Classify raw input-file bytes: "empty" / "unparseable" (not valid
    UTF-8 or contains NUL bytes — binary garbage, truncation, encoding
    tricks) / "ok"."""
    if not raw.strip():
        return "empty"
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return "unparseable"
    if b"\x00" in raw:
        return "unparseable"
    return "ok"


def input_integrity(recon_dir: Path) -> Dict[str, str]:
    """Per-input-file integrity for the fusion pass (B7): "ok" / "empty" /
    "missing" / "unparseable". Unparseable = present with content that is not
    valid UTF-8 text or contains NUL bytes (binary garbage, truncation,
    encoding tricks). Never raises."""
    out: Dict[str, str] = {}
    for rel in _INTEGRITY_INPUTS:
        try:
            raw = (recon_dir / rel).read_bytes()
        except OSError:
            out[rel] = "missing"
            continue
        out[rel] = _integrity_state(raw)
    # OpenAPI/Swagger surface ingestion (feat/openapi-surface-ingestion):
    # tracked only when the phase actually produced the file — absence is a
    # normal outcome (no spec published), not a broken input, so it never
    # surfaces as "missing" noise. Optional input: an unparseable spec
    # document does NOT degrade the whole truth.
    openapi_rel = "urls/openapi_endpoints.json"
    if (recon_dir / openapi_rel).is_file():
        try:
            raw = (recon_dir / openapi_rel).read_bytes()
        except OSError:
            raw = b""
        out[openapi_rel] = _integrity_state(raw)
    return out


def _host_key(target: str) -> str:
    s = _strip_host(target)
    return s or "unknown"


# Structured OpenAPI/Swagger surface (feat/openapi-surface-ingestion):
# urls/openapi_endpoints.json rows fused into truth["api_endpoints"] and
# counts.api_endpoints. Capped defensively so a runaway spec document can
# never bloat recon_truth.json beyond usefulness.
_OPENAPI_ENDPOINTS_REL = "urls/openapi_endpoints.json"
_API_ENDPOINTS_CAP = 2000


def _load_api_endpoints(recon_dir: Path) -> List[dict]:
    """Load + validate the OpenAPI ingestion output. Malformed rows are
    skipped; the (url, method) pair is the dedup key. Never raises."""
    try:
        doc = json.loads((recon_dir / _OPENAPI_ENDPOINTS_REL)
                         .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    rows = doc.get("endpoints")
    if not isinstance(rows, list):
        return []
    out: List[dict] = []
    seen: Set[Tuple[str, str]] = set()
    for row in rows:
        if len(out) >= _API_ENDPOINTS_CAP:
            break
        if not isinstance(row, dict):
            continue
        url = str(row.get("url") or "").strip()
        method = str(row.get("method") or "GET").strip().upper() or "GET"
        if not url or (url, method) in seen:
            continue
        seen.add((url, method))
        out.append({
            "url": url,
            "path": str(row.get("path") or "")[:512],
            "method": method,
            "path_params": [str(p)[:64] for p in
                            (row.get("path_params") or [])
                            if str(p).strip()][:32],
            "query_params": [str(p)[:64] for p in
                             (row.get("query_params") or [])
                             if str(p).strip()][:32],
            "has_body": bool(row.get("has_body")),
            "auth_required": bool(row.get("auth_required")),
            "summary": str(row.get("summary") or "")[:200],
        })
    return out


def _is_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _build_scope_checker(domains, excluded):
    """Local ScopeChecker builder for the fuse-rtw CLI (lazy import keeps
    the module import-standalone; tools/scope_checker is the ONE canonical
    parser — no duplicated matching logic)."""
    try:
        from tools.scope_checker import ScopeChecker
    except ImportError:
        try:
            from scope_checker import ScopeChecker
        except ImportError:
            return None
    return ScopeChecker(domains=[str(d) for d in (domains or []) if str(d).strip()],
                        excluded_domains=[str(e) for e in (excluded or [])
                                          if str(e).strip()])


def _manifest_scope_overlay(scope_manifest, domains, excluded):
    """PR47 follow-up (live CLI Bug 4): verify the compiled scope manifest
    and merge its patterns with the CLI scope flags.

    recon_engine.sh forwards RTW_SCOPE_ARGS to Canonical Fusion as
    ``fuse --recon-dir ... --target ... --scope-manifest
    /etc/rhodawk/compiled_scope.json --scope-domain ... --scope-exclude ...``
    (the exact RTW_SCOPE_ARGS order built at recon_engine.sh:552-557). The
    fuse subparser had no --scope-manifest, so every manifest-authority run
    died with "unrecognized arguments: --scope-manifest ..." (exit 2) and
    recon_truth.json was never regenerated (raw artifacts remained the
    fallback).

    The manifest is a FIRST-CLASS scope authority (same contract as
    rtw_adapter.build_scope_checker_from_manifest): ScopeChecker.from_manifest
    loads with require_valid_hash=True, so a missing/tampered file FAILS
    CLOSED — the caller must abort, never fall back to the CLI flags alone.
    On success the manifest's allow/exclude patterns are merged (manifest
    first, CLI flags appended, order-preserving dedup) so the scope recorded
    in the truth document — and, on the fuse-rtw path, the ScopeChecker that
    drives the origin-IP allowlist (_resolved_origin_ip_seeds +
    first_party_ips) — honors the manifest consistently with fuse-rtw.

    Returns ``(merged_domains, merged_excluded, manifest_info, err)``:
    err is "" on success; ``manifest_info`` (path / program_handle / sha256)
    is None when no manifest was requested and is recorded in the truth as
    ``scope_manifest`` for the audit trail."""
    manifest_path = str(scope_manifest or "").strip()
    merged_domains = [str(d) for d in (domains or []) if str(d).strip()]
    merged_excluded = [str(e) for e in (excluded or []) if str(e).strip()]
    if not manifest_path:
        return merged_domains, merged_excluded, None, ""
    try:
        from tools.scope_checker import ScopeChecker
    except ImportError:
        try:
            from scope_checker import ScopeChecker
        except ImportError:
            return (merged_domains, merged_excluded, None,
                    "scope checker unavailable — cannot verify the manifest "
                    "authority (fail-closed)")
    try:
        checker = ScopeChecker.from_manifest(manifest_path)
    except Exception as exc:  # noqa: BLE001 — any unusable authority blocks
        return (merged_domains, merged_excluded, None,
                f"scope manifest authority unusable ({manifest_path}): {exc} "
                "(fail-closed, never falls back)")
    # order-preserving union: manifest patterns first, CLI flags appended
    merged_domains = list(dict.fromkeys(
        [str(d) for d in (checker.domains or [])] + merged_domains))
    merged_excluded = list(dict.fromkeys(
        [str(e) for e in (checker.excluded_domains or [])] + merged_excluded))
    info = {"path": manifest_path}
    manifest_obj = getattr(checker, "manifest", None)
    if manifest_obj is not None:
        if getattr(manifest_obj, "program_handle", None):
            info["program_handle"] = manifest_obj.program_handle
        if getattr(manifest_obj, "manifest_sha256", None):
            info["sha256"] = manifest_obj.manifest_sha256
    return merged_domains, merged_excluded, info, ""


def record_fusion_status(target: str, status: str, reason: str = "") -> None:
    """Write (or clear) the FUSION row of rtw_manifest.json — the same manifest
    the rtw_adapter uses, so tool_health in recon_truth.json and the
    health-table both show the canonical-fusion outcome. status FAILED upserts
    the row; any other status clears it (a successful fuse must not leave a
    stale FAILED row behind). Never raises."""
    manifest_path = data_home() / "recon" / _host_key(target) / "rtw_manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            manifest = {}
    except (OSError, ValueError):
        manifest = {}
    entries = manifest.setdefault("entries", [])
    if status == RESULT_FAILED:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries[:] = [e for e in entries
                      if e.get("capability_id") != FUSION_CAPABILITY_ID]
        entries.append({
            "capability_id": FUSION_CAPABILITY_ID,
            "rtw_function": "recon_fusion.fuse",
            "target": _host_key(target),
            "input_hash": "",
            "status": RESULT_FAILED,
            "started": now, "finished": now,
            "reason": reason,
        })
    else:
        kept = [e for e in entries
                if e.get("capability_id") != FUSION_CAPABILITY_ID]
        if len(kept) == len(entries):
            return
        manifest["entries"] = kept
    try:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    except OSError:
        pass


# ── Fusion ────────────────────────────────────────────────────────────────────

def _live_host_records(recon_dir: Path) -> List[dict]:
    """Collect live-host evidence from live/httpx_full.txt, live/live_hosts.txt
    and live/urls.txt into one record per host.

    Live-run fix (hosts=0): recon_engine.sh writes live/ evidence under the
    filenames above, and a real httpx run may emit lines the rich parser
    rejects (bare URLs when -tech-detect is unsupported, or a bracket order
    the old positional regex mis-read). Every line now yields a host record —
    rich metadata when parseable, bare host otherwise — and the RAW line is
    kept as classification evidence so a tech tag anywhere in it
    ([HSTS,Vercel] on an apex A-record with no CNAME) drives CDN_EDGE."""
    records: Dict[str, dict] = {}

    def _row(host: str) -> dict:
        return records.setdefault(host, {
            "host": host, "status_code": None, "title": "", "tech": [],
            "content_length": None, "sources": set(), "raw": [],
        })

    for rel in ("live/httpx_full.txt", "live/live_hosts.txt", "live/urls.txt"):
        for raw in _read_lines(recon_dir / rel):
            rec = parse_httpx_line(raw)
            bare = raw.split()[0] if raw.split() else ""
            host = _strip_host(rec["url"] if rec else bare)
            if not host:
                continue
            row = _row(host)
            row["sources"].add(rel)   # full artifact path, e.g. live/httpx_full.txt
            row["raw"].append(raw)
            if rec and row["status_code"] is None:
                row.update(status_code=rec["status_code"], title=rec["title"],
                           tech=rec["tech"],
                           content_length=rec["content_length"])
    return [records[host] for host in sorted(records)]


def load_resolution(recon_dir: Path) -> Dict[str, dict]:
    """hosts/resolution.txt written by recon_engine.sh Phase 2.5:
    `host<TAB>ip<TAB>cname`."""
    out: Dict[str, dict] = {}
    for line in _read_lines(recon_dir / "hosts" / "resolution.txt"):
        parts = line.split("\t")
        if not parts or not parts[0].strip():
            continue
        host = _strip_host(parts[0])
        ip = parts[1].strip() if len(parts) > 1 else ""
        cname = parts[2].strip() if len(parts) > 2 else ""
        out[host] = {"ip": ip, "cname": cname}
    return out


def _is_ip_literal_text(text: str) -> bool:
    """True when the text parses as an IPv4/IPv6 address literal."""
    try:
        ipaddress.ip_address(str(text or "").strip())
        return True
    except ValueError:
        return False


def load_host_classes(recon_dir: Path) -> Dict[str, dict]:
    """hosts/host_classes.txt written by the `classify` subcommand:
    `host<TAB>ip<TAB>class<TAB>provider`."""
    out: Dict[str, dict] = {}
    for line in _read_lines(recon_dir / "hosts" / "host_classes.txt"):
        parts = line.split("\t")
        if len(parts) < 3 or not parts[0].strip():
            continue
        out[_strip_host(parts[0])] = {
            "ip": parts[1].strip(), "asset_class": parts[2].strip(),
            "cdn_provider": parts[3].strip() if len(parts) > 3 else "",
        }
    return out


def classify_recon_dir(recon_dir: Path, limit: int = 100) -> Dict[str, int]:
    """Phase 2.5 helper: resolve + classify live hosts and write
    hosts/host_classes.txt + hosts/origin_targets.txt. Resolution evidence
    comes from hosts/resolution.txt (dig output captured by bash — this
    module never touches the network). Classification evidence is the RAW
    httpx line, so a tech tag anywhere in it (Vercel apex A-record with no
    CNAME) classifies the host as CDN_EDGE (live-run fix 2)."""
    records = _live_host_records(recon_dir)
    resolution = load_resolution(recon_dir)

    rows: List[str] = []
    origin_targets: Set[str] = set()
    counts = {CLASS_CDN_EDGE: 0, CLASS_SAAS: 0, CLASS_ORIGIN: 0}
    for rec in records[:limit]:
        host = rec["host"]
        res = resolution.get(host, {})
        evidence = " ".join(rec["raw"])
        asset_class, provider = classify_host(host, res.get("cname", ""), evidence)
        ip = res.get("ip", "")
        rows.append(f"{host}\t{ip}\t{asset_class}\t{provider}")
        counts[asset_class] += 1
        if asset_class == CLASS_ORIGIN:
            origin_targets.add(ip or host)

    hosts_dir = recon_dir / "hosts"
    hosts_dir.mkdir(parents=True, exist_ok=True)
    (hosts_dir / "host_classes.txt").write_text("\n".join(rows) + ("\n" if rows else ""),
                                                encoding="utf-8")
    (hosts_dir / "origin_targets.txt").write_text(
        "\n".join(sorted(origin_targets)) + ("\n" if origin_targets else ""),
        encoding="utf-8")
    return counts


def build_truth(recon_dir: Path, target: str,
                scope_domains: Optional[List[str]] = None,
                scope_excluded: Optional[List[str]] = None) -> dict:
    """Ingest every recon artifact + published rtw outputs -> truth dict."""
    recon_dir = Path(recon_dir)
    resolution = load_resolution(recon_dir)
    classes = load_host_classes(recon_dir)

    # Subdomains + provenance (subdomains/all.txt is the merged probe list).
    sub_sources = [("subdomains/all.txt", recon_dir / "subdomains" / "all.txt")]
    for name in ("subfinder.txt", "amass.txt", "crtsh.txt", "wayback_subs.txt"):
        sub_sources.append((f"subdomains/{name}", recon_dir / "subdomains" / name))
    for path in _glob_one(recon_dir, "rtw/*/rtw_subdomains.txt"):
        sub_sources.append((f"rtw/{path.parent.name}/rtw_subdomains.txt", path))
    sub_provenance: Dict[str, Set[str]] = {}
    for label, path in sub_sources:
        for line in _read_lines(path):
            host = _strip_host(line.split()[0] if line.split() else "")
            if host:
                sub_provenance.setdefault(host, set()).add(label)
    subdomains = sorted(sub_provenance)

    # Live hosts (Phase 2 httpx + live/ evidence) — the hosts[] rows. The RAW
    # httpx line is the classification evidence so tech tags drive CDN_EDGE
    # regardless of the httpx output column order (live-run fixes 2+3).
    hosts: List[dict] = []
    for rec in _live_host_records(recon_dir):
        host = rec["host"]
        res = resolution.get(host, {})
        cls = classes.get(host)
        if cls and cls.get("asset_class"):
            asset_class, provider = cls["asset_class"], cls.get("cdn_provider", "")
        else:
            asset_class, provider = classify_host(host, res.get("cname", ""),
                                                  " ".join(rec["raw"]))
        discovered = set(rec["sources"]) | sub_provenance.get(host, set())
        # Live-QA fix (pipeline bug 5): the fusion counted origins strictly
        # from hosts/resolution.txt — on local/port-pinned runs where dig is
        # absent or DNS fails (hosts(5)-only lab names), the ip column is
        # empty and the origin table fused origins=0 although Phase 2.5 had
        # just classified "1 first-party origin(s)". Fall back to the
        # classifier's own ip column (host_classes.txt col 2), then to the
        # host itself when it IS an IP literal (self-resolving, no dig
        # needed) — mirroring the origin_targets.txt `ip or host` semantics
        # Phase 2.5 and Phase 3 (nmap -iL) already share.
        ip_evidence: List[str] = []
        if res.get("ip"):
            ip_evidence.append(res["ip"])
        elif cls and cls.get("ip"):
            ip_evidence.append(cls["ip"])
        if not ip_evidence and _is_ip_literal_text(host):
            ip_evidence.append(host)
        hosts.append({
            "host": host,
            "ips": ip_evidence[:1],
            "asset_class": asset_class,
            "cdn_provider": provider,
            "status_code": rec["status_code"],
            "title": rec["title"],
            "content_length": rec["content_length"],
            "tech": rec["tech"],
            "simhash": None,
            "cluster_id": "",
            "is_cluster_rep": False,
            "discovered_by": sorted(discovered),
        })
    hosts.sort(key=lambda h: h["host"])
    # SimHash is an int while clustering; serialized as a 16-hex-digit string.
    for rec in hosts:
        rec["simhash"] = simhash64(host_features(rec["status_code"], rec["title"],
                                                 rec["tech"], rec["content_length"]))
    cluster_hosts(hosts)
    for rec in hosts:
        rec["simhash"] = f"{rec['simhash']:016x}"

    # URLs — canonicalized, tracking-stripped, param-signature deduped.
    url_sources = [("urls/gau.txt", recon_dir / "urls" / "gau.txt"),
                   ("urls/wayback.txt", recon_dir / "urls" / "wayback.txt"),
                   ("urls/katana.txt", recon_dir / "urls" / "katana.txt")]
    for path in _glob_one(recon_dir, "rtw/*/rtw_urls.txt"):
        url_sources.append((f"rtw/{path.parent.name}/rtw_urls.txt", path))
    # Phase 5.75 headless JS crawl (opt-in; see CRAWLER-REDESIGN.md). Emitted
    # BEFORE urls/all.txt so a crawled URL that also appears in the merged
    # corpus keeps its real provenance alongside the aggregate label.
    url_sources.append(("js_crawl/endpoints.txt", recon_dir / "js_crawl" / "endpoints.txt"))
    url_sources.append(("urls/all.txt", recon_dir / "urls" / "all.txt"))
    urls: Dict[Tuple, dict] = {}
    for label, path in url_sources:
        for line in _read_lines(path):
            raw = line.split()[0] if line.split() else ""
            # PR47 (fix 2c): reject HTML fragments and other non-URL junk
            # BEFORE canonicalization — canonical_url() passes anything
            # with a scheme through, and junk must never land in urls[] /
            # recon_truth.json.
            if not is_plausible_url(raw):
                continue
            canon = canonical_url(raw)
            sig = param_signature(canon)
            row = urls.setdefault(sig, {"url": canon, "discovered_by": set()})
            row["discovered_by"].add(label)
    url_rows = [{"url": row["url"], "discovered_by": sorted(row["discovered_by"])}
                for row in urls.values()]
    url_rows.sort(key=lambda r: r["url"])

    # JS endpoints + ports. Phase 5 static extraction feeds js/endpoints.txt;
    # the Phase 5.75 headless crawl additionally contributes the PATH form of
    # every API-looking runtime endpoint it captured (same schema, provenance
    # "js_crawl/endpoints.txt" — downstream hunt/validate/report need no
    # changes; see CRAWLER-REDESIGN.md §5).
    js_rows = [{"endpoint": ep, "discovered_by": ["js/endpoints.txt"]}
               for ep in sorted(set(_read_lines(recon_dir / "js" / "endpoints.txt")))]
    _js_seen = {r["endpoint"] for r in js_rows}
    for canon in sorted(set(_read_lines(recon_dir / "js_crawl" / "endpoints.txt"))):
        if "://" not in canon:
            continue
        path_form = urlsplit(canon).path or "/"
        if not _API_PATH_RE.match(path_form) or path_form in _js_seen:
            continue
        _js_seen.add(path_form)
        js_rows.append({"endpoint": path_form,
                        "discovered_by": ["js_crawl/endpoints.txt"]})
    js_rows.sort(key=lambda r: r["endpoint"])
    # Native OpenAPI/Swagger surface (feat/openapi-surface-ingestion):
    # structured operations extracted from specs published at well-known
    # paths, fused as truth["api_endpoints"] + counts.api_endpoints so the
    # agent sees the real API surface (FastAPI /users/{id}, /agents...) even
    # when the root / is a 404 stub and katana crawled nothing.
    api_endpoints = _load_api_endpoints(recon_dir)
    ports = parse_nmap_greppable(
        _read_lines(recon_dir / "ports" / "nmap_greppable.txt"))
    if not ports:
        # Fallback: open_ports.txt (`80/open` lines) has no host column —
        # inherently unjoinable, so these rows can only ever be unattributed.
        ports = [{"host": "", "port": int(p.split("/")[0]), "protocol": "tcp",
                  "service": ""}
                 for p in sorted(set(_read_lines(recon_dir / "ports" / "open_ports.txt")))
                 if p.split("/")[0].isdigit()]

    # B4: attribute open ports ONLY to hosts they can be joined to. The nmap
    # row's own hostname is kept; an IP is joined through hosts/resolution.txt
    # ONLY when exactly ONE host resolves to it — a shared IP (loopback, NAT,
    # CDN edge) is ambiguous and must never silently borrow port rows (the E9
    # defect put port 80 on oos.example.test via the shared lab loopback).
    # Everything unjoinable is reported under truth['unattributed_ports'].
    # Live-QA fix (pipeline bug 5): a host whose OWN name is an IP literal
    # (port-pinned local lab targets, e.g. RECON_DIR 127.0.0.1_3028) now
    # self-joins — Phase 2.5/3 scan `origin_targets.txt` (`ip or host`), so
    # nmap's Host: 127.0.0.1 row previously fell into unattributed_ports even
    # though exactly one host carried that address. Hosts still only join
    # through a UNIQUE address: two hosts resolving to the same IP keep the
    # E9 shared-IP ambiguity guard (unattributed, never borrowed).
    ip_to_hosts: Dict[str, Set[str]] = {}
    for _h, _res in resolution.items():
        _ip = (_res or {}).get("ip", "")
        if _ip:
            ip_to_hosts.setdefault(_ip, set()).add(_h)
        elif _is_ip_literal_text(_h):
            ip_to_hosts.setdefault(_h, set()).add(_h)

    def _is_ip_literal(text: str) -> bool:
        return _is_ip_literal_text(text)

    seen_ports: Set[Tuple] = set()
    port_rows: List[dict] = []
    unattributed_rows: List[dict] = []
    for p in ports:
        key = (p.get("host") or "", p["port"])
        if key in seen_ports:
            continue
        seen_ports.add(key)
        nmap_host = p.get("host") or ""
        host_label = ""
        if nmap_host and not _is_ip_literal(nmap_host):
            host_label = nmap_host
        elif nmap_host:
            joinable = sorted(ip_to_hosts.get(nmap_host, set()))
            if len(joinable) == 1:
                host_label = joinable[0]
        if host_label:
            port_rows.append({"host": host_label, "port": p["port"],
                              "protocol": p.get("protocol", "tcp"),
                              "service": p.get("service", ""),
                              "nmap_host": nmap_host,
                              "discovered_by": ["ports/nmap_greppable.txt"]})
        else:
            unattributed_rows.append({
                "port": p["port"],
                "protocol": p.get("protocol", "tcp"),
                "service": p.get("service", ""),
                "source_host": nmap_host,
                "discovered_by": ["ports/open_ports.txt"] if not nmap_host
                                 else ["ports/nmap_greppable.txt"],
            })
    port_rows.sort(key=lambda r: (r["host"], r["port"]))
    unattributed_rows.sort(key=lambda r: (r["source_host"], r["port"]))

    # Tool health — the honest per-capability accounting from rtw_manifest.json.
    # Live-QA fix (pipeline bug 7): the manifest is PERSISTENT state — without a
    # current-run gate, a local/IP run that skipped Phases 1.5/5.5 mirrored
    # stale CAP_* rows (e.g. a DEGRADED `_is_behind_nat: command not found`
    # entry from an unrelated earlier run) into recon_truth.json. The engine
    # exports RTW_RAN_THIS_RUN=1 only when reconFTW actually executed this
    # run; anything else renders a single SKIPPED marker instead of stale rows.
    tool_health: List[dict] = []
    manifest_path = data_home() / "recon" / _host_key(target) / "rtw_manifest.json"
    # Engine contract: recon_engine.sh ALWAYS exports RTW_RAN_THIS_RUN before
    # invoking fuse ("1" when Phases 1.5/5.5 executed, "0" otherwise). An
    # explicit "0" suppresses stale manifest rows; unset (standalone CLI fuse)
    # keeps the legacy behavior so ad-hoc fusion runs still mirror the table.
    _rtw_env = os.environ.get("RTW_RAN_THIS_RUN")
    rtw_ran_this_run = _rtw_env is None or str(_rtw_env).strip() == "1"
    scanner_failure_seen = False
    if rtw_ran_this_run:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            manifest = {}
        latest: Dict[str, dict] = {}
        for entry in manifest.get("entries", []):
            cid = entry.get("capability_id")
            if cid:
                latest[cid] = entry
        for cid in sorted(latest):
            e = latest[cid]
            status = e.get("status", "")
            reason = e.get("reason", "")
            if not reason and status in (RESULT_FAILED, RESULT_SKIPPED_SILENT):
                # Live-run fix: the truth doc must keep the failure reason
                # visible — fall back to the last non-empty stderr line the
                # manifest entry stored.
                tail = [ln.strip() for ln in str(e.get("stderr_tail", "")).splitlines()
                        if ln.strip()]
                reason = tail[-1] if tail else ""
            tool_health.append({
                "capability_id": cid,
                "rtw_function": e.get("rtw_function", ""),
                "status": status,
                "duration_secs": e.get("duration_secs"),
                "net_new_count": e.get("net_new_count"),
                "reason": reason,
            })
    else:
        tool_health.append({
            "capability_id": "RTW_GAPFILL",
            "rtw_function": "recon_engine.sh:1.5+5.5",
            "status": "SKIPPED",
            "duration_secs": None,
            "net_new_count": None,
            "reason": "reconFTW gap-fill did not run this run "
                      "(local target or RTW unconfigured) — stale manifest "
                      "rows suppressed (pipeline bug 7)",
        })

    # Live-QA fix (pipeline bug 1): a failed scanner subprocess must stay
    # visible in the truth document — recon_engine.sh writes live/.scanner_failure
    # when httpx exits non-zero and live/.restored_from_prev_run when the
    # previous run's corpus was restored by the clobber guard.
    for marker, cap_id, note in (
            ("live/.scanner_failure", "SCANNER_FAILURE",
             "scanner subprocess exited non-zero during this run"),
            ("live/.restored_from_prev_run", "EVIDENCE_RESTORED",
             "prior run's live/+urls/ evidence restored by the clobber guard"),
            ):
        marker_path = recon_dir / marker
        try:
            marker_text = marker_path.read_text(encoding="utf-8",
                                                errors="replace").strip()
        except OSError:
            marker_text = ""
        if marker_text:
            tool_health.append({
                "capability_id": cap_id,
                "rtw_function": f"recon_engine.sh:{marker}",
                "status": "DEGRADED" if cap_id == "SCANNER_FAILURE" else "RESTORED",
                "duration_secs": None,
                "net_new_count": None,
                "reason": marker_text.splitlines()[0] if marker_text else note,
            })
            if cap_id == "SCANNER_FAILURE":
                scanner_failure_seen = True

    # Live-QA fix (pipeline bug 5): an origin is identified by its resolved
    # IP — or by the host itself when no IP evidence exists (dig absent /
    # DNS-failed lab names, IP-literal self-resolution). Counting strictly
    # from the resolution table fused origins=0 while Phase 2.5 logged
    # "1 first-party origin(s)" on exactly those local/port-pinned runs.
    origin_ips = {(h["ips"][0] if h["ips"] else h["host"])
                  for h in hosts if h["asset_class"] == CLASS_ORIGIN}
    # B3: every line the post-enumeration scope filter dropped is quarantined
    # in scope/dropped_oos.txt ("<relpath>\t<line>"); surface the count.
    scope_dropped = len(_read_lines(recon_dir / "scope" / "dropped_oos.txt"))
    # B7: per-input integrity; an unparseable REQUIRED input degrades the truth.
    integrity = input_integrity(recon_dir)
    status = STATUS_DEGRADED if any(integrity.get(rel) == "unparseable"
                                    for rel in _REQUIRED_INPUTS) else STATUS_OK
    # D5 (v2.2.1): a truth with core binaries missing is NOT a healthy "OK" —
    # record every missing binary as a MISSING_TOOL tool_health row and
    # degrade the whole document so downstream consumers never mistake a
    # vacuous 0-host run for a successful one.
    missing_core = _missing_core_tools()
    for tool in missing_core:
        tool_health.append({
            "capability_id": f"CORE_BIN_{tool}",
            "rtw_function": f"recon_engine.sh:{tool}",
            "status": "MISSING_TOOL",
            "duration_secs": None,
            "net_new_count": None,
            "reason": f"core recon binary '{tool}' not found on PATH — "
                      "its phase produced no data (run ./install_tools.sh)",
        })
    if missing_core:
        status = STATUS_DEGRADED
    # Live-QA fix (pipeline bug 1): a failed scanner subprocess degrades the
    # truth exactly like a missing core binary — a zeroed probe layer must
    # never read as a healthy OK.
    if scanner_failure_seen:
        status = STATUS_DEGRADED
    # v2.2.2 (E2E audit P1-2): a run that enumerated candidates but fused
    # ZERO live HTTP hosts AND zero unique URLs is a vacuous surface — the
    # host-PATH-only _missing_core_tools() check above stays green on a
    # fusion host that has subfinder/httpx/nmap, so an enclave/reconFTW run
    # whose probe layer produced nothing used to be stamped status: OK.
    # Degraded + an explicit EMPTY_SURFACE tool_health row makes it
    # impossible to mistake for a healthy run.
    if not hosts and not url_rows and subdomains:
        tool_health.append({
            "capability_id": "EMPTY_SURFACE",
            "rtw_function": "recon_fusion:build_truth",
            "status": "EMPTY_SURFACE",
            "duration_secs": None,
            "net_new_count": None,
            "reason": "0 live HTTP hosts and 0 unique URLs fused although "
                      f"{len(subdomains)} subdomain candidate(s) were "
                      "enumerated — the probe/HTTP phase produced nothing; "
                      "investigate the phase logs before trusting this run",
        })
        status = STATUS_DEGRADED
    counts = {
        "subdomains": len(subdomains),
        "live_hosts": len(hosts),
        "unique_host_clusters": len({h["cluster_id"] for h in hosts
                                     if h["cluster_id"]}),
        "origin_ips": len(origin_ips),
        "cdn_edges": sum(1 for h in hosts if h["asset_class"] == CLASS_CDN_EDGE),
        # QA batch 8 (Finding 5): open_ports is the DISCOVERED total —
        # attributed + unattributed. The E9 shared-IP guard above stays
        # intact (a shared/ambiguous IP still never lends its port rows to
        # any host), but the count must tell the truth about the scan:
        # shared-IP and IP-literal runs used to silently report ports=0
        # because every discovered row landed in unattributed_ports. The
        # unattributed share is surfaced separately in counts and in the
        # fuse summary line so an operator can see exactly what was
        # discovered but not joinable.
        "open_ports": len(port_rows) + len(unattributed_rows),
        "open_ports_unattributed": len(unattributed_rows),
        "unique_urls": len(url_rows),
        "js_endpoints": len(js_rows),
        "api_endpoints": len(api_endpoints),
        "scope_dropped": scope_dropped,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "target": _host_key(target),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope_patterns": {"domains": list(scope_domains or []),
                           "excluded": list(scope_excluded or [])},
        "status": status,
        "input_integrity": integrity,
        "counts": counts,
        "tool_health": tool_health,
        "subdomains": subdomains,
        "hosts": hosts,
        "urls": url_rows,
        "js_endpoints": js_rows,
        "api_endpoints": api_endpoints,
        "ports": port_rows,
        "unattributed_ports": unattributed_rows,
    }


def compute_delta(previous: dict, current: dict) -> dict:
    """Run-to-run diff (Step 2C) between two truth documents."""
    prev_subs = set(previous.get("subdomains", []))
    cur_subs = set(current.get("subdomains", []))
    prev_status = {h.get("host"): h.get("status_code")
                   for h in previous.get("hosts", []) if h.get("host")}
    flips = [{"host": h["host"], "from": prev_status[h["host"]],
              "to": h.get("status_code")}
             for h in current.get("hosts", [])
             if h.get("host") in prev_status
             and prev_status[h["host"]] != h.get("status_code")]

    def _endpoint_set(doc: dict) -> Set[str]:
        out = set()
        for e in doc.get("js_endpoints", []):
            out.add(e.get("endpoint") if isinstance(e, dict) else str(e))
        return out

    def _port_set(doc: dict) -> Set[Tuple]:
        out = set()
        for p in doc.get("ports", []):
            if isinstance(p, dict):
                out.add((p.get("host", ""), p.get("port")))
            else:
                out.add(("", p))
        return out

    cur_js, prev_js = _endpoint_set(current), _endpoint_set(previous)
    cur_ports, prev_ports = _port_set(current), _port_set(previous)
    return {
        "has_previous_run": True,
        "new_subdomains": sorted(cur_subs - prev_subs),
        "removed_subdomains": sorted(prev_subs - cur_subs),
        "status_code_flips": flips,
        "new_js_endpoints": sorted(cur_js - prev_js),
        "new_open_ports": [{"host": h, "port": p} for (h, p) in cur_ports - prev_ports],
    }


def fuse(recon_dir: Path, target: str,
         scope_domains: Optional[List[str]] = None,
         scope_excluded: Optional[List[str]] = None,
         scope_enforced: bool = True,
         scope_manifest_info: Optional[dict] = None) -> Tuple[dict, Optional[dict]]:
    """Build the new truth, diff against the previous run, archive the old
    truth, write recon_truth.json + delta.json + the mirror copy.

    scope_enforced=False records an explicit --no-scope-check run so the
    truth document states its own enforcement status (B1).
    scope_manifest_info (PR47 follow-up, live CLI Bug 4) records the verified
    compiled-scope-manifest authority (path / program_handle / sha256) as
    truth["scope_manifest"] — the CLI caller passes it only after
    _manifest_scope_overlay verified the manifest fail-closed and merged its
    patterns into scope_domains/scope_excluded (origin-IP preservation
    consistent with the fuse-rtw path)."""
    recon_dir = Path(recon_dir)
    truth_path = recon_dir / "recon_truth.json"
    delta_path = recon_dir / "delta.json"

    # A successful fuse clears any stale FUSION=FAILED row BEFORE the truth is
    # built, so recon_truth.json reflects this (healthy) fusion outcome.
    record_fusion_status(target, "COMPLETED")

    previous: Optional[dict] = None
    try:
        previous = json.loads(truth_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = None
    if previous is None:
        # B5: recon_engine.sh archives the previous run's truth under
        # .prev_run/ and clears the recon dir before each run — the delta
        # baseline lives there now.
        try:
            previous = json.loads(
                (recon_dir / ".prev_run" / "recon_truth.json").read_text(
                    encoding="utf-8"))
        except (OSError, ValueError):
            previous = None
    if isinstance(previous, dict) and previous.get("schema_version"):
        try:
            (recon_dir / "recon_truth.prev.json").write_text(
                json.dumps(previous, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        except OSError:
            pass
    else:
        previous = None

    # B6: recon_engine.sh archives a leftover .run_incomplete marker to
    # .prev_run/ at startup — its presence means the PREVIOUS run never
    # reached a clean exit. Record it in this run's truth and warn.
    previous_run_incomplete = (recon_dir / ".prev_run" / "run_incomplete").is_file()
    if previous_run_incomplete:
        print("[!] previous recon run did not complete cleanly — "
              "previous_run_incomplete=true recorded in recon_truth.json",
              file=sys.stderr)
        # consume-once: the flag describes exactly the run before this one
        try:
            (recon_dir / ".prev_run" / "run_incomplete").unlink()
        except OSError:
            pass

    truth = build_truth(recon_dir, target, scope_domains, scope_excluded)
    truth["scope_enforced"] = bool(scope_enforced)
    if scope_manifest_info:
        truth["scope_manifest"] = dict(scope_manifest_info)
    truth["previous_run_incomplete"] = bool(previous_run_incomplete)
    if truth.get("status") == STATUS_DEGRADED:
        bad = [rel for rel, state in truth["input_integrity"].items()
               if state == "unparseable"]
        if bad:
            print(f"[!] recon_truth.json status DEGRADED — unparseable required "
                  f"input(s): {', '.join(bad)} (see input_integrity)",
                  file=sys.stderr)
        # D5 (v2.2.1): actionable warning when core recon binaries are
        # missing — the run is partial/vacuous, never a false green.
        missing_core = [h["capability_id"][len("CORE_BIN_"):]
                        for h in truth.get("tool_health", [])
                        if str(h.get("capability_id", "")).startswith("CORE_BIN_")]
        if missing_core:
            print(f"[!] recon_truth.json status DEGRADED — core recon binaries "
                  f"missing: {', '.join(missing_core)}. Run ./install_tools.sh "
                  f"to install them; results are partial until then.",
                  file=sys.stderr)
    truth_path.write_text(json.dumps(truth, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")

    if previous is not None:
        delta = compute_delta(previous, truth)
        # v2.1.4 Bug #18: let consumers distinguish a first-run baseline
        # (delta.json exists but describes NO previous run) from a real
        # zero-change diff between two runs. The file itself stays written on
        # the initial run (existing consumers/tests read it: has_previous_run).
        delta["is_initial_baseline"] = False
    else:
        delta = {"has_previous_run": False, "is_initial_baseline": True,
                 "new_subdomains": [],
                 "removed_subdomains": [], "status_code_flips": [],
                 "new_js_endpoints": [], "new_open_ports": []}
    delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")

    # Mirror for harness/agent runtimes (RHODAWK_HOME aware).
    try:
        mirror_dir = data_home() / "recon" / truth["target"]
        mirror_dir.mkdir(parents=True, exist_ok=True)
        (mirror_dir / "recon_truth.json").write_text(
            json.dumps(truth, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError:
        pass
    return truth, delta


def format_delta_line(delta: dict) -> str:
    return (f"Delta vs previous run: +{len(delta.get('new_subdomains', []))} subdomains, "
            f"-{len(delta.get('removed_subdomains', []))} subdomains, "
            f"{len(delta.get('status_code_flips', []))} status flips, "
            f"+{len(delta.get('new_js_endpoints', []))} js endpoints, "
            f"+{len(delta.get('new_open_ports', []))} open ports")


# ── reconFTW full-tree ingestion (v2.2.0, Component 3) ───────────────────────

# reconFTW's output tree (relative to the run output dir) that the fusion
# ingests. Files absent from a given run are simply skipped (best-effort,
# never raises).
_RTW_FILE_MAP: Dict[str, Tuple[str, ...]] = {
    "subdomains": ("subdomains/subdomains.txt",
                   "subdomains/subdomains_takeover.txt",
                   "subdomains/cloud_assets.txt"),
    "ips": ("hosts/ips.txt",),
    "ports_active": ("hosts/portscan_active.txt",),
    "ports_passive": ("hosts/portscan_passive.txt",),
    "cdn_providers": ("hosts/cdn_providers.txt",),
    "waf": ("hosts/waf_checking.txt",),
    "vhosts": ("hosts/vhosts.txt",),
    "favirecon": ("hosts/favirecon*.txt",),
    # v2.3.3 (live-VPS Issue 4): reconFTW v4.1's webprobe_full also writes
    # webs/webs_all.txt (the merged probe set incl. uncommon ports). It was
    # missing here, so -w runs probed fine upstream but fused
    # hosts=0/urls=0 → a false EMPTY_SURFACE on live targets. The
    # web_full_info*_plain.txt files are the human-readable
    # `url [status] [title] [webserver] tech` form (parse_httpx_line); the
    # web_full_info*.txt files are httpx -json lines (webs_json bucket).
    "webs": ("webs/webs.txt", "webs/webs_all.txt",
             "webs/webs_uncommon_ports.txt",
             "webs/web_full_info_plain.txt",
             "webs/web_full_info_uncommon_plain.txt"),
    "webs_json": ("webs/web_full_info.txt",
                  "webs/web_full_info_uncommon.txt"),
    "urls": ("webs/url_extract.txt",),
    "js_livelinks": ("webs/js_livelinks.txt",),
    "js_endpoints": ("webs/js_endpoints.txt",),
    "js_secrets": ("webs/js_secrets.txt",),
    "fuzzing": ("webs/fuzzing_full.txt",),
    "gf": ("webs/gf_*.txt",),
    "osint_emails": ("osint/emails.txt", "osint/emails*.txt"),
    "osint_meta": ("osint/metadata.txt", "osint/metainfo.txt",
                   "osint/dorks.txt"),
    "vulns_nuclei": ("vulns/nuclei_*.json",),
    "vulns_txt": ("vulns/xss.txt", "vulns/sqli.txt", "vulns/cors.txt",
                  "vulns/ssrf.txt", "vulns/lfi.txt", "vulns/redirect.txt",
                  "vulns/4xxbypass.txt"),
    "httpx_probed": ("http/httpx_probed.txt", "webs/webs_run.txt"),
}

# Quarantine file (defense in depth): every out-of-scope record found in
# the reconFTW tree lands here ("<relpath>\t<line>"), never into the truth.
RTW_QUARANTINE_REL = "scope/rtw_dropped_oos.txt"

# Secret-shaped strings scrubbed from osint/js_secrets content before any
# persistence (best-effort defense: reconFTW osint/js secrets must not
# re-enter the truth verbatim).
_SECRET_SHAPE_RES = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\b(authorization:\s*\S+|cookie:\s*\S+)"),
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@"
                       r"([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def redact_osint_text(text: str) -> str:
    """Best-effort redaction for osint/js-secrets content: email local
    parts are masked (j***@domain) and secret-shaped strings are replaced
    with [REDACTED]. Never raises."""
    out = str(text or "")
    out = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", out)
    for pattern in _SECRET_SHAPE_RES:
        out = pattern.sub("[REDACTED]", out)
    return out


def _rtw_glob(rtw_out_dir: Path, rel_pattern: str) -> List[Path]:
    try:
        return sorted(rtw_out_dir.glob(rel_pattern))
    except OSError:
        return []


# reconFTW bucket directories that identify a REAL output tree (the v4.1
# modules/core.sh `-o` layout: subdomains/, hosts/, webs/, osint/, vulns/,
# http/ — plus any rtw_* artifacts). Used by resolve_rtw_output_root().
_RTW_BUCKET_DIRS: Tuple[str, ...] = (
    "subdomains", "hosts", "webs", "osint", "vulns", "http",
)


def resolve_rtw_output_root(rtw_out_dir, target: Optional[str] = None) -> Path:
    """Resolve reconFTW v4.1's NESTED -o output layout (Live-Docker Fix 3b).

    reconFTW v4.1 (modules/core.sh) runs `mkdir -p "$dir_output"` and
    `cp -r "/reconftw/Recon/$domain" "$dir_output"`, so `-o <out>` places
    the tree at ``<out>/<domain>/subdomains/...`` — one level DEEPER than
    the flat layout the fusion was built against. Resolution order:

      1. ``<out>`` itself holds bucket dirs          → already the root;
      2. ``<out>/<host_key(target)>`` exists and
         holds bucket dirs                            → the v4.1 nested root;
      3. ``<out>`` contains exactly ONE immediate subdirectory that
         holds bucket dirs (domain-named)             → that directory;
      4. otherwise the input path is returned unchanged (fail-safe to the
         legacy flat behavior).

    Never raises; never mutates the tree."""
    out = Path(rtw_out_dir)

    def _has_buckets(d: Path) -> bool:
        return any((d / bucket).is_dir() for bucket in _RTW_BUCKET_DIRS)

    try:
        if _has_buckets(out):
            return out
        if target:
            nested = out / _host_key(target)
            if _has_buckets(nested):
                return nested
        candidates = sorted(
            child for child in out.iterdir()
            if child.is_dir() and _has_buckets(child)) if out.is_dir() else []
        if len(candidates) == 1:
            return candidates[0]
    except OSError:
        pass
    return out


def _check_scope_line(value: str, checker, first_party_ips=None) -> tuple:
    """(in_scope, host) for a raw line. ``checker=None`` trusts the
    engine-side enforcement (legacy native path).

    PR47 (fix 2b): ``first_party_ips`` is the set of origin IPs resolved for
    IN-SCOPE hosts during THIS run (hosts/ips.txt evidence). An IP literal
    can never match a domain-only allowlist, so web/URL/port records living
    on the target's own origin IP were previously QUARANTINED as
    out-of-scope — dropping crawled URLs and live probes of the program's
    own servers. Membership in that set (only — never unrelated IPs)
    authorizes the record."""
    host = _strip_host(value.split()[0] if value.split() else "")
    if checker is None:
        return (True, host)
    if first_party_ips and host in first_party_ips:
        return (True, host)
    try:
        probe = value if "://" in value else f"https://{host}/"
        return (bool(checker.explain(probe).get("in_scope")), host)
    except Exception:
        return (False, host)          # fail closed on unparseable records


def ingest_reconftw_dir(rtw_out_dir, scope_checker=None,
                        target: Optional[str] = None,
                        origin_ip_seeds=None) -> dict:
    """Parse reconFTW's full output tree into fusion-ready records.

    Defense in depth: EVERY host/URL record is re-checked against
    ``scope_checker`` (ScopeChecker) BEFORE it can reach the truth —
    out-of-scope records are QUARANTINED (returned in ``quarantined``).
    Osint/js-secret text is redacted before persistence. Returns a dict:
      subdomains, hosts, ports, urls, js_endpoints, js_secrets, vulns,
      osint, cdn_providers, waf, quarantined, stats.

    PR47 follow-up (live-VPS Bug 3): ``origin_ip_seeds`` lets the caller
    inject origin IPs ALREADY resolved for in-scope hosts (hosts/
    resolution.txt / host_classes.txt evidence) so every ingestion stage —
    hosts/cdn_providers.txt included — can never quarantine the target's
    own origin IP when reconFTW's ips evidence is absent or in a format
    the in-tree pre-pass cannot attribute. Every IP is validated as an IP
    literal before it joins the allowlist.

    reconFTW v4.1 nests the tree at ``<out>/<domain>/`` (-o layout, see
    resolve_rtw_output_root) — the root is resolved transparently when
    ``target`` is given (or the layout is unambiguous)."""
    rtw_out_dir = resolve_rtw_output_root(Path(rtw_out_dir), target)
    out: Dict[str, list] = {k: [] for k in
                            ("subdomains", "hosts", "ports", "urls",
                             "js_endpoints", "js_secrets", "vulns",
                             "osint", "cdn_providers", "waf",
                             "quarantined")}
    host_evidence: Dict[str, dict] = {}
    stats = {"files_seen": 0, "lines_in": 0, "lines_kept": 0,
             "lines_quarantined": 0, "lines_wildcard_echo": 0,
             "lines_origin_ip_allowlisted": 0,
             "scope_checker": bool(scope_checker)}

    # PR47 (fix 2b) + follow-up (live-VPS Bug 3): first-party origin-IP
    # allowlist — pre-collected BEFORE any record is scope-gated, from
    # every resolution evidence source available to fusion:
    #   1. ``origin_ip_seeds`` (caller-provided: IPs the engine resolved
    #      for in-scope hosts, e.g. hosts/resolution.txt evidence);
    #   2. hosts/ips.txt — reconFTW's ips module enumerates the A records
    #      of the TARGET'S OWN subdomains, so its lines are target-derived
    #      origin evidence in all three formats seen in the wild:
    #      "host ip" pairs, "host:ip" compact (dnsx), and BARE "ip" lines.
    #      Live evidence (rest.vulnweb.com → 18.215.71.186): the bare line
    #      made build_truth report origin_ips: 1 while a pair-only pre-pass
    #      left the allowlist EMPTY — so hosts/cdn_providers.txt still
    #      quarantined the target's own origin IP. Bare lines are admitted
    #      as first-party (target-derived enumeration; the PEP still gates
    #      every probe — the allowlist only fixes data hygiene, never
    #      widens network scope).
    first_party_ips: Set[str] = set()
    for ip in (origin_ip_seeds or ()):
        if _is_ip_literal(str(ip).strip()):
            first_party_ips.add(str(ip).strip())
    for path in _rtw_glob(rtw_out_dir, "hosts/ips.txt"):
        for line in _read_lines(path):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if " " in line:                       # "host ip" pair
                parts = line.split()
                host, ip = _strip_host(parts[0]), parts[1]
            elif ":" in line and not _is_ip_literal(line):   # "host:ip"
                host, ip = _strip_host(line.rsplit(":", 1)[0]), \
                    line.rsplit(":", 1)[1]
            else:                                 # bare "ip"
                host, ip = "", line
            if not _is_ip_literal(ip):
                continue
            if host and not _is_ip_literal(host):
                ok, _ = _check_scope_line(host, scope_checker)
                if ok:
                    first_party_ips.add(ip)
            else:
                # bare-IP line: target-derived enumeration evidence (see
                # above) — first-party by provenance, not by host binding.
                first_party_ips.add(ip)

    def _host_row(host: str) -> dict:
        host = _strip_host(host)
        return host_evidence.setdefault(host, {
            "host": host, "ips": set(), "status_code": None, "title": "",
            "tech": [], "providers": set(), "sources": set()})

    def _record(rel: str, value: str) -> tuple:
        """Scope-gate one HOST/URL record. Returns ``(ok, host)``; a
        quarantined record NEVER reaches the truth and is written
        REDACTED to the quarantine receipt (a leaked secret must not be
        re-persisted by the quarantine path itself)."""
        stats["lines_in"] += 1
        if "*" in _strip_host(value.split()[0] if value.split() else ""):
            # v2.2.2 (E2E audit P1-2): reconFTW echoes literal allow-patterns
            # (e.g. "*.example.com" straight from the scope manifest) into
            # its enumeration outputs. A wildcard pattern is not a host:
            # ignore it cleanly — neither a truth record NOR a false-positive
            # OOS quarantine row (the target's own allowlist used to be
            # quarantined as out-of-scope).
            stats["lines_wildcard_echo"] += 1
            return (False, "")
        ok, host = _check_scope_line(value, scope_checker, first_party_ips)
        if not ok:
            stats["lines_quarantined"] += 1
            out["quarantined"].append(
                {"source": rel, "value": redact_osint_text(value[:200])})
            return (False, host)
        stats["lines_kept"] += 1
        # PR47 (fix 2b): observability — how many records were admitted via
        # the first-party origin-IP allowlist (a domain-only checker can
        # never match an IP literal on its own).
        if host and first_party_ips and host in first_party_ips \
                and _is_ip_literal(host):
            stats["lines_origin_ip_allowlisted"] += 1
        if host:
            _host_row(host)["sources"].add(rel)
        return (True, host)

    def _content(rel: str, value: str) -> None:
        """Non-target content (JS paths, secret findings, osint lines):
        never scope-checked (paths/emails are not hosts) and always
        redacted before persistence."""
        stats["lines_in"] += 1
        stats["lines_kept"] += 1

    for group, rels in _RTW_FILE_MAP.items():
        for rel in rels:
            paths = _rtw_glob(rtw_out_dir, rel)
            for path in paths:
                rel_label = f"rtw/{path.relative_to(rtw_out_dir)}"
                stats["files_seen"] += 1
                if group == "subdomains":
                    for line in _read_lines(path):
                        host = _strip_host(line.split()[0] if line.split() else "")
                        if not host or host.startswith("#"):
                            continue
                        ok, _ = _record(rel_label, host)
                        if ok:
                            out["subdomains"].append(host)
                elif group in ("ips",):
                    for line in _read_lines(path):
                        parts = line.split()
                        if not parts:
                            continue
                        host = _strip_host(parts[0])
                        ip = parts[1] if len(parts) > 1 else parts[0]
                        if host and not _is_ip_literal(host):
                            ok, _ = _record(rel_label, host)
                            if ok:
                                _host_row(host)["ips"].add(ip)
                        elif _is_ip_literal(ip):
                            # Bare-IP resolution artifact (no host side):
                            # no scope semantics at fusion layer — the PEP
                            # still gates any probe against it.
                            _host_row(ip)["ips"].add(ip)
                elif group in ("ports_active", "ports_passive"):
                    for line in _read_lines(path):
                        rows = parse_nmap_greppable([line])
                        if rows:
                            for row in rows:
                                ok, _ = _record(rel_label, row["host"])
                                if ok:
                                    out["ports"].append(row)
                            continue
                        # reconFTW compact form: host:port/proto or host port
                        for token in line.split():
                            m = re.match(r"^(\S+?)[:/](\d+)(?:/(\w+))?$",
                                         token)
                            if m and m.group(2).isdigit():
                                host = _strip_host(m.group(1))
                                ok, _ = _record(rel_label, host)
                                if ok:
                                    out["ports"].append({
                                        "host": host,
                                        "port": int(m.group(2)),
                                        "protocol": m.group(3) or "tcp",
                                        "service": ""})
                elif group == "cdn_providers":
                    for line in _read_lines(path):
                        parts = re.split(r"[\t: ]+", line.strip(), maxsplit=1)
                        if not parts or not parts[0].strip():
                            continue
                        host = _strip_host(parts[0])
                        provider = parts[1].strip() if len(parts) > 1 \
                            else line.strip()
                        ok, _ = _record(rel_label, host)
                        if ok:
                            _host_row(host)["providers"].add(provider)
                            out["cdn_providers"].append(
                                {"host": host, "provider": provider})
                elif group == "waf":
                    for line in _read_lines(path):
                        _content(rel_label, line)
                        out["waf"].append(line[:200])
                elif group == "vhosts":
                    for line in _read_lines(path):
                        host = _strip_host(line.split()[0] if line.split() else "")
                        if not host or host.startswith("#"):
                            continue
                        ok, _ = _record(rel_label, host)
                        if ok:
                            out["subdomains"].append(host)
                elif group in ("webs", "js_livelinks", "favirecon",
                               "httpx_probed"):
                    for line in _read_lines(path):
                        rec = parse_httpx_line(line)
                        url = rec["url"] if rec else (
                            line.split()[0] if line.split() else "")
                        if not url or url.startswith("#"):
                            continue
                        ok, host = _record(rel_label, url)
                        if not ok or not host:
                            continue
                        row = _host_row(host)
                        if rec and row["status_code"] is None:
                            row.update(status_code=rec["status_code"],
                                       title=rec["title"], tech=rec["tech"],
                                       content_length=rec.get("content_length"))
                elif group == "webs_json":
                    # v2.3.3 follow-up: httpx -json probe evidence
                    # (webs/web_full_info*.txt) — only machine-written JSON
                    # lines are consumed (an unparseable line carries
                    # nothing recoverable, unlike the plain-text forms).
                    for line in _read_lines(path):
                        rec = _parse_httpx_json_line(line)
                        if not rec:
                            continue
                        ok, host = _record(rel_label, rec["url"])
                        if not ok or not host:
                            continue
                        row = _host_row(host)
                        if row["status_code"] is None:
                            row.update(status_code=rec["status_code"],
                                       title=rec["title"], tech=rec["tech"],
                                       content_length=rec.get("content_length"))
                elif group in ("urls", "fuzzing", "gf"):
                    for line in _read_lines(path):
                        url = line.split()[0] if line.split() else ""
                        if url.startswith("#"):
                            continue
                        # PR47 (fix 2c): HTML fragments scraped from error
                        # pages are never URLs — reject before the scope
                        # gate so junk can neither reach the truth nor the
                        # quarantine receipt.
                        if not is_plausible_url(url):
                            continue
                        ok, _ = _record(rel_label, url)
                        if ok:
                            out["urls"].append(url)
                elif group == "js_endpoints":
                    for line in _read_lines(path):
                        if not line or line.startswith("#"):
                            continue
                        _content(rel_label, line)
                        out["js_endpoints"].append(line[:200])
                elif group == "js_secrets":
                    for line in _read_lines(path):
                        if not line or line.startswith("#"):
                            continue
                        _content(rel_label, line)
                        out["js_secrets"].append(redact_osint_text(line)[:200])
                elif group == "osint_emails":
                    for line in _read_lines(path):
                        if not line or line.startswith("#"):
                            continue
                        _content(rel_label, line)
                        out["osint"].append({"kind": "email",
                                             "value": redact_osint_text(line)})
                elif group == "osint_meta":
                    for line in _read_lines(path):
                        if not line or line.startswith("#"):
                            continue
                        _content(rel_label, line)
                        out["osint"].append({"kind": "metadata",
                                             "value": redact_osint_text(line)[:200]})
                elif group == "vulns_nuclei":
                    for line in _read_lines(path):
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            payload = json.loads(line)
                        except ValueError:
                            payload = None
                        if isinstance(payload, dict):
                            host = _strip_host(str(payload.get("host")
                                                   or payload.get("url")
                                                   or ""))
                            ok, _ = _record(rel_label, host) if host \
                                else (True, "")
                            if ok:
                                out["vulns"].append({
                                    "host": host,
                                    "type": str(payload.get("name")
                                                or payload.get("template-id")
                                                or "")[:120],
                                    "severity": str(payload.get("severity")
                                                    or "")[:20],
                                    "source": rel_label,
                                })
                        else:   # plain-text nuclei line
                            host = _strip_host(line.split()[0] if line.split() else "")
                            ok, _ = _record(rel_label, host) if host \
                                else (True, "")
                            if ok:
                                out["vulns"].append({"host": host,
                                                     "type": line[:120],
                                                     "severity": "",
                                                     "source": rel_label})
                elif group == "vulns_txt":
                    for line in _read_lines(path):
                        host = _strip_host(line.split()[0] if line.split() else "")
                        ok, _ = _record(rel_label, host or line)
                        if ok:
                            out["vulns"].append({"host": host,
                                                 "type": Path(path).stem.upper(),
                                                 "severity": "",
                                                 "source": rel_label})

    # Host records: classification + dedupe-ready rows.
    providers_by_host: Dict[str, set] = {}
    for row in out["cdn_providers"]:
        providers_by_host.setdefault(row["host"], set()).add(row["provider"])
    hosts = []
    for host in sorted(host_evidence):
        rec = host_evidence[host]
        provider_text = ",".join(sorted(rec["providers"]
                                        | providers_by_host.get(host, set())))
        asset_class, provider = classify_host(
            host, "", " ".join(sorted(rec["sources"])) + " " + provider_text)
        hosts.append({
            "host": host,
            "ips": sorted(rec["ips"]),
            "asset_class": asset_class,
            "cdn_provider": provider or provider_text,
            "status_code": rec["status_code"],
            "title": rec["title"],
            "content_length": rec.get("content_length"),
            "tech": rec["tech"],
            "sources": sorted(rec["sources"]),
        })
    out["hosts"] = hosts
    out["subdomains"] = sorted(set(out["subdomains"]))
    out["urls"] = sorted(set(out["urls"]))
    out["js_endpoints"] = sorted(set(out["js_endpoints"]))
    out["ports"] = dedupe_ports(out["ports"])
    out["stats"] = stats
    return out


def dedupe_ports(ports: List[dict]) -> List[dict]:
    seen: Set[Tuple] = set()
    out: List[dict] = []
    for row in ports:
        key = (row.get("host") or "", row.get("port"),
               row.get("protocol", "tcp"))
        if key in seen:
            continue
        seen.add(key)
        out.append(row)
    out.sort(key=lambda r: (r.get("host") or "", r.get("port") or 0))
    return out


def _resolved_origin_ip_seeds(recon_dir, scope_checker) -> Set[str]:
    """PR47 follow-up (live-VPS Bug 3): origin IPs the engine ALREADY
    resolved for IN-SCOPE hosts — seeds for the rtw origin-IP allowlist so
    fusion never quarantines the target's own origin IP, even when
    reconFTW's hosts/ips.txt is absent or carries a format the in-tree
    pre-pass cannot attribute. Evidence sources (both written by the
    recon engine's Phase 2/2.5):
      - hosts/resolution.txt: "host  ip  cname" rows — the HOST side is
        scope-checked exactly like any other record;
      - hosts/host_classes.txt: FIRST_PARTY_ORIGIN rows already carry the
        resolved origin IP in column 2 (live hosts were scope-filtered
        upstream of classification)."""
    seeds: Set[str] = set()
    if scope_checker is None:
        return seeds
    for path in _rtw_glob(Path(recon_dir), "hosts/resolution.txt"):
        for line in _read_lines(path):
            parts = line.split()
            if len(parts) < 2:
                continue
            host, ip = _strip_host(parts[0]), parts[1]
            if not _is_ip_literal(ip) or not host or _is_ip_literal(host):
                continue
            ok, _ = _check_scope_line(host, scope_checker)
            if ok:
                seeds.add(ip)
    for path in _rtw_glob(Path(recon_dir), "hosts/host_classes.txt"):
        for line in _read_lines(path):
            cols = line.split("\t")
            if len(cols) >= 3 and cols[2].strip() == "FIRST_PARTY_ORIGIN":
                ip = cols[1].strip()
                if _is_ip_literal(ip):
                    seeds.add(ip)
    return seeds


def fuse_reconftw_outputs(rtw_out_dir, target: str, scope_checker=None,
                          scope_domains=None, scope_excluded=None,
                          home=None, quiet: bool = False) -> Tuple[dict, dict]:
    """Ingest a FULL reconFTW tree and emit canonical recon_truth.json +
    delta.json under ``$RHODAWK_HOME/recon/<target>/`` (mirror copy
    included) so brain.py and the MCP tools serve the full 80-tool data.

    reconFTW v4.1's nested ``-o`` layout (``<out>/<domain>/...``) is
    resolved transparently via resolve_rtw_output_root before ingestion.

    Quarantined out-of-scope records are written to
    ``<target>/scope/rtw_dropped_oos.txt`` next to the truth. Hosts with
    live-probe evidence cluster via the shared SimHash64 logic."""
    rtw_out_dir = resolve_rtw_output_root(Path(rtw_out_dir), target)
    target_key = _host_key(target)
    base = (Path(home).expanduser() if home is not None else data_home()) \
        / "recon" / target_key
    base.mkdir(parents=True, exist_ok=True)
    # PR47 follow-up (live-VPS Bug 3): seed the origin-IP allowlist from
    # the engine's own resolution evidence BEFORE ingesting, so EVERY
    # fusion stage — hosts/cdn_providers.txt included — checks against the
    # resolved origin-IP set and the target's own origin IP is never
    # quarantined into scope_dropped.
    origin_ip_seeds = _resolved_origin_ip_seeds(base, scope_checker)
    ingested = ingest_reconftw_dir(rtw_out_dir, scope_checker, target,
                                   origin_ip_seeds=origin_ip_seeds)

    # Quarantine receipt (the fused dir is the audit trail).
    quarantine_rows = [f"{q['source']}\t{q['value']}"
                       for q in ingested["quarantined"]]
    scope_dir = base / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    (scope_dir / "rtw_dropped_oos.txt").write_text(
        "".join(f"{row}\n" for row in quarantine_rows), encoding="utf-8")

    # httpx bridge: MCP rhodawk_inspect_endpoint_slice reads
    # live/httpx_full.txt — mirror the parsed live-probe lines so the full
    # reconFTW tree is served by the SAME consumers as native runs.
    live_dir = base / "live"
    live_dir.mkdir(parents=True, exist_ok=True)
    httpx_rows: List[str] = []
    for rel in _RTW_FILE_MAP["httpx_probed"]:
        for path in _rtw_glob(rtw_out_dir, rel):
            httpx_rows.extend(_read_lines(path))
    (live_dir / "httpx_full.txt").write_text(
        "".join(f"{ln}\n" for ln in httpx_rows), encoding="utf-8")

    # Truth-shaped document (same schema consumers already parse).
    hosts = []
    for rec in ingested["hosts"]:
        hosts.append({
            "host": rec["host"],
            "ips": rec["ips"],
            "asset_class": rec["asset_class"],
            "cdn_provider": rec["cdn_provider"],
            "status_code": rec["status_code"],
            "title": rec["title"],
            "content_length": rec.get("content_length"),
            "tech": rec["tech"],
            "simhash": None,
            "cluster_id": "",
            "is_cluster_rep": False,
            "discovered_by": rec["sources"],
        })
    for rec in hosts:
        if rec["status_code"] is not None or rec["title"] or rec["tech"]:
            rec["simhash"] = simhash64(host_features(
                rec["status_code"], rec["title"], rec["tech"],
                rec.get("content_length")))
    cluster_hosts(hosts)
    for rec in hosts:
        rec["simhash"] = (f"{rec['simhash']:016x}"
                          if isinstance(rec["simhash"], int) else rec["simhash"])

    urls: Dict[Tuple, dict] = {}
    for url in ingested["urls"]:
        canon = canonical_url(url)
        if "://" not in canon:
            continue
        sig = param_signature(canon)
        row = urls.setdefault(sig, {"url": canon, "discovered_by": set()})
        row["discovered_by"].add("rtw/webs")
    url_rows = [{"url": row["url"], "discovered_by": sorted(row["discovered_by"])}
                for row in urls.values()]
    url_rows.sort(key=lambda r: r["url"])

    js_rows = [{"endpoint": ep, "discovered_by": ["rtw/js_endpoints"]}
               for ep in ingested["js_endpoints"]]
    port_rows = [{"host": p["host"], "port": p["port"],
                  "protocol": p.get("protocol", "tcp"),
                  "service": p.get("service", ""),
                  "discovered_by": ["rtw/portscan"]}
                 for p in ingested["ports"]]

    counts = {
        "subdomains": len(ingested["subdomains"]),
        "live_hosts": len(hosts),
        "unique_host_clusters": len({h["cluster_id"] for h in hosts
                                     if h["cluster_id"]}),
        "origin_ips": len({ip for h in hosts
                           if h["asset_class"] == CLASS_ORIGIN
                           for ip in h["ips"] if ip}),
        "cdn_edges": sum(1 for h in hosts
                         if h["asset_class"] == CLASS_CDN_EDGE),
        "open_ports": len(port_rows),
        "unique_urls": len(url_rows),
        "js_endpoints": len(js_rows),
        "scope_dropped": len(quarantine_rows),
        "vulns": len(ingested["vulns"]),
        "osint_records": len(ingested["osint"]),
        "js_secrets_redacted": len(ingested["js_secrets"]),
    }
    # v2.2.2 (E2E audit P1-2): this IS the reconFTW/sandbox fusion path — an
    # enclave run that produced 0 live HTTP hosts AND 0 unique URLs must
    # never publish status: OK. "Live" means probed-with-evidence (a status
    # code, title or tech fingerprint), not merely an enumerated name with
    # empty probe columns. Record an explicit EMPTY_SURFACE row and degrade
    # the document so vacuous runs can't disguise as healthy ones.
    live_http_hosts = [h for h in hosts
                       if h["status_code"] is not None or h["title"]
                       or h["tech"]]
    rtw_tool_health: List[dict] = []
    rtw_status = STATUS_OK
    if not live_http_hosts and not url_rows:
        rtw_tool_health.append({
            "capability_id": "EMPTY_SURFACE",
            "rtw_function": "recon_fusion:fuse_reconftw_outputs",
            "status": "EMPTY_SURFACE",
            "duration_secs": None,
            "net_new_count": None,
            "reason": "reconFTW/enclave run fused 0 live HTTP hosts and "
                      "0 unique URLs — the run surfaced nothing attackable "
                      "(probe layer failed, scope over-tight, or the target "
                      "yielded nothing); check the enclave phase logs",
        })
        rtw_status = STATUS_DEGRADED
        if not quiet:
            print("[!] recon_truth.json status DEGRADED — EMPTY_SURFACE: "
                  "the reconFTW run produced 0 live hosts and 0 URLs",
                  file=sys.stderr)
    truth = {
        "schema_version": SCHEMA_VERSION,
        "target": target_key,
        "generated_at": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "scope_patterns": {"domains": list(scope_domains or []),
                           "excluded": list(scope_excluded or [])},
        "status": rtw_status,
        "engine": "reconftw",
        "input_integrity": {},
        "counts": counts,
        "tool_health": rtw_tool_health,
        "subdomains": ingested["subdomains"],
        "hosts": hosts,
        "urls": url_rows,
        "js_endpoints": js_rows,
        "ports": port_rows,
        "open_ports": port_rows,           # MCP prioritized_surface alias
        "unattributed_ports": [],
        "vulns": ingested["vulns"],
        "osint": ingested["osint"],
        "js_secrets": ingested["js_secrets"],
        "waf": ingested["waf"],
        "cdn_providers": ingested["cdn_providers"],
        "scope_dropped": quarantine_rows,
    }

    # Delta vs the previous truth (same contract as native fuse()).
    previous = None
    truth_path = base / "recon_truth.json"
    try:
        previous = json.loads(truth_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = None
    if isinstance(previous, dict) and previous.get("schema_version"):
        try:
            (base / "recon_truth.prev.json").write_text(
                json.dumps(previous, indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        except OSError:
            pass
    else:
        previous = None
    truth_path.write_text(json.dumps(truth, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
    if previous is not None:
        delta = compute_delta(previous, truth)
        delta["is_initial_baseline"] = False
        # net-new hosts surface in MCP prioritized_surface scoring
        truth["new_subdomains"] = delta.get("new_subdomains", [])
        truth_path.write_text(json.dumps(truth, indent=2, sort_keys=True)
                              + "\n", encoding="utf-8")
    else:
        delta = {"has_previous_run": False, "is_initial_baseline": True,
                 "new_subdomains": [], "removed_subdomains": [],
                 "status_code_flips": [], "new_js_endpoints": [],
                 "new_open_ports": []}
    (base / "delta.json").write_text(json.dumps(delta, indent=2,
                                                sort_keys=True) + "\n",
                                     encoding="utf-8")
    if not quiet:
        print(f"[+] reconFTW fusion -> {truth_path} "
              f"(hosts={counts['live_hosts']}, urls={counts['unique_urls']}, "
              f"ports={counts['open_ports']}, vulns={counts['vulns']}, "
              f"quarantined_oos={counts['scope_dropped']})")
    return truth, delta


# ── CLI ───────────────────────────────────────────────────────────────────────

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recon_fusion.py",
        description="Canonical recon fusion (recon_truth.json + delta.json) — RhodawkAI Edition.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fuse = sub.add_parser("fuse", help="build recon_truth.json + delta.json")
    p_fuse.add_argument("--recon-dir", required=True)
    p_fuse.add_argument("--target", required=True)
    p_fuse.add_argument("--scope-domain", action="append", default=[])
    p_fuse.add_argument("--scope-exclude", action="append", default=[])
    p_fuse.add_argument("--scope-manifest", default="",
                        help="path to the SHA-256-verified compiled scope "
                             "manifest (recon_engine.sh forwards "
                             "/etc/rhodawk/compiled_scope.json via "
                             "RTW_SCOPE_ARGS; verified fail-closed and merged "
                             "with --scope-domain/--scope-exclude)")
    p_fuse.add_argument("--no-scope-check", action="store_true",
                        help="record scope_enforced=false (recon_engine.sh forwards "
                             "this when the run used the demo opt-out; fusion still runs)")
    p_fuse.add_argument("--quiet", action="store_true")

    p_mark = sub.add_parser(
        "mark-failed",
        help="record a FAILED FUSION row in rtw_manifest.json (surfaces in "
             "tool_health + health-table); used by recon_engine.sh when fuse fails")
    p_mark.add_argument("--target", required=True)
    p_mark.add_argument("--reason", required=True)

    p_classify = sub.add_parser("classify",
                                help="write hosts/host_classes.txt + origin_targets.txt "
                                     "(CDN_EDGE / THIRD_PARTY_SAAS / FIRST_PARTY_ORIGIN)")
    p_classify.add_argument("--recon-dir", required=True)
    p_classify.add_argument("--limit", type=int, default=100)

    p_delta = sub.add_parser("delta-line",
                             help="print the 1-line delta summary from delta.json "
                                  "(used by the recon_engine.sh Recon Summary)")
    p_delta.add_argument("--recon-dir", required=True)

    p_rtw = sub.add_parser(
        "fuse-rtw",
        help="ingest a FULL reconFTW output tree -> canonical recon_truth.json "
             "+ delta.json (OOS records quarantined via ScopeChecker)")
    p_rtw.add_argument("--rtw-out-dir", required=True,
                       help="reconFTW run output directory")
    p_rtw.add_argument("--target", required=True)
    p_rtw.add_argument("--scope-domain", action="append", default=[])
    p_rtw.add_argument("--scope-exclude", action="append", default=[])
    p_rtw.add_argument("--scope-manifest", default="",
                       help="path to the SHA-256-verified compiled scope "
                            "manifest (first-class authority; verified "
                            "fail-closed and merged with the CLI patterns — "
                            "drives the origin-IP allowlist checker)")
    p_rtw.add_argument("--home", default="",
                       help="RHODAWK_HOME override (default $RHODAWK_HOME)")
    p_rtw.add_argument("--no-scope-check", action="store_true",
                       help="trust the engine-side enforcement only (local "
                            "lab runs); the fusion still redacts secrets")
    p_rtw.add_argument("--quiet", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "classify":
        counts = classify_recon_dir(Path(args.recon_dir), limit=args.limit)
        print(f"[+] Classified: {counts['FIRST_PARTY_ORIGIN']} first-party origin(s), "
              f"{counts['CDN_EDGE']} CDN edge(s), {counts['THIRD_PARTY_SAAS']} third-party SaaS")
        return 0

    if args.cmd == "mark-failed":
        record_fusion_status(args.target, RESULT_FAILED, args.reason)
        print(f"[!] FUSION marked FAILED in rtw_manifest.json: {args.reason}",
              file=sys.stderr)
        return 0

    if args.cmd == "delta-line":
        try:
            delta = json.loads(
                (Path(args.recon_dir) / "delta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        if delta.get("has_previous_run"):
            print(format_delta_line(delta))
        return 0

    if args.cmd == "fuse-rtw":
        merged_domains, merged_excluded = args.scope_domain, args.scope_exclude
        manifest_info = None
        checker = None
        if not args.no_scope_check:
            merged_domains, merged_excluded, manifest_info, err = \
                _manifest_scope_overlay(args.scope_manifest, args.scope_domain,
                                        args.scope_exclude)
            if err:
                print(f"[!] fuse-rtw: {err}", file=sys.stderr)
                return 2
            checker = _build_scope_checker(merged_domains, merged_excluded)
        fuse_reconftw_outputs(
            Path(args.rtw_out_dir), args.target, scope_checker=checker,
            scope_domains=merged_domains,
            scope_excluded=merged_excluded,
            home=Path(args.home) if args.home else None,
            quiet=args.quiet)
        return 0

    merged_domains, merged_excluded = args.scope_domain, args.scope_exclude
    manifest_info = None
    if not args.no_scope_check:
        merged_domains, merged_excluded, manifest_info, err = \
            _manifest_scope_overlay(args.scope_manifest, args.scope_domain,
                                    args.scope_exclude)
        if err:
            print(f"[!] fuse: {err}", file=sys.stderr)
            return 2
    truth, delta = fuse(Path(args.recon_dir), args.target,
                        scope_domains=merged_domains,
                        scope_excluded=merged_excluded,
                        scope_enforced=not args.no_scope_check,
                        scope_manifest_info=manifest_info)
    if not args.quiet:
        c = truth["counts"]
        # QA batch 8 (Finding 5): an unattributed share is normal (shared
        # loopback/NAT/CDN IPs) but must be VISIBLE — ports=N alone used to
        # hide it, and a fully shared-IP run printed ports=0.
        _unattr = int(c.get("open_ports_unattributed") or 0)
        _ports_note = (f" ({_unattr} unattributed — shared/ambiguous IP, "
                       f"see unattributed_ports)") if _unattr else ""
        print(f"[+] recon_truth.json: {Path(args.recon_dir) / 'recon_truth.json'} "
              f"(hosts={c['live_hosts']}, clusters={c['unique_host_clusters']}, "
              f"origins={c['origin_ips']}, cdn_edges={c['cdn_edges']}, "
              f"urls={c['unique_urls']}, js={c['js_endpoints']}, "
              f"ports={c['open_ports']}{_ports_note})")
        if delta.get("has_previous_run"):
            print(f"[i] {format_delta_line(delta)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
