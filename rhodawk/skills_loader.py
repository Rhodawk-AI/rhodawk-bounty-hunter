#!/usr/bin/env python3
"""
skills_loader.py — shared SKILL.md playbook loader + <=4 KB recon endpoint
slices for rhodawk-agent (v2.3.0, Pillar A).

Two jobs
────────
1. **SKILL.md playbook loader.** The repo ships modular playbooks under
   ``skills/*/SKILL.md`` (the same files the coding-agent plugin mode uses).
   Standalone ``rhodawk-agent`` now shares them: endpoint signals (query/body
   params, /graphql, auth/JWT headers, .js routes, ...) are routed to the
   best-matching skill and a compact, redacted methodology excerpt
   (<=2048 bytes) is injected into the worker's system prompt.

2. **Ephemeral per-endpoint slices.** ``endpoint_slice_from_truth()`` renders
   ONE endpoint out of ``recon_truth.json`` as a structured JSON block capped
   strictly at 4096 bytes (route, method, status, parameters, tech
   fingerprint, high-signal snippets — minified webpack/static noise is
   stripped), so each ephemeral worker gets a fresh, tiny world view instead
   of one unbounded monolithic transcript.

The loader degrades gracefully: a wheel install without a ``skills/`` tree
simply yields no playbook (the agent still hunts).
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

# Byte budgets (hard caps — the ephemeral-worker contract).
SKILL_SLICE_MAX_BYTES = 2048
ENDPOINT_SLICE_MAX_BYTES = 4096

# Minified/static noise: lines like this carry zero hunting signal.
_NOISE_LINE_RE = re.compile(
    r"(function\(|=>|\{[\w$]+:[\w$!,.;:()\[\]\"']{20,}|;\s*$|webpack|sourceMappingURL)",
    re.IGNORECASE,
)

# ── Signal → skill routing table ─────────────────────────────────────────────
# Ordered by specificity: first match wins. Each row is
# (skill_name, signal keywords that justify the playbook).
SKILL_SIGNALS: list[tuple[str, tuple[str, ...]]] = [
    ("graphql-audit", ("graphql", "/gql", "graphiql", "introspection")),
    ("credential-attack", ("jwt", "authorization", "bearer", "session", "cookie",
                           "oauth", "saml", "login")),
    ("pii-hunter", ("pii", "email", "phone", "address", "ssn", "customer")),
    ("web2-vuln-classes", ("?", "=", "param", "id=", "redirect", "template",
                           "render", "upload", "file")),
    ("jsmax", (".js", "javascript", "webpack", "sourcemap", "bundle", "chunk")),
    ("cicd-security", (".env", "jenkins", "github-actions", ".git", "ci/",
                       "pipeline", "artifact")),
    ("cloud-pentest", ("s3", "azure", "gcp", "aws", "bucket", "cloudfront",
                       "azurewebsites")),
    ("web2-recon", ("api", "endpoint", "host", "subdomain", "origin")),
    ("bug-chaining", ("chain", "chaining", "combo", "kill-chain")),
    ("triage-validation", ("candidate", "hypothesis", "verify", "validation")),
    ("bb-methodology", ("*",)),  # catch-all baseline methodology
]

_SKILL_SLICE_CACHE: dict[str, str] = {}


def skills_root(explicit: str | None = None) -> Path | None:
    """Locate the repo's ``skills/`` directory.

    Source checkout: ``<repo>/skills`` (sibling of the ``rhodawk`` package).
    Wheel/site-packages installs have no skills tree → ``None`` (graceful)."""
    if explicit:
        path = Path(explicit)
        return path if path.is_dir() else None
    env = os.environ.get("RHODAWK_SKILLS_DIR", "").strip()
    if env:
        path = Path(env).expanduser()
        return path if path.is_dir() else None
    here = Path(__file__).resolve().parent          # .../rhodawk/
    candidates = [
        here.parent / "skills",                      # source checkout
        here / "skills",                             # in-package fallback
    ]
    for path in candidates:
        if (path / "web2-recon" / "SKILL.md").is_file() or path.is_dir():
            if any(path.glob("*/SKILL.md")):
                return path
    return None


def _strip_front_matter(text: str) -> str:
    """Drop YAML front matter but keep its description line as preamble."""
    m = re.match(r"\A---\s*\n(.*?)\n---\s*\n", text, re.DOTALL)
    if not m:
        return text
    fm = m.group(1)
    body = text[m.end():]
    desc = ""
    dm = re.search(r"^description:\s*(.+)$", fm, re.MULTILINE | re.IGNORECASE)
    if dm:
        desc = dm.group(1).strip()
    return (f"[skill description] {desc}\n\n{body}") if desc else body


def _redact_slice(text: str) -> str:
    """Cheap redaction for anything that looks like a live secret inside a
    playbook example (playbooks are trusted, but examples get copied)."""
    patterns = (
        (re.compile(r"(ghp|gho|github_pat)_[A-Za-z0-9_]{10,}"), "[REDACTED_TOKEN]"),
        (re.compile(r"AKIA[0-9A-Z]{12,}"), "[REDACTED_AWS_KEY]"),
        (re.compile(r"sk-[A-Za-z0-9]{16,}"), "[REDACTED_API_KEY]"),
        (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
         "[REDACTED_JWT]"),
    )
    for rx, repl in patterns:
        text = rx.sub(repl, text)
    return text


def _cap_bytes(text: str, cap: int) -> str:
    """Deterministic byte cap with an explicit truncation marker."""
    data = text.encode("utf-8", errors="replace")
    if len(data) <= cap:
        return text
    marker = f"\n...[playbook excerpt truncated to {cap} bytes]...".encode()
    keep = cap - len(marker)
    return data[:keep].decode("utf-8", errors="ignore") + marker.decode()


def extract_skill_slice(skill_name: str,
                        max_bytes: int = SKILL_SLICE_MAX_BYTES,
                        root: Path | None = None) -> str:
    """Compact methodology excerpt (<= max_bytes) from skills/<name>/SKILL.md.

    Strategy: strip YAML front matter (keeping the description), then take
    the first markdown section that actually teaches something (the QUICK
    KILL CHECKLIST / workflow steps most skills lead with). Cached per skill."""
    cache_key = f"{skill_name}:{max_bytes}"
    if cache_key in _SKILL_SLICE_CACHE:
        return _SKILL_SLICE_CACHE[cache_key]
    base = root or skills_root()
    slice_text = ""
    if base is not None:
        path = base / skill_name / "SKILL.md"
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
            body = _strip_front_matter(raw)
            # Keep the first two markdown sections — enough methodology to
            # steer a worker, small enough for a <=2048-byte envelope.
            sections = re.split(r"\n(?=##\s)", body, maxsplit=3)
            head = sections[0] if sections else body
            second = sections[1] if len(sections) > 1 else ""
            slice_text = _redact_slice(f"{head}\n{second}".strip())
        except OSError:
            slice_text = ""
    slice_text = _cap_bytes(slice_text, max_bytes)
    _SKILL_SLICE_CACHE[cache_key] = slice_text
    return slice_text


def match_skill(endpoint_text: str,
                root: Path | None = None) -> tuple[str | None, str]:
    """Route one endpoint's signals to the best SKILL.md playbook.

    Returns (skill_name | None, <=2048-byte excerpt)."""
    haystack = str(endpoint_text or "").lower()
    for skill_name, signals in SKILL_SIGNALS:
        for sig in signals:
            if sig == "*" or sig in haystack:
                excerpt = extract_skill_slice(skill_name, root=root)
                if excerpt:
                    return skill_name, excerpt
                break
    return None, ""


def _clean_line(line: str) -> bool:
    """Drop minified webpack/static noise lines from snippets."""
    s = line.strip()
    if not s:
        return False
    if len(s) > 300:  # minified blob
        return False
    return not _NOISE_LINE_RE.search(s)


def endpoint_signals(endpoint: dict) -> str:
    """One lowercase haystack of every signal an endpoint row carries."""
    row = endpoint or {}
    parts = [
        str(row.get("route") or row.get("url") or row.get("endpoint") or ""),
        str(row.get("method") or ""),
        " ".join(str(t) for t in (row.get("tech") or [])),
        str(row.get("title") or ""),
        " ".join(str(p) for p in (row.get("parameters") or [])),
        str(row.get("auth") or ""),
    ]
    return " ".join(parts).lower()


def endpoint_slice_from_truth(
    truth: dict[str, Any] | None,
    endpoint: dict[str, Any],
    max_bytes: int = ENDPOINT_SLICE_MAX_BYTES,
) -> str:
    """Render ONE endpoint as a structured JSON slice capped at
    ``max_bytes`` (default 4096).

    Fields: route, method, status_code, title, tech fingerprint, parameters,
    auth markers, asset class / CDN flag, and cleaned high-signal snippets.
    Minified noise is stripped; the cap is deterministic (head preserved +
    truncation marker)."""
    row = dict(endpoint or {})
    route = str(row.get("route") or row.get("url") or row.get("endpoint") or "")
    method = str(row.get("method") or "GET")
    params = [str(p) for p in (row.get("parameters") or [])][:12]
    tech = [str(t) for t in (row.get("tech") or [])][:8]
    snippet_lines = [ln for ln in str(row.get("snippet") or "").splitlines()
                     if _clean_line(ln)][:10]
    slice_obj = {
        "route": route[:300],
        "method": method,
        "status_code": row.get("status_code"),
        "title": str(row.get("title") or "")[:120],
        "tech": tech,
        "parameters": params,
        "auth": str(row.get("auth") or "")[:80],
        "asset_class": row.get("asset_class"),
        "cdn_provider": row.get("cdn_provider"),
        "snippets": [ln.strip()[:200] for ln in snippet_lines],
        "schema_version": "1.0",
    }
    text = json.dumps(slice_obj, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) > max_bytes:
        # First shrink snippets, then hard-cap.
        slice_obj["snippets"] = slice_obj["snippets"][:3]
        slice_obj["parameters"] = slice_obj["parameters"][:6]
        text = json.dumps(slice_obj, ensure_ascii=False, separators=(",", ":"))
        data = text.encode("utf-8", errors="replace")
        if len(data) > max_bytes:
            marker = b'...[truncated]'
            data = data[:max_bytes - len(marker)] + marker
            text = data.decode("utf-8", errors="ignore")
    return text


def prioritized_endpoints(truth: dict[str, Any] | None,
                          limit: int = 40) -> list[dict]:
    """Prioritized endpoint list from a fused ``recon_truth.json`` dict.

    Priority: parameterized routes > auth-ish routes > API/GraphQL routes >
    non-CDN origin hosts > plain URLs. Every row carries the fields the
    ephemeral worker needs. Returns at most ``limit`` rows."""
    if not truth or not isinstance(truth, dict):
        return []
    endpoints: list[dict] = []
    for row in truth.get("urls") or []:
        url = str(row.get("url") or "")
        if not url:
            continue
        endpoints.append({"route": url, "method": "GET",
                          "discovered_by": row.get("discovered_by") or []})
    for row in truth.get("js_endpoints") or []:
        ep = str(row.get("endpoint") or "")
        if ep:
            endpoints.append({"route": ep, "method": "GET", "js": True})
    # Enrich with host-level truth (status/tech/asset class) where possible.
    host_index: dict[str, dict] = {}
    for host in truth.get("hosts") or []:
        h = str(host.get("host") or "").lower()
        if h:
            host_index[h] = host
    def _score(ep: dict) -> int:
        route = str(ep.get("route") or "").lower()
        s = 0
        if "=" in route or "?" in route:
            s += 5
        if any(k in route for k in ("auth", "login", "jwt", "token", "session")):
            s += 4
        if any(k in route for k in ("api", "graphql", "gql", "/v1", "/v2", "/v3")):
            s += 3
        host = route.split("/")[0].split(":")[0]
        hinfo = host_index.get(host) or {}
        if hinfo.get("asset_class") == "FIRST_PARTY_ORIGIN":
            s += 2
        if hinfo.get("status_code") in (200, 401, 403):
            s += 1
        if ep.get("js"):
            s += 1
        return s
    endpoints.sort(key=_score, reverse=True)
    out = []
    for ep in endpoints[:limit]:
        host = str(ep.get("route") or "").split("/")[0].split(":")[0].lower()
        hinfo = host_index.get(host) or {}
        ep.setdefault("status_code", hinfo.get("status_code"))
        ep.setdefault("title", hinfo.get("title"))
        ep.setdefault("tech", hinfo.get("tech") or [])
        ep.setdefault("asset_class", hinfo.get("asset_class"))
        ep.setdefault("cdn_provider", hinfo.get("cdn_provider"))
        out.append(ep)
    return out
