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
from urllib.parse import urlsplit, unquote

# Byte budgets (hard caps — the ephemeral-worker contract).
SKILL_SLICE_MAX_BYTES = 2048
ENDPOINT_SLICE_MAX_BYTES = 4096

# Minified/static noise: lines like this carry zero hunting signal.
_NOISE_LINE_RE = re.compile(
    r"(function\(|=>|\{[\w$]+:[\w$!,.;:()\[\]\"']{20,}|;\s*$|webpack|sourceMappingURL)",
    re.IGNORECASE,
)

# ── Worker-sweep URL hygiene (live ephemeral-worker fix) ─────────────────────
# katana / js-crawl over SPA targets capture JS template EXPRESSIONS that the
# running app resolved into request paths — `{{href}}` became
# /%7B%7Bhref%7D%7D/socket.io/main.js, `+_(i[8])+` became /%60+_%28i%5B8%5D%29
# +... and escaped backslashes produced /%5C/assets/... — plus non-interactive
# static bundles (styles.css, chunk-<hash>.js, logos). Fanning ephemeral
# workers out on these burned every worker slot on non-endpoint paths
# ([js-crawl] status=ok pages=0 endpoints=1 repeated 20+ times). The sanitizer
# below drops them BEFORE worker fan-out (prioritized_endpoints is the single
# dispatch point); the raw corpus stays untouched on disk for jsmax /
# run_js_analysis mining.
#
# Live VPS testing surfaced four MORE universal crawler-noise classes that
# no framework-name allowlist can cover (any SPA, any host:port):
#   4. static client-side SCRIPT files of any name (.js/.mjs/.cjs/.ts/.tsx/
#      .jsx — /Zone.js, /about.component-IIQZi-j4.js, /application/scripts.js)
#      — mined offline by the JS analyzers, never interactive endpoints,
#      while .map source maps stay fanned out (source-leak signal);
#   5. recursive relative-path crawler loops (/.well-known/csaf/3000/
#      .well-known/csaf/..., /assets/i18n/assets/public/assets/public/...)
#      from resolving relative <script>/<link> paths against nested routes;
#   6. minified-JS member-access tokens used as paths (/a.number/t.do);
#   7. IANA MIME-type strings scraped from JS strings as paths
#      (/application/vnd.ms-word.do, /text/plain, /multipart/form-data,
#      /image/png, ...).
#
# 1. Template-expression artifacts: encoded/ literal {{ }} braces, encoded
#    backticks (` %60), encoded backslashes (%5C) and ${...} interpolations.
_TEMPLATE_EXPR_RE = re.compile(
    r"%7b|%7d|\{\{|\}\}|%60|`|%5c|\$\{", re.IGNORECASE)
# 2. Non-interactive static assets (never an endpoint a worker can hunt).
#    NOTE: .map is deliberately NOT here — source maps are a source-leak
#    signal (hunt-source-leak) and are still fanned out.
_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|bmp|webp|tiff?|svg|ico|woff2?|ttf|otf|eot"
    r"|mp[34]|webm|wav|ogg|flv|mov|avi)(?:$|[?#])",
    re.IGNORECASE)
# 3. Framework bundle files: chunk-<hash>.js, main/runtime/polyfills/vendor/
#    styles [.-<hash>].js, *.chunk.js — static code, not hunt targets.
_FRAMEWORK_BUNDLE_RE = re.compile(
    r"(?:^|/)(?:[\w.@~-]+-)?"
    r"(?:chunk|main|runtime|polyfills?|vendor|common|styles|bootstrap|lazy)"
    r"(?:[-.~][\w.~-]+)?\.(?:js|mjs)$",
    re.IGNORECASE)
# 4. Static client-side SCRIPT files of ANY name (universal, not just the
#    framework-bundle names above): /Zone.js, /about.component-IIqZi-j4.js,
#    /application/scripts.js, /inline.mjs, /util.cjs, /app.ts(x), /x.jsx.
#    Client-side JS/TS is already mined offline by secrets_hunter.sh and the
#    JS analyzers — it is never an interactive HTTP endpoint for a worker to
#    hunt. Deliberately NOT matching .map: source maps are a source-leak
#    signal (hunt-source-leak) and stay fanned out. Anchored on the final
#    extension, so main.js.map survives while bundle.js does not.
_SCRIPT_EXT_RE = re.compile(r"\.(?:mjs|cjs|tsx|jsx|js|ts)$", re.IGNORECASE)

# 5. Recursive crawler path loops: a headless crawler resolving relative
#    <script>/<link> paths against NESTED SPA routes emits paths that repeat
#    a block of segments — /.well-known/csaf/3000/.well-known/csaf/... or
#    /assets/i18n/assets/public/assets/public/.... Two universal detectors:
#      (a) any single segment appearing >= 3 times,
#      (b) any adjacent segment PAIR appearing twice (a repeated contiguous
#          block of any length always repeats at least one pair).
# 6. Minified-JS member-access token artifacts: single-letter receiver
#    dotted tokens scraped out of bundles ("a.number", "t.do") — never a
#    real route. Segments carrying a real file extension (x.json, robots.txt
#    style) stay exempt so legit file-ish paths keep working.
_JS_MEMBER_TOKEN_RE = re.compile(r"^[a-z]\.[a-z]{1,12}$")
_JS_TOKEN_FILE_EXTS = frozenset({
    "js", "mjs", "cjs", "ts", "tsx", "jsx", "map", "json", "xml", "txt",
    "html", "htm", "php", "pdf", "css", "png", "jpg", "jpeg", "svg", "ico",
    "csv", "md", "yaml", "yml", "env", "conf", "cfg", "ini", "log", "sql",
    "bak", "zip", "gz", "tar", "wasm", "webmanifest"})

# 7. IANA MIME-type path artifacts scraped out of minified JS strings:
#    /application/vnd.ms-word.do, /text/plain, /multipart/form-data,
#    /image/png, ... — a MIME top-level type segment directly followed by a
#    subtype-ish segment. Strictly PAIR-based (top-level + subtype), so real
#    routes like /api/image/upload, /application/settings or /rest/text/search
#    stay huntable while genuine MIME strings never do.
_MIME_TOP_LEVEL = frozenset({
    "application", "text", "multipart", "image", "audio", "video", "font",
    "message", "model", "example"})
_MIME_VENDOR_PREFIXES = ("vnd.", "prs.", "x-")
_MIME_KNOWN_SUBTYPES: dict[str, frozenset] = {
    "application": frozenset({
        "json", "xml", "pdf", "octet-stream", "xhtml+xml", "atom+xml",
        "rss+xml", "soap+xml", "zip", "gzip", "x-tar", "x-gzip", "msword",
        "rtf", "x-www-form-urlencoded", "javascript", "ecmascript",
        "graphql", "ld+json", "geo+json", "hal+json", "problem+json",
        "wasm", "x-shockwave-flash", "x-httpd-php", "pkcs7-signature",
        "pgp-encrypted", "pgp-signature"}),
    "text": frozenset({
        "plain", "html", "css", "javascript", "ecmascript", "xml", "csv",
        "calendar", "markdown", "richtext", "tab-separated-values",
        "event-stream"}),
    "multipart": frozenset({
        "form-data", "byteranges", "mixed", "related", "alternative",
        "encrypted", "signed"}),
    "image": frozenset({
        "png", "jpeg", "jpg", "gif", "bmp", "webp", "tiff", "svg+xml",
        "avif", "heic", "heif", "apng", "x-icon", "vnd.microsoft.icon",
        "emf", "wmf"}),
    "audio": frozenset({
        "mpeg", "ogg", "wav", "webm", "aac", "flac", "mp4", "x-wav",
        "vnd.wave"}),
    "video": frozenset({
        "mp4", "mpeg", "webm", "ogg", "quicktime", "x-msvideo", "x-flv",
        "h264"}),
    "font": frozenset({
        "woff", "woff2", "ttf", "otf", "sfnt", "collection",
        "vnd.ms-fontobject"}),
    "message": frozenset({"rfc822", "http", "global", "news"}),
    "model": frozenset({"gltf-binary", "obj", "mesh", "step", "stl",
                        "vnd.collada+xml"}),
    "example": frozenset({"json", "xml"}),
}


def _path_segments(path: str) -> list[str]:
    """URL path split into decoded, lowercased non-empty segments."""
    return [seg for seg in (unquote(str(path or "")).lower().split("/"))
            if seg]


def _is_recursive_path_loop(path: str) -> bool:
    """True for crawler loop paths: a segment block repeats (see #5 above)."""
    segs = _path_segments(path)
    if len(segs) < 2:
        return False
    from collections import Counter
    seg_counts = Counter(segs)
    if seg_counts.most_common(1)[0][1] >= 3:  # (a) same segment >= 3 times
        return True
    pair_counts = Counter(zip(segs, segs[1:]))
    return pair_counts.most_common(1)[0][1] >= 2  # (b) repeated adjacent pair


def _is_mime_type_artifact(path: str) -> bool:
    """True for IANA MIME-type strings that ended up as URL paths (#7)."""
    segs = _path_segments(path)
    for top, sub in zip(segs, segs[1:]):
        if top not in _MIME_TOP_LEVEL:
            continue
        if sub.startswith(_MIME_VENDOR_PREFIXES):
            return True
        if sub in _MIME_KNOWN_SUBTYPES.get(top, frozenset()):
            return True
    return False


def _is_js_member_token_path(path: str) -> bool:
    """True for minified-JS member-access tokens used as paths (#6):
    single-letter receiver dotted tokens like a.number / t.do that a scraper
    lifted out of a bundle — never a real route."""
    for seg in _path_segments(path):
        if not _JS_MEMBER_TOKEN_RE.match(seg):
            continue
        ext = seg.split(".", 1)[1]
        if ext not in _JS_TOKEN_FILE_EXTS:
            return True
    return False


def is_worker_noise_url(url: str) -> bool:
    """True when a captured URL is template-literal junk, a non-interactive
    static asset, a crawler path loop, a MIME-type artifact or a JS-token
    artifact — never dispatched to ephemeral workers.

    Checks run against the PATH component only: a real endpoint such as
    /redirect?to=/x.png (open-redirect candidate) or /search?q={{7*7}}
    (SSTI probe candidate) must survive even though its QUERY string ends
    with an asset extension or contains template braces."""
    u = str(url or "").strip()
    if not u:
        return True
    if "://" in u:
        try:
            path = urlsplit(u).path or "/"
        except ValueError:
            path = u.split("?", 1)[0].split("#", 1)[0]
    else:
        path = u.split("?", 1)[0].split("#", 1)[0]
    if not path:
        return True
    if _TEMPLATE_EXPR_RE.search(path):
        return True
    if _STATIC_ASSET_EXT_RE.search(path):
        return True
    if _SCRIPT_EXT_RE.search(path.rstrip("/") or path):
        return True
    if _is_recursive_path_loop(path):
        return True
    if _is_mime_type_artifact(path):
        return True
    if _is_js_member_token_path(path):
        return True
    return bool(_FRAMEWORK_BUNDLE_RE.search(path))


def _fanout_origin(truth: dict[str, Any] | None) -> str:
    """Most common URL origin among the fused rows (lowercased netloc).

    Bare-path rows (js extraction writes routes like ``/rest/user/whoami``)
    are deduplicated against this origin so ``/rest/x`` and
    ``https://host:port/rest/x`` collapse onto one worker endpoint. Falls
    back to the first first-party origin host, then to "" (no cross-form
    merge — keys stay path-only)."""
    from collections import Counter
    c: Counter = Counter()
    for row in (truth or {}).get("urls") or []:
        u = str(row.get("url") or "")
        if "://" in u:
            try:
                c[urlsplit(u).netloc.lower()] += 1
            except ValueError:
                pass
    if c:
        return c.most_common(1)[0][0]
    for h in (truth or {}).get("hosts") or []:
        if h.get("asset_class") == "FIRST_PARTY_ORIGIN":
            return str(h.get("host") or "").lower()
    return ""


def _dedupe_key(route: str, origin: str = "") -> str:
    """Normalized endpoint-path identity for worker fan-out dedupe.

    origin+path (lowercased, query/fragment dropped, trailing / collapsed)
    — /rest/products/search, /rest/products/search?q=x and
    https://host:port/rest/products/search are ONE endpoint for a worker;
    duplicate chunk-<hash>.js bundles collapse the same way. Bare-path rows
    are keyed against ``origin`` (the run's dominant origin) so relative and
    absolute rows of the same route merge; a row that carries its own host
    always keys on that host (cross-host paths never merge)."""
    s = str(route or "").strip().lower()
    if not s:
        return ""
    if "://" in s or s.startswith("//"):
        try:
            sp = urlsplit(s if "://" in s else f"http:{s}")
            host, path = sp.netloc.lower(), sp.path or "/"
        except ValueError:
            host, path = "", s.split("?", 1)[0].split("#", 1)[0]
    else:
        host, path = "", s.split("?", 1)[0].split("#", 1)[0]
    path = path.rstrip("/") or "/"
    if not host and origin:
        host = origin
    return f"{host}{path}"


def _row_richness(ep: dict) -> int:
    """Rank parallel rows sharing one normalized path — richer rows win."""
    s = 0
    if ep.get("api_spec"):
        s += 8
    if str(ep.get("method") or "GET").upper() not in ("GET", ""):
        s += 4
    if ep.get("parameters") or ep.get("path_params"):
        s += 2
    if ep.get("has_body") or ep.get("auth_required"):
        s += 1
    return s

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
        " ".join(str(p) for p in (row.get("path_params") or [])),
        str(row.get("auth") or ""),
        str(row.get("summary") or ""),
    ]
    return " ".join(parts).lower()


def _route_host(route: str) -> str:
    """Host part of an endpoint route — full URL rows (http://host:port/x)
    need a real netloc parse; bare path rows fall back to the old split."""
    route = str(route or "")
    if "://" in route:
        try:
            return urlsplit(route).netloc.lower()
        except ValueError:
            return ""
    return route.split("/")[0].split(":")[0].lower()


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
    truncation marker). OpenAPI-ingested rows additionally carry
    path_params / has_body / auth_required / summary."""
    row = dict(endpoint or {})
    route = str(row.get("route") or row.get("url") or row.get("endpoint") or "")
    method = str(row.get("method") or "GET")
    params = [str(p) for p in (row.get("parameters") or [])][:12]
    path_params = [str(p) for p in (row.get("path_params") or [])][:8]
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
        "path_params": path_params,
        "has_body": bool(row.get("has_body")),
        "auth_required": bool(row.get("auth_required")),
        "summary": str(row.get("summary") or "")[:160],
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
    non-CDN origin hosts > plain URLs. Structured OpenAPI/Swagger rows
    (truth["api_endpoints"], feat/openapi-surface-ingestion) rank FIRST:
    mutating POST/PUT/DELETE/PATCH operations, ``{id}``-style IDOR
    candidates and auth/admin/file/exec routes are exactly what an
    ephemeral worker should probe before blindly hitting ``/``. Every row
    carries the fields the ephemeral worker needs. Returns at most
    ``limit`` rows.

    Worker-sweep URL hygiene: template-expression artifacts (%7B%7B…,
    %60…, %5C/…), non-interactive static assets (.css/.png/.svg/.woff*/.ico),
    static client-side scripts of ANY name (.js/.mjs/.cjs/.ts/.tsx/.jsx —
    mined offline instead; .map source maps stay), recursive crawler path
    loops (/.well-known/csaf/…/.well-known/csaf/…-style repeated segment
    blocks), minified-JS member-access tokens (/a.number/t.do) and IANA
    MIME-type path artifacts (/application/vnd.…, /text/plain, …) are
    dropped, and the remaining rows are deduplicated on their normalized
    endpoint path BEFORE fan-out — a katana crawl over an Angular SPA used to
    burn every worker slot on /%7B%7Bhref%7D%7D/socket.io/main.js-style
    non-endpoints."""
    if not truth or not isinstance(truth, dict):
        return []
    endpoints: list[dict] = []
    for row in truth.get("urls") or []:
        url = str(row.get("url") or "")
        if not url or is_worker_noise_url(url):
            continue
        endpoints.append({"route": url, "method": "GET",
                          "discovered_by": row.get("discovered_by") or []})
    for row in truth.get("js_endpoints") or []:
        ep = str(row.get("endpoint") or "")
        if ep and not is_worker_noise_url(ep):
            endpoints.append({"route": ep, "method": "GET", "js": True,
                              "discovered_by": row.get("discovered_by") or []})
    for row in truth.get("api_endpoints") or []:
        url = str(row.get("url") or "")
        if not url or is_worker_noise_url(url):
            continue
        endpoints.append({
            "route": url,
            "method": str(row.get("method") or "GET").upper(),
            "parameters": [str(p) for p in (row.get("query_params") or [])],
            "path_params": [str(p) for p in (row.get("path_params") or [])],
            "has_body": bool(row.get("has_body")),
            "auth_required": bool(row.get("auth_required")),
            "summary": str(row.get("summary") or "")[:200],
            "api_spec": True,
            "discovered_by": ["urls/openapi_endpoints.json"],
        })
    # Deduplicate normalized endpoint paths BEFORE scoring/fan-out. Parallel
    # rows (plain URL vs js-extracted vs OpenAPI) collapse onto the richer
    # row, so a structured api_spec row wins over its plain-URL twin.
    origin = _fanout_origin(truth)
    dedup: dict[str, dict] = {}
    for ep in endpoints:
        key = _dedupe_key(ep.get("route") or "", origin)
        if not key:
            continue
        cur = dedup.get(key)
        if cur is None:
            dedup[key] = ep
        elif _row_richness(ep) > _row_richness(cur):
            # Keep the original discovery provenance alongside the richer row.
            merged_by = set(cur.get("discovered_by") or []) | \
                set(ep.get("discovered_by") or [])
            ep = dict(ep)
            ep["discovered_by"] = sorted(merged_by)
            dedup[key] = ep
        else:
            cur["discovered_by"] = sorted(
                set(cur.get("discovered_by") or [])
                | set(ep.get("discovered_by") or []))
    endpoints = list(dedup.values())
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
        if any(k in route for k in ("api", "graphql", "gql", "/v1", "/v2",
                                    "/v3", "/rest/")):
            s += 3
        # OpenAPI/Swagger structured rows (feat/openapi-surface-ingestion):
        # mutating operations, {id}-style IDOR candidates and auth / admin /
        # file / exec markers are the high-value routes a worker must hit
        # before wasting turns on the 404-stub root.
        if ep.get("api_spec"):
            s += 6
        if str(ep.get("method") or "").upper() in ("POST", "PUT",
                                                   "DELETE", "PATCH"):
            s += 5
        if ep.get("path_params") or "{" in route:
            s += 4
        if ep.get("auth_required"):
            s += 3
        if ep.get("has_body"):
            s += 2
        if any(k in route for k in ("admin", "exec", "upload", "file",
                                    "internal", "debug")):
            s += 3
        host = _route_host(ep.get("route") or "")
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
        hinfo = host_index.get(_route_host(ep.get("route") or "")) or {}
        ep.setdefault("status_code", hinfo.get("status_code"))
        ep.setdefault("title", hinfo.get("title"))
        ep.setdefault("tech", hinfo.get("tech") or [])
        ep.setdefault("asset_class", hinfo.get("asset_class"))
        ep.setdefault("cdn_provider", hinfo.get("cdn_provider"))
        out.append(ep)
    return out
