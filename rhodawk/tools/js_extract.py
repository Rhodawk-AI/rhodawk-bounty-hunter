#!/usr/bin/env python3
"""js_extract.py — universal JS endpoint + secret extractor for recon Phase 5.

The Phase 5 extraction used to be a line-oriented ``sed`` over
``curl -s`` output. On modern minified SPA bundles (Vite / Webpack / Rolldown
/ esbuild / Angular / React / Vue) that fails four universal ways:

  1. Minified bundles are huge SINGLE-line files; ``sed`` is line-oriented
     with a greedy ``.*`` — at most 1 match per line survives (hundreds of
     API routes on the same line were silently discarded), and multi-MB
     lines stall or break the whole pipeline step.
  2. ``curl -s`` sent no ``Accept-Encoding`` and never verified Content-Type
     or the body, so the SPA catch-all ``index.html`` served for unknown JS
     paths polluted parsing, and every JS file was downloaded TWICE (once
     for endpoints, once for secrets).
  3. The regex demanded 2+ slashes, missing template literals and relative
     API strings (``'/api/v1/users'``, ``"/rest/products/search"``,
     ``"/graphql"``, ``/api/items/${id}``).
  4. Extracted strings were never passed through the universal noise filter,
     so static assets, MIME-type artifacts, JS member tokens and crawler
     loops landed in ``js/endpoints.txt``.

This helper fixes all four, target-agnostically (any SPA, any host:port):

  * fetches each unique bundle EXACTLY ONCE (``--compressed`` / gzip +
    deflate, hard byte cap, bounded timeout, ``RHODAWK_AUTH_ARGS`` honored);
  * skips SPA catch-all HTML fallback pages (Content-Type or body sniff);
  * runs ``re.findall`` over the FULL text — identical behavior on
    single-line minified and formatted multi-line bundles — capturing
    route-shaped strings inside single quotes, double quotes and template
    literals, with ``${...}`` interpolations cleanly normalized to
    ``{param}`` (or the path prefix);
  * filters every candidate through the universal
    ``skills_loader.is_worker_noise_url()`` rules (static assets, script
    files, MIME-type artifacts, JS member tokens, crawler path loops,
    framework bundles) while keeping real routes (``/api/...``, ``/rest/``,
    ``/graphql``, ``/v1/...``, ``/auth/...``, ``/admin/...``, ...);
  * runs the existing potential-secrets regex over the SAME in-memory body
    so each JS file is fetched exactly once.

The candidate list itself is sanitized BEFORE any fetch (live VPS finding:
crawler artifacts can occupy hundreds of entries of ``urls/js_files.txt``
and starve the real bundles):

  * template-expression junk paths (percent-encoded ``%7B``/``%7D``/``%60``/
    ``%5C`` or literal ``{{ }}``/``${...}``) and recursive crawler path
    loops (``skills_loader._is_recursive_path_loop``) are dropped
    universally — never fetched;
  * the remaining bundles are sorted by PATH DEPTH ascending (shallow
    root/asset bundles like ``/main.js``, ``/chunk-*.js``, ``/assets/app.js``
    first), then alphabetically — deep nested crawler artifacts can no
    longer beat real bundles on string order;
  * ``--limit`` counts SUCCESSFULLY PARSED bundles (default 50), so HTML
    fallback answers never consume the budget, and ``--max-fetches``
    (default 150) bounds total attempts as a safety cap.

Outputs (consumed by recon_fusion.py -> recon_truth.json ``js_endpoints``):
  <endpoints-out>   deduplicated, sorted route list (one per line)
  <secrets-out>     deduplicated, sorted secret-candidate matches

stdlib + curl only — no third-party imports at runtime.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

# ── Universal noise filter (same rules the ephemeral workers enforce) ────────
# skills_loader lives in the parent package; degrade gracefully to built-in
# local equivalents when the package layout is unusual (standalone script
# copy, odd wheel layout) so extraction never hard-fails.
try:
    _TOOLS_DIR = Path(__file__).resolve().parent
    _PKG_DIR = str(_TOOLS_DIR.parent)
    if _PKG_DIR not in sys.path:
        sys.path.insert(0, _PKG_DIR)
    from skills_loader import (  # type: ignore
        _TEMPLATE_EXPR_RE as _SL_TEMPLATE_EXPR_RE,
        _is_recursive_path_loop as _SL_RECURSIVE_PATH_LOOP,
        is_worker_noise_url,  # type: ignore  # noqa: F401
    )
except Exception:  # noqa: BLE001 - best-effort import, never fatal
    _SL_TEMPLATE_EXPR_RE = None
    _SL_RECURSIVE_PATH_LOOP = None
    is_worker_noise_url = None  # type: ignore[assignment]

# ── Route-string capture ─────────────────────────────────────────────────────
# Quoted strings anywhere in the text (single-line minified bundles included):
# double-quoted, single-quoted and template literals. Backslashes and newlines
# are excluded from the capture — a route string never contains either, and
# escaped sequences (\/ is unescaped separately below) would corrupt matching.
_ROUTE_STRING_RE = re.compile(
    r'"([^"\\\n]{2,300})"'
    r"|'([^'\\\n]{2,300})'"
    r"|`([^`\\\n]{2,300})`"
)

# ``${...}`` template interpolations are normalized to the literal placeholder
# ``{param}`` (single braces — deliberately NOT matching the template-
# expression noise class in skills_loader, so /api/items/{param} survives
# while raw {{...}} crawler junk still dies).
_TEMPLATE_INTERP_RE = re.compile(r"\$\{[^}]{0,120}\}")

# Absolute-URL schemes that can never be a same-origin route.
_NON_ROUTE_PREFIXES = ("javascript:", "data:", "mailto:", "tel:", "about:",
                       "blob:", "filesystem:", "#")

# Placeholder produced by interpolation stripping.
_PARAM = "{param}"


def strip_template_interpolations(s: str) -> str:
    """``${...}`` -> ``{param}`` (path-prefix form collapses below)."""
    return _TEMPLATE_INTERP_RE.sub(_PARAM, str(s or ""))


def _same_origin_path(candidate: str, base_host: str | None) -> str | None:
    """Absolute (or protocol-relative) URL -> same-origin path+query only.

    Third-party namespaces (http://www.w3.org/2000/svg, CDN hosts) are NOT
    this target's routes — cross-host strings are dropped universally."""
    try:
        sp = urlsplit(candidate if "://" in candidate else f"http:{candidate}")
    except ValueError:
        return None
    host = (sp.hostname or "").lower()
    if not host:
        return None
    if not base_host or host != base_host.lower():
        return None
    path = sp.path or ""
    if not path:
        return None
    return path + (f"?{sp.query}" if sp.query else "")


def _candidate_to_route(raw: str, base_host: str | None) -> str | None:
    """One captured string -> a huntable route, or None when it is noise.

    Order matters: interpolations are stripped BEFORE the universal noise
    check so ``/api/items/{param}`` survives while raw ``{{...}}`` /
    ``${...}`` crawler artifacts still die on the template-expression rule."""
    s = strip_template_interpolations(raw).strip()
    if not s or len(s) > 300:
        return None
    if any(ord(c) < 32 for c in s):
        return None
    lower = s.lower()
    if lower.startswith(_NON_ROUTE_PREFIXES):
        return None
    if "://" in s or s.startswith("//"):
        s = _same_origin_path(s, base_host) or ""
        if not s:
            return None
    # Interpolation at the START of a composed route: `${base}/api/x` ->
    # `{param}/api/x` -> `/api/x` (the "path prefix" form).
    if s.startswith(_PARAM):
        s = s[len(_PARAM):]
    if not s.startswith("/") or len(s) < 2:
        return None
    # Every path segment must carry at least one alphanumeric character —
    # drops /-- / . / // style artifacts the regex classes cannot see.
    segs = [seg for seg in s.split("?", 1)[0].split("/") if seg]
    if not segs:
        return None
    if not any(re.search(r"[a-z0-9]", seg, re.IGNORECASE) for seg in segs):
        return None
    if is_worker_noise_url is not None and is_worker_noise_url(s):
        return None
    return s


def extract_routes_from_text(text: str, base_host: str | None = None) -> list[str]:
    """All route-shaped strings in a JS bundle (deduplicated, sorted).

    Works identically on minified single-line and formatted multi-line
    bundles — the regex runs over the FULL text, not line-by-line."""
    # JSON-in-JS escaped slashes: "\/api\/v1\/users" -> /api/v1/users.
    text = str(text or "").replace("\\/", "/")
    routes: set[str] = set()
    for m in _ROUTE_STRING_RE.finditer(text):
        raw = next((g for g in m.groups() if g is not None), None)
        if raw is None:
            continue
        route = _candidate_to_route(raw, base_host)
        if route:
            routes.add(route)
    return sorted(routes)


# ── Potential-secret scan (same pattern as the legacy Phase 5 grep) ──────────
_SECRET_RE = re.compile(
    r'(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|'
    r'client[_-]?secret|password|secret[_-]?key)["\s]*[:=]["\s]*'
    r'[a-zA-Z0-9_\-]{8,}',
    re.IGNORECASE)


def extract_secrets_from_text(text: str) -> list[str]:
    """Potential embedded-secret candidates (deduplicated, sorted)."""
    return sorted({m.group(0) for m in _SECRET_RE.finditer(str(text or ""))})


# ── Fetch once (compressed, byte-capped, HTML fallback aware) ────────────────
def looks_like_html(content_type: str, body_head: bytes) -> bool:
    """SPA catch-all detection: the server answering an unknown .js path with
    the index.html shell must never be parsed as JavaScript."""
    ct = str(content_type or "").lower()
    if "text/html" in ct or "application/xhtml" in ct:
        return True
    head = bytes(body_head or b"").lstrip()[:2048].lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def fetch_bundle(url: str, auth_args: list[str] | None = None,
                 timeout: float = 10.0,
                 max_bytes: int = 5 * 1024 * 1024) -> str | None:
    """Fetch ONE JS bundle: headers + decompressed body in a single request,
    streamed with a hard byte cap (a multi-MB single-line bundle must never
    blow memory or the phase budget). Returns decoded text, or None for
    HTML fallbacks / transport failures."""
    cmd = ["curl", "-s", "--compressed", "-D", "-",
           "--max-time", str(max(1, int(timeout))),
           *(auth_args or []), url]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
    except OSError:
        return None
    chunks: list[bytes] = []
    total = 0
    hard_cap = max_bytes + 65536  # headroom for the header block
    try:
        while total <= hard_cap:
            chunk = proc.stdout.read(65536) if proc.stdout else None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
    data = b"".join(chunks)
    # Exact cap: the streaming loop can overshoot by one chunk; trim so the
    # decoded text is ALWAYS bounded by max_bytes (+ header headroom).
    data = data[:max_bytes + 65536]
    header_block = b""
    body = data
    for sep in (b"\r\n\r\n", b"\n\n"):
        idx = data.find(sep)
        if idx != -1:
            header_block, body = data[:idx], data[idx + len(sep):]
            break
    ct = ""
    m = re.search(rb"(?im)^content-type:\s*([^\r\n]+)", header_block)
    if m:
        ct = m.group(1).decode("latin-1", "replace")
    if looks_like_html(ct, body[:2048]):
        return None
    return body.decode("utf-8", "replace")


# ── CLI ──────────────────────────────────────────────────────────────────────
def _load_auth_args(path: str) -> list[str]:
    """NUL-separated curl args handed over by recon_engine.sh (a bash array
    cannot cross the process boundary as one string without quoting bugs)."""
    p = Path(path) if path else None
    if not p or not p.is_file():
        return []
    return [a.decode("utf-8", "replace")
            for a in p.read_bytes().split(b"\0") if a]


def dedupe_urls(urls: list[str]) -> list[str]:
    """Unique bundles, one fetch per (host, path) — cache-buster query
    strings on the same bundle collapse."""
    seen: set[tuple[str, str]] = set()
    out: list[str] = []
    for u in urls:
        u = str(u or "").strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        try:
            sp = urlsplit(u)
            key = ((sp.hostname or "").lower(), sp.path or "/")
        except ValueError:
            continue
        if key in seen:
            continue
        seen.add(key)
        out.append(u)
    return out


# ── Candidate-bundle sanitization (BEFORE any fetch) ─────────────────────────
# Live VPS finding: the crawler that produced urls/js_files.txt can emit
# hundreds of artifact "bundle" URLs — nested SPA routes with percent-encoded
# template expressions (%7B/%7D/%60/%5C) or literal {{ }} / ${...} junk, and
# recursive relative-path loops (/a/b/a/b/...). Alphabetically (or in crawl
# order) these artifacts can sit ahead of every real bundle; fetching them
# burns the whole phase budget on HTML fallbacks. Universal drop rules, no
# target-specific names.
_FALLBACK_TEMPLATE_JUNK_RE = re.compile(
    r"%7b|%7d|\{\{|\}\}|%60|`|%5c|\$\{", re.IGNORECASE)


def _fallback_recursive_path_loop(path: str) -> bool:
    """Local copy of skills_loader._is_recursive_path_loop (standalone mode).

    (a) any single segment appearing >= 3 times,
    (b) any adjacent segment pair appearing twice — a repeated contiguous
        block of any length always repeats at least one pair."""
    segs = [seg for seg in unquote(str(path or "")).lower().split("/")
            if seg]
    if len(segs) < 2:
        return False
    from collections import Counter
    seg_counts = Counter(segs)
    if seg_counts.most_common(1)[0][1] >= 3:
        return True
    pair_counts = Counter(zip(segs, segs[1:]))
    return pair_counts.most_common(1)[0][1] >= 2


def _url_path(url: str) -> str:
    try:
        return urlsplit(str(url or "").strip()).path or "/"
    except ValueError:
        return "/"


def _template_junk_re() -> "re.Pattern[str]":
    # Prefer the canonical skills_loader pattern; identical rules either way.
    return _SL_TEMPLATE_EXPR_RE if _SL_TEMPLATE_EXPR_RE is not None \
        else _FALLBACK_TEMPLATE_JUNK_RE


def _recursive_path_loop(path: str) -> bool:
    return (_SL_RECURSIVE_PATH_LOOP if _SL_RECURSIVE_PATH_LOOP is not None
            else _fallback_recursive_path_loop)(path)


def is_junk_bundle_url(url: str) -> bool:
    """True when a candidate JS URL can never be a real bundle: its PATH
    carries template-expression junk (percent-encoded ``%7B``/``%7D``/
    ``%60``/``%5C`` or literal ``{{ }}``/``${...}`` — checked raw AND
    percent-decoded) or repeats segment blocks (crawler path loop), or the
    URL has no path at all. Path-only on purpose: a query string is not
    part of the bundle identity."""
    path = _url_path(url)
    if path in ("", "/"):  # a bare origin is never a bundle URL
        return True
    junk = _template_junk_re()
    if junk.search(path):
        return True
    decoded = unquote(path)
    if decoded != path and junk.search(decoded):
        return True
    return _recursive_path_loop(path)


def prioritize_bundle_urls(urls: list[str]) -> list[str]:
    """Sanitized, shallowest-first candidate list.

    Order: PATH DEPTH ascending (root/asset bundles like ``/main.js``,
    ``/chunk-*.js``, ``/assets/app.js`` always precede deep nested crawler
    artifacts), then alphabetical as tie-break. Junk URLs (template-
    expression paths, recursive loops) are dropped before sorting — they
    are never fetched at all."""
    candidates = [u for u in urls if not is_junk_bundle_url(u)]
    return sorted(candidates,
                  key=lambda u: (len([s for s in _url_path(u).split("/")
                                      if s]), u))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Universal JS endpoint + secret extractor (Phase 5)")
    ap.add_argument("--list", required=True,
                    help="file with JS URLs (one per line)")
    ap.add_argument("--endpoints-out", required=True)
    ap.add_argument("--secrets-out", required=True)
    ap.add_argument("--auth-file", default="",
                    help="NUL-separated extra curl args (RHODAWK_AUTH_ARGS)")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max-bytes", type=int, default=5 * 1024 * 1024)
    ap.add_argument("--limit", type=int, default=50,
                    help="max SUCCESSFULLY PARSED JS bundles (HTML fallback "
                         "answers never consume this budget)")
    ap.add_argument("--max-fetches", type=int, default=150,
                    help="hard safety cap on total fetch attempts")
    args = ap.parse_args(argv)

    auth_args = _load_auth_args(args.auth_file)
    list_path = Path(args.list)
    raw_urls = (list_path.read_text(encoding="utf-8", errors="replace")
                .splitlines() if list_path.is_file() else [])
    urls = prioritize_bundle_urls(dedupe_urls(raw_urls))

    routes: set[str] = set()
    secrets: set[str] = set()
    parsed = skipped = attempts = 0
    parse_budget = max(0, int(args.limit))
    fetch_cap = max(0, int(args.max_fetches))
    for url in urls:
        if parsed >= parse_budget or attempts >= fetch_cap:
            break
        try:
            base_host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            base_host = None
        attempts += 1
        body = fetch_bundle(url, auth_args, args.timeout, args.max_bytes)
        if body is None:
            skipped += 1
            continue
        parsed += 1
        routes.update(extract_routes_from_text(body, base_host))
        secrets.update(extract_secrets_from_text(body))

    ep_path = Path(args.endpoints_out)
    ep_path.parent.mkdir(parents=True, exist_ok=True)
    ep_path.write_text("".join(f"{r}\n" for r in sorted(routes)),
                       encoding="utf-8")
    sec_path = Path(args.secrets_out)
    sec_path.parent.mkdir(parents=True, exist_ok=True)
    sec_path.write_text("".join(f"{s}\n" for s in sorted(secrets)),
                        encoding="utf-8")
    print(f"js_extract: {parsed} bundle(s) parsed, {skipped} skipped "
          f"(HTML fallback/transport), {attempts} fetch attempt(s), "
          f"{len(routes)} endpoint(s), {len(secrets)} secret candidate(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
