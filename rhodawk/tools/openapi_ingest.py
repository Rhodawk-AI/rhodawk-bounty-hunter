#!/usr/bin/env python3
"""openapi_ingest.py — native OpenAPI/Swagger surface ingestion (Phase 4).

Live QA on AgentScope (127.0.0.1:3028) showed the recurring blind spot of the
katana-only URL collection: a modern API server whose root ``/`` is a 404
JSON stub publishes its real surface at ``/openapi.json`` — katana rendered
``urls=1`` while 97 real endpoints existed. This module probes the well-known
spec paths on each live host, parses the first valid OpenAPI 3.x / Swagger
2.x document it finds, and writes every declared operation as structured
output the rest of the pipeline already consumes:

  <recon_dir>/urls/openapi_endpoints.json
      {"specs": [...], "endpoints": [{url, path, method, path_params,
       query_params, has_body, auth_required, summary}, ...]}
  <recon_dir>/urls/openapi_urls.txt      canonical endpoint URLs (the
      ``{param}`` template form — these merge into urls/all.txt and
      urls/api_endpoints.txt; concrete probe forms are derived downstream)
  <recon_dir>/urls/openapi_params.txt    ``url?param=1`` seeds for every
      operation declaring query params (merge into urls/with_params.txt so
      run_param_discovery picks them up immediately)

Scope contract (same as every other phase — fail closed):
  * probes are issued ONLY against the origin of each live host taken from
    live/urls.txt (which Phase 2 already scope-checked);
  * redirects to a different origin are refused, never fetched;
  * Swagger ``basePath`` / OpenAPI ``servers`` are untrusted data: only
    relative (path-only) prefixes or absolute SAME-ORIGIN server URLs are
    honored, so a spec can never move the emitted URLs off the probed host;
  * path keys / prefixes / summaries are treated as untrusted strings and
    sanitized (no schemes, no ``..``, no control chars, bounded length);
  * ``$ref`` documents are NEVER fetched (no cross-host resolution).

Failure modes are quiet by design: missing live file, 404s, non-JSON bodies,
invalid JSON, network errors — all produce empty outputs and rc=0 so the
recon pipeline continues when no spec is published.

CLI:
  python3 openapi_ingest.py --recon-dir <RECON_DIR> [--live-file <live/urls.txt>]
      [--max-hosts 25] [--timeout 5] [--rate-limit N] [--header 'Name: value']

Environment:
  RHODAWK_RATE_LIMIT   requests/second ceiling (integer, min 1 — same
                       coercion contract as recon_engine.sh PR #55)
  RHODAWK_AUTH_HEADERS newline-separated 'Name: value' auth headers (same
                       contract as tools/_auth_helper.sh / js_crawl.py)
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

# Well-known API spec paths, probed in this order; the first valid
# OpenAPI 3.x / Swagger 2.x document stops the per-host probe loop.
WELL_KNOWN_SPEC_PATHS: Tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v1/openapi.json",
    "/api/openapi.json",
    "/api/v1/openapi.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
)

# Hard caps — specs are untrusted input; a runaway document must never hang
# or flood the recon dir.
MAX_HOSTS_DEFAULT = 25          # first N live hosts probed
PER_REQUEST_TIMEOUT_DEFAULT = 5.0   # seconds, bounded per request
RATE_LIMIT_DEFAULT = 150        # requests/sec ceiling when nothing configured
MAX_RESPONSE_BYTES = 8 * 1024 * 1024   # a spec body larger than this is junk
MAX_PATHS_PER_SPEC = 1000       # paths entries parsed per spec
MAX_ENDPOINTS_TOTAL = 5000      # operations extracted overall
MAX_PATH_LEN = 512              # per path-key / prefix sanity bound

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head",
                "patch", "trace")

# Characters that must never survive inside an untrusted spec path. Real
# route templates are plain ``/users/{user_id}`` shapes; anything carrying
# shell/HTML/control machinery is rejected outright.
_UNSAFE_PATH_CHARS = re.compile(r"[\s<>\"'`\\^|?#\[\]\x00-\x1f]")
_PATH_TEMPLATE_PARAM = re.compile(r"\{([^}/{}]+)\}")
_SERVER_VAR_RE = re.compile(r"\{\$?[A-Za-z_][A-Za-z0-9_]*\}")


# ---------------------------------------------------------------------------
# Small untrusted-string sanitizers
# ---------------------------------------------------------------------------

def _clean_prefix(raw: str) -> str:
    """Sanitize a Swagger basePath / OpenAPI servers path prefix.

    Accepts only plain path prefixes (``/api/v1``). Anything with a scheme,
    netloc, query, unsafe characters, ``..`` segments or oversized length
    collapses to "" — the endpoints stay on the probed origin's root.
    """
    if not isinstance(raw, str):
        return ""
    prefix = raw.strip()
    if not prefix or len(prefix) > MAX_PATH_LEN:
        return ""
    if _UNSAFE_PATH_CHARS.search(prefix):
        return ""
    parts = urlsplit(prefix)
    if parts.scheme or parts.netloc or parts.query or parts.fragment:
        return ""
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    if any(seg in ("..", ".") for seg in prefix.split("/")):
        return ""
    return prefix.rstrip("/") or ""


def _clean_path(raw) -> Optional[str]:
    """Sanitize one untrusted ``paths`` key. Returns the cleaned absolute
    path (template ``{param}`` segments preserved) or None when the key is
    not a plain same-origin path (absolute URLs, ``..`` escapes, unsafe
    characters — all rejected, never rewritten into something fetchable)."""
    if not isinstance(raw, str):
        return None
    path = raw.strip()
    if not path or len(path) > MAX_PATH_LEN:
        return None
    if _UNSAFE_PATH_CHARS.search(path):
        return None
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or parts.query or parts.fragment:
        return None
    if not path.startswith("/"):
        path = "/" + path
    segments = path.split("/")
    if any(seg in ("..", ".") for seg in segments):
        return None
    return path


def _origin_tuple(url: str) -> Tuple[str, str, int]:
    """(scheme.lower(), host.lower(), effective-port) for same-origin math.
    Default ports collapse so ``http://h:80`` == ``http://h``."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return ("", "", -1)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _origin_string(url: str) -> str:
    """Rebuild the canonical origin string for output URLs: keeps the live
    URL's scheme + explicit non-default port, lowercases host."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host:
        return ""
    port = parts.port
    default = 443 if scheme == "https" else 80
    netloc = host
    if port is not None and port != default:
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}"


# ---------------------------------------------------------------------------
# Rate-limited, origin-pinned HTTP fetching (stdlib only)
# ---------------------------------------------------------------------------

class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that would leave the probed origin.

    Returning None from redirect_request() makes urllib raise HTTPError with
    the 3xx code — the redirect destination is NEVER fetched (the strict
    no-off-scope policy mirrors SCOPE_ENFORCED httpx behavior in
    recon_engine.sh)."""

    def __init__(self, origin: Tuple[str, str, int]):
        self._origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin_tuple(str(newurl)) != self._origin:
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PacedFetcher:
    """GET fetcher honoring RHODAWK_RATE_LIMIT pacing, a bounded per-request
    timeout, auth headers and the same-origin redirect policy."""

    def __init__(self, origin: Tuple[str, str, int], rate_limit: int,
                 timeout: float, headers: Dict[str, str]):
        self.origin = origin  # (scheme, host, port) pins the redirect policy
        self.rate_limit = max(1, int(rate_limit))
        self.timeout = max(1.0, float(timeout))
        self.headers = dict(headers)
        self._min_interval = 1.0 / self.rate_limit
        self._last_request = 0.0
        self._lock = threading.Lock()
        self.opener = urllib.request.build_opener(
            _SameOriginRedirectHandler(origin))

    def fetch(self, url: str) -> Tuple[Optional[int], bytes]:
        """Return (http_status_or_None, body). Network errors and refused
        (cross-origin) redirects both degrade to (None, b'')."""
        with self._lock:
            wait = self._min_interval - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()
        req = urllib.request.Request(url, headers=self.headers, method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    return resp.getcode() if resp else None, b""
                return resp.getcode(), body[:MAX_RESPONSE_BYTES]
        except urllib.error.HTTPError:
            # 4xx/5xx — includes the locally-raised refused-redirect error.
            return None, b""
        except Exception:  # noqa: BLE001 — network noise is a clean miss
            return None, b""


# ---------------------------------------------------------------------------
# Spec parsing (OpenAPI 3.x / Swagger 2.x)
# ---------------------------------------------------------------------------

def parse_spec_kind(doc) -> Optional[Tuple[str, str]]:
    """(spec_type, version) when ``doc`` is a valid OpenAPI 3.x / Swagger 2.x
    document (a version marker + a non-empty ``paths`` dict), else None."""
    if not isinstance(doc, dict):
        return None
    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        return None
    openapi_ver = doc.get("openapi")
    if isinstance(openapi_ver, str) and openapi_ver.strip():
        return ("openapi3", openapi_ver.strip()[:32])
    swagger_ver = doc.get("swagger")
    if isinstance(swagger_ver, str) and swagger_ver.strip():
        return ("swagger2", swagger_ver.strip()[:32])
    return None


def _spec_prefix(doc, spec_type: str,
                 origin: Tuple[str, str, int]) -> str:
    """Same-origin path prefix from the spec's own routing metadata.

    OpenAPI 3.x ``servers``: the first RELATIVE url (``/api/v1``) wins; an
    absolute url is honored only when it points back at the probed origin —
    an external ``servers`` entry is ignored (never escaped). Swagger 2.x
    ``basePath`` is by spec a path prefix, but it is still untrusted input
    and goes through the same sanitizer."""
    prefix = ""
    if spec_type == "openapi3":
        servers = doc.get("servers")
        if isinstance(servers, list):
            for entry in servers:
                if not isinstance(entry, dict):
                    continue
                raw = str(entry.get("url") or "").strip()
                if not raw or len(raw) > MAX_PATH_LEN:
                    continue
                if _SERVER_VAR_RE.search(raw):
                    continue  # server-variable templates — unusable safely
                parts = urlsplit(raw)
                if parts.scheme or parts.netloc:
                    if _origin_tuple(raw) != origin:
                        continue  # cross-origin server — ignored, not chased
                    prefix = parts.path or ""
                else:
                    prefix = raw
                break
    elif spec_type == "swagger2":
        base = doc.get("basePath")
        if isinstance(base, str) and base.strip():
            parts = urlsplit(base.strip())
            if parts.scheme or parts.netloc:
                # Untrusted anomaly: an absolute basePath. Honor only same
                # origin (its path part), never the foreign host.
                if _origin_tuple(base) == origin:
                    prefix = parts.path or ""
            else:
                prefix = base.strip()
    return _clean_prefix(prefix)


def _security_required(doc: dict, op: dict) -> bool:
    """Operation-level ``security`` wins; the document-level declaration is
    the fallback. ``security: []`` explicitly marks a route public."""
    for node in (op, doc):
        if isinstance(node, dict) and "security" in node:
            reqs = node.get("security")
            if isinstance(reqs, list):
                return bool(any(isinstance(r, dict) and r for r in reqs))
    return False


def _collect_params(doc: dict, path_item: dict, op: dict,
                    path: str) -> Tuple[List[str], List[str], bool]:
    """Merge path-item level and operation level parameters (op wins on
    name collisions). Returns (path_params, query_params, has_body)."""
    path_params: List[str] = []
    query_params: List[str] = []
    has_body = False
    for node in (path_item, op):
        if not isinstance(node, dict):
            continue
        params = node.get("parameters")
        if isinstance(params, list):
            for param in params:
                if not isinstance(param, dict):
                    continue
                name = str(param.get("name") or "").strip()
                where = str(param.get("in") or "").strip().lower()
                if not name or len(name) > 64:
                    continue
                if where == "path" and name not in path_params:
                    path_params.append(name)
                elif where == "query" and name not in query_params:
                    query_params.append(name)
                elif where in ("body", "formData"):
                    has_body = True
        if node.get("requestBody") is not None:
            has_body = True  # OpenAPI 3.x operation-level body
    # Templates missing a ``parameters`` entry: derive path params from the
    # route shape itself so /users/{user_id} is always an IDOR candidate.
    for match in _PATH_TEMPLATE_PARAM.findall(path):
        name = match.strip()
        if name and name not in path_params and len(name) <= 64:
            path_params.append(name)
    return path_params, query_params, has_body


def _extract_endpoints(doc, spec_type: str, origin_str: str,
                       prefix: str) -> List[dict]:
    """Every declared operation → structured endpoint row (canonical
    ``{param}`` template URLs kept). Spec strings are untrusted: unsafe
    path keys are skipped, counts are capped."""
    endpoints: List[dict] = []
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return endpoints
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    default_summary = str(info.get("title") or "")[:200]
    seen: Set[Tuple[str, str]] = set()
    for raw_path, path_item in list(paths.items())[:MAX_PATHS_PER_SPEC]:
        clean = _clean_path(raw_path)
        if not clean or not isinstance(path_item, dict):
            continue
        route = f"{prefix}{clean}"
        for method in HTTP_METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            url = f"{origin_str}{route}"
            key = (url, method.upper())
            if key in seen:
                continue
            seen.add(key)
            path_params, query_params, has_body = _collect_params(
                doc, path_item, op, clean)
            summary = op.get("summary") or op.get("description") \
                or default_summary
            endpoints.append({
                "url": url,
                "path": route,
                "method": method.upper(),
                "path_params": path_params[:32],
                "query_params": query_params[:32],
                "has_body": bool(has_body),
                "auth_required": _security_required(doc, op),
                "summary": str(summary or "").strip()[:200],
            })
            if len(endpoints) >= MAX_ENDPOINTS_TOTAL:
                return endpoints
    return endpoints


# ---------------------------------------------------------------------------
# Live-host probing
# ---------------------------------------------------------------------------

def _live_origins(live_file: Path,
                  max_hosts: int) -> List[Tuple[str, str, str]]:
    """First ``max_hosts`` unique origins from live/urls.txt, in file order.
    Returns (origin_string, origin_tuple_repr, source_url). Lines without an
    http(s) scheme are skipped (not URLs — matches the Phase 4 corpus
    contract)."""
    seen: Set[Tuple[str, str, int]] = set()
    out: List[Tuple[str, str, str]] = []
    try:
        lines = live_file.read_text(encoding="utf-8",
                                    errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        url = line.strip().split()[0] if line.strip() else ""
        if not url.lower().startswith(("http://", "https://")):
            continue
        origin = _origin_tuple(url)
        if origin[0] == "" or origin[1] == "" or origin in seen:
            continue
        seen.add(origin)
        out.append((_origin_string(url), url, line.strip()))
        if len(out) >= max_hosts:
            break
    return out


def probe_host(origin_str: str, fetcher: PacedFetcher) -> Optional[dict]:
    """Probe well-known spec paths on ONE origin; return the parsed spec
    bundle ({url, spec_type, version, title, prefix, endpoints}) for the
    first valid document, or None."""
    for spec_path in WELL_KNOWN_SPEC_PATHS:
        spec_url = f"{origin_str}{spec_path}"
        status, body = fetcher.fetch(spec_url)
        if not body or (status is not None and status >= 400):
            continue
        try:
            doc = json.loads(body.decode("utf-8", errors="replace"))
        except ValueError:
            continue  # non-JSON / invalid JSON — clean miss, keep probing
        kind = parse_spec_kind(doc)
        if not kind:
            continue
        spec_type, version = kind
        prefix = _spec_prefix(doc, spec_type, fetcher.origin)
        endpoints = _extract_endpoints(doc, spec_type, origin_str, prefix)
        info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
        return {
            "url": spec_url,
            "spec_type": spec_type,
            "version": version,
            "title": str(info.get("title") or "")[:200],
            "prefix": prefix,
            "endpoint_count": len(endpoints),
            "endpoints": endpoints,
        }
    return None


# ---------------------------------------------------------------------------
# Output writers
# ---------------------------------------------------------------------------

def _write_outputs(recon_dir: Path, specs: List[dict],
                   endpoints: List[dict], probed_hosts: int) -> None:
    urls_dir = recon_dir / "urls"
    urls_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "probed_hosts": probed_hosts,
        "summary": {"specs": len(specs), "endpoints": len(endpoints)},
        "specs": [{k: v for k, v in spec.items() if k != "endpoints"}
                  for spec in specs],
        "endpoints": endpoints,
    }
    (urls_dir / "openapi_endpoints.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    canonical = sorted({str(e.get("url") or "") for e in endpoints
                        if e.get("url")})
    (urls_dir / "openapi_urls.txt").write_text(
        "".join(f"{u}\n" for u in canonical), encoding="utf-8")

    param_urls = sorted({
        f"{e['url']}?{q}=1"
        for e in endpoints
        for q in (e.get("query_params") or [])
        if e.get("url") and isinstance(q, str) and q.strip()
        and _UNSAFE_PATH_CHARS.search(q) is None and "=" not in q
    })
    (urls_dir / "openapi_params.txt").write_text(
        "".join(f"{u}\n" for u in param_urls), encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _env_auth_headers() -> List[str]:
    """RHODAWK_AUTH_HEADERS (newline-separated 'Name: value') → header list.
    Same filtering contract as tools/_auth_helper.sh / js_crawl.py: skip
    empty / commented / CR entries."""
    out: List[str] = []
    for line in (os.environ.get("RHODAWK_AUTH_HEADERS", "") or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "\r" in line:
            continue
        if ":" in line:
            out.append(line)
    return out


def coerce_rate_limit(raw) -> int:
    """Integer ceiling, min 1 — the PR #55 coercion contract (a float
    ceiling like 2.5 becomes 3; garbage falls back to the default)."""
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return RATE_LIMIT_DEFAULT
    if not math.isfinite(value) or value <= 0:
        return RATE_LIMIT_DEFAULT
    return max(1, int(math.ceil(value)))


def build_headers(explicit: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {
        "User-Agent": "rhodawk-openapi-ingest/1.0 (+authorized recon)",
        "Accept": "application/json",
    }
    for entry in _env_auth_headers() + list(explicit or []):
        name, _, value = entry.partition(":")
        name = name.strip()
        if name and name.lower() != "host":  # never override routing
            headers[name] = value.strip()
    return headers


def run_ingest(recon_dir: Path, live_file: Optional[Path] = None,
               max_hosts: int = MAX_HOSTS_DEFAULT,
               timeout: float = PER_REQUEST_TIMEOUT_DEFAULT,
               rate_limit: Optional[int] = None,
               extra_headers: Optional[List[str]] = None) -> Tuple[int, int]:
    """Probe every live origin for an API spec and write the three output
    files. Returns (specs_found, endpoints_extracted). Never raises on
    expected failure modes — callers get (0, 0) and empty outputs."""
    recon_dir = Path(recon_dir)
    live_file = Path(live_file) if live_file else \
        recon_dir / "live" / "urls.txt"
    rate = coerce_rate_limit(
        rate_limit if rate_limit is not None
        else os.environ.get("RHODAWK_RATE_LIMIT"))
    headers = build_headers(extra_headers or [])

    specs: List[dict] = []
    endpoints: List[dict] = []
    probed = 0
    seen_spec_urls: Set[str] = set()
    for origin_str, _source_url, _raw in _live_origins(live_file, max_hosts):
        probed += 1
        fetcher = PacedFetcher(_origin_tuple(origin_str), rate, timeout,
                               headers)
        try:
            bundle = probe_host(origin_str, fetcher)
        except Exception:  # noqa: BLE001 — one host must never kill the phase
            bundle = None
        if not bundle:
            continue
        if bundle["url"] in seen_spec_urls:
            continue
        seen_spec_urls.add(bundle["url"])
        specs.append(bundle)
        endpoints.extend(bundle.pop("endpoints"))
        if len(endpoints) >= MAX_ENDPOINTS_TOTAL:
            endpoints = endpoints[:MAX_ENDPOINTS_TOTAL]
            break

    _write_outputs(recon_dir, specs, endpoints, probed)
    return len(specs), len(endpoints)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="openapi_ingest.py",
        description="Native OpenAPI/Swagger surface ingestion "
                    "(same-origin, rate-limited, fail-clean)")
    ap.add_argument("--recon-dir", required=True,
                    help="recon output dir for this target")
    ap.add_argument("--live-file", default=None,
                    help="live URL list (default: <recon-dir>/live/urls.txt)")
    ap.add_argument("--max-hosts", type=int, default=MAX_HOSTS_DEFAULT,
                    help="cap on live hosts probed (default 25)")
    ap.add_argument("--timeout", type=float,
                    default=PER_REQUEST_TIMEOUT_DEFAULT,
                    help="per-request timeout seconds (default 5)")
    ap.add_argument("--rate-limit", type=int, default=None,
                    help="requests/sec ceiling (default: RHODAWK_RATE_LIMIT "
                         "env, else %d)" % RATE_LIMIT_DEFAULT)
    ap.add_argument("--header", action="append", default=[],
                    help="extra HTTP header 'Name: value' (repeatable)")
    args = ap.parse_args(argv)

    try:
        specs, endpoints = run_ingest(
            Path(args.recon_dir),
            live_file=Path(args.live_file) if args.live_file else None,
            max_hosts=max(1, int(args.max_hosts)),
            timeout=float(args.timeout),
            rate_limit=args.rate_limit,
            extra_headers=list(args.header),
        )
    except Exception:  # noqa: BLE001 — the phase fails CLEAN, never fatal
        specs, endpoints = 0, 0
        try:
            _write_outputs(Path(args.recon_dir), [], [], 0)
        except Exception:  # noqa: BLE001
            pass

    if specs:
        print(f"OpenAPI/Swagger ingestion: {specs} spec(s), "
              f"{endpoints} endpoint(s)")
    else:
        print("OpenAPI/Swagger ingestion: 0 specs found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
