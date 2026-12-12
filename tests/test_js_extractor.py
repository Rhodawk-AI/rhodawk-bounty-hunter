"""Regression tests for the universal JS endpoint extractor (live VPS bug 1).

The Phase 5 extraction used to be a line-oriented ``sed`` over ``curl -s``
output, which fails on modern minified SPA bundles (Vite / Webpack / Rolldown
/ esbuild / Angular / React / Vue — any framework, any host:port):

  1. minified bundles are huge single-line files; a greedy ``.*`` keeps at
     most ONE match per line (hundreds of API routes on the same line were
     silently discarded) and multi-MB lines stall the phase;
  2. ``curl -s`` sent no ``Accept-Encoding`` and never verified
     Content-Type / body, so SPA catch-all ``index.html`` answers polluted
     parsing and every JS file was downloaded twice;
  3. the regex demanded 2+ slashes — missing ``/graphql``, template
     literals and ``${...}`` routes;
  4. nothing filtered the extracted strings through the universal noise
     filter, so static assets, MIME-type artifacts, JS member tokens and
     crawler loops entered ``js/endpoints.txt``.

Everything pinned here is target-agnostic (no app-specific routes) and
provider-independent (pure shell + stdlib + curl).
"""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
TOOLS_DIR = RHODAWK_DIR / "tools"

for _p in (str(RHODAWK_DIR), str(TOOLS_DIR), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import js_extract as je  # noqa: E402
import recon_fusion as rf  # noqa: E402
import skills_loader as sl  # noqa: E402


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Pin RHODAWK_HOME into tmp_path (same contract as test_recon_fusion)."""
    home = tmp_path / "bh-home"
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    return home


# ══════════════════════════════════════════════════════════════════════════════
# Bug 1 — extraction core (pure functions: minified single-line bundles)
# ══════════════════════════════════════════════════════════════════════════════

class TestRouteExtraction:
    MINIFIED = (
        # ONE line, Vite/esbuild-style: dozens of routes on a single line,
        # template literals, ${...} interpolations, absolute same-origin
        # URLs, JSON-in-JS escaped slashes — the shape the old sed choked on.
        'const e={a:"/api/v1/users",b:"/rest/products/search",c:`/graphql`,'
        "d:'/auth/login',e:'/admin/settings',f:'/upload',g:'/redirect',"
        'h:"/v2/orders/123",i:`/api/items/${id}`,j:`${base}/api/things/${x}`,'
        'k:"\\/api\\/escaped\\/route",l:"https://t.example/api/same-origin",'
        'm:"/api/search?q="};'

        # junk that must NEVER survive:
        '"http://www.w3.org/2000/svg"'        # third-party namespace URL
        ' "/assets/logo.png"'                  # static asset
        ' "/assets/chunk-4f8a12.js"'           # framework bundle script
        ' "/text/plain"'                       # MIME-type artifact
        ' "/a.number"'                         # JS member token
        ' "/x/same/same/same"'                 # crawler path loop
        ' "/static/app.js"'                    # client-side script
        ' "javascript:void(0)"'                # scheme junk
    )

    def test_single_line_minified_bundle_yields_all_real_routes(self):
        routes = je.extract_routes_from_text(self.MINIFIED, "t.example")
        # every real route on the ONE line — the old sed kept at most one
        for expected in ("/api/v1/users", "/rest/products/search", "/graphql",
                         "/auth/login", "/admin/settings", "/upload",
                         "/redirect", "/v2/orders/123"):
            assert expected in routes, f"missing {expected} in {routes}"

    def test_template_literals_survive_with_param_normalization(self):
        routes = je.extract_routes_from_text(self.MINIFIED, "t.example")
        assert "/api/items/{param}" in routes        # `/api/items/${id}`
        assert "/api/things/{param}" in routes       # `${base}/api/things/${x}`
        # raw ${...} never leaks into the output
        assert not any("${" in r for r in routes)
        # {param} placeholder survives the universal template-expression rule
        assert not sl.is_worker_noise_url("/api/items/{param}")

    def test_json_in_js_escaped_slashes_unescaped(self):
        routes = je.extract_routes_from_text(self.MINIFIED, "t.example")
        assert "/api/escaped/route" in routes

    def test_same_origin_absolute_url_collapses_to_path(self):
        routes = je.extract_routes_from_text(self.MINIFIED, "t.example")
        assert "/api/same-origin" in routes

    def test_noise_classes_never_survive(self):
        routes = je.extract_routes_from_text(self.MINIFIED, "t.example")
        for junk in ("http://www.w3.org/2000/svg", "/assets/logo.png",
                     "/assets/chunk-4f8a12.js", "/text/plain", "/a.number",
                     "/x/same/same/same", "/static/app.js",
                     "javascript:void(0)"):
            assert junk not in routes
        # and no script-file / static-asset / MIME path shape at all
        assert all(not sl.is_worker_noise_url(r) for r in routes)

    def test_cross_host_absolute_urls_dropped_even_without_noise_filter(self):
        # w3.org / CDN namespaces are not this target's routes — dropped by
        # the same-origin rule regardless of the noise filter.
        routes = je.extract_routes_from_text(
            '"http://www.w3.org/2000/svg" "https://cdn.other.io/x" '
            '"https://t.example/keep/me"', "t.example")
        assert routes == ["/keep/me"]

    def test_relative_api_strings_without_leading_slash_are_not_routes(self):
        # `api/v1/users`-style strings (no leading slash) were the old sed's
        # bread and butter but are hopelessly noisy — the extractor only
        # accepts leading-slash paths and same-origin absolute URLs.
        routes = je.extract_routes_from_text(
            'const x="com.example.pkg/sub" "api/v1/users"', "t.example")
        assert routes == []

    def test_deduplicated_and_sorted(self):
        text = 'a("/api/users") b("/api/users") c("/api/auth")'
        routes = je.extract_routes_from_text(text, "t.example")
        assert routes == ["/api/auth", "/api/users"]

    def test_formatted_multiline_bundle_same_result(self):
        single = je.extract_routes_from_text(self.MINIFIED, "t.example")
        multi = je.extract_routes_from_text(self.MINIFIED.replace(
            'm:"/api/search?q="};', 'm:"/api/search?q="};\n'), "t.example")
        assert single == multi

    def test_query_strings_preserved(self):
        routes = je.extract_routes_from_text('"/redirect?to=/next"', "t.example")
        assert "/redirect?to=/next" in routes

    def test_empty_and_garbage_inputs_safe(self):
        assert je.extract_routes_from_text("", "t.example") == []
        assert je.extract_routes_from_text(None) == []
        assert je.extract_routes_from_text("var x=1;", "t.example") == []


class TestSecretExtraction:
    def test_same_pattern_as_legacy_phase5_grep(self):
        text = ('var cfg={apiKey:"abcd1234efgh",client_secret:"s3cr3t_value",'
                'host:"t.example"};')
        secrets = je.extract_secrets_from_text(text)
        assert any(m.startswith("apiKey") and "abcd1234efgh" in m
                   for m in secrets)
        assert any("s3cr3t_value" in m for m in secrets)

    def test_deduplicated(self):
        text = 'a.password=aaaaaaaaaa; b.password=aaaaaaaaaa;'
        assert je.extract_secrets_from_text(text) == [
            "password=aaaaaaaaaa"]


# ══════════════════════════════════════════════════════════════════════════════
# Bug 1 — fetch pipeline (real curl against a loopback server)
# ══════════════════════════════════════════════════════════════════════════════

_BUNDLE_JS = (
    '(()=>{const r=["/api/v1/users","/rest/products/search","/graphql",'
    '`/auth/token/${id}`,"/assets/logo.png","/static/app.js"];'
    'window.cfg={apiKey:"abcd1234efgh"};})();'
)


class _SpaServer:
    """Loopback SPA: real JS bundles + a catch-all index.html fallback (the
    exact shape that used to pollute the old extractor)."""

    def __init__(self):
        self.hits = []
        spa = self  # closure binding: inside the Handler, self is the handler

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                spa.hits.append(self.path)
                if self.path == "/bundle.js":
                    body = _BUNDLE_JS.encode()
                    ctype = "application/javascript"
                elif self.path == "/secret.js":
                    body = b'var k={client_secret:"zz9zz9zz9zz9"};'
                    ctype = "application/javascript"
                else:
                    # SPA catch-all: unknown paths get the HTML shell
                    body = (b"<!doctype html><html><head><title>app</title>"
                            b'<script src="/bundle.js"></script></head>'
                            b"<body></body></html>")
                    ctype = "text/html"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):  # silence
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        daemon=True)

    def url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class TestFetchPipeline:
    def test_html_fallback_pages_are_skipped(self):
        body = b"<!doctype html><html><body>app shell</body></html>"
        assert je.looks_like_html("text/html; charset=utf-8", body) is True
        assert je.looks_like_html("application/javascript",
                                  b"<html><body>x</body></html>") is True
        assert je.looks_like_html("application/javascript",
                                  _BUNDLE_JS.encode()) is False

    def test_fetch_bundle_returns_js_and_none_for_html_fallback(self):
        with _SpaServer() as srv:
            ok = je.fetch_bundle(srv.url("/bundle.js"), timeout=5)
            assert ok is not None and "/api/v1/users" in ok
            fallback = je.fetch_bundle(srv.url("/does-not-exist.js"),
                                       timeout=5)
            assert fallback is None  # SPA index.html shell skipped

    def test_full_cli_run_end_to_end(self, tmp_path):
        list_file = tmp_path / "js_urls.txt"
        with _SpaServer() as srv:
            list_file.write_text("\n".join([
                srv.url("/bundle.js"),
                srv.url("/bundle.js?v=cachebuster"),   # same path -> 1 fetch
                srv.url("/does-not-exist.js"),         # HTML fallback -> skip
                srv.url("/secret.js"),
            ]))
            ep_out = tmp_path / "js" / "endpoints.txt"
            sec_out = tmp_path / "js" / "potential_secrets.txt"
            rc = je.main(["--list", str(list_file),
                          "--endpoints-out", str(ep_out),
                          "--secrets-out", str(sec_out),
                          "--timeout", "5", "--limit", "50"])
            assert rc == 0
            routes = ep_out.read_text().split()
            # all real routes from BOTH bundles, noise-free, deduped+sorted
            assert "/api/v1/users" in routes
            assert "/rest/products/search" in routes
            assert "/graphql" in routes
            assert "/auth/token/{param}" in routes
            # noise from the bundle never lands in the output
            assert "/assets/logo.png" not in routes
            assert "/static/app.js" not in routes
            # the HTML fallback's <script src="/bundle.js"> must not pollute
            assert routes == sorted(set(routes))
            # secrets scanned over the SAME fetch (no second download)
            assert sec_out.read_text().strip() != ""
            assert "client_secret" in sec_out.read_text()
            # one fetch per unique (host, path): bundle.js fetched ONCE
            # despite the cache-buster twin, fallback + secret + bundle = 3
            assert len(srv.hits) == 3

    def test_auth_args_file_is_honored(self, tmp_path):
        auth_file = tmp_path / "auth.bin"
        auth_file.write_bytes(b"-H\0X-Probe: yes\0")
        assert je._load_auth_args(str(auth_file)) == ["-H", "X-Probe: yes"]
        assert je._load_auth_args("") == []

    def test_size_cap_stops_midstream_reads(self, tmp_path):
        # A bundle bigger than the cap must not blow memory: the extractor
        # stops reading at the cap (hard_cap = max_bytes + 64 KB headroom).
        big = "x" * (1024 * 1024) + 'var r="/api/cut/off";'
        with _SpaServer() as srv:
            import http.server

            class BigHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    body = big.encode()
                    self.send_response(200)
                    self.send_header("Content-Type",
                                     "application/javascript")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *a):
                    pass

            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                    BigHandler)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                text = je.fetch_bundle(
                    f"http://127.0.0.1:{httpd.server_address[1]}/big.js",
                    timeout=10, max_bytes=256 * 1024)
                assert text is not None
                # bounded: cap + header headroom (header itself is tiny)
                assert len(text.encode()) <= 256 * 1024 + 65536
            finally:
                httpd.shutdown()
                httpd.server_close()


# ══════════════════════════════════════════════════════════════════════════════
# Bug 1 — recon_fusion ingestion + worker fan-out surfacing
# ══════════════════════════════════════════════════════════════════════════════

class TestFusionIngestion:
    @pytest.fixture
    def recon_dir(self, tmp_path):
        rd = tmp_path / "recon" / "spa.example.com"
        for sub in ("subdomains", "live", "ports", "urls", "js", "hosts"):
            (rd / sub).mkdir(parents=True)
        (rd / "subdomains" / "all.txt").write_text("spa.example.com\n")
        (rd / "live" / "httpx_full.txt").write_text(
            "https://spa.example.com [200] [SPA] [nginx] [4096]\n")
        (rd / "live" / "urls.txt").write_text("https://spa.example.com\n")
        (rd / "ports" / "nmap_greppable.txt").write_text(
            "Host: 93.184.216.34 () Ports: 443/open/tcp//https///\n")
        (rd / "hosts" / "resolution.txt").write_text(
            "spa.example.com\t93.184.216.34\t\n")
        (rd / "urls" / "all.txt").write_text(
            "https://spa.example.com/assets/index.js\n")
        # extractor output: real SPA routes + (legacy-writer) noise rows
        (rd / "js" / "endpoints.txt").write_text(
            "/api/v1/users\n/rest/products/search\n/graphql\n"
            "/auth/token/{param}\n/static/app.js\n")
        return rd

    def test_js_endpoints_fused_into_recon_truth(self, recon_dir,
                                                 isolated_home):
        truth, _ = rf.fuse(recon_dir, "spa.example.com")
        eps = {e["endpoint"] for e in truth["js_endpoints"]}
        assert {"/api/v1/users", "/rest/products/search", "/graphql",
                "/auth/token/{param}"} <= eps
        assert truth["counts"]["js_endpoints"] == len(truth["js_endpoints"])
        for row in truth["js_endpoints"]:
            assert row["discovered_by"] == ["js/endpoints.txt"]

    def test_prioritized_endpoints_surfaces_spa_routes(self, recon_dir,
                                                       isolated_home):
        truth, _ = rf.fuse(recon_dir, "spa.example.com")
        fanout = sl.prioritized_endpoints(truth)
        routes = [e["route"] for e in fanout]
        # the SPA API routes discovered from minified bundles reach the
        # ephemeral-worker fan-out
        for expected in ("/api/v1/users", "/rest/products/search",
                         "/graphql"):
            assert expected in routes
        # the double safety net: a legacy noise row in js/endpoints.txt is
        # dropped at fan-out even though fusion still archives it
        assert "/static/app.js" not in routes
        # js-discovered API routes outrank the plain static-asset URL
        api_rows = [e for e in fanout if e["route"] == "/api/v1/users"]
        assert api_rows and any(e.get("js") for e in api_rows)
