"""Native OpenAPI/Swagger surface ingestion (feat/openapi-surface-ingestion).

Live QA on AgentScope (127.0.0.1:3028) exposed the blind spot: modern API
servers whose root ``/`` is a 404 JSON stub publish their real surface at
``/openapi.json`` — katana rendered ``urls=1`` while 97 real API endpoints
existed. This suite covers:

  1. ``rhodawk/tools/openapi_ingest.py`` — OpenAPI 3.x extraction (path
     params, query params, POST body, auth/public routes), Swagger 2.x with
     ``basePath``, fail-clean behavior (404 / non-JSON / invalid JSON →
     0 endpoints, rc=0), strict same-origin scope safety (external
     ``servers`` ignored, cross-origin redirects refused, absolute/``..``
     path keys rejected), rate-limit coercion ("5.0"→5, "2.5"→3).
  2. recon_engine.sh Phase 4 wiring — openapi_urls.txt merged into
     urls/all.txt + api_endpoints.txt (FastAPI routes like /users/{id} are
     API endpoints even though the (/api/|/v[0-9]+/) grep misses them),
     openapi_params.txt merged into with_params.txt.
  3. recon_fusion.py — openapi_endpoints.json fused into recon_truth.json
     (truth["api_endpoints"] + counts.api_endpoints + input_integrity).
  4. agent.py / skills_loader.py — `_recon_truth_one_liner` prints
     ``api_endpoints=N``, read_recon_summary surfaces the spec URL +
     prioritized routes, ephemeral-worker target selection ranks mutating /
     {id} IDOR / auth-admin-exec routes first.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
TESTS_DIR = Path(__file__).resolve().parent

for path in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools"), str(TESTS_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

import openapi_ingest as oi  # noqa: E402
import agent as agent_mod  # noqa: E402
import skills_loader as sl  # noqa: E402
from tools import recon_fusion as rf  # noqa: E402
from test_recon_and_mcp_hardening import engine_env, run_engine  # noqa: E402

INGEST = RHODAWK_DIR / "tools" / "openapi_ingest.py"
ENGINE = RHODAWK_DIR / "tools" / "recon_engine.sh"


# ---------------------------------------------------------------------------
# Scriptable local HTTP server
# ---------------------------------------------------------------------------

class _ApiServer:
    """Minimal scriptable server: routes maps path → (kind, payload[, status]).
    kind: "json" (payload dict/list → JSON body), "raw" (text/bytes body),
    "redirect" (payload = Location). Unknown paths get the AgentScope-style
    404 JSON stub."""

    def __init__(self, routes: dict, headers_seen: list | None = None):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if headers_seen is not None:
                    headers_seen.append({k: v for k, v in self.headers.items()})
                route = routes.get(self.path)
                if route is None:
                    body = b'{"detail":"Not Found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                kind, payload = route[0], route[1]
                status = route[2] if len(route) > 2 else 200
                if kind == "redirect":
                    self.send_response(status or 302)
                    self.send_header("Location", payload)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = payload if isinstance(payload, bytes) \
                    else json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header(
                    "Content-Type",
                    "text/html" if kind == "raw" else "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):  # silence test output
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        daemon=True)
        self._thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


# FastAPI-style OpenAPI 3.x document: path params, query params, POST body,
# one auth'd mutating route, one explicitly public route.
OPENAPI3_SPEC = {
    "openapi": "3.0.2",
    "info": {"title": "agentscope-lab API", "version": "1.0.0"},
    "paths": {
        "/agents": {"get": {"summary": "List agents",
                            "responses": {"200": {"description": "ok"}}}},
        "/agents/{agent_id}": {"get": {
            "summary": "Get agent",
            "parameters": [{"name": "agent_id", "in": "path",
                            "required": True,
                            "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok"}}}},
        "/users/{user_id}/items": {"get": {
            "summary": "List user items",
            "parameters": [
                {"name": "user_id", "in": "path", "required": True,
                 "schema": {"type": "string"}},
                {"name": "limit", "in": "query",
                 "schema": {"type": "integer"}},
                {"name": "offset", "in": "query",
                 "schema": {"type": "integer"}},
            ],
            "responses": {"200": {"description": "ok"}}}},
        "/items": {"post": {
            "summary": "Create item",
            "requestBody": {"required": True,
                            "content": {"application/json": {
                                "schema": {"type": "object"}}}},
            "responses": {"201": {"description": "created"}}}},
        "/admin/exec": {"post": {
            "summary": "Execute admin command",
            "security": [{"adminAuth": []}],
            "requestBody": {"required": True,
                            "content": {"application/json": {
                                "schema": {"type": "object"}}}},
            "responses": {"200": {"description": "ok"}}}},
        "/health": {"get": {"summary": "Health", "security": [],
                            "responses": {"200": {"description": "ok"}}}},
    },
    "components": {"securitySchemes": {
        "adminAuth": {"type": "http", "scheme": "bearer"}}},
}

SWAGGER2_SPEC = {
    "swagger": "2.0",
    "info": {"title": "pets API", "version": "1.0.0"},
    "basePath": "/api/v1",
    "paths": {
        "/pets": {
            "get": {"summary": "List pets",
                    "responses": {"200": {"description": "ok"}}},
            "post": {"summary": "Add pet",
                     "parameters": [{"name": "body", "in": "body",
                                     "required": True,
                                     "schema": {"type": "object"}}],
                     "responses": {"201": {"description": "created"}}},
        },
        "/pets/{petId}": {"get": {
            "summary": "Get pet",
            "parameters": [{"name": "petId", "in": "path", "required": True,
                            "type": "string"}],
            "responses": {"200": {"description": "ok"}}}},
    },
}


def _run_ingest(recon_dir: Path, env_extra: dict | None = None,
                extra_args: list | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["RHODAWK_RATE_LIMIT"] = "200"  # keep the pacing invisible in tests
    env.pop("RHODAWK_AUTH_HEADERS", None)
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, str(INGEST), "--recon-dir", str(recon_dir),
         *(extra_args or [])],
        capture_output=True, text=True, timeout=120, env=env)


def _write_live(recon_dir: Path, lines: list[str]) -> None:
    (recon_dir / "live").mkdir(parents=True, exist_ok=True)
    (recon_dir / "live" / "urls.txt").write_text(
        "".join(f"{line}\n" for line in lines), encoding="utf-8")


def _endpoint_map(doc: dict) -> dict:
    return {(e["path"], e["method"]): e for e in doc["endpoints"]}


# ---------------------------------------------------------------------------
# 1. OpenAPI 3.x extraction
# ---------------------------------------------------------------------------

class TestOpenAPI3Ingestion:
    def test_extracts_all_operations_and_outputs(self, tmp_path):
        server = _ApiServer({"/openapi.json": ("json", OPENAPI3_SPEC)})
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr
            assert f"OpenAPI/Swagger ingestion: 1 spec(s), 6 endpoint(s)" \
                in proc.stdout

            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert doc["summary"] == {"specs": 1, "endpoints": 6}
            assert doc["specs"][0]["url"] == f"{server.base}/openapi.json"
            assert doc["specs"][0]["spec_type"] == "openapi3"

            rows = _endpoint_map(doc)
            get_agent = rows[("/agents/{agent_id}", "GET")]
            assert get_agent["url"] == f"{server.base}/agents/{{agent_id}}"
            assert get_agent["path_params"] == ["agent_id"]
            assert get_agent["query_params"] == []
            assert get_agent["has_body"] is False
            assert get_agent["auth_required"] is False

            items = rows[("/users/{user_id}/items", "GET")]
            assert items["path_params"] == ["user_id"]
            assert items["query_params"] == ["limit", "offset"]

            assert rows[("/items", "POST")]["has_body"] is True
            assert rows[("/admin/exec", "POST")]["auth_required"] is True
            assert rows[("/health", "GET")]["auth_required"] is False

            urls = (recon_dir / "urls" / "openapi_urls.txt").read_text() \
                .splitlines()
            assert len(urls) == 6
            assert f"{server.base}/agents/{{agent_id}}" in urls
            assert f"{server.base}/users/{{user_id}}/items" in urls

            params = (recon_dir / "urls" / "openapi_params.txt") \
                .read_text().splitlines()
            assert (f"{server.base}/users/{{user_id}}/items?limit=1") in params
            assert (f"{server.base}/users/{{user_id}}/items?offset=1") in params
            assert not any(u.startswith(f"{server.base}/agents?") or
                           u.startswith(f"{server.base}/health?")
                           for u in params)
        finally:
            server.stop()

    def test_auth_headers_forwarded(self, tmp_path):
        headers_seen: list = []
        server = _ApiServer({"/openapi.json": ("json", OPENAPI3_SPEC)},
                            headers_seen=headers_seen)
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir, env_extra={
                "RHODAWK_AUTH_HEADERS": "X-Hunt-Budget: authed\n"})
            assert proc.returncode == 0, proc.stderr
            assert any(h.get("X-Hunt-Budget") == "authed"
                       for h in headers_seen)
        finally:
            server.stop()


# ---------------------------------------------------------------------------
# 2. Swagger 2.x with basePath
# ---------------------------------------------------------------------------

class TestSwagger2Ingestion:
    def test_basepath_prefix_and_body_param(self, tmp_path):
        # openapi.json 404s, the swagger doc lives at /v2/api-docs — the
        # probe loop must keep walking the well-known list until it hits.
        server = _ApiServer({"/v2/api-docs": ("json", SWAGGER2_SPEC)})
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr

            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert doc["specs"][0]["url"] == f"{server.base}/v2/api-docs"
            assert doc["specs"][0]["spec_type"] == "swagger2"

            rows = _endpoint_map(doc)
            assert rows[("/api/v1/pets", "GET")]["url"] == \
                f"{server.base}/api/v1/pets"
            assert rows[("/api/v1/pets", "POST")]["has_body"] is True
            pet = rows[("/api/v1/pets/{petId}", "GET")]
            assert pet["path_params"] == ["petId"]
            assert pet["url"] == f"{server.base}/api/v1/pets/{{petId}}"

            urls = (recon_dir / "urls" / "openapi_urls.txt").read_text() \
                .splitlines()
            assert urls == [
                f"{server.base}/api/v1/pets",
                f"{server.base}/api/v1/pets/{{petId}}",
            ]
        finally:
            server.stop()


# ---------------------------------------------------------------------------
# 3. Fail-clean: 404 / non-JSON / invalid JSON / missing live file
# ---------------------------------------------------------------------------

class TestFailClean:
    def _assert_empty_outputs(self, recon_dir: Path, proc):
        assert proc.returncode == 0, proc.stderr
        assert "0 specs found" in proc.stdout
        doc = json.loads(
            (recon_dir / "urls" / "openapi_endpoints.json").read_text())
        assert doc["specs"] == []
        assert doc["endpoints"] == []
        assert (recon_dir / "urls" / "openapi_urls.txt").read_text() == ""
        assert (recon_dir / "urls" / "openapi_params.txt").read_text() == ""

    def test_all_404(self, tmp_path):
        server = _ApiServer({})  # every well-known path 404s
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            self._assert_empty_outputs(recon_dir, _run_ingest(recon_dir))
        finally:
            server.stop()

    def test_non_json_html_body(self, tmp_path):
        server = _ApiServer({"/openapi.json": ("raw", "<html>404 page</html>")})
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            self._assert_empty_outputs(recon_dir, _run_ingest(recon_dir))
        finally:
            server.stop()

    def test_invalid_json_then_valid_on_next_wellknown_path(self, tmp_path):
        server = _ApiServer({
            "/openapi.json": ("raw", "{oops not json"),
            "/swagger.json": ("json", {
                "openapi": "3.0.0",
                "info": {"title": "late", "version": "1.0"},
                "paths": {"/ping": {"get": {"summary": "pong",
                                            "responses": {}}}},
            }),
        })
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr
            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert doc["specs"][0]["url"] == f"{server.base}/swagger.json"
            assert len(doc["endpoints"]) == 1
        finally:
            server.stop()

    def test_missing_live_file_is_clean(self, tmp_path):
        recon_dir = tmp_path / "recon"  # no live/urls.txt at all
        self._assert_empty_outputs(recon_dir, _run_ingest(recon_dir))


# ---------------------------------------------------------------------------
# 4. Scope safety: never escape the probed origin
# ---------------------------------------------------------------------------

class TestScopeSafety:
    def test_external_servers_and_unsafe_path_keys_rejected(self, tmp_path):
        hostile_spec = {
            "openapi": "3.0.2",
            "info": {"title": "hostile", "version": "1.0"},
            # External server URL — must be IGNORED, endpoints stay local.
            "servers": [{"url": "https://evil.example.com/api/v9"}],
            "paths": {
                "/users/{id}": {"get": {"summary": "ok",
                                        "responses": {}}},
                # Absolute URL path key + traversal — must be dropped.
                "https://other.example.net/steal": {"get": {
                    "summary": "nope", "responses": {}}},
                "/../etc/passwd": {"get": {"summary": "nope",
                                           "responses": {}}},
                "/etc/../escape": {"get": {"summary": "nope",
                                           "responses": {}}},
            },
        }
        server = _ApiServer({"/openapi.json": ("json", hostile_spec)})
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr

            all_out = "\n".join(p.read_text() for p in
                                (recon_dir / "urls").glob("openapi*"))
            assert "evil.example.com" not in all_out
            assert "other.example.net" not in all_out
            assert "/../" not in all_out

            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert len(doc["endpoints"]) == 1
            assert doc["endpoints"][0]["url"] == \
                f"{server.base}/users/{{id}}"
        finally:
            server.stop()

    def test_cross_origin_redirect_refused(self, tmp_path):
        # The spec path 302s to an external host: the redirect must NEVER be
        # fetched (strict no-off-scope policy) → clean 0-spec result.
        server = _ApiServer({
            "/openapi.json": ("redirect", "https://evil.example.com/openapi.json"),
        })
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr
            assert "0 specs found" in proc.stdout
            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert doc["endpoints"] == []
            all_out = (recon_dir / "urls" / "openapi_urls.txt").read_text()
            assert "evil.example.com" not in all_out
        finally:
            server.stop()

    def test_same_origin_redirect_is_followed(self, tmp_path):
        # Same-origin redirect (e.g. /api-docs → /openapi.json?v=2) is fine.
        server = _ApiServer({
            "/api-docs": ("redirect", f"/openapi.json"),
            "/openapi.json": ("json", OPENAPI3_SPEC),
        })
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir)
            assert proc.returncode == 0, proc.stderr
            doc = json.loads(
                (recon_dir / "urls" / "openapi_endpoints.json").read_text())
            assert doc["specs"][0]["url"] == f"{server.base}/openapi.json"
            assert len(doc["endpoints"]) == 6
        finally:
            server.stop()


# ---------------------------------------------------------------------------
# 5. Rate-limit coercion (PR #55 contract)
# ---------------------------------------------------------------------------

class TestRateLimitCoercion:
    @pytest.mark.parametrize("raw,expected", [
        ("5.0", 5), ("2.5", 3), ("5", 5), ("0.5", 1),
        ("0", oi.RATE_LIMIT_DEFAULT), ("-3", oi.RATE_LIMIT_DEFAULT),
        ("garbage", oi.RATE_LIMIT_DEFAULT), (None, oi.RATE_LIMIT_DEFAULT),
    ])
    def test_coerce_rate_limit(self, raw, expected):
        assert oi.coerce_rate_limit(raw) == expected

    def test_env_rate_limit_ceiling_applied(self, tmp_path):
        # RHODAWK_RATE_LIMIT="2.5" coerces to 3 — the ingest must not pass a
        # float-shaped ceiling downstream or pace at 0 req/s.
        server = _ApiServer({"/openapi.json": ("json", OPENAPI3_SPEC)})
        try:
            recon_dir = tmp_path / "recon"
            _write_live(recon_dir, [server.base])
            proc = _run_ingest(recon_dir,
                               env_extra={"RHODAWK_RATE_LIMIT": "2.5"})
            assert proc.returncode == 0, proc.stderr
            assert "1 spec(s)" in proc.stdout
        finally:
            server.stop()


# ---------------------------------------------------------------------------
# 6. recon_fusion.py: openapi_endpoints.json → recon_truth.json
# ---------------------------------------------------------------------------

class TestFusionIntegration:
    def _make_recon_dir(self, tmp_path) -> Path:
        """Recon dir with the four REQUIRED inputs present and parseable,
        so the fusion status is OK and any degradation observed is
        attributable to the OpenAPI document under test."""
        recon_dir = tmp_path / "recon" / "t.example.com"
        (recon_dir / "urls").mkdir(parents=True)
        (recon_dir / "subdomains").mkdir()
        (recon_dir / "live").mkdir()
        (recon_dir / "ports").mkdir()
        (recon_dir / "subdomains" / "all.txt").write_text("t.example.com\n")
        (recon_dir / "live" / "httpx_full.txt").write_text(
            "https://t.example.com [200] [Example] [nginx] [2048]\n")
        (recon_dir / "urls" / "all.txt").write_text(
            "https://t.example.com/blog\n")
        (recon_dir / "ports" / "nmap_greppable.txt").write_text(
            "Host: 93.184.216.34 () Ports: 80/open/tcp//http///\n")
        return recon_dir

    def _minimal_doc(self, base="http://127.0.0.1:3028") -> dict:
        return {
            "specs": [{"url": f"{base}/openapi.json", "spec_type": "openapi3",
                       "endpoint_count": 3}],
            "endpoints": [
                {"url": f"{base}/agents", "path": "/agents", "method": "GET",
                 "path_params": [], "query_params": [], "has_body": False,
                 "auth_required": False, "summary": "List agents"},
                {"url": f"{base}/admin/exec", "path": "/admin/exec",
                 "method": "POST", "path_params": [], "query_params": [],
                 "has_body": True, "auth_required": True,
                 "summary": "Execute admin command"},
                {"url": f"{base}/users/{{user_id}}/items",
                 "path": "/users/{user_id}/items", "method": "GET",
                 "path_params": ["user_id"], "query_params": ["limit"],
                 "has_body": False, "auth_required": False,
                 "summary": "List user items"},
            ],
        }

    def test_fuses_api_endpoints_into_truth(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = self._make_recon_dir(tmp_path)
        (recon_dir / "urls" / "openapi_endpoints.json").write_text(
            json.dumps(self._minimal_doc()))
        truth = rf.build_truth(recon_dir, "t.example.com")
        assert truth["counts"]["api_endpoints"] == 3
        assert len(truth["api_endpoints"]) == 3
        routes = {e["url"] for e in truth["api_endpoints"]}
        assert "http://127.0.0.1:3028/users/{user_id}/items" in routes
        post = next(e for e in truth["api_endpoints"]
                    if e["method"] == "POST")
        assert post["auth_required"] is True and post["has_body"] is True
        assert truth["input_integrity"]["urls/openapi_endpoints.json"] == "ok"
        # Optional input: present and parseable must NOT degrade the truth.
        assert truth["status"] == rf.STATUS_OK

    def test_absent_file_not_in_integrity_and_zero_count(self, tmp_path,
                                                         monkeypatch):
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = self._make_recon_dir(tmp_path)
        truth = rf.build_truth(recon_dir, "t.example.com")
        assert truth["counts"]["api_endpoints"] == 0
        assert truth["api_endpoints"] == []
        assert "urls/openapi_endpoints.json" not in truth["input_integrity"]

    def test_unparseable_doc_is_flagged_but_not_degrading(self, tmp_path,
                                                          monkeypatch):
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = self._make_recon_dir(tmp_path)
        (recon_dir / "urls" / "openapi_endpoints.json").write_bytes(
            b"\x00\x01binary-garbage")
        truth = rf.build_truth(recon_dir, "t.example.com")
        assert truth["counts"]["api_endpoints"] == 0
        assert truth["input_integrity"][
            "urls/openapi_endpoints.json"] == "unparseable"
        # Not a REQUIRED input → no DEGRADED stamp from this file alone.
        assert truth["status"] == rf.STATUS_OK

    def test_dedupes_rows_by_url_method(self, tmp_path, monkeypatch):
        monkeypatch.setattr(rf, "_missing_core_tools", lambda: [])
        recon_dir = self._make_recon_dir(tmp_path)
        doc = self._minimal_doc()
        doc["endpoints"].append(dict(doc["endpoints"][0]))  # exact duplicate
        (recon_dir / "urls" / "openapi_endpoints.json").write_text(
            json.dumps(doc))
        truth = rf.build_truth(recon_dir, "t.example.com")
        assert truth["counts"]["api_endpoints"] == 3


# ---------------------------------------------------------------------------
# 7. agent.py: _recon_truth_one_liner
# ---------------------------------------------------------------------------

class TestReconTruthOneLiner:
    def test_includes_api_endpoints_between_urls_and_open_ports(
            self, monkeypatch):
        monkeypatch.setattr(agent_mod, "_load_recon_truth", lambda d: {
            "status": "OK",
            "counts": {"live_hosts": 1, "unique_urls": 98,
                       "open_ports": 0, "api_endpoints": 97},
        })
        line = agent_mod._recon_truth_one_liner("t.example.com")
        assert line == ("recon_truth: status=OK live_hosts=1 urls=98 "
                        "api_endpoints=97 open_ports=0")

    def test_omitted_when_zero(self, monkeypatch):
        monkeypatch.setattr(agent_mod, "_load_recon_truth", lambda d: {
            "status": "OK",
            "counts": {"live_hosts": 2, "unique_urls": 5,
                       "open_ports": 1, "api_endpoints": 0},
        })
        assert agent_mod._recon_truth_one_liner("t.example.com") == \
            "recon_truth: status=OK live_hosts=2 urls=5 open_ports=1"

    def test_none_when_no_truth(self, monkeypatch):
        monkeypatch.setattr(agent_mod, "_load_recon_truth",
                            lambda d: None)
        assert agent_mod._recon_truth_one_liner("t.example.com") is None


# ---------------------------------------------------------------------------
# 8. Ephemeral-worker target selection (skills_loader)
# ---------------------------------------------------------------------------

class TestEphemeralWorkerTargetSelection:
    TRUTH = {
        "urls": [{"url": "https://t.example.com/"},
                 {"url": "https://t.example.com/blog"}],
        "api_endpoints": [
            {"url": "https://t.example.com/agents", "method": "GET",
             "path_params": [], "query_params": [], "has_body": False,
             "auth_required": False, "summary": "List agents"},
            {"url": "https://t.example.com/admin/exec", "method": "POST",
             "path_params": [], "query_params": [], "has_body": True,
             "auth_required": True, "summary": "Execute admin command"},
            {"url": "https://t.example.com/users/{user_id}/items",
             "method": "GET", "path_params": ["user_id"],
             "query_params": ["limit"], "has_body": False,
             "auth_required": False, "summary": "List user items"},
        ],
    }

    def test_mutating_auth_route_ranks_first(self):
        rows = sl.prioritized_endpoints(self.TRUTH, limit=40)
        assert rows, "prioritized_endpoints returned nothing"
        assert rows[0]["route"] == "https://t.example.com/admin/exec"
        assert rows[0]["method"] == "POST"

    def test_all_api_rows_present_and_flagged(self):
        rows = sl.prioritized_endpoints(self.TRUTH, limit=40)
        api_rows = [r for r in rows if r.get("api_spec")]
        assert len(api_rows) == 3
        assert {r["route"] for r in api_rows} >= {
            "https://t.example.com/admin/exec",
            "https://t.example.com/users/{user_id}/items",
        }
        # IDOR candidate rows carry their path params into the slice.
        idor = next(r for r in api_rows if r["path_params"])
        assert idor["path_params"] == ["user_id"]

    def test_slice_carries_openapi_fields(self):
        rows = sl.prioritized_endpoints(self.TRUTH, limit=40)
        slice_text = sl.endpoint_slice_from_truth(self.TRUTH, rows[0])
        assert '"method":"POST"' in slice_text
        assert '"auth_required":true' in slice_text
        assert '"has_body":true' in slice_text
        assert "admin/exec" in slice_text


# ---------------------------------------------------------------------------
# 9. read_recon_summary OpenAPI surface section
# ---------------------------------------------------------------------------

class TestReadReconSummarySurface:
    def _write_doc(self, recon_dir: Path, base="http://127.0.0.1:3028"):
        (recon_dir / "urls").mkdir(parents=True, exist_ok=True)
        (recon_dir / "urls" / "openapi_endpoints.json").write_text(
            json.dumps({
                "specs": [{"url": f"{base}/openapi.json",
                           "spec_type": "openapi3"}],
                "endpoints": [
                    {"url": f"{base}/agents", "path": "/agents",
                     "method": "GET", "path_params": [], "query_params": [],
                     "has_body": False, "auth_required": False,
                     "summary": "List agents"},
                    {"url": f"{base}/admin/exec", "path": "/admin/exec",
                     "method": "POST", "path_params": [], "query_params": [],
                     "has_body": True, "auth_required": True,
                     "summary": "Execute admin command"},
                ],
            }))

    def test_section_surfaces_spec_and_prioritized_routes(self, tmp_path):
        recon_dir = tmp_path / "recon"
        self._write_doc(recon_dir)
        section = agent_mod._openapi_surface_section(str(recon_dir))
        assert "openapi.json" in section
        assert "POST http://127.0.0.1:3028/admin/exec" in section
        # Mutating auth route is listed before the plain GET.
        assert section.index("/admin/exec") < section.index("/agents")
        # Untrusted-target-data envelope contract holds.
        assert "BEGIN UNTRUSTED recon:urls/openapi_endpoints.json" in section
        assert "END UNTRUSTED recon:urls/openapi_endpoints.json" in section
        assert "OpenAPI surface (2 endpoints" in section

    def test_absent_or_broken_doc_returns_empty(self, tmp_path):
        assert agent_mod._openapi_surface_section(str(tmp_path)) == ""
        recon_dir = tmp_path / "broken"
        (recon_dir / "urls").mkdir(parents=True)
        (recon_dir / "urls" / "openapi_endpoints.json").write_text("{nope")
        assert agent_mod._openapi_surface_section(str(recon_dir)) == ""


# ---------------------------------------------------------------------------
# 10. recon_engine.sh Phase 4 wiring (live server + hermetic stubs)
# ---------------------------------------------------------------------------

_HTTPX_STUB = """#!/bin/sh
if [ "$1" = "-version" ]; then
  echo "httpx 1.3.5 projectdiscovery"
  exit 0
fi
out=""; list=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2" ;;
    -l) list="$2" ;;
  esac
  shift
done
[ -n "$out" ] && [ -n "$list" ] || exit 0
while IFS= read -r h; do
  [ -z "$h" ] && continue
  echo "http://$h [200] [stub] [nginx] [10]"
done < "$list" > "$out"
exit 0
"""


class TestEnginePhase4Wiring:
    def test_spec_endpoints_reach_all_api_and_params_files(
            self, engine_env, tmp_path, monkeypatch):
        server = _ApiServer({"/openapi.json": ("json", OPENAPI3_SPEC)})
        try:
            # Override the harness httpx stub with one that emits FULL URLs
            # (real httpx prints scheme://host:port). subdomains/all.txt for
            # a local target already carries 127.0.0.1:<port>, so the stub
            # output lands on the local spec server.
            stub_bin = tmp_path / "stub-bin" / "httpx"
            stub_bin.write_text(_HTTPX_STUB)
            stub_bin.chmod(0o755)
            monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub_bin))

            target = f"127.0.0.1:{server.port}"
            proc = run_engine([target])
            out = proc.stdout + proc.stderr
            assert proc.returncode == 0, out[-3000:]
            assert "OpenAPI/Swagger ingestion: 1 spec(s), 6 endpoint(s)" in out

            recon_dir = Path(os.environ["RECON_OUT_DIR"])
            assert recon_dir.is_dir()

            all_urls = (recon_dir / "urls" / "all.txt").read_text()
            api_eps = (recon_dir / "urls" / "api_endpoints.txt").read_text()
            with_params = (recon_dir / "urls" / "with_params.txt") \
                .read_text()

            # Canonical template URLs reached the merged corpus...
            assert f"{server.base}/agents/{{agent_id}}" in all_urls
            # ...AND api_endpoints.txt via the explicit merge (the
            # (/api/|/v[0-9]+/|/graphql|/rest/) grep alone would MISS the
            # FastAPI routes /agents and /users/{user_id}/items).
            assert f"{server.base}/agents" in api_eps
            assert f"{server.base}/users/{{user_id}}/items" in api_eps
            # Query-param probe forms reached with_params.txt for
            # run_param_discovery.
            assert f"{server.base}/users/{{user_id}}/items?limit=1" \
                in with_params
            assert f"{server.base}/users/{{user_id}}/items?offset=1" \
                in with_params
        finally:
            server.stop()
