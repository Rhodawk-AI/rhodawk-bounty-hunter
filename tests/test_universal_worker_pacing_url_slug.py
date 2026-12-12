"""Regression tests for the 3 universal architectural bugs found in live VPS
testing (any web target x any LLM provider — no target/provider hardcoding).

Bugs pinned here (diagnosed against PR #61's worker-sweep hygiene branch):

 1. Provider-agnostic 429 cooldown & circuit breaker in
    ``EphemeralEndpointWorker.run()``: a rate-limited provider used to be hit
    endpoint-after-endpoint with ZERO cooldown (14+ consecutive 429s burned
    the whole sweep). Now: escalating cooldown (5s -> 15s -> 30s by default,
    ``Retry-After`` honored when the exception carries one), an optional
    inter-endpoint pacing hook (``RHODAWK_WORKER_PACE_S``, default 0), and a
    consecutive-429 circuit breaker that stops the sweep cleanly with
    ``rate_limited_abort: True`` in the summary. ``BudgetExceededError`` still
    propagates untouched and failed calls still log at $0.00 (tier=workhorse).

 2. Universal crawler-noise URL filter & REST scoring
    (``skills_loader.is_worker_noise_url`` / ``prioritized_endpoints``):
    beyond the named framework bundles, ANY static client-side script
    (.js/.mjs/.cjs/.ts/.tsx/.jsx — .map preserved), recursive relative-path
    crawler loops, minified-JS member-access tokens (/a.number/t.do) and
    IANA MIME-type path artifacts (/application/vnd.*, /text/plain, ...) are
    dropped BEFORE worker fan-out; ``/rest/`` joins the universal API-scoring
    keywords. All checks are strictly PATH-only so query-string payloads
    (?to=/x.png, ?q={{7*7}}) survive.

 3. Canonical host:port target slug for FINDINGS_DIR
    (``tools/hunt.py``): the scanner helpers joined the RAW domain into
    FINDINGS_DIR while agent/recon/telemetry key the run under the
    normalized slug (127.0.0.1:3001 -> 127.0.0.1_3001), splitting artifacts
    across two directories. Every FINDINGS_DIR construction now goes through
    the canonical ``tools.target_normalize.target_slug`` mapping, while
    ``RHODAWK_TARGET`` keeps carrying the real host:port for _scope_gate.sh.
"""

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"

for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools"), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent as agent_mod  # noqa: E402
import skills_loader as sl  # noqa: E402
from tools import hunt  # noqa: E402
from agent import (  # noqa: E402
    AgentTurnResponse, EphemeralEndpointWorker, HuntMemory, ReActAgent,
    TokenUsage, ToolDispatcher)
from tools.scope_checker import ScopeChecker  # noqa: E402


# ══════════════════════════════════════════════════════════════════════════════
# Shared fixtures / helpers
# ══════════════════════════════════════════════════════════════════════════════

_PACING_ENV_KEYS = (
    "RHODAWK_WORKER_429_COOLDOWN_S",
    "RHODAWK_WORKER_429_COOLDOWN_CAP_S",
    "RHODAWK_WORKER_MAX_CONSECUTIVE_429",
    "RHODAWK_WORKER_PACE_S",
)


@pytest.fixture
def pacing_env(monkeypatch):
    """Guaranteed-clean slate for the 429/pacing env knobs so tests exercise
    documented defaults (or explicitly set values) instead of inheriting
    whatever the surrounding process left behind."""
    saved = {k: os.environ.get(k) for k in _PACING_ENV_KEYS}
    for k in _PACING_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    yield
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


@pytest.fixture
def sleep_log(monkeypatch):
    """Capture every time.sleep() the worker issues — tests stay instant."""
    log = []
    monkeypatch.setattr(agent_mod.time, "sleep", lambda s: log.append(float(s)))
    return log


class _RateLimitError(Exception):
    """Provider-shaped rate-limit exception (duck-typed optional attrs)."""

    def __init__(self, msg="HTTP 429 Too Many Requests", status=None,
                 status_code=None, code=None, retry_after=None,
                 response=None):
        super().__init__(msg)
        if status is not None:
            self.status = status
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code
        if retry_after is not None:
            self.retry_after = retry_after
        if response is not None:
            self.response = response


class _ScriptedClient:
    """Deterministic provider client: each call consumes the next scripted
    outcome (Exception → raise; anything else → a finish tool-call turn).
    The last outcome repeats once the script is exhausted."""

    provider = "scripted-fixture"
    model = "universal-fix-fixture"

    def __init__(self, script):
        self.script = list(script)
        self.calls = 0

    def chat(self, messages, tools=None, temperature=0.1, max_tokens=1024,
             **kwargs):
        self.calls += 1
        idx = min(self.calls, len(self.script)) - 1
        outcome = self.script[idx]
        if isinstance(outcome, Exception):
            raise outcome
        return AgentTurnResponse(
            text="",
            tool_calls=[{"id": f"c{self.calls}", "name": "finish",
                         "arguments": {"verdict": "no findings"}}],
            usage=TokenUsage(prompt_tokens=64, completion_tokens=8),
            provider=self.provider, model=self.model, latency_ms=1)


def _make_agent(tmp_path, client, domain="target.com"):
    memory = HuntMemory(str(tmp_path / "session.json"))
    checker = ScopeChecker(domains=[domain])
    dispatcher = ToolDispatcher(domain, memory, scope_checker=checker)
    return ReActAgent(domain, memory, dispatcher, max_steps=15,
                      provider_client=client)


def _make_worker(tmp_path, client, monkeypatch, truth, domain="target.com"):
    agent = _make_agent(tmp_path, client, domain=domain)
    monkeypatch.setattr(agent_mod, "_load_recon_truth", lambda _d: truth)
    return EphemeralEndpointWorker(agent), agent


def _truth(n_endpoints=10):
    """n distinct hunt-worthy endpoints (no noise) from the crawler."""
    return {
        "urls": [{"url": f"https://t.example/api/resource/{i}?q=1",
                  "discovered_by": ["urls/katana.txt"]}
                 for i in range(n_endpoints)],
        "js_endpoints": [], "api_endpoints": [], "hosts": [],
    }


# ══════════════════════════════════════════════════════════════════════════════
# Bug 1 — provider-agnostic 429 cooldown & circuit breaker
# ══════════════════════════════════════════════════════════════════════════════

class TestRateLimitDetection:
    def test_message_and_attribute_shapes_are_detected(self):
        # Any provider's exception shape: plain message, status attribute,
        # status_code attribute, code-as-string.
        assert agent_mod._is_rate_limit_error(Exception("HTTP 429"))
        assert agent_mod._is_rate_limit_error(Exception("rate limit exceeded"))
        assert agent_mod._is_rate_limit_error(Exception("Too Many Requests"))
        assert agent_mod._is_rate_limit_error(Exception("client was rate-limited"))
        assert agent_mod._is_rate_limit_error(
            _RateLimitError("quota exhausted", status=429))
        assert agent_mod._is_rate_limit_error(
            _RateLimitError("quota", status_code=429))
        assert agent_mod._is_rate_limit_error(
            _RateLimitError("quota", status="429"))
        assert agent_mod._is_rate_limit_error(
            _RateLimitError("quota", code=429))

    def test_non_rate_limit_errors_are_not_detected(self):
        assert not agent_mod._is_rate_limit_error(Exception("HTTP 500"))
        assert not agent_mod._is_rate_limit_error(Exception("HTTP 401 unauthorized"))
        assert not agent_mod._is_rate_limit_error(Exception("connection refused"))
        assert not agent_mod._is_rate_limit_error(Exception("HTTP 1429"))
        assert not agent_mod._is_rate_limit_error(Exception("latency 4290ms"))
        assert not agent_mod._is_rate_limit_error(Exception("HTTP 503 overloaded"))
        assert not agent_mod._is_rate_limit_error(None)

    def test_retry_after_extraction(self):
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(retry_after=7)) == 7.0
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(retry_after="2.5")) == 2.5
        resp = type("R", (), {})()
        resp.headers = {"Retry-After": "9"}
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(response=resp)) == 9.0
        # absent / unparseable / negative → None (exponential fallback wins)
        assert agent_mod._rate_limit_retry_after(Exception("HTTP 429")) is None
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(retry_after="soon")) is None
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(retry_after=-3)) is None
        # hostile header clamped to the sane ceiling
        assert agent_mod._rate_limit_retry_after(
            _RateLimitError(retry_after=99999)) == 120.0

    def test_cooldown_ladder_default_5_15_30(self, pacing_env):
        cd = agent_mod._worker_429_cooldown
        assert cd(1, 5.0, 30.0) == 5.0
        assert cd(2, 5.0, 30.0) == 15.0
        assert cd(3, 5.0, 30.0) == 30.0
        assert cd(10, 5.0, 30.0) == 30.0  # clamped at cap

    def test_cooldown_ladder_custom_base_cap(self, pacing_env):
        cd = agent_mod._worker_429_cooldown
        assert cd(1, 2.0, 4.0) == 2.0
        assert cd(2, 2.0, 4.0) == 4.0   # 2 * 3 = 6 -> capped
        assert cd(3, 2.0, 4.0) == 4.0


class TestWorker429CircuitBreaker:
    def test_consecutive_429s_trip_breaker_and_report_abort(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        client = _ScriptedClient([_RateLimitError("HTTP 429")])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(10))
        summary = worker.run()
        # 3 consecutive 429 endpoints -> breaker trips, sweep halts cleanly
        assert summary["enabled"] is True
        assert summary["endpoints_visited"] == 3
        assert summary["rate_limited_abort"] is True
        assert client.calls == 3           # 10 endpoints available, only 3 hit
        assert sleep_log == [5.0, 15.0, 30.0]  # 5s -> 15s -> 30s default ladder

    def test_success_resets_consecutive_counter(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),   # ep1: streak 1, sleep 5
            "ok",                          # ep2: SUCCESS — counter resets
            _RateLimitError("HTTP 429"),   # ep3: streak 1 again, sleep 5
            _RateLimitError("HTTP 429"),   # ep4: streak 2, sleep 15
            _RateLimitError("HTTP 429"),   # ep5: streak 3 -> abort here
        ])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(10))
        summary = worker.run()
        assert summary["rate_limited_abort"] is True
        assert summary["endpoints_visited"] == 5  # recovery pushed abort to ep5
        assert client.calls == 5
        assert sleep_log == [5.0, 5.0, 15.0, 30.0]

    def test_non_rate_limit_errors_never_abort_or_sleep(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        client = _ScriptedClient([Exception("HTTP 503 overloaded")])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(6))
        summary = worker.run()
        assert summary["endpoints_visited"] == 6
        assert summary["rate_limited_abort"] is False
        assert sleep_log == []            # plain failures burn no cooldown

    def test_mixed_429_and_500_keeps_streak_until_success(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        # A struggling provider mixing 429s and 500s is still rate-limited in
        # practice: only a SUCCESS resets the consecutive-429 counter.
        client = _ScriptedClient([
            _RateLimitError("HTTP 429"),  # streak 1, sleep 5
            Exception("HTTP 500"),        # not a 429 -> streak kept, no sleep
            _RateLimitError("HTTP 429"),  # streak 2, sleep 15
            _RateLimitError("HTTP 429"),  # streak 3 -> abort
        ])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(10))
        summary = worker.run()
        assert summary["rate_limited_abort"] is True
        assert summary["endpoints_visited"] == 4
        assert sleep_log == [5.0, 15.0, 30.0]

    def test_retry_after_header_wins_over_ladder(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        resp = type("R", (), {})()
        resp.headers = {"Retry-After": "9"}
        client = _ScriptedClient([
            _RateLimitError("HTTP 429", response=resp),
            _RateLimitError("HTTP 429", retry_after="2.5"),
            _RateLimitError("HTTP 429"),
        ])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(10))
        summary = worker.run()
        assert summary["rate_limited_abort"] is True
        assert sleep_log == [9.0, 2.5, 30.0]  # Retry-After, Retry-After, cap

    def test_env_knobs_reconfigure_ladder_and_threshold(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        monkeypatch.setenv("RHODAWK_WORKER_429_COOLDOWN_S", "2")
        monkeypatch.setenv("RHODAWK_WORKER_429_COOLDOWN_CAP_S", "4")
        monkeypatch.setenv("RHODAWK_WORKER_MAX_CONSECUTIVE_429", "2")
        client = _ScriptedClient([_RateLimitError("HTTP 429")])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(10))
        summary = worker.run()
        assert summary["rate_limited_abort"] is True
        assert summary["endpoints_visited"] == 2
        assert sleep_log == [2.0, 4.0]    # base 2, 2*3=6 capped at 4

    def test_budget_exceeded_error_propagates_untouched(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        client = _ScriptedClient([agent_mod.BudgetExceededError("over $5/day")])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(6))
        with pytest.raises(agent_mod.BudgetExceededError):
            worker.run()
        assert sleep_log == []            # budget trip is not a rate limit

    def test_clean_sweep_reports_no_abort_and_paces_never(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        client = _ScriptedClient(["ok"])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(4))
        summary = worker.run()
        assert summary["rate_limited_abort"] is False
        assert summary["endpoints_visited"] == 4
        assert summary["turns"] == 4
        assert sleep_log == []            # default pace 0 -> instant

    def test_pacing_hook_sleeps_between_endpoints_only(
            self, tmp_path, monkeypatch, pacing_env, sleep_log):
        monkeypatch.setenv("RHODAWK_WORKER_PACE_S", "0.25")
        client = _ScriptedClient(["ok"])
        worker, _agent = _make_worker(tmp_path, client, monkeypatch, _truth(3))
        summary = worker.run()
        assert summary["endpoints_visited"] == 3
        assert sleep_log == [0.25, 0.25]  # between the 3 endpoints, not after


# ══════════════════════════════════════════════════════════════════════════════
# Bug 2 — universal crawler-noise URL filter & REST scoring
# ══════════════════════════════════════════════════════════════════════════════

class TestUniversalCrawlerNoiseFilter:
    NOISE_SCRIPTS = [
        # arbitrary static client-side scripts of ANY name (not just framework
        # bundles) — mined offline by secrets_hunter.sh / JS analyzers instead
        "https://t.example/Zone.js",
        "https://t.example/about.component-IIqZi-j4.js",
        "https://t.example/application/scripts.js",
        "https://t.example/assets/i18n/en.4f8a12.js",
        "https://t.example/inline.mjs",
        "https://t.example/vendor/util.cjs",
        "https://t.example/admin/dashboard.ts",
        "https://t.example/admin/dashboard.tsx",
        "https://t.example/widgets/share.jsx",
        "https://t.example/bundle.js?v=12",          # query does not rescue it
        "https://t.example/nested/dir/app.js/",
    ]

    KEEP_SCRIPTS = [
        "https://t.example/js/app.js.map",           # source maps stay
        "https://t.example/bundles/main.min.js.map?ver=7",
        "https://t.example/main.js.map",
    ]

    NOISE_LOOPS = [
        "https://t.example/.well-known/csaf/3000/.well-known/csaf/advisories",
        "https://t.example/assets/i18n/assets/public/assets/public/users",
        "https://t.example/a/b/x/a/b",
        "https://t.example/x/same/same/same",
        "/.well-known/csaf/latest/.well-known/csaf/latest.json",
    ]

    KEEP_LOOPS = [
        "https://t.example/products/1/reviews/2",
        "https://t.example/rest/category/electronics/product/42",
        "https://t.example/api/v2/users/7/orders/3",
        "https://t.example/page/2",
    ]

    NOISE_MIME = [
        "https://t.example/application/vnd.ms-word.do",
        "https://t.example/application/vnd.openxmlformats-officedocument."
        "wordprocessingml.do",
        "https://t.example/application/json",
        "https://t.example/application/octet-stream",
        "https://t.example/text/plain",
        "https://t.example/text/html",
        "https://t.example/multipart/form-data",
        "https://t.example/image/png",
        "https://t.example/image/svg+xml",
        "https://t.example/font/woff2",
        "https://t.example/audio/mpeg",
        "https://t.example/video/mp4",
        "https://t.example/application/x-www-form-urlencoded",
    ]

    KEEP_MIME = [
        # real routes that merely LOOK MIME-adjacent: pair-matching keeps
        # subtype-less / different-subtype segments huntable
        "https://t.example/api/image/upload",
        "https://t.example/application/settings",
        "https://t.example/application/config.json",
        "https://t.example/rest/text/search",
        "https://t.example/video/123",
        "https://t.example/cdn/image/user-avatars/7",
    ]

    NOISE_TOKENS = [
        "https://t.example/a.number/t.do",
        "https://t.example/e.config",
        "https://t.example/x/foo/t.do",
    ]

    KEEP_TOKENS = [
        "https://t.example/x.json",        # single-letter stem, real ext
        "https://t.example/login.do",      # multi-char stem -> real route
        "https://t.example/download/report.pdf",
    ]

    QUERY_PAYLOADS = [
        "https://t.example/redirect?to=/x.png",
        "https://t.example/search?q={{7*7}}",
        "https://t.example/redirect?next=/assets/logo.css",
        "https://t.example/proxy?url=http://x.example/app.js",
        "https://t.example/api/render?tpl=${session}",
    ]

    def test_static_scripts_of_any_name_dropped_maps_kept(self):
        for u in self.NOISE_SCRIPTS:
            assert sl.is_worker_noise_url(u), f"script not dropped: {u}"
        for u in self.KEEP_SCRIPTS:
            assert not sl.is_worker_noise_url(u), f".map wrongly dropped: {u}"

    def test_recursive_crawler_loops_dropped_normal_paths_kept(self):
        for u in self.NOISE_LOOPS:
            assert sl.is_worker_noise_url(u), f"loop not dropped: {u}"
        for u in self.KEEP_LOOPS:
            assert not sl.is_worker_noise_url(u), f"legit path dropped: {u}"

    def test_mime_type_artifacts_dropped_lookalikes_kept(self):
        for u in self.NOISE_MIME:
            assert sl.is_worker_noise_url(u), f"MIME artifact kept: {u}"
        for u in self.KEEP_MIME:
            assert not sl.is_worker_noise_url(u), f"legit route dropped: {u}"

    def test_js_member_token_artifacts_dropped_files_kept(self):
        for u in self.NOISE_TOKENS:
            assert sl.is_worker_noise_url(u), f"token artifact kept: {u}"
        for u in self.KEEP_TOKENS:
            assert not sl.is_worker_noise_url(u), f"file path dropped: {u}"

    def test_query_string_payloads_always_survive(self):
        """PATH-only contract: a query that LOOKS like noise must never sink
        an interactive endpoint (open-redirect / SSTI / SSRF candidates)."""
        for u in self.QUERY_PAYLOADS:
            assert not sl.is_worker_noise_url(u), f"payload dropped: {u}"

    def test_fanout_drops_hashed_component_js_keeps_endpoints(self):
        """End-to-end: the live-VPS junk classes are all gone from
        prioritized_endpoints while real endpoints and payloads survive."""
        truth = {
            "urls": [
                {"url": "https://t.example/Zone.js", "discovered_by": []},
                {"url": "https://t.example/about.component-IIqZi-j4.js",
                 "discovered_by": []},
                {"url": "https://t.example/application/scripts.js",
                 "discovered_by": []},
                {"url": "https://t.example/.well-known/csaf/3000/"
                        ".well-known/csaf/advisories", "discovered_by": []},
                {"url": "https://t.example/assets/i18n/assets/public/assets"
                        "/public/users", "discovered_by": []},
                {"url": "https://t.example/application/vnd.ms-word.do",
                 "discovered_by": []},
                {"url": "https://t.example/a.number/t.do",
                 "discovered_by": []},
                {"url": "https://t.example/main.js.map", "discovered_by": []},
                {"url": "https://t.example/redirect?to=/x.png",
                 "discovered_by": []},
                {"url": "https://t.example/rest/products/search?q=apple",
                 "discovered_by": []},
                {"url": "https://t.example/api/Users/2", "discovered_by": []},
            ],
            "js_endpoints": [], "api_endpoints": [], "hosts": [],
        }
        eps = sl.prioritized_endpoints(truth, limit=40)
        routes = [e["route"] for e in eps]
        joined = " | ".join(routes)
        for junk in ("Zone.js", "component-IIqZi-j4", "scripts.js",
                     ".well-known/csaf/3000", "assets/i18n", "vnd.ms-word",
                     "a.number", "t.do"):
            assert junk not in joined, f"junk fanned out: {junk}"
        assert any("main.js.map" in r for r in routes)
        assert any("/redirect?to=/x.png" in r for r in routes)
        assert any("/rest/products/search" in r for r in routes)
        assert any("/api/Users/2" in r for r in routes)
        assert len(eps) == 4

    def test_rest_scoring_ranks_rest_routes_first(self):
        """`/rest/` scores alongside api/graphql//v1//v2//v3 as a universal
        REST convention: the REST route outranks an otherwise-equal plain
        route and both survive."""
        truth = {
            "urls": [
                {"url": "https://t.example/zzzplainpage", "discovered_by": []},
                {"url": "https://t.example/rest/products/search",
                 "discovered_by": []},
            ],
            "js_endpoints": [], "api_endpoints": [], "hosts": [],
        }
        eps = sl.prioritized_endpoints(truth, limit=10)
        assert len(eps) == 2
        assert "/rest/" in eps[0]["route"]
        assert "zzzplainpage" in eps[1]["route"]

    def test_repeated_chunk_bundles_still_collapse_to_zero(self):
        truth = {"urls": [
            {"url": f"https://t.example/assets/i18n/assets/chunk-ABC{i}.js",
             "discovered_by": []} for i in range(10)],
            "js_endpoints": [], "api_endpoints": [], "hosts": []}
        assert sl.prioritized_endpoints(truth, limit=40) == []


# ══════════════════════════════════════════════════════════════════════════════
# Bug 3 — canonical host:port target slug for FINDINGS_DIR
# ══════════════════════════════════════════════════════════════════════════════

class _FakeProc:
    returncode = 0

    def wait(self, timeout=None):
        return 0


class TestFindingsDirHostPortSlug:
    @pytest.fixture
    def findings_home(self, monkeypatch, tmp_path):
        home = tmp_path / "home"
        findings = home / "findings"
        monkeypatch.setattr(hunt, "FINDINGS_DIR", str(findings))
        return findings

    # ── slug helper contract ────────────────────────────────────────────
    def test_slug_normalizes_host_port_like_recon_agent_telemetry(self):
        assert hunt._findings_slug("127.0.0.1:3001") == "127.0.0.1_3001"
        assert hunt._findings_slug("api.example.com:8443") == \
            "api.example.com_8443"
        assert hunt._findings_slug("localhost:3000") == "localhost_3000"
        # portless targets keep the bare-host name (same mapping everywhere)
        assert hunt._findings_slug("example.com") == "example.com"
        assert hunt._findings_slug("scan.internal") == "scan.internal"

    def test_slug_rejects_traversal_and_garbage(self):
        for bad in ("", "../evil", "a/b", "..", "a\\b"):
            with pytest.raises(ValueError):
                hunt._findings_slug(bad)

    def test_resolve_findings_dir_creates_normalized_dir(self, findings_home):
        d = hunt._resolve_findings_dir("127.0.0.1:3001", create=True)
        assert d == str(findings_home / "127.0.0.1_3001")
        assert (findings_home / "127.0.0.1_3001").is_dir()
        # no colon directory ever appears
        assert not (findings_home / "127.0.0.1:3001").exists()

    def test_write_pointer_uses_normalized_slug(self, findings_home):
        path = hunt._write_pointer("127.0.0.1:3001", "secrets", ["hi"])
        assert Path(path) == findings_home / "127.0.0.1_3001" / \
            "secrets_summary.txt"
        assert (findings_home / "127.0.0.1_3001" / "secrets_summary.txt") \
            .read_text(encoding="utf-8").strip() == "hi"

    # ── scanner helpers write under the canonical slug ──────────────────
    @pytest.fixture
    def scan_env(self, monkeypatch, tmp_path):
        """Scope gate + scanner plumbing stubbed so the helpers run their
        path logic without spawning real scanners."""
        # hunt.py runners use setdefault for RHODAWK_TARGET (PR #61 contract):
        # a value leaked by another test module must not shadow the run
        # target under test — clean the slate exactly like
        # test_worker_sweep_hygiene.py does.
        for k in ("RHODAWK_TARGET", "RHODAWK_SCOPE_MANIFEST",
                  "RHODAWK_RATE_LIMIT"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setattr(hunt, "_scope_blocks_target", lambda d: False)
        recon = tmp_path / "recon"
        recon.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda d: str(recon))
        captured = {}

        def fake_popen(cmd, shell=False, cwd=None, env=None,
                       start_new_session=False):
            captured["cmd"] = cmd
            captured["env"] = dict(env or {})
            return _FakeProc()

        monkeypatch.setattr(hunt.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(hunt, "run_cmd",
                            lambda cmd, **kw: (True, "{\"results\": []}"))
        return captured, recon

    def test_secret_hunt_writes_under_host_port_and_keeps_real_target(
            self, findings_home, scan_env):
        captured, _recon = scan_env
        ok = hunt.run_secret_hunt("127.0.0.1:3001")
        assert ok is True
        out_dir = captured["env"]["SECRETS_OUT_DIR"]
        assert out_dir.startswith(
            str(findings_home / "127.0.0.1_3001") + os.sep)
        assert "127.0.0.1:3001" not in out_dir      # never the raw colon path
        # scope-gate contract keeps the REAL host:port for _scope_gate.sh
        assert captured["env"]["RHODAWK_TARGET"] == "127.0.0.1:3001"
        # pointer file lands under the SAME normalized slug
        assert (findings_home / "127.0.0.1_3001" /
                "secrets_summary.txt").is_file()
        assert not (findings_home / "127.0.0.1:3001").exists()

    def _write_urls(self, recon: Path):
        urls = recon / "urls"
        urls.mkdir(parents=True, exist_ok=True)
        (urls / "with_params.txt").write_text(
            "https://127.0.0.1:3001/search?q=1\n", encoding="utf-8")

    def test_param_discovery_writes_under_host_port(
            self, findings_home, scan_env):
        captured, recon = scan_env
        self._write_urls(recon)
        ok = hunt.run_param_discovery("127.0.0.1:3001")
        assert ok is True
        out_dir = captured["env"]["PARAM_OUT_DIR"]
        assert out_dir.startswith(
            str(findings_home / "127.0.0.1_3001") + os.sep)
        assert "127.0.0.1:3001" not in out_dir
        assert captured["env"]["RHODAWK_TARGET"] == "127.0.0.1:3001"

    def test_post_param_discovery_writes_under_host_port(
            self, findings_home, scan_env):
        captured, recon = scan_env
        self._write_urls(recon)
        ok = hunt.run_post_param_discovery("api.example.com:8443")
        assert ok is True
        out_dir = captured["env"]["PARAM_OUT_DIR"]
        assert out_dir.startswith(
            str(findings_home / "api.example.com_8443") + os.sep)
        assert "api.example.com:8443" not in out_dir
        assert captured["env"]["RHODAWK_TARGET"] == "api.example.com:8443"

    def test_cms_exploit_uses_slug_but_passes_real_target_to_scanner(
            self, findings_home, scan_env):
        captured, _recon = scan_env
        ok = hunt.run_cms_exploit("127.0.0.1:3001")
        assert ok is True
        out_dir = captured["env"]["CVE_OUT_DIR"]
        assert out_dir.startswith(
            str(findings_home / "127.0.0.1_3001") + os.sep)
        assert "127.0.0.1:3001" not in out_dir
        # the scanner itself still receives the REAL host:port target
        assert captured["cmd"][-1] == "127.0.0.1:3001"

    def test_cors_results_land_under_slug(self, findings_home, scan_env):
        _captured, recon = scan_env
        live = recon / "live"
        live.mkdir(parents=True, exist_ok=True)
        (live / "urls.txt").write_text(
            "https://127.0.0.1:3001/\n", encoding="utf-8")
        ok = hunt.run_cors_check("127.0.0.1:3001")
        assert ok is True
        assert (findings_home / "127.0.0.1_3001" / "cors" /
                "results.json").is_file()
        assert not (findings_home / "127.0.0.1:3001").exists()

    def test_sqlmap_request_file_slug_and_adhoc_fallback(
            self, findings_home, monkeypatch, tmp_path):
        monkeypatch.setattr(hunt, "shutil_which", lambda _: "/usr/bin/sqlmap")
        monkeypatch.setattr(hunt, "run_cmd",
                            lambda cmd, **kw: (True, "no injectable here"))
        request_file = tmp_path / "req.txt"
        request_file.write_text("GET / HTTP/1.1\nHost: x\n\n",
                                encoding="utf-8")
        ok = hunt.run_sqlmap_request_file(str(request_file),
                                          domain="api.example.com:8443")
        assert ok is True
        assert (findings_home / "api.example.com_8443" / "sqlmap" /
                "request_file_scan.txt").is_file()
        # empty domain keeps the historical adhoc bucket
        ok = hunt.run_sqlmap_request_file(str(request_file), domain="")
        assert ok is True
        assert (findings_home / "adhoc" / "sqlmap" /
                "request_file_scan.txt").is_file()
