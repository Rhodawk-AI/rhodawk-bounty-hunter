"""Regression tests for the 3 ephemeral worker-sweep bugs (live rhodawk-agent QA).

Bugs pinned here (all diagnosed against main after PR #60):

 1. Ephemeral worker child scripts lose the scope manifest: ``rhodawk-agent
    --target 127.0.0.1:3001 --scope juice-shop`` verified the compiled
    manifest IN-PROCESS but never exported ``RHODAWK_SCOPE_MANIFEST`` /
    the normalized target, so every scanner subprocess spawned through
    ``safe_scanner_env()`` resolved nothing and the shell gate failed closed
    with ``target '<none>'`` (list-mode calls like ``param_discovery.sh -l``
    pass an empty target argument too). The fix exports the VERIFIED manifest
    path + target at scope-verification time and teaches ``_scope_gate.sh``
    to fall back to ``RHODAWK_TARGET`` — fail-closed behavior is unchanged.
 2. Negative/status lines and artifact headers filed as leads:
    ``_classify_obs`` used to push ``No HIGH/CRITICAL findings...``,
    ``cors: OK`` and ``=== cors_summary.txt ===`` into ``lead_board``
    (plus the ``[<tool> completed in ...s]`` footer), and every worker turn
    re-printed ``[!] lead already exists (same skill+evidence)`` noise.
    Only lines with an actual finding indicator create leads now, and
    duplicate suppression is quiet on the agent path.
 3. Unfiltered JS template-literal and static-asset URLs inflating worker
    sweeps: katana over an Angular SPA emitted ``/%7B%7Bhref%7D%7D/...``,
    ``/%60+...%60/...``, ``/%5C/assets/...``, ``styles.css``, favicon/woff
    assets and ``chunk-*.js`` bundles; the ephemeral sweep fanned out on all
    of them. ``prioritized_endpoints`` (the single worker dispatch point)
    now sanitizes and dedupes normalized endpoint paths BEFORE fan-out.
"""

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RHODAWK_DIR = REPO_ROOT / "rhodawk"
GATE = RHODAWK_DIR / "tools" / "_scope_gate.sh"

for _p in (str(RHODAWK_DIR), str(RHODAWK_DIR / "tools"), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent as agent_mod  # noqa: E402
import lead_board as lb_mod  # noqa: E402
import skills_loader as sl  # noqa: E402
from tools import hunt  # noqa: E402
import tools.lead_board as pkg_lb  # noqa: E402


_SCOPE_ENV_KEYS = ("RHODAWK_SCOPE_MANIFEST", "RHODAWK_TARGET", "RHODAWK_RATE_LIMIT")


@pytest.fixture
def clean_scope_env(monkeypatch, tmp_path):
    """Isolated RHODAWK_HOME + a guaranteed-clean worker-scope env slate.

    agent._load_scope_from_manifest() intentionally mutates os.environ (the
    whole point of the fix) and uses setdefault for the target/rate-limit,
    so OTHER test modules leaking RHODAWK_TARGET / RHODAWK_RATE_LIMIT into
    the process env would silently win over the values under test. The
    fixture deletes all three before each test and restores the parent
    process values afterwards."""
    monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "rhodawk-home"))
    saved = {k: os.environ.get(k) for k in _SCOPE_ENV_KEYS}
    for k in _SCOPE_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    yield tmp_path / "rhodawk-home"
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _write_manifest(home: Path, handle: str = "juice-shop",
                    allow=("127.0.0.1/32", "localhost")) -> Path:
    from contracts.scope import CompiledScopeManifest
    scope_dir = home / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    manifest = CompiledScopeManifest(
        program_handle=handle,
        program_name="local authorized lab",
        allow_patterns=list(allow),
        max_rps=10.0,
    )
    path = scope_dir / f"{handle}_compiled_scope.json"
    manifest.save(path)
    return path


# ══════════════════════════════════════════════════════════════════════════════
# Bug 1 — scope manifest + target propagate to every worker child
# ══════════════════════════════════════════════════════════════════════════════

class TestScopeManifestPropagation:
    def test_verified_manifest_exported_to_os_environ(self, clean_scope_env):
        """--scope <handle>: the verified compiled manifest path and the
        normalized run target land in os.environ so safe_scanner_env()
        forwards them to EVERY scanner subprocess (never '<none>')."""
        home = clean_scope_env
        mpath = _write_manifest(home)
        checker, path = agent_mod._load_scope_from_manifest(
            "juice-shop", "127.0.0.1:3001")
        assert path == str(mpath)
        assert os.environ["RHODAWK_SCOPE_MANIFEST"] == str(mpath)
        assert os.environ["RHODAWK_TARGET"] == "127.0.0.1:3001"
        # PR #55 contract must keep holding: integer rate-limit string.
        assert os.environ["RHODAWK_RATE_LIMIT"] == "10"

    def test_child_scanner_env_inherits_manifest_and_target(self, clean_scope_env):
        from tools.credentials import safe_scanner_env
        home = clean_scope_env
        mpath = _write_manifest(home)
        agent_mod._load_scope_from_manifest("juice-shop", "127.0.0.1:3001")
        env = safe_scanner_env()
        assert env.get("RHODAWK_SCOPE_MANIFEST") == str(mpath)
        assert env.get("RHODAWK_TARGET") == "127.0.0.1:3001"

    def test_refusals_never_export_the_manifest(self, clean_scope_env):
        """Missing / metadata-target manifest refusals must NOT export
        RHODAWK_SCOPE_MANIFEST — a refused run leaves no child authority."""
        home = clean_scope_env
        mpath = _write_manifest(home)
        with pytest.raises(agent_mod._ScopeRefusal):
            agent_mod._load_scope_from_manifest("no-such-handle", "127.0.0.1:3001")
        assert os.environ.get("RHODAWK_SCOPE_MANIFEST") is None
        with pytest.raises(agent_mod._ScopeRefusal):
            agent_mod._load_scope_from_manifest(str(mpath), "169.254.169.254")
        assert os.environ.get("RHODAWK_SCOPE_MANIFEST") is None

    def test_verified_manifest_outranks_inherited_env_value(self, clean_scope_env,
                                                           monkeypatch):
        """A stale/tampered RHODAWK_SCOPE_MANIFEST inherited from the shell is
        overwritten with the agent's verified path (same precedence contract
        as engine.py's child_env assignment)."""
        home = clean_scope_env
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", "/nonexistent/stale.json")
        mpath = _write_manifest(home)
        agent_mod._load_scope_from_manifest("juice-shop", "127.0.0.1:3001")
        assert os.environ["RHODAWK_SCOPE_MANIFEST"] == str(mpath)

    def test_gate_resolves_manifest_from_env_with_empty_target(self, tmp_path,
                                                               monkeypatch):
        """THE live bug: list-mode gate calls (param_discovery.sh -l, 
        secrets_hunter.sh --js-bundle) pass "" as the target. With the
        verified manifest exported in the environment the gate now
        ACTIVATES (rc=0) instead of failing closed with '<none>'."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        mpath = _write_manifest(tmp_path, handle="lab")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(mpath))
        proc = subprocess.run(
            ["bash", "-c",
             f'. "{GATE}"; rhodawk_scope_gate_init "" ""; echo "rc=$?"'],
            capture_output=True, text=True, timeout=60)
        assert "rc=0" in proc.stdout, proc.stderr
        assert str(mpath) in proc.stdout

    def test_gate_falls_back_to_rhodawk_target_for_resolution(self, tmp_path,
                                                              monkeypatch):
        """No manifest env: the gate may still resolve the operator's
        target-derived compiled manifest (<home>/recon/<host>/scope/) via the
        RHODAWK_TARGET fallback — the handle-keyed manifest for the SAME
        target resolves through the shared Python auto-matcher."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        mpath = _write_manifest(tmp_path, handle="lab")
        recon_scope = tmp_path / "recon" / "127.0.0.1" / "scope"
        recon_scope.mkdir(parents=True)
        (recon_scope / "compiled_scope.json").write_text(mpath.read_text())
        monkeypatch.setenv("RHODAWK_TARGET", "127.0.0.1:3001")
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        proc = subprocess.run(
            ["bash", "-c",
             f'. "{GATE}"; rhodawk_scope_gate_init "" ""; echo "rc=$?"'],
            capture_output=True, text=True, timeout=60)
        assert "rc=0" in proc.stdout, proc.stderr

    def test_gate_fail_closed_message_shows_real_target_not_none(self, tmp_path,
                                                                 monkeypatch):
        """With RHODAWK_TARGET propagated but NO manifest resolvable, the gate
        still fails closed (rc=3) — the message names the real target instead
        of '<none>' so the operator sees WHAT to authorize."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setenv("RHODAWK_TARGET", "127.0.0.1:3001")
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        proc = subprocess.run(
            ["bash", "-c",
             f'. "{GATE}"; rhodawk_scope_gate_init "" ""; echo "rc=$?"'],
            capture_output=True, text=True, timeout=60)
        assert "rc=3" in proc.stdout
        assert "127.0.0.1:3001" in proc.stderr
        assert "<none>" not in proc.stderr
        assert "0 probes sent" in proc.stderr

    def test_gate_fail_closed_unchanged_without_any_target(self, tmp_path,
                                                           monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.delenv("RHODAWK_TARGET", raising=False)
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        proc = subprocess.run(
            ["bash", "-c",
             f'. "{GATE}"; rhodawk_scope_gate_init "" ""; echo "rc=$?"'],
            capture_output=True, text=True, timeout=60)
        assert "rc=3" in proc.stdout
        assert "<none>" in proc.stderr

    def test_metadata_target_still_hard_blocked_with_env_target(self, tmp_path,
                                                                monkeypatch):
        """Containment guard: 169.254.169.254 stays forbidden even when
        RHODAWK_TARGET / a manifest env would otherwise authorize a run."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        mpath = _write_manifest(tmp_path, handle="lab")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(mpath))
        monkeypatch.setenv("RHODAWK_TARGET", "169.254.169.254")
        proc = subprocess.run(
            ["bash", "-c",
             f'. "{GATE}"; rhodawk_scope_gate_init "" ""; echo "rc=$?"'],
            capture_output=True, text=True, timeout=60)
        assert "rc=3" in proc.stdout
        assert "link-local/cloud metadata target forbidden" in proc.stderr

    def test_hunt_list_mode_runners_propagate_target_to_child_env(
            self, tmp_path, monkeypatch):
        """hunt.py runners that spawn gate-bearing scripts in LIST mode
        (no target argv) forward the run target in the child env."""
        # hunt.py uses setdefault — a value leaked by another test module
        # must not shadow the run target under test.
        monkeypatch.delenv("RHODAWK_TARGET", raising=False)
        recon_dir = tmp_path / "recon" / "127.0.0.1_3001"
        (recon_dir / "urls").mkdir(parents=True)
        (recon_dir / "urls" / "with_params.txt").write_text(
            "https://127.0.0.1:3001/api/search?q=1\n")
        (recon_dir / "live").mkdir()
        (recon_dir / "live" / "urls.txt").write_text(
            "https://127.0.0.1:3001/\n")
        (recon_dir / "js").mkdir()
        (recon_dir / "js" / "endpoints.txt").write_text("/rest/user\n")

        captured: list = []

        class FakeProc:
            def __init__(self):
                self.returncode = 0

            def wait(self, timeout=None):
                return 0

        def fake_popen(cmd, shell=False, cwd=None, env=None, **kwargs):
            captured.append((cmd, dict(env or {})))
            return FakeProc()

        monkeypatch.setattr(hunt.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(hunt, "_scope_blocks_target", lambda d: False)
        monkeypatch.setattr(hunt, "_resolve_recon_dir", lambda d: str(recon_dir))
        monkeypatch.setattr(hunt, "FINDINGS_DIR", str(tmp_path / "findings"))

        assert hunt.run_param_discovery("127.0.0.1:3001") is True
        assert hunt.run_post_param_discovery("127.0.0.1:3001") is True
        assert hunt.run_secret_hunt("127.0.0.1:3001") is True

        assert len(captured) == 3
        for cmd, env in captured:
            assert env.get("RHODAWK_TARGET") == "127.0.0.1:3001", cmd


# ══════════════════════════════════════════════════════════════════════════════
# Bug 2 — negative banners / status lines / headers are never leads
# ══════════════════════════════════════════════════════════════════════════════

@pytest.fixture
def dispatcher(tmp_path, monkeypatch):
    """ToolDispatcher with the lead ledger isolated in tmp_path (both module
    identities patched — agent imports tools.lead_board, tests may import
    lead_board top-level)."""
    home = tmp_path / "rhodawk-home"
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    leads_dir = str(tmp_path / "leads")
    pkg_lb.LEADS_DIR = leads_dir
    lb_mod.LEADS_DIR = leads_dir
    from agent import HuntMemory, ToolDispatcher
    mem = HuntMemory(str(tmp_path / "session.json"))
    yield ToolDispatcher("127.0.0.1:3001", mem), mem
    pkg_lb.LEADS_DIR = lb_mod.LEADS_DIR  # restore for other tests


def _ledger_path():
    return Path(lb_mod.LEADS_DIR) / "127.0.0.1_3001.jsonl"


class TestLeadHygiene:
    JUNK_OBS = (
        "=== cors_summary.txt ===\n"
        "cors: OK\n"
        "No HIGH/CRITICAL findings in artifacts (check logs above for details).\n"
        "[run_cors_check completed in 12s]"
    )

    def test_negative_banner_status_and_header_never_become_leads(self, dispatcher):
        """The exact live-run junk: all three lines + the tool footer must
        create NO candidate and NO lead_board row."""
        d, mem = dispatcher
        d._classify_obs("run_cors_check", self.JUNK_OBS)
        assert mem.candidate_leads == []
        assert not _ledger_path().exists()

    def test_structural_line_classifier(self, dispatcher):
        d, _ = dispatcher
        f = d._is_negative_or_structural_line
        # never-leads
        assert f("=== cors_summary.txt ===")
        assert f("=== LEAD BOARD: t — 3 leads ===")
        assert f("cors: OK")
        assert f("nuclei: PASS")
        assert f("No HIGH/CRITICAL findings in artifacts (check logs above for details).")
        assert f("no findings")
        assert f("0 hits")
        assert f("nothing found")
        assert f("[run_cors_check completed in 12s]")
        assert f("[run_recon completed in enclave in 300.0s]")
        assert f("")
        # genuine finding indicators must survive
        assert not f("CORS misconfiguration found on /api/data — ACAO: * with credentials")
        assert not f("Open redirect found: /redirect?next=//evil.example")
        assert not f("3 HIGH findings (see nuclei.txt)")
        assert not f("SQL injection: parameter 'id' is injectable")
        assert not f("Exposed .git directory at https://t.example/.git/HEAD")

    def test_genuine_finding_still_creates_candidate_and_lead(self, dispatcher):
        d, mem = dispatcher
        obs = ("=== cors_summary.txt ===\n"
               "cors: OK\n"
               "CORS misconfiguration found on https://127.0.0.1:3001/api/data "
               "— ACAO: * with credentials\n"
               "[run_cors_check completed in 12s]")
        d._classify_obs("run_cors_check", obs)
        assert len(mem.candidate_leads) == 1
        assert mem.candidate_leads[0]["skill"] == "hunt-cors"
        leads = [json.loads(l) for l in _ledger_path().read_text().splitlines()]
        assert len(leads) == 1
        assert leads[0]["skill"] == "hunt-cors"
        assert "ACAO" in leads[0]["evidence"]

    def test_positive_line_found_in_mixed_output(self, dispatcher):
        """A sweep artifact with junk AND one real hit files exactly one lead
        pointing at the real hit."""
        d, mem = dispatcher
        obs = ("=== sqli_summary.txt ===\n"
               "sqli: no hits\n"
               "injectable parameter 'id' on /api/v2/users\n"
               "[run_vuln_scan completed in 42s]")
        d._classify_obs("run_vuln_scan", obs)
        assert len(mem.candidate_leads) == 1
        leads = [json.loads(l) for l in _ledger_path().read_text().splitlines()]
        assert any("injectable" in l["evidence"] for l in leads)
        assert not any("no hits" in l["evidence"] for l in leads)

    def test_duplicate_suppression_is_quiet_on_agent_path(self, dispatcher,
                                                          capsys):
        """Re-classifying the same finding must NOT print
        '[!] lead already exists (same skill+evidence)' once per worker turn."""
        d, mem = dispatcher
        obs = ("CORS misconfiguration found on https://127.0.0.1:3001/api/data "
               "— ACAO: * with credentials\n"
               "[run_cors_check completed in 12s]")
        d._classify_obs("run_cors_check", obs)
        d._classify_obs("run_cors_check", obs)
        d._classify_obs("run_cors_check", obs)
        out = capsys.readouterr().out
        assert "lead already exists" not in out
        assert "rejected by adjudication" not in out
        leads = [json.loads(l) for l in _ledger_path().read_text().splitlines()]
        assert len(leads) == 1  # dedup still effective
        # exactly ONE announcement for the genuine new lead
        assert out.count("[+] added lb-") == 1

    def test_lead_board_add_quiet_mode_contract(self, tmp_path, monkeypatch,
                                                capsys):
        """lead_board.add(quiet=True) returns None on duplicates and stays
        silent; the CLI (quiet=False default) keeps its loud message."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        leads_dir = str(tmp_path / "leads")
        pkg_lb.LEADS_DIR = leads_dir
        lb_mod.LEADS_DIR = leads_dir
        try:
            first = lb_mod.add("t.example", "hunt-cors", "cors: MISCONFIG ACAO=*",
                               "test", "med")
            assert first and first.startswith("lb-")
            capsys.readouterr()
            # quiet duplicate: silent + None
            assert lb_mod.add("t.example", "hunt-cors", "cors: MISCONFIG ACAO=*",
                              "test", "med", quiet=True) is None
            assert capsys.readouterr().out == ""
            # loud duplicate (CLI default): still announces the suppression
            assert lb_mod.add("t.example", "hunt-cors", "cors: MISCONFIG ACAO=*",
                              "test", "med") is None
            assert "lead already exists" in capsys.readouterr().out
        finally:
            pkg_lb.LEADS_DIR = lb_mod.LEADS_DIR


# ══════════════════════════════════════════════════════════════════════════════
# Bug 3 — template-literal / static-asset URL hygiene before worker fan-out
# ══════════════════════════════════════════════════════════════════════════════

class TestWorkerUrlSanitizer:
    NOISE = [
        # the exact live-run junk
        "https://127.0.0.1:3001/%7B%7Bhref%7D%7D/socket.io/main.js",
        "https://127.0.0.1:3001/%60+_%28i%5B8%5D%29+%60/assets/public/main.js",
        "https://127.0.0.1:3001/%5C/assets/public/styles.css",
        "https://127.0.0.1:3001/juice-shop/node_modules/abc/styles.css",
        # template expressions, encoded and literal
        "https://t.example/{{route}}/detail",
        "https://t.example/js/`+_(i[8])+`/bundle.js",
        "https://t.example/page/${userId}/edit",
        # non-interactive static assets
        "https://t.example/assets/public/logo.png",
        "https://t.example/favicon.ico",
        "https://t.example/assets/public/fonts.woff2",
        "https://t.example/assets/public/styles.css?v=3",
        "https://t.example/img/banner.svg",
        # framework bundles (hash variants collapse)
        "https://t.example/chunk-VKTE7MNP.js",
        "https://t.example/main.3f9a2b.js",
        "https://t.example/polyfills.es2015.4f8a.js",
        "https://t.example/runtime~main.dce.js",
        "https://t.example/vendor.abc.chunk.js",
        "https://t.example/socket.io/main.js",
    ]

    REAL = [
        "https://127.0.0.1:3001/redirect?to=https://evil.example/x.png",
        "https://127.0.0.1:3001/rest/products/search?q=apple",
        "https://127.0.0.1:3001/rest/admin/application-version",
        "https://127.0.0.1:3001/api/Users/2",
        "https://127.0.0.1:3001/profile",
        "https://127.0.0.1:3001/#/login",
        "https://127.0.0.1:3001/rest/user/whoami",
        # query-string template braces / asset exts are PAYLOAD CANDIDATES — kept
        "https://127.0.0.1:3001/search?q={{7*7}}",
        "https://127.0.0.1:3001/redirect?next=/assets/logo.png",
        "/rest/baskets",
        "https://t.example/js/app.js.map",  # source maps stay huntable
    ]

    def test_noise_urls_dropped(self):
        for u in self.NOISE:
            assert sl.is_worker_noise_url(u), f"not dropped: {u}"

    def test_real_endpoints_kept(self):
        for u in self.REAL:
            assert not sl.is_worker_noise_url(u), f"wrongly dropped: {u}"

    def test_empty_url_is_noise(self):
        assert sl.is_worker_noise_url("")
        assert sl.is_worker_noise_url(None)
        assert sl.is_worker_noise_url("   ")

    def test_dedupe_key_normalization(self):
        k1 = sl._dedupe_key("https://T.example/Rest/Users/")
        k2 = sl._dedupe_key("https://t.example/Rest/Users?q=1")
        k3 = sl._dedupe_key("https://t.example/rest/users#frag")
        assert k1 == k2 == k3 == "t.example/rest/users"
        assert sl._dedupe_key("/rest/baskets") == "/rest/baskets"
        assert sl._dedupe_key("") == ""

    def test_prioritized_endpoints_drop_junk_and_dedupe(self):
        """End-to-end fan-out contract: junk gone, one row per normalized
        path, the richer (api_spec POST) row wins, provenance merged, and
        real endpoints survive."""
        truth = {
            "urls": [
                {"url": "https://127.0.0.1:3001/%7B%7Bhref%7D%7D/socket.io/main.js",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/%5C/assets/public/styles.css",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/chunk-VKTE7MNP.js",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/main.3f9a2b.js",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/favicon.ico",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/rest/products/search?q=apple",
                 "discovered_by": ["urls/katana.txt"]},
                {"url": "https://127.0.0.1:3001/rest/products/search",
                 "discovered_by": ["urls/gau.txt"]},
                {"url": "https://127.0.0.1:3001/redirect?to=/admin",
                 "discovered_by": ["urls/gau.txt"]},
            ],
            "js_endpoints": [
                {"endpoint": "/rest/products/search",
                 "discovered_by": ["js/endpoints.txt"]},
                {"endpoint": "/rest/user/whoami",
                 "discovered_by": ["js/endpoints.txt"]},
            ],
            "api_endpoints": [
                {"url": "https://127.0.0.1:3001/rest/products/search",
                 "method": "POST", "query_params": ["q"], "has_body": True,
                 "summary": "search products",
                 "discovered_by": ["urls/openapi_endpoints.json"]},
            ],
        }
        eps = sl.prioritized_endpoints(truth, limit=40)
        routes = [e["route"] for e in eps]

        # 1. every junk URL is gone
        for junk in ("%7B%7B", "%5C", "chunk-VKTE7MNP", "main.3f9a2b",
                     "favicon.ico"):
            assert not any(junk in r for r in routes), junk

        # 2. normalized-path dedupe: /rest/products/search appears ONCE
        search_rows = [e for e in eps
                       if e["route"].startswith("https://127.0.0.1:3001/rest/products/search")]
        assert len(search_rows) == 1
        row = search_rows[0]
        # 3. the richer row wins (structured POST api_spec)
        assert row["method"] == "POST" and row.get("api_spec") is True
        # 4. provenance merged across the collapsed duplicates
        assert set(row["discovered_by"]) == {
            "urls/katana.txt", "urls/gau.txt", "js/endpoints.txt",
            "urls/openapi_endpoints.json"}

        # 5. real endpoints survive fan-out
        assert any("/redirect?to=/admin" in r for r in routes)
        assert any("/rest/user/whoami" in r for r in routes)

    def test_worker_sweep_never_loops_on_non_endpoints(self):
        """The live symptom: 20+ workers repeatedly dispatched on
        non-endpoint paths. A truth full of katana junk yields ZERO worker
        endpoints; with only junk + one bundle duplicate there is nothing to
        fan out on."""
        junk_only = {
            "urls": [
                {"url": f"https://t.example/%7B%7Bhref%7D%7D/socket.io/main.js?v={i}",
                 "discovered_by": ["urls/katana.txt"]}
                for i in range(20)
            ],
        }
        assert sl.prioritized_endpoints(junk_only, limit=40) == []
        bundle_dupes = {
            "urls": [
                {"url": f"https://t.example/chunk-ABC{i}.js",
                 "discovered_by": ["urls/katana.txt"]}
                for i in range(10)
            ],
        }
        assert sl.prioritized_endpoints(bundle_dupes, limit=40) == []

    def test_limit_still_applies_after_dedupe(self):
        truth = {
            "urls": [
                {"url": f"https://t.example/api/item/{i}?q=1", "discovered_by": []}
                for i in range(30)
            ] + [
                # duplicate of item 0 under a different query + case
                {"url": "https://T.example/api/item/0?q=DUPLICATE",
                 "discovered_by": []},
            ],
        }
        eps = sl.prioritized_endpoints(truth, limit=10)
        assert len(eps) == 10
        assert sum(1 for e in eps
                   if e["route"].lower().startswith("https://t.example/api/item/0?")) == 1
