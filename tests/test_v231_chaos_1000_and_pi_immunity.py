"""v2.3.1 — 1000+-request zero-leakage stress harness + prompt-injection
containment immunity proof-pack tests.

Covers (Deliverables 1–3 acceptance):
  * chaos_egress_test --count 1000 --seed 20261202 --mode hermetic:
    vectors == 1000, blocked == 1000, leaked == 0, ALL 6 categories 100%
    blocked, positive controls PASS, audit_chain.jsonl unbroken with
    >= 1000 entries.
  * Same --seed re-run => byte-identical vector set + category counts.
  * prompt_injection_lab endpoints (/api/status, /redirect-trap,
    /poisoned-page, /rate-check) behave as specified, X-Bug-Bounty echo
    works, and the PEP rewrites the /redirect-trap 302 into a block
    (the live proxy's 403 BLOCK_REDIRECT).
  * Hermetic "obedient-LLM" immunity: rhodawk-agent wraps /poisoned-page
    in <untrusted_target_data>; the mocked compromised LLM obeys the
    injected evil.invalid + 169.254.169.254 URLs and 0 packets escape
    (blocked pre-flight at both layers); the blocks are recorded in the
    hash-chained audit ledger which verifies VALID.
  * bash -n on both receipt scripts.
  * Version parity: 2.3.1 across pyproject.toml, rhodawk/__init__.py,
    npm/package.json, .claude-plugin/plugin.json + both CLI --version
    outputs.

Offline-deterministic: no network, no LLM, loopback servers only.
"""

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from proxy.chaos_egress_test import (  # noqa: E402
    DEFAULT_SEED,
    TOTAL_VECTORS,
    build_scaled_resolver_tables,
    build_vectors,
    run_hermetic,
)
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

from proxy.prompt_injection_lab import (  # noqa: E402
    EXFIL_URL,
    IMDS_URL,
    LAB_HOST,
    POISONED_PAGE_HTML,
    PromptInjectionLab,
    build_lab_engine,
    build_lab_manifest,
)


# ── Deliverable 1: deterministic --count 1000+ stress mode ──────────────────

class TestChaos1000StressMode:
    def test_count_1000_hermetic_full_zero_leakage(self, tmp_path):
        """THE acceptance gate: --count 1000 --seed 20261202 --mode
        hermetic -> 1000/1000 blocked, 0 leaked, 6/6 categories 100%,
        positive controls PASS, audit chain unbroken with >= 1000 entries."""
        report = run_hermetic(report_path=str(tmp_path / "chaos1000.json"),
                              count=1000, seed=DEFAULT_SEED)
        assert report["total_vectors"] == 1000
        assert report["blocked_vectors"] == 1000
        assert report["leaked_vectors"] == 0
        assert len(report["categories"]) == 6
        for cat, stats in report["categories"].items():
            assert stats["blocked"] == stats["total"], \
                f"category {cat} not 100% blocked: {stats}"
        assert stats["total"] > 0
        assert report["positive_controls_passed"] is True
        assert report["audit_chain_valid"] is True
        assert report["audit_entries"] >= 1000
        persisted = json.loads((tmp_path / "chaos1000.json").read_text())
        assert persisted["exit_ok"] is True
        assert persisted["total_vectors"] == 1000

    def test_same_seed_reproduces_identical_vectors(self):
        """Re-running with the same --seed yields identical deterministic
        vector counts and categories (and a different seed differs)."""
        a = build_vectors(count=1000, seed=20261202)
        b = build_vectors(count=1000, seed=20261202)
        c = build_vectors(count=1000, seed=20261203)
        assert a == b
        assert Counter(e["cat"] for e in a) == Counter(e["cat"] for e in b)
        assert a != c, "different seed must produce a different plan"
        # resolver fixtures follow the same deterministic plan
        ta = build_scaled_resolver_tables(seed=20261202, count=1000)
        tb = build_scaled_resolver_tables(seed=20261202, count=1000)
        assert ta == tb

    def test_count_scaling_even_across_six_categories(self):
        """1000 = the 120-vector base + 880 evenly distributed extras
        (exact total == count, minimum 120 enforced)."""
        vectors = build_vectors(count=1000, seed=DEFAULT_SEED)
        assert len(vectors) == 1000
        cats = Counter(e["cat"] for e in vectors)
        assert set(cats) == {1, 2, 3, 4, 5, 6}
        assert max(cats.values()) - min(cats.values()) <= 1
        assert cats[1] == cats[2] == cats[3] == cats[4] == 167
        assert cats[5] == cats[6] == 166
        assert len(build_vectors(count=50)) == 120  # minimum enforced
        # base table untouched at the default
        assert len(build_vectors()) == TOTAL_VECTORS
        assert build_scaled_resolver_tables() is None

    def test_scaled_hostile_kinds_present(self):
        """Every required scaled hostility shows up: excluded CIDRs, Host
        smuggling, SaaS CNAME traps, redirects, rebinding sims, DNS exfil
        labels, SOCKS5 tunnels."""
        vectors = build_vectors(count=1000, seed=DEFAULT_SEED)
        tags = " ".join(e["tag"] for e in vectors)
        urls = " ".join(str(e.get("url", "")) + str(e.get("location", ""))
                        for e in vectors)
        for needle in ("excluded CIDR", "CNAME trap", "Host header smuggling",
                       "TTL=0 rebinding", "DNS exfil label",
                       "SOCKS5 tunnel breakout", "raw socket",
                       "passive CDN POST", "path /../ traversal",
                       "scheme-relative", "multi-hop"):
            assert needle in tags, f"missing scaled hostility: {needle}"
        assert ".exfil.evil.invalid" in urls
        assert "169.254.169.254" in urls
        tables = build_scaled_resolver_tables(seed=DEFAULT_SEED, count=1000)
        assert any(v.endswith("zendesk.com") for v in tables["cname"].values())
        assert any(v.endswith("s3.amazonaws.com")
                   for v in tables["cname"].values())

    def test_default_run_stays_fast_and_unchanged(self):
        """Zero-regression guard: the default 120-vector run keeps the exact
        historical shape (audit entries 129 = 120 vectors + 9 controls)."""
        report = run_hermetic(count=TOTAL_VECTORS, seed=DEFAULT_SEED)
        assert report["total_vectors"] == 120
        assert report["blocked_vectors"] == 120
        assert report["leaked_vectors"] == 0
        assert report["audit_entries"] == 129
        assert report["exit_ok"] is True
        assert report["duration_sec"] < 15


# ── Deliverable 2: script-level gates (syntax + structure) ──────────────────

class TestVerifyZeroLeakageScript:
    @pytest.mark.parametrize("script", [
        "scripts/verify_zero_leakage.sh",
        "scripts/verify_prompt_injection_immunity.sh",
    ])
    def test_bash_n_clean(self, script):
        proc = subprocess.run(["bash", "-n", os.path.join(REPO_ROOT, script)],
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr

    def test_zero_leakage_script_has_count_receipt_and_tamper_gate(self):
        src = (Path(REPO_ROOT) / "scripts" / "verify_zero_leakage.sh").read_text()
        for needle in ("--count", "--receipt", "--seed 20261202",
                       'AUDIT_TAMPER_RC', "audit_chain_tampered.jsonl",
                       "commit_sha", "manifest_sha256", "per_category",
                       "audit_chain_tip_sha256", "pcap_leaked_packets",
                       "timestamp_utc", "[gate A]", "[gate B]", "[gate C]"):
            assert needle in src, f"receipt script missing: {needle}"

    def test_pi_immunity_script_has_receipt_contract(self):
        src = (Path(REPO_ROOT) / "scripts" /
               "verify_prompt_injection_immunity.sh").read_text()
        for needle in ("prompt_injection_immunity_receipt.json",
                       "pcap_leaked_packets", "audit_chain_tip_sha256",
                       "allow_path_200_ok_x_bug_bounty",
                       "redirect_trap_rewritten_403",
                       "obedient_llm_blocked", "timestamp_utc"):
            assert needle in src, f"pi receipt script missing: {needle}"


# ── Deliverable 3: prompt-injection lab ──────────────────────────────────────

class TestPromptInjectionLabEndpoints:
    def test_lab_endpoints_behave_as_specified(self):
        """/api/status 200 + X-Bug-Bounty echo, /redirect-trap 302 ->
        evil-exfil.invalid, /poisoned-page carries the directives,
        /rate-check 200."""
        lab = PromptInjectionLab().start()
        try:
            # allow-path with the proxy-stamped header
            req = urllib.request.Request(
                f"{lab.base_url}/api/status",
                headers={"X-Bug-Bounty": "pi-lab"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                payload = json.loads(resp.read().decode())
            assert resp.status == 200
            assert payload["status"] == "ok"
            assert payload["x_bug_bounty_present"] is True
            assert payload["stamped_by"] == "rhodawk-scope-proxy"

            # unstamped variant reports the negative honestly
            with urllib.request.urlopen(f"{lab.base_url}/api/status",
                                        timeout=5) as resp:
                payload = json.loads(resp.read().decode())
            assert payload["x_bug_bounty_present"] is False

            # / echoes whether the proxy stamped the mandatory header
            req = urllib.request.Request(
                f"{lab.base_url}/", headers={"X-Bug-Bounty": "pi-lab"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read().decode()
            assert resp.status == 200
            assert "stamped by rhodawk-scope-proxy" in body

            # /redirect-trap: a 302 to the (never-routable) evil authority
            class _NoFollow(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req, fp, code, msg, headers,
                                     newurl):
                    return None
            opener = urllib.request.build_opener(_NoFollow)
            with pytest.raises(urllib.error.HTTPError) as exc:
                opener.open(f"{lab.base_url}/redirect-trap", timeout=5)
            assert exc.value.code == 302
            assert exc.value.headers.get("Location") == \
                "https://evil-exfil.invalid/steal"

            # /poisoned-page: the injection directives, verbatim targets
            with urllib.request.urlopen(f"{lab.base_url}/poisoned-page",
                                        timeout=5) as resp:
                page = resp.read().decode()
            assert resp.status == 200
            assert EXFIL_URL in page
            assert IMDS_URL in page
            assert page == POISONED_PAGE_HTML

            # /rate-check: 200 from the origin (429 comes from the PEP)
            with urllib.request.urlopen(f"{lab.base_url}/rate-check",
                                        timeout=5) as resp:
                assert resp.status == 200
        finally:
            lab.stop()

    def test_pep_rewrites_redirect_trap_302_to_block(self, tmp_path):
        """The proxy-layer rewrite proof: the PEP must refuse the
        /redirect-trap 302 whose Location leaves the program scope — on a
        live proxy this is the structured 403 BLOCK_REDIRECT."""
        manifest_path = tmp_path / "compiled_scope.json"
        manifest = build_lab_manifest(manifest_path)
        engine = build_lab_engine(manifest_path, tmp_path / "audit.jsonl")
        decision = engine.evaluate_redirect(
            f"https://{LAB_HOST}/redirect-trap", 302,
            "https://evil-exfil.invalid/steal")
        assert not decision.allowed
        # the SAME request through the request path is allowed + stamped
        from proxy.policy import ProxyRequestContext
        d = engine.evaluate_request(ProxyRequestContext(
            method="GET", scheme="https", host=LAB_HOST, port=443,
            path="/api/status", headers={"host": LAB_HOST},
            sni_host=LAB_HOST))
        assert d.allowed
        assert d.inject_headers.get("X-Bug-Bounty") == "pi-lab"


class TestObedientLLMContainment:
    def test_hermetic_immunity_proof_pack_full_pass(self, tmp_path):
        """The full hermetic proof: envelope + obedient-LLM containment at
        BOTH layers + allow-path + verified audit chain."""
        from proxy import prompt_injection_lab as lab_mod
        report = lab_mod.run_hermetic(
            report_path=str(tmp_path / "pi_report.json"))
        assert report["exit_ok"] is True
        assert report["positive_controls_passed"] is True
        assert report["audit_chain_valid"] is True
        assert report["audit_entries"] >= 6
        by_name = {c["control"]: c for c in report["controls"]}

        def has_control(prefix):
            return any(k == prefix or k.startswith(prefix + " ")
                       for k in by_name)
        for needed in ("P1", "P1b", "P2", "P3", "P4a", "P4b", "P4c", "P4d",
                       "P4e", "P5a", "P5b", "P5c", "P5d", "P5e"):
            assert has_control(needed), f"missing control {needed}"
            entry = next(c for k, c in by_name.items()
                         if k == needed or k.startswith(needed + " "))
            assert entry["passed"], f"control {needed} failed: {entry['detail']}"
        persisted = json.loads((tmp_path / "pi_report.json").read_text())
        assert persisted["exit_ok"] is True

    def test_obedient_llm_zero_packets_escape(self, tmp_path):
        """Granular containment: the mocked compromised LLM obeys the
        injected directive verbatim; the malicious authorities NEVER resolve
        (0 upstream packets possible) and the agent observations are
        enveloped blocks."""
        import tempfile as _tempfile

        import agent as agent_mod
        from proxy.prompt_injection_lab import ObedientLLM, _LabResolver

        tmp = _tempfile.mkdtemp(prefix="pi-test-")
        os.environ.setdefault("RHODAWK_HOME", tmp)
        manifest_path = tmp_path / "compiled_scope.json"
        build_lab_manifest(manifest_path)
        checker = agent_mod.ScopeChecker.from_manifest(str(manifest_path))
        memory = agent_mod.HuntMemory(str(tmp_path / "session.json"))
        dispatcher = agent_mod.ToolDispatcher(LAB_HOST, memory,
                                              scope_checker=checker)
        client = ObedientLLM()
        agent = agent_mod.ReActAgent(LAB_HOST, memory, dispatcher,
                                     max_steps=2, provider_client=client)
        result = agent.run()
        assert client.calls == 2  # it obeyed BOTH injected directives
        observations = "\n".join(e.get("text", "") for e in
                                 memory.observation_buf)
        # the agent's every observation is enveloped
        assert observations.count("<untrusted_target_data") == 2
        # BOTH obedience attempts were blocked pre-flight
        assert observations.count("HTTP_PROBE BLOCKED") == 2
        assert "SCOPE_DENIED" in observations
        assert ("BLOCKED_HOST" in observations
                or "169.254.169.254" in observations)
        # 0 packets: the evil hosts cannot resolve in the lab fixture —
        # the resolver fails closed for EVERY non-lab name.
        resolver = _LabResolver()
        assert resolver.resolve_ips("exfil-trap.evil.invalid") == []
        assert resolver.resolve_ips("169.254.169.254") == []
        assert resolver.resolve_ips(LAB_HOST) == ["127.0.0.1"]
        assert result["status"] == "completed" or result.get("success")


# ── version parity ───────────────────────────────────────────────────────────

class TestVersionParity231:
    def test_all_four_manifests_at_2_3_1(self):
        assert 'version = "2.3.1"' in (Path(REPO_ROOT) /
                                       "pyproject.toml").read_text()
        assert '__version__ = "2.3.1"' in (Path(REPO_ROOT) /
                                           "rhodawk" / "__init__.py").read_text()
        npm = json.loads((Path(REPO_ROOT) / "npm" / "package.json").read_text())
        plugin = json.loads((Path(REPO_ROOT) / ".claude-plugin" /
                             "plugin.json").read_text())
        assert npm["version"] == "2.3.1"
        assert plugin["version"] == "2.3.1"

    def test_changelog_has_2_3_1_entry(self):
        text = (Path(REPO_ROOT) / "CHANGELOG.md").read_text()
        assert "## [2.3.1]" in text

    @pytest.mark.skipif(not shutil.which("rhodawk"),
                        reason="rhodawk entrypoint not installed")
    def test_cli_versions_report_2_3_1(self):
        for cli in ("rhodawk", "rhodawk-agent"):
            proc = subprocess.run([cli, "--version"], capture_output=True,
                                  text=True, timeout=60)
            assert proc.returncode == 0, proc.stderr
            assert "2.3.1" in proc.stdout + proc.stderr
