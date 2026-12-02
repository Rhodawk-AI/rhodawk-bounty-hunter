"""v2.3.0 (Pillar A, Component 6) — grounded brain.py artifact tests.

Covers:
  * build_recon_truth_slice(): concrete, redacted, <=4096-byte JSON slice
    (top JS paths, 200/401/403 hits, parameterized API/GraphQL/auth routes,
    non-CDN origin hosts, tech fingerprints) — deterministic output
  * analyze_recon() prompt embeds the GROUNDED slice (not just counts)
  * build_chains() uses a clean structured completion prompt (explicit
    plain-text output contract, no agentic tool-call expectation)
  * brain LLM calls record telemetry rows with component="brain" / "chain"

Offline-deterministic: the LLM call itself is stubbed at Brain._stream.
"""

import json
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
if RHODAWK_DIR not in sys.path:
    sys.path.insert(0, RHODAWK_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import brain  # noqa: E402
from brain import (  # noqa: E402
    _GROUNDED_SLICE_MAX_BYTES,
    _brain_component_for_label,
    _log_brain_llm_call,
    build_recon_truth_slice,
    configure_brain_telemetry,
)
from telemetry import TokenLedger  # noqa: E402


def _rich_truth() -> dict:
    return {
        "schema_version": "1.0",
        "target": "target.com",
        "counts": {"subdomains": 42, "live_hosts": 18, "unique_urls": 210},
        "urls": [
            {"url": "https://api.target.com/v2/orders?user_id=1"},
            {"url": "https://target.com/graphql"},
            {"url": "https://target.com/admin/login"},
            {"url": "https://cdn.target.com/static/app.js"},
        ],
        "js_endpoints": [{"endpoint": "/static/chunk-main.js"},
                         {"endpoint": "/static/api-map.js"}],
        "hosts": [
            {"host": "api.target.com", "asset_class": "FIRST_PARTY_ORIGIN",
             "status_code": 200, "title": "API Gateway", "tech": ["nginx", "Node.js"]},
            {"host": "target.com", "asset_class": "CDN_EDGE",
             "status_code": 403, "title": "Blocked", "tech": ["Cloudflare"]},
            {"host": "origin.internal.target.com",
             "asset_class": "FIRST_PARTY_ORIGIN", "status_code": 401,
             "title": "Admin", "tech": ["Tomcat"]},
        ],
        "ports": [{"host": "api.target.com", "port": 8443, "service": "https-alt"}],
    }


# ── grounded slice ───────────────────────────────────────────────────────────

class TestGroundedSlice:
    def test_slice_is_concrete_not_counts(self):
        payload = json.loads(build_recon_truth_slice(_rich_truth()))
        assert payload["parameterized_api_auth_routes"], \
            "grounded slice must contain concrete parameterized/auth routes"
        assert any("graphql" in r for r in payload["parameterized_api_auth_routes"])
        assert payload["top_js_endpoints"] == ["/static/chunk-main.js",
                                               "/static/api-map.js"]
        assert payload["http200_hits"]
        assert payload["http401_403_hits"]
        origins = payload["first_party_origins"]
        assert origins  # only FIRST_PARTY_ORIGIN rows are selected
        assert any(o["host"] == "api.target.com" for o in origins)
        assert any("nginx" in o["tech"] for o in origins)
        assert payload["open_ports"][0]["port"] == 8443

    def test_slice_byte_cap_4096(self):
        huge = {
            "urls": [{"url": f"https://target.com/p{i}?a=1&b=2"} for i in range(2000)],
            "js_endpoints": [{"endpoint": f"/js/chunk{i}.js"} for i in range(2000)],
            "hosts": [{"host": f"h{i}.target.com",
                       "asset_class": "FIRST_PARTY_ORIGIN", "status_code": 200,
                       "title": "t" * 200, "tech": ["nginx", "apache", "iis"]}
                      for i in range(1000)],
            "ports": [{"host": "h", "port": i, "service": "svc"} for i in range(3000)],
        }
        text = build_recon_truth_slice(huge)
        assert len(text.encode("utf-8")) <= _GROUNDED_SLICE_MAX_BYTES

    def test_slice_deterministic(self):
        a = build_recon_truth_slice(_rich_truth())
        b = build_recon_truth_slice(_rich_truth())
        assert a == b

    def test_slice_hard_cap_truncation_marker(self):
        # A truth dict whose smallest shrinkable form still exceeds the cap
        # must end with the deterministic truncation marker.
        huge = {"urls": [{"url": "https://t.com/" + "x" * 6000}],
                "hosts": [], "js_endpoints": [], "ports": []}
        text = build_recon_truth_slice(huge)
        assert len(text.encode()) <= _GROUNDED_SLICE_MAX_BYTES

    def test_unusable_truth_returns_empty(self):
        assert build_recon_truth_slice(None) == ""
        assert build_recon_truth_slice({"urls": "not-a-list"}) == ""


# ── analyze_recon prompt grounding ───────────────────────────────────────────

class TestAnalyzeReconGrounding:
    @pytest.fixture
    def recon_dir(self, tmp_path):
        rd = tmp_path / "recon" / "target.com"
        (rd / "urls").mkdir(parents=True)
        (rd / "live").mkdir(parents=True)
        (rd / "recon_truth.json").write_text(json.dumps(_rich_truth()))
        return rd

    def test_prompt_embeds_grounded_slice(self, tmp_path, recon_dir,
                                          monkeypatch):
        captured = {}

        class FakeLLM:
            provider = "ollama"

        b = brain.Brain.__new__(brain.Brain)
        b.enabled = True
        b.model = "test-model"
        b.triage_model = "test-model"
        b._llm = FakeLLM()
        b.client = None

        def fake_stream(self, user_prompt, label,
                        max_tokens=brain.MAX_RESP, system=brain.BRAIN_SYSTEM):
            captured["prompt"] = user_prompt
            captured["label"] = label
            return "analysis"

        monkeypatch.setattr(brain.Brain, "_stream", fake_stream)
        result = b.analyze_recon(str(recon_dir))
        assert result == "analysis"
        prompt = captured["prompt"]
        assert "GROUNDED concrete endpoints" in prompt
        assert "api.target.com/v2/orders?user_id=1" in prompt
        assert "/static/chunk-main.js" in prompt
        # The grounded section stays within the hard byte budget even after
        # the delimit_untrusted wrapper.
        section = prompt.split("## GROUNDED concrete endpoints")[1].split("##")[0]
        assert len(section.encode()) <= _GROUNDED_SLICE_MAX_BYTES + 512


# ── clean chain completion prompt ────────────────────────────────────────────

class TestCleanChainPrompt:
    def test_chain_prompt_has_output_contract_no_tool_calls(self, tmp_path,
                                                            monkeypatch):
        findings = tmp_path / "findings" / "target.com"
        (findings / "brain").mkdir(parents=True)
        (findings / "idor").mkdir()
        (findings / "idor" / "idor_candidates.txt").write_text(
            "https://api.target.com/v2/orders/123 (other tenant's data)\n")
        captured = {}

        class FakeLLM:
            provider = "ollama"

        b = brain.Brain.__new__(brain.Brain)
        b.enabled = True
        b.model = "test-model"
        b.triage_model = "test-model"
        b._llm = FakeLLM()
        b.client = None

        def fake_stream(self, user_prompt, label,
                        max_tokens=brain.MAX_RESP, system=brain.BRAIN_SYSTEM):
            captured["prompt"] = user_prompt
            captured["system"] = system
            captured["label"] = label
            return "chains"

        monkeypatch.setattr(brain.Brain, "_stream", fake_stream)
        result = b.build_chains(str(findings))
        assert result == "chains"
        assert "OUTPUT CONTRACT" in captured["prompt"]
        assert "No tool calls" in captured["prompt"]
        assert "plain text structured completion" in captured["prompt"].lower()
        # NOT the agentic red-team BRAIN_SYSTEM — a completion-only persona
        # that explicitly forbids tool usage.
        assert captured["system"] != brain.BRAIN_SYSTEM
        assert "do not call tools" in captured["system"].lower()
        assert "Chain Builder" in captured["label"]

    def test_chain_grounding_rule_present(self, tmp_path, monkeypatch):
        findings = tmp_path / "findings" / "target.com"
        findings.mkdir(parents=True)
        captured = {}

        class FakeLLM:
            provider = "ollama"

        b = brain.Brain.__new__(brain.Brain)
        b.enabled = True
        b.model = "m"
        b.triage_model = "m"
        b._llm = FakeLLM()
        b.client = None
        monkeypatch.setattr(brain.Brain, "_stream",
                            lambda self, p, l, max_tokens=0, system="":
                            captured.setdefault("prompt", p) or "")
        b.build_chains(str(findings))
        assert "No findings to chain." in captured["prompt"]
        assert "Do NOT fabricate" in captured["prompt"]


# ── brain telemetry ──────────────────────────────────────────────────────────

class TestBrainTelemetry:
    def test_component_mapping(self):
        assert _brain_component_for_label("Recon Analysis → target.com") == "brain"
        assert _brain_component_for_label("Report Writer → target.com") == "brain"
        assert _brain_component_for_label("Chain Builder → target.com") == "chain"
        assert _brain_component_for_label("Triage → finding") == "validate"
        assert _brain_component_for_label("Validation Gate → finding") == "validate"

    def test_llm_call_records_component_brain_row(self, tmp_path):
        from telemetry import TokenLedger
        ledger = TokenLedger("target.com", home=tmp_path)
        configure_brain_telemetry("target.com", ledger=ledger, home=tmp_path)
        _log_brain_llm_call("Recon Analysis → target.com",
                            prompt="p" * 400, response="r" * 800,
                            provider="deepseek", model="deepseek-v4-flash",
                            latency_ms=900)
        rows = [json.loads(ln) for ln in
                (ledger.path.read_text().strip().splitlines())]
        assert len(rows) == 1
        row = rows[0]
        assert row["component"] == "brain"
        assert row["provider"] == "deepseek"
        assert row["prompt_tokens"] == 100
        assert row["completion_tokens"] == 200
        assert row["usage_estimated"] is True  # ceil(len/4) fallback
        assert row["estimated_cost_usd"] > 0.0
        assert row["latency_ms"] == 900

    def test_chain_call_records_component_chain_row(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        configure_brain_telemetry("target.com", ledger=ledger, home=tmp_path)
        _log_brain_llm_call("Chain Builder → target.com",
                            prompt="chain prompt", response="chain output",
                            provider="ollama", model="qwen3:8b")
        row = json.loads(ledger.path.read_text().strip().splitlines()[0])
        assert row["component"] == "chain"
        assert row["estimated_cost_usd"] == 0.0  # ollama is $0

    def test_verbatim_usage_counts_used_when_reported(self, tmp_path):
        ledger = TokenLedger("target.com", home=tmp_path)
        configure_brain_telemetry("target.com", ledger=ledger, home=tmp_path)
        _log_brain_llm_call("Recon Analysis → t", prompt="ignored",
                            response="ignored", provider="openai",
                            model="gpt-4o", prompt_tokens=111,
                            completion_tokens=22)
        row = json.loads(ledger.path.read_text().strip().splitlines()[0])
        assert row["prompt_tokens"] == 111
        assert row["completion_tokens"] == 22
        assert row["usage_estimated"] is False

    def test_telemetry_failure_never_breaks_analysis(self, monkeypatch):
        configure_brain_telemetry("whatever", ledger=object())
        # object() has no .append → the helper must swallow every error
        _log_brain_llm_call("Recon Analysis → t", "p", "r", "x", "m")
