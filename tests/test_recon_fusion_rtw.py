"""test_recon_fusion_rtw.py — v2.2.0 FULL reconFTW output-tree ingestion
suite (offline-safe).

Builds a REALISTIC synthetic reconFTW output tree (subdomains/, hosts/,
webs/, osint/, vulns/, http/) containing BOTH in-scope and out-of-scope
records plus secret-shaped strings, then verifies:

  * OOS records are QUARANTINED (never reach recon_truth.json) with a
    scope/rtw_dropped_oos.txt receipt — defense in depth via ScopeChecker;
  * osint / js-secrets content is REDACTED before persistence;
  * canonical recon_truth.json + delta.json are generated under
    $RHODAWK_HOME/recon/<target>/ (with the live/httpx_full.txt bridge);
  * the MCP tools rhodawk_prioritized_surface and
    rhodawk_inspect_endpoint_slice consume the fused output with the
    hard 4096-byte serialized cap intact;
  * a second run produces a delta with net-new subdomains.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
MCP_DIR = RHODAWK_DIR / "mcp" / "rhodawk-mcp"
TOOLS_DIR = RHODAWK_DIR / "tools"
for path in (RHODAWK_DIR, TOOLS_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from contracts.scope import CompiledScopeManifest  # noqa: E402
from tools.scope_checker import ScopeChecker  # noqa: E402
from tools.recon_fusion import (  # noqa: E402
    ingest_reconftw_dir,
    fuse_reconftw_outputs,
    redact_osint_text,
    resolve_rtw_output_root,
)


def _load_adapters():
    """Load the hyphenated rhodawk-mcp adapters module by file path (the
    same loader the existing MCP hardening tests use)."""
    spec = importlib.util.spec_from_file_location(
        "rtw_fusion_adapters", MCP_DIR / "adapters.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def scope_checker():
    return ScopeChecker(
        domains=["*.fusiontest.example"],
        excluded_domains=["secret.fusiontest.example"])


@pytest.fixture()
def rtw_tree(tmp_path):
    """A realistic synthetic reconFTW run tree: in-scope records, seeded
    noise, out-of-scope leaks, and secret-shaped content."""
    root = tmp_path / "rtw-out"
    for sub in ("subdomains", "hosts", "webs", "osint", "vulns", "http"):
        (root / sub).mkdir(parents=True)
    (root / "subdomains" / "subdomains.txt").write_text(
        "api.fusiontest.example\n"
        "www.fusiontest.example\n"
        "dev.fusiontest.example\n"
        "www.fusiontest.example\n"
        "evil.invalid\n"
        "sneaky.fusiontest.invalid\n")
    (root / "subdomains" / "subdomains_takeover.txt").write_text(
        "dangling.fusiontest.example\n")
    (root / "hosts" / "ips.txt").write_text(
        "api.fusiontest.example 198.51.100.10\n198.51.100.30\n")
    (root / "hosts" / "portscan_active.txt").write_text(
        "Host: api.fusiontest.example () Ports: "
        "443/open/tcp//https///, 8443/open/tcp//https-alt///\n")
    (root / "hosts" / "portscan_passive.txt").write_text(
        "www.fusiontest.example:443/tcp\n")
    (root / "hosts" / "cdn_providers.txt").write_text(
        "edge.fusiontest.example: Cloudflare\n")
    (root / "hosts" / "waf_checking.txt").write_text(
        "api.fusiontest.example Cloudflare WAF detected\n")
    (root / "hosts" / "vhosts.txt").write_text(
        "vhost.fusiontest.example\n")
    (root / "hosts" / "favirecon_favicon.md").write_text(
        "# favirecon\napi.fusiontest.example\n")
    (root / "webs" / "webs.txt").write_text(
        "https://api.fusiontest.example [200] [Program Console] "
        "[Nginx,Jira] [5180]\n"
        "https://www.fusiontest.example [301] [] [] []\n"
        "http://evil.invalid [200] [Not The Program] [] []\n")
    (root / "webs" / "webs_uncommon_ports.txt").write_text(
        "https://api.fusiontest.example:8443 [200] [Alt] [] []\n")
    (root / "webs" / "url_extract.txt").write_text(
        "https://api.fusiontest.example/api/v2/users?id=7&utm_source=x\n"
        "https://api.fusiontest.example/static/app.js\n"
        "https://evil.invalid/steal\n")
    (root / "webs" / "js_livelinks.txt").write_text(
        "https://api.fusiontest.example/static/app.js\n")
    (root / "webs" / "js_endpoints.txt").write_text(
        "/api/v2/users\n/api/internal/debug\n/admin/secret\n")
    (root / "webs" / "js_secrets.txt").write_text(
        "aws_key=AKIAIOSFODNN7EXAMPLE\n"
        "github_token=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n"
        "found admin@fusiontest-corp.example\n")
    (root / "webs" / "fuzzing_full.txt").write_text(
        "https://api.fusiontest.example/backup.zip\n")
    (root / "webs" / "gf_secretfiles.txt").write_text(
        "https://api.fusiontest.example/.env\n")
    (root / "osint" / "emails.txt").write_text(
        "jane.doe@fusiontest-corp.example\nroot@evil.invalid\n")
    (root / "osint" / "dorks.txt").write_text(
        "site:*.fusiontest.example inurl:admin\n")
    (root / "vulns" / "nuclei_2024.json").write_text(
        json.dumps({"host": "https://api.fusiontest.example",
                    "name": "Exposed .git directory",
                    "severity": "medium"}) + "\n" +
        json.dumps({"host": "https://evil.invalid",
                    "name": "OOS Finding Must Not Persist",
                    "severity": "critical"}) + "\n")
    (root / "vulns" / "xss.txt").write_text(
        "https://api.fusiontest.example/search?q=%3Cscript%3E\n")
    (root / "http" / "httpx_probed.txt").write_text(
        "https://api.fusiontest.example [200] [Program Console] "
        "[Nginx,Jira] [5180]\n")
    return root


# ── ingestion + quarantine ───────────────────────────────────────────────────

class TestIngestReconftwDir:
    def test_in_scope_records_ingested(self, rtw_tree, scope_checker):
        ingested = ingest_reconftw_dir(rtw_tree, scope_checker)
        assert {"api.fusiontest.example", "www.fusiontest.example",
                "dev.fusiontest.example",
                "dangling.fusiontest.example",
                "vhost.fusiontest.example"} <= set(ingested["subdomains"])
        hosts = {h["host"] for h in ingested["hosts"]}
        assert "api.fusiontest.example" in hosts
        api = next(h for h in ingested["hosts"]
                   if h["host"] == "api.fusiontest.example")
        assert api["status_code"] == 200
        assert api["title"] == "Program Console"
        assert "Nginx" in api["tech"]
        assert api["ips"] == ["198.51.100.10"]
        # classification: CDN provider evidence drives CDN_EDGE
        edge = next(h for h in ingested["hosts"]
                    if h["host"] == "edge.fusiontest.example")
        assert edge["asset_class"] == "CDN_EDGE"
        # ports joined with hosts
        assert {(p["host"], p["port"]) for p in ingested["ports"]} == \
            {("api.fusiontest.example", 443),
             ("api.fusiontest.example", 8443),
             ("www.fusiontest.example", 443)}

    def test_out_of_scope_records_quarantined(self, rtw_tree, scope_checker):
        ingested = ingest_reconftw_dir(rtw_tree, scope_checker)
        quarantined_values = {q["value"] for q in ingested["quarantined"]}
        quarantined_sources = {q["source"] for q in ingested["quarantined"]}
        # OOS domains from subdomains + webs + urls + nuclei JSON
        assert "evil.invalid" in quarantined_values
        assert "sneaky.fusiontest.invalid" in quarantined_values
        assert any("webs.txt" in s for s in quarantined_sources)
        assert any("nuclei_2024.json" in s for s in quarantined_sources)
        # evil.invalid NEVER becomes a host/sub/vuln/URL record
        assert "evil.invalid" not in ingested["subdomains"]
        assert all(h["host"] != "evil.invalid" for h in ingested["hosts"])
        assert all(v["host"] != "evil.invalid" for v in ingested["vulns"])
        assert all("evil.invalid" not in u for u in ingested["urls"])
        # the excluded host pattern also quarantines
        assert "secret.fusiontest.example" not in ingested["subdomains"]

    def test_secrets_redacted_before_persistence(self, rtw_tree,
                                                 scope_checker):
        ingested = ingest_reconftw_dir(rtw_tree, scope_checker)
        blob = json.dumps(ingested)
        assert "AKIAIOSFODNN7EXAMPLE" not in blob
        assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in blob
        # emails keep only a masked local part + domain
        assert any("j***@fusiontest-corp.example" in o["value"]
                   for o in ingested["osint"])
        # js secrets survive as REDACTED evidence
        assert any("[REDACTED]" in s for s in ingested["js_secrets"])

    def test_redact_osint_text_shapes(self):
        assert redact_osint_text("mail me at jane.doe@corp.example") == \
            "mail me at j***@corp.example"
        assert "AKIA" not in redact_osint_text("k=AKIAIOSFODNN7EXAMPLE")
        assert "[REDACTED]" in redact_osint_text("t=ghp_"
                                                 "ABCDEFGHIJKLMNOPQRST")
        jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
               "eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5e")
        assert "eyJ" not in redact_osint_text(f"auth={jwt}")

    def test_no_checker_trusts_engine_side_enforcement(self, rtw_tree):
        ingested = ingest_reconftw_dir(rtw_tree, None)
        assert ingested["stats"]["scope_checker"] is False
        assert ingested["quarantined"] == []
        assert "evil.invalid" in ingested["subdomains"]


# ── canonical truth + delta emission ─────────────────────────────────────────

class TestFuseReconftwOutputs:
    def test_truth_and_delta_written_under_rhodawk_home(
            self, rtw_tree, scope_checker, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        truth, delta = fuse_reconftw_outputs(
            rtw_tree, "fusiontest.example", scope_checker,
            scope_domains=["*.fusiontest.example"], home=tmp_path / "home")
        base = tmp_path / "home" / "recon" / "fusiontest.example"
        truth_path = base / "recon_truth.json"
        delta_path = base / "delta.json"
        assert truth_path.is_file() and delta_path.is_file()
        on_disk = json.loads(truth_path.read_text())
        assert on_disk["schema_version"] == "1.0"
        assert on_disk["target"] == "fusiontest.example"
        assert on_disk["engine"] == "reconftw"
        counts = on_disk["counts"]
        assert counts["live_hosts"] == len(on_disk["hosts"])
        assert counts["scope_dropped"] == len(on_disk["scope_dropped"])
        assert counts["open_ports"] == 3
        assert counts["unique_urls"] == 4          # evil.invalid URL dropped
        urls_on_disk = {row["url"] for row in on_disk["urls"]}
        assert urls_on_disk == {
            "https://api.fusiontest.example/api/v2/users?id=7",
            "https://api.fusiontest.example/static/app.js",
            "https://api.fusiontest.example/backup.zip",
            "https://api.fusiontest.example/.env",
        }
        assert counts["vulns"] == 2                # OOS nuclei record dropped
        # SimHash clustering ran for hosts WITH live evidence
        api = next(h for h in on_disk["hosts"]
                   if h["host"] == "api.fusiontest.example")
        assert api["simhash"]
        assert isinstance(api["cluster_id"], str)
        # MCP open_ports alias + delta contract
        assert on_disk["open_ports"] == on_disk["ports"]
        assert delta["is_initial_baseline"] is True
        assert delta["has_previous_run"] is False

    def test_oos_receipt_written(self, rtw_tree, scope_checker, tmp_path):
        truth, _delta = fuse_reconftw_outputs(
            rtw_tree, "fusiontest.example", scope_checker,
            home=tmp_path / "home")
        receipt = tmp_path / "home" / "recon" / "fusiontest.example" / \
            "scope" / "rtw_dropped_oos.txt"
        assert receipt.is_file()
        rows = receipt.read_text().splitlines()
        assert rows, "quarantine receipt must not be empty"
        assert any("evil.invalid" in row for row in rows)
        # the receipt itself must not re-persist raw secrets
        assert "AKIAIOSFODNN7EXAMPLE" not in receipt.read_text()

    def test_live_httpx_bridge_written_for_mcp_slice(
            self, rtw_tree, scope_checker, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        fuse_reconftw_outputs(rtw_tree, "fusiontest.example", scope_checker,
                              home=tmp_path / "home")
        bridge = tmp_path / "home" / "recon" / "fusiontest.example" / \
            "live" / "httpx_full.txt"
        assert bridge.is_file()
        assert "[200] [Program Console] [Nginx,Jira]" in bridge.read_text()

    def test_second_run_produces_delta_with_net_new(
            self, rtw_tree, scope_checker, tmp_path, monkeypatch):
        home = tmp_path / "home"
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        fuse_reconftw_outputs(rtw_tree, "fusiontest.example", scope_checker,
                              home=home)
        # second run: two net-new subdomains appear, one disappears
        (rtw_tree / "subdomains" / "subdomains.txt").write_text(
            "api.fusiontest.example\n"
            "www.fusiontest.example\n"
            "fresh1.fusiontest.example\nfresh2.fusiontest.example\n")
        truth, delta = fuse_reconftw_outputs(
            rtw_tree, "fusiontest.example", scope_checker, home=home)
        assert delta["has_previous_run"] is True
        assert delta["is_initial_baseline"] is False
        assert set(delta["new_subdomains"]) == \
            {"fresh1.fusiontest.example", "fresh2.fusiontest.example"}
        assert "dev.fusiontest.example" in delta["removed_subdomains"]
        # previous truth archived
        assert (home / "recon" / "fusiontest.example" /
                "recon_truth.prev.json").is_file()


# ── MCP consumers ────────────────────────────────────────────────────────────

class TestMcpConsumers:
    def test_prioritized_surface_serves_fused_output(
            self, rtw_tree, scope_checker, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        fuse_reconftw_outputs(rtw_tree, "fusiontest.example", scope_checker,
                              home=tmp_path / "home")
        adapters = _load_adapters()
        payload = adapters.prioritized_surface("fusiontest.example",
                                               limit=20)
        assert payload["status"] == "completed"
        items = payload["items"]
        assert items, "ranked surface must not be empty"
        top = items[0]
        assert top["host"] == "api.fusiontest.example"
        assert top["priority"] > 0
        assert any("http 200" in reason for reason in top["reasons"])
        assert any("port 8443" in r or "port 443" in r
                   for r in top["reasons"])
        serialized = json.dumps(payload, separators=(",", ":"))
        assert len(serialized.encode()) <= 4096

    def test_inspect_endpoint_slice_serves_fused_output(
            self, rtw_tree, scope_checker, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        fuse_reconftw_outputs(rtw_tree, "fusiontest.example", scope_checker,
                              home=tmp_path / "home")
        adapters = _load_adapters()
        payload = adapters.inspect_endpoint_slice(
            "fusiontest.example", "api.fusiontest.example")
        assert payload["status"] == "completed", payload
        assert payload["http"]["status_code"] == 200
        assert payload["http"]["title"] == "Program Console"
        assert "Jira" in payload["http"]["tech"]
        assert payload["snippet"]
        serialized = json.dumps(payload, separators=(",", ":"))
        assert len(serialized.encode()) <= 4096

    def test_slice_cap_enforced_on_large_params(self, rtw_tree,
                                                scope_checker, tmp_path,
                                                monkeypatch):
        home = tmp_path / "home"
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        fuse_reconftw_outputs(rtw_tree, "fusiontest.example", scope_checker,
                              home=home)
        # flood params/all.txt so the slice MUST shed bytes
        params_dir = home / "recon" / "fusiontest.example" / "params"
        params_dir.mkdir(parents=True, exist_ok=True)
        (params_dir / "all.txt").write_text(
            "".join(f"param-{i}=x{'y' * 300}\n" for i in range(400)),
            encoding="utf-8")
        adapters = _load_adapters()
        payload = adapters.inspect_endpoint_slice(
            "fusiontest.example", "api.fusiontest.example")
        serialized = json.dumps(payload, separators=(",", ":"))
        assert len(serialized.encode()) <= 4096


class TestNestedV41OutputLayout:
    """Live-Docker Fix 3b: reconFTW v4.1 (modules/core.sh) `-o <out>` runs
    `mkdir -p "$dir_output"` + `cp -r "/reconftw/Recon/$domain"
    "$dir_output"`, placing the tree at `<out>/<domain>/subdomains/...` —
    one level DEEPER than the flat layout. Ingestion/fusion must resolve
    the nested root transparently before building recon_truth.json."""

    @staticmethod
    def _nested(tmp_path, rtw_tree, domain="fusiontest.example") -> Path:
        nested = tmp_path / "out" / domain
        shutil.copytree(rtw_tree, nested)
        return nested

    def test_resolve_prefers_target_dir(self, tmp_path, rtw_tree):
        nested = self._nested(tmp_path, rtw_tree)
        assert resolve_rtw_output_root(tmp_path / "out",
                                       "fusiontest.example") == nested

    def test_resolve_single_domain_candidate_without_target(
            self, tmp_path, rtw_tree):
        nested = self._nested(tmp_path, rtw_tree, "some.other.example")
        assert resolve_rtw_output_root(tmp_path / "out") == nested

    def test_flat_layout_unchanged(self, rtw_tree):
        assert resolve_rtw_output_root(rtw_tree) == Path(rtw_tree)

    def test_ambiguous_multi_domain_falls_back_safe(self, tmp_path,
                                                    rtw_tree):
        out = tmp_path / "out"
        shutil.copytree(rtw_tree, out / "a.one.example")
        shutil.copytree(rtw_tree, out / "b.two.example")
        # no <target>/ dir match and TWO bucket-holding candidates — the
        # resolver must NOT guess; fail safe to the legacy behavior.
        assert resolve_rtw_output_root(out, "missing.example") == out

    def test_ingest_resolves_nested_tree(self, tmp_path, rtw_tree,
                                         scope_checker):
        self._nested(tmp_path, rtw_tree)
        ingested = ingest_reconftw_dir(tmp_path / "out", scope_checker,
                                       target="fusiontest.example")
        assert "api.fusiontest.example" in ingested["subdomains"]
        assert ingested["stats"]["files_seen"] > 0

    def test_fuse_resolves_nested_tree(self, tmp_path, rtw_tree,
                                       scope_checker):
        self._nested(tmp_path, rtw_tree)
        home = tmp_path / "home"
        truth, delta = fuse_reconftw_outputs(
            tmp_path / "out", "fusiontest.example", scope_checker,
            scope_domains=["*.fusiontest.example"], home=home)
        base = home / "recon" / "fusiontest.example"
        assert (base / "recon_truth.json").is_file()
        assert (base / "delta.json").is_file()
        assert "api.fusiontest.example" in truth["subdomains"]
        # OOS quarantine still applies to the nested layout
        assert truth["counts"]["scope_dropped"] == \
            len(truth["scope_dropped"])
        assert truth["counts"]["scope_dropped"] >= 1

    def test_nested_and_flat_layouts_fuse_identically(self, tmp_path,
                                                      rtw_tree,
                                                      scope_checker):
        self._nested(tmp_path, rtw_tree)
        home_flat, home_nested = tmp_path / "hf", tmp_path / "hn"
        truth_flat, _ = fuse_reconftw_outputs(
            rtw_tree, "fusiontest.example", scope_checker,
            scope_domains=["*.fusiontest.example"], home=home_flat,
            quiet=True)
        truth_nested, _ = fuse_reconftw_outputs(
            tmp_path / "out", "fusiontest.example", scope_checker,
            scope_domains=["*.fusiontest.example"], home=home_nested,
            quiet=True)
        assert truth_nested["subdomains"] == truth_flat["subdomains"]
        assert truth_nested["counts"] == truth_flat["counts"]
        assert truth_nested["hosts"] == truth_flat["hosts"]
