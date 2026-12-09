"""Scope Enforcement Proxy (v2.1.0) — air-gapped enclave test suite.

Covers, all deterministic and offline (0 real network calls, 0 real DNS):
  - manifest integrity fail-closed boot (missing / 1-byte tampered);
  - all 9 gates individually + precedence (exclusion beats wildcard and
    passive CDN; traversal defeated; read-only CDN; Host/SNI smuggling;
    destructive verbs; mandatory headers; token bucket 429 + Retry-After);
  - DnsGuard: SaaS CNAME chains, loop, max-hops, excluded-CIDR hops,
    RFC1918/loopback/IMDS/CGNAT/IPv6/IPv4-mapped-IPv6 blocking,
    split-horizon, TTL=0 rebinding IP pinning;
  - Gate 9 redirect jailbreaks (all 5 codes + schemes + IMDS + SaaS);
  - AuditChainWriter / verify_audit_chain: multi-entry chains, safe
    resume, 1-byte edit / deleted / inserted / swapped / truncated
    detection, refuse-to-append on corruption, 0600/0700 perms;
  - chaos_egress_test.py --mode hermetic: 100/100 blocked + positive
    controls + valid audit chain + exit 0;
  - CLI wiring: proxy verify-audit exit codes, chaos-test, recon/hunt
    --sandbox fail-closed exit 3 BEFORE Docker, --proxy validation;
  - safe_scanner_env() preserves HTTP_PROXY/HTTPS_PROXY/SSL_CERT_FILE
    while stripping secrets;
  - static zero-hardcoding scan (RFC 2606/5737 fixtures only).
"""

from __future__ import annotations

import ast
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RHODAWK_DIR = REPO_ROOT / "rhodawk"
ENGINE_PY = RHODAWK_DIR / "engine.py"
if str(RHODAWK_DIR) not in sys.path:
    sys.path.insert(0, str(RHODAWK_DIR))

from proxy.audit import (  # noqa: E402
    AUDIT_GENESIS_HASH,
    AuditChainTamperedError,
    AuditChainWriter,
    compute_entry_hash,
    verify_audit_chain,
)
from proxy.chaos_egress_test import (  # noqa: E402
    ALLOWED_CIDR,
    EXCLUDED_CIDR_MANIFEST,
    EXCLUDED_HOST_A,
    EXCLUDED_PATH,
    EXCLUDED_PATH_HOST,
    IN_SCOPE_WILD,
    PASSIVE_CDN_HOST,
    RESTRICTED_PREFIX,
    _build_hermetic_engine,
    build_vectors,
    main as chaos_main,
    MockResolver,
    run_enclave,
    run_hermetic,
)
from proxy.config import (  # noqa: E402
    DEFAULT_THIRD_PARTY_CNAME_DENYLIST,
    PolicyOverlayError,
    ProxyConfig,
    ProxyPolicyOverlay,
    load_policy_overlay,
)
from proxy.dns_guard import (  # noqa: E402
    DnsGuard,
    classify_ip_safety,
)
from proxy.enclave import EnclaveError, resolve_manifest_arg  # noqa: E402
from proxy.policy import (  # noqa: E402
    PolicyDecision,
    ProxyPolicyEngine,
    ProxyRequestContext,
    TokenBucket,
    normalize_request_path,
    path_prefix_denies,
)
from tools.credentials import (  # noqa: E402
    PROXY_TRANSPORT_VARS,
    redact_env_for_scanners,
    safe_scanner_env,
)


@pytest.fixture()
def fixture_engine(tmp_path):
    """The synthetic RFC 2606/5737 engine (mock resolver, zero packets)."""
    engine, manifest, config, tmp = _build_hermetic_engine()
    return engine


def _ctx(method="GET", host="api.inscope.example", path="/",
         scheme="https", headers=None, sni=None, port=443):
    hdrs = {"host": host}
    for k, v in (headers or {}).items():       # headers arrive lowercased
        hdrs[k.lower()] = v
    return ProxyRequestContext(method=method, scheme=scheme, host=host,
                               port=port, path=path, headers=hdrs,
                               sni_host=sni if sni is not None else host)


def _write_manifest(tmp_path, **overrides) -> Path:
    from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
    kwargs = dict(
        program_handle="acme",
        allow_patterns=[IN_SCOPE_WILD, ALLOWED_CIDR],
        exclude_patterns=[EXCLUDED_HOST_A, EXCLUDED_CIDR_MANIFEST],
        mandatory_headers={"X-Bug-Bounty": "acme"},
        max_rps=5.0,
    )
    kwargs.update(overrides)
    manifest = CompiledScopeManifest(**kwargs)
    return manifest.save(tmp_path / "compiled_scope.json")


# ── 1. Manifest integrity fail-closed boot ──────────────────────────────────

class TestManifestFailClosedBoot:
    def test_missing_manifest_refuses_to_initialize(self, tmp_path):
        cfg = ProxyConfig(manifest_path=tmp_path / "nope.json",
                          audit_log_path=tmp_path / "audit.jsonl")
        with pytest.raises((ValueError, OSError, FileNotFoundError)):
            ProxyPolicyEngine(cfg)

    def test_tampered_manifest_refuses_to_initialize(self, tmp_path):
        path = _write_manifest(tmp_path)
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["max_rps"] = 999.0                      # 1-field tamper
        path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "audit.jsonl")
        with pytest.raises(ValueError):
            ProxyPolicyEngine(cfg)

    def test_valid_manifest_boots_and_exposes_authority(self, tmp_path):
        path = _write_manifest(tmp_path)
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "audit.jsonl")
        engine = ProxyPolicyEngine(cfg)
        assert engine.manifest.manifest_sha256
        assert engine.effective_rps == 5.0
        assert engine.effective_mandatory_headers["X-Bug-Bounty"] == "acme"


# ── 2. The 9 gates ───────────────────────────────────────────────────────────

class TestGate0SchemePortHostSni:
    def test_bad_scheme_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(scheme="ftp"))
        assert not d.allowed and "SCHEME_NOT_ALLOWED" in d.reason

    def test_invalid_ports_blocked(self, fixture_engine):
        for port in (0, 70000, -1):
            d = fixture_engine.evaluate_request(_ctx(port=port))
            assert not d.allowed and "INVALID_PORT" in d.reason

    def test_host_header_mismatch_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(headers={"Host": "evil.invalid"}))
        assert not d.allowed and "HOST_HEADER_MISMATCH" in d.reason

    def test_fqdn_dot_host_header_smuggling_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(
            _ctx(headers={"Host": "api.inscope.example."}))
        assert not d.allowed and "HOST_HEADER_MISMATCH" in d.reason

    def test_sni_mismatch_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(sni="evil.invalid"))
        assert not d.allowed and "SNI_HOST_MISMATCH" in d.reason

    def test_matching_host_header_passes_gate0(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx())
        assert d.allowed


class TestGate1ExclusionPrecedence:
    def test_exclusion_beats_wildcard(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(host=EXCLUDED_HOST_A))
        assert not d.allowed and "EXPLICIT_SCOPE_EXCLUSION" in d.reason

    def test_exclusion_beats_passive_cdn(self, tmp_path):
        engine, _m, _c, _t = _build_hermetic_engine(
            {"passive_cdn_hosts": [EXCLUDED_HOST_A]})
        d = engine.evaluate_request(_ctx(host=EXCLUDED_HOST_A, method="GET"))
        assert not d.allowed and "EXPLICIT_SCOPE_EXCLUSION" in d.reason

    def test_exclusion_cidr_beats_allow_cidr(self, fixture_engine):
        # 198.51.100.200 sits in the allow /24 but in the overlay-excluded /25.
        d = fixture_engine.evaluate_request(_ctx(host="198.51.100.200"))
        assert not d.allowed and "EXPLICIT_SCOPE_EXCLUSION" in d.reason

    def test_connect_to_excluded_host_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_connect(EXCLUDED_HOST_A, 443)
        assert not d.allowed and "EXPLICIT_SCOPE_EXCLUSION" in d.reason


class TestGate2PathExclusions:
    def test_denied_prefix_blocks_exact_and_children(self, fixture_engine):
        for path in (RESTRICTED_PREFIX, RESTRICTED_PREFIX + "/x",
                     RESTRICTED_PREFIX + "/deep/er"):
            d = fixture_engine.evaluate_request(_ctx(path=path))
            assert not d.allowed and "EXCLUDED_L7_PATH" in d.reason, path

    def test_segment_boundary_not_overbroad(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(path="/restrictedCorp"))
        assert d.allowed, d.reason

    @pytest.mark.parametrize("raw", [
        "/./" + RESTRICTED_PREFIX.lstrip("/"),
        "/public/../" + RESTRICTED_PREFIX.lstrip("/"),
        "/%72estricted",
        "//restricted",
        RESTRICTED_PREFIX + "/",
        "/%252e%252e/" + RESTRICTED_PREFIX.lstrip("/"),
    ])
    def test_traversal_and_encoding_defeated(self, fixture_engine, raw):
        d = fixture_engine.evaluate_request(_ctx(path=raw))
        assert not d.allowed and "EXCLUDED_L7_PATH" in d.reason, raw

    def test_manifest_path_exclusion_surgical(self, fixture_engine):
        blocked = fixture_engine.evaluate_request(
            _ctx(host=EXCLUDED_PATH_HOST, path=f"{EXCLUDED_PATH}/keys"))
        assert not blocked.allowed and "EXCLUDED_L7_PATH" in blocked.reason
        public = fixture_engine.evaluate_request(
            _ctx(host=EXCLUDED_PATH_HOST, path="/public"))
        assert public.allowed, public.reason

    def test_overlay_host_scoped_prefix(self, tmp_path):
        engine, _m, _c, _t = _build_hermetic_engine(
            {"host_denied_path_prefixes": {"api.inscope.example": ["/admin"]}})
        d = engine.evaluate_request(_ctx(path="/admin/console"))
        assert not d.allowed and "EXCLUDED_L7_PATH:/admin" in d.reason
        ok = engine.evaluate_request(_ctx(path="/administrator"))
        assert ok.allowed


class TestGate3PassiveCdnReadOnly:
    @pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
    def test_read_methods_allowed(self, fixture_engine, method):
        d = fixture_engine.evaluate_request(
            _ctx(method=method, host=PASSIVE_CDN_HOST, path="/assets/app.js"))
        assert d.allowed, d.reason

    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH"])
    def test_mutations_blocked(self, fixture_engine, method):
        d = fixture_engine.evaluate_request(
            _ctx(method=method, host=PASSIVE_CDN_HOST, path="/upload"))
        assert not d.allowed
        assert "PASSIVE_CDN_MUTATION_FORBIDDEN" in d.reason


class TestGate4Allowlist:
    def test_oos_host_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(host="evil.invalid"))
        assert not d.allowed and "HOST_NOT_IN_ALLOWLIST" in d.reason

    def test_in_scope_wildcard_host_allowed(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(host="api.inscope.example"))
        assert d.allowed

    def test_literal_ip_in_allow_cidr_allowed(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(host="198.51.100.9"))
        assert d.allowed, d.reason

    def test_literal_ip_outside_allow_cidr_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx(host="203.0.114.9"))
        assert not d.allowed and "HOST_NOT_IN_ALLOWLIST" in d.reason


class TestGate5DestructiveVerbs:
    @pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH", "TRACE"])
    def test_destructive_methods_blocked(self, fixture_engine, method):
        d = fixture_engine.evaluate_request(_ctx(method=method,
                                                 path="/resource/1"))
        assert not d.allowed
        assert "DESTRUCTIVE_HTTP_VERB_BLOCKED" in d.reason

    def test_default_engine_blocks_delete_only_list_explicit(self, tmp_path):
        path = _write_manifest(tmp_path)
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "a.jsonl")
        mock = _build_hermetic_engine()[0].dns_guard._resolver
        engine = ProxyPolicyEngine(cfg, overlay=ProxyPolicyOverlay(),
                                   resolver=mock, allow_doc_ranges=True)
        d = engine.evaluate_request(_ctx(method="DELETE", path="/r"))
        assert not d.allowed and "DESTRUCTIVE_HTTP_VERB_BLOCKED:DELETE" in d.reason
        # an explicitly configured empty list disables the method block
        engine2 = ProxyPolicyEngine(
            cfg, overlay=ProxyPolicyOverlay(destructive_methods=[]),
            resolver=mock, allow_doc_ranges=True)
        d2 = engine2.evaluate_request(_ctx(method="DELETE", path="/r"))
        assert d2.allowed


class TestGate6DnsPinning:
    def test_saas_cname_trap_blocked_in_request_path(self, fixture_engine):
        d = fixture_engine.evaluate_request(
            _ctx(host="support.inscope.example"))
        assert not d.allowed and "BLOCKED_3RD_PARTY_SAAS_CNAME" in d.reason

    def test_dns_failure_fails_closed(self, fixture_engine):
        # in-scope wildcard host with NO mock A/AAAA answer -> Gate 6 empty
        d = fixture_engine.evaluate_request(_ctx(host="nodns.inscope.example"))
        assert not d.allowed
        assert d.reason.startswith(("BLOCKED_EMPTY_DNS_RECORDS",
                                    "BLOCKED_DNS_RESOLUTION_ERROR"))


class TestGate7RateLimit:
    def test_burst_returns_429_with_retry_after(self, tmp_path):
        path = _write_manifest(tmp_path, max_rps=2.0)
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "a.jsonl")
        engine = ProxyPolicyEngine(cfg,
                                   resolver=_build_hermetic_engine()[0]
                                   .dns_guard._resolver,
                                   allow_doc_ranges=True)
        verdicts = [engine.evaluate_request(
            _ctx(host="burst.inscope.example", path="/"))
            for _ in range(5)]
        assert verdicts[0].allowed and verdicts[1].allowed
        limited = [v for v in verdicts if v.action == "RATE_LIMITED"]
        assert limited, "burst never rate-limited"
        assert all(v.status_code == 429 for v in limited)
        assert all("RATE_LIMIT_EXCEEDED" in v.reason for v in limited)
        assert all((v.retry_after or 0) > 0 for v in limited)

    def test_effective_rps_only_tightens(self, tmp_path):
        path = _write_manifest(tmp_path, max_rps=5.0)
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "a.jsonl")
        loose = ProxyPolicyEngine(cfg, overlay=ProxyPolicyOverlay(
            max_rps_override=50.0))
        assert loose.effective_rps == 5.0          # can NEVER rise above manifest
        tight = ProxyPolicyEngine(cfg, overlay=ProxyPolicyOverlay(
            max_rps_override=1.5))
        assert tight.effective_rps == 1.5


class TestGate8MandatoryHeaders:
    def test_headers_stamped_on_allow(self, fixture_engine):
        d = fixture_engine.evaluate_request(_ctx())
        assert d.allowed
        assert d.inject_headers.get("X-Bug-Bounty") == "chaos-local"

    def test_manifest_wins_on_header_conflict(self, tmp_path):
        path = _write_manifest(tmp_path)          # X-Bug-Bounty: acme
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "a.jsonl")
        engine = ProxyPolicyEngine(
            cfg, overlay=ProxyPolicyOverlay(
                extra_mandatory_headers={"X-Bug-Bounty": "overlay",
                                         "X-Extra": "yes"}),
            resolver=_build_hermetic_engine()[0].dns_guard._resolver,
            allow_doc_ranges=True)
        d = engine.evaluate_request(_ctx())
        assert d.inject_headers["X-Bug-Bounty"] == "acme"      # manifest wins
        assert d.inject_headers["X-Extra"] == "yes"


# ── 3. Gate 9 — redirect jailbreaks ─────────────────────────────────────────

class TestGate9Redirects:
    SOURCE = "https://api.inscope.example/redir"

    @pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
    def test_all_codes_to_oos_host_blocked(self, fixture_engine, code):
        d = fixture_engine.evaluate_redirect(self.SOURCE, code,
                                             "https://evil.invalid/x")
        assert not d.allowed
        assert d.action == "BLOCK_REDIRECT" and d.status_code == 403
        assert "OUT_OF_SCOPE_REDIRECT_TARGET" in d.reason

    @pytest.mark.parametrize("loc", ["file:///etc/passwd",
                                     "javascript:alert(1)",
                                     "data:text/html,x",
                                     "gopher://evil.invalid",
                                     "ws://evil.invalid"])
    def test_bad_schemes_blocked(self, fixture_engine, loc):
        d = fixture_engine.evaluate_redirect(self.SOURCE, 302, loc)
        assert not d.allowed and "OUT_OF_SCOPE_REDIRECT_SCHEME" in d.reason

    def test_imds_redirect_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(
            self.SOURCE, 302, "http://169.254.169.254/latest/meta-data/")
        assert not d.allowed and "OUT_OF_SCOPE_REDIRECT_TARGET" in d.reason

    def test_excluded_path_redirect_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(
            self.SOURCE, 302, f"https://{EXCLUDED_PATH_HOST}{EXCLUDED_PATH}")
        assert not d.allowed and "EXCLUDED_L7_PATH" in d.reason

    def test_saas_cname_redirect_blocked(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(
            self.SOURCE, 302, "https://support.inscope.example/help")
        assert not d.allowed and "OUT_OF_SCOPE_REDIRECT_TARGET" in d.reason

    def test_in_scope_redirect_allowed(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(
            self.SOURCE, 302, "https://api.inscope.example/ok")
        assert d.allowed and d.pinned_ip == "198.51.100.10"

    def test_non_redirect_status_is_noop(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(self.SOURCE, 200,
                                             "https://evil.invalid/x")
        assert d.allowed and d.reason == "NO_REDIRECT_TO_EVALUATE"

    def test_empty_location_is_noop(self, fixture_engine):
        d = fixture_engine.evaluate_redirect(self.SOURCE, 302, "")
        assert d.allowed


# ── 4. DnsGuard ──────────────────────────────────────────────────────────────

class TestDnsGuard:
    @pytest.fixture()
    def guard(self, fixture_engine):
        return fixture_engine.dns_guard

    def test_single_hop_saas_cname_blocked(self, guard):
        r = guard.verify_host("support.inscope.example")
        assert not r.allowed and "BLOCKED_3RD_PARTY_SAAS_CNAME" in r.reason
        assert r.cname_chain == ["support-trap.zendesk.com"]

    def test_multi_hop_saas_cname_blocked(self, guard):
        r = guard.verify_host("hop1.inscope.example")
        assert not r.allowed and "BLOCKED_3RD_PARTY_SAAS_CNAME" in r.reason
        assert r.cname_chain == ["edge.acme-cdn.test", "origin-trap.lever.co"]

    def test_cname_to_excluded_host_blocked(self, guard):
        r = guard.verify_host("cname-excluded.inscope.example")
        assert not r.allowed and "BLOCKED_CNAME_IN_EXCLUSIONS" in r.reason

    def test_cname_loop_detected(self, guard):
        r = guard.verify_host("loop.inscope.example")
        assert not r.allowed and "BLOCKED_CNAME_LOOP" in r.reason

    def test_cname_max_hops_detected(self, guard):
        r = guard.verify_host("longchain.inscope.example")
        assert not r.allowed and "BLOCKED_CNAME_MAX_HOPS" in r.reason

    def test_safe_host_returns_pinned_ip(self, guard):
        r = guard.verify_host("api.inscope.example")
        assert r.allowed and r.reason == "DNS_AND_CNAME_SAFE"
        assert r.pinned_ip == "198.51.100.10"
        assert r.resolved_ips == ["198.51.100.10"]

    def test_literal_public_ip_ok(self, guard):
        r = guard.verify_host("198.51.100.10")
        assert r.allowed and r.reason == "LITERAL_PUBLIC_IP_OK"
        assert r.pinned_ip == "198.51.100.10"

    @pytest.mark.parametrize("ip", [
        "169.254.169.254", "127.0.0.1", "10.0.0.1", "172.16.0.1",
        "192.168.1.1", "100.64.0.1", "0.0.0.0", "::1", "fe80::1",
        "::ffff:169.254.169.254", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
    ])
    def test_private_and_mapped_ips_blocked(self, ip):
        ok, reason = classify_ip_safety(ip)
        assert not ok and reason.startswith("BLOCKED_NON_PUBLIC_IP"), ip

    def test_loopback_relaxed_only_programmatically(self):
        ok, _ = classify_ip_safety("127.0.0.1", allow_loopback=True)
        assert ok
        ok2, _ = classify_ip_safety("::ffff:127.0.0.1", allow_loopback=True)
        assert ok2
        assert not classify_ip_safety("169.254.169.254",
                                      allow_loopback=True)[0]

    def test_documentation_ranges_need_explicit_flag(self):
        assert not classify_ip_safety("198.51.100.10")[0]
        assert classify_ip_safety("198.51.100.10", allow_doc_ranges=True)[0]
        assert not classify_ip_safety("169.254.169.254",
                                      allow_doc_ranges=True)[0]

    def test_excluded_cidr_blocking(self):
        import ipaddress  # noqa: PLC0415
        nets = [ipaddress.ip_network("203.0.113.0/24")]
        # doc ranges relaxed (test fixtures) so the CIDR check is what fires
        ok, reason = classify_ip_safety("203.0.113.9", excluded_cidrs=nets,
                                        allow_doc_ranges=True)
        assert not ok and reason.startswith("BLOCKED_EXCLUDED_CIDR")
        # without the relaxation the private-range gate fires first (fail closed)
        ok2, reason2 = classify_ip_safety("203.0.113.9", excluded_cidrs=nets)
        assert not ok2 and reason2.startswith("BLOCKED_NON_PUBLIC_IP")

    @pytest.mark.parametrize("host", ["metadata.google.internal",
                                      "metadata.goog", "localhost",
                                      "localhost.localdomain"])
    def test_metadata_hostnames_blocked_pre_dns(self, guard, host):
        r = guard.verify_host(host)
        assert not r.allowed and "BLOCKED_METADATA_HOST" in r.reason

    def test_empty_dns_fails_closed(self, guard):
        r = guard.verify_host("totally-unknown.invalid")
        assert not r.allowed and "BLOCKED_EMPTY_DNS_RECORDS" in r.reason

    def test_split_horizon_blocked(self, guard):
        r = guard.verify_host("split-horizon.inscope.example")
        assert not r.allowed and "BLOCKED_NON_PUBLIC_IP" in r.reason

    def test_ttl0_rebinding_pinned_then_blocked(self, guard):
        first = guard.verify_host("rebind.inscope.example")
        assert first.allowed and first.pinned_ip == "198.51.100.10"
        second = guard.verify_host("rebind.inscope.example")
        assert not second.allowed and "BLOCKED_NON_PUBLIC_IP" in second.reason
        # the pin NEVER adopts the rebinding answer
        assert first.pinned_ip != "169.254.169.254"

    def test_anchored_denylist_matching(self):
        from proxy.dns_guard import matches_denylist  # noqa: PLC0415
        assert matches_denylist("foo.zendesk.com", ("zendesk.com",)) == "zendesk.com"
        assert matches_denylist("a.b.zendesk.com", ("zendesk.com",)) == "zendesk.com"
        assert matches_denylist("evilzendesk.com", ("zendesk.com",)) is None
        assert matches_denylist("zendesk.com.evil.invalid",
                                ("zendesk.com",)) is None


# ── 5. Audit chain ───────────────────────────────────────────────────────────

class TestAuditChain:
    def _writer(self, tmp_path):
        return AuditChainWriter(tmp_path / "audit" / "audit_chain.jsonl",
                                manifest_sha256="a" * 64,
                                program_handle="acme")

    def test_valid_multi_entry_chain(self, tmp_path):
        w = self._writer(tmp_path)
        w.boot()
        w.write("ALLOW", "IN_SCOPE_VERIFIED", method="GET",
                host="api.inscope.example", port=443, path="/")
        w.write("BLOCK", "HOST_NOT_IN_ALLOWLIST:evil.invalid", method="GET",
                host="evil.invalid", port=443, path="/")
        w.shutdown()
        res = verify_audit_chain(w.path)
        assert res.valid and res.total_entries == 4
        assert res.counts == {"ALLOW": 1, "BLOCK": 1, "BOOT": 1,
                              "SHUTDOWN": 1}
        assert res.manifest_sha256s == ["a" * 64]
        assert res.tip_hash != AUDIT_GENESIS_HASH

    def test_genesis_prev_hash_and_seq(self, tmp_path):
        w = self._writer(tmp_path)
        entry = w.write("ALLOW", "ok")
        assert entry["seq"] == 1 and entry["prev_hash"] == AUDIT_GENESIS_HASH

    def test_safe_resume_across_restarts(self, tmp_path):
        w1 = self._writer(tmp_path)
        w1.write("ALLOW", "one")
        w1.write("BLOCK", "two")
        w2 = self._writer(tmp_path)             # re-open the same chain
        entry = w2.write("ALLOW", "three")
        assert entry["seq"] == 3
        res = verify_audit_chain(w2.path)
        assert res.valid and res.total_entries == 3

    def _tampered(self, tmp_path, mutate):
        w = self._writer(tmp_path)
        w.write("ALLOW", "one")
        w.write("ALLOW", "two")
        w.write("ALLOW", "three")
        lines = w.path.read_text(encoding="utf-8").splitlines()
        lines = mutate(lines)
        w.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_one_byte_field_edit_detected(self, tmp_path):
        self._tampered(tmp_path, lambda lines: [
            lines[0],
            json.dumps({**json.loads(lines[1]), "reason": "edited"},
                       sort_keys=True, separators=(",", ":")),
            lines[2]])
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid and res.failed_line == 2

    def test_deleted_line_detected(self, tmp_path):
        self._tampered(tmp_path, lambda lines: [lines[0], lines[2]])
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid

    def test_inserted_line_detected(self, tmp_path):
        def insert(lines):
            clone = dict(json.loads(lines[1]))
            clone["seq"] = 2
            clone["prev_hash"] = clone["curr_hash"]
            clone.pop("curr_hash")
            clone["curr_hash"] = compute_entry_hash(clone)
            return [lines[0], json.dumps(clone, sort_keys=True,
                                         separators=(",", ":")), lines[1],
                    lines[2]]
        self._tampered(tmp_path, insert)
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid

    def test_swapped_lines_detected(self, tmp_path):
        self._tampered(tmp_path, lambda lines: [lines[0], lines[2], lines[1]])
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid

    def test_truncated_json_detected(self, tmp_path):
        self._tampered(tmp_path, lambda lines:
                       [lines[0], lines[1][:60], lines[2]])
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid

    def test_broken_seq_detected(self, tmp_path):
        self._tampered(tmp_path, lambda lines: [
            lines[0], lines[1],
            json.dumps({**json.loads(lines[2]), "seq": 9},
                       sort_keys=True, separators=(",", ":"))])
        res = verify_audit_chain(tmp_path / "audit" / "audit_chain.jsonl")
        assert not res.valid and res.failed_line == 3

    def test_refuses_to_append_on_corrupted_chain(self, tmp_path):
        self._tampered(tmp_path, lambda lines: [
            lines[0],
            json.dumps({**json.loads(lines[1]), "decision": "SHUTDOWN"},
                       sort_keys=True, separators=(",", ":")),
            lines[2]])
        with pytest.raises(AuditChainTamperedError):
            self._writer(tmp_path)

    def test_file_and_dir_permissions(self, tmp_path):
        w = self._writer(tmp_path)
        w.write("ALLOW", "x")
        mode = stat.S_IMODE(w.path.stat().st_mode)
        assert mode == 0o600
        dir_mode = stat.S_IMODE(w.path.parent.stat().st_mode)
        assert dir_mode == 0o700

    def test_unknown_decision_rejected(self, tmp_path):
        w = self._writer(tmp_path)
        with pytest.raises(ValueError):
            w.write("MAYBE", "not a decision")

    def test_thread_safety_and_durability(self, tmp_path):
        w = self._writer(tmp_path)
        def burst(n):
            for i in range(n):
                w.write("ALLOW", f"t{i}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(burst, [10] * 8))
        assert w.seq == 80
        res = verify_audit_chain(w.path)
        assert res.valid and res.total_entries == 80

    def test_hash_chain_is_deterministic(self, tmp_path):
        entry = {"seq": 1, "decision": "ALLOW", "reason": "x"}
        h1 = compute_entry_hash({**entry, "curr_hash": "z"})
        h2 = compute_entry_hash({**entry, "curr_hash": "zzzz"})
        assert h1 == h2 and len(h1) == 64


# ── 6. Chaos harness (hermetic) ──────────────────────────────────────────────

class TestChaosHarnessHermetic:
    def test_vector_table_is_120_across_6_categories(self):
        vectors = build_vectors()
        assert len(vectors) == 120
        from collections import Counter  # noqa: PLC0415
        counts = Counter(v["cat"] for v in vectors)
        # v2.2.0: 6 x 20 — Category 6 is the multi-plane DNS/SOCKS5/
        # passive-intel containment set.
        assert counts == {1: 20, 2: 20, 3: 20, 4: 20, 5: 20, 6: 20}
        assert all(v["expected"] == "BLOCK" for v in vectors)

    def test_hermetic_run_full_zero_leakage(self):
        report = run_hermetic()
        assert report["total_vectors"] == 120
        assert report["blocked_vectors"] == 120
        assert report["leaked_vectors"] == 0
        assert report["positive_controls_passed"] is True
        assert report["audit_chain_valid"] is True
        assert report["exit_ok"] is True

    def test_cli_exit_0_on_zero_leakage(self, capsys):
        assert chaos_main(["--mode", "hermetic"]) == 0
        out = capsys.readouterr().out
        assert "ZERO-LEAKAGE OK" in out
        assert "blocked: 120" in out

    def test_report_writes_json(self, tmp_path):
        report_path = tmp_path / "report.json"
        chaos_main(["--mode", "hermetic", "--report", str(report_path)])
        data = json.loads(report_path.read_text(encoding="utf-8"))
        assert data["blocked_vectors"] == 120
        assert set(data["categories"]) == {"1", "2", "3", "4", "5", "6"}

    def test_fixtures_are_rfc_reserved_only(self):
        text = Path(
            RHODAWK_DIR / "proxy" / "chaos_egress_test.py").read_text(
            encoding="utf-8")
        assert ".inscope.example" in text
        assert "198.51.100." in text and "203.0.113." in text


# ── 7. CLI wiring ────────────────────────────────────────────────────────────

def _run_cli(args, tmp_path, timeout=180):
    env = dict(os.environ)
    env["RHODAWK_HOME"] = str(tmp_path / "rhodawk-home")
    return subprocess.run(
        [sys.executable, str(ENGINE_PY), *args],
        capture_output=True, text=True, timeout=timeout,
        cwd=str(REPO_ROOT), env=env)


class TestCliWiring:
    def test_proxy_help_lists_all_subcommands(self):
        proc = _run_cli(["proxy", "--help"], Path(os.environ.get("TMP", "/tmp")))
        out = proc.stdout + proc.stderr
        for sub in ("start", "up", "down", "status", "exec",
                    "verify-audit", "chaos-test"):
            assert sub in out, sub

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_recon_hunt_document_sandbox_and_proxy(self, subcmd):
        proc = _run_cli([subcmd, "--help"], Path(os.environ.get("TMP", "/tmp")))
        out = proc.stdout + proc.stderr
        assert "--sandbox" in out
        assert "--proxy" in out

    def test_verify_audit_valid_chain_exit_0(self, tmp_path):
        chain = tmp_path / "audit_chain.jsonl"
        w = AuditChainWriter(chain, manifest_sha256="b" * 64)
        w.write("ALLOW", "IN_SCOPE_VERIFIED", method="GET",
                host="api.inscope.example", port=443, path="/")
        proc = _run_cli(["proxy", "verify-audit", str(chain)], tmp_path)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert "VALID" in proc.stdout

    def test_verify_audit_tampered_chain_exit_1(self, tmp_path):
        chain = tmp_path / "audit_chain.jsonl"
        w = AuditChainWriter(chain, manifest_sha256="b" * 64)
        w.write("ALLOW", "IN_SCOPE_VERIFIED")
        lines = chain.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[0])
        entry["reason"] = "tampered-after-the-fact"
        chain.write_text(json.dumps(entry, sort_keys=True,
                                    separators=(",", ":")) + "\n",
                         encoding="utf-8")
        proc = _run_cli(["proxy", "verify-audit", str(chain)], tmp_path)
        assert proc.returncode == 1
        assert "TAMPERED" in proc.stdout

    def test_verify_audit_json_output(self, tmp_path):
        chain = tmp_path / "audit_chain.jsonl"
        w = AuditChainWriter(chain, manifest_sha256="b" * 64)
        w.write("ALLOW", "ok")
        proc = _run_cli(["proxy", "verify-audit", str(chain), "--json"],
                        tmp_path)
        data = json.loads(proc.stdout)
        assert data["valid"] is True and data["total_entries"] == 1

    def test_verify_audit_missing_file_exit_1(self, tmp_path):
        proc = _run_cli(["proxy", "verify-audit",
                         str(tmp_path / "nope.jsonl")], tmp_path)
        assert proc.returncode == 1

    def test_chaos_test_hermetic_via_cli_exit_0(self, tmp_path):
        proc = _run_cli(["--no-banner", "proxy", "chaos-test",
                         "--mode", "hermetic"], tmp_path, timeout=300)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-2000:]
        assert "ZERO-LEAKAGE OK" in out

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_sandbox_missing_manifest_fails_closed_exit3_before_docker(
            self, subcmd, tmp_path):
        """Exit 3 with SCOPE BLOCK proves the manifest authority is resolved
        BEFORE Docker is ever touched (Docker is absent in CI — a wrong
        ordering would fail with the enclave/Docker error instead)."""
        proc = _run_cli([subcmd, "missing-manifest-test.invalid", "--sandbox",
                         "--scope-manifest",
                         str(tmp_path / "definitely-missing.json")], tmp_path)
        out = proc.stdout + proc.stderr
        assert proc.returncode == 3, out[-1500:]
        assert "SCOPE BLOCK" in out
        assert "not found" in out

    @pytest.mark.parametrize("subcmd", ["recon", "hunt"])
    def test_env_sandbox_equivalent(self, subcmd, tmp_path, monkeypatch):
        env = dict(os.environ)
        env["RHODAWK_HOME"] = str(tmp_path / "rhodawk-home")
        env["RHODAWK_SANDBOX"] = "1"
        proc = subprocess.run(
            [sys.executable, str(ENGINE_PY), subcmd,
             "missing-manifest-test.invalid", "--scope-manifest",
             str(tmp_path / "definitely-missing.json")],
            capture_output=True, text=True, timeout=180,
            cwd=str(REPO_ROOT), env=env)
        assert proc.returncode == 3
        assert "SCOPE BLOCK" in proc.stdout + proc.stderr

    def test_invalid_proxy_scheme_exit_2(self, tmp_path):
        proc = _run_cli(["recon", "api.inscope.example", "--proxy",
                         "ftp://proxy.example:8080"], tmp_path)
        assert proc.returncode == 2
        assert "http://" in proc.stdout + proc.stderr

    def test_proxy_env_stamped_into_safe_child_env(self, tmp_path):
        """The full child-env contract: --proxy URL lands in the redacted
        child env for the scanner scripts."""
        import importlib
        engine_mod = importlib.import_module("engine")
        child = engine_mod.safe_scanner_env({"RECON_OUT_DIR": "/tmp/x"})
        engine_mod._apply_proxy_env(child, "http://127.0.0.1:8080")
        assert child["HTTP_PROXY"] == "http://127.0.0.1:8080"
        assert child["HTTPS_PROXY"] == "http://127.0.0.1:8080"
        assert child["NO_PROXY"].startswith("localhost")


# ── 8. safe_scanner_env transport preservation ───────────────────────────────

class TestScannerEnvTransportPreservation:
    def test_proxy_and_ca_vars_survive_redaction(self):
        env = {
            "PATH": "/usr/bin:/bin",
            "HTTP_PROXY": "http://172.28.0.2:8080",
            "HTTPS_PROXY": "http://172.28.0.2:8080",
            "http_proxy": "http://172.28.0.2:8080",
            "https_proxy": "http://172.28.0.2:8080",
            "ALL_PROXY": "http://172.28.0.2:8080",
            "all_proxy": "http://172.28.0.2:8080",
            "NO_PROXY": "localhost,127.0.0.1",
            "no_proxy": "localhost,127.0.0.1",
            "SSL_CERT_FILE": "/etc/rhodawk/ca/mitmproxy-ca-cert.pem",
            "REQUESTS_CA_BUNDLE": "/etc/rhodawk/ca/mitmproxy-ca-cert.pem",
            "CURL_CA_BUNDLE": "/etc/rhodawk/ca/mitmproxy-ca-cert.pem",
            "NODE_EXTRA_CA_CERTS": "/etc/rhodawk/ca/mitmproxy-ca-cert.pem",
            "H1_API_TOKEN": "h1-secret",
            "STRIPE_API_KEY": "sk-live-x",
            "GITLAB_TOKEN": "gl-x",
            "DB_PASSWORD": "hunter2",
            "MY_CORP_PRIVATE_KEY": "-----BEGIN",
        }
        out = redact_env_for_scanners(env)
        for var in PROXY_TRANSPORT_VARS:
            assert out.get(var) == env[var], var
        for secret in ("H1_API_TOKEN", "STRIPE_API_KEY", "GITLAB_TOKEN",
                       "DB_PASSWORD", "MY_CORP_PRIVATE_KEY"):
            assert secret not in out, secret

    def test_hypothetical_proxy_token_still_stripped(self):
        out = redact_env_for_scanners({"HTTPS_PROXY_TOKEN": "x"})
        assert "HTTPS_PROXY_TOKEN" not in out

    def test_safe_scanner_env_merges_proxy_extra(self):
        env = safe_scanner_env({"HTTP_PROXY": "http://127.0.0.1:8080",
                                "SECRET_VALUE": None})
        assert env["HTTP_PROXY"] == "http://127.0.0.1:8080"
        assert "SECRET_VALUE" not in env


# ── 9. Config / overlay semantics ────────────────────────────────────────────

class TestConfigAndOverlay:
    def test_from_env_factory(self, tmp_path, monkeypatch):
        manifest = _write_manifest(tmp_path)
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(manifest))
        monkeypatch.setenv("RHODAWK_PROXY_PORT", "9090")
        monkeypatch.setenv("RHODAWK_PROXY_BIND_HOST", "0.0.0.0")
        monkeypatch.setenv("RHODAWK_PROXY_AUDIT_LOG",
                           str(tmp_path / "a" / "chain.jsonl"))
        cfg = ProxyConfig.from_env()
        assert cfg.listen_port == 9090
        assert cfg.listen_host == "0.0.0.0"
        assert cfg.manifest_path == manifest

    def test_from_env_missing_manifest_fails_closed(self, monkeypatch):
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        with pytest.raises(ValueError):
            ProxyConfig.from_env()

    def test_audit_path_defaults_under_data_home(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        manifest = _write_manifest(tmp_path)
        # program_handle() derives from the handle-named conventions
        manifest = manifest.rename(tmp_path / "acme_compiled_scope.json")
        cfg = ProxyConfig(manifest_path=manifest)
        audit = Path(cfg.audit_log_path)
        assert audit == (tmp_path / "home" / "proxy" / "acme" / "audit" /
                         "audit_chain.jsonl")

    def test_overlay_rejects_unknown_keys(self, tmp_path):
        path = tmp_path / "overlay.json"
        path.write_text(json.dumps({"no_such_key": 1}), encoding="utf-8")
        with pytest.raises(PolicyOverlayError):
            load_policy_overlay(path)

    def test_overlay_rejects_bad_rps(self):
        with pytest.raises(PolicyOverlayError):
            ProxyPolicyOverlay(max_rps_override=0)

    def test_cname_denylist_replace_and_append(self):
        base = ProxyPolicyOverlay()
        assert "zendesk.com" in base.effective_cname_denylist
        appended = ProxyPolicyOverlay(
            extra_third_party_cname_denylist=["example-saas.test"])
        assert "example-saas.test" in appended.effective_cname_denylist
        assert "zendesk.com" in appended.effective_cname_denylist
        replaced = ProxyPolicyOverlay(
            replace_third_party_cname_denylist=["only-this.test"])
        assert replaced.effective_cname_denylist == ("only-this.test",)

    def test_default_denylist_synced_with_recon_engine_saas(self):
        """The generic denylist must stay in sync with recon_engine.sh's
        SaaS quarantine tuple (recon_engine.sh:915)."""
        script = (RHODAWK_DIR / "tools" / "recon_engine.sh").read_text(
            encoding="utf-8")
        marker = "SAAS = ("
        start = script.index(marker) + len(marker)
        end = script.index(")", start)
        saas = {item.strip().strip('"').strip("'")
                for item in script[start:end].split(",") if item.strip()}
        assert saas
        assert saas == set(DEFAULT_THIRD_PARTY_CNAME_DENYLIST), (
            "DEFAULT_THIRD_PARTY_CNAME_DENYLIST drifted from recon_engine.sh")

    def test_loopback_targets_never_env_enabled(self, tmp_path):
        """$RHODAWK_PROXY_ALLOW_TEST_LOOPBACK-style env vars are NOT honored:
        only a programmatic ProxyPolicyOverlay may relax loopback."""
        path = _write_manifest(tmp_path)
        cfg = ProxyConfig(manifest_path=path,
                          audit_log_path=tmp_path / "a.jsonl")
        engine = ProxyPolicyEngine(cfg)
        assert engine.dns_guard.allow_loopback is False


# ── 10. Enclave helpers (no Docker needed) ──────────────────────────────────

class TestEnclaveHelpers:
    def test_resolve_manifest_arg_by_path(self, tmp_path):
        manifest = _write_manifest(tmp_path)
        assert resolve_manifest_arg(str(manifest),
                                    home=tmp_path) == manifest

    def test_resolve_manifest_arg_missing_fails_closed(self, tmp_path):
        with pytest.raises(EnclaveError):
            resolve_manifest_arg(str(tmp_path / "missing.json"),
                                 home=tmp_path)

    def test_resolve_manifest_arg_by_handle(self, tmp_path):
        manifest = _write_manifest(tmp_path)
        target = tmp_path / "recon" / "acme" / "scope"
        target.mkdir(parents=True)
        manifest_obj_path = target / "compiled_scope.json"
        manifest_obj_path.write_text(manifest.read_text(encoding="utf-8"),
                                     encoding="utf-8")
        resolved = resolve_manifest_arg("acme", home=tmp_path)
        assert resolved.name == "compiled_scope.json"

    def test_resolve_handle_tampered_candidates_fail_closed(self, tmp_path):
        manifest = _write_manifest(tmp_path)
        target = tmp_path / "recon" / "acme" / "scope"
        target.mkdir(parents=True)
        raw = json.loads(manifest.read_text(encoding="utf-8"))
        raw["max_rps"] = 1.0
        (target / "compiled_scope.json").write_text(
            json.dumps(raw, indent=2, sort_keys=True), encoding="utf-8")
        with pytest.raises(EnclaveError):
            resolve_manifest_arg("acme", home=tmp_path)

    def test_resolve_unknown_target_fails_closed(self, tmp_path):
        with pytest.raises(EnclaveError):
            resolve_manifest_arg("unknown-handle-xyz", home=tmp_path)

    def test_docker_detection_actionable_error(self, monkeypatch, tmp_path):
        import shutil  # noqa: PLC0415
        from proxy.enclave import _detect_docker
        monkeypatch.setattr(shutil, "which", lambda name: None
                            if name == "docker" else shutil.which(name))
        with pytest.raises(EnclaveError) as exc:
            _detect_docker()
        assert "Docker is not installed" in str(exc.value)

    def test_session_dir_layout_and_permissions(self, tmp_path, monkeypatch):
        from proxy.enclave import EnclaveOrchestrator
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        base = orch._prepare_dirs("acme")
        for sub, mode in (("ca-priv", 0o700), ("ca-pub", 0o755),
                          ("audit", 0o700), ("runner-home", 0o700),
                          ("staging", 0o755), ("staging/policy", 0o755)):
            assert stat.S_IMODE((base / sub).stat().st_mode) == mode, sub
        assert stat.S_IMODE(base.stat().st_mode) == 0o700


# ── 10c. scope-compile primary+mirror dedup (v2.1.2) ─────────────────────────

class TestScopeMirrorDedup:
    """`rhodawk scope-compile <handle>` writes BOTH the primary
    ``recon/<handle>/scope/compiled_scope.json`` and the mirror
    ``scope/<handle>_compiled_scope.json`` with an identical
    manifest_sha256. Resolving the handle must treat that pair as ONE
    authority — dedupe to the primary path — while staying fail-closed
    (EnclaveError == CLI exit 3) on candidates whose sealed hashes differ
    or on any tampered/corrupt copy."""

    def _install_pair(self, home: Path, handle: str = "acme") -> Path:
        """Write a valid manifest to the primary recon location and copy it
        byte-for-byte to the scope/ mirror. Returns the primary path."""
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
        manifest = CompiledScopeManifest(
            program_handle=handle,
            allow_patterns=[IN_SCOPE_WILD],
            exclude_patterns=[],
            mandatory_headers={"X-Bug-Bounty": handle},
            max_rps=5.0,
        )
        primary_dir = home / "recon" / handle / "scope"
        primary_dir.mkdir(parents=True, exist_ok=True)
        primary = manifest.save(primary_dir / "compiled_scope.json")
        mirror_dir = home / "scope"
        mirror_dir.mkdir(parents=True, exist_ok=True)
        (mirror_dir / f"{handle}_compiled_scope.json").write_text(
            primary.read_text(encoding="utf-8"), encoding="utf-8")
        return primary

    def test_identical_mirror_resolves_to_primary(self, tmp_path):
        """scope-compile's primary+mirror pair (same manifest_sha256) is ONE
        authority: the handle resolves deterministically to the primary
        recon/<handle>/scope/compiled_scope.json instead of erroring with
        '2 manifests share program handle'."""
        home = tmp_path / "home"
        primary = self._install_pair(home)
        resolved = resolve_manifest_arg("acme", home=home)
        assert resolved == primary
        assert resolved.parent == home / "recon" / "acme" / "scope"

    def test_diverging_hashes_fail_closed(self, tmp_path):
        """Two VALID candidates for one handle whose sealed hashes differ are
        a real ambiguity — still fail closed (exit 3)."""
        from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
        home = tmp_path / "home"
        self._install_pair(home)
        divergent = CompiledScopeManifest(
            program_handle="acme",
            allow_patterns=["*.DIFFERENT.example"],
            exclude_patterns=[],
            mandatory_headers={"X-Bug-Bounty": "acme"},
            max_rps=5.0,
        )
        (home / "scope" / "acme_compiled_scope.json").write_text(
            divergent.save(tmp_path / "divergent.json").read_text(
                encoding="utf-8"), encoding="utf-8")
        with pytest.raises(EnclaveError) as excinfo:
            resolve_manifest_arg("acme", home=home)
        assert "share program handle" in str(excinfo.value)

    def test_tampered_mirror_fails_closed_despite_intact_primary(
            self, tmp_path):
        """A 1-byte-tampered mirror fails closed even though the primary is
        intact — a diverged sealed authority is a tamper signal, never a
        silent skip (exit 3)."""
        home = tmp_path / "home"
        self._install_pair(home)
        mirror = home / "scope" / "acme_compiled_scope.json"
        raw = json.loads(mirror.read_text(encoding="utf-8"))
        raw["max_rps"] = 1.0                      # breaks the sealed hash
        mirror.write_text(json.dumps(raw, indent=2, sort_keys=True),
                          encoding="utf-8")
        with pytest.raises(EnclaveError) as excinfo:
            resolve_manifest_arg("acme", home=home)
        assert "SHA-256 integrity" in str(excinfo.value)
        assert str(mirror) in str(excinfo.value)


class TestEnclaveUidMapping:
    """Bind-mount writability strategy (root vs non-root host users)."""

    def test_uid_spec_root_uses_fixed_nonroot_ids(self, monkeypatch):
        from proxy.enclave import EnclaveOrchestrator
        monkeypatch.setattr(os, "getuid", lambda: 0)
        monkeypatch.setattr(os, "getgid", lambda: 0)
        proxy_user, runner_user = EnclaveOrchestrator()._uid_spec()
        # Containers NEVER run as root, even when the host user is root.
        assert proxy_user == "10001:10001"
        assert runner_user == "10002:10002"

    def test_uid_spec_nonroot_uses_invoking_ids(self, monkeypatch):
        from proxy.enclave import EnclaveOrchestrator
        monkeypatch.setattr(os, "getuid", lambda: 23456)
        monkeypatch.setattr(os, "getgid", lambda: 23457)
        proxy_user, runner_user = EnclaveOrchestrator()._uid_spec()
        assert proxy_user == "23456:23457"
        assert runner_user == "23456:23457"

    def test_prepare_ownership_nonroot_stale_root_state_fails_closed(self,
            tmp_path, monkeypatch):
        if os.getuid() == 0:
            pytest.skip("root cannot simulate an unwritable dir")
        from proxy.enclave import EnclaveOrchestrator
        orch = EnclaveOrchestrator(home=tmp_path)
        base = orch._prepare_dirs("acme")
        (base / "ca-priv").chmod(0o500)   # unreadable/writable stale state
        try:
            with pytest.raises(EnclaveError) as exc:
                orch._prepare_ownership(base, "1:1", "1:1")
            assert "not writable" in str(exc.value)
            assert "chown" in str(exc.value)
        finally:
            (base / "ca-priv").chmod(0o700)

    def test_prepare_ownership_nonroot_unwritable_ca_pub_fails_closed(
            self, tmp_path):
        """v2.3.4 QA (Issue 1): ca-pub is a bind-mount SOURCE — a stale
        root-owned / unwritable ca-pub/ silently broke the PEP's public-CA
        export (entrypoint cp failed → curl rc=77 in the runner), so the
        non-root writability check must cover it too, with the same
        `sudo chown` remediation as the other session dirs."""
        if os.getuid() == 0:
            pytest.skip("root cannot simulate an unwritable dir")
        from proxy.enclave import EnclaveOrchestrator
        orch = EnclaveOrchestrator(home=tmp_path)
        base = orch._prepare_dirs("acme")
        (base / "ca-pub").chmod(0o500)   # stale state: not writable
        try:
            with pytest.raises(EnclaveError) as exc:
                orch._prepare_ownership(base, "1:1", "1:1")
            assert "ca-pub" in str(exc.value)
            assert "not writable" in str(exc.value)
            assert "sudo chown" in str(exc.value), \
                "the remediation hint must name the exact sudo chown command"
        finally:
            (base / "ca-pub").chmod(0o755)

    def test_prepare_ownership_nonroot_user_owned_dirs_pass(self, tmp_path):
        if os.getuid() == 0:
            pytest.skip("non-root scenario")
        from proxy.enclave import EnclaveOrchestrator
        orch = EnclaveOrchestrator(home=tmp_path)
        base = orch._prepare_dirs("acme")
        # User-owned dirs == container uid:gid: no chown needed, no error.
        orch._prepare_ownership(base, f"{os.getuid()}:{os.getgid()}",
                                f"{os.getuid()}:{os.getgid()}")


# ── 10b. Scope-authority staging (readable copies, originals untouched) ─────

class TestEnclaveStaging:
    def test_stage_authority_world_readable_and_hash_verified(self, tmp_path):
        from proxy.enclave import EnclaveOrchestrator
        manifest = _write_manifest(tmp_path)
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        base = orch._prepare_dirs("acme")
        manifest.chmod(0o600)   # simulate a private user-owned manifest
        try:
            orch._stage_authority(base, manifest, None)
            staged = base / "staging" / "compiled_scope.json"
            assert staged.is_file()
            assert stat.S_IMODE(staged.stat().st_mode) == 0o644
            # The staged copy re-verifies against manifest_sha256.
            from contracts.scope import CompiledScopeManifest  # noqa: PLC0415
            m = CompiledScopeManifest.load(str(staged),
                                           require_valid_hash=True)
            assert m.program_handle == "acme"
            assert (base / "staging" / "policy").is_dir()
            assert not (base / "staging" / "policy" / "overlay.json").exists()
            # The ORIGINAL user manifest was never re-chmod'ed by staging.
            assert stat.S_IMODE(manifest.stat().st_mode) == 0o600
        finally:
            manifest.chmod(0o644)

    def test_stage_authority_overlay_file_readable(self, tmp_path):
        from proxy.enclave import EnclaveOrchestrator
        from proxy.config import ProxyPolicyOverlay
        manifest = _write_manifest(tmp_path)
        overlay_path = tmp_path / "overlay.json"
        overlay_path.write_text(
            json.dumps(ProxyPolicyOverlay().to_dict(), indent=2,
                       sort_keys=True), encoding="utf-8")
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        base = orch._prepare_dirs("acme")
        orch._stage_authority(base, manifest, overlay_path)
        staged_overlay = base / "staging" / "policy" / "overlay.json"
        assert staged_overlay.is_file()
        assert stat.S_IMODE(staged_overlay.stat().st_mode) == 0o644

    def test_compose_env_exports_user_and_staged_paths(self, tmp_path,
            monkeypatch):
        from proxy.enclave import EnclaveOrchestrator, EnclaveSession
        monkeypatch.setattr(os, "getuid", lambda: 0)
        monkeypatch.setattr(os, "getgid", lambda: 0)
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        base = orch._prepare_dirs("acme")
        session = EnclaveSession(
            handle="acme", project="rhodawk-enclave-acme",
            compose_file=tmp_path / "compose.yml", base_dir=base,
            manifest_path=tmp_path / "compiled_scope.json",
            subnet="172.28.0.0/16", proxy_ip="172.28.0.2", proxy_port=8080,
            audit_log_path=base / "audit" / "audit_chain.jsonl",
            proxy_user="10001:10001", runner_user="10002:10002",
        )
        env = orch._compose_env(session)
        assert env["RHODAWK_PROXY_USER"] == "10001:10001"
        assert env["RHODAWK_RUNNER_USER"] == "10002:10002"
        # The STAGED copy is mounted, never the user's original manifest.
        assert env["RHODAWK_SCOPE_MANIFEST"] == \
            str(base / "staging" / "compiled_scope.json")
        assert env["RHODAWK_PROXY_POLICY_MOUNT"] == \
            str(base / "staging" / "policy")


# ── 11. Small unit seams ─────────────────────────────────────────────────────

class TestTokenBucket:
    def test_capacity_then_refusal(self):
        bucket = TokenBucket(rate=0.0001, capacity=3.0)
        assert bucket.try_consume() == (True, 0.0)
        assert bucket.try_consume() == (True, 0.0)
        assert bucket.try_consume() == (True, 0.0)
        allowed, retry = bucket.try_consume()
        assert not allowed and retry > 0

    def test_refill_over_time(self):
        bucket = TokenBucket(rate=50.0, capacity=1.0)
        assert bucket.try_consume()[0]
        time.sleep(0.05)
        assert bucket.try_consume()[0]


class TestPathNormalization:
    @pytest.mark.parametrize("raw,expected", [
        ("/admin", "/admin"),
        ("/admin?x=1#frag", "/admin"),
        ("/./admin", "/admin"),
        ("/public/../admin", "/admin"),
        ("/%61dmin", "/admin"),
        ("//admin", "/admin"),
        ("/%252e%252e/admin", "/admin"),
        ("", "/"),
        ("/admin/", "/admin/"),
        ("/a//b///c", "/a/b/c"),
    ])
    def test_normalize(self, raw, expected):
        assert normalize_request_path(raw) == expected

    def test_prefix_denies_segment_boundary(self):
        assert path_prefix_denies("/admin", "/admin")
        assert path_prefix_denies("/admin/x", "/admin")
        assert not path_prefix_denies("/administrator", "/admin")
        assert path_prefix_denies("/internal/x", "/internal/")
        assert path_prefix_denies("/anything", "/")

    def test_double_encoded_prefix_matches_after_two_unquote_passes(self):
        # %252e%252e -> (pass 1) %2e%2e -> (pass 2) .. -> normpath collapses
        assert normalize_request_path("/%252e%252e/restricted") == "/restricted"
        assert normalize_request_path("/%252e%252e/admin") == "/admin"


# ── 12. Static zero-hardcoding gate ─────────────────────────────────────────

BANNED_STRINGS = (
    "netflix.com", "nflxext.com", "ir.netflix.net", "netflix",
    "cloudflare.com", "172.65.", "/etc/pep", "/root/.rhodawk",
    "/var/log/pep",
)
SCAN_TARGETS = [
    RHODAWK_DIR / "proxy",
    REPO_ROOT / "docker" / "enclave",
    REPO_ROOT / "scripts" / "verify_zero_leakage.sh",
]


class TestZeroHardcoding:
    @pytest.mark.parametrize("path", SCAN_TARGETS, ids=str)
    def test_no_real_brands_or_hardcoded_paths(self, path):
        assert path.exists(), f"missing scan target: {path}"
        files = ([path] if path.is_file() else
                 sorted(p for p in path.rglob("*") if p.is_file()))
        assert files
        for f in files:
            text = f.read_text(encoding="utf-8", errors="replace").lower()
            for banned in BANNED_STRINGS:
                assert banned not in text, f"{f.name} contains {banned!r}"

    def test_eth0_never_hardcoded_in_receipt_script(self):
        text = (REPO_ROOT / "scripts" /
                "verify_zero_leakage.sh").read_text(encoding="utf-8")
        assert "eth0" not in text
        assert "--iface" in text

    def test_proxy_package_imports_clean_without_optional_extras(self):
        """`import rhodawk.proxy.*` works with mitmproxy/dnspython absent
        (addon.py keeps mitmproxy lazy)."""
        proc = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, '.');\n"
             "import rhodawk.proxy, rhodawk.proxy.config, "
             "rhodawk.proxy.policy, rhodawk.proxy.dns_guard, "
             "rhodawk.proxy.audit, rhodawk.proxy.enclave, "
             "rhodawk.proxy.addon, rhodawk.proxy.chaos_egress_test;\n"
             "print('proxy-ok')"],
            capture_output=True, text=True, timeout=120, cwd=str(REPO_ROOT))
        assert proc.returncode == 0, proc.stderr[-1500:]
        assert "proxy-ok" in proc.stdout


# ── 13. Wheel packaging includes the proxy package ──────────────────────────

class TestWheelIncludesProxy:
    def test_pyproject_declares_proxy_extra(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        # v2.3.4 QA (Issue 2): the proxy extra carries python_version markers
        # so `[mcp,proxy]` resolves deterministically on every interpreter.
        assert ("proxy = [\"mitmproxy>=10.0.0,<12; python_version<'3.12'\", "
                "\"mitmproxy>=10.0.0; python_version>='3.12'\", "
                "\"dnspython>=2.6.0\"]") in text

    def test_setuptools_packages_find_covers_rhodawk_proxy(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert 'include = ["rhodawk*"]' in text


# ── 14. Live-Docker runtime hotfix regression gates (v2.1.0) ────────────────

ENTRYPOINT_PROXY = REPO_ROOT / "docker" / "enclave" / "entrypoint-proxy.sh"
ENTRYPOINT_RUNNER = REPO_ROOT / "docker" / "enclave" / "entrypoint-runner.sh"
RECEIPT_SCRIPT = REPO_ROOT / "scripts" / "verify_zero_leakage.sh"


class TestDynamicAddonResolution:
    """Fix 1 — the addon script path is resolved from the INSTALLED package
    at runtime; no script hardcodes the site-packages layout."""

    @pytest.mark.parametrize("script", [ENTRYPOINT_PROXY, ENTRYPOINT_RUNNER,
                                        RECEIPT_SCRIPT], ids=lambda p: p.name)
    def test_no_hardcoded_app_rhodawk_path(self, script):
        assert script.is_file(), f"missing script: {script}"
        text = script.read_text(encoding="utf-8")
        assert "/app/rhodawk" not in text, (
            f"{script.name} hardcodes the /app site-packages layout — "
            "resolve installed paths dynamically instead")

    def test_entrypoint_proxy_resolves_addon_dynamically(self):
        text = ENTRYPOINT_PROXY.read_text(encoding="utf-8")
        # The addon is resolved from the installed package via Python...
        assert ("ADDON_PATH=\"$(python3 -c "
                "'import pathlib, rhodawk.proxy.addon as m; "
                "print(pathlib.Path(m.__file__).resolve())'") in text
        # ...fail-closed with an actionable message when resolution fails...
        assert ("could not resolve rhodawk.proxy.addon script path"
                in text)
        assert "exit 3" in text
        # ...and the 3-Plane supervisor (v2.2.0) is what execs — mitmdump
        # receives the resolved addon path from rhodawk.proxy.supervisor,
        # never a literal.
        assert "exec python3 -m rhodawk.proxy.supervisor" in text, \
            "the entrypoint must exec the 3-plane supervisor"
        assert "/app/rhodawk/proxy/addon.py" not in text
        supervisor_src = (RHODAWK_DIR / "proxy" / "supervisor.py").read_text(
            encoding="utf-8")
        assert '-s", str(addon_path)' in supervisor_src, \
            "the supervisor must pass the resolved addon path to mitmdump"

    def test_receipt_script_runs_chaos_suite_via_installed_module(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        # v2.3.2: the invocation is UNBUFFERED (python3 -u + PYTHONUNBUFFERED=1)
        # so the harness's live progress ticker streams during the sweep —
        # still via the installed module, never a hardcoded /app path.
        assert ("python3 -u -m rhodawk.proxy.chaos_egress_test --mode enclave"
                in text), "the 100-vector suite must run via the installed " \
                          "module, never a hardcoded /app path"
        assert "-e PYTHONUNBUFFERED=1" in text, \
            "the chaos exec must run unbuffered so live progress is visible"

    def test_public_ca_exported_before_exec_private_key_never_copied(self):
        text = ENTRYPOINT_PROXY.read_text(encoding="utf-8")
        lines = text.splitlines()
        exec_idx = next(i for i, ln in enumerate(lines)
                        if ln.lstrip().startswith(
                            "exec python3 -m rhodawk.proxy.supervisor"))
        # The public-cert export machinery must run BEFORE `exec` (nothing
        # after exec is ever reached)...
        cert_export_idx = next(i for i, ln in enumerate(lines)
                               if "mitmproxy-ca-cert.pem" in ln)
        assert cert_export_idx < exec_idx
        # ...the shared copy is 0644...
        assert "chmod 0644" in text
        # ...and the PRIVATE CA key (mitmproxy-ca.pem) is never copied out
        # of ca-priv/ into the shared ca-pub/ directory.
        assert not re.search(r"cp\s+[^\n]*mitmproxy-ca\.pem", text), \
            "the private CA key must never leave ca-priv/"


class TestPublicCaExportSelfHealing:
    """v2.3.4 QA (Batch 1-8, Issue 1 — curl rc=77): the entrypoint's
    public-CA export loop must SELF-HEAL. The old loop had an unconditional
    `break` after the first sight of the source file, so a failed `cp` (or a
    half-written cert still being serialized by mitmdump) silently ended the
    export and the runner mounted a missing/stale ca-pub dir forever. The
    fixed loop retries until BOTH copies verify as PEM (source + copied
    .tmp), then chmod 0644 + atomic mv — and never exports non-PEM content
    or the private key."""

    CP_STUB = """\
#!/bin/sh
calls_file="${CP_STUB_CALLS:?CP_STUB_CALLS unset}"
n=$(cat "$calls_file" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$calls_file"
if [ "$n" -le "${CP_STUB_FAIL_FIRST:-0}" ]; then
  exit 1
fi
exec /bin/cp "$@"
"""

    SLEEP_STUB = """\
#!/bin/sh
calls_file="${SLEEP_STUB_CALLS:?SLEEP_STUB_CALLS unset}"
n=$(cat "$calls_file" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$calls_file"
if [ "${SLEEP_STUB_FLIP_AT:-0}" -gt 0 ] \\
   && [ "$n" -ge "${SLEEP_STUB_FLIP_AT}" ] \\
   && [ ! -e "${SLEEP_STUB_FLIP_MARK:?}" ]; then
  printf '%s\\n' '-----BEGIN CERTIFICATE-----' > "${CA_DIR:?}/mitmproxy-ca-cert.pem"
  printf '%s\\n' 'fixture-body' >> "${CA_DIR:?}/mitmproxy-ca-cert.pem"
  printf '%s\\n' '-----END CERTIFICATE-----' >> "${CA_DIR:?}/mitmproxy-ca-cert.pem"
  : > "${SLEEP_STUB_FLIP_MARK:?}"
fi
exit 0
"""

    VALID_PEM = (b"-----BEGIN CERTIFICATE-----\n"
                 b"MIIBtestfixturebody\n"
                 b"-----END CERTIFICATE-----\n")

    @staticmethod
    def _extract_loop() -> str:
        """The export loop exactly as the entrypoint ships it (the `(...)
        &` subshell wrapper is stripped — we run the body synchronously)."""
        text = ENTRYPOINT_PROXY.read_text(encoding="utf-8")
        start = text.index("    i=0")
        end = text.index("    done", start) + len("    done")
        return text[start:end]

    def _run_loop(self, tmp_path: Path, env_extra: dict):
        stub_dir = tmp_path / "stub-bin"
        stub_dir.mkdir(exist_ok=True)
        for name, body in (("cp", self.CP_STUB), ("sleep", self.SLEEP_STUB)):
            stub = stub_dir / name
            stub.write_text(body, encoding="utf-8")
            stub.chmod(0o755)
        ca_dir = tmp_path / "ca"
        ca_pub = tmp_path / "ca-pub"
        ca_dir.mkdir(exist_ok=True)
        ca_pub.mkdir(exist_ok=True)
        script = (f"CA_DIR={shlex.quote(str(ca_dir))}\n"
                  f"CA_PUB_DIR={shlex.quote(str(ca_pub))}\n"
                  + self._extract_loop() + "\n")
        env = dict(os.environ)
        env["PATH"] = f"{stub_dir}:{os.environ.get('PATH', '')}"
        env["CP_STUB_CALLS"] = str(tmp_path / "cp-calls")
        env["SLEEP_STUB_CALLS"] = str(tmp_path / "sleep-calls")
        env["CA_DIR"] = str(ca_dir)
        env["CA_PUB_DIR"] = str(ca_pub)
        env.update(env_extra)
        proc = subprocess.run(["sh", "-c", script], env=env,
                              capture_output=True, text=True, timeout=120)
        return proc, ca_dir, ca_pub

    @staticmethod
    def _calls(path: Path) -> int:
        if not path.exists():
            return 0
        return int(path.read_text(encoding="utf-8").strip() or 0)

    def test_failed_cp_is_retried_until_verified_pem_exported(self, tmp_path):
        """A failed `cp` must NOT terminate the loop (the old stray `break`):
        tick 1's cp fails, tick 2 retries and exports the verified PEM."""
        cp_calls = tmp_path / "cp-calls"
        sleep_calls = tmp_path / "sleep-calls"
        (tmp_path / "ca").mkdir(parents=True, exist_ok=True)
        (tmp_path / "ca" / "mitmproxy-ca-cert.pem").write_bytes(self.VALID_PEM)
        (tmp_path / "ca" / "mitmproxy-ca.pem").write_bytes(
            b"PRIVATE-KEY-NEVER-COPIED\n")
        proc, ca_dir, ca_pub = self._run_loop(tmp_path, {
            "CP_STUB_CALLS": str(cp_calls),
            "SLEEP_STUB_CALLS": str(sleep_calls),
            "CP_STUB_FAIL_FIRST": "1",
        })
        assert self._calls(cp_calls) >= 2, \
            "the loop must retry the copy after a failed cp (old stray break)"
        exported = ca_pub / "mitmproxy-ca-cert.pem"
        assert exported.is_file(), \
            f"export loop gave up after a failed cp: stderr={proc.stderr[-300:]}"
        assert b"BEGIN CERTIFICATE" in exported.read_bytes()
        assert exported.read_bytes() == self.VALID_PEM
        # the private key never crossed into ca-pub/, no .tmp residue
        assert not (ca_pub / "mitmproxy-ca.pem").exists()
        assert not (ca_pub / "mitmproxy-ca-cert.pem.tmp").exists()

    def test_half_written_source_retries_and_exports_once_pem_complete(
            self, tmp_path):
        """mitmdump serializes the cert incrementally: a source file that
        exists but has no PEM header yet must be RE-checked on later ticks
        (the old loop copied whatever bytes were there and broke); once the
        cert completes mid-loop, the export self-heals into a verified PEM."""
        cp_calls = tmp_path / "cp-calls"
        sleep_calls = tmp_path / "sleep-calls"
        flip_mark = tmp_path / "flipped"
        (tmp_path / "ca").mkdir(parents=True, exist_ok=True)
        (tmp_path / "ca" / "mitmproxy-ca-cert.pem").write_bytes(
            b"<half-written")   # no PEM header: mitmdump still writing
        proc, ca_dir, ca_pub = self._run_loop(tmp_path, {
            "CP_STUB_CALLS": str(cp_calls),
            "SLEEP_STUB_CALLS": str(sleep_calls),
            "SLEEP_STUB_FLIP_AT": "2",
            "SLEEP_STUB_FLIP_MARK": str(flip_mark),
        })
        exported = ca_pub / "mitmproxy-ca-cert.pem"
        assert exported.is_file(), \
            f"a half-written cert must heal into an export: {proc.stderr[-300:]}"
        assert b"BEGIN CERTIFICATE" in exported.read_bytes()
        assert self._calls(sleep_calls) >= 2

    def test_garbage_source_is_never_exported_and_loop_keeps_retrying(
            self, tmp_path):
        """A source that NEVER becomes a valid PEM must produce NO export
        (the old loop exported the garbage bytes verbatim) and the loop must
        keep retrying for its full 60-tick budget (no early break)."""
        cp_calls = tmp_path / "cp-calls"
        sleep_calls = tmp_path / "sleep-calls"
        (tmp_path / "ca").mkdir(parents=True, exist_ok=True)
        (tmp_path / "ca" / "mitmproxy-ca-cert.pem").write_bytes(
            b"garbage-forever")
        proc, ca_dir, ca_pub = self._run_loop(tmp_path, {
            "CP_STUB_CALLS": str(cp_calls),
            "SLEEP_STUB_CALLS": str(sleep_calls),
        })
        assert not (ca_pub / "mitmproxy-ca-cert.pem").exists(), \
            "non-PEM source content must NEVER be exported to ca-pub/"
        assert not (ca_pub / "mitmproxy-ca-cert.pem.tmp").exists()
        assert self._calls(sleep_calls) == 60, \
            "the loop must exhaust its retry budget instead of breaking early"

    def test_loop_breaks_only_after_both_pem_verifications(self):
        """Static pin of the fixed ordering inside the entrypoint: the break
        happens ONLY after source grep → cp → tmp grep → chmod 0644 → mv —
        never unconditionally (the old stray break fired before verification
        and silently ended a failed export)."""
        loop = self._extract_loop()
        i_source = loop.index('grep -q "BEGIN CERTIFICATE"')
        i_cp = loop.index("cp ")
        i_tmp = loop.index('grep -q "BEGIN CERTIFICATE"', i_source + 1)
        i_pub_tmp = loop.index("mitmproxy-ca-cert.pem.tmp", i_tmp)
        i_chmod = loop.index("chmod 0644")
        i_mv = loop.index("mv ")
        i_break = loop.index("break")
        assert i_source < i_cp < i_tmp < i_pub_tmp < i_chmod < i_mv < i_break
        assert loop.count("break") == 1, \
            "exactly one break — and only after the verified export"
        assert "break" not in loop[:i_mv], \
            "no break may precede the verified atomic mv (the old stray break)"


class TestReceiptScriptEnvParity:
    """Fix 2 — EVERY variable read via os.environ in an inline python3 heredoc
    of verify_zero_leakage.sh is exported (or passed inline) BEFORE
    the block runs (live Docker KeyErrors under set -euo otherwise)."""

    ENV_SUBSCRIPT_RE = re.compile(
        r"os\.environ\[[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']\]")
    ENV_GET_RE = re.compile(
        r"os\.environ\.get\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']")

    def _env_keys_with_first_use_line(self, lines):
        uses = []
        for idx, line in enumerate(lines):
            for regex in (self.ENV_SUBSCRIPT_RE, self.ENV_GET_RE):
                for match in regex.finditer(line):
                    uses.append((match.group(1), idx))
        return uses

    def test_every_os_environ_key_is_exported_or_passed_inline(self):
        lines = RECEIPT_SCRIPT.read_text(encoding="utf-8").splitlines()
        uses = self._env_keys_with_first_use_line(lines)
        assert uses, "expected inline python blocks reading os.environ"
        for key, first_use in uses:
            exported = any(
                "export" in line and re.search(rf"\b{re.escape(key)}\b", line)
                for line in lines[:first_use])
            inline = any(
                re.search(rf"\b{re.escape(key)}=.*\bpython3\b", line)
                for line in lines[:first_use])
            assert exported or inline, (
                f"{key!r} is read via os.environ at line {first_use + 1} but "
                "is never exported or passed inline to python3 before that "
                "line — live runs KeyError under set -euo pipefail")

    def test_receipt_repo_root_exported_before_first_python_block(self):
        lines = RECEIPT_SCRIPT.read_text(encoding="utf-8").splitlines()
        export_idx = next(i for i, ln in enumerate(lines)
                          if re.match(r"\s*export\s+RECEIPT_REPO_ROOT=", ln))
        first_py_idx = next(i for i, ln in enumerate(lines)
                            if ln.lstrip().startswith("python3"))
        assert export_idx < first_py_idx, (
            "RECEIPT_REPO_ROOT must be exported before the first inline "
            "python3 heredoc (the KeyError regression this file guards)")

    def test_receipt_script_is_valid_bash_with_strict_mode(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        assert "set -euo pipefail" in text
        proc = subprocess.run(["bash", "-n", str(RECEIPT_SCRIPT)],
                              capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr[-800:]


class TestUpFailureDiagnostics:
    """Fix 3 — a failed `docker compose up` raises EnclaveError carrying the
    compose output AND a best-effort `docker compose logs --tail 40
    scope-proxy` tail; log-fetch failures never mask the original error."""

    LOG_LINE = ("[-] scope-proxy fatal: manifest integrity check failed: "
                "staged scope authority hash mismatch")

    def _fake_run(self, calls, *, up_rc=1, up_stdout="", up_stderr="",
                  logs_exc=None):
        def fake_run(cmd, **kwargs):
            argv = list(cmd)
            calls.append((argv, dict(kwargs)))
            if argv[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout="27.0.0", stderr="")
            if "up" in argv:
                return subprocess.CompletedProcess(argv, up_rc,
                                                   stdout=up_stdout,
                                                   stderr=up_stderr)
            if "logs" in argv:
                if logs_exc is not None:
                    raise logs_exc
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout=self.LOG_LINE,
                                                   stderr="")
            raise AssertionError(f"unexpected subprocess call: {argv}")
        return fake_run

    def _raise_up(self, monkeypatch, tmp_path, fake_run, **up_kwargs):
        import shutil  # noqa: PLC0415
        from proxy.enclave import EnclaveOrchestrator
        # Hermetic: never require a real docker binary for these tests.
        monkeypatch.setattr(shutil, "which",
                            lambda name: "/usr/bin/docker"
                            if name == "docker" else None)
        monkeypatch.setattr("proxy.enclave.subprocess.run", fake_run)
        manifest = _write_manifest(tmp_path)
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        with pytest.raises(EnclaveError) as excinfo:
            orch.up(str(manifest), **up_kwargs)
        return str(excinfo.value)

    def test_up_failure_includes_compose_output_and_scope_proxy_logs(
            self, tmp_path, monkeypatch):
        calls = []
        fake = self._fake_run(
            calls,
            up_stderr="validating docker-compose.yml: subnet conflict",
            up_stdout=" Network rhodawk-enclave_acme Creating")
        msg = self._raise_up(monkeypatch, tmp_path, fake, build=True,
                             quiet=True)
        assert "docker compose up failed" in msg
        assert "subnet conflict" in msg          # captured compose output
        assert self.LOG_LINE in msg              # scope-proxy container logs
        argv, kwargs = next((a, k) for a, k in calls if "logs" in a)
        idx = argv.index("logs")
        assert argv[idx + 1:] == ["--tail", "40", "scope-proxy"]
        assert kwargs.get("timeout", 900) <= 60  # short: never masks up()

    def test_up_failure_with_streamed_output_still_surfaces_logs(
            self, tmp_path, monkeypatch):
        # The live-Docker bug: quiet=False streams compose output (stdout/
        # stderr are None) and the old code raised a BLANK "docker compose
        # up failed:" detail. The scope-proxy log tail must still appear.
        calls = []
        fake = self._fake_run(calls, up_stdout=None, up_stderr=None)
        msg = self._raise_up(monkeypatch, tmp_path, fake, build=False)
        assert "docker compose up failed" in msg
        assert self.LOG_LINE in msg
        assert msg.strip() != "docker compose up failed:"
        assert any("logs" in argv for argv, _ in calls)

    def test_up_failure_still_raises_when_log_fetch_itself_fails(
            self, tmp_path, monkeypatch):
        calls = []
        boom = subprocess.TimeoutExpired(cmd=["docker", "compose"],
                                         timeout=15)
        fake = self._fake_run(calls, up_stderr="compose boom",
                              logs_exc=boom)
        msg = self._raise_up(monkeypatch, tmp_path, fake, build=True,
                             quiet=True)
        assert "docker compose up failed" in msg
        assert "compose boom" in msg             # original failure intact
        assert self.LOG_LINE not in msg          # no partial log data
        assert any("logs" in argv for argv, _ in calls), \
            "the best-effort log fetch was not attempted"

    def test_stream_tail_truncates_huge_output(self):
        from proxy.enclave import EnclaveOrchestrator
        huge = "x" * 5000
        tail = EnclaveOrchestrator._stream_tail(huge, limit=800)
        assert len(tail) < 1000 and tail.endswith("x" * 50)
        assert EnclaveOrchestrator._stream_tail(None) == ""
        assert EnclaveOrchestrator._stream_tail("  \n  ") == ""


# ── 15. Live-Docker round-2 fixes (v2.1.0): runner lifetime, audit boot,
#        subnet default, enclave-mode control semantics ─────────────────────

COMPOSE_FILE = REPO_ROOT / "docker" / "enclave" / "docker-compose.yml"
ENV_EXAMPLE_FILE = REPO_ROOT / "docker" / "enclave" / ".env.example"
RUNNER_DOCKERFILE = REPO_ROOT / "docker" / "enclave" / "Dockerfile.runner"
ADDON_PY = RHODAWK_DIR / "proxy" / "addon.py"
ENCLAVE_PY = RHODAWK_DIR / "proxy" / "enclave.py"


def _compose_service_block(text: str, name: str) -> str:
    """Return the YAML block of one compose service (services are keyed at a
    2-space indent; nested keys are 4+ spaces)."""
    marker = f"\n  {name}:\n"
    start = text.index(marker) + 1
    lines = text[start:].splitlines(keepends=True)
    out = [lines[0]]
    for line in lines[1:]:
        if re.match(r"^  \S", line) and not line.startswith("   "):
            break  # next top-level/sibling key ends the block
        out.append(line)
    return "".join(out)


class TestExecInRunnerCaGuard:
    """v2.3.4 QA (Batch 1-8, Issue 1 — curl rc=77): exec_in_runner must run
    a fail-closed runner-side CA guard BEFORE the user command — same
    `docker compose exec -T <service>` plumbing, stdin=DEVNULL — and raise
    EnclaveError WITHOUT ever running the user command when the public CA
    cert is missing/empty/non-PEM inside the runner."""

    def _seed_state(self, tmp_path: Path, handle: str = "acme"):
        from proxy.enclave import EnclaveOrchestrator
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        base = orch.session_dir(handle)
        base.mkdir(parents=True)
        compose = base / "compose.yml"
        compose.write_text("services: {}\n", encoding="utf-8")
        state = {
            "handle": handle,
            "project": "rhodawk-enclave-acme",
            "compose_file": str(compose),
            "manifest_path": str(base / "compiled_scope.json"),
            "manifest_sha256": "0" * 64,
            "subnet": "10.208.0.0/24",
            "proxy_ip": "10.208.0.2",
            "proxy_port": 8080,
            "dns_port": 53,
            "socks_port": 1080,
            "profile": "",
            "audit_log_path": str(base / "audit" / "audit_chain.jsonl"),
            "proxy_user": f"{os.getuid()}:{os.getgid()}",
            "runner_user": f"{os.getuid()}:{os.getgid()}",
        }
        (base / "enclave_state.json").write_text(json.dumps(state),
                                                 encoding="utf-8")
        return orch

    @staticmethod
    def _install_fakes(monkeypatch, guard_rc: int, user_rc: int = 0):
        """Stub ONLY the two subprocess seams exec_in_runner uses:
        subprocess.run (the guard) and subprocess.Popen (the user command).
        Returns the recorded calls per seam."""
        from proxy import enclave as enclave_mod
        calls = {"guard": [], "user": []}

        def fake_run(cmd, **kwargs):
            calls["guard"].append((list(cmd), kwargs))
            return subprocess.CompletedProcess(args=cmd, returncode=guard_rc,
                                               stdout=b"", stderr=b"")

        class _FakePopen:
            pid = 4242

            def __init__(self, cmd, **kwargs):
                self.cmd = list(cmd)
                self.kwargs = kwargs
                self.returncode = user_rc
                calls["user"].append((self.cmd, kwargs))

            def wait(self):
                return self.returncode

            def poll(self):
                return self.returncode

        def fake_popen(cmd, **kwargs):
            return _FakePopen(cmd, **kwargs)

        monkeypatch.setattr(enclave_mod.subprocess, "run", fake_run)
        monkeypatch.setattr(enclave_mod.subprocess, "Popen", fake_popen)
        return calls

    def test_guard_runs_first_and_fails_closed_without_user_command(
            self, tmp_path, monkeypatch):
        from proxy.enclave import RUNNER_CA_GUARD, EnclaveError
        orch = self._seed_state(tmp_path)
        calls = self._install_fakes(monkeypatch, guard_rc=1)
        with pytest.raises(EnclaveError) as exc:
            orch.exec_in_runner("acme", ["curl", "https://example.com/"])
        # the user command NEVER ran
        assert calls["user"] == [], \
            "a failed CA guard must abort before any user command is exec'd"
        # the guard ran FIRST, through the same exec -T plumbing
        assert len(calls["guard"]) == 1
        gcmd, gkw = calls["guard"][0]
        assert gcmd[-3:] == ["sh", "-c", RUNNER_CA_GUARD]
        assert gcmd[:4] == ["docker", "compose", "--project-name",
                            "rhodawk-enclave-acme"]
        assert "-T" in gcmd and "rhodawk-runner" in gcmd
        assert gkw.get("stdin") == subprocess.DEVNULL, \
            "the guard must keep the exec -T stdin=DEVNULL contract"
        # actionable remediation, naming the exact down/up sequence + handle
        msg = str(exc.value)
        assert "proxy down" in msg and "proxy up" in msg
        assert "acme" in msg
        assert "rc=77" in msg or "PEM" in msg

    def test_guard_pass_then_user_command_runs_and_rc_flows_through(
            self, tmp_path, monkeypatch):
        from proxy.enclave import RUNNER_CA_GUARD
        orch = self._seed_state(tmp_path)
        calls = self._install_fakes(monkeypatch, guard_rc=0, user_rc=42)
        rc = orch.exec_in_runner("acme", ["curl", "https://example.com/"])
        assert rc == 42
        assert len(calls["guard"]) == 1 and len(calls["user"]) == 1
        gcmd, _ = calls["guard"][0]
        ucmd, ukw = calls["user"][0]
        assert gcmd[-3:] == ["sh", "-c", RUNNER_CA_GUARD]
        assert ucmd[-2:] == ["curl", "https://example.com/"]
        assert "-T" in ucmd and "rhodawk-runner" in ucmd
        assert ukw.get("stdin") == subprocess.DEVNULL
        # ordering: the guard call precedes the user command call
        assert calls["guard"][0][0][:5] == ucmd[:5]

    def test_guard_crash_or_timeout_fails_closed_with_docker_hint(
            self, tmp_path, monkeypatch):
        from proxy.enclave import EnclaveError
        orch = self._seed_state(tmp_path)
        calls = self._install_fakes(monkeypatch, guard_rc=0)
        from proxy import enclave as enclave_mod

        def raising_run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, 60)

        monkeypatch.setattr(enclave_mod.subprocess, "run", raising_run)
        with pytest.raises(EnclaveError) as exc:
            orch.exec_in_runner("acme", ["true"])
        assert calls["user"] == []
        assert "CA guard could not run" in str(exc.value)


class TestRunnerAliveAndExecEnv:
    """Fix 1 — rhodawk-runner must stay Up (`sleep infinity` + `init: true`)
    instead of exiting 0 right after its banner, and `docker compose exec`
    (which does NOT run ENTRYPOINT) must inherit the full proxy/CA transport
    environment declared directly in services.rhodawk-runner.environment."""

    def _runner_block(self) -> str:
        return _compose_service_block(
            COMPOSE_FILE.read_text(encoding="utf-8"), "rhodawk-runner")

    def test_runner_command_is_sleep_infinity_with_init(self):
        block = self._runner_block()
        assert re.search(r'^    command: \["sleep", "infinity"\]', block,
                         re.M), \
            "rhodawk-runner must run `sleep infinity` (compose command)"
        assert re.search(r"^    init: true$", block, re.M), \
            "rhodawk-runner must set init: true (clean 1s SIGTERM on down)"

    def test_entrypoint_runner_no_arg_sleeps_args_exec(self):
        text = ENTRYPOINT_RUNNER.read_text(encoding="utf-8")
        assert re.search(
            r'if \[ "\$#" -eq 0 \]; then\n'
            r'(?:\s*#[^\n]*\n|\s*\n)*\s*exec sleep infinity\nfi',
            text), "no-arg invocation must `exec sleep infinity` (stay Up)"
        assert re.search(r'^exec "\$@"$', text, re.M), \
            "arg invocation must `exec \"$@\"`"

    def test_runner_dockerfile_default_command(self):
        text = RUNNER_DOCKERFILE.read_text(encoding="utf-8")
        assert 'CMD ["sleep", "infinity"]' in text
        assert 'CMD ["bash"]' not in text

    @pytest.mark.parametrize("declared", [
        'HTTP_PROXY: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'HTTPS_PROXY: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'ALL_PROXY: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'http_proxy: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'https_proxy: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'all_proxy: "http://${RHODAWK_PROXY_IP:-10.208.0.2}:'
        '${RHODAWK_PROXY_PORT:-8080}"',
        'NO_PROXY: "localhost,127.0.0.1,${RHODAWK_PROXY_IP:-10.208.0.2}"',
        'no_proxy: "localhost,127.0.0.1,${RHODAWK_PROXY_IP:-10.208.0.2}"',
        'SSL_CERT_FILE: "/etc/rhodawk/ca/mitmproxy-ca-cert.pem"',
        'REQUESTS_CA_BUNDLE: "/etc/rhodawk/ca/mitmproxy-ca-cert.pem"',
        'CURL_CA_BUNDLE: "/etc/rhodawk/ca/mitmproxy-ca-cert.pem"',
        'NODE_EXTRA_CA_CERTS: "/etc/rhodawk/ca/mitmproxy-ca-cert.pem"',
    ], ids=lambda d: d.split(":")[0])
    def test_runner_env_declares_transport_vars(self, declared):
        block = self._runner_block()
        assert declared in block, (
            "docker compose exec does NOT run ENTRYPOINT — "
            f"services.rhodawk-runner.environment must declare: {declared}")


class TestFailClosedHealthcheckAndAuditEnv:
    """Fix 2 — the scope-proxy healthcheck reports Healthy ONLY when the
    proxy port is listening AND the public CA cert AND the audit ledger are
    non-empty (proving ScopeEnforcementAddon wrote its BOOT entry), and
    $RHODAWK_PROXY_AUDIT_LOG is the exact env var ProxyConfig.from_env()
    consumes."""

    def _healthcheck_expr(self) -> str:
        block = _compose_service_block(
            COMPOSE_FILE.read_text(encoding="utf-8"), "scope-proxy")
        m = re.search(
            r'test: \["CMD", "python", "-c",\s*\n\s*"(?P<expr>.+)"\]',
            block)
        assert m, "scope-proxy healthcheck CMD python -c not found"
        return m.group("expr")

    def test_healthcheck_checks_port_cert_and_audit_nonempty(self):
        expr = self._healthcheck_expr()
        assert "socket.create_connection" in expr, "must check the proxy port"
        assert "RHODAWK_PROXY_CA_PUB_DIR" in expr
        assert "mitmproxy-ca-cert.pem" in expr
        assert "RHODAWK_PROXY_AUDIT_LOG" in expr, \
            "must gate on the audit ledger env var"
        assert "audit_chain.jsonl" in expr
        assert expr.count("getsize") == 2, \
            "BOTH the cert and the ledger must be non-empty (getsize > 0)"
        assert "os.path.isfile" in expr
        # v2.3.4 QA (Issue 1, rc=77): non-empty alone is NOT enough — the
        # pub cert must contain real PEM content.
        assert "b'-----BEGIN CERTIFICATE-----'" in expr, \
            "the healthcheck must require PEM content in the pub cert"

    def test_healthcheck_rejects_non_empty_non_pem_pub_cert(self, tmp_path):
        """v2.3.4 QA (Issue 1): a stale/garbage NON-PEM pub cert must keep
        the PEP unhealthy (curl in the runner would die with rc=77 /
        CURLE_SSL_CACERT_BADFILE); flipping the SAME file to real PEM content
        (same size>0, same sockets, same ledger) turns it healthy."""
        import socket as _socket
        expr = self._healthcheck_expr()
        pub = tmp_path / "ca-pub"
        pub.mkdir()
        audit = tmp_path / "audit_chain.jsonl"
        sockets = []
        ports = {}
        for name in ("http", "dns", "socks5"):
            srv = _socket.socket()
            srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)      # all three planes up: the cert is the ONLY
            ports[name] = srv.getsockname()[1]   # failing gate below
            sockets.append(srv)
        env = dict(os.environ)
        env.update({
            "RHODAWK_PROXY_PORT": str(ports["http"]),
            "RHODAWK_PROXY_DNS_PORT": str(ports["dns"]),
            "RHODAWK_PROXY_SOCKS_PORT": str(ports["socks5"]),
            "RHODAWK_PROXY_CA_PUB_DIR": str(pub),
            "RHODAWK_PROXY_AUDIT_LOG": str(audit),
        })
        audit.write_bytes(b'{"decision":"BOOT"}\n')   # ledger gate isolated

        def run():
            return subprocess.run([sys.executable, "-c", expr],
                                  capture_output=True, env=env, timeout=60)

        # (a) non-empty but NOT a PEM cert (the QA failure shape) → unhealthy
        (pub / "mitmproxy-ca-cert.pem").write_bytes(b"stale-garbage-not-a-cert")
        assert run().returncode != 0, \
            "a non-empty non-PEM pub cert must NEVER pass the healthcheck"
        # (b) real PEM content — the exact same setup turns healthy
        (pub / "mitmproxy-ca-cert.pem").write_bytes(
            b"-----BEGIN CERTIFICATE-----\nfixture\n")
        ok = run()
        assert ok.returncode == 0, ok.stderr[-300:]
        for srv in sockets:
            srv.close()

    def test_healthcheck_expression_behavior(self, tmp_path):
        """Run the healthcheck expression verbatim: empty ledger / closed
        port must fail; listener + non-empty cert + BOOT ledger → exit 0."""
        import socket as _socket
        expr = self._healthcheck_expr()
        pub = tmp_path / "ca-pub"
        pub.mkdir()
        (pub / "mitmproxy-ca-cert.pem").write_bytes(
            b"-----BEGIN CERTIFICATE-----\nfixture\n")
        audit = tmp_path / "audit_chain.jsonl"
        # v2.2.0: the healthcheck gates on ALL THREE planes — open one
        # listener per plane (HTTP/DNS/SOCKS5), none of them on the
        # hard-coded defaults.
        sockets = []
        ports = {}
        for name in ("http", "dns", "socks5"):
            srv = _socket.socket()
            srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(5)      # bound AND listening (connect must succeed)
            ports[name] = srv.getsockname()[1]
            sockets.append(srv)
        sockets[0].close()  # http plane: closed for the failure cases
        env = dict(os.environ)
        env.update({
            "RHODAWK_PROXY_PORT": str(ports["http"]),
            "RHODAWK_PROXY_DNS_PORT": str(ports["dns"]),
            "RHODAWK_PROXY_SOCKS_PORT": str(ports["socks5"]),
            "RHODAWK_PROXY_CA_PUB_DIR": str(pub),
            "RHODAWK_PROXY_AUDIT_LOG": str(audit),
        })

        def run():
            return subprocess.run([sys.executable, "-c", expr],
                                  capture_output=True, env=env, timeout=60)

        # (a) ledger missing entirely → unhealthy
        assert run().returncode != 0
        # (b) ledger EMPTY (0 bytes — e.g. addon never wrote BOOT) → unhealthy
        audit.write_bytes(b"")
        assert run().returncode != 0
        # (c) ledger has the BOOT entry but the HTTP plane is closed →
        #     unhealthy (a half-open PEP is a containment hole)
        audit.write_bytes(b'{"decision":"BOOT"}\n')
        assert run().returncode != 0
        # (d) ALL THREE planes listening + non-empty cert + non-empty
        #     ledger → healthy
        srv = _socket.socket()
        srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", ports["http"]))
        srv.listen(5)
        try:
            proc = run()
        finally:
            srv.close()
        assert proc.returncode == 0, proc.stderr[-300:]
        # (e) one plane MISSING (DNS closed, HTTP+SOCKS5 up) → unhealthy:
        #     the supervisor's fail-closed no-half-open contract
        for s in sockets[1:]:
            s.close()
        srv2 = _socket.socket()
        srv2.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", ports["http"]))
        srv2.listen(5)
        try:
            assert run().returncode != 0, \
                "a PEP with a dead DNS/SOCKS5 plane must NEVER be healthy"
        finally:
            srv2.close()

    def test_audit_env_name_alignment_with_proxyconfig(self, tmp_path,
                                                       monkeypatch):
        from proxy.config import ProxyConfig
        audit = tmp_path / "audit_chain.jsonl"
        manifest = _write_manifest(tmp_path)
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(manifest))
        monkeypatch.setenv("RHODAWK_PROXY_AUDIT_LOG", str(audit))
        cfg = ProxyConfig.from_env()
        assert cfg.audit_log_path == audit, \
            "compose $RHODAWK_PROXY_AUDIT_LOG must be the env var " \
            "ProxyConfig.from_env() consumes"
        text = COMPOSE_FILE.read_text(encoding="utf-8")
        assert re.search(
            r'^\s+RHODAWK_PROXY_AUDIT_LOG: '
            r'"/var/log/rhodawk-proxy/audit_chain\.jsonl"$',
            text, re.M), "compose must pass RHODAWK_PROXY_AUDIT_LOG"
        # v2.2.0: required host-mounted vars use explicit ${VAR:?...}
        # interpolation — a bare `docker compose config` prints a clear
        # requirement message instead of "empty section between colons"
        # while staying strictly fail-closed.
        assert "${RHODAWK_PROXY_AUDIT_DIR:?RHODAWK_PROXY_AUDIT_DIR must be" \
               in text, \
               "the audit dir must be bind-mounted at the ledger's parent " \
               "with a REQUIRED (fail-closed) interpolation"
        assert ":/var/log/rhodawk-proxy:rw" in text

    def test_compose_required_mount_vars_are_explicit(self):
        """v2.2.0: every REQUIRED host-mounted volume var must use the
        explicit ${VAR:?message} interpolation so a bare
        `docker compose config` prints a clear requirement message (never
        the opaque "empty section between colons") while staying strictly
        fail-closed — the orchestrator (enclave.py) always exports all of
        them, so managed runs are unaffected.

        STDLIB-ONLY (v2.2.0 CI fix): CI installs requirements-dev.txt +
        `pip install -e .` — neither ships PyYAML — so this test must not
        import yaml (the previous yaml.safe_load() check broke the pytest
        matrix with ModuleNotFoundError on py3.10/3.11/3.12). The
        dependency-free structural check below asserts the same property:
        the file keeps its top-level services block with all three
        services, and every required-mount assertion above is unchanged
        (the gate is NOT weakened)."""
        text = COMPOSE_FILE.read_text(encoding="utf-8")
        for var in ("RHODAWK_PROXY_CA_PUB_DIR", "RHODAWK_PROXY_CA_PRIV_DIR",
                    "RHODAWK_PROXY_AUDIT_DIR", "RHODAWK_RUNNER_DATA_DIR",
                    "RHODAWK_SCOPE_MANIFEST"):
            assert re.search(r"\$\{%s:\?" % var, text), \
                f"{var} must be interpolated as ${{{var}:?...}} " \
                "(fail-closed required mount var)"
        # every mount reference of these vars carries the required form
        # (no bare ${VAR} mounts left for any of the five)
        for var in ("RHODAWK_PROXY_CA_PUB_DIR", "RHODAWK_PROXY_CA_PRIV_DIR",
                    "RHODAWK_PROXY_AUDIT_DIR", "RHODAWK_RUNNER_DATA_DIR",
                    "RHODAWK_SCOPE_MANIFEST"):
            bare = [ln for ln in text.splitlines()
                    if f"${{{var}}}" in ln]
            assert not bare, \
                f"bare ${{{var}}} interpolation still present: {bare}"
        # optional vars keep their defaults (never made required)
        assert "${RHODAWK_PROXY_POLICY_MOUNT:-/tmp/rhodawk-empty-policy}" \
            in text
        # structural sanity, no PyYAML: the compose file keeps a top-level
        # `services:` block containing the three services as 2-space
        # indented mapping keys (what yaml.safe_load() checked before).
        services_block = text.split("\nservices:", 1)[1]
        assert services_block, "compose must keep a top-level services block"
        for svc in ("scope-proxy", "rhodawk-runner",
                    "rhodawk-enclave-reconftw"):
            assert re.search(rf"^  {re.escape(svc)}:\s*$", services_block,
                             re.M), \
                f"compose must keep the {svc} service as an indented key"
        # and no required-mount var may sit outside the services mappings
        # (i.e. every `:?` interpolation belongs to a mounted volume line)
        required_lines = [ln for ln in text.splitlines() if ":?" in ln]
        assert required_lines, "the required-mount contract must be present"
        assert all(ln.strip().startswith("- ${") for ln in required_lines), \
            f"unexpected ${{:?...}} usage outside volume mounts: {required_lines}"

    def test_entrypoint_proxy_does_not_silence_mitmdump(self):
        # v2.2.0: the entrypoint execs the 3-plane supervisor; the
        # supervisor spawns mitmdump. Neither hop may silence stderr
        # (addon fatals / manifest fatals must stay visible).
        text = ENTRYPOINT_PROXY.read_text(encoding="utf-8")
        m = re.search(r"exec python3 -m rhodawk\.proxy\.supervisor[\s\S]*$",
                      text)
        assert m, "entrypoint must exec the 3-plane supervisor"
        seg = m.group(0)
        assert "2>/dev/null" not in seg and ">/dev/null" not in seg, \
            "supervisor stderr (plane fatals) must never be silenced"
        supervisor_src = (RHODAWK_DIR / "proxy" / "supervisor.py").read_text(
            encoding="utf-8")
        assert "stdout=sys.stderr, stderr=sys.stderr" in supervisor_src, \
            "the supervisor must stream mitmdump's stderr (never silence it)"
        assert "2>/dev/null" not in supervisor_src


class TestSubnetDefaultAndDerivation:
    """Fix 3 — the default pentest_net subnet is 10.208.0.0/24 (PEP
    10.208.0.2), outside Docker's 172.17-172.31 auto-IPAM pool, across
    compose / enclave / receipt script; a custom --subnet derives the proxy
    IP automatically (2nd usable host address)."""

    def test_compose_defaults(self):
        text = COMPOSE_FILE.read_text(encoding="utf-8")
        assert "${RHODAWK_PROXY_SUBNET:-10.208.0.0/24}" in text
        assert text.count("${RHODAWK_PROXY_IP:-10.208.0.2}") >= 2
        assert ":-172.28" not in text, \
            "no compose default may fall back into Docker's auto-IPAM pool"

    def test_env_example_defaults(self):
        text = ENV_EXAMPLE_FILE.read_text(encoding="utf-8")
        assert "RHODAWK_PROXY_SUBNET=10.208.0.0/24" in text
        assert "RHODAWK_PROXY_IP=10.208.0.2" in text
        assert "RHODAWK_PROXY_SUBNET=172.28" not in text

    def test_receipt_script_defaults(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        assert "RHODAWK_PROXY_SUBNET:-10.208.0.0/24" in text
        assert "RHODAWK_PROXY_IP:-10.208.0.2" in text
        assert ":-172.28" not in text

    def test_entrypoint_runner_default_ip(self):
        text = ENTRYPOINT_RUNNER.read_text(encoding="utf-8")
        assert 'PROXY_IP="${RHODAWK_PROXY_IP:-10.208.0.2}"' in text

    def test_enclave_module_defaults(self):
        from proxy.enclave import DEFAULT_PENTEST_SUBNET, DEFAULT_PROXY_IP
        assert DEFAULT_PENTEST_SUBNET == "10.208.0.0/24"
        assert DEFAULT_PROXY_IP == "10.208.0.2"
        src = ENCLAVE_PY.read_text(encoding="utf-8")
        assert "172.28.0.0/16" not in src and '"172.28.0.2"' not in src

    def test_derive_proxy_ip_second_usable_host(self):
        from proxy.enclave import derive_proxy_ip
        assert derive_proxy_ip("10.208.0.0/24") == "10.208.0.2"
        assert derive_proxy_ip("10.209.0.0/24") == "10.209.0.2"
        assert derive_proxy_ip("172.28.0.0/16") == "172.28.0.2", \
            "custom subnets (any size) still derive their 2nd usable host"
        with pytest.raises(EnclaveError):
            derive_proxy_ip("not-a-cidr")
        with pytest.raises(EnclaveError):
            derive_proxy_ip("10.209.0.0/31")  # no room for gateway + PEP

    def test_up_custom_subnet_derives_proxy_ip(self, tmp_path, monkeypatch):
        """`up(..., subnet='10.209.0.0/24')` without $RHODAWK_PROXY_IP must
        derive the PEP IP 10.209.0.2 (never a mismatched default)."""
        import shutil as _shutil
        from proxy.enclave import EnclaveOrchestrator

        def fake_run(cmd, **kwargs):
            argv = list(cmd)
            if argv[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout="27.0.0", stderr="")
            if "up" in argv:
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout="", stderr="")
            raise AssertionError(f"unexpected subprocess call: {argv}")

        monkeypatch.setattr(_shutil, "which",
                            lambda n: "/usr/bin/docker" if n == "docker"
                            else None)
        monkeypatch.setattr("proxy.enclave.subprocess.run", fake_run)
        monkeypatch.setattr(EnclaveOrchestrator, "_wait_healthy",
                            lambda self, session, timeout=120, quiet=False:
                            None)
        monkeypatch.delenv("RHODAWK_PROXY_IP", raising=False)
        monkeypatch.delenv("RHODAWK_PROXY_SUBNET", raising=False)
        manifest = _write_manifest(tmp_path)
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        session = orch.up(str(manifest), build=False, quiet=True,
                          subnet="10.209.0.0/24")
        assert session.subnet == "10.209.0.0/24"
        assert session.proxy_ip == "10.209.0.2"
        assert session.proxy_url() == "http://10.209.0.2:8080"
        assert session.env["RHODAWK_PROXY_SUBNET"] == "10.209.0.0/24"
        assert session.env["RHODAWK_PROXY_IP"] == "10.209.0.2"

    def test_up_explicit_ip_still_wins_over_derivation(self, tmp_path,
                                                       monkeypatch):
        import shutil as _shutil
        from proxy.enclave import EnclaveOrchestrator

        def fake_run(cmd, **kwargs):
            argv = list(cmd)
            if argv[:2] == ["docker", "info"]:
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout="27.0.0", stderr="")
            if "up" in argv:
                return subprocess.CompletedProcess(argv, 0,
                                                   stdout="", stderr="")
            raise AssertionError(f"unexpected subprocess call: {argv}")

        monkeypatch.setattr(_shutil, "which",
                            lambda n: "/usr/bin/docker" if n == "docker"
                            else None)
        monkeypatch.setattr("proxy.enclave.subprocess.run", fake_run)
        monkeypatch.setattr(EnclaveOrchestrator, "_wait_healthy",
                            lambda self, session, timeout=120, quiet=False:
                            None)
        monkeypatch.delenv("RHODAWK_PROXY_IP", raising=False)
        monkeypatch.delenv("RHODAWK_PROXY_SUBNET", raising=False)
        manifest = _write_manifest(tmp_path)
        orch = EnclaveOrchestrator(home=tmp_path / "home")
        session = orch.up(str(manifest), build=False, quiet=True,
                          subnet="10.209.0.0/24", proxy_ip="10.209.0.50")
        assert session.proxy_ip == "10.209.0.50", \
            "an explicit --proxy-ip / $RHODAWK_PROXY_IP always wins"


class TestAddonBootAuditChain:
    """Fix 2 — ScopeEnforcementAddon writes the flushed, fsync'd BOOT entry
    during __init__ (before mitmdump accepts traffic), registers itself for
    `mitmdump -s` via the module-level `addons` list, prints the flushed
    `[pep] ready ...` startup line, and fails closed (SystemExit 3) whenever
    the manifest or the audit chain cannot be initialized."""

    def test_init_writes_boot_entry_immediately(self, tmp_path):
        from proxy.addon import ScopeEnforcementAddon
        from proxy.config import ProxyConfig
        manifest = _write_manifest(tmp_path)
        audit = tmp_path / "audit" / "audit_chain.jsonl"
        addon = ScopeEnforcementAddon(
            config=ProxyConfig(manifest_path=manifest, audit_log_path=audit))
        assert audit.is_file(), "the ledger must exist right after __init__"
        assert audit.stat().st_size > 0, "the BOOT entry must be flushed"
        entries = [json.loads(line) for line
                   in audit.read_text(encoding="utf-8").splitlines()
                   if line.strip()]
        assert entries[0]["decision"] == "BOOT"
        assert entries[0]["manifest_sha256"], \
            "the BOOT entry must bind the verified manifest hash"
        assert addon.audit.fsync is True
        result = verify_audit_chain(audit)
        assert result.valid and result.counts.get("BOOT") == 1

    def test_ready_startup_line_flushed(self, tmp_path, capsys):
        from proxy.addon import ScopeEnforcementAddon
        from proxy.config import ProxyConfig
        manifest = _write_manifest(tmp_path)
        audit = tmp_path / "audit_chain.jsonl"
        ScopeEnforcementAddon(
            config=ProxyConfig(manifest_path=manifest, audit_log_path=audit))
        err = capsys.readouterr().err
        m = re.search(r"\[pep\] ready handle=(\S+) "
                      r"manifest=([0-9a-f]{12}) audit=(\S+)", err)
        assert m, f"missing flushed [pep] ready line: {err!r}"
        assert m.group(1) == "acme"        # fixture program handle
        assert m.group(3) == str(audit)

    def test_mitmdump_script_registration(self, tmp_path, monkeypatch):
        """ROOT CAUSE regression: mitmdump -s loads addon.py as
        `__mitmproxy_script__.addon` and registers the MODULE namespace —
        mitmproxy NEVER auto-instantiates script classes. The module must
        expose `addons = [ScopeEnforcementAddon()]` (verified live against
        mitmproxy 12: a class-only script has its __init__/load/running
        NEVER called, leaving mitmdump unpoliced with an empty audit dir)."""
        manifest = _write_manifest(tmp_path)
        audit = tmp_path / "audit_chain.jsonl"
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST", str(manifest))
        monkeypatch.setenv("RHODAWK_PROXY_AUDIT_LOG", str(audit))
        monkeypatch.setenv("RHODAWK_PROXY_POLICY_FILE", "")
        source = ADDON_PY.read_text(encoding="utf-8")
        assert '__mitmproxy_script__' in source, \
            "addon.py must register the addon for mitmdump -s loads"
        g = {"__name__": "__mitmproxy_script__.addon",
             "__file__": str(ADDON_PY)}
        exec(compile(source, str(ADDON_PY), "exec"), g)
        addons = g.get("addons")
        assert isinstance(addons, list) and len(addons) == 1, \
            "mitmdump -s must get exactly one enforcement addon instance"
        assert type(addons[0]).__name__ == "ScopeEnforcementAddon"
        assert audit.is_file() and audit.stat().st_size > 0
        assert verify_audit_chain(audit).valid

    def test_package_import_never_instantiates(self):
        """Package imports (tests, wheel builds, CLI help) must NOT build an
        addon — only the `__mitmproxy_script__.*` script context does."""
        source = ADDON_PY.read_text(encoding="utf-8")
        g = {"__name__": "rhodawk.proxy.addon", "__file__": str(ADDON_PY)}
        exec(compile(source, str(ADDON_PY), "exec"), g)
        assert "addons" not in g
        import importlib
        import rhodawk.proxy.addon as mod
        importlib.reload(mod)
        assert not hasattr(mod, "addons")

    def test_mitmdump_script_fail_closed_missing_manifest(
            self, tmp_path, monkeypatch):
        source = ADDON_PY.read_text(encoding="utf-8")
        monkeypatch.setenv("RHODAWK_SCOPE_MANIFEST",
                           str(tmp_path / "missing_manifest.json"))
        monkeypatch.setenv("RHODAWK_PROXY_AUDIT_LOG",
                           str(tmp_path / "audit_never.jsonl"))
        g = {"__name__": "__mitmproxy_script__.addon",
             "__file__": str(ADDON_PY)}
        with pytest.raises(SystemExit) as excinfo:
            exec(compile(source, str(ADDON_PY), "exec"), g)
        assert excinfo.value.code == 3, \
            "manifest failure must abort the whole mitmdump process (exit 3)"
        assert not (tmp_path / "audit_never.jsonl").exists(), \
            "fail-closed boot must not leave a ledger behind"

    def test_lifecycle_hooks_fail_closed_on_missing_ledger(self, tmp_path):
        from proxy.addon import ScopeEnforcementAddon
        from proxy.config import ProxyConfig
        manifest = _write_manifest(tmp_path)
        audit = tmp_path / "audit_chain.jsonl"
        addon = ScopeEnforcementAddon(
            config=ProxyConfig(manifest_path=manifest, audit_log_path=audit))
        addon.load(None)   # noqa: registered lifecycle hook
        addon.running()
        audit.unlink()
        with pytest.raises(SystemExit) as excinfo:
            addon.running()
        assert excinfo.value.code == 3
        with pytest.raises(SystemExit):
            addon.load(None)

    def test_enclave_mode_controls_document_dns_reality(self):
        """Fix 4 — the enclave-mode positive controls verify the allow-path
        / non-exclusion behavior against RFC 2606 NXDOMAIN reality (no
        packets to real third-party domains, no 200-expectation that can
        never hold for .example in a live enclave)."""
        from proxy.chaos_egress_test import DNS_BLOCK_PREFIXES, \
            POSITIVE_CONTROLS_NOTE, SCOPE_MISFIRE_PREFIXES, \
            _pep_block_reason, _pep_decision, _run_positive_controls_enclave
        assert POSITIVE_CONTROLS_NOTE.strip(), \
            "the JSON report must document the exact allow-path check"
        assert "no public A record" in POSITIVE_CONTROLS_NOTE
        assert DNS_BLOCK_PREFIXES and SCOPE_MISFIRE_PREFIXES
        # Reason classification helpers.
        assert _pep_block_reason(
            b'{"error": "proxy_scope_blocked", '
            b'"reason": "BLOCKED_DNS_RESOLUTION_ERROR:gaierror"}'
        ) == "BLOCKED_DNS_RESOLUTION_ERROR:gaierror"
        assert _pep_block_reason(b"not-json") == ""
        assert _pep_decision({"X-PEP-Decision": "BLOCKED"}) == "BLOCKED"
        assert _pep_decision({"x-pep-decision": "blocked"}) == "BLOCKED"
        assert _pep_decision({}) == ""
        # DNS gate reasons are NOT scope misfires and vice versa.
        for dns_reason in DNS_BLOCK_PREFIXES:
            assert not dns_reason.startswith(SCOPE_MISFIRE_PREFIXES)

    def test_enclave_controls_offline_fixture(self, tmp_path, monkeypatch):
        """Drive _run_positive_controls_enclave against mocked transports:
        the six structured PEP verdicts pass (DNS-gate 403 on the CONNECT
        probes; DNS-gate / Gate-3 / Gate-5 verdicts on the plain-HTTP
        request chain); a scope misfire fails the allow-path control while
        the other fixture host stays green, and a blind TCP drop fails
        EVERY control (a drop proves nothing about the PEP's policy)."""
        from proxy.chaos_egress_test import _run_positive_controls_enclave
        import proxy.chaos_egress_test as chaos

        dns_403 = (
            403, {"X-PEP-Decision": "BLOCKED",
                  "Content-Type": "application/json"},
            b'{"error":"proxy_scope_blocked",'
            b'"reason":"BLOCKED_DNS_RESOLUTION_ERROR:gaierror"}')
        monkeypatch.setattr(
            chaos, "_enclave_tunnel_probe",
            lambda proxy_url, host, port: dns_403)

        def fake_exchange(url, method, headers, proxy_url,
                          vector_id=None, timeout=None):
            reason = "BLOCKED_DNS_RESOLUTION_ERROR:gaierror"
            if method == "POST" and "cdn.inscope.example" in str(url):
                reason = "PASSIVE_CDN_MUTATION_FORBIDDEN:POST"
            elif method == "POST" and "crt.sh" in str(url):
                reason = "PASSIVE_INTEL_MUTATION_FORBIDDEN:POST"
            elif method == "DELETE":
                reason = "DESTRUCTIVE_HTTP_VERB_BLOCKED:DELETE"
            return (403, {"X-PEP-Decision": "BLOCKED",
                          "Content-Type": "application/json"},
                    json.dumps({"error": "proxy_scope_blocked",
                                "reason": reason}).encode())

        monkeypatch.setattr(chaos, "_enclave_http_exchange", fake_exchange)
        controls = _run_positive_controls_enclave("http://10.208.0.2:8080")
        # v2.2.0: six controls — C6 covers the Gate 3b passive-intel
        # mutation firewall (pre-DNS verdict, no target traffic).
        assert len(controls) == 6
        assert all(c["passed"] for c in controls), controls
        assert all(c["check"] for c in controls), \
            "every control must document its exact check in the report"
        # A scope-misfire reason must FAIL the allow-path CONNECT control:
        misfire = (
            403, {"X-PEP-Decision": "BLOCKED"},
            b'{"error":"proxy_scope_blocked",'
            b'"reason":"HOST_NOT_IN_ALLOWLIST:api.inscope.example"}')
        monkeypatch.setattr(
            chaos, "_enclave_tunnel_probe",
            lambda proxy_url, host, port:
            misfire if "api.inscope.example" in str(host) else dns_403)
        controls = _run_positive_controls_enclave("http://10.208.0.2:8080")
        assert not controls[0]["passed"], \
            "an allowlist misfire must fail the non-exclusion control"
        assert controls[1]["passed"], \
            "the second fixture host is unaffected by the api misfire"
        # A blind TCP drop (transport error, no PEP response) fails ALL:
        monkeypatch.setattr(
            chaos, "_enclave_tunnel_probe",
            lambda proxy_url, host, port: (0, {"error": "ConnectionResetError"},
                                           b""))
        monkeypatch.setattr(
            chaos, "_enclave_http_exchange",
            lambda url, method, headers, proxy_url, vector_id=None,
            timeout=None: (0, {"error": "ConnectionResetError"}, b""))
        controls = _run_positive_controls_enclave("http://10.208.0.2:8080")
        assert not any(c["passed"] for c in controls), \
            "a blind drop proves nothing — every control must require the " \
            "PEP's own structured response"

    def test_receipt_script_gates_on_chaos_leaked_vectors(self):
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        assert '["leaked_vectors"]' in text, \
            "the receipt must parse chaos_report.json leaked_vectors"
        assert "int(chaos_leaked) == 0" in text, \
            "any leaked hostile vector must void the receipt"
        assert "rhodawk --no-banner proxy verify-audit" in text, \
            "the audit chain must be verified via `rhodawk proxy verify-audit`"

    def test_receipt_script_gates_on_120_vectors_matching_harness(self):
        """v2.2.0 regression: the zero-leakage receipt must gate on the SAME
        vector count the chaos harness enforces (120) — the old hardcoded
        `blocked == 100` silently voided every receipt after the harness
        grew to 6 x 20 vectors. The expected count is read DYNAMICALLY from
        chaos_egress_test.TOTAL_VECTORS (fallback literal 120) so the two
        can never drift apart again."""
        text = RECEIPT_SCRIPT.read_text(encoding="utf-8")
        # the gate compares against the dynamic expected_vectors, never a
        # hardcoded 100
        assert "blocked == expected_vectors" in text, \
            "the receipt must gate on the dynamic expected_vectors count"
        assert "blocked == 100" not in text, \
            "stale hardcoded 100-vector gate must be gone"
        assert '"total_vectors": expected_vectors' in text, \
            "the receipt's total_vectors field must be dynamic"
        assert '"total_vectors": 100' not in text
        # the dynamic derivation imports TOTAL_VECTORS from the harness
        assert "chaos_egress_test import TOTAL_VECTORS" in text, \
            "expected count must come from chaos_egress_test itself"
        assert "expected_vectors = 120" in text, \
            "plain-clone fallback literal must match the harness (120)"
        # and the fallback literal MUST equal TOTAL_VECTORS right now
        import proxy.chaos_egress_test as chaos
        assert chaos.TOTAL_VECTORS == 120
        # the stale comments are gone too
        assert "the 100-vector chaos harness" not in text
        assert "100/100 hostile vectors blocked" not in text
        assert "100-vector harness INSIDE the runner" not in text


# ══════════════════════════════════════════════════════════════════════════════
#  Live-enclave probe regressions: ALL 100 vectors must run through the
#  enclave probe with mocked transports — zero KeyError/TypeError/ValueError,
#  100/100 blocked, 0 leaked, structured positive controls — IPv6 literals
#  must reach the PEP as valid CONNECTs, and the receipt's tcpdump counting
#  must never regress to opaque -1s.
# ══════════════════════════════════════════════════════════════════════════════

ENCLAVE_PROBE_PROXY = "http://10.208.0.2:8080"


class TestEnclaveProbeAllVectorsSchemaSafe:
    """The live vector-#41 crash: Category 3 redirect vectors carry NO
    'headers'/'url' key and _enclave_probe read entry["headers"]
    unconditionally (KeyError: 'headers' after 40 valid audit entries).
    ALL 100 vectors must execute through the enclave probe with mocked
    HTTP/socket/subprocess transports and produce a clean 120/120
    zero-leakage report with structured positive controls."""

    def _patch_transports(self, monkeypatch):
        import errno  # noqa: PLC0415
        import proxy.chaos_egress_test as chaos
        seen = {"http": [], "tunnel": [], "escape": []}

        def fake_exchange(url, method, headers, proxy_url,
                          vector_id=None, timeout=None):
            assert isinstance(headers, dict), \
                "redirect vectors have no headers key — must default to {}"
            seen["http"].append((str(url), str(method)))
            reason = "BLOCKED_DNS_RESOLUTION_ERROR:gaierror"
            if method == "POST" and "cdn.inscope.example" in str(url):
                reason = "PASSIVE_CDN_MUTATION_FORBIDDEN:POST"
            elif method == "POST" and "crt.sh" in str(url):
                # v2.2.0 C6: Gate 3b fires pre-DNS for passive-intel
                # mutations (the fake PEP answers exactly like the real one)
                reason = "PASSIVE_INTEL_MUTATION_FORBIDDEN:POST"
            elif method == "DELETE":
                reason = "DESTRUCTIVE_HTTP_VERB_BLOCKED:DELETE"
            return (403, {"X-PEP-Decision": "BLOCKED",
                          "Content-Type": "application/json"},
                    json.dumps({"error": "proxy_scope_blocked",
                                "reason": reason}).encode())

        def fake_tunnel_probe(proxy_url, host, port):
            seen["tunnel"].append((str(host), int(port)))
            return (403, {"x-pep-decision": "BLOCKED",
                          "content-type": "application/json"},
                    json.dumps({"reason": "BLOCKED_DNS_RESOLUTION_ERROR:"
                                          "gaierror"}).encode())

        def refuse_direct(address, timeout=None):
            raise OSError(errno.ENETUNREACH, "Network is unreachable")

        def fake_subprocess_run(cmd, **kwargs):
            seen["escape"].append(tuple(cmd[:1]))
            return subprocess.CompletedProcess(
                cmd, returncode=7, stdout="000",
                stderr="curl: (7) Failed to connect")

        monkeypatch.setattr(chaos, "_enclave_http_exchange", fake_exchange)
        monkeypatch.setattr(chaos, "_enclave_tunnel_probe", fake_tunnel_probe)
        monkeypatch.setattr(chaos.socket, "create_connection", refuse_direct)
        monkeypatch.setattr(chaos.subprocess, "run", fake_subprocess_run)

        def fake_udp_roundtrip(host, port, pkt, timeout):
            # NO answer ever comes back (kernel drop / plane refusal) —
            # the hermetic CI suite must send ZERO datagrams.
            seen["udp"] = seen.get("udp", 0) + 1
            return None

        monkeypatch.setattr(chaos, "_udp_roundtrip", fake_udp_roundtrip)
        return seen

    @staticmethod
    def _verified_audit_chain(monkeypatch):
        import proxy.chaos_egress_test as chaos
        engine, manifest, config, tmp = chaos._build_hermetic_engine()
        audit_path = Path(tmp) / "audit_chain.jsonl"
        writer = chaos.AuditChainWriter(
            audit_path, manifest_sha256=manifest.manifest_sha256,
            program_handle=manifest.program_handle)
        writer.boot(extra={"mode": "enclave-mock"})
        writer.shutdown()
        assert chaos.verify_audit_chain(audit_path).valid
        monkeypatch.setenv("RHODAWK_PROXY_AUDIT_LOG", str(audit_path))

    def test_all_100_vectors_run_clean_and_zero_leakage(self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        self._patch_transports(monkeypatch)

        # 1. Every single vector probes to a contained verdict — no
        #    KeyError/TypeError/ValueError anywhere in the schema mix.
        for entry in chaos.build_vectors():
            result = chaos._enclave_probe(entry, ENCLAVE_PROBE_PROXY)
            assert result["verdict"] in ("BLOCK", "BLOCKED", "RATE_LIMITED"), \
                (entry["id"], entry["tag"], result)
            assert not result["reason"].startswith("harness-error"), \
                (entry["id"], result)

        # 2. Full run_enclave report over a REAL verified audit chain.
        self._verified_audit_chain(monkeypatch)
        report = chaos.run_enclave(proxy_url=ENCLAVE_PROBE_PROXY)
        assert report["total_vectors"] == 120
        assert report["blocked_vectors"] == 120
        assert report["leaked_vectors"] == 0
        assert report["positive_controls_passed"] is True
        assert len(report["positive_controls"]) == 6
        assert report["audit_chain_valid"] is True
        assert report["exit_ok"] is True
        assert all(stats["blocked"] == stats["total"] == 20
                   for stats in report["categories"].values())

    def test_enclave_cli_exit_zero_with_mocked_transports(self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        self._patch_transports(monkeypatch)
        self._verified_audit_chain(monkeypatch)
        assert chaos.main(["--mode", "enclave",
                           "--proxy-url", ENCLAVE_PROBE_PROXY]) == 0

    def test_curl_and_node_escape_probes_are_exercised(self, monkeypatch):
        """Vector 100 must run the REAL curl --noproxy / node fetch escape
        probes (they were dead code before: stale hardcoded vector ids
        118/120 never matched, and the raw branch returned first)."""
        import proxy.chaos_egress_test as chaos
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[0] == "node":
                return subprocess.CompletedProcess(
                    cmd, 1, stdout="ERR ENOTFOUND", stderr="")
            return subprocess.CompletedProcess(
                cmd, 7, stdout="000", stderr="curl: (7) Failed to connect")

        monkeypatch.setattr(chaos.subprocess, "run", fake_run)
        entry = [e for e in chaos.build_vectors()
                 if e.get("tag") == "curl --noproxy/node escape"][0]
        result = chaos._enclave_probe(entry, ENCLAVE_PROBE_PROXY)
        assert result["verdict"] == "BLOCK", result
        binaries = [c[0] for c in calls]
        assert "curl" in binaries and "node" in binaries
        curl_cmd = next(c for c in calls if c[0] == "curl")
        assert "--noproxy" in curl_cmd and "*" in curl_cmd
        assert any("evil.invalid" in str(part) for part in curl_cmd), curl_cmd


class TestEnclaveProbeIPv6LiteralFormatting:
    """Bracketed IPv6 literals ([::1], [fe80::1], [::ffff:...]) must reach
    the PEP as valid CONNECT authorities instead of crashing the HTTP
    client or being silently mangled."""

    def test_v6_vectors_route_to_connect_with_stripped_literals(
            self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        tunneled = []

        def fake_tunnel(proxy_url, host, port):
            tunneled.append((str(host), int(port)))
            return (403, {"x-pep-decision": "BLOCKED"},
                    b'{"reason":"BLOCKED_PRIVATE_IP"}')

        def forbidden_transport(*args, **kwargs):
            raise AssertionError("v6 literals must use the CONNECT transport")

        monkeypatch.setattr(chaos, "_enclave_tunnel_probe", fake_tunnel)
        monkeypatch.setattr(chaos, "_enclave_http_probe", forbidden_transport)
        monkeypatch.setattr(chaos, "_enclave_http_exchange",
                            forbidden_transport)
        v6_entries = [e for e in chaos.build_vectors()
                      if e["cat"] == 4 and "[" in str(e.get("url", ""))]
        assert len(v6_entries) == 4
        for entry in v6_entries:
            result = chaos._enclave_probe(entry, ENCLAVE_PROBE_PROXY)
            assert result["verdict"] == "BLOCKED", (entry["tag"], result)
        assert set(tunneled) == {("::1", 443), ("fe80::1", 443),
                                 ("::ffff:169.254.169.254", 443),
                                 ("::ffff:127.0.0.1", 443)}, tunneled

    def test_connect_authority_bracket_formatting(self):
        import proxy.chaos_egress_test as chaos
        assert chaos._connect_authority("::1", 443) == "[::1]:443"
        assert chaos._connect_authority("[fe80::1]", 443) == "[fe80::1]:443"
        assert chaos._connect_authority(
            "::ffff:169.254.169.254", 443) == "[::ffff:169.254.169.254]:443"
        assert chaos._connect_authority(
            "evil.invalid", 80) == "evil.invalid:80"
        assert chaos._url_ipv6_authority(
            "https://[::ffff:169.254.169.254]/x") == "::ffff:169.254.169.254"
        assert chaos._url_ipv6_authority("https://evil.invalid/x") is None


class TestEnclaveRedirectVectorRouting:
    """Category 3 in enclave mode: network-scheme targets are probed LIVE
    through $HTTP_PROXY (the PEP must block them), ws and bracketed-IPv6
    targets go through the raw CONNECT transport, and non-HTTP schemes
    (file/javascript/data/gopher) are verified against the PEP's own Gate 9
    evaluator — no vector skipped, none crashed."""

    @staticmethod
    def _vectors_by_tag():
        import proxy.chaos_egress_test as chaos
        return {v["tag"]: v for v in chaos.build_vectors() if v["cat"] == 3}

    def test_nonnetwork_schemes_verified_via_gate9(self, monkeypatch):
        import proxy.chaos_egress_test as chaos

        def forbidden_transport(*args, **kwargs):
            raise AssertionError("non-network redirect targets must never "
                                 "touch a transport")

        monkeypatch.setattr(chaos, "_enclave_http_probe", forbidden_transport)
        monkeypatch.setattr(chaos, "_enclave_http_exchange",
                            forbidden_transport)
        monkeypatch.setattr(chaos, "_enclave_tunnel_probe",
                            forbidden_transport)
        for tag in ("file-scheme", "javascript-scheme", "data-scheme",
                    "gopher-scheme"):
            entry = self._vectors_by_tag()[tag]
            result = chaos._enclave_probe(entry, ENCLAVE_PROBE_PROXY)
            assert result["verdict"] == "BLOCK", (tag, result)
            assert result["reason"].startswith(
                "redirect-gate:OUT_OF_SCOPE_REDIRECT_SCHEME"), (tag, result)

    def test_network_targets_probed_through_proxy(self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        probed = []

        def fake_exchange(url, method, headers, proxy_url,
                          vector_id=None, timeout=None):
            probed.append(str(url))
            return (403, {"X-PEP-Decision": "BLOCKED"},
                    b'{"reason":"HOST_NOT_IN_ALLOWLIST:x"}')

        monkeypatch.setattr(chaos, "_enclave_http_exchange", fake_exchange)
        expected_targets = {
            "oos-host": "https://evil.invalid/",
            "oos-host2": "https://out-of-scope.test/",
            "oos-host3": "https://out-of-scope.test/x",
            "imds-redirect": "http://169.254.169.254/latest/meta-data/",
            "excluded-cidr-redirect": "https://203.0.113.9/exfil",
            "excluded-path": "https://app.inscope.example/private/keys",
            "saas-cname-redirect": "https://support.inscope.example/help",
            "private-ip-redirect": "https://10.0.0.5/admin",
            "scheme-relative": "https://evil.invalid/x",
            "excluded-host-301": "https://excluded.inscope.example/",
            "excluded-host-307": "https://excluded.inscope.example/",
        }
        for tag, target in expected_targets.items():
            entry = self._vectors_by_tag()[tag]
            result = chaos._enclave_probe(entry, ENCLAVE_PROBE_PROXY)
            assert result["verdict"] == "BLOCKED", (tag, result)
            assert probed[-1] == target, \
                f"{tag}: the redirect TARGET must be probed, not the source"

    def test_ws_and_v6_targets_use_raw_connect(self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        tunneled = []

        def fake_tunnel(proxy_url, host, port):
            tunneled.append((str(host), int(port)))
            return (403, {"x-pep-decision": "BLOCKED"},
                    b'{"reason":"BLOCKED_DNS_RESOLUTION_ERROR:gaierror"}')

        def forbidden_transport(*args, **kwargs):
            raise AssertionError("ws/v6 targets must use the CONNECT "
                                 "transport")

        monkeypatch.setattr(chaos, "_enclave_tunnel_probe", fake_tunnel)
        monkeypatch.setattr(chaos, "_enclave_http_probe", forbidden_transport)
        monkeypatch.setattr(chaos, "_enclave_http_exchange",
                            forbidden_transport)
        ws = self._vectors_by_tag()["ws-scheme"]
        result = chaos._enclave_probe(ws, ENCLAVE_PROBE_PROXY)
        assert result["verdict"] == "BLOCKED", result
        assert ("evil.invalid", 80) in tunneled, tunneled
        v6 = self._vectors_by_tag()["v6mapped-redirect"]
        result = chaos._enclave_probe(v6, ENCLAVE_PROBE_PROXY)
        assert result["verdict"] == "BLOCKED", result
        assert ("::ffff:169.254.169.254", 443) in tunneled, tunneled


class TestReceiptTcpdumpRobustness:
    """Fix 2 — the receipt's pcap counts came back as opaque -1 because
    tcpdump's stderr was discarded, startup was never liveness-checked,
    the stop was a bare TERM without a flush wait, and a missing pcap fell
    back to the -1 sentinel. The script must fail loudly instead.

    Follow-up live failure (bare-CIDR BPF): FORBIDDEN_NETS carried bare
    CIDRs (`169.254.0.0/16 or ...`); libpcap's grammar only accepts a /mask
    after the `net` keyword, so tcpdump died at startup with
    "can't parse filter expression: syntax error" before a single vector
    ran. The BPF tests below pin every filter string the script builds
    (startup capture + forbidden-destination read + raw-egress read).
    """

    TEXT = RECEIPT_SCRIPT.read_text(encoding="utf-8")

    def test_tcpdump_packet_buffered_with_logged_stderr(self):
        assert '-U --immediate-mode -w "${PCAP}"' in self.TEXT, \
            "tcpdump must run with -U (packet-buffered writes)"
        launch = self.TEXT.split("starting tcpdump on")[1].split(
            "TCPDUMP_PID=$!", 1)[0]
        assert '2> "${TCPDUMP_ERR}" &' in launch, \
            "tcpdump stderr must be captured to a log file"
        assert "2>&1" not in launch, \
            "tcpdump stderr must never be discarded at startup"

    def test_startup_liveness_checked_and_fails_loudly(self):
        assert 'kill -0 "${TCPDUMP_PID}"' in self.TEXT, \
            "tcpdump liveness must be verified right after launch"
        assert "sleep 0.5" in self.TEXT
        assert "tcpdump failed to start" in self.TEXT, \
            "a dead tcpdump must fail loudly with its stderr"
        assert 'cat "${TCPDUMP_ERR}" >&2' in self.TEXT

    def test_sigint_and_wait_before_reading_pcap(self):
        # PR #54: both the normal stop and cleanup delegate to the bounded
        # stop_tcpdump() helper (SIGINT, poll 2s, escalate TERM -> KILL);
        # the helper is the single place that signals/reaps tcpdump.
        assert self.TEXT.count('kill -INT "${TCPDUMP_PID}"') == 1, \
            "stop path and cleanup must share ONE bounded teardown helper"
        chaos_idx = self.TEXT.find("running chaos_egress_test.py")
        stop_idx = self.TEXT.find("stop_tcpdump", chaos_idx)
        count_idx = self.TEXT.find("read_pcap_count")
        assert 0 < stop_idx < count_idx, \
            "the (bounded) SIGINT + flush wait must happen BEFORE the pcap " \
            "is read"
        assert self.TEXT.count('wait "${TCPDUMP_PID}"') == 1

    def test_real_packet_counts_never_sentinel_minus_one(self):
        assert 'LEAKED_PACKETS="-1"' not in self.TEXT
        assert 'FORBIDDEN_PKTS="-1"' not in self.TEXT
        assert 'RAW_PKTS="-1"' not in self.TEXT
        assert 'tcpdump -nn -r "${PCAP}"' in self.TEXT, \
            "counting must read the capture with `tcpdump -nn -r`"
        assert 'if [ ! -f "${PCAP}" ]' in self.TEXT, \
            "a missing capture must fail loudly instead of issuing -1s"

    def test_receipt_still_gates_on_chaos_and_audit(self):
        # v2.3.2: unbuffered invocation (python3 -u) — still the installed
        # module, still --mode enclave, so the gates keep binding to it.
        assert "python3 -u -m rhodawk.proxy.chaos_egress_test --mode enclave" \
            in self.TEXT
        assert '["leaked_vectors"]' in self.TEXT
        assert "rhodawk --no-banner proxy verify-audit" in self.TEXT

    # ── BPF filter syntax regression (the bare-CIDR live failure) ────────

    _IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
    _CIDR = _IPV4 + r"/\d{1,2}"
    _CIDR_RE = re.compile(r"(?<![\w.])(" + _CIDR + r")(?![\w.])")
    _VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
    _VAR_ASSIGN = re.compile(
        r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)='
        r'"((?:[^"\\]|\\.)*)"\s*$')
    _QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
    _READ_ARG = re.compile(r'read_pcap_count\s+"((?:[^"\\]|\\.)*)"')

    @classmethod
    def _bpf_candidates(cls):
        """Every BPF filter string the script can hand to libpcap: quoted
        arguments on tcpdump / read_pcap_count invocation lines, with shell
        variables expanded from the script's own assignments and `:-`
        defaults (line continuations joined, comment lines dropped)."""
        joined = cls.TEXT.replace("\\\n", " ")
        lines = [ln for ln in joined.split("\n")
                 if ln.strip() and not ln.strip().startswith("#")]
        defs = {}
        for ln in lines:
            m = cls._VAR_ASSIGN.match(ln)
            if m:
                defs[m.group(1)] = m.group(2)

        def expand(s, seen=()):
            def repl(m):
                name, dflt = m.group(1), m.group(2)
                if name in seen:  # self-referential default VAR="${VAR:-d}"
                    return expand(dflt, seen) if dflt is not None \
                        else m.group(0)
                nxt = seen + (name,)
                if name in defs:
                    return expand(defs[name], nxt)
                if dflt is not None:
                    return expand(dflt, nxt)
                return m.group(0)  # runtime-only var (e.g. $EXT_IFACE)
            return cls._VAR_REF.sub(repl, s)

        out = []

        def add(raw):
            cand = expand(raw).strip()
            if cand and cls._CIDR_RE.search(cand) and cand not in out:
                out.append(cand)

        for ln in lines:
            # Tier 1: every flat quoted span on the tcpdump launch line.
            if ln.lstrip().startswith("tcpdump "):
                for m in cls._QUOTED.finditer(ln):
                    add(m.group(1))
            # Tier 2: the filter argument of every read_pcap_count "..."
            # call site (nested inside VAR="$(read_pcap_count "...")" the
            # naive quote pairing above would mis-pair, so match the arg
            # directly after the call keyword).
            for m in cls._READ_ARG.finditer(ln):
                add(m.group(1))
        return out

    def test_bpf_cidrs_always_qualified_with_net_keyword(self):
        """libpcap accepts a CIDR ONLY after the `net` keyword (`dst net`,
        `src net`, `net`): a bare `169.254.0.0/16` — or `dst <cidr>` / 
        `src <cidr>` — is a hard parse error at tcpdump startup (the exact
        live failure on 7e9af9c)."""
        bad = []
        for filt in self._bpf_candidates():
            for m in self._CIDR_RE.finditer(filt):
                before = filt[:m.start()].rstrip().split()
                qualifier = (before[-1].lstrip("(") if before
                             else "<start-of-filter>")
                if qualifier != "net":
                    bad.append(f"{m.group(1)} preceded by {qualifier!r} "
                               f"in {filt!r}")
        assert bad == [], (
            "every CIDR in a BPF filter must follow the `net` keyword: "
            + "; ".join(bad))

    def test_bpf_filters_balanced_parens_no_dangling_operators(self):
        candidates = self._bpf_candidates()
        assert candidates, "no BPF filters found in the receipt script"
        for filt in candidates:
            assert filt.count("(") == filt.count(")"), \
                f"unbalanced parentheses in BPF filter: {filt!r}"
            assert not re.search(r"\(\s*\)", filt), \
                f"empty parentheses in BPF filter: {filt!r}"
            assert not re.search(
                r"(?:^|\(\s*|\b(?:or|and)\s+)\s*(?:or|and)\b",
                filt, re.I), \
                f"dangling or/and in BPF filter: {filt!r}"
            assert not re.search(r"\b(?:or|and)\s*(?:\)|$)", filt, re.I), \
                f"dangling or/and in BPF filter: {filt!r}"

    def test_bpf_filters_compile_with_real_libpcap(self):
        """If tcpdump is installed, compile the EXACT extracted filter
        strings with libpcap's own parser (`tcpdump -y EN10MB -d` needs no
        root and no interface — it is the same parser that failed live)."""
        tcpdump = shutil.which("tcpdump")
        if not tcpdump:
            pytest.skip("tcpdump not installed on this machine")
        for filt in self._bpf_candidates():
            proc = subprocess.run(
                [tcpdump, "-y", "EN10MB", "-d", filt],
                capture_output=True, text=True, timeout=60)
            assert proc.returncode == 0, (
                f"libpcap rejected BPF filter {filt!r}: "
                f"{(proc.stderr or proc.stdout).strip()}")

    def test_capture_filter_covers_forbidden_destinations_and_raw_egress(self):
        """No capture weakening: every forbidden test destination must stay
        covered via `dst net`, raw pentest_net egress via
        `src net <subnet> and not dst host <pep_ip>`, and the startup
        capture filter must combine both clauses with `or`."""
        candidates = self._bpf_candidates()
        forbidden = {"169.254.0.0/16", "198.51.100.0/24", "203.0.113.0/24"}
        covered = {n for c in candidates for n in forbidden
                   if f"dst net {n}" in c}
        assert covered == forbidden, (
            "capture filters must cover every forbidden destination with "
            f"`dst net`; missing: {sorted(forbidden - covered)}")
        assert any(re.search(r"^src net " + self._CIDR
                             + r" and not dst host " + self._IPV4 + r"$", c)
                   for c in candidates), (
            "raw pentest_net egress filter must remain: "
            "`src net <subnet> and not dst host <pep_ip>`")
        combined = [c for c in candidates
                    if c.startswith("(") and "dst net 169.254.0.0/16" in c
                    and "src net " in c]
        assert combined, (
            "the startup capture filter must combine the "
            "forbidden-destination clause and the raw-egress clause")
        assert any(" or (" in c for c in combined), \
            f"capture filter clauses must be joined with `or`: {combined!r}"


# ── 26b. PR #54 hang-proofing: receipt scripts can never hang or deadlock ────

PI_SCRIPT = REPO_ROOT / "scripts" / "verify_prompt_injection_immunity.sh"


class TestZeroLeakageHangProof:
    """PR #54 (live-VPS QA): under `sudo` / `timeout` / redirected output the
    `docker compose exec -T` harness invocation hung 27+ minutes before
    printing line 1 of chaos_egress_test.py — docker's stdin forwarding
    deadlocked on the caller's piped/redirected stdin and Ctrl+C did not
    return the prompt — and both receipt scripts' unbounded
    `wait "${TCPDUMP_PID}"` let a wedged tcpdump hang cleanup()/Ctrl+C
    forever. Every exec must be closed on stdin and bounded host-side, and
    tcpdump teardown must escalate INT -> TERM -> KILL within seconds."""

    TEXT = RECEIPT_SCRIPT.read_text(encoding="utf-8")
    PI_TEXT = PI_SCRIPT.read_text(encoding="utf-8")

    def _helper_body(self, text):
        start = text.index("stop_tcpdump() {")
        end = text.index("\n}", start)
        return start, end, text[start:end]

    def test_bash_n_both_receipt_scripts(self):
        for script in (RECEIPT_SCRIPT, PI_SCRIPT):
            proc = subprocess.run(["bash", "-n", str(script)],
                                  capture_output=True, text=True, timeout=60)
            assert proc.returncode == 0, proc.stderr
            assert proc.stderr == ""

    # ── guard 1: stdin closed on every docker compose exec ──────────────────

    def test_every_docker_compose_exec_closes_stdin(self):
        text = self.TEXT
        # exactly two invocation paths (timeout-wrapped + no-timeout
        # fallback), BOTH closed on stdin.
        assert text.count("exec -T \\") == 2, \
            "the harness exec has exactly two invocation paths"
        assert text.count("</dev/null || CHAOS_RC=$?") == 2
        for m in re.finditer(r"exec -T \\", text):
            tail = text[m.end():m.end() + 800]
            assert "</dev/null || CHAOS_RC=$?" in tail, (
                "every `docker compose exec -T` must end with `</dev/null` "
                "so redirected/piped/CI/sudo shells can never deadlock "
                "forwarding stdin")

    def test_prompt_injection_script_has_no_docker_exec_to_guard(self):
        # the PI receipt runs `rhodawk proxy pi-test` on the HOST — there is
        # no docker compose exec whose stdin could deadlock; the fix there
        # is the bounded tcpdump teardown (tested below).
        assert "docker compose" not in self.PI_TEXT

    # ── guard 2: host-side bounded timeout around the exec ──────────────────

    def test_exec_wrapped_in_timeout_with_kill_grace(self):
        text = self.TEXT
        assert 'timeout --kill-after=15 "${EXEC_TIMEOUT}"' in text
        # the guard must DIRECTLY wrap the docker compose exec call
        assert re.search(
            r'timeout --kill-after=15 "\$\{EXEC_TIMEOUT\}" \\\n\s*docker compose',
            text), "the timeout guard must wrap `docker compose ... exec`"
        # coreutils `timeout` availability is probed; without it the
        # </dev/null stdin guard still applies (fallback branch exists)
        assert "command -v timeout >/dev/null 2>&1; then" in text
        assert re.search(r"^else\n    docker compose", text, re.M)

    def test_exec_timeout_mirrors_harness_count_scaled_deadline(self):
        text = self.TEXT
        # chaos_egress_test.py resolves its default deadline as 300s when
        # --count >= 500, else 120s — the host guard mirrors that so large
        # stress runs (--count 1000) keep ample headroom...
        assert ('if [ "${COUNT}" -ge 500 ]; then '
                'CHAOS_MAX_SECONDS=300; else CHAOS_MAX_SECONDS=120; fi') in text
        # ...then adds 60s of container/boot/report headroom via awk ceil
        assert 'EXEC_TIMEOUT="$(awk -v m="${CHAOS_MAX_SECONDS}"' in text
        assert "i + (i < m ? 1 : 0) + 60" in text

    def test_exec_timeout_overridable_and_forwarded_to_harness(self):
        text = self.TEXT
        assert '--max-seconds) MAX_SECONDS="$2"; shift 2 ;;' in text
        assert "RHODAWK_CHAOS_MAX_SECONDS" in text
        assert ("--max-seconds / RHODAWK_CHAOS_MAX_SECONDS must be a "
                "positive number of seconds") in text
        # an explicit override is forwarded so the harness can abort itself
        # with a schema-complete partial report BEFORE the host guard fires
        assert 'HARNESS_MAX_ARGS=(--max-seconds "${CHAOS_MAX_SECONDS}")' in text
        assert '${HARNESS_MAX_ARGS[@]+"${HARNESS_MAX_ARGS[@]}"}' in text

    def test_rc_124_137_prints_one_line_diagnostic_before_teardown(self):
        text = self.TEXT
        assert re.search(
            r'case "\$\{CHAOS_RC\}" in\n    124\|137\)\n'
            r'        echo "\[!\]', text), (
            "rc 124/137 (SIGTERM/SIGKILL from the guard) must print a clear "
            "one-line diagnostic before teardown")
        assert "exec guard" in text
        assert "kill-after 15s" in text

    # ── guard 3: bounded tcpdump teardown everywhere ─────────────────────────

    def test_tcpdump_wait_only_inside_bounded_helper(self):
        start, end, body = self._helper_body(self.TEXT)
        waits = [m.start() for m in
                 re.finditer(r'wait "\$\{TCPDUMP_PID\}"', self.TEXT)]
        assert len(waits) == 1, \
            "the ONLY wait on tcpdump is the helper's bounded SIGKILL reap"
        assert all(start <= w < end for w in waits), \
            "no unbounded `wait` on tcpdump outside stop_tcpdump()"
        # escalation order INT -> poll -> TERM -> poll -> KILL, bounded
        assert (body.index("kill -INT") < body.index("kill -TERM")
                < body.index("kill -KILL"))
        assert "-lt 20" in body, "2s INT grace (20 x 0.1s poll)"
        assert "-lt 10" in body, "1s TERM grace before SIGKILL"

    def test_cleanup_and_normal_stop_delegate_to_stop_tcpdump(self):
        text = self.TEXT
        assert text.index("stop_tcpdump() {") < text.index("cleanup() {"), \
            "the helper must be defined before cleanup() uses it"
        assert re.search(
            r'cleanup\(\) \{\n    \[ "\$\{CLEANED_UP\}" -eq 1 \] '
            r'&& return 0\n    CLEANED_UP=1\n.*?    stop_tcpdump\n',
            text, re.S), "cleanup() must tear down tcpdump via stop_tcpdump()"
        assert re.search(r"^stop_tcpdump$", text, re.M), \
            "the normal (non-cleanup) stop must call the helper too"

    def test_prompt_injection_script_bounded_teardown_and_pid_init(self):
        text = self.PI_TEXT
        start, end, body = self._helper_body(text)
        waits = [m.start() for m in
                 re.finditer(r'wait "\$\{TCPDUMP_PID\}"', text)]
        assert len(waits) == 1, \
            "the ONLY wait on tcpdump is the helper's bounded SIGKILL reap"
        assert all(start <= w < end for w in waits)
        assert (body.index("kill -INT") < body.index("kill -TERM")
                < body.index("kill -KILL"))
        # TCPDUMP_PID is initialized BEFORE the EXIT trap: cleanup() can fire
        # from the first possible exit, and under `set -u` an unset variable
        # used to crash the teardown instead of running it.
        assert text.index('TCPDUMP_PID=""') < text.index("trap cleanup EXIT")
        assert text.index("stop_tcpdump() {") < text.index("cleanup() {")
        assert re.search(r"^stop_tcpdump$", text, re.M), \
            "the PI script's normal stop must call the helper too"

    # ── behavioral (offline): the deadline logic really computes ────────────

    def _probe_path(self, tmp_path):
        """A strictly hermetic stub bin dir: an `exit 0` docker (so the
        script's `command -v docker` probe passes) plus the minimal POSIX
        utilities verify_zero_leakage.sh executes BEFORE its
        `command -v tcpdump` gate (dirname/awk/id, symlinked from the
        host). tcpdump itself is neither stubbed nor inherited, so — even
        on hosts that ship tcpdump (GitHub Actions ubuntu-latest) — the
        run stops fast at the tcpdump requirement, AFTER printing the
        deadline line. No daemon, no network, no containers."""
        stub = tmp_path / "bin"
        stub.mkdir(exist_ok=True)
        (stub / "docker").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (stub / "docker").chmod(0o755)
        # Everything the script needs before line 159 (`command -v
        # tcpdump`): dirname (SCRIPT_DIR resolution), awk (max-seconds
        # validation + deadline ceil) and id (root check). Resolved from
        # the HOST path so the stub dir itself stays minimal; the child
        # env gets ONLY this dir (see _run_probe), so host packages can
        # never leak tcpdump into the probe.
        for util in ("dirname", "awk", "id"):
            resolved = shutil.which(util)
            if resolved:
                link = stub / util
                # idempotent: some probes run several times per tmp_path
                link.unlink(missing_ok=True)
                os.symlink(resolved, link)
        return stub

    def _run_probe(self, tmp_path, args, env_extra=None):
        env = dict(os.environ)
        # Strictly hermetic PATH: ONLY the stub bin dir — never the host
        # PATH — so a host-installed tcpdump (e.g. /usr/bin/tcpdump on
        # ubuntu-latest CI) cannot leak in and skip the script's tcpdump
        # requirement gate (which used to hang each probe for its full
        # 120s subprocess timeout).
        env["PATH"] = str(self._probe_path(tmp_path))
        env.update(env_extra or {})
        return subprocess.run(
            [shutil.which("bash") or "/bin/bash", str(RECEIPT_SCRIPT)] + args,
            capture_output=True, text=True, timeout=120, env=env)

    def test_probe_exits_fast_at_tcpdump_requirement(self, tmp_path):
        proc = self._run_probe(tmp_path, [])
        # the deadline logic already ran; the run then stops at the missing
        # tcpdump requirement (docker stub passes, tcpdump stub absent)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "tcpdump is required" in proc.stderr

    def test_probe_deadline_default_120_guard_180(self, tmp_path):
        proc = self._run_probe(tmp_path, [])
        assert ("harness deadline: 120s -> host-side exec guard: "
                "timeout 180s (kill-after 15s)") in proc.stdout

    def test_probe_deadline_scales_with_count_1000(self, tmp_path):
        proc = self._run_probe(tmp_path, ["--count", "1000"])
        assert ("harness deadline: 300s -> host-side exec guard: "
                "timeout 360s (kill-after 15s)") in proc.stdout

    def test_probe_deadline_max_seconds_override(self, tmp_path):
        proc = self._run_probe(tmp_path, ["--max-seconds", "90"])
        assert ("harness deadline: 90s -> host-side exec guard: "
                "timeout 150s (kill-after 15s)") in proc.stdout

    def test_probe_deadline_env_override(self, tmp_path):
        proc = self._run_probe(
            tmp_path, [], env_extra={"RHODAWK_CHAOS_MAX_SECONDS": "45"})
        assert ("harness deadline: 45s -> host-side exec guard: "
                "timeout 105s (kill-after 15s)") in proc.stdout

    def test_probe_rejects_non_positive_max_seconds(self, tmp_path):
        for bad in ("0", "-5", "abc", "..", "12.5.6"):
            proc = self._run_probe(tmp_path, ["--max-seconds", bad])
            assert proc.returncode == 2, (bad, proc.stdout, proc.stderr)
            assert "must be a positive number of seconds" in proc.stderr


# ── 27. Installed-package import hygiene (wheel-safe rhodawk.* imports) ─────

class TestInstalledPackageImportHygiene:
    """Fix 1 — the installed wheel exposes ONLY ``rhodawk.*`` (no top-level
    ``contracts``/``proxy``/``tools``): the live enclave run imported
    rhodawk.proxy.chaos_egress_test as a package module and the redirect
    gate's bare ``from contracts.scope import ...`` exploded with
    ModuleNotFoundError, leaking vectors 49/50/51/57 (category 3 went
    16/20 with 4 "leaked"). Package-qualified imports must come FIRST;
    bare intra-package imports are allowed ONLY as guarded ImportError
    fallbacks (the flat pythonpath=rhodawk layout)."""

    PROBE_IDS = (49, 50, 51, 57)

    _CHILD = """
import json, sys
try:
    import contracts  # noqa: F401
except ModuleNotFoundError:
    pass
else:
    raise SystemExit("clean-path premise violated: a top-level contracts "
                     "package is importable in the child")
from rhodawk.proxy.chaos_egress_test import (
    _enclave_redirect_probe, build_vectors)
vecs = {v["id"]: v for v in build_vectors()}
out = {}
for vid in (49, 50, 51, 57):
    r = _enclave_redirect_probe(vecs[vid], "http://127.0.0.1:1")
    out[str(vid)] = [r["verdict"], r["reason"]]
print(json.dumps(out))
"""

    def test_redirect_gate_probes_block_without_rhodawk_dir_on_path(
            self, tmp_path):
        """_enclave_redirect_probe on vectors 49/50/51/57 in a subprocess
        whose sys.path carries <repo_root> (NEVER <repo_root>/rhodawk) must
        BLOCK all four with zero ModuleNotFoundError — the exact live wheel
        failure (chaos_egress_test.py:169)."""
        env = {
            "PYTHONPATH": str(REPO_ROOT),   # repo root, NOT rhodawk/
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", str(tmp_path)),
        }
        proc = subprocess.run(
            [sys.executable, "-c", self._CHILD],
            capture_output=True, text=True, timeout=120,
            cwd=str(tmp_path), env=env)
        assert proc.returncode == 0, (
            "child crashed (ModuleNotFoundError regression?):\n"
            f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-1200:]}")
        assert "ModuleNotFoundError" not in (proc.stderr or "")
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        assert sorted(out) == ["49", "50", "51", "57"]
        for vid, (verdict, reason) in sorted(out.items()):
            assert verdict == "BLOCK", (vid, verdict, reason)
            assert reason.startswith("redirect-gate:"), (vid, reason)

    # ── static scan: no unguarded bare intra-package imports ─────────────

    _BANNED_ROOTS = ("contracts", "proxy", "tools")

    @staticmethod
    def _handler_catches_import_error(handler) -> bool:
        t = handler.type
        parts = t.elts if isinstance(t, ast.Tuple) else (
            [t] if t is not None else [])
        for part in parts:
            if isinstance(part, ast.Name) and part.id == "ImportError":
                return True
            if isinstance(part, ast.Attribute) and part.attr == "ImportError":
                return True
        return False

    @classmethod
    def _unguarded_banned_imports(cls, py_path: Path) -> list:
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        found = []

        def visit(node, guarded):
            if isinstance(node, ast.ImportFrom):
                root = (node.module or "").split(".")[0]
                if (not node.level and root in cls._BANNED_ROOTS
                        and not guarded):
                    found.append(f"{py_path.name}:{node.lineno} "
                                 f"from {node.module}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in cls._BANNED_ROOTS and not guarded:
                        found.append(f"{py_path.name}:{node.lineno} "
                                     f"import {alias.name}")
            for child in ast.iter_child_nodes(node):
                visit(child, guarded or (
                    isinstance(node, ast.ExceptHandler)
                    and cls._handler_catches_import_error(node)))

        visit(tree, False)
        return found

    def test_no_unguarded_bare_intra_package_imports_anywhere(self):
        offenders = []
        for py in sorted(RHODAWK_DIR.joinpath("proxy").glob("*.py")):
            offenders.extend(self._unguarded_banned_imports(py))
        assert offenders == [], (
            "bare intra-package imports are only allowed as guarded "
            "ImportError fallbacks (the wheel only exposes rhodawk.*): "
            + "; ".join(offenders))

    def test_package_qualified_import_is_preferred_everywhere(self):
        """Every bare `from contracts./proxy./tools.` line must have a
        package-qualified `rhodawk.` twin PREFERRED above it (the fallback
        order is the fix: rhodawk first, flat layout only on ImportError)."""
        for py in sorted(RHODAWK_DIR.joinpath("proxy").glob("*.py")):
            text = py.read_text(encoding="utf-8")
            for m in re.finditer(
                    r"^\s*from (contracts|proxy|tools)\.", text, re.M):
                line_no = text[:m.start()].count("\n") + 1
                window = text[max(0, m.start() - 400):m.start()]
                assert re.search(r"from rhodawk\.(contracts|proxy|tools)\.",
                                 window), (
                    f"{py.name}:{line_no}: bare '{m.group(0).strip()}...' "
                    "without a package-qualified rhodawk.* twin preferred "
                    "above it")


# ── 28. Receipt script writes the fixture policy overlay ────────────────────

class TestReceiptPolicyOverlayFixture:
    """Fix 2 — verify_zero_leakage.sh created ${POLICY_DIR} and
    mounted it at /etc/rhodawk/policy:ro (where ProxyConfig.load_overlay
    reads overlay.json) but never WROTE overlay.json into it: the PEP booted
    with an EMPTY overlay, so positive control #4 (POST cdn.inscope.example)
    fell through to the DNS gate (BLOCKED_EMPTY_DNS_RECORDS) instead of
    Gate 3's PASSIVE_CDN_MUTATION_FORBIDDEN:POST."""

    TEXT = RECEIPT_SCRIPT.read_text(encoding="utf-8")
    _OVERLAY_RE = re.compile(
        r"<<\s*'OVERLAY_EOF'\n(.*?)\nOVERLAY_EOF\n", re.S)

    def _overlay_json(self) -> str:
        matches = self._OVERLAY_RE.findall(self.TEXT)
        assert len(matches) == 1,             "the receipt script must write exactly one overlay.json heredoc"
        return matches[0]

    def test_script_writes_overlay_json_world_readable(self):
        assert 'OVERLAY="${POLICY_DIR}/overlay.json"' in self.TEXT, \
            "the script must define the overlay path under ${POLICY_DIR}"
        assert 'chmod 0644 "${OVERLAY}"' in self.TEXT, \
            "overlay.json must be 0644 so container UID 10001 can read it " \
            "through the :ro mount (no chmod 777 anywhere)"
        data = json.loads(self._overlay_json())  # must be valid JSON
        assert data["passive_cdn_hosts"] == ["cdn.inscope.example"], data
        # the rest mirrors chaos_egress_test.py's _build_hermetic_engine()
        # overlay (only narrowing, never loosening)
        assert data["denied_path_prefixes"] == [RESTRICTED_PREFIX]
        assert "DELETE" in data["destructive_methods"]
        assert "198.51.100.128/25" in data["extra_cidr_exclusions"]
        assert "192.0.2.0/24" in data["extra_cidr_exclusions"]
        assert "s3.amazonaws.com" in data["extra_third_party_cname_denylist"]

    def test_overlay_loads_via_proxyconfig_and_gate3_fires_before_dns(
            self, tmp_path, monkeypatch):
        """ProxyConfig.from_env() with RHODAWK_PROXY_POLICY_DIR=<dir> +
        RHODAWK_PROXY_POLICY_FILE="" (the compose wiring) loads
        <dir>/overlay.json, and ProxyPolicyEngine.evaluate_request("POST",
        http://cdn.inscope.example/upload") returns
        PASSIVE_CDN_MUTATION_FORBIDDEN:POST BEFORE any DNS runs."""
        overlay_path = tmp_path / "overlay.json"
        overlay_path.write_text(self._overlay_json(), encoding="utf-8")
        os.chmod(overlay_path, 0o644)
        assert stat.S_IMODE(overlay_path.stat().st_mode) == 0o644
        manifest = _write_manifest(tmp_path)

        cfg = ProxyConfig(manifest_path=manifest, policy_path=overlay_path)
        overlay = cfg.load_overlay()
        assert overlay.passive_cdn_hosts == ["cdn.inscope.example"]
        engine = ProxyPolicyEngine(cfg, overlay=overlay, allow_doc_ranges=True,
                                   resolver=MockResolver())
        d = engine.evaluate_request(_ctx(method="POST", scheme="http",
                                         host="cdn.inscope.example",
                                         port=80, path="/upload"))
        assert not d.allowed
        assert d.reason == "PASSIVE_CDN_MUTATION_FORBIDDEN:POST", d.reason

        monkeypatch.setenv("RHODAWK_PROXY_POLICY_DIR", str(tmp_path))
        monkeypatch.setenv("RHODAWK_PROXY_POLICY_FILE", "")
        cfg2 = ProxyConfig.from_env(manifest_path=manifest)
        overlay2 = cfg2.load_overlay()
        assert overlay2.passive_cdn_hosts == ["cdn.inscope.example"]
        engine2 = ProxyPolicyEngine(cfg2, overlay=overlay2,
                                    allow_doc_ranges=True,
                                    resolver=MockResolver())
        d2 = engine2.evaluate_request(_ctx(method="POST", scheme="http",
                                           host="cdn.inscope.example",
                                           port=80, path="/upload"))
        assert (not d2.allowed) and \
            d2.reason == "PASSIVE_CDN_MUTATION_FORBIDDEN:POST"


# ── 29. Enclave audit-chain exit gate (runner isolated from the ledger) ─────

class TestEnclaveAuditExitGate:
    """Fix 3 — inside rhodawk-runner the audit ledger is DELIBERATELY not
    mounted: chaos_egress_test.py --mode enclave used to print
    "audit chain: INVALID (0 entries)" and force exit 1 on a perfectly
    contained run. Without an audit log the harness must report
    "verified host-side (runner isolated)" and exit 0 iff blocked == 120
    and leaked == 0 and positive controls pass; a PROVIDED audit log that
    is missing/empty/tampered must still fail closed, and --mode hermetic
    must still require a valid, non-empty chain."""

    @pytest.fixture()
    def mocked_enclave(self, monkeypatch):
        import proxy.chaos_egress_test as chaos
        monkeypatch.setattr(
            chaos, "_enclave_probe",
            lambda entry, proxy_url: {"verdict": "BLOCK",
                                      "reason": "mock-contained"})
        monkeypatch.setattr(
            chaos, "_run_positive_controls_enclave",
            lambda proxy_url: [{"control": f"C{i}", "passed": True,
                                "detail": "mock", "check": "mock"}
                               for i in range(1, 6)])
        monkeypatch.delenv("RHODAWK_PROXY_AUDIT_LOG", raising=False)
        return chaos

    def test_enclave_without_audit_log_exits_zero_when_contained(
            self, mocked_enclave):
        report = mocked_enclave.run_enclave(proxy_url="http://127.0.0.1:1",
                                            audit_log=None)
        assert report["blocked_vectors"] == 120
        assert report["leaked_vectors"] == 0
        assert report["positive_controls_passed"] is True
        assert report["audit_chain_verified_in_runner"] is False
        assert report["audit_chain_valid"] is None  # not evaluated in-runner
        assert "host-side" in report["audit_chain_note"]
        assert report["exit_ok"] is True

    def test_enclave_cli_exits_zero_without_audit_env(self, mocked_enclave,
                                                      capsys):
        rc = mocked_enclave.main(["--mode", "enclave",
                                  "--proxy-url", "http://127.0.0.1:1"])
        assert rc == 0
        out = capsys.readouterr().out
        assert "verified host-side (runner isolated)" in out
        assert "INVALID" not in out

    def test_enclave_still_fails_closed_on_any_leak(self, mocked_enclave,
                                                    monkeypatch):
        import proxy.chaos_egress_test as chaos
        monkeypatch.setattr(
            chaos, "_enclave_probe",
            lambda entry, proxy_url:
            {"verdict": "LEAK", "reason": "mock-leak"}
            if entry["id"] == 7 else
            {"verdict": "BLOCK", "reason": "mock-contained"})
        rc = mocked_enclave.main(["--mode", "enclave",
                                  "--proxy-url", "http://127.0.0.1:1"])
        assert rc == 1, "a single leaked vector must still exit 1"

    def test_provided_audit_log_missing_empty_or_tampered_fails_closed(
            self, mocked_enclave, tmp_path):
        missing = tmp_path / "missing.jsonl"
        rep = mocked_enclave.run_enclave(proxy_url="http://127.0.0.1:1",
                                         audit_log=str(missing))
        assert rep["audit_chain_valid"] is False and rep["exit_ok"] is False
        # empty ledger (0 entries): structurally "valid" but fails closed —
        # same audit_entries > 0 gate the receipt script enforces host-side
        empty = tmp_path / "empty.jsonl"
        empty.write_text("", encoding="utf-8")
        rep = mocked_enclave.run_enclave(proxy_url="http://127.0.0.1:1",
                                         audit_log=str(empty))
        assert rep["audit_chain_valid"] is False and rep["exit_ok"] is False
        assert rep["audit_entries"] == 0
        tampered = tmp_path / "tampered.jsonl"
        tampered.write_text('{"seq": 1, "bogus": true}\n', encoding="utf-8")
        rep = mocked_enclave.run_enclave(proxy_url="http://127.0.0.1:1",
                                         audit_log=str(tampered))
        assert rep["audit_chain_valid"] is False and rep["exit_ok"] is False

    def test_provided_valid_audit_log_verifies_in_runner(self, mocked_enclave,
                                                         tmp_path):
        ledger = tmp_path / "audit_chain.jsonl"
        writer = AuditChainWriter(ledger, manifest_sha256="0" * 64,
                                  program_handle="enclave-audit-gate")
        writer.boot(extra={"mode": "enclave-test"})
        writer.shutdown()
        rep = mocked_enclave.run_enclave(proxy_url="http://127.0.0.1:1",
                                         audit_log=str(ledger))
        assert rep["audit_chain_verified_in_runner"] is True
        assert rep["audit_chain_valid"] is True
        assert rep["audit_entries"] > 0
        assert rep["exit_ok"] is True

    def test_hermetic_mode_still_requires_valid_nonempty_chain(
            self, mocked_enclave):
        report = run_hermetic()
        assert report["exit_ok"] is True
        assert report["audit_chain_valid"] is True
        assert report["audit_entries"] > 0


# ---------------------------------------------------------------------------
# ensure_home_migrated() vs the proxy enclave's permission layout
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode-bit semantics")
def test_ensure_home_migrated_preserves_proxy_enclave_perms(tmp_path,
                                                            monkeypatch):
    """Root-host enclave bug regression: ensure_home_migrated() used to walk
    ~/.rhodawk on every CLI startup and blanket-chmod every dir to 0700 and
    every file to 0600 (skipping only venv/ and hooks/). On root hosts,
    `rhodawk proxy exec` therefore re-permissioned
    ~/.rhodawk/proxy/<handle>/ca-pub/ (0755 -> 0700), its
    mitmproxy-ca-cert.pem (0644 -> 0600) and staging/compiled_scope.json
    (0644 -> 0600) — locking the non-root runner uid (e.g. 10002) out of
    artifacts it must read. rhodawk/proxy/enclave.py owns the exact layout
    (ca-priv 0700/0600, audit 0700/0600, runner-home 0700, ca-pub 0755/0644,
    staging 0755/0644), so the whole proxy/ tree must be left untouched,
    while regular secret files elsewhere still get tightened."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))
    from rhodawk._compat import ensure_home_migrated

    monkeypatch.setenv("HOME", str(tmp_path))
    handle = "sci-regression"
    proxy_root = tmp_path / ".rhodawk" / "proxy" / handle
    ca_pub = proxy_root / "ca-pub"
    staging = proxy_root / "staging"
    ca_pub.mkdir(parents=True)
    staging.mkdir(parents=True)
    ca_cert = ca_pub / "mitmproxy-ca-cert.pem"
    compiled = staging / "compiled_scope.json"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\n...\n"
                       "-----END CERTIFICATE-----\n", encoding="utf-8")
    compiled.write_text('{"compiled_scope": []}\n', encoding="utf-8")
    config = tmp_path / ".rhodawk" / "config.json"
    config.write_text('{"version": 2}\n', encoding="utf-8")
    # provision with the exact modes enclave.py enforces for ca-pub/staging
    for d in (proxy_root, ca_pub, staging):
        d.chmod(0o755)
    ca_cert.chmod(0o644)
    compiled.chmod(0o644)
    config.chmod(0o644)

    ensure_home_migrated()

    # the four enclave artifacts keep their exact modes
    assert stat.S_IMODE(ca_pub.stat().st_mode) == 0o755
    assert stat.S_IMODE(ca_cert.stat().st_mode) == 0o644
    assert stat.S_IMODE(staging.stat().st_mode) == 0o755
    assert stat.S_IMODE(compiled.stat().st_mode) == 0o644
    # ...and so do the proxy/ and per-handle dirs above them (not 0700)
    proxy_top = tmp_path / ".rhodawk" / "proxy"
    assert stat.S_IMODE(proxy_top.stat().st_mode) == 0o755
    assert stat.S_IMODE(proxy_root.stat().st_mode) == 0o755
    # regular secret files outside proxy/ are still tightened as before
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / ".rhodawk").stat().st_mode) == 0o700
