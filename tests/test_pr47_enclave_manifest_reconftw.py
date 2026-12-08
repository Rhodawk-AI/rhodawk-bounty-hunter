"""PR47 regression tests — enclave runner, manifest authority, reconFTW fusion,
scope-manifest hygiene, host:port scoping, and DOC-DRIFT sync.

Six fix areas, one regression test each (root causes verified on a live
Ubuntu 24.04 dev VPS):

1. Docker enclave runner: Dockerfile.runner ships the native pipeline's
   scanners (it shipped NONE — native `--sandbox --fast` phases silently
   produced empty output) with build-time verification, and `--sandbox`
   keeps every brain.py/LLM call host-side (--scan-only split).
2. reconFTW image + fusion: urless is a uv-installed PYTHON tool in
   /root/.local/bin (the Go-bin mirror never saw it → web.sh died with
   "urless: command not found" → unique_urls: 0); fusion preserves
   first-party origin IPs (a domain-only checker can never match an IP
   literal) and rejects HTML-fragment junk from the URL corpus.
3. rtw_adapter.py: a SHA-256-verified compiled manifest is a FIRST-CLASS
   scope authority for Phases 1.5/5.5 (previously only --scope-domain
   patterns authorized the delegation and manifest-authorized runs were
   refused fail-closed).
4. Scope-manifest discovery hygiene: explicit --scope-manifest /
   --scope-domain never globs $RHODAWK_HOME; auto-discovery still fails
   closed on ambiguity but no longer floods stderr with warnings from
   unrelated manifests.
5. Explicit host:port targets pin Phase 3 nmap to -p <port>.
6. PR46 follow-up: RHODAWK_HTTPX_BIN explicit-pin authority and the
   `-z zen` DOC-DRIFT sync.
"""

import argparse
import io
import contextlib
import json
import os
import re
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE = REPO_ROOT / "rhodawk" / "tools" / "recon_engine.sh"
ENGINE_PY = REPO_ROOT / "rhodawk" / "engine.py"
ADAPTER = REPO_ROOT / "rhodawk" / "tools" / "rtw_adapter.py"
FUSION = REPO_ROOT / "rhodawk" / "tools" / "recon_fusion.py"
INSTALL_TOOLS = REPO_ROOT / "install_tools.sh"
RUNNER_DF = (REPO_ROOT / "docker" / "enclave" / "Dockerfile.runner").read_text(
    encoding="utf-8")
RECONFTW_DF = (REPO_ROOT / "docker" / "enclave" / "Dockerfile.reconftw").read_text(
    encoding="utf-8")
COMPOSE = (REPO_ROOT / "docker" / "enclave" / "docker-compose.yml").read_text(
    encoding="utf-8")
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
ENGINE_SRC = ENGINE_PY.read_text(encoding="utf-8")
ENGINE_SH_SRC = ENGINE.read_text(encoding="utf-8")
ADAPTER_SRC = ADAPTER.read_text(encoding="utf-8")
FUSION_SRC = FUSION.read_text(encoding="utf-8")

SCOPE = ["*.goodscope.example"]
TARGET = "target.goodscope.example"


# ══════════════════════════════════════════════════════════════════════════════
# Fix 6b: `-z` DOC-DRIFT sync (help says zen, README says zen — upstream
# reconftw's getopt defines -z/--zen → zen_menu).
# ══════════════════════════════════════════════════════════════════════════════

class TestFix6bZenDocSync:
    def test_recon_help_mode_z_is_zen(self):
        m = re.search(r'p_recon\.add_argument\("--mode".*?\)\n', ENGINE_SRC,
                      re.S)
        assert m, "recon --mode help text not found"
        block = m.group(0)
        assert "-z zen" in block
        assert "webscan" not in block

    def test_help_and_readem_use_the_same_zen_phrase(self):
        assert "zen — lightweight recon" in ENGINE_SRC, \
            "rhodawk recon --help -z must say 'zen — lightweight recon'"
        assert "zen — lightweight recon" in README, \
            "README -z row must say 'zen — lightweight recon'"
        assert "webscan" not in README, "README must not keep the drift"


# ══════════════════════════════════════════════════════════════════════════════
# Fix 1a: Dockerfile.runner scanner contract.
# ══════════════════════════════════════════════════════════════════════════════

_RUNNER_REQUIRED_BINS = ("subfinder", "httpx", "katana", "gau", "ffuf",
                         "nuclei", "dnsx", "nmap", "jq", "curl")
_RUNNER_GO_BINS = ("subfinder", "httpx", "katana", "nuclei", "dnsx", "ffuf",
                   "gau")


class TestFix1RunnerImageContract:
    def test_builder_stage_compiles_all_go_scanners(self):
        assert re.search(r"^FROM golang:", RUNNER_DF, re.M), \
            "a golang builder stage must compile the PD scanners"
        assert "go install -v" in RUNNER_DF
        for tool in _RUNNER_GO_BINS:
            assert re.search(rf"go install -v [^\n]*{tool}", RUNNER_DF), \
                f"the builder stage must compile {tool}"
        # every Go tool install is version-pinned (reproducible builds)
        for arg in ("SUBFINDER_VERSION", "HTTPX_VERSION", "KATANA_VERSION",
                    "NUCLEI_VERSION", "DNSX_VERSION", "FFUF_VERSION",
                    "GAU_VERSION"):
            assert re.search(rf"ARG {arg}=\S+", RUNNER_DF), \
                f"ARG {arg} must pin the version"

    def test_apt_layer_adds_nmap_and_jq(self):
        m = re.search(
            r"apt-get install -y --no-install-recommends \\\n(.*?)rm -rf",
            RUNNER_DF, re.S)
        assert m, "apt install layer not found"
        apt_pkgs = m.group(1)
        assert "nmap" in apt_pkgs and "jq" in apt_pkgs

    def test_scanners_copied_into_final_image(self):
        for tool in _RUNNER_GO_BINS:
            assert f"COPY --from=scanner-builder /go/bin/{tool} " \
                   f"/usr/local/bin/{tool}" in RUNNER_DF, \
                f"{tool} must be copied into the runner image"

    def test_build_time_verification_fails_closed(self):
        # the file has TWO "for b in ..." loops (builder + final image);
        # at least ONE must check ALL required scanner binaries
        loops = re.findall(r"for b in ([^\n]*?)do", RUNNER_DF)
        assert any(all(b in loop for b in _RUNNER_REQUIRED_BINS)
                   for loop in loops), \
            "the verification loop must check ALL required scanner binaries"
        # a missing binary FAILS THE BUILD (exit 1), never a silent tag
        vseg = RUNNER_DF[RUNNER_DF.index("missing required scanner binaries"):]
        assert "exit 1" in vseg[:400]

    def test_non_root_uid_10002_contract_unchanged(self):
        assert "ARG HUNTER_UID=10002" in RUNNER_DF
        assert "USER hunter" in RUNNER_DF
        assert "entrypoint-runner.sh" in RUNNER_DF

    def test_builder_toolchain_satisfies_pinned_go_directives(self):
        """PR47 follow-up (live build Bug 1): subfinder v2.17.0 requires
        go >= 1.26.0 and httpx v1.13.1 / katana v1.9.0 require go >= 1.27.4
        (verified via proxy.golang.org @v/<ver>.mod). The docker golang
        images default to GOTOOLCHAIN=local, so the builder must ship a
        CURRENT major toolchain AND allow the auto toolchain download —
        golang:1.23 (or any 1.2x below the floor) failed the live build."""
        m = re.search(r"^FROM golang:(\S+) AS scanner-builder", RUNNER_DF, re.M)
        assert m, "scanner-builder stage not found"
        ver = m.group(1).split("-")[0].split(".")   # e.g. ["1", "27"]
        minor = int(ver[1]) if len(ver) > 1 else 0
        assert (int(ver[0]), minor) >= (1, 27), \
            f"builder golang:{m.group(1)} is below the go 1.27.4 directive " \
            "floor of the pinned httpx/katana versions"
        assert "GOTOOLCHAIN=auto" in RUNNER_DF, \
            "the image default GOTOOLCHAIN=local refuses newer module " \
            "directives — auto lets go fetch the required toolchain"
        # the go-directive evidence is documented in the file
        assert "1.27.4" in RUNNER_DF and "1.26.0" in RUNNER_DF

    def test_builder_verifies_produced_binaries(self):
        assert "builder did not produce" in RUNNER_DF, \
            "the builder stage must fail closed when a scanner was not built"

    def test_installed_cli_knows_scan_only_contract(self):
        """PR47 follow-up (live Bug 1 follow-up): the runner image installs
        the CURRENT repo code and must recognize the in-enclave
        --scan-only contract at build time (a stale copy would run the
        full pipeline — brain inside the enclave)."""
        assert "COPY rhodawk /app/build-src/rhodawk" in RUNNER_DF
        assert "rhodawk recon --help" in RUNNER_DF
        assert "--scan-only" in RUNNER_DF
        vseg = RUNNER_DF[RUNNER_DF.index("does not know --scan-only"):]
        assert "exit 1" in vseg[:300], \
            "a stale CLI copy must FAIL the build, not pass silently"

    def test_compose_keeps_pentest_net_internal(self):
        # fail-closed security guardrail: unchanged by this PR
        assert "internal: true" in COMPOSE
        assert "pentest_net" in COMPOSE

    def test_compose_never_forwards_provider_keys(self):
        forbidden = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GROQ_API_KEY",
                     "NVIDIA_API_KEY", "NIM_KEY", "OPENROUTER_API_KEY",
                     "DEEPSEEK_API_KEY", "XAI_API_KEY", "GEMINI_API_KEY",
                     "MISTRAL_API_KEY", "CEREBRAS_API_KEY",
                     "LITELLM_API_KEY", "TOGETHER_API_KEY",
                     "PERPLEXITY_API_KEY", "MOONSHOT_API_KEY")
        leaked = [k for k in forbidden if k in COMPOSE]
        assert not leaked, f"provider keys must NEVER enter the enclave: {leaked}"


# ══════════════════════════════════════════════════════════════════════════════
# Fix 2a: Dockerfile.reconftw urless / python-tool contract.
# ══════════════════════════════════════════════════════════════════════════════

class TestFix2ReconftwImageContract:
    def test_mirror_covers_uv_pipx_bin_dir(self):
        # ROOT CAUSE: urless is a uv tool in /root/.local/bin, not a Go tool
        assert "/root/.local/bin" in RUNNER_DF or "/root/.local/bin" in RECONFTW_DF
        assert "/root/.local/bin" in RECONFTW_DF, \
            "the Go-bin mirror must also mirror the uv/pipx bin dir"

    def test_mirror_copies_symlinks_not_only_files(self):
        """PR47 follow-up (live build Bug 2, failure mode 1): uv tool
        entries in /root/.local/bin are SYMLINKS into their venvs — a
        `find -type f` mirror skipped urless entirely."""
        assert "-type f -o -type l" in RECONFTW_DF, \
            "the mirror must copy symlinks too (uv tool entries are links)"
        assert "cp -aL" in RECONFTW_DF, \
            "mirrored symlinks must be dereferenced onto PATH"
        assert "chmod -R a+rX /root/.local" in RECONFTW_DF, \
            "the venv tree behind the links must be traversable for 10002"

    def test_urless_installed_into_isolated_venv(self):
        """PR47 follow-up (live build Bug 2): urless must be installed into
        a dedicated venv (/opt/urless-venv, a+rX for UID 10002) and
        symlinked onto PATH — the old best-effort `uv tool install || true`
        silently failed (no git in the image) and deferred the real error
        to the Step 7 verification."""
        assert "/opt/urless-venv" in RECONFTW_DF
        assert "xnl-h4ck3r/urless" in RECONFTW_DF, \
            "urless must be fetched from the upstream source repo"
        assert "chmod -R a+rX /opt/urless-venv" in RECONFTW_DF
        assert "ln -sf /opt/urless-venv/bin/urless /usr/local/bin/urless" \
            in RECONFTW_DF
        # the old silent path is GONE — no more `|| true` hiding install
        # failure before the Step 7 verification
        assert '"$UV_BIN" tool install' not in RECONFTW_DF, \
            "the silent best-effort uv tool install path must be removed"
        seg = RECONFTW_DF[RECONFTW_DF.index("/opt/urless-venv"):]
        install_chain = seg[:seg.index("# ── 2c.")]
        assert "|| true;" not in install_chain.split("curl -fsSL", 1)[-1], \
            "the urless install chain must be STRICT (any failure aborts " \
            "the build with the real error, never deferred to Step 7)"

    def test_critical_binary_verification_fails_closed(self):
        m = re.search(
            r"for b in reconftw\.sh subfinder httpx katana urless nuclei "
            r"dnsx anew", RECONFTW_DF)
        assert m, ("the build must verify reconftw.sh subfinder httpx katana "
                   "urless nuclei dnsx anew")
        # anchor at the verification RUN (the 2b comment quotes the old
        # live error message too)
        vseg = RECONFTW_DF[RECONFTW_DF.index(
            "FATAL: reconftw runner image missing critical binaries"):]
        assert "exit 1" in vseg[:400], "a missing critical binary must FAIL the build"


# ══════════════════════════════════════════════════════════════════════════════
# Fix 2b/2c: fusion — first-party origin-IP preservation + HTML-fragment
# rejection.
# ══════════════════════════════════════════════════════════════════════════════

sys.path.insert(0, str(REPO_ROOT / "rhodawk"))


def _scope_checker(patterns):
    from tools.scope_checker import ScopeChecker
    return ScopeChecker(list(patterns))


def _make_manifest(path: Path, handle: str,
                   patterns=("*.goodscope.example",)) -> Path:
    from contracts.scope import CompiledScopeManifest
    manifest = CompiledScopeManifest(
        program_handle=handle, program_name=f"Program {handle}",
        auth_mode="keyless_public", sources=["test"],
        allow_patterns=list(patterns))
    return manifest.save(path)


class TestFix2FusionOriginIpAndHtml:
    def _rtw_tree(self, root: Path) -> Path:
        (root / "subdomains").mkdir(parents=True)
        (root / "hosts").mkdir()
        (root / "webs").mkdir()
        (root / "subdomains" / "subdomains.txt").write_text(
            "app.goodscope.example\n")
        # the in-scope host resolves to a first-party origin IP
        (root / "hosts" / "ips.txt").write_text(
            "app.goodscope.example 1.2.3.4\n")
        # live probe + crawl records living ON the origin IP
        (root / "webs" / "webs.txt").write_text(
            "http://1.2.3.4/ [200] [Welcome] [nginx] [2048]\n")
        (root / "webs" / "url_extract.txt").write_text(
            "http://1.2.3.4:8080/admin\n"
            "http://9.9.9.9/secret\n"          # unrelated third-party IP
            "</div>\n"
            "<body class=\"error\">\n"
            "https://app.goodscope.example/js/app.js\n")
        return root

    def test_origin_ip_records_are_not_quarantined(self, tmp_path):
        from tools.recon_fusion import ingest_reconftw_dir
        tree = self._rtw_tree(tmp_path / "out")
        ingested = ingest_reconftw_dir(tree, _scope_checker(SCOPE),
                                       target=TARGET)
        urls = set(ingested["urls"])
        # first-party origin IP records must survive the domain-only checker
        assert "http://1.2.3.4:8080/admin" in urls
        assert not any("1.2.3.4" in q["value"]
                       for q in ingested["quarantined"]), \
            "first-party origin-IP records must never be quarantined"
        # ... while an UNRELATED IP is still quarantined (fail-closed intact)
        assert any("9.9.9.9" in q["value"] for q in ingested["quarantined"])
        # observability: the allowlist admission is counted
        assert ingested["stats"]["lines_origin_ip_allowlisted"] >= 1

    def test_origin_ip_host_records_survive(self, tmp_path):
        from tools.recon_fusion import ingest_reconftw_dir
        tree = self._rtw_tree(tmp_path / "out")
        ingested = ingest_reconftw_dir(tree, _scope_checker(SCOPE),
                                       target=TARGET)
        hosts = {h["host"] for h in ingested["hosts"]}
        assert "1.2.3.4" in hosts, \
            "the origin-IP web probe (http://1.2.3.4/) must become a host row"

    # ── PR47 follow-up (live-VPS Bug 3): hosts/cdn_providers.txt still
    #    quarantined the target's origin IP (18.215.71.186 on
    #    rest.vulnweb.com) because hosts/ips.txt carried a BARE "ip" line
    #    the pair-only pre-pass skipped. ─────────────────────────────────

    def test_cdn_providers_origin_ip_not_quarantined(self, tmp_path):
        """The exact live failure: bare-IP hosts/ips.txt line +
        hosts/cdn_providers.txt records. The target's own origin IP must
        NOT be quarantined; the out-of-scope IP must be."""
        from tools.recon_fusion import ingest_reconftw_dir
        tree = tmp_path / "out"
        (tree / "hosts").mkdir(parents=True)
        (tree / "hosts" / "ips.txt").write_text("18.215.71.186\n")  # bare
        (tree / "hosts" / "cdn_providers.txt").write_text(
            "18.215.71.186\tcloudflare\n"
            "9.9.9.9\tcloudflare\n")
        ingested = ingest_reconftw_dir(
            tree, _scope_checker(SCOPE), target=TARGET)
        dropped = {q["value"] for q in ingested["quarantined"]}
        assert not any("18.215.71.186" in v for v in dropped), \
            f"the target's own origin IP was quarantined: {dropped}"
        assert any("9.9.9.9" in v for v in dropped), \
            "the out-of-scope IP must still be quarantined (fail-closed)"
        cdn_hosts = {r["host"] for r in ingested["cdn_providers"]}
        assert "18.215.71.186" in cdn_hosts and "9.9.9.9" not in cdn_hosts

    def test_cdn_providers_via_fuse_scope_dropped(self, tmp_path):
        """fuse_reconftw_outputs-level: the origin IP resolved from an
        in-scope host (hosts/resolution.txt evidence) must never reach
        truth['scope_dropped'] from cdn_providers.txt — even when the rtw
        tree has NO ips.txt at all (seeds path)."""
        from tools.recon_fusion import fuse_reconftw_outputs
        tree = tmp_path / "out"
        (tree / "hosts").mkdir(parents=True)
        (tree / "subdomains").mkdir()
        (tree / "hosts" / "cdn_providers.txt").write_text(
            "1.2.3.4\tcloudflare\n"
            "9.9.9.9\tcloudflare\n")
        # engine-written resolution evidence binding the in-scope host to
        # its origin IP (the seed source)
        base = tmp_path / "home" / "recon" / TARGET
        (base / "hosts").mkdir(parents=True)
        (base / "hosts" / "resolution.txt").write_text(
            "app.goodscope.example\t1.2.3.4\t\n")
        truth, _delta = fuse_reconftw_outputs(
            tree, TARGET, scope_checker=_scope_checker(SCOPE),
            home=tmp_path / "home")
        dropped = "\n".join(truth["scope_dropped"])
        assert "1.2.3.4" not in dropped, \
            f"the resolved origin IP leaked into scope_dropped: {dropped}"
        assert "9.9.9.9" in dropped, \
            "the out-of-scope IP must still be quarantined (fail-closed)"

    def test_ips_txt_all_formats_feed_allowlist(self, tmp_path):
        """"host ip" pairs, "host:ip" compact and BARE "ip" lines all count
        as target-derived origin evidence; without any evidence the
        fail-closed default is unchanged (IP quarantined)."""
        from tools.recon_fusion import ingest_reconftw_dir
        for label, ips_txt, seeds, expect_kept in (
                ("pair", "app.goodscope.example 1.2.3.4\n", None, True),
                ("colon", "app.goodscope.example:1.2.3.4\n", None, True),
                ("bare", "1.2.3.4\n", None, True),
                ("seeds-only", "", {"1.2.3.4"}, True),
                ("no-evidence", "", None, False)):
            tree = tmp_path / f"out-{label}"
            (tree / "hosts").mkdir(parents=True)
            if ips_txt:
                (tree / "hosts" / "ips.txt").write_text(ips_txt)
            (tree / "hosts" / "cdn_providers.txt").write_text(
                "1.2.3.4\tcloudflare\n9.9.9.9\tcloudflare\n")
            kwargs = {"origin_ip_seeds": seeds} if seeds else {}
            ingested = ingest_reconftw_dir(tree, _scope_checker(SCOPE),
                                           target=TARGET, **kwargs)
            kept = "1.2.3.4" in {r["host"] for r in ingested["cdn_providers"]}
            assert kept is expect_kept, \
                f"{label}: origin IP kept={kept}, expected {expect_kept}"
            assert any("9.9.9.9" in q["value"]
                       for q in ingested["quarantined"]), label

    def test_html_fragments_rejected_from_corpus(self, tmp_path):
        from tools.recon_fusion import build_truth
        recon_dir = tmp_path / "recon"
        (recon_dir / "urls").mkdir(parents=True)
        (recon_dir / "urls" / "all.txt").write_text(
            "</div>\n"
            "<body class=\"error\">\n"
            "</html>\n"
            "https://app.goodscope.example/a\n"
            "http://1.2.3.4:8080/admin\n")
        truth = build_truth(recon_dir, TARGET)
        got = {r["url"] for r in truth["urls"]}
        assert got == {"https://app.goodscope.example/a",
                       "http://1.2.3.4:8080/admin"}, \
            f"HTML fragments leaked into recon_truth.json: {got}"

    def test_rtw_urls_ingestion_rejects_html_fragments(self, tmp_path):
        from tools.recon_fusion import ingest_reconftw_dir
        tree = self._rtw_tree(tmp_path / "out")
        ingested = ingest_reconftw_dir(tree, _scope_checker(SCOPE),
                                       target=TARGET)
        urls = set(ingested["urls"])
        assert "</div>" not in urls and not any("<" in u for u in urls)
        assert "https://app.goodscope.example/js/app.js" in urls

    def test_engine_filters_html_junk_from_urls_all_txt(self):
        # the shell-side corpus build applies the same rejection
        assert "grep -vE '[<>]'" in ENGINE_SH_SRC
        assert 'grep -vE \'[<>]\' "$_f" >> "$RECON_DIR/urls/all.txt"' in \
            ENGINE_SH_SRC.replace("  ", " ") or \
            "grep -vE '[<>]' \"$_f\"" in ENGINE_SH_SRC

    def test_is_plausible_url_units(self):
        from tools.recon_fusion import is_plausible_url
        assert is_plausible_url("https://a.example.com/x?y=1")
        assert is_plausible_url("http://1.2.3.4:8080/")
        assert is_plausible_url("http://localhost:3000/")
        assert is_plausible_url("https://[fe80::1]:8443/p")
        assert not is_plausible_url("</div>")
        assert not is_plausible_url("<body class='x'>")
        assert not is_plausible_url("http://x.example.com/</body>")
        assert not is_plausible_url("/relative/path")
        assert not is_plausible_url("ftp://x.example.com/")
        assert not is_plausible_url("")
        assert not is_plausible_url("two words")


# ══════════════════════════════════════════════════════════════════════════════
# Fix 4: scope-manifest discovery hygiene.
# ══════════════════════════════════════════════════════════════════════════════

# A pattern that reliably fires the ScopeChecker construction warning
# (path-constrained patterns warn per v2.1.4 Bug #16 semantics).
_UNRELATED_WARNING_PATTERNS = ("https://unrelated.example.com/private",
                               "https://cloudflare.example.com/dashboard")


class TestFix4ScopeDiscoveryHygiene:
    def _home_with_unrelated(self, tmp_path: Path, *, tampered=False):
        """$RHODAWK_HOME with 3 unrelated manifests (2 warning-magnets in
        recon/<handle>/scope/ + 1 mirror in scope/) unrelated to TARGET."""
        home = tmp_path / "rhodawk-home"
        for handle in ("cloudflare", "127.0.0.1_3030", "127.0.0.1_8080"):
            p = _make_manifest(
                home / "recon" / handle / "scope" / "compiled_scope.json",
                handle, patterns=_UNRELATED_WARNING_PATTERNS)
            if tampered:
                p.write_text(p.read_text().replace("unrelated", "unrelatedX"))
        return home

    def test_explicit_manifest_never_globs_or_warns(self, tmp_path, capsys):
        from tools.scope_checker import resolve_scope_manifest
        home = self._home_with_unrelated(tmp_path)
        explicit = _make_manifest(tmp_path / "explicit.json", "acme")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            path, note = resolve_scope_manifest(
                "sub.goodscope.example", explicit_manifest=str(explicit),
                data_home=home)
        assert path == explicit
        # ZERO unrelated-manifest warnings reach stderr
        assert "WARNING: scope checker" not in err.getvalue()

    def test_explicit_patterns_skip_discovery_entirely(self, tmp_path,
                                                       capsys, monkeypatch):
        """PR47 (fix 4): with explicit --scope-domain patterns the engine
        must NOT auto-discover: even a home full of TAMPERED manifests
        (discovery would fail closed on) is neither globbed nor parsed —
        the CLI patterns are themselves the authority."""
        import rhodawk.engine as engine
        home = self._home_with_unrelated(tmp_path, tampered=True)
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.delenv("RHODAWK_SCOPE_MANIFEST", raising=False)
        args = argparse.Namespace(scope_manifest="", no_scope_check=False,
                                  scope_domain=["*.goodscope.example"])
        path, block = engine._resolve_scope_manifest_for(
            args, "sub.goodscope.example")
        assert path == "" and block == ""
        assert "WARNING: scope checker" not in capsys.readouterr().err

    def test_auto_discovery_ambiguity_still_fails_closed_and_quiet(
            self, tmp_path, capsys):
        """2 distinct manifests covering the target → exit-3 error listing
        BOTH paths — and NO warnings from the 3rd (4th) unrelated
        manifests sitting in the same $RHODAWK_HOME."""
        from tools.scope_checker import resolve_scope_manifest, \
            ScopeManifestResolutionError
        home = self._home_with_unrelated(tmp_path)
        _make_manifest(home / "recon" / "acme" / "scope" / "compiled_scope.json",
                       "acme")
        _make_manifest(home / "recon" / "beta" / "scope" / "compiled_scope.json",
                       "beta")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with pytest.raises(ScopeManifestResolutionError) as ei:
                resolve_scope_manifest("sub.goodscope.example",
                                       data_home=home)
        msg = str(ei.value)
        assert "acme" in msg and "beta" in msg, \
            "the ambiguity block must list the conflicting paths"
        assert "WARNING: scope checker" not in err.getvalue(), \
            "unrelated manifests must stay silent during auto-discovery"

    def test_auto_discovery_unique_match_still_works(self, tmp_path, capsys):
        from tools.scope_checker import resolve_scope_manifest
        home = self._home_with_unrelated(tmp_path)
        expected = _make_manifest(
            home / "recon" / "acme" / "scope" / "compiled_scope.json", "acme")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            path, note = resolve_scope_manifest("sub.goodscope.example",
                                                data_home=home)
        assert path == expected
        assert "auto-matched" in note
        assert "WARNING: scope checker" not in err.getvalue()

    def test_engine_sh_skips_auto_resolve_for_explicit_patterns(self):
        # the shell engine mirrors the Python rule
        assert "[ ${#SCOPE_DOMAIN_ARGS[@]} -eq 0 ]" in ENGINE_SH_SRC


# ══════════════════════════════════════════════════════════════════════════════
# Fix 3: the verified compiled manifest is a FIRST-CLASS authority for the
# delegated gap-fill phases (rtw_adapter.py Phases 1.5/5.5).
# ══════════════════════════════════════════════════════════════════════════════

class TestFix3AdapterManifestAuthority:
    def _adapter_env(self, tmp_path, monkeypatch):
        home = tmp_path / "rhodawk-home"
        home.mkdir()
        recon_out = tmp_path / "recon-out"
        recon_out.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                           str(home / "capabilities.json"))
        monkeypatch.setenv("RECON_OUT_DIR", str(recon_out))
        monkeypatch.setenv("RTW_TIMEOUT", "5")
        (home / "capabilities.json").write_text(json.dumps(
            {cap: "RTW_AVAILABLE" for cap in
             ("CAP_ASN_ENUM", "CAP_DNS_PERMUT", "CAP_CDN_ISOLATE")}))
        return home

    def test_tampered_manifest_blocks_fail_closed(self, tmp_path, monkeypatch):
        from tools.rtw_adapter import run_capability, RESULT_SKIPPED
        self._adapter_env(tmp_path, monkeypatch)
        manifest = _make_manifest(tmp_path / "m.json", "acme")
        manifest.write_text(
            manifest.read_text().replace("goodscope", "goodscopE"))
        res = run_capability("CAP_ASN_ENUM", "sub.goodscope.example",
                             recon_dir=tmp_path / "recon-out",
                             scope_manifest=str(manifest))
        assert res["status"] == RESULT_SKIPPED
        assert res["blocked"] is True, \
            "a tampered manifest authority must BLOCK the delegation"
        assert "unusable" in res["reason"] or "SHA" in res["reason"]

    def test_valid_manifest_authorizes_the_delegation(
            self, tmp_path, monkeypatch):
        from tools.rtw_adapter import run_capability
        home = self._adapter_env(tmp_path, monkeypatch)
        manifest = _make_manifest(tmp_path / "m.json", "acme")
        # RTW_HOME unset → the delegation cannot spawn a real reconFTW, but
        # the GATE must pass (no scope block): the result must NOT be
        # blocked-by-authority. The checkout-miss skip proves the gate
        # accepted the manifest.
        monkeypatch.delenv("RTW_HOME", raising=False)
        res = run_capability("CAP_ASN_ENUM", "sub.goodscope.example",
                             recon_dir=tmp_path / "recon-out",
                             scope_manifest=str(manifest))
        assert res["blocked"] is not True, \
            f"a verified manifest must authorize the delegation: {res['reason']}"
        assert "no scope authority" not in res["reason"]

    def test_missing_manifest_blocks_never_falls_back(self, tmp_path,
                                                      monkeypatch):
        from tools.rtw_adapter import run_capability, RESULT_SKIPPED
        self._adapter_env(tmp_path, monkeypatch)
        res = run_capability("CAP_ASN_ENUM", "sub.goodscope.example",
                             recon_dir=tmp_path / "recon-out",
                             scope_manifest=str(tmp_path / "nope.json"))
        assert res["status"] == RESULT_SKIPPED and res["blocked"] is True
        assert "unusable" in res["reason"] or "No such file" in res["reason"]

    def test_engine_sh_forwards_manifest_to_adapter(self):
        assert 'RTW_SCOPE_ARGS+=(--scope-manifest "$SCOPE_MANIFEST")' \
            in ENGINE_SH_SRC
        # and the manifest wins over CLI patterns (single-authority rule)
        m = re.search(r"if \[ \"\$SCOPE_OPT_OUT\" = \"1\" \]; then\s*\\?\n?"
                      r"\s*RTW_SCOPE_ARGS\+=\(--no-scope-check\)\s*\\?\n?"
                      r"elif \[ -n \"\$\{SCOPE_MANIFEST:-\}\" \]; then",
                      ENGINE_SH_SRC)
        assert m, "RTW_SCOPE_ARGS must prefer the manifest over CLI patterns"

    def test_cli_accepts_scope_manifest_flag(self):
        assert '"--scope-manifest"' in ADAPTER_SRC


class _FakeOrchestrator:
    """Captures the in-container command for the brain-host-side tests."""
    last_command = None
    last_extra_env = None
    rc = 0

    def run_sandboxed(self, manifest_path, command, **kwargs):
        _FakeOrchestrator.last_command = list(command)
        _FakeOrchestrator.last_extra_env = kwargs.get("extra_env")
        return _FakeOrchestrator.rc


class TestFix1BrainHostSideSplit:
    """--sandbox (--fast / --engine native) must invoke ONLY scanner
    execution inside the air-gapped container; brain.py + provider keys
    stay strictly host-side."""

    def test_sandbox_command_carries_scan_only(self, tmp_path, monkeypatch):
        import rhodawk.engine as engine
        fake = types.SimpleNamespace(EnclaveOrchestrator=_FakeOrchestrator,
                                     EnclaveError=RuntimeError)
        monkeypatch.setattr(engine, "_import_proxy_module",
                            lambda name: fake)
        monkeypatch.setattr(engine, "_resolve_scope_manifest_for",
                            lambda args, target: (str(tmp_path / "m.json"), ""))
        monkeypatch.setattr(engine, "_effective_engine",
                            lambda args: "native")
        monkeypatch.setattr(engine, "_fail_enclave", lambda exc: None)
        # the host-side analysis must never touch a real provider/dir in a
        # unit test — stub the brain and the data dirs
        monkeypatch.setattr(engine, "RECON", tmp_path / "recon")
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        monkeypatch.setattr(engine, "_get_brain",
                            lambda *a, **k: (_ for _ in ()).throw(
                                AssertionError("no brain in unit test")))
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        args = argparse.Namespace(sandbox=True, quick=False, js_crawl=False,
                                  scope_manifest="", no_scope_check=False,
                                  engine="native", fast=True)
        with pytest.raises(SystemExit) as ei:
            engine._run_pipeline_in_sandbox(args, TARGET, "recon")
        assert ei.value.code == 0
        cmd = _FakeOrchestrator.last_command
        assert "--scan-only" in cmd, \
            "the in-container stage must run scanners only (--scan-only)"
        assert "brain" not in " ".join(cmd).lower()
        assert cmd[:3] == ["rhodawk", "recon", TARGET]

    def test_host_side_analysis_runs_after_synced_scan(self, tmp_path,
                                                       monkeypatch,
                                                       capsys):
        import rhodawk.engine as engine
        fake = types.SimpleNamespace(EnclaveOrchestrator=_FakeOrchestrator,
                                     EnclaveError=RuntimeError)
        monkeypatch.setattr(engine, "_import_proxy_module",
                            lambda name: fake)
        monkeypatch.setattr(engine, "_resolve_scope_manifest_for",
                            lambda args, target: ("", ""))
        monkeypatch.setattr(engine, "_effective_engine",
                            lambda args: "native")
        monkeypatch.setattr(engine, "_fail_enclave", lambda exc: None)
        recon_dir = tmp_path / "recon" / "target.goodscope.example"
        recon_dir.mkdir(parents=True)
        (recon_dir / "recon_truth.json").write_text("{}")
        monkeypatch.setattr(engine, "RECON", tmp_path / "recon")
        monkeypatch.setattr(engine, "FINDINGS", tmp_path / "findings")
        calls: list = []

        class _HostBrain:
            def analyze_recon(self, path):
                calls.append(("recon", path))
                return "host-side analysis output"

            def interpret_scan(self, path):
                calls.append(("hunt", path))
                return "host-side hunt output"

        monkeypatch.setattr(engine, "_get_brain", lambda *a, **k: _HostBrain())
        monkeypatch.setattr(engine, "_configure_brain_telemetry",
                            lambda *a, **k: None)
        args = argparse.Namespace(sandbox=True, quick=False, js_crawl=False,
                                  scope_manifest="", no_scope_check=False,
                                  engine="native", fast=True)
        with pytest.raises(SystemExit) as ei:
            engine._run_pipeline_in_sandbox(args, TARGET, "recon")
        assert ei.value.code == 0
        assert calls and calls[0][0] == "recon", \
            "the brain analysis must run HOST-side against the synced dir"
        assert "host-side" in capsys.readouterr().out

    def test_recon_and_hunt_scan_only_gates_present(self):
        # cmd_recon: the scan-only gate sits BEFORE the brain call
        g1 = ENGINE_SRC.index('getattr(args, "scan_only", False)')
        brain1 = ENGINE_SRC.index('info("Running AI surface analysis...")')
        assert g1 < brain1
        # cmd_hunt: same contract before Phase 3 AI analysis
        g2 = ENGINE_SRC.index('getattr(args, "scan_only", False)', g1 + 1)
        brain2 = ENGINE_SRC.index('info("Phase 3: AI analysis...")')
        assert g2 < brain2


# ══════════════════════════════════════════════════════════════════════════════
# Fix 5: explicit host:port targets pin Phase 3 nmap to -p <port>.
# Engine-level, with an nmap ARGV recorder stub (hermetic: no real nmap).
# ══════════════════════════════════════════════════════════════════════════════

_STUB_RECONFTW = r"""#!/bin/bash
if [[ "${1:-}" == "--source-only" ]]; then
    sub_asn() { :; }; sub_permut() { :; }; cdnprovider() { :; }
    jschecks() { :; }; virtualhosts() { :; }; tls_ip_pivots() { :; }
    favirecon_tech() { :; }
    return 0 2>/dev/null || exit 0
fi
exit 0
"""

_HTTPX_STUB = r"""#!/bin/bash
if [[ "$1" == "-version" ]]; then echo "httpx 1.3.5 projectdiscovery"; exit 0; fi
out=""; list=""
while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2";; -l) list="$2";; esac; shift; done
[[ -n "$out" && -n "$list" ]] || exit 0
while IFS= read -r h; do
  [[ -z "$h" ]] && continue
  echo "$h [200] [Welcome] [nginx] [2048]"
done < "$list" > "$out"
exit 0
"""

_NMAP_STUB = r"""#!/bin/bash
og=""
# record the argv BEFORE parsing (the parse loop shifts everything away)
printf '%s\n' "$@" >> "${NMAP_ARGV_RECORD:?NMAP_ARGV_RECORD must be set}"
while [[ $# -gt 0 ]]; do case "$1" in -oG) og="$2";; -iL) list="$2";; esac; shift; done
if [[ -n "$og" ]]; then
    printf 'Host: 127.0.0.1 ()\tPorts: 8080/open/tcp//http///\n' > "$og"
fi
exit 0
"""


class TestFix5ExplicitPortPinsNmap:
    @pytest.fixture
    def engine_env(self, tmp_path, monkeypatch):
        stub_bin = tmp_path / "stub-bin"
        stub_bin.mkdir()
        rtw_repo = tmp_path / "rtw"
        rtw_repo.mkdir()
        rtw_script = rtw_repo / "reconftw.sh"
        rtw_script.write_text(_STUB_RECONFTW)
        rtw_script.chmod(0o755)
        (stub_bin / "curl").write_text("#!/bin/bash\nexit 7\n")
        for tool in ("subfinder", "amass", "httpx", "nmap", "dig", "katana",
                     "gau", "ffuf", "nuclei", "naabu", "dnsx", "waybackurls",
                     "anew"):
            (stub_bin / tool).write_text("#!/bin/bash\nexit 0\n")
        (stub_bin / "httpx").write_text(_HTTPX_STUB)
        (stub_bin / "nmap").write_text(_NMAP_STUB)
        for p in stub_bin.iterdir():
            p.chmod(0o755)
        record = tmp_path / "nmap_argv.txt"
        home = tmp_path / "rhodawk-home"
        home.mkdir()
        recon_out = tmp_path / "recon-out"
        recon_out.mkdir()
        monkeypatch.setenv("RHODAWK_NO_BIN_PATH", "1")
        monkeypatch.setenv("RHODAWK_HTTPX_BIN", str(stub_bin / "httpx"))
        monkeypatch.setenv("PATH", f"{stub_bin}:{os.environ.get('PATH', '')}")
        monkeypatch.setenv("NMAP_ARGV_RECORD", str(record))
        monkeypatch.setenv("RTW_HOME", str(rtw_repo))
        monkeypatch.setenv("RTW_STUB_MARKER", str(tmp_path / "marker"))
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("RHODAWK_CAPABILITIES_FILE",
                           str(home / "capabilities.json"))
        (home / "capabilities.json").write_text(json.dumps(
            {cap: "RTW_AVAILABLE" for cap in
             ("CAP_ASN_ENUM", "CAP_DNS_PERMUT", "CAP_CDN_ISOLATE",
              "CAP_JS_SOURCEMAPS", "CAP_VHOSTS", "CAP_TLS_PIVOTS",
              "CAP_FAVICON")}))
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("RECON_OUT_DIR", str(recon_out))
        return {"record": record, "recon_out": recon_out}

    def _run_engine(self, target):
        env = os.environ.copy()
        env["RHODAWK_SKIP_DEPS"] = "1"
        return subprocess.run(
            ["bash", str(ENGINE), target], cwd=str(REPO_ROOT), env=env,
            capture_output=True, text=True, timeout=300)

    def test_host_port_target_scans_only_that_port(self, engine_env):
        proc = self._run_engine("127.0.0.1:8080")
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-3000:]
        argv = engine_env["record"].read_text().splitlines()
        assert argv, "nmap never ran"
        assert "-p" in argv and "8080" in argv, \
            f"host:port target must pass -p 8080, got: {argv}"
        assert "--top-ports" not in argv, \
            "an explicit-port target must NOT sweep the top-1000 ports"
        assert "explicit target port pinned" in out

    def test_bare_host_keeps_top_ports_scan(self, engine_env):
        proc = self._run_engine("127.0.0.1")
        out = proc.stdout + proc.stderr
        assert proc.returncode == 0, out[-3000:]
        argv = engine_env["record"].read_text().splitlines()
        assert argv, "nmap never ran"
        assert "--top-ports" in argv and "1000" in argv
        assert "-p" not in argv, \
            "a bare host target must keep the unchanged top-1000 scan"


# ══════════════════════════════════════════════════════════════════════════════
# Fix 6a: the engine's runtime resolver shares the explicit-pin contract.
# ══════════════════════════════════════════════════════════════════════════════

class TestFix6aEngineResolverPin:
    def test_engine_sh_pin_is_authoritative(self):
        m = re.search(
            r"_resolve_pd_httpx\(\) \{(.*?)\n\}", ENGINE_SH_SRC, re.S)
        assert m, "_resolve_pd_httpx not found"
        body = m.group(1)
        pin = body.index("RHODAWK_HTTPX_BIN")
        loop = body.index("for cand in")
        assert pin < loop, "the explicit pin must be validated FIRST"
        assert 'echo "httpx"' in body, \
            "a rejected pin must fail closed (identity re-check catches it)"

    def test_engine_sh_has_shared_identity_helper(self):
        assert "_pd_httpx_bin_is_pd()" in ENGINE_SH_SRC

    def test_scripts_pass_bash_syntax_check(self):
        for script in (ENGINE, INSTALL_TOOLS):
            proc = subprocess.run(["bash", "-n", str(script)],
                                  capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr


# ══════════════════════════════════════════════════════════════════════════════
# Live CLI Bug 4 (post-Docker-verification): recon_fusion.py fuse rejects
# --scope-manifest — recon_engine.sh forwards RTW_SCOPE_ARGS to Canonical
# Fusion as `fuse --recon-dir ... --target ... --scope-manifest <path>
# --scope-domain ... --scope-exclude ...`, the fuse subparser lacked the
# flag, so fusion died with "unrecognized arguments" (exit 2) and
# recon_truth.json was never regenerated (raw artifacts remained fallback).
# ══════════════════════════════════════════════════════════════════════════════


def _compiled_manifest(path: Path, handle: str = "acme") -> Path:
    from contracts.scope import CompiledScopeManifest
    manifest = CompiledScopeManifest(
        program_handle=handle, program_name=f"Program {handle}",
        auth_mode="keyless_public", sources=["test"],
        allow_patterns=["rest.vulnweb.com", "*.vulnweb.com"])
    return manifest.save(path)


def _fusion_cli(*argv, home: Path) -> subprocess.CompletedProcess:
    """Invoke the fusion CLI exactly like recon_engine.sh does (file entry
    via -m; RHODAWK_HOME isolated; PYTHONPATH=rhodawk for the lazy
    tools.* imports)."""
    env = {**os.environ,
           "RHODAWK_HOME": str(home),
           "PYTHONPATH": str(REPO_ROOT / "rhodawk")}
    return subprocess.run(
        [sys.executable, "-m", "rhodawk.tools.recon_fusion", *argv],
        capture_output=True, text=True, env=env, cwd=str(REPO_ROOT))


class TestFix4FusionCliScopeManifest:
    def test_fuse_engine_arg_order_exits_zero(self, tmp_path):
        """The exact recon_engine.sh RTW_SCOPE_ARGS order:
        fuse --recon-dir ... --target ... --scope-manifest <path>
        --scope-domain ... --scope-exclude ...  →  exit 0 with a valid,
        freshly regenerated recon_truth.json recording the manifest
        authority + merged patterns."""
        mpath = _compiled_manifest(tmp_path / "compiled_scope.json")
        recon = tmp_path / "recon"
        (recon / "live").mkdir(parents=True)
        (recon / "live" / "urls.txt").write_text(
            "http://rest.vulnweb.com/ [200] [Welcome] [nginx] [1024]\n")
        proc = _fusion_cli(
            "fuse", "--recon-dir", str(recon), "--target", TARGET,
            "--scope-manifest", str(mpath),
            "--scope-domain", "rest.vulnweb.com",
            "--scope-exclude", "excluded.vulnweb.com",
            home=tmp_path / "home")
        assert proc.returncode == 0, proc.stderr
        truth = json.loads((recon / "recon_truth.json").read_text())
        assert truth["schema_version"] and truth["target"] == TARGET
        assert truth["counts"]["live_hosts"] >= 1
        assert truth["scope_enforced"] is True
        # the manifest authority is recorded for the audit trail
        assert truth["scope_manifest"]["path"] == str(mpath)
        assert truth["scope_manifest"]["program_handle"] == "acme"
        assert truth["scope_manifest"].get("sha256")
        # manifest patterns merged (order-preserving, deduped) with CLI flags
        assert truth["scope_patterns"]["domains"] == \
            ["*.vulnweb.com", "rest.vulnweb.com"]
        assert truth["scope_patterns"]["excluded"] == ["excluded.vulnweb.com"]

    def test_fuse_tampered_manifest_fails_closed(self, tmp_path):
        """A SHA-256-tampered manifest must abort fusion (exit 2, no truth
        regenerated) — never fall back to the CLI flags alone."""
        mpath = _compiled_manifest(tmp_path / "compiled_scope.json")
        tampered = json.loads(mpath.read_text())
        tampered["allow_patterns"] = ["*.evil.example"]
        bad = tmp_path / "tampered.json"
        bad.write_text(json.dumps(tampered))
        recon = tmp_path / "recon"
        recon.mkdir()
        proc = _fusion_cli(
            "fuse", "--recon-dir", str(recon), "--target", TARGET,
            "--scope-manifest", str(bad),
            home=tmp_path / "home")
        assert proc.returncode == 2, proc.stdout
        assert "fail-closed" in proc.stderr
        assert not (recon / "recon_truth.json").exists(), \
            "a tampered authority must never produce a truth document"

    def test_fuse_subparser_matches_engine_scope_flags(self, tmp_path):
        """Flag-parity guard: every scope flag recon_engine.sh can append to
        the fuse invocation (RTW_SCOPE_ARGS) is accepted by the subparser."""
        proc = _fusion_cli("fuse", "--help", home=tmp_path)
        assert proc.returncode == 0
        for flag in ("--scope-manifest", "--scope-domain",
                     "--scope-exclude", "--no-scope-check"):
            assert flag in proc.stdout, \
                f"recon_engine.sh forwards {flag} — the fuse subparser " \
                "must accept it"

    def test_fuse_rtw_scope_manifest_origin_ip_preserved(self, tmp_path):
        """fuse-rtw flag parity + origin-IP preservation consistency: the
        manifest-verified checker drives the origin-IP allowlist, so the
        in-scope target's RESOLVED origin IP in hosts/cdn_providers.txt is
        NOT quarantined while the out-of-scope IP IS. The resolution
        evidence (hosts/resolution.txt in the RHODAWK_HOME recon dir — the
        engine's own Phase 2.5 artifact) is the seed source, exactly like
        the live rest.vulnweb.com run."""
        mpath = _compiled_manifest(tmp_path / "compiled_scope.json")
        tree = tmp_path / "out"
        (tree / "hosts").mkdir(parents=True)
        (tree / "hosts" / "cdn_providers.txt").write_text(
            "18.215.71.186\tcloudflare\n9.9.9.9\tcloudflare\n")
        # engine-written resolution evidence binding the in-scope host to
        # its origin IP (seed source for the origin-IP allowlist)
        live_target = "rest.vulnweb.com"
        base = tmp_path / "home" / "recon" / live_target
        (base / "hosts").mkdir(parents=True)
        (base / "hosts" / "resolution.txt").write_text(
            "rest.vulnweb.com\t18.215.71.186\t\n")
        proc = _fusion_cli(
            "fuse-rtw", "--rtw-out-dir", str(tree), "--target", live_target,
            "--scope-manifest", str(mpath),
            "--scope-domain", "rest.vulnweb.com",
            home=tmp_path / "home")
        assert proc.returncode == 0, proc.stderr
        truth = json.loads((base / "recon_truth.json").read_text())
        dropped = "\n".join(truth["scope_dropped"])
        assert "18.215.71.186" not in dropped, \
            "the manifest-authorized origin IP was quarantined"
        assert "9.9.9.9" in dropped, \
            "the out-of-scope IP must still be quarantined (fail-closed)"
