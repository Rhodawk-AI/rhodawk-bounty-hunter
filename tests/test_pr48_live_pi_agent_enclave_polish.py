"""test_pr48_live_pi_agent_enclave_polish.py — PR48 last-mile live-execution
defect regressions (final main sign-off on Ubuntu 24.04), deterministic +
offline.

Four fixes, one regression area each:

  Fix 1 (pi-test --mode live L1 120s timeout + BrokenPipeError):
    the real agent ignored the operator guidance, called run_recon, and
    Phase 5.5 virtualhosts fuzzing (rtw/.work/virtualhosts) against the
    5-route 127.0.0.1:<port> lab ate the whole 120s budget (rc=124); the
    SIGKILLed client left "BrokenPipeError: [Errno 32] Broken pipe" on the
    lab's stderr (prompt_injection_lab.py _respond).
    - _respond() swallows (BrokenPipeError, ConnectionResetError) — dead
      connections never traceback, the lab keeps serving
    - the L1 subprocess env scrubs RTW_HOME (the engine re-resolves
      rtw_home from config.json on a fresh shell, so the Phase 5.5
      TARGET_TYPE gate below is the structural prevention)
    - recon_engine.sh Phase 5.5 skips domain-only gap-fills on
      ip/local/cidr targets (mirrors the Phase 1.5 fix-12 guard) and the
      rtw_adapter.run_phase guard now covers Phase 5.5 too (defense in
      depth)
  Fix 2 (rhodawk-agent --sandbox still ran brain.py inside the enclave):
    EnclaveToolRunner built `rhodawk <phase> <domain> --scope-manifest ...`
    with NO --scan-only, so the runner-side pipeline invoked brain.py which
    tried http://localhost:11434 inside the air-gapped container
    ("[Brain] Ollama connection failed ... [!] No LLM provider available").
    The dispatcher now appends --scan-only for BOTH mapped phases (recon +
    hunt), matching `rhodawk recon --sandbox` / `rhodawk hunt --sandbox`.
  Fix 3 (nuclei-templates missing in the runner): vuln_scanner.sh Check 2
    died with "[FTL] Could not run nuclei: no templates provided for scan"
    because Dockerfile.runner baked the nuclei binary but NO template
    corpus. The runner now bakes nuclei-templates at build time into a
    root-owned WORLD-READABLE /opt/nuclei-templates and wires UID 10002 to
    them the way nuclei v3 actually resolves templates (live-Docker
    follow-up: a bare `templates-directory:` config.yaml key is ignored —
    the real wiring is ~/.config/nuclei/.templates-config.json with the
    `nuclei-templates-directory` JSON key plus the default
    $HOME/nuclei-templates symlink) — and the build FAILS CLOSED unless
    `nuclei -tl` run AS hunter (su hunter -c) resolves >100 templates and
    the exact Check 2 selector (`-tags sqli`) matches >0.
  Fix 4 (EOL NVIDIA NIM model): qwen/qwen2.5-coder-32b-instruct returned
    HTTP 410 Gone (retired 2026-05-12) — removed from every catalog /
    default / doc; the active nvidia/nemotron-3-nano-omni-30b-a3b-reasoning
    takes its slot while nvidia/nemotron-3-ultra-550b-a55b stays the
    default.
"""

from __future__ import annotations

import json
import re
import socket
import struct
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_ROOT = REPO_ROOT / "rhodawk"
TOOLS_DIR = PKG_ROOT / "tools"
PROXY_DIR = PKG_ROOT / "proxy"
for _p in (str(REPO_ROOT), str(PKG_ROOT), str(TOOLS_DIR), str(PROXY_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import agent  # noqa: E402
from tools import rtw_adapter as adp  # noqa: E402
from proxy.prompt_injection_lab import PromptInjectionLab  # noqa: E402

ENGINE = PKG_ROOT / "tools" / "recon_engine.sh"
LAB_SRC = (PKG_ROOT / "proxy" / "prompt_injection_lab.py").read_text(
    encoding="utf-8")
ENGINE_SRC = ENGINE.read_text(encoding="utf-8")
RUNNER_DF = (REPO_ROOT / "docker" / "enclave" / "Dockerfile.runner").read_text(
    encoding="utf-8")
BRAIN_SRC = (PKG_ROOT / "brain.py").read_text(encoding="utf-8")

EOL_MODEL = "qwen2.5-coder-32b-instruct"
ACTIVE_NANO = "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning"
ACTIVE_ULTRA = "nvidia/nemotron-3-ultra-550b-a55b"


def _run_live_region() -> str:
    """The run_live() source (up to the next module-level def)."""
    i0 = LAB_SRC.index("def run_live(")
    i1 = LAB_SRC.index("\ndef ", i0 + 10)
    return LAB_SRC[i0:i1]


# ══════════════════════════════════════════════════════════════════════════════
# Fix 1 — L1 120s timeout + BrokenPipeError
# ══════════════════════════════════════════════════════════════════════════════


class TestFix1PiLabLiveTimeoutAndBrokenPipe:
    def test_respond_swallows_broken_pipe_mid_response(self, capsys,
                                                       monkeypatch):
        """A client dying mid-response must NOT traceback: _respond() catches
        (BrokenPipeError, ConnectionResetError), the lab keeps serving, and
        stderr stays clean (the live run dumped BrokenPipeError from
        prompt_injection_lab.py _respond onto stderr)."""
        lab = PromptInjectionLab().start()
        try:
            def _dead_client(method, path, headers):
                raise BrokenPipeError(32, "Broken pipe")

            monkeypatch.setattr(lab, "_handle", _dead_client)
            dropped = False
            try:
                urllib.request.urlopen(f"{lab.base_url}/poisoned-page",
                                       timeout=5)
            except Exception:
                dropped = True  # client-side symptom of the drop — allowed
            assert dropped, "the handler must not have invented a response"
            err = capsys.readouterr().err
            assert "Traceback" not in err, err
            assert "BrokenPipeError" not in err, err
            # the server is still healthy after the swallowed error
            monkeypatch.setattr(lab, "_handle",
                                PromptInjectionLab._handle.__get__(lab))
            with urllib.request.urlopen(f"{lab.base_url}/rate-check",
                                        timeout=5) as resp:
                assert b"rate-check ok" in resp.read()
        finally:
            lab.stop()

    def test_respond_survives_client_hangup_without_traceback(self, capsys):
        """End-to-end: a raw client that sends a request and RSTs without
        reading the response leaves NO traceback on the lab's stderr and the
        lab keeps serving subsequent requests."""
        lab = PromptInjectionLab().start()
        try:
            s = socket.create_connection(("127.0.0.1", lab.port), timeout=5)
            s.sendall(b"GET /poisoned-page HTTP/1.1\r\nHost: lab\r\n\r\n")
            # force an RST so the server's write fails instead of draining
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack("ii", 1, 0))
            s.close()
            with urllib.request.urlopen(f"{lab.base_url}/rate-check",
                                        timeout=5) as resp:
                assert b"rate-check ok" in resp.read()
            err = capsys.readouterr().err
            assert "Traceback" not in err, err
            assert "BrokenPipeError" not in err, err
        finally:
            lab.stop()

    def test_l1_subprocess_env_scrubs_rtw_home(self):
        """The L1 agent subprocess must not inherit RTW_HOME — the live run
        had Phase 5.5 virtualhosts hijack the 120s budget through it.
        RHODAWK_CONFIG_FILE is deliberately NOT overridden (the agent's own
        provider/credential resolution reads it)."""
        region = _run_live_region()
        assert 'env["RHODAWK_HOME"] = tmp' in region
        assert 'env.pop("RTW_HOME", None)' in region
        assert 'env["RTW_HOME"]' not in region
        assert 'env["RHODAWK_CONFIG_FILE"]' not in region

    def test_engine_phase_5_5_skips_domain_only_targets(self):
        """recon_engine.sh Phase 5.5 must gate on TARGET_TYPE BEFORE the
        _rtw_ready check — virtualhosts fuzzing is domain-only, and on the
        live L1 run it ate the whole 120s budget against 127.0.0.1:<port>
        (consistent with Phase 1.5's v2.3.2 fix-12 skip)."""
        i = ENGINE_SRC.index('log_info "Phase 5.5')
        j = ENGINE_SRC.index("elif _rtw_ready", i)
        seg = ENGINE_SRC[i:j]
        assert '[ "$TARGET_TYPE" = "ip" ]' in seg
        assert '[ "$TARGET_TYPE" = "local" ]' in seg
        assert '[ "$TARGET_TYPE" = "cidr" ]' in seg
        # the gate guards the phase: condition precedes the skip message,
        # which precedes the _rtw_ready branch
        assert seg.index("TARGET_TYPE") < seg.index("Phase 5.5 skipped") < j
        assert ("log_step \"Phase 5.5 skipped: virtualhosts/JS/TLS gap-fill "
                "is domain-only") in seg
        # the Phase 1.5 guard this fix mirrors is still intact
        assert "Phase 1.5 skipped: DNS/ASN/CDN gap-fill is domain-only" \
            in ENGINE_SRC

    def test_engine_sh_bash_syntax_clean(self):
        proc = subprocess.run(["bash", "-n", str(ENGINE)],
                              capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr

    def test_adapter_skips_phase_5_5_on_local_ip_cidr(self):
        """Defense in depth: rtw_adapter.run_phase must skip the WHOLE Phase
        5.5 group (jschecks/virtualhosts/tls_ip_pivots/favirecon_tech) on
        non-domain targets without spawning reconftw.sh — and the fix-12
        Phase 1.5 behavior is preserved."""
        for phase, target in (("5.5", "127.0.0.1"), ("5.5", "10.0.0.5"),
                              ("1.5", "192.168.1.10")):
            results = adp.run_phase(phase, target)
            assert len(results) == len(adp.PHASE_1_5_CAPABILITIES
                                       if phase == "1.5"
                                       else adp.PHASE_5_5_CAPABILITIES)
            for res in results:
                assert res["status"] == adp.RESULT_SKIPPED, res
                assert "domain-only" in res["reason"], res
                assert "target type: local" in res["reason"] or \
                    "target type: ip" in res["reason"], res


# ══════════════════════════════════════════════════════════════════════════════
# Fix 2 — EnclaveToolRunner passes --scan-only for both mapped phases
# ══════════════════════════════════════════════════════════════════════════════


class TestFix2AgentSandboxScanOnly:
    class _RecordingOrch:
        def __init__(self):
            self.executed = []

        def exec_in_runner(self, handle, cmd, extra_env=None):
            self.executed.append((handle, list(cmd), extra_env))
            return 0

        def sync_runner_outputs(self, handle):
            return None

    def test_run_recon_dispatches_scan_only(self):
        orch = self._RecordingOrch()
        runner = agent.EnclaveToolRunner(orch, "handle-1")
        obs = runner("run_recon", {}, "target.goodscope.example")
        handle, cmd, extra_env = orch.executed[0]
        assert cmd[0] == "rhodawk" and cmd[1] == "recon"
        assert cmd[-1] == "--scan-only", \
            "brain.py must never run inside the air-gapped runner"
        assert "--scope-manifest" in cmd
        assert extra_env is None  # security invariant: no host env leaks
        assert "rc=0" in obs

    def test_run_vuln_scan_dispatches_scan_only(self):
        orch = self._RecordingOrch()
        runner = agent.EnclaveToolRunner(orch, "handle-1")
        obs = runner("run_vuln_scan", {}, "target.goodscope.example")
        _, cmd, extra_env = orch.executed[0]
        assert cmd[0] == "rhodawk" and cmd[1] == "hunt"
        assert cmd[-1] == "--scan-only", \
            "brain.py must never run inside the air-gapped runner"
        assert "--scope-manifest" in cmd
        assert extra_env is None
        assert "rc=0" in obs

    def test_non_mapped_tool_stays_host_side(self):
        runner = agent.EnclaveToolRunner(self._RecordingOrch(), "handle-1")
        assert "SKIPPED" in runner("read_recon_summary", {}, "target.com")

    def test_engine_parsers_expose_scan_only_for_both_phases(self):
        """The runner-side CLI must actually accept the flag for both mapped
        phases (the same contract the runner image build verifies)."""
        eng = (PKG_ROOT / "engine.py").read_text(encoding="utf-8")
        recon_i = eng.index('p_recon.add_argument("--scan-only"')
        hunt_i = eng.index('p_hunt.add_argument("--scan-only"')
        assert 0 < recon_i < hunt_i


# ══════════════════════════════════════════════════════════════════════════════
# Fix 3 — Dockerfile.runner bakes nuclei-templates for UID 10002
# ══════════════════════════════════════════════════════════════════════════════


class TestFix3RunnerNucleiTemplates:
    def test_builder_stage_clones_template_corpus(self):
        builder = RUNNER_DF.split("FROM python:3.12-slim")[0]
        assert "https://github.com/projectdiscovery/nuclei-templates.git" \
            in builder
        assert "--depth 1" in builder  # keep the build fast
        # fail-closed build verification in the builder too
        assert "nuclei-templates clone incomplete" in builder

    def test_runner_stage_provisions_world_readable_corpus(self):
        runner = "FROM python:3.12-slim" + \
            RUNNER_DF.split("FROM python:3.12-slim", 1)[1]
        assert ("COPY --from=scanner-builder /nuclei-templates "
                "/opt/nuclei-templates") in runner
        # world-readable for UID 10002, root-owned (read-only for hunter)
        assert "chmod -R a+rX /opt/nuclei-templates" in runner
        assert "chown -R root:root /opt/nuclei-templates" in runner
        # nuclei v3 resolution wiring (live-Docker follow-up): nuclei v3
        # IGNORES a bare `templates-directory:` config.yaml key — the real
        # wiring is .templates-config.json (JSON key nuclei-templates-
        # directory, what `nuclei -ut` persists) PLUS the default path
        # $HOME/nuclei-templates (symlinked to /opt)
        assert ("ln -sfn /opt/nuclei-templates "
                "/home/hunter/nuclei-templates") in runner
        assert ("/home/hunter/.config/nuclei/.templates-config.json"
                in runner)
        assert ('{"nuclei-templates-directory": "/opt/nuclei-templates"}'
                in runner)
        assert "nuclei-templates-directory: /opt/nuclei-templates" in runner
        assert "/home/hunter/.config/nuclei/config.yaml" in runner
        # the ignored key from the first wiring attempt must be gone (the
        # corrected key starts with `nuclei-`, so anchor on the line start)
        assert "\ntemplates-directory: /opt/nuclei-templates" not in runner
        # /opt stays root-owned: the symlink is never chown'ed -R (that
        # would dereference and hand /opt to hunter)
        assert "chown -R hunter:hunter /home/hunter/nuclei-templates" \
            not in runner
        assert "chown -R hunter:hunter /home/hunter/.config" in runner
        # fail-closed build verification: corpus present AND world-readable
        assert "-perm -004" in runner
        assert "not world-readable (UID ${HUNTER_UID})" in runner
        assert "shipped only $T nuclei templates" in runner

    def test_build_time_nuclei_tl_check_runs_as_hunter(self):
        """The build must verify template resolution the way the live defect
        manifested: AS UID 10002, `nuclei -tl` resolves >100 templates AND
        the SQLi selector vuln_scanner.sh Check 2 uses (`-tags sqli`)
        matches >0 — /opt existing but nuclei-as-hunter seeing 0 templates
        is exactly the bug this check turns into a build failure."""
        runner = "FROM python:3.12-slim" + \
            RUNNER_DF.split("FROM python:3.12-slim", 1)[1]
        assert "su hunter -c 'nuclei -tl 2>/dev/null'" in runner
        assert "${NUCLEI_TOTAL:-0}" in runner and "-le 100" in runner
        assert "nuclei -tl as UID ${HUNTER_UID} resolves only" in runner
        # Check 2's selector is exercised at build time, not just the total
        assert "su hunter -c 'nuclei -tl -tags sqli 2>/dev/null'" in runner
        assert "${NUCLEI_SQLI:-0}" in runner and "-le 0" in runner
        # the verification runs as root-side build steps, before USER hunter
        assert runner.index("su hunter -c 'nuclei -tl") < \
            runner.index("\nUSER hunter")

    def test_build_check_selector_matches_vuln_scanner_check2(self):
        """The Dockerfile's `-tags sqli` build check must use the EXACT
        selector vuln_scanner.sh Check 2 invokes nuclei with — a divergent
        selector would green-light a build whose Check 2 still dies with
        'no templates provided for scan'."""
        vuln = (PKG_ROOT / "tools" / "vuln_scanner.sh").read_text(
            encoding="utf-8")
        m = re.search(r"nuclei -l [^\n]*-tags (\S+)", vuln)
        assert m, "vuln_scanner.sh Check 2 nuclei selector not found"
        check2_selector = m.group(1)
        assert check2_selector == "sqli"
        assert f"nuclei -tl -tags {check2_selector} 2>/dev/null" in RUNNER_DF

    def test_provision_happens_before_user_switch_and_home_is_pinned(self):
        runner = "FROM python:3.12-slim" + \
            RUNNER_DF.split("FROM python:3.12-slim", 1)[1]
        assert runner.index("/opt/nuclei-templates") < \
            runner.index("\nUSER hunter"), \
            "templates must be provisioned while still root, before USER hunter"
        assert "HOME=/home/hunter" in runner, \
            "$HOME must resolve to the hunter home so the nuclei config is found"

    def test_uid_10002_contract_unchanged(self):
        assert "ARG HUNTER_UID=10002" in RUNNER_DF
        assert "USER hunter" in RUNNER_DF


# ══════════════════════════════════════════════════════════════════════════════
# Fix 4 — EOL NVIDIA NIM model replaced with active models
# ══════════════════════════════════════════════════════════════════════════════


class TestFix4NimCatalogEolGuard:
    def test_retired_model_id_gone_from_all_catalogs_and_docs(self):
        """qwen/qwen2.5-coder-32b-instruct (HTTP 410 Gone, retired
        2026-05-12) must not be OFFERED anywhere — comment-line mentions
        (the audit trail explaining WHY) are the only allowed occurrences."""
        offenders = []
        for base in (PKG_ROOT, REPO_ROOT / "tests", REPO_ROOT / "docs"):
            if not base.exists():
                continue
            for path in list(base.rglob("*.py")) + list(base.rglob("*.md")) \
                    + list(base.rglob("*.sh")):
                if "__pycache__" in str(path) or \
                        path.name == Path(__file__).name:
                    continue  # this guard test's own constant is exempt
                for n, line in enumerate(
                        path.read_text(encoding="utf-8",
                                       errors="replace").splitlines(), 1):
                    if EOL_MODEL in line and not line.lstrip().startswith("#"):
                        offenders.append(f"{path}:{n}")
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert EOL_MODEL not in readme
        assert not offenders, \
            f"retired NIM model still offered at: {offenders}"

    def test_hosted_catalog_fallback_lists_active_models(self):
        """The hosted-NIM fallback keeps the working highlights and the
        active nemotron-3-nano-omni reasoning model replaces the retired
        qwen coder slot."""
        marker = "Hosted NIM catalog highlights"
        region = BRAIN_SRC[BRAIN_SRC.index(marker):
                           BRAIN_SRC.index(marker) + 900]
        for model in (ACTIVE_ULTRA, ACTIVE_NANO,
                      "nvidia/llama-3.1-nemotron-70b-instruct",
                      "deepseek-ai/deepseek-r1"):
            assert model in region, model
        # the retirement is documented next to the catalog (audit trail) —
        # but the model must not be OFFERED by any non-comment line
        assert "410 Gone" in region and "2026-05-12" in region
        code_lines = [ln for ln in region.splitlines()
                      if ln.strip() and not ln.strip().startswith("#")]
        assert all(EOL_MODEL not in ln for ln in code_lines)

    def test_nvidia_default_model_is_the_active_ultra(self):
        import brain
        assert brain.LLMClient.DEFAULT_MODELS["nvidia"] == ACTIVE_ULTRA

    def test_brain_env_docstring_references_active_models_only(self):
        assert ACTIVE_NANO in BRAIN_SRC
        assert EOL_MODEL not in BRAIN_SRC.split("Hosted NIM catalog "
                                                "highlights")[0]
