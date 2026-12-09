"""QA Batch 5/7 (Ubuntu 24.04) regression tests — agent / MCP / proxy.

Covers the 5 verified bugs reported by independent QA (`rhodawk-qa-b1`):

- B7-01 (Critical): the MCP server dropped CompiledScopeManifest
  exclude_patterns — `adapters.scope_check` rebuilt an allow-only
  ScopeChecker from the domains list, so an explicitly excluded host
  (admin.lab.local under --exclude) came back `in_scope: true` from
  `rhodawk_scope_check` while `rhodawk recon` / `rhodawk-agent --scope`
  correctly refused it with exit 3. The policy engine's ScopeChecker (which
  carries the exclusions via ScopeChecker.from_manifest) is now passed
  through to every gated tool, and every target-bearing active tool runs a
  fail-closed precheck (OUT_OF_SCOPE + explicit exclusion reason).
- B6-01 (High): `rhodawk-agent --bump <missing-dir> 'msg'` crashed with a
  raw FileNotFoundError traceback — now a clean `[-] Session directory not
  found` + exit 2.
- B6-02 (High): `-d/-x` built a ScopeChecker but never checked args.target
  with it pre-flight — an excluded target reached the LLM provider and
  session creation. Now: audit row + SCOPE REFUSED + exit 3 before any
  provider contact (same contract as the signed --scope path).
- B6-04 (Medium): `--resume <id>` without --target dumped the full --help
  and exited 1 (README Workflow 4 broken); `--list-models` swallowed
  connection/HTTP-401 failures and exited 0; `--langgraph` suggested a bare
  `pip install` that PEP 668 blocks on Ubuntu 24.04.
- B5-01 (Low): `proxy chaos-test --mode enclave` on the host gave an
  incomplete error, and --proxy-url from the host leaks raw-socket IMDS
  probes (host is not air-gapped) — now auto-execs into the active runner
  when --scope resolves to one, else prints the actionable air-gapped-route
  hint and exits 2.

Scope/SHA-256/enclave containment contracts untouched: manifests are still
loaded with require_valid_hash=True, exclusions now FAIL CLOSED, and the
enclave hint never weakens containment (it strengthens it).
"""

import importlib
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
MCP_DIR = str(REPO / "rhodawk" / "mcp" / "rhodawk-mcp")
for p in (PKG_DIR, MCP_DIR, str(REPO)):
    if p not in sys.path:
        sys.path.insert(0, p)

agent = importlib.import_module("agent")

def _load_mcp_server():
    """Import the rhodawk-mcp server.py by EXPLICIT path.

    The bare module name `server` is ambiguous across the repo's MCP
    implementations (rhodawk/mcp/hackerone-mcp/server.py vs
    rhodawk/mcp/rhodawk-mcp/server.py) and pytest imports every test module
    at collection — whichever test file collects first owns
    sys.modules["server"]. Loading by resolved path makes this suite
    independent of collection order."""
    target = (REPO / "rhodawk" / "mcp" / "rhodawk-mcp" / "server.py").resolve()
    mod = sys.modules.get("server")
    if mod is not None and getattr(mod, "__file__", None) \
            and Path(mod.__file__).resolve() == target:
        return mod
    import importlib.util
    spec = importlib.util.spec_from_file_location("rhodawk_mcp_server_b57",
                                                  str(target))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["rhodawk_mcp_server_b57"] = mod
    try:
        spec.loader.exec_module(mod)
    except (ImportError, SystemExit) as exc:
        # The `mcp` SDK is an OPTIONAL extra (pyproject [project.optional-
        # dependencies].mcp since BUG-001): server.py raises SystemExit(2)
        # when `mcp.server.mcpserver` is absent. Swallowing the failure here
        # keeps pytest COLLECTION alive — executing server.py eagerly at
        # module scope with the SDK missing previously aborted the whole
        # suite with INTERNALERROR (SystemExit: 2). The MCP-dependent tests
        # below skip via the module-level `mcp_server is None` mark.
        sys.modules.pop("rhodawk_mcp_server_b57", None)
        sys.modules.pop("server", None)
        print(f"optional mcp SDK not installed — skipping MCP server tests "
              f"({type(exc).__name__}: {exc})", file=sys.stderr)
        return None
    return mod

mcp_server = _load_mcp_server()

# ── shared fixture: a REAL SHA-256-sealed manifest with an exclusion ─────────

def _compile_manifest(tmp_path: Path) -> Path:
    """Seal a real CompiledScopeManifest: allow *.lab.local, exclude
    admin.lab.local (SHA-256 sealed via the standard save() chain)."""
    sys.path.insert(0, str(REPO / "rhodawk" / "tools"))
    try:
        import scope_compiler as sc
    finally:
        sys.path.pop(0)
    out = tmp_path / "scope_b7.json"
    sc.compile_from_patterns("lab", ["*.lab.local"], ["admin.lab.local"],
                             output=str(out))
    return out


def _checker_for(manifest_path: Path):
    from tools.scope_checker import ScopeChecker
    import contracts.scope as contracts_scope
    manifest = contracts_scope.CompiledScopeManifest.load(
        str(manifest_path), require_valid_hash=True)
    return ScopeChecker.from_manifest(manifest), manifest


# ── B7-01: MCP honors exclude_patterns end-to-end ────────────────────────────

@pytest.mark.skipif(mcp_server is None,
                    reason="optional mcp SDK not installed")
class TestB701McpExcludePatterns:
    def test_adapter_scope_check_with_manifest_checker_rejects_excluded(
            self, tmp_path):
        """THE B7-01 symptom: scope_check(target='admin.lab.local') against a
        manifest compiled with --exclude admin.lab.local must return
        in_scope=False with an explicit exclusion reason."""
        import adapters
        manifest_path = _compile_manifest(tmp_path)
        checker, manifest = _checker_for(manifest_path)
        out = adapters.scope_check("admin.lab.local", ["*.lab.local"],
                                   checker=checker)
        assert out["in_scope"] is False
        assert out["scope"]["status"] == "out_of_scope"
        assert out["scope"]["excluded"] == ["admin.lab.local"]
        assert "reason" in out and "admin.lab.local" in out["reason"]
        # an allowlisted host still passes
        ok = adapters.scope_check("api.lab.local", ["*.lab.local"],
                                  checker=checker)
        assert ok["in_scope"] is True
        assert ok["scope"]["excluded"] == ["admin.lab.local"]

    def test_adapter_scope_check_bare_domains_still_works(self):
        """Back-compat: the old positional-domains contract (existing tests
        and callers) keeps working — allow-only checker."""
        import adapters
        out = adapters.scope_check("api.example.com", ["*.example.com"])
        assert out["in_scope"] is True

    def test_server_scope_check_tool_returns_in_scope_false(self, tmp_path):
        """End-to-end through the MCP tool function: manifest_path authority,
        SHA-256 verified, exclusion honored."""
        manifest_path = _compile_manifest(tmp_path)
        fn = getattr(mcp_server.rhodawk_scope_check, "fn",
                     mcp_server.rhodawk_scope_check)
        out = fn(target="admin.lab.local", scope_domains=None,
                 manifest_path=str(manifest_path))
        assert out["in_scope"] is False
        assert out["scope_source"] == "manifest"
        assert out["scope"]["excluded"] == ["admin.lab.local"]
        assert "admin.lab.local" in out["reason"]
        in_ok = fn(target="api.lab.local", scope_domains=None,
                   manifest_path=str(manifest_path))
        assert in_ok["in_scope"] is True

    def test_target_precheck_denies_excluded_target_with_reason(
            self, tmp_path):
        """_target_precheck is the fail-closed gate for every target-bearing
        active tool: an excluded host must yield an OUT_OF_SCOPE denial with
        the checker's exclusion reason."""
        manifest_path = _compile_manifest(tmp_path)
        mcp_server.POLICY.load_manifest(str(manifest_path))
        try:
            denied = mcp_server._target_precheck("admin.lab.local", "manifest")
            assert denied is not None
            assert denied["error"] == "OUT_OF_SCOPE"
            assert denied["status"] == "denied"
            assert denied["scope_source"] == "manifest"
            assert "admin.lab.local" in denied["reason"]
            assert denied["excluded"] == ["admin.lab.local"]
            assert mcp_server._target_precheck("api.lab.local", "manifest") \
                is None
        finally:
            mcp_server.POLICY._checker = None
            mcp_server.POLICY.manifest = None

    def test_active_tools_run_the_precheck(self):
        """Static wiring proof: every target-bearing active/approval-gated
        tool body runs _target_precheck after the policy gate."""
        src = (REPO / "rhodawk" / "mcp" / "rhodawk-mcp" / "server.py").read_text(
            encoding="utf-8")
        for tool in ("rhodawk_research", "rhodawk_recon",
                     "rhodawk_run_rtw_capability", "rhodawk_hunt",
                     "rhodawk_hunt_class", "rhodawk_validate"):
            body_start = src.index(f"def {tool}(")
            body_end = src.find("\n@mcp.tool", body_start + 1)
            body = src[body_start:body_end]
            assert "_target_precheck(target" in body, \
                f"{tool} must run the B7-01 target precheck"

    def test_research_adapter_passes_the_full_checker(self, tmp_path):
        """research() must not rebuild an allow-only checker — the policy
        checker (with manifest exclusions) flows into every stage call."""
        import adapters
        manifest_path = _compile_manifest(tmp_path)
        checker, _manifest = _checker_for(manifest_path)
        captured = {}

        def _fake_recon(target, *, timeout=600, scope_checker=None):
            captured["checker"] = scope_checker
            return {"status": "completed"}

        orig_recon = adapters.run_recon
        adapters.run_recon = _fake_recon
        try:
            out = adapters.research("api.lab.local", "RECON", ["*.lab.local"],
                                    scope_checker=checker)
        finally:
            adapters.run_recon = orig_recon
        assert captured["checker"] is checker
        assert out["scope"]["excluded"] == ["admin.lab.local"]

    def test_manifest_hash_still_enforced(self, tmp_path):
        """No contract weakened: a TAMPERED manifest is still refused by
        load_manifest (require_valid_hash=True) — the exclusion fix does not
        touch the integrity chain."""
        manifest_path = _compile_manifest(tmp_path)
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        data["allow_patterns"] = ["*"]  # tamper
        manifest_path.write_text(json.dumps(data), encoding="utf-8")
        fn = getattr(mcp_server.rhodawk_scope_check, "fn",
                     mcp_server.rhodawk_scope_check)
        out = fn(target="anything.evil", scope_domains=None,
                 manifest_path=str(manifest_path))
        assert out["status"] == "denied"
        assert out["error"] == "SCOPE_REQUIRED"
        assert "fail-closed" in out["reason"]


# ── B6-01: --bump validates the session directory ────────────────────────────

class TestB601BumpValidation:
    def _run_main(self, monkeypatch, argv):
        monkeypatch.setenv("RHODAWK_HOME", "/tmp/b6-home-does-not-matter")
        monkeypatch.setattr(sys, "argv", ["rhodawk-agent", *argv])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        return exc.value.code

    def test_missing_session_dir_exits_2_zero_traceback(
            self, monkeypatch, capsys):
        rc = self._run_main(monkeypatch,
                            ["--bump", "/tmp/no_such_sess_999", "focus on OAuth"])
        assert rc == 2
        out = capsys.readouterr().out
        assert "Session directory not found: /tmp/no_such_sess_999" in out
        assert "Traceback" not in out

    def test_valid_session_dir_writes_bump_file(self, monkeypatch, tmp_path,
                                                capsys):
        sdir = tmp_path / "sess"
        sdir.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path / "home"))
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--bump", str(sdir), "  focus  "])
        assert agent.main() is None  # clean success return, no SystemExit
        assert (sdir / "agent_bump.txt").read_text(encoding="utf-8") == "focus"
        assert "Wrote guidance" in capsys.readouterr().out


# ── B6-02: -d/-x enforce scope on --target pre-flight ────────────────────────

class TestB602DomainExcludePreflight:
    def _run(self, monkeypatch, tmp_path, argv):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "nope.json"))
        monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")
        # The refusal must land before the backend probe and any session
        # directory (resolve_provider_config is an offline config lookup that
        # legitimately precedes the gates — same position as the --scope path).
        monkeypatch.setattr(sys, "argv", ["rhodawk-agent", *argv])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        return exc.value.code

    def test_excluded_target_refused_exit3(self, monkeypatch, tmp_path,
                                           capsys):
        rc = self._run(monkeypatch, tmp_path,
                       ["--target", "admin.lab.local",
                        "-d", "*.lab.local", "-x", "admin.lab.local",
                        "--max-steps", "1"])
        assert rc == 3
        out = capsys.readouterr().out
        assert "SCOPE REFUSED" in out
        assert "admin.lab.local" in out
        assert not (tmp_path / "recon").exists()

    def test_in_scope_target_passes_preflight(self, monkeypatch, tmp_path,
                                              capsys):
        """A target inside -d scope proceeds past pre-flight (here: fails at
        the offline provider probe with exit 1 — NOT a scope refusal)."""
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "nope.json"))
        monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--target", "api.lab.local",
                             "-d", "*.lab.local", "-x", "admin.lab.local",
                             "--max-steps", "1"])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code != 3
        assert "SCOPE REFUSED" not in capsys.readouterr().out

    def test_exclude_only_refuses_excluded_target(self, monkeypatch, tmp_path,
                                                  capsys):
        rc = self._run(monkeypatch, tmp_path,
                       ["--target", "admin.lab.local",
                        "-x", "admin.lab.local", "--max-steps", "1"])
        assert rc == 3
        assert "SCOPE REFUSED" in capsys.readouterr().out

    def test_refusal_writes_audit_row(self, monkeypatch, tmp_path, capsys):
        self._run(monkeypatch, tmp_path,
                  ["--target", "admin.lab.local",
                   "-d", "*.lab.local", "-x", "admin.lab.local",
                   "--max-steps", "1"])
        audit = tmp_path / "hunt-memory" / "audit.jsonl"
        assert audit.is_file()
        assert "refused by -d/-x scope" in audit.read_text(encoding="utf-8")


# ── B6-04: --resume / --list-models / --langgraph UX + exit codes ────────────

class TestB604ResumeAndListModels:
    def _run(self, monkeypatch, tmp_path, argv):
        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setenv("RHODAWK_CONFIG_FILE", str(tmp_path / "nope.json"))
        monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:1")
        monkeypatch.setattr(sys, "argv", ["rhodawk-agent", *argv])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        return exc.value.code

    def test_resume_without_target_unknown_session_exit2_no_help_dump(
            self, monkeypatch, tmp_path, capsys):
        rc = self._run(monkeypatch, tmp_path,
                       ["--resume", "nonexistent_session_999"])
        assert rc == 2
        out = capsys.readouterr().out
        assert "Session not found: nonexistent_session_999" in out
        assert "usage:" not in out  # never dump the full --help screen

    def test_resume_unique_match_infers_target(self, monkeypatch, tmp_path,
                                               capsys):
        sdir = tmp_path / "recon" / "lab.local" / "sessions" / "sess_abc"
        sdir.mkdir(parents=True)
        rc = self._run(monkeypatch, tmp_path, ["--resume", "sess_abc"])
        out = capsys.readouterr().out
        assert "inferred target: lab.local" in out
        # proceeds past resolution — offline ollama probe fails later (exit 1)
        assert rc != 2
        assert rc != 3

    def test_resume_ambiguous_match_lists_targets_exit2(
            self, monkeypatch, tmp_path, capsys):
        for target in ("lab.local", "other.local"):
            (tmp_path / "recon" / target / "sessions" / "sess_dup").mkdir(
                parents=True)
        rc = self._run(monkeypatch, tmp_path, ["--resume", "sess_dup"])
        assert rc == 2
        out = capsys.readouterr().out
        assert "Ambiguous session id" in out
        assert "usage:" not in out

    def test_list_models_provider_error_exits_1(self, monkeypatch, tmp_path,
                                                capsys):
        """THE B6-04 symptom: an HTTP 401 used to print '(0)' and exit 0."""

        class _FailingClient:
            provider = "groq"

            def __init__(self, *a, **k):
                pass

            def list_models_detailed(self):
                return [], ("provider returned HTTP 401 for "
                            "https://api.groq.com/openai/v1/models "
                            "(check the API key)")

        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setattr(agent, "ToolCallingClient", _FailingClient)
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--list-models", "-p", "groq"])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 1
        out = capsys.readouterr().out
        assert "Model listing failed for provider 'groq'" in out
        assert "HTTP 401" in out

    def test_list_models_connection_error_exits_1(self, monkeypatch, tmp_path):
        class _DeadClient:
            provider = "ollama"

            def __init__(self, *a, **k):
                pass

            def list_models_detailed(self):
                return [], "[Errno 111] Connection refused"

        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setattr(agent, "ToolCallingClient", _DeadClient)
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--list-models"])
        with pytest.raises(SystemExit) as exc:
            agent.main()
        assert exc.value.code == 1

    def test_list_models_success_still_exits_0(self, monkeypatch, tmp_path,
                                               capsys):
        class _OkClient:
            provider = "ollama"

            def __init__(self, *a, **k):
                pass

            def list_models_detailed(self):
                return ["qwen2.5:7b"], None

        monkeypatch.setenv("RHODAWK_HOME", str(tmp_path))
        monkeypatch.setattr(agent, "ToolCallingClient", _OkClient)
        monkeypatch.setattr(sys, "argv",
                            ["rhodawk-agent", "--list-models"])
        assert agent.main() is None  # clean return, no exit
        assert "Available models via ollama (1)" in capsys.readouterr().out

    def test_langgraph_hint_is_pep668_safe(self):
        src = (REPO / "rhodawk" / "agent.py").read_text(encoding="utf-8")
        # the runtime hint must NOT be a bare pip install (PEP 668 blocks it)
        assert "Fix: pip install langgraph" not in src
        assert "pipx install 'rhodawk-bounty-hunter[agent]'" in src
        assert "~/.rhodawk/venv/bin/pip install langgraph" in src

    def test_list_models_detailed_reports_auth_error(self, monkeypatch):
        """agent_providers.list_models_detailed distinguishes an empty list
        from a failed request (the root cause of the fake-success)."""
        from agent_providers import ToolCallingClient

        class _Stub:
            def __init__(self, self_, method, url, headers, payload):
                self.status_code = 401
                self.json_data = {}
                self.text = "unauthorized"

        monkeypatch.setenv("GROQ_API_KEY", "gsk_test_key_123")
        client = ToolCallingClient(provider="groq", model=None,
                                   base_url="https://api.groq.com/openai/v1")
        monkeypatch.setattr(client, "_request",
                            lambda method, url, headers, payload: (
                                401, {}, types.SimpleNamespace(text="no")))
        models, reason = client.list_models_detailed()
        assert models == []
        assert reason is not None and "401" in reason
        # back-compat wrapper still returns the bare list
        assert client.list_models() == []


# ── B5-01: proxy chaos-test enclave-mode host guard ──────────────────────────

class TestB501ChaosEnclaveHostGuard:
    def _engine(self):
        import engine as engine_mod
        return engine_mod

    def _run(self, monkeypatch, argv_extra):
        engine_mod = self._engine()

        class _Args:
            mode = "enclave"
            scope = "qa_enclave"
            policy = ""
            proxy_url = ""
            report = ""
            count = None
            seed = None
            workers = None
            max_seconds = None
            fail_fast = False

        monkeypatch.delenv("HTTP_PROXY", raising=False)
        monkeypatch.delenv("http_proxy", raising=False)
        monkeypatch.setattr(sys, "argv", ["rhodawk", "proxy", "chaos-test"])
        with pytest.raises(SystemExit) as exc:
            engine_mod._proxy_chaos_test(_Args())
        return exc.value.code

    def test_host_without_proxy_gets_actionable_hint_exit2(
            self, monkeypatch, capsys):
        """THE B5-01 symptom: the host run must NOT suggest --proxy-url
        (which leaks raw-socket IMDS probes) and must point at the
        air-gapped routes."""
        rc = self._run(monkeypatch, [])
        assert rc == 2
        out = capsys.readouterr().out + capsys.readouterr().err
        assert "rhodawk proxy exec --scope <handle> -- rhodawk proxy" in out
        assert "verify_zero_leakage.sh" in out
        assert "air-gapped" in out

    def test_auto_exec_into_active_runner(self, monkeypatch, tmp_path,
                                          capsys):
        """When --scope resolves to an ACTIVE enclave runner, the chaos test
        is exec'd inside it (never run on the leaky host)."""
        engine_mod = self._engine()
        calls = {}

        class _FakeOrchestrator:
            def exec_in_runner(self, scope, cmd):
                calls["scope"] = scope
                calls["cmd"] = cmd
                return 0

        fake_enclave = types.SimpleNamespace(
            EnclaveOrchestrator=_FakeOrchestrator)

        real_import = engine_mod._import_proxy_module

        def _fake_import(name):
            if name == "enclave":
                return fake_enclave
            return real_import(name)

        monkeypatch.delenv("HTTP_PROXY", raising=False)
        monkeypatch.delenv("http_proxy", raising=False)
        monkeypatch.setattr(engine_mod, "_import_proxy_module", _fake_import)

        class _Args:
            mode = "enclave"
            scope = "qa_enclave"
            policy = ""
            proxy_url = ""
            report = ""
            count = None
            seed = None
            workers = None
            max_seconds = None
            fail_fast = False

        with pytest.raises(SystemExit) as exc:
            engine_mod._proxy_chaos_test(_Args())
        assert exc.value.code == 0
        assert calls["scope"] == "qa_enclave"
        assert calls["cmd"][:4] == ["rhodawk", "proxy", "chaos-test",
                                    "--mode"]
        assert "--scope" in calls["cmd"] and "qa_enclave" in calls["cmd"]

    def test_enclave_mode_with_proxy_url_still_runs_harness(self, monkeypatch):
        """An explicit --proxy-url (in-enclave operator override) is not
        intercepted — the harness runs as before."""
        engine_mod = self._engine()
        ran = {"main": False}

        fake_chaos = types.SimpleNamespace(
            main=lambda argv: ran.update(main=True, argv=argv) or 0)
        real_import = engine_mod._import_proxy_module

        def _fake_import(name):
            if name == "chaos_egress_test":
                return fake_chaos
            return real_import(name)

        monkeypatch.setattr(engine_mod, "_import_proxy_module", _fake_import)

        class _Args:
            mode = "enclave"
            scope = "qa_enclave"
            policy = ""
            proxy_url = "http://10.0.0.5:3128"
            report = ""
            count = None
            seed = None
            workers = None
            max_seconds = None
            fail_fast = False

        with pytest.raises(SystemExit) as exc:
            engine_mod._proxy_chaos_test(_Args())
        assert exc.value.code == 0
        assert ran["main"] is True
        assert "--proxy-url" in ran["argv"]
