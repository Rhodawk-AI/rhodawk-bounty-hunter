"""QA batch 7 — `proxy chaos-test --mode enclave` flag forwarding +
`--report` host/container copy-back, and langgraph version-skew import
resilience.

Covers:
  * engine._proxy_chaos_test assembles --policy/--count/--seed/--workers/
    --max-seconds/--fail-fast into argv BEFORE the auto-exec block, so the
    enclave runner command carries every flag (the flags used to be
    appended only AFTER exec_in_runner and were silently dropped when
    `--mode enclave` auto-execed into the runner).
  * `--report <host_path>` crosses the host/container boundary: the runner
    command carries a container-writable path inside the bind-mounted
    runner home (compose maps <session>/runner-home ↔
    /home/hunter/.rhodawk), and the generated JSON is copied back to the
    requested HOST path (parent dirs created) before exiting with rc.
  * The host (non-auto-exec) path still passes --report verbatim to the
    harness.
  * A runner-side missing report is warn-only: the runner's rc stays the
    authoritative exit code.
  * rhodawk.agent imports cleanly with _LANGGRAPH_OK = False when
    langgraph.graph raises TypeError / langchain_core.messages raises
    AttributeError AT IMPORT TIME (version-skewed system installs) — it
    used to crash `import rhodawk.agent` even without --langgraph, and a
    partial failure used to leave the already-bound langgraph names set.

Offline-deterministic: no network, no docker, no LLM.
"""

import argparse
import importlib
import json
import sys
import types

import pytest

from rhodawk import engine

REPORT_JSON = json.dumps({
    "mode": "enclave",
    "count": 500,
    "blocked": 500,
    "leaked": 0,
    "verdict": "PASS",
})

# docker/enclave/docker-compose.yml: the runner-home dir is mounted AT
# this path inside the rhodawk-runner container (rw, runner uid).
CONTAINER_RUNNER_HOME = "/home/hunter/.rhodawk"


def _chaos_args(**overrides):
    """argparse.Namespace mirroring the `proxy chaos-test` CLI parser."""
    base = dict(mode="enclave", scope="acme-scope", policy="",
                proxy_url="", report="", count=None, seed=None,
                workers=None, max_seconds=None, fail_fast=False)
    base.update(overrides)
    return argparse.Namespace(**base)


def _raising_getattr(exc):
    """Module-level __getattr__ (PEP 562) that always raises ``exc`` —
    how a version-skewed/broken optional package blows up on
    `from <module> import <name>`."""
    def _getattr(name):
        raise exc
    return _getattr


class _FakeOrchestrator:
    """Minimal EnclaveOrchestrator double.

    Emulates the runner-home bind mapping exactly as
    docker/enclave/docker-compose.yml mounts it: container
    /home/hunter/.rhodawk/<rel> ↔ host runner_home(scope)/<rel>. Only
    files written INSIDE the container mount root become visible
    host-side."""

    def __init__(self, runner_home_dir, rc=0):
        self.runner_home_dir = runner_home_dir
        self.rc = rc
        self.exec_calls = []
        self.runner_home_dir.mkdir(parents=True, exist_ok=True)

    def runner_home(self, handle):
        return self.runner_home_dir

    def exec_in_runner(self, handle, command, **kwargs):
        self.exec_calls.append((handle, list(command)))
        # Only a successful harness run (rc == 0) writes the report into
        # the container-writable path, which bind-mounts back host-side.
        if self.rc == 0 and "--report" in command:
            idx = command.index("--report")
            container_path = command[idx + 1]
            prefix = CONTAINER_RUNNER_HOME + "/"
            if container_path.startswith(prefix):
                staged = self.runner_home_dir / container_path[len(prefix):]
                staged.write_text(REPORT_JSON, encoding="utf-8")
        return self.rc


def _install_fakes(monkeypatch, orch, chaos_main=None):
    """Replace engine._import_proxy_module with a fake dispatcher for the
    `enclave` and `chaos_egress_test` proxy submodules."""
    enclave_mod = types.ModuleType("enclave")
    enclave_mod.EnclaveOrchestrator = lambda: orch
    chaos_mod = types.ModuleType("chaos_egress_test")
    if chaos_main is not None:
        chaos_mod.main = chaos_main

    def fake_import(submodule):
        if submodule == "enclave":
            return enclave_mod
        if submodule == "chaos_egress_test":
            return chaos_mod
        raise AssertionError(f"unexpected proxy module import: {submodule}")

    monkeypatch.setattr(engine, "_import_proxy_module", fake_import)


def _clear_airgap_env(monkeypatch):
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("http_proxy", raising=False)


# ── Bug 1: --mode enclave auto-exec drops every forwarded flag ────────────────

class TestEnclaveChaosAutoexecFlags:

    def test_forwards_stress_flags_to_runner(self, tmp_path, monkeypatch):
        orch = _FakeOrchestrator(tmp_path / "runner-home")
        _install_fakes(monkeypatch, orch)
        _clear_airgap_env(monkeypatch)

        with pytest.raises(SystemExit) as excinfo:
            engine._proxy_chaos_test(_chaos_args(
                count=1000, seed=20261202, workers=8, max_seconds=300,
                fail_fast=True,
                policy="/etc/rhodawk/policy/fixture.json"))
        assert excinfo.value.code == 0

        assert len(orch.exec_calls) == 1
        handle, cmd = orch.exec_calls[0]
        assert handle == "acme-scope"
        # EVERY flag reaches the runner command (the old code auto-execed
        # with only --mode/--scope: --policy, --count, --seed, --workers,
        # --max-seconds and --fail-fast were all silently dropped).
        assert cmd == ["rhodawk", "proxy", "chaos-test",
                       "--mode", "enclave", "--scope", "acme-scope",
                       "--policy", "/etc/rhodawk/policy/fixture.json",
                       "--count", "1000", "--seed", "20261202",
                       "--workers", "8", "--max-seconds", "300",
                       "--fail-fast"]

    def test_report_swapped_to_container_path_and_copied_back(
            self, tmp_path, monkeypatch):
        runner_home = tmp_path / "session" / "runner-home"
        orch = _FakeOrchestrator(runner_home)
        _install_fakes(monkeypatch, orch)
        _clear_airgap_env(monkeypatch)
        # Nested parent dirs on purpose: the copy-back must create them.
        dest = tmp_path / "reports" / "nested" / "chaos_report.json"

        with pytest.raises(SystemExit) as excinfo:
            engine._proxy_chaos_test(_chaos_args(count=500,
                                                 report=str(dest)))
        assert excinfo.value.code == 0

        _, cmd = orch.exec_calls[0]
        # The runner command carries the CONTAINER-writable path inside the
        # bind-mounted runner home — never the raw host path.
        idx = cmd.index("--report")
        assert cmd[idx + 1] == engine._ENCLAVE_CHAOS_REPORT_CONTAINER
        assert cmd[idx + 1] != str(dest)
        # The copy-back created the parent dirs and delivered the JSON.
        assert dest.is_file()
        assert json.loads(dest.read_text(encoding="utf-8"))["verdict"] == "PASS"
        # The staged copy sits at the host-side bind mapping.
        assert (runner_home / "chaos_report.json").is_file()

    def test_missing_runner_report_is_warn_only_rc_preserved(
            self, tmp_path, monkeypatch):
        # rc=3 and no report written inside the runner home (harness died).
        orch = _FakeOrchestrator(tmp_path / "runner-home", rc=3)
        _install_fakes(monkeypatch, orch)
        _clear_airgap_env(monkeypatch)
        dest = tmp_path / "reports" / "chaos_report.json"

        with pytest.raises(SystemExit) as excinfo:
            engine._proxy_chaos_test(_chaos_args(report=str(dest)))
        # The runner's exit code stays authoritative; no bogus report.
        assert excinfo.value.code == 3
        assert not dest.exists()

    def test_hermetic_mode_keeps_report_host_path_verbatim(
            self, tmp_path, monkeypatch):
        captured = {}
        orch = _FakeOrchestrator(tmp_path / "runner-home")
        dest = tmp_path / "reports" / "chaos_report.json"

        def fake_main(argv):
            captured["argv"] = list(argv)
            return 0

        _install_fakes(monkeypatch, orch, chaos_main=fake_main)

        with pytest.raises(SystemExit) as excinfo:
            engine._proxy_chaos_test(_chaos_args(
                mode="hermetic", scope="", count=1000, report=str(dest)))
        assert excinfo.value.code == 0
        assert orch.exec_calls == []  # host mode: no auto-exec
        # The HOST report path flows through to the harness unchanged.
        idx = captured["argv"].index("--report")
        assert captured["argv"][idx + 1] == str(dest)
        assert captured["argv"][captured["argv"].index("--count") + 1] == "1000"


# ── Bug 2: eager langgraph import crashes on version skew ────────────────────

class TestLanggraphVersionSkewImport:

    def test_typeerror_from_langgraph_graph_degrades_cleanly(
            self, monkeypatch):
        """A version-skewed langgraph.graph that raises TypeError on ANY
        attribute import (mismatched langchain-core/pydantic) must NOT
        crash `import rhodawk.agent` even without --langgraph: the module
        degrades to _LANGGRAPH_OK = False with StateGraph/END/add_messages
        reset to None."""
        import rhodawk.agent as agent_module  # genuine import first

        broken_graph = types.ModuleType("langgraph.graph")
        broken_graph.__getattr__ = _raising_getattr(TypeError(
            "unsupported operand type(s) for -: 'str' and 'Version' "
            "(StateGraph)"))

        monkeypatch.setitem(sys.modules, "langgraph",
                            types.ModuleType("langgraph"))
        monkeypatch.setitem(sys.modules, "langgraph.graph", broken_graph)

        importlib.reload(agent_module)

        assert agent_module._LANGGRAPH_OK is False
        assert agent_module.StateGraph is None
        assert agent_module.END is None
        assert agent_module.add_messages is None

        # Restore the genuine module state for later tests.
        monkeypatch.undo()
        importlib.reload(agent_module)

    def test_partial_failure_resets_all_langgraph_names(self, monkeypatch):
        """langgraph imports fine but langchain_core.messages raises
        AttributeError mid-block (version skew): _LANGGRAPH_OK = False and
        EVERY langgraph/langchain module-level name must be reset to None
        — not just StateGraph/END/add_messages."""
        import rhodawk.agent as agent_module

        langgraph_pkg = types.ModuleType("langgraph")
        graph_mod = types.ModuleType("langgraph.graph")
        graph_mod.StateGraph = type("StateGraph", (), {})
        graph_mod.END = "END"
        message_mod = types.ModuleType("langgraph.graph.message")
        message_mod.add_messages = lambda msgs: msgs
        prebuilt_mod = types.ModuleType("langgraph.prebuilt")
        prebuilt_mod.ToolNode = type("ToolNode", (), {})
        prebuilt_mod.tools_condition = lambda state: "agent"
        langgraph_pkg.graph = graph_mod

        broken_core_messages = types.ModuleType("langchain_core.messages")
        broken_core_messages.__getattr__ = _raising_getattr(AttributeError(
            "module 'langchain_core.messages' has no attribute "
            "'HumanMessage' (version skew)"))
        core_pkg = types.ModuleType("langchain_core")
        core_pkg.messages = broken_core_messages

        monkeypatch.setitem(sys.modules, "langgraph", langgraph_pkg)
        monkeypatch.setitem(sys.modules, "langgraph.graph", graph_mod)
        monkeypatch.setitem(sys.modules, "langgraph.graph.message",
                            message_mod)
        monkeypatch.setitem(sys.modules, "langgraph.prebuilt", prebuilt_mod)
        monkeypatch.setitem(sys.modules, "langchain_core", core_pkg)
        monkeypatch.setitem(sys.modules, "langchain_core.messages",
                            broken_core_messages)

        importlib.reload(agent_module)

        assert agent_module._LANGGRAPH_OK is False
        for name in ("StateGraph", "END", "add_messages", "ToolNode",
                     "tools_condition", "HumanMessage", "SystemMessage",
                     "AIMessage", "ToolMessage", "lc_tool"):
            assert getattr(agent_module, name) is None, name

        # Restore the genuine module state for later tests.
        monkeypatch.undo()
        importlib.reload(agent_module)
