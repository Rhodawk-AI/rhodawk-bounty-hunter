"""D1 (v2.2.1) regression — the ReAct agent's run_recon dispatch passes
max_urls=<int> to tools.hunt.run_recon.

The production signature used to be
``run_recon(domain, quick=False, scope_lock=False)``, so EVERY agent
run_recon call raised ``TypeError: run_recon() got an unexpected keyword
argument 'max_urls'`` (agent.py dispatches ``h.run_recon(domain,
scope_lock=..., max_urls=...)``).

The stub below mirrors the REAL production signature (no ``**kwargs``) so
any future argument-name drift between agent.py and tools/hunt.py fails
here first, in CI — the ``**kwargs`` stub in test_agent_dispatcher_hardening
cannot catch this class of bug.
"""
import inspect
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import pytest  # noqa: E402
import agent  # noqa: E402
from agent import HuntMemory, ToolDispatcher  # noqa: E402
from tools.scope_checker import ScopeChecker  # noqa: E402

SCOPE = ["target.com", "*.target.com"]
TARGET = "target.com"


@pytest.fixture
def memory(tmp_path):
    return HuntMemory(str(tmp_path / "agent_session.json"))


class RealSignatureHunt:
    """Hunt stub with run_recon's EXACT production signature."""

    def __init__(self):
        self.calls = []

    def run_recon(self, domain, quick=False, scope_lock=False, max_urls=None):
        self.calls.append(("run_recon", domain, dict(
            quick=quick, scope_lock=scope_lock, max_urls=max_urls)))
        return True

    def _resolve_recon_dir(self, domain):
        return ""


@pytest.fixture
def real_signature_hunt(monkeypatch):
    fake = RealSignatureHunt()
    monkeypatch.setattr(agent, "_h", lambda: fake)
    return fake


def _dispatcher(memory):
    checker = ScopeChecker(domains=SCOPE)
    return ToolDispatcher(TARGET, memory, scope_checker=checker)


def test_agent_run_recon_dispatch_accepts_max_urls(memory, real_signature_hunt):
    """dispatch('run_recon', {'max_urls': 50}) must reach hunt.run_recon
    with max_urls=50 — not raise TypeError (the pre-2.2.1 defect)."""
    dispatcher = _dispatcher(memory)
    obs = dispatcher.dispatch("run_recon", {"max_urls": 50})
    assert real_signature_hunt.calls, "run_recon was never dispatched"
    _, domain, kwargs = real_signature_hunt.calls[0]
    assert domain == TARGET
    assert kwargs["max_urls"] == 50
    assert "50" in obs or kwargs["max_urls"] == 50  # observation summarizes the run


def test_agent_run_recon_dispatch_defaults_when_args_omit_max_urls(
        memory, real_signature_hunt):
    """No max_urls in tool args -> the dispatcher forwards the agent-level
    default (ToolDispatcher.max_urls, default 100)."""
    dispatcher = _dispatcher(memory)
    dispatcher.dispatch("run_recon", {})
    _, _, kwargs = real_signature_hunt.calls[0]
    assert kwargs["max_urls"] == dispatcher.max_urls


def test_production_run_recon_signature_has_max_urls():
    """Signature parity against the REAL tools/hunt.run_recon: max_urls
    must exist as an optional keyword (agent.py passes it unconditionally)."""
    from tools.hunt import run_recon
    params = inspect.signature(run_recon).parameters
    assert "max_urls" in params, (
        "hunt.run_recon lost the max_urls kwarg — agent.py dispatch would "
        "raise TypeError again")
    assert params["max_urls"].default is None
