"""v2.3.3 QA — BUG-004 regression: rhodawk-agent must load the shared
managed credential vault ($RHODAWK_HOME/.env) at startup.

The `rhodawk` CLI loads the 4-tier credential vault in engine.main(), but
`rhodawk-agent` only read os.environ / config.json — API keys saved via the
vault were invisible to the agent (resolve_provider_config() consults
os.environ). Now agent.main() calls the SAME shared loader, non-interactive,
honoring $RHODAWK_HOME isolation (never reads outside $RHODAWK_HOME).

Offline-deterministic: temp vault file, no network, no LLM.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RHODAWK_DIR = os.path.join(REPO_ROOT, "rhodawk")
for _p in (RHODAWK_DIR, REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)


VAULT_KEY = "OPENAI_API_KEY"
VAULT_VALUE = "vault-test-key-12345"


@pytest.fixture
def isolated_vault(monkeypatch, tmp_path):
    """A temp $RHODAWK_HOME with a managed .env vault containing one key."""
    home = tmp_path / "rhodawk-home"
    home.mkdir()
    env_file = home / ".env"
    env_file.write_text(
        f"# rhodawk managed vault\n{VAULT_KEY}={VAULT_VALUE}\n"
        f"GROQ_API_KEY=\n",  # blank entry must be ignored
        encoding="utf-8")
    os.chmod(env_file, 0o600)
    monkeypatch.setenv("RHODAWK_HOME", str(home))
    monkeypatch.delenv(VAULT_KEY, raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    return home


class TestBug004AgentVault:
    def test_load_credential_vault_exports_keys(self, isolated_vault,
                                                monkeypatch):
        import agent  # flat-layout module (sys.path carries the package dir)

        agent._load_credential_vault()
        assert os.environ.get(VAULT_KEY) == VAULT_VALUE
        # load_credentials exports DIRECTLY into os.environ — unregister via
        # monkeypatch so the export cannot leak into later tests (it used to
        # make cmd_chain's fallback path see a "configured" OpenAI client).
        monkeypatch.delenv(VAULT_KEY, raising=False)
        # blank KEY="" entries are never exported
        assert os.environ.get("GROQ_API_KEY", "") == ""

    def test_vault_read_only_under_rhodawk_home(self, isolated_vault,
                                                 monkeypatch):
        """The loader honors $RHODAWK_HOME isolation: the vault it reads is
        $RHODAWK_HOME/.env — the key must come from THAT file (the fixture's
        value can only have come from there)."""
        import agent

        agent._load_credential_vault()
        assert os.environ.get(VAULT_KEY) == VAULT_VALUE
        monkeypatch.delenv(VAULT_KEY, raising=False)
        # permissions stay fail-closed tight (0600 on the vault file)
        mode = stat.S_IMODE((isolated_vault / ".env").stat().st_mode)
        assert mode & 0o077 == 0

    def test_explicit_env_var_keeps_priority(self, isolated_vault,
                                             monkeypatch):
        """Tier 1 wins: an already-exported env var is NOT overwritten by
        the vault value."""
        import agent

        monkeypatch.setenv(VAULT_KEY, "explicit-env-key")
        agent._load_credential_vault()
        assert os.environ.get(VAULT_KEY) == "explicit-env-key"

    def test_vault_failure_never_kills_the_agent(self, monkeypatch, tmp_path):
        """A broken vault ($RHODAWK_CREDENTIALS_FILE pointing at a directory)
        prints a warning instead of raising."""
        import agent

        home = tmp_path / "broken-home"
        home.mkdir()
        monkeypatch.setenv("RHODAWK_HOME", str(home))
        monkeypatch.setenv("RHODAWK_CREDENTIALS_FILE", str(home))
        # must not raise
        agent._load_credential_vault()

    def test_agent_main_invokes_vault_loader(self, isolated_vault):
        """agent.main() loads the vault BEFORE argparse — even `--help`
        bootstraps the credentials (subprocess proof, key never printed)."""
        child = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "sys.path.insert(0, %r)\n"
            "import agent\n"
            "sys.argv = ['rhodawk-agent', '--help']\n"
            "try:\n"
            "    agent.main()\n"
            "except SystemExit:\n"
            "    pass\n"
            "import os\n"
            "print('VAULT_LOADED' if os.environ.get(%r) == %r "
            "else 'VAULT_MISSING')\n"
        ) % (RHODAWK_DIR, REPO_ROOT, VAULT_KEY, VAULT_VALUE)
        proc = subprocess.run([sys.executable, "-I", "-c", child],
                              capture_output=True, text=True, timeout=120,
                              env={**os.environ,
                                   "RHODAWK_HOME": str(isolated_vault)})
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert "VAULT_LOADED" in proc.stdout, proc.stdout[-2000:]
        assert VAULT_VALUE not in proc.stdout  # the secret itself never leaks
