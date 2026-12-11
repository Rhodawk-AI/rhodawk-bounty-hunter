"""QA Batch 8, Finding 4 regression — uninstall.sh --project anchoring.

Two verified day-0 (v2.3.4 walkthrough) defects:

1.  Every SCOPE=project root assignment anchored to $SCRIPT_DIR (the repo
    checkout holding uninstall.sh) instead of the operator's invocation
    directory. `cd ~/myproj && bash /path/to/repo/uninstall.sh --agent
    opencode --project` inspected the REPO's own .opencode/.claude/...
    dirs, so project-local artifacts survived every uninstall. All six
    project roots (claude, opencode, pi, codex, agents, antigravity) now
    anchor to $INVOKED_CWD (mirroring install.sh:35), while the repo-source
    globs ($SCRIPT_DIR/skills/*, commands/*.md, rhodawk/agents) correctly
    keep pointing at the checkout.

2.  `--agent mcp` ignored --project entirely: it always cleaned the GLOBAL
    OpenCode config (${OPENCODE_CONFIG_DIR:-~/.config/opencode}/opencode.json)
    even though install.sh --agent mcp --client opencode --project merges
    into $INVOKED_CWD/opencode.json. Project scope now cleans the project
    config and leaves the global one byte-identical.

All invocations run the REAL uninstall.sh with a controlled HOME / cwd /
OPENCODE_CONFIG_DIR — nothing outside tmp_path is touched.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
UNINSTALL = REPO_ROOT / "uninstall.sh"

BASH = shutil.which("bash") or "/bin/bash"

# Real repo-managed names so the $SCRIPT_DIR-sourced globs match.
REPO_SKILL = "argus"
REPO_COMMAND = "autopilot.md"


def _run_uninstall(args, *, cwd, home, env_extra=None):
    env = {"PATH": "/usr/bin:/bin",
           "HOME": str(home),
           "RHODAWK_HOME": str(home / ".rhodawk")}
    env.update(env_extra or {})
    return subprocess.run([BASH, str(UNINSTALL), *args, "--yes"],
                          capture_output=True, text=True, timeout=120,
                          cwd=str(cwd), env=env)


def _seed_project_skill(dest_skills: Path) -> Path:
    d = dest_skills / REPO_SKILL
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text("---\nname: x\n---\n", encoding="utf-8")
    return d


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# ── opencode --project ────────────────────────────────────────────────────────

class TestOpencodeProjectScope:
    def test_project_files_removed_and_global_config_byte_identical(
            self, tmp_path):
        proj = tmp_path / "proj"
        home = tmp_path / "home"
        global_oc_dir = tmp_path / "global-oc"
        global_oc_dir.mkdir(parents=True)
        proj_oc = proj / ".opencode"
        skill = _seed_project_skill(proj_oc / "skills")
        user_skill = proj_oc / "skills" / "user-own-skill"
        user_skill.mkdir(parents=True)
        (user_skill / "SKILL.md").write_text("user's own", encoding="utf-8")
        _write(proj_oc / "commands" / REPO_COMMAND, "cmd\n")
        _write(proj_oc / "commands" / "user-note.md", "user\n")
        _write(proj_oc / "opencode.json", json.dumps({
            "mcp": {"rhodawk": {"command": ["rhodawk", "mcp", "serve"]},
                    "user-server": {"command": ["other"]}}}))
        global_cfg = global_oc_dir / "opencode.json"
        global_bytes = json.dumps({
            "mcp": {"rhodawk": {"command": ["rhodawk", "mcp", "serve"]},
                    "user-server": {"command": ["other"]}}}, indent=2)
        global_cfg.write_text(global_bytes, encoding="utf-8")

        proc = _run_uninstall(["--agent", "opencode", "--project"],
                              cwd=proj, home=home,
                              env_extra={"OPENCODE_CONFIG_DIR":
                                         str(global_oc_dir)})

        assert proc.returncode == 0, proc.stdout + proc.stderr
        # project-managed items removed
        assert not skill.exists()
        assert not (proj_oc / "commands" / REPO_COMMAND).exists()
        # user items preserved
        assert (proj_oc / "skills" / "user-own-skill" / "SKILL.md").exists()
        assert (proj_oc / "commands" / "user-note.md").exists()
        # project MCP entry cleaned, user entry preserved
        proj_cfg = json.loads((proj_oc / "opencode.json").read_text())
        assert "rhodawk" not in proj_cfg.get("mcp", {})
        assert proj_cfg["mcp"]["user-server"]["command"] == ["other"]
        # THE defect: the global config must be byte-identical (and still
        # carry its rhodawk entry — --project never touches it)
        assert global_cfg.read_text(encoding="utf-8") == global_bytes
        assert "rhodawk" in json.loads(global_cfg.read_text()).get("mcp", {})

    def test_global_uninstall_leaves_project_untouched(self, tmp_path):
        """The mirror-image contract: --global cleans the configured global
        root and never walks the project the shell happens to sit in."""
        proj = tmp_path / "proj"
        home = tmp_path / "home"
        global_oc_dir = tmp_path / "global-oc"
        global_oc_dir.mkdir(parents=True)
        proj_oc = proj / ".opencode"
        proj_skill = _seed_project_skill(proj_oc / "skills")
        global_skill = _seed_project_skill(global_oc_dir / "skills")

        proc = _run_uninstall(["--agent", "opencode", "--global"],
                              cwd=proj, home=home,
                              env_extra={"OPENCODE_CONFIG_DIR":
                                         str(global_oc_dir)})

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert global_skill.exists() is False
        assert proj_skill.exists(), \
            "--global uninstall must not touch the invocation dir's project"


# ── mcp --project ────────────────────────────────────────────────────────────

class TestMcpProjectScope:
    def test_project_opencode_config_cleaned_global_untouched(
            self, tmp_path):
        proj = tmp_path / "proj"
        home = tmp_path / "home"
        global_oc_dir = tmp_path / "global-oc"
        global_oc_dir.mkdir(parents=True)

        proj_cfg = proj / "opencode.json"
        _write(proj_cfg, json.dumps({
            "mcp": {"rhodawk": {"command": ["rhodawk", "mcp", "serve"]},
                    "user-server": {"command": ["other"], "args": []}}}))
        # install.sh --agent mcp --project never writes a project
        # config.json — it must stay byte-identical too.
        proj_cfg2 = proj / "config.json"
        proj_cfg2_bytes = json.dumps({"theme": "dark"}, indent=2)
        _write(proj_cfg2, proj_cfg2_bytes)

        global_cfg = global_oc_dir / "opencode.json"
        global_bytes = json.dumps({
            "mcp": {"rhodawk": {"command": ["rhodawk", "mcp", "serve"]},
                    "user-server": {"command": ["other"]}}}, indent=2)
        global_cfg.write_text(global_bytes, encoding="utf-8")

        # the Claude side of --agent mcp is scope-independent
        # (install.sh always merges into $HOME/.claude/settings.json)
        claude_root = home / ".claude"
        claude_root.mkdir(parents=True)
        settings = claude_root / "settings.json"
        settings.write_text(json.dumps({
            "mcpServers": {"rhodawk": {"command": "rhodawk"},
                           "user-mcp": {"command": "other"}}}), encoding="utf-8")

        proc = _run_uninstall(["--agent", "mcp", "--project"],
                              cwd=proj, home=home,
                              env_extra={"OPENCODE_CONFIG_DIR":
                                         str(global_oc_dir)})

        assert proc.returncode == 0, proc.stdout + proc.stderr
        # project config cleaned, user entries preserved
        data = json.loads(proj_cfg.read_text())
        assert "rhodawk" not in data.get("mcp", {})
        assert data["mcp"]["user-server"]["command"] == ["other"]
        # project config.json untouched
        assert proj_cfg2.read_text(encoding="utf-8") == proj_cfg2_bytes
        # THE defect: global opencode.json byte-identical (rhodawk kept)
        assert global_cfg.read_text(encoding="utf-8") == global_bytes
        assert "rhodawk" in json.loads(global_cfg.read_text()).get("mcp", {})
        # claude side cleaned as before (scope-independent for install.sh)
        sdata = json.loads(settings.read_text())
        assert "rhodawk" not in sdata.get("mcpServers", {})
        assert "user-mcp" in sdata.get("mcpServers", {})


# ── in-repo fallback ─────────────────────────────────────────────────────────

class TestInRepoFallback:
    def test_invocation_from_inside_checkout_still_anchors_to_it(
            self, tmp_path):
        """When uninstall.sh is invoked from inside the checkout,
        $INVOKED_CWD == $SCRIPT_DIR — the pre-finding behavior for --project
        must be preserved exactly (repo dot-dirs ARE the project there)."""
        checkout = tmp_path / "checkout"
        checkout.mkdir()
        shutil.copy2(UNINSTALL, checkout / "uninstall.sh")
        # source globs the copy resolves against
        (checkout / "skills" / REPO_SKILL).mkdir(parents=True)
        (checkout / "skills" / REPO_SKILL / "SKILL.md").write_text(
            "skill", encoding="utf-8")
        # the "project" root, which inside the checkout IS checkout/.opencode
        dest_skill = _seed_project_skill(checkout / ".opencode" / "skills")
        home = tmp_path / "home"

        proc = _run_uninstall(["--agent", "opencode", "--project"],
                              cwd=checkout, home=home,
                              env_extra={"OPENCODE_CONFIG_DIR":
                                         str(tmp_path / "global-oc")})

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert dest_skill.exists() is False, \
            "in-repo invocation must still clean checkout/.opencode"
        # and the managed-marker-free HOME side stays untouched
        assert not (home / ".opencode").exists()

    def test_unrelated_project_root_never_touched_by_repo_invocation(
            self, tmp_path):
        """Complementary guard: running the repo uninstall --project from
        the REPO dir must NOT clean some unrelated project's files."""
        proj = tmp_path / "proj"
        proj_oc = proj / ".opencode"
        proj_skill = _seed_project_skill(proj_oc / "skills")
        home = tmp_path / "home"

        proc = _run_uninstall(["--agent", "opencode", "--project"],
                              cwd=REPO_ROOT, home=home,
                              env_extra={"OPENCODE_CONFIG_DIR":
                                         str(tmp_path / "global-oc")})

        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert proj_skill.exists(), \
            "repo-root invocation must never touch an unrelated $PROJ"
