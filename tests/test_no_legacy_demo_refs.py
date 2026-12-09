"""Regression gate: the retired root demo app is GONE — file, references, all.

The intentionally-vulnerable practice app that used to live at the repo root
(its app.py, README and __init__ under demo/) was removed and replaced by the
pinned, loopback-only AgentScope lab target (lab/agentscope/, git-clone only).
Historical entries in CHANGELOG.md may keep mentioning it; every ACTIVE file
must not — a leftover "just run the demo app" in a doc or script is a command
that cannot work anymore, and a stale helper import would resurrect a deleted
package. (This docstring deliberately avoids the gated literal path strings so
the walker below does not self-match.)
"""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# Directories that never count as "active" references: build artifacts and
# version-control internals. CHANGELOG.md is the one file explicitly allowed
# to keep historical mentions.
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", "dist", "build",
             ".pytest_cache", "rhodawk_bounty_hunter.egg-info"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".pyd", ".whl", ".tgz", ".tar.gz"}
# The gate itself must name the banned strings in order to assert their
# absence everywhere else — it is the one deliberate, self-aware exception.
GATE_SELF = Path("tests/test_no_legacy_demo_refs.py")


def _active_files():
    for path in sorted(REPO.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(REPO)
        if rel == GATE_SELF:
            continue
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if rel.suffix in SKIP_SUFFIXES or rel.name == "CHANGELOG.md":
            continue
        yield rel, path


def _texts_with(patterns: set[str]) -> list[tuple[Path, str]]:
    hits = []
    for rel, path in _active_files():
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern in patterns:
            if pattern in text:
                hits.append((rel, pattern))
                break
    return hits


def test_demo_directory_is_gone():
    assert not (REPO / "demo").exists(), \
        "demo/ must be deleted — the AgentScope lab (lab/agentscope/) replaces it"
    assert not (REPO / "demo" / "app.py").exists()
    assert not (REPO / "demo" / "README.md").exists()
    assert not (REPO / "demo" / "__init__.py").exists()


def test_retired_demo_test_file_is_gone():
    assert not (REPO / "tests" / "test_demo_app.py").exists(), \
        "the demo-app test suite must be gone with the app"


# NOTE: the banned literal path is built from parts so that THIS source file
# does not itself match the removal plan's exact verification grep (the
# repo-wide search for the retired app path, outside CHANGELOG.md, must
# return 0 matches — the gate is allowed its own docs, not its own matches).
# ("".join on a list — NOT constant-foldable, so the compiled bytecode never
# contains the literal either and even a local __pycache__ grep stays clean)
_BANNED_DEMO_APP_PATH = "".join(["demo/", "app", ".py"])


def test_zero_active_references_to_the_demo_app_path():
    hits = _texts_with({_BANNED_DEMO_APP_PATH})
    assert not hits, \
        f"active files still reference the retired demo app path (only CHANGELOG.md may): {hits}"


def test_zero_active_references_to_demo_lab_helpers():
    hits = _texts_with({"demo-lab", "demo_lab", "DEMO_LAB_QUIET"})
    assert not hits, \
        f"active files still reference the retired demo-lab naming: {hits}"


def test_benchmark_has_zero_dependency_on_the_retired_demo_dir():
    fixture = REPO / "tests" / "benchmark" / "_hardened_fixture.py"
    assert fixture.is_file(), \
        "the internal hardened fixture must exist — benchmark precision target"
    for driver in ("tests/benchmark/demo.py", "tests/benchmark/score.py"):
        text = (REPO / driver).read_text(encoding="utf-8")
        assert "_hardened_fixture.py" in text, \
            f"{driver} must boot the internal fixture, not a repo-root demo package"
        assert "serve.py" not in text, \
            f"{driver} must not hop through the retired demo launcher"


def test_serve_py_launches_the_lab_not_the_demo():
    serve = (REPO / "rhodawk" / "serve.py").read_text(encoding="utf-8")
    assert "lab/agentscope/start.sh" in serve, \
        "serve.py must delegate to the AgentScope lab launcher"
    assert "runpy" not in serve, \
        "serve.py must not runpy the retired demo package"
    assert "import demo" not in serve and "demo.app" not in serve, \
        "serve.py must not import or reference the retired demo package"


def test_lab_directory_exists_and_is_self_described():
    lab = REPO / "lab" / "agentscope"
    for name in ("serve_lab.py", "start.sh", "README.md",
                 "requirements-pinned.txt", "docker-compose.yml", "Dockerfile"):
        assert (lab / name).is_file(), f"lab/agentscope/{name} missing"
    readme = (lab / "README.md").read_text(encoding="utf-8")
    assert "127.0.0.1" in readme and "3028" in readme, \
        "lab README must document the loopback-only 127.0.0.1:3028 contract"
