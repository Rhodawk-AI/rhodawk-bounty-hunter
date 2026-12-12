"""_compat.py — rename compatibility helpers.

Two jobs, both tiny and side-effect-light:

1. ``get_env(new_name, *legacy_names, default=None)`` — read a ``RHODAWK_*``
   environment variable first; if unset, probe the legacy variable families
   (the long package-prefix family and the short ``BB``-derived families)
   and honor the first hit with a ONE-LINE stderr deprecation notice (printed
   once per legacy name per process). The retired prefixes are plain explicit
   constants below.

2. ``ensure_home_migrated()`` — one-time data-directory migration from the
   legacy ``~/.<old-name>/`` home to ``~/.rhodawk/`` (chmod 700 dir / 600
   files enforced after the move). Idempotent: no-op when the legacy
   directory is absent or the new one already exists. The migration never
   touches symlinks (chmod would follow them) and never touches any
   ``venv/`` subtree — the standalone-install venv must keep its +x bits —
   nor any ``hooks/`` subtree, which holds the durable PreToolUse
   scope-guard copy (mode 0700, needs its +x to keep gating tool calls),
   nor any ``proxy/`` subtree — rhodawk/proxy/enclave.py owns the exact
   per-subdirectory permission layout there (world-readable ca-pub/ and
   staging/ artifacts the non-root runner uid must keep reading).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

# The legacy prefixes, spelled out explicitly. These strings are only used to
# look up legacy environment variables and the legacy data directory — the
# static branding check (tests/test_install_polish.py) scans for the retired
# product NAME only.
_OLD_PKG_PREFIX = "BUGHUNTER"
# Legacy short families — all three spellings remain honored.
_OLD_SHORT_PREFIXES = (
    "BBHUNT_",
    "BBHUNTER_",
    "BB_",
)

_NOTIFIED: set[str] = set()


def _legacy_candidates(new_name: str) -> list[str]:
    """Derive the legacy spellings of a RHODAWK_* variable name."""
    prefix = "RHODAWK_"
    if not new_name.startswith(prefix):
        return []
    stem = new_name[len(prefix):]
    return [_OLD_PKG_PREFIX + "_" + stem] + [p + stem for p in _OLD_SHORT_PREFIXES]


def get_env(new_name: str, *legacy_names: str, default=None):
    """Read ``new_name`` from the environment; fall back to legacy spellings.

    Legacy names are derived from ``new_name`` when not passed explicitly.
    The first legacy hit is honored with a one-line deprecation notice on
    stderr (once per legacy name per process).
    """
    value = os.environ.get(new_name)
    if value is not None:
        return value
    for legacy in list(legacy_names) or _legacy_candidates(new_name):
        value = os.environ.get(legacy)
        if value is not None:
            if legacy not in _NOTIFIED:
                _NOTIFIED.add(legacy)
                print(f"[rhodawk] env var {legacy} is deprecated "
                      f"— use {new_name}", file=sys.stderr)
            return value
    return default


def data_home() -> Path:
    """The shared runtime data home: ``$RHODAWK_HOME`` when set, else
    ``~/.rhodawk``.

    Single authority for every subsystem that writes runtime data: the proxy
    audit chain, CA dirs and enclave state all derive their paths from here
    — no module may hardcode ``/root/.rhodawk`` or any other absolute home.
    Mirrors ``engine._data_home()`` and
    ``credentials.vault_dir()``; kept here so low-level modules that must not
    import the engine (rhodawk/proxy/config.py, rhodawk/proxy/audit.py)
    share the exact same contract without a circular import.
    """
    env = get_env("RHODAWK_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".rhodawk"


def ensure_home_migrated() -> None:
    """Migrate the legacy data home to ~/.rhodawk once (best effort)."""
    home = Path.home()
    legacy = home / ("." + _OLD_PKG_PREFIX.lower())  # .bughunter
    new = home / ".rhodawk"
    if legacy.is_dir() and not new.exists():
        try:
            os.rename(legacy, new)
        except OSError:
            try:
                shutil.copytree(legacy, new)
                shutil.rmtree(legacy)
            except OSError:
                return  # leave the legacy tree in place rather than fail
    if new.is_dir():
        try:
            os.chmod(new, 0o700)
            for child in new.rglob("*"):
                # NEVER chmod a symlink — os.chmod follows links, so
                # chmodding here would re-permission the TARGET of e.g.
                # venv/bin/python3 -> /usr/bin/python3.
                if child.is_symlink():
                    continue
                # The standalone-install venv under the data home
                # (~/.rhodawk/venv) is program data, not secrets — it must
                # keep its +x bits. hooks/ holds the durable PreToolUse
                # scope-guard copy (0700, needs +x) — same program-data
                # reasoning. ~/.rhodawk/proxy/ is owned by enclave.py, which
                # enforces exact per-subdirectory modes (incl. world-readable
                # ca-pub/ and staging/ for the non-root runner uid) — leave
                # all three subtrees alone here.
                rel_parts = child.relative_to(new).parts
                if "venv" in rel_parts \
                        or "hooks" in rel_parts \
                        or "proxy" in rel_parts:
                    continue
                if child.is_dir():
                    os.chmod(child, 0o700)
                elif child.is_file():
                    os.chmod(child, 0o600)
        except OSError:
            pass  # permission tightening is best-effort
