"""QA Batches 1-5 (Issue 1, S2 release blocker) — alias/dispatch drift.

Bug: argparse accepted all 14 registered short aliases, but the
hand-maintained ``dispatch`` dict inside main() only carried three of them
("auth", "telem", "sc"). The other 11 fell through to the else-branch, which
printed top-level --help and returned None → exit 0 WITHOUT executing
anything (`rhodawk p` / `rhodawk r 127.0.0.1 ...` silently no-opped).

Fix under test: args.command is canonicalized through COMMAND_ALIASES (the
single source of truth) immediately after parse_args, the dispatch and quiet
tables are canonical-name-only module constants, and an argparse-accepted
command with no handler now fails LOUDLY (exit 2) instead of exit 0.
"""

import argparse
import importlib
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
PKG_DIR = str(REPO / "rhodawk")
if PKG_DIR not in sys.path:
    sys.path.insert(0, PKG_DIR)

engine = importlib.import_module("engine")


def _subparser_choices(parser=None):
    """Return the ACTUAL argparse subcommand registry (name → parser)."""
    if parser is None:
        parser = engine.build_arg_parser()
    for action in parser._subparsers._group_actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    raise AssertionError("build_arg_parser() registered no subparsers")


# Every alias the QA sweep exercised (10 broken + auth/telem/sc that worked).
ALL_REGISTERED_NAMES = sorted(_subparser_choices())


# ── Registry consistency: argparse ↔ COMMAND_ALIASES ↔ DISPATCH ──────────────

class TestAliasRegistryConsistency:
    def test_every_registered_name_canonicalizes_into_dispatch(self):
        """THE regression: every name argparse accepts (canonical OR alias)
        must resolve through canonical_command() to a real dispatch handler.
        Before the fix, 'p'/'r'/'v'/... resolved to None → help + exit 0."""
        for name in _subparser_choices():
            canon = engine.canonical_command(name)
            assert canon in engine.DISPATCH, (
                f"argparse-registered subcommand {name!r} canonicalizes to "
                f"{canon!r} which has no dispatch handler")

    def test_argparse_aliases_match_command_aliases_exactly(self):
        """COMMAND_ALIASES must describe the parser exactly — no alias
        registered on one side only (the drift that caused the bug)."""
        choices = _subparser_choices()
        by_canonical = {}
        for name in choices:
            by_canonical.setdefault(engine.canonical_command(name),
                                    set()).add(name)
        assert by_canonical == engine.COMMAND_ALIASES, (
            "argparse registrations and COMMAND_ALIASES disagree")

    def test_every_dispatch_handler_is_registered_in_argparse(self):
        for canon in engine.DISPATCH:
            assert canon in _subparser_choices(), (
                f"DISPATCH handler {canon!r} has no argparse subparser")

    def test_canonicalization_helpers(self):
        assert engine.canonical_command("p") == "providers"
        assert engine.canonical_command("init") == "setup"
        assert engine.canonical_command("r") == "recon"
        assert engine.canonical_command("rep") == "report"
        assert engine.canonical_command("telem") == "telemetry"
        assert engine.canonical_command("sc") == "scope-compile"
        assert engine.canonical_command("providers") == "providers"
        assert engine.canonical_command("unknown-cmd") == "unknown-cmd"
        assert engine.canonical_command(None) is None


# ── Live dispatch: every alias invokes its real handler ──────────────────────

class TestEveryAliasExecutes:
    @staticmethod
    def _run(monkeypatch, argv):
        """Run engine.main(argv) through the REAL parser with every handler
        stubbed to a recorder. Returns the list of dispatched handlers."""
        called = []

        def _record(name):
            def _fn(args):
                called.append(name)
            return _fn

        for canon in list(engine.DISPATCH):
            monkeypatch.setitem(engine.DISPATCH, canon, _record(canon))
        # main() re-parses from sys.argv
        monkeypatch.setattr(sys, "argv", ["rhodawk", *argv])
        engine.main()
        return called

    @pytest.mark.parametrize("argv,handler", [
        (["init"], "setup"),
        (["auth"], "login"),
        (["p"], "providers"),
        (["m"], "models"),
        (["s"], "status"),
        (["ask"], "chat"),
        (["r", "127.0.0.1"], "recon"),
        (["h", "127.0.0.1"], "hunt"),
        (["v", "test finding"], "validate"),
        (["t", "test finding"], "triage"),
        (["c"], "chain"),
        (["rep"], "report"),
        (["sc"], "scope-compile"),
        (["telem"], "telemetry"),
        # canonical names keep working too
        (["providers"], "providers"),
        (["setup"], "setup"),
        (["recon", "127.0.0.1"], "recon"),
        (["scope-compile"], "scope-compile"),
        (["telemetry"], "telemetry"),
    ])
    def test_alias_invokes_handler_and_never_prints_top_level_help(
            self, monkeypatch, argv, handler, tmp_path, capsys):
        called = self._run(monkeypatch, argv)
        assert called == [handler], f"{argv!r} dispatched {called}"
        out = capsys.readouterr().out
        assert "Short aliases:" not in out, (
            f"{argv!r} fell through to the top-level help branch")

    @pytest.mark.parametrize("argv,handler", [
        (["p"], "providers"),
        (["m"], "models"),
        (["s"], "status"),
        (["telem"], "telemetry"),
        (["sc"], "scope-compile"),
        (["auth"], "login"),
    ])
    def test_quiet_alias_suppresses_banner_like_canonical(
            self, monkeypatch, argv, handler, tmp_path):
        """Aliases of quiet commands must behave EXACTLY like the canonical
        form (banner suppressed) once args.command is canonicalized."""
        banners = []
        monkeypatch.setattr(engine, "_print_banner",
                            lambda: banners.append("banner"))
        called = self._run(monkeypatch, argv)
        assert called == [handler]
        assert banners == [], f"{argv!r} printed the banner (quiet set drift)"

    @pytest.mark.parametrize("argv", [["r", "127.0.0.1"], ["v", "x"], ["rep"]])
    def test_non_quiet_alias_prints_banner_like_canonical(
            self, monkeypatch, argv, tmp_path):
        banners = []
        monkeypatch.setattr(engine, "_print_banner",
                            lambda: banners.append("banner"))
        called = self._run(monkeypatch, argv)
        assert called, f"{argv!r} dispatched nothing"
        assert banners == ["banner"], (
            f"{argv!r} lost the banner its canonical form prints")


# ── Defensive: an argparse-accepted command with no handler fails LOUDLY ─────

class TestUnmappedCommandFailsLoudly:
    def test_missing_handler_exits_2_not_0(self, monkeypatch, capsys):
        """The old else-branch printed help and returned None (exit 0). An
        argparse-accepted subcommand without a handler must now exit 2 with
        an internal-dispatch-error line (err() prints to STDOUT)."""
        saved = dict(engine.DISPATCH)
        try:
            del engine.DISPATCH["setup"]
            monkeypatch.setattr(sys, "argv", ["rhodawk", "setup"])
            with pytest.raises(SystemExit) as exc:
                engine.main()
            assert exc.value.code == 2
        finally:
            engine.DISPATCH.clear()
            engine.DISPATCH.update(saved)
        out = capsys.readouterr().out
        assert "internal dispatch error" in out
        assert "'setup'" in out

    def test_bare_invocation_still_prints_quick_help_rc0(
            self, monkeypatch, capsys):
        """`rhodawk` with no subcommand keeps the help + exit-0 contract."""
        monkeypatch.setattr(sys, "argv", ["rhodawk"])
        rc = engine.main()
        assert rc is None  # implicit exit 0
        out = capsys.readouterr().out
        assert "Short aliases:" in out  # _print_quick_help rendered
