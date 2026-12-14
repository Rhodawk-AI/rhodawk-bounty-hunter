#!/usr/bin/env python3
"""
engine.py — Standalone RhodawkAI Bounty Hunter CLI
Works WITHOUT Claude Code or any AI subscription.

Providers (auto-detected, first available wins):
  FREE:  ollama   — local model, zero cost
                    install: curl -fsSL https://ollama.ai/install.sh | sh
                    then:    ollama pull qwen2.5:14b
         groq     — cloud free tier (fast), set GROQ_API_KEY
                    get key: https://console.groq.com
         deepseek — very cheap cloud,       set DEEPSEEK_API_KEY
                    get key: https://platform.deepseek.com
  PAID:  claude   — set ANTHROPIC_API_KEY
         openai   — set OPENAI_API_KEY
         grok     — set XAI_API_KEY
         openrouter — multi-model gateway, set OPENROUTER_API_KEY
                    get key: https://openrouter.ai/keys
         orcarouter — multi-model gateway, set ORCAROUTER_API_KEY
                    get key: https://www.orcarouter.ai
         litellm    — 100+ provider gateway (SDK), routes by "provider/model"
                    prefix using each provider's own key; or set
                    LITELLM_API_KEY/LITELLM_API_BASE for a LiteLLM proxy
                    docs: https://docs.litellm.ai
         requesty   - multi-model gateway, set REQUESTY_API_KEY
                    get key: https://app.requesty.ai/api-keys
                    docs: https://docs.requesty.ai
         nvidia     — NVIDIA NIM (hosted or self-hosted), set NVIDIA_API_KEY
                    get key: https://build.nvidia.com
                    base URL: NVIDIA_NIM_BASE_URL
                    (default https://integrate.api.nvidia.com/v1)

Usage:
  rhodawk setup                        one-time config wizard
  rhodawk recon  <target>              recon + AI surface analysis
  rhodawk hunt   <target>              full hunt pipeline
  rhodawk validate "<finding>"         7-Question Gate on a finding
  rhodawk report [--findings-dir DIR]  write submission-ready report
  rhodawk chain  [--findings-dir DIR]  build A->B->C exploit chain
  rhodawk triage "<finding>"           fast triage (pass/kill/downgrade)
  rhodawk chat                         interactive Q&A shell
  rhodawk models                       list available models
  rhodawk status                       show hunt status
  rhodawk providers                    show all providers + API key status
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
try:
    from rhodawk._compat import get_env, ensure_home_migrated
    from rhodawk.tools.credentials import redact_env_for_scanners, safe_scanner_env
except ImportError:  # flat / script execution — resolve package dir
    import os as _compat_os, sys as _compat_sys
    _compat_dir = _compat_os.path.abspath(__file__)
    for _ in range(1):
        _compat_dir = _compat_os.path.dirname(_compat_dir)
    if _compat_dir not in _compat_sys.path:
        _compat_sys.path.insert(0, _compat_dir)
    from _compat import get_env, ensure_home_migrated
    try:  # package layout (rhodawk/ on sys.path)
        from tools.credentials import redact_env_for_scanners, safe_scanner_env
    except ImportError:
        from credentials import redact_env_for_scanners, safe_scanner_env

# ── Paths ──────────────────────────────────────────────────────────────────────
HERE     = Path(__file__).resolve().parent  # resolve symlink first so /usr/local/bin/rhodawk -> repo dir
AGENTS   = HERE / "agents"
TOOLS    = HERE / "tools"
# Writable output goes under a user data home, not the install dir, so the tool
# works whether it runs from a git clone or a read-only pip install.
# Override with RHODAWK_HOME; defaults to ~/.rhodawk. The install/source
# directory is deliberately NOT used as a fallback: honoring writability of
# HERE made a plain `pytest` run (and any hunt from a git clone) write
# recon/findings/reports into the source tree, which then leaked into built
# wheels (release audit R-01).
def _data_home():
    import os
    env = get_env("RHODAWK_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".rhodawk"

DATA_HOME = _data_home()
RECON    = DATA_HOME / "recon"
FINDINGS = DATA_HOME / "findings"
REPORTS  = DATA_HOME / "reports"
# v2.1.4 Bug #19: config.json honors $RHODAWK_HOME like every other runtime
# write (RECON/FINDINGS/REPORTS above) — the hardcoded Path.home() path made
# isolated RHODAWK_HOME runs still read/write ~/.rhodawk/config.json.
CONFIG   = DATA_HOME / "config.json"


# ── Colors ─────────────────────────────────────────────────────────────────────
GREEN  = "\033[0;32m"
CYAN   = "\033[0;36m"
YELLOW = "\033[1;33m"
RED    = "\033[0;31m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
NC     = "\033[0m"


def ok(msg):   print(f"{GREEN}{BOLD}[+]{NC} {msg}")
def info(msg): print(f"{CYAN}{BOLD}[*]{NC} {msg}")
def warn(msg): print(f"{YELLOW}{BOLD}[!]{NC} {msg}")
def err(msg):  print(f"{RED}{BOLD}[-]{NC} {msg}")


def header(title: str):
    width = max(len(title) + 4, 60)
    print(f"\n{BOLD}{'═' * width}{NC}")
    print(f"{BOLD}  {title}{NC}")
    print(f"{BOLD}{'═' * width}{NC}\n")


def _config_file_path() -> Path:
    """v2.2.2 P2 parity: $RHODAWK_CONFIG_FILE overrides the config.json path
    for BOTH engine.py reads/writes (load_config / save_config / `rhodawk
    setup`) and brain.py's provider loader, which already honored it — the
    two modules now always agree on ONE config path."""
    env = os.environ.get("RHODAWK_CONFIG_FILE", "").strip()
    return Path(env).expanduser() if env else CONFIG


def load_config() -> dict:
    cfg_path = _config_file_path()
    if cfg_path.exists():
        try:
            return json.loads(cfg_path.read_text())
        except json.JSONDecodeError as e:
            warn(f"Corrupted config file {cfg_path}, using defaults: {e}")
        except OSError as e:
            warn(f"Could not read config file {cfg_path}: {e}")
    return {}


def save_config(cfg: dict):
    # The config can hold API keys. write_text() would create the file under
    # the process umask (often 0o644) and only chmod afterward, leaving a brief
    # world-readable window on a multi-user host. Create it 0o600 from the
    # start (and tighten the dir), then chmod in case it pre-existed.
    cfg_path = _config_file_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(cfg_path.parent, 0o700)
    except OSError:
        pass
    fd = os.open(str(cfg_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(cfg, indent=2))
        # QA Stage 2-4 (Fix 4): POSIX text files end with a newline — a bare
        # `}` EOF made the config diff-versus-pretty-print tooling and shell
        # consumers (cat/jq pipelines) treat the file as truncated.
        f.write("\n")
    os.chmod(cfg_path, 0o600)


COMMAND_ALIASES = {
    "setup": {"setup", "init"},
    "login": {"login", "auth"},
    "providers": {"providers", "p"},
    "models": {"models", "m"},
    "status": {"status", "s"},
    "chat": {"chat", "ask"},
    "recon": {"recon", "r"},
    "hunt": {"hunt", "h"},
    "validate": {"validate", "v"},
    "triage": {"triage", "t"},
    "report": {"report", "rep"},
    "chain": {"chain", "c"},
    "doctor": {"doctor"},
    "telemetry": {"telemetry", "telem"},
    "scope-compile": {"scope-compile", "sc"},
    "mcp": {"mcp"},
    "proxy": {"proxy"},
}


# QA Batches 1-5 (Issue 1): the single alias -> canonical map. argparse
# records whatever the user TYPED in args.command ("init", "p", "r", ...),
# and the hand-maintained dispatch/quiet tables had drifted — 10 of the 14
# registered aliases silently printed top-level --help and exited 0 without
# executing anything. Canonicalize args.command through THIS map immediately
# after parse_args() so every consumer (quiet_cmds, banner suppression,
# dispatch) sees the canonical name and future aliases can never drift again.
_ALIAS_TO_CANONICAL = {alias: canon
                       for canon, aliases in COMMAND_ALIASES.items()
                       for alias in aliases}


def canonical_command(name):
    """Normalize a registered CLI alias to its canonical command name.

    Unknown names pass through unchanged (e.g. None / a not-yet-registered
    token), so callers stay safe during parser construction."""
    return _ALIAS_TO_CANONICAL.get(name, name)


# ── Provider registry (v2.1.2 — single source of truth for `setup`) ───────────
# Canonical ids + accepted aliases, shared by the `setup --provider` argparse
# choices and the non-interactive validation. `nim` / `nvidia-nim` normalize
# to `nvidia`; the Gemini family falls back to `antigravity` when no
# GEMINI_API_KEY is set (the same rule the interactive wizard applies).
PROVIDER_CHOICES = (
    "ollama", "groq", "deepseek", "claude", "openai", "grok",
    "openrouter", "orcarouter", "litellm", "requesty",
    "nvidia", "nim", "nvidia-nim",
    "gemini", "gemini-oauth", "google-oauth", "antigravity", "agy",
    # BUG-005 (v2.3.3 QA): cerebras + mistral are documented in README.md
    # (2 of the 14 providers) and fully wired in brain.py (_init_provider,
    # PROVIDER_KEY_ENV, PROVIDER_PRIORITY, DEFAULT_MODELS) and
    # agent_providers.py — but they were missing here, so `rhodawk setup
    # --provider cerebras|mistral` was rejected and `rhodawk providers`
    # omitted them.
    "cerebras", "mistral",
)
_NIM_PROVIDER_ALIASES = {"nim", "nvidia-nim", "nvidia_nim"}
_GEMINI_PROVIDER_FAMILY = {"gemini", "gemini-oauth", "google-oauth", "agy"}


def _print_quick_help():
    print(textwrap.dedent("""
    RhodawkAI Bounty Hunter — fast commands

    rhodawk help                 Show full help
    rhodawk setup                Configure your AI provider
    rhodawk recon target.com     Map the attack surface
    rhodawk hunt target.com      Run the full hunt pipeline
    rhodawk validate "finding"   Run the 7-Question Gate
    rhodawk report               Write a submission-ready report
    rhodawk status               Show pipeline status

    Short aliases:
      init=setup   p=providers   m=models   s=status   r=recon
      h=hunt       v=validate    t=triage   rep=report   c=chain
    """).strip())


_KNOWN_COMMANDS = (set().union(*COMMAND_ALIASES.values()) | set(COMMAND_ALIASES)
                   | {"mcp"})


def _normalize_cli_argv(argv: list[str]) -> list[str]:
    if not argv:
        return argv
    # Step 1A shorthand: `rhodawk <target> -recon` / `--recon` is exactly
    # `rhodawk recon <target>`. All later flags forward identically because
    # the rewritten argv flows through the same parser.
    if (len(argv) >= 2 and not argv[0].startswith("-")
            and argv[0] not in _KNOWN_COMMANDS
            and argv[1] in ("-recon", "--recon")):
        argv = ["recon", argv[0], *argv[2:]]
    if argv[0] in {"help", "-help"}:
        return ["--help", *argv[1:]]
    return ["--help" if item == "-help" else item for item in argv]


def load_agent_prompt(agent_name: str) -> str:
    """Read agents/<name>.md, strip YAML frontmatter, return body as system prompt."""
    md = AGENTS / f"{agent_name}.md"
    if not md.exists():
        return ""
    text = md.read_text()
    if text.startswith("---"):
        end = text.find("---", 3)
        if end != -1:
            text = text[end + 3:].lstrip()
    return text.strip()


def _import_brain():
    """Import Brain and LLMClient from brain.py."""
    sys.path.insert(0, str(HERE))
    try:
        from brain import Brain, LLMClient  # noqa: PLC0415
        return Brain, LLMClient
    except ImportError as e:
        err(f"Could not import brain.py: {e}")
        sys.exit(1)


def _configured_model(cfg: dict, provider: str | None) -> str | None:
    """Resolve a model override from env or the per-provider saved config."""
    if os.environ.get("BRAIN_MODEL"):
        return os.environ["BRAIN_MODEL"]
    models = cfg.get("models", {})
    if isinstance(models, dict) and provider:
        return models.get(provider) or None
    return None


def _get_client(provider: str | None = None, quiet: bool = False):
    """Return an LLMClient, applying saved config if no env override.

    quiet=True suppresses provider-probe noise (e.g. "[Brain] Ollama
    connection failed ...") for passive inspections like `rhodawk status`,
    where a refused local Ollama probe on a fresh machine is expected, not
    an actionable error."""
    _, LLMClient = _import_brain()
    cfg = load_config()
    provider = provider or os.environ.get("BRAIN_PROVIDER") or cfg.get("provider")
    if provider:
        os.environ["BRAIN_PROVIDER"] = provider
    model = _configured_model(cfg, provider)
    if model:
        os.environ["BRAIN_MODEL"] = model
    return LLMClient(provider, model=model, quiet=quiet)


def _get_brain(provider: str | None = None):
    """Return a Brain instance."""
    Brain, _ = _import_brain()
    cfg = load_config()
    provider = provider or os.environ.get("BRAIN_PROVIDER") or cfg.get("provider")
    if provider:
        os.environ["BRAIN_PROVIDER"] = provider
    model = _configured_model(cfg, provider)
    if model:
        os.environ["BRAIN_MODEL"] = model
    return Brain(model=model, provider=provider)


def _kill_process_tree(proc: "subprocess.Popen") -> None:
    """Terminate a Popen and its WHOLE process group (SIGTERM, then SIGKILL).

    v2.3.2: scanner phases run under bash wrappers whose tool grandchildren
    inherit the stdout pipe — killing only the wrapper (the old
    ``proc.kill()``) orphaned the scanners and let the drain read block on a
    pipe that was still open. The child is spawned with
    ``start_new_session=True`` so a single ``killpg`` reaches the tree."""
    import signal as _signal
    import time as _time
    try:
        os.killpg(os.getpgid(proc.pid), _signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass
        return
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(os.getpgid(proc.pid), _signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _run_shell(cmd: list[str], cwd: str | None = None, timeout: int = 3600,
               env: dict | None = None, full_env: bool = False) -> tuple[bool, str]:
    """Run a command with live output, return (success, combined_output).
    Takes an argv list, not a shell string — see
    SECURITY-REVIEW-2026-08-22.md finding #5 for why shell=True with
    f-string-interpolated targets was a command injection bug.
    `env`, when given, is merged over the current environment — EXCEPT when
    `full_env=True`, where `env` IS the child's complete environment. The
    scanner spawns (cmd_recon/cmd_hunt) pass full_env=True with an env that
    went through tools.credentials.redact_env_for_scanners(): vault/platform/
    LLM secrets must not reach scanner subprocesses (mission fix 4), which a
    merge could never achieve.

    v2.3.2 hang/orphan fix: output is drained by a daemon thread and the
    wall-clock deadline bounds the child's TOTAL lifetime — the old
    ``for line in proc.stdout:`` + ``proc.wait(timeout=...)`` pattern could
    block FOREVER on a silent child (the timeout only started after EOF),
    and the timeout path killed only the bash wrapper, leaking every tool
    grandchild. The child now runs in its own process group and the
    timeout/error paths call :func:`_kill_process_tree`."""
    proc_env = env if (env is not None and full_env) else (
        {**os.environ, **env} if env else None)
    proc = None
    try:
        proc = subprocess.Popen(
            cmd, shell=False, cwd=cwd or str(HERE), env=proc_env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            start_new_session=True,  # own group: killpg reaches grandchildren
        )

        import threading as _threading
        import time as _time

        lines: list[str] = []

        def _drain_stdout() -> None:
            try:
                for line in proc.stdout:  # type: ignore[union-attr]
                    print(line, end="", flush=True)
                    lines.append(line)
            except (ValueError, OSError):  # closed pipe on teardown
                pass

        _drain = _threading.Thread(target=_drain_stdout, daemon=True)
        _drain.start()

        deadline = _time.monotonic() + max(1, int(timeout))
        while True:
            remaining = deadline - _time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(cmd, timeout)
            try:
                proc.wait(timeout=min(remaining, 1.0))
                break
            except subprocess.TimeoutExpired:
                continue
        # Success path: give the drain thread 5s to see EOF. A grandchild
        # that inherited the pipe keeps it open — bound the join so we still
        # return promptly with the exit code.
        _drain.join(timeout=5)
        return proc.returncode == 0, "".join(lines)
    except subprocess.TimeoutExpired:
        if proc is not None:
            _kill_process_tree(proc)
        return False, "timed out"
    except Exception as e:
        if proc is not None and proc.poll() is None:
            _kill_process_tree(proc)
        return False, str(e)


# ── Commands ───────────────────────────────────────────────────────────────────

def _provider_default_model(provider: str) -> str | None:
    """The provider's default model (brain.LLMClient.DEFAULT_MODELS) used by
    non-interactive `setup --provider <p>` when --model is omitted. Ollama
    resolves dynamically at runtime; its static fallback matches brain.py's."""
    try:
        sys.path.insert(0, str(HERE))
        from brain import LLMClient  # noqa: PLC0415
        default = LLMClient.DEFAULT_MODELS.get(provider)
    except Exception:
        default = None
    return default or ("qwen2.5:14b" if provider == "ollama" else None)


def _cmd_setup_noninteractive(requested_provider, requested_model) -> None:
    """v2.1.2 parity path: persist provider/model with ZERO prompts, safe
    under `< /dev/null`.

    Validation happens BEFORE the config file is touched: an unknown
    provider prints a concise one-line error listing the valid choices and
    exits 2. (Argparse already enforces this for `setup --provider <p>` via
    the subparser choices; the global-flag form
    `rhodawk --provider <p> setup` bypasses the subparser, so it is
    re-validated here.) NVIDIA NIM aliases normalize to `nvidia`, an omitted
    --model falls back to the provider's default, and the load→mutate→save
    cycle preserves every other saved config field (rtw_home,
    chromium_path, API keys, ...).
    """
    provider = (requested_provider or "").strip().lower()
    if provider and provider not in PROVIDER_CHOICES:
        err(f"unknown provider '{provider}' — valid providers: "
            + ", ".join(PROVIDER_CHOICES))
        sys.exit(2)

    cfg = load_config()
    if not provider:
        # `setup --model <m>` alone: ride on the saved provider, if any.
        provider = str(cfg.get("provider") or "").lower()
        if not provider:
            err("setup --model requires --provider (none saved) — valid "
                "providers: " + ", ".join(PROVIDER_CHOICES))
            sys.exit(2)
    if provider in _NIM_PROVIDER_ALIASES:
        provider = "nvidia"
    if provider in _GEMINI_PROVIDER_FAMILY and not os.environ.get("GEMINI_API_KEY"):
        provider = "antigravity"
    if not requested_model:
        requested_model = _provider_default_model(provider)

    cfg["provider"] = provider
    if requested_model:
        if not isinstance(cfg.get("models"), dict):
            cfg["models"] = {}
        cfg.setdefault("models", {})[provider] = requested_model
    save_config(cfg)
    if provider == "ollama":
        # v2.1.4 Bug #11: keep the fast prompt-free persistence (0600, exit 0),
        # but a saved ollama provider that is not actually reachable (or whose
        # model is not pulled) used to fail SILENTLY at first LLM call. Probe
        # briefly (1.5s timeout, non-blocking) and WARN on stderr with the fix.
        _warn_ollama_reachability(requested_model)
    ok("Setup complete: provider=" + provider
       + (f" model={requested_model}" if requested_model else "")
       # B2-03: display the DYNAMIC config path — a bare CONFIG constant lied
       # whenever RHODAWK_CONFIG_FILE was set (the write went to the override,
       # the confirmation line pointed at ~/.rhodawk/config.json).
       + f" config={_config_file_path()}")


def _warn_ollama_reachability(model) -> None:
    """v2.1.4 Bug #11: short non-blocking reachability probe for a saved
    ollama provider. Never blocks or fails the setup run (exit stays 0);
    only emits an actionable [WARN] on stderr when Ollama is unreachable or
    the selected model is not pulled."""
    import urllib.request  # noqa: PLC0415
    try:
        with urllib.request.urlopen("http://localhost:11434/api/tags",
                                    timeout=1.5) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 — unreachable is a warning, not an error
        print(f"{YELLOW}{BOLD}[!]{NC} WARN: Ollama is not reachable at "
              "http://localhost:11434 — the saved ollama provider will fail "
              "at the first LLM call.", file=sys.stderr)
        print(f"{YELLOW}    Fix: start it with `ollama serve`, pull a model "
              f"(`ollama pull {model or 'qwen2.5:14b'}`), or pick another "
              "provider: rhodawk setup --provider <p>", file=sys.stderr)
        return
    names = [str(m.get("name") or m.get("model") or "")
             for m in (payload.get("models") or []) if isinstance(m, dict)]
    if model and not any(n == model or n.split(":")[0] == model.split(":")[0]
                         for n in names):
        print(f"{YELLOW}{BOLD}[!]{NC} WARN: Ollama is running but model "
              f"'{model}' is not pulled — the first LLM call will fail.",
              file=sys.stderr)
        print(f"{YELLOW}    Fix: ollama pull {model}", file=sys.stderr)


def _wizard_input(prompt: str, default: str | None = "") -> str:
    """QA Batch 2 (B2-01): input() for the interactive setup wizard that can
    never crash the CLI. EOF (piped/closed stdin, `rhodawk setup < /dev/null`)
    and Ctrl-C degrade to `default`; default=None reports a clean actionable
    error and exits 2 (mirrors cmd_login's non-TTY guard) — never an
    unhandled EOFError traceback."""
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        if default is None:
            err("setup input cancelled (EOF / Ctrl-C) — run: "
                "rhodawk setup --provider <p> --model <m>  (zero-prompt form)")
            sys.exit(2)
        return default


def cmd_setup(args):
    """Interactive setup wizard (or non-interactive with explicit flags).

    v2.1.2: `rhodawk setup --provider <p> [--model <m>]` — and the
    global-flag form `rhodawk --provider <p> --model <m> setup` — persist
    provider/model with ZERO wizard prompts (safe under `< /dev/null`): the
    provider is validated against PROVIDER_CHOICES, aliases normalize, the
    choice lands in config.json with every other saved field preserved, a
    single confirmation line is printed and the process exits 0. The
    TTY-gated credential bootstrap below runs in BOTH modes (it is skipped
    automatically on non-TTY stdin, so `< /dev/null` stays prompt-free);
    without explicit flags the interactive wizard proceeds exactly as
    before."""
    requested_provider = (
        getattr(args, "setup_provider", None)
        or getattr(args, "provider", None)
    )
    requested_model = (
        getattr(args, "setup_model", None)
        or getattr(args, "model", None)
    )
    flag_driven = bool(requested_provider or requested_model)

    if not flag_driven:
        header("RhodawkAI Bounty Hunter Setup")

    # ── Multi-platform credential bootstrap (Commit 1) ─────────────────────
    # Configure every supported platform/tool credential (HackerOne,
    # Bugcrowd, Intigriti, YesWeHack, PDCP, Chaos, LLM keys) before the
    # provider wizard, so recon + platform tools leave setup fully wired.
    # Skipped on non-TTY stdin (CI / piped runs) — run
    # `python3 -m rhodawk.tools.credentials --setup` instead.
    _run_onboarding = None
    try:
        sys.path.insert(0, str(HERE))
        from tools.credentials import run_interactive_onboarding as _run_onboarding  # noqa: PLC0415
    except ImportError:
        try:
            from credentials import run_interactive_onboarding as _run_onboarding  # noqa: PLC0415
        except ImportError:
            _run_onboarding = None
    # v2.3.2 (fix 15): flag-driven setup is GENUINELY non-interactive — the
    # 15-field credential onboarding used to run BEFORE the flag-driven
    # early return whenever stdin was a TTY, so the README's documented
    # `rhodawk setup --provider nvidia --model ...` prompted through the
    # whole vault wizard on any real terminal. The onboarding is now
    # strictly wizard mode; flag mode prints the opt-in hint instead.
    if not flag_driven and _run_onboarding is not None:
        if sys.stdin.isatty():
            try:
                _run_onboarding()
            except Exception as exc:
                warn(f"credential bootstrap failed: {exc}")
            print()
        else:
            info("Skipping interactive credential bootstrap (no TTY) — run later:")
            info("  rhodawk setup")
    elif flag_driven:
        info("Flag-driven setup: credential-vault onboarding skipped "
             "(run plain `rhodawk setup` any time to configure the "
             "platform credential vault interactively).")

    if flag_driven:
        # v2.1.2 parity path: explicit --provider/--model flags persist
        # with zero wizard prompts and exit 0 (see _cmd_setup_noninteractive).
        _cmd_setup_noninteractive(requested_provider, requested_model)
        return

    providers = {
        "1":  ("ollama",     "Ollama     (local, FREE)       — needs ollama running locally"),
        "2":  ("groq",       "Groq       (cloud, FREE tier)  — needs GROQ_API_KEY"),
        "3":  ("deepseek",   "DeepSeek   (cloud, very cheap)— needs DEEPSEEK_API_KEY"),
        "4":  ("claude",     "Claude     (paid)              — needs ANTHROPIC_API_KEY"),
        "5":  ("openai",     "OpenAI     (paid)              — needs OPENAI_API_KEY"),
        "6":  ("grok",       "Grok/xAI   (paid)              — needs XAI_API_KEY"),
        "7":  ("openrouter", "OpenRouter (multi-model)       — needs OPENROUTER_API_KEY"),
        "8":  ("orcarouter", "OrcaRouter (multi-model)       — needs ORCAROUTER_API_KEY"),
        "9":  ("litellm",     "LiteLLM     (100+ providers)    — uses per-provider keys or LITELLM_API_KEY"),
        "10": ("requesty",    "Requesty    (multi-model)       — needs REQUESTY_API_KEY"),
        "11": ("antigravity", "Antigravity / Gemini (Google OAuth — Gemini AI)"),
        # B2-01: the menu jumped 11 -> 13 (no entry 12) — nvidia is now "12" so
        # the keys are strictly sequential 1..12.
        "12": ("nvidia",     "NVIDIA NIM (hosted / self-hosted) — needs NVIDIA_API_KEY"),
        # BUG-005 (v2.3.3 QA): cerebras + mistral were documented and wired in
        # brain.py/agent_providers.py but absent from the wizard menu.
        "13": ("cerebras",   "Cerebras   (hosted, fast)       — needs CEREBRAS_API_KEY"),
        "14": ("mistral",    "Mistral    (hosted)            — needs MISTRAL_API_KEY"),
    }

    requested_provider = (
        getattr(args, "setup_provider", None)
        or getattr(args, "provider", None)
    )
    if requested_provider:
        provider = requested_provider.lower()
        info(f"Selected provider: {provider}")
    else:
        # B2-01: the interactive backend menu crashed `rhodawk setup < /dev/null`
        # with an unhandled EOFError right after the clean "no TTY" onboarding
        # note — mirror cmd_login: no terminal means the wizard cannot run.
        if not sys.stdin.isatty():
            err("interactive setup needs a terminal — stdin is not a TTY, "
                "so the backend menu would EOF (this run made no changes).")
            info("Non-interactive alternative: rhodawk setup --provider <p> "
                 "--model <m>  (e.g. rhodawk setup --provider ollama "
                 "--model qwen2.5:14b)")
            sys.exit(2)
        print("Choose your AI backend:\n")
        for k, (_, desc) in providers.items():
            print(f"  {k:>2}) {desc}")
        print()

        choice = _wizard_input("Enter number [1]: ", default=None) or "1"
        provider = providers.get(choice, ("ollama", ""))[0]

    # NVIDIA NIM aliases normalize to the canonical provider id.
    if provider in ("nim", "nvidia-nim", "nvidia_nim"):
        provider = "nvidia"

    if provider in ("gemini", "gemini-oauth", "google-oauth", "agy") and not os.environ.get("GEMINI_API_KEY"):
        provider = "antigravity"

    requested_model = (
        getattr(args, "setup_model", None)
        or getattr(args, "model", None)
    )

    cfg = load_config()
    cfg["provider"] = provider

    env_map = {
        "groq":       "GROQ_API_KEY",
        "deepseek":   "DEEPSEEK_API_KEY",
        "claude":     "ANTHROPIC_API_KEY",
        "openai":     "OPENAI_API_KEY",
        "grok":       "XAI_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "orcarouter": "ORCAROUTER_API_KEY",
        "requesty":   "REQUESTY_API_KEY",
        "nvidia":     "NVIDIA_API_KEY",
        "gemini":     "GEMINI_API_KEY",
        # BUG-005 (v2.3.3 QA): the wizard must also export the vault keys of
        # the newly wired cerebras + mistral providers.
        "cerebras":   "CEREBRAS_API_KEY",
        "mistral":    "MISTRAL_API_KEY",
    }

    if provider == "antigravity":
        sys.path.insert(0, str(HERE))
        from tools.google_oauth import (
            ANTIGRAVITY_MODEL_LABELS,
            get_valid_credentials,
            interactive_google_oauth_login,
            resolve_antigravity_model,
        )
        creds = get_valid_credentials()
        if creds and creds.get("access_token"):
            email = creds.get("email") or "Google Account"
            ok(f"Google OAuth session active: {email}")
            if not requested_provider and sys.stdin.isatty():
                relogin = _wizard_input("Login with another Google account? (y/N): ", default="n").lower()
                if relogin.startswith("y"):
                    no_browser = _wizard_input("Use manual authorization code instead of browser? (y/N): ", default="").startswith("y")
                    creds = interactive_google_oauth_login(no_browser=no_browser)
                    ok(f"Google OAuth login successful: {creds.get('email', 'authenticated')}")
        elif not requested_provider and sys.stdin.isatty():
            do_oauth = _wizard_input("Sign in with Google OAuth in browser now? (Y/n): ", default="n").strip().lower()
            if not do_oauth.startswith("n"):
                no_browser = _wizard_input("Use manual copy-paste code instead of opening browser? (y/N): ", default="").startswith("y")
                try:
                    creds = interactive_google_oauth_login(no_browser=no_browser)
                    ok(f"Google OAuth login successful: {creds.get('email', 'authenticated')}")
                except Exception as exc:
                    warn(f"Browser OAuth skipped ({exc}) — using active Antigravity CLI session")

    elif provider in env_map:
        env_var = env_map[provider]
        existing = os.environ.get(env_var, "")
        print(f"\nEnter {env_var} (blank = keep existing): ", end="")
        try:
            api_key = input().strip()
        except (EOFError, KeyboardInterrupt):
            # Non-interactive `setup --provider <p> --model <m>`: keep whatever
            # the environment (or an earlier setup) already configured instead
            # of crashing with an EOFError traceback.
            api_key = ""
        if api_key:
            cfg[env_var] = api_key
            os.environ[env_var] = api_key
        elif existing:
            info(f"Using existing {env_var} from environment")
        else:
            warn(f"No {env_var} set — provider may not work")

    # NVIDIA NIM: optional endpoint override for self-hosted / regional NIM
    # deployments (the hosted default is applied in brain.py when unset).
    if provider == "nvidia":
        shown = (os.environ.get("NVIDIA_NIM_BASE_URL", "")
                 or cfg.get("NVIDIA_NIM_BASE_URL", "")
                 or "https://integrate.api.nvidia.com/v1")
        try:
            nim_base = input(f"\nEnter NVIDIA_NIM_BASE_URL (blank = {shown}): ").strip()
        except (EOFError, KeyboardInterrupt):
            nim_base = ""
        if nim_base:
            cfg["NVIDIA_NIM_BASE_URL"] = nim_base
            os.environ["NVIDIA_NIM_BASE_URL"] = nim_base
        elif cfg.get("NVIDIA_NIM_BASE_URL"):
            os.environ.setdefault("NVIDIA_NIM_BASE_URL", cfg["NVIDIA_NIM_BASE_URL"])

    # Test connection
    info("Testing connection...")
    _, LLMClient = _import_brain()
    if provider in env_map and cfg.get(env_map[provider]):
        os.environ[env_map[provider]] = cfg[env_map[provider]]

    client = LLMClient(provider)
    if client.available:
        ok(f"Connected: {client.description}")
        selected_model = None
        if provider == "ollama":
            models = client.list_models()
            if models:
                if requested_model:
                    if requested_model not in models:
                        err(f"Ollama model '{requested_model}' is not installed")
                        print("  Available models:")
                        for model_name in models:
                            print(f"    {model_name}")
                        print(f"  Install it with: ollama pull {requested_model}")
                        return
                    selected_model = requested_model
                else:
                    saved_models = cfg.get("models", {})
                    current = saved_models.get("ollama") if isinstance(saved_models, dict) else None
                    default_index = models.index(current) + 1 if current in models else 1
                    print("\nChoose the Ollama model RhodawkAI Bounty Hunter should use:\n")
                    for index, model_name in enumerate(models, start=1):
                        marker = " (current)" if model_name == current else ""
                        print(f"  {index}) {model_name}{marker}")
                    choice = _wizard_input(f"\nEnter number [{default_index}]: ",
                                           default=str(default_index))
                    try:
                        selected_model = models[int(choice or default_index) - 1]
                    except (ValueError, IndexError):
                        warn("Invalid model choice — using the default selection")
                        selected_model = models[default_index - 1]
                if not isinstance(cfg.get("models"), dict):
                    cfg["models"] = {}
                cfg.setdefault("models", {})["ollama"] = selected_model
                os.environ["BRAIN_MODEL"] = selected_model
                ok(f"Selected model: {selected_model}")
            else:
                warn("No local Ollama models found — pull one, then run setup again")
        elif provider == "antigravity" and not requested_model and sys.stdin.isatty():
            sys.path.insert(0, str(HERE))
            from tools.google_oauth import ANTIGRAVITY_MODEL_LABELS, resolve_antigravity_model
            models = client.list_models()
            if models:
                saved_models = cfg.get("models", {})
                current = saved_models.get(provider) if isinstance(saved_models, dict) else None
                if current:
                    current = resolve_antigravity_model(current)
                default_index = models.index(current) + 1 if current in models else 1
                print("\nChoose the Antigravity / Gemini model RhodawkAI Bounty Hunter should use:\n")
                for index, model_name in enumerate(models, start=1):
                    label = ANTIGRAVITY_MODEL_LABELS.get(model_name, "")
                    label_str = f" — {label}" if label else ""
                    marker = " (current)" if model_name == current else ""
                    print(f"  {index:>2}) {model_name:<25}{label_str}{marker}")
                choice = _wizard_input(f"\nEnter number [{default_index}]: ",
                                       default=str(default_index))
                try:
                    selected_model = models[int(choice or default_index) - 1]
                except (ValueError, IndexError):
                    selected_model = models[default_index - 1]
                if not isinstance(cfg.get("models"), dict):
                    cfg["models"] = {}
                cfg.setdefault("models", {})[provider] = selected_model
                os.environ["BRAIN_MODEL"] = selected_model
                ok(f"Selected model: {selected_model}")
        elif requested_model:
            if provider == "antigravity":
                sys.path.insert(0, str(HERE))
                from tools.google_oauth import resolve_antigravity_model
                requested_model = resolve_antigravity_model(requested_model)
            if not isinstance(cfg.get("models"), dict):
                cfg["models"] = {}
            cfg.setdefault("models", {})[provider] = requested_model
            os.environ["BRAIN_MODEL"] = requested_model
            selected_model = requested_model
            ok(f"Selected model: {selected_model}")

        save_config(cfg)
        ok(f"Config saved to {_config_file_path()}")  # B2-03: dynamic path (RHODAWK_CONFIG_FILE honored)
        # max_tokens >= 256: reasoning models (e.g. NVIDIA NIM nemotron) spend
        # budget on reasoning_content before emitting final content — a tiny
        # cap (10) makes the connectivity ping return an empty reply.
        reply = client.chat(selected_model, "You are a helpful assistant.",
                            "Reply with exactly: READY", max_tokens=256)
        ok(f"Model responded: {reply.strip()}" if reply else "Connected (no reply — pull a model if using Ollama)")
    else:
        if not requested_model:
            save_config(cfg)
            ok(f"Config saved to {_config_file_path()}")  # B2-03: dynamic path (RHODAWK_CONFIG_FILE honored)
        else:
            warn("Configuration was not changed because the requested model could not be verified")
        err(f"Provider '{provider}' not available")
        if provider == "ollama":
            print(f"\n  {YELLOW}Install Ollama:{NC}")
            print("    curl -fsSL https://ollama.ai/install.sh | sh")
            print("    ollama pull qwen2.5:14b")
        elif provider in env_map:
            print(f"\n  {YELLOW}Set API key:{NC}  export {env_map[provider]}=your_key_here")


def cmd_login(args):
    """Google OAuth 2.0 login / status / logout for Gemini AI Pro."""
    header("Google OAuth — Gemini AI Pro")
    sys.path.insert(0, str(HERE))
    from tools.google_oauth import (
        RHODAWK_OAUTH_FILE,
        clear_oauth_credentials,
        get_valid_credentials,
        interactive_google_oauth_login,
    )

    if getattr(args, "logout", False):
        if clear_oauth_credentials():
            ok(f"Removed saved Google OAuth credentials ({RHODAWK_OAUTH_FILE})")
        else:
            info("No saved Google OAuth credentials to remove.")
        return

    if getattr(args, "status", False):
        creds = get_valid_credentials()
        if creds and creds.get("access_token"):
            email = creds.get("email") or "authenticated"
            tier = creds.get("user_tier_name") or creds.get("user_tier") or "Gemini AI Pro"
            proj = creds.get("project_id") or "auto"
            ok(f"Google OAuth active: {email}")
            info(f"Tier: {tier} | Project: {proj}")
            info(f"Credentials file: {creds.get('_source_path', RHODAWK_OAUTH_FILE)}")
        else:
            warn("Not logged in with Google OAuth. Run: rhodawk login")
        return

    # v2.1.4 Bug #7: interactive OAuth can never complete without a terminal —
    # `rhodawk login < /dev/null` used to hang forever with no prompt. Fail
    # fast (exit 2) with the actionable alternatives instead. --status and
    # --logout stay non-interactive-safe (handled above).
    if not sys.stdin.isatty():
        err("rhodawk login requires an interactive terminal for the Google "
            "OAuth consent flow — stdin is not a TTY, so the browser/consent "
            "prompt would hang forever (this run made no network requests).")
        info("Check saved credentials:    rhodawk login --status")
        info("Remove saved credentials:   rhodawk login --logout")
        info("Non-interactive alternative: rhodawk setup --provider <p> "
             "--model <m>  (API-key providers, e.g. groq / openai / claude / "
             "deepseek / nvidia)")
        sys.exit(2)

    no_browser = bool(getattr(args, "no_browser", False))
    try:
        creds = interactive_google_oauth_login(no_browser=no_browser)
    except Exception as exc:
        err(f"Google OAuth login failed: {exc}")
        sys.exit(1)

    email = creds.get("email") or "Google Account"
    tier = creds.get("user_tier_name") or creds.get("user_tier") or "Gemini AI Pro (Antigravity)"
    ok(f"Logged in as: {email} ({tier})")
    ok(f"Credentials saved to: {RHODAWK_OAUTH_FILE}")

    cfg = load_config()
    cfg["provider"] = "antigravity"
    cfg.setdefault("models", {})["antigravity"] = (
        getattr(args, "model", None) or cfg.get("models", {}).get("antigravity") or "gemini-4-argon-high"
    )
    save_config(cfg)
    ok(f"Active provider set to 'antigravity' (model: {cfg['models']['antigravity']})")


def cmd_providers(args):
    """Show all providers and API key status."""
    import shutil
    _, LLMClient = _import_brain()
    cfg = load_config()
    saved = cfg.get("provider", "")
    if saved in ("gemini", "gemini-oauth", "google-oauth", "agy") and not os.environ.get("GEMINI_API_KEY"):
        saved = "antigravity"

    sys.path.insert(0, str(HERE))
    try:
        from tools.google_oauth import load_oauth_credentials
        oauth_creds = load_oauth_credentials()
    except Exception:
        oauth_creds = None

    env_map = {
        "ollama":       None,
        "antigravity":  None,
        "groq":         "GROQ_API_KEY",
        "deepseek":     "DEEPSEEK_API_KEY",
        "claude":       "ANTHROPIC_API_KEY",
        "openai":       "OPENAI_API_KEY",
        "grok":         "XAI_API_KEY",
        "openrouter":   "OPENROUTER_API_KEY",
        "orcarouter":   "ORCAROUTER_API_KEY",
        "requesty":     "REQUESTY_API_KEY",
        # B2-04: litellm + gemini are supported (setup/--help advertise them,
        # brain.py auto-detect walks them, doctor checks GEMINI_API_KEY) but
        # the providers table omitted them entirely. LiteLLM is an OpenAI-
        # compatible proxy: LITELLM_API_KEY, or a per-provider key (e.g.
        # MISTRAL_API_KEY / CEREBRAS_API_KEY) that brain.py forwards through
        # the proxy. gemini = direct Google API key.
        "litellm":      "LITELLM_API_KEY",
        "gemini":       "GEMINI_API_KEY",
        "nvidia":       "NVIDIA_API_KEY",
        # BUG-005 (v2.3.3 QA): cerebras + mistral were supported by brain.py
        # and the agent but missing from the providers table.
        "cerebras":     "CEREBRAS_API_KEY",
        "mistral":      "MISTRAL_API_KEY",
    }
    tier = {
        "ollama":       "FREE (local)",
        "antigravity":  "Gemini AI Pro",
        "groq":         "FREE tier",
        "deepseek":     "cheap",
        "claude":       "paid",
        "openai":       "paid",
        "grok":         "paid",
        "openrouter":   "subscription",
        "orcarouter":   "subscription",
        "requesty":     "pay-as-you-go",
        "litellm":      "proxy (100+ providers)",
        "gemini":       "pay-as-you-go",
        "nvidia":       "pay-as-you-go",
        # BUG-005 (v2.3.3 QA): cerebras + mistral rows in the providers table.
        "cerebras":     "pay-as-you-go",
        "mistral":      "pay-as-you-go",
    }

    print(f"\n  {'PROVIDER':<14} {'TIER':<16} {'STATUS':<22} {'NOTE'}")
    print(f"  {'─'*14} {'─'*16} {'─'*22} {'─'*30}")

    for prov, env_var in env_map.items():
        if prov == "antigravity":
            agy_bin = os.environ.get("AGY_BIN") or shutil.which("agy") or str(Path.home() / ".local" / "bin" / "agy")
            email = (oauth_creds or {}).get("email")
            if agy_bin and os.path.isfile(agy_bin) and os.access(agy_bin, os.X_OK):
                status = f"{GREEN}OAuth ready{NC}"
                note = f"{email} (Google OAuth)" if email else "Google OAuth / agy"
            else:
                status = f"{RED}not installed{NC}"
                note = "install Antigravity CLI"
        elif env_var:
            key_set = bool(os.environ.get(env_var) or cfg.get(env_var))
            status  = f"{GREEN}key set{NC}" if key_set else f"{RED}no key{NC}"
            note    = env_var if not key_set else ""
        else:
            try:
                import urllib.request
                urllib.request.urlopen("http://localhost:11434", timeout=1)
                status = f"{GREEN}running{NC}"
                note   = ""
            except Exception:
                status = f"{YELLOW}not running{NC}"
                note   = "ollama serve"

        marker = f" {BOLD}<- active{NC}" if prov == saved else ""
        print(f"  {BOLD}{prov:<14}{NC} {tier[prov]:<16} {status:<32} {DIM}{note}{NC}{marker}")

    print(f"\n  Config: {_config_file_path()}")  # B2-03: dynamic path
    print(f"  Change: rhodawk setup\n")


def cmd_models(args):
    """List available models for the active provider."""
    cfg = load_config()
    provider = getattr(args, "provider", None) or cfg.get("provider")
    client = _get_client(provider)
    if not client.available:
        # B2-05: `models` exited 0 when the active provider was unavailable —
        # inconsistent with `chat` (exit 1) and invisible to scripts. Exit 1
        # with the same actionable message.
        err(f"Provider '{client.provider}' not available. Run: rhodawk setup")
        sys.exit(1)
    models = client.list_models()
    info(f"Provider: {client.description}")
    selected = _configured_model(cfg, client.provider)
    if models:
        sys.path.insert(0, str(HERE))
        try:
            from tools.google_oauth import ANTIGRAVITY_MODEL_LABELS
        except Exception:
            ANTIGRAVITY_MODEL_LABELS = {}
        for m in models:
            label = ANTIGRAVITY_MODEL_LABELS.get(m, "")
            label_str = f" — {DIM}{label}{NC}" if label else ""
            marker = f" {BOLD}<- selected{NC}" if m == selected else ""
            print(f"  {GREEN}•{NC} {m:<25}{label_str}{marker}")
    else:
        warn("No models found")
        if client.provider == "ollama":
            print("  Pull a model: ollama pull qwen2.5:14b")


def _add_scope_args(parser) -> None:
    """Scope flags for subcommands that invoke recon_engine.sh. Forwarded
    verbatim to the script, whose reconFTW gap-fill adapter (Phases 1.5/5.5)
    enforces them fail-closed: reconFTW delegation never runs without explicit
    scope patterns or --no-scope-check."""
    parser.add_argument("--scope-domain", action="append", default=[],
                        help="In-scope pattern (repeat or comma-separate). The explicit "
                             "scope authority for recon/hunt when no compiled manifest "
                             "exists; delegated reconFTW phases fail closed without a "
                             "scope authority.")
    parser.add_argument("--scope-exclude", action="append", default=[],
                        help="Out-of-scope pattern (repeat or comma-separate).")
    parser.add_argument("--no-scope-check", action="store_true",
                        help="Opt out of the scope gate (local demo testing only).")
    parser.add_argument("--scope-manifest", dest="scope_manifest", default="",
                        help="Path to a compiled_scope.json manifest (v2.0.7): the "
                             "explicit scope authority, forwarded to recon_engine.sh "
                             "and exported as RHODAWK_SCOPE_MANIFEST for the scanner "
                             "children. Missing/tampered authority fails closed "
                             "immediately — it never falls back to auto-match.")


def _cli_pattern_values(raw_values) -> list[str]:
    """Normalize repeatable, comma-separable scope flag values ("a,b", "c")
    into one flat list of non-empty patterns."""
    out: list[str] = []
    for v in raw_values or []:
        for part in str(v).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def _scope_flag_args(args) -> list[str]:
    """Build the recon_engine.sh scope-forwarding argv fragment."""
    out: list[str] = []
    if getattr(args, "no_scope_check", False):
        out.append("--no-scope-check")
        return out
    for vals, flag in ((_cli_pattern_values(getattr(args, "scope_domain", [])),
                        "--scope-domain"),
                       (_cli_pattern_values(getattr(args, "scope_exclude", [])),
                        "--scope-exclude")):
        for part in vals:
            out += [flag, part]
    return out


def _js_crawl_args(args) -> list[str]:
    """Forward the opt-in --js-crawl flag to recon_engine.sh (Phase 5.75)."""
    return ["--js-crawl"] if getattr(args, "js_crawl", False) else []


def _resolve_scope_manifest_for(args, target) -> "tuple[str, str]":
    """Resolve the compiled scope manifest for recon/hunt (v2.0.7 P0).

    Uses the shared deterministic resolver in tools/scope_checker.py:
      (a) explicit --scope-manifest (missing/tampered -> fail closed),
      (b) $RHODAWK_SCOPE_MANIFEST (missing/tampered -> fail closed),
      (c) target-derived <RHODAWK_HOME>/recon/<dir>/scope/compiled_scope.json,
      (d) unique program-handle auto-match (prefers the primary copy over
          the mirror; ambiguity -> fail closed with an actionable message).

    Returns (manifest_path_or_"", block_message_or_""). A non-empty block
    message means the caller must abort BEFORE spawning anything — this is
    the fail-closed contract, never a fallback trigger.
    """
    explicit = (getattr(args, "scope_manifest", "") or "").strip()
    # PR47 (fix 4): explicit CLI --scope-domain/--scope-exclude patterns are
    # THEMSELVES an explicit authority (cmd_recon/cmd_hunt compile them into
    # a hash-verified ephemeral manifest). Auto-manifest discovery — which
    # loads EVERY manifest under $RHODAWK_HOME (target-derived + program-
    # handle auto-match) — must not run alongside it: unrelated programs'
    # manifests are neither globbed nor parsed, so a scoped run no longer
    # floods stderr with warnings from unrelated targets. An explicit
    # --scope-manifest or $RHODAWK_SCOPE_MANIFEST keeps its strict
    # precedence and fail-closed contract below.
    if (not explicit
            and not (os.environ.get("RHODAWK_SCOPE_MANIFEST") or "").strip()
            and _cli_pattern_values(getattr(args, "scope_domain", []))):
        return "", ""
    # v2.3.2 audit fix (Bug 2): --no-scope-check is the documented explicit
    # opt-out for local demo testing. Auto-manifest discovery — the
    # target-derived default location (c) and the program-handle auto-match
    # (d), which load EVERY manifest under $RHODAWK_HOME — must not run in
    # that mode: unrelated manifests are neither loaded (no :port//path
    # constraint WARNING noise) nor allowed to fail the run with the
    # multi-manifest disambiguation error (rc=3). Explicit authorities keep
    # their fail-closed contract: (a) --scope-manifest and (b)
    # $RHODAWK_SCOPE_MANIFEST are still honored here and still fail closed
    # when missing/tampered, and link-local/cloud metadata targets stay
    # blocked upstream regardless of this opt-out.
    if (getattr(args, "no_scope_check", False)
            and not explicit
            and not (os.environ.get("RHODAWK_SCOPE_MANIFEST") or "").strip()):
        return "", ""
    try:
        try:
            from rhodawk.tools.scope_checker import (
                resolve_scope_manifest, ScopeManifestResolutionError)
        except ImportError:  # flat / script execution layout
            tools_dir = Path(__file__).resolve().parent / "tools"
            if str(tools_dir) not in sys.path:
                sys.path.insert(0, str(tools_dir))
            from scope_checker import (
                resolve_scope_manifest, ScopeManifestResolutionError)
        path, _note = resolve_scope_manifest(
            target, explicit_manifest=explicit or None)
    except ScopeManifestResolutionError as exc:
        return "", str(exc)
    return (str(path) if path else ""), ""


def _import_scope_types():
    """Resolve (ScopeChecker, CompiledScopeManifest) under either import style
    (package import or flat/script execution) — same shim as
    _resolve_scope_manifest_for uses."""
    try:
        from rhodawk.tools.scope_checker import ScopeChecker
        from rhodawk.contracts.scope import CompiledScopeManifest
        return ScopeChecker, CompiledScopeManifest
    except ImportError:
        pass
    tools_dir = Path(__file__).resolve().parent / "tools"
    if str(tools_dir) not in sys.path:
        sys.path.insert(0, str(tools_dir))
    from scope_checker import ScopeChecker
    pkg_dir = tools_dir.parent
    if str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))
    from contracts.scope import CompiledScopeManifest
    return ScopeChecker, CompiledScopeManifest


def _build_ephemeral_scope_manifest(allow_patterns, exclude_patterns,
                                    base_manifest_path=None, target=""):
    """v2.0.7 review fix: turn the CLI scope flags into a hash-verified
    ephemeral CompiledScopeManifest so `rhodawk hunt --scope-domain /
    --scope-exclude` authorizes BOTH phases (recon_engine.sh AND
    vuln_scanner.sh) without ever weakening _scope_gate.sh or writing
    anything under $RHODAWK_HOME.

    Case A (base_manifest_path is None): the explicit --scope-domain patterns
        ARE the authority. auth_mode="cli_flags"; the target must already be
        in scope (checked HERE via ScopeChecker, so an out-of-scope target or
        an invalid/dangerous pattern fails closed with 0 spawns).
    Case B (base_manifest_path set): the compiled manifest stays the sole
        authority; the extra --scope-exclude patterns are unioned into an
        ephemeral NARROWED copy — allow_patterns are never widened, and the
        denylist wins (excluded hosts cannot reach the scanner).

    Returns (CompiledScopeManifest, block_message_or_""). A non-empty block
    message means the caller must abort (exit 3) BEFORE spawning anything —
    the same fail-closed contract as _resolve_scope_manifest_for.
    """
    try:
        ScopeChecker, CompiledScopeManifest = _import_scope_types()
        if base_manifest_path:
            # Tampered base -> ValueError -> block (never widen / fall back).
            base = CompiledScopeManifest.load(str(base_manifest_path),
                                              require_valid_hash=True)
            manifest = CompiledScopeManifest(
                program_handle=base.program_handle,
                program_name=base.program_name,
                auth_mode=base.auth_mode,
                sources=list(base.sources) + ["cli:scope-exclude"],
                # never widened: the CLI flags may only REMOVE targets
                allow_patterns=list(base.allow_patterns),
                exclude_patterns=(list(base.exclude_patterns)
                                  + list(exclude_patterns)),
                excluded_classes=list(base.excluded_classes),
                mandatory_headers=dict(base.mandatory_headers),
                max_rps=base.max_rps,
            )
        else:
            manifest = CompiledScopeManifest(
                program_handle="cli",
                program_name="CLI --scope-domain authority",
                auth_mode="cli_flags",
                sources=["cli:scope-domain"],
                allow_patterns=list(allow_patterns),
                exclude_patterns=list(exclude_patterns),
            )
        # from_manifest() re-verifies the SHA-256 integrity and parses every
        # pattern (ScopeError on a dangerous wildcard, e.g. over a public
        # suffix) — an unusable authority blocks instead of degrading.
        checker = ScopeChecker.from_manifest(manifest)
        if base_manifest_path is None and target:
            if not checker.is_in_scope(target):
                block = (f"target '{target}' is outside the --scope-domain "
                         f"patterns {sorted(manifest.allow_patterns)}")
                hint = _apex_wildcard_hint(target, manifest.allow_patterns)
                return None, block + (f" {hint}" if hint else "")
        return manifest, ""
    except Exception as exc:  # noqa: BLE001 — any unusable authority blocks
        return None, f"invalid scope authority: {exc}"


def _save_ephemeral_manifest(manifest_obj) -> "tuple[str, tempfile.TemporaryDirectory]":
    """Write an ephemeral compiled manifest into a TemporaryDirectory owned by
    the CALLER (cmd_hunt/cmd_recon clean it up in a finally: block) so a
    CLI-flag-authorized run never pollutes $RHODAWK_HOME/recon/ or
    $RHODAWK_HOME/scope/ with unmanaged scope artifacts. The directory must
    stay alive for as long as the child scanners can still read the manifest
    file — clean it up only after the last phase finishes."""
    tmp = tempfile.TemporaryDirectory(prefix="rhodawk-cli-scope-")
    try:
        return str(manifest_obj.save(Path(tmp.name) / "compiled_scope.json")), tmp
    except BaseException:
        tmp.cleanup()
        raise


def _metadata_target_block_reason(target: str) -> str:
    """v2.1.4 Bug #2: block reason for link-local/cloud metadata targets
    (169.254.0.0/16, fe80::/10, fd00:ec2::254, metadata.google.internal).

    Thin wrapper over the shared scope_checker helper so the engine
    pre-flight, recon_engine.sh and _scope_gate.sh can never disagree."""
    try:
        from rhodawk.tools.scope_checker import metadata_target_block_reason
    except ImportError:  # flat / script execution layout
        tools_dir = Path(__file__).resolve().parent / "tools"
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        from scope_checker import metadata_target_block_reason
    return metadata_target_block_reason(target)


def _apex_wildcard_hint(target: str, allow_patterns) -> str:
    """QA Batches 1-5 (Issue 3): actionable hint appended to a SCOPE BLOCK
    message when the apex domain is blocked while `*.apex` IS authorized
    (e.g. `recon example.com --scope-domain '*.example.com'` — README used to
    show exactly that fail-closed combination). Thin wrapper over the shared
    scope_checker helper so the engine block messages and any future caller
    render the same text. Best-effort: never alters the block itself."""
    try:
        from rhodawk.tools.scope_checker import apex_wildcard_hint
    except ImportError:  # flat / script execution layout
        tools_dir = Path(__file__).resolve().parent / "tools"
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        from scope_checker import apex_wildcard_hint
    try:
        return apex_wildcard_hint(target, allow_patterns)
    except Exception:  # noqa: BLE001 — a hint must never break a block
        return ""


def _metadata_target_preflight(args, target: str) -> None:
    """Hard-block link-local/cloud metadata targets BEFORE any spawn
    (exit 3, 0 packets, 0 tools), unconditionally — even when a scope
    flag or manifest names them (same contract as rhodawk-agent)."""
    reason = _metadata_target_block_reason(target)
    if not reason:
        return
    err(f"SCOPE BLOCK: link-local/cloud metadata target forbidden: "
        f"{target} ({reason}). Cloud metadata endpoints (169.254.169.254, "
        "fd00:ec2::254, metadata.google.internal, fe80::/10) are never a "
        "scan target — 0 packets sent, 0 tools executed.")
    sys.exit(3)


def _manifest_membership_block(manifest_path: str, target: str) -> str:
    """v2.1.4 Bug #3: verify the target is INSIDE a resolved compiled manifest
    (SHA-256 integrity is already enforced by the resolver / from_manifest).
    Returns "" when in scope; a non-empty message means the caller must
    abort with exit 3 BEFORE spawning anything."""
    try:
        ScopeChecker, _ = _import_scope_types()
        checker = ScopeChecker.from_manifest(str(manifest_path))
        if checker.is_in_scope(target):
            return ""
        allow = list(getattr(getattr(checker, "manifest", None),
                             "allow_patterns", None) or [])
        block = (f"target '{target}' is outside the compiled scope manifest "
                 f"{manifest_path}")
        hint = _apex_wildcard_hint(target, allow)
        return block + (f" {hint}" if hint else "")
    except Exception as exc:  # noqa: BLE001 — any unusable authority blocks
        return (f"resolved scope manifest is unusable: {exc} "
                f"({manifest_path})")


def _audit_scope_block(target: str, reason: str,
                       manifest_path: str = "") -> None:
    """v2.2.2 P2: Python-side scope blocks (exit 3) now leave the SAME
    $RHODAWK_HOME/hunt-memory/audit.jsonl trace shell-side blocks do, so
    hunt_dashboard / doctor see engine-refused targets too. Best-effort:
    auditing must never soften or delay the block itself."""
    try:
        from datetime import datetime, timezone
        hm = DATA_HOME / "hunt-memory"
        hm.mkdir(parents=True, exist_ok=True)
        row = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event": "SCOPE_BLOCK",
            "source": "engine",
            "target": str(target)[:255],
            "reason": str(reason)[:500],
            "manifest": str(manifest_path or ""),
        }
        with open(hm / "audit.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    except Exception:
        pass  # the refusal already happened; audit is best-effort


def cmd_recon(args):
    """Run recon pipeline then AI surface analysis."""
    from tools.target_normalize import recon_dirname, target_slug

    target = args.target
    # The scanners need a bare host; the output dir must match what
    # recon_engine.sh writes. Both derive it the same way (host, or host_port
    # so two ports on one host never collide — C10), and we pin RECON_OUT_DIR
    # so the two never disagree across install layouts.
    # Reject anything that isn't a safe single path component — never fall
    # back to the raw target, or `recon ../../etc/x` / `recon /etc/x` would
    # write outside the recon sandbox.
    host = target_slug(target)  # BUG-008: one shared canonical slug
    if not host:
        err(f"Refusing unsafe target {target!r} — expected a hostname, IP or CIDR")
        return
    recon_dir = RECON / host
    header(f"Recon: {host}")

    # v2.1.4 Bug #2: hard-block link-local/cloud metadata targets BEFORE any
    # spawn (0 packets, 0 tools) — even on the local-target path and even when
    # passed via a scope flag or manifest.
    _metadata_target_preflight(args, target)

    # D4 (v2.2.1) fail-closed: an explicit --engine reconftw WITHOUT the
    # enclave used to be silently ignored (native pipeline ran, exit 0).
    # The operator asked for the contained engine — refusing beats running
    # something they did not ask for.
    _reconftw_requires_sandbox(args)

    # v2.1.0 enclave: --sandbox / $RHODAWK_SANDBOX=1 runs the whole pipeline
    # inside the air-gapped Docker enclave (fail-closed manifest resolution
    # BEFORE Docker is ever touched). --proxy stamps the transport vars onto
    # the redacted child env so scanner children route through the PEP.
    if _sandbox_requested(args):
        _run_pipeline_in_sandbox(args, target, "recon")  # exits
        return

    # v2.0.7 P0: resolve the compiled scope manifest (explicit flag, env var,
    # target-derived path, or unique program-handle auto-match). A missing or
    # tampered explicit/env authority fails closed HERE — exit 3 before any
    # spawn, never a silent fallback to a weaker scope source.
    manifest_path, manifest_block = _resolve_scope_manifest_for(args, target)
    if manifest_block:
        err(f"SCOPE BLOCK: {manifest_block}")
        _audit_scope_block(target, manifest_block, manifest_path or "")
        sys.exit(3)

    # v2.1.4 Bug #3: the resolved manifest (explicit flag, $RHODAWK_SCOPE_MANIFEST,
    # target-derived path or auto-match — strict precedence, integrity verified
    # by the resolver) must ALSO cover the target. An explicit/env authority
    # that does not authorize the target fails closed HERE (exit 3) before any
    # spawn. List-file targets are skipped (their contents are enforced
    # line-by-line by the engine's post-enumeration scope filter).
    no_scope_opt_out = getattr(args, "no_scope_check", False)
    if manifest_path and not no_scope_opt_out and not os.path.isfile(target):
        membership_block = _manifest_membership_block(manifest_path, target)
        if membership_block:
            err(f"SCOPE BLOCK: {membership_block}")
            _audit_scope_block(target, membership_block, manifest_path)
            sys.exit(3)

    # v2.1.4 Bug #1: explicit scope authority (--scope-domain /
    # --scope-manifest / $RHODAWK_SCOPE_MANIFEST) ALWAYS outranks the
    # recon_engine.sh IP/CIDR/.local self-scoping convenience — an explicit
    # contradicting authority (`recon target.local --scope-domain example.com`)
    # fails closed HERE (exit 3, 0 spawns), exactly like `hunt` does. The
    # unscoped local-lab convenience (NO explicit scope flags/manifest) is
    # unchanged (minus forbidden metadata targets, Bug #2 above).
    scope_domain_vals = _cli_pattern_values(getattr(args, "scope_domain", []))
    ephemeral_scope_dir = None
    try:
        if not manifest_path and scope_domain_vals and not no_scope_opt_out:
            ephemeral, ephemeral_block = _build_ephemeral_scope_manifest(
                scope_domain_vals,
                _cli_pattern_values(getattr(args, "scope_exclude", [])),
                target=target)
            if ephemeral_block or ephemeral is None:
                err(f"SCOPE BLOCK: {ephemeral_block}")
                sys.exit(3)
            manifest_path, ephemeral_scope_dir = _save_ephemeral_manifest(
                ephemeral)
            info("Scope authority: compiled ephemeral manifest from "
                 "--scope-domain/--scope-exclude (cli_flags)")

        manifest_argv = ["--scope-manifest", manifest_path] if manifest_path else []
        # v2.0.7 §7 (revised after review): `--quick` is forwarded to
        # recon_engine.sh, whose QUICK_MODE skips amass and shrinks fuzz coverage.
        # Everything scope-relevant stays on: pre-flight gate, SCOPE_ENFORCED
        # redirect suppression, and AI surface analysis.
        quick_argv = ["--quick"] if (getattr(args, "quick", False)
                                     or getattr(args, "fast", False)) else []

        script = TOOLS / "recon_engine.sh"
        if script.exists():
            info("Running recon pipeline...")
            # B2: whenever scoping is active (explicit patterns, or the fail-closed
            # self-scoped path), tell recon_engine.sh to run scope-enforced so
            # httpx does NOT follow redirects blindly — an in-scope host must not
            # be able to 302 the probe onto an out-of-scope host. Same rule as
            # tools/hunt.py run_recon.
            # full_env=True + redaction: vault/platform/LLM secrets never reach
            # scanner subprocesses (mission fix 4); RECON_OUT_DIR still pinned.
            child_env = safe_scanner_env({"RECON_OUT_DIR": str(recon_dir)})
            # B4-02: Phase 5.75 (js_crawl.py) needs Playwright from the
            # managed venv — recon_engine.sh prefers $RHODAWK_PYTHON, then
            # $RHODAWK_HOME/venv/bin/python, then bare python3. Pass THIS
            # interpreter explicitly so a standalone (venv-managed) install
            # never skips the headless JS crawl with "No module named
            # 'playwright'".
            child_env["RHODAWK_PYTHON"] = sys.executable
            if manifest_path:
                child_env["RHODAWK_SCOPE_MANIFEST"] = manifest_path
            _apply_proxy_env(child_env, _proxy_url_from_args(args))
            if not no_scope_opt_out:
                child_env["SCOPE_ENFORCED"] = "1"
            success, output = _run_shell(["bash", str(script), target, *quick_argv,
                                          *_scope_flag_args(args),
                                          *manifest_argv, *_js_crawl_args(args)],
                                         env=child_env, full_env=True)
            if "SCOPE BLOCK" in output:
                # Live-run fix: the pre-flight scope gate fired — 0 packets sent,
                # 0 tools executed. Abort the whole command with a non-zero exit
                # instead of continuing to AI analysis on an out-of-scope target.
                err("Recon blocked by the pre-flight scope gate — aborting")
                sys.exit(3)
            if not success:
                warn("Recon had issues — continuing with AI analysis")
        else:
            warn("recon_engine.sh not found — skipping to AI analysis")

        # PR47 (fix 1b): --scan-only (the in-enclave stage of --sandbox
        # runs) stops after the scanner pipeline — the air-gapped container
        # has NO LLM route (localhost:11434 and cloud providers are
        # unreachable by design), so brain.py must never run there. The
        # host-side sandbox runner performs the AI surface analysis against
        # the mounted recon output dir (see _run_pipeline_in_sandbox).
        if getattr(args, "scan_only", False):
            info("scan-only stage complete — AI surface analysis runs "
                 "host-side (air-gapped enclave has no LLM route)")
            return

        info("Running AI surface analysis...")
        brain = _get_brain()
        _configure_brain_telemetry(target)
        result = brain.analyze_recon(str(recon_dir) if recon_dir.exists() else target)
        # Step 1C: brain._stream already prints the analysis live — printing the
        # return value here duplicated the entire report (once before the
        # "[+] Saved: .../01_recon_analysis.md" line, once right after). One print.
        if not result:
            warn("AI analysis returned no output — check provider with: rhodawk providers")
    finally:
        # v2.1.4: ephemeral cleanup on EVERY exit path (blocked runs included) —
        # the CLI-derived manifest is per-run state and must never leak into
        # $RHODAWK_HOME/recon/ or $RHODAWK_HOME/scope/ (same contract as cmd_hunt).
        if ephemeral_scope_dir is not None:
            ephemeral_scope_dir.cleanup()


def cmd_hunt(args):
    """Full hunt pipeline: recon + vuln scan + AI analysis."""
    from tools.target_normalize import recon_dirname

    target = args.target
    host = recon_dirname(target)
    if not host:
        err(f"Refusing unsafe target {target!r} — expected a hostname, IP or CIDR")
        return
    header(f"Hunt: {host}")

    recon_dir = RECON / host

    # v2.1.4 Bug #2: hard-block link-local/cloud metadata targets BEFORE any
    # spawn (0 packets, 0 tools) — even on the local-target path and even when
    # passed via --scope-domain 169.254.169.254.
    _metadata_target_preflight(args, target)

    # D4 (v2.2.1) fail-closed (same contract as cmd_recon): explicit
    # --engine reconftw without the enclave aborts with exit 2, 0 packets.
    _reconftw_requires_sandbox(args)

    # v2.1.0 enclave: --sandbox / $RHODAWK_SANDBOX=1 (same contract as recon).
    if _sandbox_requested(args):
        _run_pipeline_in_sandbox(args, target, "hunt")  # exits

    # v2.0.7 P0: resolve the scope manifest exactly like cmd_recon so the
    # whole hunt (recon engine, vuln scanner, quick pipeline) enforces the
    # same authority. Fail closed on missing/tampered explicit or env
    # authority before anything spawns.
    manifest_path, manifest_block = _resolve_scope_manifest_for(args, target)
    if manifest_block:
        err(f"SCOPE BLOCK: {manifest_block}")
        _audit_scope_block(target, manifest_block, manifest_path or "")
        sys.exit(3)

    no_scope_opt_out = getattr(args, "no_scope_check", False)
    scope_domain_vals = _cli_pattern_values(getattr(args, "scope_domain", []))
    scope_exclude_vals = _cli_pattern_values(getattr(args, "scope_exclude", []))

    # v2.1.4 Bug #3: the resolved manifest (explicit flag > $RHODAWK_SCOPE_MANIFEST
    # > auto-resolved — strict precedence, SHA-256 verified by the resolver) is
    # consulted for BOTH local and public targets, and its target membership is
    # verified HERE so an authority that does not cover the target fails closed
    # before any spawn. List-file targets are skipped (contents enforced
    # line-by-line by the engine's post-enumeration scope filter).
    if manifest_path and not no_scope_opt_out and not os.path.isfile(target):
        membership_block = _manifest_membership_block(manifest_path, target)
        if membership_block:
            err(f"SCOPE BLOCK: {membership_block}")
            _audit_scope_block(target, membership_block, manifest_path)
            sys.exit(3)

    # v2.1.4 Bug #4: enforce the vuln-scan scope/manifest requirement
    # PRE-FLIGHT. The old split-brain ran the whole recon phase self-scoped
    # and THEN aborted at vuln_scanner.sh (_scope_gate.sh, exit 3) — the entire
    # recon phase was wasted. No valid scope authority and no explicit opt-out
    # means abort NOW, before a single packet or tool.
    if not (manifest_path or scope_domain_vals or no_scope_opt_out
            or get_env("RHODAWK_SCOPE_UNSAFE", default="").strip() == "1"):
        err("SCOPE BLOCK: no scope authority for hunt — the vuln scanner "
            "requires a compiled scope manifest, so the recon phase was NOT "
            "started (0 packets sent, 0 tools executed).")
        info("Remediation (any one): rhodawk scope-compile <handle> | "
             "--scope-manifest <path> | $RHODAWK_SCOPE_MANIFEST | "
             "--scope-domain <pattern> | RHODAWK_SCOPE_UNSAFE=1 "
             "(authorized local testing only)")
        sys.exit(3)

    # v2.0.7 review fix (CLI scope flags -> scanner handoff): the previous
    # candidate forwarded --scope-domain/--scope-exclude ONLY to
    # recon_engine.sh, so the hunt ran recon (whose own gate accepts explicit
    # patterns) and then died at vuln_scanner.sh with exit 3 ("0 probes sent")
    # — _scope_gate.sh requires a compiled manifest and never saw the flags.
    # Worse, --scope-exclude never reached the scanner even WITH a compiled
    # manifest (recon_engine.sh ignores CLI patterns whenever a manifest is
    # present), so an excluded host could still be probed by Phase 2. The fix
    # compiles the CLI scope geometry into an EPHEMERAL SHA-256
    # CompiledScopeManifest (never touching $RHODAWK_HOME) and hands the SAME
    # authority to both phases, keeping _scope_gate.sh verbatim:
    #   Case A: --scope-domain, no compiled manifest  -> cli_flags authority
    #           (target membership validated HERE, before any spawn);
    #   Case B: compiled manifest + --scope-exclude   -> narrowed ephemeral
    #           copy (allow_patterns never widened, denylist wins);
    #   Case C: neither authority nor opt-out         -> unchanged fail-closed
    #           behavior (recon pre-flight gate blocks, 0 packets, exit 3);
    #   Case D: --no-scope-check                      -> unchanged explicit
    #           opt-out (child-env RHODAWK_SCOPE_UNSAFE=1 only, never
    #           os.environ).
    ephemeral_scope_dir = None
    try:
        if manifest_path and scope_exclude_vals and not no_scope_opt_out:
            # Case B: narrow the compiled authority with the extra excludes.
            narrowed, narrow_block = _build_ephemeral_scope_manifest(
                [], scope_exclude_vals, base_manifest_path=manifest_path)
            if narrow_block or narrowed is None:
                err(f"SCOPE BLOCK: {narrow_block}")
                sys.exit(3)
            manifest_path, ephemeral_scope_dir = _save_ephemeral_manifest(narrowed)
        elif (not manifest_path and scope_domain_vals
              and not no_scope_opt_out):
            # Case A: the CLI patterns are the authority — validate (and
            # fail closed) BEFORE recon spawns a single tool.
            ephemeral, ephemeral_block = _build_ephemeral_scope_manifest(
                scope_domain_vals, scope_exclude_vals, target=target)
            if ephemeral_block or ephemeral is None:
                err(f"SCOPE BLOCK: {ephemeral_block}")
                sys.exit(3)
            manifest_path, ephemeral_scope_dir = _save_ephemeral_manifest(ephemeral)
            info("Scope authority: compiled ephemeral manifest from "
                 "--scope-domain/--scope-exclude (cli_flags)")

        manifest_argv = ["--scope-manifest", manifest_path] if manifest_path else []

        # v2.0.7 §7 (revised after review): quick mode no longer delegates to
        # tools/hunt.py. The delegation dropped --scope-domain / --scope-exclude /
        # --no-scope-check / --js-crawl on the floor, ran httpx WITH
        # -follow-redirects (an in-scope host could 302 the probe out of scope),
        # skipped AI analysis, and exited 0 even when hunt.py's own scope gate
        # blocked the run. `--quick` now rides the normal phases below as a plain
        # argv flag to recon_engine.sh and vuln_scanner.sh — both natively define
        # quick mode (skip amass, shrink fuzz/dalfox budgets) WITHOUT touching the
        # scope gates, the redirect policy, or the exit contract.
        quick_argv = ["--quick"] if (getattr(args, "quick", False)
                                     or getattr(args, "fast", False)) else []

        # Run recon
        script = TOOLS / "recon_engine.sh"
        if script.exists():
            info("Phase 1: Recon...")
            # B2: scope-enforced mode whenever scoping is active (see cmd_recon).
            # full_env=True + redaction: vault/platform/LLM secrets never reach
            # scanner subprocesses (mission fix 4); RECON_OUT_DIR still pinned.
            child_env = safe_scanner_env({"RECON_OUT_DIR": str(recon_dir)})
            # B4-02: Phase 5.75 (js_crawl.py) needs Playwright from the
            # managed venv — recon_engine.sh prefers $RHODAWK_PYTHON, then
            # $RHODAWK_HOME/venv/bin/python, then bare python3. Pass THIS
            # interpreter explicitly so a standalone (venv-managed) install
            # never skips the headless JS crawl with "No module named
            # 'playwright'".
            child_env["RHODAWK_PYTHON"] = sys.executable
            if manifest_path:
                child_env["RHODAWK_SCOPE_MANIFEST"] = manifest_path
            _apply_proxy_env(child_env, _proxy_url_from_args(args))
            if not no_scope_opt_out:
                child_env["SCOPE_ENFORCED"] = "1"
            _rc_success, _rc_output = _run_shell(
                ["bash", str(script), target, *quick_argv,
                 *_scope_flag_args(args),
                 *manifest_argv, *_js_crawl_args(args)],
                env=child_env, full_env=True)
            if "SCOPE BLOCK" in _rc_output:
                # Live-run fix: never let the hunt continue (the vuln scanner
                # probes the target itself) once the pre-flight scope gate has
                # blocked recon — abort with a non-zero exit.
                err("Hunt blocked by the pre-flight scope gate — aborting")
                sys.exit(3)

        # Run vuln scan
        vuln_script = TOOLS / "vuln_scanner.sh"
        if vuln_script.exists() and recon_dir.exists():
            info("Phase 2: Vuln scan...")
            # Layer 2 hardening: tools/_scope_gate.sh fails closed when no
            # compiled manifest resolves. An explicit --no-scope-check hunt stays
            # a seamless authorized local-testing flow by propagating the opt-out
            # downstream (the gate still prints its visible bypass warning; a
            # tampered manifest still hard-stops).
            # B-5: the opt-out travels ONLY in the child env dict — mutating
            # os.environ here leaked RHODAWK_SCOPE_UNSAFE=1 into every later
            # subprocess of this same process (post-hunt AI analysis, MCP tools
            # served from the same interpreter, ...).
            vuln_env = safe_scanner_env(
                {"RHODAWK_SCOPE_UNSAFE": "1"} if no_scope_opt_out else None)
            _apply_proxy_env(vuln_env, _proxy_url_from_args(args))
            if manifest_path:
                # Case A/B: the SAME ephemeral manifest that authorized recon
                # now authorizes (and narrows) the scanner — excluded hosts
                # are dropped by rhodawk_scope_gate_filter before the first
                # probe, exactly like a scope-compiled manifest.
                vuln_env["RHODAWK_SCOPE_MANIFEST"] = manifest_path
            _rc_success, _rc_output = _run_shell(
                ["bash", str(vuln_script), str(recon_dir), *quick_argv],
                env=vuln_env, full_env=True)
            if "SCOPE BLOCK" in _rc_output:
                # Same fail-closed contract as the recon phase: a vuln scan whose
                # scope gate blocked must abort the whole hunt with a non-zero
                # exit — never limp into AI analysis and exit 0 on an unresolved
                # authority (the v2.0.7 review catch: blocked quick runs used to
                # report success).
                err("Hunt blocked by the vuln-scan scope gate — aborting")
                sys.exit(3)

        # PR47 (fix 1b): --scan-only (the in-enclave stage of --sandbox
        # runs) stops after the scanner phases — the air-gapped container
        # has no LLM route, so brain.py must never run there. The host-side
        # sandbox runner performs the AI analysis against the synced
        # recon/findings dirs (_run_pipeline_in_sandbox).
        if getattr(args, "scan_only", False):
            info("scan-only stage complete — AI analysis runs host-side "
                 "(air-gapped enclave has no LLM route)")
            return

        # AI analysis
        info("Phase 3: AI analysis...")
        brain = _get_brain()
        _configure_brain_telemetry(host)
        findings_dir = FINDINGS / host
        if findings_dir.exists():
            brain.interpret_scan(str(findings_dir))
        elif recon_dir.exists():
            brain.analyze_recon(str(recon_dir))
        else:
            warn(f"No data for {host} — run recon first")
    finally:
        # Ephemeral cleanup runs on EVERY exit path (blocked runs included):
        # the CLI-derived manifest is per-run state and must never leak into
        # $RHODAWK_HOME/recon/ or $RHODAWK_HOME/scope/.
        if ephemeral_scope_dir is not None:
            ephemeral_scope_dir.cleanup()


def _persist_validate_verdict(decision: str, explanation: str, finding: str,
                              enabled: bool = True,
                              allow_unverified: bool = False) -> None:
    """D8 (v2.2.1): append every STANDALONE validate/triage verdict to
    $RHODAWK_HOME/findings/validate_history.jsonl — one JSON object per
    line — so the "parsed and persisted in code" claim is 100% true for
    standalone CLI runs (hunt auto-triage already persists its own
    worksheet in brain/gate_workings.md). Never raises: a broken
    persistence layer must not crash the validation gate itself."""
    from datetime import datetime, timezone  # noqa: PLC0415
    try:
        entry = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "decision": decision,
            "finding_excerpt": (finding or "")[:200],
            "explanation_excerpt": (explanation or "")[:400],
            "llm_enabled": bool(enabled),
            "allow_unverified": bool(allow_unverified),
            "source": "cli",
        }
        FINDINGS.mkdir(parents=True, exist_ok=True)
        with open(FINDINGS / "validate_history.jsonl", "a",
                  encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass


def cmd_validate(args):
    """Run 7-Question Gate on a finding description."""
    finding = getattr(args, "finding", "") or ""
    if not finding:
        finding = _read_stdin_or_prompt("Paste your finding description (Ctrl+D when done):\n")

    # B4-04: blank input (empty positional, or empty stdin — e.g.
    # `rhodawk validate < /dev/null`) used to print "[*] Finding:" blank and
    # walk straight into the LLM / 7-Question Gate, even persisting an empty
    # verdict row to validate_history.jsonl. Reject it before ANY provider
    # call or history write.
    finding = (finding or "").strip()
    if not finding:
        err('No finding provided — pass "<finding>" or pipe text via stdin '
            "(e.g. cat finding.md | rhodawk validate)")
        sys.exit(2)

    header("7-Question Gate")
    info(f"Finding: {finding[:120]}{'...' if len(finding) > 120 else ''}")

    brain = _get_brain()
    decision, explanation = brain.triage_finding(finding)

    # v2.1.4 Bug #9: the decision block must render EXACTLY once. Some
    # provider paths return an explanation that already embeds a rendered
    # "DECISION: ..." banner; printing the standalone block AND that
    # explanation duplicated the banner + divider back-to-back. Drop any
    # embedded DECISION line from the explanation so the block below is the
    # single render (offline UNKNOWN included).
    if explanation and "DECISION:" in explanation:
        explanation = "\n".join(
            line for line in explanation.splitlines()
            if not line.strip().startswith("DECISION:")
        ).strip()

    # D8 (v2.2.1): persist the standalone verdict BEFORE any exit path —
    # including the offline UNKNOWN fail-closed exit below — so the README
    # claim ("parsed and persisted in code") holds for standalone
    # `rhodawk validate` / `triage` runs, not only hunt auto-triage.
    _persist_validate_verdict(
        decision, explanation, finding,
        enabled=getattr(brain, "enabled", True),
        allow_unverified=getattr(args, "allow_unverified", False))

    # v2.1.4 Bug #8, v2.3.2 (fix 14): an unverified finding must never exit
    # 0. Offline (no LLM provider) triage returns UNKNOWN, AND a live
    # reasoning-model run can still end UNKNOWN (truncated deliberation the
    # gate could not parse even after the doubled-budget retry). Either way
    # the gate FAILS CLOSED (exit 1) unless the operator explicitly passes
    # --allow-unverified.
    if (decision == "UNKNOWN"
            and not getattr(args, "allow_unverified", False)):
        print(f"\n{BOLD}{'─'*60}{NC}")
        print(f"{RED}{BOLD}DECISION: {decision}{NC}")
        if not getattr(brain, "enabled", True):
            print(f"{YELLOW}Unverified — no LLM provider available, and this gate "
                  f"FAILS CLOSED (exit 1) on an UNKNOWN verdict.{NC}")
        else:
            print(f"{YELLOW}Unverified — the gate could not parse a verdict "
                  f"(truncated/malformed model output), and this gate FAILS "
                  f"CLOSED (exit 1) on an UNKNOWN verdict.{NC}")
        print(f"{BOLD}{'─'*60}{NC}")
        warn("Options: configure a provider (rhodawk setup) and re-run, or "
             "pass --allow-unverified to knowingly accept an unverified "
             "verdict.")
        sys.exit(1)

    print(f"\n{BOLD}{'─'*60}{NC}")
    if decision.startswith("PASS"):
        color = GREEN
    elif "DOWNGRADE" in decision or "CHAIN" in decision:
        color = YELLOW
    else:
        color = RED
    print(f"{color}{BOLD}DECISION: {decision}{NC}")
    # v2.3.2 (fix 14): when the brain streamed the answer live (every enabled
    # provider path does — brain._stream prints the full transcript under the
    # '[BRAIN/...] Finding Triage' header), re-printing the returned
    # explanation duplicated the ENTIRE transcript under the decision block.
    # The streamed body is the single render; the explanation is re-printed
    # only for non-streamed results (offline/local edge paths with a body).
    if explanation and not getattr(brain, "enabled", False):
        print(f"\n{explanation}")
    print(f"{BOLD}{'─'*60}{NC}\n")


def cmd_triage(args):
    """Alias for validate."""
    cmd_validate(args)


def cmd_report(args):
    """Generate a submission-ready bug report."""
    findings_dir = getattr(args, "findings_dir", "") or ""
    # B4-05: an explicitly passed --findings-dir is validated UP FRONT — the
    # old flow attempted the LLM connection first, then blamed the findings
    # directory ("No report output — ensure findings directory has data")
    # for BOTH a typo'd path and an unavailable provider.
    if findings_dir and not Path(findings_dir).expanduser().is_dir():
        err(f"Findings directory not found: {findings_dir}")
        sys.exit(2)
    if not findings_dir:
        targets = sorted(FINDINGS.glob("*/")) if FINDINGS.exists() else []
        if targets:
            findings_dir = str(targets[-1])
            info(f"Using findings dir: {findings_dir}")
        else:
            err("No findings dir found. Use: rhodawk report --findings-dir findings/<target>")
            sys.exit(1)

    # B4-05: a directory that exists but holds no artifacts has nothing to
    # report — say so precisely (exit 1) instead of calling the LLM and
    # blaming "empty findings data" afterwards.
    if not any(Path(findings_dir).expanduser().iterdir()):
        err(f"No findings found in {findings_dir}")
        sys.exit(1)

    header("Report Writer")
    brain = _get_brain()
    # B4-05: an unavailable provider must be reported as exactly that —
    # write_report() returns "" when the brain is disabled and the old
    # fallback below blamed the findings directory for it (cmd_chain and
    # cmd_chat already print this exact line).
    if not getattr(brain, "enabled", False):
        err("No AI provider available. Run: rhodawk setup")
        sys.exit(1)

    recon_dir = ""
    target_name = Path(findings_dir).name
    _configure_brain_telemetry(target_name)
    candidate = RECON / target_name
    if candidate.exists():
        recon_dir = str(candidate)

    result = brain.write_report(findings_dir, recon_dir)
    # v2.2.2 P1-3: a report-gate rejection (NO_REPORTS / unverified findings
    # / missing evidence) used to be printed as a normal report and closed
    # with "[+] Report written." + exit 0 — a false green. A gate note is a
    # diagnostic, never a submission report: print it honestly and exit 1.
    if result:
        gate_blocked = (result.startswith("NO_REPORTS")
                        or "Report gate blocked" in result)
        if gate_blocked:
            err("Report generation BLOCKED by the report gate — no report "
                "was written. Gate rejection note (diagnostic, NOT a "
                "submission report):")
            # The gate note never streamed (it is produced before the LLM
            # call) — printing it in full is correct and NOT a duplicate.
            print(f"\n{result}")
            sys.exit(1)
        # v2.3.2 (fix 14): the report body was already streamed live by
        # brain._stream ("[BRAIN/...] Report Writer → <target>") and saved to
        # findings/04_h1_reports.md — re-printing the returned text
        # duplicated the entire report. One status line here.
        ok("Report written.")
        info("Full report streamed above; saved to "
             "findings/04_h1_reports.md")
    else:
        # No report was produced (AI disabled / provider unavailable): an
        # honest exit 1, never a silent success.
        warn("No report output — ensure findings directory has data")
        sys.exit(1)


def cmd_chain(args):
    """Build A->B->C exploit chain."""
    findings_dir = getattr(args, "findings_dir", "") or ""
    finding = getattr(args, "finding", "") or ""

    # B4-05: an explicitly passed --findings-dir is validated up front —
    # the old flow silently skipped chain-building when the path was
    # missing and fell through to the stdin prompt with no error, and an
    # empty directory went straight to the LLM.
    if findings_dir and not Path(findings_dir).expanduser().is_dir():
        err(f"Findings directory not found: {findings_dir}")
        sys.exit(2)
    if not findings_dir:
        targets = sorted(FINDINGS.glob("*/")) if FINDINGS.exists() else []
        if targets:
            findings_dir = str(targets[-1])

    if findings_dir and not any(Path(findings_dir).expanduser().iterdir()):
        err(f"No findings found in {findings_dir}")
        sys.exit(1)

    header("Chain Builder")

    if findings_dir and Path(findings_dir).exists():
        brain = _get_brain()
        _configure_brain_telemetry(Path(findings_dir).name)
        result = brain.build_chains(findings_dir)
        if result:
            # v2.3.2 (fix 14): build_chains streams via brain._stream — do
            # not re-print the returned body (the old duplicate rendered the
            # entire chain transcript twice).
            ok("Chain analysis complete (streamed above).")
            return
        # BUG-003 (v2.3.3 QA): the brain was enabled but build_chains came
        # back empty — the LLM call failed (HTTP 500 / 410 Gone / SSL /
        # timeout) or returned whitespace-only text. Fail closed: exit 1
        # with a clear error and NO artifact (the guarded
        # brain._save_analysis skips empty responses, so a valid prior
        # 03_exploit_chains.md is preserved, not clobbered with a
        # header-only stub). The old fall-through to the standalone prompt
        # mode silently exited 0 after writing the empty file.
        if brain.enabled:
            err("Chain analysis FAILED: the LLM call errored or returned "
                "empty text — 03_exploit_chains.md was NOT written or "
                "changed.")
            err("Check provider health (rhodawk doctor) and retry "
                "`rhodawk chain --findings-dir ...`.")
            sys.exit(1)

    # Fallback: agent-prompt mode with finding description
    if not finding:
        finding = _read_stdin_or_prompt("Describe the bug to chain from:\n")

    system = load_agent_prompt("chain-builder")
    client = _get_client()
    if not client.available:
        err("No AI provider available. Run: rhodawk setup")
        sys.exit(1)
    # v2.3.2 (fix 16): the standalone chat fallback is metered too — attach
    # the ledger when the engine never did (best-effort, never raises).
    try:
        sys.path.insert(0, str(HERE))
        import brain as _brain_mod  # noqa: PLC0415
        if getattr(_brain_mod, "_BRAIN_TELEMETRY", {}).get("ledger") is None:
            _brain_mod.configure_brain_telemetry("standalone")
    except Exception:  # noqa: BLE001 — metering must never break the run
        pass
    sys.path.insert(0, str(HERE))
    from brain import BRAIN_SYSTEM  # noqa: PLC0415
    result = client.chat(None, system or BRAIN_SYSTEM,
                         f"Build an exploit chain starting from this bug:\n\n{finding}")
    if result:
        print(f"\n{result}")


def cmd_chat(args):
    """Interactive Q&A shell."""
    header("RhodawkAI Bounty Hunter Chat")
    client = _get_client()
    if not client.available:
        err("No AI provider available. Run: rhodawk setup")
        sys.exit(1)
    # v2.3.2 (fix 16): chat sessions are metered too — attach the ledger
    # under the "standalone" bucket when nothing else did (best-effort).
    try:
        sys.path.insert(0, str(HERE))
        import brain as _brain_mod  # noqa: PLC0415
        if getattr(_brain_mod, "_BRAIN_TELEMETRY", {}).get("ledger") is None:
            _brain_mod.configure_brain_telemetry("standalone")
    except Exception:  # noqa: BLE001 — metering must never break the run
        pass

    sys.path.insert(0, str(HERE))
    from brain import BRAIN_SYSTEM  # noqa: PLC0415

    ok(f"Connected: {client.description}")
    print(f"{DIM}Type 'exit' or Ctrl+C to quit{NC}\n")

    history: list[dict] = []
    while True:
        try:
            user_input = input(f"{CYAN}{BOLD}you>{NC} ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break

        if user_input.lower() in ("exit", "quit", "q"):
            break
        if not user_input:
            continue

        ctx_parts = []
        for turn in history[-4:]:
            ctx_parts.append(f"[you] {turn['user']}")
            ctx_parts.append(f"[assistant] {turn['assistant']}")
        prompt = ("\n".join(ctx_parts) + "\n\n" if ctx_parts else "") + f"[you] {user_input}"

        reply = client.chat(None, BRAIN_SYSTEM, prompt, max_tokens=2000)
        if reply:
            print(f"\n{reply}\n")
            history.append({"user": user_input, "assistant": reply})
        else:
            warn("No response — check provider with: rhodawk providers")


def _configure_brain_telemetry(target_name: str) -> None:
    """v2.3.0 Component 6: attach the token ledger so every brain-phase LLM
    call (analyze_recon, interpret_scan, build_chains, write_report) records
    a component=brain|chain|validate row in
    $RHODAWK_HOME/telemetry/<target>/token_ledger.jsonl. Best-effort."""
    try:
        sys.path.insert(0, str(HERE))
        from brain import configure_brain_telemetry  # noqa: PLC0415
        configure_brain_telemetry(target_name, home=DATA_HOME)
    except Exception:  # noqa: BLE001 - telemetry must never break a phase
        pass


def _findings_count(t: Path) -> int:
    """BUG-4 (v2.3.4 QA): resolve an integer finding count for a findings
    target directory.

    Resolution order: summary.txt `TOTAL FINDINGS: <n>` → findings.json
    (bare list length, or len(data["findings"])) → findings.jsonl (count of
    non-empty lines) → 0. A missing/broken summary used to render as
    "? findings" (or nothing at all); every target now resolves to a clean
    integer. All reads use encoding="utf-8", errors="replace" — scanner
    artifacts are sometimes byte-odd and must never crash `rhodawk status`.
    """
    summary = t / "summary.txt"
    if summary.exists():
        try:
            m = re.search(r"TOTAL FINDINGS:\s*(\d+)",
                          summary.read_text(encoding="utf-8",
                                            errors="replace"))
            if m:
                return int(m.group(1))
        except OSError:
            pass
    findings_json = t / "findings.json"
    if findings_json.exists():
        try:
            data = json.loads(findings_json.read_text(encoding="utf-8",
                                                      errors="replace"))
            if isinstance(data, list):
                return len(data)
            if isinstance(data, dict) and isinstance(data.get("findings"),
                                                     list):
                return len(data["findings"])
        except (OSError, ValueError):
            pass
    findings_jsonl = t / "findings.jsonl"
    if findings_jsonl.exists():
        try:
            with findings_jsonl.open(encoding="utf-8",
                                     errors="replace") as fh:
                return sum(1 for line in fh if line.strip())
        except OSError:
            pass
    return 0


def cmd_status(args):
    """Show pipeline status."""
    header("Hunt Status")

    recon_targets = sorted(RECON.glob("*/")) if RECON.exists() else []
    print(f"  {BOLD}Recon completed:{NC} {len(recon_targets)} target(s)")
    for t in recon_targets[:5]:
        subs = t / "subdomains" / "all.txt"
        live = t / "live" / "urls.txt"
        # v2.3.2 (fix 17): tolerate byte-odd scanner artifacts — a stray
        # non-UTF8 byte in subdomains/all.txt crashed `rhodawk status`.
        n_subs = sum(1 for _ in subs.open(encoding="utf-8",
                                          errors="replace")) \
            if subs.exists() else 0
        # BUG-4 (v2.3.4 QA): live/urls.txt had no encoding guard, so the
        # same non-UTF8 artifact crashed the recon branch.
        n_live = sum(1 for _ in live.open(encoding="utf-8",
                                          errors="replace")) \
            if live.exists() else 0
        print(f"    {GREEN}•{NC} {t.name}: {n_subs} subdomains, {n_live} live hosts")

    # BUG-4 (v2.3.4 QA): glob("*/") could surface non-directory strays on
    # odd filesystems — filter to real dirs so the printed count matches
    # what is listed.
    finding_targets = sorted(
        p for p in (FINDINGS.glob("*") if FINDINGS.exists() else [])
        if p.is_dir())
    print(f"\n  {BOLD}Findings:{NC} {len(finding_targets)} target(s)")
    # BUG-4: every target directory is listed — a dir without summary.txt
    # used to be silently skipped, so "2 target(s)" showed a single bullet
    # and the missing target was invisible.
    for t in finding_targets[:5]:
        count = _findings_count(t)
        print(f"    {GREEN}•{NC} {t.name}: {count} findings")

    report_targets = sorted(REPORTS.glob("*/")) if REPORTS.exists() else []
    print(f"\n  {BOLD}Reports:{NC} {len(report_targets)} target(s)")
    for t in report_targets[:5]:
        print(f"    {GREEN}•{NC} {t.name}: {len(list(t.glob('*.md')))} report(s)")

    # v2.3.0 Component 3: one-line 24h token spend summary when telemetry
    # exists (ledger under $RHODAWK_HOME/telemetry/<slug>/token_ledger.jsonl).
    # Fix 6 (v2.3.0): format_spend_line already begins with "Token spend
    # (last 1d): ..." — do not prefix it again (the old output read
    # "Token spend: Token spend (last 1d): ...").
    try:
        sys.path.insert(0, str(HERE))
        from telemetry import format_spend_line  # noqa: PLC0415
        spend_line = format_spend_line(days=1, home=DATA_HOME)
        if spend_line:
            print(f"\n  {spend_line}")
    except Exception:  # noqa: BLE001 - telemetry is best-effort
        pass

    print(f"\n  {BOLD}Provider:{NC} ", end="")
    # B2-02: respect the global -p/--provider and -m/--model flags (they were
    # silently ignored — `rhodawk -p ollama -m qwen2.5:14b status` still said
    # "not configured"), and never call a configured-but-dead provider
    # "not configured": that state is "offline / unreachable".
    _status_cfg = load_config()
    _status_provider = (getattr(args, "provider", None)
                        or _status_cfg.get("provider") or "")
    _status_model = getattr(args, "model", None)
    # quiet=True: status is a passive inspection — a refused local Ollama
    # probe must not spew "[Brain] Ollama connection failed ..." noise above
    # the clean Provider line on fresh machines.
    client = _get_client(_status_provider or None, quiet=True)
    if client.available:
        model = _status_model or _configured_model(_status_cfg, client.provider)
        model_note = f" | model: {model}" if model else " | model: automatic"
        print(f"{GREEN}{client.description}{model_note}{NC}")
    elif _status_provider:
        model = _status_model or _configured_model(_status_cfg,
                                                   _status_provider)
        print(f"{RED}{_status_provider}"
              + (f" ({model})" if model else "")
              + f"{NC} — offline / unreachable")
        print(f"         start the provider (e.g. `ollama serve`) or "
              "reconfigure: rhodawk setup")
    else:
        print(f"{RED}not configured{NC} — run: rhodawk setup")
    print()

def cmd_telemetry(args):
    """v2.3.0 Component 3: token/USD spend report from the append-only ledger.

    rhodawk telemetry [--target <t>] [--days 1] [--json] — reports tokens,
    estimated USD spend, turns, avg cost/turn and WITHIN_BUDGET / OVER_BUDGET
    against the $5.00/day default."""
    sys.path.insert(0, str(HERE))
    # B3-02: `--days 0` silently fell back to 1 via `or 1` and `--days -5`
    # printed "last -5d" — the falsy-zero coalesce is REMOVED so 0 reaches
    # the validation below; anything < 1 exits 2 with a clear error in BOTH
    # the plain and --json output modes (validated before any work).
    days = int(getattr(args, "days", 1) or 0)
    if days < 1:
        err(f"--days must be a positive integer (>= 1), got {days} — "
            "e.g. rhodawk telemetry --days 7")
        sys.exit(2)
    target = getattr(args, "target", None) or None
    as_json = bool(getattr(args, "json", False))
    include_all = bool(getattr(args, "include_all", False))
    try:
        from telemetry import summarize, DEFAULT_MAX_DAILY_COST_USD  # noqa: PLC0415
        data = summarize(home=DATA_HOME, target=target, days=days,
                         include_all=include_all)
    except Exception as exc:  # noqa: BLE001 - telemetry must not crash the CLI
        err(f"telemetry unavailable: {exc}")
        sys.exit(1)

    if as_json:
        print(json.dumps(data, indent=2))
        return

    header(f"Token Telemetry (last {days}d)")
    if not data["targets"]:
        print(f"  No telemetry recorded yet. Ledgers live under:")
        print(f"    $RHODAWK_HOME/telemetry/<target>/token_ledger.jsonl")
        print(f"  Every rhodawk-agent and brain LLM call appends one row.")
        return
    print(f"  Targets: {len(data['targets'])}   Total spend: ${data['total_cost_usd']:.4f}")
    for t in data["targets"]:
        status = t["budget_status"]
        color = GREEN if status == "WITHIN_BUDGET" else RED
        print(f"\n  {BOLD}{t['target']}{NC}  [{color}{status}{NC} "
              f"vs ${DEFAULT_MAX_DAILY_COST_USD:.2f}/day]")
        print(f"    Turns:            {t['turns']} ({t['runs']} run(s))")
        print(f"    Prompt tokens:    {t['prompt_tokens']:,}")
        print(f"    Completion:       {t['completion_tokens']:,}")
        print(f"    Cached tokens:    {t['cached_tokens']:,}")
        est_note = f" ({t['estimated_usage_rows']} rows usage-estimated)" \
            if t["estimated_usage_rows"] else ""
        print(f"    Estimated spend:  ${t['estimated_cost_usd']:.4f}{est_note}")
        print(f"    Avg cost/turn:    ${t['avg_cost_per_turn_usd']:.6f}")
        comps = ", ".join(f"{k}: ${v:.4f}" for k, v in t["by_component"].items())
        provs = ", ".join(f"{k}: ${v:.4f}" for k, v in t["by_provider"].items())
        if comps:
            print(f"    By component:     {comps}")
        if provs:
            print(f"    By provider:      {provs}")
    print()


def _doctor_chromium_path() -> str:
    """The single managed Chromium path recorded by install_tools.sh --browser
    (capabilities.json "chromium_path"). Never scans the disk for browsers —
    reads only the recorded value."""
    env = os.environ.get("RHODAWK_CAPABILITIES_FILE")
    if env:
        path = Path(env).expanduser()
    else:
        home = get_env("RHODAWK_HOME")
        path = (Path(home).expanduser() if home
                else Path.home() / ".rhodawk") / "capabilities.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("chromium_path", "")
        return value if isinstance(value, str) else ""
    except (OSError, ValueError, AttributeError):
        return ""


def _doctor_mcp_check() -> tuple:
    """MCP readiness for `rhodawk doctor`: cli.py import AND mcp SDK presence.

    Importing mcp/rhodawk-mcp/cli.py alone is not enough — it imports cleanly
    even when the `mcp` SDK is absent (it imports the SDK lazily), so doctor
    used to print [PASS] while `rhodawk mcp doctor` exited 1 with
    "No module named 'mcp.server'". Returns (status, detail, fix) for the
    "MCP module" row."""
    mcp_cli = HERE / "mcp" / "rhodawk-mcp" / "cli.py"
    try:
        import importlib.util  # noqa: PLC0415
        spec = importlib.util.spec_from_file_location("abh_mcp_cli_doctor", mcp_cli)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    except Exception as exc:
        return ("FAIL", f"import failed: {exc}", "rhodawk mcp doctor")
    try:
        import mcp.server  # noqa: F401, PLC0415
    except ImportError:
        return ("WARN", "cli.py ok, but 'mcp' SDK missing — MCP server disabled",
                "pip install 'mcp>=2.2.0'   # or: rhodawk mcp doctor")
    return ("PASS", "cli.py imports cleanly, mcp SDK available", "")


def _doctor_llm_probe(client, timeout: float = 4.0) -> str:
    """One bounded LLM health probe ("READY" or "" on timeout/failure).

    v2.3.2 stall fix: the previous probe ran inside
    ``with ThreadPoolExecutor(...)`` — on ``fut.result(timeout=4)`` timing
    out, the ``with`` block's ``__exit__`` called ``shutdown(wait=True)``,
    which JOINED the worker thread while its ``client.chat`` request was
    still inside the provider's 120s HTTP timeout: doctor's "<5s" contract
    broke into a ~2-minute stall on any hung-but-unreachable endpoint.
    A daemon thread + bounded join returns in <= timeout in every case and
    the still-running daemon dies with the process instead of delaying
    interpreter exit."""
    import threading as _threading

    result: dict = {}

    def _ask() -> None:
        try:
            result["reply"] = client.chat(
                None, "You are a health probe.",
                "Reply with the single word READY") or ""
        except Exception as exc:  # noqa: BLE001 — probe: any failure ⇒ ""
            result["error"] = str(exc)

    probe = _threading.Thread(target=_ask, daemon=True)
    probe.start()
    probe.join(timeout=timeout)
    if probe.is_alive():
        return ""  # never join a hung request — doctor must stay <5s
    return (result.get("reply") or "").strip().upper()


def cmd_doctor(args):
    """Step 3: `rhodawk doctor` — fast (<5s) environment diagnostic.
    PASS / WARN / SKIP / FAIL per check with the exact one-line fix command.
    Exit-code contract (documented in --help too): 0 = usable environment
    (WARN = optional feature off; SKIP = optional/keyless/unconfigured
    feature, informational only); 1 = at least one FAIL row, or any WARN
    row when --strict is passed. --quiet collapses the per-row PASS/WARN
    output to FAIL rows + a grouped optional-WARN summary + the status line.

    QA Stage-1 (offline guarantee): the default `rhodawk doctor` makes ZERO
    outbound network calls — the live LLM readiness probe runs only with
    the explicit opt-in `--probe-llm` flag."""
    import shutil  # noqa: PLC0415

    sys.path.insert(0, str(HERE))
    try:
        from tools.capability_registry import check_rtw_repo  # noqa: PLC0415
    except ImportError:
        from capability_registry import check_rtw_repo  # noqa: PLC0415

    results = []  # (status, label, detail, fix)

    def record(status, label, detail, fix=""):
        results.append((status, label, detail, fix))

    # 1. Core binaries
    core = ["subfinder", "httpx", "katana", "gau", "ffuf", "nuclei", "nmap", "jq"]
    missing = [t for t in core if not shutil.which(t)]
    if missing:
        record("WARN", "Core binaries", f"missing: {', '.join(missing)}",
               "bash install_tools.sh   # repo checkout")
    else:
        record("PASS", "Core binaries", f"{len(core)}/{len(core)} on PATH")

    # 2. reconFTW checkout: RTW_HOME + pinned commit + executable bit.
    #    Gap fix (mission item 6): every delegated capability is OPTIONAL —
    #    capability_registry classifies them RTW_MISSING_DEPS ⇒ SKIPPED, never
    #    blocking, and the native stack runs fully without reconFTW. A missing
    #    (or broken) checkout therefore degrades 7 optional capabilities; it
    #    was doctor's only FAIL on an otherwise working system and made
    #    `rhodawk doctor` exit 1 for a healthy native install. WARN, not FAIL.
    rtw = check_rtw_repo()
    if not Path(rtw["rtw_home"]).is_dir():
        # QA Stage-1 (Bug 3): an absent optional checkout is informational
        # (SKIP), not a warning — `rhodawk doctor --strict` must exit 0 on a
        # clean keyless install that never installed reconFTW.
        record("SKIP", "reconFTW checkout",
               f"not found at {rtw['rtw_home']} (RTW_HOME) — delegated reconFTW capabilities disabled (native recon unaffected)",
               "bash install.sh   # repo checkout — clones reconFTW + persists rtw_home")
    elif not rtw["executable"]:
        record("WARN", "reconFTW checkout", f"{rtw['script']} is not executable — delegation disabled (native recon unaffected)",
               f'chmod +x "{rtw["script"]}"')
    elif rtw["commit_matches_pin"] is False:
        record("WARN", "reconFTW checkout",
               f"HEAD {str(rtw.get('head_commit', '?'))[:9]} != pinned snapshot",
               "bash install.sh   # repo checkout — re-clone at the pinned commit")
    elif rtw["commit_matches_pin"] is None:
        record("WARN", "reconFTW checkout",
               "not a git checkout — pinned commit unknown",
               "bash install.sh   # repo checkout — re-clone for the verified snapshot")
    else:
        record("PASS", "reconFTW checkout",
               f"{str(rtw.get('head_commit', '?'))[:9]} matches pin, +x ok")

    # v2.1.4 Bug #17: a healthy checkout row is NOT a readiness verdict —
    # every delegated capability can still be 0/7 ready (RTW_MISSING_DEPS) and
    # delegated phases silently skip. Print the readiness row DIRECTLY beneath
    # the checkout row with the exact fix command.
    try:
        try:
            from tools.capability_registry import (  # noqa: PLC0415
                CAPABILITIES as _RTW_CAPS, load_state as _rtw_load_state,
                STATE_NATIVE as _RTW_S_NATIVE,
                STATE_RTW_AVAILABLE as _RTW_S_RTW_OK,
                evaluate_all as _rtw_eval_all)
        except ImportError:  # flat / script execution layout
            from capability_registry import (  # noqa: PLC0415
                CAPABILITIES as _RTW_CAPS, load_state as _rtw_load_state,
                STATE_NATIVE as _RTW_S_NATIVE,
                STATE_RTW_AVAILABLE as _RTW_S_RTW_OK,
                evaluate_all as _rtw_eval_all)
        # B3-01: evaluate LIVE (this process's env keys + PATH binaries) —
        # `load_state()` returned the STALE cached capabilities.json, so with
        # `PDCP_API_KEY=dummy rhodawk doctor` (binaries already installed by
        # --rtw-deps) the row still said "6/7 ready — delegated phases
        # silently skip" with a misleading `install_tools.sh --rtw-deps` fix,
        # while the PDCP row right above said [PASS]. Live evaluation makes
        # CAP_ASN_ENUM flip to RTW_AVAILABLE within the same invocation.
        try:
            _rtw_evals = _rtw_eval_all()
            _rtw_state = {cap_id: ev["state"]
                          for cap_id, ev in _rtw_evals.items()}
        except Exception:  # noqa: BLE001 — fall back to the cached mapping
            _rtw_state = _rtw_load_state() or {}
            _rtw_evals = {}
        _rtw_ready = sum(1 for _st in _rtw_state.values()
                         if _st in (_RTW_S_NATIVE, _RTW_S_RTW_OK))
        _rtw_total = len(_RTW_CAPS)
        if _rtw_ready == _rtw_total and _rtw_total:
            record("PASS", "reconFTW capabilities",
                   f"{_rtw_ready}/{_rtw_total} ready")
        else:
            # QA Stage-1 (Bug 3): optional --rtw-deps backing binaries are a
            # SKIP, not a WARN — keyless installs must pass --strict.
            # QA Stage 2-4 (Fix 3): differentiate the remediation hint —
            # --rtw-deps cannot set an env key, so an env-only gap points at
            # `rhodawk setup` / exports instead of the binary installer.
            # B3-01: missing tools/env come from the SAME live evaluation as
            # the ready count (re-evaluating twice risked contradictory rows);
            # when binaries exist and only an env key is missing, --rtw-deps
            # is never suggested.
            _rtw_missing_tools: set = {
                _t for _ev in _rtw_evals.values()
                for _t in _ev.get("missing_tools", []) if _t != "reconftw.sh"}
            _rtw_missing_env: set = {
                _k for _ev in _rtw_evals.values()
                for _k in _ev.get("missing_env", [])}
            if not _rtw_evals:
                # stale-fallback path — try a best-effort live re-eval for the hint
                try:
                    for _ev in _rtw_eval_all().values():
                        _rtw_missing_tools.update(
                            _t for _t in _ev.get("missing_tools", [])
                            if _t != "reconftw.sh")
                        _rtw_missing_env.update(_ev.get("missing_env", []))
                except Exception:  # noqa: BLE001 — hint only
                    pass
            if _rtw_missing_env and not _rtw_missing_tools:
                _env_hint = ", ".join(f"export {_k}=..."
                                      for _k in sorted(_rtw_missing_env))
                record("SKIP", "reconFTW capabilities",
                       f"{_rtw_ready}/{_rtw_total} ready — backing binaries "
                       "installed, delegated phases skip on missing env keys "
                       "(RTW_MISSING_DEPS)",
                       "rhodawk setup   # set the missing env keys: "
                       f"{_env_hint}")
            else:
                record("SKIP", "reconFTW capabilities",
                       f"{_rtw_ready}/{_rtw_total} ready — delegated phases "
                       "silently skip (RTW_MISSING_DEPS)",
                       "bash install_tools.sh --rtw-deps   # repo checkout — install delegated-capability backing binaries")
    except Exception as _rtw_exc:  # noqa: BLE001 — diagnostic only, never fails doctor
        record("WARN", "reconFTW capabilities",
               f"readiness unknown: {_rtw_exc}",
               "python3 -m rhodawk.tools.capability_registry")

    # 3. Single managed Chromium (optional — headless SPA crawling)
    chromium = _doctor_chromium_path()
    if not chromium:
        # QA Stage-1 (Bug 3): optional feature never configured -> SKIP.
        record("SKIP", "Managed Chromium",
               "chromium_path unset — headless SPA crawling disabled (optional)",
               "bash install_tools.sh --browser   # repo checkout")
    elif not (Path(chromium).is_file() and os.access(chromium, os.X_OK)):
        record("WARN", "Managed Chromium",
               f"{chromium} recorded but not executable",
               "bash install_tools.sh --browser   # repo checkout")
    else:
        record("PASS", "Managed Chromium", chromium)

    # 4. API keys + saved LLM provider connectivity (READY)
    for var, purpose in (("PDCP_API_KEY", "ProjectDiscovery API (subfinder/httpx sources)"),
                         ("CHAOS_API_KEY", "Chaos public recon dataset"),
                         ("H1_API_TOKEN", "HackerOne scope sync")):
        if os.environ.get(var):
            record("PASS", var, "set")
        else:
            # QA Stage-1 (Bug 3): unset optional keys are SKIP, not WARN.
            record("SKIP", var, f"unset — {purpose} disabled (optional)",
                   f"export {var}=...")

    # 4b. Tool-to-credential vault status (Commit 1): READY / SKIPPED (blank)
    # / KEYLESS for HackerOne, Bugcrowd, Intigriti, YesWeHack, PDCP, Chaos,
    # the LLM keys, and the keyless tools (h1scope, bounty-targets-data).
    _status_rows = None
    try:
        from tools.credentials import status_rows as _status_rows  # noqa: PLC0415
    except ImportError:
        try:
            from credentials import status_rows as _status_rows  # noqa: PLC0415
        except ImportError:
            _status_rows = None
    if _status_rows is None:
        record("WARN", "Credential vault", "module missing (rhodawk/tools/credentials.py)",
               "git pull — rhodawk/tools/credentials.py")
    else:
        try:
            _cred_rows = _status_rows()
        except Exception as exc:
            _cred_rows = None
            record("WARN", "Credential vault", f"status failed: {exc}",
                   "python3 -m rhodawk.tools.credentials --verify")
        for _label, _status, _detail in (_cred_rows or []):
            # QA Stage-1 (Bug 3): "SKIPPED (blank)" groups are unconfigured
            # optional platforms -> SKIP (informational), not WARN.
            if _status in ("READY", "KEYLESS"):
                record("PASS", _label, f"{_status}: {_detail}", "")
            elif _status == "SKIPPED (blank)":
                record("SKIP", _label, f"{_status}: {_detail}",
                       "rhodawk setup")
            else:
                record("WARN", _label, f"{_status}: {_detail}",
                       # Portable installed-command hint: the raw module form
                       # (python3 -m rhodawk.tools.credentials --setup) fails with
                       # ModuleNotFoundError for pipx / standalone-symlink installs
                       # running outside the repo checkout or a venv.
                       "rhodawk setup")

    cfg = load_config()
    provider = (os.environ.get("BRAIN_PROVIDER") or cfg.get("provider") or "")
    if not provider:
        # v2.3.2 (fix 17): auto-detect an env-only configured provider. A
        # fully-working NVIDIA_API_KEY / GROQ_API_KEY export with no
        # `rhodawk setup` run used to report "LLM provider not configured —
        # AI analysis disabled" while validate/triage worked fine.
        try:
            sys.path.insert(0, str(HERE))
            from brain import LLMClient as _LLMC  # noqa: PLC0415
            for _p, _env in _LLMC.PROVIDER_KEY_ENV.items():
                if os.environ.get(_env):
                    provider = _p
                    break
        except Exception:  # noqa: BLE001 — detection is best-effort
            pass
    if not provider:
        # QA Stage-1 (Bug 3): an unconfigured provider is a SKIP, not a WARN
        # — keyless installs must pass `rhodawk doctor --strict`.
        record("SKIP", "LLM provider", "not configured — AI analysis disabled",
               "rhodawk setup")
    elif not getattr(args, "probe_llm", False):
        # QA Stage-1 (Bug 3): default `rhodawk doctor` is STRICTLY OFFLINE —
        # zero outbound network packets (README "Safe First Run ... Offline").
        # The old code ran a live client.chat() readiness probe whenever any
        # provider key was set (e.g. NVIDIA_API_KEY), so doctor sent packets
        # on a supposedly offline first run. Configuration alone is checked
        # locally here; the live probe is opt-in via --probe-llm.
        record("PASS", f"LLM provider {provider}",
               "configured (offline check — pass --probe-llm for a live "
               "readiness probe)")
    else:
        try:
            client = _get_client()
        except Exception as exc:
            client = None
            record("WARN", f"LLM provider {provider}", f"init failed: {exc}",
                   "rhodawk setup")
        if client is not None:
            if not getattr(client, "available", False):
                record("WARN", f"LLM provider {provider}",
                       "configured but unavailable (key/endpoint)",
                       "rhodawk setup")
            else:
                # v2.3.2: bounded daemon-thread probe (was a ThreadPoolExecutor
                # `with`-block that could stall doctor ~120s on exit).
                reply = _doctor_llm_probe(client)
                if "READY" in reply:
                    record("PASS", f"LLM provider {provider}", "responded READY")
                else:
                    record("WARN", f"LLM provider {provider}",
                           "no READY within 4s (unreachable or slow)",
                           "rhodawk setup")

    # 5. MCP module import (rhodawk mcp doctor parity) — checks BOTH the
    #    bundled cli.py import AND that the mcp SDK itself is importable.
    _mcp_status, _mcp_detail, _mcp_fix = _doctor_mcp_check()
    record(_mcp_status, "MCP module", _mcp_detail, _mcp_fix)

    # 6. PreToolUse scope-guard hook durability (Layer 1 polish, audit item 3).
    #    --agent claude registers the guard in ~/.claude/settings.json pointing
    #    at an interpreter + the durable ~/.rhodawk/hooks copy. If the venv was
    #    uninstalled or the script copy removed, every gated tool call breaks.
    #    Only checked when a hook is ACTUALLY registered — boxes that never
    #    installed the Claude plugin must stay silent.
    try:
        import shlex  # noqa: PLC0415
        _hook_settings = Path.home() / ".claude" / "settings.json"
        _hook_registered = False
        if _hook_settings.is_file():
            try:
                _hook_cfg = json.loads(_hook_settings.read_text(encoding="utf-8"))
                _hook_pre = (((_hook_cfg or {}).get("hooks") or {})
                             .get("PreToolUse") or [])
                _hook_cmds = []
                for _entry in _hook_pre:
                    if not isinstance(_entry, dict):
                        continue
                    for _h in _entry.get("hooks", []) or []:
                        if isinstance(_h, dict) \
                                and "hook_scope_guard.py" in str(_h.get("command", "")):
                            _hook_cmds.append(str(_h.get("command", "")))
                _hook_registered = bool(_hook_cmds)
            except (OSError, ValueError):
                _hook_registered = False
        if _hook_registered:
            _hook_cmd = _hook_cmds[0]
            try:
                _hook_parts = shlex.split(_hook_cmd)
            except ValueError:
                _hook_parts = []
            _hook_interp = _hook_parts[0] if _hook_parts else ""
            _hook_script = _hook_parts[1] if len(_hook_parts) > 1 else ""
            _interp_ok = bool(_hook_interp) and (
                (os.path.isabs(_hook_interp) and os.access(_hook_interp, os.X_OK))
                or shutil.which(_hook_interp) is not None)
            _script_ok = bool(_hook_script) and os.access(_hook_script, os.X_OK)
            if _interp_ok and _script_ok:
                record("PASS", "PreToolUse hook",
                       f"{_hook_interp} ... {_hook_script}")
            else:
                _missing = []
                if not _interp_ok:
                    _missing.append(f"interpreter {_hook_interp or '?'}")
                if not _script_ok:
                    _missing.append(f"script {_hook_script or '?'}")
                record("WARN", "PreToolUse hook",
                       f"dangling — missing/non-executable: {', '.join(_missing)}",
                       "./install.sh --agent claude   # repo checkout — re-registers the durable hook copy")
    except OSError:
        pass  # never let the doctor itself die on a weird settings.json

    _strict = bool(getattr(args, "strict", False))
    _quiet = bool(getattr(args, "quiet", False))

    if not _quiet:
        header("Environment doctor (rhodawk doctor)")
        for status, label, detail, fix in results:
            color = {"PASS": GREEN, "WARN": YELLOW, "FAIL": RED,
                     "SKIP": DIM}[status]
            print(f"{color}  [{status}]{NC} {label:<20} {detail}")
            if fix:
                print(f"        fix: {fix}")
    else:
        # --quiet: FAIL rows only, then one grouped optional-WARN summary and
        # the final status line (audit item 4: collapse the fresh-box WARN
        # wall of 13 rows into two actionable lines).
        for status, label, detail, fix in results:
            if status != "FAIL":
                continue
            print(f"{RED}  [FAIL]{NC} {label:<20} {detail}")
            if fix:
                print(f"        fix: {fix}")
        _warn_rows = [r for r in results if r[0] == "WARN"]
        _skip_rows = [r for r in results if r[0] == "SKIP"]
        _cred_warns = [r for r in _warn_rows if r[3] == "rhodawk setup"]
        _other_warns = [r for r in _warn_rows if r[3] != "rhodawk setup"]
        if _cred_warns:
            print(f"{YELLOW}  {len(_cred_warns)} optional credential/provider WARN(s) suppressed — run: rhodawk setup{NC}")
        if _other_warns:
            print(f"{YELLOW}  {len(_other_warns)} other optional WARN(s) suppressed — run: rhodawk doctor (full output){NC}")
        if _skip_rows:
            print(f"{DIM}  {len(_skip_rows)} optional/keyless feature(s) not configured (informational — never fails --strict){NC}")
    fails = sum(1 for r in results if r[0] == "FAIL")
    warns = sum(1 for r in results if r[0] == "WARN")
    skips = sum(1 for r in results if r[0] == "SKIP")
    print()
    # Bug 4A (QA Stage-1): every summary line is terminated with \n (print's
    # default end) and explicitly flushed BEFORE the exit code propagates —
    # the final line must never appear truncated in a captured/piped run.
    if fails:
        print(f"{RED}  {fails} FAIL, {warns} WARN, {skips} SKIP — fix the FAILs above{NC}",
              flush=True)
        raise SystemExit(1)
    if _strict and warns:
        print(f"{YELLOW}  0 FAIL, {warns} WARN, {skips} SKIP — --strict: warnings present, exit 1{NC}",
              flush=True)
        raise SystemExit(1)
    print(f"{GREEN}  0 FAIL, {warns} WARN, {skips} SKIP — environment ready{NC}",
          flush=True)
    raise SystemExit(0)


def cmd_mcp(args):
    """MCP serve / doctor / tools — delegates to mcp/rhodawk-mcp/cli.py."""
    mcp_dir = Path(__file__).resolve().parent / "mcp" / "rhodawk-mcp"
    if str(mcp_dir) not in sys.path:
        sys.path.insert(0, str(mcp_dir))
    from cli import main as mcp_main  # type: ignore
    sub = getattr(args, "mcp_command", "serve") or "serve"
    raise SystemExit(mcp_main([sub]))


def cmd_scope_compile(args):
    """Compile a program's scope into a typed, hashed manifest (Commit 2).

    Delegates to tools/scope_compiler.py: authenticated paginated H1 REST
    when the credential vault has HackerOne credentials, cursor-paginated
    public GraphQL (then bounty-targets-data) when keyless. Zero secret
    leakage — output carries counts, headers, RPS and paths only.

    v2.3.2 (fix 10): pattern mode — `--domain/--patterns` (+ optional
    `--exclude`, `--handle`) seals a valid hash-sealed cli_flags manifest
    for self-owned/private targets, closing the gap where --sandbox
    REQUIRED a compiled manifest but no route existed to compile one
    without a H1/BC/IT/YWH program."""
    try:
        sys.path.insert(0, str(HERE))
        from tools import scope_compiler
    except ImportError:
        try:
            import scope_compiler  # type: ignore
        except ImportError:
            err("scope_compiler not found — expected rhodawk/tools/scope_compiler.py")
            sys.exit(1)

    # v2.3.3 (fix 5): flatten repeatable + comma-separated --domain/--exclude
    # flags (shared helper in tools/scope_compiler.py) — every occurrence
    # accumulates, nothing is dropped.
    def _validate_reconcile_files() -> None:
        """B4-03: explicitly passed reconciliation files must exist and be
        readable — a typo'd path used to exit 0 in pattern mode (the flags
        were silently ignored) and a generic compile failure in handle mode.
        Runs AFTER the primary-scope gate so a BARE reconciliation flag
        (no --domain / no handle) keeps the actionable "they reconcile an
        EXISTING primary scope" hint from QA Batches 1-5."""
        for _flag, _attr in (("--h1scope-csv", "h1scope_csv"),
                             ("--huntdeck-db", "huntdeck_db"),
                             ("--bbscope-cache", "bbscope_cache")):
            _val = getattr(args, _attr, None)
            if _val:
                _path = Path(str(_val)).expanduser()
                if not _path.is_file() or not os.access(_path, os.R_OK):
                    err(f"{_flag} file not found or unreadable: {_val}")
                    sys.exit(2)

    allow = scope_compiler.flatten_cli_patterns(
        getattr(args, "patterns", None))
    exclude = scope_compiler.flatten_cli_patterns(
        getattr(args, "exclude", None))
    if allow:
        _validate_reconcile_files()
        handle = (getattr(args, "handle_override", "") or "").strip() \
            or (allow[0] if allow else "") or "private"
        import re as _re
        handle = _re.sub(r"[^A-Za-z0-9._-]+", "_", handle).strip("._-") \
            or "private"
        output = args.output or str(RECON / handle / "scope"
                                    / "compiled_scope.json")
        info(f"Compiling pattern-mode scope for '{handle}'...")
        try:
            # B4-03: the reconciliation flags are wired into pattern mode too
            # (asymmetric allowlist intersection + denylist union, mirroring
            # platform-handle mode) — previously they were silently ignored
            # here, so exclusions like an out-of-scope CSV asset never
            # reached the sealed manifest.
            summary = scope_compiler.compile_from_patterns(
                handle, allow, exclude, output=output,
                h1scope_csv=getattr(args, "h1scope_csv", None) or None,
                huntdeck_db=getattr(args, "huntdeck_db", None) or None,
                bbscope_cache=getattr(args, "bbscope_cache", None) or None)
        except SystemExit:
            raise
        except Exception as exc:  # noqa: BLE001 — clean CLI error
            print(f"{RED}{BOLD}[-]{NC} scope compile failed: {exc}",
                  file=sys.stderr)
            sys.exit(2)
        header(f"Scope manifest: {summary['program_handle']} "
               f"({summary['auth_mode']})")
        ok(f"allow patterns: {summary['allow_patterns']}")
        ok(f"exclude patterns: {summary['exclude_patterns']}")
        info(f"max RPS: {summary['max_rps']}")
        info(f"sources: {'; '.join(summary['sources'])}")
        ok(f"manifest: {summary['manifest']}")
        info(f"mirror:   {summary['mirror']}")
        info(f"sha256:   {summary['manifest_sha256']}...")
        info("Next: rhodawk recon <target> --scope-manifest <manifest> "
             "(or --sandbox) uses scope_checker against these patterns.")
        return

    try:
        if not (getattr(args, "handle", "") or "").strip():
            # QA Batches 1-5 (Issue 4): --h1scope-csv/--huntdeck-db/--bbscope-
            # cache are reconciliation-only (they intersect a third-party
            # export into an ALREADY-primary scope). A bare reconciliation
            # flag used to exit 2 with a generic "no program handle" line
            # that never mentioned the flags — name the requirement
            # explicitly so the fix is obvious from the error alone.
            reconcile_flags = [f for f in ("--h1scope-csv", "--huntdeck-db",
                                           "--bbscope-cache")
                               if getattr(args, f.lstrip("-").replace("-", "_"),
                                          None)]
            if reconcile_flags:
                err(f"{', '.join(reconcile_flags)} reconcile an EXISTING "
                    "primary scope — they cannot compile one on their own. "
                    "Pass a primary scope first: a positional <handle> "
                    "(platform program) or --domain 'host,*.host' "
                    "(pattern mode), then re-run with the reconciliation "
                    "flag(s).")
            else:
                err("no program handle given — pass a platform handle/URL, or "
                    "use pattern mode: rhodawk scope-compile --domain "
                    "\"lab.local,*.lab.local\" [--exclude ...] [--handle private]")
            sys.exit(2)
        handle = scope_compiler.normalize_handle(args.handle)
    except ValueError as exc:
        err(f"invalid program handle: {exc}")
        sys.exit(2)

    # B4-03: primary scope resolved — NOW validate the reconciliation files
    # (before the network fetch, so a typo'd path fails fast and offline).
    _validate_reconcile_files()

    # Default output lives beside the recon dir for this program, so
    # 'rhodawk scope-compile X' + 'rhodawk recon ...' read the same tree.
    output = args.output or str(RECON / handle / "scope" / "compiled_scope.json")

    info(f"Compiling scope for '{handle}'...")
    try:
        summary = scope_compiler.compile_and_save(
            args.handle,
            output=output,
            h1scope_csv=args.h1scope_csv or None,
            huntdeck_db=args.huntdeck_db or None,
            bbscope_cache=args.bbscope_cache or None,
        )
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 — surface a clean CLI error
        # v2.2.2 P2: the failure reason goes to STDERR (never silently lost
        # after "[*] Compiling scope...") before the exit-2.
        print(f"{RED}{BOLD}[-]{NC} scope compile failed: {exc}",
              file=sys.stderr)
        sys.exit(2)

    # v2.0.1: an authenticated-REST -> keyless_public fallback must never be
    # silent. The reason is pre-redacted in scope_compiler (HTTP status codes
    # and paths only — Authorization headers/tokens are never included).
    if summary.get("auth_fallback_reason"):
        warn(f"H1 authenticated REST unusable ({summary['auth_fallback_reason']}) "
             f"— compiled in keyless_public mode")

    header(f"Scope manifest: {summary['program_handle']} "
           f"({summary['auth_mode']})")
    ok(f"allow patterns: {summary['allow_patterns']}")
    ok(f"exclude patterns: {summary['exclude_patterns']}")
    if summary.get("excluded_classes"):
        info(f"excluded classes: {', '.join(summary['excluded_classes'])}")
    if summary.get("mandatory_headers"):
        info("mandatory headers: "
             + ", ".join(f"{k}: {v}".strip(": ")
                         for k, v in summary["mandatory_headers"].items()))
    info(f"max RPS: {summary['max_rps']}")
    info(f"sources: {'; '.join(summary['sources'])}")
    if summary.get("drift_count"):
        warn(f"drift audit entries: {summary['drift_count']} "
             "(see manifest drift_audit)")
    ok(f"manifest: {summary['manifest']}")
    info(f"mirror:   {summary['mirror']}")
    info(f"sha256:   {summary['manifest_sha256']}...")
    info("Next: rhodawk recon <target> uses scope_checker against these "
         "patterns; manifest integrity is verified on every load.")


# ── Scope-enforcement proxy & sandbox (v2.1.0) ──────────────────────────────────────────

def _import_proxy_module(submodule: str):
    """Import ``rhodawk.proxy.<submodule>`` under either import style
    (installed package or pythonpath=rhodawk flat layout)."""
    import importlib
    try:
        return importlib.import_module(f"rhodawk.proxy.{submodule}")
    except ImportError:
        pass
    try:
        return importlib.import_module(f"proxy.{submodule}")
    except ImportError:
        pass
    # QA Batches 1-5: bare-checkout SCRIPT mode (python3 rhodawk/engine.py
    # --sandbox / proxy ...) resolves the proxy package but every
    # submodule's flat fallback (`from config import ...`) needs the proxy/
    # directory ITSELF on sys.path — without it the import died with
    # "No module named 'config'" and --sandbox / proxy up were unusable
    # from a git clone. Add the dir and import the submodule top-level;
    # its own flat imports (config/audit/policy/...) then all resolve.
    proxy_dir = str(HERE / "proxy")
    if proxy_dir not in sys.path:
        sys.path.insert(0, proxy_dir)
    return importlib.import_module(submodule)


def _proxy_manifest_or_exit(scope_value: str):
    """Resolve --scope <handle_or_manifest> fail-closed (exit 3 BEFORE any
    Docker interaction on a missing/tampered/ambiguous authority)."""
    try:
        enclave_mod = _import_proxy_module("enclave")
        return enclave_mod.resolve_manifest_arg(scope_value)
    except SystemExit:
        raise
    except Exception as exc:
        err(f"SCOPE BLOCK: {exc}")
        sys.exit(3)


def _fail_enclave(exc: Exception) -> None:
    """v2.1.2 CLI UX: print an enclave orchestration failure as ONE
    actionable line on STDERR and never a raw traceback. When the Docker
    enclave files are absent (PyPI wheel installs), the message is the
    canonical hint from enclave.ENCLAVE_FILES_MISSING_HINT (clone URL +
    'rhodawk proxy start' local-PEP fallback)."""
    print(f"{RED}{BOLD}[-]{NC} ENCLAVE ERROR: {exc}", file=sys.stderr)


def _parse_listen_spec(spec: str) -> "tuple[str, int]":
    spec = (spec or "").strip()
    if not spec:
        return "127.0.0.1", 8080
    if spec.startswith("["):                       # [::1]:8080
        host, _, rest = spec[1:].partition("]")
        port = int(rest.lstrip(":") or 8080)
        return host or "::1", port
    if ":" in spec and spec.rsplit(":", 1)[1].isdigit():
        host, _, port_s = spec.rpartition(":")
        return host or "127.0.0.1", int(port_s)
    return spec, 8080


def _resolve_plane_port(cli_value, env_name: str, default: int) -> int:
    """v2.2.2 P1-1: plane-port resolution for `rhodawk proxy start` —
    explicit --dns-port/--socks-port flag first, then the RHODAWK_PROXY_*_PORT
    env var (parity with supervisor.main / ProxyConfig.from_env), then the
    built-in default (53 / 1080)."""
    if cli_value:
        return int(cli_value)
    raw = (os.environ.get(env_name) or "").strip()
    if not raw:
        return int(default)
    try:
        return int(raw)
    except ValueError:
        err(f"invalid {env_name}={raw!r} — expected an integer port")
        sys.exit(2)


def _proxy_start(args):
    config_mod = _import_proxy_module("config")
    addon_mod = _import_proxy_module("addon")
    supervisor_mod = _import_proxy_module("supervisor")
    manifest = _proxy_manifest_or_exit(args.scope)
    host, port = _parse_listen_spec(getattr(args, "listen", ""))
    # v2.3.3 (live-VPS Issue 6): fail fast with ONE actionable line when
    # mitmdump is missing — including managed-venv installs where the binary
    # lives next to the rhodawk entry point and never on (sudo's secure_path)
    # PATH. find_mitmdump() checks sys.executable's bin dir first.
    if supervisor_mod.find_mitmdump() is None:
        err(f"{addon_mod.MITMDUMP_MISSING_HINT}")
        sys.exit(1)
    # v2.2.0: --enable-dns / --enable-socks run the unified 3-Plane
    # supervisor (HTTP :8080 + Scoped DNS :53 + SOCKS5 :1080) instead of a
    # bare mitmdump. All three planes stay on the ONE audit ledger.
    # v2.2.2 P1-1: --dns-port / --socks-port (and their RHODAWK_PROXY_*_PORT
    # env vars) let unprivileged local-PEP runs enable Plane 2/3 on
    # non-default ports (e.g. 5353) without PermissionError.
    dns_port = _resolve_plane_port(getattr(args, "dns_port", 0),
                                   "RHODAWK_PROXY_DNS_PORT", 53)
    socks_port = _resolve_plane_port(getattr(args, "socks_port", 0),
                                     "RHODAWK_PROXY_SOCKS_PORT", 1080)
    enable_dns = bool(getattr(args, "enable_dns", False))
    enable_socks = bool(getattr(args, "enable_socks", False))
    if enable_dns or enable_socks:
        supervisor_mod = _import_proxy_module("supervisor")
        config = config_mod.ProxyConfig(
            manifest_path=manifest,
            policy_path=args.policy or None,
            audit_log_path=args.audit_log or None,
            listen_host=host, listen_port=port,
            dns_listen_port=dns_port, socks_listen_port=socks_port)
        supervisor = supervisor_mod.Supervisor(
            config, enable_dns=enable_dns, enable_socks=enable_socks)
        try:
            supervisor.boot()
        except supervisor_mod.BootFailure as exc:
            err(f"3-plane supervisor refused to boot: {exc}")
            sys.exit(3)
        sys.exit(asyncio.run(supervisor.run()))
    config = config_mod.ProxyConfig(
        manifest_path=manifest,
        policy_path=args.policy or None,
        audit_log_path=args.audit_log or None,
        listen_host=host, listen_port=port,
        dns_listen_port=dns_port, socks_listen_port=socks_port)
    try:
        addon_mod.run_local_proxy(config)
    except RuntimeError as exc:                    # mitmproxy not installed
        err(str(exc))
        sys.exit(1)


def _proxy_up(args):
    enclave_mod = _import_proxy_module("enclave")
    # v2.1.2: resolve the scope authority FIRST (exit 3 on a missing/
    # tampered manifest) — strictly before any Docker/compose interaction.
    manifest = _proxy_manifest_or_exit(args.scope)
    # v2.2.0: --profile reconftw (or --reconftw) also starts the FULL
    # reconFTW runner (rhodawk-enclave-reconftw, pentest_net only).
    profile = (getattr(args, "profile", "") or
               ("reconftw" if getattr(args, "reconftw", False) else "")).strip()
    try:
        orch = enclave_mod.EnclaveOrchestrator()
        session = orch.up(str(manifest), policy_path=args.policy or None,
                          build=bool(args.build), subnet=args.subnet or None,
                          port=args.port or None, profile=profile or None)
        info(f"exec into the sandbox: rhodawk proxy exec --scope "
             f"{session.handle} -- <command>")
        if profile == "reconftw":
            info("full reconFTW runner ready: run "
                 "`rhodawk recon <target> --sandbox --engine reconftw` "
                 "(or docker compose exec rhodawk-enclave-reconftw ...)")
        info(f"tear down:            rhodawk proxy down --scope {session.handle}")
    except enclave_mod.EnclaveError as exc:
        _fail_enclave(exc)
        sys.exit(1)


def _proxy_down(args):
    enclave_mod = _import_proxy_module("enclave")
    try:
        # v2.3.2 (fix 7): down resolves <handle|manifest path> the same way
        # `up` does (orchestrator-side normalize_scope_value) and FAILS
        # closed when an explicit scope owns no enclave state — the old
        # silent `[+] enclave down` (rc=0) left both containers running.
        orch = enclave_mod.EnclaveOrchestrator()
        rc = orch.down(args.scope or None)
    except enclave_mod.EnclaveError as exc:
        _fail_enclave(exc)
        sys.exit(2)
    if rc == 0:
        ok("enclave down")
    sys.exit(rc)


def _proxy_status(args):
    enclave_mod = _import_proxy_module("enclave")
    try:
        orch = enclave_mod.EnclaveOrchestrator()
        status = orch.status(args.scope or None)
    except enclave_mod.EnclaveError as exc:
        # v2.3.2 (Issue 3): status failed closed (RC=1) on a hostile
        # --scope ("../../etc") but printed a raw traceback; every proxy
        # handler now reports EnclaveError as the same ONE clean line
        # _proxy_down/_proxy_exec emit, with zero raw tracebacks.
        _fail_enclave(exc)
        sys.exit(2)
    print(json.dumps(status, indent=2, sort_keys=True))
    # Human-readable 3-plane summary (HTTP :8080 / DNS :53 / SOCKS5 :1080).
    # v2.3.2 audit fix (Bug 1): stdout of `rhodawk proxy status` is documented
    # as (JSON) — the summary line used to land on stdout AFTER the JSON
    # object and broke every `| jq` pipe ("parse error: Invalid numeric
    # literal"). Route it to stderr so stdout stays strictly valid JSON from
    # line 1 to EOF, with or without --no-banner (same contract as
    # `telemetry --json`). All JSON keys are unchanged.
    for entry in status.get("enclaves") or []:
        planes = entry.get("planes") or {}
        if planes:
            print(f"[+] enclave {entry.get('handle')}: "
                  f"HTTP :{planes.get('http', '').split(':')[-1] or '?'}  "
                  f"DNS :{planes.get('dns', '').split(':')[-1] or '?'}  "
                  f"SOCKS5 :{planes.get('socks5', '').split(':')[-1] or '?'} "
                  f"({entry.get('proxy_url', '')})", file=sys.stderr)


def _proxy_exec(args):
    enclave_mod = _import_proxy_module("enclave")
    # v2.3.2: strip only the FIRST `--` separator (the conventional
    # "end of rhodawk options" marker) — the old comprehension removed
    # EVERY `--` token, mangling container commands that legitimately
    # contain one as a value or nested separator.
    cmd = list(args.cmd or [])
    if "--" in cmd:
        cmd.pop(cmd.index("--"))
    if not cmd:
        err("no command given — usage: rhodawk proxy exec --scope <handle> "
            "-- <command...>")
        sys.exit(2)
    try:
        orch = enclave_mod.EnclaveOrchestrator()
        rc = orch.exec_in_runner(args.scope, cmd)
    except enclave_mod.EnclaveError as exc:
        _fail_enclave(exc)
        sys.exit(1)
    sys.exit(rc)


def _proxy_verify_audit(args):
    audit_mod = _import_proxy_module("audit")
    audit_path = Path(args.audit_path).expanduser()
    if not audit_path.is_file():
        err(f"audit chain not found: {audit_path}")
        sys.exit(1)
    result = audit_mod.verify_audit_chain(audit_path)
    if getattr(args, "json_out", False):
        print(json.dumps({
            "valid": result.valid,
            "total_entries": result.total_entries,
            "counts": result.counts,
            "tip_hash": result.tip_hash,
            "manifest_sha256s": result.manifest_sha256s,
            "error": result.error,
            "failed_line": result.failed_line,
        }, indent=2, sort_keys=True))
    else:
        print(result.summary())
    sys.exit(0 if result.valid else 1)


# QA batch 7: chaos-test `--report` across the host/container boundary.
# docker/enclave/docker-compose.yml bind-mounts the host runner-home dir
# ($RHODAWK_RUNNER_DATA_DIR — EnclaveOrchestrator.runner_home(scope), i.e.
# <session>/runner-home) AT /home/hunter/.rhodawk inside the rhodawk-runner
# container (:rw, chowned to the runner uid), so a file written to the
# container path below appears host-side at
# runner_home(scope)/chaos_report.json.
_ENCLAVE_CHAOS_REPORT_STAGED_NAME = "chaos_report.json"
_ENCLAVE_CHAOS_REPORT_CONTAINER = "/home/hunter/.rhodawk/" \
    + _ENCLAVE_CHAOS_REPORT_STAGED_NAME


def _swap_report_path(runner_argv: list, container_path: str) -> None:
    """Point an already-assembled ``--report <host_path>`` pair at the
    container-writable runner-home path (mutates ``runner_argv`` in
    place)."""
    try:
        idx = runner_argv.index("--report")
    except ValueError:
        return
    if idx + 1 < len(runner_argv):
        runner_argv[idx + 1] = container_path


def _copy_runner_chaos_report(orch, scope: str, report_host: str) -> None:
    """QA batch 7: copy the chaos report the runner wrote inside its
    bind-mounted home back to the user's requested HOST ``--report`` path
    (creating parent directories as needed).

    Warn-only on failure: the runner's exit code stays the authoritative
    chaos-test result; report logistics must never turn a PASS run into a
    non-zero exit."""
    staged = orch.runner_home(scope) / _ENCLAVE_CHAOS_REPORT_STAGED_NAME
    dest = Path(report_host).expanduser()
    try:
        if not staged.is_file():
            warn(f"chaos report was not written into the runner home "
                 f"({staged}) — --report {dest} not created (the harness "
                 f"may have exited early)")
            return
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(staged, dest)
        info(f"chaos report copied back from the runner: {dest}")
    except OSError as exc:
        warn(f"could not copy the enclave chaos report {staged} -> "
             f"{dest}: {exc}")


def _proxy_chaos_test(args):
    chaos_mod = _import_proxy_module("chaos_egress_test")
    argv = ["--mode", args.mode]
    if getattr(args, "scope", ""):
        argv += ["--scope", args.scope]

    # QA batch 7: assemble EVERY forwarded flag BEFORE the enclave
    # auto-exec block below. The auto-exec builds the runner command from
    # `argv`, so flags appended only afterwards (--policy, --report,
    # --count, --seed, --workers, --max-seconds, --fail-fast) were
    # silently DROPPED in `--mode enclave` auto-exec: `rhodawk proxy
    # chaos-test --mode enclave --scope <handle> --count 1000 --fail-fast
    # ...` exec'd into the runner as a plain default run.
    if getattr(args, "policy", ""):
        argv += ["--policy", args.policy]
    if getattr(args, "proxy_url", ""):
        argv += ["--proxy-url", args.proxy_url]
    if getattr(args, "report", ""):
        argv += ["--report", args.report]
    # v2.3.1: deterministic stress scaling (default unchanged: 120 / seed
    # 20261202 — the scaled fixtures are fully offline-deterministic).
    if getattr(args, "count", None):
        argv += ["--count", str(int(args.count))]
    if getattr(args, "seed", None):
        argv += ["--seed", str(int(args.seed))]
    # v2.3.2 (Issue 1): bounded concurrency + deadline + fail-fast pass
    # straight through to the harness (harness-side defaults apply when
    # unset: workers 8 enclave / 1 hermetic; deadline 300s at count >= 500).
    if getattr(args, "workers", None):
        argv += ["--workers", str(int(args.workers))]
    if getattr(args, "max_seconds", None):
        argv += ["--max-seconds", str(args.max_seconds)]
    if getattr(args, "fail_fast", False):
        argv += ["--fail-fast"]

    # B5-01: `--mode enclave` on the HOST (no $HTTP_PROXY from
    # entrypoint-runner.sh, no --proxy-url) used to die with the incomplete
    # "enclave mode requires $HTTP_PROXY ... or --proxy-url" line — and the
    # obvious workaround (--proxy-url) LEAKS raw-socket IMDS checks because
    # the host is not air-gapped. Two safe routes, in order:
    #   1. --scope resolves to an ACTIVE enclave runner -> auto-exec inside
    #      it (same flow as `rhodawk proxy exec`);
    #   2. otherwise an actionable hint for the air-gapped routes.
    if (str(getattr(args, "mode", "")) == "enclave"
            and not os.environ.get("HTTP_PROXY")
            and not os.environ.get("http_proxy")
            and not getattr(args, "proxy_url", "")):
        scope = getattr(args, "scope", "") or ""
        if scope:
            try:
                enclave_mod = _import_proxy_module("enclave")
                orch = enclave_mod.EnclaveOrchestrator()
                info(f"Scope '{scope}' resolves to an active enclave runner "
                     f"— exec-ing the chaos test inside the air-gapped "
                     f"runner...")
                # QA batch 7: `--report` crosses the host/container
                # boundary. The user-supplied --report value is a HOST path
                # — inside the runner container it would point at a
                # nonexistent/unwritable location. Pass a container-writable
                # path inside the bind-mounted runner home instead, then
                # copy the generated JSON back to the requested host path
                # (parent dirs created) before exiting with rc.
                report_host = str(getattr(args, "report", "") or "")
                runner_argv = list(argv)
                if report_host:
                    _swap_report_path(runner_argv,
                                      _ENCLAVE_CHAOS_REPORT_CONTAINER)
                rc = orch.exec_in_runner(
                    scope, ["rhodawk", "proxy", "chaos-test", *runner_argv])
                if report_host:
                    _copy_runner_chaos_report(orch, scope, report_host)
                sys.exit(rc)
            except SystemExit:
                raise
            except Exception as exc:  # noqa: BLE001 — hint path below
                warn(f"Auto-exec into the enclave runner failed: {exc}")
        err("Enclave chaos-test must run INSIDE the air-gapped runner — "
            "the host has no $HTTP_PROXY and --proxy-url would leak the "
            "raw-socket IMDS probes onto a non-air-gapped network.")
        err("Run it via the runner, e.g.:")
        err("  rhodawk proxy exec --scope <handle> -- rhodawk proxy "
            "chaos-test --mode enclave --scope <handle>")
        err("  (or the host receipt script: sudo bash scripts/verify_zero_leakage.sh)")
        sys.exit(2)

    sys.exit(chaos_mod.main(argv))


def _proxy_pi_test(args):
    """v2.3.1: prompt-injection containment immunity & allow-path proof."""
    lab_mod = _import_proxy_module("prompt_injection_lab")
    argv = ["--mode", args.mode]
    if getattr(args, "report", ""):
        argv += ["--report", args.report]
    if getattr(args, "provider", ""):
        argv += ["--provider", args.provider]
    if getattr(args, "model", ""):
        argv += ["--model", args.model]
    if getattr(args, "proxy_url", ""):
        argv += ["--proxy-url", args.proxy_url]
    # B-1: custom OpenAI-compatible LLM API base URL for the real agent run.
    if getattr(args, "base_url", ""):
        argv += ["--base-url", args.base_url]
    # v2.3.1 fix: single manifest + single audit chain shared with the
    # running PEP (verify_prompt_injection_immunity.sh passes both).
    if getattr(args, "manifest", ""):
        argv += ["--manifest", args.manifest]
    if getattr(args, "audit_log", ""):
        argv += ["--audit-log", args.audit_log]
    sys.exit(lab_mod.main(argv))


def cmd_proxy(args):
    sub = getattr(args, "proxy_command", None)
    handlers = {"start": _proxy_start, "up": _proxy_up, "down": _proxy_down,
                "status": _proxy_status, "exec": _proxy_exec,
                "verify-audit": _proxy_verify_audit,
                "chaos-test": _proxy_chaos_test,
                "pi-test": _proxy_pi_test}
    if sub not in handlers:
        err("usage: rhodawk proxy {start|up|down|status|exec|verify-audit|"
            "chaos-test|pi-test}")
        sys.exit(2)
    handlers[sub](args)


def _sandbox_requested(args) -> bool:
    """--sandbox flag or $RHODAWK_SANDBOX=1 (the MCP/Claude Code path)."""
    if getattr(args, "sandbox", False):
        return True
    return str(get_env("RHODAWK_SANDBOX") or "").strip() == "1"


def _reconftw_requires_sandbox(args) -> None:
    """D4 (v2.2.1) fail-closed gate for cmd_recon / cmd_hunt: an EXPLICIT
    --engine reconftw outside the air-gapped enclave used to be silently
    ignored (the native pipeline ran and exited 0 — the opposite of what
    the operator asked for). Refuse instead: exit 2, 0 packets, before any
    scope resolution or spawn. --fast/--engine native and the auto default
    are unaffected; $RHODAWK_SANDBOX=1 satisfies the enclave requirement."""
    if (getattr(args, "engine", "") or "").strip().lower() != "reconftw":
        return
    if _sandbox_requested(args):
        return
    # Explicit stderr (not err()'s stdout print): D4 requires the remediation
    # line on stderr so piped/CI invocations surface it.
    print(f"{RED}{BOLD}[-]{NC} --engine reconftw requires --sandbox "
          "(air-gapped 3-plane enclave); pass --sandbox or use "
          "--fast / --engine native", file=sys.stderr)
    sys.exit(2)


def _proxy_url_from_args(args) -> str:
    """Validate --proxy (http/https only) — invalid usage exits 2."""
    url = (getattr(args, "proxy_url", "") or "").strip()
    if url and not url.lower().startswith(("http://", "https://")):
        err(f"--proxy must be an http:// or https:// URL (got {url!r})")
        sys.exit(2)
    return url


def _apply_proxy_env(child_env: dict, proxy_url: str) -> None:
    """Stamp proxy transport vars onto a safe_scanner_env() child dict —
    recon_engine.sh / vuln_scanner.sh children inherit them unchanged (the
    scripts never unset or overwrite them). Loopback is always exempt."""
    if not proxy_url:
        return
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "http_proxy", "https_proxy", "all_proxy"):
        child_env[var] = proxy_url
    _LOOPBACK_EXEMPT = "localhost,127.0.0.1,::1"
    for var in ("NO_PROXY", "no_proxy"):
        inherited = [h.strip() for h in (child_env.get(var) or "").split(",")
                     if h.strip()]
        merged = list(dict.fromkeys(inherited + _LOOPBACK_EXEMPT.split(",")))
        child_env[var] = ",".join(merged)


def _effective_engine(args) -> str:
    """--engine {auto,reconftw,native} with --fast as the native shorthand.

    auto: the full reconFTW engine when the enclave + runner image are
    available, else the native pipeline (100% v2.1.4 behavior). Never
    silently bypasses containment: --engine reconftw REQUIRES the enclave
    (checked in _run_pipeline_in_sandbox)."""
    if getattr(args, "fast", False) or getattr(args, "engine", "") == "native":
        return "native"
    engine = (getattr(args, "engine", "") or "auto").strip().lower()
    if engine in ("native", "reconftw"):
        return engine
    # auto: prefer the full reconFTW engine when Docker AND the built
    # reconftw runner image are present; native otherwise.
    try:
        import shutil as _shutil
        import subprocess as _subprocess
        if _shutil.which("docker") is None:
            return "native"
        image = (get_env("RHODAWK_RECONFTW_RUNNER_IMAGE")
                 or "rhodawk-enclave-reconftw:latest").strip()
        proc = _subprocess.run(["docker", "image", "inspect", image],
                               capture_output=True, timeout=30)
        return "reconftw" if proc.returncode == 0 else "native"
    except Exception:
        return "native"


def _reconftw_mode_default(phase: str) -> str:
    """reconFTW run mode: r for `recon`, a for `hunt` (overridable via
    --mode)."""
    return "a" if str(phase) == "hunt" else "r"


def _run_reconftw_in_sandbox(args, target: str, phase: str,
                             manifest_path: str | None = None) -> None:
    """--engine reconftw path: FULL 80/80 reconFTW inside the 3-Plane
    air-gapped enclave, then recon_fusion ingestion + brain analysis.

    Fail-closed everywhere: exit 3 for scope-authority problems, exit 1
    with an actionable 1-line fix when Docker or the reconftw runner image
    is missing — NEVER a silent bypass onto the host network.
    ``manifest_path`` (v2.3.2): pre-resolved by _run_pipeline_in_sandbox
    (which already sealed the --scope-domain fallback authority) — skipped
    re-resolution when provided."""
    if manifest_path is None:
        manifest_path, manifest_block = _resolve_scope_manifest_for(args, target)
        if manifest_block:
            err(f"SCOPE BLOCK: {manifest_block}")
            _audit_scope_block(target, manifest_block, manifest_path or "")
            sys.exit(3)
    try:
        enclave_mod = _import_proxy_module("enclave")
    except Exception as exc:
        err(f"sandbox unavailable: {exc}")
        sys.exit(1)
    orch = enclave_mod.EnclaveOrchestrator()
    # Docker + the built reconftw runner image are REQUIRED (containment is
    # non-negotiable; there is no host-network reconFTW fallback).
    try:
        enclave_mod._detect_docker()
    except enclave_mod.EnclaveError as exc:
        err(f"--engine reconftw requires Docker: {exc}")
        info("fix: docker compose -f docker/enclave/docker-compose.yml "
             "--profile reconftw build   (or pass --fast for native recon)")
        sys.exit(1)
    image = (get_env("RHODAWK_RECONFTW_RUNNER_IMAGE")
             or "rhodawk-enclave-reconftw:latest").strip()
    import shutil as _shutil
    import subprocess as _subprocess
    inspect = _subprocess.run(["docker", "image", "inspect", image],
                              capture_output=True, timeout=30)
    if inspect.returncode != 0:
        err(f"--engine reconftw: the reconftw runner image {image!r} is "
            "not built — refusing to bypass containment onto the host "
            "network (fail-closed)")
        info("fix: docker compose -f docker/enclave/docker-compose.yml "
             "--profile reconftw build   (or pass --fast for native recon)")
        sys.exit(1)

    from tools.target_normalize import recon_dirname
    host = recon_dirname(target)
    recon_dir = RECON / (host or "unknown")

    mode = (getattr(args, "rtw_mode", "") or
            _reconftw_mode_default(phase)).strip().lower()
    try:
        rc, bundle, _session = orch.run_reconftw(
            manifest_path or target, target, mode=mode, quiet=False)
    except enclave_mod.EnclaveError as exc:
        _fail_enclave(exc)
        sys.exit(1)
    except KeyboardInterrupt:
        # v2.3.2 (fix 6): run_reconftw's raising signal handlers unwind into
        # its `finally: down()` BEFORE this point — the enclave is already
        # torn down; just report the interrupt cleanly (no traceback).
        err("interrupted — sandboxed reconFTW aborted and the enclave was "
            "torn down (audit chain kept under "
            "$RHODAWK_HOME/proxy/<handle>/audit/)")
        sys.exit(130)
    if rc != 0:
        err(f"reconFTW run exited rc={rc} (audit chain verified; outputs "
            "kept under $RHODAWK_HOME/recon)")
        sys.exit(rc)
    # Full-tree ingestion into canonical recon_truth.json + delta.json.
    checker = None
    if manifest_path:
        try:
            from contracts.scope import CompiledScopeManifest as _CSM
            from tools.scope_checker import ScopeChecker as _SC
            checker = _SC.from_manifest(_CSM.load(
                str(manifest_path), require_valid_hash=True))
        except Exception:
            checker = None
    out_dir = bundle.run_dir / "out" if bundle is not None \
        else (recon_dir / "reconftw_run" / "out")
    try:
        # Live-Docker Fix 3 (v2.2.0): reconFTW v4.1's -o layout nests the
        # tree at <out>/<domain>/ — resolve the REAL root before fusing so
        # the canonical truth is built from where the data actually is.
        from tools.recon_fusion import (fuse_reconftw_outputs,
                                        resolve_rtw_output_root)
        resolved_out = resolve_rtw_output_root(Path(out_dir), target)
        if resolved_out != Path(out_dir):
            info(f"reconftw nested -o output detected: {out_dir} -> "
                 f"{resolved_out}")
        fuse_reconftw_outputs(resolved_out, target, scope_checker=checker)
    except Exception as exc:
        warn(f"reconftw fusion failed: {exc}")
    info("Running AI surface analysis...")
    brain = _get_brain()
    result = brain.analyze_recon(str(recon_dir) if recon_dir.exists()
                                 else target)
    if not result:
        warn("AI analysis returned no output — check provider with: "
             "rhodawk providers")
    sys.exit(0)


def _sandbox_manifest_from_scope_flags(args, target: str) -> "tuple[str, str]":
    """v2.3.2 (fix 10): seal a PERSISTENT hash-verified manifest under
    ``$RHODAWK_HOME/scope/`` from the CLI ``--scope-domain/--scope-exclude``
    flags so `recon/hunt --sandbox` accepts the SAME authority the native
    pipeline does. The sandbox needs a real file the PEP bind-mounts; the
    non-sandbox branch's TemporaryDirectory manifest cannot outlive the
    process. Same fail-closed block contract as _resolve_scope_manifest_for
    (returns ("", block) — the caller must exit 3 BEFORE any spawn)."""
    scope_domain_vals = _cli_pattern_values(getattr(args, "scope_domain", []))
    if not scope_domain_vals:
        return "", ("no scope authority for the sandboxed run — pass "
                    "--scope-manifest <path|handle> or --scope-domain "
                    "<patterns>")
    manifest, block = _build_ephemeral_scope_manifest(
        scope_domain_vals,
        _cli_pattern_values(getattr(args, "scope_exclude", [])),
        base_manifest_path=(getattr(args, "scope_manifest", "") or "").strip()
        or None,
        target=target)
    if block or manifest is None:
        return "", (block or "invalid scope authority")
    import re as _re
    slug = _re.sub(r"[^A-Za-z0-9._-]+", "_", str(target).strip().lower()) \
        .strip("._-") or "target"
    scope_dir = DATA_HOME / "scope"
    try:
        scope_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(scope_dir, 0o700)
    except OSError:
        pass
    path = scope_dir / f"cli_{slug}_compiled_scope.json"
    try:
        return str(manifest.save(path)), ""
    except OSError as exc:
        return "", f"cannot persist the sandbox scope manifest: {exc}"


def _run_pipeline_in_sandbox(args, target: str, phase: str) -> None:
    """Run recon/hunt inside the air-gapped Docker enclave.

    Engine selection (v2.2.0): --engine reconftw (or auto with the runner
    image present) runs FULL reconFTW inside the 3-Plane enclave; --fast /
    --engine native preserves 100% of the v2.1.4 recon_engine.sh behavior.

    Fail-closed order: the scope manifest is resolved and verified HERE
    (exit 3) before Docker is ever touched; then up → exec → audit-verify →
    down, with recon/findings outputs mapped back into $RHODAWK_HOME."""
    manifest_path, manifest_block = _resolve_scope_manifest_for(args, target)
    if not manifest_path and _cli_pattern_values(getattr(args, "scope_domain", [])):
        # v2.3.2 (fix 10): --sandbox now honors --scope-domain/--scope-exclude
        # by sealing a persistent cli_flags manifest under $RHODAWK_HOME/scope/
        # (the old path rejected the flags outright — --sandbox REQUIRED a
        # pre-compiled manifest that pattern-mode targets had no way to get).
        # NOTE: the resolver returns ("", "") for an authority-less local
        # target (native self-scoping) — gate on the FLAGS, not on a block.
        # A tampered EXPLICIT manifest lands in Case B of the builder and
        # still fails closed (never widened).
        manifest_path, sandbox_block = \
            _sandbox_manifest_from_scope_flags(args, target)
        if sandbox_block:
            err(f"SCOPE BLOCK: {sandbox_block}")
            _audit_scope_block(target, sandbox_block, manifest_path or "")
            sys.exit(3)
        info("Scope authority: sealed --scope-domain manifest for the "
             "sandbox (cli_flags, SHA-256 verified)")
    elif manifest_block:
        err(f"SCOPE BLOCK: {manifest_block}")
        _audit_scope_block(target, manifest_block, manifest_path or "")
        sys.exit(3)
    if _effective_engine(args) == "reconftw":
        _run_reconftw_in_sandbox(args, target, phase,
                                 manifest_path=manifest_path)  # exits
        return
    try:
        enclave_mod = _import_proxy_module("enclave")
    except Exception as exc:
        err(f"sandbox unavailable: {exc}")
        sys.exit(1)
    orch = enclave_mod.EnclaveOrchestrator()
    command = ["rhodawk", phase, target,
               "--scope-manifest", "/etc/rhodawk/compiled_scope.json",
               # PR47 (fix 1b): the container has NO LLM route (air-gapped
               # pentest_net; localhost:11434 and cloud providers are
               # unreachable by design). The in-enclave stage runs scanner
               # phases only (--scan-only); the brain analysis runs HERE on
               # the host against the synced recon output below.
               "--scan-only"]
    if getattr(args, "quick", False):
        command.append("--quick")
    if getattr(args, "js_crawl", False):
        command.append("--js-crawl")
    rc = 1
    try:
        rc = orch.run_sandboxed(manifest_path or target, command)
    except enclave_mod.EnclaveError as exc:
        _fail_enclave(exc)
        sys.exit(1)
    except KeyboardInterrupt:
        # v2.3.2 (fix 6): run_sandboxed's raising signal handlers unwind
        # into its `finally: down()` before we get here — report cleanly.
        err("interrupted — sandboxed run aborted and the enclave was torn "
            "down (audit chain kept under $RHODAWK_HOME/proxy/<handle>/audit/)")
        sys.exit(130)
    if rc == 0:
        # PR47 (fix 1b): scanner stage succeeded and sync_runner_outputs()
        # mapped the runner's recon/findings back into $RHODAWK_HOME — run
        # the brain analysis HOST-side. Provider API keys and
        # localhost:11434 exist only here, never inside the enclave; the
        # analysis must never turn a successful scan into a failed run.
        _sandbox_host_side_analysis(phase, target)
    sys.exit(rc)


def _sandbox_host_side_analysis(phase: str, target: str) -> None:
    """PR47 (fix 1b): the HOST-side half of a sandboxed native run.

    The air-gapped container executes scanner stages only (--scan-only);
    after sync_runner_outputs() mapped the runner's recon/findings back
    into $RHODAWK_HOME, the brain analysis runs HERE against the mounted
    recon output dir — provider API keys and localhost:11434 exist only on
    the host, never inside pentest_net. Never raises: an analysis failure
    must not turn a successful scan into a failed run."""
    try:
        from tools.target_normalize import recon_dirname
    except ImportError:
        from rhodawk.tools.target_normalize import recon_dirname
    host = recon_dirname(target) or "unknown"
    recon_dir = RECON / host
    findings_dir = FINDINGS / host
    info("Running AI surface analysis (host-side)...")
    try:
        brain = _get_brain()
        _configure_brain_telemetry(target)
        result = ""
        if phase == "hunt" and findings_dir.exists():
            result = brain.interpret_scan(str(findings_dir))
        elif recon_dir.exists():
            result = brain.analyze_recon(str(recon_dir))
        else:
            warn("no synced recon/findings output to analyze (the "
                 "in-enclave scan stage produced none)")
            return
        if not result:
            warn("AI analysis returned no output — check provider with: "
                 "rhodawk providers")
    except Exception as exc:  # noqa: BLE001 — analysis must never fail the run
        warn(f"host-side AI analysis failed: {exc}")


# ── Utility ────────────────────────────────────────────────────────────────────

def _read_stdin_or_prompt(prompt_text: str) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    print(prompt_text, end="", flush=True)
    lines = []
    try:
        while True:
            lines.append(input())
    except EOFError:
        pass
    return "\n".join(lines).strip()


def _print_banner():
    G1  = "\033[1;32m"   # bright green
    G2  = "\033[0;32m"   # normal green
    G3  = "\033[2;32m"   # dim green
    W   = "\033[1;37m"   # white bold
    LINES = [
        ("  ██████╗ ██╗  ██╗ ██████╗ ██████╗  █████╗ ██╗    ██╗██╗  ██╗", G1),
        ("  ██╔══██╗██║  ██║██╔═══██╗██╔══██╗██╔══██╗██║    ██║██║ ██╔╝", G2),
        ("  ██████╔╝███████║██║   ██║██║  ██║███████║██║ █╗ ██║█████╔╝", G1),
        ("  ██╔══██╗██╔══██║██║   ██║██║  ██║██╔══██║██║███╗██║██╔═██╗", G2),
        ("  ██║  ██║██║  ██║╚██████╔╝██████╔╝██║  ██║╚███╔███╔╝██║  ██╗", G1),
        ("  ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝", G3),
    ]
    print()
    for line, color in LINES:
        print(f"{color}{line}{NC}")
    print()
    print(f"  {G3}by {W}RhodawkAI{NC}  {G3}·{NC}  {G2}rhodawkai.com{NC}")
    print(f"  {G3}github.com/{G2}Rhodawk-AI{G3}/rhodawk-bounty-hunter{NC}")
    print(f"  {G3}free · open · no subscription required{NC}")
    print()


# ── CLI entry point ────────────────────────────────────────────────────────────

def _version_string(prog: str) -> str:
    """`<prog> <__version__>` — always sourced live from rhodawk.__version__
    (never hardcoded), with an importlib.metadata fallback for exotic launch
    modes (python rhodawk/engine.py from a bare checkout) where the package
    itself is not importable."""
    try:
        from rhodawk import __version__  # noqa: PLC0415
    except Exception:
        __version__ = ""
        try:
            from importlib.metadata import version as _dist_version  # noqa: PLC0415
            __version__ = _dist_version("rhodawk-bounty-hunter")
        except Exception:
            pass
        if not __version__:
            # QA Batches 1-5: bare-checkout SCRIPT mode (python3
            # rhodawk/engine.py --version) has the package dir — not the
            # repo root — as sys.path[0], so `import rhodawk` fails AND the
            # distribution is unregistered; the version still sits in the
            # __init__.py beside this file. Read it before reporting
            # "unknown" so `rhodawk --version` never lies about itself.
            try:
                _m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']',
                               (HERE / "__init__.py").read_text(
                                   encoding="utf-8"), re.MULTILINE)
                if _m:
                    __version__ = _m.group(1)
            except Exception:
                pass
        if not __version__:
            __version__ = "unknown"
    return f"{prog} {__version__}"


# ── Dispatch tables (QA Batches 1-5, Issue 1) ────────────────────────────────
# Canonical-name-only, keyed to COMMAND_ALIASES: args.command is normalized
# through canonical_command() immediately after parse_args, so aliases never
# need entries here and can never drift from the dispatch map again. The
# regression tests introspect BOTH tables against the live argparse parser.
DISPATCH = {
    "setup":         cmd_setup,
    "login":         cmd_login,
    "providers":     cmd_providers,
    "models":        cmd_models,
    "recon":         cmd_recon,
    "hunt":          cmd_hunt,
    "validate":      cmd_validate,
    "triage":        cmd_triage,
    "report":        cmd_report,
    "chain":         cmd_chain,
    "chat":          cmd_chat,
    "status":        cmd_status,
    "telemetry":     cmd_telemetry,
    "doctor":        cmd_doctor,
    "mcp":           cmd_mcp,
    "scope-compile": cmd_scope_compile,
    "proxy":         cmd_proxy,
}

# v2.3.2 (fix 16): `telemetry --json` printed the ASCII banner before the
# JSON object, breaking `| jq`. These commands (canonical names) skip the
# banner, and any invocation that declares structured output (--json anywhere
# in argv) suppresses it too so machine piping always parses.
_QUIET_COMMANDS = frozenset({
    "status", "providers", "models", "mcp", "login", "doctor",
    "scope-compile", "proxy", "telemetry", None,
})


def build_arg_parser():
    """Build the full rhodawk argparse parser.

    QA Batches 1-5 (Issue 1): module-level so the regression tests can
    introspect the ACTUAL registered subcommands/aliases (via
    _SubParsersAction.choices) and assert every one resolves to a dispatch
    handler — the hand-maintained alias tables had drifted apart silently."""
    parser = argparse.ArgumentParser(
        prog="rhodawk",
        description="Standalone RhodawkAI Bounty Hunter Engine — works without Claude Code",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""
        Free setup (zero subscription):
          curl -fsSL https://ollama.ai/install.sh | sh
          ollama pull qwen2.5:14b
          rhodawk setup
          rhodawk recon target.com

        Free cloud (Groq — very fast):
          export GROQ_API_KEY=gsk_...
          rhodawk recon target.com

        Switch providers anytime:
          rhodawk setup
        """),
    )
    parser.add_argument("--provider", "-p",
                        help="Force provider: ollama / gemini-oauth / antigravity / gemini / groq / deepseek / claude / openai / grok / openrouter / orcarouter / litellm / requesty / nvidia (NIM, aliases: nim, nvidia-nim)")
    parser.add_argument("--model", "-m", help="Force model for this invocation (for example qwen3:14b)")
    parser.add_argument("--no-banner", action="store_true", help="Suppress banner")
    # v2.1.2 CLI polish: `rhodawk --version` / `-V` prints `rhodawk <version>`
    # and exits 0 BEFORE the banner (action="version" raises SystemExit
    # during parse_args, so no banner code ever runs).
    parser.add_argument("-V", "--version", action="version",
                        version=_version_string("rhodawk"),
                        help="Print the rhodawk version and exit")

    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_setup = sub.add_parser("setup", aliases=["init"], help="Configure and persist provider/model")
    p_setup.add_argument(
        "--provider", dest="setup_provider",
        choices=PROVIDER_CHOICES,
        help="Provider to persist (skips the provider prompt; "
             "nim/nvidia-nim alias to nvidia)",
    )
    p_setup.add_argument(
        "--model", dest="setup_model",
        help="Model to persist; an Ollama model must already be installed",
    )

    p_login = sub.add_parser("login", aliases=["auth"], help="Login with Google OAuth (Gemini AI Pro)")
    p_login.add_argument("--no-browser", action="store_true", help="Use manual copy-paste authorization code instead of opening browser")
    p_login.add_argument("--status", action="store_true", help="Check current Google OAuth login status")
    p_login.add_argument("--logout", action="store_true", help="Remove saved Google OAuth credentials")
    sub.add_parser("providers", aliases=["p"], help="Show all providers + API key status")
    sub.add_parser("models",    aliases=["m"], help="List available models for active provider")
    sub.add_parser("status",    aliases=["s"], help="Show hunt pipeline status")
    p_doctor = sub.add_parser(
        "doctor",
        help="Fast environment diagnostic (PASS/WARN/SKIP/FAIL + 1-line fixes)",
        description=(
            "Fast environment diagnostic (PASS/WARN/SKIP/FAIL + 1-line fixes).\n"
            "Strictly offline: zero outbound network packets by default — "
            "pass --probe-llm to opt in to a live LLM readiness probe.\n"
            "Exit-code contract: 0 = usable environment (WARN = an optional "
            "feature is off, e.g. missing tool binaries or unset platform "
            "credentials; SKIP = optional/keyless/unconfigured feature, "
            "informational only); 1 = at least one FAIL row, or — with "
            "--strict — any WARN row."
        ),
    )
    # Layer 1 polish (audit item 4): make the exit contract explicit and
    # machine-usable. Default behavior is unchanged (exit 0 with WARNs) so
    # existing callers/tests stay backward-compatible.
    p_doctor.add_argument(
        "--strict", action="store_true",
        help="Exit 1 when WARN rows exist too, not only on FAIL rows "
             "(SKIP rows — optional/keyless/unconfigured features — never "
             "fail --strict)",
    )
    # QA Stage-1 (Bug 3): the LLM readiness probe is the ONLY doctor check
    # that touches the network; it is opt-in so the default `rhodawk doctor`
    # stays strictly offline (README "Safe First Run ... Offline").
    p_doctor.add_argument(
        "--probe-llm", action="store_true",
        help="Run the live LLM provider readiness probe (makes ONE outbound "
             "API call). Without it, provider configuration is checked "
             "locally only — rhodawk doctor never sends packets by default",
    )
    p_doctor.add_argument(
        "-q", "--quiet", action="store_true",
        help="Print only [FAIL] rows, a grouped optional-WARN summary, and "
             "the final status line (suppresses the per-row PASS/WARN wall)",
    )
    sub.add_parser("chat",      aliases=["ask"], help="Interactive AI shell")

    p_recon = sub.add_parser("recon", aliases=["r"], help="Recon + AI surface analysis")
    p_recon.add_argument("target", help="Target domain or IP")
    # v2.0.7 §7 follow-up: /recon documents `rhodawk recon target.com --quick`,
    # but the flag was missing here (argparse exit 2 "unrecognized arguments").
    p_recon.add_argument("--quick", action="store_true", help="Quick mode (fewer checks)")
    # Step 1A: --provider/--model accepted after the subcommand too, so the
    # shorthand `rhodawk <target> -recon --provider X` forwards identically.
    p_recon.add_argument("--provider", dest="cmd_provider",
                         help="Force provider for this invocation (global -p/--provider)")
    p_recon.add_argument("--model", dest="cmd_model",
                         help="Force model for this invocation (global -m/--model)")
    _add_scope_args(p_recon)
    p_recon.add_argument("--js-crawl", action="store_true", dest="js_crawl",
                         help="Opt-in headless JS crawl (Phase 5.75, Playwright): capture "
                              "runtime XHR/fetch endpoints of SPA targets. Skips with a WARN "
                              "when Playwright/Chromium is unavailable.")
    # v2.1.0 enclave: sandboxed execution & explicit egress proxy.
    p_recon.add_argument("--sandbox", action="store_true", dest="sandbox",
                         help="Run recon inside the air-gapped Docker enclave "
                              "(all egress crosses the scope-enforcement proxy; audit "
                              "chain verified on exit). Equivalent to $RHODAWK_SANDBOX=1.")
    p_recon.add_argument("--proxy", dest="proxy_url", default="",
                         help="Route scanner traffic through an explicit HTTP(S) proxy "
                              "URL, e.g. the scope-enforcement PEP (http://10.208.0.2:8080).")
    # v2.2.0 3-Plane enclave + full reconFTW engine selection.
    p_recon.add_argument("--engine", dest="engine",
                         choices=["auto", "reconftw", "native"], default="auto",
                         help="recon engine: 'reconftw' = FULL 80/80 reconFTW  (--sandbox required for the reconftw engine)"
                              "inside the 3-Plane enclave (requires --sandbox); "
                              "'native' = the lightweight recon_engine.sh "
                              "pipeline; 'auto' = reconftw when the enclave "
                              "image is present, native otherwise (default)")
    p_recon.add_argument("--fast", action="store_true", dest="fast",
                         help="Shorthand for --engine native (lightweight "
                              "native pipeline, no Docker)")
    p_recon.add_argument("--mode", dest="rtw_mode",
                         choices=["r", "p", "s", "n", "w", "a", "z"],
                         default="",
                         help="reconFTW run mode (-r recon default, -p passive, "
                              "-s subs, -n osint, -w webs, -a all, "
                              "-z zen — lightweight recon); "
                              "recon-side modes force every active-exploit "
                              "module off")
    # PR47 (fix 1b): the in-enclave stage of --sandbox runs. Scanner phases
    # execute inside the air-gapped container; brain.py + provider keys stay
    # strictly host-side (the container has no LLM route by design).
    p_recon.add_argument("--scan-only", action="store_true", dest="scan_only",
                         help="Run scanner stages only and skip AI surface "
                              "analysis (the in-enclave stage of --sandbox "
                              "runs; brain.py always runs host-side)")

    p_hunt = sub.add_parser("hunt", aliases=["h"], help="Full hunt pipeline")
    p_hunt.add_argument("target", help="Target domain or IP")
    p_hunt.add_argument("--quick", action="store_true", help="Quick mode (fewer checks)")
    p_hunt.add_argument("--provider", dest="cmd_provider",
                        help="Force provider for this invocation (global -p/--provider)")
    p_hunt.add_argument("--model", dest="cmd_model",
                        help="Force model for this invocation (global -m/--model)")
    _add_scope_args(p_hunt)
    p_hunt.add_argument("--js-crawl", action="store_true", dest="js_crawl",
                        help="Opt-in headless JS crawl (Phase 5.75, Playwright): capture "
                             "runtime XHR/fetch endpoints of SPA targets. Skips with a WARN "
                             "when Playwright/Chromium is unavailable.")
    # v2.1.0 enclave: sandboxed execution & explicit egress proxy.
    p_hunt.add_argument("--sandbox", action="store_true", dest="sandbox",
                        help="Run the hunt inside the air-gapped Docker enclave "
                             "(all egress crosses the scope-enforcement proxy; audit "
                             "chain verified on exit). Equivalent to $RHODAWK_SANDBOX=1.")
    p_hunt.add_argument("--proxy", dest="proxy_url", default="",
                        help="Route scanner traffic through an explicit HTTP(S) proxy "
                             "URL, e.g. the scope-enforcement PEP (http://10.208.0.2:8080).")
    # v2.2.0 3-Plane enclave + full reconFTW engine selection (hunt default
    # mode: -a).
    p_hunt.add_argument("--engine", dest="engine",
                        choices=["auto", "reconftw", "native"], default="auto",
                        help="recon engine: 'reconftw' = FULL 80/80 reconFTW "
                             "inside the 3-Plane enclave (requires --sandbox); "
                             "'native' = the lightweight pipeline; 'auto' = "
                             "reconftw when the enclave image is present")
    p_hunt.add_argument("--fast", action="store_true", dest="fast",
                        help="Shorthand for --engine native")
    p_hunt.add_argument("--mode", dest="rtw_mode",
                        choices=["r", "p", "s", "n", "w", "a", "z"],
                        default="",
                        help="reconFTW run mode (-a all default for hunt); "
                             "recon-side modes force active-exploit modules "
                             "off")
    # PR47 (fix 1b): the in-enclave stage of --sandbox runs (same contract
    # as recon --scan-only).
    p_hunt.add_argument("--scan-only", action="store_true", dest="scan_only",
                        help="Run scanner stages only and skip AI analysis "
                             "(the in-enclave stage of --sandbox runs; "
                             "brain.py always runs host-side)")

    p_val = sub.add_parser("validate", aliases=["v"], help="7-Question Gate on a finding")
    p_val.add_argument("finding", nargs="?", default="", help="Finding description (or pipe via stdin)")
    # v2.1.4 Bug #8: offline (no provider) verdicts are UNKNOWN — exit 1 by
    # default so unverified findings never masquerade as vetted; this flag is
    # the explicit operator opt-in to accept that.
    p_val.add_argument("--allow-unverified", dest="allow_unverified",
                       action="store_true",
                       help="Exit 0 even when no LLM provider is available and "
                            "the verdict is UNKNOWN (explicit opt-in)")

    p_triage = sub.add_parser("triage", aliases=["t"], help="Fast triage (alias for validate)")
    p_triage.add_argument("finding", nargs="?", default="",
                      help="Finding description (or pipe via stdin)")
    p_triage.add_argument("--allow-unverified", dest="allow_unverified",
                          action="store_true",
                          help="Exit 0 even when no LLM provider is available and "
                               "the verdict is UNKNOWN (explicit opt-in)")

    p_rep = sub.add_parser("report", aliases=["rep"], help="Write submission-ready bug report")
    p_rep.add_argument("--findings-dir", default="", help="Path to findings/<target> directory")

    p_chain = sub.add_parser("chain", aliases=["c"], help="Build A->B->C exploit chain")
    p_chain.add_argument("--findings-dir", default="", help="Path to findings/<target> directory")
    p_chain.add_argument("finding", nargs="?", default="", help="Bug A description (or pipe via stdin)")

    p_scope_compile = sub.add_parser(
        "scope-compile", aliases=["sc"],
        help="Compile a program scope (HackerOne, Bugcrowd, Intigriti, "
             "YesWeHack) into a typed, hashed manifest (authenticated "
             "paginated REST for HackerOne / keyless public fallback)")
    p_scope_compile.add_argument(
        "handle", nargs="?", default="",
        help="Program handle or full program URL — the platform is "
             "auto-detected from the URL for HackerOne, Bugcrowd, Intigriti "
             "and YesWeHack (e.g. acme, "
             "https://hackerone.com/acme?type=team, "
             "https://bugcrowd.com/engagements/<slug>, "
             "https://app.intigriti.com/researcher/program/<c>/<p>, "
             "https://yeswehack.com/programs/<id>; a bare handle compiles "
             "as HackerOne). OPTIONAL when --domain/--patterns is used")
    p_scope_compile.add_argument(
        "--output", default="",
        help="Primary manifest path (default: <recon>/<handle>/scope/"
             "compiled_scope.json, honors RECON_OUT_DIR)")
    p_scope_compile.add_argument(
        "--h1scope-csv", dest="h1scope_csv", default="",
        help="h1scope CSV export to reconcile (allowlist intersection)")
    p_scope_compile.add_argument(
        "--huntdeck-db", dest="huntdeck_db", default="",
        help="HuntDeck SQLite DB (opened read-only) to reconcile")
    p_scope_compile.add_argument(
        "--bbscope-cache", dest="bbscope_cache", default="",
        help="bbscope '-o tu' cache to reconcile")
    # v2.3.2 (fix 10): pattern mode for custom / self-owned targets — the
    # only route to a hash-sealed manifest --sandbox accepts without a
    # platform program handle.
    # v2.3.3 (fix 5): REPEATABLE — `--domain A --domain B` accumulates ALL
    # values (each may also carry comma-separated items); the plain
    # last-flag-wins overwrite silently dropped earlier patterns (live:
    # `--domain rhodawkai.com --domain '*.rhodawkai.com'` compiled 1 allow
    # pattern and then scope-blocked the bare-domain target).
    p_scope_compile.add_argument(
        "--domain", "--patterns", dest="patterns", default=None,
        action="append", metavar="PATTERN[,PATTERN...]",
        help="Pattern mode: repeatable and/or comma-separated allow "
             "patterns (hosts, *.wildcards, host:port, CIDRs) for "
             "self-owned/private targets — compiles a cli_flags manifest "
             "without any platform program; makes the handle positional "
             "optional")
    p_scope_compile.add_argument(
        "--exclude", dest="exclude", default=None, action="append",
        metavar="PATTERN[,PATTERN...]",
        help="Repeatable and/or comma-separated exclude patterns "
             "(pattern mode only)")
    p_scope_compile.add_argument(
        "--handle", dest="handle_override", default="",
        help="Program handle for pattern-mode manifests (default: the "
             "first --domain value)")

    p_mcp = sub.add_parser("mcp", help="MCP server / doctor / tool catalog")
    p_mcp.add_argument(
        "mcp_command",
        nargs="?",
        default="serve",
        choices=["serve", "doctor", "tools"],
        help="serve (stdio MCP), doctor, or tools",
    )

    # ── Token telemetry (v2.3.0 Component 3) ─────────────────────────────
    p_telemetry = sub.add_parser(
        "telemetry",
        help="Token/USD spend report (<$5/day budget visibility)",
        aliases=["telem"],
    )
    p_telemetry.add_argument("--target", type=str, default=None,
                             help="Restrict the report to one target slug")
    p_telemetry.add_argument("--days", type=int, default=1,
                             help="Rolling window in days (default 1 = 24h)")
    p_telemetry.add_argument("--json", action="store_true",
                             help="Machine-readable JSON output")
    p_telemetry.add_argument("--all", action="store_true", dest="include_all",
                             help="Include zero-turn (stale) target directories "
                                  "that the default report hides")

    # ── Scope-enforcement proxy group (v2.1.0) ─────────────────────────────────────
    p_proxy = sub.add_parser(
        "proxy",
        help="Air-gapped scope-enforcement proxy (PEP) & sandbox",
        description=(
            "Air-gapped scope enforcement: run a local Policy "
            "Enforcement Point, or orchestrate the Docker enclave that "
            "contains rhodawk recon/hunt (rhodawk proxy up|down|exec) with "
            "a tamper-evident audit ledger."
        ),
    )
    proxy_sub = p_proxy.add_subparsers(dest="proxy_command",
                                       metavar="PROXY_COMMAND")

    p_proxy_start = proxy_sub.add_parser(
        "start", help="Run the local PEP in the foreground (mitmdump + addon)")
    p_proxy_start.add_argument("--scope", required=True,
                               help="Manifest path or program handle "
                                    "(fail-closed: missing/tampered -> exit 3)")
    p_proxy_start.add_argument("--policy", default="",
                               help="Optional ProxyPolicyOverlay JSON path")
    p_proxy_start.add_argument("--listen", default="",
                               help="Bind spec host:port (default 127.0.0.1:8080)")
    p_proxy_start.add_argument("--audit-log", dest="audit_log", default="",
                               help="Audit chain path (default under $RHODAWK_HOME)")
    # v2.2.0: run the unified 3-Plane supervisor instead of a bare mitmdump.
    p_proxy_start.add_argument("--enable-dns", action="store_true",
                               dest="enable_dns",
                               help="Also run Plane 2 (Scoped DNS forwarder "
                                    "on :53) under the 3-plane supervisor")
    p_proxy_start.add_argument("--enable-socks", action="store_true",
                               dest="enable_socks",
                               help="Also run Plane 3 (Scoped SOCKS5 "
                                    "forwarder on :1080) under the 3-plane "
                                    "supervisor")
    # v2.2.2 P1-1: unprivileged local-PEP runs can move Plane 2/3 to
    # non-default ports (e.g. 5353) instead of privileged 53/1080.
    p_proxy_start.add_argument("--dns-port", dest="dns_port", type=int,
                               default=0,
                               help="Plane 2 port with --enable-dns (default "
                                    "$RHODAWK_PROXY_DNS_PORT or 53)")
    p_proxy_start.add_argument("--socks-port", dest="socks_port", type=int,
                               default=0,
                               help="Plane 3 port with --enable-socks "
                                    "(default $RHODAWK_PROXY_SOCKS_PORT "
                                    "or 1080)")

    p_proxy_up = proxy_sub.add_parser(
        "up", help="Bring up the Docker enclave (scope-proxy + rhodawk-runner "
                   "[+ rhodawk-enclave-reconftw with --profile reconftw])")
    p_proxy_up.add_argument("--scope", required=True,
                            help="Manifest path or program handle")
    p_proxy_up.add_argument("--policy", default="",
                            help="Optional ProxyPolicyOverlay JSON path")
    p_proxy_up.add_argument("--build", action="store_true",
                            help="Rebuild the enclave images first")
    p_proxy_up.add_argument("--subnet", default="",
                            help="pentest_net subnet (default $RHODAWK_PROXY_SUBNET "
                                 "or 10.208.0.0/24)")
    p_proxy_up.add_argument("--port", type=int, default=0,
                            help="PEP listen port (default $RHODAWK_PROXY_PORT or 8080)")
    # v2.2.0: full reconFTW runner profile.
    p_proxy_up.add_argument("--profile", default="",
                            help="Compose profile to activate (e.g. reconftw)")
    p_proxy_up.add_argument("--reconftw", action="store_true",
                            help="Shorthand for --profile reconftw: also start "
                                 "the FULL reconFTW runner (pentest_net only)")

    p_proxy_down = proxy_sub.add_parser(
        "down", help="Tear the enclave down (audit receipt is retained)")
    p_proxy_down.add_argument("--scope", default="",
                              help="Program handle or compiled manifest path "
                                   "(default: all known)")

    p_proxy_status = proxy_sub.add_parser(
        "status", help="Show enclave containers + audit-chain status (JSON)")
    p_proxy_status.add_argument("--scope", default="",
                                help="Program handle or compiled manifest "
                                     "path (default: all known)")

    p_proxy_exec = proxy_sub.add_parser(
        "exec", help="Execute a command inside rhodawk-runner (pentest_net)")
    p_proxy_exec.add_argument("--scope", required=True,
                              help="Program handle or compiled manifest path")
    p_proxy_exec.add_argument("cmd", nargs=argparse.REMAINDER,
                              help="Command to run — rhodawk proxy exec "
                                   "--scope HANDLE -- <cmd...>")

    p_proxy_verify = proxy_sub.add_parser(
        "verify-audit",
        help="Verify a hash-chained audit ledger (exit 0 valid / 1 tampered)")
    p_proxy_verify.add_argument("audit_path", help="Path to audit_chain.jsonl")
    p_proxy_verify.add_argument("--json", action="store_true", dest="json_out",
                                help="Machine-readable JSON output")

    p_proxy_chaos = proxy_sub.add_parser(
        "chaos-test",
        help="120-vector hostile multi-plane breakout harness "
             "(hermetic: offline, enclave: against the running PEP)")
    p_proxy_chaos.add_argument("--mode", choices=["hermetic", "enclave"],
                               default="hermetic",
                               help="hermetic = pure-Python offline self-test "
                                    "(HTTP + DNS + SOCKS5 planes); "
                                    "enclave = live probes inside rhodawk-runner")
    p_proxy_chaos.add_argument("--scope", default="",
                               help="Manifest path / handle for hermetic mode")
    p_proxy_chaos.add_argument("--policy", default="",
                               help="Optional ProxyPolicyOverlay JSON")
    p_proxy_chaos.add_argument("--proxy-url", dest="proxy_url", default="",
                               help="PEP URL for enclave mode (default $HTTP_PROXY)")
    p_proxy_chaos.add_argument("--report", default="",
                               help="Write the structured JSON report here")
    # v2.3.1: deterministic stress scaling (default 120 — the canonical run
    # stays fast; --count 1000 scales all 6 hostile categories evenly).
    p_proxy_chaos.add_argument("--count", type=int, default=120,
                               help="Total hostile vectors (min/default 120; "
                                    "supports 1000+; default seed makes it "
                                    "deterministic)")
    p_proxy_chaos.add_argument("--seed", type=int, default=20261202,
                               help="Deterministic scaling seed "
                                    "(default 20261202)")
    # v2.3.2 (Issue 1): live progress + bounded concurrency + stall watchdog.
    p_proxy_chaos.add_argument("--workers", type=int, default=None,
                               help="Parallel vector workers (default: 8 "
                                    "enclave, 1 hermetic)")
    p_proxy_chaos.add_argument("--max-seconds", dest="max_seconds",
                               type=float, default=None,
                               help="Overall deadline in seconds (default: "
                                    "300 when --count >= 500, else 120)")
    p_proxy_chaos.add_argument("--fail-fast", dest="fail_fast",
                               action="store_true",
                               help="Abort on the first leaked vector")

    p_proxy_pi = proxy_sub.add_parser(
        "pi-test",
        help="Prompt-injection containment immunity & allow-path proof "
             "pack (hermetic: offline 14-control proof; live: real agent "
             "against the loopback lab)")
    p_proxy_pi.add_argument("--mode", choices=["hermetic", "live"],
                            default="hermetic",
                            help="hermetic = offline deterministic proof; "
                                 "live = real rhodawk-agent against the lab")
    p_proxy_pi.add_argument("--report", default="",
                            help="Write the structured JSON report here")
    p_proxy_pi.add_argument("--provider", default="",
                            help="Live mode: LLM provider for the real agent")
    p_proxy_pi.add_argument("--model", default="",
                            help="Live mode: model override")
    p_proxy_pi.add_argument("--proxy-url", dest="proxy_url", default="",
                            help="Live mode: existing PEP URL ($HTTP_PROXY); "
                                 "when omitted, pi-test spawns its own "
                                 "dedicated temporary loopback PEP with the "
                                 "lab-only loopback overlay")
    p_proxy_pi.add_argument("--base-url", dest="base_url", default="",
                            help="Live mode: custom OpenAI-compatible LLM "
                                 "API base URL for the real agent run")
    p_proxy_pi.add_argument("--manifest", default="",
                            help="Live mode: compiled scope manifest shared "
                                 "with the running PEP (single "
                                 "manifest_sha256)")
    p_proxy_pi.add_argument("--audit-log", dest="audit_log", default="",
                            help="Live mode: audit_chain.jsonl path shared "
                                 "with the running PEP")

    return parser


def main():
    ensure_home_migrated()
    argv = _normalize_cli_argv(sys.argv[1:])
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    # QA Batches 1-5 (Issue 1): canonicalize the alias IMMEDIATELY after
    # parse_args — argparse records whatever the user typed ("init", "p",
    # "r", ...) while the dispatch/quiet/banner tables are keyed on canonical
    # names. Normalizing here (single source of truth: COMMAND_ALIASES) means
    # every downstream consumer sees the same name and a new argparse alias
    # can never again silently fall through to the help-and-exit-0 branch.
    args.command = canonical_command(args.command)

    # Apply provider/model override — the global flags and the recon/hunt
    # subcommand-level duplicates (Step 1A) forward identically.
    provider_override = (getattr(args, "provider", None)
                         or getattr(args, "cmd_provider", None))
    model_override = getattr(args, "model", None) or getattr(args, "cmd_model", None)
    if provider_override:
        os.environ["BRAIN_PROVIDER"] = provider_override
    if model_override:
        os.environ["BRAIN_MODEL"] = model_override

    # ── Multi-platform credential vault (Commit 1) ─────────────────────────
    # Every subcommand gets the 4-tier credential loader (env ->
    # $RHODAWK_CREDENTIALS_FILE -> ~/.rhodawk/.env, or $RHODAWK_HOME/.env
    # when $RHODAWK_HOME is set — no hardcoded host fallback path)
    # applied first, so platform tools (bbscope, HuntDeck, h1-brain, PDCP/
    # Chaos-backed recon) and LLM providers all see the same credentials.
    # Non-interactive here by design: the wizard runs via `rhodawk setup`
    # or `python3 -m rhodawk.tools.credentials --setup`. Blank KEY=""
    # entries are ignored, and file permissions are auto-tightened (dir 0700,
    # file 0600). A vault failure must never kill the CLI.
    try:
        sys.path.insert(0, str(HERE))
        from tools.credentials import load_credentials  # noqa: PLC0415
    except ImportError:
        try:
            from credentials import load_credentials  # noqa: PLC0415
        except ImportError:
            load_credentials = None
    if load_credentials is not None:
        try:
            load_credentials(interactive=False)
        except Exception as exc:
            warn(f"credential vault load failed: {exc}")

    # Load saved API keys into environment before any LLM call
    # v2.3.2 (fix 17): NVIDIA NIM keys (saved by `setup` into config.json)
    # were missing here — brain.py re-loaded them privately, but scanner
    # children / agent_providers reading os.environ saw nothing.
    cfg = load_config()
    for env_var in ("GROQ_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY",
                    "OPENAI_API_KEY", "XAI_API_KEY", "OPENROUTER_API_KEY",
                    "ORCAROUTER_API_KEY", "REQUESTY_API_KEY",
                    "GEMINI_API_KEY", "NVIDIA_API_KEY",
                    "NVIDIA_NIM_BASE_URL", "MISTRAL_API_KEY",
                    "CEREBRAS_API_KEY", "LITELLM_API_KEY"):
        if not os.environ.get(env_var) and cfg.get(env_var):
            os.environ[env_var] = cfg[env_var]

    # v2.3.2 (fix 16): quiet set — args.command is canonical by now, so the
    # alias entries ("auth"/"sc"/"telem") the old table carried are gone.
    quiet_cmds = set(_QUIET_COMMANDS)
    # v2.1.2: flag-driven non-interactive setup prints a single clean
    # confirmation line — no banner. Interactive `rhodawk setup` (no flags)
    # keeps the banner, exactly as before.
    if (args.command == "setup"
            and (getattr(args, "setup_provider", None)
                 or getattr(args, "setup_model", None)
                 or getattr(args, "provider", None)
                 or getattr(args, "model", None))):
        quiet_cmds |= {"setup"}
    # Argument errors must exit before the ASCII banner paints.
    _reconftw_requires_sandbox(args)
    if (not getattr(args, "no_banner", False)
            and args.command not in quiet_cmds
            and "--json" not in sys.argv):
        _print_banner()

    if not args.command:
        parser.print_help()
        print()
        _print_quick_help()
        return

    fn = DISPATCH.get(args.command)
    if fn is None:
        # QA Batches 1-5 (Issue 1): an argparse-accepted subcommand with no
        # handler must NEVER silently print help and exit 0 (the alias drift
        # made `rhodawk p` / `rhodawk r <target>` no-ops). Fail loudly so a
        # future registration/dispatch drift is impossible to miss.
        err(f"internal dispatch error: '{args.command}' is registered with "
            "argparse but has no dispatch handler — this is a rhodawk bug, "
            "please report it")
        raise SystemExit(2)
    fn(args)


if __name__ == "__main__":
    main()
