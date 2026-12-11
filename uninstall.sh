#!/bin/bash
# RhodawkAI Bounty Hunter — remove installed skills, commands, agents, and standalone launcher.

set -euo pipefail

AGENT="${RHODAWK_AGENT:-claude}"
SCOPE="global"
ASSUME_YES="no"
PURGE_CONFIG="no"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# QA batch 8 (Finding 4): mirror install.sh:35 — --project must anchor to
# the directory the operator is IN ($INVOKED_CWD/.claude, .opencode, .pi,
# .codex, .agents), never to the repo checkout that holds uninstall.sh.
# The old $SCRIPT_DIR anchoring made `cd ~/myproj && bash
# /path/to/repo/uninstall.sh --project` inspect the repo's own dot-dirs
# instead of the project's, so project-local artifacts survived every
# uninstall. When invoked from inside the repo, $INVOKED_CWD == $SCRIPT_DIR
# and both scopes coincide (in-repo fallback preserved).
INVOKED_CWD="$(pwd)"

usage() {
    cat <<'EOF'
Usage: ./uninstall.sh [--agent claude|antigravity|gemini|agy|opencode|claude-opencode|pi|codex|agents|generic|standalone|engine|mcp|all] [--global|--project] [options]

Examples:
  ./uninstall.sh --agent standalone
  ./uninstall.sh --agent codex --global
  ./uninstall.sh --agent mcp --yes
  ./uninstall.sh --agent all --yes
  ./uninstall.sh --agent standalone --purge-config

Standalone uninstall removes the rhodawk AND rhodawk-agent commands plus the
rhodawk-managed venv (~/.rhodawk/venv, marker-guarded). ~/.rhodawk/.env,
config.json and all recon/findings/report data are preserved unless
--purge-config is supplied (which still only removes config.json).

MCP uninstall (--agent mcp) removes the rhodawk MCP entries that
./install.sh --agent mcp --client claude|opencode merged: BOTH
mcpServers["rhodawk"] (Claude, ~/.claude/settings.json) AND
mcp["rhodawk"] (OpenCode, ${OPENCODE_CONFIG_DIR:-~/.config/opencode}/opencode.json
or config.json), preserving every other user MCP entry and cleaning the
installer's .bak residue after a clean removal.
--agent claude / opencode / all also clean those entries.

Options:
  --global          Remove global installation (default)
  --project         Remove project-local installation
  --purge-config    Also remove ~/.rhodawk/config.json
  -y, --yes         Skip confirmation
  -h, --help        Show this help

The RhodawkAI Bounty Hunter configuration is preserved unless --purge-config is supplied.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --agent)
            shift
            AGENT="${1:?--agent requires a value}"
            ;;
        --agent=*) AGENT="${1#*=}" ;;
        --all) AGENT="all" ;;
        --claude) AGENT="claude" ;;
        --opencode) AGENT="opencode" ;;
        --both) AGENT="claude-opencode" ;;
        --global) SCOPE="global" ;;
        --project) SCOPE="project" ;;
        --purge-config) PURGE_CONFIG="yes" ;;
        -y|--yes) ASSUME_YES="yes" ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

case "$AGENT" in
    claude|antigravity|gemini|agy|opencode|claude-opencode|pi|codex|agents|generic|standalone|engine|mcp|all) ;;
    *)
        echo "Unsupported agent: $AGENT" >&2
        usage >&2
        exit 2
        ;;
esac

if [ "$SCOPE" = "project" ] && [[ "$AGENT" == "standalone" || "$AGENT" == "engine" ]]; then
    echo "Standalone RhodawkAI Bounty Hunter is a global command; --project is not applicable." >&2
    exit 2
fi

if [ "$ASSUME_YES" != "yes" ]; then
    # Layer 1 polish (audit item 2): with closed stdin (CI, piped installs)
    # the old `read -r -p "Continue?"` hit EOF and — under `set -e` — aborted
    # the script with exit 1 and no explanation, having modified nothing.
    # Fail LOUDLY with the actionable fix instead, and never touch files.
    # QA Batches 1-5 (Issue 2): stdout redirected (TTY stdin kept) is the same
    # hang class the installer's Burp prompt had — `read -p` prompts on
    # stderr, so `./uninstall.sh >out.log` waited forever on the TTY. A
    # non-interactive invocation never touches files: exit 2 either way.
    if [ ! -t 0 ] || [ ! -t 1 ]; then
        echo "Non-interactive stdin/stdout detected: pass --agent <target> --yes (or run from an interactive terminal)." >&2
        exit 2
    fi
    echo "This will uninstall RhodawkAI Bounty Hunter components for: $AGENT ($SCOPE)."
    if [ "$PURGE_CONFIG" = "yes" ]; then
        echo "The saved provider/model configuration will also be removed."
    else
        echo "The saved provider/model configuration will be preserved."
    fi
    read -r -p "Continue? (y/N): " answer
    case "$answer" in
        [Yy]|[Yy][Ee][Ss]) ;;
        *) echo "Cancelled."; exit 0 ;;
    esac
fi

removed=0

remove_path() {
    local path="$1"
    local label="$2"
    if [ -e "$path" ] || [ -L "$path" ]; then
        rm -rf -- "$path"
        echo "✓ Removed $label: $path"
        removed=$((removed + 1))
    fi
}

remove_tree_items() {
    local src_glob="$1"
    local dest_dir="$2"
    local label="$3"
    local item name
    for item in $src_glob; do
        [ -e "$item" ] || continue
        name="$(basename "$item")"
        remove_path "$dest_dir/$name" "$label"
    done
}

remove_files() {
    local src_glob="$1"
    local dest_dir="$2"
    local label="$3"
    local item name
    for item in $src_glob; do
        [ -f "$item" ] || continue
        name="$(basename "$item")"
        remove_path "$dest_dir/$name" "$label"
    done
}

# v2.1.4 Bug #14: --agent mcp installs (and --agent claude / all) used to
# orphan mcpServers["rhodawk"] in ~/.claude/settings.json — pointing at a
# removed binary after uninstall — and left the installer's settings.json.bak
# behind. This removes ONLY the rhodawk entry (every other user mcpServers
# entry is preserved verbatim), and cleans the installer-created .bak residue
# after a clean removal.
# v2.3.4 QA (Issue 4): OpenCode uses a DIFFERENT container key —
# settings["mcp"]["rhodawk"] (with `command` as an ARRAY), not
# mcpServers — so BOTH keys are cleaned here (dropping a container key
# that became empty), still preserving every other user entry untouched.
uninstall_mcp_entries() {
    local settings="$1"
    [ -n "$settings" ] && [ -f "$settings" ] || return 0
    command -v python3 >/dev/null 2>&1 || return 0
    local _mcp_out
    _mcp_out="$(python3 - "$settings" <<'PY' 2>/dev/null
import json
import os
import sys

settings_path = sys.argv[1]
try:
    with open(settings_path, encoding="utf-8") as fh:
        settings = json.load(fh)
except (OSError, ValueError):
    sys.exit(0)  # unreadable/unparseable — nothing registered here
if not isinstance(settings, dict):
    sys.exit(0)
removed_any = False
for container_key in ("mcpServers", "mcp"):   # claude + opencode shapes
    servers = settings.get(container_key)
    if not isinstance(servers, dict) or "rhodawk" not in servers:
        continue  # no rhodawk entry — other user entries untouched
    del servers["rhodawk"]
    if not servers:
        del settings[container_key]  # container became empty — drop it too
    print(f"REMOVED {container_key}.rhodawk")
    removed_any = True
if not removed_any:
    sys.exit(0)  # nothing to clean — file left byte-identical
tmp = settings_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(settings, fh, indent=2)
    fh.write("\n")
os.replace(tmp, settings_path)
PY
)" || true
    case "$_mcp_out" in
        *REMOVED*)
            echo "✓ Removed orphaned rhodawk MCP entry(s) (mcpServers / mcp): $settings"
            removed=$((removed + 1))
            # Installer residue (QA Stage 2-4 Fix 2): install.sh's atomic
            # merge writes settings.json.bak as a snapshot of the PRE-merge
            # file and UNCONDITIONALLY overwrites that path on every merge —
            # so whatever sits at settings.json.bak now is the installer's
            # residue by construction. The old grep -qi rhodawk guard missed
            # the common first-merge case: the pre-merge snapshot of a user
            # file that never contained rhodawk (e.g. only
            # "existing-user-server") carries no rhodawk string, so the .bak
            # survived every --agent mcp uninstall. Remove it whenever the
            # rhodawk entry was cleanly removed this run; every other user
            # MCP entry stays preserved in settings.json itself.
            if [ -f "$settings.bak" ]; then
                remove_path "$settings.bak" "installer backup residue ($settings.bak)"
            fi
            ;;
    esac
}

uninstall_claude() {
    local root="${1:-}"
    if [ -z "$root" ]; then
        if [ "$SCOPE" = "project" ]; then root="$INVOKED_CWD/.claude"; else root="$HOME/.claude"; fi
    fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "Claude skill"
    remove_files "$SCRIPT_DIR/commands/*.md" "$root/commands" "Claude command"
    # Live-sandbox P2 fix: agents live in rhodawk/agents/ (the repo layout is
    # mixed — install.sh resolves this via resolve_src), so the old root-level
    # agents/*.md glob matched nothing and ~/.claude/agents/*.md survived
    # every uninstall. Resolve exactly like install.sh; remove_files only
    # ever deletes names that exist in the SOURCE dir, so unrelated user
    # agents are preserved.
    local agents_src
    if [ -d "$SCRIPT_DIR/rhodawk/agents" ]; then
        agents_src="$SCRIPT_DIR/rhodawk/agents"
    elif [ -d "$SCRIPT_DIR/agents" ]; then
        agents_src="$SCRIPT_DIR/agents"
    else
        agents_src=""
    fi
    if [ -n "$agents_src" ]; then
        remove_files "$agents_src/*.md" "$root/agents" "Claude agent"
    fi
    remove_claude_scope_guard "$root"
    # v2.1.4 Bug #14: also remove the mcpServers["rhodawk"] entry that
    # `./install.sh --agent mcp --client claude` merged into settings.json —
    # BEFORE the "another harness still needs the CLI" check below, so a
    # Claude+MCP-only install no longer keeps dangling rhodawk CLI links
    # alive through the orphaned MCP reference.
    uninstall_mcp_entries "$root/settings.json"
    # v2.0.7 review fix: the default Claude install now links BOTH `rhodawk`
    # and `rhodawk-agent` (install_cli_commands) — so the Claude uninstall
    # must reclaim those links too, or every Claude-only user kept orphaned
    # rhodawk/rhodawk-agent commands on disk (is_managed_bughunter() did not
    # even recognize the rhodawk-agent -> rhodawk/agent.py fallback symlink).
    # Ownership rules, in order:
    #   0. --project installs are repo-local ONLY — global /usr/local/bin and
    #      ~/.local/bin PATH links and the shared managed venv are never this
    #      project's artifacts, so a project uninstall must never touch them
    #      (v2.3.2 audit fix, Bug 3). Global/standalone installs keep the
    #      ownership rules below.
    #   1. A marker-guarded explicit standalone install owns the links AND the
    #      managed venv -> leave both; `./uninstall.sh --agent standalone`
    #      removes them (its dangling-hook warning tests stay intact).
    #   2. Another Rhodawk harness/MCP config (OpenCode, Codex, Pi,
    #      Antigravity, shared agents, a surviving mcpServers entry) still
    #      invokes the CLI -> leave the links, say why.
    #   3. Otherwise this was a Claude-only install -> remove the managed
    #      links and the marker-guarded venv (identical guard rails as the
    #      standalone path: is_managed_bughunter() + .rhodawk-managed-venv).
    if [ "$SCOPE" = "project" ]; then
        echo "[i] --project: removed repo-local .claude/ artifacts only — global rhodawk / rhodawk-agent PATH links and the managed venv were left untouched"
        return 0
    fi
    if [ -f "$(standalone_marker_path)" ]; then
        echo "Preserved rhodawk CLI links: an explicit standalone install owns them."
        echo "  (remove them with: ./uninstall.sh --agent standalone --yes)"
        return 0
    fi
    if rhodawk_other_harness_needs_cli; then
        echo "Preserved rhodawk CLI links: another Rhodawk harness/MCP config still references them."
        return 0
    fi
    remove_managed_cli_links
    # No dangling-hook warning needed here: uninstall_claude just removed the
    # guard entry + durable hook copy itself (remove_claude_scope_guard).
    remove_managed_venv_if_ours || true
}

# Layer 1 polish (audit item 3): the PreToolUse scope guard lives in
# ~/.claude/settings.json (registered by install.sh --agent claude) and its
# durable copy lives in ~/.rhodawk/hooks/hook_scope_guard.py. Removing the
# plugin files without removing BOTH leaves a hook pointing at a script that
# no longer exists (fail-closed block on every Bash call, or hook errors).
remove_claude_scope_guard() {
    local root="${1:-$HOME/.claude}"
    local settings="$root/settings.json"
    if [ -f "$settings" ] && command -v python3 >/dev/null 2>&1; then
        python3 - "$settings" <<'PY' \
            || echo "[!] could not update $settings — PreToolUse scope guard entry left in place" >&2
import json
import os
import sys

settings_path = sys.argv[1]
try:
    with open(settings_path, encoding="utf-8") as fh:
        settings = json.load(fh)
except (OSError, ValueError):
    sys.exit(0)  # nothing registered in a readable file — nothing to remove
hooks = settings.get("hooks") if isinstance(settings, dict) else None
pre = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
if not isinstance(pre, list):
    sys.exit(0)

def _is_guard_entry(entry):
    if not isinstance(entry, dict):
        return False
    for h in entry.get("hooks", []) or []:
        if isinstance(h, dict) and "hook_scope_guard.py" in str(h.get("command", "")):
            return True
    return False

kept = [e for e in pre if not _is_guard_entry(e)]
if len(kept) == len(pre):
    sys.exit(0)  # no rhodawk scope-guard entry registered
hooks["PreToolUse"] = kept
tmp = settings_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(settings, fh, indent=2)
    fh.write("\n")
os.replace(tmp, settings_path)
print("+ Removed PreToolUse scope guard entry: %s" % settings_path)
PY
    fi
    local durable_dir="${RHODAWK_HOME:-$HOME/.rhodawk}/hooks"
    remove_path "$durable_dir/hook_scope_guard.py" "durable PreToolUse scope guard copy"
    # Live-sandbox P0 fix companion: drop the repo-root record the hook uses
    # to resolve rhodawk imports (install.sh writes it as 0600).
    remove_path "$durable_dir/.repo_root" "durable scope-guard repo-root record"
    # drop the hooks/ dir itself when nothing else lives there
    if [ -d "$durable_dir" ] \
       && [ -z "$(find "$durable_dir" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]; then
        rmdir "$durable_dir" 2>/dev/null || true
    fi
}

uninstall_opencode() {
    local root
    if [ "$SCOPE" = "project" ]; then
        root="$INVOKED_CWD/.opencode"
    else
        root="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"
    fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "OpenCode skill"
    remove_files "$SCRIPT_DIR/commands/*.md" "$root/commands" "OpenCode command"
    # B-1: agents live in rhodawk/agents/ (the repo layout is mixed —
    # install.sh resolves this via resolve_src). The old root-level
    # agents/*.md glob matched nothing, so every installed OpenCode agent
    # file was orphaned on uninstall. Resolve exactly like uninstall_claude();
    # remove_files only ever deletes names that exist in the SOURCE dir, so
    # unrelated user agents are preserved.
    local agents_src
    if [ -d "$SCRIPT_DIR/rhodawk/agents" ]; then
        agents_src="$SCRIPT_DIR/rhodawk/agents"
    elif [ -d "$SCRIPT_DIR/agents" ]; then
        agents_src="$SCRIPT_DIR/agents"
    else
        agents_src=""
    fi
    if [ -n "$agents_src" ]; then
        remove_files "$agents_src/*.md" "$root/agents" "OpenCode agent"
    fi
    # v2.1.4 Bug #14: clean a rhodawk MCP entry from the OpenCode MCP config
    # when one is present (the MCP setup step tells users to merge
    # opencode-config.json manually) — best-effort, other entries preserved.
    local _oc_cfg
    for _oc_cfg in "$root/opencode.json" "$root/config.json"; do
        uninstall_mcp_entries "$_oc_cfg"
    done
}

uninstall_pi() {
    local root
    if [ "$SCOPE" = "project" ]; then root="$INVOKED_CWD/.pi"; else root="$HOME/.pi/agent"; fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "Pi skill"
    remove_files "$SCRIPT_DIR/commands/*.md" "$root/prompts" "Pi prompt"
}

uninstall_codex() {
    local root
    if [ "$SCOPE" = "project" ]; then root="$INVOKED_CWD/.codex"; else root="${CODEX_HOME:-$HOME/.codex}"; fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "Codex skill"
    remove_files "$SCRIPT_DIR/commands/*.md" "$root/commands" "Codex command"
}

uninstall_agents() {
    local root
    if [ "$SCOPE" = "project" ]; then root="$INVOKED_CWD/.agents"; else root="$HOME/.agents"; fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "shared skill"
}

uninstall_antigravity() {
    local root
    if [ "$SCOPE" = "project" ]; then
        root="$INVOKED_CWD/.agents"
    else
        root="${ANTIGRAVITY_CONFIG_DIR:-$HOME/.gemini/config}"
    fi
    remove_tree_items "$SCRIPT_DIR/skills/*" "$root/skills" "Antigravity skill"
    remove_files "$SCRIPT_DIR/commands/*.md" "$root/commands" "Antigravity command"
    remove_files "$SCRIPT_DIR/rhodawk/agents/*.md" "$root/agents" "Antigravity agent"
    remove_path "$root/rules/hunting.md" "Antigravity rule"
    remove_path "$root/rules/reporting.md" "Antigravity rule"
}

rhodawk_venv_dir() {
    echo "${RHODAWK_HOME:-$HOME/.rhodawk}/venv"
}

standalone_marker_path() {
    # v2.0.7 review fix: install.sh --agent standalone records its ownership of
    # the CLI links + managed venv here (0600), so uninstall_claude can tell a
    # SHARED installation (keep the links; standalone's own uninstall removes
    # them) from a Claude-only fallback install (reclaim them).
    echo "${RHODAWK_HOME:-$HOME/.rhodawk}/.standalone-installed"
}

# v2.0.7 review fix: true when another installed Rhodawk harness target
# (OpenCode, Codex, Pi, Antigravity/Gemini, shared agents, an MCP client
# config) still ships commands/prompts/config that invoke the `rhodawk` CLI —
# its CLI links must survive even though standalone itself was never
# explicitly installed. Content-based (a "rhodawk" reference inside the
# target's config tree), not name-based, so unrelated user files never count.
rhodawk_other_harness_needs_cli() {
    local root
    for root in \
        "${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}" \
        "${CODEX_HOME:-$HOME/.codex}" \
        "$HOME/.pi/agent" \
        "${ANTIGRAVITY_CONFIG_DIR:-$HOME/.gemini/config}" \
        "$HOME/.agents"; do
        if [ -d "$root" ] && grep -rliq "rhodawk" "$root" 2>/dev/null; then
            return 0
        fi
    done
    # --agent mcp --client claude merges a rhodawk mcpServers entry into the
    # Claude settings; a Claude uninstall strips the PreToolUse hook BEFORE
    # this check runs, so a match here is a real surviving MCP reference.
    local s="$HOME/.claude/settings.json"
    if [ -f "$s" ] && grep -qi "rhodawk" "$s" 2>/dev/null; then
        return 0
    fi
    return 1
}

is_managed_bughunter() {
    local path="$1" link realpath_target venv_dir
    venv_dir="$(rhodawk_venv_dir)"
    if [ -L "$path" ]; then
        link="$(readlink "$path")"
        # v2.0.5: standalone venv installs symlink to the venv console scripts
        # (.../venv/bin/rhodawk) — ours too, including dangling links whose
        # target already vanished (so check the link string, not just realpath).
        case "$link" in
            "$venv_dir"/*) return 0 ;;
        esac
        # v2.0.7 review fix: offline fallback installs symlink the RAW repo
        # files — historically rhodawk -> rhodawk/engine.py, and since the
        # v2.0.7 Claude CLI-link fix also rhodawk-agent -> rhodawk/agent.py
        # (which is_managed_bughunter() did NOT recognize, so even
        # `uninstall.sh --agent standalone --yes` left rhodawk-agent orphaned
        # on disk). Recognize BOTH entrypoints under the rhodawk/ AND legacy
        # bughunter/ package dirs. A bare basename match is deliberately NOT
        # enough for agent.py — an unrelated tool could ship its own agent.py.
        case "$link" in
            */rhodawk/engine.py|*/rhodawk/agent.py|\
*/bughunter/engine.py|*/bughunter/agent.py) return 0 ;;
        esac
        # Legacy rule kept for pre-marker installs: any link named engine.py.
        if [ "$(basename "$link")" = "engine.py" ]; then
            return 0
        fi
        realpath_target="$(realpath "$path" 2>/dev/null || echo "")"
        case "$realpath_target" in
            "$venv_dir"/*|*/rhodawk/engine.py|*/rhodawk/agent.py|\
*/bughunter/engine.py|*/bughunter/agent.py) return 0 ;;
        esac
        return 1
    elif [ -f "$path" ]; then
        grep -q "Standalone RhodawkAI Bounty Hunter CLI" "$path" 2>/dev/null
    else
        return 1
    fi
}

remove_standalone_path() {
    local target="$1"
    local -a remove_cmd=()
    [ -e "$target" ] || [ -L "$target" ] || return 0

    if ! is_managed_bughunter "$target"; then
        echo "! Preserved unrelated command: $target"
        return 0
    fi

    if [ ! -w "$(dirname "$target")" ]; then
        if command -v sudo >/dev/null 2>&1 && [[ "$target" == /usr/local/* ]]; then
            remove_cmd=(sudo)
        else
            echo "! Cannot remove $target (directory is not writable)" >&2
            return 1
        fi
    fi

    # bash 3.2 (macOS default) aborts under set -u when expanding an empty array
    # as "${remove_cmd[@]}" — same idiom as tools/_auth_helper.sh.
    ${remove_cmd[@]+"${remove_cmd[@]}"} rm -f -- "$target"
    echo "✓ Removed standalone command: $target"
    removed=$((removed + 1))
}

# Shared v2.0.7: remove the managed rhodawk / rhodawk-agent CLI links (same
# candidate list + is_managed_bughunter() guard as always — an unrelated
# command is still never touched).
remove_managed_cli_links() {
    local active candidate
    local -a candidates=()
    if [ -n "${RHODAWK_BIN_DIR:-}" ]; then
        # Explicit override is intentionally exclusive, which also makes
        # packaging/integration tests unable to touch a real installation.
        candidates+=("$RHODAWK_BIN_DIR/rhodawk" "$RHODAWK_BIN_DIR/rhodawk-agent")
    else
        active="$(command -v rhodawk 2>/dev/null || true)"
        [ -n "$active" ] && candidates+=("$active")
        candidates+=("/usr/local/bin/rhodawk" "$HOME/.local/bin/rhodawk")
        # v2.0.5: the agent entrypoint is now installed alongside rhodawk.
        active="$(command -v rhodawk-agent 2>/dev/null || true)"
        [ -n "$active" ] && candidates+=("$active")
        candidates+=("/usr/local/bin/rhodawk-agent" "$HOME/.local/bin/rhodawk-agent")
    fi

    for candidate in "${candidates[@]}"; do
        # Skip duplicate paths without requiring associative arrays (bash 3.2).
        case " ${seen_standalone_paths:-} " in
            *" $candidate "*) continue ;;
        esac
        seen_standalone_paths="${seen_standalone_paths:-} $candidate"
        remove_standalone_path "$candidate"
    done
}

# Shared v2.0.7: remove ONLY a rhodawk-managed venv (marker-guarded).
# ~/.rhodawk/.env, config.json and all recon/findings/report data survive.
remove_managed_venv_if_ours() {
    local venv_dir
    venv_dir="$(rhodawk_venv_dir)"
    if [ -f "$venv_dir/.rhodawk-managed-venv" ]; then
        remove_path "$venv_dir" "standalone venv"
        echo "  (user data preserved: ~/.rhodawk/.env, config.json, recon/, findings/, reports/)"
        return 0
    elif [ -d "$venv_dir" ]; then
        echo "! $venv_dir has no rhodawk-managed marker — left in place"
    fi
    return 1
}

uninstall_standalone() {
    remove_managed_cli_links

    # v2.0.7 review fix: release this install's ownership of the CLI links +
    # venv. Standalone uninstall ALWAYS removes them (pre-marker installs
    # simply have no marker — the removal below is a no-op for those).
    remove_path "$(standalone_marker_path)" "standalone install marker"

    # ── Standalone venv cleanup (installed by install.sh --agent standalone) ──
    # Removes ONLY a rhodawk-managed venv (marker-guarded). Layer 1 polish
    # (audit item 3): a Claude-plugin install registers the scope guard with
    # the venv interpreter when the venv exists. Removing the venv leaves
    # that registered command pointing at a dead interpreter — warn loudly
    # with both remediation paths instead of letting the user discover it as
    # a broken hook later. The warning only applies when a venv was ACTUALLY
    # just removed (the helper returns 0 in exactly that case; a missing or
    # unmarked venv keeps the warning silent).
    if remove_managed_venv_if_ours; then
        local claude_settings="$HOME/.claude/settings.json"
        if [ -f "$claude_settings" ] \
           && grep -q "hook_scope_guard.py" "$claude_settings" 2>/dev/null \
           && grep -q "$(rhodawk_venv_dir)" "$claude_settings" 2>/dev/null; then
            echo "[!] warning: ~/.claude/settings.json registers hook_scope_guard.py"
            echo "    with the venv interpreter that was just removed ($(rhodawk_venv_dir)/bin/python)."
            echo "    fix: ./install.sh --agent claude   # re-registers the hook (durable ~/.rhodawk/hooks copy, system python3 if no venv)"
            echo "    or: ./install.sh --agent standalone   # recreates the managed venv"
        fi
    fi
}

case "$AGENT" in
    claude) uninstall_claude ;;
    opencode) uninstall_opencode ;;
    claude-opencode) uninstall_claude; uninstall_opencode ;;
    pi) uninstall_pi ;;
    codex) uninstall_codex ;;
    agents|generic) uninstall_agents ;;
    antigravity|gemini|agy) uninstall_antigravity ;;
    standalone|engine) uninstall_standalone ;;
    mcp)
        # v2.1.4 Bug #14: dedicated MCP uninstall — removes ONLY the merged
        # mcpServers["rhodawk"] client entries (Claude settings.json, plus the
        # OpenCode MCP config when present) and the installer's .bak residue.
        # CLI links and the venv are untouched (install --agent mcp never
        # created them).
        # QA batch 8 (Finding 4): --project anchors to the invocation dir —
        # install.sh --agent mcp --client opencode --project merged into
        # $INVOKED_CWD/opencode.json, so THAT is the file to clean; the
        # global $OPENCODE_CONFIG_DIR/opencode.json stays untouched.
        uninstall_mcp_entries "$HOME/.claude/settings.json"
        if [ "$SCOPE" = "project" ]; then
            uninstall_mcp_entries "$INVOKED_CWD/opencode.json"
        else
            _oc_root="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"
            for _oc_cfg in "$_oc_root/opencode.json" "$_oc_root/config.json"; do
                uninstall_mcp_entries "$_oc_cfg"
            done
        fi
        ;;
    all)
        uninstall_claude
        uninstall_antigravity
        uninstall_opencode
        uninstall_pi
        uninstall_codex
        uninstall_agents
        uninstall_standalone
        ;;
esac

RH_DATA_HOME="${RHODAWK_HOME:-$HOME/.rhodawk}"
if [ "$PURGE_CONFIG" = "yes" ]; then
    # v2.1.4 Bug #19: config.json honors $RHODAWK_HOME everywhere now.
    remove_path "$RH_DATA_HOME/config.json" "RhodawkAI Bounty Hunter configuration"
    if [ -d "$RH_DATA_HOME" ] && [ -z "$(find "$RH_DATA_HOME" -mindepth 1 -maxdepth 1 -print -quit)" ]; then
        rmdir "$RH_DATA_HOME"
    fi
else
    echo "Preserved configuration: $RH_DATA_HOME/config.json"
fi

if [ "$removed" -eq 0 ]; then
    echo "No managed RhodawkAI Bounty Hunter installation found for the selected target."
else
    echo "Done. Removed $removed managed item(s)."
fi
