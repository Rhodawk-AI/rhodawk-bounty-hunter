#!/bin/bash
# =============================================================================
# RhodawkAI Bounty Hunter Tool Installer
# Installs all required tools via Homebrew (macOS) or apt-get/go/uv/pipx
# (Linux — Homebrew is never auto-downloaded there; Layer 1B Issue #6)
# Usage: ./install_tools.sh [--with-cicd-scanner] [--with-credential-attack]
#                           [--rtw-deps] [--browser] [--agentscope-lab]
#                           [-h|--help]
#   --rtw-deps: install ONLY the reconFTW gap-fill backing binaries (pinned
#               go-install, per capability). Never runs reconFTW's own
#               installer (~70 unrelated binaries) and never brew-floats.
#   --browser:  install ONE managed Chromium under ~/.rhodawk/browser/ and
#               record its path in capabilities.json.
#   --agentscope-lab: provision the local authorized AgentScope lab target
#               (pinned SDK into an isolated venv under lab/agentscope/ —
#               PEP 668-safe; launch later with ./lab/agentscope/start.sh).
#   -h|--help:  print usage and exit 0 BEFORE any banner or package manager.
# =============================================================================

set -euo pipefail

INSTALL_CICD_SCANNER=false
INSTALL_CREDENTIAL_ATTACK=false
INSTALL_RTW_DEPS=false
INSTALL_BROWSER=false
INSTALL_AGENTSCOPE_LAB=false
usage() {
    cat <<'EOF'
RhodawkAI Bounty Hunter Tool Installer

Usage: ./install_tools.sh [flags]

Flags:
  --rtw-deps                 Install ONLY the reconFTW gap-fill backing
                             binaries (pinned go-install, per capability).
                             Never runs reconFTW's own installer, never
                             touches Homebrew.
  --browser                  Install ONE managed Chromium under
                             ~/.rhodawk/browser/ and record it in
                             capabilities.json ("chromium_path").
  --agentscope-lab           Provision the local authorized AgentScope lab
                             target: pinned agentscope==2.0.13 SDK into an
                             ISOLATED venv (lab/agentscope/.venv, PEP 668-safe —
                             never the system Python). Service binds 127.0.0.1:3028
                             only; launch with ./lab/agentscope/start.sh (Docker:
                             docker compose -f lab/agentscope/docker-compose.yml up -d).
  --with-cicd-scanner        Also install the cicd_scanner wrapper
                             (sisakulint-based GitHub Actions SAST).
  --with-credential-attack   Also install credential-attack tools
                             (hashcat, theHarvester, cewler, cupp,
                             trevorspray, kerbrute, CrossLinked, ...).
  -h, --help                 Show this help and exit 0 (no banner, no
                             package-manager or network action).

On Linux this installer never auto-downloads Homebrew (it breaks when run
as root and is unnecessary for --rtw-deps / --browser); without brew it
falls back to apt-get / go install / uv / pipx with manual hints.
EOF
}
for arg in "$@"; do
    case "$arg" in
        --with-cicd-scanner) INSTALL_CICD_SCANNER=true ;;
        --with-credential-attack) INSTALL_CREDENTIAL_ATTACK=true ;;
        --rtw-deps) INSTALL_RTW_DEPS=true ;;
        --browser) INSTALL_BROWSER=true ;;
        --agentscope-lab) INSTALL_AGENTSCOPE_LAB=true ;;
        # Layer 1B Issue #6: --help was silently ignored and the script went
        # straight into a root Linuxbrew download on Ubuntu 24.04. Handle
        # help/unknown flags HERE, before the banner and every installer.
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "Unknown option: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

log_ok()   { echo -e "${GREEN}[+]${NC} $1"; }
log_err()  { echo -e "${RED}[-]${NC} $1"; }
log_warn() { echo -e "${YELLOW}[!]${NC} $1"; }

echo "============================================="
echo "  RhodawkAI Bounty Hunter Tool Installer"
echo "============================================="

# ── Single managed Chromium (Step 3, --browser) ───────────────────────────────
# Installs ONE Chromium binary under ~/.rhodawk/browser/ and records its
# exact absolute path in capabilities.json ("chromium_path"). Consumers
# (recon_engine.sh Phase 4 katana, rhodawk doctor) read ONLY that recorded
# path — nothing scans the disk for browsers at runtime.
#
# B1-01 (QA Batch 1): on a bare Ubuntu 24.04 box NOTHING below the venv
# backends could ever succeed — `import playwright` fails (never installed)
# and the old failure hint recommended bare `pip install playwright`, which
# PEP 668 (Ubuntu 23.04+ / Debian 12+ "externally-managed-environment")
# rejects outright — so --browser exited 1 in ~1s without attempting ANY
# install. The backends now bootstrap playwright PEP 668-safe into the
# managed venv (uv preferred, python3 -m venv fallback) before falling back
# to a system Chromium.
_venv_python() {
    printf '%s' "${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python"
}

# Ensure the managed venv exists AND has playwright importable. PEP 668-safe:
# never touches the system Python's site-packages.
_bootstrap_venv_playwright() {
    local venv_dir="${RHODAWK_HOME:-$HOME/.rhodawk}/venv"
    local venv_py
    venv_py="$(_venv_python)"
    if [ -x "$venv_py" ] && "$venv_py" -c "import playwright" >/dev/null 2>&1; then
        return 0
    fi
    if command -v uv &>/dev/null; then
        if [ ! -x "$venv_py" ]; then
            echo "    [*] Creating the managed venv via uv ($venv_dir)..."
            uv venv "$venv_dir" >/dev/null 2>&1 || return 1
        fi
        echo "    [*] Installing playwright into the managed venv (uv)..."
        uv pip install --python "$venv_py" playwright >/dev/null 2>&1 || return 1
    else
        if [ ! -x "$venv_py" ]; then
            echo "    [*] Creating the managed venv via python3 -m venv ($venv_dir)..."
            python3 -m venv "$venv_dir" >/dev/null 2>&1 || return 1
            if [ ! -x "$venv_py" ]; then
                return 1   # python3-venv missing — venv was never created
            fi
        fi
        echo "    [*] Installing playwright into the managed venv (pip)..."
        "$venv_py" -m pip install --quiet playwright >/dev/null 2>&1 || return 1
    fi
    "$venv_py" -c "import playwright" >/dev/null 2>&1
}

_print_playwright_chromium_path() {
    # $1 = python interpreter with playwright importable
    "$1" - <<'PY'
try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        print(p.chromium.executable_path)
except Exception:
    pass
PY
}

install_managed_browser() {
    local bdir="${RHODAWK_HOME:-$HOME/.rhodawk}/browser"
    mkdir -p "$bdir"
    local managed="$bdir/chromium"
    local resolved=""
    local venv_py
    venv_py="$(_venv_python)"

    # Backend 1: playwright already importable — the host interpreter first,
    # then the managed venv (created by install.sh, or by Backend 2 below).
    if python3 -c "import playwright" >/dev/null 2>&1; then
        log_ok "playwright present — installing its pinned Chromium"
        python3 -m playwright install chromium >/dev/null 2>&1 || true
        resolved="$(_print_playwright_chromium_path python3)"
    elif [ -x "$venv_py" ] \
         && "$venv_py" -c "import playwright" >/dev/null 2>&1; then
        log_ok "playwright present in the managed venv — installing its pinned Chromium"
        "$venv_py" -m playwright install chromium >/dev/null 2>&1 || true
        resolved="$(_print_playwright_chromium_path "$venv_py")"
    fi

    # Backend 2 (B1-01): no playwright anywhere — bootstrap it PEP 668-safe
    # into the managed venv, then install its pinned Chromium.
    if [ -z "$resolved" ] || [ ! -x "$resolved" ]; then
        if _bootstrap_venv_playwright; then
            echo "    [*] Installing playwright's pinned Chromium..."
            "$venv_py" -m playwright install chromium >/dev/null 2>&1 || true
            resolved="$(_print_playwright_chromium_path "$venv_py")"
        fi
    fi

    # QA batch 8 (Finding 1): venv parity — Backend 1 above can satisfy the
    # CHROMIUM resolution from the host interpreter and then skip Backend 2
    # entirely, which left a pre-existing standalone $RHODAWK_HOME/venv
    # (created by install.sh or an earlier run) WITHOUT playwright. Every
    # standalone consumer (recon_engine.sh Phase 5.75, js_crawl.py,
    # dom_xss_harness.py, verifiers/xss.py) runs inside that managed venv, so
    # when it exists, ensure playwright is bootstrapped into it too —
    # regardless of which interpreter Backend 1 used. Idempotent: Backend 2
    # already bootstrapped the venv → this probe passes and the block no-ops.
    if [ -x "$venv_py" ] && ! "$venv_py" -c "import playwright" >/dev/null 2>&1; then
        echo "    [*] Bootstrapping playwright into the managed venv as well (standalone-consumer parity)..."
        if _bootstrap_venv_playwright; then
            "$venv_py" -m playwright install chromium >/dev/null 2>&1 || true
        else
            log_warn "could not bootstrap playwright into the managed venv — venv-side consumers may skip the headless JS crawl"
        fi
    fi

    # Backend 3: a system Chromium, symlinked into the single managed path.
    if [ -z "$resolved" ] || [ ! -x "$resolved" ]; then
        for cand in chromium chromium-browser google-chrome google-chrome-stable; do
            if command -v "$cand" >/dev/null 2>&1; then
                resolved="$(command -v "$cand")"
                break
            fi
        done
    fi

    if [ -n "$resolved" ] && [ -x "$resolved" ]; then
        ln -sfn "$resolved" "$managed"
        if RHODAWK_BROWSER_PATH="$managed" python3 - <<'PY'; then
import json
import os
from pathlib import Path

cap = os.environ.get("RHODAWK_CAPABILITIES_FILE")
if cap:
    cap_path = Path(cap).expanduser()
else:
    bh = os.environ.get("RHODAWK_HOME")
    cap_path = (Path(bh).expanduser() if bh
                else Path.home() / ".rhodawk") / "capabilities.json"
try:
    data = json.loads(cap_path.read_text())
    if not isinstance(data, dict):
        data = {}
except (OSError, ValueError):
    data = {}
data["chromium_path"] = os.environ["RHODAWK_BROWSER_PATH"]
cap_path.parent.mkdir(parents=True, exist_ok=True)
cap_path.write_text(json.dumps(data, indent=2))
print(f"[+] chromium_path recorded in {cap_path}")
PY
        log_ok "Managed Chromium ready: $managed"
        return 0
        fi
    fi
    log_err "No Chromium found — headless SPA crawling stays disabled."
    echo "    Fix (PEP 668-safe — Ubuntu 23.04+/Debian 12+ reject bare pip installs):"
    echo "      bash install_tools.sh --browser      # bootstraps playwright into ~/.rhodawk/venv"
    echo "    or manually:"
    echo "      uv venv ~/.rhodawk/venv && uv pip install --python ~/.rhodawk/venv/bin/python playwright"
    echo "      ~/.rhodawk/venv/bin/python -m playwright install chromium"
    echo "    or: pipx install playwright   # then: python3 -m playwright install chromium"
    echo "    or install a system chromium (sudo apt-get install -y chromium),"
    echo "        then re-run: bash install_tools.sh --browser"
    return 1
}

# ── h1scope — HackerOne scope sync (Commit 1) ──────────────────────────────────
# Git-sourced uv/pipx tool (no PyPI release), with a pipx fallback when uv is
# unavailable. Non-fatal on failure — scoped H1 pulls degrade to keyless mode.
install_h1scope() {
    if command -v h1scope &>/dev/null; then
        log_ok "h1scope already installed ($(command -v h1scope))"
        return 0
    fi
    local src="git+https://github.com/AegisTrail/h1scope"
    if command -v uv &>/dev/null && uv tool install "$src" 2>/dev/null; then
        log_ok "h1scope installed via uv"
        return 0
    fi
    if ! command -v pipx &>/dev/null; then
        if command -v brew &>/dev/null; then
            echo "    Installing pipx via brew (h1scope fallback)..."
            brew install pipx >/dev/null 2>&1 || true
        elif command -v python3 &>/dev/null; then
            python3 -m pip install --user pipx >/dev/null 2>&1 || true
        fi
    fi
    if command -v pipx &>/dev/null && pipx install "$src" 2>/dev/null; then
        log_ok "h1scope installed via pipx"
        return 0
    fi
    log_warn "h1scope failed to install — try manually:"
    log_warn "  uv tool install $src"
    log_warn "  pipx install $src"
    return 0
}

if [ "$INSTALL_BROWSER" = "true" ]; then
    install_managed_browser || exit 1
    exit 0
fi

# ── reconFTW gap-fill dependencies (RhodawkAI Edition, --rtw-deps) ────────────
# Live-run fix: parsed BEFORE the Homebrew bootstrap. --rtw-deps only requires
# go + python3 and must NEVER invoke Homebrew (in particular never on Linux,
# where the brew installer script breaks/loops when run as root). Installs
# ONLY the 7 delegated capabilities' backing binaries via pinned per-capability
# go-install through tools/capability_registry.py (reconftw's tools.lock pins
# where present; pin-on-first-install for the rest — no brew floating, no
# reconFTW install.sh).
if [ "$INSTALL_RTW_DEPS" = "true" ]; then
    echo ""
    echo "[*] Installing reconFTW gap-fill dependencies (pinned per-capability)..."
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    if ! command -v python3 &>/dev/null; then
        log_err "python3 required for capability_registry.py (it is also required by the engine)"
        exit 1
    fi
    if ! command -v go &>/dev/null; then
        log_err "go is required for --rtw-deps but was not found on PATH."
        log_err "Install it WITHOUT Homebrew, e.g.:"
        log_err "  Debian/Ubuntu:  sudo apt-get install -y golang-go"
        log_err "  Fedora/RHEL:    sudo dnf install -y golang"
        log_err "  Arch:           sudo pacman -S go"
        log_err "  macOS:          brew install go"
        exit 1
    fi
    GOPATH="$(go env GOPATH 2>/dev/null || true)"
    GOPATH="${GOPATH:-$HOME/go}"
    if [[ ":$PATH:" != *":$GOPATH/bin:"* ]]; then
        export PATH="$PATH:$GOPATH/bin"
    fi
    python3 "$SCRIPT_DIR/rhodawk/tools/capability_registry.py" --install-all || true
    python3 "$SCRIPT_DIR/rhodawk/tools/capability_registry.py" --rebuild --banner || true
    # B1-05 (QA Batch 1): `--rebuild` prints the raw {"CAP_*": "state"} JSON
    # when stdout is redirected (no TTY) — a capability gated ONLY by an
    # unset optional env key (e.g. CAP_ASN_ENUM behind PDCP_API_KEY) showed
    # as a bare "RTW_MISSING_DEPS" with no human note. --summary prints the
    # differentiated one-liner ("backing binaries installed — set the
    # missing env keys: export PDCP_API_KEY=..., or run 'rhodawk setup'")
    # regardless of TTY, while the JSON contract above stays byte-identical.
    python3 "$SCRIPT_DIR/rhodawk/tools/capability_registry.py" --summary || true
    log_ok "reconFTW gap-fill dependency install finished"
    exit 0
fi

# AgentScope lab fast path (like --browser / --rtw-deps): provision only.
if [ "$INSTALL_AGENTSCOPE_LAB" = "true" ]; then
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    echo ""
    echo "============================================="
    echo "  AgentScope lab target (--agentscope-lab)"
    echo "============================================="
    if [ ! -f "$SCRIPT_DIR/lab/agentscope/start.sh" ]; then
        log_err "--agentscope-lab requested, but lab/agentscope/start.sh is missing (a git clone checkout is required — the PyPI wheel/npm package does not ship the lab)."
        exit 1
    elif bash "$SCRIPT_DIR/lab/agentscope/start.sh" --install-only; then
        log_ok "agentscope-lab: pinned agentscope SDK provisioned in lab/agentscope/.venv"
        log_ok "agentscope-lab: launch with ./lab/agentscope/start.sh → http://127.0.0.1:3028 (loopback-only)"
        exit 0
    else
        log_err "agentscope-lab: provisioning FAILED (see errors above — a first run without network is expected to fail; re-run once online)."
        exit 1
    fi
fi

# ── Homebrew: only macOS auto-installs it (Layer 1B Issue #6) ────────────────
# The old code piped the Homebrew install script into bash on ANY OS — on
# Ubuntu 24.04 as root that downloaded/built Linuxbrew under /home/linuxbrew
# and broke (Homebrew explicitly rejects root on Linux). --rtw-deps and
# --browser never needed it at all (they exit above, before this block).
# Linux without brew now falls back cleanly to apt-get / go install / uv /
# pipx below; a non-fatal warning carries the manual steps.
if ! command -v brew &>/dev/null; then
    if [ "$(uname -s)" = "Linux" ]; then
        if [ "$(id -u)" = "0" ]; then
            log_warn "Homebrew cannot be used on Linux when running as root — skipping the Homebrew bootstrap."
        else
            log_warn "Homebrew not found on Linux — skipping the Homebrew bootstrap."
        fi
        log_warn "Falling back to apt-get / go install / uv / pipx for the remaining tools."
        log_warn "To use Homebrew on Linux anyway (non-root account): https://docs.brew.sh/Installation — then re-run."
    else
        log_warn "Homebrew not found. Installing (macOS)..."
        /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    fi
fi

# Check for Go (needed for some tools)
if ! command -v go &>/dev/null; then
    if command -v brew &>/dev/null; then
        log_warn "Go not found. Installing via Homebrew..."
        brew install go
    else
        log_err "go is required for several tools but was not found on PATH."
        log_err "Install it WITHOUT Homebrew, e.g.:"
        log_err "  Debian/Ubuntu:  sudo apt-get install -y golang-go"
        log_err "  Fedora/RHEL:    sudo dnf install -y golang"
        log_err "  Arch:           sudo pacman -S go"
        log_err "Continuing — go-installed tools are skipped below with manual hints."
    fi
fi

# Ensure Go bin is in PATH early so go install binaries are visible
GOPATH="$(go env GOPATH 2>/dev/null || true)"
GOPATH="${GOPATH:-$HOME/go}"
if [[ ":$PATH:" != *":$GOPATH/bin:"* ]]; then
    export PATH="$PATH:$GOPATH/bin"
fi

# ── (RhodawkAI Edition) --rtw-deps is handled above, BEFORE the Homebrew
# bootstrap, so it never touches brew — see the block near the top. ────────────

# Tools to install via Homebrew
BREW_TOOLS=(
    "nmap"
    "subfinder"
    "httpx"
    "nuclei"
    "katana"
    "ffuf"
    "amass"
)

echo ""
if command -v brew &>/dev/null; then
    echo "[*] Installing tools via Homebrew..."
    for tool in "${BREW_TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            log_ok "$tool already installed ($(command -v "$tool"))"
        else
            echo "    Installing $tool..."
            if brew install "$tool" 2>/dev/null; then
                log_ok "$tool installed successfully"
            else
                log_err "$tool failed to install via brew, trying alternative..."
            fi
        fi
    done
else
    # Layer 1B Issue #6: no brew on Linux — apt-get for nmap, pinned-path
    # go installs for the rest (the PINNED per-capability installs live in
    # --rtw-deps via tools/capability_registry.py; this fallback is the
    # convenience path and tracks upstream @latest).
    echo "[*] Installing tools via apt-get / go install (no Homebrew)..."
    if command -v apt-get &>/dev/null; then
        if [ "$(id -u)" = "0" ]; then
            APT_PREFIX=(apt-get)
        elif command -v sudo &>/dev/null; then
            APT_PREFIX=(sudo apt-get)
        else
            APT_PREFIX=()
        fi
        if [ ${#APT_PREFIX[@]} -gt 0 ]; then
            if command -v nmap &>/dev/null; then
                log_ok "nmap already installed ($(command -v nmap))"
            elif ${APT_PREFIX[@]+"${APT_PREFIX[@]}"} install -y nmap 2>/dev/null; then
                log_ok "nmap installed via apt-get"
            else
                log_warn "nmap apt-get install failed — install manually: sudo apt-get install -y nmap"
            fi
        else
            log_warn "not root and no sudo — install nmap manually: sudo apt-get install -y nmap"
        fi
    else
        log_warn "apt-get not found — install nmap manually (https://nmap.org/download.html)"
    fi
    if command -v go &>/dev/null; then
        GO_FALLBACK_TOOLS=(
            "github.com/projectdiscovery/subfinder/v2/cmd/subfinder"
            "github.com/projectdiscovery/httpx/cmd/httpx"
            "github.com/projectdiscovery/nuclei/v2/cmd/nuclei"
            "github.com/projectdiscovery/katana/cmd/katana"
            "github.com/ffuf/ffuf/v2"
            "github.com/owasp-amass/amass/v4/cmd/amass"
        )
        GO_FALLBACK_NAMES=(subfinder httpx nuclei katana ffuf amass)
        for i in "${!GO_FALLBACK_TOOLS[@]}"; do
            tool_name="${GO_FALLBACK_NAMES[$i]}"
            # B-4: httpx is identity-checked like the verification loop —
            # a pip-installed Python `httpx` on PATH is NOT the Go tool and
            # must not make the go fallback print "already installed".
            if [ "$tool_name" = "httpx" ] && [ "$(command -v httpx 2>/dev/null)" != "" ] \
               && ! "$(command -v httpx)" -version 2>&1 | grep -qi "projectdiscovery"; then
                :  # shadowed by the Python httpx CLI — fall through to go install
            elif command -v "$tool_name" &>/dev/null; then
                log_ok "$tool_name already installed ($(command -v "$tool_name"))"
            else
                echo "    Installing $tool_name via go..."
                if go install "${GO_FALLBACK_TOOLS[$i]}@latest" 2>/dev/null; then
                    log_ok "$tool_name installed via go"
                else
                    log_err "$tool_name failed to install — run manually:"
                    log_err "  go install ${GO_FALLBACK_TOOLS[$i]}@latest"
                fi
            fi
        done
    fi
fi

# Tools to install via Go
echo ""
echo "[*] Installing tools via Go..."

# Pinned to specific tagged releases (not @latest) — verified current as of
# 2026-08-23 via each project's GitHub releases / the Go module proxy.
GO_TOOLS=(
    "github.com/lc/gau/v2/cmd/gau@v2.2.4"
    # dalfox v3.x is a Rust rewrite (Cargo.toml, no go.mod) and is not
    # go-installable — v2.13.0 is the latest tag still on the Go module line.
    "github.com/hahwul/dalfox/v2@v2.13.0"
    # subjack's own v2.x/v3.0.0 tags are invalid Go modules (go.mod module
    # path lacks the required /v2, /v3 suffix for those major versions), so
    # `go install .../subjack@v3.0.0` fails outright. The Go module proxy
    # resolves @latest to a pseudo-version pointing at that same v3.0.0
    # commit — pin to that resolved pseudo-version so the install is still
    # reproducible instead of silently floating on upstream's tagging bug.
    "github.com/haccer/subjack@v0.0.0-20260316055456-b53899ce6230"
)

GO_TOOL_NAMES=(
    "gau"
    "dalfox"
    "subjack"
)

for i in "${!GO_TOOLS[@]}"; do
    tool_name="${GO_TOOL_NAMES[$i]}"
    tool_path="${GO_TOOLS[$i]}"
    if command -v "$tool_name" &>/dev/null; then
        log_ok "$tool_name already installed"
    else
        echo "    Installing $tool_name..."
        if go install "$tool_path" 2>/dev/null; then
            log_ok "$tool_name installed successfully"
        else
            log_err "$tool_name failed to install"
        fi
    fi
done

# dnsx — projectdiscovery DNS resolution (Commit 1; @latest per spec, unlike
# the pinned GO_TOOLS above — dnsx moves fast and has no stable pin here).
if command -v dnsx &>/dev/null; then
    log_ok "dnsx already installed ($(command -v dnsx))"
else
    echo "    Installing dnsx..."
    if go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest 2>/dev/null; then
        log_ok "dnsx installed successfully"
    else
        log_err "dnsx failed to install — run manually:"
        log_err "  go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    fi
fi

# anew — tomnomnom stream utility the delegated reconFTW capabilities
# hard-require at runtime (QA B4-01): reconFTW's shared axiom.sh pipes every
# delegated phase through anew. It used to be skipped by BOTH installers
# ("Rhodawk-side" per --rtw-deps, absent from this script), so CAP_FAVICON /
# CAP_JS_SOURCEMAPS / CAP_VHOSTS silently failed with `anew: command not
# found` even though doctor reported the capabilities ready. @latest per
# the QA-verified spec command. (regulator, checked per B4-01, is NOT a
# PATH tool — reconFTW git-clones crampet/regulator, a Python repo tool,
# and invokes it from the cloned directory, so it cannot take a go-install
# entry and its absence cannot break a delegated phase.)
if command -v anew &>/dev/null; then
    log_ok "anew already installed ($(command -v anew))"
else
    echo "    Installing anew..."
    if go install github.com/tomnomnom/anew@latest 2>/dev/null; then
        log_ok "anew installed successfully"
    else
        log_err "anew failed to install — run manually:"
        log_err "  go install github.com/tomnomnom/anew@latest"
    fi
fi

# h1scope — HackerOne scope sync (uv, pipx fallback)
install_h1scope

# ── sisakulint fetch helpers (B1-02) ─────────────────────────────────────────
# The repo was TRANSFERRED: sisaku-security/sisakulint → gh-intel/sisakulint.
# GitHub keeps serving the old URLs via redirect, but `/releases/latest` now
# 301s to `gh-intel/sisakulint/releases/latest` — a Location header WITHOUT
# any version tag — so the old redirect-scrape returned an empty string and
# every install died with "Could not fetch latest sisakulint version". The
# unauthenticated GitHub API is additionally rate-limited on shared IPs.
# Three independent strategies below, first match wins:
#   A. HEAD redirect on the CURRENT repo name (Location carries /tag/vX.Y.Z)
#   B. scrape the latest-release HTML page (follows redirects, no rate limit)
#   C. GitHub API tag_name (works when the rate limit allows)
fetch_sisakulint_latest() {
    local v=""
    v=$(curl -fsSI --max-time 30 \
            https://github.com/gh-intel/sisakulint/releases/latest 2>/dev/null \
        | grep -i '^location:' | grep -Eo 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 \
        || true)
    if [ -z "$v" ]; then
        v=$(curl -fsSL --max-time 30 \
                https://github.com/sisaku-security/sisakulint/releases/latest 2>/dev/null \
            | grep -Eo 'releases/tag/v[0-9]+\.[0-9]+\.[0-9]+' | head -1 \
            | grep -Eo 'v[0-9]+\.[0-9]+\.[0-9]+' || true)
    fi
    if [ -z "$v" ]; then
        v=$(curl -fsSL --max-time 30 \
                https://api.github.com/repos/gh-intel/sisakulint/releases/latest 2>/dev/null \
            | grep -Eo '"tag_name": *"v[0-9]+\.[0-9]+\.[0-9]+"' \
            | grep -Eo 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    fi
    v="${v#v}"
    if [ -n "$v" ]; then
        printf '%s' "$v"
        return 0
    fi
    return 1
}

# Download the release asset + checksums; tries the current repo name first,
# then the pre-transfer name (both are served today). Returns 0 only when
# BOTH files landed.
download_sisakulint_release() {
    local version="$1" os="$2" arch="$3"
    local asset="sisakulint_${version}_${os}_${arch}.tar.gz"
    local tarball="/tmp/${asset}"
    local checksums="/tmp/sisakulint_${version}_checksums.txt"
    local repo
    for repo in gh-intel/sisakulint sisaku-security/sisakulint; do
        rm -f "$tarball" "$checksums"
        if curl -fsSL --max-time 300 \
               "https://github.com/${repo}/releases/download/v${version}/${asset}" \
               -o "$tarball" 2>/dev/null && \
           curl -fsSL --max-time 120 \
               "https://github.com/${repo}/releases/download/v${version}/sisakulint_${version}_checksums.txt" \
               -o "$checksums" 2>/dev/null; then
            return 0
        fi
    done
    rm -f "$tarball" "$checksums"
    return 1
}

# sisakulint — GitHub Actions SAST (binary download) + cicd_scanner wrapper.
# B1-04 (QA Batch 1): BOTH were unconditional — a default ./install_tools.sh
# run logged "cicd_scanner skipped (use --with-cicd-scanner)" yet STILL
# attempted sisakulint and counted it in the final Missing table. The whole
# group is gated behind --with-cicd-scanner now.
if [ "$INSTALL_CICD_SCANNER" = true ]; then
    echo ""
    echo "[*] Installing sisakulint..."
    OS=$(uname -s | tr '[:upper:]' '[:lower:]')
    ARCH=$(uname -m)
    case "$ARCH" in
        x86_64)  ARCH="amd64" ;;
        aarch64) ARCH="arm64" ;;
        armv6l)  ARCH="armv6" ;;
    esac
    SISAKULINT_LATEST="$(fetch_sisakulint_latest || true)"
    SISAKULINT_CURRENT=""
    if command -v sisakulint &>/dev/null; then
        SISAKULINT_CURRENT=$(sisakulint -version 2>&1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    fi
    if [ -n "$SISAKULINT_CURRENT" ] && [ "$SISAKULINT_CURRENT" = "$SISAKULINT_LATEST" ]; then
        log_ok "sisakulint v${SISAKULINT_CURRENT} already up to date ($(command -v sisakulint))"
    elif [ -n "$SISAKULINT_LATEST" ] \
         && download_sisakulint_release "$SISAKULINT_LATEST" "$OS" "$ARCH"; then
        SISAKULINT_ASSET="sisakulint_${SISAKULINT_LATEST}_${OS}_${ARCH}.tar.gz"
        SISAKULINT_CHECKSUMS="/tmp/sisakulint_${SISAKULINT_LATEST}_checksums.txt"
        echo "    Downloading sisakulint v${SISAKULINT_LATEST} (${OS}/${ARCH})..."
        # sha256sum -c expects the checksummed filename relative to cwd, and the
        # published checksums.txt lists filenames for every OS/ARCH — filter to
        # just our asset's line before verifying.
        if (cd /tmp && grep -F " ${SISAKULINT_ASSET}" "$(basename "$SISAKULINT_CHECKSUMS")" | sha256sum -c - --strict) &>/dev/null; then
            log_ok "sisakulint v${SISAKULINT_LATEST} checksum verified"
            if tar -xzf "/tmp/${SISAKULINT_ASSET}" -C /tmp/ && \
               { mv /tmp/sisakulint /usr/local/bin/sisakulint 2>/dev/null || \
                 sudo mv /tmp/sisakulint /usr/local/bin/sisakulint 2>/dev/null || \
                 { mkdir -p "$HOME/.local/bin" && mv /tmp/sisakulint "$HOME/.local/bin/sisakulint"; }; }; then
                rm -f "/tmp/${SISAKULINT_ASSET}" "$SISAKULINT_CHECKSUMS"
                if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]] && [ ! -x /usr/local/bin/sisakulint ]; then
                    log_warn "sisakulint landed in ~/.local/bin — add it to your PATH: export PATH=\$HOME/.local/bin:\$PATH"
                fi
                log_ok "sisakulint v${SISAKULINT_LATEST} installed"
            else
                rm -f "/tmp/${SISAKULINT_ASSET}" "$SISAKULINT_CHECKSUMS" /tmp/sisakulint
                log_err "sisakulint failed to install. Download manually from:"
                log_err "  https://github.com/gh-intel/sisakulint/releases"
            fi
        else
            rm -f "/tmp/${SISAKULINT_ASSET}" "$SISAKULINT_CHECKSUMS"
            log_err "sisakulint checksum verification FAILED — refusing to install a tarball"
            log_err "that doesn't match the published checksums.txt. Download manually from:"
            log_err "  https://github.com/gh-intel/sisakulint/releases"
        fi
    elif [ -n "$SISAKULINT_CURRENT" ]; then
        log_warn "Could not fetch latest version — keeping sisakulint v${SISAKULINT_CURRENT}"
    elif command -v go &>/dev/null; then
        # B1-02 fallback: the upstream module go-installs from
        # github.com/gh-intel/sisakulint (main package at cmd/sisakulint).
        echo "    Could not fetch/download a release — trying go install fallback..."
        if go install github.com/gh-intel/sisakulint/cmd/sisakulint@latest 2>/dev/null; then
            log_ok "sisakulint installed via go install (unpinned @latest)"
        else
            log_err "go install fallback failed too. Download manually from:"
            log_err "  https://github.com/gh-intel/sisakulint/releases"
        fi
    else
        log_err "Could not fetch latest sisakulint version (and no Go toolchain for the go install fallback). Download manually from:"
        log_err "  https://github.com/gh-intel/sisakulint/releases"
    fi

    # cicd_scanner — sisakulint wrapper script
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    # Audit R-13: the script lives at rhodawk/tools/cicd_scanner.sh since the
    # v2.0 package rename — the old root-level tools/ path never existed here,
    # so --with-cicd-scanner silently did nothing (the -f guard skipped it).
    CICD_SCANNER_SRC="$SCRIPT_DIR/rhodawk/tools/cicd_scanner.sh"
    CICD_WRAPPER_OK=0
    if ! command -v sisakulint &>/dev/null; then
        # B1-02: installing the wrapper without sisakulint produced a BROKEN
        # binary that failed at first use — skip it and say why instead.
        log_err "cicd_scanner NOT installed: its only dependency (sisakulint) is missing."
        log_err "Install sisakulint (see above), then re-run: bash install_tools.sh --with-cicd-scanner"
    elif [ -f "$CICD_SCANNER_SRC" ]; then
        INSTALL_DIR="/usr/local/bin"
        if cp "$CICD_SCANNER_SRC" "$INSTALL_DIR/cicd_scanner" 2>/dev/null || \
           sudo cp "$CICD_SCANNER_SRC" "$INSTALL_DIR/cicd_scanner"; then
            chmod +x "$INSTALL_DIR/cicd_scanner" 2>/dev/null || sudo chmod +x "$INSTALL_DIR/cicd_scanner"
            log_ok "cicd_scanner installed to $INSTALL_DIR/cicd_scanner"
            CICD_WRAPPER_OK=1
        else
            mkdir -p "$HOME/bin"
            cp "$CICD_SCANNER_SRC" "$HOME/bin/cicd_scanner"
            chmod +x "$HOME/bin/cicd_scanner"
            log_ok "cicd_scanner installed to ~/bin/cicd_scanner"
            # ~/bin may not be on PATH — the wrapper is INSTALLED either way;
            # the B1-02 exit gate below tracks CICD_WRAPPER_OK, not PATH lookup.
            if [[ ":$PATH:" != *":$HOME/bin:"* ]]; then
                log_warn "Add ~/bin to your PATH: export PATH=\$HOME/bin:\$PATH"
            fi
            CICD_WRAPPER_OK=1
        fi
    fi
else
    log_warn "cicd_scanner skipped (use --with-cicd-scanner to install)"
fi

# Credential-attack tools (optional: --with-credential-attack)
# Default off — adds ~500MB and pulls ~8 Python/Go deps.
if [ "$INSTALL_CREDENTIAL_ATTACK" = true ]; then
    echo ""
    echo "[*] Installing credential-attack tools..."

    log_warn "First run may take 10–20 min: brew auto-update + downloads ~500MB."
    log_warn "Output below comes from brew/pipx/go/curl directly — slow lines are normal."

    # --- uv/pipx bootstrap FIRST (B1-03): the Linux fallbacks below install
    # theHarvester via uv/pipx, so the bootstrap must precede the tool loop.
    if command -v uv &>/dev/null; then
        log_ok "uv found ($(command -v uv)) — using it for isolated Python tool installs"
    elif ! command -v pipx &>/dev/null; then
        if command -v brew &>/dev/null; then
            echo "    [*] Installing pipx via brew..."
            if brew install pipx && pipx ensurepath; then
                log_warn "pipx installed — restart shell or 'source ~/.zshrc' for PATH"
            else
                log_warn "pipx install via brew failed — install manually: python3 -m pip install --user pipx"
            fi
        elif command -v python3 &>/dev/null; then
            echo "    [*] Installing pipx via python3 -m pip --user (no brew on Linux)..."
            python3 -m pip install --user pipx 2>/dev/null || true
            log_warn "pipx may need: python3 -m pip install --user pipx (then add ~/.local/bin to PATH)"
        fi
    fi

    # --- Linux fallbacks for the brew tools (B1-03) ---
    # The old loop invoked `brew install` UNCONDITIONALLY — on a Linux box
    # without Homebrew every iteration died with "brew: command not found"
    # (rc 127, swallowed by the if-guard) and the script still exited 0.
    # brew is now guarded, and Linux falls back to:
    #   hashcat      → apt-get (in Ubuntu/Debian repos)
    #   theHarvester → uv/pipx from the upstream git repo (the PyPI package
    #                  named "theHarvester" is a 0.0.1 squatter with NO
    #                  console script; the real CLI lives in
    #                  github.com/laramies/theHarvester's [project.scripts])
    _cred_linux_fallback() {
        local tool="$1"
        case "$tool" in
            hashcat)
                if command -v apt-get &>/dev/null; then
                    local apt_prefix=(apt-get)
                    if [ "$(id -u)" != "0" ] && command -v sudo &>/dev/null; then
                        apt_prefix=(sudo apt-get)
                    fi
                    echo "    [*] Installing hashcat via apt-get..."
                    if ${apt_prefix[@]+"${apt_prefix[@]}"} install -y hashcat; then
                        log_ok "hashcat installed via apt-get"
                        return 0
                    fi
                    log_warn "apt-get install hashcat failed — install manually: sudo apt-get install -y hashcat"
                else
                    log_warn "apt-get not found — install hashcat manually (https://hashcat.net/hashcat/)"
                fi
                ;;
            theharvester)
                if command -v uv &>/dev/null || command -v pipx &>/dev/null; then
                    echo "    [*] Installing theHarvester from the upstream repo (uv/pipx)..."
                    if command -v uv &>/dev/null \
                       && uv tool install git+https://github.com/laramies/theHarvester; then
                        log_ok "theHarvester installed via uv (from git)"
                        return 0
                    elif command -v pipx &>/dev/null \
                         && pipx install git+https://github.com/laramies/theHarvester; then
                        log_ok "theHarvester installed via pipx (from git)"
                        return 0
                    fi
                fi
                log_warn "theHarvester install failed — run manually:"
                log_warn "  uv tool install git+https://github.com/laramies/theHarvester"
                log_warn "  pipx install git+https://github.com/laramies/theHarvester"
                ;;
        esac
        return 1
    }

    BREW_CRED_TOOLS=("hashcat" "theharvester")
    for tool in "${BREW_CRED_TOOLS[@]}"; do
        # theHarvester's binary is capitalised, so its formula name never matches
        # `command -v`. Check that alias for theharvester ONLY — the previous
        # unconditional `|| command -v "theHarvester"` applied on every iteration,
        # so once theHarvester was present the loop reported "hashcat already
        # installed" and skipped the install. A false success, easy to miss.
        if [ "$tool" = "theharvester" ]; then
            _present() { command -v theharvester &>/dev/null || command -v theHarvester &>/dev/null; }
        else
            _present() { command -v "$tool" &>/dev/null; }
        fi
        if _present; then
            log_ok "$tool already installed"
        elif command -v brew &>/dev/null; then
            echo "    [*] Installing $tool via brew..."
            if brew install "$tool"; then
                log_ok "$tool installed"
            else
                log_err "$tool failed to install via brew — trying Linux fallbacks"
                _cred_linux_fallback "$tool" || true
            fi
        else
            echo "    [*] Installing $tool (no Homebrew — Linux fallback)..."
            _cred_linux_fallback "$tool" || true
        fi
    done

    py_tool_install() {
        if command -v uv &>/dev/null; then
            uv tool install "$@"
        else
            pipx install "$@"
        fi
    }
    py_tool_upgrade() {
        if command -v uv &>/dev/null; then
            uv tool upgrade "$@"
        else
            pipx upgrade "$@"
        fi
    }

    PIPX_CRED_TOOLS=("cewler" "cupp" "trevorspray")
    for tool in "${PIPX_CRED_TOOLS[@]}"; do
        if command -v "$tool" &>/dev/null; then
            log_ok "$tool already installed"
        else
            echo "    [*] Installing $tool..."
            if py_tool_install "$tool"; then
                log_ok "$tool installed"
            else
                log_warn "$tool: install failed — try 'uv tool install $tool' or 'pipx install $tool' manually"
            fi
        fi
    done

    # --- Go (kerbrute — not in brew) ---
    if command -v kerbrute &>/dev/null; then
        log_ok "kerbrute already installed"
    else
        echo "    [*] Installing kerbrute via go..."
        # Pinned to v1.0.3 (latest tagged release as of 2026-08-23) instead
        # of @latest — see GO_TOOLS above for why we pin.
        if go install github.com/ropnop/kerbrute@v1.0.3; then
            log_ok "kerbrute installed"
        else
            log_err "kerbrute failed to install"
        fi
    fi

    # --- Git clone (tools without brew/pip packages) ---
    EXT_DIR="${HOME}/.local/share/bug-bounty/credential-attack"
    mkdir -p "$EXT_DIR"
    GIT_TOOLS=(
        "https://github.com/LandGrey/pydictor.git"
        "https://github.com/urbanadventurer/username-anarchy.git"
        "https://github.com/knavesec/CredMaster.git"
    )
    for repo in "${GIT_TOOLS[@]}"; do
        name=$(basename "$repo" .git)
        if [ -d "$EXT_DIR/$name" ]; then
            echo "    [*] Updating $name (git pull)..."
            if (cd "$EXT_DIR/$name" && git pull --quiet); then
                log_ok "$name updated at $EXT_DIR/$name"
            else
                log_warn "$name: git pull failed"
            fi
        else
            echo "    [*] Cloning $name..."
            if git clone --quiet "$repo" "$EXT_DIR/$name"; then
                log_ok "$name cloned to $EXT_DIR/$name"
            else
                log_err "$name: git clone failed"
            fi
        fi
    done

    # --- CrossLinked via uv/pipx (avoids PEP 668 pip3 --user breakage on macOS + Python 3.13) ---
    echo "    [*] Installing CrossLinked..."
    if py_tool_install crosslinked --quiet 2>/dev/null; then
        log_ok "CrossLinked installed"
    elif py_tool_upgrade crosslinked --quiet 2>/dev/null; then
        log_ok "CrossLinked upgraded"
    else
        log_warn "CrossLinked install failed — run 'uv tool install crosslinked' or 'pipx install crosslinked' manually"
    fi

    # --- SecLists hint (not auto-installed; ~750MB) ---
    if [ ! -d "/usr/share/seclists" ] && [ ! -d "$HOME/SecLists" ]; then
        log_warn "SecLists not found. Clone with:"
        log_warn "  git clone https://github.com/danielmiessler/SecLists.git ~/SecLists"
    fi

    # --- Hashcat rules ---
    RULES_DIR="$EXT_DIR/rules"
    mkdir -p "$RULES_DIR"
    if [ -f "$RULES_DIR/OneRuleToRuleThemAll.rule" ]; then
        log_ok "OneRuleToRuleThemAll.rule already present"
    else
        echo "    [*] Downloading OneRuleToRuleThemAll.rule..."
        if curl -fsSL https://raw.githubusercontent.com/NotSoSecure/password_cracking_rules/master/OneRuleToRuleThemAll.rule \
            -o "$RULES_DIR/OneRuleToRuleThemAll.rule"; then
            log_ok "OneRuleToRuleThemAll.rule downloaded to $RULES_DIR"
        else
            log_warn "OneRuleToRuleThemAll.rule download failed"
        fi
    fi
else
    log_warn "credential-attack tools skipped (use --with-credential-attack to install)"
fi

# Update nuclei templates
echo ""
echo "[*] Updating nuclei templates..."
if command -v nuclei &>/dev/null; then
    nuclei -update-templates 2>/dev/null || true
    log_ok "Nuclei templates updated"
fi

# Ensure Go bin is in PATH
if [[ ":$PATH:" != *":$GOPATH/bin:"* ]]; then
    log_warn "Add Go bin to your PATH:"
    echo "    export PATH=\$PATH:$GOPATH/bin"
    echo "    # Add to ~/.zshrc"
fi

# Python runtime/test dependencies used by helper tools.
echo ""
echo "[*] Installing Python dependencies..."
if [ -f requirements.txt ] && command -v uv &>/dev/null; then
    UV_PIP_ARGS=()
    UV_PIP_TARGET_PY=""
    # v2.3.3 (live-VPS Issue 8): the managed standalone venv wins when it
    # exists and is healthy — `uv pip install --system` against Ubuntu
    # 24.04+ / Debian 12+ dies with "error: The interpreter at /usr is
    # externally managed" (PEP 668) even though ./install.sh --agent
    # standalone already provisioned ~/.rhodawk/venv for exactly this.
    UV_MANAGED_VENV_PY="${RHODAWK_HOME:-$HOME/.rhodawk}/venv/bin/python"
    if [ -x "${UV_MANAGED_VENV_PY}" ] \
       && "${UV_MANAGED_VENV_PY}" -c 'import sys' &>/dev/null; then
        UV_PIP_TARGET_PY="${UV_MANAGED_VENV_PY}"
        echo "[i] Managed venv detected (${UV_MANAGED_VENV_PY}) — installing into it"
    elif [ -z "${VIRTUAL_ENV:-}" ] && [ ! -d .venv ]; then
        # No active/discoverable venv — install into the system Python, same as
        # plain `python3 -m pip install` would target in this case.
        UV_PIP_ARGS+=(--system)
    fi
    # bash 3.2 (macOS default) aborts under set -u when expanding an empty array
    # as "${UV_PIP_ARGS[@]}" — which is the common case, since the array is only
    # populated when no venv is present. Same idiom as tools/_auth_helper.sh.
    if [ -n "${UV_PIP_TARGET_PY}" ]; then
        if uv pip install --python "${UV_PIP_TARGET_PY}" \
            -r requirements.txt; then
            log_ok "Python dependencies installed (via uv → managed venv)"
        else
            log_warn "Python dependencies could not be installed automatically"
            log_warn "Run manually when network is available: uv pip install --python ${UV_PIP_TARGET_PY} -r requirements.txt"
        fi
    elif uv pip install ${UV_PIP_ARGS[@]+"${UV_PIP_ARGS[@]}"} -r requirements.txt; then
        log_ok "Python dependencies installed (via uv)"
    else
        log_warn "Python dependencies could not be installed automatically"
        log_warn "Run manually when network is available: uv pip install ${UV_PIP_ARGS[*]} -r requirements.txt"
    fi
elif command -v python3 &>/dev/null && [ -f requirements.txt ]; then
    if python3 -m pip install -r requirements.txt; then
        log_ok "Python dependencies installed"
    else
        log_warn "Python dependencies could not be installed automatically"
        log_warn "Run manually when network is available: python3 -m pip install -r requirements.txt"
    fi
else
    log_warn "python3/uv or requirements.txt not found — skipping Python dependencies"
fi

# Verification
echo ""
echo "============================================="
echo "[*] Installation Verification"
echo "============================================="

ALL_TOOLS=(subfinder httpx nuclei ffuf nmap amass gau dalfox subjack dnsx anew h1scope)
# B1-04: sisakulint belongs to the --with-cicd-scanner group only — a clean
# default run must verify (and count) just the default tools.
if [ "$INSTALL_CICD_SCANNER" = true ]; then
    ALL_TOOLS+=(sisakulint)
fi
if [ "$INSTALL_CREDENTIAL_ATTACK" = true ]; then
    ALL_TOOLS+=(hashcat theHarvester cewler cupp trevorspray kerbrute)
fi
INSTALLED=0
MISSING=0

# B-5 (v2.3.3 QA): pipx / uv tool installs land in the user bin dir
# (~/.local/bin), which is NOT on PATH in non-interactive/piped shells —
# trevorspray and friends were verified with `command -v` against a PATH
# that could never contain them and got counted as NOT FOUND (false red)
# while the credential-attack gate ALSO flagged them. Put the pipx/uv bin
# dir on PATH for the verification pass (and the group gates below).
for _user_bin in "$HOME/.local/bin" "$HOME/bin"; do
    if [ -d "$_user_bin" ] && ! printf '%s' ":$PATH:" | \
            grep -q ":$_user_bin:"; then
        PATH="$_user_bin:$PATH"
    fi
done
unset _user_bin

# B-4 (v2.3.3 QA) + PR47 (fix 6a): the ProjectDiscovery identity check,
# mirrored from recon_engine.sh `_resolve_pd_httpx`. The PD Go binary's
# `-version` output contains the literal substring "projectdiscovery"; the
# PYTHON httpx CLI (pip-installed) does not — without this check the pip
# shadow binary was "verified" as Go httpx (false green: live-host probing
# silently broken).
#
# PR47 (fix 6a): an explicit RHODAWK_HTTPX_BIN pin is AUTHORITATIVE. When
# set, ONLY that path is validated — a non-PD pin fails closed instead of
# silently falling through to $HOME/go/bin/httpx or the hardcoded
# /usr/local/bin / /opt/homebrew candidates (a root VPS with a real PD httpx
# at /usr/local/bin made the isolated test subprocess "find" the HOST binary
# even though the operator pinned a rejected stub).
_pd_httpx_bin_is_pd() {
    # $1 = candidate path; exit 0 = ProjectDiscovery Go httpx, 1 = anything
    # else (missing, non-executable, python httpx CLI, ...).
    [ -n "${1:-}" ] || return 1
    [ -x "$1" ] || return 1
    "$1" -version 2>&1 | grep -qi "projectdiscovery"
}

_pd_httpx_ok() {
    if [ -n "${RHODAWK_HTTPX_BIN:-}" ]; then
        if _pd_httpx_bin_is_pd "$RHODAWK_HTTPX_BIN"; then
            printf '%s\n' "$RHODAWK_HTTPX_BIN"
            return 0
        fi
        return 1
    fi
    local cand
    for cand in \
        "$HOME/go/bin/httpx" \
        "/opt/homebrew/bin/httpx" \
        "/usr/local/bin/httpx" \
        "$(command -v httpx 2>/dev/null)"; do
        [ -z "$cand" ] && continue
        if _pd_httpx_bin_is_pd "$cand"; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

for tool in "${ALL_TOOLS[@]}"; do
    if [ "$tool" = "httpx" ]; then
        # B-4: identity-checked (Go ProjectDiscovery httpx ONLY)
        _httpx_bin="$(_pd_httpx_ok)" || true  # set -e: absence is a verdict, not a crash
        if [ -n "$_httpx_bin" ]; then
            log_ok "httpx: $_httpx_bin (ProjectDiscovery Go binary verified)"
            ((++INSTALLED))
        else
            log_err "httpx: NOT FOUND (a non-ProjectDiscovery 'httpx' on PATH is NOT the Go tool — install: go install github.com/projectdiscovery/httpx/cmd/httpx@latest)"
            ((++MISSING))
        fi
        unset _httpx_bin
    elif command -v "$tool" &>/dev/null; then
        log_ok "$tool: $(which "$tool")"
        ((++INSTALLED))
    else
        log_err "$tool: NOT FOUND"
        ((++MISSING))
    fi
 done

AGENTSCOPE_LAB_OK=0
if [ "$INSTALL_AGENTSCOPE_LAB" = true ]; then
    echo ""
    echo "============================================="
    echo "  AgentScope lab target (--agentscope-lab)"
    echo "============================================="
    # Provision only; launching stays an explicit operator action.
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    if [ ! -f "$SCRIPT_DIR/lab/agentscope/start.sh" ]; then
        log_err "--agentscope-lab requested, but lab/agentscope/start.sh is missing (a git clone checkout is required — the PyPI wheel/npm package does not ship the lab)."
    elif bash "$SCRIPT_DIR/lab/agentscope/start.sh" --install-only; then
        AGENTSCOPE_LAB_OK=1
        log_ok "agentscope-lab: pinned agentscope SDK provisioned in lab/agentscope/.venv"
        log_ok "agentscope-lab: launch with ./lab/agentscope/start.sh → http://127.0.0.1:3028 (loopback-only)"
    else
        log_err "agentscope-lab: provisioning FAILED (see errors above — a first run without network is expected to fail; re-run once online)."
    fi
fi

echo ""
echo "============================================="
echo "  Installed: $INSTALLED / ${#ALL_TOOLS[@]}"
# B1-04: `set -e` + a trailing `[ ... ] && echo` made a Missing: 0 run end
# with status 1 (the failed test WAS the last command) — use a real if.
if [ "$MISSING" -gt 0 ]; then
    echo "  Missing: $MISSING (check errors above)"
fi
echo "============================================="

# B1-02/B1-03: an EXPLICITLY requested tool group (--with-cicd-scanner /
# --with-credential-attack) that still has missing binaries must not exit 0
# pretending success. Default-tool gaps stay non-fatal (warnings only).
REQUEST_FAILED=0
if [ "$INSTALL_CICD_SCANNER" = true ]; then
    # CICD_WRAPPER_OK (set in the install block above) covers the wrapper
    # landing in ~/bin even when ~/bin is not on PATH — the wrapper IS
    # installed; only a genuinely failed/skipped install fails the gate.
    if ! command -v sisakulint &>/dev/null || [ "${CICD_WRAPPER_OK:-0}" != "1" ]; then
        REQUEST_FAILED=1
        log_err "--with-cicd-scanner requested, but the group is incomplete (see NOT FOUND rows above)."
    fi
fi
if [ "$INSTALL_CREDENTIAL_ATTACK" = true ]; then
    for tool in hashcat theHarvester cewler cupp trevorspray kerbrute; do
        if ! command -v "$tool" &>/dev/null; then
            REQUEST_FAILED=1
            log_err "--with-credential-attack requested, but $tool is NOT FOUND (see errors above)."
        fi
    done
fi
if [ "$INSTALL_AGENTSCOPE_LAB" = true ] && [ "$AGENTSCOPE_LAB_OK" -ne 1 ]; then
    REQUEST_FAILED=1
    log_err "--agentscope-lab requested, but the lab SDK did not provision (see errors above)."
fi
if [ "$REQUEST_FAILED" -eq 1 ]; then
    echo ""
    log_err "One or more explicitly requested tool groups failed to install — exit 1."
    log_err "Fix the reported dependency, then re-run with the same --with-* flag(s)."
    exit 1
fi
# B-4 (v2.3.3 QA): a TOTAL install failure on a DEFAULT run (no --with-*
# group requested, so B1-02/B1-03 above do not apply) — 0 of the default
# core tools present used to end with the green "Installed: 0 / 12" banner
# AND exit 0, the exact false-green an operator cannot distinguish from
# success in a piped log. Fail closed on it; partial gaps stay non-fatal
# (warnings only).
if [ "$INSTALLED" -eq 0 ] && [ "$INSTALL_CICD_SCANNER" != true ] \
   && [ "$INSTALL_CREDENTIAL_ATTACK" != true ] \
   && [ "$INSTALL_AGENTSCOPE_LAB" != true ]; then
    echo ""
    log_err "0 / ${#ALL_TOOLS[@]} default core tools installed — the install FAILED (see errors above)."
    log_err "Fix the failing installs (package manager / go / network), then re-run ./install_tools.sh."
    exit 1
fi
exit 0
