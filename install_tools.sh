#!/bin/bash
# =============================================================================
# RhodawkAI Bounty Hunter Tool Installer
# Installs all required tools via Homebrew (macOS) or apt-get/go/uv/pipx
# (Linux — Homebrew is never auto-downloaded there; Layer 1B Issue #6)
# Usage: ./install_tools.sh [--with-cicd-scanner] [--with-credential-attack]
#                           [--rtw-deps] [--browser] [-h|--help]
#   --rtw-deps: install ONLY the reconFTW gap-fill backing binaries (pinned
#               go-install, per capability). Never runs reconFTW's own
#               installer (~70 unrelated binaries) and never brew-floats.
#   --browser:  install ONE managed Chromium under ~/.rhodawk/browser/ and
#               record its path in capabilities.json.
#   -h|--help:  print usage and exit 0 BEFORE any banner or package manager.
# =============================================================================

set -euo pipefail

INSTALL_CICD_SCANNER=false
INSTALL_CREDENTIAL_ATTACK=false
INSTALL_RTW_DEPS=false
INSTALL_BROWSER=false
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
install_managed_browser() {
    local bdir="${RHODAWK_HOME:-$HOME/.rhodawk}/browser"
    mkdir -p "$bdir"
    local managed="$bdir/chromium"
    local resolved=""

    # Backend 1: Playwright's pinned Chromium (reproducible, no root needed).
    if python3 -c "import playwright" >/dev/null 2>&1; then
        log_ok "playwright present — installing its pinned Chromium"
        python3 -m playwright install chromium >/dev/null 2>&1 || true
        resolved="$(python3 - <<'PY'
try:
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        print(p.chromium.executable_path)
except Exception:
    pass
PY
)"
    fi

    # Backend 2: a system Chromium, symlinked into the single managed path.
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
    echo "    Fix: pip install playwright && python3 -m playwright install chromium"
    echo "         (or install a system chromium, then re-run: bash install_tools.sh --browser)"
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
    log_ok "reconFTW gap-fill dependency install finished"
    exit 0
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
            if command -v "$tool_name" &>/dev/null; then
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

# h1scope — HackerOne scope sync (uv, pipx fallback)
install_h1scope

# sisakulint — GitHub Actions SAST (binary download)
echo ""
echo "[*] Installing sisakulint..."
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    armv6l)  ARCH="armv6" ;;
esac
SISAKULINT_LATEST=$(curl -sI https://github.com/sisaku-security/sisakulint/releases/latest | grep -i '^location:' | grep -Eo 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
SISAKULINT_LATEST="${SISAKULINT_LATEST#v}"
SISAKULINT_CURRENT=""
if command -v sisakulint &>/dev/null; then
    SISAKULINT_CURRENT=$(sisakulint -version 2>&1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
fi
if [ -n "$SISAKULINT_CURRENT" ] && [ "$SISAKULINT_CURRENT" = "$SISAKULINT_LATEST" ]; then
    log_ok "sisakulint v${SISAKULINT_CURRENT} already up to date ($(command -v sisakulint))"
elif [ -n "$SISAKULINT_LATEST" ]; then
    [ -n "$SISAKULINT_CURRENT" ] && echo "    Upgrading sisakulint v${SISAKULINT_CURRENT} → v${SISAKULINT_LATEST}..."
    SISAKULINT_ASSET="sisakulint_${SISAKULINT_LATEST}_${OS}_${ARCH}.tar.gz"
    SISAKULINT_URL="https://github.com/sisaku-security/sisakulint/releases/download/v${SISAKULINT_LATEST}/${SISAKULINT_ASSET}"
    SISAKULINT_CHECKSUMS_URL="https://github.com/sisaku-security/sisakulint/releases/download/v${SISAKULINT_LATEST}/sisakulint_${SISAKULINT_LATEST}_checksums.txt"
    SISAKULINT_TARBALL="/tmp/${SISAKULINT_ASSET}"
    SISAKULINT_CHECKSUMS="/tmp/sisakulint_${SISAKULINT_LATEST}_checksums.txt"
    echo "    Downloading sisakulint v${SISAKULINT_LATEST} (${OS}/${ARCH})..."
    # -f: fail (no output) on HTTP errors instead of saving the error body as if
    # it were the real binary/checksums file.
    if curl -fsSL "$SISAKULINT_URL" -o "$SISAKULINT_TARBALL" && \
       curl -fsSL "$SISAKULINT_CHECKSUMS_URL" -o "$SISAKULINT_CHECKSUMS"; then
        # sha256sum -c expects the checksummed filename relative to cwd, and the
        # published checksums.txt lists filenames for every OS/ARCH — filter to
        # just our asset's line before verifying.
        if (cd /tmp && grep -F " ${SISAKULINT_ASSET}" "$(basename "$SISAKULINT_CHECKSUMS")" | sha256sum -c - --strict) &>/dev/null; then
            log_ok "sisakulint v${SISAKULINT_LATEST} checksum verified"
            if tar -xzf "$SISAKULINT_TARBALL" -C /tmp/ && \
               { mv /tmp/sisakulint /usr/local/bin/sisakulint 2>/dev/null || \
                 sudo mv /tmp/sisakulint /usr/local/bin/sisakulint; }; then
                rm -f "$SISAKULINT_TARBALL" "$SISAKULINT_CHECKSUMS"
                log_ok "sisakulint v${SISAKULINT_LATEST} installed"
            else
                rm -f "$SISAKULINT_TARBALL" "$SISAKULINT_CHECKSUMS" /tmp/sisakulint
                log_err "sisakulint failed to install. Download manually from:"
                log_err "  https://github.com/sisaku-security/sisakulint/releases"
            fi
        else
            rm -f "$SISAKULINT_TARBALL" "$SISAKULINT_CHECKSUMS"
            log_err "sisakulint checksum verification FAILED — refusing to install a tarball"
            log_err "that doesn't match the published checksums.txt. Download manually from:"
            log_err "  https://github.com/sisaku-security/sisakulint/releases"
        fi
    else
        rm -f "$SISAKULINT_TARBALL" "$SISAKULINT_CHECKSUMS"
        log_err "sisakulint failed to download. Download manually from:"
        log_err "  https://github.com/sisaku-security/sisakulint/releases"
    fi
else
    if command -v sisakulint &>/dev/null; then
        log_warn "Could not fetch latest version — keeping sisakulint v${SISAKULINT_CURRENT}"
    else
        log_err "Could not fetch latest sisakulint version. Download manually from:"
        log_err "  https://github.com/sisaku-security/sisakulint/releases"
    fi
fi

# cicd_scanner — sisakulint wrapper script (optional: --with-cicd-scanner)
if [ "$INSTALL_CICD_SCANNER" = true ]; then
    SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
    # Audit R-13: the script lives at rhodawk/tools/cicd_scanner.sh since the
    # v2.0 package rename — the old root-level tools/ path never existed here,
    # so --with-cicd-scanner silently did nothing (the -f guard skipped it).
    CICD_SCANNER_SRC="$SCRIPT_DIR/rhodawk/tools/cicd_scanner.sh"
    if [ -f "$CICD_SCANNER_SRC" ]; then
        INSTALL_DIR="/usr/local/bin"
        if cp "$CICD_SCANNER_SRC" "$INSTALL_DIR/cicd_scanner" 2>/dev/null || \
           sudo cp "$CICD_SCANNER_SRC" "$INSTALL_DIR/cicd_scanner"; then
            chmod +x "$INSTALL_DIR/cicd_scanner" 2>/dev/null || sudo chmod +x "$INSTALL_DIR/cicd_scanner"
            log_ok "cicd_scanner installed to $INSTALL_DIR/cicd_scanner"
        else
            mkdir -p "$HOME/bin"
            cp "$CICD_SCANNER_SRC" "$HOME/bin/cicd_scanner"
            chmod +x "$HOME/bin/cicd_scanner"
            log_ok "cicd_scanner installed to ~/bin/cicd_scanner"
            if [[ ":$PATH:" != *":$HOME/bin:"* ]]; then
                log_warn "Add ~/bin to your PATH: export PATH=\$HOME/bin:\$PATH"
            fi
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

    # --- Homebrew (theHarvester moved here: PyPI package has no CLI entry-point) ---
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
        else
            echo "    [*] Installing $tool via brew..."
            if brew install "$tool"; then
                log_ok "$tool installed"
            else
                log_err "$tool failed to install via brew"
            fi
        fi
    done

    # --- uv/pipx (isolated Python venvs; prefer uv when present — faster, no separate install step) ---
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

ALL_TOOLS=(subfinder httpx nuclei ffuf nmap amass gau dalfox subjack sisakulint dnsx h1scope)
if [ "$INSTALL_CREDENTIAL_ATTACK" = true ]; then
    ALL_TOOLS+=(hashcat theHarvester cewler cupp trevorspray kerbrute)
fi
INSTALLED=0
MISSING=0

for tool in "${ALL_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        log_ok "$tool: $(which "$tool")"
        ((++INSTALLED))
    else
        log_err "$tool: NOT FOUND"
        ((++MISSING))
    fi
 done

echo ""
echo "============================================="
echo "  Installed: $INSTALLED / ${#ALL_TOOLS[@]}"
[ "$MISSING" -gt 0 ] && echo "  Missing: $MISSING (check errors above)"
echo "============================================="
