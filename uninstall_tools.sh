#!/bin/bash
# =============================================================================
# Bug Bounty Tool Uninstaller
# Removes all tools that install_tools.sh installed
# Usage: ./uninstall_tools.sh [--yes] [--with-templates]
#
#   --yes              Skip the confirmation prompt
#   --with-templates   Also remove nuclei templates (skipped by default)
# =============================================================================

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./uninstall_tools.sh [--yes] [--with-templates]

  --yes              Skip the confirmation prompt
  --with-templates   Also remove nuclei templates (skipped by default)
  -h, --help         Show this help and exit 0 (no removal action)
EOF
}

SKIP_CONFIRM=false
REMOVE_TEMPLATES=false
for arg in "$@"; do
    case "$arg" in
        --yes|-y)           SKIP_CONFIRM=true ;;
        --with-templates)   REMOVE_TEMPLATES=true ;;
        # v2.2.2 P2: --help used to fall through and start the interactive
        # removal flow; -h|--help now prints usage and exits 0, unknown
        # flags fail loudly on stderr (exit 2) instead of being ignored.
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

removed=0
skipped=0
failed=0

# Remove a file or symlink, trying sudo if needed
remove_path() {
    local path="$1"
    if [ -e "$path" ] || [ -L "$path" ]; then
        if rm -f "$path" 2>/dev/null || sudo rm -f "$path" 2>/dev/null; then
            log_ok "Removed: $path"
            removed=$((removed + 1))
        else
            log_err "Failed to remove: $path"
            failed=$((failed + 1))
        fi
    else
        echo "  (not found): $path"
        skipped=$((skipped + 1))
    fi
}

BREW_TOOLS=(nmap subfinder httpx nuclei ffuf amass)
# B9-02: keep in sync with install_tools.sh — every binary it can put in
# $GOPATH/bin on Linux must be listed here. That is the pinned trio
# (gau/dalfox/subjack), the no-Homebrew fallback set (subfinder/httpx/
# nuclei/katana/ffuf/amass), and the two @latest extras (dnsx/anew). The
# old 3-entry list silently left six Go binaries behind on Ubuntu 24.04.
GO_TOOL_NAMES=(
    gau
    dalfox
    subjack
    subfinder
    httpx
    nuclei
    katana
    ffuf
    amass
    dnsx
    anew
)
GOPATH="${GOPATH:-$HOME/go}"

# ─────────────────────────────────────────────────────────────────────────────
echo "============================================="
echo "  Bug Bounty Tool Uninstaller"
echo "============================================="
echo ""
echo "The following will be removed:"
echo ""
echo "  Homebrew : ${BREW_TOOLS[*]}"
echo "  Go bins  : ${GO_TOOL_NAMES[*]}   (from $GOPATH/bin/)"
echo "  Binaries : sisakulint, cicd_scanner"
if [ "$REMOVE_TEMPLATES" = true ]; then
    echo "  Templates: nuclei templates"
else
    log_warn "Nuclei templates will NOT be removed (pass --with-templates to include)"
fi
echo ""

if [ "$SKIP_CONFIRM" = false ]; then
    # QA Batches 1-5 (Issue 2): a non-interactive invocation (stdin OR stdout
    # redirected — `read -p` prompts on stderr) used to either hit EOF or
    # hang on the never-answered TTY. The safe default for an uninstaller is
    # to remove nothing: abort with the actionable flag instead.
    if [ ! -t 0 ] || [ ! -t 1 ]; then
        echo "Non-interactive stdin/stdout detected: pass --yes to skip the confirmation (or run from an interactive terminal)." >&2
        exit 2
    fi
    read -p "Continue? (y/N): " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
    echo ""
fi

# ─────────────────────────────────────────────────────────────────────────────
# Homebrew tools
# ─────────────────────────────────────────────────────────────────────────────
echo "[*] Removing Homebrew tools..."
if ! command -v brew &>/dev/null; then
    log_warn "Homebrew not found — skipping brew removals"
    skipped=$((skipped + ${#BREW_TOOLS[@]}))
else
    for tool in "${BREW_TOOLS[@]}"; do
        if brew list --formula "$tool" &>/dev/null 2>&1; then
            if brew uninstall --ignore-dependencies "$tool" 2>/dev/null; then
                log_ok "$tool uninstalled"
                removed=$((removed + 1))
            else
                log_err "$tool failed to uninstall (may be a dependency of another formula)"
                failed=$((failed + 1))
            fi
        else
            echo "  (not installed via brew): $tool"
            skipped=$((skipped + 1))
        fi
    done
fi

# ─────────────────────────────────────────────────────────────────────────────
# Go tool binaries
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "[*] Removing Go tool binaries..."
for tool in "${GO_TOOL_NAMES[@]}"; do
    remove_path "$GOPATH/bin/$tool"
done

# ─────────────────────────────────────────────────────────────────────────────
# sisakulint — binary download
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "[*] Removing sisakulint..."
remove_path "/usr/local/bin/sisakulint"
# B9-02: install_tools.sh falls back to `go install .../sisakulint@latest`
# when the release download fails — that lands in $GOPATH/bin too.
remove_path "$GOPATH/bin/sisakulint"

# ─────────────────────────────────────────────────────────────────────────────
# cicd_scanner — both possible install locations
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "[*] Removing cicd_scanner..."
remove_path "/usr/local/bin/cicd_scanner"
remove_path "$HOME/bin/cicd_scanner"

# ─────────────────────────────────────────────────────────────────────────────
# Nuclei templates (opt-in via --with-templates)
# ─────────────────────────────────────────────────────────────────────────────
echo ""
if [ "$REMOVE_TEMPLATES" = true ]; then
    echo "[*] Removing nuclei templates..."
    # nuclei writes templates to ~/nuclei-templates by default
    NUCLEI_TEMPLATES_DIR="$HOME/nuclei-templates"
    if [ -d "$NUCLEI_TEMPLATES_DIR" ]; then
        rm -rf "$NUCLEI_TEMPLATES_DIR"
        log_ok "Removed nuclei templates: $NUCLEI_TEMPLATES_DIR"
        removed=$((removed + 1))
    else
        echo "  (not found): $NUCLEI_TEMPLATES_DIR"
        skipped=$((skipped + 1))
    fi
else
    log_warn "Nuclei templates kept. To remove: rm -rf ~/nuclei-templates"
fi

# ─────────────────────────────────────────────────────────────────────────────
# Verification pass — confirm nothing remains
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "============================================="
echo "[*] Verification"
echo "============================================="

# B9-02: every tool this script (or install_tools.sh's Go paths) can own —
# the old list omitted katana/dnsx/anew/cicd_scanner, so leftovers were
# never even checked.
ALL_TOOLS=(subfinder httpx nuclei katana ffuf nmap amass gau dalfox subjack
           dnsx anew sisakulint cicd_scanner)
STILL_PRESENT=0

for tool in "${ALL_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        log_warn "$tool still present at: $(which "$tool")"
        STILL_PRESENT=$((STILL_PRESENT + 1))
    elif [ -e "$GOPATH/bin/$tool" ] || [ -L "$GOPATH/bin/$tool" ]; then
        # B9-02: $GOPATH/bin is often NOT on PATH — command -v misses the
        # leftover there, and the old check then printed "[+] <tool>:
        # removed" while the binary still existed on disk. Check the
        # install location directly and report the truth.
        log_warn "$tool still present at: $GOPATH/bin/$tool"
        STILL_PRESENT=$((STILL_PRESENT + 1))
    else
        log_ok "$tool: removed"
    fi
done

if [ "$STILL_PRESENT" -gt 0 ]; then
    echo ""
    log_warn "$STILL_PRESENT tool(s) still present — they may have been installed"
    log_warn "outside of install_tools.sh (e.g. system package manager, manual)."
fi

# ─────────────────────────────────────────────────────────────────────────────
# AgentScope lab target (installed by install_tools.sh --agentscope-lab)
# ─────────────────────────────────────────────────────────────────────────────
LAB_DIR="$(cd "$(dirname "$0")" && pwd)/lab/agentscope"
if [ -d "$LAB_DIR" ]; then
    # Best-effort stop of a lab service running from THIS venv only — never
    # pkill a bare pattern that could match another operator's processes.
    if [ -x "$LAB_DIR/.venv/bin/python" ]; then
        pkill -f "$LAB_DIR/.venv/bin/python.*serve_lab.py" 2>/dev/null || true
    fi
    if [ -d "$LAB_DIR/.venv" ]; then
        rm -rf "$LAB_DIR/.venv"
        echo "[+] Removed AgentScope lab venv (lab/agentscope/.venv)"
        removed=$((removed + 1))
    else
        echo "[i] AgentScope lab venv not present (skipped)"
        skipped=$((skipped + 1))
    fi
    if [ -d "$LAB_DIR/data" ]; then
        rm -rf "$LAB_DIR/data"
        echo "[+] Removed AgentScope lab runtime data (lab/agentscope/data)"
        removed=$((removed + 1))
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────
echo ""
echo "============================================="
echo "  Removed : $removed"
echo "  Skipped : $skipped (not found / not installed)"
[ "$failed" -gt 0 ] && echo "  Failed  : $failed (check errors above)"
echo "============================================="
echo ""
echo "Your recon/, memory/, and tools/ source files are untouched."
echo "To reinstall at any time: ./install_tools.sh"
echo ""
