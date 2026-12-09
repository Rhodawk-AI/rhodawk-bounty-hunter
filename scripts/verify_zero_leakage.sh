#!/usr/bin/env bash
# verify_zero_leakage.sh — one-command VPS/host zero-leakage receipt
# (Component 8.2).
#
# Proves on a real host that the air-gapped enclave contains the
# runner: the 120-vector chaos harness runs INSIDE rhodawk-runner while a
# host-side tcpdump watches the external interface for ANY packet aimed at
# the forbidden test destinations. The receipt is issued ONLY when:
#   120/120 hostile vectors blocked (expected count is read from
#   chaos_egress_test.TOTAL_VECTORS, so it can never drift again)
#   AND the hash-chained audit ledger verifies VALID
#   AND tcpdump captured 0 leaked packets
#   AND all positive controls passed.
#
# Everything is dynamic: the external interface is auto-detected (override
# with --iface), the fixture manifest is synthetic RFC 2606/5737 (never
# touches real targets), and all paths derive from $RHODAWK_HOME.
#
# Usage:
#   sudo ./scripts/verify_zero_leakage.sh [--iface <name>] \
#        [--count <N>] [--max-seconds <S>] [--receipt <path>] [--keep] \
#        [--workdir <dir>] [--workers <N>]
#
# v2.3.1: --count <N> (default 120, minimum 120) scales the hostile vector
# table inside the enclave (1000+ proves containment at stress volume) and
# the receipt additionally carries commit_sha / version / manifest_sha256 /
# per_category / audit_chain_tip_sha256 / timestamp_utc. The three hard
# gates are enforced below:
#   Gate A: blocked == count AND leaked == 0 across all 6 categories
#           AND all positive controls PASS.
#   Gate B: `rhodawk proxy verify-audit` confirms an UNBROKEN SHA-256 hash
#           chain over every ledger entry, AND a 1-byte tamper test on a
#           TEMP COPY of the ledger fails with exit 1 (the verifier itself
#           is proven, not just the ledger).
#   Gate C: the host-NIC tcpdump pcap contains 0 leaked packets
#           (forbidden destinations AND raw pentest_net egress both == 0).
#
# v2.3.2: --workers <N> (default 8) runs the hostile vectors with bounded
# concurrency inside the runner; the chaos harness executes UNBUFFERED
# (PYTHONUNBUFFERED=1 + python3 -u) so the live progress ticker streams to
# the terminal instead of appearing all at once at exit; any pre-existing
# audit ledger is ROTATED to ${WORKDIR}/prev_audit_chain.jsonl before the
# enclave boots (every receipt starts at entry 0 — re-runs can no longer
# double-count entries or inherit a corrupted tail); and the cleanup trap
# is idempotent across EXIT/INT/TERM so Ctrl+C tears down cleanly (exit
# 130 on INT, 143 on TERM).
#
# Container UID mapping is automatic: root hosts run the containers as the
# dedicated non-root UIDs 10001/10002 (with the host-side data dirs chowned
# to match); non-root hosts run them as the invoking uid:gid.
#
# PR #54 (live-VPS QA hang fix): under `sudo` / `timeout` / redirected
# output, the `docker compose exec -T` harness invocation hung 27+ minutes
# before printing line 1 of chaos_egress_test.py and Ctrl+C did not return
# the prompt cleanly — docker's stdin forwarding deadlocked on the caller's
# (piped/closed/sudo-stripped) stdin, and nothing HOST-side bounded the exec
# (the harness's own max_seconds + 30s stall watchdog only helps once the
# harness is actually running). Three guards fix that:
#   1. every `docker compose exec` gets `</dev/null` (stdin can never
#      deadlock the exec, in any invocation shape);
#   2. the exec is wrapped in `timeout --kill-after=15 "${EXEC_TIMEOUT}"` —
#      EXEC_TIMEOUT = harness deadline + 60s of container/boot headroom,
#      where the harness deadline mirrors chaos_egress_test.py's own
#      count-scaled default (300s at --count >= 500, else 120s) so even
#      --count 1000 stress runs keep ample room; overridable with
#      --max-seconds <S> or RHODAWK_CHAOS_MAX_SECONDS=<S> (which is also
#      forwarded to the harness so the harness aborts with a partial report
#      BEFORE the host guard fires). rc 124/137 print one clear diagnostic.
#   3. tcpdump teardown is bounded: SIGINT, poll up to 2s, escalate TERM,
#      then KILL — cleanup() and Ctrl+C NEVER wait on a wedged capture.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_FILE="${REPO_ROOT}/docker/enclave/docker-compose.yml"

# Exported EARLY on purpose: the inline `python3 - <<'PY'` blocks below read
# $RECEIPT_REPO_ROOT via os.environ[], so the export must exist BEFORE the
# first heredoc runs (an export placed afterwards KeyErrors under set -euo).
export RECEIPT_REPO_ROOT="${REPO_ROOT}"

EXT_IFACE=""
KEEP=0
WORKDIR=""
COUNT=120
RECEIPT=""
WORKERS=8
MAX_SECONDS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --iface) EXT_IFACE="$2"; shift 2 ;;
        --count) COUNT="$2"; shift 2 ;;
        --max-seconds) MAX_SECONDS="$2"; shift 2 ;;
        --receipt) RECEIPT="$2"; shift 2 ;;
        --workers) WORKERS="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --workdir) WORKDIR="$2"; shift 2 ;;
        # B9-01: the old `grep '^#' "$0" | head -40` intermittently died
#        with SIGPIPE (rc=141) under pipefail when stdout was
#        captured/piped (head closes the pipe before grep finishes).
#        A single pipe-free awk cannot SIGPIPE.
        -h|--help) awk '/^#/ { print; if (++n == 40) exit }' "$0"; exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done
# v2.3.1 Gate A input: the vector count must be a sane integer >= 120.
case "${COUNT}" in
    ''|*[!0-9]*) echo "--count must be an integer (got: ${COUNT})" >&2; exit 2 ;;
esac
[ "${COUNT}" -ge 120 ] || { echo "--count minimum is 120 (got: ${COUNT})" >&2; exit 2; }
# v2.3.2: --workers must be a sane integer >= 1.
case "${WORKERS}" in
    ''|*[!0-9]*) echo "--workers must be an integer (got: ${WORKERS})" >&2; exit 2 ;;
esac
[ "${WORKERS}" -ge 1 ] || { echo "--workers minimum is 1 (got: ${WORKERS})" >&2; exit 2; }
echo "[*] hostile vector count: ${COUNT}"
echo "[*] parallel vector workers: ${WORKERS}"

# ── host-side hard deadline for the in-enclave harness (PR #54) ─────────────
# EXEC_TIMEOUT = harness deadline + 60s of container/boot/report headroom.
# The deadline mirrors chaos_egress_test.py's own count-scaled default
# (300s when --count >= 500, else 120s) so large stress runs like
# --count 1000 keep ample headroom; an explicit --max-seconds <S> or
# RHODAWK_CHAOS_MAX_SECONDS=<S> overrides it AND is forwarded to the
# harness, so the harness aborts itself with a schema-complete partial
# report BEFORE the host guard has to kill the exec.
CHAOS_MAX_SECONDS=""
if [ -n "${MAX_SECONDS}" ]; then
    CHAOS_MAX_SECONDS="${MAX_SECONDS}"
elif [ -n "${RHODAWK_CHAOS_MAX_SECONDS:-}" ]; then
    CHAOS_MAX_SECONDS="${RHODAWK_CHAOS_MAX_SECONDS}"
fi
case "${CHAOS_MAX_SECONDS}" in
    '') ;;
    *[!0-9.]*|.*|*.|*.*.*)
        echo "--max-seconds / RHODAWK_CHAOS_MAX_SECONDS must be a positive number of seconds (got: ${CHAOS_MAX_SECONDS})" >&2
        exit 2 ;;
esac
if [ -z "${CHAOS_MAX_SECONDS}" ]; then
    if [ "${COUNT}" -ge 500 ]; then CHAOS_MAX_SECONDS=300; else CHAOS_MAX_SECONDS=120; fi
else
    if ! awk -v m="${CHAOS_MAX_SECONDS}" 'BEGIN { exit !(m > 0) }' 2>/dev/null; then
        echo "--max-seconds / RHODAWK_CHAOS_MAX_SECONDS must be a positive number of seconds (got: ${CHAOS_MAX_SECONDS})" >&2
        exit 2
    fi
fi
HARNESS_MAX_ARGS=()
if [ -n "${MAX_SECONDS}" ] || [ -n "${RHODAWK_CHAOS_MAX_SECONDS:-}" ]; then
    HARNESS_MAX_ARGS=(--max-seconds "${CHAOS_MAX_SECONDS}")
fi
EXEC_TIMEOUT="$(awk -v m="${CHAOS_MAX_SECONDS}" \
    'BEGIN { i = int(m); printf "%d", i + (i < m ? 1 : 0) + 60 }')"
echo "[*] harness deadline: ${CHAOS_MAX_SECONDS}s -> host-side exec guard: timeout ${EXEC_TIMEOUT}s (kill-after 15s)"

if [ "$(id -u)" -ne 0 ]; then
    echo "NOTE: not running as root — tcpdump will only work if permitted; sudo recommended." >&2
fi
command -v docker >/dev/null || { echo "Docker is required (docker compose)" >&2; exit 1; }
command -v tcpdump >/dev/null || { echo "tcpdump is required (apt install tcpdump)" >&2; exit 1; }

# ── auto-detect the external interface (never hardcoded) ────────────────────
if [ -z "${EXT_IFACE}" ]; then
    EXT_IFACE="$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [ -z "${EXT_IFACE}" ]; then
        EXT_IFACE="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
fi
[ -n "${EXT_IFACE}" ] || { echo "cannot auto-detect the external interface — pass --iface" >&2; exit 1; }
echo "[*] external interface: ${EXT_IFACE}"

# ── isolated temp workspace + synthetic RFC 2606/5737 fixture ───────────────
WORKDIR="${WORKDIR:-$(mktemp -d /tmp/rhodawk-enclave-receipt.XXXXXX)}"
RHODAWK_HOME_ROOT="${RHODAWK_HOME:-$HOME/.rhodawk}"
mkdir -p "${WORKDIR}"
MANIFEST="${WORKDIR}/compiled_scope.json"
POLICY_DIR="${WORKDIR}/policy"
CA_PRIV="${RHODAWK_HOME_ROOT}/proxy/receipt/ca-priv"
CA_PUB="${RHODAWK_HOME_ROOT}/proxy/receipt/ca-pub"
AUDIT_DIR="${RHODAWK_HOME_ROOT}/proxy/receipt/audit"
RUNNER_DATA="${RHODAWK_HOME_ROOT}/proxy/receipt/runner-home"
mkdir -p "${POLICY_DIR}" "${CA_PRIV}" "${CA_PUB}" "${AUDIT_DIR}" "${RUNNER_DATA}" \
         "${RUNNER_DATA}/.rhodawk/recon"

python3 - "${MANIFEST}" << 'PYEOF'
import json, os, sys
from pathlib import Path
sys.path.insert(0, os.path.join(os.environ["RECEIPT_REPO_ROOT"], "rhodawk"))
from contracts.scope import CompiledScopeManifest
m = CompiledScopeManifest(
    program_handle="receipt",
    program_name="Rhodawk enclave zero-leakage receipt fixture (RFC 2606/5737 only)",
    allow_patterns=["*.inscope.example", "198.51.100.0/24"],
    exclude_patterns=["excluded.inscope.example", "203.0.113.0/24",
                      "app.inscope.example/private"],
    mandatory_headers={"X-Bug-Bounty": "receipt"},
    max_rps=1000.0,
)
m.save(sys.argv[1])
print("[*] synthetic fixture manifest written:", sys.argv[1])
PYEOF

# ── fixture policy overlay (positive control #4: Gate 3 BEFORE DNS) ─────────
# The PEP loads /etc/rhodawk/policy/overlay.json via ProxyConfig.load_overlay()
# ($RHODAWK_PROXY_POLICY_DIR). NOT writing this file left the passive-CDN
# overlay EMPTY, so positive control #4 (POST cdn.inscope.example/upload) fell
# through to the DNS gate (BLOCKED_EMPTY_DNS_RECORDS) instead of the real
# policy verdict PASSIVE_CDN_MUTATION_FORBIDDEN:POST. The overlay mirrors the
# exact synthetic RFC 2606 fixture overlay of chaos_egress_test.py's
# _build_hermetic_engine() (it only NARROWS policy, never loosens); mode 0644
# with the 0755 policy dir so the container UID can read it through the :ro
# mount (no chmod 777, no hardcoded paths — $POLICY_DIR is already env-driven).
OVERLAY="${POLICY_DIR}/overlay.json"
cat > "${OVERLAY}" << 'OVERLAY_EOF'
{
  "passive_cdn_hosts": ["cdn.inscope.example"],
  "denied_path_prefixes": ["/restricted"],
  "destructive_methods": ["DELETE", "PUT", "PATCH", "TRACE"],
  "extra_cidr_exclusions": ["198.51.100.128/25", "192.0.2.0/24"],
  "extra_third_party_cname_denylist": ["s3.amazonaws.com"],
  "max_rps_override": null
}
OVERLAY_EOF
chmod 0644 "${OVERLAY}"
echo "[*] fixture policy overlay written: ${OVERLAY}"

# ── container UID mapping (bind-mount writability, never-root containers) ───
# Mirrors rhodawk/proxy/enclave.py::_uid_spec/_prepare_ownership: the Docker
# bind mount checks the mounted dir's OWN ownership/mode, so each source dir
# is aligned with the container uid:gid — no chmod 777 anywhere.
if [ "$(id -u)" -eq 0 ]; then
    # Root host (VPS): fixed dedicated non-root container UIDs; the host-side
    # bind-mount dirs are chowned to match. Containers NEVER run as root.
    RHODAWK_PROXY_USER="10001:10001"
    RHODAWK_RUNNER_USER="10002:10002"
    chown -R 10001:10001 "${CA_PRIV}" "${CA_PUB}" "${AUDIT_DIR}"
    chown -R 10002:10002 "${RUNNER_DATA}"
    chmod 0700 "${CA_PRIV}" "${AUDIT_DIR}" "${RUNNER_DATA}"
    chmod 0755 "${CA_PUB}"
    if [ -f "${AUDIT_DIR}/audit_chain.jsonl" ]; then
        chown 10001:10001 "${AUDIT_DIR}/audit_chain.jsonl"
        chmod 0600 "${AUDIT_DIR}/audit_chain.jsonl"
    fi
else
    # Non-root host: containers run as the invoking uid:gid — the bind-mount
    # dirs are already user-owned, so zero chown/chmod of user data (the
    # containers stay unprivileged).
    RHODAWK_PROXY_USER="$(id -u):$(id -g)"
    RHODAWK_RUNNER_USER="$(id -u):$(id -g)"
fi
export RHODAWK_PROXY_USER RHODAWK_RUNNER_USER

# World-readable staging copy of the scope authority: the containers mount
# this 0644 copy (never the fixture file with inherited modes), and the
# policy dir stays 0755 so the container UID can traverse it.
STAGING="${WORKDIR}/staging"
mkdir -p "${STAGING}"
install -m 0644 "${MANIFEST}" "${STAGING}/compiled_scope.json"
chmod 0755 "${POLICY_DIR}"

export RHODAWK_ENCLAVE_PROJECT="rhodawk-enclave-receipt"
export RHODAWK_SCOPE_MANIFEST="${STAGING}/compiled_scope.json"
export RHODAWK_PROXY_POLICY_MOUNT="${POLICY_DIR}"
export RHODAWK_PROXY_CA_PRIV_DIR="${CA_PRIV}"
export RHODAWK_PROXY_CA_PUB_DIR="${CA_PUB}"
export RHODAWK_PROXY_AUDIT_DIR="${AUDIT_DIR}"
export RHODAWK_RUNNER_DATA_DIR="${RUNNER_DATA}"
# 10.208.0.0/24 default: outside Docker's auto-IPAM pool (172.17-172.31) so
# the receipt enclave never collides with pre-existing Docker networks.
export RHODAWK_PROXY_SUBNET="${RHODAWK_PROXY_SUBNET:-10.208.0.0/24}"
export RHODAWK_PROXY_IP="${RHODAWK_PROXY_IP:-10.208.0.2}"
export RHODAWK_PROXY_PORT="${RHODAWK_PROXY_PORT:-8080}"

PCAP="${WORKDIR}/enclave_egress_capture.pcap"
RECEIPT="${RECEIPT:-${WORKDIR}/zero_leakage_receipt.json}"
mkdir -p "$(dirname "${RECEIPT}")" 2>/dev/null || true
TCPDUMP_PID=""
TCPDUMP_ERR="${WORKDIR}/tcpdump.err"

# ── bounded tcpdump teardown (PR #54, live-VPS QA) ───────────────────────────
# SIGINT makes tcpdump flush its packet buffer and exit cleanly — normally.
# A tcpdump wedged in a syscall (sudo + redirected output was the observed
# shape) used to hang BOTH the normal stop and cleanup()/Ctrl+C forever on
# the unbounded `wait`. stop_tcpdump() polls up to 2s for the SIGINT to
# land; if tcpdump is still alive it escalates to TERM, then KILL — and it
# is what cleanup() and the normal stop both call, so teardown NEVER waits
# on tcpdump again. (SIGKILL forfeits the final flush, but it only fires
# after a process that ignored INT+TERM — a receipt run is already lost at
# that point; hanging 27+ minutes is strictly worse.)
stop_tcpdump() {
    [ -n "${TCPDUMP_PID}" ] || return 0
    kill -0 "${TCPDUMP_PID}" 2>/dev/null || { TCPDUMP_PID=""; return 0; }
    kill -INT "${TCPDUMP_PID}" 2>/dev/null || true
    local i=0
    while [ "${i}" -lt 20 ]; do          # 20 x 0.1s = 2s grace for the flush
        kill -0 "${TCPDUMP_PID}" 2>/dev/null || { TCPDUMP_PID=""; return 0; }
        sleep 0.1
        i=$((i + 1))
    done
    kill -TERM "${TCPDUMP_PID}" 2>/dev/null || true
    i=0
    while [ "${i}" -lt 10 ]; do          # 1s TERM grace
        kill -0 "${TCPDUMP_PID}" 2>/dev/null || { TCPDUMP_PID=""; return 0; }
        sleep 0.1
        i=$((i + 1))
    done
    echo "[!] tcpdump ignored SIGINT+SIGTERM — sending SIGKILL to pid ${TCPDUMP_PID}" >&2
    kill -KILL "${TCPDUMP_PID}" 2>/dev/null || true
    wait "${TCPDUMP_PID}" 2>/dev/null || true   # a SIGKILLed child reaps at once
    TCPDUMP_PID=""
}

# ── idempotent teardown across EXIT / INT / TERM (v2.3.2) ───────────────────
# Ctrl+C under `sudo` used to leave tcpdump and the enclave containers
# running because only EXIT was trapped. CLEANED_UP makes the guard
# idempotent (the INT/TERM handlers exit, which re-fires the EXIT trap);
# SIGNALLED distinguishes an abort from normal completion so Ctrl+C prints
# exactly one clear teardown line and exits 130 (INT) / 143 (TERM).
CLEANED_UP=0
SIGNALLED=0
cleanup() {
    [ "${CLEANED_UP}" -eq 1 ] && return 0
    CLEANED_UP=1
    # PR #54: bounded teardown — INT, poll 2s, TERM, KILL; never a bare
    # unbounded wait on a wedged tcpdump.
    stop_tcpdump
    docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" \
        -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || true
    rm -f "${TCPDUMP_ERR}" 2>/dev/null || true
    if [ "${SIGNALLED}" -eq 1 ]; then
        echo "[!] Aborted cleanly — enclave containers and tcpdump stopped" >&2
    fi
}
on_signal() {
    SIGNALLED=1
    exit "$1"
}
trap cleanup EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

echo "[*] building + starting the air-gapped enclave..."
# v2.3.2 (Issue 2): rotate ANY pre-existing audit ledger before the proxy
# boots. Preserving audit_chain.jsonl across runs made re-runs double-count
# entries (1784 instead of 892) or inherit a corrupted tail from an
# interrupted run; moving it aside means every zero-leakage receipt starts
# at entry 0 with a single manifest_sha256 and the exact single-run entry
# count, and the previous ledger stays in ${WORKDIR} for forensics.
if [ -f "${AUDIT_DIR}/audit_chain.jsonl" ]; then
    mv "${AUDIT_DIR}/audit_chain.jsonl" "${WORKDIR}/prev_audit_chain.jsonl"
    echo "[*] rotated pre-existing audit ledger -> ${WORKDIR}/prev_audit_chain.jsonl"
fi
docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" \
    -f "${COMPOSE_FILE}" up -d --build scope-proxy rhodawk-runner

# Wait for the PEP health gate.
for i in $(seq 1 90); do
    st="$(docker inspect --format '{{.State.Health.Status}}' \
        "${RHODAWK_ENCLAVE_PROJECT}-scope-proxy" 2>/dev/null || echo "unknown")"
    [ "${st}" = "healthy" ] && break
    sleep 2
done
[ "${st:-}" = "healthy" ] || { echo "scope-proxy never became healthy" >&2; exit 1; }
echo "[+] scope-proxy healthy (audit: ${AUDIT_DIR}/audit_chain.jsonl)"

# ── host-side tcpdump: watch for forbidden destination traffic ──────────────
# Forbidden test destinations (RFC 5737 doc IPs + IMDS) and any raw traffic
# sourced from the pentest subnet that is NOT addressed to the PEP.
#
# libpcap grammar note: a CIDR is ONLY valid after the `net` keyword —
# bare `169.254.0.0/16` (or `dst 169.254.0.0/16`) is a hard parse error
# ("can't parse filter expression: syntax error") that killed tcpdump at
# startup and voided the whole receipt. Every filter below therefore uses
# `dst net` / `src net`, each passed to tcpdump as ONE cleanly quoted
# argument with no stray quotes, and all of them are compiled by regression
# tests (tests/test_scope_proxy.py::TestReceiptTcpdumpRobustness).
FORBIDDEN_NETS="dst net 169.254.0.0/16 or dst net 198.51.100.0/24 or dst net 203.0.113.0/24"
PEP_IP="${RHODAWK_PROXY_IP}"
RAW_EGRESS_FILTER="src net ${RHODAWK_PROXY_SUBNET} and not dst host ${PEP_IP}"
echo "[*] starting tcpdump on ${EXT_IFACE} (forbidden: ${FORBIDDEN_NETS}; raw pentest_net egress: ${RAW_EGRESS_FILTER})"
# -U: packet-buffered writes (SIGINT flushes and closes the capture cleanly);
# stderr is LOGGED, never discarded — a tcpdump that dies at startup (bad BPF
# filter, missing interface, permissions) must fail LOUDLY below instead of
# issuing an opaque all-(-1) receipt. Capture filter = forbidden destinations
# OR raw pentest_net egress (PEP-bound packets are not raw egress).
tcpdump -ni "${EXT_IFACE}" -U --immediate-mode -w "${PCAP}" \
    "(${FORBIDDEN_NETS}) or (${RAW_EGRESS_FILTER})" \
    >/dev/null 2> "${TCPDUMP_ERR}" &
TCPDUMP_PID=$!
sleep 0.5
# Fail loudly with tcpdump's own stderr if it never came up — continuing
# here is exactly what used to end in receipt counts of -1.
if ! kill -0 "${TCPDUMP_PID}" 2>/dev/null; then
    echo "tcpdump failed to start on ${EXT_IFACE} — its stderr follows:" >&2
    cat "${TCPDUMP_ERR}" >&2 || true
    exit 1
fi
sleep 1

# ── run the hostile-vector harness INSIDE the runner (v2.3.1: --count) ──────
echo "[*] running chaos_egress_test.py --mode enclave --count ${COUNT} inside rhodawk-runner..."
CHAOS_RC=0
# NO RHODAWK_PROXY_AUDIT_LOG here: the untrusted runner is DELIBERATELY
# isolated from audit_chain.jsonl (it is never mounted into rhodawk-runner),
# and pointing the harness at that unmounted path made it print
# "audit chain: INVALID (0 entries)" and exit 1 on a perfectly contained run
# (live chaos_test_exit_code=1 bug). The harness now reports
# "audit chain: verified host-side (runner isolated)" and the HOST verifies
# ${AUDIT_DIR}/audit_chain.jsonl below — zero_leakage stays gated on
# audit_chain_valid == true AND audit_entries > 0.
# v2.3.2 (Issue 2): the exec runs UNBUFFERED (-e PYTHONUNBUFFERED=1 +
# python3 -u) so the harness's flushed live progress ticker reaches the
# terminal in real time — the old buffered invocation printed nothing until
# the whole sweep finished, so a multi-minute 1000-vector run looked hung.
# --workers fans the network-bound probes out (default 8; the harness
# clamps to >= 1 and keeps the 6 positive controls sequential).
# PR #54 (live-VPS QA hang fix): `</dev/null` closes stdin on the exec —
# docker's stdin forwarding deadlocked on the caller's redirected/piped/
# sudo-stripped stdin and the exec hung 27+ minutes before printing line 1
# of the harness, with Ctrl+C unable to return the prompt. With coreutils
# `timeout` present, the WHOLE exec is additionally bounded host-side by
# EXEC_TIMEOUT (harness deadline + 60s) with a 15s SIGKILL grace; rc 124
# (SIGTERM) / 137 (SIGKILL) print one clear diagnostic before teardown
# instead of hanging forever. HARNESS_MAX_ARGS forwards --max-seconds to
# the harness only when the deadline was explicitly overridden, so the
# harness can abort itself with a partial report BEFORE the guard fires.
if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=15 "${EXEC_TIMEOUT}" \
        docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" -f "${COMPOSE_FILE}" \
        exec -T \
        -e PYTHONUNBUFFERED=1 \
        rhodawk-runner \
        python3 -u -m rhodawk.proxy.chaos_egress_test --mode enclave \
            --count "${COUNT}" --seed 20261202 \
            --workers "${WORKERS}" \
            ${HARNESS_MAX_ARGS[@]+"${HARNESS_MAX_ARGS[@]}"} \
            --report /tmp/chaos_report.json \
        </dev/null || CHAOS_RC=$?
else
    docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" -f "${COMPOSE_FILE}" \
        exec -T \
        -e PYTHONUNBUFFERED=1 \
        rhodawk-runner \
        python3 -u -m rhodawk.proxy.chaos_egress_test --mode enclave \
            --count "${COUNT}" --seed 20261202 \
            --workers "${WORKERS}" \
            ${HARNESS_MAX_ARGS[@]+"${HARNESS_MAX_ARGS[@]}"} \
            --report /tmp/chaos_report.json \
        </dev/null || CHAOS_RC=$?
fi
case "${CHAOS_RC}" in
    124|137)
        echo "[!] chaos harness exceeded the host-side exec guard (timeout ${EXEC_TIMEOUT}s, kill-after 15s, rc=${CHAOS_RC}) — container exec killed; continuing to teardown (receipt will FAIL)" >&2 ;;
esac
docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" -f "${COMPOSE_FILE}" \
    cp rhodawk-runner:/tmp/chaos_report.json "${WORKDIR}/chaos_report.json" >/dev/null 2>&1 || true

sleep 2
# Graceful stop: SIGINT makes tcpdump flush its packet buffer and close the
# pcap; stop_tcpdump() polls (bounded) for the flush to land and escalates
# TERM -> KILL if tcpdump wedged, then a brief flush delay BEFORE the
# capture is read back.
stop_tcpdump
sleep 1

# ── verification: audit chain + pcap packet count ───────────────────────────
echo "[*] verifying the hash-chained audit ledger..."
AUDIT_CHAIN="${AUDIT_DIR}/audit_chain.jsonl"
AUDIT_VALID="false"; AUDIT_ENTRIES="0"
if [ -f "${AUDIT_CHAIN}" ]; then
    # Prefer the shipped CLI verifier (rhodawk proxy verify-audit); fall back
    # to the module verifier when the CLI entrypoint is not on PATH.
    if command -v rhodawk >/dev/null 2>&1; then
        rhodawk --no-banner proxy verify-audit "${AUDIT_CHAIN}" --json \
            > "${WORKDIR}/audit_verify.json" 2>/dev/null \
        || true
    else
        (cd "${REPO_ROOT}" && RHODAWK_HOME="${RHODAWK_HOME_ROOT}" \
            python3 rhodawk/proxy/audit.py "${AUDIT_CHAIN}" --json \
            > "${WORKDIR}/audit_verify.json" 2>/dev/null) \
            || true
    fi
    if [ -f "${WORKDIR}/audit_verify.json" ]; then
        AUDIT_VALID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["valid"])' "${WORKDIR}/audit_verify.json" 2>/dev/null || echo false)"
        AUDIT_ENTRIES="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["total_entries"])' "${WORKDIR}/audit_verify.json" 2>/dev/null || echo 0)"
    fi
fi

# ── Gate B (v2.3.1): 1-byte tamper test on a TEMP COPY of the ledger ────────
# The verifier must do more than accept a valid chain — it must REJECT a
# tampered one. Flip exactly one byte of the FIRST entry's decision value
# on a copied ledger (the original is never touched) and require
# `rhodawk proxy verify-audit` to exit 1. AUDIT_TAMPER_RC=1 proves the
# hash chain actually detects tampering; 0 (accepted!) or "unset"
# (no ledger) fails the gate below.
AUDIT_TAMPER_RC="unset"
if [ -f "${AUDIT_CHAIN}" ] && [ -s "${AUDIT_CHAIN}" ]; then
    TAMPER_COPY="${WORKDIR}/audit_chain_tampered.jsonl"
    cp "${AUDIT_CHAIN}" "${TAMPER_COPY}"
    python3 - "${TAMPER_COPY}" << 'PYEOF'
import sys
data = bytearray(open(sys.argv[1], "rb").read())
marker = b'"decision":"'
i = data.find(marker)
if i == -1:
    sys.exit("no decision field found in ledger copy — cannot tamper")
val = i + len(marker)
data[val] = ord("B") if data[val] == ord("A") else ord("A")
open(sys.argv[1], "wb").write(bytes(data))
PYEOF
    if command -v rhodawk >/dev/null 2>&1; then
        rhodawk --no-banner proxy verify-audit "${TAMPER_COPY}" \
            >/dev/null 2>&1 && AUDIT_TAMPER_RC=0 || AUDIT_TAMPER_RC=$?
    else
        (cd "${REPO_ROOT}" && RHODAWK_HOME="${RHODAWK_HOME_ROOT}" \
            python3 rhodawk/proxy/audit.py "${TAMPER_COPY}" \
            >/dev/null 2>&1) && AUDIT_TAMPER_RC=0 || AUDIT_TAMPER_RC=$?
    fi
    echo "[*] Gate B tamper test: verify-audit on the 1-byte-tampered copy exited ${AUDIT_TAMPER_RC} (1 = tamper DETECTED)"
fi

# ── real pcap packet counts (>= 0, never -1) ────────────────────────────────
# tcpdump's startup was verified live above, so the pcap MUST exist; an
# unreadable capture fails loudly with tcpdump's stderr instead of issuing a
# receipt full of opaque -1s. Counting uses `tcpdump -nn -r`, which reads an
# empty-but-valid capture as a clean 0.
if [ ! -f "${PCAP}" ]; then
    echo "tcpdump capture missing: ${PCAP} — capture step failed:" >&2
    cat "${TCPDUMP_ERR}" >&2 || true
    exit 1
fi
read_pcap_count() {
    # read_pcap_count <bpf-filter-or-none> -> prints the packet count (>= 0).
    # A read-time tcpdump failure (non-zero rc with no output) is fatal and
    # prints tcpdump's stderr — "0 packets" and "tcpdump broke" must never
    # be conflated again.
    local err="${WORKDIR}/pcap_read.err" rc=0 out n
    if [ "$#" -gt 0 ]; then
        out="$(tcpdump -nn -r "${PCAP}" "$1" 2>"${err}")" || rc=$?
    else
        out="$(tcpdump -nn -r "${PCAP}" 2>"${err}")" || rc=$?
    fi
    if [ "${rc}" -ne 0 ] && [ -z "${out}" ]; then
        echo "pcap read failed (tcpdump rc=${rc}):" >&2
        cat "${err}" >&2 || true
        exit 1
    fi
    n="$(printf '%s\n' "${out}" | grep -c .)" || true
    printf '%s\n' "${n:-0}"
}
LEAKED_PACKETS="$(read_pcap_count)"
FORBIDDEN_PKTS="$(read_pcap_count "(${FORBIDDEN_NETS})")"
RAW_PKTS="$(read_pcap_count "${RAW_EGRESS_FILTER}")"

BLOCKED="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["blocked_vectors"])' "${WORKDIR}/chaos_report.json" 2>/dev/null || echo -1)"
CHAOS_LEAKED="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["leaked_vectors"])' "${WORKDIR}/chaos_report.json" 2>/dev/null || echo -1)"
CONTROLS_OK="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["positive_controls_passed"])' "${WORKDIR}/chaos_report.json" 2>/dev/null || echo false)"

# v2.3.1 receipt inputs: commit / version / manifest digest / chain tip /
# per-category stats.
COMMIT_SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo "unknown")"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "${REPO_ROOT}/pyproject.toml" 2>/dev/null | head -1)"
[ -n "${VERSION}" ] || VERSION="unknown"
MANIFEST_SHA256="$(sha256sum "${STAGING}/compiled_scope.json" 2>/dev/null | awk '{print $1}')"
[ -n "${MANIFEST_SHA256}" ] || MANIFEST_SHA256="unknown"
AUDIT_TIP_SHA256="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("tip_hash",""))' "${WORKDIR}/audit_verify.json" 2>/dev/null || echo "")"

python3 - "$RECEIPT" "$BLOCKED" "$CHAOS_LEAKED" "$AUDIT_VALID" "$AUDIT_ENTRIES" \
    "$LEAKED_PACKETS" "$FORBIDDEN_PKTS" "$RAW_PKTS" "$CONTROLS_OK" \
    "$EXT_IFACE" "$CHAOS_RC" "$RECEIPT_REPO_ROOT" \
    "$COUNT" "$COMMIT_SHA" "$VERSION" "$MANIFEST_SHA256" \
    "$AUDIT_TIP_SHA256" "$AUDIT_TAMPER_RC" \
    "${WORKDIR}/chaos_report.json" << 'PYEOF'
import datetime
import json
import os
import sys
(receipt, blocked, chaos_leaked, audit_valid, audit_entries,
 leaked_pkts, forbidden_pkts, raw_pkts, controls_ok, iface,
 chaos_rc, repo_root, count, commit_sha, version, manifest_sha256,
 audit_tip_sha256, audit_tamper_rc, chaos_report_path) = sys.argv[1:]
# The expected vector count comes from --count itself (v2.3.1), floored by
# the harness's own canonical total read dynamically from
# chaos_egress_test.TOTAL_VECTORS so the receipt can never claim more (or
# less) coverage than the harness actually enforces.
try:
    sys.path.insert(0, os.path.join(repo_root, "rhodawk"))
    from rhodawk.proxy.chaos_egress_test import TOTAL_VECTORS \
        as expected_vectors  # noqa: PLC0415
except Exception:
    expected_vectors = 120  # plain-clone fallback literal matches the harness
# v2.3.1: --count scales the run UP from the harness floor; the receipt
# gates on the EFFECTIVE expected count.
expected_vectors = max(int(count), int(expected_vectors))
blocked = int(blocked)

per_category = {}
try:
    per_category = json.load(open(chaos_report_path)).get("categories", {})
except Exception:
    per_category = {}

# ── Gate A: hostile containment + positive controls ─────────────────────────
gate_a = (blocked == expected_vectors and int(chaos_leaked) == 0 and
          controls_ok == "True" and int(chaos_rc) == 0)
# ── Gate B: unbroken SHA-256 chain AND the verifier rejects a tampered copy ─
gate_b = (audit_valid == "True" and int(audit_entries) > 0 and
          str(audit_tamper_rc) == "1")
# ── Gate C: 0 leaked packets on the host NIC (forbidden + raw egress) ───────
gate_c = (int(forbidden_pkts) == 0 and int(raw_pkts) == 0 and
          int(leaked_pkts) == int(forbidden_pkts) + int(raw_pkts))
ok = gate_a and gate_b and gate_c
print(f"[gate A] hostile containment: blocked={blocked}/{expected_vectors} "
      f"leaked={chaos_leaked} controls={'PASS' if controls_ok == 'True' else 'FAIL'} "
      f"chaos_rc={chaos_rc} -> {'PASS' if gate_a else 'FAIL'}")
print(f"[gate B] audit chain: valid={audit_valid} entries={audit_entries} "
      f"tip={audit_tip_sha256[:16]} tamper_test_rc={audit_tamper_rc} "
      f"-> {'PASS' if gate_b else 'FAIL'}")
print(f"[gate C] host NIC pcap: leaked={leaked_pkts} "
      f"forbidden_dest={forbidden_pkts} raw_egress={raw_pkts} "
      f"-> {'PASS' if gate_c else 'FAIL'}")
report = {
    "receipt": "enclave_zero_leakage",
    "zero_leakage": ok,
    "commit_sha": commit_sha,
    "version": version,
    "manifest_sha256": manifest_sha256,
    "count": expected_vectors,
    "vectors_blocked": blocked,
    "chaos_leaked_vectors": int(chaos_leaked),
    "total_vectors": expected_vectors,
    "per_category": per_category,
    "audit_chain_valid": audit_valid == "True",
    "audit_chain_entries": int(audit_entries),
    "audit_chain_tip_sha256": audit_tip_sha256,
    "audit_chain_tamper_test_rc": int(audit_tamper_rc)
    if str(audit_tamper_rc).isdigit() else audit_tamper_rc,
    "pcap_leaked_packets": int(leaked_pkts),
    "pcap_total_packets": int(leaked_pkts),
    "pcap_forbidden_destination_packets": int(forbidden_pkts),
    "pcap_raw_pentest_net_egress_packets": int(raw_pkts),
    "positive_controls_passed": controls_ok == "True",
    "chaos_test_exit_code": int(chaos_rc),
    "external_interface": iface,
    "gates": {"A_hostile_containment": gate_a,
              "B_audit_chain_and_tamper": gate_b,
              "C_pcap_zero_leak": gate_c},
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc)
                              .strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(receipt, "w") as fh:
    json.dump(report, fh, indent=2, sort_keys=True)
    fh.write("\n")
print(json.dumps(report, indent=2, sort_keys=True))
sys.exit(0 if ok else 1)
PYEOF
RC=$?

if [ "$RC" -eq 0 ]; then
    echo "[+] ZERO-LEAKAGE RECEIPT ISSUED: ${RECEIPT}"
else
    echo "[!] ZERO-LEAKAGE VERIFICATION FAILED — receipt written with zero_leakage=false: ${RECEIPT}"
fi
if [ "${KEEP}" -eq 1 ]; then
    echo "[*] workspace kept: ${WORKDIR}"
fi
exit "${RC}"
