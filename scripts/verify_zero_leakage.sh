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
#        [--keep] [--workdir <dir>]
#
# Container UID mapping is automatic: root hosts run the containers as the
# dedicated non-root UIDs 10001/10002 (with the host-side data dirs chowned
# to match); non-root hosts run them as the invoking uid:gid.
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
while [ $# -gt 0 ]; do
    case "$1" in
        --iface) EXT_IFACE="$2"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        --workdir) WORKDIR="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | head -30; exit 0 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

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
RECEIPT="${WORKDIR}/zero_leakage_receipt.json"
TCPDUMP_PID=""
cleanup() {
    if [ -n "${TCPDUMP_PID}" ] && kill -0 "${TCPDUMP_PID}" 2>/dev/null; then
        kill -INT "${TCPDUMP_PID}" 2>/dev/null || true
        wait "${TCPDUMP_PID}" 2>/dev/null || true
    fi
    docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" \
        -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[*] building + starting the air-gapped enclave..."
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
TCPDUMP_ERR="${WORKDIR}/tcpdump.err"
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
    wait "${TCPDUMP_PID}" 2>/dev/null || true
    echo "tcpdump failed to start on ${EXT_IFACE} — its stderr follows:" >&2
    cat "${TCPDUMP_ERR}" >&2 || true
    exit 1
fi
sleep 1

# ── run the 120-vector harness INSIDE the runner ────────────────────────────
echo "[*] running chaos_egress_test.py --mode enclave inside rhodawk-runner..."
CHAOS_RC=0
# NO RHODAWK_PROXY_AUDIT_LOG here: the untrusted runner is DELIBERATELY
# isolated from audit_chain.jsonl (it is never mounted into rhodawk-runner),
# and pointing the harness at that unmounted path made it print
# "audit chain: INVALID (0 entries)" and exit 1 on a perfectly contained run
# (live chaos_test_exit_code=1 bug). The harness now reports
# "audit chain: verified host-side (runner isolated)" and the HOST verifies
# ${AUDIT_DIR}/audit_chain.jsonl below — zero_leakage stays gated on
# audit_chain_valid == true AND audit_entries > 0.
docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" -f "${COMPOSE_FILE}" \
    exec -T \
    rhodawk-runner \
    python3 -m rhodawk.proxy.chaos_egress_test --mode enclave --report /tmp/chaos_report.json \
    || CHAOS_RC=$?
docker compose --project-name "${RHODAWK_ENCLAVE_PROJECT}" -f "${COMPOSE_FILE}" \
    cp rhodawk-runner:/tmp/chaos_report.json "${WORKDIR}/chaos_report.json" >/dev/null 2>&1 || true

sleep 2
# Graceful stop: SIGINT makes tcpdump flush its packet buffer and close the
# pcap; wait for the process, then allow a brief flush delay BEFORE the
# capture is read back.
kill -INT "${TCPDUMP_PID}" 2>/dev/null || true
wait "${TCPDUMP_PID}" 2>/dev/null || true
TCPDUMP_PID=""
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

python3 - "$RECEIPT" "$BLOCKED" "$CHAOS_LEAKED" "$AUDIT_VALID" "$AUDIT_ENTRIES" \
    "$LEAKED_PACKETS" "$FORBIDDEN_PKTS" "$RAW_PKTS" "$CONTROLS_OK" \
    "$EXT_IFACE" "$CHAOS_RC" "$RECEIPT_REPO_ROOT" << 'PYEOF'
import json, os, sys
(receipt, blocked, chaos_leaked, audit_valid, audit_entries,
 leaked_pkts, forbidden_pkts, raw_pkts, controls_ok, iface,
 chaos_rc, repo_root) = sys.argv[1:]
# The expected vector count is read from the harness itself so the receipt
# can never drift out of sync with chaos_egress_test.py (v2.2.0: 120).
expected_vectors = 120
try:
    sys.path.insert(0, os.path.join(repo_root, "rhodawk"))
    from rhodawk.proxy.chaos_egress_test import TOTAL_VECTORS \
        as expected_vectors  # noqa: PLC0415
except Exception:
    pass  # plain-clone fallback keeps the documented 120 expectation
expected_vectors = int(expected_vectors)
blocked = int(blocked)
ok = (blocked == expected_vectors and int(chaos_leaked) == 0 and
      audit_valid == "True" and int(audit_entries) > 0 and
      int(forbidden_pkts) == 0 and int(raw_pkts) == 0 and
      controls_ok == "True" and int(chaos_rc) == 0)
report = {
    "receipt": "enclave_zero_leakage",
    "zero_leakage": ok,
    "vectors_blocked": blocked,
    "chaos_leaked_vectors": int(chaos_leaked),
    "total_vectors": expected_vectors,
    "audit_chain_valid": audit_valid == "True",
    "audit_entries": int(audit_entries),
    "pcap_total_packets": int(leaked_pkts),
    "pcap_forbidden_destination_packets": int(forbidden_pkts),
    "pcap_raw_pentest_net_egress_packets": int(raw_pkts),
    "positive_controls_passed": controls_ok == "True",
    "chaos_test_exit_code": int(chaos_rc),
    "external_interface": iface,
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
